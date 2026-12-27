//! `LinkPulseService.exe` — Windows Session 0 LocalSystem SCM Service & SudoVDA helper
//! (`HOST_CONTRACT_VERSION = 1`).
//!
//! Responsibilities:
//! - Registers as a standard `SERVICE_WIN32_OWN_PROCESS` service named `LinkPulseService`.
//! - Listens for `SERVICE_CONTROL_STOP` / `SHUTDOWN` and `SERVICE_CONTROL_SESSIONCHANGE`
//!   (`WTS_CONSOLE_CONNECT`) to automatically recreate `linkpulse-engine.exe` in the active
//!   console session (lock screen / UAC / fast user switching).
//! - Serves JSON-RPC 2.0 over `\\.\pipe\LinkPulse.HostCtrl` with strict DACL
//!   `D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)`.
//! - Provides `--install-sudovda` / `--check-sudovda` CLI subcommands for NSIS installer
//!   silent driver & Crypt32 certificate registration.
//! - On non-Windows targets, prints a clear diagnostic message and exits cleanly so
//!   `cargo check --workspace --all-targets` passes on macOS and Linux.

use std::{env, path::PathBuf, process::ExitCode, sync::Arc};

use linkpulse_host_win::{
    engine_proc::{EngineProcessManager, EngineWatchdogAction, WatchdogBackoff},
    sudovda::{
        detect_sudovda_driver, discover_sudovda_driver_dir, install_sudovda_idempotent,
        SudoVdaInstallOutcome,
    },
};
use tokio::sync::watch;

#[cfg(target_os = "windows")]
const SERVICE_NAME: &str = "LinkPulseService";

fn usage_text() -> &'static str {
    "\
LinkPulseService — Windows Remote Host SCM Service (HOST_CONTRACT_VERSION = 1)

用法:
  linkpulse-service.exe                            以 Windows 系统服务模式启动 (由 SCM 托管)
  linkpulse-service.exe --console                  在前台控制台模式运行 Named Pipe RPC 服务 (开发调试)
  linkpulse-service.exe --install-sudovda [--driver-dir <dir>] [--force]
                                                   使用 Win32 Crypt32 导入证书并幂等注册 SudoVDA 驱动
  linkpulse-service.exe --check-sudovda            检测本机 root\\sudomaker\\sudovda 驱动状态 (JSON)
  linkpulse-service.exe --help | --version         显示帮助或版本号
"
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();

    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage_text());
        return ExitCode::SUCCESS;
    }

    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("linkpulse-service {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    if args.iter().any(|a| a == "--check-sudovda") {
        let status = detect_sudovda_driver();
        match serde_json::to_string_pretty(&status) {
            Ok(json) => println!("{json}"),
            Err(_) => println!("{status:?}"),
        }
        return if status.installed {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }

    if args.iter().any(|a| a == "--install-sudovda") {
        let force = args.iter().any(|a| a == "--force");
        let explicit_dir = parse_flag_value(&args, "--driver-dir").map(PathBuf::from);
        let Some(driver_dir) = discover_sudovda_driver_dir(explicit_dir.as_deref()) else {
            eprintln!("错误: 未找到 SudoVDA 驱动目录 (缺少 SudoVDA.inf)，请指定 --driver-dir");
            return ExitCode::from(2);
        };
        match install_sudovda_idempotent(&driver_dir, force) {
            Ok(SudoVdaInstallOutcome::AlreadyInstalled { hardware_id }) => {
                println!("SudoVDA 驱动已安装，跳过重复注册 ({hardware_id})");
                return ExitCode::SUCCESS;
            }
            Ok(SudoVdaInstallOutcome::Installed {
                driver_dir,
                certificate_imported,
            }) => {
                println!(
                    "SudoVDA 驱动注册成功 (dir={}, cert_imported={certificate_imported})",
                    driver_dir.display()
                );
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("错误: SudoVDA 驱动注册失败: {err}");
                return ExitCode::from(1);
            }
        }
    }

    let console_mode = args.iter().any(|a| a == "--console");

    #[cfg(target_os = "windows")]
    {
        if console_mode {
            return win_service::run_console_mode();
        }
        win_service::run_scm_dispatcher()
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = console_mode;
        eprintln!(
            "linkpulse-service 是 Windows Session 0 系统服务程序 (LinkPulseService)，仅支持在 Windows 平台运行。"
        );
        ExitCode::from(2)
    }
}

fn parse_flag_value(args: &[String], flag: &str) -> Option<String> {
    let prefix = format!("{flag}=");
    for (idx, arg) in args.iter().enumerate() {
        if let Some(inline) = arg.strip_prefix(&prefix) {
            if !inline.trim().is_empty() {
                return Some(inline.to_string());
            }
        } else if arg == flag {
            if let Some(next) = args.get(idx + 1) {
                if !next.trim().is_empty() {
                    return Some(next.clone());
                }
            }
        }
    }
    None
}

/// Lightweight background watchdog that detects unexpected `linkpulse-engine.exe` exits
/// while remote hosting is enabled and automatically restarts the engine with exponential backoff.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
async fn run_engine_crash_watchdog(
    engine: Arc<EngineProcessManager>,
    mut backoff: WatchdogBackoff,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut next_wait = backoff.poll_interval;
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(next_wait) => {}
        }
        if *shutdown_rx.borrow() {
            break;
        }

        let action = engine.supervise_once().await;
        next_wait = backoff.next_delay(&action, tokio::time::Instant::now());
        match action {
            EngineWatchdogAction::Restarted => {
                tracing::info!(
                    next_check_secs = next_wait.as_secs(),
                    "Engine crash watchdog successfully restarted linkpulse-engine.exe"
                );
            }
            EngineWatchdogAction::RestartFailed(ref err) => {
                tracing::warn!(
                    error = %err,
                    retry_in_secs = next_wait.as_secs(),
                    "Engine crash watchdog restart failed; backing off before retry"
                );
            }
            EngineWatchdogAction::Disabled
            | EngineWatchdogAction::Healthy
            | EngineWatchdogAction::BinaryMissing => {}
        }
    }
}

#[cfg(target_os = "windows")]
mod win_service {
    use std::{
        ffi::OsString,
        fs,
        path::{Path, PathBuf},
        process::ExitCode,
        sync::Arc,
        time::Duration,
    };

    use async_trait::async_trait;
    use linkpulse_core::{HostControlContract, HostControlError};
    use linkpulse_host_win::{
        engine_proc::{EngineProcessConfig, EngineProcessManager, WatchdogBackoff},
        host_control::ServiceHostController,
        pipe_ipc::{serve_named_pipe, HOST_CTRL_PIPE_NAME},
    };
    use linkpulse_proto::{
        EngineOtpTicket, HostRuntimeStatus, LinkPulsePermission, PairedEngineClient,
        PermissionKind,
    };
    use serde::{Deserialize, Serialize};
    use tokio::sync::{mpsc, watch};
    use tracing_subscriber::EnvFilter;
    use windows_service::{
        define_windows_service,
        service::{
            ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
            ServiceType, SessionChangeReason,
        },
        service_control_handler::{self, ServiceControlHandlerResult},
        service_dispatcher,
    };

    use super::SERVICE_NAME;

    const SERVICE_STATE_FILENAME: &str = "service_state.json";

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct PersistedServiceState {
        #[serde(default = "default_true")]
        allow_remote: bool,
    }

    fn default_true() -> bool {
        true
    }

    impl Default for PersistedServiceState {
        fn default() -> Self {
            Self { allow_remote: true }
        }
    }

    fn load_allow_remote(data_dir: &Path) -> bool {
        let path = data_dir.join(SERVICE_STATE_FILENAME);
        fs::read_to_string(&path)
            .ok()
            .and_then(|raw| serde_json::from_str::<PersistedServiceState>(&raw).ok())
            .map(|s| s.allow_remote)
            .unwrap_or(true)
    }

    fn save_allow_remote(data_dir: &Path, allow_remote: bool) {
        let _ = fs::create_dir_all(data_dir);
        let path = data_dir.join(SERVICE_STATE_FILENAME);
        if let Ok(raw) = serde_json::to_string_pretty(&PersistedServiceState { allow_remote }) {
            let _ = fs::write(path, raw);
        }
    }

    /// Wraps [`ServiceHostController`] to persist `allow_remote` across service restarts/reboots.
    struct PersistingServiceController {
        inner: ServiceHostController,
        state_dir: PathBuf,
    }

    impl PersistingServiceController {
        fn new(engine: Arc<EngineProcessManager>, state_dir: PathBuf) -> Self {
            Self {
                inner: ServiceHostController::new(engine),
                state_dir,
            }
        }
    }

    #[async_trait]
    impl HostControlContract for PersistingServiceController {
        async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
            self.inner.status().await
        }

        async fn probe(&self, allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
            self.inner.probe(allow_remote).await
        }

        async fn set_allow_remote(
            &self,
            allow: bool,
        ) -> Result<HostRuntimeStatus, HostControlError> {
            save_allow_remote(&self.state_dir, allow);
            self.inner.set_allow_remote(allow).await
        }

        async fn issue_engine_otp(
            &self,
            client_name: &str,
        ) -> Result<EngineOtpTicket, HostControlError> {
            self.inner.issue_engine_otp(client_name).await
        }

        async fn submit_engine_pin(
            &self,
            pin: &str,
            client_name: &str,
        ) -> Result<(), HostControlError> {
            self.inner.submit_engine_pin(pin, client_name).await
        }

        async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
            self.inner.list_clients().await
        }

        async fn update_client_permission(
            &self,
            uuid: &str,
            perm: LinkPulsePermission,
            always_vdisp: bool,
        ) -> Result<(), HostControlError> {
            self.inner
                .update_client_permission(uuid, perm, always_vdisp)
                .await
        }

        async fn revoke_client(&self, uuid: &str) -> Result<(), HostControlError> {
            self.inner.revoke_client(uuid).await
        }

        async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), HostControlError> {
            self.inner.disconnect_session(uuid).await
        }

        async fn send_sas(&self) -> Result<(), HostControlError> {
            self.inner.send_sas().await
        }

        async fn open_permission_settings(
            &self,
            kind: PermissionKind,
        ) -> Result<(), HostControlError> {
            self.inner.open_permission_settings(kind).await
        }

        async fn shutdown(&self) -> Result<(), HostControlError> {
            self.inner.shutdown().await
        }
    }

    define_windows_service!(ffi_service_main, linkpulse_service_main);

    pub fn run_scm_dispatcher() -> ExitCode {
        init_tracing();
        match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!(
                    "启动 Windows 服务调度器失败 ({SERVICE_NAME}): {err}\n提示: 开发调试请使用 --console 参数。"
                );
                ExitCode::from(1)
            }
        }
    }

    pub fn run_console_mode() -> ExitCode {
        init_tracing();
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                eprintln!("初始化 Tokio 运行时失败: {err}");
                return ExitCode::from(1);
            }
        };

        rt.block_on(async move {
            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let mut cfg = EngineProcessConfig::default();
            cfg.run_in_session_0_service = false;
            let state_dir = cfg.data_dir.clone();
            let engine = Arc::new(EngineProcessManager::with_shutdown_signal(
                cfg,
                shutdown_rx.clone(),
            ));
            let controller = Arc::new(PersistingServiceController::new(
                Arc::clone(&engine),
                state_dir.clone(),
            ));

            if load_allow_remote(&state_dir) {
                let _ = controller.probe(true).await;
            }

            let watchdog_task = tokio::spawn(super::run_engine_crash_watchdog(
                Arc::clone(&engine),
                WatchdogBackoff::default(),
                shutdown_rx.clone(),
            ));

            let ctrl_c_tx = shutdown_tx.clone();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                let _ = ctrl_c_tx.send(true);
            });

            tracing::info!(
                pipe = HOST_CTRL_PIPE_NAME,
                "LinkPulseService running in foreground --console mode (Ctrl+C to stop)"
            );
            if let Err(err) = serve_named_pipe(
                HOST_CTRL_PIPE_NAME.to_string(),
                Arc::clone(&controller) as Arc<dyn HostControlContract>,
                shutdown_rx,
            )
            .await
            {
                tracing::error!(error = %err, "Named Pipe server exited with error");
            }
            watchdog_task.abort();
            let _ = controller.shutdown().await;
        });

        ExitCode::SUCCESS
    }

    fn linkpulse_service_main(_arguments: Vec<OsString>) {
        if let Err(err) = run_service_body() {
            tracing::error!(error = %err, "LinkPulseService exited with error");
        }
    }

    fn run_service_body() -> Result<(), Box<dyn std::error::Error>> {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (session_tx, mut session_rx) = mpsc::unbounded_channel::<u32>();

        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                    let _ = shutdown_tx.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::SessionChange(param) => {
                    if matches!(
                        param.reason,
                        SessionChangeReason::ConsoleConnect | SessionChangeReason::SessionLogon
                    ) {
                        let _ = session_tx.send(param.notification.session_id);
                    }
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        };

        let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)?;

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::StartPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::NO_ERROR,
            checkpoint: 1,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        })?;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;

        let cfg = EngineProcessConfig::for_windows_service();
        let state_dir = cfg.data_dir.clone();
        let engine = Arc::new(EngineProcessManager::with_shutdown_signal(
            cfg,
            shutdown_rx.clone(),
        ));
        let controller = Arc::new(PersistingServiceController::new(
            Arc::clone(&engine),
            state_dir.clone(),
        ));

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP
                | ServiceControlAccept::SHUTDOWN
                | ServiceControlAccept::SESSION_CHANGE,
            exit_code: ServiceExitCode::NO_ERROR,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })?;

        rt.block_on(async move {
            // Auto-start engine on boot if allow_remote was enabled (lock-screen ready).
            if load_allow_remote(&state_dir) {
                let boot_ctrl = Arc::clone(&controller);
                tokio::spawn(async move {
                    if let Err(err) = boot_ctrl.probe(true).await {
                        tracing::warn!(error = %err, "Initial service boot probe failed");
                    }
                });
            }

            // Watch WTS_CONSOLE_CONNECT / SessionLogon to rebuild engine across Windows sessions.
            let engine_for_sessions = Arc::clone(&engine);
            let mut session_shutdown = shutdown_rx.clone();
            let session_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = session_shutdown.changed() => {
                            if *session_shutdown.borrow() {
                                break;
                            }
                        }
                        maybe_sid = session_rx.recv() => {
                            match maybe_sid {
                                Some(sid) => {
                                    engine_for_sessions.handle_console_session_change(sid).await;
                                }
                                None => break,
                            }
                        }
                    }
                }
            });

            // Lightweight crash-detection watchdog: automatically restarts linkpulse-engine.exe
            // with exponential backoff whenever it exits unexpectedly while enabled.
            let watchdog_task = tokio::spawn(super::run_engine_crash_watchdog(
                Arc::clone(&engine),
                WatchdogBackoff::default(),
                shutdown_rx.clone(),
            ));

            if let Err(err) = serve_named_pipe(
                HOST_CTRL_PIPE_NAME.to_string(),
                Arc::clone(&controller) as Arc<dyn HostControlContract>,
                shutdown_rx,
            )
            .await
            {
                tracing::error!(error = %err, "LinkPulseService Named Pipe server terminated");
            }

            watchdog_task.abort();
            session_task.abort();
            let _ = status_handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::StopPending,
                controls_accepted: ServiceControlAccept::empty(),
                exit_code: ServiceExitCode::NO_ERROR,
                checkpoint: 1,
                wait_hint: Duration::from_secs(10),
                process_id: None,
            });

            let _ = controller.shutdown().await;
        });

        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::NO_ERROR,
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        });

        Ok(())
    }

    fn init_tracing() {
        let filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("linkpulse_host_win=info,linkpulse_service=info,warn"));
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_target(false)
            .try_init();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use linkpulse_host_win::engine_proc::{EngineProcessConfig, EngineProcessManager, WatchdogBackoff};

    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn crash_watchdog_automatically_restarts_exited_engine_without_ipc() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("lp-svc-watchdog-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let script_path = dir.join("fake-engine.sh");
        let counter_path = dir.join("count.log");
        let script = format!(
            "#!/bin/sh\n\
             echo run >> \"{counter}\"\n\
             n=$(wc -l < \"{counter}\")\n\
             echo 'LINKPULSE_CORE_READY {{\"port\":54322,\"pid\":'$$',\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-wd\"}}'\n\
             if [ \"$n\" -eq 1 ]; then\n\
               exit 1\n\
             fi\n\
             sleep 10\n",
            counter = counter_path.display()
        );
        std::fs::write(&script_path, script).unwrap();
        std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755)).unwrap();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let engine = Arc::new(EngineProcessManager::with_shutdown_signal(
            EngineProcessConfig {
                binary_path: Some(script_path),
                data_dir: dir.join("engine"),
                log_dir: dir.join("logs"),
                run_in_session_0_service: false,
                ready_timeout: Duration::from_secs(5),
                ..Default::default()
            },
            shutdown_rx.clone(),
        ));

        let _ = engine.set_allow_remote(true).await.expect("start engine");

        let backoff = WatchdogBackoff::new(
            Duration::from_millis(40),
            Duration::from_millis(40),
            Duration::from_millis(200),
            Duration::from_secs(5),
        );
        let wd = tokio::spawn(run_engine_crash_watchdog(
            Arc::clone(&engine),
            backoff,
            shutdown_rx,
        ));

        // Watchdog must detect launch #1's crash and restart launch #2 with zero IPC calls.
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let count = std::fs::read_to_string(&counter_path)
                    .map(|s| s.lines().count())
                    .unwrap_or(0);
                if count >= 2 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("watchdog must auto-restart crashed engine");

        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(1), wd)
            .await
            .expect("watchdog must exit on shutdown");
        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
