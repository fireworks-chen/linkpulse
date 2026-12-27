//! `LinkPulseService.exe` — Windows Session 0 LocalSystem SCM Service & SudoVDA helper
//! (`HOST_CONTRACT_VERSION = 1`).
//!
//! Responsibilities:
//! - Registers as a standard `SERVICE_WIN32_OWN_PROCESS` service named `LinkPulseService`.
//! - Listens for `SERVICE_CONTROL_STOP` / `SHUTDOWN` / `PRESHUTDOWN` and
//!   `SERVICE_CONTROL_SESSIONCHANGE` (`WTS_CONSOLE_CONNECT` / active-console `WTS_SESSION_LOGON`)
//!   to recreate `linkpulse-engine.exe` in the active physical console session (ignoring
//!   non-console RDP logons and strictly forbidding Session 0 graphics capture launches).
//! - Persists `allow_remote` via [`ServiceStateStore`] & [`PersistingServiceController`] with
//!   fail-closed semantics (`allow_remote = false` on missing/empty/corrupt state, atomic
//!   `MoveFileExW` writes that propagate errors, and stopping the engine before persisting
//!   `false`).
//! - Supervises `linkpulse-engine.exe` with an exponential-backoff crash-recovery watchdog
//!   whenever `allow_remote == true`, immediately stopping on service shutdown or disable.
//! - Serves JSON-RPC 2.0 over `\\.\pipe\LinkPulse.HostCtrl` with protected DACL + Medium
//!   Mandatory Integrity Label (`S:(ML;;NW;;;ME)`), client token inspection, bounded reads, and
//!   concurrency limiting.
//! - Provides `--install-sudovda` / `--cleanup-sudovda-cert` / `--check-sudovda` CLI subcommands
//!   for NSIS installer/uninstaller verified Crypt32 certificate & driver management.
//! - On non-Windows targets, prints a clear diagnostic message and exits cleanly so
//!   `cargo check --workspace --all-targets` passes on macOS and Linux.

use std::{env, path::PathBuf, process::ExitCode, sync::Arc};

use linkpulse_host_win::{
    engine_proc::{
        default_engine_data_dir, EngineProcessManager, EngineWatchdogAction, WatchdogBackoff,
    },
    sudovda::{
        cleanup_imported_sudovda_cert, detect_sudovda_driver, discover_sudovda_driver_dir,
        install_sudovda_idempotent_with_cert_pin, SudoVdaInstallOutcome,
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
  linkpulse-service.exe --install-sudovda [--driver-dir <dir>] [--cert-sha256 <hex>] [--force]
                                                   校验证书指纹/签名后通过 Crypt32 导入并幂等注册 SudoVDA 驱动
  linkpulse-service.exe --cleanup-sudovda-cert [--cert-sha256 <hex>]
                                                   卸载时清理 LinkPulse 导入的 SudoVDA 签名证书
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

    if args.iter().any(|a| a == "--cleanup-sudovda-cert") {
        let explicit_sha = parse_flag_value(&args, "--cert-sha256");
        let manifest_dir = default_engine_data_dir();
        match cleanup_imported_sudovda_cert(&manifest_dir, explicit_sha.as_deref()) {
            Ok(outcome) => {
                match outcome.sha256 {
                    Some(sha) => println!(
                        "SudoVDA 证书清理完成 (sha256={sha}, removed_stores={:?}, manifest_removed={})",
                        outcome.removed_from_stores, outcome.manifest_removed
                    ),
                    None => println!("未发现由 LinkPulse 导入的 SudoVDA 证书记录，跳过清理"),
                }
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("错误: 清理 SudoVDA 证书失败: {err}");
                return ExitCode::from(1);
            }
        }
    }

    if args.iter().any(|a| a == "--install-sudovda") {
        let force = args.iter().any(|a| a == "--force");
        let explicit_dir = parse_flag_value(&args, "--driver-dir").map(PathBuf::from);
        let explicit_sha = parse_flag_value(&args, "--cert-sha256");
        let Some(driver_dir) = discover_sudovda_driver_dir(explicit_dir.as_deref()) else {
            eprintln!("错误: 未找到 SudoVDA 驱动目录 (缺少 SudoVDA.inf)，请指定 --driver-dir");
            return ExitCode::from(2);
        };
        match install_sudovda_idempotent_with_cert_pin(
            &driver_dir,
            force,
            explicit_sha.as_deref(),
        ) {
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
///
/// Immediately resets backoff when `allow_remote` becomes `false` and terminates promptly upon
/// service shutdown.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
async fn run_engine_crash_watchdog(
    engine: Arc<EngineProcessManager>,
    mut backoff: WatchdogBackoff,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut allow_rx = engine.subscribe_allow_remote();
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
            changed = allow_rx.changed() => {
                if changed.is_ok() && !*allow_rx.borrow() {
                    next_wait = backoff.next_delay(
                        &EngineWatchdogAction::Disabled,
                        tokio::time::Instant::now(),
                    );
                    continue;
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
    tracing::info!("Engine crash watchdog stopped");
}

#[cfg(target_os = "windows")]
mod win_service {
    use std::{ffi::OsString, process::ExitCode, sync::Arc, time::Duration};

    use linkpulse_core::HostControlContract;
    use linkpulse_host_win::{
        engine_proc::{
            ConsoleSessionEvent, EngineProcessConfig, EngineProcessManager, WatchdogBackoff,
        },
        pipe_ipc::{serve_named_pipe, HOST_CTRL_PIPE_NAME},
        service_state::{PersistingServiceController, ServiceStateStore},
    };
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
            let state_store = ServiceStateStore::new(&cfg.data_dir);
            let engine = Arc::new(EngineProcessManager::with_shutdown_signal(
                cfg,
                shutdown_rx.clone(),
            ));
            let controller = Arc::new(PersistingServiceController::with_store(
                Arc::clone(&engine),
                state_store.clone(),
            ));

            // Fail-closed startup policy: enable only when persisted state explicitly allows it.
            if state_store.load_fail_closed().allow_remote {
                engine.set_desired_allow_remote(true);
                let _ = controller.probe(true).await;
            }

            let mut watchdog_task = tokio::spawn(super::run_engine_crash_watchdog(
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

            let _ = shutdown_tx.send(true);
            if tokio::time::timeout(Duration::from_secs(2), &mut watchdog_task)
                .await
                .is_err()
            {
                watchdog_task.abort();
            }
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
        let (session_tx, mut session_rx) = mpsc::unbounded_channel::<(ConsoleSessionEvent, u32)>();
        let shutdown_tx_for_handler = shutdown_tx.clone();

        let event_handler = move |control_event| -> ServiceControlHandlerResult {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown | ServiceControl::Preshutdown => {
                    let _ = shutdown_tx_for_handler.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::SessionChange(param) => {
                    let event = match param.reason {
                        SessionChangeReason::ConsoleConnect => {
                            Some(ConsoleSessionEvent::ConsoleConnect)
                        }
                        SessionChangeReason::SessionLogon => {
                            Some(ConsoleSessionEvent::SessionLogon)
                        }
                        _ => None,
                    };
                    if let Some(ev) = event {
                        let _ = session_tx.send((ev, param.notification.session_id));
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
        let state_store = ServiceStateStore::new(&cfg.data_dir);
        let engine = Arc::new(EngineProcessManager::with_shutdown_signal(
            cfg,
            shutdown_rx.clone(),
        ));
        let controller = Arc::new(PersistingServiceController::with_store(
            Arc::clone(&engine),
            state_store.clone(),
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
            // Crash-recovery & boot-deferred watchdog loop (exits immediately on shutdown).
            let mut watchdog_task = tokio::spawn(super::run_engine_crash_watchdog(
                Arc::clone(&engine),
                WatchdogBackoff::default(),
                shutdown_rx.clone(),
            ));

            // Fail-closed boot policy: auto-start engine ONLY if state file explicitly records
            // allow_remote = true (missing/empty/corrupt state always fails closed to false).
            if state_store.load_fail_closed().allow_remote {
                engine.set_desired_allow_remote(true);
                let boot_ctrl = Arc::clone(&controller);
                tokio::spawn(async move {
                    if let Err(err) = boot_ctrl.probe(true).await {
                        tracing::warn!(
                            error = %err,
                            "Initial service boot probe failed (watchdog will retry)"
                        );
                    }
                });
            }

            // Watch WTS_CONSOLE_CONNECT and active-console SessionLogon (ignoring non-console
            // RDP logons so active physical console streams are never disrupted).
            let engine_for_sessions = Arc::clone(&engine);
            let mut session_shutdown = shutdown_rx.clone();
            let mut session_task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = session_shutdown.changed() => {
                            if *session_shutdown.borrow() {
                                break;
                            }
                        }
                        maybe_ev = session_rx.recv() => {
                            match maybe_ev {
                                Some((ev, sid)) => {
                                    engine_for_sessions.handle_session_change(ev, sid).await;
                                }
                                None => break,
                            }
                        }
                    }
                }
            });

            if let Err(err) = serve_named_pipe(
                HOST_CTRL_PIPE_NAME.to_string(),
                Arc::clone(&controller) as Arc<dyn HostControlContract>,
                shutdown_rx,
            )
            .await
            {
                tracing::error!(error = %err, "LinkPulseService Named Pipe server terminated");
            }

            let _ = shutdown_tx.send(true);
            if tokio::time::timeout(Duration::from_secs(2), &mut session_task)
                .await
                .is_err()
            {
                session_task.abort();
            }
            if tokio::time::timeout(Duration::from_secs(2), &mut watchdog_task)
                .await
                .is_err()
            {
                watchdog_task.abort();
            }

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

    use linkpulse_host_win::engine_proc::{
        EngineProcessConfig, EngineProcessManager, WatchdogBackoff,
    };

    use super::*;

    #[test]
    fn parses_cli_flag_values_inline_and_separate() {
        let args = vec![
            "--install-sudovda".to_string(),
            "--driver-dir".to_string(),
            r"C:\Program Files\LinkPulse\core\drivers\sudovda".to_string(),
            "--cert-sha256=abcdef0123456789".to_string(),
        ];
        assert_eq!(
            parse_flag_value(&args, "--driver-dir").as_deref(),
            Some(r"C:\Program Files\LinkPulse\core\drivers\sudovda")
        );
        assert_eq!(
            parse_flag_value(&args, "--cert-sha256").as_deref(),
            Some("abcdef0123456789")
        );
        assert_eq!(parse_flag_value(&args, "--missing"), None);
    }

    #[tokio::test]
    async fn crash_watchdog_stops_immediately_on_shutdown() {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let engine = Arc::new(EngineProcessManager::with_shutdown_signal(
            EngineProcessConfig {
                binary_path: None,
                run_in_session_0_service: false,
                ..Default::default()
            },
            shutdown_rx.clone(),
        ));
        engine.set_desired_allow_remote(true);

        let backoff = WatchdogBackoff::new(
            Duration::from_secs(30),
            Duration::from_secs(3),
            Duration::from_secs(30),
            Duration::from_secs(60),
        );
        let wd = tokio::spawn(run_engine_crash_watchdog(
            Arc::clone(&engine),
            backoff,
            shutdown_rx,
        ));

        tokio::time::sleep(Duration::from_millis(25)).await;
        engine.set_desired_allow_remote(false);
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), wd)
            .await
            .expect("watchdog must exit promptly on shutdown")
            .unwrap();
    }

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
