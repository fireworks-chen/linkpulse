//! Lifecycle supervisor and loopback Bearer API client for the de-shelled
//! `linkpulse-engine.exe` streaming engine (`HOST_CONTRACT_VERSION = 1`).
//!
//! Responsibilities:
//! - In Windows Session 0 (`LinkPulseService`), polls for an active non-zero console session
//!   (rejecting Session `0` and `0xFFFFFFFF`) and spawns `linkpulse-engine.exe` into that
//!   console session using `WTSGetActiveConsoleSessionId` + `DuplicateTokenEx(LocalSystem)` +
//!   `SetTokenInformation(TokenSessionId)` + `CreateProcessAsUserW` + `JobObject`
//!   (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK`). Never falls back
//!   to launching graphics capture directly inside Session 0.
//! - Ensures managed `<data_dir>/sunshine.conf` SudoVDA isolation and low-latency defaults
//!   (`isolated_virtual_display_option = enabled`, `nvenc_intra_refresh = enabled`) before launch.
//! - Outside Session 0 (dev / user mode / non-Windows tests), launches a hidden subprocess
//!   (`CREATE_NO_WINDOW`).
//! - Uses a short-lived `std::sync::Mutex` for state snapshots (never held across `.await`)
//!   paired with a dedicated async `lifecycle_lock: tokio::sync::Mutex<()>` so `status()` /
//!   health RPC calls never block during 15-26s engine start/stop transitions.
//! - Injects a per-launch random 256-bit core token over a protected dual channel:
//!   piped `stdin` (`LINKPULSE_CORE_TOKEN=<hex>\n`) AND an ephemeral strict-ACL file
//!   (`LINKPULSE_CORE_TOKEN_FILE`, protected with `D:P` SYSTEM/current-user DACL on Windows
//!   and `0600` on Unix, zero-wiped and unlinked immediately after `LINKPULSE_CORE_READY`),
//!   while unconditionally stripping `LINKPULSE_CORE_TOKEN` from child process environment
//!   variables on BOTH direct and Session 0 launch paths. Release builds (`not(debug_assertions)`)
//!   contain zero env-token fallback switches and fail closed with
//!   `HostDegradationCode::EngineUpgradeRequired` if the engine does not accept the secure channel.
//! - Wraps the full loopback Bearer JSON control API (`/api/status`, `/api/pin`, `/api/otp`,
//!   `/api/clients/list`, `/api/clients/update`, `/api/clients/unpair`,
//!   `/api/clients/disconnect`, `/api/apps/close`, `/api/quit`), enforcing mandatory read-back
//!   verification after `update_client_permission` and fail-closed engine isolation
//!   (`HostDegradationCode::EngineIsolatedAfterRevokeFailure`) whenever client revocation or
//!   disconnect fails.
//! - Enforces the hard constraint that `set_allow_remote(false)` ALWAYS disconnects active
//!   sessions first and then gracefully stops and reaps the engine process.

use std::{
    collections::BTreeMap,
    fmt::Write as _,
    fs::{self, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
    process::Stdio,
    sync::Arc,
    time::Duration,
};

use chrono::{DateTime, Utc};
use linkpulse_core::HostControlError;
use linkpulse_proto::{
    AudioCaptureMode, EngineOtpTicket, HostCapabilities, HostDegradationCode, HostRuntimeStatus,
    HostSupportLevel, LinkPulsePermission, PairedEngineClient, VideoCodec,
    DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT, DEFAULT_LINKPULSE_LAN_CTRL_PORT,
    DEFAULT_LINKPULSE_RTSP_PORT, ENGINE_READY_PREFIX, HOST_CONTRACT_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStdin},
    sync::{watch, Mutex, Notify},
    task::JoinHandle,
    time::Instant,
};
use uuid::Uuid;

use crate::{config::non_empty_env, sudovda::detect_sudovda_driver, WinHostError};

/// Legacy environment variable name stripped from child process environments on both launch paths.
pub const ENV_CORE_TOKEN: &str = "LINKPULSE_CORE_TOKEN";
/// Environment variable pointing to the ephemeral strict-ACL credential file carrying the core token.
pub const ENV_CORE_TOKEN_FILE: &str = "LINKPULSE_CORE_TOKEN_FILE";
/// Environment variable carrying the supervising parent PID for orphan self-termination checks.
pub const ENV_PARENT_PID: &str = "LINKPULSE_PARENT_PID";
/// Debug-only developer/test escape hatch allowing a single legacy env-token retry with loud warning.
/// Completely unavailable in release builds (`not(debug_assertions)`).
#[cfg(debug_assertions)]
pub const ENV_DEV_ALLOW_LEGACY_ENV_TOKEN: &str = "LINKPULSE_DEV_ALLOW_LEGACY_ENV_TOKEN";
/// Environment variable overriding the `linkpulse-engine.exe` binary path.
pub const ENV_ENGINE_BIN: &str = "LINKPULSE_ENGINE_BIN";
/// Environment variable overriding the engine state/data directory.
pub const ENV_ENGINE_DATA_DIR: &str = "LINKPULSE_ENGINE_DATA_DIR";

/// Formats the newline-delimited stdin handshake line carrying the per-launch core Bearer token.
pub fn format_stdin_token_line(token: &str) -> String {
    format!("{ENV_CORE_TOKEN}={token}\n")
}

/// Evaluates whether legacy environment-variable token fallback is permitted.
///
/// Security invariant: Release builds (`is_debug_build == false`) ALWAYS return `false`,
/// unconditionally forbidding environment-variable token exposure regardless of any flag.
pub const fn resolve_legacy_env_token_policy(
    is_debug_build: bool,
    dev_flag_enabled: bool,
) -> bool {
    is_debug_build && dev_flag_enabled
}

/// Returns `true` ONLY in debug builds when `LINKPULSE_DEV_ALLOW_LEGACY_ENV_TOKEN=1` is explicitly
/// set for local testing against legacy engine binaries.
///
/// Release builds (`not(debug_assertions)`) ALWAYS return `false` with zero compatibility switch.
pub fn allow_legacy_env_token_fallback() -> bool {
    #[cfg(debug_assertions)]
    {
        let dev_flag = non_empty_env(ENV_DEV_ALLOW_LEGACY_ENV_TOKEN).is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        });
        let allowed = resolve_legacy_env_token_policy(true, dev_flag);
        if allowed {
            tracing::warn!(
                env = ENV_DEV_ALLOW_LEGACY_ENV_TOKEN,
                "DEBUG-ONLY ESCAPE HATCH ACTIVE: allowing controlled legacy LINKPULSE_CORE_TOKEN env retry for dev/test"
            );
        }
        allowed
    }
    #[cfg(not(debug_assertions))]
    {
        resolve_legacy_env_token_policy(false, false)
    }
}

/// Builds a strict protected Windows SDDL for the ephemeral core token file.
///
/// Grants `FILE_ALL_ACCESS` (`FA`) ONLY to `LocalSystem` (`SY`) and, when running outside
/// `LocalSystem`, the exact current user SID (`owner_sid`). Blocks inheritance (`D:P`) and
/// denies/omits `Users`, `Everyone`, `Interactive Users`, and `AppContainer`.
pub fn build_token_file_sddl(owner_sid: Option<&str>) -> String {
    if let Some(sid) = owner_sid.map(str::trim).filter(|s| !s.is_empty()) {
        if !sid.eq_ignore_ascii_case("S-1-5-18") && sid.to_ascii_uppercase().starts_with("S-1-") {
            return format!("D:P(A;;FA;;;SY)(A;;FA;;;{sid})");
        }
    }
    "D:P(A;;FA;;;SY)".to_string()
}

/// Ephemeral protected credential file carrying the per-launch core Bearer token.
///
/// Created atomically with a strict protected DACL (`D:P(A;;FA;;;SY)` or
/// `D:P(A;;FA;;;SY)(A;;FA;;;<current_user_sid>)`) on Windows and `0600` on Unix, then
/// zero-overwritten and unlinked as soon as `LINKPULSE_CORE_READY` completes or fails.
pub(crate) struct EphemeralCoreTokenFile {
    path: PathBuf,
    byte_len: usize,
    cleaned: bool,
}

impl EphemeralCoreTokenFile {
    pub(crate) fn create(dir: &Path, token: &str) -> Result<Self, HostControlError> {
        fs::create_dir_all(dir).map_err(|err| {
            HostControlError::Internal(format!(
                "创建引擎令牌临时目录失败 ({}): {err}",
                dir.display()
            ))
        })?;
        let file_name = format!(".core-token-{}.secret", Uuid::new_v4().simple());
        let path = dir.join(file_name);
        let bytes = token.as_bytes();

        #[cfg(target_os = "windows")]
        let mut file = {
            let owner_sid = crate::pipe_ipc::current_process_user_sid().ok();
            let sddl = build_token_file_sddl(owner_sid.as_deref());
            create_protected_token_file_windows(&path, &sddl)?
        };

        #[cfg(not(target_os = "windows"))]
        let mut file = {
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            opts.open(&path).map_err(|err| {
                HostControlError::Internal(format!(
                    "创建受保护引擎令牌文件失败 ({}): {err}",
                    path.display()
                ))
            })?
        };

        if let Err(err) = file.write_all(bytes).and_then(|_| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(HostControlError::Internal(format!(
                "写入受保护引擎令牌文件失败 ({}): {err}",
                path.display()
            )));
        }

        Ok(Self {
            path,
            byte_len: bytes.len(),
            cleaned: false,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        if let Ok(mut file) = OpenOptions::new().write(true).open(&self.path) {
            let zeros = vec![0u8; self.byte_len.max(64)];
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
        let _ = fs::remove_file(&self.path);
    }
}

impl Drop for EphemeralCoreTokenFile {
    fn drop(&mut self) {
        self.cleanup();
    }
}

#[cfg(target_os = "windows")]
fn create_protected_token_file_windows(
    path: &Path,
    sddl: &str,
) -> Result<fs::File, HostControlError> {
    use std::os::windows::io::FromRawHandle;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, FALSE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_TEMPORARY,
        FILE_GENERIC_WRITE, FILE_SHARE_READ,
    };

    let sddl_wide = encode_wide_null(sddl);
    let mut sd = PSECURITY_DESCRIPTOR::default();
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(sddl_wide.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .map_err(|err| {
        HostControlError::Internal(format!("解析引擎令牌文件 SDDL ({sddl}) 失败: {err}"))
    })?;

    struct SdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for SdGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = LocalFree(Some(HLOCAL(self.0.0)));
                }
            }
        }
    }
    let sd_guard = SdGuard(sd);

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_guard.0.0,
        bInheritHandle: FALSE,
    };

    let path_wide = encode_wide_null(&path.to_string_lossy());
    let handle = unsafe {
        CreateFileW(
            PCWSTR(path_wide.as_ptr()),
            FILE_GENERIC_WRITE.0,
            FILE_SHARE_READ,
            Some(&sa),
            CREATE_NEW,
            FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_TEMPORARY,
            None,
        )
    }
    .map_err(|err| {
        HostControlError::Internal(format!(
            "使用严格 ACL 创建引擎令牌临时文件失败 ({}): {err}",
            path.display()
        ))
    })?;

    Ok(unsafe { fs::File::from_raw_handle(handle.0) })
}

pub const DEFAULT_ENGINE_EXE_NAME: &str = "linkpulse-engine.exe";
pub const DEFAULT_ENGINE_DATA_DIR: &str = r"C:\ProgramData\LinkPulse\engine";
pub const DEFAULT_ENGINE_LOG_DIR: &str = r"C:\ProgramData\LinkPulse\logs";

/// Filename of the managed Sunshine/Apollo engine configuration written inside `data_dir`.
pub const MANAGED_SUNSHINE_CONF_FILENAME: &str = "sunshine.conf";
/// Sentinel returned by `WTSGetActiveConsoleSessionId()` when no interactive console session exists yet.
pub const INVALID_CONSOLE_SESSION_ID: u32 = 0xFFFF_FFFF;
/// Retry interval waiting for an active console session during Windows boot
/// (aligns with upstream `Apollo/tools/sunshinesvc.cpp`).
pub const CONSOLE_SESSION_RETRY_INTERVAL: Duration = Duration::from_secs(3);
/// Default maximum time to wait for an active console session per launch attempt.
pub const DEFAULT_CONSOLE_SESSION_WAIT_TIMEOUT: Duration = Duration::from_secs(60);

const ENGINE_LOG_FILENAME: &str = "engine.log";
const ENGINE_LOG_MAX_BYTES: u64 = 10 * 1024 * 1024;
const DEFAULT_CLIENT_NAME: &str = "LinkPulse Client";

/// Returns `true` only when `session_id` represents a valid interactive console session
/// (strictly forbidding Session `0` and `0xFFFFFFFF` so graphics capture never launches in Session 0).
pub fn is_valid_console_session_id(session_id: u32) -> bool {
    session_id != 0 && session_id != INVALID_CONSOLE_SESSION_ID
}

/// Windows SCM `SERVICE_CONTROL_SESSIONCHANGE` events observed by `LinkPulseService`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleSessionEvent {
    /// Physical console attached to a session (`WTS_CONSOLE_CONNECT`).
    ConsoleConnect,
    /// User logged on to a session (`WTS_SESSION_LOGON`, may be local console OR remote RDP).
    SessionLogon,
    /// Any other WTS session notification code.
    Other(u32),
}

/// Determines whether a Windows session event targets the active physical console session.
///
/// Non-console RDP `SessionLogon` events carry a session ID that differs from
/// `WTSGetActiveConsoleSessionId()`, so returning `false` prevents killing an active console
/// streaming engine when an unrelated RDP session logs in.
pub fn should_handle_console_session_event(
    event: ConsoleSessionEvent,
    event_session_id: u32,
    active_console_session_id: u32,
) -> bool {
    if !is_valid_console_session_id(event_session_id)
        || !is_valid_console_session_id(active_console_session_id)
    {
        return false;
    }
    match event {
        ConsoleSessionEvent::ConsoleConnect | ConsoleSessionEvent::SessionLogon => {
            event_session_id == active_console_session_id
        }
        ConsoleSessionEvent::Other(_) => false,
    }
}

/// Ensures `<data_dir>/sunshine.conf` exists with LinkPulse's managed low-latency and
/// SudoVDA virtual-display isolation defaults (`isolated_virtual_display_option = enabled`,
/// `nvenc_intra_refresh = enabled`, `min_log_level = info`) while preserving any existing
/// port, state file path, and user-supplied configuration entries.
pub fn ensure_managed_sunshine_conf(data_dir: &Path) -> std::io::Result<PathBuf> {
    fs::create_dir_all(data_dir)?;
    let conf_path = data_dir.join(MANAGED_SUNSHINE_CONF_FILENAME);
    let state_path = data_dir.join("sunshine_state.json");

    let port_val = DEFAULT_LINKPULSE_HTTP_PORT.to_string();
    let state_val = state_path.to_string_lossy().into_owned();
    let desired: [(&str, &str); 5] = [
        ("port", port_val.as_str()),
        ("file_state", state_val.as_str()),
        ("isolated_virtual_display_option", "enabled"),
        ("nvenc_intra_refresh", "enabled"),
        ("min_log_level", "info"),
    ];

    let existing_raw = if conf_path.is_file() {
        fs::read_to_string(&conf_path).unwrap_or_default()
    } else {
        String::new()
    };

    let mut present_keys: BTreeMap<String, bool> = BTreeMap::new();
    let mut output_lines: Vec<String> = Vec::new();
    let mut modified = !conf_path.is_file();

    if existing_raw.is_empty() {
        output_lines.push("# Managed by LinkPulse Host Service".to_string());
    } else {
        for raw_line in existing_raw.lines() {
            let trimmed = raw_line.trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with(';') {
                if let Some((key, val)) = trimmed.split_once('=') {
                    let key_lower = key.trim().to_ascii_lowercase();
                    let val_trimmed = val.trim();
                    if let Some(&(_, default_val)) =
                        desired.iter().find(|&&(k, _)| k == key_lower.as_str())
                    {
                        if val_trimmed.is_empty() {
                            output_lines.push(format!("{key_lower} = {default_val}"));
                            present_keys.insert(key_lower, true);
                            modified = true;
                            continue;
                        }
                        present_keys.insert(key_lower, true);
                    }
                }
            }
            output_lines.push(raw_line.to_string());
        }
    }

    for &(key, val) in &desired {
        if !present_keys.contains_key(key) {
            output_lines.push(format!("{key} = {val}"));
            modified = true;
        }
    }

    if !modified {
        return Ok(conf_path);
    }

    let mut rendered = output_lines.join("\n");
    rendered.push('\n');

    let tmp_path = data_dir.join(format!(
        "{}.{}.tmp",
        MANAGED_SUNSHINE_CONF_FILENAME,
        Uuid::new_v4().simple()
    ));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::File::create(&tmp_path)?;
        f.write_all(rendered.as_bytes())?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = replace_conf_atomic(&tmp_path, &conf_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(conf_path)
}

fn replace_conf_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };

        let src_wide = encode_wide_null(&src.to_string_lossy());
        let dst_wide = encode_wide_null(&dst.to_string_lossy());
        unsafe {
            MoveFileExW(
                PCWSTR(src_wide.as_ptr()),
                PCWSTR(dst_wide.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        }
        .map_err(|err| std::io::Error::from_raw_os_error(err.code().0))
    }

    #[cfg(not(target_os = "windows"))]
    {
        fs::rename(src, dst)
    }
}

/// Polls `probe_session_id` at `retry_interval` (3s in production, matching upstream
/// `Apollo/tools/sunshinesvc.cpp`) until a valid non-zero Windows console session
/// (`!= 0 && != 0xFFFFFFFF`) becomes available, `timeout` elapses, or `shutdown_rx` signals
/// stop/disable.
pub async fn wait_for_active_console_session<F>(
    mut probe_session_id: F,
    retry_interval: Duration,
    timeout: Duration,
    mut shutdown_rx: Option<watch::Receiver<bool>>,
    wake_notify: Option<Arc<Notify>>,
) -> Result<u32, WinHostError>
where
    F: FnMut() -> u32,
{
    let deadline = Instant::now() + timeout;
    let retry_step = retry_interval.max(Duration::from_millis(1));
    loop {
        if shutdown_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
            return Err(WinHostError::ServiceError(
                "服务正在停止或已关闭被控开关，中止等待活跃控制台会话".to_string(),
            ));
        }

        let session_id = probe_session_id();
        if is_valid_console_session_id(session_id) {
            return Ok(session_id);
        }

        let now = Instant::now();
        if now >= deadline {
            return Err(WinHostError::ServiceError(format!(
                "等待活跃控制台会话超时 ({}s, 当前会话 ID=0x{session_id:08x}，禁止在 Session 0 启动图形串流引擎)",
                timeout.as_secs()
            )));
        }

        tracing::info!(
            session_id = format_args!("0x{session_id:08x}"),
            retry_secs = retry_step.as_secs(),
            "No valid active Windows console session yet (Session 0 / 0xFFFFFFFF); waiting before launching engine"
        );

        let sleep_for = retry_step.min(deadline.saturating_duration_since(now));
        match (&mut shutdown_rx, &wake_notify) {
            (Some(rx), Some(notify)) => {
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            return Err(WinHostError::ServiceError(
                                "服务收到停止或关闭被控信号，中止等待活跃控制台会话".to_string(),
                            ));
                        }
                    }
                    _ = notify.notified() => {}
                    _ = tokio::time::sleep(sleep_for) => {}
                }
            }
            (Some(rx), None) => {
                tokio::select! {
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            return Err(WinHostError::ServiceError(
                                "服务收到停止或关闭被控信号，中止等待活跃控制台会话".to_string(),
                            ));
                        }
                    }
                    _ = tokio::time::sleep(sleep_for) => {}
                }
            }
            (None, Some(notify)) => {
                tokio::select! {
                    _ = notify.notified() => {}
                    _ = tokio::time::sleep(sleep_for) => {}
                }
            }
            (None, None) => {
                tokio::time::sleep(sleep_for).await;
            }
        }
    }
}

/// Outcome of a single watchdog health check on the supervised engine process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineWatchdogAction {
    /// Remote hosting is disabled (`allow_remote == false`); no supervision action needed.
    Disabled,
    /// Supervised engine process is alive.
    Healthy,
    /// Engine binary is not installed on disk; skip restart until available.
    BinaryMissing,
    /// Engine was missing or exited unexpectedly while enabled and has been restarted.
    Restarted,
    /// Restart attempt failed; caller should apply exponential backoff before retrying.
    RestartFailed(String),
}

/// Lightweight exponential backoff state machine for engine crash-restart supervision.
#[derive(Debug, Clone)]
pub struct WatchdogBackoff {
    pub poll_interval: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub stable_window: Duration,
    consecutive_failures: u32,
    rapid_restarts: u32,
    last_restart_at: Option<Instant>,
}

impl Default for WatchdogBackoff {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(5),
            initial_backoff: Duration::from_secs(3),
            max_backoff: Duration::from_secs(30),
            stable_window: Duration::from_secs(60),
            consecutive_failures: 0,
            rapid_restarts: 0,
            last_restart_at: None,
        }
    }
}

impl WatchdogBackoff {
    pub fn new(
        poll_interval: Duration,
        initial_backoff: Duration,
        max_backoff: Duration,
        stable_window: Duration,
    ) -> Self {
        Self {
            poll_interval,
            initial_backoff,
            max_backoff,
            stable_window,
            consecutive_failures: 0,
            rapid_restarts: 0,
            last_restart_at: None,
        }
    }

    /// Computes the next sleep duration after observing `action` at `now`.
    pub fn next_delay(&mut self, action: &EngineWatchdogAction, now: Instant) -> Duration {
        match action {
            EngineWatchdogAction::Disabled | EngineWatchdogAction::BinaryMissing => {
                self.consecutive_failures = 0;
                self.rapid_restarts = 0;
                self.last_restart_at = None;
                self.poll_interval
            }
            EngineWatchdogAction::Healthy => {
                self.consecutive_failures = 0;
                if let Some(prev) = self.last_restart_at {
                    if now.saturating_duration_since(prev) >= self.stable_window {
                        self.rapid_restarts = 0;
                        self.last_restart_at = None;
                    }
                }
                self.poll_interval
            }
            EngineWatchdogAction::Restarted => {
                self.consecutive_failures = 0;
                let within_stable_window = self
                    .last_restart_at
                    .is_some_and(|prev| now.saturating_duration_since(prev) < self.stable_window);
                self.rapid_restarts = if within_stable_window {
                    self.rapid_restarts.saturating_add(1)
                } else {
                    1
                };
                self.last_restart_at = Some(now);
                if self.rapid_restarts <= 1 {
                    self.poll_interval
                } else {
                    self.exp_delay(self.rapid_restarts - 2)
                }
            }
            EngineWatchdogAction::RestartFailed(_) => {
                self.consecutive_failures = self.consecutive_failures.saturating_add(1);
                self.exp_delay(self.consecutive_failures - 1)
            }
        }
    }

    fn exp_delay(&self, exp: u32) -> Duration {
        let factor = 1u32 << exp.min(10);
        self.initial_backoff
            .saturating_mul(factor)
            .min(self.max_backoff)
    }
}

/// Configuration for the engine crash auto-restart watchdog loop.
#[derive(Debug, Clone, Copy)]
pub struct WatchdogConfig {
    /// How often the watchdog polls for unexpected engine exits.
    pub poll_interval: Duration,
    /// Initial backoff delay after the first crash or failed restart.
    pub initial_backoff: Duration,
    /// Maximum backoff delay for repeated crash loops.
    pub max_backoff: Duration,
    /// Minimum continuous uptime after which the backoff counter resets to zero.
    pub stable_runtime: Duration,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(2),
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
            stable_runtime: Duration::from_secs(15),
        }
    }
}

impl WatchdogConfig {
    /// Computes exponential backoff delay for `failure_count >= 1`, capped at `max_backoff`.
    pub fn backoff_for_failure(&self, failure_count: u32) -> Duration {
        if failure_count == 0 {
            return Duration::ZERO;
        }
        let shift = failure_count.saturating_sub(1).min(10);
        let mult = 1u32 << shift;
        self.initial_backoff
            .saturating_mul(mult)
            .min(self.max_backoff)
    }
}

fn default_scheme() -> String {
    "http".to_string()
}

fn default_http_port() -> u16 {
    DEFAULT_LINKPULSE_HTTP_PORT
}

fn default_https_port() -> u16 {
    DEFAULT_LINKPULSE_HTTPS_PORT
}

/// Parsed `LINKPULSE_CORE_READY {...}` stdout handshake line emitted by `linkpulse-engine.exe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedEngineReady {
    #[serde(default = "default_scheme")]
    pub scheme: String,
    pub port: u16,
    pub pid: u32,
    #[serde(default = "default_http_port")]
    pub http_port: u16,
    #[serde(default = "default_https_port")]
    pub https_port: u16,
    #[serde(default)]
    pub spki_sha256: String,
}

impl ParsedEngineReady {
    /// Returns the loopback base URL (e.g. `http://127.0.0.1:54321` or `https://127.0.0.1:54321`).
    pub fn base_url(&self) -> String {
        let scheme = if self.scheme.eq_ignore_ascii_case("https") {
            "https"
        } else {
            "http"
        };
        format!("{scheme}://127.0.0.1:{}", self.port)
    }
}

/// Parses a single stdout line containing `LINKPULSE_CORE_READY {...}`.
///
/// Tolerates optional log prefixes before `LINKPULSE_CORE_READY ` and defaults missing `scheme`
/// to `"http"` while supporting both `"http"` and `"https"`.
pub fn parse_engine_ready_line(line: &str) -> Option<ParsedEngineReady> {
    let idx = line.find(ENGINE_READY_PREFIX)?;
    let json_part = line[idx + ENGINE_READY_PREFIX.len()..].trim();
    let mut parsed: ParsedEngineReady = serde_json::from_str(json_part).ok()?;
    if parsed.port == 0 {
        return None;
    }
    let normalized_scheme = parsed.scheme.trim().to_ascii_lowercase();
    if normalized_scheme != "http" && normalized_scheme != "https" {
        return None;
    }
    parsed.scheme = normalized_scheme;
    Some(parsed)
}

/// Generates a fresh 256-bit cryptographically random lowercase hex token (64 hex chars).
///
/// Uses OS CSPRNG entropy via `Uuid::new_v4()` distilled through SHA-256 so the secret is
/// never written to disk and has full 256-bit output width.
pub fn generate_core_token() -> String {
    let mut hasher = Sha256::new();
    for _ in 0..3 {
        hasher.update(Uuid::new_v4().as_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Generates a cryptographically random OTP passphrase (`>= 16` chars, satisfying Apollo's
/// `passphrase.size() >= 4` rule with high entropy).
fn generate_otp_passphrase() -> String {
    let mut hasher = Sha256::new();
    hasher.update(Uuid::new_v4().as_bytes());
    hasher.update(Uuid::new_v4().as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(32);
    for byte in &digest[..16] {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Hardware encoder availability reported by `GET /api/status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineEncoderCaps {
    #[serde(default)]
    pub h264: bool,
    #[serde(default)]
    pub hevc: bool,
    #[serde(default)]
    pub hevc_10bit: bool,
    #[serde(default)]
    pub av1: bool,
    #[serde(default)]
    pub yuv444: bool,
}

/// Payload returned by the headless engine's `GET /api/status` loopback endpoint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineApiStatus {
    #[serde(default, alias = "vdisplayReady", alias = "virtual_display_ready")]
    pub vdisplay_ready: bool,
    #[serde(default)]
    pub encoders: EngineEncoderCaps,
    #[serde(default, alias = "gpuAdapter")]
    pub gpu_adapter: Option<String>,
    #[serde(default, alias = "activeSessions")]
    pub active_sessions: u32,
    #[serde(default, alias = "httpPort")]
    pub http_port: Option<u16>,
    #[serde(default, alias = "httpsPort")]
    pub https_port: Option<u16>,
    #[serde(default, alias = "rtspPort")]
    pub rtsp_port: Option<u16>,
    #[serde(default, alias = "spkiSha256")]
    pub spki_sha256: Option<String>,
    #[serde(default)]
    pub max_width: Option<u32>,
    #[serde(default)]
    pub max_height: Option<u32>,
    #[serde(default)]
    pub max_fps: Option<u32>,
}

/// Loopback HTTP/HTTPS client speaking `Authorization: Bearer <LINKPULSE_CORE_TOKEN>`
/// to the headless `linkpulse-engine.exe` management API.
#[derive(Debug, Clone)]
pub struct CoreLoopbackClient {
    base_url: String,
    token: String,
    client: reqwest::Client,
}

impl CoreLoopbackClient {
    pub fn new(base_url: impl Into<String>, token: impl Into<String>) -> Result<Self, WinHostError> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|err| {
                WinHostError::ApolloApiError(format!("初始化引擎回环 HTTP 客户端失败: {err}"))
            })?;
        Ok(Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            token: token.into(),
            client,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn bearer_value(&self) -> String {
        format!("Bearer {}", self.token)
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }

    /// `GET /api/status`
    pub async fn get_status(&self) -> Result<EngineApiStatus, WinHostError> {
        let resp = self
            .client
            .get(self.url("/api/status"))
            .header(reqwest::header::AUTHORIZATION, self.bearer_value())
            .send()
            .await
            .map_err(|err| {
                WinHostError::ApolloApiError(format!("请求引擎 /api/status 失败: {err}"))
            })?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        check_bearer_http_status("/api/status", status, &body)?;
        serde_json::from_str::<EngineApiStatus>(&body).map_err(|err| {
            WinHostError::ApolloApiError(format!(
                "解析引擎 /api/status JSON 失败: {err} (body: {})",
                body.trim()
            ))
        })
    }

    /// `POST /api/pin`
    pub async fn submit_pin(&self, pin: &str, client_name: &str) -> Result<(), WinHostError> {
        let trimmed_pin = pin.trim();
        if trimmed_pin.is_empty() {
            return Err(WinHostError::ApolloPinRejected(
                "PIN 码不能为空".to_string(),
            ));
        }
        let effective_name = normalize_client_name(client_name);

        let resp = self
            .client
            .post(self.url("/api/pin"))
            .header(reqwest::header::AUTHORIZATION, self.bearer_value())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&json!({
                "pin": trimmed_pin,
                "name": effective_name,
            }))
            .send()
            .await
            .map_err(|err| {
                WinHostError::ApolloApiError(format!("请求引擎 /api/pin 失败: {err}"))
            })?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        check_bearer_http_status("/api/pin", status, &body)?;
        parse_engine_ok_status("/api/pin", &body)
    }

    /// `POST /api/otp` — issues a 180-second one-time `{pin, passphrase}` ticket.
    pub async fn issue_otp(
        &self,
        client_name: &str,
        host_spki_sha256: Option<String>,
    ) -> Result<EngineOtpTicket, WinHostError> {
        let effective_name = normalize_client_name(client_name);
        let passphrase = generate_otp_passphrase();

        let resp = self
            .client
            .post(self.url("/api/otp"))
            .header(reqwest::header::AUTHORIZATION, self.bearer_value())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&json!({
                "passphrase": passphrase,
                "deviceName": effective_name,
            }))
            .send()
            .await
            .map_err(|err| {
                WinHostError::ApolloApiError(format!("请求引擎 /api/otp 失败: {err}"))
            })?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        check_bearer_http_status("/api/otp", status, &body)?;

        let doc: Value = serde_json::from_str(&body).map_err(|err| {
            WinHostError::ApolloApiError(format!("解析引擎 /api/otp JSON 失败: {err}"))
        })?;
        if let Some(false) = extract_status_bool(&doc) {
            let detail = extract_error_detail(&doc, &body);
            return Err(WinHostError::ApolloApiError(format!(
                "引擎拒绝签发 OTP: {detail}"
            )));
        }

        let pin = doc
            .get("otp")
            .or_else(|| doc.get("pin"))
            .and_then(|v| match v {
                Value::String(s) => Some(s.trim().to_string()),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            })
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WinHostError::ApolloApiError(format!(
                    "引擎 /api/otp 响应缺少 otp 字段: {}",
                    body.trim()
                ))
            })?;

        let returned_passphrase = doc
            .get("passphrase")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or(passphrase);

        Ok(EngineOtpTicket {
            pin,
            passphrase: returned_passphrase,
            expires_at: Utc::now() + chrono::Duration::seconds(180),
            host_spki_sha256,
        })
    }

    /// `GET /api/clients/list`
    pub async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, WinHostError> {
        let resp = self
            .client
            .get(self.url("/api/clients/list"))
            .header(reqwest::header::AUTHORIZATION, self.bearer_value())
            .send()
            .await
            .map_err(|err| {
                WinHostError::ApolloApiError(format!("请求引擎 /api/clients/list 失败: {err}"))
            })?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        check_bearer_http_status("/api/clients/list", status, &body)?;

        parse_clients_list_json(&body)
    }

    /// `POST /api/clients/update` — writes exact Apollo `crypto::PERM` bits and per-client
    /// virtual display preference (preserves the client's existing display name so Apollo's
    /// `update_device_info` never clears it, and fixes Apollo's 2nd-device `view|list` trap).
    pub async fn update_client_permission(
        &self,
        uuid: &str,
        perm: LinkPulsePermission,
        always_vdisp: bool,
    ) -> Result<bool, WinHostError> {
        let trimmed_uuid = uuid.trim();
        if trimmed_uuid.is_empty() {
            return Err(WinHostError::ApolloApiError(
                "客户端 uuid 不能为空".to_string(),
            ));
        }

        // Preserve existing client name from /api/clients/list because Apollo's
        // nvhttp::update_device_info overwrites `named_cert->name = name`.
        let existing_name = self
            .list_clients()
            .await
            .ok()
            .and_then(|list| {
                list.into_iter()
                    .find(|c| c.uuid.eq_ignore_ascii_case(trimmed_uuid))
                    .map(|c| c.name)
            })
            .unwrap_or_else(|| DEFAULT_CLIENT_NAME.to_string());

        let perm_bits = perm.to_apollo_bits();
        let resp = self
            .client
            .post(self.url("/api/clients/update"))
            .header(reqwest::header::AUTHORIZATION, self.bearer_value())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&json!({
                "uuid": trimmed_uuid,
                "name": existing_name,
                "display_mode": "",
                "enable_legacy_ordering": true,
                "allow_client_commands": perm.server_cmd,
                "always_use_virtual_display": always_vdisp,
                "perm": perm_bits,
            }))
            .send()
            .await
            .map_err(|err| {
                WinHostError::ApolloApiError(format!("请求引擎 /api/clients/update 失败: {err}"))
            })?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        check_bearer_http_status("/api/clients/update", status, &body)?;

        if let Ok(doc) = serde_json::from_str::<Value>(&body) {
            if let Some(ok) = extract_status_bool(&doc) {
                return Ok(ok);
            }
        }
        parse_engine_ok_status("/api/clients/update", &body).map(|()| true)
    }

    /// `POST /api/clients/unpair` — revokes client pairing (returns `false` if UUID not found).
    pub async fn unpair_client(&self, uuid: &str) -> Result<bool, WinHostError> {
        let trimmed_uuid = uuid.trim();
        if trimmed_uuid.is_empty() {
            return Err(WinHostError::ApolloApiError(
                "客户端 uuid 不能为空".to_string(),
            ));
        }

        let resp = self
            .client
            .post(self.url("/api/clients/unpair"))
            .header(reqwest::header::AUTHORIZATION, self.bearer_value())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&json!({ "uuid": trimmed_uuid }))
            .send()
            .await
            .map_err(|err| {
                WinHostError::ApolloApiError(format!("请求引擎 /api/clients/unpair 失败: {err}"))
            })?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        check_bearer_http_status("/api/clients/unpair", status, &body)?;

        if let Ok(doc) = serde_json::from_str::<Value>(&body) {
            if let Some(ok) = extract_status_bool(&doc) {
                return Ok(ok);
            }
        }
        parse_engine_ok_status("/api/clients/unpair", &body).map(|()| true)
    }

    /// `POST /api/clients/disconnect` for a specific UUID, or disconnects all active clients
    /// and invokes `POST /api/apps/close` when `uuid` is `None`.
    pub async fn disconnect_client(&self, uuid: Option<&str>) -> Result<(), WinHostError> {
        if let Some(target_uuid) = uuid.map(str::trim).filter(|s| !s.is_empty()) {
            let resp = self
                .client
                .post(self.url("/api/clients/disconnect"))
                .header(reqwest::header::AUTHORIZATION, self.bearer_value())
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .json(&json!({ "uuid": target_uuid }))
                .send()
                .await
                .map_err(|err| {
                    WinHostError::ApolloApiError(format!(
                        "请求引擎 /api/clients/disconnect 失败: {err}"
                    ))
                })?;

            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            check_bearer_http_status("/api/clients/disconnect", status, &body)?;
            return Ok(());
        }

        // Disconnect every active client session first, then terminate any running app session.
        if let Ok(clients) = self.list_clients().await {
            for client in clients.into_iter().filter(|c| c.connected) {
                let _ = self
                    .client
                    .post(self.url("/api/clients/disconnect"))
                    .header(reqwest::header::AUTHORIZATION, self.bearer_value())
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .json(&json!({ "uuid": client.uuid }))
                    .send()
                    .await;
            }
        }

        self.close_apps().await
    }

    /// `POST /api/apps/close` — cleanly stops any running desktop/virtual-display stream session.
    pub async fn close_apps(&self) -> Result<(), WinHostError> {
        let resp = self
            .client
            .post(self.url("/api/apps/close"))
            .header(reqwest::header::AUTHORIZATION, self.bearer_value())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&json!({}))
            .send()
            .await
            .map_err(|err| {
                WinHostError::ApolloApiError(format!("请求引擎 /api/apps/close 失败: {err}"))
            })?;

        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        check_bearer_http_status("/api/apps/close", status, &body)?;
        Ok(())
    }

    /// `POST /api/quit` — requests graceful shutdown of `linkpulse-engine.exe`.
    ///
    /// Note: Apollo/LinkPulse engine may exit immediately upon handling `/api/quit` before
    /// flushing the HTTP response, so a closed connection during `/api/quit` is treated as OK.
    pub async fn quit(&self) -> Result<(), WinHostError> {
        match self
            .client
            .post(self.url("/api/quit"))
            .header(reqwest::header::AUTHORIZATION, self.bearer_value())
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .json(&json!({}))
            .timeout(Duration::from_secs(3))
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                if status == reqwest::StatusCode::UNAUTHORIZED
                    || status == reqwest::StatusCode::FORBIDDEN
                {
                    let body = resp.text().await.unwrap_or_default();
                    return check_bearer_http_status("/api/quit", status, &body);
                }
                Ok(())
            }
            Err(err) => {
                // Connection reset / EOF right after sending /api/quit is expected when the
                // process terminates immediately.
                tracing::debug!(error = %err, "Engine closed connection while handling /api/quit");
                Ok(())
            }
        }
    }
}

/// Configuration for [`EngineProcessManager`].
#[derive(Debug, Clone)]
pub struct EngineProcessConfig {
    pub binary_path: Option<PathBuf>,
    pub data_dir: PathBuf,
    pub log_dir: PathBuf,
    /// `true` when running inside Windows Session 0 SCM service (`LinkPulseService`).
    pub run_in_session_0_service: bool,
    pub ready_timeout: Duration,
    /// Maximum wait for a valid non-zero console session (`!= 0 && != 0xFFFFFFFF`) in Session 0 mode.
    pub console_session_wait_timeout: Duration,
    /// Polling interval while waiting for a valid active console session.
    pub console_session_poll_interval: Duration,
}

impl Default for EngineProcessConfig {
    fn default() -> Self {
        Self {
            binary_path: discover_engine_binary(None),
            data_dir: default_engine_data_dir(),
            log_dir: default_engine_log_dir(),
            run_in_session_0_service: false,
            ready_timeout: Duration::from_secs(15),
            console_session_wait_timeout: DEFAULT_CONSOLE_SESSION_WAIT_TIMEOUT,
            console_session_poll_interval: CONSOLE_SESSION_RETRY_INTERVAL,
        }
    }
}

impl EngineProcessConfig {
    /// Builds the standard production configuration for `LinkPulseService.exe` (Session 0).
    pub fn for_windows_service() -> Self {
        Self {
            binary_path: discover_engine_binary(None),
            data_dir: default_engine_data_dir(),
            log_dir: default_engine_log_dir(),
            run_in_session_0_service: true,
            ready_timeout: Duration::from_secs(15),
            console_session_wait_timeout: DEFAULT_CONSOLE_SESSION_WAIT_TIMEOUT,
            console_session_poll_interval: CONSOLE_SESSION_RETRY_INTERVAL,
        }
    }
}

/// Discovers the bundled de-shelled `linkpulse-engine.exe` binary path.
pub fn discover_engine_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(path) = explicit {
        if !path.as_os_str().is_empty() {
            candidates.push(path.to_path_buf());
        }
    }
    if let Some(env_bin) = non_empty_env(ENV_ENGINE_BIN) {
        candidates.push(PathBuf::from(env_bin));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            candidates.push(parent.join("core").join(DEFAULT_ENGINE_EXE_NAME));
            candidates.push(parent.join(DEFAULT_ENGINE_EXE_NAME));
        }
    }
    candidates.push(PathBuf::from(r"C:\Program Files\LinkPulse\core").join(DEFAULT_ENGINE_EXE_NAME));
    if let Some(pf) = non_empty_env("ProgramFiles") {
        candidates.push(
            PathBuf::from(pf)
                .join("LinkPulse")
                .join("core")
                .join(DEFAULT_ENGINE_EXE_NAME),
        );
    }
    candidates.into_iter().find(|p| p.is_file())
}

pub fn default_engine_data_dir() -> PathBuf {
    if let Some(env_dir) = non_empty_env(ENV_ENGINE_DATA_DIR) {
        return PathBuf::from(env_dir);
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(pd) = non_empty_env("ProgramData") {
            return PathBuf::from(pd).join("LinkPulse").join("engine");
        }
        PathBuf::from(DEFAULT_ENGINE_DATA_DIR)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::temp_dir().join("linkpulse-engine-data")
    }
}

pub fn default_engine_log_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(pd) = non_empty_env("ProgramData") {
            return PathBuf::from(pd).join("LinkPulse").join("logs");
        }
        PathBuf::from(DEFAULT_ENGINE_LOG_DIR)
    }
    #[cfg(not(target_os = "windows"))]
    {
        std::env::temp_dir().join("linkpulse-engine-logs")
    }
}

#[cfg(target_os = "windows")]
struct OwnedWinHandle(windows::Win32::Foundation::HANDLE);

#[cfg(target_os = "windows")]
unsafe impl Send for OwnedWinHandle {}
#[cfg(target_os = "windows")]
unsafe impl Sync for OwnedWinHandle {}

#[cfg(target_os = "windows")]
impl OwnedWinHandle {
    fn into_raw(self) -> windows::Win32::Foundation::HANDLE {
        let h = self.0;
        std::mem::forget(self);
        h
    }
}

#[cfg(target_os = "windows")]
impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = windows::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

enum ManagedProcess {
    TokioChild {
        child: Child,
        _stdin_keepalive: Option<ChildStdin>,
    },
    #[cfg(target_os = "windows")]
    WinSession0 {
        process_handle: OwnedWinHandle,
        job_handle: OwnedWinHandle,
        _stdin_keepalive: OwnedWinHandle,
    },
    /// Attached external/mock loopback engine (used in automated integration tests).
    ExternalMock,
}

impl ManagedProcess {
    fn is_alive(&mut self) -> bool {
        match self {
            ManagedProcess::TokioChild { child, .. } => matches!(child.try_wait(), Ok(None)),
            #[cfg(target_os = "windows")]
            ManagedProcess::WinSession0 { process_handle, .. } => {
                use windows::Win32::Foundation::STILL_ACTIVE;
                use windows::Win32::System::Threading::GetExitCodeProcess;

                let mut code = 0u32;
                if unsafe { GetExitCodeProcess(process_handle.0, &mut code) }.is_ok() {
                    code == STILL_ACTIVE.0 as u32
                } else {
                    false
                }
            }
            ManagedProcess::ExternalMock => true,
        }
    }

    async fn wait_or_kill(&mut self, grace: Duration) {
        let deadline = Instant::now() + grace;
        match self {
            ManagedProcess::TokioChild {
                child,
                _stdin_keepalive,
            } => {
                // Closing stdin delivers EOF to the child immediately during shutdown.
                let _ = _stdin_keepalive.take();
                while Instant::now() < deadline {
                    if !matches!(child.try_wait(), Ok(None)) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
            }
            #[cfg(target_os = "windows")]
            ManagedProcess::WinSession0 {
                process_handle,
                job_handle,
                ..
            } => {
                use windows::Win32::Foundation::STILL_ACTIVE;
                use windows::Win32::System::JobObjects::TerminateJobObject;
                use windows::Win32::System::Threading::{GetExitCodeProcess, TerminateProcess};

                while Instant::now() < deadline {
                    let mut code = 0u32;
                    let running = unsafe { GetExitCodeProcess(process_handle.0, &mut code) }.is_ok()
                        && code == STILL_ACTIVE.0 as u32;
                    if !running {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                unsafe {
                    let _ = TerminateJobObject(job_handle.0, 1);
                    let _ = TerminateProcess(process_handle.0, 1);
                }
            }
            ManagedProcess::ExternalMock => {}
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LifecycleTransition {
    Starting,
    Stopping,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum StickyDegradation {
    EngineUpgradeRequired(String),
    EngineIsolatedAfterRevokeFailure(String),
}

struct RunningEngine {
    pid: u32,
    console_session_id: Option<u32>,
    ready: ParsedEngineReady,
    api: CoreLoopbackClient,
    process: ManagedProcess,
    log_drain_task: Option<JoinHandle<()>>,
    started_at: Instant,
}

struct EngineManagerState {
    allow_remote: bool,
    running: Option<RunningEngine>,
    transitioning: Option<LifecycleTransition>,
    sticky_degradation: Option<StickyDegradation>,
}

/// Manages the lifecycle and loopback API control plane of `linkpulse-engine.exe`.
///
/// Concurrency design:
/// - `state` is a short-lived `std::sync::Mutex` that is NEVER held across any `.await`
///   point (enforced at compile time by `Send` async trait futures), so `status()` / health
///   RPC calls NEVER block behind 15-26s engine start/stop transitions.
/// - `lifecycle_lock` is a dedicated async `tokio::sync::Mutex<()>` that serializes start,
///   stop, session-change, shutdown, and watchdog restart operations.
/// - `allow_remote_tx` and `external_shutdown` immediately cancel any in-flight Session 0
///   console-session wait or watchdog backoff sleep when remote hosting is disabled or the
///   service shuts down.
/// - `session_wake` immediately wakes a boot-time Session 0 console wait upon receiving a valid
///   active-console `WTS_CONSOLE_CONNECT` / `WTS_SESSION_LOGON` notification.
pub struct EngineProcessManager {
    config: EngineProcessConfig,
    state: std::sync::Mutex<EngineManagerState>,
    lifecycle_lock: Mutex<()>,
    allow_remote_tx: watch::Sender<bool>,
    external_shutdown: Option<watch::Receiver<bool>>,
    session_wake: Arc<Notify>,
}

impl EngineProcessManager {
    pub fn new(config: EngineProcessConfig) -> Self {
        let (allow_remote_tx, _) = watch::channel(false);
        Self {
            config,
            state: std::sync::Mutex::new(EngineManagerState {
                allow_remote: false,
                running: None,
                transitioning: None,
                sticky_degradation: None,
            }),
            lifecycle_lock: Mutex::new(()),
            allow_remote_tx,
            external_shutdown: None,
            session_wake: Arc::new(Notify::new()),
        }
    }

    /// Creates an [`EngineProcessManager`] wired to an external service shutdown signal
    /// so in-progress Session 0 console-session waits abort immediately on SCM stop.
    pub fn with_shutdown_signal(
        config: EngineProcessConfig,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        let (allow_remote_tx, _) = watch::channel(false);
        Self {
            config,
            state: std::sync::Mutex::new(EngineManagerState {
                allow_remote: false,
                running: None,
                transitioning: None,
                sticky_degradation: None,
            }),
            lifecycle_lock: Mutex::new(()),
            allow_remote_tx,
            external_shutdown: Some(shutdown_rx),
            session_wake: Arc::new(Notify::new()),
        }
    }

    pub fn config(&self) -> &EngineProcessConfig {
        &self.config
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, EngineManagerState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn is_external_shutdown_requested(&self) -> bool {
        self.external_shutdown
            .as_ref()
            .is_some_and(|rx| *rx.borrow())
    }

    /// Subscribes to desired `allow_remote` policy changes so background watchdogs can
    /// immediately cancel backoff sleeps when remote hosting is disabled.
    pub fn subscribe_allow_remote(&self) -> watch::Receiver<bool> {
        self.allow_remote_tx.subscribe()
    }

    /// Sets the desired `allow_remote` policy during service boot so the watchdog and
    /// `ConsoleConnect` handler know remote hosting should be maintained once a console session
    /// is available.
    pub fn set_desired_allow_remote(&self, allow: bool) {
        {
            let mut guard = self.lock_state();
            guard.allow_remote = allow;
        }
        let _ = self.allow_remote_tx.send(allow);
    }

    #[cfg(target_os = "windows")]
    fn build_wait_cancel_rx(&self) -> watch::Receiver<bool> {
        let mut allow_rx = self.allow_remote_tx.subscribe();
        let external_rx = self.external_shutdown.clone();
        let initial_cancelled =
            !*allow_rx.borrow() || external_rx.as_ref().is_some_and(|rx| *rx.borrow());
        let (tx, rx) = watch::channel(initial_cancelled);
        if !initial_cancelled {
            tokio::spawn(async move {
                match external_rx {
                    Some(mut ext) => loop {
                        tokio::select! {
                            _ = tx.closed() => break,
                            changed = allow_rx.changed() => {
                                if changed.is_err() || !*allow_rx.borrow() {
                                    let _ = tx.send(true);
                                    break;
                                }
                            }
                            changed = ext.changed() => {
                                if changed.is_err() || *ext.borrow() {
                                    let _ = tx.send(true);
                                    break;
                                }
                            }
                        }
                    },
                    None => loop {
                        tokio::select! {
                            _ = tx.closed() => break,
                            changed = allow_rx.changed() => {
                                if changed.is_err() || !*allow_rx.borrow() {
                                    let _ = tx.send(true);
                                    break;
                                }
                            }
                        }
                    },
                }
            });
        }
        rx
    }

    /// Attaches an external or mock loopback Bearer engine (primarily for automated tests).
    pub async fn attach_external_engine(
        &self,
        ready: ParsedEngineReady,
        token: impl Into<String>,
    ) -> Result<(), HostControlError> {
        self.attach_external_engine_in_session(ready, token, None)
            .await
    }

    /// Attaches an external or mock loopback Bearer engine tagged with a console session ID.
    pub async fn attach_external_engine_in_session(
        &self,
        ready: ParsedEngineReady,
        token: impl Into<String>,
        console_session_id: Option<u32>,
    ) -> Result<(), HostControlError> {
        let api = CoreLoopbackClient::new(ready.base_url(), token)
            .map_err(|err| HostControlError::Internal(err.to_string()))?;
        {
            let mut guard = self.lock_state();
            guard.allow_remote = true;
            guard.transitioning = None;
            guard.sticky_degradation = None;
            guard.running = Some(RunningEngine {
                pid: ready.pid,
                console_session_id,
                ready,
                api,
                process: ManagedProcess::ExternalMock,
                log_drain_task: None,
                started_at: Instant::now(),
            });
        }
        let _ = self.allow_remote_tx.send(true);
        Ok(())
    }

    /// Returns the live [`HostRuntimeStatus`] snapshot (`host.get_status`).
    ///
    /// Never acquires `lifecycle_lock`, so status/health checks respond immediately even while
    /// a 15-26s engine start or stop transition is in progress.
    pub async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
        let (allow_remote, ready_opt, api_opt, transitioning, sticky_degradation, binary_exists) = {
            let mut guard = self.lock_state();
            Self::reap_if_exited(&mut guard);
            let binary_exists = self.resolved_binary_path().is_some();
            match guard.running.as_ref() {
                Some(running) => (
                    guard.allow_remote,
                    Some(running.ready.clone()),
                    Some(running.api.clone()),
                    guard.transitioning,
                    guard.sticky_degradation.clone(),
                    binary_exists,
                ),
                None => (
                    guard.allow_remote,
                    None,
                    None,
                    guard.transitioning,
                    guard.sticky_degradation.clone(),
                    binary_exists,
                ),
            }
        };

        Ok(self
            .assemble_status(
                allow_remote,
                ready_opt,
                api_opt,
                transitioning,
                sticky_degradation,
                binary_exists,
            )
            .await)
    }

    /// Refreshes hardware/driver/engine probes (`host.probe`).
    pub async fn probe(&self, allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
        if allow_remote && !self.is_external_shutdown_requested() {
            self.set_desired_allow_remote(true);
            let _lifecycle = self.lifecycle_lock.lock().await;
            if let Err(err) = self.ensure_started_serialized(None).await {
                tracing::warn!(error = %err, "Engine probe auto-start did not succeed");
            }
        }
        self.status().await
    }

    /// Enables or disables remote hosting (`host.set_allow_remote`).
    ///
    /// Hard constraint (`Plan 00 §4.2`): when `allow == false`, this MUST disconnect all active
    /// remote sessions first, request `/api/quit`, and wait for / terminate the engine process.
    pub async fn set_allow_remote(
        &self,
        allow: bool,
    ) -> Result<HostRuntimeStatus, HostControlError> {
        // Publish desired policy immediately so any in-flight Session 0 console-session wait or
        // watchdog backoff cancels right away before acquiring lifecycle_lock.
        self.set_desired_allow_remote(allow);

        {
            let _lifecycle = self.lifecycle_lock.lock().await;
            if allow {
                if !self.is_external_shutdown_requested() {
                    self.ensure_started_serialized(None).await?;
                }
            } else {
                {
                    let mut guard = self.lock_state();
                    if matches!(
                        guard.sticky_degradation,
                        Some(StickyDegradation::EngineUpgradeRequired(_))
                    ) {
                        guard.sticky_degradation = None;
                    }
                }
                self.stop_engine_serialized().await;
            }
        }
        self.status().await
    }

    /// Rebuilds the engine into `new_session_id` when Windows reports `WTS_CONSOLE_CONNECT`.
    pub async fn handle_console_session_change(&self, new_session_id: u32) {
        self.handle_session_change(ConsoleSessionEvent::ConsoleConnect, new_session_id)
            .await;
    }

    /// Handles Windows `SERVICE_CONTROL_SESSIONCHANGE` events (`ConsoleConnect` / `SessionLogon`).
    ///
    /// - Rejects invalid session IDs (`0` / `0xFFFFFFFF`) and unrelated events (`Other`).
    /// - In Windows Session 0 service mode, verifies `WTSGetActiveConsoleSessionId()` so a
    ///   non-console RDP `SessionLogon` NEVER kills the active physical console streaming engine.
    /// - Immediately wakes any boot-time Session 0 console wait via `session_wake` before
    ///   acquiring `lifecycle_lock`.
    pub async fn handle_session_change(
        &self,
        event: ConsoleSessionEvent,
        event_session_id: u32,
    ) {
        if !is_valid_console_session_id(event_session_id) {
            tracing::debug!(
                ?event,
                session_id = event_session_id,
                "Ignoring session change with invalid/Session-0 ID"
            );
            return;
        }

        let target_console_sid =
            self.resolve_active_console_session_for_event(event, event_session_id);
        let Some(target_sid) = target_console_sid else {
            return;
        };

        // Wake any boot-time Session 0 console wait immediately so it re-probes WTS right away.
        self.session_wake.notify_one();

        let _lifecycle = self.lifecycle_lock.lock().await;
        if self.is_external_shutdown_requested() {
            return;
        }

        let should_recreate = {
            let mut guard = self.lock_state();
            Self::reap_if_exited(&mut guard);
            if !guard.allow_remote {
                false
            } else if let Some(ref running) = guard.running {
                running.console_session_id != Some(target_sid)
            } else {
                true
            }
        };

        if !should_recreate {
            tracing::debug!(
                ?event,
                session_id = target_sid,
                "Engine already aligned with active console session (or allow_remote=false)"
            );
            return;
        }

        tracing::info!(
            ?event,
            session_id = target_sid,
            "Active console session changed; recreating linkpulse-engine.exe in console session"
        );
        self.stop_engine_serialized().await;
        if let Err(err) = self.ensure_started_serialized(Some(target_sid)).await {
            tracing::error!(
                ?event,
                session_id = target_sid,
                error = %err,
                "Failed recreating engine after console session change"
            );
        }
    }

    fn resolve_active_console_session_for_event(
        &self,
        event: ConsoleSessionEvent,
        event_session_id: u32,
    ) -> Option<u32> {
        #[cfg(target_os = "windows")]
        if self.config.run_in_session_0_service {
            let active_sid = unsafe {
                windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId()
            };
            if !should_handle_console_session_event(event, event_session_id, active_sid) {
                tracing::info!(
                    ?event,
                    event_session_id,
                    active_console_session_id = active_sid,
                    "Ignoring non-console session event (e.g. RDP SessionLogon) to preserve console streaming engine"
                );
                return None;
            }
            return Some(active_sid);
        }

        // Non-service / test mode: validate against the event's own session ID.
        if should_handle_console_session_event(event, event_session_id, event_session_id) {
            Some(event_session_id)
        } else {
            None
        }
    }

    /// Lightweight watchdog tick: verifies the engine process is alive when `allow_remote == true`
    /// and automatically restarts it if it exited unexpectedly. Never holds `self.state` across
    /// `.await`, so `status()` / health RPC calls remain completely non-blocking.
    pub async fn supervise_once(&self) -> EngineWatchdogAction {
        if self.is_external_shutdown_requested() {
            return EngineWatchdogAction::Disabled;
        }

        let _lifecycle = self.lifecycle_lock.lock().await;
        if self.is_external_shutdown_requested() {
            return EngineWatchdogAction::Disabled;
        }

        let was_running = {
            let mut guard = self.lock_state();
            let was_running = guard.running.is_some();
            Self::reap_if_exited(&mut guard);

            if !guard.allow_remote || guard.sticky_degradation.is_some() {
                return EngineWatchdogAction::Disabled;
            }
            if guard.running.is_some() {
                return EngineWatchdogAction::Healthy;
            }
            if self.resolved_binary_path().is_none() {
                return EngineWatchdogAction::BinaryMissing;
            }
            was_running
        };

        if was_running {
            tracing::warn!(
                "Watchdog detected unexpected linkpulse-engine.exe exit while enabled; restarting"
            );
        } else {
            tracing::info!(
                "Watchdog detected linkpulse-engine.exe is stopped while enabled; starting"
            );
        }

        match self.ensure_started_serialized(None).await {
            Ok(()) => {
                let guard = self.lock_state();
                if guard.allow_remote && guard.running.is_some() {
                    EngineWatchdogAction::Restarted
                } else {
                    EngineWatchdogAction::Disabled
                }
            }
            Err(err) => {
                tracing::warn!(
                    error = %err,
                    "Watchdog failed to restart linkpulse-engine.exe"
                );
                EngineWatchdogAction::RestartFailed(err.to_string())
            }
        }
    }

    /// Spawns a background crash-recovery watchdog with default backoff settings.
    ///
    /// Whenever `allow_remote == true` and the supervised engine exits unexpectedly (or could
    /// not yet start during early boot before a console session existed), the watchdog restarts
    /// it with exponential backoff and exits immediately on `shutdown` or `allow_remote = false`.
    pub fn spawn_watchdog(self: &Arc<Self>, shutdown: watch::Receiver<bool>) -> JoinHandle<()> {
        self.spawn_watchdog_with_config(shutdown, WatchdogConfig::default())
    }

    /// Spawns the crash-recovery watchdog with custom polling/backoff parameters (useful for tests).
    pub fn spawn_watchdog_with_config(
        self: &Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
        cfg: WatchdogConfig,
    ) -> JoinHandle<()> {
        let manager = Arc::clone(self);
        let mut allow_rx = self.allow_remote_tx.subscribe();
        let mut backoff = WatchdogBackoff::new(
            cfg.poll_interval,
            cfg.initial_backoff,
            cfg.max_backoff,
            cfg.stable_runtime,
        );

        tokio::spawn(async move {
            let mut next_wait = backoff.poll_interval;

            loop {
                if *shutdown.borrow() {
                    break;
                }

                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    changed = allow_rx.changed() => {
                        if changed.is_ok() && !*allow_rx.borrow() {
                            next_wait = backoff.next_delay(
                                &EngineWatchdogAction::Disabled,
                                Instant::now(),
                            );
                            continue;
                        }
                    }
                    _ = tokio::time::sleep(next_wait) => {}
                }

                if *shutdown.borrow() {
                    break;
                }

                let action = manager.supervise_once().await;
                next_wait = backoff.next_delay(&action, Instant::now());
                match action {
                    EngineWatchdogAction::Restarted => {
                        tracing::info!(
                            next_check_ms = next_wait.as_millis() as u64,
                            "Watchdog ensured linkpulse-engine.exe is running"
                        );
                    }
                    EngineWatchdogAction::RestartFailed(ref err) => {
                        tracing::warn!(
                            next_backoff_ms = next_wait.as_millis() as u64,
                            error = %err,
                            "Watchdog failed to restart linkpulse-engine.exe"
                        );
                    }
                    EngineWatchdogAction::Disabled
                    | EngineWatchdogAction::Healthy
                    | EngineWatchdogAction::BinaryMissing => {}
                }
            }

            tracing::info!("Engine crash watchdog stopped");
        })
    }

    /// `host.issue_otp`
    pub async fn issue_otp(&self, client_name: &str) -> Result<EngineOtpTicket, HostControlError> {
        let (api, spki) = self.active_api_and_spki().await?;
        api.issue_otp(client_name, spki).await.map_err(map_win_err)
    }

    /// `host.submit_pin`
    pub async fn submit_pin(
        &self,
        pin: &str,
        client_name: &str,
    ) -> Result<(), HostControlError> {
        let (api, _) = self.active_api_and_spki().await?;
        api.submit_pin(pin, client_name).await.map_err(map_win_err)
    }

    /// `host.clients.list`
    pub async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
        let (api, _) = self.active_api_and_spki().await?;
        api.list_clients().await.map_err(map_win_err)
    }

    /// `host.clients.verify_permission` — reads live client permissions back from the engine and
    /// verifies that `uuid` holds the exact expected Apollo `crypto::PERM` bitmask.
    pub async fn verify_client_permission(
        &self,
        uuid: &str,
        expected: LinkPulsePermission,
    ) -> Result<bool, HostControlError> {
        let trimmed = uuid.trim();
        if trimmed.is_empty() {
            return Err(HostControlError::InvalidRequest(
                "客户端 uuid 不能为空".to_string(),
            ));
        }
        let clients = self.list_clients().await?;
        let expected_bits = expected.to_apollo_bits();
        Ok(clients.iter().find(|c| c.uuid.eq_ignore_ascii_case(trimmed)).is_some_and(|c| {
            c.permission == expected && c.permission.to_apollo_bits() == expected_bits
        }))
    }

    /// `host.clients.update_permission` — writes the desired permission mask and ALWAYS performs
    /// a mandatory read-back via `list_clients` to verify the engine actually enforced the exact
    /// bitmask (never trusting a blind write-only response).
    pub async fn update_client_permission(
        &self,
        uuid: &str,
        perm: LinkPulsePermission,
        always_vdisp: bool,
    ) -> Result<(), HostControlError> {
        let trimmed = uuid.trim();
        let (api, _) = self.active_api_and_spki().await?;
        let updated = api
            .update_client_permission(trimmed, perm, always_vdisp)
            .await
            .map_err(map_win_err)?;
        if !updated {
            return Err(HostControlError::ClientNotFound(trimmed.to_string()));
        }

        // Mandatory live read-back verification (P0 engine gate): confirm the engine persisted
        // the exact expected permission bitmask before reporting success.
        let clients = api.list_clients().await.map_err(map_win_err)?;
        let Some(actual) = clients
            .iter()
            .find(|c| c.uuid.eq_ignore_ascii_case(trimmed))
        else {
            return Err(HostControlError::Internal(format!(
                "权限写后读回复核失败：引擎客户端列表中未找到 {trimmed}"
            )));
        };

        let expected_bits = perm.to_apollo_bits();
        let actual_bits = actual.permission.to_apollo_bits();
        if actual.permission != perm || actual_bits != expected_bits {
            tracing::error!(
                uuid = %trimmed,
                expected_bits = format_args!("0x{expected_bits:08x}"),
                actual_bits = format_args!("0x{actual_bits:08x}"),
                "Engine client permission read-back mismatch after update_client_permission"
            );
            return Err(HostControlError::Internal(format!(
                "权限写后读回复核失败 (uuid={trimmed}): 期望位掩码 0x{expected_bits:08x}，引擎实际位掩码 0x{actual_bits:08x}"
            )));
        }

        Ok(())
    }

    /// `host.engine.isolate` — Fail-Closed isolation invoked when client revocation or disconnect
    /// fails. Immediately disables `allow_remote`, disconnects all active sessions, terminates the
    /// streaming engine, and surfaces `HostDegradationCode::EngineIsolatedAfterRevokeFailure`.
    pub async fn isolate_engine(&self, reason: &str) -> Result<HostRuntimeStatus, HostControlError> {
        let normalized_reason = if reason.trim().is_empty() {
            "撤权失败触发 Fail-Closed 隔离".to_string()
        } else {
            reason.trim().to_string()
        };
        tracing::error!(
            reason = %normalized_reason,
            "Isolating Windows streaming engine fail-closed (EngineIsolatedAfterRevokeFailure)"
        );

        self.set_desired_allow_remote(false);
        {
            let _lifecycle = self.lifecycle_lock.lock().await;
            {
                let mut guard = self.lock_state();
                guard.sticky_degradation = Some(
                    StickyDegradation::EngineIsolatedAfterRevokeFailure(normalized_reason),
                );
            }
            self.stop_engine_serialized().await;
        }
        self.status().await
    }

    /// `host.clients.revoke` — disconnects active session first, unpairs client, and verifies via
    /// live `list_clients` read-back that the peer is gone.
    ///
    /// Fail-Closed invariant: if disconnecting the peer, unpairing in the engine, or verifying
    /// removal fails for an existing peer, immediately isolates & stops the streaming engine and
    /// surfaces `HostDegradationCode::EngineIsolatedAfterRevokeFailure`.
    pub async fn revoke_client(&self, uuid: &str) -> Result<(), HostControlError> {
        let trimmed = uuid.trim();
        if trimmed.is_empty() {
            return Err(HostControlError::InvalidRequest(
                "客户端 uuid 不能为空".to_string(),
            ));
        }

        let (api, _) = self.active_api_and_spki().await?;

        if let Err(err) = api.disconnect_client(Some(trimmed)).await {
            let reason = format!("撤权前断开客户端 {trimmed} 失败: {err}");
            let _ = self.isolate_engine(&reason).await;
            return Err(HostControlError::Internal(format!(
                "{reason}；已 Fail-Closed 隔离停止串流引擎 (EngineIsolatedAfterRevokeFailure)"
            )));
        }

        let removed = match api.unpair_client(trimmed).await {
            Ok(removed) => removed,
            Err(err) => {
                let reason = format!("引擎撤销客户端 {trimmed} 失败: {err}");
                let _ = self.isolate_engine(&reason).await;
                return Err(HostControlError::Internal(format!(
                    "{reason}；已 Fail-Closed 隔离停止串流引擎 (EngineIsolatedAfterRevokeFailure)"
                )));
            }
        };

        // Read back client list to confirm whether the client is actually absent.
        let clients_after = match api.list_clients().await {
            Ok(list) => list,
            Err(err) => {
                let reason = format!("撤权后读回复核客户端 {trimmed} 列表失败: {err}");
                let _ = self.isolate_engine(&reason).await;
                return Err(HostControlError::Internal(format!(
                    "{reason}；已 Fail-Closed 隔离停止串流引擎 (EngineIsolatedAfterRevokeFailure)"
                )));
            }
        };

        let still_present = clients_after
            .iter()
            .any(|c| c.uuid.eq_ignore_ascii_case(trimmed));

        if still_present {
            let reason = format!(
                "引擎撤权返回 removed={removed} 但读回复核发现客户端 {trimmed} 仍残留于已配对列表"
            );
            let _ = self.isolate_engine(&reason).await;
            return Err(HostControlError::Internal(format!(
                "{reason}；已 Fail-Closed 隔离停止串流引擎 (EngineIsolatedAfterRevokeFailure)"
            )));
        }

        if !removed {
            return Err(HostControlError::ClientNotFound(trimmed.to_string()));
        }

        Ok(())
    }

    /// `host.session.disconnect`
    pub async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), HostControlError> {
        let (api, _) = self.active_api_and_spki().await?;
        api.disconnect_client(uuid).await.map_err(map_win_err)
    }

    /// Cleanly shuts down the supervised engine process (disconnecting active sessions first).
    pub async fn shutdown(&self) {
        self.set_desired_allow_remote(false);
        let _lifecycle = self.lifecycle_lock.lock().await;
        self.stop_engine_serialized().await;
    }

    async fn active_api_and_spki(
        &self,
    ) -> Result<(CoreLoopbackClient, Option<String>), HostControlError> {
        let mut guard = self.lock_state();
        Self::reap_if_exited(&mut guard);
        let running = guard
            .running
            .as_ref()
            .ok_or(HostControlError::EngineNotRunning)?;
        let spki = if running.ready.spki_sha256.trim().is_empty() {
            None
        } else {
            Some(running.ready.spki_sha256.clone())
        };
        Ok((running.api.clone(), spki))
    }

    fn resolved_binary_path(&self) -> Option<PathBuf> {
        self.config
            .binary_path
            .clone()
            .filter(|p| p.is_file())
            .or_else(|| discover_engine_binary(None))
    }

    fn reap_if_exited(guard: &mut EngineManagerState) -> bool {
        let dead = guard
            .running
            .as_mut()
            .is_some_and(|running| !running.process.is_alive());
        if dead {
            if let Some(old) = guard.running.take() {
                tracing::warn!(
                    pid = old.pid,
                    uptime_secs = old.started_at.elapsed().as_secs(),
                    "Supervised linkpulse-engine.exe exited unexpectedly"
                );
                if let Some(task) = old.log_drain_task {
                    task.abort();
                }
            }
            return true;
        }
        false
    }

    /// Stops any running engine without holding `self.state` across async I/O or process waits.
    /// Caller MUST hold `self.lifecycle_lock`.
    async fn stop_engine_serialized(&self) {
        let running_opt = {
            let mut guard = self.lock_state();
            let running = guard.running.take();
            if running.is_some() {
                guard.transitioning = Some(LifecycleTransition::Stopping);
            }
            running
        };

        if let Some(running) = running_opt {
            Self::stop_running_engine_detached(running).await;
        }

        let mut guard = self.lock_state();
        if guard.transitioning == Some(LifecycleTransition::Stopping) {
            guard.transitioning = None;
        }
    }

    async fn stop_running_engine_detached(mut running: RunningEngine) {
        tracing::info!(
            pid = running.pid,
            "Stopping linkpulse-engine.exe (disconnecting active sessions first)"
        );

        // 1. Hard constraint: disconnect every active session before shutting down.
        if let Err(err) = running.api.disconnect_client(None).await {
            tracing::debug!(error = %err, "disconnect_client(None) before quit returned error");
        }

        // 2. Request graceful quit via loopback Bearer API.
        if let Err(err) = running.api.quit().await {
            tracing::debug!(error = %err, "/api/quit returned error");
        }

        // 3. Wait briefly for clean exit, then force terminate & reap so zero processes leak.
        running.process.wait_or_kill(Duration::from_secs(3)).await;

        if let Some(task) = running.log_drain_task {
            task.abort();
        }
    }

    /// Starts the engine if `allow_remote == true` and no live engine is running, WITHOUT holding
    /// `self.state` during console-session polling or process startup / handshake waits.
    /// Caller MUST hold `self.lifecycle_lock`.
    async fn ensure_started_serialized(
        &self,
        preferred_session_id: Option<u32>,
    ) -> Result<(), HostControlError> {
        {
            let mut guard = self.lock_state();
            Self::reap_if_exited(&mut guard);
            if !guard.allow_remote || self.is_external_shutdown_requested() {
                return Ok(());
            }
            if guard.running.is_some() {
                return Ok(());
            }
            guard.transitioning = Some(LifecycleTransition::Starting);
        }

        let start_res = self.spawn_engine_detached(preferred_session_id).await;

        match start_res {
            Ok(running) => {
                // Re-check whether allow_remote was turned off or service stopped concurrently.
                let still_allowed = {
                    let mut guard = self.lock_state();
                    guard.transitioning = None;
                    if guard.allow_remote && !self.is_external_shutdown_requested() {
                        guard.sticky_degradation = None;
                        guard.running = Some(running);
                        return Ok(());
                    }
                    false
                };
                if !still_allowed {
                    tracing::info!(
                        "allow_remote became false while engine was starting; tearing down newly spawned engine"
                    );
                    Self::stop_running_engine_detached(running).await;
                }
                Ok(())
            }
            Err(EngineSpawnFailure::UpgradeRequired(reason)) => {
                {
                    let mut guard = self.lock_state();
                    if guard.transitioning == Some(LifecycleTransition::Starting) {
                        guard.transitioning = None;
                    }
                    guard.sticky_degradation =
                        Some(StickyDegradation::EngineUpgradeRequired(reason.clone()));
                }
                Err(HostControlError::Unavailable(format!(
                    "内置串流引擎不支持安全令牌通道（stdin / {ENV_CORE_TOKEN_FILE}），拒绝启动并要求升级引擎 (EngineUpgradeRequired): {reason}"
                )))
            }
            Err(EngineSpawnFailure::Fatal(err)) => {
                let mut guard = self.lock_state();
                if guard.transitioning == Some(LifecycleTransition::Starting) {
                    guard.transitioning = None;
                }
                Err(err)
            }
        }
    }

    async fn spawn_engine_detached(
        &self,
        preferred_session_id: Option<u32>,
    ) -> Result<RunningEngine, EngineSpawnFailure> {
        let binary_path = self.resolved_binary_path().ok_or_else(|| {
            EngineSpawnFailure::Fatal(HostControlError::Unavailable(
                "未找到去壳串流引擎 linkpulse-engine.exe，请使用瞬连 Windows 一体化安装包部署"
                    .to_string(),
            ))
        })?;

        let _ = fs::create_dir_all(&self.config.data_dir);
        let _ = fs::create_dir_all(&self.config.log_dir);

        if let Err(err) = ensure_managed_sunshine_conf(&self.config.data_dir) {
            tracing::warn!(
                error = %err,
                data_dir = %self.config.data_dir.display(),
                "Failed to write managed sunshine.conf defaults before starting engine"
            );
        }

        let token = generate_core_token();
        let log_path = self.config.log_dir.join(ENGINE_LOG_FILENAME);

        #[cfg(target_os = "windows")]
        if self.config.run_in_session_0_service {
            let cancel_rx = self.build_wait_cancel_rx();
            // HARD RULE: NEVER fall back to `spawn_engine_direct` inside Session 0 — launching a
            // graphics capture engine in Session 0 guarantees DXGI Desktop Duplication black screen.
            match spawn_engine_session_0(
                &binary_path,
                &self.config.data_dir,
                &token,
                log_path.clone(),
                self.config.ready_timeout,
                preferred_session_id,
                self.config.console_session_wait_timeout,
                self.config.console_session_poll_interval,
                cancel_rx,
                Arc::clone(&self.session_wake),
                false,
            )
            .await
            {
                Ok(running) => return Ok(running),
                Err(EngineSpawnFailure::UpgradeRequired(reason)) => {
                    #[cfg(debug_assertions)]
                    if allow_legacy_env_token_fallback() {
                        tracing::warn!(
                            reason = %reason,
                            "DEBUG-ONLY ESCAPE HATCH: retrying Session 0 engine launch once with legacy LINKPULSE_CORE_TOKEN env"
                        );
                        let retry_token = generate_core_token();
                        let retry_cancel = self.build_wait_cancel_rx();
                        return spawn_engine_session_0(
                            &binary_path,
                            &self.config.data_dir,
                            &retry_token,
                            log_path,
                            self.config.ready_timeout,
                            preferred_session_id,
                            self.config.console_session_wait_timeout,
                            self.config.console_session_poll_interval,
                            retry_cancel,
                            Arc::clone(&self.session_wake),
                            true,
                        )
                        .await;
                    }
                    return Err(EngineSpawnFailure::UpgradeRequired(reason));
                }
                Err(EngineSpawnFailure::Fatal(err)) => {
                    return Err(EngineSpawnFailure::Fatal(HostControlError::Unavailable(
                        format!("在活跃控制台会话启动串流引擎失败（禁止回退到 Session 0）: {err}"),
                    )));
                }
            }
        }

        let _ = preferred_session_id;
        match spawn_engine_direct(
            &binary_path,
            &self.config.data_dir,
            &token,
            log_path.clone(),
            self.config.ready_timeout,
            false,
        )
        .await
        {
            Ok(running) => Ok(running),
            Err(EngineSpawnFailure::UpgradeRequired(reason)) => {
                #[cfg(debug_assertions)]
                if allow_legacy_env_token_fallback() {
                    tracing::warn!(
                        reason = %reason,
                        "DEBUG-ONLY ESCAPE HATCH: retrying direct engine launch once with legacy LINKPULSE_CORE_TOKEN env"
                    );
                    let retry_token = generate_core_token();
                    return spawn_engine_direct(
                        &binary_path,
                        &self.config.data_dir,
                        &retry_token,
                        log_path,
                        self.config.ready_timeout,
                        true,
                    )
                    .await;
                }
                Err(EngineSpawnFailure::UpgradeRequired(reason))
            }
            Err(EngineSpawnFailure::Fatal(err)) => Err(EngineSpawnFailure::Fatal(err)),
        }
    }

    async fn assemble_status(
        &self,
        allow_remote: bool,
        ready_opt: Option<ParsedEngineReady>,
        api_opt: Option<CoreLoopbackClient>,
        transitioning: Option<LifecycleTransition>,
        sticky_degradation: Option<StickyDegradation>,
        binary_exists: bool,
    ) -> HostRuntimeStatus {
        let sudovda = detect_sudovda_driver();
        let engine_running = ready_opt.is_some();
        let engine_installed = binary_exists || engine_running;

        let api_status = match api_opt {
            Some(api) => api.get_status().await.ok(),
            None => None,
        };

        let vdisplay_ready =
            sudovda.installed || api_status.as_ref().is_some_and(|s| s.vdisplay_ready);
        let virtual_display = if vdisplay_ready {
            linkpulse_proto::VirtualDisplayCapability::Ready
        } else {
            linkpulse_proto::VirtualDisplayCapability::DriverMissing
        };

        let mut codecs = Vec::new();
        if let Some(ref st) = api_status {
            if st.encoders.hevc {
                codecs.push(VideoCodec::Hevc);
            }
            if st.encoders.av1 {
                codecs.push(VideoCodec::Av1);
            }
            if st.encoders.h264 || codecs.is_empty() {
                codecs.push(VideoCodec::H264);
            }
        } else {
            codecs.push(VideoCodec::Hevc);
            codecs.push(VideoCodec::H264);
        }

        let stream_http_port = api_status
            .as_ref()
            .and_then(|s| s.http_port)
            .or_else(|| ready_opt.as_ref().map(|r| r.http_port))
            .unwrap_or(DEFAULT_LINKPULSE_HTTP_PORT);
        let stream_https_port = api_status
            .as_ref()
            .and_then(|s| s.https_port)
            .or_else(|| ready_opt.as_ref().map(|r| r.https_port))
            .unwrap_or(DEFAULT_LINKPULSE_HTTPS_PORT);
        let rtsp_port = api_status
            .as_ref()
            .and_then(|s| s.rtsp_port)
            .unwrap_or(DEFAULT_LINKPULSE_RTSP_PORT);

        let host_spki_sha256 = api_status
            .as_ref()
            .and_then(|s| s.spki_sha256.clone())
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                ready_opt
                    .as_ref()
                    .map(|r| r.spki_sha256.clone())
                    .filter(|s| !s.trim().is_empty())
            });

        let active_sessions = api_status.as_ref().map(|s| s.active_sessions).unwrap_or(0);

        let support_level = if cfg!(target_os = "windows") || engine_running {
            HostSupportLevel::FullHost
        } else {
            HostSupportLevel::ControllerOnlyFallback
        };

        let (degradation, sticky_reason) = if !engine_running {
            match sticky_degradation {
                Some(StickyDegradation::EngineIsolatedAfterRevokeFailure(reason)) => (
                    Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure),
                    Some(reason),
                ),
                Some(StickyDegradation::EngineUpgradeRequired(reason)) => (
                    Some(HostDegradationCode::EngineUpgradeRequired),
                    Some(reason),
                ),
                None if !engine_installed => (Some(HostDegradationCode::EngineMissing), None),
                None => (Some(HostDegradationCode::EngineNotRunning), None),
            }
        } else if !vdisplay_ready {
            (Some(HostDegradationCode::VirtualDisplayDriverMissing), None)
        } else {
            (None, None)
        };

        let summary = match (degradation, transitioning) {
            (Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure), _) => format!(
                "因客户端撤权失败已触发 Fail-Closed 隔离，串流引擎已强制停止（{}）",
                sticky_reason.as_deref().unwrap_or("请排查后重新开启远程控制")
            ),
            (Some(HostDegradationCode::EngineUpgradeRequired), _) => format!(
                "内置串流引擎不支持安全令牌通道，请升级引擎版本后重试（{}）",
                sticky_reason.as_deref().unwrap_or("缺少 stdin / LINKPULSE_CORE_TOKEN_FILE 支持")
            ),
            (Some(HostDegradationCode::EngineNotRunning), Some(LifecycleTransition::Starting)) => {
                "正在活跃控制台会话中启动内置串流引擎...".to_string()
            }
            (_, Some(LifecycleTransition::Stopping)) => {
                "正在断开活动会话并停止内置串流引擎...".to_string()
            }
            (None, _) => {
                let gpu = api_status
                    .as_ref()
                    .and_then(|s| s.gpu_adapter.as_deref())
                    .unwrap_or("硬件编码器");
                format!("瞬连被控服务已就绪 ({gpu} · SudoVDA 虚拟屏可用)")
            }
            (Some(HostDegradationCode::EngineMissing), _) => {
                "未检测到内置串流引擎，请使用瞬连 Windows 安装包修复安装".to_string()
            }
            (Some(HostDegradationCode::EngineNotRunning), _) => {
                if allow_remote {
                    "内置串流引擎尚未启动（等待活跃控制台会话或自动拉起中）".to_string()
                } else {
                    "已关闭「允许本机被远程」，串流引擎已完全停止".to_string()
                }
            }
            (Some(HostDegradationCode::VirtualDisplayDriverMissing), _) => {
                "瞬连被控服务已就绪（SudoVDA 虚拟屏未就绪，将使用物理显示器）".to_string()
            }
            (Some(_), _) => "瞬连被控服务处于降级状态".to_string(),
        };

        let capabilities = HostCapabilities {
            contract_version: HOST_CONTRACT_VERSION,
            support_level,
            virtual_display,
            audio_capture: AudioCaptureMode::WasapiLoopback,
            codecs,
            supports_hevc_10bit: api_status
                .as_ref()
                .is_some_and(|s| s.encoders.hevc_10bit),
            supports_av1: api_status.as_ref().is_some_and(|s| s.encoders.av1),
            supports_yuv444: api_status.as_ref().is_some_and(|s| s.encoders.yuv444),
            supports_sas: cfg!(target_os = "windows") || engine_running,
            supports_per_client_virtual_display: vdisplay_ready,
            max_width: api_status.as_ref().and_then(|s| s.max_width).unwrap_or(3840),
            max_height: api_status
                .as_ref()
                .and_then(|s| s.max_height)
                .unwrap_or(2160),
            max_fps: api_status.as_ref().and_then(|s| s.max_fps).unwrap_or(120),
            stream_http_port,
            stream_https_port,
            lan_ctrl_port: DEFAULT_LINKPULSE_LAN_CTRL_PORT,
            rtsp_port,
            gpu_adapter: api_status.and_then(|s| s.gpu_adapter),
            media_spki_sha256: host_spki_sha256.clone(),
            tools: Default::default(),
        };

        HostRuntimeStatus {
            contract_version: HOST_CONTRACT_VERSION,
            support_level,
            allow_remote,
            engine_installed,
            engine_running,
            view_only_enforced: false,
            low_power_mode_enabled: false,
            active_sessions,
            host_spki_sha256,
            degradation,
            missing_permissions: Vec::new(),
            capabilities,
            summary,
            updated_at: Utc::now(),
        }
    }
}

enum EngineSpawnFailure {
    UpgradeRequired(String),
    Fatal(HostControlError),
}

async fn spawn_engine_direct(
    binary_path: &Path,
    data_dir: &Path,
    token: &str,
    log_path: PathBuf,
    ready_timeout: Duration,
    legacy_env_token: bool,
) -> Result<RunningEngine, EngineSpawnFailure> {
    let mut token_file =
        EphemeralCoreTokenFile::create(data_dir, token).map_err(EngineSpawnFailure::Fatal)?;

    let mut cmd = tokio::process::Command::new(binary_path);
    if let Some(parent) = binary_path.parent() {
        if !parent.as_os_str().is_empty() {
            cmd.current_dir(parent);
        }
    }
    // Always strip LINKPULSE_CORE_TOKEN from child environment first so parent env never leaks.
    cmd.env_remove(ENV_CORE_TOKEN)
        .env(ENV_CORE_TOKEN_FILE, token_file.path())
        .env(ENV_PARENT_PID, std::process::id().to_string())
        .env(ENV_ENGINE_DATA_DIR, data_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(debug_assertions)]
    if legacy_env_token {
        cmd.env(ENV_CORE_TOKEN, token);
    }
    #[cfg(not(debug_assertions))]
    let _ = legacy_env_token;

    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(|err| {
        token_file.cleanup();
        EngineSpawnFailure::Fatal(HostControlError::Internal(format!(
            "启动串流引擎失败 ({}): {err}",
            binary_path.display()
        )))
    })?;
    let spawned_pid = child.id().unwrap_or(0);

    // Deliver the core Bearer token over the private stdin pipe and retain the handle open
    // as a kernel-guaranteed parent-death keepalive channel.
    let mut stdin_keepalive = child.stdin.take();
    if let Some(stdin) = stdin_keepalive.as_mut() {
        let line = format_stdin_token_line(token);
        if let Err(err) = stdin.write_all(line.as_bytes()).await {
            tracing::debug!(error = %err, "Writing core token to direct engine stdin pipe failed");
        } else {
            let _ = stdin.flush().await;
        }
    }

    let stdout = child.stdout.take().ok_or_else(|| {
        token_file.cleanup();
        EngineSpawnFailure::Fatal(HostControlError::Internal(
            "无法捕获串流引擎 stdout 管道".to_string(),
        ))
    })?;
    let stderr = child.stderr.take();

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<ParsedEngineReady>();
    let log_path_err = log_path.clone();

    if let Some(stderr_pipe) = stderr {
        tokio::spawn(async move {
            let mut reader = BufReader::new(stderr_pipe).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                append_rotating_log(&log_path_err, "[stderr]", &line);
            }
        });
    }

    let drain_task = tokio::spawn(async move {
        let mut ready_tx = Some(ready_tx);
        let mut reader = BufReader::new(stdout).lines();
        while let Ok(Some(line)) = reader.next_line().await {
            append_rotating_log(&log_path, "[stdout]", &line);
            if let Some(parsed) = parse_engine_ready_line(&line) {
                if let Some(tx) = ready_tx.take() {
                    let _ = tx.send(parsed);
                }
            }
        }
    });

    let ready_wait = tokio::time::timeout(ready_timeout, ready_rx).await;
    // Wipe and unlink ephemeral strict-ACL token file immediately after handshake completes or fails.
    token_file.cleanup();

    let ready = match ready_wait {
        Ok(Ok(ready)) => ready,
        Ok(Err(_)) => {
            drop(stdin_keepalive);
            let _ = child.start_kill();
            let _ = child.wait().await;
            drain_task.abort();
            let msg = "串流引擎在输出 LINKPULSE_CORE_READY 之前退出（未接受 stdin / LINKPULSE_CORE_TOKEN_FILE 安全通道）".to_string();
            if !legacy_env_token {
                return Err(EngineSpawnFailure::UpgradeRequired(msg));
            }
            return Err(EngineSpawnFailure::Fatal(HostControlError::Unavailable(msg)));
        }
        Err(_) => {
            drop(stdin_keepalive);
            let _ = child.start_kill();
            let _ = child.wait().await;
            drain_task.abort();
            return Err(EngineSpawnFailure::Fatal(HostControlError::Unavailable(
                format!(
                    "等待串流引擎 LINKPULSE_CORE_READY 超时 ({}s)",
                    ready_timeout.as_secs()
                ),
            )));
        }
    };

    let api = CoreLoopbackClient::new(ready.base_url(), token)
        .map_err(|err| EngineSpawnFailure::Fatal(HostControlError::Internal(err.to_string())))?;

    // Verify in hardened mode that the running engine accepted our stdin / token-file secret
    // (an outdated binary that ignored both channels will reject `/api/status` with 401/403).
    if !legacy_env_token {
        if let Err(WinHostError::ApolloAuthFailed(reason)) = api.get_status().await {
            drop(stdin_keepalive);
            let _ = child.start_kill();
            let _ = child.wait().await;
            drain_task.abort();
            return Err(EngineSpawnFailure::UpgradeRequired(format!(
                "引擎回环 API 拒绝安全通道令牌 ({reason})"
            )));
        }
    }

    Ok(RunningEngine {
        pid: if ready.pid != 0 {
            ready.pid
        } else {
            spawned_pid
        },
        console_session_id: None,
        ready,
        api,
        process: ManagedProcess::TokioChild {
            child,
            _stdin_keepalive: stdin_keepalive,
        },
        log_drain_task: Some(drain_task),
        started_at: Instant::now(),
    })
}

#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
async fn spawn_engine_session_0(
    binary_path: &Path,
    data_dir: &Path,
    token: &str,
    log_path: PathBuf,
    ready_timeout: Duration,
    preferred_session_id: Option<u32>,
    console_wait_timeout: Duration,
    console_poll_interval: Duration,
    shutdown_rx: watch::Receiver<bool>,
    session_wake: Arc<Notify>,
    legacy_env_token: bool,
) -> Result<RunningEngine, EngineSpawnFailure> {
    use windows::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;

    let session_id = if let Some(sid) =
        preferred_session_id.filter(|&s| is_valid_console_session_id(s))
    {
        sid
    } else {
        wait_for_active_console_session(
            || unsafe { WTSGetActiveConsoleSessionId() },
            console_poll_interval,
            console_wait_timeout,
            Some(shutdown_rx),
            Some(session_wake),
        )
        .await
        .map_err(|err| EngineSpawnFailure::Fatal(HostControlError::Unavailable(err.to_string())))?
    };

    let mut token_file =
        EphemeralCoreTokenFile::create(data_dir, token).map_err(EngineSpawnFailure::Fatal)?;

    let (pid, process_handle, job_handle, stdin_keepalive, stdout_file) =
        spawn_engine_session_0_handles(
            binary_path,
            data_dir,
            token_file.path(),
            token,
            session_id,
            legacy_env_token,
        )
        .map_err(|err| {
            token_file.cleanup();
            EngineSpawnFailure::Fatal(HostControlError::Unavailable(err.to_string()))
        })?;

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<ParsedEngineReady>();
    let drain_task = tokio::task::spawn_blocking(move || {
        use std::io::BufRead as _;

        let mut ready_tx = Some(ready_tx);
        let reader = std::io::BufReader::new(stdout_file);
        for line_res in reader.lines() {
            match line_res {
                Ok(line) => {
                    append_rotating_log(&log_path, "[engine]", &line);
                    if let Some(parsed) = parse_engine_ready_line(&line) {
                        if let Some(tx) = ready_tx.take() {
                            let _ = tx.send(parsed);
                        }
                    }
                }
                Err(_) => break,
            }
        }
    });

    let mut process = ManagedProcess::WinSession0 {
        process_handle,
        job_handle,
        _stdin_keepalive: stdin_keepalive,
    };

    let ready_wait = tokio::time::timeout(ready_timeout, ready_rx).await;
    token_file.cleanup();

    let ready = match ready_wait {
        Ok(Ok(ready)) => ready,
        Ok(Err(_)) => {
            process.wait_or_kill(Duration::from_millis(500)).await;
            drain_task.abort();
            let msg = "Session 0 串流引擎在输出 LINKPULSE_CORE_READY 前退出（未接受 stdin / LINKPULSE_CORE_TOKEN_FILE 安全通道）".to_string();
            if !legacy_env_token {
                return Err(EngineSpawnFailure::UpgradeRequired(msg));
            }
            return Err(EngineSpawnFailure::Fatal(HostControlError::Unavailable(msg)));
        }
        Err(_) => {
            process.wait_or_kill(Duration::from_millis(500)).await;
            drain_task.abort();
            return Err(EngineSpawnFailure::Fatal(HostControlError::Unavailable(
                format!(
                    "等待 Session 0 串流引擎 LINKPULSE_CORE_READY 超时 ({}s)",
                    ready_timeout.as_secs()
                ),
            )));
        }
    };

    let api = CoreLoopbackClient::new(ready.base_url(), token)
        .map_err(|err| EngineSpawnFailure::Fatal(HostControlError::Internal(err.to_string())))?;

    if !legacy_env_token {
        if let Err(WinHostError::ApolloAuthFailed(reason)) = api.get_status().await {
            process.wait_or_kill(Duration::from_millis(500)).await;
            drain_task.abort();
            return Err(EngineSpawnFailure::UpgradeRequired(format!(
                "Session 0 引擎回环 API 拒绝安全通道令牌 ({reason})"
            )));
        }
    }

    Ok(RunningEngine {
        pid: if ready.pid != 0 { ready.pid } else { pid },
        console_session_id: Some(session_id),
        ready,
        api,
        process,
        log_drain_task: Some(drain_task),
        started_at: Instant::now(),
    })
}

#[cfg(target_os = "windows")]
fn spawn_engine_session_0_handles(
    binary_path: &Path,
    data_dir: &Path,
    token_file_path: &Path,
    token: &str,
    session_id: u32,
    legacy_env_token: bool,
) -> Result<(u32, OwnedWinHandle, OwnedWinHandle, OwnedWinHandle, std::fs::File), WinHostError> {
    use std::ffi::c_void;
    use std::os::windows::io::FromRawHandle;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        SetHandleInformation, HANDLE, HANDLE_FLAGS, HANDLE_FLAG_INHERIT, TRUE,
    };
    use windows::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId,
        SECURITY_ATTRIBUTES, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ALL_ACCESS,
        TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
    };
    use windows::Win32::Storage::FileSystem::WriteFile;
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows::Win32::System::Pipes::CreatePipe;
    use windows::Win32::System::Threading::{
        CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, ResumeThread, TerminateProcess,
        CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, PROCESS_INFORMATION,
        STARTF_USESTDHANDLES, STARTUPINFOW,
    };

    if !is_valid_console_session_id(session_id) {
        return Err(WinHostError::ServiceError(format!(
            "拒绝在无效或 Session 0 会话中启动图形串流引擎 (session_id=0x{session_id:08x})"
        )));
    }

    let mut self_token = HANDLE::default();
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_QUERY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            &mut self_token,
        )
    }
    .map_err(|err| WinHostError::ServiceError(format!("OpenProcessToken failed: {err}")))?;
    let self_token_guard = OwnedWinHandle(self_token);

    let mut primary_token = HANDLE::default();
    unsafe {
        DuplicateTokenEx(
            self_token_guard.0,
            TOKEN_ALL_ACCESS,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_token,
        )
    }
    .map_err(|err| WinHostError::ServiceError(format!("DuplicateTokenEx failed: {err}")))?;
    let primary_token_guard = OwnedWinHandle(primary_token);

    unsafe {
        SetTokenInformation(
            primary_token_guard.0,
            TokenSessionId,
            &session_id as *const u32 as *const c_void,
            std::mem::size_of::<u32>() as u32,
        )
    }
    .map_err(|err| {
        WinHostError::ServiceError(format!(
            "SetTokenInformation(TokenSessionId={session_id}) failed: {err}"
        ))
    })?;

    let pipe_sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: TRUE,
    };
    let mut stdout_read = HANDLE::default();
    let mut stdout_write = HANDLE::default();
    unsafe { CreatePipe(&mut stdout_read, &mut stdout_write, Some(&pipe_sa), 0) }
        .map_err(|err| WinHostError::ServiceError(format!("CreatePipe(stdout) failed: {err}")))?;
    let stdout_read_guard = OwnedWinHandle(stdout_read);
    let stdout_write_guard = OwnedWinHandle(stdout_write);

    unsafe {
        SetHandleInformation(
            stdout_read_guard.0,
            HANDLE_FLAG_INHERIT.0,
            HANDLE_FLAGS(0),
        )
    }
    .map_err(|err| {
        WinHostError::ServiceError(format!("SetHandleInformation(stdout_read) failed: {err}"))
    })?;

    let mut stdin_read = HANDLE::default();
    let mut stdin_write = HANDLE::default();
    unsafe { CreatePipe(&mut stdin_read, &mut stdin_write, Some(&pipe_sa), 0) }
        .map_err(|err| WinHostError::ServiceError(format!("CreatePipe(stdin) failed: {err}")))?;
    let stdin_read_guard = OwnedWinHandle(stdin_read);
    let stdin_write_guard = OwnedWinHandle(stdin_write);

    unsafe {
        SetHandleInformation(
            stdin_write_guard.0,
            HANDLE_FLAG_INHERIT.0,
            HANDLE_FLAGS(0),
        )
    }
    .map_err(|err| {
        WinHostError::ServiceError(format!("SetHandleInformation(stdin_write) failed: {err}"))
    })?;

    let job_raw = unsafe { CreateJobObjectW(None, PCWSTR::null()) }
        .map_err(|err| WinHostError::ServiceError(format!("CreateJobObjectW failed: {err}")))?;
    let job_guard = OwnedWinHandle(job_raw);

    let mut job_limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    job_limits.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    unsafe {
        SetInformationJobObject(
            job_guard.0,
            JobObjectExtendedLimitInformation,
            &job_limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION as *const c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    }
    .map_err(|err| WinHostError::ServiceError(format!("SetInformationJobObject failed: {err}")))?;

    let mut desktop_wide = encode_wide_null("winsta0\\default");
    let app_wide = encode_wide_null(&binary_path.to_string_lossy());
    let mut cmd_wide = encode_wide_null(&format!("\"{}\"", binary_path.display()));
    let working_dir = binary_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let cwd_wide = encode_wide_null(&working_dir.to_string_lossy());

    // Build hardened child environment block: ALWAYS strips LINKPULSE_CORE_TOKEN and passes
    // LINKPULSE_CORE_TOKEN_FILE + LINKPULSE_PARENT_PID + LINKPULSE_ENGINE_DATA_DIR.
    let env_block = {
        #[cfg(debug_assertions)]
        if legacy_env_token {
            let data_dir_str = data_dir.to_string_lossy().to_string();
            let token_file_str = token_file_path.to_string_lossy().to_string();
            let parent_pid_str = std::process::id().to_string();
            build_unicode_environment_block_with_removals(
                &[
                    (ENV_CORE_TOKEN, token),
                    (ENV_CORE_TOKEN_FILE, &token_file_str),
                    (ENV_PARENT_PID, &parent_pid_str),
                    (ENV_ENGINE_DATA_DIR, &data_dir_str),
                ],
                &[],
            )
        } else {
            build_engine_child_environment_block(data_dir, token_file_path, std::process::id())
        }
        #[cfg(not(debug_assertions))]
        {
            let _ = legacy_env_token;
            build_engine_child_environment_block(data_dir, token_file_path, std::process::id())
        }
    };

    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    si.lpDesktop = PWSTR(desktop_wide.as_mut_ptr());
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = stdin_read_guard.0;
    si.hStdOutput = stdout_write_guard.0;
    si.hStdError = stdout_write_guard.0;

    let mut pi = PROCESS_INFORMATION::default();
    unsafe {
        CreateProcessAsUserW(
            Some(primary_token_guard.0),
            PCWSTR(app_wide.as_ptr()),
            Some(PWSTR(cmd_wide.as_mut_ptr())),
            None,
            None,
            true,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
            Some(env_block.as_ptr() as *const c_void),
            PCWSTR(cwd_wide.as_ptr()),
            &si,
            &mut pi,
        )
    }
    .map_err(|err| WinHostError::ServiceError(format!("CreateProcessAsUserW failed: {err}")))?;

    let proc_guard = OwnedWinHandle(pi.hProcess);
    let thread_guard = OwnedWinHandle(pi.hThread);

    if let Err(err) = unsafe { AssignProcessToJobObject(job_guard.0, proc_guard.0) } {
        unsafe {
            let _ = TerminateProcess(proc_guard.0, 1);
        }
        return Err(WinHostError::ServiceError(format!(
            "AssignProcessToJobObject failed: {err}"
        )));
    }

    // Write the per-launch core Bearer token to the child's private stdin pipe before resuming
    // (a ~86-byte line fits cleanly in the OS pipe buffer without blocking).
    let stdin_line = format_stdin_token_line(token);
    let mut written: u32 = 0;
    if let Err(err) = unsafe {
        WriteFile(
            stdin_write_guard.0,
            Some(stdin_line.as_bytes()),
            Some(&mut written),
            None,
        )
    } {
        tracing::warn!(error = %err, "WriteFile(stdin token) failed for Session 0 engine");
    }

    unsafe {
        ResumeThread(thread_guard.0);
    }
    drop(thread_guard);
    drop(stdout_write_guard);
    drop(stdin_read_guard);

    let stdout_file = unsafe { std::fs::File::from_raw_handle(stdout_read_guard.into_raw().0) };
    Ok((
        pi.dwProcessId,
        proc_guard,
        job_guard,
        stdin_write_guard,
        stdout_file,
    ))
}

/// Builds a Windows UTF-16 double-NUL-terminated environment block merging current process
/// environment variables with `overrides` while stripping every key listed in `removals`
/// (case-insensitively deduplicated and sorted).
pub fn build_unicode_environment_block_with_removals(
    overrides: &[(&str, &str)],
    removals: &[&str],
) -> Vec<u16> {
    let mut vars: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (k, v) in std::env::vars_os() {
        let key = k.to_string_lossy().to_string();
        let val = v.to_string_lossy().to_string();
        if !key.is_empty() && !key.contains('=') {
            vars.insert(key.to_ascii_uppercase(), (key, val));
        }
    }
    for &rm in removals {
        if !rm.is_empty() {
            vars.remove(&rm.to_ascii_uppercase());
        }
    }
    for &(k, v) in overrides {
        if !k.is_empty() && !k.contains('=') {
            vars.insert(k.to_ascii_uppercase(), (k.to_string(), v.to_string()));
        }
    }

    let mut block = Vec::new();
    for (_, (k, v)) in vars {
        block.extend(k.encode_utf16());
        block.push('=' as u16);
        block.extend(v.encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

/// Builds the hardened Session 0 child process environment block for `linkpulse-engine.exe`:
/// unconditionally removes `LINKPULSE_CORE_TOKEN` and injects `LINKPULSE_CORE_TOKEN_FILE`,
/// `LINKPULSE_PARENT_PID`, and `LINKPULSE_ENGINE_DATA_DIR`.
pub fn build_engine_child_environment_block(
    data_dir: &Path,
    token_file_path: &Path,
    parent_pid: u32,
) -> Vec<u16> {
    let data_dir_str = data_dir.to_string_lossy().to_string();
    let token_file_str = token_file_path.to_string_lossy().to_string();
    let parent_pid_str = parent_pid.to_string();
    build_unicode_environment_block_with_removals(
        &[
            (ENV_CORE_TOKEN_FILE, &token_file_str),
            (ENV_PARENT_PID, &parent_pid_str),
            (ENV_ENGINE_DATA_DIR, &data_dir_str),
        ],
        &[ENV_CORE_TOKEN],
    )
}

/// Builds a Windows UTF-16 double-NUL-terminated environment block merging current process
/// environment variables with `overrides` (case-insensitively deduplicated and sorted).
pub fn build_unicode_environment_block(overrides: &[(&str, &str)]) -> Vec<u16> {
    build_unicode_environment_block_with_removals(overrides, &[])
}

#[cfg(target_os = "windows")]
fn encode_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn append_rotating_log(log_path: &Path, tag: &str, line: &str) {
    if let Some(parent) = log_path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    if let Ok(meta) = fs::metadata(log_path) {
        if meta.len() >= ENGINE_LOG_MAX_BYTES {
            let rotated = log_path.with_extension("log.1");
            let _ = fs::remove_file(&rotated);
            let _ = fs::rename(log_path, &rotated);
        }
    }
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
        let ts = Utc::now().to_rfc3339();
        let _ = writeln!(file, "{ts} {tag} {line}");
    }
}

fn normalize_client_name(name: &str) -> &str {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        DEFAULT_CLIENT_NAME
    } else {
        trimmed
    }
}

/// Strictly parses the JSON payload returned by `GET /api/clients/list`.
///
/// Fail-closed invariants:
/// - Root JSON value MUST be an object and MUST NOT report `"status": false` (or non-bool status).
/// - Root MUST contain an explicit `"named_certs"` JSON array (never silently defaulting a missing
///   or non-array field to an empty list).
/// - Every element in `"named_certs"` MUST be a JSON object carrying a non-empty string `"uuid"`
///   and an explicit non-negative `u32` integer `"perm"` bitmask (never silently skipping
///   malformed entries or defaulting missing/non-integer `"perm"` to `view_only`).
/// - Optional metadata fields (`name`, `always_use_virtual_display`, `connected`, `spki_sha256`,
///   `paired_at`), when present and non-null, MUST match their expected JSON types.
pub fn parse_clients_list_json(body: &str) -> Result<Vec<PairedEngineClient>, WinHostError> {
    let doc: Value = serde_json::from_str(body).map_err(|err| {
        WinHostError::ApolloApiError(format!("解析 /api/clients/list JSON 失败: {err}"))
    })?;

    let root = doc.as_object().ok_or_else(|| {
        WinHostError::ApolloApiError(format!(
            "引擎 /api/clients/list 响应必须是 JSON 对象: {}",
            body.trim()
        ))
    })?;

    if let Some(status_val) = root.get("status") {
        let status_ok = match status_val {
            Value::Bool(b) => Some(*b),
            Value::String(s) if s.trim().eq_ignore_ascii_case("true") => Some(true),
            Value::String(s) if s.trim().eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        };
        match status_ok {
            Some(true) => {}
            Some(false) => {
                let detail = extract_error_detail(&doc, body);
                return Err(WinHostError::ApolloApiError(format!(
                    "引擎 /api/clients/list 返回失败状态: {detail}"
                )));
            }
            None => {
                return Err(WinHostError::ApolloApiError(format!(
                    "引擎 /api/clients/list 响应的 status 字段类型无效: {status_val}"
                )));
            }
        }
    }

    let arr = root
        .get("named_certs")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            WinHostError::ApolloApiError(format!(
                "引擎 /api/clients/list 响应缺少合法的 named_certs 数组: {}",
                body.trim()
            ))
        })?;

    let mut clients = Vec::with_capacity(arr.len());
    let mut seen_uuids = std::collections::HashSet::with_capacity(arr.len());
    for (idx, entry) in arr.iter().enumerate() {
        let obj = entry.as_object().ok_or_else(|| {
            WinHostError::ApolloApiError(format!(
                "引擎 /api/clients/list 的 named_certs[{idx}] 不是 JSON 对象"
            ))
        })?;

        let uuid = obj
            .get("uuid")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WinHostError::ApolloApiError(format!(
                    "引擎 /api/clients/list 的 named_certs[{idx}] 缺少非空字符串 uuid 字段"
                ))
            })?
            .to_string();

        if !seen_uuids.insert(uuid.to_ascii_lowercase()) {
            return Err(WinHostError::ApolloApiError(format!(
                "引擎 /api/clients/list 的 named_certs[{idx}] 存在重复 uuid: {uuid}"
            )));
        }

        let perm_bits = obj
            .get("perm")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| {
                WinHostError::ApolloApiError(format!(
                    "引擎 /api/clients/list 的 named_certs[{idx}] (uuid={uuid}) 缺少合法的 u32 整数 perm 字段"
                ))
            })?;

        let name = match obj.get("name") {
            None | Some(Value::Null) => DEFAULT_CLIENT_NAME.to_string(),
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    DEFAULT_CLIENT_NAME.to_string()
                } else {
                    trimmed.to_string()
                }
            }
            Some(other) => {
                return Err(WinHostError::ApolloApiError(format!(
                    "引擎 /api/clients/list 的 named_certs[{idx}] (uuid={uuid}) name 字段类型无效: {other}"
                )));
            }
        };

        let always_use_virtual_display = match obj.get("always_use_virtual_display") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(other) => {
                return Err(WinHostError::ApolloApiError(format!(
                    "引擎 /api/clients/list 的 named_certs[{idx}] (uuid={uuid}) always_use_virtual_display 字段类型无效: {other}"
                )));
            }
        };

        let connected = match obj.get("connected") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(other) => {
                return Err(WinHostError::ApolloApiError(format!(
                    "引擎 /api/clients/list 的 named_certs[{idx}] (uuid={uuid}) connected 字段类型无效: {other}"
                )));
            }
        };

        let spki_sha256 = match obj.get("spki_sha256") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => {
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            Some(other) => {
                return Err(WinHostError::ApolloApiError(format!(
                    "引擎 /api/clients/list 的 named_certs[{idx}] (uuid={uuid}) spki_sha256 字段类型无效: {other}"
                )));
            }
        };

        let paired_at = match obj.get("paired_at") {
            None | Some(Value::Null) => None,
            Some(Value::String(s)) => DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|dt| dt.with_timezone(&Utc)),
            Some(other) => {
                return Err(WinHostError::ApolloApiError(format!(
                    "引擎 /api/clients/list 的 named_certs[{idx}] (uuid={uuid}) paired_at 字段类型无效: {other}"
                )));
            }
        };

        clients.push(PairedEngineClient {
            uuid,
            name,
            permission: LinkPulsePermission::from_apollo_bits(perm_bits),
            always_use_virtual_display,
            connected,
            spki_sha256,
            paired_at,
        });
    }

    Ok(clients)
}

fn check_bearer_http_status(
    route: &str,
    status: reqwest::StatusCode,
    body: &str,
) -> Result<(), WinHostError> {
    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(WinHostError::ApolloAuthFailed(format!(
            "引擎回环 API {route} Bearer Token 鉴权失败 (HTTP {})",
            status.as_u16()
        )));
    }
    if !status.is_success() {
        return Err(WinHostError::ApolloApiError(format!(
            "引擎回环 API {route} 返回异常状态 HTTP {}: {}",
            status.as_u16(),
            body.trim()
        )));
    }
    Ok(())
}

fn extract_status_bool(doc: &Value) -> Option<bool> {
    match doc {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s.trim().eq_ignore_ascii_case("true") => Some(true),
        Value::String(s) if s.trim().eq_ignore_ascii_case("false") => Some(false),
        Value::Object(map) => map.get("status").and_then(|v| match v {
            Value::Bool(b) => Some(*b),
            Value::String(s) if s.trim().eq_ignore_ascii_case("true") => Some(true),
            Value::String(s) if s.trim().eq_ignore_ascii_case("false") => Some(false),
            _ => None,
        }),
        _ => None,
    }
}

fn extract_error_detail(doc: &Value, raw: &str) -> String {
    doc.as_object()
        .and_then(|m| {
            m.get("error")
                .or_else(|| m.get("message"))
                .and_then(Value::as_str)
        })
        .unwrap_or_else(|| raw.trim())
        .to_string()
}

fn parse_engine_ok_status(route: &str, body: &str) -> Result<(), WinHostError> {
    let trimmed = body.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("true") {
        return Ok(());
    }
    if let Ok(doc) = serde_json::from_str::<Value>(trimmed) {
        if let Some(ok) = extract_status_bool(&doc) {
            if ok {
                return Ok(());
            }
            let detail = extract_error_detail(&doc, trimmed);
            return Err(WinHostError::ApolloPinRejected(format!(
                "引擎 {route} 拒绝请求: {detail}"
            )));
        }
    }
    Err(WinHostError::ApolloApiError(format!(
        "引擎 {route} 返回非预期响应: {trimmed}"
    )))
}

fn map_win_err(err: WinHostError) -> HostControlError {
    match err {
        WinHostError::UnsupportedPlatform => HostControlError::Unsupported,
        WinHostError::ApolloAuthFailed(msg) => HostControlError::PermissionDenied(msg),
        WinHostError::ApolloPinRejected(msg) | WinHostError::Config(msg) => {
            HostControlError::InvalidRequest(msg)
        }
        WinHostError::ApolloBinaryNotFound(msg) => HostControlError::Unavailable(msg),
        other => HostControlError::Internal(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_64_char_hex_256_bit_core_tokens() {
        let t1 = generate_core_token();
        let t2 = generate_core_token();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(t1, t2);
    }

    #[test]
    fn parses_engine_ready_handshake_with_default_and_explicit_schemes() {
        let default_line = r#"LINKPULSE_CORE_READY {"port":54321,"pid":12345,"http_port":48189,"https_port":48184,"spki_sha256":"spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
        let parsed = parse_engine_ready_line(default_line).expect("parse default http scheme");
        assert_eq!(parsed.scheme, "http");
        assert_eq!(parsed.port, 54321);
        assert_eq!(parsed.pid, 12345);
        assert_eq!(parsed.http_port, 48189);
        assert_eq!(parsed.https_port, 48184);
        assert_eq!(parsed.base_url(), "http://127.0.0.1:54321");

        let https_prefixed = r#"[2026-12-26] info: LINKPULSE_CORE_READY {"scheme":"https","port":55555,"pid":999,"http_port":48189,"https_port":48184,"spki_sha256":"spki-1234"}"#;
        let parsed_https = parse_engine_ready_line(https_prefixed).expect("parse https scheme");
        assert_eq!(parsed_https.scheme, "https");
        assert_eq!(parsed_https.base_url(), "https://127.0.0.1:55555");

        assert!(parse_engine_ready_line("LINKPULSE_CORE_READY {\"port\":0,\"pid\":1}").is_none());
        assert!(parse_engine_ready_line("not ready yet").is_none());
    }

    #[test]
    fn builds_double_nul_terminated_unicode_environment_block() {
        let block = build_unicode_environment_block(&[
            (ENV_CORE_TOKEN, "deadbeef"),
            (ENV_ENGINE_DATA_DIR, r"C:\ProgramData\LinkPulse\engine"),
        ]);
        assert!(block.len() >= 2);
        assert_eq!(block[block.len() - 1], 0);
        assert_eq!(block[block.len() - 2], 0);
        let entries: Vec<String> = block
            .split(|&w| w == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect();
        assert!(entries.iter().any(|e| e == "LINKPULSE_CORE_TOKEN=deadbeef"));
        assert!(entries
            .iter()
            .any(|e| e == r"LINKPULSE_ENGINE_DATA_DIR=C:\ProgramData\LinkPulse\engine"));
    }

    #[test]
    fn managed_sunshine_conf_generates_recommended_sudovda_and_encoder_settings() {
        let dir = std::env::temp_dir().join(format!("lp-sunshine-conf-{}", Uuid::new_v4()));
        let conf_path = ensure_managed_sunshine_conf(&dir).expect("generate sunshine.conf");
        assert_eq!(conf_path, dir.join(MANAGED_SUNSHINE_CONF_FILENAME));

        let raw = fs::read_to_string(&conf_path).expect("read sunshine.conf");
        assert!(raw.contains("port = 48189"), "got:\n{raw}");
        assert!(raw.contains("file_state = "), "got:\n{raw}");
        assert!(raw.contains("sunshine_state.json"), "got:\n{raw}");
        assert!(
            raw.contains("isolated_virtual_display_option = enabled"),
            "got:\n{raw}"
        );
        assert!(raw.contains("nvenc_intra_refresh = enabled"), "got:\n{raw}");
        assert!(raw.contains("min_log_level = info"), "got:\n{raw}");
        assert_eq!(
            crate::apollo::parse_sunshine_conf_port(&conf_path),
            Some(DEFAULT_LINKPULSE_HTTP_PORT)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn managed_sunshine_conf_preserves_existing_ports_state_and_is_idempotent() {
        let dir = std::env::temp_dir().join(format!("lp-sunshine-keep-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let conf_path = dir.join(MANAGED_SUNSHINE_CONF_FILENAME);
        fs::write(
            &conf_path,
            "# Custom host settings\nport = 48200\nfile_state = D:\\Custom\\sunshine_state.json\nencoder = nvenc\n",
        )
        .unwrap();

        ensure_managed_sunshine_conf(&dir).expect("merge sunshine.conf");
        let after_first = fs::read_to_string(&conf_path).unwrap();
        assert!(after_first.contains("# Custom host settings"));
        assert!(after_first.contains("port = 48200"));
        assert!(after_first.contains(r"file_state = D:\Custom\sunshine_state.json"));
        assert!(after_first.contains("encoder = nvenc"));
        assert!(after_first.contains("isolated_virtual_display_option = enabled"));
        assert!(after_first.contains("nvenc_intra_refresh = enabled"));
        assert!(after_first.contains("min_log_level = info"));

        // Re-running must be strictly idempotent (zero duplicate entries).
        ensure_managed_sunshine_conf(&dir).expect("idempotent sunshine.conf");
        let after_second = fs::read_to_string(&conf_path).unwrap();
        assert_eq!(after_first, after_second);
        assert_eq!(
            after_second
                .lines()
                .filter(|l| l.starts_with("isolated_virtual_display_option"))
                .count(),
            1
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_session_0_and_invalid_session_ids_and_ignores_non_console_rdp_logon() {
        assert!(!is_valid_console_session_id(0));
        assert!(!is_valid_console_session_id(INVALID_CONSOLE_SESSION_ID));
        assert!(is_valid_console_session_id(1));
        assert!(is_valid_console_session_id(2));

        // Non-console RDP SessionLogon (session 2) while physical console is session 1 -> MUST ignore
        assert!(!should_handle_console_session_event(
            ConsoleSessionEvent::SessionLogon,
            2,
            1
        ));
        // Physical console logon on active console session 1 -> allow
        assert!(should_handle_console_session_event(
            ConsoleSessionEvent::SessionLogon,
            1,
            1
        ));
        // ConsoleConnect matching active console -> allow
        assert!(should_handle_console_session_event(
            ConsoleSessionEvent::ConsoleConnect,
            2,
            2
        ));
        // Unrelated WTS session event -> always ignore
        assert!(!should_handle_console_session_event(
            ConsoleSessionEvent::Other(99),
            1,
            1
        ));
        // Session 0 or detached console -> always ignore
        assert!(!should_handle_console_session_event(
            ConsoleSessionEvent::ConsoleConnect,
            0,
            0
        ));
        assert!(!should_handle_console_session_event(
            ConsoleSessionEvent::SessionLogon,
            1,
            INVALID_CONSOLE_SESSION_ID
        ));
    }

    #[test]
    fn watchdog_exponential_backoff_caps_at_max() {
        let cfg = WatchdogConfig {
            poll_interval: Duration::from_secs(1),
            initial_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(10),
            stable_runtime: Duration::from_secs(15),
        };
        assert_eq!(cfg.backoff_for_failure(0), Duration::ZERO);
        assert_eq!(cfg.backoff_for_failure(1), Duration::from_secs(1));
        assert_eq!(cfg.backoff_for_failure(2), Duration::from_secs(2));
        assert_eq!(cfg.backoff_for_failure(3), Duration::from_secs(4));
        assert_eq!(cfg.backoff_for_failure(4), Duration::from_secs(8));
        assert_eq!(cfg.backoff_for_failure(5), Duration::from_secs(10));
        assert_eq!(cfg.backoff_for_failure(20), Duration::from_secs(10));
    }

    #[tokio::test]
    async fn console_session_poller_waits_past_session_0_and_invalid_id() {
        let (tx, rx) = watch::channel(false);
        let mut seq = [INVALID_CONSOLE_SESSION_ID, 0, 0, 1].into_iter();
        let sid = wait_for_active_console_session(
            || seq.next().unwrap_or(1),
            Duration::from_millis(20),
            Duration::from_secs(2),
            Some(rx.clone()),
            None,
        )
        .await
        .expect("must resolve to session 1 once attached");
        assert_eq!(sid, 1);

        // If console never leaves Session 0, must fail rather than returning 0.
        let err = wait_for_active_console_session(
            || 0,
            Duration::from_millis(20),
            Duration::from_millis(80),
            Some(rx.clone()),
            None,
        )
        .await
        .expect_err("Session 0 must never be accepted");
        assert!(matches!(err, WinHostError::ServiceError(_)));

        // Signaling cancellation/disable immediately aborts polling.
        let _ = tx.send(true);
        let err2 = wait_for_active_console_session(
            || INVALID_CONSOLE_SESSION_ID,
            Duration::from_millis(20),
            Duration::from_secs(5),
            Some(rx),
            None,
        )
        .await
        .expect_err("disabling allow_remote must abort wait immediately");
        assert!(matches!(err2, WinHostError::ServiceError(_)));
    }

    #[tokio::test]
    async fn wait_for_active_console_session_retries_until_valid_session() {
        assert_eq!(CONSOLE_SESSION_RETRY_INTERVAL, Duration::from_secs(3));
        let mut attempts = 0u32;
        let sid = wait_for_active_console_session(
            || {
                attempts += 1;
                if attempts < 3 {
                    INVALID_CONSOLE_SESSION_ID
                } else {
                    1
                }
            },
            Duration::from_millis(10),
            Duration::from_secs(2),
            None,
            None,
        )
        .await
        .expect("console session should become available");
        assert_eq!(sid, 1);
        assert_eq!(attempts, 3);
    }

    #[tokio::test]
    async fn wait_for_active_console_session_aborts_on_shutdown_and_wakes_on_notify() {
        let (tx, rx) = watch::channel(false);
        let waiter = tokio::spawn(wait_for_active_console_session(
            || INVALID_CONSOLE_SESSION_ID,
            Duration::from_secs(30),
            Duration::from_secs(60),
            Some(rx),
            None,
        ));
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = tx.send(true);
        let res = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("waiter must exit quickly on shutdown")
            .unwrap();
        assert!(res.is_err());

        // WTS_CONSOLE_CONNECT wake notify immediately wakes wait before retry interval.
        let notify = Arc::new(Notify::new());
        let notify_bg = Arc::clone(&notify);
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready_bg = Arc::clone(&ready);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            ready_bg.store(true, std::sync::atomic::Ordering::Release);
            notify_bg.notify_one();
        });
        let sid = tokio::time::timeout(
            Duration::from_secs(1),
            wait_for_active_console_session(
                move || {
                    if ready.load(std::sync::atomic::Ordering::Acquire) {
                        2
                    } else {
                        INVALID_CONSOLE_SESSION_ID
                    }
                },
                Duration::from_secs(30),
                Duration::from_secs(60),
                None,
                Some(notify),
            ),
        )
        .await
        .expect("notify must wake waiter immediately")
        .expect("valid session id");
        assert_eq!(sid, 2);
    }

    #[tokio::test]
    async fn wait_for_active_console_session_times_out_when_unavailable() {
        let res = wait_for_active_console_session(
            || INVALID_CONSOLE_SESSION_ID,
            Duration::from_millis(10),
            Duration::from_millis(35),
            None,
            None,
        )
        .await;
        assert!(res.is_err());
    }

    #[test]
    fn watchdog_backoff_escalates_on_failures_and_crash_loops_then_resets() {
        let mut backoff = WatchdogBackoff::new(
            Duration::from_secs(5),
            Duration::from_secs(3),
            Duration::from_secs(30),
            Duration::from_secs(60),
        );
        let t0 = Instant::now();

        // Consecutive start failures back off exponentially: 3s -> 6s -> 12s -> 24s -> 30s (capped).
        assert_eq!(
            backoff.next_delay(&EngineWatchdogAction::RestartFailed("e1".into()), t0),
            Duration::from_secs(3)
        );
        assert_eq!(
            backoff.next_delay(&EngineWatchdogAction::RestartFailed("e2".into()), t0),
            Duration::from_secs(6)
        );
        assert_eq!(
            backoff.next_delay(&EngineWatchdogAction::RestartFailed("e3".into()), t0),
            Duration::from_secs(12)
        );
        assert_eq!(
            backoff.next_delay(&EngineWatchdogAction::RestartFailed("e4".into()), t0),
            Duration::from_secs(24)
        );
        assert_eq!(
            backoff.next_delay(&EngineWatchdogAction::RestartFailed("e5".into()), t0),
            Duration::from_secs(30)
        );

        // First recovery returns to normal poll interval, rapid crash-loop restarts back off.
        assert_eq!(
            backoff.next_delay(&EngineWatchdogAction::Restarted, t0),
            Duration::from_secs(5)
        );
        assert_eq!(
            backoff.next_delay(
                &EngineWatchdogAction::Restarted,
                t0 + Duration::from_secs(5)
            ),
            Duration::from_secs(3)
        );
        assert_eq!(
            backoff.next_delay(
                &EngineWatchdogAction::Restarted,
                t0 + Duration::from_secs(10)
            ),
            Duration::from_secs(6)
        );

        // Staying healthy past stable_window resets rapid-restart counter.
        assert_eq!(
            backoff.next_delay(
                &EngineWatchdogAction::Healthy,
                t0 + Duration::from_secs(80)
            ),
            Duration::from_secs(5)
        );
        assert_eq!(
            backoff.next_delay(
                &EngineWatchdogAction::Restarted,
                t0 + Duration::from_secs(90)
            ),
            Duration::from_secs(5)
        );
    }

    #[tokio::test]
    async fn status_does_not_block_while_lifecycle_lock_is_held() {
        let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
            binary_path: None,
            ..Default::default()
        }));

        // Simulate a long 15-26s start/stop holding lifecycle_lock.
        let _held = manager.lifecycle_lock.lock().await;

        let status = tokio::time::timeout(Duration::from_millis(500), manager.status())
            .await
            .expect("status() must not block while lifecycle_lock is held")
            .expect("status ok");
        assert!(!status.engine_running);
    }

    #[tokio::test]
    async fn watchdog_stops_immediately_on_shutdown_and_disable() {
        let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
            binary_path: None,
            ..Default::default()
        }));
        manager.set_desired_allow_remote(true);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = manager.spawn_watchdog_with_config(
            shutdown_rx,
            WatchdogConfig {
                poll_interval: Duration::from_millis(30),
                initial_backoff: Duration::from_millis(50),
                max_backoff: Duration::from_millis(200),
                stable_runtime: Duration::from_secs(1),
            },
        );

        tokio::time::sleep(Duration::from_millis(70)).await;
        // Turning off allow_remote cancels restarts; then shutdown terminates task promptly.
        manager.set_desired_allow_remote(false);
        let _ = shutdown_tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("watchdog must terminate immediately on shutdown")
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn supervise_once_detects_unexpected_child_exit_and_restarts_engine() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("lp-watchdog-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let script_path = dir.join("fake-engine.sh");
        let launches_file = dir.join("launches.log");
        // Emits LINKPULSE_CORE_READY, logs a line, and exits immediately on first launch
        // (simulating a crash); stays alive briefly on second launch.
        let script = format!(
            "#!/bin/sh\n\
             echo launch >> \"{launches}\"\n\
             count=$(wc -l < \"{launches}\")\n\
             echo 'LINKPULSE_CORE_READY {{\"port\":54321,\"pid\":'$$',\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-test\"}}'\n\
             if [ \"$count\" -eq 1 ]; then\n\
               exit 1\n\
             fi\n\
             sleep 5\n",
            launches = launches_file.display()
        );
        fs::write(&script_path, script).unwrap();
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();

        let mgr = EngineProcessManager::new(EngineProcessConfig {
            binary_path: Some(script_path),
            data_dir: dir.join("engine"),
            log_dir: dir.join("logs"),
            run_in_session_0_service: false,
            ready_timeout: Duration::from_secs(5),
            ..Default::default()
        });

        // Disabled state does not restart.
        assert_eq!(mgr.supervise_once().await, EngineWatchdogAction::Disabled);

        // Start engine (launch #1) which immediately crashes after LINKPULSE_CORE_READY.
        let _ = mgr.set_allow_remote(true).await.expect("enable");
        assert!(dir.join("engine").join(MANAGED_SUNSHINE_CONF_FILENAME).is_file());

        // Wait briefly for launch #1 to exit, then supervise_once must restart it (launch #2)!
        tokio::time::sleep(Duration::from_millis(120)).await;
        let action = mgr.supervise_once().await;
        assert_eq!(action, EngineWatchdogAction::Restarted);

        // Launch #2 is alive -> Healthy.
        assert_eq!(mgr.supervise_once().await, EngineWatchdogAction::Healthy);

        let launch_count = fs::read_to_string(&launches_file)
            .unwrap()
            .lines()
            .count();
        assert_eq!(launch_count, 2);

        mgr.shutdown().await;
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn engine_child_environment_block_strips_core_token_and_sets_token_file() {
        let data_dir = Path::new(r"C:\ProgramData\LinkPulse\engine");
        let token_file = Path::new(r"C:\ProgramData\LinkPulse\engine\.core-token-test.secret");
        let block = build_engine_child_environment_block(data_dir, token_file, 12345);
        assert!(block.len() >= 2);
        assert_eq!(block[block.len() - 1], 0);
        assert_eq!(block[block.len() - 2], 0);

        let entries: Vec<String> = block
            .split(|&w| w == 0)
            .filter(|s| !s.is_empty())
            .map(String::from_utf16_lossy)
            .collect();
        assert!(
            !entries
                .iter()
                .any(|e| e.to_ascii_uppercase().starts_with("LINKPULSE_CORE_TOKEN=")),
            "child environment block MUST NEVER contain LINKPULSE_CORE_TOKEN="
        );
        assert!(entries.iter().any(|e| {
            e == &format!("LINKPULSE_CORE_TOKEN_FILE={}", token_file.display())
        }));
        assert!(entries.iter().any(|e| e == "LINKPULSE_PARENT_PID=12345"));
        assert!(entries.iter().any(|e| {
            e == &format!("LINKPULSE_ENGINE_DATA_DIR={}", data_dir.display())
        }));

        // Verify case-insensitive removal works against inherited process environment variables.
        if let Some((sample_key, _)) = std::env::vars_os().next() {
            let sample_name = sample_key.to_string_lossy().to_string();
            if !sample_name.is_empty() && !sample_name.contains('=') {
                let lower = sample_name.to_ascii_lowercase();
                let stripped = build_unicode_environment_block_with_removals(&[], &[&lower]);
                let stripped_entries: Vec<String> = stripped
                    .split(|&w| w == 0)
                    .filter(|s| !s.is_empty())
                    .map(String::from_utf16_lossy)
                    .collect();
                let prefix = format!("{}=", sample_name.to_ascii_uppercase());
                assert!(
                    !stripped_entries
                        .iter()
                        .any(|e| e.to_ascii_uppercase().starts_with(&prefix)),
                    "case-insensitive removal must strip inherited env var {sample_name}"
                );
            }
        }
    }

    #[test]
    fn release_policy_strictly_forbids_legacy_env_token_even_when_flag_is_set() {
        assert!(!resolve_legacy_env_token_policy(false, false));
        assert!(!resolve_legacy_env_token_policy(false, true));
        assert!(!resolve_legacy_env_token_policy(true, false));
        assert!(resolve_legacy_env_token_policy(true, true));
        assert_eq!(
            format_stdin_token_line("abc123"),
            "LINKPULSE_CORE_TOKEN=abc123\n"
        );
    }

    #[test]
    fn token_file_sddl_is_protected_and_restricted_to_system_and_owner_sid() {
        assert_eq!(build_token_file_sddl(None), "D:P(A;;FA;;;SY)");
        assert_eq!(build_token_file_sddl(Some("S-1-5-18")), "D:P(A;;FA;;;SY)");
        assert_eq!(
            build_token_file_sddl(Some("S-1-5-21-100-200-300-1001")),
            "D:P(A;;FA;;;SY)(A;;FA;;;S-1-5-21-100-200-300-1001)"
        );
    }

    #[test]
    fn ephemeral_core_token_file_creates_protected_file_and_wipes_on_cleanup() {
        let dir = std::env::temp_dir().join(format!("lp-token-file-{}", Uuid::new_v4()));
        let token = generate_core_token();
        let mut file = EphemeralCoreTokenFile::create(&dir, &token).expect("create token file");
        let path = file.path().to_path_buf();
        assert!(path.is_file());
        assert_eq!(fs::read_to_string(&path).expect("read token file"), token);

        #[cfg(target_os = "windows")]
        {
            use windows::core::{PCWSTR, PWSTR};
            use windows::Win32::Foundation::{LocalFree, HLOCAL};
            use windows::Win32::Security::Authorization::{
                ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
                SDDL_REVISION_1, SE_FILE_OBJECT,
            };
            use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};

            let path_w = encode_wide_null(&path.to_string_lossy());
            let mut sd = PSECURITY_DESCRIPTOR::default();
            let err = unsafe {
                GetNamedSecurityInfoW(
                    PCWSTR(path_w.as_ptr()),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    None,
                    None,
                    &mut sd,
                )
            };
            assert!(err.is_ok(), "GetNamedSecurityInfoW failed: {err:?}");
            let mut sddl_ptr = PWSTR::null();
            unsafe {
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd,
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &mut sddl_ptr,
                    None,
                )
            }
            .expect("convert sd to sddl");
            let sddl_str = unsafe { sddl_ptr.to_string() }.expect("sddl utf16");
            unsafe {
                let _ = LocalFree(Some(HLOCAL(sddl_ptr.0 as *mut std::ffi::c_void)));
                let _ = LocalFree(Some(HLOCAL(sd.0)));
            }
            assert!(
                sddl_str.starts_with("D:P"),
                "token file must have protected DACL (no inheritance), got: {sddl_str}"
            );
            assert!(
                !sddl_str.contains("WD") && !sddl_str.contains("BU") && !sddl_str.contains("IU"),
                "token file DACL must not grant Everyone/Users/Interactive, got: {sddl_str}"
            );
        }

        file.cleanup();
        assert!(!path.exists(), "token file must be deleted after cleanup");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_clients_list_json_rejects_missing_array_and_missing_or_invalid_perm() {
        // Valid payloads: empty array, parked perm=0, full_control perm, optional metadata omitted.
        assert!(parse_clients_list_json(r#"{"status":true,"named_certs":[]}"#)
            .expect("explicit empty named_certs array must succeed")
            .is_empty());

        let valid_body = serde_json::json!({
            "status": true,
            "named_certs": [
                {
                    "uuid": "client-parked",
                    "perm": 0
                },
                {
                    "uuid": "client-full",
                    "name": "Studio Mac",
                    "perm": LinkPulsePermission::full_control().to_apollo_bits(),
                    "always_use_virtual_display": true,
                    "connected": true,
                    "spki_sha256": "spki-abc"
                }
            ]
        })
        .to_string();
        let parsed = parse_clients_list_json(&valid_body).expect("valid clients list");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].uuid, "client-parked");
        assert_eq!(parsed[0].name, DEFAULT_CLIENT_NAME);
        assert_eq!(parsed[0].permission.to_apollo_bits(), 0);
        assert_eq!(parsed[1].uuid, "client-full");
        assert_eq!(parsed[1].permission, LinkPulsePermission::full_control());
        assert!(parsed[1].always_use_virtual_display);
        assert!(parsed[1].connected);

        // Every malformed structure MUST fail closed with Err.
        let invalid_cases = [
            "",
            "[]",
            "null",
            r#"{}"#,
            r#"{"status":true}"#,
            r#"{"status":true,"clients":[]}"#,
            r#"{"status":true,"named_certs":null}"#,
            r#"{"status":true,"named_certs":{}}"#,
            r#"{"status":true,"named_certs":"[]"}"#,
            r#"{"status":false,"named_certs":[]}"#,
            r#"{"status":0,"named_certs":[]}"#,
            r#"{"status":true,"named_certs":[null]}"#,
            r#"{"status":true,"named_certs":[123]}"#,
            r#"{"status":true,"named_certs":[{"perm":1}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"","perm":1}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"   ","perm":1}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":123,"perm":1}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1"}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":null}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":"65536"}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":-1}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1.5}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1.0}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":true}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":4294967296}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1,"name":99}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1,"connected":"yes"}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1,"always_use_virtual_display":1}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1,"spki_sha256":123}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1,"paired_at":123}]}"#,
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1},{"uuid":"C1","perm":2}]}"#,
        ];

        for raw in invalid_cases {
            let err = parse_clients_list_json(raw)
                .expect_err(&format!("malformed payload MUST return Err: {raw}"));
            assert!(
                matches!(err, WinHostError::ApolloApiError(_)),
                "unexpected error variant for {raw}: {err:?}"
            );
        }
    }
}
