use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use futures_util::future::join_all;
use linkpulse_proto::{BusFrame, BusStreamKind, TerminalMessage};
use portable_pty::{native_pty_system, ChildKiller, CommandBuilder, MasterPty, PtySize};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::foundation::{BusStream, BusinessContext, BusinessModule, FoundationError};

/// Default maximum concurrent PTY terminals permitted per LinkPulse session.
pub const DEFAULT_MAX_TERMINALS_PER_SESSION: usize = 8;

/// Safe minimum and maximum terminal geometry bounds enforced on `Open` and `Resize`.
pub const MIN_TERMINAL_COLS: u16 = 2;
pub const MAX_TERMINAL_COLS: u16 = 512;
pub const MIN_TERMINAL_ROWS: u16 = 2;
pub const MAX_TERMINAL_ROWS: u16 = 256;

/// Maximum decoded byte length accepted in a single `TerminalMessage::Input` frame (64 KiB).
pub const MAX_INPUT_BYTES: usize = 64 * 1024;
const MAX_INPUT_B64_BYTES: usize = (MAX_INPUT_BYTES / 3 + 2) * 4;

const PTY_READ_CHUNK_BYTES: usize = 8 * 1024;
const WRITER_CHANNEL_CAPACITY: usize = 128;
const TERM_OUT_CHANNEL_CAPACITY: usize = 64;
const INTERNAL_EVENT_CHANNEL_CAPACITY: usize = 256;
const TEARDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(3);
const NATURAL_EXIT_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

/// Ordinary-user PTY/ConPTY remote terminal business module bound to `:48191` `Terminal` stream.
///
/// Runs strictly inside the current ordinary-user LinkPulse process without privilege escalation
/// and operates completely independently of video/media streaming sessions.
#[derive(Debug, Clone)]
pub struct TerminalModule {
    max_terminals_per_session: usize,
    session_counts: Arc<Mutex<HashMap<Uuid, usize>>>,
}

impl Default for TerminalModule {
    fn default() -> Self {
        Self {
            max_terminals_per_session: DEFAULT_MAX_TERMINALS_PER_SESSION,
            session_counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

impl TerminalModule {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_terminals_per_session(max_terminals: usize) -> Self {
        Self {
            max_terminals_per_session: max_terminals.max(1),
            session_counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn max_terminals_per_session(&self) -> usize {
        self.max_terminals_per_session
    }

    pub fn active_terminals_for_session(&self, session_id: Uuid) -> usize {
        self.session_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session_id)
            .copied()
            .unwrap_or(0)
    }

    pub fn total_active_terminals(&self) -> usize {
        self.session_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .sum()
    }

    fn try_acquire_slot(&self, session_id: Uuid) -> Result<SessionTerminalSlot, String> {
        let mut counts = self
            .session_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let current = counts.get(&session_id).copied().unwrap_or(0);
        if current >= self.max_terminals_per_session {
            return Err(format!(
                "当前会话并发终端数已达上限 ({})",
                self.max_terminals_per_session
            ));
        }
        counts.insert(session_id, current + 1);
        Ok(SessionTerminalSlot {
            session_id,
            session_counts: Arc::clone(&self.session_counts),
        })
    }
}

struct SessionTerminalSlot {
    session_id: Uuid,
    session_counts: Arc<Mutex<HashMap<Uuid, usize>>>,
}

impl Drop for SessionTerminalSlot {
    fn drop(&mut self) {
        let mut counts = self
            .session_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.session_id) {
            if *count <= 1 {
                counts.remove(&self.session_id);
            } else {
                *count -= 1;
            }
        }
    }
}

enum InternalEvent {
    Output {
        terminal_id: Uuid,
        data_b64: String,
    },
    ChildExited {
        terminal_id: Uuid,
        exit_code: Option<i32>,
    },
}

fn ensure_terminal_authorized(ctx: &BusinessContext) -> Result<(), FoundationError> {
    ctx.check_stream_allowed(BusStreamKind::Terminal)?;
    if !ctx.effective_permissions.tools.terminal {
        return Err(FoundationError::Unauthorized(
            "当前会话未授予远程终端 (terminal) 工具权限".to_string(),
        ));
    }
    Ok(())
}

fn validate_terminal_size(cols: u16, rows: u16) -> Result<PtySize, String> {
    if !(MIN_TERMINAL_COLS..=MAX_TERMINAL_COLS).contains(&cols)
        || !(MIN_TERMINAL_ROWS..=MAX_TERMINAL_ROWS).contains(&rows)
    {
        return Err(format!(
            "终端尺寸超出允许范围: cols={cols} (允许 {MIN_TERMINAL_COLS}..={MAX_TERMINAL_COLS}), rows={rows} (允许 {MIN_TERMINAL_ROWS}..={MAX_TERMINAL_ROWS})"
        ));
    }
    Ok(PtySize {
        rows,
        cols,
        pixel_width: 0,
        pixel_height: 0,
    })
}

fn has_forbidden_control_chars(s: &str) -> bool {
    s.chars().any(|c| c == '\0' || c.is_control())
}

#[cfg(windows)]
fn strip_windows_verbatim_prefix(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

#[cfg(windows)]
fn validate_windows_local_prefix(path: &Path, allow_verbatim_disk: bool) -> Result<(), String> {
    use std::path::Prefix;

    for comp in path.components() {
        if let Component::Prefix(prefix_comp) = comp {
            match prefix_comp.kind() {
                Prefix::Disk(_) => {}
                Prefix::VerbatimDisk(_) if allow_verbatim_disk => {}
                _ => {
                    return Err("禁止使用 UNC 网络路径或 Windows 设备路径".to_string());
                }
            }
        }
    }
    Ok(())
}

fn default_user_cwd() -> Result<PathBuf, String> {
    #[cfg(windows)]
    let home_var = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let home_var = std::env::var_os("HOME");

    if let Some(home) = home_var {
        let p = PathBuf::from(home);
        if p.is_dir() {
            if let Ok(canon) = std::fs::canonicalize(&p) {
                #[cfg(windows)]
                {
                    if validate_windows_local_prefix(&canon, true).is_ok() {
                        return Ok(strip_windows_verbatim_prefix(&canon));
                    }
                }
                #[cfg(not(windows))]
                {
                    return Ok(canon);
                }
            }
        }
    }

    let fallback =
        std::env::current_dir().map_err(|err| format!("无法获取默认工作目录: {err}"))?;
    let canon =
        std::fs::canonicalize(&fallback).map_err(|err| format!("无法规范化默认工作目录: {err}"))?;
    #[cfg(windows)]
    {
        validate_windows_local_prefix(&canon, true)?;
        Ok(strip_windows_verbatim_prefix(&canon))
    }
    #[cfg(not(windows))]
    {
        Ok(canon)
    }
}

fn resolve_safe_cwd(requested: Option<&str>) -> Result<PathBuf, String> {
    let Some(raw) = requested else {
        return default_user_cwd();
    };
    if raw.is_empty() {
        return default_user_cwd();
    }
    if has_forbidden_control_chars(raw) {
        return Err("cwd 包含非法控制字符".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("cwd 不能为空白字符串".to_string());
    }

    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err("cwd 必须为绝对路径".to_string());
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("cwd 禁止包含路径穿越组件 (..)".to_string());
    }
    #[cfg(windows)]
    validate_windows_local_prefix(path, false)?;

    let meta = std::fs::metadata(path).map_err(|err| format!("cwd 不存在或无法访问: {err}"))?;
    if !meta.is_dir() {
        return Err("cwd 必须是已存在的目录".to_string());
    }

    let canon = std::fs::canonicalize(path)
        .map_err(|err| format!("cwd 规范化失败: {err}"))?;
    if !canon.is_dir() {
        return Err("cwd 目标不是有效目录".to_string());
    }
    #[cfg(windows)]
    validate_windows_local_prefix(&canon, true)?;

    // Ensure the current ordinary user has permission to enter/read this directory.
    std::fs::read_dir(&canon).map_err(|err| format!("当前普通用户无权访问 cwd 目录: {err}"))?;

    #[cfg(windows)]
    {
        Ok(strip_windows_verbatim_prefix(&canon))
    }
    #[cfg(not(windows))]
    {
        Ok(canon)
    }
}

#[cfg(windows)]
fn resolve_safe_shell(requested: Option<&str>) -> Result<String, String> {
    const ALLOWED_SHELLS: &[&str] = &["powershell.exe", "pwsh.exe", "cmd.exe"];

    fn normalize_windows_shell_name(name: &str) -> Option<&'static str> {
        match name.to_ascii_lowercase().as_str() {
            "powershell" | "powershell.exe" => Some("powershell.exe"),
            "pwsh" | "pwsh.exe" => Some("pwsh.exe"),
            "cmd" | "cmd.exe" => Some("cmd.exe"),
            _ => None,
        }
    }

    fn search_system_or_abs_path(exe_name: &str) -> Option<PathBuf> {
        let sys_root = std::env::var_os("SystemRoot")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));

        if exe_name.eq_ignore_ascii_case("powershell.exe") {
            let ps = sys_root
                .join("System32")
                .join("WindowsPowerShell")
                .join("v1.0")
                .join("powershell.exe");
            if ps.is_file() {
                return Some(ps);
            }
        } else if exe_name.eq_ignore_ascii_case("cmd.exe") {
            let cmd = sys_root.join("System32").join("cmd.exe");
            if cmd.is_file() {
                return Some(cmd);
            }
            if let Some(comspec) = std::env::var_os("ComSpec") {
                let p = PathBuf::from(comspec);
                if p.is_absolute() && p.is_file() {
                    if let Some(fname) = p.file_name().and_then(|s| s.to_str()) {
                        if fname.eq_ignore_ascii_case("cmd.exe") {
                            return Some(p);
                        }
                    }
                }
            }
        }

        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                // Skip relative PATH entries (e.g. `.`) to prevent CWD binary planting.
                if !dir.is_absolute() {
                    continue;
                }
                let candidate = dir.join(exe_name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    let Some(raw) = requested.filter(|s| !s.is_empty()) else {
        if let Some(ps) = search_system_or_abs_path("powershell.exe") {
            return Ok(ps.to_string_lossy().into_owned());
        }
        if let Some(cmd) = search_system_or_abs_path("cmd.exe") {
            return Ok(cmd.to_string_lossy().into_owned());
        }
        return Err("未找到可用的 Windows 普通 Shell (powershell.exe / cmd.exe)".to_string());
    };

    if has_forbidden_control_chars(raw) {
        return Err("shell 参数包含非法控制字符".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("shell 参数不能为空白字符串".to_string());
    }

    if !trimmed.contains('\\') && !trimmed.contains('/') {
        let canonical_name = normalize_windows_shell_name(trimmed)
            .ok_or_else(|| format!("不支持或未授权的 shell: {trimmed}"))?;
        let resolved = search_system_or_abs_path(canonical_name)
            .ok_or_else(|| format!("系统未安装请求的 shell: {canonical_name}"))?;
        return Ok(resolved.to_string_lossy().into_owned());
    }

    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err("shell 路径必须为绝对路径或受允许的 Shell 名称".to_string());
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("shell 路径禁止包含路径穿越组件 (..)".to_string());
    }
    validate_windows_local_prefix(path, false)?;

    let fname = path
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .ok_or_else(|| "无效的 shell 可执行文件名".to_string())?;
    if !ALLOWED_SHELLS.iter().any(|allowed| *allowed == fname) {
        return Err(format!("不支持或未授权的 shell: {trimmed}"));
    }

    let canon = std::fs::canonicalize(path)
        .map_err(|err| format!("指定的 shell 不存在或无法访问: {err}"))?;
    if !canon.is_file() {
        return Err("指定的 shell 不是普通可执行文件".to_string());
    }
    validate_windows_local_prefix(&canon, true)?;

    let canon_fname = canon
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase())
        .ok_or_else(|| "无效的规范化 shell 文件名".to_string())?;
    if !ALLOWED_SHELLS.iter().any(|allowed| *allowed == canon_fname) {
        return Err(format!("shell 目标不在普通 Shell 允许列表中: {trimmed}"));
    }

    Ok(strip_windows_verbatim_prefix(&canon)
        .to_string_lossy()
        .into_owned())
}

#[cfg(unix)]
fn resolve_safe_shell(requested: Option<&str>) -> Result<String, String> {
    use std::os::unix::fs::PermissionsExt;

    const ALLOWED_SHELLS: &[&str] = &["sh", "bash", "zsh", "fish", "dash", "ksh"];
    const ALLOWED_CANON_TARGETS: &[&str] = &["sh", "bash", "zsh", "fish", "dash", "ksh", "busybox"];

    fn is_exec_file(p: &Path) -> bool {
        match std::fs::metadata(p) {
            Ok(meta) => meta.is_file() && (meta.permissions().mode() & 0o111) != 0,
            Err(_) => false,
        }
    }

    fn is_allowed_basename(p: &Path, allowlist: &[&str]) -> bool {
        p.file_name()
            .and_then(|s| s.to_str())
            .map(|name| allowlist.iter().any(|a| *a == name))
            .unwrap_or(false)
    }

    fn validate_unix_shell_path(p: &Path) -> Result<String, String> {
        if !is_allowed_basename(p, ALLOWED_SHELLS) {
            return Err(format!("不支持或未授权的 shell: {}", p.display()));
        }
        if !is_exec_file(p) {
            return Err(format!("指定的 shell 不存在或不可执行: {}", p.display()));
        }
        let canon = std::fs::canonicalize(p)
            .map_err(|err| format!("指定的 shell 规范化失败: {err}"))?;
        if !is_exec_file(&canon) || !is_allowed_basename(&canon, ALLOWED_CANON_TARGETS) {
            return Err(format!("shell 目标不在普通 Shell 允许列表中: {}", p.display()));
        }
        Ok(p.to_string_lossy().into_owned())
    }

    fn search_unix_shell(name: &str) -> Option<PathBuf> {
        for base in ["/bin", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"] {
            let candidate = Path::new(base).join(name);
            if validate_unix_shell_path(&candidate).is_ok() {
                return Some(candidate);
            }
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                if !dir.is_absolute() {
                    continue;
                }
                let candidate = dir.join(name);
                if validate_unix_shell_path(&candidate).is_ok() {
                    return Some(candidate);
                }
            }
        }
        None
    }

    let Some(raw) = requested.filter(|s| !s.is_empty()) else {
        if let Ok(env_shell) = std::env::var("SHELL") {
            let p = Path::new(&env_shell);
            if p.is_absolute()
                && !p.components().any(|c| matches!(c, Component::ParentDir))
                && validate_unix_shell_path(p).is_ok()
            {
                return Ok(env_shell);
            }
        }
        let fallback = Path::new("/bin/sh");
        if validate_unix_shell_path(fallback).is_ok() {
            return Ok("/bin/sh".to_string());
        }
        return Err("未找到可用的 Unix 普通 Shell ($SHELL / /bin/sh)".to_string());
    };

    if has_forbidden_control_chars(raw) {
        return Err("shell 参数包含非法控制字符".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("shell 参数不能为空白字符串".to_string());
    }

    if !trimmed.contains('/') {
        if !ALLOWED_SHELLS.iter().any(|a| *a == trimmed) {
            return Err(format!("不支持或未授权的 shell: {trimmed}"));
        }
        let found = search_unix_shell(trimmed)
            .ok_or_else(|| format!("系统未安装请求的 shell: {trimmed}"))?;
        return Ok(found.to_string_lossy().into_owned());
    }

    let path = Path::new(trimmed);
    if !path.is_absolute() {
        return Err("shell 路径必须为绝对路径或受允许的 Shell 名称".to_string());
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err("shell 路径禁止包含路径穿越组件 (..)".to_string());
    }
    validate_unix_shell_path(path)
}

// ---------------------------------------------------------------------------
// Platform process-tree isolation & forced termination
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod process_tree {
    use std::ffi::c_void;
    use std::mem;
    use std::os::windows::io::RawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: *const u16) -> RawHandle;
        fn SetInformationJobObject(
            h_job: RawHandle,
            job_object_info_class: u32,
            lp_job_object_info: *const c_void,
            cb_job_object_info_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(h_job: RawHandle, h_process: RawHandle) -> i32;
        fn TerminateJobObject(h_job: RawHandle, u_exit_code: u32) -> i32;
        fn CloseHandle(h_object: RawHandle) -> i32;
    }

    struct OwnedJobHandle(RawHandle);

    // Win32 kernel Job Object handles can safely be sent/synchronized across threads.
    unsafe impl Send for OwnedJobHandle {}
    unsafe impl Sync for OwnedJobHandle {}

    impl Drop for OwnedJobHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub struct ProcessTreeGuard {
        pid: Option<u32>,
        job: Mutex<Option<OwnedJobHandle>>,
    }

    impl ProcessTreeGuard {
        pub fn attach(pid: Option<u32>, proc_handle: Option<RawHandle>) -> Self {
            let job = proc_handle.and_then(create_and_assign_job);
            Self {
                pid,
                job: Mutex::new(job),
            }
        }

        /// Synchronously terminates the Job Object (non-blocking, fast) without spawning subprocesses.
        pub fn terminate_fast(&self) -> bool {
            let job = self.job.lock().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(job) = job {
                unsafe {
                    let _ = TerminateJobObject(job.0, 1);
                }
                drop(job);
                return true;
            }
            false
        }

        /// Blocking tree kill: prefers Win32 Job Object termination, falling back to `taskkill /T /F`.
        pub fn terminate_blocking(&self, reaped: &AtomicBool) {
            if self.terminate_fast() {
                return;
            }
            if reaped.load(Ordering::Acquire) {
                return;
            }
            if let Some(pid) = self.pid {
                let _ = Command::new("taskkill")
                    .args(["/PID", &pid.to_string(), "/T", "/F"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }

    fn create_and_assign_job(proc_handle: RawHandle) -> Option<OwnedJobHandle> {
        if proc_handle.is_null() {
            return None;
        }
        unsafe {
            let raw_job = CreateJobObjectW(ptr::null_mut(), ptr::null());
            if raw_job.is_null() {
                return None;
            }
            let job = OwnedJobHandle(raw_job);
            let mut info: JobObjectExtendedLimitInformation = mem::zeroed();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let set_ok = SetInformationJobObject(
                job.0,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                &info as *const _ as *const c_void,
                mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
            );
            if set_ok == 0 {
                return None;
            }
            let assign_ok = AssignProcessToJobObject(job.0, proc_handle);
            if assign_ok == 0 {
                return None;
            }
            Some(job)
        }
    }
}

#[cfg(unix)]
mod process_tree {
    use std::sync::atomic::{AtomicBool, Ordering};

    const SIGHUP: i32 = 1;
    const SIGKILL: i32 = 9;

    extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }

    pub struct ProcessTreeGuard {
        pgid: Option<i32>,
    }

    impl ProcessTreeGuard {
        pub fn attach(pid: Option<u32>) -> Self {
            let pgid = pid.and_then(|p| {
                if p > 1 && p <= i32::MAX as u32 {
                    Some(p as i32)
                } else {
                    None
                }
            });
            Self { pgid }
        }

        pub fn terminate_fast(&self, reaped: &AtomicBool) -> bool {
            if reaped.load(Ordering::Acquire) {
                return false;
            }
            if let Some(pgid) = self.pgid {
                // portable-pty calls setsid(), making the spawned shell its process-group leader.
                unsafe {
                    let _ = kill(-pgid, SIGHUP);
                    let _ = kill(-pgid, SIGKILL);
                }
                return true;
            }
            false
        }

        pub fn terminate_blocking(&self, reaped: &AtomicBool) {
            let _ = self.terminate_fast(reaped);
        }
    }
}

use process_tree::ProcessTreeGuard;

// ---------------------------------------------------------------------------
// Active PTY terminal instance & lifecycle teardown
// ---------------------------------------------------------------------------

struct ActiveTerminal {
    terminal_id: Uuid,
    pid: Option<u32>,
    master: Arc<Mutex<Option<Box<dyn MasterPty + Send>>>>,
    writer_tx: Option<mpsc::Sender<Vec<u8>>>,
    killer: Arc<Mutex<Option<Box<dyn ChildKiller + Send + Sync>>>>,
    process_tree: Arc<ProcessTreeGuard>,
    shutdown_flag: Arc<AtomicBool>,
    reaped: Arc<AtomicBool>,
    term_cancel_tx: watch::Sender<bool>,
    writer_join: Option<JoinHandle<()>>,
    reader_join: Option<JoinHandle<()>>,
    forwarder_join: Option<JoinHandle<()>>,
    waiter_join: Option<JoinHandle<Option<i32>>>,
    _slot: Option<SessionTerminalSlot>,
    cleaned_up: bool,
}

impl ActiveTerminal {
    async fn finish_natural_exit(mut self, timeout: Duration) {
        self.cleaned_up = true;
        self.writer_tx.take();
        let _ = self.term_cancel_tx.send(true);

        // Master is normally already dropped by waiter_task; ensure dropped on blocking pool if not.
        let master = Arc::clone(&self.master);
        let _ = tokio::task::spawn_blocking(move || {
            let taken = master.lock().unwrap_or_else(|e| e.into_inner()).take();
            drop(taken);
        })
        .await;

        let joins = async {
            if let Some(h) = self.writer_join.take() {
                let _ = h.await;
            }
            if let Some(h) = self.forwarder_join.take() {
                let _ = h.await;
            }
            if let Some(h) = self.reader_join.take() {
                let _ = h.await;
            }
            if let Some(h) = self.waiter_join.take() {
                let _ = h.await;
            }
        };
        let _ = tokio::time::timeout(timeout, joins).await;
        // Release per-session terminal concurrency slot only after OS handles are reaped.
        self._slot.take();
    }

    async fn terminate_and_reap(mut self, timeout: Duration) -> Option<i32> {
        self.cleaned_up = true;
        // 1. Stop forwarding outputs so reader switches to pure drain-until-EOF mode
        //    (preventing Windows ClosePseudoConsole pipe-full deadlocks).
        self.shutdown_flag.store(true, Ordering::Release);
        let _ = self.term_cancel_tx.send(true);
        // 2. Close PTY stdin writer channel so writer task drops stdin handle immediately.
        self.writer_tx.take();

        // 3. On blocking pool: terminate entire child process tree, kill direct child, and drop
        //    master PTY (ClosePseudoConsole on Windows -> flushes & closes stdout pipe so reader exits).
        let process_tree = Arc::clone(&self.process_tree);
        let killer = Arc::clone(&self.killer);
        let master = Arc::clone(&self.master);
        let reaped = Arc::clone(&self.reaped);
        let tid = self.terminal_id;
        let pid = self.pid;

        let kill_task = tokio::task::spawn_blocking(move || {
            process_tree.terminate_blocking(&reaped);
            if !reaped.load(Ordering::Acquire) {
                if let Some(mut child_killer) =
                    killer.lock().unwrap_or_else(|e| e.into_inner()).take()
                {
                    // Note: portable-pty 0.8.1's WinChildKiller::kill() has an inverted status
                    // check for TerminateProcess; always invoke and ignore spurious Err.
                    let _ = child_killer.kill();
                }
            }
            let taken_master = master.lock().unwrap_or_else(|e| e.into_inner()).take();
            drop(taken_master);
            tracing::debug!(terminal_id = %tid, ?pid, "Terminated PTY process tree and dropped master");
        });
        let _ = tokio::time::timeout(timeout, kill_task).await;

        // 4. Wait for child waiter (reaps process & closes WinChild handle), writer, forwarder, reader.
        let mut exit_code = None;
        let waiter = self.waiter_join.take();
        let writer = self.writer_join.take();
        let forwarder = self.forwarder_join.take();
        let reader = self.reader_join.take();

        let join_all_tasks = async {
            if let Some(h) = waiter {
                if let Ok(code) = h.await {
                    exit_code = code;
                }
            }
            if let Some(h) = writer {
                let _ = h.await;
            }
            if let Some(h) = forwarder {
                let _ = h.await;
            }
            if let Some(h) = reader {
                let _ = h.await;
            }
        };
        let _ = tokio::time::timeout(timeout, join_all_tasks).await;

        // Release per-session concurrency quota only after teardown completes.
        self._slot.take();
        exit_code
    }
}

impl Drop for ActiveTerminal {
    fn drop(&mut self) {
        if self.cleaned_up {
            return;
        }
        // Fallback cleanup if the owning Future is abruptly aborted/dropped without running shutdown.
        self.shutdown_flag.store(true, Ordering::Release);
        let _ = self.term_cancel_tx.send(true);
        self.writer_tx.take();

        #[cfg(windows)]
        let _ = self.process_tree.terminate_fast();
        #[cfg(unix)]
        let _ = self.process_tree.terminate_fast(&self.reaped);

        if !self.reaped.load(Ordering::Acquire) {
            if let Some(mut child_killer) =
                self.killer.lock().unwrap_or_else(|e| e.into_inner()).take()
            {
                let _ = child_killer.kill();
            }
        }
        if let Some(taken_master) = self.master.lock().unwrap_or_else(|e| e.into_inner()).take() {
            // Drop MasterPty off the async executor thread (ClosePseudoConsole is blocking).
            let _ = std::thread::Builder::new()
                .name("lp-pty-drop".to_string())
                .spawn(move || drop(taken_master));
        }
    }
}

struct SpawnedPtyParts {
    shell: String,
    pid: Option<u32>,
    master: Box<dyn MasterPty + Send>,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    process_tree: ProcessTreeGuard,
}

fn spawn_local_pty_blocking(
    size: PtySize,
    shell: String,
    cwd: PathBuf,
    cancel_rx: watch::Receiver<bool>,
) -> Result<SpawnedPtyParts, String> {
    if *cancel_rx.borrow() {
        return Err("会话已取消或撤销".to_string());
    }

    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(size)
        .map_err(|err| format!("创建本地 PTY/ConPTY 失败: {err}"))?;

    let mut cmd = CommandBuilder::new(&shell);
    cmd.cwd(&cwd);
    cmd.env("TERM", "xterm-256color");

    let child_res = pair.slave.spawn_command(cmd);
    // CRITICAL: Drop slave immediately after spawning so Unix EOF / Windows ConPTY refcounts work cleanly.
    drop(pair.slave);

    let mut child = child_res.map_err(|err| format!("启动本地 Shell `{shell}` 失败: {err}"))?;
    let pid = child.process_id();
    let mut killer = child.clone_killer();

    #[cfg(windows)]
    let process_tree = ProcessTreeGuard::attach(pid, child.as_raw_handle());
    #[cfg(unix)]
    let process_tree = ProcessTreeGuard::attach(pid);

    // Re-check cancellation immediately after spawning to close any cancel-vs-spawn race window.
    if *cancel_rx.borrow() {
        let reaped = AtomicBool::new(false);
        process_tree.terminate_blocking(&reaped);
        let _ = killer.kill();
        drop(pair.master);
        let _ = child.wait();
        return Err("会话在启动终端期间已取消或撤销".to_string());
    }

    let reader = match pair.master.try_clone_reader() {
        Ok(r) => r,
        Err(err) => {
            let reaped = AtomicBool::new(false);
            process_tree.terminate_blocking(&reaped);
            let _ = killer.kill();
            drop(pair.master);
            let _ = child.wait();
            return Err(format!("获取 PTY 输出句柄失败: {err}"));
        }
    };

    let writer = match pair.master.take_writer() {
        Ok(w) => w,
        Err(err) => {
            let reaped = AtomicBool::new(false);
            process_tree.terminate_blocking(&reaped);
            let _ = killer.kill();
            drop(reader);
            drop(pair.master);
            let _ = child.wait();
            return Err(format!("获取 PTY 输入句柄失败: {err}"));
        }
    };

    Ok(SpawnedPtyParts {
        shell,
        pid,
        master: pair.master,
        reader,
        writer,
        child,
        killer,
        process_tree,
    })
}

enum SendOutcome {
    Sent,
    StreamClosed,
}

async fn send_frame_cancellable(
    ctx: &BusinessContext,
    tx: &mpsc::Sender<BusFrame>,
    frame: BusFrame,
) -> Result<SendOutcome, FoundationError> {
    if ctx.is_cancelled() {
        return Err(FoundationError::Revoked(
            "远程终端会话已取消或撤销".to_string(),
        ));
    }
    tokio::select! {
        biased;
        _ = ctx.cancelled() => {
            Err(FoundationError::Revoked("远程终端会话已取消或撤销".to_string()))
        }
        res = tx.send(frame) => {
            match res {
                Ok(()) => Ok(SendOutcome::Sent),
                Err(_) => {
                    if ctx.is_cancelled() {
                        Err(FoundationError::Revoked("远程终端会话已取消或撤销".to_string()))
                    } else {
                        Ok(SendOutcome::StreamClosed)
                    }
                }
            }
        }
    }
}

async fn send_terminal_error(
    ctx: &BusinessContext,
    tx: &mpsc::Sender<BusFrame>,
    terminal_id: Uuid,
    message: impl Into<String>,
) -> Result<SendOutcome, FoundationError> {
    send_frame_cancellable(
        ctx,
        tx,
        BusFrame::Terminal(TerminalMessage::Error {
            terminal_id,
            message: message.into(),
        }),
    )
    .await
}

async fn shutdown_all_terminals(terminals: &mut HashMap<Uuid, ActiveTerminal>) {
    if terminals.is_empty() {
        return;
    }
    let drained: Vec<ActiveTerminal> = terminals.drain().map(|(_, term)| term).collect();
    join_all(
        drained
            .into_iter()
            .map(|term| term.terminate_and_reap(TEARDOWN_JOIN_TIMEOUT)),
    )
    .await;
}

#[async_trait]
impl BusinessModule for TerminalModule {
    fn stream_kind(&self) -> BusStreamKind {
        BusStreamKind::Terminal
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        stream: BusStream,
    ) -> Result<(), FoundationError> {
        ensure_terminal_authorized(&ctx)?;

        let (_kind, stream_tx, mut stream_rx) = stream.split();
        let (internal_tx, mut internal_rx) =
            mpsc::channel::<InternalEvent>(INTERNAL_EVENT_CHANNEL_CAPACITY);
        let mut terminals: HashMap<Uuid, ActiveTerminal> = HashMap::new();

        let exit_result: Result<(), FoundationError> = loop {
            tokio::select! {
                biased;
                _ = ctx.cancelled() => {
                    break Err(FoundationError::Revoked(
                        "远程终端会话已取消或撤销，正在强制清理全部子进程".to_string(),
                    ));
                }
                maybe_internal = internal_rx.recv() => {
                    match maybe_internal {
                        Some(InternalEvent::Output { terminal_id, data_b64 }) => {
                            if terminals.contains_key(&terminal_id) {
                                match send_frame_cancellable(
                                    &ctx,
                                    &stream_tx,
                                    BusFrame::Terminal(TerminalMessage::Output {
                                        terminal_id,
                                        data_b64,
                                    }),
                                ).await {
                                    Ok(SendOutcome::Sent) => {}
                                    Ok(SendOutcome::StreamClosed) => break Ok(()),
                                    Err(err) => break Err(err),
                                }
                            }
                        }
                        Some(InternalEvent::ChildExited { terminal_id, exit_code }) => {
                            if let Some(term) = terminals.remove(&terminal_id) {
                                term.finish_natural_exit(TEARDOWN_JOIN_TIMEOUT).await;
                                match send_frame_cancellable(
                                    &ctx,
                                    &stream_tx,
                                    BusFrame::Terminal(TerminalMessage::Exited {
                                        terminal_id,
                                        exit_code,
                                        reason: None,
                                    }),
                                ).await {
                                    Ok(SendOutcome::Sent) => {}
                                    Ok(SendOutcome::StreamClosed) => break Ok(()),
                                    Err(err) => break Err(err),
                                }
                            }
                        }
                        None => {}
                    }
                }
                maybe_frame = stream_rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        if ctx.is_cancelled() {
                            break Err(FoundationError::Revoked(
                                "远程终端会话已取消或撤销".to_string(),
                            ));
                        }
                        break Ok(());
                    };

                    if let Err(err) = ensure_terminal_authorized(&ctx) {
                        break Err(err);
                    }

                    macro_rules! send_err_or_break {
                        ($tid:expr, $msg:expr) => {
                            match send_terminal_error(&ctx, &stream_tx, $tid, $msg).await {
                                Ok(SendOutcome::Sent) => {}
                                Ok(SendOutcome::StreamClosed) => break Ok(()),
                                Err(err) => break Err(err),
                            }
                        };
                    }

                    let BusFrame::Terminal(msg) = frame else {
                        send_err_or_break!(Uuid::nil(), "Terminal 逻辑流仅接受 Terminal 业务帧");
                        continue;
                    };

                    match msg {
                        TerminalMessage::Open {
                            terminal_id,
                            cols,
                            rows,
                            shell,
                            cwd,
                        } => {
                            if terminal_id.is_nil() {
                                send_err_or_break!(terminal_id, "terminal_id 不能为空 UUID");
                                continue;
                            }
                            if terminals.contains_key(&terminal_id) {
                                send_err_or_break!(
                                    terminal_id,
                                    format!("terminal_id 已存在: {terminal_id}")
                                );
                                continue;
                            }

                            let size = match validate_terminal_size(cols, rows) {
                                Ok(s) => s,
                                Err(msg) => {
                                    send_err_or_break!(terminal_id, msg);
                                    continue;
                                }
                            };
                            let resolved_shell = match resolve_safe_shell(shell.as_deref()) {
                                Ok(s) => s,
                                Err(msg) => {
                                    send_err_or_break!(terminal_id, msg);
                                    continue;
                                }
                            };
                            let resolved_cwd = match resolve_safe_cwd(cwd.as_deref()) {
                                Ok(p) => p,
                                Err(msg) => {
                                    send_err_or_break!(terminal_id, msg);
                                    continue;
                                }
                            };
                            let slot = match self.try_acquire_slot(ctx.session_id) {
                                Ok(slot) => slot,
                                Err(msg) => {
                                    send_err_or_break!(terminal_id, msg);
                                    continue;
                                }
                            };

                            let cancel_for_spawn = ctx.cancel_rx.clone();
                            let spawn_result = tokio::task::spawn_blocking(move || {
                                spawn_local_pty_blocking(
                                    size,
                                    resolved_shell,
                                    resolved_cwd,
                                    cancel_for_spawn,
                                )
                            })
                            .await;

                            let parts = match spawn_result {
                                Ok(Ok(parts)) => parts,
                                Ok(Err(msg)) => {
                                    drop(slot);
                                    if ctx.is_cancelled() {
                                        break Err(FoundationError::Revoked(msg));
                                    }
                                    send_err_or_break!(terminal_id, msg);
                                    continue;
                                }
                                Err(join_err) => {
                                    drop(slot);
                                    send_err_or_break!(
                                        terminal_id,
                                        format!("启动终端后台任务异常: {join_err}")
                                    );
                                    continue;
                                }
                            };

                            let SpawnedPtyParts {
                                shell: opened_shell,
                                pid,
                                master,
                                mut reader,
                                mut writer,
                                mut child,
                                killer,
                                process_tree,
                            } = parts;

                            let master_arc = Arc::new(Mutex::new(Some(master)));
                            let killer_arc = Arc::new(Mutex::new(Some(killer)));
                            let process_tree_arc = Arc::new(process_tree);
                            let shutdown_flag = Arc::new(AtomicBool::new(false));
                            let reaped = Arc::new(AtomicBool::new(false));
                            let (term_cancel_tx, mut term_cancel_rx) = watch::channel(false);

                            // Dedicated FIFO blocking writer task preserves exact keystroke ordering.
                            let (writer_tx, mut writer_rx) =
                                mpsc::channel::<Vec<u8>>(WRITER_CHANNEL_CAPACITY);
                            let writer_join = tokio::task::spawn_blocking(move || {
                                while let Some(chunk) = writer_rx.blocking_recv() {
                                    if writer.write_all(&chunk).is_err() {
                                        break;
                                    }
                                    let _ = writer.flush();
                                }
                                drop(writer);
                            });

                            // Per-terminal output queue + cancellable forwarder guarantees reader
                            // can ALWAYS switch to drain-only mode on close/revoke without blocking.
                            let (term_out_tx, mut term_out_rx) =
                                mpsc::channel::<String>(TERM_OUT_CHANNEL_CAPACITY);
                            let (forward_done_tx, forward_done_rx) = oneshot::channel::<()>();

                            let reader_shutdown = Arc::clone(&shutdown_flag);
                            let reader_join = tokio::task::spawn_blocking(move || {
                                let mut buf = [0u8; PTY_READ_CHUNK_BYTES];
                                let mut draining_only = false;
                                loop {
                                    match reader.read(&mut buf) {
                                        Ok(0) => break,
                                        Ok(n) => {
                                            if draining_only
                                                || reader_shutdown.load(Ordering::Acquire)
                                            {
                                                draining_only = true;
                                                continue;
                                            }
                                            let data_b64 = base64::engine::general_purpose::STANDARD
                                                .encode(&buf[..n]);
                                            if term_out_tx.blocking_send(data_b64).is_err() {
                                                // Forwarder cancelled/dropped; keep draining until EOF
                                                // so ConPTY ClosePseudoConsole never blocks.
                                                draining_only = true;
                                            }
                                        }
                                        Err(err)
                                            if err.kind() == std::io::ErrorKind::Interrupted =>
                                        {
                                            continue;
                                        }
                                        Err(_) => break,
                                    }
                                }
                                drop(term_out_tx);
                                drop(reader);
                            });

                            let fwd_internal_tx = internal_tx.clone();
                            let forwarder_join = tokio::spawn(async move {
                                loop {
                                    tokio::select! {
                                        biased;
                                        _ = wait_watch_true(&mut term_cancel_rx) => {
                                            // Drop term_out_rx immediately to unblock reader into drain mode.
                                            drop(term_out_rx);
                                            break;
                                        }
                                        maybe_b64 = term_out_rx.recv() => {
                                            match maybe_b64 {
                                                Some(data_b64) => {
                                                    let sent = tokio::select! {
                                                        biased;
                                                        _ = wait_watch_true(&mut term_cancel_rx) => false,
                                                        res = fwd_internal_tx.send(InternalEvent::Output {
                                                            terminal_id,
                                                            data_b64,
                                                        }) => res.is_ok(),
                                                    };
                                                    if !sent {
                                                        drop(term_out_rx);
                                                        break;
                                                    }
                                                }
                                                None => break,
                                            }
                                        }
                                    }
                                }
                                let _ = forward_done_tx.send(());
                            });

                            // Dedicated child waiter reaps process, drops master on natural exit
                            // so ConPTY flushes final bytes, waits briefly for output drain, then emits ChildExited.
                            let waiter_reaped = Arc::clone(&reaped);
                            let waiter_master = Arc::clone(&master_arc);
                            let waiter_shutdown = Arc::clone(&shutdown_flag);
                            let waiter_internal_tx = internal_tx.clone();
                            let waiter_join = tokio::task::spawn_blocking(move || {
                                let exit_code = match child.wait() {
                                    Ok(status) => Some(status.exit_code() as i32),
                                    Err(_) => None,
                                };
                                waiter_reaped.store(true, Ordering::Release);
                                drop(child);

                                // Drop MasterPty on natural exit so Windows ClosePseudoConsole flushes
                                // final output and closes stdout pipe (allowing reader to hit EOF).
                                let taken_master = waiter_master
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .take();
                                drop(taken_master);

                                if !waiter_shutdown.load(Ordering::Acquire) {
                                    // Wait briefly for forwarder to flush all queued Output before emitting Exited.
                                    let _ = wait_oneshot_blocking(
                                        forward_done_rx,
                                        NATURAL_EXIT_DRAIN_TIMEOUT,
                                    );
                                    let _ = waiter_internal_tx.blocking_send(
                                        InternalEvent::ChildExited {
                                            terminal_id,
                                            exit_code,
                                        },
                                    );
                                }
                                exit_code
                            });

                            let active = ActiveTerminal {
                                terminal_id,
                                pid,
                                master: master_arc,
                                writer_tx: Some(writer_tx),
                                killer: killer_arc,
                                process_tree: process_tree_arc,
                                shutdown_flag,
                                reaped,
                                term_cancel_tx,
                                writer_join: Some(writer_join),
                                reader_join: Some(reader_join),
                                forwarder_join: Some(forwarder_join),
                                waiter_join: Some(waiter_join),
                                _slot: Some(slot),
                                cleaned_up: false,
                            };
                            terminals.insert(terminal_id, active);

                            // Final post-insert cancellation check before replying Opened.
                            if ctx.is_cancelled() {
                                break Err(FoundationError::Revoked(
                                    "远程终端会话已取消或撤销".to_string(),
                                ));
                            }

                            tracing::info!(
                                session_id = %ctx.session_id,
                                %terminal_id,
                                shell = %opened_shell,
                                ?pid,
                                "Opened ordinary-user remote PTY terminal"
                            );

                            match send_frame_cancellable(
                                &ctx,
                                &stream_tx,
                                BusFrame::Terminal(TerminalMessage::Opened {
                                    terminal_id,
                                    shell: opened_shell,
                                    pid,
                                }),
                            ).await {
                                Ok(SendOutcome::Sent) => {}
                                Ok(SendOutcome::StreamClosed) => break Ok(()),
                                Err(err) => break Err(err),
                            }
                        }

                        TerminalMessage::Input {
                            terminal_id,
                            data_b64,
                        } => {
                            let Some(writer_tx) = terminals
                                .get(&terminal_id)
                                .and_then(|t| t.writer_tx.clone())
                            else {
                                send_err_or_break!(
                                    terminal_id,
                                    format!("未找到活动终端: {terminal_id}")
                                );
                                continue;
                            };

                            if data_b64.len() > MAX_INPUT_B64_BYTES {
                                send_err_or_break!(
                                    terminal_id,
                                    format!("终端输入帧过大 (上限 {MAX_INPUT_BYTES} bytes)")
                                );
                                continue;
                            }

                            let decoded = match base64::engine::general_purpose::STANDARD
                                .decode(&data_b64)
                            {
                                Ok(bytes) if bytes.len() <= MAX_INPUT_BYTES => bytes,
                                Ok(_) => {
                                    send_err_or_break!(
                                        terminal_id,
                                        format!("终端输入解码后超过上限 ({MAX_INPUT_BYTES} bytes)")
                                    );
                                    continue;
                                }
                                Err(err) => {
                                    send_err_or_break!(
                                        terminal_id,
                                        format!("终端输入 Base64 解码失败: {err}")
                                    );
                                    continue;
                                }
                            };

                            if decoded.is_empty() {
                                continue;
                            }

                            let send_res = tokio::select! {
                                biased;
                                _ = ctx.cancelled() => {
                                    break Err(FoundationError::Revoked(
                                        "远程终端会话已取消或撤销".to_string(),
                                    ));
                                }
                                res = writer_tx.send(decoded) => res,
                            };

                            if send_res.is_err() {
                                send_err_or_break!(terminal_id, "终端输入管道已关闭");
                            }
                        }

                        TerminalMessage::Resize {
                            terminal_id,
                            cols,
                            rows,
                        } => {
                            let size = match validate_terminal_size(cols, rows) {
                                Ok(s) => s,
                                Err(msg) => {
                                    send_err_or_break!(terminal_id, msg);
                                    continue;
                                }
                            };

                            let Some(term) = terminals.get(&terminal_id) else {
                                send_err_or_break!(
                                    terminal_id,
                                    format!("未找到活动终端: {terminal_id}")
                                );
                                continue;
                            };

                            let master_for_resize = Arc::clone(&term.master);
                            let resize_res = tokio::task::spawn_blocking(move || {
                                let guard = master_for_resize
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner());
                                let Some(master) = guard.as_ref() else {
                                    return Err("终端已关闭".to_string());
                                };
                                master
                                    .resize(size)
                                    .map_err(|err| format!("调整终端尺寸失败: {err}"))
                            })
                            .await;

                            match resize_res {
                                Ok(Ok(())) => {}
                                Ok(Err(msg)) => {
                                    send_err_or_break!(terminal_id, msg);
                                }
                                Err(join_err) => {
                                    send_err_or_break!(
                                        terminal_id,
                                        format!("调整终端尺寸任务异常: {join_err}")
                                    );
                                }
                            }
                        }

                        TerminalMessage::Close { terminal_id } => {
                            if let Some(term) = terminals.remove(&terminal_id) {
                                let exit_code =
                                    term.terminate_and_reap(TEARDOWN_JOIN_TIMEOUT).await;
                                match send_frame_cancellable(
                                    &ctx,
                                    &stream_tx,
                                    BusFrame::Terminal(TerminalMessage::Exited {
                                        terminal_id,
                                        exit_code,
                                        reason: Some("closed_by_client".to_string()),
                                    }),
                                ).await {
                                    Ok(SendOutcome::Sent) => {}
                                    Ok(SendOutcome::StreamClosed) => break Ok(()),
                                    Err(err) => break Err(err),
                                }
                            }
                        }

                        TerminalMessage::Opened { terminal_id, .. }
                        | TerminalMessage::Output { terminal_id, .. }
                        | TerminalMessage::Exited { terminal_id, .. }
                        | TerminalMessage::Error { terminal_id, .. } => {
                            send_err_or_break!(
                                terminal_id,
                                "客户端不允许发送服务端专用终端帧"
                            );
                        }
                    }
                }
            }
        };

        // Drop internal_rx FIRST so any background tasks trying to enqueue events unblock immediately.
        drop(internal_rx);
        // Forcibly terminate every remaining child PTY process tree & reclaim all handles before returning.
        shutdown_all_terminals(&mut terminals).await;

        exit_result
    }
}

async fn wait_watch_true(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

fn wait_oneshot_blocking(mut rx: oneshot::Receiver<()>, timeout: Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match rx.try_recv() {
            Ok(()) => return true,
            Err(oneshot::error::TryRecvError::Closed) => return true,
            Err(oneshot::error::TryRecvError::Empty) => {
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_size_validation_enforces_bounds() {
        assert!(validate_terminal_size(80, 24).is_ok());
        assert!(validate_terminal_size(MIN_TERMINAL_COLS, MIN_TERMINAL_ROWS).is_ok());
        assert!(validate_terminal_size(MAX_TERMINAL_COLS, MAX_TERMINAL_ROWS).is_ok());
        assert!(validate_terminal_size(0, 24).is_err());
        assert!(validate_terminal_size(80, 0).is_err());
        assert!(validate_terminal_size(1, 24).is_err());
        assert!(validate_terminal_size(MAX_TERMINAL_COLS + 1, 24).is_err());
        assert!(validate_terminal_size(80, MAX_TERMINAL_ROWS + 1).is_err());
    }

    #[test]
    fn safe_cwd_rejects_traversal_relative_nonexistent_and_control_chars() {
        assert!(resolve_safe_cwd(None).is_ok());
        assert!(resolve_safe_cwd(Some("")).is_ok());
        assert!(resolve_safe_cwd(Some("   ")).is_err());
        assert!(resolve_safe_cwd(Some("relative/path")).is_err());
        assert!(resolve_safe_cwd(Some("bad\0path")).is_err());
        assert!(resolve_safe_cwd(Some("bad\npath")).is_err());

        let temp = std::env::temp_dir();
        let temp_str = temp.to_string_lossy().into_owned();
        assert!(resolve_safe_cwd(Some(&temp_str)).is_ok());

        let traversal = format!("{temp_str}{}..", std::path::MAIN_SEPARATOR);
        assert!(resolve_safe_cwd(Some(&traversal)).is_err());

        #[cfg(windows)]
        {
            assert!(resolve_safe_cwd(Some(r"\\127.0.0.1\c$")).is_err());
            assert!(resolve_safe_cwd(Some(r"\\.\PhysicalDrive0")).is_err());
            assert!(resolve_safe_cwd(Some(r"\\?\C:\Windows")).is_err());
        }
    }

    #[test]
    fn safe_shell_resolves_default_and_blocks_arbitrary_binaries() {
        let default_shell = resolve_safe_shell(None).expect("default system shell must resolve");
        assert!(!default_shell.trim().is_empty());

        assert!(resolve_safe_shell(Some("sudo")).is_err());
        assert!(resolve_safe_shell(Some("calc.exe")).is_err());
        assert!(resolve_safe_shell(Some("cmd.exe\0/c calc")).is_err());
        assert!(resolve_safe_shell(Some("   ")).is_err());

        #[cfg(windows)]
        {
            assert!(resolve_safe_shell(Some("cmd.exe")).is_ok());
            assert!(resolve_safe_shell(Some("powershell.exe")).is_ok());
            assert!(resolve_safe_shell(Some(r"\\attacker\share\cmd.exe")).is_err());
        }
    }
}
