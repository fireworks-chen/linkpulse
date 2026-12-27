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
#[cfg(unix)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TerminalSize {
    cols: u16,
    rows: u16,
}

trait TerminalMaster: Send {
    fn resize(&self, size: TerminalSize) -> Result<(), String>;
}

trait TerminalChild: Send {
    fn wait(&mut self) -> Result<Option<i32>, String>;
}

trait TerminalKiller: Send + Sync {
    fn kill(&mut self);
}

fn validate_terminal_size(cols: u16, rows: u16) -> Result<TerminalSize, String> {
    if !(MIN_TERMINAL_COLS..=MAX_TERMINAL_COLS).contains(&cols)
        || !(MIN_TERMINAL_ROWS..=MAX_TERMINAL_ROWS).contains(&rows)
    {
        return Err(format!(
            "终端尺寸超出允许范围: cols={cols} (允许 {MIN_TERMINAL_COLS}..={MAX_TERMINAL_COLS}), rows={rows} (允许 {MIN_TERMINAL_ROWS}..={MAX_TERMINAL_ROWS})"
        ));
    }
    Ok(TerminalSize { cols, rows })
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
// Platform process-tree isolation, ConPTY / PTY spawn & forced termination
// ---------------------------------------------------------------------------

#[cfg(windows)]
mod process_tree {
    use std::ffi::{c_void, OsStr, OsString};
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::mem;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{FromRawHandle, RawHandle};
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex, OnceLock};

    /// Serializes Win32 ConPTY creation/teardown (`CreatePseudoConsole`/`ClosePseudoConsole`)
    /// process-wide to prevent concurrent `kernelbase.dll` ConPTY heap corruption on Windows 11.
    fn conpty_lifecycle_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    use tokio::sync::watch;

    use super::{SpawnedPtyParts, TerminalChild, TerminalKiller, TerminalMaster, TerminalSize};

    const S_OK: i32 = 0;
    const INVALID_HANDLE_VALUE: RawHandle = -1isize as RawHandle;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const WAIT_OBJECT_0: u32 = 0;
    const RESUME_THREAD_FAILED: u32 = u32::MAX;

    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
    const EXTENDED_STARTUPINFO_PRESENT: u32 = 0x0008_0000;
    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
    const STARTF_USESTDHANDLES: u32 = 0x0000_0100;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Coord {
        x: i16,
        y: i16,
    }

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: u32,
        lp_reserved: *mut u16,
        lp_desktop: *mut u16,
        lp_title: *mut u16,
        dw_x: u32,
        dw_y: u32,
        dw_x_size: u32,
        dw_y_size: u32,
        dw_x_count_chars: u32,
        dw_y_count_chars: u32,
        dw_fill_attribute: u32,
        dw_flags: u32,
        w_show_window: u16,
        cb_reserved2: u16,
        lp_reserved2: *mut u8,
        h_std_input: RawHandle,
        h_std_output: RawHandle,
        h_std_error: RawHandle,
    }

    #[repr(C)]
    struct StartupInfoExW {
        startup_info: StartupInfoW,
        lp_attribute_list: *mut c_void,
    }

    #[repr(C)]
    struct ProcessInformation {
        h_process: RawHandle,
        h_thread: RawHandle,
        dw_process_id: u32,
        dw_thread_id: u32,
    }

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
        fn CreatePipe(
            h_read_pipe: *mut RawHandle,
            h_write_pipe: *mut RawHandle,
            lp_pipe_attributes: *mut SecurityAttributes,
            n_size: u32,
        ) -> i32;
        fn CreatePseudoConsole(
            size: Coord,
            h_input: RawHandle,
            h_output: RawHandle,
            dw_flags: u32,
            ph_pc: *mut RawHandle,
        ) -> i32;
        fn ResizePseudoConsole(h_pc: RawHandle, size: Coord) -> i32;
        fn ClosePseudoConsole(h_pc: RawHandle);
        fn InitializeProcThreadAttributeList(
            lp_attribute_list: *mut c_void,
            dw_attribute_count: u32,
            dw_flags: u32,
            lp_size: *mut usize,
        ) -> i32;
        fn UpdateProcThreadAttribute(
            lp_attribute_list: *mut c_void,
            dw_flags: u32,
            attribute: usize,
            lp_value: *mut c_void,
            cb_size: usize,
            lp_previous_value: *mut c_void,
            lp_return_size: *mut usize,
        ) -> i32;
        fn DeleteProcThreadAttributeList(lp_attribute_list: *mut c_void);
        fn CreateProcessW(
            lp_application_name: *const u16,
            lp_command_line: *mut u16,
            lp_process_attributes: *mut SecurityAttributes,
            lp_thread_attributes: *mut SecurityAttributes,
            b_inherit_handles: i32,
            dw_creation_flags: u32,
            lp_environment: *mut c_void,
            lp_current_directory: *const u16,
            lp_startup_info: *mut StartupInfoW,
            lp_process_information: *mut ProcessInformation,
        ) -> i32;
        fn ResumeThread(h_thread: RawHandle) -> u32;
        fn TerminateProcess(h_process: RawHandle, u_exit_code: u32) -> i32;
        fn WaitForSingleObject(h_handle: RawHandle, dw_milliseconds: u32) -> u32;
        fn GetExitCodeProcess(h_process: RawHandle, lp_exit_code: *mut u32) -> i32;
        fn CloseHandle(h_object: RawHandle) -> i32;
        #[cfg(test)]
        fn IsProcessInJob(
            process_handle: RawHandle,
            job_handle: RawHandle,
            result: *mut i32,
        ) -> i32;
    }

    struct OwnedWinHandle(RawHandle);

    unsafe impl Send for OwnedWinHandle {}
    unsafe impl Sync for OwnedWinHandle {}

    impl OwnedWinHandle {
        fn raw(&self) -> RawHandle {
            self.0
        }

        fn into_raw(mut self) -> RawHandle {
            let h = self.0;
            self.0 = ptr::null_mut();
            h
        }
    }

    impl Drop for OwnedWinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub(crate) struct OwnedJobHandle(RawHandle);

    // Win32 kernel Job Object handles can safely be sent/synchronized across threads.
    unsafe impl Send for OwnedJobHandle {}
    unsafe impl Sync for OwnedJobHandle {}

    impl OwnedJobHandle {
        pub(crate) fn create_kill_on_close() -> Result<Self, String> {
            unsafe {
                let raw_job = CreateJobObjectW(ptr::null_mut(), ptr::null());
                if raw_job.is_null() {
                    return Err(format!(
                        "创建 Windows Job Object 失败: {}",
                        io::Error::last_os_error()
                    ));
                }
                let job = Self(raw_job);
                let mut info: JobObjectExtendedLimitInformation = mem::zeroed();
                info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let set_ok = SetInformationJobObject(
                    job.0,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    &info as *const _ as *const c_void,
                    mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                if set_ok == 0 {
                    return Err(format!(
                        "配置 Windows Job Object (KILL_ON_JOB_CLOSE) 失败: {}",
                        io::Error::last_os_error()
                    ));
                }
                Ok(job)
            }
        }

        pub(crate) fn raw(&self) -> RawHandle {
            self.0
        }
    }

    impl Drop for OwnedJobHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    /// Mandatory Windows Job Object process-tree guard (zero silent fallback).
    pub struct ProcessTreeGuard {
        job: Mutex<Option<OwnedJobHandle>>,
    }

    impl ProcessTreeGuard {
        fn from_job(job: OwnedJobHandle) -> Self {
            Self {
                job: Mutex::new(Some(job)),
            }
        }

        /// Synchronously terminates the Job Object and closes its handle (KILL_ON_JOB_CLOSE).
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

        /// Terminates the entire confined process tree via the mandatory Win32 Job Object.
        pub fn terminate_blocking(&self, _reaped: &AtomicBool) {
            let _ = self.terminate_fast();
        }
    }

    struct ProcThreadAttrList {
        buf: Vec<usize>,
        initialized: bool,
    }

    impl ProcThreadAttrList {
        fn new_for_conpty(hpcon: RawHandle) -> Result<Self, String> {
            let mut bytes_required: usize = 0;
            unsafe {
                let _ = InitializeProcThreadAttributeList(
                    ptr::null_mut(),
                    1,
                    0,
                    &mut bytes_required,
                );
            }
            if bytes_required == 0 {
                return Err(format!(
                    "查询 ConPTY ProcThreadAttributeList 大小失败: {}",
                    io::Error::last_os_error()
                ));
            }
            let word_len = bytes_required.div_ceil(mem::size_of::<usize>());
            let mut list = Self {
                buf: vec![0usize; word_len],
                initialized: false,
            };
            let init_ok = unsafe {
                InitializeProcThreadAttributeList(
                    list.buf.as_mut_ptr() as *mut c_void,
                    1,
                    0,
                    &mut bytes_required,
                )
            };
            if init_ok == 0 {
                return Err(format!(
                    "初始化 ConPTY ProcThreadAttributeList 失败: {}",
                    io::Error::last_os_error()
                ));
            }
            list.initialized = true;

            let update_ok = unsafe {
                UpdateProcThreadAttribute(
                    list.buf.as_mut_ptr() as *mut c_void,
                    0,
                    PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                    hpcon,
                    mem::size_of::<RawHandle>(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            if update_ok == 0 {
                return Err(format!(
                    "绑定 ConPTY 属性至 ProcThreadAttributeList 失败: {}",
                    io::Error::last_os_error()
                ));
            }
            Ok(list)
        }

        fn as_mut_ptr(&mut self) -> *mut c_void {
            self.buf.as_mut_ptr() as *mut c_void
        }
    }

    impl Drop for ProcThreadAttrList {
        fn drop(&mut self) {
            if self.initialized {
                unsafe {
                    DeleteProcThreadAttributeList(self.buf.as_mut_ptr() as *mut c_void);
                }
            }
        }
    }

    struct WinConPtyMaster {
        hpcon: RawHandle,
    }

    unsafe impl Send for WinConPtyMaster {}

    impl Drop for WinConPtyMaster {
        fn drop(&mut self) {
            if !self.hpcon.is_null() && self.hpcon != INVALID_HANDLE_VALUE {
                let _guard = conpty_lifecycle_lock()
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                unsafe {
                    ClosePseudoConsole(self.hpcon);
                }
            }
        }
    }

    impl TerminalMaster for WinConPtyMaster {
        fn resize(&self, size: TerminalSize) -> Result<(), String> {
            let coord = Coord {
                x: size.cols as i16,
                y: size.rows as i16,
            };
            let hr = unsafe { ResizePseudoConsole(self.hpcon, coord) };
            if hr != S_OK {
                return Err(format!(
                    "ResizePseudoConsole 失败: HRESULT=0x{:08x}",
                    hr as u32
                ));
            }
            Ok(())
        }
    }

    struct WinConPtyChild {
        proc_handle: Arc<OwnedWinHandle>,
    }

    impl TerminalChild for WinConPtyChild {
        fn wait(&mut self) -> Result<Option<i32>, String> {
            let wait_res = unsafe { WaitForSingleObject(self.proc_handle.raw(), INFINITE) };
            if wait_res != WAIT_OBJECT_0 {
                return Err(format!(
                    "等待终端进程退出失败 (status={wait_res}): {}",
                    io::Error::last_os_error()
                ));
            }
            let mut exit_code: u32 = 0;
            let ok = unsafe { GetExitCodeProcess(self.proc_handle.raw(), &mut exit_code) };
            if ok == 0 {
                return Ok(None);
            }
            Ok(Some(exit_code as i32))
        }
    }

    struct WinConPtyKiller {
        proc_handle: Arc<OwnedWinHandle>,
    }

    impl TerminalKiller for WinConPtyKiller {
        fn kill(&mut self) {
            unsafe {
                let _ = TerminateProcess(self.proc_handle.raw(), 1);
            }
        }
    }

    fn create_anonymous_pipe() -> Result<(OwnedWinHandle, OwnedWinHandle), String> {
        let mut sa = SecurityAttributes {
            n_length: mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: ptr::null_mut(),
            b_inherit_handle: 0,
        };
        let mut read_h: RawHandle = ptr::null_mut();
        let mut write_h: RawHandle = ptr::null_mut();
        let ok = unsafe { CreatePipe(&mut read_h, &mut write_h, &mut sa, 0) };
        if ok == 0 {
            return Err(format!(
                "创建 ConPTY 匿名管道失败: {}",
                io::Error::last_os_error()
            ));
        }
        Ok((OwnedWinHandle(read_h), OwnedWinHandle(write_h)))
    }

    fn encode_wide_nul(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn build_unicode_env_block() -> Vec<u16> {
        let mut entries: Vec<(OsString, OsString)> = Vec::new();
        let mut has_term = false;
        for (k, v) in std::env::vars_os() {
            if k.to_string_lossy().eq_ignore_ascii_case("TERM") {
                if !has_term {
                    entries.push((OsString::from("TERM"), OsString::from("xterm-256color")));
                    has_term = true;
                }
            } else {
                entries.push((k, v));
            }
        }
        if !has_term {
            entries.push((OsString::from("TERM"), OsString::from("xterm-256color")));
        }

        // Windows requires Unicode environment blocks to be sorted case-insensitively by name.
        entries.sort_by(|(a, _), (b, _)| {
            a.to_string_lossy()
                .to_ascii_uppercase()
                .cmp(&b.to_string_lossy().to_ascii_uppercase())
        });

        let mut block: Vec<u16> = Vec::new();
        for (k, v) in entries {
            block.extend(k.encode_wide());
            block.push(b'=' as u16);
            block.extend(v.encode_wide());
            block.push(0);
        }
        if block.is_empty() {
            block.push(0);
        }
        block.push(0);
        block
    }

    /// Assigns a `CREATE_SUSPENDED` process to `job_handle` BEFORE calling `ResumeThread`.
    ///
    /// Fail-closed: if `AssignProcessToJobObject`, pre-resume cancellation check, or
    /// `ResumeThread` fails, the suspended process is immediately terminated and reaped and
    /// `Err(...)` is returned with ZERO fallback without Job confinement.
    pub(crate) fn assign_raw_job_and_resume_or_terminate(
        job_handle: RawHandle,
        proc_handle: RawHandle,
        thread_handle: RawHandle,
        cancel_rx: &watch::Receiver<bool>,
    ) -> Result<(), String> {
        let assign_ok = unsafe { AssignProcessToJobObject(job_handle, proc_handle) };
        if assign_ok == 0 {
            let err = io::Error::last_os_error();
            unsafe {
                let _ = TerminateProcess(proc_handle, 1);
                let _ = WaitForSingleObject(proc_handle, 3_000);
            }
            return Err(format!(
                "将挂起终端进程绑定至 Windows Job Object 失败，已强制中止启动: {err}"
            ));
        }

        // Re-check cancellation BEFORE resuming any instruction in the child shell.
        if *cancel_rx.borrow() {
            unsafe {
                let _ = TerminateJobObject(job_handle, 1);
                let _ = TerminateProcess(proc_handle, 1);
                let _ = WaitForSingleObject(proc_handle, 3_000);
            }
            return Err("会话在启动终端期间已取消或撤销".to_string());
        }

        let prev_suspend_count = unsafe { ResumeThread(thread_handle) };
        if prev_suspend_count == RESUME_THREAD_FAILED {
            let err = io::Error::last_os_error();
            unsafe {
                let _ = TerminateJobObject(job_handle, 1);
                let _ = TerminateProcess(proc_handle, 1);
                let _ = WaitForSingleObject(proc_handle, 3_000);
            }
            return Err(format!(
                "恢复已绑定 Job Object 的终端主线程失败，已强制中止: {err}"
            ));
        }

        Ok(())
    }

    pub(crate) fn spawn_local_pty_blocking(
        size: TerminalSize,
        shell: String,
        cwd: PathBuf,
        cancel_rx: watch::Receiver<bool>,
    ) -> Result<SpawnedPtyParts, String> {
        if *cancel_rx.borrow() {
            return Err("会话已取消或撤销".to_string());
        }

        // 1. Create the Windows Job Object (KILL_ON_JOB_CLOSE) FIRST — fail-closed if unavailable.
        let job = OwnedJobHandle::create_kill_on_close()?;

        // 2. Create anonymous ConPTY I/O pipes and instantiate the PseudoConsole.
        let (pty_in_read, pty_in_write) = create_anonymous_pipe()?;
        let (pty_out_read, pty_out_write) = create_anonymous_pipe()?;

        let mut hpcon: RawHandle = INVALID_HANDLE_VALUE;
        let hr = {
            let _guard = conpty_lifecycle_lock()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            unsafe {
                CreatePseudoConsole(
                    Coord {
                        x: size.cols as i16,
                        y: size.rows as i16,
                    },
                    pty_in_read.raw(),
                    pty_out_write.raw(),
                    0,
                    &mut hpcon,
                )
            }
        };
        // CRITICAL: Close the ConPTY-side pipe ends in this process immediately after
        // CreatePseudoConsole duplicates them so ClosePseudoConsole cleanly signals EOF.
        drop(pty_in_read);
        drop(pty_out_write);

        if hr != S_OK || hpcon.is_null() || hpcon == INVALID_HANDLE_VALUE {
            return Err(format!(
                "创建 Windows ConPTY 失败: HRESULT=0x{:08x}",
                hr as u32
            ));
        }
        let master = WinConPtyMaster { hpcon };

        // 3. Attach HPCON via ProcThreadAttributeList + STARTUPINFOEXW.
        let mut attr_list = ProcThreadAttrList::new_for_conpty(master.hpcon)?;
        let mut si: StartupInfoExW = unsafe { mem::zeroed() };
        si.startup_info.cb = mem::size_of::<StartupInfoExW>() as u32;
        si.startup_info.dw_flags = STARTF_USESTDHANDLES;
        si.startup_info.h_std_input = INVALID_HANDLE_VALUE;
        si.startup_info.h_std_output = INVALID_HANDLE_VALUE;
        si.startup_info.h_std_error = INVALID_HANDLE_VALUE;
        si.lp_attribute_list = attr_list.as_mut_ptr();

        let app_wide = encode_wide_nul(OsStr::new(&shell));
        let quoted_cmd = format!("\"{shell}\"");
        let mut cmd_wide = encode_wide_nul(OsStr::new(&quoted_cmd));
        let cwd_wide = encode_wide_nul(cwd.as_os_str());
        let mut env_block = build_unicode_env_block();

        let mut pi: ProcessInformation = unsafe { mem::zeroed() };

        // 4. Spawn shell process SUSPENDED so zero user-mode instructions run before Job assignment.
        let created = unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
                env_block.as_mut_ptr() as *mut c_void,
                cwd_wide.as_ptr(),
                &mut si.startup_info,
                &mut pi,
            )
        };
        // Attribute list is only required across CreateProcessW.
        drop(attr_list);

        if created == 0 {
            let err = io::Error::last_os_error();
            return Err(format!("以挂起模式启动本地 Shell `{shell}` 失败: {err}"));
        }

        let proc_handle = Arc::new(OwnedWinHandle(pi.h_process));
        let thread_handle = OwnedWinHandle(pi.h_thread);
        let pid = Some(pi.dw_process_id);

        // 5. Assign the suspended process to the Job Object BEFORE ResumeThread (fail-closed!).
        if let Err(err) = assign_raw_job_and_resume_or_terminate(
            job.raw(),
            proc_handle.raw(),
            thread_handle.raw(),
            &cancel_rx,
        ) {
            drop(thread_handle);
            drop(master);
            drop(proc_handle);
            drop(job);
            return Err(err);
        }
        drop(thread_handle);

        let process_tree = ProcessTreeGuard::from_job(job);

        // Final post-resume cancellation check to close any cancel-vs-resume race window.
        if *cancel_rx.borrow() {
            let reaped = AtomicBool::new(false);
            process_tree.terminate_blocking(&reaped);
            unsafe {
                let _ = TerminateProcess(proc_handle.raw(), 1);
            }
            drop(master);
            unsafe {
                let _ = WaitForSingleObject(proc_handle.raw(), 3_000);
            }
            return Err("会话在启动终端期间已取消或撤销".to_string());
        }

        let reader_file = unsafe { File::from_raw_handle(pty_out_read.into_raw()) };
        let writer_file = unsafe { File::from_raw_handle(pty_in_write.into_raw()) };

        Ok(SpawnedPtyParts {
            shell,
            pid,
            master: Box::new(master),
            reader: Box::new(reader_file) as Box<dyn Read + Send>,
            writer: Box::new(writer_file) as Box<dyn Write + Send>,
            child: Box::new(WinConPtyChild {
                proc_handle: Arc::clone(&proc_handle),
            }),
            killer: Box::new(WinConPtyKiller { proc_handle }),
            process_tree,
        })
    }

    #[cfg(test)]
    pub(crate) fn test_helpers_verify_fail_closed_and_job_membership() {
        // 1. Fail-closed verification: spawn a suspended cmd.exe and pass a NULL/invalid job handle.
        //    `assign_raw_job_and_resume_or_terminate` MUST fail AND immediately terminate the
        //    suspended process (never falling back to an unconfined process).
        let cmd_path = super::resolve_safe_shell(Some("cmd.exe")).expect("resolve cmd.exe");
        let app_wide = encode_wide_nul(OsStr::new(&cmd_path));
        let mut cmd_wide = encode_wide_nul(OsStr::new(&format!("\"{cmd_path}\" /c exit 0")));
        let mut si: StartupInfoW = unsafe { mem::zeroed() };
        si.cb = mem::size_of::<StartupInfoW>() as u32;
        let mut pi: ProcessInformation = unsafe { mem::zeroed() };
        let ok = unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                CREATE_SUSPENDED,
                ptr::null_mut(),
                ptr::null(),
                &mut si,
                &mut pi,
            )
        };
        assert_ne!(ok, 0, "CreateProcessW(CREATE_SUSPENDED) failed");
        let proc_h = OwnedWinHandle(pi.h_process);
        let thread_h = OwnedWinHandle(pi.h_thread);
        let (_cancel_tx, cancel_rx) = watch::channel(false);

        let err = assign_raw_job_and_resume_or_terminate(
            ptr::null_mut(),
            proc_h.raw(),
            thread_h.raw(),
            &cancel_rx,
        )
        .expect_err("null/invalid Job Object MUST fail closed");
        assert!(
            err.contains("Job Object"),
            "expected Job Object fail-closed diagnostic, got: {err}"
        );
        // Suspended process MUST already be terminated (wait succeeds immediately with code 1).
        let wait_status = unsafe { WaitForSingleObject(proc_h.raw(), 2_000) };
        assert_eq!(
            wait_status, WAIT_OBJECT_0,
            "failed job assignment MUST terminate the suspended process immediately"
        );
        let mut exit_code = 0u32;
        assert_ne!(unsafe { GetExitCodeProcess(proc_h.raw(), &mut exit_code) }, 0);
        assert_eq!(exit_code, 1);

        // 2. Positive verification: valid Job Object binds suspended process BEFORE ResumeThread,
        //    and `IsProcessInJob` confirms mandatory membership.
        let job = OwnedJobHandle::create_kill_on_close().expect("create Job Object");
        let mut cmd_wide2 = encode_wide_nul(OsStr::new(&format!("\"{cmd_path}\" /c exit 0")));
        let mut pi2: ProcessInformation = unsafe { mem::zeroed() };
        let ok2 = unsafe {
            CreateProcessW(
                app_wide.as_ptr(),
                cmd_wide2.as_mut_ptr(),
                ptr::null_mut(),
                ptr::null_mut(),
                0,
                CREATE_SUSPENDED,
                ptr::null_mut(),
                ptr::null(),
                &mut si,
                &mut pi2,
            )
        };
        assert_ne!(ok2, 0, "second CreateProcessW(CREATE_SUSPENDED) failed");
        let proc_h2 = OwnedWinHandle(pi2.h_process);
        let thread_h2 = OwnedWinHandle(pi2.h_thread);

        assign_raw_job_and_resume_or_terminate(
            job.raw(),
            proc_h2.raw(),
            thread_h2.raw(),
            &cancel_rx,
        )
        .expect("valid Job Object assignment + ResumeThread must succeed");

        let mut in_job: i32 = 0;
        let query_ok = unsafe { IsProcessInJob(proc_h2.raw(), job.raw(), &mut in_job) };
        assert_ne!(query_ok, 0, "IsProcessInJob query failed");
        assert_ne!(in_job, 0, "spawned process MUST be confined in our Job Object");

        let wait_status2 = unsafe { WaitForSingleObject(proc_h2.raw(), 5_000) };
        assert_eq!(wait_status2, WAIT_OBJECT_0, "resumed cmd /c exit 0 must finish");
        let mut exit_code2 = 99u32;
        assert_ne!(unsafe { GetExitCodeProcess(proc_h2.raw(), &mut exit_code2) }, 0);
        assert_eq!(exit_code2, 0);
    }
}

#[cfg(unix)]
mod process_tree {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};

    use portable_pty::{native_pty_system, Child, ChildKiller, CommandBuilder, MasterPty, PtySize};
    use tokio::sync::watch;

    use super::{SpawnedPtyParts, TerminalChild, TerminalKiller, TerminalMaster, TerminalSize};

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

    struct UnixPtyMaster(Box<dyn MasterPty + Send>);

    impl TerminalMaster for UnixPtyMaster {
        fn resize(&self, size: TerminalSize) -> Result<(), String> {
            self.0
                .resize(PtySize {
                    rows: size.rows,
                    cols: size.cols,
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .map_err(|err| format!("调整终端尺寸失败: {err}"))
        }
    }

    struct UnixPtyChild(Box<dyn Child + Send + Sync>);

    impl TerminalChild for UnixPtyChild {
        fn wait(&mut self) -> Result<Option<i32>, String> {
            self.0
                .wait()
                .map(|status| Some(status.exit_code() as i32))
                .map_err(|err| format!("等待终端进程退出失败: {err}"))
        }
    }

    struct UnixPtyKiller(Box<dyn ChildKiller + Send + Sync>);

    impl TerminalKiller for UnixPtyKiller {
        fn kill(&mut self) {
            let _ = self.0.kill();
        }
    }

    pub(crate) fn spawn_local_pty_blocking(
        size: TerminalSize,
        shell: String,
        cwd: PathBuf,
        cancel_rx: watch::Receiver<bool>,
    ) -> Result<SpawnedPtyParts, String> {
        if *cancel_rx.borrow() {
            return Err("会话已取消或撤销".to_string());
        }

        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: size.rows,
                cols: size.cols,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|err| format!("创建本地 PTY 失败: {err}"))?;

        let mut cmd = CommandBuilder::new(&shell);
        cmd.cwd(&cwd);
        cmd.env("TERM", "xterm-256color");

        let child_res = pair.slave.spawn_command(cmd);
        // CRITICAL: Drop slave immediately after spawning so Unix EOF refcounts work cleanly.
        drop(pair.slave);

        let mut child = child_res.map_err(|err| format!("启动本地 Shell `{shell}` 失败: {err}"))?;
        let pid = child.process_id();
        let mut killer = child.clone_killer();
        let process_tree = ProcessTreeGuard::attach(pid);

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
            master: Box::new(UnixPtyMaster(pair.master)),
            reader,
            writer,
            child: Box::new(UnixPtyChild(child)),
            killer: Box::new(UnixPtyKiller(killer)),
            process_tree,
        })
    }
}

use process_tree::{spawn_local_pty_blocking, ProcessTreeGuard};

// ---------------------------------------------------------------------------
// Active PTY terminal instance & lifecycle teardown
// ---------------------------------------------------------------------------

struct ActiveTerminal {
    terminal_id: Uuid,
    pid: Option<u32>,
    master: Arc<Mutex<Option<Box<dyn TerminalMaster>>>>,
    writer_tx: Option<mpsc::Sender<Vec<u8>>>,
    killer: Arc<Mutex<Option<Box<dyn TerminalKiller>>>>,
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
                    child_killer.kill();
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
                child_killer.kill();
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
    master: Box<dyn TerminalMaster>,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn TerminalChild>,
    killer: Box<dyn TerminalKiller>,
    process_tree: ProcessTreeGuard,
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
                                    Ok(code) => code,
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
                                master.resize(size)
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

    #[cfg(windows)]
    #[test]
    fn windows_suspended_spawn_assigns_job_before_resume_and_fails_closed() {
        process_tree::test_helpers_verify_fail_closed_and_job_membership();
    }
}
