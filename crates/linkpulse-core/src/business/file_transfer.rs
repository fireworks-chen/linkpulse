use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fmt::Write as _;
use std::io::SeekFrom;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use linkpulse_proto::{
    BusEnvelope, BusEventMessage, BusFrame, BusStreamKind, ConflictPolicy, RemoteDirEntry,
    TransferDirection, TransferItem, TransferMessage, TransferRequest, TransferSourceKind,
    TransferState,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::foundation::tls::{normalize_spki_sha256, verify_spki_sha256_constant_time};
use crate::foundation::{
    BusStream, BusinessContext, BusinessModule, FoundationError, TokenBucketLimiter, TransferSink,
};

/// Default chunk size (64 KiB) kept small so bulk transfers interleave cleanly with
/// interactive `Control` and `Terminal` frames without head-of-line blocking.
pub const DEFAULT_CHUNK_SIZE_BYTES: usize = 64 * 1024;

/// Maximum incoming chunk payload accepted per frame (1 MiB) to guard memory & HoL latency.
pub const MAX_INCOMING_CHUNK_BYTES: usize = 1024 * 1024;

/// Default sustained transfer bandwidth cap (32 MiB/s).
pub const DEFAULT_RATE_LIMIT_BYTES_PER_SEC: u64 = 32 * 1024 * 1024;

/// Default token-bucket burst allowance (64 KiB = one default chunk).
pub const DEFAULT_BURST_BYTES: u64 = DEFAULT_CHUNK_SIZE_BYTES as u64;

/// Default concurrent active file transfers allowed per manager instance.
pub const DEFAULT_MAX_CONCURRENT_TRANSFERS: usize = 2;

/// Default dedicated ordinary-user transfer subfolder name (NEVER bare `$HOME` / `%USERPROFILE%`).
pub const DEFAULT_TRANSFER_SUBDIR_NAME: &str = "LinkPulse Transfers";

/// Default upper bound on queued pending transfers accepted into [`TransferManager`].
pub const DEFAULT_MAX_PENDING_TRANSFERS: usize = 256;

/// Default upper bound on retained terminal transfer history (`Completed` / `Cancelled` / `Failed`).
pub const DEFAULT_MAX_TERMINAL_HISTORY: usize = 512;

/// Default upper bound on retained `Paused` transfer records before evicting oldest abandoned entries.
pub const DEFAULT_MAX_PAUSED_TRANSFERS: usize = 64;

/// Default retention TTL for abandoned `Paused` transfer records and staging files (30 minutes).
pub const DEFAULT_PAUSED_RETENTION_TTL: Duration = Duration::from_secs(30 * 60);

const MAX_RENAME_ATTEMPTS: usize = 10_000;

/// Configuration for the unified [`TransferManager`] kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferConfig {
    /// Ordinary-user sandbox root directory; every resolved path MUST stay inside this root.
    pub root_dir: PathBuf,
    /// Sustained bandwidth cap enforced via [`TokenBucketLimiter`] (bytes/sec).
    pub rate_limit_bytes_per_sec: u64,
    /// Burst allowance for [`TokenBucketLimiter`] (bytes).
    pub burst_bytes: u64,
    /// Outbound chunk size (bytes) used for chunked streaming & cooperative yielding.
    pub chunk_size_bytes: usize,
    /// Upper bound on concurrent active transfers (uploads + downloads).
    pub max_concurrent_transfers: usize,
    /// Upper bound on queued pending transfers before backpressure rejection.
    pub max_pending_transfers: usize,
    /// Upper bound on retained terminal transfer history entries (FIFO eviction of oldest).
    pub max_terminal_history: usize,
    /// Upper bound on retained `Paused` transfer entries (FIFO eviction of oldest paused).
    pub max_paused_transfers: usize,
    /// Maximum age of a `Paused` transfer before its record and `.lp.part`/`.meta` files expire.
    pub paused_retention_ttl: Duration,
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            root_dir: default_transfer_root_dir(),
            rate_limit_bytes_per_sec: DEFAULT_RATE_LIMIT_BYTES_PER_SEC,
            burst_bytes: DEFAULT_BURST_BYTES,
            chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
            max_concurrent_transfers: DEFAULT_MAX_CONCURRENT_TRANSFERS,
            max_pending_transfers: DEFAULT_MAX_PENDING_TRANSFERS,
            max_terminal_history: DEFAULT_MAX_TERMINAL_HISTORY,
            max_paused_transfers: DEFAULT_MAX_PAUSED_TRANSFERS,
            paused_retention_ttl: DEFAULT_PAUSED_RETENTION_TTL,
        }
    }
}

impl TransferConfig {
    pub fn with_root(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            ..Self::default()
        }
    }

    pub fn with_rate_limit(mut self, rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        self.rate_limit_bytes_per_sec = rate_bytes_per_sec.max(1);
        self.burst_bytes = burst_bytes.max(1);
        self
    }

    pub fn with_chunk_size(mut self, chunk_size_bytes: usize) -> Self {
        self.chunk_size_bytes = chunk_size_bytes.clamp(1024, MAX_INCOMING_CHUNK_BYTES);
        self
    }

    pub fn with_max_concurrent_transfers(mut self, max_concurrent_transfers: usize) -> Self {
        self.max_concurrent_transfers = max_concurrent_transfers.max(1);
        self
    }

    pub fn with_max_pending_transfers(mut self, max_pending_transfers: usize) -> Self {
        self.max_pending_transfers = max_pending_transfers.max(1);
        self
    }

    pub fn with_max_terminal_history(mut self, max_terminal_history: usize) -> Self {
        self.max_terminal_history = max_terminal_history.max(1);
        self
    }

    pub fn with_max_paused_transfers(mut self, max_paused_transfers: usize) -> Self {
        self.max_paused_transfers = max_paused_transfers.max(1);
        self
    }

    pub fn with_paused_retention_ttl(mut self, paused_retention_ttl: Duration) -> Self {
        self.paused_retention_ttl = paused_retention_ttl;
        self
    }

    fn normalized(mut self) -> Self {
        self.rate_limit_bytes_per_sec = self.rate_limit_bytes_per_sec.max(1);
        self.burst_bytes = self.burst_bytes.max(1);
        self.chunk_size_bytes = self.chunk_size_bytes.clamp(1024, MAX_INCOMING_CHUNK_BYTES);
        self.max_concurrent_transfers = self.max_concurrent_transfers.max(1);
        self.max_pending_transfers = self.max_pending_transfers.max(1);
        self.max_terminal_history = self.max_terminal_history.max(1);
        self.max_paused_transfers = self.max_paused_transfers.max(1);
        self
    }
}

/// Returns the explicitly scoped ordinary-user transfer root directory:
/// `<Downloads>/LinkPulse Transfers` (or platform `<data_dir>/LinkPulse/LinkPulse Transfers` /
/// `<temp_dir>/LinkPulse Transfers` fallback).
///
/// NEVER defaults to the bare user home directory (`$HOME` / `%USERPROFILE%`).
pub fn default_transfer_root_dir() -> PathBuf {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            let home_path = PathBuf::from(trimmed);
            let downloads = home_path.join("Downloads");
            if std::fs::symlink_metadata(&downloads)
                .map(|m| !is_symlink_or_reparse(&m) && m.is_dir())
                .unwrap_or(false)
            {
                candidates.push(downloads.join(DEFAULT_TRANSFER_SUBDIR_NAME));
            }
            #[cfg(target_os = "macos")]
            {
                candidates.push(
                    home_path
                        .join("Library")
                        .join("Application Support")
                        .join("LinkPulse")
                        .join(DEFAULT_TRANSFER_SUBDIR_NAME),
                );
            }
            #[cfg(all(unix, not(target_os = "macos")))]
            {
                if let Ok(xdg_data) = std::env::var("XDG_DATA_HOME") {
                    let t = xdg_data.trim();
                    if !t.is_empty() {
                        candidates.push(
                            PathBuf::from(t)
                                .join("linkpulse")
                                .join(DEFAULT_TRANSFER_SUBDIR_NAME),
                        );
                    }
                }
                candidates.push(
                    home_path
                        .join(".local")
                        .join("share")
                        .join("linkpulse")
                        .join(DEFAULT_TRANSFER_SUBDIR_NAME),
                );
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(local_app_data) = std::env::var("LOCALAPPDATA") {
            let t = local_app_data.trim();
            if !t.is_empty() {
                candidates.push(
                    PathBuf::from(t)
                        .join("LinkPulse")
                        .join(DEFAULT_TRANSFER_SUBDIR_NAME),
                );
            }
        }
    }
    candidates.push(std::env::temp_dir().join(DEFAULT_TRANSFER_SUBDIR_NAME));

    for dir in &candidates {
        if std::fs::symlink_metadata(dir)
            .map(|m| !is_symlink_or_reparse(&m) && m.is_dir())
            .unwrap_or(false)
        {
            return dir.clone();
        }
        if std::fs::create_dir_all(dir).is_ok()
            && std::fs::symlink_metadata(dir)
                .map(|m| !is_symlink_or_reparse(&m) && m.is_dir())
                .unwrap_or(false)
        {
            return dir.clone();
        }
    }
    candidates
        .into_iter()
        .last()
        .unwrap_or_else(|| std::env::temp_dir().join(DEFAULT_TRANSFER_SUBDIR_NAME))
}

/// Validates a single filename component (no separators, traversal, drive/ADS colons, NUL, or
/// reserved device names).
pub fn validate_file_name(file_name: &str) -> Result<String, FoundationError> {
    if file_name.is_empty() {
        return Err(FoundationError::InvalidInput("文件名不能为空".to_string()));
    }
    if file_name.contains('\0') || file_name.chars().any(|c| c.is_control()) {
        return Err(FoundationError::InvalidInput(
            "文件名包含非法控制字符".to_string(),
        ));
    }
    if file_name.contains('/') || file_name.contains('\\') {
        return Err(FoundationError::InvalidInput(format!(
            "文件名不能包含路径分隔符: {file_name}"
        )));
    }
    if file_name.contains(':') {
        return Err(FoundationError::InvalidInput(format!(
            "文件名禁止包含盘符或冒号注入: {file_name}"
        )));
    }
    if file_name == "." || file_name == ".." {
        return Err(FoundationError::InvalidInput(format!(
            "文件名不能为相对目录标识: {file_name}"
        )));
    }
    if is_all_dots_or_spaces(file_name) || is_windows_reserved_name(file_name) {
        return Err(FoundationError::InvalidInput(format!(
            "文件名包含受限或非法保留名称: {file_name}"
        )));
    }
    Ok(file_name.to_string())
}

fn is_all_dots_or_spaces(seg: &str) -> bool {
    !seg.is_empty() && seg.chars().all(|c| c == '.' || c == ' ')
}

fn is_windows_reserved_name(seg: &str) -> bool {
    let trimmed = seg.trim_end_matches(|c| c == '.' || c == ' ');
    let stem = trimmed.split('.').next().unwrap_or(trimmed);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validates and splits a relative path string into clean path segments while strictly rejecting
/// `..` components, leading `/` or `\`, drive/colon injection, UNC/device namespaces, and NUL.
fn parse_clean_relative_segments(rel_path: &str) -> Result<Vec<String>, FoundationError> {
    if rel_path.contains('\0') || rel_path.chars().any(|c| c.is_control()) {
        return Err(FoundationError::InvalidInput(
            "路径包含非法控制字符或 NUL 字节".to_string(),
        ));
    }
    if rel_path.starts_with('/') || rel_path.starts_with('\\') {
        return Err(FoundationError::InvalidInput(format!(
            "禁止绝对路径或根路径逃逸: {rel_path}"
        )));
    }

    // Platform-aware std::path component check catches Windows prefixes & root dirs explicitly.
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                return Err(FoundationError::InvalidInput(format!(
                    "禁止绝对路径或盘符前缀: {rel_path}"
                )));
            }
            Component::ParentDir => {
                return Err(FoundationError::InvalidInput(format!(
                    "禁止包含 .. 路径穿越组件: {rel_path}"
                )));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }

    let mut segments = Vec::new();
    for raw_seg in rel_path.split(['/', '\\']) {
        if raw_seg.is_empty() || raw_seg == "." {
            continue;
        }
        if raw_seg == ".." {
            return Err(FoundationError::InvalidInput(format!(
                "禁止包含 .. 路径穿越组件: {rel_path}"
            )));
        }
        if raw_seg.contains(':') {
            return Err(FoundationError::InvalidInput(format!(
                "禁止包含盘符或冒号注入: {rel_path}"
            )));
        }
        if is_all_dots_or_spaces(raw_seg) || is_windows_reserved_name(raw_seg) {
            return Err(FoundationError::InvalidInput(format!(
                "路径包含非法保留段: {raw_seg}"
            )));
        }
        segments.push(raw_seg.to_string());
    }
    Ok(segments)
}

/// Normalizes a safe relative wire path (using `/` separators) without touching disk.
pub fn normalize_relative_wire_path(rel_path: &str) -> Result<String, FoundationError> {
    let segments = parse_clean_relative_segments(rel_path)?;
    Ok(segments.join("/"))
}

/// Detects symlinks on all platforms plus NTFS junctions / mount points / reparse points on Windows.
#[cfg(windows)]
fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Resolves `rel_path` strictly inside ordinary-user `root_dir`.
///
/// Enforces:
/// - No `..` components, no absolute/UNC/device paths, no Windows drive/ADS `:` injection, no NUL;
/// - Handle-anchored traversal (`openat(O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)` on Unix;
///   `CreateFileW(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT)` +
///   `GetFinalPathNameByHandleW` on Windows) rejecting EVERY symlink, NTFS junction, mount point,
///   or reparse point at every existing component along the path;
/// - Strict confinement strictly inside `canonicalize(root_dir)`.
pub fn resolve_safe_path(root_dir: &Path, rel_path: &str) -> Result<PathBuf, FoundationError> {
    let canonical_root = std::fs::canonicalize(root_dir).map_err(|err| {
        tracing::warn!(
            root_dir = %root_dir.display(),
            error = %err,
            "Transfer root directory is not accessible"
        );
        FoundationError::InvalidInput("传输根目录不可访问".to_string())
    })?;
    if !canonical_root.is_dir() {
        tracing::warn!(
            root_dir = %root_dir.display(),
            "Transfer root path is not a directory"
        );
        return Err(FoundationError::InvalidInput(
            "传输根目录必须是有效目录".to_string(),
        ));
    }

    let segments = parse_clean_relative_segments(rel_path)?;
    if segments.is_empty() {
        return Ok(canonical_root);
    }

    // Walk all existing directory components with handle-anchored containment checks.
    let mut existing_dir_count = 0usize;
    let mut probe = canonical_root.clone();
    for seg in &segments {
        let candidate = probe.join(seg);
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(FoundationError::InvalidInput(format!(
                        "检测到符号链接或重解析点，已拒绝访问: {rel_path}"
                    )));
                }
                if meta.is_dir() {
                    existing_dir_count += 1;
                    probe = candidate;
                } else {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                tracing::warn!(
                    candidate = %candidate.display(),
                    rel_path = %rel_path,
                    error = %err,
                    "Failed to inspect path metadata"
                );
                return Err(FoundationError::Io("读取目标路径元数据失败".to_string()));
            }
        }
    }

    let anchored = ConfinedDir::open_under_root(&canonical_root, &segments[..existing_dir_count], false)?;
    let mut current = anchored.path().to_path_buf();

    if existing_dir_count < segments.len() {
        let leaf_seg = &segments[existing_dir_count];
        // If this segment exists (must be a non-directory leaf or symlink), verify via anchored dir handle.
        if existing_dir_count + 1 == segments.len() {
            match anchored.check_existing_leaf_no_reparse(leaf_seg) {
                Ok(Some(leaf_path)) => {
                    current = leaf_path;
                }
                Ok(None) => {
                    current.push(leaf_seg);
                }
                Err(err) => return Err(err),
            }
        } else {
            // Intermediate non-existent (or non-dir) segment: ensure it isn't a symlink/reparse point.
            if anchored.check_existing_leaf_no_reparse(leaf_seg)?.is_some() {
                return Err(FoundationError::InvalidInput(format!(
                    "路径中间段不是有效目录: {rel_path}"
                )));
            }
            for seg in &segments[existing_dir_count..] {
                current.push(seg);
            }
        }
    }

    if !current.starts_with(&canonical_root) {
        return Err(FoundationError::InvalidInput(format!(
            "目标路径越界 root_dir: {rel_path}"
        )));
    }

    Ok(current)
}

/// Splits a path strictly under `canonical_root` into `(parent_segments, leaf_file_name)`.
fn split_confined_target(
    canonical_root: &Path,
    target_path: &Path,
) -> Result<(Vec<String>, String), FoundationError> {
    let rel = target_path.strip_prefix(canonical_root).map_err(|_| {
        FoundationError::InvalidInput("目标路径未落在规范传输根目录内".to_string())
    })?;
    let mut segments = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    FoundationError::InvalidInput("路径包含无效 UTF-8 字符".to_string())
                })?;
                if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains('\\') || s.contains('\0') {
                    return Err(FoundationError::InvalidInput("检测到非法路径段".to_string()));
                }
                segments.push(s.to_string());
            }
            Component::CurDir => {}
            _ => {
                return Err(FoundationError::InvalidInput(
                    "检测到非法路径组件".to_string(),
                ));
            }
        }
    }
    let leaf = segments.pop().ok_or_else(|| {
        FoundationError::InvalidInput("目标路径缺少有效文件名".to_string())
    })?;
    Ok((segments, leaf))
}

/// Handle-anchored directory reference confined strictly inside `canonical_root` (C09).
///
/// - On Unix: traverses component-by-component from `canonical_root` using
///   `openat(O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)` (and `mkdirat` when creating),
///   holding a live directory `OwnedFd` so subsequent `openat` / `renameat` / `linkat` / `unlinkat`
///   operations never re-traverse untrusted parent pathnames.
/// - On Windows: opens and verifies every directory component from `canonical_root` down to the
///   leaf directory using `CreateFileW(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)`
///   WITHOUT `FILE_SHARE_DELETE` (pinning every ancestor directory against concurrent rename or
///   junction replacement in the NTFS kernel) and verifies each live directory handle via
///   `GetFinalPathNameByHandleW` to prove strict containment and direct parent-child lineage.
struct ConfinedDir {
    #[cfg(windows)]
    canonical_root: PathBuf,
    dir_path: PathBuf,
    #[cfg(windows)]
    _pinned_handles: Vec<std::fs::File>,
    #[cfg(unix)]
    dir_fd: std::os::unix::io::OwnedFd,
}

#[cfg(windows)]
mod win_confined {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};

    pub const GENERIC_READ: u32 = 0x8000_0000;
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    pub const DELETE: u32 = 0x0001_0000;
    pub const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    pub const FILE_SHARE_READ: u32 = 0x0000_0001;
    pub const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    pub const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    pub const OPEN_EXISTING: u32 = 3;
    pub const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_RENAME_INFO_CLASS: u32 = 3;
    const FILE_DISPOSITION_INFO_CLASS: u32 = 4;
    const INVALID_HANDLE_VALUE: *mut core::ffi::c_void = -1isize as *mut core::ffi::c_void;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *mut core::ffi::c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: *mut core::ffi::c_void,
        ) -> *mut core::ffi::c_void;

        fn SetFileInformationByHandle(
            hFile: *mut core::ffi::c_void,
            FileInformationClass: u32,
            lpFileInformation: *const core::ffi::c_void,
            dwBufferSize: u32,
        ) -> i32;
    }

    fn encode_wide_nul(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    /// Opens an existing directory handle with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT`.
    /// Omitting `FILE_SHARE_DELETE` pins the directory against concurrent deletion or junction swap
    /// while the returned `std::fs::File` handle remains alive.
    pub fn open_dir_handle_pinned(
        path: &Path,
        reject_reparse: bool,
    ) -> Result<(std::fs::File, PathBuf), std::io::Error> {
        let wide = encode_wide_nul(path);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 buffer alive across `CreateFileW`.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created valid Win32 file/directory handle.
        let handle = unsafe { std::fs::File::from_raw_handle(raw) };
        let meta = handle.metadata()?;
        if reject_reparse && is_symlink_or_reparse(&meta) {
            tracing::warn!(
                path = %path.display(),
                "Rejected directory symlink or reparse point"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "检测到目录符号链接或重解析点，已拒绝",
            ));
        }
        if !meta.is_dir() {
            tracing::debug!(
                path = %path.display(),
                "Expected directory handle, found non-directory"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "目标路径不是目录",
            ));
        }
        let final_path = final_path_by_handle(&handle)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        Ok((handle, final_path))
    }

    /// Opens an existing leaf node (file, directory, or reparse point) with
    /// `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` strictly to inspect its live
    /// handle metadata and kernel final path without following reparse points.
    pub fn open_existing_node_no_follow(path: &Path) -> Result<Option<std::fs::File>, std::io::Error> {
        let wide = encode_wide_nul(path);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 buffer alive across `CreateFileW`.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err);
        }
        // SAFETY: `raw` is a newly created valid Win32 handle.
        Ok(Some(unsafe { std::fs::File::from_raw_handle(raw) }))
    }

    /// Atomically renames an ALREADY-OPEN, handle-verified `std::fs::File` (opened with `DELETE`
    /// access) directly into `dst_path` using `SetFileInformationByHandle(FileRenameInfo = 3)`,
    /// eliminating source pathname reopen TOCTOU.
    pub fn rename_open_handle(
        src_file: &std::fs::File,
        dst_path: &Path,
        replace_existing: bool,
    ) -> std::io::Result<()> {
        #[repr(C)]
        struct FileRenameInfoLayout {
            replace_if_exists: u32,
            root_directory: *mut core::ffi::c_void,
            file_name_length: u32,
            file_name: [u16; 1],
        }

        let dst_wide: Vec<u16> = dst_path.as_os_str().encode_wide().collect();
        let name_bytes = dst_wide.len().checked_mul(2).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "目标文件名过长")
        })?;
        let name_bytes_u32 = u32::try_from(name_bytes).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "目标文件名超出长度限制")
        })?;

        let header_offset = core::mem::offset_of!(FileRenameInfoLayout, file_name);
        // Include trailing NUL u16 and ensure buffer >= size_of::<FileRenameInfoLayout>().
        let needed_bytes = (header_offset + name_bytes + 2)
            .max(core::mem::size_of::<FileRenameInfoLayout>());
        let word_count = needed_bytes.div_ceil(core::mem::size_of::<u64>());
        let mut aligned_buf = vec![0u64; word_count];
        let base_ptr = aligned_buf.as_mut_ptr() as *mut u8;

        // SAFETY: `aligned_buf` is 8-byte aligned and large enough for `FileRenameInfoLayout`
        // plus `dst_wide` + trailing NUL `u16`.
        unsafe {
            let info_ptr = base_ptr as *mut FileRenameInfoLayout;
            core::ptr::write(
                core::ptr::addr_of_mut!((*info_ptr).replace_if_exists),
                if replace_existing { 1 } else { 0 },
            );
            core::ptr::write(
                core::ptr::addr_of_mut!((*info_ptr).root_directory),
                core::ptr::null_mut(),
            );
            core::ptr::write(
                core::ptr::addr_of_mut!((*info_ptr).file_name_length),
                name_bytes_u32,
            );
            let dst_u16_ptr = base_ptr.add(header_offset) as *mut u16;
            core::ptr::copy_nonoverlapping(dst_wide.as_ptr(), dst_u16_ptr, dst_wide.len());
            core::ptr::write(dst_u16_ptr.add(dst_wide.len()), 0u16);
        }

        let buf_size = u32::try_from(needed_bytes).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "FileRenameInfo 缓冲区过大")
        })?;
        // SAFETY: `src_file` is an open handle and `aligned_buf` holds a valid `FILE_RENAME_INFO`
        // structure of size `buf_size`.
        let ok = unsafe {
            SetFileInformationByHandle(
                src_file.as_raw_handle(),
                FILE_RENAME_INFO_CLASS,
                base_ptr as *const core::ffi::c_void,
                buf_size,
            )
        };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn open_for_handle_rename(path: &Path) -> std::io::Result<std::fs::File> {
        let wide = encode_wide_nul(path);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 slice alive across `CreateFileW`.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                DELETE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `raw` is a newly created valid Win32 file handle.
        Ok(unsafe { std::fs::File::from_raw_handle(raw) })
    }

    /// Opens an existing leaf file with `DELETE | FILE_READ_ATTRIBUTES` and
    /// `FILE_FLAG_OPEN_REPARSE_POINT` (ZERO write access, ZERO truncation) for handle-verified
    /// deletion via [`mark_handle_for_deletion`] (C09).
    pub fn open_for_handle_delete(path: &Path) -> std::io::Result<Option<std::fs::File>> {
        let wide = encode_wide_nul(path);
        // SAFETY: `wide` is a valid NUL-terminated UTF-16 slice alive across `CreateFileW`.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                DELETE | FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                core::ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE || raw.is_null() {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::NotFound {
                return Ok(None);
            }
            return Err(err);
        }
        // SAFETY: `raw` is a newly created valid Win32 file handle.
        Ok(Some(unsafe { std::fs::File::from_raw_handle(raw) }))
    }

    /// Marks an ALREADY-OPEN, handle-verified `std::fs::File` (opened with `DELETE` access and
    /// `FILE_FLAG_OPEN_REPARSE_POINT`) for deletion via
    /// `SetFileInformationByHandle(FileDispositionInfo = 4)` without ever reopening or deleting
    /// by pathname (C09).
    pub fn mark_handle_for_deletion(file: &std::fs::File) -> std::io::Result<()> {
        #[repr(C)]
        struct FileDispositionInfo {
            delete_file: u8,
        }

        let info = FileDispositionInfo { delete_file: 1 };
        // SAFETY: `file` is a valid live handle opened with `DELETE` access and `info` is a valid
        // `FILE_DISPOSITION_INFO` struct of size `size_of::<FileDispositionInfo>()` (1 byte).
        let ok = unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FILE_DISPOSITION_INFO_CLASS,
                (&info as *const FileDispositionInfo) as *const core::ffi::c_void,
                core::mem::size_of::<FileDispositionInfo>() as u32,
            )
        };
        if ok == 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn verify_handle_in_dir(
        file: &std::fs::File,
        canonical_root: &Path,
        parent_dir_path: &Path,
        expected_name: &str,
    ) -> Result<std::fs::Metadata, FoundationError> {
        let meta = file.metadata().map_err(|err| {
            tracing::warn!(
                parent_dir = %parent_dir_path.display(),
                expected_name = %expected_name,
                error = %err,
                "Failed to query file handle metadata"
            );
            FoundationError::Io("无法解析或校验目标文件句柄".to_string())
        })?;
        if is_symlink_or_reparse(&meta) || !meta.is_file() {
            tracing::warn!(
                parent_dir = %parent_dir_path.display(),
                expected_name = %expected_name,
                "Refused symlink, reparse point, or non-regular file handle"
            );
            return Err(FoundationError::InvalidInput(
                "拒绝访问符号链接或越界目标路径".to_string(),
            ));
        }
        let final_path = final_path_by_handle(file)?;
        if !final_path.starts_with(canonical_root) {
            tracing::warn!(
                final_path = %final_path.display(),
                canonical_root = %canonical_root.display(),
                "Opened file handle escaped canonical root"
            );
            return Err(FoundationError::InvalidInput(
                "拒绝访问符号链接或越界目标路径".to_string(),
            ));
        }
        if final_path.parent() != Some(parent_dir_path) {
            tracing::warn!(
                final_path = %final_path.display(),
                parent_dir = %parent_dir_path.display(),
                "Opened file handle parent diverged from anchored directory"
            );
            return Err(FoundationError::InvalidInput(
                "无法解析或校验目标文件句柄".to_string(),
            ));
        }
        if final_path.file_name() != Some(OsStr::new(expected_name)) {
            tracing::warn!(
                final_path = %final_path.display(),
                expected_name = %expected_name,
                "Opened file handle leaf name diverged from expected target"
            );
            return Err(FoundationError::InvalidInput(
                "无法解析或校验目标文件句柄".to_string(),
            ));
        }
        Ok(meta)
    }
}

#[cfg(unix)]
mod unix_confined {
    use super::*;
    use std::ffi::{c_char, c_int, c_uint, CString};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd"
    ))]
    type UnixModeT = u16;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "netbsd"
    )))]
    type UnixModeT = u32;

    pub const O_RDONLY: c_int = 0;
    pub const O_WRONLY: c_int = 1;
    pub const O_RDWR: c_int = 2;

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    pub const O_CREAT: c_int = 0x0200;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    pub const O_CREAT: c_int = 0o100;

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    pub const O_EXCL: c_int = 0x0800;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    pub const O_EXCL: c_int = 0o200;

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    pub const O_DIRECTORY: c_int = 0x0010_0000;
    #[cfg(target_os = "freebsd")]
    pub const O_DIRECTORY: c_int = 0x0002_0000;
    #[cfg(target_os = "openbsd")]
    pub const O_DIRECTORY: c_int = 0x0002_0000;
    #[cfg(target_os = "netbsd")]
    pub const O_DIRECTORY: c_int = 0x0020_0000;
    #[cfg(all(
        not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        )),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    pub const O_DIRECTORY: c_int = 0o40000;
    #[cfg(all(
        not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        )),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    pub const O_DIRECTORY: c_int = 0o200000;

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    pub const O_CLOEXEC: c_int = 0x0100_0000;
    #[cfg(target_os = "freebsd")]
    pub const O_CLOEXEC: c_int = 0x0010_0000;
    #[cfg(target_os = "openbsd")]
    pub const O_CLOEXEC: c_int = 0x0001_0000;
    #[cfg(target_os = "netbsd")]
    pub const O_CLOEXEC: c_int = 0x0040_0000;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    )))]
    pub const O_CLOEXEC: c_int = 0o2000000;

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    pub const ELOOP: i32 = 62;
    #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
    pub const ELOOP: i32 = 40;

    extern "C" {
        fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
        fn openat(dirfd: c_int, path: *const c_char, oflag: c_int, ...) -> c_int;
        fn mkdirat(dirfd: c_int, path: *const c_char, mode: UnixModeT) -> c_int;
        fn renameat(
            olddirfd: c_int,
            oldpath: *const c_char,
            newdirfd: c_int,
            newpath: *const c_char,
        ) -> c_int;
        fn linkat(
            olddirfd: c_int,
            oldpath: *const c_char,
            newdirfd: c_int,
            newpath: *const c_char,
            flags: c_int,
        ) -> c_int;
        fn unlinkat(dirfd: c_int, pathname: *const c_char, flags: c_int) -> c_int;
    }

    fn path_to_cstring(path: &Path) -> Result<CString, FoundationError> {
        CString::new(path.as_os_str().as_bytes())
            .map_err(|_| FoundationError::InvalidInput("路径包含非法 NUL 字节".to_string()))
    }

    fn seg_to_cstring(seg: &str) -> Result<CString, FoundationError> {
        if seg.is_empty() || seg == "." || seg == ".." || seg.contains('/') || seg.contains('\0') {
            return Err(FoundationError::InvalidInput(format!("非法路径段: {seg}")));
        }
        CString::new(seg.as_bytes())
            .map_err(|_| FoundationError::InvalidInput("路径段包含非法 NUL 字节".to_string()))
    }

    pub fn open_root_dirfd(canonical_root: &Path) -> Result<OwnedFd, FoundationError> {
        let c_root = path_to_cstring(canonical_root)?;
        let flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
        // SAFETY: `c_root` is a valid NUL-terminated C string.
        let fd = unsafe { open(c_root.as_ptr(), flags) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            tracing::warn!(
                canonical_root = %canonical_root.display(),
                error = %err,
                "Failed to anchor transfer root dirfd"
            );
            return Err(FoundationError::Io("无法锚定打开传输根目录".to_string()));
        }
        // SAFETY: `fd` is a newly opened valid file descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub fn open_child_dirfd(
        parent: &OwnedFd,
        seg: &str,
        create: bool,
    ) -> Result<OwnedFd, FoundationError> {
        let c_seg = seg_to_cstring(seg)?;
        if create {
            // SAFETY: `parent` is a valid directory fd and `c_seg` is a single clean segment.
            let rc = unsafe { mkdirat(parent.as_raw_fd(), c_seg.as_ptr(), 0o700 as UnixModeT) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::AlreadyExists {
                    tracing::warn!(seg = %seg, error = %err, "mkdirat failed");
                    return Err(FoundationError::Io(format!("创建目标目录失败: {seg}")));
                }
            }
        }
        let flags = O_RDONLY | O_DIRECTORY | unix_o_nofollow_flag() | O_CLOEXEC;
        // SAFETY: `parent` is a valid directory fd and `c_seg` is a single clean segment.
        let fd = unsafe { openat(parent.as_raw_fd(), c_seg.as_ptr(), flags) };
        if fd < 0 {
            let err = std::io::Error::last_os_error();
            tracing::warn!(seg = %seg, error = %err, "openat child dirfd failed");
            if err.raw_os_error() == Some(ELOOP) {
                return Err(FoundationError::InvalidInput(
                    "拒绝访问符号链接或越界目标路径".to_string(),
                ));
            }
            return Err(FoundationError::InvalidInput(format!(
                "安全打开子目录失败: {seg}"
            )));
        }
        // SAFETY: `fd` is a newly opened valid directory file descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub fn open_file_at(
        dir_fd: &OwnedFd,
        file_name: &str,
        read: bool,
        write: bool,
        create_new: bool,
    ) -> Result<std::fs::File, std::io::Error> {
        let c_name = seg_to_cstring(file_name)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let access = match (read, write) {
            (true, true) => O_RDWR,
            (false, true) => O_WRONLY,
            _ => O_RDONLY,
        };
        let mut flags = access | unix_o_nofollow_flag() | O_CLOEXEC;
        if create_new {
            flags |= O_CREAT | O_EXCL;
        }
        // SAFETY: `dir_fd` is a valid directory fd and `c_name` is a single validated filename.
        let fd = unsafe {
            if create_new {
                openat(dir_fd.as_raw_fd(), c_name.as_ptr(), flags, 0o600 as c_uint)
            } else {
                openat(dir_fd.as_raw_fd(), c_name.as_ptr(), flags)
            }
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: `fd` is a newly opened valid file descriptor.
        Ok(unsafe { std::fs::File::from_raw_fd(fd) })
    }

    pub fn rename_file_at(
        src_dir: &OwnedFd,
        src_name: &str,
        dst_dir: &OwnedFd,
        dst_name: &str,
        replace_existing: bool,
    ) -> std::io::Result<()> {
        let c_src = seg_to_cstring(src_name)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let c_dst = seg_to_cstring(dst_name)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;

        if replace_existing {
            // SAFETY: Both directory fds and C strings are valid.
            let rc = unsafe {
                renameat(
                    src_dir.as_raw_fd(),
                    c_src.as_ptr(),
                    dst_dir.as_raw_fd(),
                    c_dst.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            return Ok(());
        }

        // Non-clobbering atomic placement via `linkat` + `unlinkat`.
        // SAFETY: Both directory fds and C strings are valid.
        let rc = unsafe {
            linkat(
                src_dir.as_raw_fd(),
                c_src.as_ptr(),
                dst_dir.as_raw_fd(),
                c_dst.as_ptr(),
                0,
            )
        };
        if rc == 0 {
            let unlink_rc = unsafe { unlinkat(src_dir.as_raw_fd(), c_src.as_ptr(), 0) };
            if unlink_rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            return Err(err);
        }
        if err.kind() == std::io::ErrorKind::Unsupported {
            let rc = unsafe {
                renameat(
                    src_dir.as_raw_fd(),
                    c_src.as_ptr(),
                    dst_dir.as_raw_fd(),
                    c_dst.as_ptr(),
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error());
            }
            return Ok(());
        }
        Err(err)
    }

    pub fn unlink_file_at_checked(dir_fd: &OwnedFd, file_name: &str) -> std::io::Result<()> {
        let c_name = seg_to_cstring(file_name)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        // SAFETY: `dir_fd` is a valid directory fd and `c_name` is a single validated filename.
        let rc = unsafe { unlinkat(dir_fd.as_raw_fd(), c_name.as_ptr(), 0) };
        if rc != 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(())
        }
    }
}

impl ConfinedDir {
    /// Opens (and optionally creates) every directory segment step-by-step from `canonical_root`
    /// using handle-anchored OS calls, rejecting any symlink, junction, or reparse point.
    fn open_under_root(
        canonical_root: &Path,
        segments: &[String],
        create: bool,
    ) -> Result<Self, FoundationError> {
        #[cfg(windows)]
        {
            let (root_handle, root_final) =
                win_confined::open_dir_handle_pinned(canonical_root, false).map_err(|err| {
                    tracing::warn!(
                        canonical_root = %canonical_root.display(),
                        error = %err,
                        "Failed to pin transfer root directory handle"
                    );
                    FoundationError::InvalidInput("无法锚定打开传输根目录".to_string())
                })?;
            if root_final != canonical_root {
                tracing::warn!(
                    canonical_root = %canonical_root.display(),
                    root_final = %root_final.display(),
                    "Transfer root handle canonical path mismatch"
                );
                return Err(FoundationError::InvalidInput(
                    "传输根目录句柄规范路径不匹配".to_string(),
                ));
            }
            let mut pinned = Vec::with_capacity(segments.len() + 1);
            pinned.push(root_handle);
            let mut current_path = root_final;

            for seg in segments {
                let next_path = current_path.join(seg);
                let (child_handle, child_final) =
                    match win_confined::open_dir_handle_pinned(&next_path, true) {
                        Ok(pair) => pair,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound && create => {
                            match std::fs::create_dir(&next_path) {
                                Ok(()) => {}
                                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                                Err(e) => {
                                    tracing::warn!(
                                        next_path = %next_path.display(),
                                        error = %e,
                                        "Failed to create confined subdirectory"
                                    );
                                    return Err(FoundationError::Io(format!(
                                        "创建目标目录失败: {seg}"
                                    )));
                                }
                            }
                            win_confined::open_dir_handle_pinned(&next_path, true).map_err(|e| {
                                tracing::warn!(
                                    next_path = %next_path.display(),
                                    error = %e,
                                    "Failed to pin newly created subdirectory"
                                );
                                FoundationError::InvalidInput(format!(
                                    "创建目录后锚定校验失败: {seg}"
                                ))
                            })?
                        }
                        Err(err) => {
                            tracing::warn!(
                                next_path = %next_path.display(),
                                error = %err,
                                "Failed to pin confined subdirectory"
                            );
                            if err.kind() == std::io::ErrorKind::InvalidInput {
                                return Err(FoundationError::InvalidInput(
                                    "拒绝访问符号链接或越界目标路径".to_string(),
                                ));
                            }
                            return Err(FoundationError::InvalidInput(format!(
                                "锚定打开子目录失败: {seg}"
                            )));
                        }
                    };
                if !child_final.starts_with(canonical_root)
                    || child_final.parent() != Some(current_path.as_path())
                {
                    return Err(FoundationError::InvalidInput(format!(
                        "子目录句柄规范路径越界或偏离锚定父目录: {seg}"
                    )));
                }
                pinned.push(child_handle);
                current_path = child_final;
            }

            Ok(Self {
                canonical_root: canonical_root.to_path_buf(),
                dir_path: current_path,
                _pinned_handles: pinned,
            })
        }

        #[cfg(unix)]
        {
            let mut current_fd = unix_confined::open_root_dirfd(canonical_root)?;
            let mut current_path = canonical_root.to_path_buf();
            for seg in segments {
                current_fd = unix_confined::open_child_dirfd(&current_fd, seg, create)?;
                current_path.push(seg);
            }
            Ok(Self {
                dir_path: current_path,
                dir_fd: current_fd,
            })
        }
    }

    fn path(&self) -> &Path {
        &self.dir_path
    }

    /// Checks whether an existing leaf entry in `self` is a valid non-symlink file or directory,
    /// returning `Ok(None)` if not found and `Err` on any symlink/reparse point.
    fn check_existing_leaf_no_reparse(
        &self,
        leaf_name: &str,
    ) -> Result<Option<PathBuf>, FoundationError> {
        #[cfg(windows)]
        {
            let candidate = self.dir_path.join(leaf_name);
            let Some(handle) = win_confined::open_existing_node_no_follow(&candidate).map_err(
                |e| {
                    tracing::warn!(
                        candidate = %candidate.display(),
                        error = %e,
                        "Failed to inspect existing leaf node"
                    );
                    FoundationError::Io("校验节点元数据失败".to_string())
                },
            )?
            else {
                return Ok(None);
            };
            let meta = handle.metadata().map_err(|e| {
                tracing::warn!(
                    candidate = %candidate.display(),
                    error = %e,
                    "Failed to stat existing leaf node"
                );
                FoundationError::Io("无法解析或校验目标文件句柄".to_string())
            })?;
            if is_symlink_or_reparse(&meta) {
                tracing::warn!(
                    candidate = %candidate.display(),
                    "Refused symlink or reparse point at existing leaf"
                );
                return Err(FoundationError::InvalidInput(
                    "拒绝访问符号链接或越界目标路径".to_string(),
                ));
            }
            let final_path = final_path_by_handle(&handle)?;
            if !final_path.starts_with(&self.canonical_root)
                || final_path.parent() != Some(self.dir_path.as_path())
            {
                tracing::warn!(
                    final_path = %final_path.display(),
                    canonical_root = %self.canonical_root.display(),
                    "Existing leaf handle escaped canonical root"
                );
                return Err(FoundationError::InvalidInput(
                    "拒绝访问符号链接或越界目标路径".to_string(),
                ));
            }
            Ok(Some(final_path))
        }

        #[cfg(unix)]
        {
            match unix_confined::open_file_at(&self.dir_fd, leaf_name, true, false, false) {
                Ok(file) => {
                    let meta = file.metadata().map_err(|err| {
                        tracing::warn!(
                            dir_path = %self.dir_path.display(),
                            leaf_name = %leaf_name,
                            error = %err,
                            "Failed to stat existing leaf node"
                        );
                        FoundationError::Io("无法解析或校验目标文件句柄".to_string())
                    })?;
                    if is_symlink_or_reparse(&meta) {
                        tracing::warn!(
                            dir_path = %self.dir_path.display(),
                            leaf_name = %leaf_name,
                            "Refused symlink at existing leaf"
                        );
                        return Err(FoundationError::InvalidInput(
                            "拒绝访问符号链接或越界目标路径".to_string(),
                        ));
                    }
                    Ok(Some(self.dir_path.join(leaf_name)))
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(err) if err.raw_os_error() == Some(unix_confined::ELOOP) => {
                    tracing::warn!(
                        dir_path = %self.dir_path.display(),
                        leaf_name = %leaf_name,
                        "Refused symlink at existing leaf (ELOOP)"
                    );
                    Err(FoundationError::InvalidInput(
                        "拒绝访问符号链接或越界目标路径".to_string(),
                    ))
                }
                Err(err) => {
                    tracing::warn!(
                        dir_path = %self.dir_path.display(),
                        leaf_name = %leaf_name,
                        error = %err,
                        "Failed to inspect existing leaf node"
                    );
                    Err(FoundationError::Io("校验节点元数据失败".to_string()))
                }
            }
        }
    }

    /// Rejects any symlink, reparse point, or directory at `dst_name` inside `self` (and rejects
    /// any existing regular file when `reject_existing == true`).
    fn ensure_commit_target_safe(
        &self,
        dst_name: &str,
        reject_existing: bool,
    ) -> Result<(), FoundationError> {
        #[cfg(windows)]
        {
            let candidate = self.dir_path.join(dst_name);
            let Some(handle) = win_confined::open_existing_node_no_follow(&candidate).map_err(
                |e| {
                    tracing::warn!(
                        candidate = %candidate.display(),
                        error = %e,
                        "Failed to inspect commit target"
                    );
                    FoundationError::Io("校验落盘目标失败".to_string())
                },
            )?
            else {
                return Ok(());
            };
            let meta = handle.metadata().map_err(|e| {
                tracing::warn!(
                    candidate = %candidate.display(),
                    error = %e,
                    "Failed to stat commit target"
                );
                FoundationError::Io("无法解析或校验目标文件句柄".to_string())
            })?;
            if is_symlink_or_reparse(&meta) {
                tracing::warn!(
                    candidate = %candidate.display(),
                    "Refused replacing symlink or reparse point commit target"
                );
                return Err(FoundationError::InvalidInput(
                    "拒绝访问符号链接或越界目标路径".to_string(),
                ));
            }
            if meta.is_dir() {
                tracing::warn!(
                    candidate = %candidate.display(),
                    "Refused overwriting directory commit target"
                );
                return Err(FoundationError::InvalidInput(
                    "落盘目标是目录，拒绝覆盖".to_string(),
                ));
            }
            let final_path = final_path_by_handle(&handle)?;
            if !final_path.starts_with(&self.canonical_root)
                || final_path.parent() != Some(self.dir_path.as_path())
            {
                tracing::warn!(
                    final_path = %final_path.display(),
                    canonical_root = %self.canonical_root.display(),
                    "Commit target handle escaped canonical root"
                );
                return Err(FoundationError::InvalidInput(
                    "拒绝访问符号链接或越界目标路径".to_string(),
                ));
            }
            if reject_existing {
                tracing::debug!(
                    candidate = %candidate.display(),
                    "Refused overwriting existing commit target"
                );
                return Err(FoundationError::InvalidInput(
                    "落盘目标文件已存在，拒绝覆盖".to_string(),
                ));
            }
            Ok(())
        }

        #[cfg(unix)]
        {
            match unix_confined::open_file_at(&self.dir_fd, dst_name, true, false, false) {
                Ok(file) => {
                    let meta = file.metadata().map_err(|err| {
                        tracing::warn!(
                            dir_path = %self.dir_path.display(),
                            dst_name = %dst_name,
                            error = %err,
                            "Failed to stat commit target"
                        );
                        FoundationError::Io("无法解析或校验目标文件句柄".to_string())
                    })?;
                    if is_symlink_or_reparse(&meta) {
                        tracing::warn!(
                            dir_path = %self.dir_path.display(),
                            dst_name = %dst_name,
                            "Refused replacing symlink commit target"
                        );
                        return Err(FoundationError::InvalidInput(
                            "拒绝访问符号链接或越界目标路径".to_string(),
                        ));
                    }
                    if meta.is_dir() {
                        return Err(FoundationError::InvalidInput(
                            "落盘目标是目录，拒绝覆盖".to_string(),
                        ));
                    }
                    if reject_existing {
                        return Err(FoundationError::InvalidInput(
                            "落盘目标文件已存在，拒绝覆盖".to_string(),
                        ));
                    }
                    Ok(())
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(err) if err.raw_os_error() == Some(unix_confined::ELOOP) => {
                    tracing::warn!(
                        dir_path = %self.dir_path.display(),
                        dst_name = %dst_name,
                        "Refused replacing symlink commit target (ELOOP)"
                    );
                    Err(FoundationError::InvalidInput(
                        "拒绝访问符号链接或越界目标路径".to_string(),
                    ))
                }
                Err(err) => {
                    tracing::warn!(
                        dir_path = %self.dir_path.display(),
                        dst_name = %dst_name,
                        error = %err,
                        "Failed to inspect commit target"
                    );
                    Err(FoundationError::Io("校验落盘目标失败".to_string()))
                }
            }
        }
    }

    /// Opens or exclusively creates a regular file strictly inside `self` with OS no-follow flags
    /// and handle verification (NEVER passes `truncate(true)`!).
    ///
    /// On Windows, when `write == true`, requests `DELETE | FILE_READ_ATTRIBUTES` alongside
    /// `GENERIC_WRITE` so the returned live handle can later be renamed atomically via
    /// `SetFileInformationByHandle(FileRenameInfo)` without reopening by pathname.
    fn open_file(
        &self,
        file_name: &str,
        read: bool,
        write: bool,
        create_new: bool,
    ) -> Result<(std::fs::File, std::fs::Metadata), FoundationError> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            let target_path = self.dir_path.join(file_name);
            let mut opts = std::fs::OpenOptions::new();
            opts.read(read).write(write).create_new(create_new);
            let mut access = win_confined::FILE_READ_ATTRIBUTES;
            if read {
                access |= win_confined::GENERIC_READ;
            }
            if write {
                access |= win_confined::GENERIC_WRITE | win_confined::DELETE;
            }
            opts.access_mode(access);
            opts.custom_flags(win_confined::FILE_FLAG_OPEN_REPARSE_POINT);

            let std_file = opts.open(&target_path).map_err(|err| {
                tracing::warn!(
                    target_path = %target_path.display(),
                    error = %err,
                    kind = ?err.kind(),
                    "Confined file open failed on Windows"
                );
                match err.kind() {
                    std::io::ErrorKind::AlreadyExists => FoundationError::InvalidInput(
                        "目标文件已存在，拒绝覆盖或截断".to_string(),
                    ),
                    std::io::ErrorKind::NotFound => {
                        FoundationError::Io("打开目标文件失败：文件不存在".to_string())
                    }
                    std::io::ErrorKind::PermissionDenied => FoundationError::Io(
                        "打开目标文件失败：文件不可访问或类型不受支持".to_string(),
                    ),
                    _ => FoundationError::Io(
                        "打开目标文件失败：文件不存在、不可访问或类型不受支持".to_string(),
                    ),
                }
            })?;

            let meta = match win_confined::verify_handle_in_dir(
                &std_file,
                &self.canonical_root,
                &self.dir_path,
                file_name,
            ) {
                Ok(m) => m,
                Err(err) => {
                    drop(std_file);
                    return Err(err);
                }
            };
            Ok((std_file, meta))
        }

        #[cfg(unix)]
        {
            let std_file =
                unix_confined::open_file_at(&self.dir_fd, file_name, read, write, create_new)
                    .map_err(|err| {
                        tracing::warn!(
                            dir_path = %self.dir_path.display(),
                            file_name = %file_name,
                            error = %err,
                            kind = ?err.kind(),
                            "Confined file open failed on Unix"
                        );
                        if err.kind() == std::io::ErrorKind::AlreadyExists {
                            FoundationError::InvalidInput(
                                "目标文件已存在，拒绝覆盖或截断".to_string(),
                            )
                        } else if err.raw_os_error() == Some(unix_confined::ELOOP) {
                            FoundationError::InvalidInput(
                                "拒绝访问符号链接或越界目标路径".to_string(),
                            )
                        } else if err.kind() == std::io::ErrorKind::NotFound {
                            FoundationError::Io("打开目标文件失败：文件不存在".to_string())
                        } else if err.kind() == std::io::ErrorKind::PermissionDenied {
                            FoundationError::Io(
                                "打开目标文件失败：文件不可访问或类型不受支持".to_string(),
                            )
                        } else {
                            FoundationError::Io(
                                "打开目标文件失败：文件不存在、不可访问或类型不受支持".to_string(),
                            )
                        }
                    })?;
            let meta = std_file.metadata().map_err(|err| {
                tracing::warn!(
                    dir_path = %self.dir_path.display(),
                    file_name = %file_name,
                    error = %err,
                    "Failed to stat confined file handle on Unix"
                );
                FoundationError::Io("无法解析或校验目标文件句柄".to_string())
            })?;
            if is_symlink_or_reparse(&meta) {
                drop(std_file);
                tracing::warn!(
                    dir_path = %self.dir_path.display(),
                    file_name = %file_name,
                    "Refused symlink file handle on Unix"
                );
                return Err(FoundationError::InvalidInput(
                    "拒绝访问符号链接或越界目标路径".to_string(),
                ));
            }
            if !meta.is_file() {
                drop(std_file);
                tracing::warn!(
                    dir_path = %self.dir_path.display(),
                    file_name = %file_name,
                    "Refused non-regular file handle on Unix"
                );
                return Err(FoundationError::InvalidInput(
                    "打开目标文件失败：目标不是普通文件".to_string(),
                ));
            }
            Ok((std_file, meta))
        }
    }

    /// Atomically commits an ALREADY-OPEN, verified staging `std::fs::File` handle residing in
    /// `self` to `dst_name` inside `dst_dir` without reopening `src` by pathname on Windows and
    /// strictly via `renameat`/`linkat` on verified directory fds on Unix.
    fn commit_open_file_to(
        &self,
        src_file: std::fs::File,
        src_name: &str,
        dst_dir: &ConfinedDir,
        dst_name: &str,
        replace_existing: bool,
    ) -> Result<(), FoundationError> {
        #[cfg(windows)]
        {
            // Verify live staging handle strictly against pinned source directory BEFORE rename.
            win_confined::verify_handle_in_dir(
                &src_file,
                &self.canonical_root,
                &self.dir_path,
                src_name,
            )?;
            // Verify destination inside pinned target directory is not a reparse point or dir.
            dst_dir.ensure_commit_target_safe(dst_name, !replace_existing)?;

            let dst_full = dst_dir.dir_path.join(dst_name);
            win_confined::rename_open_handle(&src_file, &dst_full, replace_existing)
                .map_err(|err| FoundationError::Io(format!("句柄原子提交文件失败: {err}")))?;

            // Post-rename handle containment proof on the still-open committed HANDLE.
            let committed_path = final_path_by_handle(&src_file)?;
            if !committed_path.starts_with(&dst_dir.canonical_root)
                || committed_path.parent() != Some(dst_dir.dir_path.as_path())
            {
                tracing::warn!(
                    committed_path = %committed_path.display(),
                    canonical_root = %dst_dir.canonical_root.display(),
                    "Post-rename handle path verification failed"
                );
                return Err(FoundationError::InvalidInput(
                    "原子提交后句柄路径校验异常".to_string(),
                ));
            }
            drop(src_file);
            Ok(())
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;

            let src_meta = src_file.metadata()?;
            if is_symlink_or_reparse(&src_meta) || !src_meta.is_file() {
                return Err(FoundationError::InvalidInput(
                    "暂存文件句柄类型非法，拒绝提交".to_string(),
                ));
            }
            // Confirm `src_name` in anchored `self.dir_fd` still refers to the exact same inode.
            let check_src = unix_confined::open_file_at(&self.dir_fd, src_name, true, false, false)
                .map_err(|err| FoundationError::Io(format!("提交前核验暂存文件失败: {err}")))?;
            let check_meta = check_src.metadata()?;
            if is_symlink_or_reparse(&check_meta)
                || !check_meta.is_file()
                || check_meta.dev() != src_meta.dev()
                || check_meta.ino() != src_meta.ino()
            {
                return Err(FoundationError::InvalidInput(
                    "暂存文件句柄与锚定目录 inode 不一致，疑似并发替换".to_string(),
                ));
            }
            drop(check_src);

            dst_dir.ensure_commit_target_safe(dst_name, !replace_existing)?;
            drop(src_file);

            unix_confined::rename_file_at(
                &self.dir_fd,
                src_name,
                &dst_dir.dir_fd,
                dst_name,
                replace_existing,
            )
            .map_err(|err| FoundationError::Io(format!("锚定目录原子提交文件失败: {err}")))
        }
    }

    /// Removes a regular file strictly inside this anchored [`ConfinedDir`] without pathname
    /// traversal, pathname `remove_file`, or write/truncate reopen (C09):
    /// - On **Unix**: verifies the leaf via `openat(O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` to refuse
    ///   symlinks and non-regular files, then deletes relative to `self.dir_fd` via
    ///   `unlinkat(self.dir_fd, c_name, 0)`.
    /// - On **Windows**: while holding the pinned parent handles in `self` (opened without
    ///   `FILE_SHARE_DELETE`), opens the exact leaf via `CreateFileW(DELETE | FILE_READ_ATTRIBUTES,
    ///   FILE_FLAG_OPEN_REPARSE_POINT)` (NO write, NO truncate), verifies the live handle is NOT a
    ///   reparse point and `GetFinalPathNameByHandleW` matches `self.dir_path` inside
    ///   `self.canonical_root`, then deletes directly on the verified handle via
    ///   `SetFileInformationByHandle(handle, FileDispositionInfo = 4, &FILE_DISPOSITION_INFO { DeleteFile: 1 })`.
    ///
    /// Returns `Ok(true)` if the file was removed, `Ok(false)` if it did not exist, or `Err` if
    /// `file_name` is invalid or refers to a symlink, reparse point, or directory.
    fn remove_confined_file(&self, file_name: &str) -> Result<bool, FoundationError> {
        if file_name.is_empty()
            || file_name == "."
            || file_name == ".."
            || file_name.contains('/')
            || file_name.contains('\\')
            || file_name.contains('\0')
        {
            return Err(FoundationError::InvalidInput(format!(
                "非法清理文件名: {file_name}"
            )));
        }

        #[cfg(windows)]
        {
            let target_path = self.dir_path.join(file_name);
            let Some(handle) =
                win_confined::open_for_handle_delete(&target_path).map_err(|err| {
                    tracing::warn!(
                        target_path = %target_path.display(),
                        error = %err,
                        "Failed to open handle for confined file removal"
                    );
                    if err.kind() == std::io::ErrorKind::PermissionDenied {
                        FoundationError::InvalidInput(
                            "拒绝清理重解析点、目录或受限节点".to_string(),
                        )
                    } else {
                        FoundationError::Io("打开待清理文件句柄失败".to_string())
                    }
                })?
            else {
                return Ok(false);
            };
            win_confined::verify_handle_in_dir(
                &handle,
                &self.canonical_root,
                &self.dir_path,
                file_name,
            )?;
            win_confined::mark_handle_for_deletion(&handle).map_err(|err| {
                tracing::warn!(
                    target_path = %target_path.display(),
                    error = %err,
                    "Failed to mark confined file handle for deletion"
                );
                FoundationError::Io("通过句柄标记删除文件失败".to_string())
            })?;
            drop(handle);
            Ok(true)
        }

        #[cfg(unix)]
        {
            match unix_confined::open_file_at(&self.dir_fd, file_name, true, false, false) {
                Ok(file) => {
                    let meta = file.metadata()?;
                    if is_symlink_or_reparse(&meta) || !meta.is_file() {
                        drop(file);
                        return Err(FoundationError::InvalidInput(format!(
                            "拒绝清理符号链接或非普通文件: {file_name}"
                        )));
                    }
                    drop(file);
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(err) if err.raw_os_error() == Some(unix_confined::ELOOP) => {
                    return Err(FoundationError::InvalidInput(format!(
                        "检测到符号链接，已拒绝清理: {file_name}"
                    )));
                }
                Err(err) => {
                    return Err(FoundationError::Io(format!(
                        "核验待清理文件失败 ({file_name}): {err}"
                    )));
                }
            }
            match unix_confined::unlink_file_at_checked(&self.dir_fd, file_name) {
                Ok(()) => Ok(true),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(err) => Err(FoundationError::Io(format!(
                    "锚定目录删除文件失败 ({file_name}): {err}"
                ))),
            }
        }
    }

    fn unlink_temp_no_follow(&self, file_name: &str) {
        let _ = self.remove_confined_file(file_name);
    }
}

/// Creates a relative directory path under `canonical_root` component-by-component using
/// handle-anchored OS directory operations (`ConfinedDir::open_under_root`), rejecting any
/// symlink, NTFS junction, or reparse point at every step.
fn ensure_safe_dir_under_root(
    canonical_root: &Path,
    rel_dir: &str,
) -> Result<PathBuf, FoundationError> {
    let segments = parse_clean_relative_segments(rel_dir)?;
    let anchored = ConfinedDir::open_under_root(canonical_root, &segments, true)?;
    Ok(anchored.path().to_path_buf())
}

/// Re-walks every existing path component of `path` relative to `canonical_root` via handle-anchored
/// directory traversal to verify zero symlinks/reparse points exist along the chain.
fn verify_components_no_reparse_under_root(
    canonical_root: &Path,
    path: &Path,
) -> Result<(), FoundationError> {
    let rel = path.strip_prefix(canonical_root).map_err(|_| {
        FoundationError::InvalidInput("目标路径未落在规范传输根目录内".to_string())
    })?;
    let mut segments = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str().ok_or_else(|| {
                    FoundationError::InvalidInput("路径包含无效 UTF-8 字符".to_string())
                })?;
                segments.push(s.to_string());
            }
            Component::CurDir => {}
            _ => {
                return Err(FoundationError::InvalidInput(
                    "检测到非法路径组件".to_string(),
                ));
            }
        }
    }
    if segments.is_empty() {
        return Ok(());
    }

    let mut existing_dirs = 0usize;
    let mut probe = canonical_root.to_path_buf();
    for seg in &segments {
        let candidate = probe.join(seg);
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    tracing::warn!(
                        candidate = %candidate.display(),
                        "Rejected symlink or reparse point during component verification"
                    );
                    return Err(FoundationError::InvalidInput(
                        "拒绝访问符号链接或越界目标路径".to_string(),
                    ));
                }
                if meta.is_dir() {
                    existing_dirs += 1;
                    probe = candidate;
                } else {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(FoundationError::Io(err.to_string())),
        }
    }

    let anchored = ConfinedDir::open_under_root(canonical_root, &segments[..existing_dirs], false)?;
    if existing_dirs < segments.len() {
        let _ = anchored.check_existing_leaf_no_reparse(&segments[existing_dirs])?;
    }
    Ok(())
}

#[cfg(windows)]
fn final_path_by_handle(file: &std::fs::File) -> Result<PathBuf, FoundationError> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;

    // VOLUME_NAME_DOS (0x0) | FILE_NAME_NORMALIZED (0x0)
    const FLAGS: u32 = 0x0;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetFinalPathNameByHandleW(
            hFile: *mut core::ffi::c_void,
            lpszFilePath: *mut u16,
            cchFilePath: u32,
            dwFlags: u32,
        ) -> u32;
    }

    let handle = file.as_raw_handle();
    let mut buf = vec![0u16; 512];
    loop {
        // SAFETY: `handle` is borrowed from a live `std::fs::File` and `buf` is valid for `buf.len()` u16s.
        let needed = unsafe {
            GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), buf.len() as u32, FLAGS)
        };
        if needed == 0 {
            let err = std::io::Error::last_os_error();
            tracing::warn!(
                error = %err,
                "GetFinalPathNameByHandleW failed"
            );
            return Err(FoundationError::Io("无法解析或校验目标文件句柄".to_string()));
        }
        if (needed as usize) < buf.len() {
            return Ok(PathBuf::from(OsString::from_wide(&buf[..needed as usize])));
        }
        buf.resize((needed as usize) + 1, 0);
    }
}

#[cfg(unix)]
const fn unix_o_nofollow_flag() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "linux"
    )))]
    {
        0
    }
}

/// Verifies an already-opened `std::fs::File` handle directly against `canonical_root` (no-TOCTOU):
/// - Rejects symlinks, reparse points, and non-regular files via handle metadata;
/// - On Windows, queries kernel `GetFinalPathNameByHandleW` to prove the live `HANDLE` stays
///   strictly inside `canonical_root`;
/// - On Unix, verifies `fstat` `(dev, ino)` matches the canonicalized non-symlink path strictly
///   inside `canonical_root`.
fn verify_open_handle_confined(
    file: &std::fs::File,
    canonical_root: &Path,
    expected_path: &Path,
) -> Result<std::fs::Metadata, FoundationError> {
    let meta = file.metadata()?;
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return Err(FoundationError::InvalidInput(
            "打开的文件句柄指向符号链接、重解析点或非普通文件，已拒绝操作".to_string(),
        ));
    }

    #[cfg(windows)]
    {
        let final_path = final_path_by_handle(file)?;
        if !final_path.starts_with(canonical_root) {
            tracing::warn!(
                final_path = %final_path.display(),
                canonical_root = %canonical_root.display(),
                "Opened handle path escaped canonical root"
            );
            return Err(FoundationError::InvalidInput(
                "拒绝访问符号链接或越界目标路径".to_string(),
            ));
        }
        if let Some(expected_name) = expected_path.file_name() {
            if final_path.file_name() != Some(expected_name) {
                return Err(FoundationError::InvalidInput(
                    "打开句柄对应的文件名与目标不一致，疑似并发替换".to_string(),
                ));
            }
        }
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (parent_segments, leaf_name) = split_confined_target(canonical_root, expected_path)?;
        let parent_dir = ConfinedDir::open_under_root(canonical_root, &parent_segments, false)?;
        let (_check_file, path_meta) = parent_dir.open_file(&leaf_name, true, false, false)?;
        if is_symlink_or_reparse(&path_meta)
            || path_meta.dev() != meta.dev()
            || path_meta.ino() != meta.ino()
        {
            return Err(FoundationError::InvalidInput(
                "打开句柄与锚定目录 inode 不一致，疑似 TOCTOU 替换".to_string(),
            ));
        }
    }

    Ok(meta)
}

/// Opens a file strictly inside `canonical_root` using handle-anchored parent directory traversal
/// (`ConfinedDir::open_under_root`) and OS no-follow flags (`FILE_FLAG_OPEN_REPARSE_POINT` on
/// Windows, `openat(O_NOFOLLOW | O_CLOEXEC)` on Unix), verifying the opened handle stays strictly
/// inside the verified parent directory BEFORE returning it for any read or write.
fn open_confined_file(
    canonical_root: &Path,
    target_path: &Path,
    read: bool,
    write: bool,
    create_new: bool,
) -> Result<(tokio::fs::File, std::fs::Metadata), FoundationError> {
    let (parent_segments, leaf_name) = split_confined_target(canonical_root, target_path)?;
    let parent_dir = ConfinedDir::open_under_root(canonical_root, &parent_segments, false)?;
    let (std_file, meta) = parent_dir.open_file(&leaf_name, read, write, create_new)?;
    Ok((tokio::fs::File::from_std(std_file), meta))
}

/// Re-verifies an open `tokio::fs::File` handle stays strictly inside `canonical_root` before commit.
async fn verify_tokio_handle_confined(
    file: &tokio::fs::File,
    canonical_root: &Path,
    expected_path: &Path,
) -> Result<std::fs::Metadata, FoundationError> {
    let cloned = file.try_clone().await?;
    let std_file = cloned.into_std().await;
    verify_open_handle_confined(&std_file, canonical_root, expected_path)
}

/// Atomically commits an ALREADY-OPEN, verified staging `std::fs::File` handle from `part_path`
/// to `final_path` strictly inside `canonical_root`:
/// - Anchors parent directory handles via `ConfinedDir::open_under_root` (pinning every ancestor
///   directory without `FILE_SHARE_DELETE` on Windows; holding verified `O_DIRECTORY | O_NOFOLLOW`
///   dirfds on Unix);
/// - Verifies the open staging handle directly and rejects symlinks/reparse points/directories at
///   `final_path`;
/// - On Windows, renames the live `HANDLE` directly via `SetFileInformationByHandle(FileRenameInfo)`
///   without reopening the source by pathname and re-verifies post-rename handle confinement;
/// - On Unix, commits strictly via `renameat` / `linkat`+`unlinkat` on the verified parent dirfds.
fn commit_open_staging_handle_confined_sync(
    canonical_root: &Path,
    src_file: std::fs::File,
    part_path: &Path,
    final_path: &Path,
    replace_existing: bool,
) -> Result<(), FoundationError> {
    let (src_parent_segs, src_name) = split_confined_target(canonical_root, part_path)?;
    let (dst_parent_segs, dst_name) = split_confined_target(canonical_root, final_path)?;

    if src_parent_segs == dst_parent_segs {
        let dir = ConfinedDir::open_under_root(canonical_root, &src_parent_segs, false)?;
        dir.commit_open_file_to(src_file, &src_name, &dir, &dst_name, replace_existing)
    } else {
        let src_dir = ConfinedDir::open_under_root(canonical_root, &src_parent_segs, false)?;
        let dst_dir = ConfinedDir::open_under_root(canonical_root, &dst_parent_segs, false)?;
        src_dir.commit_open_file_to(src_file, &src_name, &dst_dir, &dst_name, replace_existing)
    }
}

/// Async wrapper committing an ALREADY-OPEN `tokio::fs::File` staging handle strictly inside
/// `canonical_root`.
async fn commit_open_staging_file_confined(
    canonical_root: &Path,
    staging_file: tokio::fs::File,
    part_path: &Path,
    final_path: &Path,
    replace_existing: bool,
) -> Result<(), FoundationError> {
    let std_file = staging_file.into_std().await;
    let root = canonical_root.to_path_buf();
    let src = part_path.to_path_buf();
    let dst = final_path.to_path_buf();

    tokio::task::spawn_blocking(move || {
        commit_open_staging_handle_confined_sync(&root, std_file, &src, &dst, replace_existing)
    })
    .await
    .map_err(|err| FoundationError::Internal(format!("句柄原子提交任务异常: {err}")))?
}

/// Atomically commits `part_path` to `final_path` strictly inside `canonical_root` by opening
/// anchored directory handles (`ConfinedDir`), opening `part_path` with OS no-follow + rename
/// rights, and delegating to `commit_open_file_to`.
async fn commit_staging_file_confined(
    canonical_root: &Path,
    part_path: &Path,
    final_path: &Path,
    replace_existing: bool,
) -> Result<(), FoundationError> {
    let root = canonical_root.to_path_buf();
    let src = part_path.to_path_buf();
    let dst = final_path.to_path_buf();

    tokio::task::spawn_blocking(move || {
        let (src_parent_segs, src_name) = split_confined_target(&root, &src)?;
        let (dst_parent_segs, dst_name) = split_confined_target(&root, &dst)?;
        let src_dir = ConfinedDir::open_under_root(&root, &src_parent_segs, false)?;

        #[cfg(windows)]
        let src_file = win_confined::open_for_handle_rename(&src_dir.path().join(&src_name))
            .map_err(|err| FoundationError::Io(format!("打开暂存句柄准备提交失败: {err}")))?;
        #[cfg(unix)]
        let (src_file, _) = src_dir.open_file(&src_name, true, false, false)?;

        if src_parent_segs == dst_parent_segs {
            src_dir.commit_open_file_to(src_file, &src_name, &src_dir, &dst_name, replace_existing)
        } else {
            let dst_dir = ConfinedDir::open_under_root(&root, &dst_parent_segs, false)?;
            src_dir.commit_open_file_to(src_file, &src_name, &dst_dir, &dst_name, replace_existing)
        }
    })
    .await
    .map_err(|err| FoundationError::Internal(format!("原子提交任务异常: {err}")))?
}

/// Converts a canonicalized/resolved path inside `root_dir` into a normalized `/` wire relative path.
fn to_wire_relative_path(canonical_root: &Path, resolved: &Path) -> Result<String, FoundationError> {
    let rel = resolved.strip_prefix(canonical_root).map_err(|_| {
        FoundationError::InvalidInput("路径未落在配置的传输根目录内".to_string())
    })?;
    let mut parts = Vec::new();
    for comp in rel.components() {
        if let Component::Normal(os) = comp {
            parts.push(os.to_string_lossy().into_owned());
        }
    }
    Ok(parts.join("/"))
}

/// Legacy predictable `.part` path helper kept public for backwards API compatibility.
/// New transfers use [`staging_part_path_for`] so concurrent transfers never collide on staging paths.
pub fn part_path_for(dest_path: &Path) -> PathBuf {
    let mut os = dest_path.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

/// Returns an owner/transfer-scoped non-colliding `.lp.part` staging file path co-located in the
/// same directory as `dest_path`: `<parent>/.<basename>.<transfer_id>.lp.part`.
pub fn staging_part_path_for(dest_path: &Path, transfer_id: Uuid) -> PathBuf {
    let parent = dest_path.parent().unwrap_or_else(|| Path::new(""));
    let base = dest_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "transfer".to_string());
    parent.join(format!(".{base}.{transfer_id}.lp.part"))
}

/// Returns the persisted resume-metadata sidecar path paired with a `.lp.part` staging file.
pub fn staging_meta_path_for(part_path: &Path) -> PathBuf {
    let mut os = part_path.as_os_str().to_os_string();
    os.push(".meta");
    PathBuf::from(os)
}

fn controller_upload_meta_path(canonical_root: &Path, transfer_id: Uuid) -> PathBuf {
    canonical_root.join(format!(".{transfer_id}.lp.upload.meta"))
}

fn is_internal_staging_file_name(name: &str) -> bool {
    name.ends_with(".lp.part")
        || name.ends_with(".lp.part.meta")
        || name.ends_with(".lp.upload.meta")
        || (name.ends_with(".tmp")
            && (name.contains(".lp.part.meta.") || name.contains(".lp.upload.meta.")))
}

fn ensure_not_symlink(path: &Path) -> Result<(), FoundationError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                tracing::warn!(
                    path = %path.display(),
                    "Refused symlink or reparse point target"
                );
                return Err(FoundationError::InvalidInput(
                    "拒绝访问符号链接或越界目标路径".to_string(),
                ));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(FoundationError::Io(err.to_string())),
    }
}

fn validate_sha256_hex(raw: &str) -> Result<String, FoundationError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(FoundationError::InvalidInput(
            "SHA-256 摘要格式无效，必须为 64 位十六进制字符串".to_string(),
        ));
    }
    Ok(normalized)
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Computes the streaming lowercase hex SHA-256 digest of a file on disk.
pub async fn compute_file_sha256(path: &Path) -> Result<String, FoundationError> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; DEFAULT_CHUNK_SIZE_BYTES];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(encode_hex(&hasher.finalize()))
}

async fn compute_prefix_sha256_from_handle(
    file: &mut tokio::fs::File,
    prefix_len: u64,
) -> Result<Sha256, FoundationError> {
    file.seek(SeekFrom::Start(0)).await?;
    let mut hasher = Sha256::new();
    let mut remaining = prefix_len;
    let mut buf = vec![0u8; DEFAULT_CHUNK_SIZE_BYTES];
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = file.read(&mut buf[..want]).await?;
        if n == 0 {
            return Err(FoundationError::Io(format!(
                "读取续传前缀提前遇到 EOF: 预期 {prefix_len} 字节"
            )));
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(hasher)
}

/// Removes a single staging/metadata file strictly inside `canonical_root` using handle-anchored
/// [`ConfinedDir::open_under_root`] + [`ConfinedDir::remove_confined_file`] — ZERO pathname
/// truncation, ZERO write reopen, ZERO pathname `remove_file`, and strict refusal of symlinks or
/// reparse points (C09).
fn cleanup_single_file_confined_sync(
    canonical_root: &Path,
    path: &Path,
) -> Result<bool, FoundationError> {
    let (parent_segments, leaf_name) = split_confined_target(canonical_root, path)?;
    let parent_dir = ConfinedDir::open_under_root(canonical_root, &parent_segments, false)?;
    parent_dir.remove_confined_file(&leaf_name)
}

async fn cleanup_single_file_confined(
    canonical_root: &Path,
    path: &Path,
) -> Result<bool, FoundationError> {
    let root = canonical_root.to_path_buf();
    let target = path.to_path_buf();
    tokio::task::spawn_blocking(move || cleanup_single_file_confined_sync(&root, &target))
        .await
        .map_err(|err| FoundationError::Internal(format!("句柄安全清理任务异常: {err}")))?
}

/// Removes a `.lp.part` staging file and its paired `.lp.part.meta` sidecar strictly inside
/// `canonical_root` through a single verified [`ConfinedDir`] parent handle via
/// [`ConfinedDir::remove_confined_file`] (C09).
fn cleanup_part_file_confined_sync(canonical_root: &Path, part_path: &Path) {
    let Ok((parent_segments, part_name)) = split_confined_target(canonical_root, part_path) else {
        return;
    };
    let meta_name = format!("{part_name}.meta");
    let Ok(parent_dir) = ConfinedDir::open_under_root(canonical_root, &parent_segments, false)
    else {
        return;
    };
    let _ = parent_dir.remove_confined_file(&meta_name);
    let _ = parent_dir.remove_confined_file(&part_name);
}

async fn cleanup_part_file_confined(canonical_root: &Path, part_path: &Path) {
    let root = canonical_root.to_path_buf();
    let target = part_path.to_path_buf();
    let _ = tokio::task::spawn_blocking(move || cleanup_part_file_confined_sync(&root, &target))
        .await;
}

/// Safely locates the persisted `.lp.part.meta` sidecar for `transfer_id` inside `canonical_root`
/// using handle-anchored [`ConfinedDir::open_under_root`] traversal (never following symlinks or
/// reparse points) and verifies that its paired `.lp.part` staging file exists and is confined.
fn find_persisted_staging_meta_confined(
    canonical_root: &Path,
    transfer_id: Uuid,
) -> Result<Option<(PathBuf, PersistedStagingMeta)>, FoundationError> {
    const MAX_SCAN_DEPTH: usize = 64;
    const MAX_SCANNED_DIRS: usize = 4096;

    let target_suffix = format!(".{transfer_id}.lp.part.meta");
    let mut queue: VecDeque<Vec<String>> = VecDeque::new();
    queue.push_back(Vec::new());
    let mut scanned_dirs = 0usize;
    let mut matched: Option<(PathBuf, PersistedStagingMeta)> = None;

    while let Some(segments) = queue.pop_front() {
        scanned_dirs += 1;
        if scanned_dirs > MAX_SCANNED_DIRS {
            return Err(FoundationError::InvalidInput(
                "搜索持久化续传元数据超出安全目录扫描上限".to_string(),
            ));
        }

        let Ok(dir) = ConfinedDir::open_under_root(canonical_root, &segments, false) else {
            continue;
        };
        let Ok(read_dir) = std::fs::read_dir(dir.path()) else {
            continue;
        };
        let current_rel_dir = segments.join("/");

        for entry_res in read_dir {
            let Ok(entry) = entry_res else {
                continue;
            };
            let Some(name_str) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let entry_path = dir.path().join(&name_str);
            let Ok(meta) = std::fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if is_symlink_or_reparse(&meta) {
                continue;
            }
            if meta.is_dir() {
                if segments.len() < MAX_SCAN_DEPTH {
                    let mut child_segs = segments.clone();
                    child_segs.push(name_str);
                    queue.push_back(child_segs);
                }
                continue;
            }
            if !meta.is_file() || !name_str.ends_with(&target_suffix) {
                continue;
            }

            let Some(parsed) =
                read_meta_json_confined::<PersistedStagingMeta>(canonical_root, &entry_path)?
            else {
                continue;
            };
            if parsed.transfer_id != transfer_id {
                return Err(FoundationError::Protocol(format!(
                    "持久化续传元数据中的 transfer_id 与文件名不一致: {name_str}"
                )));
            }
            if parsed.remote_dir != current_rel_dir {
                return Err(FoundationError::Protocol(format!(
                    "持久化续传元数据所在目录与记录 remote_dir 不一致: {name_str}"
                )));
            }
            let Some(part_leaf) = name_str.strip_suffix(".meta") else {
                continue;
            };
            let expected_resolved_name = Path::new(&parsed.wire_rel_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&parsed.file_name);
            let expected_part_leaf = format!(".{expected_resolved_name}.{transfer_id}.lp.part");
            if part_leaf != expected_part_leaf {
                return Err(FoundationError::Protocol(format!(
                    "持久化续传元数据文件名与记录的目标文件不一致: {name_str}"
                )));
            }
            // Paired `.lp.part` must exist and not be a symlink or reparse point.
            if dir.check_existing_leaf_no_reparse(part_leaf)?.is_none() {
                continue;
            }
            if matched.is_some() {
                return Err(FoundationError::Protocol(format!(
                    "检测到重复的持久化续传元数据记录 ({transfer_id})，拒绝授权"
                )));
            }
            matched = Some((entry_path, parsed));
        }
    }

    Ok(matched)
}

/// Authenticated peer and session ownership bound to every remote transfer record.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TransferOwner {
    pub owner_spki_sha256: String,
    pub session_id: Uuid,
}

impl TransferOwner {
    pub fn new(owner_spki_sha256: impl Into<String>, session_id: Uuid) -> Self {
        let raw = owner_spki_sha256.into();
        let normalized = normalize_spki_sha256(&raw).unwrap_or_else(|_| raw.trim().to_string());
        Self {
            owner_spki_sha256: normalized,
            session_id,
        }
    }

    /// Strictly validates and constructs a canonical authenticated owner bound to
    /// `(session_id, normalized peer_spki_sha256)` (C11).
    pub fn try_new(owner_spki_sha256: &str, session_id: Uuid) -> Result<Self, FoundationError> {
        if session_id.is_nil() {
            return Err(FoundationError::InvalidInput(
                "session_id 不能为全零 UUID".to_string(),
            ));
        }
        let normalized = normalize_spki_sha256(owner_spki_sha256)?;
        Ok(Self {
            owner_spki_sha256: normalized,
            session_id,
        })
    }

    pub fn from_context(ctx: &BusinessContext) -> Self {
        Self::new(&ctx.peer_spki_sha256, ctx.session_id)
    }

    /// Constant-time authenticated ownership check comparing both exact `session_id` and
    /// constant-time SPKI SHA-256 equality (C11).
    pub fn matches(&self, other: &Self) -> bool {
        if self.session_id != other.session_id {
            return false;
        }
        verify_spki_sha256_constant_time(&self.owner_spki_sha256, &other.owner_spki_sha256)
    }
}

/// Persisted sidecar metadata bound to a transfer's `.lp.part` staging file so resume operations
/// strictly enforce peer ownership, session binding, direction, destination, conflict policy, and
/// original file metadata even across restarts (C10).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedStagingMeta {
    transfer_id: Uuid,
    owner_spki_sha256: String,
    session_id: Uuid,
    /// Audit metadata identifying which [`TransferManager`] instance wrote this sidecar.
    /// NEVER used to relax or bypass `session_id` enforcement: disk-backed resume ALWAYS requires
    /// either an exact `session_id == caller.session_id` match OR an explicitly registered one-time
    /// restart-resume grant via [`TransferManager::authorize_restart_resume`] (C10).
    #[serde(default)]
    manager_instance_id: Option<Uuid>,
    direction: TransferDirection,
    #[serde(default)]
    source_kind: Option<TransferSourceKind>,
    file_name: String,
    remote_dir: String,
    wire_rel_path: String,
    total_bytes: u64,
    conflict_policy: ConflictPolicy,
    #[serde(default)]
    expected_sha256: Option<String>,
}

/// Persisted controller-side upload resume metadata stored inside controller's `root_dir`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedControllerUploadMeta {
    transfer_id: Uuid,
    #[serde(default)]
    source_kind: Option<TransferSourceKind>,
    local_path: String,
    file_name: String,
    remote_dir: String,
    total_bytes: u64,
    transferred_bytes: u64,
    conflict_policy: ConflictPolicy,
}

/// Persisted controller-side download resume metadata stored alongside local `.lp.part`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedControllerDownloadMeta {
    transfer_id: Uuid,
    #[serde(default)]
    source_kind: Option<TransferSourceKind>,
    remote_file_name: String,
    remote_dir: String,
    local_rel_path: String,
    final_path: String,
    conflict_policy: ConflictPolicy,
}

/// Atomically writes JSON metadata strictly inside `canonical_root` without EVER opening the
/// predictable target `meta_path` with `.truncate(true)` (C08 + C09):
/// 1. Anchors the parent directory via `ConfinedDir::open_under_root`;
/// 2. Rejects any existing symlink, reparse point, or directory at `meta_path`;
/// 3. Exclusively creates a unique sibling temp file (`<meta>.<uuid>.tmp`) with `create_new(true)`
///    + OS no-follow + live handle verification;
/// 4. Writes & `sync_all()`s the temp handle, then atomically replaces `<meta>` via handle-anchored
///    commit (`SetFileInformationByHandle(FileRenameInfo)` on Windows / `renameat` on Unix);
/// 5. Unlinks the sibling temp file on any error so zero residue or external truncation can occur.
fn write_meta_json_confined<T: Serialize>(
    canonical_root: &Path,
    meta_path: &Path,
    value: &T,
) -> Result<(), FoundationError> {
    use std::io::Write as _;

    let bytes = serde_json::to_vec(value)
        .map_err(|err| FoundationError::Internal(format!("序列化续传元数据失败: {err}")))?;
    let (parent_segments, meta_name) = split_confined_target(canonical_root, meta_path)?;
    let parent_dir = ConfinedDir::open_under_root(canonical_root, &parent_segments, false)?;

    // Reject symlinks/reparse points/directories at `<meta>` BEFORE creating any temp file.
    parent_dir.ensure_commit_target_safe(&meta_name, false)?;

    let tmp_name = format!("{meta_name}.{}.tmp", Uuid::new_v4());
    let (mut tmp_file, _meta) = parent_dir.open_file(&tmp_name, false, true, true)?;

    if let Err(err) = tmp_file.write_all(&bytes).and_then(|_| tmp_file.sync_all()) {
        drop(tmp_file);
        parent_dir.unlink_temp_no_follow(&tmp_name);
        return Err(FoundationError::Io(format!("写入并同步续传元数据临时文件失败: {err}")));
    }

    if let Err(err) =
        parent_dir.commit_open_file_to(tmp_file, &tmp_name, &parent_dir, &meta_name, true)
    {
        parent_dir.unlink_temp_no_follow(&tmp_name);
        return Err(err);
    }

    Ok(())
}

fn read_meta_json_confined<T: for<'de> Deserialize<'de>>(
    canonical_root: &Path,
    meta_path: &Path,
) -> Result<Option<T>, FoundationError> {
    use std::io::Read as _;

    let (parent_segments, meta_name) = split_confined_target(canonical_root, meta_path)?;
    let parent_dir = match ConfinedDir::open_under_root(canonical_root, &parent_segments, false) {
        Ok(dir) => dir,
        Err(_) if std::fs::symlink_metadata(meta_path).is_err() => return Ok(None),
        Err(err) => return Err(err),
    };

    if parent_dir.check_existing_leaf_no_reparse(&meta_name)?.is_none() {
        return Ok(None);
    }

    let (mut file, _meta) = match parent_dir.open_file(&meta_name, true, false, false) {
        Ok(pair) => pair,
        Err(FoundationError::Io(msg))
            if msg == "打开目标文件失败：文件不存在" || msg.contains("NotFound") =>
        {
            return Ok(None)
        }
        Err(err) => return Err(err),
    };
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let parsed = serde_json::from_slice::<T>(&buf)
        .map_err(|err| FoundationError::Protocol(format!("续传元数据损坏: {err}")))?;
    Ok(Some(parsed))
}

fn split_stem_and_ext(file_name: &str) -> (&str, Option<&str>) {
    // Keep leading-dot names like `.gitignore` intact as stem when there is no second dot.
    match file_name.rfind('.') {
        Some(idx) if idx > 0 && idx + 1 < file_name.len() => {
            (&file_name[..idx], Some(&file_name[idx + 1..]))
        }
        _ => (file_name, None),
    }
}

enum ConflictOutcome {
    UsePath(PathBuf),
    Skip(PathBuf),
}

fn resolve_conflict_destination(
    safe_dir: &Path,
    file_name: &str,
    transfer_id: Uuid,
    policy: ConflictPolicy,
    claimed_paths: &HashMap<PathBuf, Uuid>,
) -> Result<ConflictOutcome, FoundationError> {
    let initial = safe_dir.join(file_name);
    let initial_part = staging_part_path_for(&initial, transfer_id);
    let exists = std::fs::symlink_metadata(&initial).is_ok();
    let claimed = claimed_paths.contains_key(&initial) || claimed_paths.contains_key(&initial_part);

    match policy {
        ConflictPolicy::Skip => {
            if exists {
                return Ok(ConflictOutcome::Skip(initial));
            }
            if claimed {
                return Err(FoundationError::InvalidInput(format!(
                    "目标文件正在传输中: {file_name}"
                )));
            }
            Ok(ConflictOutcome::UsePath(initial))
        }
        ConflictPolicy::Overwrite => {
            if exists {
                let meta = std::fs::symlink_metadata(&initial)?;
                if is_symlink_or_reparse(&meta) {
                    return Err(FoundationError::InvalidInput(format!(
                        "拒绝覆盖符号链接或重解析点目标: {file_name}"
                    )));
                }
                if meta.is_dir() {
                    return Err(FoundationError::InvalidInput(format!(
                        "目标路径是目录，无法覆盖: {file_name}"
                    )));
                }
            }
            if claimed {
                return Err(FoundationError::InvalidInput(format!(
                    "目标文件正在传输中，无法同时覆盖: {file_name}"
                )));
            }
            Ok(ConflictOutcome::UsePath(initial))
        }
        ConflictPolicy::Rename => {
            if !exists && !claimed && std::fs::symlink_metadata(&initial_part).is_err() {
                return Ok(ConflictOutcome::UsePath(initial));
            }
            let (stem, ext) = split_stem_and_ext(file_name);
            for index in 1..=MAX_RENAME_ATTEMPTS {
                let candidate_name = match ext {
                    Some(ext) => format!("{stem} ({index}).{ext}"),
                    None => format!("{stem} ({index})"),
                };
                let candidate = safe_dir.join(&candidate_name);
                let candidate_part = staging_part_path_for(&candidate, transfer_id);
                if std::fs::symlink_metadata(&candidate).is_err()
                    && std::fs::symlink_metadata(&candidate_part).is_err()
                    && !claimed_paths.contains_key(&candidate)
                    && !claimed_paths.contains_key(&candidate_part)
                {
                    return Ok(ConflictOutcome::UsePath(candidate));
                }
            }
            Err(FoundationError::Io(format!(
                "无法为冲突文件生成唯一重命名目标: {file_name}"
            )))
        }
    }
}

/// Safely lists entries in `rel_path` under `root_dir`, anchoring the directory via `ConfinedDir`,
/// skipping any symlink/reparse point, and hiding internal `.lp.part` / `.lp.part.meta` artifacts.
pub async fn list_safe_dir(
    root_dir: &Path,
    rel_path: &str,
) -> Result<(String, Vec<RemoteDirEntry>), FoundationError> {
    let root_owned = root_dir.to_path_buf();
    let rel_owned = rel_path.to_string();

    tokio::task::spawn_blocking(move || {
        let canonical_root = std::fs::canonicalize(&root_owned).map_err(|err| {
            tracing::warn!(
                root_dir = %root_owned.display(),
                error = %err,
                "Transfer root directory is inaccessible during list_safe_dir"
            );
            FoundationError::InvalidInput("传输根目录不可访问".to_string())
        })?;
        let segments = parse_clean_relative_segments(&rel_owned)?;
        let anchored = ConfinedDir::open_under_root(&canonical_root, &segments, false)?;
        let resolved_dir = anchored.path().to_path_buf();
        let wire_dir = to_wire_relative_path(&canonical_root, &resolved_dir)?;

        let mut entries = Vec::new();
        for entry_res in std::fs::read_dir(&resolved_dir)? {
            let entry = entry_res?;
            let entry_path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_internal_staging_file_name(&name) {
                continue;
            }
            let Ok(entry_lmeta) = std::fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if is_symlink_or_reparse(&entry_lmeta) {
                continue;
            }
            let Ok(canonical_entry) = std::fs::canonicalize(&entry_path) else {
                continue;
            };
            if !canonical_entry.starts_with(&canonical_root) {
                continue;
            }
            let is_dir = entry_lmeta.is_dir();
            let size_bytes = if is_dir { 0 } else { entry_lmeta.len() };
            let modified_at = entry_lmeta.modified().ok().map(DateTime::<Utc>::from);
            let wire_entry_path = if wire_dir.is_empty() {
                name.clone()
            } else {
                format!("{wire_dir}/{name}")
            };

            entries.push(RemoteDirEntry {
                name,
                path: wire_entry_path,
                is_dir,
                size_bytes,
                modified_at,
            });
        }

        entries.sort_by(|a, b| {
            b.is_dir
                .cmp(&a.is_dir)
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
                .then_with(|| a.name.cmp(&b.name))
        });

        Ok((wire_dir, entries))
    })
    .await
    .map_err(|err| FoundationError::Internal(format!("目录列举任务异常: {err}")))?
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum TransferControl {
    Active,
    Paused,
    ResumeAt(u64),
    Cancelled(Option<String>),
    StreamClosed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PacerInterrupt {
    Revoked,
    ItemControl(TransferControl),
}

/// Token-bucket pacer wrapping [`TokenBucketLimiter`] with exact deficit accounting,
/// cross-stream concurrency fairness, and immediate cancellation support.
struct TransferRatePacer {
    limiter: AsyncMutex<TokenBucketLimiter>,
    burst_bytes: u64,
    rate_bytes_per_sec: u64,
    throttled_events: AtomicU64,
    paced_bytes: AtomicU64,
}

impl fmt::Debug for TransferRatePacer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferRatePacer")
            .field("rate_bytes_per_sec", &self.rate_bytes_per_sec)
            .field("burst_bytes", &self.burst_bytes)
            .field(
                "throttled_events",
                &self.throttled_events.load(Ordering::Relaxed),
            )
            .finish()
    }
}

impl TransferRatePacer {
    fn new(rate_bytes_per_sec: u64, burst_bytes: u64) -> Self {
        let rate = rate_bytes_per_sec.max(1);
        let burst = burst_bytes.max(1);
        Self {
            limiter: AsyncMutex::new(TokenBucketLimiter::new(rate, burst)),
            burst_bytes: burst,
            rate_bytes_per_sec: rate,
            throttled_events: AtomicU64::new(0),
            paced_bytes: AtomicU64::new(0),
        }
    }

    fn throttled_events(&self) -> u64 {
        self.throttled_events.load(Ordering::Relaxed)
    }

    fn paced_bytes(&self) -> u64 {
        self.paced_bytes.load(Ordering::Relaxed)
    }

    async fn acquire(
        &self,
        bytes: u64,
        session_cancel: &mut watch::Receiver<bool>,
        mut item_control: Option<&mut watch::Receiver<TransferControl>>,
    ) -> Result<(), PacerInterrupt> {
        if bytes == 0 {
            return Ok(());
        }
        if *session_cancel.borrow() {
            return Err(PacerInterrupt::Revoked);
        }
        if let Some(ref ctrl_rx) = item_control {
            let state = ctrl_rx.borrow().clone();
            if matches!(
                state,
                TransferControl::Paused
                    | TransferControl::Cancelled(_)
                    | TransferControl::StreamClosed
            ) {
                return Err(PacerInterrupt::ItemControl(state));
            }
        }

        let mut remaining = bytes;
        while remaining > 0 {
            let slice = remaining.min(self.burst_bytes);
            let mut guard = match item_control.as_mut() {
                Some(ctrl_rx) => {
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(session_cancel) => return Err(PacerInterrupt::Revoked),
                        ctrl = wait_item_interrupt(ctrl_rx) => return Err(PacerInterrupt::ItemControl(ctrl)),
                        guard = self.limiter.lock() => guard,
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(session_cancel) => return Err(PacerInterrupt::Revoked),
                        guard = self.limiter.lock() => guard,
                    }
                }
            };

            let wait = guard.try_acquire(slice);
            if !wait.is_zero() {
                self.throttled_events.fetch_add(1, Ordering::Relaxed);
                match item_control.as_mut() {
                    Some(ctrl_rx) => {
                        tokio::select! {
                            biased;
                            _ = wait_watch_true(session_cancel) => return Err(PacerInterrupt::Revoked),
                            ctrl = wait_item_interrupt(ctrl_rx) => return Err(PacerInterrupt::ItemControl(ctrl)),
                            _ = tokio::time::sleep(wait) => {}
                        }
                    }
                    None => {
                        tokio::select! {
                            biased;
                            _ = wait_watch_true(session_cancel) => return Err(PacerInterrupt::Revoked),
                            _ = tokio::time::sleep(wait) => {}
                        }
                    }
                }
                // Consume the deficit tokens earned during `wait` so subsequent slices cannot
                // double-spend the sleep interval and exceed `rate_bytes_per_sec`.
                let paid_deficit = ((wait.as_secs_f64() * self.rate_bytes_per_sec as f64).floor()
                    as u64)
                    .min(slice);
                if paid_deficit > 0 {
                    let _ = guard.try_acquire(paid_deficit);
                }
            }
            drop(guard);

            self.paced_bytes.fetch_add(slice, Ordering::Relaxed);
            remaining -= slice;
        }
        Ok(())
    }
}

fn is_terminal_state(state: TransferState) -> bool {
    matches!(
        state,
        TransferState::Completed | TransferState::Cancelled | TransferState::Failed
    )
}

#[derive(Debug)]
struct ManagedEntry {
    item: TransferItem,
    owner: Option<TransferOwner>,
    original_file_name: String,
    original_remote_dir: String,
    original_total_bytes: u64,
    final_path: Option<PathBuf>,
    part_path: Option<PathBuf>,
    expected_sha256: Option<String>,
    paused_at: Option<Instant>,
    control_tx: watch::Sender<TransferControl>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RestartResumeGrant {
    owner_spki_sha256: String,
    original_session_id: Uuid,
    new_session_id: Uuid,
    granted_at: Instant,
}

#[derive(Debug, Default)]
struct ManagerState {
    order: Vec<Uuid>,
    entries: HashMap<Uuid, ManagedEntry>,
    /// Maps each reserved target/staging path strictly to the `transfer_id` that owns the
    /// reservation so evicting or cleaning up an older transfer can NEVER release a newer
    /// active transfer's reservation (N03).
    claimed_paths: HashMap<PathBuf, Uuid>,
    terminal_history: VecDeque<Uuid>,
    /// FIFO retention queue of currently `Paused` transfer IDs for cap & TTL enforcement (I12).
    paused_order: VecDeque<Uuid>,
    /// Explicitly authorized one-time session-rebinding grants registered via
    /// [`TransferManager::authorize_restart_resume`], keyed by `transfer_id` (C10).
    restart_resume_grants: HashMap<Uuid, RestartResumeGrant>,
}

impl ManagerState {
    fn prune_expired_restart_grants(&mut self, now: Instant, ttl: Duration) {
        self.restart_resume_grants
            .retain(|_, grant| now.saturating_duration_since(grant.granted_at) < ttl);
    }

    fn has_valid_restart_resume_grant(
        &mut self,
        transfer_id: Uuid,
        owner_spki_sha256: &str,
        original_session_id: Uuid,
        new_session_id: Uuid,
        now: Instant,
        ttl: Duration,
    ) -> bool {
        self.prune_expired_restart_grants(now, ttl);
        self.restart_resume_grants
            .get(&transfer_id)
            .map(|grant| {
                verify_spki_sha256_constant_time(&grant.owner_spki_sha256, owner_spki_sha256)
                    && grant.original_session_id == original_session_id
                    && grant.new_session_id == new_session_id
            })
            .unwrap_or(false)
    }

    fn consume_restart_resume_grant(
        &mut self,
        transfer_id: Uuid,
        owner_spki_sha256: &str,
        original_session_id: Uuid,
        new_session_id: Uuid,
        now: Instant,
        ttl: Duration,
    ) -> bool {
        self.prune_expired_restart_grants(now, ttl);
        let matches = self
            .restart_resume_grants
            .get(&transfer_id)
            .map(|grant| {
                verify_spki_sha256_constant_time(&grant.owner_spki_sha256, owner_spki_sha256)
                    && grant.original_session_id == original_session_id
                    && grant.new_session_id == new_session_id
            })
            .unwrap_or(false);
        if matches {
            self.restart_resume_grants.remove(&transfer_id);
        }
        matches
    }

    fn pending_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| e.item.state == TransferState::Pending)
            .count()
    }

    fn paused_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| e.item.state == TransferState::Paused)
            .count()
    }

    fn release_path_if_owned(&mut self, path: &Path, transfer_id: Uuid) {
        if self.claimed_paths.get(path) == Some(&transfer_id) {
            self.claimed_paths.remove(path);
        }
    }

    fn release_entry_paths(&mut self, transfer_id: Uuid) {
        if let Some((final_path, part_path)) = self
            .entries
            .get(&transfer_id)
            .map(|e| (e.final_path.clone(), e.part_path.clone()))
        {
            if let Some(p) = final_path {
                self.release_path_if_owned(&p, transfer_id);
            }
            if let Some(p) = part_path {
                self.release_path_if_owned(&p, transfer_id);
            }
        }
    }

    fn mark_entry_paused(&mut self, transfer_id: Uuid, now: Instant) {
        if let Some(entry) = self.entries.get_mut(&transfer_id) {
            if entry.paused_at.is_none() {
                entry.paused_at = Some(now);
            }
            if !self.paused_order.contains(&transfer_id) {
                self.paused_order.push_back(transfer_id);
            }
        }
    }

    fn clear_entry_paused(&mut self, transfer_id: Uuid) {
        if let Some(entry) = self.entries.get_mut(&transfer_id) {
            entry.paused_at = None;
        }
        self.paused_order.retain(|id| *id != transfer_id);
    }

    fn evict_single_paused(
        &mut self,
        id: Uuid,
        reason: &str,
        parts_to_clean: &mut Vec<PathBuf>,
        evicted_upload_ids: &mut Vec<Uuid>,
    ) -> bool {
        let Some(entry) = self.entries.get(&id) else {
            self.paused_order.retain(|x| *x != id);
            return false;
        };
        if entry.item.state != TransferState::Paused {
            self.paused_order.retain(|x| *x != id);
            return false;
        }
        entry
            .control_tx
            .send_replace(TransferControl::Cancelled(Some(reason.to_string())));
        if let Some(ref part) = entry.part_path {
            parts_to_clean.push(part.clone());
        } else if entry.item.direction == TransferDirection::Upload {
            evicted_upload_ids.push(id);
        }
        self.release_entry_paths(id);
        self.entries.remove(&id);
        self.restart_resume_grants.remove(&id);
        self.order.retain(|x| *x != id);
        self.paused_order.retain(|x| *x != id);
        self.terminal_history.retain(|x| *x != id);
        true
    }

    /// Expires paused entries older than `ttl` and enforces FIFO eviction whenever retained
    /// `Paused` entries exceed `max_paused` (I12). Returns abandoned staging paths/IDs to clean
    /// up on disk AFTER releasing the state mutex.
    fn evict_paused_entries(
        &mut self,
        now: Instant,
        max_paused: usize,
        ttl: Duration,
        protect_id: Option<Uuid>,
    ) -> (Vec<PathBuf>, Vec<Uuid>, usize) {
        let mut parts_to_clean = Vec::new();
        let mut evicted_upload_ids = Vec::new();
        let mut evicted_count = 0usize;

        // Prune any stale IDs whose state is no longer Paused.
        let entries_ref = &self.entries;
        self.paused_order.retain(|id| {
            entries_ref
                .get(id)
                .map(|e| e.item.state == TransferState::Paused)
                .unwrap_or(false)
        });

        // 1. TTL expiration pass.
        let expired_ids: Vec<Uuid> = self
            .paused_order
            .iter()
            .copied()
            .filter(|&id| Some(id) != protect_id)
            .filter(|id| {
                self.entries
                    .get(id)
                    .and_then(|e| e.paused_at)
                    .map(|t| now.saturating_duration_since(t) >= ttl)
                    .unwrap_or(false)
            })
            .collect();

        for id in expired_ids {
            if self.evict_single_paused(
                id,
                "暂停传输任务已超时过期并清理",
                &mut parts_to_clean,
                &mut evicted_upload_ids,
            ) {
                evicted_count += 1;
            }
        }

        // 2. Count cap FIFO eviction pass (oldest paused evicted first).
        while self.paused_order.len() > max_paused {
            let candidate = self
                .paused_order
                .iter()
                .copied()
                .find(|&id| Some(id) != protect_id);
            let Some(oldest_id) = candidate else {
                break;
            };
            if self.evict_single_paused(
                oldest_id,
                "暂停传输任务数量超出上限，已清理最旧暂停记录",
                &mut parts_to_clean,
                &mut evicted_upload_ids,
            ) {
                evicted_count += 1;
            }
        }

        (parts_to_clean, evicted_upload_ids, evicted_count)
    }

    fn record_terminal_and_evict(&mut self, transfer_id: Uuid, max_terminal_history: usize) {
        self.terminal_history.retain(|id| *id != transfer_id);
        self.terminal_history.push_back(transfer_id);

        while self.terminal_history.len() > max_terminal_history {
            let Some(oldest_id) = self.terminal_history.pop_front() else {
                break;
            };
            let should_evict = self
                .entries
                .get(&oldest_id)
                .map(|e| is_terminal_state(e.item.state))
                .unwrap_or(false);
            if should_evict {
                self.release_entry_paths(oldest_id);
                self.entries.remove(&oldest_id);
                self.order.retain(|id| *id != oldest_id);
            }
        }
    }
}

/// Single unified transfer kernel serving File Manager, GPU window drop, host send-float,
/// and clipboard file paste.
pub struct TransferManager {
    instance_id: Uuid,
    config: TransferConfig,
    state: Mutex<ManagerState>,
    pacer: TransferRatePacer,
    concurrency_semaphore: Arc<Semaphore>,
    control_version_tx: watch::Sender<u64>,
}

impl fmt::Debug for TransferManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferManager")
            .field("instance_id", &self.instance_id)
            .field("config", &self.config)
            .field("pacer", &self.pacer)
            .field("active_transfers", &self.active_transfer_count())
            .finish()
    }
}

impl Default for TransferManager {
    fn default() -> Self {
        Self::new(TransferConfig::default())
    }
}

impl TransferManager {
    pub fn new(config: TransferConfig) -> Self {
        let normalized = config.normalized();
        let (control_version_tx, _) = watch::channel(0u64);
        Self {
            instance_id: Uuid::new_v4(),
            pacer: TransferRatePacer::new(
                normalized.rate_limit_bytes_per_sec,
                normalized.burst_bytes,
            ),
            concurrency_semaphore: Arc::new(Semaphore::new(normalized.max_concurrent_transfers)),
            config: normalized,
            state: Mutex::new(ManagerState::default()),
            control_version_tx,
        }
    }

    pub fn with_root(root_dir: impl Into<PathBuf>) -> Self {
        Self::new(TransferConfig::with_root(root_dir))
    }

    pub fn config(&self) -> &TransferConfig {
        &self.config
    }

    pub fn root_dir(&self) -> &Path {
        &self.config.root_dir
    }

    pub fn throttled_events(&self) -> u64 {
        self.pacer.throttled_events()
    }

    pub fn paced_bytes(&self) -> u64 {
        self.pacer.paced_bytes()
    }

    pub fn active_transfer_count(&self) -> usize {
        self.config
            .max_concurrent_transfers
            .saturating_sub(self.concurrency_semaphore.available_permits())
    }

    /// Returns the current number of queued `Pending` transfers.
    pub fn pending_transfer_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_count()
    }

    /// Returns the current number of retained `Paused` transfers.
    pub fn paused_transfer_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .paused_count()
    }

    /// Returns the current number of retained terminal history records (`Completed`/`Cancelled`/`Failed`).
    pub fn terminal_history_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .terminal_history
            .len()
    }

    /// Expires any `Paused` transfers exceeding `paused_retention_ttl` or `max_paused_transfers`,
    /// cleaning up their abandoned `.lp.part` / `.lp.part.meta` / `.lp.upload.meta` files and
    /// releasing their path reservations. Returns the number of evicted paused records.
    pub fn expire_paused_transfers(&self) -> usize {
        let (parts_to_clean, evicted_upload_ids, evicted_count) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            guard.prune_expired_restart_grants(now, self.config.paused_retention_ttl);
            guard.evict_paused_entries(
                now,
                self.config.max_paused_transfers,
                self.config.paused_retention_ttl,
                None,
            )
        };
        if evicted_count > 0 {
            self.bump_control_version();
            self.cleanup_abandoned_paths(parts_to_clean, evicted_upload_ids);
        }
        evicted_count
    }

    /// Explicitly authorizes a one-time session-rebinding credential for resuming a persisted
    /// upload (`transfer_id`) under `new_session_id` (e.g., after a host restart or reconnect).
    ///
    /// Verifies strictly BEFORE issuing the grant that:
    /// 1. All identifiers are non-nil / non-empty;
    /// 2. If a live entry exists in this manager, it is a `Paused` upload owned by
    ///    `(owner_spki_sha256, original_session_id)`;
    /// 3. The persisted `.lp.part.meta` sidecar inside `root_dir` (located via handle-anchored
    ///    `ConfinedDir` traversal without following symlinks/reparse points) matches
    ///    `(transfer_id, Upload, owner_spki_sha256, original_session_id)` and its paired
    ///    `.lp.part` staging file exists and is confined.
    ///
    /// Without either an exact `session_id` match OR an explicit grant registered via this method,
    /// cross-session / post-restart upload resume is rejected fail-closed (C10).
    pub fn authorize_restart_resume(
        &self,
        transfer_id: Uuid,
        owner_spki_sha256: &str,
        original_session_id: Uuid,
        new_session_id: Uuid,
    ) -> Result<(), FoundationError> {
        if transfer_id.is_nil() {
            return Err(FoundationError::InvalidInput(
                "transfer_id 不能为空 UUID".to_string(),
            ));
        }
        let normalized_spki = normalize_spki_sha256(owner_spki_sha256)?;
        if original_session_id.is_nil() || new_session_id.is_nil() {
            return Err(FoundationError::InvalidInput(
                "original_session_id 与 new_session_id 均不能为空 UUID".to_string(),
            ));
        }

        self.expire_paused_transfers();

        // If a live record exists in memory, verify it is Paused and owned by `(owner_spki, orig_sid)`.
        {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.entries.get(&transfer_id) {
                if existing.item.direction != TransferDirection::Upload {
                    return Err(FoundationError::InvalidInput(format!(
                        "传输任务 {transfer_id} 方向不是 Upload，无法授权重启续传"
                    )));
                }
                if existing.item.state != TransferState::Paused {
                    return Err(FoundationError::InvalidInput(format!(
                        "传输任务 {transfer_id} 当前状态 {:?} 不允许授权重启续传",
                        existing.item.state
                    )));
                }
                if let Some(ref existing_owner) = existing.owner {
                    if !verify_spki_sha256_constant_time(
                        &existing_owner.owner_spki_sha256,
                        &normalized_spki,
                    ) || existing_owner.session_id != original_session_id
                    {
                        return Err(FoundationError::Unauthorized(format!(
                            "重启续传授权失败：传输任务 {transfer_id} 的原所有权或会话标识不匹配"
                        )));
                    }
                }
            }
        }

        let canonical_root = std::fs::canonicalize(&self.config.root_dir).map_err(|err| {
            tracing::warn!(
                root_dir = %self.config.root_dir.display(),
                error = %err,
                "Transfer root directory is inaccessible during authorize_restart_resume"
            );
            FoundationError::InvalidInput("传输根目录不可访问".to_string())
        })?;
        if !canonical_root.is_dir() {
            tracing::warn!(
                root_dir = %self.config.root_dir.display(),
                "Transfer root path is not a directory during authorize_restart_resume"
            );
            return Err(FoundationError::InvalidInput(
                "传输根目录必须是有效目录".to_string(),
            ));
        }

        let Some((_meta_path, persisted)) =
            find_persisted_staging_meta_confined(&canonical_root, transfer_id)?
        else {
            return Err(FoundationError::InvalidInput(format!(
                "未找到传输任务 {transfer_id} 对应的持久化 .lp.part.meta 续传元数据"
            )));
        };

        if persisted.source_kind.is_none() {
            return Err(FoundationError::InvalidInput(
                "断点续传元数据缺少受信任的来源类型 (source_kind)，拒绝恢复".to_string(),
            ));
        }

        if persisted.direction != TransferDirection::Upload {
            return Err(FoundationError::InvalidInput(format!(
                "持久化暂存记录 {transfer_id} 方向不是 Upload，拒绝授权"
            )));
        }
        if !verify_spki_sha256_constant_time(&persisted.owner_spki_sha256, &normalized_spki)
            || persisted.session_id != original_session_id
        {
            return Err(FoundationError::Unauthorized(format!(
                "重启续传授权失败：持久化元数据中的 owner_spki_sha256 或 original_session_id 不匹配 ({transfer_id})"
            )));
        }

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        guard.prune_expired_restart_grants(now, self.config.paused_retention_ttl);
        let max_grants = self.config.max_paused_transfers.max(64);
        if !guard.restart_resume_grants.contains_key(&transfer_id)
            && guard.restart_resume_grants.len() >= max_grants
        {
            if let Some(oldest_id) = guard
                .restart_resume_grants
                .iter()
                .min_by_key(|(_, g)| g.granted_at)
                .map(|(&id, _)| id)
            {
                guard.restart_resume_grants.remove(&oldest_id);
            }
        }
        guard.restart_resume_grants.insert(
            transfer_id,
            RestartResumeGrant {
                owner_spki_sha256: normalized_spki,
                original_session_id,
                new_session_id,
                granted_at: now,
            },
        );
        Ok(())
    }

    fn has_valid_restart_resume_grant(
        &self,
        transfer_id: Uuid,
        owner_spki_sha256: &str,
        original_session_id: Uuid,
        new_session_id: Uuid,
    ) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.has_valid_restart_resume_grant(
            transfer_id,
            owner_spki_sha256,
            original_session_id,
            new_session_id,
            Instant::now(),
            self.config.paused_retention_ttl,
        )
    }

    fn consume_restart_resume_grant_and_rebind(
        &self,
        transfer_id: Uuid,
        owner_spki_sha256: &str,
        original_session_id: Uuid,
        new_session_id: Uuid,
    ) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let consumed = guard.consume_restart_resume_grant(
            transfer_id,
            owner_spki_sha256,
            original_session_id,
            new_session_id,
            Instant::now(),
            self.config.paused_retention_ttl,
        );
        if consumed {
            if let Some(entry) = guard.entries.get_mut(&transfer_id) {
                entry.owner = Some(TransferOwner::new(owner_spki_sha256, new_session_id));
            }
        }
        consumed
    }

    fn cleanup_abandoned_paths(&self, parts_to_clean: Vec<PathBuf>, evicted_upload_ids: Vec<Uuid>) {
        let Ok(canonical_root) = std::fs::canonicalize(&self.config.root_dir) else {
            return;
        };
        for part_path in parts_to_clean {
            cleanup_part_file_confined_sync(&canonical_root, &part_path);
        }
        for id in evicted_upload_ids {
            let upload_meta = controller_upload_meta_path(&canonical_root, id);
            let _ = cleanup_single_file_confined_sync(&canonical_root, &upload_meta);
        }
    }

    /// Returns a snapshot of all queued, active, paused, completed, cancelled, or failed transfers
    /// in deterministic registration order.
    pub fn list_items(&self) -> Vec<TransferItem> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .order
            .iter()
            .filter_map(|id| guard.entries.get(id).map(|entry| entry.item.clone()))
            .collect()
    }

    /// Returns snapshots scoped strictly to transfers owned by `(owner_spki_sha256, session_id)`.
    pub fn list_items_for_owner(&self, owner: &TransferOwner) -> Vec<TransferItem> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .order
            .iter()
            .filter_map(|id| guard.entries.get(id))
            .filter(|entry| entry.owner.as_ref().is_some_and(|o| o.matches(owner)))
            .map(|entry| entry.item.clone())
            .collect()
    }

    /// Filters transfer snapshots by initiating entry point (`FileManager`, `WindowDrop`,
    /// `HostSendFloat`, `ClipboardFile`).
    pub fn list_items_by_source(&self, source_kind: TransferSourceKind) -> Vec<TransferItem> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .order
            .iter()
            .filter_map(|id| guard.entries.get(id))
            .filter(|entry| entry.item.source_kind == source_kind)
            .map(|entry| entry.item.clone())
            .collect()
    }

    /// Returns a snapshot of a single transfer task by `transfer_id`.
    pub fn get_item(&self, transfer_id: Uuid) -> Option<TransferItem> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entries
            .get(&transfer_id)
            .map(|entry| entry.item.clone())
    }

    /// Returns a snapshot of a transfer task ONLY when owned by `owner`.
    pub fn get_item_for_owner(
        &self,
        owner: &TransferOwner,
        transfer_id: Uuid,
    ) -> Option<TransferItem> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entries.get(&transfer_id)?;
        if entry.owner.as_ref().is_some_and(|o| o.matches(owner)) {
            Some(entry.item.clone())
        } else {
            None
        }
    }

    /// Binds an expected SHA-256 digest to a queued or active transfer; final commit is refused
    /// and `.lp.part` is cleaned up whenever the streamed SHA-256 does not match.
    pub fn set_expected_sha256(
        &self,
        transfer_id: Uuid,
        expected_sha256: impl Into<String>,
    ) -> Result<(), FoundationError> {
        let normalized = validate_sha256_hex(&expected_sha256.into())?;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entries.get_mut(&transfer_id).ok_or_else(|| {
            FoundationError::InvalidInput(format!("未找到传输任务: {transfer_id}"))
        })?;
        entry.expected_sha256 = Some(normalized);
        Ok(())
    }

    /// Pauses a pending or active transfer and notifies any active worker stream.
    pub fn pause(&self, transfer_id: Uuid) -> Result<TransferItem, FoundationError> {
        self.pause_inner(None, transfer_id)
    }

    /// Pauses a transfer ONLY when owned by authenticated `owner` `(owner_spki_sha256, session_id)`.
    pub fn pause_for_owner(
        &self,
        owner: &TransferOwner,
        transfer_id: Uuid,
    ) -> Result<TransferItem, FoundationError> {
        self.pause_inner(Some(owner), transfer_id)
    }

    fn pause_inner(
        &self,
        required_owner: Option<&TransferOwner>,
        transfer_id: Uuid,
    ) -> Result<TransferItem, FoundationError> {
        let (item, parts_to_clean, evicted_upload_ids) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let item = {
                let entry = guard.entries.get_mut(&transfer_id).ok_or_else(|| {
                    FoundationError::InvalidInput(format!("未找到传输任务: {transfer_id}"))
                })?;
                if let Some(owner) = required_owner {
                    if !entry.owner.as_ref().is_some_and(|o| o.matches(owner)) {
                        return Err(FoundationError::Unauthorized(format!(
                            "权限不足：无法暂停其他会话或对等端的传输任务 ({transfer_id})"
                        )));
                    }
                }
                match entry.item.state {
                    TransferState::Pending | TransferState::Active | TransferState::Paused => {
                        entry.item.state = TransferState::Paused;
                        entry.control_tx.send_replace(TransferControl::Paused);
                        entry.item.clone()
                    }
                    other => {
                        return Err(FoundationError::InvalidInput(format!(
                            "传输任务当前处于终态 {:?}，无法暂停",
                            other
                        )));
                    }
                }
            };
            let now = Instant::now();
            guard.mark_entry_paused(transfer_id, now);
            let (parts, upload_ids, _) = guard.evict_paused_entries(
                now,
                self.config.max_paused_transfers,
                self.config.paused_retention_ttl,
                Some(transfer_id),
            );
            (item, parts, upload_ids)
        };
        self.bump_control_version();
        self.cleanup_abandoned_paths(parts_to_clean, evicted_upload_ids);
        Ok(item)
    }

    /// Resumes a paused transfer from its last recorded `transferred_bytes` offset.
    pub fn resume(&self, transfer_id: Uuid) -> Result<TransferItem, FoundationError> {
        let current_offset = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let entry = guard.entries.get(&transfer_id).ok_or_else(|| {
                FoundationError::InvalidInput(format!("未找到传输任务: {transfer_id}"))
            })?;
            entry.item.transferred_bytes
        };
        self.resume_at(transfer_id, current_offset)
    }

    /// Resumes a paused transfer from an explicit byte `offset`.
    pub fn resume_at(
        &self,
        transfer_id: Uuid,
        offset: u64,
    ) -> Result<TransferItem, FoundationError> {
        self.resume_at_inner(None, transfer_id, offset)
    }

    /// Resumes a paused transfer ONLY when owned by authenticated `owner`.
    pub fn resume_at_for_owner(
        &self,
        owner: &TransferOwner,
        transfer_id: Uuid,
        offset: u64,
    ) -> Result<TransferItem, FoundationError> {
        self.resume_at_inner(Some(owner), transfer_id, offset)
    }

    fn resume_at_inner(
        &self,
        required_owner: Option<&TransferOwner>,
        transfer_id: Uuid,
        offset: u64,
    ) -> Result<TransferItem, FoundationError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let item = {
            let entry = guard.entries.get_mut(&transfer_id).ok_or_else(|| {
                FoundationError::InvalidInput(format!("未找到传输任务: {transfer_id}"))
            })?;
            if let Some(owner) = required_owner {
                if !entry.owner.as_ref().is_some_and(|o| o.matches(owner)) {
                    return Err(FoundationError::Unauthorized(format!(
                        "权限不足：无法恢复其他会话或对等端的传输任务 ({transfer_id})"
                    )));
                }
            }
            if entry.item.total_bytes > 0 && offset > entry.item.total_bytes {
                return Err(FoundationError::InvalidInput(format!(
                    "续传偏移 {offset} 超过文件总大小 {}",
                    entry.item.total_bytes
                )));
            }
            match entry.item.state {
                TransferState::Paused | TransferState::Pending => {
                    entry.item.transferred_bytes = offset;
                    entry.item.state = TransferState::Active;
                    entry.item.error = None;
                    entry.control_tx.send_replace(TransferControl::ResumeAt(offset));
                    entry.item.clone()
                }
                TransferState::Active => return Ok(entry.item.clone()),
                other => {
                    return Err(FoundationError::InvalidInput(format!(
                        "传输任务当前处于 {:?}，无法恢复",
                        other
                    )));
                }
            }
        };
        guard.clear_entry_paused(transfer_id);
        drop(guard);
        self.bump_control_version();
        Ok(item)
    }

    /// Cancels a non-completed transfer, signals any running stream, and removes any idle `.lp.part`
    /// temporary file.
    pub fn cancel(
        &self,
        transfer_id: Uuid,
        reason: Option<String>,
    ) -> Result<TransferItem, FoundationError> {
        self.cancel_inner(None, transfer_id, reason)
    }

    /// Cancels a transfer ONLY when owned by authenticated `owner`.
    pub fn cancel_for_owner(
        &self,
        owner: &TransferOwner,
        transfer_id: Uuid,
        reason: Option<String>,
    ) -> Result<TransferItem, FoundationError> {
        self.cancel_inner(Some(owner), transfer_id, reason)
    }

    fn cancel_inner(
        &self,
        required_owner: Option<&TransferOwner>,
        transfer_id: Uuid,
        reason: Option<String>,
    ) -> Result<TransferItem, FoundationError> {
        let (item, part_to_clean) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let (item, part_path) = {
                let entry = guard.entries.get_mut(&transfer_id).ok_or_else(|| {
                    FoundationError::InvalidInput(format!("未找到传输任务: {transfer_id}"))
                })?;
                if let Some(owner) = required_owner {
                    if !entry.owner.as_ref().is_some_and(|o| o.matches(owner)) {
                        return Err(FoundationError::Unauthorized(format!(
                            "权限不足：无法取消其他会话或对等端的传输任务 ({transfer_id})"
                        )));
                    }
                }
                if entry.item.state == TransferState::Completed {
                    return Err(FoundationError::InvalidInput(
                        "已完成的传输任务无法取消".to_string(),
                    ));
                }
                entry.item.state = TransferState::Cancelled;
                entry.item.error = reason.clone();
                entry.control_tx.send_replace(TransferControl::Cancelled(reason));
                (entry.item.clone(), entry.part_path.clone())
            };
            guard.clear_entry_paused(transfer_id);
            guard.restart_resume_grants.remove(&transfer_id);
            guard.release_entry_paths(transfer_id);
            guard.record_terminal_and_evict(transfer_id, self.config.max_terminal_history);
            (item, part_path)
        };

        self.bump_control_version();
        if let Ok(canonical_root) = std::fs::canonicalize(&self.config.root_dir) {
            if let Some(part_path) = part_to_clean {
                cleanup_part_file_confined_sync(&canonical_root, &part_path);
            } else if item.direction == TransferDirection::Upload {
                let upload_meta = controller_upload_meta_path(&canonical_root, transfer_id);
                let _ = cleanup_single_file_confined_sync(&canonical_root, &upload_meta);
            }
        }
        Ok(item)
    }

    fn bump_control_version(&self) {
        let next = self.control_version_tx.borrow().wrapping_add(1);
        self.control_version_tx.send_replace(next);
    }

    fn subscribe_control_version(&self) -> watch::Receiver<u64> {
        self.control_version_tx.subscribe()
    }

    fn try_acquire_concurrency_permit(&self) -> Result<OwnedSemaphorePermit, FoundationError> {
        Arc::clone(&self.concurrency_semaphore)
            .try_acquire_owned()
            .map_err(|_| {
                FoundationError::Transport(format!(
                    "并发文件传输数量已达上限 ({})",
                    self.config.max_concurrent_transfers
                ))
            })
    }

    /// Atomically checks owner/duplicate/path-collision invariants and reserves
    /// `(transfer_id, final_path, part_path)` in one critical section BEFORE any file is created
    /// or opened on disk.
    #[allow(clippy::too_many_arguments)]
    fn reserve_transfer_slot(
        &self,
        owner: Option<TransferOwner>,
        item: TransferItem,
        original_file_name: String,
        original_remote_dir: String,
        original_total_bytes: u64,
        final_path: Option<PathBuf>,
        part_path: Option<PathBuf>,
        is_resume: bool,
        rebind_from_session: Option<Uuid>,
    ) -> Result<(watch::Receiver<TransferControl>, Option<String>), FoundationError> {
        let id = item.transfer_id;
        let (result, parts_to_clean, evicted_upload_ids, evicted_count) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            guard.prune_expired_restart_grants(now, self.config.paused_retention_ttl);
            let (parts_to_clean, evicted_upload_ids, evicted_count) = guard.evict_paused_entries(
                now,
                self.config.max_paused_transfers,
                self.config.paused_retention_ttl,
                if is_resume { Some(id) } else { None },
            );

            let res = (|| {
                if let Some(ref p) = final_path {
                    if guard.claimed_paths.contains_key(p) {
                        return Err(FoundationError::InvalidInput(
                            "目标文件正被其他活动传输占用".to_string(),
                        ));
                    }
                }
                if let Some(ref p) = part_path {
                    if guard.claimed_paths.contains_key(p) {
                        return Err(FoundationError::InvalidInput(
                            "目标 .part 暂存文件正被其他活动传输占用".to_string(),
                        ));
                    }
                }

                if let Some(existing) = guard.entries.get(&id) {
                    if let Some(ref req_owner) = owner {
                        if let Some(ref existing_owner) = existing.owner {
                            if !existing_owner.matches(req_owner) {
                                let authorized_rebind = is_resume
                                    && rebind_from_session == Some(existing_owner.session_id)
                                    && verify_spki_sha256_constant_time(
                                        &existing_owner.owner_spki_sha256,
                                        &req_owner.owner_spki_sha256,
                                    )
                                    && guard
                                        .restart_resume_grants
                                        .get(&id)
                                        .map(|g| {
                                            verify_spki_sha256_constant_time(
                                                &g.owner_spki_sha256,
                                                &req_owner.owner_spki_sha256,
                                            ) && g.original_session_id
                                                == existing_owner.session_id
                                                && g.new_session_id == req_owner.session_id
                                        })
                                        .unwrap_or(false);
                                if !authorized_rebind {
                                    return Err(FoundationError::Unauthorized(format!(
                                        "权限不足：传输任务 {id} 归属于其他会话或对等端"
                                    )));
                                }
                            }
                        }
                    }
                    if existing.item.direction != item.direction {
                        return Err(FoundationError::InvalidInput(format!(
                            "传输任务 {id} 方向不匹配"
                        )));
                    }
                    if is_resume {
                        if existing.item.state != TransferState::Paused {
                            return Err(FoundationError::InvalidInput(format!(
                                "传输任务 {id} 当前状态 {:?} 不允许续传",
                                existing.item.state
                            )));
                        }
                        if existing.item.source_kind != item.source_kind {
                            return Err(FoundationError::InvalidInput(format!(
                                "续传来源类型与原始传输任务 {id} 不一致（预期 {:?}，收到 {:?}）",
                                existing.item.source_kind, item.source_kind
                            )));
                        }
                        if existing.original_file_name != original_file_name
                            || existing.original_remote_dir != original_remote_dir
                            || existing.item.conflict_policy != item.conflict_policy
                            || (existing.original_total_bytes > 0
                                && original_total_bytes > 0
                                && existing.original_total_bytes != original_total_bytes)
                        {
                            return Err(FoundationError::InvalidInput(format!(
                                "续传元数据或冲突策略与原始传输任务 {id} 不一致"
                            )));
                        }
                    } else {
                        if existing.item.state != TransferState::Pending {
                            return Err(FoundationError::InvalidInput(format!(
                                "传输任务 ID 已存在且不可重复启动: {id}"
                            )));
                        }
                        if existing.item.source_kind != item.source_kind {
                            return Err(FoundationError::InvalidInput(format!(
                                "传输任务 {id} 来源类型与待执行队列记录不匹配（预期 {:?}，收到 {:?}）",
                                existing.item.source_kind, item.source_kind
                            )));
                        }
                        if !existing.original_file_name.is_empty()
                            && existing.original_file_name != original_file_name
                        {
                            return Err(FoundationError::InvalidInput(format!(
                                "传输任务 {id} 文件名与待执行队列记录不匹配"
                            )));
                        }
                    }
                }

                if let Some(ref p) = final_path {
                    guard.claimed_paths.insert(p.clone(), id);
                }
                if let Some(ref p) = part_path {
                    guard.claimed_paths.insert(p.clone(), id);
                }

                if let Some(existing) = guard.entries.get_mut(&id) {
                    if existing.owner.is_none() {
                        existing.owner = owner;
                    }
                    existing.item.direction = item.direction;
                    // C11: Never overwrite `existing.item.source_kind` on start/resume; equality
                    // has already been enforced above.
                    existing.item.file_name = item.file_name;
                    if !item.local_path.is_empty() && existing.item.local_path.is_empty() {
                        existing.item.local_path = item.local_path;
                    }
                    existing.item.remote_path = item.remote_path;
                    existing.item.total_bytes = item.total_bytes;
                    existing.item.transferred_bytes = item.transferred_bytes;
                    existing.item.state = item.state;
                    existing.item.conflict_policy = item.conflict_policy;
                    existing.item.error = item.error;
                    existing.original_file_name = original_file_name;
                    existing.original_remote_dir = original_remote_dir;
                    if original_total_bytes > 0 {
                        existing.original_total_bytes = original_total_bytes;
                    }
                    if final_path.is_some() {
                        existing.final_path = final_path;
                    }
                    if part_path.is_some() {
                        existing.part_path = part_path;
                    }
                    existing.paused_at = None;
                    existing.control_tx.send_replace(TransferControl::Active);
                    let rx = existing.control_tx.subscribe();
                    let expected_sha = existing.expected_sha256.clone();
                    guard.paused_order.retain(|x| *x != id);
                    Ok((rx, expected_sha))
                } else {
                    let (control_tx, control_rx) = watch::channel(TransferControl::Active);
                    guard.order.push(id);
                    guard.entries.insert(
                        id,
                        ManagedEntry {
                            item,
                            owner,
                            original_file_name,
                            original_remote_dir,
                            original_total_bytes,
                            final_path,
                            part_path,
                            expected_sha256: None,
                            paused_at: None,
                            control_tx,
                        },
                    );
                    Ok((control_rx, None))
                }
            })();

            (res, parts_to_clean, evicted_upload_ids, evicted_count)
        };

        if evicted_count > 0 {
            self.bump_control_version();
            self.cleanup_abandoned_paths(parts_to_clean, evicted_upload_ids);
        }
        result
    }

    /// Rolls back a tentative disk-backed resume reservation (where `transfer_id` did NOT exist in
    /// `entries` prior to `reserve_transfer_slot`), removing the temporary in-memory entry and
    /// releasing its claimed paths while keeping any `.lp.part` / `.meta` / restart-resume grant
    /// intact for immediate offset retry.
    fn rollback_tentative_disk_resume(
        &self,
        transfer_id: Uuid,
        final_path: Option<&Path>,
        part_path: Option<&Path>,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = final_path {
            guard.release_path_if_owned(p, transfer_id);
        }
        if let Some(p) = part_path {
            guard.release_path_if_owned(p, transfer_id);
        }
        guard.entries.remove(&transfer_id);
        guard.order.retain(|id| *id != transfer_id);
        guard.paused_order.retain(|id| *id != transfer_id);
        guard.terminal_history.retain(|id| *id != transfer_id);
    }

    fn rollback_failed_reservation(
        &self,
        transfer_id: Uuid,
        final_path: Option<&Path>,
        part_path: Option<&Path>,
        restore_paused: bool,
        reason: String,
    ) {
        let (parts_to_clean, evicted_upload_ids, evicted_count) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(p) = final_path {
                guard.release_path_if_owned(p, transfer_id);
            }
            if let Some(p) = part_path {
                guard.release_path_if_owned(p, transfer_id);
            }
            if restore_paused {
                if let Some(entry) = guard.entries.get_mut(&transfer_id) {
                    entry.item.state = TransferState::Paused;
                    entry.item.error = Some(reason);
                }
                let now = Instant::now();
                guard.mark_entry_paused(transfer_id, now);
                guard.evict_paused_entries(
                    now,
                    self.config.max_paused_transfers,
                    self.config.paused_retention_ttl,
                    Some(transfer_id),
                )
            } else {
                if let Some(entry) = guard.entries.get_mut(&transfer_id) {
                    entry.item.state = TransferState::Failed;
                    entry.item.error = Some(reason);
                }
                guard.clear_entry_paused(transfer_id);
                guard.record_terminal_and_evict(transfer_id, self.config.max_terminal_history);
                (Vec::new(), Vec::new(), 0)
            }
        };
        if evicted_count > 0 {
            self.bump_control_version();
            self.cleanup_abandoned_paths(parts_to_clean, evicted_upload_ids);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_rejected_start(
        &self,
        owner: Option<TransferOwner>,
        transfer_id: Uuid,
        direction: TransferDirection,
        source_kind: TransferSourceKind,
        file_name: String,
        remote_path: String,
        total_bytes: u64,
        conflict_policy: ConflictPolicy,
        state: TransferState,
        reason: String,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.entries.get_mut(&transfer_id) {
            // NEVER let an unauthorized caller overwrite or mark another owner's live entry!
            if let Some(ref existing_owner) = existing.owner {
                if !owner.as_ref().is_some_and(|o| existing_owner.matches(o)) {
                    return;
                }
            }
            if existing.item.state == TransferState::Active
                || existing.item.state == TransferState::Paused
            {
                return;
            }
            existing.item.state = state;
            existing.item.error = Some(reason);
            if is_terminal_state(state) {
                guard.clear_entry_paused(transfer_id);
                guard.record_terminal_and_evict(transfer_id, self.config.max_terminal_history);
            }
            return;
        }
        let (control_tx, _) = watch::channel(TransferControl::Cancelled(Some(reason.clone())));
        guard.order.push(transfer_id);
        guard.entries.insert(
            transfer_id,
            ManagedEntry {
                item: TransferItem {
                    transfer_id,
                    direction,
                    source_kind,
                    file_name: file_name.clone(),
                    local_path: String::new(),
                    remote_path: remote_path.clone(),
                    total_bytes,
                    transferred_bytes: 0,
                    sha256: None,
                    state,
                    conflict_policy,
                    error: Some(reason),
                },
                owner,
                original_file_name: file_name,
                original_remote_dir: remote_path,
                original_total_bytes: total_bytes,
                final_path: None,
                part_path: None,
                expected_sha256: None,
                paused_at: None,
                control_tx,
            },
        );
        if is_terminal_state(state) {
            guard.record_terminal_and_evict(transfer_id, self.config.max_terminal_history);
        }
    }

    fn update_progress(&self, transfer_id: Uuid, transferred_bytes: u64, state: TransferState) {
        let (parts_to_clean, evicted_upload_ids, evicted_count) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = guard.entries.get_mut(&transfer_id) {
                entry.item.transferred_bytes = transferred_bytes;
                entry.item.state = state;
                if state == TransferState::Active {
                    entry.item.error = None;
                }
            }
            if state == TransferState::Paused {
                let now = Instant::now();
                guard.mark_entry_paused(transfer_id, now);
                guard.evict_paused_entries(
                    now,
                    self.config.max_paused_transfers,
                    self.config.paused_retention_ttl,
                    Some(transfer_id),
                )
            } else {
                if state == TransferState::Active {
                    guard.clear_entry_paused(transfer_id);
                }
                (Vec::new(), Vec::new(), 0)
            }
        };
        if evicted_count > 0 {
            self.bump_control_version();
            self.cleanup_abandoned_paths(parts_to_clean, evicted_upload_ids);
        }
    }

    fn mark_completed(
        &self,
        transfer_id: Uuid,
        total_bytes: u64,
        sha256: String,
        saved_wire_path: String,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.entries.get_mut(&transfer_id) {
            entry.item.transferred_bytes = total_bytes;
            entry.item.total_bytes = total_bytes;
            entry.item.sha256 = Some(sha256);
            entry.item.remote_path = saved_wire_path;
            entry.item.state = TransferState::Completed;
            entry.item.error = None;
        }
        guard.clear_entry_paused(transfer_id);
        guard.restart_resume_grants.remove(&transfer_id);
        guard.release_entry_paths(transfer_id);
        guard.record_terminal_and_evict(transfer_id, self.config.max_terminal_history);
    }

    fn mark_terminal_error(
        &self,
        transfer_id: Uuid,
        state: TransferState,
        reason: Option<String>,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.entries.get_mut(&transfer_id) {
            entry.item.state = state;
            entry.item.error = reason;
        }
        guard.clear_entry_paused(transfer_id);
        guard.restart_resume_grants.remove(&transfer_id);
        guard.release_entry_paths(transfer_id);
        if is_terminal_state(state) {
            guard.record_terminal_and_evict(transfer_id, self.config.max_terminal_history);
        }
    }

    fn release_claimed_paths(
        &self,
        transfer_id: Uuid,
        final_path: Option<&Path>,
        part_path: Option<&Path>,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = final_path {
            guard.release_path_if_owned(p, transfer_id);
        }
        if let Some(p) = part_path {
            guard.release_path_if_owned(p, transfer_id);
        }
    }

    /// Looks up in-memory resume metadata for `transfer_id`, strictly verifying authenticated
    /// `owner` `(owner_spki_sha256, session_id)` (or an explicitly authorized one-time
    /// restart-resume grant via [`Self::authorize_restart_resume`]), direction, source kind (C11),
    /// file name, remote dir, size, and conflict policy (C10).
    #[allow(clippy::too_many_arguments)]
    fn lookup_owned_resume_upload(
        &self,
        owner: &TransferOwner,
        transfer_id: Uuid,
        source_kind: TransferSourceKind,
        clean_name: &str,
        normalized_remote_dir: &str,
        total_bytes: u64,
        conflict_policy: ConflictPolicy,
    ) -> Result<Option<(PathBuf, PathBuf, Option<String>, Option<Uuid>)>, FoundationError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.prune_expired_restart_grants(Instant::now(), self.config.paused_retention_ttl);
        let Some(entry) = guard.entries.get(&transfer_id) else {
            return Ok(None);
        };
        let rebind_from_session = if entry.owner.as_ref().is_some_and(|o| o.matches(owner)) {
            None
        } else if let Some(ref existing_owner) = entry.owner {
            let grant_matches = verify_spki_sha256_constant_time(
                &existing_owner.owner_spki_sha256,
                &owner.owner_spki_sha256,
            ) && guard
                .restart_resume_grants
                .get(&transfer_id)
                .map(|g| {
                    verify_spki_sha256_constant_time(
                        &g.owner_spki_sha256,
                        &owner.owner_spki_sha256,
                    ) && g.original_session_id == existing_owner.session_id
                        && g.new_session_id == owner.session_id
                })
                .unwrap_or(false);
            if grant_matches {
                Some(existing_owner.session_id)
            } else {
                return Err(FoundationError::Unauthorized(format!(
                    "权限不足：传输任务 {transfer_id} 不属于当前认证会话，拒绝续传"
                )));
            }
        } else {
            return Err(FoundationError::Unauthorized(format!(
                "权限不足：传输任务 {transfer_id} 不属于当前认证会话，拒绝续传"
            )));
        };
        if entry.item.direction != TransferDirection::Upload {
            return Err(FoundationError::InvalidInput(format!(
                "传输任务 {transfer_id} 方向不匹配，无法作为上传续传"
            )));
        }
        if entry.item.state != TransferState::Paused {
            return Err(FoundationError::InvalidInput(format!(
                "传输任务 {transfer_id} 当前状态 {:?} 不允许续传",
                entry.item.state
            )));
        }
        if entry.item.source_kind != source_kind {
            return Err(FoundationError::InvalidInput(format!(
                "续传来源类型与原始上传任务 {transfer_id} 不一致（预期 {:?}，收到 {:?}）",
                entry.item.source_kind, source_kind
            )));
        }
        if entry.original_file_name != clean_name
            || entry.original_remote_dir != normalized_remote_dir
            || entry.item.conflict_policy != conflict_policy
            || (entry.original_total_bytes > 0 && entry.original_total_bytes != total_bytes)
        {
            return Err(FoundationError::InvalidInput(format!(
                "续传目标、冲突策略或文件元数据与原传输任务 {transfer_id} 不一致"
            )));
        }
        let (Some(final_path), Some(part_path)) =
            (entry.final_path.clone(), entry.part_path.clone())
        else {
            return Err(FoundationError::InvalidInput(format!(
                "传输任务 {transfer_id} 缺少可续传的暂存路径记录"
            )));
        };
        Ok(Some((
            final_path,
            part_path,
            entry.expected_sha256.clone(),
            rebind_from_session,
        )))
    }

    fn verify_entry_owner_for_new_start(
        &self,
        owner: &TransferOwner,
        transfer_id: Uuid,
        direction: TransferDirection,
        source_kind: TransferSourceKind,
        clean_name: &str,
    ) -> Result<(), FoundationError> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.entries.get(&transfer_id) {
            if let Some(ref existing_owner) = existing.owner {
                if !existing_owner.matches(owner) {
                    return Err(FoundationError::Unauthorized(format!(
                        "权限不足：传输任务 {transfer_id} 归属于其他会话或对等端"
                    )));
                }
            }
            if existing.item.direction != direction {
                return Err(FoundationError::InvalidInput(format!(
                    "传输任务 {transfer_id} 方向冲突（预期 {:?}，收到 {:?}）",
                    existing.item.direction, direction
                )));
            }
            if existing.item.state != TransferState::Pending {
                return Err(FoundationError::InvalidInput(format!(
                    "传输任务 {transfer_id} 已存在（当前状态 {:?}），禁止覆盖启动",
                    existing.item.state
                )));
            }
            if existing.item.source_kind != source_kind {
                return Err(FoundationError::InvalidInput(format!(
                    "传输任务 {transfer_id} 来源类型与待执行队列记录不匹配（预期 {:?}，收到 {:?}）",
                    existing.item.source_kind, source_kind
                )));
            }
            if !existing.original_file_name.is_empty() && existing.original_file_name != clean_name {
                return Err(FoundationError::InvalidInput(format!(
                    "传输任务 {transfer_id} 文件名与待执行队列记录不匹配（预期 {}，收到 {}）",
                    existing.original_file_name, clean_name
                )));
            }
        }
        Ok(())
    }

    fn get_control_state(&self, transfer_id: Uuid) -> Option<TransferControl> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entries
            .get(&transfer_id)
            .map(|e| e.control_tx.borrow().clone())
    }

    /// Controller-side helper: requests a remote directory listing over a `Transfer` [`BusStream`].
    pub async fn list_remote_dir(
        &self,
        stream: &mut BusStream,
        path: &str,
    ) -> Result<Vec<RemoteDirEntry>, FoundationError> {
        stream
            .send(BusFrame::Transfer(TransferMessage::ListDir {
                path: path.to_string(),
            }))
            .await?;
        match stream.recv().await {
            Some(BusFrame::Transfer(TransferMessage::DirListing { entries, .. })) => Ok(entries),
            Some(BusFrame::Transfer(TransferMessage::Error { message, .. })) => {
                Err(FoundationError::InvalidInput(message))
            }
            Some(other) => Err(FoundationError::Protocol(format!(
                "预期 DirListing 响应，实际收到: {other:?}"
            ))),
            None => Err(FoundationError::Transport("文件传输流已关闭".to_string())),
        }
    }

    /// Controller-side unified helper: streams a local file upload onto a `Transfer` [`BusStream`],
    /// tracking state in this [`TransferManager`], enforcing [`TokenBucketLimiter`], sending
    /// mandatory [`TransferMessage::VerifyUpload`] before `eof: true`, and verifying end-to-end
    /// SHA-256 against the host's [`TransferMessage::Complete`] digest.
    ///
    /// If `req.transfer_id` refers to an existing paused transfer in this manager, transparently
    /// resumes from its persisted offset; use [`Self::resume_upload`] to explicitly resume from
    /// in-memory or disk-persisted resume metadata.
    pub async fn upload_file(
        &self,
        stream: &mut BusStream,
        req: TransferRequest,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<TransferItem, FoundationError> {
        self.upload_file_inner(stream, req, false, cancel_rx).await
    }

    /// Controller-side explicit upload resume helper: restores persisted upload offset metadata
    /// (from this manager or `<root_dir>/.<transfer_id>.lp.upload.meta`), negotiates a real
    /// non-zero `resume_offset` with the host, streams remaining chunks, sends `VerifyUpload`,
    /// and verifies full-file SHA-256 completion.
    pub async fn resume_upload(
        &self,
        stream: &mut BusStream,
        req: TransferRequest,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<TransferItem, FoundationError> {
        self.upload_file_inner(stream, req, true, cancel_rx).await
    }

    async fn upload_file_inner(
        &self,
        stream: &mut BusStream,
        req: TransferRequest,
        explicit_resume: bool,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<TransferItem, FoundationError> {
        if req.direction != TransferDirection::Upload {
            return Err(FoundationError::InvalidInput(
                "upload_file 仅接受 TransferDirection::Upload 请求".to_string(),
            ));
        }

        let local_trimmed = req.local_path.trim();
        if local_trimmed.is_empty() {
            return Err(FoundationError::InvalidInput(
                "local_path 不能为空".to_string(),
            ));
        }
        let raw_name = Path::new(local_trimmed)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                FoundationError::InvalidInput(format!(
                    "无法从 local_path 提取有效文件名: {local_trimmed}"
                ))
            })?;
        let file_name = validate_file_name(raw_name)?;
        let clean_remote_dir = normalize_relative_wire_path(&req.remote_dir)?;
        let remote_path = if clean_remote_dir.is_empty() {
            file_name.clone()
        } else {
            format!("{clean_remote_dir}/{file_name}")
        };

        let local_path = PathBuf::from(local_trimmed);
        let meta = tokio::fs::metadata(&local_path).await.map_err(|err| {
            FoundationError::InvalidInput(format!("本地源文件不可读 ({}): {err}", req.local_path))
        })?;
        if !meta.is_file() {
            return Err(FoundationError::InvalidInput(format!(
                "本地上传源必须是普通文件: {}",
                req.local_path
            )));
        }
        let total_bytes = meta.len();

        // I12: Expire abandoned paused entries before inspecting or starting a transfer.
        self.expire_paused_transfers();

        let canonical_root = std::fs::canonicalize(&self.config.root_dir).ok();
        let meta_file_path = canonical_root
            .as_deref()
            .map(|r| controller_upload_meta_path(r, req.transfer_id));

        // Detect resumable offset from existing Paused entry or persisted controller sidecar.
        let (in_memory_paused, in_memory_offset) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.entries.get(&req.transfer_id) {
                match existing.item.state {
                    TransferState::Paused => {
                        if existing.item.source_kind != req.source_kind {
                            return Err(FoundationError::InvalidInput(format!(
                                "上传续传来源类型与原暂停任务不一致（预期 {:?}，收到 {:?}）",
                                existing.item.source_kind, req.source_kind
                            )));
                        }
                        if existing.original_file_name != file_name
                            || existing.original_remote_dir != clean_remote_dir
                            || (existing.original_total_bytes > 0
                                && existing.original_total_bytes != total_bytes)
                            || existing.item.conflict_policy != req.conflict_policy
                        {
                            return Err(FoundationError::InvalidInput(
                                "上传续传参数或冲突策略与原暂停任务不一致".to_string(),
                            ));
                        }
                        (true, existing.item.transferred_bytes)
                    }
                    TransferState::Pending => {
                        if existing.item.source_kind != req.source_kind {
                            return Err(FoundationError::InvalidInput(format!(
                                "上传任务 {} 来源类型与待执行队列记录不一致（预期 {:?}，收到 {:?}）",
                                req.transfer_id, existing.item.source_kind, req.source_kind
                            )));
                        }
                        (false, 0)
                    }
                    other => {
                        return Err(FoundationError::InvalidInput(format!(
                            "传输任务 {} 当前状态 {:?} 不可启动或续传",
                            req.transfer_id, other
                        )));
                    }
                }
            } else {
                (false, 0)
            }
        };

        let persisted_meta = if let (Some(root), Some(mp)) =
            (canonical_root.as_deref(), meta_file_path.as_deref())
        {
            read_meta_json_confined::<PersistedControllerUploadMeta>(root, mp)?
        } else {
            None
        };

        let mut desired_resume_offset = if in_memory_paused {
            in_memory_offset
        } else if let Some(ref pm) = persisted_meta {
            let Some(saved_source_kind) = pm.source_kind else {
                return Err(FoundationError::InvalidInput(
                    "断点续传元数据缺少受信任的来源类型 (source_kind)，拒绝恢复".to_string(),
                ));
            };
            if pm.transfer_id != req.transfer_id
                || saved_source_kind != req.source_kind
                || pm.file_name != file_name
                || pm.remote_dir != clean_remote_dir
                || pm.total_bytes != total_bytes
                || pm.conflict_policy != req.conflict_policy
            {
                return Err(FoundationError::InvalidInput(
                    "持久化的上传续传元数据、来源类型或冲突策略与当前请求不匹配".to_string(),
                ));
            }
            pm.transferred_bytes
        } else {
            0
        };

        let is_resume = explicit_resume || in_memory_paused || persisted_meta.is_some();
        if explicit_resume && desired_resume_offset == 0 && total_bytes > 0 {
            // Allow probing host's persisted `.lp.part` length via offset negotiation even if the
            // local controller meta was not written before crash: send a non-zero probe (1 byte)
            // so host reports exact persisted `.lp.part` offset if one exists, or 0 if not.
            desired_resume_offset = 1.min(total_bytes);
        }

        // Acquire capacity permit BEFORE starting wire I/O!
        let _permit = self.try_acquire_concurrency_permit()?;

        let (mut item_control_rx, _) = self.reserve_transfer_slot(
            None,
            TransferItem {
                transfer_id: req.transfer_id,
                direction: TransferDirection::Upload,
                source_kind: req.source_kind,
                file_name: file_name.clone(),
                local_path: local_trimmed.to_string(),
                remote_path: remote_path.clone(),
                total_bytes,
                transferred_bytes: desired_resume_offset,
                sha256: None,
                state: TransferState::Active,
                conflict_policy: req.conflict_policy,
                error: None,
            },
            file_name.clone(),
            clean_remote_dir.clone(),
            total_bytes,
            None,
            None,
            in_memory_paused,
            None,
        )?;

        // Negotiate Start + resume_offset (with one automatic retry if host reports an exact
        // persisted `.lp.part` offset during resume).
        let mut negotiated_offset = desired_resume_offset;
        let (resume_offset, resolved_path) = {
            let mut attempt = 0u8;
            loop {
                attempt += 1;
                stream
                    .send(BusFrame::Transfer(TransferMessage::Start {
                        transfer_id: req.transfer_id,
                        direction: TransferDirection::Upload,
                        source_kind: req.source_kind,
                        file_name: file_name.clone(),
                        remote_dir: req.remote_dir.clone(),
                        total_bytes,
                        resume_offset: negotiated_offset,
                        conflict_policy: req.conflict_policy,
                    }))
                    .await?;

                let accept_frame = tokio::select! {
                    biased;
                    _ = wait_watch_true(cancel_rx) => {
                        self.mark_terminal_error(
                            req.transfer_id,
                            TransferState::Cancelled,
                            Some("上传已取消".to_string()),
                        );
                        if let (Some(root), Some(mp)) = (canonical_root.as_deref(), meta_file_path.as_deref()) {
                            let _ = cleanup_single_file_confined(root, mp).await;
                        }
                        return Err(FoundationError::Revoked("会话已撤销，中止上传".to_string()));
                    }
                    frame = stream.recv() => frame,
                };

                match accept_frame {
                    Some(BusFrame::Transfer(TransferMessage::Accept {
                        transfer_id,
                        accepted,
                        resume_offset: host_offset,
                        resolved_path,
                        reason,
                    })) if transfer_id == req.transfer_id => {
                        if accepted {
                            break (host_offset, resolved_path.unwrap_or(remote_path.clone()));
                        }
                        // If resuming and host reported its exact persisted `.lp.part` offset,
                        // negotiate automatically on the first retry!
                        if is_resume
                            && attempt == 1
                            && host_offset > 0
                            && host_offset <= total_bytes
                            && host_offset != negotiated_offset
                        {
                            negotiated_offset = host_offset;
                            continue;
                        }
                        let msg = reason.unwrap_or_else(|| "对端拒绝接收文件".to_string());
                        self.mark_terminal_error(
                            req.transfer_id,
                            TransferState::Cancelled,
                            Some(msg.clone()),
                        );
                        if !is_resume {
                            if let (Some(root), Some(mp)) = (canonical_root.as_deref(), meta_file_path.as_deref()) {
                                let _ = cleanup_single_file_confined(root, mp).await;
                            }
                        }
                        if msg.contains("权限") {
                            return Err(FoundationError::Unauthorized(msg));
                        }
                        return Err(FoundationError::InvalidInput(msg));
                    }
                    Some(BusFrame::Transfer(TransferMessage::Error { message, .. })) => {
                        self.mark_terminal_error(
                            req.transfer_id,
                            TransferState::Failed,
                            Some(message.clone()),
                        );
                        return Err(FoundationError::Protocol(message));
                    }
                    _ => {
                        self.mark_terminal_error(
                            req.transfer_id,
                            TransferState::Failed,
                            Some("未收到有效的 Accept 响应".to_string()),
                        );
                        return Err(FoundationError::Transport("文件传输流已关闭".to_string()));
                    }
                }
            }
        };

        let mut file = tokio::fs::File::open(&local_path).await?;
        let mut hasher = if resume_offset > 0 {
            compute_prefix_sha256_from_handle(&mut file, resume_offset).await?
        } else {
            Sha256::new()
        };

        self.update_progress(req.transfer_id, resume_offset, TransferState::Active);

        let mut offset = resume_offset;
        let mut buf = vec![0u8; self.config.chunk_size_bytes];
        let local_sha256: String;

        if total_bytes == 0 || offset >= total_bytes {
            local_sha256 = encode_hex(&hasher.finalize());
            stream
                .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
                    transfer_id: req.transfer_id,
                    expected_sha256: local_sha256.clone(),
                }))
                .await?;
            stream
                .send(BusFrame::Transfer(TransferMessage::Chunk {
                    transfer_id: req.transfer_id,
                    offset,
                    data_b64: String::new(),
                    eof: true,
                }))
                .await?;
        } else {
            loop {
                if *cancel_rx.borrow() {
                    let _ = stream
                        .send(BusFrame::Transfer(TransferMessage::Cancel {
                            transfer_id: req.transfer_id,
                            reason: Some("客户端取消上传".to_string()),
                        }))
                        .await;
                    if let (Some(root), Some(mp)) = (canonical_root.as_deref(), meta_file_path.as_deref()) {
                        let _ = cleanup_single_file_confined(root, mp).await;
                    }
                    self.mark_terminal_error(
                        req.transfer_id,
                        TransferState::Cancelled,
                        Some("客户端取消上传".to_string()),
                    );
                    return Err(FoundationError::Revoked("会话已撤销，中止上传".to_string()));
                }

                // Check controller-initiated Pause / Cancel control state.
                let ctrl_snapshot = item_control_rx.borrow().clone();
                match ctrl_snapshot {
                    TransferControl::Paused => {
                        let _ = stream
                            .send(BusFrame::Transfer(TransferMessage::Pause {
                                transfer_id: req.transfer_id,
                            }))
                            .await;
                        // Drain any in-flight host Progress until Paused (short timeout).
                        let mut host_acked_offset = offset;
                        let drain_deadline =
                            tokio::time::Instant::now() + std::time::Duration::from_millis(500);
                        while tokio::time::Instant::now() < drain_deadline {
                            let rem = drain_deadline
                                .saturating_duration_since(tokio::time::Instant::now());
                            match tokio::time::timeout(rem, stream.recv()).await {
                                Ok(Some(BusFrame::Transfer(TransferMessage::Progress {
                                    transfer_id,
                                    transferred_bytes,
                                    state: TransferState::Paused,
                                    ..
                                }))) if transfer_id == req.transfer_id => {
                                    host_acked_offset = transferred_bytes;
                                    break;
                                }
                                Ok(Some(BusFrame::Transfer(TransferMessage::Progress {
                                    transfer_id,
                                    transferred_bytes,
                                    ..
                                }))) if transfer_id == req.transfer_id => {
                                    host_acked_offset = transferred_bytes;
                                }
                                _ => break,
                            }
                        }
                        if let (Some(root), Some(mp)) =
                            (canonical_root.as_deref(), meta_file_path.as_deref())
                        {
                            let _ = write_meta_json_confined(
                                root,
                                mp,
                                &PersistedControllerUploadMeta {
                                    transfer_id: req.transfer_id,
                                    source_kind: Some(req.source_kind),
                                    local_path: local_trimmed.to_string(),
                                    file_name: file_name.clone(),
                                    remote_dir: clean_remote_dir.clone(),
                                    total_bytes,
                                    transferred_bytes: host_acked_offset,
                                    conflict_policy: req.conflict_policy,
                                },
                            );
                        }
                        self.update_progress(
                            req.transfer_id,
                            host_acked_offset,
                            TransferState::Paused,
                        );
                        return self.get_item(req.transfer_id).ok_or_else(|| {
                            FoundationError::Internal("暂停上传记录意外丢失".to_string())
                        });
                    }
                    TransferControl::Cancelled(reason) => {
                        let _ = stream
                            .send(BusFrame::Transfer(TransferMessage::Cancel {
                                transfer_id: req.transfer_id,
                                reason: reason.clone(),
                            }))
                            .await;
                        if let (Some(root), Some(mp)) = (canonical_root.as_deref(), meta_file_path.as_deref()) {
                            let _ = cleanup_single_file_confined(root, mp).await;
                        }
                        self.mark_terminal_error(
                            req.transfer_id,
                            TransferState::Cancelled,
                            reason,
                        );
                        return Err(FoundationError::Revoked("上传已取消".to_string()));
                    }
                    TransferControl::Active
                    | TransferControl::ResumeAt(_)
                    | TransferControl::StreamClosed => {}
                }

                let n = file.read(&mut buf).await?;
                if n == 0 {
                    local_sha256 = encode_hex(&hasher.finalize());
                    break;
                }
                match self
                    .pacer
                    .acquire(n as u64, cancel_rx, Some(&mut item_control_rx))
                    .await
                {
                    Ok(()) => {}
                    Err(PacerInterrupt::ItemControl(TransferControl::Paused)) => {
                        file.seek(SeekFrom::Start(offset)).await?;
                        continue;
                    }
                    Err(_) => {
                        let _ = stream
                            .send(BusFrame::Transfer(TransferMessage::Cancel {
                                transfer_id: req.transfer_id,
                                reason: Some("限速等待中取消上传".to_string()),
                            }))
                            .await;
                        if let (Some(root), Some(mp)) = (canonical_root.as_deref(), meta_file_path.as_deref()) {
                            let _ = cleanup_single_file_confined(root, mp).await;
                        }
                        self.mark_terminal_error(
                            req.transfer_id,
                            TransferState::Cancelled,
                            Some("上传已取消".to_string()),
                        );
                        return Err(FoundationError::Revoked("会话已撤销，中止上传".to_string()));
                    }
                }
                hasher.update(&buf[..n]);
                let next_offset = offset + n as u64;
                let eof = next_offset >= total_bytes;
                if eof {
                    let final_sha = encode_hex(&hasher.finalize());
                    // Send mandatory VerifyUpload BEFORE final Chunk { eof: true } so host
                    // enforces SHA-256 verification before atomic commit with zero extra RTT.
                    stream
                        .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
                            transfer_id: req.transfer_id,
                            expected_sha256: final_sha.clone(),
                        }))
                        .await?;
                    let data_b64 = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
                    stream
                        .send(BusFrame::Transfer(TransferMessage::Chunk {
                            transfer_id: req.transfer_id,
                            offset,
                            data_b64,
                            eof: true,
                        }))
                        .await?;
                    offset = next_offset;
                    self.update_progress(req.transfer_id, offset, TransferState::Active);
                    local_sha256 = final_sha;
                    break;
                }

                let data_b64 = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
                stream
                    .send(BusFrame::Transfer(TransferMessage::Chunk {
                        transfer_id: req.transfer_id,
                        offset,
                        data_b64,
                        eof: false,
                    }))
                    .await?;
                offset = next_offset;
                self.update_progress(req.transfer_id, offset, TransferState::Active);
                tokio::task::yield_now().await;
            }
        }

        loop {
            let next_frame = tokio::select! {
                biased;
                _ = wait_watch_true(cancel_rx) => {
                    if let (Some(root), Some(mp)) = (canonical_root.as_deref(), meta_file_path.as_deref()) {
                        let _ = cleanup_single_file_confined(root, mp).await;
                    }
                    self.mark_terminal_error(req.transfer_id, TransferState::Cancelled, Some("上传等待确认时被撤销".to_string()));
                    return Err(FoundationError::Revoked("会话已撤销，中止上传".to_string()));
                }
                frame = stream.recv() => frame,
            };
            match next_frame {
                Some(BusFrame::Transfer(TransferMessage::Progress {
                    transfer_id,
                    transferred_bytes,
                    state,
                    ..
                })) if transfer_id == req.transfer_id => {
                    self.update_progress(transfer_id, transferred_bytes, state);
                }
                Some(BusFrame::Transfer(TransferMessage::Complete {
                    transfer_id,
                    sha256,
                    saved_path,
                })) if transfer_id == req.transfer_id => {
                    if let (Some(root), Some(mp)) = (canonical_root.as_deref(), meta_file_path.as_deref()) {
                        let _ = cleanup_single_file_confined(root, mp).await;
                    }
                    if !sha256.eq_ignore_ascii_case(&local_sha256) {
                        let msg = format!(
                            "上传 SHA-256 核对失败: 本地 {local_sha256}, 远端 {sha256}"
                        );
                        self.mark_terminal_error(
                            req.transfer_id,
                            TransferState::Failed,
                            Some(msg.clone()),
                        );
                        return Err(FoundationError::Protocol(msg));
                    }
                    self.mark_completed(req.transfer_id, total_bytes, sha256, saved_path);
                    return self.get_item(req.transfer_id).ok_or_else(|| {
                        FoundationError::Internal("传输记录意外丢失".to_string())
                    });
                }
                Some(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message,
                })) if transfer_id == req.transfer_id || transfer_id.is_nil() => {
                    if let (Some(root), Some(mp)) = (canonical_root.as_deref(), meta_file_path.as_deref()) {
                        let _ = cleanup_single_file_confined(root, mp).await;
                    }
                    self.mark_terminal_error(
                        req.transfer_id,
                        TransferState::Failed,
                        Some(message.clone()),
                    );
                    return Err(FoundationError::Protocol(message));
                }
                Some(_) => continue,
                None => {
                    let msg = format!("上传未完成即断开 ({resolved_path})");
                    self.mark_terminal_error(
                        req.transfer_id,
                        TransferState::Failed,
                        Some(msg.clone()),
                    );
                    return Err(FoundationError::Transport(msg));
                }
            }
        }
    }

    /// Controller-side unified helper: downloads a remote file over a `Transfer` [`BusStream`]
    /// into a transfer-scoped `.lp.part` staging file inside this manager's `root_dir` (opened
    /// exclusively with `create_new(true)` after acquiring concurrency capacity & reserving paths),
    /// computes streaming SHA-256, propagates `flush()` + `sync_all()` errors, verifies against
    /// the host's [`TransferMessage::Complete`] digest, and atomically commits to `final_path`.
    ///
    /// Supports pausing via [`Self::pause`] (retaining `.lp.part` + `.meta` for non-zero offset
    /// resumption) and resuming via [`Self::resume_download`] or re-calling `download_file` on
    /// a paused `transfer_id`.
    pub async fn download_file(
        &self,
        stream: &mut BusStream,
        req: TransferRequest,
        remote_file_name: &str,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<TransferItem, FoundationError> {
        self.download_file_inner(stream, req, remote_file_name, false, cancel_rx)
            .await
    }

    /// Controller-side explicit download resume helper: opens an existing valid `.lp.part` staging
    /// file WITHOUT truncating it, negotiates its real non-zero byte length as `resume_offset`
    /// with the host, verifies full-file SHA-256 across the resumed prefix + tail, and atomically
    /// commits upon completion.
    pub async fn resume_download(
        &self,
        stream: &mut BusStream,
        req: TransferRequest,
        remote_file_name: &str,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<TransferItem, FoundationError> {
        self.download_file_inner(stream, req, remote_file_name, true, cancel_rx)
            .await
    }

    async fn download_file_inner(
        &self,
        stream: &mut BusStream,
        req: TransferRequest,
        remote_file_name: &str,
        explicit_resume: bool,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<TransferItem, FoundationError> {
        if req.direction != TransferDirection::Download {
            return Err(FoundationError::InvalidInput(
                "download_file 仅接受 TransferDirection::Download 请求".to_string(),
            ));
        }
        let clean_remote_name = validate_file_name(remote_file_name)?;
        let clean_remote_dir = normalize_relative_wire_path(&req.remote_dir)?;

        let canonical_root = std::fs::canonicalize(&self.config.root_dir).map_err(|err| {
            FoundationError::InvalidInput(format!(
                "本地传输根目录不可访问 ({}): {err}",
                self.config.root_dir.display()
            ))
        })?;
        if !canonical_root.is_dir() {
            return Err(FoundationError::InvalidInput(format!(
                "本地传输根目录必须是有效目录: {}",
                self.config.root_dir.display()
            )));
        }

        // Validate destination segments BEFORE acquiring permits or touching filesystem!
        let dest_rel = normalize_relative_wire_path(&req.local_path)?;
        let dest_segments = parse_clean_relative_segments(&dest_rel)?;
        let Some((dest_file_name, parent_segments)) = dest_segments.split_last() else {
            return Err(FoundationError::InvalidInput(
                "本地保存路径缺少有效文件名".to_string(),
            ));
        };
        let dest_file_name = validate_file_name(dest_file_name)?;
        let parent_rel = parent_segments.join("/");

        // I12: Expire abandoned paused entries before inspecting or starting a download.
        self.expire_paused_transfers();

        // Check existing entry state BEFORE touching disk.
        let existing_paused_paths = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.entries.get(&req.transfer_id) {
                match existing.item.state {
                    TransferState::Paused => {
                        if existing.item.source_kind != req.source_kind {
                            return Err(FoundationError::InvalidInput(format!(
                                "下载续传来源类型与原暂停任务不一致（预期 {:?}，收到 {:?}）",
                                existing.item.source_kind, req.source_kind
                            )));
                        }
                        if existing.original_file_name != clean_remote_name
                            || existing.original_remote_dir != clean_remote_dir
                            || existing.item.conflict_policy != req.conflict_policy
                        {
                            return Err(FoundationError::InvalidInput(
                                "下载续传参数或冲突策略与原暂停任务不一致".to_string(),
                            ));
                        }
                        Some((existing.final_path.clone(), existing.part_path.clone()))
                    }
                    TransferState::Pending => {
                        if existing.item.source_kind != req.source_kind {
                            return Err(FoundationError::InvalidInput(format!(
                                "下载任务 {} 来源类型与待执行队列记录不一致（预期 {:?}，收到 {:?}）",
                                req.transfer_id, existing.item.source_kind, req.source_kind
                            )));
                        }
                        None
                    }
                    other => {
                        return Err(FoundationError::InvalidInput(format!(
                            "下载任务 {} 当前状态 {:?} 不允许启动或续传",
                            req.transfer_id, other
                        )));
                    }
                }
            } else {
                None
            }
        };

        // Acquire concurrency permit BEFORE creating directories or opening any `.lp.part` file!
        let _permit = self.try_acquire_concurrency_permit()?;

        let canonical_parent = ensure_safe_dir_under_root(&canonical_root, &parent_rel)?;

        // Resolve `(final_path, part_path, resume_offset)` cleanly:
        let (final_path, part_path, requested_resume_offset, is_resuming) =
            if let Some((Some(prev_final), Some(prev_part))) = existing_paused_paths {
                verify_components_no_reparse_under_root(&canonical_root, &prev_final)?;
                verify_components_no_reparse_under_root(&canonical_root, &prev_part)?;
                let part_meta = std::fs::symlink_metadata(&prev_part).map_err(|_| {
                    FoundationError::InvalidInput("未找到可续传的本地 .lp.part 暂存文件".to_string())
                })?;
                if is_symlink_or_reparse(&part_meta) || !part_meta.is_file() {
                    return Err(FoundationError::InvalidInput(
                        "本地 .lp.part 暂存文件类型非法".to_string(),
                    ));
                }
                (prev_final, prev_part, part_meta.len(), true)
            } else if explicit_resume {
                let candidate_final = canonical_parent.join(&dest_file_name);
                let candidate_part = staging_part_path_for(&candidate_final, req.transfer_id);
                let meta_path = staging_meta_path_for(&candidate_part);
                let persisted = read_meta_json_confined::<PersistedControllerDownloadMeta>(
                    &canonical_root,
                    &meta_path,
                )?;
                let Some(pm) = persisted else {
                    return Err(FoundationError::InvalidInput(format!(
                        "未找到任务 {} 的持久化下载续传元数据",
                        req.transfer_id
                    )));
                };
                let Some(saved_source_kind) = pm.source_kind else {
                    return Err(FoundationError::InvalidInput(
                        "断点续传元数据缺少受信任的来源类型 (source_kind)，拒绝恢复".to_string(),
                    ));
                };
                if pm.transfer_id != req.transfer_id
                    || saved_source_kind != req.source_kind
                    || pm.remote_file_name != clean_remote_name
                    || pm.remote_dir != clean_remote_dir
                    || pm.local_rel_path != dest_rel
                    || pm.conflict_policy != req.conflict_policy
                {
                    return Err(FoundationError::InvalidInput(
                        "持久化下载续传元数据、来源类型或冲突策略与请求参数不匹配".to_string(),
                    ));
                }
                let final_p = PathBuf::from(&pm.final_path);
                let part_p = staging_part_path_for(&final_p, req.transfer_id);
                verify_components_no_reparse_under_root(&canonical_root, &final_p)?;
                verify_components_no_reparse_under_root(&canonical_root, &part_p)?;
                let part_meta = std::fs::symlink_metadata(&part_p).map_err(|_| {
                    FoundationError::InvalidInput("未找到可续传的本地 .lp.part 文件".to_string())
                })?;
                if is_symlink_or_reparse(&part_meta) || !part_meta.is_file() {
                    return Err(FoundationError::InvalidInput(
                        "本地 .lp.part 文件类型非法".to_string(),
                    ));
                }
                (final_p, part_p, part_meta.len(), true)
            } else {
                let resolved_final = {
                    let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    match resolve_conflict_destination(
                        &canonical_parent,
                        &dest_file_name,
                        req.transfer_id,
                        req.conflict_policy,
                        &guard.claimed_paths,
                    )? {
                        ConflictOutcome::UsePath(p) => p,
                        ConflictOutcome::Skip(_) => {
                            drop(guard);
                            let msg = "本地目标文件已存在，按 Skip 策略跳过下载".to_string();
                            self.record_rejected_start(
                                None,
                                req.transfer_id,
                                TransferDirection::Download,
                                req.source_kind,
                                clean_remote_name,
                                clean_remote_dir,
                                0,
                                req.conflict_policy,
                                TransferState::Cancelled,
                                msg.clone(),
                            );
                            return Err(FoundationError::InvalidInput(msg));
                        }
                    }
                };
                let staging = staging_part_path_for(&resolved_final, req.transfer_id);
                verify_components_no_reparse_under_root(&canonical_root, &resolved_final)?;
                verify_components_no_reparse_under_root(&canonical_root, &staging)?;
                (resolved_final, staging, 0u64, false)
            };

        let meta_path = staging_meta_path_for(&part_path);
        let remote_label_init = if clean_remote_dir.is_empty() {
            clean_remote_name.clone()
        } else {
            format!("{clean_remote_dir}/{clean_remote_name}")
        };

        // Atomically reserve `(transfer_id, final_path, part_path)` BEFORE sending Start or
        // opening any file on disk!
        let (mut item_control_rx, _) = self.reserve_transfer_slot(
            None,
            TransferItem {
                transfer_id: req.transfer_id,
                direction: TransferDirection::Download,
                source_kind: req.source_kind,
                file_name: clean_remote_name.clone(),
                local_path: final_path.to_string_lossy().into_owned(),
                remote_path: remote_label_init,
                total_bytes: 0,
                transferred_bytes: requested_resume_offset,
                sha256: None,
                state: TransferState::Active,
                conflict_policy: req.conflict_policy,
                error: None,
            },
            clean_remote_name.clone(),
            clean_remote_dir.clone(),
            0,
            Some(final_path.clone()),
            Some(part_path.clone()),
            is_resuming && self.get_item(req.transfer_id).is_some(),
            None,
        )?;

        if let Err(err) = stream
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: req.transfer_id,
                direction: TransferDirection::Download,
                source_kind: req.source_kind,
                file_name: clean_remote_name.clone(),
                remote_dir: req.remote_dir.clone(),
                total_bytes: 0,
                resume_offset: requested_resume_offset,
                conflict_policy: req.conflict_policy,
            }))
            .await
        {
            self.rollback_failed_reservation(
                req.transfer_id,
                Some(&final_path),
                Some(&part_path),
                is_resuming,
                err.to_string(),
            );
            return Err(err);
        }

        let accept_frame = tokio::select! {
            biased;
            _ = wait_watch_true(cancel_rx) => {
                self.mark_terminal_error(req.transfer_id, TransferState::Cancelled, Some("下载已取消".to_string()));
                return Err(FoundationError::Revoked("会话已撤销，中止下载".to_string()));
            }
            frame = stream.recv() => frame,
        };
        let (accepted_offset, remote_resolved) = match accept_frame {
            Some(BusFrame::Transfer(TransferMessage::Accept {
                transfer_id,
                accepted,
                resume_offset,
                resolved_path,
                reason,
            })) if transfer_id == req.transfer_id => {
                if !accepted {
                    let msg = reason.unwrap_or_else(|| "对端拒绝下载请求".to_string());
                    self.rollback_failed_reservation(
                        req.transfer_id,
                        Some(&final_path),
                        Some(&part_path),
                        is_resuming,
                        msg.clone(),
                    );
                    if msg.contains("权限") {
                        return Err(FoundationError::Unauthorized(msg));
                    }
                    return Err(FoundationError::InvalidInput(msg));
                }
                if resume_offset != requested_resume_offset {
                    let msg = format!(
                        "对端返回的下载续传偏移与本地暂存长度不一致: 本地 {requested_resume_offset}, 对端 {resume_offset}"
                    );
                    self.rollback_failed_reservation(
                        req.transfer_id,
                        Some(&final_path),
                        Some(&part_path),
                        is_resuming,
                        msg.clone(),
                    );
                    return Err(FoundationError::Protocol(msg));
                }
                (resume_offset, resolved_path.unwrap_or_default())
            }
            Some(BusFrame::Transfer(TransferMessage::Error { message, .. })) => {
                self.rollback_failed_reservation(
                    req.transfer_id,
                    Some(&final_path),
                    Some(&part_path),
                    is_resuming,
                    message.clone(),
                );
                return Err(FoundationError::Protocol(message));
            }
            _ => {
                self.rollback_failed_reservation(
                    req.transfer_id,
                    Some(&final_path),
                    Some(&part_path),
                    is_resuming,
                    "未收到有效的下载 Accept 响应".to_string(),
                );
                return Err(FoundationError::Transport("文件传输流已关闭".to_string()));
            }
        };

        // Open staging file with C08 + C09 hardening:
        // - Fresh downloads use `create_new(true)` (NEVER truncating any existing file!)
        // - Resumed downloads open existing `.lp.part` WITHOUT `truncate(true)` and verify handle!
        let (mut file, open_meta) = match open_confined_file(
            &canonical_root,
            &part_path,
            is_resuming,
            true,
            !is_resuming,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                self.rollback_failed_reservation(
                    req.transfer_id,
                    Some(&final_path),
                    Some(&part_path),
                    is_resuming,
                    err.to_string(),
                );
                return Err(err);
            }
        };

        let mut hasher = if is_resuming && accepted_offset > 0 {
            if open_meta.len() != accepted_offset {
                drop(file);
                let msg = format!(
                    "打开后本地 .lp.part 长度变化: 预期 {accepted_offset}, 实际 {}",
                    open_meta.len()
                );
                self.rollback_failed_reservation(
                    req.transfer_id,
                    Some(&final_path),
                    Some(&part_path),
                    true,
                    msg.clone(),
                );
                return Err(FoundationError::Io(msg));
            }
            match compute_prefix_sha256_from_handle(&mut file, accepted_offset).await {
                Ok(h) => h,
                Err(err) => {
                    drop(file);
                    self.rollback_failed_reservation(
                        req.transfer_id,
                        Some(&final_path),
                        Some(&part_path),
                        true,
                        err.to_string(),
                    );
                    return Err(err);
                }
            }
        } else {
            Sha256::new()
        };

        // Persist download resume sidecar metadata safely inside `canonical_root`.
        if let Err(err) = write_meta_json_confined(
            &canonical_root,
            &meta_path,
            &PersistedControllerDownloadMeta {
                transfer_id: req.transfer_id,
                source_kind: Some(req.source_kind),
                remote_file_name: clean_remote_name.clone(),
                remote_dir: clean_remote_dir.clone(),
                local_rel_path: dest_rel.clone(),
                final_path: final_path.to_string_lossy().into_owned(),
                conflict_policy: req.conflict_policy,
            },
        ) {
            drop(file);
            if !is_resuming {
                cleanup_part_file_confined(&canonical_root, &part_path).await;
            }
            self.rollback_failed_reservation(
                req.transfer_id,
                Some(&final_path),
                Some(&part_path),
                is_resuming,
                err.to_string(),
            );
            return Err(err);
        }

        let mut part_file = Some(file);
        let mut received_bytes = accepted_offset;
        self.update_progress(req.transfer_id, received_bytes, TransferState::Active);

        loop {
            let next_frame = tokio::select! {
                biased;
                _ = wait_watch_true(cancel_rx) => {
                    drop(part_file.take());
                    cleanup_part_file_confined(&canonical_root, &part_path).await;
                    let _ = stream.send(BusFrame::Transfer(TransferMessage::Cancel {
                        transfer_id: req.transfer_id,
                        reason: Some("客户端取消下载".to_string()),
                    })).await;
                    self.mark_terminal_error(req.transfer_id, TransferState::Cancelled, Some("下载已取消".to_string()));
                    return Err(FoundationError::Revoked("会话已撤销，中止下载".to_string()));
                }
                ctrl = wait_item_interrupt(&mut item_control_rx) => {
                    match ctrl {
                        TransferControl::Paused => {
                            let _ = stream.send(BusFrame::Transfer(TransferMessage::Pause {
                                transfer_id: req.transfer_id,
                            })).await;
                            if let Some(mut f) = part_file.take() {
                                if let Err(err) = f.flush().await {
                                    drop(f);
                                    self.rollback_failed_reservation(
                                        req.transfer_id,
                                        Some(&final_path),
                                        Some(&part_path),
                                        true,
                                        format!("暂停刷盘失败: {err}"),
                                    );
                                    return Err(FoundationError::Io(format!("暂停刷盘失败: {err}")));
                                }
                                if let Err(err) = f.sync_all().await {
                                    drop(f);
                                    self.rollback_failed_reservation(
                                        req.transfer_id,
                                        Some(&final_path),
                                        Some(&part_path),
                                        true,
                                        format!("暂停 sync_all 失败: {err}"),
                                    );
                                    return Err(FoundationError::Io(format!("暂停 sync_all 失败: {err}")));
                                }
                                drop(f);
                            }
                            self.release_claimed_paths(
                                req.transfer_id,
                                Some(&final_path),
                                Some(&part_path),
                            );
                            self.update_progress(req.transfer_id, received_bytes, TransferState::Paused);
                            return self.get_item(req.transfer_id).ok_or_else(|| {
                                FoundationError::Internal("暂停下载记录意外丢失".to_string())
                            });
                        }
                        TransferControl::Cancelled(reason) => {
                            drop(part_file.take());
                            cleanup_part_file_confined(&canonical_root, &part_path).await;
                            let _ = stream.send(BusFrame::Transfer(TransferMessage::Cancel {
                                transfer_id: req.transfer_id,
                                reason: reason.clone(),
                            })).await;
                            self.mark_terminal_error(req.transfer_id, TransferState::Cancelled, reason);
                            return Err(FoundationError::Revoked("下载已取消".to_string()));
                        }
                        _ => continue,
                    }
                }
                frame = stream.recv() => frame,
            };

            match next_frame {
                Some(BusFrame::Transfer(TransferMessage::Chunk {
                    transfer_id,
                    offset,
                    data_b64,
                    ..
                })) if transfer_id == req.transfer_id => {
                    if offset != received_bytes {
                        drop(part_file.take());
                        cleanup_part_file_confined(&canonical_root, &part_path).await;
                        let msg = format!(
                            "下载分块偏移不连续: 预期 {received_bytes}, 实际 {offset}"
                        );
                        self.mark_terminal_error(
                            req.transfer_id,
                            TransferState::Failed,
                            Some(msg.clone()),
                        );
                        return Err(FoundationError::Protocol(msg));
                    }
                    let bytes = base64::engine::general_purpose::STANDARD
                        .decode(&data_b64)
                        .map_err(|err| {
                            FoundationError::Protocol(format!("下载分块 Base64 解码失败: {err}"))
                        });
                    let bytes = match bytes {
                        Ok(b) => b,
                        Err(err) => {
                            drop(part_file.take());
                            cleanup_part_file_confined(&canonical_root, &part_path).await;
                            self.mark_terminal_error(
                                req.transfer_id,
                                TransferState::Failed,
                                Some(err.to_string()),
                            );
                            return Err(err);
                        }
                    };
                    if let Some(ref mut f) = part_file {
                        if let Err(err) = f.write_all(&bytes).await {
                            drop(part_file.take());
                            cleanup_part_file_confined(&canonical_root, &part_path).await;
                            let msg = format!("写入本地 .part 临时文件失败: {err}");
                            self.mark_terminal_error(
                                req.transfer_id,
                                TransferState::Failed,
                                Some(msg.clone()),
                            );
                            return Err(FoundationError::Io(msg));
                        }
                    }
                    hasher.update(&bytes);
                    received_bytes += bytes.len() as u64;
                    self.update_progress(req.transfer_id, received_bytes, TransferState::Active);
                }
                Some(BusFrame::Transfer(TransferMessage::Complete {
                    transfer_id,
                    sha256,
                    saved_path,
                })) if transfer_id == req.transfer_id => {
                    let verified_staging_file = if let Some(mut f) = part_file.take() {
                        // I11: NEVER ignore flush() or sync_all() errors before commit!
                        if let Err(err) = f.flush().await {
                            drop(f);
                            cleanup_part_file_confined(&canonical_root, &part_path).await;
                            let msg = format!("刷盘本地 .part 文件失败: {err}");
                            self.mark_terminal_error(
                                req.transfer_id,
                                TransferState::Failed,
                                Some(msg.clone()),
                            );
                            return Err(FoundationError::Io(msg));
                        }
                        if let Err(err) = f.sync_all().await {
                            drop(f);
                            cleanup_part_file_confined(&canonical_root, &part_path).await;
                            let msg = format!("同步本地 .part 文件到磁盘失败: {err}");
                            self.mark_terminal_error(
                                req.transfer_id,
                                TransferState::Failed,
                                Some(msg.clone()),
                            );
                            return Err(FoundationError::Io(msg));
                        }
                        // C09: Re-verify opened handle containment and exact length before commit.
                        match verify_tokio_handle_confined(&f, &canonical_root, &part_path).await {
                            Ok(m) if m.len() == received_bytes => Some(f),
                            Ok(_) => {
                                drop(f);
                                cleanup_part_file_confined(&canonical_root, &part_path).await;
                                let msg = "本地 .part 落盘前长度核对失败".to_string();
                                self.mark_terminal_error(
                                    req.transfer_id,
                                    TransferState::Failed,
                                    Some(msg.clone()),
                                );
                                return Err(FoundationError::Io(msg));
                            }
                            Err(err) => {
                                drop(f);
                                cleanup_part_file_confined(&canonical_root, &part_path).await;
                                self.mark_terminal_error(
                                    req.transfer_id,
                                    TransferState::Failed,
                                    Some(err.to_string()),
                                );
                                return Err(err);
                            }
                        }
                    } else {
                        None
                    };
                    let computed = encode_hex(&hasher.finalize());
                    if !computed.eq_ignore_ascii_case(&sha256) {
                        drop(verified_staging_file);
                        cleanup_part_file_confined(&canonical_root, &part_path).await;
                        let msg =
                            format!("下载 SHA-256 校验失败: 预期 {sha256}, 实际 {computed}");
                        self.mark_terminal_error(
                            req.transfer_id,
                            TransferState::Failed,
                            Some(msg.clone()),
                        );
                        return Err(FoundationError::Protocol(msg));
                    }
                    let commit_res = if let Some(staging_file) = verified_staging_file {
                        commit_open_staging_file_confined(
                            &canonical_root,
                            staging_file,
                            &part_path,
                            &final_path,
                            req.conflict_policy == ConflictPolicy::Overwrite,
                        )
                        .await
                    } else {
                        commit_staging_file_confined(
                            &canonical_root,
                            &part_path,
                            &final_path,
                            req.conflict_policy == ConflictPolicy::Overwrite,
                        )
                        .await
                    };
                    if let Err(err) = commit_res {
                        cleanup_part_file_confined(&canonical_root, &part_path).await;
                        self.mark_terminal_error(
                            req.transfer_id,
                            TransferState::Failed,
                            Some(err.to_string()),
                        );
                        return Err(err);
                    }
                    let _ = cleanup_single_file_confined(&canonical_root, &meta_path).await;
                    {
                        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                        if let Some(entry) = guard.entries.get_mut(&req.transfer_id) {
                            entry.item.local_path = final_path.to_string_lossy().into_owned();
                        }
                    }
                    let remote_label = if saved_path.is_empty() {
                        remote_resolved
                    } else {
                        saved_path
                    };
                    self.mark_completed(req.transfer_id, received_bytes, computed, remote_label);
                    return self.get_item(req.transfer_id).ok_or_else(|| {
                        FoundationError::Internal("下载记录意外丢失".to_string())
                    });
                }
                Some(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message,
                })) if transfer_id == req.transfer_id || transfer_id.is_nil() => {
                    drop(part_file.take());
                    cleanup_part_file_confined(&canonical_root, &part_path).await;
                    self.mark_terminal_error(
                        req.transfer_id,
                        TransferState::Failed,
                        Some(message.clone()),
                    );
                    return Err(FoundationError::Protocol(message));
                }
                Some(_) => continue,
                None => {
                    drop(part_file.take());
                    cleanup_part_file_confined(&canonical_root, &part_path).await;
                    let msg = "下载未完成即断开连接".to_string();
                    self.mark_terminal_error(
                        req.transfer_id,
                        TransferState::Failed,
                        Some(msg.clone()),
                    );
                    return Err(FoundationError::Transport(msg));
                }
            }
        }
    }
}

impl TransferManager {
    async fn enqueue_with_owner(
        &self,
        req: TransferRequest,
        owner: Option<TransferOwner>,
    ) -> Result<TransferItem, FoundationError> {
        let local_trimmed = req.local_path.trim();
        if local_trimmed.is_empty() {
            return Err(FoundationError::InvalidInput(
                "local_path 不能为空".to_string(),
            ));
        }

        let raw_name = Path::new(local_trimmed)
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| {
                FoundationError::InvalidInput(format!(
                    "无法从 local_path 提取有效文件名: {local_trimmed}"
                ))
            })?;
        let file_name = validate_file_name(raw_name)?;
        let clean_remote_dir = normalize_relative_wire_path(&req.remote_dir)?;
        let remote_path = if clean_remote_dir.is_empty() {
            file_name.clone()
        } else {
            format!("{clean_remote_dir}/{file_name}")
        };

        let total_bytes = match tokio::fs::metadata(local_trimmed).await {
            Ok(meta) if meta.is_file() => meta.len(),
            _ => 0,
        };

        let item = TransferItem {
            transfer_id: req.transfer_id,
            direction: req.direction,
            source_kind: req.source_kind,
            file_name: file_name.clone(),
            local_path: local_trimmed.to_string(),
            remote_path,
            total_bytes,
            transferred_bytes: 0,
            sha256: None,
            state: TransferState::Pending,
            conflict_policy: req.conflict_policy,
            error: None,
        };

        // I12: Expire abandoned paused entries before admitting new pending records.
        self.expire_paused_transfers();

        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.entries.contains_key(&req.transfer_id) {
            return Err(FoundationError::InvalidInput(format!(
                "传输任务 ID 已存在: {}",
                req.transfer_id
            )));
        }
        if guard.pending_count() >= self.config.max_pending_transfers {
            return Err(FoundationError::Transport(format!(
                "待执行文件传输队列已满 (上限 {})",
                self.config.max_pending_transfers
            )));
        }
        let (control_tx, _) = watch::channel(TransferControl::Active);
        guard.order.push(req.transfer_id);
        guard.entries.insert(
            req.transfer_id,
            ManagedEntry {
                item: item.clone(),
                owner,
                original_file_name: file_name,
                original_remote_dir: clean_remote_dir,
                original_total_bytes: total_bytes,
                final_path: None,
                part_path: None,
                expected_sha256: None,
                paused_at: None,
                control_tx,
            },
        );
        Ok(item)
    }
}

#[async_trait]
impl TransferSink for TransferManager {
    async fn enqueue(&self, req: TransferRequest) -> Result<TransferItem, FoundationError> {
        self.enqueue_with_owner(req, None).await
    }

    async fn enqueue_for_session(
        &self,
        req: TransferRequest,
        session_id: Uuid,
        peer_spki_sha256: &str,
    ) -> Result<TransferItem, FoundationError> {
        let owner = TransferOwner::try_new(peer_spki_sha256, session_id)?;
        self.enqueue_with_owner(req, Some(owner)).await
    }
}

struct ActiveUpload {
    owner: TransferOwner,
    source_kind: TransferSourceKind,
    canonical_root: PathBuf,
    final_path: PathBuf,
    part_path: PathBuf,
    wire_rel_path: String,
    file_name: String,
    remote_dir: String,
    conflict_policy: ConflictPolicy,
    total_bytes: u64,
    transferred_bytes: u64,
    paused: bool,
    expected_sha256: Option<String>,
    /// Populated once `Chunk { eof: true }` has been flushed & `sync_all()`'d on disk when
    /// `VerifyUpload` has not yet arrived; prevents committing unverified uploads.
    awaiting_verification_sha256: Option<String>,
    file: Option<tokio::fs::File>,
    hasher: Option<Sha256>,
    permit: Option<OwnedSemaphorePermit>,
}

struct ActiveDownloadTask {
    owner: TransferOwner,
    handle: JoinHandle<()>,
    control_tx: watch::Sender<TransferControl>,
}

/// Ordinary-user file transfer business module bound to `:48191` `Transfer` stream.
#[derive(Debug, Default)]
pub struct FileTransferModule {
    pub manager: Arc<TransferManager>,
}

impl FileTransferModule {
    pub fn new(manager: Arc<TransferManager>) -> Self {
        Self { manager }
    }

    pub fn with_config(config: TransferConfig) -> Self {
        Self {
            manager: Arc::new(TransferManager::new(config)),
        }
    }

    pub fn with_root(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            manager: Arc::new(TransferManager::with_root(root_dir)),
        }
    }

    /// C07: Strictly enforces `ctx.effective_permissions.tools.file_download` on EVERY `ListDir`
    /// call (even when `file_upload == true`).
    async fn handle_list_dir(
        &self,
        ctx: &BusinessContext,
        tx: &mpsc::Sender<BusFrame>,
        path: String,
    ) {
        if !ctx.effective_permissions.tools.file_download {
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id: Uuid::nil(),
                    message: "权限不足：当前会话未授予 file_download 文件下载权限，禁止列举目录"
                        .to_string(),
                }))
                .await;
            return;
        }
        match list_safe_dir(self.manager.root_dir(), &path).await {
            Ok((wire_path, entries)) => {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::DirListing {
                        path: wire_path,
                        entries,
                    }))
                    .await;
            }
            Err(err) => {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id: Uuid::nil(),
                        message: sanitize_wire_transfer_error(&err),
                    }))
                    .await;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_start_upload(
        &self,
        ctx: &BusinessContext,
        tx: &mpsc::Sender<BusFrame>,
        uploads: &mut HashMap<Uuid, ActiveUpload>,
        transfer_id: Uuid,
        source_kind: TransferSourceKind,
        file_name: String,
        remote_dir: String,
        total_bytes: u64,
        resume_offset: u64,
        conflict_policy: ConflictPolicy,
    ) {
        let caller_owner = TransferOwner::from_context(ctx);

        // 1. Strictly enforce separate `file_upload` permission bit BEFORE any filesystem side effect.
        if !ctx.effective_permissions.tools.file_upload {
            let reason = "权限不足：当前会话未授予 file_upload 文件上传权限".to_string();
            self.manager.record_rejected_start(
                Some(caller_owner),
                transfer_id,
                TransferDirection::Upload,
                source_kind,
                file_name,
                remote_dir,
                total_bytes,
                conflict_policy,
                TransferState::Failed,
                reason.clone(),
            );
            send_accept_rejected(tx, transfer_id, 0, None, reason).await;
            return;
        }

        if uploads.contains_key(&transfer_id) {
            send_accept_rejected(
                tx,
                transfer_id,
                0,
                None,
                format!("上传任务已在进行中: {transfer_id}"),
            )
            .await;
            return;
        }

        let clean_name = match validate_file_name(&file_name) {
            Ok(name) => name,
            Err(err) => {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    sanitize_wire_transfer_error(&err),
                )
                .await;
                return;
            }
        };

        let normalized_remote_dir = match normalize_relative_wire_path(&remote_dir) {
            Ok(dir) => dir,
            Err(err) => {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    sanitize_wire_transfer_error(&err),
                )
                .await;
                return;
            }
        };

        if resume_offset > total_bytes {
            send_accept_rejected(
                tx,
                transfer_id,
                0,
                None,
                format!("续传偏移 ({resume_offset}) 超过文件总大小 ({total_bytes})"),
            )
            .await;
            return;
        }

        // I12: Expire abandoned paused entries & clean up their staging files before resume/start.
        self.manager.expire_paused_transfers();

        // 2. C10 + C11: Validate ownership, source_kind & metadata BEFORE touching capacity or disk!
        let in_memory_resume = if resume_offset > 0 {
            match self.manager.lookup_owned_resume_upload(
                &caller_owner,
                transfer_id,
                source_kind,
                &clean_name,
                &normalized_remote_dir,
                total_bytes,
                conflict_policy,
            ) {
                Ok(found) => found,
                Err(err) => {
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        sanitize_wire_transfer_error(&err),
                    )
                    .await;
                    return;
                }
            }
        } else {
            if let Err(err) = self.manager.verify_entry_owner_for_new_start(
                &caller_owner,
                transfer_id,
                TransferDirection::Upload,
                source_kind,
                &clean_name,
            ) {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    sanitize_wire_transfer_error(&err),
                )
                .await;
                return;
            }
            None
        };

        let root_dir = self.manager.root_dir();
        let canonical_root = match std::fs::canonicalize(root_dir) {
            Ok(r) if r.is_dir() => r,
            Ok(_) => {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    "传输根目录不是有效目录".to_string(),
                )
                .await;
                return;
            }
            Err(err) => {
                tracing::warn!(
                    transfer_id = %transfer_id,
                    root_dir = %root_dir.display(),
                    error = %err,
                    "Transfer root inaccessible in handle_start_upload"
                );
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    "传输根目录不可访问".to_string(),
                )
                .await;
                return;
            }
        };

        // Pre-validate existing directory components (catches symlinks/junctions before permit/mkdir).
        if let Err(err) = resolve_safe_path(root_dir, &remote_dir) {
            send_accept_rejected(
                tx,
                transfer_id,
                0,
                None,
                sanitize_wire_transfer_error(&err),
            )
            .await;
            return;
        }

        // 3. C08: Acquire concurrency capacity permit BEFORE creating directories or opening any `.lp.part` file!
        let permit = match self.manager.try_acquire_concurrency_permit() {
            Ok(p) => p,
            Err(err) => {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    sanitize_wire_transfer_error(&err),
                )
                .await;
                return;
            }
        };

        let canonical_dir = match ensure_safe_dir_under_root(&canonical_root, &normalized_remote_dir)
        {
            Ok(d) => d,
            Err(err) => {
                drop(permit);
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    sanitize_wire_transfer_error(&err),
                )
                .await;
                return;
            }
        };

        // 4. Resolve destination, transfer-scoped staging path, and resume metadata BEFORE opening files.
        let (
            final_path,
            part_path,
            persisted_expected_sha,
            is_in_memory_resume,
            rebind_from_session,
        ) = if resume_offset > 0 {
            if let Some((existing_final, existing_part, existing_sha, rebind_from)) =
                in_memory_resume
            {
                (
                    existing_final,
                    existing_part,
                    existing_sha,
                    true,
                    rebind_from,
                )
            } else {
                // Disk-backed resume path (fresh stream or post-restart): require a valid
                // persisted `.lp.part.meta` and strictly validate the COMPLETE ownership, session,
                // and destination tuple (C10):
                // - ALWAYS require EITHER:
                //   (1) exact `persisted.session_id == caller_owner.session_id`, OR
                //   (2) an explicitly registered one-time restart-resume grant via
                //       `TransferManager::authorize_restart_resume(transfer_id, owner_spki,
                //       persisted.session_id, caller_owner.session_id)`.
                //   NEVER skip `session_id` validation because `manager_instance_id` changed!
                // - ALWAYS validate: `transfer_id`, `owner_spki_sha256`, `direction`, `file_name`,
                //   `remote_dir`, `wire_rel_path`, `total_bytes`, AND `conflict_policy`.
                let candidate_dest = canonical_dir.join(&clean_name);
                let candidate_part = staging_part_path_for(&candidate_dest, transfer_id);
                let meta_path = staging_meta_path_for(&candidate_part);
                let persisted = match read_meta_json_confined::<PersistedStagingMeta>(
                    &canonical_root,
                    &meta_path,
                ) {
                    Ok(Some(m)) => m,
                    Ok(None) => {
                        drop(permit);
                        send_accept_rejected(
                            tx,
                            transfer_id,
                            0,
                            None,
                            "未找到归属当前对等端的可续传暂存记录".to_string(),
                        )
                        .await;
                        return;
                    }
                    Err(err) => {
                        drop(permit);
                        send_accept_rejected(
                            tx,
                            transfer_id,
                            0,
                            None,
                            sanitize_wire_transfer_error(&err),
                        )
                        .await;
                        return;
                    }
                };
                let candidate_wire_rel =
                    match to_wire_relative_path(&canonical_root, &candidate_dest) {
                        Ok(rel) => rel,
                        Err(err) => {
                            drop(permit);
                            send_accept_rejected(
                                tx,
                                transfer_id,
                                0,
                                None,
                                sanitize_wire_transfer_error(&err),
                            )
                            .await;
                            return;
                        }
                    };
                let disk_rebind_from = if persisted.session_id == caller_owner.session_id {
                    None
                } else if self.manager.has_valid_restart_resume_grant(
                    transfer_id,
                    &caller_owner.owner_spki_sha256,
                    persisted.session_id,
                    caller_owner.session_id,
                ) {
                    Some(persisted.session_id)
                } else {
                    drop(permit);
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        "权限不足：跨会话或重启续传必须匹配原 session_id 或具备显式 authorize_restart_resume 授权"
                            .to_string(),
                    )
                    .await;
                    return;
                };
                let Some(saved_source_kind) = persisted.source_kind else {
                    drop(permit);
                    let err = FoundationError::InvalidInput(
                        "断点续传元数据缺少受信任的来源类型 (source_kind)，拒绝恢复".to_string(),
                    );
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        sanitize_wire_transfer_error(&err),
                    )
                    .await;
                    return;
                };
                if persisted.transfer_id != transfer_id
                    || !verify_spki_sha256_constant_time(
                        &persisted.owner_spki_sha256,
                        &caller_owner.owner_spki_sha256,
                    )
                    || persisted.direction != TransferDirection::Upload
                    || saved_source_kind != source_kind
                    || persisted.file_name != clean_name
                    || persisted.remote_dir != normalized_remote_dir
                    || persisted.wire_rel_path != candidate_wire_rel
                    || persisted.total_bytes != total_bytes
                    || persisted.conflict_policy != conflict_policy
                {
                    drop(permit);
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        "权限不足或续传元数据（会话/所有权/来源类型/目标/冲突策略）与原上传记录不匹配，已拒绝续传"
                            .to_string(),
                    )
                    .await;
                    return;
                }
                (
                    candidate_dest,
                    candidate_part,
                    persisted.expected_sha256,
                    false,
                    disk_rebind_from,
                )
            }
        } else {
            let outcome = {
                let guard = self.manager.state.lock().unwrap_or_else(|e| e.into_inner());
                resolve_conflict_destination(
                    &canonical_dir,
                    &clean_name,
                    transfer_id,
                    conflict_policy,
                    &guard.claimed_paths,
                )
            };
            let dest = match outcome {
                Ok(ConflictOutcome::UsePath(p)) => p,
                Ok(ConflictOutcome::Skip(existing)) => {
                    drop(permit);
                    let wire_rel = to_wire_relative_path(&canonical_root, &existing).ok();
                    let reason = "目标文件已存在，按 Skip 策略跳过".to_string();
                    self.manager.record_rejected_start(
                        Some(caller_owner),
                        transfer_id,
                        TransferDirection::Upload,
                        source_kind,
                        clean_name,
                        wire_rel.clone().unwrap_or_default(),
                        total_bytes,
                        conflict_policy,
                        TransferState::Cancelled,
                        reason.clone(),
                    );
                    send_accept_rejected(tx, transfer_id, 0, wire_rel, reason).await;
                    return;
                }
                Err(err) => {
                    drop(permit);
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        sanitize_wire_transfer_error(&err),
                    )
                    .await;
                    return;
                }
            };
            let part = staging_part_path_for(&dest, transfer_id);
            (dest, part, None, false, None)
        };

        if !final_path.starts_with(&canonical_root) || !part_path.starts_with(&canonical_root) {
            drop(permit);
            send_accept_rejected(
                tx,
                transfer_id,
                0,
                None,
                "目标或暂存路径越界 root_dir".to_string(),
            )
            .await;
            return;
        }
        if let Err(err) = verify_components_no_reparse_under_root(&canonical_root, &final_path)
            .and_then(|_| verify_components_no_reparse_under_root(&canonical_root, &part_path))
            .and_then(|_| ensure_not_symlink(&final_path))
            .and_then(|_| ensure_not_symlink(&part_path))
        {
            drop(permit);
            send_accept_rejected(
                tx,
                transfer_id,
                0,
                None,
                sanitize_wire_transfer_error(&err),
            )
            .await;
            return;
        }

        let wire_rel_path = match to_wire_relative_path(&canonical_root, &final_path) {
            Ok(rel) => rel,
            Err(err) => {
                drop(permit);
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    sanitize_wire_transfer_error(&err),
                )
                .await;
                return;
            }
        };

        let resolved_file_name = final_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&clean_name)
            .to_string();

        // 5. C08: Atomically reserve `(transfer_id, owner, final_path, part_path)` in `TransferManager`
        //    BEFORE opening or creating ANY file on disk!
        let (_ctrl_rx, entry_expected_sha) = match self.manager.reserve_transfer_slot(
            Some(caller_owner.clone()),
            TransferItem {
                transfer_id,
                direction: TransferDirection::Upload,
                source_kind,
                file_name: resolved_file_name.clone(),
                local_path: final_path.to_string_lossy().into_owned(),
                remote_path: wire_rel_path.clone(),
                total_bytes,
                transferred_bytes: resume_offset,
                sha256: None,
                state: TransferState::Active,
                conflict_policy,
                error: None,
            },
            clean_name.clone(),
            normalized_remote_dir.clone(),
            total_bytes,
            Some(final_path.clone()),
            Some(part_path.clone()),
            is_in_memory_resume,
            rebind_from_session,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                drop(permit);
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    sanitize_wire_transfer_error(&err),
                )
                .await;
                return;
            }
        };

        let effective_expected_sha = entry_expected_sha.or(persisted_expected_sha);

        // 6. C08 + C09: Open staging `.lp.part` file strictly inside `canonical_root` with OS no-follow
        //    + post-open handle verification (`create_new(true)` for fresh uploads, NEVER truncating!).
        let (file, hasher) = if resume_offset > 0 {
            let (mut f, open_meta) =
                match open_confined_file(&canonical_root, &part_path, true, true, false) {
                    Ok(pair) => pair,
                    Err(err) => {
                        self.manager.rollback_failed_reservation(
                            transfer_id,
                            Some(&final_path),
                            Some(&part_path),
                            is_in_memory_resume,
                            err.to_string(),
                        );
                        drop(permit);
                        send_accept_rejected(
                            tx,
                            transfer_id,
                            0,
                            None,
                            sanitize_wire_transfer_error(&err),
                        )
                        .await;
                        return;
                    }
                };
            let existing_len = open_meta.len();
            if existing_len != resume_offset {
                drop(f);
                let reason = format!(
                    "续传偏移与现有 .part 长度不一致: 请求 {resume_offset}, 实际 {existing_len}"
                );
                if is_in_memory_resume {
                    // Keep existing in-memory entry in Paused (not terminal Failed) because a
                    // valid resumable `.lp.part` exists on disk and we are reporting `existing_len`
                    // for immediate offset retry.
                    self.manager.rollback_failed_reservation(
                        transfer_id,
                        Some(&final_path),
                        Some(&part_path),
                        true,
                        reason.clone(),
                    );
                } else {
                    // Remove the tentative in-memory entry created during disk-backed probe while
                    // preserving `.lp.part` / `.lp.part.meta` and any one-time restart-resume grant
                    // for the authorized client's immediate offset retry!
                    self.manager.rollback_tentative_disk_resume(
                        transfer_id,
                        Some(&final_path),
                        Some(&part_path),
                    );
                }
                drop(permit);
                send_accept_rejected(tx, transfer_id, existing_len, None, reason).await;
                return;
            }
            let h = match compute_prefix_sha256_from_handle(&mut f, resume_offset).await {
                Ok(h) => h,
                Err(err) => {
                    drop(f);
                    if is_in_memory_resume {
                        self.manager.rollback_failed_reservation(
                            transfer_id,
                            Some(&final_path),
                            Some(&part_path),
                            true,
                            err.to_string(),
                        );
                    } else {
                        self.manager.rollback_tentative_disk_resume(
                            transfer_id,
                            Some(&final_path),
                            Some(&part_path),
                        );
                    }
                    drop(permit);
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        existing_len,
                        None,
                        sanitize_wire_transfer_error(&err),
                    )
                    .await;
                    return;
                }
            };
            (f, h)
        } else {
            let (f, _meta) =
                match open_confined_file(&canonical_root, &part_path, false, true, true) {
                    Ok(pair) => pair,
                    Err(err) => {
                        self.manager.rollback_failed_reservation(
                            transfer_id,
                            Some(&final_path),
                            Some(&part_path),
                            false,
                            err.to_string(),
                        );
                        drop(permit);
                        send_accept_rejected(
                            tx,
                            transfer_id,
                            0,
                            None,
                            sanitize_wire_transfer_error(&err),
                        )
                        .await;
                        return;
                    }
                };
            (f, Sha256::new())
        };

        // C10: If this resume relies on an explicit one-time restart-resume grant, consume the
        // grant atomically and rebind live ownership to `caller_owner` BEFORE updating `.lp.part.meta`.
        if let Some(orig_session_id) = rebind_from_session {
            if !self.manager.consume_restart_resume_grant_and_rebind(
                transfer_id,
                &caller_owner.owner_spki_sha256,
                orig_session_id,
                caller_owner.session_id,
            ) {
                drop(file);
                if is_in_memory_resume {
                    self.manager.rollback_failed_reservation(
                        transfer_id,
                        Some(&final_path),
                        Some(&part_path),
                        true,
                        "重启续传一次性授权已失效或已被使用".to_string(),
                    );
                } else {
                    self.manager.rollback_tentative_disk_resume(
                        transfer_id,
                        Some(&final_path),
                        Some(&part_path),
                    );
                }
                drop(permit);
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    "权限不足：重启续传一次性授权已失效或已被使用".to_string(),
                )
                .await;
                return;
            }
        }

        // Persist owner-bound staging metadata sidecar so restart resume enforces owner & metadata.
        let meta_path = staging_meta_path_for(&part_path);
        if let Err(err) = write_meta_json_confined(
            &canonical_root,
            &meta_path,
            &PersistedStagingMeta {
                transfer_id,
                owner_spki_sha256: caller_owner.owner_spki_sha256.clone(),
                session_id: caller_owner.session_id,
                manager_instance_id: Some(self.manager.instance_id),
                direction: TransferDirection::Upload,
                source_kind: Some(source_kind),
                file_name: clean_name.clone(),
                remote_dir: normalized_remote_dir.clone(),
                wire_rel_path: wire_rel_path.clone(),
                total_bytes,
                conflict_policy,
                expected_sha256: effective_expected_sha.clone(),
            },
        ) {
            drop(file);
            if resume_offset == 0 {
                cleanup_part_file_confined(&canonical_root, &part_path).await;
            }
            self.manager.rollback_failed_reservation(
                transfer_id,
                Some(&final_path),
                Some(&part_path),
                is_in_memory_resume,
                err.to_string(),
            );
            drop(permit);
            send_accept_rejected(
                tx,
                transfer_id,
                0,
                None,
                sanitize_wire_transfer_error(&err),
            )
            .await;
            return;
        }

        if source_kind == TransferSourceKind::HostSendFloat {
            emit_transfer_offered_best_effort(
                ctx,
                transfer_id,
                resolved_file_name,
                total_bytes,
                true,
            );
        }

        uploads.insert(
            transfer_id,
            ActiveUpload {
                owner: caller_owner,
                source_kind,
                canonical_root,
                final_path,
                part_path,
                wire_rel_path: wire_rel_path.clone(),
                file_name: clean_name,
                remote_dir: normalized_remote_dir,
                conflict_policy,
                total_bytes,
                transferred_bytes: resume_offset,
                paused: false,
                expected_sha256: effective_expected_sha,
                awaiting_verification_sha256: None,
                file: Some(file),
                hasher: Some(hasher),
                permit: Some(permit),
            },
        );

        let _ = tx
            .send(BusFrame::Transfer(TransferMessage::Accept {
                transfer_id,
                accepted: true,
                resume_offset,
                resolved_path: Some(wire_rel_path),
                reason: None,
            }))
            .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_start_download(
        &self,
        ctx: &Arc<BusinessContext>,
        tx: &mpsc::Sender<BusFrame>,
        downloads: &mut HashMap<Uuid, ActiveDownloadTask>,
        transfer_id: Uuid,
        source_kind: TransferSourceKind,
        file_name: String,
        remote_dir: String,
        resume_offset: u64,
        conflict_policy: ConflictPolicy,
    ) {
        let caller_owner = TransferOwner::from_context(ctx);

        // Strictly enforce separate `file_download` permission bit.
        if !ctx.effective_permissions.tools.file_download {
            let reason = "权限不足：当前会话未授予 file_download 文件下载权限".to_string();
            self.manager.record_rejected_start(
                Some(caller_owner),
                transfer_id,
                TransferDirection::Download,
                source_kind,
                file_name,
                remote_dir,
                0,
                conflict_policy,
                TransferState::Failed,
                reason.clone(),
            );
            send_accept_rejected(tx, transfer_id, 0, None, reason).await;
            return;
        }

        if downloads.contains_key(&transfer_id) {
            send_accept_rejected(
                tx,
                transfer_id,
                0,
                None,
                format!("下载任务已在进行中: {transfer_id}"),
            )
            .await;
            return;
        }

        let clean_name = match validate_file_name(&file_name) {
            Ok(name) => name,
            Err(err) => {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    sanitize_wire_transfer_error(&err),
                )
                .await;
                return;
            }
        };

        let normalized_remote_dir = match normalize_relative_wire_path(&remote_dir) {
            Ok(dir) => dir,
            Err(err) => {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    sanitize_wire_transfer_error(&err),
                )
                .await;
                return;
            }
        };

        // I12: Expire abandoned paused entries before checking resume/start state.
        self.manager.expire_paused_transfers();

        // Check ownership / duplicate / resume validity BEFORE acquiring permit or opening file.
        // C11: Strictly enforce `existing.item.source_kind == source_kind` on BOTH Pending start
        // and Paused resume.
        // I09: For owner-verified pre-enqueued `ClipboardFile` downloads, extract the exact
        // host-offered local path so files offered outside `root_dir/clipboard/` can be served
        // safely via `open_confined_file(&canonical_parent, ...)` strictly to that owner.
        let resume_check: Result<(bool, Option<PathBuf>), FoundationError> = (|| {
            let guard = self.manager.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(existing) = guard.entries.get(&transfer_id) else {
                return Ok((false, None));
            };
            let owner_verified = if let Some(ref existing_owner) = existing.owner {
                if !existing_owner.matches(&caller_owner) {
                    return Err(FoundationError::Unauthorized(format!(
                        "权限不足：下载任务 {transfer_id} 归属于其他会话或对等端"
                    )));
                }
                true
            } else {
                false
            };
            if existing.item.direction != TransferDirection::Download {
                return Err(FoundationError::InvalidInput(format!(
                    "传输任务 {transfer_id} 方向不匹配"
                )));
            }
            let is_resume = match existing.item.state {
                TransferState::Paused => {
                    if existing.item.source_kind != source_kind {
                        return Err(FoundationError::InvalidInput(format!(
                            "下载续传来源类型与原始任务 {transfer_id} 不一致（预期 {:?}，收到 {:?}）",
                            existing.item.source_kind, source_kind
                        )));
                    }
                    if existing.original_file_name != clean_name
                        || existing.original_remote_dir != normalized_remote_dir
                        || existing.item.conflict_policy != conflict_policy
                    {
                        return Err(FoundationError::InvalidInput(
                            "下载续传目标或冲突策略与原始任务不一致".to_string(),
                        ));
                    }
                    true
                }
                TransferState::Pending => {
                    if existing.item.source_kind != source_kind {
                        return Err(FoundationError::InvalidInput(format!(
                            "下载任务 {transfer_id} 来源类型与待执行队列记录不匹配（预期 {:?}，收到 {:?}）",
                            existing.item.source_kind, source_kind
                        )));
                    }
                    if !existing.original_file_name.is_empty()
                        && existing.original_file_name != clean_name
                    {
                        return Err(FoundationError::InvalidInput(format!(
                            "下载任务 {transfer_id} 文件名与待执行队列记录不匹配（预期 {}，收到 {}）",
                            existing.original_file_name, clean_name
                        )));
                    }
                    false
                }
                other => {
                    return Err(FoundationError::InvalidInput(format!(
                        "下载任务 {transfer_id} 当前状态 {other:?} 不允许重复启动"
                    )));
                }
            };

            let offered_local_path = if owner_verified
                && existing.item.source_kind == TransferSourceKind::ClipboardFile
                && existing.item.direction == TransferDirection::Download
                && existing.original_file_name == clean_name
            {
                let trimmed_local = existing.item.local_path.trim();
                if !trimmed_local.is_empty() {
                    let candidate = PathBuf::from(trimmed_local);
                    if candidate.parent().is_some_and(|p| !p.as_os_str().is_empty()) {
                        Some(candidate)
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };

            Ok((is_resume, offered_local_path))
        })();
        let (is_in_memory_resume, offered_local_path) = match resume_check {
            Ok(v) => v,
            Err(err) => {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    sanitize_wire_transfer_error(&err),
                )
                .await;
                return;
            }
        };

        let rel_path = if normalized_remote_dir.is_empty() {
            clean_name.clone()
        } else {
            format!("{normalized_remote_dir}/{clean_name}")
        };

        let (open_root, resolved_file, wire_rel_path) = if let Some(offered) = offered_local_path {
            if offered.file_name().and_then(|n| n.to_str()) != Some(clean_name.as_str())
                || offered
                    .components()
                    .any(|c| matches!(c, Component::ParentDir))
            {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    format!("剪贴板通告本地路径与下载文件名不一致或包含非法父目录段: {clean_name}"),
                )
                .await;
                return;
            }
            let Some(parent_dir) = offered.parent().filter(|p| !p.as_os_str().is_empty()) else {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    "剪贴板通告本地路径缺少有效父目录".to_string(),
                )
                .await;
                return;
            };
            let canonical_parent = match std::fs::canonicalize(parent_dir) {
                Ok(p) if p.is_dir() => p,
                Ok(_) => {
                    tracing::warn!(
                        transfer_id = %transfer_id,
                        parent_dir = %parent_dir.display(),
                        "Offered clipboard file parent path is not a directory"
                    );
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        "剪贴板通告源父目录无效".to_string(),
                    )
                    .await;
                    return;
                }
                Err(err) => {
                    tracing::warn!(
                        transfer_id = %transfer_id,
                        parent_dir = %parent_dir.display(),
                        error = %err,
                        "Offered clipboard file parent directory is inaccessible"
                    );
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        "剪贴板通告源父目录不可访问".to_string(),
                    )
                    .await;
                    return;
                }
            };
            let confined_offered = canonical_parent.join(&clean_name);
            (canonical_parent, confined_offered, rel_path)
        } else {
            let root_dir = self.manager.root_dir();
            let canonical_root = match std::fs::canonicalize(root_dir) {
                Ok(r) if r.is_dir() => r,
                _ => {
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        "传输根目录不可访问".to_string(),
                    )
                    .await;
                    return;
                }
            };

            let resolved_file = match resolve_safe_path(root_dir, &rel_path) {
                Ok(p) => p,
                Err(err) => {
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        sanitize_wire_transfer_error(&err),
                    )
                    .await;
                    return;
                }
            };

            let wire_rel_path = match to_wire_relative_path(&canonical_root, &resolved_file) {
                Ok(rel) => rel,
                Err(err) => {
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        sanitize_wire_transfer_error(&err),
                    )
                    .await;
                    return;
                }
            };

            (canonical_root, resolved_file, wire_rel_path)
        };

        // Acquire concurrency permit BEFORE opening file handle!
        let permit = match self.manager.try_acquire_concurrency_permit() {
            Ok(p) => p,
            Err(err) => {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    sanitize_wire_transfer_error(&err),
                )
                .await;
                return;
            }
        };

        // C09 + I09 + N17: Open target file ONCE with no-follow + post-open handle verification
        // and pass that exact verified `File` handle straight to `run_download_task` (zero TOCTOU!),
        // ensuring any failure is strictly sanitized so host absolute paths NEVER leak on the wire.
        let (mut file, meta) =
            match open_confined_file(&open_root, &resolved_file, true, false, false) {
                Ok(pair) => pair,
                Err(err) => {
                    drop(permit);
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        sanitize_wire_transfer_error(&err),
                    )
                    .await;
                    return;
                }
            };

        let total_bytes = meta.len();
        if resume_offset > total_bytes {
            drop(file);
            drop(permit);
            send_accept_rejected(
                tx,
                transfer_id,
                total_bytes,
                None,
                format!("下载续传偏移 ({resume_offset}) 超过文件总大小 ({total_bytes})"),
            )
            .await;
            return;
        }

        let initial_hasher = if resume_offset > 0 {
            match compute_prefix_sha256_from_handle(&mut file, resume_offset).await {
                Ok(h) => h,
                Err(err) => {
                    drop(file);
                    drop(permit);
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        sanitize_wire_transfer_error(&err),
                    )
                    .await;
                    return;
                }
            }
        } else {
            Sha256::new()
        };

        let (control_rx, _) = match self.manager.reserve_transfer_slot(
            Some(caller_owner.clone()),
            TransferItem {
                transfer_id,
                direction: TransferDirection::Download,
                source_kind,
                file_name: clean_name.clone(),
                local_path: resolved_file.to_string_lossy().into_owned(),
                remote_path: wire_rel_path.clone(),
                total_bytes,
                transferred_bytes: resume_offset,
                sha256: None,
                state: TransferState::Active,
                conflict_policy,
                error: None,
            },
            clean_name.clone(),
            normalized_remote_dir,
            total_bytes,
            None,
            None,
            is_in_memory_resume,
            None,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                drop(file);
                drop(permit);
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    sanitize_wire_transfer_error(&err),
                )
                .await;
                return;
            }
        };

        let control_tx = {
            let guard = self.manager.state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .entries
                .get(&transfer_id)
                .map(|e| e.control_tx.clone())
                .expect("just reserved download entry")
        };

        if source_kind == TransferSourceKind::HostSendFloat {
            emit_transfer_offered_best_effort(ctx, transfer_id, clean_name, total_bytes, true);
        }

        if tx
            .send(BusFrame::Transfer(TransferMessage::Accept {
                transfer_id,
                accepted: true,
                resume_offset,
                resolved_path: Some(wire_rel_path.clone()),
                reason: None,
            }))
            .await
            .is_err()
        {
            drop(file);
            drop(permit);
            self.manager.mark_terminal_error(
                transfer_id,
                TransferState::Cancelled,
                Some("发送下载 Accept 前流已关闭".to_string()),
            );
            return;
        }

        let manager = Arc::clone(&self.manager);
        let tx_clone = tx.clone();
        let cancel_rx = ctx.cancel_rx.clone();
        let handle = tokio::spawn(async move {
            run_download_task(
                manager,
                transfer_id,
                file,
                initial_hasher,
                wire_rel_path,
                total_bytes,
                resume_offset,
                permit,
                tx_clone,
                cancel_rx,
                control_rx,
            )
            .await;
        });

        downloads.insert(
            transfer_id,
            ActiveDownloadTask {
                owner: caller_owner,
                handle,
                control_tx,
            },
        );
    }

    async fn handle_verify_upload(
        &self,
        ctx: &BusinessContext,
        tx: &mpsc::Sender<BusFrame>,
        uploads: &mut HashMap<Uuid, ActiveUpload>,
        transfer_id: Uuid,
        expected_sha256: String,
    ) {
        if !ctx.effective_permissions.tools.file_upload {
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: "权限不足：当前会话未授予 file_upload 上传权限".to_string(),
                }))
                .await;
            return;
        }

        let caller_owner = TransferOwner::from_context(ctx);
        let normalized_expected = match validate_sha256_hex(&expected_sha256) {
            Ok(h) => h,
            Err(err) => {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: sanitize_wire_transfer_error(&err),
                    }))
                    .await;
                return;
            }
        };

        let Some(upload) = uploads.get_mut(&transfer_id) else {
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: format!("未找到归属当前会话的活动上传任务: {transfer_id}"),
                }))
                .await;
            return;
        };

        if !upload.owner.matches(&caller_owner) {
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: "权限不足：无法校验其他会话或对等端的上传任务".to_string(),
                }))
                .await;
            return;
        }

        // If a pre-registered expected SHA-256 already exists and disagrees, fail immediately!
        let conflicting_existing = upload
            .expected_sha256
            .as_ref()
            .filter(|existing| !existing.eq_ignore_ascii_case(&normalized_expected))
            .cloned();
        if let Some(existing) = conflicting_existing {
            let mut failed = uploads.remove(&transfer_id).expect("upload exists");
            drop(failed.file.take());
            cleanup_part_file_confined(&failed.canonical_root, &failed.part_path).await;
            drop(failed.permit.take());
            let msg = format!(
                "SHA-256 校验声明冲突: 预绑定 {existing}, VerifyUpload {normalized_expected}"
            );
            self.manager.mark_terminal_error(
                transfer_id,
                TransferState::Failed,
                Some(msg.clone()),
            );
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: msg,
                }))
                .await;
            return;
        }

        upload.expected_sha256 = Some(normalized_expected.clone());
        let _ = self
            .manager
            .set_expected_sha256(transfer_id, &normalized_expected);

        // If EOF already arrived and flushed+synced, finalize verification & commit right now!
        if upload.awaiting_verification_sha256.is_some() {
            let mut completed_upload = uploads.remove(&transfer_id).expect("upload exists");
            let computed_sha = completed_upload
                .awaiting_verification_sha256
                .take()
                .unwrap_or_default();
            self.commit_verified_upload(
                tx,
                transfer_id,
                completed_upload,
                computed_sha,
                normalized_expected,
            )
            .await;
        }
    }

    async fn commit_verified_upload(
        &self,
        tx: &mpsc::Sender<BusFrame>,
        transfer_id: Uuid,
        mut completed_upload: ActiveUpload,
        computed_sha256: String,
        expected_sha256: String,
    ) {
        if !computed_sha256.eq_ignore_ascii_case(&expected_sha256) {
            drop(completed_upload.file.take());
            cleanup_part_file_confined(&completed_upload.canonical_root, &completed_upload.part_path).await;
            drop(completed_upload.permit.take());
            let msg = format!(
                "流式 SHA-256 校验失败: 预期 {expected_sha256}, 实际 {computed_sha256}"
            );
            self.manager.mark_terminal_error(
                transfer_id,
                TransferState::Failed,
                Some(msg.clone()),
            );
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: msg,
                }))
                .await;
            return;
        }

        let commit_res = if let Some(staging_file) = completed_upload.file.take() {
            commit_open_staging_file_confined(
                &completed_upload.canonical_root,
                staging_file,
                &completed_upload.part_path,
                &completed_upload.final_path,
                completed_upload.conflict_policy == ConflictPolicy::Overwrite,
            )
            .await
        } else {
            commit_staging_file_confined(
                &completed_upload.canonical_root,
                &completed_upload.part_path,
                &completed_upload.final_path,
                completed_upload.conflict_policy == ConflictPolicy::Overwrite,
            )
            .await
        };

        if let Err(err) = commit_res {
            cleanup_part_file_confined(&completed_upload.canonical_root, &completed_upload.part_path).await;
            drop(completed_upload.permit.take());
            tracing::warn!(transfer_id = %transfer_id, error = %err, "Atomic upload commit failed");
            let msg = format!("原子 rename 落盘失败: {}", sanitize_wire_transfer_error(&err));
            self.manager.mark_terminal_error(
                transfer_id,
                TransferState::Failed,
                Some(msg.clone()),
            );
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: sanitize_wire_reason(msg),
                }))
                .await;
            return;
        }

        // Remove resume metadata sidecar cleanly now that final file is atomically committed.
        let meta_path = staging_meta_path_for(&completed_upload.part_path);
        let _ = cleanup_single_file_confined(&completed_upload.canonical_root, &meta_path).await;

        self.manager.mark_completed(
            transfer_id,
            completed_upload.total_bytes,
            computed_sha256.clone(),
            completed_upload.wire_rel_path.clone(),
        );
        drop(completed_upload.permit.take());

        let _ = tx
            .send(BusFrame::Transfer(TransferMessage::Complete {
                transfer_id,
                sha256: computed_sha256,
                saved_path: completed_upload.wire_rel_path,
            }))
            .await;
    }

    async fn handle_upload_chunk(
        &self,
        ctx: &BusinessContext,
        tx: &mpsc::Sender<BusFrame>,
        uploads: &mut HashMap<Uuid, ActiveUpload>,
        transfer_id: Uuid,
        offset: u64,
        data_b64: String,
        eof: bool,
    ) -> Result<(), FoundationError> {
        if !ctx.effective_permissions.tools.file_upload {
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: "权限不足：当前会话未授予 file_upload 上传权限".to_string(),
                }))
                .await;
            return Ok(());
        }

        let caller_owner = TransferOwner::from_context(ctx);
        let Some(upload) = uploads.get_mut(&transfer_id) else {
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: format!("未知或未激活的上传任务: {transfer_id}"),
                }))
                .await;
            return Ok(());
        };

        if !upload.owner.matches(&caller_owner) {
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: "权限不足：无法向其他会话或对等端的上传任务写入数据".to_string(),
                }))
                .await;
            return Ok(());
        }

        if upload.awaiting_verification_sha256.is_some() {
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: "上传已完成数据接收，正在等待 VerifyUpload 完整性确认".to_string(),
                }))
                .await;
            return Ok(());
        }

        if upload.paused {
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: "上传任务已暂停，请先发送 Resume 恢复后再继续传输".to_string(),
                }))
                .await;
            return Ok(());
        }

        if offset != upload.transferred_bytes {
            let expected = upload.transferred_bytes;
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: format!("分块偏移不匹配: 预期 {expected}, 实际 {offset}"),
                }))
                .await;
            return Ok(());
        }

        let decoded = match base64::engine::general_purpose::STANDARD.decode(&data_b64) {
            Ok(bytes) => bytes,
            Err(err) => {
                let removed = uploads.remove(&transfer_id);
                if let Some(mut u) = removed {
                    drop(u.file.take());
                    cleanup_part_file_confined(&u.canonical_root, &u.part_path).await;
                }
                let msg = format!("分块 Base64 解码失败: {err}");
                self.manager.mark_terminal_error(
                    transfer_id,
                    TransferState::Failed,
                    Some(msg.clone()),
                );
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: msg,
                    }))
                    .await;
                return Ok(());
            }
        };

        if decoded.len() > MAX_INCOMING_CHUNK_BYTES {
            let removed = uploads.remove(&transfer_id);
            if let Some(mut u) = removed {
                drop(u.file.take());
                cleanup_part_file_confined(&u.canonical_root, &u.part_path).await;
            }
            let msg = format!(
                "单分块大小越界: {} > {MAX_INCOMING_CHUNK_BYTES}",
                decoded.len()
            );
            self.manager.mark_terminal_error(
                transfer_id,
                TransferState::Failed,
                Some(msg.clone()),
            );
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: msg,
                }))
                .await;
            return Ok(());
        }

        let declared_total = upload.total_bytes;
        let next_bytes = upload.transferred_bytes.saturating_add(decoded.len() as u64);
        if next_bytes > declared_total {
            let removed = uploads.remove(&transfer_id);
            if let Some(mut u) = removed {
                drop(u.file.take());
                cleanup_part_file_confined(&u.canonical_root, &u.part_path).await;
            }
            let msg = format!("上传写入超出声明文件大小: {next_bytes} > {declared_total}");
            self.manager.mark_terminal_error(
                transfer_id,
                TransferState::Failed,
                Some(msg.clone()),
            );
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: msg,
                }))
                .await;
            return Ok(());
        }

        // Enforce TokenBucketLimiter on upload ingestion so heavy uploads never starve
        // interactive streams.
        let mut cancel_rx = ctx.cancel_rx.clone();
        if let Err(PacerInterrupt::Revoked) = self
            .manager
            .pacer
            .acquire(decoded.len() as u64, &mut cancel_rx, None)
            .await
        {
            return Err(FoundationError::Revoked(
                "会话已撤销，中止文件上传".to_string(),
            ));
        }

        if !decoded.is_empty() {
            if let Some(ref mut file) = upload.file {
                if let Err(err) = file.write_all(&decoded).await {
                    let removed = uploads.remove(&transfer_id);
                    if let Some(mut u) = removed {
                        drop(u.file.take());
                        cleanup_part_file_confined(&u.canonical_root, &u.part_path).await;
                    }
                    tracing::warn!(transfer_id = %transfer_id, error = %err, "Failed to write .part file");
                    let msg = "写入暂存文件失败".to_string();
                    self.manager.mark_terminal_error(
                        transfer_id,
                        TransferState::Failed,
                        Some(msg.clone()),
                    );
                    let _ = tx
                        .send(BusFrame::Transfer(TransferMessage::Error {
                            transfer_id,
                            message: msg,
                        }))
                        .await;
                    return Ok(());
                }
                // Wait for tokio::fs::File's async blocking write syscall to complete before
                // reporting `Progress` so bytes are actually written to the OS file and any
                // write error is surfaced on this exact chunk (no fsync overhead).
                if let Err(err) = file.flush().await {
                    let removed = uploads.remove(&transfer_id);
                    if let Some(mut u) = removed {
                        drop(u.file.take());
                        cleanup_part_file_confined(&u.canonical_root, &u.part_path).await;
                    }
                    tracing::warn!(transfer_id = %transfer_id, error = %err, "Failed to flush .part file");
                    let msg = "刷新暂存文件写入缓冲失败".to_string();
                    self.manager.mark_terminal_error(
                        transfer_id,
                        TransferState::Failed,
                        Some(msg.clone()),
                    );
                    let _ = tx
                        .send(BusFrame::Transfer(TransferMessage::Error {
                            transfer_id,
                            message: msg,
                        }))
                        .await;
                    return Ok(());
                }
            }
            if let Some(ref mut hasher) = upload.hasher {
                hasher.update(&decoded);
            }
        }

        upload.transferred_bytes = next_bytes;
        self.manager
            .update_progress(transfer_id, next_bytes, TransferState::Active);

        let _ = tx
            .send(BusFrame::Transfer(TransferMessage::Progress {
                transfer_id,
                transferred_bytes: next_bytes,
                total_bytes: upload.total_bytes,
                state: TransferState::Active,
            }))
            .await;

        tokio::task::yield_now().await;

        if eof {
            let mut completed_upload = uploads.remove(&transfer_id).expect("upload must exist");
            if completed_upload.transferred_bytes != completed_upload.total_bytes {
                drop(completed_upload.file.take());
                cleanup_part_file_confined(&completed_upload.canonical_root, &completed_upload.part_path).await;
                let msg = format!(
                    "收到 EOF 但字节数不完整: 已收 {}, 预期 {}",
                    completed_upload.transferred_bytes, completed_upload.total_bytes
                );
                self.manager.mark_terminal_error(
                    transfer_id,
                    TransferState::Failed,
                    Some(msg.clone()),
                );
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: msg,
                    }))
                    .await;
                return Ok(());
            }

            // I11 + C09: Flush, sync_all (NEVER ignore errors!), and verify opened handle
            // containment + exact byte length BEFORE dropping handle for commit.
            if let Some(mut file) = completed_upload.file.take() {
                if let Err(err) = file.flush().await {
                    drop(file);
                    cleanup_part_file_confined(&completed_upload.canonical_root, &completed_upload.part_path).await;
                    tracing::warn!(transfer_id = %transfer_id, error = %err, "Failed to flush .part file before commit");
                    let msg = "刷盘暂存文件失败".to_string();
                    self.manager.mark_terminal_error(
                        transfer_id,
                        TransferState::Failed,
                        Some(msg.clone()),
                    );
                    let _ = tx
                        .send(BusFrame::Transfer(TransferMessage::Error {
                            transfer_id,
                            message: msg,
                        }))
                        .await;
                    return Ok(());
                }
                if let Err(err) = file.sync_all().await {
                    drop(file);
                    cleanup_part_file_confined(&completed_upload.canonical_root, &completed_upload.part_path).await;
                    tracing::warn!(transfer_id = %transfer_id, error = %err, "Failed to sync_all .part file before commit");
                    let msg = "同步暂存文件到磁盘失败".to_string();
                    self.manager.mark_terminal_error(
                        transfer_id,
                        TransferState::Failed,
                        Some(msg.clone()),
                    );
                    let _ = tx
                        .send(BusFrame::Transfer(TransferMessage::Error {
                            transfer_id,
                            message: msg,
                        }))
                        .await;
                    return Ok(());
                }
                match verify_tokio_handle_confined(
                    &file,
                    &completed_upload.canonical_root,
                    &completed_upload.part_path,
                )
                .await
                {
                    Ok(m) if m.len() == completed_upload.total_bytes => {}
                    Ok(_) => {
                        drop(file);
                        cleanup_part_file_confined(&completed_upload.canonical_root, &completed_upload.part_path).await;
                        let msg =
                            "落盘前校验 .part 长度或文件类型失败，已清理临时文件".to_string();
                        self.manager.mark_terminal_error(
                            transfer_id,
                            TransferState::Failed,
                            Some(msg.clone()),
                        );
                        let _ = tx
                            .send(BusFrame::Transfer(TransferMessage::Error {
                                transfer_id,
                                message: msg,
                            }))
                            .await;
                        return Ok(());
                    }
                    Err(err) => {
                        drop(file);
                        cleanup_part_file_confined(&completed_upload.canonical_root, &completed_upload.part_path).await;
                        let wire_msg = sanitize_wire_transfer_error(&err);
                        self.manager.mark_terminal_error(
                            transfer_id,
                            TransferState::Failed,
                            Some(wire_msg.clone()),
                        );
                        let _ = tx
                            .send(BusFrame::Transfer(TransferMessage::Error {
                                transfer_id,
                                message: wire_msg,
                            }))
                            .await;
                        return Ok(());
                    }
                }
                // Keep the already-open verified staging `File` handle alive on `completed_upload`
                // so `commit_verified_upload` renames the live `HANDLE` directly via
                // `SetFileInformationByHandle(FileRenameInfo)` (Windows) / `renameat` (Unix)
                // without reopening `part_path` by pathname (C09).
                completed_upload.file = Some(file);
            }

            let computed_sha256 = completed_upload
                .hasher
                .take()
                .map(|h| encode_hex(&h.finalize()))
                .unwrap_or_default();

            // I11: REQUIRE SHA-256 integrity confirmation (either pre-bound or via VerifyUpload)
            // BEFORE committing staging `.lp.part` to `final_path`!
            if let Some(expected) = completed_upload.expected_sha256.clone() {
                self.commit_verified_upload(
                    tx,
                    transfer_id,
                    completed_upload,
                    computed_sha256,
                    expected,
                )
                .await;
            } else {
                // Hold staging `.lp.part` uncommitted until the peer sends `VerifyUpload`
                // confirming the exact SHA-256 digest!
                completed_upload.awaiting_verification_sha256 = Some(computed_sha256);
                uploads.insert(transfer_id, completed_upload);
            }
        }

        Ok(())
    }

    async fn handle_pause(
        &self,
        ctx: &BusinessContext,
        tx: &mpsc::Sender<BusFrame>,
        uploads: &mut HashMap<Uuid, ActiveUpload>,
        downloads: &mut HashMap<Uuid, ActiveDownloadTask>,
        transfer_id: Uuid,
    ) {
        let caller_owner = TransferOwner::from_context(ctx);

        if let Some(upload) = uploads.get_mut(&transfer_id) {
            if !upload.owner.matches(&caller_owner) {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: "权限不足：无法暂停其他会话或对等端的上传任务".to_string(),
                    }))
                    .await;
                return;
            }
            if let Some(mut file) = upload.file.take() {
                if let Err(err) = file.flush().await {
                    tracing::warn!(transfer_id = %transfer_id, error = %err, "Failed to flush .part on pause");
                    let _ = tx
                        .send(BusFrame::Transfer(TransferMessage::Error {
                            transfer_id,
                            message: "暂停刷盘暂存文件失败".to_string(),
                        }))
                        .await;
                } else if let Err(err) = file.sync_all().await {
                    tracing::warn!(transfer_id = %transfer_id, error = %err, "Failed to sync_all .part on pause");
                    let _ = tx
                        .send(BusFrame::Transfer(TransferMessage::Error {
                            transfer_id,
                            message: "暂停同步暂存文件到磁盘失败".to_string(),
                        }))
                        .await;
                }
                drop(file);
            }
            upload.hasher = None;
            upload.paused = true;
            upload.permit.take();
            let _ = self.manager.pause_for_owner(&caller_owner, transfer_id);
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Progress {
                    transfer_id,
                    transferred_bytes: upload.transferred_bytes,
                    total_bytes: upload.total_bytes,
                    state: TransferState::Paused,
                }))
                .await;
            return;
        }

        if let Some(dl) = downloads.get(&transfer_id) {
            if !dl.owner.matches(&caller_owner) {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: "权限不足：无法暂停其他会话或对等端的下载任务".to_string(),
                    }))
                    .await;
                return;
            }
            let _ = self.manager.pause_for_owner(&caller_owner, transfer_id);
            dl.control_tx.send_replace(TransferControl::Paused);
            return;
        }

        // C10: Fallback pause MUST enforce authenticated `(owner_spki_sha256, session_id)`!
        match self.manager.pause_for_owner(&caller_owner, transfer_id) {
            Ok(item) => {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Progress {
                        transfer_id,
                        transferred_bytes: item.transferred_bytes,
                        total_bytes: item.total_bytes,
                        state: TransferState::Paused,
                    }))
                    .await;
            }
            Err(err) => {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: sanitize_wire_transfer_error(&err),
                    }))
                    .await;
            }
        }
    }

    async fn handle_resume(
        &self,
        ctx: &BusinessContext,
        tx: &mpsc::Sender<BusFrame>,
        uploads: &mut HashMap<Uuid, ActiveUpload>,
        downloads: &mut HashMap<Uuid, ActiveDownloadTask>,
        transfer_id: Uuid,
        offset: u64,
    ) {
        let caller_owner = TransferOwner::from_context(ctx);

        if uploads.contains_key(&transfer_id) && self.manager.get_item(transfer_id).is_none() {
            if let Some(mut stale) = uploads.remove(&transfer_id) {
                drop(stale.file.take());
                drop(stale.permit.take());
            }
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: format!("暂停的上传任务已过期或被清理，无法恢复: {transfer_id}"),
                }))
                .await;
            return;
        }

        if let Some(upload) = uploads.get_mut(&transfer_id) {
            if !upload.owner.matches(&caller_owner) {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: "权限不足：无法恢复其他会话或对等端的上传任务".to_string(),
                    }))
                    .await;
                return;
            }
            if !ctx.effective_permissions.tools.file_upload {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: "权限不足：未授予 file_upload 权限，无法恢复上传".to_string(),
                    }))
                    .await;
                return;
            }
            if offset > upload.total_bytes {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: format!(
                            "续传偏移超过文件总大小: {offset} > {}",
                            upload.total_bytes
                        ),
                    }))
                    .await;
                return;
            }

            let permit = if upload.permit.is_some() {
                upload.permit.take()
            } else {
                match self.manager.try_acquire_concurrency_permit() {
                    Ok(p) => Some(p),
                    Err(err) => {
                        let _ = tx
                            .send(BusFrame::Transfer(TransferMessage::Error {
                                transfer_id,
                                message: sanitize_wire_transfer_error(&err),
                            }))
                            .await;
                        return;
                    }
                }
            };

            let (mut file, open_meta) = match open_confined_file(
                &upload.canonical_root,
                &upload.part_path,
                true,
                true,
                false,
            ) {
                Ok(pair) => pair,
                Err(err) => {
                    let _ = tx
                        .send(BusFrame::Transfer(TransferMessage::Error {
                            transfer_id,
                            message: sanitize_wire_transfer_error(&err),
                        }))
                        .await;
                    return;
                }
            };
            let part_len = open_meta.len();
            if part_len != offset {
                drop(file);
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: format!(
                            "续传偏移与现有 .part 长度不一致: 请求 {offset}, 实际 {part_len}"
                        ),
                    }))
                    .await;
                return;
            }

            let hasher = match compute_prefix_sha256_from_handle(&mut file, offset).await {
                Ok(h) => h,
                Err(err) => {
                    drop(file);
                    let _ = tx
                        .send(BusFrame::Transfer(TransferMessage::Error {
                            transfer_id,
                            message: sanitize_wire_transfer_error(&err),
                        }))
                        .await;
                    return;
                }
            };

            upload.file = Some(file);
            upload.hasher = Some(hasher);
            upload.transferred_bytes = offset;
            upload.paused = false;
            upload.permit = permit;
            let _ = self
                .manager
                .resume_at_for_owner(&caller_owner, transfer_id, offset);
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Progress {
                    transfer_id,
                    transferred_bytes: offset,
                    total_bytes: upload.total_bytes,
                    state: TransferState::Active,
                }))
                .await;
            return;
        }

        if let Some(dl) = downloads.get(&transfer_id) {
            if !dl.owner.matches(&caller_owner) {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: "权限不足：无法恢复其他会话或对等端的下载任务".to_string(),
                    }))
                    .await;
                return;
            }
            if !ctx.effective_permissions.tools.file_download {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: "权限不足：未授予 file_download 权限，无法恢复下载".to_string(),
                    }))
                    .await;
                return;
            }
            if let Err(err) = self
                .manager
                .resume_at_for_owner(&caller_owner, transfer_id, offset)
            {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: sanitize_wire_transfer_error(&err),
                    }))
                    .await;
                return;
            }
            dl.control_tx.send_replace(TransferControl::ResumeAt(offset));
            return;
        }

        let _ = tx
            .send(BusFrame::Transfer(TransferMessage::Error {
                transfer_id,
                message: format!("未找到归属当前会话的可恢复活动传输任务: {transfer_id}"),
            }))
            .await;
    }

    async fn handle_cancel(
        &self,
        ctx: &BusinessContext,
        tx: &mpsc::Sender<BusFrame>,
        uploads: &mut HashMap<Uuid, ActiveUpload>,
        downloads: &mut HashMap<Uuid, ActiveDownloadTask>,
        transfer_id: Uuid,
        reason: Option<String>,
    ) {
        let caller_owner = TransferOwner::from_context(ctx);

        if let Some(upload) = uploads.get(&transfer_id) {
            if !upload.owner.matches(&caller_owner) {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: "权限不足：无法取消其他会话或对等端的上传任务".to_string(),
                    }))
                    .await;
                return;
            }
        }
        if let Some(mut upload) = uploads.remove(&transfer_id) {
            // Drop open file handle FIRST so Windows removes `.lp.part` cleanly without lock error.
            drop(upload.file.take());
            cleanup_part_file_confined(&upload.canonical_root, &upload.part_path).await;
            drop(upload.permit.take());
            let _ = self
                .manager
                .cancel_for_owner(&caller_owner, transfer_id, reason);
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Progress {
                    transfer_id,
                    transferred_bytes: upload.transferred_bytes,
                    total_bytes: upload.total_bytes,
                    state: TransferState::Cancelled,
                }))
                .await;
            return;
        }

        if let Some(dl) = downloads.get(&transfer_id) {
            if !dl.owner.matches(&caller_owner) {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: "权限不足：无法取消其他会话或对等端的下载任务".to_string(),
                    }))
                    .await;
                return;
            }
        }
        if let Some(dl) = downloads.remove(&transfer_id) {
            let _ = self
                .manager
                .cancel_for_owner(&caller_owner, transfer_id, reason.clone());
            dl.control_tx.send_replace(TransferControl::Cancelled(reason));
            let _ = dl.handle.await;
            return;
        }

        // C10: Fallback cancel MUST enforce authenticated `(owner_spki_sha256, session_id)`!
        match self
            .manager
            .cancel_for_owner(&caller_owner, transfer_id, reason)
        {
            Ok(item) => {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Progress {
                        transfer_id,
                        transferred_bytes: item.transferred_bytes,
                        total_bytes: item.total_bytes,
                        state: TransferState::Cancelled,
                    }))
                    .await;
            }
            Err(err) => {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: sanitize_wire_transfer_error(&err),
                    }))
                    .await;
            }
        }
    }

    async fn sync_external_upload_controls(
        &self,
        tx: &mpsc::Sender<BusFrame>,
        uploads: &mut HashMap<Uuid, ActiveUpload>,
    ) {
        let mut to_cancel = Vec::new();
        let mut to_pause = Vec::new();
        for (&id, upload) in uploads.iter() {
            match self.manager.get_control_state(id) {
                Some(TransferControl::Cancelled(_)) | None => to_cancel.push(id),
                Some(TransferControl::Paused) if !upload.paused => to_pause.push(id),
                _ => {}
            }
        }
        for id in to_pause {
            if let Some(upload) = uploads.get_mut(&id) {
                if let Some(mut f) = upload.file.take() {
                    let _ = f.flush().await;
                    let _ = f.sync_all().await;
                    drop(f);
                }
                upload.hasher = None;
                upload.paused = true;
                upload.permit.take();
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Progress {
                        transfer_id: id,
                        transferred_bytes: upload.transferred_bytes,
                        total_bytes: upload.total_bytes,
                        state: TransferState::Paused,
                    }))
                    .await;
            }
        }
        for id in to_cancel {
            if let Some(mut upload) = uploads.remove(&id) {
                drop(upload.file.take());
                cleanup_part_file_confined(&upload.canonical_root, &upload.part_path).await;
                drop(upload.permit.take());
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Progress {
                        transfer_id: id,
                        transferred_bytes: upload.transferred_bytes,
                        total_bytes: upload.total_bytes,
                        state: TransferState::Cancelled,
                    }))
                    .await;
            }
        }
    }

    async fn cleanup_on_stream_end(
        &self,
        uploads: &mut HashMap<Uuid, ActiveUpload>,
        downloads: &mut HashMap<Uuid, ActiveDownloadTask>,
        revoked: bool,
    ) {
        // Stop and join all spawned download tasks so zero background handles leak.
        // On revocation, mark Cancelled; on clean stream close, preserve Paused state so the
        // authenticated owner can resume via `Start.resume_offset` on a new stream!
        for (id, dl) in downloads.drain() {
            if revoked {
                dl.control_tx.send_replace(TransferControl::Cancelled(Some(
                    "会话已撤销，中止下载".to_string(),
                )));
            } else {
                dl.control_tx.send_replace(TransferControl::StreamClosed);
            }
            let _ = dl.handle.await;
            if revoked {
                self.manager.mark_terminal_error(
                    id,
                    TransferState::Cancelled,
                    Some("会话已撤销，中止下载".to_string()),
                );
            }
        }

        // Release all open upload file handles immediately:
        // - Delete `.lp.part` + `.meta` on revocation OR if EOF arrived without VerifyUpload
        //   (NEVER leave unverified EOF staging files around!).
        // - Preserve `.lp.part` + `.meta` on clean mid-transfer EOF/pause so the authenticated
        //   owner can resume via `Start.resume_offset`.
        for (id, mut upload) in uploads.drain() {
            if let Some(mut file) = upload.file.take() {
                let _ = file.flush().await;
                let _ = file.sync_all().await;
                drop(file);
            }
            drop(upload.permit.take());

            if revoked || upload.awaiting_verification_sha256.is_some() {
                cleanup_part_file_confined(&upload.canonical_root, &upload.part_path).await;
                let (state, msg) = if revoked {
                    (
                        TransferState::Cancelled,
                        "会话已撤销或断开，已清理未完成上传".to_string(),
                    )
                } else {
                    (
                        TransferState::Failed,
                        "上传在未完成 VerifyUpload SHA-256 确认前断开，已清理临时文件".to_string(),
                    )
                };
                self.manager.mark_terminal_error(id, state, Some(msg));
            } else {
                let meta_path = staging_meta_path_for(&upload.part_path);
                let _ = write_meta_json_confined(
                    &upload.canonical_root,
                    &meta_path,
                    &PersistedStagingMeta {
                        transfer_id: id,
                        owner_spki_sha256: upload.owner.owner_spki_sha256.clone(),
                        session_id: upload.owner.session_id,
                        manager_instance_id: Some(self.manager.instance_id),
                        direction: TransferDirection::Upload,
                        source_kind: Some(upload.source_kind),
                        file_name: upload.file_name.clone(),
                        remote_dir: upload.remote_dir.clone(),
                        wire_rel_path: upload.wire_rel_path.clone(),
                        total_bytes: upload.total_bytes,
                        conflict_policy: upload.conflict_policy,
                        expected_sha256: upload.expected_sha256.clone(),
                    },
                );
                self.manager.release_claimed_paths(
                    id,
                    Some(&upload.final_path),
                    Some(&upload.part_path),
                );
                self.manager
                    .update_progress(id, upload.transferred_bytes, TransferState::Paused);
            }
        }
    }
}

#[async_trait]
impl BusinessModule for FileTransferModule {
    fn stream_kind(&self) -> BusStreamKind {
        BusStreamKind::Transfer
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        stream: BusStream,
    ) -> Result<(), FoundationError> {
        ctx.check_stream_allowed(BusStreamKind::Transfer)?;

        let (_kind, tx, mut rx) = stream.split();
        let mut cancel_rx = ctx.cancel_rx.clone();
        let mut control_ver_rx = self.manager.subscribe_control_version();
        let mut uploads: HashMap<Uuid, ActiveUpload> = HashMap::new();
        let mut downloads: HashMap<Uuid, ActiveDownloadTask> = HashMap::new();

        loop {
            // Reap finished download tasks opportunistically.
            downloads.retain(|_, task| !task.handle.is_finished());

            tokio::select! {
                biased;
                _ = wait_watch_true(&mut cancel_rx) => {
                    self.cleanup_on_stream_end(&mut uploads, &mut downloads, true).await;
                    return Err(FoundationError::Revoked("会话已撤销或断开，文件传输已立即中止".to_string()));
                }
                Ok(()) = control_ver_rx.changed() => {
                    self.sync_external_upload_controls(&tx, &mut uploads).await;
                }
                maybe_frame = rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        let revoked = ctx.is_cancelled();
                        self.cleanup_on_stream_end(&mut uploads, &mut downloads, revoked).await;
                        if revoked {
                            return Err(FoundationError::Revoked("会话已撤销或断开，文件传输已立即中止".to_string()));
                        }
                        return Ok(());
                    };

                    let BusFrame::Transfer(msg) = frame else {
                        let _ = tx
                            .send(BusFrame::Transfer(TransferMessage::Error {
                                transfer_id: Uuid::nil(),
                                message: "Transfer 流仅允许接收 Transfer 帧".to_string(),
                            }))
                            .await;
                        continue;
                    };

                    match msg {
                        TransferMessage::ListDir { path } => {
                            self.handle_list_dir(&ctx, &tx, path).await;
                        }
                        TransferMessage::Start {
                            transfer_id,
                            direction,
                            source_kind,
                            file_name,
                            remote_dir,
                            total_bytes,
                            resume_offset,
                            conflict_policy,
                        } => match direction {
                            TransferDirection::Upload => {
                                self.handle_start_upload(
                                    &ctx,
                                    &tx,
                                    &mut uploads,
                                    transfer_id,
                                    source_kind,
                                    file_name,
                                    remote_dir,
                                    total_bytes,
                                    resume_offset,
                                    conflict_policy,
                                )
                                .await;
                            }
                            TransferDirection::Download => {
                                self.handle_start_download(
                                    &ctx,
                                    &tx,
                                    &mut downloads,
                                    transfer_id,
                                    source_kind,
                                    file_name,
                                    remote_dir,
                                    resume_offset,
                                    conflict_policy,
                                )
                                .await;
                            }
                        },
                        TransferMessage::Chunk {
                            transfer_id,
                            offset,
                            data_b64,
                            eof,
                        } => {
                            if let Err(err) = self
                                .handle_upload_chunk(
                                    &ctx,
                                    &tx,
                                    &mut uploads,
                                    transfer_id,
                                    offset,
                                    data_b64,
                                    eof,
                                )
                                .await
                            {
                                self.cleanup_on_stream_end(&mut uploads, &mut downloads, true).await;
                                return Err(err);
                            }
                        }
                        TransferMessage::VerifyUpload {
                            transfer_id,
                            expected_sha256,
                        } => {
                            self.handle_verify_upload(
                                &ctx,
                                &tx,
                                &mut uploads,
                                transfer_id,
                                expected_sha256,
                            )
                            .await;
                        }
                        TransferMessage::Pause { transfer_id } => {
                            self.handle_pause(&ctx, &tx, &mut uploads, &mut downloads, transfer_id).await;
                        }
                        TransferMessage::Resume { transfer_id, offset } => {
                            self.handle_resume(&ctx, &tx, &mut uploads, &mut downloads, transfer_id, offset).await;
                        }
                        TransferMessage::Cancel { transfer_id, reason } => {
                            self.handle_cancel(&ctx, &tx, &mut uploads, &mut downloads, transfer_id, reason).await;
                        }
                        TransferMessage::DirListing { .. }
                        | TransferMessage::Accept { .. }
                        | TransferMessage::Progress { .. }
                        | TransferMessage::Complete { .. }
                        | TransferMessage::Error { .. } => {}
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_download_task(
    manager: Arc<TransferManager>,
    transfer_id: Uuid,
    mut file: tokio::fs::File,
    mut hasher: Sha256,
    wire_rel_path: String,
    total_bytes: u64,
    initial_offset: u64,
    initial_permit: OwnedSemaphorePermit,
    tx: mpsc::Sender<BusFrame>,
    mut cancel_rx: watch::Receiver<bool>,
    mut control_rx: watch::Receiver<TransferControl>,
) {
    let mut permit = Some(initial_permit);
    let mut offset = initial_offset;

    // Handle 0-byte empty file cleanly.
    if total_bytes == 0 {
        let send_ok = tx
            .send(BusFrame::Transfer(TransferMessage::Chunk {
                transfer_id,
                offset: 0,
                data_b64: String::new(),
                eof: true,
            }))
            .await
            .is_ok();
        if send_ok {
            let sha256 = encode_hex(&hasher.finalize());
            manager.mark_completed(transfer_id, 0, sha256.clone(), wire_rel_path.clone());
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Complete {
                    transfer_id,
                    sha256,
                    saved_path: wire_rel_path,
                }))
                .await;
        } else {
            manager.mark_terminal_error(
                transfer_id,
                TransferState::Cancelled,
                Some("下载流已关闭".to_string()),
            );
        }
        return;
    }

    let mut buf = vec![0u8; manager.config().chunk_size_bytes];
    loop {
        if *cancel_rx.borrow() {
            manager.mark_terminal_error(
                transfer_id,
                TransferState::Cancelled,
                Some("会话已撤销，中止下载".to_string()),
            );
            return;
        }

        // Check current control command (Pause / Cancel / StreamClosed / ResumeAt).
        let ctrl_state = control_rx.borrow().clone();
        match ctrl_state {
            TransferControl::StreamClosed => {
                permit.take();
                manager.update_progress(transfer_id, offset, TransferState::Paused);
                return;
            }
            TransferControl::Cancelled(reason) => {
                manager.mark_terminal_error(transfer_id, TransferState::Cancelled, reason);
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Progress {
                        transfer_id,
                        transferred_bytes: offset,
                        total_bytes,
                        state: TransferState::Cancelled,
                    }))
                    .await;
                return;
            }
            TransferControl::Paused => {
                permit.take();
                manager.update_progress(transfer_id, offset, TransferState::Paused);
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Progress {
                        transfer_id,
                        transferred_bytes: offset,
                        total_bytes,
                        state: TransferState::Paused,
                    }))
                    .await;

                // Wait until ResumeAt, Cancelled, StreamClosed, or session cancel.
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut cancel_rx) => {
                            manager.mark_terminal_error(
                                transfer_id,
                                TransferState::Cancelled,
                                Some("会话已撤销，中止暂停中的下载".to_string()),
                            );
                            return;
                        }
                        changed = control_rx.changed() => {
                            if changed.is_err() {
                                return;
                            }
                            let next = control_rx.borrow().clone();
                            match next {
                                TransferControl::Paused => continue,
                                TransferControl::StreamClosed => {
                                    permit.take();
                                    manager.update_progress(transfer_id, offset, TransferState::Paused);
                                    return;
                                }
                                TransferControl::Cancelled(reason) => {
                                    manager.mark_terminal_error(transfer_id, TransferState::Cancelled, reason);
                                    let _ = tx
                                        .send(BusFrame::Transfer(TransferMessage::Progress {
                                            transfer_id,
                                            transferred_bytes: offset,
                                            total_bytes,
                                            state: TransferState::Cancelled,
                                        }))
                                        .await;
                                    return;
                                }
                                TransferControl::Active => {
                                    break;
                                }
                                TransferControl::ResumeAt(new_offset) => {
                                    if new_offset > total_bytes {
                                        let _ = tx
                                            .send(BusFrame::Transfer(TransferMessage::Error {
                                                transfer_id,
                                                message: format!(
                                                    "下载续传偏移超过文件长度: {new_offset} > {total_bytes}"
                                                ),
                                            }))
                                            .await;
                                        continue;
                                    }
                                    match manager.try_acquire_concurrency_permit() {
                                        Ok(p) => permit = Some(p),
                                        Err(err) => {
                                            let _ = tx
                                                .send(BusFrame::Transfer(TransferMessage::Error {
                                                    transfer_id,
                                                    message: sanitize_wire_transfer_error(&err),
                                                }))
                                                .await;
                                            continue;
                                        }
                                    }
                                    // C09: Recompute prefix SHA-256 directly from the ALREADY-OPEN,
                                    // confined `file` handle (zero pathname reopen!).
                                    hasher = match compute_prefix_sha256_from_handle(&mut file, new_offset).await {
                                        Ok(h) => h,
                                        Err(err) => {
                                            let wire_msg = sanitize_wire_transfer_error(&err);
                                            manager.mark_terminal_error(
                                                transfer_id,
                                                TransferState::Failed,
                                                Some(wire_msg.clone()),
                                            );
                                            let _ = tx
                                                .send(BusFrame::Transfer(TransferMessage::Error {
                                                    transfer_id,
                                                    message: wire_msg,
                                                }))
                                                .await;
                                            return;
                                        }
                                    };
                                    offset = new_offset;
                                    manager.update_progress(transfer_id, offset, TransferState::Active);
                                    let _ = tx
                                        .send(BusFrame::Transfer(TransferMessage::Progress {
                                            transfer_id,
                                            transferred_bytes: offset,
                                            total_bytes,
                                            state: TransferState::Active,
                                        }))
                                        .await;
                                    break;
                                }
                            }
                        }
                    }
                }
                if permit.is_none() {
                    match manager.try_acquire_concurrency_permit() {
                        Ok(p) => permit = Some(p),
                        Err(err) => {
                            let _ = tx
                                .send(BusFrame::Transfer(TransferMessage::Error {
                                    transfer_id,
                                    message: sanitize_wire_transfer_error(&err),
                                }))
                                .await;
                            continue;
                        }
                    }
                }
            }
            TransferControl::Active | TransferControl::ResumeAt(_) => {}
        }

        if offset >= total_bytes {
            let sha256 = encode_hex(&hasher.finalize());
            manager.mark_completed(
                transfer_id,
                total_bytes,
                sha256.clone(),
                wire_rel_path.clone(),
            );
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Complete {
                    transfer_id,
                    sha256,
                    saved_path: wire_rel_path,
                }))
                .await;
            return;
        }

        let remaining = (total_bytes - offset) as usize;
        let to_read = remaining.min(buf.len());
        let read_res = tokio::select! {
            biased;
            _ = wait_watch_true(&mut cancel_rx) => {
                manager.mark_terminal_error(
                    transfer_id,
                    TransferState::Cancelled,
                    Some("会话已撤销，中止下载".to_string()),
                );
                return;
            }
            res = file.read(&mut buf[..to_read]) => res,
        };

        let n = match read_res {
            Ok(0) => {
                // Unexpected early EOF (file shrunk concurrently).
                let msg = format!(
                    "下载读取提前遇到 EOF: 已读 {offset}, 预期 {total_bytes}"
                );
                manager.mark_terminal_error(transfer_id, TransferState::Failed, Some(msg.clone()));
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: msg,
                    }))
                    .await;
                return;
            }
            Ok(n) => n,
            Err(err) => {
                tracing::warn!(transfer_id = %transfer_id, error = %err, "Failed to read download file chunk");
                let msg = "读取下载文件失败".to_string();
                manager.mark_terminal_error(transfer_id, TransferState::Failed, Some(msg.clone()));
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: msg,
                    }))
                    .await;
                return;
            }
        };

        match manager
            .pacer
            .acquire(n as u64, &mut cancel_rx, Some(&mut control_rx))
            .await
        {
            Ok(()) => {}
            Err(PacerInterrupt::Revoked) => {
                manager.mark_terminal_error(
                    transfer_id,
                    TransferState::Cancelled,
                    Some("会话已撤销，中止限速等待".to_string()),
                );
                return;
            }
            Err(PacerInterrupt::ItemControl(TransferControl::StreamClosed)) => {
                permit.take();
                manager.update_progress(transfer_id, offset, TransferState::Paused);
                return;
            }
            Err(PacerInterrupt::ItemControl(TransferControl::Paused)) => {
                // Rewind file cursor because this chunk has not been sent yet.
                let _ = file.seek(SeekFrom::Start(offset)).await;
                continue;
            }
            Err(PacerInterrupt::ItemControl(TransferControl::Cancelled(reason))) => {
                manager.mark_terminal_error(transfer_id, TransferState::Cancelled, reason);
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Progress {
                        transfer_id,
                        transferred_bytes: offset,
                        total_bytes,
                        state: TransferState::Cancelled,
                    }))
                    .await;
                return;
            }
            Err(PacerInterrupt::ItemControl(_)) => {
                let _ = file.seek(SeekFrom::Start(offset)).await;
                continue;
            }
        }

        let next_offset = offset + n as u64;
        let eof = next_offset >= total_bytes;
        let data_b64 = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);

        enum SendOutcome {
            Sent,
            Closed,
            Revoked,
            Control(TransferControl),
        }

        let send_outcome = tokio::select! {
            biased;
            _ = wait_watch_true(&mut cancel_rx) => SendOutcome::Revoked,
            ctrl = wait_item_interrupt(&mut control_rx) => SendOutcome::Control(ctrl),
            res = tx.send(BusFrame::Transfer(TransferMessage::Chunk {
                transfer_id,
                offset,
                data_b64,
                eof,
            })) => {
                if res.is_ok() {
                    SendOutcome::Sent
                } else {
                    SendOutcome::Closed
                }
            }
        };

        match send_outcome {
            SendOutcome::Sent => {}
            SendOutcome::Revoked => {
                manager.mark_terminal_error(
                    transfer_id,
                    TransferState::Cancelled,
                    Some("会话已撤销，中止下载发送".to_string()),
                );
                return;
            }
            SendOutcome::Closed => {
                permit.take();
                if *cancel_rx.borrow() {
                    manager.mark_terminal_error(
                        transfer_id,
                        TransferState::Cancelled,
                        Some("会话已撤销，下载发送通道已关闭".to_string()),
                    );
                } else {
                    manager.update_progress(transfer_id, offset, TransferState::Paused);
                }
                return;
            }
            SendOutcome::Control(TransferControl::StreamClosed) => {
                permit.take();
                manager.update_progress(transfer_id, offset, TransferState::Paused);
                return;
            }
            SendOutcome::Control(TransferControl::Cancelled(reason)) => {
                manager.mark_terminal_error(transfer_id, TransferState::Cancelled, reason);
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Progress {
                        transfer_id,
                        transferred_bytes: offset,
                        total_bytes,
                        state: TransferState::Cancelled,
                    }))
                    .await;
                return;
            }
            SendOutcome::Control(_) => {
                let _ = file.seek(SeekFrom::Start(offset)).await;
                continue;
            }
        }

        hasher.update(&buf[..n]);
        offset = next_offset;
        manager.update_progress(transfer_id, offset, TransferState::Active);

        if eof {
            let sha256 = encode_hex(&hasher.finalize());
            manager.mark_completed(
                transfer_id,
                total_bytes,
                sha256.clone(),
                wire_rel_path.clone(),
            );
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Complete {
                    transfer_id,
                    sha256,
                    saved_path: wire_rel_path,
                }))
                .await;
            return;
        }

        // Cooperative yield after each small chunk so Control/Terminal tasks stay responsive.
        tokio::task::yield_now().await;
    }
}

/// Returns `true` if `text` contains any Windows or POSIX absolute host path signature
/// (`C:\`, `\\?\`, `/Users/`, `/home/`, etc.) that MUST NEVER appear in wire error reasons (N17).
fn looks_like_host_path_leak(text: &str) -> bool {
    if text.contains("\\\\?\\")
        || text.contains("\\\\.\\")
        || text.contains(":\\")
        || text.contains(":/")
        || text.contains('\\')
    {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    for prefix in [
        "/users/",
        "/home/",
        "/root/",
        "/tmp/",
        "/var/",
        "/private/",
        "/etc/",
        "/opt/",
        "/volumes/",
        "/mnt/",
        "/proc/",
        "/sys/",
        "/library/",
    ] {
        if lower.contains(prefix) {
            return true;
        }
    }
    for raw_token in text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '(' | ')' | '[' | ']' | '{' | '}' | '"' | '\'' | ',' | ';'
            )
    }) {
        let token = raw_token.trim_start_matches(':');
        if let Some(rest) = token.strip_prefix('/') {
            if rest.contains('/') {
                return true;
            }
        }
    }
    false
}

/// Sanitizes a [`FoundationError`] for wire transmission (`TransferMessage::Accept` / `Error`)
/// so host absolute paths, host usernames, and raw OS error details NEVER leak to remote peers (N17).
fn sanitize_wire_transfer_error(err: &FoundationError) -> String {
    let raw = match err {
        FoundationError::Unauthorized(msg) => {
            if looks_like_host_path_leak(msg) || msg.contains("(os error ") {
                tracing::warn!(error = %err, "Sanitized wire Unauthorized error");
                return "权限不足：传输请求被拒绝".to_string();
            }
            return format!("权限不足或授权被拒绝: {msg}");
        }
        FoundationError::InvalidInput(msg) => {
            if looks_like_host_path_leak(msg) || msg.contains("(os error ") {
                tracing::warn!(error = %err, "Sanitized wire InvalidInput error");
                return "目标路径或传输参数无效，拒绝操作".to_string();
            }
            return msg.clone();
        }
        FoundationError::Protocol(msg) => {
            if looks_like_host_path_leak(msg) || msg.contains("(os error ") {
                tracing::warn!(error = %err, "Sanitized wire Protocol error");
                return "传输协议或续传元数据校验失败".to_string();
            }
            return msg.clone();
        }
        FoundationError::Unsupported(msg) => {
            if looks_like_host_path_leak(msg) || msg.contains("(os error ") {
                tracing::warn!(error = %err, "Sanitized wire Unsupported error");
                return "当前传输操作不受支持".to_string();
            }
            return msg.clone();
        }
        FoundationError::Revoked(_) => return "会话或设备已被撤销".to_string(),
        FoundationError::Transport(_) => return "文件传输通道发生错误".to_string(),
        FoundationError::Io(msg) => msg.as_str(),
        FoundationError::Internal(_) => {
            tracing::warn!(error = %err, "Sanitized wire Internal error");
            return "传输服务内部处理失败".to_string();
        }
    };
    if looks_like_host_path_leak(raw) || raw.contains("(os error ") {
        tracing::warn!(error = %err, "Sanitized wire Io error");
        "打开目标文件失败：文件不存在、不可访问或类型不受支持".to_string()
    } else {
        raw.to_string()
    }
}

/// Defense-in-depth wire reason sanitizer enforced at `send_accept_rejected` so no raw absolute
/// path or OS error message can ever cross the wire even if a caller constructs a custom string (N17).
fn sanitize_wire_reason(reason: String) -> String {
    if looks_like_host_path_leak(&reason) || reason.contains("(os error ") {
        tracing::warn!(
            raw_reason = %reason,
            "Sanitized wire transfer rejection reason containing host path or raw OS error"
        );
        "传输请求被拒绝：目标文件不可访问或参数无效".to_string()
    } else {
        reason
    }
}

async fn send_accept_rejected(
    tx: &mpsc::Sender<BusFrame>,
    transfer_id: Uuid,
    resume_offset: u64,
    resolved_path: Option<String>,
    reason: String,
) {
    let safe_reason = sanitize_wire_reason(reason);
    let _ = tx
        .send(BusFrame::Transfer(TransferMessage::Accept {
            transfer_id,
            accepted: false,
            resume_offset,
            resolved_path,
            reason: Some(safe_reason),
        }))
        .await;
}

fn emit_transfer_offered_best_effort(
    ctx: &BusinessContext,
    transfer_id: Uuid,
    file_name: String,
    size_bytes: u64,
    from_host: bool,
) {
    let envelope = BusEnvelope {
        session_id: ctx.session_id,
        attempt_id: ctx.attempt_id,
        seq: 0,
        frame: BusFrame::Events(BusEventMessage::TransferOffered {
            transfer_id,
            file_name,
            size_bytes,
            from_host,
        }),
    };
    let _ = ctx.event_tx.try_send(envelope);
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

async fn wait_item_interrupt(rx: &mut watch::Receiver<TransferControl>) -> TransferControl {
    {
        let current = rx.borrow().clone();
        if matches!(
            current,
            TransferControl::Paused
                | TransferControl::Cancelled(_)
                | TransferControl::StreamClosed
        ) {
            return current;
        }
    }
    while rx.changed().await.is_ok() {
        let next = rx.borrow().clone();
        if matches!(
            next,
            TransferControl::Paused
                | TransferControl::Cancelled(_)
                | TransferControl::StreamClosed
        ) {
            return next;
        }
    }
    TransferControl::Cancelled(Some("控制通道已关闭".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct UnitTempDir {
        path: PathBuf,
    }

    impl UnitTempDir {
        fn new(label: &str) -> Self {
            let path = std::env::temp_dir().join(format!("lp-xfer-unit-{label}-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&path).expect("create unit temp dir");
            Self { path }
        }
    }

    impl Drop for UnitTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn default_transfer_root_never_exposes_bare_user_home_dir() {
        let default_root = default_transfer_root_dir();
        assert_eq!(
            default_root.file_name().and_then(|n| n.to_str()),
            Some(DEFAULT_TRANSFER_SUBDIR_NAME),
            "default transfer root must be a dedicated `{DEFAULT_TRANSFER_SUBDIR_NAME}` subfolder, got {}",
            default_root.display()
        );
        if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
            let home_path = PathBuf::from(home.trim());
            assert_ne!(
                default_root, home_path,
                "default transfer root MUST NEVER be bare user home directory"
            );
        }
        let cfg = TransferConfig::default();
        assert_eq!(cfg.root_dir, default_root);
        assert_eq!(cfg.max_pending_transfers, DEFAULT_MAX_PENDING_TRANSFERS);
        assert_eq!(cfg.max_terminal_history, DEFAULT_MAX_TERMINAL_HISTORY);
    }

    #[test]
    fn staging_part_paths_are_transfer_scoped_and_never_collide() {
        let dest = Path::new("/tmp/inbox/report.bin");
        let id_a = Uuid::new_v4();
        let id_b = Uuid::new_v4();
        let p_a = staging_part_path_for(dest, id_a);
        let p_b = staging_part_path_for(dest, id_b);
        assert_ne!(p_a, p_b);
        assert_eq!(
            p_a.file_name().and_then(|n| n.to_str()),
            Some(format!(".report.bin.{id_a}.lp.part").as_str())
        );
        assert_eq!(
            p_b.file_name().and_then(|n| n.to_str()),
            Some(format!(".report.bin.{id_b}.lp.part").as_str())
        );
        assert!(p_a.to_string_lossy().ends_with(".part"));
    }

    #[test]
    fn open_confined_file_create_new_refuses_truncating_existing_file() {
        let dir = UnitTempDir::new("create-new");
        let canonical_root = std::fs::canonicalize(&dir.path).unwrap();
        let existing = canonical_root.join(".payload.lp.part");
        std::fs::write(&existing, b"PRESERVED_PARTIAL_BYTES").unwrap();

        let err = open_confined_file(&canonical_root, &existing, false, true, true);
        assert!(err.is_err(), "create_new(true) must reject existing staging file");
        assert_eq!(
            std::fs::read(&existing).unwrap(),
            b"PRESERVED_PARTIAL_BYTES",
            "existing partial file MUST remain completely untouched"
        );
    }

    #[tokio::test]
    async fn pending_queue_and_terminal_history_enforce_bounds_and_fifo_eviction() {
        let dir = UnitTempDir::new("bounds");
        let src = dir.path.join("item.bin");
        std::fs::write(&src, b"abc").unwrap();

        let cfg = TransferConfig::with_root(&dir.path)
            .with_max_pending_transfers(3)
            .with_max_terminal_history(4);
        let mgr = TransferManager::new(cfg);

        // 1. Pending queue caps strictly at max_pending_transfers (3).
        let mut pending_ids = Vec::new();
        for _ in 0..3 {
            let id = Uuid::new_v4();
            mgr.enqueue(TransferRequest {
                transfer_id: id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                local_path: src.to_string_lossy().into_owned(),
                remote_dir: String::new(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .expect("within pending bound");
            pending_ids.push(id);
        }
        assert_eq!(mgr.pending_transfer_count(), 3);

        let overflow = mgr
            .enqueue(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                local_path: src.to_string_lossy().into_owned(),
                remote_dir: String::new(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await;
        assert!(
            matches!(overflow, Err(FoundationError::Transport(_))),
            "4th pending transfer must be rejected when max_pending_transfers == 3"
        );

        // Cancel one pending item -> frees pending slot and enters terminal history.
        mgr.cancel(pending_ids[0], Some("cancelled-0".to_string()))
            .unwrap();
        assert_eq!(mgr.pending_transfer_count(), 2);
        assert_eq!(mgr.terminal_history_count(), 1);

        // 2. Push 6 more terminal records (cancelled + rejected + completed) -> FIFO eviction
        //    retains ONLY the 4 newest terminal records while preserving all 2 live pending items!
        let mut terminal_ids = vec![pending_ids[0]];
        for idx in 1..=6 {
            let id = Uuid::new_v4();
            mgr.record_rejected_start(
                None,
                id,
                TransferDirection::Upload,
                TransferSourceKind::WindowDrop,
                format!("rej_{idx}.bin"),
                String::new(),
                10,
                ConflictPolicy::Overwrite,
                TransferState::Failed,
                format!("rejected-{idx}"),
            );
            terminal_ids.push(id);
        }

        assert_eq!(mgr.terminal_history_count(), 4);
        assert_eq!(mgr.pending_transfer_count(), 2);
        assert_eq!(mgr.list_items().len(), 6); // 2 live pending + 4 retained terminal

        // Oldest 3 terminal entries MUST be evicted FIFO.
        for evicted in &terminal_ids[..3] {
            assert!(
                mgr.get_item(*evicted).is_none(),
                "oldest terminal record {evicted} must be evicted FIFO"
            );
        }
        // Newest 4 terminal entries + 2 pending entries MUST still exist.
        for retained in &terminal_ids[3..] {
            assert!(
                mgr.get_item(*retained).is_some(),
                "recent terminal record {retained} must be retained"
            );
        }
        assert!(mgr.get_item(pending_ids[1]).is_some());
        assert!(mgr.get_item(pending_ids[2]).is_some());
    }

    fn create_dir_link_unit(link_path: &Path, target_dir: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target_dir, link_path).is_ok()
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_dir(target_dir, link_path).is_ok() {
                return true;
            }
            std::process::Command::new("cmd")
                .args([
                    "/C",
                    "mklink",
                    "/J",
                    &link_path.to_string_lossy(),
                    &target_dir.to_string_lossy(),
                ])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        }
    }

    fn try_create_file_symlink_unit(link_path: &Path, target_file: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target_file, link_path).is_ok()
        }
        #[cfg(windows)]
        {
            std::os::windows::fs::symlink_file(target_file, link_path).is_ok()
        }
    }

    #[test]
    fn n03_terminal_eviction_never_releases_newer_active_transfer_path_reservation() {
        let dir = UnitTempDir::new("n03-claimed-owner");
        let canonical_root = std::fs::canonicalize(&dir.path).unwrap();
        let path_p = canonical_root.join("shared_target.bin");

        let cfg = TransferConfig::with_root(&dir.path).with_max_terminal_history(2);
        let mgr = TransferManager::new(cfg);

        // 1. Transfer 1 reserves path P and completes (entering terminal history).
        let id1 = Uuid::new_v4();
        let part1 = staging_part_path_for(&path_p, id1);
        mgr.reserve_transfer_slot(
            None,
            TransferItem {
                transfer_id: id1,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: "shared_target.bin".to_string(),
                local_path: path_p.to_string_lossy().into_owned(),
                remote_path: "shared_target.bin".to_string(),
                total_bytes: 128,
                transferred_bytes: 0,
                sha256: None,
                state: TransferState::Active,
                conflict_policy: ConflictPolicy::Overwrite,
                error: None,
            },
            "shared_target.bin".to_string(),
            String::new(),
            128,
            Some(path_p.clone()),
            Some(part1),
            false,
            None,
        )
        .expect("transfer 1 reserves path P");
        mgr.mark_completed(id1, 128, "a".repeat(64), "shared_target.bin".to_string());

        // 2. Transfer 2 starts active on the SAME path P.
        let id2 = Uuid::new_v4();
        let part2 = staging_part_path_for(&path_p, id2);
        mgr.reserve_transfer_slot(
            None,
            TransferItem {
                transfer_id: id2,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: "shared_target.bin".to_string(),
                local_path: path_p.to_string_lossy().into_owned(),
                remote_path: "shared_target.bin".to_string(),
                total_bytes: 256,
                transferred_bytes: 0,
                sha256: None,
                state: TransferState::Active,
                conflict_policy: ConflictPolicy::Overwrite,
                error: None,
            },
            "shared_target.bin".to_string(),
            String::new(),
            256,
            Some(path_p.clone()),
            Some(part2.clone()),
            false,
            None,
        )
        .expect("transfer 2 reserves path P after transfer 1 completed");

        // 3. Push 2 unrelated terminal records so Transfer 1 is EVICTED by `max_terminal_history = 2`!
        for idx in 0..2 {
            mgr.record_rejected_start(
                None,
                Uuid::new_v4(),
                TransferDirection::Upload,
                TransferSourceKind::WindowDrop,
                format!("evict_{idx}.bin"),
                String::new(),
                16,
                ConflictPolicy::Overwrite,
                TransferState::Failed,
                format!("fill-{idx}"),
            );
        }
        assert!(
            mgr.get_item(id1).is_none(),
            "transfer 1 MUST be evicted from terminal history"
        );
        assert!(
            mgr.get_item(id2).is_some(),
            "active transfer 2 MUST still be present"
        );

        // 4. Verify Transfer 2 STILL owns path P in `claimed_paths`, and Transfer 3 on P is REJECTED!
        {
            let guard = mgr.state.lock().unwrap();
            assert_eq!(
                guard.claimed_paths.get(&path_p),
                Some(&id2),
                "evicting transfer 1 MUST NEVER release transfer 2's claimed_paths ownership on P"
            );
        }
        let id3 = Uuid::new_v4();
        let part3 = staging_part_path_for(&path_p, id3);
        let err3 = mgr.reserve_transfer_slot(
            None,
            TransferItem {
                transfer_id: id3,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: "shared_target.bin".to_string(),
                local_path: path_p.to_string_lossy().into_owned(),
                remote_path: "shared_target.bin".to_string(),
                total_bytes: 64,
                transferred_bytes: 0,
                sha256: None,
                state: TransferState::Active,
                conflict_policy: ConflictPolicy::Overwrite,
                error: None,
            },
            "shared_target.bin".to_string(),
            String::new(),
            64,
            Some(path_p.clone()),
            Some(part3),
            false,
            None,
        );
        assert!(
            matches!(err3, Err(FoundationError::InvalidInput(_))),
            "transfer 3 on path P MUST be rejected while transfer 2 is still active, got {err3:?}"
        );

        // Also verify rollback of an unrelated transfer NEVER releases Transfer 2's reservation.
        mgr.rollback_failed_reservation(
            id3,
            Some(&path_p),
            Some(&part2),
            false,
            "simulated rollback".to_string(),
        );
        {
            let guard = mgr.state.lock().unwrap();
            assert_eq!(guard.claimed_paths.get(&path_p), Some(&id2));
            assert_eq!(guard.claimed_paths.get(&part2), Some(&id2));
        }

        // 5. Once Transfer 2 completes, path P is released cleanly and Transfer 4 succeeds!
        mgr.mark_completed(id2, 256, "b".repeat(64), "shared_target.bin".to_string());
        let id4 = Uuid::new_v4();
        let part4 = staging_part_path_for(&path_p, id4);
        mgr.reserve_transfer_slot(
            None,
            TransferItem {
                transfer_id: id4,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: "shared_target.bin".to_string(),
                local_path: path_p.to_string_lossy().into_owned(),
                remote_path: "shared_target.bin".to_string(),
                total_bytes: 32,
                transferred_bytes: 0,
                sha256: None,
                state: TransferState::Active,
                conflict_policy: ConflictPolicy::Overwrite,
                error: None,
            },
            "shared_target.bin".to_string(),
            String::new(),
            32,
            Some(path_p.clone()),
            Some(part4),
            false,
            None,
        )
        .expect("transfer 4 succeeds once transfer 2 releases path P");
    }

    #[test]
    fn c08_write_meta_json_rejects_reparse_point_and_symlink_without_truncating_external_target() {
        let dir = UnitTempDir::new("c08-meta-root");
        let outside = UnitTempDir::new("c08-meta-outside");
        let canonical_root = std::fs::canonicalize(&dir.path).unwrap();

        let outside_secret = outside.path.join("external_secret.txt");
        let secret_bytes = b"EXTERNAL_SECRET_MUST_NEVER_BE_TRUNCATED_BY_META_WRITE";
        std::fs::write(&outside_secret, secret_bytes).unwrap();

        let sample_meta = PersistedControllerUploadMeta {
            transfer_id: Uuid::new_v4(),
            source_kind: Some(TransferSourceKind::FileManager),
            local_path: "a.bin".to_string(),
            file_name: "a.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 1024,
            transferred_bytes: 512,
            conflict_policy: ConflictPolicy::Overwrite,
        };

        // 1. Reparse point / NTFS junction (or Unix dir symlink) planted at `.meta` MUST be rejected!
        let junction_meta = canonical_root.join(".evil_junc.lp.part.meta");
        assert!(
            create_dir_link_unit(&junction_meta, &outside.path),
            "test environment should create directory symlink or NTFS junction"
        );
        let junc_err = write_meta_json_confined(&canonical_root, &junction_meta, &sample_meta);
        assert!(
            junc_err.is_err(),
            "reparse point / junction at .meta MUST be rejected, got {junc_err:?}"
        );
        assert_eq!(std::fs::read(&outside_secret).unwrap(), secret_bytes);
        let _ = std::fs::remove_dir(&junction_meta)
            .or_else(|_| std::fs::remove_file(&junction_meta));

        // 2. File symlink at `.meta` pointing directly to `outside_secret` MUST be rejected
        //    WITHOUT truncating or modifying `outside_secret` (runs whenever OS permits file symlinks).
        let file_link_meta = canonical_root.join(".evil_file.lp.part.meta");
        if try_create_file_symlink_unit(&file_link_meta, &outside_secret) {
            let link_err =
                write_meta_json_confined(&canonical_root, &file_link_meta, &sample_meta);
            assert!(
                link_err.is_err(),
                "file symlink at .meta MUST be rejected, got {link_err:?}"
            );
            assert_eq!(
                std::fs::read(&outside_secret).unwrap(),
                secret_bytes,
                "external file symlink target MUST NOT be truncated or modified"
            );
            let _ = std::fs::remove_file(&file_link_meta);
        }

        // 3. Normal atomic sibling-temp write & subsequent atomic replacement succeeds with zero `.tmp` residue!
        let valid_meta_path = canonical_root.join(".good.lp.part.meta");
        write_meta_json_confined(&canonical_root, &valid_meta_path, &sample_meta)
            .expect("initial atomic meta write");
        let mut updated_meta = sample_meta.clone();
        updated_meta.transferred_bytes = 768;
        write_meta_json_confined(&canonical_root, &valid_meta_path, &updated_meta)
            .expect("atomic replacement meta write");
        let loaded: PersistedControllerUploadMeta =
            read_meta_json_confined(&canonical_root, &valid_meta_path)
                .unwrap()
                .expect("meta readable");
        assert_eq!(loaded, updated_meta);

        // Ensure zero lingering `.tmp` sibling files remain in `canonical_root`.
        for entry in std::fs::read_dir(&canonical_root).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            assert!(
                !name.ends_with(".tmp"),
                "no lingering .tmp file should remain after atomic meta write, found {name}"
            );
        }
    }

    #[test]
    fn i12_paused_transfer_cap_and_ttl_evict_abandoned_part_and_meta_files() {
        let dir = UnitTempDir::new("i12-paused-bounds");
        let canonical_root = std::fs::canonicalize(&dir.path).unwrap();

        // --- Part A: max_paused_transfers cap (FIFO eviction of oldest paused) ---
        let cfg_cap = TransferConfig::with_root(&dir.path)
            .with_max_paused_transfers(2)
            .with_paused_retention_ttl(Duration::from_secs(60));
        let mgr_cap = TransferManager::new(cfg_cap);

        let mut ids = Vec::new();
        let mut parts = Vec::new();
        let mut metas = Vec::new();

        for idx in 0..3 {
            let id = Uuid::new_v4();
            let final_p = canonical_root.join(format!("paused_{idx}.bin"));
            let part_p = staging_part_path_for(&final_p, id);
            let meta_p = staging_meta_path_for(&part_p);
            std::fs::write(&part_p, format!("partial-data-{idx}")).unwrap();
            std::fs::write(&meta_p, format!("{{\"idx\":{idx}}}")).unwrap();

            mgr_cap
                .reserve_transfer_slot(
                    None,
                    TransferItem {
                        transfer_id: id,
                        direction: TransferDirection::Upload,
                        source_kind: TransferSourceKind::FileManager,
                        file_name: format!("paused_{idx}.bin"),
                        local_path: final_p.to_string_lossy().into_owned(),
                        remote_path: format!("paused_{idx}.bin"),
                        total_bytes: 1024,
                        transferred_bytes: 128,
                        sha256: None,
                        state: TransferState::Active,
                        conflict_policy: ConflictPolicy::Overwrite,
                        error: None,
                    },
                    format!("paused_{idx}.bin"),
                    String::new(),
                    1024,
                    Some(final_p.clone()),
                    Some(part_p.clone()),
                    false,
                    None,
                )
                .unwrap();

            // Simulate stream cleanup transitioning to Paused.
            mgr_cap.release_claimed_paths(id, Some(&final_p), Some(&part_p));
            mgr_cap.update_progress(id, 128, TransferState::Paused);

            ids.push(id);
            parts.push(part_p);
            metas.push(meta_p);
        }

        assert_eq!(mgr_cap.paused_transfer_count(), 2);
        assert!(
            mgr_cap.get_item(ids[0]).is_none(),
            "oldest paused transfer MUST be evicted when exceeding max_paused_transfers=2"
        );
        assert!(
            !parts[0].exists(),
            "evicted paused transfer's .lp.part MUST be removed"
        );
        assert!(
            !metas[0].exists(),
            "evicted paused transfer's .lp.part.meta MUST be removed"
        );
        assert!(mgr_cap.get_item(ids[1]).is_some());
        assert!(mgr_cap.get_item(ids[2]).is_some());
        assert!(parts[1].exists() && metas[1].exists());
        assert!(parts[2].exists() && metas[2].exists());

        // --- Part B: paused_retention_ttl expiration cleans up abandoned `.lp.part` & `.meta` ---
        let cfg_ttl = TransferConfig::with_root(&dir.path)
            .with_max_paused_transfers(8)
            .with_paused_retention_ttl(Duration::from_millis(40));
        let mgr_ttl = TransferManager::new(cfg_ttl);

        let id_ttl = Uuid::new_v4();
        let final_ttl = canonical_root.join("ttl_abandoned.bin");
        let part_ttl = staging_part_path_for(&final_ttl, id_ttl);
        let meta_ttl = staging_meta_path_for(&part_ttl);
        std::fs::write(&part_ttl, b"abandoned-bytes").unwrap();
        std::fs::write(&meta_ttl, b"{}").unwrap();

        mgr_ttl
            .reserve_transfer_slot(
                None,
                TransferItem {
                    transfer_id: id_ttl,
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::WindowDrop,
                    file_name: "ttl_abandoned.bin".to_string(),
                    local_path: final_ttl.to_string_lossy().into_owned(),
                    remote_path: "ttl_abandoned.bin".to_string(),
                    total_bytes: 512,
                    transferred_bytes: 64,
                    sha256: None,
                    state: TransferState::Active,
                    conflict_policy: ConflictPolicy::Overwrite,
                    error: None,
                },
                "ttl_abandoned.bin".to_string(),
                String::new(),
                512,
                Some(final_ttl.clone()),
                Some(part_ttl.clone()),
                false,
                None,
            )
            .unwrap();
        mgr_ttl.pause(id_ttl).unwrap();
        assert_eq!(mgr_ttl.paused_transfer_count(), 1);
        assert!(part_ttl.exists() && meta_ttl.exists());

        std::thread::sleep(Duration::from_millis(70));

        // Starting a new transfer (or calling expire_paused_transfers) expires the abandoned entry!
        let evicted = mgr_ttl.expire_paused_transfers();
        assert_eq!(evicted, 1);
        assert_eq!(mgr_ttl.paused_transfer_count(), 0);
        assert!(mgr_ttl.get_item(id_ttl).is_none());
        assert!(
            !part_ttl.exists(),
            "TTL-expired paused .lp.part MUST be cleaned up"
        );
        assert!(
            !meta_ttl.exists(),
            "TTL-expired paused .lp.part.meta MUST be cleaned up"
        );
        assert!(
            mgr_ttl.state.lock().unwrap().claimed_paths.is_empty(),
            "TTL-expired paused path reservation MUST be released"
        );
    }

    #[test]
    fn c09_confined_dir_remove_confined_file_handle_delete_and_reparse_refusal() {
        let dir = UnitTempDir::new("c09-remove-root");
        let outside = UnitTempDir::new("c09-remove-outside");
        let canonical_root = std::fs::canonicalize(&dir.path).unwrap();

        let outside_secret = outside.path.join("secret_keep.bin");
        let secret_bytes = b"EXTERNAL_SECRET_MUST_NEVER_BE_TRUNCATED_OR_DELETED";
        std::fs::write(&outside_secret, secret_bytes).unwrap();

        let sub_dir = canonical_root.join("nested");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let anchored = ConfinedDir::open_under_root(&canonical_root, &["nested".to_string()], false)
            .expect("open anchored nested dir");

        // 1. Regular file inside anchored dir is removed cleanly via handle-based deletion / unlinkat.
        let part_name = format!(".doc.bin.{}.lp.part", Uuid::new_v4());
        let part_path = sub_dir.join(&part_name);
        std::fs::write(&part_path, b"staging-bytes-to-delete").unwrap();
        assert!(part_path.exists());
        assert_eq!(
            anchored
                .remove_confined_file(&part_name)
                .expect("remove regular confined file"),
            true
        );
        assert!(!part_path.exists(), "regular staging file must be deleted");

        // 2. Non-existent file returns Ok(false) idempotently.
        assert_eq!(
            anchored
                .remove_confined_file(&part_name)
                .expect("missing file is idempotent"),
            false
        );

        // 3. Invalid traversal leaf names are rejected.
        for bad in ["", ".", "..", "../escape", "sub/file", "sub\\file"] {
            assert!(
                anchored.remove_confined_file(bad).is_err(),
                "invalid leaf name {bad:?} must be rejected"
            );
        }

        // 4. Directory junction / dir symlink planted at `.lp.part` is REFUSED without touching outside.
        let junc_part_name = format!(".junc.bin.{}.lp.part", Uuid::new_v4());
        let junc_part_path = sub_dir.join(&junc_part_name);
        assert!(create_dir_link_unit(&junc_part_path, &outside.path));
        let junc_res = anchored.remove_confined_file(&junc_part_name);
        assert!(
            junc_res.is_err(),
            "directory reparse point/symlink at .lp.part MUST be refused, got {junc_res:?}"
        );
        assert_eq!(std::fs::read(&outside_secret).unwrap(), secret_bytes);
        let _ = std::fs::remove_dir(&junc_part_path)
            .or_else(|_| std::fs::remove_file(&junc_part_path));

        // 5. File symlink planted at `.lp.part.meta` pointing to `outside_secret` is REFUSED
        //    WITHOUT truncating or deleting `outside_secret` (when OS permits file symlinks).
        let link_meta_name = format!(".link.bin.{}.lp.part.meta", Uuid::new_v4());
        let link_meta_path = sub_dir.join(&link_meta_name);
        if try_create_file_symlink_unit(&link_meta_path, &outside_secret) {
            let link_res = anchored.remove_confined_file(&link_meta_name);
            assert!(
                link_res.is_err(),
                "file symlink at .lp.part.meta MUST be refused, got {link_res:?}"
            );
            assert_eq!(
                std::fs::read(&outside_secret).unwrap(),
                secret_bytes,
                "external file symlink target MUST NOT be truncated, modified, or deleted"
            );
            let _ = std::fs::remove_file(&link_meta_path);
        }

        // 6. Intermediate parent replaced by junction to `outside` (containing decoy with same name!)
        //    MUST be refused by `cleanup_part_file_confined_sync` without touching decoy!
        let decoy_tid = Uuid::new_v4();
        let decoy_part_name = format!(".decoy.bin.{decoy_tid}.lp.part");
        let decoy_meta_name = format!("{decoy_part_name}.meta");
        std::fs::write(outside.path.join(&decoy_part_name), b"DECOY_PART_SAFE").unwrap();
        std::fs::write(outside.path.join(&decoy_meta_name), b"DECOY_META_SAFE").unwrap();
        let evil_parent = canonical_root.join("evil_parent");
        assert!(create_dir_link_unit(&evil_parent, &outside.path));
        cleanup_part_file_confined_sync(&canonical_root, &evil_parent.join(&decoy_part_name));
        assert_eq!(
            std::fs::read(outside.path.join(&decoy_part_name)).unwrap(),
            b"DECOY_PART_SAFE"
        );
        assert_eq!(
            std::fs::read(outside.path.join(&decoy_meta_name)).unwrap(),
            b"DECOY_META_SAFE"
        );
        let _ = std::fs::remove_dir(&evil_parent).or_else(|_| std::fs::remove_file(&evil_parent));
    }

    #[test]
    fn c10_authorize_restart_resume_validates_meta_and_enforces_one_time_grant() {
        let dir = UnitTempDir::new("c10-auth-grant");
        let canonical_root = std::fs::canonicalize(&dir.path).unwrap();
        let vault_dir = canonical_root.join("vault");
        std::fs::create_dir_all(&vault_dir).unwrap();

        let tid = Uuid::new_v4();
        let spki_a = "a".repeat(64);
        let spki_b = "b".repeat(64);
        let sid_orig = Uuid::new_v4();
        let sid_new = Uuid::new_v4();
        let sid_other = Uuid::new_v4();

        let final_path = vault_dir.join("archive.bin");
        let part_path = staging_part_path_for(&final_path, tid);
        let meta_path = staging_meta_path_for(&part_path);
        std::fs::write(&part_path, b"partial-prefix-bytes").unwrap();
        write_meta_json_confined(
            &canonical_root,
            &meta_path,
            &PersistedStagingMeta {
                transfer_id: tid,
                owner_spki_sha256: spki_a.clone(),
                session_id: sid_orig,
                manager_instance_id: Some(Uuid::new_v4()),
                direction: TransferDirection::Upload,
                source_kind: Some(TransferSourceKind::FileManager),
                file_name: "archive.bin".to_string(),
                remote_dir: "vault".to_string(),
                wire_rel_path: "vault/archive.bin".to_string(),
                total_bytes: 1024,
                conflict_policy: ConflictPolicy::Overwrite,
                expected_sha256: None,
            },
        )
        .unwrap();

        let mgr = TransferManager::with_root(&dir.path);

        // Invalid inputs rejected.
        assert!(mgr
            .authorize_restart_resume(Uuid::nil(), &spki_a, sid_orig, sid_new)
            .is_err());
        assert!(mgr
            .authorize_restart_resume(tid, "", sid_orig, sid_new)
            .is_err());
        assert!(mgr
            .authorize_restart_resume(tid, &spki_a, Uuid::nil(), sid_new)
            .is_err());
        assert!(mgr
            .authorize_restart_resume(tid, &spki_a, sid_orig, Uuid::nil())
            .is_err());
        assert!(mgr
            .authorize_restart_resume(Uuid::new_v4(), &spki_a, sid_orig, sid_new)
            .is_err());

        // Mismatched owner or original session rejected with Unauthorized.
        assert!(matches!(
            mgr.authorize_restart_resume(tid, &spki_b, sid_orig, sid_new),
            Err(FoundationError::Unauthorized(_))
        ));
        assert!(matches!(
            mgr.authorize_restart_resume(tid, &spki_a, sid_other, sid_new),
            Err(FoundationError::Unauthorized(_))
        ));

        // Valid authorization succeeds and records a one-time grant bound strictly to `(spki_a, sid_orig -> sid_new)`.
        mgr.authorize_restart_resume(tid, &spki_a, sid_orig, sid_new)
            .expect("valid restart resume authorization");
        assert!(mgr.has_valid_restart_resume_grant(tid, &spki_a, sid_orig, sid_new));
        assert!(!mgr.has_valid_restart_resume_grant(tid, &spki_b, sid_orig, sid_new));
        assert!(!mgr.has_valid_restart_resume_grant(tid, &spki_a, sid_orig, sid_other));
        assert!(!mgr.has_valid_restart_resume_grant(tid, &spki_a, sid_other, sid_new));

        // Consuming once succeeds, and any second consumption attempt fails (strictly one-time!).
        assert!(mgr.consume_restart_resume_grant_and_rebind(tid, &spki_a, sid_orig, sid_new));
        assert!(!mgr.has_valid_restart_resume_grant(tid, &spki_a, sid_orig, sid_new));
        assert!(!mgr.consume_restart_resume_grant_and_rebind(tid, &spki_a, sid_orig, sid_new));
    }

    #[test]
    fn n17_sanitize_wire_transfer_error_strips_windows_unix_paths_and_raw_os_errors() {
        let win_io = FoundationError::Io(
            r"安全打开文件失败 (C:\Users\alice\secret_host_user_n17_private_dir\doc.bin): The system cannot find the file specified. (os error 2)".to_string(),
        );
        let sanitized_win = sanitize_wire_transfer_error(&win_io);
        assert!(!sanitized_win.contains("alice"));
        assert!(!sanitized_win.contains("secret_host_user_n17_private_dir"));
        assert!(!sanitized_win.contains(":\\"));
        assert!(!sanitized_win.contains("(os error "));

        let unc_err = FoundationError::InvalidInput(
            r"拒绝访问 (\\?\C:\Users\bob\Desktop\private.txt)".to_string(),
        );
        let sanitized_unc = sanitize_wire_transfer_error(&unc_err);
        assert!(!sanitized_unc.contains("bob"));
        assert!(!sanitized_unc.contains("\\\\?\\"));
        assert!(!sanitized_unc.contains(":\\"));

        let mac_err = FoundationError::Io(
            "安全打开文件失败 (/Users/carol/secret_host_user_n17_private_dir/doc.bin): No such file or directory (os error 2)".to_string(),
        );
        let sanitized_mac = sanitize_wire_transfer_error(&mac_err);
        assert!(!sanitized_mac.contains("carol"));
        assert!(!sanitized_mac.contains("/Users/"));
        assert!(!sanitized_mac.contains("secret_host_user_n17_private_dir"));

        let linux_err = FoundationError::Io(
            "open failed (/home/dave/secret_host_user_n17_private_dir/doc.bin)".to_string(),
        );
        let sanitized_linux = sanitize_wire_transfer_error(&linux_err);
        assert!(!sanitized_linux.contains("dave"));
        assert!(!sanitized_linux.contains("/home/"));

        let custom_posix = FoundationError::InvalidInput(
            "bad target (/srv/secret_host_user_n17_private_dir/doc.bin)".to_string(),
        );
        let sanitized_custom = sanitize_wire_transfer_error(&custom_posix);
        assert!(!sanitized_custom.contains("secret_host_user_n17_private_dir"));

        // Safe domain messages without host paths MUST be preserved verbatim (including permission checks).
        let safe_perm = FoundationError::Unauthorized(
            "权限不足：当前会话未授予 file_download 文件下载权限".to_string(),
        );
        let safe_perm_wire = sanitize_wire_transfer_error(&safe_perm);
        assert!(safe_perm_wire.contains("权限不足"));
        assert!(safe_perm_wire.contains("file_download"));

        let safe_c11 = FoundationError::InvalidInput(
            "断点续传元数据缺少受信任的来源类型 (source_kind)，拒绝恢复".to_string(),
        );
        assert_eq!(
            sanitize_wire_transfer_error(&safe_c11),
            "断点续传元数据缺少受信任的来源类型 (source_kind)，拒绝恢复"
        );

        let safe_slash_prose =
            "权限不足或续传元数据（会话/所有权/来源类型/目标/冲突策略）与原上传记录不匹配，已拒绝续传"
                .to_string();
        assert_eq!(sanitize_wire_reason(safe_slash_prose.clone()), safe_slash_prose);
    }
}
