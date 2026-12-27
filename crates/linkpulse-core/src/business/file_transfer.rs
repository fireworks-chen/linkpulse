use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::fmt::Write as _;
use std::io::SeekFrom;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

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

    fn normalized(mut self) -> Self {
        self.rate_limit_bytes_per_sec = self.rate_limit_bytes_per_sec.max(1);
        self.burst_bytes = self.burst_bytes.max(1);
        self.chunk_size_bytes = self.chunk_size_bytes.clamp(1024, MAX_INCOMING_CHUNK_BYTES);
        self.max_concurrent_transfers = self.max_concurrent_transfers.max(1);
        self.max_pending_transfers = self.max_pending_transfers.max(1);
        self.max_terminal_history = self.max_terminal_history.max(1);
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
/// - Segment-by-segment `symlink_metadata` check rejecting EVERY symlink, NTFS junction, mount
///   point, or reparse point at every step along the path;
/// - Canonicalization verifying every existing component stays strictly inside `canonicalize(root_dir)`.
pub fn resolve_safe_path(root_dir: &Path, rel_path: &str) -> Result<PathBuf, FoundationError> {
    let canonical_root = std::fs::canonicalize(root_dir).map_err(|err| {
        FoundationError::InvalidInput(format!(
            "传输根目录不可访问 ({}): {err}",
            root_dir.display()
        ))
    })?;
    if !canonical_root.is_dir() {
        return Err(FoundationError::InvalidInput(format!(
            "传输根目录必须是有效目录: {}",
            root_dir.display()
        )));
    }

    let segments = parse_clean_relative_segments(rel_path)?;
    let mut current = canonical_root.clone();
    let mut remaining_start = None;

    for (idx, seg) in segments.iter().enumerate() {
        let candidate = current.join(seg);
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(FoundationError::InvalidInput(format!(
                        "检测到符号链接或重解析点，已拒绝访问: {rel_path}"
                    )));
                }
                let resolved = std::fs::canonicalize(&candidate).map_err(|err| {
                    FoundationError::Io(format!("规范化路径失败 ({rel_path}): {err}"))
                })?;
                if !resolved.starts_with(&canonical_root) {
                    return Err(FoundationError::InvalidInput(format!(
                        "检测到目录重解析点越界 root_dir: {rel_path}"
                    )));
                }
                current = resolved;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                remaining_start = Some(idx);
                break;
            }
            Err(err) => {
                return Err(FoundationError::Io(format!(
                    "读取路径元数据失败 ({rel_path}): {err}"
                )));
            }
        }
    }

    if let Some(start) = remaining_start {
        for seg in &segments[start..] {
            current.push(seg);
        }
    }

    if !current.starts_with(&canonical_root) {
        return Err(FoundationError::InvalidInput(format!(
            "目标路径越界 root_dir: {rel_path}"
        )));
    }

    Ok(current)
}

/// Creates a relative directory path under `canonical_root` component-by-component while verifying
/// at every step that no symlink, NTFS junction, or reparse point is traversed or created.
fn ensure_safe_dir_under_root(
    canonical_root: &Path,
    rel_dir: &str,
) -> Result<PathBuf, FoundationError> {
    let segments = parse_clean_relative_segments(rel_dir)?;
    let mut current = canonical_root.to_path_buf();
    for seg in segments {
        let next = current.join(&seg);
        match std::fs::symlink_metadata(&next) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(FoundationError::InvalidInput(format!(
                        "目录路径包含符号链接或重解析点，已拒绝: {rel_dir}"
                    )));
                }
                if !meta.is_dir() {
                    return Err(FoundationError::InvalidInput(format!(
                        "路径中间段不是目录: {rel_dir}"
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::create_dir(&next) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => {
                        return Err(FoundationError::Io(format!("创建目标目录失败: {e}")));
                    }
                }
                let meta = std::fs::symlink_metadata(&next)?;
                if is_symlink_or_reparse(&meta) || !meta.is_dir() {
                    return Err(FoundationError::InvalidInput(format!(
                        "创建目录后检测到非法符号链接或非目录节点: {rel_dir}"
                    )));
                }
            }
            Err(err) => {
                return Err(FoundationError::Io(format!(
                    "校验目录元数据失败 ({rel_dir}): {err}"
                )));
            }
        }
        let resolved = std::fs::canonicalize(&next).map_err(|err| {
            FoundationError::Io(format!("规范化目标目录失败 ({rel_dir}): {err}"))
        })?;
        if !resolved.starts_with(canonical_root) {
            return Err(FoundationError::InvalidInput(format!(
                "目标目录规范化后越界 root_dir: {rel_dir}"
            )));
        }
        current = resolved;
    }
    Ok(current)
}

/// Re-walks every existing path component of `path` relative to `canonical_root` to verify zero
/// symlinks/reparse points exist along the chain.
fn verify_components_no_reparse_under_root(
    canonical_root: &Path,
    path: &Path,
) -> Result<(), FoundationError> {
    let rel = path.strip_prefix(canonical_root).map_err(|_| {
        FoundationError::InvalidInput("目标路径未落在规范传输根目录内".to_string())
    })?;
    let mut current = canonical_root.to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                current.push(seg);
                match std::fs::symlink_metadata(&current) {
                    Ok(meta) => {
                        if is_symlink_or_reparse(&meta) {
                            return Err(FoundationError::InvalidInput(format!(
                                "检测到符号链接或重解析点，已拒绝操作: {}",
                                current.display()
                            )));
                        }
                        let resolved = std::fs::canonicalize(&current).map_err(|err| {
                            FoundationError::Io(format!("规范化路径失败: {err}"))
                        })?;
                        if !resolved.starts_with(canonical_root) {
                            return Err(FoundationError::InvalidInput(
                                "路径规范化后越界传输根目录".to_string(),
                            ));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
                    Err(err) => return Err(FoundationError::Io(err.to_string())),
                }
            }
            Component::CurDir => {}
            _ => {
                return Err(FoundationError::InvalidInput(
                    "检测到非法路径组件".to_string(),
                ));
            }
        }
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
            return Err(FoundationError::Io(format!(
                "查询打开句柄规范路径失败: {}",
                std::io::Error::last_os_error()
            )));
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
            return Err(FoundationError::InvalidInput(format!(
                "打开句柄的真实路径越界传输根目录: {}",
                final_path.display()
            )));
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
        verify_components_no_reparse_under_root(canonical_root, expected_path)?;
        let canonical = std::fs::canonicalize(expected_path).map_err(|err| {
            FoundationError::InvalidInput(format!("打开后校验目标规范路径失败: {err}"))
        })?;
        if !canonical.starts_with(canonical_root) {
            return Err(FoundationError::InvalidInput(
                "打开后校验目标规范路径越界传输根目录".to_string(),
            ));
        }
        let path_meta = std::fs::symlink_metadata(&canonical)?;
        if is_symlink_or_reparse(&path_meta)
            || path_meta.dev() != meta.dev()
            || path_meta.ino() != meta.ino()
        {
            return Err(FoundationError::InvalidInput(
                "打开句柄与规范路径 inode 不一致，疑似 TOCTOU 替换".to_string(),
            ));
        }
    }

    Ok(meta)
}

/// Opens a file strictly inside `canonical_root` with OS no-follow flags (`FILE_FLAG_OPEN_REPARSE_POINT`
/// on Windows, `O_NOFOLLOW` on Unix) and verifies the opened handle stays strictly inside `canonical_root`
/// BEFORE returning the handle for any read or write.
fn open_confined_file(
    canonical_root: &Path,
    target_path: &Path,
    read: bool,
    write: bool,
    create_new: bool,
) -> Result<(tokio::fs::File, std::fs::Metadata), FoundationError> {
    verify_components_no_reparse_under_root(canonical_root, target_path)?;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(read).write(write).create_new(create_new);

    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow_flag());
    }

    let std_file = opts.open(target_path).map_err(|err| {
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            FoundationError::InvalidInput(format!(
                "暂存文件已存在，拒绝覆盖或截断: {}",
                target_path.display()
            ))
        } else {
            FoundationError::Io(format!("安全打开文件失败 ({}): {err}", target_path.display()))
        }
    })?;

    let meta = match verify_open_handle_confined(&std_file, canonical_root, target_path) {
        Ok(m) => m,
        Err(err) => {
            drop(std_file);
            return Err(err);
        }
    };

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

#[cfg(windows)]
fn atomic_replace_file(src: &Path, dst: &Path, replace_existing: bool) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lpExistingFileName: *const u16,
            lpNewFileName: *const u16,
            dwFlags: u32,
        ) -> i32;
    }

    let flags = if replace_existing {
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
    } else {
        MOVEFILE_WRITE_THROUGH
    };
    let src_wide: Vec<u16> = src
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_wide: Vec<u16> = dst
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `src_wide` and `dst_wide` are valid null-terminated UTF-16 slices alive across the call.
    let ok = unsafe { MoveFileExW(src_wide.as_ptr(), dst_wide.as_ptr(), flags) };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn atomic_replace_file(src: &Path, dst: &Path, replace_existing: bool) -> std::io::Result<()> {
    if replace_existing {
        std::fs::rename(src, dst)
    } else {
        match std::fs::hard_link(src, dst) {
            Ok(()) => std::fs::remove_file(src),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Err(err),
            Err(err) if err.kind() == std::io::ErrorKind::Unsupported => std::fs::rename(src, dst),
            Err(err) => Err(err),
        }
    }
}

/// Atomically commits `part_path` to `final_path` strictly inside `canonical_root`, verifying that
/// neither parent directories nor source/destination nodes are symlinks/reparse points immediately
/// prior to the atomic move.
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
        verify_components_no_reparse_under_root(&root, &src)?;
        verify_components_no_reparse_under_root(&root, &dst)?;
        ensure_not_symlink(&src)?;
        ensure_not_symlink(&dst)?;

        let src_meta = std::fs::symlink_metadata(&src)?;
        if is_symlink_or_reparse(&src_meta) || !src_meta.is_file() {
            return Err(FoundationError::InvalidInput(
                "暂存 .part 文件类型非法或为符号链接，拒绝提交".to_string(),
            ));
        }
        let canonical_src = std::fs::canonicalize(&src)?;
        if !canonical_src.starts_with(&root) {
            return Err(FoundationError::InvalidInput(
                "暂存 .part 规范路径越界传输根目录".to_string(),
            ));
        }

        let dst_parent = dst.parent().ok_or_else(|| {
            FoundationError::InvalidInput("目标落盘路径缺少有效父目录".to_string())
        })?;
        let canonical_dst_parent = std::fs::canonicalize(dst_parent)?;
        if !canonical_dst_parent.starts_with(&root) {
            return Err(FoundationError::InvalidInput(
                "目标落盘父目录越界传输根目录".to_string(),
            ));
        }

        atomic_replace_file(&src, &dst, replace_existing)
            .map_err(|err| FoundationError::Io(format!("原子提交文件失败: {err}")))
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
}

fn ensure_not_symlink(path: &Path) -> Result<(), FoundationError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse(&meta) {
                return Err(FoundationError::InvalidInput(format!(
                    "拒绝操作符号链接或重解析点目标: {}",
                    path.display()
                )));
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

/// Zeroes/truncates and removes a `.lp.part` temporary file and its `.meta` sidecar without
/// following symlinks or reparse points.
async fn cleanup_part_file(part_path: &Path) {
    let meta_path = staging_meta_path_for(part_path);
    cleanup_single_file_no_follow(&meta_path).await;
    cleanup_single_file_no_follow(part_path).await;
}

async fn cleanup_single_file_no_follow(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow_flag());
    }
    if let Ok(std_file) = opts.open(path) {
        if std_file
            .metadata()
            .map(|m| !is_symlink_or_reparse(&m) && m.is_file())
            .unwrap_or(false)
        {
            let _ = std_file.set_len(0);
        }
        drop(std_file);
    }
    let _ = tokio::fs::remove_file(path).await;
}

fn cleanup_part_file_sync(part_path: &Path) {
    let meta_path = staging_meta_path_for(part_path);
    cleanup_single_file_no_follow_sync(&meta_path);
    cleanup_single_file_no_follow_sync(part_path);
}

fn cleanup_single_file_no_follow_sync(path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if is_symlink_or_reparse(&meta) || !meta.is_file() {
        return;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow_flag());
    }
    if let Ok(std_file) = opts.open(path) {
        if std_file
            .metadata()
            .map(|m| !is_symlink_or_reparse(&m) && m.is_file())
            .unwrap_or(false)
        {
            let _ = std_file.set_len(0);
        }
        drop(std_file);
    }
    let _ = std::fs::remove_file(path);
}

/// Authenticated peer and session ownership bound to every remote transfer record.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TransferOwner {
    pub owner_spki_sha256: String,
    pub session_id: Uuid,
}

impl TransferOwner {
    pub fn new(owner_spki_sha256: impl Into<String>, session_id: Uuid) -> Self {
        Self {
            owner_spki_sha256: owner_spki_sha256.into(),
            session_id,
        }
    }

    pub fn from_context(ctx: &BusinessContext) -> Self {
        Self {
            owner_spki_sha256: ctx.peer_spki_sha256.clone(),
            session_id: ctx.session_id,
        }
    }
}

/// Persisted sidecar metadata bound to a transfer's `.lp.part` staging file so resume operations
/// enforce peer ownership, direction, destination, and original file metadata even across restarts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedStagingMeta {
    transfer_id: Uuid,
    owner_spki_sha256: String,
    session_id: Uuid,
    direction: TransferDirection,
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
    remote_file_name: String,
    remote_dir: String,
    local_rel_path: String,
    final_path: String,
    conflict_policy: ConflictPolicy,
}

fn write_meta_json_confined<T: Serialize>(
    canonical_root: &Path,
    meta_path: &Path,
    value: &T,
) -> Result<(), FoundationError> {
    use std::io::Write as _;
    verify_components_no_reparse_under_root(canonical_root, meta_path)?;
    ensure_not_symlink(meta_path)?;
    let bytes = serde_json::to_vec(value)
        .map_err(|err| FoundationError::Internal(format!("序列化续传元数据失败: {err}")))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow_flag());
    }
    let mut file = opts
        .open(meta_path)
        .map_err(|err| FoundationError::Io(format!("写入续传元数据失败: {err}")))?;
    let _ = verify_open_handle_confined(&file, canonical_root, meta_path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(())
}

fn read_meta_json_confined<T: for<'de> Deserialize<'de>>(
    canonical_root: &Path,
    meta_path: &Path,
) -> Result<Option<T>, FoundationError> {
    use std::io::Read as _;
    if std::fs::symlink_metadata(meta_path)
        .map_err(|e| e.kind())
        .err()
        == Some(std::io::ErrorKind::NotFound)
    {
        return Ok(None);
    }
    verify_components_no_reparse_under_root(canonical_root, meta_path)?;
    ensure_not_symlink(meta_path)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(unix_o_nofollow_flag());
    }
    let mut file = match opts.open(meta_path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(FoundationError::Io(format!("读取续传元数据失败: {err}"))),
    };
    let _ = verify_open_handle_confined(&file, canonical_root, meta_path)?;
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
    claimed_paths: &HashSet<PathBuf>,
) -> Result<ConflictOutcome, FoundationError> {
    let initial = safe_dir.join(file_name);
    let initial_part = staging_part_path_for(&initial, transfer_id);
    let exists = std::fs::symlink_metadata(&initial).is_ok();
    let claimed = claimed_paths.contains(&initial) || claimed_paths.contains(&initial_part);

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
                    && !claimed_paths.contains(&candidate)
                    && !claimed_paths.contains(&candidate_part)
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

/// Safely lists entries in `rel_path` under `root_dir`, skipping any symlink/reparse point and
/// hiding internal `.lp.part` / `.lp.part.meta` staging artifacts.
pub async fn list_safe_dir(
    root_dir: &Path,
    rel_path: &str,
) -> Result<(String, Vec<RemoteDirEntry>), FoundationError> {
    let canonical_root = std::fs::canonicalize(root_dir).map_err(|err| {
        FoundationError::InvalidInput(format!(
            "传输根目录不可访问 ({}): {err}",
            root_dir.display()
        ))
    })?;
    let resolved_dir = resolve_safe_path(root_dir, rel_path)?;
    let meta = std::fs::symlink_metadata(&resolved_dir).map_err(|err| {
        FoundationError::InvalidInput(format!("目录不存在或不可访问 ({rel_path}): {err}"))
    })?;
    if is_symlink_or_reparse(&meta) || !meta.is_dir() {
        return Err(FoundationError::InvalidInput(format!(
            "目标路径不是有效目录: {rel_path}"
        )));
    }

    let wire_dir = to_wire_relative_path(&canonical_root, &resolved_dir)?;
    let mut reader = tokio::fs::read_dir(&resolved_dir).await?;
    let mut entries = Vec::new();

    while let Some(entry) = reader.next_entry().await? {
        let entry_path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if is_internal_staging_file_name(&name) {
            continue;
        }
        // Filter out symlinks, NTFS junctions, and reparse points so directory listing never
        // leaks outside metadata or exposes escape links.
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
    control_tx: watch::Sender<TransferControl>,
}

#[derive(Debug, Default)]
struct ManagerState {
    order: Vec<Uuid>,
    entries: HashMap<Uuid, ManagedEntry>,
    claimed_paths: HashSet<PathBuf>,
    terminal_history: VecDeque<Uuid>,
}

impl ManagerState {
    fn pending_count(&self) -> usize {
        self.entries
            .values()
            .filter(|e| e.item.state == TransferState::Pending)
            .count()
    }

    fn release_entry_paths(&mut self, transfer_id: Uuid) {
        if let Some(paths) = self
            .entries
            .get(&transfer_id)
            .map(|e| (e.final_path.clone(), e.part_path.clone()))
        {
            if let Some(p) = paths.0 {
                self.claimed_paths.remove(&p);
            }
            if let Some(p) = paths.1 {
                self.claimed_paths.remove(&p);
            }
        }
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
    config: TransferConfig,
    state: Mutex<ManagerState>,
    pacer: TransferRatePacer,
    concurrency_semaphore: Arc<Semaphore>,
    control_version_tx: watch::Sender<u64>,
}

impl fmt::Debug for TransferManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferManager")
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

    /// Returns the current number of retained terminal history records (`Completed`/`Cancelled`/`Failed`).
    pub fn terminal_history_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .terminal_history
            .len()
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
            .filter(|entry| entry.owner.as_ref() == Some(owner))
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
        if entry.owner.as_ref() == Some(owner) {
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
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entries.get_mut(&transfer_id).ok_or_else(|| {
            FoundationError::InvalidInput(format!("未找到传输任务: {transfer_id}"))
        })?;
        if let Some(owner) = required_owner {
            if entry.owner.as_ref() != Some(owner) {
                return Err(FoundationError::Unauthorized(format!(
                    "权限不足：无法暂停其他会话或对等端的传输任务 ({transfer_id})"
                )));
            }
        }
        match entry.item.state {
            TransferState::Pending | TransferState::Active | TransferState::Paused => {
                entry.item.state = TransferState::Paused;
                entry.control_tx.send_replace(TransferControl::Paused);
                let item = entry.item.clone();
                drop(guard);
                self.bump_control_version();
                Ok(item)
            }
            other => Err(FoundationError::InvalidInput(format!(
                "传输任务当前处于终态 {:?}，无法暂停",
                other
            ))),
        }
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
        let entry = guard.entries.get_mut(&transfer_id).ok_or_else(|| {
            FoundationError::InvalidInput(format!("未找到传输任务: {transfer_id}"))
        })?;
        if let Some(owner) = required_owner {
            if entry.owner.as_ref() != Some(owner) {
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
                let item = entry.item.clone();
                drop(guard);
                self.bump_control_version();
                Ok(item)
            }
            TransferState::Active => Ok(entry.item.clone()),
            other => Err(FoundationError::InvalidInput(format!(
                "传输任务当前处于 {:?}，无法恢复",
                other
            ))),
        }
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
                    if entry.owner.as_ref() != Some(owner) {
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
            guard.release_entry_paths(transfer_id);
            guard.record_terminal_and_evict(transfer_id, self.config.max_terminal_history);
            (item, part_path)
        };

        self.bump_control_version();
        if let Some(part_path) = part_to_clean {
            cleanup_part_file_sync(&part_path);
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
    ) -> Result<(watch::Receiver<TransferControl>, Option<String>), FoundationError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let id = item.transfer_id;

        if let Some(ref p) = final_path {
            if guard.claimed_paths.contains(p) {
                return Err(FoundationError::InvalidInput(
                    "目标文件正被其他活动传输占用".to_string(),
                ));
            }
        }
        if let Some(ref p) = part_path {
            if guard.claimed_paths.contains(p) {
                return Err(FoundationError::InvalidInput(
                    "目标 .part 暂存文件正被其他活动传输占用".to_string(),
                ));
            }
        }

        if let Some(existing) = guard.entries.get(&id) {
            if let Some(ref req_owner) = owner {
                if let Some(ref existing_owner) = existing.owner {
                    if existing_owner != req_owner {
                        return Err(FoundationError::Unauthorized(format!(
                            "权限不足：传输任务 {id} 归属于其他会话或对等端"
                        )));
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
                if existing.original_file_name != original_file_name
                    || existing.original_remote_dir != original_remote_dir
                    || (existing.original_total_bytes > 0
                        && original_total_bytes > 0
                        && existing.original_total_bytes != original_total_bytes)
                {
                    return Err(FoundationError::InvalidInput(format!(
                        "续传元数据与原始传输任务 {id} 不一致"
                    )));
                }
            } else if existing.item.state != TransferState::Pending {
                return Err(FoundationError::InvalidInput(format!(
                    "传输任务 ID 已存在且不可重复启动: {id}"
                )));
            }
        }

        if let Some(ref p) = final_path {
            guard.claimed_paths.insert(p.clone());
        }
        if let Some(ref p) = part_path {
            guard.claimed_paths.insert(p.clone());
        }

        if let Some(existing) = guard.entries.get_mut(&id) {
            if existing.owner.is_none() {
                existing.owner = owner;
            }
            existing.item.direction = item.direction;
            existing.item.source_kind = item.source_kind;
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
            existing.control_tx.send_replace(TransferControl::Active);
            let rx = existing.control_tx.subscribe();
            let expected_sha = existing.expected_sha256.clone();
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
                    control_tx,
                },
            );
            Ok((control_rx, None))
        }
    }

    fn rollback_failed_reservation(
        &self,
        transfer_id: Uuid,
        final_path: Option<&Path>,
        part_path: Option<&Path>,
        restore_paused: bool,
        reason: String,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = final_path {
            guard.claimed_paths.remove(p);
        }
        if let Some(p) = part_path {
            guard.claimed_paths.remove(p);
        }
        if restore_paused {
            if let Some(entry) = guard.entries.get_mut(&transfer_id) {
                entry.item.state = TransferState::Paused;
                entry.item.error = Some(reason);
            }
        } else {
            if let Some(entry) = guard.entries.get_mut(&transfer_id) {
                entry.item.state = TransferState::Failed;
                entry.item.error = Some(reason);
            }
            guard.record_terminal_and_evict(transfer_id, self.config.max_terminal_history);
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
            if existing.owner.is_some() && existing.owner != owner {
                return;
            }
            if existing.item.state == TransferState::Active
                || existing.item.state == TransferState::Paused
            {
                return;
            }
            existing.item.state = state;
            existing.item.error = Some(reason);
            if is_terminal_state(state) {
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
                control_tx,
            },
        );
        if is_terminal_state(state) {
            guard.record_terminal_and_evict(transfer_id, self.config.max_terminal_history);
        }
    }

    fn update_progress(&self, transfer_id: Uuid, transferred_bytes: u64, state: TransferState) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.entries.get_mut(&transfer_id) {
            entry.item.transferred_bytes = transferred_bytes;
            entry.item.state = state;
            if state == TransferState::Active {
                entry.item.error = None;
            }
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
        guard.release_entry_paths(transfer_id);
        if is_terminal_state(state) {
            guard.record_terminal_and_evict(transfer_id, self.config.max_terminal_history);
        }
    }

    fn release_claimed_paths(&self, final_path: Option<&Path>, part_path: Option<&Path>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = final_path {
            guard.claimed_paths.remove(p);
        }
        if let Some(p) = part_path {
            guard.claimed_paths.remove(p);
        }
    }

    /// Looks up in-memory resume metadata for `transfer_id`, strictly verifying authenticated
    /// `owner` `(owner_spki_sha256, session_id)`, direction, file name, remote dir, and size.
    fn lookup_owned_resume_upload(
        &self,
        owner: &TransferOwner,
        transfer_id: Uuid,
        clean_name: &str,
        normalized_remote_dir: &str,
        total_bytes: u64,
    ) -> Result<Option<(PathBuf, PathBuf, Option<String>)>, FoundationError> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.entries.get(&transfer_id) else {
            return Ok(None);
        };
        if entry.owner.as_ref() != Some(owner) {
            return Err(FoundationError::Unauthorized(format!(
                "权限不足：传输任务 {transfer_id} 不属于当前认证会话，拒绝续传"
            )));
        }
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
        if entry.original_file_name != clean_name
            || entry.original_remote_dir != normalized_remote_dir
            || (entry.original_total_bytes > 0 && entry.original_total_bytes != total_bytes)
        {
            return Err(FoundationError::InvalidInput(format!(
                "续传目标或文件元数据与原传输任务 {transfer_id} 不一致"
            )));
        }
        let (Some(final_path), Some(part_path)) =
            (entry.final_path.clone(), entry.part_path.clone())
        else {
            return Err(FoundationError::InvalidInput(format!(
                "传输任务 {transfer_id} 缺少可续传的暂存路径记录"
            )));
        };
        Ok(Some((final_path, part_path, entry.expected_sha256.clone())))
    }

    fn verify_entry_owner_for_new_start(
        &self,
        owner: &TransferOwner,
        transfer_id: Uuid,
        direction: TransferDirection,
    ) -> Result<(), FoundationError> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.entries.get(&transfer_id) {
            if let Some(ref existing_owner) = existing.owner {
                if existing_owner != owner {
                    return Err(FoundationError::Unauthorized(format!(
                        "权限不足：传输任务 {transfer_id} 归属于其他会话或对等端"
                    )));
                }
            }
            if existing.item.direction != direction {
                return Err(FoundationError::InvalidInput(format!(
                    "传输任务 {transfer_id} 方向冲突"
                )));
            }
            if existing.item.state != TransferState::Pending {
                return Err(FoundationError::InvalidInput(format!(
                    "传输任务 {transfer_id} 已存在（当前状态 {:?}），禁止覆盖启动",
                    existing.item.state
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

        let canonical_root = std::fs::canonicalize(&self.config.root_dir).ok();
        let meta_file_path = canonical_root
            .as_deref()
            .map(|r| controller_upload_meta_path(r, req.transfer_id));

        // Detect resumable offset from existing Paused entry or persisted controller sidecar.
        let (in_memory_paused, in_memory_offset) = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.entries.get(&req.transfer_id) {
                match existing.item.state {
                    TransferState::Paused => (true, existing.item.transferred_bytes),
                    TransferState::Pending => (false, 0),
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
            if pm.transfer_id != req.transfer_id
                || pm.file_name != file_name
                || pm.remote_dir != clean_remote_dir
                || pm.total_bytes != total_bytes
            {
                return Err(FoundationError::InvalidInput(
                    "持久化的上传续传元数据与当前请求文件不匹配".to_string(),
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
                        if let Some(mp) = meta_file_path.as_deref() {
                            cleanup_single_file_no_follow(mp).await;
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
                            if let Some(mp) = meta_file_path.as_deref() {
                                cleanup_single_file_no_follow(mp).await;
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
                    if let Some(mp) = meta_file_path.as_deref() {
                        cleanup_single_file_no_follow(mp).await;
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
                        if let Some(mp) = meta_file_path.as_deref() {
                            cleanup_single_file_no_follow(mp).await;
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
                        if let Some(mp) = meta_file_path.as_deref() {
                            cleanup_single_file_no_follow(mp).await;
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
                    if let Some(mp) = meta_file_path.as_deref() {
                        cleanup_single_file_no_follow(mp).await;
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
                    if let Some(mp) = meta_file_path.as_deref() {
                        cleanup_single_file_no_follow(mp).await;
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
                    if let Some(mp) = meta_file_path.as_deref() {
                        cleanup_single_file_no_follow(mp).await;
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

        // Check existing entry state BEFORE touching disk.
        let existing_paused_paths = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.entries.get(&req.transfer_id) {
                match existing.item.state {
                    TransferState::Paused => Some((
                        existing.final_path.clone(),
                        existing.part_path.clone(),
                    )),
                    TransferState::Pending => None,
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
                if pm.transfer_id != req.transfer_id
                    || pm.remote_file_name != clean_remote_name
                    || pm.remote_dir != clean_remote_dir
                {
                    return Err(FoundationError::InvalidInput(
                        "持久化下载续传元数据与请求参数不匹配".to_string(),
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
                remote_file_name: clean_remote_name.clone(),
                remote_dir: clean_remote_dir.clone(),
                local_rel_path: dest_rel.clone(),
                final_path: final_path.to_string_lossy().into_owned(),
                conflict_policy: req.conflict_policy,
            },
        ) {
            drop(file);
            if !is_resuming {
                cleanup_part_file(&part_path).await;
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
                    cleanup_part_file(&part_path).await;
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
                            self.release_claimed_paths(Some(&final_path), Some(&part_path));
                            self.update_progress(req.transfer_id, received_bytes, TransferState::Paused);
                            return self.get_item(req.transfer_id).ok_or_else(|| {
                                FoundationError::Internal("暂停下载记录意外丢失".to_string())
                            });
                        }
                        TransferControl::Cancelled(reason) => {
                            drop(part_file.take());
                            cleanup_part_file(&part_path).await;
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
                        cleanup_part_file(&part_path).await;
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
                            cleanup_part_file(&part_path).await;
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
                            cleanup_part_file(&part_path).await;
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
                    if let Some(mut f) = part_file.take() {
                        // I11: NEVER ignore flush() or sync_all() errors before commit!
                        if let Err(err) = f.flush().await {
                            drop(f);
                            cleanup_part_file(&part_path).await;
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
                            cleanup_part_file(&part_path).await;
                            let msg = format!("同步本地 .part 文件到磁盘失败: {err}");
                            self.mark_terminal_error(
                                req.transfer_id,
                                TransferState::Failed,
                                Some(msg.clone()),
                            );
                            return Err(FoundationError::Io(msg));
                        }
                        // C09: Re-verify opened handle containment and exact length before dropping.
                        match verify_tokio_handle_confined(&f, &canonical_root, &part_path).await {
                            Ok(m) if m.len() == received_bytes => {}
                            Ok(_) => {
                                drop(f);
                                cleanup_part_file(&part_path).await;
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
                                cleanup_part_file(&part_path).await;
                                self.mark_terminal_error(
                                    req.transfer_id,
                                    TransferState::Failed,
                                    Some(err.to_string()),
                                );
                                return Err(err);
                            }
                        }
                        drop(f);
                    }
                    let computed = encode_hex(&hasher.finalize());
                    if !computed.eq_ignore_ascii_case(&sha256) {
                        cleanup_part_file(&part_path).await;
                        let msg =
                            format!("下载 SHA-256 校验失败: 预期 {sha256}, 实际 {computed}");
                        self.mark_terminal_error(
                            req.transfer_id,
                            TransferState::Failed,
                            Some(msg.clone()),
                        );
                        return Err(FoundationError::Protocol(msg));
                    }
                    if let Err(err) = commit_staging_file_confined(
                        &canonical_root,
                        &part_path,
                        &final_path,
                        req.conflict_policy == ConflictPolicy::Overwrite,
                    )
                    .await
                    {
                        cleanup_part_file(&part_path).await;
                        self.mark_terminal_error(
                            req.transfer_id,
                            TransferState::Failed,
                            Some(err.to_string()),
                        );
                        return Err(err);
                    }
                    cleanup_single_file_no_follow(&meta_path).await;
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
                    cleanup_part_file(&part_path).await;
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
                    cleanup_part_file(&part_path).await;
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

#[async_trait]
impl TransferSink for TransferManager {
    async fn enqueue(&self, req: TransferRequest) -> Result<TransferItem, FoundationError> {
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
                owner: None,
                original_file_name: file_name,
                original_remote_dir: clean_remote_dir,
                original_total_bytes: total_bytes,
                final_path: None,
                part_path: None,
                expected_sha256: None,
                control_tx,
            },
        );
        Ok(item)
    }
}

struct ActiveUpload {
    owner: TransferOwner,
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
                        message: err.to_string(),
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
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
        };

        let normalized_remote_dir = match normalize_relative_wire_path(&remote_dir) {
            Ok(dir) => dir,
            Err(err) => {
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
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

        // 2. C10: Validate ownership & metadata BEFORE touching capacity or disk!
        let in_memory_resume = if resume_offset > 0 {
            match self.manager.lookup_owned_resume_upload(
                &caller_owner,
                transfer_id,
                &clean_name,
                &normalized_remote_dir,
                total_bytes,
            ) {
                Ok(found) => found,
                Err(err) => {
                    send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                    return;
                }
            }
        } else {
            if let Err(err) = self.manager.verify_entry_owner_for_new_start(
                &caller_owner,
                transfer_id,
                TransferDirection::Upload,
            ) {
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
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
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    format!("传输根目录不可访问: {err}"),
                )
                .await;
                return;
            }
        };

        // Pre-validate existing directory components (catches symlinks/junctions before permit/mkdir).
        if let Err(err) = resolve_safe_path(root_dir, &remote_dir) {
            send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
            return;
        }

        // 3. C08: Acquire concurrency capacity permit BEFORE creating directories or opening any `.lp.part` file!
        let permit = match self.manager.try_acquire_concurrency_permit() {
            Ok(p) => p,
            Err(err) => {
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
        };

        let canonical_dir = match ensure_safe_dir_under_root(&canonical_root, &normalized_remote_dir)
        {
            Ok(d) => d,
            Err(err) => {
                drop(permit);
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
        };

        // 4. Resolve destination, transfer-scoped staging path, and resume metadata BEFORE opening files.
        let (final_path, part_path, persisted_expected_sha, is_in_memory_resume) = if resume_offset
            > 0
        {
            if let Some((existing_final, existing_part, existing_sha)) = in_memory_resume {
                (existing_final, existing_part, existing_sha, true)
            } else {
                // Server-restart resume path: require a valid persisted `.lp.part.meta` owned by
                // this exact authenticated `peer_spki_sha256` with matching direction, destination,
                // and original file metadata!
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
                        send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                        return;
                    }
                };
                if persisted.transfer_id != transfer_id
                    || persisted.owner_spki_sha256 != ctx.peer_spki_sha256
                    || persisted.direction != TransferDirection::Upload
                    || persisted.file_name != clean_name
                    || persisted.remote_dir != normalized_remote_dir
                    || persisted.total_bytes != total_bytes
                {
                    drop(permit);
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        "权限不足或续传元数据与原上传记录不匹配，已拒绝续传".to_string(),
                    )
                    .await;
                    return;
                }
                (
                    candidate_dest,
                    candidate_part,
                    persisted.expected_sha256,
                    false,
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
                    send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                    return;
                }
            };
            let part = staging_part_path_for(&dest, transfer_id);
            (dest, part, None, false)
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
            send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
            return;
        }

        let wire_rel_path = match to_wire_relative_path(&canonical_root, &final_path) {
            Ok(rel) => rel,
            Err(err) => {
                drop(permit);
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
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
        ) {
            Ok(pair) => pair,
            Err(err) => {
                drop(permit);
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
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
                        send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                        return;
                    }
                };
            let existing_len = open_meta.len();
            if existing_len != resume_offset {
                drop(f);
                let reason = format!(
                    "续传偏移与现有 .part 长度不一致: 请求 {resume_offset}, 实际 {existing_len}"
                );
                // Keep entry in Paused (not terminal Failed) because a valid resumable `.lp.part`
                // exists on disk and we are reporting `existing_len` for immediate offset retry.
                self.manager.rollback_failed_reservation(
                    transfer_id,
                    Some(&final_path),
                    Some(&part_path),
                    true,
                    reason.clone(),
                );
                drop(permit);
                send_accept_rejected(tx, transfer_id, existing_len, None, reason).await;
                return;
            }
            let h = match compute_prefix_sha256_from_handle(&mut f, resume_offset).await {
                Ok(h) => h,
                Err(err) => {
                    drop(f);
                    self.manager.rollback_failed_reservation(
                        transfer_id,
                        Some(&final_path),
                        Some(&part_path),
                        is_in_memory_resume,
                        err.to_string(),
                    );
                    drop(permit);
                    send_accept_rejected(tx, transfer_id, existing_len, None, err.to_string())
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
                        send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                        return;
                    }
                };
            (f, Sha256::new())
        };

        // Persist owner-bound staging metadata sidecar so restart resume enforces owner & metadata.
        let meta_path = staging_meta_path_for(&part_path);
        if let Err(err) = write_meta_json_confined(
            &canonical_root,
            &meta_path,
            &PersistedStagingMeta {
                transfer_id,
                owner_spki_sha256: caller_owner.owner_spki_sha256.clone(),
                session_id: caller_owner.session_id,
                direction: TransferDirection::Upload,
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
                cleanup_part_file(&part_path).await;
            }
            self.manager.rollback_failed_reservation(
                transfer_id,
                Some(&final_path),
                Some(&part_path),
                is_in_memory_resume,
                err.to_string(),
            );
            drop(permit);
            send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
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
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
        };

        let normalized_remote_dir = match normalize_relative_wire_path(&remote_dir) {
            Ok(dir) => dir,
            Err(err) => {
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
        };

        // Check ownership / duplicate / resume validity BEFORE acquiring permit or opening file.
        let resume_check: Result<bool, String> = {
            let guard = self.manager.state.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = guard.entries.get(&transfer_id) {
                if let Some(ref existing_owner) = existing.owner {
                    if existing_owner != &caller_owner {
                        Err(format!(
                            "权限不足：下载任务 {transfer_id} 归属于其他会话或对等端"
                        ))
                    } else if existing.item.direction != TransferDirection::Download {
                        Err(format!("传输任务 {transfer_id} 方向不匹配"))
                    } else {
                        match existing.item.state {
                            TransferState::Paused => {
                                if existing.original_file_name != clean_name
                                    || existing.original_remote_dir != normalized_remote_dir
                                {
                                    Err("下载续传目标与原始任务不一致".to_string())
                                } else {
                                    Ok(true)
                                }
                            }
                            TransferState::Pending => Ok(false),
                            other => Err(format!(
                                "下载任务 {transfer_id} 当前状态 {other:?} 不允许重复启动"
                            )),
                        }
                    }
                } else if existing.item.direction != TransferDirection::Download {
                    Err(format!("传输任务 {transfer_id} 方向不匹配"))
                } else {
                    match existing.item.state {
                        TransferState::Paused => {
                            if existing.original_file_name != clean_name
                                || existing.original_remote_dir != normalized_remote_dir
                            {
                                Err("下载续传目标与原始任务不一致".to_string())
                            } else {
                                Ok(true)
                            }
                        }
                        TransferState::Pending => Ok(false),
                        other => Err(format!(
                            "下载任务 {transfer_id} 当前状态 {other:?} 不允许重复启动"
                        )),
                    }
                }
            } else {
                Ok(false)
            }
        };
        let is_in_memory_resume = match resume_check {
            Ok(v) => v,
            Err(reason) => {
                send_accept_rejected(tx, transfer_id, 0, None, reason).await;
                return;
            }
        };

        let rel_path = if normalized_remote_dir.is_empty() {
            clean_name.clone()
        } else {
            format!("{normalized_remote_dir}/{clean_name}")
        };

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
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
        };

        // Acquire concurrency permit BEFORE opening file handle!
        let permit = match self.manager.try_acquire_concurrency_permit() {
            Ok(p) => p,
            Err(err) => {
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
        };

        // C09: Open target file ONCE with no-follow + post-open handle verification and pass
        // that exact verified `File` handle straight to `run_download_task` (zero TOCTOU!).
        let (mut file, meta) =
            match open_confined_file(&canonical_root, &resolved_file, true, false, false) {
                Ok(pair) => pair,
                Err(err) => {
                    drop(permit);
                    send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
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
                    send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                    return;
                }
            }
        } else {
            Sha256::new()
        };

        let wire_rel_path = match to_wire_relative_path(&canonical_root, &resolved_file) {
            Ok(rel) => rel,
            Err(err) => {
                drop(file);
                drop(permit);
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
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
        ) {
            Ok(pair) => pair,
            Err(err) => {
                drop(file);
                drop(permit);
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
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
                        message: err.to_string(),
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

        if upload.owner != caller_owner {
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
            cleanup_part_file(&failed.part_path).await;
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
            cleanup_part_file(&completed_upload.part_path).await;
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

        if let Err(err) = commit_staging_file_confined(
            &completed_upload.canonical_root,
            &completed_upload.part_path,
            &completed_upload.final_path,
            completed_upload.conflict_policy == ConflictPolicy::Overwrite,
        )
        .await
        {
            cleanup_part_file(&completed_upload.part_path).await;
            drop(completed_upload.permit.take());
            let msg = format!("原子 rename 落盘失败: {err}");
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

        // Remove resume metadata sidecar cleanly now that final file is atomically committed.
        let meta_path = staging_meta_path_for(&completed_upload.part_path);
        cleanup_single_file_no_follow(&meta_path).await;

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

        if upload.owner != caller_owner {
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
                    cleanup_part_file(&u.part_path).await;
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
                cleanup_part_file(&u.part_path).await;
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
                cleanup_part_file(&u.part_path).await;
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
                        cleanup_part_file(&u.part_path).await;
                    }
                    let msg = format!("写入 .part 临时文件失败: {err}");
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
                cleanup_part_file(&completed_upload.part_path).await;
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
                    cleanup_part_file(&completed_upload.part_path).await;
                    let msg = format!("刷盘 .part 文件失败: {err}");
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
                    cleanup_part_file(&completed_upload.part_path).await;
                    let msg = format!("同步 .part 文件到磁盘失败: {err}");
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
                        cleanup_part_file(&completed_upload.part_path).await;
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
                        cleanup_part_file(&completed_upload.part_path).await;
                        self.manager.mark_terminal_error(
                            transfer_id,
                            TransferState::Failed,
                            Some(err.to_string()),
                        );
                        let _ = tx
                            .send(BusFrame::Transfer(TransferMessage::Error {
                                transfer_id,
                                message: err.to_string(),
                            }))
                            .await;
                        return Ok(());
                    }
                }
                // Explicitly drop handle BEFORE atomic rename (mandatory on Windows!).
                drop(file);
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
            if upload.owner != caller_owner {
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
                    let _ = tx
                        .send(BusFrame::Transfer(TransferMessage::Error {
                            transfer_id,
                            message: format!("暂停刷盘 .part 失败: {err}"),
                        }))
                        .await;
                } else if let Err(err) = file.sync_all().await {
                    let _ = tx
                        .send(BusFrame::Transfer(TransferMessage::Error {
                            transfer_id,
                            message: format!("暂停 sync_all .part 失败: {err}"),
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
            if dl.owner != caller_owner {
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
                        message: err.to_string(),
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

        if let Some(upload) = uploads.get_mut(&transfer_id) {
            if upload.owner != caller_owner {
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
                                message: err.to_string(),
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
                            message: err.to_string(),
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
                            message: err.to_string(),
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
            if dl.owner != caller_owner {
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
                        message: err.to_string(),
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
            if upload.owner != caller_owner {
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
            cleanup_part_file(&upload.part_path).await;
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
            if dl.owner != caller_owner {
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
                        message: err.to_string(),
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
                Some(TransferControl::Cancelled(_)) => to_cancel.push(id),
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
                cleanup_part_file(&upload.part_path).await;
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
                cleanup_part_file(&upload.part_path).await;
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
                        direction: TransferDirection::Upload,
                        file_name: upload.file_name.clone(),
                        remote_dir: upload.remote_dir.clone(),
                        wire_rel_path: upload.wire_rel_path.clone(),
                        total_bytes: upload.total_bytes,
                        conflict_policy: upload.conflict_policy,
                        expected_sha256: upload.expected_sha256.clone(),
                    },
                );
                self.manager
                    .release_claimed_paths(Some(&upload.final_path), Some(&upload.part_path));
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
                                                    message: err.to_string(),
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
                                            manager.mark_terminal_error(
                                                transfer_id,
                                                TransferState::Failed,
                                                Some(err.to_string()),
                                            );
                                            let _ = tx
                                                .send(BusFrame::Transfer(TransferMessage::Error {
                                                    transfer_id,
                                                    message: err.to_string(),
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
                                    message: err.to_string(),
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
                let msg = format!("读取下载文件失败: {err}");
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

async fn send_accept_rejected(
    tx: &mpsc::Sender<BusFrame>,
    transfer_id: Uuid,
    resume_offset: u64,
    resolved_path: Option<String>,
    reason: String,
) {
    let _ = tx
        .send(BusFrame::Transfer(TransferMessage::Accept {
            transfer_id,
            accepted: false,
            resume_offset,
            resolved_path,
            reason: Some(reason),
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
}
