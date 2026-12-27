use std::collections::{HashMap, HashSet};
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
}

impl Default for TransferConfig {
    fn default() -> Self {
        Self {
            root_dir: default_ordinary_user_root(),
            rate_limit_bytes_per_sec: DEFAULT_RATE_LIMIT_BYTES_PER_SEC,
            burst_bytes: DEFAULT_BURST_BYTES,
            chunk_size_bytes: DEFAULT_CHUNK_SIZE_BYTES,
            max_concurrent_transfers: DEFAULT_MAX_CONCURRENT_TRANSFERS,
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

    fn normalized(mut self) -> Self {
        self.rate_limit_bytes_per_sec = self.rate_limit_bytes_per_sec.max(1);
        self.burst_bytes = self.burst_bytes.max(1);
        self.chunk_size_bytes = self.chunk_size_bytes.clamp(1024, MAX_INCOMING_CHUNK_BYTES);
        self.max_concurrent_transfers = self.max_concurrent_transfers.max(1);
        self
    }
}

fn default_ordinary_user_root() -> PathBuf {
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    std::env::current_dir().unwrap_or_else(|_| std::env::temp_dir().join("linkpulse-transfer"))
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

/// Resolves `rel_path` strictly inside ordinary-user `root_dir`.
///
/// Enforces:
/// - No `..` components, no absolute/UNC/device paths, no Windows drive/ADS `:` injection, no NUL;
/// - Segment-by-segment canonicalization verifying every existing component (including symlinks
///   and Windows NTFS junctions) resolves inside `canonicalize(root_dir)`;
/// - Dangling symlinks are rejected fail-closed so writes can never escape `root_dir`.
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
                if meta.file_type().is_symlink() {
                    let resolved = std::fs::canonicalize(&candidate).map_err(|_| {
                        FoundationError::InvalidInput(format!(
                            "符号链接无效或悬空，已拒绝访问: {rel_path}"
                        ))
                    })?;
                    if !resolved.starts_with(&canonical_root) {
                        return Err(FoundationError::InvalidInput(format!(
                            "检测到符号链接越界逃逸 root_dir: {rel_path}"
                        )));
                    }
                    current = resolved;
                } else {
                    // Canonicalize regular entries as well to catch Windows NTFS junctions /
                    // mount points whose `is_symlink()` may be false on some platforms.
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

/// Returns the `.part` temporary staging file path co-located in the same directory as `dest_path`.
pub fn part_path_for(dest_path: &Path) -> PathBuf {
    let mut os = dest_path.as_os_str().to_os_string();
    os.push(".part");
    PathBuf::from(os)
}

fn ensure_not_symlink(path: &Path) -> Result<(), FoundationError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(FoundationError::InvalidInput(format!(
                    "拒绝操作符号链接目标: {}",
                    path.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(FoundationError::Io(err.to_string())),
    }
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

async fn compute_prefix_sha256(path: &Path, prefix_len: u64) -> Result<Sha256, FoundationError> {
    let mut file = tokio::fs::File::open(path).await?;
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

/// Zeroes/truncates and removes a `.part` temporary file without following symlinks.
async fn cleanup_part_file(part_path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(part_path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return;
    }
    if let Ok(file) = tokio::fs::OpenOptions::new()
        .write(true)
        .open(part_path)
        .await
    {
        let _ = file.set_len(0).await;
        drop(file);
    }
    let _ = tokio::fs::remove_file(part_path).await;
}

fn cleanup_part_file_sync(part_path: &Path) {
    let Ok(meta) = std::fs::symlink_metadata(part_path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return;
    }
    if let Ok(file) = std::fs::OpenOptions::new().write(true).open(part_path) {
        let _ = file.set_len(0);
        drop(file);
    }
    let _ = std::fs::remove_file(part_path);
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
    policy: ConflictPolicy,
    claimed_paths: &HashSet<PathBuf>,
) -> Result<ConflictOutcome, FoundationError> {
    let initial = safe_dir.join(file_name);
    let initial_part = part_path_for(&initial);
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
                if meta.file_type().is_symlink() {
                    return Err(FoundationError::InvalidInput(format!(
                        "拒绝覆盖符号链接目标: {file_name}"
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
                let candidate_part = part_path_for(&candidate);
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

/// Safely lists entries in `rel_path` under `root_dir`, skipping any symlink/reparse point whose
/// canonical target escapes `root_dir`.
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
    let meta = tokio::fs::metadata(&resolved_dir).await.map_err(|err| {
        FoundationError::InvalidInput(format!("目录不存在或不可访问 ({rel_path}): {err}"))
    })?;
    if !meta.is_dir() {
        return Err(FoundationError::InvalidInput(format!(
            "目标路径不是目录: {rel_path}"
        )));
    }

    let wire_dir = to_wire_relative_path(&canonical_root, &resolved_dir)?;
    let mut reader = tokio::fs::read_dir(&resolved_dir).await?;
    let mut entries = Vec::new();

    while let Some(entry) = reader.next_entry().await? {
        let entry_path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        // Verify canonical path remains strictly inside `canonical_root` (filters escaping or
        // dangling symlinks/junctions so directory listing never leaks outside metadata).
        let Ok(canonical_entry) = std::fs::canonicalize(&entry_path) else {
            continue;
        };
        if !canonical_entry.starts_with(&canonical_root) {
            continue;
        }
        let Ok(entry_meta) = tokio::fs::metadata(&canonical_entry).await else {
            continue;
        };
        let is_dir = entry_meta.is_dir();
        let size_bytes = if is_dir { 0 } else { entry_meta.len() };
        let modified_at = entry_meta.modified().ok().map(DateTime::<Utc>::from);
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
            if matches!(state, TransferControl::Paused | TransferControl::Cancelled(_)) {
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

#[derive(Debug)]
struct ManagedEntry {
    item: TransferItem,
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

    /// Optionally binds an expected SHA-256 digest to a queued transfer; if set, final rename is
    /// refused and `.part` is cleaned up whenever the streamed SHA-256 does not match.
    pub fn set_expected_sha256(
        &self,
        transfer_id: Uuid,
        expected_sha256: impl Into<String>,
    ) -> Result<(), FoundationError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entries.get_mut(&transfer_id).ok_or_else(|| {
            FoundationError::InvalidInput(format!("未找到传输任务: {transfer_id}"))
        })?;
        entry.expected_sha256 = Some(expected_sha256.into().trim().to_ascii_lowercase());
        Ok(())
    }

    /// Pauses a pending or active transfer and notifies any active worker stream.
    pub fn pause(&self, transfer_id: Uuid) -> Result<TransferItem, FoundationError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entries.get_mut(&transfer_id).ok_or_else(|| {
            FoundationError::InvalidInput(format!("未找到传输任务: {transfer_id}"))
        })?;
        match entry.item.state {
            TransferState::Pending | TransferState::Active | TransferState::Paused => {
                entry.item.state = TransferState::Paused;
                let _ = entry.control_tx.send(TransferControl::Paused);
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
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entries.get_mut(&transfer_id).ok_or_else(|| {
            FoundationError::InvalidInput(format!("未找到传输任务: {transfer_id}"))
        })?;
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
                let _ = entry.control_tx.send(TransferControl::ResumeAt(offset));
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

    /// Cancels a non-completed transfer, signals any running stream, and removes any idle `.part`
    /// temporary file.
    pub fn cancel(
        &self,
        transfer_id: Uuid,
        reason: Option<String>,
    ) -> Result<TransferItem, FoundationError> {
        let (item, part_to_clean) = {
            let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let (item, final_path, part_path) = {
                let entry = guard.entries.get_mut(&transfer_id).ok_or_else(|| {
                    FoundationError::InvalidInput(format!("未找到传输任务: {transfer_id}"))
                })?;
                if entry.item.state == TransferState::Completed {
                    return Err(FoundationError::InvalidInput(
                        "已完成的传输任务无法取消".to_string(),
                    ));
                }
                entry.item.state = TransferState::Cancelled;
                entry.item.error = reason.clone();
                let _ = entry.control_tx.send(TransferControl::Cancelled(reason));
                (
                    entry.item.clone(),
                    entry.final_path.clone(),
                    entry.part_path.clone(),
                )
            };
            if let Some(ref p) = final_path {
                guard.claimed_paths.remove(p);
            }
            if let Some(ref p) = part_path {
                guard.claimed_paths.remove(p);
            }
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
        let _ = self.control_version_tx.send(next);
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

    fn upsert_transfer_entry(
        &self,
        item: TransferItem,
        final_path: Option<PathBuf>,
        part_path: Option<PathBuf>,
    ) -> watch::Receiver<TransferControl> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref p) = final_path {
            guard.claimed_paths.insert(p.clone());
        }
        if let Some(ref p) = part_path {
            guard.claimed_paths.insert(p.clone());
        }
        let id = item.transfer_id;
        if let Some(existing) = guard.entries.get_mut(&id) {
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
            if final_path.is_some() {
                existing.final_path = final_path;
            }
            if part_path.is_some() {
                existing.part_path = part_path;
            }
            let _ = existing.control_tx.send(TransferControl::Active);
            existing.control_tx.subscribe()
        } else {
            let (control_tx, control_rx) = watch::channel(TransferControl::Active);
            guard.order.push(id);
            guard.entries.insert(
                id,
                ManagedEntry {
                    item,
                    final_path,
                    part_path,
                    expected_sha256: None,
                    control_tx,
                },
            );
            control_rx
        }
    }

    fn record_rejected_start(
        &self,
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
            existing.item.state = state;
            existing.item.error = Some(reason);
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
                    file_name,
                    local_path: String::new(),
                    remote_path,
                    total_bytes,
                    transferred_bytes: 0,
                    sha256: None,
                    state,
                    conflict_policy,
                    error: Some(reason),
                },
                final_path: None,
                part_path: None,
                expected_sha256: None,
                control_tx,
            },
        );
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
        let paths = guard
            .entries
            .get(&transfer_id)
            .map(|e| (e.final_path.clone(), e.part_path.clone()));
        if let Some(entry) = guard.entries.get_mut(&transfer_id) {
            entry.item.transferred_bytes = total_bytes;
            entry.item.total_bytes = total_bytes;
            entry.item.sha256 = Some(sha256);
            entry.item.remote_path = saved_wire_path;
            entry.item.state = TransferState::Completed;
            entry.item.error = None;
        }
        if let Some((final_path, part_path)) = paths {
            if let Some(p) = final_path {
                guard.claimed_paths.remove(&p);
            }
            if let Some(p) = part_path {
                guard.claimed_paths.remove(&p);
            }
        }
    }

    fn mark_terminal_error(
        &self,
        transfer_id: Uuid,
        state: TransferState,
        reason: Option<String>,
    ) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let paths = guard
            .entries
            .get(&transfer_id)
            .map(|e| (e.final_path.clone(), e.part_path.clone()));
        if let Some(entry) = guard.entries.get_mut(&transfer_id) {
            entry.item.state = state;
            entry.item.error = reason;
        }
        if let Some((final_path, part_path)) = paths {
            if let Some(p) = final_path {
                guard.claimed_paths.remove(&p);
            }
            if let Some(p) = part_path {
                guard.claimed_paths.remove(&p);
            }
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

    fn lookup_existing_paths(&self, transfer_id: Uuid) -> Option<(PathBuf, PathBuf)> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.entries.get(&transfer_id)?;
        Some((entry.final_path.clone()?, entry.part_path.clone()?))
    }

    fn lookup_expected_sha256(&self, transfer_id: Uuid) -> Option<String> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .entries
            .get(&transfer_id)
            .and_then(|e| e.expected_sha256.clone())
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
    /// tracking state in this [`TransferManager`], enforcing [`TokenBucketLimiter`], and verifying
    /// end-to-end SHA-256 against the host's [`TransferMessage::Complete`] digest.
    pub async fn upload_file(
        &self,
        stream: &mut BusStream,
        req: TransferRequest,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<TransferItem, FoundationError> {
        if req.direction != TransferDirection::Upload {
            return Err(FoundationError::InvalidInput(
                "upload_file 仅接受 TransferDirection::Upload 请求".to_string(),
            ));
        }
        let item = self.enqueue(req.clone()).await?;
        let local_path = PathBuf::from(&req.local_path);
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

        stream
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: req.transfer_id,
                direction: TransferDirection::Upload,
                source_kind: req.source_kind,
                file_name: item.file_name.clone(),
                remote_dir: req.remote_dir.clone(),
                total_bytes,
                resume_offset: 0,
                conflict_policy: req.conflict_policy,
            }))
            .await?;

        let accept_frame = tokio::select! {
            biased;
            _ = wait_watch_true(cancel_rx) => {
                self.mark_terminal_error(req.transfer_id, TransferState::Cancelled, Some("上传已取消".to_string()));
                return Err(FoundationError::Revoked("会话已撤销，中止上传".to_string()));
            }
            frame = stream.recv() => frame,
        };
        let (resume_offset, resolved_path) = match accept_frame {
            Some(BusFrame::Transfer(TransferMessage::Accept {
                transfer_id,
                accepted,
                resume_offset,
                resolved_path,
                reason,
            })) if transfer_id == req.transfer_id => {
                if !accepted {
                    let msg = reason.unwrap_or_else(|| "对端拒绝接收文件".to_string());
                    self.mark_terminal_error(
                        req.transfer_id,
                        TransferState::Cancelled,
                        Some(msg.clone()),
                    );
                    if msg.contains("权限") {
                        return Err(FoundationError::Unauthorized(msg));
                    }
                    return Err(FoundationError::InvalidInput(msg));
                }
                (resume_offset, resolved_path.unwrap_or(item.remote_path))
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
        };

        let mut file = tokio::fs::File::open(&local_path).await?;
        let mut hasher = if resume_offset > 0 {
            let h = compute_prefix_sha256(&local_path, resume_offset).await?;
            file.seek(SeekFrom::Start(resume_offset)).await?;
            h
        } else {
            Sha256::new()
        };

        self.update_progress(req.transfer_id, resume_offset, TransferState::Active);

        let mut offset = resume_offset;
        let mut buf = vec![0u8; self.config.chunk_size_bytes];
        if total_bytes == 0 {
            stream
                .send(BusFrame::Transfer(TransferMessage::Chunk {
                    transfer_id: req.transfer_id,
                    offset: 0,
                    data_b64: String::new(),
                    eof: true,
                }))
                .await?;
        } else {
            while offset < total_bytes {
                if *cancel_rx.borrow() {
                    let _ = stream
                        .send(BusFrame::Transfer(TransferMessage::Cancel {
                            transfer_id: req.transfer_id,
                            reason: Some("客户端取消上传".to_string()),
                        }))
                        .await;
                    self.mark_terminal_error(
                        req.transfer_id,
                        TransferState::Cancelled,
                        Some("客户端取消上传".to_string()),
                    );
                    return Err(FoundationError::Revoked("会话已撤销，中止上传".to_string()));
                }
                let n = file.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if self
                    .pacer
                    .acquire(n as u64, cancel_rx, None)
                    .await
                    .is_err()
                {
                    let _ = stream
                        .send(BusFrame::Transfer(TransferMessage::Cancel {
                            transfer_id: req.transfer_id,
                            reason: Some("限速等待中取消上传".to_string()),
                        }))
                        .await;
                    self.mark_terminal_error(
                        req.transfer_id,
                        TransferState::Cancelled,
                        Some("上传已取消".to_string()),
                    );
                    return Err(FoundationError::Revoked("会话已撤销，中止上传".to_string()));
                }
                hasher.update(&buf[..n]);
                let next_offset = offset + n as u64;
                let eof = next_offset >= total_bytes;
                let data_b64 = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
                stream
                    .send(BusFrame::Transfer(TransferMessage::Chunk {
                        transfer_id: req.transfer_id,
                        offset,
                        data_b64,
                        eof,
                    }))
                    .await?;
                offset = next_offset;
                self.update_progress(req.transfer_id, offset, TransferState::Active);
                tokio::task::yield_now().await;
            }
        }

        let local_sha256 = encode_hex(&hasher.finalize());
        loop {
            let next_frame = tokio::select! {
                biased;
                _ = wait_watch_true(cancel_rx) => {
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
    /// into a `.part` staging file inside this manager's `root_dir`, computes streaming SHA-256,
    /// verifies against the host's [`TransferMessage::Complete`] digest, and atomically renames
    /// to the conflict-resolved local path (cleaning up `.part` on any error or cancellation).
    pub async fn download_file(
        &self,
        stream: &mut BusStream,
        req: TransferRequest,
        remote_file_name: &str,
        cancel_rx: &mut watch::Receiver<bool>,
    ) -> Result<TransferItem, FoundationError> {
        if req.direction != TransferDirection::Download {
            return Err(FoundationError::InvalidInput(
                "download_file 仅接受 TransferDirection::Download 请求".to_string(),
            ));
        }
        let clean_remote_name = validate_file_name(remote_file_name)?;
        let _ = self.enqueue(req.clone()).await?;

        // Resolve local destination safely inside this manager's root_dir (treating `req.local_path`
        // as a relative target path inside `self.config.root_dir`).
        let dest_rel = normalize_relative_wire_path(&req.local_path)?;
        let dest_resolved = resolve_safe_path(&self.config.root_dir, &dest_rel)?;
        let parent_dir = dest_resolved.parent().ok_or_else(|| {
            FoundationError::InvalidInput("本地保存路径缺少有效父目录".to_string())
        })?;
        tokio::fs::create_dir_all(parent_dir).await?;
        let dest_file_name = dest_resolved
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| FoundationError::InvalidInput("本地保存文件名无效".to_string()))?
            .to_string();

        let final_path = {
            let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match resolve_conflict_destination(
                parent_dir,
                &dest_file_name,
                req.conflict_policy,
                &guard.claimed_paths,
            )? {
                ConflictOutcome::UsePath(p) => p,
                ConflictOutcome::Skip(_) => {
                    drop(guard);
                    let msg = "本地目标文件已存在，按 Skip 策略跳过下载".to_string();
                    self.mark_terminal_error(
                        req.transfer_id,
                        TransferState::Cancelled,
                        Some(msg.clone()),
                    );
                    return Err(FoundationError::InvalidInput(msg));
                }
            }
        };
        let part_path = part_path_for(&final_path);
        ensure_not_symlink(&part_path)?;

        stream
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: req.transfer_id,
                direction: TransferDirection::Download,
                source_kind: req.source_kind,
                file_name: clean_remote_name,
                remote_dir: req.remote_dir.clone(),
                total_bytes: 0,
                resume_offset: 0,
                conflict_policy: req.conflict_policy,
            }))
            .await?;

        let accept_frame = tokio::select! {
            biased;
            _ = wait_watch_true(cancel_rx) => {
                self.mark_terminal_error(req.transfer_id, TransferState::Cancelled, Some("下载已取消".to_string()));
                return Err(FoundationError::Revoked("会话已撤销，中止下载".to_string()));
            }
            frame = stream.recv() => frame,
        };
        let remote_resolved = match accept_frame {
            Some(BusFrame::Transfer(TransferMessage::Accept {
                transfer_id,
                accepted,
                resolved_path,
                reason,
                ..
            })) if transfer_id == req.transfer_id => {
                if !accepted {
                    let msg = reason.unwrap_or_else(|| "对端拒绝下载请求".to_string());
                    self.mark_terminal_error(
                        req.transfer_id,
                        TransferState::Cancelled,
                        Some(msg.clone()),
                    );
                    if msg.contains("权限") {
                        return Err(FoundationError::Unauthorized(msg));
                    }
                    return Err(FoundationError::InvalidInput(msg));
                }
                resolved_path.unwrap_or_default()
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
                    Some("未收到有效的下载 Accept 响应".to_string()),
                );
                return Err(FoundationError::Transport("文件传输流已关闭".to_string()));
            }
        };

        let mut part_file = Some(
            tokio::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&part_path)
                .await?,
        );
        let mut hasher = Sha256::new();
        let mut received_bytes = 0u64;
        self.update_progress(req.transfer_id, 0, TransferState::Active);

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
                        let _ = f.sync_data().await;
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
                    ensure_not_symlink(&part_path)?;
                    tokio::fs::rename(&part_path, &final_path).await?;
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
                FoundationError::InvalidInput(format!("无法从 local_path 提取有效文件名: {local_trimmed}"))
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
            file_name,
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
        let (control_tx, _) = watch::channel(TransferControl::Active);
        guard.order.push(req.transfer_id);
        guard.entries.insert(
            req.transfer_id,
            ManagedEntry {
                item: item.clone(),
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
    final_path: PathBuf,
    part_path: PathBuf,
    wire_rel_path: String,
    total_bytes: u64,
    transferred_bytes: u64,
    paused: bool,
    file: Option<tokio::fs::File>,
    hasher: Option<Sha256>,
    permit: Option<OwnedSemaphorePermit>,
}

struct ActiveDownloadTask {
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

    async fn handle_list_dir(&self, tx: &mpsc::Sender<BusFrame>, path: String) {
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
        // Strictly enforce separate `file_upload` permission bit.
        if !ctx.effective_permissions.tools.file_upload {
            let reason = "权限不足：当前会话未授予 file_upload 文件上传权限".to_string();
            self.manager.record_rejected_start(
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

        let safe_dir = match resolve_safe_path(root_dir, &remote_dir) {
            Ok(dir) => dir,
            Err(err) => {
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
        };

        if let Err(err) = tokio::fs::create_dir_all(&safe_dir).await {
            send_accept_rejected(
                tx,
                transfer_id,
                0,
                None,
                format!("创建目标目录失败: {err}"),
            )
            .await;
            return;
        }
        // Re-verify canonicalized directory stays strictly inside `canonical_root`.
        let canonical_dir = match std::fs::canonicalize(&safe_dir) {
            Ok(d) if d.starts_with(&canonical_root) => d,
            _ => {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    "目标目录规范化后越界 root_dir".to_string(),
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

        let (final_path, part_path, file, hasher) = if resume_offset > 0 {
            let (dest, part) = if let Some((existing_final, existing_part)) =
                self.manager.lookup_existing_paths(transfer_id)
            {
                (existing_final, existing_part)
            } else {
                let candidate_rel = if remote_dir.trim().is_empty() {
                    clean_name.clone()
                } else {
                    format!("{}/{clean_name}", remote_dir.trim())
                };
                let resolved_dest = match resolve_safe_path(root_dir, &candidate_rel) {
                    Ok(p) => p,
                    Err(err) => {
                        send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                        return;
                    }
                };
                let part = part_path_for(&resolved_dest);
                (resolved_dest, part)
            };

            if !dest.starts_with(&canonical_root) || !part.starts_with(&canonical_root) {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    "续传目标路径越界 root_dir".to_string(),
                )
                .await;
                return;
            }
            if let Err(err) = ensure_not_symlink(&part) {
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
            let already_claimed = {
                let guard = self.manager.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.claimed_paths.contains(&part) || guard.claimed_paths.contains(&dest)
            };
            if already_claimed {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    "目标 .part 文件正被其他活动传输占用".to_string(),
                )
                .await;
                return;
            }

            let part_meta = match std::fs::symlink_metadata(&part) {
                Ok(m) if m.is_file() => m,
                _ => {
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        "未找到可续传的 .part 临时文件".to_string(),
                    )
                    .await;
                    return;
                }
            };
            let existing_len = part_meta.len();
            if existing_len != resume_offset {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    existing_len,
                    None,
                    format!(
                        "续传偏移与现有 .part 长度不一致: 请求 {resume_offset}, 实际 {existing_len}"
                    ),
                )
                .await;
                return;
            }

            let hasher = match compute_prefix_sha256(&part, resume_offset).await {
                Ok(h) => h,
                Err(err) => {
                    send_accept_rejected(tx, transfer_id, existing_len, None, err.to_string())
                        .await;
                    return;
                }
            };
            let mut file = match tokio::fs::OpenOptions::new().write(true).open(&part).await {
                Ok(f) => f,
                Err(err) => {
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        existing_len,
                        None,
                        format!("打开 .part 续传句柄失败: {err}"),
                    )
                    .await;
                    return;
                }
            };
            if let Err(err) = file.seek(SeekFrom::Start(resume_offset)).await {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    existing_len,
                    None,
                    format!("定位 .part 续传偏移失败: {err}"),
                )
                .await;
                return;
            }
            (dest, part, file, hasher)
        } else {
            let outcome = {
                let guard = self.manager.state.lock().unwrap_or_else(|e| e.into_inner());
                resolve_conflict_destination(
                    &canonical_dir,
                    &clean_name,
                    conflict_policy,
                    &guard.claimed_paths,
                )
            };
            let dest = match outcome {
                Ok(ConflictOutcome::UsePath(p)) => p,
                Ok(ConflictOutcome::Skip(existing)) => {
                    let wire_rel = to_wire_relative_path(&canonical_root, &existing).ok();
                    let reason = "目标文件已存在，按 Skip 策略跳过".to_string();
                    self.manager.record_rejected_start(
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
                    send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                    return;
                }
            };

            // Verify final destination is not a symlink escaping root.
            if let Err(err) = ensure_not_symlink(&dest) {
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
            let part = part_path_for(&dest);
            if let Err(err) = ensure_not_symlink(&part) {
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
            let already_claimed = {
                let guard = self.manager.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.claimed_paths.contains(&part) || guard.claimed_paths.contains(&dest)
            };
            if already_claimed {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    "目标 .part 文件正被其他活动传输占用".to_string(),
                )
                .await;
                return;
            }

            let file = match tokio::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&part)
                .await
            {
                Ok(f) => f,
                Err(err) => {
                    send_accept_rejected(
                        tx,
                        transfer_id,
                        0,
                        None,
                        format!("创建 .part 临时文件失败: {err}"),
                    )
                    .await;
                    return;
                }
            };
            (dest, part, file, Sha256::new())
        };

        let permit = match self.manager.try_acquire_concurrency_permit() {
            Ok(p) => p,
            Err(err) => {
                drop(file);
                if resume_offset == 0 {
                    cleanup_part_file(&part_path).await;
                }
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
        };

        let wire_rel_path = match to_wire_relative_path(&canonical_root, &final_path) {
            Ok(rel) => rel,
            Err(err) => {
                drop(file);
                if resume_offset == 0 {
                    cleanup_part_file(&part_path).await;
                }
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

        let _ctrl_rx = self.manager.upsert_transfer_entry(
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
            Some(final_path.clone()),
            Some(part_path.clone()),
        );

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
                final_path,
                part_path,
                wire_rel_path: wire_rel_path.clone(),
                total_bytes,
                transferred_bytes: resume_offset,
                paused: false,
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
        // Strictly enforce separate `file_download` permission bit.
        if !ctx.effective_permissions.tools.file_download {
            let reason = "权限不足：当前会话未授予 file_download 文件下载权限".to_string();
            self.manager.record_rejected_start(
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

        let rel_path = if remote_dir.trim().is_empty() {
            clean_name.clone()
        } else {
            format!("{}/{clean_name}", remote_dir.trim())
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

        let meta = match tokio::fs::metadata(&resolved_file).await {
            Ok(m) if m.is_file() => m,
            Ok(_) => {
                send_accept_rejected(
                    tx,
                    transfer_id,
                    0,
                    None,
                    format!("目标路径不是普通文件: {rel_path}"),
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
                    format!("待下载文件不存在或不可读 ({rel_path}): {err}"),
                )
                .await;
                return;
            }
        };

        let total_bytes = meta.len();
        if resume_offset > total_bytes {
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

        let permit = match self.manager.try_acquire_concurrency_permit() {
            Ok(p) => p,
            Err(err) => {
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
        };

        let wire_rel_path = match to_wire_relative_path(&canonical_root, &resolved_file) {
            Ok(rel) => rel,
            Err(err) => {
                drop(permit);
                send_accept_rejected(tx, transfer_id, 0, None, err.to_string()).await;
                return;
            }
        };

        let control_rx = self.manager.upsert_transfer_entry(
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
            Some(resolved_file.clone()),
            None,
        );
        let control_tx = {
            let guard = self.manager.state.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .entries
                .get(&transfer_id)
                .map(|e| e.control_tx.clone())
                .expect("just inserted transfer entry")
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
                resolved_file,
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

        downloads.insert(transfer_id, ActiveDownloadTask { handle, control_tx });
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

        let Some(upload) = uploads.get_mut(&transfer_id) else {
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: format!("未知或未激活的上传任务: {transfer_id}"),
                }))
                .await;
            return Ok(());
        };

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
            let msg = format!(
                "上传写入超出声明文件大小: {next_bytes} > {declared_total}"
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

        // Enforce TokenBucketLimiter on upload ingestion as well so heavy uploads never starve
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
                let _ = file.sync_data().await;
                // Explicitly drop handle BEFORE atomic rename (mandatory on Windows!).
                drop(file);
            }

            let sha256 = completed_upload
                .hasher
                .take()
                .map(|h| encode_hex(&h.finalize()))
                .unwrap_or_default();

            // Verify on-disk `.part` length & optional pre-registered expected SHA-256 before
            // atomically committing the final file.
            let part_len_ok = std::fs::symlink_metadata(&completed_upload.part_path)
                .map(|m| !m.file_type().is_symlink() && m.len() == completed_upload.total_bytes)
                .unwrap_or(false);
            if !part_len_ok {
                cleanup_part_file(&completed_upload.part_path).await;
                let msg = "落盘前校验 .part 长度或文件类型失败，已清理临时文件".to_string();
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

            if let Some(expected) = self.manager.lookup_expected_sha256(transfer_id) {
                if !sha256.eq_ignore_ascii_case(&expected) {
                    cleanup_part_file(&completed_upload.part_path).await;
                    let msg = format!(
                        "流式 SHA-256 校验失败: 预期 {expected}, 实际 {sha256}"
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
            }

            if let Err(err) = ensure_not_symlink(&completed_upload.final_path) {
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

            if let Err(err) =
                tokio::fs::rename(&completed_upload.part_path, &completed_upload.final_path).await
            {
                cleanup_part_file(&completed_upload.part_path).await;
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
                return Ok(());
            }

            self.manager.mark_completed(
                transfer_id,
                completed_upload.total_bytes,
                sha256.clone(),
                completed_upload.wire_rel_path.clone(),
            );
            drop(completed_upload.permit.take());

            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Complete {
                    transfer_id,
                    sha256,
                    saved_path: completed_upload.wire_rel_path,
                }))
                .await;
        }

        Ok(())
    }

    async fn handle_pause(
        &self,
        tx: &mpsc::Sender<BusFrame>,
        uploads: &mut HashMap<Uuid, ActiveUpload>,
        downloads: &mut HashMap<Uuid, ActiveDownloadTask>,
        transfer_id: Uuid,
    ) {
        if let Some(upload) = uploads.get_mut(&transfer_id) {
            if let Some(mut file) = upload.file.take() {
                let _ = file.flush().await;
                drop(file);
            }
            upload.hasher = None;
            upload.paused = true;
            upload.permit.take();
            let _ = self.manager.pause(transfer_id);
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
            let _ = self.manager.pause(transfer_id);
            let _ = dl.control_tx.send(TransferControl::Paused);
            return;
        }

        match self.manager.pause(transfer_id) {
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
        if let Some(upload) = uploads.get_mut(&transfer_id) {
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
            if let Err(err) = ensure_not_symlink(&upload.part_path) {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: err.to_string(),
                    }))
                    .await;
                return;
            }
            let part_len = match std::fs::symlink_metadata(&upload.part_path) {
                Ok(m) if m.is_file() => m.len(),
                _ => {
                    let _ = tx
                        .send(BusFrame::Transfer(TransferMessage::Error {
                            transfer_id,
                            message: "未找到对应的 .part 临时文件，无法续传".to_string(),
                        }))
                        .await;
                    return;
                }
            };
            if part_len != offset {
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

            let hasher = match compute_prefix_sha256(&upload.part_path, offset).await {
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
            let mut file = match tokio::fs::OpenOptions::new()
                .write(true)
                .open(&upload.part_path)
                .await
            {
                Ok(f) => f,
                Err(err) => {
                    let _ = tx
                        .send(BusFrame::Transfer(TransferMessage::Error {
                            transfer_id,
                            message: format!("重新打开 .part 失败: {err}"),
                        }))
                        .await;
                    return;
                }
            };
            if let Err(err) = file.seek(SeekFrom::Start(offset)).await {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: format!("定位 .part 续传偏移失败: {err}"),
                    }))
                    .await;
                return;
            }

            upload.file = Some(file);
            upload.hasher = Some(hasher);
            upload.transferred_bytes = offset;
            upload.paused = false;
            upload.permit = permit;
            let _ = self.manager.resume_at(transfer_id, offset);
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
            if !ctx.effective_permissions.tools.file_download {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: "权限不足：未授予 file_download 权限，无法恢复下载".to_string(),
                    }))
                    .await;
                return;
            }
            if let Err(err) = self.manager.resume_at(transfer_id, offset) {
                let _ = tx
                    .send(BusFrame::Transfer(TransferMessage::Error {
                        transfer_id,
                        message: err.to_string(),
                    }))
                    .await;
                return;
            }
            let _ = dl.control_tx.send(TransferControl::ResumeAt(offset));
            return;
        }

        let _ = tx
            .send(BusFrame::Transfer(TransferMessage::Error {
                transfer_id,
                message: format!("未找到可恢复的活动传输任务: {transfer_id}"),
            }))
            .await;
    }

    async fn handle_cancel(
        &self,
        tx: &mpsc::Sender<BusFrame>,
        uploads: &mut HashMap<Uuid, ActiveUpload>,
        downloads: &mut HashMap<Uuid, ActiveDownloadTask>,
        transfer_id: Uuid,
        reason: Option<String>,
    ) {
        if let Some(mut upload) = uploads.remove(&transfer_id) {
            // Drop open file handle FIRST so Windows removes `.part` cleanly without lock error.
            drop(upload.file.take());
            cleanup_part_file(&upload.part_path).await;
            drop(upload.permit.take());
            let _ = self.manager.cancel(transfer_id, reason);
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

        if let Some(dl) = downloads.remove(&transfer_id) {
            let _ = self.manager.cancel(transfer_id, reason.clone());
            let _ = dl.control_tx.send(TransferControl::Cancelled(reason));
            let _ = dl.handle.await;
            return;
        }

        match self.manager.cancel(transfer_id, reason) {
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
        for (id, dl) in downloads.drain() {
            let reason = if revoked {
                Some("会话已撤销，中止下载".to_string())
            } else {
                Some("传输流已关闭，中止下载".to_string())
            };
            let _ = dl.control_tx.send(TransferControl::Cancelled(reason));
            let _ = dl.handle.await;
            if revoked {
                self.manager.mark_terminal_error(
                    id,
                    TransferState::Cancelled,
                    Some("会话已撤销，中止下载".to_string()),
                );
            }
        }

        // Release all open upload file handles immediately; delete `.part` on revocation,
        // while preserving `.part` on clean EOF for explicitly paused transfers so cross-stream
        // `Start.resume_offset` can resume them.
        for (id, mut upload) in uploads.drain() {
            if let Some(mut file) = upload.file.take() {
                let _ = file.flush().await;
                drop(file);
            }
            drop(upload.permit.take());

            if revoked {
                cleanup_part_file(&upload.part_path).await;
                self.manager.mark_terminal_error(
                    id,
                    TransferState::Cancelled,
                    Some("会话已撤销或断开，已清理未完成上传".to_string()),
                );
            } else {
                self.manager
                    .release_claimed_paths(Some(&upload.final_path), Some(&upload.part_path));
                self.manager.update_progress(
                    id,
                    upload.transferred_bytes,
                    TransferState::Paused,
                );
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
                            self.handle_list_dir(&tx, path).await;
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
                        TransferMessage::Pause { transfer_id } => {
                            self.handle_pause(&tx, &mut uploads, &mut downloads, transfer_id).await;
                        }
                        TransferMessage::Resume { transfer_id, offset } => {
                            self.handle_resume(&ctx, &tx, &mut uploads, &mut downloads, transfer_id, offset).await;
                        }
                        TransferMessage::Cancel { transfer_id, reason } => {
                            self.handle_cancel(&tx, &mut uploads, &mut downloads, transfer_id, reason).await;
                        }
                        TransferMessage::DirListing { .. }
                        | TransferMessage::Accept { .. }
                        | TransferMessage::Progress { .. }
                        | TransferMessage::Complete { .. }
                        | TransferMessage::VerifyUpload { .. }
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
    file_path: PathBuf,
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
    let mut hasher = if offset > 0 {
        match compute_prefix_sha256(&file_path, offset).await {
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
        }
    } else {
        Sha256::new()
    };

    let mut file = match tokio::fs::File::open(&file_path).await {
        Ok(mut f) => {
            if offset > 0 {
                if let Err(err) = f.seek(SeekFrom::Start(offset)).await {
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
            }
            f
        }
        Err(err) => {
            manager.mark_terminal_error(
                transfer_id,
                TransferState::Failed,
                Some(err.to_string()),
            );
            let _ = tx
                .send(BusFrame::Transfer(TransferMessage::Error {
                    transfer_id,
                    message: format!("打开下载文件失败: {err}"),
                }))
                .await;
            return;
        }
    };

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

        // Check current control command (Pause / Cancel / ResumeAt).
        let ctrl_state = control_rx.borrow().clone();
        match ctrl_state {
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

                // Wait until ResumeAt, Cancelled, or session cancel.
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
                                    hasher = match compute_prefix_sha256(&file_path, new_offset).await {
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
                                    if let Err(err) = file.seek(SeekFrom::Start(new_offset)).await {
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
                manager.mark_terminal_error(
                    transfer_id,
                    TransferState::Cancelled,
                    Some("下载发送通道已关闭".to_string()),
                );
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
            TransferControl::Paused | TransferControl::Cancelled(_)
        ) {
            return current;
        }
    }
    while rx.changed().await.is_ok() {
        let next = rx.borrow().clone();
        if matches!(next, TransferControl::Paused | TransferControl::Cancelled(_)) {
            return next;
        }
    }
    TransferControl::Cancelled(Some("控制通道已关闭".to_string()))
}
