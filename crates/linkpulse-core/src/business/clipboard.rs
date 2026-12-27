use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use linkpulse_proto::{
    BusFrame, BusStreamKind, ClipboardFileDescriptor, ClipboardMessage, ConflictPolicy,
    TransferDirection, TransferItem, TransferRequest, TransferSourceKind,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::time::{interval, MissedTickBehavior};
use uuid::Uuid;

use crate::foundation::{BusStream, BusinessContext, BusinessModule, FoundationError};

/// Default upper bound for synchronized clipboard UTF-8 text payloads (1 MiB) to prevent OOM.
pub const DEFAULT_MAX_TEXT_BYTES: usize = 1024 * 1024;

/// Default local clipboard polling interval when `clipboard_read` is enabled.
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// Default maximum number of file descriptors accepted in a single `FileOffer` / `FileRequest`.
pub const DEFAULT_MAX_FILE_DESCRIPTORS: usize = 256;

/// Default destination directory label used when handing clipboard file transfers to `TransferSink`.
pub const DEFAULT_CLIPBOARD_RECEIVE_DIR: &str = "clipboard";

const MAX_RECENT_INBOUND_FRAMES: usize = 64;

/// Computes the canonical lowercase hex SHA-256 digest of a UTF-8 clipboard text payload.
pub fn compute_text_sha256(text: &str) -> String {
    let digest = Sha256::digest(text.as_bytes());
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Testable ordinary-user clipboard backend abstraction.
///
/// Production builds use [`SystemClipboardBackend`] (backed by `arboard`), while headless
/// unit and integration tests inject [`MemoryClipboardBackend`].
pub trait ClipboardBackend: Send + Sync + fmt::Debug {
    /// Reads current UTF-8 text from the clipboard, returning `Ok(None)` if empty or non-text.
    fn read_text(&self) -> Result<Option<String>, FoundationError>;

    /// Writes UTF-8 text onto the clipboard.
    fn write_text(&self, text: &str) -> Result<(), FoundationError>;
}

/// Native ordinary-user system clipboard backend backed by `arboard` on Windows/macOS/Linux.
///
/// The underlying `arboard::Clipboard` handle is initialized lazily on first access and guarded
/// by a `Mutex` so constructing [`ClipboardModule::default()`] never fails in headless
/// environments and Windows clipboard calls never collide across threads.
pub struct SystemClipboardBackend {
    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    inner: Mutex<Option<arboard::Clipboard>>,
}

impl Default for SystemClipboardBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for SystemClipboardBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemClipboardBackend").finish()
    }
}

impl SystemClipboardBackend {
    /// Creates a lazily initialized native system clipboard backend.
    pub fn new() -> Self {
        Self {
            #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
            inner: Mutex::new(None),
        }
    }

    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    fn map_arboard_error(action: &str, err: arboard::Error) -> FoundationError {
        match err {
            arboard::Error::ClipboardNotSupported => {
                FoundationError::Unsupported(format!("当前系统环境不支持剪贴板{action}: {err}"))
            }
            other => FoundationError::Io(format!("系统剪贴板{action}失败: {other}")),
        }
    }
}

impl ClipboardBackend for SystemClipboardBackend {
    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    fn read_text(&self) -> Result<Option<String>, FoundationError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let cb = arboard::Clipboard::new()
                .map_err(|err| Self::map_arboard_error("初始化", err))?;
            *guard = Some(cb);
        }
        let cb = guard
            .as_mut()
            .expect("clipboard handle initialized above");
        match cb.get_text() {
            Ok(text) => {
                if text.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(text))
                }
            }
            Err(arboard::Error::ContentNotAvailable) => Ok(None),
            Err(err) => {
                if matches!(err, arboard::Error::Unknown { .. }) {
                    *guard = None;
                }
                Err(Self::map_arboard_error("读取", err))
            }
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    fn read_text(&self) -> Result<Option<String>, FoundationError> {
        Err(FoundationError::Unsupported(
            "当前目标平台不支持桌面系统剪贴板读取".to_string(),
        ))
    }

    #[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
    fn write_text(&self, text: &str) -> Result<(), FoundationError> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let cb = arboard::Clipboard::new()
                .map_err(|err| Self::map_arboard_error("初始化", err))?;
            *guard = Some(cb);
        }
        let cb = guard
            .as_mut()
            .expect("clipboard handle initialized above");
        if let Err(err) = cb.set_text(text.to_owned()) {
            if matches!(err, arboard::Error::Unknown { .. }) {
                *guard = None;
            }
            return Err(Self::map_arboard_error("写入", err));
        }
        Ok(())
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    fn write_text(&self, _text: &str) -> Result<(), FoundationError> {
        Err(FoundationError::Unsupported(
            "当前目标平台不支持桌面系统剪贴板写入".to_string(),
        ))
    }
}

#[derive(Debug, Default)]
struct MemoryClipboardState {
    text: Option<String>,
    read_count: usize,
    write_count: usize,
}

/// Deterministic in-memory clipboard backend for headless unit and integration tests.
///
/// Tracks backend `read_count` and `write_count` separately from test-side local edits
/// (`set_local_text` / `current_text`) so tests can assert zero reads/writes when disabled
/// or blocked by permissions/anti-loop rules.
#[derive(Debug, Default)]
pub struct MemoryClipboardBackend {
    state: Mutex<MemoryClipboardState>,
}

impl MemoryClipboardBackend {
    /// Creates an empty in-memory clipboard backend.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an in-memory clipboard backend pre-populated with local text.
    pub fn with_text(text: impl Into<String>) -> Self {
        Self {
            state: Mutex::new(MemoryClipboardState {
                text: Some(text.into()),
                read_count: 0,
                write_count: 0,
            }),
        }
    }

    /// Simulates a local user copy (Ctrl+C) without incrementing backend `write_count`.
    pub fn set_local_text(&self, text: impl Into<String>) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.text = Some(text.into());
    }

    /// Simulates clearing the local clipboard without incrementing backend `write_count`.
    pub fn clear_local(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.text = None;
    }

    /// Inspects the current clipboard text without incrementing backend `read_count`.
    pub fn current_text(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .text
            .clone()
    }

    /// Returns how many times [`ClipboardBackend::read_text`] was called.
    pub fn read_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .read_count
    }

    /// Returns how many times [`ClipboardBackend::write_text`] was called.
    pub fn write_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .write_count
    }

    /// Resets read/write operation counters to zero.
    pub fn reset_counters(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.read_count = 0;
        guard.write_count = 0;
    }
}

impl ClipboardBackend for MemoryClipboardBackend {
    fn read_text(&self) -> Result<Option<String>, FoundationError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.read_count += 1;
        Ok(guard.text.clone())
    }

    fn write_text(&self, text: &str) -> Result<(), FoundationError> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.write_count += 1;
        guard.text = Some(text.to_string());
        Ok(())
    }
}

/// Configuration for [`ClipboardModule`].
#[derive(Debug, Clone)]
pub struct ClipboardConfig {
    /// Device identifier stamped onto outbound `TextUpdate` and `FileOffer` frames.
    pub local_device_id: String,
    /// Hard UTF-8 byte cap for synchronized text (default: 1 MiB).
    pub max_text_bytes: usize,
    /// Polling cadence for reading local clipboard changes when `clipboard_read` is granted.
    pub poll_interval: Duration,
    /// Maximum number of descriptors allowed in a single file offer or file request.
    pub max_file_descriptors: usize,
    /// Default target directory passed in [`TransferRequest::remote_dir`] for clipboard files.
    pub clipboard_receive_dir: String,
    /// Initial state of the runtime pause/resume switch (`AtomicBool`).
    pub initial_enabled: bool,
}

impl Default for ClipboardConfig {
    fn default() -> Self {
        Self {
            local_device_id: default_local_device_id(),
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            poll_interval: DEFAULT_POLL_INTERVAL,
            max_file_descriptors: DEFAULT_MAX_FILE_DESCRIPTORS,
            clipboard_receive_dir: DEFAULT_CLIPBOARD_RECEIVE_DIR.to_string(),
            initial_enabled: true,
        }
    }
}

impl ClipboardConfig {
    pub fn with_device_id(mut self, device_id: impl Into<String>) -> Self {
        self.local_device_id = device_id.into();
        self
    }

    pub fn with_max_text_bytes(mut self, max_text_bytes: usize) -> Self {
        self.max_text_bytes = max_text_bytes;
        self
    }

    pub fn with_poll_interval(mut self, poll_interval: Duration) -> Self {
        self.poll_interval = poll_interval.max(Duration::from_millis(1));
        self
    }

    pub fn with_receive_dir(mut self, receive_dir: impl Into<String>) -> Self {
        self.clipboard_receive_dir = receive_dir.into();
        self
    }

    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.initial_enabled = enabled;
        self
    }
}

fn default_local_device_id() -> String {
    hostname::get()
        .ok()
        .and_then(|s| s.into_string().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "linkpulse-host".to_string())
}

/// Serializable runtime snapshot matching the desktop UI `ClipboardStateSnapshot` contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardStateSnapshot {
    pub enabled: bool,
    pub last_seq: u64,
    pub last_text_sha256: Option<String>,
    pub pending_files: Vec<ClipboardFileDescriptor>,
}

/// Decision returned by [`AntiLoopGuard::check_inbound`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoopDecision {
    Allow,
    RejectSelfOrigin,
    RejectDuplicateHash,
    RejectReplayedFrame,
}

/// Anti-loop guard combining `origin_device_id`, canonical SHA-256 content digest,
/// and bounded recent-frame deduplication to prevent A→B→A clipboard ping-pong.
#[derive(Debug, Clone)]
pub struct AntiLoopGuard {
    local_device_id: String,
    last_synced_hash: Option<String>,
    last_origin_device_id: Option<String>,
    last_skipped_oversized_hash: Option<String>,
    recent_inbound: VecDeque<(String, u64, String)>,
}

impl AntiLoopGuard {
    pub fn new(local_device_id: impl Into<String>) -> Self {
        Self {
            local_device_id: local_device_id.into(),
            last_synced_hash: None,
            last_origin_device_id: None,
            last_skipped_oversized_hash: None,
            recent_inbound: VecDeque::with_capacity(MAX_RECENT_INBOUND_FRAMES),
        }
    }

    pub fn local_device_id(&self) -> &str {
        &self.local_device_id
    }

    pub fn last_synced_hash(&self) -> Option<&str> {
        self.last_synced_hash.as_deref()
    }

    pub fn last_origin_device_id(&self) -> Option<&str> {
        self.last_origin_device_id.as_deref()
    }

    /// Evaluates whether an inbound remote update should be applied or suppressed.
    pub fn check_inbound(&self, origin_device_id: &str, seq: u64, sha256: &str) -> LoopDecision {
        if !self.local_device_id.is_empty() && origin_device_id == self.local_device_id {
            return LoopDecision::RejectSelfOrigin;
        }
        if self.last_synced_hash.as_deref() == Some(sha256) {
            return LoopDecision::RejectDuplicateHash;
        }
        if seq > 0
            && self
                .recent_inbound
                .iter()
                .any(|(o, s, h)| o == origin_device_id && *s == seq && h == sha256)
        {
            return LoopDecision::RejectReplayedFrame;
        }
        LoopDecision::Allow
    }

    /// Records a remote update that has been (or is about to be) applied locally.
    pub fn record_inbound(&mut self, origin_device_id: String, seq: u64, sha256: String) {
        self.last_synced_hash = Some(sha256.clone());
        self.last_origin_device_id = Some(origin_device_id.clone());
        self.last_skipped_oversized_hash = None;
        if seq > 0 {
            if self.recent_inbound.len() >= MAX_RECENT_INBOUND_FRAMES {
                self.recent_inbound.pop_front();
            }
            self.recent_inbound.push_back((origin_device_id, seq, sha256));
        }
    }

    /// Returns `true` when the locally observed clipboard content differs from the last
    /// synchronized digest and therefore should be pushed to the remote peer.
    pub fn should_push_outbound(&self, local_sha256: &str) -> bool {
        self.last_synced_hash.as_deref() != Some(local_sha256)
    }

    /// Records that local clipboard content with `local_sha256` was pushed outbound.
    pub fn record_outbound(&mut self, local_sha256: String) {
        self.last_synced_hash = Some(local_sha256);
        self.last_origin_device_id = Some(self.local_device_id.clone());
        self.last_skipped_oversized_hash = None;
    }

    /// Remembers an oversized local clipboard hash so repeated polls do not spam warnings.
    /// Returns `true` if this is the first time observing this oversized hash.
    pub fn note_oversized_local(&mut self, oversized_sha256: String) -> bool {
        if self.last_skipped_oversized_hash.as_deref() == Some(oversized_sha256.as_str()) {
            false
        } else {
            self.last_skipped_oversized_hash = Some(oversized_sha256);
            true
        }
    }
}

#[derive(Debug, Clone)]
struct RemoteFileOfferEntry {
    #[allow(dead_code)]
    origin_device_id: String,
    offer_seq: u64,
    descriptor: ClipboardFileDescriptor,
}

#[derive(Debug, Clone)]
struct LocalFileOfferEntry {
    descriptor: ClipboardFileDescriptor,
    local_path: String,
}

#[derive(Debug)]
struct ClipboardRuntimeState {
    outbound_seq: u64,
    last_seq: u64,
    guard: AntiLoopGuard,
    remote_file_offers: HashMap<String, RemoteFileOfferEntry>,
    pending_remote_files: Vec<ClipboardFileDescriptor>,
    local_file_offers: HashMap<String, LocalFileOfferEntry>,
}

impl ClipboardRuntimeState {
    fn new(local_device_id: String) -> Self {
        Self {
            outbound_seq: 0,
            last_seq: 0,
            guard: AntiLoopGuard::new(local_device_id),
            remote_file_offers: HashMap::new(),
            pending_remote_files: Vec::new(),
            local_file_offers: HashMap::new(),
        }
    }

    fn next_outbound_seq(&mut self) -> u64 {
        self.outbound_seq = self.outbound_seq.saturating_add(1);
        self.last_seq = self.last_seq.max(self.outbound_seq);
        self.outbound_seq
    }
}

fn validate_file_descriptor(desc: &ClipboardFileDescriptor) -> Result<(), String> {
    if desc.id.trim().is_empty() {
        return Err("文件剪贴板描述符缺少 id".to_string());
    }
    let name = desc.name.trim();
    if name.is_empty() {
        return Err(format!("文件剪贴板描述符 {} 缺少文件名", desc.id));
    }
    if name.contains('\0')
        || name.contains('/')
        || name.contains('\\')
        || name == "."
        || name == ".."
    {
        return Err(format!(
            "文件剪贴板描述符 {} 的文件名包含非法路径字符",
            desc.id
        ));
    }
    Ok(())
}

/// Ordinary-user bidirectional clipboard business module mounted onto `:48191` `Clipboard`.
///
/// Enforces:
/// - Strict separation between `clipboard_read` (outbound push) and `clipboard_write` (inbound apply).
/// - Anti-loop protection via `origin_device_id` + SHA-256 content digest.
/// - UTF-8 text payload upper bound (default 1 MiB) to prevent OOM.
/// - Runtime one-click pause/resume switch (`AtomicBool`) that neither reads nor writes when off.
/// - File clipboard descriptor handoff (`FileOffer` → `FileRequest`) directly into
///   `ctx.transfer_sink` as `TransferSourceKind::ClipboardFile`.
#[derive(Debug)]
pub struct ClipboardModule {
    backend: Arc<dyn ClipboardBackend>,
    config: ClipboardConfig,
    enabled: Arc<AtomicBool>,
    state: Mutex<ClipboardRuntimeState>,
}

impl Default for ClipboardModule {
    fn default() -> Self {
        Self::new(
            Arc::new(SystemClipboardBackend::new()),
            ClipboardConfig::default(),
        )
    }
}

impl ClipboardModule {
    /// Creates a new [`ClipboardModule`] using the provided backend and configuration.
    pub fn new(backend: Arc<dyn ClipboardBackend>, config: ClipboardConfig) -> Self {
        let initial_enabled = config.initial_enabled;
        let local_device_id = config.local_device_id.clone();
        Self {
            backend,
            config,
            enabled: Arc::new(AtomicBool::new(initial_enabled)),
            state: Mutex::new(ClipboardRuntimeState::new(local_device_id)),
        }
    }

    /// Creates a [`ClipboardModule`] with the given backend and [`ClipboardConfig::default()`].
    pub fn with_backend(backend: Arc<dyn ClipboardBackend>) -> Self {
        Self::new(backend, ClipboardConfig::default())
    }

    /// Convenience constructor returning a module backed by [`MemoryClipboardBackend`].
    pub fn with_memory_backend(
        local_device_id: impl Into<String>,
    ) -> (Self, Arc<MemoryClipboardBackend>) {
        let backend = Arc::new(MemoryClipboardBackend::new());
        let config = ClipboardConfig::default()
            .with_device_id(local_device_id)
            .with_poll_interval(Duration::from_millis(15));
        (Self::new(Arc::clone(&backend) as _, config), backend)
    }

    /// Returns the module configuration.
    pub fn config(&self) -> &ClipboardConfig {
        &self.config
    }

    /// Returns whether clipboard sync is currently enabled (not paused).
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Acquire)
    }

    /// Runtime one-click pause/resume switch. When set to `false`, the module neither
    /// reads from nor writes to the clipboard backend and rejects incoming sync requests.
    pub fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    /// Returns a shared handle to the runtime enable switch (`AtomicBool`).
    pub fn enabled_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.enabled)
    }

    /// Returns a point-in-time snapshot of clipboard sync state and pending remote file offers.
    pub fn snapshot(&self) -> ClipboardStateSnapshot {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        ClipboardStateSnapshot {
            enabled: self.is_enabled(),
            last_seq: guard.last_seq,
            last_text_sha256: guard.guard.last_synced_hash().map(ToOwned::to_owned),
            pending_files: guard.pending_remote_files.clone(),
        }
    }

    /// Returns the list of remote file descriptors most recently recorded via `FileOffer`.
    pub fn pending_remote_files(&self) -> Vec<ClipboardFileDescriptor> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending_remote_files
            .clone()
    }

    /// Returns the list of locally registered file descriptors offered to remote peers.
    pub fn local_offered_files(&self) -> Vec<ClipboardFileDescriptor> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .local_file_offers
            .values()
            .map(|entry| entry.descriptor.clone())
            .collect()
    }

    /// Registers a locally available file descriptor (and its local host path) so an incoming
    /// `FileRequest` from a peer with `file_download` permission can hand it off to `TransferSink`.
    pub fn register_local_file_offer(
        &self,
        descriptor: ClipboardFileDescriptor,
        local_path: impl Into<String>,
    ) -> Result<(), FoundationError> {
        validate_file_descriptor(&descriptor).map_err(FoundationError::InvalidInput)?;
        let local_path = local_path.into();
        if local_path.trim().is_empty() {
            return Err(FoundationError::InvalidInput(
                "本地剪贴板文件源路径不能为空".to_string(),
            ));
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.local_file_offers.insert(
            descriptor.id.clone(),
            LocalFileOfferEntry {
                descriptor,
                local_path,
            },
        );
        Ok(())
    }

    /// Replaces the local offered file set and returns a `ClipboardMessage::FileOffer` ready to send.
    pub fn build_local_file_offer(
        &self,
        files: Vec<(ClipboardFileDescriptor, String)>,
    ) -> Result<ClipboardMessage, FoundationError> {
        if files.len() > self.config.max_file_descriptors {
            return Err(FoundationError::InvalidInput(format!(
                "文件剪贴板描述符数量超出上限 ({} > {})",
                files.len(),
                self.config.max_file_descriptors
            )));
        }
        let mut descriptors = Vec::with_capacity(files.len());
        let mut seen_ids = HashSet::with_capacity(files.len());
        for (desc, local_path) in &files {
            validate_file_descriptor(desc).map_err(FoundationError::InvalidInput)?;
            if !seen_ids.insert(desc.id.as_str()) {
                return Err(FoundationError::InvalidInput(format!(
                    "文件剪贴板描述符包含重复的 id: {}",
                    desc.id
                )));
            }
            if local_path.trim().is_empty() {
                return Err(FoundationError::InvalidInput(format!(
                    "文件描述符 {} 缺少本地路径",
                    desc.id
                )));
            }
            descriptors.push(desc.clone());
        }

        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state.local_file_offers.clear();
        for (descriptor, local_path) in files {
            state.local_file_offers.insert(
                descriptor.id.clone(),
                LocalFileOfferEntry {
                    descriptor,
                    local_path,
                },
            );
        }
        let seq = state.next_outbound_seq();
        Ok(ClipboardMessage::FileOffer {
            origin_device_id: self.config.local_device_id.clone(),
            seq,
            files: descriptors,
        })
    }

    /// Hands off previously recorded remote `FileOffer` descriptors to `ctx.transfer_sink`
    /// on behalf of a local paste action (e.g., Tauri `clipboard_request_files`), enforcing
    /// runtime enable state and `file_download` / `file_upload` permissions.
    pub async fn enqueue_remote_file_request(
        &self,
        ctx: &BusinessContext,
        transfer_id: Uuid,
        descriptor_ids: &[String],
        target_dir: Option<&str>,
        direction: TransferDirection,
    ) -> Result<Vec<TransferItem>, FoundationError> {
        if ctx.is_cancelled() {
            return Err(FoundationError::Revoked("会话已断开或撤销".to_string()));
        }
        if !self.is_enabled() {
            return Err(FoundationError::Unsupported(
                "剪贴板同步已关闭，已暂停文件剪贴板传输".to_string(),
            ));
        }
        if descriptor_ids.is_empty() {
            return Err(FoundationError::InvalidInput(
                "文件剪贴板请求 descriptor_ids 不能为空".to_string(),
            ));
        }
        if descriptor_ids.len() > self.config.max_file_descriptors {
            return Err(FoundationError::InvalidInput(format!(
                "文件剪贴板请求数量超出上限 ({} > {})",
                descriptor_ids.len(),
                self.config.max_file_descriptors
            )));
        }

        match direction {
            TransferDirection::Download if !ctx.effective_permissions.tools.file_download => {
                return Err(FoundationError::Unauthorized(
                    "当前会话未授予文件下载权限 (file_download)".to_string(),
                ));
            }
            TransferDirection::Upload if !ctx.effective_permissions.tools.file_upload => {
                return Err(FoundationError::Unauthorized(
                    "当前会话未授予文件上传权限 (file_upload)".to_string(),
                ));
            }
            _ => {}
        }

        let receive_dir = target_dir
            .filter(|d| !d.trim().is_empty())
            .unwrap_or(&self.config.clipboard_receive_dir)
            .to_string();

        let planned_requests: Vec<TransferRequest> = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut reqs = Vec::with_capacity(descriptor_ids.len());
            let mut seen_ids = HashSet::with_capacity(descriptor_ids.len());
            for (idx, id) in descriptor_ids.iter().enumerate() {
                if !seen_ids.insert(id.as_str()) {
                    return Err(FoundationError::InvalidInput(format!(
                        "文件剪贴板请求包含重复的 descriptor_id: {id}"
                    )));
                }
                let entry = state.remote_file_offers.get(id).ok_or_else(|| {
                    FoundationError::InvalidInput(format!("未找到远端剪贴板文件描述符: {id}"))
                })?;
                reqs.push(TransferRequest {
                    transfer_id: if idx == 0 { transfer_id } else { Uuid::new_v4() },
                    direction,
                    source_kind: TransferSourceKind::ClipboardFile,
                    local_path: entry.descriptor.name.clone(),
                    remote_dir: receive_dir.clone(),
                    conflict_policy: ConflictPolicy::Rename,
                });
            }
            reqs
        };

        let mut items = Vec::with_capacity(planned_requests.len());
        for req in planned_requests {
            let item = ctx.transfer_sink.enqueue(req).await?;
            items.push(item);
        }
        Ok(items)
    }

    async fn read_backend_text(&self) -> Result<Option<String>, FoundationError> {
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.read_text())
            .await
            .map_err(|err| FoundationError::Internal(format!("剪贴板读取任务异常: {err}")))?
    }

    async fn write_backend_text(&self, text: String) -> Result<(), FoundationError> {
        let backend = Arc::clone(&self.backend);
        tokio::task::spawn_blocking(move || backend.write_text(&text))
            .await
            .map_err(|err| FoundationError::Internal(format!("剪贴板写入任务异常: {err}")))?
    }

    /// Polls local clipboard text (when enabled and `clipboard_read` is granted) and builds an
    /// outbound `TextUpdate` frame only if content changed and is within `max_text_bytes`.
    async fn poll_local_text_update(
        &self,
        ctx: &BusinessContext,
    ) -> Result<Option<ClipboardMessage>, FoundationError> {
        if !self.is_enabled() || !ctx.effective_permissions.tools.clipboard_read {
            return Ok(None);
        }

        let maybe_text = match self.read_backend_text().await {
            Ok(v) => v,
            Err(err) => {
                tracing::debug!(error = %err, "Failed to read local clipboard during poll");
                return Ok(None);
            }
        };

        let Some(text) = maybe_text else {
            return Ok(None);
        };

        if text.len() > self.config.max_text_bytes {
            let oversized_hash = compute_text_sha256(&text);
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.guard.note_oversized_local(oversized_hash) {
                tracing::warn!(
                    bytes = text.len(),
                    limit = self.config.max_text_bytes,
                    "Skipping outbound clipboard text push exceeding max_text_bytes"
                );
            }
            return Ok(None);
        }

        let sha256 = compute_text_sha256(&text);
        let seq = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if !state.guard.should_push_outbound(&sha256) {
                return Ok(None);
            }
            state.guard.record_outbound(sha256.clone());
            state.next_outbound_seq()
        };

        Ok(Some(ClipboardMessage::TextUpdate {
            origin_device_id: self.config.local_device_id.clone(),
            seq,
            sha256,
            text,
        }))
    }

    /// Processes an inbound `TextUpdate` frame and returns the corresponding `Ack`.
    async fn handle_text_update(
        &self,
        ctx: &BusinessContext,
        origin_device_id: String,
        seq: u64,
        sha256: String,
        text: String,
    ) -> ClipboardMessage {
        if !self.is_enabled() {
            return ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some("剪贴板同步已关闭，已忽略远端写入".to_string()),
            };
        }

        if !ctx.effective_permissions.tools.clipboard_write {
            return ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some("当前会话未授予剪贴板写入权限 (clipboard_write)".to_string()),
            };
        }

        if origin_device_id.trim().is_empty() {
            return ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some("剪贴板消息缺少 origin_device_id".to_string()),
            };
        }

        if text.len() > self.config.max_text_bytes {
            return ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some(format!(
                    "剪贴板文本超出大小上限 ({} > {} bytes)",
                    text.len(),
                    self.config.max_text_bytes
                )),
            };
        }

        let actual_sha256 = compute_text_sha256(&text);
        if !sha256.eq_ignore_ascii_case(&actual_sha256) {
            return ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some("剪贴板文本 SHA-256 校验失败".to_string()),
            };
        }

        let prev_guard_snapshot = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            match state.guard.check_inbound(&origin_device_id, seq, &actual_sha256) {
                LoopDecision::Allow => {
                    let prev = state.guard.clone();
                    state
                        .guard
                        .record_inbound(origin_device_id, seq, actual_sha256);
                    state.last_seq = state.last_seq.max(seq);
                    prev
                }
                LoopDecision::RejectSelfOrigin => {
                    return ClipboardMessage::Ack {
                        seq,
                        accepted: false,
                        reason: Some("防回环拦截：忽略源自本机的剪贴板文本更新".to_string()),
                    };
                }
                LoopDecision::RejectDuplicateHash => {
                    return ClipboardMessage::Ack {
                        seq,
                        accepted: false,
                        reason: Some("防回环去重：剪贴板内容 SHA-256 未变化".to_string()),
                    };
                }
                LoopDecision::RejectReplayedFrame => {
                    return ClipboardMessage::Ack {
                        seq,
                        accepted: false,
                        reason: Some("防回环拦截：忽略重复回放的剪贴板帧".to_string()),
                    };
                }
            }
        };

        if let Err(err) = self.write_backend_text(text).await {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.guard = prev_guard_snapshot;
            return ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some(format!("写入本机剪贴板失败: {err}")),
            };
        }

        ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        }
    }

    /// Processes an inbound `FileOffer` frame and records remote pullable file descriptors.
    fn handle_file_offer(
        &self,
        ctx: &BusinessContext,
        origin_device_id: String,
        seq: u64,
        files: Vec<ClipboardFileDescriptor>,
    ) -> ClipboardMessage {
        if !self.is_enabled() {
            return ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some("剪贴板同步已关闭，已忽略远端文件通告".to_string()),
            };
        }

        if !ctx.effective_permissions.tools.clipboard_write {
            return ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some("当前会话未授予剪贴板写入权限 (clipboard_write)".to_string()),
            };
        }

        if origin_device_id.trim().is_empty() {
            return ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some("文件剪贴板通告缺少 origin_device_id".to_string()),
            };
        }

        if !self.config.local_device_id.is_empty()
            && origin_device_id == self.config.local_device_id
        {
            return ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some("防回环拦截：忽略源自本机的文件剪贴板通告".to_string()),
            };
        }

        if files.len() > self.config.max_file_descriptors {
            return ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some(format!(
                    "文件剪贴板描述符数量超出上限 ({} > {})",
                    files.len(),
                    self.config.max_file_descriptors
                )),
            };
        }

        let mut seen_ids = HashSet::with_capacity(files.len());
        for desc in &files {
            if let Err(reason) = validate_file_descriptor(desc) {
                return ClipboardMessage::Ack {
                    seq,
                    accepted: false,
                    reason: Some(reason),
                };
            }
            if !seen_ids.insert(desc.id.as_str()) {
                return ClipboardMessage::Ack {
                    seq,
                    accepted: false,
                    reason: Some(format!("文件剪贴板通告包含重复的描述符 id: {}", desc.id)),
                };
            }
        }

        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state.remote_file_offers.clear();
            for desc in &files {
                state.remote_file_offers.insert(
                    desc.id.clone(),
                    RemoteFileOfferEntry {
                        origin_device_id: origin_device_id.clone(),
                        offer_seq: seq,
                        descriptor: desc.clone(),
                    },
                );
            }
            state.pending_remote_files = files;
            state.last_seq = state.last_seq.max(seq);
        }

        ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        }
    }

    /// Processes an inbound `FileRequest` frame: checks permissions and hands off every requested
    /// descriptor to `ctx.transfer_sink.enqueue(...)` with `TransferSourceKind::ClipboardFile`.
    async fn handle_file_request(
        &self,
        ctx: &BusinessContext,
        transfer_id: Uuid,
        descriptor_ids: Vec<String>,
    ) -> ClipboardMessage {
        if !self.is_enabled() {
            return ClipboardMessage::Ack {
                seq: 0,
                accepted: false,
                reason: Some("剪贴板同步已关闭，已拒绝文件剪贴板拉取".to_string()),
            };
        }

        if descriptor_ids.is_empty() {
            return ClipboardMessage::Ack {
                seq: 0,
                accepted: false,
                reason: Some("文件剪贴板请求 descriptor_ids 不能为空".to_string()),
            };
        }

        if descriptor_ids.len() > self.config.max_file_descriptors {
            return ClipboardMessage::Ack {
                seq: 0,
                accepted: false,
                reason: Some(format!(
                    "文件剪贴板请求数量超出上限 ({} > {})",
                    descriptor_ids.len(),
                    self.config.max_file_descriptors
                )),
            };
        }

        let (ack_seq, planned_requests) = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let mut reqs = Vec::with_capacity(descriptor_ids.len());
            let mut seen_ids = HashSet::with_capacity(descriptor_ids.len());
            let mut offer_seq: Option<u64> = None;

            for (idx, id) in descriptor_ids.iter().enumerate() {
                if !seen_ids.insert(id.as_str()) {
                    return ClipboardMessage::Ack {
                        seq: 0,
                        accepted: false,
                        reason: Some(format!("文件剪贴板请求包含重复的 descriptor_id: {id}")),
                    };
                }
                if let Some(local_entry) = state.local_file_offers.get(id) {
                    if !ctx.effective_permissions.tools.file_download {
                        return ClipboardMessage::Ack {
                            seq: 0,
                            accepted: false,
                            reason: Some(
                                "当前会话未授予文件下载权限 (file_download)".to_string(),
                            ),
                        };
                    }
                    reqs.push(TransferRequest {
                        transfer_id: if idx == 0 { transfer_id } else { Uuid::new_v4() },
                        direction: TransferDirection::Download,
                        source_kind: TransferSourceKind::ClipboardFile,
                        local_path: local_entry.local_path.clone(),
                        remote_dir: self.config.clipboard_receive_dir.clone(),
                        conflict_policy: ConflictPolicy::Rename,
                    });
                } else if let Some(remote_entry) = state.remote_file_offers.get(id) {
                    if !ctx.effective_permissions.tools.file_upload {
                        return ClipboardMessage::Ack {
                            seq: remote_entry.offer_seq,
                            accepted: false,
                            reason: Some(
                                "当前会话未授予文件上传权限 (file_upload)".to_string(),
                            ),
                        };
                    }
                    offer_seq = match offer_seq {
                        None => Some(remote_entry.offer_seq),
                        Some(prev) if prev == remote_entry.offer_seq => Some(prev),
                        Some(_) => Some(0),
                    };
                    reqs.push(TransferRequest {
                        transfer_id: if idx == 0 { transfer_id } else { Uuid::new_v4() },
                        direction: TransferDirection::Upload,
                        source_kind: TransferSourceKind::ClipboardFile,
                        local_path: remote_entry.descriptor.name.clone(),
                        remote_dir: self.config.clipboard_receive_dir.clone(),
                        conflict_policy: ConflictPolicy::Rename,
                    });
                } else {
                    return ClipboardMessage::Ack {
                        seq: 0,
                        accepted: false,
                        reason: Some(format!("未找到对应的剪贴板文件描述符: {id}")),
                    };
                }
            }

            (offer_seq.unwrap_or(0), reqs)
        };

        for req in planned_requests {
            if let Err(err) = ctx.transfer_sink.enqueue(req).await {
                return ClipboardMessage::Ack {
                    seq: ack_seq,
                    accepted: false,
                    reason: Some(format!("转交文件传输队列失败: {err}")),
                };
            }
        }

        ClipboardMessage::Ack {
            seq: ack_seq,
            accepted: true,
            reason: None,
        }
    }
}

#[async_trait]
impl BusinessModule for ClipboardModule {
    fn stream_kind(&self) -> BusStreamKind {
        BusStreamKind::Clipboard
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        mut stream: BusStream,
    ) -> Result<(), FoundationError> {
        ctx.check_stream_allowed(BusStreamKind::Clipboard)?;

        let allow_read = ctx.effective_permissions.tools.clipboard_read;
        let mut poll_tick = interval(self.config.poll_interval);
        poll_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                biased;
                _ = ctx.cancelled() => {
                    return Err(FoundationError::Revoked(
                        "剪贴板同步会话已断开或撤销".to_string(),
                    ));
                }
                maybe_frame = stream.recv() => {
                    let Some(frame) = maybe_frame else {
                        if ctx.is_cancelled() {
                            return Err(FoundationError::Revoked(
                                "剪贴板同步会话已断开或撤销".to_string(),
                            ));
                        }
                        return Ok(());
                    };

                    let BusFrame::Clipboard(msg) = frame else {
                        return Err(FoundationError::Protocol(
                            "Clipboard 逻辑流收到非剪贴板帧".to_string(),
                        ));
                    };

                    let reply = match msg {
                        ClipboardMessage::TextUpdate {
                            origin_device_id,
                            seq,
                            sha256,
                            text,
                        } => Some(
                            self.handle_text_update(&ctx, origin_device_id, seq, sha256, text)
                                .await,
                        ),
                        ClipboardMessage::FileOffer {
                            origin_device_id,
                            seq,
                            files,
                        } => Some(self.handle_file_offer(&ctx, origin_device_id, seq, files)),
                        ClipboardMessage::FileRequest {
                            transfer_id,
                            descriptor_ids,
                        } => Some(
                            self.handle_file_request(&ctx, transfer_id, descriptor_ids)
                                .await,
                        ),
                        ClipboardMessage::Ack { seq, accepted, reason } => {
                            tracing::debug!(
                                seq,
                                accepted,
                                reason = ?reason,
                                peer = %ctx.peer_device_id,
                                "Received clipboard Ack from peer"
                            );
                            None
                        }
                    };

                    if let Some(ack) = reply {
                        stream.send(BusFrame::Clipboard(ack)).await?;
                    }
                }
                _ = poll_tick.tick(), if allow_read => {
                    if let Some(update) = self.poll_local_text_update(&ctx).await? {
                        stream.send(BusFrame::Clipboard(update)).await?;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_known_vector() {
        assert_eq!(
            compute_text_sha256("hello"),
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn anti_loop_guard_decisions() {
        let mut guard = AntiLoopGuard::new("dev-a");
        let h1 = compute_text_sha256("alpha");
        let h2 = compute_text_sha256("beta");

        assert_eq!(
            guard.check_inbound("dev-a", 1, &h1),
            LoopDecision::RejectSelfOrigin
        );
        assert_eq!(guard.check_inbound("dev-b", 1, &h1), LoopDecision::Allow);
        guard.record_inbound("dev-b".to_string(), 1, h1.clone());

        assert!(!guard.should_push_outbound(&h1));
        assert!(guard.should_push_outbound(&h2));
        assert_eq!(
            guard.check_inbound("dev-b", 2, &h1),
            LoopDecision::RejectDuplicateHash
        );

        guard.record_outbound(h2.clone());
        assert_eq!(
            guard.check_inbound("dev-b", 1, &h1),
            LoopDecision::RejectReplayedFrame
        );
        assert_eq!(guard.check_inbound("dev-b", 3, &h1), LoopDecision::Allow);
    }

    #[test]
    fn memory_backend_counters_track_only_trait_io() {
        let mem = MemoryClipboardBackend::new();
        mem.set_local_text("seed");
        assert_eq!(mem.read_count(), 0);
        assert_eq!(mem.write_count(), 0);

        assert_eq!(mem.read_text().unwrap().as_deref(), Some("seed"));
        assert_eq!(mem.read_count(), 1);

        mem.write_text("remote").unwrap();
        assert_eq!(mem.write_count(), 1);
        assert_eq!(mem.current_text().as_deref(), Some("remote"));
        assert_eq!(mem.read_count(), 1);
    }
}
