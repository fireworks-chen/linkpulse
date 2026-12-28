use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use linkpulse_proto::{
    BusFrame, BusStreamKind, ClipboardFileDescriptor, ClipboardMessage, ConflictPolicy,
    TransferDirection, TransferItem, TransferRequest, TransferSourceKind,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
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

/// Deterministically derives the per-descriptor `transfer_id` for a multi-file
/// `ClipboardMessage::FileRequest { transfer_id, descriptor_ids }` so host and controller
/// agree on the exact `transfer_id` for EVERY descriptor (`index == 0` preserves
/// `base_transfer_id`; `index > 0` derives a stable RFC 4122 UUID from `(base_transfer_id, index)`)
/// without altering the frozen wire schema (I09).
pub fn derive_clipboard_file_transfer_id(base_transfer_id: Uuid, index: usize) -> Uuid {
    if index == 0 {
        return base_transfer_id;
    }
    let mut hasher = Sha256::new();
    hasher.update(b"linkpulse-clipboard-file-transfer-v1:");
    hasher.update(base_transfer_id.as_bytes());
    hasher.update((index as u64).to_be_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 5 (name-based) and variant 1 bits for canonical UUID formatting.
    bytes[6] = (bytes[6] & 0x0f) | 0x50;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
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

#[cfg(any(target_os = "windows", target_os = "macos", target_os = "linux"))]
fn process_system_clipboard() -> &'static Mutex<Option<arboard::Clipboard>> {
    static GLOBAL_CLIPBOARD: OnceLock<Mutex<Option<arboard::Clipboard>>> = OnceLock::new();
    GLOBAL_CLIPBOARD.get_or_init(|| Mutex::new(None))
}

/// Native ordinary-user system clipboard backend backed by `arboard` on Windows/macOS/Linux.
///
/// The underlying `arboard::Clipboard` handle is initialized lazily on first access and guarded
/// by a process-wide `Mutex` so constructing [`ClipboardModule::default()`] never fails in
/// headless environments and concurrent `ClipboardModule` instances never collide on OS clipboard
/// handles (`OpenClipboard`/`GlobalFree` on Windows).
pub struct SystemClipboardBackend;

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
        Self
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
        let mut guard = process_system_clipboard()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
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
        let mut guard = process_system_clipboard()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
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

/// Authenticated session scope isolating clipboard anti-loop state and file offers
/// strictly per `(peer_spki_sha256, session_id)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClipboardSessionKey {
    pub peer_spki_sha256: String,
    pub session_id: Uuid,
}

impl ClipboardSessionKey {
    pub fn new(peer_spki_sha256: impl Into<String>, session_id: Uuid) -> Self {
        Self {
            peer_spki_sha256: peer_spki_sha256.into(),
            session_id,
        }
    }

    pub fn from_context(ctx: &BusinessContext) -> Self {
        Self {
            peer_spki_sha256: ctx.peer_spki_sha256.clone(),
            session_id: ctx.session_id,
        }
    }
}

#[derive(Debug, Clone)]
struct RemoteFileOfferEntry {
    owner: ClipboardSessionKey,
    #[allow(dead_code)]
    origin_device_id: String,
    #[allow(dead_code)]
    offer_seq: u64,
    descriptor: ClipboardFileDescriptor,
}

#[derive(Debug, Clone)]
struct LocalFileOfferEntry {
    owner: ClipboardSessionKey,
    descriptor: ClipboardFileDescriptor,
    local_path: String,
}

#[derive(Debug)]
struct SessionClipboardState {
    outbound_seq: u64,
    last_seq: u64,
    guard: AntiLoopGuard,
    remote_file_offers: HashMap<String, RemoteFileOfferEntry>,
    pending_remote_files: Vec<ClipboardFileDescriptor>,
    local_file_offers: HashMap<String, LocalFileOfferEntry>,
    pending_outbound_frames: VecDeque<ClipboardMessage>,
}

impl SessionClipboardState {
    fn new(local_device_id: String) -> Self {
        Self {
            outbound_seq: 0,
            last_seq: 0,
            guard: AntiLoopGuard::new(local_device_id),
            remote_file_offers: HashMap::new(),
            pending_remote_files: Vec::new(),
            local_file_offers: HashMap::new(),
            pending_outbound_frames: VecDeque::new(),
        }
    }

    fn next_outbound_seq(&mut self) -> u64 {
        self.outbound_seq = self.outbound_seq.saturating_add(1);
        self.last_seq = self.last_seq.max(self.outbound_seq);
        self.outbound_seq
    }
}

#[derive(Debug)]
struct ClipboardRuntimeState {
    local_device_id: String,
    sessions: HashMap<ClipboardSessionKey, SessionClipboardState>,
}

impl ClipboardRuntimeState {
    fn new(local_device_id: String) -> Self {
        Self {
            local_device_id,
            sessions: HashMap::new(),
        }
    }

    fn session_mut(&mut self, key: &ClipboardSessionKey) -> &mut SessionClipboardState {
        let local_id = self.local_device_id.clone();
        self.sessions
            .entry(key.clone())
            .or_insert_with(|| SessionClipboardState::new(local_id))
    }

    fn purge_session(&mut self, key: &ClipboardSessionKey) -> bool {
        self.sessions.remove(key).is_some()
    }

    fn purge_peer(&mut self, peer_spki_sha256: &str) -> usize {
        let before = self.sessions.len();
        self.sessions
            .retain(|key, _| key.peer_spki_sha256 != peer_spki_sha256);
        before.saturating_sub(self.sessions.len())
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
    outbound_notify: Arc<Notify>,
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
            outbound_notify: Arc::new(Notify::new()),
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

    /// Returns how many authenticated sessions currently have live clipboard state.
    pub fn active_session_count(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .len()
    }

    /// Immediately purges all session-scoped file offers and anti-loop state for `(peer_spki_sha256, session_id)`.
    pub fn purge_session(&self, peer_spki_sha256: &str, session_id: Uuid) -> bool {
        let key = ClipboardSessionKey::new(peer_spki_sha256, session_id);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .purge_session(&key)
    }

    /// Immediately purges all clipboard sessions owned by a revoked `peer_spki_sha256`.
    pub fn purge_peer(&self, peer_spki_sha256: &str) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .purge_peer(peer_spki_sha256)
    }

    /// Returns a point-in-time snapshot scoped strictly to `(peer_spki_sha256, session_id)`.
    pub fn snapshot_for_session(
        &self,
        peer_spki_sha256: &str,
        session_id: Uuid,
    ) -> ClipboardStateSnapshot {
        let key = ClipboardSessionKey::new(peer_spki_sha256, session_id);
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = guard.sessions.get(&key) {
            ClipboardStateSnapshot {
                enabled: self.is_enabled(),
                last_seq: session.last_seq,
                last_text_sha256: session.guard.last_synced_hash().map(ToOwned::to_owned),
                pending_files: session.pending_remote_files.clone(),
            }
        } else {
            ClipboardStateSnapshot {
                enabled: self.is_enabled(),
                last_seq: 0,
                last_text_sha256: None,
                pending_files: Vec::new(),
            }
        }
    }

    /// Returns a point-in-time snapshot of clipboard sync state. When a single authenticated
    /// session is active, reflects that session's state; when multiple or zero sessions are
    /// active, avoids mixing cross-peer descriptors and callers should use [`Self::snapshot_for_session`].
    pub fn snapshot(&self) -> ClipboardStateSnapshot {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.sessions.len() == 1 {
            let session = guard.sessions.values().next().expect("len == 1");
            return ClipboardStateSnapshot {
                enabled: self.is_enabled(),
                last_seq: session.last_seq,
                last_text_sha256: session.guard.last_synced_hash().map(ToOwned::to_owned),
                pending_files: session.pending_remote_files.clone(),
            };
        }
        let max_seq = guard
            .sessions
            .values()
            .map(|s| s.last_seq)
            .max()
            .unwrap_or(0);
        ClipboardStateSnapshot {
            enabled: self.is_enabled(),
            last_seq: max_seq,
            last_text_sha256: None,
            pending_files: Vec::new(),
        }
    }

    /// Returns the list of remote file descriptors recorded via `FileOffer` for a specific session.
    pub fn pending_remote_files_for_session(
        &self,
        peer_spki_sha256: &str,
        session_id: Uuid,
    ) -> Vec<ClipboardFileDescriptor> {
        let key = ClipboardSessionKey::new(peer_spki_sha256, session_id);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .get(&key)
            .map(|s| s.pending_remote_files.clone())
            .unwrap_or_default()
    }

    /// Returns the list of remote file descriptors when a single authenticated session is active.
    pub fn pending_remote_files(&self) -> Vec<ClipboardFileDescriptor> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.sessions.len() == 1 {
            guard
                .sessions
                .values()
                .next()
                .map(|s| s.pending_remote_files.clone())
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    /// Returns the list of locally registered file descriptors offered to a specific session.
    pub fn local_offered_files_for_session(
        &self,
        peer_spki_sha256: &str,
        session_id: Uuid,
    ) -> Vec<ClipboardFileDescriptor> {
        let key = ClipboardSessionKey::new(peer_spki_sha256, session_id);
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sessions
            .get(&key)
            .map(|s| {
                s.local_file_offers
                    .values()
                    .map(|entry| entry.descriptor.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns the list of locally registered file descriptors when a single session is active.
    pub fn local_offered_files(&self) -> Vec<ClipboardFileDescriptor> {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.sessions.len() == 1 {
            guard
                .sessions
                .values()
                .next()
                .map(|s| {
                    s.local_file_offers
                        .values()
                        .map(|entry| entry.descriptor.clone())
                        .collect()
                })
                .unwrap_or_default()
        } else {
            Vec::new()
        }
    }

    /// Registers a locally available file descriptor (and its local host path) scoped strictly
    /// to `owner` `(peer_spki_sha256, session_id)` so ONLY that authenticated session with
    /// `file_download` permission can request it via `FileRequest`.
    pub fn register_local_file_offer(
        &self,
        owner: &ClipboardSessionKey,
        descriptor: ClipboardFileDescriptor,
        local_path: impl Into<String>,
    ) -> Result<(), FoundationError> {
        validate_file_descriptor(&descriptor).map_err(FoundationError::InvalidInput)?;
        if owner.peer_spki_sha256.trim().is_empty() {
            return Err(FoundationError::InvalidInput(
                "本地剪贴板文件通告缺少归属 peer_spki_sha256".to_string(),
            ));
        }
        let local_path = local_path.into();
        if local_path.trim().is_empty() {
            return Err(FoundationError::InvalidInput(
                "本地剪贴板文件源路径不能为空".to_string(),
            ));
        }
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let session = state.session_mut(owner);
        session.local_file_offers.insert(
            descriptor.id.clone(),
            LocalFileOfferEntry {
                owner: owner.clone(),
                descriptor,
                local_path,
            },
        );
        Ok(())
    }

    /// Replaces the local offered file set strictly for `owner` `(peer_spki_sha256, session_id)`
    /// and returns a `ClipboardMessage::FileOffer` ready to send on that session's stream.
    pub fn build_local_file_offer(
        &self,
        owner: &ClipboardSessionKey,
        files: Vec<(ClipboardFileDescriptor, String)>,
    ) -> Result<ClipboardMessage, FoundationError> {
        if owner.peer_spki_sha256.trim().is_empty() {
            return Err(FoundationError::InvalidInput(
                "本地剪贴板文件通告缺少归属 peer_spki_sha256".to_string(),
            ));
        }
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
        let session = state.session_mut(owner);
        session.local_file_offers.clear();
        for (descriptor, local_path) in files {
            session.local_file_offers.insert(
                descriptor.id.clone(),
                LocalFileOfferEntry {
                    owner: owner.clone(),
                    descriptor,
                    local_path,
                },
            );
        }
        let seq = session.next_outbound_seq();
        Ok(ClipboardMessage::FileOffer {
            origin_device_id: self.config.local_device_id.clone(),
            seq,
            files: descriptors,
        })
    }

    /// Replaces the local offered file set strictly for `owner` `(peer_spki_sha256, session_id)`,
    /// enqueues the resulting `ClipboardMessage::FileOffer` for immediate live outbound delivery
    /// over that session's `:48191` `Clipboard` stream, and notifies active stream handlers (I09).
    pub fn publish_local_file_offer(
        &self,
        owner: &ClipboardSessionKey,
        files: Vec<(ClipboardFileDescriptor, String)>,
    ) -> Result<ClipboardMessage, FoundationError> {
        let msg = self.build_local_file_offer(owner, files)?;
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let session = state.session_mut(owner);
            // Keep at most the latest 16 pending outbound frames (drop stale FileOffers first).
            while session.pending_outbound_frames.len() >= 16 {
                session.pending_outbound_frames.pop_front();
            }
            session.pending_outbound_frames.push_back(msg.clone());
        }
        self.outbound_notify.notify_waiters();
        Ok(msg)
    }

    fn take_pending_outbound_frames(&self, owner: &ClipboardSessionKey) -> Vec<ClipboardMessage> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        state
            .sessions
            .get_mut(owner)
            .map(|session| session.pending_outbound_frames.drain(..).collect())
            .unwrap_or_default()
    }

    /// Hands off previously recorded remote `FileOffer` descriptors owned by `ctx`'s
    /// `(peer_spki_sha256, session_id)` to `ctx.transfer_sink` on behalf of a local paste action,
    /// enforcing runtime enable state, owner isolation, and `file_download` / `file_upload` permissions.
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

        let session_key = ClipboardSessionKey::from_context(ctx);
        let planned_requests: Vec<TransferRequest> = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let session = state.sessions.get(&session_key).ok_or_else(|| {
                FoundationError::Unauthorized(
                    "当前会话不存在有效的远端剪贴板文件通告".to_string(),
                )
            })?;
            let mut reqs = Vec::with_capacity(descriptor_ids.len());
            let mut seen_ids = HashSet::with_capacity(descriptor_ids.len());
            for (idx, id) in descriptor_ids.iter().enumerate() {
                if !seen_ids.insert(id.as_str()) {
                    return Err(FoundationError::InvalidInput(format!(
                        "文件剪贴板请求包含重复的 descriptor_id: {id}"
                    )));
                }
                let entry = session.remote_file_offers.get(id).ok_or_else(|| {
                    FoundationError::InvalidInput(format!("未找到当前会话的远端剪贴板文件描述符: {id}"))
                })?;
                if entry.owner != session_key {
                    return Err(FoundationError::Unauthorized(format!(
                        "剪贴板文件描述符归属校验失败: {id}"
                    )));
                }
                reqs.push(TransferRequest {
                    transfer_id: derive_clipboard_file_transfer_id(transfer_id, idx),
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
            let item = ctx
                .transfer_sink
                .enqueue_for_session(req, ctx.session_id, &ctx.peer_spki_sha256)
                .await?;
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

        let session_key = ClipboardSessionKey::from_context(ctx);
        if text.len() > self.config.max_text_bytes {
            let oversized_hash = compute_text_sha256(&text);
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let session = state.session_mut(&session_key);
            if session.guard.note_oversized_local(oversized_hash) {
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
            let session = state.session_mut(&session_key);
            if !session.guard.should_push_outbound(&sha256) {
                return Ok(None);
            }
            session.guard.record_outbound(sha256.clone());
            session.next_outbound_seq()
        };

        Ok(Some(ClipboardMessage::TextUpdate {
            origin_device_id: self.config.local_device_id.clone(),
            seq,
            sha256,
            text,
        }))
    }

    /// Processes an inbound `TextUpdate` frame scoped strictly to `ctx`'s session anti-loop state
    /// and returns the corresponding `Ack`.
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

        let session_key = ClipboardSessionKey::from_context(ctx);
        let prev_guard_snapshot = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let session = state.session_mut(&session_key);
            match session
                .guard
                .check_inbound(&origin_device_id, seq, &actual_sha256)
            {
                LoopDecision::Allow => {
                    let prev = session.guard.clone();
                    session
                        .guard
                        .record_inbound(origin_device_id, seq, actual_sha256);
                    session.last_seq = session.last_seq.max(seq);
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
            if let Some(session) = state.sessions.get_mut(&session_key) {
                session.guard = prev_guard_snapshot;
            }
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

    /// Processes an inbound `FileOffer` frame and records remote pullable file descriptors
    /// strictly inside `ctx`'s authenticated `(peer_spki_sha256, session_id)` scope.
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

        let session_key = ClipboardSessionKey::from_context(ctx);
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let session = state.session_mut(&session_key);
            session.remote_file_offers.clear();
            for desc in &files {
                session.remote_file_offers.insert(
                    desc.id.clone(),
                    RemoteFileOfferEntry {
                        owner: session_key.clone(),
                        origin_device_id: origin_device_id.clone(),
                        offer_seq: seq,
                        descriptor: desc.clone(),
                    },
                );
            }
            session.pending_remote_files = files;
            session.last_seq = session.last_seq.max(seq);
        }

        ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        }
    }

    /// Processes an inbound `FileRequest` frame: checks session ownership and permissions,
    /// and hands off every requested descriptor owned by `(ctx.peer_spki_sha256, ctx.session_id)`
    /// to `ctx.transfer_sink.enqueue(...)` with `TransferSourceKind::ClipboardFile`.
    async fn handle_file_request(
        &self,
        ctx: &BusinessContext,
        transfer_id: Uuid,
        descriptor_ids: Vec<String>,
    ) -> ClipboardMessage {
        // N08: Correlate EVERY `FileRequest` reply (accept AND every rejection path) with a
        // unique high-bit-tagged `Ack.seq` derived from `transfer_id` so delayed ACKs from timed-
        // out requests can never corrupt subsequent requests (zero `seq: 0` ambiguity).
        let req_ack_seq = ClipboardMessage::file_request_ack_seq(transfer_id);

        if ctx.is_cancelled() {
            return ClipboardMessage::Ack {
                seq: req_ack_seq,
                accepted: false,
                reason: Some("剪贴板同步会话已断开或撤销".to_string()),
            };
        }

        if !self.is_enabled() {
            return ClipboardMessage::Ack {
                seq: req_ack_seq,
                accepted: false,
                reason: Some("剪贴板同步已关闭，已拒绝文件剪贴板拉取".to_string()),
            };
        }

        if descriptor_ids.is_empty() {
            return ClipboardMessage::Ack {
                seq: req_ack_seq,
                accepted: false,
                reason: Some("文件剪贴板请求 descriptor_ids 不能为空".to_string()),
            };
        }

        if descriptor_ids.len() > self.config.max_file_descriptors {
            return ClipboardMessage::Ack {
                seq: req_ack_seq,
                accepted: false,
                reason: Some(format!(
                    "文件剪贴板请求数量超出上限 ({} > {})",
                    descriptor_ids.len(),
                    self.config.max_file_descriptors
                )),
            };
        }

        let session_key = ClipboardSessionKey::from_context(ctx);
        let planned_requests = {
            let state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let Some(session) = state.sessions.get(&session_key) else {
                return ClipboardMessage::Ack {
                    seq: req_ack_seq,
                    accepted: false,
                    reason: Some("未找到当前会话对应的剪贴板文件描述符".to_string()),
                };
            };
            let mut reqs = Vec::with_capacity(descriptor_ids.len());
            let mut seen_ids = HashSet::with_capacity(descriptor_ids.len());

            for (idx, id) in descriptor_ids.iter().enumerate() {
                if !seen_ids.insert(id.as_str()) {
                    return ClipboardMessage::Ack {
                        seq: req_ack_seq,
                        accepted: false,
                        reason: Some(format!("文件剪贴板请求包含重复的 descriptor_id: {id}")),
                    };
                }
                if let Some(local_entry) = session.local_file_offers.get(id) {
                    if local_entry.owner != session_key {
                        return ClipboardMessage::Ack {
                            seq: req_ack_seq,
                            accepted: false,
                            reason: Some(format!(
                                "权限不足：剪贴板文件描述符 {id} 不属于当前认证会话"
                            )),
                        };
                    }
                    if !ctx.effective_permissions.tools.file_download {
                        return ClipboardMessage::Ack {
                            seq: req_ack_seq,
                            accepted: false,
                            reason: Some(
                                "当前会话未授予文件下载权限 (file_download)".to_string(),
                            ),
                        };
                    }
                    reqs.push(TransferRequest {
                        transfer_id: derive_clipboard_file_transfer_id(transfer_id, idx),
                        direction: TransferDirection::Download,
                        source_kind: TransferSourceKind::ClipboardFile,
                        local_path: local_entry.local_path.clone(),
                        remote_dir: self.config.clipboard_receive_dir.clone(),
                        conflict_policy: ConflictPolicy::Rename,
                    });
                } else if let Some(remote_entry) = session.remote_file_offers.get(id) {
                    if remote_entry.owner != session_key {
                        return ClipboardMessage::Ack {
                            seq: req_ack_seq,
                            accepted: false,
                            reason: Some(format!(
                                "权限不足：剪贴板文件描述符 {id} 不属于当前认证会话"
                            )),
                        };
                    }
                    if !ctx.effective_permissions.tools.file_upload {
                        return ClipboardMessage::Ack {
                            seq: req_ack_seq,
                            accepted: false,
                            reason: Some(
                                "当前会话未授予文件上传权限 (file_upload)".to_string(),
                            ),
                        };
                    }
                    reqs.push(TransferRequest {
                        transfer_id: derive_clipboard_file_transfer_id(transfer_id, idx),
                        direction: TransferDirection::Upload,
                        source_kind: TransferSourceKind::ClipboardFile,
                        local_path: remote_entry.descriptor.name.clone(),
                        remote_dir: self.config.clipboard_receive_dir.clone(),
                        conflict_policy: ConflictPolicy::Rename,
                    });
                } else {
                    return ClipboardMessage::Ack {
                        seq: req_ack_seq,
                        accepted: false,
                        reason: Some(format!("未找到当前会话对应的剪贴板文件描述符: {id}")),
                    };
                }
            }

            reqs
        };

        for req in planned_requests {
            if let Err(err) = ctx
                .transfer_sink
                .enqueue_for_session(req, ctx.session_id, &ctx.peer_spki_sha256)
                .await
            {
                return ClipboardMessage::Ack {
                    seq: req_ack_seq,
                    accepted: false,
                    reason: Some(format!("转交文件传输队列失败: {err}")),
                };
            }
        }

        ClipboardMessage::Ack {
            seq: req_ack_seq,
            accepted: true,
            reason: None,
        }
    }
}

struct SessionPurgeGuard<'a> {
    state: &'a Mutex<ClipboardRuntimeState>,
    key: ClipboardSessionKey,
}

impl Drop for SessionPurgeGuard<'_> {
    fn drop(&mut self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.purge_session(&self.key);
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

        let session_key = ClipboardSessionKey::from_context(&ctx);
        {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let _ = state.session_mut(&session_key);
        }
        // Guarantees immediate purge of all session-scoped offers & anti-loop state on ANY exit
        // (disconnect, revocation, error, or dropped future).
        let _purge_guard = SessionPurgeGuard {
            state: &self.state,
            key: session_key.clone(),
        };

        let allow_read = ctx.effective_permissions.tools.clipboard_read;
        let allow_file_offer_push = allow_read && ctx.effective_permissions.tools.file_download;
        let mut poll_tick = interval(self.config.poll_interval);
        poll_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            if allow_file_offer_push && self.is_enabled() {
                for frame in self.take_pending_outbound_frames(&session_key) {
                    stream.send(BusFrame::Clipboard(frame)).await?;
                }
            }
            let notified = self.outbound_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if allow_file_offer_push && self.is_enabled() {
                for frame in self.take_pending_outbound_frames(&session_key) {
                    stream.send(BusFrame::Clipboard(frame)).await?;
                }
            }

            tokio::select! {
                biased;
                _ = ctx.cancelled() => {
                    self.purge_session(&session_key.peer_spki_sha256, session_key.session_id);
                    return Err(FoundationError::Revoked(
                        "剪贴板同步会话已断开或撤销".to_string(),
                    ));
                }
                _ = &mut notified, if allow_file_offer_push => {
                    // Top of loop drains and sends pending outbound FileOffer frames.
                }
                maybe_frame = stream.recv() => {
                    let Some(frame) = maybe_frame else {
                        self.purge_session(&session_key.peer_spki_sha256, session_key.session_id);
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
