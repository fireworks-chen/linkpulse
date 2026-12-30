//! Core `ControllerOnly` mobile FFI client runtime, callback registry, pairing, and session engine.
//!
//! Security & architectural invariants (Wave 4, Wave 5 & Wave 6 — C17, C18, C19, I20, I21, N04):
//! - Strictly `DeviceRole::ControllerOnly`: NEVER opens host/listening ports (`:48184`, `:48189`,
//!   `:48191`, `:48192`, `:48198`, `:48199`, `:48200`, `:48210`) or advertises host presence.
//! - Unified controller RSA-2048 X.509 identity (`controller_cert.pem` + `controller_key.pem` with
//!   `0600` mode on Unix + `controller_unique_id`) is persisted atomically inside `data_dir` and
//!   shared across `:48191` TLS 1.3 `BusClient` and pinned Apollo HTTPS mTLS (`linkpulse_stream::ClientIdentity`)
//!   so restarts retain the exact same SPKI and pairing credentials.
//! - LAN pairing redemption MUST present a complete 64-hex SPKI SHA-256 fingerprint and goes
//!   exclusively through `linkpulse_core::lan_pair::redeem_lan_trust_code_pinned` (TLS 1.3 + ALPN h2).
//! - `start_session_json` NEVER fabricates a local connected session: it requires a verified pinned
//!   `host_spki_sha256` (from persisted `TrustStore` or explicit pinned `host_addr` +
//!   `host_spki_sha256`), enforces N04 (`grant_token` requires a matching non-nil `session_id` or
//!   `grant_session_id`), dials a real TLS 1.3 + HTTP/2 `:48191` `BusClient::connect_pinned`
//!   connection, performs `ControlMessage::Hello` (capturing `HostCapabilities`) +
//!   `ControlMessage::AuthorizeSession`, and adopts ONLY the intersected `effective_permissions`
//!   returned by `AuthorizeResult { allowed: true }`.
//! - Real Apollo/Moonlight media negotiation & honest connectivity state (C17):
//!   - Tools-only sessions (`view == false && input == false && tools.has_any()`) connect cleanly
//!     over `:48191` with `phase: "connected"`, `bus_connected: true`, `media_connected: false`,
//!     `view_only: true`, and execute host-authorized ordinary-user tools while denying media input.
//!   - Media-requested sessions (`view == true || input == true`) run REAL SPKI-pinned Apollo mTLS
//!     HTTPS negotiation (`ApolloClient` -> `server_info_https()` verifying `PairStatus == 1` ->
//!     `app_list()` selecting Desktop / requested app -> `launch_or_resume(...)` obtaining RTSP URL
//!     + AES `rikey`/`rikey_id`) and start a live `linkpulse_stream::MoonlightSession` bridging
//!     Annex-B video frames -> `callbacks.on_video` and Opus audio packets -> `callbacks.on_audio`.
//!   - `media_connected = true` is reported ONLY when BOTH Apollo launch/resume AND
//!     `MoonlightSession::start` succeed. When negotiation fails (unreachable/unpaired/SPKI mismatch/
//!     RTSP transport failure), by default it fails closed with `session_status { phase: "error",
//!     reason: "media_negotiation_failed" }`, or when `allow_business_bus_only_fallback: true` is
//!     explicitly set (and the failure is not a TLS SPKI mismatch) it degrades honestly to
//!     `phase: "bus_only"`, `bus_connected: true`, `media_connected: false`,
//!     `effective_permissions.view = false`, `effective_permissions.input = false`.
//! - Hot-path input (`send_touch` / `send_mouse_abs` / `send_key` and internal mouse/scroll helpers)
//!   dispatches directly into the live `ActiveSession`'s attached `MoonlightSession` transport when
//!   `media_connected && !view_only && effective_permissions.input`, returning `ErrNotConnected`
//!   when disconnected/unattached and `ErrUnauthorized` when `view_only` or denied by permissions.
//! - Callbacks are stopped atomically before teardown (`seal_and_clear`) and never invoked while
//!   holding internal state mutexes (zero UAF, zero lock-order deadlocks).

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::{c_int, c_void, CString};
use std::fs;
use std::future::Future;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, RwLock, Weak};
use std::time::Duration;

use linkpulse_core::discovery::DeviceRole;
use linkpulse_core::foundation::tls::{
    normalize_spki_sha256, parse_identity_cert_and_key, verify_spki_sha256_constant_time,
};
use linkpulse_core::foundation::{BusClient, BusStream, DeviceIdentityRef, FoundationError};
use linkpulse_core::lan_pair::{
    fetch_lan_host_banner_pinned, normalize_trust_code, redeem_envelope_context,
    redeem_lan_trust_code_pinned, LanPairError, OtpEnvelopePayload,
};
use linkpulse_core::storage::{CredentialStore, FileCredentialStore};
use linkpulse_core::{
    merge_device_registry, NoopRouteLease, PreparedRoute, RouteKind, TrustOrigin, TrustStore,
    TrustedHostRecord,
};
use linkpulse_proto::{
    AudioCaptureMode, BusEventMessage, BusFrame, BusStreamKind, CandidateType, ConnectionCandidate,
    ConnectionState, ControlMessage, DeviceInfo, DeviceOs, DeviceStatus, HostCapabilities,
    HostRuntimeStatus, HostSupportLevel, LanRedeemRequest, QualityPreset, SessionPermission,
    SessionRequest, ToolCapabilities, VideoCodec, VirtualDisplayCapability,
    DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT, DEFAULT_LINKPULSE_LAN_CTRL_PORT,
    DEFAULT_LINKPULSE_RTSP_PORT, HOST_CONTRACT_VERSION,
};
use linkpulse_stream::ffi as stream_ffi;
use linkpulse_stream::otp_cipher::RsaOaepEnvelopeCipher;
use linkpulse_stream::session::recommended_bitrate_kbps;
use linkpulse_stream::{
    ApolloClient, AudioSampleSink, ClientIdentity, ConnectionEventListener, MoonlightSession,
    OpusAudioConfig, PairingCrypto, StreamConfig, StreamError, VideoFrameSink, VideoFrameType,
    VideoSetupInfo, DR_OK,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::abi::{
    LpAudioPacketCallback, LpEventCallback, LpFfiStatus, LpTouchAction, LpVideoFrameCallback,
};
use crate::tools::{map_foundation_error, ActiveSessionContext, MobileToolsBridge};

const DEFAULT_MOBILE_DEVICE_NAME: &str = "LinkPulse Mobile";
const CONTROLLER_CERT_FILENAME: &str = "controller_cert.pem";
const CONTROLLER_KEY_FILENAME: &str = "controller_key.pem";
const CONTROLLER_UNIQUE_ID_FILENAME: &str = "controller_unique_id";
const BUS_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const BUS_DISCONNECT_TIMEOUT: Duration = Duration::from_millis(250);
const APOLLO_MEDIA_TIMEOUT: Duration = Duration::from_secs(15);
const APOLLO_CANCEL_TIMEOUT: Duration = Duration::from_millis(350);
const MIN_STREAM_DIMENSION: u32 = 320;
const MAX_STREAM_WIDTH: u32 = 7680;
const MAX_STREAM_HEIGHT: u32 = 7680;
const MIN_STREAM_FPS: u32 = 15;
const MAX_STREAM_FPS: u32 = 240;

static NEXT_CALLBACK_REGISTRY_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_MOBILE_RUNTIME_ID: AtomicU64 = AtomicU64::new(1);

thread_local! {
    /// Per-(registry_id, generation_id) reentrant callback depth on the current OS thread.
    static CALLBACK_DEPTHS: RefCell<HashMap<(u64, u64), usize>> = RefCell::new(HashMap::new());
    /// Identifies when the current OS thread belongs to a specific `MobileClient`'s Tokio runtime.
    static OWNED_RUNTIME_ID: Cell<Option<u64>> = const { Cell::new(None) };
}

struct CallbackGeneration {
    id: u64,
    user_data: usize,
    on_event: LpEventCallback,
    on_video: LpVideoFrameCallback,
    on_audio: LpAudioPacketCallback,
    in_flight: AtomicUsize,
}

impl CallbackGeneration {
    fn empty(id: u64) -> Self {
        Self {
            id,
            user_data: 0,
            on_event: None,
            on_video: None,
            on_audio: None,
            in_flight: AtomicUsize::new(0),
        }
    }
}

struct CallbackInvocationGuard<'a> {
    registry: &'a CallbackRegistry,
    generation: Arc<CallbackGeneration>,
    depth_key: (u64, u64),
}

impl Drop for CallbackInvocationGuard<'_> {
    fn drop(&mut self) {
        CALLBACK_DEPTHS.with(|depths| {
            let mut map = depths.borrow_mut();
            if let Some(count) = map.get_mut(&self.depth_key) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&self.depth_key);
                }
            }
        });
        self.generation.in_flight.fetch_sub(1, Ordering::SeqCst);
        if self.registry.drain_waiters.load(Ordering::SeqCst) > 0 {
            let _guard = self
                .registry
                .drain_mu
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            self.registry.drain_cv.notify_all();
        }
    }
}

/// Thread-safe callback registry supporting generation-drained callback replacement and atomic
/// teardown sealing without holding `slot` locks across C callbacks or deadlocking on reentrant
/// `set_callbacks` / `destroy`.
pub(crate) struct CallbackRegistry {
    id: u64,
    sealed: AtomicBool,
    next_gen_id: AtomicU64,
    slot: RwLock<Arc<CallbackGeneration>>,
    drain_waiters: AtomicUsize,
    drain_mu: Mutex<Vec<Arc<CallbackGeneration>>>,
    drain_cv: Condvar,
}

impl Default for CallbackRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl CallbackRegistry {
    pub(crate) fn new() -> Self {
        Self {
            id: NEXT_CALLBACK_REGISTRY_ID.fetch_add(1, Ordering::Relaxed),
            sealed: AtomicBool::new(false),
            next_gen_id: AtomicU64::new(1),
            slot: RwLock::new(Arc::new(CallbackGeneration::empty(0))),
            drain_waiters: AtomicUsize::new(0),
            drain_mu: Mutex::new(Vec::new()),
            drain_cv: Condvar::new(),
        }
    }

    fn local_depth_for(&self, generation_id: u64) -> usize {
        CALLBACK_DEPTHS.with(|depths| {
            depths
                .borrow()
                .get(&(self.id, generation_id))
                .copied()
                .unwrap_or(0)
        })
    }

    fn acquire_invocation(&self) -> Option<CallbackInvocationGuard<'_>> {
        if self.sealed.load(Ordering::Acquire) {
            return None;
        }
        let generation = {
            let guard = self.slot.read().unwrap_or_else(|e| e.into_inner());
            if self.sealed.load(Ordering::Acquire) {
                return None;
            }
            let gen = Arc::clone(&*guard);
            // Increment `in_flight` while holding `slot.read()` so any subsequent `set()` or
            // `seal_and_clear()` acquiring `slot.write()` is guaranteed to observe this call.
            gen.in_flight.fetch_add(1, Ordering::SeqCst);
            gen
        };
        let depth_key = (self.id, generation.id);
        CALLBACK_DEPTHS.with(|depths| {
            *depths.borrow_mut().entry(depth_key).or_insert(0) += 1;
        });
        Some(CallbackInvocationGuard {
            registry: self,
            generation,
            depth_key,
        })
    }

    fn enqueue_and_drain_prior(&self, old_gen: Arc<CallbackGeneration>) {
        {
            let mut draining = self.drain_mu.lock().unwrap_or_else(|e| e.into_inner());
            if old_gen.in_flight.load(Ordering::SeqCst) > 0 {
                draining.push(old_gen);
            }
            draining.retain(|g| g.in_flight.load(Ordering::SeqCst) > 0);
            if draining.iter().all(|g| {
                g.in_flight.load(Ordering::SeqCst) <= self.local_depth_for(g.id)
            }) {
                return;
            }
        }

        struct WaiterGuard<'a>(&'a AtomicUsize);
        impl Drop for WaiterGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::SeqCst);
            }
        }
        self.drain_waiters.fetch_add(1, Ordering::SeqCst);
        let _waiter_guard = WaiterGuard(&self.drain_waiters);

        let mut draining = self.drain_mu.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            draining.retain(|g| g.in_flight.load(Ordering::SeqCst) > 0);
            let all_external_done = draining.iter().all(|g| {
                g.in_flight.load(Ordering::SeqCst) <= self.local_depth_for(g.id)
            });
            if all_external_done {
                break;
            }
            draining = self
                .drain_cv
                .wait(draining)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    pub(crate) fn set(
        &self,
        user_data: *mut c_void,
        on_event: LpEventCallback,
        on_video: LpVideoFrameCallback,
        on_audio: LpAudioPacketCallback,
    ) {
        let old_gen = {
            let mut guard = self.slot.write().unwrap_or_else(|e| e.into_inner());
            if self.sealed.load(Ordering::Acquire) {
                return;
            }
            let next_id = self.next_gen_id.fetch_add(1, Ordering::Relaxed);
            let next = Arc::new(CallbackGeneration {
                id: next_id,
                user_data: user_data as usize,
                on_event,
                on_video,
                on_audio,
                in_flight: AtomicUsize::new(0),
            });
            std::mem::replace(&mut *guard, next)
        };
        // Wait outside `slot.write()` until every external-thread callback using prior
        // `user_data` has completed so callers can safely free old context pointers immediately.
        self.enqueue_and_drain_prior(old_gen);
    }

    /// Permanently disables all callbacks and blocks until every external-thread in-flight
    /// callback invocation completes before returning, eliminating post-destroy UAF on `user_data`
    /// while never self-deadlocking on reentrant destroy.
    pub(crate) fn seal_and_clear(&self) {
        self.sealed.store(true, Ordering::SeqCst);
        let old_gen = {
            let mut guard = self.slot.write().unwrap_or_else(|e| e.into_inner());
            let next_id = self.next_gen_id.fetch_add(1, Ordering::Relaxed);
            std::mem::replace(&mut *guard, Arc::new(CallbackGeneration::empty(next_id)))
        };
        self.enqueue_and_drain_prior(old_gen);
    }

    pub(crate) fn emit_event_json(&self, event_json: &str) {
        let Some(guard) = self.acquire_invocation() else {
            return;
        };
        let Some(callback) = guard.generation.on_event else {
            return;
        };
        let sanitized = if event_json.as_bytes().contains(&0) {
            event_json.replace('\0', "")
        } else {
            event_json.to_string()
        };
        if let Ok(cstr) = CString::new(sanitized) {
            // SAFETY: `slot` read lock is already released; `guard` holds `generation.in_flight`
            // incremented so `set()` and `seal_and_clear()` wait for this external call to return
            // before returning to the foreign caller.
            unsafe {
                callback(guard.generation.user_data as *mut c_void, cstr.as_ptr());
            }
        }
    }

    pub(crate) fn emit_video_frame(&self, annex_b: &[u8], pts_us: u64, is_idr: bool) {
        if annex_b.is_empty() {
            return;
        }
        let Some(guard) = self.acquire_invocation() else {
            return;
        };
        if let Some(callback) = guard.generation.on_video {
            unsafe {
                callback(
                    guard.generation.user_data as *mut c_void,
                    annex_b.as_ptr(),
                    annex_b.len(),
                    pts_us,
                    is_idr,
                );
            }
        }
    }

    pub(crate) fn emit_audio_packet(&self, opus: &[u8], pts_us: u64) {
        if opus.is_empty() {
            return;
        }
        let Some(guard) = self.acquire_invocation() else {
            return;
        };
        if let Some(callback) = guard.generation.on_audio {
            unsafe {
                callback(
                    guard.generation.user_data as *mut c_void,
                    opus.as_ptr(),
                    opus.len(),
                    pts_us,
                );
            }
        }
    }
}

/// Authoritative per-attempt correlation and monotonic sequence tracker (I21).
pub(crate) struct MobileLifecycleTracker {
    attempt_id: Uuid,
    session_id: Uuid,
    seq: AtomicU64,
}

impl MobileLifecycleTracker {
    pub(crate) fn new(attempt_id: Uuid, session_id: Uuid) -> Self {
        Self {
            attempt_id,
            session_id,
            seq: AtomicU64::new(0),
        }
    }

    pub(crate) fn attempt_id(&self) -> Uuid {
        self.attempt_id
    }

    pub(crate) fn session_id(&self) -> Uuid {
        self.session_id
    }

    pub(crate) fn next_seq(&self) -> u64 {
        self.seq.fetch_add(1, Ordering::Relaxed) + 1
    }
}

fn default_connected_phase() -> String {
    "connected".to_string()
}

/// Extended mobile session connect request JSON extending `linkpulse_proto::SessionRequest` with
/// optional caller-provided `attempt_id` (I21), bound `session_id` / `grant_session_id` (N04),
/// direct pinned `host_addr` / `host_spki_sha256` (C17/C19), `grant_token` for `:48191`
/// `ControlMessage::AuthorizeSession`, and explicit `allow_business_bus_only_fallback` opt-in (C17).
#[derive(Debug, Clone, Deserialize)]
struct MobileSessionRequest {
    #[serde(flatten)]
    base: SessionRequest,
    #[serde(default)]
    attempt_id: Option<Uuid>,
    #[serde(default)]
    session_id: Option<Uuid>,
    #[serde(default)]
    grant_session_id: Option<Uuid>,
    #[serde(default)]
    host_addr: Option<String>,
    #[serde(default)]
    host_spki_sha256: Option<String>,
    /// Optional explicit SHA-256 SPKI pin (`spki-<64hex>`) for the host's Apollo/Sunshine `:48184`
    /// HTTPS media engine when separate from the `:48191` bus certificate (C17).
    #[serde(default)]
    media_spki_sha256: Option<String>,
    #[serde(default)]
    grant_token: Option<String>,
    #[serde(default)]
    allow_business_bus_only_fallback: bool,
    #[serde(default)]
    stream_http_port: Option<u16>,
    #[serde(default)]
    stream_https_port: Option<u16>,
    #[serde(default)]
    app_id: Option<i32>,
}

/// Mobile `NativeSessionDescriptor` JSON returned by `lp_ffi_start_session_json`.
///
/// Freezes exact field name `host_spki_sha256` across Rust, Swift, and Android (C19),
/// preserves the authoritative `attempt_id` (I21) and `session_id` (N04), and honestly reports
/// `phase`, `state`, `bus_connected`, `media_connected`, `effective_permissions`, and the
/// negotiated `video_codec` / `video_format` (C17).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MobileSessionDescriptor {
    pub session_id: Uuid,
    pub attempt_id: Uuid,
    pub target_device_id: String,
    pub quality: QualityPreset,
    pub backend: String,
    pub view_only: bool,
    pub virtual_display: bool,
    pub client_width: u32,
    pub client_height: u32,
    pub client_fps: u32,
    pub effective_permissions: SessionPermission,
    pub host_spki_sha256: String,
    #[serde(default = "default_connected_phase")]
    pub phase: String,
    #[serde(default = "default_connected_phase")]
    pub state: String,
    #[serde(default)]
    pub bus_connected: bool,
    #[serde(default)]
    pub media_connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_codec: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video_format: Option<u32>,
}

struct MediaNegotiationError {
    status: LpFfiStatus,
    reason: &'static str,
    message: String,
    allow_bus_only_fallback: bool,
}

/// Live media session transport interface backed in production by `linkpulse_stream::MoonlightSession`
/// (and cleanly mockable in unit tests to verify hot-path input dispatch & lifecycle teardown).
pub(crate) trait MediaSessionTransport: Send + Sync {
    fn is_active(&self) -> bool;

    fn send_touch_event(
        &self,
        event_type: u8,
        pointer_id: u32,
        x: f32,
        y: f32,
        pressure: f32,
    ) -> Result<(), StreamError>;

    fn send_mouse_position(
        &self,
        x: i16,
        y: i16,
        ref_width: i16,
        ref_height: i16,
    ) -> Result<(), StreamError>;

    #[allow(dead_code)]
    fn send_mouse_move(&self, dx: i16, dy: i16) -> Result<(), StreamError>;

    #[allow(dead_code)]
    fn send_mouse_button(&self, button: u8, pressed: bool) -> Result<(), StreamError>;

    #[allow(dead_code)]
    fn send_scroll(&self, delta_y: i16) -> Result<(), StreamError>;

    fn send_keyboard_vk(&self, vk: i16, pressed: bool, modifiers: u8) -> Result<(), StreamError>;

    fn stop(&self);
}

struct MoonlightMediaTransport {
    session: Arc<MoonlightSession>,
}

impl MoonlightMediaTransport {
    fn new(session: Arc<MoonlightSession>) -> Self {
        Self { session }
    }
}

impl MediaSessionTransport for MoonlightMediaTransport {
    fn is_active(&self) -> bool {
        self.session.is_active()
    }

    fn send_touch_event(
        &self,
        event_type: u8,
        pointer_id: u32,
        x: f32,
        y: f32,
        pressure: f32,
    ) -> Result<(), StreamError> {
        self.session.send_touch_event(
            event_type,
            pointer_id,
            x,
            y,
            pressure,
            0.0,
            0.0,
            stream_ffi::LI_ROT_UNKNOWN,
        )
    }

    fn send_mouse_position(
        &self,
        x: i16,
        y: i16,
        ref_width: i16,
        ref_height: i16,
    ) -> Result<(), StreamError> {
        self.session
            .send_mouse_position(x, y, ref_width, ref_height)
    }

    fn send_mouse_move(&self, dx: i16, dy: i16) -> Result<(), StreamError> {
        self.session.send_mouse_move(dx, dy)
    }

    fn send_mouse_button(&self, button: u8, pressed: bool) -> Result<(), StreamError> {
        self.session.send_mouse_button(button, pressed)
    }

    fn send_scroll(&self, delta_y: i16) -> Result<(), StreamError> {
        self.session.send_high_res_scroll(delta_y)
    }

    fn send_keyboard_vk(&self, vk: i16, pressed: bool, modifiers: u8) -> Result<(), StreamError> {
        self.session.send_keyboard_vk(vk, pressed, modifiers)
    }

    fn stop(&self) {
        self.session.stop();
    }
}

fn video_format_mask_to_codec(mask: u32) -> Option<&'static str> {
    if mask == 0 {
        return None;
    }
    if (mask & (stream_ffi::VIDEO_FORMAT_MASK_AV1 as u32)) != 0 {
        Some("av1")
    } else if (mask & (stream_ffi::VIDEO_FORMAT_MASK_H265 as u32)) != 0 {
        Some("hevc")
    } else if (mask & (stream_ffi::VIDEO_FORMAT_MASK_H264 as u32)) != 0 {
        Some("h264")
    } else {
        None
    }
}

fn video_format_mask_is_10bit(mask: u32) -> bool {
    (mask & (stream_ffi::VIDEO_FORMAT_MASK_10BIT as u32)) != 0
}

fn video_codec_to_str(codec: VideoCodec) -> &'static str {
    match codec {
        VideoCodec::H264 => "h264",
        VideoCodec::Hevc => "hevc",
        VideoCodec::Av1 => "av1",
    }
}

fn video_codec_to_default_format_mask(codec: VideoCodec) -> u32 {
    match codec {
        VideoCodec::H264 => stream_ffi::VIDEO_FORMAT_H264 as u32,
        VideoCodec::Hevc => stream_ffi::VIDEO_FORMAT_H265 as u32,
        VideoCodec::Av1 => stream_ffi::VIDEO_FORMAT_AV1_MAIN8 as u32,
    }
}

fn resolve_descriptor_video_codec_and_format(
    observed_mask: u32,
    launch_codec: VideoCodec,
) -> (String, u32) {
    if let Some(codec) = video_format_mask_to_codec(observed_mask) {
        (codec.to_string(), observed_mask)
    } else {
        (
            video_codec_to_str(launch_codec).to_string(),
            video_codec_to_default_format_mask(launch_codec),
        )
    }
}

struct MobileVideoSink {
    callbacks: Arc<CallbackRegistry>,
    tracker: Arc<MobileLifecycleTracker>,
    negotiated_video_format: Arc<AtomicU32>,
}

impl VideoFrameSink for MobileVideoSink {
    fn setup(&self, info: VideoSetupInfo) -> i32 {
        let format_mask = u32::try_from(info.video_format).unwrap_or(0);
        if let Some(codec) = video_format_mask_to_codec(format_mask) {
            self.negotiated_video_format
                .store(format_mask, Ordering::Release);
            let seq = self.tracker.next_seq();
            let ev = json!({
                "type": "video_format_negotiated",
                "attempt_id": self.tracker.attempt_id().to_string(),
                "session_id": self.tracker.session_id().to_string(),
                "seq": seq,
                "video_format": format_mask,
                "video_codec": codec,
                "width": info.width as i32,
                "height": info.height as i32,
                "fps": info.redraw_rate as i32,
                "is_10bit": video_format_mask_is_10bit(format_mask)
            })
            .to_string();
            self.callbacks.emit_event_json(&ev);
        }
        0
    }

    fn submit_decode_unit(
        &self,
        video_format: i32,
        frame_type: VideoFrameType,
        payload: &[u8],
        pts_us: u64,
    ) -> i32 {
        if self.negotiated_video_format.load(Ordering::Acquire) == 0 {
            if let Ok(mask) = u32::try_from(video_format) {
                if video_format_mask_to_codec(mask).is_some() {
                    let _ = self.negotiated_video_format.compare_exchange(
                        0,
                        mask,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    );
                }
            }
        }
        self.callbacks
            .emit_video_frame(payload, pts_us, frame_type.is_idr());
        DR_OK
    }
}

struct MobileAudioSink {
    callbacks: Arc<CallbackRegistry>,
    frame_duration_us: AtomicU64,
    next_pts_us: AtomicU64,
}

impl MobileAudioSink {
    fn new(callbacks: Arc<CallbackRegistry>) -> Self {
        Self {
            callbacks,
            frame_duration_us: AtomicU64::new(5_000),
            next_pts_us: AtomicU64::new(0),
        }
    }
}

impl AudioSampleSink for MobileAudioSink {
    fn setup(&self, config: OpusAudioConfig) -> i32 {
        if config.sample_rate > 0 && config.samples_per_frame > 0 {
            let dur_us = ((config.samples_per_frame as u64).saturating_mul(1_000_000)
                / (config.sample_rate as u64))
                .max(1_000);
            self.frame_duration_us.store(dur_us, Ordering::Release);
        }
        self.next_pts_us.store(0, Ordering::Release);
        0
    }

    fn submit_opus_packet(&self, payload: &[u8]) {
        let step = self.frame_duration_us.load(Ordering::Acquire).max(1_000);
        let pts_us = self.next_pts_us.fetch_add(step, Ordering::Relaxed);
        self.callbacks.emit_audio_packet(payload, pts_us);
    }
}

struct MobileConnectionListener {
    callbacks: Arc<CallbackRegistry>,
    tools: Arc<MobileToolsBridge>,
    session_slot: Arc<OnceLock<Weak<ActiveSession>>>,
    last_stage_failure: Arc<Mutex<Option<(String, i32)>>>,
}

impl ConnectionEventListener for MobileConnectionListener {
    fn stage_failed(&self, _stage: i32, stage_name: &str, error_code: i32) {
        if let Ok(mut guard) = self.last_stage_failure.lock() {
            *guard = Some((stage_name.to_string(), error_code));
        }
    }

    fn connection_terminated(&self, error_code: i32) {
        let Some(sess) = self.session_slot.get().and_then(|w| w.upgrade()) else {
            return;
        };
        if sess.disconnected.swap(true, Ordering::AcqRel) {
            return;
        }
        let reason = format!("media_terminated:{error_code}");
        let closed_terminals = self.tools.destroy_session_resources(sess.session_id);
        let _ = sess.cancel_tx.send(true);
        for term in closed_terminals {
            let seq = sess.tracker.next_seq();
            let t_ev = json!({
                "type": "terminal_exited",
                "attempt_id": sess.attempt_id.to_string(),
                "session_id": sess.session_id.to_string(),
                "seq": seq,
                "terminal_id": term.terminal_id,
                "target_device_id": term.target_device_id,
                "reason": reason
            })
            .to_string();
            self.callbacks.emit_event_json(&t_ev);
        }
        if let Some(ended) = sess.claim_ended_event(&reason) {
            self.callbacks.emit_event_json(&ended);
        }
    }

    fn connection_status_update(&self, status: i32) {
        let Some(sess) = self.session_slot.get().and_then(|w| w.upgrade()) else {
            return;
        };
        if !sess.is_live() {
            return;
        }
        let quality = if status == stream_ffi::CONN_STATUS_POOR {
            "poor"
        } else {
            "okay"
        };
        let seq = sess.tracker.next_seq();
        let ev = json!({
            "type": "media_connection_status",
            "attempt_id": sess.attempt_id.to_string(),
            "session_id": sess.session_id.to_string(),
            "seq": seq,
            "target_device_id": sess.target_device_id,
            "status": quality
        })
        .to_string();
        self.callbacks.emit_event_json(&ev);
    }
}

struct NegotiatedMediaSession {
    transport: Arc<dyn MediaSessionTransport>,
    apollo_for_cancel: Option<ApolloClient>,
    listener_slot: Arc<OnceLock<Weak<ActiveSession>>>,
    effective_virtual_display: bool,
    negotiated_width: u32,
    negotiated_height: u32,
    negotiated_fps: u32,
    negotiated_video_format: Arc<AtomicU32>,
    launch_codec: VideoCodec,
}

struct ActiveSession {
    session_id: Uuid,
    attempt_id: Uuid,
    target_device_id: String,
    host_spki_sha256: String,
    /// Media/descriptor read-only flag (`true` whenever media input is unavailable, including
    /// tools-only sessions, `bus_only` degraded sessions, and explicit `view_only` requests).
    view_only: bool,
    /// Tool-layer read-only gate passed to `MobileToolsBridge`: `false` for tools-only sessions
    /// and non-`view_only` `bus_only` sessions so host-authorized tools operate independently of
    /// media input availability, and `true` only when the caller requested media `view_only: true`.
    tools_read_only: bool,
    phase: String,
    bus_connected: bool,
    media_connected: bool,
    effective_permissions: SessionPermission,
    tracker: Arc<MobileLifecycleTracker>,
    bus_client: Arc<BusClient>,
    control_stream: Arc<AsyncMutex<BusStream>>,
    cancel_tx: watch::Sender<bool>,
    cancel_rx: watch::Receiver<bool>,
    disconnected: AtomicBool,
    ended_emitted: AtomicBool,
    /// Live Apollo/Moonlight media transport handle (`Some` ONLY when BOTH Apollo launch/resume
    /// AND `MoonlightSession::start` succeeded).
    media_transport: Option<Arc<dyn MediaSessionTransport>>,
    /// Best-effort Apollo `/cancel` handle retained ONLY for freshly launched non-view-only
    /// sessions so teardown cleans up the host desktop session.
    apollo_cancel: Mutex<Option<ApolloClient>>,
    events_task: Mutex<Option<JoinHandle<()>>>,
}

impl ActiveSession {
    fn is_live(&self) -> bool {
        !self.disconnected.load(Ordering::Acquire) && !*self.cancel_rx.borrow()
    }

    fn stop_media_transport(&self) {
        if let Some(ref transport) = self.media_transport {
            transport.stop();
        }
    }

    async fn stop_media_transport_async(&self) {
        if let Some(ref transport) = self.media_transport {
            let transport_owned = Arc::clone(transport);
            let _ = tokio::task::spawn_blocking(move || {
                transport_owned.stop();
            })
            .await;
        }
    }

    fn take_apollo_cancel(&self) -> Option<ApolloClient> {
        self.apollo_cancel
            .lock()
            .ok()
            .and_then(|mut guard| guard.take())
    }

    fn to_tool_context(&self, callbacks: &Arc<CallbackRegistry>) -> ActiveSessionContext {
        ActiveSessionContext {
            session_id: self.session_id,
            attempt_id: self.attempt_id,
            target_device_id: self.target_device_id.clone(),
            view_only: self.tools_read_only,
            effective_permissions: self.effective_permissions,
            bus_client: Arc::clone(&self.bus_client),
            cancel_rx: self.cancel_rx.clone(),
            tracker: Arc::clone(&self.tracker),
            callbacks: Arc::clone(callbacks),
        }
    }

    fn claim_ended_event(&self, reason: &str) -> Option<String> {
        if self.ended_emitted.swap(true, Ordering::AcqRel) {
            return None;
        }
        let seq = self.tracker.next_seq();
        Some(
            json!({
                "type": "session_ended",
                "attempt_id": self.attempt_id.to_string(),
                "session_id": self.session_id.to_string(),
                "seq": seq,
                "target_device_id": self.target_device_id,
                "reason": reason
            })
            .to_string(),
        )
    }

    fn abort_events_task(&self) {
        if let Ok(mut guard) = self.events_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

/// Serializes trust-store mutations (`redeem_lan_pair_json` commit and `revoke_host`) and
/// tracks per-key monotonic generations so concurrent redemptions or revocations across async
/// Apollo pairing are deterministically detected and rejected fail-closed.
#[derive(Default)]
struct TrustMutationState {
    next_seq: u64,
    key_seq: HashMap<String, u64>,
}

impl TrustMutationState {
    fn record_key(&mut self, key: &str, seq: u64) {
        let trimmed = key.trim();
        if !trimmed.is_empty() {
            self.key_seq.insert(trimmed.to_string(), seq);
        }
    }

    fn record_mutation(
        &mut self,
        device_id: Option<&str>,
        bus_spki: Option<&str>,
        media_spki: Option<&str>,
        raw_target: Option<&str>,
    ) {
        self.next_seq = self.next_seq.saturating_add(1);
        let seq = self.next_seq;
        if let Some(id) = device_id {
            self.record_key(id, seq);
        }
        if let Some(spki) = bus_spki {
            if let Ok(norm) = normalize_spki_sha256(spki) {
                self.record_key(&norm, seq);
            } else {
                self.record_key(spki, seq);
            }
        }
        if let Some(media) = media_spki {
            if let Ok(norm) = normalize_spki_sha256(media) {
                self.record_key(&norm, seq);
            } else {
                self.record_key(media, seq);
            }
        }
        if let Some(target) = raw_target {
            self.record_key(target, seq);
            if let Ok(norm) = normalize_spki_sha256(target) {
                self.record_key(&norm, seq);
            }
        }
    }

    fn current_seq(&self) -> u64 {
        self.next_seq
    }

    fn max_seq(&self, device_id: &str, bus_spki: &str, media_spki: Option<&str>) -> u64 {
        let mut max = self.key_seq.get(device_id).copied().unwrap_or(0);
        max = max.max(self.key_seq.get(bus_spki).copied().unwrap_or(0));
        if let Some(media) = media_spki {
            max = max.max(self.key_seq.get(media).copied().unwrap_or(0));
        }
        max
    }
}

/// Thread-safe (`Send + Sync`) mobile controller client behind opaque `LpClientHandle`.
pub(crate) struct MobileClient {
    runtime: Option<tokio::runtime::Runtime>,
    runtime_id: u64,
    #[allow(dead_code)]
    data_dir: PathBuf,
    device_id: String,
    device_name: String,
    role: DeviceRole,
    identity: DeviceIdentityRef,
    stream_identity: ClientIdentity,
    credential_store: FileCredentialStore,
    trust_store: Arc<TrustStore>,
    trust_mutation_state: Mutex<TrustMutationState>,
    callbacks: Arc<CallbackRegistry>,
    active_session: Mutex<Option<Arc<ActiveSession>>>,
    tools: Arc<MobileToolsBridge>,
}

impl Drop for MobileClient {
    fn drop(&mut self) {
        self.shutdown_internal();
    }
}

impl MobileClient {
    /// Creates a new strictly `ControllerOnly` mobile client with persistent `TrustStore`,
    /// persistent X.509 SPKI identity in `data_dir` (I20), Tokio runtime, and session-keyed tools.
    pub(crate) fn create(
        data_dir_raw: &str,
        device_name_raw: Option<&str>,
    ) -> Result<Self, LpFfiStatus> {
        let trimmed_dir = data_dir_raw.trim();
        if trimmed_dir.is_empty() || trimmed_dir.chars().any(|c| c == '\0' || c.is_control()) {
            return Err(LpFfiStatus::ErrInvalidArg);
        }

        let data_dir = PathBuf::from(trimmed_dir);
        let transfers_dir = data_dir.join("transfers");
        fs::create_dir_all(&data_dir).map_err(|_| LpFfiStatus::ErrInternal)?;
        fs::create_dir_all(&transfers_dir).map_err(|_| LpFfiStatus::ErrInternal)?;

        let device_name = device_name_raw
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.chars().any(|c| c == '\0' || c.is_control()))
            .unwrap_or(DEFAULT_MOBILE_DEVICE_NAME)
            .to_string();

        let credential_store = FileCredentialStore::new(&data_dir);
        let mut persisted = credential_store
            .load()
            .map_err(|_| LpFfiStatus::ErrInternal)?;
        // Enforce ControllerOnly invariant in persisted metadata as well.
        let needs_save = persisted.allow_remote
            || persisted.device_name.as_deref() != Some(device_name.as_str());
        persisted.allow_remote = false;
        persisted.device_name = Some(device_name.clone());
        if needs_save {
            let _ = credential_store.save(&persisted);
        }
        let device_id = persisted.device_id.clone();

        let trust_store =
            Arc::new(TrustStore::open(&data_dir).map_err(|_| LpFfiStatus::ErrInternal)?);

        // I20 & C17: Persist and reload the unified mobile controller RSA-2048 X.509 identity
        // inside `data_dir` so both `:48191` TLS 1.3 BusClient and pinned Apollo mTLS HTTPS
        // (`linkpulse_stream::ClientIdentity`) share the exact same certificate and SPKI across
        // restarts.
        let (identity, stream_identity) =
            load_or_generate_controller_identities(&data_dir, &device_id)?;

        let runtime_id = NEXT_MOBILE_RUNTIME_ID.fetch_add(1, Ordering::Relaxed);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("linkpulse-ffi")
            .on_thread_start(move || {
                OWNED_RUNTIME_ID.with(|cell| cell.set(Some(runtime_id)));
            })
            .on_thread_stop(|| {
                OWNED_RUNTIME_ID.with(|cell| cell.set(None));
            })
            .build()
            .map_err(|_| LpFfiStatus::ErrInternal)?;

        let tools = Arc::new(MobileToolsBridge::new(transfers_dir, device_id.clone()));

        let role = DeviceRole::ControllerOnly;
        debug_assert!(!role.can_host());

        Ok(Self {
            runtime: Some(runtime),
            runtime_id,
            data_dir,
            device_id,
            device_name,
            role,
            identity,
            stream_identity,
            credential_store,
            trust_store,
            trust_mutation_state: Mutex::new(TrustMutationState::default()),
            callbacks: Arc::new(CallbackRegistry::new()),
            active_session: Mutex::new(None),
            tools,
        })
    }

    pub(crate) fn shutdown_internal(&mut self) {
        // Seal callbacks FIRST so no callback can fire during or after teardown.
        self.callbacks.seal_and_clear();
        let taken = self
            .active_session
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(sess) = taken {
            self.teardown_session(sess, "client_shutdown", false);
        }
        self.tools.destroy_all_resources();
        if let Some(rt) = self.runtime.take() {
            let on_own_runtime = OWNED_RUNTIME_ID.with(|c| c.get()) == Some(self.runtime_id);
            if on_own_runtime || tokio::runtime::Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                rt.shutdown_timeout(Duration::from_secs(2));
            }
        }
    }

    fn block_on_future<F, T>(&self, fut: F) -> Result<T, LpFfiStatus>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let rt = self.runtime.as_ref().ok_or(LpFfiStatus::ErrInternal)?;
        // Reject calls originating from inside `self.runtime`'s own worker threads to prevent
        // self-deadlock or runtime-drop panics.
        if OWNED_RUNTIME_ID.with(|c| c.get()) == Some(self.runtime_id) {
            return Err(LpFfiStatus::ErrInternal);
        }
        match tokio::runtime::Handle::try_current() {
            Ok(current_handle) => {
                if current_handle.id() == rt.handle().id() {
                    return Err(LpFfiStatus::ErrInternal);
                }
                match current_handle.runtime_flavor() {
                    tokio::runtime::RuntimeFlavor::MultiThread => {
                        Ok(tokio::task::block_in_place(|| rt.block_on(fut)))
                    }
                    _ => {
                        // Calling `block_in_place` panics on `CurrentThread` runtimes and blocking
                        // a single-threaded executor risks deadlock; return a clean error instead.
                        Err(LpFfiStatus::ErrInternal)
                    }
                }
            }
            Err(_) => Ok(rt.block_on(fut)),
        }
    }

    pub(crate) fn set_callbacks(
        &self,
        user_data: *mut c_void,
        on_event: LpEventCallback,
        on_video: LpVideoFrameCallback,
        on_audio: LpAudioPacketCallback,
    ) -> LpFfiStatus {
        self.callbacks.set(user_data, on_event, on_video, on_audio);
        LpFfiStatus::Ok
    }

    pub(crate) fn list_devices_json(&self) -> Result<String, LpFfiStatus> {
        let trusted_hosts = self.trust_store.list_hosts();
        let empty_lan = HashMap::new();
        let empty_server = HashMap::new();
        let empty_server_ts = HashMap::new();
        let empty_rtt = HashMap::new();

        let active_meta = self
            .active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|s| s.is_live())
            .map(|s| (s.target_device_id.clone(), s.phase.clone()));

        let mut devices: Vec<DeviceInfo> = merge_device_registry(
            &trusted_hosts,
            &empty_lan,
            &empty_server,
            &empty_server_ts,
            &empty_rtt,
            &self.device_id,
        )
        .into_iter()
        .map(|view| view.device)
        .collect();

        if let Some((ref target_id, ref phase)) = active_meta {
            for dev in &mut devices {
                if &dev.device_id == target_id {
                    dev.status = DeviceStatus::InSession;
                    dev.connection_label = if phase == "bus_only" {
                        "仅业务总线连接中".to_string()
                    } else {
                        "会话连接中".to_string()
                    };
                }
            }
        }

        serde_json::to_string(&devices).map_err(|_| LpFfiStatus::ErrInternal)
    }

    pub(crate) fn get_auth_state_json(&self) -> Result<String, LpFfiStatus> {
        let persisted = self.credential_store.load().unwrap_or_default();
        let live_state = self
            .active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|s| s.is_live())
            .map(|s| (s.bus_connected, s.media_connected, s.phase.clone()));

        let (connection_state, bus_connected, media_connected, session_phase) = match live_state {
            Some((bus, media, phase)) => (ConnectionState::Connected, bus, media, phase),
            None => (
                ConnectionState::Disconnected,
                false,
                false,
                "disconnected".to_string(),
            ),
        };
        let authenticated = persisted.access_token.is_some() && persisted.user.is_some();

        // Superset of `linkpulse_core::AuthSessionState` (compatible with Rust, Kotlin, and Swift
        // decoders) while exposing the persisted controller SPKI identity and honest connectivity.
        let payload = json!({
            "authenticated": authenticated,
            "server_url": persisted.server_url,
            "user": persisted.user,
            "connection_state": connection_state,
            "bus_connected": bus_connected,
            "media_connected": media_connected,
            "session_phase": session_phase,
            "device_id": self.device_id,
            "device_name": self.device_name,
            "spki_sha256": self.identity.spki_sha256,
            "role": "controller_only",
            "trusted_host_count": self.trust_store.list_hosts().len()
        });

        serde_json::to_string(&payload).map_err(|_| LpFfiStatus::ErrInternal)
    }

    pub(crate) fn get_capabilities_json(&self) -> Result<String, LpFfiStatus> {
        serde_json::to_string(&self.build_controller_capabilities())
            .map_err(|_| LpFfiStatus::ErrInternal)
    }

    fn build_controller_capabilities(&self) -> HostCapabilities {
        debug_assert_eq!(self.role, DeviceRole::ControllerOnly);
        HostCapabilities {
            contract_version: HOST_CONTRACT_VERSION,
            support_level: HostSupportLevel::ControllerOnlyFallback,
            virtual_display: VirtualDisplayCapability::Unsupported,
            audio_capture: AudioCaptureMode::Disabled,
            codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
            supports_hevc_10bit: true,
            supports_av1: false,
            supports_yuv444: false,
            supports_sas: false,
            supports_per_client_virtual_display: false,
            max_width: 3840,
            max_height: 2160,
            max_fps: 120,
            stream_http_port: DEFAULT_LINKPULSE_HTTP_PORT,
            stream_https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
            lan_ctrl_port: DEFAULT_LINKPULSE_LAN_CTRL_PORT,
            rtsp_port: DEFAULT_LINKPULSE_RTSP_PORT,
            gpu_adapter: None,
            media_spki_sha256: None,
            tools: ToolCapabilities {
                bus_tls_h2: true,
                terminal: true,
                port_mapping: false,
                clipboard_text: true,
                clipboard_files: false,
                file_transfer: true,
                drag_drop: false,
                host_send_float: false,
            },
        }
    }

    pub(crate) fn redeem_lan_pair_json(
        &self,
        target_addr_raw: &str,
        code_raw: &str,
        expected_spki_raw: &str,
    ) -> Result<String, LpFfiStatus> {
        // Strict pre-flight validation BEFORE any network connection or byte leaves the device.
        let normalized_expected_spki =
            normalize_spki_sha256(expected_spki_raw).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        let normalized_code = normalize_trust_code(code_raw);
        if normalized_code.len() != 6 || !normalized_code.chars().all(|c| c.is_ascii_alphanumeric())
        {
            return Err(LpFfiStatus::ErrInvalidArg);
        }
        let (host, port) = parse_target_addr(target_addr_raw)?;

        let client_cert_pem = self
            .identity
            .cert_pem
            .clone()
            .ok_or(LpFfiStatus::ErrInternal)?;

        // Capture global monotonic trust mutation sequence BEFORE the first network operation
        // so revocations or concurrent redemptions arriving during banner retrieval, code
        // redemption, or Apollo pairing are deterministically detected and rejected fail-closed.
        let pre_banner_seq = {
            let guard = self
                .trust_mutation_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.current_seq()
        };

        // Step 1: Fetch SPKI-pinned `:48191` host banner over TLS 1.3 + ALPN `h2` BEFORE
        // transmitting a single byte of the 6-digit trust code. Resolves authoritative host OS
        // and split-cert `:48184` media SPKI (`capabilities.media_spki_sha256`).
        let host_for_banner = host.clone();
        let spki_for_banner = normalized_expected_spki.clone();
        let banner = self
            .block_on_future(async move {
                fetch_lan_host_banner_pinned(&host_for_banner, port, &spki_for_banner).await
            })?
            .map_err(map_lan_pair_error)?;

        let banner_spki = normalize_spki_sha256(&banner.host_spki_sha256)
            .map_err(|_| LpFfiStatus::ErrUnauthorized)?;
        if !verify_spki_sha256_constant_time(&banner_spki, &normalized_expected_spki) {
            return Err(LpFfiStatus::ErrUnauthorized);
        }
        if banner.device_id.trim().is_empty()
            || banner.device_id.trim() != banner.device_id
            || banner.device_id.chars().any(|c| c == '\0' || c.is_control())
        {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        let expected_media_spki = match banner.capabilities.media_spki_sha256.as_deref() {
            Some(raw) => normalize_spki_sha256(raw).map_err(|_| LpFfiStatus::ErrUnauthorized)?,
            None => normalized_expected_spki.clone(),
        };

        let existing_before_redeem = {
            let guard = self
                .trust_mutation_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if guard.max_seq(
                &banner.device_id,
                &normalized_expected_spki,
                Some(&expected_media_spki),
            ) > pre_banner_seq
            {
                return Err(LpFfiStatus::ErrUnauthorized);
            }
            let existing = self.trust_store.get_host(&banner.device_id);
            if let Some(ref rec) = existing {
                verify_existing_host_trust_record(rec, &normalized_expected_spki)?;
            }
            existing
        };

        // Step 2: Redeem the 6-digit trust code over the verified SPKI-pinned TLS 1.3 channel.
        let req = LanRedeemRequest {
            code: normalized_code.clone(),
            client_device_id: self.device_id.clone(),
            client_name: self.device_name.clone(),
            client_os: mobile_controller_os(),
            client_spki_sha256: self.identity.spki_sha256.clone(),
            client_cert_pem,
            account_assertion: None,
        };

        let host_for_req = host.clone();
        let spki_for_req = normalized_expected_spki.clone();
        let redeemed = self
            .block_on_future(async move {
                redeem_lan_trust_code_pinned(&host_for_req, port, &spki_for_req, &req).await
            })?
            .map_err(map_lan_pair_error)?;

        let redeemed_spki = normalize_spki_sha256(&redeemed.host_spki_sha256)
            .map_err(|_| LpFfiStatus::ErrUnauthorized)?;
        if !verify_spki_sha256_constant_time(&redeemed_spki, &normalized_expected_spki) {
            return Err(LpFfiStatus::ErrUnauthorized);
        }
        if redeemed.host_device_id.trim().is_empty() || redeemed.host_device_id != banner.device_id
        {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        // Fail fast before Apollo pairing if trust state was modified or revoked since pre-banner.
        {
            let guard = self
                .trust_mutation_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let current = self.trust_store.get_host(&redeemed.host_device_id);
            let seq_now = guard.max_seq(
                &redeemed.host_device_id,
                &normalized_expected_spki,
                Some(&expected_media_spki),
            );
            if current != existing_before_redeem || seq_now > pre_banner_seq {
                return Err(LpFfiStatus::ErrUnauthorized);
            }
            if let Some(ref rec) = current {
                verify_existing_host_trust_record(rec, &normalized_expected_spki)?;
            }
        }

        // Step 3: Unseal the RSA-OAEP-SHA256 + AES-256-GCM OTP envelope using the shared
        // zero-Tauri cipher (strictly rejecting weak legacy algorithms, expired tickets, and
        // invalid payloads).
        let otp_context = redeem_envelope_context(&normalized_code, &normalized_expected_spki);
        let otp_cipher = RsaOaepEnvelopeCipher::new(Arc::new(self.stream_identity.clone()));
        let otp_plaintext = otp_cipher
            .open_envelope_bytes(
                &redeemed.otp_envelope,
                &self.identity.spki_sha256,
                &otp_context,
            )
            .map_err(|_| LpFfiStatus::ErrUnauthorized)?;
        let otp_payload: OtpEnvelopePayload =
            serde_json::from_slice(&otp_plaintext).map_err(|_| LpFfiStatus::ErrUnauthorized)?;
        let now = HostRuntimeStatus::unsupported("").updated_at;
        if otp_payload.fallback_pin_only
            || otp_payload.pin.trim().is_empty()
            || otp_payload.passphrase.trim().is_empty()
            || otp_payload.expires_at <= now
            || redeemed.otp_envelope.expires_at <= now
        {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        // Step 4: Execute strict SPKI-pinned Apollo mTLS OTP pairing (`pair_with_otp_strict`)
        // against the host's media ports before writing anything to `TrustStore`.
        let stream_http_port = if redeemed.stream_http_port > 0 {
            redeemed.stream_http_port
        } else if banner.stream_http_port > 0 {
            banner.stream_http_port
        } else {
            DEFAULT_LINKPULSE_HTTP_PORT
        };
        let stream_https_port = if redeemed.stream_https_port > 0 {
            redeemed.stream_https_port
        } else if banner.stream_https_port > 0 {
            banner.stream_https_port
        } else {
            DEFAULT_LINKPULSE_HTTPS_PORT
        };

        let host_for_pair = host.clone();
        let device_name_for_pair = self.device_name.clone();
        let stream_identity_for_pair = self.stream_identity.clone();
        let expected_media_for_pair = expected_media_spki.clone();
        let otp_pin = otp_payload.pin;
        let otp_passphrase = otp_payload.passphrase;
        let paired = self.block_on_future(async move {
            let apollo = ApolloClient::new(
                &host_for_pair,
                stream_http_port,
                stream_https_port,
                stream_identity_for_pair,
            )
            .map_err(|_| LpFfiStatus::ErrInternal)?
            .with_device_name(&device_name_for_pair)
            .try_with_pinned_server_spki(&expected_media_for_pair)
            .map_err(|_| LpFfiStatus::ErrUnauthorized)?;

            tokio::time::timeout(
                APOLLO_MEDIA_TIMEOUT,
                apollo.pair_with_otp_strict(&otp_pin, &otp_passphrase, &expected_media_for_pair),
            )
            .await
            .map_err(|_| LpFfiStatus::ErrNotConnected)?
            .map_err(map_apollo_pair_error)
        })??;

        let verified_media_spki = normalize_spki_sha256(&paired.server_spki_sha256)
            .map_err(|_| LpFfiStatus::ErrUnauthorized)?;
        if !verify_spki_sha256_constant_time(&verified_media_spki, &expected_media_spki) {
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        // Step 5: Atomically revalidate TrustStore state under `trust_mutation_state` (rejecting
        // intervening replacement or revocation across async Apollo pairing), persist BOTH verified
        // bus SPKI (`:48191`) and verified media SPKI (`:48184`), then emit `host_paired`.
        let trusted_at = HostRuntimeStatus::unsupported("").updated_at;
        let last_known_addr = format_host_port(&host, stream_http_port);

        let record = {
            let mut guard = self
                .trust_mutation_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let current_existing = self.trust_store.get_host(&redeemed.host_device_id);
            let seq_now = guard.max_seq(
                &redeemed.host_device_id,
                &normalized_expected_spki,
                Some(&verified_media_spki),
            );
            if current_existing != existing_before_redeem || seq_now > pre_banner_seq {
                return Err(LpFfiStatus::ErrUnauthorized);
            }
            if let Some(ref rec) = current_existing {
                verify_existing_host_trust_record(rec, &normalized_expected_spki)?;
            }

            let record = TrustedHostRecord {
                device_id: redeemed.host_device_id.clone(),
                name: redeemed.host_device_name.clone(),
                os: banner.os,
                spki_sha256: normalized_expected_spki,
                media_spki_sha256: Some(verified_media_spki),
                origin: TrustOrigin::LanOtpQr,
                last_known_addr: Some(last_known_addr),
                stream_http_port: Some(stream_http_port),
                stream_https_port: Some(stream_https_port),
                lan_ctrl_port: Some(port),
                mac_address: current_existing.and_then(|e| e.mac_address),
                account_id: None,
                trusted_at,
                last_connected_at: None,
            };

            self.trust_store
                .upsert_host(record.clone())
                .map_err(|_| LpFfiStatus::ErrInternal)?;
            guard.record_mutation(
                Some(&record.device_id),
                Some(&record.spki_sha256),
                record.media_spki_sha256.as_deref(),
                None,
            );
            record
        };

        let event_json = json!({
            "type": "host_paired",
            "device_id": record.device_id,
            "name": record.name,
            "host_spki_sha256": record.spki_sha256,
            "spki_sha256": record.spki_sha256,
            "media_spki_sha256": record.media_spki_sha256,
            "origin": "lan_otp_qr",
            "stream_http_port": record.stream_http_port,
            "stream_https_port": record.stream_https_port,
            "lan_ctrl_port": record.lan_ctrl_port
        })
        .to_string();
        self.callbacks.emit_event_json(&event_json);

        serde_json::to_string(&record).map_err(|_| LpFfiStatus::ErrInternal)
    }

    pub(crate) fn revoke_host(&self, device_id_raw: &str) -> LpFfiStatus {
        let target = device_id_raw.trim();
        if target.is_empty() || target.chars().any(|c| c == '\0' || c.is_control()) {
            return LpFfiStatus::ErrInvalidArg;
        }

        let removed = {
            let mut guard = self
                .trust_mutation_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut removed = match self.trust_store.remove_host(target) {
                Ok(rec) => rec,
                Err(_) => return LpFfiStatus::ErrInternal,
            };
            if removed.is_none() {
                if let Ok(norm_spki) = normalize_spki_sha256(target) {
                    if let Some(found) = self.trust_store.get_host_by_spki(&norm_spki) {
                        removed = match self.trust_store.remove_host(&found.device_id) {
                            Ok(rec) => rec,
                            Err(_) => return LpFfiStatus::ErrInternal,
                        };
                    }
                }
            }
            guard.record_mutation(
                removed.as_ref().map(|r| r.device_id.as_str()),
                removed.as_ref().map(|r| r.spki_sha256.as_str()),
                removed
                    .as_ref()
                    .and_then(|r| r.media_spki_sha256.as_deref()),
                Some(target),
            );
            removed
        };

        let canonical_device_id = removed
            .as_ref()
            .map(|r| r.device_id.as_str())
            .unwrap_or(target);
        let removed_spki = removed.as_ref().map(|r| r.spki_sha256.as_str());

        // Disconnect active session and tear down ALL session-owned resources immediately if it
        // targets the revoked host or its SPKI.
        let matching_session = {
            let mut guard = self.active_session.lock().unwrap_or_else(|e| e.into_inner());
            let should_disconnect = guard.as_ref().is_some_and(|sess| {
                sess.target_device_id == target
                    || sess.target_device_id == canonical_device_id
                    || removed_spki.is_some_and(|spki| {
                        verify_spki_sha256_constant_time(&sess.host_spki_sha256, spki)
                    })
                    || verify_spki_sha256_constant_time(&sess.host_spki_sha256, target)
            });
            if should_disconnect {
                guard.take()
            } else {
                None
            }
        };

        if let Some(sess) = matching_session {
            self.teardown_session(sess, "host_revoked", true);
        }

        let revoked_ev = json!({
            "type": "host_revoked",
            "device_id": canonical_device_id,
            "removed": removed.is_some()
        })
        .to_string();
        self.callbacks.emit_event_json(&revoked_ev);

        LpFfiStatus::Ok
    }

    pub(crate) fn start_session_json(
        &self,
        session_request_json: &str,
    ) -> Result<String, LpFfiStatus> {
        let req: MobileSessionRequest =
            serde_json::from_str(session_request_json).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        validate_session_request(&req.base)?;

        // N04: Require a matching non-nil `session_id` / `grant_session_id` whenever
        // `grant_token` is supplied so server-issued SessionGrants always bind to their exact ID.
        let (session_id, grant_token) = resolve_session_id_and_grant_token(&req)?;

        // C17: Distinguish tools-only bus sessions (`view == false && input == false && tools.has_any()`)
        // from media-requested sessions (`view == true || input == true`).
        let (requested_permissions, requested_media) = resolve_requested_permissions(&req.base)?;
        let target_device_id = req.base.target_device_id.trim().to_string();
        let attempt_id = req.attempt_id.unwrap_or_else(Uuid::new_v4);
        let tracker = Arc::new(MobileLifecycleTracker::new(attempt_id, session_id));

        // C17 / C19: Require a verified pinned `host_spki_sha256` from persisted `TrustStore` or
        // explicit direct-pinned `host_addr` + `host_spki_sha256`. NEVER fabricate a local session.
        let trusted_record = self.trust_store.get_host(&target_device_id);
        let pinned_spki = match resolve_pinned_host_spki(
            trusted_record.as_ref(),
            req.host_spki_sha256.as_deref(),
        ) {
            Ok(spki) => spki,
            Err((status, reason, message)) => {
                self.emit_session_failure(&tracker, &target_device_id, reason, &message);
                return Err(status);
            }
        };

        let (dial_host, bus_port, stream_http_port, stream_https_port) =
            match resolve_bus_endpoint(trusted_record.as_ref(), req.host_addr.as_deref()) {
                Ok(endpoint) => endpoint,
                Err((status, reason, message)) => {
                    self.emit_session_failure(&tracker, &target_device_id, reason, &message);
                    return Err(status);
                }
            };

        // I20: Tear down any existing session and destroy ALL its session-owned resources
        // (terminals, clipboard streams, active transfers, bus connection) on replacement.
        let previous = self
            .active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(old_sess) = previous {
            self.teardown_session(old_sess, "replaced_by_new_session", true);
        }

        // Emit `connecting` BEFORE network negotiation (C17), using the exact authoritative
        // `attempt_id` (I21) and bound `session_id` (N04).
        let connecting_seq = tracker.next_seq();
        let connecting_event = json!({
            "type": "session_status",
            "attempt_id": attempt_id.to_string(),
            "session_id": session_id.to_string(),
            "seq": connecting_seq,
            "target_device_id": target_device_id,
            "phase": "connecting",
            "state": "connecting",
            "bus_connected": false,
            "media_connected": false,
            "view_only": !requested_media || req.base.view_only || !requested_permissions.input,
            "message": "正在建立 TLS 1.3 SPKI 固定加密总线会话"
        })
        .to_string();
        self.callbacks.emit_event_json(&connecting_event);

        // Perform real TLS 1.3 + HTTP/2 `:48191` `BusClient::connect_pinned`, `Hello`, and
        // `AuthorizeSession` negotiation against the target host.
        let identity = self.identity.clone();
        let local_caps = self.build_controller_capabilities();
        let pinned_for_connect = pinned_spki.clone();
        let route = PreparedRoute {
            dial_host: dial_host.clone(),
            stream_http_port,
            stream_https_port,
            lan_ctrl_port: bus_port,
            kind: RouteKind::LanDirect,
            is_remote: false,
            mtu_packet_size: 1392,
            candidate: ConnectionCandidate {
                candidate_type: if dial_host.contains(':') {
                    CandidateType::LanIpv6
                } else {
                    CandidateType::LanIpv4
                },
                addr: format_host_port(&dial_host, bus_port),
                priority: 100,
            },
            transport_name: "mobile-ffi-bus-pinned",
            lease: Box::new(NoopRouteLease),
        };

        let negotiation_result = self.block_on_future(async move {
            negotiate_pinned_bus_session(
                route,
                identity,
                pinned_for_connect,
                local_caps,
                session_id,
                grant_token,
                requested_permissions,
            )
            .await
        })?;

        let (
            bus_client,
            control_stream,
            events_stream,
            host_effective_permissions,
            host_caps,
            verified_spki,
        ) = match negotiation_result {
            Ok(negotiated) => negotiated,
            Err((status, reason, message)) => {
                self.emit_session_failure(&tracker, &target_device_id, reason, &message);
                return Err(status);
            }
        };

        // Adopt ONLY the strict intersection of requested permissions and host-granted
        // `effective_permissions` (keeping tools-only scope independent of media `view_only`).
        let mut effective_permissions = requested_permissions.intersect(&host_effective_permissions);
        if requested_media && req.base.view_only {
            effective_permissions.input = false;
            effective_permissions.tools.clipboard_write = false;
            effective_permissions.tools.file_upload = false;
            effective_permissions.tools.terminal = false;
            effective_permissions.tools.port_mapping = false;
        }
        if !effective_permissions.view
            && !effective_permissions.input
            && !effective_permissions.tools.has_any()
        {
            self.disconnect_uninstalled_bus(
                bus_client,
                control_stream,
                "empty_effective_permissions",
            );
            drop(events_stream);
            self.emit_session_failure(
                &tracker,
                &target_device_id,
                "empty_effective_permissions",
                "主机授权的有效权限交集为空，已拒绝连接",
            );
            return Err(LpFfiStatus::ErrUnauthorized);
        }

        // Resolve authoritative Apollo HTTP/HTTPS ports from explicit request override -> live
        // authenticated `Hello` HostCapabilities -> persisted TrustStore / defaults.
        let apollo_http_port = req
            .stream_http_port
            .filter(|&p| p > 0)
            .or_else(|| (host_caps.stream_http_port > 0).then_some(host_caps.stream_http_port))
            .unwrap_or(stream_http_port);
        let apollo_https_port = req
            .stream_https_port
            .filter(|&p| p > 0)
            .or_else(|| (host_caps.stream_https_port > 0).then_some(host_caps.stream_https_port))
            .unwrap_or(stream_https_port);

        // C17: Execute REAL SPKI-pinned Apollo mTLS HTTPS negotiation + MoonlightSession startup
        // whenever media is requested (`view || input`). Never falsely report `phase: "connected"`
        // or `media_connected: true` unless BOTH Apollo launch/resume AND MoonlightSession succeed.
        let (
            phase,
            bus_connected,
            media_connected,
            effective_view_only,
            tools_read_only,
            status_reason,
            status_message,
            negotiated_media,
            descriptor_virtual_display,
            descriptor_width,
            descriptor_height,
            descriptor_fps,
        ) = if !requested_media {
            // Pure `:48191` tools-only bus session: no media requested, bus is authenticated and live.
            effective_permissions.view = false;
            effective_permissions.input = false;
            (
                "connected".to_string(),
                true,
                false,
                true,
                false,
                None,
                "移动端业务总线工具会话已完成鉴权并连接".to_string(),
                None,
                false,
                req.base.client_width,
                req.base.client_height,
                req.base.client_fps,
            )
        } else {
            let media_view_only = req.base.view_only || !effective_permissions.input;
            let dial_host_for_media = dial_host.clone();
            // C17: Resolve Apollo `:48184` HTTPS SPKI pin cleanly for BOTH split-cert desktop
            // hosts and single-cert hosts while strictly rejecting any caller-supplied
            // `req.media_spki_sha256` that conflicts with authenticated Hello or persisted trust.
            let spki_for_media = match resolve_pinned_media_spki(
                req.media_spki_sha256.as_deref(),
                host_caps.media_spki_sha256.as_deref(),
                trusted_record.as_ref(),
                &verified_spki,
            ) {
                Ok(spki) => spki,
                Err((status, reason, message)) => {
                    self.disconnect_uninstalled_bus(bus_client, control_stream, reason);
                    drop(events_stream);
                    self.emit_media_negotiation_failure(
                        &tracker,
                        &target_device_id,
                        reason,
                        &message,
                    );
                    return Err(status);
                }
            };
            let stream_identity_for_media = self.stream_identity.clone();
            let device_name_for_media = self.device_name.clone();
            let req_base_for_media = req.base.clone();
            let host_caps_for_media = host_caps.clone();
            let requested_app_id = req.app_id;
            let callbacks_for_media = Arc::clone(&self.callbacks);
            let tools_for_media = Arc::clone(&self.tools);
            let tracker_for_media = Arc::clone(&tracker);

            let media_res = self.block_on_future(async move {
                negotiate_apollo_moonlight_media(
                    dial_host_for_media,
                    apollo_http_port,
                    apollo_https_port,
                    spki_for_media,
                    stream_identity_for_media,
                    device_name_for_media,
                    req_base_for_media,
                    requested_app_id,
                    effective_permissions,
                    media_view_only,
                    host_caps_for_media,
                    callbacks_for_media,
                    tools_for_media,
                    tracker_for_media,
                )
                .await
            })?;

            match media_res {
                Ok(media) => {
                    let vdisp = media.effective_virtual_display;
                    let width = media.negotiated_width;
                    let height = media.negotiated_height;
                    let fps = media.negotiated_fps;
                    (
                        "connected".to_string(),
                        true,
                        true,
                        media_view_only,
                        req.base.view_only,
                        None,
                        "移动端主控 Apollo/Moonlight 媒体与业务总线会话已完成鉴权并连接"
                            .to_string(),
                        Some(media),
                        vdisp,
                        width,
                        height,
                        fps,
                    )
                }
                Err(media_err) => {
                    if !req.allow_business_bus_only_fallback || !media_err.allow_bus_only_fallback {
                        // Fail closed when media was required (or TLS SPKI pin mismatch occurred).
                        self.disconnect_uninstalled_bus(
                            bus_client,
                            control_stream,
                            media_err.reason,
                        );
                        drop(events_stream);
                        self.emit_media_negotiation_failure(
                            &tracker,
                            &target_device_id,
                            media_err.reason,
                            &media_err.message,
                        );
                        return Err(media_err.status);
                    }

                    // Caller explicitly opted into `allow_business_bus_only_fallback: true`:
                    // degrade honestly to `phase: "bus_only"` and strip media view/input perms.
                    effective_permissions.view = false;
                    effective_permissions.input = false;
                    (
                        "bus_only".to_string(),
                        true,
                        false,
                        true,
                        req.base.view_only,
                        Some(media_err.reason),
                        format!(
                            "媒体通道未协商建立（{}），已按显式回退策略降级为仅 :48191 业务总线模式",
                            media_err.message
                        ),
                        None,
                        false,
                        req.base.client_width,
                        req.base.client_height,
                        req.base.client_fps,
                    )
                }
            }
        };

        let (descriptor_video_codec, descriptor_video_format) = if media_connected {
            if let Some(media) = negotiated_media.as_ref() {
                let observed_mask = media.negotiated_video_format.load(Ordering::Acquire);
                let (codec, fmt_mask) =
                    resolve_descriptor_video_codec_and_format(observed_mask, media.launch_codec);
                (Some(codec), Some(fmt_mask))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        let descriptor = MobileSessionDescriptor {
            session_id,
            attempt_id,
            target_device_id: target_device_id.clone(),
            quality: req.base.quality,
            backend: mobile_gpu_backend_label().to_string(),
            view_only: effective_view_only,
            virtual_display: descriptor_virtual_display,
            client_width: descriptor_width,
            client_height: descriptor_height,
            client_fps: descriptor_fps,
            effective_permissions,
            host_spki_sha256: verified_spki.clone(),
            phase: phase.clone(),
            state: phase.clone(),
            bus_connected,
            media_connected,
            video_codec: descriptor_video_codec,
            video_format: descriptor_video_format,
        };

        let descriptor_json =
            serde_json::to_string(&descriptor).map_err(|_| LpFfiStatus::ErrInternal)?;

        let (media_transport, apollo_for_cancel, listener_slot) = match negotiated_media {
            Some(m) => (
                Some(m.transport),
                m.apollo_for_cancel,
                Some(m.listener_slot),
            ),
            None => (None, None, None),
        };

        let (cancel_tx, cancel_rx) = watch::channel(false);
        let new_session = Arc::new(ActiveSession {
            session_id,
            attempt_id,
            target_device_id: target_device_id.clone(),
            host_spki_sha256: verified_spki,
            view_only: effective_view_only,
            tools_read_only,
            phase: phase.clone(),
            bus_connected,
            media_connected,
            effective_permissions,
            tracker: Arc::clone(&tracker),
            bus_client: Arc::new(bus_client),
            control_stream: Arc::new(AsyncMutex::new(control_stream)),
            cancel_tx,
            cancel_rx,
            disconnected: AtomicBool::new(false),
            ended_emitted: AtomicBool::new(false),
            media_transport,
            apollo_cancel: Mutex::new(apollo_for_cancel),
            events_task: Mutex::new(None),
        });

        if let Some(slot) = listener_slot {
            let _ = slot.set(Arc::downgrade(&new_session));
        }

        // Monitor host-initiated disconnect / revocation on the opened `Events` stream.
        if let Some(rt) = self.runtime.as_ref() {
            let events_session = Arc::clone(&new_session);
            let events_callbacks = Arc::clone(&self.callbacks);
            let events_tools = Arc::clone(&self.tools);
            let handle = rt.spawn(async move {
                run_events_monitor(events_stream, events_session, events_callbacks, events_tools)
                    .await;
            });
            *new_session
                .events_task
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = Some(handle);
        }

        {
            let mut guard = self.active_session.lock().unwrap_or_else(|e| e.into_inner());
            *guard = Some(new_session);
        }

        // Emit honest post-negotiation `session_status` (`connected` for tools-only / negotiated
        // media, or `bus_only` for explicit degraded business-bus fallback).
        let connected_seq = tracker.next_seq();
        let mut status_payload = json!({
            "type": "session_status",
            "attempt_id": attempt_id.to_string(),
            "session_id": session_id.to_string(),
            "seq": connected_seq,
            "target_device_id": descriptor.target_device_id,
            "phase": phase,
            "state": descriptor.state,
            "bus_connected": bus_connected,
            "media_connected": media_connected,
            "view_only": descriptor.view_only,
            "host_spki_sha256": descriptor.host_spki_sha256,
            "effective_permissions": descriptor.effective_permissions,
            "message": status_message
        });
        if let Some(reason) = status_reason {
            if let Some(obj) = status_payload.as_object_mut() {
                obj.insert("reason".to_string(), json!(reason));
            }
        }
        if let Some(ref vc) = descriptor.video_codec {
            if let Some(obj) = status_payload.as_object_mut() {
                obj.insert("video_codec".to_string(), json!(vc));
            }
        }
        if let Some(vf) = descriptor.video_format {
            if let Some(obj) = status_payload.as_object_mut() {
                obj.insert("video_format".to_string(), json!(vf));
            }
        }
        self.callbacks.emit_event_json(&status_payload.to_string());

        Ok(descriptor_json)
    }

    pub(crate) fn stop_session(&self) -> LpFfiStatus {
        let taken = self
            .active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(sess) = taken {
            self.teardown_session(sess, "stopped_by_user", true);
        }
        LpFfiStatus::Ok
    }

    /// Hot-path touch dispatch directly into the live `MoonlightSession` input channel (C17).
    ///
    /// Enforces:
    /// 1. Strict parameter bounds (`LpFfiStatus::ErrInvalidArg`).
    /// 2. Live authenticated session (`LpFfiStatus::ErrNotConnected`).
    /// 3. Non-view-only + host-granted `effective_permissions.input` (`LpFfiStatus::ErrUnauthorized`).
    /// 4. Attached live `MoonlightSession` transport (`LpFfiStatus::ErrNotConnected` if unattached
    ///    or inactive; forwards to `LiSendTouchEvent` and maps real `StreamError` return codes).
    pub(crate) fn send_touch(
        &self,
        pointer_id: u32,
        action_raw: c_int,
        x_norm: f32,
        y_norm: f32,
        pressure: f32,
    ) -> LpFfiStatus {
        let Some(event_type) = map_touch_action_to_moonlight(action_raw) else {
            return LpFfiStatus::ErrInvalidArg;
        };
        if !(0.0..=1.0).contains(&x_norm)
            || !(0.0..=1.0).contains(&y_norm)
            || !(0.0..=1.0).contains(&pressure)
        {
            return LpFfiStatus::ErrInvalidArg;
        }

        let transport = match self.active_media_input_transport() {
            Ok(t) => t,
            Err(status) => return status,
        };
        match transport.send_touch_event(event_type, pointer_id, x_norm, y_norm, pressure) {
            Ok(()) => LpFfiStatus::Ok,
            Err(err) => map_stream_input_error(&err),
        }
    }

    /// Hot-path absolute mouse dispatch directly into `MoonlightSession::send_mouse_position` (C17).
    pub(crate) fn send_mouse_abs(
        &self,
        x: i16,
        y: i16,
        ref_width: i16,
        ref_height: i16,
    ) -> LpFfiStatus {
        if ref_width <= 0 || ref_height <= 0 || x < 0 || y < 0 || x > ref_width || y > ref_height {
            return LpFfiStatus::ErrInvalidArg;
        }

        let transport = match self.active_media_input_transport() {
            Ok(t) => t,
            Err(status) => return status,
        };
        match transport.send_mouse_position(x, y, ref_width, ref_height) {
            Ok(()) => LpFfiStatus::Ok,
            Err(err) => map_stream_input_error(&err),
        }
    }

    /// Hot-path keyboard dispatch directly into `MoonlightSession::send_keyboard_vk` (C17).
    pub(crate) fn send_key(&self, vk_code: i16, pressed: bool, modifiers: u8) -> LpFfiStatus {
        if vk_code <= 0 || vk_code > 0xFF {
            return LpFfiStatus::ErrInvalidArg;
        }

        let transport = match self.active_media_input_transport() {
            Ok(t) => t,
            Err(status) => return status,
        };
        match transport.send_keyboard_vk(vk_code, pressed, modifiers) {
            Ok(()) => LpFfiStatus::Ok,
            Err(err) => map_stream_input_error(&err),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn send_mouse_move(&self, dx: i16, dy: i16) -> LpFfiStatus {
        let transport = match self.active_media_input_transport() {
            Ok(t) => t,
            Err(status) => return status,
        };
        match transport.send_mouse_move(dx, dy) {
            Ok(()) => LpFfiStatus::Ok,
            Err(err) => map_stream_input_error(&err),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn send_mouse_button(&self, button: u8, pressed: bool) -> LpFfiStatus {
        if !(1..=5).contains(&button) {
            return LpFfiStatus::ErrInvalidArg;
        }
        let transport = match self.active_media_input_transport() {
            Ok(t) => t,
            Err(status) => return status,
        };
        match transport.send_mouse_button(button, pressed) {
            Ok(()) => LpFfiStatus::Ok,
            Err(err) => map_stream_input_error(&err),
        }
    }

    #[allow(dead_code)]
    pub(crate) fn send_mouse_scroll(&self, delta_y: i16) -> LpFfiStatus {
        let transport = match self.active_media_input_transport() {
            Ok(t) => t,
            Err(status) => return status,
        };
        match transport.send_scroll(delta_y) {
            Ok(()) => LpFfiStatus::Ok,
            Err(err) => map_stream_input_error(&err),
        }
    }

    fn active_media_input_transport(&self) -> Result<Arc<dyn MediaSessionTransport>, LpFfiStatus> {
        let guard = self.active_session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sess) = guard.as_ref() else {
            return Err(LpFfiStatus::ErrNotConnected);
        };
        if !sess.is_live() {
            return Err(LpFfiStatus::ErrNotConnected);
        }
        if sess.view_only || !sess.effective_permissions.input {
            return Err(LpFfiStatus::ErrUnauthorized);
        }
        if !sess.media_connected {
            return Err(LpFfiStatus::ErrNotConnected);
        }
        let Some(ref transport) = sess.media_transport else {
            return Err(LpFfiStatus::ErrNotConnected);
        };
        if !transport.is_active() {
            return Err(LpFfiStatus::ErrNotConnected);
        }
        Ok(Arc::clone(transport))
    }

    fn disconnect_uninstalled_bus(
        &self,
        bus_client: BusClient,
        mut control_stream: BusStream,
        reason: &str,
    ) {
        if self.runtime.is_some() {
            let reason_owned = reason.to_string();
            let _ = self.block_on_future(async move {
                let _ = tokio::time::timeout(BUS_DISCONNECT_TIMEOUT, async move {
                    let _ = bus_client
                        .disconnect(&mut control_stream, Some(reason_owned))
                        .await;
                })
                .await;
            });
        }
    }

    fn active_session_context(&self) -> Option<ActiveSessionContext> {
        let guard = self.active_session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref()?;
        if !sess.is_live() {
            return None;
        }
        Some(sess.to_tool_context(&self.callbacks))
    }

    fn emit_media_negotiation_failure(
        &self,
        tracker: &MobileLifecycleTracker,
        target_device_id: &str,
        reason: &str,
        message: &str,
    ) {
        let status_err_seq = tracker.next_seq();
        let status_err_event = json!({
            "type": "session_status",
            "attempt_id": tracker.attempt_id().to_string(),
            "session_id": tracker.session_id().to_string(),
            "seq": status_err_seq,
            "target_device_id": target_device_id,
            "phase": "error",
            "state": "error",
            "bus_connected": false,
            "media_connected": false,
            "reason": reason,
            "message": message
        })
        .to_string();
        self.callbacks.emit_event_json(&status_err_event);

        self.emit_session_failure(tracker, target_device_id, reason, message);
    }

    fn emit_session_failure(
        &self,
        tracker: &MobileLifecycleTracker,
        target_device_id: &str,
        reason: &str,
        message: &str,
    ) {
        let err_seq = tracker.next_seq();
        let err_event = json!({
            "type": "error",
            "attempt_id": tracker.attempt_id().to_string(),
            "session_id": tracker.session_id().to_string(),
            "seq": err_seq,
            "target_device_id": target_device_id,
            "phase": "error",
            "state": "disconnected",
            "bus_connected": false,
            "media_connected": false,
            "reason": reason,
            "message": message
        })
        .to_string();
        self.callbacks.emit_event_json(&err_event);

        let disc_seq = tracker.next_seq();
        let disc_event = json!({
            "type": "session_status",
            "attempt_id": tracker.attempt_id().to_string(),
            "session_id": tracker.session_id().to_string(),
            "seq": disc_seq,
            "target_device_id": target_device_id,
            "phase": "disconnected",
            "state": "disconnected",
            "bus_connected": false,
            "media_connected": false,
            "reason": reason,
            "message": message
        })
        .to_string();
        self.callbacks.emit_event_json(&disc_event);
    }

    fn teardown_session(&self, sess: Arc<ActiveSession>, reason: &str, emit_events: bool) {
        sess.disconnected.store(true, Ordering::Release);
        sess.abort_events_task();

        // Stop any live MoonlightSession media transport first (outside internal locks).
        sess.stop_media_transport();

        // Destroy ALL session-owned resources keyed by `session_id` immediately (I20).
        let closed_terminals = self.tools.destroy_session_resources(sess.session_id);
        let _ = sess.cancel_tx.send(true);

        // Best-effort Apollo `/cancel` (only if we freshly launched a non-view-only host session)
        // and graceful Control Disconnect over `:48191` before dropping `BusClient`.
        if self.runtime.is_some() {
            let apollo_cancel = sess.take_apollo_cancel();
            let bus_client = Arc::clone(&sess.bus_client);
            let control_stream = Arc::clone(&sess.control_stream);
            let reason_owned = reason.to_string();
            let _ = self.block_on_future(async move {
                if let Some(apollo) = apollo_cancel {
                    let _ = tokio::time::timeout(APOLLO_CANCEL_TIMEOUT, apollo.cancel_session())
                        .await;
                }
                let _ = tokio::time::timeout(BUS_DISCONNECT_TIMEOUT, async move {
                    let mut ctrl = control_stream.lock().await;
                    let _ = bus_client.disconnect(&mut ctrl, Some(reason_owned)).await;
                })
                .await;
            });
        }

        if emit_events {
            for term in closed_terminals {
                let seq = sess.tracker.next_seq();
                let ev = json!({
                    "type": "terminal_exited",
                    "attempt_id": sess.attempt_id.to_string(),
                    "session_id": sess.session_id.to_string(),
                    "seq": seq,
                    "terminal_id": term.terminal_id,
                    "target_device_id": term.target_device_id,
                    "reason": reason
                })
                .to_string();
                self.callbacks.emit_event_json(&ev);
            }

            if let Some(ended_json) = sess.claim_ended_event(reason) {
                self.callbacks.emit_event_json(&ended_json);
            }
        }
    }

    pub(crate) fn clipboard_sync_text(&self, target_device_id: &str, text: &str) -> LpFfiStatus {
        let session = self.active_session_context();
        let tools = Arc::clone(&self.tools);
        let target_owned = target_device_id.to_string();
        let text_owned = text.to_string();
        let session_meta = session
            .as_ref()
            .map(|s| (s.attempt_id, s.session_id, Arc::clone(&s.tracker)));

        let receipt = match self.block_on_future(async move {
            tools
                .clipboard_sync_text(&target_owned, &text_owned, session)
                .await
        }) {
            Ok(Ok(r)) => r,
            Ok(Err(status)) | Err(status) => return status,
        };

        let (attempt_str, session_str, seq) = match session_meta {
            Some((a, s, tracker)) => (Some(a.to_string()), Some(s.to_string()), tracker.next_seq()),
            None => (None, None, receipt.seq),
        };
        let ev = json!({
            "type": "clipboard_synced",
            "attempt_id": attempt_str,
            "session_id": session_str,
            "seq": seq,
            "target_device_id": target_device_id.trim(),
            "clipboard_seq": receipt.seq,
            "sha256": receipt.sha256,
            "byte_len": receipt.byte_len,
            "deduplicated": receipt.deduplicated
        })
        .to_string();
        self.callbacks.emit_event_json(&ev);
        LpFfiStatus::Ok
    }

    pub(crate) fn file_transfer_enqueue_json(
        &self,
        transfer_request_json: &str,
    ) -> Result<String, LpFfiStatus> {
        let session = self.active_session_context();
        let tools = Arc::clone(&self.tools);
        let req_owned = transfer_request_json.to_string();
        let session_meta = session
            .as_ref()
            .map(|s| (s.attempt_id, s.session_id, Arc::clone(&s.tracker)));

        let item = self.block_on_future(async move {
            tools.execute_file_transfer(&req_owned, session).await
        })??;

        let item_json = serde_json::to_string(&item).map_err(|_| LpFfiStatus::ErrInternal)?;
        let (attempt_str, session_str, seq) = match session_meta {
            Some((a, s, tracker)) => (Some(a.to_string()), Some(s.to_string()), tracker.next_seq()),
            None => (None, None, 0),
        };
        let ev = json!({
            "type": "transfer_complete",
            "attempt_id": attempt_str,
            "session_id": session_str,
            "seq": seq,
            "transfer_id": item.transfer_id.to_string(),
            "file_name": item.file_name,
            "remote_path": item.remote_path,
            "total_bytes": item.total_bytes,
            "transferred_bytes": item.transferred_bytes,
            "sha256": item.sha256,
            "state": item.state,
            "transfer_item": item
        })
        .to_string();
        self.callbacks.emit_event_json(&ev);

        Ok(item_json)
    }

    pub(crate) fn terminal_open_json(
        &self,
        open_request_json: &str,
    ) -> Result<String, LpFfiStatus> {
        let session = self.active_session_context();
        let tools = Arc::clone(&self.tools);
        let req_owned = open_request_json.to_string();
        let session_meta = session
            .as_ref()
            .map(|s| (s.attempt_id, s.session_id, Arc::clone(&s.tracker)));

        let info = self.block_on_future(async move {
            tools.terminal_open(&req_owned, session).await
        })??;

        let session_json = serde_json::to_string(&info).map_err(|_| LpFfiStatus::ErrInternal)?;
        let (attempt_str, session_str, seq) = match session_meta {
            Some((a, s, tracker)) => (Some(a.to_string()), Some(s.to_string()), tracker.next_seq()),
            None => (None, None, 0),
        };
        let ev = json!({
            "type": "terminal_opened",
            "attempt_id": attempt_str,
            "session_id": session_str,
            "seq": seq,
            "terminal_id": info.terminal_id,
            "target_device_id": info.target_device_id,
            "shell": info.shell,
            "pid": info.pid,
            "cols": info.cols,
            "rows": info.rows
        })
        .to_string();
        self.callbacks.emit_event_json(&ev);

        Ok(session_json)
    }

    pub(crate) fn terminal_write_b64(&self, terminal_id: &str, data_b64: &str) -> LpFfiStatus {
        let session = self.active_session_context();
        let tools = Arc::clone(&self.tools);
        let tid_owned = terminal_id.to_string();
        let b64_owned = data_b64.to_string();
        match self.block_on_future(async move {
            tools
                .terminal_write_b64(&tid_owned, &b64_owned, session)
                .await
        }) {
            Ok(Ok(_)) => LpFfiStatus::Ok,
            Ok(Err(status)) | Err(status) => status,
        }
    }

    pub(crate) fn terminal_resize(&self, terminal_id: &str, cols: u16, rows: u16) -> LpFfiStatus {
        let session = self.active_session_context();
        let tools = Arc::clone(&self.tools);
        let tid_owned = terminal_id.to_string();
        match self.block_on_future(async move {
            tools.terminal_resize(&tid_owned, cols, rows, session).await
        }) {
            Ok(Ok(())) => LpFfiStatus::Ok,
            Ok(Err(status)) | Err(status) => status,
        }
    }

    pub(crate) fn terminal_close(&self, terminal_id: &str) -> LpFfiStatus {
        let session = self.active_session_context();
        let tools = Arc::clone(&self.tools);
        let tid_owned = terminal_id.to_string();
        let session_meta = session
            .as_ref()
            .map(|s| (s.attempt_id, s.session_id, Arc::clone(&s.tracker)));

        let info = match self
            .block_on_future(async move { tools.terminal_close(&tid_owned, session).await })
        {
            Ok(Ok(info)) => info,
            Ok(Err(status)) | Err(status) => return status,
        };

        let (attempt_str, session_str, seq) = match session_meta {
            Some((a, s, tracker)) => (Some(a.to_string()), Some(s.to_string()), tracker.next_seq()),
            None => (None, None, 0),
        };
        let ev = json!({
            "type": "terminal_exited",
            "attempt_id": attempt_str,
            "session_id": session_str,
            "seq": seq,
            "terminal_id": info.terminal_id,
            "target_device_id": info.target_device_id,
            "reason": "closed_by_controller"
        })
        .to_string();
        self.callbacks.emit_event_json(&ev);
        LpFfiStatus::Ok
    }
}

async fn negotiate_pinned_bus_session(
    route: PreparedRoute,
    identity: DeviceIdentityRef,
    expected_host_spki: String,
    local_caps: HostCapabilities,
    session_id: Uuid,
    grant_token: Option<String>,
    requested_permissions: SessionPermission,
) -> Result<
    (
        BusClient,
        BusStream,
        BusStream,
        SessionPermission,
        HostCapabilities,
        String,
    ),
    (LpFfiStatus, &'static str, String),
> {
    let connect_res = tokio::time::timeout(
        BUS_CONNECT_TIMEOUT,
        BusClient::connect_pinned(&route, &identity, &expected_host_spki),
    )
    .await;

    let bus_client = match connect_res {
        Ok(Ok(client)) => client,
        Ok(Err(err)) => {
            let reason = match &err {
                FoundationError::Unauthorized(_) => "spki_or_tls_auth_failed",
                FoundationError::Revoked(_) => "host_revoked",
                _ => "host_unreachable",
            };
            return Err((map_foundation_error(err), reason, "TLS 1.3 总线连接失败".to_string()));
        }
        Err(_) => {
            return Err((
                LpFfiStatus::ErrNotConnected,
                "connect_timeout",
                "连接目标主机 :48191 总线超时".to_string(),
            ));
        }
    };

    // Double-check the server's verified TLS peer certificate SPKI against our pin.
    if !verify_spki_sha256_constant_time(&bus_client.server_spki_sha256, &expected_host_spki) {
        return Err((
            LpFfiStatus::ErrUnauthorized,
            "spki_mismatch",
            "服务端证书 SPKI 与固定指纹不一致，已拒绝连接".to_string(),
        ));
    }
    let verified_spki = normalize_spki_sha256(&bus_client.server_spki_sha256)
        .map_err(|_| (LpFfiStatus::ErrUnauthorized, "invalid_host_spki", "服务端 SPKI 格式异常".to_string()))?;

    let mut control = tokio::time::timeout(
        BUS_CONNECT_TIMEOUT,
        bus_client.open_stream(BusStreamKind::Control),
    )
    .await
    .map_err(|_| {
        (
            LpFfiStatus::ErrNotConnected,
            "control_stream_timeout",
            "打开 Control 总线流超时".to_string(),
        )
    })?
    .map_err(|err| {
        let reason = match &err {
            FoundationError::Unauthorized(_) => "control_unauthorized",
            FoundationError::Revoked(_) => "session_revoked",
            _ => "control_open_failed",
        };
        (map_foundation_error(err), reason, "打开 Control 流失败".to_string())
    })?;

    let hello_reply = tokio::time::timeout(
        BUS_CONNECT_TIMEOUT,
        bus_client.hello(&mut control, local_caps),
    )
    .await
    .map_err(|_| {
        (
            LpFfiStatus::ErrNotConnected,
            "hello_timeout",
            "总线 Hello 握手超时".to_string(),
        )
    })?
    .map_err(|err| {
        let reason = match &err {
            FoundationError::Unauthorized(_) => "hello_unauthorized",
            FoundationError::Revoked(_) => "controller_revoked",
            _ => "hello_failed",
        };
        (map_foundation_error(err), reason, "总线 Hello 握手失败".to_string())
    })?;

    let host_capabilities = match hello_reply {
        ControlMessage::Hello {
            spki_sha256,
            capabilities,
            ..
        } => {
            if !verify_spki_sha256_constant_time(&spki_sha256, &verified_spki) {
                return Err((
                    LpFfiStatus::ErrUnauthorized,
                    "hello_spki_mismatch",
                    "主机 Hello 声明的 SPKI 与 TLS 证书指纹不一致".to_string(),
                ));
            }
            capabilities
        }
        other => {
            return Err((
                LpFfiStatus::ErrInternal,
                "unexpected_hello_reply",
                format!("收到非预期 Hello 响应: {other:?}"),
            ));
        }
    };

    let auth_reply = tokio::time::timeout(
        BUS_CONNECT_TIMEOUT,
        bus_client.authorize_session(&mut control, session_id, grant_token, requested_permissions),
    )
    .await
    .map_err(|_| {
        (
            LpFfiStatus::ErrNotConnected,
            "authorize_timeout",
            "会话授权协商超时".to_string(),
        )
    })?
    .map_err(|err| {
        let reason = match &err {
            FoundationError::Unauthorized(_) => "authorize_denied",
            FoundationError::Revoked(_) => "controller_revoked",
            _ => "authorize_failed",
        };
        (map_foundation_error(err), reason, "会话授权失败".to_string())
    })?;

    let host_effective_permissions = match auth_reply {
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions,
            ..
        } => {
            if !effective_permissions.view
                && !effective_permissions.input
                && !effective_permissions.tools.has_any()
            {
                return Err((
                    LpFfiStatus::ErrUnauthorized,
                    "empty_effective_permissions",
                    "主机授权的有效权限交集为空，已拒绝连接".to_string(),
                ));
            }
            effective_permissions
        }
        ControlMessage::AuthorizeResult {
            allowed: false,
            reason,
            ..
        } => {
            return Err((
                LpFfiStatus::ErrUnauthorized,
                "authorize_denied",
                reason.unwrap_or_else(|| "主机拒绝会话授权请求".to_string()),
            ));
        }
        other => {
            return Err((
                LpFfiStatus::ErrInternal,
                "unexpected_authorize_reply",
                format!("收到非预期授权响应: {other:?}"),
            ));
        }
    };

    let events_stream = tokio::time::timeout(
        BUS_CONNECT_TIMEOUT,
        bus_client.open_stream(BusStreamKind::Events),
    )
    .await
    .map_err(|_| {
        (
            LpFfiStatus::ErrNotConnected,
            "events_stream_timeout",
            "打开 Events 总线流超时".to_string(),
        )
    })?
    .map_err(|err| {
        (
            map_foundation_error(err),
            "events_open_failed",
            "打开 Events 总线流失败".to_string(),
        )
    })?;

    Ok((
        bus_client,
        control,
        events_stream,
        host_effective_permissions,
        host_capabilities,
        verified_spki,
    ))
}

async fn run_events_monitor(
    mut events_stream: BusStream,
    session: Arc<ActiveSession>,
    callbacks: Arc<CallbackRegistry>,
    tools: Arc<MobileToolsBridge>,
) {
    let mut cancel_rx = session.cancel_rx.clone();
    loop {
        let maybe_frame = tokio::select! {
            biased;
            _ = wait_watch_true(&mut cancel_rx) => return,
            frame = events_stream.recv() => frame,
        };
        let Some(frame) = maybe_frame else {
            break;
        };
        if let BusFrame::Events(ev) = frame {
            match ev {
                BusEventMessage::PeerDisconnected { reason, .. } => {
                    session.disconnected.store(true, Ordering::Release);
                    session.stop_media_transport_async().await;
                    let closed_terminals = tools.destroy_session_resources(session.session_id);
                    let _ = session.cancel_tx.send(true);
                    for term in closed_terminals {
                        let seq = session.tracker.next_seq();
                        let t_ev = json!({
                            "type": "terminal_exited",
                            "attempt_id": session.attempt_id.to_string(),
                            "session_id": session.session_id.to_string(),
                            "seq": seq,
                            "terminal_id": term.terminal_id,
                            "target_device_id": term.target_device_id,
                            "reason": reason
                        })
                        .to_string();
                        callbacks.emit_event_json(&t_ev);
                    }
                    if let Some(ended) = session.claim_ended_event(&reason) {
                        callbacks.emit_event_json(&ended);
                    }
                    return;
                }
                BusEventMessage::Notice { message, .. } => {
                    let seq = session.tracker.next_seq();
                    let notice = json!({
                        "type": "notice",
                        "attempt_id": session.attempt_id.to_string(),
                        "session_id": session.session_id.to_string(),
                        "seq": seq,
                        "target_device_id": session.target_device_id,
                        "message": message
                    })
                    .to_string();
                    callbacks.emit_event_json(&notice);
                }
                _ => {}
            }
        }
    }

    // Remote host closed the Events stream (e.g. revocation or server shutdown).
    if !*session.cancel_rx.borrow() {
        session.disconnected.store(true, Ordering::Release);
        session.stop_media_transport_async().await;
        let closed_terminals = tools.destroy_session_resources(session.session_id);
        let _ = session.cancel_tx.send(true);
        for term in closed_terminals {
            let seq = session.tracker.next_seq();
            let t_ev = json!({
                "type": "terminal_exited",
                "attempt_id": session.attempt_id.to_string(),
                "session_id": session.session_id.to_string(),
                "seq": seq,
                "terminal_id": term.terminal_id,
                "target_device_id": term.target_device_id,
                "reason": "remote_disconnected"
            })
            .to_string();
            callbacks.emit_event_json(&t_ev);
        }
        if let Some(ended) = session.claim_ended_event("remote_disconnected") {
            callbacks.emit_event_json(&ended);
        }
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

/// Loads the persisted unified mobile controller X.509 certificate + RSA-2048 private key +
/// GameStream `unique_id` from `data_dir`, or generates and atomically persists a fresh identity
/// (`0600` on private key on Unix) on first launch.
///
/// The exact same X.509 certificate and private key back both `:48191` TLS 1.3 `BusClient`
/// (`DeviceIdentityRef`) and SPKI-pinned Apollo mTLS HTTPS (`linkpulse_stream::ClientIdentity`).
///
/// Fails closed if only one of the identity files exists or the stored PEM material is corrupted,
/// preventing silent random identity rotation on launch (I20).
fn load_or_generate_controller_identities(
    data_dir: &Path,
    device_id: &str,
) -> Result<(DeviceIdentityRef, ClientIdentity), LpFfiStatus> {
    let cert_path = data_dir.join(CONTROLLER_CERT_FILENAME);
    let key_path = data_dir.join(CONTROLLER_KEY_FILENAME);
    let uid_path = data_dir.join(CONTROLLER_UNIQUE_ID_FILENAME);

    let cert_exists = cert_path.exists();
    let key_exists = key_path.exists();

    if cert_exists && key_exists {
        let cert_pem = fs::read_to_string(&cert_path).map_err(|_| LpFfiStatus::ErrInternal)?;
        let key_pem = fs::read_to_string(&key_path).map_err(|_| LpFfiStatus::ErrInternal)?;
        let candidate = DeviceIdentityRef {
            device_id: device_id.to_string(),
            spki_sha256: String::new(),
            cert_pem: Some(cert_pem.clone()),
            key_pem: Some(key_pem.clone()),
        };
        let (_, _, computed_spki) =
            parse_identity_cert_and_key(&candidate).map_err(|_| LpFfiStatus::ErrInternal)?;

        let unique_id = fs::read_to_string(&uid_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| s.len() == 16 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .unwrap_or_else(|| {
                let derived = derive_unique_id_from_spki(&computed_spki);
                let _ = write_file_atomic(&uid_path, derived.as_bytes(), false);
                derived
            });

        let stream_identity = ClientIdentity::from_pem(unique_id, cert_pem.clone(), key_pem.clone())
            .map_err(|_| LpFfiStatus::ErrInternal)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
        }

        return Ok((
            DeviceIdentityRef {
                device_id: device_id.to_string(),
                spki_sha256: computed_spki,
                cert_pem: Some(cert_pem),
                key_pem: Some(key_pem),
            },
            stream_identity,
        ));
    }

    if cert_exists != key_exists {
        // Partial / corrupted identity state: fail closed instead of silently rotating keys.
        return Err(LpFfiStatus::ErrInternal);
    }

    let stream_identity =
        ClientIdentity::generate_ephemeral().map_err(|_| LpFfiStatus::ErrInternal)?;
    let cert_pem = stream_identity.cert_pem().to_string();
    let key_pem = stream_identity.key_pem().to_string();
    let unique_id = stream_identity.unique_id().to_string();

    let candidate = DeviceIdentityRef {
        device_id: device_id.to_string(),
        spki_sha256: String::new(),
        cert_pem: Some(cert_pem.clone()),
        key_pem: Some(key_pem.clone()),
    };
    let (_, _, computed_spki) =
        parse_identity_cert_and_key(&candidate).map_err(|_| LpFfiStatus::ErrInternal)?;

    write_file_atomic(&key_path, key_pem.as_bytes(), true).map_err(|_| LpFfiStatus::ErrInternal)?;
    write_file_atomic(&cert_path, cert_pem.as_bytes(), false)
        .map_err(|_| LpFfiStatus::ErrInternal)?;
    write_file_atomic(&uid_path, unique_id.as_bytes(), false)
        .map_err(|_| LpFfiStatus::ErrInternal)?;

    Ok((
        DeviceIdentityRef {
            device_id: device_id.to_string(),
            spki_sha256: computed_spki,
            cert_pem: Some(cert_pem),
            key_pem: Some(key_pem),
        },
        stream_identity,
    ))
}

#[cfg(test)]
fn load_or_generate_controller_identity(
    data_dir: &Path,
    device_id: &str,
) -> Result<DeviceIdentityRef, LpFfiStatus> {
    load_or_generate_controller_identities(data_dir, device_id).map(|(id, _)| id)
}

fn derive_unique_id_from_spki(spki: &str) -> String {
    let hex_part = spki.strip_prefix("spki-").unwrap_or(spki);
    let mut out: String = hex_part
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(16)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    while out.len() < 16 {
        out.push('0');
    }
    out
}

fn write_file_atomic(path: &Path, data: &[u8], restrict_private: bool) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let tmp_name = format!(
        ".{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("identity"),
        std::process::id(),
        Uuid::new_v4().simple()
    );
    let tmp_path = path.with_file_name(tmp_name);

    let res = (|| -> std::io::Result<()> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::OpenOptionsExt;
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            opts.mode(if restrict_private { 0o600 } else { 0o644 });
            opts.open(&tmp_path)?
        };
        #[cfg(not(unix))]
        let mut file = {
            let _ = restrict_private;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp_path)?
        };

        file.write_all(data)?;
        file.sync_all()?;

        #[cfg(unix)]
        if restrict_private {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600))?;
        }
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    res
}

fn verify_existing_host_trust_record(
    existing: &TrustedHostRecord,
    expected_bus_spki: &str,
) -> Result<(), LpFfiStatus> {
    // Reject blank or malformed persisted bus SPKI consistently with `resolve_pinned_host_spki`.
    let norm_existing =
        normalize_spki_sha256(&existing.spki_sha256).map_err(|_| LpFfiStatus::ErrUnauthorized)?;
    if !verify_spki_sha256_constant_time(&norm_existing, expected_bus_spki) {
        return Err(LpFfiStatus::ErrUnauthorized);
    }
    if let Some(ref raw_media) = existing.media_spki_sha256 {
        normalize_spki_sha256(raw_media).map_err(|_| LpFfiStatus::ErrUnauthorized)?;
    }
    Ok(())
}

fn resolve_pinned_media_spki(
    explicit_media_spki: Option<&str>,
    hello_media_spki: Option<&str>,
    trusted_record: Option<&TrustedHostRecord>,
    verified_bus_spki: &str,
) -> Result<String, (LpFfiStatus, &'static str, String)> {
    let explicit_norm = match explicit_media_spki {
        Some(raw) => Some(normalize_spki_sha256(raw).map_err(|_| {
            (
                LpFfiStatus::ErrUnauthorized,
                "invalid_media_spki_pin",
                "请求中的 media_spki_sha256 格式无效，已按 Fail-Closed 拒绝".to_string(),
            )
        })?),
        None => None,
    };

    let hello_norm = match hello_media_spki {
        Some(raw) => Some(normalize_spki_sha256(raw).map_err(|_| {
            (
                LpFfiStatus::ErrUnauthorized,
                "invalid_media_spki_pin",
                "目标主机 Hello 广播的媒体通道 SPKI 指纹格式无效，已按 Fail-Closed 拒绝"
                    .to_string(),
            )
        })?),
        None => None,
    };

    let trusted_media_norm = match trusted_record.and_then(|rec| rec.media_spki_sha256.as_deref()) {
        Some(raw) => Some(normalize_spki_sha256(raw).map_err(|_| {
            (
                LpFfiStatus::ErrUnauthorized,
                "corrupted_trust_media_spki",
                "本地 TrustStore 中的主机媒体通道 SPKI 无效，已按 Fail-Closed 拒绝连接"
                    .to_string(),
            )
        })?),
        None => None,
    };

    if let Some(ref explicit) = explicit_norm {
        if let Some(ref hello) = hello_norm {
            if !verify_spki_sha256_constant_time(explicit, hello) {
                return Err((
                    LpFfiStatus::ErrUnauthorized,
                    "media_spki_mismatch",
                    "请求的 media_spki_sha256 与已鉴权总线 Hello 广播的媒体通道 SPKI 不匹配，已按 Fail-Closed 拒绝"
                        .to_string(),
                ));
            }
        }
        if let Some(ref persisted) = trusted_media_norm {
            if !verify_spki_sha256_constant_time(explicit, persisted) {
                return Err((
                    LpFfiStatus::ErrUnauthorized,
                    "media_spki_mismatch",
                    "请求的 media_spki_sha256 与本地信任库已固定的媒体通道 SPKI 不匹配，已按 Fail-Closed 拒绝"
                        .to_string(),
                ));
            }
        } else if hello_norm.is_none() && trusted_record.is_some() {
            if !verify_spki_sha256_constant_time(explicit, verified_bus_spki) {
                return Err((
                    LpFfiStatus::ErrUnauthorized,
                    "media_spki_mismatch",
                    "请求的 media_spki_sha256 与本地已信任单证书主机的固定 SPKI 不匹配，已按 Fail-Closed 拒绝"
                        .to_string(),
                ));
            }
        }
        return Ok(explicit.clone());
    }

    Ok(hello_norm
        .or(trusted_media_norm)
        .unwrap_or_else(|| verified_bus_spki.to_string()))
}

fn resolve_pinned_host_spki(
    trusted: Option<&TrustedHostRecord>,
    explicit_spki: Option<&str>,
) -> Result<String, (LpFfiStatus, &'static str, String)> {
    let explicit_norm = match explicit_spki.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(normalize_spki_sha256(raw).map_err(|_| {
            (
                LpFfiStatus::ErrInvalidArg,
                "invalid_host_spki",
                "请求中的 host_spki_sha256 格式无效（必须为完整 64 位十六进制 SHA-256）".to_string(),
            )
        })?),
        None => None,
    };

    match (trusted, explicit_norm) {
        (Some(rec), Some(explicit)) => {
            let trusted_norm = normalize_spki_sha256(&rec.spki_sha256).map_err(|_| {
                (
                    LpFfiStatus::ErrUnauthorized,
                    "corrupted_trust_spki",
                    "本地 TrustStore 中的主机 SPKI 无效，已按 Fail-Closed 拒绝连接".to_string(),
                )
            })?;
            if !verify_spki_sha256_constant_time(&trusted_norm, &explicit) {
                return Err((
                    LpFfiStatus::ErrUnauthorized,
                    "spki_mismatch",
                    "请求的 host_spki_sha256 与本地信任库固定指纹不匹配".to_string(),
                ));
            }
            Ok(trusted_norm)
        }
        (Some(rec), None) => normalize_spki_sha256(&rec.spki_sha256).map_err(|_| {
            (
                LpFfiStatus::ErrUnauthorized,
                "corrupted_trust_spki",
                "本地 TrustStore 中的主机 SPKI 无效，已按 Fail-Closed 拒绝连接".to_string(),
            )
        }),
        (None, Some(explicit)) => Ok(explicit),
        (None, None) => Err((
            LpFfiStatus::ErrUnauthorized,
            "untrusted_host",
            "目标主机未配对且未提供固定 host_spki_sha256，拒绝无指纹固定连接".to_string(),
        )),
    }
}

fn resolve_bus_endpoint(
    trusted: Option<&TrustedHostRecord>,
    explicit_addr: Option<&str>,
) -> Result<(String, u16, u16, u16), (LpFfiStatus, &'static str, String)> {
    let stream_http_port = trusted
        .and_then(|r| r.stream_http_port)
        .unwrap_or(DEFAULT_LINKPULSE_HTTP_PORT);
    let stream_https_port = trusted
        .and_then(|r| r.stream_https_port)
        .unwrap_or(DEFAULT_LINKPULSE_HTTPS_PORT);

    if let Some(raw_addr) = explicit_addr.map(str::trim).filter(|s| !s.is_empty()) {
        let (host, port) = parse_target_addr(raw_addr).map_err(|status| {
            (
                status,
                "invalid_host_addr",
                "无效的 host_addr 目标地址".to_string(),
            )
        })?;
        return Ok((host, port, stream_http_port, stream_https_port));
    }

    let Some(rec) = trusted else {
        return Err((
            LpFfiStatus::ErrNotConnected,
            "missing_host_addr",
            "直连固定模式必须提供 host_addr".to_string(),
        ));
    };

    let Some(last_addr) = rec
        .last_known_addr
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err((
            LpFfiStatus::ErrNotConnected,
            "missing_host_addr",
            "信任库记录缺少主机地址，无法连接 :48191 总线".to_string(),
        ));
    };

    let (host, parsed_port) = parse_target_addr(last_addr).map_err(|status| {
        (
            status,
            "invalid_host_addr",
            "信任库记录中的主机地址格式无效".to_string(),
        )
    })?;
    let bus_port = rec
        .lan_ctrl_port
        .filter(|&p| p > 0)
        .unwrap_or_else(|| {
            if parsed_port == DEFAULT_LINKPULSE_HTTP_PORT || parsed_port == stream_http_port {
                DEFAULT_LINKPULSE_LAN_CTRL_PORT
            } else {
                parsed_port
            }
        });

    Ok((host, bus_port, stream_http_port, stream_https_port))
}

fn validate_session_request(req: &SessionRequest) -> Result<(), LpFfiStatus> {
    let target = req.target_device_id.trim();
    if target.is_empty() || target.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(LpFfiStatus::ErrInvalidArg);
    }
    if !(MIN_STREAM_DIMENSION..=MAX_STREAM_WIDTH).contains(&req.client_width)
        || !(MIN_STREAM_DIMENSION..=MAX_STREAM_HEIGHT).contains(&req.client_height)
        || !(MIN_STREAM_FPS..=MAX_STREAM_FPS).contains(&req.client_fps)
    {
        return Err(LpFfiStatus::ErrInvalidArg);
    }
    if let Some(ref spki) = req.controller_spki_sha256 {
        if !spki.trim().is_empty() && normalize_spki_sha256(spki).is_err() {
            return Err(LpFfiStatus::ErrInvalidArg);
        }
    }
    Ok(())
}

fn resolve_session_id_and_grant_token(
    req: &MobileSessionRequest,
) -> Result<(Uuid, Option<String>), LpFfiStatus> {
    if req.attempt_id.is_some_and(|id| id.is_nil()) {
        return Err(LpFfiStatus::ErrInvalidArg);
    }
    if req.session_id.is_some_and(|id| id.is_nil())
        || req.grant_session_id.is_some_and(|id| id.is_nil())
    {
        return Err(LpFfiStatus::ErrInvalidArg);
    }
    let explicit_session_id = match (req.session_id, req.grant_session_id) {
        (Some(a), Some(b)) if a != b => return Err(LpFfiStatus::ErrInvalidArg),
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let normalized_grant_token = match req.grant_token.as_deref() {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || trimmed
                    .chars()
                    .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\t' | '\n' | '\r')))
            {
                return Err(LpFfiStatus::ErrInvalidArg);
            }
            Some(trimmed.to_string())
        }
        None => None,
    };

    let session_id = match (normalized_grant_token.as_ref(), explicit_session_id) {
        // N04: Server-issued SessionGrants bind to their exact grant session_id;
        // fail closed if `grant_token` is provided without a non-nil bound session_id.
        (Some(_), None) => return Err(LpFfiStatus::ErrInvalidArg),
        (_, Some(bound_id)) => bound_id,
        (None, None) => Uuid::new_v4(),
    };

    Ok((session_id, normalized_grant_token))
}

/// Executes REAL SPKI-pinned Apollo mTLS HTTPS negotiation (`server_info_https` -> `app_list` ->
/// `launch_or_resume`) followed by real `linkpulse_stream::MoonlightSession::start` (C17).
///
/// Only succeeds when BOTH Apollo launch/resume AND `MoonlightSession` initialization succeed.
#[allow(clippy::too_many_arguments)]
async fn negotiate_apollo_moonlight_media(
    dial_host: String,
    apollo_http_port: u16,
    apollo_https_port: u16,
    verified_spki: String,
    stream_identity: ClientIdentity,
    device_name: String,
    req: SessionRequest,
    requested_app_id: Option<i32>,
    effective_permissions: SessionPermission,
    effective_view_only: bool,
    host_caps: HostCapabilities,
    callbacks: Arc<CallbackRegistry>,
    tools: Arc<MobileToolsBridge>,
    tracker: Arc<MobileLifecycleTracker>,
) -> Result<NegotiatedMediaSession, MediaNegotiationError> {
    if !effective_permissions.view {
        return Err(MediaNegotiationError {
            status: LpFfiStatus::ErrUnauthorized,
            reason: "media_negotiation_failed",
            message: "主机未授予媒体观看权限，无法建立 Apollo/Moonlight 媒体会话".to_string(),
            allow_bus_only_fallback: true,
        });
    }

    let apollo = ApolloClient::new(
        &dial_host,
        apollo_http_port,
        apollo_https_port,
        stream_identity,
    )
    .and_then(|client| client.try_with_pinned_server_spki(&verified_spki))
    .map(|client| client.with_device_name(&device_name))
    .map_err(|err| map_media_negotiation_error("初始化 Apollo 固定指纹客户端失败", err))?;

    // Step 1: Strictly pinned mTLS HTTPS `/serverinfo` (NEVER downgrades to plaintext HTTP).
    let server_info = tokio::time::timeout(APOLLO_MEDIA_TIMEOUT, apollo.server_info_https())
        .await
        .map_err(|_| MediaNegotiationError {
            status: LpFfiStatus::ErrNotConnected,
            reason: "media_negotiation_failed",
            message: format!(
                "Apollo HTTPS /serverinfo ({dial_host}:{apollo_https_port}) 握手超时"
            ),
            allow_bus_only_fallback: true,
        })?
        .map_err(|err| map_media_negotiation_error("Apollo HTTPS /serverinfo 协商失败", err))?;

    if !server_info.pair_status {
        return Err(MediaNegotiationError {
            status: LpFfiStatus::ErrUnauthorized,
            reason: "media_negotiation_failed",
            message: "Apollo 主机报告当前移动设备未配对 (PairStatus=0)，拒绝建立媒体会话"
                .to_string(),
            allow_bus_only_fallback: true,
        });
    }
    if server_info.appversion.trim().is_empty() {
        return Err(MediaNegotiationError {
            status: LpFfiStatus::ErrInternal,
            reason: "media_negotiation_failed",
            message: "Apollo /serverinfo 缺少服务端版本信息 (appversion)".to_string(),
            allow_bus_only_fallback: true,
        });
    }

    // Step 2: Pinned mTLS HTTPS `/applist` and Desktop / requested app selection.
    let apps = tokio::time::timeout(APOLLO_MEDIA_TIMEOUT, apollo.app_list())
        .await
        .map_err(|_| MediaNegotiationError {
            status: LpFfiStatus::ErrNotConnected,
            reason: "media_negotiation_failed",
            message: "Apollo HTTPS /applist 请求超时".to_string(),
            allow_bus_only_fallback: true,
        })?
        .map_err(|err| map_media_negotiation_error("Apollo HTTPS /applist 获取失败", err))?;

    let app_id = if let Some(explicit_id) = requested_app_id.filter(|&id| id > 0) {
        if !apps.is_empty() && !apps.iter().any(|app| app.id == explicit_id) {
            return Err(MediaNegotiationError {
                status: LpFfiStatus::ErrInvalidArg,
                reason: "media_negotiation_failed",
                message: format!("Apollo /applist 未包含请求的 app_id={explicit_id}"),
                allow_bus_only_fallback: true,
            });
        }
        explicit_id
    } else {
        ApolloClient::select_desktop_app_id(&apps).ok_or_else(|| MediaNegotiationError {
            status: LpFfiStatus::ErrNotConnected,
            reason: "media_negotiation_failed",
            message: "Apollo 主机 /applist 未配置可用的桌面入口".to_string(),
            allow_bus_only_fallback: true,
        })?
    };

    // Step 3: Build StreamConfig aligned with host capabilities and fresh AES rikey/rikey_id.
    let stream_cfg = build_mobile_stream_config(
        &dial_host,
        &req,
        &host_caps,
        server_info.server_codec_mode_support,
        server_info.virtual_display_capable,
    );
    let (rikey, rikey_id) = PairingCrypto::generate_rikey_and_id()
        .map_err(|err| map_media_negotiation_error("生成媒体会话加密密钥失败", err))?;

    // Step 4: Pinned mTLS HTTPS `/launch` or `/resume` to obtain RTSP session URL.
    let launch = tokio::time::timeout(
        APOLLO_MEDIA_TIMEOUT,
        apollo.launch_or_resume(app_id, &stream_cfg, &rikey, rikey_id),
    )
    .await
    .map_err(|_| MediaNegotiationError {
        status: LpFfiStatus::ErrNotConnected,
        reason: "media_negotiation_failed",
        message: "Apollo HTTPS /launch 或 /resume 请求超时".to_string(),
        allow_bus_only_fallback: true,
    })?
    .map_err(|err| map_media_negotiation_error("Apollo /launch 或 /resume 启动失败", err))?;

    if launch.session_url.trim().is_empty() {
        return Err(MediaNegotiationError {
            status: LpFfiStatus::ErrInternal,
            reason: "media_negotiation_failed",
            message: "Apollo /launch 响应缺少 RTSP sessionUrl0".to_string(),
            allow_bus_only_fallback: true,
        });
    }

    // Step 5: Start live `MoonlightSession` bridging Annex-B video & Opus audio into FFI callbacks.
    let negotiated_video_format = Arc::new(AtomicU32::new(0));
    let video_sink: Arc<dyn VideoFrameSink> = Arc::new(MobileVideoSink {
        callbacks: Arc::clone(&callbacks),
        tracker: Arc::clone(&tracker),
        negotiated_video_format: Arc::clone(&negotiated_video_format),
    });
    let audio_sink: Arc<dyn AudioSampleSink> = Arc::new(MobileAudioSink::new(Arc::clone(&callbacks)));
    let listener_slot = Arc::new(OnceLock::<Weak<ActiveSession>>::new());
    let last_stage_failure = Arc::new(Mutex::new(None::<(String, i32)>));
    let listener: Arc<dyn ConnectionEventListener> = Arc::new(MobileConnectionListener {
        callbacks,
        tools,
        session_slot: Arc::clone(&listener_slot),
        last_stage_failure: Arc::clone(&last_stage_failure),
    });

    let server_info_owned = server_info.clone();
    let rtsp_url = launch.session_url.clone();
    let stream_cfg_for_start = stream_cfg.clone();

    let start_res = tokio::task::spawn_blocking(move || {
        MoonlightSession::start(
            &server_info_owned,
            Some(&rtsp_url),
            &stream_cfg_for_start,
            rikey,
            rikey_id,
            video_sink,
            Some(audio_sink),
            Some(listener),
        )
    })
    .await;

    let moonlight = match start_res {
        Ok(Ok(session)) => session,
        Ok(Err(err)) => {
            if !launch.resumed && !effective_view_only {
                let _ = tokio::time::timeout(APOLLO_CANCEL_TIMEOUT, apollo.cancel_session()).await;
            }
            let stage_detail = last_stage_failure
                .lock()
                .ok()
                .and_then(|g| g.clone())
                .map(|(stage, code)| format!(" [stage={stage}, code={code}]"))
                .unwrap_or_default();
            return Err(MediaNegotiationError {
                status: map_stream_error_status(&err),
                reason: "media_negotiation_failed",
                message: format!("Moonlight 媒体传输握手失败{stage_detail}: {err}"),
                allow_bus_only_fallback: true,
            });
        }
        Err(join_err) => {
            if !launch.resumed && !effective_view_only {
                let _ = tokio::time::timeout(APOLLO_CANCEL_TIMEOUT, apollo.cancel_session()).await;
            }
            return Err(MediaNegotiationError {
                status: LpFfiStatus::ErrInternal,
                reason: "media_negotiation_failed",
                message: format!("启动 Moonlight 媒体线程异常: {join_err}"),
                allow_bus_only_fallback: true,
            });
        }
    };

    if negotiated_video_format.load(Ordering::Acquire) == 0 {
        let session_fmt = u32::try_from(moonlight.negotiated_video_format()).unwrap_or(0);
        if video_format_mask_to_codec(session_fmt).is_some() {
            negotiated_video_format.store(session_fmt, Ordering::Release);
        }
    }

    Ok(NegotiatedMediaSession {
        transport: Arc::new(MoonlightMediaTransport::new(Arc::new(moonlight))),
        apollo_for_cancel: (!launch.resumed && !effective_view_only).then_some(apollo),
        listener_slot,
        effective_virtual_display: stream_cfg.virtual_display,
        negotiated_width: stream_cfg.width,
        negotiated_height: stream_cfg.height,
        negotiated_fps: stream_cfg.fps,
        negotiated_video_format,
        launch_codec: stream_cfg.codec,
    })
}

fn build_mobile_stream_config(
    dial_host: &str,
    req: &SessionRequest,
    host_caps: &HostCapabilities,
    server_codec_mode_support: i32,
    virtual_display_capable: Option<bool>,
) -> StreamConfig {
    let preset_cfg = StreamConfig::from_preset(dial_host.to_string(), req.quality);
    let preset_cap_bitrate = preset_cfg.bitrate_kbps;
    let mut cfg = preset_cfg;

    let max_w = if host_caps.max_width >= MIN_STREAM_DIMENSION {
        host_caps.max_width
    } else {
        MAX_STREAM_WIDTH
    };
    let max_h = if host_caps.max_height >= MIN_STREAM_DIMENSION {
        host_caps.max_height
    } else {
        MAX_STREAM_HEIGHT
    };
    let max_fps = if host_caps.max_fps >= MIN_STREAM_FPS {
        host_caps.max_fps
    } else {
        MAX_STREAM_FPS
    };

    let mut width = req.client_width.min(max_w).max(MIN_STREAM_DIMENSION);
    let mut height = req.client_height.min(max_h).max(MIN_STREAM_DIMENSION);
    width &= !1;
    height &= !1;
    let fps = req.client_fps.min(max_fps).max(MIN_STREAM_FPS);

    let host_allows_hevc = (server_codec_mode_support & stream_ffi::SCM_HEVC) != 0
        && (host_caps.codecs.is_empty() || host_caps.codecs.contains(&VideoCodec::Hevc));

    cfg.width = width;
    cfg.height = height;
    cfg.fps = fps;
    cfg.chroma_444 = false;
    cfg.codec = if host_allows_hevc {
        VideoCodec::Hevc
    } else {
        VideoCodec::H264
    };
    cfg.bitrate_kbps = recommended_bitrate_kbps(width, height, fps, false)
        .min(preset_cap_bitrate.max(1_000))
        .max(1_000);
    cfg.virtual_display = req.virtual_display
        && virtual_display_capable
            .unwrap_or(host_caps.virtual_display != VirtualDisplayCapability::Unsupported);
    cfg
}

fn map_touch_action_to_moonlight(action_raw: c_int) -> Option<u8> {
    if !LpTouchAction::is_valid_raw(action_raw) {
        return None;
    }
    match action_raw {
        0 => Some(stream_ffi::LI_TOUCH_EVENT_DOWN),
        1 => Some(stream_ffi::LI_TOUCH_EVENT_MOVE),
        2 => Some(stream_ffi::LI_TOUCH_EVENT_UP),
        3 => Some(stream_ffi::LI_TOUCH_EVENT_CANCEL),
        _ => None,
    }
}

fn map_stream_error_status(err: &StreamError) -> LpFfiStatus {
    match err {
        StreamError::CertificatePinMismatch { .. } | StreamError::CertificatePinRequired => {
            LpFfiStatus::ErrUnauthorized
        }
        StreamError::RemoteError { code, .. } if matches!(*code, 401 | 403) => {
            LpFfiStatus::ErrUnauthorized
        }
        StreamError::Http(_)
        | StreamError::ConnectionFailed(_)
        | StreamError::Io(_)
        | StreamError::SessionNotActive => LpFfiStatus::ErrNotConnected,
        StreamError::Unsupported(_) | StreamError::NotImplemented => LpFfiStatus::ErrUnsupported,
        StreamError::InvalidArgument(_) => LpFfiStatus::ErrInvalidArg,
        _ => LpFfiStatus::ErrInternal,
    }
}

fn map_stream_input_error(err: &StreamError) -> LpFfiStatus {
    match err {
        StreamError::SessionNotActive | StreamError::ConnectionFailed(_) | StreamError::Io(_) => {
            LpFfiStatus::ErrNotConnected
        }
        StreamError::Unsupported(_) => LpFfiStatus::ErrUnsupported,
        StreamError::InvalidArgument(_) => LpFfiStatus::ErrInvalidArg,
        _ => LpFfiStatus::ErrInternal,
    }
}

fn map_media_negotiation_error(context: &str, err: StreamError) -> MediaNegotiationError {
    let is_pin_mismatch = matches!(
        err,
        StreamError::CertificatePinMismatch { .. } | StreamError::CertificatePinRequired
    );
    MediaNegotiationError {
        status: map_stream_error_status(&err),
        reason: "media_negotiation_failed",
        message: format!("{context}: {err}"),
        allow_bus_only_fallback: !is_pin_mismatch,
    }
}

fn resolve_requested_permissions(
    req: &SessionRequest,
) -> Result<(SessionPermission, bool), LpFfiStatus> {
    let requested_media = match req.requested_permissions {
        Some(requested) => {
            if !requested.view && requested.input {
                return Err(LpFfiStatus::ErrInvalidArg);
            }
            requested.view || requested.input
        }
        None => true,
    };

    let mut perm = SessionPermission::resolve_requested(req.view_only, req.requested_permissions)
        .ok_or(LpFfiStatus::ErrUnauthorized)?;

    if requested_media && req.view_only {
        perm.input = false;
        perm.tools.clipboard_write = false;
        perm.tools.file_upload = false;
        perm.tools.terminal = false;
        perm.tools.port_mapping = false;
    }

    Ok((perm, requested_media))
}

fn parse_target_addr(raw: &str) -> Result<(String, u16), LpFfiStatus> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(LpFfiStatus::ErrInvalidArg);
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(LpFfiStatus::ErrInvalidArg);
        };
        if host.is_empty() {
            return Err(LpFfiStatus::ErrInvalidArg);
        }
        if after.is_empty() {
            return Ok((host.to_string(), DEFAULT_LINKPULSE_LAN_CTRL_PORT));
        }
        let Some(port_str) = after.strip_prefix(':') else {
            return Err(LpFfiStatus::ErrInvalidArg);
        };
        let port = parse_nonzero_port(port_str)?;
        return Ok((host.to_string(), port));
    }

    // Bare IPv6 address without brackets (more than one colon) -> use default LAN control port.
    if trimmed.matches(':').count() > 1 {
        if trimmed.parse::<std::net::Ipv6Addr>().is_ok() {
            return Ok((trimmed.to_string(), DEFAULT_LINKPULSE_LAN_CTRL_PORT));
        }
        return Err(LpFfiStatus::ErrInvalidArg);
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.is_empty() {
            return Err(LpFfiStatus::ErrInvalidArg);
        }
        let port = parse_nonzero_port(port_str)?;
        return Ok((host.to_string(), port));
    }

    Ok((trimmed.to_string(), DEFAULT_LINKPULSE_LAN_CTRL_PORT))
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, LpFfiStatus> {
    let port = port_str
        .parse::<u16>()
        .map_err(|_| LpFfiStatus::ErrInvalidArg)?;
    if port == 0 {
        return Err(LpFfiStatus::ErrInvalidArg);
    }
    Ok(port)
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn map_lan_pair_error(err: LanPairError) -> LpFfiStatus {
    match err {
        LanPairError::InvalidRequest(_) => LpFfiStatus::ErrInvalidArg,
        LanPairError::SpkiMismatch(_)
        | LanPairError::AuthDenied(_)
        | LanPairError::InvalidTrustCode
        | LanPairError::RateLimited => LpFfiStatus::ErrUnauthorized,
        LanPairError::Remote { status, .. } => match status {
            401 | 403 | 429 => LpFfiStatus::ErrUnauthorized,
            400 | 404 | 422 => LpFfiStatus::ErrInvalidArg,
            _ => LpFfiStatus::ErrInternal,
        },
        LanPairError::Network(_) | LanPairError::Unavailable(_) => LpFfiStatus::ErrNotConnected,
        LanPairError::NotFoundOrExpired => LpFfiStatus::ErrInvalidArg,
        LanPairError::HostControl(_) | LanPairError::Cipher(_) => LpFfiStatus::ErrInternal,
    }
}

fn map_apollo_pair_error(err: StreamError) -> LpFfiStatus {
    match err {
        StreamError::CertificatePinMismatch { .. }
        | StreamError::CertificatePinRequired
        | StreamError::IncorrectPin
        | StreamError::PairingFailed(_)
        | StreamError::Crypto(_)
        | StreamError::RemoteError { .. } => LpFfiStatus::ErrUnauthorized,
        StreamError::InvalidArgument(_) => LpFfiStatus::ErrInvalidArg,
        StreamError::ConnectionFailed(_) | StreamError::Http(_) | StreamError::Io(_) => {
            LpFfiStatus::ErrNotConnected
        }
        _ => LpFfiStatus::ErrInternal,
    }
}

fn mobile_controller_os() -> DeviceOs {
    #[cfg(target_os = "ios")]
    {
        DeviceOs::Ios
    }
    #[cfg(target_os = "android")]
    {
        DeviceOs::Android
    }
    #[cfg(target_os = "macos")]
    {
        DeviceOs::Macos
    }
    #[cfg(not(any(target_os = "ios", target_os = "android", target_os = "macos")))]
    {
        DeviceOs::Windows
    }
}

fn mobile_gpu_backend_label() -> &'static str {
    #[cfg(target_os = "ios")]
    {
        "ios_videotoolbox_metal"
    }
    #[cfg(target_os = "android")]
    {
        "android_mediacodec_surface"
    }
    #[cfg(target_os = "macos")]
    {
        "macos_metal_video_toolbox"
    }
    #[cfg(target_os = "windows")]
    {
        "windows_d3d11_hardware"
    }
    #[cfg(not(any(
        target_os = "ios",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        "mobile_ffi_controller"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_addr_parsing_handles_ipv4_ipv6_hostname_and_rejects_malformed() {
        assert_eq!(
            parse_target_addr("192.168.1.88:48191"),
            Ok(("192.168.1.88".to_string(), 48191))
        );
        assert_eq!(
            parse_target_addr("192.168.1.88"),
            Ok(("192.168.1.88".to_string(), DEFAULT_LINKPULSE_LAN_CTRL_PORT))
        );
        assert_eq!(
            parse_target_addr("[::1]:51000"),
            Ok(("::1".to_string(), 51000))
        );
        assert_eq!(
            parse_target_addr("::1"),
            Ok(("::1".to_string(), DEFAULT_LINKPULSE_LAN_CTRL_PORT))
        );
        assert_eq!(
            parse_target_addr("workstation.local:49000"),
            Ok(("workstation.local".to_string(), 49000))
        );

        assert_eq!(parse_target_addr(""), Err(LpFfiStatus::ErrInvalidArg));
        assert_eq!(parse_target_addr(":48191"), Err(LpFfiStatus::ErrInvalidArg));
        assert_eq!(
            parse_target_addr("127.0.0.1:0"),
            Err(LpFfiStatus::ErrInvalidArg)
        );
        assert_eq!(
            parse_target_addr("127.0.0.1:99999"),
            Err(LpFfiStatus::ErrInvalidArg)
        );
        assert_eq!(
            parse_target_addr("http://127.0.0.1:48191"),
            Err(LpFfiStatus::ErrInvalidArg)
        );
        assert_eq!(parse_target_addr("[::1"), Err(LpFfiStatus::ErrInvalidArg));
    }

    #[test]
    fn persistent_controller_identity_reloads_identical_spki_and_fails_closed_on_corruption() {
        let dir = std::env::temp_dir().join(format!("lp-ffi-id-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let id1 = load_or_generate_controller_identity(&dir, "mob-1").expect("initial generate");
        let id2 = load_or_generate_controller_identity(&dir, "mob-1").expect("reload persisted");
        assert_eq!(id1.spki_sha256, id2.spki_sha256);
        assert_eq!(id1.cert_pem, id2.cert_pem);
        assert_eq!(id1.key_pem, id2.key_pem);

        // Corrupt key file -> must fail closed rather than silently rotating identity.
        fs::write(dir.join(CONTROLLER_KEY_FILENAME), b"corrupted-pem").unwrap();
        assert_eq!(
            load_or_generate_controller_identity(&dir, "mob-1"),
            Err(LpFfiStatus::ErrInternal)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn n04_grant_token_requires_non_nil_bound_session_id() {
        let base = SessionRequest {
            target_device_id: "host-1".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: None,
            requested_permissions: Some(SessionPermission::tools_only(
                linkpulse_proto::ToolPermission::all_enabled(),
            )),
        };

        // grant_token without session_id -> ErrInvalidArg
        let missing_sid = MobileSessionRequest {
            base: base.clone(),
            attempt_id: None,
            session_id: None,
            grant_session_id: None,
            host_addr: None,
            host_spki_sha256: None,
            media_spki_sha256: None,
            grant_token: Some("tok-123".to_string()),
            allow_business_bus_only_fallback: false,
            stream_http_port: None,
            stream_https_port: None,
            app_id: None,
        };
        assert_eq!(
            resolve_session_id_and_grant_token(&missing_sid),
            Err(LpFfiStatus::ErrInvalidArg)
        );

        // grant_token with nil session_id -> ErrInvalidArg
        let nil_sid = MobileSessionRequest {
            session_id: Some(Uuid::nil()),
            ..missing_sid.clone()
        };
        assert_eq!(
            resolve_session_id_and_grant_token(&nil_sid),
            Err(LpFfiStatus::ErrInvalidArg)
        );

        // Conflicting session_id and grant_session_id -> ErrInvalidArg
        let conflict = MobileSessionRequest {
            session_id: Some(Uuid::new_v4()),
            grant_session_id: Some(Uuid::new_v4()),
            ..missing_sid.clone()
        };
        assert_eq!(
            resolve_session_id_and_grant_token(&conflict),
            Err(LpFfiStatus::ErrInvalidArg)
        );

        // Matching grant_session_id -> accepted with exact UUID
        let expected_id = Uuid::new_v4();
        let valid = MobileSessionRequest {
            grant_session_id: Some(expected_id),
            ..missing_sid
        };
        assert_eq!(
            resolve_session_id_and_grant_token(&valid),
            Ok((expected_id, Some("tok-123".to_string())))
        );
    }

    #[test]
    fn c17_resolve_requested_permissions_separates_tools_only_from_media() {
        let mut tools = linkpulse_proto::ToolPermission::none();
        tools.terminal = true;

        let tools_only_req = SessionRequest {
            target_device_id: "host-1".to_string(),
            quality: QualityPreset::Balanced,
            view_only: true,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: None,
            requested_permissions: Some(SessionPermission::tools_only(tools)),
        };
        let (perm, requested_media) =
            resolve_requested_permissions(&tools_only_req).expect("tools-only must be valid");
        assert!(!requested_media);
        assert!(!perm.view);
        assert!(!perm.input);
        assert!(perm.tools.terminal);

        // Media default request -> requested_media == true
        let media_req = SessionRequest {
            requested_permissions: None,
            view_only: false,
            ..tools_only_req.clone()
        };
        let (mperm, media_flag) =
            resolve_requested_permissions(&media_req).expect("media request valid");
        assert!(media_flag);
        assert!(mperm.view && mperm.input);

        // input without view -> ErrInvalidArg
        let bad_media = SessionRequest {
            requested_permissions: Some(SessionPermission {
                view: false,
                input: true,
                tools,
            }),
            ..tools_only_req
        };
        assert_eq!(
            resolve_requested_permissions(&bad_media),
            Err(LpFfiStatus::ErrInvalidArg)
        );
    }

    #[derive(Debug, PartialEq)]
    enum RecordedMediaInput {
        Touch {
            event_type: u8,
            pointer_id: u32,
            x: f32,
            y: f32,
            pressure: f32,
        },
        MouseAbs {
            x: i16,
            y: i16,
            ref_width: i16,
            ref_height: i16,
        },
        MouseMove {
            dx: i16,
            dy: i16,
        },
        MouseButton {
            button: u8,
            pressed: bool,
        },
        Scroll {
            delta_y: i16,
        },
        Key {
            vk: i16,
            pressed: bool,
            modifiers: u8,
        },
    }

    struct RecordingMediaTransport {
        active: AtomicBool,
        stop_calls: AtomicU64,
        fail_touch_unsupported: AtomicBool,
        events: Mutex<Vec<RecordedMediaInput>>,
    }

    impl RecordingMediaTransport {
        fn new() -> Self {
            Self {
                active: AtomicBool::new(true),
                stop_calls: AtomicU64::new(0),
                fail_touch_unsupported: AtomicBool::new(false),
                events: Mutex::new(Vec::new()),
            }
        }
    }

    impl MediaSessionTransport for RecordingMediaTransport {
        fn is_active(&self) -> bool {
            self.active.load(Ordering::Acquire)
        }

        fn send_touch_event(
            &self,
            event_type: u8,
            pointer_id: u32,
            x: f32,
            y: f32,
            pressure: f32,
        ) -> Result<(), StreamError> {
            if !self.is_active() {
                return Err(StreamError::SessionNotActive);
            }
            if self.fail_touch_unsupported.load(Ordering::Acquire) {
                return Err(StreamError::Unsupported("touch unsupported".to_string()));
            }
            self.events
                .lock()
                .unwrap()
                .push(RecordedMediaInput::Touch {
                    event_type,
                    pointer_id,
                    x,
                    y,
                    pressure,
                });
            Ok(())
        }

        fn send_mouse_position(
            &self,
            x: i16,
            y: i16,
            ref_width: i16,
            ref_height: i16,
        ) -> Result<(), StreamError> {
            if !self.is_active() {
                return Err(StreamError::SessionNotActive);
            }
            self.events
                .lock()
                .unwrap()
                .push(RecordedMediaInput::MouseAbs {
                    x,
                    y,
                    ref_width,
                    ref_height,
                });
            Ok(())
        }

        fn send_mouse_move(&self, dx: i16, dy: i16) -> Result<(), StreamError> {
            if !self.is_active() {
                return Err(StreamError::SessionNotActive);
            }
            self.events
                .lock()
                .unwrap()
                .push(RecordedMediaInput::MouseMove { dx, dy });
            Ok(())
        }

        fn send_mouse_button(&self, button: u8, pressed: bool) -> Result<(), StreamError> {
            if !self.is_active() {
                return Err(StreamError::SessionNotActive);
            }
            self.events
                .lock()
                .unwrap()
                .push(RecordedMediaInput::MouseButton { button, pressed });
            Ok(())
        }

        fn send_scroll(&self, delta_y: i16) -> Result<(), StreamError> {
            if !self.is_active() {
                return Err(StreamError::SessionNotActive);
            }
            self.events
                .lock()
                .unwrap()
                .push(RecordedMediaInput::Scroll { delta_y });
            Ok(())
        }

        fn send_keyboard_vk(
            &self,
            vk: i16,
            pressed: bool,
            modifiers: u8,
        ) -> Result<(), StreamError> {
            if !self.is_active() {
                return Err(StreamError::SessionNotActive);
            }
            self.events.lock().unwrap().push(RecordedMediaInput::Key {
                vk,
                pressed,
                modifiers,
            });
            Ok(())
        }

        fn stop(&self) {
            self.active.store(false, Ordering::Release);
            self.stop_calls.fetch_add(1, Ordering::AcqRel);
        }
    }

    #[test]
    fn c17_unified_controller_identity_shares_spki_with_stream_client_identity() {
        let dir = std::env::temp_dir().join(format!("lp-ffi-stream-id-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let (bus_id_1, stream_id_1) =
            load_or_generate_controller_identities(&dir, "mob-unified").expect("initial gen");
        assert_eq!(
            bus_id_1.spki_sha256,
            stream_id_1.spki_sha256().expect("stream spki")
        );
        assert_eq!(bus_id_1.cert_pem.as_deref(), Some(stream_id_1.cert_pem()));
        assert_eq!(bus_id_1.key_pem.as_deref(), Some(stream_id_1.key_pem()));

        let (bus_id_2, stream_id_2) =
            load_or_generate_controller_identities(&dir, "mob-unified").expect("reload");
        assert_eq!(bus_id_1.spki_sha256, bus_id_2.spki_sha256);
        assert_eq!(stream_id_1.unique_id(), stream_id_2.unique_id());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn c17_video_and_audio_sinks_bridge_decode_units_and_opus_packets_to_ffi_callbacks() {
        struct MediaCapture {
            video_frames: Mutex<Vec<(Vec<u8>, u64, bool)>>,
            audio_packets: Mutex<Vec<(Vec<u8>, u64)>>,
        }

        unsafe extern "C" fn on_video(
            ud: *mut c_void,
            ptr: *const u8,
            len: usize,
            pts_us: u64,
            is_idr: bool,
        ) {
            let cap = &*(ud as *const MediaCapture);
            let bytes = std::slice::from_raw_parts(ptr, len).to_vec();
            cap.video_frames.lock().unwrap().push((bytes, pts_us, is_idr));
        }

        unsafe extern "C" fn on_audio(ud: *mut c_void, ptr: *const u8, len: usize, pts_us: u64) {
            let cap = &*(ud as *const MediaCapture);
            let bytes = std::slice::from_raw_parts(ptr, len).to_vec();
            cap.audio_packets.lock().unwrap().push((bytes, pts_us));
        }

        let cap = Box::new(MediaCapture {
            video_frames: Mutex::new(Vec::new()),
            audio_packets: Mutex::new(Vec::new()),
        });
        let cbs = Arc::new(CallbackRegistry::new());
        cbs.set(
            (&*cap as *const MediaCapture) as *mut c_void,
            None,
            Some(on_video),
            Some(on_audio),
        );

        let tracker = Arc::new(MobileLifecycleTracker::new(Uuid::new_v4(), Uuid::new_v4()));
        let negotiated_video_format = Arc::new(AtomicU32::new(0));
        let video_sink = MobileVideoSink {
            callbacks: Arc::clone(&cbs),
            tracker,
            negotiated_video_format: Arc::clone(&negotiated_video_format),
        };
        assert_eq!(
            video_sink.submit_decode_unit(
                stream_ffi::VIDEO_FORMAT_H265,
                VideoFrameType::Idr,
                &[0, 0, 0, 1, 0x40, 0x01],
                16_667,
            ),
            DR_OK
        );
        assert_eq!(
            video_sink.submit_decode_unit(
                stream_ffi::VIDEO_FORMAT_H265,
                VideoFrameType::PFrame,
                &[0, 0, 0, 1, 0x02, 0x99],
                33_334,
            ),
            DR_OK
        );

        let audio_sink = MobileAudioSink::new(Arc::clone(&cbs));
        assert_eq!(
            audio_sink.setup(OpusAudioConfig {
                audio_configuration: stream_ffi::AUDIO_CONFIGURATION_STEREO,
                sample_rate: 48_000,
                channel_count: 2,
                streams: 1,
                coupled_streams: 1,
                samples_per_frame: 240,
                mapping: [0, 1, 0, 0, 0, 0, 0, 0],
            }),
            0
        );
        audio_sink.submit_opus_packet(&[0xAA, 0xBB, 0xCC]);
        audio_sink.submit_opus_packet(&[0xDD, 0xEE]);

        cbs.seal_and_clear();
        // Post-seal frames must be silently ignored (zero UAF).
        video_sink.submit_decode_unit(
            stream_ffi::VIDEO_FORMAT_H265,
            VideoFrameType::Idr,
            &[0, 0, 0, 1],
            50_000,
        );
        audio_sink.submit_opus_packet(&[0xFF]);

        let vframes = cap.video_frames.lock().unwrap();
        assert_eq!(vframes.len(), 2);
        assert_eq!(vframes[0], (vec![0, 0, 0, 1, 0x40, 0x01], 16_667, true));
        assert_eq!(vframes[1], (vec![0, 0, 0, 1, 0x02, 0x99], 33_334, false));

        let apackets = cap.audio_packets.lock().unwrap();
        assert_eq!(apackets.len(), 2);
        assert_eq!(apackets[0], (vec![0xAA, 0xBB, 0xCC], 0));
        assert_eq!(apackets[1], (vec![0xDD, 0xEE], 5_000));
    }

    #[test]
    fn c17_video_sink_setup_emits_negotiated_format_events_and_descriptor_propagates_codec() {
        assert_eq!(video_format_mask_to_codec(0x0000), None);
        assert_eq!(video_format_mask_to_codec(0x0001), Some("h264"));
        assert_eq!(video_format_mask_to_codec(0x0004), Some("h264"));
        assert_eq!(video_format_mask_to_codec(0x0100), Some("hevc"));
        assert_eq!(video_format_mask_to_codec(0x0200), Some("hevc"));
        assert_eq!(video_format_mask_to_codec(0x0400), Some("hevc"));
        assert_eq!(video_format_mask_to_codec(0x0800), Some("hevc"));
        assert_eq!(video_format_mask_to_codec(0x1000), Some("av1"));
        assert_eq!(video_format_mask_to_codec(0x2000), Some("av1"));
        assert_eq!(video_format_mask_to_codec(0x4000), Some("av1"));
        assert_eq!(video_format_mask_to_codec(0x8000), Some("av1"));
        assert_eq!(video_format_mask_to_codec(0x0001_0000), None);

        assert!(!video_format_mask_is_10bit(0x0001));
        assert!(!video_format_mask_is_10bit(0x0100));
        assert!(video_format_mask_is_10bit(0x0200));
        assert!(video_format_mask_is_10bit(0x0800));
        assert!(!video_format_mask_is_10bit(0x1000));
        assert!(video_format_mask_is_10bit(0x2000));
        assert!(video_format_mask_is_10bit(0x8000));

        struct EventCapture {
            events: Mutex<Vec<serde_json::Value>>,
        }

        unsafe extern "C" fn on_event(ud: *mut c_void, raw_json: *const std::ffi::c_char) {
            let cap = &*(ud as *const EventCapture);
            let s = std::ffi::CStr::from_ptr(raw_json).to_str().unwrap();
            let v: serde_json::Value = serde_json::from_str(s).unwrap();
            cap.events.lock().unwrap().push(v);
        }

        let cap = Box::new(EventCapture {
            events: Mutex::new(Vec::new()),
        });
        let cbs = Arc::new(CallbackRegistry::new());
        cbs.set(
            (&*cap as *const EventCapture) as *mut c_void,
            Some(on_event),
            None,
            None,
        );

        let attempt_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let tracker = Arc::new(MobileLifecycleTracker::new(attempt_id, session_id));
        let negotiated_video_format = Arc::new(AtomicU32::new(0));
        let sink = MobileVideoSink {
            callbacks: Arc::clone(&cbs),
            tracker: Arc::clone(&tracker),
            negotiated_video_format: Arc::clone(&negotiated_video_format),
        };

        // 1. H.264 (0x0001) -> video_codec="h264", is_10bit=false
        assert_eq!(
            sink.setup(VideoSetupInfo {
                video_format: stream_ffi::VIDEO_FORMAT_H264,
                width: 1920,
                height: 1080,
                redraw_rate: 60,
            }),
            0
        );
        assert_eq!(negotiated_video_format.load(Ordering::Acquire), 0x0001);
        assert_eq!(
            resolve_descriptor_video_codec_and_format(
                negotiated_video_format.load(Ordering::Acquire),
                VideoCodec::Hevc,
            ),
            ("h264".to_string(), 0x0001)
        );

        // 2. HEVC Main10 (0x0200) -> video_codec="hevc", is_10bit=true
        assert_eq!(
            sink.setup(VideoSetupInfo {
                video_format: stream_ffi::VIDEO_FORMAT_H265_MAIN10,
                width: 2560,
                height: 1440,
                redraw_rate: 120,
            }),
            0
        );
        assert_eq!(negotiated_video_format.load(Ordering::Acquire), 0x0200);

        // 3. AV1 Main8 (0x1000) -> video_codec="av1", is_10bit=false
        assert_eq!(
            sink.setup(VideoSetupInfo {
                video_format: stream_ffi::VIDEO_FORMAT_AV1_MAIN8,
                width: 3840,
                height: 2160,
                redraw_rate: 60,
            }),
            0
        );
        assert_eq!(negotiated_video_format.load(Ordering::Acquire), 0x1000);

        // Fallback to launch codec when setup() mask has not been observed yet
        assert_eq!(
            resolve_descriptor_video_codec_and_format(0, VideoCodec::H264),
            ("h264".to_string(), stream_ffi::VIDEO_FORMAT_H264 as u32)
        );
        assert_eq!(
            resolve_descriptor_video_codec_and_format(0, VideoCodec::Hevc),
            ("hevc".to_string(), stream_ffi::VIDEO_FORMAT_H265 as u32)
        );
        assert_eq!(
            resolve_descriptor_video_codec_and_format(0, VideoCodec::Av1),
            ("av1".to_string(), stream_ffi::VIDEO_FORMAT_AV1_MAIN8 as u32)
        );

        cbs.seal_and_clear();
        let events = cap.events.lock().unwrap();
        assert_eq!(events.len(), 3);

        assert_eq!(events[0]["type"], "video_format_negotiated");
        assert_eq!(events[0]["attempt_id"], attempt_id.to_string());
        assert_eq!(events[0]["session_id"], session_id.to_string());
        assert_eq!(events[0]["seq"], 1);
        assert_eq!(events[0]["video_format"], 0x0001);
        assert_eq!(events[0]["video_codec"], "h264");
        assert_eq!(events[0]["width"], 1920);
        assert_eq!(events[0]["height"], 1080);
        assert_eq!(events[0]["fps"], 60);
        assert_eq!(events[0]["is_10bit"], false);

        assert_eq!(events[1]["type"], "video_format_negotiated");
        assert_eq!(events[1]["seq"], 2);
        assert_eq!(events[1]["video_format"], 0x0200);
        assert_eq!(events[1]["video_codec"], "hevc");
        assert_eq!(events[1]["width"], 2560);
        assert_eq!(events[1]["height"], 1440);
        assert_eq!(events[1]["fps"], 120);
        assert_eq!(events[1]["is_10bit"], true);

        assert_eq!(events[2]["type"], "video_format_negotiated");
        assert_eq!(events[2]["seq"], 3);
        assert_eq!(events[2]["video_format"], 0x1000);
        assert_eq!(events[2]["video_codec"], "av1");
        assert_eq!(events[2]["width"], 3840);
        assert_eq!(events[2]["height"], 2160);
        assert_eq!(events[2]["fps"], 60);
        assert_eq!(events[2]["is_10bit"], false);

        // MobileSessionDescriptor serializes negotiated video_codec/video_format when present
        // and omits them when media_connected == false.
        let desc_media = MobileSessionDescriptor {
            session_id,
            attempt_id,
            target_device_id: "host-codec".to_string(),
            quality: QualityPreset::Balanced,
            backend: "ios_videotoolbox_metal".to_string(),
            view_only: false,
            virtual_display: false,
            client_width: 2560,
            client_height: 1440,
            client_fps: 120,
            effective_permissions: SessionPermission {
                view: true,
                input: true,
                tools: linkpulse_proto::ToolPermission::none(),
            },
            host_spki_sha256: "spki-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            phase: "connected".to_string(),
            state: "connected".to_string(),
            bus_connected: true,
            media_connected: true,
            video_codec: Some("hevc".to_string()),
            video_format: Some(0x0200),
        };
        let v_media: serde_json::Value = serde_json::to_value(&desc_media).unwrap();
        assert_eq!(v_media["video_codec"], "hevc");
        assert_eq!(v_media["video_format"], 0x0200);

        let desc_bus_only = MobileSessionDescriptor {
            media_connected: false,
            video_codec: None,
            video_format: None,
            ..desc_media
        };
        let v_bus: serde_json::Value = serde_json::to_value(&desc_bus_only).unwrap();
        assert!(v_bus.get("video_codec").is_none());
        assert!(v_bus.get("video_format").is_none());
    }

    #[test]
    fn c17_active_media_transport_routes_all_inputs_respects_view_only_and_stops_on_teardown() {
        let dir = std::env::temp_dir().join(format!("lp-ffi-media-input-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let mut client = MobileClient::create(dir.to_str().unwrap(), Some("Test Phone")).unwrap();

        // Spin up a real local TLS 1.3 BusServer so ActiveSession holds a genuine BusClient.
        let host_dir = std::env::temp_dir().join(format!("lp-ffi-mi-host-{}", Uuid::new_v4()));
        fs::create_dir_all(&host_dir).unwrap();
        let host_id = linkpulse_core::foundation::tls::generate_self_signed_identity(
            "host-mi",
            &["localhost", "127.0.0.1"],
        )
        .unwrap();
        let host_trust = Arc::new(TrustStore::open(&host_dir).unwrap());
        let authority = Arc::new(
            linkpulse_core::foundation::auth::DefaultSessionAuthority::new(
                "host-mi",
                Arc::clone(&host_trust),
            ),
        );
        let host_rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let server = host_rt
            .block_on(async {
                linkpulse_core::foundation::BusServer::new(
                    linkpulse_core::foundation::BusServerConfig {
                        bind_addr: "127.0.0.1:0".parse().unwrap(),
                        tls: linkpulse_core::foundation::tls::BusTlsServerConfig {
                            identity: host_id.clone(),
                            require_client_auth: true,
                        },
                    },
                    Arc::new(linkpulse_core::foundation::BusinessRegistry::new()),
                )
                .with_authority(authority)
                .start()
                .await
            })
            .unwrap();

        let connect_bus = |client: &MobileClient| -> (BusClient, BusStream) {
            let route = PreparedRoute {
                dial_host: "127.0.0.1".to_string(),
                stream_http_port: DEFAULT_LINKPULSE_HTTP_PORT,
                stream_https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
                lan_ctrl_port: server.local_addr().port(),
                kind: RouteKind::LanDirect,
                is_remote: false,
                mtu_packet_size: 1392,
                candidate: ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: format!("127.0.0.1:{}", server.local_addr().port()),
                    priority: 100,
                },
                transport_name: "unit-test",
                lease: Box::new(NoopRouteLease),
            };
            let id = client.identity.clone();
            let spki = host_id.spki_sha256.clone();
            client
                .block_on_future(async move {
                    let bc = BusClient::connect_pinned(&route, &id, &spki).await.unwrap();
                    let ctrl = bc.open_stream(BusStreamKind::Control).await.unwrap();
                    (bc, ctrl)
                })
                .unwrap()
        };

        // 1. Attach active read/write media transport -> all inputs route with exact translation!
        let transport = Arc::new(RecordingMediaTransport::new());
        let (bc1, ctrl1) = connect_bus(&client);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let sid = Uuid::new_v4();
        let aid = Uuid::new_v4();
        *client.active_session.lock().unwrap() = Some(Arc::new(ActiveSession {
            session_id: sid,
            attempt_id: aid,
            target_device_id: "host-mi".to_string(),
            host_spki_sha256: host_id.spki_sha256.clone(),
            view_only: false,
            tools_read_only: false,
            phase: "connected".to_string(),
            bus_connected: true,
            media_connected: true,
            effective_permissions: SessionPermission {
                view: true,
                input: true,
                tools: linkpulse_proto::ToolPermission::none(),
            },
            tracker: Arc::new(MobileLifecycleTracker::new(aid, sid)),
            bus_client: Arc::new(bc1),
            control_stream: Arc::new(AsyncMutex::new(ctrl1)),
            cancel_tx,
            cancel_rx,
            disconnected: AtomicBool::new(false),
            ended_emitted: AtomicBool::new(false),
            media_transport: Some(Arc::clone(&transport) as Arc<dyn MediaSessionTransport>),
            apollo_cancel: Mutex::new(None),
            events_task: Mutex::new(None),
        }));

        assert_eq!(client.send_touch(1, 0, 0.25, 0.75, 0.9), LpFfiStatus::Ok);
        assert_eq!(client.send_touch(1, 1, 0.30, 0.70, 0.8), LpFfiStatus::Ok);
        assert_eq!(client.send_touch(1, 2, 0.30, 0.70, 0.0), LpFfiStatus::Ok);
        assert_eq!(client.send_touch(2, 3, 0.50, 0.50, 0.0), LpFfiStatus::Ok);
        assert_eq!(client.send_mouse_abs(640, 360, 1280, 720), LpFfiStatus::Ok);
        assert_eq!(client.send_mouse_move(12, -8), LpFfiStatus::Ok);
        assert_eq!(client.send_mouse_button(1, true), LpFfiStatus::Ok);
        assert_eq!(client.send_mouse_scroll(-120), LpFfiStatus::Ok);
        assert_eq!(client.send_key(0x41, true, 0x02), LpFfiStatus::Ok);

        {
            let recorded = transport.events.lock().unwrap();
            assert_eq!(recorded.len(), 9);
            assert_eq!(
                recorded[0],
                RecordedMediaInput::Touch {
                    event_type: stream_ffi::LI_TOUCH_EVENT_DOWN,
                    pointer_id: 1,
                    x: 0.25,
                    y: 0.75,
                    pressure: 0.9,
                }
            );
            assert_eq!(
                recorded[1],
                RecordedMediaInput::Touch {
                    event_type: stream_ffi::LI_TOUCH_EVENT_MOVE,
                    pointer_id: 1,
                    x: 0.30,
                    y: 0.70,
                    pressure: 0.8,
                }
            );
            assert_eq!(
                recorded[2],
                RecordedMediaInput::Touch {
                    event_type: stream_ffi::LI_TOUCH_EVENT_UP,
                    pointer_id: 1,
                    x: 0.30,
                    y: 0.70,
                    pressure: 0.0,
                }
            );
            assert_eq!(
                recorded[3],
                RecordedMediaInput::Touch {
                    event_type: stream_ffi::LI_TOUCH_EVENT_CANCEL,
                    pointer_id: 2,
                    x: 0.50,
                    y: 0.50,
                    pressure: 0.0,
                }
            );
            assert_eq!(
                recorded[4],
                RecordedMediaInput::MouseAbs {
                    x: 640,
                    y: 360,
                    ref_width: 1280,
                    ref_height: 720,
                }
            );
            assert_eq!(recorded[5], RecordedMediaInput::MouseMove { dx: 12, dy: -8 });
            assert_eq!(
                recorded[6],
                RecordedMediaInput::MouseButton {
                    button: 1,
                    pressed: true,
                }
            );
            assert_eq!(recorded[7], RecordedMediaInput::Scroll { delta_y: -120 });
            assert_eq!(
                recorded[8],
                RecordedMediaInput::Key {
                    vk: 0x41,
                    pressed: true,
                    modifiers: 0x02,
                }
            );
        }

        // Unsupported touch error from host maps cleanly to ErrUnsupported.
        transport.fail_touch_unsupported.store(true, Ordering::Release);
        assert_eq!(
            client.send_touch(1, 0, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrUnsupported
        );

        // Stopping session MUST call transport.stop() and reject subsequent inputs!
        assert_eq!(client.stop_session(), LpFfiStatus::Ok);
        assert!(!transport.is_active());
        assert_eq!(transport.stop_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            client.send_mouse_abs(10, 10, 1280, 720),
            LpFfiStatus::ErrNotConnected
        );

        // 2. View-only media session denies ALL input (ErrUnauthorized) and still stops cleanly on revoke_host.
        let vo_transport = Arc::new(RecordingMediaTransport::new());
        let (bc2, ctrl2) = connect_bus(&client);
        let (cancel_tx2, cancel_rx2) = watch::channel(false);
        let sid2 = Uuid::new_v4();
        let aid2 = Uuid::new_v4();
        *client.active_session.lock().unwrap() = Some(Arc::new(ActiveSession {
            session_id: sid2,
            attempt_id: aid2,
            target_device_id: "host-mi".to_string(),
            host_spki_sha256: host_id.spki_sha256.clone(),
            view_only: true,
            tools_read_only: true,
            phase: "connected".to_string(),
            bus_connected: true,
            media_connected: true,
            effective_permissions: SessionPermission {
                view: true,
                input: false,
                tools: linkpulse_proto::ToolPermission::none(),
            },
            tracker: Arc::new(MobileLifecycleTracker::new(aid2, sid2)),
            bus_client: Arc::new(bc2),
            control_stream: Arc::new(AsyncMutex::new(ctrl2)),
            cancel_tx: cancel_tx2,
            cancel_rx: cancel_rx2,
            disconnected: AtomicBool::new(false),
            ended_emitted: AtomicBool::new(false),
            media_transport: Some(Arc::clone(&vo_transport) as Arc<dyn MediaSessionTransport>),
            apollo_cancel: Mutex::new(None),
            events_task: Mutex::new(None),
        }));

        assert_eq!(
            client.send_touch(1, 0, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(
            client.send_mouse_abs(10, 10, 1280, 720),
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(client.send_key(0x41, true, 0), LpFfiStatus::ErrUnauthorized);
        assert!(vo_transport.events.lock().unwrap().is_empty());

        assert_eq!(client.revoke_host("host-mi"), LpFfiStatus::Ok);
        assert!(!vo_transport.is_active());
        assert_eq!(vo_transport.stop_calls.load(Ordering::Acquire), 1);

        client.shutdown_internal();
        server.shutdown();
        drop(host_rt);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&host_dir);
    }

    #[test]
    fn c17_resolve_pinned_media_spki_rejects_conflicting_explicit_pin_and_malformed_pins() {
        let bus = "spki-1111111111111111111111111111111111111111111111111111111111111111";
        let media = "spki-2222222222222222222222222222222222222222222222222222222222222222";
        let media_upper = "SPKI-2222222222222222222222222222222222222222222222222222222222222222";
        let mitm = "spki-3333333333333333333333333333333333333333333333333333333333333333";

        let split_rec = TrustedHostRecord {
            device_id: "host-split".to_string(),
            name: "Split Host".to_string(),
            os: DeviceOs::Macos,
            spki_sha256: bus.to_string(),
            media_spki_sha256: Some(media.to_string()),
            origin: TrustOrigin::LanOtpQr,
            last_known_addr: None,
            stream_http_port: None,
            stream_https_port: None,
            lan_ctrl_port: None,
            mac_address: None,
            account_id: None,
            trusted_at: HostRuntimeStatus::unsupported("").updated_at,
            last_connected_at: None,
        };
        let single_rec = TrustedHostRecord {
            media_spki_sha256: None,
            ..split_rec.clone()
        };

        // Conflicting explicit pin vs authenticated Hello -> ErrUnauthorized
        assert_eq!(
            resolve_pinned_media_spki(Some(mitm), Some(media), Some(&single_rec), bus)
                .unwrap_err()
                .0,
            LpFfiStatus::ErrUnauthorized
        );
        // Conflicting explicit pin vs persisted media_spki_sha256 -> ErrUnauthorized
        assert_eq!(
            resolve_pinned_media_spki(Some(mitm), None, Some(&split_rec), bus)
                .unwrap_err()
                .0,
            LpFfiStatus::ErrUnauthorized
        );
        // Conflicting explicit pin vs persisted single-cert trusted host -> ErrUnauthorized
        assert_eq!(
            resolve_pinned_media_spki(Some(mitm), None, Some(&single_rec), bus)
                .unwrap_err()
                .0,
            LpFfiStatus::ErrUnauthorized
        );
        // Matching explicit pin (case-insensitive) succeeds
        assert_eq!(
            resolve_pinned_media_spki(Some(media_upper), Some(media), Some(&split_rec), bus)
                .unwrap(),
            media
        );
        // Direct-pinned unpaired host (no TrustStore, no Hello media pin) accepts valid explicit pin
        assert_eq!(
            resolve_pinned_media_spki(Some(media_upper), None, None, bus).unwrap(),
            media
        );
        // Malformed pins (including empty / whitespace-only explicit and Hello pins) fail closed
        assert_eq!(
            resolve_pinned_media_spki(Some("spki-bad"), None, None, bus)
                .unwrap_err()
                .0,
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(
            resolve_pinned_media_spki(Some(""), None, Some(&split_rec), bus)
                .unwrap_err()
                .0,
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(
            resolve_pinned_media_spki(Some("   "), None, Some(&split_rec), bus)
                .unwrap_err()
                .0,
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(
            resolve_pinned_media_spki(None, Some(""), Some(&split_rec), bus)
                .unwrap_err()
                .0,
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(
            resolve_pinned_media_spki(None, Some("   "), Some(&split_rec), bus)
                .unwrap_err()
                .0,
            LpFfiStatus::ErrUnauthorized
        );
        let blank_media_rec = TrustedHostRecord {
            media_spki_sha256: Some("   ".to_string()),
            ..split_rec.clone()
        };
        assert_eq!(
            resolve_pinned_media_spki(None, None, Some(&blank_media_rec), bus)
                .unwrap_err()
                .0,
            LpFfiStatus::ErrUnauthorized
        );
        // Without explicit pin: Hello -> persisted media -> bus fallback
        assert_eq!(
            resolve_pinned_media_spki(None, None, Some(&split_rec), bus).unwrap(),
            media
        );
        assert_eq!(
            resolve_pinned_media_spki(None, None, Some(&single_rec), bus).unwrap(),
            bus
        );
    }

    #[test]
    fn verify_existing_host_trust_record_rejects_blank_malformed_and_mismatched_spki() {
        let bus = "spki-1111111111111111111111111111111111111111111111111111111111111111";
        let other = "spki-2222222222222222222222222222222222222222222222222222222222222222";
        let base = TrustedHostRecord {
            device_id: "host-1".to_string(),
            name: "Host".to_string(),
            os: DeviceOs::Windows,
            spki_sha256: bus.to_string(),
            media_spki_sha256: Some(other.to_string()),
            origin: TrustOrigin::LanOtpQr,
            last_known_addr: None,
            stream_http_port: None,
            stream_https_port: None,
            lan_ctrl_port: None,
            mac_address: None,
            account_id: None,
            trusted_at: HostRuntimeStatus::unsupported("").updated_at,
            last_connected_at: None,
        };

        assert_eq!(verify_existing_host_trust_record(&base, bus), Ok(()));
        assert_eq!(
            verify_existing_host_trust_record(
                &TrustedHostRecord {
                    spki_sha256: "   ".to_string(),
                    ..base.clone()
                },
                bus
            ),
            Err(LpFfiStatus::ErrUnauthorized)
        );
        assert_eq!(
            verify_existing_host_trust_record(
                &TrustedHostRecord {
                    spki_sha256: "spki-short".to_string(),
                    ..base.clone()
                },
                bus
            ),
            Err(LpFfiStatus::ErrUnauthorized)
        );
        assert_eq!(
            verify_existing_host_trust_record(
                &TrustedHostRecord {
                    spki_sha256: other.to_string(),
                    ..base.clone()
                },
                bus
            ),
            Err(LpFfiStatus::ErrUnauthorized)
        );
        assert_eq!(
            verify_existing_host_trust_record(
                &TrustedHostRecord {
                    media_spki_sha256: Some("   ".to_string()),
                    ..base
                },
                bus
            ),
            Err(LpFfiStatus::ErrUnauthorized)
        );
    }

    #[test]
    fn callback_registry_reentrant_seal_and_set_never_deadlock() {
        use std::ffi::c_char;

        struct ReentrantCtx {
            registry: Arc<CallbackRegistry>,
            entered: AtomicBool,
            sealed_inside: AtomicBool,
        }

        unsafe extern "C" fn on_event_reentrant_seal(
            user_data: *mut c_void,
            _event_json: *const c_char,
        ) {
            let ctx = &*(user_data as *const ReentrantCtx);
            ctx.entered.store(true, Ordering::SeqCst);
            // Must NOT deadlock when sealing or replacing callbacks reentrantly on the same thread.
            ctx.registry.set(std::ptr::null_mut(), None, None, None);
            ctx.registry.seal_and_clear();
            ctx.sealed_inside.store(true, Ordering::SeqCst);
        }

        let reg = Arc::new(CallbackRegistry::new());
        let ctx = Box::new(ReentrantCtx {
            registry: Arc::clone(&reg),
            entered: AtomicBool::new(false),
            sealed_inside: AtomicBool::new(false),
        });
        let raw_ctx = Box::into_raw(ctx);

        reg.set(
            raw_ctx as *mut c_void,
            Some(on_event_reentrant_seal),
            None,
            None,
        );
        reg.emit_event_json(r#"{"type":"reentrant"}"#);

        let ctx = unsafe { Box::from_raw(raw_ctx) };
        assert!(ctx.entered.load(Ordering::SeqCst));
        assert!(ctx.sealed_inside.load(Ordering::SeqCst));
        assert!(reg.sealed.load(Ordering::SeqCst));
    }

    #[test]
    fn callback_registry_set_and_seal_drain_external_in_flight_callbacks() {
        use std::ffi::c_char;
        use std::sync::Barrier;

        struct ExternalCtx {
            entered: Barrier,
            release: Barrier,
            finished: AtomicBool,
        }

        unsafe extern "C" fn on_event_blocking(
            user_data: *mut c_void,
            _event_json: *const c_char,
        ) {
            let ctx = &*(user_data as *const ExternalCtx);
            ctx.entered.wait();
            ctx.release.wait();
            ctx.finished.store(true, Ordering::SeqCst);
        }

        // 1. `set()` must wait until external thread's prior-generation callback finishes.
        let reg = Arc::new(CallbackRegistry::new());
        let ctx = Arc::new(ExternalCtx {
            entered: Barrier::new(2),
            release: Barrier::new(2),
            finished: AtomicBool::new(false),
        });
        reg.set(
            Arc::as_ptr(&ctx) as *mut c_void,
            Some(on_event_blocking),
            None,
            None,
        );

        let reg_emit = Arc::clone(&reg);
        let emit_thread = std::thread::spawn(move || {
            reg_emit.emit_event_json(r#"{"type":"slow"}"#);
        });
        ctx.entered.wait();

        let reg_set = Arc::clone(&reg);
        let set_done = Arc::new(AtomicBool::new(false));
        let set_done_t = Arc::clone(&set_done);
        let set_thread = std::thread::spawn(move || {
            reg_set.set(std::ptr::null_mut(), None, None, None);
            set_done_t.store(true, Ordering::SeqCst);
        });

        std::thread::sleep(Duration::from_millis(40));
        assert!(
            !set_done.load(Ordering::SeqCst),
            "set_callbacks must wait for external in-flight callback to drain"
        );
        ctx.release.wait();
        set_thread.join().expect("set thread join");
        emit_thread.join().expect("emit thread join");
        assert!(ctx.finished.load(Ordering::SeqCst));
        assert!(set_done.load(Ordering::SeqCst));

        // 2. Multi-instance isolation: callback running in reg_a must NOT bypass wait in reg_b.
        let reg_a = Arc::new(CallbackRegistry::new());
        let reg_b = Arc::new(CallbackRegistry::new());
        let ctx_b = Arc::new(ExternalCtx {
            entered: Barrier::new(2),
            release: Barrier::new(2),
            finished: AtomicBool::new(false),
        });
        reg_b.set(
            Arc::as_ptr(&ctx_b) as *mut c_void,
            Some(on_event_blocking),
            None,
            None,
        );
        let reg_b_emit = Arc::clone(&reg_b);
        let emit_b = std::thread::spawn(move || {
            reg_b_emit.emit_event_json(r#"{"type":"slow-b"}"#);
        });
        ctx_b.entered.wait();

        // Seal reg_b from inside a callback running on reg_a on a separate thread;
        // reg_b must still wait for emit_b rather than treating reg_a's depth as reg_b's.
        struct CrossCtx {
            reg_b: Arc<CallbackRegistry>,
            seal_done: Arc<AtomicBool>,
        }
        unsafe extern "C" fn on_event_seal_b(
            user_data: *mut c_void,
            _event_json: *const c_char,
        ) {
            let c = &*(user_data as *const CrossCtx);
            c.reg_b.seal_and_clear();
            c.seal_done.store(true, Ordering::SeqCst);
        }
        let seal_done = Arc::new(AtomicBool::new(false));
        let cross_ctx = Box::new(CrossCtx {
            reg_b: Arc::clone(&reg_b),
            seal_done: Arc::clone(&seal_done),
        });
        let raw_cross = Box::into_raw(cross_ctx);
        reg_a.set(raw_cross as *mut c_void, Some(on_event_seal_b), None, None);

        let reg_a_emit = Arc::clone(&reg_a);
        let cross_thread = std::thread::spawn(move || {
            reg_a_emit.emit_event_json(r#"{"type":"cross"}"#);
        });

        std::thread::sleep(Duration::from_millis(40));
        assert!(
            !seal_done.load(Ordering::SeqCst),
            "reg_b.seal_and_clear must wait for reg_b's external callback even when called from reg_a's callback"
        );
        ctx_b.release.wait();
        cross_thread.join().expect("cross thread join");
        emit_b.join().expect("emit_b join");
        let _ = unsafe { Box::from_raw(raw_cross) };
        assert!(ctx_b.finished.load(Ordering::SeqCst));
        assert!(seal_done.load(Ordering::SeqCst));
    }

    #[test]
    fn block_on_future_handles_external_multi_thread_and_rejects_current_thread_or_own_runtime() {
        let dir = std::env::temp_dir().join(format!("lp-ffi-rt-check-{}", Uuid::new_v4()));
        let client = Arc::new(
            MobileClient::create(dir.to_str().unwrap(), Some("RT Test")).expect("create client"),
        );

        // 1. Plain non-Tokio thread succeeds.
        assert_eq!(client.block_on_future(async { 42u32 }), Ok(42));

        // 2. External MultiThread Tokio worker succeeds via `block_in_place`.
        let ext_mt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("ext mt");
        let c_mt = Arc::clone(&client);
        let mt_res = ext_mt.block_on(async move {
            tokio::spawn(async move { c_mt.block_on_future(async { 77u32 }) })
                .await
                .expect("join ext mt")
        });
        assert_eq!(mt_res, Ok(77));

        // 3. External CurrentThread Tokio runtime fails cleanly without panicking.
        let ext_ct = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("ext ct");
        let c_ct = Arc::clone(&client);
        let ct_res = ext_ct.block_on(async move { c_ct.block_on_future(async { 99u32 }) });
        assert_eq!(ct_res, Err(LpFfiStatus::ErrInternal));

        // 4. Calling from inside `client.runtime` fails cleanly without self-deadlocking.
        let c_own = Arc::clone(&client);
        let own_res = client
            .runtime
            .as_ref()
            .unwrap()
            .block_on(async move {
                tokio::spawn(async move { c_own.block_on_future(async { 11u32 }) })
                    .await
                    .expect("join own rt")
            });
        assert_eq!(own_res, Err(LpFfiStatus::ErrInternal));

        drop(client);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
