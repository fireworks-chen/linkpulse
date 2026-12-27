//! Core `ControllerOnly` mobile FFI client runtime, callback registry, pairing, and session engine.
//!
//! Security & architectural invariants:
//! - Strictly `DeviceRole::ControllerOnly`: NEVER opens host/listening ports (`:48184`, `:48189`,
//!   `:48191`, `:48192`, `:48198`, `:48199`, `:48200`, `:48210`) or advertises host presence.
//! - LAN pairing redemption MUST present a complete 64-hex SPKI SHA-256 fingerprint and goes
//!   exclusively through `linkpulse_core::lan_pair::redeem_lan_trust_code_pinned` (TLS 1.3 + ALPN h2).
//! - Callbacks are stopped atomically before teardown (`seal_and_clear`) and never invoked while
//!   holding internal state mutexes (zero UAF, zero lock-order deadlocks).

use std::collections::HashMap;
use std::ffi::{c_int, c_void, CString};
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use linkpulse_core::discovery::DeviceRole;
use linkpulse_core::foundation::tls::{
    generate_self_signed_identity, normalize_spki_sha256, verify_spki_sha256_constant_time,
};
use linkpulse_core::foundation::{DeviceIdentityRef, SessionLifecycleTracker};
use linkpulse_core::lan_pair::{normalize_trust_code, redeem_lan_trust_code_pinned, LanPairError};
use linkpulse_core::storage::{CredentialStore, FileCredentialStore};
use linkpulse_core::{
    merge_device_registry, AuthSessionState, TrustOrigin, TrustStore, TrustedHostRecord,
};
use linkpulse_proto::{
    AudioCaptureMode, ConnectionState, DeviceInfo, DeviceOs, DeviceStatus, HostCapabilities,
    HostRuntimeStatus, HostSupportLevel, LanRedeemRequest, QualityPreset, SessionPermission,
    SessionRequest, ToolCapabilities, VideoCodec, VirtualDisplayCapability,
    DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT, DEFAULT_LINKPULSE_LAN_CTRL_PORT,
    DEFAULT_LINKPULSE_RTSP_PORT, HOST_CONTRACT_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::abi::{
    LpAudioPacketCallback, LpEventCallback, LpFfiStatus, LpTouchAction, LpVideoFrameCallback,
};
use crate::tools::{enqueue_on_manager, ActiveSessionAuthSnapshot, MobileToolsBridge};

const DEFAULT_MOBILE_DEVICE_NAME: &str = "LinkPulse Mobile";
const MIN_STREAM_DIMENSION: u32 = 320;
const MAX_STREAM_WIDTH: u32 = 7680;
const MAX_STREAM_HEIGHT: u32 = 7680;
const MIN_STREAM_FPS: u32 = 15;
const MAX_STREAM_FPS: u32 = 240;

#[derive(Default)]
struct CallbackSlot {
    user_data: usize,
    on_event: LpEventCallback,
    on_video: LpVideoFrameCallback,
    on_audio: LpAudioPacketCallback,
}

/// Thread-safe callback registry supporting atomic teardown sealing to prevent UAF.
pub(crate) struct CallbackRegistry {
    sealed: AtomicBool,
    slot: RwLock<CallbackSlot>,
}

impl Default for CallbackRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl CallbackRegistry {
    pub(crate) fn new() -> Self {
        Self {
            sealed: AtomicBool::new(false),
            slot: RwLock::new(CallbackSlot::default()),
        }
    }

    pub(crate) fn set(
        &self,
        user_data: *mut c_void,
        on_event: LpEventCallback,
        on_video: LpVideoFrameCallback,
        on_audio: LpAudioPacketCallback,
    ) {
        let mut guard = self.slot.write().unwrap_or_else(|e| e.into_inner());
        if self.sealed.load(Ordering::Acquire) {
            return;
        }
        guard.user_data = user_data as usize;
        guard.on_event = on_event;
        guard.on_video = on_video;
        guard.on_audio = on_audio;
    }

    /// Permanently disables all callbacks and blocks until every in-flight callback invocation
    /// completes before returning, eliminating any post-destroy UAF on `user_data`.
    pub(crate) fn seal_and_clear(&self) {
        self.sealed.store(true, Ordering::SeqCst);
        let mut guard = self.slot.write().unwrap_or_else(|e| e.into_inner());
        guard.user_data = 0;
        guard.on_event = None;
        guard.on_video = None;
        guard.on_audio = None;
    }

    pub(crate) fn emit_event_json(&self, event_json: &str) {
        if self.sealed.load(Ordering::Acquire) {
            return;
        }
        let guard = self.slot.read().unwrap_or_else(|e| e.into_inner());
        if self.sealed.load(Ordering::Acquire) {
            return;
        }
        let Some(callback) = guard.on_event else {
            return;
        };
        let sanitized = if event_json.as_bytes().contains(&0) {
            event_json.replace('\0', "")
        } else {
            event_json.to_string()
        };
        if let Ok(cstr) = CString::new(sanitized) {
            // SAFETY: Callback pointer and user_data remain valid while holding the read lock;
            // `seal_and_clear` acquires the write lock before `lp_ffi_client_destroy` returns.
            unsafe {
                callback(guard.user_data as *mut c_void, cstr.as_ptr());
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn emit_video_frame(&self, annex_b: &[u8], pts_us: u64, is_idr: bool) {
        if self.sealed.load(Ordering::Acquire) || annex_b.is_empty() {
            return;
        }
        let guard = self.slot.read().unwrap_or_else(|e| e.into_inner());
        if self.sealed.load(Ordering::Acquire) {
            return;
        }
        if let Some(callback) = guard.on_video {
            unsafe {
                callback(
                    guard.user_data as *mut c_void,
                    annex_b.as_ptr(),
                    annex_b.len(),
                    pts_us,
                    is_idr,
                );
            }
        }
    }

    #[allow(dead_code)]
    pub(crate) fn emit_audio_packet(&self, opus: &[u8], pts_us: u64) {
        if self.sealed.load(Ordering::Acquire) || opus.is_empty() {
            return;
        }
        let guard = self.slot.read().unwrap_or_else(|e| e.into_inner());
        if self.sealed.load(Ordering::Acquire) {
            return;
        }
        if let Some(callback) = guard.on_audio {
            unsafe {
                callback(
                    guard.user_data as *mut c_void,
                    opus.as_ptr(),
                    opus.len(),
                    pts_us,
                );
            }
        }
    }
}

/// Mobile `NativeSessionDescriptor` JSON returned by `lp_ffi_start_session_json`.
///
/// Retains every canonical field of `linkpulse_player_native::NativeSessionDescriptor`
/// (`session_id`, `target_device_id`, `quality`, `backend`, `view_only`, `virtual_display`)
/// alongside attempt correlation and negotiated mobile session parameters.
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_spki_sha256: Option<String>,
}

#[derive(Debug, Default)]
struct HotPathInputCounters {
    touch_events: u64,
    mouse_abs_events: u64,
    key_events: u64,
    last_touch_pointer: u32,
    last_touch_x: f32,
    last_touch_y: f32,
    last_mouse_x: i16,
    last_mouse_y: i16,
    last_vk_code: i16,
}

struct ActiveSession {
    session_id: Uuid,
    attempt_id: Uuid,
    target_device_id: String,
    host_spki_sha256: Option<String>,
    view_only: bool,
    effective_permissions: SessionPermission,
    tracker: SessionLifecycleTracker,
    inputs: HotPathInputCounters,
}

impl ActiveSession {
    fn auth_snapshot(&self) -> ActiveSessionAuthSnapshot {
        ActiveSessionAuthSnapshot {
            target_device_id: self.target_device_id.clone(),
            view_only: self.view_only,
            effective_permissions: self.effective_permissions,
        }
    }
}

/// Thread-safe (`Send + Sync`) mobile controller client behind opaque `LpClientHandle`.
pub(crate) struct MobileClient {
    runtime: Option<tokio::runtime::Runtime>,
    #[allow(dead_code)]
    data_dir: PathBuf,
    device_id: String,
    device_name: String,
    role: DeviceRole,
    identity: DeviceIdentityRef,
    credential_store: FileCredentialStore,
    trust_store: Arc<TrustStore>,
    callbacks: Arc<CallbackRegistry>,
    active_session: Mutex<Option<ActiveSession>>,
    tools: MobileToolsBridge,
}

impl Drop for MobileClient {
    fn drop(&mut self) {
        self.shutdown_internal();
    }
}

impl MobileClient {
    /// Creates a new strictly `ControllerOnly` mobile client with persistent `TrustStore`,
    /// Tokio runtime, unique X.509 SPKI identity, and unified `TransferManager`.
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

        let identity = generate_self_signed_identity(&device_id, &["localhost", "127.0.0.1"])
            .map_err(|_| LpFfiStatus::ErrInternal)?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("linkpulse-ffi")
            .build()
            .map_err(|_| LpFfiStatus::ErrInternal)?;

        let tools = MobileToolsBridge::new(transfers_dir, device_id.clone());

        let role = DeviceRole::ControllerOnly;
        debug_assert!(!role.can_host());

        Ok(Self {
            runtime: Some(runtime),
            data_dir,
            device_id,
            device_name,
            role,
            identity,
            credential_store,
            trust_store,
            callbacks: Arc::new(CallbackRegistry::new()),
            active_session: Mutex::new(None),
            tools,
        })
    }

    pub(crate) fn shutdown_internal(&mut self) {
        // Seal callbacks FIRST so no callback can fire during or after teardown.
        self.callbacks.seal_and_clear();
        if let Ok(mut guard) = self.active_session.lock() {
            *guard = None;
        }
        self.tools.close_all_terminals();
        if let Some(rt) = self.runtime.take() {
            if tokio::runtime::Handle::try_current().is_ok() {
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
        if tokio::runtime::Handle::try_current().is_ok() {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            rt.spawn(async move {
                let _ = tx.send(fut.await);
            });
            rx.recv().map_err(|_| LpFfiStatus::ErrInternal)
        } else {
            Ok(rt.block_on(fut))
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

        let active_target = self
            .active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| s.target_device_id.clone());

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

        if let Some(ref target_id) = active_target {
            for dev in &mut devices {
                if &dev.device_id == target_id {
                    dev.status = DeviceStatus::InSession;
                    dev.connection_label = "会话连接中".to_string();
                }
            }
        }

        serde_json::to_string(&devices).map_err(|_| LpFfiStatus::ErrInternal)
    }

    pub(crate) fn get_auth_state_json(&self) -> Result<String, LpFfiStatus> {
        let persisted = self.credential_store.load().unwrap_or_default();
        let is_connected = self
            .active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();

        let state = AuthSessionState {
            authenticated: persisted.access_token.is_some() && persisted.user.is_some(),
            server_url: persisted.server_url,
            user: persisted.user,
            connection_state: if is_connected {
                ConnectionState::Connected
            } else {
                ConnectionState::Disconnected
            },
        };

        serde_json::to_string(&state).map_err(|_| LpFfiStatus::ErrInternal)
    }

    pub(crate) fn get_capabilities_json(&self) -> Result<String, LpFfiStatus> {
        debug_assert_eq!(self.role, DeviceRole::ControllerOnly);
        let caps = HostCapabilities {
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
        };
        serde_json::to_string(&caps).map_err(|_| LpFfiStatus::ErrInternal)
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

        let req = LanRedeemRequest {
            code: normalized_code,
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

        let existing = self.trust_store.get_host(&redeemed.host_device_id);
        let trusted_at = HostRuntimeStatus::unsupported("").updated_at;
        let last_known_addr = format_host_port(&host, redeemed.stream_http_port);

        let record = TrustedHostRecord {
            device_id: redeemed.host_device_id.clone(),
            name: redeemed.host_device_name.clone(),
            os: existing.as_ref().map(|e| e.os).unwrap_or(DeviceOs::Windows),
            spki_sha256: redeemed.host_spki_sha256.clone(),
            origin: TrustOrigin::LanOtpQr,
            last_known_addr: Some(last_known_addr),
            stream_http_port: Some(redeemed.stream_http_port),
            stream_https_port: Some(redeemed.stream_https_port),
            lan_ctrl_port: Some(port),
            mac_address: existing.and_then(|e| e.mac_address),
            account_id: None,
            trusted_at,
            last_connected_at: None,
        };

        self.trust_store
            .upsert_host(record.clone())
            .map_err(|_| LpFfiStatus::ErrInternal)?;

        let event_json = json!({
            "type": "host_paired",
            "device_id": record.device_id,
            "name": record.name,
            "spki_sha256": record.spki_sha256,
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

        let canonical_device_id = removed
            .as_ref()
            .map(|r| r.device_id.as_str())
            .unwrap_or(target);
        let removed_spki = removed.as_ref().map(|r| r.spki_sha256.as_str());

        // Disconnect active session immediately if it targets the revoked host or its SPKI.
        let ended_event = {
            let mut guard = self.active_session.lock().unwrap_or_else(|e| e.into_inner());
            let should_disconnect = guard.as_ref().is_some_and(|sess| {
                sess.target_device_id == target
                    || sess.target_device_id == canonical_device_id
                    || removed_spki.is_some_and(|spki| {
                        sess.host_spki_sha256
                            .as_deref()
                            .is_some_and(|s| verify_spki_sha256_constant_time(s, spki))
                    })
                    || sess
                        .host_spki_sha256
                        .as_deref()
                        .is_some_and(|s| verify_spki_sha256_constant_time(s, target))
            });
            if should_disconnect {
                guard.take().map(|sess| build_session_ended_event(&sess, "host_revoked"))
            } else {
                None
            }
        };

        let mut closed_terminals = self.tools.close_terminals_for_device(canonical_device_id);
        if canonical_device_id != target {
            closed_terminals.extend(self.tools.close_terminals_for_device(target));
        }

        for term in closed_terminals {
            let ev = json!({
                "type": "terminal_exited",
                "terminal_id": term.terminal_id,
                "target_device_id": term.target_device_id,
                "reason": "host_revoked"
            })
            .to_string();
            self.callbacks.emit_event_json(&ev);
        }

        if let Some(ended_json) = ended_event {
            self.callbacks.emit_event_json(&ended_json);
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
        let req: SessionRequest =
            serde_json::from_str(session_request_json).map_err(|_| LpFfiStatus::ErrInvalidArg)?;
        validate_session_request(&req)?;

        let effective_permissions = resolve_session_permissions(&req)?;
        let target_device_id = req.target_device_id.trim().to_string();
        let host_spki_sha256 = self
            .trust_store
            .get_host(&target_device_id)
            .map(|h| h.spki_sha256);

        let mut tracker = SessionLifecycleTracker::new_attempt();
        let session_id = Uuid::new_v4();
        tracker.bind_session(session_id);
        let attempt_id = tracker.attempt_id();

        let connecting_meta = tracker.next_meta();
        let connected_meta = tracker.next_meta();

        let descriptor = MobileSessionDescriptor {
            session_id,
            attempt_id,
            target_device_id: target_device_id.clone(),
            quality: req.quality,
            backend: mobile_gpu_backend_label().to_string(),
            view_only: req.view_only || !effective_permissions.input,
            virtual_display: req.virtual_display,
            client_width: req.client_width,
            client_height: req.client_height,
            client_fps: req.client_fps,
            effective_permissions,
            host_spki_sha256: host_spki_sha256.clone(),
        };

        let descriptor_json =
            serde_json::to_string(&descriptor).map_err(|_| LpFfiStatus::ErrInternal)?;

        let new_session = ActiveSession {
            session_id,
            attempt_id,
            target_device_id: target_device_id.clone(),
            host_spki_sha256,
            view_only: descriptor.view_only,
            effective_permissions,
            tracker,
            inputs: HotPathInputCounters::default(),
        };

        let previous_ended = {
            let mut guard = self.active_session.lock().unwrap_or_else(|e| e.into_inner());
            let prev = guard
                .take()
                .map(|old| build_session_ended_event(&old, "replaced_by_new_session"));
            *guard = Some(new_session);
            prev
        };

        if let Some(prev_json) = previous_ended {
            self.callbacks.emit_event_json(&prev_json);
        }

        let connecting_event = json!({
            "type": "session_status",
            "attempt_id": connecting_meta.attempt_id.unwrap_or(attempt_id).to_string(),
            "session_id": connecting_meta.session_id.unwrap_or(session_id).to_string(),
            "seq": connecting_meta.seq,
            "target_device_id": target_device_id,
            "phase": "connecting",
            "view_only": descriptor.view_only,
            "message": "正在建立移动端主控会话"
        })
        .to_string();
        self.callbacks.emit_event_json(&connecting_event);

        let connected_event = json!({
            "type": "session_status",
            "attempt_id": connected_meta.attempt_id.unwrap_or(attempt_id).to_string(),
            "session_id": connected_meta.session_id.unwrap_or(session_id).to_string(),
            "seq": connected_meta.seq,
            "target_device_id": descriptor.target_device_id,
            "phase": "connected",
            "view_only": descriptor.view_only,
            "message": "移动端主控会话已就绪"
        })
        .to_string();
        self.callbacks.emit_event_json(&connected_event);

        Ok(descriptor_json)
    }

    pub(crate) fn stop_session(&self) -> LpFfiStatus {
        let ended_json = {
            let mut guard = self.active_session.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .take()
                .map(|sess| build_session_ended_event(&sess, "stopped_by_user"))
        };
        if let Some(json) = ended_json {
            self.callbacks.emit_event_json(&json);
        }
        LpFfiStatus::Ok
    }

    pub(crate) fn send_touch(
        &self,
        pointer_id: u32,
        action_raw: c_int,
        x_norm: f32,
        y_norm: f32,
        pressure: f32,
    ) -> LpFfiStatus {
        if !LpTouchAction::is_valid_raw(action_raw) {
            return LpFfiStatus::ErrInvalidArg;
        }
        if !(0.0..=1.0).contains(&x_norm)
            || !(0.0..=1.0).contains(&y_norm)
            || !(0.0..=1.0).contains(&pressure)
        {
            return LpFfiStatus::ErrInvalidArg;
        }

        let mut guard = self.active_session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sess) = guard.as_mut() else {
            return LpFfiStatus::ErrNotConnected;
        };
        if sess.view_only || !sess.effective_permissions.input {
            return LpFfiStatus::ErrUnauthorized;
        }

        sess.inputs.touch_events = sess.inputs.touch_events.saturating_add(1);
        sess.inputs.last_touch_pointer = pointer_id;
        sess.inputs.last_touch_x = x_norm;
        sess.inputs.last_touch_y = y_norm;
        LpFfiStatus::Ok
    }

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

        let mut guard = self.active_session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sess) = guard.as_mut() else {
            return LpFfiStatus::ErrNotConnected;
        };
        if sess.view_only || !sess.effective_permissions.input {
            return LpFfiStatus::ErrUnauthorized;
        }

        sess.inputs.mouse_abs_events = sess.inputs.mouse_abs_events.saturating_add(1);
        sess.inputs.last_mouse_x = x;
        sess.inputs.last_mouse_y = y;
        LpFfiStatus::Ok
    }

    pub(crate) fn send_key(&self, vk_code: i16, _pressed: bool, _modifiers: u8) -> LpFfiStatus {
        if vk_code <= 0 || vk_code > 0xFF {
            return LpFfiStatus::ErrInvalidArg;
        }

        let mut guard = self.active_session.lock().unwrap_or_else(|e| e.into_inner());
        let Some(sess) = guard.as_mut() else {
            return LpFfiStatus::ErrNotConnected;
        };
        if sess.view_only || !sess.effective_permissions.input {
            return LpFfiStatus::ErrUnauthorized;
        }

        sess.inputs.key_events = sess.inputs.key_events.saturating_add(1);
        sess.inputs.last_vk_code = vk_code;
        LpFfiStatus::Ok
    }

    fn active_session_auth_snapshot(&self) -> Option<ActiveSessionAuthSnapshot> {
        self.active_session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(ActiveSession::auth_snapshot)
    }

    fn next_active_session_seq(&self) -> Option<(Uuid, Uuid, u64)> {
        let guard = self.active_session.lock().unwrap_or_else(|e| e.into_inner());
        let sess = guard.as_ref()?;
        let meta = sess.tracker.next_meta();
        Some((
            meta.attempt_id.unwrap_or(sess.attempt_id),
            meta.session_id.unwrap_or(sess.session_id),
            meta.seq,
        ))
    }

    pub(crate) fn clipboard_sync_text(&self, target_device_id: &str, text: &str) -> LpFfiStatus {
        let auth = self.active_session_auth_snapshot();
        let receipt = match self
            .tools
            .clipboard_sync_text(target_device_id, text, auth.as_ref())
        {
            Ok(r) => r,
            Err(status) => return status,
        };

        let meta = self.next_active_session_seq();
        let ev = json!({
            "type": "clipboard_synced",
            "attempt_id": meta.map(|(a, _, _)| a.to_string()),
            "session_id": meta.map(|(_, s, _)| s.to_string()),
            "seq": meta.map(|(_, _, q)| q).unwrap_or(receipt.seq),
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
        let auth = self.active_session_auth_snapshot();
        let item = self.tools.enqueue_file_transfer(
            transfer_request_json,
            auth.as_ref(),
            |manager, req| {
                self.block_on_future(enqueue_on_manager(manager, req))
                    .map_err(|_| {
                        linkpulse_core::foundation::FoundationError::Internal(
                            "runtime unavailable".to_string(),
                        )
                    })?
            },
        )?;

        let item_json = serde_json::to_string(&item).map_err(|_| LpFfiStatus::ErrInternal)?;
        let meta = self.next_active_session_seq();
        let ev = json!({
            "type": "transfer_enqueued",
            "attempt_id": meta.map(|(a, _, _)| a.to_string()),
            "session_id": meta.map(|(_, s, _)| s.to_string()),
            "seq": meta.map(|(_, _, q)| q).unwrap_or(0),
            "transfer_id": item.transfer_id.to_string(),
            "file_name": item.file_name,
            "remote_path": item.remote_path,
            "total_bytes": item.total_bytes,
            "state": item.state
        })
        .to_string();
        self.callbacks.emit_event_json(&ev);

        Ok(item_json)
    }

    pub(crate) fn terminal_open_json(
        &self,
        open_request_json: &str,
    ) -> Result<String, LpFfiStatus> {
        let auth = self.active_session_auth_snapshot();
        let info = self.tools.terminal_open(open_request_json, auth.as_ref())?;
        let session_json = serde_json::to_string(&info).map_err(|_| LpFfiStatus::ErrInternal)?;

        let meta = self.next_active_session_seq();
        let ev = json!({
            "type": "terminal_opened",
            "attempt_id": meta.map(|(a, _, _)| a.to_string()),
            "session_id": meta.map(|(_, s, _)| s.to_string()),
            "seq": meta.map(|(_, _, q)| q).unwrap_or(0),
            "terminal_id": info.terminal_id,
            "target_device_id": info.target_device_id,
            "shell": info.shell,
            "cols": info.cols,
            "rows": info.rows
        })
        .to_string();
        self.callbacks.emit_event_json(&ev);

        Ok(session_json)
    }

    pub(crate) fn terminal_write_b64(&self, terminal_id: &str, data_b64: &str) -> LpFfiStatus {
        let auth = self.active_session_auth_snapshot();
        match self
            .tools
            .terminal_write_b64(terminal_id, data_b64, auth.as_ref())
        {
            Ok(_) => LpFfiStatus::Ok,
            Err(status) => status,
        }
    }

    pub(crate) fn terminal_resize(&self, terminal_id: &str, cols: u16, rows: u16) -> LpFfiStatus {
        let auth = self.active_session_auth_snapshot();
        match self
            .tools
            .terminal_resize(terminal_id, cols, rows, auth.as_ref())
        {
            Ok(()) => LpFfiStatus::Ok,
            Err(status) => status,
        }
    }

    pub(crate) fn terminal_close(&self, terminal_id: &str) -> LpFfiStatus {
        let info = match self.tools.terminal_close(terminal_id) {
            Ok(info) => info,
            Err(status) => return status,
        };
        let meta = self.next_active_session_seq();
        let ev = json!({
            "type": "terminal_exited",
            "attempt_id": meta.map(|(a, _, _)| a.to_string()),
            "session_id": meta.map(|(_, s, _)| s.to_string()),
            "seq": meta.map(|(_, _, q)| q).unwrap_or(0),
            "terminal_id": info.terminal_id,
            "target_device_id": info.target_device_id,
            "reason": "closed_by_controller"
        })
        .to_string();
        self.callbacks.emit_event_json(&ev);
        LpFfiStatus::Ok
    }
}

fn build_session_ended_event(sess: &ActiveSession, reason: &str) -> String {
    let meta = sess.tracker.next_meta();
    json!({
        "type": "session_ended",
        "attempt_id": meta.attempt_id.unwrap_or(sess.attempt_id).to_string(),
        "session_id": meta.session_id.unwrap_or(sess.session_id).to_string(),
        "seq": meta.seq,
        "target_device_id": sess.target_device_id,
        "reason": reason
    })
    .to_string()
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

fn resolve_session_permissions(req: &SessionRequest) -> Result<SessionPermission, LpFfiStatus> {
    let mut perm = match req.requested_permissions {
        Some(requested) => {
            if !requested.view {
                return Err(LpFfiStatus::ErrUnauthorized);
            }
            SessionPermission {
                view: true,
                input: requested.input,
                tools: requested.tools,
            }
        }
        None => {
            if req.view_only {
                SessionPermission::view_only()
            } else {
                SessionPermission::control_only()
            }
        }
    };

    if req.view_only {
        perm.input = false;
        perm.tools.clipboard_write = false;
        perm.tools.file_upload = false;
        perm.tools.terminal = false;
        perm.tools.port_mapping = false;
    }

    Ok(perm)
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
}
