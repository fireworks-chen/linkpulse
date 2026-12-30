use std::{
    collections::HashMap,
    future::Future,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering},
        Arc, Mutex, OnceLock, RwLock, Weak,
    },
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use linkpulse_core::{
    compute_account_hash, compute_sas_code, fetch_lan_host_banner_pinned,
    fetch_lan_host_banner_tls,
    foundation::{SessionLifecycleTracker, TransferSink, UnifiedRouteSelector},
    network::{classify_ipv4_addr, EndpointKind},
    poll_lan_pair_status_pinned, request_lan_pair_tls_sas, sas_envelope_context,
    storage::{CredentialStore, MemoryCredentialStore},
    AccountDirectoryProvider, AuthGate, AuthGateError, CoreError, EngineEvent, HostControlContract,
    LinkPulseEngine, OtpEnvelopeCipher, OtpEnvelopePayload, PreparedRoute, RouteRequest,
    TrustOrigin, TrustStore, TrustedHostRecord,
};
use linkpulse_player_native::{
    active_backend, local_video_decoder_capabilities, CodecPreference, ColorMode,
    NativePlayerConfig, NativePlayerError, NativePlayerWindow, NativeSessionDescriptor,
    NativeStreamState, NativeVideoCodec, PlayerControlEvent, PlayerInputEvent, PrivacyScreenMode,
    ResolutionMode, StreamQualityMode, StreamTelemetryMetrics, VideoFrameTimingMeta,
};
use linkpulse_proto::{
    AccountTrustAssertion, AssistRedeemResponse, CandidateType, ConflictPolicy,
    ConnectionCandidate, ConsumeSessionRequest, ConsumeSessionResponse, DeviceCapabilities,
    DeviceInfo, DeviceOs, HostCapabilities, HostSupportLevel, LanPairRequest, LanPairStatus,
    LinkPulsePermission, PermissionPreset, RemoteAuthPolicy, SessionGrant, SessionPermission,
    SessionRequest, SignalingMessage, TransferDirection, TransferRequest, TransferSourceKind,
    VideoCodec, VirtualDisplayCapability, DEFAULT_LINKPULSE_HTTPS_PORT,
    DEFAULT_LINKPULSE_HTTP_PORT, DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use linkpulse_stream::{
    ffi::{
        CONN_STATUS_OKAY, CONN_STATUS_POOR, MODIFIER_ALT, MODIFIER_CTRL, MODIFIER_EXTENDED,
        MODIFIER_META, SCM_AV1_HIGH10_444, SCM_AV1_HIGH8_444, SCM_AV1_MAIN10, SCM_AV1_MAIN8,
        SCM_H264_HIGH8_444, SCM_HEVC, SCM_HEVC_MAIN10, SCM_HEVC_REXT10_444, SCM_HEVC_REXT8_444,
        VIDEO_FORMAT_MASK_AV1, VIDEO_FORMAT_MASK_H264, VIDEO_FORMAT_MASK_H265,
    },
    session::recommended_bitrate_kbps,
    ApolloClient, AudioSampleSink, ClientIdentity, ConnectionEventListener, MoonlightSession,
    PaddedAccessUnit, PairingCrypto, ServerInfo, StreamConfig, StreamError, VideoDecodeUnitMeta,
    VideoDeliveryMode, VideoFrameSink, VideoFrameType, VideoSetupInfo, DR_NEED_IDR, DR_OK,
};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use tokio::{sync::watch, task::JoinHandle};
use uuid::Uuid;

use crate::otp_cipher::RsaOaepOtpCipher;

const VK_CONTROL: i16 = 0x11;
const VK_MENU: i16 = 0x12;
const VK_DELETE: i16 = 0x2E;
const VK_LWIN: i16 = 0x5B;
const VK_LCONTROL: i16 = 0xA2;
const VK_L: i16 = 0x4C;
const VK_Q: i16 = 0x51;

const MIN_CUSTOM_BITRATE_KBPS: u32 = 5_000;
const MAX_CUSTOM_BITRATE_KBPS: u32 = 150_000;

const MIN_STREAM_DIMENSION: u32 = 320;
const MAX_STREAM_WIDTH: u32 = 7680;
const MAX_STREAM_HEIGHT: u32 = 7680;
const MIN_STREAM_FPS: u32 = 15;
const MAX_STREAM_FPS: u32 = 240;

const CONSECUTIVE_DECODE_FAILURE_THRESHOLD: u32 = 5;
const FIRST_FRAME_TIMEOUT_SECS: u32 = 10;
const STREAM_STALL_TIMEOUT_SECS: u32 = 10;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionStatusEvent {
    pub attempt_id: String,
    pub session_id: String,
    pub seq: u64,
    pub target_device_id: String,
    pub phase: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_signal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_action: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionEndedEvent {
    pub attempt_id: String,
    pub session_id: String,
    pub seq: u64,
    pub target_device_id: String,
    pub reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_signal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_action: Option<String>,
}

/// Three-signal recovery hint surfaced to UI so users receive actionable guidance instead of
/// hanging silently on engine crashes, connection timeouts, or persistent decode failures.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RecoveryHint {
    pub signal: &'static str,
    pub action: &'static str,
    pub message: String,
}

/// Thread-safe tracker for the three streaming recovery signals:
/// 1. `engine_exited` — host streaming engine exited or terminated unexpectedly
/// 2. `connection_timeout` — first-frame wait timeout or extended stream stall
/// 3. `decode_consecutive_failures` — repeated hardware decode failures requesting IDR recovery
#[derive(Debug, Default)]
pub(crate) struct RecoverySignalTracker {
    first_frame_presented: AtomicBool,
    consecutive_decode_failures: AtomicU32,
    decode_hint_emitted: AtomicBool,
    timeout_hint_emitted: AtomicBool,
    wait_or_stall_secs: AtomicU32,
    engine_exit_emitted: AtomicBool,
}

impl RecoverySignalTracker {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Marks the first rendered frame and returns `true` strictly on the first transition.
    pub(crate) fn on_first_frame_presented(&self) -> bool {
        let was_presented = self.first_frame_presented.swap(true, Ordering::AcqRel);
        self.wait_or_stall_secs.store(0, Ordering::Release);
        self.timeout_hint_emitted.store(false, Ordering::Release);
        self.consecutive_decode_failures.store(0, Ordering::Release);
        self.decode_hint_emitted.store(false, Ordering::Release);
        !was_presented
    }

    /// Clears consecutive decode failure counters when a frame submits cleanly.
    pub(crate) fn on_decode_success(&self) {
        self.consecutive_decode_failures.store(0, Ordering::Release);
        self.decode_hint_emitted.store(false, Ordering::Release);
    }

    /// Records a hardware decode error and emits a deduplicated recovery hint once consecutive
    /// failures reach [`CONSECUTIVE_DECODE_FAILURE_THRESHOLD`].
    pub(crate) fn on_decode_failure(&self) -> Option<RecoveryHint> {
        let streak = self.consecutive_decode_failures.fetch_add(1, Ordering::AcqRel) + 1;
        if streak >= CONSECUTIVE_DECODE_FAILURE_THRESHOLD
            && !self.decode_hint_emitted.swap(true, Ordering::AcqRel)
        {
            return Some(RecoveryHint {
                signal: "decode_consecutive_failures",
                action: "switch_quality_or_reconnect",
                message: format!(
                    "硬件视频解码连续失败 {streak} 次，已请求远端重发关键帧；若画面持续黑屏或花屏，建议切换「流畅」画质或重新连接"
                ),
            });
        }
        None
    }

    /// Advances the 1 Hz telemetry watchdog for first-frame timeout and mid-stream stall detection.
    pub(crate) fn on_telemetry_tick(
        &self,
        submitted_delta: u64,
        rendered_delta: Option<u64>,
    ) -> Option<RecoveryHint> {
        let has_progress = submitted_delta > 0 || rendered_delta.unwrap_or(0) > 0;
        if has_progress {
            self.wait_or_stall_secs.store(0, Ordering::Release);
            self.timeout_hint_emitted.store(false, Ordering::Release);
            return None;
        }

        let elapsed = self.wait_or_stall_secs.fetch_add(1, Ordering::AcqRel) + 1;
        let first_frame_seen = self.first_frame_presented.load(Ordering::Acquire);
        let threshold = if first_frame_seen {
            STREAM_STALL_TIMEOUT_SECS
        } else {
            FIRST_FRAME_TIMEOUT_SECS
        };

        if elapsed >= threshold && !self.timeout_hint_emitted.swap(true, Ordering::AcqRel) {
            if !first_frame_seen {
                return Some(RecoveryHint {
                    signal: "connection_timeout",
                    action: "send_host_sas_or_reconnect",
                    message: "连接超时：长时间未收到远端首帧画面。若被控端处于锁屏/UAC 安全桌面，可尝试发送 Ctrl+Alt+Del (SAS)，或检查防火墙 UDP 48198-48200 后重连".to_string(),
                });
            }
            return Some(RecoveryHint {
                signal: "connection_timeout",
                action: "reconnect_or_check_network",
                message: "远端画面长时间无新帧更新（连接超时或网络中断），请检查网络连通性或点击重新连接".to_string(),
            });
        }
        None
    }

    /// Classifies `ConnectionEventListener::stage_failed` into connection timeout vs engine exit.
    pub(crate) fn on_stage_failed(&self, stage_name: &str, error_code: i32) -> RecoveryHint {
        let lower = stage_name.to_ascii_lowercase();
        let is_timeout = lower.contains("timeout")
            || lower.contains("ping")
            || error_code == 10060
            || error_code == 110
            || error_code == -1;
        if is_timeout {
            RecoveryHint {
                signal: "connection_timeout",
                action: "check_firewall_or_reconnect",
                message: format!(
                    "连接阶段「{stage_name}」超时（code {error_code}），请检查目标主机防火墙与 UDP/RTSP 端口后重试"
                ),
            }
        } else {
            RecoveryHint {
                signal: "engine_exited",
                action: "check_host_engine_or_reconnect",
                message: format!(
                    "远端串流阶段「{stage_name}」失败（code {error_code}），被控端引擎可能已退出或重启，请检查被控端状态后重试"
                ),
            }
        }
    }

    /// Classifies unexpected stream termination (`connection_terminated`) into a recovery hint.
    pub(crate) fn on_engine_termination(&self, error_code: i32) -> Option<RecoveryHint> {
        if error_code == 0 {
            return None;
        }
        if self.engine_exit_emitted.swap(true, Ordering::AcqRel) {
            return None;
        }
        if error_code == 10060 || error_code == 110 || error_code == -1 {
            Some(RecoveryHint {
                signal: "connection_timeout",
                action: "reconnect_or_send_host_sas",
                message: format!(
                    "远程连接超时中断（code {error_code}），请检查网络或尝试重连；若被控端锁屏可发送 Ctrl+Alt+Del (SAS)"
                ),
            })
        } else {
            Some(RecoveryHint {
                signal: "engine_exited",
                action: "check_host_engine_or_reconnect",
                message: format!(
                    "被控端串流引擎已退出或连接异常中断（code {error_code}），请检查被控端服务运行状态后重新连接"
                ),
            })
        }
    }
}

/// Sequenced event emitter backed by [`SessionLifecycleTracker`], guaranteeing strictly monotonic
/// `seq` numbers and consistent `(attempt_id, session_id)` correlation across every status and
/// termination event in a connection attempt's lifecycle.
#[derive(Clone)]
struct SessionEventEmitter {
    tracker: Arc<Mutex<SessionLifecycleTracker>>,
    target_device_id: String,
    app_handle: AppHandle,
}

impl SessionEventEmitter {
    fn new(target_device_id: String, app_handle: AppHandle) -> Self {
        Self {
            tracker: Arc::new(Mutex::new(SessionLifecycleTracker::new_attempt())),
            target_device_id,
            app_handle,
        }
    }

    fn attempt_id(&self) -> Uuid {
        self.tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .attempt_id()
    }

    fn bind_session(&self, session_id: Uuid) {
        self.tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .bind_session(session_id);
    }

    fn build_status_event(
        &self,
        phase: &str,
        message: String,
        recovery: Option<&RecoveryHint>,
    ) -> SessionStatusEvent {
        let meta = self
            .tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .next_meta();
        SessionStatusEvent {
            attempt_id: meta
                .attempt_id
                .map(|id| id.to_string())
                .unwrap_or_default(),
            session_id: meta
                .session_id
                .map(|id| id.to_string())
                .unwrap_or_default(),
            seq: meta.seq,
            target_device_id: self.target_device_id.clone(),
            phase: phase.to_string(),
            message,
            recovery_signal: recovery.map(|r| r.signal.to_string()),
            recovery_action: recovery.map(|r| r.action.to_string()),
        }
    }

    fn build_ended_event(
        &self,
        reason: String,
        recovery: Option<&RecoveryHint>,
    ) -> SessionEndedEvent {
        let meta = self
            .tracker
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .next_meta();
        SessionEndedEvent {
            attempt_id: meta
                .attempt_id
                .map(|id| id.to_string())
                .unwrap_or_default(),
            session_id: meta
                .session_id
                .map(|id| id.to_string())
                .unwrap_or_default(),
            seq: meta.seq,
            target_device_id: self.target_device_id.clone(),
            reason,
            recovery_signal: recovery.map(|r| r.signal.to_string()),
            recovery_action: recovery.map(|r| r.action.to_string()),
        }
    }

    fn emit_status(&self, phase: &str, message: String) {
        let event = self.build_status_event(phase, message, None);
        let _ = self.app_handle.emit("linkpulse://session-status", event);
    }

    fn emit_recovery_hint(&self, hint: &RecoveryHint) {
        let event = self.build_status_event("recovery_hint", hint.message.clone(), Some(hint));
        let _ = self.app_handle.emit("linkpulse://session-status", event);
    }

    fn emit_ended(&self, reason: String, recovery: Option<&RecoveryHint>) {
        let event = self.build_ended_event(reason, recovery);
        let _ = self.app_handle.emit("linkpulse://session-ended", event);
    }

    fn emit_open_tool(&self, kind: &str, device_name: &str) {
        let payload = serde_json::json!({
            "kind": kind,
            "device_id": self.target_device_id,
            "device_name": device_name,
        });
        let _ = self.app_handle.emit("linkpulse://open-tool-window", payload);
    }
}

/// Early-registered attempt cancellation token created before any network or pairing step so
/// cancel/restart requests never race with in-flight grants, probes, SAS polls, or handshakes.
struct AttemptCancelToken {
    attempt_id: Uuid,
    target_device_id: String,
    session_id: Mutex<Option<Uuid>>,
    target_spki: Mutex<Option<String>>,
    cancelled: AtomicBool,
    tx: watch::Sender<bool>,
}

impl AttemptCancelToken {
    fn new(attempt_id: Uuid, target_device_id: String) -> Self {
        let (tx, _rx) = watch::channel(false);
        Self {
            attempt_id,
            target_device_id,
            session_id: Mutex::new(None),
            target_spki: Mutex::new(None),
            cancelled: AtomicBool::new(false),
            tx,
        }
    }

    fn set_session_id(&self, session_id: Option<Uuid>) {
        if let Ok(mut slot) = self.session_id.lock() {
            *slot = session_id;
        }
    }

    fn session_id(&self) -> Option<Uuid> {
        self.session_id
            .lock()
            .ok()
            .and_then(|g| *g)
            .filter(|sid| !sid.is_nil())
    }

    fn matches_session(&self, expected: Uuid) -> bool {
        self.session_id
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|sid| sid == expected)
    }

    fn set_target_spki(&self, spki: Option<String>) {
        if let Ok(mut slot) = self.target_spki.lock() {
            *slot = spki;
        }
    }

    fn matches_peer(&self, device_ids: &[String], spkis: &[String]) -> bool {
        let id_match = device_ids.iter().any(|id| id == &self.target_device_id);
        let spki_match = self
            .target_spki
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .is_some_and(|spki| spkis.iter().any(|s| s.eq_ignore_ascii_case(&spki)));
        id_match || spki_match
    }

    /// Atomically cancels this pending attempt under `self.session_id` lock if EITHER:
    /// - it is already bound to `revoked_session_id` (closing the `disconnect_session(A) ->
    ///   set_session_id(Some(A)) -> fallback` interleaving atomically!), OR
    /// - it currently has NO non-nil `session_id` AND matches `device_ids` / `spkis`.
    ///
    /// Any pending attempt bound to a different non-nil `session_id` (such as a same-peer
    /// replacement session B) is NEVER cancelled (C13).
    fn cancel_if_session_or_sessionless_matching_peer(
        &self,
        revoked_session_id: Uuid,
        device_ids: &[String],
        spkis: &[String],
    ) -> bool {
        let guard = self.session_id.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(bound_sid) = (*guard).filter(|sid| !sid.is_nil()) {
            if !revoked_session_id.is_nil() && bound_sid == revoked_session_id {
                self.cancel();
                return true;
            }
            return false;
        }
        if !self.matches_peer(device_ids, spkis) {
            return false;
        }
        self.cancel();
        true
    }

    fn subscribe(&self) -> watch::Receiver<bool> {
        self.tx.subscribe()
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = self.tx.send(true);
    }

    fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire) || *self.tx.borrow()
    }
}

/// Publishes `session_id` on `cancel_token` and immediately checks `is_revoked(session_id)`
/// (C13). Because `LinkPulseEngine` records revocations in `RevokedSessionJournal` BEFORE
/// broadcasting `SessionGrantRevoked`, any revocation racing with route preparation or session
/// binding is guaranteed to be observed either by the revocation handler (after `set_session_id`)
/// or immediately here before the attempt can proceed!
fn bind_session_id_and_check_revoked(
    cancel_token: &AttemptCancelToken,
    session_id: Uuid,
    is_revoked: impl FnOnce(Uuid) -> bool,
) -> bool {
    cancel_token.set_session_id(Some(session_id));
    if cancel_token.is_cancelled() || (!session_id.is_nil() && is_revoked(session_id)) {
        cancel_token.cancel();
        return false;
    }
    true
}

async fn run_cancellable<T, F>(cancel_rx: &mut watch::Receiver<bool>, fut: F) -> Result<T, ()>
where
    F: Future<Output = T>,
{
    if *cancel_rx.borrow() {
        return Err(());
    }
    tokio::pin!(fut);
    tokio::select! {
        biased;
        _ = cancel_rx.changed() => {
            if *cancel_rx.borrow() {
                Err(())
            } else {
                Ok(fut.await)
            }
        }
        val = &mut fut => Ok(val),
    }
}

struct AttemptCancelGuard {
    slot: Arc<Mutex<Option<Arc<AttemptCancelToken>>>>,
    attempt_id: Uuid,
}

impl Drop for AttemptCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.slot.lock() {
            if guard
                .as_ref()
                .is_some_and(|existing| existing.attempt_id == self.attempt_id)
            {
                *guard = None;
            }
        }
    }
}

struct ActiveStreamSession {
    descriptor: NativeSessionDescriptor,
    target_spki: String,
    file_upload_granted: bool,
    moonlight_epoch: u64,
    player: Arc<NativePlayerWindow>,
    moonlight: Arc<RwLock<Option<Arc<MoonlightSession>>>>,
    apollo: ApolloClient,
    view_only_flag: Arc<AtomicBool>,
    emitter: SessionEventEmitter,
    /// Immutable ownership flag set at session creation (`!effective_view_only`).
    /// Runtime `ToggleViewOnly` only locks input & updates UI state and MUST NOT alter whether
    /// disconnecting cancels the remote host desktop session.
    owns_host_session: bool,
    launched_virtual_display: Arc<AtomicBool>,
    virtual_display_pref: Arc<AtomicBool>,
    auto_lock_on_disconnect: Arc<AtomicBool>,
    target_os: Option<DeviceOs>,
    _route: PreparedRoute,
    telemetry_task: JoinHandle<()>,
}

impl ActiveStreamSession {
    fn should_cancel_on_disconnect(&self) -> bool {
        let launched = self.launched_virtual_display.load(Ordering::Acquire);
        let config_dirty = self.virtual_display_pref.load(Ordering::Acquire) != launched;
        should_cancel_host_on_disconnect(self.owns_host_session, launched, config_dirty)
    }

    fn shutdown_sync(&self) {
        self.telemetry_task.abort();
        let taken = self
            .moonlight
            .write()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(session) = taken {
            session.stop();
        }
        self.player.close();
    }
}

/// Runs `ActiveStreamSession::shutdown_sync()` (which may block on `LiStopConnection` / thread joins)
/// on Tokio's blocking pool so async runtime worker threads are never blocked.
async fn shutdown_active_session(sess: ActiveStreamSession, cancel_host_if_owned: bool) {
    let session_id = sess.descriptor.session_id;
    let moonlight_epoch = sess.moonlight_epoch;
    let owns_host_session = sess.owns_host_session;
    let cancel_host = cancel_host_if_owned && sess.should_cancel_on_disconnect();
    if let Some(desktop_state) = sess.emitter.app_handle.try_state::<crate::DesktopState>() {
        desktop_state
            .business
            .transfers
            .clear_active_window_drop_context_if_session(session_id);
    }

    // If user enabled `自动锁屏` in the Security Shield panel and this session has input control,
    // lock the remote desktop BEFORE tearing down Moonlight's input channel.
    if cancel_host_if_owned
        && sess.auto_lock_on_disconnect.load(Ordering::Acquire)
        && should_forward_input(&sess.view_only_flag)
    {
        let ml_arc = sess.moonlight.read().ok().and_then(|g| g.clone());
        let sent_lock = ml_arc
            .as_deref()
            .map(|ml| send_host_lock_screen_sequence(ml, sess.target_os))
            .map(|r| r.is_ok())
            .unwrap_or(false);
        if sent_lock {
            tracing::info!(
                %session_id,
                target_os = ?sess.target_os,
                "Sent auto-lock screen key chord before disconnecting"
            );
            tokio::time::sleep(Duration::from_millis(120)).await;
        }
    }

    let apollo_opt = match tokio::task::spawn_blocking(move || {
        sess.shutdown_sync();
        sess.apollo
    })
    .await
    {
        Ok(apollo) => Some(apollo),
        Err(err) => {
            tracing::warn!(
                %session_id,
                moonlight_epoch,
                error = %err,
                "Blocking shutdown_sync task failed"
            );
            None
        }
    };

    if cancel_host_if_owned {
        if cancel_host {
            if let Some(apollo) = apollo_opt {
                let _ = apollo.cancel_session().await;
            }
        } else {
            tracing::info!(
                %session_id,
                moonlight_epoch,
                owns_host_session,
                "Disconnected while preserving active host desktop session for /resume"
            );
        }
    }
}

/// Unified startup cleanup guard for a remote host session launched during `start_session`.
///
/// Tracks whether this startup attempt owns the host session (`owns_host_session`) and actually
/// created a fresh host session via `/launch` (`fresh_host_launch`).
///
/// - Calling [`disarm`] transfers lifecycle ownership to `ActiveStreamSession` once committed.
/// - Calling [`cleanup_now`] deterministically awaits remote `/cancel` iff
///   `armed && owns_host_session && fresh_host_launch`.
/// - Dropping while still armed (e.g. early `?`, panic, or cancelled parent future) automatically
///   spawns remote `/cancel` on the current Tokio runtime so newly launched owned host sessions
///   never leak, while `owns_host_session == false` (view-only) or resumed sessions are never killed.
struct HostLaunchCleanupGuard<CancelFn>
where
    CancelFn: FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + 'static,
{
    armed: bool,
    owns_host_session: bool,
    fresh_host_launch: bool,
    cancel_fn: Option<CancelFn>,
}

impl<CancelFn> HostLaunchCleanupGuard<CancelFn>
where
    CancelFn: FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + 'static,
{
    fn new(owns_host_session: bool, cancel_fn: CancelFn) -> Self {
        Self {
            armed: false,
            owns_host_session,
            fresh_host_launch: false,
            cancel_fn: Some(cancel_fn),
        }
    }

    fn mark_fresh_launch_started(&mut self) {
        if self.owns_host_session {
            self.fresh_host_launch = true;
            self.armed = true;
        }
    }

    fn mark_launch_succeeded(&mut self, resumed: bool) {
        if self.owns_host_session && !resumed {
            self.fresh_host_launch = true;
            self.armed = true;
        } else {
            self.fresh_host_launch = false;
            self.armed = false;
        }
    }

    fn should_cancel(&self) -> bool {
        self.armed && self.owns_host_session && self.fresh_host_launch
    }

    fn disarm(&mut self) {
        self.armed = false;
        self.cancel_fn = None;
    }

    async fn cleanup_now(&mut self) {
        if self.should_cancel() {
            self.armed = false;
            if let Some(cancel_fn) = self.cancel_fn.take() {
                cancel_fn().await;
            }
        } else {
            self.armed = false;
            self.cancel_fn = None;
        }
    }
}

impl<CancelFn> Drop for HostLaunchCleanupGuard<CancelFn>
where
    CancelFn: FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + 'static,
{
    fn drop(&mut self) {
        if self.should_cancel() {
            self.armed = false;
            if let Some(cancel_fn) = self.cancel_fn.take() {
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(cancel_fn());
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ViewOnlyToggleCommit {
    Applied { view_only: bool, message: String },
    Rejected(String),
    Superseded,
}

/// Monotonic, serialized coordinator for runtime `ToggleViewOnly` transitions (Important #9).
///
/// Guarantees:
/// - Every toggle receives a strictly monotonic sequence number (`seq`) synchronously.
/// - Locking to `view_only = true` immediately sets `view_only_flag = true` synchronously.
/// - Host persistence/verification RPCs and state commits are serialized under `commit_lock`,
///   discarding any stale task (`seq != latest_seq`) before or after async execution so a slow
///   unlock task can NEVER overwrite a newer lock-to-view-only request.
/// - Enforces `session_permission_cap` so a view-only grant or local trust cap can NEVER be
///   unlocked to control mode at runtime.
struct ViewOnlyToggleCoordinator {
    latest_seq: AtomicU64,
    commit_lock: tokio::sync::Mutex<()>,
    session_permission_cap: SessionPermission,
}

impl ViewOnlyToggleCoordinator {
    fn new(session_permission_cap: SessionPermission) -> Self {
        Self {
            latest_seq: AtomicU64::new(0),
            commit_lock: tokio::sync::Mutex::new(()),
            session_permission_cap,
        }
    }

    fn begin_toggle(&self, requested_view_only: bool, view_only_flag: &AtomicBool) -> u64 {
        let seq = self.latest_seq.fetch_add(1, Ordering::AcqRel) + 1;
        if requested_view_only {
            view_only_flag.store(true, Ordering::Release);
        }
        seq
    }

    fn is_latest(&self, seq: u64) -> bool {
        self.latest_seq.load(Ordering::Acquire) == seq
    }

    async fn commit_toggle<F, Fut>(
        &self,
        seq: u64,
        requested_view_only: bool,
        view_only_flag: &AtomicBool,
        apply_fn: F,
    ) -> ViewOnlyToggleCommit
    where
        F: FnOnce(bool) -> Fut,
        Fut: Future<Output = Result<String, String>>,
    {
        let _guard = self.commit_lock.lock().await;
        if !self.is_latest(seq) {
            return ViewOnlyToggleCommit::Superseded;
        }

        if !requested_view_only && !self.session_permission_cap.input {
            view_only_flag.store(true, Ordering::Release);
            return ViewOnlyToggleCommit::Rejected(
                "当前会话授权上限仅允许仅观看模式，禁止解除输入锁定".to_string(),
            );
        }

        let res = apply_fn(requested_view_only).await;
        if !self.is_latest(seq) {
            return ViewOnlyToggleCommit::Superseded;
        }

        match res {
            Ok(message) => {
                view_only_flag.store(requested_view_only, Ordering::Release);
                ViewOnlyToggleCommit::Applied {
                    view_only: requested_view_only,
                    message,
                }
            }
            Err(err) => {
                view_only_flag.store(true, Ordering::Release);
                ViewOnlyToggleCommit::Rejected(err)
            }
        }
    }
}

#[derive(Debug, Clone)]
struct AccountBoundRedeemedAssist {
    account_id: Option<String>,
    response: AssistRedeemResponse,
}

fn normalize_account_scope(account_id: Option<&str>) -> Option<String> {
    account_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

pub struct LiveStreamingController {
    identity: Arc<ClientIdentity>,
    credential_store: Arc<dyn CredentialStore>,
    transfer_sink: Option<Arc<dyn TransferSink>>,
    route_selector: Arc<UnifiedRouteSelector>,
    active: Arc<Mutex<Option<ActiveStreamSession>>>,
    pending_attempt: Arc<Mutex<Option<Arc<AttemptCancelToken>>>>,
    /// Last observed authenticated account identity for N06 cache eviction.
    last_account_id: Mutex<Option<Option<String>>>,
    /// Account-bound redeemed remote-assist grants keyed by `target_device_id`, consumed directly by
    /// `start_session` so assist streams use the exact redeemed grant without requesting a second one.
    redeemed_assist_grants: Arc<Mutex<HashMap<String, AccountBoundRedeemedAssist>>>,
    /// Single-consumption cache of verified remote-assist grants keyed by `session_id` (C12 + N06).
    /// Ensures a redeemed assist `SessionGrant` is consumed ONCE across streaming and `:48191`
    /// business bus authorization rather than failing on duplicate `/consume` calls.
    consumed_assist_grants: Arc<Mutex<HashMap<Uuid, VerifiedConsumedGrant>>>,
    /// Tracks the virtual display mode of the last launched session per `target_device_id`,
    /// so reconnects only `/cancel` when virtual-display topology actually changes.
    last_launched_virtual_display: Arc<Mutex<HashMap<String, bool>>>,
}

impl LiveStreamingController {
    pub fn new(
        identity: Arc<ClientIdentity>,
        credential_store: Arc<dyn CredentialStore>,
        transfer_sink: Option<Arc<dyn TransferSink>>,
    ) -> Self {
        Self {
            identity,
            credential_store,
            transfer_sink,
            route_selector: Arc::new(UnifiedRouteSelector::new()),
            active: Arc::new(Mutex::new(None)),
            pending_attempt: Arc::new(Mutex::new(None)),
            last_account_id: Mutex::new(None),
            redeemed_assist_grants: Arc::new(Mutex::new(HashMap::new())),
            consumed_assist_grants: Arc::new(Mutex::new(HashMap::new())),
            last_launched_virtual_display: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Loads the current Control Server Bearer access token from the OS-Vault-backed CredentialStore.
    pub(crate) fn load_access_token(&self) -> Result<Option<String>, String> {
        let persisted = self
            .credential_store
            .load()
            .map_err(|err| format!("读取账号登录凭据失败: {err}"))?;
        Ok(persisted
            .access_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty()))
    }

    /// Detects account identity transitions (logout, login, switch) and immediately clears all
    /// cached redeemed and consumed remote-assist grants belonging to any prior account (N06).
    pub(crate) fn sync_account_identity(&self, current_account_id: Option<&str>) -> bool {
        let normalized = normalize_account_scope(current_account_id);
        let transitioned = {
            let mut slot = self
                .last_account_id
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let changed = slot.as_ref().is_some_and(|prev| prev != &normalized);
            *slot = Some(normalized.clone());
            changed
        };
        let expected_str = normalized.as_deref().unwrap_or("");
        if let Ok(mut guard) = self.redeemed_assist_grants.lock() {
            guard.retain(|_, entry| entry.account_id == normalized);
        }
        if let Ok(mut guard) = self.consumed_assist_grants.lock() {
            guard.retain(|_, entry| entry.account_id.trim() == expected_str);
        }
        transitioned
    }

    /// Stores a newly redeemed remote-assist response bound to `account_id` so `start_session`
    /// consumes its exact `SessionGrant` and verified `target_spki_sha256` directly (C12 + N06).
    pub(crate) fn store_redeemed_assist_grant_for_account(
        &self,
        account_id: Option<&str>,
        response: AssistRedeemResponse,
    ) {
        let target = response.target_device_id.trim().to_string();
        if target.is_empty() {
            return;
        }
        let scope = normalize_account_scope(account_id);
        self.sync_account_identity(scope.as_deref());
        let now = Utc::now();
        if let Ok(mut guard) = self.redeemed_assist_grants.lock() {
            guard.retain(|_, entry| {
                entry.account_id == scope
                    && !entry.response.grant.revoked
                    && entry.response.grant.expires_at > now
            });
            guard.insert(
                target,
                AccountBoundRedeemedAssist {
                    account_id: scope,
                    response,
                },
            );
        }
    }

    /// Backward-compatible wrapper storing an offline/unscoped redeemed assist grant.
    #[allow(dead_code)]
    pub(crate) fn store_redeemed_assist_grant(&self, response: AssistRedeemResponse) {
        self.store_redeemed_assist_grant_for_account(None, response);
    }

    /// Peeks a non-expired, non-revoked redeemed assist response for `target_device_id`.
    #[cfg(test)]
    pub(crate) fn peek_redeemed_assist_grant(
        &self,
        target_device_id: &str,
        now: DateTime<Utc>,
    ) -> Option<AssistRedeemResponse> {
        let target = target_device_id.trim();
        let guard = self.redeemed_assist_grants.lock().ok()?;
        guard
            .get(target)
            .filter(|entry| !entry.response.grant.revoked && entry.response.grant.expires_at > now)
            .map(|entry| entry.response.clone())
    }

    /// Consumes (pops) a matching account-bound un-expired, non-revoked redeemed assist response
    /// for `target_device_id` so `start_session` uses that exact grant directly without requesting
    /// a second unrelated grant from Control Server (C12 + N06).
    pub(crate) fn take_redeemed_assist_grant_for_account(
        &self,
        account_id: Option<&str>,
        target_device_id: &str,
        now: DateTime<Utc>,
    ) -> Option<AssistRedeemResponse> {
        let scope = normalize_account_scope(account_id);
        self.sync_account_identity(scope.as_deref());
        let target = target_device_id.trim();
        let mut guard = self.redeemed_assist_grants.lock().ok()?;
        guard.retain(|_, entry| {
            entry.account_id == scope
                && !entry.response.grant.revoked
                && entry.response.grant.expires_at > now
        });
        guard
            .remove(target)
            .filter(|entry| entry.account_id == scope)
            .map(|entry| entry.response)
    }

    /// Backward-compatible wrapper taking an offline/unscoped redeemed assist grant.
    #[allow(dead_code)]
    pub(crate) fn take_redeemed_assist_grant(
        &self,
        target_device_id: &str,
        now: DateTime<Utc>,
    ) -> Option<AssistRedeemResponse> {
        self.take_redeemed_assist_grant_for_account(None, target_device_id, now)
    }

    /// Records a verified single-consumed remote-assist grant so neither `streaming.rs` nor
    /// `business_commands.rs` attempts to re-consume an already-consumed single-use grant (C12).
    pub(crate) fn record_consumed_assist_grant(&self, mut verified: VerifiedConsumedGrant) {
        let now = Utc::now();
        let scope = normalize_account_scope(Some(verified.account_id.as_str()));
        verified.account_id = scope.clone().unwrap_or_default();
        self.sync_account_identity(scope.as_deref());
        let canonical_prefix = format!("consumed:{}:", verified.session_id);
        if !verified.proof_signature.starts_with(&canonical_prefix) {
            verified.proof_signature = format!(
                "consumed:{}:{}",
                verified.session_id, verified.controller_spki_sha256
            );
        }
        if let Ok(mut guard) = self.consumed_assist_grants.lock() {
            guard.retain(|_, entry| {
                entry.expires_at > now && entry.account_id == verified.account_id
            });
            if verified.expires_at > now {
                guard.insert(verified.session_id, verified);
            }
        }
    }

    /// Returns a verified, unexpired consumed remote-assist grant for `(account_id, session_id)`,
    /// if already consumed through the single authoritative path (C12 + N06).
    pub(crate) fn consumed_assist_grant_for_account(
        &self,
        account_id: Option<&str>,
        session_id: Uuid,
        now: DateTime<Utc>,
    ) -> Option<VerifiedConsumedGrant> {
        let scope = normalize_account_scope(account_id);
        self.sync_account_identity(scope.as_deref());
        let expected_account = scope.unwrap_or_default();
        let mut guard = self.consumed_assist_grants.lock().ok()?;
        guard.retain(|_, entry| entry.expires_at > now && entry.account_id == expected_account);
        guard
            .get(&session_id)
            .filter(|entry| entry.account_id == expected_account)
            .cloned()
    }

    /// Returns a verified, unexpired consumed remote-assist grant for `(account_id, target_device_id)`,
    /// allowing `business_commands.rs` to detect media-first consumption (C12 + N06).
    pub(crate) fn consumed_assist_grant_for_target(
        &self,
        account_id: Option<&str>,
        target_device_id: &str,
        now: DateTime<Utc>,
    ) -> Option<VerifiedConsumedGrant> {
        let scope = normalize_account_scope(account_id);
        self.sync_account_identity(scope.as_deref());
        let expected_account = scope.unwrap_or_default();
        let target = target_device_id.trim();
        let mut guard = self.consumed_assist_grants.lock().ok()?;
        guard.retain(|_, entry| entry.expires_at > now && entry.account_id == expected_account);
        guard
            .values()
            .filter(|entry| {
                entry.target_device_id == target && entry.account_id == expected_account
            })
            .max_by_key(|entry| entry.expires_at)
            .cloned()
    }

    /// Backward-compatible lookup without explicit account check (returns only matching current scope).
    #[allow(dead_code)]
    pub(crate) fn consumed_assist_grant(
        &self,
        session_id: Uuid,
        now: DateTime<Utc>,
    ) -> Option<VerifiedConsumedGrant> {
        let mut guard = self.consumed_assist_grants.lock().ok()?;
        guard.retain(|_, entry| entry.expires_at > now);
        guard.get(&session_id).cloned()
    }

    /// Returns `true` if `session_id` already has a verified, unexpired single-consumed assist grant.
    #[allow(dead_code)]
    pub(crate) fn is_assist_grant_consumed(&self, session_id: Uuid, now: DateTime<Utc>) -> bool {
        self.consumed_assist_grant(session_id, now).is_some()
    }

    /// Removes any cached redeemed assist grant matching `assist_id` or `session_id` on revoke/expiry.
    pub(crate) fn remove_redeemed_assist_grant(
        &self,
        assist_id: Uuid,
        session_id: Option<Uuid>,
    ) {
        let mut removed_sids = Vec::new();
        if let Some(sid) = session_id {
            removed_sids.push(sid);
        }
        if let Ok(mut guard) = self.redeemed_assist_grants.lock() {
            guard.retain(|_, entry| {
                let id_match = entry.response.assist_id == assist_id;
                let sid_match = session_id.is_some_and(|sid| entry.response.grant.session_id == sid);
                if id_match || sid_match {
                    removed_sids.push(entry.response.grant.session_id);
                    false
                } else {
                    true
                }
            });
        }
        if let Ok(mut guard) = self.consumed_assist_grants.lock() {
            for sid in removed_sids {
                guard.remove(&sid);
            }
        }
    }

    /// Reaps expired cached redeemed assist grants and returns them for targeted teardown.
    pub(crate) fn reap_expired_redeemed_assist_grants(
        &self,
        now: DateTime<Utc>,
    ) -> Vec<AssistRedeemResponse> {
        if let Ok(mut consumed_guard) = self.consumed_assist_grants.lock() {
            consumed_guard.retain(|_, entry| entry.expires_at > now);
        }
        let Ok(mut guard) = self.redeemed_assist_grants.lock() else {
            return Vec::new();
        };
        let mut expired = Vec::new();
        guard.retain(|_, entry| {
            if entry.response.grant.revoked || entry.response.grant.expires_at <= now {
                expired.push(entry.response.clone());
                false
            } else {
                true
            }
        });
        expired
    }

    /// Returns `true` iff an active connected session to `target_device_id` exists and holds
    /// effective `file_upload` permission (never `true` for view-only or unrelated peers).
    #[allow(dead_code)]
    pub(crate) fn active_session_permits_file_upload(&self, target_device_id: &str) -> bool {
        let target = target_device_id.trim();
        if target.is_empty() {
            return false;
        }
        self.active.lock().ok().is_some_and(|guard| {
            guard.as_ref().is_some_and(|sess| {
                sess.descriptor.target_device_id == target
                    && sess.file_upload_granted
                    && should_forward_input(&sess.view_only_flag)
            })
        })
    }

    #[allow(dead_code)]
    pub fn from_identity(identity: Arc<ClientIdentity>) -> Self {
        Self::new(identity, Arc::new(MemoryCredentialStore::default()), None)
    }

    #[allow(dead_code)]
    pub fn file_drop_enabled(&self) -> bool {
        self.transfer_sink.is_some()
    }

    #[cfg(test)]
    pub(crate) fn register_test_pending_attempt(
        &self,
        target_device_id: &str,
        target_spki: Option<&str>,
    ) {
        let token = Arc::new(AttemptCancelToken::new(
            Uuid::new_v4(),
            target_device_id.to_string(),
        ));
        token.set_target_spki(target_spki.map(ToOwned::to_owned));
        self.register_pending_attempt(token);
    }

    #[cfg(test)]
    pub(crate) fn register_test_pending_attempt_with_session(
        &self,
        target_device_id: &str,
        session_id: Option<Uuid>,
        target_spki: Option<&str>,
    ) {
        let token = Arc::new(AttemptCancelToken::new(
            Uuid::new_v4(),
            target_device_id.to_string(),
        ));
        token.set_session_id(session_id);
        token.set_target_spki(target_spki.map(ToOwned::to_owned));
        self.register_pending_attempt(token);
    }

    #[cfg(test)]
    pub(crate) fn is_test_pending_attempt_cancelled(&self) -> bool {
        self.pending_attempt
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|t| t.is_cancelled()))
            .unwrap_or(false)
    }

    #[allow(dead_code)]
    pub fn init(data_dir: &Path) -> Result<Self, String> {
        let identity = ClientIdentity::load_or_generate(data_dir)
            .map_err(|err| format!("初始化客户端证书身份失败: {err}"))?;
        Ok(Self::from_identity(Arc::new(identity)))
    }

    pub fn client_identity(&self) -> Arc<ClientIdentity> {
        Arc::clone(&self.identity)
    }

    pub fn active_descriptor(&self) -> Option<NativeSessionDescriptor> {
        self.active
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.descriptor.clone()))
    }

    /// Returns the `session_id` of an in-flight uncancelled pending streaming attempt (C13).
    pub(crate) fn pending_session_id(&self) -> Option<Uuid> {
        self.pending_attempt
            .lock()
            .ok()
            .and_then(|g| {
                g.as_ref()
                    .filter(|t| !t.is_cancelled())
                    .and_then(|t| t.session_id())
            })
    }

    /// Promotion-safe snapshot of all tracked outbound streaming `session_id`s (C13).
    ///
    /// Reads `pending_attempt` FIRST and `active` SECOND. Because session promotion always
    /// installs `self.active` BEFORE `AttemptCancelGuard::drop` clears `self.pending_attempt`,
    /// an in-flight attempt promoting concurrently from pending to active can NEVER slip between
    /// the two reads!
    pub(crate) fn tracked_session_ids(&self) -> Vec<Uuid> {
        collect_pending_then_active_session_ids(
            || self.pending_session_id(),
            || self.active_descriptor().map(|d| d.session_id),
        )
    }

    /// Atomically cancels ONLY a pending attempt matching `revoked_session_id` OR a
    /// currently-sessionless pending handshake matching `device_ids` / `spkis`, synchronized
    /// against `set_session_id` (C13).
    ///
    /// NEVER inspects or removes `self.active` and NEVER cancels any pending attempt
    /// bound to a different non-nil `session_id`, closing both the same-peer replacement
    /// check-then-act race AND the `disconnect_session(A) -> set_session_id(Some(A)) -> fallback`
    /// interleaving.
    pub(crate) fn cancel_pending_for_revoked_session_or_sessionless_peer(
        &self,
        revoked_session_id: Uuid,
        device_ids: &[String],
        spkis: &[String],
    ) -> bool {
        if revoked_session_id.is_nil() && device_ids.is_empty() && spkis.is_empty() {
            return false;
        }
        if let Ok(guard) = self.pending_attempt.lock() {
            if let Some(ref token) = *guard {
                if !token.is_cancelled()
                    && token.cancel_if_session_or_sessionless_matching_peer(
                        revoked_session_id,
                        device_ids,
                        spkis,
                    )
                {
                    return true;
                }
            }
        }
        false
    }

    pub fn has_active_session(&self) -> bool {
        self.active
            .lock()
            .ok()
            .is_some_and(|g| g.is_some())
    }

    fn register_pending_attempt(&self, token: Arc<AttemptCancelToken>) {
        let previous = {
            let mut guard = self
                .pending_attempt
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.replace(token)
        };
        if let Some(prev) = previous {
            prev.cancel();
        }
    }

    async fn stop_active_session_only(&self, reason: Option<&str>) {
        let taken = self.active.lock().ok().and_then(|mut g| g.take());
        if let Some(sess) = taken {
            let emitter = sess.emitter.clone();
            shutdown_active_session(sess, true).await;
            if let Some(msg) = reason {
                emitter.emit_ended(msg.to_string(), None);
            }
        }
    }

    /// Targeted session-scoped disconnect (I16 + N11): cancels ONLY the pending attempt or active
    /// remote session matching `session_id`, leaving any unrelated active session untouched.
    pub async fn disconnect_session(&self, session_id: Uuid, reason: &str) -> bool {
        if session_id.is_nil() {
            return false;
        }
        let mut disconnected_any = false;

        if let Ok(guard) = self.pending_attempt.lock() {
            if let Some(ref token) = *guard {
                if token.matches_session(session_id) {
                    token.cancel();
                    disconnected_any = true;
                }
            }
        }

        let taken = take_active_session_if_matching(&self.active, session_id, |s| {
            s.descriptor.session_id
        });
        if let Some(sess) = taken {
            let emitter = sess.emitter.clone();
            shutdown_active_session(sess, true).await;
            emitter.emit_ended(reason.to_string(), None);
            disconnected_any = true;
        }

        disconnected_any
    }

    /// Targeted disconnect for expiry/revocation reapers (C13 + I16):
    /// - When `session_id` is `Some(sid)`, disconnects strictly that `session_id` so unrelated
    ///   persistent sessions to the same peer are NEVER disturbed.
    /// - When `session_id` is `None`, matches by explicit `target_device_id` / `target_spki`.
    pub async fn disconnect_if_session_or_peer(
        &self,
        session_id: Option<Uuid>,
        target_device_id: Option<&str>,
        target_spki: Option<&str>,
        reason: &str,
    ) -> bool {
        if let Some(sid) = session_id {
            return self.disconnect_session(sid, reason).await;
        }
        let device_ids: Vec<String> = target_device_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| vec![s.to_string()])
            .unwrap_or_default();
        let spkis: Vec<String> = target_spki
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| vec![s.to_string()])
            .unwrap_or_default();
        if device_ids.is_empty() && spkis.is_empty() {
            return false;
        }

        let mut cancelled_any = false;
        if let Ok(guard) = self.pending_attempt.lock() {
            if let Some(ref token) = *guard {
                if token.matches_peer(&device_ids, &spkis) {
                    token.cancel();
                    cancelled_any = true;
                }
            }
        }

        let taken = self.active.lock().ok().and_then(|mut guard| {
            let matches = guard.as_ref().is_some_and(|sess| {
                device_ids
                    .iter()
                    .any(|id| id == &sess.descriptor.target_device_id)
                    || spkis
                        .iter()
                        .any(|spki| spki.eq_ignore_ascii_case(&sess.target_spki))
            });
            if matches {
                guard.take()
            } else {
                None
            }
        });

        if let Some(sess) = taken {
            let emitter = sess.emitter.clone();
            shutdown_active_session(sess, true).await;
            emitter.emit_ended(reason.to_string(), None);
            cancelled_any = true;
        }

        cancelled_any
    }

    /// Cancels any in-flight connection attempt or active remote session associated with the
    /// revoked peer (`device_ids` or `spkis`).
    pub async fn stop_session_if_matching_peer(
        &self,
        device_ids: &[String],
        spkis: &[String],
    ) -> bool {
        let mut cancelled_any = false;

        if let Ok(guard) = self.pending_attempt.lock() {
            if let Some(ref token) = *guard {
                if token.matches_peer(device_ids, spkis) {
                    token.cancel();
                    cancelled_any = true;
                }
            }
        }

        let taken = self.active.lock().ok().and_then(|mut guard| {
            let matches = guard.as_ref().is_some_and(|sess| {
                device_ids
                    .iter()
                    .any(|id| id == &sess.descriptor.target_device_id)
                    || spkis
                        .iter()
                        .any(|spki| spki.eq_ignore_ascii_case(&sess.target_spki))
            });
            if matches {
                guard.take()
            } else {
                None
            }
        });

        if let Some(sess) = taken {
            let emitter = sess.emitter.clone();
            shutdown_active_session(sess, true).await;
            emitter.emit_ended("该设备授权已被撤销，关联远程会话已强制断开".to_string(), None);
            cancelled_any = true;
        }

        cancelled_any
    }

    /// Dispatches Ctrl+Alt+Del (SAS) for the currently active remote session (honoring view-only).
    ///
    /// When targeting the local host managed by `host_control`, invokes Windows Session 0
    /// `host_control.send_sas()`; otherwise injects the keyboard SAS sequence through the active
    /// Moonlight input channel and emits a sequenced status notification.
    pub async fn send_host_sas(
        &self,
        host_control: &Arc<dyn HostControlContract>,
    ) -> Result<(), String> {
        let snapshot = self.active.lock().ok().and_then(|guard| {
            guard.as_ref().map(|sess| {
                (
                    sess.target_spki.clone(),
                    Arc::clone(&sess.view_only_flag),
                    Arc::clone(&sess.moonlight),
                    sess.emitter.clone(),
                )
            })
        });

        let Some((target_spki, view_only_flag, moonlight_slot, emitter)) = snapshot else {
            return Err("当前没有正在进行的远程会话".to_string());
        };

        if !should_forward_input(&view_only_flag) {
            emitter.emit_status(
                "notice",
                "当前为仅观看模式，无法发送 Ctrl+Alt+Del (SAS)".to_string(),
            );
            return Err("当前为仅观看模式，无法发送 Ctrl+Alt+Del (SAS)".to_string());
        }

        let local_matches_target = host_control
            .status()
            .await
            .ok()
            .and_then(|st| st.host_spki_sha256)
            .is_some_and(|local_spki| local_spki.eq_ignore_ascii_case(&target_spki));

        if local_matches_target {
            match host_control.send_sas().await {
                Ok(()) => {
                    emitter.emit_status(
                        "notice",
                        "已通过系统安全服务向远端桌面注入 Ctrl+Alt+Del (SAS)".to_string(),
                    );
                    return Ok(());
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        "host_control.send_sas failed for local target; falling back to Moonlight keyboard SAS"
                    );
                }
            }
        }

        let ml_arc = moonlight_slot.read().ok().and_then(|g| g.clone());
        let sent = ml_arc
            .as_deref()
            .map(send_ctrl_alt_del_sequence)
            .transpose()
            .map_err(|err| format!("发送 Ctrl+Alt+Del 失败: {err}"))?
            .is_some();

        if sent {
            emitter.emit_status("notice", "已向远端桌面发送 Ctrl+Alt+Del".to_string());
            Ok(())
        } else {
            emitter.emit_status(
                "notice",
                "发送 Ctrl+Alt+Del 失败：远程输入通道未就绪".to_string(),
            );
            Err("发送 Ctrl+Alt+Del 失败：远程输入通道未就绪".to_string())
        }
    }

    pub async fn start_session(
        &self,
        mut request: SessionRequest,
        engine: &Arc<LinkPulseEngine>,
        trust_store: &Arc<TrustStore>,
        host_control: &Arc<dyn HostControlContract>,
        app_handle: AppHandle,
    ) -> Result<NativeSessionDescriptor, String> {
        // Initialize monotonic lifecycle tracker & register cancellation token BEFORE any
        // network, pairing, or teardown work so cancel/re-entry races are impossible.
        let emitter = SessionEventEmitter::new(request.target_device_id.clone(), app_handle.clone());
        let attempt_id = emitter.attempt_id();
        let cancel_token = Arc::new(AttemptCancelToken::new(
            attempt_id,
            request.target_device_id.clone(),
        ));
        let mut cancel_rx = cancel_token.subscribe();

        self.register_pending_attempt(Arc::clone(&cancel_token));
        let _attempt_guard = AttemptCancelGuard {
            slot: Arc::clone(&self.pending_attempt),
            attempt_id,
        };

        // Cleanly tear down any prior active stream before establishing a new one.
        self.stop_active_session_only(Some("已切换新的远程会话")).await;

        if cancel_token.is_cancelled() {
            emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
            return Err("远程会话在建立完成前已取消".to_string());
        }

        let local_host = engine.local_host_state();
        let client_spki = self
            .identity
            .spki_sha256()
            .map_err(|err| format!("计算本机证书指纹失败: {err}"))?;
        let target_view = engine
            .device_views()
            .into_iter()
            .find(|v| v.device.device_id == request.target_device_id);
        let target_device = target_view.as_ref().map(|v| v.device.clone());
        let trusted_host = trust_store.get_host(&request.target_device_id);
        let device_name = target_device
            .as_ref()
            .map(|d| d.name.clone())
            .or_else(|| trusted_host.as_ref().map(|h| h.name.clone()))
            .unwrap_or_else(|| request.target_device_id.clone());

        let http_port = target_device
            .as_ref()
            .and_then(|d| d.apollo_http_port)
            .or_else(|| trusted_host.as_ref().and_then(|h| h.stream_http_port))
            .unwrap_or(DEFAULT_LINKPULSE_HTTP_PORT);
        let https_port = target_device
            .as_ref()
            .and_then(|d| d.apollo_https_port)
            .or_else(|| trusted_host.as_ref().and_then(|h| h.stream_https_port))
            .unwrap_or(DEFAULT_LINKPULSE_HTTPS_PORT);
        let lan_ctrl_port = target_view
            .as_ref()
            .map(|v| v.lan_ctrl_port)
            .filter(|&p| p > 0)
            .or_else(|| trusted_host.as_ref().and_then(|h| h.lan_ctrl_port))
            .unwrap_or(DEFAULT_LINKPULSE_LAN_CTRL_PORT);
        // Security invariant (P1 first-trust poisoning guard + C12 redeemed assist grant + N06 account isolation):
        // Trust SPKI fingerprints ONLY from persisted local `TrustStore` or an actively redeemed
        // authenticated `AssistRedeemResponse` (`target_spki_sha256`) belonging to the CURRENT account.
        // NEVER treat unauthenticated LAN discovery or plaintext HTTP `:48191` banner SPKIs as verified trust.
        let auth_snapshot = engine.auth_state();
        let current_account_id = if auth_snapshot.authenticated {
            auth_snapshot
                .user
                .map(|u| u.user_id)
                .filter(|id| !id.trim().is_empty())
        } else {
            None
        };
        let redeemed_assist = self.take_redeemed_assist_grant_for_account(
            current_account_id.as_deref(),
            &request.target_device_id,
            Utc::now(),
        );
        let stored_trusted_spki = trusted_host
            .as_ref()
            .map(|h| h.spki_sha256.clone())
            .filter(|s| is_valid_spki_pin(s));
        let stored_trusted_media_spki = trusted_host
            .as_ref()
            .and_then(|h| h.media_spki_sha256.clone())
            .filter(|s| is_valid_spki_pin(s));
        let assist_target_spki = redeemed_assist
            .as_ref()
            .and_then(|a| a.target_spki_sha256.clone())
            .filter(|s| is_valid_spki_pin(s));
        let trusted_spki = match (stored_trusted_spki, assist_target_spki) {
            (Some(stored), Some(assist_spki)) => {
                if !stored.eq_ignore_ascii_case(&assist_spki) {
                    let msg = "远程协助响应返回的目标证书指纹与本地已固定信任记录不一致，已按 Fail-Closed 拒绝连接".to_string();
                    emitter.emit_ended(msg.clone(), None);
                    return Err(msg);
                }
                Some(stored)
            }
            (Some(stored), None) => Some(stored),
            (None, Some(assist_spki)) => Some(assist_spki),
            (None, None) => None,
        };
        cancel_token.set_target_spki(trusted_spki.clone());
        if let Some(ref assist) = redeemed_assist {
            cancel_token.set_session_id(Some(assist.grant.session_id));
        }

        let effective_policy = resolve_effective_auth_policy(
            engine.auth_policy(),
            target_view.as_ref().map(|v| v.auth_policy),
        );

        // Attach persistent client certificate identity & least-privilege session permissions.
        // Preserve caller/assist-scoped tool permissions rather than overwriting them blindly.
        request.client_cert_pem = Some(self.identity.cert_pem().to_string());
        request.client_unique_id = Some(self.identity.unique_id().to_string());
        request.client_name = Some(local_host.device_name.clone());
        request.controller_spki_sha256 = Some(client_spki.clone());
        if request.requested_permissions.is_none() {
            request.requested_permissions = Some(if let Some(ref assist) = redeemed_assist {
                let mut perm = assist.grant.allowed_permissions;
                if request.view_only {
                    perm.input = false;
                }
                perm
            } else if request.view_only {
                SessionPermission::view_only()
            } else {
                SessionPermission::control_only()
            });
        }

        // Authorize via AuthGate::evaluate_session() + /api/v1/sessions/{id}/consume and prepare
        // route through UnifiedRouteSelector. When a redeemed assist grant exists for this target,
        // consume that EXACT redeemed grant directly instead of requesting a second unrelated grant (C12).
        let pre_redeemed_grant = redeemed_assist.map(|a| a.grant);
        let route_prep = match run_cancellable(
            &mut cancel_rx,
            prepare_session_route(
                &request,
                engine,
                self.credential_store.as_ref(),
                self.route_selector.as_ref(),
                target_device.as_ref(),
                trusted_host.as_ref(),
                &device_name,
                &local_host.device_id,
                &client_spki,
                effective_policy,
                http_port,
                https_port,
                lan_ctrl_port,
                trusted_spki.clone(),
                pre_redeemed_grant,
                Some(&self.consumed_assist_grants),
            ),
        )
        .await
        {
            Ok(Ok(res)) => res,
            Ok(Err(err)) => {
                emitter.emit_ended(err.clone(), None);
                return Err(err);
            }
            Err(()) => {
                emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
                return Err("远程会话在建立完成前已取消".to_string());
            }
        };

        let session_id = route_prep.session_id;
        let prepared_route = route_prep.route;
        let has_control_signaling = route_prep.has_control_signaling;
        let verified_grant = route_prep.verified_grant;
        let grant_allowed_permissions = verified_grant.as_ref().map(|g| g.allowed_permissions);
        let initial_effective_perm = route_prep.effective_permission;
        if !initial_effective_perm.view {
            let msg = "当前会话授权交集不允许观看该设备，已中止远程连接".to_string();
            emitter.emit_ended(msg.clone(), None);
            return Err(msg);
        }
        if !bind_session_id_and_check_revoked(&cancel_token, session_id, |sid| {
            engine.is_session_revoked(sid)
        }) {
            let msg = "关联会话授权已被撤销，已中止远程连接".to_string();
            emitter.emit_ended(msg.clone(), None);
            return Err(msg);
        }
        emitter.bind_session(session_id);

        let host_ip = prepared_route.dial_host.clone();

        // Proactively fetch live host banner from `:48191` over TLS 1.3 + ALPN `h2` (short timeout
        // so unreachable/legacy hosts don't stall).
        // - When `trusted_spki` (`:48191` bus SPKI) is already verified, use SPKI-pinned TLS 1.3
        //   so `capabilities.media_spki_sha256` is cryptographically authenticated.
        // - When unpaired, use unpinned TLS 1.3 strictly for non-security display capability hints,
        //   auth policy elevation checks, and diagnostics — NEVER for SPKI trust pinning.
        let (host_banner, banner_verified_by_pinned_bus) = match run_cancellable(&mut cancel_rx, async {
            if let Some(ref bus_spki) = trusted_spki {
                match tokio::time::timeout(
                    Duration::from_millis(1200),
                    fetch_lan_host_banner_pinned(&host_ip, prepared_route.lan_ctrl_port, bus_spki),
                )
                .await
                {
                    Ok(Ok(banner)) => (Some(banner), true),
                    _ => (None, false),
                }
            } else {
                match tokio::time::timeout(
                    Duration::from_millis(1200),
                    fetch_lan_host_banner_tls(&host_ip, prepared_route.lan_ctrl_port),
                )
                .await
                {
                    Ok(Ok(banner)) => (Some(banner), false),
                    _ => (None, false),
                }
            }
        })
        .await
        {
            Ok(pair) => pair,
            Err(()) => {
                emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
                return Err("远程会话在建立完成前已取消".to_string());
            }
        };

        // Propagate live `:48191` LanHostBanner capabilities immediately into the engine device
        // store so the desktop UI reflects truthful bus & tool capabilities instead of stale nulls.
        if let Some(ref banner) = host_banner {
            engine.record_host_banner(&request.target_device_id, banner);
            let _ = app_handle.emit("linkpulse://devices-updated", engine.devices());
            if banner.low_power_mode_enabled {
                emitter.emit_status(
                    "notice",
                    format!(
                        "{device_name} 当前开启了系统「低电量模式」，可能限制编码与捕获帧率，建议在被控端关闭低电量模式以获得最佳流畅度"
                    ),
                );
            }
        }

        // Re-check AuthGate if the live host banner advertises a stricter policy (e.g. SameAccountRequired),
        // and verify account_hash consistency when SameAccountRequired is active.
        if let Some(ref banner) = host_banner {
            let banner_effective_policy =
                resolve_effective_auth_policy(effective_policy, Some(banner.auth_policy));
            let local_uid = engine.auth_state().user.map(|u| u.user_id);
            if banner_effective_policy != effective_policy {
                if let Err(err) = evaluate_session_with_auth_gate(
                    banner_effective_policy,
                    local_uid.clone(),
                    &local_host.device_id,
                    &client_spki,
                    &request.target_device_id,
                    trusted_spki.is_some(),
                    verified_grant.as_ref(),
                )
                .await
                {
                    emitter.emit_ended(err.clone(), None);
                    return Err(err);
                }
            }
            if banner_effective_policy == RemoteAuthPolicy::SameAccountRequired {
                if let Some(ref remote_account_hash) = banner.account_hash {
                    let local_hash = local_uid.as_deref().map(compute_account_hash);
                    if local_hash.as_deref() != Some(remote_account_hash.as_str()) {
                        let msg = "非同一瞬连账号，已拒绝远程访问（同账号强校验模式禁止回退局域网）".to_string();
                        emitter.emit_ended(msg.clone(), None);
                        return Err(msg);
                    }
                }
            }
        }

        tracing::info!(
            %attempt_id,
            %session_id,
            target_device = %request.target_device_id,
            transport = prepared_route.transport_name,
            route_kind = ?prepared_route.kind,
            %host_ip,
            http_port = prepared_route.stream_http_port,
            https_port = prepared_route.stream_https_port,
            mtu_packet_size = prepared_route.mtu_packet_size,
            has_control_signaling,
            has_trusted_spki = trusted_spki.is_some(),
            "Prepared route for native GPU streaming via UnifiedRouteSelector"
        );

        emitter.emit_status(
            "connecting",
            format!("正在探测 {device_name}（{host_ip}）远程串流服务…"),
        );

        let mut apollo = ApolloClient::new(
            &host_ip,
            prepared_route.stream_http_port,
            prepared_route.stream_https_port,
            (*self.identity).clone(),
        )
        .map_err(|err| format!("初始化远程串流客户端失败: {err}"))?
        .with_device_name(&local_host.device_name);

        let authenticated_banner_media_spki = if banner_verified_by_pinned_bus {
            host_banner
                .as_ref()
                .and_then(|b| b.capabilities.media_spki_sha256.as_deref())
        } else {
            None
        };
        let apollo_pinned_spki = match resolve_expected_media_spki_for_host(
            stored_trusted_media_spki.as_deref(),
            trusted_spki.as_deref(),
            authenticated_banner_media_spki,
        ) {
            Ok(spki) => spki,
            Err(err) => {
                emitter.emit_ended(err.clone(), None);
                return Err(err);
            }
        };

        if let Some(ref spki) = apollo_pinned_spki {
            apollo = apollo.with_pinned_server_spki(spki.clone());
        }

        let server_info_attempt =
            run_cancellable(&mut cancel_rx, fetch_server_info_tracking_mtls(&apollo)).await;
        let (mut server_info, mut mtls_https_verified) = match server_info_attempt {
            Err(()) => {
                emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
                return Err("远程会话在建立完成前已取消".to_string());
            }
            Ok(Ok(res)) => res,
            Ok(Err(err @ StreamError::CertificatePinMismatch { .. })) => {
                let msg = format!("目标主机证书指纹校验失败: {err}");
                emitter.emit_ended(msg.clone(), None);
                return Err(msg);
            }
            Ok(Err(
                err @ (StreamError::Crypto(_)
                | StreamError::InvalidArgument(_)
                | StreamError::Identity(_)),
            )) => {
                let msg = format!("目标主机 TLS 证书校验失败: {err}");
                emitter.emit_ended(msg.clone(), None);
                return Err(msg);
            }
            Ok(Err(err)) => {
                let err_str = err.to_string();
                // Always re-fetch a fresh live `/lp/v1/info` banner on `:48189` failure (800 ms
                // timeout) instead of reusing a potentially stale pre-`/serverinfo` banner.
                let fresh_banner = match tokio::time::timeout(
                    Duration::from_millis(800),
                    fetch_lan_host_banner_tls(&host_ip, prepared_route.lan_ctrl_port),
                )
                .await
                {
                    Ok(Ok(banner)) => {
                        engine.record_host_banner(&request.target_device_id, &banner);
                        let _ = app_handle.emit("linkpulse://devices-updated", engine.devices());
                        Some(banner)
                    }
                    _ => host_banner.clone(),
                };
                let target_is_windows = target_device
                    .as_ref()
                    .map(|d| d.os == DeviceOs::Windows)
                    .or_else(|| fresh_banner.as_ref().map(|b| b.os == DeviceOs::Windows))
                    .unwrap_or(true);
                let hint = classify_stream_info_unreachable_hint(
                    &device_name,
                    &host_ip,
                    prepared_route.lan_ctrl_port,
                    prepared_route.stream_http_port,
                    target_is_windows,
                    fresh_banner.as_ref(),
                    &err_str,
                );
                emitter.emit_recovery_hint(&hint);
                emitter.emit_ended(hint.message.clone(), Some(&hint));
                return Err(hint.message);
            }
        };

        if server_info.https_port != 0 && server_info.https_port != apollo.https_port() {
            apollo.set_https_port(server_info.https_port);
            if apollo.pinned_server_spki().is_some() {
                match run_cancellable(&mut cancel_rx, apollo.server_info_https()).await {
                    Err(()) => {
                        emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
                        return Err("远程会话在建立完成前已取消".to_string());
                    }
                    Ok(Ok(https_info)) => {
                        server_info = https_info;
                        mtls_https_verified = true;
                    }
                    Ok(Err(err @ StreamError::CertificatePinMismatch { .. })) => {
                        let msg = format!("目标主机证书指纹校验失败: {err}");
                        emitter.emit_ended(msg.clone(), None);
                        return Err(msg);
                    }
                    Ok(Err(_)) => {}
                }
            }
        }

        // First-time connection when unpaired or unverified over HTTPS mTLS:
        // - In pure LAN-first mode, execute Track A interactive SAS confirmation over `:48191`
        //   (automatically falling back to clear QR/6-digit code guidance if `:48191` is unavailable);
        // - If signed into Control Server, use zero-PIN signaling relay and persist verified SPKI.
        let mut paired_this_session = false;
        if !server_info.pair_status || !mtls_https_verified {
            if !has_control_signaling {
                if effective_policy == RemoteAuthPolicy::SameAccountRequired {
                    let msg = "当前策略要求同账号强校验，禁止回退至局域网互动配对".to_string();
                    emitter.emit_ended(msg.clone(), None);
                    return Err(msg);
                }
                let lan_pair = match run_lan_interactive_sas_pairing(
                    &apollo,
                    &self.identity,
                    &local_host,
                    !initial_effective_perm.input,
                    &device_name,
                    &host_ip,
                    &prepared_route,
                    &emitter,
                    &mut cancel_rx,
                )
                .await
                {
                    Ok(p) => p,
                    Err(err) => {
                        emitter.emit_ended(err.clone(), None);
                        return Err(err);
                    }
                };

                server_info = match run_cancellable(&mut cancel_rx, apollo.server_info_https()).await
                {
                    Ok(Ok(info)) => info,
                    Ok(Err(err)) => {
                        let msg = format!("局域网配对后校验主机信息失败: {err}");
                        emitter.emit_ended(msg.clone(), None);
                        return Err(msg);
                    }
                    Err(()) => {
                        emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
                        return Err("远程会话在建立完成前已取消".to_string());
                    }
                };
                mtls_https_verified = true;
                paired_this_session = true;

                let host_os = target_device
                    .as_ref()
                    .map(|d| d.os)
                    .or_else(|| trusted_host.as_ref().map(|h| h.os))
                    .unwrap_or(DeviceOs::Windows);
                let host_mac = target_device
                    .as_ref()
                    .and_then(|d| d.mac_address.clone())
                    .or_else(|| trusted_host.as_ref().and_then(|h| h.mac_address.clone()));

                match trust_store.upsert_host(TrustedHostRecord {
                    device_id: request.target_device_id.clone(),
                    name: device_name.clone(),
                    os: host_os,
                    spki_sha256: lan_pair.bus_spki_sha256,
                    media_spki_sha256: Some(lan_pair.pairing.server_spki_sha256),
                    origin: TrustOrigin::LanInteractive,
                    last_known_addr: Some(host_ip.clone()),
                    stream_http_port: Some(prepared_route.stream_http_port),
                    stream_https_port: Some(prepared_route.stream_https_port),
                    lan_ctrl_port: Some(prepared_route.lan_ctrl_port),
                    mac_address: host_mac,
                    account_id: None,
                    trusted_at: Utc::now(),
                    last_connected_at: Some(Utc::now()),
                }) {
                    Ok(()) => {
                        let _ = app_handle.emit("linkpulse://devices-updated", engine.devices());
                    }
                    Err(err) => {
                        tracing::error!(
                            target_device = %request.target_device_id,
                            error = %err,
                            "Failed to persist LAN interactive host trust record; skipping devices-updated emission"
                        );
                    }
                }
            } else {
                emitter.emit_status(
                    "pairing",
                    format!("正在与 {device_name} 完成自动信任配对…"),
                );

                let mut pair_events = engine.subscribe();
                let engine_for_pin = Arc::clone(engine);
                let target_id = request.target_device_id.clone();
                let client_name = local_host.device_name.clone();
                let client_uid = self.identity.unique_id().to_string();

                let pairing_fut = apollo.pair_with_pin_callback(move |pin| async move {
                    engine_for_pin
                        .send_signaling(SignalingMessage::SilentPairPinRequested {
                            session_id,
                            target_device_id: target_id.clone(),
                            pin,
                            client_name,
                            client_unique_id: client_uid,
                        })
                        .await
                        .map_err(|err| err.to_string())?;

                    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
                    while tokio::time::Instant::now() < deadline {
                        let remaining =
                            deadline.saturating_duration_since(tokio::time::Instant::now());
                        match tokio::time::timeout(remaining, pair_events.recv()).await {
                            Ok(Ok(EngineEvent::SilentPairResult {
                                session_id: sid,
                                success,
                                error,
                                ..
                            })) if sid == session_id => {
                                if success {
                                    return Ok::<(), String>(());
                                }
                                return Err(error.unwrap_or_else(|| {
                                    "被控端自动配对失败，请在被控设备的「偏好设置」中检查本机被控状态"
                                        .to_string()
                                }));
                            }
                            Ok(Ok(_)) => continue,
                            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                                continue
                            }
                            _ => break,
                        }
                    }
                    Ok(())
                });

                let pairing = match run_cancellable(&mut cancel_rx, pairing_fut).await {
                    Ok(Ok(p)) => p,
                    Ok(Err(err)) => {
                        let msg = format!("自动配对失败: {err}");
                        emitter.emit_ended(msg.clone(), None);
                        return Err(msg);
                    }
                    Err(()) => {
                        emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
                        return Err("远程会话在建立完成前已取消".to_string());
                    }
                };

                server_info = match run_cancellable(&mut cancel_rx, apollo.server_info_https()).await
                {
                    Ok(Ok(info)) => info,
                    Ok(Err(err)) => {
                        let msg = format!("配对后校验主机信息失败: {err}");
                        emitter.emit_ended(msg.clone(), None);
                        return Err(msg);
                    }
                    Err(()) => {
                        emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
                        return Err("远程会话在建立完成前已取消".to_string());
                    }
                };
                mtls_https_verified = true;
                paired_this_session = true;

                let host_os = target_device
                    .as_ref()
                    .map(|d| d.os)
                    .or_else(|| trusted_host.as_ref().map(|h| h.os))
                    .unwrap_or(DeviceOs::Windows);
                let host_mac = target_device
                    .as_ref()
                    .and_then(|d| d.mac_address.clone())
                    .or_else(|| trusted_host.as_ref().and_then(|h| h.mac_address.clone()));

                let verified_bus_spki = trusted_spki.clone().or_else(|| {
                    target_view
                        .as_ref()
                        .and_then(|v| v.verified_host_spki())
                        .filter(|s| is_valid_spki_pin(s))
                        .map(ToOwned::to_owned)
                });
                let media_spki = pairing.server_spki_sha256;
                match trust_store.upsert_host(TrustedHostRecord {
                    device_id: request.target_device_id.clone(),
                    name: device_name.clone(),
                    os: host_os,
                    spki_sha256: verified_bus_spki.unwrap_or_else(|| media_spki.clone()),
                    media_spki_sha256: Some(media_spki),
                    origin: TrustOrigin::SameAccount,
                    last_known_addr: Some(host_ip.clone()),
                    stream_http_port: Some(prepared_route.stream_http_port),
                    stream_https_port: Some(prepared_route.stream_https_port),
                    lan_ctrl_port: Some(prepared_route.lan_ctrl_port),
                    mac_address: host_mac,
                    account_id: engine.auth_state().user.map(|u| u.user_id),
                    trusted_at: Utc::now(),
                    last_connected_at: Some(Utc::now()),
                }) {
                    Ok(()) => {
                        let _ = app_handle.emit("linkpulse://devices-updated", engine.devices());
                    }
                    Err(err) => {
                        tracing::error!(
                            target_device = %request.target_device_id,
                            error = %err,
                            "Failed to persist SameAccount host trust record; skipping devices-updated emission"
                        );
                    }
                }
            }
        }

        // Persist only when real pairing or verified HTTPS mTLS actually succeeded — never from
        // unauthenticated LAN discovery or plaintext HTTP banner hints.
        if should_persist_verified_host_trust(
            trusted_host.is_some(),
            paired_this_session,
            mtls_https_verified,
            server_info.pair_status,
        ) && !paired_this_session
        {
            if let Some(spki) = apollo.pinned_server_spki() {
                let host_os = target_device
                    .as_ref()
                    .map(|d| d.os)
                    .unwrap_or(DeviceOs::Windows);
                let host_mac = target_device.as_ref().and_then(|d| d.mac_address.clone());
                let verified_bus_spki = trusted_spki.clone().or_else(|| {
                    target_view
                        .as_ref()
                        .and_then(|v| v.verified_host_spki())
                        .filter(|s| is_valid_spki_pin(s))
                        .map(ToOwned::to_owned)
                });
                match trust_store.upsert_host(TrustedHostRecord {
                    device_id: request.target_device_id.clone(),
                    name: device_name.clone(),
                    os: host_os,
                    spki_sha256: verified_bus_spki.unwrap_or_else(|| spki.clone()),
                    media_spki_sha256: Some(spki),
                    origin: if has_control_signaling {
                        TrustOrigin::SameAccount
                    } else {
                        TrustOrigin::LanInteractive
                    },
                    last_known_addr: Some(host_ip.clone()),
                    stream_http_port: Some(prepared_route.stream_http_port),
                    stream_https_port: Some(prepared_route.stream_https_port),
                    lan_ctrl_port: Some(prepared_route.lan_ctrl_port),
                    mac_address: host_mac,
                    account_id: if has_control_signaling {
                        engine.auth_state().user.map(|u| u.user_id)
                    } else {
                        None
                    },
                    trusted_at: Utc::now(),
                    last_connected_at: Some(Utc::now()),
                }) {
                    Ok(()) => {
                        let _ = app_handle.emit("linkpulse://devices-updated", engine.devices());
                    }
                    Err(err) => {
                        tracing::error!(
                            target_device = %request.target_device_id,
                            error = %err,
                            "Failed to persist verified host trust record; skipping devices-updated emission"
                        );
                    }
                }
            }
        }

        // Guard: require a verified SPKI pin before launching any mTLS streaming session.
        let Some(verified_target_spki) = apollo.pinned_server_spki().filter(|_| mtls_https_verified)
        else {
            let msg = format!(
                "尚未完成与 {device_name} 的 HTTPS mTLS 证书指纹验证，已中止本次连接"
            );
            emitter.emit_ended(msg.clone(), None);
            return Err(msg);
        };
        cancel_token.set_target_spki(Some(verified_target_spki.clone()));

        if cancel_token.is_cancelled() {
            emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
            return Err("远程会话在建立完成前已取消".to_string());
        }

        // Security invariant (Important #5 + P0 pre-stream view-only / permission verification):
        // Intersect requested permissions, consumed Grant `allowed_permissions`, local TrustStore
        // controller cap (when targeting local host), and host capability before persisting &
        // verifying via `HostControlContract::verify_client_permission` and mTLS `server_info`.
        let host_support_level = host_banner.as_ref().map(|b| b.capabilities.support_level);
        let local_target_match = find_local_host_client_uuid_for_target(
            host_control.as_ref(),
            &verified_target_spki,
            &client_spki,
        )
        .await;
        let local_trust_cap = if local_target_match.is_some() {
            trust_store.controller_session_permission_cap(&client_spki)
        } else {
            None
        };
        let requested_perm = requested_session_permission(&request);
        let mut session_permission_cap = compute_effective_session_permission(
            SessionPermission::control_only(),
            grant_allowed_permissions,
            local_trust_cap,
        );
        if host_support_level == Some(HostSupportLevel::ViewOnlyHost) {
            session_permission_cap =
                session_permission_cap.intersect(&SessionPermission::view_only());
        }
        let effective_session_permission = compute_effective_session_permission(
            requested_perm,
            grant_allowed_permissions,
            local_trust_cap,
        )
        .intersect(&session_permission_cap);
        if !effective_session_permission.view {
            let msg = "当前会话授权交集不允许观看目标设备，已中止远程连接".to_string();
            emitter.emit_ended(msg.clone(), None);
            return Err(msg);
        }
        let effective_requested_view_only = !effective_session_permission.input;

        if let Some((local_client_uuid, always_vdisp)) = local_target_match {
            if let Err(err) = enforce_and_verify_host_client_permission(
                host_control.as_ref(),
                &local_client_uuid,
                effective_requested_view_only,
                always_vdisp,
            )
            .await
            {
                emitter.emit_ended(err.clone(), None);
                return Err(err);
            }
            if let Ok(refreshed) = apollo.server_info_https().await {
                server_info = refreshed;
            }
        }

        let (effective_view_only, view_only_notice) = match verify_effective_view_only_from_engine(
            effective_requested_view_only,
            server_info.permission,
            host_support_level,
        ) {
            Ok(res) => res,
            Err(err) => {
                emitter.emit_ended(err.clone(), None);
                return Err(err);
            }
        };
        if let Some(notice) = view_only_notice {
            emitter.emit_status("view_only", notice);
        } else if !request.view_only && effective_requested_view_only {
            emitter.emit_status(
                "view_only",
                "会话授权上限仅允许观看模式，已自动锁定为仅观看模式".to_string(),
            );
        }
        let effective_file_upload_granted = compute_effective_file_upload_permission(
            effective_view_only,
            requested_perm,
            grant_allowed_permissions,
            local_trust_cap,
        );

        emitter.emit_status(
            "launching",
            format!("正在为 {device_name} 启动远程桌面会话…"),
        );

        let app_id = match run_cancellable(&mut cancel_rx, apollo.find_desktop_app_id()).await {
            Ok(Ok(Some(id))) => id,
            Ok(Ok(None)) => {
                let msg = "远端主机未配置可用的桌面入口".to_string();
                emitter.emit_ended(msg.clone(), None);
                return Err(msg);
            }
            Ok(Err(err)) => {
                let msg = format!("获取远端桌面应用列表失败: {err}");
                emitter.emit_ended(msg.clone(), None);
                return Err(msg);
            }
            Err(()) => {
                emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
                return Err("远程会话在建立完成前已取消".to_string());
            }
        };

        let preset_cfg = StreamConfig::from_preset(host_ip.clone(), request.quality);
        let preset_cap_bitrate_kbps = preset_cfg.bitrate_kbps;
        let host_display_caps = extract_host_display_caps(
            host_banner.as_ref().map(|b| &b.capabilities),
            target_device.as_ref().map(|d| &d.capabilities),
        );
        let local_display_max_fps = linkpulse_player_native::primary_display_refresh_hz();
        let effective = resolve_effective_stream_params(
            preset_cfg.width,
            preset_cfg.height,
            preset_cfg.fps,
            preset_cap_bitrate_kbps,
            request.client_width,
            request.client_height,
            request.client_fps,
            false,
            host_display_caps,
            local_display_max_fps,
        );

        let mut stream_cfg = preset_cfg.with_remote_route(
            prepared_route.is_remote,
            Some(prepared_route.mtu_packet_size as u32),
        );
        let host_max_fps = host_display_caps
            .map(|c| c.max_fps)
            .filter(|&fps| fps > 0)
            .or_else(|| target_device.as_ref().map(|d| d.capabilities.max_fps));
        let target_max_fps = match (host_max_fps, local_display_max_fps) {
            (Some(h), Some(l)) => Some(h.min(l)),
            (Some(h), None) => Some(h),
            (None, Some(l)) => Some(l),
            (None, None) => None,
        };
        sanitize_stream_video_params(
            &mut stream_cfg,
            effective.width,
            effective.height,
            effective.fps,
            target_max_fps,
        );
        stream_cfg.chroma_444 = false;
        stream_cfg.bitrate_kbps = recommended_bitrate_kbps(
            stream_cfg.width,
            stream_cfg.height,
            stream_cfg.fps,
            stream_cfg.chroma_444,
        )
        .min(preset_cap_bitrate_kbps.max(1_000))
        .max(1_000);

        let advertised_codecs = host_banner
            .as_ref()
            .filter(|b| !b.capabilities.codecs.is_empty())
            .map(|b| b.capabilities.codecs.as_slice())
            .or_else(|| {
                target_device
                    .as_ref()
                    .map(|d| d.capabilities.codecs.as_slice())
            });
        let negotiated_codec = negotiate_stream_codec(
            server_info.server_codec_mode_support,
            server_info.max_luma_pixels_hevc,
            stream_cfg.width,
            stream_cfg.height,
            advertised_codecs,
        );
        let native_codec =
            NativeVideoCodec::from_proto_codec(negotiated_codec).unwrap_or(NativeVideoCodec::H264);

        let host_virtual_display_supported = is_host_virtual_display_supported(
            server_info.virtual_display_capable,
            server_info.virtual_display_driver_ready,
            host_banner.as_ref().map(|b| &b.capabilities),
            target_device.as_ref().map(|d| &d.capabilities),
        );
        let effective_virtual_display = request.virtual_display && host_virtual_display_supported;
        if request.virtual_display && !host_virtual_display_supported {
            tracing::info!(
                %session_id,
                target_device = %request.target_device_id,
                "Host virtual display not ready/supported; falling back to physical display"
            );
        }

        stream_cfg.virtual_display = effective_virtual_display;
        stream_cfg.codec = negotiated_codec;

        let (rikey, rikey_id) = PairingCrypto::generate_rikey_and_id()
            .map_err(|err| format!("生成会话加密密钥失败: {err}"))?;

        let owns_host_session = !effective_view_only;
        let previous_virtual_display = self
            .last_launched_virtual_display
            .lock()
            .ok()
            .and_then(|map| map.get(&request.target_device_id).copied());

        // Only `/cancel` when the existing host session conflicts with the requested config
        // (e.g. different app or toggled virtual display mode); otherwise prefer `launch_or_resume`
        // to preserve remote desktop state and avoid kicking an existing user. View-only
        // connections never cancel the host session.
        let launch_plan = decide_host_session_launch(
            effective_view_only,
            server_info.current_game,
            app_id,
            previous_virtual_display,
            stream_cfg.virtual_display,
            server_info.virtual_display_capable,
        );

        let apollo_for_cleanup = apollo.clone();
        let mut launch_cleanup_guard = HostLaunchCleanupGuard::new(owns_host_session, move || {
            Box::pin(async move {
                let _ = apollo_for_cleanup.cancel_session().await;
            })
        });
        let fresh_launch_dispatched = Arc::new(AtomicBool::new(false));
        let fresh_launch_dispatched_in_fut = Arc::clone(&fresh_launch_dispatched);

        let launch_fut = async {
            match launch_plan {
                HostLaunchPlan::CancelAndLaunch => {
                    tracing::info!(
                        %session_id,
                        stale_app_id = server_info.current_game,
                        target_app_id = app_id,
                        previous_virtual_display = ?previous_virtual_display,
                        requested_virtual_display = stream_cfg.virtual_display,
                        "Cancelling conflicting host session before fresh launch"
                    );
                    let _ = apollo.cancel_session().await;
                    tokio::time::sleep(Duration::from_millis(350)).await;
                    fresh_launch_dispatched_in_fut.store(true, Ordering::Release);
                    apollo.launch(app_id, &stream_cfg, &rikey, rikey_id).await
                }
                HostLaunchPlan::LaunchOrResume => {
                    if server_info.current_game == 0 {
                        fresh_launch_dispatched_in_fut.store(true, Ordering::Release);
                    }
                    match apollo
                        .launch_or_resume(app_id, &stream_cfg, &rikey, rikey_id)
                        .await
                    {
                        Ok(res) => Ok(res),
                        Err(err @ StreamError::CertificatePinMismatch { .. }) => Err(err),
                        Err(err) if !effective_view_only && server_info.current_game != 0 => {
                            tracing::warn!(
                                %session_id,
                                error = %err,
                                "Resume failed on active host session; cancelling and retrying fresh launch"
                            );
                            let _ = apollo.cancel_session().await;
                            tokio::time::sleep(Duration::from_millis(350)).await;
                            fresh_launch_dispatched_in_fut.store(true, Ordering::Release);
                            apollo.launch(app_id, &stream_cfg, &rikey, rikey_id).await
                        }
                        Err(err) => Err(err),
                    }
                }
            }
        };

        let launch = match run_cancellable(&mut cancel_rx, launch_fut).await {
            Ok(Ok(res)) => {
                launch_cleanup_guard.mark_launch_succeeded(res.resumed);
                res
            }
            Ok(Err(err)) => {
                let msg = format!("启动远程桌面会话失败: {err}");
                emitter.emit_ended(msg.clone(), None);
                return Err(msg);
            }
            Err(()) => {
                if fresh_launch_dispatched.load(Ordering::Acquire) {
                    launch_cleanup_guard.mark_fresh_launch_started();
                }
                launch_cleanup_guard.cleanup_now().await;
                emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
                return Err("远程会话在建立完成前已取消".to_string());
            }
        };

        if let Ok(mut map) = self.last_launched_virtual_display.lock() {
            map.insert(request.target_device_id.clone(), stream_cfg.virtual_display);
        }

        tracing::info!(
            %attempt_id,
            %session_id,
            app_id,
            resumed = launch.resumed,
            width = stream_cfg.width,
            height = stream_cfg.height,
            fps = stream_cfg.fps,
            bitrate_kbps = stream_cfg.bitrate_kbps,
            host_display_caps = ?host_display_caps,
            local_display_max_fps = ?local_display_max_fps,
            codec = ?stream_cfg.codec,
            virtual_display = stream_cfg.virtual_display,
            effective_view_only,
            owns_host_session,
            is_remote = stream_cfg.is_remote,
            mtu_packet_size = stream_cfg.mtu_packet_size,
            rtsp_url = %launch.session_url,
            "Host accepted desktop launch/resume"
        );

        let moonlight_slot: Arc<RwLock<Option<Arc<MoonlightSession>>>> =
            Arc::new(RwLock::new(None));
        let active_superseded_slot: Arc<Mutex<Arc<AtomicBool>>> =
            Arc::new(Mutex::new(Arc::new(AtomicBool::new(false))));
        // Security/memory invariant (P0-7): store a Weak handle in `player_slot` so
        // `player -> on_control -> player_slot` never forms a strong reference cycle.
        let player_slot: Arc<OnceLock<Weak<NativePlayerWindow>>> = Arc::new(OnceLock::new());
        let view_only_flag = Arc::new(AtomicBool::new(effective_view_only));
        let virtual_display_pref = Arc::new(AtomicBool::new(stream_cfg.virtual_display));
        let launched_virtual_display_flag = Arc::new(AtomicBool::new(stream_cfg.virtual_display));
        let auto_lock_flag = Arc::new(AtomicBool::new(false));
        let reconfiguring_flag = Arc::new(AtomicBool::new(false));
        let audio_enabled = Arc::new(AtomicBool::new(stream_cfg.audio_enabled));
        let frame_counter = Arc::new(AtomicU64::new(0));
        let active_width = Arc::new(AtomicU32::new(stream_cfg.width));
        let active_height = Arc::new(AtomicU32::new(stream_cfg.height));
        let recovery_tracker = Arc::new(RecoverySignalTracker::new());

        let (controller_width, controller_height) =
            linkpulse_player_native::primary_display_resolution()
                .map(|(w, h)| {
                    (
                        clamp_even_dimension(w, MIN_STREAM_DIMENSION, MAX_STREAM_WIDTH),
                        clamp_even_dimension(h, MIN_STREAM_DIMENSION, MAX_STREAM_HEIGHT),
                    )
                })
                .unwrap_or_else(|| {
                    let w = if request.client_width >= MIN_STREAM_DIMENSION {
                        request.client_width
                    } else {
                        stream_cfg.width
                    };
                    let h = if request.client_height >= MIN_STREAM_DIMENSION {
                        request.client_height
                    } else {
                        stream_cfg.height
                    };
                    (
                        clamp_even_dimension(w, MIN_STREAM_DIMENSION, MAX_STREAM_WIDTH),
                        clamp_even_dimension(h, MIN_STREAM_DIMENSION, MAX_STREAM_HEIGHT),
                    )
                });
        let (host_native_width, host_native_height) = host_display_caps
            .filter(|c| c.max_width >= MIN_STREAM_DIMENSION && c.max_height >= MIN_STREAM_DIMENSION)
            .map(|c| {
                (
                    clamp_even_dimension(c.max_width, MIN_STREAM_DIMENSION, MAX_STREAM_WIDTH),
                    clamp_even_dimension(c.max_height, MIN_STREAM_DIMENSION, MAX_STREAM_HEIGHT),
                )
            })
            .unwrap_or((stream_cfg.width, stream_cfg.height));
        let target_os = target_device.as_ref().map(|d| d.os);
        let initial_quality_mode = StreamQualityMode::from_proto_preset(request.quality);
        let live_settings = Arc::new(Mutex::new(LiveStreamSettings {
            width: stream_cfg.width,
            height: stream_cfg.height,
            fps: stream_cfg.fps,
            bitrate_kbps: stream_cfg.bitrate_kbps,
            controller_width,
            controller_height,
            host_native_width,
            host_native_height,
            resolution_mode: if stream_cfg.width == controller_width
                && stream_cfg.height == controller_height
            {
                ResolutionMode::FollowController
            } else if stream_cfg.width == host_native_width
                && stream_cfg.height == host_native_height
            {
                ResolutionMode::FollowHost
            } else {
                ResolutionMode::Custom
            },
            custom_width: stream_cfg.width,
            custom_height: stream_cfg.height,
            virtual_display: stream_cfg.virtual_display,
            virtual_display_supported: host_virtual_display_supported,
            quality_mode: initial_quality_mode,
            custom_bitrate_enabled: false,
            custom_bitrate_kbps: stream_cfg
                .bitrate_kbps
                .clamp(MIN_CUSTOM_BITRATE_KBPS, MAX_CUSTOM_BITRATE_KBPS),
            codec: native_codec,
            codec_preference: CodecPreference::Auto,
            color_mode: if stream_cfg.hdr {
                ColorMode::Hdr10
            } else if stream_cfg.chroma_444 {
                ColorMode::TrueColor444
            } else {
                ColorMode::Standard420
            },
            privacy_mode: PrivacyScreenMode::Off,
            privacy_forced_virtual_display: false,
            host_muted: !stream_cfg.local_audio_play_mode,
            auto_lock_on_disconnect: false,
            reconfiguring: false,
        }));

        let reconfig_ctx = Arc::new(ReconfigureContext {
            session_id,
            target_device_id: request.target_device_id.clone(),
            app_id,
            host_ip: host_ip.clone(),
            is_remote: prepared_route.is_remote,
            mtu_packet_size: prepared_route.mtu_packet_size as u32,
            host_virtual_display_supported,
            host_display_caps,
            server_info: server_info.clone(),
            advertised_codecs: advertised_codecs.map(|slice| slice.to_vec()),
            apollo: apollo.clone(),
            player_slot: Arc::clone(&player_slot),
            moonlight_slot: Arc::clone(&moonlight_slot),
            active_superseded_slot: Arc::clone(&active_superseded_slot),
            active_width: Arc::clone(&active_width),
            active_height: Arc::clone(&active_height),
            frame_counter: Arc::clone(&frame_counter),
            audio_enabled: Arc::clone(&audio_enabled),
            virtual_display_pref: Arc::clone(&virtual_display_pref),
            launched_virtual_display: Arc::clone(&launched_virtual_display_flag),
            last_launched_virtual_display: Arc::clone(&self.last_launched_virtual_display),
            active: Arc::clone(&self.active),
            recovery: Arc::clone(&recovery_tracker),
            emitter: emitter.clone(),
            settings: Arc::clone(&live_settings),
            last_committed: Mutex::new(
                live_settings
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone(),
            ),
            reconfig_lock: tokio::sync::Mutex::new(()),
            reconfig_seq: AtomicU64::new(0),
            reconfiguring_flag: Arc::clone(&reconfiguring_flag),
        });

        // Wire native OS input events directly to moonlight-common-c (`LiSend*`),
        // strictly hard-gated by `view_only_flag`, using a shared read lock on `moonlight_slot`
        // so high-rate input dispatch never contends with telemetry reads.
        let input_session = Arc::clone(&moonlight_slot);
        let view_only_for_input = Arc::clone(&view_only_flag);
        let on_input: Arc<dyn Fn(PlayerInputEvent) + Send + Sync> = Arc::new(move |evt| {
            if !should_forward_input(&view_only_for_input) {
                return;
            }
            let session = input_session.read().ok().and_then(|g| g.clone());
            let Some(session) = session else {
                return;
            };
            match evt {
                PlayerInputEvent::MouseMoveRelative { dx, dy } => {
                    let _ = session.send_mouse_move(dx, dy);
                }
                PlayerInputEvent::MousePosition {
                    x,
                    y,
                    ref_width,
                    ref_height,
                } => {
                    let _ = session.send_mouse_position(x, y, ref_width, ref_height);
                }
                PlayerInputEvent::MouseButton { button, pressed } => {
                    let _ = session.send_mouse_button(button, pressed);
                }
                PlayerInputEvent::Scroll {
                    vertical,
                    horizontal,
                } => {
                    if vertical != 0 {
                        let _ = session.send_high_res_scroll(vertical);
                    }
                    if horizontal != 0 {
                        let _ = session.send_high_res_hscroll(horizontal);
                    }
                }
                PlayerInputEvent::Key {
                    vk_code,
                    pressed,
                    modifiers,
                } => {
                    let _ = session.send_keyboard_vk(vk_code, pressed, modifiers);
                }
            }
        });

        let toggle_coordinator = Arc::new(ViewOnlyToggleCoordinator::new(session_permission_cap));
        let toggle_coord_for_ctrl = Arc::clone(&toggle_coordinator);
        let active_for_ctrl = Arc::clone(&self.active);
        let audio_for_ctrl = Arc::clone(&audio_enabled);
        let view_only_for_ctrl = Arc::clone(&view_only_flag);
        let virtual_display_for_ctrl = Arc::clone(&virtual_display_pref);
        let player_for_ctrl = Arc::clone(&player_slot);
        let moonlight_for_ctrl = Arc::clone(&moonlight_slot);
        let cancel_for_ctrl = Arc::clone(&cancel_token);
        let emitter_for_ctrl = emitter.clone();
        let recovery_for_ctrl = Arc::clone(&recovery_tracker);
        let apollo_for_ctrl = apollo.clone();
        let host_control_for_ctrl = Arc::clone(host_control);
        let target_spki_for_ctrl = verified_target_spki.clone();
        let client_spki_for_ctrl = client_spki.clone();
        let device_name_for_ctrl = device_name.clone();
        let reconfig_for_ctrl = Arc::clone(&reconfig_ctx);
        let auto_lock_for_ctrl = Arc::clone(&auto_lock_flag);

        let on_control: Arc<dyn Fn(PlayerControlEvent) + Send + Sync> = Arc::new(move |evt| {
            match evt {
                PlayerControlEvent::Disconnect | PlayerControlEvent::WindowClosed => {
                    // Signal immediately so an in-flight `MoonlightSession::start` tears down
                    // cleanly on completion rather than leaking a zombie stream.
                    cancel_for_ctrl.cancel();

                    let active_ref = Arc::clone(&active_for_ctrl);
                    let emitter_end = emitter_for_ctrl.clone();
                    tauri::async_runtime::spawn(async move {
                        let taken = take_active_session_if_matching(
                            &active_ref,
                            session_id,
                            |s| s.descriptor.session_id,
                        );
                        if let Some(sess) = taken {
                            shutdown_active_session(sess, true).await;
                            emitter_end.emit_ended("已断开远程会话".to_string(), None);
                        }
                    });
                }
                PlayerControlEvent::ToggleAudio(enabled) => {
                    audio_for_ctrl.store(enabled, Ordering::Release);
                    if let Some(player) = player_for_ctrl.get().and_then(Weak::upgrade) {
                        player.set_audio_enabled(enabled);
                    }
                }
                PlayerControlEvent::ToggleViewOnly(requested_view_only) => {
                    // Security invariant (P0 + Important #9):
                    // Assign a strictly monotonic sequence number synchronously; immediately lock
                    // local input when switching TO view-only; serialize async host verification
                    // and discard any superseded stale toggle so concurrent clicks can NEVER
                    // overwrite the latest state or unlock control out of order.
                    let toggle_seq =
                        toggle_coord_for_ctrl.begin_toggle(requested_view_only, &view_only_for_ctrl);
                    if requested_view_only {
                        if let Some(player) = player_for_ctrl.get().and_then(Weak::upgrade) {
                            player.set_view_only(true);
                        }
                    }

                    let toggle_coord = Arc::clone(&toggle_coord_for_ctrl);
                    let view_only_slot = Arc::clone(&view_only_for_ctrl);
                    let player_weak_slot = Arc::clone(&player_for_ctrl);
                    let active_ref = Arc::clone(&active_for_ctrl);
                    let emitter_toggle = emitter_for_ctrl.clone();
                    let hc = Arc::clone(&host_control_for_ctrl);
                    let apollo_ref = apollo_for_ctrl.clone();
                    let target_spki = target_spki_for_ctrl.clone();
                    let client_spki = client_spki_for_ctrl.clone();

                    tauri::async_runtime::spawn(async move {
                        let commit = toggle_coord
                            .commit_toggle(
                                toggle_seq,
                                requested_view_only,
                                &view_only_slot,
                                move |want_view_only| async move {
                                    apply_runtime_view_only_toggle(
                                        want_view_only,
                                        hc.as_ref(),
                                        &apollo_ref,
                                        &target_spki,
                                        &client_spki,
                                        host_support_level,
                                    )
                                    .await
                                },
                            )
                            .await;

                        match commit {
                            ViewOnlyToggleCommit::Superseded => {
                                // A newer toggle superseded this task; do not touch UI/state.
                            }
                            ViewOnlyToggleCommit::Applied { view_only, message } => {
                                if let Some(player) =
                                    player_weak_slot.get().and_then(Weak::upgrade)
                                {
                                    player.set_view_only(view_only);
                                }
                                if let Ok(mut guard) = active_ref.lock() {
                                    if let Some(sess) = guard.as_mut() {
                                        if sess.descriptor.session_id == session_id {
                                            // Only update UI descriptor; `sess.owns_host_session` stays immutable.
                                            sess.descriptor.view_only = view_only;
                                        }
                                    }
                                }
                                emitter_toggle.emit_status("view_only", message);
                            }
                            ViewOnlyToggleCommit::Rejected(err) => {
                                // Fail-closed: keep local input locked when verification fails.
                                if let Some(player) =
                                    player_weak_slot.get().and_then(Weak::upgrade)
                                {
                                    player.set_view_only(true);
                                }
                                if let Ok(mut guard) = active_ref.lock() {
                                    if let Some(sess) = guard.as_mut() {
                                        if sess.descriptor.session_id == session_id {
                                            sess.descriptor.view_only = true;
                                        }
                                    }
                                }
                                emitter_toggle.emit_status("notice", err);
                            }
                        }
                    });
                }
                PlayerControlEvent::SendCtrlAltDel => {
                    if !should_forward_input(&view_only_for_ctrl) {
                        emitter_for_ctrl.emit_status(
                            "notice",
                            "当前为仅观看模式，无法发送 Ctrl+Alt+Del".to_string(),
                        );
                        return;
                    }
                    let hc = Arc::clone(&host_control_for_ctrl);
                    let target_spki = target_spki_for_ctrl.clone();
                    let ml_slot = Arc::clone(&moonlight_for_ctrl);
                    let emitter_sas = emitter_for_ctrl.clone();
                    tauri::async_runtime::spawn(async move {
                        let local_matches = hc
                            .status()
                            .await
                            .ok()
                            .and_then(|st| st.host_spki_sha256)
                            .is_some_and(|local_spki| local_spki.eq_ignore_ascii_case(&target_spki));
                        if local_matches && hc.send_sas().await.is_ok() {
                            emitter_sas.emit_status(
                                "notice",
                                "已通过系统安全服务向远端桌面发送 Ctrl+Alt+Del (SAS)".to_string(),
                            );
                            return;
                        }
                        let ml_arc = ml_slot.read().ok().and_then(|g| g.clone());
                        let sent = ml_arc
                            .as_deref()
                            .map(send_ctrl_alt_del_sequence)
                            .map(|res| res.is_ok())
                            .unwrap_or(false);
                        emitter_sas.emit_status(
                            "notice",
                            if sent {
                                "已向远端桌面发送 Ctrl+Alt+Del".to_string()
                            } else {
                                "发送 Ctrl+Alt+Del 失败：远程输入通道未就绪".to_string()
                            },
                        );
                    });
                }
                PlayerControlEvent::FirstFramePresented => {
                    if recovery_for_ctrl.on_first_frame_presented() {
                        emitter_for_ctrl.emit_status(
                            "first_frame_presented",
                            "首帧画面已渲染".to_string(),
                        );
                    }
                }
                PlayerControlEvent::CycleQuality => {
                    let ctx = Arc::clone(&reconfig_for_ctrl);
                    let next_mode = {
                        let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                        let next = match st.quality_mode {
                            StreamQualityMode::Auto => StreamQualityMode::Hd,
                            StreamQualityMode::Smooth => StreamQualityMode::Hd,
                            StreamQualityMode::Hd => StreamQualityMode::UltraHd,
                            StreamQualityMode::UltraHd => StreamQualityMode::Bluray,
                            StreamQualityMode::Bluray => StreamQualityMode::Original,
                            StreamQualityMode::Original => StreamQualityMode::Auto,
                        };
                        st.quality_mode = next;
                        st.custom_bitrate_enabled = false;
                        next
                    };
                    trigger_live_reconfigure(
                        ctx,
                        format!("画质已切换为「{}」", quality_mode_label(next_mode)),
                    );
                }
                PlayerControlEvent::ToggleVirtualDisplay(enabled) => {
                    let ctx = Arc::clone(&reconfig_for_ctrl);
                    if enabled && !host_virtual_display_supported {
                        virtual_display_for_ctrl.store(false, Ordering::Release);
                        sync_live_state_to_player(&ctx);
                        emitter_for_ctrl.emit_status(
                            "virtual_display_off",
                            "目标主机暂未启用虚拟屏驱动，当前继续使用物理显示器".to_string(),
                        );
                        return;
                    }
                    {
                        let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                        st.virtual_display = enabled;
                        if !enabled {
                            st.privacy_mode = PrivacyScreenMode::Off;
                            st.privacy_forced_virtual_display = false;
                        }
                    }
                    virtual_display_for_ctrl.store(enabled, Ordering::Release);
                    trigger_live_reconfigure(
                        ctx,
                        if enabled {
                            "已切换至独立虚拟屏".to_string()
                        } else {
                            "已切换回被控端物理显示器".to_string()
                        },
                    );
                }
                PlayerControlEvent::SetResolution {
                    mode,
                    width,
                    height,
                    virtual_display,
                    fps,
                } => {
                    let ctx = Arc::clone(&reconfig_for_ctrl);
                    if virtual_display == Some(true) && !host_virtual_display_supported {
                        sync_live_state_to_player(&ctx);
                        emitter_for_ctrl.emit_status(
                            "notice",
                            "目标主机暂未启用虚拟屏驱动，无法切换至独立虚拟屏".to_string(),
                        );
                        return;
                    }
                    {
                        let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                        st.resolution_mode = mode;
                        if mode == ResolutionMode::Custom
                            && width >= MIN_STREAM_DIMENSION
                            && height >= MIN_STREAM_DIMENSION
                        {
                            st.custom_width =
                                clamp_even_dimension(width, MIN_STREAM_DIMENSION, MAX_STREAM_WIDTH);
                            st.custom_height = clamp_even_dimension(
                                height,
                                MIN_STREAM_DIMENSION,
                                MAX_STREAM_HEIGHT,
                            );
                        }
                        if let Some(vd) = virtual_display {
                            st.virtual_display = vd;
                            virtual_display_for_ctrl.store(vd, Ordering::Release);
                            if !vd {
                                st.privacy_mode = PrivacyScreenMode::Off;
                                st.privacy_forced_virtual_display = false;
                            } else {
                                st.privacy_forced_virtual_display = false;
                            }
                        }
                        if let Some(req_fps) = fps {
                            st.fps = req_fps.clamp(MIN_STREAM_FPS, MAX_STREAM_FPS);
                        }
                    }
                    let label = match mode {
                        ResolutionMode::FollowController => "分辨率已设为跟随主控端".to_string(),
                        ResolutionMode::FollowHost => "分辨率已设为跟随被控端".to_string(),
                        ResolutionMode::Custom => format!("分辨率已切换为 {width}×{height}"),
                    };
                    trigger_live_reconfigure(ctx, label);
                }
                PlayerControlEvent::SetFps(req_fps) => {
                    let ctx = Arc::clone(&reconfig_for_ctrl);
                    let clamped = req_fps.clamp(MIN_STREAM_FPS, MAX_STREAM_FPS);
                    {
                        let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                        st.fps = clamped;
                    }
                    trigger_live_reconfigure(ctx, format!("帧率上限已调整为 {clamped} FPS"));
                }
                PlayerControlEvent::SetQualityMode(mode) => {
                    let ctx = Arc::clone(&reconfig_for_ctrl);
                    {
                        let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                        st.quality_mode = mode;
                        st.custom_bitrate_enabled = false;
                    }
                    trigger_live_reconfigure(
                        ctx,
                        format!("画质预设已切换为「{}」", quality_mode_label(mode)),
                    );
                }
                PlayerControlEvent::SetBitrate {
                    custom,
                    bitrate_kbps,
                } => {
                    let ctx = Arc::clone(&reconfig_for_ctrl);
                    let clamped = bitrate_kbps.clamp(MIN_CUSTOM_BITRATE_KBPS, MAX_CUSTOM_BITRATE_KBPS);
                    {
                        let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                        st.custom_bitrate_enabled = custom;
                        if custom {
                            st.custom_bitrate_kbps = clamped;
                        }
                    }
                    let msg = if custom {
                        format!("自定义码率已调整为 {} Mbps", clamped / 1000)
                    } else {
                        "已关闭自定义码率，恢复画质预设".to_string()
                    };
                    trigger_live_reconfigure(ctx, msg);
                }
                PlayerControlEvent::SetCodecPreference(pref) => {
                    let ctx = Arc::clone(&reconfig_for_ctrl);
                    if let Err(reason) = validate_codec_preference_supported(
                        pref,
                        ctx.server_info.server_codec_mode_support,
                        ctx.advertised_codecs.as_deref(),
                    ) {
                        sync_live_state_to_player(&ctx);
                        emitter_for_ctrl.emit_status("notice", reason);
                        return;
                    }
                    {
                        let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                        st.codec_preference = pref;
                    }
                    let label = match pref {
                        CodecPreference::Auto => "自动协商",
                        CodecPreference::H264 => "H.264",
                        CodecPreference::Hevc => "H.265 (HEVC)",
                        CodecPreference::Av1 => "AV1",
                    };
                    trigger_live_reconfigure(ctx, format!("视频编码格式已切换为 {label}"));
                }
                PlayerControlEvent::SetColorMode(color_mode) => {
                    let ctx = Arc::clone(&reconfig_for_ctrl);
                    if let Err(reason) = validate_color_mode_supported(
                        color_mode,
                        ctx.server_info.server_codec_mode_support,
                    ) {
                        sync_live_state_to_player(&ctx);
                        emitter_for_ctrl.emit_status("notice", reason);
                        return;
                    }
                    {
                        let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                        st.color_mode = color_mode;
                    }
                    let label = match color_mode {
                        ColorMode::Standard420 => "常规色彩 (4:2:0)",
                        ColorMode::TrueColor444 => "真彩 (4:4:4)",
                        ColorMode::Hdr10 => "HDR (10-bit)",
                    };
                    trigger_live_reconfigure(ctx, format!("色彩模式已切换为 {label}"));
                }
                PlayerControlEvent::SetPrivacyMode(mode) => {
                    let ctx = Arc::clone(&reconfig_for_ctrl);
                    match mode {
                        PrivacyScreenMode::Off => {
                            let need_restore_physical = {
                                let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                                st.privacy_mode = PrivacyScreenMode::Off;
                                if st.privacy_forced_virtual_display {
                                    st.privacy_forced_virtual_display = false;
                                    st.virtual_display = false;
                                    virtual_display_for_ctrl.store(false, Ordering::Release);
                                    true
                                } else {
                                    false
                                }
                            };
                            if need_restore_physical {
                                trigger_live_reconfigure(
                                    ctx,
                                    "被控端防窥模式已关闭，已恢复被控端物理显示屏".to_string(),
                                );
                            } else {
                                sync_live_state_to_player(&ctx);
                                emitter_for_ctrl.emit_status(
                                    "notice",
                                    "被控端防窥模式已关闭".to_string(),
                                );
                            }
                        }
                        PrivacyScreenMode::BlankScreen | PrivacyScreenMode::CloseDisplay => {
                            if !host_virtual_display_supported {
                                {
                                    let mut st =
                                        ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                                    st.privacy_mode = PrivacyScreenMode::Off;
                                }
                                sync_live_state_to_player(&ctx);
                                emitter_for_ctrl.emit_status(
                                    "notice",
                                    "目标主机未启用虚拟屏驱动，暂无法关闭或遮挡被控端物理屏"
                                        .to_string(),
                                );
                                return;
                            }
                            let need_enable_vdisp = {
                                let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                                st.privacy_mode = mode;
                                if !st.virtual_display {
                                    st.virtual_display = true;
                                    st.privacy_forced_virtual_display = true;
                                    virtual_display_for_ctrl.store(true, Ordering::Release);
                                    true
                                } else {
                                    false
                                }
                            };
                            let msg = match mode {
                                PrivacyScreenMode::CloseDisplay => {
                                    "被控端显示屏已关闭，仅使用隔离虚拟屏幕防护隐私"
                                }
                                PrivacyScreenMode::BlankScreen => {
                                    "被控端防窥模式已开启黑屏防护（隔离虚拟屏遮挡物理屏幕）"
                                }
                                PrivacyScreenMode::Off => "被控端防窥模式已关闭",
                            };
                            if need_enable_vdisp {
                                trigger_live_reconfigure(ctx, msg.to_string());
                            } else {
                                sync_live_state_to_player(&ctx);
                                emitter_for_ctrl.emit_status("notice", msg.to_string());
                            }
                        }
                    }
                }
                PlayerControlEvent::SetHostMuted(muted) => {
                    let ctx = Arc::clone(&reconfig_for_ctrl);
                    {
                        let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                        st.host_muted = muted;
                    }
                    trigger_live_reconfigure(
                        ctx,
                        if muted {
                            "被控端已设为静音（仅本机播放声音）".to_string()
                        } else {
                            "被控端已取消静音（允许被控端外放）".to_string()
                        },
                    );
                }
                PlayerControlEvent::SetAutoLockOnDisconnect(enabled) => {
                    auto_lock_for_ctrl.store(enabled, Ordering::Release);
                    {
                        let mut st = reconfig_for_ctrl
                            .settings
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        st.auto_lock_on_disconnect = enabled;
                    }
                    sync_live_state_to_player(&reconfig_for_ctrl);
                    emitter_for_ctrl.emit_status(
                        "notice",
                        if enabled {
                            "已开启结束远程自动锁屏".to_string()
                        } else {
                            "已关闭结束远程自动锁屏".to_string()
                        },
                    );
                }
                PlayerControlEvent::OpenFileTransfer => {
                    emitter_for_ctrl.emit_open_tool("file-transfer", &device_name_for_ctrl);
                }
                PlayerControlEvent::OpenTerminal => {
                    emitter_for_ctrl.emit_open_tool("terminal", &device_name_for_ctrl);
                }
                PlayerControlEvent::OpenPortForwarding => {
                    emitter_for_ctrl.emit_open_tool("port-forwarding", &device_name_for_ctrl);
                }
            }
        });

        // Wire NativePlayerConfig.on_file_drop ONLY when a real TransferSink is enabled.
        // Security invariant (C11): NEVER enqueue GPU window drops with `target_device_id = None`!
        // Require an active connected peer session matching `session_id` with `file_upload`
        // permission, and dispatch directly with the live `target_device_id` into the unified
        // `DesktopTransferCoordinator` + real core `TransferManager` execution worker.
        let on_file_drop: Option<Arc<dyn Fn(Vec<PathBuf>) + Send + Sync>> = self
            .transfer_sink
            .as_ref()
            .map(|active_sink| {
                let transfer_sink_for_drop = Arc::clone(active_sink);
                let active_for_drop = Arc::clone(&self.active);
                let view_only_for_drop = Arc::clone(&view_only_flag);
                let emitter_for_drop = emitter.clone();
                let app_for_drop = app_handle.clone();
                let target_device_for_drop = request.target_device_id.clone();
                Arc::new(move |paths: Vec<PathBuf>| {
                    if paths.is_empty() {
                        return;
                    }
                    let (active_matches, live_target_id, live_file_upload) = active_for_drop
                        .lock()
                        .ok()
                        .and_then(|guard| {
                            guard.as_ref().map(|sess| {
                                (
                                    sess.descriptor.session_id == session_id,
                                    sess.descriptor.target_device_id.clone(),
                                    sess.file_upload_granted,
                                )
                            })
                        })
                        .unwrap_or((false, target_device_for_drop.clone(), false));
                    let is_view_only = !should_forward_input(&view_only_for_drop);
                    let validated_target = match evaluate_window_drop_permission(
                        active_matches,
                        is_view_only,
                        live_file_upload && effective_file_upload_granted,
                        &live_target_id,
                    ) {
                        Ok(target) => target,
                        Err(reason) => {
                            emitter_for_drop.emit_status("notice", reason);
                            return;
                        }
                    };
                    let requests = build_window_drop_transfer_requests(paths);
                    if requests.is_empty() {
                        return;
                    }
                    let sink = Arc::clone(&transfer_sink_for_drop);
                    let emitter_task = emitter_for_drop.clone();
                    let app_task = app_for_drop.clone();
                    tauri::async_runtime::spawn(async move {
                        let desktop_state = app_task.try_state::<crate::DesktopState>();
                        for req in requests {
                            let local_path = req.local_path.clone();
                            let enqueue_res = if let Some(ref st) = desktop_state {
                                st.business
                                    .transfers
                                    .enqueue_for_peer_and_dispatch(
                                        validated_target.clone(),
                                        req,
                                        None,
                                        Some(st),
                                        Some(app_task.clone()),
                                    )
                                    .await
                            } else {
                                sink.enqueue(req).await
                            };
                            match enqueue_res {
                                Ok(item) => {
                                    emitter_task.emit_status(
                                        "file_drop_enqueued",
                                        format!("已加入文件上传队列：{}", item.file_name),
                                    );
                                }
                                Err(err) => {
                                    tracing::info!(
                                        %local_path,
                                        target = %validated_target,
                                        error = %err,
                                        "Window file drop enqueue returned non-ready status"
                                    );
                                    emitter_task.emit_status(
                                        "notice",
                                        format!("拖拽文件暂未开始传输（{err}）"),
                                    );
                                }
                            }
                        }
                    });
                }) as Arc<dyn Fn(Vec<PathBuf>) + Send + Sync>
            });

        if cancel_token.is_cancelled() {
            launch_cleanup_guard.cleanup_now().await;
            emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
            return Err("远程会话在建立完成前已取消".to_string());
        }

        let player = match NativePlayerWindow::open(NativePlayerConfig {
            session_id,
            device_name: device_name.clone(),
            width: stream_cfg.width,
            height: stream_cfg.height,
            fps: stream_cfg.fps,
            codec: native_codec,
            view_only: effective_view_only,
            virtual_display: stream_cfg.virtual_display,
            on_input,
            on_control,
            on_file_drop,
        }) {
            Ok(win) => Arc::new(win),
            Err(err) => {
                launch_cleanup_guard.cleanup_now().await;
                let msg = match err {
                    NativePlayerError::UnsupportedPlatform(_) => {
                        "当前平台的原生 GPU 串流窗口尚未就绪，请检查平台驱动或安装完整版客户端"
                            .to_string()
                    }
                    other => format!("创建原生 GPU 串流窗口失败: {other}"),
                };
                emitter.emit_ended(msg.clone(), None);
                return Err(msg);
            }
        };
        let _ = player_slot.set(Arc::downgrade(&player));
        sync_live_state_to_player(&reconfig_ctx);

        let initial_superseded = active_superseded_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let video_sink: Arc<dyn VideoFrameSink> = Arc::new(NativeVideoBridge {
            player: Arc::clone(&player),
            frame_counter: Arc::clone(&frame_counter),
            width: Arc::clone(&active_width),
            height: Arc::clone(&active_height),
            recovery: Arc::clone(&recovery_tracker),
            emitter: emitter.clone(),
        });
        let audio_sink: Arc<dyn AudioSampleSink> = Arc::new(NativeAudioBridge {
            player: Arc::clone(&player),
            audio_enabled: Arc::clone(&audio_enabled),
        });
        let listener: Arc<dyn ConnectionEventListener> = Arc::new(NativeConnectionBridge {
            session_id,
            target_device_id: request.target_device_id.clone(),
            emitter: emitter.clone(),
            recovery: Arc::clone(&recovery_tracker),
            active: Arc::clone(&self.active),
            last_conn_status: AtomicI32::new(CONN_STATUS_OKAY),
            superseded: initial_superseded,
        });

        let server_info_owned = server_info.clone();
        let rtsp_url = launch.session_url.clone();
        let stream_cfg_for_start = stream_cfg.clone();
        let started = match tokio::task::spawn_blocking(move || {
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
        .await
        {
            Ok(res) => res,
            Err(err) => {
                let player_for_close = Arc::clone(&player);
                let _ = tokio::task::spawn_blocking(move || player_for_close.close()).await;
                launch_cleanup_guard.cleanup_now().await;
                let msg = format!("启动串流线程异常: {err}");
                emitter.emit_ended(msg.clone(), None);
                return Err(msg);
            }
        };

        let moonlight = match started {
            Ok(session) => session,
            Err(err) => {
                let player_for_close = Arc::clone(&player);
                let _ = tokio::task::spawn_blocking(move || player_for_close.close()).await;
                launch_cleanup_guard.cleanup_now().await;
                let hint = RecoveryHint {
                    signal: "connection_timeout",
                    action: "check_firewall_or_reconnect",
                    message: format!("建立远程串流连接失败: {err}"),
                };
                emitter.emit_recovery_hint(&hint);
                emitter.emit_ended(hint.message.clone(), Some(&hint));
                return Err(hint.message);
            }
        };

        let moonlight_epoch = moonlight.epoch();

        // If the user closed the window or requested stop while `MoonlightSession::start` was
        // handshaking, tear down immediately off the Tokio worker thread to avoid zombie sessions.
        if cancel_token.is_cancelled() || player.is_closed() {
            tracing::info!(
                %attempt_id,
                %session_id,
                moonlight_epoch,
                "Handshake cancelled before stream activation; tearing down MoonlightSession"
            );
            let player_for_close = Arc::clone(&player);
            let _ = tokio::task::spawn_blocking(move || {
                moonlight.stop();
                player_for_close.close();
            })
            .await;
            launch_cleanup_guard.cleanup_now().await;
            emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
            return Err("远程会话在建立完成前已取消".to_string());
        }

        if let Ok(mut guard) = moonlight_slot.write() {
            *guard = Some(Arc::new(moonlight));
        }

        // Background 1 Hz telemetry loop updating the native floating HUD pill with real metrics
        // (QPC RTT, wire rx_mbps from `LiGetRTPVideoStats`, and per-stage decode/queue/render/
        // present EWMA timings) and monitoring first-frame / stream-stall recovery timeouts.
        let player_for_hud = Arc::clone(&player);
        let moonlight_for_hud = Arc::clone(&moonlight_slot);
        let frames_for_hud = Arc::clone(&frame_counter);
        let width_for_hud = Arc::clone(&active_width);
        let height_for_hud = Arc::clone(&active_height);
        let recovery_for_hud = Arc::clone(&recovery_tracker);
        let reconfiguring_for_hud = Arc::clone(&reconfiguring_flag);
        let emitter_for_hud = emitter.clone();
        let telemetry_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            let mut prev_rendered = player_for_hud.rendered_frame_count();
            let mut prev_submitted = frames_for_hud.load(Ordering::Relaxed);
            let mut prev_rx_bytes: Option<(u32, Instant)> = None;
            let mut tick_count: u32 = 0;
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if player_for_hud.is_closed() {
                    break;
                }
                tick_count = tick_count.saturating_add(1);
                let now = Instant::now();
                let current_rendered = player_for_hud.rendered_frame_count();
                let current_submitted = frames_for_hud.load(Ordering::Relaxed);
                let ml_arc = moonlight_for_hud.read().ok().and_then(|g| g.clone());
                let measured_rtt = ml_arc.as_deref().and_then(|s| s.estimated_rtt_ms());
                let rtp_video_stats = ml_arc.as_deref().and_then(|s| s.rtp_video_stats());

                let rx_bitrate_kbps = if let Some(stats) = rtp_video_stats {
                    let rate = if let Some((prev_bytes, prev_at)) = prev_rx_bytes {
                        let dt_ms = now.saturating_duration_since(prev_at).as_millis() as u64;
                        if dt_ms >= 200 {
                            let delta_bytes = stats.byte_count_received.wrapping_sub(prev_bytes) as u64;
                            ((delta_bytes * 8) / dt_ms).min(u32::MAX as u64) as u32
                        } else {
                            0
                        }
                    } else {
                        0
                    };
                    prev_rx_bytes = Some((stats.byte_count_received, now));
                    rate
                } else {
                    prev_rx_bytes = None;
                    0
                };

                let (rtt, fps) = compute_hud_telemetry(
                    measured_rtt,
                    current_rendered,
                    prev_rendered,
                    current_submitted,
                    prev_submitted,
                );
                let submitted_delta = current_submitted.saturating_sub(prev_submitted);
                let rendered_delta = match (current_rendered, prev_rendered) {
                    (Some(c), Some(p)) => Some(c.saturating_sub(p)),
                    _ => None,
                };
                if !reconfiguring_for_hud.load(Ordering::Acquire) {
                    if let Some(hint) =
                        recovery_for_hud.on_telemetry_tick(submitted_delta, rendered_delta)
                    {
                        tracing::warn!(
                            signal = hint.signal,
                            action = hint.action,
                            "Emitting connection_timeout recovery hint from telemetry watchdog"
                        );
                        emitter_for_hud.emit_recovery_hint(&hint);
                    }
                }
                let stage_snapshot = player_for_hud.pipeline_timing_snapshot();
                if tick_count <= 5 || (tick_count % 15) == 0 {
                    tracing::info!(
                        tick = tick_count,
                        rtt_ms = rtt,
                        fps,
                        rx_kbps = rx_bitrate_kbps,
                        decode_ms_tenths = stage_snapshot.map(|s| s.decode_ms_tenths).unwrap_or(0),
                        queue_ms_tenths = stage_snapshot.map(|s| s.queue_ms_tenths).unwrap_or(0),
                        render_ms_tenths = stage_snapshot.map(|s| s.render_ms_tenths).unwrap_or(0),
                        present_ms_tenths = stage_snapshot.map(|s| s.present_ms_tenths).unwrap_or(0),
                        host_proc_ms_tenths = stage_snapshot.map(|s| s.host_proc_ms_tenths).unwrap_or(0),
                        submitted_delta,
                        rendered_delta = ?rendered_delta,
                        total_submitted = current_submitted,
                        total_rendered = ?current_rendered,
                        "Native GPU stream telemetry"
                    );
                }
                prev_rendered = current_rendered;
                prev_submitted = current_submitted;

                let w = width_for_hud.load(Ordering::Relaxed);
                let h = height_for_hud.load(Ordering::Relaxed);
                player_for_hud.update_telemetry_extended(StreamTelemetryMetrics {
                    rtt_ms: rtt,
                    fps,
                    width: w,
                    height: h,
                    rx_bitrate_kbps,
                    ..stage_snapshot.unwrap_or_default()
                });
            }
        });

        let descriptor = NativeSessionDescriptor {
            session_id,
            target_device_id: request.target_device_id.clone(),
            quality: request.quality,
            backend: active_backend(),
            view_only: effective_view_only,
            virtual_display: stream_cfg.virtual_display,
        };

        let candidate_session = ActiveStreamSession {
            descriptor: descriptor.clone(),
            target_spki: verified_target_spki,
            file_upload_granted: effective_file_upload_granted,
            moonlight_epoch,
            player,
            moonlight: moonlight_slot,
            apollo,
            view_only_flag,
            emitter: emitter.clone(),
            owns_host_session,
            launched_virtual_display: launched_virtual_display_flag,
            virtual_display_pref,
            auto_lock_on_disconnect: auto_lock_flag,
            target_os,
            _route: prepared_route,
            telemetry_task,
        };

        // Re-check cancellation AND recorded revocation state under `self.active` lock so a
        // disconnect or revocation racing right between handshake completion and slot insertion
        // can never promote a revoked or cancelled session into `self.active` (C13).
        let aborted_session = {
            if let Ok(mut guard) = self.active.lock() {
                if cancel_token.is_cancelled()
                    || engine.is_session_revoked(session_id)
                    || candidate_session.player.is_closed()
                {
                    cancel_token.cancel();
                    Some(candidate_session)
                } else {
                    *guard = Some(candidate_session);
                    launch_cleanup_guard.disarm();
                    None
                }
            } else {
                Some(candidate_session)
            }
        };

        if let Some(sess) = aborted_session {
            shutdown_active_session(sess, false).await;
            launch_cleanup_guard.cleanup_now().await;
            emitter.emit_ended("远程会话在建立完成前已取消".to_string(), None);
            return Err("远程会话在建立完成前已取消".to_string());
        }

        if let Some(desktop_state) = app_handle.try_state::<crate::DesktopState>() {
            desktop_state
                .business
                .transfers
                .set_active_window_drop_context(
                    session_id,
                    request.target_device_id.clone(),
                    effective_file_upload_granted && !effective_view_only,
                );
        }

        emitter.emit_status(
            "streaming",
            format!("已打开原生 GPU 串流窗口 · {device_name}"),
        );

        Ok(descriptor)
    }

    pub async fn stop_session(&self) {
        if let Ok(guard) = self.pending_attempt.lock() {
            if let Some(ref token) = *guard {
                token.cancel();
            }
        }

        self.stop_active_session_only(Some("已断开远程会话")).await;
    }
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedConsumedGrant {
    pub(crate) session_id: Uuid,
    pub(crate) account_id: String,
    pub(crate) target_device_id: String,
    pub(crate) controller_spki_sha256: String,
    pub(crate) expires_at: DateTime<Utc>,
    pub(crate) proof_signature: String,
    pub(crate) allowed_permissions: SessionPermission,
    /// True when this single-use grant token was consumed by media startup (`streaming.rs`),
    /// signaling `:48191` tool authorization to request a fresh scoped tool-only grant instead of
    /// attempting to double-consume the spent single-use assist token (C12).
    #[allow(dead_code)]
    pub(crate) consumed_by_media: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum GrantFallbackDecision {
    AllowLanFallback,
    Reject(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionAuthGateOutcome {
    Authorized,
    RequiresInteractiveLanPair,
}

struct PreparedSessionRoute {
    session_id: Uuid,
    route: PreparedRoute,
    has_control_signaling: bool,
    verified_grant: Option<VerifiedConsumedGrant>,
    effective_permission: SessionPermission,
}

fn requested_session_permission(request: &SessionRequest) -> SessionPermission {
    let base = request.requested_permissions.unwrap_or_else(|| {
        if request.view_only {
            SessionPermission::view_only()
        } else {
            SessionPermission::control_only()
        }
    });
    if request.view_only {
        base.intersect(&SessionPermission::view_only())
    } else {
        base
    }
}

/// Computes the effective session permission strictly as the intersection of:
/// `requested ∩ grant_allowed (if present) ∩ local_trust_cap (if present)`.
fn compute_effective_session_permission(
    requested: SessionPermission,
    grant_allowed: Option<SessionPermission>,
    local_trust_cap: Option<SessionPermission>,
) -> SessionPermission {
    let mut effective = requested;
    if let Some(grant_perm) = grant_allowed {
        effective = effective.intersect(&grant_perm);
    }
    if let Some(cap) = local_trust_cap {
        effective = effective.intersect(&cap);
    }
    effective
}

/// Computes the stricter effective [`RemoteAuthPolicy`] across controller local policy and
/// remote host policy so `SameAccountRequired` on either side can never be weakened.
fn resolve_effective_auth_policy(
    local: RemoteAuthPolicy,
    target: Option<RemoteAuthPolicy>,
) -> RemoteAuthPolicy {
    match (local, target) {
        (RemoteAuthPolicy::SameAccountRequired, _)
        | (_, Some(RemoteAuthPolicy::SameAccountRequired)) => RemoteAuthPolicy::SameAccountRequired,
        (RemoteAuthPolicy::SameAccountPreferred, _)
        | (_, Some(RemoteAuthPolicy::SameAccountPreferred)) => {
            RemoteAuthPolicy::SameAccountPreferred
        }
        _ => RemoteAuthPolicy::LanLocalTrust,
    }
}

/// Returns `true` ONLY for explicit network/transport connectivity unreachability errors,
/// strictly excluding response parse/decode/JSON/TLS/protocol errors (Important #8).
fn is_explicit_network_unreachable_reason(reason: &str) -> bool {
    let lower = reason.to_ascii_lowercase();
    let is_protocol_or_parse = reason.contains("解析")
        || reason.contains("协议")
        || lower.contains("decode")
        || lower.contains("deserialize")
        || lower.contains("json")
        || lower.contains("invalid")
        || lower.contains("protocol")
        || lower.contains("tls")
        || lower.contains("certificate")
        || lower.contains("handshake")
        || lower.contains("redirect")
        || lower.contains("status")
        || lower.contains("body");
    if is_protocol_or_parse {
        return false;
    }

    lower.contains("connection refused")
        || lower.contains("connect")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("dns")
        || lower.contains("lookup")
        || lower.contains("unreachable")
        || lower.contains("host is down")
        || lower.contains("no route")
        || lower.contains("10061")
        || lower.contains("10060")
        || lower.contains("10051")
        || lower.contains("11001")
        || reason.contains("无法连接")
        || reason.contains("连接超时")
        || reason.contains("连接被拒绝")
        || reason.contains("网络不可达")
}

/// Explicitly distinguishes Control Server network unreachability from server denial /
/// protocol parse error / expiration / policy conflicts.
///
/// Security invariant (P0 + Important #8):
/// - Explicit server rejection (`401`/`403`/`404`/`409`/`410`/any HTTP error), response/JSON
///   protocol parse errors, auth gate errors, unauthenticated errors, and invalid config NEVER
///   fall back to LAN!
/// - Under `RemoteAuthPolicy::SameAccountRequired`, even network unreachability MUST NOT fall
///   back to LAN!
fn classify_session_grant_failure(
    err: &CoreError,
    effective_policy: RemoteAuthPolicy,
) -> GrantFallbackDecision {
    match err {
        CoreError::Network(reason) => {
            if !is_explicit_network_unreachable_reason(reason) {
                return GrantFallbackDecision::Reject(format!(
                    "控制服务器响应解析或协议异常（禁止回退局域网）: {reason}"
                ));
            }
            if effective_policy == RemoteAuthPolicy::SameAccountRequired {
                GrantFallbackDecision::Reject(format!(
                    "当前策略要求同账号强校验，但控制服务器网络不可达（禁止回退局域网直连）: {reason}"
                ))
            } else {
                GrantFallbackDecision::AllowLanFallback
            }
        }
        CoreError::Server { status, message } => GrantFallbackDecision::Reject(format!(
            "控制服务器拒绝建立远程会话（HTTP {status}）: {message}"
        )),
        CoreError::AuthGate(auth_err) => {
            GrantFallbackDecision::Reject(format!("鉴权策略拒绝建立远程会话: {auth_err}"))
        }
        CoreError::Unauthenticated => {
            GrantFallbackDecision::Reject("登录凭据无效或已过期，请重新登录账号".to_string())
        }
        other => GrantFallbackDecision::Reject(format!("控制服务器会话授权失败: {other}")),
    }
}

fn validate_session_grant_locally(
    grant: &SessionGrant,
    expected_target_id: &str,
    expected_client_spki: &str,
    now: DateTime<Utc>,
) -> Result<(), String> {
    if grant.revoked {
        return Err("会话授权已被撤销，拒绝建立远程连接".to_string());
    }
    if now >= grant.expires_at {
        return Err("会话授权令牌已过期，请重新发起连接".to_string());
    }
    if grant.target_device_id != expected_target_id {
        return Err("会话授权目标设备与当前连接目标不一致".to_string());
    }
    if grant.token.trim().is_empty() {
        return Err("控制服务器返回空的会话授权令牌".to_string());
    }
    let expected_spki = expected_client_spki.trim();
    if expected_spki.is_empty() {
        return Err("本机主控证书指纹为空，拒绝建立远程连接".to_string());
    }
    if let Some(ref bound_spki) = grant.controller_spki_sha256 {
        if !bound_spki.trim().eq_ignore_ascii_case(expected_spki) {
            return Err("会话授权绑定的主控证书指纹与本机不匹配".to_string());
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct ServerApiErrorBody {
    error: String,
}

fn is_reqwest_connect_unreachable(err: &reqwest::Error) -> bool {
    err.is_connect() || err.is_timeout()
}

async fn consume_session_grant_http(
    server_url: &str,
    access_token: &str,
    session_id: Uuid,
    grant_token: &str,
    controller_spki_sha256: &str,
) -> Result<ConsumeSessionResponse, CoreError> {
    let base = server_url.trim().trim_end_matches('/');
    let url = format!("{base}/api/v1/sessions/{session_id}/consume");
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|err| CoreError::InvalidConfig(format!("初始化控制服务器 HTTP 客户端失败: {err}")))?;

    let resp = client
        .post(&url)
        .bearer_auth(access_token)
        .json(&ConsumeSessionRequest {
            token: grant_token.to_string(),
            controller_spki_sha256: Some(controller_spki_sha256.to_string()),
        })
        .send()
        .await
        .map_err(|err| {
            if is_reqwest_connect_unreachable(&err) {
                CoreError::Network(format!("无法连接控制服务器核销会话令牌: {err}"))
            } else {
                CoreError::Transport(format!("控制服务器会话核销协议/传输异常: {err}"))
            }
        })?;

    let status = resp.status();
    if status.is_success() {
        return resp
            .json::<ConsumeSessionResponse>()
            .await
            .map_err(|err| CoreError::Server {
                status: status.as_u16(),
                message: format!("控制服务器会话核销响应协议解析失败: {err}"),
            });
    }

    let status_u16 = status.as_u16();
    let message = resp
        .json::<ServerApiErrorBody>()
        .await
        .map(|body| body.error)
        .unwrap_or_else(|_| format!("会话令牌核销被服务端拒绝 (HTTP {status_u16})"));
    Err(CoreError::Server {
        status: status_u16,
        message,
    })
}

struct ConsumedGrantAccountProvider {
    local_account_id: String,
    expected_session_id: Uuid,
    expected_signature: String,
    expected_spki: String,
}

impl AccountDirectoryProvider for ConsumedGrantAccountProvider {
    fn current_account_id<'life0, 'async_trait>(
        &'life0 self,
    ) -> Pin<Box<dyn Future<Output = Option<String>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        let account_id = self.local_account_id.clone();
        Box::pin(async move { Some(account_id) })
    }

    fn verify_assertion<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        assertion: &'life1 AccountTrustAssertion,
        expected_client_spki: &'life2 str,
    ) -> Pin<Box<dyn Future<Output = Result<String, AuthGateError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        let expected_spki = self.expected_spki.clone();
        let expected_sig = self.expected_signature.clone();
        let expected_prefix = format!("consumed:{}:", self.expected_session_id);
        let assertion_spki = assertion.client_spki_sha256.clone();
        let assertion_sig = assertion.signature.clone();
        let assertion_account_id = assertion.account_id.clone();
        let wanted_spki = expected_client_spki.to_string();
        Box::pin(async move {
            if !assertion_spki.eq_ignore_ascii_case(&wanted_spki)
                || !expected_spki.eq_ignore_ascii_case(&wanted_spki)
            {
                return Err(AuthGateError::AccountAssertionInvalid(
                    "client SPKI mismatch".to_string(),
                ));
            }
            if !assertion_sig.starts_with(&expected_prefix) || assertion_sig != expected_sig {
                return Err(AuthGateError::AccountAssertionInvalid(
                    "consumed grant proof mismatch".to_string(),
                ));
            }
            Ok(assertion_account_id)
        })
    }

    fn list_account_devices<'life0, 'async_trait>(
        &'life0 self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<DeviceInfo>, CoreError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(Vec::new()) })
    }
}

async fn evaluate_session_with_auth_gate(
    policy: RemoteAuthPolicy,
    local_account_id: Option<String>,
    client_device_id: &str,
    client_spki: &str,
    target_device_id: &str,
    is_locally_trusted: bool,
    verified_grant: Option<&VerifiedConsumedGrant>,
) -> Result<SessionAuthGateOutcome, String> {
    let (provider, assertion): (
        Option<Arc<dyn AccountDirectoryProvider>>,
        Option<AccountTrustAssertion>,
    ) = match verified_grant {
        Some(grant) => {
            let provider: Arc<dyn AccountDirectoryProvider> =
                Arc::new(ConsumedGrantAccountProvider {
                    local_account_id: local_account_id
                        .clone()
                        .unwrap_or_else(|| grant.account_id.clone()),
                    expected_session_id: grant.session_id,
                    expected_signature: grant.proof_signature.clone(),
                    expected_spki: grant.controller_spki_sha256.clone(),
                });
            let assn = AccountTrustAssertion {
                issuer: "linkpulse-control-server-consumed-grant".to_string(),
                account_id: grant.account_id.clone(),
                account_hash: compute_account_hash(&grant.account_id),
                client_device_id: client_device_id.to_string(),
                client_spki_sha256: grant.controller_spki_sha256.clone(),
                target_device_id: Some(grant.target_device_id.clone()),
                issued_at: Utc::now(),
                expires_at: grant.expires_at,
                signature: grant.proof_signature.clone(),
            };
            (Some(provider), Some(assn))
        }
        None => (None, None),
    };

    let gate = AuthGate::new(policy)
        .with_local_account(local_account_id)
        .with_account_provider(provider);

    match gate
        .evaluate_session(client_spki, is_locally_trusted, assertion.as_ref())
        .await
    {
        Ok(()) => Ok(SessionAuthGateOutcome::Authorized),
        Err(AuthGateError::ControllerNotTrusted)
            if policy != RemoteAuthPolicy::SameAccountRequired =>
        {
            Ok(SessionAuthGateOutcome::RequiresInteractiveLanPair)
        }
        Err(err) => Err(format!(
            "鉴权策略拒绝建立远程会话（{target_device_id}）: {err}"
        )),
    }
}

/// Maps `view_only` boolean onto the least-privilege media engine permission mask
/// (never enabling `server_cmd` or engine-side `file_transfer`).
pub(crate) const fn desired_media_permission(view_only: bool) -> LinkPulsePermission {
    if view_only {
        SessionPermission::view_only().to_media_permission()
    } else {
        SessionPermission::control_only().to_media_permission()
    }
}

/// Persists `desired_view_only` onto the host engine via [`HostControlContract::update_client_permission`]
/// and strictly verifies read-back via [`HostControlContract::verify_client_permission`].
pub(crate) async fn enforce_and_verify_host_client_permission(
    host_control: &dyn HostControlContract,
    client_uuid: &str,
    desired_view_only: bool,
    always_use_virtual_display: bool,
) -> Result<LinkPulsePermission, String> {
    let expected = desired_media_permission(desired_view_only);
    host_control
        .update_client_permission(client_uuid, expected, always_use_virtual_display)
        .await
        .map_err(|err| format!("被控端落盘观看/控制权限失败: {err}"))?;

    let verified = host_control
        .verify_client_permission(client_uuid, expected)
        .await
        .map_err(|err| format!("核验被控端权限生效状态失败: {err}"))?;

    if !verified {
        return Err(
            "被控端引擎权限落盘核验未通过（verify_client_permission 返回 false），已拒绝切换"
                .to_string(),
        );
    }
    Ok(expected)
}

async fn find_local_host_client_uuid_for_target(
    host_control: &dyn HostControlContract,
    target_host_spki: &str,
    client_spki: &str,
) -> Option<(String, bool)> {
    let status = host_control.status().await.ok()?;
    let local_spki = status.host_spki_sha256?;
    if !local_spki.trim().eq_ignore_ascii_case(target_host_spki) {
        return None;
    }
    let clients = host_control.list_clients().await.ok()?;
    clients
        .into_iter()
        .find(|c| {
            c.spki_sha256
                .as_deref()
                .is_some_and(|s| s.trim().eq_ignore_ascii_case(client_spki))
        })
        .map(|c| (c.uuid, c.always_use_virtual_display))
}

fn verify_effective_view_only_from_engine(
    requested_view_only: bool,
    engine_permission_bits: Option<u32>,
    host_support_level: Option<HostSupportLevel>,
) -> Result<(bool, Option<String>), String> {
    if let Some(bits) = engine_permission_bits {
        let actual = LinkPulsePermission::from_apollo_bits(bits);
        if !actual.view {
            return Err("目标主机串流引擎未授予本设备观看权限，已中止连接".to_string());
        }
        if !requested_view_only && !actual.has_any_input() {
            return Ok((
                true,
                Some("被控端引擎当前仅授予观看权限，已强制锁定为仅观看模式".to_string()),
            ));
        }
    }
    if !requested_view_only && host_support_level == Some(HostSupportLevel::ViewOnlyHost) {
        return Ok((
            true,
            Some("被控端当前仅具备观看权限（缺少输入控制授权），已强制锁定为仅观看模式".to_string()),
        ));
    }
    Ok((requested_view_only, None))
}

fn verify_remote_view_only_toggle(
    requested_view_only: bool,
    live_permission_bits: Option<u32>,
    host_support_level: Option<HostSupportLevel>,
) -> Result<String, String> {
    if !requested_view_only {
        if host_support_level == Some(HostSupportLevel::ViewOnlyHost) {
            return Err("被控端当前仅支持仅观看模式（缺少辅助功能/输入控制权限），无法切换至完整控制".to_string());
        }
        // Fail-Closed (Important #9): if remote engine permission bits are missing/unknown,
        // NEVER unlock input control.
        let Some(bits) = live_permission_bits else {
            return Err(
                "被控端未返回有效权限位（远端权限未知），按 Fail-Closed 策略继续保持仅观看锁定"
                    .to_string(),
            );
        };
        let actual = LinkPulsePermission::from_apollo_bits(bits);
        if !actual.view {
            return Err("被控端引擎未授予观看权限，无法恢复控制模式".to_string());
        }
        if !actual.has_any_input() {
            return Err(
                "被控端引擎未向本设备授予键鼠输入权限，无法解除仅观看锁定".to_string(),
            );
        }
        return Ok("已核验被控端引擎权限并恢复控制模式".to_string());
    }

    if let Some(bits) = live_permission_bits {
        let actual = LinkPulsePermission::from_apollo_bits(bits);
        if actual.is_view_only() {
            return Ok("被控端已生效仅观看权限（键鼠输入已锁定）".to_string());
        }
    }
    Ok("已锁定本端输入进入仅观看模式（远端引擎权限可由被控端同步落盘）".to_string())
}

async fn apply_runtime_view_only_toggle(
    requested_view_only: bool,
    host_control: &dyn HostControlContract,
    apollo: &ApolloClient,
    target_host_spki: &str,
    client_spki: &str,
    host_support_level: Option<HostSupportLevel>,
) -> Result<String, String> {
    if let Some((client_uuid, always_vdisp)) =
        find_local_host_client_uuid_for_target(host_control, target_host_spki, client_spki).await
    {
        enforce_and_verify_host_client_permission(
            host_control,
            &client_uuid,
            requested_view_only,
            always_vdisp,
        )
        .await?;
        return Ok(if requested_view_only {
            "被控端引擎已落盘并核验生效：仅观看模式（键鼠输入已锁定）".to_string()
        } else {
            "被控端引擎已落盘并核验生效：完整控制模式".to_string()
        });
    }

    let live_info = apollo
        .server_info_https()
        .await
        .map_err(|err| format!("热切换前核验被控端引擎权限失败: {err}"))?;
    verify_remote_view_only_toggle(requested_view_only, live_info.permission, host_support_level)
}

/// Evaluates effective `file_upload` authorization for GPU window drag-and-drop (C11).
fn compute_effective_file_upload_permission(
    effective_view_only: bool,
    requested_perm: SessionPermission,
    grant_allowed: Option<SessionPermission>,
    local_trust_cap: Option<SessionPermission>,
) -> bool {
    if effective_view_only {
        return false;
    }
    if let Some(cap) = local_trust_cap {
        if !cap.tools.file_upload {
            return false;
        }
    }
    if let Some(grant_perm) = grant_allowed {
        return grant_perm.tools.file_upload;
    }
    requested_perm.tools.file_upload
}

/// Fail-closed gate for native GPU window drag-and-drop file uploads (C11):
/// requires an active connected peer session, non-empty `target_device_id`, non-view-only state,
/// and explicit `file_upload` permission before enqueueing.
pub(crate) fn evaluate_window_drop_permission(
    active_session_matches: bool,
    view_only: bool,
    file_upload_granted: bool,
    target_device_id: &str,
) -> Result<String, String> {
    if !active_session_matches {
        return Err("当前无活跃的远程连接会话，已拒绝拖拽上传文件".to_string());
    }
    let target = target_device_id.trim();
    if target.is_empty() {
        return Err("当前会话缺少有效的目标设备标识，已拒绝拖拽上传文件".to_string());
    }
    if view_only {
        return Err("当前为仅观看模式，已禁止拖拽上传文件".to_string());
    }
    if !file_upload_granted {
        return Err("当前远程会话未授予文件上传权限 (file_upload)，已拒绝拖拽上传文件".to_string());
    }
    Ok(target.to_string())
}

fn build_window_drop_transfer_requests(paths: Vec<PathBuf>) -> Vec<TransferRequest> {
    paths
        .into_iter()
        .filter_map(|path| {
            let local_path = path.to_string_lossy().trim().to_string();
            if local_path.is_empty() {
                return None;
            }
            Some(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::WindowDrop,
                local_path,
                remote_dir: "Downloads".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
        })
        .collect()
}

/// Authoritative single-consumption helper for redeemed remote-assist `SessionGrant`s (C12).
///
/// - If `grant.session_id` was ALREADY verified & consumed through either `streaming.rs` or the
///   `:48191` business bus (`consumed_assist_cache`), reuses that verified unexpired result WITHOUT
///   issuing a duplicate doomed `POST /api/v1/sessions/{id}/consume` request.
/// - Otherwise consumes the grant ONCE with the authenticated redeemer's Bearer credentials
///   (aligned with `linkpulse-server`'s `redeemer_user_id` authorization), enforces the server's
///   authoritative `expires_at`, and records the verified result in `consumed_assist_cache`.
#[allow(clippy::too_many_arguments)]
async fn consume_redeemed_assist_grant_once(
    grant: &SessionGrant,
    target_device_id: &str,
    client_spki: &str,
    authenticated: bool,
    server_url: &str,
    local_account_id: Option<&str>,
    credential_store: &dyn CredentialStore,
    consumed_assist_cache: Option<&Arc<Mutex<HashMap<Uuid, VerifiedConsumedGrant>>>>,
) -> Result<(VerifiedConsumedGrant, bool), String> {
    let now = Utc::now();
    validate_session_grant_locally(grant, target_device_id, client_spki, now)?;
    // C12: Redeemed remote-assist grants MUST be explicitly bound to THIS controller's client
    // certificate SPKI (`ClientIdentity::spki_sha256()`); reject unbound or mismatched grants
    // fail-closed before touching the single-consumption cache or Control Server.
    let bound_spki = grant
        .controller_spki_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            "远程协助会话授权缺少绑定的主控证书指纹，已按 Fail-Closed 拒绝连接".to_string()
        })?;
    if !bound_spki.eq_ignore_ascii_case(client_spki.trim()) {
        return Err(
            "远程协助会话授权绑定的主控证书指纹与本机客户端证书不匹配，已按 Fail-Closed 拒绝连接"
                .to_string(),
        );
    }

    // Check single-consumption cache first so an already-consumed assist grant is NEVER re-consumed.
    let expected_account = normalize_account_scope(local_account_id).unwrap_or_default();
    if let Some(cache) = consumed_assist_cache {
        let cached_opt = {
            let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
            guard.retain(|_, entry| entry.expires_at > now);
            guard.get(&grant.session_id).cloned()
        };
        if let Some(cached) = cached_opt {
            if cached.account_id.trim() != expected_account {
                return Err(
                    "已核销远程协助缓存所属账号与当前登录账号不匹配，已按 Fail-Closed 拒绝"
                        .to_string(),
                );
            }
            if cached.target_device_id != target_device_id
                || !cached
                    .controller_spki_sha256
                    .trim()
                    .eq_ignore_ascii_case(client_spki)
            {
                return Err(
                    "已核销远程协助缓存的目标设备或主控证书指纹不匹配，已按 Fail-Closed 拒绝"
                        .to_string(),
                );
            }
            if now >= cached.expires_at {
                return Err("已核销的远程协助会话授权已过期".to_string());
            }
            let effective_allowed = grant
                .allowed_permissions
                .intersect(&cached.allowed_permissions);
            if !effective_allowed.view {
                return Err("远程协助授权未包含观看权限，已拒绝连接".to_string());
            }
            return Ok((
                VerifiedConsumedGrant {
                    expires_at: cached.expires_at.min(grant.expires_at),
                    allowed_permissions: effective_allowed,
                    ..cached
                },
                authenticated,
            ));
        }
    }

    let (verified, has_signaling) = if authenticated {
        let access_token = credential_store
            .load()
            .map_err(|err| format!("读取账号登录凭据失败: {err}"))?
            .access_token
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| "账号登录凭据缺失，无法核销远程协助会话令牌".to_string())?;

        let consumed = consume_session_grant_http(
            server_url,
            &access_token,
            grant.session_id,
            &grant.token,
            client_spki,
        )
        .await
        .map_err(|err| match classify_session_grant_failure(&err, RemoteAuthPolicy::SameAccountRequired) {
            GrantFallbackDecision::Reject(msg) => msg,
            GrantFallbackDecision::AllowLanFallback => format!("核销远程协助会话令牌失败: {err}"),
        })?;

        if !consumed.valid
            || consumed.session_id != grant.session_id
            || consumed.target_device_id != target_device_id
        {
            return Err("控制服务器远程协助会话令牌核销未通过或目标不匹配".to_string());
        }
        if let Some(ref resp_spki) = consumed.controller_spki_sha256 {
            if !resp_spki.trim().eq_ignore_ascii_case(client_spki) {
                return Err("远程协助核销响应绑定的主控证书指纹与本机不匹配".to_string());
            }
        }

        // Honor authoritative server-returned `consumed.expires_at` (never extending grant expiry).
        let effective_expires_at = match consumed.expires_at {
            Some(server_exp) => server_exp.min(grant.expires_at),
            None => grant.expires_at,
        };
        if Utc::now() >= effective_expires_at {
            return Err("控制服务器返回的远程协助会话授权已过期".to_string());
        }

        let grant_allowed = grant
            .allowed_permissions
            .intersect(&consumed.allowed_permissions);
        if !grant_allowed.view {
            return Err("远程协助授权未包含观看权限，已拒绝连接".to_string());
        }

        (
            VerifiedConsumedGrant {
                session_id: grant.session_id,
                account_id: expected_account.clone(),
                target_device_id: grant.target_device_id.clone(),
                controller_spki_sha256: client_spki.to_string(),
                expires_at: effective_expires_at,
                proof_signature: format!("consumed:{}:{}", grant.session_id, client_spki),
                allowed_permissions: grant_allowed,
                consumed_by_media: true,
            },
            true,
        )
    } else {
        // Pure offline/local assist redemption: directly honor the validated assist grant.
        if !grant.allowed_permissions.view {
            return Err("远程协助授权未包含观看权限，已拒绝连接".to_string());
        }
        (
            VerifiedConsumedGrant {
                session_id: grant.session_id,
                account_id: expected_account.clone(),
                target_device_id: grant.target_device_id.clone(),
                controller_spki_sha256: client_spki.to_string(),
                expires_at: grant.expires_at,
                proof_signature: format!("consumed:{}:{}", grant.session_id, client_spki),
                allowed_permissions: grant.allowed_permissions,
                consumed_by_media: true,
            },
            false,
        )
    };

    if let Some(cache) = consumed_assist_cache {
        let mut guard = cache.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, entry| entry.expires_at > now);
        guard.insert(verified.session_id, verified.clone());
    }

    Ok((verified, has_signaling))
}

#[allow(clippy::too_many_arguments)]
async fn prepare_session_route(
    request: &SessionRequest,
    engine: &Arc<LinkPulseEngine>,
    credential_store: &dyn CredentialStore,
    route_selector: &UnifiedRouteSelector,
    target_device: Option<&DeviceInfo>,
    trusted_host: Option<&TrustedHostRecord>,
    device_name: &str,
    local_device_id: &str,
    client_spki: &str,
    effective_policy: RemoteAuthPolicy,
    http_port: u16,
    https_port: u16,
    lan_ctrl_port: u16,
    expected_host_spki: Option<String>,
    pre_redeemed_grant: Option<SessionGrant>,
    consumed_assist_cache: Option<&Arc<Mutex<HashMap<Uuid, VerifiedConsumedGrant>>>>,
) -> Result<PreparedSessionRoute, String> {
    let mut candidates: Vec<ConnectionCandidate> = Vec::new();
    let mut session_id = Uuid::new_v4();
    let mut has_control_signaling = false;
    let mut verified_grant: Option<VerifiedConsumedGrant> = None;

    let auth_state = engine.auth_state();
    let local_account_id = auth_state.user.as_ref().map(|u| u.user_id.clone());

    if let Some(grant) = pre_redeemed_grant {
        // C12: Consume the exact redeemed remote-assist `SessionGrant` through ONE authoritative
        // single-consumption path (caching the verified result so it is never double-consumed).
        let (verified, signaling_ok) = consume_redeemed_assist_grant_once(
            &grant,
            &request.target_device_id,
            client_spki,
            auth_state.authenticated,
            &engine.server_url(),
            local_account_id.as_deref(),
            credential_store,
            consumed_assist_cache,
        )
        .await?;

        session_id = verified.session_id;
        has_control_signaling = signaling_ok;
        candidates.extend(grant.candidates.clone());
        verified_grant = Some(verified);
    } else if auth_state.authenticated {
        match engine.request_session_grant(request).await {
            Ok((grant, _resolved)) => {
                validate_session_grant_locally(
                    &grant,
                    &request.target_device_id,
                    client_spki,
                    Utc::now(),
                )?;

                let access_token = credential_store
                    .load()
                    .map_err(|err| format!("读取账号登录凭据失败: {err}"))?
                    .access_token
                    .filter(|t| !t.trim().is_empty())
                    .ok_or_else(|| "账号登录凭据缺失，无法核销会话令牌".to_string())?;

                match consume_session_grant_http(
                    &engine.server_url(),
                    &access_token,
                    grant.session_id,
                    &grant.token,
                    client_spki,
                )
                .await
                {
                    Ok(consumed) => {
                        if !consumed.valid
                            || consumed.session_id != grant.session_id
                            || consumed.target_device_id != request.target_device_id
                        {
                            return Err("控制服务器会话令牌核销未通过或目标不匹配".to_string());
                        }
                        if let Some(ref resp_spki) = consumed.controller_spki_sha256 {
                            if !resp_spki.trim().eq_ignore_ascii_case(client_spki) {
                                return Err(
                                    "会话核销响应绑定的主控证书指纹与本机不匹配".to_string()
                                );
                            }
                        }

                        let effective_expires_at = match consumed.expires_at {
                            Some(server_exp) => server_exp.min(grant.expires_at),
                            None => grant.expires_at,
                        };
                        if Utc::now() >= effective_expires_at {
                            return Err("控制服务器核销的会话授权已过期，已拒绝连接".to_string());
                        }

                        let grant_allowed = grant
                            .allowed_permissions
                            .intersect(&consumed.allowed_permissions);
                        if !grant_allowed.view {
                            return Err(
                                "控制服务器核销的会话授权未包含观看权限，已拒绝连接".to_string()
                            );
                        }

                        session_id = grant.session_id;
                        has_control_signaling = true;
                        candidates.extend(grant.candidates.clone());
                        verified_grant = Some(VerifiedConsumedGrant {
                            session_id: grant.session_id,
                            account_id: local_account_id.clone().unwrap_or_default(),
                            target_device_id: grant.target_device_id.clone(),
                            controller_spki_sha256: client_spki.to_string(),
                            expires_at: effective_expires_at,
                            proof_signature: format!("consumed:{}:{}", grant.session_id, client_spki),
                            allowed_permissions: grant_allowed,
                            consumed_by_media: true,
                        });
                    }
                    Err(consume_err) => {
                        match classify_session_grant_failure(&consume_err, effective_policy) {
                            GrantFallbackDecision::AllowLanFallback => {
                                tracing::warn!(
                                    target_device = %request.target_device_id,
                                    error = %consume_err,
                                    "Control Server unreachable during /sessions/{{id}}/consume; falling back to AuthGate-checked LAN route"
                                );
                            }
                            GrantFallbackDecision::Reject(msg) => {
                                return Err(msg);
                            }
                        }
                    }
                }
            }
            Err(err) => match classify_session_grant_failure(&err, effective_policy) {
                GrantFallbackDecision::AllowLanFallback => {
                    tracing::warn!(
                        target_device = %request.target_device_id,
                        error = %err,
                        "Control Server unreachable during session grant; falling back to AuthGate-checked LAN route"
                    );
                }
                GrantFallbackDecision::Reject(msg) => {
                    return Err(msg);
                }
            },
        }
    }

    // Enforce AuthGate::evaluate_session() unconditionally before dialing any route.
    let _auth_outcome = evaluate_session_with_auth_gate(
        effective_policy,
        local_account_id,
        local_device_id,
        client_spki,
        &request.target_device_id,
        expected_host_spki.is_some(),
        verified_grant.as_ref(),
    )
    .await?;

    if let Some(dev) = target_device {
        for cand in &dev.candidates {
            if !candidates.iter().any(|existing| existing.addr == cand.addr) {
                candidates.push(cand.clone());
            }
        }
    }

    if let Some(trusted) = trusted_host {
        if let Some(ref addr) = trusted.last_known_addr {
            let formatted = if addr.contains(':') {
                addr.clone()
            } else {
                format!("{addr}:{http_port}")
            };
            if !candidates.iter().any(|existing| existing.addr == formatted) {
                let host_part = addr.split(':').next().unwrap_or(addr);
                let is_p2p = host_part
                    .parse::<Ipv4Addr>()
                    .is_ok_and(|ip| classify_ipv4_addr(ip) == EndpointKind::P2pVirtual);
                candidates.push(ConnectionCandidate {
                    candidate_type: if is_p2p {
                        CandidateType::P2pVirtual
                    } else {
                        CandidateType::LanIpv4
                    },
                    addr: formatted,
                    priority: if is_p2p { 70 } else { 95 },
                });
            }
        }
    }

    let mut route_req = RouteRequest::new(request.target_device_id.clone(), candidates);
    route_req.stream_http_port = http_port;
    route_req.stream_https_port = https_port;
    route_req.lan_ctrl_port = lan_ctrl_port;
    route_req.expected_host_spki = expected_host_spki;

    let prepared = route_selector
        .prepare_route(&route_req)
        .await
        .map_err(|err| format!("无法为 {device_name} 准备可用连接路由: {err}"))?;

    let effective_permission = compute_effective_session_permission(
        requested_session_permission(request),
        verified_grant.as_ref().map(|g| g.allowed_permissions),
        None,
    );

    Ok(PreparedSessionRoute {
        session_id,
        route: prepared,
        has_control_signaling,
        verified_grant,
        effective_permission,
    })
}

fn is_valid_spki_pin(raw: &str) -> bool {
    let trimmed = raw.trim().to_ascii_lowercase();
    let Some(hex_part) = trimmed.strip_prefix("spki-") else {
        return false;
    };
    hex_part.len() == 64 && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
}

fn local_device_os() -> DeviceOs {
    #[cfg(target_os = "windows")]
    {
        DeviceOs::Windows
    }
    #[cfg(target_os = "macos")]
    {
        DeviceOs::Macos
    }
    #[cfg(target_os = "ios")]
    {
        DeviceOs::Ios
    }
    #[cfg(target_os = "android")]
    {
        DeviceOs::Android
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "ios",
        target_os = "android"
    )))]
    {
        DeviceOs::Windows
    }
}

fn is_connection_refused_error(err_str: &str) -> bool {
    let lower = err_str.to_ascii_lowercase();
    lower.contains("connectionrefused")
        || lower.contains("connection refused")
        || lower.contains("10061")
        || lower.contains("os error 61")
        || lower.contains("os error 111")
        || err_str.contains("拒绝")
}

fn classify_stream_info_unreachable_hint(
    device_name: &str,
    host_ip: &str,
    lan_ctrl_port: u16,
    stream_http_port: u16,
    target_is_windows: bool,
    live_banner: Option<&linkpulse_proto::LanHostBanner>,
    err_str: &str,
) -> RecoveryHint {
    if let Some(banner) = live_banner {
        if !banner.allow_remote {
            return RecoveryHint {
                signal: "host_disabled",
                action: "enable_host_remote_control",
                message: format!(
                    "目标主机 {device_name}（{host_ip}）已关闭「允许本机被远程」，请在对方「设置」中开启后重试。（原始错误: {err_str}）"
                ),
            };
        }
        if banner.engine_running == Some(false) {
            return RecoveryHint {
                signal: "engine_exited",
                action: "check_host_engine_or_reconnect",
                message: format!(
                    "目标主机 {device_name}（{host_ip}）控制口 :{lan_ctrl_port} 可达，但对方内置串流引擎当前未运行（可能已异常退出或尚未启动）。请在目标主机「设置」中重新检测被控状态，或重新开启「允许本机被远程」后重试。（原始错误: {err_str}）"
                ),
            };
        }
        if is_connection_refused_error(err_str) {
            return RecoveryHint {
                signal: "engine_exited",
                action: "check_host_engine_or_reconnect",
                message: format!(
                    "目标主机 {device_name}（{host_ip}）控制口 :{lan_ctrl_port} 可达，但串流引擎端口 :{stream_http_port} 被拒绝连接（目标机器的内置串流引擎尚未安装或未启动；若对方是在源码 dev 模式运行，请先部署本机串流引擎二进制，并在对方「设置」里查看本机被控状态/权限）。（原始错误: {err_str}）"
                ),
            };
        }
        let fw_hint = if target_is_windows {
            "Windows 防火墙在「公用网络」下拦截了内置串流引擎端口 48189/48184。请在被控 Windows 上将当前网络改为「专用网络」，或以管理员 PowerShell 放行 TCP 48184,48189,48210 与 UDP 48198-48200,48210 后重试"
        } else {
            "目标主机防火墙可能拦截了串流端口 48189/48184，请检查对方系统防火墙设置后重试"
        };
        return RecoveryHint {
            signal: "connection_timeout",
            action: "check_firewall_or_reconnect",
            message: format!(
                "目标主机 {device_name}（{host_ip}）控制口 :{lan_ctrl_port} 可达，但串流口 :{stream_http_port} 连接超时（{fw_hint}）。（原始错误: {err_str}）"
            ),
        };
    }

    RecoveryHint {
        signal: "connection_timeout",
        action: "retry_or_wake_device",
        message: format!(
            "无法连接目标主机的远程串流服务 ({host_ip}:{stream_http_port}): {err_str}"
        ),
    }
}

async fn fetch_server_info_tracking_mtls(
    apollo: &ApolloClient,
) -> Result<(ServerInfo, bool), StreamError> {
    if apollo.pinned_server_spki().is_some() {
        match apollo.server_info_https().await {
            Ok(info) => return Ok((info, true)),
            Err(
                err @ (StreamError::CertificatePinMismatch { .. }
                | StreamError::Crypto(_)
                | StreamError::InvalidArgument(_)
                | StreamError::Identity(_)),
            ) => return Err(err),
            Err(https_err) => {
                tracing::debug!(
                    host = %apollo.host(),
                    https_port = apollo.https_port(),
                    error = %https_err,
                    "HTTPS /serverinfo unavailable; falling back to HTTP /serverinfo (unverified)"
                );
            }
        }
    }

    let info = apollo.server_info_http().await?;
    Ok((info, false))
}

fn should_persist_verified_host_trust(
    already_trusted: bool,
    paired_this_session: bool,
    mtls_https_verified: bool,
    server_pair_status: bool,
) -> bool {
    !already_trusted && (paired_this_session || (mtls_https_verified && server_pair_status))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HostLaunchPlan {
    LaunchOrResume,
    CancelAndLaunch,
}

fn decide_host_session_launch(
    view_only: bool,
    current_game: u32,
    target_app_id: i32,
    previous_virtual_display: Option<bool>,
    request_virtual_display: bool,
    host_virtual_display_capable: Option<bool>,
) -> HostLaunchPlan {
    if view_only || current_game == 0 {
        return HostLaunchPlan::LaunchOrResume;
    }

    let app_mismatch = target_app_id <= 0 || current_game != (target_app_id as u32);
    let effective_vd_requested =
        request_virtual_display && host_virtual_display_capable != Some(false);
    let requires_virtual_display_switch = match previous_virtual_display {
        Some(prev_vd) => prev_vd != effective_vd_requested,
        None => effective_vd_requested,
    };

    if app_mismatch || requires_virtual_display_switch {
        HostLaunchPlan::CancelAndLaunch
    } else {
        HostLaunchPlan::LaunchOrResume
    }
}

fn clamp_even_dimension(value: u32, min_val: u32, max_val: u32) -> u32 {
    let clamped = value.clamp(min_val, max_val);
    let even = clamped & !1;
    even.max(min_val + (min_val & 1))
}

fn sanitize_stream_video_params(
    stream_cfg: &mut StreamConfig,
    request_width: u32,
    request_height: u32,
    request_fps: u32,
    target_max_fps: Option<u32>,
) {
    if request_width > 0 && request_height > 0 {
        stream_cfg.width = request_width;
        stream_cfg.height = request_height;
    }
    if request_fps > 0 {
        stream_cfg.fps = request_fps;
    }

    stream_cfg.width =
        clamp_even_dimension(stream_cfg.width, MIN_STREAM_DIMENSION, MAX_STREAM_WIDTH);
    stream_cfg.height =
        clamp_even_dimension(stream_cfg.height, MIN_STREAM_DIMENSION, MAX_STREAM_HEIGHT);

    let mut effective_fps = stream_cfg.fps.clamp(MIN_STREAM_FPS, MAX_STREAM_FPS);
    if let Some(max_fps) = target_max_fps.filter(|&fps| fps > 0) {
        effective_fps = effective_fps.min(max_fps.clamp(MIN_STREAM_FPS, MAX_STREAM_FPS));
    }
    stream_cfg.fps = effective_fps;
}

fn take_active_session_if_matching<T>(
    active: &Mutex<Option<T>>,
    expected_session_id: Uuid,
    session_id_of: impl Fn(&T) -> Uuid,
) -> Option<T> {
    let mut guard = active.lock().ok()?;
    let matches = guard
        .as_ref()
        .is_some_and(|sess| session_id_of(sess) == expected_session_id);
    if matches {
        guard.take()
    } else {
        None
    }
}

/// Resolves the verified `:48184` media HTTPS SPKI pin for split-cert desktop hosts (`:48191`
/// bus cert vs `:48184` media cert), single-cert hosts, and legacy pre-v3 trust records:
/// 1. Explicit persisted `stored_media_spki` (`TrustedHostRecord.media_spki_sha256`),
/// 2. Authenticated `authenticated_banner_media_spki` (ONLY from SPKI-pinned TLS 1.3 `:48191` banner),
/// 3. Fallback to `trusted_bus_spki` (single-cert hosts or legacy records where `spki_sha256` was media SPKI).
fn resolve_expected_media_spki_for_host(
    stored_media_spki: Option<&str>,
    trusted_bus_spki: Option<&str>,
    authenticated_banner_media_spki: Option<&str>,
) -> Result<Option<String>, String> {
    if let Some(stored) = stored_media_spki
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !is_valid_spki_pin(stored) {
            return Err("本地信任库中记录的媒体通道证书指纹格式无效，已中止连接".to_string());
        }
        return Ok(Some(stored.to_ascii_lowercase()));
    }
    if let Some(raw_banner_media) = authenticated_banner_media_spki
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !is_valid_spki_pin(raw_banner_media) {
            return Err("目标主机媒体通道证书指纹格式无效，已中止连接".to_string());
        }
        return Ok(Some(raw_banner_media.to_ascii_lowercase()));
    }
    Ok(trusted_bus_spki
        .map(str::trim)
        .filter(|s| is_valid_spki_pin(s))
        .map(|s| s.to_ascii_lowercase()))
}

struct LanSasExchangeResult {
    bus_spki_sha256: String,
    expected_media_spki_sha256: String,
    otp: OtpEnvelopePayload,
}

struct LanInteractivePairOutcome {
    pairing: linkpulse_stream::PairingResult,
    bus_spki_sha256: String,
}

#[allow(clippy::too_many_arguments)]
async fn execute_lan_interactive_sas_exchange<F>(
    identity: &Arc<ClientIdentity>,
    local_host: &linkpulse_proto::LocalHostState,
    effective_view_only: bool,
    device_name: &str,
    host_ip: &str,
    lan_ctrl_port: u16,
    mut on_status: F,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<LanSasExchangeResult, String>
where
    F: FnMut(&str, String),
{
    let client_spki = identity
        .spki_sha256()
        .map_err(|err| format!("计算本机证书指纹失败: {err}"))?;
    let pair_request_id = Uuid::new_v4();
    let client_nonce = Uuid::new_v4().simple().to_string();
    let requested_permission = if effective_view_only {
        PermissionPreset::ViewOnly
    } else {
        PermissionPreset::FullControl
    };

    let req = LanPairRequest {
        request_id: pair_request_id,
        client_device_id: local_host.device_id.clone(),
        client_name: local_host.device_name.clone(),
        client_os: local_device_os(),
        client_spki_sha256: client_spki.clone(),
        client_cert_pem: identity.cert_pem().to_string(),
        client_nonce: client_nonce.clone(),
        requested_permission,
        account_assertion: None,
    };

    let (pair_resp, tls_bus_spki) = match run_cancellable(
        cancel_rx,
        request_lan_pair_tls_sas(host_ip, lan_ctrl_port, &req),
    )
    .await
    {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => {
            return Err(format!(
                "尚未与 {device_name} 完成局域网信任配对（发起互动配对失败：{err}），请点击「添加设备」通过扫码或 6 位信任码完成配对"
            ));
        }
        Err(()) => return Err("远程会话在建立完成前已取消".to_string()),
    };

    let expected_sas = compute_sas_code(
        &client_spki,
        &tls_bus_spki,
        &client_nonce,
        &pair_resp.host_nonce,
    );
    if expected_sas != pair_resp.sas_code {
        return Err("局域网安全核验码（SAS）校验不匹配，已中止配对以防中间人攻击".to_string());
    }

    let envelope = if pair_resp.status == LanPairStatus::Approved {
        on_status(
            "pairing",
            format!("正在与 {device_name} 自动建立信任并连接…"),
        );
        pair_resp
            .otp_envelope
            .ok_or_else(|| "目标主机已批准配对但未返回凭据信封".to_string())?
    } else {
        on_status(
            "pairing",
            format!(
                "请在 {device_name} 确认连接请求（安全码 {}，等待对方点同意…）",
                pair_resp.sas_code
            ),
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            if *cancel_rx.borrow() {
                return Err("远程会话在建立完成前已取消".to_string());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "等待 {device_name} 确认配对超时，请重试或点击「添加设备」使用 6 位信任码"
                ));
            }
            if run_cancellable(cancel_rx, tokio::time::sleep(Duration::from_millis(600)))
                .await
                .is_err()
            {
                return Err("远程会话在建立完成前已取消".to_string());
            }
            let status = match run_cancellable(
                cancel_rx,
                poll_lan_pair_status_pinned(host_ip, lan_ctrl_port, &tls_bus_spki, pair_resp.request_id),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(err)) => return Err(format!("轮询局域网配对状态失败: {err}")),
                Err(()) => return Err("远程会话在建立完成前已取消".to_string()),
            };
            match status.status {
                LanPairStatus::Pending => continue,
                LanPairStatus::Approved => {
                    break status
                        .otp_envelope
                        .ok_or_else(|| "目标主机已批准配对但未返回凭据信封".to_string())?;
                }
                LanPairStatus::Rejected => {
                    return Err(status
                        .message
                        .unwrap_or_else(|| format!("{device_name} 拒绝了本次配对请求")));
                }
                LanPairStatus::Expired => {
                    return Err(status
                        .message
                        .unwrap_or_else(|| "局域网配对请求已过期，请重试".to_string()));
                }
            }
        }
    };

    let ctx = sas_envelope_context(
        pair_resp.request_id,
        &client_nonce,
        &pair_resp.host_nonce,
        &tls_bus_spki,
    );
    let otp = RsaOaepOtpCipher::new(Arc::clone(identity))
        .open(&envelope, &client_spki, &ctx)
        .map_err(|err| format!("解密局域网配对凭据失败: {err}"))?;

    if otp.fallback_pin_only || otp.passphrase.trim().is_empty() || otp.pin.trim().is_empty() {
        return Err(
            "目标主机当前未开启一次性 OTP 配对支持，请点击「添加设备」通过 6 位信任码配对"
                .to_string(),
        );
    }

    // Fetch authenticated banner over the SAS-verified TLS 1.3 `:48191` pin to resolve the
    // host's `:48184` media engine SPKI (`capabilities.media_spki_sha256`) for split-cert hosts.
    let pinned_banner = match run_cancellable(
        cancel_rx,
        tokio::time::timeout(
            Duration::from_secs(3),
            fetch_lan_host_banner_pinned(host_ip, lan_ctrl_port, &tls_bus_spki),
        ),
    )
    .await
    {
        Ok(Ok(Ok(banner))) => Some(banner),
        Ok(_) => None,
        Err(()) => return Err("远程会话在建立完成前已取消".to_string()),
    };

    let expected_media_spki_sha256 = resolve_expected_media_spki_for_host(
        None,
        Some(&tls_bus_spki),
        pinned_banner
            .as_ref()
            .and_then(|b| b.capabilities.media_spki_sha256.as_deref()),
    )?
    .unwrap_or_else(|| tls_bus_spki.clone());

    Ok(LanSasExchangeResult {
        bus_spki_sha256: tls_bus_spki,
        expected_media_spki_sha256,
        otp,
    })
}

#[allow(clippy::too_many_arguments)]
async fn run_lan_interactive_sas_pairing(
    apollo: &ApolloClient,
    identity: &Arc<ClientIdentity>,
    local_host: &linkpulse_proto::LocalHostState,
    effective_view_only: bool,
    device_name: &str,
    host_ip: &str,
    prepared_route: &PreparedRoute,
    emitter: &SessionEventEmitter,
    cancel_rx: &mut watch::Receiver<bool>,
) -> Result<LanInteractivePairOutcome, String> {
    let exchange = execute_lan_interactive_sas_exchange(
        identity,
        local_host,
        effective_view_only,
        device_name,
        host_ip,
        prepared_route.lan_ctrl_port,
        |stage, msg| emitter.emit_status(stage, msg),
        cancel_rx,
    )
    .await?;

    let expected_prefix = is_valid_spki_pin(&exchange.expected_media_spki_sha256)
        .then_some(exchange.expected_media_spki_sha256.as_str());

    match run_cancellable(
        cancel_rx,
        apollo.pair_with_otp(&exchange.otp.pin, &exchange.otp.passphrase, expected_prefix),
    )
    .await
    {
        Ok(Ok(pairing)) => Ok(LanInteractivePairOutcome {
            pairing,
            bus_spki_sha256: exchange.bus_spki_sha256,
        }),
        Ok(Err(err)) => Err(format!("完成局域网 mTLS 证书配对失败: {err}")),
        Err(()) => Err("远程会话在建立完成前已取消".to_string()),
    }
}

fn should_forward_input(view_only: &AtomicBool) -> bool {
    !view_only.load(Ordering::Acquire)
}

/// Determines whether disconnecting should invoke `/cancel` on the host.
///
/// - Non-owning sessions (`owns_host_session == false`, i.e. started view-only) NEVER cancel
///   the host session, regardless of runtime `ToggleViewOnly` or virtual-display state.
/// - Owning physical-display sessions preserve the host session so reconnects hit `/resume`.
/// - Owning isolated virtual-display sessions or dirty config transitions cancel cleanly so
///   the host restores its physical display / picks up the new virtual-display setting.
fn should_cancel_host_on_disconnect(
    owns_host_session: bool,
    launched_virtual_display: bool,
    config_dirty: bool,
) -> bool {
    if !owns_host_session {
        return false;
    }
    launched_virtual_display || config_dirty
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostDisplayCaps {
    max_width: u32,
    max_height: u32,
    max_fps: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EffectiveStreamParams {
    width: u32,
    height: u32,
    fps: u32,
    bitrate_kbps: u32,
}

fn parse_resolution_label(raw: &str) -> Option<(u32, u32)> {
    let normalized = raw.trim().replace('×', "x").replace('X', "x");
    let (w_str, h_str) = normalized.split_once('x')?;
    let w = w_str.trim().parse::<u32>().ok()?;
    let h = h_str.trim().parse::<u32>().ok()?;
    if w >= 2 && h >= 2 {
        Some((w, h))
    } else {
        None
    }
}

fn extract_host_display_caps(
    host_caps: Option<&HostCapabilities>,
    device_caps: Option<&DeviceCapabilities>,
) -> Option<HostDisplayCaps> {
    if let Some(caps) = host_caps {
        if matches!(
            caps.support_level,
            HostSupportLevel::FullHost | HostSupportLevel::ViewOnlyHost
        ) && caps.max_width >= 2
            && caps.max_height >= 2
            && caps.max_fps > 0
        {
            return Some(HostDisplayCaps {
                max_width: caps.max_width,
                max_height: caps.max_height,
                max_fps: caps.max_fps,
            });
        }
    }
    if let Some(dev_caps) = device_caps {
        let (max_width, max_height) = parse_resolution_label(&dev_caps.max_resolution).unwrap_or((0, 0));
        if (max_width >= 2 && max_height >= 2) || dev_caps.max_fps > 0 {
            return Some(HostDisplayCaps {
                max_width,
                max_height,
                max_fps: dev_caps.max_fps,
            });
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn resolve_effective_stream_params(
    preset_width: u32,
    preset_height: u32,
    preset_fps: u32,
    preset_cap_bitrate_kbps: u32,
    req_width: u32,
    req_height: u32,
    req_fps: u32,
    chroma_444: bool,
    host_caps: Option<HostDisplayCaps>,
    local_max_fps: Option<u32>,
) -> EffectiveStreamParams {
    let mut width = if req_width > 0 && req_height > 0 {
        req_width
    } else {
        preset_width
    };
    let mut height = if req_width > 0 && req_height > 0 {
        req_height
    } else {
        preset_height
    };
    let mut fps = if req_fps > 0 { req_fps } else { preset_fps };

    if let Some(caps) = host_caps {
        if caps.max_width >= 2
            && caps.max_height >= 2
            && (width > caps.max_width || height > caps.max_height)
        {
            let scale_w = caps.max_width as f64 / width as f64;
            let scale_h = caps.max_height as f64 / height as f64;
            let scale = scale_w.min(scale_h);
            width = ((width as f64 * scale).round() as u32).clamp(2, caps.max_width);
            height = ((height as f64 * scale).round() as u32).clamp(2, caps.max_height);
        }
        if caps.max_fps > 0 {
            fps = fps.min(caps.max_fps).max(1);
        }
    }
    if let Some(local_fps) = local_max_fps.filter(|&v| v >= MIN_STREAM_FPS) {
        fps = fps.min(local_fps);
    }

    // Video encoders require even dimensions for 4:2:0 subsampling and safe bounds.
    width = clamp_even_dimension(width, MIN_STREAM_DIMENSION, MAX_STREAM_WIDTH);
    height = clamp_even_dimension(height, MIN_STREAM_DIMENSION, MAX_STREAM_HEIGHT);
    fps = fps.clamp(MIN_STREAM_FPS, MAX_STREAM_FPS);

    let recommended = recommended_bitrate_kbps(width, height, fps, chroma_444);
    let bitrate_kbps = recommended.min(preset_cap_bitrate_kbps.max(1_000)).max(1_000);

    EffectiveStreamParams {
        width,
        height,
        fps,
        bitrate_kbps,
    }
}

fn is_host_virtual_display_supported(
    server_vd_capable: Option<bool>,
    server_vd_driver_ready: Option<bool>,
    host_caps: Option<&HostCapabilities>,
    device_caps: Option<&DeviceCapabilities>,
) -> bool {
    if server_vd_capable == Some(false) || server_vd_driver_ready == Some(false) {
        return false;
    }
    if server_vd_capable == Some(true) && server_vd_driver_ready.unwrap_or(true) {
        return true;
    }
    if let Some(caps) = host_caps {
        if matches!(
            caps.support_level,
            HostSupportLevel::FullHost | HostSupportLevel::ViewOnlyHost
        ) {
            return matches!(
                caps.virtual_display,
                VirtualDisplayCapability::Ready | VirtualDisplayCapability::ExperimentalOptIn
            );
        }
    }
    device_caps.is_some_and(|d| d.virtual_display)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LocalDecoderCapabilities {
    hevc: bool,
    av1: bool,
}

fn detect_local_decoder_capabilities() -> LocalDecoderCapabilities {
    let probed = local_video_decoder_capabilities();
    #[cfg(target_os = "windows")]
    if !probed.ffmpeg_available {
        tracing::warn!(
            "FFmpeg D3D11VA DLLs unavailable on Windows; forcing H.264 for Media Foundation MFT"
        );
    }
    LocalDecoderCapabilities {
        hevc: probed.hevc_8bit,
        av1: probed.av1_8bit,
    }
}

fn compute_hud_telemetry(
    measured_rtt_ms: Option<u32>,
    current_rendered: Option<u64>,
    prev_rendered: Option<u64>,
    current_submitted: u64,
    prev_submitted: u64,
) -> (u32, u32) {
    // 0 indicates unmeasured RTT so the native HUD renders `--ms` rather than a fabricated 1ms.
    let rtt = measured_rtt_ms.unwrap_or(0);
    let fps = match current_rendered {
        Some(rendered) => prev_rendered
            .map(|prev| rendered.saturating_sub(prev))
            .unwrap_or(0) as u32,
        None => current_submitted.saturating_sub(prev_submitted) as u32,
    };
    (rtt, fps)
}

fn negotiate_stream_codec(
    server_codec_mode_support: i32,
    max_luma_pixels_hevc: Option<u32>,
    width: u32,
    height: u32,
    advertised_codecs: Option<&[VideoCodec]>,
) -> VideoCodec {
    negotiate_stream_codec_with_caps(
        server_codec_mode_support,
        max_luma_pixels_hevc,
        width,
        height,
        advertised_codecs,
        detect_local_decoder_capabilities(),
    )
}

fn negotiate_stream_codec_with_caps(
    server_codec_mode_support: i32,
    max_luma_pixels_hevc: Option<u32>,
    width: u32,
    height: u32,
    advertised_codecs: Option<&[VideoCodec]>,
    local_caps: LocalDecoderCapabilities,
) -> VideoCodec {
    if !local_caps.hevc && !local_caps.av1 {
        return VideoCodec::H264;
    }

    let frame_pixels = (width as u64).saturating_mul(height as u64);
    let hevc_luma_ok = match max_luma_pixels_hevc {
        Some(0) => false,
        Some(limit) if frame_pixels > 0 => frame_pixels <= limit as u64,
        _ => true,
    };

    if server_codec_mode_support != 0 {
        let server_has_av1 =
            (server_codec_mode_support & (SCM_AV1_MAIN8 | SCM_AV1_MAIN10)) != 0;
        let server_has_hevc =
            hevc_luma_ok && (server_codec_mode_support & (SCM_HEVC | SCM_HEVC_MAIN10)) != 0;

        if local_caps.av1 && server_has_av1 {
            return VideoCodec::Av1;
        }
        if local_caps.hevc && server_has_hevc {
            return VideoCodec::Hevc;
        }
        return VideoCodec::H264;
    }

    if let Some(codecs) = advertised_codecs {
        if local_caps.av1 && codecs.contains(&VideoCodec::Av1) {
            return VideoCodec::Av1;
        }
        if local_caps.hevc && hevc_luma_ok && codecs.contains(&VideoCodec::Hevc) {
            return VideoCodec::Hevc;
        }
        if codecs.contains(&VideoCodec::H264) {
            return VideoCodec::H264;
        }
    }

    if local_caps.hevc && hevc_luma_ok {
        VideoCodec::Hevc
    } else {
        VideoCodec::H264
    }
}

fn video_submit_error_action(err: &NativePlayerError) -> (i32, bool) {
    match err {
        NativePlayerError::NeedIdr => (DR_NEED_IDR, false),
        NativePlayerError::VideoDecodeFailed(_) => (DR_NEED_IDR, true),
        NativePlayerError::Closed => (DR_OK, false),
        _ => (DR_OK, true),
    }
}

fn connection_status_notice(
    prev_status: i32,
    new_status: i32,
) -> Option<(&'static str, &'static str)> {
    match new_status {
        CONN_STATUS_POOR if prev_status != CONN_STATUS_POOR => Some((
            "network_poor",
            "当前网络波动较大，画面可能出现卡顿，建议切换「流畅」画质",
        )),
        CONN_STATUS_OKAY if prev_status == CONN_STATUS_POOR => {
            Some(("network_okay", "网络连接已恢复稳定"))
        }
        _ => None,
    }
}

fn send_ctrl_alt_del_sequence(session: &MoonlightSession) -> Result<(), linkpulse_stream::StreamError> {
    let ctrl_alt = MODIFIER_CTRL | MODIFIER_ALT;
    session.send_keyboard_vk(VK_CONTROL, true, MODIFIER_CTRL)?;
    session.send_keyboard_vk(VK_MENU, true, ctrl_alt)?;
    session.send_keyboard_vk(VK_DELETE, true, ctrl_alt | MODIFIER_EXTENDED)?;
    session.send_keyboard_vk(VK_DELETE, false, ctrl_alt | MODIFIER_EXTENDED)?;
    session.send_keyboard_vk(VK_MENU, false, MODIFIER_CTRL)?;
    session.send_keyboard_vk(VK_CONTROL, false, 0)?;
    Ok(())
}

/// Injects the target OS screen-lock shortcut over the active Moonlight input channel
/// (`Win + L` on Windows, `Ctrl + Cmd + Q` on macOS) when `自动锁屏` is enabled.
fn send_host_lock_screen_sequence(
    session: &MoonlightSession,
    target_os: Option<DeviceOs>,
) -> Result<(), linkpulse_stream::StreamError> {
    if target_os == Some(DeviceOs::Macos) {
        let ctrl_meta = MODIFIER_CTRL | MODIFIER_META;
        session.send_keyboard_vk(VK_LCONTROL, true, MODIFIER_CTRL)?;
        session.send_keyboard_vk(VK_LWIN, true, ctrl_meta)?;
        session.send_keyboard_vk(VK_Q, true, ctrl_meta)?;
        session.send_keyboard_vk(VK_Q, false, ctrl_meta)?;
        session.send_keyboard_vk(VK_LWIN, false, MODIFIER_CTRL)?;
        session.send_keyboard_vk(VK_LCONTROL, false, 0)?;
    } else {
        session.send_keyboard_vk(VK_LWIN, true, MODIFIER_META)?;
        session.send_keyboard_vk(VK_L, true, MODIFIER_META)?;
        session.send_keyboard_vk(VK_L, false, MODIFIER_META)?;
        session.send_keyboard_vk(VK_LWIN, false, 0)?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct LiveStreamSettings {
    width: u32,
    height: u32,
    fps: u32,
    bitrate_kbps: u32,
    controller_width: u32,
    controller_height: u32,
    host_native_width: u32,
    host_native_height: u32,
    resolution_mode: ResolutionMode,
    custom_width: u32,
    custom_height: u32,
    virtual_display: bool,
    virtual_display_supported: bool,
    quality_mode: StreamQualityMode,
    custom_bitrate_enabled: bool,
    custom_bitrate_kbps: u32,
    codec: NativeVideoCodec,
    codec_preference: CodecPreference,
    color_mode: ColorMode,
    privacy_mode: PrivacyScreenMode,
    privacy_forced_virtual_display: bool,
    host_muted: bool,
    auto_lock_on_disconnect: bool,
    reconfiguring: bool,
}

impl LiveStreamSettings {
    fn to_native_stream_state(&self) -> NativeStreamState {
        NativeStreamState {
            width: self.width,
            height: self.height,
            fps: self.fps,
            bitrate_kbps: self.bitrate_kbps,
            controller_width: self.controller_width,
            controller_height: self.controller_height,
            host_native_width: self.host_native_width,
            host_native_height: self.host_native_height,
            resolution_mode: self.resolution_mode,
            virtual_display: self.virtual_display,
            virtual_display_supported: self.virtual_display_supported,
            quality_mode: self.quality_mode,
            custom_bitrate_enabled: self.custom_bitrate_enabled,
            custom_bitrate_kbps: self.custom_bitrate_kbps,
            codec: self.codec,
            codec_preference: self.codec_preference,
            color_mode: self.color_mode,
            privacy_mode: self.privacy_mode,
            host_muted: self.host_muted,
            auto_lock_on_disconnect: self.auto_lock_on_disconnect,
            reconfiguring: self.reconfiguring,
        }
    }
}

struct ReconfigureContext {
    session_id: Uuid,
    target_device_id: String,
    app_id: i32,
    host_ip: String,
    is_remote: bool,
    mtu_packet_size: u32,
    host_virtual_display_supported: bool,
    host_display_caps: Option<HostDisplayCaps>,
    server_info: ServerInfo,
    advertised_codecs: Option<Vec<VideoCodec>>,
    apollo: ApolloClient,
    player_slot: Arc<OnceLock<Weak<NativePlayerWindow>>>,
    moonlight_slot: Arc<RwLock<Option<Arc<MoonlightSession>>>>,
    active_superseded_slot: Arc<Mutex<Arc<AtomicBool>>>,
    active_width: Arc<AtomicU32>,
    active_height: Arc<AtomicU32>,
    frame_counter: Arc<AtomicU64>,
    audio_enabled: Arc<AtomicBool>,
    virtual_display_pref: Arc<AtomicBool>,
    launched_virtual_display: Arc<AtomicBool>,
    last_launched_virtual_display: Arc<Mutex<HashMap<String, bool>>>,
    active: Arc<Mutex<Option<ActiveStreamSession>>>,
    recovery: Arc<RecoverySignalTracker>,
    emitter: SessionEventEmitter,
    settings: Arc<Mutex<LiveStreamSettings>>,
    /// Authoritative last successfully committed stream settings used for transactional rollback.
    last_committed: Mutex<LiveStreamSettings>,
    reconfig_lock: tokio::sync::Mutex<()>,
    reconfig_seq: AtomicU64,
    reconfiguring_flag: Arc<AtomicBool>,
}

fn quality_mode_label(mode: StreamQualityMode) -> &'static str {
    match mode {
        StreamQualityMode::Auto => "自动",
        StreamQualityMode::Smooth => "省流",
        StreamQualityMode::Hd => "高清",
        StreamQualityMode::UltraHd => "超清",
        StreamQualityMode::Bluray => "蓝光",
        StreamQualityMode::Original => "原画",
    }
}

fn validate_codec_preference_supported(
    pref: CodecPreference,
    server_codec_mode_support: i32,
    advertised_codecs: Option<&[VideoCodec]>,
) -> Result<(), String> {
    let local_caps = detect_local_decoder_capabilities();
    match pref {
        CodecPreference::Auto | CodecPreference::H264 => Ok(()),
        CodecPreference::Hevc => {
            if !local_caps.hevc {
                return Err("当前主控端硬件解码器暂不支持 H.265 (HEVC)".to_string());
            }
            if server_codec_mode_support != 0
                && (server_codec_mode_support & (SCM_HEVC | SCM_HEVC_MAIN10)) == 0
            {
                return Err("当前被控端暂不支持 H.265 (HEVC) 编码".to_string());
            }
            if server_codec_mode_support == 0 {
                if let Some(list) = advertised_codecs {
                    if !list.is_empty() && !list.contains(&VideoCodec::Hevc) {
                        return Err("当前被控端暂不支持 H.265 (HEVC) 编码".to_string());
                    }
                }
            }
            Ok(())
        }
        CodecPreference::Av1 => {
            if !local_caps.av1 {
                return Err("当前主控端硬件解码器暂不支持 AV1（需支持 AV1 硬件解码的显卡/芯片）".to_string());
            }
            if server_codec_mode_support != 0
                && (server_codec_mode_support & (SCM_AV1_MAIN8 | SCM_AV1_MAIN10)) == 0
            {
                return Err("当前被控端显卡暂不支持 AV1 编码".to_string());
            }
            if server_codec_mode_support == 0 {
                if let Some(list) = advertised_codecs {
                    if !list.is_empty() && !list.contains(&VideoCodec::Av1) {
                        return Err("当前被控端显卡暂不支持 AV1 编码".to_string());
                    }
                }
            }
            Ok(())
        }
    }
}

fn validate_color_mode_supported(
    color_mode: ColorMode,
    server_codec_mode_support: i32,
) -> Result<(), String> {
    let local_caps = local_video_decoder_capabilities();
    match color_mode {
        ColorMode::Standard420 => Ok(()),
        ColorMode::TrueColor444 => {
            if !local_caps.supports_color_mode(ColorMode::TrueColor444) {
                return Err("当前主控端渲染管线暂不支持真彩 (4:4:4) 色彩模式".to_string());
            }
            if server_codec_mode_support != 0 {
                let mask_444 = SCM_H264_HIGH8_444
                    | SCM_HEVC_REXT8_444
                    | SCM_HEVC_REXT10_444
                    | SCM_AV1_HIGH8_444
                    | SCM_AV1_HIGH10_444;
                if (server_codec_mode_support & mask_444) == 0 {
                    return Err("当前被控端显卡暂不支持真彩 (4:4:4) 编码模式".to_string());
                }
            }
            Ok(())
        }
        ColorMode::Hdr10 => {
            if !local_caps.supports_color_mode(ColorMode::Hdr10) {
                return Err("当前主控端硬件解码器暂不支持 HDR 10-bit 模式".to_string());
            }
            if server_codec_mode_support != 0 {
                let mask_10bit = SCM_HEVC_MAIN10 | SCM_AV1_MAIN10;
                if (server_codec_mode_support & mask_10bit) == 0 {
                    return Err("当前被控端显卡暂不支持 HDR 10-bit 模式".to_string());
                }
            }
            Ok(())
        }
    }
}

/// Builds a validated `StreamConfig` from a `LiveStreamSettings` snapshot, intersecting with
/// BOTH local GPU decoder capabilities AND remote host display caps (clamping width, height, FPS).
fn build_reconfigure_stream_config(
    ctx: &ReconfigureContext,
    snapshot: &LiveStreamSettings,
) -> Result<(StreamConfig, u32, u32, u32, u32, VideoCodec, bool), String> {
    validate_codec_preference_supported(
        snapshot.codec_preference,
        ctx.server_info.server_codec_mode_support,
        ctx.advertised_codecs.as_deref(),
    )?;
    validate_color_mode_supported(
        snapshot.color_mode,
        ctx.server_info.server_codec_mode_support,
    )?;

    let (mut req_w, mut req_h) = match snapshot.resolution_mode {
        ResolutionMode::FollowController => {
            (snapshot.controller_width, snapshot.controller_height)
        }
        ResolutionMode::FollowHost => (snapshot.host_native_width, snapshot.host_native_height),
        ResolutionMode::Custom => (snapshot.custom_width, snapshot.custom_height),
    };
    let mut req_fps = snapshot.fps;
    if !snapshot.virtual_display {
        if let Some(caps) = ctx.host_display_caps {
            if snapshot.resolution_mode == ResolutionMode::FollowController
                && caps.max_width >= MIN_STREAM_DIMENSION
                && caps.max_height >= MIN_STREAM_DIMENSION
                && (req_w > caps.max_width || req_h > caps.max_height)
            {
                let scale = (caps.max_width as f64 / req_w as f64)
                    .min(caps.max_height as f64 / req_h as f64);
                req_w = ((req_w as f64 * scale).round() as u32).clamp(2, caps.max_width);
                req_h = ((req_h as f64 * scale).round() as u32).clamp(2, caps.max_height);
            }
            if caps.max_fps >= MIN_STREAM_FPS {
                req_fps = req_fps.min(caps.max_fps);
            }
        }
    }
    let width = clamp_even_dimension(req_w, MIN_STREAM_DIMENSION, MAX_STREAM_WIDTH);
    let height = clamp_even_dimension(req_h, MIN_STREAM_DIMENSION, MAX_STREAM_HEIGHT);
    let fps = req_fps.clamp(MIN_STREAM_FPS, MAX_STREAM_FPS);
    let local_caps = local_video_decoder_capabilities();
    let chroma_444 = snapshot.color_mode == ColorMode::TrueColor444
        && local_caps.supports_color_mode(ColorMode::TrueColor444);
    let hdr = snapshot.color_mode == ColorMode::Hdr10
        && local_caps.supports_color_mode(ColorMode::Hdr10);
    let bitrate_kbps = if snapshot.custom_bitrate_enabled {
        snapshot
            .custom_bitrate_kbps
            .clamp(MIN_CUSTOM_BITRATE_KBPS, MAX_CUSTOM_BITRATE_KBPS)
    } else if let Some(preset_kbps) = snapshot.quality_mode.preset_bitrate_kbps() {
        if chroma_444 {
            preset_kbps.saturating_mul(2).min(MAX_CUSTOM_BITRATE_KBPS)
        } else {
            preset_kbps
        }
    } else {
        recommended_bitrate_kbps(width, height, fps, chroma_444)
            .clamp(MIN_CUSTOM_BITRATE_KBPS, MAX_CUSTOM_BITRATE_KBPS)
    };

    let negotiated_codec = match snapshot.codec_preference {
        CodecPreference::Auto => negotiate_stream_codec(
            ctx.server_info.server_codec_mode_support,
            ctx.server_info.max_luma_pixels_hevc,
            width,
            height,
            ctx.advertised_codecs.as_deref(),
        ),
        CodecPreference::H264 => VideoCodec::H264,
        CodecPreference::Hevc => VideoCodec::Hevc,
        CodecPreference::Av1 => VideoCodec::Av1,
    };
    let effective_virtual_display =
        snapshot.virtual_display && ctx.host_virtual_display_supported;

    let mut cfg =
        StreamConfig::from_preset(ctx.host_ip.clone(), linkpulse_proto::QualityPreset::Balanced)
            .with_remote_route(ctx.is_remote, Some(ctx.mtu_packet_size));
    cfg.width = width;
    cfg.height = height;
    cfg.fps = fps;
    cfg.bitrate_kbps = bitrate_kbps;
    cfg.codec = negotiated_codec;
    cfg.chroma_444 = chroma_444;
    cfg.hdr = hdr;
    cfg.virtual_display = effective_virtual_display;
    cfg.audio_enabled = ctx.audio_enabled.load(Ordering::Acquire);
    cfg.local_audio_play_mode = !snapshot.host_muted;

    Ok((
        cfg,
        width,
        height,
        fps,
        bitrate_kbps,
        negotiated_codec,
        effective_virtual_display,
    ))
}

async fn launch_and_start_reconfigured_session(
    ctx: &ReconfigureContext,
    player: &Arc<NativePlayerWindow>,
    cfg: &StreamConfig,
    new_superseded: Arc<AtomicBool>,
) -> Result<MoonlightSession, String> {
    let (rikey, rikey_id) =
        PairingCrypto::generate_rikey_and_id().map_err(|err| format!("重新生成会话密钥失败: {err}"))?;
    let launch = ctx
        .apollo
        .launch(ctx.app_id, cfg, &rikey, rikey_id)
        .await
        .map_err(|err| format!("切换串流参数失败: {err}"))?;

    if player.is_closed() {
        let _ = ctx.apollo.cancel_session().await;
        return Err("窗口已关闭".to_string());
    }

    let video_sink: Arc<dyn VideoFrameSink> = Arc::new(NativeVideoBridge {
        player: Arc::clone(player),
        frame_counter: Arc::clone(&ctx.frame_counter),
        width: Arc::clone(&ctx.active_width),
        height: Arc::clone(&ctx.active_height),
        recovery: Arc::clone(&ctx.recovery),
        emitter: ctx.emitter.clone(),
    });
    let audio_sink: Arc<dyn AudioSampleSink> = Arc::new(NativeAudioBridge {
        player: Arc::clone(player),
        audio_enabled: Arc::clone(&ctx.audio_enabled),
    });
    let listener: Arc<dyn ConnectionEventListener> = Arc::new(NativeConnectionBridge {
        session_id: ctx.session_id,
        target_device_id: ctx.target_device_id.clone(),
        emitter: ctx.emitter.clone(),
        recovery: Arc::clone(&ctx.recovery),
        active: Arc::clone(&ctx.active),
        last_conn_status: AtomicI32::new(CONN_STATUS_OKAY),
        superseded: new_superseded,
    });

    let server_info_owned = ctx.server_info.clone();
    let rtsp_url = launch.session_url.clone();
    let cfg_for_start = cfg.clone();
    let started = tokio::task::spawn_blocking(move || {
        MoonlightSession::start(
            &server_info_owned,
            Some(&rtsp_url),
            &cfg_for_start,
            rikey,
            rikey_id,
            video_sink,
            Some(audio_sink),
            Some(listener),
        )
    })
    .await
    .map_err(|err| format!("重建串流线程异常: {err}"))?;

    started.map_err(|err| format!("重建串流连接失败: {err}"))
}

fn sync_live_state_to_player(ctx: &ReconfigureContext) {
    let snapshot = ctx
        .settings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .to_native_stream_state();
    if let Some(player) = ctx.player_slot.get().and_then(Weak::upgrade) {
        player.sync_stream_state(snapshot);
    }
}

fn trigger_live_reconfigure(ctx: Arc<ReconfigureContext>, reason: String) {
    let seq = ctx.reconfig_seq.fetch_add(1, Ordering::AcqRel) + 1;
    ctx.reconfiguring_flag.store(true, Ordering::Release);
    {
        let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
        st.reconfiguring = true;
    }
    sync_live_state_to_player(&ctx);
    tauri::async_runtime::spawn(async move {
        reconfigure_active_stream(ctx, seq, reason).await;
    });
}

async fn reconfigure_active_stream(ctx: Arc<ReconfigureContext>, seq: u64, reason: String) {
    let _guard = ctx.reconfig_lock.lock().await;
    if ctx.reconfig_seq.load(Ordering::Acquire) != seq {
        return;
    }
    let Some(player) = ctx.player_slot.get().and_then(Weak::upgrade) else {
        ctx.reconfiguring_flag.store(false, Ordering::Release);
        return;
    };
    if player.is_closed() {
        ctx.reconfiguring_flag.store(false, Ordering::Release);
        return;
    }

    let snapshot = ctx
        .settings
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let prev_committed = ctx
        .last_committed
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    // 0. Pre-validate new configuration strictly BEFORE stopping the active session so invalid
    //    requests (e.g. unsupported 4:4:4 or codec) never interrupt live streaming!
    let (new_cfg, width, height, fps, bitrate_kbps, negotiated_codec, effective_virtual_display) =
        match build_reconfigure_stream_config(&ctx, &snapshot) {
            Ok(built) => built,
            Err(err) => {
                {
                    let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                    *st = prev_committed;
                    st.reconfiguring = false;
                }
                ctx.reconfiguring_flag.store(false, Ordering::Release);
                sync_live_state_to_player(&ctx);
                ctx.emitter.emit_status("notice", err);
                return;
            }
        };

    tracing::info!(
        session_id = %ctx.session_id,
        width,
        height,
        fps,
        bitrate_kbps,
        codec = ?negotiated_codec,
        chroma_444 = new_cfg.chroma_444,
        hdr = new_cfg.hdr,
        virtual_display = effective_virtual_display,
        host_muted = snapshot.host_muted,
        reason = %reason,
        "Reconfiguring active native stream in place"
    );

    // 1. Mark previous MoonlightSession's ConnectionEventListener as superseded BEFORE stopping it
    //    so its `connection_terminated` callback NEVER closes the open NativePlayerWindow!
    let new_superseded = Arc::new(AtomicBool::new(false));
    {
        let mut slot = ctx
            .active_superseded_slot
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        slot.store(true, Ordering::Release);
        *slot = Arc::clone(&new_superseded);
    }

    let prev_ml = ctx.moonlight_slot.write().ok().and_then(|mut g| g.take());
    if let Some(old_session) = prev_ml {
        let _ = tokio::task::spawn_blocking(move || old_session.stop()).await;
    }

    if player.is_closed() {
        ctx.reconfiguring_flag.store(false, Ordering::Release);
        return;
    }

    // 2. Cancel current Apollo session and launch the updated configuration cleanly.
    let _ = ctx.apollo.cancel_session().await;
    tokio::time::sleep(Duration::from_millis(250)).await;

    let new_ml = match launch_and_start_reconfigured_session(
        &ctx,
        &player,
        &new_cfg,
        Arc::clone(&new_superseded),
    )
    .await
    {
        Ok(ml) => ml,
        Err(primary_err) => {
            if player.is_closed() {
                ctx.reconfiguring_flag.store(false, Ordering::Release);
                return;
            }
            tracing::warn!(
                session_id = %ctx.session_id,
                error = %primary_err,
                "Live reconfigure failed; attempting one-shot transactional rollback to previous stream settings"
            );
            let _ = ctx.apollo.cancel_session().await;
            tokio::time::sleep(Duration::from_millis(200)).await;

            let rollback_res = match build_reconfigure_stream_config(&ctx, &prev_committed) {
                Ok((prev_cfg, pw, ph, pfps, pbr, pcodec, pvd)) => {
                    let rb_superseded = Arc::new(AtomicBool::new(false));
                    {
                        let mut slot = ctx
                            .active_superseded_slot
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        slot.store(true, Ordering::Release);
                        *slot = Arc::clone(&rb_superseded);
                    }
                    launch_and_start_reconfigured_session(&ctx, &player, &prev_cfg, rb_superseded)
                        .await
                        .map(|ml| (ml, pw, ph, pfps, pbr, pcodec, pvd))
                }
                Err(e) => Err(e),
            };

            match rollback_res {
                Ok((rb_ml, pw, ph, pfps, pbr, pcodec, pvd)) => {
                    if player.is_closed() {
                        let _ = tokio::task::spawn_blocking(move || rb_ml.stop()).await;
                        let _ = ctx.apollo.cancel_session().await;
                        ctx.reconfiguring_flag.store(false, Ordering::Release);
                        return;
                    }
                    if let Ok(mut guard) = ctx.moonlight_slot.write() {
                        *guard = Some(Arc::new(rb_ml));
                    }
                    ctx.active_width.store(pw, Ordering::Relaxed);
                    ctx.active_height.store(ph, Ordering::Relaxed);
                    ctx.virtual_display_pref.store(pvd, Ordering::Release);
                    ctx.launched_virtual_display.store(pvd, Ordering::Release);
                    let native_codec =
                        NativeVideoCodec::from_proto_codec(pcodec).unwrap_or(NativeVideoCodec::H264);
                    {
                        let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
                        *st = prev_committed;
                        st.width = pw;
                        st.height = ph;
                        st.fps = pfps;
                        st.bitrate_kbps = pbr;
                        st.codec = native_codec;
                        st.virtual_display = pvd;
                        st.reconfiguring = false;
                    }
                    ctx.reconfiguring_flag.store(false, Ordering::Release);
                    sync_live_state_to_player(&ctx);
                    ctx.emitter.emit_status(
                        "notice",
                        format!("{primary_err}，已自动恢复原画质配置"),
                    );
                }
                Err(rb_err) => {
                    tracing::error!(
                        session_id = %ctx.session_id,
                        primary_error = %primary_err,
                        rollback_error = %rb_err,
                        "Transactional rollback also failed; closing native player cleanly to prevent zombie window"
                    );
                    ctx.reconfiguring_flag.store(false, Ordering::Release);
                    let taken = take_active_session_if_matching(
                        &ctx.active,
                        ctx.session_id,
                        |s| s.descriptor.session_id,
                    );
                    if let Some(sess) = taken {
                        shutdown_active_session(sess, false).await;
                    } else {
                        player.close();
                    }
                    ctx.emitter.emit_ended(
                        format!("切换串流参数失败且恢复失败：{primary_err}"),
                        None,
                    );
                }
            }
            return;
        }
    };

    if player.is_closed() {
        let _ = tokio::task::spawn_blocking(move || new_ml.stop()).await;
        let _ = ctx.apollo.cancel_session().await;
        ctx.reconfiguring_flag.store(false, Ordering::Release);
        return;
    }

    if let Ok(mut guard) = ctx.moonlight_slot.write() {
        *guard = Some(Arc::new(new_ml));
    }
    ctx.active_width.store(width, Ordering::Relaxed);
    ctx.active_height.store(height, Ordering::Relaxed);
    ctx.virtual_display_pref
        .store(effective_virtual_display, Ordering::Release);
    ctx.launched_virtual_display
        .store(effective_virtual_display, Ordering::Release);
    if let Ok(mut map) = ctx.last_launched_virtual_display.lock() {
        map.insert(ctx.target_device_id.clone(), effective_virtual_display);
    }
    if let Ok(mut guard) = ctx.active.lock() {
        if let Some(sess) = guard.as_mut() {
            if sess.descriptor.session_id == ctx.session_id {
                sess.descriptor.virtual_display = effective_virtual_display;
            }
        }
    }

    let native_codec =
        NativeVideoCodec::from_proto_codec(negotiated_codec).unwrap_or(NativeVideoCodec::H264);
    let committed_snapshot = {
        let mut st = ctx.settings.lock().unwrap_or_else(|e| e.into_inner());
        st.width = width;
        st.height = height;
        st.fps = fps;
        st.bitrate_kbps = bitrate_kbps;
        st.codec = native_codec;
        st.virtual_display = effective_virtual_display;
        st.reconfiguring = false;
        st.clone()
    };
    if let Ok(mut lc) = ctx.last_committed.lock() {
        *lc = committed_snapshot;
    }
    ctx.reconfiguring_flag.store(false, Ordering::Release);
    sync_live_state_to_player(&ctx);

    let mbps = bitrate_kbps / 1000;
    let disp_tag = if effective_virtual_display {
        "虚拟屏"
    } else {
        "物理屏"
    };
    ctx.emitter.emit_status(
        "streaming",
        format!("{reason}（{width}×{height} @ {fps} FPS · {mbps} Mbps · {disp_tag}）"),
    );
}

struct NativeVideoBridge {
    player: Arc<NativePlayerWindow>,
    frame_counter: Arc<AtomicU64>,
    width: Arc<AtomicU32>,
    height: Arc<AtomicU32>,
    recovery: Arc<RecoverySignalTracker>,
    emitter: SessionEventEmitter,
}

impl NativeVideoBridge {
    fn decode_codec(video_format: i32) -> Option<NativeVideoCodec> {
        if (video_format & VIDEO_FORMAT_MASK_AV1) != 0 {
            Some(NativeVideoCodec::Av1)
        } else if (video_format & VIDEO_FORMAT_MASK_H265) != 0 {
            Some(NativeVideoCodec::Hevc)
        } else if (video_format & VIDEO_FORMAT_MASK_H264) != 0 {
            Some(NativeVideoCodec::H264)
        } else {
            None
        }
    }

    fn handle_submit_result(
        &self,
        codec: NativeVideoCodec,
        frame_type: VideoFrameType,
        payload_len: usize,
        result: Result<(), NativePlayerError>,
    ) -> i32 {
        let prev = self.frame_counter.load(Ordering::Relaxed);
        match result {
            Ok(()) => {
                self.recovery.on_decode_success();
                let n = self.frame_counter.fetch_add(1, Ordering::Relaxed) + 1;
                if n <= 3 {
                    tracing::info!(
                        frame = n,
                        ?codec,
                        is_idr = frame_type.is_idr(),
                        bytes = payload_len,
                        "Submitted video frame to native GPU decoder"
                    );
                }
                DR_OK
            }
            Err(err) => {
                let (dr_code, should_warn) = video_submit_error_action(&err);
                if matches!(err, NativePlayerError::VideoDecodeFailed(_)) {
                    if let Some(hint) = self.recovery.on_decode_failure() {
                        tracing::warn!(
                            signal = hint.signal,
                            action = hint.action,
                            "Emitting consecutive decode failure recovery hint"
                        );
                        self.emitter.emit_recovery_hint(&hint);
                    }
                }
                if matches!(err, NativePlayerError::NeedIdr) {
                    if prev == 0 {
                        tracing::info!(
                            ?codec,
                            is_idr = frame_type.is_idr(),
                            bytes = payload_len,
                            "Decoder requested IDR keyframe"
                        );
                    }
                } else if should_warn {
                    static ERR_COUNT: AtomicU64 = AtomicU64::new(0);
                    let c = ERR_COUNT.fetch_add(1, Ordering::Relaxed);
                    if c < 10 || (c % 60) == 0 {
                        tracing::warn!(
                            ?codec,
                            is_idr = frame_type.is_idr(),
                            bytes = payload_len,
                            dr_code,
                            error = %err,
                            "Native GPU video frame submit failed; requesting IDR recovery when applicable"
                        );
                    }
                }
                dr_code
            }
        }
    }
}

impl VideoFrameSink for NativeVideoBridge {
    /// Desktop native hardware decoders pull frames via `CAPABILITY_PULL_RENDERER` on a dedicated
    /// Rust `VideoDecodeThread`, completely decoupling UDP receive/FEC from GPU decode (`#14` Phase 3).
    fn delivery_mode(&self) -> VideoDeliveryMode {
        VideoDeliveryMode::PullDecode
    }

    fn setup(&self, info: VideoSetupInfo) -> i32 {
        tracing::info!(
            video_format = format_args!("0x{:x}", info.video_format),
            width = info.width,
            height = info.height,
            redraw_rate = info.redraw_rate,
            "Moonlight video decoder setup"
        );
        self.width.store(info.width, Ordering::Relaxed);
        self.height.store(info.height, Ordering::Relaxed);
        0
    }

    fn submit_decode_unit(
        &self,
        video_format: i32,
        frame_type: VideoFrameType,
        payload: &[u8],
        pts_us: u64,
    ) -> i32 {
        let Some(codec) = Self::decode_codec(video_format) else {
            tracing::warn!(
                video_format = format_args!("0x{:x}", video_format),
                "Unrecognized Moonlight video_format"
            );
            return DR_OK;
        };
        let result = self
            .player
            .submit_video_annex_b(codec, frame_type.is_idr(), payload, pts_us);
        self.handle_submit_result(codec, frame_type, payload.len(), result)
    }

    fn submit_decode_unit_padded(
        &self,
        video_format: i32,
        frame_type: VideoFrameType,
        unit: &PaddedAccessUnit,
        meta: VideoDecodeUnitMeta,
    ) -> i32 {
        let Some(codec) = Self::decode_codec(video_format) else {
            tracing::warn!(
                video_format = format_args!("0x{:x}", video_format),
                "Unrecognized Moonlight video_format"
            );
            return DR_OK;
        };
        let timing = VideoFrameTimingMeta {
            pts_us: meta.presentation_time_us,
            receive_time_us: meta.receive_time_us,
            enqueue_time_us: meta.enqueue_time_us,
            host_processing_latency_100us: meta.host_processing_latency_100us,
            trusted_depacketizer: meta.trusted_depacketizer,
        };
        let result = unsafe {
            self.player.submit_video_padded_annex_b(
                codec,
                frame_type.is_idr(),
                unit.as_slice(),
                Some(unit.padded_ptr()),
                timing,
            )
        };
        self.handle_submit_result(codec, frame_type, unit.valid_len(), result)
    }
}

struct NativeAudioBridge {
    player: Arc<NativePlayerWindow>,
    audio_enabled: Arc<AtomicBool>,
}

impl AudioSampleSink for NativeAudioBridge {
    fn setup(&self, config: linkpulse_stream::OpusAudioConfig) -> i32 {
        tracing::info!(
            sample_rate = config.sample_rate,
            channels = config.channel_count,
            streams = config.streams,
            coupled_streams = config.coupled_streams,
            samples_per_frame = config.samples_per_frame,
            "Moonlight Opus audio renderer setup"
        );
        0
    }

    fn submit_opus_packet(&self, payload: &[u8]) {
        if !self.audio_enabled.load(Ordering::Relaxed) {
            return;
        }
        // Forward empty slices (`&[]`) verbatim so the native player executes Opus PLC
        // packet-loss concealment rather than dropping the loss signal.
        static AUDIO_ERRS: AtomicU64 = AtomicU64::new(0);
        if let Err(err) = self.player.submit_opus_packet(payload) {
            let c = AUDIO_ERRS.fetch_add(1, Ordering::Relaxed);
            if c < 10 || (c % 200) == 0 {
                let toc = payload
                    .first()
                    .map(|b| format!("0x{b:02x}"))
                    .unwrap_or_else(|| "plc".to_string());
                tracing::warn!(
                    bytes = payload.len(),
                    %toc,
                    error = %err,
                    "Native Opus audio packet playback failed"
                );
            }
        }
    }
}

struct NativeConnectionBridge {
    session_id: Uuid,
    target_device_id: String,
    emitter: SessionEventEmitter,
    recovery: Arc<RecoverySignalTracker>,
    active: Arc<Mutex<Option<ActiveStreamSession>>>,
    last_conn_status: AtomicI32,
    superseded: Arc<AtomicBool>,
}

impl ConnectionEventListener for NativeConnectionBridge {
    fn stage_failed(&self, _stage: i32, stage_name: &str, error_code: i32) {
        if self.superseded.load(Ordering::Acquire) {
            return;
        }
        tracing::warn!(
            session_id = %self.session_id,
            stage_name,
            error_code,
            "Moonlight connection stage failed"
        );
        let hint = self.recovery.on_stage_failed(stage_name, error_code);
        self.emitter.emit_recovery_hint(&hint);
    }

    fn connection_status_update(&self, status: i32) {
        if self.superseded.load(Ordering::Acquire) {
            return;
        }
        let prev = self.last_conn_status.swap(status, Ordering::AcqRel);
        if let Some((phase, message)) = connection_status_notice(prev, status) {
            if status == CONN_STATUS_POOR {
                tracing::warn!(
                    session_id = %self.session_id,
                    target_device = %self.target_device_id,
                    "Moonlight reported poor network connection (CONN_STATUS_POOR)"
                );
            } else {
                tracing::info!(
                    session_id = %self.session_id,
                    target_device = %self.target_device_id,
                    "Moonlight reported network connection recovered (CONN_STATUS_OKAY)"
                );
            }
            self.emitter.emit_status(phase, message.to_string());
        }
    }

    fn connection_terminated(&self, error_code: i32) {
        if self.superseded.load(Ordering::Acquire) {
            tracing::debug!(
                session_id = %self.session_id,
                error_code,
                "Ignoring connection_terminated for superseded MoonlightSession during live reconfigure"
            );
            return;
        }
        tracing::info!(
            session_id = %self.session_id,
            error_code,
            "Moonlight stream terminated"
        );
        let active_ref = Arc::clone(&self.active);
        let emitter = self.emitter.clone();
        let recovery = Arc::clone(&self.recovery);
        let sid = self.session_id;
        tauri::async_runtime::spawn(async move {
            let taken =
                take_active_session_if_matching(&active_ref, sid, |s| s.descriptor.session_id);
            if let Some(sess) = taken {
                shutdown_active_session(sess, false).await;
                let hint = recovery.on_engine_termination(error_code);
                if let Some(ref h) = hint {
                    emitter.emit_recovery_hint(h);
                }
                let reason = if let Some(ref h) = hint {
                    h.message.clone()
                } else if error_code == 0 {
                    "远程会话已结束".to_string()
                } else {
                    format!("远程连接中断 (code {error_code})")
                };
                emitter.emit_ended(reason, hint.as_ref());
            } else {
                tracing::debug!(
                    session_id = %sid,
                    error_code,
                    "Ignoring stale connection_terminated callback for non-active session"
                );
            }
        });
    }
}

/// Pure promotion-safe snapshot ordering helper (C13): reads `pending` BEFORE `active`,
/// matching the production promotion invariant (`install_active` happens BEFORE `clear_pending`).
fn collect_pending_then_active_session_ids<P, A>(read_pending: P, read_active: A) -> Vec<Uuid>
where
    P: FnOnce() -> Option<Uuid>,
    A: FnOnce() -> Option<Uuid>,
{
    let mut out = Vec::with_capacity(2);
    if let Some(pending_sid) = read_pending().filter(|sid| !sid.is_nil()) {
        out.push(pending_sid);
    }
    if let Some(active_sid) = read_active().filter(|sid| !sid.is_nil()) {
        if !out.contains(&active_sid) {
            out.push(active_sid);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;

    use super::*;

    #[test]
    fn streaming_view_only_blocks_all_input_and_preserves_resume() {
        let view_only = AtomicBool::new(true);
        assert!(!should_forward_input(&view_only));
        // Non-owning (view-only) sessions NEVER cancel host, even if virtual display or config is dirty.
        assert!(!should_cancel_host_on_disconnect(false, false, false));
        assert!(!should_cancel_host_on_disconnect(false, true, true));

        view_only.store(false, Ordering::Release);
        assert!(should_forward_input(&view_only));
        // Owning physical-display disconnect preserves session for `/resume`.
        assert!(!should_cancel_host_on_disconnect(true, false, false));
        // Owning virtual display or toggled preference cancels cleanly to restore/reapply topology.
        assert!(should_cancel_host_on_disconnect(true, true, false));
        assert!(should_cancel_host_on_disconnect(true, false, true));

        view_only.store(true, Ordering::Release);
        assert!(!should_forward_input(&view_only));
    }

    #[test]
    fn player_slot_weak_reference_breaks_strong_cycle_and_runs_drop() {
        struct MockPlayer {
            on_control: Arc<dyn Fn() -> bool + Send + Sync>,
            dropped: Arc<AtomicBool>,
        }

        impl Drop for MockPlayer {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let player_slot: Arc<OnceLock<Weak<MockPlayer>>> = Arc::new(OnceLock::new());
        let slot_for_ctrl = Arc::clone(&player_slot);
        let on_control: Arc<dyn Fn() -> bool + Send + Sync> =
            Arc::new(move || slot_for_ctrl.get().and_then(Weak::upgrade).is_some());

        let player = Arc::new(MockPlayer {
            on_control,
            dropped: Arc::clone(&dropped),
        });
        assert!(player_slot.set(Arc::downgrade(&player)).is_ok());

        // Strong count stays 1 (only our owner handle), proving no strong cycle exists.
        assert_eq!(Arc::strong_count(&player), 1);
        assert!((player.on_control)());

        drop(player);

        assert!(
            dropped.load(Ordering::SeqCst),
            "MockPlayer::drop must run once the last Arc is released"
        );
        assert!(
            player_slot.get().and_then(Weak::upgrade).is_none(),
            "Weak slot must no longer upgrade after player drop"
        );
    }

    #[test]
    fn owns_host_session_is_immutable_across_toggle_view_only() {
        // Session started with full control (`view_only = false`) owns the host session.
        let owns_when_full = true;
        let runtime_view_only = AtomicBool::new(false);
        assert!(should_forward_input(&runtime_view_only));
        assert!(should_cancel_host_on_disconnect(owns_when_full, true, false));
        assert!(should_cancel_host_on_disconnect(owns_when_full, false, true));

        // Toggling view-only on locks input, but MUST NOT strip host session ownership.
        runtime_view_only.store(true, Ordering::Release);
        assert!(!should_forward_input(&runtime_view_only));
        assert!(should_cancel_host_on_disconnect(owns_when_full, true, false));
        assert!(should_cancel_host_on_disconnect(owns_when_full, false, true));

        // Session started as view-only (`view_only = true`) NEVER owns the host session,
        // even if runtime view_only state changes.
        let owns_when_view_only = false;
        let runtime_view_only_2 = AtomicBool::new(true);
        runtime_view_only_2.store(false, Ordering::Release);
        assert!(!should_cancel_host_on_disconnect(
            owns_when_view_only,
            true,
            true
        ));
    }

    #[test]
    fn session_id_matching_prevents_stale_disconnect_from_clearing_new_session() {
        #[derive(Debug, PartialEq, Eq)]
        struct FakeSession {
            id: Uuid,
        }

        let old_id = Uuid::new_v4();
        let new_id = Uuid::new_v4();
        let active = Mutex::new(Some(FakeSession { id: new_id }));

        // Delayed disconnect callback from `old_id` must NOT clear `new_id`.
        let stale = take_active_session_if_matching(&active, old_id, |s| s.id);
        assert!(stale.is_none());
        assert_eq!(
            active.lock().unwrap().as_ref().map(|s| s.id),
            Some(new_id)
        );

        // Matching disconnect callback from `new_id` takes and clears it cleanly.
        let matched = take_active_session_if_matching(&active, new_id, |s| s.id);
        assert_eq!(matched, Some(FakeSession { id: new_id }));
        assert!(active.lock().unwrap().is_none());
    }

    #[test]
    fn decide_host_session_launch_avoids_unconditional_kick_on_active_session() {
        // View-only NEVER cancels an active host session.
        assert_eq!(
            decide_host_session_launch(true, 100, 200, Some(false), true, Some(true)),
            HostLaunchPlan::LaunchOrResume
        );
        // No running game -> standard launch_or_resume.
        assert_eq!(
            decide_host_session_launch(false, 0, 100, Some(false), true, Some(true)),
            HostLaunchPlan::LaunchOrResume
        );
        // Same app already running without virtual display switch -> prefer launch_or_resume.
        assert_eq!(
            decide_host_session_launch(false, 100, 100, Some(false), false, Some(true)),
            HostLaunchPlan::LaunchOrResume
        );
        assert_eq!(
            decide_host_session_launch(false, 100, 100, None, false, Some(true)),
            HostLaunchPlan::LaunchOrResume
        );
        // Same app already running with same virtual display mode -> prefer launch_or_resume.
        assert_eq!(
            decide_host_session_launch(false, 100, 100, Some(true), true, Some(true)),
            HostLaunchPlan::LaunchOrResume
        );
        // Same app already running and host lacks virtual display -> prefer launch_or_resume.
        assert_eq!(
            decide_host_session_launch(false, 100, 100, None, true, Some(false)),
            HostLaunchPlan::LaunchOrResume
        );
        // App mismatch on interactive control -> cancel incompatible app and launch cleanly.
        assert_eq!(
            decide_host_session_launch(false, 999, 100, Some(false), false, Some(true)),
            HostLaunchPlan::CancelAndLaunch
        );
        // Virtual display switch requested on capable host -> cancel and relaunch cleanly.
        assert_eq!(
            decide_host_session_launch(false, 100, 100, Some(false), true, Some(true)),
            HostLaunchPlan::CancelAndLaunch
        );
        assert_eq!(
            decide_host_session_launch(false, 100, 100, None, true, Some(true)),
            HostLaunchPlan::CancelAndLaunch
        );
        assert_eq!(
            decide_host_session_launch(false, 100, 100, Some(true), false, Some(true)),
            HostLaunchPlan::CancelAndLaunch
        );
    }

    #[test]
    fn sanitize_stream_video_params_clamps_fps_and_aligns_even_dimensions() {
        let mut cfg = StreamConfig::from_preset(
            "127.0.0.1".to_string(),
            linkpulse_proto::QualityPreset::Original,
        );
        sanitize_stream_video_params(&mut cfg, 1921, 1081, 144, Some(60));
        assert_eq!(cfg.width, 1920);
        assert_eq!(cfg.height, 1080);
        assert_eq!(cfg.fps, 60);

        // Extreme abnormal parameters are clamped to safe even bounds.
        sanitize_stream_video_params(&mut cfg, 13, 99999, 9999, None);
        assert_eq!(cfg.width, MIN_STREAM_DIMENSION);
        assert_eq!(cfg.height, MAX_STREAM_HEIGHT);
        assert_eq!(cfg.width % 2, 0);
        assert_eq!(cfg.height % 2, 0);
        assert_eq!(cfg.fps, MAX_STREAM_FPS);
    }

    #[test]
    fn first_trust_guard_never_persists_unverified_lan_spki_without_mtls_or_pairing() {
        // Plain HTTP / mDNS / banner without mTLS verification or real pairing MUST NOT persist.
        assert!(!should_persist_verified_host_trust(false, false, false, true));
        assert!(!should_persist_verified_host_trust(false, false, false, false));
        // Already trusted host does not need first-trust persistence.
        assert!(!should_persist_verified_host_trust(true, false, true, true));
        // Real pairing OR verified HTTPS mTLS with paired status allows persistence.
        assert!(should_persist_verified_host_trust(false, true, false, false));
        assert!(should_persist_verified_host_trust(false, false, true, true));
    }

    #[test]
    fn hud_telemetry_uses_real_rendered_frames_and_zero_when_unmeasured() {
        // Unmeasured RTT -> 0 (HUD shows `--ms`), stalled frames -> 0 FPS (never fake fallback).
        assert_eq!(compute_hud_telemetry(None, Some(120), Some(120), 500, 440), (0, 0));
        // Real rendered frame count delta takes precedence over submitted decode units.
        assert_eq!(compute_hud_telemetry(Some(3), Some(180), Some(120), 500, 430), (3, 60));
        // When backend returns None for rendered_frame_count, falls back to submitted frame delta.
        assert_eq!(compute_hud_telemetry(Some(5), None, None, 240, 180), (5, 60));
        // Stalled stream with fallback counter drops to 0.
        assert_eq!(compute_hud_telemetry(None, None, None, 240, 240), (0, 0));
    }

    #[test]
    fn codec_negotiation_respects_host_and_local_decoder_capabilities() {
        let win_no_ffmpeg = LocalDecoderCapabilities {
            hevc: false,
            av1: false,
        };
        let win_ffmpeg = LocalDecoderCapabilities {
            hevc: true,
            av1: true,
        };
        let mac_hevc_only = LocalDecoderCapabilities {
            hevc: true,
            av1: false,
        };

        // Windows without FFmpeg DLLs MUST force H.264 regardless of host SCM flags.
        assert_eq!(
            negotiate_stream_codec_with_caps(
                SCM_AV1_MAIN8 | SCM_HEVC | SCM_HEVC_MAIN10,
                Some(1_869_449_984),
                2560,
                1440,
                None,
                win_no_ffmpeg
            ),
            VideoCodec::H264
        );

        // Both host and local support AV1 -> select AV1 (8-bit or 10-bit).
        assert_eq!(
            negotiate_stream_codec_with_caps(
                SCM_AV1_MAIN8 | SCM_HEVC,
                Some(1_869_449_984),
                2560,
                1440,
                None,
                win_ffmpeg
            ),
            VideoCodec::Av1
        );
        assert_eq!(
            negotiate_stream_codec_with_caps(
                SCM_AV1_MAIN10 | SCM_HEVC,
                Some(1_869_449_984),
                2560,
                1440,
                None,
                win_ffmpeg
            ),
            VideoCodec::Av1
        );

        // macOS without confirmed AV1 hardware decode prefers HEVC even when host advertises AV1.
        assert_eq!(
            negotiate_stream_codec_with_caps(
                SCM_AV1_MAIN8 | SCM_HEVC,
                Some(1_869_449_984),
                2560,
                1440,
                None,
                mac_hevc_only
            ),
            VideoCodec::Hevc
        );
        assert_eq!(
            negotiate_stream_codec_with_caps(
                SCM_HEVC_MAIN10,
                Some(1_869_449_984),
                2560,
                1440,
                None,
                mac_hevc_only
            ),
            VideoCodec::Hevc
        );

        // max_luma_pixels_hevc == 0 or smaller than target frame disables HEVC -> H.264.
        assert_eq!(
            negotiate_stream_codec_with_caps(
                SCM_HEVC,
                Some(0),
                1920,
                1080,
                None,
                mac_hevc_only
            ),
            VideoCodec::H264
        );
        assert_eq!(
            negotiate_stream_codec_with_caps(
                SCM_HEVC,
                Some(2_073_600), // 1080p max
                3840,
                2160,
                None,
                mac_hevc_only
            ),
            VideoCodec::H264
        );

        // H.264-only host
        assert_eq!(
            negotiate_stream_codec_with_caps(
                linkpulse_stream::ffi::SCM_H264,
                None,
                1920,
                1080,
                None,
                win_ffmpeg
            ),
            VideoCodec::H264
        );
        assert_eq!(
            negotiate_stream_codec_with_caps(
                0,
                None,
                1920,
                1080,
                Some(&[VideoCodec::H264]),
                win_ffmpeg
            ),
            VideoCodec::H264
        );
    }

    #[test]
    fn host_caps_clamp_resolution_fps_and_recalculate_bitrate() {
        // MacBook Air 2560x1664 @ 60Hz caps Original 4K@120 / 90 Mbps -> 2560x1440 @ 60Hz / 40 Mbps.
        let mba_caps = HostDisplayCaps {
            max_width: 2560,
            max_height: 1664,
            max_fps: 60,
        };
        let eff = resolve_effective_stream_params(
            3840,
            2160,
            120,
            90_000,
            3840,
            2160,
            120,
            false,
            Some(mba_caps),
            None,
        );
        assert_eq!(eff.width, 2560);
        assert_eq!(eff.height, 1440);
        assert_eq!(eff.fps, 60);
        assert_eq!(eff.bitrate_kbps, 40_000);

        // Balanced preset (2560x1440@60, cap 35 Mbps) against 1080p@60 host -> 1920x1080@60 / 20 Mbps.
        let fhd_caps = HostDisplayCaps {
            max_width: 1920,
            max_height: 1080,
            max_fps: 60,
        };
        let eff_fhd = resolve_effective_stream_params(
            2560,
            1440,
            60,
            35_000,
            2560,
            1440,
            60,
            false,
            Some(fhd_caps),
            Some(60),
        );
        assert_eq!(eff_fhd.width, 1920);
        assert_eq!(eff_fhd.height, 1080);
        assert_eq!(eff_fhd.fps, 60);
        assert_eq!(eff_fhd.bitrate_kbps, 20_000);

        // Balanced preset on 4K@120 host stays capped at preset bitrate ceiling (35 Mbps).
        let uhd_caps = HostDisplayCaps {
            max_width: 3840,
            max_height: 2160,
            max_fps: 120,
        };
        let eff_bal = resolve_effective_stream_params(
            2560,
            1440,
            60,
            35_000,
            2560,
            1440,
            60,
            false,
            Some(uhd_caps),
            Some(60),
        );
        assert_eq!(eff_bal.width, 2560);
        assert_eq!(eff_bal.height, 1440);
        assert_eq!(eff_bal.fps, 60);
        assert_eq!(eff_bal.bitrate_kbps, 35_000);

        // Local 60Hz client display caps Original 3360x2100@120 against a 4K@120 host down to 60 FPS
        // and recalculates bitrate (~69 Mbps) so Wi-Fi never saturates with discarded frames.
        let eff_local_cap = resolve_effective_stream_params(
            3840,
            2160,
            120,
            90_000,
            3360,
            2100,
            120,
            false,
            Some(uhd_caps),
            Some(60),
        );
        assert_eq!(eff_local_cap.width, 3360);
        assert_eq!(eff_local_cap.height, 2100);
        assert_eq!(eff_local_cap.fps, 60);
        assert!(
            eff_local_cap.bitrate_kbps < 80_000,
            "60 FPS cap should reduce bitrate below 90 Mbps ceiling, got {}",
            eff_local_cap.bitrate_kbps
        );
    }

    #[test]
    fn video_decode_failed_requests_idr_and_conn_status_emits_transitions() {
        let (code_idr, warn_idr) = video_submit_error_action(&NativePlayerError::NeedIdr);
        assert_eq!(code_idr, DR_NEED_IDR);
        assert!(!warn_idr);

        let (code_fail, warn_fail) =
            video_submit_error_action(&NativePlayerError::VideoDecodeFailed("bad slice".into()));
        assert_eq!(code_fail, DR_NEED_IDR);
        assert!(warn_fail);

        let (code_closed, warn_closed) = video_submit_error_action(&NativePlayerError::Closed);
        assert_eq!(code_closed, DR_OK);
        assert!(!warn_closed);

        // Connection status transitions
        assert_eq!(connection_status_notice(CONN_STATUS_OKAY, CONN_STATUS_OKAY), None);
        let poor = connection_status_notice(CONN_STATUS_OKAY, CONN_STATUS_POOR);
        assert_eq!(poor.map(|(p, _)| p), Some("network_poor"));
        assert_eq!(connection_status_notice(CONN_STATUS_POOR, CONN_STATUS_POOR), None);
        let recovered = connection_status_notice(CONN_STATUS_POOR, CONN_STATUS_OKAY);
        assert_eq!(recovered.map(|(p, _)| p), Some("network_okay"));
    }

    #[tokio::test]
    async fn auth_gate_and_grant_failure_classification_never_fall_back_on_denial_or_same_account_required() {
        let server_403 = CoreError::Server {
            status: 403,
            message: "目标设备已关闭允许本机被远程".to_string(),
        };
        let server_401 = CoreError::Server {
            status: 401,
            message: "会话令牌无效或已过期".to_string(),
        };
        let net_err = CoreError::Network("connection refused".to_string());

        // Explicit server denials NEVER fall back to LAN under ANY policy.
        for policy in [
            RemoteAuthPolicy::LanLocalTrust,
            RemoteAuthPolicy::SameAccountPreferred,
            RemoteAuthPolicy::SameAccountRequired,
        ] {
            assert!(matches!(
                classify_session_grant_failure(&server_403, policy),
                GrantFallbackDecision::Reject(_)
            ));
            assert!(matches!(
                classify_session_grant_failure(&server_401, policy),
                GrantFallbackDecision::Reject(_)
            ));
        }

        // Network unreachability falls back ONLY when SameAccountRequired is NOT active.
        assert_eq!(
            classify_session_grant_failure(&net_err, RemoteAuthPolicy::LanLocalTrust),
            GrantFallbackDecision::AllowLanFallback
        );
        assert_eq!(
            classify_session_grant_failure(&net_err, RemoteAuthPolicy::SameAccountPreferred),
            GrantFallbackDecision::AllowLanFallback
        );
        assert!(matches!(
            classify_session_grant_failure(&net_err, RemoteAuthPolicy::SameAccountRequired),
            GrantFallbackDecision::Reject(_)
        ));

        // Effective policy takes the stricter policy across controller and target host.
        assert_eq!(
            resolve_effective_auth_policy(
                RemoteAuthPolicy::LanLocalTrust,
                Some(RemoteAuthPolicy::SameAccountRequired),
            ),
            RemoteAuthPolicy::SameAccountRequired
        );

        let spki = "spki-1111111111111111111111111111111111111111111111111111111111111111";
        let now = Utc::now();
        let valid_grant = SessionGrant {
            session_id: Uuid::new_v4(),
            target_device_id: "win-1".to_string(),
            token: "lpg_valid".to_string(),
            expires_at: now + chrono::Duration::minutes(5),
            candidates: Vec::new(),
            controller_spki_sha256: Some(spki.to_string()),
            allowed_permissions: SessionPermission::control_only(),
            revoked: false,
        };
        assert!(validate_session_grant_locally(&valid_grant, "win-1", spki, now).is_ok());

        let mut revoked_grant = valid_grant.clone();
        revoked_grant.revoked = true;
        assert!(validate_session_grant_locally(&revoked_grant, "win-1", spki, now).is_err());

        let mut expired_grant = valid_grant.clone();
        expired_grant.expires_at = now - chrono::Duration::seconds(1);
        assert!(validate_session_grant_locally(&expired_grant, "win-1", spki, now).is_err());

        // AuthGate::evaluate_session blocks SameAccountRequired without a consumed grant,
        // even when the device is locally trusted in TrustStore!
        assert!(evaluate_session_with_auth_gate(
            RemoteAuthPolicy::SameAccountRequired,
            Some("user-alice".to_string()),
            "mac-1",
            spki,
            "win-1",
            true,
            None,
        )
        .await
        .is_err());

        // Valid consumed grant authorizes SameAccountRequired.
        let consumed = VerifiedConsumedGrant {
            session_id: valid_grant.session_id,
            account_id: "user-alice".to_string(),
            target_device_id: "win-1".to_string(),
            controller_spki_sha256: spki.to_string(),
            expires_at: now + chrono::Duration::minutes(5),
            proof_signature: format!("consumed:{}:{spki}", valid_grant.session_id),
            allowed_permissions: SessionPermission::control_only(),
            consumed_by_media: true,
        };
        assert_eq!(
            evaluate_session_with_auth_gate(
                RemoteAuthPolicy::SameAccountRequired,
                Some("user-alice".to_string()),
                "mac-1",
                spki,
                "win-1",
                false,
                Some(&consumed),
            )
            .await
            .expect("verified consumed grant should pass AuthGate"),
            SessionAuthGateOutcome::Authorized
        );

        // Mismatched account under SameAccountRequired is rejected.
        assert!(evaluate_session_with_auth_gate(
            RemoteAuthPolicy::SameAccountRequired,
            Some("user-bob".to_string()),
            "mac-1",
            spki,
            "win-1",
            true,
            Some(&consumed),
        )
        .await
        .is_err());

        // LanLocalTrust allows locally trusted hosts and requires interactive pairing otherwise.
        assert_eq!(
            evaluate_session_with_auth_gate(
                RemoteAuthPolicy::LanLocalTrust,
                None,
                "mac-1",
                spki,
                "win-1",
                true,
                None,
            )
            .await
            .expect("locally trusted host should pass"),
            SessionAuthGateOutcome::Authorized
        );
        assert_eq!(
            evaluate_session_with_auth_gate(
                RemoteAuthPolicy::LanLocalTrust,
                None,
                "mac-1",
                spki,
                "win-1",
                false,
                None,
            )
            .await
            .expect("untrusted host under LanLocalTrust enters interactive SAS"),
            SessionAuthGateOutcome::RequiresInteractiveLanPair
        );
    }

    #[tokio::test]
    async fn consume_session_grant_http_validates_success_and_rejects_server_denial() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let spki = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let sid = Uuid::new_v4();

        // 1. Success response (HTTP 200)
        let listener_ok = TcpListener::bind("127.0.0.1:0").await.expect("bind ok");
        let addr_ok = listener_ok.local_addr().expect("addr ok");
        let resp_body = serde_json::to_string(&ConsumeSessionResponse {
            valid: true,
            session_id: sid,
            target_device_id: "win-1".to_string(),
            controller_spki_sha256: Some(spki.to_string()),
            allowed_permissions: SessionPermission::control_only(),
            expires_at: Some(Utc::now() + chrono::Duration::minutes(5)),
        })
        .unwrap();
        let expected_path = format!("POST /api/v1/sessions/{sid}/consume ");
        let srv_ok = tokio::spawn(async move {
            let (mut sock, _) = listener_ok.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            assert!(req.starts_with(&expected_path), "unexpected request: {req}");
            assert!(req.to_ascii_lowercase().contains("authorization: bearer jwt-secret-1"));
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            sock.write_all(http.as_bytes()).await.unwrap();
        });

        let consumed = consume_session_grant_http(
            &format!("http://{addr_ok}"),
            "jwt-secret-1",
            sid,
            "lpg_tok",
            spki,
        )
        .await
        .expect("consume 200 should succeed");
        assert!(consumed.valid);
        assert_eq!(consumed.session_id, sid);
        assert_eq!(consumed.target_device_id, "win-1");
        srv_ok.await.unwrap();

        // 2. Server rejection (HTTP 401 expired/reused) -> CoreError::Server (NO LAN fallback)
        let listener_err = TcpListener::bind("127.0.0.1:0").await.expect("bind err");
        let addr_err = listener_err.local_addr().expect("addr err");
        let err_body = r#"{"error":"会话令牌无效、已过期或已被使用"}"#;
        let srv_err = tokio::spawn(async move {
            let (mut sock, _) = listener_err.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let http = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                err_body.len(),
                err_body
            );
            sock.write_all(http.as_bytes()).await.unwrap();
        });

        let err = consume_session_grant_http(
            &format!("http://{addr_err}"),
            "jwt-secret-1",
            sid,
            "lpg_reused",
            spki,
        )
        .await
        .expect_err("consume 401 must error");
        assert!(matches!(err, CoreError::Server { status: 401, .. }));
        assert!(matches!(
            classify_session_grant_failure(&err, RemoteAuthPolicy::LanLocalTrust),
            GrantFallbackDecision::Reject(_)
        ));
        srv_err.await.unwrap();
    }

    #[tokio::test]
    async fn unified_route_selector_prepares_lan_and_p2p_routes() {
        let selector = UnifiedRouteSelector::new();
        let req = RouteRequest::new(
            "win-1",
            vec![
                ConnectionCandidate {
                    candidate_type: CandidateType::P2pVirtual,
                    addr: "100.64.2.5:48189".to_string(),
                    priority: 70,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "192.168.1.50:48189".to_string(),
                    priority: 100,
                },
            ],
        );
        let prepared = selector
            .prepare_route(&req)
            .await
            .expect("UnifiedRouteSelector should pick LAN direct");
        assert_eq!(prepared.dial_host, "192.168.1.50");
        assert!(!prepared.is_remote);
        assert_eq!(prepared.mtu_packet_size, 1392);
    }

    struct MockPermHostControl {
        host_spki: String,
        clients: Mutex<Vec<linkpulse_proto::PairedEngineClient>>,
        ignore_updates: AtomicBool,
    }

    #[async_trait]
    impl HostControlContract for MockPermHostControl {
        async fn status(&self) -> Result<linkpulse_proto::HostRuntimeStatus, linkpulse_core::HostControlError> {
            let mut st = linkpulse_proto::HostRuntimeStatus::unsupported("mock");
            st.support_level = HostSupportLevel::FullHost;
            st.engine_running = true;
            st.allow_remote = true;
            st.host_spki_sha256 = Some(self.host_spki.clone());
            Ok(st)
        }
        async fn probe(&self, _allow: bool) -> Result<linkpulse_proto::HostRuntimeStatus, linkpulse_core::HostControlError> {
            self.status().await
        }
        async fn set_allow_remote(&self, _allow: bool) -> Result<linkpulse_proto::HostRuntimeStatus, linkpulse_core::HostControlError> {
            self.status().await
        }
        async fn issue_engine_otp(&self, _client_name: &str) -> Result<linkpulse_proto::EngineOtpTicket, linkpulse_core::HostControlError> {
            Err(linkpulse_core::HostControlError::Unsupported)
        }
        async fn submit_engine_pin(&self, _pin: &str, _client_name: &str) -> Result<(), linkpulse_core::HostControlError> {
            Err(linkpulse_core::HostControlError::Unsupported)
        }
        async fn list_clients(&self) -> Result<Vec<linkpulse_proto::PairedEngineClient>, linkpulse_core::HostControlError> {
            Ok(self.clients.lock().unwrap().clone())
        }
        async fn update_client_permission(
            &self,
            uuid: &str,
            perm: LinkPulsePermission,
            always_vdisp: bool,
        ) -> Result<(), linkpulse_core::HostControlError> {
            if self.ignore_updates.load(Ordering::Acquire) {
                return Ok(());
            }
            let mut guard = self.clients.lock().unwrap();
            let c = guard
                .iter_mut()
                .find(|c| c.uuid == uuid)
                .ok_or_else(|| linkpulse_core::HostControlError::ClientNotFound(uuid.to_string()))?;
            c.permission = perm;
            c.always_use_virtual_display = always_vdisp;
            Ok(())
        }
        async fn revoke_client(&self, _uuid: &str) -> Result<(), linkpulse_core::HostControlError> {
            Ok(())
        }
        async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), linkpulse_core::HostControlError> {
            Ok(())
        }
        async fn send_sas(&self) -> Result<(), linkpulse_core::HostControlError> {
            Ok(())
        }
        async fn open_permission_settings(&self, _kind: linkpulse_proto::PermissionKind) -> Result<(), linkpulse_core::HostControlError> {
            Ok(())
        }
        async fn shutdown(&self) -> Result<(), linkpulse_core::HostControlError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn view_only_toggle_requires_host_persistence_and_verify_client_permission() {
        let host_spki = "spki-2222222222222222222222222222222222222222222222222222222222222222";
        let client_spki = "spki-3333333333333333333333333333333333333333333333333333333333333333";
        let hc = MockPermHostControl {
            host_spki: host_spki.to_string(),
            clients: Mutex::new(vec![linkpulse_proto::PairedEngineClient {
                uuid: "client-uuid-1".to_string(),
                name: "Controller".to_string(),
                permission: LinkPulsePermission::view_only(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: Some(client_spki.to_string()),
                paired_at: None,
            }]),
            ignore_updates: AtomicBool::new(true),
        };

        // When engine does not persist the update, verify_client_permission catches it and rejects.
        assert!(enforce_and_verify_host_client_permission(&hc, "client-uuid-1", false, false)
            .await
            .is_err());

        // When engine persists properly, both control_only and view_only verify cleanly (no server_cmd).
        hc.ignore_updates.store(false, Ordering::Release);
        let control_perm =
            enforce_and_verify_host_client_permission(&hc, "client-uuid-1", false, false)
                .await
                .expect("verified control_only toggle should succeed");
        assert!(control_perm.has_any_input());
        assert!(!control_perm.server_cmd);
        assert!(!control_perm.file_transfer);

        let view_perm =
            enforce_and_verify_host_client_permission(&hc, "client-uuid-1", true, false)
                .await
                .expect("verified view_only toggle should succeed");
        assert!(view_perm.is_view_only());

        // Remote engine reporting view-only bits MUST block unlocking control mode.
        let view_bits = LinkPulsePermission::view_only().to_apollo_bits();
        let (eff_vo, notice) =
            verify_effective_view_only_from_engine(false, Some(view_bits), Some(HostSupportLevel::FullHost))
                .expect("view-only downgrade should succeed");
        assert!(eff_vo);
        assert!(notice.is_some());
        assert!(verify_remote_view_only_toggle(false, Some(view_bits), Some(HostSupportLevel::FullHost)).is_err());
        assert!(verify_remote_view_only_toggle(false, None, Some(HostSupportLevel::ViewOnlyHost)).is_err());
    }

    #[tokio::test]
    async fn early_attempt_cancel_token_aborts_inflight_work_and_guards_against_race() {
        let slot: Arc<Mutex<Option<Arc<AttemptCancelToken>>>> = Arc::new(Mutex::new(None));
        let attempt_a = Uuid::new_v4();
        let token_a = Arc::new(AttemptCancelToken::new(attempt_a, "win-1".to_string()));
        let mut rx_a = token_a.subscribe();
        *slot.lock().unwrap() = Some(Arc::clone(&token_a));
        let guard_a = AttemptCancelGuard {
            slot: Arc::clone(&slot),
            attempt_id: attempt_a,
        };

        // Start a long-running future and cancel attempt A before completion.
        let task = tokio::spawn(async move {
            run_cancellable(&mut rx_a, tokio::time::sleep(Duration::from_secs(30))).await
        });
        tokio::task::yield_now().await;

        // Register attempt B -> must cancel attempt A and take ownership of slot.
        let attempt_b = Uuid::new_v4();
        let token_b = Arc::new(AttemptCancelToken::new(attempt_b, "win-2".to_string()));
        let prev = slot.lock().unwrap().replace(Arc::clone(&token_b));
        prev.unwrap().cancel();

        assert!(task.await.unwrap().is_err(), "attempt A must abort immediately on cancel");
        assert!(token_a.is_cancelled());
        assert!(!token_b.is_cancelled());

        // Dropping attempt A's guard MUST NOT clobber attempt B's slot.
        drop(guard_a);
        assert_eq!(
            slot.lock().unwrap().as_ref().map(|t| t.attempt_id),
            Some(attempt_b)
        );
    }

    #[test]
    fn session_lifecycle_tracker_and_three_signal_recovery_tracker_behave_deterministically() {
        let mut tracker = SessionLifecycleTracker::new_attempt();
        let m1 = tracker.next_meta();
        assert_eq!(m1.seq, 1);
        assert!(m1.attempt_id.is_some());
        assert!(m1.session_id.is_none());

        let sid = Uuid::new_v4();
        tracker.bind_session(sid);
        let m2 = tracker.next_meta();
        let m3 = tracker.next_meta();
        assert_eq!(m2.attempt_id, m1.attempt_id);
        assert_eq!(m2.session_id, Some(sid));
        assert_eq!(m2.seq, 2);
        assert_eq!(m3.seq, 3);

        // Three-signal recovery tracker
        let recovery = RecoverySignalTracker::new();

        // Signal 2a: First-frame timeout triggers at FIRST_FRAME_TIMEOUT_SECS ticks without frames.
        for _ in 0..(FIRST_FRAME_TIMEOUT_SECS - 1) {
            assert!(recovery.on_telemetry_tick(0, Some(0)).is_none());
        }
        let timeout_hint = recovery
            .on_telemetry_tick(0, Some(0))
            .expect("first-frame timeout hint should fire");
        assert_eq!(timeout_hint.signal, "connection_timeout");
        // Deduplicated while still waiting
        assert!(recovery.on_telemetry_tick(0, Some(0)).is_none());

        // FirstFramePresented triggers exactly once and resets timeout state.
        assert!(recovery.on_first_frame_presented());
        assert!(!recovery.on_first_frame_presented());

        // Signal 3: Consecutive decode failures trigger at threshold and reset on decode success.
        for _ in 0..(CONSECUTIVE_DECODE_FAILURE_THRESHOLD - 1) {
            assert!(recovery.on_decode_failure().is_none());
        }
        let decode_hint = recovery
            .on_decode_failure()
            .expect("5th consecutive decode failure must trigger recovery hint");
        assert_eq!(decode_hint.signal, "decode_consecutive_failures");
        assert!(recovery.on_decode_failure().is_none());
        recovery.on_decode_success();
        assert!(recovery.on_decode_failure().is_none());

        // Signal 1: Unexpected engine termination emits engine_exited; code 0 emits None.
        assert!(recovery.on_engine_termination(0).is_none());
        let exit_hint = recovery
            .on_engine_termination(-104)
            .expect("unexpected termination should emit engine_exited");
        assert_eq!(exit_hint.signal, "engine_exited");
        assert!(recovery.on_engine_termination(-104).is_none());
    }

    #[tokio::test]
    async fn window_file_drop_builds_upload_requests_and_hooks_into_transfer_sink() {
        use linkpulse_core::foundation::{FoundationError, NoopTransferSink};
        use linkpulse_proto::{TransferItem, TransferState};

        struct RecordingTransferSink {
            recorded: Mutex<Vec<TransferRequest>>,
        }

        #[async_trait]
        impl TransferSink for RecordingTransferSink {
            async fn enqueue(&self, req: TransferRequest) -> Result<TransferItem, FoundationError> {
                let file_name = Path::new(&req.local_path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("file")
                    .to_string();
                let item = TransferItem {
                    transfer_id: req.transfer_id,
                    direction: req.direction,
                    source_kind: req.source_kind,
                    file_name,
                    local_path: req.local_path.clone(),
                    remote_path: format!("{}/file", req.remote_dir),
                    total_bytes: 0,
                    transferred_bytes: 0,
                    sha256: None,
                    state: TransferState::Pending,
                    conflict_policy: req.conflict_policy,
                    error: None,
                };
                self.recorded.lock().unwrap().push(req);
                Ok(item)
            }
        }

        let requests = build_window_drop_transfer_requests(vec![
            PathBuf::from("   "),
            PathBuf::from("C:/Users/demo/report.pdf"),
        ]);
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].direction, TransferDirection::Upload);
        assert_eq!(requests[0].source_kind, TransferSourceKind::WindowDrop);
        assert_eq!(requests[0].local_path, "C:/Users/demo/report.pdf");

        // Default NoopTransferSink fails gracefully with Unsupported.
        let noop: Arc<dyn TransferSink> = Arc::new(NoopTransferSink);
        assert!(matches!(
            noop.enqueue(requests[0].clone()).await,
            Err(FoundationError::Unsupported(_))
        ));

        // Swapping in a real TransferSink receives the exact WindowDrop upload request.
        let sink = Arc::new(RecordingTransferSink {
            recorded: Mutex::new(Vec::new()),
        });
        let item = sink.enqueue(requests[0].clone()).await.expect("enqueue");
        assert_eq!(item.file_name, "report.pdf");
        assert_eq!(sink.recorded.lock().unwrap().len(), 1);

        // Minor #15: placeholder controller leaves file drop disabled (`None`), while attaching a
        // real TransferSink enables `on_file_drop`.
        let id = Arc::new(ClientIdentity::generate_ephemeral().expect("id"));
        let placeholder_ctrl = LiveStreamingController::from_identity(Arc::clone(&id));
        assert!(!placeholder_ctrl.file_drop_enabled());
        let active_ctrl = LiveStreamingController::new(
            id,
            Arc::new(MemoryCredentialStore::default()),
            Some(sink as Arc<dyn TransferSink>),
        );
        assert!(active_ctrl.file_drop_enabled());
    }

    #[tokio::test]
    async fn consume_session_grant_protocol_parse_error_never_falls_back_to_lan() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let spki = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let sid = Uuid::new_v4();

        // HTTP 200 with malformed JSON body -> protocol/parse error, MUST NOT fall back to LAN!
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let broken_body = r#"{"valid": true, "broken_json""#;
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                broken_body.len(),
                broken_body
            );
            sock.write_all(http.as_bytes()).await.unwrap();
        });

        let err = consume_session_grant_http(
            &format!("http://{addr}"),
            "jwt-secret-1",
            sid,
            "lpg_tok",
            spki,
        )
        .await
        .expect_err("malformed 200 JSON must error");
        assert!(
            !matches!(err, CoreError::Network(_)),
            "response JSON parse error must NOT be classified as CoreError::Network, got: {err:?}"
        );
        for policy in [
            RemoteAuthPolicy::LanLocalTrust,
            RemoteAuthPolicy::SameAccountPreferred,
            RemoteAuthPolicy::SameAccountRequired,
        ] {
            assert!(
                matches!(
                    classify_session_grant_failure(&err, policy),
                    GrantFallbackDecision::Reject(_)
                ),
                "parse error must NEVER fall back to LAN under policy {policy:?}"
            );
        }
        srv.await.unwrap();

        // Even if CoreError::Network wraps a decode/parse message from upstream, reject fallback!
        let parse_wrapped = CoreError::Network("解析服务器响应失败: expected `,` or `}`".to_string());
        assert!(matches!(
            classify_session_grant_failure(&parse_wrapped, RemoteAuthPolicy::LanLocalTrust),
            GrantFallbackDecision::Reject(_)
        ));

        // Genuine connection refused on an unbound closed loopback port IS classified as
        // CoreError::Network and falls back only when SameAccountRequired is NOT active.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind temp");
        let closed_addr = closed_listener.local_addr().expect("addr");
        drop(closed_listener);
        let conn_err = consume_session_grant_http(
            &format!("http://{closed_addr}"),
            "jwt-secret-1",
            sid,
            "lpg_tok",
            spki,
        )
        .await
        .expect_err("closed port must fail");
        assert!(
            matches!(conn_err, CoreError::Network(_)),
            "explicit connection refused must classify as CoreError::Network, got: {conn_err:?}"
        );
        assert_eq!(
            classify_session_grant_failure(&conn_err, RemoteAuthPolicy::LanLocalTrust),
            GrantFallbackDecision::AllowLanFallback
        );
        assert!(matches!(
            classify_session_grant_failure(&conn_err, RemoteAuthPolicy::SameAccountRequired),
            GrantFallbackDecision::Reject(_)
        ));
    }

    #[test]
    fn remote_view_only_toggle_fails_closed_when_permission_bits_missing() {
        // Missing/unknown remote permission bits MUST reject unlocking control mode even on FullHost.
        assert!(
            verify_remote_view_only_toggle(false, None, Some(HostSupportLevel::FullHost)).is_err(),
            "missing permission bits must fail closed and refuse to unlock control"
        );
        assert!(
            verify_remote_view_only_toggle(false, None, None).is_err(),
            "unknown permission bits and unknown support level must refuse to unlock control"
        );
        // Switching TO view-only (tightening lock) remains permitted even when bits are missing.
        assert!(verify_remote_view_only_toggle(true, None, None).is_ok());

        // Explicit control bits on FullHost allow unlocking.
        let control_bits = desired_media_permission(false).to_apollo_bits();
        assert!(
            verify_remote_view_only_toggle(false, Some(control_bits), Some(HostSupportLevel::FullHost))
                .is_ok()
        );
    }

    #[test]
    fn consumed_grant_permissions_intersect_with_requested_and_local_trust_cap() {
        // Control requested, but consumed grant only allows view_only -> stays view_only!
        let eff_view = compute_effective_session_permission(
            SessionPermission::control_only(),
            Some(SessionPermission::view_only()),
            Some(SessionPermission::control_only()),
        );
        assert!(eff_view.view && !eff_view.input);

        // Control requested + control grant, but local TrustStore caps at view_only -> stays view_only!
        let eff_local_cap = compute_effective_session_permission(
            SessionPermission::control_only(),
            Some(SessionPermission::control_only()),
            Some(SessionPermission::view_only()),
        );
        assert!(eff_local_cap.view && !eff_local_cap.input);

        // View-only requested + control grant -> stays view_only!
        let eff_req_view = compute_effective_session_permission(
            SessionPermission::view_only(),
            Some(SessionPermission::control_only()),
            None,
        );
        assert!(eff_req_view.view && !eff_req_view.input);

        // Revoked/deny_all grant -> view = false (aborts session)!
        let eff_deny = compute_effective_session_permission(
            SessionPermission::control_only(),
            Some(SessionPermission::deny_all()),
            None,
        );
        assert!(!eff_deny.view && !eff_deny.input);

        // Both grant and request allow control -> control_only (tools remain disabled)!
        let eff_ctrl = compute_effective_session_permission(
            SessionPermission::control_only(),
            Some(SessionPermission::control_only()),
            None,
        );
        assert!(eff_ctrl.view && eff_ctrl.input && !eff_ctrl.tools.has_any());
    }

    #[tokio::test]
    async fn view_only_toggle_coordinator_serializes_concurrent_toggles_and_prevents_stale_unlock() {
        use std::sync::atomic::AtomicUsize;
        use tokio::sync::Notify;

        // 1. Slow unlock (seq=1) raced by newer lock-to-view-only (seq=2):
        //    seq=1 MUST NOT overwrite seq=2 and unlock input!
        let coord = Arc::new(ViewOnlyToggleCoordinator::new(
            SessionPermission::control_only(),
        ));
        let view_only_flag = Arc::new(AtomicBool::new(true));
        let started_t1 = Arc::new(Notify::new());
        let release_t1 = Arc::new(Notify::new());
        let host_state = Arc::new(Mutex::new(Vec::<bool>::new()));

        let seq1 = coord.begin_toggle(false, &view_only_flag);
        assert_eq!(seq1, 1);
        // Unlocking must NOT prematurely clear `view_only_flag` before host verification.
        assert!(view_only_flag.load(Ordering::Acquire));

        let coord1 = Arc::clone(&coord);
        let flag1 = Arc::clone(&view_only_flag);
        let started_c = Arc::clone(&started_t1);
        let release_c = Arc::clone(&release_t1);
        let host_c1 = Arc::clone(&host_state);
        let task1 = tokio::spawn(async move {
            coord1
                .commit_toggle(seq1, false, &flag1, move |want_vo| async move {
                    started_c.notify_one();
                    release_c.notified().await;
                    host_c1.lock().unwrap().push(want_vo);
                    Ok("unlocked".to_string())
                })
                .await
        });

        // Wait until task1 is inside the async host RPC holding commit_lock.
        started_t1.notified().await;

        // Enqueue seq2 = lock to view-only! Local flag must stay locked immediately.
        let seq2 = coord.begin_toggle(true, &view_only_flag);
        assert_eq!(seq2, 2);
        assert!(view_only_flag.load(Ordering::Acquire));

        let coord2 = Arc::clone(&coord);
        let flag2 = Arc::clone(&view_only_flag);
        let host_c2 = Arc::clone(&host_state);
        let task2 = tokio::spawn(async move {
            coord2
                .commit_toggle(seq2, true, &flag2, move |want_vo| async move {
                    host_c2.lock().unwrap().push(want_vo);
                    Ok("locked".to_string())
                })
                .await
        });

        // Release slow task1 -> task1 finishes first, MUST see Superseded and NOT unlock flag!
        release_t1.notify_one();
        let res1 = task1.await.unwrap();
        let res2 = task2.await.unwrap();

        assert_eq!(res1, ViewOnlyToggleCommit::Superseded);
        assert_eq!(
            res2,
            ViewOnlyToggleCommit::Applied {
                view_only: true,
                message: "locked".to_string(),
            }
        );
        assert!(
            view_only_flag.load(Ordering::Acquire),
            "stale unlock task must NEVER overwrite newer view_only=true lock"
        );
        // Host RPCs executed serially in order: [false, true], leaving host locked in view_only.
        assert_eq!(*host_state.lock().unwrap(), vec![false, true]);

        // 2. View-only session permission cap blocks unlock Fail-Closed without invoking RPC!
        let capped_coord = ViewOnlyToggleCoordinator::new(SessionPermission::view_only());
        let capped_flag = AtomicBool::new(true);
        let rpc_calls = Arc::new(AtomicUsize::new(0));
        let rpc_c = Arc::clone(&rpc_calls);
        let seq = capped_coord.begin_toggle(false, &capped_flag);
        let capped_res = capped_coord
            .commit_toggle(seq, false, &capped_flag, move |_| async move {
                rpc_c.fetch_add(1, Ordering::SeqCst);
                Ok("should not run".to_string())
            })
            .await;
        assert!(matches!(capped_res, ViewOnlyToggleCommit::Rejected(_)));
        assert!(capped_flag.load(Ordering::Acquire));
        assert_eq!(rpc_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn host_launch_cleanup_guard_cancels_only_owned_fresh_sessions_on_all_exit_paths() {
        use std::sync::atomic::AtomicUsize;

        // 1. Owned fresh launch (`owns=true, resumed=false`) -> explicit cleanup_now cancels once.
        let cancels_1 = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&cancels_1);
        let mut g1 = HostLaunchCleanupGuard::new(true, move || {
            Box::pin(async move {
                c1.fetch_add(1, Ordering::SeqCst);
            })
        });
        g1.mark_launch_succeeded(false);
        g1.cleanup_now().await;
        drop(g1);
        assert_eq!(cancels_1.load(Ordering::SeqCst), 1);

        // 2. Owned fresh launch dropped without disarm (e.g. `?` or panic) -> Drop spawns cancel once.
        let cancels_2 = Arc::new(AtomicUsize::new(0));
        let notify_2 = Arc::new(tokio::sync::Notify::new());
        let c2 = Arc::clone(&cancels_2);
        let n2 = Arc::clone(&notify_2);
        {
            let mut g2 = HostLaunchCleanupGuard::new(true, move || {
                Box::pin(async move {
                    c2.fetch_add(1, Ordering::SeqCst);
                    n2.notify_one();
                })
            });
            g2.mark_launch_succeeded(false);
            // Dropped here without calling disarm() or cleanup_now()
        }
        tokio::time::timeout(Duration::from_secs(2), notify_2.notified())
            .await
            .expect("Drop must spawn async /cancel for leaked owned fresh launch");
        assert_eq!(cancels_2.load(Ordering::SeqCst), 1);

        // 3. Owned fresh launch cancelled mid-flight (`mark_fresh_launch_started`) -> cancels once.
        let cancels_3 = Arc::new(AtomicUsize::new(0));
        let c3 = Arc::clone(&cancels_3);
        let mut g3 = HostLaunchCleanupGuard::new(true, move || {
            Box::pin(async move {
                c3.fetch_add(1, Ordering::SeqCst);
            })
        });
        g3.mark_fresh_launch_started();
        g3.cleanup_now().await;
        assert_eq!(cancels_3.load(Ordering::SeqCst), 1);

        // 4. Disarmed owned fresh launch (committed into active session) -> 0 cancels.
        let cancels_4 = Arc::new(AtomicUsize::new(0));
        let c4 = Arc::clone(&cancels_4);
        {
            let mut g4 = HostLaunchCleanupGuard::new(true, move || {
                Box::pin(async move {
                    c4.fetch_add(1, Ordering::SeqCst);
                })
            });
            g4.mark_launch_succeeded(false);
            g4.disarm();
        }
        tokio::task::yield_now().await;
        assert_eq!(cancels_4.load(Ordering::SeqCst), 0);

        // 5. Owned resumed session (`resumed=true`) -> NEVER kills pre-existing host session (0 cancels).
        let cancels_5 = Arc::new(AtomicUsize::new(0));
        let c5 = Arc::clone(&cancels_5);
        let mut g5 = HostLaunchCleanupGuard::new(true, move || {
            Box::pin(async move {
                c5.fetch_add(1, Ordering::SeqCst);
            })
        });
        g5.mark_launch_succeeded(true);
        g5.cleanup_now().await;
        assert_eq!(cancels_5.load(Ordering::SeqCst), 0);

        // 6. Non-owning view-only session (`owns=false`) -> NEVER kills host session (0 cancels).
        let cancels_6 = Arc::new(AtomicUsize::new(0));
        let c6 = Arc::clone(&cancels_6);
        {
            let mut g6 = HostLaunchCleanupGuard::new(false, move || {
                Box::pin(async move {
                    c6.fetch_add(1, Ordering::SeqCst);
                })
            });
            g6.mark_fresh_launch_started();
            g6.mark_launch_succeeded(false);
            g6.cleanup_now().await;
        }
        tokio::task::yield_now().await;
        assert_eq!(cancels_6.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn c12_prepare_session_route_consumes_redeemed_assist_grant_without_requesting_second_grant() {
        use linkpulse_core::storage::PersistedState;
        use linkpulse_core::{DeviceRole, EngineConfig};
        use linkpulse_proto::{QualityPreset, ToolPermission, UserProfile};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let spki = "spki-4444444444444444444444444444444444444444444444444444444444444444";
        let target_spki = "spki-5555555555555555555555555555555555555555555555555555555555555555";
        let assist_session_id = Uuid::new_v4();
        let assist_id = Uuid::new_v4();
        let assist_token = "lpa_redeemed_once_token";

        // Mock Control Server recording EVERY HTTP request path.
        // MUST receive ONLY POST /api/v1/sessions/{assist_session_id}/consume and NEVER POST /api/v1/sessions!
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_paths_srv = Arc::clone(&seen_paths);
        let consume_resp = serde_json::to_string(&ConsumeSessionResponse {
            valid: true,
            session_id: assist_session_id,
            target_device_id: "assist-host-1".to_string(),
            controller_spki_sha256: Some(spki.to_string()),
            allowed_permissions: SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    file_upload: true,
                    ..ToolPermission::none()
                },
            },
            expires_at: Some(Utc::now() + chrono::Duration::minutes(15)),
        })
        .unwrap();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).to_string();
            let first_line = req_text.lines().next().unwrap_or("").to_string();
            seen_paths_srv.lock().unwrap().push(first_line.clone());
            assert!(
                req_text.contains(assist_token),
                "consume body must contain the exact redeemed assist grant token"
            );
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                consume_resp.len(),
                consume_resp
            );
            sock.write_all(http.as_bytes()).await.unwrap();
        });

        let dir = std::env::temp_dir().join(format!("lp-stream-c12-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let mem_store = Arc::new(MemoryCredentialStore::default());
        mem_store
            .save(&PersistedState {
                server_url: format!("http://{addr}"),
                access_token: Some("jwt-assist-caller".to_string()),
                user: Some(UserProfile {
                    user_id: "user-helper".to_string(),
                    account: "helper@example.com".to_string(),
                    display_name: "Helper".to_string(),
                }),
                allow_remote: false,
                quality: QualityPreset::Original,
                device_id: "ctrl-helper".to_string(),
                device_name: Some("Helper".to_string()),
            })
            .unwrap();

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.role = DeviceRole::ControllerOnly;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(cfg, mem_store.clone())
            .await
            .expect("start engine");

        let grant = SessionGrant {
            session_id: assist_session_id,
            target_device_id: "assist-host-1".to_string(),
            token: assist_token.to_string(),
            expires_at: Utc::now() + chrono::Duration::minutes(10),
            candidates: vec![ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "192.168.1.77:48189".to_string(),
                priority: 100,
            }],
            controller_spki_sha256: Some(spki.to_string()),
            allowed_permissions: SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    file_upload: true,
                    ..ToolPermission::none()
                },
            },
            revoked: false,
        };

        // Store on LiveStreamingController and verify one-time consumption + expiry filtering.
        let id = Arc::new(ClientIdentity::generate_ephemeral().expect("id"));
        let ctrl = LiveStreamingController::new(id, mem_store.clone(), None);
        ctrl.store_redeemed_assist_grant(AssistRedeemResponse {
            assist_id,
            target_device_id: "assist-host-1".to_string(),
            target_spki_sha256: Some(target_spki.to_string()),
            grant: grant.clone(),
        });
        assert!(ctrl
            .peek_redeemed_assist_grant("assist-host-1", Utc::now())
            .is_some());
        let consumed_from_cache = ctrl
            .take_redeemed_assist_grant("assist-host-1", Utc::now())
            .expect("must pop stored redeemed assist grant");
        assert_eq!(consumed_from_cache.grant.session_id, assist_session_id);
        assert!(
            ctrl.take_redeemed_assist_grant("assist-host-1", Utc::now())
                .is_none(),
            "redeemed assist grant must be consumed once"
        );

        let req = SessionRequest {
            target_device_id: "assist-host-1".to_string(),
            quality: QualityPreset::Original,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: Some("Helper".to_string()),
            controller_spki_sha256: Some(spki.to_string()),
            requested_permissions: Some(consumed_from_cache.grant.allowed_permissions),
        };

        let route_selector = UnifiedRouteSelector::new();
        let prep = prepare_session_route(
            &req,
            &engine,
            mem_store.as_ref(),
            &route_selector,
            None,
            None,
            "Assist Host",
            "ctrl-helper",
            spki,
            RemoteAuthPolicy::SameAccountRequired,
            DEFAULT_LINKPULSE_HTTP_PORT,
            DEFAULT_LINKPULSE_HTTPS_PORT,
            DEFAULT_LINKPULSE_LAN_CTRL_PORT,
            Some(target_spki.to_string()),
            Some(consumed_from_cache.grant.clone()),
            Some(&ctrl.consumed_assist_grants),
        )
        .await
        .expect("prepare_session_route must consume pre-redeemed assist grant");

        srv.await.unwrap();
        assert_eq!(prep.session_id, assist_session_id);
        assert!(prep.effective_permission.tools.file_upload);

        let paths = seen_paths.lock().unwrap().clone();
        assert_eq!(paths.len(), 1);
        assert!(
            paths[0].starts_with(&format!("POST /api/v1/sessions/{assist_session_id}/consume ")),
            "expected direct consume of assist grant, saw: {paths:?}"
        );

        // C12 single-consumption guarantee: re-entering prepare_session_route with the SAME
        // already-consumed assist grant MUST reuse the cached VerifiedConsumedGrant with ZERO
        // additional HTTP /consume calls (even after mock server stopped!).
        let prep_reused = prepare_session_route(
            &req,
            &engine,
            mem_store.as_ref(),
            &route_selector,
            None,
            None,
            "Assist Host",
            "ctrl-helper",
            spki,
            RemoteAuthPolicy::SameAccountRequired,
            DEFAULT_LINKPULSE_HTTP_PORT,
            DEFAULT_LINKPULSE_HTTPS_PORT,
            DEFAULT_LINKPULSE_LAN_CTRL_PORT,
            Some(target_spki.to_string()),
            Some(consumed_from_cache.grant.clone()),
            Some(&ctrl.consumed_assist_grants),
        )
        .await
        .expect("single-consumption cache must satisfy subsequent prepare without re-consuming");
        assert_eq!(prep_reused.session_id, assist_session_id);
        assert!(prep_reused.effective_permission.tools.file_upload);
        assert_eq!(
            seen_paths.lock().unwrap().len(),
            1,
            "C12 violation: redeemed assist grant must NEVER be consumed more than once"
        );

        // Revoking removes the cached consumed grant immediately so it cannot be reused.
        ctrl.remove_redeemed_assist_grant(assist_id, Some(assist_session_id));
        assert!(
            ctrl.consumed_assist_grant(assist_session_id, Utc::now()).is_none(),
            "C12: remove_redeemed_assist_grant must purge single-consume cache"
        );

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c12_single_consume_respects_bus_preconsumption_and_rejects_expired_server_expiry() {
        use linkpulse_core::storage::PersistedState;
        use linkpulse_core::{DeviceRole, EngineConfig};
        use linkpulse_proto::{QualityPreset, ToolPermission, UserProfile};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let spki = "spki-9999999999999999999999999999999999999999999999999999999999999999";
        let target_spki = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let now = Utc::now();

        let dir = std::env::temp_dir().join(format!("lp-stream-c12-single-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        // Mock Control Server returning an ALREADY-EXPIRED authoritative `expires_at` for expired test.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let expired_sid = Uuid::new_v4();
        let expired_resp = serde_json::to_string(&ConsumeSessionResponse {
            valid: true,
            session_id: expired_sid,
            target_device_id: "assist-host-2".to_string(),
            controller_spki_sha256: Some(spki.to_string()),
            allowed_permissions: SessionPermission::view_only(),
            expires_at: Some(now - chrono::Duration::seconds(5)),
        })
        .unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let text = String::from_utf8_lossy(&buf[..n]);
            assert!(
                text.to_ascii_lowercase()
                    .contains("authorization: bearer jwt-redeemer-user-b"),
                "C12: consume must authenticate with redeemer Bearer token"
            );
            let http = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                expired_resp.len(),
                expired_resp
            );
            sock.write_all(http.as_bytes()).await.unwrap();
        });

        let mem_store = Arc::new(MemoryCredentialStore::default());
        mem_store
            .save(&PersistedState {
                server_url: format!("http://{addr}"),
                access_token: Some("jwt-redeemer-user-b".to_string()),
                user: Some(UserProfile {
                    user_id: "user-b-redeemer".to_string(),
                    account: "userb@example.com".to_string(),
                    display_name: "User B".to_string(),
                }),
                allow_remote: false,
                quality: QualityPreset::Balanced,
                device_id: "ctrl-user-b".to_string(),
                device_name: Some("User B Laptop".to_string()),
            })
            .unwrap();

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.role = DeviceRole::ControllerOnly;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(cfg, mem_store.clone())
            .await
            .expect("start engine");

        let id = Arc::new(ClientIdentity::generate_ephemeral().expect("id"));
        let ctrl = LiveStreamingController::new(id, mem_store.clone(), None);
        let route_selector = UnifiedRouteSelector::new();

        // 1. Server-returned expired `consumed.expires_at` MUST fail closed!
        let expired_grant = SessionGrant {
            session_id: expired_sid,
            target_device_id: "assist-host-2".to_string(),
            token: "lpa_expired_srv_token".to_string(),
            expires_at: now + chrono::Duration::minutes(10),
            candidates: vec![ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "192.168.1.88:48189".to_string(),
                priority: 100,
            }],
            controller_spki_sha256: Some(spki.to_string()),
            allowed_permissions: SessionPermission::view_only(),
            revoked: false,
        };
        let req_expired = SessionRequest {
            target_device_id: "assist-host-2".to_string(),
            quality: QualityPreset::Balanced,
            view_only: true,
            virtual_display: false,
            client_width: 1280,
            client_height: 720,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: Some("User B Laptop".to_string()),
            controller_spki_sha256: Some(spki.to_string()),
            requested_permissions: Some(SessionPermission::view_only()),
        };
        let err = prepare_session_route(
            &req_expired,
            &engine,
            mem_store.as_ref(),
            &route_selector,
            None,
            None,
            "Assist Host 2",
            "ctrl-user-b",
            spki,
            RemoteAuthPolicy::SameAccountRequired,
            DEFAULT_LINKPULSE_HTTP_PORT,
            DEFAULT_LINKPULSE_HTTPS_PORT,
            DEFAULT_LINKPULSE_LAN_CTRL_PORT,
            Some(target_spki.to_string()),
            Some(expired_grant),
            Some(&ctrl.consumed_assist_grants),
        )
        .await
        .err()
        .expect("server-expired consumed.expires_at must fail closed");
        assert!(err.contains("过期"), "unexpected error: {err}");
        srv.await.unwrap();

        // 2. Grant already consumed via `:48191` bus (recorded on LiveStreamingController) MUST
        //    succeed in `prepare_session_route` WITHOUT touching the now-closed Control Server!
        let bus_sid = Uuid::new_v4();
        let bus_perms = SessionPermission {
            view: true,
            input: true,
            tools: ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            },
        };
        ctrl.record_consumed_assist_grant(VerifiedConsumedGrant {
            session_id: bus_sid,
            account_id: "user-b-redeemer".to_string(),
            target_device_id: "assist-host-2".to_string(),
            controller_spki_sha256: spki.to_string(),
            expires_at: now + chrono::Duration::minutes(5),
            proof_signature: format!("consumed:{bus_sid}:{spki}"),
            allowed_permissions: bus_perms,
            consumed_by_media: false,
        });
        let bus_grant = SessionGrant {
            session_id: bus_sid,
            target_device_id: "assist-host-2".to_string(),
            token: "lpa_already_consumed_by_bus".to_string(),
            expires_at: now + chrono::Duration::minutes(10),
            candidates: vec![ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "192.168.1.88:48189".to_string(),
                priority: 100,
            }],
            controller_spki_sha256: Some(spki.to_string()),
            allowed_permissions: bus_perms,
            revoked: false,
        };
        let req_bus = SessionRequest {
            requested_permissions: Some(bus_perms),
            view_only: false,
            ..req_expired
        };
        let prep_bus = prepare_session_route(
            &req_bus,
            &engine,
            mem_store.as_ref(),
            &route_selector,
            None,
            None,
            "Assist Host 2",
            "ctrl-user-b",
            spki,
            RemoteAuthPolicy::SameAccountRequired,
            DEFAULT_LINKPULSE_HTTP_PORT,
            DEFAULT_LINKPULSE_HTTPS_PORT,
            DEFAULT_LINKPULSE_LAN_CTRL_PORT,
            Some(target_spki.to_string()),
            Some(bus_grant),
            Some(&ctrl.consumed_assist_grants),
        )
        .await
        .expect("bus pre-consumed assist grant must reuse single-consume record cleanly");
        assert_eq!(prep_bus.session_id, bus_sid);
        assert!(prep_bus.effective_permission.tools.terminal);

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn c11_window_drop_requires_active_peer_and_file_upload_permission() {
        use linkpulse_proto::ToolPermission;

        // No active session -> rejected
        assert!(evaluate_window_drop_permission(false, false, true, "peer-1").is_err());
        // Empty target device ID -> rejected
        assert!(evaluate_window_drop_permission(true, false, true, "   ").is_err());
        // View-only -> rejected
        assert!(evaluate_window_drop_permission(true, true, true, "peer-1").is_err());
        // Missing FILE_UPLOAD permission -> rejected
        assert!(evaluate_window_drop_permission(true, false, false, "peer-1").is_err());
        // Active connected peer + non-view-only + FILE_UPLOAD -> returns live target_device_id
        assert_eq!(
            evaluate_window_drop_permission(true, false, true, "peer-1").expect("allowed"),
            "peer-1"
        );

        // Directional file_upload computation: download-only NEVER enables window drop upload!
        let download_only = SessionPermission {
            view: true,
            input: true,
            tools: ToolPermission {
                file_download: true,
                file_upload: false,
                ..ToolPermission::none()
            },
        };
        let upload_enabled = SessionPermission {
            view: true,
            input: true,
            tools: ToolPermission {
                file_upload: true,
                ..ToolPermission::none()
            },
        };
        assert!(!compute_effective_file_upload_permission(
            false,
            upload_enabled,
            Some(download_only),
            None
        ));
        assert!(!compute_effective_file_upload_permission(
            false,
            upload_enabled,
            Some(upload_enabled),
            Some(download_only)
        ));
        assert!(!compute_effective_file_upload_permission(
            true,
            upload_enabled,
            Some(upload_enabled),
            Some(upload_enabled)
        ));
        assert!(compute_effective_file_upload_permission(
            false,
            upload_enabled,
            Some(upload_enabled),
            Some(upload_enabled)
        ));
    }

    #[tokio::test]
    async fn c13_i16_targeted_disconnect_session_preserves_unrelated_sessions() {
        let id = Arc::new(ClientIdentity::generate_ephemeral().expect("id"));
        let ctrl = LiveStreamingController::from_identity(id);

        let unrelated_sid = Uuid::new_v4();
        let revoked_sid = Uuid::new_v4();
        let peer_spki = "spki-7777777777777777777777777777777777777777777777777777777777777777";

        // Register an unrelated in-flight session to the SAME peer SPKI.
        ctrl.register_test_pending_attempt_with_session(
            "peer-1",
            Some(unrelated_sid),
            Some(peer_spki),
        );

        // Disconnecting `revoked_sid` MUST NOT cancel `unrelated_sid` even though peer SPKI matches!
        assert!(
            !ctrl
                .disconnect_session(revoked_sid, "assist revoked")
                .await
        );
        assert!(!ctrl.is_test_pending_attempt_cancelled());
        assert!(
            !ctrl
                .disconnect_if_session_or_peer(
                    Some(revoked_sid),
                    Some("peer-1"),
                    Some(peer_spki),
                    "assist expired"
                )
                .await
        );
        assert!(!ctrl.is_test_pending_attempt_cancelled());

        // Disconnecting the matching `unrelated_sid` DOES cancel it cleanly.
        assert!(
            ctrl.disconnect_session(unrelated_sid, "targeted revoke")
                .await
        );
        assert!(ctrl.is_test_pending_attempt_cancelled());
    }

    #[tokio::test]
    async fn c12_and_n06_media_first_tags_consumed_by_media_and_account_switch_evicts_caches() {
        use linkpulse_core::storage::PersistedState;
        use linkpulse_core::{DeviceRole, EngineConfig};
        use linkpulse_proto::{AssistRedeemResponse, QualityPreset, ToolPermission, UserProfile};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = std::env::temp_dir().join(format!("lp-w6-c12-n06-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();

        let id = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let spki = id.spki_sha256().unwrap();
        let target_spki =
            "spki-5555555555555555555555555555555555555555555555555555555555555555";
        let now = Utc::now();
        let assist_id = Uuid::new_v4();
        let assist_sid = Uuid::new_v4();
        let assist_perms = SessionPermission {
            view: true,
            input: true,
            tools: ToolPermission {
                terminal: true,
                clipboard_read: true,
                clipboard_write: true,
                ..ToolPermission::none()
            },
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let consume_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let consume_hits_srv = Arc::clone(&consume_hits);
        let spki_srv = spki.clone();

        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            consume_hits_srv.fetch_add(1, Ordering::SeqCst);
            let body = serde_json::to_string(&ConsumeSessionResponse {
                valid: true,
                session_id: assist_sid,
                target_device_id: "assist-host-mf".to_string(),
                controller_spki_sha256: Some(spki_srv),
                allowed_permissions: assist_perms,
                expires_at: Some(now + chrono::Duration::minutes(5)),
            })
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });

        let mem_store = Arc::new(MemoryCredentialStore::default());
        mem_store
            .save(&PersistedState {
                server_url: format!("http://{addr}"),
                access_token: Some("jwt-account-alice".to_string()),
                user: Some(UserProfile {
                    user_id: "user-alice".to_string(),
                    account: "alice@example.com".to_string(),
                    display_name: "Alice".to_string(),
                }),
                allow_remote: false,
                quality: QualityPreset::Balanced,
                device_id: "ctrl-alice".to_string(),
                device_name: Some("Alice Laptop".to_string()),
            })
            .unwrap();

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.role = DeviceRole::ControllerOnly;
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.rtt_probe_interval = Duration::from_secs(60);
        let engine = LinkPulseEngine::start_with_store(cfg, mem_store.clone())
            .await
            .unwrap();

        let ctrl = LiveStreamingController::new(Arc::clone(&id), mem_store.clone(), None);
        let grant = SessionGrant {
            session_id: assist_sid,
            target_device_id: "assist-host-mf".to_string(),
            token: "lpa_single_use_media_first".to_string(),
            expires_at: now + chrono::Duration::minutes(5),
            candidates: vec![ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "192.168.1.99:48189".to_string(),
                priority: 100,
            }],
            controller_spki_sha256: Some(spki.clone()),
            allowed_permissions: assist_perms,
            revoked: false,
        };
        ctrl.store_redeemed_assist_grant_for_account(
            Some("user-alice"),
            AssistRedeemResponse {
                assist_id,
                target_device_id: "assist-host-mf".to_string(),
                target_spki_sha256: Some(target_spki.to_string()),
                grant: grant.clone(),
            },
        );

        let (verified, has_sig) = consume_redeemed_assist_grant_once(
            &grant,
            "assist-host-mf",
            &spki,
            true,
            &format!("http://{addr}"),
            Some("user-alice"),
            mem_store.as_ref(),
            Some(&ctrl.consumed_assist_grants),
        )
        .await
        .expect("media-first consume must succeed once");
        srv.await.unwrap();

        assert!(has_sig);
        assert_eq!(consume_hits.load(Ordering::SeqCst), 1);
        assert!(
            verified.consumed_by_media,
            "C12: media-first consumption MUST tag consumed_by_media = true"
        );
        let cached = ctrl
            .consumed_assist_grant_for_target(Some("user-alice"), "assist-host-mf", now)
            .expect("consumed grant must be visible for Account Alice");
        assert!(cached.consumed_by_media);
        assert_eq!(cached.session_id, assist_sid);

        // N06: Account switch to Bob MUST immediately evict Alice's redeemed & consumed caches!
        assert!(
            ctrl.consumed_assist_grant_for_account(Some("user-bob"), assist_sid, now)
                .is_none(),
            "N06 violation: Account Bob must never see Account Alice's consumed assist grant"
        );
        assert!(
            ctrl.take_redeemed_assist_grant_for_account(Some("user-bob"), "assist-host-mf", now)
                .is_none(),
            "N06 violation: Account Bob must never take Account Alice's redeemed assist grant"
        );
        // Switching back to Alice confirms prior caches were evicted cleanly, not merely hidden.
        assert!(ctrl
            .consumed_assist_grant_for_account(Some("user-alice"), assist_sid, now)
            .is_none());

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c12_and_n11_controller_spki_binding_and_secondary_tool_disconnect_isolation() {
        let id = Arc::new(ClientIdentity::generate_ephemeral().expect("gen client identity"));
        let controller_spki = id.spki_sha256().expect("controller spki");
        let wrong_host_spki =
            "spki-deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        assert!(!controller_spki.eq_ignore_ascii_case(wrong_host_spki));

        let mem_store = Arc::new(MemoryCredentialStore::default());
        let ctrl = LiveStreamingController::new(Arc::clone(&id), mem_store.clone(), None);
        assert_eq!(
            ctrl.client_identity().spki_sha256().unwrap(),
            controller_spki
        );

        let now = Utc::now();
        let base_grant = SessionGrant {
            session_id: Uuid::new_v4(),
            target_device_id: "assist-host-c12".to_string(),
            token: "lpa_c12_spki_check".to_string(),
            expires_at: now + chrono::Duration::minutes(5),
            candidates: Vec::new(),
            controller_spki_sha256: Some(controller_spki.clone()),
            allowed_permissions: SessionPermission::view_only(),
            revoked: false,
        };

        // 1. C12: Grant bound to a mismatched host SPKI MUST be rejected fail-closed.
        let mut wrong_spki_grant = base_grant.clone();
        wrong_spki_grant.controller_spki_sha256 = Some(wrong_host_spki.to_string());
        assert!(
            validate_session_grant_locally(
                &wrong_spki_grant,
                "assist-host-c12",
                &controller_spki,
                now
            )
            .is_err(),
            "C12: grant bound to wrong/host SPKI must fail local validation"
        );
        assert!(
            consume_redeemed_assist_grant_once(
                &wrong_spki_grant,
                "assist-host-c12",
                &controller_spki,
                false,
                "http://127.0.0.1:1",
                None,
                mem_store.as_ref(),
                Some(&ctrl.consumed_assist_grants),
            )
            .await
            .is_err(),
            "C12: redeemed assist grant bound to host SPKI instead of controller SPKI must fail closed"
        );

        // 2. C12: Redeemed assist grant with missing/empty controller SPKI MUST fail closed.
        let mut unbound_grant = base_grant.clone();
        unbound_grant.controller_spki_sha256 = None;
        assert!(
            consume_redeemed_assist_grant_once(
                &unbound_grant,
                "assist-host-c12",
                &controller_spki,
                false,
                "http://127.0.0.1:1",
                None,
                mem_store.as_ref(),
                Some(&ctrl.consumed_assist_grants),
            )
            .await
            .is_err(),
            "C12: redeemed assist grant without controller_spki_sha256 must fail closed"
        );

        // 3. C12: Redeemed assist grant bound to `client_identity().spki_sha256()` succeeds cleanly.
        let (verified, has_sig) = consume_redeemed_assist_grant_once(
            &base_grant,
            "assist-host-c12",
            &controller_spki,
            false,
            "http://127.0.0.1:1",
            None,
            mem_store.as_ref(),
            Some(&ctrl.consumed_assist_grants),
        )
        .await
        .expect("C12: grant bound to controller client SPKI must succeed");
        assert!(!has_sig);
        assert_eq!(verified.controller_spki_sha256, controller_spki);

        // 4. N11: `disconnect_if_session_or_peer` with a secondary tool `bus_session_id` (or nil
        //    session_id) MUST NEVER disconnect an active/pending parent media stream to the SAME
        //    peer! Only an exact `parent_media_sid` or `session_id == None` with matching peer may.
        let parent_media_sid = Uuid::new_v4();
        let secondary_tool_bus_sid = Uuid::new_v4();
        let peer_host_spki =
            "spki-abababababababababababababababababababababababababababababababab";

        // Verify `take_active_session_if_matching` preserves parent active session when queried
        // with a secondary tool bus_session_id.
        let active_slot = Mutex::new(Some(parent_media_sid));
        assert!(
            take_active_session_if_matching(&active_slot, secondary_tool_bus_sid, |&sid| sid)
                .is_none(),
            "N11: secondary tool bus_session_id must never take parent active media session"
        );
        assert_eq!(*active_slot.lock().unwrap(), Some(parent_media_sid));
        assert_eq!(
            take_active_session_if_matching(&active_slot, parent_media_sid, |&sid| sid),
            Some(parent_media_sid)
        );

        // Verify `disconnect_if_session_or_peer` against pending parent media attempt.
        ctrl.register_test_pending_attempt_with_session(
            "assist-host-c12",
            Some(parent_media_sid),
            Some(peer_host_spki),
        );
        assert!(
            !ctrl
                .disconnect_if_session_or_peer(
                    Some(secondary_tool_bus_sid),
                    Some("assist-host-c12"),
                    Some(peer_host_spki),
                    "secondary tool expired",
                )
                .await,
            "N11: secondary tool bus_session_id must NEVER disconnect parent media stream even when peer matches"
        );
        assert!(!ctrl.is_test_pending_attempt_cancelled());

        assert!(
            !ctrl
                .disconnect_if_session_or_peer(
                    Some(Uuid::nil()),
                    Some("assist-host-c12"),
                    Some(peer_host_spki),
                    "nil session id",
                )
                .await,
            "N11: Some(Uuid::nil()) must never fall through to peer disconnect"
        );
        assert!(!ctrl.is_test_pending_attempt_cancelled());

        // Exact `parent_media_sid` DOES disconnect cleanly.
        assert!(
            ctrl.disconnect_if_session_or_peer(
                Some(parent_media_sid),
                Some("assist-host-c12"),
                Some(peer_host_spki),
                "parent media revoked",
            )
            .await
        );
        assert!(ctrl.is_test_pending_attempt_cancelled());

        // `session_id == None` with matching peer DOES disconnect cleanly.
        ctrl.register_test_pending_attempt_with_session(
            "assist-host-c12",
            Some(parent_media_sid),
            Some(peer_host_spki),
        );
        assert!(
            ctrl.disconnect_if_session_or_peer(
                None,
                Some("assist-host-c12"),
                None,
                "peer revoked",
            )
            .await
        );
        assert!(ctrl.is_test_pending_attempt_cancelled());
    }

    #[test]
    fn w13_c13_tracked_session_ids_promotion_race_never_misses_pending_to_active_transition() {
        use std::sync::{
            atomic::{AtomicBool, Ordering},
            mpsc, Arc, Mutex,
        };

        let identity = Arc::new(ClientIdentity::generate_ephemeral().expect("gen identity"));
        let ctrl = LiveStreamingController::from_identity(identity);
        let sid = Uuid::new_v4();

        // Direct controller snapshot reflects pending attempt immediately and drops once cancelled.
        ctrl.register_test_pending_attempt_with_session("peer-promo", Some(sid), None);
        assert_eq!(ctrl.tracked_session_ids(), vec![sid]);

        // Order-discriminating two-thread deterministic interleaving harness:
        // Whichever read (`pending` or `active`) executes FIRST immediately signals a promoter
        // thread and waits for the exact production promotion sequence
        // (`active` installed FIRST -> `pending` cleared SECOND) to complete BEFORE the
        // second read runs!
        //
        // - Pending-first (`collect_pending_then_active_session_ids`): 1st read sees `Some(sid)`
        //   in pending, promotion moves `sid` to active, 2nd read sees `Some(sid)` -> `vec![sid]`.
        // - Buggy active-first order: 1st read sees `None` in active, promotion clears pending,
        //   2nd read sees `None` -> `vec![]` (deterministically caught!).
        let run_interleaving = |use_pending_first: bool| -> Vec<Uuid> {
            let s = Uuid::new_v4();
            let pending_slot = Arc::new(Mutex::new(Some(s)));
            let active_slot = Arc::new(Mutex::new(None::<Uuid>));
            let promoted = Arc::new(AtomicBool::new(false));
            let (trigger_tx, trigger_rx) = mpsc::sync_channel::<()>(1);
            let (done_tx, done_rx) = mpsc::sync_channel::<()>(1);

            let p_prom = Arc::clone(&pending_slot);
            let a_prom = Arc::clone(&active_slot);
            let promoter = std::thread::spawn(move || {
                trigger_rx.recv().expect("await 1st read");
                // Exact production order in `start_session`: install active BEFORE clearing pending.
                *a_prom.lock().unwrap() = Some(s);
                *p_prom.lock().unwrap() = None;
                done_tx.send(()).expect("signal promotion complete");
            });

            let maybe_promote_after_first_read = {
                let promoted = Arc::clone(&promoted);
                let trigger_tx = trigger_tx.clone();
                let done_rx = Arc::new(Mutex::new(done_rx));
                move || {
                    if !promoted.swap(true, Ordering::AcqRel) {
                        trigger_tx.send(()).expect("trigger promotion");
                        done_rx
                            .lock()
                            .unwrap()
                            .recv()
                            .expect("wait promotion before 2nd read");
                    }
                }
            };

            let read_pending = {
                let p = Arc::clone(&pending_slot);
                let hook = maybe_promote_after_first_read.clone();
                move || {
                    let v = *p.lock().unwrap();
                    hook();
                    v
                }
            };
            let read_active = {
                let a = Arc::clone(&active_slot);
                let hook = maybe_promote_after_first_read;
                move || {
                    let v = *a.lock().unwrap();
                    hook();
                    v
                }
            };

            let captured = if use_pending_first {
                collect_pending_then_active_session_ids(read_pending, read_active)
            } else {
                // Buggy reversed read order (active first, pending second) for negative proof:
                let mut out = Vec::with_capacity(2);
                if let Some(a) = read_active().filter(|id| !id.is_nil()) {
                    out.push(a);
                }
                if let Some(p) = read_pending().filter(|id| !id.is_nil()) {
                    if !out.contains(&p) {
                        out.push(p);
                    }
                }
                out
            };
            promoter.join().unwrap();
            if use_pending_first {
                assert_eq!(captured, vec![s]);
            }
            captured
        };

        // Pending-first deterministically captures the promoting session across the barrier.
        assert_eq!(run_interleaving(true).len(), 1);
        // Reversing read order to active-first deterministically misses it on the EXACT same harness!
        assert!(
            run_interleaving(false).is_empty(),
            "harness sanity check: active-first order MUST miss a session promoted between reads"
        );
    }

    #[tokio::test]
    async fn w14_c13_atomic_sessionless_fallback_synchronizes_with_set_session_id_and_never_touches_active() {
        use std::sync::{mpsc, Arc, Barrier, Mutex};

        let identity = Arc::new(ClientIdentity::generate_ephemeral().expect("gen identity"));
        let ctrl = Arc::new(LiveStreamingController::from_identity(identity));
        let same_peer = "same-peer-w14-c13";
        let sid_a_revoked = Uuid::new_v4();
        let sid_b_replacement = Uuid::new_v4();

        // 1. Genuinely sessionless pending attempt targeting `same_peer` IS cancelled.
        ctrl.register_test_pending_attempt_with_session(same_peer, None, None);
        assert!(ctrl.cancel_pending_for_revoked_session_or_sessionless_peer(
            sid_a_revoked,
            &[same_peer.to_string()],
            &[]
        ));
        assert!(ctrl.is_test_pending_attempt_cancelled());

        // 2. Same-peer replacement attempt bound to `sid_b_replacement` is NEVER cancelled.
        ctrl.register_test_pending_attempt_with_session(same_peer, Some(sid_b_replacement), None);
        // Holding `ctrl.active.lock()` on this thread also proves at runtime that
        // `cancel_pending_for_revoked_session_or_sessionless_peer` NEVER locks or touches `self.active`!
        {
            let _active_guard = ctrl.active.lock().unwrap();
            assert!(!ctrl.cancel_pending_for_revoked_session_or_sessionless_peer(
                sid_a_revoked,
                &[same_peer.to_string()],
                &[]
            ));
        }
        assert!(!ctrl.is_test_pending_attempt_cancelled());

        // 3. Deterministic synchronization against `set_session_id`:
        //    (a) `set_session_id(Some(B))` before fallback -> fallback returns false, not cancelled.
        let tok_bound_first = Arc::new(AttemptCancelToken::new(
            Uuid::new_v4(),
            same_peer.to_string(),
        ));
        tok_bound_first.set_session_id(Some(sid_b_replacement));
        assert!(!tok_bound_first.cancel_if_session_or_sessionless_matching_peer(
            sid_a_revoked,
            &[same_peer.to_string()],
            &[]
        ));
        assert!(!tok_bound_first.is_cancelled());

        //    (b) Fallback before `set_session_id(Some(B))` -> cancels while genuinely sessionless.
        let tok_cancel_first = Arc::new(AttemptCancelToken::new(
            Uuid::new_v4(),
            same_peer.to_string(),
        ));
        assert!(tok_cancel_first.cancel_if_session_or_sessionless_matching_peer(
            sid_a_revoked,
            &[same_peer.to_string()],
            &[]
        ));
        assert!(tok_cancel_first.is_cancelled());
        tok_cancel_first.set_session_id(Some(sid_b_replacement));
        assert!(tok_cancel_first.is_cancelled());

        //    (c) 200-trial concurrent race between `set_session_id(Some(B))` and
        //        `cancel_pending_for_revoked_session_or_sessionless_peer(sid_a)`: atomic mutual
        //        exclusion holds on every trial!
        for _ in 0..200 {
            let sid_race = Uuid::new_v4();
            let token = Arc::new(AttemptCancelToken::new(
                Uuid::new_v4(),
                same_peer.to_string(),
            ));
            ctrl.register_pending_attempt(Arc::clone(&token));
            let barrier = Arc::new(Barrier::new(2));

            let tok_setter = Arc::clone(&token);
            let b_setter = Arc::clone(&barrier);
            let setter = std::thread::spawn(move || {
                b_setter.wait();
                tok_setter.set_session_id(Some(sid_race));
            });

            barrier.wait();
            let cancelled = ctrl.cancel_pending_for_revoked_session_or_sessionless_peer(
                sid_a_revoked,
                &[same_peer.to_string()],
                &[],
            );
            setter.join().unwrap();

            if cancelled {
                assert!(token.is_cancelled());
            } else {
                assert!(
                    !token.is_cancelled(),
                    "C13 violation: non-cancelling fallback left replacement token cancelled"
                );
                assert_eq!(
                    token.session_id(),
                    Some(sid_race),
                    "C13 violation: fallback skipped without observing bound replacement session_id"
                );
            }
        }

        // 4. Deterministic promotion-between-fallback-checks interleaving:
        //    Revocation of session A runs `disconnect_session(A)` (returns false).
        //    BEFORE the fallback runs, a second thread deterministically promotes same-peer
        //    replacement B (`active` installed -> `pending_attempt` cleared).
        //    Fallback then runs with `same_peer` and MUST NOT touch active B!
        let token_b = Arc::new(AttemptCancelToken::new(
            Uuid::new_v4(),
            same_peer.to_string(),
        ));
        token_b.set_session_id(Some(sid_b_replacement));
        ctrl.register_pending_attempt(Arc::clone(&token_b));

        let simulated_active: Arc<Mutex<Option<(Uuid, String)>>> = Arc::new(Mutex::new(None));
        let (start_promo_tx, start_promo_rx) = mpsc::sync_channel::<()>(1);
        let (promo_done_tx, promo_done_rx) = mpsc::sync_channel::<()>(1);

        let ctrl_prom = Arc::clone(&ctrl);
        let active_prom = Arc::clone(&simulated_active);
        let promoter = std::thread::spawn(move || {
            start_promo_rx.recv().unwrap();
            // Exact production promotion order: install active FIRST, then clear pending slot.
            *active_prom.lock().unwrap() = Some((sid_b_replacement, same_peer.to_string()));
            if let Ok(mut g) = ctrl_prom.pending_attempt.lock() {
                *g = None;
            }
            promo_done_tx.send(()).unwrap();
        });

        // Step 1: Primary session-scoped disconnect for older revoked `sid_a_revoked`.
        let disconnected_by_sid = ctrl.disconnect_session(sid_a_revoked, "older session revoked").await;
        assert!(!disconnected_by_sid);

        // Step 2: Deterministically force same-peer replacement B promotion right between
        // primary disconnect and fallback check!
        start_promo_tx.send(()).unwrap();
        promo_done_rx.recv().unwrap();
        promoter.join().unwrap();

        // Step 3: Run atomic fallback while holding `ctrl.active` lock to prove
        // active state is completely untouched and replacement B survives unscathed.
        {
            let _active_guard = ctrl.active.lock().unwrap();
            assert!(!ctrl.cancel_pending_for_revoked_session_or_sessionless_peer(
                sid_a_revoked,
                &[same_peer.to_string()],
                &[]
            ));
        }
        assert!(!token_b.is_cancelled());
        assert_eq!(
            *simulated_active.lock().unwrap(),
            Some((sid_b_replacement, same_peer.to_string())),
            "C13: same-peer replacement session B promoted between fallback checks MUST remain intact"
        );
    }

    #[tokio::test]
    async fn w15_c13_disconnect_bind_revoked_a_fallback_cancels_a_and_preserves_replacement_b() {
        use linkpulse_core::engine::EngineConfig;
        use std::sync::Arc;

        let identity = Arc::new(ClientIdentity::generate_ephemeral().expect("gen identity"));
        let ctrl = LiveStreamingController::from_identity(identity);
        let same_peer = "same-peer-w15-bind-race";
        let sid_a_revoked = Uuid::new_v4();
        let sid_b_replacement = Uuid::new_v4();

        // Part 1: Deterministic `disconnect_session(A) -> bind(A) -> fallback` interleaving:
        // Pending attempt starts sessionless -> `disconnect_session(A)` misses -> attempt binds
        // exact revoked `sid_a_revoked` -> fallback atomically cancels it!
        let tok_a = Arc::new(AttemptCancelToken::new(
            Uuid::new_v4(),
            same_peer.to_string(),
        ));
        ctrl.register_pending_attempt(Arc::clone(&tok_a));
        assert!(!ctrl.disconnect_session(sid_a_revoked, "revoked").await);
        tok_a.set_session_id(Some(sid_a_revoked));
        assert!(
            ctrl.cancel_pending_for_revoked_session_or_sessionless_peer(
                sid_a_revoked,
                &[same_peer.to_string()],
                &[]
            ),
            "C13: fallback MUST cancel pending attempt that acquired exact revoked session_id A between disconnect_session(A) and fallback!"
        );
        assert!(tok_a.is_cancelled());

        // Part 2: Deterministic `disconnect_session(A) -> bind(B) -> fallback` interleaving:
        // Pending attempt starts sessionless -> `disconnect_session(A)` misses -> attempt binds
        // replacement `sid_b_replacement` for the EXACT SAME PEER -> fallback MUST preserve B!
        let tok_b = Arc::new(AttemptCancelToken::new(
            Uuid::new_v4(),
            same_peer.to_string(),
        ));
        ctrl.register_pending_attempt(Arc::clone(&tok_b));
        assert!(!ctrl.disconnect_session(sid_a_revoked, "revoked").await);
        tok_b.set_session_id(Some(sid_b_replacement));
        assert!(
            !ctrl.cancel_pending_for_revoked_session_or_sessionless_peer(
                sid_a_revoked,
                &[same_peer.to_string()],
                &[]
            ),
            "C13: fallback MUST NOT cancel same-peer replacement B that bound between disconnect_session(A) and fallback!"
        );
        assert!(!tok_b.is_cancelled());

        // Part 3: Real `LinkPulseEngine` post-bind revocation check (`bind_session_id_and_check_revoked`):
        // Even if the ENTIRE revocation event completed BEFORE `start_session` bound `sid_a_revoked`,
        // `bind_session_id_and_check_revoked` immediately observes `engine.is_session_revoked(A)`,
        // cancels the token, and refuses to proceed — while unrevoked replacement B succeeds!
        let dir = std::env::temp_dir().join(format!("lp-w15-c13-bind-{}", Uuid::new_v4()));
        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");

        engine.record_and_broadcast_session_grant_revoked(
            sid_a_revoked,
            same_peer.to_string(),
            None,
            Some("revoked before bind".to_string()),
        );

        let tok_late_a = Arc::new(AttemptCancelToken::new(
            Uuid::new_v4(),
            same_peer.to_string(),
        ));
        assert!(
            !bind_session_id_and_check_revoked(&tok_late_a, sid_a_revoked, |s| {
                engine.is_session_revoked(s)
            }),
            "C13: post-bind revocation check MUST abort attempt when engine already recorded sid_a_revoked!"
        );
        assert!(tok_late_a.is_cancelled());

        let tok_live_b = Arc::new(AttemptCancelToken::new(
            Uuid::new_v4(),
            same_peer.to_string(),
        ));
        assert!(
            bind_session_id_and_check_revoked(&tok_live_b, sid_b_replacement, |s| {
                engine.is_session_revoked(s)
            }),
            "C13: unrevoked same-peer replacement B MUST proceed cleanly past post-bind check!"
        );
        assert!(!tok_live_b.is_cancelled());
        assert_eq!(tok_live_b.session_id(), Some(sid_b_replacement));

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lan_interactive_sas_exchange_uses_tls13_and_resolves_split_cert_media_spki() {
        use std::net::SocketAddr;
        use linkpulse_core::{
            foundation::tls::{generate_self_signed_identity, BusTlsServerConfig},
            LanPairHostMetadata, LanPairingServer,
        };
        use linkpulse_proto::{EngineOtpTicket, HostRuntimeStatus, LanPairDecision, LocalHostState};

        struct SplitCertOtpHostControl {
            media_spki: String,
        }

        #[async_trait::async_trait]
        impl HostControlContract for SplitCertOtpHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                let mut st = HostRuntimeStatus::unsupported("split-cert-sas");
                st.allow_remote = true;
                st.engine_installed = true;
                st.engine_running = true;
                st.host_spki_sha256 = Some(self.media_spki.clone());
                Ok(st)
            }
            async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, linkpulse_core::HostControlError> {
                self.status().await
            }
            async fn issue_engine_otp(
                &self,
                _client_name: &str,
            ) -> Result<EngineOtpTicket, linkpulse_core::HostControlError> {
                Ok(EngineOtpTicket {
                    pin: "6248".to_string(),
                    passphrase: "tls13-sas-split-cert-passphrase".to_string(),
                    expires_at: Utc::now() + chrono::Duration::seconds(180),
                    host_spki_sha256: Some(self.media_spki.clone()),
                })
            }
            async fn submit_engine_pin(&self, _pin: &str, _client_name: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn list_clients(&self) -> Result<Vec<linkpulse_proto::PairedEngineClient>, linkpulse_core::HostControlError> {
                Ok(Vec::new())
            }
            async fn update_client_permission(
                &self,
                _uuid: &str,
                _perm: LinkPulsePermission,
                _always_vdisp: bool,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _uuid: &str) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(
                &self,
                _kind: linkpulse_proto::PermissionKind,
            ) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), linkpulse_core::HostControlError> {
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("lp-streaming-tls-sas-{}", Uuid::new_v4()));
        let host_trust = Arc::new(TrustStore::open(&dir).expect("trust store"));
        let client_identity = Arc::new(ClientIdentity::generate_ephemeral().expect("client id"));
        let bus_tls_id =
            generate_self_signed_identity("mac-host", &["127.0.0.1", "localhost"]).unwrap();
        let bus_spki = bus_tls_id.spki_sha256.clone();
        let media_spki =
            "spki-7777777777777777777777777777777777777777777777777777777777777777".to_string();
        assert_ne!(bus_spki, media_spki);

        let mut meta = LanPairHostMetadata::new(
            "mac-host",
            "fireworksdeMacBook-Air",
            DeviceOs::Macos,
            "127.0.0.1",
            bus_spki.clone(),
        );
        meta.allow_remote = true;

        let cipher: Arc<dyn OtpEnvelopeCipher> =
            Arc::new(RsaOaepOtpCipher::new(Arc::clone(&client_identity)));
        let (incoming_tx, mut incoming_rx) = tokio::sync::mpsc::unbounded_channel();
        let server = LanPairingServer::bind_tls(
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            BusTlsServerConfig {
                identity: bus_tls_id,
                require_client_auth: false,
            },
            meta,
            host_trust,
            Arc::new(SplitCertOtpHostControl {
                media_spki: media_spki.clone(),
            }),
            Some(cipher),
            None,
            Some(incoming_tx),
        )
        .await
        .expect("bind TLS 1.3 pairing server");

        let server_for_approve = Arc::clone(&server);
        let approve_task = tokio::spawn(async move {
            let ev = incoming_rx.recv().await.expect("receive SAS event");
            server_for_approve
                .respond_pair_request(ev.request_id, LanPairDecision::ApproveFullControl)
                .await
                .expect("approve SAS");
        });

        let local_host = LocalHostState {
            allow_remote: true,
            local_ip: "127.0.0.1".to_string(),
            host_port: DEFAULT_LINKPULSE_HTTP_PORT,
            active_sessions: 0,
            probe_port: 0,
            device_id: "win-ctrl".to_string(),
            device_name: "Win Desktop".to_string(),
            mac_address: None,
        };
        let (_cancel_tx, mut cancel_rx) = tokio::sync::watch::channel(false);

        let exchange = execute_lan_interactive_sas_exchange(
            &client_identity,
            &local_host,
            false,
            "fireworksdeMacBook-Air",
            "127.0.0.1",
            server.port(),
            |_, _| {},
            &mut cancel_rx,
        )
        .await
        .expect("TLS 1.3 interactive SAS exchange must succeed against TLS :48191 server");

        approve_task.await.expect("approve task");
        assert_eq!(exchange.bus_spki_sha256, bus_spki);
        assert_eq!(exchange.expected_media_spki_sha256, media_spki);
        assert_eq!(exchange.otp.pin, "6248");
        assert_eq!(exchange.otp.passphrase, "tls13-sas-split-cert-passphrase");

        // Also verify split-cert Apollo pin resolution helper.
        assert_eq!(
            resolve_expected_media_spki_for_host(
                Some(&media_spki),
                Some(&bus_spki),
                None,
            )
            .unwrap()
            .as_deref(),
            Some(media_spki.as_str())
        );
        assert_eq!(
            resolve_expected_media_spki_for_host(
                None,
                Some(&bus_spki),
                Some(&media_spki),
            )
            .unwrap()
            .as_deref(),
            Some(media_spki.as_str())
        );
        assert_eq!(
            resolve_expected_media_spki_for_host(None, Some(&bus_spki), None)
                .unwrap()
                .as_deref(),
            Some(bus_spki.as_str())
        );

        server.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn classify_stream_info_distinguishes_stopped_engine_from_firewall_timeout() {
        let make_banner = |allow_remote: bool, engine_running: Option<bool>| {
            linkpulse_proto::LanHostBanner {
                contract_version: linkpulse_proto::HOST_CONTRACT_VERSION,
                device_id: "win-host".to_string(),
                device_name: "fireworks".to_string(),
                os: DeviceOs::Windows,
                arch: "x86_64".to_string(),
                allow_remote,
                auth_policy: linkpulse_proto::RemoteAuthPolicy::SameAccountPreferred,
                account_hash: None,
                host_spki_sha256: "spki-1234".to_string(),
                stream_http_port: 48189,
                stream_https_port: 48184,
                lan_ctrl_port: 48191,
                engine_running,
                low_power_mode_enabled: false,
                capabilities: linkpulse_proto::HostCapabilities::default(),
            }
        };

        // 1. Windows Stealth Mode drops SYN on closed :48189 when engine crashed -> timeout error,
        //    but live banner reports engine_running == Some(false) -> MUST report engine_exited,
        //    NOT misleading Windows Firewall Public profile error.
        let stopped_banner = make_banner(true, Some(false));
        let hint = classify_stream_info_unreachable_hint(
            "fireworks",
            "192.168.5.8",
            48191,
            48189,
            true,
            Some(&stopped_banner),
            "operation timed out",
        );
        assert_eq!(hint.signal, "engine_exited");
        assert!(hint.message.contains("内置串流引擎当前未运行"));
        assert!(!hint.message.contains("防火墙"));

        // 2. Host disabled remote control -> host_disabled.
        let disabled_banner = make_banner(false, Some(false));
        let hint = classify_stream_info_unreachable_hint(
            "fireworks",
            "192.168.5.8",
            48191,
            48189,
            true,
            Some(&disabled_banner),
            "operation timed out",
        );
        assert_eq!(hint.signal, "host_disabled");
        assert!(hint.message.contains("已关闭「允许本机被远程」"));

        // 3. macOS lowercase "Connection refused (os error 61)" -> engine_exited.
        let unknown_banner = make_banner(true, None);
        let hint = classify_stream_info_unreachable_hint(
            "fireworks",
            "192.168.5.8",
            48191,
            48189,
            true,
            Some(&unknown_banner),
            "tcp connect error: Connection refused (os error 61)",
        );
        assert_eq!(hint.signal, "engine_exited");

        // 4. Engine IS running on Windows host but :48189 timed out -> genuine firewall hint.
        let running_banner = make_banner(true, Some(true));
        let hint = classify_stream_info_unreachable_hint(
            "fireworks",
            "192.168.5.8",
            48191,
            48189,
            true,
            Some(&running_banner),
            "operation timed out",
        );
        assert_eq!(hint.signal, "connection_timeout");
        assert!(hint.message.contains("Windows 防火墙"));

        // 5. Neither :48191 nor :48189 reachable -> generic offline/wake hint.
        let hint = classify_stream_info_unreachable_hint(
            "fireworks",
            "192.168.5.8",
            48191,
            48189,
            true,
            None,
            "operation timed out",
        );
        assert_eq!(hint.action, "retry_or_wake_device");
    }

    #[test]
    fn validate_color_mode_rejects_local_unsupported_yuv444_even_when_host_advertises_444() {
        let res = validate_color_mode_supported(
            ColorMode::TrueColor444,
            SCM_H264_HIGH8_444 | SCM_HEVC_REXT8_444 | SCM_HEVC_REXT10_444,
        );
        assert!(
            res.is_err(),
            "local NV12/P010 renderer must reject 4:4:4 before starting or reconfiguring stream"
        );
        assert!(validate_color_mode_supported(ColorMode::Standard420, 0).is_ok());
    }

    #[test]
    fn desktop_native_video_bridge_uses_pull_decode_delivery_mode() {
        assert_eq!(
            VideoDeliveryMode::PullDecode.renderer_capabilities()
                & linkpulse_stream::ffi::CAPABILITY_PULL_RENDERER,
            linkpulse_stream::ffi::CAPABILITY_PULL_RENDERER
        );
        assert_eq!(
            VideoDeliveryMode::PullDecode.renderer_capabilities()
                & linkpulse_stream::ffi::CAPABILITY_DIRECT_SUBMIT,
            0
        );
    }
}
