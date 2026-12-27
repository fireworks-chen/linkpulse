use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc, Mutex, OnceLock, Weak,
    },
    time::Duration,
};

use chrono::Utc;
use linkpulse_core::{
    compute_sas_code, fetch_lan_host_banner, poll_lan_pair_status, request_lan_pair,
    sas_envelope_context, EngineEvent, LanDirectTransport, LinkPulseEngine, OtpEnvelopeCipher,
    PreparedRoute, RouteRequest, TransportLayer, TrustOrigin, TrustStore, TrustedHostRecord,
};
use linkpulse_player_native::{
    active_backend, NativePlayerConfig, NativePlayerError, NativePlayerWindow,
    NativeSessionDescriptor, NativeVideoCodec, PlayerControlEvent, PlayerInputEvent,
};
use linkpulse_proto::{
    CandidateType, ConnectionCandidate, DeviceOs, LanPairRequest, LanPairStatus, PermissionPreset,
    SessionRequest, SignalingMessage, VideoCodec, DEFAULT_LINKPULSE_HTTPS_PORT,
    DEFAULT_LINKPULSE_HTTP_PORT, DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use linkpulse_stream::{
    ffi::{
        MODIFIER_ALT, MODIFIER_CTRL, MODIFIER_EXTENDED, SCM_HEVC, VIDEO_FORMAT_MASK_AV1,
        VIDEO_FORMAT_MASK_H264, VIDEO_FORMAT_MASK_H265,
    },
    ApolloClient, AudioSampleSink, ClientIdentity, ConnectionEventListener, MoonlightSession,
    PairingCrypto, ServerInfo, StreamConfig, StreamError, VideoFrameSink, VideoFrameType,
    VideoSetupInfo, DR_NEED_IDR, DR_OK,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::otp_cipher::RsaOaepOtpCipher;

const VK_CONTROL: i16 = 0x11;
const VK_MENU: i16 = 0x12;
const VK_DELETE: i16 = 0x2E;

const MIN_STREAM_DIMENSION: u32 = 320;
const MAX_STREAM_WIDTH: u32 = 7680;
const MAX_STREAM_HEIGHT: u32 = 7680;
const MIN_STREAM_FPS: u32 = 15;
const MAX_STREAM_FPS: u32 = 240;

#[derive(Clone, Serialize)]
pub struct SessionStatusEvent {
    pub session_id: String,
    pub target_device_id: String,
    pub phase: String,
    pub message: String,
}

#[derive(Clone, Serialize)]
pub struct SessionEndedEvent {
    pub session_id: String,
    pub target_device_id: String,
    pub reason: String,
}

struct ActiveStreamSession {
    descriptor: NativeSessionDescriptor,
    moonlight_epoch: u64,
    player: Arc<NativePlayerWindow>,
    moonlight: Arc<Mutex<Option<MoonlightSession>>>,
    apollo: ApolloClient,
    /// Immutable ownership flag set at session creation (`!request.view_only`).
    /// Runtime `ToggleViewOnly` only locks input & updates UI state and MUST NOT alter whether
    /// disconnecting cancels the remote host desktop session.
    owns_host_session: bool,
    _route: PreparedRoute,
    telemetry_task: JoinHandle<()>,
}

impl ActiveStreamSession {
    fn shutdown_sync(&self) {
        self.telemetry_task.abort();
        if let Ok(mut guard) = self.moonlight.lock() {
            if let Some(session) = guard.take() {
                session.stop();
            }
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
        if should_cancel_host_on_disconnect(owns_host_session) {
            if let Some(apollo) = apollo_opt {
                let _ = apollo.cancel_session().await;
            }
        } else {
            tracing::info!(
                %session_id,
                moonlight_epoch,
                "Non-owning (view-only) session disconnected; preserving active host desktop session"
            );
        }
    }
}

struct HandshakeCancelGuard {
    slot: Arc<Mutex<Option<Arc<AtomicBool>>>>,
    token: Arc<AtomicBool>,
}

impl Drop for HandshakeCancelGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.slot.lock() {
            if guard
                .as_ref()
                .is_some_and(|existing| Arc::ptr_eq(existing, &self.token))
            {
                *guard = None;
            }
        }
    }
}

pub struct LiveStreamingController {
    identity: Arc<ClientIdentity>,
    active: Arc<Mutex<Option<ActiveStreamSession>>>,
    pending_handshake_cancel: Arc<Mutex<Option<Arc<AtomicBool>>>>,
}

impl LiveStreamingController {
    #[allow(dead_code)]
    pub fn init(data_dir: &Path) -> Result<Self, String> {
        let identity = ClientIdentity::load_or_generate(data_dir)
            .map_err(|err| format!("初始化客户端证书身份失败: {err}"))?;
        Ok(Self::from_identity(Arc::new(identity)))
    }

    pub fn from_identity(identity: Arc<ClientIdentity>) -> Self {
        Self {
            identity,
            active: Arc::new(Mutex::new(None)),
            pending_handshake_cancel: Arc::new(Mutex::new(None)),
        }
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

    pub async fn start_session(
        &self,
        mut request: SessionRequest,
        engine: &Arc<LinkPulseEngine>,
        trust_store: &Arc<TrustStore>,
        app_handle: AppHandle,
    ) -> Result<NativeSessionDescriptor, String> {
        // Cleanly tear down any prior active stream before establishing a new one.
        self.stop_session().await;

        let local_host = engine.local_host_state();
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
        // Security invariant (P1 first-trust poisoning guard):
        // Only trust SPKI fingerprints already persisted in local `TrustStore`. NEVER treat
        // unauthenticated LAN discovery or plaintext HTTP `:48191` banner SPKIs as verified trust.
        let trusted_spki = trusted_host
            .as_ref()
            .map(|h| h.spki_sha256.clone())
            .filter(|s| is_valid_spki_pin(s));

        // Attach persistent client certificate identity for pairing & trust checks.
        request.client_cert_pem = Some(self.identity.cert_pem().to_string());
        request.client_unique_id = Some(self.identity.unique_id().to_string());
        request.client_name = Some(local_host.device_name.clone());

        // Prepare route via TransportLayer::prepare_route, smoothly falling back to
        // zero-account LAN direct routes whenever not logged in or Control Server is offline.
        let (session_id, prepared_route, has_control_signaling) = prepare_session_route(
            &request,
            engine,
            target_device.as_ref(),
            trusted_host.as_ref(),
            &device_name,
            http_port,
            https_port,
            lan_ctrl_port,
            trusted_spki.clone(),
        )
        .await?;

        let host_ip = prepared_route.dial_host.clone();

        tracing::info!(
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
            "Prepared route for native GPU streaming"
        );

        emit_status(
            &app_handle,
            session_id,
            &request.target_device_id,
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

        if let Some(ref spki) = trusted_spki {
            apollo = apollo.with_pinned_server_spki(spki.clone());
        }

        let (mut server_info, mut mtls_https_verified) =
            match fetch_server_info_tracking_mtls(&apollo).await {
                Ok(res) => res,
                Err(err) => {
                    let err_str = err.to_string();
                    let is_refused = err_str.contains("ConnectionRefused")
                        || err_str.contains("10061")
                        || err_str.contains("拒绝");
                    if fetch_lan_host_banner(&host_ip, prepared_route.lan_ctrl_port)
                        .await
                        .is_ok()
                    {
                        if is_refused {
                            return Err(format!(
                                "目标主机 {device_name}（{host_ip}）控制口 :{} 可达，但串流引擎端口 :{} 被拒绝连接（目标机器的内置串流引擎尚未安装或未启动；若对方是在源码 dev 模式运行，请先部署本机串流引擎二进制，并在对方「偏好设置」里查看本机被控状态/权限）。（原始错误: {err}）",
                                prepared_route.lan_ctrl_port, prepared_route.stream_http_port
                            ));
                        }
                        let target_is_windows = target_device
                            .as_ref()
                            .map(|d| d.os == DeviceOs::Windows)
                            .unwrap_or(true);
                        let fw_hint = if target_is_windows {
                            "Windows 防火墙在「公用网络」下拦截了内置串流引擎端口 48189/48184。请在被控 Windows 上将当前网络改为「专用网络」，或以管理员 PowerShell 放行 TCP 48184,48189,48210 与 UDP 48198-48200,48210 后重试"
                        } else {
                            "目标主机防火墙可能拦截了串流端口 48189/48184，请检查对方系统防火墙设置后重试"
                        };
                        return Err(format!(
                            "目标主机 {device_name}（{host_ip}）控制口 :{} 可达，但串流口 :{} 连接超时（{fw_hint}）。（原始错误: {err}）",
                            prepared_route.lan_ctrl_port, prepared_route.stream_http_port
                        ));
                    }
                    return Err(format!(
                        "无法连接目标主机的远程串流服务 ({host_ip}:{}): {err}",
                        prepared_route.stream_http_port
                    ));
                }
            };

        if server_info.https_port != 0 && server_info.https_port != apollo.https_port() {
            apollo.set_https_port(server_info.https_port);
            if apollo.pinned_server_spki().is_some() {
                match apollo.server_info_https().await {
                    Ok(https_info) => {
                        server_info = https_info;
                        mtls_https_verified = true;
                    }
                    Err(err @ StreamError::CertificatePinMismatch { .. }) => {
                        return Err(format!("目标主机证书指纹校验失败: {err}"));
                    }
                    Err(_) => {}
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
                let pairing = run_lan_interactive_sas_pairing(
                    &apollo,
                    &self.identity,
                    &local_host,
                    &request,
                    &device_name,
                    &host_ip,
                    &prepared_route,
                    session_id,
                    &app_handle,
                )
                .await?;

                server_info = apollo
                    .server_info_https()
                    .await
                    .map_err(|err| format!("局域网配对后校验主机信息失败: {err}"))?;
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

                let _ = trust_store.upsert_host(TrustedHostRecord {
                    device_id: request.target_device_id.clone(),
                    name: device_name.clone(),
                    os: host_os,
                    spki_sha256: pairing.server_spki_sha256,
                    origin: TrustOrigin::LanInteractive,
                    last_known_addr: Some(host_ip.clone()),
                    stream_http_port: Some(prepared_route.stream_http_port),
                    stream_https_port: Some(prepared_route.stream_https_port),
                    lan_ctrl_port: Some(prepared_route.lan_ctrl_port),
                    mac_address: host_mac,
                    account_id: None,
                    trusted_at: Utc::now(),
                    last_connected_at: Some(Utc::now()),
                });
                let _ = app_handle.emit("linkpulse://devices-updated", engine.devices());
            } else {
                emit_status(
                    &app_handle,
                    session_id,
                    &request.target_device_id,
                    "pairing",
                    format!("正在与 {device_name} 完成自动信任配对…"),
                );

                let mut pair_events = engine.subscribe();
                let engine_for_pin = Arc::clone(engine);
                let target_id = request.target_device_id.clone();
                let client_name = local_host.device_name.clone();
                let client_uid = self.identity.unique_id().to_string();

                let pairing = apollo
                    .pair_with_pin_callback(move |pin| async move {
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
                    })
                    .await
                    .map_err(|err| format!("自动配对失败: {err}"))?;

                server_info = apollo
                    .server_info_https()
                    .await
                    .map_err(|err| format!("配对后校验主机信息失败: {err}"))?;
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

                let _ = trust_store.upsert_host(TrustedHostRecord {
                    device_id: request.target_device_id.clone(),
                    name: device_name.clone(),
                    os: host_os,
                    spki_sha256: pairing.server_spki_sha256,
                    origin: TrustOrigin::SameAccount,
                    last_known_addr: Some(host_ip.clone()),
                    stream_http_port: Some(prepared_route.stream_http_port),
                    stream_https_port: Some(prepared_route.stream_https_port),
                    lan_ctrl_port: Some(prepared_route.lan_ctrl_port),
                    mac_address: host_mac,
                    account_id: engine.auth_state().user.map(|u| u.user_id),
                    trusted_at: Utc::now(),
                    last_connected_at: Some(Utc::now()),
                });
                let _ = app_handle.emit("linkpulse://devices-updated", engine.devices());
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
                let _ = trust_store.upsert_host(TrustedHostRecord {
                    device_id: request.target_device_id.clone(),
                    name: device_name.clone(),
                    os: host_os,
                    spki_sha256: spki,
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
                });
                let _ = app_handle.emit("linkpulse://devices-updated", engine.devices());
            }
        }

        // Guard: require a verified SPKI pin before launching any mTLS streaming session.
        if apollo.pinned_server_spki().is_none() || !mtls_https_verified {
            return Err(format!(
                "尚未完成与 {device_name} 的 HTTPS mTLS 证书指纹验证，已中止本次连接"
            ));
        }

        emit_status(
            &app_handle,
            session_id,
            &request.target_device_id,
            "launching",
            format!("正在为 {device_name} 启动远程桌面会话…"),
        );

        let app_id = apollo
            .find_desktop_app_id()
            .await
            .map_err(|err| format!("获取远端桌面应用列表失败: {err}"))?
            .ok_or_else(|| "远端主机未配置可用的桌面入口".to_string())?;

        let negotiated_codec = negotiate_stream_codec(
            server_info.server_codec_mode_support,
            target_device
                .as_ref()
                .map(|d| d.capabilities.codecs.as_slice()),
        );
        let native_codec =
            NativeVideoCodec::from_proto_codec(negotiated_codec).unwrap_or(NativeVideoCodec::H264);

        let mut stream_cfg = StreamConfig::from_preset(host_ip.clone(), request.quality)
            .with_remote_route(
                prepared_route.is_remote,
                Some(prepared_route.mtu_packet_size as u32),
            );
        sanitize_stream_video_params(
            &mut stream_cfg,
            request.client_width,
            request.client_height,
            request.client_fps,
            target_device.as_ref().map(|d| d.capabilities.max_fps),
        );
        stream_cfg.virtual_display = request.virtual_display;
        stream_cfg.chroma_444 = false;
        stream_cfg.codec = negotiated_codec;

        let (rikey, rikey_id) = PairingCrypto::generate_rikey_and_id()
            .map_err(|err| format!("生成会话加密密钥失败: {err}"))?;

        let owns_host_session = !request.view_only;
        let launch_plan = decide_host_session_launch(
            request.view_only,
            server_info.current_game,
            app_id,
            stream_cfg.virtual_display,
            server_info.virtual_display_capable,
        );

        let launch = match launch_plan {
            HostLaunchPlan::CancelAndLaunch => {
                tracing::info!(
                    %session_id,
                    stale_app_id = server_info.current_game,
                    target_app_id = app_id,
                    virtual_display = stream_cfg.virtual_display,
                    "Cancelling incompatible host session before launching fresh desktop stream"
                );
                let _ = apollo.cancel_session().await;
                tokio::time::sleep(Duration::from_millis(350)).await;
                apollo.launch(app_id, &stream_cfg, &rikey, rikey_id).await
            }
            HostLaunchPlan::LaunchOrResume => {
                apollo
                    .launch_or_resume(app_id, &stream_cfg, &rikey, rikey_id)
                    .await
            }
        }
        .map_err(|err| format!("启动远程桌面会话失败: {err}"))?;

        tracing::info!(
            %session_id,
            app_id,
            resumed = launch.resumed,
            width = stream_cfg.width,
            height = stream_cfg.height,
            fps = stream_cfg.fps,
            codec = ?stream_cfg.codec,
            virtual_display = stream_cfg.virtual_display,
            owns_host_session,
            rtsp_url = %launch.session_url,
            "Host accepted desktop launch/resume"
        );

        let moonlight_slot: Arc<Mutex<Option<MoonlightSession>>> = Arc::new(Mutex::new(None));
        // Security/memory invariant (P0-7): store a Weak handle in `player_slot` so
        // `player -> on_control -> player_slot` never forms a strong reference cycle.
        let player_slot: Arc<OnceLock<Weak<NativePlayerWindow>>> = Arc::new(OnceLock::new());
        let handshake_cancelled = Arc::new(AtomicBool::new(false));
        let view_only_flag = Arc::new(AtomicBool::new(request.view_only));
        let audio_enabled = Arc::new(AtomicBool::new(stream_cfg.audio_enabled));
        let frame_counter = Arc::new(AtomicU64::new(0));
        let active_width = Arc::new(AtomicU32::new(stream_cfg.width));
        let active_height = Arc::new(AtomicU32::new(stream_cfg.height));

        // Wire native OS input events directly to moonlight-common-c (`LiSend*`),
        // strictly hard-gated by `view_only_flag`.
        let input_session = Arc::clone(&moonlight_slot);
        let view_only_for_input = Arc::clone(&view_only_flag);
        let on_input: Arc<dyn Fn(PlayerInputEvent) + Send + Sync> = Arc::new(move |evt| {
            if !should_forward_input(&view_only_for_input) {
                return;
            }
            let Ok(guard) = input_session.lock() else {
                return;
            };
            let Some(ref session) = *guard else {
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

        let active_for_ctrl = Arc::clone(&self.active);
        let audio_for_ctrl = Arc::clone(&audio_enabled);
        let view_only_for_ctrl = Arc::clone(&view_only_flag);
        let player_for_ctrl = Arc::clone(&player_slot);
        let moonlight_for_ctrl = Arc::clone(&moonlight_slot);
        let handshake_cancelled_for_ctrl = Arc::clone(&handshake_cancelled);
        let handle_for_ctrl = app_handle.clone();
        let ctrl_target_id = request.target_device_id.clone();

        let on_control: Arc<dyn Fn(PlayerControlEvent) + Send + Sync> = Arc::new(move |evt| {
            match evt {
                PlayerControlEvent::Disconnect | PlayerControlEvent::WindowClosed => {
                    // Signal immediately so an in-flight `MoonlightSession::start` tears down
                    // cleanly on completion rather than leaking a zombie stream.
                    handshake_cancelled_for_ctrl.store(true, Ordering::Release);

                    let active_ref = Arc::clone(&active_for_ctrl);
                    let handle = handle_for_ctrl.clone();
                    let target_id = ctrl_target_id.clone();
                    tauri::async_runtime::spawn(async move {
                        let taken = take_active_session_if_matching(
                            &active_ref,
                            session_id,
                            |s| s.descriptor.session_id,
                        );
                        if let Some(sess) = taken {
                            shutdown_active_session(sess, true).await;
                            let _ = handle.emit(
                                "linkpulse://session-ended",
                                SessionEndedEvent {
                                    session_id: session_id.to_string(),
                                    target_device_id: target_id,
                                    reason: "已断开远程会话".to_string(),
                                },
                            );
                        }
                    });
                }
                PlayerControlEvent::ToggleAudio(enabled) => {
                    audio_for_ctrl.store(enabled, Ordering::Release);
                    if let Some(player) = player_for_ctrl.get().and_then(Weak::upgrade) {
                        player.set_audio_enabled(enabled);
                    }
                }
                PlayerControlEvent::ToggleViewOnly(enabled) => {
                    view_only_for_ctrl.store(enabled, Ordering::Release);
                    if let Some(player) = player_for_ctrl.get().and_then(Weak::upgrade) {
                        player.set_view_only(enabled);
                    }
                    if let Ok(mut guard) = active_for_ctrl.lock() {
                        if let Some(sess) = guard.as_mut() {
                            if sess.descriptor.session_id == session_id {
                                // Only update UI descriptor; `sess.owns_host_session` stays immutable.
                                sess.descriptor.view_only = enabled;
                            }
                        }
                    }
                    let _ = handle_for_ctrl.emit(
                        "linkpulse://session-status",
                        SessionStatusEvent {
                            session_id: session_id.to_string(),
                            target_device_id: ctrl_target_id.clone(),
                            phase: "view_only".to_string(),
                            message: if enabled {
                                "已切换为仅观看模式（键鼠输入已锁定）".to_string()
                            } else {
                                "已恢复完整控制模式".to_string()
                            },
                        },
                    );
                }
                PlayerControlEvent::SendCtrlAltDel => {
                    if !should_forward_input(&view_only_for_ctrl) {
                        let _ = handle_for_ctrl.emit(
                            "linkpulse://session-status",
                            SessionStatusEvent {
                                session_id: session_id.to_string(),
                                target_device_id: ctrl_target_id.clone(),
                                phase: "notice".to_string(),
                                message: "当前为仅观看模式，无法发送 Ctrl+Alt+Del".to_string(),
                            },
                        );
                        return;
                    }
                    let sent = moonlight_for_ctrl
                        .lock()
                        .ok()
                        .and_then(|g| g.as_ref().map(send_ctrl_alt_del_sequence))
                        .map(|res| res.is_ok())
                        .unwrap_or(false);
                    let _ = handle_for_ctrl.emit(
                        "linkpulse://session-status",
                        SessionStatusEvent {
                            session_id: session_id.to_string(),
                            target_device_id: ctrl_target_id.clone(),
                            phase: "notice".to_string(),
                            message: if sent {
                                "已向远端桌面发送 Ctrl+Alt+Del".to_string()
                            } else {
                                "发送 Ctrl+Alt+Del 失败：远程输入通道未就绪".to_string()
                            },
                        },
                    );
                }
                PlayerControlEvent::CycleQuality => {
                    let _ = handle_for_ctrl.emit(
                        "linkpulse://session-status",
                        SessionStatusEvent {
                            session_id: session_id.to_string(),
                            target_device_id: ctrl_target_id.clone(),
                            phase: "notice".to_string(),
                            message: "可在主界面切换画质预设后重新连接生效".to_string(),
                        },
                    );
                }
                PlayerControlEvent::ToggleVirtualDisplay(_) => {}
            }
        });

        let player = Arc::new(
            NativePlayerWindow::open(NativePlayerConfig {
                session_id,
                device_name: device_name.clone(),
                width: stream_cfg.width,
                height: stream_cfg.height,
                fps: stream_cfg.fps,
                codec: native_codec,
                view_only: request.view_only,
                virtual_display: request.virtual_display,
                on_input,
                on_control,
            })
            .map_err(|err| match err {
                NativePlayerError::UnsupportedPlatform(_) => {
                    "当前平台的原生 GPU 串流窗口尚未就绪，请检查平台驱动或安装完整版客户端"
                        .to_string()
                }
                other => format!("创建原生 GPU 串流窗口失败: {other}"),
            })?,
        );
        let _ = player_slot.set(Arc::downgrade(&player));

        if let Ok(mut pending) = self.pending_handshake_cancel.lock() {
            *pending = Some(Arc::clone(&handshake_cancelled));
        }
        let _handshake_guard = HandshakeCancelGuard {
            slot: Arc::clone(&self.pending_handshake_cancel),
            token: Arc::clone(&handshake_cancelled),
        };

        let video_sink: Arc<dyn VideoFrameSink> = Arc::new(NativeVideoBridge {
            player: Arc::clone(&player),
            frame_counter: Arc::clone(&frame_counter),
            width: Arc::clone(&active_width),
            height: Arc::clone(&active_height),
        });
        let audio_sink: Arc<dyn AudioSampleSink> = Arc::new(NativeAudioBridge {
            player: Arc::clone(&player),
            audio_enabled: Arc::clone(&audio_enabled),
        });
        let listener: Arc<dyn ConnectionEventListener> = Arc::new(NativeConnectionBridge {
            session_id,
            target_device_id: request.target_device_id.clone(),
            app_handle: app_handle.clone(),
            active: Arc::clone(&self.active),
        });

        let server_info_owned = server_info.clone();
        let rtsp_url = launch.session_url.clone();
        let stream_cfg_for_start = stream_cfg.clone();
        let started = tokio::task::spawn_blocking(move || {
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
        .map_err(|err| format!("启动串流线程异常: {err}"))?;

        let moonlight = match started {
            Ok(session) => session,
            Err(err) => {
                let player_for_close = Arc::clone(&player);
                let _ = tokio::task::spawn_blocking(move || player_for_close.close()).await;
                if should_cancel_host_on_disconnect(owns_host_session) {
                    let _ = apollo.cancel_session().await;
                }
                return Err(format!("建立远程串流连接失败: {err}"));
            }
        };

        let moonlight_epoch = moonlight.epoch();

        // If the user closed the window or requested stop while `MoonlightSession::start` was
        // handshaking, tear down immediately off the Tokio worker thread to avoid zombie sessions.
        if handshake_cancelled.load(Ordering::Acquire) || player.is_closed() {
            tracing::info!(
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
            if should_cancel_host_on_disconnect(owns_host_session) {
                let _ = apollo.cancel_session().await;
            }
            return Err("远程会话在建立完成前已取消".to_string());
        }

        if let Ok(mut guard) = moonlight_slot.lock() {
            *guard = Some(moonlight);
        }

        // Background 1 Hz telemetry loop updating the native floating HUD pill with real metrics:
        // - Unmeasured RTT reports `0` (native HUD renders `--ms`, never fake `1ms`).
        // - FPS prioritizes `player.rendered_frame_count()` real presented-frame delta
        //   (dropping cleanly to `0` on stall/disconnect, never fabricating `fallback_fps`).
        let player_for_hud = Arc::clone(&player);
        let moonlight_for_hud = Arc::clone(&moonlight_slot);
        let frames_for_hud = Arc::clone(&frame_counter);
        let width_for_hud = Arc::clone(&active_width);
        let height_for_hud = Arc::clone(&active_height);
        let telemetry_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            let mut prev_rendered = player_for_hud.rendered_frame_count();
            let mut prev_submitted = frames_for_hud.load(Ordering::Relaxed);
            let mut tick_count: u32 = 0;
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if player_for_hud.is_closed() {
                    break;
                }
                tick_count = tick_count.saturating_add(1);
                let current_rendered = player_for_hud.rendered_frame_count();
                let current_submitted = frames_for_hud.load(Ordering::Relaxed);
                let measured_rtt = moonlight_for_hud
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().and_then(|s| s.estimated_rtt_ms()));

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
                if tick_count <= 5 || (tick_count % 15) == 0 {
                    tracing::info!(
                        tick = tick_count,
                        rtt_ms = rtt,
                        fps,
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
                player_for_hud.update_telemetry(rtt, fps, w, h);
            }
        });

        let descriptor = NativeSessionDescriptor {
            session_id,
            target_device_id: request.target_device_id.clone(),
            quality: request.quality,
            backend: active_backend(),
            view_only: request.view_only,
            virtual_display: request.virtual_display,
        };

        let candidate_session = ActiveStreamSession {
            descriptor: descriptor.clone(),
            moonlight_epoch,
            player,
            moonlight: moonlight_slot,
            apollo,
            owns_host_session,
            _route: prepared_route,
            telemetry_task,
        };

        // Re-check cancellation under `self.active` lock so a disconnect racing right between
        // handshake completion and slot insertion can never leave a zombie session behind.
        let aborted_session = {
            if let Ok(mut guard) = self.active.lock() {
                if handshake_cancelled.load(Ordering::Acquire) || candidate_session.player.is_closed()
                {
                    Some(candidate_session)
                } else {
                    *guard = Some(candidate_session);
                    None
                }
            } else {
                Some(candidate_session)
            }
        };

        if let Some(sess) = aborted_session {
            shutdown_active_session(sess, true).await;
            return Err("远程会话在建立完成前已取消".to_string());
        }

        emit_status(
            &app_handle,
            session_id,
            &request.target_device_id,
            "streaming",
            format!("已打开原生 GPU 串流窗口 · {device_name}"),
        );

        Ok(descriptor)
    }

    pub async fn stop_session(&self) {
        if let Ok(guard) = self.pending_handshake_cancel.lock() {
            if let Some(ref token) = *guard {
                token.store(true, Ordering::Release);
            }
        }

        let taken = self.active.lock().ok().and_then(|mut g| g.take());
        if let Some(sess) = taken {
            shutdown_active_session(sess, true).await;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn prepare_session_route(
    request: &SessionRequest,
    engine: &Arc<LinkPulseEngine>,
    target_device: Option<&linkpulse_proto::DeviceInfo>,
    trusted_host: Option<&linkpulse_core::TrustedHostRecord>,
    device_name: &str,
    http_port: u16,
    https_port: u16,
    lan_ctrl_port: u16,
    expected_host_spki: Option<String>,
) -> Result<(Uuid, PreparedRoute, bool), String> {
    let mut candidates: Vec<ConnectionCandidate> = Vec::new();
    let mut session_id = Uuid::new_v4();
    let mut has_control_signaling = false;

    if engine.auth_state().authenticated {
        match engine.request_session_grant(request).await {
            Ok((grant, _resolved)) => {
                session_id = grant.session_id;
                has_control_signaling = true;
                candidates.extend(grant.candidates);
            }
            Err(err) => {
                tracing::warn!(
                    target_device = %request.target_device_id,
                    error = %err,
                    "Control Server session grant failed; smoothly falling back to direct LAN route"
                );
            }
        }
    }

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
                candidates.push(ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: formatted,
                    priority: 95,
                });
            }
        }
    }

    let mut route_req = RouteRequest::new(request.target_device_id.clone(), candidates);
    route_req.stream_http_port = http_port;
    route_req.stream_https_port = https_port;
    route_req.lan_ctrl_port = lan_ctrl_port;
    route_req.expected_host_spki = expected_host_spki;

    let prepared = LanDirectTransport
        .prepare_route(&route_req)
        .await
        .map_err(|err| format!("无法为 {device_name} 准备局域网连接路由: {err}"))?;

    Ok((session_id, prepared, has_control_signaling))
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
    request_virtual_display: bool,
    host_virtual_display_capable: Option<bool>,
) -> HostLaunchPlan {
    if view_only || current_game == 0 {
        return HostLaunchPlan::LaunchOrResume;
    }

    let app_mismatch = target_app_id <= 0 || current_game != (target_app_id as u32);
    let requires_virtual_display_switch =
        request_virtual_display && host_virtual_display_capable != Some(false);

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

#[allow(clippy::too_many_arguments)]
async fn run_lan_interactive_sas_pairing(
    apollo: &ApolloClient,
    identity: &Arc<ClientIdentity>,
    local_host: &linkpulse_proto::LocalHostState,
    request: &SessionRequest,
    device_name: &str,
    host_ip: &str,
    prepared_route: &PreparedRoute,
    session_id: Uuid,
    app_handle: &AppHandle,
) -> Result<linkpulse_stream::PairingResult, String> {
    let client_spki = identity
        .spki_sha256()
        .map_err(|err| format!("计算本机证书指纹失败: {err}"))?;
    let pair_request_id = Uuid::new_v4();
    let client_nonce = Uuid::new_v4().simple().to_string();
    let requested_permission = if request.view_only {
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

    let pair_resp = request_lan_pair(host_ip, prepared_route.lan_ctrl_port, &req)
        .await
        .map_err(|err| {
            format!(
                "尚未与 {device_name} 完成局域网信任配对（发起互动配对失败：{err}），请点击「添加设备」通过扫码或 6 位信任码完成配对"
            )
        })?;

    let expected_sas = compute_sas_code(
        &client_spki,
        &pair_resp.host_spki_sha256,
        &client_nonce,
        &pair_resp.host_nonce,
    );
    if expected_sas != pair_resp.sas_code {
        return Err("局域网安全核验码（SAS）校验不匹配，已中止配对以防中间人攻击".to_string());
    }

    let envelope = if pair_resp.status == LanPairStatus::Approved {
        emit_status(
            app_handle,
            session_id,
            &request.target_device_id,
            "pairing",
            format!("正在与 {device_name} 自动建立信任并连接…"),
        );
        pair_resp
            .otp_envelope
            .ok_or_else(|| "目标主机已批准配对但未返回凭据信封".to_string())?
    } else {
        emit_status(
            app_handle,
            session_id,
            &request.target_device_id,
            "pairing",
            format!(
                "请在 {device_name} 确认连接请求（安全码 {}，等待对方点同意…）",
                pair_resp.sas_code
            ),
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            if tokio::time::Instant::now() >= deadline {
                return Err(format!(
                    "等待 {device_name} 确认配对超时，请重试或点击「添加设备」使用 6 位信任码"
                ));
            }
            tokio::time::sleep(Duration::from_millis(600)).await;
            let status =
                poll_lan_pair_status(host_ip, prepared_route.lan_ctrl_port, pair_resp.request_id)
                    .await
                    .map_err(|err| format!("轮询局域网配对状态失败: {err}"))?;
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
        &pair_resp.host_spki_sha256,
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

    let expected_prefix = is_valid_spki_pin(&pair_resp.host_spki_sha256)
        .then_some(pair_resp.host_spki_sha256.as_str());

    apollo
        .pair_with_otp(&otp.pin, &otp.passphrase, expected_prefix)
        .await
        .map_err(|err| format!("完成局域网 mTLS 证书配对失败: {err}"))
}

fn should_forward_input(view_only: &AtomicBool) -> bool {
    !view_only.load(Ordering::Acquire)
}

fn should_cancel_host_on_disconnect(owns_host_session: bool) -> bool {
    owns_host_session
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
    advertised_codecs: Option<&[VideoCodec]>,
) -> VideoCodec {
    negotiate_stream_codec_with_local(
        server_codec_mode_support,
        advertised_codecs,
        linkpulse_player_native::supports_video_codec,
    )
}

fn negotiate_stream_codec_with_local<F: Fn(VideoCodec) -> bool>(
    server_codec_mode_support: i32,
    advertised_codecs: Option<&[VideoCodec]>,
    local_supports: F,
) -> VideoCodec {
    if server_codec_mode_support != 0 {
        if (server_codec_mode_support & SCM_HEVC) != 0 && local_supports(VideoCodec::Hevc) {
            return VideoCodec::Hevc;
        }
        return VideoCodec::H264;
    }

    if let Some(codecs) = advertised_codecs {
        if codecs.contains(&VideoCodec::Hevc) && local_supports(VideoCodec::Hevc) {
            return VideoCodec::Hevc;
        }
        if codecs.contains(&VideoCodec::H264) {
            return VideoCodec::H264;
        }
    }

    if local_supports(VideoCodec::Hevc) {
        VideoCodec::Hevc
    } else {
        VideoCodec::H264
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

struct NativeVideoBridge {
    player: Arc<NativePlayerWindow>,
    frame_counter: Arc<AtomicU64>,
    width: Arc<AtomicU32>,
    height: Arc<AtomicU32>,
}

impl VideoFrameSink for NativeVideoBridge {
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
        let codec = if (video_format & VIDEO_FORMAT_MASK_AV1) != 0 {
            NativeVideoCodec::Av1
        } else if (video_format & VIDEO_FORMAT_MASK_H265) != 0 {
            NativeVideoCodec::Hevc
        } else if (video_format & VIDEO_FORMAT_MASK_H264) != 0 {
            NativeVideoCodec::H264
        } else {
            tracing::warn!(
                video_format = format_args!("0x{:x}", video_format),
                "Unrecognized Moonlight video_format"
            );
            return DR_OK;
        };

        let result = self
            .player
            .submit_video_annex_b(codec, frame_type.is_idr(), payload, pts_us);
        let prev = self.frame_counter.load(Ordering::Relaxed);
        match result {
            Ok(()) => {
                let n = self.frame_counter.fetch_add(1, Ordering::Relaxed) + 1;
                if n <= 3 {
                    tracing::info!(
                        frame = n,
                        ?codec,
                        is_idr = frame_type.is_idr(),
                        bytes = payload.len(),
                        "Submitted video frame to native GPU decoder"
                    );
                }
                DR_OK
            }
            Err(NativePlayerError::NeedIdr) => {
                if prev == 0 {
                    tracing::info!(
                        ?codec,
                        is_idr = frame_type.is_idr(),
                        bytes = payload.len(),
                        "Decoder requested IDR keyframe"
                    );
                }
                DR_NEED_IDR
            }
            Err(err) => {
                static ERR_COUNT: AtomicU64 = AtomicU64::new(0);
                let c = ERR_COUNT.fetch_add(1, Ordering::Relaxed);
                if c < 10 || (c % 120) == 0 {
                    tracing::warn!(
                        ?codec,
                        is_idr = frame_type.is_idr(),
                        bytes = payload.len(),
                        error = %err,
                        "Native GPU video frame submit failed"
                    );
                }
                DR_OK
            }
        }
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
        static AUDIO_ERRS: AtomicU64 = AtomicU64::new(0);
        if let Err(err) = self.player.submit_opus_packet(payload) {
            let c = AUDIO_ERRS.fetch_add(1, Ordering::Relaxed);
            if c < 10 || (c % 200) == 0 {
                tracing::warn!(
                    bytes = payload.len(),
                    toc = format_args!("0x{:02x}", payload.first().copied().unwrap_or(0)),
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
    app_handle: AppHandle,
    active: Arc<Mutex<Option<ActiveStreamSession>>>,
}

impl ConnectionEventListener for NativeConnectionBridge {
    fn stage_failed(&self, _stage: i32, stage_name: &str, error_code: i32) {
        tracing::warn!(
            session_id = %self.session_id,
            stage_name,
            error_code,
            "Moonlight connection stage failed"
        );
    }

    fn connection_terminated(&self, error_code: i32) {
        tracing::info!(
            session_id = %self.session_id,
            error_code,
            "Moonlight stream terminated"
        );
        let active_ref = Arc::clone(&self.active);
        let handle = self.app_handle.clone();
        let sid = self.session_id;
        let target_id = self.target_device_id.clone();
        tauri::async_runtime::spawn(async move {
            let taken =
                take_active_session_if_matching(&active_ref, sid, |s| s.descriptor.session_id);
            if let Some(sess) = taken {
                shutdown_active_session(sess, false).await;
                let _ = handle.emit(
                    "linkpulse://session-ended",
                    SessionEndedEvent {
                        session_id: sid.to_string(),
                        target_device_id: target_id,
                        reason: if error_code == 0 {
                            "远程会话已结束".to_string()
                        } else {
                            format!("远程连接中断 (code {error_code})")
                        },
                    },
                );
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

fn emit_status(
    handle: &AppHandle,
    session_id: Uuid,
    target_device_id: &str,
    phase: &str,
    message: String,
) {
    let _ = handle.emit(
        "linkpulse://session-status",
        SessionStatusEvent {
            session_id: session_id.to_string(),
            target_device_id: target_device_id.to_string(),
            phase: phase.to_string(),
            message,
        },
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_view_only_blocks_all_input() {
        let view_only = AtomicBool::new(true);
        assert!(!should_forward_input(&view_only));
        assert!(!should_cancel_host_on_disconnect(false));

        view_only.store(false, Ordering::Release);
        assert!(should_forward_input(&view_only));
        assert!(should_cancel_host_on_disconnect(true));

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
        assert!(should_cancel_host_on_disconnect(owns_when_full));

        // Toggling view-only on locks input, but MUST NOT strip host session ownership.
        runtime_view_only.store(true, Ordering::Release);
        assert!(!should_forward_input(&runtime_view_only));
        assert!(should_cancel_host_on_disconnect(owns_when_full));

        // Session started as view-only (`view_only = true`) NEVER owns the host session,
        // even if runtime view_only state changes.
        let owns_when_view_only = false;
        let runtime_view_only_2 = AtomicBool::new(true);
        runtime_view_only_2.store(false, Ordering::Release);
        assert!(!should_cancel_host_on_disconnect(owns_when_view_only));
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
            decide_host_session_launch(true, 100, 200, true, Some(true)),
            HostLaunchPlan::LaunchOrResume
        );
        // No running game -> standard launch_or_resume.
        assert_eq!(
            decide_host_session_launch(false, 0, 100, true, Some(true)),
            HostLaunchPlan::LaunchOrResume
        );
        // Same app already running without virtual display switch -> prefer launch_or_resume.
        assert_eq!(
            decide_host_session_launch(false, 100, 100, false, Some(true)),
            HostLaunchPlan::LaunchOrResume
        );
        // Same app already running and host lacks virtual display -> prefer launch_or_resume.
        assert_eq!(
            decide_host_session_launch(false, 100, 100, true, Some(false)),
            HostLaunchPlan::LaunchOrResume
        );
        // App mismatch on interactive control -> cancel incompatible app and launch cleanly.
        assert_eq!(
            decide_host_session_launch(false, 999, 100, false, Some(true)),
            HostLaunchPlan::CancelAndLaunch
        );
        // Virtual display switch requested on capable host -> cancel and relaunch cleanly.
        assert_eq!(
            decide_host_session_launch(false, 100, 100, true, Some(true)),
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
    fn codec_negotiation_respects_host_and_local_capabilities() {
        let both = |c: VideoCodec| matches!(c, VideoCodec::H264 | VideoCodec::Hevc);
        let h264_only = |c: VideoCodec| matches!(c, VideoCodec::H264);

        assert_eq!(
            negotiate_stream_codec_with_local(SCM_HEVC, None, both),
            VideoCodec::Hevc
        );
        assert_eq!(
            negotiate_stream_codec_with_local(SCM_HEVC, None, h264_only),
            VideoCodec::H264
        );
        assert_eq!(
            negotiate_stream_codec_with_local(linkpulse_stream::ffi::SCM_H264, None, both),
            VideoCodec::H264
        );
        assert_eq!(
            negotiate_stream_codec_with_local(0, Some(&[VideoCodec::Hevc, VideoCodec::H264]), both),
            VideoCodec::Hevc
        );
        assert_eq!(
            negotiate_stream_codec_with_local(
                0,
                Some(&[VideoCodec::Hevc, VideoCodec::H264]),
                h264_only
            ),
            VideoCodec::H264
        );
        assert_eq!(
            negotiate_stream_codec_with_local(0, Some(&[VideoCodec::H264]), both),
            VideoCodec::H264
        );
    }
}
