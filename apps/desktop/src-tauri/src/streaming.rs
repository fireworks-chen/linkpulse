use std::{
    collections::HashMap,
    net::Ipv4Addr,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use chrono::Utc;
use linkpulse_core::{
    compute_sas_code, fetch_lan_host_banner,
    network::{classify_ipv4_addr, EndpointKind},
    poll_lan_pair_status, request_lan_pair, sas_envelope_context, EngineEvent, LanDirectTransport,
    LinkPulseEngine, OtpEnvelopeCipher, PreparedRoute, RouteRequest, TransportLayer, TrustOrigin,
    TrustStore, TrustedHostRecord,
};
use linkpulse_player_native::{
    active_backend, NativePlayerConfig, NativePlayerError, NativePlayerWindow,
    NativeSessionDescriptor, NativeVideoCodec, PlayerControlEvent, PlayerInputEvent,
};
use linkpulse_proto::{
    CandidateType, ConnectionCandidate, DeviceCapabilities, DeviceOs, HostCapabilities,
    HostSupportLevel, LanPairRequest, LanPairStatus, PermissionPreset, SessionRequest,
    SignalingMessage, VideoCodec, VirtualDisplayCapability, DEFAULT_LINKPULSE_HTTPS_PORT,
    DEFAULT_LINKPULSE_HTTP_PORT, DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use linkpulse_stream::{
    ffi::{
        CONN_STATUS_OKAY, CONN_STATUS_POOR, MODIFIER_ALT, MODIFIER_CTRL, MODIFIER_EXTENDED,
        SCM_AV1_MAIN10, SCM_AV1_MAIN8, SCM_HEVC, SCM_HEVC_MAIN10, VIDEO_FORMAT_MASK_AV1,
        VIDEO_FORMAT_MASK_H264, VIDEO_FORMAT_MASK_H265,
    },
    session::recommended_bitrate_kbps,
    ApolloClient, AudioSampleSink, ClientIdentity, ConnectionEventListener, MoonlightSession,
    PairingCrypto, StreamConfig, VideoFrameSink, VideoFrameType, VideoSetupInfo, DR_NEED_IDR,
    DR_OK,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::task::JoinHandle;
use uuid::Uuid;

const VK_CONTROL: i16 = 0x11;
const VK_MENU: i16 = 0x12;
const VK_DELETE: i16 = 0x2E;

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
    player: Arc<NativePlayerWindow>,
    moonlight: Arc<Mutex<Option<MoonlightSession>>>,
    apollo: ApolloClient,
    view_only: Arc<AtomicBool>,
    launched_virtual_display: bool,
    virtual_display_pref: Arc<AtomicBool>,
    _route: PreparedRoute,
    telemetry_task: JoinHandle<()>,
}

impl ActiveStreamSession {
    fn is_view_only(&self) -> bool {
        self.view_only.load(Ordering::Acquire)
    }

    fn should_cancel_on_disconnect(&self) -> bool {
        let config_dirty =
            self.virtual_display_pref.load(Ordering::Acquire) != self.launched_virtual_display;
        should_cancel_host_on_disconnect(
            self.is_view_only(),
            self.launched_virtual_display,
            config_dirty,
        )
    }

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

pub struct LiveStreamingController {
    identity: Arc<ClientIdentity>,
    active: Arc<Mutex<Option<ActiveStreamSession>>>,
    /// Tracks the virtual display mode of the last launched session per `target_device_id`,
    /// so reconnects only `/cancel` when virtual-display topology actually changes.
    last_launched_virtual_display: Arc<Mutex<HashMap<String, bool>>>,
}

impl LiveStreamingController {
    pub fn from_identity(identity: Arc<ClientIdentity>) -> Self {
        Self {
            identity,
            active: Arc::new(Mutex::new(None)),
            last_launched_virtual_display: Arc::new(Mutex::new(HashMap::new())),
        }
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
        let mut pinned_spki_hint = trusted_host
            .as_ref()
            .map(|h| h.spki_sha256.clone())
            .or_else(|| target_view.as_ref().and_then(|v| v.host_spki_sha256.clone()));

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
            pinned_spki_hint.clone(),
        )
        .await?;

        let host_ip = prepared_route.dial_host.clone();
        let allow_auto_trust = has_control_signaling || engine.auto_approve_lan_pair();

        // Proactively fetch live host banner from `:48191` (short timeout so legacy hosts don't stall).
        // Supplies both real display caps (`max_width`/`max_height`/`max_fps`) and SPKI pin hints.
        let host_banner = tokio::time::timeout(
            Duration::from_millis(1200),
            fetch_lan_host_banner(&host_ip, prepared_route.lan_ctrl_port),
        )
        .await
        .ok()
        .and_then(Result::ok);

        if !pinned_spki_hint.as_deref().is_some_and(is_valid_spki_pin) && allow_auto_trust {
            if let Some(ref banner) = host_banner {
                if is_valid_spki_pin(&banner.host_spki_sha256) {
                    pinned_spki_hint = Some(banner.host_spki_sha256.clone());
                }
            }
        }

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
            allow_auto_trust,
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

        if let Some(ref spki) = pinned_spki_hint {
            if is_valid_spki_pin(spki) {
                apollo = apollo.with_pinned_server_spki(spki.clone());
            }
        }

        let mut server_info = match apollo.server_info().await {
            Ok(info) => info,
            Err(err) => {
                let err_str = err.to_string();
                let is_refused = err_str.contains("ConnectionRefused")
                    || err_str.contains("10061")
                    || err_str.contains("拒绝");
                if host_banner.is_some()
                    || fetch_lan_host_banner(&host_ip, prepared_route.lan_ctrl_port)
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
                if let Ok(https_info) = apollo.server_info_https().await {
                    server_info = https_info;
                }
            }
        }

        // First-time connection when unpaired:
        // - In pure LAN-first mode, execute Track A interactive SAS confirmation over `:48191`
        //   (automatically falling back to clear QR/6-digit code guidance if `:48191` is unavailable);
        // - If signed into Control Server, use zero-PIN signaling relay and persist verified SPKI.
        if !server_info.pair_status {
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

                server_info = apollo
                    .server_info_https()
                    .await
                    .map_err(|err| format!("局域网配对后校验主机信息失败: {err}"))?;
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

                server_info = apollo
                    .server_info_https()
                    .await
                    .map_err(|err| format!("配对后校验主机信息失败: {err}"))?;
            }
        }

        // If already paired on the engine and we have a verified SPKI pin (e.g. from mDNS/banner)
        // that isn't persisted in local TrustStore yet, persist it automatically so subsequent
        // connections & offline WOL treat the host as trusted without any manual pairing step.
        if server_info.pair_status && trusted_host.is_none() {
            if let Some(spki) = apollo.pinned_server_spki() {
                let host_os = target_device
                    .as_ref()
                    .map(|d| d.os)
                    .unwrap_or(DeviceOs::Windows);
                let host_mac = target_device
                    .as_ref()
                    .and_then(|d| d.mac_address.clone());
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

        // Guard: if a paired host still has no stored SPKI pin (e.g. legacy host without `:48191`),
        // fail clearly instead of silently skipping TLS verification.
        if apollo.pinned_server_spki().is_none() {
            return Err(format!(
                "本地尚未保存 {device_name} 的证书指纹，请先确认双方已登录同一账号或通过局域网刷新主机状态后重试"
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

        let preset_cfg = StreamConfig::from_preset(host_ip.clone(), request.quality);
        let host_display_caps = extract_host_display_caps(
            host_banner.as_ref().map(|b| &b.capabilities),
            target_device.as_ref().map(|d| &d.capabilities),
        );
        let effective = resolve_effective_stream_params(
            preset_cfg.width,
            preset_cfg.height,
            preset_cfg.fps,
            preset_cfg.bitrate_kbps,
            request.client_width,
            request.client_height,
            request.client_fps,
            false,
            host_display_caps,
        );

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
            effective.width,
            effective.height,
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

        let mut stream_cfg = preset_cfg.with_remote_route(
            prepared_route.is_remote,
            Some(prepared_route.mtu_packet_size as u32),
        );
        stream_cfg.width = effective.width;
        stream_cfg.height = effective.height;
        stream_cfg.fps = effective.fps;
        stream_cfg.bitrate_kbps = effective.bitrate_kbps;
        stream_cfg.virtual_display = effective_virtual_display;
        stream_cfg.chroma_444 = false;
        stream_cfg.codec = negotiated_codec;

        let (rikey, rikey_id) = PairingCrypto::generate_rikey_and_id()
            .map_err(|err| format!("生成会话加密密钥失败: {err}"))?;

        let previous_virtual_display = self
            .last_launched_virtual_display
            .lock()
            .ok()
            .and_then(|map| map.get(&request.target_device_id).copied());

        // Only `/cancel` when the existing host session conflicts with the requested config
        // (e.g. different app or toggled virtual display mode); otherwise prefer `launch_or_resume`
        // to preserve remote desktop state. View-only connections never cancel the host session.
        let need_cancel_first = should_cancel_before_launch(
            request.view_only,
            server_info.current_game,
            app_id,
            previous_virtual_display,
            stream_cfg.virtual_display,
        );

        let launch = if need_cancel_first {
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
            apollo
                .launch(app_id, &stream_cfg, &rikey, rikey_id)
                .await
        } else {
            match apollo
                .launch_or_resume(app_id, &stream_cfg, &rikey, rikey_id)
                .await
            {
                Ok(res) => Ok(res),
                Err(err) if !request.view_only && server_info.current_game != 0 => {
                    tracing::warn!(
                        %session_id,
                        error = %err,
                        "Resume failed on active host session; cancelling and retrying fresh launch"
                    );
                    let _ = apollo.cancel_session().await;
                    tokio::time::sleep(Duration::from_millis(350)).await;
                    apollo
                        .launch(app_id, &stream_cfg, &rikey, rikey_id)
                        .await
                }
                Err(err) => Err(err),
            }
        }
        .map_err(|err| format!("启动远程桌面会话失败: {err}"))?;

        if let Ok(mut map) = self.last_launched_virtual_display.lock() {
            map.insert(request.target_device_id.clone(), stream_cfg.virtual_display);
        }

        tracing::info!(
            %session_id,
            app_id,
            resumed = launch.resumed,
            width = stream_cfg.width,
            height = stream_cfg.height,
            fps = stream_cfg.fps,
            bitrate_kbps = stream_cfg.bitrate_kbps,
            host_display_caps = ?host_display_caps,
            codec = ?stream_cfg.codec,
            virtual_display = stream_cfg.virtual_display,
            is_remote = stream_cfg.is_remote,
            mtu_packet_size = stream_cfg.mtu_packet_size,
            rtsp_url = %launch.session_url,
            "Host accepted desktop launch/resume"
        );

        let moonlight_slot: Arc<Mutex<Option<MoonlightSession>>> = Arc::new(Mutex::new(None));
        let player_slot: Arc<OnceLock<Arc<NativePlayerWindow>>> = Arc::new(OnceLock::new());
        let view_only_flag = Arc::new(AtomicBool::new(request.view_only));
        let virtual_display_pref = Arc::new(AtomicBool::new(stream_cfg.virtual_display));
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
        let virtual_display_for_ctrl = Arc::clone(&virtual_display_pref);
        let player_for_ctrl = Arc::clone(&player_slot);
        let moonlight_for_ctrl = Arc::clone(&moonlight_slot);
        let handle_for_ctrl = app_handle.clone();
        let ctrl_target_id = request.target_device_id.clone();

        let on_control: Arc<dyn Fn(PlayerControlEvent) + Send + Sync> = Arc::new(move |evt| {
            match evt {
                PlayerControlEvent::Disconnect | PlayerControlEvent::WindowClosed => {
                    let active_ref = Arc::clone(&active_for_ctrl);
                    let handle = handle_for_ctrl.clone();
                    let target_id = ctrl_target_id.clone();
                    tauri::async_runtime::spawn(async move {
                        let taken = active_ref.lock().ok().and_then(|mut g| g.take());
                        if let Some(sess) = taken {
                            let cancel_host = sess.should_cancel_on_disconnect();
                            sess.shutdown_sync();
                            if cancel_host {
                                let _ = sess.apollo.cancel_session().await;
                            } else {
                                tracing::info!(
                                    session_id = %sess.descriptor.session_id,
                                    view_only = sess.is_view_only(),
                                    "Disconnected while preserving active host desktop session for /resume"
                                );
                            }
                        }
                        let _ = handle.emit(
                            "linkpulse://session-ended",
                            SessionEndedEvent {
                                session_id: session_id.to_string(),
                                target_device_id: target_id,
                                reason: "已断开远程会话".to_string(),
                            },
                        );
                    });
                }
                PlayerControlEvent::ToggleAudio(enabled) => {
                    audio_for_ctrl.store(enabled, Ordering::Release);
                    if let Some(player) = player_for_ctrl.get() {
                        player.set_audio_enabled(enabled);
                    }
                }
                PlayerControlEvent::ToggleViewOnly(enabled) => {
                    view_only_for_ctrl.store(enabled, Ordering::Release);
                    if let Some(player) = player_for_ctrl.get() {
                        player.set_view_only(enabled);
                    }
                    if let Ok(mut guard) = active_for_ctrl.lock() {
                        if let Some(sess) = guard.as_mut() {
                            sess.descriptor.view_only = enabled;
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
                PlayerControlEvent::ToggleVirtualDisplay(enabled) => {
                    if enabled && !host_virtual_display_supported {
                        virtual_display_for_ctrl.store(false, Ordering::Release);
                        let _ = handle_for_ctrl.emit(
                            "linkpulse://session-status",
                            SessionStatusEvent {
                                session_id: session_id.to_string(),
                                target_device_id: ctrl_target_id.clone(),
                                phase: "virtual_display_off".to_string(),
                                message: "目标主机暂未启用虚拟屏驱动，当前继续使用物理显示器"
                                    .to_string(),
                            },
                        );
                        return;
                    }
                    virtual_display_for_ctrl.store(enabled, Ordering::Release);
                    if let Ok(mut guard) = active_for_ctrl.lock() {
                        if let Some(sess) = guard.as_mut() {
                            sess.descriptor.virtual_display = enabled;
                        }
                    }
                    let _ = handle_for_ctrl.emit(
                        "linkpulse://session-status",
                        SessionStatusEvent {
                            session_id: session_id.to_string(),
                            target_device_id: ctrl_target_id.clone(),
                            phase: if enabled {
                                "virtual_display_on".to_string()
                            } else {
                                "virtual_display_off".to_string()
                            },
                            message: if enabled {
                                "已开启虚拟屏偏好，重新连接后将自动切换至独立虚拟显示器"
                                    .to_string()
                            } else {
                                "已关闭虚拟屏偏好，重新连接后将使用物理显示器".to_string()
                            },
                        },
                    );
                }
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
                virtual_display: stream_cfg.virtual_display,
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
        let _ = player_slot.set(Arc::clone(&player));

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
            last_conn_status: AtomicI32::new(CONN_STATUS_OKAY),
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
                player.close();
                if !view_only_flag.load(Ordering::Acquire) && !launch.resumed {
                    let _ = apollo.cancel_session().await;
                }
                return Err(format!("建立远程串流连接失败: {err}"));
            }
        };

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
            virtual_display: stream_cfg.virtual_display,
        };

        if let Ok(mut guard) = self.active.lock() {
            *guard = Some(ActiveStreamSession {
                descriptor: descriptor.clone(),
                player,
                moonlight: moonlight_slot,
                apollo,
                view_only: view_only_flag,
                launched_virtual_display: stream_cfg.virtual_display,
                virtual_display_pref,
                _route: prepared_route,
                telemetry_task,
            });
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
        let taken = self.active.lock().ok().and_then(|mut g| g.take());
        if let Some(sess) = taken {
            let cancel_host = sess.should_cancel_on_disconnect();
            sess.shutdown_sync();
            if cancel_host {
                let _ = sess.apollo.cancel_session().await;
            } else {
                tracing::info!(
                    session_id = %sess.descriptor.session_id,
                    view_only = sess.is_view_only(),
                    "Stopped session while preserving remote desktop session for /resume"
                );
            }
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

    let prepared = LanDirectTransport
        .prepare_route(&route_req)
        .await
        .map_err(|err| format!("无法为 {device_name} 准备可用连接路由: {err}"))?;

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
    let otp = crate::otp_cipher::RsaOaepOtpCipher::new(Arc::clone(identity))
        .open(&envelope, &client_spki, &ctx)
        .map_err(|err| format!("解密局域网配对凭据失败: {err}"))?;

    if otp.fallback_pin_only || otp.passphrase.is_empty() {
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

/// Determines whether disconnecting should invoke `/cancel` on the host.
///
/// - View-only sessions NEVER cancel the host session.
/// - Normal physical-display sessions preserve the host session so reconnects hit `/resume`.
/// - Isolated virtual-display sessions or dirty config transitions cancel cleanly so the host
///   restores its physical display / picks up the new virtual-display setting on next launch.
fn should_cancel_host_on_disconnect(
    view_only: bool,
    launched_virtual_display: bool,
    config_dirty: bool,
) -> bool {
    if view_only {
        return false;
    }
    launched_virtual_display || config_dirty
}

/// Determines whether we must `/cancel` an active host session before launching.
fn should_cancel_before_launch(
    view_only: bool,
    current_game: u32,
    target_app_id: i32,
    previous_virtual_display: Option<bool>,
    requested_virtual_display: bool,
) -> bool {
    if view_only || current_game == 0 {
        return false;
    }
    if current_game != (target_app_id as u32) {
        return true;
    }
    if let Some(prev_vd) = previous_virtual_display {
        if prev_vd != requested_virtual_display {
            return true;
        }
    }
    false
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

    // Video encoders require even dimensions for 4:2:0 subsampling.
    width = (width & !1).max(2);
    height = (height & !1).max(2);
    fps = fps.max(1);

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
    #[cfg(target_os = "windows")]
    {
        // Built-in Media Foundation MFT fallback only supports H.264; only negotiate HEVC/AV1
        // when FFmpeg D3D11VA DLLs are confirmed available.
        let has_ffmpeg_d3d11va =
            linkpulse_player_native::sys_windows::is_ffmpeg_d3d11va_available();
        if !has_ffmpeg_d3d11va {
            tracing::warn!(
                "FFmpeg D3D11VA DLLs unavailable on Windows; forcing H.264 for Media Foundation MFT"
            );
        }
        LocalDecoderCapabilities {
            hevc: has_ffmpeg_d3d11va,
            av1: has_ffmpeg_d3d11va,
        }
    }
    #[cfg(target_os = "macos")]
    {
        // Probe actual VideoToolbox hardware AV1 decode availability (M3+ returns true,
        // while M1/M2 safely stay on HEVC).
        LocalDecoderCapabilities {
            hevc: true,
            av1: linkpulse_player_native::sys_macos::supports_hardware_av1(),
        }
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        LocalDecoderCapabilities {
            hevc: true,
            av1: false,
        }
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
            Err(err) => {
                let (dr_code, should_warn) = video_submit_error_action(&err);
                if matches!(err, NativePlayerError::NeedIdr) {
                    if prev == 0 {
                        tracing::info!(
                            ?codec,
                            is_idr = frame_type.is_idr(),
                            bytes = payload.len(),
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
                            bytes = payload.len(),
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
    app_handle: AppHandle,
    active: Arc<Mutex<Option<ActiveStreamSession>>>,
    last_conn_status: AtomicI32,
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

    fn connection_status_update(&self, status: i32) {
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
            emit_status(
                &self.app_handle,
                self.session_id,
                &self.target_device_id,
                phase,
                message.to_string(),
            );
        }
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
            let taken = active_ref.lock().ok().and_then(|mut g| g.take());
            if let Some(sess) = taken {
                sess.shutdown_sync();
            }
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
    fn streaming_view_only_blocks_all_input_and_preserves_resume() {
        let view_only = AtomicBool::new(true);
        assert!(!should_forward_input(&view_only));
        // View-only sessions NEVER cancel host, even if virtual display or config is dirty.
        assert!(!should_cancel_host_on_disconnect(true, false, false));
        assert!(!should_cancel_host_on_disconnect(true, true, true));

        view_only.store(false, Ordering::Release);
        assert!(should_forward_input(&view_only));
        // Normal physical-display disconnect preserves session for `/resume`.
        assert!(!should_cancel_host_on_disconnect(false, false, false));
        // Virtual display or toggled preference cancels cleanly to restore/reapply topology.
        assert!(should_cancel_host_on_disconnect(false, true, false));
        assert!(should_cancel_host_on_disconnect(false, false, true));

        // Pre-launch cancel only happens on conflict (different app or virtual-display switch).
        assert!(!should_cancel_before_launch(true, 100, 200, Some(false), true));
        assert!(!should_cancel_before_launch(false, 0, 100, Some(false), true));
        assert!(!should_cancel_before_launch(false, 100, 100, Some(false), false));
        assert!(!should_cancel_before_launch(false, 100, 100, None, false));
        assert!(should_cancel_before_launch(false, 999, 100, Some(false), false));
        assert!(should_cancel_before_launch(false, 100, 100, Some(false), true));

        view_only.store(true, Ordering::Release);
        assert!(!should_forward_input(&view_only));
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
        );
        assert_eq!(eff_bal.width, 2560);
        assert_eq!(eff_bal.height, 1440);
        assert_eq!(eff_bal.fps, 60);
        assert_eq!(eff_bal.bitrate_kbps, 35_000);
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
}
