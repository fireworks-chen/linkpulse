use std::{
    net::SocketAddr,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use linkpulse_core::{EngineEvent, LinkPulseEngine};
use linkpulse_player_native::{
    active_backend, NativePlayerConfig, NativePlayerError, NativePlayerWindow,
    NativeSessionDescriptor, NativeVideoCodec, PlayerControlEvent, PlayerInputEvent,
};
use linkpulse_proto::{SessionRequest, SignalingMessage, VideoCodec};
use linkpulse_stream::{
    ffi::{VIDEO_FORMAT_MASK_H264, VIDEO_FORMAT_MASK_H265},
    ApolloClient, AudioSampleSink, ClientIdentity, ConnectionEventListener, MoonlightSession,
    PairingCrypto, StreamConfig, VideoFrameSink, VideoFrameType, VideoSetupInfo,
    DEFAULT_APOLLO_HTTPS_PORT, DEFAULT_APOLLO_HTTP_PORT, DR_NEED_IDR, DR_OK,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter};
use tokio::task::JoinHandle;
use uuid::Uuid;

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

pub struct LiveStreamingController {
    identity: ClientIdentity,
    active: Arc<Mutex<Option<ActiveStreamSession>>>,
}

impl LiveStreamingController {
    pub fn init(data_dir: &Path) -> Result<Self, String> {
        let identity = ClientIdentity::load_or_generate(data_dir)
            .map_err(|err| format!("初始化客户端证书身份失败: {err}"))?;
        Ok(Self {
            identity,
            active: Arc::new(Mutex::new(None)),
        })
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
        app_handle: AppHandle,
    ) -> Result<NativeSessionDescriptor, String> {
        // Cleanly tear down any prior active stream before establishing a new one.
        self.stop_session().await;

        let local_host = engine.local_host_state();
        let target_device = engine
            .devices()
            .into_iter()
            .find(|d| d.device_id == request.target_device_id);
        let device_name = target_device
            .as_ref()
            .map(|d| d.name.clone())
            .unwrap_or_else(|| request.target_device_id.clone());
        let http_port = target_device
            .as_ref()
            .and_then(|d| d.apollo_http_port)
            .unwrap_or(DEFAULT_APOLLO_HTTP_PORT);
        let https_port = target_device
            .as_ref()
            .and_then(|d| d.apollo_https_port)
            .unwrap_or(DEFAULT_APOLLO_HTTPS_PORT);

        // Attach persistent client certificate identity for Control Server silent pairing.
        request.client_cert_pem = Some(self.identity.cert_pem().to_string());
        request.client_unique_id = Some(self.identity.unique_id().to_string());
        request.client_name = Some(local_host.device_name.clone());

        let (grant, route) = engine
            .request_session_grant(&request)
            .await
            .map_err(|err| err.to_string())?;

        let host_ip = extract_host_ip(&route.candidate.addr);
        tracing::info!(
            session_id = %grant.session_id,
            target_device = %grant.target_device_id,
            transport = route.transport_name,
            %host_ip,
            http_port,
            https_port,
            "Negotiated SessionGrant and LAN route for native streaming"
        );

        emit_status(
            &app_handle,
            grant.session_id,
            &grant.target_device_id,
            "connecting",
            format!("正在探测 {device_name}（{host_ip}）串流服务…"),
        );

        let mut apollo = ApolloClient::new(&host_ip, http_port, https_port, self.identity.clone())
            .map_err(|err| format!("初始化 Apollo 客户端失败: {err}"))?
            .with_device_name(&local_host.device_name);

        let mut server_info = apollo
            .server_info()
            .await
            .map_err(|err| format!("无法连接目标主机的 Apollo 服务 ({host_ip}:{http_port}): {err}"))?;

        if server_info.https_port != 0 && server_info.https_port != apollo.https_port() {
            apollo.set_https_port(server_info.https_port);
            if let Ok(https_info) = apollo.server_info_https().await {
                server_info = https_info;
            }
        }

        // First-time connection: execute automatic zero-PIN silent pairing via Control Server WS!
        if !server_info.pair_status {
            emit_status(
                &app_handle,
                grant.session_id,
                &grant.target_device_id,
                "pairing",
                format!("正在与 {device_name} 完成免 PIN 静默配对…"),
            );

            let mut pair_events = engine.subscribe();
            let engine_for_pin = Arc::clone(engine);
            let session_id = grant.session_id;
            let target_id = grant.target_device_id.clone();
            let client_name = local_host.device_name.clone();
            let client_uid = self.identity.unique_id().to_string();

            apollo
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

                    // Wait briefly for host relay ack so auth/config errors surface immediately.
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
                    while tokio::time::Instant::now() < deadline {
                        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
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
                                    "被控端自动提交配对 PIN 失败，请检查 Windows 端 linkpulse-host 的 Apollo 凭据".to_string()
                                }));
                            }
                            Ok(Ok(_)) => continue,
                            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => continue,
                            _ => break,
                        }
                    }
                    Ok(())
                })
                .await
                .map_err(|err| format!("免 PIN 静默配对失败: {err}"))?;

            server_info = apollo
                .server_info_https()
                .await
                .map_err(|err| format!("静默配对后校验主机信息失败: {err}"))?;
        }

        emit_status(
            &app_handle,
            grant.session_id,
            &grant.target_device_id,
            "launching",
            format!("正在为 {device_name} 启动远程桌面会话…"),
        );

        let app_id = apollo
            .find_desktop_app_id()
            .await
            .map_err(|err| format!("获取 Apollo 桌面应用列表失败: {err}"))?
            .ok_or_else(|| "Apollo 应用列表为空，请在 Apollo 中确认已启用 Desktop".to_string())?;

        let mut stream_cfg = StreamConfig::from_preset(host_ip.clone(), request.quality);
        if request.client_width > 0 && request.client_height > 0 {
            stream_cfg.width = request.client_width;
            stream_cfg.height = request.client_height;
        }
        if request.client_fps > 0 {
            stream_cfg.fps = request.client_fps;
        }
        stream_cfg.virtual_display = request.virtual_display;
        // Native macOS NV12 Metal pipeline decodes 4:2:0 8-bit HEVC/H.264 with zero copy.
        stream_cfg.chroma_444 = false;
        stream_cfg.codec = VideoCodec::Hevc;

        let (rikey, rikey_id) = PairingCrypto::generate_rikey_and_id()
            .map_err(|err| format!("生成会话加密密钥失败: {err}"))?;

        let launch = apollo
            .launch_or_resume(app_id, &stream_cfg, &rikey, rikey_id)
            .await
            .map_err(|err| format!("启动 Apollo 桌面会话失败: {err}"))?;

        let moonlight_slot: Arc<Mutex<Option<MoonlightSession>>> = Arc::new(Mutex::new(None));
        let audio_enabled = Arc::new(AtomicBool::new(stream_cfg.audio_enabled));
        let frame_counter = Arc::new(AtomicU64::new(0));
        let active_width = Arc::new(AtomicU32::new(stream_cfg.width));
        let active_height = Arc::new(AtomicU32::new(stream_cfg.height));

        // Wire native OS input events directly to moonlight-common-c (`LiSend*`).
        let input_session = Arc::clone(&moonlight_slot);
        let on_input: Arc<dyn Fn(PlayerInputEvent) + Send + Sync> = Arc::new(move |evt| {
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
        let handle_for_ctrl = app_handle.clone();
        let ctrl_session_id = grant.session_id;
        let ctrl_target_id = grant.target_device_id.clone();
        let on_control: Arc<dyn Fn(PlayerControlEvent) + Send + Sync> = Arc::new(move |evt| {
            match evt {
                PlayerControlEvent::Disconnect | PlayerControlEvent::WindowClosed => {
                    let active_ref = Arc::clone(&active_for_ctrl);
                    let handle = handle_for_ctrl.clone();
                    let target_id = ctrl_target_id.clone();
                    tauri::async_runtime::spawn(async move {
                        let taken = active_ref.lock().ok().and_then(|mut g| g.take());
                        if let Some(sess) = taken {
                            sess.shutdown_sync();
                            let _ = sess.apollo.cancel_session().await;
                        }
                        let _ = handle.emit(
                            "linkpulse://session-ended",
                            SessionEndedEvent {
                                session_id: ctrl_session_id.to_string(),
                                target_device_id: target_id,
                                reason: "已断开远程会话".to_string(),
                            },
                        );
                    });
                }
                PlayerControlEvent::ToggleAudio(enabled) => {
                    audio_for_ctrl.store(enabled, Ordering::Release);
                }
                PlayerControlEvent::CycleQuality => {
                    let _ = handle_for_ctrl.emit(
                        "linkpulse://session-status",
                        SessionStatusEvent {
                            session_id: ctrl_session_id.to_string(),
                            target_device_id: ctrl_target_id.clone(),
                            phase: "notice".to_string(),
                            message: "可在主界面切换画质预设后重新连接生效".to_string(),
                        },
                    );
                }
                PlayerControlEvent::ToggleVirtualDisplay(_) => {}
                PlayerControlEvent::ToggleViewOnly(_) => {}
                PlayerControlEvent::SendCtrlAltDel => {}
            }
        });

        let player = Arc::new(
            NativePlayerWindow::open(NativePlayerConfig {
                session_id: grant.session_id,
                device_name: device_name.clone(),
                width: stream_cfg.width,
                height: stream_cfg.height,
                fps: stream_cfg.fps,
                codec: NativeVideoCodec::Hevc,
                view_only: request.view_only,
                virtual_display: request.virtual_display,
                on_input,
                on_control,
            })
            .map_err(|err| match err {
                NativePlayerError::UnsupportedPlatform(os) if os == "windows" => {
                    "Windows 主控端原生 D3D11 串流窗口将在 Phase 2B 补齐；当前 Windows 版已完整集成被控托管（Apollo + SudoVDA 免 PIN 秒连），请从 Mac 主控端点击「进入桌面」连接本机".to_string()
                }
                other => format!("创建原生 GPU 串流窗口失败: {other}"),
            })?,
        );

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
            session_id: grant.session_id,
            target_device_id: grant.target_device_id.clone(),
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
                player.close();
                let _ = apollo.cancel_session().await;
                return Err(format!("建立 Moonlight 串流连接失败: {err}"));
            }
        };

        if let Ok(mut guard) = moonlight_slot.lock() {
            *guard = Some(moonlight);
        }

        // Background 1 Hz telemetry loop updating the native floating HUD pill.
        let player_for_hud = Arc::clone(&player);
        let moonlight_for_hud = Arc::clone(&moonlight_slot);
        let frames_for_hud = Arc::clone(&frame_counter);
        let width_for_hud = Arc::clone(&active_width);
        let height_for_hud = Arc::clone(&active_height);
        let fallback_fps = stream_cfg.fps;
        let telemetry_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            let mut prev_frames = 0u64;
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if player_for_hud.is_closed() {
                    break;
                }
                let total = frames_for_hud.load(Ordering::Relaxed);
                let fps = total.saturating_sub(prev_frames) as u32;
                prev_frames = total;
                let rtt = moonlight_for_hud
                    .lock()
                    .ok()
                    .and_then(|g| g.as_ref().and_then(|s| s.estimated_rtt_ms()))
                    .unwrap_or(1)
                    .max(1);
                let w = width_for_hud.load(Ordering::Relaxed);
                let h = height_for_hud.load(Ordering::Relaxed);
                player_for_hud.update_telemetry(rtt, if fps > 0 { fps } else { fallback_fps }, w, h);
            }
        });

        let descriptor = NativeSessionDescriptor {
            session_id: grant.session_id,
            target_device_id: grant.target_device_id.clone(),
            quality: request.quality,
            backend: active_backend(),
            view_only: request.view_only,
            virtual_display: request.virtual_display,
        };

        if let Ok(mut guard) = self.active.lock() {
            *guard = Some(ActiveStreamSession {
                descriptor: descriptor.clone(),
                player,
                moonlight: moonlight_slot,
                apollo,
                telemetry_task,
            });
        }

        emit_status(
            &app_handle,
            grant.session_id,
            &grant.target_device_id,
            "streaming",
            format!("已打开原生 GPU 串流窗口 · {device_name}"),
        );

        Ok(descriptor)
    }

    pub async fn stop_session(&self) {
        let taken = self.active.lock().ok().and_then(|mut g| g.take());
        if let Some(sess) = taken {
            sess.shutdown_sync();
            let _ = sess.apollo.cancel_session().await;
        }
    }
}

struct NativeVideoBridge {
    player: Arc<NativePlayerWindow>,
    frame_counter: Arc<AtomicU64>,
    width: Arc<AtomicU32>,
    height: Arc<AtomicU32>,
}

impl VideoFrameSink for NativeVideoBridge {
    fn setup(&self, info: VideoSetupInfo) -> i32 {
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
        let codec = if (video_format & VIDEO_FORMAT_MASK_H265) != 0 {
            NativeVideoCodec::Hevc
        } else if (video_format & VIDEO_FORMAT_MASK_H264) != 0 {
            NativeVideoCodec::H264
        } else {
            return DR_OK;
        };

        match self
            .player
            .submit_video_annex_b(codec, frame_type.is_idr(), payload, pts_us)
        {
            Ok(()) => {
                self.frame_counter.fetch_add(1, Ordering::Relaxed);
                DR_OK
            }
            Err(NativePlayerError::NeedIdr) => DR_NEED_IDR,
            Err(_) => DR_OK,
        }
    }
}

struct NativeAudioBridge {
    player: Arc<NativePlayerWindow>,
    audio_enabled: Arc<AtomicBool>,
}

impl AudioSampleSink for NativeAudioBridge {
    fn submit_opus_packet(&self, payload: &[u8]) {
        if !self.audio_enabled.load(Ordering::Relaxed) || payload.is_empty() {
            return;
        }
        let _ = self.player.submit_opus_packet(payload);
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

fn extract_host_ip(candidate_addr: &str) -> String {
    if let Ok(sock) = candidate_addr.parse::<SocketAddr>() {
        return sock.ip().to_string();
    }
    if let Some(rest) = candidate_addr.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            return ip.to_string();
        }
    }
    if let Some((host, _)) = candidate_addr.rsplit_once(':') {
        return host.to_string();
    }
    candidate_addr.to_string()
}
