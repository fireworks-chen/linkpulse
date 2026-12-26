mod host_bridge;
mod mac_host;
mod streaming;
mod win_host;

use std::{path::PathBuf, sync::Arc};

use linkpulse_core::{AuthSessionState, EngineConfig, EngineEvent, LinkPulseEngine};
use linkpulse_player_native::NativeSessionDescriptor;
use linkpulse_proto::{
    AuthResponse, DeviceInfo, LocalHostState, QrSessionConfirmResponse, QrSessionCreateResponse,
    QrSessionStatusResponse, QualityPreset, SessionRequest, WakeDeviceResponse,
};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tracing_subscriber::EnvFilter;

use crate::{
    streaming::LiveStreamingController,
    win_host::{WinHostController, WinHostStatus},
};

struct DesktopState {
    engine: Arc<LinkPulseEngine>,
    streaming: Arc<LiveStreamingController>,
    win_host: Arc<WinHostController>,
}

#[derive(Clone, Serialize)]
struct WolEventPayload {
    target_device_id: String,
    mac_address: String,
}

#[tauri::command]
fn get_auth_state(state: State<'_, DesktopState>) -> AuthSessionState {
    state.engine.auth_state()
}

#[tauri::command]
async fn set_server_url(
    server_url: String,
    state: State<'_, DesktopState>,
) -> Result<AuthSessionState, String> {
    state
        .engine
        .set_server_url(server_url)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn register_account(
    account: String,
    password: String,
    display_name: Option<String>,
    state: State<'_, DesktopState>,
) -> Result<AuthResponse, String> {
    state
        .engine
        .register(account, password, display_name)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn login_account(
    account: String,
    password: String,
    state: State<'_, DesktopState>,
) -> Result<AuthResponse, String> {
    state
        .engine
        .login(account, password)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn logout_account(state: State<'_, DesktopState>) -> Result<(), String> {
    state.streaming.stop_session().await;
    state.engine.logout().await.map_err(|err| err.to_string())
}

#[tauri::command]
async fn create_qr_login(
    state: State<'_, DesktopState>,
) -> Result<QrSessionCreateResponse, String> {
    state
        .engine
        .create_qr_login()
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn poll_qr_login(
    qr_id: String,
    state: State<'_, DesktopState>,
) -> Result<QrSessionStatusResponse, String> {
    state
        .engine
        .poll_qr_login(&qr_id)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn confirm_qr_login(
    qr_id: String,
    state: State<'_, DesktopState>,
) -> Result<QrSessionConfirmResponse, String> {
    state
        .engine
        .confirm_qr_login(&qr_id)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
fn get_devices(state: State<'_, DesktopState>) -> Vec<DeviceInfo> {
    state.engine.devices()
}

#[tauri::command]
async fn refresh_devices(state: State<'_, DesktopState>) -> Result<Vec<DeviceInfo>, String> {
    state
        .engine
        .refresh_devices()
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
fn get_local_host_state(state: State<'_, DesktopState>) -> LocalHostState {
    state.engine.local_host_state()
}

#[tauri::command]
async fn set_allow_remote(
    allow: bool,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<LocalHostState, String> {
    let updated = state
        .engine
        .set_allow_remote(allow)
        .await
        .map_err(|err| err.to_string())?;
    if allow {
        let win_host = Arc::clone(&state.win_host);
        tauri::async_runtime::spawn(async move {
            let _ = win_host.bootstrap_and_probe(true, Some(&app_handle)).await;
        });
    }
    Ok(updated)
}

#[tauri::command]
fn get_win_host_status(state: State<'_, DesktopState>) -> WinHostStatus {
    state.win_host.status()
}

#[tauri::command]
async fn recheck_win_host(
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<WinHostStatus, String> {
    let allow = state.engine.local_host_state().allow_remote;
    Ok(state
        .win_host
        .bootstrap_and_probe(allow, Some(&app_handle))
        .await)
}

#[tauri::command]
async fn save_apollo_credentials(
    username: String,
    password: String,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<WinHostStatus, String> {
    state
        .win_host
        .save_apollo_credentials(username, password, Some(&app_handle))
        .await
}

#[tauri::command]
fn get_quality_preset(state: State<'_, DesktopState>) -> QualityPreset {
    state.engine.quality_preset()
}

#[tauri::command]
fn set_quality_preset(
    quality: QualityPreset,
    state: State<'_, DesktopState>,
) -> Result<QualityPreset, String> {
    state
        .engine
        .set_quality_preset(quality)
        .map_err(|err| err.to_string())
}

#[tauri::command]
fn get_active_session(state: State<'_, DesktopState>) -> Option<NativeSessionDescriptor> {
    state.streaming.active_descriptor()
}

/// Negotiates a one-time `SessionGrant`, performs zero-PIN Apollo silent pairing if needed,
/// launches Apollo Desktop over mTLS, opens the dedicated pure-native Metal/VideoToolbox
/// window (never rendering video in WebView), and starts `moonlight-common-c` streaming.
#[tauri::command]
async fn start_remote_session(
    request: SessionRequest,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<NativeSessionDescriptor, String> {
    let result = state
        .streaming
        .start_session(request, &state.engine, app_handle)
        .await;
    if let Err(ref err) = result {
        tracing::error!(error = %err, "start_remote_session failed");
    }
    result
}

#[tauri::command]
async fn stop_remote_session(state: State<'_, DesktopState>) -> Result<(), String> {
    state.streaming.stop_session().await;
    Ok(())
}

#[tauri::command]
async fn wake_device(
    device_id: String,
    state: State<'_, DesktopState>,
) -> Result<WakeDeviceResponse, String> {
    state
        .engine
        .wake_device(&device_id)
        .await
        .map_err(|err| err.to_string())
}

fn resolve_engine_config(app: &tauri::App) -> EngineConfig {
    let data_dir = std::env::var("LINKPULSE_DATA_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| app.path().app_data_dir().ok())
        .unwrap_or_else(|| std::env::temp_dir().join("linkpulse-desktop"));

    let mut config = EngineConfig::new(data_dir);
    config.server_url_override = std::env::var("LINKPULSE_SERVER_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    config.device_name_override = std::env::var("LINKPULSE_DEVICE_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty());
    config
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| {
                    "linkpulse_core=info,linkpulse_stream=info,linkpulse_player_native=info,linkpulse_host_win=info,linkpulse_desktop=info".into()
                }),
        )
        .try_init();

    let start_minimized = std::env::args().any(|arg| arg == "--minimized");

    let builder = tauri::Builder::default()
        .setup(move |app| {
            let config = resolve_engine_config(app);
            let data_dir = config.data_dir.clone();
            let engine = tauri::async_runtime::block_on(LinkPulseEngine::start(config))
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error>)?;
            let streaming = Arc::new(
                LiveStreamingController::init(&data_dir)
                    .map_err(|err| std::io::Error::other(err))?,
            );
            let win_host = Arc::new(WinHostController::init(&data_dir));

            // Bootstrap integrated Windows Apollo host supervisor in background so UI opens instantly.
            {
                let win_host_boot = Arc::clone(&win_host);
                let allow_remote = engine.local_host_state().allow_remote;
                let handle_boot = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let _ = win_host_boot
                        .bootstrap_and_probe(allow_remote, Some(&handle_boot))
                        .await;
                });
            }

            let mut events = engine.subscribe();
            let handle = app.handle().clone();
            let engine_for_events = Arc::clone(&engine);
            let win_host_for_events = Arc::clone(&win_host);
            tauri::async_runtime::spawn(async move {
                loop {
                    match events.recv().await {
                        Ok(EngineEvent::DevicesUpdated(devices)) => {
                            let _ = handle.emit("linkpulse://devices-updated", &devices);
                        }
                        Ok(EngineEvent::HostStateUpdated(host)) => {
                            let _ = handle.emit("linkpulse://host-state-updated", &host);
                        }
                        Ok(EngineEvent::ConnectionStateChanged(conn)) => {
                            let _ = handle.emit("linkpulse://connection-state", &conn);
                        }
                        Ok(EngineEvent::WolExecuted {
                            target_device_id,
                            mac_address,
                        }) => {
                            let _ = handle.emit(
                                "linkpulse://wol-executed",
                                WolEventPayload {
                                    target_device_id,
                                    mac_address,
                                },
                            );
                        }
                        Ok(EngineEvent::SilentPairReceived {
                            session_id,
                            client_cert_pem,
                            client_unique_id,
                            client_name,
                        }) => {
                            let _ = handle.emit("linkpulse://silent-pair", session_id.to_string());
                            let wh = Arc::clone(&win_host_for_events);
                            tauri::async_runtime::spawn(async move {
                                wh.handle_silent_pair_cert(
                                    session_id,
                                    client_cert_pem,
                                    client_unique_id,
                                    client_name,
                                )
                                .await;
                            });
                        }
                        Ok(EngineEvent::SilentPairPinRequested {
                            session_id,
                            target_device_id,
                            pin,
                            client_name,
                            ..
                        }) => {
                            let wh = Arc::clone(&win_host_for_events);
                            let eng = Arc::clone(&engine_for_events);
                            let h = handle.clone();
                            tauri::async_runtime::spawn(async move {
                                wh.handle_silent_pair_pin(
                                    eng,
                                    h,
                                    session_id,
                                    target_device_id,
                                    pin,
                                    client_name,
                                )
                                .await;
                            });
                        }
                        Ok(EngineEvent::SilentPairResult { .. }) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });

            app.manage(DesktopState {
                engine,
                streaming,
                win_host,
            });

            #[cfg(target_os = "windows")]
            {
                use tauri::menu::{Menu, MenuItem};
                use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

                let show_item =
                    MenuItem::with_id(app, "show", "打开瞬连 LinkPulse", true, None::<&str>)?;
                let quit_item = MenuItem::with_id(app, "quit", "退出瞬连", true, None::<&str>)?;
                let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

                let mut tray_builder = TrayIconBuilder::with_id("linkpulse-tray")
                    .menu(&menu)
                    .tooltip("瞬连 LinkPulse — 局域网超低延迟远控")
                    .show_menu_on_left_click(false)
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "show" => {
                            if let Some(window) = app.get_webview_window("main") {
                                let _ = window.unminimize();
                                let _ = window.show();
                                let _ = window.set_focus();
                            }
                        }
                        "quit" => {
                            if let Some(state) = app.try_state::<DesktopState>() {
                                let wh = Arc::clone(&state.win_host);
                                tauri::async_runtime::block_on(async move {
                                    wh.shutdown().await;
                                });
                            }
                            app.exit(0);
                        }
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app = tray.app_handle();
                            if let Some(window) = app.get_webview_window("main") {
                                let _ = window.unminimize();
                                let _ = window.show();
                                let _ = window.set_focus();
                            }
                        }
                    });

                if let Some(icon) = app.default_window_icon().cloned() {
                    tray_builder = tray_builder.icon(icon);
                }
                let _ = tray_builder.build(app);
            }

            if let Some(window) = app.get_webview_window("main") {
                #[cfg(target_os = "macos")]
                {
                    use window_vibrancy::{apply_vibrancy, NSVisualEffectMaterial};
                    let _ = apply_vibrancy(&window, NSVisualEffectMaterial::Sidebar, None, None);
                }

                #[cfg(target_os = "windows")]
                {
                    use window_vibrancy::apply_mica;
                    let _ = apply_mica(&window, Some(false));
                    if start_minimized {
                        let _ = window.hide();
                    }
                }
            }
            let _ = start_minimized;
            Ok(())
        });

    #[cfg(target_os = "windows")]
    let builder = builder.on_window_event(|window, event| {
        if let tauri::WindowEvent::CloseRequested { api, .. } = event {
            if let Some(state) = window.try_state::<DesktopState>() {
                if state.engine.local_host_state().allow_remote {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        }
    });

    builder
        .invoke_handler(tauri::generate_handler![
            get_auth_state,
            set_server_url,
            register_account,
            login_account,
            logout_account,
            create_qr_login,
            poll_qr_login,
            confirm_qr_login,
            get_devices,
            refresh_devices,
            get_local_host_state,
            set_allow_remote,
            get_win_host_status,
            recheck_win_host,
            save_apollo_credentials,
            get_quality_preset,
            set_quality_preset,
            get_active_session,
            start_remote_session,
            stop_remote_session,
            wake_device,
        ])
        .run(tauri::generate_context!())
        .expect("error while running LinkPulse desktop application");
}
