use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

use linkpulse_core::{AuthSessionState, EngineConfig, EngineEvent, LinkPulseEngine};
use linkpulse_player_native::{prepare_native_session, NativeSessionDescriptor};
use linkpulse_proto::{
    AuthResponse, DeviceInfo, LocalHostState, QrSessionConfirmResponse, QrSessionCreateResponse,
    QrSessionStatusResponse, QualityPreset, SessionRequest, WakeDeviceResponse,
};
use serde::Serialize;
use tauri::{Emitter, Manager, State};
use tracing_subscriber::EnvFilter;

struct DesktopState {
    engine: Arc<LinkPulseEngine>,
    active_session: Mutex<Option<NativeSessionDescriptor>>,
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
    *state
        .active_session
        .lock()
        .expect("active_session poisoned") = None;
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
    state: State<'_, DesktopState>,
) -> Result<LocalHostState, String> {
    state
        .engine
        .set_allow_remote(allow)
        .await
        .map_err(|err| err.to_string())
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

/// Negotiates a one-time `SessionGrant` via Control Server + `TransportLayer` LAN route,
/// then prepares the pure native GPU streaming window via `linkpulse-player-native`.
#[tauri::command]
async fn start_remote_session(
    request: SessionRequest,
    state: State<'_, DesktopState>,
) -> Result<NativeSessionDescriptor, String> {
    let (grant, route) = state
        .engine
        .request_session_grant(&request)
        .await
        .map_err(|err| err.to_string())?;

    tracing::info!(
        session_id = %grant.session_id,
        target_device = %grant.target_device_id,
        transport = route.transport_name,
        candidate = %route.candidate.addr,
        "Negotiated one-time SessionGrant and LAN route"
    );

    let mut descriptor = prepare_native_session(&request).map_err(|err| err.to_string())?;
    descriptor.session_id = grant.session_id;

    *state
        .active_session
        .lock()
        .expect("active_session poisoned") = Some(descriptor.clone());
    Ok(descriptor)
}

#[tauri::command]
fn stop_remote_session(state: State<'_, DesktopState>) {
    *state
        .active_session
        .lock()
        .expect("active_session poisoned") = None;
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
                .unwrap_or_else(|_| "linkpulse_core=info,linkpulse_desktop=info".into()),
        )
        .try_init();

    tauri::Builder::default()
        .setup(|app| {
            let config = resolve_engine_config(app);
            let engine = tauri::async_runtime::block_on(LinkPulseEngine::start(config))
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error>)?;

            let mut events = engine.subscribe();
            let handle = app.handle().clone();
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
                        Ok(EngineEvent::SilentPairReceived { session_id, .. }) => {
                            let _ = handle.emit("linkpulse://silent-pair", session_id.to_string());
                        }
                        Ok(EngineEvent::SilentPairPinRequested { .. })
                        | Ok(EngineEvent::SilentPairResult { .. }) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });

            app.manage(DesktopState {
                engine,
                active_session: Mutex::new(None),
            });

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
                }
            }
            Ok(())
        })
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
            get_quality_preset,
            set_quality_preset,
            start_remote_session,
            stop_remote_session,
            wake_device,
        ])
        .run(tauri::generate_context!())
        .expect("error while running LinkPulse desktop application");
}
