use std::sync::Mutex;

use linkpulse_player_native::{prepare_native_session, NativeSessionDescriptor};
use linkpulse_proto::{DeviceInfo, LocalHostState, QualityPreset, SessionRequest};
use tauri::{Manager, State};

struct DesktopState {
    host_state: Mutex<LocalHostState>,
    quality: Mutex<QualityPreset>,
    active_session: Mutex<Option<NativeSessionDescriptor>>,
}

impl Default for DesktopState {
    fn default() -> Self {
        Self {
            host_state: Mutex::new(LocalHostState {
                allow_remote: true,
                local_ip: "192.168.1.104".to_string(),
                host_port: 47989,
                active_sessions: 0,
            }),
            quality: Mutex::new(QualityPreset::Original),
            active_session: Mutex::new(None),
        }
    }
}

#[tauri::command]
fn get_devices() -> Vec<DeviceInfo> {
    linkpulse_core::demo_devices()
}

#[tauri::command]
fn get_local_host_state(state: State<'_, DesktopState>) -> LocalHostState {
    state.host_state.lock().expect("host_state poisoned").clone()
}

#[tauri::command]
fn set_allow_remote(allow: bool, state: State<'_, DesktopState>) -> LocalHostState {
    let mut host = state.host_state.lock().expect("host_state poisoned");
    host.allow_remote = allow;
    host.clone()
}

#[tauri::command]
fn set_quality_preset(quality: QualityPreset, state: State<'_, DesktopState>) -> QualityPreset {
    let mut current = state.quality.lock().expect("quality poisoned");
    *current = quality;
    *current
}

/// Phase 0 invokes `linkpulse-player-native` to prepare the native GPU session descriptor.
/// Phase 2 launches the dedicated Metal (macOS) / Direct3D 11 (Windows) zero-copy window here.
#[tauri::command]
fn start_remote_session(
    request: SessionRequest,
    state: State<'_, DesktopState>,
) -> Result<NativeSessionDescriptor, String> {
    let descriptor = prepare_native_session(&request).map_err(|err| err.to_string())?;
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
fn wake_device(device_id: String) -> String {
    tracing::info!(%device_id, "Phase 0 WOL magic packet trigger stub");
    format!("已向 {device_id} 发送局域网唤醒包")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(DesktopState::default())
        .setup(|app| {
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
            get_devices,
            get_local_host_state,
            set_allow_remote,
            set_quality_preset,
            start_remote_session,
            stop_remote_session,
            wake_device,
        ])
        .run(tauri::generate_context!())
        .expect("error while running LinkPulse desktop application");
}
