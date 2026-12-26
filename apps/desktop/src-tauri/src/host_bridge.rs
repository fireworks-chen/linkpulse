use std::path::Path;
use std::sync::Arc;

use linkpulse_core::HostControlContract;
use tauri::AppHandle;

/// Platform dispatch entrypoint returning the unified [`HostControlContract`] (v1) controller.
///
/// - Windows (`Track B2`): delegates to `win_host::create_host_controller` (Named Pipe client to `LinkPulseService`)
/// - macOS (`Track C2`): delegates to `mac_host::create_host_controller` (M1+ / macOS 25+ supervisor)
/// - Other platforms: returns [`linkpulse_core::NoopHostControl`]
#[allow(dead_code)]
pub fn create_host_controller(
    data_dir: &Path,
    app_handle: AppHandle,
) -> Arc<dyn HostControlContract> {
    #[cfg(target_os = "windows")]
    {
        crate::win_host::create_host_controller(data_dir, app_handle)
    }
    #[cfg(target_os = "macos")]
    {
        crate::mac_host::create_host_controller(data_dir, app_handle)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = (data_dir, app_handle);
        Arc::new(linkpulse_core::NoopHostControl::default())
    }
}
