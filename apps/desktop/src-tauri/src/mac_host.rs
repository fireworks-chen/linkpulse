use std::path::Path;
use std::sync::Arc;

use linkpulse_core::{HostControlContract, NoopHostControl};
use tauri::AppHandle;

/// Wave 0 frozen contract entrypoint for macOS.
///
/// Track C2 replaces this placeholder with the `linkpulse-host-mac` supervisor controller.
#[allow(dead_code)]
pub fn create_host_controller(
    data_dir: &Path,
    app_handle: AppHandle,
) -> Arc<dyn HostControlContract> {
    let _ = (data_dir, app_handle);
    Arc::new(NoopHostControl::default())
}
