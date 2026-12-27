use std::path::Path;
use std::sync::Arc;

use linkpulse_core::{HostControlContract, SecretVault};
use tauri::AppHandle;

/// Returns the macOS OS [`SecretVault`] backed by `Security.framework` Keychain
/// (`MacKeychainVault`), falling back to [`linkpulse_core::FileSecretVault`] on non-macOS.
#[allow(dead_code)]
pub fn create_secret_vault(data_dir: &Path) -> Arc<dyn SecretVault> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(linkpulse_host_mac::MacKeychainVault::new(data_dir))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Arc::new(linkpulse_core::FileSecretVault::new(data_dir))
    }
}

/// Frozen contract entrypoint for macOS (`HOST_CONTRACT_VERSION = 1`).
///
/// On macOS, constructs the M1+ / macOS 25/26+ `MacHostController` wired to emit
/// `linkpulse://host-runtime-status` events whenever background state transitions occur
/// (such as P1 -> P0 live Accessibility hot-upgrade). On non-macOS targets, compiles
/// cleanly without pulling `linkpulse-host-mac` and returns `NoopHostControl`.
#[allow(dead_code)]
pub fn create_host_controller(
    data_dir: &Path,
    app_handle: AppHandle,
) -> Arc<dyn HostControlContract> {
    #[cfg(target_os = "macos")]
    {
        use linkpulse_host_mac::{MacHostConfig, MacHostController};
        use tauri::Emitter;

        let handle_for_cb = app_handle.clone();
        let config = MacHostConfig::new(data_dir).with_status_callback(Arc::new(move |status| {
            let _ = handle_for_cb.emit("linkpulse://host-runtime-status", &status);
        }));
        Arc::new(MacHostController::new(config))
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (data_dir, app_handle);
        Arc::new(linkpulse_core::NoopHostControl::default())
    }
}
