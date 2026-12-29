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
        use tauri::Manager;

        let handle_for_cb = app_handle.clone();
        let config = MacHostConfig::new(data_dir).with_status_callback(Arc::new(move |status| {
            let handle = handle_for_cb.clone();
            let tracker = handle
                .try_state::<Arc<crate::host_controlled::HostControlledTracker>>()
                .map(|state| Arc::clone(&*state));
            // Allocate sample generation synchronously at sample creation time (BEFORE spawning
            // onto the async runtime) so queued callbacks cannot out-rank a newer disconnect/clear.
            let sample_gen = tracker.as_ref().map(|t| t.begin_generation());
            tauri::async_runtime::spawn(async move {
                let clients: Option<&[linkpulse_proto::PairedEngineClient]> =
                    if !status.allow_remote || !status.engine_running {
                        Some(&[])
                    } else {
                        None
                    };
                if let Some(state) = handle.try_state::<crate::DesktopState>() {
                    let effective_gen =
                        sample_gen.unwrap_or_else(|| state.host_controlled.begin_generation());
                    let _ = crate::reconcile_and_broadcast_host_status(
                        &handle,
                        &state.engine,
                        &state.trust_store,
                        &state.host_controlled,
                        status,
                        clients,
                        effective_gen,
                        true,
                        false,
                    )
                    .await;
                } else if let Some(tracker) = tracker {
                    // Startup window before `app.manage(DesktopState)` finishes: still route
                    // through the same `HostControlledTracker` with creation-time ordering and
                    // serialized emission rather than emitting raw status directly.
                    let effective_gen = sample_gen.unwrap_or_else(|| tracker.begin_generation());
                    let _ = crate::reconcile_and_broadcast_host_status_opt(
                        &handle,
                        None,
                        None,
                        &tracker,
                        status,
                        clients,
                        effective_gen,
                        false,
                        false,
                    )
                    .await;
                }
            });
        }));
        Arc::new(MacHostController::new(config))
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (data_dir, app_handle);
        Arc::new(linkpulse_core::NoopHostControl::default())
    }
}
