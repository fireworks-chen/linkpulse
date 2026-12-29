//! macOS Apple Silicon (M1+) & macOS 25/26+ Host Supervisor (`HOST_CONTRACT_VERSION = 1`, GPL-3.0).
//!
//! Architecture (Plan 00 & Plan 03):
//! - Hardware/OS gate (`gate`): Apple Silicon `arm64` + macOS 25/26+ (matching `tauri.macos.conf.json`
//!   `"25.0"`, explicit dev override via `LINKPULSE_MAC_HOST_MIN_MAJOR=15`, plus `sysctl.proc_translated`
//!   Rosetta 2 rejection). Older/Intel Macs gracefully degrade to `ControllerOnlyFallback` with zero
//!   prompts and zero child processes.
//! - Permissions (`permissions`): P2 blocks engine on missing Screen Recording; P1 launches
//!   in `view_only_enforced = true` mode and hot-upgrades to P0 full control via 1.5s polling;
//!   handles Sequoia/Tahoe SCK `-3801/-3817` recheck and A4 muted audio fallback.
//! - Display guard (`display_guard` + `virtual_display`): lock screen detection & unlock
//!   auto-recovery, clamshell wake with 1.5s readiness poll, display sleep assertion, and
//!   optional circuit-breaker-protected `CGVirtualDisplay`.
//! - Supervisor (`supervisor`): lazy launch of `Contents/MacOS/linkpulse-mac-engine` with
//!   per-process 256-bit Bearer token and full `/internal/*` loopback client.
//! - Keychain (`keychain`): `Security.framework` implementation of `linkpulse_core::SecretVault`.
//! - Host control (`host_control`): implements `linkpulse_core::HostControlContract` (v1).

pub mod display_guard;
pub mod gate;
pub mod host_control;
pub mod keychain;
mod native_bridge;
pub mod permissions;
pub mod supervisor;
pub mod virtual_display;

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub use crate::display_guard::{
    DisplayGuard, DisplayGuardState, DEFAULT_WAKE_POLL_ATTEMPTS, DEFAULT_WAKE_POLL_INTERVAL,
};
pub use crate::gate::{
    build_apple_silicon_capabilities, build_apple_silicon_capabilities_with_display,
    effective_min_major, evaluate_current_host, evaluate_gate, normalize_display_refresh_hz,
    probe_current_main_display, HardwareOsInfo, HostGateDecision, MainDisplayMode,
    DEFAULT_FALLBACK_MAX_FPS, DEFAULT_FALLBACK_MAX_HEIGHT, DEFAULT_FALLBACK_MAX_WIDTH,
    DEFAULT_MIN_MACOS_MAJOR, MIN_MAJOR_ENV_VAR,
};
pub use crate::host_control::{
    HostStatusCallback, MacHostConfig, MacHostController, DEFAULT_SCREEN_LOCK_POLL_INTERVAL,
};
pub use crate::keychain::{MacKeychainVault, KEYCHAIN_SERVICE_NAME};
pub use crate::native_bridge::{
    LiveMacPlatformAdapter, MacBundleInfo, MacPlatformAdapter, NativeScreenLockObserver,
    NativeVirtualDisplay,
};
pub use crate::permissions::{
    evaluate_permissions, is_sck_monthly_recheck_error, probe_mac_permission_status,
    probe_mac_permission_status_with_adapter, request_mac_permission, request_mac_permissions,
    request_mac_permissions_with_adapter, CaptureHealthSnapshot, PermissionEvaluation,
    PermissionSnapshot, PermissionTier, DEFAULT_ACCESSIBILITY_POLL_INTERVAL,
    DEFAULT_P0_HEALTH_POLL_INTERVAL, SCK_ERROR_MONTHLY_RECHECK, SCK_ERROR_USER_DECLINED,
};
pub use crate::supervisor::{
    format_stdin_token_line, generate_core_token, is_strict_token_transport_enabled,
    parse_engine_ready_line, resolve_engine_binary, EngineHealthResponse, EngineSpawner,
    EngineSupervisor, LoopbackEngineClient, ProcessEngineSpawner, SpawnedEngine,
    CORE_TOKEN_FILE_ENV_VAR, ENGINE_BINARY_NAME, ENGINE_BIN_ENV_VAR,
    ENGINE_STRICT_TOKEN_TRANSPORT_ENV_VAR, PARENT_PID_ENV_VAR,
};
pub use crate::virtual_display::{MacVirtualDisplayManager, ENABLE_VIRTUAL_DISPLAY_ENV_VAR};

/// Legacy error type retained for backwards compatibility with earlier crate callers.
#[derive(Debug, Error)]
pub enum MacHostError {
    #[error("macOS host daemon requires Apple Silicon (arm64) and macOS 25+")]
    UnsupportedPlatform,
    #[error("missing required macOS permission: {0}")]
    PermissionDenied(&'static str),
}

/// Legacy permission health snapshot retained for backwards compatibility.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct MacPermissionHealth {
    pub screen_recording_granted: bool,
    pub accessibility_granted: bool,
    pub macos_14_or_newer: bool,
}

/// Probes live macOS Screen Recording, Accessibility, and OS baseline health without prompting.
pub fn check_permission_health() -> MacPermissionHealth {
    let adapter = LiveMacPlatformAdapter;
    let info = adapter.probe_system_info();
    let perms = adapter.preflight_permissions();
    MacPermissionHealth {
        screen_recording_granted: perms.screen_recording,
        accessibility_granted: perms.accessibility,
        macos_14_or_newer: info.os_major >= 14,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_permission_health_probe_is_callable_on_all_platforms() {
        let health = check_permission_health();
        #[cfg(not(target_os = "macos"))]
        {
            assert!(!health.screen_recording_granted);
            assert!(!health.accessibility_granted);
            assert!(!health.macos_14_or_newer);
        }
        #[cfg(target_os = "macos")]
        {
            // On macOS 15+ CI runners, NSProcessInfo must report >= 14.
            assert!(health.macos_14_or_newer);
        }
    }
}
