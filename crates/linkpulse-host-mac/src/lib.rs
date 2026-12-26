//! macOS 14+ Host Daemon (GPL-3.0).
//!
//! Uses ScreenCaptureKit (video + system audio loopback without virtual audio devices),
//! VideoToolbox hardware HEVC encoding, and CGEvent input injection behind a Moonlight-compatible
//! protocol layer.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MacHostError {
    #[error("macOS host daemon is only runnable on macOS 14+")]
    UnsupportedPlatform,
    #[error("missing required macOS permission: {0}")]
    PermissionDenied(&'static str),
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct MacPermissionHealth {
    pub screen_recording_granted: bool,
    pub accessibility_granted: bool,
    pub macos_14_or_newer: bool,
}

pub fn check_permission_health() -> MacPermissionHealth {
    #[cfg(target_os = "macos")]
    {
        // Phase 3 will query CGPreflightScreenCaptureAccess & AXIsProcessTrusted.
        MacPermissionHealth {
            screen_recording_granted: false,
            accessibility_granted: false,
            macos_14_or_newer: true,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        MacPermissionHealth {
            screen_recording_granted: false,
            accessibility_granted: false,
            macos_14_or_newer: false,
        }
    }
}
