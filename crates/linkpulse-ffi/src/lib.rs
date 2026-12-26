//! UniFFI export surface for native mobile clients (Phase 4).
//!
//! - iOS / iPadOS (`apps/ios`): SwiftUI + VideoToolbox + Metal
//! - Android (`apps/android`): Kotlin Jetpack Compose + MediaCodec low-latency SurfaceView

use linkpulse_proto::DeviceInfo;

pub fn list_cached_devices() -> Vec<DeviceInfo> {
    linkpulse_core::demo_devices()
}
