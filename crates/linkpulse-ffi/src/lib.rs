//! LinkPulse Mobile Controller C-ABI FFI crate (`Wave 3` frozen contract).
//!
//! Strictly operates in `ControllerOnly` mode for native mobile clients:
//! - iOS / iPadOS (`apps/ios`): SwiftUI + VideoToolbox + Metal
//! - Android (`apps/android`): Kotlin Jetpack Compose + MediaCodec SurfaceView + Oboe + SAF
//!
//! Exported C symbols match `include/linkpulse_ffi.h` 1:1.

pub mod abi;
mod client;
mod tools;

pub use abi::{
    lp_ffi_abi_version, lp_ffi_client_create, lp_ffi_client_destroy, lp_ffi_clipboard_sync_text,
    lp_ffi_file_transfer_enqueue_json, lp_ffi_free_string, lp_ffi_get_auth_state_json,
    lp_ffi_get_capabilities_json, lp_ffi_list_devices_json, lp_ffi_redeem_lan_pair_json,
    lp_ffi_revoke_host, lp_ffi_send_key, lp_ffi_send_mouse_abs, lp_ffi_send_touch,
    lp_ffi_set_callbacks, lp_ffi_start_session_json, lp_ffi_stop_session, lp_ffi_terminal_close,
    lp_ffi_terminal_open_json, lp_ffi_terminal_resize, lp_ffi_terminal_write_b64,
    LpAudioPacketCallback, LpClientHandle, LpEventCallback, LpFfiStatus, LpTouchAction,
    LpVideoFrameCallback, LINKPULSE_FFI_ABI_VERSION,
};
pub use client::MobileSessionDescriptor;

use linkpulse_proto::DeviceInfo;

/// Backward-compatible Rust helper returning the legacy demo device fixture list.
pub fn list_cached_devices() -> Vec<DeviceInfo> {
    linkpulse_core::demo_devices()
}
