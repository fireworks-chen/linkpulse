//! Pure Native GPU Streaming Window (Architectural Redline).
//!
//! Remote desktop video streams MUST NEVER be rendered inside the Tauri WebView.
//! When the user clicks "进入桌面", the desktop shell invokes this crate so Rust directly
//! creates an independent native GPU surface:
//! - Windows: Win32 + Direct3D 11 + D3D11VA/NVDEC + Raw Input keyboard/mouse lock
//! - macOS: NSWindow + Metal + VideoToolbox zero-copy CVPixelBuffer + CGEvent

use linkpulse_proto::{QualityPreset, SessionRequest};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum NativePlayerError {
    #[error("native GPU player window failed to initialize: {0}")]
    InitFailed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeGpuBackend {
    MacosMetalVideoToolbox,
    WindowsD3d11Hardware,
    HeadlessPrototype,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeSessionDescriptor {
    pub session_id: Uuid,
    pub target_device_id: String,
    pub quality: QualityPreset,
    pub backend: NativeGpuBackend,
    pub view_only: bool,
    pub virtual_display: bool,
}

pub fn active_backend() -> NativeGpuBackend {
    #[cfg(target_os = "macos")]
    {
        NativeGpuBackend::MacosMetalVideoToolbox
    }
    #[cfg(target_os = "windows")]
    {
        NativeGpuBackend::WindowsD3d11Hardware
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        NativeGpuBackend::HeadlessPrototype
    }
}

/// Phase 0 scaffolds the session descriptor and native backend contract.
/// Phase 2 replaces this with real NSWindow+Metal / Win32+D3D11 window creation.
pub fn prepare_native_session(
    request: &SessionRequest,
) -> Result<NativeSessionDescriptor, NativePlayerError> {
    let backend = active_backend();
    let session_id = Uuid::new_v4();
    tracing::info!(
        %session_id,
        target_device = %request.target_device_id,
        ?backend,
        quality = ?request.quality,
        "Prepared native GPU streaming session descriptor"
    );

    Ok(NativeSessionDescriptor {
        session_id,
        target_device_id: request.target_device_id.clone(),
        quality: request.quality,
        backend,
        view_only: request.view_only,
        virtual_display: request.virtual_display,
    })
}
