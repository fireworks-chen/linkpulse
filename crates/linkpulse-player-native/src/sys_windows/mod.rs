//! Windows native GPU player backend (Wave 0 placeholder).
//!
//! Track B3 replaces this module with the full Win32 + Direct3D 11 + D3D11VA + WASAPI +
//! Direct2D HUD implementation.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::{NativePlayerConfig, NativePlayerError, NativeVideoCodec};

pub(crate) struct WindowsPlayerInner {
    closed: AtomicBool,
}

impl WindowsPlayerInner {
    pub(crate) fn open(_config: NativePlayerConfig) -> Result<Self, NativePlayerError> {
        Err(NativePlayerError::UnsupportedPlatform(
            "windows".to_string(),
        ))
    }

    pub(crate) fn submit_video_annex_b(
        &self,
        _codec: NativeVideoCodec,
        _is_idr: bool,
        _data: &[u8],
        _pts_us: u64,
    ) -> Result<(), NativePlayerError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(NativePlayerError::Closed);
        }
        Ok(())
    }

    pub(crate) fn submit_opus_packet(&self, _data: &[u8]) -> Result<(), NativePlayerError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(NativePlayerError::Closed);
        }
        Ok(())
    }

    pub(crate) fn update_telemetry(&self, _rtt_ms: u32, _fps: u32, _width: u32, _height: u32) {}

    pub(crate) fn set_view_only(&self, _view_only: bool) {}

    pub(crate) fn set_audio_enabled(&self, _enabled: bool) {}

    pub(crate) fn rendered_frame_count(&self) -> Option<u64> {
        None
    }

    pub(crate) fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}
