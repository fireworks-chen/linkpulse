//! Pure Native GPU Streaming Window (Architectural Redline).
//!
//! Remote desktop video streams MUST NEVER be rendered inside the Tauri WebView.
//! When the user clicks "进入桌面", the desktop shell invokes this crate so Rust directly
//! creates an independent native GPU surface:
//! - macOS: NSWindow + CAMetalLayer (zero-copy NV12 IOSurface) + VideoToolbox + AudioToolbox + native NSView input capture
//! - Windows: Win32 + Direct3D 11 + D3D11VA/NVDEC + Raw Input keyboard/mouse lock (stubbed on non-macOS builds)

pub mod annexb;
pub mod geometry;
pub mod keymap;

#[cfg(target_os = "macos")]
pub mod sys_macos;
#[cfg(target_os = "windows")]
pub mod sys_windows;

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use linkpulse_proto::{QualityPreset, SessionRequest, VideoCodec};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

pub use keymap::{
    KEY_MODIFIER_ALT, KEY_MODIFIER_CTRL, KEY_MODIFIER_EXTENDED, KEY_MODIFIER_META,
    KEY_MODIFIER_SHIFT,
};

/// Moonlight/Sunshine compatible mouse button constants (matching `Limelight.h`).
pub const MOUSE_BUTTON_LEFT: u8 = 0x01;
pub const MOUSE_BUTTON_MIDDLE: u8 = 0x02;
pub const MOUSE_BUTTON_RIGHT: u8 = 0x03;
pub const MOUSE_BUTTON_X1: u8 = 0x04;
pub const MOUSE_BUTTON_X2: u8 = 0x05;

#[derive(Debug, Error)]
pub enum NativePlayerError {
    #[error("native GPU player window failed to initialize: {0}")]
    InitFailed(String),
    #[error("invalid native player configuration: {0}")]
    InvalidConfig(String),
    #[error("native player requires an IDR keyframe with parameter sets")]
    NeedIdr,
    #[error("native video decode failed: {0}")]
    VideoDecodeFailed(String),
    #[error("native audio decode failed: {0}")]
    AudioDecodeFailed(String),
    #[error("native player window is already closed")]
    Closed,
    #[error("native player window is not implemented on this platform: {0}")]
    UnsupportedPlatform(String),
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

/// Hardware video codec accepted by the native GPU streaming player.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NativeVideoCodec {
    H264,
    Hevc,
    Av1,
}

impl NativeVideoCodec {
    /// Converts a `linkpulse_proto::VideoCodec` into a `NativeVideoCodec`.
    pub fn from_proto_codec(codec: VideoCodec) -> Option<Self> {
        match codec {
            VideoCodec::H264 => Some(Self::H264),
            VideoCodec::Hevc => Some(Self::Hevc),
            VideoCodec::Av1 => Some(Self::Av1),
        }
    }
}

/// Resolution mode for physical and virtual displays (`跟随当前显示屏` / `跟随被控端` / `其他分辨率`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u32)]
pub enum ResolutionMode {
    FollowController = 0,
    FollowHost = 1,
    Custom = 2,
}

impl ResolutionMode {
    pub fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::FollowController,
            1 => Self::FollowHost,
            _ => Self::Custom,
        }
    }
}

/// Host privacy screen mode (`被控端防窥模式`: `不启用` / `黑屏防护` / `关闭显示屏`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u32)]
pub enum PrivacyScreenMode {
    Off = 0,
    BlankScreen = 1,
    CloseDisplay = 2,
}

impl PrivacyScreenMode {
    pub fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::BlankScreen,
            2 => Self::CloseDisplay,
            _ => Self::Off,
        }
    }
}

/// Streaming quality presets (`画质`: 自动 / 省流 / 高清 / 超清 / 蓝光 / 原画).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u32)]
pub enum StreamQualityMode {
    Auto = 0,
    Smooth = 1,
    Hd = 2,
    UltraHd = 3,
    Bluray = 4,
    Original = 5,
}

impl StreamQualityMode {
    pub fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::Smooth,
            2 => Self::Hd,
            3 => Self::UltraHd,
            4 => Self::Bluray,
            5 => Self::Original,
            _ => Self::Auto,
        }
    }

    pub fn from_proto_preset(preset: QualityPreset) -> Self {
        match preset {
            QualityPreset::Smooth => Self::Hd,
            QualityPreset::Balanced => Self::UltraHd,
            QualityPreset::Original => Self::Original,
        }
    }

    /// Default preset bitrate in kbps when custom bitrate is disabled (`None` for `Auto`).
    pub fn preset_bitrate_kbps(self) -> Option<u32> {
        match self {
            Self::Auto => None,
            Self::Smooth => Some(8_000),
            Self::Hd => Some(15_000),
            Self::UltraHd => Some(35_000),
            Self::Bluray => Some(60_000),
            Self::Original => Some(90_000),
        }
    }
}

/// Video color pipeline mode (`常规色彩 4:2:0` / `真彩 4:4:4` / `HDR 10-bit`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u32)]
pub enum ColorMode {
    Standard420 = 0,
    TrueColor444 = 1,
    Hdr10 = 2,
}

impl ColorMode {
    pub fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::TrueColor444,
            2 => Self::Hdr10,
            _ => Self::Standard420,
        }
    }
}

/// Preferred hardware video codec (`自动` / `H.264` / `H.265` / `AV1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u32)]
pub enum CodecPreference {
    Auto = 0,
    H264 = 1,
    Hevc = 2,
    Av1 = 3,
}

impl CodecPreference {
    pub fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::H264,
            2 => Self::Hevc,
            3 => Self::Av1,
            _ => Self::Auto,
        }
    }
}

/// Complete live stream configuration snapshot pushed from the Rust session controller
/// into the native macOS/Windows toolbar, popovers, and Control Center menus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeStreamState {
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    pub controller_width: u32,
    pub controller_height: u32,
    pub host_native_width: u32,
    pub host_native_height: u32,
    pub resolution_mode: ResolutionMode,
    pub virtual_display: bool,
    pub virtual_display_supported: bool,
    pub quality_mode: StreamQualityMode,
    pub custom_bitrate_enabled: bool,
    pub custom_bitrate_kbps: u32,
    pub codec: NativeVideoCodec,
    pub codec_preference: CodecPreference,
    pub color_mode: ColorMode,
    pub privacy_mode: PrivacyScreenMode,
    pub host_muted: bool,
    pub auto_lock_on_disconnect: bool,
    pub reconfiguring: bool,
}

/// Control actions emitted by the native top bar / control center or native window lifecycle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlayerControlEvent {
    Disconnect,
    CycleQuality,
    ToggleAudio(bool),
    ToggleVirtualDisplay(bool),
    ToggleViewOnly(bool),
    SendCtrlAltDel,
    FirstFramePresented,
    WindowClosed,
    OpenFileTransfer,
    OpenTerminal,
    OpenPortForwarding,
    SetResolution {
        mode: ResolutionMode,
        width: u32,
        height: u32,
        virtual_display: Option<bool>,
        fps: Option<u32>,
    },
    SetFps(u32),
    SetQualityMode(StreamQualityMode),
    SetBitrate {
        custom: bool,
        bitrate_kbps: u32,
    },
    SetCodecPreference(CodecPreference),
    SetColorMode(ColorMode),
    SetPrivacyMode(PrivacyScreenMode),
    SetHostMuted(bool),
    SetAutoLockOnDisconnect(bool),
}

/// Native keyboard, mouse, and scroll input events captured by the native GPU window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PlayerInputEvent {
    MouseMoveRelative {
        dx: i16,
        dy: i16,
    },
    MousePosition {
        x: i16,
        y: i16,
        ref_width: i16,
        ref_height: i16,
    },
    MouseButton {
        button: u8,
        pressed: bool,
    },
    Scroll {
        vertical: i16,
        horizontal: i16,
    },
    Key {
        vk_code: i16,
        pressed: bool,
        modifiers: u8,
    },
}

/// Configuration used to open a dedicated pure-native GPU streaming window.
#[derive(Clone)]
pub struct NativePlayerConfig {
    pub session_id: Uuid,
    pub device_name: String,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub codec: NativeVideoCodec,
    pub view_only: bool,
    pub virtual_display: bool,
    pub on_input: Arc<dyn Fn(PlayerInputEvent) + Send + Sync>,
    pub on_control: Arc<dyn Fn(PlayerControlEvent) + Send + Sync>,
    pub on_file_drop: Option<Arc<dyn Fn(Vec<PathBuf>) + Send + Sync>>,
}

impl fmt::Debug for NativePlayerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativePlayerConfig")
            .field("session_id", &self.session_id)
            .field("device_name", &self.device_name)
            .field("width", &self.width)
            .field("height", &self.height)
            .field("fps", &self.fps)
            .field("codec", &self.codec)
            .field("view_only", &self.view_only)
            .field("virtual_display", &self.virtual_display)
            .finish_non_exhaustive()
    }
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

/// Probed local GPU hardware decoder + shader capabilities for negotiating safe stream formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalVideoDecoderCapabilities {
    pub h264: bool,
    pub hevc_8bit: bool,
    pub hevc_10bit: bool,
    pub av1_8bit: bool,
    pub av1_10bit: bool,
    pub yuv444_8bit: bool,
    pub yuv444_10bit: bool,
    pub hdr10: bool,
    pub ffmpeg_available: bool,
}

impl LocalVideoDecoderCapabilities {
    /// Returns whether the local native decoder can decode `codec` (8-bit 4:2:0 baseline).
    pub fn supports_codec(&self, codec: VideoCodec) -> bool {
        match codec {
            VideoCodec::H264 => self.h264,
            VideoCodec::Hevc => self.hevc_8bit,
            VideoCodec::Av1 => self.av1_8bit,
        }
    }

    /// Returns whether the local native decoder + shader pipeline supports `color_mode`.
    pub fn supports_color_mode(&self, mode: ColorMode) -> bool {
        match mode {
            ColorMode::Standard420 => true,
            ColorMode::TrueColor444 => self.yuv444_8bit || self.yuv444_10bit,
            ColorMode::Hdr10 => self.hdr10,
        }
    }
}

/// Per-frame timing & depacketizer provenance metadata forwarded alongside Annex-B payloads.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct VideoFrameTimingMeta {
    pub pts_us: u64,
    pub receive_time_us: u64,
    pub enqueue_time_us: u64,
    /// Host processing latency in 1/10 ms units (`DECODE_UNIT.frameHostProcessingLatency`).
    pub host_processing_latency_100us: u16,
    /// `true` when delivered directly from `moonlight-common-c`'s validated depacketizer.
    pub trusted_depacketizer: bool,
}

/// Extended per-stage telemetry snapshot surfaced into the native player HUD & stats card.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamTelemetryMetrics {
    pub rtt_ms: u32,
    pub fps: u32,
    pub width: u32,
    pub height: u32,
    /// Actual measured incoming video wire bitrate in kbps (from `LiGetRTPVideoStats`).
    pub rx_bitrate_kbps: u32,
    /// Rolling EWMA decode time in tenths of a millisecond (`15` = `1.5 ms`).
    pub decode_ms_tenths: u32,
    /// Rolling EWMA pacer queue wait time in tenths of a millisecond.
    pub queue_ms_tenths: u32,
    /// Rolling EWMA D3D11/D2D render submission time in tenths of a millisecond.
    pub render_ms_tenths: u32,
    /// Rolling EWMA `SwapChain::Present` duration in tenths of a millisecond.
    pub present_ms_tenths: u32,
    /// Rolling EWMA host capture+encode processing latency in tenths of a millisecond.
    pub host_proc_ms_tenths: u32,
}

/// Returns the probed local GPU decoder & pixel-format capability matrix (cached per adapter).
pub fn local_video_decoder_capabilities() -> LocalVideoDecoderCapabilities {
    #[cfg(target_os = "macos")]
    {
        let av1 = sys_macos::supports_hardware_av1();
        LocalVideoDecoderCapabilities {
            h264: true,
            hevc_8bit: true,
            hevc_10bit: true,
            av1_8bit: av1,
            av1_10bit: av1,
            yuv444_8bit: false,
            yuv444_10bit: false,
            hdr10: true,
            ffmpeg_available: false,
        }
    }
    #[cfg(target_os = "windows")]
    {
        sys_windows::local_video_decoder_capabilities()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        LocalVideoDecoderCapabilities {
            h264: true,
            hevc_8bit: true,
            hevc_10bit: false,
            av1_8bit: false,
            av1_10bit: false,
            yuv444_8bit: false,
            yuv444_10bit: false,
            hdr10: false,
            ffmpeg_available: false,
        }
    }
}

/// Returns whether the local native GPU player backend can currently decode `codec`.
///
/// On Windows, H.264 is always supported via the built-in Media Foundation D3D11VA MFT, while
/// HEVC and AV1 require the dynamically loaded FFmpeg 7.1 runtime DLLs (`avcodec-61.dll` +
/// `avutil-59.dll`) to be present. Stream negotiation MUST query this so clients without
/// FFmpeg DLLs cleanly negotiate H.264 instead of requesting an undecodable HEVC stream.
pub fn supports_video_codec(codec: VideoCodec) -> bool {
    local_video_decoder_capabilities().supports_codec(codec)
}

/// Returns the local primary display's hardware refresh rate in Hz (e.g. `60`, `120`, `144`).
///
/// Matches upstream `moonlight-qt` display refresh probing so stream negotiation caps FPS to
/// what the client monitor can physically display instead of wasting encoder/Wi-Fi bandwidth.
pub fn primary_display_refresh_hz() -> Option<u32> {
    #[cfg(target_os = "macos")]
    {
        sys_macos::primary_display_refresh_hz()
    }
    #[cfg(target_os = "windows")]
    {
        sys_windows::primary_display_refresh_hz()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Returns the local primary display's physical pixel resolution `(width, height)`
/// (e.g. `(2560, 1600)` on Retina MacBook or `(3840, 2160)` on 4K Windows monitors)
/// so `跟随当前显示屏` matches the controller's real display natively.
pub fn primary_display_resolution() -> Option<(u32, u32)> {
    #[cfg(target_os = "macos")]
    {
        sys_macos::primary_display_resolution()
    }
    #[cfg(target_os = "windows")]
    {
        sys_windows::primary_display_resolution()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Prepares the session descriptor and selects the active native GPU backend contract.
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

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod stub_backend {
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::{NativePlayerConfig, NativePlayerError, NativeVideoCodec};

    pub(crate) struct StubPlayerInner {
        closed: AtomicBool,
    }

    impl StubPlayerInner {
        pub(crate) fn open(_config: NativePlayerConfig) -> Result<Self, NativePlayerError> {
            Err(NativePlayerError::UnsupportedPlatform(
                std::env::consts::OS.to_string(),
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

        pub(crate) fn submit_video_padded_annex_b(
            &self,
            codec: NativeVideoCodec,
            is_idr: bool,
            data: &[u8],
            _padded_ptr: Option<*const u8>,
            timing: crate::VideoFrameTimingMeta,
        ) -> Result<(), NativePlayerError> {
            self.submit_video_annex_b(codec, is_idr, data, timing.pts_us)
        }

        pub(crate) fn submit_opus_packet(&self, _data: &[u8]) -> Result<(), NativePlayerError> {
            if self.closed.load(Ordering::Acquire) {
                return Err(NativePlayerError::Closed);
            }
            Ok(())
        }

        pub(crate) fn update_telemetry(&self, _rtt_ms: u32, _fps: u32, _width: u32, _height: u32) {}

        pub(crate) fn update_telemetry_extended(&self, _metrics: crate::StreamTelemetryMetrics) {}

        pub(crate) fn pipeline_timing_snapshot(&self) -> Option<crate::StreamTelemetryMetrics> {
            None
        }

        pub(crate) fn set_view_only(&self, _view_only: bool) {}

        pub(crate) fn set_audio_enabled(&self, _enabled: bool) {}

        pub(crate) fn sync_stream_state(&self, _state: crate::NativeStreamState) {}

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
}

/// Thread-safe handle to a pure-native OS GPU streaming window.
///
/// On macOS this owns an `NSWindow` backed by `CAMetalLayer` (zero-copy NV12 `CVPixelBuffer`
/// via `CVMetalTextureCache`), a real-time `VTDecompressionSession`, an `AudioToolbox` Opus
/// decoder + low-latency `AudioQueue`, a dark translucent native floating HUD pill, and native
/// `NSView` mouse/keyboard capture.
pub struct NativePlayerWindow {
    session_id: Uuid,
    #[cfg(target_os = "macos")]
    inner: sys_macos::MacosPlayerInner,
    #[cfg(target_os = "windows")]
    inner: sys_windows::WindowsPlayerInner,
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    inner: stub_backend::StubPlayerInner,
}

impl fmt::Debug for NativePlayerWindow {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativePlayerWindow")
            .field("session_id", &self.session_id)
            .field("backend", &active_backend())
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl NativePlayerWindow {
    /// Opens a dedicated native GPU streaming window for the remote desktop session.
    pub fn open(config: NativePlayerConfig) -> Result<Self, NativePlayerError> {
        if config.width == 0 || config.height == 0 {
            return Err(NativePlayerError::InvalidConfig(
                "video width and height must be non-zero".to_string(),
            ));
        }

        let session_id = config.session_id;
        tracing::info!(
            %session_id,
            device = %config.device_name,
            width = config.width,
            height = config.height,
            fps = config.fps,
            codec = ?config.codec,
            view_only = config.view_only,
            virtual_display = config.virtual_display,
            backend = ?active_backend(),
            "Opening pure-native GPU streaming window"
        );

        #[cfg(target_os = "macos")]
        let inner = sys_macos::MacosPlayerInner::open(config)?;
        #[cfg(target_os = "windows")]
        let inner = sys_windows::WindowsPlayerInner::open(config)?;
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        let inner = stub_backend::StubPlayerInner::open(config)?;

        Ok(Self { session_id, inner })
    }

    /// Returns the session UUID associated with this player window.
    pub fn session_id(&self) -> Uuid {
        self.session_id
    }

    /// Returns `true` if `close()` has been called.
    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    /// Submits an Annex-B H.264 or HEVC access unit to the native hardware decoder.
    pub fn submit_video_annex_b(
        &self,
        codec: NativeVideoCodec,
        is_idr: bool,
        data: &[u8],
        pts_us: u64,
    ) -> Result<(), NativePlayerError> {
        self.inner.submit_video_annex_b(codec, is_idr, data, pts_us)
    }

    /// Submits a zero-copy padded Annex-B access unit with per-frame timing & depacketizer
    /// provenance metadata.
    ///
    /// # Safety
    /// When `padded_ptr` is `Some(ptr)`, `ptr` MUST point to the exact same bytes as `data`
    /// followed by at least `64` readable zero bytes (`AV_INPUT_BUFFER_PADDING_SIZE`).
    pub unsafe fn submit_video_padded_annex_b(
        &self,
        codec: NativeVideoCodec,
        is_idr: bool,
        data: &[u8],
        padded_ptr: Option<*const u8>,
        timing: VideoFrameTimingMeta,
    ) -> Result<(), NativePlayerError> {
        self.inner
            .submit_video_padded_annex_b(codec, is_idr, data, padded_ptr, timing)
    }

    /// Submits a 48kHz stereo Opus audio packet for low-latency native decoding and playback.
    pub fn submit_opus_packet(&self, data: &[u8]) -> Result<(), NativePlayerError> {
        self.inner.submit_opus_packet(data)
    }

    /// Updates the native floating HUD telemetry readout (`"{rtt}ms · {fps} FPS · {w}×{h}"`).
    pub fn update_telemetry(&self, rtt_ms: u32, fps: u32, width: u32, height: u32) {
        self.inner.update_telemetry(rtt_ms, fps, width, height);
    }

    /// Updates the native HUD with extended per-stage timings and real measured wire bitrate.
    pub fn update_telemetry_extended(&self, metrics: StreamTelemetryMetrics) {
        self.inner.update_telemetry_extended(metrics);
    }

    /// Returns the native pipeline's live EWMA decode/queue/render/present timing snapshot.
    pub fn pipeline_timing_snapshot(&self) -> Option<StreamTelemetryMetrics> {
        self.inner.pipeline_timing_snapshot()
    }

    /// Enables or disables view-only mode (suppressing remote mouse & keyboard forwarding).
    pub fn set_view_only(&self, view_only: bool) {
        self.inner.set_view_only(view_only);
    }

    /// Enables or mutes native remote audio playback.
    pub fn set_audio_enabled(&self, enabled: bool) {
        self.inner.set_audio_enabled(enabled);
    }

    /// Synchronizes full live stream configuration (resolution mode, virtual display, bitrate,
    /// FPS, color mode, codec, privacy screen, host mute, auto-lock) into native OS chrome.
    pub fn sync_stream_state(&self, state: NativeStreamState) {
        self.inner.sync_stream_state(state);
    }

    /// Returns the cumulative number of frames presented by the native GPU renderer,
    /// or `None` if the active backend does not report presentation counts yet.
    pub fn rendered_frame_count(&self) -> Option<u64> {
        self.inner.rendered_frame_count()
    }

    /// Closes the native player window and releases hardware decoder/audio resources.
    /// Idempotent and safe to invoke from any thread.
    pub fn close(&self) {
        self.inner.close();
    }
}

impl Drop for NativePlayerWindow {
    fn drop(&mut self) {
        self.inner.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::annexb::{
        annex_b_to_length_prefixed, extract_h264_parameter_sets, extract_hevc_parameter_sets,
        nalus_to_length_prefixed, parse_access_unit, parse_annex_b_nalus, H264_NAL_IDR_SLICE,
        H264_NAL_PPS, H264_NAL_SPS, HEVC_NAL_IDR_W_RADL, HEVC_NAL_PPS, HEVC_NAL_SPS, HEVC_NAL_VPS,
    };
    use crate::geometry::{compute_video_viewport, map_view_point_to_video};
    use crate::keymap::{
        mac_modifiers_to_moonlight, macos_keycode_to_vk, map_macos_key_event, MAC_MOD_COMMAND,
        MAC_MOD_CONTROL, MAC_MOD_OPTION, MAC_MOD_SHIFT,
    };

    #[test]
    fn backward_compatible_exports_work() {
        let req = SessionRequest {
            target_device_id: "win-workstation".to_string(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: true,
            client_width: 2560,
            client_height: 1440,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: None,
            client_name: None,
            controller_spki_sha256: None,
            requested_permissions: None,
        };
        let desc = prepare_native_session(&req).expect("prepare_native_session should succeed");
        assert_eq!(desc.target_device_id, "win-workstation");
        assert_eq!(desc.quality, QualityPreset::Balanced);
        assert_eq!(desc.backend, active_backend());
        assert!(!desc.view_only);
        assert!(desc.virtual_display);
    }

    #[test]
    fn native_player_window_is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<NativePlayerWindow>();
        assert_send_sync::<NativePlayerConfig>();
    }

    #[test]
    fn annex_b_h264_sps_pps_extraction_and_avcc_conversion() {
        // Mixed 4-byte and 3-byte start codes + AUD + SPS + PPS + SEI + IDR slice
        let mut bitstream = Vec::new();
        // AUD (type 9) - should be skipped in sample output
        bitstream.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x09, 0xF0]);
        // SPS (type 7) with 4-byte start code
        let sps = [
            0x67u8, 0x42, 0xC0, 0x1F, 0xDA, 0x01, 0x40, 0x16, 0xEC, 0x04, 0x40,
        ];
        bitstream.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        bitstream.extend_from_slice(&sps);
        // PPS (type 8) with 3-byte start code
        let pps = [0x68u8, 0xCE, 0x3C, 0x80];
        bitstream.extend_from_slice(&[0x00, 0x00, 0x01]);
        bitstream.extend_from_slice(&pps);
        // Extra zero_byte before 4-byte start code + IDR slice (type 5)
        let idr = [0x65u8, 0x88, 0x84, 0x21, 0xA0, 0xFF];
        bitstream.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x01]);
        bitstream.extend_from_slice(&idr);

        let nalus = parse_annex_b_nalus(&bitstream);
        assert_eq!(nalus.len(), 4);
        assert_eq!(nalus[1].h264_type(), Some(H264_NAL_SPS));
        assert_eq!(nalus[2].h264_type(), Some(H264_NAL_PPS));
        assert_eq!(nalus[3].h264_type(), Some(H264_NAL_IDR_SLICE));

        let (sps_list, pps_list) = extract_h264_parameter_sets(&bitstream);
        assert_eq!(sps_list, vec![&sps[..]]);
        assert_eq!(pps_list, vec![&pps[..]]);

        let unit = parse_access_unit(NativeVideoCodec::H264, &bitstream);
        assert!(unit.has_complete_parameter_sets());
        assert!(unit.has_idr);
        assert_eq!(unit.sample_nalus, vec![&idr[..]]);

        let avcc = annex_b_to_length_prefixed(NativeVideoCodec::H264, &bitstream);
        assert_eq!(avcc.len(), 4 + idr.len());
        assert_eq!(&avcc[0..4], &(idr.len() as u32).to_be_bytes());
        assert_eq!(&avcc[4..], &idr);
    }

    #[test]
    fn annex_b_hevc_vps_sps_pps_extraction_and_hvcc_conversion() {
        // HEVC NALU header: (nal_unit_type << 1) in byte 0, nuh_temporal_id_plus1 = 1 in byte 1
        let vps = [(HEVC_NAL_VPS << 1), 0x01, 0x0C, 0x01, 0xFF, 0xFF];
        let sps = [
            (HEVC_NAL_SPS << 1),
            0x01,
            0x01,
            0x01,
            0x60,
            0x00,
            0x00,
            0x03,
        ];
        let pps = [(HEVC_NAL_PPS << 1), 0x01, 0xC1, 0x73, 0xD0, 0x89];
        let slice1 = [(HEVC_NAL_IDR_W_RADL << 1), 0x01, 0xAF, 0x10, 0x20];
        let slice2 = [(HEVC_NAL_IDR_W_RADL << 1), 0x01, 0x33, 0x44];

        let mut bitstream = Vec::new();
        bitstream.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        bitstream.extend_from_slice(&vps);
        bitstream.extend_from_slice(&[0x00, 0x00, 0x01]);
        bitstream.extend_from_slice(&sps);
        bitstream.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        bitstream.extend_from_slice(&pps);
        bitstream.extend_from_slice(&[0x00, 0x00, 0x01]);
        bitstream.extend_from_slice(&slice1);
        bitstream.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        bitstream.extend_from_slice(&slice2);

        let (vps_list, sps_list, pps_list) = extract_hevc_parameter_sets(&bitstream);
        assert_eq!(vps_list, vec![&vps[..]]);
        assert_eq!(sps_list, vec![&sps[..]]);
        assert_eq!(pps_list, vec![&pps[..]]);

        let unit = parse_access_unit(NativeVideoCodec::Hevc, &bitstream);
        assert!(unit.has_complete_parameter_sets());
        assert!(unit.has_idr);
        assert_eq!(unit.sample_nalus.len(), 2);

        let hvcc = unit.to_length_prefixed_sample();
        let expected = nalus_to_length_prefixed(&[&slice1[..], &slice2[..]]);
        assert_eq!(hvcc, expected);
        assert_eq!(&hvcc[0..4], &(slice1.len() as u32).to_be_bytes());
        assert_eq!(&hvcc[4..4 + slice1.len()], &slice1);
        let second_off = 4 + slice1.len();
        assert_eq!(
            &hvcc[second_off..second_off + 4],
            &(slice2.len() as u32).to_be_bytes()
        );
        assert_eq!(&hvcc[second_off + 4..], &slice2);
    }

    #[test]
    fn macos_to_windows_vk_mapping_table_is_accurate() {
        // Letters A-Z spot checks & full alphabet uniqueness
        let letter_kvks: &[(u16, i16)] = &[
            (0x00, 0x41), // A
            (0x0B, 0x42), // B
            (0x08, 0x43), // C
            (0x02, 0x44), // D
            (0x0E, 0x45), // E
            (0x03, 0x46), // F
            (0x05, 0x47), // G
            (0x04, 0x48), // H
            (0x22, 0x49), // I
            (0x26, 0x4A), // J
            (0x28, 0x4B), // K
            (0x25, 0x4C), // L
            (0x2E, 0x4D), // M
            (0x2D, 0x4E), // N
            (0x1F, 0x4F), // O
            (0x23, 0x50), // P
            (0x0C, 0x51), // Q
            (0x0F, 0x52), // R
            (0x01, 0x53), // S
            (0x11, 0x54), // T
            (0x20, 0x55), // U
            (0x09, 0x56), // V
            (0x0D, 0x57), // W
            (0x07, 0x58), // X
            (0x10, 0x59), // Y
            (0x06, 0x5A), // Z
        ];
        for &(kvk, expected_vk) in letter_kvks {
            let mapped = macos_keycode_to_vk(kvk).expect("letter kVK must map");
            assert_eq!(mapped.vk_code, expected_vk);
            assert!(!mapped.extended);
        }

        // Digits 0-9
        let digit_kvks: &[(u16, i16)] = &[
            (0x1D, 0x30),
            (0x12, 0x31),
            (0x13, 0x32),
            (0x14, 0x33),
            (0x15, 0x34),
            (0x17, 0x35),
            (0x16, 0x36),
            (0x1A, 0x37),
            (0x1C, 0x38),
            (0x19, 0x39),
        ];
        for &(kvk, expected_vk) in digit_kvks {
            assert_eq!(macos_keycode_to_vk(kvk).unwrap().vk_code, expected_vk);
        }

        // Control, arrows, modifiers, extended keys, and function keys
        assert_eq!(macos_keycode_to_vk(0x24).unwrap().vk_code, 0x0D); // Return
        assert_eq!(macos_keycode_to_vk(0x35).unwrap().vk_code, 0x1B); // Escape
        assert_eq!(macos_keycode_to_vk(0x33).unwrap().vk_code, 0x08); // Backspace
        assert_eq!(macos_keycode_to_vk(0x75).unwrap().vk_code, 0x2E); // ForwardDelete -> VK_DELETE
        assert!(macos_keycode_to_vk(0x75).unwrap().extended);

        // Arrow keys must set MODIFIER_EXTENDED
        let (left_vk, left_mods) = map_macos_key_event(0x7B, MAC_MOD_SHIFT).unwrap();
        assert_eq!(left_vk, 0x25);
        assert_eq!(left_mods, KEY_MODIFIER_SHIFT | KEY_MODIFIER_EXTENDED);

        // Numpad Enter vs Main Enter
        assert!(!macos_keycode_to_vk(0x24).unwrap().extended);
        assert!(macos_keycode_to_vk(0x4C).unwrap().extended);
        assert_eq!(macos_keycode_to_vk(0x4C).unwrap().vk_code, 0x0D);

        // Modifiers translation
        let all_mods = mac_modifiers_to_moonlight(
            MAC_MOD_SHIFT | MAC_MOD_CONTROL | MAC_MOD_OPTION | MAC_MOD_COMMAND,
        );
        assert_eq!(
            all_mods,
            KEY_MODIFIER_SHIFT | KEY_MODIFIER_CTRL | KEY_MODIFIER_ALT | KEY_MODIFIER_META
        );

        // Left/Right modifier distinction
        assert_eq!(macos_keycode_to_vk(0x38).unwrap().vk_code, 0xA0); // VK_LSHIFT
        assert_eq!(macos_keycode_to_vk(0x3C).unwrap().vk_code, 0xA1); // VK_RSHIFT
        assert_eq!(macos_keycode_to_vk(0x3B).unwrap().vk_code, 0xA2); // VK_LCONTROL
        assert_eq!(macos_keycode_to_vk(0x3E).unwrap().vk_code, 0xA3); // VK_RCONTROL
        assert_eq!(macos_keycode_to_vk(0x3A).unwrap().vk_code, 0xA4); // VK_LMENU
        assert_eq!(macos_keycode_to_vk(0x3D).unwrap().vk_code, 0xA5); // VK_RMENU
        assert_eq!(macos_keycode_to_vk(0x37).unwrap().vk_code, 0x5B); // VK_LWIN
        assert_eq!(macos_keycode_to_vk(0x36).unwrap().vk_code, 0x5C); // VK_RWIN

        // F1-F12
        assert_eq!(macos_keycode_to_vk(0x7A).unwrap().vk_code, 0x70); // F1
        assert_eq!(macos_keycode_to_vk(0x6F).unwrap().vk_code, 0x7B); // F12
        assert!(macos_keycode_to_vk(0xFFFF).is_none());
    }

    #[test]
    fn video_aspect_ratio_letterbox_and_pillarbox_coordinate_mapping() {
        // Case 1: 16:9 video (1920x1080) inside 16:10 MacBook window (1280x800) -> letterbox top/bottom
        // Rendered video is 1280x720 centered vertically at y = 40..760.
        let rect = compute_video_viewport(1280.0, 800.0, 1920, 1080).unwrap();
        assert!((rect.x - 0.0).abs() < 1e-6);
        assert!((rect.y - 40.0).abs() < 1e-6);
        assert!((rect.width - 1280.0).abs() < 1e-6);
        assert!((rect.height - 720.0).abs() < 1e-6);
        assert!((rect.ndc_scale_x - 1.0).abs() < 1e-5);
        assert!((rect.ndc_scale_y - 0.9).abs() < 1e-5);

        // Top-left of video area (0, 40) -> (0, 0)
        let tl = map_view_point_to_video(0.0, 40.0, 1280.0, 800.0, 1920, 1080).unwrap();
        assert_eq!(
            (tl.x, tl.y, tl.ref_width, tl.ref_height),
            (0, 0, 1920, 1080)
        );
        assert!(tl.inside_video);

        // Center of window (640, 400) -> center of 1920x1080
        let center = map_view_point_to_video(640.0, 400.0, 1280.0, 800.0, 1920, 1080).unwrap();
        assert!((center.x - 960).abs() <= 1);
        assert!((center.y - 540).abs() <= 1);
        assert!(center.inside_video);

        // Bottom-right of video area (1280, 760) -> (1919, 1079)
        let br = map_view_point_to_video(1280.0, 760.0, 1280.0, 800.0, 1920, 1080).unwrap();
        assert_eq!((br.x, br.y), (1919, 1079));
        assert!(br.inside_video);

        // Inside top letterbox bar (640, 10) -> clamped to y=0, inside_video=false
        let top_bar = map_view_point_to_video(640.0, 10.0, 1280.0, 800.0, 1920, 1080).unwrap();
        assert_eq!(top_bar.y, 0);
        assert!(!top_bar.inside_video);

        // Case 2: 16:9 video (2560x1440) inside ultrawide window (2560x1080) -> pillarbox left/right
        // Rendered video is 1920x1080 centered horizontally at x = 320..2240.
        let wide_rect = compute_video_viewport(2560.0, 1080.0, 2560, 1440).unwrap();
        assert!((wide_rect.x - 320.0).abs() < 1e-6);
        assert!((wide_rect.y - 0.0).abs() < 1e-6);
        assert!((wide_rect.width - 1920.0).abs() < 1e-6);
        assert!((wide_rect.height - 1080.0).abs() < 1e-6);
        assert!((wide_rect.ndc_scale_x - 0.75).abs() < 1e-5);
        assert!((wide_rect.ndc_scale_y - 1.0).abs() < 1e-5);

        let left_bar = map_view_point_to_video(100.0, 540.0, 2560.0, 1080.0, 2560, 1440).unwrap();
        assert_eq!(left_bar.x, 0);
        assert!((left_bar.y - 720).abs() <= 1);
        assert!(!left_bar.inside_video);

        let right_edge =
            map_view_point_to_video(2240.0, 1080.0, 2560.0, 1080.0, 2560, 1440).unwrap();
        assert_eq!((right_edge.x, right_edge.y), (2559, 1439));
        assert!(right_edge.inside_video);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_objc_native_linkage_and_metal_audio_videotoolbox_probes() {
        // 1. Verify Objective-C native library linkage & ABI version.
        assert_eq!(sys_macos::native_abi_version(), 0x0001_0000);

        // 2. Verify Metal device + inline NV12 MSL shader compilation + CVMetalTextureCache.
        sys_macos::probe_metal_pipeline().expect(
            "Metal NV12 shader pipeline and CVMetalTextureCache should initialize on macOS",
        );

        // 3. Verify AudioToolbox built-in Opus -> 48kHz stereo PCM converter & real Opus packet decode.
        sys_macos::probe_audio_opus_converter()
            .expect("AudioToolbox Opus -> LinearPCM converter should initialize on macOS");

        // Standard RFC 6716 Opus 5ms stereo CELT silence packet (TOC 0xEC: config 29=5ms FB CELT, stereo, 1 frame)
        let opus_5ms_stereo: &[u8] = &[0xEC, 0xFF, 0xFE];
        let decoded_5ms = sys_macos::probe_audio_opus_decode(opus_5ms_stereo)
            .expect("AudioToolbox should decode 5ms stereo Opus packet");
        assert_eq!(decoded_5ms, 240);

        // Standard RFC 6716 Opus 20ms stereo CELT silence packet (TOC 0xFC: config 31=20ms FB CELT, stereo, 1 frame)
        let opus_20ms_stereo: &[u8] = &[0xFC, 0xFF, 0xFE];
        let decoded_20ms = sys_macos::probe_audio_opus_decode(opus_20ms_stereo)
            .expect("AudioToolbox should decode 20ms stereo Opus packet");
        assert_eq!(decoded_20ms, 960);

        // 4. Verify VideoToolbox H.264 Annex-B SPS+PPS -> CMVideoFormatDescription + VTDecompressionSession.
        // Valid H.264 High Profile 1920x1080 SPS + PPS.
        let h264_annex_b: &[u8] = &[
            // 4-byte start code + SPS (1920x1080, High profile level 4.0)
            0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, 0xAC, 0xD9, 0x40, 0x78, 0x02, 0x27,
            0xE5, 0xC0, 0x44, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0xF0, 0x3C,
            0x60, 0xC6, 0x58, // 4-byte start code + PPS
            0x00, 0x00, 0x00, 0x01, 0x68, 0xEB, 0xE3, 0xCB, 0x22, 0xC0,
        ];
        let (w, h) = sys_macos::probe_videotoolbox_annex_b(NativeVideoCodec::H264, h264_annex_b)
            .expect("VideoToolbox should create H.264 decompression session from Annex-B SPS/PPS");
        assert_eq!((w, h), (1920, 1080));

        // 5. Verify VideoToolbox HEVC Annex-B VPS+SPS+PPS -> CMVideoFormatDescription + VTDecompressionSession.
        // Valid HEVC Main Profile 1920x1080 VPS + SPS + PPS.
        let hevc_annex_b: &[u8] = &[
            // VPS (NAL type 32)
            0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0C, 0x01, 0xFF, 0xFF, 0x01, 0x60, 0x00, 0x00,
            0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78, 0x95, 0x98, 0x09,
            // SPS (NAL type 33, 1920x1080)
            0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90,
            0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78, 0xA0, 0x03, 0xC0, 0x80, 0x10, 0xE5,
            0x96, 0x56, 0x69, 0x24, 0xCA, 0xF0, 0x16, 0x9C, 0x20, 0x00, 0x00, 0x03, 0x00, 0x20,
            0x00, 0x00, 0x03, 0x07, 0x81, // PPS (NAL type 34)
            0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xC1, 0x72, 0xB4, 0x62, 0x40,
        ];
        let (hw, hh) = sys_macos::probe_videotoolbox_annex_b(NativeVideoCodec::Hevc, hevc_annex_b)
            .expect(
                "VideoToolbox should create HEVC decompression session from Annex-B VPS/SPS/PPS",
            );
        assert_eq!((hw, hh), (1920, 1080));
    }

    #[test]
    fn annex_b_edge_cases_and_pframe_handling() {
        assert!(parse_annex_b_nalus(&[]).is_empty());
        assert!(parse_annex_b_nalus(&[0x00, 0x00]).is_empty());
        assert!(parse_annex_b_nalus(&[0xAA, 0xBB, 0xCC, 0xDD]).is_empty());

        // P-frame without SPS/PPS
        let pframe = [0x00u8, 0x00, 0x01, 0x41, 0x9A, 0x12, 0x34];
        let unit = parse_access_unit(NativeVideoCodec::H264, &pframe);
        assert!(!unit.has_complete_parameter_sets());
        assert!(!unit.has_idr);
        assert_eq!(unit.sample_nalus.len(), 1);
        let avcc = unit.to_length_prefixed_sample();
        assert_eq!(avcc, vec![0x00, 0x00, 0x00, 0x04, 0x41, 0x9A, 0x12, 0x34]);

        // Codec conversion helper
        assert_eq!(
            NativeVideoCodec::from_proto_codec(VideoCodec::H264),
            Some(NativeVideoCodec::H264)
        );
        assert_eq!(
            NativeVideoCodec::from_proto_codec(VideoCodec::Hevc),
            Some(NativeVideoCodec::Hevc)
        );
        assert_eq!(
            NativeVideoCodec::from_proto_codec(VideoCodec::Av1),
            Some(NativeVideoCodec::Av1)
        );
    }

    #[test]
    fn geometry_edge_cases_and_4k_clamping() {
        assert!(compute_video_viewport(0.0, 800.0, 1920, 1080).is_none());
        assert!(compute_video_viewport(1280.0, -1.0, 1920, 1080).is_none());
        assert!(compute_video_viewport(1280.0, 800.0, 0, 1080).is_none());

        // Exact aspect match (16:9 inside 16:9)
        let exact = compute_video_viewport(1280.0, 720.0, 3840, 2160).unwrap();
        assert!((exact.x - 0.0).abs() < 1e-6);
        assert!((exact.y - 0.0).abs() < 1e-6);
        assert!((exact.ndc_scale_x - 1.0).abs() < 1e-5);
        assert!((exact.ndc_scale_y - 1.0).abs() < 1e-5);

        // Negative & oversized coordinates clamp cleanly to 4K bounds
        let neg = map_view_point_to_video(-50.0, -20.0, 1280.0, 720.0, 3840, 2160).unwrap();
        assert_eq!(
            (neg.x, neg.y, neg.ref_width, neg.ref_height),
            (0, 0, 3840, 2160)
        );
        assert!(!neg.inside_video);

        let over = map_view_point_to_video(2000.0, 1000.0, 1280.0, 720.0, 3840, 2160).unwrap();
        assert_eq!((over.x, over.y), (3839, 2159));
        assert!(!over.inside_video);
    }

    #[test]
    fn config_rejects_zero_dimensions() {
        let err = NativePlayerWindow::open(NativePlayerConfig {
            session_id: Uuid::new_v4(),
            device_name: "TestPC".to_string(),
            width: 0,
            height: 1080,
            fps: 60,
            codec: NativeVideoCodec::Hevc,
            view_only: false,
            virtual_display: true,
            on_input: Arc::new(|_| {}),
            on_control: Arc::new(|_| {}),
            on_file_drop: None,
        })
        .expect_err("zero width should be rejected");
        assert!(matches!(err, NativePlayerError::InvalidConfig(_)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_native_player_window_lifecycle_and_codec_reconfig() {
        // Run on a worker thread so AppKit NSWindow creation is queued asynchronously
        // without requiring an active WindowServer runloop during headless `cargo test`.
        let handle = std::thread::spawn(|| {
            let session_id = Uuid::new_v4();
            let player = NativePlayerWindow::open(NativePlayerConfig {
                session_id,
                device_name: "主力工作站".to_string(),
                width: 1920,
                height: 1080,
                fps: 60,
                codec: NativeVideoCodec::H264,
                view_only: false,
                virtual_display: true,
                on_input: Arc::new(|_| {}),
                on_control: Arc::new(|_| {}),
                on_file_drop: None,
            })
            .expect("NativePlayerWindow::open should succeed on macOS");

            assert_eq!(player.session_id(), session_id);
            assert!(!player.is_closed());

            // 1. P-frame submitted before any SPS/PPS must request an IDR keyframe.
            let pframe = [0x00u8, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x12, 0x34];
            let res = player.submit_video_annex_b(NativeVideoCodec::H264, false, &pframe, 1000);
            assert!(matches!(res, Err(NativePlayerError::NeedIdr)));

            // 2. Submitting valid H.264 SPS+PPS initializes VTDecompressionSession cleanly.
            let h264_params: &[u8] = &[
                0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, 0xAC, 0xD9, 0x40, 0x78, 0x02, 0x27,
                0xE5, 0xC0, 0x44, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0xF0, 0x3C,
                0x60, 0xC6, 0x58, 0x00, 0x00, 0x00, 0x01, 0x68, 0xEB, 0xE3, 0xCB, 0x22, 0xC0,
            ];
            player
                .submit_video_annex_b(NativeVideoCodec::H264, true, h264_params, 2000)
                .expect("H.264 parameter sets should initialize VideoToolbox session");

            // 3. Switching mid-stream to HEVC VPS+SPS+PPS recreates VTDecompressionSession cleanly.
            let hevc_params: &[u8] = &[
                0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0C, 0x01, 0xFF, 0xFF, 0x01, 0x60, 0x00, 0x00,
                0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78, 0x95, 0x98, 0x09,
                0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90,
                0x00, 0x00, 0x03, 0x00, 0x00, 0x03, 0x00, 0x78, 0xA0, 0x03, 0xC0, 0x80, 0x10, 0xE5,
                0x96, 0x56, 0x69, 0x24, 0xCA, 0xF0, 0x16, 0x9C, 0x20, 0x00, 0x00, 0x03, 0x00, 0x20,
                0x00, 0x00, 0x03, 0x07, 0x81, 0x00, 0x00, 0x00, 0x01, 0x44, 0x01, 0xC1, 0x72, 0xB4,
                0x62, 0x40,
            ];
            player
                .submit_video_annex_b(NativeVideoCodec::Hevc, true, hevc_params, 3000)
                .expect("HEVC parameter sets should recreate VideoToolbox session mid-stream");

            // 4. Runtime telemetry, view-only, and muted audio submission.
            player.update_telemetry(4, 60, 2560, 1440);
            player.set_view_only(true);
            player.set_audio_enabled(false);
            player
                .submit_opus_packet(&[0xEC, 0xFF, 0xFE])
                .expect("muted Opus packet submission should succeed cleanly");

            // 5. Idempotent close and post-close rejection.
            player.close();
            player.close();
            assert!(player.is_closed());
            assert!(matches!(
                player.submit_video_annex_b(NativeVideoCodec::Hevc, true, hevc_params, 4000),
                Err(NativePlayerError::Closed)
            ));
            assert!(matches!(
                player.submit_opus_packet(&[0xEC, 0xFF, 0xFE]),
                Err(NativePlayerError::Closed)
            ));
        });
        handle
            .join()
            .expect("player lifecycle test thread panicked");
    }
}
