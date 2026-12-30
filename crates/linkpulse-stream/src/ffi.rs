//! Raw C FFI bindings to `moonlight-common-c` (`Limelight.h`).
//!
//! These types and signatures match `third_party/moonlight-common-c/src/Limelight.h`
//! verbatim and link statically against our bundled `moonlight_common_c` +
//! bundled custom `moonlight_enet` (never system `libenet`).

#![allow(non_camel_case_types, dead_code)]

use std::ffi::{c_char, c_int, c_schar, c_short, c_uchar, c_uint, c_ushort, c_void, CStr, VaList};

// Values for `StreamConfiguration::streaming_remotely`
pub const STREAM_CFG_LOCAL: c_int = 0;
pub const STREAM_CFG_REMOTE: c_int = 1;
pub const STREAM_CFG_AUTO: c_int = 2;

// Values for `StreamConfiguration::color_space`
pub const COLORSPACE_REC_601: c_int = 0;
pub const COLORSPACE_REC_709: c_int = 1;
pub const COLORSPACE_REC_2020: c_int = 2;

// Values for `StreamConfiguration::color_range`
pub const COLOR_RANGE_LIMITED: c_int = 0;
pub const COLOR_RANGE_FULL: c_int = 1;

// Values for `StreamConfiguration::encryption_flags`
pub const ENCFLG_NONE: c_int = 0x0000_0000;
pub const ENCFLG_AUDIO: c_int = 0x0000_0001;
pub const ENCFLG_VIDEO: c_int = 0x0000_0002;
pub const ENCFLG_ALL: c_int = -1; // 0xFFFFFFFF

// `LEntry::buffer_type` values
pub const BUFFER_TYPE_PICDATA: c_int = 0x00;
pub const BUFFER_TYPE_SPS: c_int = 0x01;
pub const BUFFER_TYPE_PPS: c_int = 0x02;
pub const BUFFER_TYPE_VPS: c_int = 0x03;

// `DecodeUnit::frame_type` values
pub const FRAME_TYPE_PFRAME: c_int = 0x00;
pub const FRAME_TYPE_IDR: c_int = 0x01;

// Audio configuration constants and helpers
pub const AUDIO_CONFIGURATION_MAX_CHANNEL_COUNT: usize = 8;

pub const fn make_audio_configuration(channel_count: c_int, channel_mask: c_int) -> c_int {
    (channel_mask << 16) | (channel_count << 8) | 0xCA
}

pub const fn channel_count_from_audio_configuration(cfg: c_int) -> c_int {
    (cfg >> 8) & 0xFF
}

pub const fn channel_mask_from_audio_configuration(cfg: c_int) -> c_int {
    (cfg >> 16) & 0xFFFF
}

pub const fn surround_audio_info_from_audio_configuration(cfg: c_int) -> c_int {
    (channel_mask_from_audio_configuration(cfg) << 16)
        | channel_count_from_audio_configuration(cfg)
}

pub const AUDIO_CONFIGURATION_STEREO: c_int = make_audio_configuration(2, 0x3);
pub const AUDIO_CONFIGURATION_51_SURROUND: c_int = make_audio_configuration(6, 0x3F);
pub const AUDIO_CONFIGURATION_71_SURROUND: c_int = make_audio_configuration(8, 0x63F);

// Video format constants
pub const VIDEO_FORMAT_H264: c_int = 0x0000_0001;
pub const VIDEO_FORMAT_H264_HIGH8_444: c_int = 0x0000_0004;
pub const VIDEO_FORMAT_H265: c_int = 0x0000_0100;
pub const VIDEO_FORMAT_H265_MAIN10: c_int = 0x0000_0200;
pub const VIDEO_FORMAT_H265_REXT8_444: c_int = 0x0000_0400;
pub const VIDEO_FORMAT_H265_REXT10_444: c_int = 0x0000_0800;
pub const VIDEO_FORMAT_AV1_MAIN8: c_int = 0x0000_1000;
pub const VIDEO_FORMAT_AV1_MAIN10: c_int = 0x0000_2000;
pub const VIDEO_FORMAT_AV1_HIGH8_444: c_int = 0x0000_4000;
pub const VIDEO_FORMAT_AV1_HIGH10_444: c_int = 0x0000_8000;

pub const VIDEO_FORMAT_MASK_H264: c_int = 0x0000_000F;
pub const VIDEO_FORMAT_MASK_H265: c_int = 0x0000_0F00;
pub const VIDEO_FORMAT_MASK_AV1: c_int = 0x0000_F000;
pub const VIDEO_FORMAT_MASK_10BIT: c_int = 0x0000_AA00;
pub const VIDEO_FORMAT_MASK_YUV444: c_int = 0x0000_CC04;

// ServerCodecModeSupport constants
pub const SCM_H264: c_int = 0x0000_0001;
pub const SCM_HEVC: c_int = 0x0000_0100;
pub const SCM_HEVC_MAIN10: c_int = 0x0000_0200;
pub const SCM_AV1_MAIN8: c_int = 0x0001_0000;
pub const SCM_AV1_MAIN10: c_int = 0x0002_0000;
pub const SCM_H264_HIGH8_444: c_int = 0x0004_0000;
pub const SCM_HEVC_REXT8_444: c_int = 0x0008_0000;
pub const SCM_HEVC_REXT10_444: c_int = 0x0010_0000;
pub const SCM_AV1_HIGH8_444: c_int = 0x0020_0000;
pub const SCM_AV1_HIGH10_444: c_int = 0x0040_0000;

// Renderer capability flags
pub const CAPABILITY_DIRECT_SUBMIT: c_int = 0x1;
pub const CAPABILITY_REFERENCE_FRAME_INVALIDATION_AVC: c_int = 0x2;
pub const CAPABILITY_REFERENCE_FRAME_INVALIDATION_HEVC: c_int = 0x4;
pub const CAPABILITY_SLOW_OPUS_DECODER: c_int = 0x8;
pub const CAPABILITY_SUPPORTS_ARBITRARY_AUDIO_DURATION: c_int = 0x10;
pub const CAPABILITY_PULL_RENDERER: c_int = 0x20;
pub const CAPABILITY_REFERENCE_FRAME_INVALIDATION_AV1: c_int = 0x40;
pub const CAPABILITY_INTRA_REFRESH: c_int = 0x80;

// Decode unit return codes
pub const DR_OK: c_int = 0;
pub const DR_NEED_IDR: c_int = -1;

// Connection stages
pub const STAGE_NONE: c_int = 0;
pub const STAGE_PLATFORM_INIT: c_int = 1;
pub const STAGE_NAME_RESOLUTION: c_int = 2;
pub const STAGE_AUDIO_STREAM_INIT: c_int = 3;
pub const STAGE_RTSP_HANDSHAKE: c_int = 4;
pub const STAGE_CONTROL_STREAM_INIT: c_int = 5;
pub const STAGE_VIDEO_STREAM_INIT: c_int = 6;
pub const STAGE_INPUT_STREAM_INIT: c_int = 7;
pub const STAGE_CONTROL_STREAM_START: c_int = 8;
pub const STAGE_VIDEO_STREAM_START: c_int = 9;
pub const STAGE_AUDIO_STREAM_START: c_int = 10;
pub const STAGE_INPUT_STREAM_START: c_int = 11;
pub const STAGE_MAX: c_int = 12;

// Connection termination error codes
pub const ML_ERROR_GRACEFUL_TERMINATION: c_int = 0;
pub const ML_ERROR_NO_VIDEO_TRAFFIC: c_int = -100;
pub const ML_ERROR_NO_VIDEO_FRAME: c_int = -101;
pub const ML_ERROR_UNEXPECTED_EARLY_TERMINATION: c_int = -102;
pub const ML_ERROR_PROTECTED_CONTENT: c_int = -103;
pub const ML_ERROR_FRAME_CONVERSION: c_int = -104;

// Connection status updates
pub const CONN_STATUS_OKAY: c_int = 0;
pub const CONN_STATUS_POOR: c_int = 1;

// Input error & constants
pub const LI_ERR_UNSUPPORTED: c_int = -5501;

// Multi-touch event constants (`LiSendTouchEvent`)
pub const LI_TOUCH_EVENT_HOVER: u8 = 0x00;
pub const LI_TOUCH_EVENT_DOWN: u8 = 0x01;
pub const LI_TOUCH_EVENT_UP: u8 = 0x02;
pub const LI_TOUCH_EVENT_MOVE: u8 = 0x03;
pub const LI_TOUCH_EVENT_CANCEL: u8 = 0x04;
pub const LI_TOUCH_EVENT_BUTTON_ONLY: u8 = 0x05;
pub const LI_TOUCH_EVENT_HOVER_LEAVE: u8 = 0x06;
pub const LI_TOUCH_EVENT_CANCEL_ALL: u8 = 0x07;
pub const LI_ROT_UNKNOWN: u16 = 0xFFFF;

// Stylus / pen event constants (`LiSendPenEvent`)
pub const LI_TOOL_TYPE_UNKNOWN: u8 = 0x00;
pub const LI_TOOL_TYPE_PEN: u8 = 0x01;
pub const LI_TOOL_TYPE_ERASER: u8 = 0x02;
pub const LI_PEN_BUTTON_PRIMARY: u8 = 0x01;
pub const LI_PEN_BUTTON_SECONDARY: u8 = 0x02;
pub const LI_PEN_BUTTON_TERTIARY: u8 = 0x04;
pub const LI_TILT_UNKNOWN: u8 = 0xFF;

// Controller button flags (`LiSendMultiControllerEvent` / `LiSendControllerArrivalEvent`)
pub const A_FLAG: c_int = 0x1000;
pub const B_FLAG: c_int = 0x2000;
pub const X_FLAG: c_int = 0x4000;
pub const Y_FLAG: c_int = 0x8000;
pub const UP_FLAG: c_int = 0x0001;
pub const DOWN_FLAG: c_int = 0x0002;
pub const LEFT_FLAG: c_int = 0x0004;
pub const RIGHT_FLAG: c_int = 0x0008;
pub const LB_FLAG: c_int = 0x0100;
pub const RB_FLAG: c_int = 0x0200;
pub const PLAY_FLAG: c_int = 0x0010;
pub const BACK_FLAG: c_int = 0x0020;
pub const LS_CLK_FLAG: c_int = 0x0040;
pub const RS_CLK_FLAG: c_int = 0x0080;
pub const SPECIAL_FLAG: c_int = 0x0400;

// Extended controller button flags (Sunshine / Apollo)
pub const PADDLE1_FLAG: c_int = 0x01_0000;
pub const PADDLE2_FLAG: c_int = 0x02_0000;
pub const PADDLE3_FLAG: c_int = 0x04_0000;
pub const PADDLE4_FLAG: c_int = 0x08_0000;
pub const TOUCHPAD_FLAG: c_int = 0x10_0000;
pub const MISC_FLAG: c_int = 0x20_0000;

// Controller type constants (`LiSendControllerArrivalEvent`)
pub const LI_CTYPE_UNKNOWN: u8 = 0x00;
pub const LI_CTYPE_XBOX: u8 = 0x01;
pub const LI_CTYPE_PS: u8 = 0x02;
pub const LI_CTYPE_NINTENDO: u8 = 0x03;
pub const LI_CTYPE_STEAM: u8 = 0x04;

// Controller capability flags (`LiSendControllerArrivalEvent`)
pub const LI_CCAP_ANALOG_TRIGGERS: u16 = 0x01;
pub const LI_CCAP_RUMBLE: u16 = 0x02;
pub const LI_CCAP_TRIGGER_RUMBLE: u16 = 0x04;
pub const LI_CCAP_TOUCHPAD: u16 = 0x08;
pub const LI_CCAP_ACCEL: u16 = 0x10;
pub const LI_CCAP_GYRO: u16 = 0x20;
pub const LI_CCAP_BATTERY_STATE: u16 = 0x40;
pub const LI_CCAP_RGB_LED: u16 = 0x80;
pub const LI_CCAP_DUAL_TOUCHPAD: u16 = 0x100;

// Host feature flags (`LiGetHostFeatureFlags`)
pub const LI_FF_PEN_TOUCH_EVENTS: u32 = 0x01;
pub const LI_FF_CONTROLLER_TOUCH_EVENTS: u32 = 0x02;

pub const BUTTON_ACTION_PRESS: c_char = 0x07;
pub const BUTTON_ACTION_RELEASE: c_char = 0x08;
pub const BUTTON_LEFT: c_int = 0x01;
pub const BUTTON_MIDDLE: c_int = 0x02;
pub const BUTTON_RIGHT: c_int = 0x03;
pub const BUTTON_X1: c_int = 0x04;
pub const BUTTON_X2: c_int = 0x05;

pub const KEY_ACTION_DOWN: c_char = 0x03;
pub const KEY_ACTION_UP: c_char = 0x04;
pub const MODIFIER_SHIFT: u8 = 0x01;
pub const MODIFIER_CTRL: u8 = 0x02;
pub const MODIFIER_ALT: u8 = 0x04;
pub const MODIFIER_META: u8 = 0x08;
pub const MODIFIER_EXTENDED: u8 = 0x10;
pub const SS_KBE_FLAG_NON_NORMALIZED: c_char = 0x01;

/// Variadic `vprintf`-style logging callback passed to `LiSetLoggingCallback`.
///
/// Matches `typedef void (*LiLogMessage)(const char* format, ...);` in `Limelight.h`.
/// May be invoked concurrently on multiple `moonlight-common-c` internal threads.
pub type LiLogMessage = Option<unsafe extern "C" fn(*const c_char, ...)>;

/// Raw C `RTP_AUDIO_STATS` structure returned by `LiGetRTPAudioStats` (`Limelight.h`).
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtpAudioStats {
    /// Total audio data RTP packets observed.
    pub packet_count_audio: u32,
    /// Total audio FEC parity packets observed.
    pub packet_count_fec: u32,
    /// Audio data shards recovered via Reed-Solomon FEC.
    pub packet_count_fec_recovered: u32,
    /// Audio FEC blocks that could not be recovered.
    pub packet_count_fec_failed: u32,
    /// Out-of-sequence audio packets observed.
    pub packet_count_oos: u32,
    /// Invalid/corrupted audio data packets observed.
    pub packet_count_invalid: u32,
    /// Invalid audio FEC packets observed.
    pub packet_count_fec_invalid: u32,
    /// Total audio + FEC bytes received (including RTP headers; wraps around `u32::MAX`).
    pub byte_count_received: u32,
}

/// Raw C `RTP_VIDEO_STATS` structure returned by `LiGetRTPVideoStats` (`Limelight.h`).
///
/// Important upstream `moonlight-common-c` caveat (`RtpVideoQueue.c` / `VideoStream.c`):
/// - Populated by upstream C code: `packet_count_video`, `packet_count_fec`,
///   `packet_count_fec_invalid`, `byte_count_received` (wraps around `u32::MAX`).
/// - NOT incremented by upstream `RtpVideoQueue.c` (always `0`): `packet_count_fec_recovered`,
///   `packet_count_fec_failed`, `packet_count_oos`, `packet_count_invalid`.
///   Callers MUST NOT fabricate packet-loss, congestion, or ABR decisions from those zero fields.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtpVideoStats {
    pub packet_count_video: u32,
    pub packet_count_fec: u32,
    pub packet_count_fec_recovered: u32,
    pub packet_count_fec_failed: u32,
    pub packet_count_oos: u32,
    pub packet_count_invalid: u32,
    pub packet_count_fec_invalid: u32,
    pub byte_count_received: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct StreamConfiguration {
    pub width: c_int,
    pub height: c_int,
    pub fps: c_int,
    pub bitrate: c_int,
    pub packet_size: c_int,
    pub streaming_remotely: c_int,
    pub audio_configuration: c_int,
    pub supported_video_formats: c_int,
    pub client_refresh_rate_x100: c_int,
    pub color_space: c_int,
    pub color_range: c_int,
    pub encryption_flags: c_int,
    pub remote_input_aes_key: [c_char; 16],
    pub remote_input_aes_iv: [c_char; 16],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct LEntry {
    pub next: *mut LEntry,
    pub data: *mut c_char,
    pub length: c_int,
    pub buffer_type: c_int,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DecodeUnit {
    pub frame_number: c_int,
    pub frame_type: c_int,
    pub frame_host_processing_latency: u16,
    pub receive_time_us: u64,
    pub enqueue_time_us: u64,
    pub presentation_time_us: u64,
    pub rtp_timestamp: u32,
    pub full_length: c_int,
    pub buffer_list: *mut LEntry,
    pub hdr_active: bool,
    pub colorspace: u8,
}

pub type DecoderRendererSetup =
    Option<unsafe extern "C" fn(c_int, c_int, c_int, c_int, *mut c_void, c_int) -> c_int>;
pub type DecoderRendererStart = Option<unsafe extern "C" fn()>;
pub type DecoderRendererStop = Option<unsafe extern "C" fn()>;
pub type DecoderRendererCleanup = Option<unsafe extern "C" fn()>;
pub type DecoderRendererSubmitDecodeUnit =
    Option<unsafe extern "C" fn(*mut DecodeUnit) -> c_int>;

/// Opaque handle to a queued video decode unit returned by `LiWaitForNextVideoFrame` /
/// `LiPollNextVideoFrame` and released via `LiCompleteVideoFrame` (`Limelight.h`).
pub type VideoFrameHandle = *mut c_void;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct DecoderRendererCallbacks {
    pub setup: DecoderRendererSetup,
    pub start: DecoderRendererStart,
    pub stop: DecoderRendererStop,
    pub cleanup: DecoderRendererCleanup,
    pub submit_decode_unit: DecoderRendererSubmitDecodeUnit,
    pub capabilities: c_int,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct OpusMultistreamConfiguration {
    pub sample_rate: c_int,
    pub channel_count: c_int,
    pub streams: c_int,
    pub coupled_streams: c_int,
    pub samples_per_frame: c_int,
    pub mapping: [c_uchar; AUDIO_CONFIGURATION_MAX_CHANNEL_COUNT],
}

pub type AudioRendererInit = Option<
    unsafe extern "C" fn(c_int, *const OpusMultistreamConfiguration, *mut c_void, c_int) -> c_int,
>;
pub type AudioRendererStart = Option<unsafe extern "C" fn()>;
pub type AudioRendererStop = Option<unsafe extern "C" fn()>;
pub type AudioRendererCleanup = Option<unsafe extern "C" fn()>;
pub type AudioRendererDecodeAndPlaySample =
    Option<unsafe extern "C" fn(*mut c_char, c_int)>;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct AudioRendererCallbacks {
    pub init: AudioRendererInit,
    pub start: AudioRendererStart,
    pub stop: AudioRendererStop,
    pub cleanup: AudioRendererCleanup,
    pub decode_and_play_sample: AudioRendererDecodeAndPlaySample,
    pub capabilities: c_int,
}

pub type ConnListenerStageStarting = Option<unsafe extern "C" fn(c_int)>;
pub type ConnListenerStageComplete = Option<unsafe extern "C" fn(c_int)>;
pub type ConnListenerStageFailed = Option<unsafe extern "C" fn(c_int, c_int)>;
pub type ConnListenerConnectionStarted = Option<unsafe extern "C" fn()>;
pub type ConnListenerConnectionTerminated = Option<unsafe extern "C" fn(c_int)>;
pub type ConnListenerRumble = Option<unsafe extern "C" fn(c_ushort, c_ushort, c_ushort)>;
pub type ConnListenerConnectionStatusUpdate = Option<unsafe extern "C" fn(c_int)>;
pub type ConnListenerSetHdrMode = Option<unsafe extern "C" fn(bool)>;
pub type ConnListenerRumbleTriggers = Option<unsafe extern "C" fn(u16, u16, u16)>;
pub type ConnListenerSetMotionEventState = Option<unsafe extern "C" fn(u16, u8, u16)>;
pub type ConnListenerSetControllerLED = Option<unsafe extern "C" fn(u16, u8, u8, u8)>;
pub type ConnListenerSetAdaptiveTriggers =
    Option<unsafe extern "C" fn(u16, u8, u8, u8, *mut u8, *mut u8)>;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct ConnectionListenerCallbacks {
    pub stage_starting: ConnListenerStageStarting,
    pub stage_complete: ConnListenerStageComplete,
    pub stage_failed: ConnListenerStageFailed,
    pub connection_started: ConnListenerConnectionStarted,
    pub connection_terminated: ConnListenerConnectionTerminated,
    pub rumble: ConnListenerRumble,
    pub connection_status_update: ConnListenerConnectionStatusUpdate,
    pub set_hdr_mode: ConnListenerSetHdrMode,
    pub rumble_triggers: ConnListenerRumbleTriggers,
    pub set_motion_event_state: ConnListenerSetMotionEventState,
    pub set_controller_led: ConnListenerSetControllerLED,
    pub set_adaptive_triggers: ConnListenerSetAdaptiveTriggers,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ServerInformation {
    pub address: *const c_char,
    pub server_info_app_version: *const c_char,
    pub server_info_gfe_version: *const c_char,
    pub rtsp_session_url: *const c_char,
    pub server_codec_mode_support: c_int,
}

impl Default for ServerInformation {
    fn default() -> Self {
        Self {
            address: std::ptr::null(),
            server_info_app_version: std::ptr::null(),
            server_info_gfe_version: std::ptr::null(),
            rtsp_session_url: std::ptr::null(),
            server_codec_mode_support: 0,
        }
    }
}

extern "C" {
    pub fn LiSetLoggingCallback(log_callback: LiLogMessage);
    pub fn LiGetLaunchUrlQueryParameters() -> *const c_char;

    pub fn LiInitializeStreamConfiguration(stream_config: *mut StreamConfiguration);
    pub fn LiInitializeVideoCallbacks(dr_callbacks: *mut DecoderRendererCallbacks);
    pub fn LiInitializeAudioCallbacks(ar_callbacks: *mut AudioRendererCallbacks);
    pub fn LiInitializeConnectionCallbacks(cl_callbacks: *mut ConnectionListenerCallbacks);
    pub fn LiInitializeServerInformation(server_info: *mut ServerInformation);

    pub fn LiStartConnection(
        server_info: *mut ServerInformation,
        stream_config: *mut StreamConfiguration,
        cl_callbacks: *mut ConnectionListenerCallbacks,
        dr_callbacks: *mut DecoderRendererCallbacks,
        ar_callbacks: *mut AudioRendererCallbacks,
        render_context: *mut c_void,
        dr_flags: c_int,
        audio_context: *mut c_void,
        ar_flags: c_int,
    ) -> c_int;

    pub fn LiStopConnection();
    pub fn LiInterruptConnection();
    pub fn LiGetStageName(stage: c_int) -> *const c_char;
    pub fn LiGetEstimatedRttInfo(
        estimated_rtt: *mut u32,
        estimated_rtt_variance: *mut u32,
    ) -> bool;

    pub fn LiSendMouseMoveEvent(delta_x: c_short, delta_y: c_short) -> c_int;
    pub fn LiSendMousePositionEvent(
        x: c_short,
        y: c_short,
        reference_width: c_short,
        reference_height: c_short,
    ) -> c_int;
    pub fn LiSendMouseMoveAsMousePositionEvent(
        delta_x: c_short,
        delta_y: c_short,
        reference_width: c_short,
        reference_height: c_short,
    ) -> c_int;
    pub fn LiSendMouseButtonEvent(action: c_char, button: c_int) -> c_int;

    pub fn LiSendTouchEvent(
        event_type: u8,
        pointer_id: u32,
        x: f32,
        y: f32,
        pressure_or_distance: f32,
        contact_area_major: f32,
        contact_area_minor: f32,
        rotation: u16,
    ) -> c_int;

    pub fn LiSendPenEvent(
        event_type: u8,
        tool_type: u8,
        pen_buttons: u8,
        x: f32,
        y: f32,
        pressure_or_distance: f32,
        contact_area_major: f32,
        contact_area_minor: f32,
        rotation: u16,
        tilt: u8,
    ) -> c_int;

    pub fn LiSendControllerArrivalEvent(
        controller_number: u8,
        active_gamepad_mask: u16,
        controller_type: u8,
        supported_button_flags: u32,
        capabilities: u16,
    ) -> c_int;

    pub fn LiSendMultiControllerEvent(
        controller_number: u8,
        active_gamepad_mask: u16,
        button_flags: c_int,
        left_trigger: c_uchar,
        right_trigger: c_uchar,
        left_stick_x: c_short,
        left_stick_y: c_short,
        right_stick_x: c_short,
        right_stick_y: c_short,
    ) -> c_int;

    pub fn LiSendKeyboardEvent(
        key_code: c_short,
        key_action: c_char,
        modifiers: c_char,
    ) -> c_int;
    pub fn LiSendKeyboardEvent2(
        key_code: c_short,
        key_action: c_char,
        modifiers: c_char,
        flags: c_char,
    ) -> c_int;
    pub fn LiSendUtf8TextEvent(text: *const c_char, length: c_uint) -> c_int;

    pub fn LiSendScrollEvent(scroll_clicks: c_schar) -> c_int;
    pub fn LiSendHighResScrollEvent(scroll_amount: c_short) -> c_int;
    pub fn LiSendHScrollEvent(scroll_clicks: c_schar) -> c_int;
    pub fn LiSendHighResHScrollEvent(scroll_amount: c_short) -> c_int;

    pub fn LiRequestIdrFrame();
    pub fn LiGetHostFeatureFlags() -> u32;
    pub fn LiGetMillis() -> u64;
    pub fn LiGetMicroseconds() -> u64;
    pub fn LiWaitForNextVideoFrame(
        frame_handle: *mut VideoFrameHandle,
        decode_unit: *mut *mut DecodeUnit,
    ) -> bool;
    pub fn LiPollNextVideoFrame(
        frame_handle: *mut VideoFrameHandle,
        decode_unit: *mut *mut DecodeUnit,
    ) -> bool;
    pub fn LiWakeWaitForVideoFrame();
    pub fn LiCompleteVideoFrame(handle: VideoFrameHandle, dr_status: c_int);
    pub fn LiGetPendingVideoFrames() -> c_int;
    pub fn LiGetPendingAudioDuration() -> c_int;
    pub fn LiGetRTPAudioStats(stats: *mut RtpAudioStats);
    pub fn LiGetRTPVideoStats(stats: *mut RtpVideoStats);
}

#[cfg(target_env = "msvc")]
extern "C" {
    fn __stdio_common_vsprintf(
        options: u64,
        buffer: *mut c_char,
        buffer_count: usize,
        format: *const c_char,
        locale: *mut c_void,
        arglist: VaList<'_>,
    ) -> c_int;
}

#[cfg(not(target_env = "msvc"))]
extern "C" {
    fn vsnprintf(
        buffer: *mut c_char,
        buffer_count: usize,
        format: *const c_char,
        arglist: VaList<'_>,
    ) -> c_int;
}

/// Formats a C `printf`-style format string and `VaList` into a bounded Rust `String`
/// using the platform C runtime without modifying any `moonlight-common-c` C sources.
///
/// # Safety
/// `format` must be a valid NUL-terminated C format string matching the arguments in `ap`.
pub unsafe fn format_c_varargs(format: *const c_char, ap: VaList<'_>) -> Option<String> {
    if format.is_null() {
        return None;
    }
    let mut buf = [0u8; 2048];
    #[cfg(target_env = "msvc")]
    let written = {
        // `_CRT_INTERNAL_PRINTF_STANDARD_SNPRINTF_BEHAVIOR` guarantees NUL termination
        // and C99 return semantics on UCRT.
        const CRT_STANDARD_SNPRINTF_BEHAVIOR: u64 = 0x0002;
        __stdio_common_vsprintf(
            CRT_STANDARD_SNPRINTF_BEHAVIOR,
            buf.as_mut_ptr() as *mut c_char,
            buf.len(),
            format,
            std::ptr::null_mut(),
            ap,
        )
    };
    #[cfg(not(target_env = "msvc"))]
    let written = vsnprintf(buf.as_mut_ptr() as *mut c_char, buf.len(), format, ap);

    if written < 0 {
        return None;
    }
    buf[buf.len() - 1] = 0;
    let cstr = CStr::from_ptr(buf.as_ptr() as *const c_char);
    Some(cstr.to_string_lossy().into_owned())
}

/// Returns the static query parameter suffix recommended by `moonlight-common-c`
/// for `/launch` and `/resume` requests (e.g. `"&corever=1"`).
pub fn launch_url_query_parameters() -> &'static str {
    unsafe {
        let ptr = LiGetLaunchUrlQueryParameters();
        if ptr.is_null() {
            ""
        } else {
            CStr::from_ptr(ptr).to_str().unwrap_or("")
        }
    }
}

/// Returns the human-readable name for a `STAGE_*` constant.
pub fn stage_name(stage: c_int) -> &'static str {
    unsafe {
        let ptr = LiGetStageName(stage);
        if ptr.is_null() {
            "unknown"
        } else {
            CStr::from_ptr(ptr).to_str().unwrap_or("unknown")
        }
    }
}
