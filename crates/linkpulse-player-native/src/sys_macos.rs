//! Safe Rust FFI bridge to the pure native macOS Objective-C GPU player engine
//! (`native/macos_player.h` + `native/macos_player.m`).

use std::ffi::{c_char, c_void, CStr, CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use crate::{
    geometry::map_view_point_to_video, keymap::map_macos_key_event, CodecPreference, ColorMode,
    NativePlayerConfig, NativePlayerError, NativeStreamState, NativeVideoCodec,
    PlayerControlEvent, PlayerInputEvent, PrivacyScreenMode, ResolutionMode, StreamQualityMode,
};

const LP_CODEC_H264: u32 = 1;
const LP_CODEC_HEVC: u32 = 2;
const LP_CODEC_AV1: u32 = 3;

const LP_CONTROL_DISCONNECT: u32 = 1;
const LP_CONTROL_CYCLE_QUALITY: u32 = 2;
const LP_CONTROL_TOGGLE_AUDIO: u32 = 3;
const LP_CONTROL_TOGGLE_VIRTUAL_DISPLAY: u32 = 4;
const LP_CONTROL_WINDOW_CLOSED: u32 = 5;
const LP_CONTROL_TOGGLE_VIEW_ONLY: u32 = 6;
const LP_CONTROL_SEND_CTRL_ALT_DEL: u32 = 7;
const LP_CONTROL_FIRST_FRAME_PRESENTED: u32 = 8;
const LP_CONTROL_OPEN_FILE_TRANSFER: u32 = 9;
const LP_CONTROL_OPEN_TERMINAL: u32 = 10;
const LP_CONTROL_OPEN_PORT_FORWARDING: u32 = 11;

const LP_STREAM_ACTION_SET_RESOLUTION: u32 = 1;
const LP_STREAM_ACTION_SET_FPS: u32 = 2;
const LP_STREAM_ACTION_SET_QUALITY_MODE: u32 = 3;
const LP_STREAM_ACTION_SET_BITRATE: u32 = 4;
const LP_STREAM_ACTION_SET_CODEC_PREF: u32 = 5;
const LP_STREAM_ACTION_SET_COLOR_MODE: u32 = 6;
const LP_STREAM_ACTION_SET_PRIVACY_MODE: u32 = 7;
const LP_STREAM_ACTION_SET_HOST_MUTED: u32 = 8;
const LP_STREAM_ACTION_SET_AUTO_LOCK: u32 = 9;

const LP_SUBMIT_OK: i32 = 0;
const LP_SUBMIT_NEED_IDR: i32 = -1;
const LP_SUBMIT_INVALID_DATA: i32 = -2;
const LP_SUBMIT_CLOSED: i32 = -4;

const LP_INPUT_MOUSE_RELATIVE: u32 = 1;
const LP_INPUT_MOUSE_POSITION: u32 = 2;
const LP_INPUT_MOUSE_BUTTON: u32 = 3;
const LP_INPUT_SCROLL: u32 = 4;
const LP_INPUT_KEY: u32 = 5;

#[repr(C)]
struct LPPlayerHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct LPRawInputEvent {
    kind: u32,
    dx: i16,
    dy: i16,
    view_x: f64,
    view_y: f64,
    view_width: f64,
    view_height: f64,
    video_width: u32,
    video_height: u32,
    button: u8,
    pressed: bool,
    mac_keycode: u16,
    mac_modifiers: u64,
}

#[repr(C)]
struct LPStreamStateSnapshot {
    width: u32,
    height: u32,
    fps: u32,
    bitrate_kbps: u32,
    controller_width: u32,
    controller_height: u32,
    host_native_width: u32,
    host_native_height: u32,
    resolution_mode: u32,
    virtual_display: bool,
    virtual_display_supported: bool,
    quality_mode: u32,
    custom_bitrate_enabled: bool,
    custom_bitrate_kbps: u32,
    codec: u32,
    codec_preference: u32,
    color_mode: u32,
    privacy_mode: u32,
    host_muted: bool,
    auto_lock_on_disconnect: bool,
    reconfiguring: bool,
}

type LPInputCallback = extern "C" fn(*mut c_void, *const LPRawInputEvent);
type LPControlCallback = extern "C" fn(*mut c_void, u32, bool);
type LPStreamControlCallback = extern "C" fn(*mut c_void, u32, u32, u32, u32, i32, u32);
type LPFileDropCallback = extern "C" fn(*mut c_void, *const *const c_char, usize);
type LPDestroyCallback = extern "C" fn(*mut c_void);

#[repr(C)]
struct LPPlayerCreateConfig {
    session_id: *const c_char,
    device_name: *const c_char,
    width: u32,
    height: u32,
    fps: u32,
    codec: u32,
    view_only: bool,
    virtual_display: bool,
    user_data: *mut c_void,
    on_input: LPInputCallback,
    on_control: LPControlCallback,
    on_file_drop: Option<LPFileDropCallback>,
    on_destroy: LPDestroyCallback,
    on_stream_control: LPStreamControlCallback,
}

extern "C" {
    fn lp_player_open(
        config: *const LPPlayerCreateConfig,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> *mut LPPlayerHandle;

    fn lp_player_submit_video_annex_b(
        handle: *mut LPPlayerHandle,
        codec: u32,
        is_idr: bool,
        data: *const u8,
        len: usize,
        pts_us: u64,
    ) -> i32;

    fn lp_player_submit_opus_packet(
        handle: *mut LPPlayerHandle,
        data: *const u8,
        len: usize,
    ) -> i32;

    fn lp_player_update_telemetry(
        handle: *mut LPPlayerHandle,
        rtt_ms: u32,
        fps: u32,
        width: u32,
        height: u32,
    );

    fn lp_player_set_view_only(handle: *mut LPPlayerHandle, view_only: bool);
    fn lp_player_set_audio_enabled(handle: *mut LPPlayerHandle, enabled: bool);
    fn lp_player_sync_stream_state(handle: *mut LPPlayerHandle, state: *const LPStreamStateSnapshot);
    fn lp_player_rendered_frame_count(handle: *mut LPPlayerHandle) -> u64;
    fn lp_player_close(handle: *mut LPPlayerHandle);
    fn lp_player_release(handle: *mut LPPlayerHandle);

    fn lp_native_abi_version() -> u32;
    fn lp_native_supports_hardware_av1() -> bool;
    fn lp_native_primary_display_refresh_hz() -> u32;
    fn lp_native_primary_display_resolution(out_width: *mut u32, out_height: *mut u32) -> bool;
    fn lp_native_probe_metal_pipeline(err_buf: *mut c_char, err_buf_len: usize) -> i32;
    fn lp_native_probe_audio_opus_converter(err_buf: *mut c_char, err_buf_len: usize) -> i32;
    fn lp_native_probe_audio_opus_decode(
        packet: *const u8,
        len: usize,
        out_frames: *mut u32,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> i32;
    fn lp_native_probe_videotoolbox_annex_b(
        codec: u32,
        data: *const u8,
        len: usize,
        out_width: *mut u32,
        out_height: *mut u32,
        err_buf: *mut c_char,
        err_buf_len: usize,
    ) -> i32;
}

struct CallbackBridge {
    closed: AtomicBool,
    view_only: AtomicBool,
    first_frame_emitted: AtomicBool,
    on_input: Arc<dyn Fn(PlayerInputEvent) + Send + Sync>,
    on_control: Arc<dyn Fn(PlayerControlEvent) + Send + Sync>,
    on_file_drop: Option<Arc<dyn Fn(Vec<PathBuf>) + Send + Sync>>,
}

fn codec_to_ffi(codec: NativeVideoCodec) -> u32 {
    match codec {
        NativeVideoCodec::H264 => LP_CODEC_H264,
        NativeVideoCodec::Hevc => LP_CODEC_HEVC,
        NativeVideoCodec::Av1 => LP_CODEC_AV1,
    }
}

fn decode_c_error(buf: &[c_char]) -> String {
    let nul_pos = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let bytes: Vec<u8> = buf[..nul_pos].iter().map(|&c| c as u8).collect();
    String::from_utf8_lossy(&bytes).into_owned()
}

extern "C" fn on_input_trampoline(user_data: *mut c_void, raw_ptr: *const LPRawInputEvent) {
    if user_data.is_null() || raw_ptr.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: user_data is an Arc<CallbackBridge> kept alive until on_destroy_trampoline.
        let bridge = unsafe { &*(user_data as *const CallbackBridge) };
        if bridge.closed.load(Ordering::Acquire) {
            return;
        }
        let raw = unsafe { &*raw_ptr };
        // Allow synthetic KEY_UP / MOUSE_BUTTON_UP events to flush held inputs even right as view_only engages.
        let is_synthetic_release =
            (raw.kind == LP_INPUT_KEY || raw.kind == LP_INPUT_MOUSE_BUTTON) && !raw.pressed;
        if bridge.view_only.load(Ordering::Acquire) && !is_synthetic_release {
            return;
        }
        let mapped = match raw.kind {
            LP_INPUT_MOUSE_RELATIVE => Some(PlayerInputEvent::MouseMoveRelative {
                dx: raw.dx,
                dy: raw.dy,
            }),
            LP_INPUT_MOUSE_POSITION => map_view_point_to_video(
                raw.view_x,
                raw.view_y,
                raw.view_width,
                raw.view_height,
                raw.video_width,
                raw.video_height,
            )
            .map(|pt| PlayerInputEvent::MousePosition {
                x: pt.x,
                y: pt.y,
                ref_width: pt.ref_width,
                ref_height: pt.ref_height,
            }),
            LP_INPUT_MOUSE_BUTTON => Some(PlayerInputEvent::MouseButton {
                button: raw.button,
                pressed: raw.pressed,
            }),
            LP_INPUT_SCROLL => Some(PlayerInputEvent::Scroll {
                vertical: raw.dy,
                horizontal: raw.dx,
            }),
            LP_INPUT_KEY => map_macos_key_event(raw.mac_keycode, raw.mac_modifiers).map(
                |(vk_code, modifiers)| PlayerInputEvent::Key {
                    vk_code,
                    pressed: raw.pressed,
                    modifiers,
                },
            ),
            _ => None,
        };

        if let Some(event) = mapped {
            (bridge.on_input)(event);
        }
    });
}

extern "C" fn on_control_trampoline(user_data: *mut c_void, control_kind: u32, bool_value: bool) {
    if user_data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: user_data is an Arc<CallbackBridge> kept alive until on_destroy_trampoline.
        let bridge = unsafe { &*(user_data as *const CallbackBridge) };
        let event = match control_kind {
            LP_CONTROL_DISCONNECT => Some(PlayerControlEvent::Disconnect),
            LP_CONTROL_CYCLE_QUALITY => Some(PlayerControlEvent::CycleQuality),
            LP_CONTROL_TOGGLE_AUDIO => Some(PlayerControlEvent::ToggleAudio(bool_value)),
            LP_CONTROL_TOGGLE_VIRTUAL_DISPLAY => {
                Some(PlayerControlEvent::ToggleVirtualDisplay(bool_value))
            }
            LP_CONTROL_WINDOW_CLOSED => Some(PlayerControlEvent::WindowClosed),
            LP_CONTROL_TOGGLE_VIEW_ONLY => Some(PlayerControlEvent::ToggleViewOnly(bool_value)),
            LP_CONTROL_SEND_CTRL_ALT_DEL => Some(PlayerControlEvent::SendCtrlAltDel),
            LP_CONTROL_FIRST_FRAME_PRESENTED => {
                if bridge.first_frame_emitted.swap(true, Ordering::AcqRel) {
                    None
                } else {
                    Some(PlayerControlEvent::FirstFramePresented)
                }
            }
            LP_CONTROL_OPEN_FILE_TRANSFER => Some(PlayerControlEvent::OpenFileTransfer),
            LP_CONTROL_OPEN_TERMINAL => Some(PlayerControlEvent::OpenTerminal),
            LP_CONTROL_OPEN_PORT_FORWARDING => Some(PlayerControlEvent::OpenPortForwarding),
            _ => None,
        };
        if let Some(ev) = event {
            if let PlayerControlEvent::ToggleViewOnly(vo) = ev {
                bridge.view_only.store(vo, Ordering::Release);
            }
            if ev == PlayerControlEvent::WindowClosed || !bridge.closed.load(Ordering::Acquire) {
                (bridge.on_control)(ev);
            }
        }
    });
}

extern "C" fn on_stream_control_trampoline(
    user_data: *mut c_void,
    action: u32,
    arg1: u32,
    arg2: u32,
    arg3: u32,
    arg4: i32,
    arg5: u32,
) {
    if user_data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: user_data is an Arc<CallbackBridge> kept alive until on_destroy_trampoline.
        let bridge = unsafe { &*(user_data as *const CallbackBridge) };
        if bridge.closed.load(Ordering::Acquire) {
            return;
        }
        let event = match action {
            LP_STREAM_ACTION_SET_RESOLUTION => Some(PlayerControlEvent::SetResolution {
                mode: ResolutionMode::from_u32(arg1),
                width: arg2,
                height: arg3,
                virtual_display: if arg4 < 0 { None } else { Some(arg4 != 0) },
                fps: if arg5 == 0 { None } else { Some(arg5) },
            }),
            LP_STREAM_ACTION_SET_FPS => Some(PlayerControlEvent::SetFps(arg1)),
            LP_STREAM_ACTION_SET_QUALITY_MODE => {
                Some(PlayerControlEvent::SetQualityMode(StreamQualityMode::from_u32(arg1)))
            }
            LP_STREAM_ACTION_SET_BITRATE => Some(PlayerControlEvent::SetBitrate {
                custom: arg1 != 0,
                bitrate_kbps: arg2,
            }),
            LP_STREAM_ACTION_SET_CODEC_PREF => Some(PlayerControlEvent::SetCodecPreference(
                CodecPreference::from_u32(arg1),
            )),
            LP_STREAM_ACTION_SET_COLOR_MODE => {
                Some(PlayerControlEvent::SetColorMode(ColorMode::from_u32(arg1)))
            }
            LP_STREAM_ACTION_SET_PRIVACY_MODE => Some(PlayerControlEvent::SetPrivacyMode(
                PrivacyScreenMode::from_u32(arg1),
            )),
            LP_STREAM_ACTION_SET_HOST_MUTED => Some(PlayerControlEvent::SetHostMuted(arg1 != 0)),
            LP_STREAM_ACTION_SET_AUTO_LOCK => {
                Some(PlayerControlEvent::SetAutoLockOnDisconnect(arg1 != 0))
            }
            _ => None,
        };
        if let Some(ev) = event {
            (bridge.on_control)(ev);
        }
    });
}

/// Copies a C array of NUL-terminated UTF-8 path pointers into owned `Vec<PathBuf>` values
/// so no raw pointers outlive the synchronous `LPFileDropCallback` invocation.
///
/// # Safety
/// When `!paths_ptr.is_null()` and `count > 0`, `paths_ptr` must be valid for reads of `count`
/// pointers, and every non-null element must point to a valid NUL-terminated C string.
unsafe fn decode_dropped_paths(paths_ptr: *const *const c_char, count: usize) -> Vec<PathBuf> {
    if paths_ptr.is_null() || count == 0 {
        return Vec::new();
    }
    let raw_slice = std::slice::from_raw_parts(paths_ptr, count);
    let mut paths = Vec::with_capacity(count);
    for &c_path in raw_slice {
        if c_path.is_null() {
            continue;
        }
        let bytes = CStr::from_ptr(c_path).to_bytes();
        if bytes.is_empty() {
            continue;
        }
        paths.push(PathBuf::from(OsStr::from_bytes(bytes)));
    }
    paths
}

extern "C" fn on_file_drop_trampoline(
    user_data: *mut c_void,
    paths_ptr: *const *const c_char,
    count: usize,
) {
    if user_data.is_null() || paths_ptr.is_null() || count == 0 {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: user_data is an Arc<CallbackBridge> kept alive until on_destroy_trampoline.
        let bridge = unsafe { &*(user_data as *const CallbackBridge) };
        if bridge.closed.load(Ordering::Acquire) {
            return;
        }
        let Some(ref on_file_drop) = bridge.on_file_drop else {
            return;
        };
        // SAFETY: ObjC guarantees `paths_ptr` points to `count` NUL-terminated UTF-8 C strings
        // owned by ObjC for the synchronous duration of this callback.
        let paths = unsafe { decode_dropped_paths(paths_ptr, count) };
        if !paths.is_empty() && !bridge.closed.load(Ordering::Acquire) {
            on_file_drop(paths);
        }
    });
}

extern "C" fn on_destroy_trampoline(user_data: *mut c_void) {
    if user_data.is_null() {
        return;
    }
    let _ = std::panic::catch_unwind(|| {
        // SAFETY: Balances Arc::into_raw passed into LPPlayerCreateConfig.user_data.
        let _ = unsafe { Arc::from_raw(user_data as *const CallbackBridge) };
    });
}

pub(crate) struct MacosPlayerInner {
    handle: *mut LPPlayerHandle,
    bridge: Arc<CallbackBridge>,
}

// SAFETY: LPPlayerHandle's Obj-C implementation internally synchronizes all video, render,
// audio, and main-thread AppKit operations using os_unfair_lock, atomics, and main-queue dispatch.
unsafe impl Send for MacosPlayerInner {}
unsafe impl Sync for MacosPlayerInner {}

impl MacosPlayerInner {
    pub(crate) fn open(config: NativePlayerConfig) -> Result<Self, NativePlayerError> {
        let session_id_c = CString::new(config.session_id.to_string()).map_err(|err| {
            NativePlayerError::InvalidConfig(format!("invalid session_id string: {err}"))
        })?;
        let sanitized_name = config.device_name.replace('\0', "");
        let device_name_c = CString::new(sanitized_name).map_err(|err| {
            NativePlayerError::InvalidConfig(format!("invalid device_name string: {err}"))
        })?;

        let has_file_drop = config.on_file_drop.is_some();
        let bridge = Arc::new(CallbackBridge {
            closed: AtomicBool::new(false),
            view_only: AtomicBool::new(config.view_only),
            first_frame_emitted: AtomicBool::new(false),
            on_input: config.on_input,
            on_control: config.on_control,
            on_file_drop: config.on_file_drop,
        });

        // Transfer one Arc clone to Obj-C; released by on_destroy_trampoline inside
        // -[LPPlayerEngine dealloc] (or by lp_player_open if allocation fails before init).
        let user_data = Arc::into_raw(Arc::clone(&bridge)) as *mut c_void;

        let ffi_cfg = LPPlayerCreateConfig {
            session_id: session_id_c.as_ptr(),
            device_name: device_name_c.as_ptr(),
            width: config.width,
            height: config.height,
            fps: config.fps,
            codec: codec_to_ffi(config.codec),
            view_only: config.view_only,
            virtual_display: config.virtual_display,
            user_data,
            on_input: on_input_trampoline,
            on_control: on_control_trampoline,
            on_file_drop: if has_file_drop {
                Some(on_file_drop_trampoline)
            } else {
                None
            },
            on_destroy: on_destroy_trampoline,
            on_stream_control: on_stream_control_trampoline,
        };

        let mut err_buf = [0 as c_char; 512];
        let handle = unsafe { lp_player_open(&ffi_cfg, err_buf.as_mut_ptr(), err_buf.len()) };
        if handle.is_null() {
            // Do NOT reclaim `user_data` here: `lp_player_open` guarantees `on_destroy_trampoline`
            // runs exactly once on failure (via `-[LPPlayerEngine dealloc]` when init took
            // ownership, or directly inside `lp_player_open` if allocation failed before init).
            let msg = decode_c_error(&err_buf);
            return Err(NativePlayerError::InitFailed(if msg.is_empty() {
                "failed to open macOS Metal/VideoToolbox player".to_string()
            } else {
                msg
            }));
        }

        Ok(Self { handle, bridge })
    }

    pub(crate) fn submit_video_annex_b(
        &self,
        codec: NativeVideoCodec,
        is_idr: bool,
        data: &[u8],
        pts_us: u64,
    ) -> Result<(), NativePlayerError> {
        if self.bridge.closed.load(Ordering::Acquire) {
            return Err(NativePlayerError::Closed);
        }
        let status = unsafe {
            lp_player_submit_video_annex_b(
                self.handle,
                codec_to_ffi(codec),
                is_idr,
                data.as_ptr(),
                data.len(),
                pts_us,
            )
        };
        match status {
            LP_SUBMIT_OK => Ok(()),
            LP_SUBMIT_NEED_IDR => Err(NativePlayerError::NeedIdr),
            LP_SUBMIT_CLOSED => Err(NativePlayerError::Closed),
            LP_SUBMIT_INVALID_DATA => Err(NativePlayerError::VideoDecodeFailed(
                "invalid Annex-B video access unit".to_string(),
            )),
            other => Err(NativePlayerError::VideoDecodeFailed(format!(
                "VideoToolbox decode failed (status {other})"
            ))),
        }
    }

    pub(crate) fn submit_opus_packet(&self, data: &[u8]) -> Result<(), NativePlayerError> {
        if self.bridge.closed.load(Ordering::Acquire) {
            return Err(NativePlayerError::Closed);
        }
        let status =
            unsafe { lp_player_submit_opus_packet(self.handle, data.as_ptr(), data.len()) };
        match status {
            LP_SUBMIT_OK => Ok(()),
            LP_SUBMIT_CLOSED => Err(NativePlayerError::Closed),
            LP_SUBMIT_INVALID_DATA => Err(NativePlayerError::AudioDecodeFailed(
                "invalid Opus audio packet".to_string(),
            )),
            _ => Err(NativePlayerError::AudioDecodeFailed(format!(
                "AudioToolbox Opus decode/playback failed (status {status})"
            ))),
        }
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

    pub(crate) fn update_telemetry(&self, rtt_ms: u32, fps: u32, width: u32, height: u32) {
        if !self.bridge.closed.load(Ordering::Acquire) {
            unsafe { lp_player_update_telemetry(self.handle, rtt_ms, fps, width, height) };
        }
    }

    pub(crate) fn update_telemetry_extended(&self, metrics: crate::StreamTelemetryMetrics) {
        self.update_telemetry(metrics.rtt_ms, metrics.fps, metrics.width, metrics.height);
    }

    pub(crate) fn pipeline_timing_snapshot(&self) -> Option<crate::StreamTelemetryMetrics> {
        None
    }

    pub(crate) fn set_view_only(&self, view_only: bool) {
        if !self.bridge.closed.load(Ordering::Acquire) {
            unsafe { lp_player_set_view_only(self.handle, view_only) };
        }
        self.bridge.view_only.store(view_only, Ordering::Release);
    }

    pub(crate) fn set_audio_enabled(&self, enabled: bool) {
        if !self.bridge.closed.load(Ordering::Acquire) {
            unsafe { lp_player_set_audio_enabled(self.handle, enabled) };
        }
    }

    pub(crate) fn sync_stream_state(&self, state: NativeStreamState) {
        if self.bridge.closed.load(Ordering::Acquire) {
            return;
        }
        let ffi_state = LPStreamStateSnapshot {
            width: state.width,
            height: state.height,
            fps: state.fps,
            bitrate_kbps: state.bitrate_kbps,
            controller_width: state.controller_width,
            controller_height: state.controller_height,
            host_native_width: state.host_native_width,
            host_native_height: state.host_native_height,
            resolution_mode: state.resolution_mode as u32,
            virtual_display: state.virtual_display,
            virtual_display_supported: state.virtual_display_supported,
            quality_mode: state.quality_mode as u32,
            custom_bitrate_enabled: state.custom_bitrate_enabled,
            custom_bitrate_kbps: state.custom_bitrate_kbps,
            codec: codec_to_ffi(state.codec),
            codec_preference: state.codec_preference as u32,
            color_mode: state.color_mode as u32,
            privacy_mode: state.privacy_mode as u32,
            host_muted: state.host_muted,
            auto_lock_on_disconnect: state.auto_lock_on_disconnect,
            reconfiguring: state.reconfiguring,
        };
        unsafe { lp_player_sync_stream_state(self.handle, &ffi_state) };
    }

    pub(crate) fn rendered_frame_count(&self) -> Option<u64> {
        Some(unsafe { lp_player_rendered_frame_count(self.handle) })
    }

    pub(crate) fn close(&self) {
        self.bridge.closed.store(true, Ordering::Release);
        unsafe { lp_player_close(self.handle) };
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.bridge.closed.load(Ordering::Acquire)
    }
}

impl Drop for MacosPlayerInner {
    fn drop(&mut self) {
        self.bridge.closed.store(true, Ordering::Release);
        unsafe { lp_player_release(self.handle) };
    }
}

/// Returns the linked native macOS Objective-C library ABI version (`0x0001_0000`).
pub fn native_abi_version() -> u32 {
    unsafe { lp_native_abi_version() }
}

/// Returns `true` if this Mac supports hardware-accelerated AV1 decoding via VideoToolbox.
pub fn supports_hardware_av1() -> bool {
    unsafe { lp_native_supports_hardware_av1() }
}

/// Returns the primary macOS display refresh rate in Hz (e.g. 60 on standard Retina, 120 on ProMotion).
pub fn primary_display_refresh_hz() -> Option<u32> {
    let hz = unsafe { lp_native_primary_display_refresh_hz() };
    (15..=480).contains(&hz).then_some(hz)
}

/// Returns the primary macOS display physical pixel resolution `(width, height)`.
pub fn primary_display_resolution() -> Option<(u32, u32)> {
    let mut w = 0u32;
    let mut h = 0u32;
    let ok = unsafe { lp_native_primary_display_resolution(&mut w, &mut h) };
    (ok && w >= 320 && h >= 240).then_some((w, h))
}

/// Headless verification that Metal device initialization, inline NV12 MSL shader
/// compilation, and `CVMetalTextureCache` creation succeed on this Mac.
pub fn probe_metal_pipeline() -> Result<(), NativePlayerError> {
    let mut err_buf = [0 as c_char; 512];
    let status = unsafe { lp_native_probe_metal_pipeline(err_buf.as_mut_ptr(), err_buf.len()) };
    if status == 0 {
        Ok(())
    } else {
        let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        Err(NativePlayerError::InitFailed(msg))
    }
}

/// Headless verification that macOS `AudioToolbox` supports `kAudioFormatOpus` -> 48kHz stereo PCM.
pub fn probe_audio_opus_converter() -> Result<(), NativePlayerError> {
    let mut err_buf = [0 as c_char; 512];
    let status =
        unsafe { lp_native_probe_audio_opus_converter(err_buf.as_mut_ptr(), err_buf.len()) };
    if status == 0 {
        Ok(())
    } else {
        let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        Err(NativePlayerError::AudioDecodeFailed(msg))
    }
}

/// Headless verification that macOS `AudioToolbox` actually decodes a 48kHz stereo Opus packet
/// via `AudioConverterFillComplexBuffer`, returning the decoded PCM frame count.
pub fn probe_audio_opus_decode(packet: &[u8]) -> Result<u32, NativePlayerError> {
    let mut out_frames = 0u32;
    let mut err_buf = [0 as c_char; 512];
    let status = unsafe {
        lp_native_probe_audio_opus_decode(
            packet.as_ptr(),
            packet.len(),
            &mut out_frames,
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    if status == 0 {
        Ok(out_frames)
    } else {
        let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        Err(NativePlayerError::AudioDecodeFailed(msg))
    }
}

/// Headless verification that `VideoToolbox` parses the given Annex-B parameter sets
/// and creates a hardware-accelerated `VTDecompressionSession`, returning decoded `(width, height)`.
pub fn probe_videotoolbox_annex_b(
    codec: NativeVideoCodec,
    annex_b_data: &[u8],
) -> Result<(u32, u32), NativePlayerError> {
    let mut width = 0u32;
    let mut height = 0u32;
    let mut err_buf = [0 as c_char; 512];
    let status = unsafe {
        lp_native_probe_videotoolbox_annex_b(
            codec_to_ffi(codec),
            annex_b_data.as_ptr(),
            annex_b_data.len(),
            &mut width,
            &mut height,
            err_buf.as_mut_ptr(),
            err_buf.len(),
        )
    };
    if status == 0 {
        Ok((width, height))
    } else {
        let msg = unsafe { CStr::from_ptr(err_buf.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        Err(NativePlayerError::VideoDecodeFailed(msg))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use uuid::Uuid;

    fn make_test_config() -> NativePlayerConfig {
        NativePlayerConfig {
            session_id: Uuid::new_v4(),
            device_name: "TestMacPlayer".to_string(),
            width: 1920,
            height: 1080,
            fps: 60,
            codec: NativeVideoCodec::H264,
            view_only: false,
            virtual_display: false,
            on_input: Arc::new(|_| {}),
            on_control: Arc::new(|_| {}),
            on_file_drop: None,
        }
    }

    #[test]
    fn supports_hardware_av1_probe_links_and_returns_cleanly() {
        // Hardware AV1 decode depends on Apple Silicon generation (M3+ = true, M1/M2/Intel = false).
        // Verify the native VideoToolbox capability query links and executes cleanly.
        let _supported: bool = supports_hardware_av1();
    }

    #[test]
    fn control_trampoline_emits_first_frame_presented_once_and_respects_closed() {
        let events = Arc::new(std::sync::Mutex::new(Vec::<PlayerControlEvent>::new()));
        let events_cb = Arc::clone(&events);
        let bridge = Arc::new(CallbackBridge {
            closed: AtomicBool::new(false),
            view_only: AtomicBool::new(false),
            first_frame_emitted: AtomicBool::new(false),
            on_input: Arc::new(|_| {}),
            on_control: Arc::new(move |ev| {
                events_cb.lock().unwrap().push(ev);
            }),
            on_file_drop: None,
        });
        let raw = Arc::into_raw(Arc::clone(&bridge)) as *mut c_void;

        on_control_trampoline(raw, LP_CONTROL_FIRST_FRAME_PRESENTED, true);
        on_control_trampoline(raw, LP_CONTROL_FIRST_FRAME_PRESENTED, true);
        assert_eq!(
            *events.lock().unwrap(),
            vec![PlayerControlEvent::FirstFramePresented]
        );

        // Closed bridge must suppress non-WindowClosed events.
        let closed_events = Arc::new(std::sync::Mutex::new(Vec::<PlayerControlEvent>::new()));
        let closed_cb = Arc::clone(&closed_events);
        let closed_bridge = Arc::new(CallbackBridge {
            closed: AtomicBool::new(true),
            view_only: AtomicBool::new(false),
            first_frame_emitted: AtomicBool::new(false),
            on_input: Arc::new(|_| {}),
            on_control: Arc::new(move |ev| {
                closed_cb.lock().unwrap().push(ev);
            }),
            on_file_drop: None,
        });
        let closed_raw = Arc::into_raw(Arc::clone(&closed_bridge)) as *mut c_void;
        on_control_trampoline(closed_raw, LP_CONTROL_FIRST_FRAME_PRESENTED, true);
        assert!(closed_events.lock().unwrap().is_empty());

        on_destroy_trampoline(raw);
        on_destroy_trampoline(closed_raw);
    }

    #[test]
    fn file_drop_trampoline_copies_utf8_paths_and_respects_closed() {
        let dropped = Arc::new(std::sync::Mutex::new(Vec::<Vec<PathBuf>>::new()));
        let dropped_cb = Arc::clone(&dropped);
        let bridge = Arc::new(CallbackBridge {
            closed: AtomicBool::new(false),
            view_only: AtomicBool::new(false),
            first_frame_emitted: AtomicBool::new(false),
            on_input: Arc::new(|_| {}),
            on_control: Arc::new(|_| {}),
            on_file_drop: Some(Arc::new(move |paths| {
                dropped_cb.lock().unwrap().push(paths);
            })),
        });
        let raw = Arc::into_raw(Arc::clone(&bridge)) as *mut c_void;

        {
            let p1 = CString::new("/Users/alice/Desktop/hello world.txt").unwrap();
            let p2 = CString::new("/Users/alice/Downloads/测试文档.pdf").unwrap();
            let empty = CString::new("").unwrap();
            let ptrs: [*const c_char; 4] = [p1.as_ptr(), std::ptr::null(), empty.as_ptr(), p2.as_ptr()];
            on_file_drop_trampoline(raw, ptrs.as_ptr(), ptrs.len());
            // Drop CStrings immediately to ensure Rust owns copied PathBufs with no dangling ptrs.
        }

        let captured = dropped.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(
            captured[0],
            vec![
                PathBuf::from("/Users/alice/Desktop/hello world.txt"),
                PathBuf::from("/Users/alice/Downloads/测试文档.pdf"),
            ]
        );
        drop(captured);

        // Closed bridge must ignore subsequent file drop callbacks.
        bridge.closed.store(true, Ordering::Release);
        let p3 = CString::new("/tmp/after-close.bin").unwrap();
        let ptrs_closed = [p3.as_ptr()];
        on_file_drop_trampoline(raw, ptrs_closed.as_ptr(), ptrs_closed.len());
        assert_eq!(dropped.lock().unwrap().len(), 1);

        on_destroy_trampoline(raw);
    }

    #[test]
    fn primary_display_refresh_hz_returns_sane_refresh_rate() {
        let hz = primary_display_refresh_hz().expect("macOS display refresh rate should be available");
        assert!((15..=480).contains(&hz), "unexpected display refresh rate: {hz}");
    }

    #[test]
    fn videotoolbox_decode_error_sets_need_idr_and_recovers_on_idr() {
        let handle = std::thread::spawn(|| {
            let player = MacosPlayerInner::open(make_test_config())
                .expect("MacosPlayerInner::open should succeed");

            // Initialize H.264 VideoToolbox session with valid 1920x1080 SPS + PPS.
            let h264_sps_pps: &[u8] = &[
                0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, 0xAC, 0xD9, 0x40, 0x78, 0x02,
                0x27, 0xE5, 0xC0, 0x44, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00,
                0xF0, 0x3C, 0x60, 0xC6, 0x58, 0x00, 0x00, 0x00, 0x01, 0x68, 0xEB, 0xE3, 0xCB,
                0x22, 0xC0,
            ];
            player
                .submit_video_annex_b(NativeVideoCodec::H264, true, h264_sps_pps, 1_000)
                .expect("valid H.264 SPS/PPS should initialize VT session");

            // Submit malformed P-frame slices; VideoToolbox either errors synchronously or reports
            // an async callback error/drop, which MUST trigger Err(NeedIdr) rather than swallowing errors.
            let corrupt_pframe: &[u8] = &[
                0x00, 0x00, 0x00, 0x01, 0x41, 0xFF, 0xFF, 0xFF, 0x00, 0xAA, 0x55, 0xFF,
            ];
            let mut observed_need_idr = false;
            for i in 0..10u64 {
                match player.submit_video_annex_b(
                    NativeVideoCodec::H264,
                    false,
                    corrupt_pframe,
                    2_000 + i * 16_666,
                ) {
                    Err(NativePlayerError::NeedIdr) => {
                        observed_need_idr = true;
                        break;
                    }
                    Ok(()) => {
                        // Allow async VT decompression callback to fire and latch _vtNeedsIdr.
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(other) => {
                        panic!("expected NeedIdr on VT decode failure, got: {other:?}");
                    }
                }
            }
            assert!(
                observed_need_idr,
                "corrupt H.264 frame must latch _vtNeedsIdr and return NeedIdr"
            );

            // Subsequent P-frame while _vtNeedsIdr is set MUST immediately return NeedIdr.
            let next_pframe = player.submit_video_annex_b(
                NativeVideoCodec::H264,
                false,
                corrupt_pframe,
                500_000,
            );
            assert!(
                matches!(next_pframe, Err(NativePlayerError::NeedIdr)),
                "P-frame submitted while _vtNeedsIdr is true must immediately return NeedIdr"
            );

            // Submitting a fresh IDR with parameter sets must clear _vtNeedsIdr and succeed.
            player
                .submit_video_annex_b(NativeVideoCodec::H264, true, h264_sps_pps, 600_000)
                .expect("fresh IDR parameter sets should clear _vtNeedsIdr and succeed");

            player.close();
        });
        handle.join().expect("VT recovery test thread panicked");
    }

    #[test]
    fn audio_empty_plc_packet_and_low_latency_queue_burst_succeed() {
        let handle = std::thread::spawn(|| {
            let player = MacosPlayerInner::open(make_test_config())
                .expect("MacosPlayerInner::open should succeed");

            // Empty slice (moonlight-common-c PLC signal) MUST be accepted as a 5ms smooth fade/silence
            // frame instead of returning AudioDecodeFailed("invalid Opus audio packet").
            player
                .submit_opus_packet(&[])
                .expect("empty PLC packet should succeed when audio is enabled");

            // Valid 5ms stereo Opus packet followed by PLC packet (exercises smooth fade-out path).
            let opus_5ms_silence: &[u8] = &[0xEC, 0xFF, 0xFE];
            player
                .submit_opus_packet(opus_5ms_silence)
                .expect("valid 5ms Opus packet should succeed");
            player
                .submit_opus_packet(&[])
                .expect("subsequent PLC packet after audio frame should succeed");

            // Burst of 12 packets exceeds LP_AUDIO_QUEUE_MAX_INFLIGHT (4): excess stale packets
            // must be dropped cleanly returning Ok(()) to prevent permanent audio latency drift.
            for _ in 0..12 {
                player
                    .submit_opus_packet(opus_5ms_silence)
                    .expect("burst Opus submission must drop overflow cleanly without error");
            }

            // Muted PLC packet must also return Ok(()).
            player.set_audio_enabled(false);
            player
                .submit_opus_packet(&[])
                .expect("muted PLC packet should succeed");

            player.close();
        });
        handle.join().expect("audio PLC test thread panicked");
    }
}
