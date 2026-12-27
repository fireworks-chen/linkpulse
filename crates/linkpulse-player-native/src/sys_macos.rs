//! Safe Rust FFI bridge to the pure native macOS Objective-C GPU player engine
//! (`native/macos_player.h` + `native/macos_player.m`).

use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use crate::{
    geometry::map_view_point_to_video, keymap::map_macos_key_event, NativePlayerConfig,
    NativePlayerError, NativeVideoCodec, PlayerControlEvent, PlayerInputEvent,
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

type LPInputCallback = extern "C" fn(*mut c_void, *const LPRawInputEvent);
type LPControlCallback = extern "C" fn(*mut c_void, u32, bool);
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
    on_destroy: LPDestroyCallback,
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
    fn lp_player_rendered_frame_count(handle: *mut LPPlayerHandle) -> u64;
    fn lp_player_close(handle: *mut LPPlayerHandle);
    fn lp_player_release(handle: *mut LPPlayerHandle);

    fn lp_native_abi_version() -> u32;
    fn lp_native_supports_hardware_av1() -> bool;
    fn lp_native_primary_display_refresh_hz() -> u32;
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
    on_input: Arc<dyn Fn(PlayerInputEvent) + Send + Sync>,
    on_control: Arc<dyn Fn(PlayerControlEvent) + Send + Sync>,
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

        let bridge = Arc::new(CallbackBridge {
            closed: AtomicBool::new(false),
            view_only: AtomicBool::new(config.view_only),
            on_input: config.on_input,
            on_control: config.on_control,
        });

        // Transfer one Arc clone to Obj-C; released by on_destroy_trampoline inside -[LPPlayerEngine dealloc].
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
            on_destroy: on_destroy_trampoline,
        };

        let mut err_buf = [0 as c_char; 512];
        let handle = unsafe { lp_player_open(&ffi_cfg, err_buf.as_mut_ptr(), err_buf.len()) };
        if handle.is_null() {
            // Reclaim leaked Arc because lp_player_open failed before engine took ownership
            // (note: if initWithConfig failed mid-init, Obj-C -dealloc may already have invoked
            // on_destroy_trampoline; guard against double-free by only freeing when config wasn't
            // stored? Wait: in initWithConfig, _userData/_onDestroy are assigned at the start of init,
            // so ARC's -dealloc on failed initWithConfig ALREADY invokes on_destroy_trampoline!).
            // Let's make sure we DO NOT double-free here: because LPPlayerEngine sets _userData
            // and _onDestroy before any `return nil`, ARC dealloc always calls on_destroy_trampoline!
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

    pub(crate) fn update_telemetry(&self, rtt_ms: u32, fps: u32, width: u32, height: u32) {
        if !self.bridge.closed.load(Ordering::Acquire) {
            unsafe { lp_player_update_telemetry(self.handle, rtt_ms, fps, width, height) };
        }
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
        }
    }

    #[test]
    fn supports_hardware_av1_probe_links_and_returns_cleanly() {
        // Hardware AV1 decode depends on Apple Silicon generation (M3+ = true, M1/M2/Intel = false).
        // Verify the native VideoToolbox capability query links and executes cleanly.
        let _supported: bool = supports_hardware_av1();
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
