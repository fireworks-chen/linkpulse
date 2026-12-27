//! Pure Native Windows GPU Streaming Player Engine (Win32 + Direct3D 11 + D3D11VA/MF +
//! Direct2D 1.1 HUD + Raw Input / `WH_KEYBOARD_LL` + WASAPI Shared Event-Driven Opus).
//!
//! Submodules:
//! - `window`: Dedicated Win32 UI thread with input-prioritized message loop, `RefCell` +
//!   deferred `PostActions` WndProc safety, Per-Monitor DPI V2, Borderless Fullscreen DPI lock,
//!   Windows 11 dark chrome & embedded icon, auto-hide remote canvas cursor, 125 Hz coalescing.
//! - `d3d11`: Zero-copy NV12/P010 `Texture2DArray` rendering with cached planar SRVs, 5-buffer
//!   Flip-Discard SwapChain (`ALLOW_TEARING`, no UI-blocking latency wait), clockwise winding +
//!   `D3D11_CULL_NONE`, half-texel shader UV clamp + 1:1 sharp / downscale RGSS, VRAM
//!   `CopySubresourceRegion` fallback, and clean GPU TDR rebuild.
//! - `decoder_d3d11va`: Dynamic FFmpeg 7.1 (`avcodec-61.dll` + `avutil-59.dll`) D3D11VA zero-copy
//!   primary path (H.264 / HEVC 8-bit & 10-bit / AV1) with `AVERROR(EAGAIN)` drain-and-resend and
//!   IDR recovery + dedicated-COM-thread Media Foundation H.264 MFT fallback + `libopus` decoder.
//! - `input_raw`: Absolute letterbox/DPI cursor mapping, locked Raw Input mouse, wait-free
//!   `WH_KEYBOARD_LL` ring buffer + `HookKeyFilter` (`Alt+Tab` anti-stick), AltGr & repeat
//!   filtering, 256-bit stuck-key release, `Ctrl+Alt+Shift+Q` escape & `M`/`Z` mouse-lock chords.
//! - `audio_wasapi`: Reference FFmpeg `libopus` / pure-Rust `mousiki` Opus decoder, crossfaded
//!   jitter ring buffer, in-band Opus PLC, zero-drop fractional-phase `LinearStereoResampler`,
//!   `THREAD_PRIORITY_TIME_CRITICAL`, WASAPI `IAudioClient3` / 10ms OS-SRC fallback, and
//!   `WakeupEventSlot` mutex-guarded `IMMNotificationClient` device hot-swap.
//! - `hud_d2d`: Direct2D 1.1 + DirectWrite high-contrast obsidian `#12141A` capsule drawn on the
//!   same SwapChain with mouse-lock button and click/wheel interception.

pub mod audio_wasapi;
pub mod d3d11;
pub mod decoder_d3d11va;
pub mod hud_d2d;
pub mod input_raw;
pub mod window;

use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

pub use audio_wasapi::probe_opus_decoder;
pub use d3d11::probe_d3d11_pipeline;
pub use decoder_d3d11va::{is_ffmpeg_d3d11va_available, probe_mf_h264_mft};
pub use hud_d2d::probe_d2d_hud_resources;
pub use window::primary_display_refresh_hz;

use crate::sys_windows::audio_wasapi::WasapiAudioPlayer;
use crate::sys_windows::decoder_d3d11va::VideoDecoder;
use crate::sys_windows::window::{
    post_ui_message, spawn_win32_ui_thread, SharedWindowState, WM_APP_CLOSE, WM_APP_PRESENT,
    WM_APP_SYNC_STATE, WM_APP_TELEMETRY,
};
use crate::{NativePlayerConfig, NativePlayerError, NativeVideoCodec};

/// Thread-safe handle owning the pure-native Windows GPU streaming window and pipelines.
pub(crate) struct WindowsPlayerInner {
    shared: Arc<SharedWindowState>,
    decoder: Mutex<VideoDecoder>,
    audio: WasapiAudioPlayer,
    hwnd_raw: AtomicIsize,
    ui_thread: Mutex<Option<JoinHandle<()>>>,
}

// SAFETY: All cross-thread access is synchronized through atomics, mutexes, multithread-protected
// ID3D11Device, and asynchronous Win32 `PostMessageW` dispatch to the dedicated UI thread.
unsafe impl Send for WindowsPlayerInner {}
unsafe impl Sync for WindowsPlayerInner {}

impl WindowsPlayerInner {
    pub(crate) fn open(config: NativePlayerConfig) -> Result<Self, NativePlayerError> {
        let width = config.width;
        let height = config.height;
        let shared = Arc::new(SharedWindowState::new(config));

        let (hwnd_raw, d3d_device, ui_thread) = spawn_win32_ui_thread(Arc::clone(&shared))?;
        let decoder = VideoDecoder::new(d3d_device, width, height);
        let audio = match WasapiAudioPlayer::new(true) {
            Ok(audio) => audio,
            Err(err) => {
                // Clean up the already-created Win32 window and UI thread before returning Err so
                // startup failures never leak an orphan native window or D3D11 SwapChain.
                drop(decoder);
                shared.closed.store(true, Ordering::Release);
                post_ui_message(hwnd_raw, WM_APP_CLOSE);
                if thread::current().id() != ui_thread.thread().id() {
                    let _ = ui_thread.join();
                }
                return Err(err);
            }
        };

        Ok(Self {
            shared,
            decoder: Mutex::new(decoder),
            audio,
            hwnd_raw: AtomicIsize::new(hwnd_raw),
            ui_thread: Mutex::new(Some(ui_thread)),
        })
    }

    pub(crate) fn submit_video_annex_b(
        &self,
        codec: NativeVideoCodec,
        is_idr: bool,
        data: &[u8],
        pts_us: u64,
    ) -> Result<(), NativePlayerError> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(NativePlayerError::Closed);
        }

        let decoded = {
            let mut dec = self.decoder.lock().unwrap_or_else(|e| e.into_inner());

            // Check if the UI thread rebuilt D3D11 after DXGI_ERROR_DEVICE_REMOVED/RESET.
            let device_gen = self.shared.device_generation.load(Ordering::Acquire);
            if let Ok(dev_guard) = self.shared.active_device.lock() {
                if let Some(ref active_dev) = *dev_guard {
                    if dec.sync_device(active_dev.clone(), device_gen) {
                        return Err(NativePlayerError::NeedIdr);
                    }
                }
            }

            dec.submit_annex_b(codec, is_idr, data, pts_us)?
        };

        if let Some(frame) = decoded {
            self.shared.video_width.store(frame.width, Ordering::Release);
            self.shared.video_height.store(frame.height, Ordering::Release);
            if let Ok(mut slot) = self.shared.latest_frame.lock() {
                *slot = Some(frame);
            }
            // Coalesce WM_APP_PRESENT so back-to-back decoded frames never flood the UI message
            // queue and delay mouse/keyboard input dispatch.
            if !self.shared.present_pending.swap(true, Ordering::AcqRel) {
                post_ui_message(self.hwnd_raw.load(Ordering::Acquire), WM_APP_PRESENT);
            }
        }

        Ok(())
    }

    pub(crate) fn submit_opus_packet(&self, data: &[u8]) -> Result<(), NativePlayerError> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(NativePlayerError::Closed);
        }
        self.audio.submit_opus_packet(data)
    }

    pub(crate) fn update_telemetry(&self, rtt_ms: u32, fps: u32, width: u32, height: u32) {
        if self.shared.closed.load(Ordering::Acquire) {
            return;
        }
        self.shared.rtt_ms.store(rtt_ms, Ordering::Release);
        self.shared.fps.store(fps, Ordering::Release);
        if width > 0 && height > 0 {
            self.shared.video_width.store(width, Ordering::Release);
            self.shared.video_height.store(height, Ordering::Release);
        }
        post_ui_message(self.hwnd_raw.load(Ordering::Acquire), WM_APP_TELEMETRY);
    }

    pub(crate) fn set_view_only(&self, view_only: bool) {
        self.shared.view_only.store(view_only, Ordering::Release);
        if !self.shared.closed.load(Ordering::Acquire) {
            post_ui_message(self.hwnd_raw.load(Ordering::Acquire), WM_APP_SYNC_STATE);
        }
    }

    pub(crate) fn set_audio_enabled(&self, enabled: bool) {
        self.shared.audio_enabled.store(enabled, Ordering::Release);
        self.audio.set_audio_enabled(enabled);
        if !self.shared.closed.load(Ordering::Acquire) {
            post_ui_message(self.hwnd_raw.load(Ordering::Acquire), WM_APP_SYNC_STATE);
        }
    }

    pub(crate) fn rendered_frame_count(&self) -> Option<u64> {
        Some(self.shared.rendered_frames.load(Ordering::Acquire))
    }

    pub(crate) fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
        self.audio.stop();
        let hwnd_raw = self.hwnd_raw.swap(0, Ordering::AcqRel);
        if hwnd_raw != 0 {
            post_ui_message(hwnd_raw, WM_APP_CLOSE);
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.shared.closed.load(Ordering::Acquire)
    }
}

impl Drop for WindowsPlayerInner {
    fn drop(&mut self) {
        self.close();
        if let Ok(mut guard) = self.ui_thread.lock() {
            if let Some(handle) = guard.take() {
                if thread::current().id() != handle.thread().id() {
                    let _ = handle.join();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;
    #[cfg(target_pointer_width = "64")]
    use std::mem::{offset_of, size_of};
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;
    use std::thread;

    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{HINSTANCE, RECT, REGDB_E_CLASSNOTREG, S_FALSE, S_OK};
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::CreateEventW;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassExW, WINDOW_EX_STYLE,
        WNDCLASSEXW, WS_OVERLAPPEDWINDOW,
    };

    use super::audio_wasapi::{
        probe_opus_decoder, LinearStereoResampler, OpusAudioDecoder, PcmRingBuffer,
        WakeupEventSlot, MAX_BUFFER_FRAMES, TARGET_BUFFER_FRAMES,
    };
    use super::d3d11::{
        compute_uv_bounds, create_d3d11_device, probe_d3d11_pipeline,
        probe_shader_clamping_and_1to1_sharpness, D3d11Renderer, PresentOutcome, SendD3d11Device,
        SWAP_CHAIN_BUFFER_COUNT,
    };
    #[cfg(target_pointer_width = "64")]
    use super::decoder_d3d11va::{
        extract_audio_frame_to_stereo_f32, is_ffmpeg_d3d11va_available, run_eagain_resend_loop,
        AvBufferRef, AvChannelLayout, AvCodecContext71, AvD3d11VaDeviceContext, AvFrame71,
        AvHwDeviceContext71, AvPacket71, FfmpegOpusDecoder, AV_CHANNEL_ORDER_NATIVE,
        AV_SAMPLE_FMT_FLT, AV_SAMPLE_FMT_FLTP, AV_SAMPLE_FMT_S16, AV_SAMPLE_FMT_S16P,
    };
    use super::decoder_d3d11va::{
        classify_receive_frame_rc, probe_mf_h264_mft, MfH264Decoder, ReceiveFrameStatus,
        AVERROR_EAGAIN, AVERROR_EOF, AV_CODEC_FLAG2_SHOW_ALL, AV_CODEC_FLAG_OUTPUT_CORRUPT,
        FF_THREAD_SLICE,
    };
    use super::hud_d2d::{
        probe_d2d_hud_resources, HudButton, HudHoverController, HudLayout, HudRenderState,
        HUD_TRIGGER_ZONE_DIP,
    };
    use super::input_raw::{
        is_altgr_paired_rmenu, is_altgr_synthetic_lctrl_ll, is_wm_key_repeat, normalize_win32_vk,
        HookKeyDecision, HookKeyFilter, KeyStateTracker, LockFreeKeyRing, RawHookKeyEvent,
        Win32InputManager,
    };
    use super::window::{
        compute_desired_cursor, compute_initial_client_size, compute_initial_window_rect,
        decide_dpi_change_rect, post_ui_message, should_install_keyboard_hook,
        spawn_win32_ui_thread, AbsoluteMouseState, DesiredCursor, SharedWindowState, WM_APP_CLOSE,
    };
    use crate::{
        NativePlayerConfig, NativePlayerError, NativeVideoCodec, PlayerInputEvent,
        KEY_MODIFIER_ALT, KEY_MODIFIER_CTRL, KEY_MODIFIER_EXTENDED, KEY_MODIFIER_SHIFT,
        MOUSE_BUTTON_LEFT, MOUSE_BUTTON_RIGHT,
    };

    #[test]
    fn probe_d3d11_pipeline_and_hlsl_shaders() {
        probe_d3d11_pipeline()
            .expect("D3D11 device + ID3D10Multithread + NV12/P010 HLSL D3DCompile should succeed");
    }

    #[test]
    fn probe_d2d_and_directwrite_hud() {
        probe_d2d_hud_resources()
            .expect("Direct2D 1.1 factory and DirectWrite text format should initialize");
    }

    #[test]
    fn probe_opus_decode_plc_and_ring_buffer_overflow() {
        // RFC 6716 5ms stereo CELT silence packet -> 240 frames @ 48 kHz
        let opus_5ms: &[u8] = &[0xEC, 0xFF, 0xFE];
        assert_eq!(
            probe_opus_decoder(opus_5ms).expect("5ms Opus packet should decode"),
            240
        );

        // RFC 6716 20ms stereo CELT silence packet -> 960 frames @ 48 kHz
        let opus_20ms: &[u8] = &[0xFC, 0xFF, 0xFE];
        assert_eq!(
            probe_opus_decoder(opus_20ms).expect("20ms Opus packet should decode"),
            960
        );

        // Verify in-band Opus PLC on empty packet (`&[]`) produces valid stereo f32 frames
        let mut dec = OpusAudioDecoder::new().expect("OpusAudioDecoder init");
        let _ = dec.decode_packet_f32(opus_20ms).expect("seed decode");
        let inband_plc = dec
            .decode_packet_f32(&[])
            .expect("empty slice should trigger in-band Opus PLC");
        assert_eq!(inband_plc.len(), 960 * 2);

        let plc = dec.conceal_f32(480).expect("PLC should produce 10ms");
        assert_eq!(plc.len(), 480 * 2);

        // Verify zero-drop fractional-phase linear resampler across 44.1 / 48 / 96 / 192 kHz
        for &(rate, cb_frames, callbacks) in &[
            (44_100u32, 128usize, 200usize),
            (48_000, 240, 200),
            (96_000, 480, 200),
            (192_000, 960, 200),
        ] {
            let mut ring = PcmRingBuffer::new();
            let mut resampler = LinearStereoResampler::new(rate);
            let mut src_idx = 0usize;
            let mut total_popped = 0usize;
            let mut out = vec![0.0f32; cb_frames * 2];
            let mut pop_buf = Vec::<f32>::new();

            for _ in 0..callbacks {
                let to_pop = resampler.frames_needed_from_ring(cb_frames);
                while ring.buffered_frames() < to_pop {
                    let mut chunk = vec![0.0f32; 480 * 2];
                    for i in 0..480 {
                        let s = ((src_idx + i) as f32 * 0.01).sin();
                        chunk[i * 2] = s;
                        chunk[i * 2 + 1] = -s;
                    }
                    src_idx += 480;
                    ring.push_stereo_f32(&chunk);
                }
                if to_pop > 0 {
                    pop_buf.resize(to_pop * 2, 0.0);
                    let got = ring.pop_stereo_f32(&mut pop_buf, to_pop);
                    assert_eq!(got, to_pop);
                    resampler.push_source_frames(&pop_buf);
                    total_popped += got;
                }
                assert!(resampler.render_stereo_f32(&mut out, cb_frames));
            }

            let expected_consumed =
                ((callbacks * cb_frames) as f64 * 48_000.0 / rate as f64).floor() as usize;
            let actual_consumed = total_popped - resampler.buffered_staging_frames();
            assert_eq!(
                actual_consumed, expected_consumed,
                "resampler dropped or over-consumed frames at {rate} Hz"
            );
        }

        // Verify ring buffer >40ms overflow smoothly trims back to 20ms target
        let mut ring = PcmRingBuffer::new();
        let chunk_20ms = vec![0.25f32; 960 * 2];
        ring.push_stereo_f32(&chunk_20ms); // 20ms
        ring.push_stereo_f32(&chunk_20ms); // 40ms (at ceiling, no drop yet)
        assert_eq!(ring.buffered_frames(), MAX_BUFFER_FRAMES);
        assert_eq!(ring.dropped_frames(), 0);

        ring.push_stereo_f32(&chunk_20ms); // 60ms -> trims back to 20ms (drops 40ms)
        assert_eq!(ring.buffered_frames(), TARGET_BUFFER_FRAMES);
        assert_eq!(ring.dropped_frames(), 1920);
    }

    #[test]
    fn probe_win32_vk_and_geometry() {
        // 1. Left/Right modifier disambiguation & extended keys
        assert_eq!(normalize_win32_vk(0x10, 0x2A, false), (0xA0, false)); // LShift
        assert_eq!(normalize_win32_vk(0x10, 0x36, false), (0xA1, false)); // RShift
        assert_eq!(normalize_win32_vk(0x11, 0x1D, false), (0xA2, false)); // LCtrl
        assert_eq!(normalize_win32_vk(0x11, 0x1D, true), (0xA3, true)); // RCtrl
        assert_eq!(normalize_win32_vk(0x12, 0x38, false), (0xA4, false)); // LAlt
        assert_eq!(normalize_win32_vk(0x12, 0x38, true), (0xA5, true)); // RAlt

        // 2. 256-bit key bitmap, Ctrl+Alt+Shift+Q escape chord, and WM_KILLFOCUS release-all
        let mut tracker = KeyStateTracker::new();
        let _ = tracker.record_key(0xA2, false, true); // LCtrl
        let _ = tracker.record_key(0xA4, false, true); // LAlt
        let _ = tracker.record_key(0xA0, false, true); // LShift
        assert_eq!(
            tracker.current_modifiers(),
            KEY_MODIFIER_CTRL | KEY_MODIFIER_ALT | KEY_MODIFIER_SHIFT
        );
        assert!(tracker.is_escape_chord(0x51, true)); // 'Q' down triggers escape
        assert!(!tracker.is_escape_chord(0x51, false));

        let ev_arrow = tracker.record_key(0x25, true, true); // VK_LEFT extended
        assert_eq!(
            ev_arrow,
            PlayerInputEvent::Key {
                vk_code: 0x25,
                pressed: true,
                modifiers: KEY_MODIFIER_CTRL
                    | KEY_MODIFIER_ALT
                    | KEY_MODIFIER_SHIFT
                    | KEY_MODIFIER_EXTENDED,
            }
        );
        assert_eq!(tracker.pressed_count(), 4);

        let released = tracker.release_all_pressed();
        assert_eq!(released.len(), 4);
        assert_eq!(tracker.pressed_count(), 0);
        assert!(released
            .iter()
            .all(|e| matches!(e, PlayerInputEvent::Key { pressed: false, .. })));

        // 3. Wait-free LockFreeKeyRing pack/unpack round-trip
        let ring = LockFreeKeyRing::new();
        let sample_ev = RawHookKeyEvent {
            vk_code: 0x41,
            scan_code: 0x1E,
            extended: false,
            pressed: true,
        };
        assert!(ring.push(sample_ev));
        assert_eq!(ring.pop(), Some(sample_ev));
        assert_eq!(ring.pop(), None);

        // 4. Letterbox absolute mouse mapping through Win32InputManager
        let mapped = Win32InputManager::map_absolute_mouse(640.0, 400.0, 1280.0, 800.0, 1920, 1080)
            .expect("center mouse point should map");
        match mapped {
            PlayerInputEvent::MousePosition {
                x,
                y,
                ref_width,
                ref_height,
            } => {
                assert_eq!((ref_width, ref_height), (1920, 1080));
                assert!((x - 960).abs() <= 1);
                assert!((y - 540).abs() <= 1);
            }
            other => panic!("unexpected mapped event: {other:?}"),
        }

        // 5. Direct2D HUD layout, hit-testing, and hover animation
        let layout = HudLayout::compute(1280.0, false);
        let cx = (layout.disconnect_btn.left + layout.disconnect_btn.right) * 0.5;
        let cy = (layout.disconnect_btn.top + layout.disconnect_btn.bottom) * 0.5;
        assert_eq!(layout.hit_test_button(cx, cy), Some(HudButton::Disconnect));

        let cad_x = (layout.cad_btn.left + layout.cad_btn.right) * 0.5;
        let cad_y = (layout.cad_btn.top + layout.cad_btn.bottom) * 0.5;
        assert_eq!(
            layout.hit_test_button(cad_x, cad_y),
            Some(HudButton::SendCtrlAltDel)
        );

        let mut hover = HudHoverController::new();
        assert!(!hover.is_visible());
        assert!(hover.on_pointer_move(640.0, HUD_TRIGGER_ZONE_DIP - 2.0, 1280.0, false));
        for _ in 0..20 {
            hover.step(1.0 / 60.0);
        }
        assert!(hover.opacity() > 0.9);
        hover.on_pointer_leave();
        for _ in 0..60 {
            hover.step(1.0 / 60.0);
        }
        assert!(!hover.is_visible());

        // 6. Initial window client sizing preserves 16:9 within 1280x800
        assert_eq!(compute_initial_client_size(3840, 2160), (1280, 720));

        // 7. HUD RTT == 0 formats as "--ms", non-zero as "{rtt}ms"
        let mut hud_state = HudRenderState::new("PC".to_string(), 1920, 1080, 60, false);
        assert!(hud_state.telemetry_text().starts_with("--ms · 60 FPS"));
        hud_state.rtt_ms = 14;
        assert!(hud_state.telemetry_text().starts_with("14ms · 60 FPS"));

        // 8. Half-texel UV clamping bounds for 1080p inside 1088p macroblock-aligned surface
        assert_eq!(SWAP_CHAIN_BUFFER_COUNT, 5);
        let (uv_scale, y_uv_max, c_uv_max) = compute_uv_bounds(1920, 1080, 1920, 1088);
        assert!((uv_scale[1] - 1080.0 / 1088.0).abs() < 1e-6);
        assert!((y_uv_max[1] - 1079.5 / 1088.0).abs() < 1e-6);
        assert!((c_uv_max[1] - 1079.0 / 1088.0).abs() < 1e-6);

        // 9. Cursor auto-hide & WH_KEYBOARD_LL fullscreen/mouse-lock gating
        assert_eq!(
            compute_desired_cursor(false, false, true, true, false, false, true),
            DesiredCursor::Hidden
        );
        assert_eq!(
            compute_desired_cursor(false, false, true, true, false, true, true),
            DesiredCursor::Arrow
        );
        assert_eq!(
            compute_desired_cursor(false, false, true, true, true, true, true),
            DesiredCursor::Hand
        );
        assert_eq!(
            compute_desired_cursor(false, false, true, true, false, false, false),
            DesiredCursor::Arrow
        );
        assert_eq!(
            compute_desired_cursor(false, true, true, true, false, false, true),
            DesiredCursor::Arrow
        );
        assert!(!should_install_keyboard_hook(true, false, false, false, false));
        assert!(should_install_keyboard_hook(true, false, false, true, false));
        assert!(should_install_keyboard_hook(true, false, false, false, true));

        // 10. AbsoluteMouseState: SetCapture/ReleaseCapture, black-bar filter, HUD LBUTTONUP swallow
        let mut ms = AbsoluteMouseState::new();
        assert_eq!(ms.on_button_down(MOUSE_BUTTON_LEFT, false, false), (false, false));
        assert_eq!(ms.on_button_up(MOUSE_BUTTON_LEFT), (true, false));
        assert_eq!(ms.on_button_down(MOUSE_BUTTON_LEFT, true, false), (true, true));
        assert_eq!(ms.on_button_down(MOUSE_BUTTON_RIGHT, true, false), (true, false));
        assert_eq!(ms.on_button_up(MOUSE_BUTTON_LEFT), (true, false));
        assert_eq!(ms.on_button_up(MOUSE_BUTTON_RIGHT), (true, true));
        ms.mark_hud_lbutton_down();
        assert_eq!(ms.on_button_up(MOUSE_BUTTON_LEFT), (false, false));

        // 11. Keyboard repeat filter, Ctrl+Alt+Shift+Q/M/Z chord modifier release + UP suppression, AltGr
        assert!(is_wm_key_repeat(true, 1isize << 30));
        assert!(!is_wm_key_repeat(false, 1isize << 30));
        assert!(is_altgr_synthetic_lctrl_ll(0xA2, 0x21D));
        assert!(!is_altgr_synthetic_lctrl_ll(0xA2, 0x1D));
        assert!(is_altgr_paired_rmenu(true, 1000, 0x0100, 0x12, 1isize << 24, 1000));
        assert!(!is_altgr_paired_rmenu(true, 1000, 0x0100, 0x12, 0, 1000));

        let mut chord_tracker = KeyStateTracker::new();
        let _ = chord_tracker.record_key(0xA2, false, true); // LCtrl
        let _ = chord_tracker.record_key(0xA4, false, true); // LAlt
        let _ = chord_tracker.record_key(0xA0, false, true); // LShift
        assert!(chord_tracker.is_mouse_lock_chord(0x4D, true)); // 'M'
        assert!(chord_tracker.is_mouse_lock_chord(0x5A, true)); // 'Z'
        let rel = chord_tracker.trigger_chord(0x51, true); // 'Q'
        assert_eq!(rel.len(), 3);
        assert_eq!(chord_tracker.pressed_count(), 0);
        assert!(chord_tracker.take_suppressed_key_up(0x51)); // Q_UP suppressed
        assert!(!chord_tracker.take_suppressed_key_up(0x51)); // one-shot

        // 12. FFmpeg error recovery & flags constants
        assert_eq!(AV_CODEC_FLAG_OUTPUT_CORRUPT, 1 << 3);
        assert_eq!(AV_CODEC_FLAG2_SHOW_ALL, 1 << 22);
        assert_eq!(FF_THREAD_SLICE, 2);
        assert_eq!(classify_receive_frame_rc(0), ReceiveFrameStatus::FrameReady);
        assert_eq!(
            classify_receive_frame_rc(AVERROR_EAGAIN),
            ReceiveFrameStatus::DrainComplete
        );
        assert_eq!(
            classify_receive_frame_rc(AVERROR_EOF),
            ReceiveFrameStatus::DrainComplete
        );
        assert_eq!(
            classify_receive_frame_rc(-1094995529),
            ReceiveFrameStatus::FatalNeedIdr
        );
    }

    #[test]
    fn probe_ffmpeg_abi_layout_and_mf_h264_fallback() {
        // Verify x86_64 Windows LLP64 FFmpeg 7.1 struct offsets match upstream headers exactly.
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(offset_of!(AvBufferRef, data), size_of::<usize>());
            assert_eq!(offset_of!(AvHwDeviceContext71, hwctx), 16);
            assert_eq!(offset_of!(AvD3d11VaDeviceContext, device), 0);
            assert_eq!(offset_of!(AvPacket71, data), 24);
            assert_eq!(offset_of!(AvPacket71, size), 32);
            assert_eq!(offset_of!(AvPacket71, flags), 40);
            assert_eq!(offset_of!(AvFrame71, data), 0);
            assert_eq!(offset_of!(AvFrame71, linesize), 64);
            assert_eq!(offset_of!(AvFrame71, width), 104);
            assert_eq!(offset_of!(AvFrame71, height), 108);
            assert_eq!(offset_of!(AvFrame71, nb_samples), 112);
            assert_eq!(offset_of!(AvFrame71, format), 116);
            assert_eq!(offset_of!(AvFrame71, color_range), 296);
            assert_eq!(offset_of!(AvFrame71, colorspace), 308);
            assert_eq!(offset_of!(AvFrame71, ch_layout), 408);
            assert_eq!(offset_of!(AvCodecContext71, opaque), 48);
            assert_eq!(offset_of!(AvCodecContext71, flags), 64);
            assert_eq!(offset_of!(AvCodecContext71, flags2), 68);
            assert_eq!(offset_of!(AvCodecContext71, get_format), 192);
            assert_eq!(offset_of!(AvCodecContext71, sample_rate), 344);
            assert_eq!(offset_of!(AvCodecContext71, sample_fmt), 348);
            assert_eq!(offset_of!(AvCodecContext71, ch_layout), 352);
            assert_eq!(offset_of!(AvCodecContext71, err_recognition), 528);
            assert_eq!(offset_of!(AvCodecContext71, hw_frames_ctx), 552);
            assert_eq!(offset_of!(AvCodecContext71, hw_device_ctx), 560);
            assert_eq!(offset_of!(AvCodecContext71, thread_count), 656);
            assert_eq!(offset_of!(AvCodecContext71, thread_type), 660);
        }

        // Verify built-in Media Foundation H.264 MFT initializes and enforces NeedIdr gating.
        let _ =
            probe_mf_h264_mft().expect("Media Foundation H.264 MFT fallback probe should succeed");
    }

    #[test]
    fn test_shader_rgss_clamping_and_1to1_sharpness() {
        probe_shader_clamping_and_1to1_sharpness()
            .expect("HLSL uv_scale RGSS clamping and 1:1 sharp single-tap sampling should pass");
    }

    #[test]
    fn test_d3d11_tdr_rebuild_releases_old_swapchain_before_recreating() {
        unsafe extern "system" fn test_wnd_proc(
            hwnd: windows::Win32::Foundation::HWND,
            msg: u32,
            wparam: windows::Win32::Foundation::WPARAM,
            lparam: windows::Win32::Foundation::LPARAM,
        ) -> windows::Win32::Foundation::LRESULT {
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        unsafe {
            let hmod = GetModuleHandleW(PCWSTR::null()).expect("GetModuleHandleW");
            let hinst = HINSTANCE(hmod.0);
            let cls_name = w!("LinkPulseD3d11TdrTestWnd");
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(test_wnd_proc),
                hInstance: hinst,
                lpszClassName: cls_name,
                ..Default::default()
            };
            let _ = RegisterClassExW(&wc);

            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                cls_name,
                w!("LinkPulseTdrTest"),
                WS_OVERLAPPEDWINDOW,
                0,
                0,
                256,
                256,
                None,
                None,
                Some(hinst),
                None,
            )
            .expect("CreateWindowExW for TDR test");

            let rendered = Arc::new(AtomicU64::new(0));
            let mut renderer = D3d11Renderer::new(hwnd, 256, 256, 96.0, Arc::clone(&rendered))
                .expect("initial D3d11Renderer::new should succeed");
            let hud = HudRenderState::new("tdr-test".to_string(), 1920, 1080, 60, false);
            assert_eq!(
                renderer.render_and_present(None, &hud, false),
                PresentOutcome::Presented
            );
            assert_eq!(
                rendered.load(Ordering::Acquire),
                0,
                "HUD-only present without a new video frame must not increment rendered_frames"
            );

            // Rebuilding twice on the exact same HWND MUST succeed (no DXGI_ERROR_INVALID_CALL).
            let _dev1 = renderer
                .rebuild_after_device_lost()
                .expect("first TDR rebuild on same HWND should succeed");
            assert_eq!(
                renderer.render_and_present(None, &hud, false),
                PresentOutcome::Presented
            );
            let _dev2 = renderer
                .rebuild_after_device_lost()
                .expect("second TDR rebuild on same HWND should succeed");
            assert_eq!(
                renderer.render_and_present(None, &hud, false),
                PresentOutcome::Presented
            );

            drop(renderer);
            let _ = DestroyWindow(hwnd);
        }
    }

    #[test]
    fn test_mf_h264_cross_thread_create_decode_and_drop_preserves_caller_com() {
        let (device, _ctx, _is_warp) = create_d3d11_device().expect("create D3D11 device");
        let d3d_dev = SendD3d11Device::new(device);

        // Create MF H.264 decoder on Thread A (simulating native video callback thread).
        let create_thread = thread::spawn(move || {
            let tid_a = thread::current().id();
            let res = MfH264Decoder::new(1920, 1080, &d3d_dev);
            (tid_a, res)
        });
        let (tid_a, mf_res) = create_thread.join().expect("Thread A join");
        let mut mf = match mf_res {
            Ok(m) => m,
            Err(NativePlayerError::InitFailed(msg))
                if msg.contains("0x80040154")
                    || msg.contains(&format!("{:08X}", REGDB_E_CLASSNOTREG.0 as u32)) =>
            {
                // Minimal Windows Server CI lacking CLSID_CMSH264DecoderMFT.
                return;
            }
            Err(err) => panic!("MfH264Decoder::new unexpectedly failed: {err}"),
        };

        let worker_tid = mf.worker_thread_id();
        assert_ne!(
            worker_tid, tid_a,
            "MF worker must run on its own dedicated thread"
        );

        // Decode SPS+PPS and flush on Thread B.
        let decode_thread = thread::spawn(move || {
            let tid_b = thread::current().id();
            assert_ne!(mf.worker_thread_id(), tid_b);
            let h264_params: &[u8] = &[
                0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, 0xAC, 0xD9, 0x40, 0x78, 0x02,
                0x27, 0xE5, 0xC0, 0x44, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00,
                0xF0, 0x3C, 0x60, 0xC6, 0x58, 0x00, 0x00, 0x00, 0x01, 0x68, 0xEB, 0xE3, 0xCB,
                0x22, 0xC0,
            ];
            let _ = mf.decode(h264_params, 1000).expect("MF decode on Thread B");
            mf.flush();
            (tid_b, mf)
        });
        let (tid_b, mf) = decode_thread.join().expect("Thread B join");
        assert_ne!(worker_tid, tid_b);

        // Drop on Thread C which owns an STA COM apartment (simulating Tokio/UI thread).
        // If MfH264Decoder::drop erroneously called CoUninitialize on Thread C, Thread C's STA
        // refcount would be decremented to 0 and the subsequent CoInitializeEx would return S_OK
        // instead of S_FALSE.
        let drop_thread = thread::spawn(move || unsafe {
            let tid_c = thread::current().id();
            assert_ne!(mf.worker_thread_id(), tid_c);
            let hr1 = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            assert_eq!(hr1, S_OK, "fresh Thread C STA init should return S_OK");

            drop(mf);

            let hr2 = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            assert_eq!(
                hr2, S_FALSE,
                "Thread C STA apartment must remain initialized after dropping MfH264Decoder"
            );
            CoUninitialize();
            CoUninitialize();
        });
        drop_thread.join().expect("Thread C join");
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn test_ffmpeg_opus_mono_stereo_and_multichannel_safe_extraction() {
        unsafe {
            let make_frame = |format: i32,
                              nb_samples: i32,
                              nb_channels: i32,
                              d0: *mut u8,
                              d1: *mut u8,
                              ls0: i32|
             -> AvFrame71 {
                let mut f: AvFrame71 = std::mem::zeroed();
                f.data[0] = d0;
                f.data[1] = d1;
                f.linesize[0] = ls0;
                f.nb_samples = nb_samples;
                f.format = format;
                f.ch_layout = AvChannelLayout {
                    order: AV_CHANNEL_ORDER_NATIVE,
                    nb_channels,
                    u_mask_or_map: 0,
                    opaque: ptr::null_mut(),
                };
                f
            };

            // 1. Packed FLT mono (1 ch) -> safely duplicates to stereo without OOB read.
            let mut mono_flt = [0.25f32, -0.5, 0.75];
            let f_mono_flt = make_frame(
                AV_SAMPLE_FMT_FLT,
                3,
                1,
                mono_flt.as_mut_ptr() as *mut u8,
                ptr::null_mut(),
                (mono_flt.len() * size_of::<f32>()) as i32,
            );
            let mut out = Vec::new();
            assert_eq!(
                extract_audio_frame_to_stereo_f32(&f_mono_flt, 2, &mut out),
                3
            );
            assert_eq!(out, vec![0.25, 0.25, -0.5, -0.5, 0.75, 0.75]);

            // 2. Planar FLTP mono (1 ch, data[1] == NULL!) -> safely duplicates data[0].
            let f_mono_fltp = make_frame(
                AV_SAMPLE_FMT_FLTP,
                3,
                1,
                mono_flt.as_mut_ptr() as *mut u8,
                ptr::null_mut(),
                (mono_flt.len() * size_of::<f32>()) as i32,
            );
            out.clear();
            assert_eq!(
                extract_audio_frame_to_stereo_f32(&f_mono_fltp, 2, &mut out),
                3
            );
            assert_eq!(out, vec![0.25, 0.25, -0.5, -0.5, 0.75, 0.75]);

            // 3. Packed FLT 6-channel (5.1) -> safely slices first 2 channels per frame.
            let mut surround_flt = [
                0.1f32, 0.2, 0.3, 0.4, 0.5, 0.6, // frame 0
                -0.1, -0.2, 0.9, 0.9, 0.9, 0.9, // frame 1
            ];
            let f_51_flt = make_frame(
                AV_SAMPLE_FMT_FLT,
                2,
                6,
                surround_flt.as_mut_ptr() as *mut u8,
                ptr::null_mut(),
                (surround_flt.len() * size_of::<f32>()) as i32,
            );
            out.clear();
            assert_eq!(
                extract_audio_frame_to_stereo_f32(&f_51_flt, 2, &mut out),
                2
            );
            assert_eq!(out, vec![0.1, 0.2, -0.1, -0.2]);

            // 4. Packed S16 mono + Planar S16P mono + undersized linesize guard.
            let mut mono_s16 = [16384i16, -16384i16];
            let f_mono_s16 = make_frame(
                AV_SAMPLE_FMT_S16,
                2,
                1,
                mono_s16.as_mut_ptr() as *mut u8,
                ptr::null_mut(),
                4,
            );
            out.clear();
            assert_eq!(
                extract_audio_frame_to_stereo_f32(&f_mono_s16, 2, &mut out),
                2
            );
            assert_eq!(out, vec![0.5, 0.5, -0.5, -0.5]);

            let f_mono_s16p = make_frame(
                AV_SAMPLE_FMT_S16P,
                2,
                1,
                mono_s16.as_mut_ptr() as *mut u8,
                ptr::null_mut(),
                4,
            );
            out.clear();
            assert_eq!(
                extract_audio_frame_to_stereo_f32(&f_mono_s16p, 2, &mut out),
                2
            );
            assert_eq!(out, vec![0.5, 0.5, -0.5, -0.5]);

            let f_bad_ls = make_frame(
                AV_SAMPLE_FMT_FLT,
                3,
                2,
                mono_flt.as_mut_ptr() as *mut u8,
                ptr::null_mut(),
                4, // too small for 3 * 2 * 4 = 24 bytes
            );
            out.clear();
            assert_eq!(
                extract_audio_frame_to_stereo_f32(&f_bad_ls, 2, &mut out),
                0
            );
            assert!(out.is_empty());
        }

        if std::env::var_os("LINKPULSE_FFMPEG_DIR").is_some() {
            assert!(
                is_ffmpeg_d3d11va_available(),
                "LINKPULSE_FFMPEG_DIR is set so FFmpeg 7.1 D3D11VA/libopus DLLs must load"
            );
        }

        // If real FFmpeg 7.1 DLLs are available, also decode a real mono Opus packet through a
        // mono-configured FfmpegOpusDecoder and verify 960 stereo frames (L == R) with zero crash.
        if is_ffmpeg_d3d11va_available() {
            let dec_default = OpusAudioDecoder::new().expect("OpusAudioDecoder init");
            assert!(
                matches!(dec_default.backend_label(), "libopus" | "opus"),
                "expected FFmpeg Opus backend when FFmpeg DLLs are loaded, got {}",
                dec_default.backend_label()
            );
            let mut mono_dec = FfmpegOpusDecoder::try_new_with_channels(1)
                .expect("mono FfmpegOpusDecoder init should succeed");
            let opus_20ms_mono: &[u8] = &[0xF8, 0xFF, 0xFE];
            let mut out = Vec::new();
            let frames = mono_dec
                .decode_packet_f32(opus_20ms_mono, &mut out)
                .expect("mono Opus packet should decode safely");
            assert_eq!(frames, 960);
            assert_eq!(out.len(), 960 * 2);
            for pair in out.chunks_exact(2) {
                assert_eq!(pair[0], pair[1], "mono duplication must keep L == R");
            }
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn test_ffmpeg_eagain_drains_and_resends_same_packet() {
        // Case 1: send returns AVERROR(EAGAIN) (-11) twice while output queue drains, then accepts
        // the exact same packet on attempt 3 (never dropping the IDR/video packet!).
        let mut send_calls = 0usize;
        let mut drain_calls = 0usize;
        let res = run_eagain_resend_loop(
            || {
                send_calls += 1;
                if send_calls <= 2 {
                    -11
                } else {
                    0
                }
            },
            || {
                drain_calls += 1;
                1
            },
            |e| e,
        );
        assert!(
            res.is_ok(),
            "EAGAIN retry loop must succeed after draining: {res:?}"
        );
        assert_eq!(send_calls, 3);
        assert_eq!(drain_calls, 3);

        // Case 2: decoder stuck returning EAGAIN with 0 drained frames fails immediately (no hang).
        let mut stuck_sends = 0usize;
        let res_stuck = run_eagain_resend_loop(
            || {
                stuck_sends += 1;
                -11
            },
            || 0,
            |e| e,
        );
        assert!(res_stuck.is_err());
        assert_eq!(stuck_sends, 1);

        // Case 3: decoder endlessly returns EAGAIN even while draining hits the bounded retry cap.
        let mut cap_sends = 0usize;
        let res_cap = run_eagain_resend_loop(
            || {
                cap_sends += 1;
                -11
            },
            || 1,
            |e| e,
        );
        assert!(res_cap.is_err());
        assert_eq!(cap_sends, 9);
    }

    #[test]
    fn test_hook_key_filter_alt_tab_chords_and_hud_mouse_lock_button() {
        let filter = HookKeyFilter::new();

        // 1. Alt+Tab into window: LAlt (0xA4) was already held before focus.
        filter.reset_with_preexisting(&[0xA4]);
        // Auto-repeat KEY_DOWN while still holding Alt must pass through (not consumed).
        assert_eq!(filter.evaluate(0xA4, true), HookKeyDecision::PassThrough);
        // Releasing Alt must pass through so local OS never gets stuck Alt!
        assert_eq!(filter.evaluate(0xA4, false), HookKeyDecision::PassThrough);

        // 2. Orphan KEY_UP without matching consumed KEY_DOWN must pass through.
        assert_eq!(filter.evaluate(0xA2, false), HookKeyDecision::PassThrough);
        assert_eq!(filter.evaluate(0x41, false), HookKeyDecision::PassThrough);

        // 3. Normal key pressed & released while focused is forwarded and consumed.
        assert_eq!(
            filter.evaluate(0x41, true),
            HookKeyDecision::ForwardAndConsume
        );
        assert_eq!(
            filter.evaluate(0x41, false),
            HookKeyDecision::ForwardAndConsume
        );

        // 4. Modifier pressed while focused: DOWN consumed, UP forwarded AND passed through so
        // local modifier state can never stick.
        assert_eq!(
            filter.evaluate(0xA4, true),
            HookKeyDecision::ForwardAndConsume
        );
        assert_eq!(
            filter.evaluate(0xA4, false),
            HookKeyDecision::ForwardAndPassThrough
        );

        // 5. Win key pressed while focused: both DOWN and UP consumed so Start menu won't open.
        assert_eq!(
            filter.evaluate(0x5B, true),
            HookKeyDecision::ForwardAndConsume
        );
        assert_eq!(
            filter.evaluate(0x5B, false),
            HookKeyDecision::ForwardAndConsume
        );

        // 6. Ctrl+Alt+Shift+M and Ctrl+Alt+Shift+Z trigger mouse-lock chord; releasing modifiers flushes all 3.
        let mut tracker = KeyStateTracker::new();
        let _ = tracker.record_key(0xA2, false, true); // LCtrl
        let _ = tracker.record_key(0xA4, false, true); // LAlt
        let _ = tracker.record_key(0xA0, false, true); // LShift
        assert!(tracker.is_mouse_lock_chord(0x4D, true)); // 'M'
        assert!(tracker.is_mouse_lock_chord(0x5A, true)); // 'Z'
        assert!(tracker.is_escape_chord(0x51, true)); // 'Q'
        let ups = tracker.release_all_pressed();
        assert_eq!(ups.len(), 3);
        assert!(ups
            .iter()
            .all(|e| matches!(e, PlayerInputEvent::Key { pressed: false, .. })));

        // 7. HUD layout includes MouseLockToggle button and hit-tests accurately.
        let layout = HudLayout::compute(1280.0, false);
        let mx = (layout.mouse_lock_btn.left + layout.mouse_lock_btn.right) * 0.5;
        let my = (layout.mouse_lock_btn.top + layout.mouse_lock_btn.bottom) * 0.5;
        assert_eq!(
            layout.hit_test_button(mx, my),
            Some(HudButton::MouseLockToggle)
        );
    }

    #[test]
    fn test_wasapi_wakeup_slot_concurrent_signal_and_close_is_race_free() {
        let slot = Arc::new(WakeupEventSlot::new());
        let stop = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::new();
        for _ in 0..4 {
            let s = Arc::clone(&slot);
            let done = Arc::clone(&stop);
            workers.push(thread::spawn(move || {
                while !done.load(Ordering::Acquire) {
                    s.signal();
                }
            }));
        }

        for _ in 0..400 {
            let ev = unsafe { CreateEventW(None, false, false, PCWSTR::null()) }
                .expect("CreateEventW");
            slot.set_active(ev);
            thread::yield_now();
            slot.clear_and_close();
        }

        stop.store(true, Ordering::Release);
        for w in workers {
            w.join().expect("signal worker join");
        }
        slot.clear_and_close();
    }

    #[test]
    fn test_window_dpi_sizing_fullscreen_dpi_change_and_safe_close_lifecycle() {
        let work_4k = RECT {
            left: 0,
            top: 0,
            right: 3840,
            bottom: 2100,
        };
        let (x96, y96, w96, h96) = compute_initial_window_rect(work_4k, 3840, 2160, 96);
        let (x192, y192, w192, h192) = compute_initial_window_rect(work_4k, 3840, 2160, 192);
        // 200% DPI titlebar/borders are taller than 100% DPI so outer height must grow cleanly.
        assert!(
            h192 > h96,
            "expected 192 DPI outer height ({h192}) > 96 DPI ({h96})"
        );
        assert!(w192 >= w96);
        assert!(x96 >= work_4k.left && y96 >= work_4k.top);
        assert!(x192 >= work_4k.left && y192 >= work_4k.top);
        assert!(x192 + w192 <= work_4k.right && y192 + h192 <= work_4k.bottom);

        // WM_DPICHANGED decision: windowed uses suggested rect; fullscreen ignores suggested rect.
        let suggested = RECT {
            left: 100,
            top: 100,
            right: 1700,
            bottom: 1000,
        };
        let mon = RECT {
            left: 0,
            top: 0,
            right: 3840,
            bottom: 2160,
        };
        assert_eq!(
            decide_dpi_change_rect(false, Some(suggested), Some(mon), Some(mon)),
            Some(suggested)
        );
        assert_eq!(
            decide_dpi_change_rect(true, Some(suggested), Some(mon), Some(mon)),
            None
        );
        assert_eq!(
            decide_dpi_change_rect(true, Some(suggested), Some(mon), Some(suggested)),
            Some(mon)
        );

        // End-to-end Win32 UI thread open + WM_APP_CLOSE teardown verifying WindowAction::DestroyWindow
        // and WM_NCDESTROY cleanup execute without aliasing or UAF.
        let cfg = NativePlayerConfig {
            session_id: uuid::Uuid::new_v4(),
            device_name: "wndproc-lifecycle-test".to_string(),
            width: 1280,
            height: 720,
            fps: 60,
            codec: NativeVideoCodec::H264,
            view_only: true,
            virtual_display: false,
            on_input: Arc::new(|_| {}),
            on_control: Arc::new(|_| {}),
        };
        let shared = Arc::new(SharedWindowState::new(cfg));
        let (hwnd_raw, _dev, ui_thread) =
            spawn_win32_ui_thread(Arc::clone(&shared)).expect("spawn_win32_ui_thread");
        assert_ne!(hwnd_raw, 0);
        let _ = hwnd_raw as *mut c_void;
        post_ui_message(hwnd_raw, WM_APP_CLOSE);
        ui_thread
            .join()
            .expect("Win32 UI thread should exit cleanly on WM_APP_CLOSE");
        assert!(shared.closed.load(Ordering::Acquire));
    }
}
