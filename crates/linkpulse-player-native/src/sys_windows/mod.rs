//! Pure Native Windows GPU Streaming Player Engine (Win32 + Direct3D 11 + D3D11VA/MF +
//! Direct2D 1.1 HUD + Raw Input / `WH_KEYBOARD_LL` + WASAPI Shared Event-Driven Opus).
//!
//! Submodules:
//! - `window`: Dedicated Win32 UI thread, Per-Monitor DPI V2, Borderless Fullscreen, dark title bar.
//! - `d3d11`: Zero-copy NV12/P010 `Texture2DArray` rendering with cached planar SRVs, 5-buffer
//!   Flip-Discard SwapChain (`ALLOW_TEARING`, no UI-blocking latency wait), half-texel shader UV
//!   clamp, VRAM `CopySubresourceRegion` fallback, and GPU TDR recovery.
//! - `decoder_d3d11va`: Dynamic FFmpeg 7.1 (`avcodec-61.dll` + `avutil-59.dll`) D3D11VA zero-copy
//!   primary path (H.264 / HEVC 8-bit & 10-bit / AV1) + built-in Media Foundation H.264 MFT fallback.
//! - `input_raw`: Absolute letterbox/DPI cursor mapping, locked Raw Input mouse, wait-free
//!   `WH_KEYBOARD_LL` ring buffer, 256-bit stuck-key release, `Ctrl+Alt+Shift+Q` escape chord.
//! - `audio_wasapi`: Pure-Rust RFC 6716 Opus (`mousiki`), 15–25ms jitter ring buffer (>40ms drop),
//!   Opus PLC, WASAPI `IAudioClient3` / `IAudioClient` 10ms fallback, `IMMNotificationClient` hot-swap.
//! - `hud_d2d`: Direct2D 1.1 + DirectWrite space-gray `#1C1C1E` capsule drawn on the same SwapChain.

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
        let audio = WasapiAudioPlayer::new(true)?;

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
            // Coalesce WM_APP_PRESENT so high-FPS decoding never floods the Win32 UI queue.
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
    use std::mem::{offset_of, size_of};

    use super::audio_wasapi::{
        probe_opus_decoder, LinearStereoResampler, OpusAudioDecoder, PcmRingBuffer,
        MAX_BUFFER_FRAMES, TARGET_BUFFER_FRAMES,
    };
    use super::d3d11::{compute_uv_bounds, probe_d3d11_pipeline, SWAP_CHAIN_BUFFER_COUNT};
    use super::decoder_d3d11va::{
        classify_receive_frame_rc, probe_mf_h264_mft, AvBufferRef, AvCodecContext71,
        AvD3d11VaDeviceContext, AvFrame71, AvHwDeviceContext71, AvPacket71, ReceiveFrameStatus,
        AVERROR_EAGAIN, AVERROR_EOF, AV_CODEC_FLAG2_SHOW_ALL, AV_CODEC_FLAG_OUTPUT_CORRUPT,
        FF_THREAD_SLICE,
    };
    use super::hud_d2d::{
        probe_d2d_hud_resources, HudButton, HudHoverController, HudLayout, HudRenderState,
        HUD_TRIGGER_ZONE_DIP,
    };
    use super::input_raw::{
        is_altgr_paired_rmenu, is_altgr_synthetic_lctrl_ll, is_wm_key_repeat, normalize_win32_vk,
        KeyStateTracker, LockFreeKeyRing, RawHookKeyEvent, Win32InputManager,
    };
    use super::window::{
        compute_desired_cursor, compute_initial_client_size, should_install_keyboard_hook,
        AbsoluteMouseState, DesiredCursor,
    };
    use crate::{
        PlayerInputEvent, KEY_MODIFIER_ALT, KEY_MODIFIER_CTRL, KEY_MODIFIER_EXTENDED,
        KEY_MODIFIER_SHIFT, MOUSE_BUTTON_LEFT, MOUSE_BUTTON_RIGHT,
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

        // 11. Keyboard repeat filter, Ctrl+Alt+Shift+Q/M chord modifier release + UP suppression, AltGr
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
        assert_eq!(offset_of!(AvBufferRef, data), size_of::<usize>());
        assert_eq!(offset_of!(AvHwDeviceContext71, hwctx), 16);
        assert_eq!(offset_of!(AvD3d11VaDeviceContext, device), 0);
        assert_eq!(offset_of!(AvPacket71, data), 24);
        assert_eq!(offset_of!(AvPacket71, size), 32);
        assert_eq!(offset_of!(AvFrame71, data), 0);
        assert_eq!(offset_of!(AvFrame71, linesize), 64);
        assert_eq!(offset_of!(AvFrame71, width), 104);
        assert_eq!(offset_of!(AvFrame71, format), 116);
        // Verify AvCodecContext71 hw_device_ctx immediately follows hw_frames_ctx.
        assert_eq!(
            offset_of!(AvCodecContext71, hw_device_ctx)
                - offset_of!(AvCodecContext71, hw_frames_ctx),
            size_of::<usize>()
        );

        // Verify built-in Media Foundation H.264 MFT initializes and enforces NeedIdr gating.
        let _ =
            probe_mf_h264_mft().expect("Media Foundation H.264 MFT fallback probe should succeed");
    }
}
