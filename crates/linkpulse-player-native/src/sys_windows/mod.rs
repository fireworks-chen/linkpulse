//! Pure Native Windows GPU Streaming Player Engine (Win32 + Direct3D 11 + D3D11VA/MF +
//! Direct2D 1.1 HUD + Raw Input / `WH_KEYBOARD_LL` + WASAPI Shared Event-Driven Opus).
//!
//! Submodules:
//! - `window`: Dedicated Win32 UI thread with input-prioritized message loop, `RefCell` +
//!   deferred `PostActions` WndProc safety, Per-Monitor DPI V2, Borderless Fullscreen DPI lock,
//!   Windows 11 dark chrome & embedded icon, auto-hide remote canvas cursor, 125 Hz coalescing,
//!   and `DragAcceptFiles` / `WM_DROPFILES` native local file-drop event source (upgradeable to
//!   OLE `IDropTarget`).
//! - `d3d11`: Zero-copy NV12/P010 `Texture2DArray` rendering with cached planar SRVs, 5-buffer
//!   Flip-Discard SwapChain (`ALLOW_TEARING`, no UI-blocking latency wait), clockwise winding +
//!   `D3D11_CULL_NONE`, half-texel shader UV clamp + 1:1 sharp / downscale RGSS, VRAM
//!   `CopySubresourceRegion` fallback, once-only real `FirstFramePresented` emission, and clean
//!   GPU TDR rebuild.
//! - `decoder_d3d11va`: Dynamic FFmpeg 7.1 (`avcodec-61.dll` + `avutil-59.dll`) D3D11VA zero-copy
//!   primary path (H.264 / HEVC 8-bit & 10-bit / AV1) with strict `NV12`/`P010` + safe software
//!   pixel format whitelist, `AVERROR(EAGAIN)` drain-and-resend and IDR recovery +
//!   dedicated-COM-thread Media Foundation H.264 MFT fallback + `libopus` decoder.
//! - `input_raw`: Absolute letterbox/DPI cursor mapping, locked Raw Input mouse, wait-free
//!   `WH_KEYBOARD_LL` ring buffer + `HookKeyFilter` (`Alt+Tab` anti-stick), AltGr & repeat
//!   filtering, 256-bit stuck-key release, unified `Ctrl+Alt+Shift+Q` escape/disconnect &
//!   `Ctrl+Alt+Shift+M/Z` mouse-lock chords.
//! - `audio_wasapi`: Reference FFmpeg `libopus` / pure-Rust `mousiki` Opus decoder, crossfaded
//!   jitter ring buffer, in-band Opus PLC, zero-drop fractional-phase `LinearStereoResampler`,
//!   `THREAD_PRIORITY_TIME_CRITICAL`, WASAPI `IAudioClient3` / 10ms OS-SRC fallback, and
//!   `WakeupEventSlot` mutex-guarded `IMMNotificationClient` device hot-swap.
//! - `hud_d2d`: Direct2D 1.1 + DirectWrite 40 DIP UU/macOS-aligned `#ECEEF2` fused top bar with
//!   integrated Windows caption controls (`—`/`☐`/`✕`), in-window Security/Stats popovers,
//!   fullscreen draggable edge-snapping `44×44` FloatingBall, native Win32 cascading `控制中心`
//!   popup menu (including `工具` launchers), and optional click-through `StatisticsBall` overlay
//!   drawn on the same SwapChain without breaking DirectFlip.

pub mod audio_wasapi;
pub mod d3d11;
pub mod decoder_d3d11va;
pub mod hud_d2d;
pub mod input_raw;
pub mod pacer;
pub mod window;

use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Instant;

pub use audio_wasapi::probe_opus_decoder;
pub use d3d11::probe_d3d11_pipeline;
pub use decoder_d3d11va::{
    is_ffmpeg_d3d11va_available, local_video_decoder_capabilities, probe_mf_h264_mft,
};
pub use hud_d2d::probe_d2d_hud_resources;
pub use window::{primary_display_refresh_hz, primary_display_resolution};

use crate::sys_windows::audio_wasapi::WasapiAudioPlayer;
use crate::sys_windows::decoder_d3d11va::VideoDecoder;
use crate::sys_windows::window::{
    post_ui_message, spawn_win32_ui_thread, SharedWindowState, WM_APP_CLOSE, WM_APP_SYNC_STATE,
    WM_APP_TELEMETRY,
};
use crate::{
    NativePlayerConfig, NativePlayerError, NativeStreamState, NativeVideoCodec,
    StreamTelemetryMetrics, VideoFrameTimingMeta,
};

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
        self.submit_video_padded_annex_b(
            codec,
            is_idr,
            data,
            None,
            VideoFrameTimingMeta {
                pts_us,
                ..Default::default()
            },
        )
    }

    pub(crate) fn submit_video_padded_annex_b(
        &self,
        codec: NativeVideoCodec,
        is_idr: bool,
        data: &[u8],
        padded_ptr: Option<*const u8>,
        timing: VideoFrameTimingMeta,
    ) -> Result<(), NativePlayerError> {
        if self.shared.closed.load(Ordering::Acquire) {
            return Err(NativePlayerError::Closed);
        }

        let decode_start = Instant::now();
        let decoded = {
            let mut dec = self.decoder.lock().unwrap_or_else(|e| e.into_inner());

            // Check if RenderPacerThread rebuilt D3D11 after DXGI_ERROR_DEVICE_REMOVED/RESET.
            let device_gen = self.shared.device_generation.load(Ordering::Acquire);
            if let Ok(dev_guard) = self.shared.active_device.lock() {
                if let Some(ref active_dev) = *dev_guard {
                    if dec.sync_device(active_dev.clone(), device_gen) {
                        return Err(NativePlayerError::NeedIdr);
                    }
                }
            }

            dec.submit_padded_access_unit(
                codec,
                is_idr,
                data,
                padded_ptr,
                timing.pts_us,
                timing.host_processing_latency_100us,
                timing.trusted_depacketizer,
            )?
        };
        let decode_us = decode_start.elapsed().as_micros().min(u32::MAX as u128) as u32;

        if let Some(frame) = decoded {
            self.shared
                .render_mailbox
                .timings
                .record_decode_us(decode_us);
            self.shared.video_width.store(frame.width, Ordering::Release);
            self.shared
                .video_height
                .store(frame.height, Ordering::Release);
            // Push directly into RenderPacerThread's bounded FramePacerQueue (never blocks UI!).
            self.shared.render_mailbox.push_decoded_frame(frame);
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

    pub(crate) fn update_telemetry_extended(&self, metrics: StreamTelemetryMetrics) {
        if self.shared.closed.load(Ordering::Acquire) {
            return;
        }
        self.shared
            .render_mailbox
            .timings
            .rx_bitrate_kbps
            .store(metrics.rx_bitrate_kbps, Ordering::Relaxed);
        self.update_telemetry(metrics.rtt_ms, metrics.fps, metrics.width, metrics.height);
    }

    pub(crate) fn pipeline_timing_snapshot(&self) -> Option<StreamTelemetryMetrics> {
        let rtt = self.shared.rtt_ms.load(Ordering::Acquire);
        let fps = self.shared.fps.load(Ordering::Acquire);
        let w = self.shared.video_width.load(Ordering::Acquire);
        let h = self.shared.video_height.load(Ordering::Acquire);
        Some(self.shared.render_mailbox.timings.snapshot(rtt, fps, w, h))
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

    pub(crate) fn sync_stream_state(&self, state: NativeStreamState) {
        if self.shared.closed.load(Ordering::Acquire) {
            return;
        }
        self.shared
            .virtual_display
            .store(state.virtual_display, Ordering::Release);
        if state.width > 0 && state.height > 0 {
            self.shared.video_width.store(state.width, Ordering::Release);
            self.shared
                .video_height
                .store(state.height, Ordering::Release);
        }
        if let Ok(mut slot) = self.shared.stream_state.lock() {
            *slot = Some(state);
        }
        post_ui_message(self.hwnd_raw.load(Ordering::Acquire), WM_APP_SYNC_STATE);
    }

    pub(crate) fn rendered_frame_count(&self) -> Option<u64> {
        Some(self.shared.rendered_frames.load(Ordering::Acquire))
    }

    pub(crate) fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
        self.shared.render_mailbox.signal_shutdown();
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
        self.shared.shutdown_input();
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::c_void;
    #[cfg(target_pointer_width = "64")]
    use std::mem::{offset_of, size_of};
    use std::path::PathBuf;
    use std::ptr;
    use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    use windows::core::{w, PCWSTR};
    use windows::Win32::Foundation::{
        HINSTANCE, HWND, POINT, RECT, REGDB_E_CLASSNOTREG, S_FALSE, S_OK,
    };
    use windows::Win32::Graphics::Direct3D11::{
        ID3D11Texture2D, D3D11_BIND_SHADER_RESOURCE, D3D11_TEXTURE2D_DESC, D3D11_USAGE_DEFAULT,
    };
    use windows::Win32::Graphics::Dxgi::Common::{
        DXGI_FORMAT_420_OPAQUE, DXGI_FORMAT_AYUV, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_NV12,
        DXGI_FORMAT_P010, DXGI_FORMAT_P016, DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_FORMAT_R8_UNORM,
        DXGI_FORMAT_UNKNOWN, DXGI_FORMAT_Y410, DXGI_FORMAT_YUY2, DXGI_SAMPLE_DESC,
    };
    use windows::Win32::Graphics::Gdi::{
        ClientToScreen, GetMonitorInfoW, MonitorFromWindow, MONITORINFO, MONITOR_DEFAULTTONEAREST,
    };
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Threading::CreateEventW;
    use windows::Win32::UI::Shell::HDROP;
    use windows::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, GetClientRect, GetWindowLongW,
        GetWindowRect, IsZoomed, RegisterClassExW, ShowWindow, GWL_EXSTYLE, GWL_STYLE, HTBOTTOM,
        HTCAPTION, HTCLIENT, HTLEFT, HTRIGHT, HTTOP, HTTOPLEFT, HTTOPRIGHT, SW_MAXIMIZE,
        SW_RESTORE, WINDOW_EX_STYLE, WNDCLASSEXW, WS_CAPTION, WS_EX_ACCEPTFILES, WS_MAXIMIZEBOX,
        WS_MINIMIZEBOX, WS_OVERLAPPEDWINDOW, WS_THICKFRAME,
    };

    use super::audio_wasapi::{
        probe_opus_decoder, LinearStereoResampler, OpusAudioDecoder, PcmRingBuffer,
        WakeupEventSlot, MAX_BUFFER_FRAMES, TARGET_BUFFER_FRAMES,
    };
    use super::d3d11::{
        compute_uv_bounds, create_d3d11_device, probe_d3d11_pipeline,
        probe_shader_clamping_and_1to1_sharpness, ColorMatrix, ColorRange, D3d11Renderer,
        DecodedFrameSource, DecodedVideoFrame, FramePixelFormat, PresentOutcome, SendD3d11Device,
        SendD3d11Texture, SWAP_CHAIN_BUFFER_COUNT,
    };
    #[cfg(target_pointer_width = "64")]
    use super::decoder_d3d11va::{
        extract_audio_frame_to_stereo_f32, is_ffmpeg_d3d11va_available, run_eagain_resend_loop,
        AvBufferRef, AvChannelLayout, AvCodecContext71, AvD3d11VaDeviceContext, AvFrame71,
        AvHwDeviceContext71, AvPacket71, FfmpegOpusDecoder, AV_CHANNEL_ORDER_NATIVE,
        AV_SAMPLE_FMT_FLT, AV_SAMPLE_FMT_FLTP, AV_SAMPLE_FMT_S16, AV_SAMPLE_FMT_S16P,
    };
    use super::decoder_d3d11va::{
        classify_receive_frame_rc, probe_mf_h264_mft, validate_dxgi_video_format,
        validate_ffmpeg_pixel_format, ClassifiedFfmpegPixelFormat, FfmpegPixelFormatIds,
        MfH264Decoder, ReceiveFrameStatus, SupportedSwPixelFormat, AVERROR_EAGAIN, AVERROR_EOF,
        AV_CODEC_FLAG2_SHOW_ALL, AV_CODEC_FLAG_OUTPUT_CORRUPT, FF_THREAD_SLICE,
    };
    use super::hud_d2d::{
        compute_top_bar_offset_px, escape_shortcut_badge, format_elapsed_duration,
        format_resolution_badge, mouse_lock_shortcut_badge, probe_d2d_hud_resources,
        FloatingBallEdge, FloatingBallLayout, HudButton, HudHoverController, HudLayout,
        HudPopoverKind, HudRenderState, PopoverLayout, StatsOverlayLayout,
        FLOATING_BALL_SIZE_DIP, HUD_TRIGGER_ZONE_DIP, STATS_OVERLAY_MARGIN_DIP,
        UU_TOP_BAR_HEIGHT_DIP,
    };
    use super::input_raw::{
        is_altgr_paired_rmenu, is_altgr_synthetic_lctrl_ll, is_wm_key_repeat, normalize_win32_vk,
        HookKeyDecision, HookKeyFilter, KeyStateTracker, LockFreeKeyRing, RawHookKeyEvent,
        Win32InputManager, ESCAPE_SHORTCUT, MOUSE_LOCK_SHORTCUT,
    };
    use super::window::{
        build_control_center_menu_items, classify_frameless_nchittest, compute_desired_cursor,
        compute_frameless_nccalcsize_top, compute_initial_client_size, compute_initial_window_rect,
        decide_dpi_change_rect, decide_escape_chord_outcome, extract_paths_with_query,
        parse_hdrop_double_nul_utf16_list, parse_utf16_drop_path, post_ui_message,
        probe_control_center_popup_menu, query_hdrop_paths, should_install_keyboard_hook,
        spawn_win32_ui_thread, AbsoluteMouseState, ControlCenterCommand, ControlCenterMenuItem,
        ControlCenterMenuSnapshot, DesiredCursor, EscapeChordOutcome, FileDropBackend,
        SharedWindowState, MENU_CMD_BITRATE_MBPS_BASE, MENU_CMD_CODEC_BASE, MENU_CMD_COLOR_BASE,
        MENU_CMD_CYCLE_QUALITY, MENU_CMD_DISCONNECT, MENU_CMD_DISPLAY_INFO, MENU_CMD_FPS_BASE,
        MENU_CMD_OPEN_FILE_TRANSFER, MENU_CMD_OPEN_PORT_FORWARDING, MENU_CMD_OPEN_TERMINAL,
        MENU_CMD_PRIVACY_BASE, MENU_CMD_QUALITY_BASE, MENU_CMD_RES_CUSTOM_BASE,
        MENU_CMD_RES_FOLLOW_CONTROLLER, MENU_CMD_RES_FOLLOW_HOST, MENU_CMD_SEND_CTRL_ALT_DEL,
        MENU_CMD_TOGGLE_AUDIO, MENU_CMD_TOGGLE_AUTO_LOCK, MENU_CMD_TOGGLE_FULLSCREEN,
        MENU_CMD_TOGGLE_HIDE_FLOATING_BALL, MENU_CMD_TOGGLE_HOST_MUTED, MENU_CMD_TOGGLE_MOUSE_LOCK,
        MENU_CMD_TOGGLE_SHOW_STATS, MENU_CMD_TOGGLE_VIEW_ONLY, MENU_CMD_TOGGLE_VIRTUAL_DISPLAY,
        WM_APP_CLOSE,
    };
    use crate::{
        CodecPreference, ColorMode, NativePlayerConfig, NativePlayerError, NativeVideoCodec,
        PlayerControlEvent, PlayerInputEvent, PrivacyScreenMode, ResolutionMode,
        StreamQualityMode, KEY_MODIFIER_ALT, KEY_MODIFIER_CTRL, KEY_MODIFIER_EXTENDED,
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

        // 5. Direct2D 40 DIP UU/macOS-aligned fused top bar layout, hit-testing, and hover animation
        let layout = HudLayout::compute(1280.0, false);
        let cx = (layout.win_close_btn.left + layout.win_close_btn.right) * 0.5;
        let cy = (layout.win_close_btn.top + layout.win_close_btn.bottom) * 0.5;
        assert_eq!(layout.hit_test_button(cx, cy), Some(HudButton::WindowClose));

        let cc_x = (layout.control_center_btn.left + layout.control_center_btn.right) * 0.5;
        let cc_y = (layout.control_center_btn.top + layout.control_center_btn.bottom) * 0.5;
        assert_eq!(
            layout.hit_test_button(cc_x, cc_y),
            Some(HudButton::ControlCenter)
        );

        let audio_x = (layout.audio_btn.left + layout.audio_btn.right) * 0.5;
        let audio_y = (layout.audio_btn.top + layout.audio_btn.bottom) * 0.5;
        assert_eq!(
            layout.hit_test_button(audio_x, audio_y),
            Some(HudButton::AudioToggle)
        );

        let max_x = (layout.win_maximize_btn.left + layout.win_maximize_btn.right) * 0.5;
        let max_y = (layout.win_maximize_btn.top + layout.win_maximize_btn.bottom) * 0.5;
        assert_eq!(
            layout.hit_test_button(max_x, max_y),
            Some(HudButton::WindowMaximize)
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
        assert_eq!(SWAP_CHAIN_BUFFER_COUNT, 3);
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

        // 7. HUD layout omits mouse-lock pill when unlocked and hit-tests MouseLockToggle when locked.
        let unlocked_layout = HudLayout::compute(1280.0, false);
        assert!(unlocked_layout.mouse_lock_btn.is_empty());
        let locked_layout = HudLayout::compute(1280.0, true);
        let mx = (locked_layout.mouse_lock_btn.left + locked_layout.mouse_lock_btn.right) * 0.5;
        let my = (locked_layout.mouse_lock_btn.top + locked_layout.mouse_lock_btn.bottom) * 0.5;
        assert_eq!(
            locked_layout.hit_test_button(mx, my),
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
            on_file_drop: None,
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

    #[test]
    fn test_decoder_pixel_format_strict_whitelist_rejects_unsupported_formats() {
        // 1. Hardware DXGI whitelist: ONLY NV12 and P010 are allowed.
        assert_eq!(
            validate_dxgi_video_format(DXGI_FORMAT_NV12).expect("NV12 must be accepted"),
            FramePixelFormat::Nv12
        );
        assert_eq!(
            validate_dxgi_video_format(DXGI_FORMAT_P010).expect("P010 must be accepted"),
            FramePixelFormat::P010
        );

        let illegal_dxgi_formats = [
            DXGI_FORMAT_UNKNOWN,
            DXGI_FORMAT_420_OPAQUE,
            DXGI_FORMAT_AYUV,
            DXGI_FORMAT_Y410,
            DXGI_FORMAT_YUY2,
            DXGI_FORMAT_P016,
            DXGI_FORMAT_B8G8R8A8_UNORM,
            DXGI_FORMAT_R8G8B8A8_UNORM,
            DXGI_FORMAT_R8_UNORM,
        ];
        for fmt in illegal_dxgi_formats {
            let err = validate_dxgi_video_format(fmt)
                .expect_err("non-NV12/P010 DXGI_FORMAT must NEVER be silently cast to NV12");
            assert!(
                matches!(err, NativePlayerError::VideoDecodeFailed(_)),
                "expected VideoDecodeFailed for DXGI_FORMAT({}), got {err:?}",
                fmt.0
            );
        }

        // 2. Real D3D11 texture GetDesc validation against the whitelist.
        let (device, _ctx, _is_warp) = create_d3d11_device().expect("create D3D11 device");
        let bgra_desc = D3D11_TEXTURE2D_DESC {
            Width: 64,
            Height: 64,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DEFAULT,
            BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        unsafe {
            let mut bgra_tex: Option<ID3D11Texture2D> = None;
            device
                .CreateTexture2D(&bgra_desc, None, Some(&mut bgra_tex))
                .expect("CreateTexture2D(BGRA8)");
            let mut queried = D3D11_TEXTURE2D_DESC::default();
            bgra_tex.unwrap().GetDesc(&mut queried);
            assert!(matches!(
                validate_dxgi_video_format(queried.Format),
                Err(NativePlayerError::VideoDecodeFailed(_))
            ));

            let nv12_desc = D3D11_TEXTURE2D_DESC {
                Format: DXGI_FORMAT_NV12,
                ..bgra_desc
            };
            let mut nv12_tex: Option<ID3D11Texture2D> = None;
            if device
                .CreateTexture2D(&nv12_desc, None, Some(&mut nv12_tex))
                .is_ok()
            {
                let mut queried_nv12 = D3D11_TEXTURE2D_DESC::default();
                nv12_tex.unwrap().GetDesc(&mut queried_nv12);
                assert_eq!(
                    validate_dxgi_video_format(queried_nv12.Format).unwrap(),
                    FramePixelFormat::Nv12
                );
            }
        }

        // 3. FFmpeg pixel format ID whitelist: accepts D3D11 + safe software formats only.
        let ids = FfmpegPixelFormatIds {
            d3d11: 171,
            nv12: 23,
            p010le: 161,
            yuv420p: 0,
            yuv420p10le: 62,
        };
        assert_eq!(
            validate_ffmpeg_pixel_format(171, ids).unwrap(),
            ClassifiedFfmpegPixelFormat::D3d11Hardware
        );
        assert_eq!(
            validate_ffmpeg_pixel_format(23, ids).unwrap(),
            ClassifiedFfmpegPixelFormat::Software(SupportedSwPixelFormat::Nv12)
        );
        assert_eq!(
            validate_ffmpeg_pixel_format(161, ids).unwrap(),
            ClassifiedFfmpegPixelFormat::Software(SupportedSwPixelFormat::P010Le)
        );
        assert_eq!(
            validate_ffmpeg_pixel_format(0, ids).unwrap(),
            ClassifiedFfmpegPixelFormat::Software(SupportedSwPixelFormat::Yuv420p)
        );
        assert_eq!(
            validate_ffmpeg_pixel_format(62, ids).unwrap(),
            ClassifiedFfmpegPixelFormat::Software(SupportedSwPixelFormat::Yuv420p10Le)
        );

        // Unsupported formats (e.g. negative, yuv444p=5, rgb24=2, yuv422p=4, bgra=28) MUST fail.
        for bad_pix_fmt in [-1, -42, 2, 4, 5, 28, 999] {
            let err = validate_ffmpeg_pixel_format(bad_pix_fmt, ids)
                .expect_err("unsupported FFmpeg pixel format must be rejected");
            assert!(
                matches!(err, NativePlayerError::VideoDecodeFailed(_)),
                "expected VideoDecodeFailed for pix_fmt {bad_pix_fmt}, got {err:?}"
            );
        }

        // Unresolved (-1) entries in whitelist MUST never match pix_fmt == -1.
        let partial_ids = FfmpegPixelFormatIds {
            d3d11: -1,
            nv12: 23,
            p010le: -1,
            yuv420p: -1,
            yuv420p10le: -1,
        };
        assert!(matches!(
            validate_ffmpeg_pixel_format(-1, partial_ids),
            Err(NativePlayerError::VideoDecodeFailed(_))
        ));
    }

    #[test]
    fn test_hud_and_keyboard_shortcut_labels_match_bindings() {
        // 1. Canonical shortcut labels MUST match their bound (modifiers, vks) verbatim.
        assert_eq!(
            ESCAPE_SHORTCUT.label,
            ESCAPE_SHORTCUT.format_from_bindings(),
            "ESCAPE_SHORTCUT display text drifted from bound keys"
        );
        assert_eq!(ESCAPE_SHORTCUT.label, "Ctrl+Alt+Shift+Q");

        assert_eq!(
            MOUSE_LOCK_SHORTCUT.label,
            MOUSE_LOCK_SHORTCUT.format_from_bindings(),
            "MOUSE_LOCK_SHORTCUT display text drifted from bound keys"
        );
        assert_eq!(MOUSE_LOCK_SHORTCUT.label, "Ctrl+Alt+Shift+M/Z");

        // 2. Escape and mouse-lock keybindings MUST remain completely disjoint.
        for &vk in ESCAPE_SHORTCUT.vks {
            assert!(
                !MOUSE_LOCK_SHORTCUT.vks.contains(&vk),
                "VK 0x{vk:02X} must not be bound to both escape and mouse lock"
            );
        }

        // 3. KeyStateTracker must match every bound VK exclusively to its intended action.
        let mut tracker = KeyStateTracker::new();
        let _ = tracker.record_key(0xA2, false, true); // LCtrl
        let _ = tracker.record_key(0xA4, false, true); // LAlt
        let _ = tracker.record_key(0xA0, false, true); // LShift

        for &vk in ESCAPE_SHORTCUT.vks {
            assert!(tracker.is_escape_chord(vk, true));
            assert!(!tracker.is_escape_chord(vk, false));
            assert!(!tracker.is_mouse_lock_chord(vk, true));
        }
        for &vk in MOUSE_LOCK_SHORTCUT.vks {
            assert!(tracker.is_mouse_lock_chord(vk, true));
            assert!(!tracker.is_mouse_lock_chord(vk, false));
            assert!(!tracker.is_escape_chord(vk, true));
        }

        // 4. Direct2D HUD telemetry text when mouse-locked MUST advertise M/Z and NEVER Q.
        let mut hud_state = HudRenderState::new("Workstation".to_string(), 1920, 1080, 60, false);
        hud_state.rtt_ms = 12;
        assert!(
            !hud_state.telemetry_text().contains("锁定("),
            "unlocked HUD telemetry must not show mouse-lock badge"
        );

        hud_state.mouse_locked = true;
        let locked_text = hud_state.telemetry_text();
        assert_eq!(mouse_lock_shortcut_badge(), "锁定(Ctrl+Alt+Shift+M/Z)");
        assert_eq!(escape_shortcut_badge(), "逃生(Ctrl+Alt+Shift+Q)");
        assert!(
            locked_text.contains(MOUSE_LOCK_SHORTCUT.label),
            "mouse-locked HUD text `{locked_text}` must display `{}`",
            MOUSE_LOCK_SHORTCUT.label
        );
        assert!(
            locked_text.contains(&mouse_lock_shortcut_badge()),
            "mouse-locked HUD text `{locked_text}` must contain `{}`",
            mouse_lock_shortcut_badge()
        );
        assert!(
            !locked_text.contains(ESCAPE_SHORTCUT.label),
            "mouse-locked HUD text `{locked_text}` must NOT conflict with escape chord `{}`",
            ESCAPE_SHORTCUT.label
        );

        // Locked layout must expand telemetry rect width so the unified M/Z badge never clips.
        let unlocked_layout = HudLayout::compute(1280.0, false);
        let locked_layout = HudLayout::compute(1280.0, true);
        let unlocked_tel_w = unlocked_layout.telemetry_rect.right - unlocked_layout.telemetry_rect.left;
        let locked_tel_w = locked_layout.telemetry_rect.right - locked_layout.telemetry_rect.left;
        assert!(
            locked_tel_w > unlocked_tel_w + 100.0,
            "locked telemetry width ({locked_tel_w}) should expand cleanly over unlocked ({unlocked_tel_w})"
        );

        // 5. Progressive escape-chord decision table: unlock -> exit fullscreen -> disconnect.
        assert_eq!(
            decide_escape_chord_outcome(true, true),
            EscapeChordOutcome::UnlockMouse
        );
        assert_eq!(
            decide_escape_chord_outcome(true, false),
            EscapeChordOutcome::UnlockMouse
        );
        assert_eq!(
            decide_escape_chord_outcome(false, true),
            EscapeChordOutcome::ExitFullscreen
        );
        assert_eq!(
            decide_escape_chord_outcome(false, false),
            EscapeChordOutcome::Disconnect
        );
    }

    #[test]
    fn test_d3d11_first_frame_presented_fires_strictly_once_after_real_present() {
        unsafe extern "system" fn test_ffp_wnd_proc(
            hwnd: HWND,
            msg: u32,
            wparam: windows::Win32::Foundation::WPARAM,
            lparam: windows::Win32::Foundation::LPARAM,
        ) -> windows::Win32::Foundation::LRESULT {
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        let make_nv12_frame = || DecodedVideoFrame {
            width: 64,
            height: 64,
            format: FramePixelFormat::Nv12,
            color_matrix: ColorMatrix::Bt709,
            color_range: ColorRange::Limited,
            source: DecodedFrameSource::CpuPlanes {
                y_plane: vec![235u8; 64 * 64],
                y_stride: 64,
                uv_plane: vec![128u8; 64 * 32],
                uv_stride: 64,
            },
            pts_us: 0,
            host_processing_latency_100us: 0,
            decode_done_at: None,
            device_generation: 0,
            decoder_pool_gen: 1,
        };

        // Part A: Direct D3d11Renderer + SwapChain::Present verification.
        unsafe {
            let hmod = GetModuleHandleW(PCWSTR::null()).expect("GetModuleHandleW");
            let hinst = HINSTANCE(hmod.0);
            let cls_name = w!("LinkPulseD3d11FirstFrameTestWnd");
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(test_ffp_wnd_proc),
                hInstance: hinst,
                lpszClassName: cls_name,
                ..Default::default()
            };
            let _ = RegisterClassExW(&wc);

            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                cls_name,
                w!("LinkPulseFirstFrameTest"),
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
            .expect("CreateWindowExW for FirstFramePresented test");

            let rendered = Arc::new(AtomicU64::new(0));
            let first_flag = Arc::new(AtomicBool::new(false));
            let events = Arc::new(Mutex::new(Vec::<PlayerControlEvent>::new()));
            let events_cb = Arc::clone(&events);

            let mut renderer = D3d11Renderer::new_with_control(
                hwnd,
                256,
                256,
                96.0,
                Arc::clone(&rendered),
                Arc::clone(&first_flag),
                Some(Arc::new(move |ev| {
                    events_cb.lock().unwrap().push(ev);
                })),
            )
            .expect("D3d11Renderer::new_with_control should succeed");

            let hud = HudRenderState::new("ffp-test".to_string(), 64, 64, 60, false);

            // 1. HUD-only present without video frame must NOT emit FirstFramePresented.
            assert_eq!(
                renderer.render_and_present(None, &hud, false),
                PresentOutcome::Presented
            );
            assert_eq!(rendered.load(Ordering::Acquire), 0);
            assert!(!first_flag.load(Ordering::Acquire));
            assert!(events.lock().unwrap().is_empty());

            // 2. Non-new-frame repaint must NOT emit FirstFramePresented.
            let frame1 = make_nv12_frame();
            assert_eq!(
                renderer.render_and_present(Some(&frame1), &hud, false),
                PresentOutcome::Presented
            );
            assert_eq!(rendered.load(Ordering::Acquire), 0);
            assert!(!first_flag.load(Ordering::Acquire));
            assert!(events.lock().unwrap().is_empty());

            // 2b. Malformed D3D11 texture with non-NV12/P010 DXGI_FORMAT must be refused by
            // renderer defense-in-depth and must NOT falsely emit FirstFramePresented.
            let bad_tex_desc = D3D11_TEXTURE2D_DESC {
                Width: 64,
                Height: 64,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut bad_tex: Option<ID3D11Texture2D> = None;
            renderer
                .shared_device()
                .inner()
                .CreateTexture2D(&bad_tex_desc, None, Some(&mut bad_tex))
                .expect("CreateTexture2D(BGRA8) on renderer device");
            let bad_frame = DecodedVideoFrame {
                width: 64,
                height: 64,
                format: FramePixelFormat::Nv12,
                color_matrix: ColorMatrix::Bt709,
                color_range: ColorRange::Limited,
                source: DecodedFrameSource::D3d11Texture {
                    texture: SendD3d11Texture::new(bad_tex.unwrap()),
                    array_slice: 0,
                    _keep_alive: Box::new(()),
                },
                pts_us: 0,
                host_processing_latency_100us: 0,
                decode_done_at: None,
                device_generation: renderer.device_generation(),
                decoder_pool_gen: 1,
            };
            assert_eq!(
                renderer.render_and_present(Some(&bad_frame), &hud, true),
                PresentOutcome::Presented
            );
            assert_eq!(rendered.load(Ordering::Acquire), 0);
            assert!(!first_flag.load(Ordering::Acquire));
            assert!(events.lock().unwrap().is_empty());

            // 3. First real video frame Present succeeds -> emits FirstFramePresented once!
            assert_eq!(
                renderer.render_and_present(Some(&frame1), &hud, true),
                PresentOutcome::Presented
            );
            assert_eq!(rendered.load(Ordering::Acquire), 1);
            assert!(first_flag.load(Ordering::Acquire));
            assert_eq!(
                *events.lock().unwrap(),
                vec![PlayerControlEvent::FirstFramePresented]
            );

            // 4. Subsequent video frames & post-TDR presents MUST NOT emit a second event.
            let frame2 = make_nv12_frame();
            assert_eq!(
                renderer.render_and_present(Some(&frame2), &hud, true),
                PresentOutcome::Presented
            );
            assert_eq!(rendered.load(Ordering::Acquire), 2);
            assert_eq!(events.lock().unwrap().len(), 1);

            let _rebuilt_dev = renderer
                .rebuild_after_device_lost()
                .expect("TDR rebuild should succeed");
            let frame3 = make_nv12_frame();
            assert_eq!(
                renderer.render_and_present(Some(&frame3), &hud, true),
                PresentOutcome::Presented
            );
            assert_eq!(rendered.load(Ordering::Acquire), 3);
            assert_eq!(events.lock().unwrap().len(), 1);

            drop(renderer);
            let _ = DestroyWindow(hwnd);
        }

        // Part B: End-to-end Win32 UI thread wiring via SharedWindowState + config.on_control.
        let (ffp_tx, ffp_rx) = mpsc::channel::<PlayerControlEvent>();
        let ffp_count = Arc::new(AtomicUsize::new(0));
        let ffp_count_cb = Arc::clone(&ffp_count);
        let cfg = NativePlayerConfig {
            session_id: uuid::Uuid::new_v4(),
            device_name: "ffp-ui-thread-test".to_string(),
            width: 64,
            height: 64,
            fps: 60,
            codec: NativeVideoCodec::H264,
            view_only: true,
            virtual_display: false,
            on_input: Arc::new(|_| {}),
            on_control: Arc::new(move |ev| {
                if ev == PlayerControlEvent::FirstFramePresented {
                    ffp_count_cb.fetch_add(1, Ordering::AcqRel);
                    let _ = ffp_tx.send(ev);
                }
            }),
            on_file_drop: None,
        };
        let shared = Arc::new(SharedWindowState::new(cfg));
        let (hwnd_raw, _dev, ui_thread) =
            spawn_win32_ui_thread(Arc::clone(&shared)).expect("spawn_win32_ui_thread");

        // Submit frame 1 directly to RenderPacerThread and wait for real FirstFramePresented.
        shared.render_mailbox.push_decoded_frame(make_nv12_frame());
        let ev = ffp_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("expected FirstFramePresented from RenderPacerThread after real Present");
        assert_eq!(ev, PlayerControlEvent::FirstFramePresented);
        assert!(shared.first_frame_presented.load(Ordering::Acquire));
        assert!(shared.rendered_frames.load(Ordering::Acquire) >= 1);

        // Submit frame 2 and confirm rendered_frames advances while FirstFramePresented stays 1.
        shared.render_mailbox.push_decoded_frame(make_nv12_frame());
        for _ in 0..100 {
            if shared.rendered_frames.load(Ordering::Acquire) >= 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(shared.rendered_frames.load(Ordering::Acquire) >= 2);
        assert_eq!(ffp_count.load(Ordering::Acquire), 1);

        post_ui_message(hwnd_raw, WM_APP_CLOSE);
        ui_thread.join().expect("UI thread exit cleanly");
        shared.shutdown_input();
    }

    #[test]
    fn test_wm_dropfiles_utf16_path_parsing_hdrop_finish_and_window_accept_files() {
        // 1. Single UTF-16 path parsing (ASCII, CJK/spaces/emoji, UNC, extended-length, NULs).
        let to_utf16_nul = |s: &str| -> Vec<u16> {
            s.encode_utf16().chain(std::iter::once(0)).collect()
        };

        assert_eq!(
            parse_utf16_drop_path(&to_utf16_nul(r"C:\Users\alice\report.pdf")),
            Some(PathBuf::from(r"C:\Users\alice\report.pdf"))
        );
        assert_eq!(
            parse_utf16_drop_path(&to_utf16_nul(r"D:\工作文档\季度 报告 📄.xlsx")),
            Some(PathBuf::from(r"D:\工作文档\季度 报告 📄.xlsx"))
        );
        assert_eq!(
            parse_utf16_drop_path(&to_utf16_nul(r"\\?\C:\very\long\path\archive.tar.zst")),
            Some(PathBuf::from(r"\\?\C:\very\long\path\archive.tar.zst"))
        );
        assert_eq!(
            parse_utf16_drop_path(&to_utf16_nul(r"\\fileserver\share\demo.bin")),
            Some(PathBuf::from(r"\\fileserver\share\demo.bin"))
        );
        // Embedded NUL truncates cleanly; empty/leading-NUL returns None.
        let mut embedded_nul = "C:\\first.txt".encode_utf16().collect::<Vec<u16>>();
        embedded_nul.push(0);
        embedded_nul.extend("IGNORED".encode_utf16());
        assert_eq!(
            parse_utf16_drop_path(&embedded_nul),
            Some(PathBuf::from(r"C:\first.txt"))
        );
        assert_eq!(parse_utf16_drop_path(&[]), None);
        assert_eq!(parse_utf16_drop_path(&[0, 0]), None);

        // 2. Double-NUL UTF-16 list parsing (shared with future OLE CF_HDROP upgrade).
        let mut double_nul: Vec<u16> = Vec::new();
        double_nul.extend(r"C:\Temp\alpha.png".encode_utf16());
        double_nul.push(0);
        double_nul.extend(r"E:\资料\测试文件 2.zip".encode_utf16());
        double_nul.push(0);
        double_nul.push(0); // double-NUL terminator
        double_nul.extend(r"C:\TrailingGarbage.txt".encode_utf16());
        assert_eq!(
            parse_hdrop_double_nul_utf16_list(&double_nul),
            vec![
                PathBuf::from(r"C:\Temp\alpha.png"),
                PathBuf::from(r"E:\资料\测试文件 2.zip"),
            ]
        );

        // 3. Two-phase DragQueryFileW protocol + guaranteed DragFinish execution.
        let simulated_files = [
            r"C:\Users\dev\notes.md",
            "",
            r"D:\项目\中文 路径\视频.mp4",
        ];
        let simulated_wide: Vec<Vec<u16>> = simulated_files
            .iter()
            .map(|s| s.encode_utf16().collect())
            .collect();
        let finish_calls = AtomicUsize::new(0);
        let parsed = extract_paths_with_query(
            |idx, buf| {
                if idx == u32::MAX {
                    return simulated_wide.len() as u32;
                }
                let entry = &simulated_wide[idx as usize];
                match buf {
                    None => entry.len() as u32,
                    Some(dst) => {
                        let copy_len = entry.len().min(dst.len().saturating_sub(1));
                        dst[..copy_len].copy_from_slice(&entry[..copy_len]);
                        if copy_len < dst.len() {
                            dst[copy_len] = 0;
                        }
                        copy_len as u32
                    }
                }
            },
            || {
                finish_calls.fetch_add(1, Ordering::AcqRel);
            },
        );
        assert_eq!(finish_calls.load(Ordering::Acquire), 1);
        assert_eq!(
            parsed,
            vec![
                PathBuf::from(r"C:\Users\dev\notes.md"),
                PathBuf::from(r"D:\项目\中文 路径\视频.mp4"),
            ]
        );

        // Empty drop (0 files) MUST still invoke DragFinish exactly once.
        let empty_finish = AtomicUsize::new(0);
        let empty_parsed = extract_paths_with_query(
            |idx, _| if idx == u32::MAX { 0 } else { 0 },
            || {
                empty_finish.fetch_add(1, Ordering::AcqRel);
            },
        );
        assert!(empty_parsed.is_empty());
        assert_eq!(empty_finish.load(Ordering::Acquire), 1);

        // Null HDROP must be rejected safely without panicking.
        let null_paths = unsafe { query_hdrop_paths(HDROP(ptr::null_mut())) };
        assert!(null_paths.is_empty());

        // 4. SharedWindowState::emit_file_drop callback gating + reserved OLE backend enum.
        assert_ne!(FileDropBackend::WmDropFiles, FileDropBackend::OleDropTarget);
        let dropped_batches = Arc::new(Mutex::new(Vec::<Vec<PathBuf>>::new()));
        let dropped_cb = Arc::clone(&dropped_batches);
        let cfg = NativePlayerConfig {
            session_id: uuid::Uuid::new_v4(),
            device_name: "dropfiles-test".to_string(),
            width: 640,
            height: 360,
            fps: 60,
            codec: NativeVideoCodec::H264,
            view_only: false,
            virtual_display: false,
            on_input: Arc::new(|_| {}),
            on_control: Arc::new(|_| {}),
            on_file_drop: Some(Arc::new(move |paths| {
                dropped_cb.lock().unwrap().push(paths);
            })),
        };
        let shared = Arc::new(SharedWindowState::new(cfg));

        shared.emit_file_drop(Vec::new());
        assert!(dropped_batches.lock().unwrap().is_empty());

        let expected_batch = vec![
            PathBuf::from(r"C:\Users\dev\a.txt"),
            PathBuf::from(r"D:\文档\b.pdf"),
        ];
        shared.emit_file_drop(expected_batch.clone());
        assert_eq!(*dropped_batches.lock().unwrap(), vec![expected_batch]);

        // 5. Real Win32 GPU player window MUST have DragAcceptFiles (WS_EX_ACCEPTFILES) enabled.
        let (hwnd_raw, _dev, ui_thread) =
            spawn_win32_ui_thread(Arc::clone(&shared)).expect("spawn_win32_ui_thread");
        let ex_style =
            unsafe { GetWindowLongW(HWND(hwnd_raw as *mut c_void), GWL_EXSTYLE) } as u32;
        assert_ne!(
            ex_style & WS_EX_ACCEPTFILES.0,
            0,
            "native GPU player window must enable DragAcceptFiles(hwnd, true) (WS_EX_ACCEPTFILES)"
        );

        post_ui_message(hwnd_raw, WM_APP_CLOSE);
        ui_thread.join().expect("UI thread exit cleanly");

        // Drops after window close must NOT invoke on_file_drop.
        shared.emit_file_drop(vec![PathBuf::from(r"C:\ignored-after-close.txt")]);
        assert_eq!(dropped_batches.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_uu_40dip_fused_bar_popovers_floating_ball_and_control_center_menu() {
        // 1. 40 DIP UU/macOS-aligned fused bar layout invariants + compatible Windows caption controls.
        assert_eq!(UU_TOP_BAR_HEIGHT_DIP, 40.0);
        assert_eq!(FLOATING_BALL_SIZE_DIP, 44.0);
        let layout = HudLayout::compute(1280.0, false);
        assert_eq!(layout.capsule.left, 0.0);
        assert_eq!(layout.capsule.top, 0.0);
        assert_eq!(layout.capsule.right, 1280.0);
        assert_eq!(layout.capsule.bottom, 40.0);

        // Left-to-right non-overlapping ordering matching macOS/UU + Windows right caption controls.
        assert!(layout.badge_rect.right < layout.device_name_rect.left);
        assert!(layout.device_name_rect.right < layout.shield_btn.left);
        assert!(layout.shield_btn.right < layout.display_tab_rect.left);
        assert!(layout.display_tab_rect.right < layout.plus_btn.left);
        assert!(layout.plus_btn.right < layout.signal_rect.left);
        assert!(layout.signal_rect.right < layout.telemetry_rect.left);
        assert!(layout.connect_state_btn.right < layout.audio_btn.left);
        assert!(layout.audio_btn.right < layout.control_center_btn.left);
        assert!(layout.control_center_btn.right < layout.separator_x);
        assert!(layout.separator_x < layout.win_minimize_btn.left);
        assert!(layout.win_minimize_btn.right <= layout.win_maximize_btn.left);
        assert!(layout.win_maximize_btn.right <= layout.win_close_btn.left);
        assert_eq!(layout.win_close_btn.right, 1280.0);

        // Bar hit containment excludes y >= 40.0 so row 0 of video right below never overlaps.
        assert!(layout.contains_capsule(640.0, 0.0));
        assert!(layout.contains_capsule(640.0, 39.5));
        assert!(!layout.contains_capsule(640.0, 40.0));

        // Exact hit-testing of all interactive controls.
        let center_of = |r: super::hud_d2d::HudRect| ((r.left + r.right) * 0.5, (r.top + r.bottom) * 0.5);
        for (rect, expected) in [
            (layout.shield_btn, HudButton::SecurityShield),
            (layout.display_tab_rect, HudButton::DisplayTab),
            (layout.plus_btn, HudButton::VirtualDisplayToggle),
            (layout.connect_state_btn, HudButton::StatsPopover),
            (layout.audio_btn, HudButton::AudioToggle),
            (layout.control_center_btn, HudButton::ControlCenter),
            (layout.win_minimize_btn, HudButton::WindowMinimize),
            (layout.win_maximize_btn, HudButton::WindowMaximize),
            (layout.win_close_btn, HudButton::WindowClose),
        ] {
            let (x, y) = center_of(rect);
            assert_eq!(layout.hit_test_button(x, y), Some(expected));
        }
        assert!(HudButton::WindowMinimize.is_window_chrome());
        assert!(HudButton::WindowMaximize.is_window_chrome());
        assert!(HudButton::WindowClose.is_window_chrome());
        assert!(!HudButton::ControlCenter.is_window_chrome());
        // Blank draggable area returns None (mapped to HTCAPTION in WM_NCHITTEST).
        assert_eq!(layout.hit_test_button(760.0, 20.0), None);

        // In-window UU Security, Virtual Display & Stats popovers compute and hit-test cleanly.
        let sec_pop = PopoverLayout::compute(HudPopoverKind::Security, &layout, 1280.0)
            .expect("security popover layout");
        let (px1, py1) = center_of(sec_pop.primary_row);
        assert_eq!(
            sec_pop.hit_test_button(HudPopoverKind::Security, px1, py1),
            Some(HudButton::PopoverCyclePrivacyMode)
        );
        let (px2, py2) = center_of(sec_pop.secondary_row);
        assert_eq!(
            sec_pop.hit_test_button(HudPopoverKind::Security, px2, py2),
            Some(HudButton::PopoverToggleHostMuted)
        );
        let (px3, py3) = center_of(sec_pop.tertiary_row);
        assert_eq!(
            sec_pop.hit_test_button(HudPopoverKind::Security, px3, py3),
            Some(HudButton::PopoverToggleAutoLock)
        );
        let vd_pop = PopoverLayout::compute(HudPopoverKind::VirtualDisplay, &layout, 1280.0)
            .expect("virtual display popover layout");
        let (vx, vy) = center_of(vd_pop.action_btn);
        assert_eq!(
            vd_pop.hit_test_button(HudPopoverKind::VirtualDisplay, vx, vy),
            Some(HudButton::PopoverVdApply)
        );
        let stats_pop = PopoverLayout::compute(HudPopoverKind::Stats, &layout, 1280.0)
            .expect("stats popover layout");
        let (px, py) = center_of(stats_pop.action_btn);
        assert_eq!(
            stats_pop.hit_test_button(HudPopoverKind::Stats, px, py),
            Some(HudButton::PopoverToggleStatsOverlay)
        );

        // Narrow window gracefully prevents left/right overlap.
        let narrow = HudLayout::compute(640.0, false);
        assert!(narrow.telemetry_rect.right <= narrow.audio_btn.left);
        assert!(narrow.audio_btn.right < narrow.control_center_btn.left);
        assert!(narrow.control_center_btn.right < narrow.win_minimize_btn.left);

        // Docked viewport offset (DPI-scaled 40 DIP in windowed mode, 0 in fullscreen).
        assert_eq!(compute_top_bar_offset_px(720, 96.0), 40);
        assert_eq!(compute_top_bar_offset_px(1440, 192.0), 80);
        assert_eq!(compute_top_bar_offset_px(1, 96.0), 0);

        let mut state = HudRenderState::new("Mac mini".to_string(), 1920, 1080, 60, false);
        assert!(state.is_bar_docked());
        assert_eq!(state.effective_bar_opacity(), 1.0);
        assert_eq!(state.effective_floating_ball_opacity(), 0.0);
        assert_eq!(state.video_top_offset_px(720, 96.0), 40);

        // Fullscreen hides 40 DIP top bar completely and uses edge-snapping 44x44 FloatingBall.
        state.fullscreen = true;
        state.opacity = 0.0;
        assert!(!state.is_bar_docked());
        assert_eq!(state.video_top_offset_px(1080, 96.0), 0);
        assert!(!state.is_bar_visible());
        assert!(!state.is_floating_ball_visible());
        assert!(
            !state.has_visible_overlay(),
            "fullscreen with tucked FloatingBall and show_stats=false must skip Direct2D BeginDraw"
        );
        state.menu_open = true;
        assert_eq!(
            state.effective_floating_ball_opacity(),
            1.0,
            "open Control Center menu must keep FloatingBall visible in fullscreen"
        );
        state.menu_open = false;

        // FloatingBall geometry & edge snapping (Top / Left / Right).
        let fb_top = FloatingBallLayout::compute(1920.0, 1080.0, FloatingBallEdge::Top, 0.92, None);
        assert_eq!(fb_top.ball.width(), 44.0);
        assert_eq!(fb_top.ball.height(), 44.0);
        assert_eq!(fb_top.ball.top, 4.0);
        assert_eq!(
            FloatingBallLayout::snap_for_center(12.0, 540.0, 1920.0, 1080.0).0,
            FloatingBallEdge::Left
        );
        assert_eq!(
            FloatingBallLayout::snap_for_center(1900.0, 540.0, 1920.0, 1080.0).0,
            FloatingBallEdge::Right
        );
        assert_eq!(
            FloatingBallLayout::snap_for_center(960.0, 20.0, 1920.0, 1080.0).0,
            FloatingBallEdge::Top
        );

        // 2. Bottom-right StatisticsBall formatting & click-through positioning.
        assert_eq!(format_elapsed_duration(0), "00:00:00");
        assert_eq!(format_elapsed_duration(161), "00:02:41");
        assert_eq!(format_elapsed_duration(3661), "01:01:01");

        assert_eq!(format_resolution_badge(1920, 1080), "1080P");
        assert_eq!(format_resolution_badge(2560, 1440), "1440P");
        assert_eq!(format_resolution_badge(3840, 2160), "2160P");
        assert_eq!(format_resolution_badge(1366, 768), "1366×768");

        let mut stats_state = HudRenderState::new("Mac mini".to_string(), 1920, 1080, 60, false);
        stats_state.elapsed_secs = 161;
        assert_eq!(
            stats_state.stats_overlay_lines(),
            vec!["00:02:41", "D3D11", "60 fps", "-- ms", "1080P"]
        );
        stats_state.rtt_ms = 18;
        stats_state.video_width = 2560;
        stats_state.video_height = 1440;
        stats_state.mouse_locked = true;
        assert_eq!(
            stats_state.stats_overlay_lines(),
            vec![
                "00:02:41",
                "D3D11",
                "60 fps",
                "18 ms",
                "1440P",
                "锁定(Ctrl+Alt+Shift+M/Z)",
            ]
        );

        let stats_layout = StatsOverlayLayout::compute(1280.0, 720.0, false, 5);
        assert!((1280.0 - stats_layout.card.right - STATS_OVERLAY_MARGIN_DIP).abs() < 1e-4);
        assert!((720.0 - stats_layout.card.bottom - STATS_OVERLAY_MARGIN_DIP).abs() < 1e-4);
        let (sx, sy) = center_of(stats_layout.card);
        assert!(!layout.contains_capsule(sx, sy));

        // 3. Native Win32 cascading `控制中心` menu command mapping & 1:1 UU/macOS hierarchy (ZERO VIP/限免).
        assert_eq!(ControlCenterCommand::from_menu_id(0), None);
        assert_eq!(ControlCenterCommand::from_menu_id(MENU_CMD_DISPLAY_INFO), None);
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_CYCLE_QUALITY),
            Some(ControlCenterCommand::CycleQuality)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_TOGGLE_FULLSCREEN),
            Some(ControlCenterCommand::ToggleFullscreen)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_TOGGLE_AUDIO),
            Some(ControlCenterCommand::ToggleAudio)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_TOGGLE_VIEW_ONLY),
            Some(ControlCenterCommand::ToggleViewOnly)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_SEND_CTRL_ALT_DEL),
            Some(ControlCenterCommand::SendCtrlAltDel)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_TOGGLE_MOUSE_LOCK),
            Some(ControlCenterCommand::ToggleMouseLock)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_TOGGLE_SHOW_STATS),
            Some(ControlCenterCommand::ToggleShowStats)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_TOGGLE_VIRTUAL_DISPLAY),
            Some(ControlCenterCommand::ToggleVirtualDisplay)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_TOGGLE_HIDE_FLOATING_BALL),
            Some(ControlCenterCommand::ToggleHideFloatingBall)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_OPEN_FILE_TRANSFER),
            Some(ControlCenterCommand::OpenFileTransfer)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_OPEN_TERMINAL),
            Some(ControlCenterCommand::OpenTerminal)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_OPEN_PORT_FORWARDING),
            Some(ControlCenterCommand::OpenPortForwarding)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_DISCONNECT),
            Some(ControlCenterCommand::Disconnect)
        );

        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_RES_FOLLOW_CONTROLLER),
            Some(ControlCenterCommand::SetResolution {
                mode: ResolutionMode::FollowController,
                width: 0,
                height: 0,
            })
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_RES_FOLLOW_HOST),
            Some(ControlCenterCommand::SetResolution {
                mode: ResolutionMode::FollowHost,
                width: 0,
                height: 0,
            })
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_RES_CUSTOM_BASE),
            Some(ControlCenterCommand::SetResolution {
                mode: ResolutionMode::Custom,
                width: 3840,
                height: 2160,
            })
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_QUALITY_BASE + 5),
            Some(ControlCenterCommand::SetQualityMode(StreamQualityMode::Original))
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_BITRATE_MBPS_BASE + 4),
            Some(ControlCenterCommand::SetBitrate {
                custom: true,
                bitrate_kbps: 50_000,
            })
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_FPS_BASE + 3),
            Some(ControlCenterCommand::SetFps(120))
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_COLOR_BASE + 2),
            Some(ControlCenterCommand::SetColorMode(ColorMode::Hdr10))
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_CODEC_BASE + 2),
            Some(ControlCenterCommand::SetCodecPreference(CodecPreference::Hevc))
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_PRIVACY_BASE + 2),
            Some(ControlCenterCommand::SetPrivacyMode(PrivacyScreenMode::CloseDisplay))
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_TOGGLE_HOST_MUTED),
            Some(ControlCenterCommand::ToggleHostMuted)
        );
        assert_eq!(
            ControlCenterCommand::from_menu_id(MENU_CMD_TOGGLE_AUTO_LOCK),
            Some(ControlCenterCommand::ToggleAutoLock)
        );

        let snap = ControlCenterMenuSnapshot {
            anchor_screen_x: 1100,
            anchor_screen_y: 80,
            align_left: false,
            video_width: 2560,
            video_height: 1440,
            target_fps: 120,
            bitrate_kbps: 50_000,
            controller_width: 2560,
            controller_height: 1600,
            host_native_width: 2560,
            host_native_height: 1440,
            resolution_mode: ResolutionMode::FollowHost,
            quality_mode: StreamQualityMode::UltraHd,
            custom_bitrate_enabled: true,
            custom_bitrate_kbps: 50_000,
            color_mode: ColorMode::Standard420,
            codec_preference: CodecPreference::Auto,
            privacy_mode: PrivacyScreenMode::Off,
            host_muted: true,
            auto_lock_on_disconnect: false,
            audio_enabled: true,
            view_only: false,
            virtual_display: false,
            fullscreen: false,
            hide_floating_ball_in_fullscreen: false,
            mouse_locked: true,
            show_stats: true,
        };
        let menu_items = build_control_center_menu_items(snap);
        let win32_item_count = probe_control_center_popup_menu(snap)
            .expect("Win32 Control Center HMENU creation and population must succeed");
        assert_eq!(win32_item_count as usize, menu_items.len());

        let top_labels: Vec<&str> = menu_items
            .iter()
            .map(|item| match item {
                ControlCenterMenuItem::Submenu { label, .. } => label.as_str(),
                ControlCenterMenuItem::Command { label, .. } => label.as_str(),
                ControlCenterMenuItem::Separator => "---",
            })
            .collect();
        assert_eq!(
            top_labels,
            vec![
                "显示屏 1 (2560×1440)",
                "画质",
                "窗口",
                "声音",
                "安全",
                "外设",
                "工具",
                "更多",
                "---",
                "进入全屏\tCtrl+Alt+F",
                "退出远控",
            ]
        );

        // Verify Display submenu includes Follow Controller, Follow Host, Other Resolutions, & Virtual Display toggle.
        match &menu_items[0] {
            ControlCenterMenuItem::Submenu { children, .. } => {
                assert_eq!(children.len(), 5);
                assert!(matches!(
                    &children[0],
                    ControlCenterMenuItem::Command { id, checked: false, .. }
                        if *id == MENU_CMD_RES_FOLLOW_CONTROLLER
                ));
                assert!(matches!(
                    &children[1],
                    ControlCenterMenuItem::Command { id, checked: true, .. }
                        if *id == MENU_CMD_RES_FOLLOW_HOST
                ));
                assert!(matches!(
                    &children[2],
                    ControlCenterMenuItem::Submenu { label, children: res_list }
                        if label == "其他分辨率" && res_list.len() == 7
                ));
                assert!(matches!(
                    &children[4],
                    ControlCenterMenuItem::Command { id, checked: false, .. }
                        if *id == MENU_CMD_TOGGLE_VIRTUAL_DISPLAY
                ));
            }
            other => panic!("expected Display submenu, got {other:?}"),
        }

        fn assert_no_vip_or_commercial(items: &[ControlCenterMenuItem]) {
            for item in items {
                match item {
                    ControlCenterMenuItem::Command { label, .. } => {
                        let lower = label.to_ascii_lowercase();
                        assert!(!lower.contains("vip"), "forbidden VIP label: {label}");
                        assert!(!label.contains("限免"), "forbidden 限免 label: {label}");
                        assert!(!label.contains("会员"), "forbidden 会员 label: {label}");
                    }
                    ControlCenterMenuItem::Submenu { label, children } => {
                        let lower = label.to_ascii_lowercase();
                        assert!(!lower.contains("vip"), "forbidden VIP submenu: {label}");
                        assert!(!label.contains("限免"), "forbidden 限免 submenu: {label}");
                        assert!(!label.contains("会员"), "forbidden 会员 submenu: {label}");
                        assert_no_vip_or_commercial(children);
                    }
                    ControlCenterMenuItem::Separator => {}
                }
            }
        }
        assert_no_vip_or_commercial(&menu_items);
    }

    #[test]
    fn test_frameless_nccalcsize_nchittest_dpi_scaling_and_live_single_top_bar() {
        // 1. WM_NCCALCSIZE top adjustment: restored removes OS caption (top = orig.top),
        //    maximized insets top flush to monitor work area across 100%/125%/150%/200% DPI.
        for &(frame_px, work_top, work_bottom) in &[
            (8i32, 0i32, 1040i32),   // 100% DPI
            (10, 0, 1030),           // 125% DPI
            (12, 40, 1080),          // 150% DPI with top taskbar
            (16, 0, 2080),           // 200% DPI 4K
        ] {
            let restored_orig = RECT {
                left: 100,
                top: 80,
                right: 1380,
                bottom: 840,
            };
            let restored_def = RECT {
                left: 100 + frame_px,
                top: 80 + frame_px + 23,
                right: 1380 - frame_px,
                bottom: 840 - frame_px,
            };
            assert_eq!(
                compute_frameless_nccalcsize_top(restored_orig, restored_def, false, frame_px),
                restored_orig.top,
                "restored window must eliminate OS caption completely (0px top NC height)"
            );

            let max_orig = RECT {
                left: -frame_px,
                top: work_top - frame_px,
                right: 1920 + frame_px,
                bottom: work_bottom + frame_px,
            };
            let max_def = RECT {
                left: 0,
                top: work_top + 23,
                right: 1920,
                bottom: work_bottom,
            };
            assert_eq!(
                compute_frameless_nccalcsize_top(max_orig, max_def, true, frame_px),
                work_top,
                "maximized window must inset top flush to rcWork.top ({work_top}) with zero HUD clipping"
            );
        }

        // 2. WM_NCHITTEST classification across 100% / 125% / 150% / 200% DPI.
        for &(dpi, expected_bar_px) in &[
            (96u32, 40i32),
            (120u32, 50i32),
            (144u32, 60i32),
            (192u32, 80i32),
        ] {
            let scale = dpi as f32 / 96.0;
            let client_w = (1280.0 * scale).round() as u32;
            let client_h = (760.0 * scale).round() as u32;
            assert_eq!(
                compute_top_bar_offset_px(client_h, dpi as f32) as i32,
                expected_bar_px
            );

            let layout = HudLayout::compute_for_mode(1280.0, false, false);
            let px = |dip: f32| (dip * scale).round() as i32;

            // Restored mode: top 4 DIP resize band returns HTTOPLEFT / HTTOP / HTTOPRIGHT.
            assert_eq!(
                classify_frameless_nchittest(
                    HTCLIENT as isize,
                    1,
                    1,
                    client_w,
                    client_h,
                    dpi,
                    false,
                    false,
                    false
                ),
                HTTOPLEFT as isize
            );
            assert_eq!(
                classify_frameless_nchittest(
                    HTCLIENT as isize,
                    px(640.0),
                    1,
                    client_w,
                    client_h,
                    dpi,
                    false,
                    false,
                    false
                ),
                HTTOP as isize
            );
            assert_eq!(
                classify_frameless_nchittest(
                    HTCLIENT as isize,
                    client_w as i32 - 1,
                    1,
                    client_w,
                    client_h,
                    dpi,
                    false,
                    false,
                    false
                ),
                HTTOPRIGHT as isize
            );

            // Outer invisible left/right borders upgrade to HTTOPLEFT/HTTOPRIGHT near top corner,
            // while lower outer borders stay HTLEFT/HTRIGHT/HTBOTTOM.
            assert_eq!(
                classify_frameless_nchittest(
                    HTLEFT as isize,
                    -2,
                    2,
                    client_w,
                    client_h,
                    dpi,
                    false,
                    false,
                    false
                ),
                HTTOPLEFT as isize
            );
            assert_eq!(
                classify_frameless_nchittest(
                    HTRIGHT as isize,
                    client_w as i32 + 2,
                    2,
                    client_w,
                    client_h,
                    dpi,
                    false,
                    false,
                    false
                ),
                HTTOPRIGHT as isize
            );
            assert_eq!(
                classify_frameless_nchittest(
                    HTLEFT as isize,
                    -2,
                    px(200.0),
                    client_w,
                    client_h,
                    dpi,
                    false,
                    false,
                    false
                ),
                HTLEFT as isize
            );
            assert_eq!(
                classify_frameless_nchittest(
                    HTBOTTOM as isize,
                    px(500.0),
                    client_h as i32 + 2,
                    client_w,
                    client_h,
                    dpi,
                    false,
                    false,
                    false
                ),
                HTBOTTOM as isize
            );

            // Draggable empty bar and left identity cluster return HTCAPTION.
            assert_eq!(
                classify_frameless_nchittest(
                    HTCLIENT as isize,
                    px(640.0),
                    px(17.0),
                    client_w,
                    client_h,
                    dpi,
                    false,
                    false,
                    false
                ),
                HTCAPTION as isize
            );
            assert_eq!(
                classify_frameless_nchittest(
                    HTCLIENT as isize,
                    px(20.0),
                    px(17.0),
                    client_w,
                    client_h,
                    dpi,
                    false,
                    false,
                    false
                ),
                HTCAPTION as isize
            );

            // Interactive toolbar & window caption buttons return HTCLIENT so D2D renders them
            // without legacy OS caption button bleed.
            for rect in [
                layout.shield_btn,
                layout.display_tab_rect,
                layout.plus_btn,
                layout.connect_state_btn,
                layout.audio_btn,
                layout.control_center_btn,
                layout.win_minimize_btn,
                layout.win_maximize_btn,
                layout.win_close_btn,
            ] {
                let bx = px((rect.left + rect.right) * 0.5);
                let by = px((rect.top + rect.bottom) * 0.5);
                assert_eq!(
                    classify_frameless_nchittest(
                        HTCLIENT as isize,
                        bx,
                        by,
                        client_w,
                        client_h,
                        dpi,
                        false,
                        false,
                        false
                    ),
                    HTCLIENT as isize
                );
            }

            // Maximized Fitts's Law: y = 0 at far top-right hits `✕` (HTCLIENT), and y = 0 in
            // middle of bar hits HTCAPTION (drag to unmaximize), NOT HTTOP/HTTOPRIGHT!
            assert_eq!(
                classify_frameless_nchittest(
                    HTCLIENT as isize,
                    client_w as i32 - 1,
                    0,
                    client_w,
                    client_h,
                    dpi,
                    false,
                    true,
                    false
                ),
                HTCLIENT as isize
            );
            assert_eq!(
                classify_frameless_nchittest(
                    HTCLIENT as isize,
                    px(640.0),
                    0,
                    client_w,
                    client_h,
                    dpi,
                    false,
                    true,
                    false
                ),
                HTCAPTION as isize
            );

            // Exact pixel boundary between docked 34px bar and remote video row 0 (zero off-by-one!):
            // - pixel `expected_bar_px - 1` is still top bar (`HTCAPTION` in blank middle)
            // - pixel `expected_bar_px` is row 0 of video (`HTCLIENT`, maps to `video_y == 0`)
            assert_eq!(
                classify_frameless_nchittest(
                    HTCLIENT as isize,
                    px(640.0),
                    expected_bar_px - 1,
                    client_w,
                    client_h,
                    dpi,
                    false,
                    false,
                    false
                ),
                HTCAPTION as isize
            );
            assert_eq!(
                classify_frameless_nchittest(
                    HTCLIENT as isize,
                    px(640.0),
                    expected_bar_px,
                    client_w,
                    client_h,
                    dpi,
                    false,
                    false,
                    false
                ),
                HTCLIENT as isize
            );
            let video_view_h = (client_h as i32 - expected_bar_px) as f64;
            let mapped = crate::geometry::map_view_point_to_video(
                client_w as f64 * 0.5,
                0.0,
                client_w as f64,
                video_view_h,
                1920,
                1080,
            )
            .expect("row 0 below bar should map cleanly");
            assert_eq!(mapped.y, 0);

            // Fullscreen and mouse-locked modes ALWAYS return HTCLIENT everywhere.
            assert_eq!(
                classify_frameless_nchittest(
                    HTCLIENT as isize,
                    px(640.0),
                    1,
                    client_w,
                    client_h,
                    dpi,
                    true,
                    false,
                    false
                ),
                HTCLIENT as isize
            );
            assert_eq!(
                classify_frameless_nchittest(
                    HTCLIENT as isize,
                    px(640.0),
                    1,
                    client_w,
                    client_h,
                    dpi,
                    false,
                    false,
                    true
                ),
                HTCLIENT as isize
            );
        }

        // 3. Live Win32 native window verification: single unified top bar (0px OS titlebar) +
        //    native Aero-Snap styles preserved + maximized monitor-work-area top alignment.
        let cfg = NativePlayerConfig {
            session_id: uuid::Uuid::new_v4(),
            device_name: "frameless-bar-test".to_string(),
            width: 1280,
            height: 720,
            fps: 60,
            codec: NativeVideoCodec::H264,
            view_only: true,
            virtual_display: false,
            on_input: Arc::new(|_| {}),
            on_control: Arc::new(|_| {}),
            on_file_drop: None,
        };
        let shared = Arc::new(SharedWindowState::new(cfg));
        let (hwnd_raw, _dev, ui_thread) =
            spawn_win32_ui_thread(Arc::clone(&shared)).expect("spawn_win32_ui_thread");
        let hwnd = HWND(hwnd_raw as *mut c_void);

        unsafe {
            let style = GetWindowLongW(hwnd, GWL_STYLE) as u32;
            let required = WS_CAPTION.0 | WS_THICKFRAME.0 | WS_MINIMIZEBOX.0 | WS_MAXIMIZEBOX.0;
            assert_eq!(
                style & required,
                required,
                "frameless window must keep WS_CAPTION|WS_THICKFRAME|WS_MINIMIZEBOX|WS_MAXIMIZEBOX for Aero Snap & resize"
            );

            let mut win_rc = RECT::default();
            GetWindowRect(hwnd, &mut win_rc).expect("GetWindowRect");
            let mut client_origin = POINT { x: 0, y: 0 };
            assert!(ClientToScreen(hwnd, &mut client_origin).as_bool());
            assert_eq!(
                client_origin.y, win_rc.top,
                "WM_NCCALCSIZE must eliminate the Win32 OS titlebar completely (expected client top {} == window top {})",
                client_origin.y, win_rc.top
            );

            // Maximize and verify the 34px HUD top starts flush at monitor `rcWork.top` (0px clipped).
            let _ = ShowWindow(hwnd, SW_MAXIMIZE);
            for _ in 0..50 {
                if IsZoomed(hwnd).as_bool() {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            if IsZoomed(hwnd).as_bool() {
                let mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                let mut mi = MONITORINFO {
                    cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                    ..Default::default()
                };
                assert!(GetMonitorInfoW(mon, &mut mi).as_bool());

                let mut max_client_origin = POINT { x: 0, y: 0 };
                assert!(ClientToScreen(hwnd, &mut max_client_origin).as_bool());
                let mut max_client_rc = RECT::default();
                GetClientRect(hwnd, &mut max_client_rc).expect("GetClientRect maximized");
                assert_eq!(
                    max_client_origin.y, mi.rcWork.top,
                    "maximized client top ({}) must sit flush at rcWork.top ({}) so the 34px HUD is never clipped",
                    max_client_origin.y, mi.rcWork.top
                );
                assert!(
                    max_client_origin.x >= mi.rcWork.left
                        && max_client_origin.x + max_client_rc.right <= mi.rcWork.right
                        && max_client_origin.y + max_client_rc.bottom <= mi.rcWork.bottom,
                    "maximized client rect must fit cleanly within monitor work area"
                );

                // Restore and verify zero OS caption returns cleanly.
                let _ = ShowWindow(hwnd, SW_RESTORE);
                for _ in 0..50 {
                    if !IsZoomed(hwnd).as_bool() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                let mut restored_win_rc = RECT::default();
                GetWindowRect(hwnd, &mut restored_win_rc).expect("GetWindowRect restored");
                let mut restored_origin = POINT { x: 0, y: 0 };
                assert!(ClientToScreen(hwnd, &mut restored_origin).as_bool());
                assert_eq!(restored_origin.y, restored_win_rc.top);
            }
        }

        post_ui_message(hwnd_raw, WM_APP_CLOSE);
        ui_thread.join().expect("UI thread exit cleanly");
        shared.shutdown_input();
    }

    #[test]
    fn test_local_decoder_caps_gate_yuv444_off_and_disable_control_center_item() {
        let caps = super::local_video_decoder_capabilities();
        assert!(caps.h264, "H.264 must always be supported on Windows");
        assert!(
            !caps.yuv444_8bit && !caps.yuv444_10bit,
            "Windows NV12/P010 shader must truthfully report yuv444 unsupported"
        );
        assert!(caps.supports_color_mode(ColorMode::Standard420));
        assert!(!caps.supports_color_mode(ColorMode::TrueColor444));

        let snap = ControlCenterMenuSnapshot {
            anchor_screen_x: 0,
            anchor_screen_y: 0,
            align_left: true,
            video_width: 1920,
            video_height: 1080,
            target_fps: 60,
            bitrate_kbps: 35_000,
            controller_width: 1920,
            controller_height: 1080,
            host_native_width: 1920,
            host_native_height: 1080,
            resolution_mode: ResolutionMode::FollowHost,
            quality_mode: StreamQualityMode::UltraHd,
            custom_bitrate_enabled: false,
            custom_bitrate_kbps: 35_000,
            color_mode: ColorMode::Standard420,
            codec_preference: CodecPreference::Auto,
            privacy_mode: PrivacyScreenMode::Off,
            host_muted: true,
            auto_lock_on_disconnect: false,
            audio_enabled: true,
            view_only: false,
            virtual_display: false,
            fullscreen: false,
            hide_floating_ball_in_fullscreen: false,
            mouse_locked: false,
            show_stats: false,
        };
        let items = build_control_center_menu_items(snap);
        fn find_cmd_enabled(items: &[ControlCenterMenuItem], target_id: u32) -> Option<bool> {
            for item in items {
                match item {
                    ControlCenterMenuItem::Command { id, enabled, .. } if *id == target_id => {
                        return Some(*enabled);
                    }
                    ControlCenterMenuItem::Submenu { children, .. } => {
                        if let Some(found) = find_cmd_enabled(children, target_id) {
                            return Some(found);
                        }
                    }
                    _ => {}
                }
            }
            None
        }
        assert_eq!(find_cmd_enabled(&items, MENU_CMD_COLOR_BASE), Some(true));
        assert_eq!(
            find_cmd_enabled(&items, MENU_CMD_COLOR_BASE + 1),
            Some(false),
            "4:4:4 option must be disabled in Windows Control Center when unsupported"
        );
    }

    #[test]
    fn test_d3d11_context_lock_reentrant_and_c_callbacks() {
        use super::d3d11::{d3d11_context_lock_cb, d3d11_context_unlock_cb, D3d11ContextLock};
        let lock = Arc::new(D3d11ContextLock::new());
        // Reentrant lock on same thread must not deadlock.
        {
            let _g1 = lock.lock();
            let _g2 = lock.lock();
            unsafe {
                let raw = Arc::as_ptr(&lock) as *mut c_void;
                d3d11_context_lock_cb(raw);
                d3d11_context_unlock_cb(raw);
            }
        }
        // Cross-thread mutual exclusion stress.
        let counter = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let l = Arc::clone(&lock);
            let c = Arc::clone(&counter);
            handles.push(thread::spawn(move || {
                let raw = Arc::as_ptr(&l) as *mut c_void;
                for _ in 0..250 {
                    unsafe {
                        d3d11_context_lock_cb(raw);
                    }
                    c.fetch_add(1, Ordering::Relaxed);
                    unsafe {
                        d3d11_context_unlock_cb(raw);
                    }
                }
            }));
        }
        for h in handles {
            h.join().expect("lock stress worker");
        }
        assert_eq!(counter.load(Ordering::Acquire), 1000);
    }

    #[test]
    fn test_render_pacer_resize_dpi_and_input_coalesce_clean_shutdown_stress() {
        let dispatched_inputs = Arc::new(Mutex::new(Vec::<PlayerInputEvent>::new()));
        let dispatched_cb = Arc::clone(&dispatched_inputs);
        let cfg = NativePlayerConfig {
            session_id: uuid::Uuid::new_v4(),
            device_name: "pacer-stress".to_string(),
            width: 128,
            height: 128,
            fps: 60,
            codec: NativeVideoCodec::H264,
            view_only: false,
            virtual_display: false,
            on_input: Arc::new(move |ev| {
                dispatched_cb.lock().unwrap().push(ev);
            }),
            on_control: Arc::new(|_| {}),
            on_file_drop: None,
        };
        let shared = Arc::new(SharedWindowState::new(cfg));
        let (hwnd_raw, _dev, ui_thread) =
            spawn_win32_ui_thread(Arc::clone(&shared)).expect("spawn_win32_ui_thread");

        // Interleave rapid decoded frames, resizes, DPI changes, and coalesced mouse+click events.
        for i in 0..10u64 {
            shared.render_mailbox.post_resize(320 + (i as u32) * 16, 240 + (i as u32) * 8, false);
            shared.render_mailbox.post_dpi(if i % 2 == 0 { 96.0 } else { 144.0 });
            shared.render_mailbox.push_decoded_frame(DecodedVideoFrame {
                width: 64,
                height: 64,
                format: FramePixelFormat::Nv12,
                color_matrix: ColorMatrix::Bt709,
                color_range: ColorRange::Limited,
                source: DecodedFrameSource::CpuPlanes {
                    y_plane: vec![200u8; 64 * 64],
                    y_stride: 64,
                    uv_plane: vec![128u8; 64 * 32],
                    uv_stride: 64,
                },
                pts_us: (i + 1) * 16_666,
                host_processing_latency_100us: 30,
                decode_done_at: Some(std::time::Instant::now()),
                device_generation: 0,
                decoder_pool_gen: 1,
            });
            shared.emit_input(PlayerInputEvent::MouseMoveRelative { dx: 4, dy: -2 });
        }
        shared.emit_input(PlayerInputEvent::MouseButton {
            button: MOUSE_BUTTON_LEFT,
            pressed: true,
        });

        for _ in 0..100 {
            if shared.rendered_frames.load(Ordering::Acquire) >= 1
                && dispatched_inputs
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|e| matches!(e, PlayerInputEvent::MouseButton { .. }))
            {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(shared.rendered_frames.load(Ordering::Acquire) >= 1);

        // Verify clean 6-step shutdown without any SendMessage/DestroyWindow deadlock.
        post_ui_message(hwnd_raw, WM_APP_CLOSE);
        ui_thread.join().expect("UI thread + RenderPacerThread must exit cleanly");
        shared.shutdown_input();

        let events = dispatched_inputs.lock().unwrap();
        let click_pos = events
            .iter()
            .position(|e| matches!(e, PlayerInputEvent::MouseButton { pressed: true, .. }))
            .expect("mouse click must be dispatched");
        let total_dx: i32 = events[..click_pos]
            .iter()
            .filter_map(|e| match e {
                PlayerInputEvent::MouseMoveRelative { dx, .. } => Some(*dx as i32),
                _ => None,
            })
            .sum();
        assert_eq!(
            total_dx, 40,
            "all coalesced relative mouse deltas must flush strictly before the click"
        );
    }

    #[test]
    fn test_d3d11_renderer_drops_stale_device_generation_texture() {
        unsafe extern "system" fn test_gen_wnd_proc(
            hwnd: HWND,
            msg: u32,
            wparam: windows::Win32::Foundation::WPARAM,
            lparam: windows::Win32::Foundation::LPARAM,
        ) -> windows::Win32::Foundation::LRESULT {
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }

        unsafe {
            let hmod = GetModuleHandleW(PCWSTR::null()).expect("GetModuleHandleW");
            let hinst = HINSTANCE(hmod.0);
            let cls_name = w!("LinkPulseStaleGenTestWnd");
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                lpfnWndProc: Some(test_gen_wnd_proc),
                hInstance: hinst,
                lpszClassName: cls_name,
                ..Default::default()
            };
            let _ = RegisterClassExW(&wc);
            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                cls_name,
                w!("LinkPulseStaleGenTest"),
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
            .expect("CreateWindowExW");

            let rendered = Arc::new(AtomicU64::new(0));
            let mut renderer = D3d11Renderer::new(hwnd, 256, 256, 96.0, Arc::clone(&rendered))
                .expect("D3d11Renderer::new");
            let old_dev = renderer.shared_device();
            let old_gen = old_dev.generation();

            let desc = D3D11_TEXTURE2D_DESC {
                Width: 64,
                Height: 64,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_NV12,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut old_tex: Option<ID3D11Texture2D> = None;
            old_dev
                .inner()
                .CreateTexture2D(&desc, None, Some(&mut old_tex))
                .expect("CreateTexture2D(NV12)");

            // Rebuild renderer (bumps device_generation -> old_gen + 1).
            let _new_dev = renderer.rebuild_after_device_lost().expect("TDR rebuild");
            assert_eq!(renderer.device_generation(), old_gen + 1);

            let stale_frame = DecodedVideoFrame {
                width: 64,
                height: 64,
                format: FramePixelFormat::Nv12,
                color_matrix: ColorMatrix::Bt709,
                color_range: ColorRange::Limited,
                source: DecodedFrameSource::D3d11Texture {
                    texture: SendD3d11Texture::new(old_tex.unwrap()),
                    array_slice: 0,
                    _keep_alive: Box::new(()),
                },
                pts_us: 1000,
                host_processing_latency_100us: 0,
                decode_done_at: None,
                device_generation: old_gen,
                decoder_pool_gen: 1,
            };
            let hud = HudRenderState::new("stale-gen".to_string(), 64, 64, 60, false);
            assert_eq!(
                renderer.render_and_present(Some(&stale_frame), &hud, true),
                PresentOutcome::Presented
            );
            assert_eq!(
                rendered.load(Ordering::Acquire),
                0,
                "stale pre-TDR GPU texture must be rejected without binding or counting as rendered"
            );

            drop(renderer);
            let _ = DestroyWindow(hwnd);
        }
    }
}
