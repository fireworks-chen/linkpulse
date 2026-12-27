//! Safe Rust wrapper around `moonlight-common-c` (`LiStartConnection` / `LiStopConnection`).
//!
//! Bridges C video/audio/connection callbacks safely into Rust `VideoFrameSink`,
//! `AudioSampleSink`, and `ConnectionEventListener` traits, reassembling linked `LENTRY`
//! chains into contiguous Annex-B frames without per-frame heap allocations.

use std::cell::RefCell;
use std::ffi::{c_char, c_int, c_short, c_uchar, c_uint, c_void, CString};
use std::panic::catch_unwind;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use linkpulse_proto::{InputEvent, QualityPreset, VideoCodec};

use crate::apollo_http::{PairingCrypto, ServerInfo};
use crate::ffi;
use crate::StreamError;

pub use crate::ffi::{DR_NEED_IDR, DR_OK};

/// Default UDP video packet size for direct LAN links (matches `linkpulse-core` `LAN_MTU_PACKET_SIZE`).
pub const DEFAULT_LAN_MTU_PACKET_SIZE: u32 = 1392;
/// Default UDP video packet size for remote / tunnel links (avoids WAN fragmentation).
pub const DEFAULT_REMOTE_MTU_PACKET_SIZE: u32 = 1024;

/// Video renderer capabilities advertised to `moonlight-common-c`.
///
/// Matches upstream `moonlight-qt` (`vt_metal.mm` / `d3d11va.cpp`): deliberately disables
/// `CAPABILITY_REFERENCE_FRAME_INVALIDATION_AVC` (multi-ref H.264 RFI triggers corruption
/// on packet loss) while enabling HEVC and AV1 reference frame invalidation.
pub(crate) const VIDEO_RENDERER_CAPABILITIES: c_int = ffi::CAPABILITY_DIRECT_SUBMIT
    | ffi::CAPABILITY_REFERENCE_FRAME_INVALIDATION_HEVC
    | ffi::CAPABILITY_REFERENCE_FRAME_INVALIDATION_AV1;

/// Audio renderer capabilities advertised to `moonlight-common-c`.
///
/// Omits `CAPABILITY_DIRECT_SUBMIT` so Opus decoding or audio device hot-swaps never stall
/// `moonlight-common-c`'s UDP receive thread.
pub(crate) const AUDIO_RENDERER_CAPABILITIES: c_int =
    ffi::CAPABILITY_SUPPORTS_ARBITRARY_AUDIO_DURATION;

/// Computes the recommended streaming bitrate in kbps matching upstream Moonlight Qt's
/// `StreamingPreferences::getDefaultBitrate(width, height, fps, yuv444)`
/// (`streamingpreferences.cpp:367`):
///
/// - Linear scaling up to 60 FPS; non-linear `sqrt(fps / 60.0) * 60.0` scaling above 60 FPS.
/// - Piecewise linear pixel-count interpolation across standard 360p–4K anchors.
/// - Doubles bitrate when `yuv444` (4:4:4 chroma) is enabled.
pub fn recommended_bitrate_kbps(width: u32, height: u32, fps: u32, yuv444: bool) -> u32 {
    const RES_TABLE: [(u64, f64); 6] = [
        (640 * 360, 1.0),
        (854 * 480, 2.0),
        (1280 * 720, 5.0),
        (1920 * 1080, 10.0),
        (2560 * 1440, 20.0),
        (3840 * 2160, 40.0),
    ];

    let effective_fps = fps.max(1) as f64;
    let frame_rate_factor = if fps <= 60 {
        effective_fps / 30.0
    } else {
        ((effective_fps / 60.0).sqrt() * 60.0) / 30.0
    };

    let pixels = (width as u64).saturating_mul(height as u64);
    let mut resolution_factor = RES_TABLE[RES_TABLE.len() - 1].1;
    for (i, &(table_pixels, factor)) in RES_TABLE.iter().enumerate() {
        if pixels == table_pixels {
            resolution_factor = factor;
            break;
        } else if pixels < table_pixels {
            if i == 0 {
                resolution_factor = factor;
            } else {
                let (prev_pixels, prev_factor) = RES_TABLE[i - 1];
                let ratio = (pixels - prev_pixels) as f64 / (table_pixels - prev_pixels) as f64;
                resolution_factor = ratio * (factor - prev_factor) + prev_factor;
            }
            break;
        }
    }

    if yuv444 {
        resolution_factor *= 2.0;
    }

    ((resolution_factor * frame_rate_factor).round() as u32).max(1) * 1000
}

/// Video frame type passed to `VideoFrameSink::submit_decode_unit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoFrameType {
    PFrame,
    Idr,
}

impl VideoFrameType {
    pub fn from_ffi(frame_type: c_int) -> Self {
        if frame_type == ffi::FRAME_TYPE_IDR {
            Self::Idr
        } else {
            Self::PFrame
        }
    }

    pub fn is_idr(self) -> bool {
        matches!(self, Self::Idr)
    }
}

/// Negotiated video stream parameters reported by `DecoderRendererSetup`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VideoSetupInfo {
    pub video_format: i32,
    pub width: u32,
    pub height: u32,
    pub redraw_rate: u32,
}

/// Negotiated Opus audio configuration reported by `AudioRendererInit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpusAudioConfig {
    pub audio_configuration: i32,
    pub sample_rate: u32,
    pub channel_count: u32,
    pub streams: u32,
    pub coupled_streams: u32,
    pub samples_per_frame: u32,
    pub mapping: [u8; ffi::AUDIO_CONFIGURATION_MAX_CHANNEL_COUNT],
}

impl OpusAudioConfig {
    pub(crate) fn from_ffi(
        audio_configuration: c_int,
        cfg: &ffi::OpusMultistreamConfiguration,
    ) -> Self {
        Self {
            audio_configuration,
            sample_rate: cfg.sample_rate.max(0) as u32,
            channel_count: cfg.channel_count.max(0) as u32,
            streams: cfg.streams.max(0) as u32,
            coupled_streams: cfg.coupled_streams.max(0) as u32,
            samples_per_frame: cfg.samples_per_frame.max(0) as u32,
            mapping: cfg.mapping,
        }
    }
}

/// High-level stream configuration used by both `ApolloClient` and `MoonlightSession`.
#[derive(Debug, Clone)]
pub struct StreamConfig {
    pub host_addr: String,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub bitrate_kbps: u32,
    pub codec: VideoCodec,
    pub chroma_444: bool,
    pub audio_enabled: bool,
    pub virtual_display: bool,
    pub hdr: bool,
    pub packet_size: u32,
    pub streaming_remotely: i32,
    pub local_audio_play_mode: bool,
    /// Optional Windows/Apollo DPI display scale factor (`100..=300`, sent as `scaleFactor`).
    pub scale_factor: Option<u32>,
    /// Optional Apollo app UUID (sent as `appuuid` on `/launch` and `/resume`).
    pub app_uuid: Option<String>,
    /// Optional fractional refresh rate multiplied by 1000 (e.g. `59940` for 59.94 Hz).
    pub fractional_fps_x1000: Option<u32>,
    /// Whether this stream traverses a remote / P2P tunnel / relay path instead of direct LAN.
    pub is_remote: bool,
    /// Effective MTU video packet size (`1392` default for LAN, `1024` default for remote/tunnel).
    pub mtu_packet_size: u32,
}

impl StreamConfig {
    pub fn from_preset(host_addr: String, preset: QualityPreset) -> Self {
        match preset {
            QualityPreset::Smooth => Self {
                host_addr,
                width: 1920,
                height: 1080,
                fps: 60,
                bitrate_kbps: 15_000,
                codec: VideoCodec::Hevc,
                chroma_444: false,
                audio_enabled: true,
                virtual_display: true,
                hdr: false,
                packet_size: DEFAULT_LAN_MTU_PACKET_SIZE,
                streaming_remotely: ffi::STREAM_CFG_LOCAL,
                local_audio_play_mode: false,
                scale_factor: None,
                app_uuid: None,
                fractional_fps_x1000: None,
                is_remote: false,
                mtu_packet_size: DEFAULT_LAN_MTU_PACKET_SIZE,
            },
            QualityPreset::Balanced => Self {
                host_addr,
                width: 2560,
                height: 1440,
                fps: 60,
                bitrate_kbps: 35_000,
                codec: VideoCodec::Hevc,
                chroma_444: false,
                audio_enabled: true,
                virtual_display: true,
                hdr: false,
                packet_size: DEFAULT_LAN_MTU_PACKET_SIZE,
                streaming_remotely: ffi::STREAM_CFG_LOCAL,
                local_audio_play_mode: false,
                scale_factor: None,
                app_uuid: None,
                fractional_fps_x1000: None,
                is_remote: false,
                mtu_packet_size: DEFAULT_LAN_MTU_PACKET_SIZE,
            },
            QualityPreset::Original => Self {
                host_addr,
                width: 3840,
                height: 2160,
                fps: 120,
                bitrate_kbps: 90_000,
                codec: VideoCodec::Hevc,
                chroma_444: true,
                audio_enabled: true,
                virtual_display: true,
                hdr: false,
                packet_size: DEFAULT_LAN_MTU_PACKET_SIZE,
                streaming_remotely: ffi::STREAM_CFG_LOCAL,
                local_audio_play_mode: false,
                scale_factor: None,
                app_uuid: None,
                fractional_fps_x1000: None,
                is_remote: false,
                mtu_packet_size: DEFAULT_LAN_MTU_PACKET_SIZE,
            },
        }
    }

    /// Configures LAN vs remote/tunnel transport mode and MTU packet size in sync.
    pub fn with_remote_route(mut self, is_remote: bool, mtu_packet_size: Option<u32>) -> Self {
        let default_mtu = if is_remote {
            DEFAULT_REMOTE_MTU_PACKET_SIZE
        } else {
            DEFAULT_LAN_MTU_PACKET_SIZE
        };
        let mtu = mtu_packet_size.filter(|&v| v > 0).unwrap_or(default_mtu);
        self.is_remote = is_remote;
        self.mtu_packet_size = mtu;
        self.packet_size = mtu;
        self.streaming_remotely = if is_remote {
            ffi::STREAM_CFG_REMOTE
        } else {
            ffi::STREAM_CFG_LOCAL
        };
        self
    }

    /// Computes the `VIDEO_FORMAT_*` bitmask advertised in `STREAM_CONFIGURATION.supportedVideoFormats`.
    pub fn supported_video_formats(&self) -> c_int {
        match self.codec {
            VideoCodec::H264 => {
                let mut mask = ffi::VIDEO_FORMAT_H264;
                if self.chroma_444 {
                    mask |= ffi::VIDEO_FORMAT_H264_HIGH8_444;
                }
                mask
            }
            VideoCodec::Hevc => {
                let mut mask = ffi::VIDEO_FORMAT_H265 | ffi::VIDEO_FORMAT_H264;
                if self.hdr {
                    mask |= ffi::VIDEO_FORMAT_H265_MAIN10;
                }
                if self.chroma_444 {
                    mask |= ffi::VIDEO_FORMAT_H265_REXT8_444;
                    if self.hdr {
                        mask |= ffi::VIDEO_FORMAT_H265_REXT10_444;
                    }
                }
                mask
            }
            VideoCodec::Av1 => {
                let mut mask =
                    ffi::VIDEO_FORMAT_AV1_MAIN8 | ffi::VIDEO_FORMAT_H265 | ffi::VIDEO_FORMAT_H264;
                if self.hdr {
                    mask |= ffi::VIDEO_FORMAT_AV1_MAIN10 | ffi::VIDEO_FORMAT_H265_MAIN10;
                }
                if self.chroma_444 {
                    mask |= ffi::VIDEO_FORMAT_AV1_HIGH8_444 | ffi::VIDEO_FORMAT_H265_REXT8_444;
                    if self.hdr {
                        mask |=
                            ffi::VIDEO_FORMAT_AV1_HIGH10_444 | ffi::VIDEO_FORMAT_H265_REXT10_444;
                    }
                }
                mask
            }
        }
    }

    /// Builds a `moonlight-common-c` `STREAM_CONFIGURATION` struct.
    pub fn to_ffi_stream_configuration(
        &self,
        rikey: &[u8; 16],
        rikey_id: u32,
    ) -> ffi::StreamConfiguration {
        let mut cfg = ffi::StreamConfiguration::default();
        unsafe {
            ffi::LiInitializeStreamConfiguration(&mut cfg);
        }

        let (effective_fps, refresh_rate_x100) =
            if let Some(fps_x1000) = self.fractional_fps_x1000.filter(|&v| v > 0) {
                let rounded_fps = ((fps_x1000 + 500) / 1000).max(1);
                let rate_x100 = (fps_x1000 / 10).max(100);
                (rounded_fps, rate_x100)
            } else {
                (self.fps, self.fps * 100)
            };

        let streaming_remotely = if self.is_remote {
            ffi::STREAM_CFG_REMOTE
        } else if self.streaming_remotely != ffi::STREAM_CFG_LOCAL {
            self.streaming_remotely
        } else {
            ffi::STREAM_CFG_LOCAL
        };

        let effective_mtu = if self.mtu_packet_size != 0 {
            if self.is_remote && self.mtu_packet_size == DEFAULT_LAN_MTU_PACKET_SIZE {
                DEFAULT_REMOTE_MTU_PACKET_SIZE
            } else {
                self.mtu_packet_size
            }
        } else if self.packet_size != 0 {
            self.packet_size
        } else if self.is_remote {
            DEFAULT_REMOTE_MTU_PACKET_SIZE
        } else {
            DEFAULT_LAN_MTU_PACKET_SIZE
        };

        cfg.width = self.width as c_int;
        cfg.height = self.height as c_int;
        cfg.fps = effective_fps as c_int;
        cfg.bitrate = self.bitrate_kbps as c_int;
        cfg.packet_size = effective_mtu.max(512) as c_int;
        cfg.streaming_remotely = streaming_remotely;
        cfg.audio_configuration = ffi::AUDIO_CONFIGURATION_STEREO;
        cfg.supported_video_formats = self.supported_video_formats();
        cfg.client_refresh_rate_x100 = refresh_rate_x100 as c_int;
        cfg.color_space = if self.hdr {
            ffi::COLORSPACE_REC_2020
        } else {
            ffi::COLORSPACE_REC_709
        };
        cfg.color_range = ffi::COLOR_RANGE_LIMITED;
        cfg.encryption_flags = ffi::ENCFLG_ALL;

        for (dst, &src) in cfg.remote_input_aes_key.iter_mut().zip(rikey.iter()) {
            *dst = src as c_char;
        }
        let iv = PairingCrypto::rikey_id_to_aes_iv(rikey_id);
        for (dst, &src) in cfg.remote_input_aes_iv.iter_mut().zip(iv.iter()) {
            *dst = src as c_char;
        }

        cfg
    }
}

/// Live stream telemetry snapshot.
#[derive(Debug, Clone, Copy)]
pub struct StreamTelemetry {
    pub rtt_ms: u32,
    pub fps: u32,
    pub width: u32,
    pub height: u32,
    pub bitrate_kbps: u32,
}

/// Sink receiving reassembled Annex-B video decode units from `moonlight-common-c`.
pub trait VideoFrameSink: Send + Sync {
    fn setup(&self, _info: VideoSetupInfo) -> i32 {
        0
    }
    fn start(&self) {}
    fn stop(&self) {}
    fn cleanup(&self) {}
    /// Delivers a single contiguous Annex-B frame. Return `DR_OK` (`0`) on success
    /// or `DR_NEED_IDR` (`-1`) to request a keyframe from the host.
    fn submit_decode_unit(
        &self,
        video_format: i32,
        frame_type: VideoFrameType,
        payload: &[u8],
        pts_us: u64,
    ) -> i32;
}

/// Sink receiving Opus audio configuration and encoded Opus packets from `moonlight-common-c`.
pub trait AudioSampleSink: Send + Sync {
    fn setup(&self, _config: OpusAudioConfig) -> i32 {
        0
    }
    fn start(&self) {}
    fn stop(&self) {}
    fn cleanup(&self) {}
    /// Delivers an encoded Opus packet. An empty slice indicates packet loss concealment (PLC).
    fn submit_opus_packet(&self, payload: &[u8]);
}

/// Optional connection lifecycle listener wired to `CONNECTION_LISTENER_CALLBACKS`.
pub trait ConnectionEventListener: Send + Sync {
    fn stage_starting(&self, _stage: i32, _stage_name: &str) {}
    fn stage_complete(&self, _stage: i32, _stage_name: &str) {}
    fn stage_failed(&self, _stage: i32, _stage_name: &str, _error_code: i32) {}
    fn connection_started(&self) {}
    fn connection_terminated(&self, _error_code: i32) {}
    fn connection_status_update(&self, _status: i32) {}
    fn set_hdr_mode(&self, _hdr_enabled: bool) {}
}

struct ActiveCallbacks {
    video_sink: Arc<dyn VideoFrameSink>,
    audio_sink: Option<Arc<dyn AudioSampleSink>>,
    listener: Option<Arc<dyn ConnectionEventListener>>,
    negotiated_video_format: AtomicI32,
}

// `moonlight-common-c` maintains process-global stream state, so at most one
// active `MoonlightSession` may exist at a time.
static SESSION_GUARD: Mutex<bool> = Mutex::new(false);
static ACTIVE_CALLBACKS: RwLock<Option<Arc<ActiveCallbacks>>> = RwLock::new(None);

thread_local! {
    static FRAME_REASSEMBLY_BUF: RefCell<Vec<u8>> = RefCell::new(Vec::with_capacity(256 * 1024));
}

/// Reassembles a `DECODE_UNIT`'s linked `LENTRY` buffer chain into a single contiguous
/// Annex-B frame buffer `out`.
///
/// # Safety
/// `du` must have valid `buffer_list` pointers with valid `data` and `length` fields.
pub unsafe fn reassemble_decode_unit_into(du: &ffi::DecodeUnit, out: &mut Vec<u8>) -> usize {
    out.clear();
    if du.full_length > 0 {
        out.reserve(du.full_length as usize);
    }

    let mut entry = du.buffer_list;
    while !entry.is_null() {
        let e = &*entry;
        if !e.data.is_null() && e.length > 0 {
            let slice = std::slice::from_raw_parts(e.data as *const u8, e.length as usize);
            out.extend_from_slice(slice);
        }
        entry = e.next;
    }

    out.len()
}

/// Active `moonlight-common-c` streaming session. Automatically stops and cleans up on `Drop`.
pub struct MoonlightSession {
    active: AtomicBool,
    callbacks: Arc<ActiveCallbacks>,
    // Keep C strings alive for the lifetime of the session.
    _address: CString,
    _app_version: CString,
    _gfe_version: Option<CString>,
    _rtsp_url: Option<CString>,
}

impl MoonlightSession {
    /// Starts a live `moonlight-common-c` connection to the host using `LiStartConnection`.
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        server_info: &ServerInfo,
        rtsp_session_url: Option<&str>,
        config: &StreamConfig,
        rikey: [u8; 16],
        rikey_id: u32,
        video_sink: Arc<dyn VideoFrameSink>,
        audio_sink: Option<Arc<dyn AudioSampleSink>>,
        listener: Option<Arc<dyn ConnectionEventListener>>,
    ) -> Result<Self, StreamError> {
        // Acquire exclusive process-wide slot for moonlight-common-c.
        {
            let mut guard = SESSION_GUARD
                .lock()
                .map_err(|_| StreamError::ConnectionFailed("session mutex poisoned".into()))?;
            if *guard {
                return Err(StreamError::SessionAlreadyActive);
            }
            *guard = true;
        }

        let host_only = strip_port_from_addr(&config.host_addr);
        let address = match CString::new(host_only) {
            Ok(s) => s,
            Err(e) => {
                release_session_slot();
                return Err(StreamError::InvalidArgument(format!(
                    "invalid host address: {e}"
                )));
            }
        };
        let app_version = match CString::new(server_info.appversion.as_str()) {
            Ok(s) => s,
            Err(e) => {
                release_session_slot();
                return Err(StreamError::InvalidArgument(format!(
                    "invalid appversion: {e}"
                )));
            }
        };
        let gfe_version = if server_info.gfeversion.is_empty() {
            None
        } else {
            CString::new(server_info.gfeversion.as_str()).ok()
        };
        let rtsp_url = rtsp_session_url
            .filter(|s| !s.is_empty())
            .and_then(|s| CString::new(s).ok());

        let callbacks = Arc::new(ActiveCallbacks {
            video_sink,
            audio_sink: if config.audio_enabled {
                audio_sink
            } else {
                None
            },
            listener,
            negotiated_video_format: AtomicI32::new(0),
        });

        {
            let mut slot = ACTIVE_CALLBACKS
                .write()
                .map_err(|_| StreamError::ConnectionFailed("callbacks lock poisoned".into()))?;
            *slot = Some(Arc::clone(&callbacks));
        }

        let mut ffi_server_info = ffi::ServerInformation::default();
        let mut ffi_stream_cfg = config.to_ffi_stream_configuration(&rikey, rikey_id);
        let mut dr_callbacks = ffi::DecoderRendererCallbacks::default();
        let mut ar_callbacks = ffi::AudioRendererCallbacks::default();
        let mut cl_callbacks = ffi::ConnectionListenerCallbacks::default();

        unsafe {
            ffi::LiInitializeServerInformation(&mut ffi_server_info);
            ffi::LiInitializeVideoCallbacks(&mut dr_callbacks);
            ffi::LiInitializeAudioCallbacks(&mut ar_callbacks);
            ffi::LiInitializeConnectionCallbacks(&mut cl_callbacks);
        }

        ffi_server_info.address = address.as_ptr();
        ffi_server_info.server_info_app_version = app_version.as_ptr();
        ffi_server_info.server_info_gfe_version = gfe_version
            .as_ref()
            .map_or(std::ptr::null(), |s| s.as_ptr());
        ffi_server_info.rtsp_session_url =
            rtsp_url.as_ref().map_or(std::ptr::null(), |s| s.as_ptr());
        ffi_server_info.server_codec_mode_support = if server_info.server_codec_mode_support != 0 {
            server_info.server_codec_mode_support
        } else {
            ffi::SCM_H264 | ffi::SCM_HEVC
        };

        dr_callbacks.setup = Some(cb_video_setup);
        dr_callbacks.start = Some(cb_video_start);
        dr_callbacks.stop = Some(cb_video_stop);
        dr_callbacks.cleanup = Some(cb_video_cleanup);
        dr_callbacks.submit_decode_unit = Some(cb_video_submit_decode_unit);
        dr_callbacks.capabilities = VIDEO_RENDERER_CAPABILITIES;

        ar_callbacks.init = Some(cb_audio_init);
        ar_callbacks.start = Some(cb_audio_start);
        ar_callbacks.stop = Some(cb_audio_stop);
        ar_callbacks.cleanup = Some(cb_audio_cleanup);
        ar_callbacks.decode_and_play_sample = Some(cb_audio_decode_and_play);
        ar_callbacks.capabilities = AUDIO_RENDERER_CAPABILITIES;

        cl_callbacks.stage_starting = Some(cb_stage_starting);
        cl_callbacks.stage_complete = Some(cb_stage_complete);
        cl_callbacks.stage_failed = Some(cb_stage_failed);
        cl_callbacks.connection_started = Some(cb_connection_started);
        cl_callbacks.connection_terminated = Some(cb_connection_terminated);
        cl_callbacks.connection_status_update = Some(cb_connection_status_update);
        cl_callbacks.set_hdr_mode = Some(cb_set_hdr_mode);

        let err = unsafe {
            ffi::LiStartConnection(
                &mut ffi_server_info,
                &mut ffi_stream_cfg,
                &mut cl_callbacks,
                &mut dr_callbacks,
                &mut ar_callbacks,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                0,
            )
        };

        if err != 0 {
            if let Ok(mut slot) = ACTIVE_CALLBACKS.write() {
                *slot = None;
            }
            release_session_slot();
            return Err(StreamError::ConnectionFailed(format!(
                "LiStartConnection failed with code {err}"
            )));
        }

        Ok(Self {
            active: AtomicBool::new(true),
            callbacks,
            _address: address,
            _app_version: app_version,
            _gfe_version: gfe_version,
            _rtsp_url: rtsp_url,
        })
    }

    /// Returns true while the session has not been stopped.
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Returns the negotiated `VIDEO_FORMAT_*` code reported by `DecoderRendererSetup`.
    pub fn negotiated_video_format(&self) -> i32 {
        self.callbacks
            .negotiated_video_format
            .load(Ordering::Acquire)
    }

    /// Returns the current ENet estimated RTT in milliseconds, if connected.
    pub fn estimated_rtt_ms(&self) -> Option<u32> {
        self.estimated_rtt_info().map(|(rtt, _)| rtt)
    }

    /// Returns `(estimated_rtt_ms, estimated_rtt_variance_ms)` from ENet statistics.
    pub fn estimated_rtt_info(&self) -> Option<(u32, u32)> {
        if !self.is_active() {
            return None;
        }
        let mut rtt = 0u32;
        let mut variance = 0u32;
        let ok = unsafe { ffi::LiGetEstimatedRttInfo(&mut rtt, &mut variance) };
        if ok {
            Some((rtt, variance))
        } else {
            None
        }
    }

    /// Requests an IDR keyframe from the host.
    pub fn request_idr_frame(&self) {
        if self.is_active() {
            unsafe {
                ffi::LiRequestIdrFrame();
            }
        }
    }

    /// Dispatches a high-level `linkpulse_proto::InputEvent` over the Moonlight input stream.
    pub fn send_input_event(&self, event: &InputEvent) -> Result<(), StreamError> {
        match *event {
            InputEvent::MouseMoveRelative { dx, dy } => self.send_mouse_move(dx, dy),
            InputEvent::MouseButton { button, pressed } => self.send_mouse_button(button, pressed),
            InputEvent::MouseWheel { delta_x, delta_y } => {
                if delta_y != 0 {
                    self.send_high_res_scroll(delta_y)?;
                }
                if delta_x != 0 {
                    self.send_high_res_hscroll(delta_x)?;
                }
                Ok(())
            }
            InputEvent::Key { scancode, pressed } => {
                self.send_keyboard_vk(scancode as i16, pressed, 0)
            }
        }
    }

    /// Sends a relative mouse movement delta (`LiSendMouseMoveEvent`).
    pub fn send_mouse_move(&self, dx: i16, dy: i16) -> Result<(), StreamError> {
        self.ensure_active()?;
        let rc = unsafe { ffi::LiSendMouseMoveEvent(dx as c_short, dy as c_short) };
        map_input_rc("LiSendMouseMoveEvent", rc)
    }

    /// Sends an absolute mouse position in the reference video coordinate space
    /// (`LiSendMousePositionEvent`).
    pub fn send_mouse_position(
        &self,
        x: i16,
        y: i16,
        reference_width: i16,
        reference_height: i16,
    ) -> Result<(), StreamError> {
        self.ensure_active()?;
        let rc = unsafe {
            ffi::LiSendMousePositionEvent(
                x as c_short,
                y as c_short,
                reference_width as c_short,
                reference_height as c_short,
            )
        };
        map_input_rc("LiSendMousePositionEvent", rc)
    }

    /// Sends a mouse button press/release (`LiSendMouseButtonEvent`).
    ///
    /// `button` uses `BUTTON_LEFT` (1), `BUTTON_MIDDLE` (2), `BUTTON_RIGHT` (3),
    /// `BUTTON_X1` (4), or `BUTTON_X2` (5).
    pub fn send_mouse_button(&self, button: u8, pressed: bool) -> Result<(), StreamError> {
        self.ensure_active()?;
        let action = if pressed {
            ffi::BUTTON_ACTION_PRESS
        } else {
            ffi::BUTTON_ACTION_RELEASE
        };
        let rc = unsafe { ffi::LiSendMouseButtonEvent(action, button as c_int) };
        map_input_rc("LiSendMouseButtonEvent", rc)
    }

    /// Sends a high-resolution vertical scroll event (`LiSendHighResScrollEvent`).
    pub fn send_high_res_scroll(&self, delta_y: i16) -> Result<(), StreamError> {
        self.ensure_active()?;
        let rc = unsafe { ffi::LiSendHighResScrollEvent(delta_y as c_short) };
        map_input_rc("LiSendHighResScrollEvent", rc)
    }

    /// Sends a high-resolution horizontal scroll event (`LiSendHighResHScrollEvent`).
    pub fn send_high_res_hscroll(&self, delta_x: i16) -> Result<(), StreamError> {
        self.ensure_active()?;
        let rc = unsafe { ffi::LiSendHighResHScrollEvent(delta_x as c_short) };
        map_input_rc("LiSendHighResHScrollEvent", rc)
    }

    /// Sends a Win32 Virtual Key (`VK_*`) keyboard event (`LiSendKeyboardEvent`).
    pub fn send_keyboard_vk(
        &self,
        vk: i16,
        pressed: bool,
        modifiers: u8,
    ) -> Result<(), StreamError> {
        self.ensure_active()?;
        let action = if pressed {
            ffi::KEY_ACTION_DOWN
        } else {
            ffi::KEY_ACTION_UP
        };
        let rc = unsafe { ffi::LiSendKeyboardEvent(vk as c_short, action, modifiers as c_char) };
        map_input_rc("LiSendKeyboardEvent", rc)
    }

    /// Sends a UTF-8 text input event (`LiSendUtf8TextEvent`).
    pub fn send_utf8_text(&self, text: &str) -> Result<(), StreamError> {
        self.ensure_active()?;
        if text.is_empty() {
            return Ok(());
        }
        let len = c_uint::try_from(text.len()).map_err(|_| {
            StreamError::InvalidArgument("UTF-8 text input exceeds maximum C length".into())
        })?;
        let rc = unsafe { ffi::LiSendUtf8TextEvent(text.as_ptr() as *const c_char, len) };
        map_input_rc("LiSendUtf8TextEvent", rc)
    }

    /// Returns the host's extended feature flags (`LiGetHostFeatureFlags`, e.g. `LI_FF_PEN_TOUCH_EVENTS`).
    pub fn host_feature_flags(&self) -> u32 {
        if self.is_active() {
            unsafe { ffi::LiGetHostFeatureFlags() }
        } else {
            0
        }
    }

    /// Returns true if the remote host advertises native pen/multi-touch input support.
    pub fn supports_pen_touch_events(&self) -> bool {
        (self.host_feature_flags() & ffi::LI_FF_PEN_TOUCH_EVENTS) != 0
    }

    /// Sends a multi-touch input event (`LiSendTouchEvent`) using normalized `(0.0..=1.0)` video coordinates.
    #[allow(clippy::too_many_arguments)]
    pub fn send_touch_event(
        &self,
        event_type: u8,
        pointer_id: u32,
        x: f32,
        y: f32,
        pressure_or_distance: f32,
        contact_area_major: f32,
        contact_area_minor: f32,
        rotation: u16,
    ) -> Result<(), StreamError> {
        self.ensure_active()?;
        let rc = unsafe {
            ffi::LiSendTouchEvent(
                event_type,
                pointer_id,
                x,
                y,
                pressure_or_distance,
                contact_area_major,
                contact_area_minor,
                rotation,
            )
        };
        map_input_rc("LiSendTouchEvent", rc)
    }

    /// Sends a stylus/pen input event (`LiSendPenEvent`) using normalized `(0.0..=1.0)` video coordinates.
    #[allow(clippy::too_many_arguments)]
    pub fn send_pen_event(
        &self,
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
    ) -> Result<(), StreamError> {
        self.ensure_active()?;
        let rc = unsafe {
            ffi::LiSendPenEvent(
                event_type,
                tool_type,
                pen_buttons,
                x,
                y,
                pressure_or_distance,
                contact_area_major,
                contact_area_minor,
                rotation,
                tilt,
            )
        };
        map_input_rc("LiSendPenEvent", rc)
    }

    /// Notifies the remote host of a newly attached gamepad and its capabilities (`LiSendControllerArrivalEvent`).
    pub fn send_controller_arrival(
        &self,
        controller_number: u8,
        active_gamepad_mask: u16,
        controller_type: u8,
        supported_button_flags: u32,
        capabilities: u16,
    ) -> Result<(), StreamError> {
        self.ensure_active()?;
        let rc = unsafe {
            ffi::LiSendControllerArrivalEvent(
                controller_number,
                active_gamepad_mask,
                controller_type,
                supported_button_flags,
                capabilities,
            )
        };
        map_input_rc("LiSendControllerArrivalEvent", rc)
    }

    /// Sends a multi-controller gamepad state update (`LiSendMultiControllerEvent`).
    #[allow(clippy::too_many_arguments)]
    pub fn send_multi_controller_event(
        &self,
        controller_number: u8,
        active_gamepad_mask: u16,
        button_flags: i32,
        left_trigger: u8,
        right_trigger: u8,
        left_stick_x: i16,
        left_stick_y: i16,
        right_stick_x: i16,
        right_stick_y: i16,
    ) -> Result<(), StreamError> {
        self.ensure_active()?;
        let rc = unsafe {
            ffi::LiSendMultiControllerEvent(
                controller_number,
                active_gamepad_mask,
                button_flags as c_int,
                left_trigger as c_uchar,
                right_trigger as c_uchar,
                left_stick_x as c_short,
                left_stick_y as c_short,
                right_stick_x as c_short,
                right_stick_y as c_short,
            )
        };
        map_input_rc("LiSendMultiControllerEvent", rc)
    }

    /// Interrupts and cleanly stops the `moonlight-common-c` session (idempotent).
    pub fn stop(&self) {
        if self.active.swap(false, Ordering::AcqRel) {
            unsafe {
                ffi::LiInterruptConnection();
                ffi::LiStopConnection();
            }
            if let Ok(mut slot) = ACTIVE_CALLBACKS.write() {
                *slot = None;
            }
            release_session_slot();
        }
    }

    fn ensure_active(&self) -> Result<(), StreamError> {
        if self.is_active() {
            Ok(())
        } else {
            Err(StreamError::SessionNotActive)
        }
    }
}

impl Drop for MoonlightSession {
    fn drop(&mut self) {
        self.stop();
    }
}

fn release_session_slot() {
    if let Ok(mut guard) = SESSION_GUARD.lock() {
        *guard = false;
    }
}

fn map_input_rc(fn_name: &str, rc: c_int) -> Result<(), StreamError> {
    if rc == 0 {
        Ok(())
    } else if rc == ffi::LI_ERR_UNSUPPORTED {
        Err(StreamError::Unsupported(format!(
            "{fn_name} is not supported by remote host"
        )))
    } else {
        Err(StreamError::ConnectionFailed(format!(
            "{fn_name} failed with code {rc}"
        )))
    }
}

fn strip_port_from_addr(addr: &str) -> &str {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return &rest[..end];
        }
    }
    if trimmed.matches(':').count() == 1 {
        if let Some((host, _)) = trimmed.rsplit_once(':') {
            return host;
        }
    }
    trimmed
}

fn get_active_callbacks() -> Option<Arc<ActiveCallbacks>> {
    ACTIVE_CALLBACKS.read().ok().and_then(|g| g.clone())
}

// --- C callback trampolines (all panic-shielded via `catch_unwind`) ---

unsafe extern "C" fn cb_video_setup(
    video_format: c_int,
    width: c_int,
    height: c_int,
    redraw_rate: c_int,
    _context: *mut c_void,
    _dr_flags: c_int,
) -> c_int {
    catch_unwind(|| {
        if let Some(cbs) = get_active_callbacks() {
            cbs.negotiated_video_format
                .store(video_format, Ordering::Release);
            let info = VideoSetupInfo {
                video_format,
                width: width.max(0) as u32,
                height: height.max(0) as u32,
                redraw_rate: redraw_rate.max(0) as u32,
            };
            cbs.video_sink.setup(info)
        } else {
            0
        }
    })
    .unwrap_or(-1)
}

unsafe extern "C" fn cb_video_start() {
    let _ = catch_unwind(|| {
        if let Some(cbs) = get_active_callbacks() {
            cbs.video_sink.start();
        }
    });
}

unsafe extern "C" fn cb_video_stop() {
    let _ = catch_unwind(|| {
        if let Some(cbs) = get_active_callbacks() {
            cbs.video_sink.stop();
        }
    });
}

unsafe extern "C" fn cb_video_cleanup() {
    let _ = catch_unwind(|| {
        if let Some(cbs) = get_active_callbacks() {
            cbs.video_sink.cleanup();
        }
    });
}

unsafe extern "C" fn cb_video_submit_decode_unit(decode_unit: *mut ffi::DecodeUnit) -> c_int {
    if decode_unit.is_null() {
        return ffi::DR_OK;
    }

    catch_unwind(|| {
        let Some(cbs) = get_active_callbacks() else {
            return ffi::DR_OK;
        };
        let du = &*decode_unit;
        let video_format = cbs.negotiated_video_format.load(Ordering::Acquire);
        let frame_type = VideoFrameType::from_ffi(du.frame_type);
        let pts_us = du.presentation_time_us;

        FRAME_REASSEMBLY_BUF.with(|cell| {
            let mut buf = cell.borrow_mut();
            reassemble_decode_unit_into(du, &mut buf);
            cbs.video_sink
                .submit_decode_unit(video_format, frame_type, &buf, pts_us)
        })
    })
    .unwrap_or(ffi::DR_NEED_IDR)
}

unsafe extern "C" fn cb_audio_init(
    audio_configuration: c_int,
    opus_config: *const ffi::OpusMultistreamConfiguration,
    _context: *mut c_void,
    _ar_flags: c_int,
) -> c_int {
    catch_unwind(|| {
        let Some(cbs) = get_active_callbacks() else {
            return 0;
        };
        let Some(audio_sink) = &cbs.audio_sink else {
            return 0;
        };
        if opus_config.is_null() {
            return -1;
        }
        let cfg = OpusAudioConfig::from_ffi(audio_configuration, &*opus_config);
        audio_sink.setup(cfg)
    })
    .unwrap_or(-1)
}

unsafe extern "C" fn cb_audio_start() {
    let _ = catch_unwind(|| {
        if let Some(cbs) = get_active_callbacks() {
            if let Some(audio_sink) = &cbs.audio_sink {
                audio_sink.start();
            }
        }
    });
}

unsafe extern "C" fn cb_audio_stop() {
    let _ = catch_unwind(|| {
        if let Some(cbs) = get_active_callbacks() {
            if let Some(audio_sink) = &cbs.audio_sink {
                audio_sink.stop();
            }
        }
    });
}

unsafe extern "C" fn cb_audio_cleanup() {
    let _ = catch_unwind(|| {
        if let Some(cbs) = get_active_callbacks() {
            if let Some(audio_sink) = &cbs.audio_sink {
                audio_sink.cleanup();
            }
        }
    });
}

unsafe extern "C" fn cb_audio_decode_and_play(sample_data: *mut c_char, sample_length: c_int) {
    let _ = catch_unwind(|| {
        let Some(cbs) = get_active_callbacks() else {
            return;
        };
        let Some(audio_sink) = &cbs.audio_sink else {
            return;
        };
        let payload = if sample_data.is_null() || sample_length <= 0 {
            &[][..]
        } else {
            std::slice::from_raw_parts(sample_data as *const u8, sample_length as usize)
        };
        audio_sink.submit_opus_packet(payload);
    });
}

unsafe extern "C" fn cb_stage_starting(stage: c_int) {
    let _ = catch_unwind(|| {
        let name = ffi::stage_name(stage);
        tracing::debug!(stage, stage_name = name, "Moonlight stage starting");
        if let Some(cbs) = get_active_callbacks() {
            if let Some(listener) = &cbs.listener {
                listener.stage_starting(stage, name);
            }
        }
    });
}

unsafe extern "C" fn cb_stage_complete(stage: c_int) {
    let _ = catch_unwind(|| {
        let name = ffi::stage_name(stage);
        tracing::debug!(stage, stage_name = name, "Moonlight stage complete");
        if let Some(cbs) = get_active_callbacks() {
            if let Some(listener) = &cbs.listener {
                listener.stage_complete(stage, name);
            }
        }
    });
}

unsafe extern "C" fn cb_stage_failed(stage: c_int, error_code: c_int) {
    let _ = catch_unwind(|| {
        let name = ffi::stage_name(stage);
        tracing::warn!(stage, stage_name = name, error_code, "Moonlight stage failed");
        if let Some(cbs) = get_active_callbacks() {
            if let Some(listener) = &cbs.listener {
                listener.stage_failed(stage, name, error_code);
            }
        }
    });
}

unsafe extern "C" fn cb_connection_started() {
    let _ = catch_unwind(|| {
        tracing::info!("Moonlight streaming connection started");
        if let Some(cbs) = get_active_callbacks() {
            if let Some(listener) = &cbs.listener {
                listener.connection_started();
            }
        }
    });
}

unsafe extern "C" fn cb_connection_terminated(error_code: c_int) {
    let _ = catch_unwind(|| {
        tracing::info!(error_code, "Moonlight streaming connection terminated");
        if let Some(cbs) = get_active_callbacks() {
            if let Some(listener) = &cbs.listener {
                listener.connection_terminated(error_code);
            }
        }
    });
}

unsafe extern "C" fn cb_connection_status_update(status: c_int) {
    let _ = catch_unwind(|| {
        if let Some(cbs) = get_active_callbacks() {
            if let Some(listener) = &cbs.listener {
                listener.connection_status_update(status);
            }
        }
    });
}

unsafe extern "C" fn cb_set_hdr_mode(hdr_enabled: bool) {
    let _ = catch_unwind(|| {
        if let Some(cbs) = get_active_callbacks() {
            if let Some(listener) = &cbs.listener {
                listener.set_hdr_mode(hdr_enabled);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_port_handles_ipv4_ipv6_and_hostname() {
        assert_eq!(strip_port_from_addr("192.168.1.88:47989"), "192.168.1.88");
        assert_eq!(strip_port_from_addr("192.168.1.88"), "192.168.1.88");
        assert_eq!(strip_port_from_addr("[fe80::1]:47989"), "fe80::1");
        assert_eq!(strip_port_from_addr("fe80::1"), "fe80::1");
        assert_eq!(strip_port_from_addr("workstation.local:47989"), "workstation.local");
    }

    #[test]
    fn opus_audio_config_maps_from_ffi_struct() {
        let raw = ffi::OpusMultistreamConfiguration {
            sample_rate: 48_000,
            channel_count: 2,
            streams: 1,
            coupled_streams: 1,
            samples_per_frame: 240,
            mapping: [0, 1, 0, 0, 0, 0, 0, 0],
        };
        let cfg = OpusAudioConfig::from_ffi(ffi::AUDIO_CONFIGURATION_STEREO, &raw);
        assert_eq!(cfg.sample_rate, 48_000);
        assert_eq!(cfg.channel_count, 2);
        assert_eq!(cfg.streams, 1);
        assert_eq!(cfg.coupled_streams, 1);
        assert_eq!(cfg.samples_per_frame, 240);
        assert_eq!(&cfg.mapping[..2], &[0, 1]);
    }

    #[test]
    fn video_frame_type_conversion() {
        assert!(VideoFrameType::from_ffi(ffi::FRAME_TYPE_IDR).is_idr());
        assert!(!VideoFrameType::from_ffi(ffi::FRAME_TYPE_PFRAME).is_idr());
    }

    #[test]
    fn recommended_bitrate_matches_upstream_moonlight_qt() {
        // Exact anchor resolutions at 30 / 60 / 120 FPS (4:2:0)
        assert_eq!(recommended_bitrate_kbps(640, 360, 30, false), 1_000);
        assert_eq!(recommended_bitrate_kbps(854, 480, 60, false), 4_000);
        assert_eq!(recommended_bitrate_kbps(1280, 720, 30, false), 5_000);
        assert_eq!(recommended_bitrate_kbps(1280, 720, 60, false), 10_000);
        assert_eq!(recommended_bitrate_kbps(1920, 1080, 30, false), 10_000);
        assert_eq!(recommended_bitrate_kbps(1920, 1080, 60, false), 20_000);
        assert_eq!(recommended_bitrate_kbps(2560, 1440, 60, false), 40_000);
        assert_eq!(recommended_bitrate_kbps(3840, 2160, 60, false), 80_000);

        // Non-linear >60 FPS scaling: sqrt(fps / 60.0) * 60 / 30
        assert_eq!(recommended_bitrate_kbps(1920, 1080, 120, false), 28_000);
        assert_eq!(recommended_bitrate_kbps(2560, 1440, 120, false), 57_000);
        assert_eq!(recommended_bitrate_kbps(3840, 2160, 120, false), 113_000);

        // Linear interpolation between 720p (factor 5) and 1080p (factor 10):
        // 1600x900 -> ratio 0.45 -> factor 7.25 -> at 60fps: round(14.5) * 1000 = 15_000
        assert_eq!(recommended_bitrate_kbps(1600, 900, 60, false), 15_000);

        // Below-minimum and above-maximum resolution clamping
        assert_eq!(recommended_bitrate_kbps(320, 240, 30, false), 1_000);
        assert_eq!(recommended_bitrate_kbps(5120, 2880, 60, false), 80_000);

        // YUV 4:4:4 doubles bitrate
        assert_eq!(recommended_bitrate_kbps(1920, 1080, 60, true), 40_000);
        assert_eq!(recommended_bitrate_kbps(2560, 1440, 60, true), 80_000);
    }

    #[test]
    fn av1_supported_video_formats_includes_10bit_444_masks() {
        let mut cfg = StreamConfig::from_preset("192.168.1.88".into(), QualityPreset::Balanced);
        cfg.codec = VideoCodec::Av1;
        cfg.hdr = true;
        cfg.chroma_444 = true;

        let mask = cfg.supported_video_formats();
        assert_ne!(mask & ffi::VIDEO_FORMAT_AV1_MAIN8, 0);
        assert_ne!(mask & ffi::VIDEO_FORMAT_AV1_MAIN10, 0);
        assert_ne!(mask & ffi::VIDEO_FORMAT_AV1_HIGH8_444, 0);
        assert_ne!(mask & ffi::VIDEO_FORMAT_AV1_HIGH10_444, 0);
        assert_ne!(mask & ffi::VIDEO_FORMAT_H265_REXT8_444, 0);
        assert_ne!(mask & ffi::VIDEO_FORMAT_H265_REXT10_444, 0);
    }

    #[test]
    fn renderer_capabilities_disable_avc_rfi_and_audio_direct_submit() {
        assert_ne!(VIDEO_RENDERER_CAPABILITIES & ffi::CAPABILITY_DIRECT_SUBMIT, 0);
        assert_eq!(
            VIDEO_RENDERER_CAPABILITIES & ffi::CAPABILITY_REFERENCE_FRAME_INVALIDATION_AVC,
            0
        );
        assert_ne!(
            VIDEO_RENDERER_CAPABILITIES & ffi::CAPABILITY_REFERENCE_FRAME_INVALIDATION_HEVC,
            0
        );
        assert_ne!(
            VIDEO_RENDERER_CAPABILITIES & ffi::CAPABILITY_REFERENCE_FRAME_INVALIDATION_AV1,
            0
        );

        assert_eq!(AUDIO_RENDERER_CAPABILITIES & ffi::CAPABILITY_DIRECT_SUBMIT, 0);
        assert_ne!(
            AUDIO_RENDERER_CAPABILITIES & ffi::CAPABILITY_SUPPORTS_ARBITRARY_AUDIO_DURATION,
            0
        );
    }
}
