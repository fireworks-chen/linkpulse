//! Rust FFI bridge wrapping `moonlight-common-c` (with its bundled custom ENet submodule).
//!
//! Architecture lock (GPL-3.0):
//! - Always link against moonlight-common-c's bundled custom ENet, never system libenet.
//! - Decoded video NALUs / audio Opus frames are delivered directly to platform hardware
//!   decoders (D3D11VA/NVDEC, VideoToolbox, MediaCodec) with zero copy through WebView.

use linkpulse_proto::{QualityPreset, VideoCodec};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StreamError {
    #[error("stream backend not initialized yet (scheduled for Phase 2)")]
    NotImplemented,
    #[error("connection failed: {0}")]
    ConnectionFailed(String),
}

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
            },
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StreamTelemetry {
    pub rtt_ms: u32,
    pub fps: u32,
    pub width: u32,
    pub height: u32,
    pub bitrate_kbps: u32,
}

pub trait VideoFrameSink: Send + Sync {
    fn submit_decode_unit(&self, payload: &[u8], pts_us: u64);
}

pub trait AudioSampleSink: Send + Sync {
    fn submit_opus_packet(&self, payload: &[u8]);
}
