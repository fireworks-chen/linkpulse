//! Dual-engine zero-compile-dependency Windows hardware video decoder:
//!
//! 1. **Primary engine (FFmpeg 7.1 D3D11VA dynamic loader)**:
//!    Dynamically loads `avutil-59.dll` + `avcodec-61.dll` placed alongside the executable via
//!    Win32 `LoadLibraryW` / `GetProcAddress`. Supports H.264, HEVC 8-bit (NV12), HEVC 10-bit
//!    (P010), and AV1 with `AV_CODEC_FLAG_LOW_DELAY | AV_CODEC_FLAG_OUTPUT_CORRUPT` +
//!    `AV_CODEC_FLAG2_SHOW_ALL`, sharing the renderer's `ID3D11Device` for zero-copy
//!    `ID3D11Texture2D` + `array_slice` output (single-threaded on D3D11VA, multi-core slice
//!    threading on automatic software fallback, completely immune to missing Microsoft Store
//!    HEVC/AV1 extensions on clean Windows 11 installs!). Includes automatic `AVERROR(EAGAIN)`
//!    drain-and-resend and fatal decode flush + `NeedIdr` recovery.
//!
//! 2. **Built-in fallback engine (Windows Native Media Foundation H.264 MFT)**:
//!    When `avcodec-61.dll` is not present (e.g. dev builds or CI unit tests), automatically
//!    degrades to the OS-built-in `CLSID_CMSH264DecoderMFT` pinned onto a dedicated COM worker
//!    thread (`lp-win-mf-h264`) with `IMFDXGIDeviceManager` D3D11VA acceleration and
//!    `MF_LOW_LATENCY` / `CODECAPI_AVLowLatencyMode = TRUE`.

use std::ffi::{c_char, c_int, c_void, CString};
use std::mem::{offset_of, size_of, ManuallyDrop};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use windows::core::{GUID, Interface, PCSTR, PCWSTR};
use windows::Win32::Foundation::{
    FreeLibrary, HMODULE, REGDB_E_CLASSNOTREG, RPC_E_CHANGED_MODE, S_FALSE, S_OK,
};
use windows::Win32::Graphics::Direct3D11::{
    ID3D11Texture2D, ID3D11VideoDevice, D3D11_DECODER_PROFILE_H264_VLD_NOFGT,
    D3D11_DECODER_PROFILE_HEVC_VLD_MAIN, D3D11_DECODER_PROFILE_HEVC_VLD_MAIN10,
    D3D11_TEXTURE2D_DESC,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_FORMAT, DXGI_FORMAT_NV12, DXGI_FORMAT_P010,
};
use windows::Win32::Media::MediaFoundation::{
    IMF2DBuffer, IMFDXGIBuffer, IMFDXGIDeviceManager, IMFMediaType, IMFSample,
    IMFTransform, MFCreateDXGIDeviceManager, MFCreateMediaType, MFCreateMemoryBuffer,
    MFCreateSample, MFMediaType_Video, MFShutdown, MFStartup, MFVideoArea, MFVideoFormat_H264,
    MFVideoFormat_NV12, MFVideoInterlace_Progressive, CODECAPI_AVLowLatencyMode, MFSTARTUP_LITE,
    MFT_MESSAGE_COMMAND_FLUSH, MFT_MESSAGE_NOTIFY_BEGIN_STREAMING,
    MFT_MESSAGE_NOTIFY_START_OF_STREAM, MFT_MESSAGE_SET_D3D_MANAGER, MFT_OUTPUT_DATA_BUFFER,
    MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES, MFT_OUTPUT_STREAM_PROVIDES_SAMPLES, MF_E_NOTACCEPTING,
    MF_E_TRANSFORM_NEED_MORE_INPUT, MF_E_TRANSFORM_STREAM_CHANGE, MF_MT_FRAME_SIZE,
    MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE, MF_MT_MINIMUM_DISPLAY_APERTURE, MF_MT_SUBTYPE,
    MF_VERSION,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED,
};
use windows::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetProcAddress, LoadLibraryExW, LoadLibraryW,
    LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
};

use crate::annexb::{
    parse_access_unit, H264_NAL_PPS, H264_NAL_SPS, HEVC_NAL_PPS, HEVC_NAL_SPS, HEVC_NAL_VPS,
};
use crate::sys_windows::d3d11::{
    create_d3d11_device, d3d11_context_lock_cb, d3d11_context_unlock_cb, ColorMatrix, ColorRange,
    D3d11ContextLock, DecodedFrameSource, DecodedVideoFrame, FramePixelFormat, SendD3d11Device,
    SendD3d11Texture,
};
use crate::sys_windows::pacer::PACER_MAX_OUTSTANDING_FRAMES;
use crate::{LocalVideoDecoderCapabilities, NativePlayerError, NativeVideoCodec};

/// D3D11 AV1 Main Profile (8/10-bit 4:2:0) hardware decoder GUID (`d3d11.h`).
const D3D11_DECODER_PROFILE_AV1_VLD_PROFILE0: GUID =
    GUID::from_u128(0xb8be4ccb_cf53_46ba_8d59_d6b8a6da5d2a);
/// Extra hardware surfaces requested via FFmpeg `extra_hw_frames` AVOption so D3D11VA
/// `Texture2DArray` pools never starve while frames are pinned in `FramePacerQueue` + display.
const D3D11VA_EXTRA_HW_FRAMES: i64 = (PACER_MAX_OUTSTANDING_FRAMES + 2) as i64;
static NEXT_DECODER_POOL_GEN: AtomicU64 = AtomicU64::new(1);

fn next_decoder_pool_gen() -> u64 {
    NEXT_DECODER_POOL_GEN.fetch_add(1, Ordering::Relaxed)
}

/// Built-in Windows 10/11 H.264 Media Foundation Transform (`CLSID_CMSH264DecoderMFT`).
const CLSID_CMSH264_DECODER_MFT: GUID = GUID::from_u128(0x62ce7e72_4c71_4d20_b15d_452831a87d9d);
/// Media Foundation low-latency attribute (`MF_LOW_LATENCY`) that disables multi-frame decoder reordering/buffering.
const MF_LOW_LATENCY_ATTR: GUID = GUID::from_u128(0x9c27891a_ed7a_40e1_88e8_b22727a024ee);

const AV_INPUT_BUFFER_PADDING_SIZE: usize = 64;
pub(crate) const AV_CODEC_FLAG_OUTPUT_CORRUPT: i64 = 1 << 3;
const AV_CODEC_FLAG_LOW_DELAY: i64 = 1 << 19;
pub(crate) const AV_CODEC_FLAG2_SHOW_ALL: i64 = 1 << 22;
pub(crate) const FF_THREAD_SLICE: c_int = 2;
/// POSIX/MSVC `AVERROR(EAGAIN)` (`-11`): output queue full; drain frames then resend same packet.
pub(crate) const AVERROR_EAGAIN: c_int = -11;
/// `AVERROR_EOF = -MKTAG('E', 'O', 'F', ' ') = -0x20464F45 = -541478725`.
pub(crate) const AVERROR_EOF: c_int = -541_478_725;
const AV_PKT_FLAG_KEY: c_int = 0x0001;
const AV_NOPTS_VALUE: i64 = i64::MIN;
const AV_OPT_SEARCH_CHILDREN: c_int = 1;
/// Bounded retry cap for `AVERROR(EAGAIN)` send-packet resend loops to prevent infinite spins.
const MAX_EAGAIN_RETRIES: usize = 8;

/// Action to take after an `avcodec_receive_frame` return code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReceiveFrameStatus {
    FrameReady,
    DrainComplete,
    FatalNeedIdr,
}

#[inline]
pub(crate) fn classify_receive_frame_rc(rc: c_int) -> ReceiveFrameStatus {
    if rc >= 0 {
        ReceiveFrameStatus::FrameReady
    } else if rc == AVERROR_EAGAIN || rc == AVERROR_EOF {
        ReceiveFrameStatus::DrainComplete
    } else {
        ReceiveFrameStatus::FatalNeedIdr
    }
}

/// Strictly whitelists hardware D3D11 video texture formats supported by our planar YUV shader
/// pipeline (`NV12` 8-bit 4:2:0 and `P010` 10-bit 4:2:0).
///
/// Any other `DXGI_FORMAT` (such as `420_OPAQUE`, `AYUV`, `Y410`, `P016`, `YUY2`, `BGRA8`, or
/// `UNKNOWN`) is rejected immediately with `NativePlayerError::VideoDecodeFailed` instead of
/// silently casting the surface to `NV12`.
pub(crate) fn validate_dxgi_video_format(
    dxgi_format: DXGI_FORMAT,
) -> Result<FramePixelFormat, NativePlayerError> {
    match dxgi_format {
        DXGI_FORMAT_NV12 => Ok(FramePixelFormat::Nv12),
        DXGI_FORMAT_P010 => Ok(FramePixelFormat::P010),
        other => Err(NativePlayerError::VideoDecodeFailed(format!(
            "unsupported D3D11 video texture DXGI_FORMAT ({}); only DXGI_FORMAT_NV12 and DXGI_FORMAT_P010 are supported",
            other.0
        ))),
    }
}

/// Whitelisted FFmpeg software pixel formats that can be safely staged into our NV12/P010 pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SupportedSwPixelFormat {
    Nv12,
    P010Le,
    Yuv420p,
    Yuv420p10Le,
}

/// Runtime-resolved FFmpeg `AVPixelFormat` IDs used for strict whitelist classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FfmpegPixelFormatIds {
    pub d3d11: c_int,
    pub nv12: c_int,
    pub p010le: c_int,
    pub yuv420p: c_int,
    pub yuv420p10le: c_int,
}

/// Classification of an FFmpeg `AVFrame.format` against our strict whitelist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClassifiedFfmpegPixelFormat {
    D3d11Hardware,
    Software(SupportedSwPixelFormat),
}

/// Strictly validates an FFmpeg `AVFrame.format` against the allowed hardware/software whitelist.
/// Rejects negative or unsupported pixel format IDs with `NativePlayerError::VideoDecodeFailed`
/// so the caller can safely fall back instead of silently misinterpreting frame planes.
pub(crate) fn validate_ffmpeg_pixel_format(
    pix_fmt: c_int,
    ids: FfmpegPixelFormatIds,
) -> Result<ClassifiedFfmpegPixelFormat, NativePlayerError> {
    if pix_fmt < 0 {
        return Err(NativePlayerError::VideoDecodeFailed(format!(
            "invalid FFmpeg AVFrame pixel format id ({pix_fmt})"
        )));
    }
    if ids.d3d11 >= 0 && pix_fmt == ids.d3d11 {
        Ok(ClassifiedFfmpegPixelFormat::D3d11Hardware)
    } else if ids.nv12 >= 0 && pix_fmt == ids.nv12 {
        Ok(ClassifiedFfmpegPixelFormat::Software(
            SupportedSwPixelFormat::Nv12,
        ))
    } else if ids.p010le >= 0 && pix_fmt == ids.p010le {
        Ok(ClassifiedFfmpegPixelFormat::Software(
            SupportedSwPixelFormat::P010Le,
        ))
    } else if ids.yuv420p >= 0 && pix_fmt == ids.yuv420p {
        Ok(ClassifiedFfmpegPixelFormat::Software(
            SupportedSwPixelFormat::Yuv420p,
        ))
    } else if ids.yuv420p10le >= 0 && pix_fmt == ids.yuv420p10le {
        Ok(ClassifiedFfmpegPixelFormat::Software(
            SupportedSwPixelFormat::Yuv420p10Le,
        ))
    } else {
        Err(NativePlayerError::VideoDecodeFailed(format!(
            "unsupported FFmpeg pixel format id ({pix_fmt}); only D3D11(NV12/P010) and software NV12/P010LE/YUV420P/YUV420P10LE are supported"
        )))
    }
}

// FFmpeg 7.1 `AVColorRange` / `AVColorSpace` values (verified from `libavutil/pixfmt.h`).
const AVCOL_RANGE_JPEG: c_int = 2;
const AVCOL_SPC_BT470BG: c_int = 5;
const AVCOL_SPC_SMPTE170M: c_int = 6;
const AVCOL_SPC_BT2020_NCL: c_int = 9;
const AVCOL_SPC_BT2020_CL: c_int = 10;

// ============================================================================
// Exact FFmpeg 7.1 (libavcodec 61 / libavutil 59) x86_64 Windows LLP64 ABI types
// Verified field-for-field against FFmpeg `release/7.1` headers (`cl.exe`) AND
// validated both at compile time (below) and at runtime via `av_opt_find`!
// Strictly gated to 64-bit targets to prevent layout corruption on 32-bit builds.
// ============================================================================

#[cfg(target_pointer_width = "64")]
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct AvRational {
    pub num: c_int,
    pub den: c_int,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
pub(crate) struct AvBufferRef {
    pub buffer: *mut c_void,
    pub data: *mut u8,
    pub size: usize,
}

// FFmpeg 7.1 `AVSampleFormat` / `AVChannelOrder` values (verified from `libavutil/samplefmt.h` & `channel_layout.h`).
pub(crate) const AV_SAMPLE_FMT_S16: c_int = 1;
pub(crate) const AV_SAMPLE_FMT_FLT: c_int = 3;
pub(crate) const AV_SAMPLE_FMT_S16P: c_int = 6;
pub(crate) const AV_SAMPLE_FMT_FLTP: c_int = 8;
pub(crate) const AV_CHANNEL_ORDER_NATIVE: c_int = 1;
const AV_CH_LAYOUT_MONO: u64 = 0x4;
const AV_CH_LAYOUT_STEREO: u64 = 0x3;

#[cfg(target_pointer_width = "64")]
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct AvChannelLayout {
    pub order: c_int,
    pub nb_channels: c_int,
    pub u_mask_or_map: u64,
    pub opaque: *mut c_void,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
pub(crate) struct AvOption {
    pub name: *const c_char,
    pub help: *const c_char,
    pub offset: c_int,
    pub opt_type: c_int,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
pub(crate) struct AvHwDeviceContext71 {
    pub av_class: *const c_void,
    pub device_type: c_int,
    pub hwctx: *mut c_void,
    pub free: *const c_void,
    pub user_opaque: *mut c_void,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
pub(crate) struct AvD3d11VaDeviceContext {
    pub device: *mut c_void,
    pub device_context: *mut c_void,
    pub video_device: *mut c_void,
    pub video_context: *mut c_void,
    pub lock: *const c_void,
    pub unlock: *const c_void,
    pub lock_ctx: *mut c_void,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
pub(crate) struct AvPacket71 {
    pub buf: *mut AvBufferRef,
    pub pts: i64,
    pub dts: i64,
    pub data: *mut u8,
    pub size: c_int,
    pub stream_index: c_int,
    pub flags: c_int,
    pub side_data: *mut c_void,
    pub side_data_elems: c_int,
    pub duration: i64,
    pub pos: i64,
    pub opaque: *mut c_void,
    pub opaque_ref: *mut AvBufferRef,
    pub time_base: AvRational,
}

#[cfg(target_pointer_width = "64")]
#[repr(C)]
pub(crate) struct AvFrame71 {
    pub data: [*mut u8; 8],         // offset 0
    pub linesize: [c_int; 8],       // offset 64
    _pad_ext: [u8; 8],              // offset 96 (extended_data)
    pub width: c_int,               // offset 104
    pub height: c_int,              // offset 108
    pub nb_samples: c_int,          // offset 112
    pub format: c_int,              // offset 116
    _pad_mid: [u8; 176],            // offset 120..296
    pub color_range: c_int,         // offset 296
    _pad_color: [u8; 8],            // offset 300 (color_primaries, color_trc)
    pub colorspace: c_int,          // offset 308
    _pad_ch: [u8; 96],              // offset 312..408
    pub ch_layout: AvChannelLayout, // offset 408..432
}

#[cfg(target_pointer_width = "64")]
type AvGetFormatFn = unsafe extern "C" fn(ctx: *mut c_void, pix_fmts: *const c_int) -> c_int;

#[cfg(target_pointer_width = "64")]
#[repr(C)]
pub(crate) struct AvCodecContext71 {
    _pad_head: [u8; 48],                   // offset 0..48
    pub opaque: *mut c_void,               // offset 48
    _pad_br: [u8; 8],                      // offset 56 (bit_rate)
    pub flags: c_int,                      // offset 64
    pub flags2: c_int,                     // offset 68
    _pad_gf: [u8; 120],                    // offset 72..192
    pub get_format: Option<AvGetFormatFn>, // offset 192
    _pad_sr: [u8; 144],                    // offset 200..344
    pub sample_rate: c_int,                // offset 344
    pub sample_fmt: c_int,                 // offset 348
    pub ch_layout: AvChannelLayout,        // offset 352..376
    _pad_err: [u8; 152],                   // offset 376..528
    pub err_recognition: c_int,            // offset 528
    _pad_hw: [u8; 20],                     // offset 532..552
    pub hw_frames_ctx: *mut AvBufferRef,   // offset 552
    pub hw_device_ctx: *mut AvBufferRef,   // offset 560
    _pad_thr: [u8; 88],                    // offset 568..656
    pub thread_count: c_int,               // offset 656
    pub thread_type: c_int,                // offset 660
}

// Compile-time ABI layout verification for x86_64 Windows LLP64 FFmpeg 7.1 (`avutil-59` / `avcodec-61`).
#[cfg(target_pointer_width = "64")]
const _: () = {
    assert!(size_of::<usize>() == 8);
    assert!(size_of::<AvChannelLayout>() == 24);
    assert!(offset_of!(AvBufferRef, data) == 8);
    // Exact FFmpeg 7.1 (`libavutil 59`) `AVHWDeviceContext` & `AVD3D11VADeviceContext` ABI verification.
    assert!(size_of::<AvHwDeviceContext71>() == 40);
    assert!(offset_of!(AvHwDeviceContext71, av_class) == 0);
    assert!(offset_of!(AvHwDeviceContext71, device_type) == 8);
    assert!(offset_of!(AvHwDeviceContext71, hwctx) == 16);
    assert!(offset_of!(AvHwDeviceContext71, free) == 24);
    assert!(offset_of!(AvHwDeviceContext71, user_opaque) == 32);
    assert!(size_of::<AvD3d11VaDeviceContext>() == 56);
    assert!(offset_of!(AvD3d11VaDeviceContext, device) == 0);
    assert!(offset_of!(AvD3d11VaDeviceContext, device_context) == 8);
    assert!(offset_of!(AvD3d11VaDeviceContext, video_device) == 16);
    assert!(offset_of!(AvD3d11VaDeviceContext, video_context) == 24);
    assert!(offset_of!(AvD3d11VaDeviceContext, lock) == 32);
    assert!(offset_of!(AvD3d11VaDeviceContext, unlock) == 40);
    assert!(offset_of!(AvD3d11VaDeviceContext, lock_ctx) == 48);
    assert!(offset_of!(AvPacket71, data) == 24);
    assert!(offset_of!(AvPacket71, size) == 32);
    assert!(offset_of!(AvPacket71, flags) == 40);
    assert!(offset_of!(AvFrame71, data) == 0);
    assert!(offset_of!(AvFrame71, linesize) == 64);
    assert!(offset_of!(AvFrame71, width) == 104);
    assert!(offset_of!(AvFrame71, height) == 108);
    assert!(offset_of!(AvFrame71, nb_samples) == 112);
    assert!(offset_of!(AvFrame71, format) == 116);
    assert!(offset_of!(AvFrame71, color_range) == 296);
    assert!(offset_of!(AvFrame71, colorspace) == 308);
    assert!(offset_of!(AvFrame71, ch_layout) == 408);
    assert!(offset_of!(AvCodecContext71, opaque) == 48);
    assert!(offset_of!(AvCodecContext71, flags) == 64);
    assert!(offset_of!(AvCodecContext71, flags2) == 68);
    assert!(offset_of!(AvCodecContext71, get_format) == 192);
    assert!(offset_of!(AvCodecContext71, sample_rate) == 344);
    assert!(offset_of!(AvCodecContext71, sample_fmt) == 348);
    assert!(offset_of!(AvCodecContext71, ch_layout) == 352);
    assert!(offset_of!(AvCodecContext71, err_recognition) == 528);
    assert!(offset_of!(AvCodecContext71, hw_frames_ctx) == 552);
    assert!(offset_of!(AvCodecContext71, hw_device_ctx) == 560);
    assert!(offset_of!(AvCodecContext71, thread_count) == 656);
    assert!(offset_of!(AvCodecContext71, thread_type) == 660);
};

/// Dynamically resolved FFmpeg 7.1 (`avutil-59.dll` + `avcodec-61.dll`) symbol table.
#[cfg(target_pointer_width = "64")]
struct FfmpegApi {
    _avutil: HMODULE,
    _avcodec: HMODULE,
    // avutil-59
    avutil_version: unsafe extern "C" fn() -> u32,
    av_frame_alloc: unsafe extern "C" fn() -> *mut AvFrame71,
    av_frame_free: unsafe extern "C" fn(frame: *mut *mut AvFrame71),
    av_frame_unref: unsafe extern "C" fn(frame: *mut AvFrame71),
    av_frame_clone: unsafe extern "C" fn(src: *const AvFrame71) -> *mut AvFrame71,
    av_buffer_ref: unsafe extern "C" fn(buf: *mut AvBufferRef) -> *mut AvBufferRef,
    av_buffer_unref: unsafe extern "C" fn(buf: *mut *mut AvBufferRef),
    av_hwdevice_ctx_alloc: unsafe extern "C" fn(device_type: c_int) -> *mut AvBufferRef,
    av_hwdevice_ctx_init: unsafe extern "C" fn(ref_buf: *mut AvBufferRef) -> c_int,
    av_opt_find: unsafe extern "C" fn(
        obj: *mut c_void,
        name: *const c_char,
        unit: *const c_char,
        opt_flags: c_int,
        search_flags: c_int,
    ) -> *const AvOption,
    av_opt_set_int: unsafe extern "C" fn(
        obj: *mut c_void,
        name: *const c_char,
        val: i64,
        search_flags: c_int,
    ) -> c_int,
    // avcodec-61
    avcodec_version: unsafe extern "C" fn() -> u32,
    avcodec_find_decoder_by_name: unsafe extern "C" fn(name: *const c_char) -> *const c_void,
    avcodec_alloc_context3: unsafe extern "C" fn(codec: *const c_void) -> *mut AvCodecContext71,
    avcodec_free_context: unsafe extern "C" fn(avctx: *mut *mut AvCodecContext71),
    avcodec_open2: unsafe extern "C" fn(
        avctx: *mut AvCodecContext71,
        codec: *const c_void,
        options: *mut *mut c_void,
    ) -> c_int,
    avcodec_send_packet:
        unsafe extern "C" fn(avctx: *mut AvCodecContext71, avpkt: *const AvPacket71) -> c_int,
    avcodec_receive_frame:
        unsafe extern "C" fn(avctx: *mut AvCodecContext71, frame: *mut AvFrame71) -> c_int,
    avcodec_flush_buffers: unsafe extern "C" fn(avctx: *mut AvCodecContext71),
    av_packet_alloc: unsafe extern "C" fn() -> *mut AvPacket71,
    av_packet_free: unsafe extern "C" fn(pkt: *mut *mut AvPacket71),
    av_packet_unref: unsafe extern "C" fn(pkt: *mut AvPacket71),
    // Runtime-resolved pixel format and hwdevice IDs (never hardcoded!).
    pix_fmt_d3d11: c_int,
    pix_fmt_nv12: c_int,
    pix_fmt_p010le: c_int,
    pix_fmt_yuv420p: c_int,
    pix_fmt_yuv420p10le: c_int,
    hwdev_d3d11va: c_int,
}

#[cfg(target_pointer_width = "64")]
impl FfmpegApi {
    #[inline]
    fn pixel_format_ids(&self) -> FfmpegPixelFormatIds {
        FfmpegPixelFormatIds {
            d3d11: self.pix_fmt_d3d11,
            nv12: self.pix_fmt_nv12,
            p010le: self.pix_fmt_p010le,
            yuv420p: self.pix_fmt_yuv420p,
            yuv420p10le: self.pix_fmt_yuv420p10le,
        }
    }
}

// SAFETY: Loaded DLL handles and resolved C function pointers live for process lifetime (`OnceLock`).
#[cfg(target_pointer_width = "64")]
unsafe impl Send for FfmpegApi {}
#[cfg(target_pointer_width = "64")]
unsafe impl Sync for FfmpegApi {}

#[cfg(target_pointer_width = "64")]
static FFMPEG_API: OnceLock<Result<FfmpegApi, String>> = OnceLock::new();

#[cfg(target_pointer_width = "64")]
fn load_ffmpeg_api() -> Result<&'static FfmpegApi, &'static str> {
    FFMPEG_API
        .get_or_init(try_load_ffmpeg_dlls)
        .as_ref()
        .map_err(|s| s.as_str())
}

/// Returns whether FFmpeg 7.1 runtime DLLs (`avcodec-61.dll` + `avutil-59.dll`) are available.
pub fn is_ffmpeg_d3d11va_available() -> bool {
    #[cfg(target_pointer_width = "64")]
    {
        load_ffmpeg_api().is_ok()
    }
    #[cfg(not(target_pointer_width = "64"))]
    {
        false
    }
}

static LOCAL_DECODER_CAPS: OnceLock<LocalVideoDecoderCapabilities> = OnceLock::new();

/// Probes the local Windows GPU adapter's D3D11VA hardware decoder profiles + FFmpeg availability
/// + active shader pixel-format matrix once and caches the result (UU Remote `#9` pattern).
pub fn local_video_decoder_capabilities() -> LocalVideoDecoderCapabilities {
    *LOCAL_DECODER_CAPS.get_or_init(probe_local_video_decoder_capabilities)
}

fn probe_local_video_decoder_capabilities() -> LocalVideoDecoderCapabilities {
    let ffmpeg_available = is_ffmpeg_d3d11va_available();
    let mut has_hw_video_device = false;
    let mut hw_hevc_8 = false;
    let mut hw_hevc_10 = false;
    let mut hw_av1_8 = false;
    let mut hw_av1_10 = false;

    if let Ok((device, _ctx, is_warp)) = create_d3d11_device() {
        if !is_warp {
            if let Ok(video_dev) = device.cast::<ID3D11VideoDevice>() {
                has_hw_video_device = true;
                unsafe {
                    let count = video_dev.GetVideoDecoderProfileCount();
                    for idx in 0..count {
                        let Ok(profile) = video_dev.GetVideoDecoderProfile(idx) else {
                            continue;
                        };
                        let supports_fmt = |fmt: DXGI_FORMAT| -> bool {
                            video_dev
                                .CheckVideoDecoderFormat(&profile, fmt)
                                .map(|b| b.as_bool())
                                .unwrap_or(false)
                        };
                        if profile == D3D11_DECODER_PROFILE_HEVC_VLD_MAIN {
                            hw_hevc_8 |= supports_fmt(DXGI_FORMAT_NV12);
                        } else if profile == D3D11_DECODER_PROFILE_HEVC_VLD_MAIN10 {
                            hw_hevc_10 |= supports_fmt(DXGI_FORMAT_P010);
                        } else if profile == D3D11_DECODER_PROFILE_AV1_VLD_PROFILE0 {
                            hw_av1_8 |= supports_fmt(DXGI_FORMAT_NV12);
                            hw_av1_10 |= supports_fmt(DXGI_FORMAT_P010);
                        } else if profile == D3D11_DECODER_PROFILE_H264_VLD_NOFGT {
                            let _ = supports_fmt(DXGI_FORMAT_NV12);
                        }
                    }
                }
            }
        }
    }

    // H.264 is always supported via built-in Media Foundation MFT or FFmpeg.
    // HEVC 8-bit is enabled whenever FFmpeg is available (HW D3D11VA or slice-threaded SW fallback).
    // AV1 & 10-bit require HW profile on real GPUs to prevent unexpected 4K SW CPU spikes.
    let hevc_8bit = ffmpeg_available;
    let hevc_10bit = ffmpeg_available && (hw_hevc_10 || !has_hw_video_device);
    let av1_8bit = ffmpeg_available && (hw_av1_8 || !has_hw_video_device);
    let av1_10bit = ffmpeg_available && (hw_av1_10 || !has_hw_video_device);

    tracing::info!(
        ffmpeg_available,
        has_hw_video_device,
        hw_hevc_8,
        hw_hevc_10,
        hw_av1_8,
        hw_av1_10,
        "Probed local Windows GPU video decoder capabilities"
    );

    LocalVideoDecoderCapabilities {
        h264: true,
        hevc_8bit,
        hevc_10bit,
        av1_8bit,
        av1_10bit,
        // `shaders/nv12_p010.hlsl` and `validate_dxgi_video_format` currently support NV12/P010
        // only; truthfully gate 4:4:4 off until AYUV/Y410 shader support lands.
        yuv444_8bit: false,
        yuv444_10bit: false,
        hdr10: hevc_10bit || av1_10bit,
        ffmpeg_available,
    }
}

#[cfg(target_pointer_width = "64")]
fn candidate_dll_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(env_dir) = std::env::var("LINKPULSE_FFMPEG_DIR") {
        if !env_dir.trim().is_empty() {
            dirs.push(PathBuf::from(env_dir));
        }
    }
    let mut exe_buf = vec![0u16; 1024];
    let len = unsafe { GetModuleFileNameW(None, &mut exe_buf) } as usize;
    if len > 0 && len < exe_buf.len() {
        let exe_path = PathBuf::from(String::from_utf16_lossy(&exe_buf[..len]));
        if let Some(parent) = exe_path.parent() {
            dirs.push(parent.to_path_buf());
            dirs.push(parent.join("core"));
        }
    }
    dirs
}

#[cfg(target_pointer_width = "64")]
fn load_dll(name: &str) -> Result<HMODULE, String> {
    for dir in candidate_dll_dirs() {
        let full = dir.join(name);
        if full.exists() {
            let wide: Vec<u16> = full
                .as_os_str()
                .to_string_lossy()
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            if let Ok(hmod) = unsafe {
                LoadLibraryExW(
                    PCWSTR(wide.as_ptr()),
                    None,
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
                )
            } {
                return Ok(hmod);
            }
            if let Ok(hmod) = unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) } {
                return Ok(hmod);
            }
        }
    }
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe { LoadLibraryW(PCWSTR(wide.as_ptr())) }
        .map_err(|e| format!("{name} not found in executable directory or PATH ({e})"))
}

#[cfg(target_pointer_width = "64")]
unsafe fn resolve_sym<T: Copy>(hmod: HMODULE, name: &'static [u8]) -> Result<T, String> {
    debug_assert!(name.ends_with(b"\0"));
    let proc = GetProcAddress(hmod, PCSTR(name.as_ptr()));
    match proc {
        Some(f) => Ok(std::mem::transmute_copy(&f)),
        None => {
            let sym = std::str::from_utf8(&name[..name.len() - 1]).unwrap_or("?");
            Err(format!("missing FFmpeg export `{sym}`"))
        }
    }
}

#[cfg(target_pointer_width = "64")]
fn try_load_ffmpeg_dlls() -> Result<FfmpegApi, String> {
    let avutil = load_dll("avutil-59.dll")?;
    let avcodec = match load_dll("avcodec-61.dll") {
        Ok(h) => h,
        Err(err) => {
            unsafe {
                let _ = FreeLibrary(avutil);
            }
            return Err(err);
        }
    };

    let res = unsafe {
        (|| -> Result<FfmpegApi, String> {
            let avutil_version: unsafe extern "C" fn() -> u32 =
                resolve_sym(avutil, b"avutil_version\0")?;
            let avcodec_version: unsafe extern "C" fn() -> u32 =
                resolve_sym(avcodec, b"avcodec_version\0")?;

            let util_major = avutil_version() >> 16;
            let codec_major = avcodec_version() >> 16;
            if util_major != 59 || codec_major != 61 {
                return Err(format!(
                    "FFmpeg ABI version mismatch: expected avutil=59/avcodec=61, got {util_major}/{codec_major}"
                ));
            }

            let av_hwdevice_find_type_by_name: unsafe extern "C" fn(*const c_char) -> c_int =
                resolve_sym(avutil, b"av_hwdevice_find_type_by_name\0")?;
            let av_get_pix_fmt: unsafe extern "C" fn(*const c_char) -> c_int =
                resolve_sym(avutil, b"av_get_pix_fmt\0")?;

            let pix_fmt_d3d11 = av_get_pix_fmt(b"d3d11\0".as_ptr() as *const c_char);
            let pix_fmt_nv12 = av_get_pix_fmt(b"nv12\0".as_ptr() as *const c_char);
            let pix_fmt_p010le = av_get_pix_fmt(b"p010le\0".as_ptr() as *const c_char);
            let pix_fmt_yuv420p = av_get_pix_fmt(b"yuv420p\0".as_ptr() as *const c_char);
            let pix_fmt_yuv420p10le = av_get_pix_fmt(b"yuv420p10le\0".as_ptr() as *const c_char);
            let hwdev_d3d11va =
                av_hwdevice_find_type_by_name(b"d3d11va\0".as_ptr() as *const c_char);

            Ok(FfmpegApi {
                _avutil: avutil,
                _avcodec: avcodec,
                avutil_version,
                av_frame_alloc: resolve_sym(avutil, b"av_frame_alloc\0")?,
                av_frame_free: resolve_sym(avutil, b"av_frame_free\0")?,
                av_frame_unref: resolve_sym(avutil, b"av_frame_unref\0")?,
                av_frame_clone: resolve_sym(avutil, b"av_frame_clone\0")?,
                av_buffer_ref: resolve_sym(avutil, b"av_buffer_ref\0")?,
                av_buffer_unref: resolve_sym(avutil, b"av_buffer_unref\0")?,
                av_hwdevice_ctx_alloc: resolve_sym(avutil, b"av_hwdevice_ctx_alloc\0")?,
                av_hwdevice_ctx_init: resolve_sym(avutil, b"av_hwdevice_ctx_init\0")?,
                av_opt_find: resolve_sym(avutil, b"av_opt_find\0")?,
                av_opt_set_int: resolve_sym(avutil, b"av_opt_set_int\0")?,
                avcodec_version,
                avcodec_find_decoder_by_name: resolve_sym(
                    avcodec,
                    b"avcodec_find_decoder_by_name\0",
                )?,
                avcodec_alloc_context3: resolve_sym(avcodec, b"avcodec_alloc_context3\0")?,
                avcodec_free_context: resolve_sym(avcodec, b"avcodec_free_context\0")?,
                avcodec_open2: resolve_sym(avcodec, b"avcodec_open2\0")?,
                avcodec_send_packet: resolve_sym(avcodec, b"avcodec_send_packet\0")?,
                avcodec_receive_frame: resolve_sym(avcodec, b"avcodec_receive_frame\0")?,
                avcodec_flush_buffers: resolve_sym(avcodec, b"avcodec_flush_buffers\0")?,
                av_packet_alloc: resolve_sym(avcodec, b"av_packet_alloc\0")?,
                av_packet_free: resolve_sym(avcodec, b"av_packet_free\0")?,
                av_packet_unref: resolve_sym(avcodec, b"av_packet_unref\0")?,
                pix_fmt_d3d11,
                pix_fmt_nv12,
                pix_fmt_p010le,
                pix_fmt_yuv420p,
                pix_fmt_yuv420p10le,
                hwdev_d3d11va,
            })
        })()
    };

    if res.is_err() {
        unsafe {
            let _ = FreeLibrary(avcodec);
            let _ = FreeLibrary(avutil);
        }
    }
    res
}

/// RAII wrapper keeping a cloned `AVFrame` alive until the GPU renderer finishes drawing the
/// referenced D3D11VA `Texture2DArray` slice.
#[cfg(target_pointer_width = "64")]
struct FfmpegFrameKeepAlive {
    api: &'static FfmpegApi,
    frame: *mut AvFrame71,
}

#[cfg(target_pointer_width = "64")]
unsafe impl Send for FfmpegFrameKeepAlive {}
#[cfg(target_pointer_width = "64")]
unsafe impl Sync for FfmpegFrameKeepAlive {}

#[cfg(target_pointer_width = "64")]
impl Drop for FfmpegFrameKeepAlive {
    fn drop(&mut self) {
        if !self.frame.is_null() {
            unsafe {
                (self.api.av_frame_free)(&mut self.frame);
            }
        }
    }
}

/// Callback invoked by FFmpeg when negotiating output pixel formats: prefers `AV_PIX_FMT_D3D11`.
#[cfg(target_pointer_width = "64")]
unsafe extern "C" fn select_d3d11_pix_fmt(ctx: *mut c_void, mut pix_fmts: *const c_int) -> c_int {
    if ctx.is_null() || pix_fmts.is_null() {
        return -1;
    }
    let ctx_ref = &*(ctx as *const AvCodecContext71);
    let preferred = ctx_ref.opaque as isize as c_int;
    let first = *pix_fmts;
    while *pix_fmts != -1 {
        if *pix_fmts == preferred {
            return preferred;
        }
        pix_fmts = pix_fmts.add(1);
    }
    first
}

/// Drives an FFmpeg `avcodec_send_packet` + drain-all-frames loop with bounded `AVERROR(EAGAIN)`
/// resending so full output queues never cause an IDR/video or audio packet to be dropped.
#[cfg(target_pointer_width = "64")]
pub(crate) fn run_eagain_resend_loop<SendFn, DrainFn, ErrFn, E>(
    mut send_packet: SendFn,
    mut drain_frames: DrainFn,
    make_err: ErrFn,
) -> Result<(), E>
where
    SendFn: FnMut() -> c_int,
    DrainFn: FnMut() -> usize,
    ErrFn: Fn(String) -> E,
{
    for attempt in 0..=MAX_EAGAIN_RETRIES {
        let send_rc = send_packet();
        let packet_sent = if send_rc == 0 {
            true
        } else if send_rc == AVERROR_EAGAIN {
            false
        } else {
            return Err(make_err(format!("avcodec_send_packet failed (code {send_rc})")));
        };

        let drained = drain_frames();
        if packet_sent {
            return Ok(());
        }
        if drained == 0 || attempt == MAX_EAGAIN_RETRIES {
            return Err(make_err(format!(
                "avcodec_send_packet repeatedly returned AVERROR(EAGAIN) after {attempt} drain attempts"
            )));
        }
    }
    unreachable!()
}

/// Chained `AVHWDeviceContext.free` owner retaining the shared `Arc<D3d11ContextLock>` until
/// strictly AFTER FFmpeg finishes `device_uninit` and every derived `AVHWFramesContext` / cloned
/// `AVFrame` reference has been dropped (`#14` Phase 4).
#[cfg(target_pointer_width = "64")]
struct ChainedHwDeviceFreeState {
    _ctx_lock: Arc<D3d11ContextLock>,
    prev_free: *const c_void,
    prev_user_opaque: *mut c_void,
}

#[cfg(target_pointer_width = "64")]
unsafe extern "C" fn chained_hwdevice_free_cb(ctx: *mut AvHwDeviceContext71) {
    if ctx.is_null() {
        return;
    }
    let state_ptr = (*ctx).user_opaque as *mut ChainedHwDeviceFreeState;
    if state_ptr.is_null() {
        return;
    }
    let state = Box::from_raw(state_ptr);
    (*ctx).user_opaque = state.prev_user_opaque;
    (*ctx).free = state.prev_free;
    if !state.prev_free.is_null() {
        let prev_fn: unsafe extern "C" fn(*mut AvHwDeviceContext71) =
            std::mem::transmute(state.prev_free);
        prev_fn(ctx);
    }
    // `state._ctx_lock` drops strictly LAST, after `device_uninit` and any chained `prev_free`.
    drop(state);
}

/// Dynamic FFmpeg 7.1 D3D11VA (with automatic multi-core slice software fallback) decoder instance.
#[cfg(target_pointer_width = "64")]
struct FfmpegD3d11Decoder {
    api: &'static FfmpegApi,
    ctx: *mut AvCodecContext71,
    packet: *mut AvPacket71,
    frame: *mut AvFrame71,
    hw_device_ctx: *mut AvBufferRef,
    device_generation: u64,
    pool_gen: u64,
    padded_input: Vec<u8>,
    logged_first_frame: bool,
}

#[cfg(target_pointer_width = "64")]
unsafe impl Send for FfmpegD3d11Decoder {}

#[cfg(target_pointer_width = "64")]
impl FfmpegD3d11Decoder {
    fn new(
        api: &'static FfmpegApi,
        codec: NativeVideoCodec,
        d3d_device: &SendD3d11Device,
    ) -> Result<Self, NativePlayerError> {
        let names: &[&str] = match codec {
            NativeVideoCodec::H264 => &["h264"],
            NativeVideoCodec::Hevc => &["hevc"],
            NativeVideoCodec::Av1 => &["av1", "libdav1d"],
        };

        let mut av_codec = ptr::null();
        let mut chosen_name = "";
        for &name in names {
            let cname = CString::new(name).unwrap();
            let found = unsafe { (api.avcodec_find_decoder_by_name)(cname.as_ptr()) };
            if !found.is_null() {
                av_codec = found;
                chosen_name = name;
                break;
            }
        }
        if av_codec.is_null() {
            return Err(NativePlayerError::VideoDecodeFailed(format!(
                "FFmpeg avcodec-61.dll does not contain a decoder for {codec:?}"
            )));
        }

        unsafe {
            let ctx = (api.avcodec_alloc_context3)(av_codec);
            if ctx.is_null() {
                return Err(NativePlayerError::InitFailed(
                    "avcodec_alloc_context3 returned NULL".to_string(),
                ));
            }

            // Runtime ABI offset self-verification before touching struct fields directly!
            let abi_ok = Self::verify_avcodec_context_offsets(api, ctx);

            let mut hw_device_ctx: *mut AvBufferRef = ptr::null_mut();
            if abi_ok {
                (*ctx).flags |= (AV_CODEC_FLAG_LOW_DELAY | AV_CODEC_FLAG_OUTPUT_CORRUPT) as c_int;
                (*ctx).flags2 |= AV_CODEC_FLAG2_SHOW_ALL as c_int;

                // Attach shared ID3D11Device + Immediate Context + shared D3d11ContextLock for
                // synchronized D3D11VA zero-copy hardware decoding (`#14` Phase 4).
                if api.hwdev_d3d11va > 0 && api.pix_fmt_d3d11 >= 0 {
                    let alloc_hw = (api.av_hwdevice_ctx_alloc)(api.hwdev_d3d11va);
                    if !alloc_hw.is_null() {
                        let hw_dev = (*alloc_hw).data as *mut AvHwDeviceContext71;
                        if !hw_dev.is_null()
                            && (*hw_dev).device_type == api.hwdev_d3d11va
                            && !(*hw_dev).hwctx.is_null()
                        {
                            let d3d11_hw = (*hw_dev).hwctx as *mut AvD3d11VaDeviceContext;
                            let ctx_lock_arc = Arc::clone(d3d_device.context_lock());
                            let lock_ctx_ptr = Arc::as_ptr(&ctx_lock_arc) as *mut c_void;
                            let free_state = Box::new(ChainedHwDeviceFreeState {
                                _ctx_lock: ctx_lock_arc,
                                prev_free: (*hw_dev).free,
                                prev_user_opaque: (*hw_dev).user_opaque,
                            });
                            (*hw_dev).user_opaque = Box::into_raw(free_state) as *mut c_void;
                            (*hw_dev).free = chained_hwdevice_free_cb as *const c_void;

                            // Transfer owned AddRef'd ID3D11Device + Immediate ID3D11DeviceContext
                            // and wire shared CRITICAL_SECTION callbacks BEFORE `av_hwdevice_ctx_init`.
                            (*d3d11_hw).device = d3d_device.inner().clone().into_raw();
                            (*d3d11_hw).device_context = d3d_device.context().clone().into_raw();
                            (*d3d11_hw).lock = d3d11_context_lock_cb as *const c_void;
                            (*d3d11_hw).unlock = d3d11_context_unlock_cb as *const c_void;
                            (*d3d11_hw).lock_ctx = lock_ctx_ptr;

                            if (api.av_hwdevice_ctx_init)(alloc_hw) >= 0 {
                                (*ctx).hw_device_ctx = (api.av_buffer_ref)(alloc_hw);
                                (*ctx).opaque = api.pix_fmt_d3d11 as isize as *mut c_void;
                                (*ctx).get_format = Some(select_d3d11_pix_fmt);
                                // Reserve extra D3D11VA Texture2DArray surfaces for FramePacerQueue
                                // + active displayed frame so HEVC RFI / DPB pools never starve.
                                let extra_rc = (api.av_opt_set_int)(
                                    ctx as *mut c_void,
                                    b"extra_hw_frames\0".as_ptr() as *const c_char,
                                    D3D11VA_EXTRA_HW_FRAMES,
                                    0,
                                );
                                if extra_rc < 0 {
                                    tracing::warn!(
                                        extra_rc,
                                        "av_opt_set_int(extra_hw_frames) failed on D3D11VA context"
                                    );
                                }
                                hw_device_ctx = alloc_hw;
                                tracing::info!(
                                    codec = chosen_name,
                                    extra_hw_frames = D3D11VA_EXTRA_HW_FRAMES,
                                    "Initialized FFmpeg 7.1 D3D11VA zero-copy hardware decoder with shared context lock"
                                );
                            } else {
                                // `av_buffer_unref` invokes `device_uninit` + `chained_hwdevice_free_cb`.
                                let mut tmp = alloc_hw;
                                (api.av_buffer_unref)(&mut tmp);
                                tracing::warn!(
                                    codec = chosen_name,
                                    "FFmpeg D3D11VA hwdevice init failed; falling back to multi-core FFmpeg software decode"
                                );
                            }
                        } else {
                            let mut tmp = alloc_hw;
                            (api.av_buffer_unref)(&mut tmp);
                        }
                    }
                }

                if !hw_device_ctx.is_null() {
                    // Hardware D3D11VA: keep single-threaded for zero-buffering low latency.
                    (*ctx).thread_count = 1;
                    let _ = (api.av_opt_set_int)(
                        ctx as *mut c_void,
                        b"threads\0".as_ptr() as *const c_char,
                        1,
                        AV_OPT_SEARCH_CHILDREN,
                    );
                } else {
                    // Software fallback: unlock multi-core slice-level threading (zero extra frame delay).
                    (*ctx).thread_count = 0;
                    (*ctx).thread_type = FF_THREAD_SLICE;
                    let _ = (api.av_opt_set_int)(
                        ctx as *mut c_void,
                        b"threads\0".as_ptr() as *const c_char,
                        0,
                        AV_OPT_SEARCH_CHILDREN,
                    );
                    let _ = (api.av_opt_set_int)(
                        ctx as *mut c_void,
                        b"thread_type\0".as_ptr() as *const c_char,
                        FF_THREAD_SLICE as i64,
                        AV_OPT_SEARCH_CHILDREN,
                    );
                }
            } else {
                tracing::warn!(
                    "FFmpeg AVCodecContext ABI offset verification failed; opening software decode with multi-core slice threading"
                );
                let _ = (api.av_opt_set_int)(
                    ctx as *mut c_void,
                    b"threads\0".as_ptr() as *const c_char,
                    0,
                    AV_OPT_SEARCH_CHILDREN,
                );
                let _ = (api.av_opt_set_int)(
                    ctx as *mut c_void,
                    b"thread_type\0".as_ptr() as *const c_char,
                    FF_THREAD_SLICE as i64,
                    AV_OPT_SEARCH_CHILDREN,
                );
            }

            let open_rc = (api.avcodec_open2)(ctx, av_codec, ptr::null_mut());
            if open_rc < 0 {
                let mut ctx_ptr = ctx;
                (api.avcodec_free_context)(&mut ctx_ptr);
                if !hw_device_ctx.is_null() {
                    let mut tmp = hw_device_ctx;
                    (api.av_buffer_unref)(&mut tmp);
                }
                return Err(NativePlayerError::InitFailed(format!(
                    "avcodec_open2({chosen_name}) failed with code {open_rc}"
                )));
            }

            let packet = (api.av_packet_alloc)();
            let frame = (api.av_frame_alloc)();
            if packet.is_null() || frame.is_null() {
                if !packet.is_null() {
                    let mut p = packet;
                    (api.av_packet_free)(&mut p);
                }
                if !frame.is_null() {
                    let mut f = frame;
                    (api.av_frame_free)(&mut f);
                }
                let mut ctx_ptr = ctx;
                (api.avcodec_free_context)(&mut ctx_ptr);
                if !hw_device_ctx.is_null() {
                    let mut tmp = hw_device_ctx;
                    (api.av_buffer_unref)(&mut tmp);
                }
                return Err(NativePlayerError::InitFailed(
                    "av_packet_alloc / av_frame_alloc returned NULL".to_string(),
                ));
            }

            let _ = (api.avutil_version)();
            let _ = (api.avcodec_version)();

            Ok(Self {
                api,
                ctx,
                packet,
                frame,
                hw_device_ctx,
                device_generation: d3d_device.generation(),
                pool_gen: next_decoder_pool_gen(),
                padded_input: Vec::new(),
                logged_first_frame: false,
            })
        }
    }

    unsafe fn verify_avcodec_context_offsets(
        api: &'static FfmpegApi,
        ctx: *mut AvCodecContext71,
    ) -> bool {
        // NOTE: FFmpeg 7.1 exposes `err_recognition` through AVOption name `err_detect`!
        let checks: &[(&[u8], usize)] = &[
            (b"flags\0", offset_of!(AvCodecContext71, flags)),
            (b"flags2\0", offset_of!(AvCodecContext71, flags2)),
            (
                b"err_detect\0",
                offset_of!(AvCodecContext71, err_recognition),
            ),
            (b"threads\0", offset_of!(AvCodecContext71, thread_count)),
            (b"thread_type\0", offset_of!(AvCodecContext71, thread_type)),
        ];
        for &(opt_name, expected_offset) in checks {
            let opt = (api.av_opt_find)(
                ctx as *mut c_void,
                opt_name.as_ptr() as *const c_char,
                ptr::null(),
                0,
                0,
            );
            if opt.is_null() || (*opt).offset as usize != expected_offset {
                tracing::warn!(
                    opt = std::str::from_utf8(&opt_name[..opt_name.len() - 1]).unwrap_or("?"),
                    expected_offset,
                    actual_offset = if opt.is_null() { -1 } else { (*opt).offset },
                    "FFmpeg AVCodecContext ABI offset check mismatch"
                );
                return false;
            }
        }
        // Verify `extra_hw_frames` AVOption is exposed by this FFmpeg build before configuring it.
        let extra_opt = (api.av_opt_find)(
            ctx as *mut c_void,
            b"extra_hw_frames\0".as_ptr() as *const c_char,
            ptr::null(),
            0,
            0,
        );
        if extra_opt.is_null() {
            tracing::warn!("FFmpeg AVCodecContext missing `extra_hw_frames` AVOption");
            return false;
        }
        true
    }

    fn decode(
        &mut self,
        data: &[u8],
        padded_ptr: Option<*const u8>,
        is_idr: bool,
        pts_us: u64,
        host_processing_latency_100us: u16,
    ) -> Result<Option<DecodedVideoFrame>, NativePlayerError> {
        if data.is_empty() {
            return Ok(None);
        }

        // Zero-copy path when caller already provided an `AV_INPUT_BUFFER_PADDING_SIZE`-padded
        // `PaddedAccessUnit` (eliminates per-frame memcpy on `VideoDecodeThread`); falls back to
        // internal `self.padded_input` when called with raw unpadded slices.
        let input_ptr: *mut u8 = if let Some(ptr_const) = padded_ptr {
            ptr_const as *mut u8
        } else {
            self.padded_input.clear();
            self.padded_input
                .reserve(data.len() + AV_INPUT_BUFFER_PADDING_SIZE);
            self.padded_input.extend_from_slice(data);
            self.padded_input
                .resize(data.len() + AV_INPUT_BUFFER_PADDING_SIZE, 0);
            self.padded_input.as_mut_ptr()
        };

        unsafe {
            let mut latest: Option<DecodedVideoFrame> = None;
            let mut fatal_recv_rc: Option<c_int> = None;
            let mut format_err: Option<NativePlayerError> = None;
            let api = self.api;
            let ctx = self.ctx;
            let packet = self.packet;
            let frame = self.frame;
            let data_len = data.len() as c_int;
            let flags = if is_idr { AV_PKT_FLAG_KEY } else { 0 };

            let loop_res = run_eagain_resend_loop(
                || {
                    (api.av_packet_unref)(packet);
                    (*packet).data = input_ptr;
                    (*packet).size = data_len;
                    (*packet).pts = pts_us as i64;
                    (*packet).dts = AV_NOPTS_VALUE;
                    (*packet).flags = flags;
                    let send_rc = (api.avcodec_send_packet)(ctx, packet);
                    (*packet).data = ptr::null_mut();
                    (*packet).size = 0;
                    send_rc
                },
                || {
                    let mut drained = 0usize;
                    loop {
                        let recv_rc = (api.avcodec_receive_frame)(ctx, frame);
                        match classify_receive_frame_rc(recv_rc) {
                            ReceiveFrameStatus::FrameReady => {
                                drained += 1;
                                match self.extract_frame(pts_us, host_processing_latency_100us) {
                                    Ok(Some(decoded)) => {
                                        if !self.logged_first_frame {
                                            self.logged_first_frame = true;
                                            let zero_copy = matches!(
                                                decoded.source,
                                                DecodedFrameSource::D3d11Texture { .. }
                                            );
                                            tracing::info!(
                                                width = decoded.width,
                                                height = decoded.height,
                                                format = ?decoded.format,
                                                d3d11_zero_copy = zero_copy,
                                                "FFmpeg 7.1 D3D11VA decoded first frame"
                                            );
                                        }
                                        latest = Some(decoded);
                                    }
                                    Ok(None) => {}
                                    Err(err) => {
                                        (api.av_frame_unref)(frame);
                                        format_err = Some(err);
                                        return 0;
                                    }
                                }
                                (api.av_frame_unref)(frame);
                            }
                            ReceiveFrameStatus::DrainComplete => break,
                            ReceiveFrameStatus::FatalNeedIdr => {
                                fatal_recv_rc = Some(recv_rc);
                                return 0;
                            }
                        }
                    }
                    drained
                },
                |msg| msg,
            );

            if let Some(err) = format_err {
                tracing::warn!(
                    error = %err,
                    "FFmpeg decoded frame failed strict pixel format whitelist; returning VideoDecodeFailed"
                );
                return Err(err);
            }
            if let Some(recv_rc) = fatal_recv_rc {
                tracing::warn!(
                    recv_rc,
                    "avcodec_receive_frame failed; flushing decoder buffers and requesting IDR"
                );
                (api.avcodec_flush_buffers)(ctx);
                return Err(NativePlayerError::NeedIdr);
            }
            if let Err(err_msg) = loop_res {
                tracing::warn!(
                    detail = %err_msg,
                    "avcodec_send_packet failed; flushing decoder buffers and requesting IDR"
                );
                (api.avcodec_flush_buffers)(ctx);
                return Err(NativePlayerError::NeedIdr);
            }

            Ok(latest)
        }
    }

    unsafe fn extract_frame(
        &self,
        pts_us: u64,
        host_processing_latency_100us: u16,
    ) -> Result<Option<DecodedVideoFrame>, NativePlayerError> {
        let f = &*self.frame;
        if f.width <= 0 || f.height <= 0 {
            return Ok(None);
        }
        let width = f.width as u32;
        let height = f.height as u32;
        let color_range = if f.color_range == AVCOL_RANGE_JPEG {
            ColorRange::Full
        } else {
            ColorRange::Limited
        };
        let color_matrix = match f.colorspace {
            AVCOL_SPC_BT470BG | AVCOL_SPC_SMPTE170M => ColorMatrix::Bt601,
            AVCOL_SPC_BT2020_NCL | AVCOL_SPC_BT2020_CL => ColorMatrix::Bt2020,
            _ => ColorMatrix::Bt709,
        };

        match validate_ffmpeg_pixel_format(f.format, self.api.pixel_format_ids())? {
            // Zero-copy D3D11VA hardware surface path (`AV_PIX_FMT_D3D11`).
            ClassifiedFfmpegPixelFormat::D3d11Hardware => {
                let tex_raw = f.data[0] as *mut c_void;
                if tex_raw.is_null() {
                    return Err(NativePlayerError::VideoDecodeFailed(
                        "FFmpeg D3D11VA frame has null ID3D11Texture2D pointer".to_string(),
                    ));
                }
                let slice_idx = f.data[1] as usize as u32;
                let borrowed = ID3D11Texture2D::from_raw_borrowed(&tex_raw).ok_or_else(|| {
                    NativePlayerError::VideoDecodeFailed(
                        "FFmpeg D3D11VA frame texture pointer could not be borrowed".to_string(),
                    )
                })?;
                let texture = borrowed.clone();

                let mut desc = D3D11_TEXTURE2D_DESC::default();
                texture.GetDesc(&mut desc);
                let format = validate_dxgi_video_format(desc.Format)?;

                let cloned_frame = (self.api.av_frame_clone)(self.frame);
                if cloned_frame.is_null() {
                    return Err(NativePlayerError::VideoDecodeFailed(
                        "av_frame_clone returned NULL for D3D11VA surface".to_string(),
                    ));
                }

                Ok(Some(DecodedVideoFrame {
                    width,
                    height,
                    format,
                    color_matrix,
                    color_range,
                    source: DecodedFrameSource::D3d11Texture {
                        texture: SendD3d11Texture::new(texture),
                        array_slice: slice_idx,
                        _keep_alive: Box::new(FfmpegFrameKeepAlive {
                            api: self.api,
                            frame: cloned_frame,
                        }),
                    },
                    pts_us,
                    host_processing_latency_100us,
                    decode_done_at: Some(Instant::now()),
                    device_generation: self.device_generation,
                    decoder_pool_gen: self.pool_gen,
                }))
            }

            // Whitelisted software decode paths (NV12, P010LE, YUV420P, YUV420P10LE).
            ClassifiedFfmpegPixelFormat::Software(SupportedSwPixelFormat::Nv12) => {
                let w = width as usize;
                let h = height as usize;
                let uv_w = (w + 1) / 2;
                let uv_h = (h + 1) / 2;
                let y_stride = f.linesize[0].max(0) as usize;
                let uv_stride = f.linesize[1].max(0) as usize;
                if f.data[0].is_null()
                    || f.data[1].is_null()
                    || y_stride < w
                    || uv_stride < uv_w * 2
                {
                    return Err(NativePlayerError::VideoDecodeFailed(
                        "FFmpeg NV12 software frame has invalid plane pointer or stride".to_string(),
                    ));
                }
                let y_len = y_stride * h;
                let uv_len = uv_stride * uv_h;
                let y_plane = std::slice::from_raw_parts(f.data[0], y_len).to_vec();
                let uv_plane = std::slice::from_raw_parts(f.data[1], uv_len).to_vec();
                Ok(Some(DecodedVideoFrame {
                    width,
                    height,
                    format: FramePixelFormat::Nv12,
                    color_matrix,
                    color_range,
                    source: DecodedFrameSource::CpuPlanes {
                        y_plane,
                        y_stride,
                        uv_plane,
                        uv_stride,
                    },
                    pts_us,
                    host_processing_latency_100us,
                    decode_done_at: Some(Instant::now()),
                    device_generation: 0,
                    decoder_pool_gen: self.pool_gen,
                }))
            }

            ClassifiedFfmpegPixelFormat::Software(SupportedSwPixelFormat::P010Le) => {
                let w = width as usize;
                let h = height as usize;
                let uv_w = (w + 1) / 2;
                let uv_h = (h + 1) / 2;
                let y_stride = f.linesize[0].max(0) as usize;
                let uv_stride = f.linesize[1].max(0) as usize;
                if f.data[0].is_null()
                    || f.data[1].is_null()
                    || y_stride < w * 2
                    || uv_stride < uv_w * 4
                {
                    return Err(NativePlayerError::VideoDecodeFailed(
                        "FFmpeg P010LE software frame has invalid plane pointer or stride"
                            .to_string(),
                    ));
                }
                let y_len = y_stride * h;
                let uv_len = uv_stride * uv_h;
                let y_plane = std::slice::from_raw_parts(f.data[0], y_len).to_vec();
                let uv_plane = std::slice::from_raw_parts(f.data[1], uv_len).to_vec();
                Ok(Some(DecodedVideoFrame {
                    width,
                    height,
                    format: FramePixelFormat::P010,
                    color_matrix,
                    color_range,
                    source: DecodedFrameSource::CpuPlanes {
                        y_plane,
                        y_stride,
                        uv_plane,
                        uv_stride,
                    },
                    pts_us,
                    host_processing_latency_100us,
                    decode_done_at: Some(Instant::now()),
                    device_generation: 0,
                    decoder_pool_gen: self.pool_gen,
                }))
            }

            ClassifiedFfmpegPixelFormat::Software(SupportedSwPixelFormat::Yuv420p) => {
                let w = width as usize;
                let h = height as usize;
                let uv_w = (w + 1) / 2;
                let uv_h = (h + 1) / 2;
                let y_src_stride = f.linesize[0].max(0) as usize;
                let u_src_stride = f.linesize[1].max(0) as usize;
                let v_src_stride = f.linesize[2].max(0) as usize;
                if f.data[0].is_null()
                    || f.data[1].is_null()
                    || f.data[2].is_null()
                    || y_src_stride < w
                    || u_src_stride < uv_w
                    || v_src_stride < uv_w
                {
                    return Err(NativePlayerError::VideoDecodeFailed(
                        "FFmpeg YUV420P software frame has invalid plane pointer or stride"
                            .to_string(),
                    ));
                }

                let mut y_plane = vec![0u8; w * h];
                for row in 0..h {
                    ptr::copy_nonoverlapping(
                        f.data[0].add(row * y_src_stride),
                        y_plane.as_mut_ptr().add(row * w),
                        w,
                    );
                }
                let mut uv_plane = vec![128u8; uv_w * 2 * uv_h];
                for row in 0..uv_h {
                    let u_row =
                        std::slice::from_raw_parts(f.data[1].add(row * u_src_stride), uv_w);
                    let v_row =
                        std::slice::from_raw_parts(f.data[2].add(row * v_src_stride), uv_w);
                    let dst = &mut uv_plane[row * uv_w * 2..(row + 1) * uv_w * 2];
                    for x in 0..uv_w {
                        dst[x * 2] = u_row[x];
                        dst[x * 2 + 1] = v_row[x];
                    }
                }
                Ok(Some(DecodedVideoFrame {
                    width,
                    height,
                    format: FramePixelFormat::Nv12,
                    color_matrix,
                    color_range,
                    source: DecodedFrameSource::CpuPlanes {
                        y_plane,
                        y_stride: w,
                        uv_plane,
                        uv_stride: uv_w * 2,
                    },
                    pts_us,
                    host_processing_latency_100us,
                    decode_done_at: Some(Instant::now()),
                    device_generation: 0,
                    decoder_pool_gen: self.pool_gen,
                }))
            }

            ClassifiedFfmpegPixelFormat::Software(SupportedSwPixelFormat::Yuv420p10Le) => {
                let w = width as usize;
                let h = height as usize;
                let uv_w = (w + 1) / 2;
                let uv_h = (h + 1) / 2;
                let y_src_stride = f.linesize[0].max(0) as usize;
                let u_src_stride = f.linesize[1].max(0) as usize;
                let v_src_stride = f.linesize[2].max(0) as usize;
                if f.data[0].is_null()
                    || f.data[1].is_null()
                    || f.data[2].is_null()
                    || y_src_stride < w * 2
                    || u_src_stride < uv_w * 2
                    || v_src_stride < uv_w * 2
                {
                    return Err(NativePlayerError::VideoDecodeFailed(
                        "FFmpeg YUV420P10LE software frame has invalid plane pointer or stride"
                            .to_string(),
                    ));
                }

                // Convert LSB 10-bit YUV420P10LE to MSB-aligned P010 (shift left by 6).
                let mut y_plane = vec![0u8; w * 2 * h];
                for row in 0..h {
                    let src = std::slice::from_raw_parts(
                        f.data[0].add(row * y_src_stride) as *const u16,
                        w,
                    );
                    let dst = std::slice::from_raw_parts_mut(
                        y_plane.as_mut_ptr().add(row * w * 2) as *mut u16,
                        w,
                    );
                    for x in 0..w {
                        dst[x] = src[x] << 6;
                    }
                }
                let mut uv_plane = vec![0u8; uv_w * 4 * uv_h];
                for row in 0..uv_h {
                    let u_row = std::slice::from_raw_parts(
                        f.data[1].add(row * u_src_stride) as *const u16,
                        uv_w,
                    );
                    let v_row = std::slice::from_raw_parts(
                        f.data[2].add(row * v_src_stride) as *const u16,
                        uv_w,
                    );
                    let dst = std::slice::from_raw_parts_mut(
                        uv_plane.as_mut_ptr().add(row * uv_w * 4) as *mut u16,
                        uv_w * 2,
                    );
                    for x in 0..uv_w {
                        dst[x * 2] = u_row[x] << 6;
                        dst[x * 2 + 1] = v_row[x] << 6;
                    }
                }
                Ok(Some(DecodedVideoFrame {
                    width,
                    height,
                    format: FramePixelFormat::P010,
                    color_matrix,
                    color_range,
                    source: DecodedFrameSource::CpuPlanes {
                        y_plane,
                        y_stride: w * 2,
                        uv_plane,
                        uv_stride: uv_w * 4,
                    },
                    pts_us,
                    host_processing_latency_100us,
                    decode_done_at: Some(Instant::now()),
                    device_generation: 0,
                    decoder_pool_gen: self.pool_gen,
                }))
            }
        }
    }

    fn flush(&mut self) {
        unsafe {
            (self.api.avcodec_flush_buffers)(self.ctx);
        }
    }
}

#[cfg(target_pointer_width = "64")]
impl Drop for FfmpegD3d11Decoder {
    fn drop(&mut self) {
        unsafe {
            if !self.packet.is_null() {
                (self.api.av_packet_free)(&mut self.packet);
            }
            if !self.frame.is_null() {
                (self.api.av_frame_free)(&mut self.frame);
            }
            if !self.ctx.is_null() {
                (self.api.avcodec_free_context)(&mut self.ctx);
            }
            if !self.hw_device_ctx.is_null() {
                (self.api.av_buffer_unref)(&mut self.hw_device_ctx);
            }
        }
    }
}

// ============================================================================
// Reference Xiph `libopus` Audio Decoder via FFmpeg 7.1 (`avcodec-61.dll`)
// ============================================================================

/// Safely extracts an FFmpeg 7.1 audio `AVFrame` of arbitrary channel count (`1`, `2`, or `>2`)
/// into interleaved 2-channel stereo `f32` PCM without ever assuming 2 channels or reading past
/// plane/linesize bounds:
/// - 1 channel (mono): duplicates samples to `(s, s)`.
/// - 2 channels (stereo): copies directly.
/// - >2 channels (e.g. 5.1/7.1): extracts the first 2 channels `(ch0, ch1)` safely.
#[cfg(target_pointer_width = "64")]
pub(crate) unsafe fn extract_audio_frame_to_stereo_f32(
    f: &AvFrame71,
    fallback_channels: c_int,
    out_stereo: &mut Vec<f32>,
) -> usize {
    let nb = f.nb_samples.max(0) as usize;
    if nb == 0 {
        return 0;
    }
    let raw_ch = if f.ch_layout.nb_channels > 0 {
        f.ch_layout.nb_channels
    } else {
        fallback_channels
    };
    if raw_ch <= 0 {
        return 0;
    }
    let nb_ch = raw_ch as usize;
    let ls0 = f.linesize[0];

    match f.format {
        AV_SAMPLE_FMT_FLT => {
            if f.data[0].is_null() {
                return 0;
            }
            let Some(required_bytes) = nb
                .checked_mul(nb_ch)
                .and_then(|n| n.checked_mul(size_of::<f32>()))
            else {
                return 0;
            };
            if ls0 > 0 && (ls0 as usize) < required_bytes {
                return 0;
            }
            let samples = std::slice::from_raw_parts(f.data[0] as *const f32, nb * nb_ch);
            out_stereo.reserve(nb * 2);
            if nb_ch == 1 {
                for &s in samples {
                    out_stereo.push(s);
                    out_stereo.push(s);
                }
            } else if nb_ch == 2 {
                out_stereo.extend_from_slice(samples);
            } else {
                for frame_idx in 0..nb {
                    let base = frame_idx * nb_ch;
                    out_stereo.push(samples[base]);
                    out_stereo.push(samples[base + 1]);
                }
            }
            nb
        }
        AV_SAMPLE_FMT_FLTP => {
            if f.data[0].is_null() {
                return 0;
            }
            let Some(required_bytes) = nb.checked_mul(size_of::<f32>()) else {
                return 0;
            };
            if ls0 > 0 && (ls0 as usize) < required_bytes {
                return 0;
            }
            let l = std::slice::from_raw_parts(f.data[0] as *const f32, nb);
            out_stereo.reserve(nb * 2);
            if nb_ch == 1 || f.data[1].is_null() {
                for &s in l {
                    out_stereo.push(s);
                    out_stereo.push(s);
                }
            } else {
                let r = std::slice::from_raw_parts(f.data[1] as *const f32, nb);
                for i in 0..nb {
                    out_stereo.push(l[i]);
                    out_stereo.push(r[i]);
                }
            }
            nb
        }
        AV_SAMPLE_FMT_S16 => {
            if f.data[0].is_null() {
                return 0;
            }
            let Some(required_bytes) = nb
                .checked_mul(nb_ch)
                .and_then(|n| n.checked_mul(size_of::<i16>()))
            else {
                return 0;
            };
            if ls0 > 0 && (ls0 as usize) < required_bytes {
                return 0;
            }
            let samples = std::slice::from_raw_parts(f.data[0] as *const i16, nb * nb_ch);
            out_stereo.reserve(nb * 2);
            if nb_ch == 1 {
                for &s in samples {
                    let v = s as f32 / 32768.0;
                    out_stereo.push(v);
                    out_stereo.push(v);
                }
            } else if nb_ch == 2 {
                for &s in samples {
                    out_stereo.push(s as f32 / 32768.0);
                }
            } else {
                for frame_idx in 0..nb {
                    let base = frame_idx * nb_ch;
                    out_stereo.push(samples[base] as f32 / 32768.0);
                    out_stereo.push(samples[base + 1] as f32 / 32768.0);
                }
            }
            nb
        }
        AV_SAMPLE_FMT_S16P => {
            if f.data[0].is_null() {
                return 0;
            }
            let Some(required_bytes) = nb.checked_mul(size_of::<i16>()) else {
                return 0;
            };
            if ls0 > 0 && (ls0 as usize) < required_bytes {
                return 0;
            }
            let l = std::slice::from_raw_parts(f.data[0] as *const i16, nb);
            out_stereo.reserve(nb * 2);
            if nb_ch == 1 || f.data[1].is_null() {
                for &s in l {
                    let v = s as f32 / 32768.0;
                    out_stereo.push(v);
                    out_stereo.push(v);
                }
            } else {
                let r = std::slice::from_raw_parts(f.data[1] as *const i16, nb);
                for i in 0..nb {
                    out_stereo.push(l[i] as f32 / 32768.0);
                    out_stereo.push(r[i] as f32 / 32768.0);
                }
            }
            nb
        }
        _ => 0,
    }
}

/// High-fidelity reference Opus audio decoder backed by FFmpeg 7.1's `libopus` (or native `opus`),
/// outputting 48 kHz interleaved stereo `f32` PCM with zero debug-build CPU overhead.
#[cfg(target_pointer_width = "64")]
pub(crate) struct FfmpegOpusDecoder {
    api: &'static FfmpegApi,
    ctx: *mut AvCodecContext71,
    packet: *mut AvPacket71,
    frame: *mut AvFrame71,
    padded_input: Vec<u8>,
    decoder_name: &'static str,
}

#[cfg(target_pointer_width = "64")]
unsafe impl Send for FfmpegOpusDecoder {}

#[cfg(target_pointer_width = "64")]
impl FfmpegOpusDecoder {
    pub(crate) fn try_new() -> Result<Self, String> {
        Self::try_new_with_channels(2)
    }

    pub(crate) fn try_new_with_channels(channels: c_int) -> Result<Self, String> {
        let api = load_ffmpeg_api().map_err(|e| e.to_string())?;
        let mut av_codec = ptr::null();
        let mut decoder_name = "";
        for &name in &["libopus", "opus"] {
            let cname = CString::new(name).unwrap();
            let found = unsafe { (api.avcodec_find_decoder_by_name)(cname.as_ptr()) };
            if !found.is_null() {
                av_codec = found;
                decoder_name = name;
                break;
            }
        }
        if av_codec.is_null() {
            return Err("avcodec-61.dll has neither libopus nor opus decoder".to_string());
        }

        let safe_ch = if channels == 1 { 1 } else { 2 };
        let ch_mask = if safe_ch == 1 {
            AV_CH_LAYOUT_MONO
        } else {
            AV_CH_LAYOUT_STEREO
        };

        unsafe {
            let ctx = (api.avcodec_alloc_context3)(av_codec);
            if ctx.is_null() {
                return Err("avcodec_alloc_context3(opus) returned NULL".to_string());
            }
            if !FfmpegD3d11Decoder::verify_avcodec_context_offsets(api, ctx) {
                let mut c = ctx;
                (api.avcodec_free_context)(&mut c);
                return Err("FFmpeg AVCodecContext ABI verification failed for Opus".to_string());
            }

            (*ctx).sample_rate = 48_000;
            (*ctx).sample_fmt = AV_SAMPLE_FMT_FLT;
            (*ctx).ch_layout = AvChannelLayout {
                order: AV_CHANNEL_ORDER_NATIVE,
                nb_channels: safe_ch,
                u_mask_or_map: ch_mask,
                opaque: ptr::null_mut(),
            };
            (*ctx).thread_count = 1;

            let open_rc = (api.avcodec_open2)(ctx, av_codec, ptr::null_mut());
            if open_rc < 0 {
                let mut c = ctx;
                (api.avcodec_free_context)(&mut c);
                return Err(format!("avcodec_open2({decoder_name}) failed with code {open_rc}"));
            }

            let packet = (api.av_packet_alloc)();
            let frame = (api.av_frame_alloc)();
            if packet.is_null() || frame.is_null() {
                if !packet.is_null() {
                    let mut p = packet;
                    (api.av_packet_free)(&mut p);
                }
                if !frame.is_null() {
                    let mut f = frame;
                    (api.av_frame_free)(&mut f);
                }
                let mut c = ctx;
                (api.avcodec_free_context)(&mut c);
                return Err("av_packet_alloc / av_frame_alloc failed for Opus".to_string());
            }

            Ok(Self {
                api,
                ctx,
                packet,
                frame,
                padded_input: Vec::new(),
                decoder_name,
            })
        }
    }

    pub(crate) fn decoder_name(&self) -> &'static str {
        self.decoder_name
    }

    /// Decodes a single raw RFC 6716 Opus packet into interleaved stereo `f32` PCM (`out_stereo`),
    /// returning the number of stereo frames written.
    pub(crate) fn decode_packet_f32(
        &mut self,
        data: &[u8],
        out_stereo: &mut Vec<f32>,
    ) -> Result<usize, NativePlayerError> {
        out_stereo.clear();
        if data.is_empty() {
            return Ok(0);
        }

        self.padded_input.clear();
        self.padded_input
            .reserve(data.len() + AV_INPUT_BUFFER_PADDING_SIZE);
        self.padded_input.extend_from_slice(data);
        self.padded_input
            .resize(data.len() + AV_INPUT_BUFFER_PADDING_SIZE, 0);

        unsafe {
            let mut total_frames = 0usize;
            let api = self.api;
            let ctx = self.ctx;
            let packet = self.packet;
            let frame = self.frame;
            let padded_ptr = self.padded_input.as_mut_ptr();
            let data_len = data.len() as c_int;
            let decoder_name = self.decoder_name;

            run_eagain_resend_loop(
                || {
                    (api.av_packet_unref)(packet);
                    (*packet).data = padded_ptr;
                    (*packet).size = data_len;
                    (*packet).pts = AV_NOPTS_VALUE;
                    (*packet).dts = AV_NOPTS_VALUE;
                    (*packet).flags = 0;
                    let send_rc = (api.avcodec_send_packet)(ctx, packet);
                    (*packet).data = ptr::null_mut();
                    (*packet).size = 0;
                    send_rc
                },
                || {
                    let mut drained = 0usize;
                    loop {
                        let recv_rc = (api.avcodec_receive_frame)(ctx, frame);
                        if recv_rc < 0 {
                            break;
                        }
                        drained += 1;
                        let f = &*frame;
                        let fallback_ch = (*ctx).ch_layout.nb_channels;
                        total_frames += extract_audio_frame_to_stereo_f32(f, fallback_ch, out_stereo);
                        (api.av_frame_unref)(frame);
                    }
                    drained
                },
                |msg| NativePlayerError::AudioDecodeFailed(format!("FFmpeg {decoder_name} {msg}")),
            )?;
            Ok(total_frames)
        }
    }

    pub(crate) fn reset(&mut self) {
        unsafe {
            (self.api.avcodec_flush_buffers)(self.ctx);
        }
    }
}

#[cfg(target_pointer_width = "64")]
impl Drop for FfmpegOpusDecoder {
    fn drop(&mut self) {
        unsafe {
            if !self.packet.is_null() {
                (self.api.av_packet_free)(&mut self.packet);
            }
            if !self.frame.is_null() {
                (self.api.av_frame_free)(&mut self.frame);
            }
            if !self.ctx.is_null() {
                (self.api.avcodec_free_context)(&mut self.ctx);
            }
        }
    }
}

/// Fallback stub on non-64-bit Windows targets so hand-written 64-bit FFmpeg ABI structs never compile there.
#[cfg(not(target_pointer_width = "64"))]
pub(crate) struct FfmpegOpusDecoder;

#[cfg(not(target_pointer_width = "64"))]
impl FfmpegOpusDecoder {
    pub(crate) fn try_new() -> Result<Self, String> {
        Err("FFmpeg 7.1 dynamic ABI requires 64-bit Windows".to_string())
    }

    pub(crate) fn decoder_name(&self) -> &'static str {
        "unsupported"
    }

    pub(crate) fn decode_packet_f32(
        &mut self,
        _data: &[u8],
        _out_stereo: &mut Vec<f32>,
    ) -> Result<usize, NativePlayerError> {
        Ok(0)
    }

    pub(crate) fn reset(&mut self) {}
}

// ============================================================================
// Built-in Fallback Engine: Windows Native Media Foundation H.264 MFT
// ============================================================================

/// Keeps an `IMFSample` alive while the D3D11 renderer draws from its `IMFDXGIBuffer` texture.
#[allow(dead_code)]
struct MfSampleKeepAlive(IMFSample);

unsafe impl Send for MfSampleKeepAlive {}
unsafe impl Sync for MfSampleKeepAlive {}

/// RAII guard pinning `CoInitializeEx` + `MFStartup` and their matching `MFShutdown` +
/// `CoUninitialize` strictly onto the dedicated Media Foundation worker thread.
struct ComMfThreadGuard {
    need_co_uninit: bool,
    mf_started: bool,
}

impl ComMfThreadGuard {
    fn init() -> Result<Self, NativePlayerError> {
        unsafe {
            let co_hr = CoInitializeEx(None, COINIT_MULTITHREADED);
            let need_co_uninit = co_hr == S_OK || co_hr == S_FALSE;
            if !need_co_uninit && co_hr != RPC_E_CHANGED_MODE {
                return Err(NativePlayerError::InitFailed(format!(
                    "CoInitializeEx failed for Media Foundation MFT (0x{:08X})",
                    co_hr.0 as u32
                )));
            }

            if let Err(e) = MFStartup(MF_VERSION, MFSTARTUP_LITE) {
                if need_co_uninit {
                    CoUninitialize();
                }
                return Err(NativePlayerError::InitFailed(format!(
                    "MFStartup failed: {e}"
                )));
            }

            Ok(Self {
                need_co_uninit,
                mf_started: true,
            })
        }
    }
}

impl Drop for ComMfThreadGuard {
    fn drop(&mut self) {
        if self.mf_started {
            unsafe {
                let _ = MFShutdown();
            }
        }
        if self.need_co_uninit {
            unsafe {
                CoUninitialize();
            }
        }
    }
}

/// Thread-confined Media Foundation H.264 MFT instance living strictly on the dedicated
/// `lp-win-mf-h264` worker thread so COM init, decode, MFT release, `MFShutdown`, and
/// `CoUninitialize` ALWAYS execute on the exact same OS thread.
struct MfH264Core {
    mft: Option<IMFTransform>,
    dxgi_manager: Option<IMFDXGIDeviceManager>,
    width: u32,
    height: u32,
    logged_first_frame: bool,
}

impl MfH264Core {
    fn new(
        width: u32,
        height: u32,
        d3d_device: &SendD3d11Device,
    ) -> Result<Self, NativePlayerError> {
        unsafe {
            let mft: IMFTransform = CoCreateInstance(
                &CLSID_CMSH264_DECODER_MFT,
                None::<&windows::core::IUnknown>,
                CLSCTX_INPROC_SERVER,
            )
            .map_err(|e| {
                NativePlayerError::InitFailed(format!(
                    "CoCreateInstance(CLSID_CMSH264DecoderMFT) failed: {e}"
                ))
            })?;

            // Request zero-buffering low-latency decoding (MF_LOW_LATENCY is the attribute
            // honored by CLSID_CMSH264DecoderMFT to disable 4-5 frame B/reorder buffering).
            if let Ok(attrs) = mft.GetAttributes() {
                let _ = attrs.SetUINT32(&MF_LOW_LATENCY_ATTR, 1);
                let _ = attrs.SetUINT32(&CODECAPI_AVLowLatencyMode, 1);
            }

            // Bind D3D11VA DXGI Device Manager ONLY when the adapter exposes ID3D11VideoDevice
            // (avoids binding software WARP adapters that lack hardware video decode).
            let mut dxgi_manager: Option<IMFDXGIDeviceManager> = None;
            if d3d_device.inner().cast::<ID3D11VideoDevice>().is_ok() {
                let mut reset_token = 0u32;
                let mut mgr_out: Option<IMFDXGIDeviceManager> = None;
                if MFCreateDXGIDeviceManager(&mut reset_token, &mut mgr_out).is_ok() {
                    if let Some(mgr) = mgr_out {
                        if mgr.ResetDevice(d3d_device.inner(), reset_token).is_ok()
                            && mft
                                .ProcessMessage(
                                    MFT_MESSAGE_SET_D3D_MANAGER,
                                    mgr.as_raw() as usize,
                                )
                                .is_ok()
                        {
                            dxgi_manager = Some(mgr);
                        }
                    }
                }
            }

            // Configure H.264 Annex-B input media type.
            let in_type: IMFMediaType = MFCreateMediaType().map_err(|e| {
                NativePlayerError::InitFailed(format!("MFCreateMediaType failed: {e}"))
            })?;
            in_type
                .SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
                .map_err(|e| NativePlayerError::InitFailed(format!("SetGUID major: {e}")))?;
            in_type
                .SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_H264)
                .map_err(|e| NativePlayerError::InitFailed(format!("SetGUID H264: {e}")))?;
            let packed_size = ((width.max(16) as u64) << 32) | (height.max(16) as u64);
            let _ = in_type.SetUINT64(&MF_MT_FRAME_SIZE, packed_size);
            let _ = in_type.SetUINT32(
                &MF_MT_INTERLACE_MODE,
                MFVideoInterlace_Progressive.0 as u32,
            );
            mft.SetInputType(0, &in_type, 0).map_err(|e| {
                NativePlayerError::InitFailed(format!("MFT SetInputType(H264) failed: {e}"))
            })?;

            Self::negotiate_nv12_output(&mft)?;

            let _ = mft.ProcessMessage(MFT_MESSAGE_NOTIFY_BEGIN_STREAMING, 0);
            let _ = mft.ProcessMessage(MFT_MESSAGE_NOTIFY_START_OF_STREAM, 0);

            tracing::info!(
                dxgi_hw = dxgi_manager.is_some(),
                "Initialized built-in Windows Media Foundation H.264 MFT fallback decoder on dedicated COM thread"
            );
            Ok(Self {
                mft: Some(mft),
                dxgi_manager,
                width,
                height,
                logged_first_frame: false,
            })
        }
    }

    unsafe fn negotiate_nv12_output(mft: &IMFTransform) -> Result<(u32, u32), NativePlayerError> {
        for idx in 0..32u32 {
            let Ok(out_type) = mft.GetOutputAvailableType(0, idx) else {
                break;
            };
            if let Ok(subtype) = out_type.GetGUID(&MF_MT_SUBTYPE) {
                if subtype == MFVideoFormat_NV12 {
                    mft.SetOutputType(0, &out_type, 0).map_err(|e| {
                        NativePlayerError::InitFailed(format!(
                            "MFT SetOutputType(NV12) failed: {e}"
                        ))
                    })?;
                    let packed = out_type.GetUINT64(&MF_MT_FRAME_SIZE).unwrap_or(0);
                    let mut w = (packed >> 32) as u32;
                    let mut h = (packed & 0xFFFF_FFFF) as u32;
                    let mut aperture_bytes = [0u8; std::mem::size_of::<MFVideoArea>()];
                    if out_type
                        .GetBlob(&MF_MT_MINIMUM_DISPLAY_APERTURE, &mut aperture_bytes, None)
                        .is_ok()
                    {
                        let area =
                            ptr::read_unaligned(aperture_bytes.as_ptr() as *const MFVideoArea);
                        if area.Area.cx > 0 && area.Area.cy > 0 {
                            w = area.Area.cx as u32;
                            h = area.Area.cy as u32;
                        }
                    }
                    return Ok((w, h));
                }
            }
        }
        Err(NativePlayerError::InitFailed(
            "Media Foundation H.264 MFT did not expose MFVideoFormat_NV12 output".to_string(),
        ))
    }

    fn decode(
        &mut self,
        data: &[u8],
        pts_us: u64,
    ) -> Result<Option<DecodedVideoFrame>, NativePlayerError> {
        if data.is_empty() {
            return Ok(None);
        }

        let Some(mft) = self.mft.clone() else {
            return Err(NativePlayerError::VideoDecodeFailed(
                "Media Foundation H.264 MFT already shut down".to_string(),
            ));
        };

        unsafe {
            let sample = MFCreateSample().map_err(|e| {
                NativePlayerError::VideoDecodeFailed(format!("MFCreateSample failed: {e}"))
            })?;
            let buffer = MFCreateMemoryBuffer(data.len() as u32).map_err(|e| {
                NativePlayerError::VideoDecodeFailed(format!("MFCreateMemoryBuffer failed: {e}"))
            })?;
            let mut dst_ptr: *mut u8 = ptr::null_mut();
            buffer.Lock(&mut dst_ptr, None, None).map_err(|e| {
                NativePlayerError::VideoDecodeFailed(format!("IMFMediaBuffer::Lock failed: {e}"))
            })?;
            ptr::copy_nonoverlapping(data.as_ptr(), dst_ptr, data.len());
            let _ = buffer.Unlock();
            let _ = buffer.SetCurrentLength(data.len() as u32);
            sample.AddBuffer(&buffer).map_err(|e| {
                NativePlayerError::VideoDecodeFailed(format!("IMFSample::AddBuffer failed: {e}"))
            })?;
            let _ = sample.SetSampleTime((pts_us.saturating_mul(10)) as i64);

            let mut latest: Option<DecodedVideoFrame> = None;
            match mft.ProcessInput(0, &sample, 0) {
                Ok(()) => {}
                Err(e) if e.code() == MF_E_NOTACCEPTING => {
                    if let Some(frame) = self.drain_outputs(&mft)? {
                        latest = Some(frame);
                    }
                    mft.ProcessInput(0, &sample, 0).map_err(|err| {
                        NativePlayerError::VideoDecodeFailed(format!(
                            "MFT ProcessInput retry after drain failed: {err}"
                        ))
                    })?;
                }
                Err(e) => {
                    return Err(NativePlayerError::VideoDecodeFailed(format!(
                        "MFT ProcessInput failed: {e}"
                    )));
                }
            }

            if let Some(frame) = self.drain_outputs(&mft)? {
                latest = Some(frame);
            }

            if !self.logged_first_frame {
                if let Some(ref f) = latest {
                    self.logged_first_frame = true;
                    let zero_copy = matches!(f.source, DecodedFrameSource::D3d11Texture { .. });
                    tracing::info!(
                        width = f.width,
                        height = f.height,
                        dxgi_zero_copy = zero_copy,
                        "Media Foundation H.264 MFT decoded first frame"
                    );
                }
            }

            Ok(latest)
        }
    }

    unsafe fn drain_outputs(
        &mut self,
        mft: &IMFTransform,
    ) -> Result<Option<DecodedVideoFrame>, NativePlayerError> {
        let mut latest: Option<DecodedVideoFrame> = None;
        for _ in 0..8 {
            let stream_info = mft.GetOutputStreamInfo(0).map_err(|e| {
                NativePlayerError::VideoDecodeFailed(format!("GetOutputStreamInfo failed: {e}"))
            })?;
            let mft_provides = (stream_info.dwFlags
                & ((MFT_OUTPUT_STREAM_PROVIDES_SAMPLES.0
                    | MFT_OUTPUT_STREAM_CAN_PROVIDE_SAMPLES.0) as u32))
                != 0;

            let prealloc_sample = if mft_provides {
                None
            } else {
                let out_s = MFCreateSample().map_err(|e| {
                    NativePlayerError::VideoDecodeFailed(format!("MFCreateSample(out) failed: {e}"))
                })?;
                let alloc_len = stream_info
                    .cbSize
                    .max(self.width.max(16) * self.height.max(16) * 3 / 2);
                let out_b = MFCreateMemoryBuffer(alloc_len).map_err(|e| {
                    NativePlayerError::VideoDecodeFailed(format!(
                        "MFCreateMemoryBuffer(out) failed: {e}"
                    ))
                })?;
                let _ = out_s.AddBuffer(&out_b);
                Some(out_s)
            };

            let mut out_bufs = [MFT_OUTPUT_DATA_BUFFER {
                dwStreamID: 0,
                pSample: ManuallyDrop::new(prealloc_sample),
                dwStatus: 0,
                pEvents: ManuallyDrop::new(None),
            }];
            let mut status = 0u32;
            let res = mft.ProcessOutput(0, &mut out_bufs, &mut status);

            // Always take & release ManuallyDrop COM slots to prevent leaks.
            let out_sample = ManuallyDrop::take(&mut out_bufs[0].pSample);
            let _out_events = ManuallyDrop::take(&mut out_bufs[0].pEvents);

            match res {
                Ok(()) => {
                    if let Some(s) = out_sample {
                        if let Some(frame) = self.extract_mf_sample(s)? {
                            latest = Some(frame);
                        }
                    }
                }
                Err(e) if e.code() == MF_E_TRANSFORM_STREAM_CHANGE => {
                    if let Ok((w, h)) = Self::negotiate_nv12_output(mft) {
                        if w > 0 && h > 0 {
                            self.width = w;
                            self.height = h;
                            tracing::info!(
                                width = w,
                                height = h,
                                "Media Foundation H.264 MFT stream format negotiated"
                            );
                        }
                    }
                    continue;
                }
                Err(e) if e.code() == MF_E_TRANSFORM_NEED_MORE_INPUT => {
                    break;
                }
                Err(e) => {
                    return Err(NativePlayerError::VideoDecodeFailed(format!(
                        "MFT ProcessOutput failed: {e}"
                    )));
                }
            }
        }
        Ok(latest)
    }

    unsafe fn extract_mf_sample(
        &self,
        sample: IMFSample,
    ) -> Result<Option<DecodedVideoFrame>, NativePlayerError> {
        let Ok(buffer) = sample
            .GetBufferByIndex(0)
            .or_else(|_| sample.ConvertToContiguousBuffer())
        else {
            return Ok(None);
        };

        // Zero-copy DXGI path when MF decoded directly onto our D3D11 device.
        if let Ok(dxgi_buf) = buffer.cast::<IMFDXGIBuffer>() {
            let mut raw_tex: *mut c_void = ptr::null_mut();
            if dxgi_buf
                .GetResource(&ID3D11Texture2D::IID, &mut raw_tex)
                .is_ok()
                && !raw_tex.is_null()
            {
                let texture = ID3D11Texture2D::from_raw(raw_tex);
                let slice_idx = dxgi_buf.GetSubresourceIndex().unwrap_or(0);
                let mut desc = D3D11_TEXTURE2D_DESC::default();
                texture.GetDesc(&mut desc);
                let format = validate_dxgi_video_format(desc.Format)?;
                let w = if self.width > 0 {
                    self.width
                } else {
                    desc.Width
                };
                let h = if self.height > 0 {
                    self.height
                } else {
                    desc.Height
                };
                return Ok(Some(DecodedVideoFrame {
                    width: w,
                    height: h,
                    format,
                    color_matrix: ColorMatrix::Bt709,
                    color_range: ColorRange::Limited,
                    source: DecodedFrameSource::D3d11Texture {
                        texture: SendD3d11Texture::new(texture),
                        array_slice: slice_idx,
                        _keep_alive: Box::new(MfSampleKeepAlive(sample)),
                    },
                    pts_us: 0,
                    host_processing_latency_100us: 0,
                    decode_done_at: Some(Instant::now()),
                    device_generation: 0,
                    decoder_pool_gen: 0,
                }));
            }
        }

        // Software NV12 buffer fallback (WARP / non-DXGI MF decode).
        let w = self.width.max(2) as usize;
        let h = self.height.max(2) as usize;
        let uv_h = (h + 1) / 2;

        if let Ok(buf2d) = buffer.cast::<IMF2DBuffer>() {
            let mut scan0: *mut u8 = ptr::null_mut();
            let mut pitch: i32 = 0;
            if buf2d.Lock2D(&mut scan0, &mut pitch).is_ok() && !scan0.is_null() && pitch > 0 {
                let stride = pitch as usize;
                let y_len = stride * h;
                let uv_len = stride * uv_h;
                let y_plane = std::slice::from_raw_parts(scan0, y_len).to_vec();
                let uv_plane = std::slice::from_raw_parts(scan0.add(y_len), uv_len).to_vec();
                let _ = buf2d.Unlock2D();
                return Ok(Some(DecodedVideoFrame {
                    width: w as u32,
                    height: h as u32,
                    format: FramePixelFormat::Nv12,
                    color_matrix: ColorMatrix::Bt709,
                    color_range: ColorRange::Limited,
                    source: DecodedFrameSource::CpuPlanes {
                        y_plane,
                        y_stride: stride,
                        uv_plane,
                        uv_stride: stride,
                    },
                    pts_us: 0,
                    host_processing_latency_100us: 0,
                    decode_done_at: Some(Instant::now()),
                    device_generation: 0,
                    decoder_pool_gen: 0,
                }));
            }
        }

        let mut raw_ptr: *mut u8 = ptr::null_mut();
        let mut cur_len = 0u32;
        if buffer.Lock(&mut raw_ptr, None, Some(&mut cur_len)).is_ok() && !raw_ptr.is_null() {
            let y_len = w * h;
            let uv_len = w * uv_h;
            let frame = if (cur_len as usize) >= y_len + uv_len {
                let y_plane = std::slice::from_raw_parts(raw_ptr, y_len).to_vec();
                let uv_plane = std::slice::from_raw_parts(raw_ptr.add(y_len), uv_len).to_vec();
                Some(DecodedVideoFrame {
                    width: w as u32,
                    height: h as u32,
                    format: FramePixelFormat::Nv12,
                    color_matrix: ColorMatrix::Bt709,
                    color_range: ColorRange::Limited,
                    source: DecodedFrameSource::CpuPlanes {
                        y_plane,
                        y_stride: w,
                        uv_plane,
                        uv_stride: w,
                    },
                    pts_us: 0,
                    host_processing_latency_100us: 0,
                    decode_done_at: Some(Instant::now()),
                    device_generation: 0,
                    decoder_pool_gen: 0,
                })
            } else {
                None
            };
            let _ = buffer.Unlock();
            return Ok(frame);
        }

        Ok(None)
    }

    fn flush(&mut self) {
        if let Some(ref mft) = self.mft {
            unsafe {
                let _ = mft.ProcessMessage(MFT_MESSAGE_COMMAND_FLUSH, 0);
            }
        }
    }
}

impl Drop for MfH264Core {
    fn drop(&mut self) {
        self.flush();
        // Release ALL COM / Media Foundation interfaces strictly BEFORE ComMfThreadGuard calls
        // MFShutdown() and CoUninitialize(); otherwise dropping IMFTransform after MFShutdown
        // triggers 0xC0000005.
        if let Some(mft) = self.mft.take() {
            if self.dxgi_manager.is_some() {
                unsafe {
                    let _ = mft.ProcessMessage(MFT_MESSAGE_SET_D3D_MANAGER, 0);
                }
            }
            drop(mft);
        }
        drop(self.dxgi_manager.take());
    }
}

enum MfCommand {
    Decode { data: Vec<u8>, pts_us: u64 },
    Flush,
    Shutdown,
}

enum MfReply {
    Decoded(Result<Option<DecodedVideoFrame>, NativePlayerError>),
    Flushed,
}

/// Thread-safe handle driving a single dedicated Media Foundation H.264 COM worker thread.
///
/// Safe to construct on a video C callback thread, call from any thread, and drop on a Tokio
/// worker or STA UI thread: `CoInitializeEx`, `MFStartup`, `IMFTransform` operations, MFT
/// teardown, `MFShutdown`, and `CoUninitialize` ALWAYS execute in matched order on the single
/// dedicated `lp-win-mf-h264` worker thread.
pub(crate) struct MfH264Decoder {
    cmd_tx: Option<mpsc::Sender<MfCommand>>,
    reply_rx: mpsc::Receiver<MfReply>,
    worker: Option<JoinHandle<()>>,
    #[allow(dead_code)]
    worker_thread_id: thread::ThreadId,
}

impl MfH264Decoder {
    pub(crate) fn new(
        width: u32,
        height: u32,
        d3d_device: &SendD3d11Device,
    ) -> Result<Self, NativePlayerError> {
        let (init_tx, init_rx) =
            mpsc::sync_channel::<Result<thread::ThreadId, NativePlayerError>>(1);
        let (cmd_tx, cmd_rx) = mpsc::channel::<MfCommand>();
        let (reply_tx, reply_rx) = mpsc::channel::<MfReply>();
        let d3d_dev = d3d_device.clone();

        let worker = thread::Builder::new()
            .name("lp-win-mf-h264".to_string())
            .spawn(move || {
                // `_com_mf_guard` is declared BEFORE `core` so Rust drops `core` (releasing all
                // COM/MF objects) strictly BEFORE calling MFShutdown() and CoUninitialize() on
                // this exact same thread.
                let _com_mf_guard = match ComMfThreadGuard::init() {
                    Ok(g) => g,
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                let mut core = match MfH264Core::new(width, height, &d3d_dev) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = init_tx.send(Err(e));
                        return;
                    }
                };
                let _ = init_tx.send(Ok(thread::current().id()));

                while let Ok(cmd) = cmd_rx.recv() {
                    match cmd {
                        MfCommand::Decode { data, pts_us } => {
                            let res = core.decode(&data, pts_us);
                            if reply_tx.send(MfReply::Decoded(res)).is_err() {
                                break;
                            }
                        }
                        MfCommand::Flush => {
                            core.flush();
                            if reply_tx.send(MfReply::Flushed).is_err() {
                                break;
                            }
                        }
                        MfCommand::Shutdown => break,
                    }
                }

                drop(core);
            })
            .map_err(|e| {
                NativePlayerError::InitFailed(format!("failed to spawn MF H.264 worker thread: {e}"))
            })?;

        match init_rx.recv() {
            Ok(Ok(worker_thread_id)) => Ok(Self {
                cmd_tx: Some(cmd_tx),
                reply_rx,
                worker: Some(worker),
                worker_thread_id,
            }),
            Ok(Err(err)) => {
                let _ = worker.join();
                Err(err)
            }
            Err(_) => {
                let _ = worker.join();
                Err(NativePlayerError::InitFailed(
                    "MF H.264 worker thread exited unexpectedly during initialization".to_string(),
                ))
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn worker_thread_id(&self) -> thread::ThreadId {
        self.worker_thread_id
    }

    pub(crate) fn decode(
        &mut self,
        data: &[u8],
        pts_us: u64,
    ) -> Result<Option<DecodedVideoFrame>, NativePlayerError> {
        if data.is_empty() {
            return Ok(None);
        }
        let Some(ref tx) = self.cmd_tx else {
            return Err(NativePlayerError::VideoDecodeFailed(
                "Media Foundation H.264 MFT already shut down".to_string(),
            ));
        };
        tx.send(MfCommand::Decode {
            data: data.to_vec(),
            pts_us,
        })
        .map_err(|_| {
            NativePlayerError::VideoDecodeFailed(
                "Media Foundation H.264 worker thread terminated".to_string(),
            )
        })?;
        match self.reply_rx.recv() {
            Ok(MfReply::Decoded(res)) => res,
            _ => Err(NativePlayerError::VideoDecodeFailed(
                "Media Foundation H.264 worker thread terminated during decode".to_string(),
            )),
        }
    }

    pub(crate) fn flush(&mut self) {
        if let Some(ref tx) = self.cmd_tx {
            if tx.send(MfCommand::Flush).is_ok() {
                let _ = self.reply_rx.recv();
            }
        }
    }
}

impl Drop for MfH264Decoder {
    fn drop(&mut self) {
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.send(MfCommand::Shutdown);
        }
        if let Some(handle) = self.worker.take() {
            if thread::current().id() != handle.thread().id() {
                let _ = handle.join();
            }
        }
    }
}

// ============================================================================
// Unified Dual-Engine VideoDecoder State Machine
// ============================================================================

enum ActiveDecoderBackend {
    #[cfg(target_pointer_width = "64")]
    Ffmpeg(FfmpegD3d11Decoder),
    MediaFoundation(MfH264Decoder),
}

/// Manages Annex-B parameter-set gating, mid-stream codec switching, GPU device-reset recovery,
/// and dual-engine FFmpeg 7.1 D3D11VA / Media Foundation H.264 fallback decoding.
pub(crate) struct VideoDecoder {
    d3d_device: SendD3d11Device,
    device_generation: u64,
    width: u32,
    height: u32,
    active_codec: Option<NativeVideoCodec>,
    has_parameter_sets: bool,
    pending_param_sets: Vec<u8>,
    backend: Option<ActiveDecoderBackend>,
    logged_mf_fallback: bool,
}

impl VideoDecoder {
    pub(crate) fn new(d3d_device: SendD3d11Device, width: u32, height: u32) -> Self {
        Self {
            d3d_device,
            device_generation: 0,
            width,
            height,
            active_codec: None,
            has_parameter_sets: false,
            pending_param_sets: Vec::new(),
            backend: None,
            logged_mf_fallback: false,
        }
    }

    /// Replaces the shared `ID3D11Device` after `DXGI_ERROR_DEVICE_REMOVED/RESET`, dropping any
    /// stale decoder session so the next packet requests an IDR keyframe cleanly.
    pub(crate) fn sync_device(&mut self, new_device: SendD3d11Device, generation: u64) -> bool {
        if generation != self.device_generation {
            self.d3d_device = new_device;
            self.device_generation = generation;
            self.backend = None;
            self.has_parameter_sets = false;
            self.pending_param_sets.clear();
            true
        } else {
            false
        }
    }

    /// Submits an Annex-B H.264 / HEVC / AV1 access unit and returns the newest decoded frame.
    pub(crate) fn submit_annex_b(
        &mut self,
        codec: NativeVideoCodec,
        is_idr: bool,
        data: &[u8],
        pts_us: u64,
    ) -> Result<Option<DecodedVideoFrame>, NativePlayerError> {
        self.submit_padded_access_unit(codec, is_idr, data, None, pts_us, 0, false)
    }

    /// Submits a zero-copy padded Annex-B access unit with strict 5-condition P-frame
    /// `parse_access_unit()` fast-path skipping (`#14` Phase 3).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn submit_padded_access_unit(
        &mut self,
        codec: NativeVideoCodec,
        is_idr: bool,
        data: &[u8],
        padded_ptr: Option<*const u8>,
        pts_us: u64,
        host_processing_latency_100us: u16,
        trusted_depacketizer: bool,
    ) -> Result<Option<DecodedVideoFrame>, NativePlayerError> {
        if data.is_empty() {
            return Err(NativePlayerError::VideoDecodeFailed(
                "empty video access unit".to_string(),
            ));
        }

        // Strict 5-condition fast path for steady-state P-frames from moonlight-common-c's
        // validated depacketizer (`#14` #2):
        // 1. Codec unchanged
        // 2. Decoder already initialized
        // 3. No pending cached parameter sets
        // 4. Not awaiting IDR / parameter sets (`has_parameter_sets && !is_idr`)
        // 5. Leading NAL header is NOT an in-band parameter set (O(1) first-NAL check)
        let can_skip_full_parse = trusted_depacketizer
            && !is_idr
            && self.active_codec == Some(codec)
            && self.backend.is_some()
            && self.has_parameter_sets
            && self.pending_param_sets.is_empty()
            && !starts_with_parameter_set_nal(codec, data);

        if can_skip_full_parse {
            return self.decode_on_active_backend(
                data,
                padded_ptr,
                false,
                pts_us,
                host_processing_latency_100us,
            );
        }

        // Mid-stream codec switch cleanly resets decoder and requires fresh parameter sets.
        if self.active_codec != Some(codec) {
            self.backend = None;
            self.has_parameter_sets = false;
            self.pending_param_sets.clear();
            self.active_codec = Some(codec);
        }

        let parsed = parse_access_unit(codec, data);
        if codec == NativeVideoCodec::Av1 {
            if is_idr {
                self.has_parameter_sets = true;
            }
        } else if parsed.has_complete_parameter_sets() {
            self.has_parameter_sets = true;
        }

        // Gate initial P-frames before SPS/PPS (or VPS/SPS/PPS / AV1 IDR) have arrived, matching macOS.
        if !self.has_parameter_sets {
            return Err(NativePlayerError::NeedIdr);
        }

        // Lazily initialize active decoder backend once parameter sets are confirmed.
        if self.backend.is_none() {
            self.init_backend(codec)?;
        }

        // Parameter-set-only packet (e.g. SPS+PPS without a VCL slice): cache it and prepend onto
        // the next VCL access unit so neither FFmpeg ("no frame!") nor MF ever loses in-band SPS/PPS.
        if parsed.sample_nalus.is_empty() {
            self.pending_param_sets.clear();
            self.pending_param_sets.extend_from_slice(data);
            return Ok(None);
        }

        let effective_idr = is_idr || parsed.has_idr;
        let combined: Vec<u8>;
        let (payload, eff_padded_ptr) =
            if !self.pending_param_sets.is_empty() && !parsed.has_complete_parameter_sets() {
                combined = [self.pending_param_sets.as_slice(), data].concat();
                self.pending_param_sets.clear();
                (combined.as_slice(), None)
            } else {
                self.pending_param_sets.clear();
                (data, padded_ptr)
            };

        self.decode_on_active_backend(
            payload,
            eff_padded_ptr,
            effective_idr,
            pts_us,
            host_processing_latency_100us,
        )
    }

    fn decode_on_active_backend(
        &mut self,
        payload: &[u8],
        padded_ptr: Option<*const u8>,
        effective_idr: bool,
        pts_us: u64,
        host_processing_latency_100us: u16,
    ) -> Result<Option<DecodedVideoFrame>, NativePlayerError> {
        let dev_gen = self.device_generation;
        match self.backend.as_mut() {
            #[cfg(target_pointer_width = "64")]
            Some(ActiveDecoderBackend::Ffmpeg(ff)) => ff.decode(
                payload,
                padded_ptr,
                effective_idr,
                pts_us,
                host_processing_latency_100us,
            ),
            Some(ActiveDecoderBackend::MediaFoundation(mf)) => {
                let mut res = mf.decode(payload, pts_us)?;
                if let Some(ref mut f) = res {
                    f.pts_us = pts_us;
                    f.host_processing_latency_100us = host_processing_latency_100us;
                    if matches!(f.source, DecodedFrameSource::D3d11Texture { .. }) {
                        f.device_generation = dev_gen;
                    }
                }
                Ok(res)
            }
            None => Err(NativePlayerError::NeedIdr),
        }
    }

    fn init_backend(&mut self, codec: NativeVideoCodec) -> Result<(), NativePlayerError> {
        #[cfg(target_pointer_width = "64")]
        let ffmpeg_res = load_ffmpeg_api();
        #[cfg(not(target_pointer_width = "64"))]
        let ffmpeg_res: Result<(), &'static str> =
            Err("FFmpeg 7.1 dynamic ABI requires 64-bit Windows");

        match ffmpeg_res {
            #[cfg(target_pointer_width = "64")]
            Ok(api) => {
                let ff = FfmpegD3d11Decoder::new(api, codec, &self.d3d_device)?;
                self.backend = Some(ActiveDecoderBackend::Ffmpeg(ff));
                Ok(())
            }
            #[cfg(not(target_pointer_width = "64"))]
            Ok(()) => unreachable!(),
            Err(reason) => {
                if !self.logged_mf_fallback {
                    tracing::info!(
                        reason,
                        "FFmpeg avcodec-61.dll/avutil-59.dll unavailable; falling back to built-in Windows Media Foundation H.264 MFT (bundle avcodec-61.dll + avutil-59.dll alongside executable for HEVC/10-bit/AV1 D3D11VA hardware decode)"
                    );
                    self.logged_mf_fallback = true;
                }

                if codec != NativeVideoCodec::H264 {
                    return Err(NativePlayerError::VideoDecodeFailed(format!(
                        "{codec:?} requires bundled avcodec-61.dll + avutil-59.dll ({reason}); built-in Media Foundation fallback supports H.264 only"
                    )));
                }

                let mf = MfH264Decoder::new(self.width, self.height, &self.d3d_device)?;
                self.backend = Some(ActiveDecoderBackend::MediaFoundation(mf));
                Ok(())
            }
        }
    }

    pub(crate) fn flush(&mut self) {
        match self.backend.as_mut() {
            #[cfg(target_pointer_width = "64")]
            Some(ActiveDecoderBackend::Ffmpeg(ff)) => ff.flush(),
            Some(ActiveDecoderBackend::MediaFoundation(mf)) => mf.flush(),
            None => {}
        }
    }
}

/// O(1) leading NAL header inspection used by the 5-condition P-frame fast path to detect
/// unexpected in-band SPS/PPS/VPS parameter sets without scanning the entire frame payload.
#[inline]
fn starts_with_parameter_set_nal(codec: NativeVideoCodec, data: &[u8]) -> bool {
    if codec == NativeVideoCodec::Av1 {
        return false;
    }
    let header_idx = if data.len() >= 5 && data[0] == 0 && data[1] == 0 && data[2] == 0 && data[3] == 1 {
        4
    } else if data.len() >= 4 && data[0] == 0 && data[1] == 0 && data[2] == 1 {
        3
    } else {
        return true; // Non-Annex-B start -> force full parse.
    };
    match codec {
        NativeVideoCodec::H264 => {
            let nal_type = data[header_idx] & 0x1F;
            matches!(nal_type, H264_NAL_SPS | H264_NAL_PPS)
        }
        NativeVideoCodec::Hevc => {
            let nal_type = (data[header_idx] >> 1) & 0x3F;
            matches!(nal_type, HEVC_NAL_VPS | HEVC_NAL_SPS | HEVC_NAL_PPS)
        }
        NativeVideoCodec::Av1 => false,
    }
}

/// Headless verification of the decoder state machine and built-in Media Foundation H.264 MFT
/// initialization on Windows.
///
/// Returns `Ok(true)` when the hardware/MF H.264 MFT initialized cleanly, or `Ok(false)` when
/// running on a minimal Windows Server CI image lacking `CLSID_CMSH264DecoderMFT`
/// (`REGDB_E_CLASSNOTREG`) after verifying the `NeedIdr` Annex-B gating state machine.
pub fn probe_mf_h264_mft() -> Result<bool, NativePlayerError> {
    let (device, _ctx, _is_warp) = create_d3d11_device()?;
    let d3d_device = SendD3d11Device::new(device);
    let mut dec = VideoDecoder::new(d3d_device, 1920, 1080);

    // Also validate FFmpeg 7.1 D3D11VA HEVC decoder initialization if DLLs are present.
    #[cfg(target_pointer_width = "64")]
    if let Ok(api) = load_ffmpeg_api() {
        let (device2, _ctx2, _is_warp2) = create_d3d11_device()?;
        let d3d_dev2 = SendD3d11Device::new(device2);
        let mut ff_hevc = FfmpegD3d11Decoder::new(api, NativeVideoCodec::Hevc, &d3d_dev2)?;
        if ff_hevc.hw_device_ctx.is_null() {
            return Err(NativePlayerError::InitFailed(
                "FFmpeg 7.1 HEVC loaded but D3D11VA hw_device_ctx was not initialized (check AVCodecContext71 ABI offsets)".to_string(),
            ));
        }
        ff_hevc.flush();
    }

    // 1. P-frame before SPS/PPS must return NeedIdr.
    let pframe = [0x00u8, 0x00, 0x00, 0x01, 0x41, 0x9A, 0x12, 0x34];
    match dec.submit_annex_b(NativeVideoCodec::H264, false, &pframe, 1000) {
        Err(NativePlayerError::NeedIdr) => {}
        other => {
            return Err(NativePlayerError::InitFailed(format!(
                "expected NeedIdr for pre-SPS P-frame, got {:?}",
                other.err()
            )));
        }
    }

    // 2. Valid H.264 High Profile 1920x1080 SPS + PPS initializes the decoder cleanly.
    let h264_params: &[u8] = &[
        0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, 0xAC, 0xD9, 0x40, 0x78, 0x02, 0x27, 0xE5,
        0xC0, 0x44, 0x00, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0xF0, 0x3C, 0x60, 0xC6,
        0x58, 0x00, 0x00, 0x00, 0x01, 0x68, 0xEB, 0xE3, 0xCB, 0x22, 0xC0,
    ];
    match dec.submit_annex_b(NativeVideoCodec::H264, true, h264_params, 2000) {
        Ok(_) => {
            dec.flush();
            Ok(true)
        }
        Err(NativePlayerError::InitFailed(msg))
            if msg.contains("0x80040154")
                || msg.contains(&format!("{:08X}", REGDB_E_CLASSNOTREG.0 as u32)) =>
        {
            tracing::warn!(
                detail = %msg,
                "CLSID_CMSH264DecoderMFT not registered on this Windows Server image; Annex-B NeedIdr gate verified"
            );
            Ok(false)
        }
        Err(err) => Err(err),
    }
}
