//! Direct3D 11 zero-copy NV12/P010 video renderer with Flip-Discard low-latency SwapChain,
//! Direct2D 1.1 same-SwapChain HUD composition, and automatic GPU device-lost recovery.

use std::any::Any;
use std::ffi::c_void;
use std::mem::size_of;
use std::slice;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use windows::core::{s, Interface, BOOL, PCSTR};
use windows::Win32::Foundation::{HMODULE, HWND};
use windows::Win32::Graphics::Direct3D::Fxc::D3DCompile;
use windows::Win32::Graphics::Direct3D::{
    ID3DBlob, ID3DInclude, D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP,
    D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1, D3D_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP,
    D3D_SRV_DIMENSION_TEXTURE2D, D3D_SRV_DIMENSION_TEXTURE2DARRAY,
};
use windows::Win32::Graphics::Direct3D10::ID3D10Multithread;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Buffer, ID3D11ClassLinkage, ID3D11DepthStencilView, ID3D11Device,
    ID3D11DeviceContext, ID3D11PixelShader, ID3D11RenderTargetView, ID3D11SamplerState,
    ID3D11ShaderResourceView, ID3D11Texture2D, ID3D11VertexShader, D3D11_BIND_CONSTANT_BUFFER,
    D3D11_BIND_RENDER_TARGET, D3D11_BIND_SHADER_RESOURCE, D3D11_BUFFER_DESC,
    D3D11_COMPARISON_NEVER, D3D11_CPU_ACCESS_WRITE, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
    D3D11_CREATE_DEVICE_FLAG, D3D11_CREATE_DEVICE_VIDEO_SUPPORT, D3D11_FILTER_MIN_MAG_MIP_LINEAR,
    D3D11_MAPPED_SUBRESOURCE, D3D11_MAP_WRITE_DISCARD, D3D11_SAMPLER_DESC, D3D11_SDK_VERSION,
    D3D11_SHADER_RESOURCE_VIEW_DESC, D3D11_SHADER_RESOURCE_VIEW_DESC_0, D3D11_TEX2D_ARRAY_SRV,
    D3D11_TEX2D_SRV, D3D11_TEXTURE2D_DESC, D3D11_TEXTURE_ADDRESS_CLAMP, D3D11_USAGE_DEFAULT,
    D3D11_USAGE_DYNAMIC, D3D11_VIEWPORT,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_ALPHA_MODE_IGNORE, DXGI_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_NV12,
    DXGI_FORMAT_P010, DXGI_FORMAT_R16G16_UNORM, DXGI_FORMAT_R16_UNORM, DXGI_FORMAT_R8G8_UNORM,
    DXGI_FORMAT_R8_UNORM, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    IDXGIAdapter, IDXGIDevice, IDXGIFactory2, IDXGIFactory5, IDXGIOutput, IDXGISwapChain1,
    DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_DEVICE_RESET, DXGI_FEATURE_PRESENT_ALLOW_TEARING,
    DXGI_MWA_NO_ALT_ENTER, DXGI_PRESENT, DXGI_PRESENT_ALLOW_TEARING, DXGI_SCALING_STRETCH,
    DXGI_SWAP_CHAIN_DESC1, DXGI_SWAP_CHAIN_FLAG, DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING,
    DXGI_SWAP_EFFECT_FLIP_DISCARD, DXGI_USAGE_RENDER_TARGET_OUTPUT,
};

use crate::geometry::compute_video_viewport;
use crate::sys_windows::hud_d2d::{HudD2d, HudRenderState};
use crate::NativePlayerError;

const SHADER_SOURCE: &str = include_str!("../../shaders/nv12_p010.hlsl");
/// Upstream `moonlight-qt` uses 5 swapchain buffers with Flip-Discard to avoid AMD buffer
/// starvation and UI-thread stalls without relying on a frame-latency waitable handle.
pub(crate) const SWAP_CHAIN_BUFFER_COUNT: u32 = 5;
const MAX_CACHED_2D_SRVS: usize = 8;

/// YUV-to-RGB color matrix matching `shaders/nv12_p010.hlsl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ColorMatrix {
    Bt709 = 0,
    Bt601 = 1,
    Bt2020 = 2,
}

/// Video luminance range matching `shaders/nv12_p010.hlsl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum ColorRange {
    Limited = 0,
    Full = 1,
}

/// Decoded video surface format (8-bit NV12 or 10-bit P010).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FramePixelFormat {
    Nv12,
    P010,
}

impl FramePixelFormat {
    #[inline]
    pub fn y_srv_format(self) -> DXGI_FORMAT {
        match self {
            Self::Nv12 => DXGI_FORMAT_R8_UNORM,
            Self::P010 => DXGI_FORMAT_R16_UNORM,
        }
    }

    #[inline]
    pub fn uv_srv_format(self) -> DXGI_FORMAT {
        match self {
            Self::Nv12 => DXGI_FORMAT_R8G8_UNORM,
            Self::P010 => DXGI_FORMAT_R16G16_UNORM,
        }
    }

    #[inline]
    pub fn dxgi_surface_format(self) -> DXGI_FORMAT {
        match self {
            Self::Nv12 => DXGI_FORMAT_NV12,
            Self::P010 => DXGI_FORMAT_P010,
        }
    }

    #[inline]
    pub fn bytes_per_component(self) -> usize {
        match self {
            Self::Nv12 => 1,
            Self::P010 => 2,
        }
    }
}

/// Thread-safe wrapper around a multithread-protected `ID3D11Device`.
///
/// SAFETY: Only constructed after `ID3D10Multithread::SetMultithreadProtected(true)` succeeds on
/// the underlying device, so COM AddRef/Release and D3D11 calls are synchronized across threads.
#[derive(Clone)]
pub(crate) struct SendD3d11Device(ID3D11Device);

unsafe impl Send for SendD3d11Device {}
unsafe impl Sync for SendD3d11Device {}

impl SendD3d11Device {
    #[inline]
    pub(crate) fn new(device: ID3D11Device) -> Self {
        Self(device)
    }

    #[inline]
    pub(crate) fn inner(&self) -> &ID3D11Device {
        &self.0
    }
}

/// Thread-safe wrapper around a D3D11 decoded texture owned by a multithread-protected device.
#[derive(Clone)]
pub(crate) struct SendD3d11Texture(ID3D11Texture2D);

unsafe impl Send for SendD3d11Texture {}
unsafe impl Sync for SendD3d11Texture {}

impl SendD3d11Texture {
    #[inline]
    pub(crate) fn new(texture: ID3D11Texture2D) -> Self {
        Self(texture)
    }

    #[inline]
    pub(crate) fn inner(&self) -> &ID3D11Texture2D {
        &self.0
    }
}

/// Backing payload for a decoded video frame submitted to the D3D11 renderer.
pub(crate) enum DecodedFrameSource {
    /// Zero-copy GPU surface (D3D11VA `Texture2DArray` or Media Foundation DXGI texture).
    /// `_keep_alive` retains the FFmpeg `AVFrame` or MF `IMFSample` until the renderer releases
    /// the frame so the decoder pool never overwrites the active slice mid-draw.
    D3d11Texture {
        texture: SendD3d11Texture,
        array_slice: u32,
        _keep_alive: Box<dyn Any + Send + Sync>,
    },
    /// CPU-staged NV12 or P010 planes (used for software decode / WARP fallback).
    CpuPlanes {
        y_plane: Vec<u8>,
        y_stride: usize,
        uv_plane: Vec<u8>,
        uv_stride: usize,
    },
}

/// Complete decoded video frame ready for GPU presentation.
pub(crate) struct DecodedVideoFrame {
    pub width: u32,
    pub height: u32,
    pub format: FramePixelFormat,
    pub color_matrix: ColorMatrix,
    pub color_range: ColorRange,
    pub source: DecodedFrameSource,
}

/// Outcome of presenting a frame to the DXGI SwapChain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PresentOutcome {
    Presented,
    /// GPU reset / TDR occurred (`DXGI_ERROR_DEVICE_REMOVED` or `DXGI_ERROR_DEVICE_RESET`).
    /// Renderer must be rebuilt and decoder must request a fresh IDR keyframe (`NeedIdr`).
    DeviceResetNeedIdr,
}

/// Constant buffer layout matching `cbuffer RenderUniforms` in `shaders/nv12_p010.hlsl` (48 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct RenderUniforms {
    ndc_scale: [f32; 2],
    color_matrix: i32,
    full_range: i32,
    is_p010: i32,
    array_slice: i32,
    uv_scale: [f32; 2],
    y_uv_max: [f32; 2],
    c_uv_max: [f32; 2],
}

/// Computes `(uv_scale, y_uv_max, c_uv_max)` for sampling a `visible_w × visible_h` video frame
/// out of a `tex_w × tex_h` NV12/P010 texture.
///
/// Half-texel clamping (`(w - 0.5) / tex_w` for luma, `(w - 1.0) / tex_w` for 4:2:0 chroma)
/// prevents bilinear filtering from sampling into macroblock/CTU padding rows (e.g. 1080 -> 1088),
/// eliminating the green bottom/right edge artifact.
pub(crate) fn compute_uv_bounds(
    visible_w: u32,
    visible_h: u32,
    tex_w: u32,
    tex_h: u32,
) -> ([f32; 2], [f32; 2], [f32; 2]) {
    let tw = tex_w.max(1) as f32;
    let th = tex_h.max(1) as f32;
    let vw = visible_w.clamp(1, tex_w.max(1)) as f32;
    let vh = visible_h.clamp(1, tex_h.max(1)) as f32;

    let uv_scale = [(vw / tw).clamp(0.01, 1.0), (vh / th).clamp(0.01, 1.0)];
    let y_uv_max = [
        ((vw - 0.5) / tw).clamp(0.0, 1.0),
        ((vh - 0.5) / th).clamp(0.0, 1.0),
    ];
    let c_uv_max = [
        ((vw - 1.0) / tw).clamp(0.0, 1.0),
        ((vh - 1.0) / th).clamp(0.0, 1.0),
    ];
    (uv_scale, y_uv_max, c_uv_max)
}

/// Cached direct-sampling planar SRV pair keyed by the raw `ID3D11Texture2D` pointer.
/// Because each `ID3D11ShaderResourceView` holds an internal COM reference to its parent texture,
/// the underlying texture address cannot be freed/reused (no ABA hazard) while cached.
struct CachedDirectSrv {
    tex_ptr: usize,
    width: u32,
    height: u32,
    array_size: u32,
    format: FramePixelFormat,
    y_srv: ID3D11ShaderResourceView,
    uv_srv: ID3D11ShaderResourceView,
}

/// Compiled HLSL shader pipeline objects.
struct D3d11Pipeline {
    vs: ID3D11VertexShader,
    ps_tex2d: ID3D11PixelShader,
    ps_array: ID3D11PixelShader,
    uniform_buf: ID3D11Buffer,
    sampler: ID3D11SamplerState,
}

/// Reusable single-slice VRAM fallback texture for older iGPUs that disallow `BIND_SHADER_RESOURCE`
/// directly on D3D11VA decoder `Texture2DArray` surfaces (still 100% GPU VRAM-to-VRAM).
struct VramCopyCache {
    width: u32,
    height: u32,
    format: DXGI_FORMAT,
    texture: ID3D11Texture2D,
    y_srv: ID3D11ShaderResourceView,
    uv_srv: ID3D11ShaderResourceView,
}

/// Reusable dynamic textures for CPU-staged NV12 / P010 fallback frames.
struct CpuUploadCache {
    width: u32,
    height: u32,
    format: FramePixelFormat,
    y_tex: ID3D11Texture2D,
    uv_tex: ID3D11Texture2D,
    y_srv: ID3D11ShaderResourceView,
    uv_srv: ID3D11ShaderResourceView,
}

/// Creates a D3D11 device with `BGRA_SUPPORT` (for Direct2D 1.1) and `VIDEO_SUPPORT` (for D3D11VA),
/// automatically falling back to non-video Hardware or WARP (for headless CI environments), and
/// enables `ID3D10Multithread::SetMultithreadProtected(true)`.
pub(crate) fn create_d3d11_device(
) -> Result<(ID3D11Device, ID3D11DeviceContext, bool), NativePlayerError> {
    let feature_levels = [D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0];
    let attempts: &[(windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE, D3D11_CREATE_DEVICE_FLAG, bool)] = &[
        (
            D3D_DRIVER_TYPE_HARDWARE,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT | D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
            false,
        ),
        (
            D3D_DRIVER_TYPE_HARDWARE,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            false,
        ),
        (
            D3D_DRIVER_TYPE_WARP,
            D3D11_CREATE_DEVICE_BGRA_SUPPORT,
            true,
        ),
    ];

    let mut last_err = String::new();
    for &(driver_type, flags, is_warp) in attempts {
        let mut device: Option<ID3D11Device> = None;
        let mut context: Option<ID3D11DeviceContext> = None;
        let mut actual_fl = D3D_FEATURE_LEVEL_11_0;
        let res = unsafe {
            D3D11CreateDevice(
                None::<&IDXGIAdapter>,
                driver_type,
                HMODULE::default(),
                flags,
                Some(&feature_levels),
                D3D11_SDK_VERSION,
                Some(&mut device),
                Some(&mut actual_fl),
                Some(&mut context),
            )
        };
        match (res, device, context) {
            (Ok(()), Some(dev), Some(ctx)) => {
                // Enable multithread protection immediately so decoder and render threads safely share
                // the ID3D11Device without undefined behavior.
                let mt: ID3D10Multithread = dev
                    .cast::<ID3D10Multithread>()
                    .or_else(|_| ctx.cast::<ID3D10Multithread>())
                    .map_err(|e| {
                        NativePlayerError::InitFailed(format!(
                            "Failed to query ID3D10Multithread: {e}"
                        ))
                    })?;
                unsafe {
                    let _ = mt.SetMultithreadProtected(true);
                }
                if is_warp {
                    tracing::info!("Initialized D3D11 device via WARP software adapter (BGRA + MT)");
                } else {
                    tracing::debug!(?flags, "Initialized hardware D3D11 device (BGRA + MT)");
                }
                return Ok((dev, ctx, is_warp));
            }
            (Err(err), _, _) => {
                last_err = format!("{err}");
            }
            _ => {
                last_err = "D3D11CreateDevice returned null device or context".to_string();
            }
        }
    }

    Err(NativePlayerError::InitFailed(format!(
        "D3D11CreateDevice failed across Hardware and WARP adapters: {last_err}"
    )))
}

fn compile_hlsl(entry: PCSTR, target: PCSTR) -> Result<Vec<u8>, NativePlayerError> {
    let mut code_blob: Option<ID3DBlob> = None;
    let mut err_blob: Option<ID3DBlob> = None;

    let res = unsafe {
        D3DCompile(
            SHADER_SOURCE.as_ptr() as *const c_void,
            SHADER_SOURCE.len(),
            s!("nv12_p010.hlsl"),
            None,
            None::<&ID3DInclude>,
            entry,
            target,
            0,
            0,
            &mut code_blob,
            Some(&mut err_blob),
        )
    };

    if let Err(err) = res {
        let detail = err_blob
            .as_ref()
            .map(|b| unsafe {
                let ptr = b.GetBufferPointer() as *const u8;
                let len = b.GetBufferSize();
                if ptr.is_null() || len == 0 {
                    String::new()
                } else {
                    String::from_utf8_lossy(slice::from_raw_parts(ptr, len)).into_owned()
                }
            })
            .unwrap_or_default();
        return Err(NativePlayerError::InitFailed(format!(
            "D3DCompile failed: {err} {detail}"
        )));
    }

    let blob = code_blob.ok_or_else(|| {
        NativePlayerError::InitFailed("D3DCompile returned null shader bytecode".to_string())
    })?;
    let bytes = unsafe {
        let ptr = blob.GetBufferPointer() as *const u8;
        let len = blob.GetBufferSize();
        slice::from_raw_parts(ptr, len).to_vec()
    };
    Ok(bytes)
}

fn create_pipeline(device: &ID3D11Device) -> Result<D3d11Pipeline, NativePlayerError> {
    let vs_code = compile_hlsl(s!("vs_main"), s!("vs_5_0"))?;
    let ps_tex2d_code = compile_hlsl(s!("ps_nv12_tex2d"), s!("ps_5_0"))?;
    let ps_array_code = compile_hlsl(s!("ps_nv12_array"), s!("ps_5_0"))?;

    unsafe {
        let mut vs: Option<ID3D11VertexShader> = None;
        device
            .CreateVertexShader(&vs_code, None::<&ID3D11ClassLinkage>, Some(&mut vs))
            .map_err(|e| NativePlayerError::InitFailed(format!("CreateVertexShader failed: {e}")))?;

        let mut ps_tex2d: Option<ID3D11PixelShader> = None;
        device
            .CreatePixelShader(
                &ps_tex2d_code,
                None::<&ID3D11ClassLinkage>,
                Some(&mut ps_tex2d),
            )
            .map_err(|e| {
                NativePlayerError::InitFailed(format!("CreatePixelShader(tex2d) failed: {e}"))
            })?;

        let mut ps_array: Option<ID3D11PixelShader> = None;
        device
            .CreatePixelShader(
                &ps_array_code,
                None::<&ID3D11ClassLinkage>,
                Some(&mut ps_array),
            )
            .map_err(|e| {
                NativePlayerError::InitFailed(format!("CreatePixelShader(array) failed: {e}"))
            })?;

        let buf_desc = D3D11_BUFFER_DESC {
            ByteWidth: size_of::<RenderUniforms>() as u32,
            Usage: D3D11_USAGE_DYNAMIC,
            BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32,
            CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
            MiscFlags: 0,
            StructureByteStride: 0,
        };
        let mut uniform_buf: Option<ID3D11Buffer> = None;
        device
            .CreateBuffer(&buf_desc, None, Some(&mut uniform_buf))
            .map_err(|e| NativePlayerError::InitFailed(format!("CreateBuffer failed: {e}")))?;

        let samp_desc = D3D11_SAMPLER_DESC {
            Filter: D3D11_FILTER_MIN_MAG_MIP_LINEAR,
            AddressU: D3D11_TEXTURE_ADDRESS_CLAMP,
            AddressV: D3D11_TEXTURE_ADDRESS_CLAMP,
            AddressW: D3D11_TEXTURE_ADDRESS_CLAMP,
            MipLODBias: 0.0,
            MaxAnisotropy: 1,
            ComparisonFunc: D3D11_COMPARISON_NEVER,
            BorderColor: [0.0; 4],
            MinLOD: 0.0,
            MaxLOD: f32::MAX,
        };
        let mut sampler: Option<ID3D11SamplerState> = None;
        device
            .CreateSamplerState(&samp_desc, Some(&mut sampler))
            .map_err(|e| NativePlayerError::InitFailed(format!("CreateSamplerState failed: {e}")))?;

        Ok(D3d11Pipeline {
            vs: vs.unwrap(),
            ps_tex2d: ps_tex2d.unwrap(),
            ps_array: ps_array.unwrap(),
            uniform_buf: uniform_buf.unwrap(),
            sampler: sampler.unwrap(),
        })
    }
}

fn create_planar_srvs_2d(
    device: &ID3D11Device,
    texture: &ID3D11Texture2D,
    pixel_format: FramePixelFormat,
) -> Result<(ID3D11ShaderResourceView, ID3D11ShaderResourceView), windows::core::Error> {
    let y_desc = D3D11_SHADER_RESOURCE_VIEW_DESC {
        Format: pixel_format.y_srv_format(),
        ViewDimension: D3D_SRV_DIMENSION_TEXTURE2D,
        Anonymous: D3D11_SHADER_RESOURCE_VIEW_DESC_0 {
            Texture2D: D3D11_TEX2D_SRV {
                MostDetailedMip: 0,
                MipLevels: 1,
            },
        },
    };
    let uv_desc = D3D11_SHADER_RESOURCE_VIEW_DESC {
        Format: pixel_format.uv_srv_format(),
        ViewDimension: D3D_SRV_DIMENSION_TEXTURE2D,
        Anonymous: D3D11_SHADER_RESOURCE_VIEW_DESC_0 {
            Texture2D: D3D11_TEX2D_SRV {
                MostDetailedMip: 0,
                MipLevels: 1,
            },
        },
    };

    unsafe {
        let mut y_srv: Option<ID3D11ShaderResourceView> = None;
        device.CreateShaderResourceView(texture, Some(&y_desc), Some(&mut y_srv))?;
        let mut uv_srv: Option<ID3D11ShaderResourceView> = None;
        device.CreateShaderResourceView(texture, Some(&uv_desc), Some(&mut uv_srv))?;
        Ok((y_srv.unwrap(), uv_srv.unwrap()))
    }
}

fn create_planar_srvs_array(
    device: &ID3D11Device,
    texture: &ID3D11Texture2D,
    array_size: u32,
    pixel_format: FramePixelFormat,
) -> Result<(ID3D11ShaderResourceView, ID3D11ShaderResourceView), windows::core::Error> {
    let safe_array_size = array_size.max(1);
    let y_desc = D3D11_SHADER_RESOURCE_VIEW_DESC {
        Format: pixel_format.y_srv_format(),
        ViewDimension: D3D_SRV_DIMENSION_TEXTURE2DARRAY,
        Anonymous: D3D11_SHADER_RESOURCE_VIEW_DESC_0 {
            Texture2DArray: D3D11_TEX2D_ARRAY_SRV {
                MostDetailedMip: 0,
                MipLevels: 1,
                FirstArraySlice: 0,
                ArraySize: safe_array_size,
            },
        },
    };
    let uv_desc = D3D11_SHADER_RESOURCE_VIEW_DESC {
        Format: pixel_format.uv_srv_format(),
        ViewDimension: D3D_SRV_DIMENSION_TEXTURE2DARRAY,
        Anonymous: D3D11_SHADER_RESOURCE_VIEW_DESC_0 {
            Texture2DArray: D3D11_TEX2D_ARRAY_SRV {
                MostDetailedMip: 0,
                MipLevels: 1,
                FirstArraySlice: 0,
                ArraySize: safe_array_size,
            },
        },
    };

    unsafe {
        let mut y_srv: Option<ID3D11ShaderResourceView> = None;
        device.CreateShaderResourceView(texture, Some(&y_desc), Some(&mut y_srv))?;
        let mut uv_srv: Option<ID3D11ShaderResourceView> = None;
        device.CreateShaderResourceView(texture, Some(&uv_desc), Some(&mut uv_srv))?;
        Ok((y_srv.unwrap(), uv_srv.unwrap()))
    }
}

/// Complete Direct3D 11 + Direct2D 1.1 SwapChain renderer bound to a native Win32 `HWND`.
pub(crate) struct D3d11Renderer {
    hwnd: HWND,
    width: u32,
    height: u32,
    dpi: f32,
    direct_array_srv_cache: Option<CachedDirectSrv>,
    direct_2d_srv_cache: Vec<CachedDirectSrv>,
    vram_copy_cache: Option<VramCopyCache>,
    cpu_upload_cache: Option<CpuUploadCache>,
    hud: HudD2d,
    rtv: Option<ID3D11RenderTargetView>,
    pipeline: D3d11Pipeline,
    swap_chain: IDXGISwapChain1,
    context: ID3D11DeviceContext,
    device: ID3D11Device,
    allow_tearing: bool,
    swap_flags: DXGI_SWAP_CHAIN_FLAG,
    rendered_frames: Arc<AtomicU64>,
}

impl D3d11Renderer {
    pub(crate) fn new(
        hwnd: HWND,
        width: u32,
        height: u32,
        dpi: f32,
        rendered_frames: Arc<AtomicU64>,
    ) -> Result<Self, NativePlayerError> {
        let safe_w = width.max(1);
        let safe_h = height.max(1);
        let safe_dpi = dpi.max(96.0);

        let (device, context, _is_warp) = create_d3d11_device()?;
        let pipeline = create_pipeline(&device)?;

        let dxgi_device: IDXGIDevice = device.cast().map_err(|e| {
            NativePlayerError::InitFailed(format!("QI IDXGIDevice failed: {e}"))
        })?;
        let adapter: IDXGIAdapter = unsafe { dxgi_device.GetAdapter() }.map_err(|e| {
            NativePlayerError::InitFailed(format!("IDXGIDevice::GetAdapter failed: {e}"))
        })?;
        let factory2: IDXGIFactory2 = unsafe { adapter.GetParent() }.map_err(|e| {
            NativePlayerError::InitFailed(format!("IDXGIAdapter::GetParent(Factory2) failed: {e}"))
        })?;

        // Check variable-refresh / tearing support via IDXGIFactory5.
        let mut allow_tearing = false;
        if let Ok(factory5) = factory2.cast::<IDXGIFactory5>() {
            let mut tearing_supported = BOOL(0);
            let ok = unsafe {
                factory5.CheckFeatureSupport(
                    DXGI_FEATURE_PRESENT_ALLOW_TEARING,
                    &mut tearing_supported as *mut BOOL as *mut c_void,
                    size_of::<BOOL>() as u32,
                )
            };
            if ok.is_ok() && tearing_supported.as_bool() {
                allow_tearing = true;
            }
        }

        let swap_flags = if allow_tearing {
            DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING
        } else {
            DXGI_SWAP_CHAIN_FLAG(0)
        };

        let sc_desc = DXGI_SWAP_CHAIN_DESC1 {
            Width: safe_w,
            Height: safe_h,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            Stereo: BOOL(0),
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
            BufferCount: SWAP_CHAIN_BUFFER_COUNT,
            Scaling: DXGI_SCALING_STRETCH,
            SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
            AlphaMode: DXGI_ALPHA_MODE_IGNORE,
            Flags: swap_flags.0 as u32,
        };

        let swap_chain = unsafe {
            factory2.CreateSwapChainForHwnd(
                &device,
                hwnd,
                &sc_desc,
                None,
                None::<&IDXGIOutput>,
            )
        }
        .map_err(|e| {
            NativePlayerError::InitFailed(format!("CreateSwapChainForHwnd failed: {e}"))
        })?;

        // Disable DXGI Alt+Enter exclusive fullscreen hijacking (we use borderless fullscreen).
        unsafe {
            let _ = factory2.MakeWindowAssociation(hwnd, DXGI_MWA_NO_ALT_ENTER);
        }

        let mut hud = HudD2d::new(&dxgi_device)?;
        let rtv = Self::create_backbuffer_rtv(&device, &swap_chain)?;
        hud.attach_backbuffer(&swap_chain, safe_dpi)?;

        Ok(Self {
            hwnd,
            width: safe_w,
            height: safe_h,
            dpi: safe_dpi,
            direct_array_srv_cache: None,
            direct_2d_srv_cache: Vec::new(),
            vram_copy_cache: None,
            cpu_upload_cache: None,
            hud,
            rtv: Some(rtv),
            pipeline,
            swap_chain,
            context,
            device,
            allow_tearing,
            swap_flags,
            rendered_frames,
        })
    }

    /// Returns a thread-safe clone of the underlying `ID3D11Device` for zero-copy decoding.
    pub(crate) fn shared_device(&self) -> SendD3d11Device {
        SendD3d11Device::new(self.device.clone())
    }

    pub(crate) fn set_dpi(&mut self, dpi: f32) {
        self.dpi = dpi.max(96.0);
    }

    /// Resizes the SwapChain backbuffers cleanly (releasing Direct2D and RTV references first).
    pub(crate) fn resize(&mut self, width: u32, height: u32) -> Result<(), NativePlayerError> {
        let safe_w = width.max(1);
        let safe_h = height.max(1);
        if safe_w == self.width && safe_h == self.height && self.rtv.is_some() {
            return Ok(());
        }

        unsafe {
            self.hud.release_target();
            self.context
                .OMSetRenderTargets(None, None::<&ID3D11DepthStencilView>);
            self.rtv = None;
            self.context.Flush();

            self.swap_chain
                .ResizeBuffers(
                    SWAP_CHAIN_BUFFER_COUNT,
                    safe_w,
                    safe_h,
                    DXGI_FORMAT_B8G8R8A8_UNORM,
                    self.swap_flags,
                )
                .map_err(|e| {
                    NativePlayerError::InitFailed(format!("SwapChain::ResizeBuffers failed: {e}"))
                })?;
        }

        self.width = safe_w;
        self.height = safe_h;
        let rtv = Self::create_backbuffer_rtv(&self.device, &self.swap_chain)?;
        self.rtv = Some(rtv);
        self.hud.attach_backbuffer(&self.swap_chain, self.dpi)?;
        Ok(())
    }

    /// Rebuilds the entire D3D11 device, SwapChain, shaders, and Direct2D HUD after GPU TDR / reset.
    pub(crate) fn rebuild_after_device_lost(&mut self) -> Result<SendD3d11Device, NativePlayerError> {
        tracing::warn!("Rebuilding D3D11 renderer after DXGI_ERROR_DEVICE_REMOVED/RESET");
        let fresh = Self::new(
            self.hwnd,
            self.width,
            self.height,
            self.dpi,
            Arc::clone(&self.rendered_frames),
        )?;
        let new_dev = fresh.shared_device();
        *self = fresh;
        Ok(new_dev)
    }

    /// Renders the latest decoded video frame (if any) plus the Direct2D capsule HUD onto the
    /// backbuffer and presents via Flip-Discard SwapChain.
    ///
    /// Only increments `rendered_frames` when `is_new_video_frame` is true so static-desktop HUD
    /// repaints do not manufacture fake FPS readings.
    pub(crate) fn render_and_present(
        &mut self,
        frame: Option<&DecodedVideoFrame>,
        hud_state: &HudRenderState,
        is_new_video_frame: bool,
    ) -> PresentOutcome {
        let Some(rtv) = self.rtv.clone() else {
            return PresentOutcome::DeviceResetNeedIdr;
        };

        unsafe {
            self.context
                .OMSetRenderTargets(Some(&[Some(rtv.clone())]), None::<&ID3D11DepthStencilView>);
            self.context
                .ClearRenderTargetView(&rtv, &[0.0, 0.0, 0.0, 1.0]);

            let viewport = D3D11_VIEWPORT {
                TopLeftX: 0.0,
                TopLeftY: 0.0,
                Width: self.width as f32,
                Height: self.height as f32,
                MinDepth: 0.0,
                MaxDepth: 1.0,
            };
            self.context.RSSetViewports(Some(&[viewport]));

            if let Some(video) = frame {
                self.draw_video_frame(video);
            }

            // Unbind RTV before Direct2D draws onto the same DXGI backbuffer surface.
            self.context
                .OMSetRenderTargets(None, None::<&ID3D11DepthStencilView>);
        }

        // Direct2D 1.1 HUD drawn directly on the same SwapChain backbuffer (0 cost when collapsed).
        self.hud.draw(hud_state, self.width, self.dpi);

        let present_flags = if self.allow_tearing {
            DXGI_PRESENT_ALLOW_TEARING
        } else {
            DXGI_PRESENT(0)
        };
        let hr = unsafe { self.swap_chain.Present(0, present_flags) };
        if hr == DXGI_ERROR_DEVICE_REMOVED || hr == DXGI_ERROR_DEVICE_RESET {
            tracing::warn!(
                hresult = format_args!("0x{:08X}", hr.0 as u32),
                "SwapChain::Present reported GPU device loss"
            );
            return PresentOutcome::DeviceResetNeedIdr;
        }

        if hr.is_ok() && is_new_video_frame && frame.is_some() {
            self.rendered_frames.fetch_add(1, Ordering::Release);
        }
        PresentOutcome::Presented
    }

    unsafe fn draw_video_frame(&mut self, frame: &DecodedVideoFrame) {
        let Some(vp) = compute_video_viewport(
            self.width as f64,
            self.height as f64,
            frame.width,
            frame.height,
        ) else {
            return;
        };

        // Resolve SRVs, shader mode (array vs 2D), slice index, and visible UV bounds.
        let binding = match &frame.source {
            DecodedFrameSource::D3d11Texture {
                texture,
                array_slice,
                ..
            } => self.prepare_d3d11_texture_srvs(texture.inner(), *array_slice, frame),
            DecodedFrameSource::CpuPlanes {
                y_plane,
                y_stride,
                uv_plane,
                uv_stride,
            } => self.prepare_cpu_plane_srvs(frame, y_plane, *y_stride, uv_plane, *uv_stride),
        };

        let Some((y_srv, uv_srv, use_array_ps, slice_idx, uv_scale, y_uv_max, c_uv_max)) = binding
        else {
            return;
        };

        let uniforms = RenderUniforms {
            ndc_scale: [vp.ndc_scale_x, vp.ndc_scale_y],
            color_matrix: frame.color_matrix as i32,
            full_range: frame.color_range as i32,
            is_p010: i32::from(frame.format == FramePixelFormat::P010),
            array_slice: slice_idx as i32,
            uv_scale,
            y_uv_max,
            c_uv_max,
        };

        let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
        if self
            .context
            .Map(
                &self.pipeline.uniform_buf,
                0,
                D3D11_MAP_WRITE_DISCARD,
                0,
                Some(&mut mapped),
            )
            .is_ok()
            && !mapped.pData.is_null()
        {
            std::ptr::copy_nonoverlapping(
                &uniforms as *const RenderUniforms as *const u8,
                mapped.pData as *mut u8,
                size_of::<RenderUniforms>(),
            );
            self.context.Unmap(&self.pipeline.uniform_buf, 0);
        }

        self.context
            .IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
        self.context.VSSetShader(&self.pipeline.vs, None);
        self.context
            .VSSetConstantBuffers(0, Some(&[Some(self.pipeline.uniform_buf.clone())]));
        self.context
            .PSSetConstantBuffers(0, Some(&[Some(self.pipeline.uniform_buf.clone())]));
        self.context
            .PSSetSamplers(0, Some(&[Some(self.pipeline.sampler.clone())]));

        if use_array_ps {
            self.context.PSSetShader(&self.pipeline.ps_array, None);
            self.context
                .PSSetShaderResources(2, Some(&[Some(y_srv), Some(uv_srv)]));
            self.context.Draw(4, 0);
            self.context.PSSetShaderResources(2, Some(&[None, None]));
        } else {
            self.context.PSSetShader(&self.pipeline.ps_tex2d, None);
            self.context
                .PSSetShaderResources(0, Some(&[Some(y_srv), Some(uv_srv)]));
            self.context.Draw(4, 0);
            self.context.PSSetShaderResources(0, Some(&[None, None]));
        }
    }

    unsafe fn prepare_d3d11_texture_srvs(
        &mut self,
        texture: &ID3D11Texture2D,
        array_slice: u32,
        frame: &DecodedVideoFrame,
    ) -> Option<(
        ID3D11ShaderResourceView,
        ID3D11ShaderResourceView,
        bool,
        u32,
        [f32; 2],
        [f32; 2],
        [f32; 2],
    )> {
        let mut desc = D3D11_TEXTURE2D_DESC::default();
        texture.GetDesc(&mut desc);
        let tex_w = desc.Width.max(1);
        let tex_h = desc.Height.max(1);
        let (uv_scale, y_uv_max, c_uv_max) =
            compute_uv_bounds(frame.width, frame.height, tex_w, tex_h);

        let has_srv_flag = (desc.BindFlags & D3D11_BIND_SHADER_RESOURCE.0 as u32) != 0;
        if has_srv_flag {
            let tex_ptr = texture.as_raw() as usize;
            if desc.ArraySize > 1 {
                // FFmpeg D3D11VA reuses a single Texture2DArray across all frames.
                // Cache its planar SRV pair by texture pointer and immediately drop any stale
                // entry on resolution/format/pool change to avoid pinning old decoder VRAM.
                let hit = self.direct_array_srv_cache.as_ref().is_some_and(|c| {
                    c.tex_ptr == tex_ptr
                        && c.width == tex_w
                        && c.height == tex_h
                        && c.array_size == desc.ArraySize
                        && c.format == frame.format
                });
                if !hit {
                    if let Ok((y_srv, uv_srv)) = create_planar_srvs_array(
                        &self.device,
                        texture,
                        desc.ArraySize,
                        frame.format,
                    ) {
                        self.direct_array_srv_cache = Some(CachedDirectSrv {
                            tex_ptr,
                            width: tex_w,
                            height: tex_h,
                            array_size: desc.ArraySize,
                            format: frame.format,
                            y_srv,
                            uv_srv,
                        });
                    }
                }
                if let Some(ref c) = self.direct_array_srv_cache {
                    if c.tex_ptr == tex_ptr
                        && c.width == tex_w
                        && c.height == tex_h
                        && c.array_size == desc.ArraySize
                        && c.format == frame.format
                    {
                        return Some((
                            c.y_srv.clone(),
                            c.uv_srv.clone(),
                            true,
                            array_slice,
                            uv_scale,
                            y_uv_max,
                            c_uv_max,
                        ));
                    }
                }
            } else {
                // Single-slice DXGI texture pool (e.g. Media Foundation MFT): cache by pointer
                // up to MAX_CACHED_2D_SRVS entries, clearing immediately on format/size change.
                if self.direct_2d_srv_cache.first().is_some_and(|c| {
                    c.width != tex_w || c.height != tex_h || c.format != frame.format
                }) {
                    self.direct_2d_srv_cache.clear();
                }
                if let Some(pos) = self
                    .direct_2d_srv_cache
                    .iter()
                    .position(|c| c.tex_ptr == tex_ptr)
                {
                    let c = &self.direct_2d_srv_cache[pos];
                    return Some((
                        c.y_srv.clone(),
                        c.uv_srv.clone(),
                        false,
                        0,
                        uv_scale,
                        y_uv_max,
                        c_uv_max,
                    ));
                }
                if let Ok((y_srv, uv_srv)) =
                    create_planar_srvs_2d(&self.device, texture, frame.format)
                {
                    if self.direct_2d_srv_cache.len() >= MAX_CACHED_2D_SRVS {
                        self.direct_2d_srv_cache.remove(0);
                    }
                    self.direct_2d_srv_cache.push(CachedDirectSrv {
                        tex_ptr,
                        width: tex_w,
                        height: tex_h,
                        array_size: 1,
                        format: frame.format,
                        y_srv: y_srv.clone(),
                        uv_srv: uv_srv.clone(),
                    });
                    return Some((y_srv, uv_srv, false, 0, uv_scale, y_uv_max, c_uv_max));
                }
            }
        }

        // Older Intel/AMD iGPU fallback: decoder array texture lacks BIND_SHADER_RESOURCE.
        // Perform a VRAM-only GPU CopySubresourceRegion into a single-slice SRV-bindable texture
        // (zero CPU readback).
        let target_format = if desc.Format == DXGI_FORMAT_P010 || frame.format == FramePixelFormat::P010 {
            DXGI_FORMAT_P010
        } else {
            DXGI_FORMAT_NV12
        };
        let need_recreate = match &self.vram_copy_cache {
            Some(c) => c.width != tex_w || c.height != tex_h || c.format != target_format,
            None => true,
        };
        if need_recreate {
            let copy_desc = D3D11_TEXTURE2D_DESC {
                Width: tex_w,
                Height: tex_h,
                MipLevels: 1,
                ArraySize: 1,
                Format: target_format,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DEFAULT,
                BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                CPUAccessFlags: 0,
                MiscFlags: 0,
            };
            let mut copy_tex: Option<ID3D11Texture2D> = None;
            if self
                .device
                .CreateTexture2D(&copy_desc, None, Some(&mut copy_tex))
                .is_err()
            {
                return None;
            }
            let copy_tex = copy_tex?;
            let (y_srv, uv_srv) = create_planar_srvs_2d(&self.device, &copy_tex, frame.format).ok()?;
            self.vram_copy_cache = Some(VramCopyCache {
                width: tex_w,
                height: tex_h,
                format: target_format,
                texture: copy_tex,
                y_srv,
                uv_srv,
            });
        }

        let cache = self.vram_copy_cache.as_ref()?;
        self.context
            .CopySubresourceRegion(&cache.texture, 0, 0, 0, 0, texture, array_slice, None);
        Some((
            cache.y_srv.clone(),
            cache.uv_srv.clone(),
            false,
            0,
            uv_scale,
            y_uv_max,
            c_uv_max,
        ))
    }

    unsafe fn prepare_cpu_plane_srvs(
        &mut self,
        frame: &DecodedVideoFrame,
        y_plane: &[u8],
        y_stride: usize,
        uv_plane: &[u8],
        uv_stride: usize,
    ) -> Option<(
        ID3D11ShaderResourceView,
        ID3D11ShaderResourceView,
        bool,
        u32,
        [f32; 2],
        [f32; 2],
        [f32; 2],
    )> {
        let w = frame.width.max(2);
        let h = frame.height.max(2);
        let uv_w = (w + 1) / 2;
        let uv_h = (h + 1) / 2;

        let need_recreate = match &self.cpu_upload_cache {
            Some(c) => c.width != w || c.height != h || c.format != frame.format,
            None => true,
        };
        if need_recreate {
            let y_desc = D3D11_TEXTURE2D_DESC {
                Width: w,
                Height: h,
                MipLevels: 1,
                ArraySize: 1,
                Format: frame.format.y_srv_format(),
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DYNAMIC,
                BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
                MiscFlags: 0,
            };
            let uv_desc = D3D11_TEXTURE2D_DESC {
                Width: uv_w,
                Height: uv_h,
                MipLevels: 1,
                ArraySize: 1,
                Format: frame.format.uv_srv_format(),
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DYNAMIC,
                BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
                MiscFlags: 0,
            };
            let mut y_tex: Option<ID3D11Texture2D> = None;
            let mut uv_tex: Option<ID3D11Texture2D> = None;
            self.device
                .CreateTexture2D(&y_desc, None, Some(&mut y_tex))
                .ok()?;
            self.device
                .CreateTexture2D(&uv_desc, None, Some(&mut uv_tex))
                .ok()?;
            let y_tex = y_tex?;
            let uv_tex = uv_tex?;

            let mut y_srv: Option<ID3D11ShaderResourceView> = None;
            let mut uv_srv: Option<ID3D11ShaderResourceView> = None;
            self.device
                .CreateShaderResourceView(&y_tex, None, Some(&mut y_srv))
                .ok()?;
            self.device
                .CreateShaderResourceView(&uv_tex, None, Some(&mut uv_srv))
                .ok()?;

            self.cpu_upload_cache = Some(CpuUploadCache {
                width: w,
                height: h,
                format: frame.format,
                y_tex,
                uv_tex,
                y_srv: y_srv?,
                uv_srv: uv_srv?,
            });
        }

        let cache = self.cpu_upload_cache.as_ref()?;
        let bpc = frame.format.bytes_per_component();

        // Upload Y plane
        let mut mapped_y = D3D11_MAPPED_SUBRESOURCE::default();
        if self
            .context
            .Map(
                &cache.y_tex,
                0,
                D3D11_MAP_WRITE_DISCARD,
                0,
                Some(&mut mapped_y),
            )
            .is_ok()
            && !mapped_y.pData.is_null()
        {
            let row_bytes = (w as usize * bpc).min(y_stride).min(mapped_y.RowPitch as usize);
            for row in 0..(h as usize) {
                let src_off = row * y_stride;
                if src_off + row_bytes > y_plane.len() {
                    break;
                }
                let dst = (mapped_y.pData as *mut u8).add(row * mapped_y.RowPitch as usize);
                std::ptr::copy_nonoverlapping(y_plane.as_ptr().add(src_off), dst, row_bytes);
            }
            self.context.Unmap(&cache.y_tex, 0);
        }

        // Upload UV interleaved plane
        let mut mapped_uv = D3D11_MAPPED_SUBRESOURCE::default();
        if self
            .context
            .Map(
                &cache.uv_tex,
                0,
                D3D11_MAP_WRITE_DISCARD,
                0,
                Some(&mut mapped_uv),
            )
            .is_ok()
            && !mapped_uv.pData.is_null()
        {
            let row_bytes = (uv_w as usize * 2 * bpc)
                .min(uv_stride)
                .min(mapped_uv.RowPitch as usize);
            for row in 0..(uv_h as usize) {
                let src_off = row * uv_stride;
                if src_off + row_bytes > uv_plane.len() {
                    break;
                }
                let dst = (mapped_uv.pData as *mut u8).add(row * mapped_uv.RowPitch as usize);
                std::ptr::copy_nonoverlapping(uv_plane.as_ptr().add(src_off), dst, row_bytes);
            }
            self.context.Unmap(&cache.uv_tex, 0);
        }

        let (uv_scale, y_uv_max, c_uv_max) = compute_uv_bounds(w, h, w, h);
        Some((
            cache.y_srv.clone(),
            cache.uv_srv.clone(),
            false,
            0,
            uv_scale,
            y_uv_max,
            c_uv_max,
        ))
    }

    fn create_backbuffer_rtv(
        device: &ID3D11Device,
        swap_chain: &IDXGISwapChain1,
    ) -> Result<ID3D11RenderTargetView, NativePlayerError> {
        unsafe {
            let backbuffer: ID3D11Texture2D = swap_chain.GetBuffer(0).map_err(|e| {
                NativePlayerError::InitFailed(format!(
                    "SwapChain::GetBuffer(ID3D11Texture2D) failed: {e}"
                ))
            })?;
            let mut rtv: Option<ID3D11RenderTargetView> = None;
            device
                .CreateRenderTargetView(&backbuffer, None, Some(&mut rtv))
                .map_err(|e| {
                    NativePlayerError::InitFailed(format!("CreateRenderTargetView failed: {e}"))
                })?;
            Ok(rtv.unwrap())
        }
    }
}

impl Drop for D3d11Renderer {
    fn drop(&mut self) {
        self.direct_array_srv_cache = None;
        self.direct_2d_srv_cache.clear();
        self.vram_copy_cache = None;
        self.cpu_upload_cache = None;
        self.hud.release_target();
        self.rtv = None;
    }
}

/// Headless hardware/WARP D3D11 pipeline probe:
/// 1. Creates a D3D11 device (`BGRA_SUPPORT`) and verifies `ID3D10Multithread::SetMultithreadProtected(true)`.
/// 2. Compiles `shaders/nv12_p010.hlsl` (`vs_main`, `ps_nv12_tex2d`, `ps_nv12_array`) at runtime via `D3DCompile`.
/// 3. Creates NV12 (`R8_UNORM`/`R8G8_UNORM`) and P010 (`R16_UNORM`/`R16G16_UNORM`) Texture2D / Texture2DArray SRVs.
/// 4. Executes a real offscreen draw pass onto a BGRA8 render target to validate full GPU shader binding.
pub fn probe_d3d11_pipeline() -> Result<(), NativePlayerError> {
    let (device, context, _is_warp) = create_d3d11_device()?;
    let pipeline = create_pipeline(&device)?;

    unsafe {
        // Verify ID3D10Multithread protection is genuinely active.
        let mt: ID3D10Multithread = device
            .cast::<ID3D10Multithread>()
            .or_else(|_| context.cast::<ID3D10Multithread>())
            .map_err(|e| {
                NativePlayerError::InitFailed(format!("ID3D10Multithread cast failed: {e}"))
            })?;
        if !mt.GetMultithreadProtected().as_bool() {
            return Err(NativePlayerError::InitFailed(
                "ID3D10Multithread::GetMultithreadProtected returned FALSE".to_string(),
            ));
        }

        // Create an offscreen 64x64 BGRA8 render target.
        let rt_desc = D3D11_TEXTURE2D_DESC {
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
            BindFlags: D3D11_BIND_RENDER_TARGET.0 as u32,
            CPUAccessFlags: 0,
            MiscFlags: 0,
        };
        let mut rt_tex: Option<ID3D11Texture2D> = None;
        device
            .CreateTexture2D(&rt_desc, None, Some(&mut rt_tex))
            .map_err(|e| {
                NativePlayerError::InitFailed(format!("probe CreateTexture2D(BGRA) failed: {e}"))
            })?;
        let rt_tex = rt_tex.unwrap();
        let mut rtv: Option<ID3D11RenderTargetView> = None;
        device
            .CreateRenderTargetView(&rt_tex, None, Some(&mut rtv))
            .map_err(|e| {
                NativePlayerError::InitFailed(format!("probe CreateRenderTargetView failed: {e}"))
            })?;
        let rtv = rtv.unwrap();

        // Validate NV12 Texture2DArray SRV binding (zero-copy D3D11VA path).
        let nv12_arr_desc = D3D11_TEXTURE2D_DESC {
            Width: 64,
            Height: 64,
            MipLevels: 1,
            ArraySize: 2,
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
        let mut nv12_arr: Option<ID3D11Texture2D> = None;
        if device
            .CreateTexture2D(&nv12_arr_desc, None, Some(&mut nv12_arr))
            .is_ok()
        {
            if let Some(tex) = nv12_arr {
                let (y_srv, uv_srv) =
                    create_planar_srvs_array(&device, &tex, 2, FramePixelFormat::Nv12).map_err(
                        |e| {
                            NativePlayerError::InitFailed(format!(
                                "probe NV12 Texture2DArray SRV failed: {e}"
                            ))
                        },
                    )?;

                let (uv_scale, y_uv_max, c_uv_max) = compute_uv_bounds(64, 64, 64, 64);
                let uniforms = RenderUniforms {
                    ndc_scale: [1.0, 1.0],
                    color_matrix: ColorMatrix::Bt709 as i32,
                    full_range: ColorRange::Limited as i32,
                    is_p010: 0,
                    array_slice: 0,
                    uv_scale,
                    y_uv_max,
                    c_uv_max,
                };
                let mut mapped = D3D11_MAPPED_SUBRESOURCE::default();
                context
                    .Map(
                        &pipeline.uniform_buf,
                        0,
                        D3D11_MAP_WRITE_DISCARD,
                        0,
                        Some(&mut mapped),
                    )
                    .map_err(|e| {
                        NativePlayerError::InitFailed(format!("probe uniform Map failed: {e}"))
                    })?;
                std::ptr::copy_nonoverlapping(
                    &uniforms as *const RenderUniforms as *const u8,
                    mapped.pData as *mut u8,
                    size_of::<RenderUniforms>(),
                );
                context.Unmap(&pipeline.uniform_buf, 0);

                let vp = D3D11_VIEWPORT {
                    TopLeftX: 0.0,
                    TopLeftY: 0.0,
                    Width: 64.0,
                    Height: 64.0,
                    MinDepth: 0.0,
                    MaxDepth: 1.0,
                };
                context.OMSetRenderTargets(
                    Some(&[Some(rtv.clone())]),
                    None::<&ID3D11DepthStencilView>,
                );
                context.RSSetViewports(Some(&[vp]));
                context.ClearRenderTargetView(&rtv, &[0.0, 0.0, 0.0, 1.0]);
                context.IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
                context.VSSetShader(&pipeline.vs, None);
                context.PSSetShader(&pipeline.ps_array, None);
                context.VSSetConstantBuffers(0, Some(&[Some(pipeline.uniform_buf.clone())]));
                context.PSSetConstantBuffers(0, Some(&[Some(pipeline.uniform_buf.clone())]));
                context.PSSetSamplers(0, Some(&[Some(pipeline.sampler.clone())]));
                context.PSSetShaderResources(2, Some(&[Some(y_srv), Some(uv_srv)]));
                context.Draw(4, 0);
                context.PSSetShaderResources(2, Some(&[None, None]));
                context.Flush();
            }
        }

        // Also validate P010 10-bit dynamic plane SRV creation (always supported on FL 11.0+).
        let p010_y_desc = D3D11_TEXTURE2D_DESC {
            Width: 64,
            Height: 64,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_R16_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DYNAMIC,
            BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
            CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
            MiscFlags: 0,
        };
        let p010_uv_desc = D3D11_TEXTURE2D_DESC {
            Width: 32,
            Height: 32,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_R16G16_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DYNAMIC,
            BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
            CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
            MiscFlags: 0,
        };
        let mut p010_y: Option<ID3D11Texture2D> = None;
        let mut p010_uv: Option<ID3D11Texture2D> = None;
        device
            .CreateTexture2D(&p010_y_desc, None, Some(&mut p010_y))
            .map_err(|e| {
                NativePlayerError::InitFailed(format!("probe P010 Y texture failed: {e}"))
            })?;
        device
            .CreateTexture2D(&p010_uv_desc, None, Some(&mut p010_uv))
            .map_err(|e| {
                NativePlayerError::InitFailed(format!("probe P010 UV texture failed: {e}"))
            })?;
        let mut p010_y_srv: Option<ID3D11ShaderResourceView> = None;
        let mut p010_uv_srv: Option<ID3D11ShaderResourceView> = None;
        device
            .CreateShaderResourceView(&p010_y.unwrap(), None, Some(&mut p010_y_srv))
            .map_err(|e| NativePlayerError::InitFailed(format!("probe P010 Y SRV failed: {e}")))?;
        device
            .CreateShaderResourceView(&p010_uv.unwrap(), None, Some(&mut p010_uv_srv))
            .map_err(|e| NativePlayerError::InitFailed(format!("probe P010 UV SRV failed: {e}")))?;

        Ok(())
    }
}
