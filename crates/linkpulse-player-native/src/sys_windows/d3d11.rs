//! Direct3D 11 zero-copy NV12/P010 video renderer with 5-buffer Flip-Discard low-latency
//! SwapChain, cached planar SRVs, Direct2D 1.1 same-SwapChain HUD composition, and automatic GPU
//! device-lost (TDR) recovery.

use std::any::Any;
use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::mem::size_of;
use std::slice;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use windows::core::{s, Interface, BOOL, HRESULT, PCSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE, HMODULE, HWND, S_OK};
use windows::Win32::Graphics::Direct3D::Fxc::D3DCompile;
use windows::Win32::Graphics::Direct3D::{
    ID3DBlob, ID3DInclude, D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP,
    D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_11_1, D3D_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP,
    D3D_SRV_DIMENSION_TEXTURE2D, D3D_SRV_DIMENSION_TEXTURE2DARRAY,
};
use windows::Win32::Graphics::Direct3D10::ID3D10Multithread;
use windows::Win32::Graphics::Direct3D11::{
    D3D11CreateDevice, ID3D11Buffer, ID3D11ClassLinkage, ID3D11DepthStencilView, ID3D11Device,
    ID3D11DeviceContext, ID3D11PixelShader, ID3D11RasterizerState, ID3D11RenderTargetView,
    ID3D11SamplerState, ID3D11ShaderResourceView, ID3D11Texture2D, ID3D11VertexShader,
    D3D11_BIND_CONSTANT_BUFFER, D3D11_BIND_RENDER_TARGET, D3D11_BIND_SHADER_RESOURCE,
    D3D11_BUFFER_DESC, D3D11_COMPARISON_NEVER, D3D11_CPU_ACCESS_READ, D3D11_CPU_ACCESS_WRITE,
    D3D11_CREATE_DEVICE_BGRA_SUPPORT, D3D11_CREATE_DEVICE_FLAG, D3D11_CREATE_DEVICE_VIDEO_SUPPORT,
    D3D11_CULL_NONE, D3D11_FILL_SOLID, D3D11_FILTER_MIN_MAG_MIP_LINEAR, D3D11_MAPPED_SUBRESOURCE,
    D3D11_MAP_READ, D3D11_MAP_WRITE_DISCARD, D3D11_RASTERIZER_DESC, D3D11_SAMPLER_DESC,
    D3D11_SDK_VERSION, D3D11_SHADER_RESOURCE_VIEW_DESC, D3D11_SHADER_RESOURCE_VIEW_DESC_0,
    D3D11_TEX2D_ARRAY_SRV, D3D11_TEX2D_SRV, D3D11_TEXTURE2D_DESC, D3D11_TEXTURE_ADDRESS_CLAMP,
    D3D11_USAGE_DEFAULT, D3D11_USAGE_DYNAMIC, D3D11_USAGE_STAGING, D3D11_VIEWPORT,
};
use windows::Win32::Graphics::Dxgi::Common::{
    DXGI_ALPHA_MODE_IGNORE, DXGI_FORMAT, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_FORMAT_NV12,
    DXGI_FORMAT_P010, DXGI_FORMAT_R16G16_UNORM, DXGI_FORMAT_R16_UNORM, DXGI_FORMAT_R8G8_UNORM,
    DXGI_FORMAT_R8_UNORM, DXGI_SAMPLE_DESC,
};
use windows::Win32::Graphics::Dxgi::{
    IDXGIAdapter, IDXGIDevice, IDXGIFactory2, IDXGIFactory5, IDXGIOutput, IDXGISwapChain1,
    IDXGISwapChain2, DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_DEVICE_RESET,
    DXGI_FEATURE_PRESENT_ALLOW_TEARING, DXGI_MWA_NO_ALT_ENTER, DXGI_PRESENT,
    DXGI_PRESENT_ALLOW_TEARING, DXGI_SCALING_STRETCH, DXGI_SWAP_CHAIN_DESC1, DXGI_SWAP_CHAIN_FLAG,
    DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING, DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT,
    DXGI_SWAP_EFFECT_FLIP_DISCARD, DXGI_USAGE_RENDER_TARGET_OUTPUT,
};
use windows::Win32::System::Threading::{
    DeleteCriticalSection, EnterCriticalSection, InitializeCriticalSectionEx, LeaveCriticalSection,
    WaitForSingleObjectEx, CRITICAL_SECTION,
};

use crate::geometry::compute_video_viewport;
use crate::sys_windows::hud_d2d::{HudD2d, HudRenderState};
use crate::{NativePlayerError, PlayerControlEvent};

const SHADER_SOURCE: &str = include_str!("../../shaders/nv12_p010.hlsl");
/// 3-buffer Flip-Discard SwapChain paired with `DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT`
/// and `SetMaximumFrameLatency(1)`: 1 displayed + 1 queued + 1 being drawn, cutting 4K swapchain
/// VRAM while preventing Flip-Discard buffer starvation.
pub(crate) const SWAP_CHAIN_BUFFER_COUNT: u32 = 3;
const MAX_CACHED_2D_SRVS: usize = 8;
const D3D11_CONTEXT_LOCK_SPIN_COUNT: u32 = 4000;

/// Reentrant spin-guarded Win32 `CRITICAL_SECTION` shared between `D3d11Renderer` (Immediate
/// Context video + Direct2D draw) and FFmpeg's `AVD3D11VADeviceContext.{lock, unlock, lock_ctx}`.
///
/// Lock discipline:
/// - Acquired around D3D11 Immediate Context submission (`draw_video_frame`, `hud.draw`,
///   `ResizeBuffers`, and inside FFmpeg's D3D11VA `DecoderBeginFrame..DecoderEndFrame`).
/// - NEVER held across `WaitForSingleObjectEx(frame_latency_waitable)` or `SwapChain::Present()`.
pub(crate) struct D3d11ContextLock {
    cs: UnsafeCell<CRITICAL_SECTION>,
}

// SAFETY: Win32 `CRITICAL_SECTION` is specifically designed for cross-thread mutual exclusion.
unsafe impl Send for D3d11ContextLock {}
unsafe impl Sync for D3d11ContextLock {}

impl D3d11ContextLock {
    pub(crate) fn new() -> Self {
        let mut cs = CRITICAL_SECTION::default();
        unsafe {
            let _ = InitializeCriticalSectionEx(&mut cs, D3D11_CONTEXT_LOCK_SPIN_COUNT, 0);
        }
        Self {
            cs: UnsafeCell::new(cs),
        }
    }

    #[inline]
    pub(crate) fn lock(&self) -> D3d11ContextLockGuard<'_> {
        unsafe {
            EnterCriticalSection(self.cs.get());
        }
        D3d11ContextLockGuard { lock: self }
    }

    #[inline]
    pub(crate) unsafe fn lock_raw(&self) {
        EnterCriticalSection(self.cs.get());
    }

    #[inline]
    pub(crate) unsafe fn unlock_raw(&self) {
        LeaveCriticalSection(self.cs.get());
    }
}

impl Drop for D3d11ContextLock {
    fn drop(&mut self) {
        unsafe {
            DeleteCriticalSection(self.cs.get());
        }
    }
}

/// RAII guard for [`D3d11ContextLock`].
pub(crate) struct D3d11ContextLockGuard<'a> {
    lock: &'a D3d11ContextLock,
}

impl Drop for D3d11ContextLockGuard<'_> {
    fn drop(&mut self) {
        unsafe {
            LeaveCriticalSection(self.lock.cs.get());
        }
    }
}

/// C-ABI `lock` callback wired into FFmpeg's `AVD3D11VADeviceContext.lock`.
///
/// # Safety
/// `lock_ctx` must be a valid pointer to a live [`D3d11ContextLock`] (retained by the chained
/// `AVHWDeviceContext.free` callback until after `device_uninit`).
pub(crate) unsafe extern "C" fn d3d11_context_lock_cb(lock_ctx: *mut c_void) {
    if !lock_ctx.is_null() {
        let lock = &*(lock_ctx as *const D3d11ContextLock);
        lock.lock_raw();
    }
}

/// C-ABI `unlock` callback wired into FFmpeg's `AVD3D11VADeviceContext.unlock`.
///
/// # Safety
/// `lock_ctx` must match the prior [`d3d11_context_lock_cb`] call on this thread.
pub(crate) unsafe extern "C" fn d3d11_context_unlock_cb(lock_ctx: *mut c_void) {
    if !lock_ctx.is_null() {
        let lock = &*(lock_ctx as *const D3d11ContextLock);
        lock.unlock_raw();
    }
}

/// RAII wrapper around a Win32 `HANDLE` (such as DXGI's Frame Latency Waitable Object).
struct OwnedWaitHandle(HANDLE);

unsafe impl Send for OwnedWaitHandle {}
unsafe impl Sync for OwnedWaitHandle {}

impl OwnedWaitHandle {
    #[inline]
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedWaitHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = HANDLE::default();
        }
    }
}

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

/// Thread-safe bundle carrying a multithread-protected `ID3D11Device`, its shared Immediate
/// `ID3D11DeviceContext`, the shared [`D3d11ContextLock`] synchronizing FFmpeg D3D11VA against
/// `RenderPacerThread`, and the renderer's monotonic `device_generation`.
///
/// SAFETY: Only constructed after `ID3D10Multithread::SetMultithreadProtected(true)` succeeds on
/// the underlying device, so COM AddRef/Release and D3D11 calls are synchronized across threads.
#[derive(Clone)]
pub(crate) struct SendD3d11Device {
    device: ID3D11Device,
    context: ID3D11DeviceContext,
    context_lock: Arc<D3d11ContextLock>,
    generation: u64,
}

unsafe impl Send for SendD3d11Device {}
unsafe impl Sync for SendD3d11Device {}

impl SendD3d11Device {
    pub(crate) fn new(device: ID3D11Device) -> Self {
        let context = unsafe { device.GetImmediateContext() }
            .expect("ID3D11Device::GetImmediateContext must return immediate context");
        Self {
            device,
            context,
            context_lock: Arc::new(D3d11ContextLock::new()),
            generation: 0,
        }
    }

    #[inline]
    pub(crate) fn with_shared_context(
        device: ID3D11Device,
        context: ID3D11DeviceContext,
        context_lock: Arc<D3d11ContextLock>,
        generation: u64,
    ) -> Self {
        Self {
            device,
            context,
            context_lock,
            generation,
        }
    }

    #[inline]
    pub(crate) fn inner(&self) -> &ID3D11Device {
        &self.device
    }

    #[inline]
    pub(crate) fn context(&self) -> &ID3D11DeviceContext {
        &self.context
    }

    #[inline]
    pub(crate) fn context_lock(&self) -> &Arc<D3d11ContextLock> {
        &self.context_lock
    }

    #[inline]
    pub(crate) fn generation(&self) -> u64 {
        self.generation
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
    /// Host presentation timestamp in microseconds (0 when synthetic/unpaced).
    pub pts_us: u64,
    /// Host processing latency in 1/10 ms units (0 when unavailable).
    pub host_processing_latency_100us: u16,
    /// Monotonic client instant when decoding completed (used for pacer queue-age telemetry).
    pub decode_done_at: Option<Instant>,
    /// Renderer `device_generation` this GPU texture belongs to (`0` for CPU-staged frames).
    pub device_generation: u64,
    /// Monotonic decoder pool generation so SRV caches clear immediately on codec/decoder reset.
    pub decoder_pool_gen: u64,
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

/// Returns `true` strictly when `IDXGISwapChain1::Present` returned `S_OK`, excluding
/// non-displayed success status codes such as `DXGI_STATUS_OCCLUDED`, `DXGI_STATUS_CLIPPED`,
/// `DXGI_STATUS_MODE_CHANGED`, and `S_FALSE`.
#[inline]
pub(crate) fn is_strict_present_ok(hr: HRESULT) -> bool {
    hr == S_OK
}

/// Atomically claims the one-shot `FirstFramePresented` transition when a newly decoded video
/// frame was drawn and `IDXGISwapChain1::Present` strictly returned `S_OK`.
#[inline]
pub(crate) fn try_claim_first_frame_presented(
    hr: HRESULT,
    is_new_video_frame: bool,
    video_drawn: bool,
    first_frame_presented: &AtomicBool,
) -> bool {
    if !is_strict_present_ok(hr) || !is_new_video_frame || !video_drawn {
        return false;
    }
    !first_frame_presented.swap(true, Ordering::AcqRel)
}

/// Computes `(uv_scale, y_uv_max, c_uv_max)` for sampling a `visible_w × visible_h` video frame
/// out of a `tex_w × tex_h` NV12/P010 texture.
///
/// Half-texel clamping (`(w - 0.5) / tex_w` for luma, `(w - 1.0) / tex_w` for 4:2:0 chroma)
/// prevents bilinear filtering and RGSS from sampling into macroblock/CTU padding rows
/// (e.g. 1080 -> 1088), eliminating the green bottom/right edge artifact.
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
    rasterizer: ID3D11RasterizerState,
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
    let attempts: &[(
        windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE,
        D3D11_CREATE_DEVICE_FLAG,
        bool,
    )] = &[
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
                // Enable multithread protection immediately so decoder and render threads safely
                // share the ID3D11Device without undefined behavior.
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

        let rs_desc = D3D11_RASTERIZER_DESC {
            FillMode: D3D11_FILL_SOLID,
            CullMode: D3D11_CULL_NONE,
            FrontCounterClockwise: BOOL(0),
            DepthBias: 0,
            DepthBiasClamp: 0.0,
            SlopeScaledDepthBias: 0.0,
            DepthClipEnable: BOOL(1),
            ScissorEnable: BOOL(0),
            MultisampleEnable: BOOL(0),
            AntialiasedLineEnable: BOOL(0),
        };
        let mut rasterizer: Option<ID3D11RasterizerState> = None;
        device
            .CreateRasterizerState(&rs_desc, Some(&mut rasterizer))
            .map_err(|e| {
                NativePlayerError::InitFailed(format!("CreateRasterizerState failed: {e}"))
            })?;

        Ok(D3d11Pipeline {
            vs: vs.unwrap(),
            ps_tex2d: ps_tex2d.unwrap(),
            ps_array: ps_array.unwrap(),
            uniform_buf: uniform_buf.unwrap(),
            sampler: sampler.unwrap(),
            rasterizer: rasterizer.unwrap(),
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

/// Live GPU / DXGI / Direct2D resources owned by `D3d11Renderer`.
///
/// Field declaration order is intentional so Rust drops dependent views, cached SRVs/textures,
/// D2D backbuffer target, and shaders strictly BEFORE dropping `swap_chain`, `context`, and
/// `device`.
struct D3d11GpuState {
    direct_array_srv_cache: Option<CachedDirectSrv>,
    direct_2d_srv_cache: Vec<CachedDirectSrv>,
    vram_copy_cache: Option<VramCopyCache>,
    cpu_upload_cache: Option<CpuUploadCache>,
    rtv: Option<ID3D11RenderTargetView>,
    hud: HudD2d,
    pipeline: D3d11Pipeline,
    frame_latency_waitable: Option<OwnedWaitHandle>,
    swap_chain: IDXGISwapChain1,
    context: ID3D11DeviceContext,
    device: ID3D11Device,
    context_lock: Arc<D3d11ContextLock>,
    allow_tearing: bool,
    swap_flags: DXGI_SWAP_CHAIN_FLAG,
    active_pool_gen: u64,
}

impl D3d11GpuState {
    fn new(
        hwnd: HWND,
        safe_w: u32,
        safe_h: u32,
        safe_dpi: f32,
    ) -> Result<Self, NativePlayerError> {
        let (device, context, _is_warp) = create_d3d11_device()?;
        let context_lock = Arc::new(D3d11ContextLock::new());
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

        let base_flags = if allow_tearing {
            DXGI_SWAP_CHAIN_FLAG_ALLOW_TEARING
        } else {
            DXGI_SWAP_CHAIN_FLAG(0)
        };
        let waitable_flags = base_flags | DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT;

        let make_desc = |flags: DXGI_SWAP_CHAIN_FLAG| DXGI_SWAP_CHAIN_DESC1 {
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
            Flags: flags.0 as u32,
        };

        // Prefer waitable SwapChain (`FRAME_LATENCY_WAITABLE_OBJECT`) + `SetMaximumFrameLatency(1)`
        // to strictly bound GPU flip-queue depth to 1 frame; fall back gracefully on drivers that
        // disallow waitable objects.
        let (swap_chain, swap_flags) = match unsafe {
            factory2.CreateSwapChainForHwnd(
                &device,
                hwnd,
                &make_desc(waitable_flags),
                None,
                None::<&IDXGIOutput>,
            )
        } {
            Ok(sc) => (sc, waitable_flags),
            Err(err) => {
                tracing::debug!(
                    error = %err,
                    "CreateSwapChainForHwnd with FRAME_LATENCY_WAITABLE_OBJECT fell back to non-waitable swapchain"
                );
                let sc = unsafe {
                    factory2.CreateSwapChainForHwnd(
                        &device,
                        hwnd,
                        &make_desc(base_flags),
                        None,
                        None::<&IDXGIOutput>,
                    )
                }
                .map_err(|e| {
                    NativePlayerError::InitFailed(format!("CreateSwapChainForHwnd failed: {e}"))
                })?;
                (sc, base_flags)
            }
        };

        let mut frame_latency_waitable = None;
        if (swap_flags.0 & DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT.0) != 0 {
            if let Ok(sc2) = swap_chain.cast::<IDXGISwapChain2>() {
                unsafe {
                    let _ = sc2.SetMaximumFrameLatency(1);
                    let wait_handle = sc2.GetFrameLatencyWaitableObject();
                    if !wait_handle.is_invalid() && !wait_handle.0.is_null() {
                        frame_latency_waitable = Some(OwnedWaitHandle(wait_handle));
                    }
                }
            }
        }

        // Disable DXGI Alt+Enter exclusive fullscreen hijacking (we use borderless fullscreen).
        unsafe {
            let _ = factory2.MakeWindowAssociation(hwnd, DXGI_MWA_NO_ALT_ENTER);
        }

        let mut hud = HudD2d::new(&dxgi_device)?;
        let rtv = D3d11Renderer::create_backbuffer_rtv(&device, &swap_chain)?;
        hud.attach_backbuffer(&swap_chain, safe_dpi)?;

        Ok(Self {
            direct_array_srv_cache: None,
            direct_2d_srv_cache: Vec::new(),
            vram_copy_cache: None,
            cpu_upload_cache: None,
            rtv: Some(rtv),
            hud,
            pipeline,
            frame_latency_waitable,
            swap_chain,
            context,
            device,
            context_lock,
            allow_tearing,
            swap_flags,
            active_pool_gen: 0,
        })
    }
}

impl Drop for D3d11GpuState {
    fn drop(&mut self) {
        // Explicitly release cached SRVs/textures, D2D backbuffer target, RTV, and clear context
        // state + flush under the shared D3D11 context lock so DXGI detaches the old FLIP_DISCARD
        // SwapChain from HWND immediately without racing any lingering FFmpeg teardown.
        let _guard = self.context_lock.lock();
        self.direct_array_srv_cache = None;
        self.direct_2d_srv_cache.clear();
        self.vram_copy_cache = None;
        self.cpu_upload_cache = None;
        self.hud.release_target();
        self.rtv = None;
        unsafe {
            self.context
                .OMSetRenderTargets(None, None::<&ID3D11DepthStencilView>);
            self.context
                .PSSetShaderResources(0, Some(&[None, None, None, None]));
            self.context.ClearState();
            self.context.Flush();
        }
    }
}

/// Complete Direct3D 11 + Direct2D 1.1 SwapChain renderer bound to a native Win32 `HWND`.
///
/// Exclusively owned by `RenderPacerThread` during live streaming (`#14` Phase 5).
pub(crate) struct D3d11Renderer {
    hwnd: HWND,
    width: u32,
    height: u32,
    dpi: f32,
    device_generation: u64,
    last_render_us: u32,
    last_present_us: u32,
    rendered_frames: Arc<AtomicU64>,
    first_frame_presented: Arc<AtomicBool>,
    on_control: Option<Arc<dyn Fn(PlayerControlEvent) + Send + Sync>>,
    gpu: Option<D3d11GpuState>,
}

// SAFETY: `D3d11Renderer` is exclusively owned by a single rendering thread at a time
// (`RenderPacerThread`), and all shared `ID3D11Device` / `ID3D11DeviceContext` access is guarded
// by `ID3D10Multithread` + `D3d11ContextLock`.
unsafe impl Send for D3d11Renderer {}

impl D3d11Renderer {
    #[allow(dead_code)]
    pub(crate) fn new(
        hwnd: HWND,
        width: u32,
        height: u32,
        dpi: f32,
        rendered_frames: Arc<AtomicU64>,
    ) -> Result<Self, NativePlayerError> {
        Self::new_with_control(
            hwnd,
            width,
            height,
            dpi,
            rendered_frames,
            Arc::new(AtomicBool::new(false)),
            None,
        )
    }

    pub(crate) fn new_with_control(
        hwnd: HWND,
        width: u32,
        height: u32,
        dpi: f32,
        rendered_frames: Arc<AtomicU64>,
        first_frame_presented: Arc<AtomicBool>,
        on_control: Option<Arc<dyn Fn(PlayerControlEvent) + Send + Sync>>,
    ) -> Result<Self, NativePlayerError> {
        let safe_w = width.max(1);
        let safe_h = height.max(1);
        let safe_dpi = dpi.max(96.0);
        let gpu = D3d11GpuState::new(hwnd, safe_w, safe_h, safe_dpi)?;

        Ok(Self {
            hwnd,
            width: safe_w,
            height: safe_h,
            dpi: safe_dpi,
            device_generation: 0,
            last_render_us: 0,
            last_present_us: 0,
            rendered_frames,
            first_frame_presented,
            on_control,
            gpu: Some(gpu),
        })
    }

    /// Returns a thread-safe clone of the underlying `ID3D11Device`, Immediate Context, shared
    /// `D3d11ContextLock`, and active `device_generation` for zero-copy hardware decoding.
    pub(crate) fn shared_device(&self) -> SendD3d11Device {
        let gpu = self
            .gpu
            .as_ref()
            .expect("D3d11Renderer::shared_device called while GPU state is absent");
        SendD3d11Device::with_shared_context(
            gpu.device.clone(),
            gpu.context.clone(),
            Arc::clone(&gpu.context_lock),
            self.device_generation,
        )
    }

    #[inline]
    pub(crate) fn device_generation(&self) -> u64 {
        self.device_generation
    }

    pub(crate) fn set_dpi(&mut self, dpi: f32) {
        self.dpi = dpi.max(96.0);
    }

    /// Clears cached decoder texture SRVs/VRAM staging copies (called on decoder pool resets or
    /// stream teardown so old 4K decoder `Texture2DArray` surfaces are never pinned).
    pub(crate) fn clear_decoder_caches(&mut self) {
        if let Some(gpu) = self.gpu.as_mut() {
            let _guard = gpu.context_lock.lock();
            gpu.direct_array_srv_cache = None;
            gpu.direct_2d_srv_cache.clear();
            gpu.vram_copy_cache = None;
            gpu.active_pool_gen = 0;
        }
    }

    /// Waits on DXGI's Frame Latency Waitable Object strictly OUTSIDE `D3d11ContextLock` so GPU
    /// flip queue depth stays bounded to 1 frame without stalling FFmpeg D3D11VA decoding.
    pub(crate) fn wait_for_frame_latency(&self, timeout_ms: u32) {
        if let Some(gpu) = self.gpu.as_ref() {
            if let Some(ref handle) = gpu.frame_latency_waitable {
                unsafe {
                    let _ = WaitForSingleObjectEx(handle.raw(), timeout_ms, false);
                }
            }
        }
    }

    /// Resizes the SwapChain backbuffers cleanly (releasing Direct2D and RTV references first
    /// under `D3d11ContextLock`, preserving `swap_flags` including waitable/tearing flags).
    pub(crate) fn resize(&mut self, width: u32, height: u32) -> Result<(), NativePlayerError> {
        let safe_w = width.max(1);
        let safe_h = height.max(1);
        let Some(gpu) = self.gpu.as_mut() else {
            self.width = safe_w;
            self.height = safe_h;
            return Ok(());
        };
        if safe_w == self.width && safe_h == self.height && gpu.rtv.is_some() {
            return Ok(());
        }

        {
            let _ctx_guard = gpu.context_lock.lock();
            unsafe {
                gpu.hud.release_target();
                gpu.context
                    .OMSetRenderTargets(None, None::<&ID3D11DepthStencilView>);
                gpu.rtv = None;
                gpu.context.Flush();

                gpu.swap_chain
                    .ResizeBuffers(
                        SWAP_CHAIN_BUFFER_COUNT,
                        safe_w,
                        safe_h,
                        DXGI_FORMAT_B8G8R8A8_UNORM,
                        gpu.swap_flags,
                    )
                    .map_err(|e| {
                        NativePlayerError::InitFailed(format!(
                            "SwapChain::ResizeBuffers failed: {e}"
                        ))
                    })?;
            }

            self.width = safe_w;
            self.height = safe_h;
            let rtv = Self::create_backbuffer_rtv(&gpu.device, &gpu.swap_chain)?;
            gpu.rtv = Some(rtv);
            gpu.hud.attach_backbuffer(&gpu.swap_chain, self.dpi)?;
        }
        Ok(())
    }

    /// Rebuilds the entire D3D11 device, SwapChain, shaders, and Direct2D HUD after GPU TDR / reset.
    pub(crate) fn rebuild_after_device_lost(&mut self) -> Result<SendD3d11Device, NativePlayerError> {
        tracing::warn!("Rebuilding D3D11 renderer after DXGI_ERROR_DEVICE_REMOVED/RESET");
        // CRITICAL: Drop old SwapChain, RTV, D2D HUD target, and cached SRVs BEFORE creating a
        // new FLIP_DISCARD SwapChain on the same HWND, otherwise DXGI rejects the second swap
        // chain with DXGI_ERROR_INVALID_CALL.
        self.gpu = None;

        self.device_generation = self.device_generation.wrapping_add(1);
        let fresh_gpu = D3d11GpuState::new(self.hwnd, self.width, self.height, self.dpi)?;
        let new_dev = SendD3d11Device::with_shared_context(
            fresh_gpu.device.clone(),
            fresh_gpu.context.clone(),
            Arc::clone(&fresh_gpu.context_lock),
            self.device_generation,
        );
        self.gpu = Some(fresh_gpu);
        Ok(new_dev)
    }

    /// Returns `(render_us, present_us)` recorded by the most recent [`Self::render_and_present`].
    #[inline]
    pub(crate) fn last_frame_timings_us(&self) -> (u32, u32) {
        (self.last_render_us, self.last_present_us)
    }

    /// Renders the latest decoded video frame (if any) plus the Direct2D capsule HUD onto the
    /// backbuffer and presents via Flip-Discard SwapChain.
    ///
    /// Strictly holds `D3d11ContextLock` ONLY across Immediate Context submission (`ClearRTV` +
    /// video draw + D2D HUD draw) and RELEASES it BEFORE `SwapChain::Present()`.
    /// Only increments `rendered_frames` when `is_new_video_frame` is true so static-desktop HUD
    /// repaints do not manufacture fake FPS readings.
    pub(crate) fn render_and_present(
        &mut self,
        frame: Option<&DecodedVideoFrame>,
        hud_state: &HudRenderState,
        is_new_video_frame: bool,
    ) -> PresentOutcome {
        let width = self.width;
        let height = self.height;
        let dpi = self.dpi;
        let expected_dev_gen = self.device_generation;
        let Some(gpu) = self.gpu.as_mut() else {
            return PresentOutcome::DeviceResetNeedIdr;
        };

        let Some(rtv) = gpu.rtv.clone() else {
            return PresentOutcome::DeviceResetNeedIdr;
        };

        let top_offset_px = hud_state.video_top_offset_px(height, dpi);
        let video_h = height.saturating_sub(top_offset_px).max(1);

        // Guard against stale-generation D3D11 textures from a pre-TDR device entering the new
        // renderer's Immediate Context.
        let safe_frame = frame.filter(|f| match &f.source {
            DecodedFrameSource::D3d11Texture { .. } => f.device_generation == expected_dev_gen,
            DecodedFrameSource::CpuPlanes { .. } => true,
        });

        let render_start = Instant::now();
        let mut video_drawn = false;
        let ctx_lock = Arc::clone(&gpu.context_lock);
        let (swap_chain, allow_tearing) = {
            let _ctx_guard = ctx_lock.lock();

            if let Some(video) = safe_frame {
                if video.decoder_pool_gen != 0 && video.decoder_pool_gen != gpu.active_pool_gen {
                    gpu.direct_array_srv_cache = None;
                    gpu.direct_2d_srv_cache.clear();
                    gpu.vram_copy_cache = None;
                    gpu.active_pool_gen = video.decoder_pool_gen;
                }
            }

            unsafe {
                gpu.context
                    .OMSetRenderTargets(Some(&[Some(rtv.clone())]), None::<&ID3D11DepthStencilView>);
                // Deep charcoal slate (#0E1117) letterbox canvas instead of stark CMD pitch-black.
                gpu.context
                    .ClearRenderTargetView(&rtv, &[0.055, 0.067, 0.090, 1.0]);

                let viewport = D3D11_VIEWPORT {
                    TopLeftX: 0.0,
                    TopLeftY: top_offset_px as f32,
                    Width: width as f32,
                    Height: video_h as f32,
                    MinDepth: 0.0,
                    MaxDepth: 1.0,
                };
                gpu.context.RSSetViewports(Some(&[viewport]));

                if let Some(video) = safe_frame {
                    video_drawn = Self::draw_video_frame(gpu, width, video_h, video);
                }

                // Unbind RTV before Direct2D draws onto the same DXGI backbuffer surface.
                gpu.context
                    .OMSetRenderTargets(None, None::<&ID3D11DepthStencilView>);
            }

            // Direct2D 1.1 HUD (40 DIP UU top bar + bottom-right stats overlay) drawn directly on
            // the same SwapChain backbuffer (0 cost when both overlays are inactive).
            gpu.hud.draw(hud_state, width, height, dpi);

            (gpu.swap_chain.clone(), gpu.allow_tearing)
        }; // <-- `D3d11ContextLock` DROPPED strictly BEFORE `SwapChain::Present`!
        let render_us = render_start.elapsed().as_micros().min(u32::MAX as u128) as u32;

        // Capability-gated ALLOW_TEARING: enabled in borderless fullscreen for VRR / 160 Hz
        // ultra-low-latency scanout; windowed mode uses Present(0, 0) (DWM tear-free).
        let present_flags = if allow_tearing && hud_state.fullscreen {
            DXGI_PRESENT_ALLOW_TEARING
        } else {
            DXGI_PRESENT(0)
        };
        let present_start = Instant::now();
        let hr = unsafe { swap_chain.Present(0, present_flags) };
        let present_us = present_start.elapsed().as_micros().min(u32::MAX as u128) as u32;
        self.last_render_us = render_us;
        self.last_present_us = present_us;

        if hr == DXGI_ERROR_DEVICE_REMOVED || hr == DXGI_ERROR_DEVICE_RESET {
            tracing::warn!(
                hresult = format_args!("0x{:08X}", hr.0 as u32),
                "SwapChain::Present reported GPU device loss"
            );
            return PresentOutcome::DeviceResetNeedIdr;
        }

        if is_strict_present_ok(hr) && is_new_video_frame && video_drawn {
            self.rendered_frames.fetch_add(1, Ordering::Release);
        }
        if try_claim_first_frame_presented(
            hr,
            is_new_video_frame,
            video_drawn,
            &self.first_frame_presented,
        ) {
            if let Some(ref on_control) = self.on_control {
                on_control(PlayerControlEvent::FirstFramePresented);
            }
        }
        PresentOutcome::Presented
    }

    unsafe fn draw_video_frame(
        gpu: &mut D3d11GpuState,
        width: u32,
        height: u32,
        frame: &DecodedVideoFrame,
    ) -> bool {
        let Some(vp) = compute_video_viewport(
            width as f64,
            height as f64,
            frame.width,
            frame.height,
        ) else {
            return false;
        };

        // Resolve SRVs, shader mode (array vs 2D), slice index, and visible UV bounds.
        let binding = match &frame.source {
            DecodedFrameSource::D3d11Texture {
                texture,
                array_slice,
                ..
            } => Self::prepare_d3d11_texture_srvs(gpu, texture.inner(), *array_slice, frame),
            DecodedFrameSource::CpuPlanes {
                y_plane,
                y_stride,
                uv_plane,
                uv_stride,
            } => Self::prepare_cpu_plane_srvs(gpu, frame, y_plane, *y_stride, uv_plane, *uv_stride),
        };

        let Some((y_srv, uv_srv, use_array_ps, slice_idx, uv_scale, y_uv_max, c_uv_max)) = binding
        else {
            return false;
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
        if gpu
            .context
            .Map(
                &gpu.pipeline.uniform_buf,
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
            gpu.context.Unmap(&gpu.pipeline.uniform_buf, 0);
        }

        // Explicitly restore D3D11 pipeline state because Direct2D 1.1 shares this immediate
        // context for HUD composition and leaves custom InputLayout / Blend / Rasterizer / Scissor
        // state bound after EndDraw().
        gpu.context.IASetInputLayout(None);
        gpu.context
            .IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
        gpu.context.RSSetState(&gpu.pipeline.rasterizer);
        gpu.context.OMSetBlendState(None, None, 0xFFFF_FFFF);
        gpu.context.OMSetDepthStencilState(None, 0);
        gpu.context.VSSetShader(&gpu.pipeline.vs, None);
        gpu.context
            .VSSetConstantBuffers(0, Some(&[Some(gpu.pipeline.uniform_buf.clone())]));
        gpu.context
            .PSSetConstantBuffers(0, Some(&[Some(gpu.pipeline.uniform_buf.clone())]));
        gpu.context
            .PSSetSamplers(0, Some(&[Some(gpu.pipeline.sampler.clone())]));

        if use_array_ps {
            gpu.context.PSSetShader(&gpu.pipeline.ps_array, None);
            gpu.context
                .PSSetShaderResources(2, Some(&[Some(y_srv), Some(uv_srv)]));
            gpu.context.Draw(4, 0);
            gpu.context.PSSetShaderResources(2, Some(&[None, None]));
        } else {
            gpu.context.PSSetShader(&gpu.pipeline.ps_tex2d, None);
            gpu.context
                .PSSetShaderResources(0, Some(&[Some(y_srv), Some(uv_srv)]));
            gpu.context.Draw(4, 0);
            gpu.context.PSSetShaderResources(0, Some(&[None, None]));
        }
        true
    }

    unsafe fn prepare_d3d11_texture_srvs(
        gpu: &mut D3d11GpuState,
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
        // Defense-in-depth strict whitelist: never bind or copy arbitrary DXGI formats as NV12.
        let validated_format = match desc.Format {
            DXGI_FORMAT_NV12 => FramePixelFormat::Nv12,
            DXGI_FORMAT_P010 => FramePixelFormat::P010,
            unsupported => {
                tracing::warn!(
                    dxgi_format = unsupported.0,
                    "Refusing to bind unsupported D3D11 video texture DXGI_FORMAT"
                );
                return None;
            }
        };
        if validated_format != frame.format {
            tracing::warn!(
                dxgi_format = desc.Format.0,
                frame_format = ?frame.format,
                "D3D11 video texture DXGI_FORMAT disagrees with DecodedVideoFrame pixel format"
            );
            return None;
        }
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
                let hit = gpu.direct_array_srv_cache.as_ref().is_some_and(|c| {
                    c.tex_ptr == tex_ptr
                        && c.width == tex_w
                        && c.height == tex_h
                        && c.array_size == desc.ArraySize
                        && c.format == frame.format
                });
                if !hit {
                    if let Ok((y_srv, uv_srv)) = create_planar_srvs_array(
                        &gpu.device,
                        texture,
                        desc.ArraySize,
                        frame.format,
                    ) {
                        gpu.direct_array_srv_cache = Some(CachedDirectSrv {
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
                if let Some(ref c) = gpu.direct_array_srv_cache {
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
                if gpu.direct_2d_srv_cache.first().is_some_and(|c| {
                    c.width != tex_w || c.height != tex_h || c.format != frame.format
                }) {
                    gpu.direct_2d_srv_cache.clear();
                }
                if let Some(pos) = gpu
                    .direct_2d_srv_cache
                    .iter()
                    .position(|c| c.tex_ptr == tex_ptr)
                {
                    let c = &gpu.direct_2d_srv_cache[pos];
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
                    create_planar_srvs_2d(&gpu.device, texture, frame.format)
                {
                    if gpu.direct_2d_srv_cache.len() >= MAX_CACHED_2D_SRVS {
                        gpu.direct_2d_srv_cache.remove(0);
                    }
                    gpu.direct_2d_srv_cache.push(CachedDirectSrv {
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
        let target_format = validated_format.dxgi_surface_format();
        let need_recreate = match &gpu.vram_copy_cache {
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
            if gpu
                .device
                .CreateTexture2D(&copy_desc, None, Some(&mut copy_tex))
                .is_err()
            {
                return None;
            }
            let copy_tex = copy_tex?;
            let (y_srv, uv_srv) = create_planar_srvs_2d(&gpu.device, &copy_tex, frame.format).ok()?;
            gpu.vram_copy_cache = Some(VramCopyCache {
                width: tex_w,
                height: tex_h,
                format: target_format,
                texture: copy_tex,
                y_srv,
                uv_srv,
            });
        }

        let cache = gpu.vram_copy_cache.as_ref()?;
        gpu.context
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
        gpu: &mut D3d11GpuState,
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

        let need_recreate = match &gpu.cpu_upload_cache {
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
            gpu.device
                .CreateTexture2D(&y_desc, None, Some(&mut y_tex))
                .ok()?;
            gpu.device
                .CreateTexture2D(&uv_desc, None, Some(&mut uv_tex))
                .ok()?;
            let y_tex = y_tex?;
            let uv_tex = uv_tex?;

            let mut y_srv: Option<ID3D11ShaderResourceView> = None;
            let mut uv_srv: Option<ID3D11ShaderResourceView> = None;
            gpu.device
                .CreateShaderResourceView(&y_tex, None, Some(&mut y_srv))
                .ok()?;
            gpu.device
                .CreateShaderResourceView(&uv_tex, None, Some(&mut uv_srv))
                .ok()?;

            gpu.cpu_upload_cache = Some(CpuUploadCache {
                width: w,
                height: h,
                format: frame.format,
                y_tex,
                uv_tex,
                y_srv: y_srv?,
                uv_srv: uv_srv?,
            });
        }

        let cache = gpu.cpu_upload_cache.as_ref()?;
        let bpc = frame.format.bytes_per_component();

        // Upload Y plane
        let mut mapped_y = D3D11_MAPPED_SUBRESOURCE::default();
        if gpu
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
            let row_bytes = (w as usize * bpc)
                .min(y_stride)
                .min(mapped_y.RowPitch as usize);
            for row in 0..(h as usize) {
                let src_off = row * y_stride;
                if src_off + row_bytes > y_plane.len() {
                    break;
                }
                let dst = (mapped_y.pData as *mut u8).add(row * mapped_y.RowPitch as usize);
                std::ptr::copy_nonoverlapping(y_plane.as_ptr().add(src_off), dst, row_bytes);
            }
            gpu.context.Unmap(&cache.y_tex, 0);
        }

        // Upload UV interleaved plane
        let mut mapped_uv = D3D11_MAPPED_SUBRESOURCE::default();
        if gpu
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
            gpu.context.Unmap(&cache.uv_tex, 0);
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

/// Headless hardware/WARP D3D11 pipeline probe:
/// 1. Creates a D3D11 device (`BGRA_SUPPORT`) and verifies `ID3D10Multithread::SetMultithreadProtected(true)`.
/// 2. Compiles `shaders/nv12_p010.hlsl` (`vs_main`, `ps_nv12_tex2d`, `ps_nv12_array`) at runtime via `D3DCompile`.
/// 3. Creates NV12 (`R8_UNORM`/`R8G8_UNORM`) and P010 (`R16_UNORM`/`R16G16_UNORM`) Texture2D / Texture2DArray SRVs.
/// 4. Executes real offscreen draw passes onto a BGRA8 render target and reads back the center
///    pixel under default culling (`RSSetState(None)`) to prove clockwise winding prevents black screen.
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

        let (uv_scale_64, y_uv_max_64, c_uv_max_64) = compute_uv_bounds(64, 64, 64, 64);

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

                let uniforms = RenderUniforms {
                    ndc_scale: [1.0, 1.0],
                    color_matrix: ColorMatrix::Bt709 as i32,
                    full_range: ColorRange::Limited as i32,
                    is_p010: 0,
                    array_slice: 0,
                    uv_scale: uv_scale_64,
                    y_uv_max: y_uv_max_64,
                    c_uv_max: c_uv_max_64,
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
                context.IASetInputLayout(None);
                context.IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
                context.RSSetState(&pipeline.rasterizer);
                context.OMSetBlendState(None, None, 0xFFFF_FFFF);
                context.OMSetDepthStencilState(None, 0);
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

        // Render a bright NV12 frame (Y=235, Cb=128, Cr=128 => white RGB) via ps_nv12_tex2d
        // and read back the center pixel to prove the fullscreen quad is not back-face culled.
        let y_desc = D3D11_TEXTURE2D_DESC {
            Width: 64,
            Height: 64,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_R8_UNORM,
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
            Width: 32,
            Height: 32,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_R8G8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_DYNAMIC,
            BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
            CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
            MiscFlags: 0,
        };
        let mut nv12_y: Option<ID3D11Texture2D> = None;
        let mut nv12_uv: Option<ID3D11Texture2D> = None;
        device
            .CreateTexture2D(&y_desc, None, Some(&mut nv12_y))
            .map_err(|e| NativePlayerError::InitFailed(format!("probe NV12 Y tex failed: {e}")))?;
        device
            .CreateTexture2D(&uv_desc, None, Some(&mut nv12_uv))
            .map_err(|e| NativePlayerError::InitFailed(format!("probe NV12 UV tex failed: {e}")))?;
        let nv12_y = nv12_y.unwrap();
        let nv12_uv = nv12_uv.unwrap();

        let mut mapped_y = D3D11_MAPPED_SUBRESOURCE::default();
        context
            .Map(&nv12_y, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut mapped_y))
            .map_err(|e| NativePlayerError::InitFailed(format!("probe NV12 Y Map failed: {e}")))?;
        for row in 0..64usize {
            let dst = (mapped_y.pData as *mut u8).add(row * mapped_y.RowPitch as usize);
            std::ptr::write_bytes(dst, 235u8, 64);
        }
        context.Unmap(&nv12_y, 0);

        let mut mapped_uv = D3D11_MAPPED_SUBRESOURCE::default();
        context
            .Map(&nv12_uv, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut mapped_uv))
            .map_err(|e| NativePlayerError::InitFailed(format!("probe NV12 UV Map failed: {e}")))?;
        for row in 0..32usize {
            let dst = (mapped_uv.pData as *mut u8).add(row * mapped_uv.RowPitch as usize);
            std::ptr::write_bytes(dst, 128u8, 64);
        }
        context.Unmap(&nv12_uv, 0);

        let mut nv12_y_srv: Option<ID3D11ShaderResourceView> = None;
        let mut nv12_uv_srv: Option<ID3D11ShaderResourceView> = None;
        device
            .CreateShaderResourceView(&nv12_y, None, Some(&mut nv12_y_srv))
            .map_err(|e| NativePlayerError::InitFailed(format!("probe NV12 Y SRV failed: {e}")))?;
        device
            .CreateShaderResourceView(&nv12_uv, None, Some(&mut nv12_uv_srv))
            .map_err(|e| NativePlayerError::InitFailed(format!("probe NV12 UV SRV failed: {e}")))?;

        let uniforms_2d = RenderUniforms {
            ndc_scale: [1.0, 1.0],
            color_matrix: ColorMatrix::Bt709 as i32,
            full_range: ColorRange::Limited as i32,
            is_p010: 0,
            array_slice: 0,
            uv_scale: uv_scale_64,
            y_uv_max: y_uv_max_64,
            c_uv_max: c_uv_max_64,
        };
        let mut mapped_u = D3D11_MAPPED_SUBRESOURCE::default();
        context
            .Map(
                &pipeline.uniform_buf,
                0,
                D3D11_MAP_WRITE_DISCARD,
                0,
                Some(&mut mapped_u),
            )
            .map_err(|e| {
                NativePlayerError::InitFailed(format!("probe 2D uniform Map failed: {e}"))
            })?;
        std::ptr::copy_nonoverlapping(
            &uniforms_2d as *const RenderUniforms as *const u8,
            mapped_u.pData as *mut u8,
            size_of::<RenderUniforms>(),
        );
        context.Unmap(&pipeline.uniform_buf, 0);

        let vp_2d = D3D11_VIEWPORT {
            TopLeftX: 0.0,
            TopLeftY: 0.0,
            Width: 64.0,
            Height: 64.0,
            MinDepth: 0.0,
            MaxDepth: 1.0,
        };
        context.OMSetRenderTargets(Some(&[Some(rtv.clone())]), None::<&ID3D11DepthStencilView>);
        context.RSSetViewports(Some(&[vp_2d]));
        context.ClearRenderTargetView(&rtv, &[0.0, 0.0, 0.0, 1.0]);
        context.IASetInputLayout(None);
        context.IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
        // Verify with default rasterizer (None) FIRST so HLSL clockwise winding itself is enforced!
        context.RSSetState(None);
        context.OMSetBlendState(None, None, 0xFFFF_FFFF);
        context.OMSetDepthStencilState(None, 0);
        context.VSSetShader(&pipeline.vs, None);
        context.PSSetShader(&pipeline.ps_tex2d, None);
        context.VSSetConstantBuffers(0, Some(&[Some(pipeline.uniform_buf.clone())]));
        context.PSSetConstantBuffers(0, Some(&[Some(pipeline.uniform_buf.clone())]));
        context.PSSetSamplers(0, Some(&[Some(pipeline.sampler.clone())]));
        context.PSSetShaderResources(0, Some(&[nv12_y_srv, nv12_uv_srv]));
        context.Draw(4, 0);
        context.PSSetShaderResources(0, Some(&[None, None]));
        context.OMSetRenderTargets(None, None::<&ID3D11DepthStencilView>);

        let staging_desc = D3D11_TEXTURE2D_DESC {
            Width: 64,
            Height: 64,
            MipLevels: 1,
            ArraySize: 1,
            Format: DXGI_FORMAT_B8G8R8A8_UNORM,
            SampleDesc: DXGI_SAMPLE_DESC {
                Count: 1,
                Quality: 0,
            },
            Usage: D3D11_USAGE_STAGING,
            BindFlags: 0,
            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
            MiscFlags: 0,
        };
        let mut staging: Option<ID3D11Texture2D> = None;
        device
            .CreateTexture2D(&staging_desc, None, Some(&mut staging))
            .map_err(|e| NativePlayerError::InitFailed(format!("probe staging tex failed: {e}")))?;
        let staging = staging.unwrap();
        context.CopyResource(&staging, &rt_tex);

        let mut mapped_rb = D3D11_MAPPED_SUBRESOURCE::default();
        context
            .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut mapped_rb))
            .map_err(|e| NativePlayerError::InitFailed(format!("probe staging Map failed: {e}")))?;
        let center_row = (mapped_rb.pData as *const u8).add(32 * mapped_rb.RowPitch as usize);
        let px = slice::from_raw_parts(center_row.add(32 * 4), 4);
        let (b, g, r, a) = (px[0], px[1], px[2], px[3]);
        context.Unmap(&staging, 0);
        if r < 220 || g < 220 || b < 220 || a < 220 {
            return Err(NativePlayerError::InitFailed(format!(
                "probe NV12 fullscreen quad rendered unexpected center pixel BGRA=({b},{g},{r},{a}); expected bright white"
            )));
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

/// GPU shader regression probe verifying:
/// 1. Downscaled 4-tap RGSS clamps strictly inside `uv_scale`/`y_uv_max`/`c_uv_max` (so 1080->1088
///    decoder padding rows filled with Y=0/CbCr=0 never bleed dark/green bands onto the bottom edge).
/// 2. 1:1 native pixel mapping uses the sharp single-tap path (preserving a 1px vertical white
///    line against black neighbors with zero RGSS softening).
#[cfg(test)]
pub(crate) fn probe_shader_clamping_and_1to1_sharpness() -> Result<(), NativePlayerError> {
    let (device, context, _is_warp) = create_d3d11_device()?;
    let pipeline = create_pipeline(&device)?;

    unsafe {
        let render_and_readback = |visible_w: u32,
                                   visible_h: u32,
                                   tex_w: u32,
                                   tex_h: u32,
                                   rt_w: u32,
                                   rt_h: u32,
                                   fill_y: &dyn Fn(usize, usize) -> u8,
                                   fill_uv: &dyn Fn(usize, usize) -> (u8, u8)|
         -> Result<Vec<u8>, NativePlayerError> {
            let uv_w = tex_w / 2;
            let uv_h = tex_h / 2;

            let y_desc = D3D11_TEXTURE2D_DESC {
                Width: tex_w,
                Height: tex_h,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_R8_UNORM,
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
                Format: DXGI_FORMAT_R8G8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_DYNAMIC,
                BindFlags: D3D11_BIND_SHADER_RESOURCE.0 as u32,
                CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32,
                MiscFlags: 0,
            };
            let mut y_tex = None;
            let mut uv_tex = None;
            device
                .CreateTexture2D(&y_desc, None, Some(&mut y_tex))
                .map_err(|e| NativePlayerError::InitFailed(format!("shader test Y tex: {e}")))?;
            device
                .CreateTexture2D(&uv_desc, None, Some(&mut uv_tex))
                .map_err(|e| NativePlayerError::InitFailed(format!("shader test UV tex: {e}")))?;
            let y_tex = y_tex.unwrap();
            let uv_tex = uv_tex.unwrap();

            let mut my = D3D11_MAPPED_SUBRESOURCE::default();
            context
                .Map(&y_tex, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut my))
                .map_err(|e| NativePlayerError::InitFailed(format!("shader test Y map: {e}")))?;
            for row in 0..(tex_h as usize) {
                let dst = slice::from_raw_parts_mut(
                    (my.pData as *mut u8).add(row * my.RowPitch as usize),
                    tex_w as usize,
                );
                for col in 0..(tex_w as usize) {
                    dst[col] = fill_y(col, row);
                }
            }
            context.Unmap(&y_tex, 0);

            let mut muv = D3D11_MAPPED_SUBRESOURCE::default();
            context
                .Map(&uv_tex, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut muv))
                .map_err(|e| NativePlayerError::InitFailed(format!("shader test UV map: {e}")))?;
            for row in 0..(uv_h as usize) {
                let dst = slice::from_raw_parts_mut(
                    (muv.pData as *mut u8).add(row * muv.RowPitch as usize),
                    (uv_w as usize) * 2,
                );
                for col in 0..(uv_w as usize) {
                    let (u, v) = fill_uv(col, row);
                    dst[col * 2] = u;
                    dst[col * 2 + 1] = v;
                }
            }
            context.Unmap(&uv_tex, 0);

            let mut y_srv = None;
            let mut uv_srv = None;
            device
                .CreateShaderResourceView(&y_tex, None, Some(&mut y_srv))
                .map_err(|e| NativePlayerError::InitFailed(format!("shader test Y srv: {e}")))?;
            device
                .CreateShaderResourceView(&uv_tex, None, Some(&mut uv_srv))
                .map_err(|e| NativePlayerError::InitFailed(format!("shader test UV srv: {e}")))?;

            let rt_desc = D3D11_TEXTURE2D_DESC {
                Width: rt_w,
                Height: rt_h,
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
            let mut rt_tex = None;
            device
                .CreateTexture2D(&rt_desc, None, Some(&mut rt_tex))
                .map_err(|e| NativePlayerError::InitFailed(format!("shader test RT: {e}")))?;
            let rt_tex = rt_tex.unwrap();
            let mut rtv = None;
            device
                .CreateRenderTargetView(&rt_tex, None, Some(&mut rtv))
                .map_err(|e| NativePlayerError::InitFailed(format!("shader test RTV: {e}")))?;
            let rtv = rtv.unwrap();

            let (uv_scale, y_uv_max, c_uv_max) =
                compute_uv_bounds(visible_w, visible_h, tex_w, tex_h);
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
            let mut mu = D3D11_MAPPED_SUBRESOURCE::default();
            context
                .Map(
                    &pipeline.uniform_buf,
                    0,
                    D3D11_MAP_WRITE_DISCARD,
                    0,
                    Some(&mut mu),
                )
                .map_err(|e| NativePlayerError::InitFailed(format!("shader test CB: {e}")))?;
            std::ptr::copy_nonoverlapping(
                &uniforms as *const RenderUniforms as *const u8,
                mu.pData as *mut u8,
                size_of::<RenderUniforms>(),
            );
            context.Unmap(&pipeline.uniform_buf, 0);

            let vp = D3D11_VIEWPORT {
                TopLeftX: 0.0,
                TopLeftY: 0.0,
                Width: rt_w as f32,
                Height: rt_h as f32,
                MinDepth: 0.0,
                MaxDepth: 1.0,
            };
            context.OMSetRenderTargets(
                Some(&[Some(rtv.clone())]),
                None::<&ID3D11DepthStencilView>,
            );
            context.RSSetViewports(Some(&[vp]));
            context.ClearRenderTargetView(&rtv, &[0.0, 0.0, 0.0, 1.0]);
            context.IASetInputLayout(None);
            context.IASetPrimitiveTopology(D3D_PRIMITIVE_TOPOLOGY_TRIANGLESTRIP);
            context.RSSetState(&pipeline.rasterizer);
            context.OMSetBlendState(None, None, 0xFFFF_FFFF);
            context.OMSetDepthStencilState(None, 0);
            context.VSSetShader(&pipeline.vs, None);
            context.PSSetShader(&pipeline.ps_tex2d, None);
            context.VSSetConstantBuffers(0, Some(&[Some(pipeline.uniform_buf.clone())]));
            context.PSSetConstantBuffers(0, Some(&[Some(pipeline.uniform_buf.clone())]));
            context.PSSetSamplers(0, Some(&[Some(pipeline.sampler.clone())]));
            context.PSSetShaderResources(0, Some(&[y_srv, uv_srv]));
            context.Draw(4, 0);
            context.PSSetShaderResources(0, Some(&[None, None]));
            context.OMSetRenderTargets(None, None::<&ID3D11DepthStencilView>);

            let st_desc = D3D11_TEXTURE2D_DESC {
                Width: rt_w,
                Height: rt_h,
                MipLevels: 1,
                ArraySize: 1,
                Format: DXGI_FORMAT_B8G8R8A8_UNORM,
                SampleDesc: DXGI_SAMPLE_DESC {
                    Count: 1,
                    Quality: 0,
                },
                Usage: D3D11_USAGE_STAGING,
                BindFlags: 0,
                CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                MiscFlags: 0,
            };
            let mut staging = None;
            device
                .CreateTexture2D(&st_desc, None, Some(&mut staging))
                .map_err(|e| {
                    NativePlayerError::InitFailed(format!("shader test staging: {e}"))
                })?;
            let staging = staging.unwrap();
            context.CopyResource(&staging, &rt_tex);

            let mut rb = D3D11_MAPPED_SUBRESOURCE::default();
            context
                .Map(&staging, 0, D3D11_MAP_READ, 0, Some(&mut rb))
                .map_err(|e| {
                    NativePlayerError::InitFailed(format!("shader test readback: {e}"))
                })?;
            let mut out = vec![0u8; (rt_w * rt_h * 4) as usize];
            for row in 0..(rt_h as usize) {
                let src = slice::from_raw_parts(
                    (rb.pData as *const u8).add(row * rb.RowPitch as usize),
                    (rt_w as usize) * 4,
                );
                out[row * (rt_w as usize) * 4..(row + 1) * (rt_w as usize) * 4]
                    .copy_from_slice(src);
            }
            context.Unmap(&staging, 0);
            Ok(out)
        };

        // Case 1: 64x72 padded texture (visible 64x64, padding rows 64..72 filled with Y=0/CbCr=0
        // toxic green), downscaled 2x to 32x32 (RGSS active). Bottom visible row must stay pure white!
        let downscaled = render_and_readback(
            64,
            64,
            64,
            72,
            32,
            32,
            &|_x, y| if y < 64 { 235 } else { 0 },
            &|_x, y| if y < 32 { (128, 128) } else { (0, 0) },
        )?;
        let bottom_px = &downscaled[(31 * 32 + 16) * 4..(31 * 32 + 16) * 4 + 4];
        if bottom_px[0] < 235 || bottom_px[1] < 235 || bottom_px[2] < 235 {
            return Err(NativePlayerError::InitFailed(format!(
                "RGSS bottom edge bled decoder padding: BGRA={bottom_px:?} (expected pure white)"
            )));
        }

        // Case 2: 64x64 1:1 native pixel mapping with a 1px white vertical line at x=32 on black
        // background. Single-tap sharp path must keep x=32 pure white and x=31/33 pure black!
        let native_1to1 = render_and_readback(
            64,
            64,
            64,
            64,
            64,
            64,
            &|x, _y| if x == 32 { 235 } else { 16 },
            &|_x, _y| (128, 128),
        )?;
        let row_off = 32 * 64 * 4;
        let left_px = &native_1to1[row_off + 31 * 4..row_off + 32 * 4];
        let line_px = &native_1to1[row_off + 32 * 4..row_off + 33 * 4];
        let right_px = &native_1to1[row_off + 33 * 4..row_off + 34 * 4];
        if line_px[2] < 240 || left_px[2] > 10 || right_px[2] > 10 {
            return Err(NativePlayerError::InitFailed(format!(
                "1:1 native path blurred 1px line: left={left_px:?} line={line_px:?} right={right_px:?}"
            )));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::{
        DXGI_STATUS_CLIPPED, DXGI_STATUS_MODE_CHANGED, DXGI_STATUS_OCCLUDED, E_FAIL, S_FALSE,
    };

    #[test]
    fn strict_present_ok_excludes_non_displayed_success_codes() {
        assert!(is_strict_present_ok(S_OK));

        // Non-displayed DXGI_STATUS_* and S_FALSE satisfy HRESULT::is_ok(), so strict S_OK
        // comparison is required to avoid firing FirstFramePresented while occluded/skipped.
        for non_displayed_ok in [
            DXGI_STATUS_OCCLUDED,
            DXGI_STATUS_CLIPPED,
            DXGI_STATUS_MODE_CHANGED,
            S_FALSE,
        ] {
            assert!(
                non_displayed_ok.is_ok(),
                "expected 0x{:08X} to have success severity bit",
                non_displayed_ok.0 as u32
            );
            assert!(
                !is_strict_present_ok(non_displayed_ok),
                "0x{:08X} must NOT be treated as strictly presented S_OK",
                non_displayed_ok.0 as u32
            );
        }

        for error_hr in [DXGI_ERROR_DEVICE_REMOVED, DXGI_ERROR_DEVICE_RESET, E_FAIL] {
            assert!(!is_strict_present_ok(error_hr));
        }
    }

    #[test]
    fn try_claim_first_frame_presented_requires_strict_s_ok_and_fires_once() {
        let latched = AtomicBool::new(false);

        // Occluded or non-S_OK presents must not emit or poison the one-shot latch.
        assert!(!try_claim_first_frame_presented(
            DXGI_STATUS_OCCLUDED,
            true,
            true,
            &latched
        ));
        assert!(!try_claim_first_frame_presented(
            DXGI_STATUS_CLIPPED,
            true,
            true,
            &latched
        ));
        assert!(!try_claim_first_frame_presented(S_FALSE, true, true, &latched));
        assert!(!try_claim_first_frame_presented(E_FAIL, true, true, &latched));
        assert!(!latched.load(Ordering::Acquire));

        // HUD-only / non-new-frame / undrawn video S_OK presents must also not emit.
        assert!(!try_claim_first_frame_presented(S_OK, false, true, &latched));
        assert!(!try_claim_first_frame_presented(S_OK, true, false, &latched));
        assert!(!latched.load(Ordering::Acquire));

        // First real visible S_OK present after earlier occluded presents emits once.
        assert!(try_claim_first_frame_presented(S_OK, true, true, &latched));
        assert!(latched.load(Ordering::Acquire));

        // Subsequent S_OK presents never emit again.
        assert!(!try_claim_first_frame_presented(S_OK, true, true, &latched));
    }
}
