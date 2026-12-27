// LinkPulse Windows Native GPU Streaming Renderer — NV12 (8-bit) & P010 (10-bit) HLSL Shaders.
//
// Supports:
// - Zero-copy D3D11VA Texture2DArray sampling (`ps_nv12_array`, slots t2/t3) directly from decoder surfaces.
// - 2D Texture sampling (`ps_nv12_tex2d`, slots t0/t1) for VRAM CopySubresourceRegion fallback
//   (older iGPUs that reject SRV binding on decoder array surfaces) and CPU-staged software fallback frames.
// - Accurate NV12 (R8_UNORM + R8G8_UNORM) and P010 (R16_UNORM + R16G16_UNORM, 10-bit MSB-aligned)
//   color conversion with BT.709 / BT.601 / BT.2020 matrices and Limited (Video) / Full range.
// - Visible-region UV scaling (`uv_scale`) with half-texel luma/chroma clamping (`y_uv_max`,
//   `c_uv_max` + `GetDimensions`) to crop macroblock/CTU decoder padding (e.g. 1080 -> 1088)
//   without green edge bleed.
// - Crisp single-tap sampling at ~1:1 / upscaling (preserving HiDPI text sharpness) and 4-tap
//   Rotated Grid Supersampling (RGSS) when downscaling.

cbuffer RenderUniforms : register(b0) {
    float2 ndc_scale;     // Aspect-ratio-preserving quad NDC scale in (0, 1]
    int    color_matrix;  // 0 = BT.709, 1 = BT.601, 2 = BT.2020
    int    full_range;    // 0 = limited (video) range, 1 = full range
    int    is_p010;       // 0 = 8-bit NV12, 1 = 10-bit P010
    int    array_slice;   // Texture2DArray slice index (used by ps_nv12_array)
    float2 uv_scale;      // Visible/allocated UV scale factor in (0, 1]
    float2 y_uv_max;      // Half-texel luma UV max: ((w - 0.5) / tex_w, (h - 0.5) / tex_h)
    float2 c_uv_max;      // Half-texel chroma UV max: ((w - 1.0) / tex_w, (h - 1.0) / tex_h)
};

SamplerState linear_clamp : register(s0);

// Clockwise triangle-strip order (top-left, top-right, bottom-left, bottom-right) so both
// triangles are front-facing under Direct3D 11's default clockwise winding convention.
static const float2 kQuadPositions[4] = {
    float2(-1.0,  1.0),
    float2( 1.0,  1.0),
    float2(-1.0, -1.0),
    float2( 1.0, -1.0)
};

static const float2 kQuadUvs[4] = {
    float2(0.0, 0.0),
    float2(1.0, 0.0),
    float2(0.0, 1.0),
    float2(1.0, 1.0)
};

struct VsOut {
    float4 position : SV_Position;
    float2 uv       : TEXCOORD0;
};

VsOut vs_main(uint vid : SV_VertexID) {
    VsOut o;
    o.position = float4(kQuadPositions[vid] * ndc_scale, 0.0, 1.0);
    o.uv = kQuadUvs[vid] * uv_scale;
    return o;
}

float4 yuv_to_rgb(float y_raw, float2 cbcr_raw) {
    float y;
    float2 cbcr;

    if (is_p010 != 0) {
        // P010 places 10-bit values in bits [15:6] of 16-bit UNORM samples (divisor 65535.0):
        //   Limited Y:    [64..940]   << 6 = [4096..60160], span = 56064
        //   Limited CbCr: [64..960]   << 6 = [4096..61440], center = 32768, span = 57344
        //   Full:         [0..1023]   << 6 = [0..65472],    center = 32768
        if (full_range != 0) {
            y = y_raw * (65535.0 / 65472.0);
            cbcr = (cbcr_raw - (32768.0 / 65535.0)) * (65535.0 / 65472.0);
        } else {
            y = (y_raw - (4096.0 / 65535.0)) * (65535.0 / 56064.0);
            cbcr = (cbcr_raw - (32768.0 / 65535.0)) * (65535.0 / 57344.0);
        }
    } else {
        // 8-bit NV12 samples in [0..255] / 255.0:
        //   Limited Y:    [16..235], span = 219
        //   Limited CbCr: [16..240], center = 128, span = 224
        if (full_range != 0) {
            y = y_raw;
            cbcr = cbcr_raw - (128.0 / 255.0);
        } else {
            y = (y_raw - (16.0 / 255.0)) * (255.0 / 219.0);
            cbcr = (cbcr_raw - (128.0 / 255.0)) * (255.0 / 224.0);
        }
    }

    float3 rgb;
    if (color_matrix == 1) {
        // ITU-R BT.601
        rgb.r = y + 1.402000 * cbcr.y;
        rgb.g = y - 0.344136 * cbcr.x - 0.714136 * cbcr.y;
        rgb.b = y + 1.772000 * cbcr.x;
    } else if (color_matrix == 2) {
        // ITU-R BT.2020 NCL
        rgb.r = y + 1.474600 * cbcr.y;
        rgb.g = y - 0.164553 * cbcr.x - 0.571353 * cbcr.y;
        rgb.b = y + 1.881400 * cbcr.x;
    } else {
        // ITU-R BT.709 (default for HD / 4K streaming)
        rgb.r = y + 1.574800 * cbcr.y;
        rgb.g = y - 0.187324 * cbcr.x - 0.468124 * cbcr.y;
        rgb.b = y + 1.855600 * cbcr.x;
    }

    return float4(saturate(rgb), 1.0);
}

// 2D texture path (VRAM CopySubresourceRegion fallback and CPU-staged software fallback).
Texture2D<float>  y_2d_tex  : register(t0);
Texture2D<float2> uv_2d_tex : register(t1);

float4 ps_nv12_tex2d(VsOut inp) : SV_Target {
    // Evaluate screen-space derivatives in uniform control flow before branching.
    float2 dx = ddx(inp.uv);
    float2 dy = ddy(inp.uv);

    uint y_w, y_h;
    y_2d_tex.GetDimensions(y_w, y_h);
    uint c_w, c_h;
    uv_2d_tex.GetDimensions(c_w, c_h);

    float2 y_size = max(float2(y_w, y_h), float2(1.0, 1.0));
    float2 c_size = max(float2(c_w, c_h), float2(1.0, 1.0));

    // Clamp every luma/chroma tap strictly within half-texel bounds (combining GetDimensions
    // and uniform y_uv_max/c_uv_max) so bilinear filtering and 4-tap RGSS never sample into
    // decoder macroblock/CTU padding (e.g. 1080 -> 1088).
    float2 y_half = 0.5 / y_size;
    float2 y_upper = min(uv_scale - y_half, y_uv_max);
    float2 y_min = min(y_half, y_upper);
    float2 y_max = max(y_upper, y_min);

    float2 c_half = 0.5 / c_size;
    float2 c_upper = min(uv_scale - c_half, c_uv_max);
    float2 c_min = min(c_half, c_upper);
    float2 c_max = max(c_upper, c_min);

    // Measure source texels per destination pixel: use crisp single-tap sampling at ~1:1 or
    // upscaling to preserve HiDPI text sharpness, and 4-tap RGSS only when downscaling.
    float2 texels_per_px = float2(
        length(float2(dx.x, dy.x)) * y_size.x,
        length(float2(dx.y, dy.y)) * y_size.y
    );
    float max_scale = max(texels_per_px.x, texels_per_px.y);

    float y_raw;
    float2 uv_raw;
    if (max_scale <= 1.05) {
        y_raw = y_2d_tex.SampleLevel(linear_clamp, clamp(inp.uv, y_min, y_max), 0.0);
        uv_raw = uv_2d_tex.SampleLevel(linear_clamp, clamp(inp.uv, c_min, c_max), 0.0);
    } else {
        float2 o1 = 0.125 * dx + 0.375 * dy;
        float2 o2 = 0.375 * dx - 0.125 * dy;
        y_raw = 0.25 * (
            y_2d_tex.SampleLevel(linear_clamp, clamp(inp.uv + o1, y_min, y_max), 0.0) +
            y_2d_tex.SampleLevel(linear_clamp, clamp(inp.uv - o1, y_min, y_max), 0.0) +
            y_2d_tex.SampleLevel(linear_clamp, clamp(inp.uv + o2, y_min, y_max), 0.0) +
            y_2d_tex.SampleLevel(linear_clamp, clamp(inp.uv - o2, y_min, y_max), 0.0)
        );
        uv_raw = 0.25 * (
            uv_2d_tex.SampleLevel(linear_clamp, clamp(inp.uv + o1, c_min, c_max), 0.0) +
            uv_2d_tex.SampleLevel(linear_clamp, clamp(inp.uv - o1, c_min, c_max), 0.0) +
            uv_2d_tex.SampleLevel(linear_clamp, clamp(inp.uv + o2, c_min, c_max), 0.0) +
            uv_2d_tex.SampleLevel(linear_clamp, clamp(inp.uv - o2, c_min, c_max), 0.0)
        );
    }
    return yuv_to_rgb(y_raw, uv_raw);
}

// Zero-copy D3D11VA Texture2DArray path (direct SRV bind onto decoder output array).
Texture2DArray<float>  y_array_tex  : register(t2);
Texture2DArray<float2> uv_array_tex : register(t3);

float4 ps_nv12_array(VsOut inp) : SV_Target {
    float2 dx = ddx(inp.uv);
    float2 dy = ddy(inp.uv);

    uint y_w, y_h, y_slices;
    y_array_tex.GetDimensions(y_w, y_h, y_slices);
    uint c_w, c_h, c_slices;
    uv_array_tex.GetDimensions(c_w, c_h, c_slices);

    float2 y_size = max(float2(y_w, y_h), float2(1.0, 1.0));
    float2 c_size = max(float2(c_w, c_h), float2(1.0, 1.0));

    float2 y_half = 0.5 / y_size;
    float2 y_upper = min(uv_scale - y_half, y_uv_max);
    float2 y_min = min(y_half, y_upper);
    float2 y_max = max(y_upper, y_min);

    float2 c_half = 0.5 / c_size;
    float2 c_upper = min(uv_scale - c_half, c_uv_max);
    float2 c_min = min(c_half, c_upper);
    float2 c_max = max(c_upper, c_min);

    float2 texels_per_px = float2(
        length(float2(dx.x, dy.x)) * y_size.x,
        length(float2(dx.y, dy.y)) * y_size.y
    );
    float max_scale = max(texels_per_px.x, texels_per_px.y);
    float slice = (float)array_slice;

    float y_raw;
    float2 uv_raw;
    if (max_scale <= 1.05) {
        y_raw = y_array_tex.SampleLevel(linear_clamp, float3(clamp(inp.uv, y_min, y_max), slice), 0.0);
        uv_raw = uv_array_tex.SampleLevel(linear_clamp, float3(clamp(inp.uv, c_min, c_max), slice), 0.0);
    } else {
        float2 o1 = 0.125 * dx + 0.375 * dy;
        float2 o2 = 0.375 * dx - 0.125 * dy;
        y_raw = 0.25 * (
            y_array_tex.SampleLevel(linear_clamp, float3(clamp(inp.uv + o1, y_min, y_max), slice), 0.0) +
            y_array_tex.SampleLevel(linear_clamp, float3(clamp(inp.uv - o1, y_min, y_max), slice), 0.0) +
            y_array_tex.SampleLevel(linear_clamp, float3(clamp(inp.uv + o2, y_min, y_max), slice), 0.0) +
            y_array_tex.SampleLevel(linear_clamp, float3(clamp(inp.uv - o2, y_min, y_max), slice), 0.0)
        );
        uv_raw = 0.25 * (
            uv_array_tex.SampleLevel(linear_clamp, float3(clamp(inp.uv + o1, c_min, c_max), slice), 0.0) +
            uv_array_tex.SampleLevel(linear_clamp, float3(clamp(inp.uv - o1, c_min, c_max), slice), 0.0) +
            uv_array_tex.SampleLevel(linear_clamp, float3(clamp(inp.uv + o2, c_min, c_max), slice), 0.0) +
            uv_array_tex.SampleLevel(linear_clamp, float3(clamp(inp.uv - o2, c_min, c_max), slice), 0.0)
        );
    }
    return yuv_to_rgb(y_raw, uv_raw);
}
