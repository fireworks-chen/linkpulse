#import "macos_player.h"

#import <AppKit/AppKit.h>
#import <AudioToolbox/AudioToolbox.h>
#import <CoreAudio/CoreAudio.h>
#import <CoreGraphics/CoreGraphics.h>
#import <CoreMedia/CoreMedia.h>
#import <CoreVideo/CoreVideo.h>
#import <Foundation/Foundation.h>
#import <Metal/Metal.h>
#import <QuartzCore/QuartzCore.h>
#import <VideoToolbox/VideoToolbox.h>
#import <math.h>
#import <os/lock.h>
#import <stdatomic.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <time.h>

// Device-dependent macOS modifier bit masks (from IOKit/hidsystem/IOLLEvent.h).
#define LP_NX_DEVICELCTLKEYMASK   0x00000001ULL
#define LP_NX_DEVICELSHIFTKEYMASK 0x00000002ULL
#define LP_NX_DEVICERSHIFTKEYMASK 0x00000004ULL
#define LP_NX_DEVICELCMDKEYMASK   0x00000008ULL
#define LP_NX_DEVICERCMDKEYMASK   0x00000010ULL
#define LP_NX_DEVICELALTKEYMASK   0x00000020ULL
#define LP_NX_DEVICERALTKEYMASK   0x00000040ULL
#define LP_NX_DEVICERCTLKEYMASK   0x00002000ULL

// macOS virtual keycodes used for modifier tracking, local shortcut interception, and escape chords.
#define LP_KVK_ANSI_H        0x04
#define LP_KVK_ANSI_Q        0x0C
#define LP_KVK_ANSI_M        0x2E
#define LP_KVK_TAB           0x30
#define LP_KVK_SPACE         0x31
#define LP_KVK_ESCAPE        0x35
#define LP_KVK_RIGHT_COMMAND 0x36
#define LP_KVK_COMMAND       0x37
#define LP_KVK_SHIFT         0x38
#define LP_KVK_CAPS_LOCK     0x39
#define LP_KVK_OPTION        0x3A
#define LP_KVK_CONTROL       0x3B
#define LP_KVK_RIGHT_SHIFT   0x3C
#define LP_KVK_RIGHT_OPTION  0x3D
#define LP_KVK_RIGHT_CONTROL 0x3E

// Moonlight mouse button constants (matching Limelight.h).
#define LP_MOUSE_BUTTON_LEFT   0x01
#define LP_MOUSE_BUTTON_MIDDLE 0x02
#define LP_MOUSE_BUTTON_RIGHT  0x03
#define LP_MOUSE_BUTTON_X1     0x04
#define LP_MOUSE_BUTTON_X2     0x05

// AudioToolbox low-latency AudioQueue pool sizing (~10ms prime, ~20ms max in-flight at 5ms/packet).
#define LP_AUDIO_QUEUE_BUFFER_COUNT     16
#define LP_AUDIO_QUEUE_MAX_INFLIGHT     4
#define LP_AUDIO_QUEUE_PRIME_BUFFERS    2
#define LP_AUDIO_DEVICE_DROP_WINDOW_NS  (120ULL * 1000000ULL) // ~120ms drop window after device switch
#define LP_AUDIO_PLC_FRAMES_5MS         240                   // 5ms @ 48kHz stereo PLC transition frame
#define LP_AUDIO_MAX_CONSECUTIVE_DROPS  50                    // ~250ms stalled queue recovery threshold
#define LP_AUDIO_MAX_PACKET_FRAMES      5760 // 120ms max RFC 6716 Opus packet @ 48kHz
#define LP_AUDIO_PCM_BYTES_PER_FRAME    4    // 16-bit stereo interleaved
#define LP_AUDIO_BUFFER_BYTES (LP_AUDIO_MAX_PACKET_FRAMES * LP_AUDIO_PCM_BYTES_PER_FRAME)

// Absolute mouse move coalescing window (8ms = max 125Hz; immediate leading edge + trailing flush).
#define LP_ABS_MOUSE_COALESCE_INTERVAL_NS (8ULL * 1000000ULL)
// Relative pointer capture coalescing window (4ms = max 250Hz with subpixel accumulation).
#define LP_REL_MOUSE_COALESCE_INTERVAL_NS (4ULL * 1000000ULL)

// DisplayLink fallback threshold when CAMetalDisplayLink does not tick (headless / occluded / virtual display).
#define LP_DISPLAY_LINK_FALLBACK_NS (100ULL * 1000000ULL)

// VideoToolbox consecutive decode failure count that forces a fresh session rebuild on next IDR.
#define LP_VT_REBUILD_FAILURE_THRESHOLD 10

// Sentinel status returned from AudioConverter input proc when single packet is consumed.
#define LP_OPUS_INPUT_DONE ((OSStatus)0x6C70646E) // 'lpdn'

static inline uint64_t lp_monotonic_ns(void) {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static bool lp_point_inside_video(
    double viewX,
    double viewY,
    double viewW,
    double viewH,
    uint32_t videoW,
    uint32_t videoH,
    int32_t *outVideoX,
    int32_t *outVideoY
) {
    if (viewW <= 0.0 || viewH <= 0.0 || videoW == 0 || videoH == 0) {
        return false;
    }
    double vw = (double)videoW;
    double vh = (double)videoH;
    double viewAspect = viewW / viewH;
    double videoAspect = vw / vh;
    double rectW = 0.0;
    double rectH = 0.0;
    if (viewAspect > videoAspect) {
        rectW = viewH * videoAspect;
        rectH = viewH;
    } else {
        rectW = viewW;
        rectH = viewW / videoAspect;
    }
    double rectX = (viewW - rectW) * 0.5;
    double rectY = (viewH - rectH) * 0.5;
    double rawU = (viewX - rectX) / rectW;
    double rawV = (viewY - rectY) / rectH;
    bool inside = (rawU >= 0.0 && rawU <= 1.0 && rawV >= 0.0 && rawV <= 1.0);

    if (outVideoX != NULL || outVideoY != NULL) {
        double u = fmax(0.0, fmin(1.0, rawU));
        double v = fmax(0.0, fmin(1.0, rawV));
        double refW = fmin(vw, (double)INT16_MAX);
        double refH = fmin(vh, (double)INT16_MAX);
        double maxX = fmax(0.0, refW - 1.0);
        double maxY = fmax(0.0, refH - 1.0);
        if (outVideoX != NULL) {
            *outVideoX = (int32_t)llround(fmax(0.0, fmin(maxX, u * maxX)));
        }
        if (outVideoY != NULL) {
            *outVideoY = (int32_t)llround(fmax(0.0, fmin(maxY, v * maxY)));
        }
    }
    return inside;
}

static BOOL lp_is_local_macos_command_shortcut(uint16_t keyCode, NSEventModifierFlags mods) {
    if ((mods & NSEventModifierFlagCommand) == 0) {
        return NO;
    }
    BOOL hasCtrl = (mods & NSEventModifierFlagControl) != 0;
    BOOL hasOpt = (mods & NSEventModifierFlagOption) != 0;
    BOOL hasShift = (mods & NSEventModifierFlagShift) != 0;
    switch (keyCode) {
        case LP_KVK_TAB:
            return !hasCtrl && !hasOpt;
        case LP_KVK_SPACE:
            return !hasCtrl && !hasShift;
        case LP_KVK_ANSI_Q:
            return !hasCtrl && !hasOpt && !hasShift;
        case LP_KVK_ANSI_H:
            return !hasCtrl && !hasShift;
        case LP_KVK_ANSI_M:
            return !hasCtrl && !hasShift;
        default:
            return NO;
    }
}

static void lp_write_error(char *buf, size_t buf_len, NSString *message) {
    if (buf == NULL || buf_len == 0) {
        return;
    }
    const char *utf8 = message ? message.UTF8String : "unknown error";
    if (utf8 == NULL) {
        utf8 = "unknown error";
    }
    snprintf(buf, buf_len, "%s", utf8);
}

static inline void lp_run_on_main(dispatch_block_t block) {
    if ([NSThread isMainThread]) {
        block();
    } else {
        dispatch_async(dispatch_get_main_queue(), block);
    }
}

static inline int16_t lp_clamp_i16(double value) {
    double rounded = llround(value);
    if (rounded > 32767.0) {
        return 32767;
    }
    if (rounded < -32768.0) {
        return -32768;
    }
    return (int16_t)rounded;
}

// ============================================================================
// Inline Metal Shading Language (Zero-Copy NV12 8-bit + P010 10-bit Renderer)
// ============================================================================

typedef struct LPMetalUniforms {
    float scaleX;
    float scaleY;
    float uvOriginX;
    float uvOriginY;
    float uvSizeX;
    float uvSizeY;
    float yUvMinX;
    float yUvMinY;
    float yUvMaxX;
    float yUvMaxY;
    float uvUvMinX;
    float uvUvMinY;
    float uvUvMaxX;
    float uvUvMaxY;
    int32_t colorMatrix; // 0 = BT.709, 1 = BT.601, 2 = BT.2020
    int32_t fullRange;   // 0 = video (limited) range, 1 = full range
    int32_t is10Bit;     // 0 = 8-bit NV12 (R8/RG8), 1 = 10-bit P010 (R16/RG16)
    int32_t _padding;
} LPMetalUniforms;

_Static_assert(sizeof(LPMetalUniforms) == 72, "LPMetalUniforms layout must match MSL RenderUniforms");

static NSString *const kLPMetalShaderSource = @""
"#include <metal_stdlib>\n"
"using namespace metal;\n"
"\n"
"struct VertexOut {\n"
"    float4 position [[position]];\n"
"    float2 texCoord;\n"
"};\n"
"\n"
"struct RenderUniforms {\n"
"    float2 scale;\n"
"    float2 uvOrigin;\n"
"    float2 uvSize;\n"
"    float2 yUvMin;\n"
"    float2 yUvMax;\n"
"    float2 uvUvMin;\n"
"    float2 uvUvMax;\n"
"    int colorMatrix;\n"
"    int fullRange;\n"
"    int is10Bit;\n"
"    int _padding;\n"
"};\n"
"\n"
"vertex VertexOut lp_vertex_main(uint vid [[vertex_id]],\n"
"                                constant RenderUniforms &u [[buffer(0)]]) {\n"
"    const float2 positions[4] = {\n"
"        float2(-1.0, -1.0),\n"
"        float2( 1.0, -1.0),\n"
"        float2(-1.0,  1.0),\n"
"        float2( 1.0,  1.0),\n"
"    };\n"
"    const float2 uvs[4] = {\n"
"        float2(0.0, 1.0),\n"
"        float2(1.0, 1.0),\n"
"        float2(0.0, 0.0),\n"
"        float2(1.0, 0.0),\n"
"    };\n"
"    VertexOut out;\n"
"    out.position = float4(positions[vid] * u.scale, 0.0, 1.0);\n"
"    out.texCoord = u.uvOrigin + uvs[vid] * u.uvSize;\n"
"    return out;\n"
"}\n"
"\n"
"fragment float4 lp_fragment_nv12(VertexOut in [[stage_in]],\n"
"                                 texture2d<float> yTex [[texture(0)]],\n"
"                                 texture2d<float> cbcrTex [[texture(1)]],\n"
"                                 constant RenderUniforms &u [[buffer(0)]]) {\n"
"    constexpr sampler s(mag_filter::linear, min_filter::linear, address::clamp_to_edge);\n"
"    float2 yCoord = clamp(in.texCoord, u.yUvMin, u.yUvMax);\n"
"    float2 uvCoord = clamp(in.texCoord, u.uvUvMin, u.uvUvMax);\n"
"    float ySample = yTex.sample(s, yCoord).r;\n"
"    float2 uvSample = cbcrTex.sample(s, uvCoord).rg;\n"
"    float y;\n"
"    float2 uv;\n"
"    if (u.is10Bit != 0) {\n"
"        // P010 stores 10-bit samples in the upper 10 bits of 16-bit unorm channels.\n"
"        constexpr float kCenter10 = 32768.0 / 65535.0;\n"
"        if (u.fullRange != 0) {\n"
"            y = ySample * (65535.0 / 65472.0);\n"
"            uv = (uvSample - float2(kCenter10, kCenter10)) * (65535.0 / 65472.0);\n"
"        } else {\n"
"            y = (ySample - (4096.0 / 65535.0)) * (65535.0 / 56064.0);\n"
"            uv = (uvSample - float2(kCenter10, kCenter10)) * (65535.0 / 57344.0);\n"
"        }\n"
"    } else {\n"
"        if (u.fullRange != 0) {\n"
"            y = ySample;\n"
"            uv = uvSample - float2(0.5, 0.5);\n"
"        } else {\n"
"            y = (ySample - (16.0 / 255.0)) * (255.0 / 219.0);\n"
"            uv = (uvSample - float2(0.5, 0.5)) * (255.0 / 224.0);\n"
"        }\n"
"    }\n"
"    float3 rgb;\n"
"    if (u.colorMatrix == 1) {\n"
"        // ITU-R BT.601\n"
"        rgb.r = y + 1.4020 * uv.y;\n"
"        rgb.g = y - 0.344136 * uv.x - 0.714136 * uv.y;\n"
"        rgb.b = y + 1.7720 * uv.x;\n"
"    } else if (u.colorMatrix == 2) {\n"
"        // ITU-R BT.2020\n"
"        rgb.r = y + 1.4746 * uv.y;\n"
"        rgb.g = y - 0.164553 * uv.x - 0.571353 * uv.y;\n"
"        rgb.b = y + 1.8814 * uv.x;\n"
"    } else {\n"
"        // ITU-R BT.709\n"
"        rgb.r = y + 1.5748 * uv.y;\n"
"        rgb.g = y - 0.187324 * uv.x - 0.468124 * uv.y;\n"
"        rgb.b = y + 1.8556 * uv.x;\n"
"    }\n"
"    return float4(saturate(rgb), 1.0);\n"
"}\n";

static id<MTLRenderPipelineState> lp_build_metal_pipeline(
    id<MTLDevice> device,
    NSError **outError
) {
    id<MTLLibrary> library = [device newLibraryWithSource:kLPMetalShaderSource
                                                  options:nil
                                                    error:outError];
    if (library == nil) {
        return nil;
    }

    id<MTLFunction> vertexFn = [library newFunctionWithName:@"lp_vertex_main"];
    id<MTLFunction> fragmentFn = [library newFunctionWithName:@"lp_fragment_nv12"];
    if (vertexFn == nil || fragmentFn == nil) {
        if (outError != NULL) {
            *outError = [NSError errorWithDomain:@"LinkPulseMetal"
                                            code:-1
                                        userInfo:@{NSLocalizedDescriptionKey: @"Missing Metal shader entrypoints"}];
        }
        return nil;
    }

    MTLRenderPipelineDescriptor *desc = [[MTLRenderPipelineDescriptor alloc] init];
    desc.vertexFunction = vertexFn;
    desc.fragmentFunction = fragmentFn;
    desc.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
    return [device newRenderPipelineStateWithDescriptor:desc error:outError];
}

// ============================================================================
// Annex-B NALU Parser & Parameter-Set Extractor (H.264 + HEVC)
// ============================================================================

typedef struct LPAnnexBNaluSpan {
    const uint8_t *ptr;
    size_t len;
} LPAnnexBNaluSpan;

static bool lp_find_start_code(const uint8_t *data, size_t len, size_t from, size_t *outPos, size_t *outLen) {
    if (from + 3 > len) {
        return false;
    }
    for (size_t i = from; i + 3 <= len; i++) {
        if (data[i] == 0x00 && data[i + 1] == 0x00) {
            if (data[i + 2] == 0x01) {
                *outPos = i;
                *outLen = 3;
                return true;
            }
            if (i + 4 <= len && data[i + 2] == 0x00 && data[i + 3] == 0x01) {
                *outPos = i;
                *outLen = 4;
                return true;
            }
        }
    }
    return false;
}

typedef struct LPParsedAnnexB {
    NSMutableArray<NSData *> *vps;
    NSMutableArray<NSData *> *sps;
    NSMutableArray<NSData *> *pps;
    LPAnnexBNaluSpan *sampleSpans;
    size_t sampleCount;
    size_t sampleCapacity;
    size_t samplePayloadBytes;
} LPParsedAnnexB;

static void lp_parsed_annex_b_init(LPParsedAnnexB *parsed) {
    parsed->vps = [NSMutableArray array];
    parsed->sps = [NSMutableArray array];
    parsed->pps = [NSMutableArray array];
    parsed->sampleSpans = NULL;
    parsed->sampleCount = 0;
    parsed->sampleCapacity = 0;
    parsed->samplePayloadBytes = 0;
}

static void lp_parsed_annex_b_free(LPParsedAnnexB *parsed) {
    free(parsed->sampleSpans);
    parsed->sampleSpans = NULL;
    parsed->sampleCount = 0;
    parsed->sampleCapacity = 0;
    parsed->samplePayloadBytes = 0;
}

static bool lp_parsed_annex_b_push_sample(LPParsedAnnexB *parsed, const uint8_t *ptr, size_t len) {
    if (len == 0) {
        return true;
    }
    if (parsed->sampleCount == parsed->sampleCapacity) {
        size_t newCap = parsed->sampleCapacity == 0 ? 8 : parsed->sampleCapacity * 2;
        LPAnnexBNaluSpan *newBuf = (LPAnnexBNaluSpan *)realloc(parsed->sampleSpans, newCap * sizeof(LPAnnexBNaluSpan));
        if (newBuf == NULL) {
            return false;
        }
        parsed->sampleSpans = newBuf;
        parsed->sampleCapacity = newCap;
    }
    parsed->sampleSpans[parsed->sampleCount].ptr = ptr;
    parsed->sampleSpans[parsed->sampleCount].len = len;
    parsed->sampleCount += 1;
    parsed->samplePayloadBytes += 4 + len;
    return true;
}

static bool lp_parse_annex_b_buffer(
    uint32_t codec,
    const uint8_t *data,
    size_t len,
    LPParsedAnnexB *out
) {
    if (data == NULL || len < 4) {
        return false;
    }
    size_t scPos = 0;
    size_t scLen = 0;
    if (!lp_find_start_code(data, len, 0, &scPos, &scLen)) {
        return false;
    }

    while (true) {
        size_t naluStart = scPos + scLen;
        size_t nextPos = 0;
        size_t nextLen = 0;
        bool hasNext = lp_find_start_code(data, len, naluStart, &nextPos, &nextLen);
        size_t naluEnd = hasNext ? nextPos : len;

        if (hasNext) {
            while (naluEnd > naluStart && data[naluEnd - 1] == 0x00) {
                naluEnd--;
            }
        }

        if (naluEnd > naluStart) {
            const uint8_t *naluPtr = data + naluStart;
            size_t naluLen = naluEnd - naluStart;

            if (codec == LP_CODEC_H264) {
                uint8_t nalType = naluPtr[0] & 0x1F;
                if (nalType == 7) {
                    [out->sps addObject:[NSData dataWithBytes:naluPtr length:naluLen]];
                } else if (nalType == 8) {
                    [out->pps addObject:[NSData dataWithBytes:naluPtr length:naluLen]];
                } else if (nalType != 9) {
                    if (!lp_parsed_annex_b_push_sample(out, naluPtr, naluLen)) {
                        return false;
                    }
                }
            } else if (codec == LP_CODEC_HEVC) {
                if (naluLen >= 2) {
                    uint8_t nalType = (naluPtr[0] >> 1) & 0x3F;
                    if (nalType == 32) {
                        [out->vps addObject:[NSData dataWithBytes:naluPtr length:naluLen]];
                    } else if (nalType == 33) {
                        [out->sps addObject:[NSData dataWithBytes:naluPtr length:naluLen]];
                    } else if (nalType == 34) {
                        [out->pps addObject:[NSData dataWithBytes:naluPtr length:naluLen]];
                    } else if (nalType != 35) {
                        if (!lp_parsed_annex_b_push_sample(out, naluPtr, naluLen)) {
                            return false;
                        }
                    }
                }
            }
        }

        if (!hasNext) {
            break;
        }
        scPos = nextPos;
        scLen = nextLen;
    }

    return true;
}

static bool lp_data_array_equals(NSArray<NSData *> *a, NSArray<NSData *> *b) {
    if (a.count != b.count) {
        return false;
    }
    for (NSUInteger i = 0; i < a.count; i++) {
        if (![a[i] isEqualToData:b[i]]) {
            return false;
        }
    }
    return true;
}

static OSStatus lp_create_format_description(
    uint32_t codec,
    NSArray<NSData *> *vps,
    NSArray<NSData *> *sps,
    NSArray<NSData *> *pps,
    CMVideoFormatDescriptionRef *outFormatDesc
) {
    if (codec == LP_CODEC_H264) {
        if (sps.count == 0 || pps.count == 0) {
            return paramErr;
        }
        NSUInteger total = sps.count + pps.count;
        const uint8_t **ptrs = (const uint8_t **)calloc(total, sizeof(const uint8_t *));
        size_t *sizes = (size_t *)calloc(total, sizeof(size_t));
        if (ptrs == NULL || sizes == NULL) {
            free(ptrs);
            free(sizes);
            return memFullErr;
        }
        NSUInteger idx = 0;
        for (NSData *item in sps) {
            ptrs[idx] = (const uint8_t *)item.bytes;
            sizes[idx] = item.length;
            idx++;
        }
        for (NSData *item in pps) {
            ptrs[idx] = (const uint8_t *)item.bytes;
            sizes[idx] = item.length;
            idx++;
        }
        OSStatus status = CMVideoFormatDescriptionCreateFromH264ParameterSets(
            kCFAllocatorDefault,
            total,
            ptrs,
            sizes,
            4,
            outFormatDesc
        );
        free(ptrs);
        free(sizes);
        return status;
    } else if (codec == LP_CODEC_HEVC) {
        if (vps.count == 0 || sps.count == 0 || pps.count == 0) {
            return paramErr;
        }
        NSUInteger total = vps.count + sps.count + pps.count;
        const uint8_t **ptrs = (const uint8_t **)calloc(total, sizeof(const uint8_t *));
        size_t *sizes = (size_t *)calloc(total, sizeof(size_t));
        if (ptrs == NULL || sizes == NULL) {
            free(ptrs);
            free(sizes);
            return memFullErr;
        }
        NSUInteger idx = 0;
        for (NSData *item in vps) {
            ptrs[idx] = (const uint8_t *)item.bytes;
            sizes[idx] = item.length;
            idx++;
        }
        for (NSData *item in sps) {
            ptrs[idx] = (const uint8_t *)item.bytes;
            sizes[idx] = item.length;
            idx++;
        }
        for (NSData *item in pps) {
            ptrs[idx] = (const uint8_t *)item.bytes;
            sizes[idx] = item.length;
            idx++;
        }
        OSStatus status = CMVideoFormatDescriptionCreateFromHEVCParameterSets(
            kCFAllocatorDefault,
            total,
            ptrs,
            sizes,
            4,
            NULL,
            outFormatDesc
        );
        free(ptrs);
        free(sizes);
        return status;
    }

    return paramErr;
}

// ============================================================================
// AV1 OBU Sequence Header Parser, av1C Builder & 10-bit Format Inspector
// ============================================================================

typedef struct LPBitReader {
    const uint8_t *data;
    size_t totalBits;
    size_t bitPos;
    bool overflowed;
} LPBitReader;

static inline void lp_br_init(LPBitReader *br, const uint8_t *data, size_t len) {
    br->data = data;
    br->totalBits = len * 8;
    br->bitPos = 0;
    br->overflowed = false;
}

static inline uint32_t lp_br_read_bits(LPBitReader *br, uint32_t count) {
    if (count == 0) {
        return 0;
    }
    if (count > 32 || br->bitPos + count > br->totalBits) {
        br->overflowed = true;
        return 0;
    }
    uint32_t val = 0;
    for (uint32_t i = 0; i < count; i++) {
        size_t byteIdx = br->bitPos >> 3;
        uint32_t bitShift = 7U - (uint32_t)(br->bitPos & 7U);
        val = (val << 1) | ((br->data[byteIdx] >> bitShift) & 1U);
        br->bitPos++;
    }
    return val;
}

static inline void lp_br_skip_bits(LPBitReader *br, uint32_t count) {
    if (br->bitPos + count > br->totalBits) {
        br->overflowed = true;
        br->bitPos = br->totalBits;
        return;
    }
    br->bitPos += count;
}

static inline void lp_br_skip_uvlc(LPBitReader *br) {
    uint32_t leadingZeros = 0;
    while (leadingZeros < 32 && !br->overflowed) {
        if (lp_br_read_bits(br, 1) != 0) {
            break;
        }
        leadingZeros++;
    }
    if (leadingZeros > 0 && leadingZeros < 32) {
        lp_br_skip_bits(br, leadingZeros);
    }
}

static bool lp_read_leb128(const uint8_t *data, size_t len, size_t *ioOffset, uint64_t *outVal) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) {
        if (*ioOffset >= len) {
            return false;
        }
        uint8_t byte = data[(*ioOffset)++];
        value |= ((uint64_t)(byte & 0x7F)) << (i * 7);
        if ((byte & 0x80) == 0) {
            *outVal = value;
            return true;
        }
    }
    return false;
}

typedef struct LPAv1SequenceInfo {
    uint32_t width;
    uint32_t height;
    bool is10Bit;
    bool fullRange;
} LPAv1SequenceInfo;

static NSData *lp_parse_av1_sequence_header(
    const uint8_t *data,
    size_t len,
    LPAv1SequenceInfo *outInfo
) {
    if (data == NULL || len < 2 || outInfo == NULL) {
        return nil;
    }
    size_t offset = 0;
    while (offset < len) {
        size_t obuStart = offset;
        uint8_t header = data[offset++];
        if ((header & 0x80) != 0) {
            return nil; // obu_forbidden_bit must be 0
        }
        uint8_t obuType = (header >> 3) & 0x0F;
        bool hasExtension = (header & 0x04) != 0;
        bool hasSize = (header & 0x02) != 0;

        if (hasExtension) {
            if (offset >= len) {
                return nil;
            }
            offset++;
        }

        uint64_t obuSize = 0;
        if (hasSize) {
            if (!lp_read_leb128(data, len, &offset, &obuSize)) {
                return nil;
            }
            if (obuSize > (uint64_t)(len - offset)) {
                return nil;
            }
        } else {
            obuSize = (uint64_t)(len - offset);
        }

        size_t payloadStart = offset;
        size_t payloadLen = (size_t)obuSize;
        size_t obuTotalLen = (payloadStart - obuStart) + payloadLen;

        if (obuType == 1 && payloadLen >= 4) { // OBU_SEQUENCE_HEADER
            LPBitReader br;
            lp_br_init(&br, data + payloadStart, payloadLen);

            uint32_t seqProfile = lp_br_read_bits(&br, 3);
            (void)lp_br_read_bits(&br, 1); // still_picture
            uint32_t reducedStill = lp_br_read_bits(&br, 1);
            uint32_t seqLevelIdx0 = 0;
            uint32_t seqTier0 = 0;

            if (reducedStill) {
                seqLevelIdx0 = lp_br_read_bits(&br, 5);
            } else {
                uint32_t timingPresent = lp_br_read_bits(&br, 1);
                uint32_t decoderModelPresent = 0;
                uint32_t bufferDelayLenMinus1 = 0;
                if (timingPresent) {
                    lp_br_skip_bits(&br, 32); // num_units_in_display_tick
                    lp_br_skip_bits(&br, 32); // time_scale
                    if (lp_br_read_bits(&br, 1)) { // equal_picture_interval
                        lp_br_skip_uvlc(&br);
                    }
                    decoderModelPresent = lp_br_read_bits(&br, 1);
                    if (decoderModelPresent) {
                        bufferDelayLenMinus1 = lp_br_read_bits(&br, 5);
                        lp_br_skip_bits(&br, 32 + 5 + 5);
                    }
                }
                uint32_t initDisplayDelayPresent = lp_br_read_bits(&br, 1);
                uint32_t opCntMinus1 = lp_br_read_bits(&br, 5);
                for (uint32_t i = 0; i <= opCntMinus1 && !br.overflowed; i++) {
                    lp_br_skip_bits(&br, 12); // operating_point_idc
                    uint32_t lvl = lp_br_read_bits(&br, 5);
                    uint32_t tier = (lvl > 7) ? lp_br_read_bits(&br, 1) : 0;
                    if (i == 0) {
                        seqLevelIdx0 = lvl;
                        seqTier0 = tier;
                    }
                    if (decoderModelPresent && lp_br_read_bits(&br, 1)) {
                        lp_br_skip_bits(&br, (bufferDelayLenMinus1 + 1) * 2 + 1);
                    }
                    if (initDisplayDelayPresent && lp_br_read_bits(&br, 1)) {
                        lp_br_skip_bits(&br, 4);
                    }
                }
            }

            uint32_t wBits = lp_br_read_bits(&br, 4) + 1;
            uint32_t hBits = lp_br_read_bits(&br, 4) + 1;
            uint32_t maxW = lp_br_read_bits(&br, wBits) + 1;
            uint32_t maxH = lp_br_read_bits(&br, hBits) + 1;
            if (br.overflowed || maxW == 0 || maxH == 0) {
                return nil;
            }

            if (!reducedStill && lp_br_read_bits(&br, 1)) { // frame_id_numbers_present_flag
                lp_br_skip_bits(&br, 4 + 3);
            }
            lp_br_skip_bits(&br, 3); // use_128x128_superblock, enable_filter_intra, enable_intra_edge_filter
            if (!reducedStill) {
                lp_br_skip_bits(&br, 4); // interintra, masked, warped, dual_filter
                uint32_t enableOrderHint = lp_br_read_bits(&br, 1);
                if (enableOrderHint) {
                    lp_br_skip_bits(&br, 2); // jnt_comp, ref_frame_mvs
                }
                uint32_t chooseScreen = lp_br_read_bits(&br, 1);
                uint32_t forceScreen = chooseScreen ? 2U : lp_br_read_bits(&br, 1);
                if (forceScreen > 0) {
                    uint32_t chooseIntMv = lp_br_read_bits(&br, 1);
                    if (!chooseIntMv) {
                        lp_br_skip_bits(&br, 1);
                    }
                }
                if (enableOrderHint) {
                    lp_br_skip_bits(&br, 3); // order_hint_bits_minus_1
                }
            }
            lp_br_skip_bits(&br, 3); // superres, cdef, restoration

            // color_config()
            uint32_t highBitdepth = lp_br_read_bits(&br, 1);
            uint32_t twelveBit = (seqProfile == 2 && highBitdepth) ? lp_br_read_bits(&br, 1) : 0;
            uint32_t monochrome = (seqProfile == 1) ? 0 : lp_br_read_bits(&br, 1);
            uint32_t colorDescPresent = lp_br_read_bits(&br, 1);
            uint32_t cp = 2, tc = 2, mc = 2;
            if (colorDescPresent) {
                cp = lp_br_read_bits(&br, 8);
                tc = lp_br_read_bits(&br, 8);
                mc = lp_br_read_bits(&br, 8);
            }
            uint32_t colorRange = 0;
            uint32_t subsamplingX = 1;
            uint32_t subsamplingY = 1;
            uint32_t chromaSamplePos = 0;
            if (monochrome) {
                colorRange = lp_br_read_bits(&br, 1);
            } else if (cp == 1 && tc == 13 && mc == 0) {
                colorRange = 1;
                subsamplingX = 0;
                subsamplingY = 0;
            } else {
                colorRange = lp_br_read_bits(&br, 1);
                if (seqProfile == 0) {
                    subsamplingX = 1;
                    subsamplingY = 1;
                } else if (seqProfile == 1) {
                    subsamplingX = 0;
                    subsamplingY = 0;
                } else if (twelveBit) {
                    subsamplingX = lp_br_read_bits(&br, 1);
                    subsamplingY = subsamplingX ? lp_br_read_bits(&br, 1) : 0;
                } else {
                    subsamplingX = 1;
                    subsamplingY = 0;
                }
                if (subsamplingX && subsamplingY) {
                    chromaSamplePos = lp_br_read_bits(&br, 2);
                }
            }

            if (br.overflowed) {
                return nil;
            }

            uint8_t av1cHeader[4];
            av1cHeader[0] = 0x81; // marker = 1, version = 1
            av1cHeader[1] = (uint8_t)(((seqProfile & 0x07) << 5) | (seqLevelIdx0 & 0x1F));
            av1cHeader[2] = (uint8_t)(
                ((seqTier0 & 0x01) << 7) |
                ((highBitdepth & 0x01) << 6) |
                ((twelveBit & 0x01) << 5) |
                ((monochrome & 0x01) << 4) |
                ((subsamplingX & 0x01) << 3) |
                ((subsamplingY & 0x01) << 2) |
                (chromaSamplePos & 0x03)
            );
            av1cHeader[3] = 0x00;

            NSMutableData *av1c = [NSMutableData dataWithCapacity:(4 + obuTotalLen)];
            [av1c appendBytes:av1cHeader length:4];
            [av1c appendBytes:(data + obuStart) length:obuTotalLen];

            outInfo->width = maxW;
            outInfo->height = maxH;
            outInfo->is10Bit = (highBitdepth != 0 && twelveBit == 0);
            outInfo->fullRange = (colorRange != 0);
            return av1c;
        }

        offset = payloadStart + payloadLen;
        if (!hasSize) {
            break;
        }
    }
    return nil;
}

static OSStatus lp_create_av1_format_description(
    NSData *av1cData,
    uint32_t width,
    uint32_t height,
    bool fullRange,
    CMVideoFormatDescriptionRef *outFormatDesc
) {
    if (av1cData == nil || av1cData.length < 4 || width == 0 || height == 0 || outFormatDesc == NULL) {
        return paramErr;
    }
    NSDictionary *extensions = @{
        (__bridge NSString *)kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms: @{
            @"av1C": av1cData,
        },
        (__bridge NSString *)kCMFormatDescriptionExtension_FullRangeVideo: @(fullRange ? YES : NO),
    };
    return CMVideoFormatDescriptionCreate(
        kCFAllocatorDefault,
        kCMVideoCodecType_AV1,
        (int32_t)width,
        (int32_t)height,
        (__bridge CFDictionaryRef)extensions,
        outFormatDesc
    );
}

static bool lp_format_description_is_full_range(CMVideoFormatDescriptionRef formatDesc) {
    if (formatDesc == NULL) {
        return false;
    }
    CFTypeRef fullRangeRef = CMFormatDescriptionGetExtension(
        formatDesc,
        kCMFormatDescriptionExtension_FullRangeVideo
    );
    if (fullRangeRef != NULL) {
        if (CFGetTypeID(fullRangeRef) == CFBooleanGetTypeID()) {
            return CFBooleanGetValue((CFBooleanRef)fullRangeRef) ? true : false;
        }
        if (CFGetTypeID(fullRangeRef) == CFNumberGetTypeID()) {
            int val = 0;
            if (CFNumberGetValue((CFNumberRef)fullRangeRef, kCFNumberIntType, &val)) {
                return val != 0;
            }
        }
    }
    return false;
}

static bool lp_format_description_is_10bit(uint32_t codec, CMVideoFormatDescriptionRef formatDesc) {
    if (formatDesc == NULL) {
        return false;
    }
    CFTypeRef bpcRef = CMFormatDescriptionGetExtension(
        formatDesc,
        kCMFormatDescriptionExtension_BitsPerComponent
    );
    if (bpcRef != NULL && CFGetTypeID(bpcRef) == CFNumberGetTypeID()) {
        int bpc = 0;
        if (CFNumberGetValue((CFNumberRef)bpcRef, kCFNumberIntType, &bpc) && bpc >= 10) {
            return true;
        }
    }

    CFTypeRef atomsRef = CMFormatDescriptionGetExtension(
        formatDesc,
        kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms
    );
    if (atomsRef != NULL && CFGetTypeID(atomsRef) == CFDictionaryGetTypeID()) {
        NSDictionary *atoms = (__bridge NSDictionary *)atomsRef;
        if (codec == LP_CODEC_HEVC) {
            NSData *hvcc = atoms[@"hvcC"];
            if ([hvcc isKindOfClass:[NSData class]] && hvcc.length >= 19) {
                const uint8_t *b = (const uint8_t *)hvcc.bytes;
                uint8_t profileIdc = b[1] & 0x1F;
                uint8_t bitDepthLumaMinus8 = b[17] & 0x07;
                if (profileIdc == 2 || bitDepthLumaMinus8 >= 2) {
                    return true;
                }
            }
        } else if (codec == LP_CODEC_AV1) {
            NSData *av1c = atoms[@"av1C"];
            if ([av1c isKindOfClass:[NSData class]] && av1c.length >= 3) {
                const uint8_t *b = (const uint8_t *)av1c.bytes;
                bool highBitdepth = (b[2] & 0x40) != 0;
                bool twelveBit = (b[2] & 0x20) != 0;
                if (highBitdepth && !twelveBit) {
                    return true;
                }
            }
        }
    }
    return false;
}

// ============================================================================
// AudioToolbox Opus Helper (RFC 6716 TOC + AudioConverter)
// ============================================================================

static uint32_t lp_opus_samples_per_packet_48k(const uint8_t *data, size_t len) {
    if (data == NULL || len == 0) {
        return 0;
    }
    uint8_t toc = data[0];
    uint8_t config = (toc >> 3) & 0x1F;
    uint32_t frameSamples = 240;
    if (config < 12) {
        static const uint32_t silkSamples[4] = {480, 960, 1920, 2880};
        frameSamples = silkSamples[config & 0x03];
    } else if (config < 16) {
        frameSamples = (config & 0x01) ? 960 : 480;
    } else {
        static const uint32_t celtSamples[4] = {120, 240, 480, 960};
        frameSamples = celtSamples[config & 0x03];
    }

    uint8_t code = toc & 0x03;
    uint32_t frameCount = 1;
    if (code == 1 || code == 2) {
        frameCount = 2;
    } else if (code == 3) {
        if (len < 2) {
            return 0;
        }
        frameCount = data[1] & 0x3F;
        if (frameCount == 0) {
            return 0;
        }
    }

    uint32_t total = frameSamples * frameCount;
    if (total > LP_AUDIO_MAX_PACKET_FRAMES) {
        total = LP_AUDIO_MAX_PACKET_FRAMES;
    }
    return total;
}

static AudioStreamBasicDescription lp_opus_input_asbd(void) {
    AudioStreamBasicDescription desc;
    memset(&desc, 0, sizeof(desc));
    desc.mSampleRate = 48000.0;
    desc.mFormatID = kAudioFormatOpus;
    desc.mFormatFlags = 0;
    desc.mBytesPerPacket = 0;
    desc.mFramesPerPacket = 0; // Variable Opus frame duration (2.5/5/10/20/40/60ms via packet desc)
    desc.mBytesPerFrame = 0;
    desc.mChannelsPerFrame = 2;
    desc.mBitsPerChannel = 0;
    return desc;
}

static AudioStreamBasicDescription lp_pcm_output_asbd(void) {
    AudioStreamBasicDescription desc;
    memset(&desc, 0, sizeof(desc));
    desc.mSampleRate = 48000.0;
    desc.mFormatID = kAudioFormatLinearPCM;
    desc.mFormatFlags = kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked;
    desc.mBytesPerPacket = LP_AUDIO_PCM_BYTES_PER_FRAME;
    desc.mFramesPerPacket = 1;
    desc.mBytesPerFrame = LP_AUDIO_PCM_BYTES_PER_FRAME;
    desc.mChannelsPerFrame = 2;
    desc.mBitsPerChannel = 16;
    return desc;
}

typedef struct LPOpusInputContext {
    const uint8_t *data;
    uint32_t size;
    uint32_t framesInPacket;
    AudioStreamPacketDescription packetDesc;
    bool consumed;
} LPOpusInputContext;

static OSStatus lp_opus_input_data_proc(
    AudioConverterRef inAudioConverter,
    UInt32 *ioNumberDataPackets,
    AudioBufferList *ioData,
    AudioStreamPacketDescription **outDataPacketDescription,
    void *inUserData
) {
    LPOpusInputContext *ctx = (LPOpusInputContext *)inUserData;
    if (ctx == NULL || ctx->consumed || ctx->data == NULL || ctx->size == 0) {
        *ioNumberDataPackets = 0;
        return LP_OPUS_INPUT_DONE;
    }

    ctx->consumed = true;
    *ioNumberDataPackets = 1;
    ioData->mNumberBuffers = 1;
    ioData->mBuffers[0].mNumberChannels = 2;
    ioData->mBuffers[0].mDataByteSize = ctx->size;
    ioData->mBuffers[0].mData = (void *)ctx->data;

    if (outDataPacketDescription != NULL) {
        ctx->packetDesc.mStartOffset = 0;
        ctx->packetDesc.mVariableFramesInPacket = ctx->framesInPacket;
        ctx->packetDesc.mDataByteSize = ctx->size;
        *outDataPacketDescription = &ctx->packetDesc;
    }
    return noErr;
}

// ============================================================================
// Forward Declarations
// ============================================================================

@class LPPlayerEngine;
@class LPMetalStreamView;
@class LPHudOverlayView;

// Guarded VideoToolbox callback context preventing async callback UAF during session
// recreation, kVTInvalidSessionErr teardown, close, or dealloc (P0-11).
typedef struct LPVTCallbackContext {
    os_unfair_lock lock;
    __unsafe_unretained LPPlayerEngine *engine;
    atomic_bool invalidated;
} LPVTCallbackContext;

static void lp_teardown_vt_session(
    VTDecompressionSessionRef session,
    LPVTCallbackContext *ctx
) {
    if (ctx != NULL) {
        os_unfair_lock_lock(&ctx->lock);
        atomic_store_explicit(&ctx->invalidated, true, memory_order_release);
        ctx->engine = nil;
        os_unfair_lock_unlock(&ctx->lock);
    }
    if (session != NULL) {
        VTDecompressionSessionWaitForAsynchronousFrames(session);
        VTDecompressionSessionInvalidate(session);
        CFRelease(session);
    }
    if (ctx != NULL) {
        free(ctx);
    }
}

// ============================================================================
// Non-focus-stealing HUD Button & Translucent Top-Center HUD Overlay
// ============================================================================

@interface LPHudButton : NSButton
@property (nonatomic, strong) NSColor *normalBgColor;
@property (nonatomic, strong) NSColor *hoverBgColor;
@property (nonatomic, strong) NSColor *activeBgColor;
@property (nonatomic, assign) BOOL lpHighlighted;
@property (nonatomic, copy) void (^onHoverEntered)(void);
- (void)resetHoverState;
@end

@implementation LPHudButton {
    NSTrackingArea *_hoverArea;
    BOOL _hovered;
}

- (instancetype)initWithTitle:(NSString *)title target:(id)target action:(SEL)action {
    self = [super initWithFrame:NSZeroRect];
    if (self) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        self.bordered = NO;
        self.bezelStyle = NSBezelStyleInline;
        self.focusRingType = NSFocusRingTypeNone;
        self.target = target;
        self.action = action;
        self.wantsLayer = YES;
        self.layer.cornerRadius = 12.0;
        self.layer.masksToBounds = YES;

        _normalBgColor = [NSColor clearColor];
        _hoverBgColor = [NSColor colorWithWhite:1.0 alpha:0.12];
        _activeBgColor = [NSColor colorWithWhite:1.0 alpha:0.18];
        [self updateStyledTitle:title fontWeight:NSFontWeightMedium];
        [self refreshBackground];
    }
    return self;
}

- (BOOL)acceptsFirstResponder {
    return NO;
}

- (void)updateStyledTitle:(NSString *)title fontWeight:(NSFontWeight)weight {
    NSFont *font = [NSFont systemFontOfSize:12.0 weight:weight];
    NSDictionary *attrs = @{
        NSFontAttributeName: font,
        NSForegroundColorAttributeName: [NSColor whiteColor],
    };
    self.attributedTitle = [[NSAttributedString alloc] initWithString:title ?: @"" attributes:attrs];
}

- (void)setLpHighlighted:(BOOL)lpHighlighted {
    _lpHighlighted = lpHighlighted;
    [self refreshBackground];
}

- (void)refreshBackground {
    NSColor *bg = _normalBgColor;
    if (_hovered) {
        bg = _hoverBgColor;
    } else if (_lpHighlighted) {
        bg = _activeBgColor;
    }
    self.layer.backgroundColor = bg.CGColor;
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_hoverArea != nil) {
        [self removeTrackingArea:_hoverArea];
    }
    _hoverArea = [[NSTrackingArea alloc]
        initWithRect:self.bounds
             options:(NSTrackingMouseEnteredAndExited | NSTrackingActiveAlways | NSTrackingInVisibleRect)
               owner:self
            userInfo:nil];
    [self addTrackingArea:_hoverArea];
}

- (void)mouseEntered:(NSEvent *)event {
    _hovered = YES;
    [self refreshBackground];
    if (_onHoverEntered != nil) {
        _onHoverEntered();
    }
}

- (void)mouseExited:(NSEvent *)event {
    _hovered = NO;
    [self refreshBackground];
}

- (void)resetHoverState {
    if (_hovered) {
        _hovered = NO;
        [self refreshBackground];
    }
}

@end

@interface LPHudOverlayView : NSView
@property (nonatomic, weak) LPPlayerEngine *engine;
@property (nonatomic, assign) BOOL expanded;
@property (nonatomic, assign) BOOL audioEnabled;
@property (nonatomic, assign) BOOL viewOnly;
@property (nonatomic, assign) BOOL pointerCaptured;

- (instancetype)initWithEngine:(LPPlayerEngine *)engine
                      viewOnly:(BOOL)viewOnly
                         width:(uint32_t)width
                        height:(uint32_t)height
                           fps:(uint32_t)fps;
- (BOOL)isWindowPointOverInteractiveHud:(NSPoint)winPt;
- (void)updateTelemetryRtt:(uint32_t)rttMs fps:(uint32_t)fps width:(uint32_t)width height:(uint32_t)height;
- (void)setAudioEnabledUI:(BOOL)enabled;
- (void)setViewOnlyUI:(BOOL)viewOnly;
- (void)setFullscreenUI:(BOOL)isFullscreen;
- (void)setPointerCapturedUI:(BOOL)captured;
- (void)setExpandedUI:(BOOL)expanded animated:(BOOL)animated;
- (void)detachEngine;
@end

// ============================================================================
// Metal Canvas + Native Input Capture NSView
// ============================================================================

@interface LPMetalStreamView : NSView <NSDraggingDestination>
@property (nonatomic, weak) LPPlayerEngine *engine;
@property (nonatomic, readonly) CAMetalLayer *metalLayer;
- (instancetype)initWithFrame:(NSRect)frameRect
                       device:(id<MTLDevice>)device
                       engine:(LPPlayerEngine *)engine;
- (void)syncDrawableSize;
- (BOOL)isWindowPointOverHud:(NSPoint)winPt;
- (void)updateCursorStateFromWindowPoint:(NSPoint)winPt;
- (void)unregisterDragAndDetachEngine;
@end

// ============================================================================
// Core Native Player Engine Controller
// ============================================================================

@interface LPPlayerEngine : NSObject <NSWindowDelegate> {
@public
    // Locks (strict ordering: _audioLifecycleLock -> _audioLock; never nested across video/render/audio):
    os_unfair_lock _videoLock;
    os_unfair_lock _renderLock;
    os_unfair_lock _audioLifecycleLock;
    os_unfair_lock _audioLock;

    // Lifecycle & atomic flags:
    atomic_bool _closed;
    atomic_bool _viewOnly;
    atomic_bool _audioEnabled;
    atomic_bool _windowClosedNotified;
    atomic_bool _firstFramePresentedNotified;
    atomic_uint_fast64_t _renderedFrameCount;
    atomic_bool _audioDeviceListenerRegistered;
    atomic_bool _audioQueueNeedsRebuild;
    atomic_bool _vtNeedsIdr;
    atomic_uint_fast32_t _vtConsecutiveFailures;

    // Rust callbacks (user_data freed exclusively in -dealloc via _onDestroy):
    void *_userData;
    LPInputCallback _onInput;
    LPControlCallback _onControl;
    LPFileDropCallback _onFileDrop;
    LPDestroyCallback _onDestroy;

    // Metal GPU pipeline & single-path serial render scheduler:
    id<MTLDevice> _mtlDevice;
    id<MTLCommandQueue> _mtlCommandQueue;
    id<MTLRenderPipelineState> _mtlPipeline;
    CVMetalTextureCacheRef _textureCache;
    dispatch_queue_t _renderQueue;
    id _metalDisplayLink;   // CAMetalDisplayLink on macOS 14+
    id _displayLinkProxy;   // LPMetalDisplayLinkProxy on macOS 14+
    __weak CAMetalLayer *_metalLayer;
    CVPixelBufferRef _pendingPixelBuffer;
    CVPixelBufferRef _latestPixelBuffer;
    BOOL _hasPendingFrame;
    BOOL _needsRedraw;
    BOOL _hasDisplayLink;
    BOOL _renderQueueScheduled;
    BOOL _displayLinkRenderInFlight;
    BOOL _fallbackWatchdogArmed;
    uint64_t _displayLinkAttachedNs;
    uint64_t _lastDisplayLinkTickNs;
    CGFloat _drawableWidth;
    CGFloat _drawableHeight;
    uint32_t _videoWidth;
    uint32_t _videoHeight;

    // VideoToolbox hardware decoder:
    VTDecompressionSessionRef _vtSession;
    LPVTCallbackContext *_vtCallbackCtx;
    CMVideoFormatDescriptionRef _formatDesc;
    uint32_t _cachedCodec;
    NSArray<NSData *> *_cachedVPS;
    NSArray<NSData *> *_cachedSPS;
    NSArray<NSData *> *_cachedPPS;
    NSData *_cachedAv1Config;

    // AudioToolbox Opus -> LinearPCM + low-latency AudioQueue:
    AudioConverterRef _audioConverter;
    AudioQueueRef _audioQueue;
    AudioQueueBufferRef _allAudioBuffers[LP_AUDIO_QUEUE_BUFFER_COUNT];
    AudioQueueBufferRef _freeAudioBuffers[LP_AUDIO_QUEUE_BUFFER_COUNT];
    int _freeAudioBufferCount;
    int _inFlightAudioBuffers;
    bool _audioQueueStarted;
    uint64_t _audioDropUntilNs;
    int16_t _lastAudioSampleL;
    int16_t _lastAudioSampleR;
    uint32_t _consecutiveAudioDrops;

    // Main-thread AppKit UI, cursor, mouse coalescing & keyboard state:
    NSString *_deviceName;
    NSString *_sessionId;
    uint32_t _initialFps;
    BOOL _virtualDisplay;
    atomic_bool _windowScheduled;
    NSWindow *_window;
    LPMetalStreamView *_streamView;
    LPHudOverlayView *_hudView;
    BOOL _pointerCaptured;
    BOOL _localCursorHidden;
    BOOL _pointerInsideStreamView;
    BOOL _pointerInVideoArea;
    BOOL _pointerOverHud;
    uint8_t _pressedMouseButtonsMask;
    double _relAccumX;
    double _relAccumY;
    double _scrollAccumX;
    double _scrollAccumY;
    BOOL _hasPendingAbsMove;
    LPRawInputEvent _pendingAbsMoveEvent;
    BOOL _hasLastEmittedAbsMove;
    int32_t _lastEmittedAbsVideoX;
    int32_t _lastEmittedAbsVideoY;
    uint32_t _lastEmittedAbsVideoW;
    uint32_t _lastEmittedAbsVideoH;
    uint64_t _lastMouseMoveEmitNs;
    NSTimer *_mouseMoveFlushTimer;
    NSUInteger _lastModifierFlags;
    uint64_t _pressedKeysBitmap[4];
    uint64_t _cmdComboPressedKeysBitmap[4];
    BOOL _pendingCommandKey;
    uint16_t _pendingCommandKeyCode;
    uint64_t _pendingCommandModifiers;
    BOOL _escapeChordActive;
    NSTimer *_escHoldTimer;
}

- (void)emitInputEvent:(const LPRawInputEvent *)event;
- (void)emitSyntheticKeyUpEvent:(const LPRawInputEvent *)event;
- (void)recordPressedKeyCode:(uint16_t)keyCode pressed:(BOOL)pressed;
- (BOOL)isKeyCodePressed:(uint16_t)keyCode;
- (void)recordCmdComboKeyCode:(uint16_t)keyCode;
- (void)clearCmdComboKeyCode:(uint16_t)keyCode;
- (void)releaseCmdComboKeysOnMainThreadWithModifiers:(NSUInteger)modifiers;
- (void)flushPendingCommandKeyOnMainThread;
- (void)discardPendingCommandKeyOnMainThread;
- (void)recordMouseButton:(uint8_t)button pressed:(BOOL)pressed;
- (BOOL)isMouseButtonPressed:(uint8_t)button;
- (void)releaseAllPressedMouseButtonsOnMainThread;
- (void)releaseAllPressedKeysOnMainThread;
- (void)emitControlEvent:(LPControlEventKind)kind boolValue:(BOOL)value;
- (BOOL)canAcceptFileDrop;
- (void)emitFileDropPaths:(NSArray<NSString *> *)paths;
- (void)enqueueDecodedPixelBuffer:(CVPixelBufferRef)pixelBuffer;
- (uint64_t)renderedFrameCount;
- (void)updateDrawableSize:(CGSize)drawableSize forMetalLayer:(CAMetalLayer *)layer;
- (void)setLocalCursorHiddenOnMainThread:(BOOL)hidden;
- (void)refreshLocalCursorVisibilityOnMainThread;
- (void)updatePointerOverHudOnMainThread:(BOOL)overHud;
- (void)refreshCursorFromCurrentWindowMouseLocationOnMainThread;
- (void)resetPointerAccumulatorsOnMainThread;
- (void)scheduleMouseMoveFlushAfterNs:(uint64_t)delayNs;
- (void)flushPendingMouseMoveOnMainThread;
- (void)flushAbsoluteMousePositionImmediateOnMainThread:(const LPRawInputEvent *)event;
- (void)setPointerCaptured:(BOOL)captured;
- (void)togglePointerCapture;
- (void)releasePointerCapture;
- (void)toggleFullscreen;
- (void)handleHudCycleQuality;
- (void)handleHudToggleVirtualDisplay:(BOOL)enabled;
- (void)handleHudToggleAudio:(BOOL)enabled;
- (void)handleHudToggleViewOnly:(BOOL)viewOnly;
- (void)handleHudToggleMouseLock;
- (void)handleHudSendCtrlAltDel;
- (void)handleHudDisconnect;
@end

API_AVAILABLE(macos(14.0))
@interface LPPlayerEngine (DisplayLink)
- (void)handleMetalDisplayLinkUpdate:(CAMetalDisplayLinkUpdate *)update;
@end

API_AVAILABLE(macos(14.0))
@interface LPMetalDisplayLinkProxy : NSObject <CAMetalDisplayLinkDelegate>
@property (nonatomic, weak) LPPlayerEngine *engine;
@end

@implementation LPMetalDisplayLinkProxy
- (void)metalDisplayLink:(CAMetalDisplayLink *)link needsUpdate:(CAMetalDisplayLinkUpdate *)update {
    LPPlayerEngine *engine = _engine;
    if (engine != nil) {
        [engine handleMetalDisplayLinkUpdate:update];
    }
}
@end

// ============================================================================
// VideoToolbox & AudioQueue C Callbacks
// ============================================================================

static void lp_vt_decompression_callback(
    void *decompressionOutputRefCon,
    void *sourceFrameRefCon,
    OSStatus status,
    VTDecodeInfoFlags infoFlags,
    CVImageBufferRef imageBuffer,
    CMTime presentationTimeStamp,
    CMTime presentationDuration
) {
    static atomic_uint_fast32_t s_vtErrLogs = 0;
    if (decompressionOutputRefCon == NULL) {
        return;
    }
    LPVTCallbackContext *ctx = (LPVTCallbackContext *)decompressionOutputRefCon;
    if (atomic_load_explicit(&ctx->invalidated, memory_order_acquire)) {
        return;
    }
    os_unfair_lock_lock(&ctx->lock);
    LPPlayerEngine *engine = (!atomic_load_explicit(&ctx->invalidated, memory_order_acquire))
        ? ctx->engine
        : nil;
    os_unfair_lock_unlock(&ctx->lock);
    if (engine == nil || atomic_load_explicit(&engine->_closed, memory_order_acquire)) {
        return;
    }
    if (status != noErr || imageBuffer == NULL || (infoFlags & kVTDecodeInfo_FrameDropped) != 0) {
        atomic_store_explicit(&engine->_vtNeedsIdr, true, memory_order_release);
        uint32_t failures = (uint32_t)atomic_fetch_add_explicit(
            &engine->_vtConsecutiveFailures,
            1,
            memory_order_acq_rel
        ) + 1;
        uint32_t count = atomic_fetch_add_explicit(&s_vtErrLogs, 1, memory_order_relaxed);
        if (count < 10 || (count % 120) == 0) {
            fprintf(
                stderr,
                "[linkpulse-player-macos] VT decode callback skipped: status=%d image=%p infoFlags=0x%x failures=%u (count=%u)\n",
                (int)status,
                (void *)imageBuffer,
                (unsigned int)infoFlags,
                failures,
                count + 1
            );
        }
        return;
    }
    atomic_store_explicit(&engine->_vtConsecutiveFailures, 0, memory_order_release);
    [engine enqueueDecodedPixelBuffer:(CVPixelBufferRef)imageBuffer];
}

static void lp_audio_queue_output_callback(
    void *inUserData,
    AudioQueueRef inAQ,
    AudioQueueBufferRef inBuffer
) {
    LPPlayerEngine *engine = (__bridge LPPlayerEngine *)inUserData;
    if (engine == nil || inBuffer == NULL) {
        return;
    }
    os_unfair_lock_lock(&engine->_audioLock);
    if (engine->_inFlightAudioBuffers > 0) {
        engine->_inFlightAudioBuffers -= 1;
    }
    if (!atomic_load_explicit(&engine->_closed, memory_order_acquire) &&
        engine->_audioQueue == inAQ &&
        engine->_freeAudioBufferCount < LP_AUDIO_QUEUE_BUFFER_COUNT) {
        engine->_freeAudioBuffers[engine->_freeAudioBufferCount++] = inBuffer;
    }
    os_unfair_lock_unlock(&engine->_audioLock);
}

static const AudioObjectPropertyAddress kLPDefaultOutputDeviceAddr = {
    kAudioHardwarePropertyDefaultOutputDevice,
    kAudioObjectPropertyScopeGlobal,
    kAudioObjectPropertyElementMain
};

static OSStatus lp_coreaudio_default_output_changed(
    AudioObjectID inObjectID,
    UInt32 inNumberAddresses,
    const AudioObjectPropertyAddress *inAddresses,
    void *inClientData
) {
    LPPlayerEngine *engine = (__bridge LPPlayerEngine *)inClientData;
    if (engine == nil || atomic_load_explicit(&engine->_closed, memory_order_acquire)) {
        return noErr;
    }
    atomic_store_explicit(&engine->_audioQueueNeedsRebuild, true, memory_order_release);
    return noErr;
}

// ============================================================================
// LPHudOverlayView Implementation
// ============================================================================

@implementation LPHudOverlayView {
    NSVisualEffectView *_expandedPill;
    NSVisualEffectView *_collapsedPill;
    NSTextField *_telemetryLabel;
    NSTextField *_collapsedTelemetryLabel;
    LPHudButton *_audioButton;
    LPHudButton *_viewOnlyButton;
    LPHudButton *_mouseLockButton;
    LPHudButton *_cadButton;
    LPHudButton *_fullscreenButton;
    LPHudButton *_disconnectButton;
    LPHudButton *_chevronButton;
    NSLayoutConstraint *_chevronTopConstraint;
    NSTrackingArea *_hudTrackingArea;
    NSUInteger _expandAnimationGeneration;
    uint32_t _lastRtt;
    uint32_t _lastFps;
    uint32_t _lastWidth;
    uint32_t _lastHeight;
    BOOL _hasTelemetry;
}

static NSView *lp_make_dot_view(CGFloat diameter) {
    NSView *dot = [[NSView alloc] initWithFrame:NSMakeRect(0, 0, diameter, diameter)];
    dot.translatesAutoresizingMaskIntoConstraints = NO;
    dot.wantsLayer = YES;
    dot.layer.backgroundColor = [NSColor colorWithSRGBRed:0x30 / 255.0
                                                    green:0xD1 / 255.0
                                                     blue:0x58 / 255.0
                                                    alpha:1.0].CGColor;
    dot.layer.cornerRadius = diameter * 0.5;
    [NSLayoutConstraint activateConstraints:@[
        [dot.widthAnchor constraintEqualToConstant:diameter],
        [dot.heightAnchor constraintEqualToConstant:diameter],
    ]];
    return dot;
}

static NSVisualEffectView *lp_make_pill_backdrop(CGFloat cornerRadius) {
    NSVisualEffectView *fx = [[NSVisualEffectView alloc] initWithFrame:NSZeroRect];
    fx.translatesAutoresizingMaskIntoConstraints = NO;
    fx.material = NSVisualEffectMaterialHUDWindow;
    fx.blendingMode = NSVisualEffectBlendingModeWithinWindow;
    fx.state = NSVisualEffectStateActive;
    fx.wantsLayer = YES;
    fx.layer.cornerRadius = cornerRadius;
    fx.layer.masksToBounds = YES;
    fx.layer.backgroundColor = [NSColor colorWithSRGBRed:0x16 / 255.0
                                                   green:0x18 / 255.0
                                                    blue:0x1D / 255.0
                                                   alpha:0.92].CGColor;
    fx.layer.borderColor = [NSColor colorWithWhite:1.0 alpha:0.20].CGColor;
    fx.layer.borderWidth = 1.0;
    return fx;
}

static NSTextField *lp_make_mono_label(CGFloat size) {
    NSTextField *label = [NSTextField labelWithString:@""];
    label.translatesAutoresizingMaskIntoConstraints = NO;
    label.font = [NSFont monospacedDigitSystemFontOfSize:size weight:NSFontWeightMedium];
    label.textColor = [NSColor colorWithWhite:0.98 alpha:1.0];
    label.lineBreakMode = NSLineBreakByClipping;
    label.selectable = NO;
    return label;
}

- (instancetype)initWithEngine:(LPPlayerEngine *)engine
                      viewOnly:(BOOL)viewOnly
                         width:(uint32_t)width
                        height:(uint32_t)height
                           fps:(uint32_t)fps {
    self = [super initWithFrame:NSZeroRect];
    if (self) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        _engine = engine;
        _expanded = YES;
        _audioEnabled = YES;
        _viewOnly = viewOnly;
        _pointerCaptured = NO;
        _expandAnimationGeneration = 0;
        _lastRtt = 0;
        _lastFps = fps;
        _lastWidth = width;
        _lastHeight = height;
        _hasTelemetry = NO;

        // Streamlined high-contrast pill aligned with Windows native HUD:
        // [dot · telemetry] | [声音] [控制/仅看] [锁鼠标/已锁定] [Ctrl+Alt+Del] [全屏] [断开]
        _expandedPill = lp_make_pill_backdrop(19.0);
        [self addSubview:_expandedPill];

        NSStackView *row = [[NSStackView alloc] initWithFrame:NSZeroRect];
        row.translatesAutoresizingMaskIntoConstraints = NO;
        row.orientation = NSUserInterfaceLayoutOrientationHorizontal;
        row.alignment = NSLayoutAttributeCenterY;
        row.spacing = 6.0;
        [_expandedPill addSubview:row];

        NSView *greenDot = lp_make_dot_view(8.0);
        _telemetryLabel = lp_make_mono_label(12.0);

        NSView *divider = [[NSView alloc] initWithFrame:NSZeroRect];
        divider.translatesAutoresizingMaskIntoConstraints = NO;
        divider.wantsLayer = YES;
        divider.layer.backgroundColor = [NSColor colorWithWhite:1.0 alpha:0.22].CGColor;
        [NSLayoutConstraint activateConstraints:@[
            [divider.widthAnchor constraintEqualToConstant:1.0],
            [divider.heightAnchor constraintEqualToConstant:18.0],
        ]];

        NSColor *btnHover = [NSColor colorWithWhite:1.0 alpha:0.18];
        NSColor *btnActive = [NSColor colorWithWhite:1.0 alpha:0.22];
        NSColor *accentBlue = [NSColor colorWithSRGBRed:0x0A / 255.0
                                                  green:0x84 / 255.0
                                                   blue:0xFF / 255.0
                                                  alpha:0.36];

        _audioButton = [[LPHudButton alloc] initWithTitle:@"声音"
                                                   target:self
                                                   action:@selector(onAudioClicked:)];
        _audioButton.hoverBgColor = btnHover;
        _audioButton.activeBgColor = btnActive;
        _audioButton.lpHighlighted = YES;
        _audioButton.toolTip = @"切换远程声音静音/取消静音";

        _viewOnlyButton = [[LPHudButton alloc] initWithTitle:(viewOnly ? @"仅看" : @"控制")
                                                      target:self
                                                      action:@selector(onViewOnlyClicked:)];
        _viewOnlyButton.hoverBgColor = btnHover;
        _viewOnlyButton.activeBgColor = accentBlue;
        _viewOnlyButton.lpHighlighted = viewOnly;
        _viewOnlyButton.toolTip = @"切换仅观看 / 完整控制模式";

        _mouseLockButton = [[LPHudButton alloc] initWithTitle:@"锁鼠标"
                                                       target:self
                                                       action:@selector(onMouseLockClicked:)];
        _mouseLockButton.hoverBgColor = btnHover;
        _mouseLockButton.activeBgColor = accentBlue;
        _mouseLockButton.lpHighlighted = NO;
        _mouseLockButton.toolTip = @"锁定鼠标以启用相对移动（快捷键 ⌃⌥⌘ 切换，长按 Esc 退出）";
        _mouseLockButton.enabled = !viewOnly;
        _mouseLockButton.alphaValue = viewOnly ? 0.45 : 1.0;

        _cadButton = [[LPHudButton alloc] initWithTitle:@"Ctrl+Alt+Del"
                                                 target:self
                                                 action:@selector(onSendCadClicked:)];
        _cadButton.hoverBgColor = btnHover;
        _cadButton.activeBgColor = btnActive;
        _cadButton.toolTip = @"向远程主机发送 Ctrl+Alt+Del";
        _cadButton.enabled = !viewOnly;
        _cadButton.alphaValue = viewOnly ? 0.45 : 1.0;

        _fullscreenButton = [[LPHudButton alloc] initWithTitle:@"全屏"
                                                        target:self
                                                        action:@selector(onFullscreenClicked:)];
        _fullscreenButton.hoverBgColor = btnHover;
        _fullscreenButton.activeBgColor = btnActive;
        _fullscreenButton.toolTip = @"进入或退出全屏";

        _disconnectButton = [[LPHudButton alloc] initWithTitle:@"断开"
                                                        target:self
                                                        action:@selector(onDisconnectClicked:)];
        NSColor *appleRed = [NSColor colorWithSRGBRed:0xD7 / 255.0
                                                green:0x00 / 255.0
                                                 blue:0x15 / 255.0
                                                alpha:1.0];
        NSColor *appleRedHover = [NSColor colorWithSRGBRed:0xEE / 255.0
                                                     green:0x22 / 255.0
                                                      blue:0x34 / 255.0
                                                     alpha:1.0];
        _disconnectButton.normalBgColor = appleRed;
        _disconnectButton.hoverBgColor = appleRedHover;
        _disconnectButton.activeBgColor = appleRed;
        [_disconnectButton updateStyledTitle:@"断开" fontWeight:NSFontWeightSemibold];
        [_disconnectButton refreshBackground];
        _disconnectButton.toolTip = @"断开远程连接";

        [NSLayoutConstraint activateConstraints:@[
            [_audioButton.heightAnchor constraintEqualToConstant:26.0],
            [_audioButton.widthAnchor constraintGreaterThanOrEqualToConstant:48.0],
            [_viewOnlyButton.heightAnchor constraintEqualToConstant:26.0],
            [_viewOnlyButton.widthAnchor constraintGreaterThanOrEqualToConstant:48.0],
            [_mouseLockButton.heightAnchor constraintEqualToConstant:26.0],
            [_mouseLockButton.widthAnchor constraintGreaterThanOrEqualToConstant:60.0],
            [_cadButton.heightAnchor constraintEqualToConstant:26.0],
            [_cadButton.widthAnchor constraintGreaterThanOrEqualToConstant:88.0],
            [_fullscreenButton.heightAnchor constraintEqualToConstant:26.0],
            [_fullscreenButton.widthAnchor constraintGreaterThanOrEqualToConstant:48.0],
            [_disconnectButton.heightAnchor constraintEqualToConstant:26.0],
            [_disconnectButton.widthAnchor constraintGreaterThanOrEqualToConstant:52.0],
        ]];

        [row addArrangedSubview:greenDot];
        [row addArrangedSubview:_telemetryLabel];
        [row addArrangedSubview:divider];
        [row addArrangedSubview:_audioButton];
        [row addArrangedSubview:_viewOnlyButton];
        [row addArrangedSubview:_mouseLockButton];
        [row addArrangedSubview:_cadButton];
        [row addArrangedSubview:_fullscreenButton];
        [row addArrangedSubview:_disconnectButton];

        [NSLayoutConstraint activateConstraints:@[
            [row.leadingAnchor constraintEqualToAnchor:_expandedPill.leadingAnchor constant:14.0],
            [row.trailingAnchor constraintEqualToAnchor:_expandedPill.trailingAnchor constant:-10.0],
            [row.topAnchor constraintEqualToAnchor:_expandedPill.topAnchor constant:6.0],
            [row.bottomAnchor constraintEqualToAnchor:_expandedPill.bottomAnchor constant:-6.0],
            [_expandedPill.heightAnchor constraintEqualToConstant:38.0],
            [_expandedPill.topAnchor constraintEqualToAnchor:self.topAnchor],
            [_expandedPill.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
            [_expandedPill.leadingAnchor constraintGreaterThanOrEqualToAnchor:self.leadingAnchor],
            [_expandedPill.trailingAnchor constraintLessThanOrEqualToAnchor:self.trailingAnchor],
        ]];

        // Collapsed Pill
        _collapsedPill = lp_make_pill_backdrop(14.0);
        _collapsedPill.hidden = YES;
        [self addSubview:_collapsedPill];

        NSStackView *collapsedRow = [[NSStackView alloc] initWithFrame:NSZeroRect];
        collapsedRow.translatesAutoresizingMaskIntoConstraints = NO;
        collapsedRow.orientation = NSUserInterfaceLayoutOrientationHorizontal;
        collapsedRow.alignment = NSLayoutAttributeCenterY;
        collapsedRow.spacing = 6.0;
        [_collapsedPill addSubview:collapsedRow];

        NSView *smallDot = lp_make_dot_view(6.0);
        _collapsedTelemetryLabel = lp_make_mono_label(11.0);
        [collapsedRow addArrangedSubview:smallDot];
        [collapsedRow addArrangedSubview:_collapsedTelemetryLabel];

        [NSLayoutConstraint activateConstraints:@[
            [collapsedRow.leadingAnchor constraintEqualToAnchor:_collapsedPill.leadingAnchor constant:10.0],
            [collapsedRow.trailingAnchor constraintEqualToAnchor:_collapsedPill.trailingAnchor constant:-10.0],
            [collapsedRow.centerYAnchor constraintEqualToAnchor:_collapsedPill.centerYAnchor],
            [_collapsedPill.heightAnchor constraintEqualToConstant:28.0],
            [_collapsedPill.topAnchor constraintEqualToAnchor:self.topAnchor],
            [_collapsedPill.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
        ]];

        // Collapse / Expand Chevron Toggle
        _chevronButton = [[LPHudButton alloc] initWithTitle:@"▴"
                                                     target:self
                                                     action:@selector(onChevronClicked:)];
        _chevronButton.normalBgColor = [NSColor colorWithSRGBRed:0x16 / 255.0
                                                           green:0x18 / 255.0
                                                            blue:0x1D / 255.0
                                                           alpha:0.86];
        _chevronButton.hoverBgColor = [NSColor colorWithSRGBRed:0x2A / 255.0
                                                          green:0x2D / 255.0
                                                           blue:0x36 / 255.0
                                                          alpha:0.96];
        _chevronButton.layer.cornerRadius = 8.0;
        _chevronButton.layer.borderColor = [NSColor colorWithWhite:1.0 alpha:0.18].CGColor;
        _chevronButton.layer.borderWidth = 1.0;
        [_chevronButton updateStyledTitle:@"▴" fontWeight:NSFontWeightRegular];
        [_chevronButton refreshBackground];
        _chevronButton.toolTip = @"收起或展开悬浮工具栏";
        [self addSubview:_chevronButton];

        _chevronTopConstraint = [_chevronButton.topAnchor constraintEqualToAnchor:self.topAnchor constant:42.0];
        [NSLayoutConstraint activateConstraints:@[
            [_chevronButton.widthAnchor constraintEqualToConstant:36.0],
            [_chevronButton.heightAnchor constraintEqualToConstant:16.0],
            [_chevronButton.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
            _chevronTopConstraint,
            [_chevronButton.bottomAnchor constraintEqualToAnchor:self.bottomAnchor],
        ]];

        __weak LPPlayerEngine *weakHudEngine = engine;
        void (^onHudHover)(void) = ^{
            LPPlayerEngine *strong = weakHudEngine;
            if (strong != nil) {
                [strong updatePointerOverHudOnMainThread:YES];
            }
        };
        for (LPHudButton *btn in @[_audioButton, _viewOnlyButton, _mouseLockButton, _cadButton, _fullscreenButton, _disconnectButton, _chevronButton]) {
            btn.onHoverEntered = onHudHover;
        }

        [self refreshTelemetryLabels];
    }
    return self;
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_hudTrackingArea != nil) {
        [self removeTrackingArea:_hudTrackingArea];
    }
    _hudTrackingArea = [[NSTrackingArea alloc]
        initWithRect:self.bounds
             options:(NSTrackingMouseEnteredAndExited
                      | NSTrackingMouseMoved
                      | NSTrackingActiveInKeyWindow
                      | NSTrackingInVisibleRect)
               owner:self
            userInfo:nil];
    [self addTrackingArea:_hudTrackingArea];
}

- (BOOL)isWindowPointOverInteractiveHud:(NSPoint)winPt {
    if (self.hidden || self.superview == nil) {
        return NO;
    }
    // -[NSView hitTest:] expects coordinates in the view's SUPERVIEW coordinate space.
    NSPoint ptInSuper = [self.superview convertPoint:winPt fromView:nil];
    return ([self hitTest:ptInSuper] != nil);
}

- (void)mouseEntered:(NSEvent *)event {
    [_engine updatePointerOverHudOnMainThread:[self isWindowPointOverInteractiveHud:event.locationInWindow]];
}

- (void)mouseMoved:(NSEvent *)event {
    [_engine updatePointerOverHudOnMainThread:[self isWindowPointOverInteractiveHud:event.locationInWindow]];
}

- (void)mouseExited:(NSEvent *)event {
    [_engine updatePointerOverHudOnMainThread:NO];
}

// Swallow clicks and scrolls landing on the HUD pill chrome so they NEVER pass through
// the responder chain to the remote desktop stream view.
- (void)mouseDown:(NSEvent *)event {}
- (void)mouseUp:(NSEvent *)event {}
- (void)rightMouseDown:(NSEvent *)event {}
- (void)rightMouseUp:(NSEvent *)event {}
- (void)otherMouseDown:(NSEvent *)event {}
- (void)otherMouseUp:(NSEvent *)event {}
- (void)scrollWheel:(NSEvent *)event {}

- (NSView *)hitTest:(NSPoint)point {
    NSView *hit = [super hitTest:point];
    // Allow clicks in empty areas of the overlay container to pass through to the video canvas.
    if (hit == self) {
        return nil;
    }
    return hit;
}

- (void)refreshTelemetryLabels {
    NSString *rttText = _hasTelemetry ? [NSString stringWithFormat:@"%ums", _lastRtt] : @"--ms";
    NSString *resText = [NSString stringWithFormat:@"%u×%u", _lastWidth, _lastHeight];
    NSString *suffix = @"";
    if (_pointerCaptured) {
        suffix = @" · 锁定(⌃⌥⌘ / 长按Esc)";
    } else if (_viewOnly) {
        suffix = @" · 仅观看";
    }
    _telemetryLabel.stringValue = [NSString stringWithFormat:@"%@ · %u FPS · %@%@",
                                   rttText, _lastFps, resText, suffix];
    _collapsedTelemetryLabel.stringValue = _pointerCaptured
        ? [NSString stringWithFormat:@"%@ · 锁定(⌃⌥⌘)", rttText]
        : rttText;
}

- (void)updateTelemetryRtt:(uint32_t)rttMs fps:(uint32_t)fps width:(uint32_t)width height:(uint32_t)height {
    _hasTelemetry = YES;
    _lastRtt = rttMs;
    _lastFps = fps;
    if (width > 0) {
        _lastWidth = width;
    }
    if (height > 0) {
        _lastHeight = height;
    }
    [self refreshTelemetryLabels];
}

- (void)setAudioEnabledUI:(BOOL)enabled {
    _audioEnabled = enabled;
    _audioButton.lpHighlighted = enabled;
    [_audioButton updateStyledTitle:(enabled ? @"声音" : @"静音") fontWeight:NSFontWeightMedium];
}

- (void)setViewOnlyUI:(BOOL)viewOnly {
    _viewOnly = viewOnly;
    _viewOnlyButton.lpHighlighted = viewOnly;
    [_viewOnlyButton updateStyledTitle:(viewOnly ? @"仅看" : @"控制") fontWeight:NSFontWeightMedium];
    _mouseLockButton.enabled = !viewOnly;
    _mouseLockButton.alphaValue = viewOnly ? 0.45 : 1.0;
    if (viewOnly && _pointerCaptured) {
        [self setPointerCapturedUI:NO];
    }
    _cadButton.enabled = !viewOnly;
    _cadButton.alphaValue = viewOnly ? 0.45 : 1.0;
    [self refreshTelemetryLabels];
}

- (void)setPointerCapturedUI:(BOOL)captured {
    _pointerCaptured = captured;
    [_mouseLockButton resetHoverState];
    _mouseLockButton.lpHighlighted = captured;
    [_mouseLockButton updateStyledTitle:(captured ? @"已锁定" : @"锁鼠标")
                             fontWeight:NSFontWeightMedium];
    _mouseLockButton.toolTip = captured
        ? @"解除鼠标锁定（快捷键 ⌃⌥⌘ 切换，长按 Esc 退出）"
        : @"锁定鼠标以启用相对移动（快捷键 ⌃⌥⌘ 切换，长按 Esc 退出）";
    [self refreshTelemetryLabels];
}

- (void)setFullscreenUI:(BOOL)isFullscreen {
    [_fullscreenButton updateStyledTitle:(isFullscreen ? @"窗口" : @"全屏")
                              fontWeight:NSFontWeightMedium];
}

- (void)setExpandedUI:(BOOL)expanded animated:(BOOL)animated {
    _expanded = expanded;
    _expandAnimationGeneration += 1;
    NSUInteger gen = _expandAnimationGeneration;
    [_chevronButton updateStyledTitle:(expanded ? @"▴" : @"▾") fontWeight:NSFontWeightRegular];
    CGFloat chevronTop = expanded ? 42.0 : 32.0;

    if (animated) {
        _expandedPill.hidden = NO;
        _collapsedPill.hidden = NO;
        __weak LPHudOverlayView *weakSelf = self;
        [NSAnimationContext runAnimationGroup:^(NSAnimationContext *context) {
            context.duration = 0.18;
            self->_expandedPill.animator.alphaValue = expanded ? 1.0 : 0.0;
            self->_collapsedPill.animator.alphaValue = expanded ? 0.0 : 1.0;
            self->_chevronTopConstraint.animator.constant = chevronTop;
        } completionHandler:^{
            LPHudOverlayView *strong = weakSelf;
            if (strong == nil || strong->_expandAnimationGeneration != gen) {
                return;
            }
            strong->_expandedPill.hidden = !expanded;
            strong->_collapsedPill.hidden = expanded;
        }];
    } else {
        _expandedPill.hidden = !expanded;
        _expandedPill.alphaValue = expanded ? 1.0 : 0.0;
        _collapsedPill.hidden = expanded;
        _collapsedPill.alphaValue = expanded ? 0.0 : 1.0;
        _chevronTopConstraint.constant = chevronTop;
    }
}

- (void)onViewOnlyClicked:(id)sender {
    BOOL next = !_viewOnly;
    [self setViewOnlyUI:next];
    [_engine handleHudToggleViewOnly:next];
}

- (void)onMouseLockClicked:(id)sender {
    if (!_viewOnly) {
        [_engine handleHudToggleMouseLock];
    }
}

- (void)onSendCadClicked:(id)sender {
    if (!_viewOnly) {
        [_engine handleHudSendCtrlAltDel];
    }
}

- (void)onAudioClicked:(id)sender {
    BOOL next = !_audioEnabled;
    [self setAudioEnabledUI:next];
    [_engine handleHudToggleAudio:next];
}

- (void)onFullscreenClicked:(id)sender {
    [_engine toggleFullscreen];
}

- (void)onDisconnectClicked:(id)sender {
    [_engine handleHudDisconnect];
}

- (void)onChevronClicked:(id)sender {
    [self setExpandedUI:!_expanded animated:YES];
}

static void lp_detach_hud_button(LPHudButton *btn) {
    if (btn != nil) {
        btn.onHoverEntered = nil;
        btn.target = nil;
        btn.action = NULL;
    }
}

- (void)detachEngine {
    _engine = nil;
    lp_detach_hud_button(_audioButton);
    lp_detach_hud_button(_viewOnlyButton);
    lp_detach_hud_button(_mouseLockButton);
    lp_detach_hud_button(_cadButton);
    lp_detach_hud_button(_fullscreenButton);
    lp_detach_hud_button(_disconnectButton);
    lp_detach_hud_button(_chevronButton);
}

@end

// ============================================================================
// LPMetalStreamView Implementation (CAMetalLayer + Native Input Capture)
// ============================================================================

@implementation LPMetalStreamView {
    NSTrackingArea *_trackingArea;
    id<MTLDevice> _mtlDevice;
    CAMetalLayer *_ownedMetalLayer;
}

- (instancetype)initWithFrame:(NSRect)frameRect
                       device:(id<MTLDevice>)device
                       engine:(LPPlayerEngine *)engine {
    self = [super initWithFrame:frameRect];
    if (self) {
        _mtlDevice = device;
        _engine = engine;
        self.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
        // Layer-hosting pattern: explicitly assign CAMetalLayer BEFORE setting wantsLayer = YES
        // so AppKit guarantees this view hosts our CAMetalLayer across all macOS versions.
        _ownedMetalLayer = (CAMetalLayer *)[self makeBackingLayer];
        self.layer = _ownedMetalLayer;
        self.wantsLayer = YES;
        [self configureMetalLayer];
        [self registerForDraggedTypes:@[NSPasteboardTypeFileURL]];
    }
    return self;
}

- (void)unregisterDragAndDetachEngine {
    [self unregisterDraggedTypes];
    _engine = nil;
}

- (void)viewWillMoveToWindow:(NSWindow *)newWindow {
    if (newWindow == nil) {
        [self unregisterDraggedTypes];
    }
    [super viewWillMoveToWindow:newWindow];
}

- (NSArray<NSString *> *)extractLocalFilePathsFromPasteboard:(NSPasteboard *)pasteboard {
    if (pasteboard == nil) {
        return @[];
    }
    NSDictionary<NSPasteboardReadingOptionKey, id> *options = @{
        NSPasteboardURLReadingFileURLsOnlyKey: @YES,
    };
    NSArray *objects = [pasteboard readObjectsForClasses:@[[NSURL class]] options:options];
    if (objects.count == 0) {
        return @[];
    }
    NSMutableArray<NSString *> *paths = [NSMutableArray arrayWithCapacity:objects.count];
    for (id obj in objects) {
        if (![obj isKindOfClass:[NSURL class]]) {
            continue;
        }
        NSURL *url = (NSURL *)obj;
        if (!url.isFileURL) {
            continue;
        }
        // Resolve Finder file reference URLs (`file:///.file/id=...`) to real POSIX paths.
        NSURL *resolved = [url isFileReferenceURL] ? [url filePathURL] : url;
        if (resolved == nil || !resolved.isFileURL) {
            continue;
        }
        NSString *path = resolved.path;
        if (path.length > 0) {
            [paths addObject:path];
        }
    }
    return paths;
}

- (NSDragOperation)dragOperationForDraggingInfo:(id<NSDraggingInfo>)sender {
    LPPlayerEngine *engine = _engine;
    if (engine == nil || ![engine canAcceptFileDrop]) {
        return NSDragOperationNone;
    }
    NSPasteboard *pasteboard = [sender draggingPasteboard];
    if (pasteboard == nil) {
        return NSDragOperationNone;
    }
    NSDictionary<NSPasteboardReadingOptionKey, id> *options = @{
        NSPasteboardURLReadingFileURLsOnlyKey: @YES,
    };
    if (![pasteboard canReadObjectForClasses:@[[NSURL class]] options:options]) {
        return NSDragOperationNone;
    }
    NSDragOperation sourceMask = [sender draggingSourceOperationMask];
    if ((sourceMask & NSDragOperationCopy) != 0) {
        return NSDragOperationCopy;
    }
    if ((sourceMask & NSDragOperationGeneric) != 0) {
        return NSDragOperationGeneric;
    }
    return NSDragOperationNone;
}

- (NSDragOperation)draggingEntered:(id<NSDraggingInfo>)sender {
    return [self dragOperationForDraggingInfo:sender];
}

- (NSDragOperation)draggingUpdated:(id<NSDraggingInfo>)sender {
    return [self dragOperationForDraggingInfo:sender];
}

- (BOOL)prepareForDragOperation:(id<NSDraggingInfo>)sender {
    return [self dragOperationForDraggingInfo:sender] != NSDragOperationNone;
}

- (BOOL)performDragOperation:(id<NSDraggingInfo>)sender {
    LPPlayerEngine *engine = _engine;
    if (engine == nil || ![engine canAcceptFileDrop]) {
        return NO;
    }
    NSArray<NSString *> *paths = [self extractLocalFilePathsFromPasteboard:[sender draggingPasteboard]];
    if (paths.count == 0) {
        return NO;
    }
    [engine emitFileDropPaths:paths];
    return YES;
}

- (BOOL)wantsUpdateLayer {
    return YES;
}

- (CALayer *)makeBackingLayer {
    if (_ownedMetalLayer != nil) {
        return _ownedMetalLayer;
    }
    CAMetalLayer *layer = [CAMetalLayer layer];
    layer.device = _mtlDevice;
    layer.pixelFormat = MTLPixelFormatBGRA8Unorm;
    layer.framebufferOnly = YES;
    layer.displaySyncEnabled = NO;
    layer.allowsNextDrawableTimeout = YES;
    layer.maximumDrawableCount = 3;
    layer.opaque = YES;
    CGColorRef darkBg = CGColorCreateSRGB(0x1C / 255.0, 0x1C / 255.0, 0x1E / 255.0, 1.0);
    if (darkBg != NULL) {
        layer.backgroundColor = darkBg;
        CGColorRelease(darkBg);
    }
    _ownedMetalLayer = layer;
    return layer;
}

- (CAMetalLayer *)metalLayer {
    if ([self.layer isKindOfClass:[CAMetalLayer class]]) {
        return (CAMetalLayer *)self.layer;
    }
    return _ownedMetalLayer;
}

- (void)configureMetalLayer {
    CAMetalLayer *layer = self.metalLayer;
    if (layer == nil) {
        return;
    }
    if (self.layer != layer) {
        self.layer = layer;
    }
    if (layer.device == nil && _mtlDevice != nil) {
        layer.device = _mtlDevice;
    }
    layer.pixelFormat = MTLPixelFormatBGRA8Unorm;
    layer.framebufferOnly = YES;
    layer.displaySyncEnabled = NO;
    layer.allowsNextDrawableTimeout = YES;
    layer.maximumDrawableCount = 3;
    layer.opaque = YES;
    [self syncDrawableSize];
}

- (void)syncDrawableSize {
    CAMetalLayer *layer = self.metalLayer;
    if (layer == nil) {
        return;
    }
    CGFloat scale = self.window.backingScaleFactor;
    if (scale <= 0.0) {
        scale = NSScreen.mainScreen.backingScaleFactor;
    }
    if (scale <= 0.0) {
        scale = 2.0;
    }
    layer.contentsScale = scale;
    CGSize drawableSize = CGSizeMake(
        fmax(1.0, round(self.bounds.size.width * scale)),
        fmax(1.0, round(self.bounds.size.height * scale))
    );
    layer.drawableSize = drawableSize;
    [_engine updateDrawableSize:drawableSize forMetalLayer:layer];
}

- (void)setFrameSize:(NSSize)newSize {
    [super setFrameSize:newSize];
    [self syncDrawableSize];
}

- (void)viewDidMoveToWindow {
    [super viewDidMoveToWindow];
    [self syncDrawableSize];
}

- (void)viewDidChangeBackingProperties {
    [super viewDidChangeBackingProperties];
    [self syncDrawableSize];
}

- (void)layout {
    [super layout];
    [self syncDrawableSize];
}

- (BOOL)acceptsFirstResponder {
    return YES;
}

- (BOOL)becomeFirstResponder {
    return YES;
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_trackingArea != nil) {
        [self removeTrackingArea:_trackingArea];
    }
    _trackingArea = [[NSTrackingArea alloc]
        initWithRect:self.bounds
             options:(NSTrackingMouseMoved
                      | NSTrackingMouseEnteredAndExited
                      | NSTrackingActiveInKeyWindow
                      | NSTrackingInVisibleRect)
               owner:self
            userInfo:nil];
    [self addTrackingArea:_trackingArea];
}

- (BOOL)isWindowPointOverHud:(NSPoint)winPt {
    LPPlayerEngine *engine = _engine;
    LPHudOverlayView *hud = engine ? engine->_hudView : nil;
    if (hud == nil) {
        return NO;
    }
    return [hud isWindowPointOverInteractiveHud:winPt];
}

- (BOOL)buildAbsoluteMouseEventFromWindowPoint:(NSPoint)winPt
                                      outEvent:(LPRawInputEvent *)outRaw
                                   outInBounds:(BOOL *)outInBounds
                                    outInVideo:(BOOL *)outInVideo
                                     outVideoX:(int32_t *)outVideoX
                                     outVideoY:(int32_t *)outVideoY {
    LPPlayerEngine *engine = _engine;
    if (engine == nil) {
        return NO;
    }
    NSPoint pt = [self convertPoint:winPt fromView:nil];
    NSSize sz = self.bounds.size;
    if (sz.width <= 0.0 || sz.height <= 0.0) {
        return NO;
    }

    os_unfair_lock_lock(&engine->_renderLock);
    uint32_t videoW = engine->_videoWidth;
    uint32_t videoH = engine->_videoHeight;
    os_unfair_lock_unlock(&engine->_renderLock);

    BOOL inBounds = NSPointInRect(pt, self.bounds);
    double viewX = pt.x;
    double viewY = sz.height - pt.y; // Convert AppKit bottom-left to top-left origin
    bool insideVideo = lp_point_inside_video(
        viewX,
        viewY,
        sz.width,
        sz.height,
        videoW,
        videoH,
        outVideoX,
        outVideoY
    );
    BOOL inVideo = inBounds && (insideVideo ? YES : NO);

    if (outInBounds != NULL) {
        *outInBounds = inBounds;
    }
    if (outInVideo != NULL) {
        *outInVideo = inVideo;
    }

    if (outRaw != NULL) {
        memset(outRaw, 0, sizeof(*outRaw));
        outRaw->kind = LP_INPUT_MOUSE_POSITION;
        outRaw->view_x = viewX;
        outRaw->view_y = viewY;
        outRaw->view_width = sz.width;
        outRaw->view_height = sz.height;
        outRaw->video_width = videoW;
        outRaw->video_height = videoH;
    }
    return YES;
}

- (void)updateCursorStateFromWindowPoint:(NSPoint)winPt {
    LPPlayerEngine *engine = _engine;
    if (engine == nil) {
        return;
    }
    BOOL overHud = [self isWindowPointOverHud:winPt];
    BOOL inBounds = NO;
    BOOL inVideo = NO;
    [self buildAbsoluteMouseEventFromWindowPoint:winPt
                                        outEvent:NULL
                                     outInBounds:&inBounds
                                      outInVideo:&inVideo
                                       outVideoX:NULL
                                       outVideoY:NULL];
    engine->_pointerInsideStreamView = inBounds;
    engine->_pointerInVideoArea = inVideo;
    engine->_pointerOverHud = overHud;
    [engine refreshLocalCursorVisibilityOnMainThread];
}

- (void)mouseEntered:(NSEvent *)event {
    [self updateCursorStateFromWindowPoint:event.locationInWindow];
}

- (void)mouseExited:(NSEvent *)event {
    LPPlayerEngine *engine = _engine;
    if (engine == nil) {
        return;
    }
    engine->_pointerInsideStreamView = NO;
    engine->_pointerInVideoArea = NO;
    engine->_pointerOverHud = NO;
    [engine refreshLocalCursorVisibilityOnMainThread];
}

- (void)emitMousePositionFromEvent:(NSEvent *)event {
    LPPlayerEngine *engine = _engine;
    if (engine == nil) {
        return;
    }

    if (engine->_pointerCaptured) {
        if (atomic_load_explicit(&engine->_viewOnly, memory_order_acquire)) {
            [engine setLocalCursorHiddenOnMainThread:NO];
            return;
        }
        engine->_relAccumX += event.deltaX;
        engine->_relAccumY += event.deltaY;
        if (trunc(engine->_relAccumX) == 0.0 && trunc(engine->_relAccumY) == 0.0) {
            return;
        }
        uint64_t nowNs = lp_monotonic_ns();
        uint64_t elapsedNs = (nowNs >= engine->_lastMouseMoveEmitNs)
            ? (nowNs - engine->_lastMouseMoveEmitNs)
            : LP_REL_MOUSE_COALESCE_INTERVAL_NS;
        if (elapsedNs >= LP_REL_MOUSE_COALESCE_INTERVAL_NS) {
            [engine flushPendingMouseMoveOnMainThread];
        } else {
            [engine scheduleMouseMoveFlushAfterNs:(LP_REL_MOUSE_COALESCE_INTERVAL_NS - elapsedNs)];
        }
        return;
    }

    BOOL overHud = [self isWindowPointOverHud:event.locationInWindow];
    LPRawInputEvent raw;
    BOOL inBounds = NO;
    BOOL inVideo = NO;
    int32_t mappedX = 0;
    int32_t mappedY = 0;
    BOOL built = [self buildAbsoluteMouseEventFromWindowPoint:event.locationInWindow
                                                     outEvent:&raw
                                                  outInBounds:&inBounds
                                                   outInVideo:&inVideo
                                                    outVideoX:&mappedX
                                                    outVideoY:&mappedY];
    engine->_pointerInsideStreamView = inBounds;
    engine->_pointerInVideoArea = inVideo;
    engine->_pointerOverHud = overHud;
    [engine refreshLocalCursorVisibilityOnMainThread];

    if (overHud || !built || atomic_load_explicit(&engine->_viewOnly, memory_order_acquire)) {
        return;
    }

    if (!engine->_hasPendingAbsMove &&
        engine->_hasLastEmittedAbsMove &&
        mappedX == engine->_lastEmittedAbsVideoX &&
        mappedY == engine->_lastEmittedAbsVideoY &&
        raw.video_width == engine->_lastEmittedAbsVideoW &&
        raw.video_height == engine->_lastEmittedAbsVideoH) {
        return;
    }

    // Coalesce high-polling-rate absolute mouse moves to 8ms (125Hz) to avoid flooding ENet.
    engine->_pendingAbsMoveEvent = raw;
    engine->_hasPendingAbsMove = YES;

    uint64_t nowNs = lp_monotonic_ns();
    uint64_t elapsedNs = (nowNs >= engine->_lastMouseMoveEmitNs)
        ? (nowNs - engine->_lastMouseMoveEmitNs)
        : LP_ABS_MOUSE_COALESCE_INTERVAL_NS;
    if (elapsedNs >= LP_ABS_MOUSE_COALESCE_INTERVAL_NS) {
        [engine flushPendingMouseMoveOnMainThread];
    } else {
        [engine scheduleMouseMoveFlushAfterNs:(LP_ABS_MOUSE_COALESCE_INTERVAL_NS - elapsedNs)];
    }
}

- (void)emitMouseButton:(uint8_t)button pressed:(BOOL)pressed event:(NSEvent *)event {
    LPPlayerEngine *engine = _engine;
    if (engine == nil) {
        return;
    }

    BOOL overHud = [self isWindowPointOverHud:event.locationInWindow];
    if (pressed) {
        if (overHud || atomic_load_explicit(&engine->_viewOnly, memory_order_acquire)) {
            [self updateCursorStateFromWindowPoint:event.locationInWindow];
            return;
        }
        [self.window makeFirstResponder:self];
        if (!engine->_pointerCaptured) {
            LPRawInputEvent posRaw;
            BOOL inBounds = NO;
            BOOL inVideo = NO;
            BOOL built = [self buildAbsoluteMouseEventFromWindowPoint:event.locationInWindow
                                                             outEvent:&posRaw
                                                          outInBounds:&inBounds
                                                           outInVideo:&inVideo
                                                            outVideoX:NULL
                                                            outVideoY:NULL];
            engine->_pointerInsideStreamView = inBounds;
            engine->_pointerInVideoArea = inVideo;
            engine->_pointerOverHud = overHud;
            [engine refreshLocalCursorVisibilityOnMainThread];

            // Intercept mouseDown clicks on letterbox/pillarbox black bars.
            if (!built || !inVideo) {
                return;
            }
            // Immediately flush latest cursor coordinates before sending button press.
            [engine flushAbsoluteMousePositionImmediateOnMainThread:&posRaw];
        } else {
            [engine flushPendingMouseMoveOnMainThread];
        }
        [engine recordMouseButton:button pressed:YES];
        LPRawInputEvent raw;
        memset(&raw, 0, sizeof(raw));
        raw.kind = LP_INPUT_MOUSE_BUTTON;
        raw.button = button;
        raw.pressed = true;
        [engine emitInputEvent:&raw];
    } else {
        // Only forward button release if this button was pressed on the remote canvas.
        if (![engine isMouseButtonPressed:button]) {
            return;
        }
        [engine recordMouseButton:button pressed:NO];
        if (!engine->_pointerCaptured) {
            LPRawInputEvent posRaw;
            if (!overHud &&
                [self buildAbsoluteMouseEventFromWindowPoint:event.locationInWindow
                                                    outEvent:&posRaw
                                                 outInBounds:NULL
                                                  outInVideo:NULL
                                                   outVideoX:NULL
                                                   outVideoY:NULL]) {
                // Immediately flush latest cursor coordinates before sending button release.
                [engine flushAbsoluteMousePositionImmediateOnMainThread:&posRaw];
            } else {
                [engine flushPendingMouseMoveOnMainThread];
            }
        } else {
            [engine flushPendingMouseMoveOnMainThread];
        }
        LPRawInputEvent raw;
        memset(&raw, 0, sizeof(raw));
        raw.kind = LP_INPUT_MOUSE_BUTTON;
        raw.button = button;
        raw.pressed = false;
        [engine emitSyntheticKeyUpEvent:&raw];
    }
}

- (void)mouseMoved:(NSEvent *)event {
    [self emitMousePositionFromEvent:event];
}

- (void)mouseDragged:(NSEvent *)event {
    [self emitMousePositionFromEvent:event];
}

- (void)rightMouseDragged:(NSEvent *)event {
    [self emitMousePositionFromEvent:event];
}

- (void)otherMouseDragged:(NSEvent *)event {
    [self emitMousePositionFromEvent:event];
}

- (void)mouseDown:(NSEvent *)event {
    [self emitMouseButton:LP_MOUSE_BUTTON_LEFT pressed:YES event:event];
}

- (void)mouseUp:(NSEvent *)event {
    [self emitMouseButton:LP_MOUSE_BUTTON_LEFT pressed:NO event:event];
}

- (void)rightMouseDown:(NSEvent *)event {
    [self emitMouseButton:LP_MOUSE_BUTTON_RIGHT pressed:YES event:event];
}

- (void)rightMouseUp:(NSEvent *)event {
    [self emitMouseButton:LP_MOUSE_BUTTON_RIGHT pressed:NO event:event];
}

- (void)otherMouseDown:(NSEvent *)event {
    uint8_t btn = LP_MOUSE_BUTTON_MIDDLE;
    if (event.buttonNumber == 3) {
        btn = LP_MOUSE_BUTTON_X1;
    } else if (event.buttonNumber == 4) {
        btn = LP_MOUSE_BUTTON_X2;
    }
    [self emitMouseButton:btn pressed:YES event:event];
}

- (void)otherMouseUp:(NSEvent *)event {
    uint8_t btn = LP_MOUSE_BUTTON_MIDDLE;
    if (event.buttonNumber == 3) {
        btn = LP_MOUSE_BUTTON_X1;
    } else if (event.buttonNumber == 4) {
        btn = LP_MOUSE_BUTTON_X2;
    }
    [self emitMouseButton:btn pressed:NO event:event];
}

- (void)scrollWheel:(NSEvent *)event {
    LPPlayerEngine *engine = _engine;
    if (engine == nil || atomic_load_explicit(&engine->_viewOnly, memory_order_acquire)) {
        return;
    }
    if (!engine->_pointerCaptured && [self isWindowPointOverHud:event.locationInWindow]) {
        return;
    }

    [engine flushPendingMouseMoveOnMainThread];

    int16_t vertical = 0;
    int16_t horizontal = 0;
    if (event.hasPreciseScrollingDeltas) {
        if (event.phase == NSEventPhaseBegan) {
            engine->_scrollAccumX = 0.0;
            engine->_scrollAccumY = 0.0;
        }
        engine->_scrollAccumY += event.scrollingDeltaY * 4.0;
        // Negate horizontal delta to align macOS scrollingDeltaX with Windows WM_MOUSEHWHEEL.
        engine->_scrollAccumX += -event.scrollingDeltaX * 4.0;
        vertical = lp_clamp_i16(trunc(engine->_scrollAccumY));
        horizontal = lp_clamp_i16(trunc(engine->_scrollAccumX));
        engine->_scrollAccumY -= (double)vertical;
        engine->_scrollAccumX -= (double)horizontal;
        if (event.phase == NSEventPhaseEnded || event.phase == NSEventPhaseCancelled) {
            engine->_scrollAccumX = 0.0;
            engine->_scrollAccumY = 0.0;
        }
    } else {
        engine->_scrollAccumX = 0.0;
        engine->_scrollAccumY = 0.0;
        // Clamp non-precise notched wheel deltas to [-1.0, 1.0] * 120 to prevent macOS acceleration runaway.
        double clampedY = fmax(-1.0, fmin(1.0, event.scrollingDeltaY));
        double clampedX = fmax(-1.0, fmin(1.0, -event.scrollingDeltaX));
        vertical = lp_clamp_i16(clampedY * 120.0);
        horizontal = lp_clamp_i16(clampedX * 120.0);
    }

    if (vertical == 0 && horizontal == 0) {
        return;
    }

    LPRawInputEvent raw;
    memset(&raw, 0, sizeof(raw));
    raw.kind = LP_INPUT_SCROLL;
    raw.dy = vertical;
    raw.dx = horizontal;
    [engine emitInputEvent:&raw];
}

- (BOOL)performKeyEquivalent:(NSEvent *)event {
    LPPlayerEngine *engine = _engine;
    if (engine == nil) {
        return [super performKeyEquivalent:event];
    }

    NSEventModifierFlags mods = event.modifierFlags & NSEventModifierFlagDeviceIndependentFlagsMask;
    const NSEventModifierFlags escapeChord =
        NSEventModifierFlagCommand | NSEventModifierFlagControl | NSEventModifierFlagOption;
    if ((mods & escapeChord) == escapeChord) {
        [engine discardPendingCommandKeyOnMainThread];
        [engine releaseAllPressedKeysOnMainThread];
        [engine releasePointerCapture];
        [engine->_hudView setExpandedUI:YES animated:YES];
        engine->_escapeChordActive = YES;
        return YES;
    }

    if (self.window.firstResponder != self ||
        atomic_load_explicit(&engine->_viewOnly, memory_order_acquire)) {
        return [super performKeyEquivalent:event];
    }

    if ((mods & NSEventModifierFlagCommand) != 0) {
        // Bug 2: In non-captured mode, let local macOS system shortcuts (Cmd+Tab, Cmd+Space,
        // Cmd+Q, Cmd+H, Cmd+M) stay local and discard deferred Command key.
        if (!engine->_pointerCaptured && lp_is_local_macos_command_shortcut(event.keyCode, mods)) {
            [engine discardPendingCommandKeyOnMainThread];
            return [super performKeyEquivalent:event];
        }

        // Bug 4: Suppress macOS key auto-repeat so remote OS doesn't double-repeat.
        if (event.isARepeat) {
            return YES;
        }

        // Bug 1: macOS never sends keyUp: for Command key equivalents; flush any previous
        // tracked Cmd-combo key before pressing the next one.
        [engine releaseCmdComboKeysOnMainThreadWithModifiers:event.modifierFlags];

        // Flush deferred Command DOWN before the combo key DOWN so Win+Key chords work.
        [engine flushPendingCommandKeyOnMainThread];
        [engine recordCmdComboKeyCode:event.keyCode];

        LPRawInputEvent raw;
        memset(&raw, 0, sizeof(raw));
        raw.kind = LP_INPUT_KEY;
        raw.mac_keycode = event.keyCode;
        raw.mac_modifiers = (uint64_t)event.modifierFlags;
        raw.pressed = true;
        [engine emitInputEvent:&raw];
        return YES;
    }

    [self keyDown:event];
    return YES;
}

- (void)keyDown:(NSEvent *)event {
    LPPlayerEngine *engine = _engine;
    if (engine == nil) {
        return;
    }

    // Bug 4: Suppress macOS auto-repeat keyDown: events; remote host handles key repeat.
    if (event.isARepeat) {
        return;
    }

    // Track Esc hold (~800ms) to cleanly release pointer capture, exit fullscreen, or reveal HUD.
    if (event.keyCode == LP_KVK_ESCAPE) {
        [engine->_escHoldTimer invalidate];
        __weak LPPlayerEngine *weakEngine = engine;
        engine->_escHoldTimer = [NSTimer scheduledTimerWithTimeInterval:0.8
                                                                repeats:NO
                                                                  block:^(NSTimer *timer) {
            LPPlayerEngine *strong = weakEngine;
            if (strong == nil) {
                return;
            }
            [strong releaseAllPressedKeysOnMainThread];
            if (strong->_pointerCaptured) {
                [strong releasePointerCapture];
            } else if (strong->_window != nil &&
                       (strong->_window.styleMask & NSWindowStyleMaskFullScreen) != 0) {
                [strong toggleFullscreen];
            }
            [strong->_hudView setExpandedUI:YES animated:YES];
        }];
    }

    if (atomic_load_explicit(&engine->_viewOnly, memory_order_acquire)) {
        return;
    }

    // Bug 1 safety net: if Command is held on a keyDown: that bypassed performKeyEquivalent:
    // (e.g. Cmd+Arrow), flush deferred Command DOWN and track for synthetic KEY_UP on Cmd release.
    if ((event.modifierFlags & NSEventModifierFlagCommand) != 0) {
        [engine releaseCmdComboKeysOnMainThreadWithModifiers:event.modifierFlags];
        [engine flushPendingCommandKeyOnMainThread];
        [engine recordCmdComboKeyCode:event.keyCode];
    } else {
        [engine releaseCmdComboKeysOnMainThreadWithModifiers:event.modifierFlags];
        [engine recordPressedKeyCode:event.keyCode pressed:YES];
    }

    LPRawInputEvent raw;
    memset(&raw, 0, sizeof(raw));
    raw.kind = LP_INPUT_KEY;
    raw.mac_keycode = event.keyCode;
    raw.mac_modifiers = (uint64_t)event.modifierFlags;
    raw.pressed = true;
    [engine emitInputEvent:&raw];
}

- (void)keyUp:(NSEvent *)event {
    LPPlayerEngine *engine = _engine;
    if (engine == nil) {
        return;
    }

    if (event.keyCode == LP_KVK_ESCAPE) {
        [engine->_escHoldTimer invalidate];
        engine->_escHoldTimer = nil;
    }

    BOOL wasPressed = [engine isKeyCodePressed:event.keyCode];
    [engine clearCmdComboKeyCode:event.keyCode];
    [engine recordPressedKeyCode:event.keyCode pressed:NO];

    if (atomic_load_explicit(&engine->_viewOnly, memory_order_acquire)) {
        if (wasPressed) {
            LPRawInputEvent raw;
            memset(&raw, 0, sizeof(raw));
            raw.kind = LP_INPUT_KEY;
            raw.mac_keycode = event.keyCode;
            raw.mac_modifiers = (uint64_t)event.modifierFlags;
            raw.pressed = false;
            [engine emitSyntheticKeyUpEvent:&raw];
        }
        return;
    }

    LPRawInputEvent raw;
    memset(&raw, 0, sizeof(raw));
    raw.kind = LP_INPUT_KEY;
    raw.mac_keycode = event.keyCode;
    raw.mac_modifiers = (uint64_t)event.modifierFlags;
    raw.pressed = false;
    [engine emitInputEvent:&raw];
}

- (void)flagsChanged:(NSEvent *)event {
    LPPlayerEngine *engine = _engine;
    if (engine == nil) {
        return;
    }

    NSUInteger prevFlags = engine->_lastModifierFlags;
    NSUInteger flags = event.modifierFlags;
    const NSEventModifierFlags escapeChord =
        NSEventModifierFlagCommand | NSEventModifierFlagControl | NSEventModifierFlagOption;
    BOOL chordNow = ((flags & escapeChord) == escapeChord);
    BOOL chordBefore = ((prevFlags & escapeChord) == escapeChord);

    // Bug 3: Cmd+Ctrl+Opt escape chord releases held modifiers/keys, toggles pointer capture,
    // and returns immediately so the escape chord itself never leaks to the remote host.
    if (chordNow && !chordBefore) {
        [engine discardPendingCommandKeyOnMainThread];
        [engine releaseAllPressedKeysOnMainThread];
        if (engine->_pointerCaptured) {
            [engine releasePointerCapture];
            [engine->_hudView setExpandedUI:YES animated:YES];
        } else if (!atomic_load_explicit(&engine->_viewOnly, memory_order_acquire)) {
            [engine togglePointerCapture];
        }
        engine->_escapeChordActive = YES;
        engine->_lastModifierFlags = flags;
        return;
    }

    if (engine->_escapeChordActive) {
        BOOL isEscapeModKey = (
            event.keyCode == LP_KVK_COMMAND ||
            event.keyCode == LP_KVK_RIGHT_COMMAND ||
            event.keyCode == LP_KVK_CONTROL ||
            event.keyCode == LP_KVK_RIGHT_CONTROL ||
            event.keyCode == LP_KVK_OPTION ||
            event.keyCode == LP_KVK_RIGHT_OPTION
        );
        engine->_lastModifierFlags = flags;
        if ((flags & escapeChord) == 0) {
            engine->_escapeChordActive = NO;
        }
        if (isEscapeModKey) {
            return;
        }
    }

    // Bug 5: macOS sends a single flagsChanged: per CapsLock toggle (never keyUp:).
    // Emit a full pressed=true + pressed=false pulse so remote CapsLock toggles cleanly.
    if (event.keyCode == LP_KVK_CAPS_LOCK) {
        engine->_lastModifierFlags = flags;
        if (atomic_load_explicit(&engine->_viewOnly, memory_order_acquire)) {
            return;
        }
        LPRawInputEvent pulse;
        memset(&pulse, 0, sizeof(pulse));
        pulse.kind = LP_INPUT_KEY;
        pulse.mac_keycode = LP_KVK_CAPS_LOCK;
        pulse.mac_modifiers = (uint64_t)flags;
        pulse.pressed = true;
        [engine emitInputEvent:&pulse];
        pulse.pressed = false;
        [engine emitInputEvent:&pulse];
        return;
    }

    BOOL cmdWasDown = ((prevFlags & NSEventModifierFlagCommand) != 0);
    BOOL cmdIsDown = ((flags & NSEventModifierFlagCommand) != 0);
    if (cmdWasDown && !cmdIsDown) {
        // Synthesize keyUp for any non-modifier keys pressed while Command was held
        // before releasing the Command modifier itself (handles both Left/Right Command).
        [engine releaseCmdComboKeysOnMainThreadWithModifiers:flags];
    }

    BOOL pressed = NO;
    switch (event.keyCode) {
        case LP_KVK_SHIFT:
            pressed = ((flags & LP_NX_DEVICELSHIFTKEYMASK) != 0) ||
                      ((flags & NSEventModifierFlagShift) != 0 && (prevFlags & NSEventModifierFlagShift) == 0);
            break;
        case LP_KVK_RIGHT_SHIFT:
            pressed = ((flags & LP_NX_DEVICERSHIFTKEYMASK) != 0);
            break;
        case LP_KVK_CONTROL:
            pressed = ((flags & LP_NX_DEVICELCTLKEYMASK) != 0) ||
                      ((flags & NSEventModifierFlagControl) != 0 && (prevFlags & NSEventModifierFlagControl) == 0);
            break;
        case LP_KVK_RIGHT_CONTROL:
            pressed = ((flags & LP_NX_DEVICERCTLKEYMASK) != 0);
            break;
        case LP_KVK_OPTION:
            pressed = ((flags & LP_NX_DEVICELALTKEYMASK) != 0) ||
                      ((flags & NSEventModifierFlagOption) != 0 && (prevFlags & NSEventModifierFlagOption) == 0);
            break;
        case LP_KVK_RIGHT_OPTION:
            pressed = ((flags & LP_NX_DEVICERALTKEYMASK) != 0);
            break;
        case LP_KVK_COMMAND:
            pressed = ((flags & LP_NX_DEVICELCMDKEYMASK) != 0) ||
                      ((flags & NSEventModifierFlagCommand) != 0 && (prevFlags & NSEventModifierFlagCommand) == 0);
            break;
        case LP_KVK_RIGHT_COMMAND:
            pressed = ((flags & LP_NX_DEVICERCMDKEYMASK) != 0);
            break;
        default:
            engine->_lastModifierFlags = flags;
            return;
    }

    engine->_lastModifierFlags = flags;

    if (atomic_load_explicit(&engine->_viewOnly, memory_order_acquire)) {
        if (!pressed) {
            BOOL wasTracked = [engine isKeyCodePressed:event.keyCode];
            [engine recordPressedKeyCode:event.keyCode pressed:NO];
            if (wasTracked) {
                LPRawInputEvent raw;
                memset(&raw, 0, sizeof(raw));
                raw.kind = LP_INPUT_KEY;
                raw.mac_keycode = event.keyCode;
                raw.mac_modifiers = (uint64_t)flags;
                raw.pressed = false;
                [engine emitSyntheticKeyUpEvent:&raw];
            }
        }
        return;
    }

    BOOL isCommandKey = (event.keyCode == LP_KVK_COMMAND || event.keyCode == LP_KVK_RIGHT_COMMAND);
    if (isCommandKey) {
        if (pressed) {
            // Bug 2: When pointer capture is off, defer isolated Command -> VK_LWIN DOWN
            // until a non-system combo key arrives so Cmd+Tab/Cmd+Space never open Windows Start Menu.
            if (!engine->_pointerCaptured) {
                engine->_pendingCommandKey = YES;
                engine->_pendingCommandKeyCode = event.keyCode;
                engine->_pendingCommandModifiers = (uint64_t)flags;
                return;
            }
        } else {
            if (engine->_pendingCommandKey && engine->_pendingCommandKeyCode == event.keyCode) {
                engine->_pendingCommandKey = NO;
                return;
            }
        }
    }

    [engine recordPressedKeyCode:event.keyCode pressed:pressed];

    LPRawInputEvent raw;
    memset(&raw, 0, sizeof(raw));
    raw.kind = LP_INPUT_KEY;
    raw.mac_keycode = event.keyCode;
    raw.mac_modifiers = (uint64_t)flags;
    raw.pressed = pressed ? true : false;
    [engine emitInputEvent:&raw];
}

@end

// ============================================================================
// LPPlayerEngine Implementation
// ============================================================================

@implementation LPPlayerEngine

- (instancetype)initWithConfig:(const LPPlayerCreateConfig *)config
                ownershipTaken:(BOOL *)outOwnershipTaken
                         error:(NSString **)outError {
    self = [super init];
    if (self) {
        // Store callback ownership immediately before any fallible step so ARC -dealloc
        // reliably releases _userData exactly once if initialization fails mid-way.
        _userData = config->user_data;
        _onInput = config->on_input;
        _onControl = config->on_control;
        _onFileDrop = config->on_file_drop;
        _onDestroy = config->on_destroy;
        if (outOwnershipTaken != NULL) {
            *outOwnershipTaken = YES;
        }

        _videoLock = OS_UNFAIR_LOCK_INIT;
        _renderLock = OS_UNFAIR_LOCK_INIT;
        _audioLifecycleLock = OS_UNFAIR_LOCK_INIT;
        _audioLock = OS_UNFAIR_LOCK_INIT;

        atomic_init(&_closed, false);
        atomic_init(&_viewOnly, config->view_only);
        atomic_init(&_audioEnabled, true);
        atomic_init(&_windowClosedNotified, false);
        atomic_init(&_firstFramePresentedNotified, false);
        atomic_init(&_windowScheduled, false);
        atomic_init(&_renderedFrameCount, 0);
        atomic_init(&_audioDeviceListenerRegistered, false);
        atomic_init(&_audioQueueNeedsRebuild, false);
        atomic_init(&_vtNeedsIdr, false);
        atomic_init(&_vtConsecutiveFailures, 0);
        memset(_pressedKeysBitmap, 0, sizeof(_pressedKeysBitmap));
        memset(_cmdComboPressedKeysBitmap, 0, sizeof(_cmdComboPressedKeysBitmap));
        memset(&_pendingAbsMoveEvent, 0, sizeof(_pendingAbsMoveEvent));
        _pressedMouseButtonsMask = 0;
        _localCursorHidden = NO;
        _pointerInsideStreamView = NO;
        _pointerInVideoArea = NO;
        _pointerOverHud = NO;
        _vtCallbackCtx = NULL;

        dispatch_queue_attr_t renderAttr = dispatch_queue_attr_make_with_qos_class(
            DISPATCH_QUEUE_SERIAL,
            QOS_CLASS_USER_INTERACTIVE,
            0
        );
        _renderQueue = dispatch_queue_create("com.linkpulse.player.metal.render", renderAttr);

        _videoWidth = config->width > 0 ? config->width : 1920;
        _videoHeight = config->height > 0 ? config->height : 1080;
        _initialFps = config->fps > 0 ? config->fps : 60;
        _cachedCodec = config->codec;
        _virtualDisplay = config->virtual_display ? YES : NO;

        _deviceName = config->device_name ? [NSString stringWithUTF8String:config->device_name] : @"远程桌面";
        _sessionId = config->session_id ? [NSString stringWithUTF8String:config->session_id] : @"";

        // 1. Initialize Metal device, command queue, inline NV12 shader pipeline & texture cache.
        _mtlDevice = MTLCreateSystemDefaultDevice();
        if (_mtlDevice == nil) {
            if (outError) {
                *outError = @"No Metal-capable GPU device found on this Mac";
            }
            return nil;
        }
        _mtlCommandQueue = [_mtlDevice newCommandQueue];
        if (_mtlCommandQueue == nil) {
            if (outError) {
                *outError = @"Failed to create Metal command queue";
            }
            return nil;
        }

        NSError *shaderErr = nil;
        _mtlPipeline = lp_build_metal_pipeline(_mtlDevice, &shaderErr);
        if (_mtlPipeline == nil) {
            if (outError) {
                *outError = [NSString stringWithFormat:@"Failed to compile Metal NV12 shader pipeline: %@",
                             shaderErr.localizedDescription ?: @"unknown"];
            }
            return nil;
        }

        NSDictionary *textureAttrs = @{
            (__bridge NSString *)kCVMetalTextureUsage: @(MTLTextureUsageShaderRead),
        };
        CVReturn cvStatus = CVMetalTextureCacheCreate(
            kCFAllocatorDefault,
            NULL,
            _mtlDevice,
            (__bridge CFDictionaryRef)textureAttrs,
            &_textureCache
        );
        if (cvStatus != kCVReturnSuccess || _textureCache == NULL) {
            if (outError) {
                *outError = [NSString stringWithFormat:@"CVMetalTextureCacheCreate failed (%d)", cvStatus];
            }
            return nil;
        }

        // 2. Initialize AudioToolbox Opus converter (AudioQueue lazily allocated on first audio packet
        //    so non-audio sessions keep minimal OS resource footprint) and subscribe to CoreAudio
        //    default output device hot-swap notifications (headphones / AirPods / speakers).
        AudioStreamBasicDescription opusDesc = lp_opus_input_asbd();
        AudioStreamBasicDescription pcmDesc = lp_pcm_output_asbd();
        OSStatus audioStatus = AudioConverterNew(&opusDesc, &pcmDesc, &_audioConverter);
        if (audioStatus != noErr) {
            // Non-fatal warning: video still functions even if audio subsystem is unavailable.
            _audioConverter = NULL;
        }

        OSStatus listenerStatus = AudioObjectAddPropertyListener(
            kAudioObjectSystemObject,
            &kLPDefaultOutputDeviceAddr,
            lp_coreaudio_default_output_changed,
            (__bridge void *)self
        );
        if (listenerStatus == noErr) {
            atomic_store_explicit(&_audioDeviceListenerRegistered, true, memory_order_release);
        }

        // 3. Schedule AppKit NSWindow + CAMetalLayer + HUD creation safely on the main thread.
        atomic_store_explicit(&_windowScheduled, true, memory_order_release);
        lp_run_on_main(^{
            [self createWindowOnMainThread];
        });
    }
    return self;
}

- (void)createWindowOnMainThread {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return;
    }

    // Ensure NSApplication exists (never calls [NSApp run], leaving Tauri runloop untouched).
    [NSApplication sharedApplication];

    NSRect frame = NSMakeRect(0.0, 0.0, 1280.0, 800.0);
    NSWindowStyleMask style = NSWindowStyleMaskTitled
                            | NSWindowStyleMaskClosable
                            | NSWindowStyleMaskMiniaturizable
                            | NSWindowStyleMaskResizable;

    NSWindow *window = [[NSWindow alloc] initWithContentRect:frame
                                                   styleMask:style
                                                     backing:NSBackingStoreBuffered
                                                       defer:NO];
    window.releasedWhenClosed = NO;
    window.title = [NSString stringWithFormat:@"瞬连 LinkPulse — %@", _deviceName];
    window.minSize = NSMakeSize(640.0, 400.0);
    window.collectionBehavior = NSWindowCollectionBehaviorFullScreenPrimary;
    window.appearance = [NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    window.backgroundColor = [NSColor colorWithSRGBRed:0x1C / 255.0
                                                 green:0x1C / 255.0
                                                  blue:0x1E / 255.0
                                                 alpha:1.0];
    window.acceptsMouseMovedEvents = YES;
    window.delegate = self;
    [window center];

    // Host LPMetalStreamView (layer-hosting CAMetalLayer) and LPHudOverlayView (NSVisualEffectView)
    // as siblings inside a plain container view so HUD vibrancy compositing never interferes with
    // the CAMetalLayer backing surface.
    NSView *containerView = [[NSView alloc] initWithFrame:window.contentView.bounds];
    containerView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    containerView.wantsLayer = YES;

    LPMetalStreamView *streamView = [[LPMetalStreamView alloc] initWithFrame:containerView.bounds
                                                                      device:_mtlDevice
                                                                      engine:self];
    [containerView addSubview:streamView];

    LPHudOverlayView *hudView = [[LPHudOverlayView alloc]
        initWithEngine:self
              viewOnly:atomic_load_explicit(&_viewOnly, memory_order_acquire) ? YES : NO
                 width:_videoWidth
                height:_videoHeight
                   fps:_initialFps];
    [containerView addSubview:hudView];
    window.contentView = containerView;

    [NSLayoutConstraint activateConstraints:@[
        [hudView.topAnchor constraintEqualToAnchor:containerView.topAnchor constant:12.0],
        [hudView.centerXAnchor constraintEqualToAnchor:containerView.centerXAnchor],
    ]];

    _window = window;
    _streamView = streamView;
    _hudView = hudView;

    [streamView syncDrawableSize];

    // Attach CAMetalDisplayLink on macOS 14+ to lock ProMotion refresh rate to stream FPS
    // with 1-frame target latency; falls back to serial _renderQueue on macOS < 14 or if unticked.
    if (@available(macOS 14.0, *)) {
        CAMetalLayer *metalLayer = streamView.metalLayer;
        if (metalLayer != nil) {
            CAMetalDisplayLink *displayLink = [[CAMetalDisplayLink alloc] initWithMetalLayer:metalLayer];
            if (displayLink != nil) {
                LPMetalDisplayLinkProxy *proxy = [[LPMetalDisplayLinkProxy alloc] init];
                proxy.engine = self;
                float targetFps = (float)(_initialFps > 0 ? _initialFps : 60);
                if (targetFps < 15.0f) {
                    targetFps = 60.0f;
                }
                displayLink.preferredFrameRateRange = CAFrameRateRangeMake(targetFps, targetFps, targetFps);
                displayLink.preferredFrameLatency = 1.0f;
                displayLink.delegate = proxy;
                displayLink.paused = NO;
                metalLayer.displaySyncEnabled = YES;
                [displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];

                uint64_t attachedNs = lp_monotonic_ns();
                os_unfair_lock_lock(&_renderLock);
                _displayLinkProxy = proxy;
                _metalDisplayLink = displayLink;
                _hasDisplayLink = YES;
                _displayLinkAttachedNs = attachedNs;
                _lastDisplayLinkTickNs = 0;
                if (_hasPendingFrame || _needsRedraw) {
                    [self scheduleRenderLocked];
                }
                os_unfair_lock_unlock(&_renderLock);
            }
        }
    }

    fprintf(
        stderr,
        "[linkpulse-player-macos] Window ready: layer=%s drawable=%.0fx%.0f scale=%.1f displayLink=%d\n",
        NSStringFromClass(streamView.layer.class).UTF8String ?: "nil",
        streamView.metalLayer.drawableSize.width,
        streamView.metalLayer.drawableSize.height,
        streamView.metalLayer.contentsScale,
        _hasDisplayLink ? 1 : 0
    );
    [window makeKeyAndOrderFront:nil];
    [window makeFirstResponder:streamView];
}

- (void)emitInputEvent:(const LPRawInputEvent *)event {
    if (atomic_load_explicit(&_closed, memory_order_acquire) ||
        atomic_load_explicit(&_viewOnly, memory_order_acquire)) {
        return;
    }
    if (_onInput != NULL && event != NULL) {
        _onInput(_userData, event);
    }
}

- (void)emitSyntheticKeyUpEvent:(const LPRawInputEvent *)event {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return;
    }
    if (_onInput != NULL && event != NULL) {
        _onInput(_userData, event);
    }
}

- (void)recordPressedKeyCode:(uint16_t)keyCode pressed:(BOOL)pressed {
    if (keyCode >= 256) {
        return;
    }
    uint64_t mask = 1ULL << (keyCode & 63U);
    if (pressed) {
        _pressedKeysBitmap[keyCode >> 6] |= mask;
    } else {
        _pressedKeysBitmap[keyCode >> 6] &= ~mask;
    }
}

- (BOOL)isKeyCodePressed:(uint16_t)keyCode {
    if (keyCode >= 256) {
        return NO;
    }
    uint64_t mask = 1ULL << (keyCode & 63U);
    return (_pressedKeysBitmap[keyCode >> 6] & mask) != 0;
}

- (void)recordCmdComboKeyCode:(uint16_t)keyCode {
    if (keyCode >= 256) {
        return;
    }
    uint64_t mask = 1ULL << (keyCode & 63U);
    _cmdComboPressedKeysBitmap[keyCode >> 6] |= mask;
    _pressedKeysBitmap[keyCode >> 6] |= mask;
}

- (void)clearCmdComboKeyCode:(uint16_t)keyCode {
    if (keyCode >= 256) {
        return;
    }
    uint64_t mask = 1ULL << (keyCode & 63U);
    _cmdComboPressedKeysBitmap[keyCode >> 6] &= ~mask;
}

- (void)releaseCmdComboKeysOnMainThreadWithModifiers:(NSUInteger)modifiers {
    for (uint16_t word = 0; word < 4; word++) {
        uint64_t bits = _cmdComboPressedKeysBitmap[word];
        if (bits == 0) {
            continue;
        }
        _cmdComboPressedKeysBitmap[word] = 0;
        _pressedKeysBitmap[word] &= ~bits;
        while (bits != 0) {
            unsigned int bit = (unsigned int)__builtin_ctzll((unsigned long long)bits);
            bits &= (bits - 1ULL);
            LPRawInputEvent raw;
            memset(&raw, 0, sizeof(raw));
            raw.kind = LP_INPUT_KEY;
            raw.mac_keycode = (uint16_t)(word * 64U + bit);
            raw.mac_modifiers = (uint64_t)modifiers;
            raw.pressed = false;
            [self emitSyntheticKeyUpEvent:&raw];
        }
    }
}

- (void)flushPendingCommandKeyOnMainThread {
    if (!_pendingCommandKey) {
        return;
    }
    uint16_t keyCode = _pendingCommandKeyCode;
    uint64_t mods = _pendingCommandModifiers;
    _pendingCommandKey = NO;
    [self recordPressedKeyCode:keyCode pressed:YES];

    LPRawInputEvent raw;
    memset(&raw, 0, sizeof(raw));
    raw.kind = LP_INPUT_KEY;
    raw.mac_keycode = keyCode;
    raw.mac_modifiers = mods;
    raw.pressed = true;
    [self emitInputEvent:&raw];
}

- (void)discardPendingCommandKeyOnMainThread {
    _pendingCommandKey = NO;
}

- (void)recordMouseButton:(uint8_t)button pressed:(BOOL)pressed {
    if (button == 0 || button > 7) {
        return;
    }
    uint8_t mask = (uint8_t)(1U << button);
    if (pressed) {
        _pressedMouseButtonsMask |= mask;
    } else {
        _pressedMouseButtonsMask &= (uint8_t)(~mask);
    }
}

- (BOOL)isMouseButtonPressed:(uint8_t)button {
    if (button == 0 || button > 7) {
        return NO;
    }
    return (_pressedMouseButtonsMask & (uint8_t)(1U << button)) != 0;
}

- (void)releaseAllPressedMouseButtonsOnMainThread {
    uint8_t mask = _pressedMouseButtonsMask;
    _pressedMouseButtonsMask = 0;
    for (uint8_t btn = 1; btn <= 5; btn++) {
        if ((mask & (uint8_t)(1U << btn)) != 0) {
            LPRawInputEvent raw;
            memset(&raw, 0, sizeof(raw));
            raw.kind = LP_INPUT_MOUSE_BUTTON;
            raw.button = btn;
            raw.pressed = false;
            [self emitSyntheticKeyUpEvent:&raw];
        }
    }
}

- (void)releaseAllPressedKeysOnMainThread {
    _pendingCommandKey = NO;
    _escapeChordActive = NO;
    memset(_cmdComboPressedKeysBitmap, 0, sizeof(_cmdComboPressedKeysBitmap));
    for (uint16_t word = 0; word < 4; word++) {
        uint64_t bits = _pressedKeysBitmap[word];
        _pressedKeysBitmap[word] = 0;
        while (bits != 0) {
            unsigned int bit = (unsigned int)__builtin_ctzll((unsigned long long)bits);
            bits &= (bits - 1ULL);
            LPRawInputEvent raw;
            memset(&raw, 0, sizeof(raw));
            raw.kind = LP_INPUT_KEY;
            raw.mac_keycode = (uint16_t)(word * 64U + bit);
            raw.mac_modifiers = 0;
            raw.pressed = false;
            [self emitSyntheticKeyUpEvent:&raw];
        }
    }
    _lastModifierFlags = 0;
    [self releaseAllPressedMouseButtonsOnMainThread];
}

- (void)setLocalCursorHiddenOnMainThread:(BOOL)hidden {
    if (hidden == _localCursorHidden) {
        return;
    }
    if (hidden) {
        [NSCursor hide];
        _localCursorHidden = YES;
    } else {
        _localCursorHidden = NO;
        [NSCursor unhide];
    }
}

- (void)refreshLocalCursorVisibilityOnMainThread {
    BOOL shouldHide = NO;
    if (!atomic_load_explicit(&_closed, memory_order_acquire) &&
        _window != nil &&
        _window.isKeyWindow &&
        !atomic_load_explicit(&_viewOnly, memory_order_acquire)) {
        if (_pointerCaptured) {
            shouldHide = YES;
        } else if (_pointerInsideStreamView && _pointerInVideoArea && !_pointerOverHud) {
            shouldHide = YES;
        }
    }
    [self setLocalCursorHiddenOnMainThread:shouldHide];
}

- (void)updatePointerOverHudOnMainThread:(BOOL)overHud {
    _pointerOverHud = overHud;
    [self refreshLocalCursorVisibilityOnMainThread];
}

- (void)refreshCursorFromCurrentWindowMouseLocationOnMainThread {
    if (_window == nil || _streamView == nil) {
        [self setLocalCursorHiddenOnMainThread:NO];
        return;
    }
    NSPoint winPt = [_window mouseLocationOutsideOfEventStream];
    [_streamView updateCursorStateFromWindowPoint:winPt];
}

- (void)resetPointerAccumulatorsOnMainThread {
    [_mouseMoveFlushTimer invalidate];
    _mouseMoveFlushTimer = nil;
    _hasPendingAbsMove = NO;
    _hasLastEmittedAbsMove = NO;
    _relAccumX = 0.0;
    _relAccumY = 0.0;
    _scrollAccumX = 0.0;
    _scrollAccumY = 0.0;
}

- (void)scheduleMouseMoveFlushAfterNs:(uint64_t)delayNs {
    if (_mouseMoveFlushTimer != nil) {
        return;
    }
    NSTimeInterval delaySec = fmax(0.0005, (double)delayNs / 1e9);
    __weak LPPlayerEngine *weakSelf = self;
    NSTimer *timer = [NSTimer timerWithTimeInterval:delaySec
                                            repeats:NO
                                              block:^(__unused NSTimer *t) {
        LPPlayerEngine *strong = weakSelf;
        if (strong == nil) {
            return;
        }
        strong->_mouseMoveFlushTimer = nil;
        [strong flushPendingMouseMoveOnMainThread];
    }];
    _mouseMoveFlushTimer = timer;
    [[NSRunLoop mainRunLoop] addTimer:timer forMode:NSRunLoopCommonModes];
}

- (void)flushAbsoluteMousePositionImmediateOnMainThread:(const LPRawInputEvent *)event {
    [_mouseMoveFlushTimer invalidate];
    _mouseMoveFlushTimer = nil;
    _hasPendingAbsMove = NO;
    if (event == NULL ||
        atomic_load_explicit(&_closed, memory_order_acquire) ||
        atomic_load_explicit(&_viewOnly, memory_order_acquire)) {
        return;
    }
    int32_t mappedX = 0;
    int32_t mappedY = 0;
    (void)lp_point_inside_video(
        event->view_x,
        event->view_y,
        event->view_width,
        event->view_height,
        event->video_width,
        event->video_height,
        &mappedX,
        &mappedY
    );
    _hasLastEmittedAbsMove = YES;
    _lastEmittedAbsVideoX = mappedX;
    _lastEmittedAbsVideoY = mappedY;
    _lastEmittedAbsVideoW = event->video_width;
    _lastEmittedAbsVideoH = event->video_height;
    _lastMouseMoveEmitNs = lp_monotonic_ns();
    [self emitInputEvent:event];
}

- (void)flushPendingMouseMoveOnMainThread {
    [_mouseMoveFlushTimer invalidate];
    _mouseMoveFlushTimer = nil;

    if (atomic_load_explicit(&_closed, memory_order_acquire) ||
        atomic_load_explicit(&_viewOnly, memory_order_acquire)) {
        _hasPendingAbsMove = NO;
        _relAccumX = 0.0;
        _relAccumY = 0.0;
        return;
    }

    if (_pointerCaptured) {
        int16_t dx = lp_clamp_i16(trunc(_relAccumX));
        int16_t dy = lp_clamp_i16(trunc(_relAccumY));
        if (dx == 0 && dy == 0) {
            return;
        }
        _relAccumX -= (double)dx;
        _relAccumY -= (double)dy;
        _lastMouseMoveEmitNs = lp_monotonic_ns();

        LPRawInputEvent raw;
        memset(&raw, 0, sizeof(raw));
        raw.kind = LP_INPUT_MOUSE_RELATIVE;
        raw.dx = dx;
        raw.dy = dy;
        [self emitInputEvent:&raw];
        return;
    }

    if (_hasPendingAbsMove) {
        LPRawInputEvent raw = _pendingAbsMoveEvent;
        [self flushAbsoluteMousePositionImmediateOnMainThread:&raw];
    }
}

- (uint64_t)renderedFrameCount {
    return (uint64_t)atomic_load_explicit(&_renderedFrameCount, memory_order_acquire);
}

- (void)emitControlEvent:(LPControlEventKind)kind boolValue:(BOOL)value {
    if (kind == LP_CONTROL_WINDOW_CLOSED) {
        bool already = atomic_exchange_explicit(&_windowClosedNotified, true, memory_order_acq_rel);
        if (already) {
            return;
        }
    } else if (kind == LP_CONTROL_FIRST_FRAME_PRESENTED) {
        if (atomic_load_explicit(&_closed, memory_order_acquire)) {
            return;
        }
        bool already = atomic_exchange_explicit(&_firstFramePresentedNotified, true, memory_order_acq_rel);
        if (already) {
            return;
        }
    } else if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return;
    }

    if (_onControl != NULL) {
        _onControl(_userData, (uint32_t)kind, value ? true : false);
    }
}

- (BOOL)canAcceptFileDrop {
    return (!atomic_load_explicit(&_closed, memory_order_acquire) && _onFileDrop != NULL) ? YES : NO;
}

- (void)emitFileDropPaths:(NSArray<NSString *> *)paths {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return;
    }
    LPFileDropCallback cb = _onFileDrop;
    void *ud = _userData;
    if (cb == NULL || paths.count == 0) {
        return;
    }

    size_t maxCount = (size_t)paths.count;
    char **ownedPaths = (char **)calloc(maxCount, sizeof(char *));
    if (ownedPaths == NULL) {
        return;
    }

    size_t validCount = 0;
    for (NSString *path in paths) {
        if (![path isKindOfClass:[NSString class]] || path.length == 0) {
            continue;
        }
        const char *utf8 = path.UTF8String;
        if (utf8 == NULL || utf8[0] == '\0') {
            continue;
        }
        char *copy = strdup(utf8);
        if (copy == NULL) {
            for (size_t j = 0; j < validCount; j++) {
                free(ownedPaths[j]);
            }
            free(ownedPaths);
            return;
        }
        ownedPaths[validCount++] = copy;
    }

    if (validCount > 0 && !atomic_load_explicit(&_closed, memory_order_acquire)) {
        // Synchronous C callback: Rust copies all UTF-8 strings into owned Vec<PathBuf>
        // before returning, so ownedPaths can be freed deterministically right after.
        cb(ud, (const char *const *)ownedPaths, validCount);
    }

    for (size_t i = 0; i < validCount; i++) {
        free(ownedPaths[i]);
    }
    free(ownedPaths);
}

- (void)setPointerCaptured:(BOOL)captured {
    if (captured == _pointerCaptured) {
        return;
    }
    [self resetPointerAccumulatorsOnMainThread];
    if (captured) {
        if (atomic_load_explicit(&_viewOnly, memory_order_acquire) || _window == nil || !_window.isKeyWindow) {
            return;
        }
        NSRect winFrame = _window.frame;
        NSScreen *primaryScreen = NSScreen.screens.firstObject;
        CGFloat screenHeight = primaryScreen ? primaryScreen.frame.size.height : 1080.0;
        CGPoint center = CGPointMake(
            NSMidX(winFrame),
            screenHeight - NSMidY(winFrame)
        );
        CGWarpMouseCursorPosition(center);
        CGAssociateMouseAndMouseCursorPosition(false);
        _pointerCaptured = YES;
        _pointerOverHud = NO;
        [_hudView setPointerCapturedUI:YES];
        [self refreshLocalCursorVisibilityOnMainThread];
    } else {
        _pointerCaptured = NO;
        CGAssociateMouseAndMouseCursorPosition(true);
        [_hudView setPointerCapturedUI:NO];
        // Immediately show local cursor when escaping relative pointer capture until the user
        // actively moves back into the remote video canvas.
        _pointerInVideoArea = NO;
        [self setLocalCursorHiddenOnMainThread:NO];
    }
}

- (void)togglePointerCapture {
    [self setPointerCaptured:!_pointerCaptured];
}

- (void)releasePointerCapture {
    [self setPointerCaptured:NO];
}

- (void)toggleFullscreen {
    if (_window != nil) {
        [_window toggleFullScreen:nil];
    }
}

- (void)handleHudCycleQuality {
    [self emitControlEvent:LP_CONTROL_CYCLE_QUALITY boolValue:NO];
}

- (void)handleHudToggleVirtualDisplay:(BOOL)enabled {
    _virtualDisplay = enabled;
    [self emitControlEvent:LP_CONTROL_TOGGLE_VIRTUAL_DISPLAY boolValue:enabled];
}

- (void)handleHudToggleAudio:(BOOL)enabled {
    [self setAudioEnabled:enabled ? true : false];
    [self emitControlEvent:LP_CONTROL_TOGGLE_AUDIO boolValue:enabled];
}

- (void)handleHudToggleViewOnly:(BOOL)viewOnly {
    [self setViewOnly:viewOnly ? true : false];
    [self emitControlEvent:LP_CONTROL_TOGGLE_VIEW_ONLY boolValue:viewOnly];
}

- (void)handleHudToggleMouseLock {
    if (atomic_load_explicit(&_closed, memory_order_acquire) ||
        atomic_load_explicit(&_viewOnly, memory_order_acquire)) {
        return;
    }
    if (_window != nil) {
        if (!_window.isKeyWindow) {
            [_window makeKeyAndOrderFront:nil];
        }
        if (_streamView != nil) {
            [_window makeFirstResponder:_streamView];
        }
    }
    [self togglePointerCapture];
}

- (void)handleHudSendCtrlAltDel {
    if (!atomic_load_explicit(&_viewOnly, memory_order_acquire)) {
        [self emitControlEvent:LP_CONTROL_SEND_CTRL_ALT_DEL boolValue:NO];
    }
}

- (void)handleHudDisconnect {
    [self resetPointerAccumulatorsOnMainThread];
    [self releaseAllPressedKeysOnMainThread];
    [self releasePointerCapture];
    [self setLocalCursorHiddenOnMainThread:NO];
    [self emitControlEvent:LP_CONTROL_DISCONNECT boolValue:NO];
}

// ============================================================================
// NSWindowDelegate
// ============================================================================

- (void)windowDidBecomeKey:(NSNotification *)notification {
    [self refreshCursorFromCurrentWindowMouseLocationOnMainThread];
}

- (void)windowDidResignKey:(NSNotification *)notification {
    [self resetPointerAccumulatorsOnMainThread];
    [self releaseAllPressedKeysOnMainThread];
    [self releasePointerCapture];
    _pointerInsideStreamView = NO;
    _pointerInVideoArea = NO;
    _pointerOverHud = NO;
    [self setLocalCursorHiddenOnMainThread:NO];
    [_escHoldTimer invalidate];
    _escHoldTimer = nil;
}

- (void)windowDidEnterFullScreen:(NSNotification *)notification {
    [_hudView setFullscreenUI:YES];
    [_streamView syncDrawableSize];
}

- (void)windowDidExitFullScreen:(NSNotification *)notification {
    [_hudView setFullscreenUI:NO];
    [_streamView syncDrawableSize];
}

- (void)windowWillClose:(NSNotification *)notification {
    [_streamView unregisterDragAndDetachEngine];
    [_hudView detachEngine];
    [self resetPointerAccumulatorsOnMainThread];
    [self releaseAllPressedKeysOnMainThread];
    [self releasePointerCapture];
    _pointerInsideStreamView = NO;
    _pointerInVideoArea = NO;
    _pointerOverHud = NO;
    [self setLocalCursorHiddenOnMainThread:NO];
    [_escHoldTimer invalidate];
    _escHoldTimer = nil;
    [self emitControlEvent:LP_CONTROL_WINDOW_CLOSED boolValue:NO];
}

// ============================================================================
// Metal Zero-Copy NV12 (8-bit) & P010 (10-bit) Single-Path Serial Renderer
// (CAMetalDisplayLink on macOS 14+ with serial _renderQueue fallback)
// ============================================================================

- (void)scheduleRenderLocked {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return;
    }
    if (_metalLayer == nil || _drawableWidth < 1.0 || _drawableHeight < 1.0) {
        return;
    }
    if (_renderQueueScheduled || _displayLinkRenderInFlight) {
        return;
    }

    if (!_hasDisplayLink) {
        _renderQueueScheduled = YES;
        dispatch_async(_renderQueue, ^{
            [self performSerialRenderWithProvidedDrawable:nil fromDisplayLink:NO];
        });
        return;
    }

    uint64_t nowNs = lp_monotonic_ns();
    uint64_t refNs = _lastDisplayLinkTickNs != 0 ? _lastDisplayLinkTickNs : _displayLinkAttachedNs;
    if (nowNs > refNs && (nowNs - refNs) >= LP_DISPLAY_LINK_FALLBACK_NS) {
        _renderQueueScheduled = YES;
        dispatch_async(_renderQueue, ^{
            [self performSerialRenderWithProvidedDrawable:nil fromDisplayLink:NO];
        });
    } else if (!_fallbackWatchdogArmed) {
        _fallbackWatchdogArmed = YES;
        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, (int64_t)LP_DISPLAY_LINK_FALLBACK_NS),
            _renderQueue,
            ^{
                [self checkDisplayLinkFallbackOnSerialQueue];
            }
        );
    }
}

- (void)checkDisplayLinkFallbackOnSerialQueue {
    BOOL shouldFallback = NO;
    os_unfair_lock_lock(&_renderLock);
    _fallbackWatchdogArmed = NO;
    if (!atomic_load_explicit(&_closed, memory_order_acquire) &&
        (_hasPendingFrame || _needsRedraw) &&
        !_renderQueueScheduled &&
        !_displayLinkRenderInFlight &&
        _metalLayer != nil &&
        _drawableWidth >= 1.0 &&
        _drawableHeight >= 1.0) {
        uint64_t nowNs = lp_monotonic_ns();
        uint64_t refNs = _lastDisplayLinkTickNs != 0 ? _lastDisplayLinkTickNs : _displayLinkAttachedNs;
        if (!_hasDisplayLink || (nowNs > refNs && (nowNs - refNs) >= LP_DISPLAY_LINK_FALLBACK_NS)) {
            _renderQueueScheduled = YES;
            shouldFallback = YES;
        }
    }
    os_unfair_lock_unlock(&_renderLock);

    if (shouldFallback) {
        [self performSerialRenderWithProvidedDrawable:nil fromDisplayLink:NO];
    }
}

- (void)handleMetalDisplayLinkUpdate:(CAMetalDisplayLinkUpdate *)update API_AVAILABLE(macos(14.0)) {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return;
    }
    uint64_t nowNs = lp_monotonic_ns();
    os_unfair_lock_lock(&_renderLock);
    _lastDisplayLinkTickNs = nowNs;
    BOOL shouldDraw = (_hasPendingFrame || _needsRedraw) &&
                      (_pendingPixelBuffer != NULL || _latestPixelBuffer != NULL) &&
                      !_displayLinkRenderInFlight &&
                      !_renderQueueScheduled &&
                      _drawableWidth >= 1.0 &&
                      _drawableHeight >= 1.0;
    if (shouldDraw) {
        _displayLinkRenderInFlight = YES;
    }
    os_unfair_lock_unlock(&_renderLock);

    if (!shouldDraw) {
        return;
    }

    id<CAMetalDrawable> drawable = update.drawable;
    if (drawable == nil) {
        os_unfair_lock_lock(&_renderLock);
        _displayLinkRenderInFlight = NO;
        os_unfair_lock_unlock(&_renderLock);
        return;
    }

    dispatch_async(_renderQueue, ^{
        [self performSerialRenderWithProvidedDrawable:drawable fromDisplayLink:YES];
    });
}

- (void)enqueueDecodedPixelBuffer:(CVPixelBufferRef)pixelBuffer {
    if (pixelBuffer == NULL || atomic_load_explicit(&_closed, memory_order_acquire)) {
        return;
    }
    if (CVPixelBufferGetPlaneCount(pixelBuffer) < 2) {
        return;
    }
    size_t yW = CVPixelBufferGetWidthOfPlane(pixelBuffer, 0);
    size_t yH = CVPixelBufferGetHeightOfPlane(pixelBuffer, 0);
    if (yW == 0 || yH == 0) {
        return;
    }
    CGRect cleanRect = CVImageBufferGetCleanRect(pixelBuffer);
    uint32_t visW = (cleanRect.size.width >= 1.0 && cleanRect.size.width <= (CGFloat)yW + 0.5)
        ? (uint32_t)llround(fmin((double)cleanRect.size.width, (double)yW))
        : (uint32_t)yW;
    uint32_t visH = (cleanRect.size.height >= 1.0 && cleanRect.size.height <= (CGFloat)yH + 0.5)
        ? (uint32_t)llround(fmin((double)cleanRect.size.height, (double)yH))
        : (uint32_t)yH;

    // Latest-wins atomic handoff: VT thread never touches nextDrawable or CVMetalTextureCache.
    os_unfair_lock_lock(&_renderLock);
    if (_pendingPixelBuffer != NULL) {
        CVPixelBufferRelease(_pendingPixelBuffer);
    }
    _pendingPixelBuffer = CVPixelBufferRetain(pixelBuffer);
    _hasPendingFrame = YES;
    if (visW > 0 && visH > 0) {
        _videoWidth = visW;
        _videoHeight = visH;
    }
    [self scheduleRenderLocked];
    os_unfair_lock_unlock(&_renderLock);
}

- (void)updateDrawableSize:(CGSize)drawableSize forMetalLayer:(CAMetalLayer *)layer {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return;
    }
    // Main thread ONLY updates geometry and pokes the single render scheduler; never calls nextDrawable.
    os_unfair_lock_lock(&_renderLock);
    _metalLayer = layer;
    _drawableWidth = drawableSize.width;
    _drawableHeight = drawableSize.height;
    if (_pendingPixelBuffer != NULL || _latestPixelBuffer != NULL) {
        _needsRedraw = YES;
        [self scheduleRenderLocked];
    }
    os_unfair_lock_unlock(&_renderLock);
}

- (void)performSerialRenderWithProvidedDrawable:(id<CAMetalDrawable>)providedDrawable
                                fromDisplayLink:(BOOL)fromDisplayLink {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        os_unfair_lock_lock(&_renderLock);
        if (fromDisplayLink) {
            _displayLinkRenderInFlight = NO;
        } else {
            _renderQueueScheduled = NO;
        }
        os_unfair_lock_unlock(&_renderLock);
        return;
    }

    CVPixelBufferRef frameToRender = NULL;
    CAMetalLayer *layer = nil;
    CVMetalTextureCacheRef texCache = NULL;
    CGFloat drawW = 0.0;
    CGFloat drawH = 0.0;

    os_unfair_lock_lock(&_renderLock);
    if (_hasPendingFrame && _pendingPixelBuffer != NULL) {
        if (_latestPixelBuffer != NULL) {
            CVPixelBufferRelease(_latestPixelBuffer);
        }
        _latestPixelBuffer = _pendingPixelBuffer;
        _pendingPixelBuffer = NULL;
        _hasPendingFrame = NO;
        _needsRedraw = NO;
        frameToRender = CVPixelBufferRetain(_latestPixelBuffer);
    } else if (_needsRedraw && _latestPixelBuffer != NULL) {
        _needsRedraw = NO;
        frameToRender = CVPixelBufferRetain(_latestPixelBuffer);
    }
    layer = _metalLayer;
    texCache = _textureCache;
    if (texCache != NULL) {
        CFRetain(texCache);
    }
    drawW = _drawableWidth;
    drawH = _drawableHeight;
    os_unfair_lock_unlock(&_renderLock);

    if (frameToRender != NULL &&
        layer != nil &&
        texCache != NULL &&
        drawW >= 1.0 &&
        drawH >= 1.0 &&
        !atomic_load_explicit(&_closed, memory_order_acquire)) {
        [self encodeAndPresentPixelBuffer:frameToRender
                                 drawable:providedDrawable
                                    layer:layer
                                 texCache:texCache
                            drawableWidth:drawW
                           drawableHeight:drawH];
    }

    if (texCache != NULL) {
        CFRelease(texCache);
    }
    if (frameToRender != NULL) {
        CVPixelBufferRelease(frameToRender);
    }

    os_unfair_lock_lock(&_renderLock);
    if (fromDisplayLink) {
        _displayLinkRenderInFlight = NO;
    } else {
        _renderQueueScheduled = NO;
    }
    if (!atomic_load_explicit(&_closed, memory_order_acquire) &&
        (_hasPendingFrame || _needsRedraw)) {
        [self scheduleRenderLocked];
    }
    os_unfair_lock_unlock(&_renderLock);
}

- (void)encodeAndPresentPixelBuffer:(CVPixelBufferRef)pixelBuffer
                           drawable:(id<CAMetalDrawable>)providedDrawable
                              layer:(CAMetalLayer *)layer
                           texCache:(CVMetalTextureCacheRef)texCache
                      drawableWidth:(CGFloat)drawW
                     drawableHeight:(CGFloat)drawH {
    size_t planeCount = CVPixelBufferGetPlaneCount(pixelBuffer);
    if (planeCount < 2) {
        return;
    }

    size_t yWidth = CVPixelBufferGetWidthOfPlane(pixelBuffer, 0);
    size_t yHeight = CVPixelBufferGetHeightOfPlane(pixelBuffer, 0);
    size_t uvWidth = CVPixelBufferGetWidthOfPlane(pixelBuffer, 1);
    size_t uvHeight = CVPixelBufferGetHeightOfPlane(pixelBuffer, 1);
    if (yWidth == 0 || yHeight == 0 || uvWidth == 0 || uvHeight == 0) {
        return;
    }

    // Detect YCbCr matrix (BT.709 / BT.601 / BT.2020), bit depth (8-bit NV12 vs 10-bit P010),
    // and dynamic range (video/limited vs full) from both pixel format and CVBuffer attachments.
    int32_t colorMatrix = 0; // BT.709 default
    CFTypeRef matrixRef = CVBufferCopyAttachment(pixelBuffer, kCVImageBufferYCbCrMatrixKey, NULL);
    if (matrixRef != NULL) {
        if (CFEqual(matrixRef, kCVImageBufferYCbCrMatrix_ITU_R_601_4)) {
            colorMatrix = 1;
        } else if (CFEqual(matrixRef, kCVImageBufferYCbCrMatrix_ITU_R_2020)) {
            colorMatrix = 2;
        }
        CFRelease(matrixRef);
    }

    OSType pixFmt = CVPixelBufferGetPixelFormatType(pixelBuffer);
    bool is10Bit = (pixFmt == kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange ||
                    pixFmt == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange);
    int32_t fullRange = (
        pixFmt == kCVPixelFormatType_420YpCbCr8BiPlanarFullRange ||
        pixFmt == kCVPixelFormatType_420YpCbCr10BiPlanarFullRange ||
        pixFmt == kCVPixelFormatType_Lossless_420YpCbCr8BiPlanarFullRange ||
        pixFmt == kCVPixelFormatType_Lossy_420YpCbCr8BiPlanarFullRange
    ) ? 1 : 0;
    CFTypeRef fullRangeRef = CVBufferCopyAttachment(
        pixelBuffer,
        kCMFormatDescriptionExtension_FullRangeVideo,
        NULL
    );
    if (fullRangeRef != NULL) {
        if (CFGetTypeID(fullRangeRef) == CFBooleanGetTypeID()) {
            fullRange = CFBooleanGetValue((CFBooleanRef)fullRangeRef) ? 1 : 0;
        } else if (CFGetTypeID(fullRangeRef) == CFNumberGetTypeID()) {
            int val = 0;
            if (CFNumberGetValue((CFNumberRef)fullRangeRef, kCFNumberIntType, &val)) {
                fullRange = val != 0 ? 1 : 0;
            }
        }
        CFRelease(fullRangeRef);
    }

    MTLPixelFormat yFormat = is10Bit ? MTLPixelFormatR16Unorm : MTLPixelFormatR8Unorm;
    MTLPixelFormat uvFormat = is10Bit ? MTLPixelFormatRG16Unorm : MTLPixelFormatRG8Unorm;

    @autoreleasepool {
        id<CAMetalDrawable> drawable = providedDrawable != nil ? providedDrawable : [layer nextDrawable];
        if (drawable == nil || atomic_load_explicit(&_closed, memory_order_acquire)) {
            static atomic_uint_fast32_t s_noDrawableLogs = 0;
            uint32_t c = atomic_fetch_add_explicit(&s_noDrawableLogs, 1, memory_order_relaxed);
            if (c < 5 || (c % 120) == 0) {
                fprintf(stderr, "[linkpulse-player-macos] CAMetalLayer nextDrawable returned nil (count=%u)\n", c + 1);
            }
            return;
        }

        CVMetalTextureRef cvTexY = NULL;
        CVMetalTextureRef cvTexUV = NULL;
        CVReturn rY = CVMetalTextureCacheCreateTextureFromImage(
            kCFAllocatorDefault,
            texCache,
            pixelBuffer,
            NULL,
            yFormat,
            yWidth,
            yHeight,
            0,
            &cvTexY
        );
        CVReturn rUV = CVMetalTextureCacheCreateTextureFromImage(
            kCFAllocatorDefault,
            texCache,
            pixelBuffer,
            NULL,
            uvFormat,
            uvWidth,
            uvHeight,
            1,
            &cvTexUV
        );

        if (rY != kCVReturnSuccess || rUV != kCVReturnSuccess || cvTexY == NULL || cvTexUV == NULL) {
            static atomic_uint_fast32_t s_texErrLogs = 0;
            uint32_t c = atomic_fetch_add_explicit(&s_texErrLogs, 1, memory_order_relaxed);
            if (c < 5) {
                fprintf(
                    stderr,
                    "[linkpulse-player-macos] CVMetalTextureCacheCreateTextureFromImage failed: rY=%d rUV=%d pixFmt=0x%08x\n",
                    (int)rY,
                    (int)rUV,
                    (unsigned int)pixFmt
                );
            }
            if (cvTexY != NULL) CFRelease(cvTexY);
            if (cvTexUV != NULL) CFRelease(cvTexUV);
            return;
        }

        id<MTLTexture> texY = CVMetalTextureGetTexture(cvTexY);
        id<MTLTexture> texUV = CVMetalTextureGetTexture(cvTexUV);
        if (texY == nil || texUV == nil || drawable.texture == nil) {
            CFRelease(cvTexY);
            CFRelease(cvTexUV);
            return;
        }

        // Compute clean-aperture UV bounds + half-texel Y/CbCr UV clamping to prevent
        // 1088px macroblock padding bleed (green bottom/right border).
        CGRect cleanRect = CVImageBufferGetCleanRect(pixelBuffer);
        double yW = (double)yWidth;
        double yH = (double)yHeight;
        double uvW = (double)uvWidth;
        double uvH = (double)uvHeight;
        double cx = 0.0;
        double cy = 0.0;
        double cw = yW;
        double ch = yH;
        if (cleanRect.size.width >= 1.0 &&
            cleanRect.size.height >= 1.0 &&
            cleanRect.origin.x >= 0.0 &&
            cleanRect.origin.y >= 0.0 &&
            (cleanRect.origin.x + cleanRect.size.width) <= yW + 0.5 &&
            (cleanRect.origin.y + cleanRect.size.height) <= yH + 0.5) {
            cx = fmax(0.0, fmin((double)cleanRect.origin.x, yW - 1.0));
            cy = fmax(0.0, fmin((double)cleanRect.origin.y, yH - 1.0));
            cw = fmax(1.0, fmin((double)cleanRect.size.width, yW - cx));
            ch = fmax(1.0, fmin((double)cleanRect.size.height, yH - cy));
        }

        double texDrawW = (double)drawable.texture.width;
        double texDrawH = (double)drawable.texture.height;
        if (texDrawW < 1.0 || texDrawH < 1.0) {
            texDrawW = drawW;
            texDrawH = drawH;
        }
        double viewAspect = texDrawW / texDrawH;
        double videoAspect = cw / ch;
        LPMetalUniforms uniforms;
        memset(&uniforms, 0, sizeof(uniforms));
        if (viewAspect > videoAspect) {
            uniforms.scaleX = (float)(videoAspect / viewAspect);
            uniforms.scaleY = 1.0f;
        } else {
            uniforms.scaleX = 1.0f;
            uniforms.scaleY = (float)(viewAspect / videoAspect);
        }

        uniforms.uvOriginX = (float)(cx / yW);
        uniforms.uvOriginY = (float)(cy / yH);
        uniforms.uvSizeX = (float)(cw / yW);
        uniforms.uvSizeY = (float)(ch / yH);

        double yMinX = (cx + 0.5) / yW;
        double yMinY = (cy + 0.5) / yH;
        double yMaxX = (cx + cw - 0.5) / yW;
        double yMaxY = (cy + ch - 0.5) / yH;
        if (yMinX > yMaxX) { double mid = (cx + cw * 0.5) / yW; yMinX = yMaxX = mid; }
        if (yMinY > yMaxY) { double mid = (cy + ch * 0.5) / yH; yMinY = yMaxY = mid; }
        uniforms.yUvMinX = (float)yMinX;
        uniforms.yUvMinY = (float)yMinY;
        uniforms.yUvMaxX = (float)yMaxX;
        uniforms.yUvMaxY = (float)yMaxY;

        double uvMinX = (cx / yW) + (0.5 / uvW);
        double uvMinY = (cy / yH) + (0.5 / uvH);
        double uvMaxX = ((cx + cw) / yW) - (0.5 / uvW);
        double uvMaxY = ((cy + ch) / yH) - (0.5 / uvH);
        if (uvMinX > uvMaxX) { double mid = (cx + cw * 0.5) / yW; uvMinX = uvMaxX = mid; }
        if (uvMinY > uvMaxY) { double mid = (cy + ch * 0.5) / yH; uvMinY = uvMaxY = mid; }
        uniforms.uvUvMinX = (float)uvMinX;
        uniforms.uvUvMinY = (float)uvMinY;
        uniforms.uvUvMaxX = (float)uvMaxX;
        uniforms.uvUvMaxY = (float)uvMaxY;

        uniforms.colorMatrix = colorMatrix;
        uniforms.fullRange = fullRange;
        uniforms.is10Bit = is10Bit ? 1 : 0;

        MTLRenderPassDescriptor *pass = [MTLRenderPassDescriptor renderPassDescriptor];
        pass.colorAttachments[0].texture = drawable.texture;
        pass.colorAttachments[0].loadAction = MTLLoadActionClear;
        pass.colorAttachments[0].storeAction = MTLStoreActionStore;
        pass.colorAttachments[0].clearColor = MTLClearColorMake(
            0x1C / 255.0,
            0x1C / 255.0,
            0x1E / 255.0,
            1.0
        );

        // Guard cmdBuf == nil and encoder == nil before retaining pixelBuffer so error paths
        // never leak cvTexY, cvTexUV, or retainedBuffer (P0-12).
        id<MTLCommandBuffer> cmdBuf = [_mtlCommandQueue commandBuffer];
        if (cmdBuf == nil) {
            CFRelease(cvTexY);
            CFRelease(cvTexUV);
            return;
        }
        id<MTLRenderCommandEncoder> encoder = [cmdBuf renderCommandEncoderWithDescriptor:pass];
        if (encoder == nil) {
            CFRelease(cvTexY);
            CFRelease(cvTexUV);
            return;
        }

        // Keep CVPixelBuffer and CVMetalTexture references alive until GPU finishes sampling.
        CVPixelBufferRef retainedBuffer = CVPixelBufferRetain(pixelBuffer);
        [encoder setRenderPipelineState:_mtlPipeline];
        [encoder setVertexBytes:&uniforms length:sizeof(uniforms) atIndex:0];
        [encoder setFragmentBytes:&uniforms length:sizeof(uniforms) atIndex:0];
        [encoder setFragmentTexture:texY atIndex:0];
        [encoder setFragmentTexture:texUV atIndex:1];
        [encoder drawPrimitives:MTLPrimitiveTypeTriangleStrip vertexStart:0 vertexCount:4];
        [encoder endEncoding];

        BOOL shouldNotifyFirstFrame = !atomic_load_explicit(&_firstFramePresentedNotified, memory_order_acquire);
        BOOL useCompletedHandlerFallback = NO;
        if (shouldNotifyFirstFrame) {
            if (@available(macOS 10.15.4, *)) {
                if ([drawable respondsToSelector:@selector(addPresentedHandler:)]) {
                    __weak LPPlayerEngine *weakSelf = self;
                    [drawable addPresentedHandler:^(id<MTLDrawable> presentedDrawable) {
                        if (presentedDrawable == nil) {
                            return;
                        }
                        if (@available(macOS 10.15.4, *)) {
                            if ([presentedDrawable respondsToSelector:@selector(presentedTime)] &&
                                !(presentedDrawable.presentedTime > 0.0)) {
                                return;
                            }
                        }
                        LPPlayerEngine *strong = weakSelf;
                        if (strong != nil &&
                            !atomic_load_explicit(&strong->_closed, memory_order_acquire)) {
                            [strong emitControlEvent:LP_CONTROL_FIRST_FRAME_PRESENTED boolValue:YES];
                        }
                    }];
                } else {
                    useCompletedHandlerFallback = YES;
                }
            } else {
                useCompletedHandlerFallback = YES;
            }
        }

        __weak LPPlayerEngine *weakSelfForFallback = useCompletedHandlerFallback ? self : nil;
        [cmdBuf addCompletedHandler:^(id<MTLCommandBuffer> buffer) {
            CFRelease(cvTexY);
            CFRelease(cvTexUV);
            CVPixelBufferRelease(retainedBuffer);
            if (useCompletedHandlerFallback && buffer.status == MTLCommandBufferStatusCompleted) {
                LPPlayerEngine *strong = weakSelfForFallback;
                if (strong != nil &&
                    !atomic_load_explicit(&strong->_closed, memory_order_acquire)) {
                    [strong emitControlEvent:LP_CONTROL_FIRST_FRAME_PRESENTED boolValue:YES];
                }
            }
        }];

        [cmdBuf presentDrawable:drawable];
        [cmdBuf commit];
        uint64_t rendered = atomic_fetch_add_explicit(&_renderedFrameCount, 1, memory_order_relaxed) + 1;
        if (rendered == 1) {
            fprintf(
                stderr,
                "[linkpulse-player-macos] First Metal frame presented: clean=%.0fx%.0f plane=%zux%zu drawable=%.0fx%.0f pixFmt=0x%08x 10bit=%d fullRange=%d matrix=%d\n",
                cw,
                ch,
                yWidth,
                yHeight,
                drawW,
                drawH,
                (unsigned int)pixFmt,
                is10Bit ? 1 : 0,
                fullRange,
                colorMatrix
            );
        }
        CVMetalTextureCacheFlush(texCache, 0);
    }
}

// ============================================================================
// VideoToolbox Hardware Decoder (H.264 / HEVC 8+10-bit / AV1 -> NV12 / P010 IOSurface)
// ============================================================================

- (OSStatus)recreateVideoToolboxSessionLocked:(CMVideoFormatDescriptionRef)formatDesc {
    VTDecompressionSessionRef oldSession = _vtSession;
    LPVTCallbackContext *oldCtx = _vtCallbackCtx;
    _vtSession = NULL;
    _vtCallbackCtx = NULL;
    // Always drain all asynchronous decode callbacks BEFORE invalidating/releasing the old session
    // and freeing its callback context (P0-11: eliminates async callback UAF).
    lp_teardown_vt_session(oldSession, oldCtx);

    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return kVTInvalidSessionErr;
    }

    if (_formatDesc != formatDesc) {
        CMVideoFormatDescriptionRef oldDesc = _formatDesc;
        _formatDesc = (CMVideoFormatDescriptionRef)CFRetain(formatDesc);
        if (oldDesc != NULL) {
            CFRelease(oldDesc);
        }
    }

    bool is10Bit = lp_format_description_is_10bit(_cachedCodec, formatDesc);
    bool isFullRange = lp_format_description_is_full_range(formatDesc);
    OSType preferredPixFmt;
    if (is10Bit) {
        preferredPixFmt = isFullRange
            ? kCVPixelFormatType_420YpCbCr10BiPlanarFullRange
            : kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange;
    } else {
        preferredPixFmt = isFullRange
            ? kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
            : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
    }

    NSDictionary *decoderSpec = @{
        (__bridge NSString *)kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder: @YES,
    };
    NSDictionary *destAttrs = @{
        (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey: @(preferredPixFmt),
        (__bridge NSString *)kCVPixelBufferMetalCompatibilityKey: @YES,
        (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{},
    };

    LPVTCallbackContext *newCtx = (LPVTCallbackContext *)calloc(1, sizeof(LPVTCallbackContext));
    if (newCtx == NULL) {
        return memFullErr;
    }
    newCtx->lock = OS_UNFAIR_LOCK_INIT;
    newCtx->engine = self;
    atomic_init(&newCtx->invalidated, false);

    VTDecompressionOutputCallbackRecord cbRecord;
    cbRecord.decompressionOutputCallback = lp_vt_decompression_callback;
    cbRecord.decompressionOutputRefCon = (void *)newCtx;

    VTDecompressionSessionRef newSession = NULL;
    OSStatus status = VTDecompressionSessionCreate(
        kCFAllocatorDefault,
        formatDesc,
        (__bridge CFDictionaryRef)decoderSpec,
        (__bridge CFDictionaryRef)destAttrs,
        &cbRecord,
        &newSession
    );
    if ((status != noErr || newSession == NULL) && is10Bit) {
        // Fallback to 8-bit NV12 preserving dynamic range if hardware pipeline rejects P010.
        OSType fallback8Fmt = isFullRange
            ? kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
            : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
        NSDictionary *fallbackAttrs = @{
            (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey: @(fallback8Fmt),
            (__bridge NSString *)kCVPixelBufferMetalCompatibilityKey: @YES,
            (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{},
        };
        status = VTDecompressionSessionCreate(
            kCFAllocatorDefault,
            formatDesc,
            (__bridge CFDictionaryRef)decoderSpec,
            (__bridge CFDictionaryRef)fallbackAttrs,
            &cbRecord,
            &newSession
        );
        if (status == noErr && newSession != NULL) {
            preferredPixFmt = fallback8Fmt;
        }
    }
    if ((status != noErr || newSession == NULL) && isFullRange) {
        // Final fallback to 8-bit video-range NV12 if hardware rejects full-range output format.
        NSDictionary *fallbackLimitedAttrs = @{
            (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
            (__bridge NSString *)kCVPixelBufferMetalCompatibilityKey: @YES,
            (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{},
        };
        status = VTDecompressionSessionCreate(
            kCFAllocatorDefault,
            formatDesc,
            (__bridge CFDictionaryRef)decoderSpec,
            (__bridge CFDictionaryRef)fallbackLimitedAttrs,
            &cbRecord,
            &newSession
        );
        if (status == noErr && newSession != NULL) {
            preferredPixFmt = kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
        }
    }
    if (status != noErr || newSession == NULL) {
        free(newCtx);
        fprintf(
            stderr,
            "[linkpulse-player-macos] VTDecompressionSessionCreate failed: status=%d is10Bit=%d fullRange=%d codec=%u\n",
            (int)status,
            is10Bit ? 1 : 0,
            isFullRange ? 1 : 0,
            _cachedCodec
        );
        return status != noErr ? status : -1;
    }

    VTSessionSetProperty(newSession, kVTDecompressionPropertyKey_RealTime, kCFBooleanTrue);
    VTSessionSetProperty(newSession, kVTDecompressionPropertyKey_MaximizePowerEfficiency, kCFBooleanFalse);
    _vtSession = newSession;
    _vtCallbackCtx = newCtx;

    CMVideoDimensions dims = CMVideoFormatDescriptionGetDimensions(formatDesc);
    fprintf(
        stderr,
        "[linkpulse-player-macos] VTDecompressionSession created: codec=%u dims=%dx%d is10Bit=%d fullRange=%d pixFmt=0x%08x\n",
        _cachedCodec,
        dims.width,
        dims.height,
        is10Bit ? 1 : 0,
        isFullRange ? 1 : 0,
        (unsigned int)preferredPixFmt
    );
    if (dims.width > 0 && dims.height > 0) {
        os_unfair_lock_lock(&_renderLock);
        _videoWidth = (uint32_t)dims.width;
        _videoHeight = (uint32_t)dims.height;
        os_unfair_lock_unlock(&_renderLock);
    }
    return noErr;
}

- (int32_t)submitAv1TemporalUnitIsIdr:(bool)isIdr
                                 data:(const uint8_t *)data
                               length:(size_t)len
                                ptsUs:(uint64_t)ptsUs {
    if (data == NULL || len < 2) {
        return LP_SUBMIT_INVALID_DATA;
    }

    @autoreleasepool {
        LPAv1SequenceInfo seqInfo;
        memset(&seqInfo, 0, sizeof(seqInfo));
        NSData *av1cData = lp_parse_av1_sequence_header(data, len, &seqInfo);

        os_unfair_lock_lock(&_videoLock);

        bool codecChanged = (_cachedCodec != LP_CODEC_AV1);
        if (codecChanged) {
            _cachedCodec = LP_CODEC_AV1;
            _cachedVPS = nil;
            _cachedSPS = nil;
            _cachedPPS = nil;
            _cachedAv1Config = nil;
        }

        bool configChanged = codecChanged;
        if (av1cData != nil &&
            (_cachedAv1Config == nil || ![_cachedAv1Config isEqualToData:av1cData])) {
            _cachedAv1Config = [av1cData copy];
            configChanged = true;
        }

        bool forceRecreate = false;
        if (isIdr) {
            atomic_store_explicit(&_vtNeedsIdr, false, memory_order_release);
            if (atomic_load_explicit(&_vtConsecutiveFailures, memory_order_acquire) >= LP_VT_REBUILD_FAILURE_THRESHOLD) {
                forceRecreate = true;
            }
        }

        if (av1cData != nil && (_vtSession == NULL || configChanged || forceRecreate)) {
            CMVideoFormatDescriptionRef newFormatDesc = NULL;
            OSStatus fmtStatus = lp_create_av1_format_description(
                _cachedAv1Config,
                seqInfo.width,
                seqInfo.height,
                seqInfo.fullRange,
                &newFormatDesc
            );
            if (fmtStatus != noErr || newFormatDesc == NULL) {
                atomic_store_explicit(&_vtNeedsIdr, true, memory_order_release);
                os_unfair_lock_unlock(&_videoLock);
                return LP_SUBMIT_DECODER_ERROR;
            }
            OSStatus vtStatus = [self recreateVideoToolboxSessionLocked:newFormatDesc];
            CFRelease(newFormatDesc);
            if (vtStatus != noErr) {
                atomic_store_explicit(&_vtNeedsIdr, true, memory_order_release);
                os_unfair_lock_unlock(&_videoLock);
                return LP_SUBMIT_DECODER_ERROR;
            }
            atomic_store_explicit(&_vtConsecutiveFailures, 0, memory_order_release);
        } else if ((_vtSession == NULL || forceRecreate) && _formatDesc != NULL && isIdr) {
            OSStatus vtStatus = [self recreateVideoToolboxSessionLocked:_formatDesc];
            if (vtStatus != noErr) {
                atomic_store_explicit(&_vtNeedsIdr, true, memory_order_release);
                os_unfair_lock_unlock(&_videoLock);
                return LP_SUBMIT_DECODER_ERROR;
            }
            atomic_store_explicit(&_vtConsecutiveFailures, 0, memory_order_release);
        }

        if (_vtSession == NULL || _formatDesc == NULL) {
            os_unfair_lock_unlock(&_videoLock);
            return LP_SUBMIT_NEED_IDR;
        }

        // If a prior frame dropped/failed decode, immediately request IDR on non-IDR frames.
        if (!isIdr && atomic_load_explicit(&_vtNeedsIdr, memory_order_acquire)) {
            os_unfair_lock_unlock(&_videoLock);
            return LP_SUBMIT_NEED_IDR;
        }

        CMBlockBufferRef blockBuffer = NULL;
        OSStatus status = CMBlockBufferCreateWithMemoryBlock(
            kCFAllocatorDefault,
            NULL,
            len,
            kCFAllocatorDefault,
            NULL,
            0,
            len,
            kCMBlockBufferAssureMemoryNowFlag,
            &blockBuffer
        );
        if (status != kCMBlockBufferNoErr || blockBuffer == NULL) {
            os_unfair_lock_unlock(&_videoLock);
            return LP_SUBMIT_DECODER_ERROR;
        }

        status = CMBlockBufferReplaceDataBytes(data, blockBuffer, 0, len);
        if (status != kCMBlockBufferNoErr) {
            CFRelease(blockBuffer);
            os_unfair_lock_unlock(&_videoLock);
            return LP_SUBMIT_DECODER_ERROR;
        }

        CMSampleTimingInfo timing;
        timing.duration = kCMTimeInvalid;
        timing.decodeTimeStamp = kCMTimeInvalid;
        timing.presentationTimeStamp = CMTimeMake((int64_t)ptsUs, 1000000);
        size_t sampleSize = len;

        CMSampleBufferRef sampleBuffer = NULL;
        status = CMSampleBufferCreateReady(
            kCFAllocatorDefault,
            blockBuffer,
            _formatDesc,
            1,
            1,
            &timing,
            1,
            &sampleSize,
            &sampleBuffer
        );
        CFRelease(blockBuffer);
        if (status != noErr || sampleBuffer == NULL) {
            os_unfair_lock_unlock(&_videoLock);
            return LP_SUBMIT_DECODER_ERROR;
        }

        CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, true);
        if (attachments != NULL && CFArrayGetCount(attachments) > 0) {
            CFMutableDictionaryRef dict = (CFMutableDictionaryRef)CFArrayGetValueAtIndex(attachments, 0);
            CFDictionarySetValue(dict, kCMSampleAttachmentKey_DisplayImmediately, kCFBooleanTrue);
            CFDictionarySetValue(dict, kCMSampleAttachmentKey_NotSync, isIdr ? kCFBooleanFalse : kCFBooleanTrue);
        }

        VTDecodeFrameFlags decodeFlags =
            kVTDecodeFrame_EnableAsynchronousDecompression | kVTDecodeFrame_1xRealTimePlayback;
        VTDecodeInfoFlags infoFlags = 0;
        status = VTDecompressionSessionDecodeFrame(
            _vtSession,
            sampleBuffer,
            decodeFlags,
            NULL,
            &infoFlags
        );
        CFRelease(sampleBuffer);

        if (status != noErr || (infoFlags & kVTDecodeInfo_FrameDropped) != 0) {
            atomic_store_explicit(&_vtNeedsIdr, true, memory_order_release);
            uint32_t failures = (uint32_t)atomic_fetch_add_explicit(
                &_vtConsecutiveFailures,
                1,
                memory_order_acq_rel
            ) + 1;
            static atomic_uint_fast32_t s_decErrLogs = 0;
            uint32_t c = atomic_fetch_add_explicit(&s_decErrLogs, 1, memory_order_relaxed);
            if (c < 10 || (c % 120) == 0) {
                fprintf(
                    stderr,
                    "[linkpulse-player-macos] VTDecompressionSessionDecodeFrame(AV1) failed: status=%d isIdr=%d infoFlags=0x%x failures=%u (count=%u)\n",
                    (int)status,
                    isIdr ? 1 : 0,
                    (unsigned int)infoFlags,
                    failures,
                    c + 1
                );
            }
            VTDecompressionSessionRef badSession = NULL;
            LPVTCallbackContext *badCtx = NULL;
            if (status == kVTInvalidSessionErr ||
                status == kVTVideoDecoderMalfunctionErr ||
                failures >= LP_VT_REBUILD_FAILURE_THRESHOLD) {
                if (_formatDesc != NULL &&
                    [self recreateVideoToolboxSessionLocked:_formatDesc] == noErr) {
                    atomic_store_explicit(&_vtConsecutiveFailures, 0, memory_order_release);
                } else if (_vtSession != NULL || _vtCallbackCtx != NULL) {
                    badSession = _vtSession;
                    badCtx = _vtCallbackCtx;
                    _vtSession = NULL;
                    _vtCallbackCtx = NULL;
                }
            }
            os_unfair_lock_unlock(&_videoLock);
            if (badSession != NULL || badCtx != NULL) {
                lp_teardown_vt_session(badSession, badCtx);
            }
            return LP_SUBMIT_NEED_IDR;
        }

        os_unfair_lock_unlock(&_videoLock);
        return LP_SUBMIT_OK;
    }
}

- (int32_t)submitVideoAnnexBWithCodec:(uint32_t)codec
                                isIdr:(bool)isIdr
                                 data:(const uint8_t *)data
                               length:(size_t)len
                                ptsUs:(uint64_t)ptsUs {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return LP_SUBMIT_CLOSED;
    }
    if (codec == LP_CODEC_AV1) {
        return [self submitAv1TemporalUnitIsIdr:isIdr data:data length:len ptsUs:ptsUs];
    }
    if (data == NULL || len < 4) {
        return LP_SUBMIT_INVALID_DATA;
    }

    @autoreleasepool {
        LPParsedAnnexB parsed;
        lp_parsed_annex_b_init(&parsed);
        if (!lp_parse_annex_b_buffer(codec, data, len, &parsed)) {
            lp_parsed_annex_b_free(&parsed);
            return LP_SUBMIT_INVALID_DATA;
        }

        os_unfair_lock_lock(&_videoLock);

        bool codecChanged = (_cachedCodec != codec);
        if (codecChanged) {
            _cachedCodec = codec;
            _cachedVPS = nil;
            _cachedSPS = nil;
            _cachedPPS = nil;
            _cachedAv1Config = nil;
        }

        bool paramsChanged = codecChanged;
        if (parsed.vps.count > 0 && !lp_data_array_equals(parsed.vps, _cachedVPS)) {
            _cachedVPS = [parsed.vps copy];
            paramsChanged = true;
        }
        if (parsed.sps.count > 0 && !lp_data_array_equals(parsed.sps, _cachedSPS)) {
            _cachedSPS = [parsed.sps copy];
            paramsChanged = true;
        }
        if (parsed.pps.count > 0 && !lp_data_array_equals(parsed.pps, _cachedPPS)) {
            _cachedPPS = [parsed.pps copy];
            paramsChanged = true;
        }

        bool hasCompleteParams = false;
        if (codec == LP_CODEC_H264) {
            hasCompleteParams = (_cachedSPS.count > 0 && _cachedPPS.count > 0);
        } else if (codec == LP_CODEC_HEVC) {
            hasCompleteParams = (_cachedVPS.count > 0 && _cachedSPS.count > 0 && _cachedPPS.count > 0);
        }

        bool forceRecreate = false;
        if (isIdr) {
            atomic_store_explicit(&_vtNeedsIdr, false, memory_order_release);
            if (atomic_load_explicit(&_vtConsecutiveFailures, memory_order_acquire) >= LP_VT_REBUILD_FAILURE_THRESHOLD) {
                forceRecreate = true;
            }
        }

        if (hasCompleteParams && (_vtSession == NULL || paramsChanged || forceRecreate)) {
            CMVideoFormatDescriptionRef newFormatDesc = NULL;
            OSStatus fmtStatus = lp_create_format_description(
                codec,
                _cachedVPS,
                _cachedSPS,
                _cachedPPS,
                &newFormatDesc
            );
            if (fmtStatus != noErr || newFormatDesc == NULL) {
                fprintf(
                    stderr,
                    "[linkpulse-player-macos] lp_create_format_description failed: status=%d codec=%u vps=%lu sps=%lu pps=%lu\n",
                    (int)fmtStatus,
                    codec,
                    (unsigned long)_cachedVPS.count,
                    (unsigned long)_cachedSPS.count,
                    (unsigned long)_cachedPPS.count
                );
                atomic_store_explicit(&_vtNeedsIdr, true, memory_order_release);
                os_unfair_lock_unlock(&_videoLock);
                lp_parsed_annex_b_free(&parsed);
                return LP_SUBMIT_DECODER_ERROR;
            }
            OSStatus vtStatus = [self recreateVideoToolboxSessionLocked:newFormatDesc];
            CFRelease(newFormatDesc);
            if (vtStatus != noErr) {
                atomic_store_explicit(&_vtNeedsIdr, true, memory_order_release);
                os_unfair_lock_unlock(&_videoLock);
                lp_parsed_annex_b_free(&parsed);
                return LP_SUBMIT_DECODER_ERROR;
            }
            atomic_store_explicit(&_vtConsecutiveFailures, 0, memory_order_release);
        } else if ((_vtSession == NULL || forceRecreate) && _formatDesc != NULL && isIdr) {
            OSStatus vtStatus = [self recreateVideoToolboxSessionLocked:_formatDesc];
            if (vtStatus != noErr) {
                atomic_store_explicit(&_vtNeedsIdr, true, memory_order_release);
                os_unfair_lock_unlock(&_videoLock);
                lp_parsed_annex_b_free(&parsed);
                return LP_SUBMIT_DECODER_ERROR;
            }
            atomic_store_explicit(&_vtConsecutiveFailures, 0, memory_order_release);
        }

        if (parsed.sampleCount == 0 || parsed.samplePayloadBytes == 0) {
            os_unfair_lock_unlock(&_videoLock);
            lp_parsed_annex_b_free(&parsed);
            return LP_SUBMIT_OK;
        }

        if (_vtSession == NULL || _formatDesc == NULL) {
            os_unfair_lock_unlock(&_videoLock);
            lp_parsed_annex_b_free(&parsed);
            return LP_SUBMIT_NEED_IDR;
        }

        // Immediately request IDR when receiving P-frames after a prior VT decode error/drop.
        if (!isIdr && atomic_load_explicit(&_vtNeedsIdr, memory_order_acquire)) {
            os_unfair_lock_unlock(&_videoLock);
            lp_parsed_annex_b_free(&parsed);
            return LP_SUBMIT_NEED_IDR;
        }

        CMBlockBufferRef blockBuffer = NULL;
        OSStatus status = CMBlockBufferCreateWithMemoryBlock(
            kCFAllocatorDefault,
            NULL,
            parsed.samplePayloadBytes,
            kCFAllocatorDefault,
            NULL,
            0,
            parsed.samplePayloadBytes,
            kCMBlockBufferAssureMemoryNowFlag,
            &blockBuffer
        );
        if (status != kCMBlockBufferNoErr || blockBuffer == NULL) {
            os_unfair_lock_unlock(&_videoLock);
            lp_parsed_annex_b_free(&parsed);
            return LP_SUBMIT_DECODER_ERROR;
        }

        char *dstPtr = NULL;
        size_t totalLength = 0;
        status = CMBlockBufferGetDataPointer(blockBuffer, 0, NULL, &totalLength, &dstPtr);
        if (status != kCMBlockBufferNoErr || dstPtr == NULL || totalLength < parsed.samplePayloadBytes) {
            CFRelease(blockBuffer);
            os_unfair_lock_unlock(&_videoLock);
            lp_parsed_annex_b_free(&parsed);
            return LP_SUBMIT_DECODER_ERROR;
        }

        size_t offset = 0;
        for (size_t i = 0; i < parsed.sampleCount; i++) {
            uint32_t naluLen = (uint32_t)parsed.sampleSpans[i].len;
            uint32_t beLen = CFSwapInt32HostToBig(naluLen);
            memcpy(dstPtr + offset, &beLen, 4);
            offset += 4;
            memcpy(dstPtr + offset, parsed.sampleSpans[i].ptr, naluLen);
            offset += naluLen;
        }

        CMSampleTimingInfo timing;
        timing.duration = kCMTimeInvalid;
        timing.decodeTimeStamp = kCMTimeInvalid;
        timing.presentationTimeStamp = CMTimeMake((int64_t)ptsUs, 1000000);
        size_t sampleSize = parsed.samplePayloadBytes;

        CMSampleBufferRef sampleBuffer = NULL;
        status = CMSampleBufferCreateReady(
            kCFAllocatorDefault,
            blockBuffer,
            _formatDesc,
            1,
            1,
            &timing,
            1,
            &sampleSize,
            &sampleBuffer
        );
        CFRelease(blockBuffer);
        lp_parsed_annex_b_free(&parsed);

        if (status != noErr || sampleBuffer == NULL) {
            os_unfair_lock_unlock(&_videoLock);
            return LP_SUBMIT_DECODER_ERROR;
        }

        CFArrayRef attachments = CMSampleBufferGetSampleAttachmentsArray(sampleBuffer, true);
        if (attachments != NULL && CFArrayGetCount(attachments) > 0) {
            CFMutableDictionaryRef dict = (CFMutableDictionaryRef)CFArrayGetValueAtIndex(attachments, 0);
            CFDictionarySetValue(dict, kCMSampleAttachmentKey_DisplayImmediately, kCFBooleanTrue);
            CFDictionarySetValue(dict, kCMSampleAttachmentKey_NotSync, isIdr ? kCFBooleanFalse : kCFBooleanTrue);
        }

        VTDecodeFrameFlags decodeFlags =
            kVTDecodeFrame_EnableAsynchronousDecompression | kVTDecodeFrame_1xRealTimePlayback;
        VTDecodeInfoFlags infoFlags = 0;
        status = VTDecompressionSessionDecodeFrame(
            _vtSession,
            sampleBuffer,
            decodeFlags,
            NULL,
            &infoFlags
        );
        CFRelease(sampleBuffer);

        if (status != noErr || (infoFlags & kVTDecodeInfo_FrameDropped) != 0) {
            atomic_store_explicit(&_vtNeedsIdr, true, memory_order_release);
            uint32_t failures = (uint32_t)atomic_fetch_add_explicit(
                &_vtConsecutiveFailures,
                1,
                memory_order_acq_rel
            ) + 1;
            static atomic_uint_fast32_t s_decErrLogs = 0;
            uint32_t c = atomic_fetch_add_explicit(&s_decErrLogs, 1, memory_order_relaxed);
            if (c < 10 || (c % 120) == 0) {
                fprintf(
                    stderr,
                    "[linkpulse-player-macos] VTDecompressionSessionDecodeFrame failed: status=%d isIdr=%d infoFlags=0x%x failures=%u (count=%u)\n",
                    (int)status,
                    isIdr ? 1 : 0,
                    (unsigned int)infoFlags,
                    failures,
                    c + 1
                );
            }
            VTDecompressionSessionRef badSession = NULL;
            LPVTCallbackContext *badCtx = NULL;
            if (status == kVTInvalidSessionErr ||
                status == kVTVideoDecoderMalfunctionErr ||
                failures >= LP_VT_REBUILD_FAILURE_THRESHOLD) {
                if (_formatDesc != NULL &&
                    [self recreateVideoToolboxSessionLocked:_formatDesc] == noErr) {
                    atomic_store_explicit(&_vtConsecutiveFailures, 0, memory_order_release);
                } else if (_vtSession != NULL || _vtCallbackCtx != NULL) {
                    badSession = _vtSession;
                    badCtx = _vtCallbackCtx;
                    _vtSession = NULL;
                    _vtCallbackCtx = NULL;
                }
            }
            os_unfair_lock_unlock(&_videoLock);
            if (badSession != NULL || badCtx != NULL) {
                lp_teardown_vt_session(badSession, badCtx);
            }
            return LP_SUBMIT_NEED_IDR;
        }

        os_unfair_lock_unlock(&_videoLock);
        return LP_SUBMIT_OK;
    }
}

// ============================================================================
// AudioToolbox Opus Decoder & Low-Latency AudioQueue Playback
// (Strict lock ordering: _audioLifecycleLock -> _audioLock; AudioQueueReset &
//  AudioQueueDispose NEVER run while holding _audioLock.)
// ============================================================================

- (void)teardownAudioQueueUnderLifecycleLock {
    AudioQueueRef oldQueue = NULL;
    os_unfair_lock_lock(&_audioLock);
    oldQueue = _audioQueue;
    _audioQueue = NULL;
    _audioQueueStarted = false;
    _freeAudioBufferCount = 0;
    _inFlightAudioBuffers = 0;
    memset(_allAudioBuffers, 0, sizeof(_allAudioBuffers));
    memset(_freeAudioBuffers, 0, sizeof(_freeAudioBuffers));
    os_unfair_lock_unlock(&_audioLock);

    if (oldQueue != NULL) {
        AudioQueueStop(oldQueue, true);
        AudioQueueDispose(oldQueue, true);
    }
    if (_audioConverter != NULL) {
        AudioConverterReset(_audioConverter);
    }
    _lastAudioSampleL = 0;
    _lastAudioSampleR = 0;
    _consecutiveAudioDrops = 0;
}

- (BOOL)ensureAudioQueueUnderLifecycleLock {
    if (_audioQueue != NULL) {
        return YES;
    }
    AudioStreamBasicDescription pcmDesc = lp_pcm_output_asbd();
    AudioQueueRef newQueue = NULL;
    OSStatus status = AudioQueueNewOutput(
        &pcmDesc,
        lp_audio_queue_output_callback,
        (__bridge void *)self,
        NULL,
        NULL,
        0,
        &newQueue
    );
    if (status != noErr || newQueue == NULL) {
        fprintf(stderr, "[linkpulse-player-macos] AudioQueueNewOutput failed: status=%d\n", (int)status);
        return NO;
    }

    AudioQueueBufferRef allocated[LP_AUDIO_QUEUE_BUFFER_COUNT];
    memset(allocated, 0, sizeof(allocated));
    for (int i = 0; i < LP_AUDIO_QUEUE_BUFFER_COUNT; i++) {
        AudioQueueBufferRef buf = NULL;
        status = AudioQueueAllocateBuffer(newQueue, LP_AUDIO_BUFFER_BYTES, &buf);
        if (status != noErr || buf == NULL) {
            fprintf(stderr, "[linkpulse-player-macos] AudioQueueAllocateBuffer[%d] failed: status=%d\n", i, (int)status);
            AudioQueueDispose(newQueue, true);
            return NO;
        }
        allocated[i] = buf;
    }

    os_unfair_lock_lock(&_audioLock);
    _audioQueue = newQueue;
    _freeAudioBufferCount = 0;
    _inFlightAudioBuffers = 0;
    _audioQueueStarted = false;
    for (int i = 0; i < LP_AUDIO_QUEUE_BUFFER_COUNT; i++) {
        _allAudioBuffers[i] = allocated[i];
        _freeAudioBuffers[_freeAudioBufferCount++] = allocated[i];
    }
    os_unfair_lock_unlock(&_audioLock);

    float vol = atomic_load_explicit(&_audioEnabled, memory_order_acquire) ? 1.0f : 0.0f;
    OSStatus volStatus = AudioQueueSetParameter(newQueue, kAudioQueueParam_Volume, vol);
    fprintf(
        stderr,
        "[linkpulse-player-macos] AudioQueue initialized: buffers=%d vol=%.2f volStatus=%d\n",
        LP_AUDIO_QUEUE_BUFFER_COUNT,
        vol,
        (int)volStatus
    );
    return YES;
}

- (int32_t)enqueueAudioBufferUnderLifecycleLock:(AudioQueueBufferRef)aqBuf
                                    frameCount:(uint32_t)outFrames {
    aqBuf->mAudioDataByteSize = outFrames * LP_AUDIO_PCM_BYTES_PER_FRAME;
    OSStatus enqStatus = AudioQueueEnqueueBuffer(_audioQueue, aqBuf, 0, NULL);
    if (enqStatus == noErr) {
        _consecutiveAudioDrops = 0;
        int inFlightNow = 0;
        bool startedNow = false;
        os_unfair_lock_lock(&_audioLock);
        _inFlightAudioBuffers += 1;
        inFlightNow = _inFlightAudioBuffers;
        startedNow = _audioQueueStarted;
        os_unfair_lock_unlock(&_audioLock);
        if (!startedNow && inFlightNow >= LP_AUDIO_QUEUE_PRIME_BUFFERS) {
            OSStatus primeStatus = AudioQueuePrime(_audioQueue, 0, NULL);
            OSStatus startStatus = AudioQueueStart(_audioQueue, NULL);
            fprintf(
                stderr,
                "[linkpulse-player-macos] AudioQueueStart: primeStatus=%d startStatus=%d inFlight=%d\n",
                (int)primeStatus,
                (int)startStatus,
                inFlightNow
            );
            if (startStatus == noErr) {
                os_unfair_lock_lock(&_audioLock);
                _audioQueueStarted = true;
                os_unfair_lock_unlock(&_audioLock);
            } else {
                // Schedule clean AudioQueue rebuild on next packet instead of letting
                // buffers pile up silently to LP_AUDIO_QUEUE_MAX_INFLIGHT.
                atomic_store_explicit(&_audioQueueNeedsRebuild, true, memory_order_release);
            }
        }
        return LP_SUBMIT_OK;
    }

    fprintf(stderr, "[linkpulse-player-macos] AudioQueueEnqueueBuffer failed: status=%d\n", (int)enqStatus);
    os_unfair_lock_lock(&_audioLock);
    if (_freeAudioBufferCount < LP_AUDIO_QUEUE_BUFFER_COUNT) {
        _freeAudioBuffers[_freeAudioBufferCount++] = aqBuf;
    }
    os_unfair_lock_unlock(&_audioLock);
    return LP_SUBMIT_DECODER_ERROR;
}

- (int32_t)submitOpusPacket:(const uint8_t *)data length:(size_t)len {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return LP_SUBMIT_CLOSED;
    }
    if ((len > 0 && data == NULL) || len > UINT32_MAX) {
        return LP_SUBMIT_INVALID_DATA;
    }
    if (!atomic_load_explicit(&_audioEnabled, memory_order_acquire)) {
        return LP_SUBMIT_OK;
    }

    bool isPlcEmptyPacket = (len == 0);
    uint32_t expectedFrames = 0;
    if (!isPlcEmptyPacket) {
        expectedFrames = lp_opus_samples_per_packet_48k(data, len);
        if (expectedFrames == 0) {
            return LP_SUBMIT_INVALID_DATA;
        }
    }

    os_unfair_lock_lock(&_audioLifecycleLock);
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        os_unfair_lock_unlock(&_audioLifecycleLock);
        return LP_SUBMIT_CLOSED;
    }

    uint64_t nowNs = lp_monotonic_ns();

    // CoreAudio default output device changed (e.g. AirPods / headphones / speakers hot-swap):
    // rebuild AudioQueue onto the new hardware route and engage a ~120ms drop window so stale
    // packets queued during Bluetooth/CoreAudio route negotiation do not pile up as permanent lag.
    if (atomic_exchange_explicit(&_audioQueueNeedsRebuild, false, memory_order_acq_rel)) {
        [self teardownAudioQueueUnderLifecycleLock];
        (void)[self ensureAudioQueueUnderLifecycleLock];
        _audioDropUntilNs = nowNs + LP_AUDIO_DEVICE_DROP_WINDOW_NS;
        os_unfair_lock_unlock(&_audioLifecycleLock);
        return LP_SUBMIT_OK;
    }

    if (_audioDropUntilNs != 0 && nowNs < _audioDropUntilNs) {
        os_unfair_lock_unlock(&_audioLifecycleLock);
        return LP_SUBMIT_OK;
    }
    _audioDropUntilNs = 0;

    if (![self ensureAudioQueueUnderLifecycleLock]) {
        os_unfair_lock_unlock(&_audioLifecycleLock);
        return LP_SUBMIT_DECODER_ERROR;
    }

    // Acquire a buffer only if in-flight count is below the low-latency ceiling (4 buffers = ~20ms).
    // When full, proactively drop stale packets to prevent permanent audio latency drift.
    AudioQueueBufferRef aqBuf = NULL;
    os_unfair_lock_lock(&_audioLock);
    if (_inFlightAudioBuffers < LP_AUDIO_QUEUE_MAX_INFLIGHT && _freeAudioBufferCount > 0) {
        aqBuf = _freeAudioBuffers[--_freeAudioBufferCount];
    }
    os_unfair_lock_unlock(&_audioLock);

    if (aqBuf == NULL) {
        _consecutiveAudioDrops += 1;
        if (_consecutiveAudioDrops >= LP_AUDIO_MAX_CONSECUTIVE_DROPS && _audioQueue != NULL) {
            // CoreAudio route stalled while holding buffers; stop synchronously before resetting
            // so AudioQueuePrime/AudioQueueStart succeed cleanly on the next buffers.
            fprintf(
                stderr,
                "[linkpulse-player-macos] AudioQueue stalled (%u consecutive drops); resetting queue\n",
                _consecutiveAudioDrops
            );
            AudioQueueStop(_audioQueue, true);
            AudioQueueReset(_audioQueue);
            if (_audioConverter != NULL) {
                AudioConverterReset(_audioConverter);
            }
            os_unfair_lock_lock(&_audioLock);
            _audioQueueStarted = false;
            _inFlightAudioBuffers = 0;
            _freeAudioBufferCount = 0;
            for (int i = 0; i < LP_AUDIO_QUEUE_BUFFER_COUNT; i++) {
                if (_allAudioBuffers[i] != NULL) {
                    _freeAudioBuffers[_freeAudioBufferCount++] = _allAudioBuffers[i];
                }
            }
            os_unfair_lock_unlock(&_audioLock);
            _lastAudioSampleL = 0;
            _lastAudioSampleR = 0;
            _consecutiveAudioDrops = 0;
        }
        os_unfair_lock_unlock(&_audioLifecycleLock);
        return LP_SUBMIT_OK;
    }

    // Empty packet (len == 0) is a moonlight-common-c packet-loss concealment (PLC) signal:
    // enqueue a 5ms smooth Hann-window fade-out / silence transition frame to avoid audible clicks.
    if (isPlcEmptyPacket) {
        const uint32_t plcFrames = LP_AUDIO_PLC_FRAMES_5MS;
        int16_t *dst = (int16_t *)aqBuf->mAudioData;
        int16_t startL = _lastAudioSampleL;
        int16_t startR = _lastAudioSampleR;
        if (startL == 0 && startR == 0) {
            memset(dst, 0, plcFrames * LP_AUDIO_PCM_BYTES_PER_FRAME);
        } else {
            for (uint32_t i = 0; i < plcFrames; i++) {
                float t = (float)(i + 1) / (float)plcFrames;
                float gain = 0.5f * (1.0f + cosf((float)M_PI * t));
                dst[i * 2] = (int16_t)lrintf((float)startL * gain);
                dst[i * 2 + 1] = (int16_t)lrintf((float)startR * gain);
            }
            _lastAudioSampleL = 0;
            _lastAudioSampleR = 0;
        }
        int32_t rc = [self enqueueAudioBufferUnderLifecycleLock:aqBuf frameCount:plcFrames];
        os_unfair_lock_unlock(&_audioLifecycleLock);
        return rc;
    }

    if (_audioConverter == NULL) {
        AudioStreamBasicDescription opusDesc = lp_opus_input_asbd();
        AudioStreamBasicDescription pcmDesc = lp_pcm_output_asbd();
        if (AudioConverterNew(&opusDesc, &pcmDesc, &_audioConverter) != noErr) {
            os_unfair_lock_lock(&_audioLock);
            if (_freeAudioBufferCount < LP_AUDIO_QUEUE_BUFFER_COUNT) {
                _freeAudioBuffers[_freeAudioBufferCount++] = aqBuf;
            }
            os_unfair_lock_unlock(&_audioLock);
            os_unfair_lock_unlock(&_audioLifecycleLock);
            return LP_SUBMIT_DECODER_ERROR;
        }
    }

    AudioBufferList outList;
    outList.mNumberBuffers = 1;
    outList.mBuffers[0].mNumberChannels = 2;
    outList.mBuffers[0].mDataByteSize = aqBuf->mAudioDataBytesCapacity;
    outList.mBuffers[0].mData = aqBuf->mAudioData;

    LPOpusInputContext ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.data = data;
    ctx.size = (uint32_t)len;
    ctx.framesInPacket = expectedFrames;
    ctx.consumed = false;

    UInt32 outFrames = expectedFrames;
    OSStatus status = AudioConverterFillComplexBuffer(
        _audioConverter,
        lp_opus_input_data_proc,
        &ctx,
        &outFrames,
        &outList,
        NULL
    );

    if ((status == noErr || status == LP_OPUS_INPUT_DONE) && outFrames > 0) {
        const int16_t *samples = (const int16_t *)aqBuf->mAudioData;
        _lastAudioSampleL = samples[(outFrames - 1) * 2];
        _lastAudioSampleR = samples[(outFrames - 1) * 2 + 1];

        static atomic_uint_fast64_t s_audioDecodedPkts = 0;
        uint64_t decodedIdx = atomic_fetch_add_explicit(&s_audioDecodedPkts, 1, memory_order_relaxed) + 1;
        if (decodedIdx <= 5 || (decodedIdx % 400) == 0) {
            uint32_t sampleCount = outFrames * 2;
            int32_t peak = 0;
            for (uint32_t i = 0; i < sampleCount; i++) {
                int32_t v = samples[i] < 0 ? -(int32_t)samples[i] : (int32_t)samples[i];
                if (v > peak) peak = v;
            }
            int dbgInFlight = 0;
            os_unfair_lock_lock(&_audioLock);
            dbgInFlight = _inFlightAudioBuffers;
            os_unfair_lock_unlock(&_audioLock);
            fprintf(
                stderr,
                "[linkpulse-player-macos] Audio pkt #%llu: inLen=%zu toc=0x%02x expectedFrames=%u outFrames=%u peak=%d inFlight=%d\n",
                (unsigned long long)decodedIdx,
                len,
                data[0],
                expectedFrames,
                (unsigned int)outFrames,
                peak,
                dbgInFlight
            );
        }

        int32_t rc = [self enqueueAudioBufferUnderLifecycleLock:aqBuf frameCount:outFrames];
        os_unfair_lock_unlock(&_audioLifecycleLock);
        return rc;
    }

    static atomic_uint_fast32_t s_audioErrLogs = 0;
    uint32_t errIdx = atomic_fetch_add_explicit(&s_audioErrLogs, 1, memory_order_relaxed);
    if (errIdx < 10 || (errIdx % 200) == 0) {
        fprintf(
            stderr,
            "[linkpulse-player-macos] AudioConverterFillComplexBuffer failed: status=%d inLen=%zu toc=0x%02x expectedFrames=%u outFrames=%u (count=%u)\n",
            (int)status,
            len,
            data[0],
            expectedFrames,
            (unsigned int)outFrames,
            errIdx + 1
        );
    }

    os_unfair_lock_lock(&_audioLock);
    if (_freeAudioBufferCount < LP_AUDIO_QUEUE_BUFFER_COUNT) {
        _freeAudioBuffers[_freeAudioBufferCount++] = aqBuf;
    }
    os_unfair_lock_unlock(&_audioLock);
    os_unfair_lock_unlock(&_audioLifecycleLock);
    return LP_SUBMIT_DECODER_ERROR;
}

// ============================================================================
// Telemetry & Runtime State Setters
// ============================================================================

- (void)updateTelemetryRtt:(uint32_t)rttMs
                       fps:(uint32_t)fps
                     width:(uint32_t)width
                    height:(uint32_t)height {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return;
    }
    lp_run_on_main(^{
        if (atomic_load_explicit(&self->_closed, memory_order_acquire)) {
            return;
        }
        [self->_hudView updateTelemetryRtt:rttMs fps:fps width:width height:height];
    });
}

- (void)setViewOnly:(bool)viewOnly {
    atomic_store_explicit(&_viewOnly, viewOnly, memory_order_release);
    lp_run_on_main(^{
        if (viewOnly) {
            [self resetPointerAccumulatorsOnMainThread];
            [self releaseAllPressedKeysOnMainThread];
            [self releasePointerCapture];
            [self setLocalCursorHiddenOnMainThread:NO];
        } else {
            [self refreshCursorFromCurrentWindowMouseLocationOnMainThread];
        }
        [self->_hudView setViewOnlyUI:(viewOnly ? YES : NO)];
    });
}

- (void)setAudioEnabled:(bool)enabled {
    bool wasEnabled = atomic_exchange_explicit(&_audioEnabled, enabled, memory_order_acq_rel);

    os_unfair_lock_lock(&_audioLifecycleLock);
    if (_audioQueue != NULL) {
        if (enabled && !wasEnabled) {
            // Stop synchronously BEFORE resetting so the AudioQueue is guaranteed stopped
            // (AudioQueueReset alone leaves the queue running and makes AudioQueuePrime fail).
            AudioQueueSetParameter(_audioQueue, kAudioQueueParam_Volume, 0.0f);
            AudioQueueStop(_audioQueue, true);
            AudioQueueReset(_audioQueue);
            if (_audioConverter != NULL) {
                AudioConverterReset(_audioConverter);
            }
            os_unfair_lock_lock(&_audioLock);
            _audioQueueStarted = false;
            _inFlightAudioBuffers = 0;
            _freeAudioBufferCount = 0;
            for (int i = 0; i < LP_AUDIO_QUEUE_BUFFER_COUNT; i++) {
                if (_allAudioBuffers[i] != NULL) {
                    _freeAudioBuffers[_freeAudioBufferCount++] = _allAudioBuffers[i];
                }
            }
            os_unfair_lock_unlock(&_audioLock);
            _audioDropUntilNs = 0;
            _lastAudioSampleL = 0;
            _lastAudioSampleR = 0;
            _consecutiveAudioDrops = 0;
            AudioQueueSetParameter(_audioQueue, kAudioQueueParam_Volume, 1.0f);
        } else {
            AudioQueueSetParameter(_audioQueue, kAudioQueueParam_Volume, enabled ? 1.0f : 0.0f);
        }
    }
    os_unfair_lock_unlock(&_audioLifecycleLock);

    lp_run_on_main(^{
        [self->_hudView setAudioEnabledUI:(enabled ? YES : NO)];
    });
}

// ============================================================================
// Teardown
// ============================================================================

- (void)removeCoreAudioDeviceListener {
    if (atomic_exchange_explicit(&_audioDeviceListenerRegistered, false, memory_order_acq_rel)) {
        AudioObjectRemovePropertyListener(
            kAudioObjectSystemObject,
            &kLPDefaultOutputDeviceAddr,
            lp_coreaudio_default_output_changed,
            (__bridge void *)self
        );
    }
}

- (void)close {
    bool wasClosed = atomic_exchange_explicit(&_closed, true, memory_order_acq_rel);
    if (wasClosed) {
        return;
    }

    // 0. Unregister CoreAudio output device hot-swap listener before teardown.
    [self removeCoreAudioDeviceListener];

    // 1. Tear down VideoToolbox session outside the video lock to avoid callback deadlocks (P0-11).
    VTDecompressionSessionRef sessionToFree = NULL;
    LPVTCallbackContext *ctxToFree = NULL;
    CMVideoFormatDescriptionRef formatToFree = NULL;
    os_unfair_lock_lock(&_videoLock);
    sessionToFree = _vtSession;
    _vtSession = NULL;
    ctxToFree = _vtCallbackCtx;
    _vtCallbackCtx = NULL;
    formatToFree = _formatDesc;
    _formatDesc = NULL;
    _cachedVPS = nil;
    _cachedSPS = nil;
    _cachedPPS = nil;
    _cachedAv1Config = nil;
    os_unfair_lock_unlock(&_videoLock);

    lp_teardown_vt_session(sessionToFree, ctxToFree);
    if (formatToFree != NULL) {
        CFRelease(formatToFree);
    }

    // 2. Tear down AudioQueue & AudioConverter synchronously under _audioLifecycleLock.
    os_unfair_lock_lock(&_audioLifecycleLock);
    [self teardownAudioQueueUnderLifecycleLock];
    AudioConverterRef convToFree = _audioConverter;
    _audioConverter = NULL;
    os_unfair_lock_unlock(&_audioLifecycleLock);

    if (convToFree != NULL) {
        AudioConverterDispose(convToFree);
    }

    // 3. Release pending & cached pixel buffers and disarm scheduler state.
    os_unfair_lock_lock(&_renderLock);
    if (_pendingPixelBuffer != NULL) {
        CVPixelBufferRelease(_pendingPixelBuffer);
        _pendingPixelBuffer = NULL;
    }
    if (_latestPixelBuffer != NULL) {
        CVPixelBufferRelease(_latestPixelBuffer);
        _latestPixelBuffer = NULL;
    }
    _hasPendingFrame = NO;
    _needsRedraw = NO;
    _hasDisplayLink = NO;
    os_unfair_lock_unlock(&_renderLock);

    // 4. Close NSWindow & invalidate CAMetalDisplayLink safely on main thread.
    if (atomic_load_explicit(&_windowScheduled, memory_order_acquire)) {
        lp_run_on_main(^{
            if (@available(macOS 14.0, *)) {
                CAMetalDisplayLink *link = (CAMetalDisplayLink *)self->_metalDisplayLink;
                if (link != nil) {
                    link.delegate = nil;
                    [link invalidate];
                    self->_metalDisplayLink = nil;
                    self->_displayLinkProxy = nil;
                }
            }
            [self->_streamView unregisterDragAndDetachEngine];
            [self->_hudView detachEngine];
            [self resetPointerAccumulatorsOnMainThread];
            [self releaseAllPressedKeysOnMainThread];
            [self releasePointerCapture];
            self->_pointerInsideStreamView = NO;
            self->_pointerInVideoArea = NO;
            self->_pointerOverHud = NO;
            [self setLocalCursorHiddenOnMainThread:NO];
            [self->_escHoldTimer invalidate];
            self->_escHoldTimer = nil;
            if (self->_window != nil) {
                self->_window.delegate = nil;
                [self->_window orderOut:nil];
                [self->_window close];
                self->_window = nil;
            }
            self->_hudView = nil;
            self->_streamView = nil;
        });
    }
}

- (void)dealloc {
    // Synchronously release any remaining C/CF resources without capturing `self` in async blocks.
    atomic_store_explicit(&_closed, true, memory_order_release);
    [self removeCoreAudioDeviceListener];

    if (@available(macOS 14.0, *)) {
        CAMetalDisplayLink *link = (CAMetalDisplayLink *)_metalDisplayLink;
        if (link != nil) {
            link.delegate = nil;
            [link invalidate];
            _metalDisplayLink = nil;
            _displayLinkProxy = nil;
        }
    }

    if (_vtSession != NULL || _vtCallbackCtx != NULL) {
        VTDecompressionSessionRef sessionToFree = _vtSession;
        LPVTCallbackContext *ctxToFree = _vtCallbackCtx;
        _vtSession = NULL;
        _vtCallbackCtx = NULL;
        lp_teardown_vt_session(sessionToFree, ctxToFree);
    }
    if (_formatDesc != NULL) {
        CFRelease(_formatDesc);
        _formatDesc = NULL;
    }
    if (_audioQueue != NULL) {
        AudioQueueStop(_audioQueue, true);
        AudioQueueDispose(_audioQueue, true);
        _audioQueue = NULL;
    }
    if (_audioConverter != NULL) {
        AudioConverterDispose(_audioConverter);
        _audioConverter = NULL;
    }
    if (_pendingPixelBuffer != NULL) {
        CVPixelBufferRelease(_pendingPixelBuffer);
        _pendingPixelBuffer = NULL;
    }
    if (_latestPixelBuffer != NULL) {
        CVPixelBufferRelease(_latestPixelBuffer);
        _latestPixelBuffer = NULL;
    }
    if (_textureCache != NULL) {
        CFRelease(_textureCache);
        _textureCache = NULL;
    }

    _onInput = NULL;
    _onControl = NULL;
    _onFileDrop = NULL;
    if (_onDestroy != NULL && _userData != NULL) {
        LPDestroyCallback destroyFn = _onDestroy;
        void *ud = _userData;
        _onDestroy = NULL;
        _userData = NULL;
        destroyFn(ud);
    }
}

@end

// ============================================================================
// C ABI Entrypoints
// ============================================================================

LPPlayerHandle *lp_player_open(
    const LPPlayerCreateConfig *config,
    char *err_buf,
    size_t err_buf_len
) {
    if (config == NULL) {
        lp_write_error(err_buf, err_buf_len, @"config pointer is NULL");
        return NULL;
    }
    @autoreleasepool {
        NSString *err = nil;
        BOOL ownershipTaken = NO;
        LPPlayerEngine *engine = [[LPPlayerEngine alloc] initWithConfig:config
                                                         ownershipTaken:&ownershipTaken
                                                                  error:&err];
        if (engine == nil) {
            if (!ownershipTaken && config->on_destroy != NULL && config->user_data != NULL) {
                config->on_destroy(config->user_data);
            }
            lp_write_error(err_buf, err_buf_len, err ?: @"failed to initialize LPPlayerEngine");
            return NULL;
        }
        return (__bridge_retained LPPlayerHandle *)engine;
    }
}

int32_t lp_player_submit_video_annex_b(
    LPPlayerHandle *handle,
    uint32_t codec,
    bool is_idr,
    const uint8_t *data,
    size_t len,
    uint64_t pts_us
) {
    if (handle == NULL) {
        return LP_SUBMIT_CLOSED;
    }
    LPPlayerEngine *engine = (__bridge LPPlayerEngine *)handle;
    return [engine submitVideoAnnexBWithCodec:codec isIdr:is_idr data:data length:len ptsUs:pts_us];
}

int32_t lp_player_submit_opus_packet(
    LPPlayerHandle *handle,
    const uint8_t *data,
    size_t len
) {
    if (handle == NULL) {
        return LP_SUBMIT_CLOSED;
    }
    LPPlayerEngine *engine = (__bridge LPPlayerEngine *)handle;
    return [engine submitOpusPacket:data length:len];
}

void lp_player_update_telemetry(
    LPPlayerHandle *handle,
    uint32_t rtt_ms,
    uint32_t fps,
    uint32_t width,
    uint32_t height
) {
    if (handle == NULL) {
        return;
    }
    LPPlayerEngine *engine = (__bridge LPPlayerEngine *)handle;
    [engine updateTelemetryRtt:rtt_ms fps:fps width:width height:height];
}

void lp_player_set_view_only(LPPlayerHandle *handle, bool view_only) {
    if (handle == NULL) {
        return;
    }
    LPPlayerEngine *engine = (__bridge LPPlayerEngine *)handle;
    [engine setViewOnly:view_only];
}

void lp_player_set_audio_enabled(LPPlayerHandle *handle, bool enabled) {
    if (handle == NULL) {
        return;
    }
    LPPlayerEngine *engine = (__bridge LPPlayerEngine *)handle;
    [engine setAudioEnabled:enabled];
}

uint64_t lp_player_rendered_frame_count(LPPlayerHandle *handle) {
    if (handle == NULL) {
        return 0;
    }
    LPPlayerEngine *engine = (__bridge LPPlayerEngine *)handle;
    return [engine renderedFrameCount];
}

void lp_player_close(LPPlayerHandle *handle) {
    if (handle == NULL) {
        return;
    }
    LPPlayerEngine *engine = (__bridge LPPlayerEngine *)handle;
    [engine close];
}

void lp_player_release(LPPlayerHandle *handle) {
    if (handle == NULL) {
        return;
    }
    LPPlayerEngine *engine = (__bridge_transfer LPPlayerEngine *)handle;
    [engine close];
    (void)engine;
}

// ============================================================================
// Headless Capability / Self-Test Probes
// ============================================================================

uint32_t lp_native_abi_version(void) {
    return 0x00010000U;
}

bool lp_native_supports_hardware_av1(void) {
    if (@available(macOS 11.0, *)) {
        return VTIsHardwareDecodeSupported(kCMVideoCodecType_AV1) ? true : false;
    }
    return false;
}

int32_t lp_native_probe_metal_pipeline(char *err_buf, size_t err_buf_len) {
    @autoreleasepool {
        id<MTLDevice> device = MTLCreateSystemDefaultDevice();
        if (device == nil) {
            lp_write_error(err_buf, err_buf_len, @"MTLCreateSystemDefaultDevice returned nil");
            return -1;
        }
        NSError *err = nil;
        id<MTLRenderPipelineState> pipeline = lp_build_metal_pipeline(device, &err);
        if (pipeline == nil) {
            lp_write_error(err_buf, err_buf_len, err.localizedDescription ?: @"pipeline compilation failed");
            return -2;
        }
        NSDictionary *textureAttrs = @{
            (__bridge NSString *)kCVMetalTextureUsage: @(MTLTextureUsageShaderRead),
        };
        CVMetalTextureCacheRef cache = NULL;
        CVReturn cvStatus = CVMetalTextureCacheCreate(
            kCFAllocatorDefault,
            NULL,
            device,
            (__bridge CFDictionaryRef)textureAttrs,
            &cache
        );
        if (cvStatus != kCVReturnSuccess || cache == NULL) {
            lp_write_error(err_buf, err_buf_len, @"CVMetalTextureCacheCreate failed");
            return -3;
        }
        CFRelease(cache);
        return 0;
    }
}

int32_t lp_native_probe_audio_opus_converter(char *err_buf, size_t err_buf_len) {
    AudioStreamBasicDescription opusDesc = lp_opus_input_asbd();
    AudioStreamBasicDescription pcmDesc = lp_pcm_output_asbd();
    AudioConverterRef converter = NULL;
    OSStatus status = AudioConverterNew(&opusDesc, &pcmDesc, &converter);
    if (status != noErr || converter == NULL) {
        lp_write_error(err_buf, err_buf_len, [NSString stringWithFormat:@"AudioConverterNew(Opus->PCM) failed: %d", (int)status]);
        return (int32_t)status;
    }
    AudioConverterDispose(converter);
    return 0;
}

int32_t lp_native_probe_audio_opus_decode(
    const uint8_t *packet,
    size_t len,
    uint32_t *out_frames,
    char *err_buf,
    size_t err_buf_len
) {
    uint32_t expectedFrames = lp_opus_samples_per_packet_48k(packet, len);
    if (expectedFrames == 0 || len > UINT32_MAX) {
        lp_write_error(err_buf, err_buf_len, @"Invalid Opus packet or TOC");
        return -1;
    }

    AudioStreamBasicDescription opusDesc = lp_opus_input_asbd();
    AudioStreamBasicDescription pcmDesc = lp_pcm_output_asbd();
    AudioConverterRef converter = NULL;
    OSStatus status = AudioConverterNew(&opusDesc, &pcmDesc, &converter);
    if (status != noErr || converter == NULL) {
        lp_write_error(err_buf, err_buf_len, [NSString stringWithFormat:@"AudioConverterNew failed: %d", (int)status]);
        return (int32_t)status;
    }

    uint32_t pcmBytes = expectedFrames * LP_AUDIO_PCM_BYTES_PER_FRAME;
    uint8_t *pcmBuf = (uint8_t *)calloc(1, pcmBytes);
    if (pcmBuf == NULL) {
        AudioConverterDispose(converter);
        lp_write_error(err_buf, err_buf_len, @"Out of memory");
        return -2;
    }

    // Decode two consecutive packets to verify both priming and steady-state output frames.
    UInt32 lastFrames = 0;
    for (int pass = 0; pass < 2; pass++) {
        AudioBufferList outList;
        outList.mNumberBuffers = 1;
        outList.mBuffers[0].mNumberChannels = 2;
        outList.mBuffers[0].mDataByteSize = pcmBytes;
        outList.mBuffers[0].mData = pcmBuf;

        LPOpusInputContext ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.data = packet;
        ctx.size = (uint32_t)len;
        ctx.framesInPacket = expectedFrames;
        ctx.consumed = false;

        UInt32 ioFrames = expectedFrames;
        status = AudioConverterFillComplexBuffer(
            converter,
            lp_opus_input_data_proc,
            &ctx,
            &ioFrames,
            &outList,
            NULL
        );
        if ((status != noErr && status != LP_OPUS_INPUT_DONE) || ioFrames == 0) {
            free(pcmBuf);
            AudioConverterDispose(converter);
            lp_write_error(err_buf, err_buf_len, [NSString stringWithFormat:@"AudioConverterFillComplexBuffer pass %d failed: %d (frames=%u)", pass, (int)status, (unsigned)ioFrames]);
            return status != noErr ? (int32_t)status : -3;
        }
        lastFrames = ioFrames;
    }

    free(pcmBuf);
    AudioConverterDispose(converter);

    if (out_frames != NULL) {
        *out_frames = (uint32_t)lastFrames;
    }
    return 0;
}

static void lp_probe_vt_noop_cb(
    void *decompressionOutputRefCon,
    void *sourceFrameRefCon,
    OSStatus status,
    VTDecodeInfoFlags infoFlags,
    CVImageBufferRef imageBuffer,
    CMTime presentationTimeStamp,
    CMTime presentationDuration
) {}

int32_t lp_native_probe_videotoolbox_annex_b(
    uint32_t codec,
    const uint8_t *data,
    size_t len,
    uint32_t *out_width,
    uint32_t *out_height,
    char *err_buf,
    size_t err_buf_len
) {
    @autoreleasepool {
        CMVideoFormatDescriptionRef formatDesc = NULL;
        OSStatus status = paramErr;

        if (codec == LP_CODEC_AV1) {
            LPAv1SequenceInfo seqInfo;
            memset(&seqInfo, 0, sizeof(seqInfo));
            NSData *av1cData = lp_parse_av1_sequence_header(data, len, &seqInfo);
            if (av1cData == nil) {
                lp_write_error(err_buf, err_buf_len, @"Failed to parse AV1 OBU_SEQUENCE_HEADER");
                return -1;
            }
            status = lp_create_av1_format_description(
                av1cData,
                seqInfo.width,
                seqInfo.height,
                seqInfo.fullRange,
                &formatDesc
            );
        } else {
            LPParsedAnnexB parsed;
            lp_parsed_annex_b_init(&parsed);
            if (!lp_parse_annex_b_buffer(codec, data, len, &parsed)) {
                lp_parsed_annex_b_free(&parsed);
                lp_write_error(err_buf, err_buf_len, @"Failed to parse Annex-B NALUs");
                return -1;
            }

            status = lp_create_format_description(
                codec,
                parsed.vps,
                parsed.sps,
                parsed.pps,
                &formatDesc
            );
            lp_parsed_annex_b_free(&parsed);
        }

        if (status != noErr || formatDesc == NULL) {
            lp_write_error(err_buf, err_buf_len, [NSString stringWithFormat:@"FormatDescription failed: %d", (int)status]);
            return (int32_t)status;
        }

        CMVideoDimensions dims = CMVideoFormatDescriptionGetDimensions(formatDesc);
        if (out_width != NULL) {
            *out_width = dims.width > 0 ? (uint32_t)dims.width : 0;
        }
        if (out_height != NULL) {
            *out_height = dims.height > 0 ? (uint32_t)dims.height : 0;
        }

        bool is10Bit = lp_format_description_is_10bit(codec, formatDesc);
        bool isFullRange = lp_format_description_is_full_range(formatDesc);
        OSType preferredPixFmt;
        if (is10Bit) {
            preferredPixFmt = isFullRange
                ? kCVPixelFormatType_420YpCbCr10BiPlanarFullRange
                : kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange;
        } else {
            preferredPixFmt = isFullRange
                ? kCVPixelFormatType_420YpCbCr8BiPlanarFullRange
                : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange;
        }

        NSDictionary *decoderSpec = @{
            (__bridge NSString *)kVTVideoDecoderSpecification_EnableHardwareAcceleratedVideoDecoder: @YES,
        };
        NSDictionary *destAttrs = @{
            (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey: @(preferredPixFmt),
            (__bridge NSString *)kCVPixelBufferMetalCompatibilityKey: @YES,
            (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{},
        };

        VTDecompressionOutputCallbackRecord cbRecord;
        cbRecord.decompressionOutputCallback = lp_probe_vt_noop_cb;
        cbRecord.decompressionOutputRefCon = NULL;

        VTDecompressionSessionRef session = NULL;
        status = VTDecompressionSessionCreate(
            kCFAllocatorDefault,
            formatDesc,
            (__bridge CFDictionaryRef)decoderSpec,
            (__bridge CFDictionaryRef)destAttrs,
            &cbRecord,
            &session
        );
        if ((status != noErr || session == NULL) && is10Bit) {
            NSDictionary *fallbackAttrs = @{
                (__bridge NSString *)kCVPixelBufferPixelFormatTypeKey: @(kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange),
                (__bridge NSString *)kCVPixelBufferMetalCompatibilityKey: @YES,
                (__bridge NSString *)kCVPixelBufferIOSurfacePropertiesKey: @{},
            };
            status = VTDecompressionSessionCreate(
                kCFAllocatorDefault,
                formatDesc,
                (__bridge CFDictionaryRef)decoderSpec,
                (__bridge CFDictionaryRef)fallbackAttrs,
                &cbRecord,
                &session
            );
        }
        CFRelease(formatDesc);

        if (status != noErr || session == NULL) {
            lp_write_error(err_buf, err_buf_len, [NSString stringWithFormat:@"VTDecompressionSessionCreate failed: %d", (int)status]);
            return (int32_t)status;
        }

        VTSessionSetProperty(session, kVTDecompressionPropertyKey_RealTime, kCFBooleanTrue);
        VTDecompressionSessionInvalidate(session);
        CFRelease(session);
        return 0;
    }
}
