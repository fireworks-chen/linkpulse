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
#define LP_KVK_ANSI_F        0x03
#define LP_KVK_ANSI_H        0x04
#define LP_KVK_ANSI_G        0x05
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

// VideoToolbox consecutive decode failure count that forces a fresh session rebuild on next IDR.
#define LP_VT_REBUILD_FAILURE_THRESHOLD 10

// Integrated 40pt windowed titlebar & fullscreen floating ball metrics (1:1 UU Remote).
#define LP_TITLEBAR_HEIGHT_PT            40.0
#define LP_FLOATING_BALL_SIZE_PT         44.0
#define LP_FULLSCREEN_HUD_REVEAL_EDGE_PT 6.0
#define LP_FULLSCREEN_HUD_HIDE_BELOW_PT  76.0
#define LP_FULLSCREEN_HUD_AUTOHIDE_SEC   2.4

static NSCursor *lp_invisible_cursor(void) {
    static NSCursor *s_invisible = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSImage *img = [[NSImage alloc] initWithSize:NSMakeSize(1.0, 1.0)];
        s_invisible = [[NSCursor alloc] initWithImage:img hotSpot:NSZeroPoint];
    });
    return s_invisible;
}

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
// Native UU-Style Streaming Chrome:
//   - Windowed: 40pt fused light titlebar (traffic lights + device name +
//     security shield popover + Chrome display tab + '+' virtual display +
//     signal/timer stats popover + audio toggle + Control Center NSMenu)
//   - Fullscreen: Titlebar hidden (video 100% full-bleed) + draggable
//     edge-snapping 44x44 dark FloatingBall (auto-tucks & detaches for Apple
//     Silicon Direct-to-Display hardware bypass) + same native NSMenu
//   - Optional click-through bottom-right dark monospace stats overlay
// ============================================================================

typedef NS_ENUM(NSInteger, LPFloatingBallEdge) {
    LPFloatingBallEdgeTop = 0,
    LPFloatingBallEdgeLeft = 1,
    LPFloatingBallEdgeRight = 2,
};

static NSImage *lp_sf_symbol(NSString *symbolName, CGFloat ptSize, NSFontWeight weight) {
    if (@available(macOS 11.0, *)) {
        NSImage *img = [NSImage imageWithSystemSymbolName:symbolName accessibilityDescription:nil];
        if (img != nil) {
            NSImageSymbolConfiguration *cfg =
                [NSImageSymbolConfiguration configurationWithPointSize:ptSize weight:weight];
            NSImage *configured = [img imageWithSymbolConfiguration:cfg];
            if (configured != nil) {
                configured.template = YES;
                return configured;
            }
            img.template = YES;
            return img;
        }
    }
    return nil;
}

static NSString *lp_format_elapsed_hms(uint64_t secs) {
    uint64_t h = secs / 3600ULL;
    uint64_t m = (secs % 3600ULL) / 60ULL;
    uint64_t s = secs % 60ULL;
    return [NSString stringWithFormat:@"%02llu:%02llu:%02llu", h, m, s];
}

static NSString *lp_format_res_badge(uint32_t w, uint32_t h) {
    if (h == 480 || h == 720 || h == 900 || h == 1080 || h == 1200 || h == 1440 || h == 1600 || h == 2160) {
        return [NSString stringWithFormat:@"%uP", h];
    }
    if (w > 0 && h > 0) {
        return [NSString stringWithFormat:@"%u×%u", w, h];
    }
    return @"--";
}

static NSString *lp_codec_display_name(uint32_t codec) {
    switch (codec) {
        case LP_CODEC_AV1:  return @"AV1 (硬件解码)";
        case LP_CODEC_HEVC: return @"HEVC / H.265 (硬件解码)";
        default:            return @"H.264 / AVC (硬件解码)";
    }
}

@interface LPHudButton : NSButton
@property (nonatomic, strong) NSColor *normalBgColor;
@property (nonatomic, strong) NSColor *hoverBgColor;
@property (nonatomic, strong) NSColor *activeBgColor;
@property (nonatomic, strong) NSColor *titleTextColor;
@property (nonatomic, assign) BOOL lpHighlighted;
@property (nonatomic, copy) void (^onHoverEntered)(void);
- (instancetype)initWithTitle:(NSString *)title target:(id)target action:(SEL)action;
- (void)updateStyledTitle:(NSString *)title fontWeight:(NSFontWeight)weight;
- (void)updateStyledTitle:(NSString *)title fontSize:(CGFloat)size fontWeight:(NSFontWeight)weight color:(NSColor *)color;
- (void)refreshBackground;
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
        self.layer.cornerRadius = 7.0;
        self.layer.masksToBounds = YES;

        _normalBgColor = [NSColor clearColor];
        _hoverBgColor = [NSColor colorWithSRGBRed:0xE2 / 255.0 green:0xE5 / 255.0 blue:0xEC / 255.0 alpha:1.0];
        _activeBgColor = [NSColor colorWithSRGBRed:0xD6 / 255.0 green:0xDA / 255.0 blue:0xE3 / 255.0 alpha:1.0];
        _titleTextColor = [NSColor colorWithSRGBRed:0x1D / 255.0 green:0x1D / 255.0 blue:0x1F / 255.0 alpha:1.0];
        if (title.length > 0) {
            [self updateStyledTitle:title fontWeight:NSFontWeightMedium];
        }
        [self refreshBackground];
    }
    return self;
}

- (BOOL)acceptsFirstResponder {
    return NO;
}

- (void)updateStyledTitle:(NSString *)title fontWeight:(NSFontWeight)weight {
    [self updateStyledTitle:title fontSize:12.5 fontWeight:weight color:_titleTextColor];
}

- (void)updateStyledTitle:(NSString *)title fontSize:(CGFloat)size fontWeight:(NSFontWeight)weight color:(NSColor *)color {
    _titleTextColor = color ?: _titleTextColor;
    NSFont *font = [NSFont systemFontOfSize:size weight:weight];
    NSDictionary *attrs = @{
        NSFontAttributeName: font,
        NSForegroundColorAttributeName: _titleTextColor,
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
    (void)event;
    _hovered = YES;
    [self refreshBackground];
    if (_onHoverEntered != nil) {
        _onHoverEntered();
    }
}

- (void)mouseExited:(NSEvent *)event {
    (void)event;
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

// Chrome/UU-style white rounded display tab with concave bottom skirts (`WindowTabCell`).
@interface LPDisplayTabView : NSView
@property (nonatomic, copy) NSString *tabTitle;
@property (nonatomic, assign) BOOL virtualDisplayActive;
@property (nonatomic, copy) void (^onLeftClick)(NSView *sender);
@property (nonatomic, copy) void (^onRightClick)(NSView *sender, NSEvent *event);
@end

@implementation LPDisplayTabView {
    NSImageView *_iconView;
    NSTextField *_titleLabel;
    NSTrackingArea *_trackingArea;
    BOOL _hovered;
}

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        self.wantsLayer = YES;
        self.layer.backgroundColor = [NSColor clearColor].CGColor;

        _iconView = [[NSImageView alloc] initWithFrame:NSZeroRect];
        _iconView.translatesAutoresizingMaskIntoConstraints = NO;
        _iconView.imageScaling = NSImageScaleProportionallyDown;
        NSImage *monImg = lp_sf_symbol(@"display", 13.0, NSFontWeightMedium);
        if (monImg != nil) {
            _iconView.image = monImg;
            if (@available(macOS 10.14, *)) {
                _iconView.contentTintColor = [NSColor colorWithSRGBRed:0x1D / 255.0 green:0x1D / 255.0 blue:0x1F / 255.0 alpha:0.86];
            }
        }
        [self addSubview:_iconView];

        _titleLabel = [NSTextField labelWithString:@"显示屏 1"];
        _titleLabel.translatesAutoresizingMaskIntoConstraints = NO;
        _titleLabel.font = [NSFont systemFontOfSize:12.5 weight:NSFontWeightMedium];
        _titleLabel.textColor = [NSColor colorWithSRGBRed:0x1D / 255.0 green:0x1D / 255.0 blue:0x1F / 255.0 alpha:1.0];
        _titleLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        _titleLabel.selectable = NO;
        [self addSubview:_titleLabel];

        [NSLayoutConstraint activateConstraints:@[
            [self.heightAnchor constraintEqualToConstant:33.0],
            [_iconView.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:16.0],
            [_iconView.centerYAnchor constraintEqualToAnchor:self.centerYAnchor constant:-0.5],
            [_iconView.widthAnchor constraintEqualToConstant:15.0],
            [_iconView.heightAnchor constraintEqualToConstant:15.0],
            [_titleLabel.leadingAnchor constraintEqualToAnchor:_iconView.trailingAnchor constant:6.0],
            [_titleLabel.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-18.0],
            [_titleLabel.centerYAnchor constraintEqualToAnchor:self.centerYAnchor constant:-0.5],
        ]];
    }
    return self;
}

- (void)setTabTitle:(NSString *)tabTitle {
    _tabTitle = [tabTitle copy];
    _titleLabel.stringValue = tabTitle ?: @"显示屏 1";
    [self invalidateIntrinsicContentSize];
}

- (void)setVirtualDisplayActive:(BOOL)virtualDisplayActive {
    _virtualDisplayActive = virtualDisplayActive;
    if (@available(macOS 10.14, *)) {
        _iconView.contentTintColor = virtualDisplayActive
            ? [NSColor colorWithSRGBRed:0x00 / 255.0 green:0x66 / 255.0 blue:0xCC / 255.0 alpha:1.0]
            : [NSColor colorWithSRGBRed:0x1D / 255.0 green:0x1D / 255.0 blue:0x1F / 255.0 alpha:0.86];
    }
    [self setNeedsDisplay:YES];
}

- (BOOL)acceptsFirstResponder {
    return NO;
}

- (BOOL)mouseDownCanMoveWindow {
    return NO;
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_trackingArea != nil) {
        [self removeTrackingArea:_trackingArea];
    }
    _trackingArea = [[NSTrackingArea alloc]
        initWithRect:self.bounds
             options:(NSTrackingMouseEnteredAndExited | NSTrackingActiveAlways | NSTrackingInVisibleRect)
               owner:self
            userInfo:nil];
    [self addTrackingArea:_trackingArea];
}

- (void)mouseEntered:(NSEvent *)event {
    (void)event;
    _hovered = YES;
    [self setNeedsDisplay:YES];
}

- (void)mouseExited:(NSEvent *)event {
    (void)event;
    _hovered = NO;
    [self setNeedsDisplay:YES];
}

- (void)mouseDown:(NSEvent *)event {
    (void)event;
    if (_onLeftClick != nil) {
        _onLeftClick(self);
    }
}

- (void)rightMouseDown:(NSEvent *)event {
    if (_onRightClick != nil) {
        _onRightClick(self, event);
    }
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    NSRect b = self.bounds;
    CGFloat w = b.size.width;
    CGFloat h = b.size.height;
    if (w < 32.0 || h < 16.0) {
        return;
    }

    // Chrome/UU active tab silhouette: 8pt outward bottom concave fillets + 9pt top rounded corners.
    CGFloat skirt = 8.0;
    CGFloat topR = 9.0;
    NSBezierPath *path = [NSBezierPath bezierPath];
    [path moveToPoint:NSMakePoint(0.0, 0.0)];
    [path curveToPoint:NSMakePoint(skirt, skirt)
         controlPoint1:NSMakePoint(skirt * 0.55, 0.0)
         controlPoint2:NSMakePoint(skirt, skirt * 0.45)];
    [path lineToPoint:NSMakePoint(skirt, h - topR)];
    [path curveToPoint:NSMakePoint(skirt + topR, h)
         controlPoint1:NSMakePoint(skirt, h - topR * 0.45)
         controlPoint2:NSMakePoint(skirt + topR * 0.45, h)];
    [path lineToPoint:NSMakePoint(w - skirt - topR, h)];
    [path curveToPoint:NSMakePoint(w - skirt, h - topR)
         controlPoint1:NSMakePoint(w - skirt - topR * 0.45, h)
         controlPoint2:NSMakePoint(w - skirt, h - topR * 0.45)];
    [path lineToPoint:NSMakePoint(w - skirt, skirt)];
    [path curveToPoint:NSMakePoint(w, 0.0)
         controlPoint1:NSMakePoint(w - skirt, skirt * 0.45)
         controlPoint2:NSMakePoint(w - skirt * 0.55, 0.0)];
    [path closePath];

    NSColor *fill = _hovered
        ? [NSColor colorWithSRGBRed:0xFC / 255.0 green:0xFD / 255.0 blue:0xFF / 255.0 alpha:1.0]
        : [NSColor whiteColor];
    [fill setFill];
    [path fill];

    // Top/side 0.75pt hairline stroke (open at bottom so tab blends cleanly into video frame).
    NSBezierPath *border = [NSBezierPath bezierPath];
    [border moveToPoint:NSMakePoint(0.0, 0.5)];
    [border curveToPoint:NSMakePoint(skirt, skirt)
           controlPoint1:NSMakePoint(skirt * 0.55, 0.5)
           controlPoint2:NSMakePoint(skirt, skirt * 0.45)];
    [border lineToPoint:NSMakePoint(skirt, h - topR)];
    [border curveToPoint:NSMakePoint(skirt + topR, h - 0.5)
           controlPoint1:NSMakePoint(skirt, h - topR * 0.45)
           controlPoint2:NSMakePoint(skirt + topR * 0.45, h - 0.5)];
    [border lineToPoint:NSMakePoint(w - skirt - topR, h - 0.5)];
    [border curveToPoint:NSMakePoint(w - skirt, h - topR)
           controlPoint1:NSMakePoint(w - skirt - topR * 0.45, h - 0.5)
           controlPoint2:NSMakePoint(w - skirt, h - topR * 0.45)];
    [border lineToPoint:NSMakePoint(w - skirt, skirt)];
    [border curveToPoint:NSMakePoint(w, 0.5)
           controlPoint1:NSMakePoint(w - skirt, skirt * 0.45)
           controlPoint2:NSMakePoint(w - skirt * 0.55, 0.5)];
    border.lineWidth = 0.75;
    [[NSColor colorWithSRGBRed:0xD4 / 255.0 green:0xD8 / 255.0 blue:0xE0 / 255.0 alpha:0.95] setStroke];
    [border stroke];
}

@end

// Signal strength 3-bar indicator + monospace HH:MM:SS elapsed timer pill (`ConnectStateView`).
@interface LPConnectStateView : NSView
@property (nonatomic, assign) uint32_t rttMs;
@property (nonatomic, assign) BOOL hasTelemetry;
@property (nonatomic, assign) BOOL active;
@property (nonatomic, copy) NSString *elapsedText;
@property (nonatomic, copy) void (^onClick)(NSView *sender);
@end

@implementation LPConnectStateView {
    NSTextField *_timeLabel;
    NSTrackingArea *_trackingArea;
    BOOL _hovered;
}

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        self.wantsLayer = YES;
        self.layer.cornerRadius = 7.0;
        self.layer.masksToBounds = YES;

        _timeLabel = [NSTextField labelWithString:@"00:00:00"];
        _timeLabel.translatesAutoresizingMaskIntoConstraints = NO;
        _timeLabel.font = [NSFont monospacedDigitSystemFontOfSize:12.0 weight:NSFontWeightMedium];
        _timeLabel.textColor = [NSColor colorWithSRGBRed:0x3A / 255.0 green:0x3F / 255.0 blue:0x47 / 255.0 alpha:1.0];
        _timeLabel.selectable = NO;
        [self addSubview:_timeLabel];

        [NSLayoutConstraint activateConstraints:@[
            [self.heightAnchor constraintEqualToConstant:28.0],
            [_timeLabel.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:28.0],
            [_timeLabel.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-9.0],
            [_timeLabel.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
        ]];
    }
    return self;
}

- (BOOL)acceptsFirstResponder {
    return NO;
}

- (BOOL)mouseDownCanMoveWindow {
    return NO;
}

- (void)setElapsedText:(NSString *)elapsedText {
    _elapsedText = [elapsedText copy];
    _timeLabel.stringValue = elapsedText ?: @"00:00:00";
}

- (void)setRttMs:(uint32_t)rttMs {
    _rttMs = rttMs;
    [self setNeedsDisplay:YES];
}

- (void)setHasTelemetry:(BOOL)hasTelemetry {
    _hasTelemetry = hasTelemetry;
    [self setNeedsDisplay:YES];
}

- (void)setActive:(BOOL)active {
    _active = active;
    [self refreshBg];
}

- (void)refreshBg {
    if (_active) {
        self.layer.backgroundColor = [NSColor colorWithSRGBRed:0xDC / 255.0 green:0xE1 / 255.0 blue:0xEA / 255.0 alpha:1.0].CGColor;
    } else if (_hovered) {
        self.layer.backgroundColor = [NSColor colorWithSRGBRed:0xE2 / 255.0 green:0xE5 / 255.0 blue:0xEC / 255.0 alpha:1.0].CGColor;
    } else {
        self.layer.backgroundColor = [NSColor clearColor].CGColor;
    }
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_trackingArea != nil) {
        [self removeTrackingArea:_trackingArea];
    }
    _trackingArea = [[NSTrackingArea alloc]
        initWithRect:self.bounds
             options:(NSTrackingMouseEnteredAndExited | NSTrackingActiveAlways | NSTrackingInVisibleRect)
               owner:self
            userInfo:nil];
    [self addTrackingArea:_trackingArea];
}

- (void)mouseEntered:(NSEvent *)event {
    (void)event;
    _hovered = YES;
    [self refreshBg];
}

- (void)mouseExited:(NSEvent *)event {
    (void)event;
    _hovered = NO;
    [self refreshBg];
}

- (void)mouseDown:(NSEvent *)event {
    (void)event;
    if (_onClick != nil) {
        _onClick(self);
    }
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    int activeBars = 3;
    NSColor *barColor = [NSColor colorWithSRGBRed:0x22 / 255.0 green:0xC5 / 255.0 blue:0x5E / 255.0 alpha:1.0];
    if (_hasTelemetry) {
        if (_rttMs >= 120) {
            activeBars = 1;
            barColor = [NSColor colorWithSRGBRed:0xEF / 255.0 green:0x44 / 255.0 blue:0x44 / 255.0 alpha:1.0];
        } else if (_rttMs >= 50) {
            activeBars = 2;
            barColor = [NSColor colorWithSRGBRed:0xF5 / 255.0 green:0x9E / 255.0 blue:0x0B / 255.0 alpha:1.0];
        }
    }
    NSColor *mutedColor = [NSColor colorWithSRGBRed:0xC7 / 255.0 green:0xCD / 255.0 blue:0xD6 / 255.0 alpha:1.0];
    CGFloat heights[3] = {4.5, 7.8, 11.2};
    CGFloat baseY = 8.0;
    CGFloat startX = 9.0;
    for (int i = 0; i < 3; i++) {
        NSRect r = NSMakeRect(startX + i * 4.2, baseY, 2.7, heights[i]);
        NSBezierPath *bp = [NSBezierPath bezierPathWithRoundedRect:r xRadius:1.1 yRadius:1.1];
        [(i < activeBars ? barColor : mutedColor) setFill];
        [bp fill];
    }
}

@end

// Draggable edge-snapping 44x44 fullscreen Floating Ball (`FloatingBallView` 1:1 UU Remote).
@interface LPFloatingBallView : NSView
@property (nonatomic, assign) LPFloatingBallEdge snappedEdge;
@property (nonatomic, assign) CGFloat edgePercent;
@property (nonatomic, copy) void (^onClicked)(LPFloatingBallView *ball);
@property (nonatomic, copy) void (^onHoverChanged)(BOOL hovering);
@property (nonatomic, copy) void (^onDragEnded)(LPFloatingBallEdge edge, CGFloat percent);
@end

@implementation LPFloatingBallView {
    NSTrackingArea *_trackingArea;
    BOOL _hovered;
    BOOL _pressed;
    BOOL _didDrag;
    NSPoint _dragStartInWindow;
    NSPoint _originAtDragStart;
}

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        self.wantsLayer = YES;
        self.layer.cornerRadius = 12.0;
        self.layer.masksToBounds = YES;
        self.layer.borderWidth = 1.0;
        self.layer.borderColor = [NSColor colorWithWhite:1.0 alpha:0.24].CGColor;
        _snappedEdge = LPFloatingBallEdgeTop;
        _edgePercent = 0.92;
        [self refreshAppearance];
    }
    return self;
}

- (BOOL)acceptsFirstResponder {
    return NO;
}

- (void)refreshAppearance {
    CGFloat alpha = _pressed ? 0.98 : (_hovered ? 0.94 : 0.86);
    self.layer.backgroundColor = [NSColor colorWithSRGBRed:0x1D / 255.0
                                                     green:0x1D / 255.0
                                                      blue:0x1F / 255.0
                                                     alpha:alpha].CGColor;
    [self setNeedsDisplay:YES];
}

- (void)updateTrackingAreas {
    [super updateTrackingAreas];
    if (_trackingArea != nil) {
        [self removeTrackingArea:_trackingArea];
    }
    _trackingArea = [[NSTrackingArea alloc]
        initWithRect:self.bounds
             options:(NSTrackingMouseEnteredAndExited | NSTrackingActiveAlways | NSTrackingInVisibleRect)
               owner:self
            userInfo:nil];
    [self addTrackingArea:_trackingArea];
}

- (void)mouseEntered:(NSEvent *)event {
    (void)event;
    _hovered = YES;
    [self refreshAppearance];
    if (_onHoverChanged != nil) {
        _onHoverChanged(YES);
    }
}

- (void)mouseExited:(NSEvent *)event {
    (void)event;
    _hovered = NO;
    [self refreshAppearance];
    if (_onHoverChanged != nil) {
        _onHoverChanged(NO);
    }
}

- (void)mouseDown:(NSEvent *)event {
    _pressed = YES;
    _didDrag = NO;
    _dragStartInWindow = event.locationInWindow;
    _originAtDragStart = self.frame.origin;
    [self refreshAppearance];
}

- (void)mouseDragged:(NSEvent *)event {
    if (self.superview == nil) {
        return;
    }
    NSPoint cur = event.locationInWindow;
    CGFloat dx = cur.x - _dragStartInWindow.x;
    CGFloat dy = cur.y - _dragStartInWindow.y;
    if (fabs(dx) > 4.0 || fabs(dy) > 4.0) {
        _didDrag = YES;
    }
    if (!_didDrag) {
        return;
    }
    NSSize parentSize = self.superview.bounds.size;
    CGFloat nx = _originAtDragStart.x + dx;
    CGFloat ny = _originAtDragStart.y + dy;
    CGFloat maxX = MAX(0.0, parentSize.width - self.frame.size.width);
    CGFloat maxY = MAX(0.0, parentSize.height - self.frame.size.height);
    nx = MIN(MAX(nx, 0.0), maxX);
    ny = MIN(MAX(ny, 0.0), maxY);
    self.frame = NSMakeRect(nx, ny, self.frame.size.width, self.frame.size.height);
}

- (void)mouseUp:(NSEvent *)event {
    (void)event;
    _pressed = NO;
    [self refreshAppearance];
    if (_didDrag && self.superview != nil) {
        NSSize ps = self.superview.bounds.size;
        CGFloat cx = NSMidX(self.frame);
        CGFloat cy = NSMidY(self.frame);
        CGFloat distTop = MAX(0.0, ps.height - cy);
        CGFloat distLeft = MAX(0.0, cx);
        CGFloat distRight = MAX(0.0, ps.width - cx);

        LPFloatingBallEdge edge = LPFloatingBallEdgeTop;
        CGFloat pct = 0.92;
        if (distTop <= distLeft && distTop <= distRight) {
            edge = LPFloatingBallEdgeTop;
            pct = ps.width > 1.0 ? MIN(MAX(cx / ps.width, 0.06), 0.94) : 0.92;
        } else if (distLeft <= distRight) {
            edge = LPFloatingBallEdgeLeft;
            pct = ps.height > 1.0 ? MIN(MAX(cy / ps.height, 0.08), 0.92) : 0.85;
        } else {
            edge = LPFloatingBallEdgeRight;
            pct = ps.height > 1.0 ? MIN(MAX(cy / ps.height, 0.08), 0.92) : 0.85;
        }
        _snappedEdge = edge;
        _edgePercent = pct;
        if (_onDragEnded != nil) {
            _onDragEnded(edge, pct);
        }
    } else if (_onClicked != nil) {
        _onClicked(self);
    }
}

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    // Crisp UU-style double control-center toggle glyph (white rounded bars with dots).
    NSColor *fg = [NSColor colorWithWhite:1.0 alpha:0.96];
    [fg setStroke];
    [fg setFill];

    NSRect b = self.bounds;
    CGFloat barW = 20.0;
    CGFloat barH = 7.2;
    CGFloat x = (b.size.width - barW) * 0.5;
    CGFloat yTop = b.size.height * 0.5 + 1.8;
    CGFloat yBot = b.size.height * 0.5 - barH - 1.8;

    NSBezierPath *p1 = [NSBezierPath bezierPathWithRoundedRect:NSMakeRect(x, yTop, barW, barH) xRadius:3.6 yRadius:3.6];
    p1.lineWidth = 1.5;
    [p1 stroke];
    [[NSBezierPath bezierPathWithOvalInRect:NSMakeRect(x + 2.5, yTop + 1.8, 3.6, 3.6)] fill];

    NSBezierPath *p2 = [NSBezierPath bezierPathWithRoundedRect:NSMakeRect(x, yBot, barW, barH) xRadius:3.6 yRadius:3.6];
    p2.lineWidth = 1.5;
    [p2 stroke];
    [[NSBezierPath bezierPathWithOvalInRect:NSMakeRect(x + barW - 6.1, yBot + 1.8, 3.6, 3.6)] fill];
}

@end

// Draggable 40pt fused titlebar host view (double-click zooms, drag moves window).
@interface LPTitleBarContainerView : NSView
@property (nonatomic, copy) void (^onBlankInteraction)(void);
@end

@implementation LPTitleBarContainerView

- (BOOL)mouseDownCanMoveWindow {
    return YES;
}

- (void)mouseDown:(NSEvent *)event {
    if (_onBlankInteraction != nil) {
        _onBlankInteraction();
    }
    if (event.clickCount == 2) {
        [self.window performZoom:nil];
        return;
    }
    [self.window performWindowDragWithEvent:event];
}

- (void)rightMouseDown:(NSEvent *)event {
    (void)event;
    if (_onBlankInteraction != nil) {
        _onBlankInteraction();
    }
}

- (void)scrollWheel:(NSEvent *)event {
    (void)event;
}

@end

// Click-through bottom-right dark translucent monospace stats card (`StatisticsBall`).
@interface LPStatsOverlayView : NSView
- (void)updateLines:(NSArray<NSString *> *)lines highlightLast:(BOOL)highlightLast;
@end

@implementation LPStatsOverlayView {
    NSTextField *_label;
}

- (instancetype)initWithFrame:(NSRect)frameRect {
    self = [super initWithFrame:frameRect];
    if (self) {
        self.translatesAutoresizingMaskIntoConstraints = NO;
        self.wantsLayer = YES;
        self.layer.cornerRadius = 8.0;
        self.layer.masksToBounds = YES;
        self.layer.backgroundColor = [NSColor colorWithSRGBRed:0x12 / 255.0
                                                         green:0x14 / 255.0
                                                          blue:0x1A / 255.0
                                                         alpha:0.80].CGColor;
        self.layer.borderColor = [NSColor colorWithWhite:1.0 alpha:0.12].CGColor;
        self.layer.borderWidth = 1.0;

        _label = [NSTextField wrappingLabelWithString:@""];
        _label.translatesAutoresizingMaskIntoConstraints = NO;
        _label.font = [NSFont monospacedDigitSystemFontOfSize:11.0 weight:NSFontWeightRegular];
        _label.textColor = [NSColor colorWithWhite:0.95 alpha:0.95];
        _label.selectable = NO;
        _label.editable = NO;
        _label.bordered = NO;
        _label.drawsBackground = NO;
        [self addSubview:_label];

        [NSLayoutConstraint activateConstraints:@[
            [_label.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:10.0],
            [_label.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-10.0],
            [_label.topAnchor constraintEqualToAnchor:self.topAnchor constant:7.0],
            [_label.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-7.0],
        ]];
    }
    return self;
}

- (NSView *)hitTest:(NSPoint)point {
    (void)point;
    return nil; // Strictly click-through!
}

- (void)updateLines:(NSArray<NSString *> *)lines highlightLast:(BOOL)highlightLast {
    NSMutableAttributedString *attr = [[NSMutableAttributedString alloc] init];
    NSFont *mono = [NSFont monospacedDigitSystemFontOfSize:11.0 weight:NSFontWeightRegular];
    NSColor *normal = [NSColor colorWithWhite:0.95 alpha:0.95];
    NSColor *accent = [NSColor colorWithSRGBRed:0x7D / 255.0 green:0xD3 / 255.0 blue:0xFC / 255.0 alpha:0.98];
    NSMutableParagraphStyle *ps = [[NSMutableParagraphStyle alloc] init];
    ps.lineSpacing = 2.5;
    for (NSUInteger i = 0; i < lines.count; i++) {
        NSString *line = (i + 1 < lines.count) ? [lines[i] stringByAppendingString:@"\n"] : lines[i];
        BOOL isAccent = highlightLast && (i + 1 == lines.count);
        [attr appendAttributedString:[[NSAttributedString alloc] initWithString:line attributes:@{
            NSFontAttributeName: mono,
            NSForegroundColorAttributeName: isAccent ? accent : normal,
            NSParagraphStyleAttributeName: ps,
        }]];
    }
    _label.attributedStringValue = attr;
}

@end

// Unified Native Chrome Coordinator (owns windowed 40pt titlebar, popovers, NSMenu,
// ============================================================================
// Embedded Custom Bitrate Slider Menu View (`FloatingBallCustomBitrateCell`)
// ============================================================================

@interface LPBitrateSliderMenuView : NSView
@property (nonatomic, copy) void (^onApplyMbps)(uint32_t mbps);
- (instancetype)initWithInitialMbps:(uint32_t)initialMbps
                      customEnabled:(BOOL)customEnabled;
@end

@implementation LPBitrateSliderMenuView {
    NSSlider *_slider;
    NSTextField *_valueLabel;
    NSButton *_applyBtn;
    uint32_t _currentMbps;
}

- (instancetype)initWithInitialMbps:(uint32_t)initialMbps
                      customEnabled:(BOOL)customEnabled {
    self = [super initWithFrame:NSMakeRect(0.0, 0.0, 256.0, 96.0)];
    if (self) {
        _currentMbps = MIN(MAX(initialMbps, 5U), 150U);

        NSColor *ink = [NSColor labelColor];
        NSColor *muted = [NSColor secondaryLabelColor];
        NSColor *accent = [NSColor colorWithSRGBRed:0x00 / 255.0 green:0x66 / 255.0 blue:0xCC / 255.0 alpha:1.0];

        NSTextField *title = [NSTextField labelWithString:customEnabled ? @"自定义码率（已启用）" : @"自定义码率"];
        title.frame = NSMakeRect(16.0, 68.0, 140.0, 18.0);
        title.font = [NSFont systemFontOfSize:12.5 weight:NSFontWeightMedium];
        title.textColor = ink;
        [self addSubview:title];

        _valueLabel = [NSTextField labelWithString:[NSString stringWithFormat:@"%u Mbps", _currentMbps]];
        _valueLabel.frame = NSMakeRect(154.0, 68.0, 86.0, 18.0);
        _valueLabel.alignment = NSTextAlignmentRight;
        _valueLabel.font = [NSFont monospacedDigitSystemFontOfSize:12.5 weight:NSFontWeightSemibold];
        _valueLabel.textColor = accent;
        [self addSubview:_valueLabel];

        _slider = [NSSlider sliderWithValue:(double)_currentMbps
                                   minValue:5.0
                                   maxValue:150.0
                                     target:self
                                     action:@selector(onSliderChanged:)];
        _slider.frame = NSMakeRect(16.0, 40.0, 224.0, 22.0);
        _slider.continuous = YES;
        [self addSubview:_slider];

        NSTextField *ticks = [NSTextField labelWithString:@"5M           50M          100M        150M"];
        ticks.frame = NSMakeRect(16.0, 24.0, 224.0, 14.0);
        ticks.font = [NSFont monospacedDigitSystemFontOfSize:9.5 weight:NSFontWeightRegular];
        ticks.textColor = muted;
        [self addSubview:ticks];

        NSTextField *hint = [NSTextField labelWithString:@"高码率画质更优，拖动后点击应用"];
        hint.frame = NSMakeRect(16.0, 6.0, 168.0, 14.0);
        hint.font = [NSFont systemFontOfSize:10.0 weight:NSFontWeightRegular];
        hint.textColor = muted;
        [self addSubview:hint];

        _applyBtn = [NSButton buttonWithTitle:@"应用" target:self action:@selector(onApplyClicked:)];
        _applyBtn.frame = NSMakeRect(190.0, 2.0, 52.0, 22.0);
        _applyBtn.bezelStyle = NSBezelStyleRounded;
        _applyBtn.controlSize = NSControlSizeSmall;
        _applyBtn.font = [NSFont systemFontOfSize:11.0 weight:NSFontWeightMedium];
        [self addSubview:_applyBtn];
    }
    return self;
}

- (void)onSliderChanged:(id)sender {
    NSSlider *s = (NSSlider *)sender;
    uint32_t rounded = (uint32_t)llround(s.doubleValue);
    // Snap smoothly to 5 Mbps increments when >= 10 Mbps for crisp UX.
    if (rounded >= 10U) {
        rounded = ((rounded + 2U) / 5U) * 5U;
    }
    _currentMbps = MIN(MAX(rounded, 5U), 150U);
    _valueLabel.stringValue = [NSString stringWithFormat:@"%u Mbps", _currentMbps];

    NSEvent *ev = NSApp.currentEvent;
    if (ev != nil && ev.type == NSEventTypeLeftMouseUp) {
        [self commitCurrentMbps];
    }
}

- (void)onApplyClicked:(id)sender {
    (void)sender;
    [self commitCurrentMbps];
}

- (void)commitCurrentMbps {
    if (self.onApplyMbps != nil) {
        self.onApplyMbps(_currentMbps);
    }
    NSMenuItem *ownerItem = self.enclosingMenuItem;
    if (ownerItem != nil && ownerItem.menu != nil) {
        [ownerItem.menu cancelTracking];
    }
}

@end

// ============================================================================
// Core Native Windowed Titlebar + Fullscreen Floating Ball + Popovers Controller
// ============================================================================
// fullscreen draggable FloatingBall, and optional bottom-right stats overlay).
@interface LPHudOverlayView : NSView <NSMenuDelegate>
@property (nonatomic, weak) LPPlayerEngine *engine;
@property (nonatomic, assign) BOOL expanded;
@property (nonatomic, assign) BOOL audioEnabled;
@property (nonatomic, assign) BOOL viewOnly;
@property (nonatomic, assign) BOOL pointerCaptured;
@property (nonatomic, assign) BOOL virtualDisplayEnabled;
@property (nonatomic, assign) BOOL isFullscreen;
@property (nonatomic, assign) BOOL menuOpen;
@property (nonatomic, assign) BOOL hideFloatingBallInFullscreen;
@property (nonatomic, assign) BOOL showStatsOverlay;
@property (nonatomic, readonly) LPTitleBarContainerView *titleBarView;
@property (nonatomic, readonly) LPFloatingBallView *floatingBallView;

- (instancetype)initWithEngine:(LPPlayerEngine *)engine
                    deviceName:(NSString *)deviceName
                         codec:(uint32_t)codec
                      viewOnly:(BOOL)viewOnly
                virtualDisplay:(BOOL)virtualDisplay
                         width:(uint32_t)width
                        height:(uint32_t)height
                           fps:(uint32_t)fps;
- (void)attachToContainerView:(NSView *)container;
- (BOOL)isWindowPointOverInteractiveHud:(NSPoint)winPt;
- (BOOL)isPointInFullscreenRevealZone:(NSPoint)viewPt viewSize:(NSSize)viewSize;
- (void)dismissActivePopovers;
- (void)setFloatingBallVisible:(BOOL)visible inContainer:(NSView *)container;
- (void)relayoutFloatingBallInContainer:(NSView *)container;
- (void)toggleHideFloatingBallInFullscreen;
- (void)updateTelemetryRtt:(uint32_t)rttMs fps:(uint32_t)fps width:(uint32_t)width height:(uint32_t)height;
- (void)applyStreamState:(LPStreamStateSnapshot)snapshot;
- (void)setAudioEnabledUI:(BOOL)enabled;
- (void)setViewOnlyUI:(BOOL)viewOnly;
- (void)setVirtualDisplayUI:(BOOL)enabled;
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
    LPStreamControlCallback _onStreamControl;
    LPFileDropCallback _onFileDrop;
    LPDestroyCallback _onDestroy;

    // Metal GPU pipeline & single-path serial render scheduler (upstream vt_metal.mm low-latency path):
    id<MTLDevice> _mtlDevice;
    id<MTLCommandQueue> _mtlCommandQueue;
    id<MTLRenderPipelineState> _mtlPipeline;
    CVMetalTextureCacheRef _textureCache;
    dispatch_queue_t _renderQueue;
    __weak CAMetalLayer *_metalLayer;
    CVPixelBufferRef _pendingPixelBuffer;
    CVPixelBufferRef _latestPixelBuffer;
    BOOL _hasPendingFrame;
    BOOL _needsRedraw;
    BOOL _renderQueueScheduled;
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

    // Main-thread AppKit UI, cursor, zero-throttle mouse & keyboard state:
    NSString *_deviceName;
    NSString *_sessionId;
    uint32_t _initialFps;
    BOOL _virtualDisplay;
    atomic_bool _windowScheduled;
    NSWindow *_window;
    NSView *_containerView;
    LPMetalStreamView *_streamView;
    NSLayoutConstraint *_streamTopConstraint;
    LPHudOverlayView *_hudView;
    NSArray<NSLayoutConstraint *> *_hudConstraints;
    BOOL _isFullscreen;
    BOOL _fullscreenHudVisible;
    NSTimer *_fullscreenHudAutoHideTimer;
    BOOL _pointerCaptured;
    BOOL _captureCursorHidden;
    BOOL _absCursorHidden;
    BOOL _mouseCoalescingDisabled;
    BOOL _pointerInsideStreamView;
    BOOL _pointerInVideoArea;
    BOOL _pointerOverHud;
    uint8_t _pressedMouseButtonsMask;
    double _relAccumX;
    double _relAccumY;
    double _scrollAccumX;
    double _scrollAccumY;
    BOOL _hasLastEmittedAbsMove;
    int32_t _lastEmittedAbsVideoX;
    int32_t _lastEmittedAbsVideoY;
    uint32_t _lastEmittedAbsVideoW;
    uint32_t _lastEmittedAbsVideoH;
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
- (void)emitStreamControlAction:(LPStreamControlAction)action
                           arg1:(uint32_t)arg1
                           arg2:(uint32_t)arg2
                           arg3:(uint32_t)arg3
                           arg4:(int32_t)arg4
                           arg5:(uint32_t)arg5;
- (void)syncStreamState:(LPStreamStateSnapshot)snapshot;
- (BOOL)canAcceptFileDrop;
- (void)emitFileDropPaths:(NSArray<NSString *> *)paths;
- (void)enqueueDecodedPixelBuffer:(CVPixelBufferRef)pixelBuffer;
- (uint64_t)renderedFrameCount;
- (void)updateDrawableSize:(CGSize)drawableSize forMetalLayer:(CAMetalLayer *)layer;
- (void)setCaptureCursorHiddenOnMainThread:(BOOL)hidden;
- (void)setMouseCoalescingDisabledOnMainThread:(BOOL)disabled;
- (void)refreshLocalCursorVisibilityOnMainThread;
- (void)updatePointerOverHudOnMainThread:(BOOL)overHud;
- (void)refreshCursorFromCurrentWindowMouseLocationOnMainThread;
- (void)setFullscreenHudVisibleOnMainThread:(BOOL)visible;
- (void)scheduleFullscreenHudAutoHideOnMainThread;
- (void)cancelFullscreenHudAutoHideOnMainThread;
- (void)resetPointerAccumulatorsOnMainThread;
- (void)emitAbsoluteMousePositionImmediateOnMainThread:(const LPRawInputEvent *)event
                                              mappedX:(int32_t)mappedX
                                              mappedY:(int32_t)mappedY;
- (void)setPointerCaptured:(BOOL)captured;
- (void)togglePointerCapture;
- (void)releasePointerCapture;
- (void)toggleFullscreen;
- (void)resizeWindowToActualSize;
- (void)handleHudCycleQuality;
- (void)handleHudToggleVirtualDisplay:(BOOL)enabled;
- (void)handleHudSetResolutionMode:(LPResolutionMode)mode
                             width:(uint32_t)width
                            height:(uint32_t)height
                    virtualDisplay:(int32_t)virtualDisplayTri
                               fps:(uint32_t)fpsOpt;
- (void)handleHudSetFps:(uint32_t)fps;
- (void)handleHudSetQualityMode:(LPStreamQualityMode)mode;
- (void)handleHudSetBitrateCustom:(BOOL)custom kbps:(uint32_t)kbps;
- (void)handleHudSetCodecPreference:(LPCodecPreference)pref;
- (void)handleHudSetColorMode:(LPColorMode)mode;
- (void)handleHudSetPrivacyMode:(LPPrivacyScreenMode)mode;
- (void)handleHudSetHostMuted:(BOOL)muted;
- (void)handleHudSetAutoLock:(BOOL)enabled;
- (void)handleHudToggleAudio:(BOOL)enabled;
- (void)handleHudToggleViewOnly:(BOOL)viewOnly;
- (void)handleHudToggleMouseLock;
- (void)handleHudSendCtrlAltDel;
- (void)handleHudOpenFileTransfer;
- (void)handleHudOpenTerminal;
- (void)handleHudOpenPortForwarding;
- (void)handleHudDisconnect;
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
// LPHudOverlayView Implementation (1:1 UU Remote macOS Windowed + Fullscreen Chrome)
// ============================================================================

@implementation LPHudOverlayView {
    NSString *_deviceName;
    uint32_t _codec;
    __weak NSView *_hostContainer;

    // Windowed 40pt fused titlebar controls
    LPTitleBarContainerView *_titleBarView;
    NSView *_titleBarHairline;
    NSTextField *_deviceNameLabel;
    LPHudButton *_shieldButton;
    LPDisplayTabView *_displayTabView;
    LPHudButton *_plusButton;
    LPConnectStateView *_connectStateView;
    LPHudButton *_mouseLockButton;
    LPHudButton *_audioButton;
    LPHudButton *_controlCenterButton;

    // Fullscreen draggable edge-snapping 44x44 floating ball
    LPFloatingBallView *_floatingBallView;

    // Optional bottom-right click-through dark monospace stats overlay
    LPStatsOverlayView *_statsOverlayView;

    // On-demand in-window floating cards (UU Security Status, Virtual Display Config & Network Stats Detail)
    NSView *_securityPopover;
    NSTextField *_secBadgeLabel;
    NSPopUpButton *_secPrivacyPopup;
    NSTextField *_secPrivacySubtitle;
    NSSwitch *_secHostMuteSwitch;
    NSTextField *_secHostMuteSubtitle;
    NSSwitch *_secAutoLockSwitch;
    NSTextField *_secAutoLockSubtitle;

    NSView *_virtualDisplayPopover;
    NSTextField *_vdStatusBadge;
    NSPopUpButton *_vdResModePopup;
    NSPopUpButton *_vdCustomResPopup;
    NSPopUpButton *_vdFpsPopup;
    NSTextField *_vdHintLabel;
    LPHudButton *_vdApplyButton;
    LPHudButton *_vdSwitchPhysicalButton;

    NSView *_statsPopover;
    NSTextField *_statsHeaderLatencyLabel;
    NSTextField *_statsFpsValue;
    NSTextField *_statsResValue;
    NSTextField *_statsBitrateValue;
    NSTextField *_statsElapsedValue;
    NSTextField *_statsCodecValue;
    NSTextField *_statsColorValue;
    NSTextField *_statsDisplayModeValue;
    NSTextField *_statsPrivacyValue;
    NSTextField *_statsAudioValue;
    LPHudButton *_statsPinOverlayButton;

    NSMenu *_activeMenu;
    NSTimer *_clockTimer;
    CFTimeInterval _sessionStartMonotonic;
    uint32_t _lastRtt;
    uint32_t _lastFps;
    uint32_t _targetFps;
    uint32_t _lastWidth;
    uint32_t _lastHeight;
    uint32_t _bitrateKbps;
    uint32_t _controllerWidth;
    uint32_t _controllerHeight;
    uint32_t _hostNativeWidth;
    uint32_t _hostNativeHeight;
    uint32_t _resolutionMode;
    BOOL _virtualDisplaySupported;
    uint32_t _qualityMode;
    BOOL _customBitrateEnabled;
    uint32_t _customBitrateKbps;
    uint32_t _codecPreference;
    uint32_t _colorMode;
    uint32_t _privacyMode;
    BOOL _hostMuted;
    BOOL _autoLockOnDisconnect;
    BOOL _reconfiguring;
    BOOL _hasTelemetry;
}

typedef struct LPResPreset {
    uint32_t w;
    uint32_t h;
    const char *label;
} LPResPreset;

static const LPResPreset kLPResPresets[] = {
    { 3840, 2160, "3840 × 2160 (4K UHD)" },
    { 2560, 1600, "2560 × 1600 (16:10)" },
    { 2560, 1440, "2560 × 1440 (2K QHD)" },
    { 1920, 1200, "1920 × 1200 (16:10)" },
    { 1920, 1080, "1920 × 1080 (1080P)" },
    { 1600,  900, "1600 × 900" },
    { 1280,  720, "1280 × 720 (720P)" },
};
static const size_t kLPResPresetCount = sizeof(kLPResPresets) / sizeof(kLPResPresets[0]);

static const uint32_t kLPFpsPresets[] = { 30, 60, 90, 120, 144, 240 };
static const size_t kLPFpsPresetCount = sizeof(kLPFpsPresets) / sizeof(kLPFpsPresets[0]);

static const uint32_t kLPBitratePresetsMbps[] = { 10, 20, 35, 50, 80, 100, 120, 150 };
static const size_t kLPBitratePresetCount = sizeof(kLPBitratePresetsMbps) / sizeof(kLPBitratePresetsMbps[0]);

static NSString *lp_color_mode_name(uint32_t mode) {
    switch (mode) {
        case LP_COLOR_TRUE_444: return @"真彩 (4:4:4)";
        case LP_COLOR_HDR10: return @"HDR (10-bit)";
        default: return @"常规色彩 (4:2:0)";
    }
}

static NSString *lp_privacy_mode_name(uint32_t mode) {
    switch (mode) {
        case LP_PRIVACY_BLANK_SCREEN: return @"黑屏防护";
        case LP_PRIVACY_CLOSE_DISPLAY: return @"关闭显示屏";
        default: return @"不启用";
    }
}

static NSString *lp_privacy_mode_subtitle(uint32_t mode) {
    switch (mode) {
        case LP_PRIVACY_BLANK_SCREEN: return @"被控端屏幕已防护，遮挡屏幕内容";
        case LP_PRIVACY_CLOSE_DISPLAY: return @"被控端屏幕已熄屏，彻底防护隐私";
        default: return @"被控端屏幕未防护，旁人可见";
    }
}

static NSString *lp_quality_mode_name(uint32_t mode) {
    switch (mode) {
        case LP_QUALITY_SMOOTH: return @"省流";
        case LP_QUALITY_HD: return @"高清";
        case LP_QUALITY_ULTRA_HD: return @"超清";
        case LP_QUALITY_BLURAY: return @"蓝光";
        case LP_QUALITY_ORIGINAL: return @"原画";
        default: return @"自动";
    }
}

static NSView *lp_make_hairline(NSColor *color) {
    NSView *line = [[NSView alloc] initWithFrame:NSZeroRect];
    line.translatesAutoresizingMaskIntoConstraints = NO;
    line.wantsLayer = YES;
    line.layer.backgroundColor = color.CGColor;
    [line.heightAnchor constraintEqualToConstant:1.0].active = YES;
    return line;
}

static NSTextField *lp_make_card_label(NSString *text, CGFloat size, NSFontWeight weight, NSColor *color) {
    NSTextField *lbl = [NSTextField labelWithString:text ?: @""];
    lbl.translatesAutoresizingMaskIntoConstraints = NO;
    lbl.font = [NSFont systemFontOfSize:size weight:weight];
    lbl.textColor = color;
    lbl.selectable = NO;
    return lbl;
}

static NSMenuItem *lp_make_menu_item(NSString *title, SEL action, id target, NSString *symbolName) {
    NSMenuItem *item = [[NSMenuItem alloc] initWithTitle:title action:action keyEquivalent:@""];
    item.target = target;
    if (symbolName != nil) {
        NSImage *img = lp_sf_symbol(symbolName, 13.5, NSFontWeightRegular);
        if (img != nil) {
            item.image = img;
        }
    }
    return item;
}

- (instancetype)initWithEngine:(LPPlayerEngine *)engine
                    deviceName:(NSString *)deviceName
                         codec:(uint32_t)codec
                      viewOnly:(BOOL)viewOnly
                virtualDisplay:(BOOL)virtualDisplay
                         width:(uint32_t)width
                        height:(uint32_t)height
                           fps:(uint32_t)fps {
    self = [super initWithFrame:NSZeroRect];
    if (self) {
        _engine = engine;
        _deviceName = deviceName.length > 0 ? [deviceName copy] : @"瞬连 LinkPulse";
        _codec = codec;
        _expanded = YES;
        _audioEnabled = YES;
        _viewOnly = viewOnly;
        _virtualDisplayEnabled = virtualDisplay;
        _pointerCaptured = NO;
        _isFullscreen = NO;
        _menuOpen = NO;
        _hideFloatingBallInFullscreen = NO;
        _showStatsOverlay = NO;
        _lastRtt = 0;
        _lastFps = fps;
        _targetFps = fps > 0 ? fps : 60;
        _lastWidth = width;
        _lastHeight = height;
        _bitrateKbps = 35000;
        uint32_t cw = 0, ch = 0;
        if (lp_native_primary_display_resolution(&cw, &ch)) {
            _controllerWidth = cw;
            _controllerHeight = ch;
        } else {
            _controllerWidth = width > 0 ? width : 1920;
            _controllerHeight = height > 0 ? height : 1080;
        }
        _hostNativeWidth = width > 0 ? width : 1920;
        _hostNativeHeight = height > 0 ? height : 1080;
        _resolutionMode = LP_RES_FOLLOW_CONTROLLER;
        _virtualDisplaySupported = YES;
        _qualityMode = LP_QUALITY_ULTRA_HD;
        _customBitrateEnabled = NO;
        _customBitrateKbps = 35000;
        _codecPreference = LP_CODEC_PREF_AUTO;
        _colorMode = LP_COLOR_STANDARD_420;
        _privacyMode = LP_PRIVACY_OFF;
        _hostMuted = YES;
        _autoLockOnDisconnect = NO;
        _reconfiguring = NO;
        _hasTelemetry = NO;
        _sessionStartMonotonic = CACurrentMediaTime();

        [self buildTitleBar];
        [self buildFloatingBall];
        [self buildStatsOverlay];
        [self refreshAllUI];

        __weak LPHudOverlayView *weakSelf = self;
        _clockTimer = [NSTimer scheduledTimerWithTimeInterval:1.0
                                                      repeats:YES
                                                        block:^(__unused NSTimer *t) {
            LPHudOverlayView *strong = weakSelf;
            if (strong != nil) {
                [strong handleClockTick];
            }
        }];
    }
    return self;
}

- (uint64_t)elapsedSeconds {
    CFTimeInterval delta = CACurrentMediaTime() - _sessionStartMonotonic;
    return delta > 0.0 ? (uint64_t)delta : 0ULL;
}

- (void)buildTitleBar {
    NSColor *barBg = [NSColor colorWithSRGBRed:0xEC / 255.0 green:0xEE / 255.0 blue:0xF2 / 255.0 alpha:1.0];
    NSColor *hairlineColor = [NSColor colorWithSRGBRed:0xDC / 255.0 green:0xDF / 255.0 blue:0xE6 / 255.0 alpha:1.0];
    NSColor *inkColor = [NSColor colorWithSRGBRed:0x1D / 255.0 green:0x1D / 255.0 blue:0x1F / 255.0 alpha:1.0];
    NSColor *hoverBg = [NSColor colorWithSRGBRed:0xE0 / 255.0 green:0xE3 / 255.0 blue:0xEB / 255.0 alpha:1.0];
    NSColor *activeBg = [NSColor colorWithSRGBRed:0xD4 / 255.0 green:0xD9 / 255.0 blue:0xE4 / 255.0 alpha:1.0];

    _titleBarView = [[LPTitleBarContainerView alloc] initWithFrame:NSZeroRect];
    _titleBarView.translatesAutoresizingMaskIntoConstraints = NO;
    _titleBarView.wantsLayer = YES;
    _titleBarView.layer.backgroundColor = barBg.CGColor;
    __weak LPHudOverlayView *weakSelf = self;
    _titleBarView.onBlankInteraction = ^{
        [weakSelf dismissActivePopovers];
    };

    _titleBarHairline = lp_make_hairline(hairlineColor);
    [_titleBarView addSubview:_titleBarHairline];

    // 1. Device Name label (starts cleanly after 78pt macOS traffic lights clear zone)
    _deviceNameLabel = [NSTextField labelWithString:_deviceName];
    _deviceNameLabel.translatesAutoresizingMaskIntoConstraints = NO;
    _deviceNameLabel.font = [NSFont systemFontOfSize:13.0 weight:NSFontWeightSemibold];
    _deviceNameLabel.textColor = inkColor;
    _deviceNameLabel.lineBreakMode = NSLineBreakByTruncatingTail;
    _deviceNameLabel.selectable = NO;
    [_deviceNameLabel setContentCompressionResistancePriority:NSLayoutPriorityDefaultLow forOrientation:NSLayoutConstraintOrientationHorizontal];
    [_titleBarView addSubview:_deviceNameLabel];

    // 2. Security Shield button (`WindowTabPrivacySecurityCell`)
    _shieldButton = [[LPHudButton alloc] initWithTitle:@"" target:self action:@selector(onShieldClicked:)];
    _shieldButton.hoverBgColor = hoverBg;
    _shieldButton.activeBgColor = activeBg;
    _shieldButton.imagePosition = NSImageOnly;
    _shieldButton.toolTip = @"安全状态（防窥模式、被控静音与自动锁屏）";
    [_titleBarView addSubview:_shieldButton];

    // 3. Chrome/UU-style Active Display Tab (`WindowTabCell`)
    _displayTabView = [[LPDisplayTabView alloc] initWithFrame:NSZeroRect];
    _displayTabView.toolTip = @"当前远程显示器（点击调整分辨率、跟随主控/被控端与虚拟屏）";
    _displayTabView.onLeftClick = ^(NSView *sender) {
        [weakSelf showDisplayQuickMenuAnchoredTo:sender event:nil];
    };
    _displayTabView.onRightClick = ^(NSView *sender, NSEvent *event) {
        [weakSelf showDisplayQuickMenuAnchoredTo:sender event:event];
    };
    [_titleBarView addSubview:_displayTabView];

    // 4. `+` Virtual Display config popover button (`icon_window_tab_plus`)
    _plusButton = [[LPHudButton alloc] initWithTitle:@"" target:self action:@selector(onPlusButtonClicked:)];
    _plusButton.hoverBgColor = hoverBg;
    _plusButton.activeBgColor = [NSColor colorWithSRGBRed:0xE4 / 255.0 green:0xEF / 255.0 blue:0xFF / 255.0 alpha:1.0];
    NSImage *plusImg = lp_sf_symbol(@"plus", 14.0, NSFontWeightMedium);
    if (plusImg != nil) {
        _plusButton.image = plusImg;
        _plusButton.imagePosition = NSImageOnly;
    } else {
        [_plusButton updateStyledTitle:@"+" fontSize:16.0 fontWeight:NSFontWeightMedium color:inkColor];
    }
    _plusButton.toolTip = @"配置独立虚拟屏（自定义分辨率、跟随主控/被控端与刷新率）";
    [_titleBarView addSubview:_plusButton];

    // 5. 3-Bar Signal Strength + Monospace Elapsed Timer (`ConnectStateView`)
    _connectStateView = [[LPConnectStateView alloc] initWithFrame:NSZeroRect];
    _connectStateView.toolTip = @"查看实时网络延时、帧率与编解码详情";
    _connectStateView.onClick = ^(__unused NSView *sender) {
        [weakSelf toggleStatsPopover];
    };
    [_titleBarView addSubview:_connectStateView];

    // 6. Right cluster: Mouse-Lock quick unlock pill (conditional) + Audio icon + 控制中心 button
    _mouseLockButton = [[LPHudButton alloc] initWithTitle:@"已锁定 · ⌃⌥⌘"
                                                   target:self
                                                   action:@selector(onMouseLockClicked:)];
    _mouseLockButton.normalBgColor = [NSColor colorWithSRGBRed:0xE6 / 255.0 green:0xF0 / 255.0 blue:0xFF / 255.0 alpha:1.0];
    _mouseLockButton.hoverBgColor = [NSColor colorWithSRGBRed:0xD6 / 255.0 green:0xE6 / 255.0 blue:0xFF / 255.0 alpha:1.0];
    _mouseLockButton.activeBgColor = _mouseLockButton.hoverBgColor;
    [_mouseLockButton updateStyledTitle:@"已锁定 · ⌃⌥⌘"
                               fontSize:11.5
                             fontWeight:NSFontWeightSemibold
                                  color:[NSColor colorWithSRGBRed:0x00 / 255.0 green:0x66 / 255.0 blue:0xCC / 255.0 alpha:1.0]];
    [_mouseLockButton refreshBackground];
    _mouseLockButton.hidden = YES;
    _mouseLockButton.toolTip = @"点击解锁鼠标（快捷键 ⌃⌥⌘，或长按 Esc）";
    [_titleBarView addSubview:_mouseLockButton];

    _audioButton = [[LPHudButton alloc] initWithTitle:@"" target:self action:@selector(onAudioClicked:)];
    _audioButton.hoverBgColor = hoverBg;
    _audioButton.activeBgColor = [NSColor colorWithSRGBRed:0xFE / 255.0 green:0xE2 / 255.0 blue:0xE2 / 255.0 alpha:1.0];
    _audioButton.imagePosition = NSImageOnly;
    _audioButton.toolTip = @"开关远程桌面声音";
    [_titleBarView addSubview:_audioButton];

    _controlCenterButton = [[LPHudButton alloc] initWithTitle:@" 控制中心"
                                                       target:self
                                                       action:@selector(onControlCenterClicked:)];
    _controlCenterButton.normalBgColor = [NSColor clearColor];
    _controlCenterButton.hoverBgColor = hoverBg;
    _controlCenterButton.activeBgColor = activeBg;
    _controlCenterButton.layer.cornerRadius = 8.0;
    NSImage *ccIcon = lp_sf_symbol(@"slider.horizontal.3", 13.0, NSFontWeightMedium);
    if (ccIcon != nil) {
        _controlCenterButton.image = ccIcon;
        _controlCenterButton.imagePosition = NSImageLeft;
        if (@available(macOS 10.14, *)) {
            _controlCenterButton.contentTintColor = inkColor;
        }
    }
    [_controlCenterButton updateStyledTitle:@" 控制中心" fontSize:12.5 fontWeight:NSFontWeightMedium color:inkColor];
    _controlCenterButton.toolTip = @"打开控制中心菜单（画质、窗口、声音、安全、外设、工具、全屏）";
    [_titleBarView addSubview:_controlCenterButton];

    [NSLayoutConstraint activateConstraints:@[
        [_titleBarView.heightAnchor constraintEqualToConstant:LP_TITLEBAR_HEIGHT_PT],

        [_titleBarHairline.leadingAnchor constraintEqualToAnchor:_titleBarView.leadingAnchor],
        [_titleBarHairline.trailingAnchor constraintEqualToAnchor:_titleBarView.trailingAnchor],
        [_titleBarHairline.bottomAnchor constraintEqualToAnchor:_titleBarView.bottomAnchor],

        [_deviceNameLabel.leadingAnchor constraintEqualToAnchor:_titleBarView.leadingAnchor constant:78.0],
        [_deviceNameLabel.centerYAnchor constraintEqualToAnchor:_titleBarView.centerYAnchor],
        [_deviceNameLabel.widthAnchor constraintLessThanOrEqualToConstant:150.0],

        [_shieldButton.leadingAnchor constraintEqualToAnchor:_deviceNameLabel.trailingAnchor constant:6.0],
        [_shieldButton.centerYAnchor constraintEqualToAnchor:_titleBarView.centerYAnchor],
        [_shieldButton.widthAnchor constraintEqualToConstant:26.0],
        [_shieldButton.heightAnchor constraintEqualToConstant:26.0],

        [_displayTabView.leadingAnchor constraintEqualToAnchor:_shieldButton.trailingAnchor constant:4.0],
        [_displayTabView.bottomAnchor constraintEqualToAnchor:_titleBarView.bottomAnchor],
        [_displayTabView.widthAnchor constraintGreaterThanOrEqualToConstant:136.0],
        [_displayTabView.widthAnchor constraintLessThanOrEqualToConstant:250.0],

        [_plusButton.leadingAnchor constraintEqualToAnchor:_displayTabView.trailingAnchor constant:2.0],
        [_plusButton.centerYAnchor constraintEqualToAnchor:_titleBarView.centerYAnchor],
        [_plusButton.widthAnchor constraintEqualToConstant:28.0],
        [_plusButton.heightAnchor constraintEqualToConstant:28.0],

        [_connectStateView.leadingAnchor constraintEqualToAnchor:_plusButton.trailingAnchor constant:4.0],
        [_connectStateView.centerYAnchor constraintEqualToAnchor:_titleBarView.centerYAnchor],

        [_controlCenterButton.trailingAnchor constraintEqualToAnchor:_titleBarView.trailingAnchor constant:-12.0],
        [_controlCenterButton.centerYAnchor constraintEqualToAnchor:_titleBarView.centerYAnchor],
        [_controlCenterButton.heightAnchor constraintEqualToConstant:28.0],
        [_controlCenterButton.widthAnchor constraintGreaterThanOrEqualToConstant:88.0],

        [_audioButton.trailingAnchor constraintEqualToAnchor:_controlCenterButton.leadingAnchor constant:-6.0],
        [_audioButton.centerYAnchor constraintEqualToAnchor:_titleBarView.centerYAnchor],
        [_audioButton.widthAnchor constraintEqualToConstant:28.0],
        [_audioButton.heightAnchor constraintEqualToConstant:28.0],

        [_mouseLockButton.trailingAnchor constraintEqualToAnchor:_audioButton.leadingAnchor constant:-6.0],
        [_mouseLockButton.centerYAnchor constraintEqualToAnchor:_titleBarView.centerYAnchor],
        [_mouseLockButton.heightAnchor constraintEqualToConstant:26.0],
        [_mouseLockButton.widthAnchor constraintGreaterThanOrEqualToConstant:94.0],

        [_connectStateView.trailingAnchor constraintLessThanOrEqualToAnchor:_audioButton.leadingAnchor constant:-12.0],
    ]];
}

- (void)buildFloatingBall {
    _floatingBallView = [[LPFloatingBallView alloc] initWithFrame:NSMakeRect(0.0, 0.0, LP_FLOATING_BALL_SIZE_PT, LP_FLOATING_BALL_SIZE_PT)];
    __weak LPHudOverlayView *weakSelf = self;
    _floatingBallView.onClicked = ^(LPFloatingBallView *ball) {
        [weakSelf showControlCenterMenuAnchoredTo:ball isFloatingBall:YES];
    };
    _floatingBallView.onHoverChanged = ^(BOOL hovering) {
        LPHudOverlayView *strong = weakSelf;
        if (strong == nil) return;
        [strong->_engine updatePointerOverHudOnMainThread:hovering];
        if (hovering) {
            [strong->_engine cancelFullscreenHudAutoHideOnMainThread];
        } else if (!strong->_menuOpen) {
            [strong->_engine scheduleFullscreenHudAutoHideOnMainThread];
        }
    };
    _floatingBallView.onDragEnded = ^(__unused LPFloatingBallEdge edge, __unused CGFloat percent) {
        LPHudOverlayView *strong = weakSelf;
        if (strong == nil) return;
        [strong relayoutFloatingBallInContainer:strong->_hostContainer];
        if (!strong->_menuOpen) {
            [strong->_engine scheduleFullscreenHudAutoHideOnMainThread];
        }
    };
}

- (void)buildStatsOverlay {
    _statsOverlayView = [[LPStatsOverlayView alloc] initWithFrame:NSZeroRect];
}

- (void)attachToContainerView:(NSView *)container {
    _hostContainer = container;
    if (container == nil) {
        return;
    }
    if (_titleBarView.superview != container) {
        [container addSubview:_titleBarView];
        [NSLayoutConstraint activateConstraints:@[
            [_titleBarView.topAnchor constraintEqualToAnchor:container.topAnchor],
            [_titleBarView.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
            [_titleBarView.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        ]];
    }
    [self syncStatsOverlayAttachment];
}

- (void)syncStatsOverlayAttachment {
    NSView *container = _hostContainer;
    if (container == nil || _statsOverlayView == nil) {
        return;
    }
    if (_showStatsOverlay) {
        if (_statsOverlayView.superview != container) {
            [container addSubview:_statsOverlayView];
            [NSLayoutConstraint activateConstraints:@[
                [_statsOverlayView.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-14.0],
                [_statsOverlayView.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-14.0],
            ]];
        }
        [self refreshStatsOverlayLines];
    } else if (_statsOverlayView.superview != nil) {
        [_statsOverlayView removeFromSuperview];
    }
}

- (void)relayoutFloatingBallInContainer:(NSView *)container {
    if (container == nil || _floatingBallView == nil) {
        return;
    }
    NSSize ps = container.bounds.size;
    if (ps.width < LP_FLOATING_BALL_SIZE_PT || ps.height < LP_FLOATING_BALL_SIZE_PT) {
        return;
    }
    CGFloat sz = LP_FLOATING_BALL_SIZE_PT;
    CGFloat x = 0.0;
    CGFloat y = 0.0;
    switch (_floatingBallView.snappedEdge) {
        case LPFloatingBallEdgeTop: {
            x = MIN(MAX(ps.width * _floatingBallView.edgePercent - sz * 0.5, 12.0), ps.width - sz - 12.0);
            y = ps.height - sz - 4.0;
            break;
        }
        case LPFloatingBallEdgeLeft: {
            x = 4.0;
            y = MIN(MAX(ps.height * _floatingBallView.edgePercent - sz * 0.5, 16.0), ps.height - sz - 16.0);
            break;
        }
        case LPFloatingBallEdgeRight: {
            x = ps.width - sz - 4.0;
            y = MIN(MAX(ps.height * _floatingBallView.edgePercent - sz * 0.5, 16.0), ps.height - sz - 16.0);
            break;
        }
    }
    _floatingBallView.frame = NSMakeRect(round(x), round(y), sz, sz);
}

- (void)setFloatingBallVisible:(BOOL)visible inContainer:(NSView *)container {
    if (container != nil) {
        _hostContainer = container;
    }
    NSView *target = _hostContainer;
    if (target == nil || _floatingBallView == nil) {
        return;
    }
    if (!visible) {
        if (_floatingBallView.superview != nil) {
            [_floatingBallView removeFromSuperview];
        }
    } else {
        if (_floatingBallView.superview != target) {
            [target addSubview:_floatingBallView];
        }
        [self relayoutFloatingBallInContainer:target];
        _floatingBallView.hidden = NO;
    }
}

- (BOOL)isPointInFullscreenRevealZone:(NSPoint)viewPt viewSize:(NSSize)viewSize {
    if (_hideFloatingBallInFullscreen || viewSize.width <= 0.0 || viewSize.height <= 0.0) {
        return NO;
    }
    // Always allow top edge (4pt) reveal, plus the snapped edge's 6pt hot band.
    if (viewPt.y <= 4.0) {
        return YES;
    }
    switch (_floatingBallView.snappedEdge) {
        case LPFloatingBallEdgeTop:
            return viewPt.y <= LP_FULLSCREEN_HUD_REVEAL_EDGE_PT;
        case LPFloatingBallEdgeLeft:
            return viewPt.x <= LP_FULLSCREEN_HUD_REVEAL_EDGE_PT;
        case LPFloatingBallEdgeRight:
            return viewPt.x >= (viewSize.width - LP_FULLSCREEN_HUD_REVEAL_EDGE_PT);
    }
    return NO;
}

- (void)toggleHideFloatingBallInFullscreen {
    _hideFloatingBallInFullscreen = !_hideFloatingBallInFullscreen;
    if (_isFullscreen) {
        if (_hideFloatingBallInFullscreen) {
            [_engine setFullscreenHudVisibleOnMainThread:NO];
        } else {
            [_engine setFullscreenHudVisibleOnMainThread:YES];
            [_engine scheduleFullscreenHudAutoHideOnMainThread];
        }
    }
}

- (BOOL)isWindowPointOverInteractiveHud:(NSPoint)winPt {
    NSView *container = _hostContainer;
    if (container == nil) {
        return NO;
    }
    NSPoint pt = [container convertPoint:winPt fromView:nil];
    if (_securityPopover != nil && _securityPopover.superview == container && NSPointInRect(pt, _securityPopover.frame)) {
        return YES;
    }
    if (_virtualDisplayPopover != nil && _virtualDisplayPopover.superview == container && NSPointInRect(pt, _virtualDisplayPopover.frame)) {
        return YES;
    }
    if (_statsPopover != nil && _statsPopover.superview == container && NSPointInRect(pt, _statsPopover.frame)) {
        return YES;
    }
    if (_titleBarView != nil && _titleBarView.superview == container && !_titleBarView.hidden && NSPointInRect(pt, _titleBarView.frame)) {
        return YES;
    }
    if (_floatingBallView != nil && _floatingBallView.superview == container && !_floatingBallView.hidden && NSPointInRect(pt, _floatingBallView.frame)) {
        return YES;
    }
    return NO;
}

// ============================================================================
// In-Window Popover Cards (UU Security Status, Virtual Display Config & Network Stats)
// ============================================================================

- (void)dismissActivePopovers {
    if (_securityPopover != nil && _securityPopover.superview != nil) {
        [_securityPopover removeFromSuperview];
    }
    if (_virtualDisplayPopover != nil && _virtualDisplayPopover.superview != nil) {
        [_virtualDisplayPopover removeFromSuperview];
    }
    if (_statsPopover != nil && _statsPopover.superview != nil) {
        [_statsPopover removeFromSuperview];
    }
    _shieldButton.lpHighlighted = NO;
    _plusButton.lpHighlighted = _virtualDisplayEnabled;
    _connectStateView.active = NO;
}

- (NSView *)makePopoverCardShellWithWidth:(CGFloat)width {
    NSView *card = [[NSView alloc] initWithFrame:NSZeroRect];
    card.translatesAutoresizingMaskIntoConstraints = NO;
    card.wantsLayer = YES;
    card.layer.backgroundColor = [NSColor whiteColor].CGColor;
    card.layer.cornerRadius = 14.0;
    card.layer.borderWidth = 1.0;
    card.layer.borderColor = [NSColor colorWithSRGBRed:0xE0 / 255.0 green:0xE0 / 255.0 blue:0xE0 / 255.0 alpha:1.0].CGColor;
    card.shadow = [[NSShadow alloc] init];
    card.layer.shadowColor = [NSColor colorWithWhite:0.0 alpha:0.20].CGColor;
    card.layer.shadowOpacity = 1.0;
    card.layer.shadowRadius = 16.0;
    card.layer.shadowOffset = NSMakeSize(0.0, -6.0);
    [card.widthAnchor constraintEqualToConstant:width].active = YES;
    return card;
}

- (void)toggleSecurityPopover {
    BOOL wasOpen = (_securityPopover != nil && _securityPopover.superview != nil);
    [self dismissActivePopovers];
    if (wasOpen || _isFullscreen || _hostContainer == nil) {
        return;
    }

    if (_securityPopover == nil) {
        NSColor *ink = [NSColor colorWithSRGBRed:0x1D / 255.0 green:0x1D / 255.0 blue:0x1F / 255.0 alpha:1.0];
        NSColor *muted = [NSColor colorWithSRGBRed:0x7A / 255.0 green:0x7A / 255.0 blue:0x7A / 255.0 alpha:1.0];
        NSColor *divColor = [NSColor colorWithSRGBRed:0xF0 / 255.0 green:0xF0 / 255.0 blue:0xF0 / 255.0 alpha:1.0];

        _securityPopover = [self makePopoverCardShellWithWidth:296.0];

        NSStackView *stack = [[NSStackView alloc] initWithFrame:NSZeroRect];
        stack.translatesAutoresizingMaskIntoConstraints = NO;
        stack.orientation = NSUserInterfaceLayoutOrientationVertical;
        stack.alignment = NSLayoutAttributeLeading;
        stack.spacing = 12.0;
        [_securityPopover addSubview:stack];

        // Header row: 安全状态 + UU status badge (`需关注` / `已防护`)
        NSView *hdr = [[NSView alloc] initWithFrame:NSZeroRect];
        hdr.translatesAutoresizingMaskIntoConstraints = NO;
        NSTextField *hdrTitle = lp_make_card_label(@"安全状态", 14.5, NSFontWeightSemibold, ink);
        _secBadgeLabel = lp_make_card_label(@" 需关注 ", 11.5, NSFontWeightSemibold,
            [NSColor colorWithSRGBRed:0xD9 / 255.0 green:0x77 / 255.0 blue:0x06 / 255.0 alpha:1.0]);
        _secBadgeLabel.wantsLayer = YES;
        _secBadgeLabel.layer.cornerRadius = 9.0;
        _secBadgeLabel.layer.masksToBounds = YES;
        [hdr addSubview:hdrTitle];
        [hdr addSubview:_secBadgeLabel];
        [NSLayoutConstraint activateConstraints:@[
            [hdr.widthAnchor constraintEqualToConstant:260.0],
            [hdr.heightAnchor constraintEqualToConstant:24.0],
            [hdrTitle.leadingAnchor constraintEqualToAnchor:hdr.leadingAnchor],
            [hdrTitle.centerYAnchor constraintEqualToAnchor:hdr.centerYAnchor],
            [_secBadgeLabel.trailingAnchor constraintEqualToAnchor:hdr.trailingAnchor],
            [_secBadgeLabel.centerYAnchor constraintEqualToAnchor:hdr.centerYAnchor],
        ]];
        [stack addArrangedSubview:hdr];

        NSView *div1 = lp_make_hairline(divColor);
        [div1.widthAnchor constraintEqualToConstant:260.0].active = YES;
        [stack addArrangedSubview:div1];

        // Row 1: 防窥模式 (`不启用` / `黑屏防护` / `关闭显示屏`) — 1:1 UU PrivacySecurityDetailView
        NSView *r1 = [[NSView alloc] initWithFrame:NSZeroRect];
        r1.translatesAutoresizingMaskIntoConstraints = NO;
        NSImageView *r1Icon = [NSImageView imageViewWithImage:lp_sf_symbol(@"eye.slash", 14.0, NSFontWeightRegular) ?: [[NSImage alloc] init]];
        r1Icon.translatesAutoresizingMaskIntoConstraints = NO;
        if (@available(macOS 10.14, *)) {
            r1Icon.contentTintColor = ink;
        }
        NSTextField *r1Title = lp_make_card_label(@"防窥模式", 13.0, NSFontWeightMedium, ink);
        _secPrivacyPopup = [[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
        _secPrivacyPopup.translatesAutoresizingMaskIntoConstraints = NO;
        _secPrivacyPopup.bordered = NO;
        _secPrivacyPopup.font = [NSFont systemFontOfSize:13.0 weight:NSFontWeightMedium];
        [_secPrivacyPopup addItemsWithTitles:@[@"不启用", @"黑屏防护", @"关闭显示屏"]];
        _secPrivacyPopup.target = self;
        _secPrivacyPopup.action = @selector(onSecPrivacyPopupChanged:);

        _secPrivacySubtitle = lp_make_card_label(@"被控端屏幕未防护，旁人可见", 11.5, NSFontWeightRegular, muted);
        _secPrivacySubtitle.maximumNumberOfLines = 2;
        _secPrivacySubtitle.lineBreakMode = NSLineBreakByWordWrapping;
        _secPrivacySubtitle.preferredMaxLayoutWidth = 228.0;

        [r1 addSubview:r1Icon];
        [r1 addSubview:r1Title];
        [r1 addSubview:_secPrivacyPopup];
        [r1 addSubview:_secPrivacySubtitle];
        [NSLayoutConstraint activateConstraints:@[
            [r1.widthAnchor constraintEqualToConstant:260.0],
            [r1.heightAnchor constraintGreaterThanOrEqualToConstant:44.0],
            [r1Icon.leadingAnchor constraintEqualToAnchor:r1.leadingAnchor],
            [r1Icon.topAnchor constraintEqualToAnchor:r1.topAnchor constant:2.0],
            [r1Icon.widthAnchor constraintEqualToConstant:16.0],
            [r1Icon.heightAnchor constraintEqualToConstant:16.0],
            [r1Title.leadingAnchor constraintEqualToAnchor:r1Icon.trailingAnchor constant:8.0],
            [r1Title.centerYAnchor constraintEqualToAnchor:r1Icon.centerYAnchor],
            [_secPrivacyPopup.trailingAnchor constraintEqualToAnchor:r1.trailingAnchor],
            [_secPrivacyPopup.centerYAnchor constraintEqualToAnchor:r1Title.centerYAnchor],
            [_secPrivacySubtitle.leadingAnchor constraintEqualToAnchor:r1Title.leadingAnchor],
            [_secPrivacySubtitle.trailingAnchor constraintEqualToAnchor:r1.trailingAnchor],
            [_secPrivacySubtitle.topAnchor constraintEqualToAnchor:r1Title.bottomAnchor constant:4.0],
            [_secPrivacySubtitle.bottomAnchor constraintEqualToAnchor:r1.bottomAnchor],
        ]];
        [stack addArrangedSubview:r1];

        NSView *div2 = lp_make_hairline(divColor);
        [div2.widthAnchor constraintEqualToConstant:260.0].active = YES;
        [stack addArrangedSubview:div2];

        // Row 2: 被控静音 (`已静音` / `已外放`)
        NSView *r2 = [[NSView alloc] initWithFrame:NSZeroRect];
        r2.translatesAutoresizingMaskIntoConstraints = NO;
        NSImageView *r2Icon = [NSImageView imageViewWithImage:lp_sf_symbol(@"speaker.slash", 14.0, NSFontWeightRegular) ?: [[NSImage alloc] init]];
        r2Icon.translatesAutoresizingMaskIntoConstraints = NO;
        if (@available(macOS 10.14, *)) {
            r2Icon.contentTintColor = ink;
        }
        NSTextField *r2Title = lp_make_card_label(@"被控静音", 13.0, NSFontWeightMedium, ink);
        _secHostMuteSubtitle = lp_make_card_label(@"已静音", 11.5, NSFontWeightRegular, muted);
        _secHostMuteSwitch = [[NSSwitch alloc] initWithFrame:NSZeroRect];
        _secHostMuteSwitch.translatesAutoresizingMaskIntoConstraints = NO;
        _secHostMuteSwitch.target = self;
        _secHostMuteSwitch.action = @selector(onSecHostMuteSwitchChanged:);
        [r2 addSubview:r2Icon];
        [r2 addSubview:r2Title];
        [r2 addSubview:_secHostMuteSubtitle];
        [r2 addSubview:_secHostMuteSwitch];
        [NSLayoutConstraint activateConstraints:@[
            [r2.widthAnchor constraintEqualToConstant:260.0],
            [r2.heightAnchor constraintEqualToConstant:36.0],
            [r2Icon.leadingAnchor constraintEqualToAnchor:r2.leadingAnchor],
            [r2Icon.topAnchor constraintEqualToAnchor:r2.topAnchor constant:2.0],
            [r2Icon.widthAnchor constraintEqualToConstant:16.0],
            [r2Icon.heightAnchor constraintEqualToConstant:16.0],
            [r2Title.leadingAnchor constraintEqualToAnchor:r2Icon.trailingAnchor constant:8.0],
            [r2Title.topAnchor constraintEqualToAnchor:r2.topAnchor],
            [_secHostMuteSubtitle.leadingAnchor constraintEqualToAnchor:r2Title.leadingAnchor],
            [_secHostMuteSubtitle.bottomAnchor constraintEqualToAnchor:r2.bottomAnchor],
            [_secHostMuteSwitch.trailingAnchor constraintEqualToAnchor:r2.trailingAnchor],
            [_secHostMuteSwitch.centerYAnchor constraintEqualToAnchor:r2.centerYAnchor],
        ]];
        [stack addArrangedSubview:r2];

        NSView *div3 = lp_make_hairline(divColor);
        [div3.widthAnchor constraintEqualToConstant:260.0].active = YES;
        [stack addArrangedSubview:div3];

        // Row 3: 自动锁屏 (`未开启` / `结束远程自动锁屏`)
        NSView *r3 = [[NSView alloc] initWithFrame:NSZeroRect];
        r3.translatesAutoresizingMaskIntoConstraints = NO;
        NSImageView *r3Icon = [NSImageView imageViewWithImage:lp_sf_symbol(@"lock", 14.0, NSFontWeightRegular) ?: [[NSImage alloc] init]];
        r3Icon.translatesAutoresizingMaskIntoConstraints = NO;
        if (@available(macOS 10.14, *)) {
            r3Icon.contentTintColor = ink;
        }
        NSTextField *r3Title = lp_make_card_label(@"自动锁屏", 13.0, NSFontWeightMedium, ink);
        _secAutoLockSubtitle = lp_make_card_label(@"未开启", 11.5, NSFontWeightRegular, muted);
        _secAutoLockSwitch = [[NSSwitch alloc] initWithFrame:NSZeroRect];
        _secAutoLockSwitch.translatesAutoresizingMaskIntoConstraints = NO;
        _secAutoLockSwitch.target = self;
        _secAutoLockSwitch.action = @selector(onSecAutoLockSwitchChanged:);
        [r3 addSubview:r3Icon];
        [r3 addSubview:r3Title];
        [r3 addSubview:_secAutoLockSubtitle];
        [r3 addSubview:_secAutoLockSwitch];
        [NSLayoutConstraint activateConstraints:@[
            [r3.widthAnchor constraintEqualToConstant:260.0],
            [r3.heightAnchor constraintEqualToConstant:36.0],
            [r3Icon.leadingAnchor constraintEqualToAnchor:r3.leadingAnchor],
            [r3Icon.topAnchor constraintEqualToAnchor:r3.topAnchor constant:2.0],
            [r3Icon.widthAnchor constraintEqualToConstant:16.0],
            [r3Icon.heightAnchor constraintEqualToConstant:16.0],
            [r3Title.leadingAnchor constraintEqualToAnchor:r3Icon.trailingAnchor constant:8.0],
            [r3Title.topAnchor constraintEqualToAnchor:r3.topAnchor],
            [_secAutoLockSubtitle.leadingAnchor constraintEqualToAnchor:r3Title.leadingAnchor],
            [_secAutoLockSubtitle.bottomAnchor constraintEqualToAnchor:r3.bottomAnchor],
            [_secAutoLockSwitch.trailingAnchor constraintEqualToAnchor:r3.trailingAnchor],
            [_secAutoLockSwitch.centerYAnchor constraintEqualToAnchor:r3.centerYAnchor],
        ]];
        [stack addArrangedSubview:r3];

        [NSLayoutConstraint activateConstraints:@[
            [stack.leadingAnchor constraintEqualToAnchor:_securityPopover.leadingAnchor constant:18.0],
            [stack.trailingAnchor constraintEqualToAnchor:_securityPopover.trailingAnchor constant:-18.0],
            [stack.topAnchor constraintEqualToAnchor:_securityPopover.topAnchor constant:16.0],
            [stack.bottomAnchor constraintEqualToAnchor:_securityPopover.bottomAnchor constant:-16.0],
        ]];
    }

    [self refreshSecurityPopoverValues];
    [_hostContainer addSubview:_securityPopover];
    CGFloat anchorX = MAX(14.0, _shieldButton.frame.origin.x - 42.0);
    [NSLayoutConstraint activateConstraints:@[
        [_securityPopover.topAnchor constraintEqualToAnchor:_hostContainer.topAnchor constant:LP_TITLEBAR_HEIGHT_PT + 6.0],
        [_securityPopover.leadingAnchor constraintEqualToAnchor:_hostContainer.leadingAnchor constant:anchorX],
    ]];
    _shieldButton.lpHighlighted = YES;
}

- (void)refreshSecurityPopoverValues {
    if (_securityPopover == nil) {
        return;
    }
    NSInteger idx = (NSInteger)MIN(_privacyMode, (uint32_t)LP_PRIVACY_CLOSE_DISPLAY);
    [_secPrivacyPopup selectItemAtIndex:idx];
    _secPrivacySubtitle.stringValue = lp_privacy_mode_subtitle(_privacyMode);

    _secHostMuteSwitch.state = _hostMuted ? NSControlStateValueOn : NSControlStateValueOff;
    _secHostMuteSubtitle.stringValue = _hostMuted ? @"已静音" : @"已外放";

    _secAutoLockSwitch.state = _autoLockOnDisconnect ? NSControlStateValueOn : NSControlStateValueOff;
    _secAutoLockSubtitle.stringValue = _autoLockOnDisconnect ? @"结束远程自动锁屏" : @"未开启";

    if (_privacyMode != LP_PRIVACY_OFF) {
        _secBadgeLabel.stringValue = @" 已防护 ";
        _secBadgeLabel.textColor = [NSColor colorWithSRGBRed:0x15 / 255.0 green:0x80 / 255.0 blue:0x3D / 255.0 alpha:1.0];
        _secBadgeLabel.layer.backgroundColor = [NSColor colorWithSRGBRed:0xEC / 255.0 green:0xFD / 255.0 blue:0xF3 / 255.0 alpha:1.0].CGColor;
    } else {
        _secBadgeLabel.stringValue = @" 需关注 ";
        _secBadgeLabel.textColor = [NSColor colorWithSRGBRed:0xD9 / 255.0 green:0x77 / 255.0 blue:0x06 / 255.0 alpha:1.0];
        _secBadgeLabel.layer.backgroundColor = [NSColor colorWithSRGBRed:0xFF / 255.0 green:0xF4 / 255.0 blue:0xE5 / 255.0 alpha:1.0].CGColor;
    }
}

// ============================================================================
// Virtual Display Configuration Popover (`+` button)
// ============================================================================

- (void)toggleVirtualDisplayPopover {
    BOOL wasOpen = (_virtualDisplayPopover != nil && _virtualDisplayPopover.superview != nil);
    [self dismissActivePopovers];
    if (wasOpen || _isFullscreen || _hostContainer == nil) {
        return;
    }

    if (_virtualDisplayPopover == nil) {
        NSColor *ink = [NSColor colorWithSRGBRed:0x1D / 255.0 green:0x1D / 255.0 blue:0x1F / 255.0 alpha:1.0];
        NSColor *muted = [NSColor colorWithSRGBRed:0x7A / 255.0 green:0x7A / 255.0 blue:0x7A / 255.0 alpha:1.0];
        NSColor *divColor = [NSColor colorWithSRGBRed:0xF0 / 255.0 green:0xF0 / 255.0 blue:0xF0 / 255.0 alpha:1.0];
        NSColor *accent = [NSColor colorWithSRGBRed:0x00 / 255.0 green:0x66 / 255.0 blue:0xCC / 255.0 alpha:1.0];

        _virtualDisplayPopover = [self makePopoverCardShellWithWidth:316.0];
        NSStackView *stack = [[NSStackView alloc] initWithFrame:NSZeroRect];
        stack.translatesAutoresizingMaskIntoConstraints = NO;
        stack.orientation = NSUserInterfaceLayoutOrientationVertical;
        stack.alignment = NSLayoutAttributeLeading;
        stack.spacing = 10.0;
        [_virtualDisplayPopover addSubview:stack];

        // Header
        NSView *hdr = [[NSView alloc] initWithFrame:NSZeroRect];
        hdr.translatesAutoresizingMaskIntoConstraints = NO;
        NSTextField *hdrTitle = lp_make_card_label(@"独立虚拟屏与分辨率", 14.5, NSFontWeightSemibold, ink);
        _vdStatusBadge = lp_make_card_label(@" 未启用 ", 11.5, NSFontWeightSemibold, muted);
        _vdStatusBadge.wantsLayer = YES;
        _vdStatusBadge.layer.cornerRadius = 9.0;
        _vdStatusBadge.layer.masksToBounds = YES;
        [hdr addSubview:hdrTitle];
        [hdr addSubview:_vdStatusBadge];
        [NSLayoutConstraint activateConstraints:@[
            [hdr.widthAnchor constraintEqualToConstant:280.0],
            [hdr.heightAnchor constraintEqualToConstant:24.0],
            [hdrTitle.leadingAnchor constraintEqualToAnchor:hdr.leadingAnchor],
            [hdrTitle.centerYAnchor constraintEqualToAnchor:hdr.centerYAnchor],
            [_vdStatusBadge.trailingAnchor constraintEqualToAnchor:hdr.trailingAnchor],
            [_vdStatusBadge.centerYAnchor constraintEqualToAnchor:hdr.centerYAnchor],
        ]];
        [stack addArrangedSubview:hdr];

        NSView *div1 = lp_make_hairline(divColor);
        [div1.widthAnchor constraintEqualToConstant:280.0].active = YES;
        [stack addArrangedSubview:div1];

        // Row 1: Resolution Mode (`跟随主控端` / `跟随被控端` / `自定义分辨率`)
        NSView *r1 = [[NSView alloc] initWithFrame:NSZeroRect];
        r1.translatesAutoresizingMaskIntoConstraints = NO;
        NSTextField *r1Lbl = lp_make_card_label(@"分辨率模式", 12.5, NSFontWeightMedium, ink);
        _vdResModePopup = [[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
        _vdResModePopup.translatesAutoresizingMaskIntoConstraints = NO;
        _vdResModePopup.controlSize = NSControlSizeSmall;
        _vdResModePopup.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightRegular];
        _vdResModePopup.target = self;
        _vdResModePopup.action = @selector(onVdResModeChanged:);
        [r1 addSubview:r1Lbl];
        [r1 addSubview:_vdResModePopup];
        [NSLayoutConstraint activateConstraints:@[
            [r1.widthAnchor constraintEqualToConstant:280.0],
            [r1.heightAnchor constraintEqualToConstant:26.0],
            [r1Lbl.leadingAnchor constraintEqualToAnchor:r1.leadingAnchor],
            [r1Lbl.centerYAnchor constraintEqualToAnchor:r1.centerYAnchor],
            [_vdResModePopup.trailingAnchor constraintEqualToAnchor:r1.trailingAnchor],
            [_vdResModePopup.centerYAnchor constraintEqualToAnchor:r1.centerYAnchor],
            [_vdResModePopup.widthAnchor constraintEqualToConstant:194.0],
        ]];
        [stack addArrangedSubview:r1];

        // Row 2: Custom Resolution picker
        NSView *r2 = [[NSView alloc] initWithFrame:NSZeroRect];
        r2.translatesAutoresizingMaskIntoConstraints = NO;
        NSTextField *r2Lbl = lp_make_card_label(@"自定义分辨率", 12.5, NSFontWeightMedium, ink);
        _vdCustomResPopup = [[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
        _vdCustomResPopup.translatesAutoresizingMaskIntoConstraints = NO;
        _vdCustomResPopup.controlSize = NSControlSizeSmall;
        _vdCustomResPopup.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightRegular];
        for (size_t i = 0; i < kLPResPresetCount; i++) {
            [_vdCustomResPopup addItemWithTitle:[NSString stringWithUTF8String:kLPResPresets[i].label]];
        }
        [r2 addSubview:r2Lbl];
        [r2 addSubview:_vdCustomResPopup];
        [NSLayoutConstraint activateConstraints:@[
            [r2.widthAnchor constraintEqualToConstant:280.0],
            [r2.heightAnchor constraintEqualToConstant:26.0],
            [r2Lbl.leadingAnchor constraintEqualToAnchor:r2.leadingAnchor],
            [r2Lbl.centerYAnchor constraintEqualToAnchor:r2.centerYAnchor],
            [_vdCustomResPopup.trailingAnchor constraintEqualToAnchor:r2.trailingAnchor],
            [_vdCustomResPopup.centerYAnchor constraintEqualToAnchor:r2.centerYAnchor],
            [_vdCustomResPopup.widthAnchor constraintEqualToConstant:194.0],
        ]];
        [stack addArrangedSubview:r2];

        // Row 3: Refresh Rate picker
        NSView *r3 = [[NSView alloc] initWithFrame:NSZeroRect];
        r3.translatesAutoresizingMaskIntoConstraints = NO;
        NSTextField *r3Lbl = lp_make_card_label(@"刷新率上限", 12.5, NSFontWeightMedium, ink);
        _vdFpsPopup = [[NSPopUpButton alloc] initWithFrame:NSZeroRect pullsDown:NO];
        _vdFpsPopup.translatesAutoresizingMaskIntoConstraints = NO;
        _vdFpsPopup.controlSize = NSControlSizeSmall;
        _vdFpsPopup.font = [NSFont systemFontOfSize:12.0 weight:NSFontWeightRegular];
        for (size_t i = 0; i < kLPFpsPresetCount; i++) {
            uint32_t hz = kLPFpsPresets[i];
            NSString *title = (hz == 60)
                ? @"60 Hz (推荐)"
                : [NSString stringWithFormat:@"%u Hz", hz];
            [_vdFpsPopup addItemWithTitle:title];
        }
        [r3 addSubview:r3Lbl];
        [r3 addSubview:_vdFpsPopup];
        [NSLayoutConstraint activateConstraints:@[
            [r3.widthAnchor constraintEqualToConstant:280.0],
            [r3.heightAnchor constraintEqualToConstant:26.0],
            [r3Lbl.leadingAnchor constraintEqualToAnchor:r3.leadingAnchor],
            [r3Lbl.centerYAnchor constraintEqualToAnchor:r3.centerYAnchor],
            [_vdFpsPopup.trailingAnchor constraintEqualToAnchor:r3.trailingAnchor],
            [_vdFpsPopup.centerYAnchor constraintEqualToAnchor:r3.centerYAnchor],
            [_vdFpsPopup.widthAnchor constraintEqualToConstant:194.0],
        ]];
        [stack addArrangedSubview:r3];

        _vdHintLabel = lp_make_card_label(@"独立虚拟屏可自由设定分辨率与刷新率，不改变物理屏布局", 11.0, NSFontWeightRegular, muted);
        _vdHintLabel.maximumNumberOfLines = 2;
        _vdHintLabel.lineBreakMode = NSLineBreakByWordWrapping;
        _vdHintLabel.preferredMaxLayoutWidth = 280.0;
        [stack addArrangedSubview:_vdHintLabel];

        NSView *div2 = lp_make_hairline(divColor);
        [div2.widthAnchor constraintEqualToConstant:280.0].active = YES;
        [stack addArrangedSubview:div2];

        // Footer CTA buttons
        NSView *footer = [[NSView alloc] initWithFrame:NSZeroRect];
        footer.translatesAutoresizingMaskIntoConstraints = NO;
        _vdSwitchPhysicalButton = [[LPHudButton alloc] initWithTitle:@"切回物理屏"
                                                              target:self
                                                              action:@selector(onVdSwitchPhysicalClicked:)];
        _vdSwitchPhysicalButton.normalBgColor = [NSColor colorWithSRGBRed:0xF5 / 255.0 green:0xF5 / 255.0 blue:0xF7 / 255.0 alpha:1.0];
        _vdSwitchPhysicalButton.hoverBgColor = [NSColor colorWithSRGBRed:0xE5 / 255.0 green:0xE7 / 255.0 blue:0xEC / 255.0 alpha:1.0];
        _vdSwitchPhysicalButton.layer.cornerRadius = 14.0;
        [_vdSwitchPhysicalButton updateStyledTitle:@"切回物理屏" fontSize:12.0 fontWeight:NSFontWeightMedium color:ink];

        _vdApplyButton = [[LPHudButton alloc] initWithTitle:@"启用虚拟屏并应用"
                                                     target:self
                                                     action:@selector(onVdApplyClicked:)];
        _vdApplyButton.normalBgColor = accent;
        _vdApplyButton.hoverBgColor = [NSColor colorWithSRGBRed:0x00 / 255.0 green:0x55 / 255.0 blue:0xB3 / 255.0 alpha:1.0];
        _vdApplyButton.layer.cornerRadius = 14.0;
        [_vdApplyButton updateStyledTitle:@"启用虚拟屏并应用" fontSize:12.0 fontWeight:NSFontWeightSemibold color:[NSColor whiteColor]];
        [_vdApplyButton refreshBackground];

        [footer addSubview:_vdSwitchPhysicalButton];
        [footer addSubview:_vdApplyButton];
        [NSLayoutConstraint activateConstraints:@[
            [footer.widthAnchor constraintEqualToConstant:280.0],
            [footer.heightAnchor constraintEqualToConstant:30.0],
            [_vdSwitchPhysicalButton.leadingAnchor constraintEqualToAnchor:footer.leadingAnchor],
            [_vdSwitchPhysicalButton.centerYAnchor constraintEqualToAnchor:footer.centerYAnchor],
            [_vdSwitchPhysicalButton.heightAnchor constraintEqualToConstant:28.0],
            [_vdSwitchPhysicalButton.widthAnchor constraintEqualToConstant:94.0],
            [_vdApplyButton.trailingAnchor constraintEqualToAnchor:footer.trailingAnchor],
            [_vdApplyButton.centerYAnchor constraintEqualToAnchor:footer.centerYAnchor],
            [_vdApplyButton.heightAnchor constraintEqualToConstant:28.0],
            [_vdApplyButton.widthAnchor constraintGreaterThanOrEqualToConstant:136.0],
        ]];
        [stack addArrangedSubview:footer];

        [NSLayoutConstraint activateConstraints:@[
            [stack.leadingAnchor constraintEqualToAnchor:_virtualDisplayPopover.leadingAnchor constant:18.0],
            [stack.trailingAnchor constraintEqualToAnchor:_virtualDisplayPopover.trailingAnchor constant:-18.0],
            [stack.topAnchor constraintEqualToAnchor:_virtualDisplayPopover.topAnchor constant:16.0],
            [stack.bottomAnchor constraintEqualToAnchor:_virtualDisplayPopover.bottomAnchor constant:-16.0],
        ]];
    }

    [self refreshVirtualDisplayPopoverValues];
    [_hostContainer addSubview:_virtualDisplayPopover];
    CGFloat maxX = MAX(14.0, _hostContainer.bounds.size.width - 330.0);
    CGFloat anchorX = MIN(MAX(14.0, _plusButton.frame.origin.x - 40.0), maxX);
    [NSLayoutConstraint activateConstraints:@[
        [_virtualDisplayPopover.topAnchor constraintEqualToAnchor:_hostContainer.topAnchor constant:LP_TITLEBAR_HEIGHT_PT + 6.0],
        [_virtualDisplayPopover.leadingAnchor constraintEqualToAnchor:_hostContainer.leadingAnchor constant:anchorX],
    ]];
    _plusButton.lpHighlighted = YES;
}

- (void)refreshVirtualDisplayPopoverValues {
    if (_virtualDisplayPopover == nil) {
        return;
    }
    NSInteger savedMode = (NSInteger)MIN(_resolutionMode, (uint32_t)LP_RES_CUSTOM);
    [_vdResModePopup removeAllItems];
    [_vdResModePopup addItemWithTitle:[NSString stringWithFormat:@"跟随主控端 (%u×%u)", _controllerWidth, _controllerHeight]];
    [_vdResModePopup addItemWithTitle:[NSString stringWithFormat:@"跟随被控端 (%u×%u)", _hostNativeWidth, _hostNativeHeight]];
    [_vdResModePopup addItemWithTitle:@"自定义分辨率"];
    [_vdResModePopup selectItemAtIndex:savedMode];

    NSInteger matchedRes = 4; // default 1920x1080
    for (size_t i = 0; i < kLPResPresetCount; i++) {
        if (kLPResPresets[i].w == _lastWidth && kLPResPresets[i].h == _lastHeight) {
            matchedRes = (NSInteger)i;
            break;
        }
    }
    [_vdCustomResPopup selectItemAtIndex:matchedRes];
    _vdCustomResPopup.enabled = (savedMode == LP_RES_CUSTOM);

    NSInteger matchedFps = 1; // default 60Hz
    for (size_t i = 0; i < kLPFpsPresetCount; i++) {
        if (kLPFpsPresets[i] == _targetFps) {
            matchedFps = (NSInteger)i;
            break;
        }
    }
    [_vdFpsPopup selectItemAtIndex:matchedFps];

    if (_virtualDisplayEnabled) {
        _vdStatusBadge.stringValue = @" 已启用 ";
        _vdStatusBadge.textColor = [NSColor colorWithSRGBRed:0x00 / 255.0 green:0x66 / 255.0 blue:0xCC / 255.0 alpha:1.0];
        _vdStatusBadge.layer.backgroundColor = [NSColor colorWithSRGBRed:0xE8 / 255.0 green:0xF2 / 255.0 blue:0xFF / 255.0 alpha:1.0].CGColor;
        [_vdApplyButton updateStyledTitle:@"应用虚拟屏配置" fontSize:12.0 fontWeight:NSFontWeightSemibold color:[NSColor whiteColor]];
        _vdSwitchPhysicalButton.hidden = NO;
        _vdHintLabel.stringValue = @"当前正在使用独立虚拟屏，调整参数后点击应用即实时生效";
    } else if (!_virtualDisplaySupported) {
        _vdStatusBadge.stringValue = @" 主机未就绪 ";
        _vdStatusBadge.textColor = [NSColor colorWithSRGBRed:0xD9 / 255.0 green:0x77 / 255.0 blue:0x06 / 255.0 alpha:1.0];
        _vdStatusBadge.layer.backgroundColor = [NSColor colorWithSRGBRed:0xFF / 255.0 green:0xF4 / 255.0 blue:0xE5 / 255.0 alpha:1.0].CGColor;
        [_vdApplyButton updateStyledTitle:@"应用到物理屏" fontSize:12.0 fontWeight:NSFontWeightSemibold color:[NSColor whiteColor]];
        _vdSwitchPhysicalButton.hidden = YES;
        _vdHintLabel.stringValue = @"目标主机暂未启用虚拟屏驱动，可先直接调整当前物理屏分辨率";
    } else {
        _vdStatusBadge.stringValue = @" 未启用 ";
        _vdStatusBadge.textColor = [NSColor colorWithSRGBRed:0x6E / 255.0 green:0x6E / 255.0 blue:0x73 / 255.0 alpha:1.0];
        _vdStatusBadge.layer.backgroundColor = [NSColor colorWithSRGBRed:0xF0 / 255.0 green:0xF1 / 255.0 blue:0xF5 / 255.0 alpha:1.0].CGColor;
        [_vdApplyButton updateStyledTitle:@"启用虚拟屏并应用" fontSize:12.0 fontWeight:NSFontWeightSemibold color:[NSColor whiteColor]];
        _vdSwitchPhysicalButton.hidden = YES;
        _vdHintLabel.stringValue = @"独立虚拟屏可自由设定分辨率与刷新率，支持跟随主控或被控端";
    }
    [_vdApplyButton refreshBackground];
    [_vdSwitchPhysicalButton refreshBackground];
}

- (NSView *)makeStatsRowWithKey:(NSString *)key valueLabelOut:(NSTextField * __strong *)outVal {
    NSColor *ink = [NSColor colorWithSRGBRed:0x1D / 255.0 green:0x1D / 255.0 blue:0x1F / 255.0 alpha:1.0];
    NSColor *muted = [NSColor colorWithSRGBRed:0x7A / 255.0 green:0x7A / 255.0 blue:0x7A / 255.0 alpha:1.0];
    NSView *row = [[NSView alloc] initWithFrame:NSZeroRect];
    row.translatesAutoresizingMaskIntoConstraints = NO;
    NSTextField *k = lp_make_card_label(key, 12.5, NSFontWeightRegular, muted);
    NSTextField *v = lp_make_card_label(@"--", 12.5, NSFontWeightMedium, ink);
    v.font = [NSFont monospacedDigitSystemFontOfSize:12.5 weight:NSFontWeightMedium];
    v.alignment = NSTextAlignmentRight;
    [row addSubview:k];
    [row addSubview:v];
    [NSLayoutConstraint activateConstraints:@[
        [row.widthAnchor constraintEqualToConstant:252.0],
        [row.heightAnchor constraintEqualToConstant:20.0],
        [k.leadingAnchor constraintEqualToAnchor:row.leadingAnchor],
        [k.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
        [v.trailingAnchor constraintEqualToAnchor:row.trailingAnchor],
        [v.centerYAnchor constraintEqualToAnchor:row.centerYAnchor],
    ]];
    if (outVal != NULL) {
        *outVal = v;
    }
    return row;
}

- (void)toggleStatsPopover {
    BOOL wasOpen = (_statsPopover != nil && _statsPopover.superview != nil);
    [self dismissActivePopovers];
    if (wasOpen || _isFullscreen || _hostContainer == nil) {
        return;
    }

    if (_statsPopover == nil) {
        NSColor *ink = [NSColor colorWithSRGBRed:0x1D / 255.0 green:0x1D / 255.0 blue:0x1F / 255.0 alpha:1.0];
        NSColor *divColor = [NSColor colorWithSRGBRed:0xF0 / 255.0 green:0xF0 / 255.0 blue:0xF0 / 255.0 alpha:1.0];

        _statsPopover = [self makePopoverCardShellWithWidth:288.0];
        NSStackView *stack = [[NSStackView alloc] initWithFrame:NSZeroRect];
        stack.translatesAutoresizingMaskIntoConstraints = NO;
        stack.orientation = NSUserInterfaceLayoutOrientationVertical;
        stack.alignment = NSLayoutAttributeLeading;
        stack.spacing = 8.0;
        [_statsPopover addSubview:stack];

        _statsHeaderLatencyLabel = lp_make_card_label(@"网络延时：-- ms", 14.5, NSFontWeightSemibold, ink);
        [stack addArrangedSubview:_statsHeaderLatencyLabel];

        NSView *div1 = lp_make_hairline(divColor);
        [div1.widthAnchor constraintEqualToConstant:252.0].active = YES;
        [stack addArrangedSubview:div1];

        [stack addArrangedSubview:[self makeStatsRowWithKey:@"帧率" valueLabelOut:&_statsFpsValue]];
        [stack addArrangedSubview:[self makeStatsRowWithKey:@"分辨率" valueLabelOut:&_statsResValue]];
        [stack addArrangedSubview:[self makeStatsRowWithKey:@"目标码率" valueLabelOut:&_statsBitrateValue]];
        [stack addArrangedSubview:[self makeStatsRowWithKey:@"连接时长" valueLabelOut:&_statsElapsedValue]];

        NSView *div2 = lp_make_hairline(divColor);
        [div2.widthAnchor constraintEqualToConstant:252.0].active = YES;
        [stack addArrangedSubview:div2];

        NSTextField *renderVal = nil;
        [stack addArrangedSubview:[self makeStatsRowWithKey:@"渲染通道" valueLabelOut:&renderVal]];
        renderVal.stringValue = @"Metal + VideoToolbox";
        [stack addArrangedSubview:[self makeStatsRowWithKey:@"编解码" valueLabelOut:&_statsCodecValue]];
        [stack addArrangedSubview:[self makeStatsRowWithKey:@"色彩模式" valueLabelOut:&_statsColorValue]];
        [stack addArrangedSubview:[self makeStatsRowWithKey:@"显示模式" valueLabelOut:&_statsDisplayModeValue]];

        NSView *div3 = lp_make_hairline(divColor);
        [div3.widthAnchor constraintEqualToConstant:252.0].active = YES;
        [stack addArrangedSubview:div3];

        [stack addArrangedSubview:[self makeStatsRowWithKey:@"防窥防护" valueLabelOut:&_statsPrivacyValue]];
        [stack addArrangedSubview:[self makeStatsRowWithKey:@"远程声音" valueLabelOut:&_statsAudioValue]];

        NSView *div4 = lp_make_hairline(divColor);
        [div4.widthAnchor constraintEqualToConstant:252.0].active = YES;
        [stack addArrangedSubview:div4];

        NSView *footer = [[NSView alloc] initWithFrame:NSZeroRect];
        footer.translatesAutoresizingMaskIntoConstraints = NO;
        _statsPinOverlayButton = [[LPHudButton alloc] initWithTitle:@"常驻网络浮层"
                                                             target:self
                                                             action:@selector(onToggleStatsOverlayClicked:)];
        _statsPinOverlayButton.normalBgColor = [NSColor colorWithSRGBRed:0xF5 / 255.0 green:0xF5 / 255.0 blue:0xF7 / 255.0 alpha:1.0];
        _statsPinOverlayButton.hoverBgColor = [NSColor colorWithSRGBRed:0xE5 / 255.0 green:0xE7 / 255.0 blue:0xEC / 255.0 alpha:1.0];
        _statsPinOverlayButton.activeBgColor = [NSColor colorWithSRGBRed:0xE6 / 255.0 green:0xF0 / 255.0 blue:0xFF / 255.0 alpha:1.0];
        _statsPinOverlayButton.layer.cornerRadius = 14.0;
        [_statsPinOverlayButton updateStyledTitle:@"常驻网络浮层" fontSize:12.0 fontWeight:NSFontWeightMedium color:ink];

        LPHudButton *copyBtn = [[LPHudButton alloc] initWithTitle:@"复制诊断"
                                                           target:self
                                                           action:@selector(onCopyDiagnosticsClicked:)];
        copyBtn.normalBgColor = [NSColor colorWithSRGBRed:0x00 / 255.0 green:0x66 / 255.0 blue:0xCC / 255.0 alpha:1.0];
        copyBtn.hoverBgColor = [NSColor colorWithSRGBRed:0x00 / 255.0 green:0x55 / 255.0 blue:0xB3 / 255.0 alpha:1.0];
        copyBtn.layer.cornerRadius = 14.0;
        [copyBtn updateStyledTitle:@"复制诊断" fontSize:12.0 fontWeight:NSFontWeightMedium color:[NSColor whiteColor]];
        [copyBtn refreshBackground];

        [footer addSubview:_statsPinOverlayButton];
        [footer addSubview:copyBtn];
        [NSLayoutConstraint activateConstraints:@[
            [footer.widthAnchor constraintEqualToConstant:252.0],
            [footer.heightAnchor constraintEqualToConstant:30.0],
            [_statsPinOverlayButton.leadingAnchor constraintEqualToAnchor:footer.leadingAnchor],
            [_statsPinOverlayButton.centerYAnchor constraintEqualToAnchor:footer.centerYAnchor],
            [_statsPinOverlayButton.heightAnchor constraintEqualToConstant:28.0],
            [_statsPinOverlayButton.widthAnchor constraintEqualToConstant:118.0],
            [copyBtn.trailingAnchor constraintEqualToAnchor:footer.trailingAnchor],
            [copyBtn.centerYAnchor constraintEqualToAnchor:footer.centerYAnchor],
            [copyBtn.heightAnchor constraintEqualToConstant:28.0],
            [copyBtn.widthAnchor constraintEqualToConstant:92.0],
        ]];
        [stack addArrangedSubview:footer];

        [NSLayoutConstraint activateConstraints:@[
            [stack.leadingAnchor constraintEqualToAnchor:_statsPopover.leadingAnchor constant:18.0],
            [stack.trailingAnchor constraintEqualToAnchor:_statsPopover.trailingAnchor constant:-18.0],
            [stack.topAnchor constraintEqualToAnchor:_statsPopover.topAnchor constant:16.0],
            [stack.bottomAnchor constraintEqualToAnchor:_statsPopover.bottomAnchor constant:-16.0],
        ]];
    }

    [self refreshStatsPopoverValues];
    [_hostContainer addSubview:_statsPopover];
    CGFloat maxX = MAX(14.0, _hostContainer.bounds.size.width - 302.0);
    CGFloat anchorX = MIN(MAX(14.0, _connectStateView.frame.origin.x - 40.0), maxX);
    [NSLayoutConstraint activateConstraints:@[
        [_statsPopover.topAnchor constraintEqualToAnchor:_hostContainer.topAnchor constant:LP_TITLEBAR_HEIGHT_PT + 6.0],
        [_statsPopover.leadingAnchor constraintEqualToAnchor:_hostContainer.leadingAnchor constant:anchorX],
    ]];
    _connectStateView.active = YES;
}

- (void)refreshStatsPopoverValues {
    if (_statsPopover == nil) {
        return;
    }
    NSString *rtt = _hasTelemetry ? [NSString stringWithFormat:@"%u ms", _lastRtt] : @"-- ms";
    _statsHeaderLatencyLabel.stringValue = [NSString stringWithFormat:@"网络延时：%@", rtt];
    _statsFpsValue.stringValue = [NSString stringWithFormat:@"%u / %u fps", _lastFps, _targetFps];
    _statsResValue.stringValue = [NSString stringWithFormat:@"%u × %u", _lastWidth, _lastHeight];
    uint32_t mbps = (_bitrateKbps + 500U) / 1000U;
    _statsBitrateValue.stringValue = _customBitrateEnabled
        ? [NSString stringWithFormat:@"%u Mbps (自定义)", mbps]
        : [NSString stringWithFormat:@"%u Mbps (%@)", mbps, lp_quality_mode_name(_qualityMode)];
    _statsElapsedValue.stringValue = lp_format_elapsed_hms([self elapsedSeconds]);
    _statsCodecValue.stringValue = lp_codec_display_name(_codec);
    _statsColorValue.stringValue = lp_color_mode_name(_colorMode);
    _statsDisplayModeValue.stringValue = _virtualDisplayEnabled ? @"独立虚拟屏" : @"物理显示器";
    _statsPrivacyValue.stringValue = lp_privacy_mode_name(_privacyMode);
    _statsAudioValue.stringValue = _audioEnabled
        ? (_hostMuted ? @"本机开 · 被控静音" : @"本机开 · 被控外放")
        : @"本机静音";
    _statsPinOverlayButton.lpHighlighted = _showStatsOverlay;
    NSColor *pinColor = _showStatsOverlay
        ? [NSColor colorWithSRGBRed:0x00 / 255.0 green:0x66 / 255.0 blue:0xCC / 255.0 alpha:1.0]
        : [NSColor colorWithSRGBRed:0x1D / 255.0 green:0x1D / 255.0 blue:0x1F / 255.0 alpha:1.0];
    [_statsPinOverlayButton updateStyledTitle:(_showStatsOverlay ? @"✓ 常驻网络浮层" : @"常驻网络浮层")
                                     fontSize:12.0
                                   fontWeight:NSFontWeightMedium
                                        color:pinColor];
    [_statsPinOverlayButton refreshBackground];
}

// ============================================================================
// Native Cascading Display & Control Center NSMenu (`FloatingBallNSMenu` 1:1 UU Hierarchy)
// ============================================================================

- (NSMenu *)buildDisplayResolutionSubmenuWithTitle:(NSString *)title {
    NSMenu *sub = [[NSMenu alloc] initWithTitle:title];
    sub.autoenablesItems = NO;

    // 1. 跟随当前显示屏 (主控端)
    NSString *followCtrlTitle = [NSString stringWithFormat:@"跟随当前显示屏 (%u×%u)", _controllerWidth, _controllerHeight];
    NSMenuItem *followCtrl = lp_make_menu_item(followCtrlTitle, @selector(onResFollowControllerClicked:), self, @"laptopcomputer");
    followCtrl.state = (_resolutionMode == LP_RES_FOLLOW_CONTROLLER) ? NSControlStateValueOn : NSControlStateValueOff;
    [sub addItem:followCtrl];

    // 2. 跟随被控端
    NSString *followHostTitle = [NSString stringWithFormat:@"跟随被控端 (%u×%u)", _hostNativeWidth, _hostNativeHeight];
    NSMenuItem *followHost = lp_make_menu_item(followHostTitle, @selector(onResFollowHostClicked:), self, @"desktopcomputer");
    followHost.state = (_resolutionMode == LP_RES_FOLLOW_HOST) ? NSControlStateValueOn : NSControlStateValueOff;
    [sub addItem:followHost];

    // 3. 其他分辨率 submenu
    NSMenuItem *otherResItem = lp_make_menu_item(@"其他分辨率", NULL, nil, @"rectangle.dashed");
    otherResItem.state = (_resolutionMode == LP_RES_CUSTOM) ? NSControlStateValueOn : NSControlStateValueOff;
    NSMenu *otherSub = [[NSMenu alloc] initWithTitle:@"其他分辨率"];
    otherSub.autoenablesItems = NO;
    for (size_t i = 0; i < kLPResPresetCount; i++) {
        uint32_t w = kLPResPresets[i].w;
        uint32_t h = kLPResPresets[i].h;
        NSMenuItem *ri = lp_make_menu_item(
            [NSString stringWithUTF8String:kLPResPresets[i].label],
            @selector(onCustomResMenuClicked:),
            self,
            nil);
        ri.representedObject = @[@(w), @(h)];
        ri.state = (_resolutionMode == LP_RES_CUSTOM && _lastWidth == w && _lastHeight == h)
            ? NSControlStateValueOn
            : NSControlStateValueOff;
        [otherSub addItem:ri];
    }
    otherResItem.submenu = otherSub;
    [sub addItem:otherResItem];

    [sub addItem:[NSMenuItem separatorItem]];

    // 4. Virtual Display management
    if (!_isFullscreen) {
        [sub addItem:lp_make_menu_item(@"配置独立虚拟屏…", @selector(onPlusButtonClicked:), self, @"slider.horizontal.below.rectangle")];
    }
    NSMenuItem *vdispToggle = lp_make_menu_item(
        _virtualDisplayEnabled ? @"关闭虚拟屏（切回物理屏）" : @"切换至独立虚拟屏",
        @selector(onToggleVirtualDisplayMenuClicked:),
        self,
        @"plus.rectangle.on.rectangle");
    vdispToggle.state = _virtualDisplayEnabled ? NSControlStateValueOn : NSControlStateValueOff;
    vdispToggle.enabled = _virtualDisplayEnabled || _virtualDisplaySupported;
    [sub addItem:vdispToggle];

    if (!_isFullscreen) {
        [sub addItem:[NSMenuItem separatorItem]];
        [sub addItem:lp_make_menu_item(@"调整窗口为 1:1 比例", @selector(onResizeActualSizeClicked:), self, @"aspectratio")];
    }

    return sub;
}

- (NSMenu *)buildControlCenterMenu {
    NSMenu *menu = [[NSMenu alloc] initWithTitle:@"控制中心"];
    menu.autoenablesItems = NO;
    menu.delegate = self;

    NSString *resText = (_lastWidth > 0 && _lastHeight > 0)
        ? [NSString stringWithFormat:@"%u×%u", _lastWidth, _lastHeight]
        : @"自动分辨率";
    NSString *dispTitle = _virtualDisplayEnabled
        ? [NSString stringWithFormat:@"虚拟屏 (%@)", resText]
        : [NSString stringWithFormat:@"显示屏 1 (%@)", resText];

    // 1. 显示屏 submenu (跟随主控端 / 跟随被控端 / 其他分辨率 / 虚拟屏)
    NSMenuItem *dispItem = lp_make_menu_item(dispTitle, NULL, nil, @"display");
    dispItem.submenu = [self buildDisplayResolutionSubmenuWithTitle:dispTitle];
    [menu addItem:dispItem];

    [menu addItem:[NSMenuItem separatorItem]];

    // 2. 画质 submenu (Presets + Custom Bitrate Slider & Presets + FPS Limit + Color Mode + Codec)
    NSMenuItem *qualItem = lp_make_menu_item(@"画质", NULL, nil, @"photo");
    NSMenu *qualSub = [[NSMenu alloc] initWithTitle:@"画质"];
    qualSub.autoenablesItems = NO;

    uint32_t liveMbps = (_bitrateKbps + 500U) / 1000U;
    NSString *qualStatus = _reconfiguring
        ? @"正在实时切换串流参数…"
        : [NSString stringWithFormat:@"%@ · %u Mbps · %u FPS", lp_codec_display_name(_codec), liveMbps, _targetFps];
    NSMenuItem *codecRow = lp_make_menu_item(qualStatus, NULL, nil, nil);
    codecRow.enabled = NO;
    [qualSub addItem:codecRow];
    [qualSub addItem:[NSMenuItem separatorItem]];

    // Quality presets
    const struct { LPStreamQualityMode mode; const char *title; } qualPresets[] = {
        { LP_QUALITY_AUTO,     "自动" },
        { LP_QUALITY_SMOOTH,   "省流 (8 Mbps)" },
        { LP_QUALITY_HD,       "高清 (15 Mbps)" },
        { LP_QUALITY_ULTRA_HD, "超清 (35 Mbps)" },
        { LP_QUALITY_BLURAY,   "蓝光 (60 Mbps)" },
        { LP_QUALITY_ORIGINAL, "原画 (90 Mbps)" },
    };
    for (size_t i = 0; i < sizeof(qualPresets) / sizeof(qualPresets[0]); i++) {
        NSMenuItem *qi = lp_make_menu_item(
            [NSString stringWithUTF8String:qualPresets[i].title],
            @selector(onQualityPresetClicked:),
            self,
            nil);
        qi.tag = (NSInteger)qualPresets[i].mode;
        qi.state = (!_customBitrateEnabled && _qualityMode == (uint32_t)qualPresets[i].mode)
            ? NSControlStateValueOn
            : NSControlStateValueOff;
        [qualSub addItem:qi];
    }

    [qualSub addItem:[NSMenuItem separatorItem]];

    // 自定义码率 submenu (with real interactive NSSlider + quick presets!)
    uint32_t curCustomMbps = (_customBitrateKbps + 500U) / 1000U;
    NSString *bitrateMenuTitle = _customBitrateEnabled
        ? [NSString stringWithFormat:@"自定义码率 (%u Mbps)", curCustomMbps]
        : @"自定义码率";
    NSMenuItem *bitrateItem = lp_make_menu_item(bitrateMenuTitle, NULL, nil, @"speedometer");
    bitrateItem.state = _customBitrateEnabled ? NSControlStateValueOn : NSControlStateValueOff;
    NSMenu *bitrateSub = [[NSMenu alloc] initWithTitle:@"自定义码率"];
    bitrateSub.autoenablesItems = NO;

    NSMenuItem *sliderItem = [[NSMenuItem alloc] initWithTitle:@"" action:NULL keyEquivalent:@""];
    LPBitrateSliderMenuView *sliderView = [[LPBitrateSliderMenuView alloc]
        initWithInitialMbps:(_customBitrateEnabled ? curCustomMbps : liveMbps)
              customEnabled:_customBitrateEnabled];
    __weak LPHudOverlayView *weakSelf = self;
    sliderView.onApplyMbps = ^(uint32_t mbps) {
        [weakSelf applyCustomBitrateMbps:mbps];
    };
    sliderItem.view = sliderView;
    [bitrateSub addItem:sliderItem];
    [bitrateSub addItem:[NSMenuItem separatorItem]];

    for (size_t i = 0; i < kLPBitratePresetCount; i++) {
        uint32_t mbps = kLPBitratePresetsMbps[i];
        NSMenuItem *bi = lp_make_menu_item(
            [NSString stringWithFormat:@"%u Mbps", mbps],
            @selector(onBitratePresetClicked:),
            self,
            nil);
        bi.tag = (NSInteger)mbps;
        bi.state = (_customBitrateEnabled && curCustomMbps == mbps)
            ? NSControlStateValueOn
            : NSControlStateValueOff;
        [bitrateSub addItem:bi];
    }
    [bitrateSub addItem:[NSMenuItem separatorItem]];
    NSMenuItem *disableCustom = lp_make_menu_item(@"关闭自定义码率（恢复画质预设）", @selector(onDisableCustomBitrateClicked:), self, nil);
    disableCustom.enabled = _customBitrateEnabled;
    [bitrateSub addItem:disableCustom];
    bitrateItem.submenu = bitrateSub;
    [qualSub addItem:bitrateItem];

    // 帧率上限 submenu
    NSMenuItem *fpsItem = lp_make_menu_item(
        [NSString stringWithFormat:@"帧率上限 (%u 帧)", _targetFps],
        NULL, nil, @"gauge.with.dots.needle.67percent");
    NSMenu *fpsSub = [[NSMenu alloc] initWithTitle:@"帧率上限"];
    fpsSub.autoenablesItems = NO;
    for (size_t i = 0; i < kLPFpsPresetCount; i++) {
        uint32_t hz = kLPFpsPresets[i];
        NSString *lbl = (hz == 60)
            ? @"60 帧 (推荐)"
            : [NSString stringWithFormat:@"%u 帧", hz];
        NSMenuItem *fi = lp_make_menu_item(lbl, @selector(onFpsMenuClicked:), self, nil);
        fi.tag = (NSInteger)hz;
        fi.state = (_targetFps == hz) ? NSControlStateValueOn : NSControlStateValueOff;
        [fpsSub addItem:fi];
    }
    fpsItem.submenu = fpsSub;
    [qualSub addItem:fpsItem];

    // 色彩模式 submenu
    NSMenuItem *colorItem = lp_make_menu_item(
        [NSString stringWithFormat:@"色彩模式 (%@)", lp_color_mode_name(_colorMode)],
        NULL, nil, @"paintpalette");
    NSMenu *colorSub = [[NSMenu alloc] initWithTitle:@"色彩模式"];
    colorSub.autoenablesItems = NO;
    const struct { LPColorMode mode; const char *title; } colorModes[] = {
        { LP_COLOR_STANDARD_420, "常规色彩 (4:2:0)" },
        { LP_COLOR_TRUE_444,     "真彩 (4:4:4)" },
        { LP_COLOR_HDR10,        "HDR (10-bit)" },
    };
    for (size_t i = 0; i < 3; i++) {
        NSMenuItem *ci = lp_make_menu_item(
            [NSString stringWithUTF8String:colorModes[i].title],
            @selector(onColorModeMenuClicked:),
            self,
            nil);
        ci.tag = (NSInteger)colorModes[i].mode;
        ci.state = (_colorMode == (uint32_t)colorModes[i].mode) ? NSControlStateValueOn : NSControlStateValueOff;
        [colorSub addItem:ci];
    }
    colorItem.submenu = colorSub;
    [qualSub addItem:colorItem];

    // 编码格式 submenu
    NSMenuItem *codecItem = lp_make_menu_item(@"编码格式", NULL, nil, @"cpu");
    NSMenu *codecSub = [[NSMenu alloc] initWithTitle:@"编码格式"];
    codecSub.autoenablesItems = NO;
    const struct { LPCodecPreference pref; const char *title; } codecPrefs[] = {
        { LP_CODEC_PREF_AUTO, "自动协商 (推荐)" },
        { LP_CODEC_PREF_H264, "H.264" },
        { LP_CODEC_PREF_HEVC, "H.265 (HEVC)" },
        { LP_CODEC_PREF_AV1,  "AV1" },
    };
    for (size_t i = 0; i < 4; i++) {
        NSMenuItem *ci = lp_make_menu_item(
            [NSString stringWithUTF8String:codecPrefs[i].title],
            @selector(onCodecPrefMenuClicked:),
            self,
            nil);
        ci.tag = (NSInteger)codecPrefs[i].pref;
        ci.state = (_codecPreference == (uint32_t)codecPrefs[i].pref) ? NSControlStateValueOn : NSControlStateValueOff;
        [codecSub addItem:ci];
    }
    codecItem.submenu = codecSub;
    [qualSub addItem:codecItem];

    qualItem.submenu = qualSub;
    [menu addItem:qualItem];

    // 3. 窗口 submenu
    NSMenuItem *winItem = lp_make_menu_item(@"窗口", NULL, nil, @"macwindow");
    NSMenu *winSub = [[NSMenu alloc] initWithTitle:@"窗口"];
    winSub.autoenablesItems = NO;
    NSMenuItem *actual1to1 = lp_make_menu_item(@"调整窗口为 1:1 比例", @selector(onResizeActualSizeClicked:), self, @"aspectratio");
    actual1to1.enabled = !_isFullscreen;
    [winSub addItem:actual1to1];
    [winSub addItem:[NSMenuItem separatorItem]];
    NSMenuItem *hideBallItem = lp_make_menu_item(@"全屏状态隐藏悬浮球", @selector(onToggleHideFloatingBallClicked:), self, @"eye.slash");
    hideBallItem.keyEquivalent = @"g";
    hideBallItem.keyEquivalentModifierMask = NSEventModifierFlagControl | NSEventModifierFlagOption;
    hideBallItem.state = _hideFloatingBallInFullscreen ? NSControlStateValueOn : NSControlStateValueOff;
    [winSub addItem:hideBallItem];
    winItem.submenu = winSub;
    [menu addItem:winItem];

    // 4. 声音 submenu (本机播放 + 被控端静音)
    NSMenuItem *audioItem = lp_make_menu_item(@"声音", NULL, nil, _audioEnabled ? @"speaker.wave.2" : @"speaker.slash");
    NSMenu *audioSub = [[NSMenu alloc] initWithTitle:@"声音"];
    audioSub.autoenablesItems = NO;
    NSMenuItem *playAudio = lp_make_menu_item(@"本机播放被控端声音", @selector(onAudioClicked:), self, nil);
    playAudio.state = _audioEnabled ? NSControlStateValueOn : NSControlStateValueOff;
    [audioSub addItem:playAudio];
    NSMenuItem *muteHost = lp_make_menu_item(@"被控端静音（禁止被控端外放）", @selector(onHostMuteMenuClicked:), self, nil);
    muteHost.state = _hostMuted ? NSControlStateValueOn : NSControlStateValueOff;
    [audioSub addItem:muteHost];
    audioItem.submenu = audioSub;
    [menu addItem:audioItem];

    // 5. 安全 submenu (防窥模式 + 自动锁屏 + 仅观看 + Ctrl+Alt+Del)
    NSMenuItem *secItem = lp_make_menu_item(@"安全", NULL, nil, @"checkmark.shield");
    NSMenu *secSub = [[NSMenu alloc] initWithTitle:@"安全"];
    secSub.autoenablesItems = NO;

    NSMenuItem *privMenu = lp_make_menu_item(
        [NSString stringWithFormat:@"防窥模式 (%@)", lp_privacy_mode_name(_privacyMode)],
        NULL, nil, @"eye.slash");
    NSMenu *privSub = [[NSMenu alloc] initWithTitle:@"防窥模式"];
    privSub.autoenablesItems = NO;
    const struct { LPPrivacyScreenMode mode; const char *title; } privModes[] = {
        { LP_PRIVACY_OFF,           "不启用" },
        { LP_PRIVACY_BLANK_SCREEN,  "黑屏防护" },
        { LP_PRIVACY_CLOSE_DISPLAY, "关闭显示屏" },
    };
    for (size_t i = 0; i < 3; i++) {
        NSMenuItem *pi = lp_make_menu_item(
            [NSString stringWithUTF8String:privModes[i].title],
            @selector(onPrivacyModeMenuClicked:),
            self,
            nil);
        pi.tag = (NSInteger)privModes[i].mode;
        pi.state = (_privacyMode == (uint32_t)privModes[i].mode) ? NSControlStateValueOn : NSControlStateValueOff;
        [privSub addItem:pi];
    }
    privMenu.submenu = privSub;
    [secSub addItem:privMenu];

    NSMenuItem *autoLockItem = lp_make_menu_item(@"结束远程自动锁屏", @selector(onAutoLockMenuClicked:), self, @"lock");
    autoLockItem.state = _autoLockOnDisconnect ? NSControlStateValueOn : NSControlStateValueOff;
    [secSub addItem:autoLockItem];

    if (!_isFullscreen) {
        [secSub addItem:lp_make_menu_item(@"安全状态详情…", @selector(onShieldClicked:), self, @"shield.lefthalf.filled")];
    }
    [secSub addItem:[NSMenuItem separatorItem]];

    NSMenuItem *voItem = lp_make_menu_item(@"仅观看模式（禁用键鼠）", @selector(onViewOnlyClicked:), self, @"eye");
    voItem.state = _viewOnly ? NSControlStateValueOn : NSControlStateValueOff;
    [secSub addItem:voItem];

    NSMenuItem *cadItem = lp_make_menu_item(@"发送 Ctrl+Alt+Del", @selector(onSendCadClicked:), self, @"keyboard");
    cadItem.enabled = !_viewOnly;
    [secSub addItem:cadItem];
    secItem.submenu = secSub;
    [menu addItem:secItem];

    // 6. 外设 submenu
    NSMenuItem *periphItem = lp_make_menu_item(@"外设", NULL, nil, @"computermouse");
    NSMenu *periphSub = [[NSMenu alloc] initWithTitle:@"外设"];
    periphSub.autoenablesItems = NO;
    NSMenuItem *mlItem = lp_make_menu_item(
        _pointerCaptured ? @"解锁鼠标（退出相对移动）" : @"锁定鼠标（相对移动）",
        @selector(onMouseLockClicked:),
        self,
        @"cursorarrow.motionlines");
    mlItem.state = _pointerCaptured ? NSControlStateValueOn : NSControlStateValueOff;
    mlItem.enabled = !_viewOnly;
    [periphSub addItem:mlItem];
    periphItem.submenu = periphSub;
    [menu addItem:periphItem];

    // 7. 工具 submenu (launches real Tauri standalone windows!)
    NSMenuItem *toolItem = lp_make_menu_item(@"工具", NULL, nil, @"cube");
    NSMenu *toolSub = [[NSMenu alloc] initWithTitle:@"工具"];
    toolSub.autoenablesItems = NO;
    [toolSub addItem:lp_make_menu_item(@"文件传输", @selector(onOpenFileTransferClicked:), self, @"folder")];
    [toolSub addItem:lp_make_menu_item(@"远程终端", @selector(onOpenTerminalClicked:), self, @"terminal")];
    [toolSub addItem:lp_make_menu_item(@"端口映射", @selector(onOpenPortForwardingClicked:), self, @"network")];
    toolItem.submenu = toolSub;
    [menu addItem:toolItem];

    // 8. 更多 submenu
    NSMenuItem *moreItem = lp_make_menu_item(@"更多", NULL, nil, @"square.grid.2x2");
    NSMenu *moreSub = [[NSMenu alloc] initWithTitle:@"更多"];
    moreSub.autoenablesItems = NO;
    NSMenuItem *statsOverlayItem = lp_make_menu_item(@"常驻显示网络状态", @selector(onToggleStatsOverlayClicked:), self, @"waveform.path.ecg");
    statsOverlayItem.state = _showStatsOverlay ? NSControlStateValueOn : NSControlStateValueOff;
    [moreSub addItem:statsOverlayItem];
    if (!_isFullscreen) {
        [moreSub addItem:lp_make_menu_item(@"连接状态详情…", @selector(onOpenStatsPopoverClicked:), self, @"info.circle")];
    }
    [moreSub addItem:lp_make_menu_item(@"复制连接诊断信息", @selector(onCopyDiagnosticsClicked:), self, @"doc.on.doc")];
    moreItem.submenu = moreSub;
    [menu addItem:moreItem];

    [menu addItem:[NSMenuItem separatorItem]];

    // 9. 全屏 / 退出全屏
    NSMenuItem *fsItem = lp_make_menu_item(
        _isFullscreen ? @"退出全屏幕" : @"进入全屏幕",
        @selector(onFullscreenClicked:),
        self,
        _isFullscreen ? @"arrow.down.right.and.arrow.up.left" : @"arrow.up.left.and.arrow.down.right");
    fsItem.keyEquivalent = @"f";
    fsItem.keyEquivalentModifierMask = NSEventModifierFlagControl | NSEventModifierFlagOption;
    [menu addItem:fsItem];

    [menu addItem:[NSMenuItem separatorItem]];

    // 10. 退出远控 (red destructive item matching UU Remote)
    NSMenuItem *quitItem = lp_make_menu_item(@"退出远控", @selector(onDisconnectClicked:), self, @"rectangle.portrait.and.arrow.right");
    NSColor *dangerRed = [NSColor colorWithSRGBRed:0xD9 / 255.0 green:0x30 / 255.0 blue:0x25 / 255.0 alpha:1.0];
    quitItem.attributedTitle = [[NSAttributedString alloc] initWithString:@"退出远控" attributes:@{
        NSFontAttributeName: [NSFont systemFontOfSize:13.0 weight:NSFontWeightMedium],
        NSForegroundColorAttributeName: dangerRed,
    }];
    [menu addItem:quitItem];

    return menu;
}

- (void)showControlCenterMenuAnchoredTo:(NSView *)anchor isFloatingBall:(BOOL)isBall {
    if (anchor == nil) {
        return;
    }
    [self dismissActivePopovers];
    _activeMenu = [self buildControlCenterMenu];
    NSPoint loc = isBall
        ? NSMakePoint(0.0, -6.0)
        : NSMakePoint(0.0, -4.0);
    [_activeMenu popUpMenuPositioningItem:nil atLocation:loc inView:anchor];
}

- (void)showDisplayQuickMenuAnchoredTo:(NSView *)anchor event:(NSEvent *)event {
    [self dismissActivePopovers];
    NSMenu *menu = [self buildDisplayResolutionSubmenuWithTitle:@"显示器"];
    menu.delegate = self;
    _activeMenu = menu;
    if (event != nil) {
        [NSMenu popUpContextMenu:menu withEvent:event forView:anchor];
    } else {
        [menu popUpMenuPositioningItem:nil atLocation:NSMakePoint(8.0, -4.0) inView:anchor];
    }
}

- (void)menuWillOpen:(NSMenu *)menu {
    (void)menu;
    _menuOpen = YES;
    _controlCenterButton.lpHighlighted = YES;
    [_engine cancelFullscreenHudAutoHideOnMainThread];
    [_engine updatePointerOverHudOnMainThread:YES];
}

- (void)menuDidClose:(NSMenu *)menu {
    (void)menu;
    _menuOpen = NO;
    _activeMenu = nil;
    _controlCenterButton.lpHighlighted = NO;
    [_engine updatePointerOverHudOnMainThread:NO];
    if (_isFullscreen) {
        [_engine scheduleFullscreenHudAutoHideOnMainThread];
    }
}

// ============================================================================
// UI State Refresh & Clock Tick
// ============================================================================

- (void)handleClockTick {
    NSString *hms = lp_format_elapsed_hms([self elapsedSeconds]);
    if (!_isFullscreen && !_titleBarView.hidden) {
        _connectStateView.elapsedText = hms;
    }
    if (_statsPopover != nil && _statsPopover.superview != nil) {
        _statsElapsedValue.stringValue = hms;
    }
    if (_showStatsOverlay && _statsOverlayView.superview != nil) {
        [self refreshStatsOverlayLines];
    }
}

- (void)refreshStatsOverlayLines {
    if (!_showStatsOverlay || _statsOverlayView == nil) {
        return;
    }
    NSString *rtt = _hasTelemetry ? [NSString stringWithFormat:@"%u ms", _lastRtt] : @"-- ms";
    NSMutableArray<NSString *> *lines = [NSMutableArray arrayWithObjects:
        lp_format_elapsed_hms([self elapsedSeconds]),
        [NSString stringWithFormat:@"%u fps", _lastFps],
        rtt,
        lp_format_res_badge(_lastWidth, _lastHeight),
        nil];
    if (_pointerCaptured) {
        [lines addObject:@"锁定 (⌃⌥⌘)"];
    } else if (_viewOnly) {
        [lines addObject:@"仅观看"];
    }
    [_statsOverlayView updateLines:lines highlightLast:(_pointerCaptured || _viewOnly)];
}

- (void)refreshAllUI {
    // Display tab label (shows live switching indicator while reconfiguring)
    NSString *resText = _reconfiguring
        ? @"切换中…"
        : ((_lastWidth > 0 && _lastHeight > 0)
            ? [NSString stringWithFormat:@"%u×%u", _lastWidth, _lastHeight]
            : @"自适应");
    _displayTabView.tabTitle = _virtualDisplayEnabled
        ? [NSString stringWithFormat:@"虚拟屏 (%@)", resText]
        : [NSString stringWithFormat:@"显示屏 1 (%@)", resText];
    _displayTabView.virtualDisplayActive = _virtualDisplayEnabled;

    // `+` virtual display button tint
    _plusButton.lpHighlighted = _virtualDisplayEnabled || (_virtualDisplayPopover != nil && _virtualDisplayPopover.superview != nil);
    if (@available(macOS 10.14, *)) {
        _plusButton.contentTintColor = _virtualDisplayEnabled
            ? [NSColor colorWithSRGBRed:0x00 / 255.0 green:0x66 / 255.0 blue:0xCC / 255.0 alpha:1.0]
            : [NSColor colorWithSRGBRed:0x55 / 255.0 green:0x5C / 255.0 blue:0x68 / 255.0 alpha:1.0];
    }

    // Security Shield icon & tint (1:1 UU: green protected when privacy mode active, amber warning when off)
    BOOL privacyProtected = (_privacyMode != LP_PRIVACY_OFF);
    NSImage *shieldImg = lp_sf_symbol(privacyProtected ? @"checkmark.shield.fill" : @"shield.lefthalf.filled",
                                      14.0, NSFontWeightMedium);
    if (shieldImg != nil) {
        _shieldButton.image = shieldImg;
        if (@available(macOS 10.14, *)) {
            _shieldButton.contentTintColor = privacyProtected
                ? [NSColor colorWithSRGBRed:0x16 / 255.0 green:0xA3 / 255.0 blue:0x4A / 255.0 alpha:1.0]
                : [NSColor colorWithSRGBRed:0xD9 / 255.0 green:0x77 / 255.0 blue:0x06 / 255.0 alpha:1.0];
        }
    }

    // Audio icon & tint
    NSImage *audioImg = lp_sf_symbol(_audioEnabled ? @"speaker.wave.2" : @"speaker.slash",
                                     13.5, NSFontWeightMedium);
    if (audioImg != nil) {
        _audioButton.image = audioImg;
        if (@available(macOS 10.14, *)) {
            _audioButton.contentTintColor = _audioEnabled
                ? [NSColor colorWithSRGBRed:0x3A / 255.0 green:0x3F / 255.0 blue:0x47 / 255.0 alpha:1.0]
                : [NSColor colorWithSRGBRed:0xD9 / 255.0 green:0x30 / 255.0 blue:0x25 / 255.0 alpha:1.0];
        }
    }
    _audioButton.lpHighlighted = !_audioEnabled;

    // Signal + timer
    _connectStateView.hasTelemetry = _hasTelemetry;
    _connectStateView.rttMs = _lastRtt;
    _connectStateView.elapsedText = lp_format_elapsed_hms([self elapsedSeconds]);

    // Mouse-lock pill
    _mouseLockButton.hidden = !_pointerCaptured;

    [self refreshSecurityPopoverValues];
    [self refreshVirtualDisplayPopoverValues];
    [self refreshStatsPopoverValues];
    [self refreshStatsOverlayLines];
}

- (void)applyStreamState:(LPStreamStateSnapshot)snapshot {
    if (snapshot.width > 0) _lastWidth = snapshot.width;
    if (snapshot.height > 0) _lastHeight = snapshot.height;
    if (snapshot.fps > 0) _targetFps = snapshot.fps;
    if (snapshot.bitrate_kbps > 0) _bitrateKbps = snapshot.bitrate_kbps;
    if (snapshot.controller_width > 0) _controllerWidth = snapshot.controller_width;
    if (snapshot.controller_height > 0) _controllerHeight = snapshot.controller_height;
    if (snapshot.host_native_width > 0) _hostNativeWidth = snapshot.host_native_width;
    if (snapshot.host_native_height > 0) _hostNativeHeight = snapshot.host_native_height;
    _resolutionMode = snapshot.resolution_mode;
    _virtualDisplayEnabled = snapshot.virtual_display ? YES : NO;
    _virtualDisplaySupported = snapshot.virtual_display_supported ? YES : NO;
    _qualityMode = snapshot.quality_mode;
    _customBitrateEnabled = snapshot.custom_bitrate_enabled ? YES : NO;
    if (snapshot.custom_bitrate_kbps > 0) _customBitrateKbps = snapshot.custom_bitrate_kbps;
    if (snapshot.codec > 0) _codec = snapshot.codec;
    _codecPreference = snapshot.codec_preference;
    _colorMode = snapshot.color_mode;
    _privacyMode = snapshot.privacy_mode;
    _hostMuted = snapshot.host_muted ? YES : NO;
    _autoLockOnDisconnect = snapshot.auto_lock_on_disconnect ? YES : NO;
    _reconfiguring = snapshot.reconfiguring ? YES : NO;
    [self refreshAllUI];
}

- (void)updateTelemetryRtt:(uint32_t)rttMs fps:(uint32_t)fps width:(uint32_t)width height:(uint32_t)height {
    _hasTelemetry = YES;
    _lastRtt = rttMs;
    _lastFps = fps;
    if (width > 0) _lastWidth = width;
    if (height > 0) _lastHeight = height;

    // Avoid unnecessary AppKit work in fullscreen when both titlebar and stats overlays are hidden.
    if (!_isFullscreen || _showStatsOverlay || _menuOpen) {
        [self refreshAllUI];
    }
}

- (void)setAudioEnabledUI:(BOOL)enabled {
    _audioEnabled = enabled;
    [self refreshAllUI];
}

- (void)setViewOnlyUI:(BOOL)viewOnly {
    _viewOnly = viewOnly;
    if (viewOnly && _pointerCaptured) {
        _pointerCaptured = NO;
    }
    [self refreshAllUI];
}

- (void)setVirtualDisplayUI:(BOOL)enabled {
    _virtualDisplayEnabled = enabled;
    [self refreshAllUI];
}

- (void)setPointerCapturedUI:(BOOL)captured {
    _pointerCaptured = captured;
    [_mouseLockButton resetHoverState];
    [self refreshAllUI];
}

- (void)setFullscreenUI:(BOOL)isFullscreen {
    _isFullscreen = isFullscreen;
    [self dismissActivePopovers];
    _titleBarView.hidden = isFullscreen;
    [self refreshAllUI];
}

- (void)setExpandedUI:(BOOL)expanded animated:(BOOL)animated {
    (void)animated;
    _expanded = expanded;
}

// ============================================================================
// Button & Menu Actions
// ============================================================================

- (void)onShieldClicked:(id)sender {
    (void)sender;
    [self toggleSecurityPopover];
}

- (void)onOpenStatsPopoverClicked:(id)sender {
    (void)sender;
    [self toggleStatsPopover];
}

- (void)onPlusButtonClicked:(id)sender {
    (void)sender;
    [self toggleVirtualDisplayPopover];
}

- (void)onToggleVirtualDisplayMenuClicked:(id)sender {
    (void)sender;
    BOOL next = !_virtualDisplayEnabled;
    [_engine handleHudToggleVirtualDisplay:next];
}

- (void)onVdResModeChanged:(id)sender {
    (void)sender;
    _vdCustomResPopup.enabled = (_vdResModePopup.indexOfSelectedItem == (NSInteger)LP_RES_CUSTOM);
}

- (void)onVdApplyClicked:(id)sender {
    (void)sender;
    NSInteger modeIdx = MAX(0, MIN(_vdResModePopup.indexOfSelectedItem, 2));
    LPResolutionMode mode = (LPResolutionMode)modeIdx;
    uint32_t w = 0;
    uint32_t h = 0;
    if (mode == LP_RES_CUSTOM) {
        NSInteger resIdx = MAX(0, MIN(_vdCustomResPopup.indexOfSelectedItem, (NSInteger)kLPResPresetCount - 1));
        w = kLPResPresets[resIdx].w;
        h = kLPResPresets[resIdx].h;
    }
    NSInteger fpsIdx = MAX(0, MIN(_vdFpsPopup.indexOfSelectedItem, (NSInteger)kLPFpsPresetCount - 1));
    uint32_t fps = kLPFpsPresets[fpsIdx];
    int32_t vdTri = _virtualDisplaySupported ? 1 : -1;
    [self dismissActivePopovers];
    [_engine handleHudSetResolutionMode:mode width:w height:h virtualDisplay:vdTri fps:fps];
}

- (void)onVdSwitchPhysicalClicked:(id)sender {
    (void)sender;
    [self dismissActivePopovers];
    [_engine handleHudToggleVirtualDisplay:NO];
}

- (void)onResFollowControllerClicked:(id)sender {
    (void)sender;
    [_engine handleHudSetResolutionMode:LP_RES_FOLLOW_CONTROLLER width:0 height:0 virtualDisplay:-1 fps:0];
}

- (void)onResFollowHostClicked:(id)sender {
    (void)sender;
    [_engine handleHudSetResolutionMode:LP_RES_FOLLOW_HOST width:0 height:0 virtualDisplay:-1 fps:0];
}

- (void)onCustomResMenuClicked:(id)sender {
    NSMenuItem *item = (NSMenuItem *)sender;
    NSArray<NSNumber *> *pair = item.representedObject;
    if ([pair isKindOfClass:[NSArray class]] && pair.count == 2) {
        uint32_t w = pair[0].unsignedIntValue;
        uint32_t h = pair[1].unsignedIntValue;
        [_engine handleHudSetResolutionMode:LP_RES_CUSTOM width:w height:h virtualDisplay:-1 fps:0];
    }
}

- (void)onQualityPresetClicked:(id)sender {
    NSMenuItem *item = (NSMenuItem *)sender;
    [_engine handleHudSetQualityMode:(LPStreamQualityMode)item.tag];
}

- (void)applyCustomBitrateMbps:(uint32_t)mbps {
    uint32_t clamped = MIN(MAX(mbps, 5U), 150U);
    [_engine handleHudSetBitrateCustom:YES kbps:(clamped * 1000U)];
}

- (void)onBitratePresetClicked:(id)sender {
    NSMenuItem *item = (NSMenuItem *)sender;
    [self applyCustomBitrateMbps:(uint32_t)item.tag];
}

- (void)onDisableCustomBitrateClicked:(id)sender {
    (void)sender;
    [_engine handleHudSetBitrateCustom:NO kbps:_bitrateKbps];
}

- (void)onFpsMenuClicked:(id)sender {
    NSMenuItem *item = (NSMenuItem *)sender;
    [_engine handleHudSetFps:(uint32_t)item.tag];
}

- (void)onColorModeMenuClicked:(id)sender {
    NSMenuItem *item = (NSMenuItem *)sender;
    [_engine handleHudSetColorMode:(LPColorMode)item.tag];
}

- (void)onCodecPrefMenuClicked:(id)sender {
    NSMenuItem *item = (NSMenuItem *)sender;
    [_engine handleHudSetCodecPreference:(LPCodecPreference)item.tag];
}

- (void)onControlCenterClicked:(id)sender {
    (void)sender;
    [self showControlCenterMenuAnchoredTo:_controlCenterButton isFloatingBall:NO];
}

- (void)onSecPrivacyPopupChanged:(id)sender {
    NSPopUpButton *popup = (NSPopUpButton *)sender;
    NSInteger idx = MAX(0, MIN(popup.indexOfSelectedItem, 2));
    [_engine handleHudSetPrivacyMode:(LPPrivacyScreenMode)idx];
}

- (void)onPrivacyModeMenuClicked:(id)sender {
    NSMenuItem *item = (NSMenuItem *)sender;
    [_engine handleHudSetPrivacyMode:(LPPrivacyScreenMode)item.tag];
}

- (void)onSecHostMuteSwitchChanged:(id)sender {
    NSSwitch *sw = (NSSwitch *)sender;
    [_engine handleHudSetHostMuted:(sw.state == NSControlStateValueOn)];
}

- (void)onHostMuteMenuClicked:(id)sender {
    (void)sender;
    [_engine handleHudSetHostMuted:!_hostMuted];
}

- (void)onSecAutoLockSwitchChanged:(id)sender {
    NSSwitch *sw = (NSSwitch *)sender;
    [_engine handleHudSetAutoLock:(sw.state == NSControlStateValueOn)];
}

- (void)onAutoLockMenuClicked:(id)sender {
    (void)sender;
    [_engine handleHudSetAutoLock:!_autoLockOnDisconnect];
}

- (void)onViewOnlyClicked:(id)sender {
    (void)sender;
    BOOL next = !_viewOnly;
    [self setViewOnlyUI:next];
    [_engine handleHudToggleViewOnly:next];
}

- (void)onMouseLockClicked:(id)sender {
    (void)sender;
    if (!_viewOnly) {
        [self dismissActivePopovers];
        [_engine handleHudToggleMouseLock];
    }
}

- (void)onSendCadClicked:(id)sender {
    (void)sender;
    if (!_viewOnly) {
        [self dismissActivePopovers];
        [_engine handleHudSendCtrlAltDel];
    }
}

- (void)onAudioClicked:(id)sender {
    (void)sender;
    BOOL next = !_audioEnabled;
    [self setAudioEnabledUI:next];
    [_engine handleHudToggleAudio:next];
}

- (void)onCycleQualityClicked:(id)sender {
    (void)sender;
    [_engine handleHudCycleQuality];
}

- (void)onResizeActualSizeClicked:(id)sender {
    (void)sender;
    [_engine resizeWindowToActualSize];
}

- (void)onToggleHideFloatingBallClicked:(id)sender {
    (void)sender;
    [self toggleHideFloatingBallInFullscreen];
}

- (void)onToggleStatsOverlayClicked:(id)sender {
    (void)sender;
    _showStatsOverlay = !_showStatsOverlay;
    [self syncStatsOverlayAttachment];
    [self refreshStatsPopoverValues];
}

- (void)onCopyDiagnosticsClicked:(id)sender {
    (void)sender;
    NSString *rtt = _hasTelemetry ? [NSString stringWithFormat:@"%u ms", _lastRtt] : @"-- ms";
    NSString *diag = [NSString stringWithFormat:
        @"瞬连 LinkPulse 原生串流诊断\n"
        @"目标设备：%@\n"
        @"分辨率与帧率：%u×%u @ %u fps\n"
        @"网络延时：%@\n"
        @"连接时长：%@\n"
        @"渲染通道：Metal + VideoToolbox (%@)\n"
        @"显示模式：%@\n"
        @"控制权限：%@\n"
        @"远程声音：%@",
        _deviceName,
        _lastWidth, _lastHeight, _lastFps,
        rtt,
        lp_format_elapsed_hms([self elapsedSeconds]),
        lp_codec_display_name(_codec),
        _virtualDisplayEnabled ? @"独立虚拟屏" : @"物理显示器",
        _viewOnly ? @"仅观看模式" : (_pointerCaptured ? @"完整控制（鼠标已锁定）" : @"完整控制"),
        _audioEnabled ? @"开启" : @"静音"];
    NSPasteboard *pb = [NSPasteboard generalPasteboard];
    [pb clearContents];
    [pb setString:diag forType:NSPasteboardTypeString];
}

- (void)onOpenFileTransferClicked:(id)sender {
    (void)sender;
    [_engine handleHudOpenFileTransfer];
}

- (void)onOpenTerminalClicked:(id)sender {
    (void)sender;
    [_engine handleHudOpenTerminal];
}

- (void)onOpenPortForwardingClicked:(id)sender {
    (void)sender;
    [_engine handleHudOpenPortForwarding];
}

- (void)onFullscreenClicked:(id)sender {
    (void)sender;
    [self dismissActivePopovers];
    [_engine toggleFullscreen];
}

- (void)onDisconnectClicked:(id)sender {
    (void)sender;
    [self dismissActivePopovers];
    [_engine handleHudDisconnect];
}

static void lp_detach_hud_button(LPHudButton *btn) {
    if (btn != nil) {
        btn.onHoverEntered = nil;
        btn.target = nil;
        btn.action = NULL;
    }
}

- (void)detachEngine {
    [_clockTimer invalidate];
    _clockTimer = nil;
    _engine = nil;
    _activeMenu.delegate = nil;
    _activeMenu = nil;
    [self dismissActivePopovers];
    if (_floatingBallView != nil) {
        _floatingBallView.onClicked = nil;
        _floatingBallView.onHoverChanged = nil;
        _floatingBallView.onDragEnded = nil;
        [_floatingBallView removeFromSuperview];
    }
    if (_statsOverlayView != nil) {
        [_statsOverlayView removeFromSuperview];
    }
    if (_titleBarView != nil) {
        _titleBarView.onBlankInteraction = nil;
        [_titleBarView removeFromSuperview];
    }
    if (_displayTabView != nil) {
        _displayTabView.onLeftClick = nil;
        _displayTabView.onRightClick = nil;
    }
    if (_connectStateView != nil) {
        _connectStateView.onClick = nil;
    }
    lp_detach_hud_button(_shieldButton);
    lp_detach_hud_button(_plusButton);
    lp_detach_hud_button(_mouseLockButton);
    lp_detach_hud_button(_audioButton);
    lp_detach_hud_button(_controlCenterButton);
    lp_detach_hud_button(_vdApplyButton);
    lp_detach_hud_button(_vdSwitchPhysicalButton);
    lp_detach_hud_button(_statsPinOverlayButton);
    _secPrivacyPopup.target = nil;
    _secHostMuteSwitch.target = nil;
    _secAutoLockSwitch.target = nil;
    _vdResModePopup.target = nil;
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
                      | NSTrackingCursorUpdate
                      | NSTrackingActiveInKeyWindow
                      | NSTrackingInVisibleRect)
               owner:self
            userInfo:nil];
    [self addTrackingArea:_trackingArea];
}

- (void)cursorUpdate:(NSEvent *)event {
    (void)event;
    [_engine refreshLocalCursorVisibilityOnMainThread];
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
            [engine setCaptureCursorHiddenOnMainThread:NO];
            return;
        }
        // Upstream moonlight-qt (mouse.cpp) zero-throttle relative path:
        // preserve fractional subpixels and forward integer deltas immediately into
        // moonlight-common-c's built-in 1ms coalescer (InputStream.c).
        engine->_relAccumX += event.deltaX;
        engine->_relAccumY += event.deltaY;
        int16_t dx = lp_clamp_i16(trunc(engine->_relAccumX));
        int16_t dy = lp_clamp_i16(trunc(engine->_relAccumY));
        if (dx == 0 && dy == 0) {
            return;
        }
        engine->_relAccumX -= (double)dx;
        engine->_relAccumY -= (double)dy;

        LPRawInputEvent raw;
        memset(&raw, 0, sizeof(raw));
        raw.kind = LP_INPUT_MOUSE_RELATIVE;
        raw.dx = dx;
        raw.dy = dy;
        [engine emitInputEvent:&raw];
        return;
    }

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

    // Fullscreen Direct-to-Display floating ball management: keep floating ball completely
    // detached during normal control; reveal when pointer hits the top or snapped edge hot zone,
    // and re-arm auto-hide once the pointer leaves the floating ball while no menu is open.
    if (engine->_isFullscreen && built && engine->_hudView != nil) {
        BOOL inRevealZone = inBounds && [engine->_hudView isPointInFullscreenRevealZone:NSMakePoint(raw.view_x, raw.view_y)
                                                                               viewSize:self.bounds.size];
        if (!engine->_fullscreenHudVisible && inRevealZone) {
            [engine setFullscreenHudVisibleOnMainThread:YES];
            [engine scheduleFullscreenHudAutoHideOnMainThread];
        } else if (engine->_fullscreenHudVisible && !engine->_hudView.menuOpen &&
                   !inRevealZone && ![self isWindowPointOverHud:event.locationInWindow] &&
                   engine->_fullscreenHudAutoHideTimer == nil) {
            [engine scheduleFullscreenHudAutoHideOnMainThread];
        }
    }

    BOOL overHud = [self isWindowPointOverHud:event.locationInWindow];
    engine->_pointerInsideStreamView = inBounds;
    engine->_pointerInVideoArea = inVideo;
    engine->_pointerOverHud = overHud;
    [engine refreshLocalCursorVisibilityOnMainThread];

    if (overHud || !built || atomic_load_explicit(&engine->_viewOnly, memory_order_acquire)) {
        return;
    }

    if (engine->_hasLastEmittedAbsMove &&
        mappedX == engine->_lastEmittedAbsVideoX &&
        mappedY == engine->_lastEmittedAbsVideoY &&
        raw.video_width == engine->_lastEmittedAbsVideoW &&
        raw.video_height == engine->_lastEmittedAbsVideoH) {
        return;
    }

    // Upstream moonlight-qt (mouse.cpp) zero-throttle absolute path:
    // forward directly into moonlight-common-c's 1ms InputStream coalescer with zero client timer lag.
    [engine emitAbsoluteMousePositionImmediateOnMainThread:&raw mappedX:mappedX mappedY:mappedY];
}

- (void)emitMouseButton:(uint8_t)button pressed:(BOOL)pressed event:(NSEvent *)event {
    LPPlayerEngine *engine = _engine;
    if (engine == nil) {
        return;
    }

    BOOL overHud = [self isWindowPointOverHud:event.locationInWindow];
    if (pressed) {
        if (!overHud) {
            [engine->_hudView dismissActivePopovers];
        }
        if (overHud || atomic_load_explicit(&engine->_viewOnly, memory_order_acquire)) {
            [self updateCursorStateFromWindowPoint:event.locationInWindow];
            return;
        }
        [self.window makeFirstResponder:self];
        if (!engine->_pointerCaptured) {
            LPRawInputEvent posRaw;
            BOOL inBounds = NO;
            BOOL inVideo = NO;
            int32_t mappedX = 0;
            int32_t mappedY = 0;
            BOOL built = [self buildAbsoluteMouseEventFromWindowPoint:event.locationInWindow
                                                             outEvent:&posRaw
                                                          outInBounds:&inBounds
                                                           outInVideo:&inVideo
                                                            outVideoX:&mappedX
                                                            outVideoY:&mappedY];
            engine->_pointerInsideStreamView = inBounds;
            engine->_pointerInVideoArea = inVideo;
            engine->_pointerOverHud = overHud;
            [engine refreshLocalCursorVisibilityOnMainThread];

            // Intercept mouseDown clicks on letterbox/pillarbox black bars.
            if (!built || !inVideo) {
                return;
            }
            // Send exact click coordinates immediately before button press.
            [engine emitAbsoluteMousePositionImmediateOnMainThread:&posRaw mappedX:mappedX mappedY:mappedY];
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
            int32_t mappedX = 0;
            int32_t mappedY = 0;
            if (!overHud &&
                [self buildAbsoluteMouseEventFromWindowPoint:event.locationInWindow
                                                    outEvent:&posRaw
                                                 outInBounds:NULL
                                                  outInVideo:NULL
                                                   outVideoX:&mappedX
                                                   outVideoY:&mappedY]) {
                [engine emitAbsoluteMousePositionImmediateOnMainThread:&posRaw mappedX:mappedX mappedY:mappedY];
            }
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
        if (engine->_isFullscreen) {
            [engine setFullscreenHudVisibleOnMainThread:YES];
            [engine scheduleFullscreenHudAutoHideOnMainThread];
        }
        [engine->_hudView setExpandedUI:YES animated:YES];
        engine->_escapeChordActive = YES;
        return YES;
    }

    // Local UU-compatible native HUD shortcuts: Ctrl+Option+F (fullscreen) & Ctrl+Option+G (toggle fullscreen ball).
    const NSEventModifierFlags ctrlOptMask = NSEventModifierFlagControl | NSEventModifierFlagOption;
    const NSEventModifierFlags otherModsMask = NSEventModifierFlagCommand | NSEventModifierFlagShift;
    if ((mods & ctrlOptMask) == ctrlOptMask && (mods & otherModsMask) == 0) {
        if (event.keyCode == LP_KVK_ANSI_F) {
            if (!event.isARepeat) {
                [engine toggleFullscreen];
            }
            return YES;
        }
        if (event.keyCode == LP_KVK_ANSI_G) {
            if (!event.isARepeat) {
                [engine->_hudView toggleHideFloatingBallInFullscreen];
            }
            return YES;
        }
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

    NSEventModifierFlags downMods = event.modifierFlags & NSEventModifierFlagDeviceIndependentFlagsMask;
    const NSEventModifierFlags ctrlOptDownMask = NSEventModifierFlagControl | NSEventModifierFlagOption;
    const NSEventModifierFlags otherDownMods = NSEventModifierFlagCommand | NSEventModifierFlagShift;
    if ((downMods & ctrlOptDownMask) == ctrlOptDownMask && (downMods & otherDownMods) == 0) {
        if (event.keyCode == LP_KVK_ANSI_F) {
            [engine toggleFullscreen];
            return;
        }
        if (event.keyCode == LP_KVK_ANSI_G) {
            [engine->_hudView toggleHideFloatingBallInFullscreen];
            return;
        }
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
            if (strong->_isFullscreen) {
                [strong setFullscreenHudVisibleOnMainThread:YES];
                [strong scheduleFullscreenHudAutoHideOnMainThread];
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
            if (engine->_isFullscreen) {
                [engine setFullscreenHudVisibleOnMainThread:YES];
                [engine scheduleFullscreenHudAutoHideOnMainThread];
            }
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
        _onStreamControl = config->on_stream_control;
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
        _pressedMouseButtonsMask = 0;
        _captureCursorHidden = NO;
        _absCursorHidden = NO;
        _mouseCoalescingDisabled = NO;
        _isFullscreen = NO;
        _fullscreenHudVisible = NO;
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
                            | NSWindowStyleMaskResizable
                            | NSWindowStyleMaskFullSizeContentView;

    NSWindow *window = [[NSWindow alloc] initWithContentRect:frame
                                                   styleMask:style
                                                     backing:NSBackingStoreBuffered
                                                       defer:NO];
    window.releasedWhenClosed = NO;
    window.title = [NSString stringWithFormat:@"瞬连 LinkPulse — %@", _deviceName];
    window.titleVisibility = NSWindowTitleHidden;
    window.titlebarAppearsTransparent = YES;
    window.movableByWindowBackground = NO;
    window.minSize = NSMakeSize(640.0, 420.0);
    window.collectionBehavior = NSWindowCollectionBehaviorFullScreenPrimary;
    window.appearance = [NSAppearance appearanceNamed:NSAppearanceNameAqua];
    window.backgroundColor = [NSColor colorWithSRGBRed:0xEC / 255.0
                                                 green:0xEE / 255.0
                                                  blue:0xF2 / 255.0
                                                 alpha:1.0];
    if (@available(macOS 11.0, *)) {
        window.titlebarSeparatorStyle = NSTitlebarSeparatorStyleNone;
    }
    // Empty compact toolbar vertically centers native traffic lights at y=20pt inside our 40pt fused bar
    // while keeping contentView controls 100% clickable.
    NSToolbar *toolbar = [[NSToolbar alloc] initWithIdentifier:@"LinkPulseStreamToolbar"];
    window.toolbar = toolbar;
    if (@available(macOS 11.0, *)) {
        window.toolbarStyle = NSWindowToolbarStyleUnifiedCompact;
    }
    window.acceptsMouseMovedEvents = YES;
    window.delegate = self;
    [window center];

    // Host LPMetalStreamView (layer-hosting CAMetalLayer) strictly BELOW the 40pt fused titlebar
    // in windowed mode (zero overlap with CAMetalLayer) and 100% full-bleed in fullscreen.
    NSView *containerView = [[NSView alloc] initWithFrame:window.contentView.bounds];
    containerView.autoresizingMask = NSViewWidthSizable | NSViewHeightSizable;
    containerView.wantsLayer = YES;
    containerView.layer.backgroundColor = [NSColor colorWithSRGBRed:0x1C / 255.0
                                                              green:0x1C / 255.0
                                                               blue:0x1E / 255.0
                                                              alpha:1.0].CGColor;

    LPMetalStreamView *streamView = [[LPMetalStreamView alloc] initWithFrame:containerView.bounds
                                                                      device:_mtlDevice
                                                                      engine:self];
    streamView.translatesAutoresizingMaskIntoConstraints = NO;
    [containerView addSubview:streamView];

    NSLayoutConstraint *streamTopConstraint =
        [streamView.topAnchor constraintEqualToAnchor:containerView.topAnchor constant:LP_TITLEBAR_HEIGHT_PT];
    [NSLayoutConstraint activateConstraints:@[
        streamTopConstraint,
        [streamView.leadingAnchor constraintEqualToAnchor:containerView.leadingAnchor],
        [streamView.trailingAnchor constraintEqualToAnchor:containerView.trailingAnchor],
        [streamView.bottomAnchor constraintEqualToAnchor:containerView.bottomAnchor],
    ]];

    LPHudOverlayView *hudView = [[LPHudOverlayView alloc]
        initWithEngine:self
            deviceName:_deviceName
                 codec:_cachedCodec
              viewOnly:atomic_load_explicit(&_viewOnly, memory_order_acquire) ? YES : NO
        virtualDisplay:_virtualDisplay
                 width:_videoWidth
                height:_videoHeight
                   fps:_initialFps];
    [hudView attachToContainerView:containerView];
    window.contentView = containerView;

    _window = window;
    _containerView = containerView;
    _streamView = streamView;
    _streamTopConstraint = streamTopConstraint;
    _hudView = hudView;
    _hudConstraints = nil;

    [window layoutIfNeeded];
    [streamView syncDrawableSize];

    // Upstream moonlight-qt (vt_metal.mm) low-latency presentation path:
    // keep displaySyncEnabled = NO and render directly on the dedicated QOS_CLASS_USER_INTERACTIVE
    // serial _renderQueue (no CAMetalDisplayLink on mainRunLoop contending with mouse NSEvents).
    CAMetalLayer *metalLayer = streamView.metalLayer;
    if (metalLayer != nil) {
        metalLayer.displaySyncEnabled = NO;
    }

    fprintf(
        stderr,
        "[linkpulse-player-macos] Window ready: layer=%s drawable=%.0fx%.0f scale=%.1f mode=direct-low-latency\n",
        NSStringFromClass(streamView.layer.class).UTF8String ?: "nil",
        streamView.metalLayer.drawableSize.width,
        streamView.metalLayer.drawableSize.height,
        streamView.metalLayer.contentsScale
    );
    [window makeKeyAndOrderFront:nil];
    [window makeFirstResponder:streamView];
    [self setMouseCoalescingDisabledOnMainThread:YES];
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

- (void)setCaptureCursorHiddenOnMainThread:(BOOL)hidden {
    if (hidden == _captureCursorHidden) {
        return;
    }
    if (hidden) {
        [NSCursor hide];
        _captureCursorHidden = YES;
    } else {
        _captureCursorHidden = NO;
        [NSCursor unhide];
    }
}

- (void)setMouseCoalescingDisabledOnMainThread:(BOOL)disabled {
    if (disabled == _mouseCoalescingDisabled) {
        return;
    }
    _mouseCoalescingDisabled = disabled;
    [NSEvent setMouseCoalescingEnabled:!disabled];
}

- (void)refreshLocalCursorVisibilityOnMainThread {
    BOOL isActiveKey = (!atomic_load_explicit(&_closed, memory_order_acquire) &&
                        _window != nil &&
                        _window.isKeyWindow &&
                        !atomic_load_explicit(&_viewOnly, memory_order_acquire));

    if (isActiveKey && _pointerCaptured) {
        _absCursorHidden = NO;
        [self setCaptureCursorHiddenOnMainThread:YES];
        return;
    }

    [self setCaptureCursorHiddenOnMainThread:NO];

    BOOL shouldUseInvisible = (isActiveKey &&
                               _pointerInsideStreamView &&
                               _pointerInVideoArea &&
                               !_pointerOverHud);
    if (shouldUseInvisible) {
        _absCursorHidden = YES;
        [lp_invisible_cursor() set];
    } else if (_absCursorHidden) {
        _absCursorHidden = NO;
        [[NSCursor arrowCursor] set];
    }
}

- (void)updatePointerOverHudOnMainThread:(BOOL)overHud {
    _pointerOverHud = overHud;
    [self refreshLocalCursorVisibilityOnMainThread];
}

- (void)refreshCursorFromCurrentWindowMouseLocationOnMainThread {
    if (_window == nil || _streamView == nil) {
        [self setCaptureCursorHiddenOnMainThread:NO];
        if (_absCursorHidden) {
            _absCursorHidden = NO;
            [[NSCursor arrowCursor] set];
        }
        return;
    }
    NSPoint winPt = [_window mouseLocationOutsideOfEventStream];
    [_streamView updateCursorStateFromWindowPoint:winPt];
}

- (void)cancelFullscreenHudAutoHideOnMainThread {
    [_fullscreenHudAutoHideTimer invalidate];
    _fullscreenHudAutoHideTimer = nil;
}

- (void)scheduleFullscreenHudAutoHideOnMainThread {
    [self cancelFullscreenHudAutoHideOnMainThread];
    if (!_isFullscreen || !_fullscreenHudVisible || _hudView.menuOpen) {
        return;
    }
    __weak LPPlayerEngine *weakSelf = self;
    _fullscreenHudAutoHideTimer = [NSTimer scheduledTimerWithTimeInterval:LP_FULLSCREEN_HUD_AUTOHIDE_SEC
                                                                  repeats:NO
                                                                    block:^(__unused NSTimer *t) {
        LPPlayerEngine *strong = weakSelf;
        if (strong == nil) {
            return;
        }
        strong->_fullscreenHudAutoHideTimer = nil;
        if (strong->_isFullscreen && !strong->_pointerOverHud && !strong->_hudView.menuOpen) {
            [strong setFullscreenHudVisibleOnMainThread:NO];
        }
    }];
}

- (void)setFullscreenHudVisibleOnMainThread:(BOOL)visible {
    if (_hudView == nil || _containerView == nil) {
        return;
    }
    if (!visible) {
        [self cancelFullscreenHudAutoHideOnMainThread];
        _fullscreenHudVisible = NO;
        [_hudView setFloatingBallVisible:NO inContainer:_containerView];
        _pointerOverHud = NO;
        [self refreshLocalCursorVisibilityOnMainThread];
    } else {
        if (!_isFullscreen || _hudView.hideFloatingBallInFullscreen) {
            return;
        }
        _fullscreenHudVisible = YES;
        [_hudView setFloatingBallVisible:YES inContainer:_containerView];
    }
}

- (void)resetPointerAccumulatorsOnMainThread {
    _hasLastEmittedAbsMove = NO;
    _relAccumX = 0.0;
    _relAccumY = 0.0;
    _scrollAccumX = 0.0;
    _scrollAccumY = 0.0;
}

- (void)emitAbsoluteMousePositionImmediateOnMainThread:(const LPRawInputEvent *)event
                                              mappedX:(int32_t)mappedX
                                              mappedY:(int32_t)mappedY {
    if (event == NULL ||
        atomic_load_explicit(&_closed, memory_order_acquire) ||
        atomic_load_explicit(&_viewOnly, memory_order_acquire)) {
        return;
    }
    _hasLastEmittedAbsMove = YES;
    _lastEmittedAbsVideoX = mappedX;
    _lastEmittedAbsVideoY = mappedY;
    _lastEmittedAbsVideoW = event->video_width;
    _lastEmittedAbsVideoH = event->video_height;
    [self emitInputEvent:event];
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

- (void)emitStreamControlAction:(LPStreamControlAction)action
                           arg1:(uint32_t)arg1
                           arg2:(uint32_t)arg2
                           arg3:(uint32_t)arg3
                           arg4:(int32_t)arg4
                           arg5:(uint32_t)arg5 {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return;
    }
    if (_onStreamControl != NULL) {
        _onStreamControl(_userData, (uint32_t)action, arg1, arg2, arg3, arg4, arg5);
    }
}

- (void)syncStreamState:(LPStreamStateSnapshot)snapshot {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return;
    }
    __weak LPPlayerEngine *weakSelf = self;
    dispatch_async(dispatch_get_main_queue(), ^{
        LPPlayerEngine *strong = weakSelf;
        if (strong == nil || atomic_load_explicit(&strong->_closed, memory_order_acquire)) {
            return;
        }
        strong->_virtualDisplay = snapshot.virtual_display ? YES : NO;
        if (snapshot.codec > 0) {
            strong->_cachedCodec = snapshot.codec;
        }
        [strong->_hudView applyStreamState:snapshot];
    });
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
        [self setCaptureCursorHiddenOnMainThread:NO];
        if (_absCursorHidden) {
            _absCursorHidden = NO;
            [[NSCursor arrowCursor] set];
        }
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

- (void)resizeWindowToActualSize {
    if (_window == nil || _isFullscreen) {
        return;
    }
    os_unfair_lock_lock(&_renderLock);
    uint32_t vw = _videoWidth > 0 ? _videoWidth : 1920;
    uint32_t vh = _videoHeight > 0 ? _videoHeight : 1080;
    os_unfair_lock_unlock(&_renderLock);

    CGFloat scale = _window.backingScaleFactor;
    if (scale <= 0.0) {
        scale = NSScreen.mainScreen.backingScaleFactor;
    }
    if (scale <= 0.0) {
        scale = 1.0;
    }

    NSScreen *screen = _window.screen ?: NSScreen.mainScreen;
    NSRect visible = screen ? screen.visibleFrame : NSMakeRect(0.0, 0.0, 1440.0, 900.0);
    CGFloat targetW = round((CGFloat)vw / scale);
    CGFloat targetH = round((CGFloat)vh / scale) + LP_TITLEBAR_HEIGHT_PT;
    targetW = MIN(MAX(targetW, _window.minSize.width), visible.size.width);
    targetH = MIN(MAX(targetH, _window.minSize.height), visible.size.height);

    NSRect cur = _window.frame;
    CGFloat newX = round(NSMidX(cur) - targetW * 0.5);
    CGFloat newY = round(NSMidY(cur) - targetH * 0.5);
    newX = MIN(MAX(newX, visible.origin.x), NSMaxX(visible) - targetW);
    newY = MIN(MAX(newY, visible.origin.y), NSMaxY(visible) - targetH);

    [_window setFrame:NSMakeRect(newX, newY, targetW, targetH) display:YES animate:YES];
}

- (void)handleHudCycleQuality {
    [self emitControlEvent:LP_CONTROL_CYCLE_QUALITY boolValue:NO];
}

- (void)handleHudToggleVirtualDisplay:(BOOL)enabled {
    _virtualDisplay = enabled;
    [_hudView setVirtualDisplayUI:enabled];
    [self emitControlEvent:LP_CONTROL_TOGGLE_VIRTUAL_DISPLAY boolValue:enabled];
}

- (void)handleHudSetResolutionMode:(LPResolutionMode)mode
                             width:(uint32_t)width
                            height:(uint32_t)height
                    virtualDisplay:(int32_t)virtualDisplayTri
                               fps:(uint32_t)fpsOpt {
    [self emitStreamControlAction:LP_STREAM_ACTION_SET_RESOLUTION
                             arg1:(uint32_t)mode
                             arg2:width
                             arg3:height
                             arg4:virtualDisplayTri
                             arg5:fpsOpt];
}

- (void)handleHudSetFps:(uint32_t)fps {
    [self emitStreamControlAction:LP_STREAM_ACTION_SET_FPS arg1:fps arg2:0 arg3:0 arg4:0 arg5:0];
}

- (void)handleHudSetQualityMode:(LPStreamQualityMode)mode {
    [self emitStreamControlAction:LP_STREAM_ACTION_SET_QUALITY_MODE arg1:(uint32_t)mode arg2:0 arg3:0 arg4:0 arg5:0];
}

- (void)handleHudSetBitrateCustom:(BOOL)custom kbps:(uint32_t)kbps {
    [self emitStreamControlAction:LP_STREAM_ACTION_SET_BITRATE
                             arg1:(custom ? 1U : 0U)
                             arg2:kbps
                             arg3:0
                             arg4:0
                             arg5:0];
}

- (void)handleHudSetCodecPreference:(LPCodecPreference)pref {
    [self emitStreamControlAction:LP_STREAM_ACTION_SET_CODEC_PREF arg1:(uint32_t)pref arg2:0 arg3:0 arg4:0 arg5:0];
}

- (void)handleHudSetColorMode:(LPColorMode)mode {
    [self emitStreamControlAction:LP_STREAM_ACTION_SET_COLOR_MODE arg1:(uint32_t)mode arg2:0 arg3:0 arg4:0 arg5:0];
}

- (void)handleHudSetPrivacyMode:(LPPrivacyScreenMode)mode {
    [self emitStreamControlAction:LP_STREAM_ACTION_SET_PRIVACY_MODE arg1:(uint32_t)mode arg2:0 arg3:0 arg4:0 arg5:0];
}

- (void)handleHudSetHostMuted:(BOOL)muted {
    [self emitStreamControlAction:LP_STREAM_ACTION_SET_HOST_MUTED arg1:(muted ? 1U : 0U) arg2:0 arg3:0 arg4:0 arg5:0];
}

- (void)handleHudSetAutoLock:(BOOL)enabled {
    [self emitStreamControlAction:LP_STREAM_ACTION_SET_AUTO_LOCK arg1:(enabled ? 1U : 0U) arg2:0 arg3:0 arg4:0 arg5:0];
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

- (void)handleHudOpenFileTransfer {
    [self emitControlEvent:LP_CONTROL_OPEN_FILE_TRANSFER boolValue:YES];
}

- (void)handleHudOpenTerminal {
    [self emitControlEvent:LP_CONTROL_OPEN_TERMINAL boolValue:YES];
}

- (void)handleHudOpenPortForwarding {
    [self emitControlEvent:LP_CONTROL_OPEN_PORT_FORWARDING boolValue:YES];
}

- (void)handleHudDisconnect {
    [self resetPointerAccumulatorsOnMainThread];
    [self releaseAllPressedKeysOnMainThread];
    [self releasePointerCapture];
    [self setCaptureCursorHiddenOnMainThread:NO];
    [self setMouseCoalescingDisabledOnMainThread:NO];
    [self emitControlEvent:LP_CONTROL_DISCONNECT boolValue:NO];
}

// ============================================================================
// NSWindowDelegate
// ============================================================================

- (void)windowDidBecomeKey:(NSNotification *)notification {
    [self setMouseCoalescingDisabledOnMainThread:YES];
    [self refreshCursorFromCurrentWindowMouseLocationOnMainThread];
}

- (void)windowDidResignKey:(NSNotification *)notification {
    [self setMouseCoalescingDisabledOnMainThread:NO];
    [self resetPointerAccumulatorsOnMainThread];
    [self releaseAllPressedKeysOnMainThread];
    [self releasePointerCapture];
    _pointerInsideStreamView = NO;
    _pointerInVideoArea = NO;
    _pointerOverHud = NO;
    [self setCaptureCursorHiddenOnMainThread:NO];
    if (_absCursorHidden) {
        _absCursorHidden = NO;
        [[NSCursor arrowCursor] set];
    }
    [_escHoldTimer invalidate];
    _escHoldTimer = nil;
}

- (void)windowWillEnterFullScreen:(NSNotification *)notification {
    (void)notification;
    [_hudView dismissActivePopovers];
    if (_window.toolbar != nil) {
        _window.toolbar.visible = NO;
    }
}

- (void)windowDidEnterFullScreen:(NSNotification *)notification {
    (void)notification;
    _isFullscreen = YES;
    _streamTopConstraint.constant = 0.0;
    [_hudView setFullscreenUI:YES];
    [_containerView layoutSubtreeIfNeeded];
    [_streamView syncDrawableSize];
    // Match UU Remote fullscreen UX: briefly present the edge-snapping FloatingBall for ~2.4s
    // then completely detach it from the view hierarchy so CAMetalLayer is the sole layer and
    // macOS engages Apple Silicon Direct-to-Display hardware bypass.
    if (!_hudView.hideFloatingBallInFullscreen) {
        [self setFullscreenHudVisibleOnMainThread:YES];
        [self scheduleFullscreenHudAutoHideOnMainThread];
    } else {
        [self setFullscreenHudVisibleOnMainThread:NO];
    }
}

- (void)windowDidExitFullScreen:(NSNotification *)notification {
    (void)notification;
    _isFullscreen = NO;
    [self cancelFullscreenHudAutoHideOnMainThread];
    [self setFullscreenHudVisibleOnMainThread:NO];
    if (_window.toolbar != nil) {
        _window.toolbar.visible = YES;
    }
    _streamTopConstraint.constant = LP_TITLEBAR_HEIGHT_PT;
    [_hudView setFullscreenUI:NO];
    [_containerView layoutSubtreeIfNeeded];
    [_streamView syncDrawableSize];
}

- (void)windowDidResize:(NSNotification *)notification {
    (void)notification;
    if (_isFullscreen && _fullscreenHudVisible) {
        [_hudView relayoutFloatingBallInContainer:_containerView];
    } else if (!_isFullscreen) {
        [_hudView dismissActivePopovers];
    }
}

- (void)windowWillClose:(NSNotification *)notification {
    [_streamView unregisterDragAndDetachEngine];
    [_hudView detachEngine];
    [self setMouseCoalescingDisabledOnMainThread:NO];
    [self cancelFullscreenHudAutoHideOnMainThread];
    [self resetPointerAccumulatorsOnMainThread];
    [self releaseAllPressedKeysOnMainThread];
    [self releasePointerCapture];
    _pointerInsideStreamView = NO;
    _pointerInVideoArea = NO;
    _pointerOverHud = NO;
    [self setCaptureCursorHiddenOnMainThread:NO];
    if (_absCursorHidden) {
        _absCursorHidden = NO;
        [[NSCursor arrowCursor] set];
    }
    [_escHoldTimer invalidate];
    _escHoldTimer = nil;
    [self emitControlEvent:LP_CONTROL_WINDOW_CLOSED boolValue:NO];
}

// ============================================================================
// Metal Zero-Copy NV12 (8-bit) & P010 (10-bit) Direct Low-Latency Renderer
// (Matches upstream moonlight-qt vt_metal.mm non-VSync fast path:
//  displaySyncEnabled = NO, dedicated QOS_CLASS_USER_INTERACTIVE serial queue,
//  latest-wins pixel buffer handoff, and waitUntilCompleted bounding GPU queue to 1 frame.)
// ============================================================================

- (void)scheduleRenderLocked {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        return;
    }
    if (_metalLayer == nil || _drawableWidth < 1.0 || _drawableHeight < 1.0) {
        return;
    }
    if (_renderQueueScheduled) {
        return;
    }
    _renderQueueScheduled = YES;
    dispatch_async(_renderQueue, ^{
        [self performSerialRender];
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

- (void)performSerialRender {
    if (atomic_load_explicit(&_closed, memory_order_acquire)) {
        os_unfair_lock_lock(&_renderLock);
        _renderQueueScheduled = NO;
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
    _renderQueueScheduled = NO;
    if (!atomic_load_explicit(&_closed, memory_order_acquire) &&
        (_hasPendingFrame || _needsRedraw)) {
        [self scheduleRenderLocked];
    }
    os_unfair_lock_unlock(&_renderLock);
}

- (void)encodeAndPresentPixelBuffer:(CVPixelBufferRef)pixelBuffer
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
        id<CAMetalDrawable> drawable = [layer nextDrawable];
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

        // Upstream moonlight-qt (vt_metal.mm): commit and waitUntilCompleted on the dedicated
        // render queue so at most 1 GPU frame is ever in-flight and CVMetalTextureCache flushes
        // reclaimed surfaces immediately without building multi-frame GPU latency.
        [cmdBuf presentDrawable:drawable];
        [cmdBuf commit];
        [cmdBuf waitUntilCompleted];
        CFRelease(cvTexY);
        CFRelease(cvTexUV);
        CVMetalTextureCacheFlush(texCache, 0);
        if (useCompletedHandlerFallback && cmdBuf.status == MTLCommandBufferStatusCompleted &&
            !atomic_load_explicit(&_closed, memory_order_acquire)) {
            [self emitControlEvent:LP_CONTROL_FIRST_FRAME_PRESENTED boolValue:YES];
        }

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
            [self setCaptureCursorHiddenOnMainThread:NO];
            if (self->_absCursorHidden) {
                self->_absCursorHidden = NO;
                [[NSCursor arrowCursor] set];
            }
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
    os_unfair_lock_unlock(&_renderLock);

    // 4. Close NSWindow and restore AppKit mouse coalescing / cursor state safely on main thread.
    if (atomic_load_explicit(&_windowScheduled, memory_order_acquire)) {
        lp_run_on_main(^{
            [self->_streamView unregisterDragAndDetachEngine];
            [self->_hudView detachEngine];
            [self setMouseCoalescingDisabledOnMainThread:NO];
            [self cancelFullscreenHudAutoHideOnMainThread];
            [self resetPointerAccumulatorsOnMainThread];
            [self releaseAllPressedKeysOnMainThread];
            [self releasePointerCapture];
            self->_pointerInsideStreamView = NO;
            self->_pointerInVideoArea = NO;
            self->_pointerOverHud = NO;
            [self setCaptureCursorHiddenOnMainThread:NO];
            if (self->_absCursorHidden) {
                self->_absCursorHidden = NO;
                [[NSCursor arrowCursor] set];
            }
            [self->_escHoldTimer invalidate];
            self->_escHoldTimer = nil;
            if (self->_window != nil) {
                self->_window.delegate = nil;
                [self->_window orderOut:nil];
                [self->_window close];
                self->_window = nil;
            }
            self->_hudConstraints = nil;
            self->_streamTopConstraint = nil;
            self->_containerView = nil;
            self->_hudView = nil;
            self->_streamView = nil;
        });
    }
}

- (void)dealloc {
    // Synchronously release any remaining C/CF resources without capturing `self` in async blocks.
    atomic_store_explicit(&_closed, true, memory_order_release);
    [self removeCoreAudioDeviceListener];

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
    _onStreamControl = NULL;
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

void lp_player_sync_stream_state(LPPlayerHandle *handle, const LPStreamStateSnapshot *state) {
    if (handle == NULL || state == NULL) {
        return;
    }
    LPPlayerEngine *engine = (__bridge LPPlayerEngine *)handle;
    [engine syncStreamState:*state];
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

uint32_t lp_native_primary_display_refresh_hz(void) {
    CGDirectDisplayID mainId = CGMainDisplayID();
    CGDisplayModeRef mode = CGDisplayCopyDisplayMode(mainId);
    double rate = 0.0;
    if (mode != NULL) {
        rate = CGDisplayModeGetRefreshRate(mode);
        CGDisplayModeRelease(mode);
    }
    if (rate >= 15.0 && rate <= 480.0) {
        return (uint32_t)llround(rate);
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    CVDisplayLinkRef link = NULL;
    if (CVDisplayLinkCreateWithCGDisplay(mainId, &link) == kCVReturnSuccess && link != NULL) {
        CVTime period = CVDisplayLinkGetNominalOutputVideoRefreshPeriod(link);
        CVDisplayLinkRelease(link);
        if ((period.flags & kCVTimeIsIndefinite) == 0 && period.timeValue > 0 && period.timeScale > 0) {
            double hz = (double)period.timeScale / (double)period.timeValue;
            if (hz >= 15.0 && hz <= 480.0) {
                return (uint32_t)llround(hz);
            }
        }
    }
#pragma clang diagnostic pop
    return 60;
}

bool lp_native_primary_display_resolution(uint32_t *out_width, uint32_t *out_height) {
    if (out_width == NULL || out_height == NULL) {
        return false;
    }
    CGDirectDisplayID mainId = CGMainDisplayID();
    CGDisplayModeRef mode = CGDisplayCopyDisplayMode(mainId);
    size_t w = 0;
    size_t h = 0;
    if (mode != NULL) {
        w = CGDisplayModeGetPixelWidth(mode);
        h = CGDisplayModeGetPixelHeight(mode);
        CGDisplayModeRelease(mode);
    }
    if (w < 320 || h < 240) {
        w = CGDisplayPixelsWide(mainId);
        h = CGDisplayPixelsHigh(mainId);
    }
    if (w >= 320 && h >= 240) {
        *out_width = (uint32_t)w;
        *out_height = (uint32_t)h;
        return true;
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
