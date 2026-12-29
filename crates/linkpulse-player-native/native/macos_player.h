#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct LPPlayerHandle LPPlayerHandle;

typedef enum LPVideoCodec {
    LP_CODEC_H264 = 1,
    LP_CODEC_HEVC = 2,
    LP_CODEC_AV1 = 3,
} LPVideoCodec;

typedef enum LPControlEventKind {
    LP_CONTROL_DISCONNECT = 1,
    LP_CONTROL_CYCLE_QUALITY = 2,
    LP_CONTROL_TOGGLE_AUDIO = 3,
    LP_CONTROL_TOGGLE_VIRTUAL_DISPLAY = 4,
    LP_CONTROL_WINDOW_CLOSED = 5,
    LP_CONTROL_TOGGLE_VIEW_ONLY = 6,
    LP_CONTROL_SEND_CTRL_ALT_DEL = 7,
    LP_CONTROL_FIRST_FRAME_PRESENTED = 8,
    LP_CONTROL_OPEN_FILE_TRANSFER = 9,
    LP_CONTROL_OPEN_TERMINAL = 10,
    LP_CONTROL_OPEN_PORT_FORWARDING = 11,
} LPControlEventKind;

typedef enum LPResolutionMode {
    LP_RES_FOLLOW_CONTROLLER = 0,
    LP_RES_FOLLOW_HOST = 1,
    LP_RES_CUSTOM = 2,
} LPResolutionMode;

typedef enum LPPrivacyScreenMode {
    LP_PRIVACY_OFF = 0,
    LP_PRIVACY_BLANK_SCREEN = 1,
    LP_PRIVACY_CLOSE_DISPLAY = 2,
} LPPrivacyScreenMode;

typedef enum LPStreamQualityMode {
    LP_QUALITY_AUTO = 0,
    LP_QUALITY_SMOOTH = 1,
    LP_QUALITY_HD = 2,
    LP_QUALITY_ULTRA_HD = 3,
    LP_QUALITY_BLURAY = 4,
    LP_QUALITY_ORIGINAL = 5,
} LPStreamQualityMode;

typedef enum LPColorMode {
    LP_COLOR_STANDARD_420 = 0,
    LP_COLOR_TRUE_444 = 1,
    LP_COLOR_HDR10 = 2,
} LPColorMode;

typedef enum LPCodecPreference {
    LP_CODEC_PREF_AUTO = 0,
    LP_CODEC_PREF_H264 = 1,
    LP_CODEC_PREF_HEVC = 2,
    LP_CODEC_PREF_AV1 = 3,
} LPCodecPreference;

typedef enum LPStreamControlAction {
    LP_STREAM_ACTION_SET_RESOLUTION = 1,
    LP_STREAM_ACTION_SET_FPS = 2,
    LP_STREAM_ACTION_SET_QUALITY_MODE = 3,
    LP_STREAM_ACTION_SET_BITRATE = 4,
    LP_STREAM_ACTION_SET_CODEC_PREF = 5,
    LP_STREAM_ACTION_SET_COLOR_MODE = 6,
    LP_STREAM_ACTION_SET_PRIVACY_MODE = 7,
    LP_STREAM_ACTION_SET_HOST_MUTED = 8,
    LP_STREAM_ACTION_SET_AUTO_LOCK = 9,
} LPStreamControlAction;

typedef struct LPStreamStateSnapshot {
    uint32_t width;
    uint32_t height;
    uint32_t fps;
    uint32_t bitrate_kbps;
    uint32_t controller_width;
    uint32_t controller_height;
    uint32_t host_native_width;
    uint32_t host_native_height;
    uint32_t resolution_mode;
    bool virtual_display;
    bool virtual_display_supported;
    uint32_t quality_mode;
    bool custom_bitrate_enabled;
    uint32_t custom_bitrate_kbps;
    uint32_t codec;
    uint32_t codec_preference;
    uint32_t color_mode;
    uint32_t privacy_mode;
    bool host_muted;
    bool auto_lock_on_disconnect;
    bool reconfiguring;
} LPStreamStateSnapshot;

typedef enum LPSubmitStatus {
    LP_SUBMIT_OK = 0,
    LP_SUBMIT_NEED_IDR = -1,
    LP_SUBMIT_INVALID_DATA = -2,
    LP_SUBMIT_DECODER_ERROR = -3,
    LP_SUBMIT_CLOSED = -4,
} LPSubmitStatus;

typedef enum LPInputEventKind {
    LP_INPUT_MOUSE_RELATIVE = 1,
    LP_INPUT_MOUSE_POSITION = 2,
    LP_INPUT_MOUSE_BUTTON = 3,
    LP_INPUT_SCROLL = 4,
    LP_INPUT_KEY = 5,
} LPInputEventKind;

typedef struct LPRawInputEvent {
    uint32_t kind;
    int16_t dx;
    int16_t dy;
    double view_x;
    double view_y;
    double view_width;
    double view_height;
    uint32_t video_width;
    uint32_t video_height;
    uint8_t button;
    bool pressed;
    uint16_t mac_keycode;
    uint64_t mac_modifiers;
} LPRawInputEvent;

typedef void (*LPInputCallback)(void *user_data, const LPRawInputEvent *event);
typedef void (*LPControlCallback)(void *user_data, uint32_t control_kind, bool bool_value);
// Rich live stream control callback for resolution, virtual display, bitrate, FPS, codec, color,
// privacy screen mode, host mute, and auto-lock actions.
// - SET_RESOLUTION: arg1=LPResolutionMode, arg2=width, arg3=height, arg4=virtual_display (-1 keep, 0 off, 1 on), arg5=fps (0 keep)
// - SET_FPS: arg1=fps
// - SET_QUALITY_MODE: arg1=LPStreamQualityMode
// - SET_BITRATE: arg1=custom (0/1), arg2=bitrate_kbps
// - SET_CODEC_PREF: arg1=LPCodecPreference
// - SET_COLOR_MODE: arg1=LPColorMode
// - SET_PRIVACY_MODE: arg1=LPPrivacyScreenMode
// - SET_HOST_MUTED: arg1=muted (0/1)
// - SET_AUTO_LOCK: arg1=enabled (0/1)
typedef void (*LPStreamControlCallback)(
    void *user_data,
    uint32_t action,
    uint32_t arg1,
    uint32_t arg2,
    uint32_t arg3,
    int32_t arg4,
    uint32_t arg5
);
// Synchronous callback delivering an array of NUL-terminated UTF-8 local file paths.
// All strings and the array are owned by the native ObjC caller and remain valid only for
// the duration of this call; the callee must copy any paths it wishes to retain.
typedef void (*LPFileDropCallback)(void *user_data, const char *const *paths, size_t count);
typedef void (*LPDestroyCallback)(void *user_data);

typedef struct LPPlayerCreateConfig {
    const char *session_id;
    const char *device_name;
    uint32_t width;
    uint32_t height;
    uint32_t fps;
    uint32_t codec;
    bool view_only;
    bool virtual_display;
    void *user_data;
    LPInputCallback on_input;
    LPControlCallback on_control;
    LPFileDropCallback on_file_drop;
    LPDestroyCallback on_destroy;
    LPStreamControlCallback on_stream_control;
} LPPlayerCreateConfig;

LPPlayerHandle *lp_player_open(
    const LPPlayerCreateConfig *config,
    char *err_buf,
    size_t err_buf_len
);

int32_t lp_player_submit_video_annex_b(
    LPPlayerHandle *handle,
    uint32_t codec,
    bool is_idr,
    const uint8_t *data,
    size_t len,
    uint64_t pts_us
);

int32_t lp_player_submit_opus_packet(
    LPPlayerHandle *handle,
    const uint8_t *data,
    size_t len
);

void lp_player_update_telemetry(
    LPPlayerHandle *handle,
    uint32_t rtt_ms,
    uint32_t fps,
    uint32_t width,
    uint32_t height
);

void lp_player_set_view_only(LPPlayerHandle *handle, bool view_only);

void lp_player_set_audio_enabled(LPPlayerHandle *handle, bool enabled);

void lp_player_sync_stream_state(LPPlayerHandle *handle, const LPStreamStateSnapshot *state);

uint64_t lp_player_rendered_frame_count(LPPlayerHandle *handle);

void lp_player_close(LPPlayerHandle *handle);

void lp_player_release(LPPlayerHandle *handle);

// Headless native capability / self-test probes (no NSWindow created).
uint32_t lp_native_abi_version(void);

bool lp_native_supports_hardware_av1(void);

uint32_t lp_native_primary_display_refresh_hz(void);

bool lp_native_primary_display_resolution(uint32_t *out_width, uint32_t *out_height);

int32_t lp_native_probe_metal_pipeline(char *err_buf, size_t err_buf_len);

int32_t lp_native_probe_audio_opus_converter(char *err_buf, size_t err_buf_len);

int32_t lp_native_probe_audio_opus_decode(
    const uint8_t *packet,
    size_t len,
    uint32_t *out_frames,
    char *err_buf,
    size_t err_buf_len
);

int32_t lp_native_probe_videotoolbox_annex_b(
    uint32_t codec,
    const uint8_t *data,
    size_t len,
    uint32_t *out_width,
    uint32_t *out_height,
    char *err_buf,
    size_t err_buf_len
);

#ifdef __cplusplus
}
#endif
