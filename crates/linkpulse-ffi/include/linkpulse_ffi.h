#ifndef LINKPULSE_FFI_H
#define LINKPULSE_FFI_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Frozen LinkPulse Mobile FFI C-ABI version (`Wave 3` contract).
 *
 * Ownership & thread-safety contract:
 * 1. Every `char*` returned by `lp_ffi_*` functions is heap-allocated UTF-8 JSON owned by the
 *    caller and MUST be released via `lp_ffi_free_string`. Passing NULL is a safe no-op.
 * 2. Every input `const char*` is borrowed only for the duration of the call and must be valid
 *    NUL-terminated UTF-8.
 * 3. `LpClientHandle*` is thread-safe (`Send + Sync` internally) and MUST be destroyed exactly
 *    once via `lp_ffi_client_destroy` after all callbacks have ceased.
 * 4. Video/audio hot-path callbacks receive borrowed byte slices valid ONLY during the callback
 *    invocation; Swift/Kotlin receivers must decode or copy synchronously before returning.
 */
#define LINKPULSE_FFI_ABI_VERSION 1u

typedef struct LpClientHandle LpClientHandle;

typedef enum LpFfiStatus {
    LP_FFI_OK = 0,
    LP_FFI_ERR_NULL_PTR = 1,
    LP_FFI_ERR_INVALID_UTF8 = 2,
    LP_FFI_ERR_INVALID_ARG = 3,
    LP_FFI_ERR_UNAUTHORIZED = 4,
    LP_FFI_ERR_UNSUPPORTED = 5,
    LP_FFI_ERR_INTERNAL = 6,
    LP_FFI_ERR_NOT_CONNECTED = 7
} LpFfiStatus;

typedef enum LpTouchAction {
    LP_TOUCH_DOWN = 0,
    LP_TOUCH_MOVE = 1,
    LP_TOUCH_UP = 2,
    LP_TOUCH_CANCEL = 3
} LpTouchAction;

typedef void (*LpEventCallback)(void *user_data, const char *event_json);
typedef void (*LpVideoFrameCallback)(
    void *user_data,
    const uint8_t *annex_b_ptr,
    size_t annex_b_len,
    uint64_t pts_us,
    bool is_idr
);
typedef void (*LpAudioPacketCallback)(
    void *user_data,
    const uint8_t *opus_ptr,
    size_t opus_len,
    uint64_t pts_us
);

/* Lifecycle & memory management */
uint32_t lp_ffi_abi_version(void);
void lp_ffi_free_string(char *ptr);

LpClientHandle *lp_ffi_client_create(const char *data_dir_utf8, const char *device_name_utf8);
void lp_ffi_client_destroy(LpClientHandle *handle);

LpFfiStatus lp_ffi_set_callbacks(
    LpClientHandle *handle,
    void *user_data,
    LpEventCallback on_event,
    LpVideoFrameCallback on_video,
    LpAudioPacketCallback on_audio
);

/* Discovery, auth, trust & session control (JSON DTOs aligned with `linkpulse-proto`) */
char *lp_ffi_list_devices_json(const LpClientHandle *handle);
char *lp_ffi_get_auth_state_json(const LpClientHandle *handle);
char *lp_ffi_get_capabilities_json(const LpClientHandle *handle);

LpFfiStatus lp_ffi_redeem_lan_pair_json(
    LpClientHandle *handle,
    const char *target_addr_utf8,
    const char *code_utf8,
    const char *expected_spki_utf8,
    char **out_record_json
);

LpFfiStatus lp_ffi_revoke_host(LpClientHandle *handle, const char *device_id_utf8);

LpFfiStatus lp_ffi_start_session_json(
    LpClientHandle *handle,
    const char *session_request_json,
    char **out_descriptor_json
);
LpFfiStatus lp_ffi_stop_session(LpClientHandle *handle);

/* Hot-path controller input (touch, absolute mouse, keyboard) */
LpFfiStatus lp_ffi_send_touch(
    LpClientHandle *handle,
    uint32_t pointer_id,
    LpTouchAction action,
    float x_norm,
    float y_norm,
    float pressure
);

LpFfiStatus lp_ffi_send_mouse_abs(
    LpClientHandle *handle,
    int16_t x,
    int16_t y,
    int16_t ref_width,
    int16_t ref_height
);

LpFfiStatus lp_ffi_send_key(
    LpClientHandle *handle,
    int16_t vk_code,
    bool pressed,
    uint8_t modifiers
);

/* Ordinary-user host tools bridged for mobile controllers (clipboard, file, terminal) */
LpFfiStatus lp_ffi_clipboard_sync_text(
    LpClientHandle *handle,
    const char *target_device_id_utf8,
    const char *text_utf8
);

LpFfiStatus lp_ffi_file_transfer_enqueue_json(
    LpClientHandle *handle,
    const char *transfer_request_json,
    char **out_item_json
);

LpFfiStatus lp_ffi_terminal_open_json(
    LpClientHandle *handle,
    const char *open_request_json,
    char **out_session_json
);

LpFfiStatus lp_ffi_terminal_write_b64(
    LpClientHandle *handle,
    const char *terminal_id_utf8,
    const char *data_b64_utf8
);

LpFfiStatus lp_ffi_terminal_resize(
    LpClientHandle *handle,
    const char *terminal_id_utf8,
    uint16_t cols,
    uint16_t rows
);

LpFfiStatus lp_ffi_terminal_close(
    LpClientHandle *handle,
    const char *terminal_id_utf8
);

#ifdef __cplusplus
}
#endif

#endif /* LINKPULSE_FFI_H */
