//! Frozen C-ABI types and all `extern "C"` exports matching `include/linkpulse_ffi.h`.
//!
//! Every exported function catches all Rust panics via `std::panic::catch_unwind` so panics can
//! never unwind across the C FFI boundary (zero UB).

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::panic::{self, AssertUnwindSafe};
use std::ptr;

use crate::client::MobileClient;

/// Frozen ABI version constant matching `#define LINKPULSE_FFI_ABI_VERSION 1u`.
pub const LINKPULSE_FFI_ABI_VERSION: u32 = 1;

/// Opaque C handle owning a thread-safe `ControllerOnly` [`MobileClient`].
pub struct LpClientHandle {
    client: MobileClient,
}

/// C-ABI status code matching `enum LpFfiStatus` in `linkpulse_ffi.h`.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LpFfiStatus {
    Ok = 0,
    ErrNullPtr = 1,
    ErrInvalidUtf8 = 2,
    ErrInvalidArg = 3,
    ErrUnauthorized = 4,
    ErrUnsupported = 5,
    ErrInternal = 6,
    ErrNotConnected = 7,
}

/// ABI-compatible wrapper for `enum LpTouchAction` in `linkpulse_ffi.h`.
///
/// Using `#[repr(transparent)]` over `c_int` matches C `enum LpTouchAction` on all supported
/// 64-bit mobile & desktop ABIs while avoiding Rust enum discriminant UB if foreign callers pass
/// an out-of-range integer.
#[repr(transparent)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LpTouchAction(pub c_int);

impl LpTouchAction {
    pub const LP_TOUCH_DOWN: Self = Self(0);
    pub const LP_TOUCH_MOVE: Self = Self(1);
    pub const LP_TOUCH_UP: Self = Self(2);
    pub const LP_TOUCH_CANCEL: Self = Self(3);

    pub const fn is_valid_raw(raw: c_int) -> bool {
        matches!(raw, 0..=3)
    }
}

pub type LpEventCallback = Option<unsafe extern "C" fn(user_data: *mut c_void, event_json: *const c_char)>;
pub type LpVideoFrameCallback = Option<
    unsafe extern "C" fn(
        user_data: *mut c_void,
        annex_b_ptr: *const u8,
        annex_b_len: usize,
        pts_us: u64,
        is_idr: bool,
    ),
>;
pub type LpAudioPacketCallback = Option<
    unsafe extern "C" fn(
        user_data: *mut c_void,
        opus_ptr: *const u8,
        opus_len: usize,
        pts_us: u64,
    ),
>;

fn catch_status<F: FnOnce() -> LpFfiStatus>(f: F) -> LpFfiStatus {
    panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or(LpFfiStatus::ErrInternal)
}

fn catch_ptr<T, F: FnOnce() -> *mut T>(f: F) -> *mut T {
    panic::catch_unwind(AssertUnwindSafe(f)).unwrap_or(ptr::null_mut())
}

fn catch_void<F: FnOnce()>(f: F) {
    let _ = panic::catch_unwind(AssertUnwindSafe(f));
}

unsafe fn read_required_str<'a>(ptr: *const c_char) -> Result<&'a str, LpFfiStatus> {
    if ptr.is_null() {
        return Err(LpFfiStatus::ErrNullPtr);
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|_| LpFfiStatus::ErrInvalidUtf8)
}

unsafe fn read_optional_str<'a>(ptr: *const c_char) -> Result<Option<&'a str>, LpFfiStatus> {
    if ptr.is_null() {
        return Ok(None);
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map(Some)
        .map_err(|_| LpFfiStatus::ErrInvalidUtf8)
}

fn alloc_c_string(mut s: String) -> Option<*mut c_char> {
    if s.as_bytes().contains(&0) {
        s = s.replace('\0', "");
    }
    CString::new(s).ok().map(CString::into_raw)
}

unsafe fn init_out_ptr(out_ptr: *mut *mut c_char) -> Result<(), LpFfiStatus> {
    if out_ptr.is_null() {
        return Err(LpFfiStatus::ErrNullPtr);
    }
    *out_ptr = ptr::null_mut();
    Ok(())
}

unsafe fn write_out_string(out_ptr: *mut *mut c_char, value: String) -> LpFfiStatus {
    match alloc_c_string(value) {
        Some(raw) => {
            *out_ptr = raw;
            LpFfiStatus::Ok
        }
        None => LpFfiStatus::ErrInternal,
    }
}

/* =========================================================================
 * Lifecycle & memory management
 * ========================================================================= */

#[no_mangle]
pub extern "C" fn lp_ffi_abi_version() -> u32 {
    LINKPULSE_FFI_ABI_VERSION
}

/// # Safety
/// `ptr` must be either NULL or a pointer previously returned by an `lp_ffi_*` function and not
/// yet freed.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_free_string(ptr: *mut c_char) {
    catch_void(|| {
        if !ptr.is_null() {
            drop(CString::from_raw(ptr));
        }
    });
}

/// # Safety
/// `data_dir_utf8` must be a valid NUL-terminated UTF-8 string; `device_name_utf8` may be NULL or
/// a valid NUL-terminated UTF-8 string.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_client_create(
    data_dir_utf8: *const c_char,
    device_name_utf8: *const c_char,
) -> *mut LpClientHandle {
    catch_ptr(|| {
        let Ok(data_dir) = read_required_str(data_dir_utf8) else {
            return ptr::null_mut();
        };
        let Ok(device_name) = read_optional_str(device_name_utf8) else {
            return ptr::null_mut();
        };
        match MobileClient::create(data_dir, device_name) {
            Ok(client) => Box::into_raw(Box::new(LpClientHandle { client })),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// # Safety
/// `handle` must be NULL or a live pointer returned by `lp_ffi_client_create` and destroyed at
/// most once.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_client_destroy(handle: *mut LpClientHandle) {
    catch_void(|| {
        if !handle.is_null() {
            let mut boxed = Box::from_raw(handle);
            boxed.client.shutdown_internal();
            drop(boxed);
        }
    });
}

/// # Safety
/// `handle` must be a valid live `LpClientHandle` pointer. Any registered callbacks and `user_data`
/// must remain valid until cleared via `lp_ffi_set_callbacks` or before `lp_ffi_client_destroy`.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_set_callbacks(
    handle: *mut LpClientHandle,
    user_data: *mut c_void,
    on_event: LpEventCallback,
    on_video: LpVideoFrameCallback,
    on_audio: LpAudioPacketCallback,
) -> LpFfiStatus {
    catch_status(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        handle_ref
            .client
            .set_callbacks(user_data, on_event, on_video, on_audio)
    })
}

/* =========================================================================
 * Discovery, auth, trust & session control
 * ========================================================================= */

/// # Safety
/// `handle` must be NULL or a valid live `LpClientHandle` pointer. Returned `char*` must be freed
/// via `lp_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_list_devices_json(handle: *const LpClientHandle) -> *mut c_char {
    catch_ptr(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return ptr::null_mut();
        };
        match handle_ref.client.list_devices_json() {
            Ok(json) => alloc_c_string(json).unwrap_or(ptr::null_mut()),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// # Safety
/// `handle` must be NULL or a valid live `LpClientHandle` pointer. Returned `char*` must be freed
/// via `lp_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_get_auth_state_json(handle: *const LpClientHandle) -> *mut c_char {
    catch_ptr(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return ptr::null_mut();
        };
        match handle_ref.client.get_auth_state_json() {
            Ok(json) => alloc_c_string(json).unwrap_or(ptr::null_mut()),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// # Safety
/// `handle` must be NULL or a valid live `LpClientHandle` pointer. Returned `char*` must be freed
/// via `lp_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_get_capabilities_json(
    handle: *const LpClientHandle,
) -> *mut c_char {
    catch_ptr(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return ptr::null_mut();
        };
        match handle_ref.client.get_capabilities_json() {
            Ok(json) => alloc_c_string(json).unwrap_or(ptr::null_mut()),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// # Safety
/// All pointer arguments must be valid non-NULL pointers; `out_record_json` receives a heap UTF-8
/// JSON string that the caller must release via `lp_ffi_free_string`.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_redeem_lan_pair_json(
    handle: *mut LpClientHandle,
    target_addr_utf8: *const c_char,
    code_utf8: *const c_char,
    expected_spki_utf8: *const c_char,
    out_record_json: *mut *mut c_char,
) -> LpFfiStatus {
    catch_status(|| {
        if let Err(err) = init_out_ptr(out_record_json) {
            return err;
        }
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        let target_addr = match read_required_str(target_addr_utf8) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let code = match read_required_str(code_utf8) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let expected_spki = match read_required_str(expected_spki_utf8) {
            Ok(s) => s,
            Err(err) => return err,
        };

        match handle_ref
            .client
            .redeem_lan_pair_json(target_addr, code, expected_spki)
        {
            Ok(json) => write_out_string(out_record_json, json),
            Err(status) => status,
        }
    })
}

/// # Safety
/// `handle` and `device_id_utf8` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_revoke_host(
    handle: *mut LpClientHandle,
    device_id_utf8: *const c_char,
) -> LpFfiStatus {
    catch_status(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        let device_id = match read_required_str(device_id_utf8) {
            Ok(s) => s,
            Err(err) => return err,
        };
        handle_ref.client.revoke_host(device_id)
    })
}

/// # Safety
/// `handle`, `session_request_json`, and `out_descriptor_json` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_start_session_json(
    handle: *mut LpClientHandle,
    session_request_json: *const c_char,
    out_descriptor_json: *mut *mut c_char,
) -> LpFfiStatus {
    catch_status(|| {
        if let Err(err) = init_out_ptr(out_descriptor_json) {
            return err;
        }
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        let req_json = match read_required_str(session_request_json) {
            Ok(s) => s,
            Err(err) => return err,
        };
        match handle_ref.client.start_session_json(req_json) {
            Ok(desc_json) => write_out_string(out_descriptor_json, desc_json),
            Err(status) => status,
        }
    })
}

/// # Safety
/// `handle` must be a valid pointer.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_stop_session(handle: *mut LpClientHandle) -> LpFfiStatus {
    catch_status(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        handle_ref.client.stop_session()
    })
}

/* =========================================================================
 * Hot-path controller input (touch, absolute mouse, keyboard)
 * ========================================================================= */

/// # Safety
/// `handle` must be a valid pointer.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_send_touch(
    handle: *mut LpClientHandle,
    pointer_id: u32,
    action: LpTouchAction,
    x_norm: f32,
    y_norm: f32,
    pressure: f32,
) -> LpFfiStatus {
    catch_status(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        handle_ref
            .client
            .send_touch(pointer_id, action.0, x_norm, y_norm, pressure)
    })
}

/// # Safety
/// `handle` must be a valid pointer.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_send_mouse_abs(
    handle: *mut LpClientHandle,
    x: i16,
    y: i16,
    ref_width: i16,
    ref_height: i16,
) -> LpFfiStatus {
    catch_status(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        handle_ref
            .client
            .send_mouse_abs(x, y, ref_width, ref_height)
    })
}

/// # Safety
/// `handle` must be a valid pointer.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_send_key(
    handle: *mut LpClientHandle,
    vk_code: i16,
    pressed: bool,
    modifiers: u8,
) -> LpFfiStatus {
    catch_status(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        handle_ref.client.send_key(vk_code, pressed, modifiers)
    })
}

/* =========================================================================
 * Ordinary-user host tools bridged for mobile controllers
 * ========================================================================= */

/// # Safety
/// `handle`, `target_device_id_utf8`, and `text_utf8` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_clipboard_sync_text(
    handle: *mut LpClientHandle,
    target_device_id_utf8: *const c_char,
    text_utf8: *const c_char,
) -> LpFfiStatus {
    catch_status(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        let target_device_id = match read_required_str(target_device_id_utf8) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let text = match read_required_str(text_utf8) {
            Ok(s) => s,
            Err(err) => return err,
        };
        handle_ref.client.clipboard_sync_text(target_device_id, text)
    })
}

/// # Safety
/// `handle`, `transfer_request_json`, and `out_item_json` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_file_transfer_enqueue_json(
    handle: *mut LpClientHandle,
    transfer_request_json: *const c_char,
    out_item_json: *mut *mut c_char,
) -> LpFfiStatus {
    catch_status(|| {
        if let Err(err) = init_out_ptr(out_item_json) {
            return err;
        }
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        let req_json = match read_required_str(transfer_request_json) {
            Ok(s) => s,
            Err(err) => return err,
        };
        match handle_ref.client.file_transfer_enqueue_json(req_json) {
            Ok(item_json) => write_out_string(out_item_json, item_json),
            Err(status) => status,
        }
    })
}

/// # Safety
/// `handle`, `open_request_json`, and `out_session_json` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_terminal_open_json(
    handle: *mut LpClientHandle,
    open_request_json: *const c_char,
    out_session_json: *mut *mut c_char,
) -> LpFfiStatus {
    catch_status(|| {
        if let Err(err) = init_out_ptr(out_session_json) {
            return err;
        }
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        let req_json = match read_required_str(open_request_json) {
            Ok(s) => s,
            Err(err) => return err,
        };
        match handle_ref.client.terminal_open_json(req_json) {
            Ok(sess_json) => write_out_string(out_session_json, sess_json),
            Err(status) => status,
        }
    })
}

/// # Safety
/// `handle`, `terminal_id_utf8`, and `data_b64_utf8` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_terminal_write_b64(
    handle: *mut LpClientHandle,
    terminal_id_utf8: *const c_char,
    data_b64_utf8: *const c_char,
) -> LpFfiStatus {
    catch_status(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        let terminal_id = match read_required_str(terminal_id_utf8) {
            Ok(s) => s,
            Err(err) => return err,
        };
        let data_b64 = match read_required_str(data_b64_utf8) {
            Ok(s) => s,
            Err(err) => return err,
        };
        handle_ref.client.terminal_write_b64(terminal_id, data_b64)
    })
}

/// # Safety
/// `handle` and `terminal_id_utf8` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_terminal_resize(
    handle: *mut LpClientHandle,
    terminal_id_utf8: *const c_char,
    cols: u16,
    rows: u16,
) -> LpFfiStatus {
    catch_status(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        let terminal_id = match read_required_str(terminal_id_utf8) {
            Ok(s) => s,
            Err(err) => return err,
        };
        handle_ref.client.terminal_resize(terminal_id, cols, rows)
    })
}

/// # Safety
/// `handle` and `terminal_id_utf8` must be valid pointers.
#[no_mangle]
pub unsafe extern "C" fn lp_ffi_terminal_close(
    handle: *mut LpClientHandle,
    terminal_id_utf8: *const c_char,
) -> LpFfiStatus {
    catch_status(|| {
        let Some(handle_ref) = handle.as_ref() else {
            return LpFfiStatus::ErrNullPtr;
        };
        let terminal_id = match read_required_str(terminal_id_utf8) {
            Ok(s) => s,
            Err(err) => return err,
        };
        handle_ref.client.terminal_close(terminal_id)
    })
}
