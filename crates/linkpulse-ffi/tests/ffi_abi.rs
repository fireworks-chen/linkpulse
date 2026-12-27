//! Comprehensive C-ABI integration, security, and memory-safety tests for `linkpulse-ffi`.

use std::ffi::{c_char, c_void, CStr, CString};
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::ptr;
use std::sync::{Arc, Mutex};
use std::thread;

use linkpulse_core::foundation::tls::{generate_self_signed_identity, BusTlsServerConfig};
use linkpulse_core::host_control::{HostControlContract, HostControlError};
use linkpulse_core::lan_pair::{LanPairHostMetadata, LanPairingServer};
use linkpulse_core::{AuthSessionState, TrustOrigin, TrustStore, TrustedHostRecord};
use linkpulse_ffi::{
    list_cached_devices, lp_ffi_abi_version, lp_ffi_client_create, lp_ffi_client_destroy,
    lp_ffi_clipboard_sync_text, lp_ffi_file_transfer_enqueue_json, lp_ffi_free_string,
    lp_ffi_get_auth_state_json, lp_ffi_get_capabilities_json, lp_ffi_list_devices_json,
    lp_ffi_redeem_lan_pair_json, lp_ffi_revoke_host, lp_ffi_send_key, lp_ffi_send_mouse_abs,
    lp_ffi_send_touch, lp_ffi_set_callbacks, lp_ffi_start_session_json, lp_ffi_stop_session,
    lp_ffi_terminal_close, lp_ffi_terminal_open_json, lp_ffi_terminal_resize,
    lp_ffi_terminal_write_b64, LpClientHandle, LpFfiStatus, LpTouchAction, MobileSessionDescriptor,
    LINKPULSE_FFI_ABI_VERSION,
};
use linkpulse_proto::{
    AudioCaptureMode, ConflictPolicy, ConnectionState, DeviceInfo, DeviceOs, DeviceStatus,
    EngineOtpTicket, HostCapabilities, HostRuntimeStatus, HostSupportLevel, LinkPulsePermission,
    PairedEngineClient, PermissionKind, PermissionPreset, QualityPreset, SessionPermission,
    SessionRequest, ToolPermission, TransferDirection, TransferItem, TransferRequest,
    TransferSourceKind, TransferState, VirtualDisplayCapability,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use uuid::Uuid;

struct MockOtpHostControl {
    host_spki_sha256: String,
}

impl HostControlContract for MockOtpHostControl {
    fn status<'life0, 'async_trait>(
        &'life0 self,
    ) -> Pin<Box<dyn Future<Output = Result<HostRuntimeStatus, HostControlError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(HostRuntimeStatus::unsupported("mock host")) })
    }

    fn probe<'life0, 'async_trait>(
        &'life0 self,
        _allow_remote: bool,
    ) -> Pin<Box<dyn Future<Output = Result<HostRuntimeStatus, HostControlError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(HostRuntimeStatus::unsupported("mock host")) })
    }

    fn set_allow_remote<'life0, 'async_trait>(
        &'life0 self,
        _allow: bool,
    ) -> Pin<Box<dyn Future<Output = Result<HostRuntimeStatus, HostControlError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(HostRuntimeStatus::unsupported("mock host")) })
    }

    fn issue_engine_otp<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _client_name: &'life1 str,
    ) -> Pin<Box<dyn Future<Output = Result<EngineOtpTicket, HostControlError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        let spki = self.host_spki_sha256.clone();
        Box::pin(async move {
            Ok(EngineOtpTicket {
                pin: "8421".to_string(),
                passphrase: "ffi-tls-pinned-otp-passphrase".to_string(),
                expires_at: HostRuntimeStatus::unsupported("").updated_at,
                host_spki_sha256: Some(spki),
            })
        })
    }

    fn submit_engine_pin<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        _pin: &'life1 str,
        _client_name: &'life2 str,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostControlError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(()) })
    }

    fn list_clients<'life0, 'async_trait>(
        &'life0 self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<PairedEngineClient>, HostControlError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn update_client_permission<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _uuid: &'life1 str,
        _perm: LinkPulsePermission,
        _always_vdisp: bool,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostControlError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(()) })
    }

    fn revoke_client<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _uuid: &'life1 str,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostControlError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(()) })
    }

    fn disconnect_session<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _uuid: Option<&'life1 str>,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostControlError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(()) })
    }

    fn send_sas<'life0, 'async_trait>(
        &'life0 self,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostControlError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Err(HostControlError::Unsupported) })
    }

    fn open_permission_settings<'life0, 'async_trait>(
        &'life0 self,
        _kind: PermissionKind,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostControlError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(()) })
    }

    fn shutdown<'life0, 'async_trait>(
        &'life0 self,
    ) -> Pin<Box<dyn Future<Output = Result<(), HostControlError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async { Ok(()) })
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("linkpulse-ffi-{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path_cstr(&self) -> CString {
        CString::new(self.path.to_string_lossy().as_ref()).expect("valid utf-8 temp path")
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

unsafe fn take_owned_json(ptr: *mut c_char) -> String {
    assert!(!ptr.is_null(), "expected non-null heap JSON string");
    let s = CStr::from_ptr(ptr)
        .to_str()
        .expect("FFI returned valid UTF-8")
        .to_string();
    lp_ffi_free_string(ptr);
    s
}

struct EventCollector {
    events: Mutex<Vec<Value>>,
}

impl EventCollector {
    fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    fn snapshot(&self) -> Vec<Value> {
        self.events.lock().unwrap().clone()
    }

    fn clear(&self) {
        self.events.lock().unwrap().clear();
    }
}

unsafe extern "C" fn collect_event_cb(user_data: *mut c_void, event_json: *const c_char) {
    if user_data.is_null() || event_json.is_null() {
        return;
    }
    let collector = &*(user_data as *const EventCollector);
    let raw = CStr::from_ptr(event_json)
        .to_str()
        .expect("event callback JSON must be valid UTF-8");
    let val: Value = serde_json::from_str(raw).expect("event callback payload must be valid JSON");
    collector.events.lock().unwrap().push(val);
}

unsafe extern "C" fn noop_video_cb(
    _user_data: *mut c_void,
    _annex_b_ptr: *const u8,
    _annex_b_len: usize,
    _pts_us: u64,
    _is_idr: bool,
) {
}

unsafe extern "C" fn noop_audio_cb(
    _user_data: *mut c_void,
    _opus_ptr: *const u8,
    _opus_len: usize,
    _pts_us: u64,
) {
}

fn make_session_request_json(
    target_device_id: &str,
    view_only: bool,
    requested_permissions: Option<SessionPermission>,
) -> CString {
    let req = SessionRequest {
        target_device_id: target_device_id.to_string(),
        quality: QualityPreset::Balanced,
        view_only,
        virtual_display: false,
        client_width: 1920,
        client_height: 1080,
        client_fps: 60,
        client_cert_pem: None,
        client_unique_id: None,
        client_name: Some("Test iPhone".to_string()),
        controller_spki_sha256: None,
        requested_permissions,
    };
    CString::new(serde_json::to_string(&req).unwrap()).unwrap()
}

#[test]
fn abi_version_legacy_rust_api_and_null_free_destroy_are_safe() {
    assert_eq!(lp_ffi_abi_version(), LINKPULSE_FFI_ABI_VERSION);
    assert_eq!(lp_ffi_abi_version(), 1);

    unsafe {
        lp_ffi_free_string(ptr::null_mut());
        lp_ffi_client_destroy(ptr::null_mut());
    }

    let cached = list_cached_devices();
    assert!(
        !cached.is_empty(),
        "legacy list_cached_devices() Rust API must stay compatible"
    );
}

#[test]
fn null_pointers_invalid_utf8_and_invalid_json_return_exact_status_without_crashing() {
    let temp = TempDirGuard::new("null-utf8");
    let invalid_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
    let bad_utf8_ptr = invalid_utf8.as_ptr() as *const c_char;
    let valid_cstr = CString::new("host-1").unwrap();
    let bad_json = CString::new("{not-valid-json").unwrap();
    let empty_cstr = CString::new("").unwrap();

    unsafe {
        // client_create failures return NULL cleanly
        assert!(lp_ffi_client_create(ptr::null(), ptr::null()).is_null());
        assert!(lp_ffi_client_create(bad_utf8_ptr, ptr::null()).is_null());
        assert!(lp_ffi_client_create(empty_cstr.as_ptr(), ptr::null()).is_null());
        assert!(lp_ffi_client_create(temp.path_cstr().as_ptr(), bad_utf8_ptr).is_null());

        // Read-only getters on NULL handle return NULL
        assert!(lp_ffi_list_devices_json(ptr::null()).is_null());
        assert!(lp_ffi_get_auth_state_json(ptr::null()).is_null());
        assert!(lp_ffi_get_capabilities_json(ptr::null()).is_null());

        // NULL handle on every status-returning FFI function returns ErrNullPtr
        let mut out_ptr: *mut c_char = 0x1 as *mut c_char;
        assert_eq!(
            lp_ffi_set_callbacks(ptr::null_mut(), ptr::null_mut(), None, None, None),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                ptr::null_mut(),
                valid_cstr.as_ptr(),
                valid_cstr.as_ptr(),
                valid_cstr.as_ptr(),
                &mut out_ptr
            ),
            LpFfiStatus::ErrNullPtr
        );
        assert!(out_ptr.is_null(), "out pointer must be cleared to NULL on error");

        assert_eq!(
            lp_ffi_revoke_host(ptr::null_mut(), valid_cstr.as_ptr()),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_start_session_json(ptr::null_mut(), valid_cstr.as_ptr(), &mut out_ptr),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(lp_ffi_stop_session(ptr::null_mut()), LpFfiStatus::ErrNullPtr);
        assert_eq!(
            lp_ffi_send_touch(ptr::null_mut(), 0, LpTouchAction::LP_TOUCH_DOWN, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_send_mouse_abs(ptr::null_mut(), 10, 10, 1920, 1080),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_send_key(ptr::null_mut(), 0x41, true, 0),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_clipboard_sync_text(ptr::null_mut(), valid_cstr.as_ptr(), valid_cstr.as_ptr()),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(ptr::null_mut(), valid_cstr.as_ptr(), &mut out_ptr),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_terminal_open_json(ptr::null_mut(), valid_cstr.as_ptr(), &mut out_ptr),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_terminal_write_b64(ptr::null_mut(), valid_cstr.as_ptr(), valid_cstr.as_ptr()),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_terminal_resize(ptr::null_mut(), valid_cstr.as_ptr(), 80, 24),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_terminal_close(ptr::null_mut(), valid_cstr.as_ptr()),
            LpFfiStatus::ErrNullPtr
        );

        // Now create a live handle and test NULL args, invalid UTF-8, and invalid JSON on every export
        let handle = lp_ffi_client_create(temp.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());

        // redeem_lan_pair_json: NULL args & invalid UTF-8
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                handle,
                valid_cstr.as_ptr(),
                valid_cstr.as_ptr(),
                valid_cstr.as_ptr(),
                ptr::null_mut()
            ),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                handle,
                ptr::null(),
                valid_cstr.as_ptr(),
                valid_cstr.as_ptr(),
                &mut out_ptr
            ),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                handle,
                valid_cstr.as_ptr(),
                ptr::null(),
                valid_cstr.as_ptr(),
                &mut out_ptr
            ),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                handle,
                valid_cstr.as_ptr(),
                valid_cstr.as_ptr(),
                ptr::null(),
                &mut out_ptr
            ),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                handle,
                bad_utf8_ptr,
                valid_cstr.as_ptr(),
                valid_cstr.as_ptr(),
                &mut out_ptr
            ),
            LpFfiStatus::ErrInvalidUtf8
        );
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                handle,
                valid_cstr.as_ptr(),
                bad_utf8_ptr,
                valid_cstr.as_ptr(),
                &mut out_ptr
            ),
            LpFfiStatus::ErrInvalidUtf8
        );
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                handle,
                valid_cstr.as_ptr(),
                valid_cstr.as_ptr(),
                bad_utf8_ptr,
                &mut out_ptr
            ),
            LpFfiStatus::ErrInvalidUtf8
        );

        // revoke_host
        assert_eq!(lp_ffi_revoke_host(handle, ptr::null()), LpFfiStatus::ErrNullPtr);
        assert_eq!(
            lp_ffi_revoke_host(handle, bad_utf8_ptr),
            LpFfiStatus::ErrInvalidUtf8
        );
        assert_eq!(
            lp_ffi_revoke_host(handle, empty_cstr.as_ptr()),
            LpFfiStatus::ErrInvalidArg
        );

        // start_session_json
        assert_eq!(
            lp_ffi_start_session_json(handle, valid_cstr.as_ptr(), ptr::null_mut()),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, ptr::null(), &mut out_ptr),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, bad_utf8_ptr, &mut out_ptr),
            LpFfiStatus::ErrInvalidUtf8
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, bad_json.as_ptr(), &mut out_ptr),
            LpFfiStatus::ErrInvalidArg
        );
        assert!(out_ptr.is_null());

        // clipboard_sync_text
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, ptr::null(), valid_cstr.as_ptr()),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, valid_cstr.as_ptr(), ptr::null()),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, bad_utf8_ptr, valid_cstr.as_ptr()),
            LpFfiStatus::ErrInvalidUtf8
        );
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, valid_cstr.as_ptr(), bad_utf8_ptr),
            LpFfiStatus::ErrInvalidUtf8
        );

        // file_transfer_enqueue_json
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, valid_cstr.as_ptr(), ptr::null_mut()),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, ptr::null(), &mut out_ptr),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, bad_utf8_ptr, &mut out_ptr),
            LpFfiStatus::ErrInvalidUtf8
        );
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, bad_json.as_ptr(), &mut out_ptr),
            LpFfiStatus::ErrInvalidArg
        );

        // terminal_*
        assert_eq!(
            lp_ffi_terminal_open_json(handle, valid_cstr.as_ptr(), ptr::null_mut()),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_terminal_open_json(handle, ptr::null(), &mut out_ptr),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_terminal_open_json(handle, bad_utf8_ptr, &mut out_ptr),
            LpFfiStatus::ErrInvalidUtf8
        );
        assert_eq!(
            lp_ffi_terminal_open_json(handle, bad_json.as_ptr(), &mut out_ptr),
            LpFfiStatus::ErrInvalidArg
        );

        assert_eq!(
            lp_ffi_terminal_write_b64(handle, ptr::null(), valid_cstr.as_ptr()),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, valid_cstr.as_ptr(), ptr::null()),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, bad_utf8_ptr, valid_cstr.as_ptr()),
            LpFfiStatus::ErrInvalidUtf8
        );
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, valid_cstr.as_ptr(), bad_utf8_ptr),
            LpFfiStatus::ErrInvalidUtf8
        );

        assert_eq!(
            lp_ffi_terminal_resize(handle, ptr::null(), 80, 24),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_terminal_resize(handle, bad_utf8_ptr, 80, 24),
            LpFfiStatus::ErrInvalidUtf8
        );

        assert_eq!(
            lp_ffi_terminal_close(handle, ptr::null()),
            LpFfiStatus::ErrNullPtr
        );
        assert_eq!(
            lp_ffi_terminal_close(handle, bad_utf8_ptr),
            LpFfiStatus::ErrInvalidUtf8
        );

        lp_ffi_client_destroy(handle);
    }
}


#[test]
fn metadata_getters_return_valid_json_with_controller_only_fallback() {
    let temp = TempDirGuard::new("metadata");
    let dev_name = CString::new("iPad Pro M4").unwrap();

    unsafe {
        let handle = lp_ffi_client_create(temp.path_cstr().as_ptr(), dev_name.as_ptr());
        assert!(!handle.is_null());

        let devices_raw = take_owned_json(lp_ffi_list_devices_json(handle));
        let devices: Vec<DeviceInfo> =
            serde_json::from_str(&devices_raw).expect("valid DeviceInfo array JSON");
        assert!(devices.is_empty());

        let auth_raw = take_owned_json(lp_ffi_get_auth_state_json(handle));
        let auth: AuthSessionState =
            serde_json::from_str(&auth_raw).expect("valid AuthSessionState JSON");
        assert!(!auth.authenticated);
        assert_eq!(auth.connection_state, ConnectionState::Disconnected);

        let caps_raw = take_owned_json(lp_ffi_get_capabilities_json(handle));
        let caps_val: Value = serde_json::from_str(&caps_raw).expect("valid capabilities JSON");
        assert_eq!(
            caps_val["support_level"].as_str(),
            Some("controller_only_fallback")
        );
        let caps: HostCapabilities =
            serde_json::from_str(&caps_raw).expect("deserializes as HostCapabilities");
        assert_eq!(caps.support_level, HostSupportLevel::ControllerOnlyFallback);
        assert_eq!(caps.virtual_display, VirtualDisplayCapability::Unsupported);
        assert_eq!(caps.audio_capture, AudioCaptureMode::Disabled);
        assert!(caps.tools.bus_tls_h2);
        assert!(caps.tools.file_transfer);
        assert!(caps.tools.clipboard_text);
        assert!(caps.tools.terminal);

        lp_ffi_client_destroy(handle);
    }
}


#[test]
fn lifecycle_callbacks_hot_path_inputs_and_view_only_enforcement() {
    let temp = TempDirGuard::new("lifecycle");
    let dev_name = CString::new("Pixel 9 Pro").unwrap();
    let collector = Box::new(EventCollector::new());
    let collector_ptr = (&*collector as *const EventCollector) as *mut c_void;

    unsafe {
        let handle = lp_ffi_client_create(temp.path_cstr().as_ptr(), dev_name.as_ptr());
        assert!(!handle.is_null());

        assert_eq!(
            lp_ffi_set_callbacks(
                handle,
                collector_ptr,
                Some(collect_event_cb),
                Some(noop_video_cb),
                Some(noop_audio_cb),
            ),
            LpFfiStatus::Ok
        );

        // Before session starts -> NotConnected for valid inputs, InvalidArg for out-of-range
        assert_eq!(
            lp_ffi_send_touch(handle, 1, LpTouchAction::LP_TOUCH_DOWN, 0.5, 0.5, 0.8),
            LpFfiStatus::ErrNotConnected
        );
        assert_eq!(
            lp_ffi_send_mouse_abs(handle, 100, 200, 1920, 1080),
            LpFfiStatus::ErrNotConnected
        );
        assert_eq!(
            lp_ffi_send_key(handle, 0x41, true, 0),
            LpFfiStatus::ErrNotConnected
        );

        // Invalid session parameters rejected
        let bad_dims = CString::new(
            serde_json::to_string(&SessionRequest {
                target_device_id: "host-a".to_string(),
                quality: QualityPreset::Smooth,
                view_only: false,
                virtual_display: false,
                client_width: 100, // below MIN_STREAM_DIMENSION (320)
                client_height: 1080,
                client_fps: 60,
                client_cert_pem: None,
                client_unique_id: None,
                client_name: None,
                controller_spki_sha256: None,
                requested_permissions: None,
            })
            .unwrap(),
        )
        .unwrap();
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, bad_dims.as_ptr(), &mut desc_ptr),
            LpFfiStatus::ErrInvalidArg
        );
        assert!(desc_ptr.is_null());

        // Start full-control session
        let req_ctrl = make_session_request_json("workstation-01", false, None);
        assert_eq!(
            lp_ffi_start_session_json(handle, req_ctrl.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc_json = take_owned_json(desc_ptr);
        let desc: MobileSessionDescriptor =
            serde_json::from_str(&desc_json).expect("valid MobileSessionDescriptor JSON");
        assert_eq!(desc.target_device_id, "workstation-01");
        assert!(!desc.view_only);
        assert_eq!(desc.quality, QualityPreset::Balanced);

        // Auth state reflects Connected
        let auth: AuthSessionState =
            serde_json::from_str(&take_owned_json(lp_ffi_get_auth_state_json(handle))).unwrap();
        assert_eq!(auth.connection_state, ConnectionState::Connected);

        // Verify connecting & connected events arrived with attempt_id/session_id/monotonic seq
        let events = collector.snapshot();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["type"], "session_status");
        assert_eq!(events[0]["phase"], "connecting");
        assert_eq!(events[0]["attempt_id"], desc.attempt_id.to_string());
        assert_eq!(events[0]["session_id"], desc.session_id.to_string());
        assert_eq!(events[0]["seq"], 1);
        assert_eq!(events[1]["phase"], "connected");
        assert_eq!(events[1]["attempt_id"], desc.attempt_id.to_string());
        assert_eq!(events[1]["session_id"], desc.session_id.to_string());
        assert_eq!(events[1]["seq"], 2);

        // Hot-path touch valid cases
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_DOWN, 0.0, 0.0, 0.0),
            LpFfiStatus::Ok
        );
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_MOVE, 0.5, 0.75, 0.6),
            LpFfiStatus::Ok
        );
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_UP, 1.0, 1.0, 1.0),
            LpFfiStatus::Ok
        );
        assert_eq!(
            lp_ffi_send_touch(handle, 2, LpTouchAction::LP_TOUCH_CANCEL, 0.2, 0.3, 0.1),
            LpFfiStatus::Ok
        );

        // Hot-path touch invalid cases (out-of-range coords, NaN, Inf, invalid enum discriminant)
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction(99), 0.5, 0.5, 0.5),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction(-1), 0.5, 0.5, 0.5),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_MOVE, -0.01, 0.5, 0.5),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_MOVE, 1.01, 0.5, 0.5),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_MOVE, 0.5, f32::NAN, 0.5),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_MOVE, 0.5, 0.5, f32::INFINITY),
            LpFfiStatus::ErrInvalidArg
        );

        // Hot-path mouse abs & key valid and invalid cases
        assert_eq!(
            lp_ffi_send_mouse_abs(handle, 960, 540, 1920, 1080),
            LpFfiStatus::Ok
        );
        assert_eq!(
            lp_ffi_send_mouse_abs(handle, -1, 540, 1920, 1080),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_send_mouse_abs(handle, 1921, 540, 1920, 1080),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_send_mouse_abs(handle, 10, 10, 0, 1080),
            LpFfiStatus::ErrInvalidArg
        );

        assert_eq!(lp_ffi_send_key(handle, 0x41, true, 0x02), LpFfiStatus::Ok);
        assert_eq!(lp_ffi_send_key(handle, 0x41, false, 0x02), LpFfiStatus::Ok);
        assert_eq!(
            lp_ffi_send_key(handle, 0, true, 0),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_send_key(handle, -5, true, 0),
            LpFfiStatus::ErrInvalidArg
        );

        // Switch to view_only session -> all input methods must be rejected with ErrUnauthorized
        collector.clear();
        let req_view_only = make_session_request_json("workstation-01", true, None);
        let mut vo_desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req_view_only.as_ptr(), &mut vo_desc_ptr),
            LpFfiStatus::Ok
        );
        let vo_desc: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(vo_desc_ptr)).unwrap();
        assert!(vo_desc.view_only);

        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_DOWN, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(
            lp_ffi_send_mouse_abs(handle, 500, 500, 1920, 1080),
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(
            lp_ffi_send_key(handle, 0x41, true, 0),
            LpFfiStatus::ErrUnauthorized
        );

        // Stop session -> emits session_ended, subsequent input returns ErrNotConnected
        collector.clear();
        assert_eq!(lp_ffi_stop_session(handle), LpFfiStatus::Ok);
        let ended_events = collector.snapshot();
        assert_eq!(ended_events.len(), 1);
        assert_eq!(ended_events[0]["type"], "session_ended");
        assert_eq!(ended_events[0]["session_id"], vo_desc.session_id.to_string());
        assert_eq!(ended_events[0]["seq"], 3);

        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_DOWN, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrNotConnected
        );
        // Idempotent second stop
        assert_eq!(lp_ffi_stop_session(handle), LpFfiStatus::Ok);

        // Clear callbacks to NULL -> verify no more callbacks fire on old user_data
        collector.clear();
        assert_eq!(
            lp_ffi_set_callbacks(handle, ptr::null_mut(), None, None, None),
            LpFfiStatus::Ok
        );
        let mut after_clear_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req_ctrl.as_ptr(), &mut after_clear_ptr),
            LpFfiStatus::Ok
        );
        lp_ffi_free_string(after_clear_ptr);
        assert!(
            collector.snapshot().is_empty(),
            "cleared callbacks must never fire"
        );

        lp_ffi_client_destroy(handle);
    }
}


#[test]
fn redeem_lan_pair_enforces_full_spki_tls13_pinning_and_revoke_disconnects_session() {
    let client_dir = TempDirGuard::new("pair-client");
    let host_dir = TempDirGuard::new("pair-host");

    // Start a real TLS 1.3 + HTTP/2 LanPairingServer on an ephemeral loopback port.
    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build server tokio runtime");

    let host_id =
        generate_self_signed_identity("host-win-pinned", &["localhost", "127.0.0.1"]).unwrap();
    let wrong_id =
        generate_self_signed_identity("host-mitm-wrong", &["localhost", "127.0.0.1"]).unwrap();

    let (server, ticket, plain_port, plain_captured) = server_rt.block_on(async {
        let host_trust = Arc::new(TrustStore::open(&host_dir.path).unwrap());
        let host_control: Arc<dyn HostControlContract> = Arc::new(MockOtpHostControl {
            host_spki_sha256: host_id.spki_sha256.clone(),
        });
        let meta = LanPairHostMetadata::new(
            "host-win-pinned",
            "Gaming Rig",
            DeviceOs::Windows,
            "127.0.0.1",
            host_id.spki_sha256.clone(),
        );
        let server = LanPairingServer::bind_tls(
            "127.0.0.1:0".parse().unwrap(),
            BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: false,
            },
            meta,
            host_trust,
            host_control,
            None,
            None,
            None,
        )
        .await
        .expect("bind TLS 1.3 LanPairingServer");

        let ticket = server
            .create_trust_code(PermissionPreset::FullControl, None)
            .expect("create 6-digit trust code");

        // Plaintext HTTP downgrade trap to assert zero trust-code leakage over plaintext
        let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let plain_port = plain_listener.local_addr().unwrap().port();
        let plain_captured = Arc::new(Mutex::new(Vec::<u8>::new()));
        let plain_capture_ref = Arc::clone(&plain_captured);
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = plain_listener.accept().await {
                let mut buf = [0u8; 2048];
                if let Ok(n) = sock.read(&mut buf).await {
                    plain_capture_ref.lock().unwrap().extend_from_slice(&buf[..n]);
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                        .await;
                }
            }
        });

        (server, ticket, plain_port, plain_captured)
    });

    let target_addr = CString::new(format!("127.0.0.1:{}", server.port())).unwrap();
    let code_cstr = CString::new(ticket.code.clone()).unwrap();
    let valid_spki_cstr = CString::new(host_id.spki_sha256.clone()).unwrap();
    let wrong_spki_cstr = CString::new(wrong_id.spki_sha256.clone()).unwrap();

    let collector = Box::new(EventCollector::new());
    let collector_ptr = (&*collector as *const EventCollector) as *mut c_void;

    unsafe {
        let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());
        assert_eq!(
            lp_ffi_set_callbacks(handle, collector_ptr, Some(collect_event_cb), None, None),
            LpFfiStatus::Ok
        );

        let mut out_record: *mut c_char = ptr::null_mut();

        // 1. Reject missing, empty, truncated, or malformed SPKI before sending any bytes
        for bad_spki in [
            "",
            "spki-",
            "spki-0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde", // 63 hex
            "spki-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ] {
            let bad_cstr = CString::new(bad_spki).unwrap();
            assert_eq!(
                lp_ffi_redeem_lan_pair_json(
                    handle,
                    target_addr.as_ptr(),
                    code_cstr.as_ptr(),
                    bad_cstr.as_ptr(),
                    &mut out_record
                ),
                LpFfiStatus::ErrInvalidArg,
                "must reject invalid/truncated SPKI: {bad_spki}"
            );
            assert!(out_record.is_null());
        }

        // 2. Reject invalid trust code or malformed target address
        let short_code = CString::new("12345").unwrap();
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                handle,
                target_addr.as_ptr(),
                short_code.as_ptr(),
                valid_spki_cstr.as_ptr(),
                &mut out_record
            ),
            LpFfiStatus::ErrInvalidArg
        );
        let bad_addr = CString::new("http://127.0.0.1:48191").unwrap();
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                handle,
                bad_addr.as_ptr(),
                code_cstr.as_ptr(),
                valid_spki_cstr.as_ptr(),
                &mut out_record
            ),
            LpFfiStatus::ErrInvalidArg
        );

        // 3. Reject mismatched SPKI (MITM protection) during TLS 1.3 handshake before sending code
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                handle,
                target_addr.as_ptr(),
                code_cstr.as_ptr(),
                wrong_spki_cstr.as_ptr(),
                &mut out_record
            ),
            LpFfiStatus::ErrUnauthorized
        );
        assert!(out_record.is_null());

        // 3b. Reject plaintext HTTP downgrade without transmitting the 6-digit trust code!
        let plain_addr = CString::new(format!("127.0.0.1:{plain_port}")).unwrap();
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                handle,
                plain_addr.as_ptr(),
                code_cstr.as_ptr(),
                valid_spki_cstr.as_ptr(),
                &mut out_record
            ),
            LpFfiStatus::ErrNotConnected
        );
        assert!(out_record.is_null());
        let captured_str = String::from_utf8_lossy(&plain_captured.lock().unwrap()).to_string();
        assert!(
            !captured_str.contains(&ticket.code),
            "plaintext downgrade server must NEVER observe the 6-digit trust code"
        );

        // 4. Legitimate TLS 1.3 + SPKI-pinned redemption succeeds and persists to TrustStore!
        assert_eq!(
            lp_ffi_redeem_lan_pair_json(
                handle,
                target_addr.as_ptr(),
                code_cstr.as_ptr(),
                valid_spki_cstr.as_ptr(),
                &mut out_record
            ),
            LpFfiStatus::Ok
        );
        let record_json = take_owned_json(out_record);
        let record: TrustedHostRecord =
            serde_json::from_str(&record_json).expect("valid TrustedHostRecord JSON");
        assert_eq!(record.device_id, "host-win-pinned");
        assert_eq!(record.name, "Gaming Rig");
        assert_eq!(record.spki_sha256, host_id.spki_sha256);
        assert_eq!(record.origin, TrustOrigin::LanOtpQr);

        // Device now appears in lp_ffi_list_devices_json as trusted
        let devices: Vec<DeviceInfo> =
            serde_json::from_str(&take_owned_json(lp_ffi_list_devices_json(handle))).unwrap();
        assert_eq!(devices.len(), 1);
        assert_eq!(devices[0].device_id, "host-win-pinned");
        assert!(devices[0].is_trusted);
        assert_eq!(
            devices[0].spki_sha256.as_deref(),
            Some(host_id.spki_sha256.as_str())
        );

        // Start a session against the newly paired host
        let req = make_session_request_json("host-win-pinned", false, None);
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert_eq!(
            desc.host_spki_sha256.as_deref(),
            Some(host_id.spki_sha256.as_str())
        );

        let devices_in_session: Vec<DeviceInfo> =
            serde_json::from_str(&take_owned_json(lp_ffi_list_devices_json(handle))).unwrap();
        assert_eq!(devices_in_session[0].status, DeviceStatus::InSession);
        assert_eq!(
            lp_ffi_send_touch(handle, 1, LpTouchAction::LP_TOUCH_DOWN, 0.4, 0.4, 0.5),
            LpFfiStatus::Ok
        );

        // 5. Revoke host -> clears TrustStore AND immediately disconnects active session!
        collector.clear();
        let host_id_cstr = CString::new("host-win-pinned").unwrap();
        assert_eq!(
            lp_ffi_revoke_host(handle, host_id_cstr.as_ptr()),
            LpFfiStatus::Ok
        );

        // Active session is gone immediately
        assert_eq!(
            lp_ffi_send_touch(handle, 1, LpTouchAction::LP_TOUCH_MOVE, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrNotConnected
        );
        let events = collector.snapshot();
        assert!(
            events
                .iter()
                .any(|e| e["type"] == "session_ended" && e["reason"] == "host_revoked"),
            "revoke_host must emit session_ended with reason=host_revoked, got {events:?}"
        );

        // TrustStore and list_devices_json no longer contain the revoked host
        let devices_after: Vec<DeviceInfo> =
            serde_json::from_str(&take_owned_json(lp_ffi_list_devices_json(handle))).unwrap();
        assert!(devices_after.is_empty());
        let reopened = TrustStore::open(&client_dir.path).unwrap();
        assert!(reopened.get_host("host-win-pinned").is_none());

        lp_ffi_client_destroy(handle);
    }

    server.shutdown();
    drop(server_rt);
}

#[test]
fn clipboard_sync_enforces_1mib_limit_and_permissions() {
    let temp = TempDirGuard::new("clipboard");
    let target = CString::new("host-clip").unwrap();
    let hello = CString::new("你好 LinkPulse Mobile 📋").unwrap();

    unsafe {
        let handle = lp_ffi_client_create(temp.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());

        // Not connected
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target.as_ptr(), hello.as_ptr()),
            LpFfiStatus::ErrNotConnected
        );

        // Default control-only session has tools.clipboard_write = false -> ErrUnauthorized
        let req_no_tools = make_session_request_json("host-clip", false, None);
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req_no_tools.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        lp_ffi_free_string(desc_ptr);
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target.as_ptr(), hello.as_ptr()),
            LpFfiStatus::ErrUnauthorized
        );

        // View-only session must still reject clipboard_write even if requested
        let mut tools_clip = ToolPermission::none();
        tools_clip.clipboard_write = true;
        let req_vo_clip = make_session_request_json(
            "host-clip",
            true,
            Some(SessionPermission {
                view: true,
                input: false,
                tools: tools_clip,
            }),
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_vo_clip.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        lp_ffi_free_string(desc_ptr);
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target.as_ptr(), hello.as_ptr()),
            LpFfiStatus::ErrUnauthorized
        );

        // Authorized session with clipboard_write = true
        let req_auth_clip = make_session_request_json(
            "host-clip",
            false,
            Some(SessionPermission {
                view: true,
                input: true,
                tools: tools_clip,
            }),
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_auth_clip.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        lp_ffi_free_string(desc_ptr);

        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target.as_ptr(), hello.as_ptr()),
            LpFfiStatus::Ok
        );

        // Exactly 1 MiB succeeds
        let exact_1mib = CString::new(vec![b'a'; 1024 * 1024]).unwrap();
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target.as_ptr(), exact_1mib.as_ptr()),
            LpFfiStatus::Ok
        );

        // 1 MiB + 1 byte is rejected with ErrInvalidArg
        let over_1mib = CString::new(vec![b'b'; 1024 * 1024 + 1]).unwrap();
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target.as_ptr(), over_1mib.as_ptr()),
            LpFfiStatus::ErrInvalidArg
        );

        // Wrong target device returns ErrNotConnected
        let other_target = CString::new("other-host").unwrap();
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, other_target.as_ptr(), hello.as_ptr()),
            LpFfiStatus::ErrNotConnected
        );

        lp_ffi_client_destroy(handle);
    }
}


#[test]
fn file_transfer_enqueue_uses_real_transfer_manager_and_validates_security() {
    let temp = TempDirGuard::new("transfer");
    let sample_file = temp.path.join("report.txt");
    let payload = b"LinkPulse mobile SAF/UIDocumentPicker test";
    fs::write(&sample_file, payload).expect("write sample file");

    unsafe {
        let handle = lp_ffi_client_create(temp.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());

        let tid = Uuid::new_v4();
        let req = TransferRequest {
            transfer_id: tid,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            local_path: sample_file.to_string_lossy().into_owned(),
            remote_dir: "Downloads/Mobile".to_string(),
            conflict_policy: ConflictPolicy::Rename,
        };
        let req_cstr = CString::new(serde_json::to_string(&req).unwrap()).unwrap();
        let mut out_item: *mut c_char = ptr::null_mut();

        // Real enqueue into TransferManager
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, req_cstr.as_ptr(), &mut out_item),
            LpFfiStatus::Ok
        );
        let item_json = take_owned_json(out_item);
        let item: TransferItem =
            serde_json::from_str(&item_json).expect("valid TransferItem JSON");
        assert_eq!(item.transfer_id, tid);
        assert_eq!(item.direction, TransferDirection::Upload);
        assert_eq!(item.file_name, "report.txt");
        assert_eq!(item.remote_path, "Downloads/Mobile/report.txt");
        assert_eq!(item.total_bytes, payload.len() as u64);
        assert_eq!(item.state, TransferState::Pending);

        // Duplicate transfer_id rejected by TransferManager
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, req_cstr.as_ptr(), &mut out_item),
            LpFfiStatus::ErrInvalidArg
        );
        assert!(out_item.is_null());

        // Path traversal in remote_dir rejected by TransferManager
        let traversal_req = TransferRequest {
            transfer_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            local_path: sample_file.to_string_lossy().into_owned(),
            remote_dir: "../../Windows/System32".to_string(),
            conflict_policy: ConflictPolicy::Rename,
        };
        let traversal_cstr = CString::new(serde_json::to_string(&traversal_req).unwrap()).unwrap();
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, traversal_cstr.as_ptr(), &mut out_item),
            LpFfiStatus::ErrInvalidArg
        );

        // Active session without file_upload permission blocks upload with ErrUnauthorized
        let sess_no_upload = make_session_request_json("host-ft", false, None);
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, sess_no_upload.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        lp_ffi_free_string(desc_ptr);

        let upload2 = TransferRequest {
            transfer_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            local_path: sample_file.to_string_lossy().into_owned(),
            remote_dir: "Inbox".to_string(),
            conflict_policy: ConflictPolicy::Overwrite,
        };
        let upload2_cstr = CString::new(serde_json::to_string(&upload2).unwrap()).unwrap();
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, upload2_cstr.as_ptr(), &mut out_item),
            LpFfiStatus::ErrUnauthorized
        );

        // Active session WITH file_upload permission succeeds
        let mut tools_ft = ToolPermission::none();
        tools_ft.file_upload = true;
        let sess_with_upload = make_session_request_json(
            "host-ft",
            false,
            Some(SessionPermission {
                view: true,
                input: true,
                tools: tools_ft,
            }),
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, sess_with_upload.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        lp_ffi_free_string(desc_ptr);

        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, upload2_cstr.as_ptr(), &mut out_item),
            LpFfiStatus::Ok
        );
        let item2: TransferItem = serde_json::from_str(&take_owned_json(out_item)).unwrap();
        assert_eq!(item2.transfer_id, upload2.transfer_id);
        assert_eq!(item2.remote_path, "Inbox/report.txt");

        lp_ffi_client_destroy(handle);
    }
}


#[test]
fn terminal_bridge_enforces_permissions_geometry_base64_and_revoke_teardown() {
    let temp = TempDirGuard::new("terminal");
    let open_ok_json = CString::new(
        r#"{"target_device_id":"host-term","cols":120,"rows":36,"shell":"powershell.exe"}"#,
    )
    .unwrap();

    unsafe {
        let handle = lp_ffi_client_create(temp.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());

        let mut sess_out: *mut c_char = ptr::null_mut();

        // Not connected
        assert_eq!(
            lp_ffi_terminal_open_json(handle, open_ok_json.as_ptr(), &mut sess_out),
            LpFfiStatus::ErrNotConnected
        );

        // Connected without terminal permission -> ErrUnauthorized
        let req_no_term = make_session_request_json("host-term", false, None);
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req_no_term.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        lp_ffi_free_string(desc_ptr);
        assert_eq!(
            lp_ffi_terminal_open_json(handle, open_ok_json.as_ptr(), &mut sess_out),
            LpFfiStatus::ErrUnauthorized
        );

        // Connected with terminal permission
        let mut tools_term = ToolPermission::none();
        tools_term.terminal = true;
        let req_term = make_session_request_json(
            "host-term",
            false,
            Some(SessionPermission {
                view: true,
                input: true,
                tools: tools_term,
            }),
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_term.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        lp_ffi_free_string(desc_ptr);

        // Invalid geometry and path traversal in cwd rejected
        let bad_cols = CString::new(r#"{"target_device_id":"host-term","cols":1,"rows":24}"#)
            .unwrap();
        assert_eq!(
            lp_ffi_terminal_open_json(handle, bad_cols.as_ptr(), &mut sess_out),
            LpFfiStatus::ErrInvalidArg
        );
        let bad_cwd = CString::new(
            r#"{"target_device_id":"host-term","cols":80,"rows":24,"cwd":"/home/../etc"}"#,
        )
        .unwrap();
        assert_eq!(
            lp_ffi_terminal_open_json(handle, bad_cwd.as_ptr(), &mut sess_out),
            LpFfiStatus::ErrInvalidArg
        );

        // Valid open
        assert_eq!(
            lp_ffi_terminal_open_json(handle, open_ok_json.as_ptr(), &mut sess_out),
            LpFfiStatus::Ok
        );
        let term_val: Value = serde_json::from_str(&take_owned_json(sess_out)).unwrap();
        let term_id = term_val["terminal_id"]
            .as_str()
            .expect("terminal_id string")
            .to_string();
        assert_eq!(term_val["cols"], 120);
        assert_eq!(term_val["rows"], 36);
        assert_eq!(term_val["shell"], "powershell.exe");

        let term_id_cstr = CString::new(term_id).unwrap();

        // Valid Base64 write ("ls -la\n" => "bHMgLWxhCg==")
        let good_b64 = CString::new("bHMgLWxhCg==").unwrap();
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, term_id_cstr.as_ptr(), good_b64.as_ptr()),
            LpFfiStatus::Ok
        );

        // Invalid Base64 & oversized >64 KiB write rejected
        let bad_b64 = CString::new("!!!not-valid-base64!!!").unwrap();
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, term_id_cstr.as_ptr(), bad_b64.as_ptr()),
            LpFfiStatus::ErrInvalidArg
        );
        // 90_000 base64 'A' chars decodes to 67_500 bytes (> 65_536 MAX_INPUT_BYTES)
        let huge_b64 = CString::new("A".repeat(90_000)).unwrap();
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, term_id_cstr.as_ptr(), huge_b64.as_ptr()),
            LpFfiStatus::ErrInvalidArg
        );

        // Resize valid & invalid
        assert_eq!(
            lp_ffi_terminal_resize(handle, term_id_cstr.as_ptr(), 80, 24),
            LpFfiStatus::Ok
        );
        assert_eq!(
            lp_ffi_terminal_resize(handle, term_id_cstr.as_ptr(), 0, 24),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_terminal_resize(handle, term_id_cstr.as_ptr(), 600, 24),
            LpFfiStatus::ErrInvalidArg
        );

        // Close & verify post-close returns ErrNotConnected
        assert_eq!(
            lp_ffi_terminal_close(handle, term_id_cstr.as_ptr()),
            LpFfiStatus::Ok
        );
        assert_eq!(
            lp_ffi_terminal_close(handle, term_id_cstr.as_ptr()),
            LpFfiStatus::ErrNotConnected
        );
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, term_id_cstr.as_ptr(), good_b64.as_ptr()),
            LpFfiStatus::ErrNotConnected
        );
        assert_eq!(
            lp_ffi_terminal_resize(handle, term_id_cstr.as_ptr(), 80, 24),
            LpFfiStatus::ErrNotConnected
        );

        // Open a second terminal and verify revoke_host tears it down too
        assert_eq!(
            lp_ffi_terminal_open_json(handle, open_ok_json.as_ptr(), &mut sess_out),
            LpFfiStatus::Ok
        );
        let term2_val: Value = serde_json::from_str(&take_owned_json(sess_out)).unwrap();
        let term2_cstr = CString::new(term2_val["terminal_id"].as_str().unwrap()).unwrap();
        let host_cstr = CString::new("host-term").unwrap();
        assert_eq!(lp_ffi_revoke_host(handle, host_cstr.as_ptr()), LpFfiStatus::Ok);
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, term2_cstr.as_ptr(), good_b64.as_ptr()),
            LpFfiStatus::ErrNotConnected
        );

        lp_ffi_client_destroy(handle);
    }
}


#[test]
fn concurrent_handle_access_and_safe_destroy() {
    let temp = TempDirGuard::new("concurrent");
    let collector = Arc::new(EventCollector::new());
    let collector_ptr = (Arc::as_ptr(&collector) as *const EventCollector) as *mut c_void;

    unsafe {
        let handle = lp_ffi_client_create(temp.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());
        assert_eq!(
            lp_ffi_set_callbacks(handle, collector_ptr, Some(collect_event_cb), None, None),
            LpFfiStatus::Ok
        );

        let req = make_session_request_json("host-mt", false, None);
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        lp_ffi_free_string(desc_ptr);

        let raw_addr = handle as usize;
        let mut threads = Vec::new();
        for tid in 0..4u32 {
            threads.push(thread::spawn(move || {
                let h = raw_addr as *mut LpClientHandle;
                for i in 0..25u32 {
                    let frac = (i as f32) / 25.0;
                    assert_eq!(
                        lp_ffi_send_touch(h, tid, LpTouchAction::LP_TOUCH_MOVE, frac, frac, 0.5),
                        LpFfiStatus::Ok
                    );
                    let caps = take_owned_json(lp_ffi_get_capabilities_json(h));
                    assert!(caps.contains("controller_only_fallback"));
                    let devices = take_owned_json(lp_ffi_list_devices_json(h));
                    assert!(devices.starts_with('['));
                }
            }));
        }
        for t in threads {
            t.join().expect("worker thread completed cleanly");
        }

        lp_ffi_client_destroy(handle);
    }
}

#[test]
fn controller_only_allows_multiple_instances_and_header_declares_all_exports() {
    // 1. Verify frozen C header declares every expected lp_ffi_* symbol.
    let header_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("include")
        .join("linkpulse_ffi.h");
    let header = fs::read_to_string(&header_path).expect("read linkpulse_ffi.h");
    let expected_symbols = [
        "lp_ffi_abi_version",
        "lp_ffi_free_string",
        "lp_ffi_client_create",
        "lp_ffi_client_destroy",
        "lp_ffi_set_callbacks",
        "lp_ffi_list_devices_json",
        "lp_ffi_get_auth_state_json",
        "lp_ffi_get_capabilities_json",
        "lp_ffi_redeem_lan_pair_json",
        "lp_ffi_revoke_host",
        "lp_ffi_start_session_json",
        "lp_ffi_stop_session",
        "lp_ffi_send_touch",
        "lp_ffi_send_mouse_abs",
        "lp_ffi_send_key",
        "lp_ffi_clipboard_sync_text",
        "lp_ffi_file_transfer_enqueue_json",
        "lp_ffi_terminal_open_json",
        "lp_ffi_terminal_write_b64",
        "lp_ffi_terminal_resize",
        "lp_ffi_terminal_close",
    ];
    for sym in expected_symbols {
        assert!(
            header.contains(sym),
            "frozen header must declare C-ABI symbol {sym}"
        );
    }

    // 2. Two simultaneous ControllerOnly handles must coexist cleanly (never binding host ports).
    let dir1 = TempDirGuard::new("multi-1");
    let dir2 = TempDirGuard::new("multi-2");
    unsafe {
        let h1 = lp_ffi_client_create(dir1.path_cstr().as_ptr(), ptr::null());
        let h2 = lp_ffi_client_create(dir2.path_cstr().as_ptr(), ptr::null());
        assert!(!h1.is_null() && !h2.is_null());

        let c1 = take_owned_json(lp_ffi_get_capabilities_json(h1));
        let c2 = take_owned_json(lp_ffi_get_capabilities_json(h2));
        assert!(c1.contains("\"support_level\":\"controller_only_fallback\""));
        assert!(c2.contains("\"support_level\":\"controller_only_fallback\""));

        lp_ffi_client_destroy(h1);
        lp_ffi_client_destroy(h2);
    }
}

