//! Comprehensive C-ABI integration, security, and memory-safety tests for `linkpulse-ffi`.
//!
//! Spins up a real in-process TLS 1.3 + HTTP/2 `:48191` `BusServer` backed by real
//! `DefaultSessionAuthority`, `TerminalModule`, `ClipboardModule` (`MemoryClipboardBackend`),
//! and `FileTransferModule` to verify Wave 4 fixes (C17, C18, C19, I20, I21) end-to-end.

use std::ffi::{c_char, c_void, CStr, CString};
use std::fs;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::ptr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use linkpulse_core::business::clipboard::{ClipboardModule, MemoryClipboardBackend};
use linkpulse_core::business::file_transfer::FileTransferModule;
use linkpulse_core::business::terminal::TerminalModule;
use linkpulse_core::foundation::auth::DefaultSessionAuthority;
use linkpulse_core::foundation::bus::BusServerHandle;
use linkpulse_core::foundation::tls::{generate_self_signed_identity, BusTlsServerConfig};
use linkpulse_core::foundation::{BusServer, BusServerConfig, BusinessRegistry, DeviceIdentityRef};
use linkpulse_core::host_control::{HostControlContract, HostControlError};
use linkpulse_core::lan_pair::{LanPairHostMetadata, LanPairingServer};
use linkpulse_core::{
    AuthSessionState, TrustOrigin, TrustStore, TrustedControllerRecord, TrustedHostRecord,
};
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
use serde_json::{json, Value};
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

/// Real in-process TLS 1.3 + HTTP/2 `:48191` host bus harness backed by real
/// `DefaultSessionAuthority`, `TerminalModule`, `ClipboardModule`, and `FileTransferModule`.
struct TestHostBus {
    _rt: tokio::runtime::Runtime,
    _host_dir: TempDirGuard,
    transfer_root: PathBuf,
    host_device_id: String,
    host_identity: DeviceIdentityRef,
    host_trust: Arc<TrustStore>,
    terminal_module: Arc<TerminalModule>,
    clipboard_backend: Arc<MemoryClipboardBackend>,
    server: BusServerHandle,
}

impl TestHostBus {
    fn start(host_device_id: &str) -> Self {
        let host_dir = TempDirGuard::new("bus-host");
        let transfer_root = host_dir.path.join("host_transfers");
        fs::create_dir_all(&transfer_root).expect("create host transfer root");

        let host_identity =
            generate_self_signed_identity(host_device_id, &["localhost", "127.0.0.1"])
                .expect("generate host cert");
        let host_trust = Arc::new(TrustStore::open(&host_dir.path).expect("open host trust store"));
        let authority = Arc::new(DefaultSessionAuthority::new(
            host_device_id,
            Arc::clone(&host_trust),
        ));

        let terminal_module = Arc::new(TerminalModule::new());
        let (clipboard_module, clipboard_backend) =
            ClipboardModule::with_memory_backend(host_device_id);
        let transfer_module = Arc::new(FileTransferModule::with_root(transfer_root.clone()));

        let mut registry = BusinessRegistry::new();
        registry.register(Arc::clone(&terminal_module) as _);
        registry.register(Arc::new(clipboard_module) as _);
        registry.register(transfer_module as _);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("build host bus tokio runtime");

        let cfg = BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_identity.clone(),
                require_client_auth: true,
            },
        };

        let server = rt
            .block_on(async {
                BusServer::new(cfg, Arc::new(registry))
                    .with_authority(authority)
                    .start()
                    .await
            })
            .expect("start real TLS 1.3 BusServer");

        Self {
            _rt: rt,
            _host_dir: host_dir,
            transfer_root,
            host_device_id: host_device_id.to_string(),
            host_identity,
            host_trust,
            terminal_module,
            clipboard_backend,
            server,
        }
    }

    fn addr(&self) -> String {
        format!("127.0.0.1:{}", self.server.local_addr().port())
    }

    fn spki(&self) -> &str {
        &self.host_identity.spki_sha256
    }

    fn trust_controller(
        &self,
        controller_device_id: &str,
        controller_spki: &str,
        media_perm: LinkPulsePermission,
        tools: ToolPermission,
    ) {
        let rec = TrustedControllerRecord {
            client_device_id: controller_device_id.to_string(),
            client_name: "Test Mobile Controller".to_string(),
            client_os: DeviceOs::Ios,
            client_spki_sha256: controller_spki.to_string(),
            engine_client_uuid: None,
            permission: media_perm,
            always_use_virtual_display: false,
            origin: TrustOrigin::LanOtpQr,
            account_id: None,
            trusted_at: HostRuntimeStatus::unsupported("").updated_at,
            last_seen_at: None,
        };
        self.host_trust
            .upsert_controller_with_tools(rec, tools)
            .expect("trust controller on host");
    }

    /// Seeds the mobile client's `TrustStore` with this host's pinned SPKI and `:48191` bus port.
    fn seed_client_trust(&self, client_dir: &PathBuf) {
        let client_trust = TrustStore::open(client_dir).expect("open client trust store");
        let rec = TrustedHostRecord {
            device_id: self.host_device_id.clone(),
            name: "Pinned Test Host".to_string(),
            os: DeviceOs::Windows,
            spki_sha256: self.host_identity.spki_sha256.clone(),
            origin: TrustOrigin::LanOtpQr,
            last_known_addr: Some(self.addr()),
            stream_http_port: Some(48189),
            stream_https_port: Some(48184),
            lan_ctrl_port: Some(self.server.local_addr().port()),
            mac_address: None,
            account_id: None,
            trusted_at: HostRuntimeStatus::unsupported("").updated_at,
            last_connected_at: None,
        };
        client_trust.upsert_host(rec).expect("seed client trust");
    }
}

impl Drop for TestHostBus {
    fn drop(&mut self) {
        self.server.shutdown();
    }
}

unsafe fn read_controller_identity(handle: *const LpClientHandle) -> (String, String) {
    let raw = take_owned_json(lp_ffi_get_auth_state_json(handle));
    let val: Value = serde_json::from_str(&raw).expect("valid auth state JSON");
    let device_id = val["device_id"]
        .as_str()
        .expect("auth state exposes device_id")
        .to_string();
    let spki = val["spki_sha256"]
        .as_str()
        .expect("auth state exposes controller spki_sha256")
        .to_string();
    (device_id, spki)
}

fn make_session_request_json(
    target_device_id: &str,
    view_only: bool,
    requested_permissions: Option<SessionPermission>,
    attempt_id: Option<Uuid>,
    host_addr: Option<&str>,
    host_spki_sha256: Option<&str>,
) -> CString {
    let mut obj = serde_json::to_value(SessionRequest {
        target_device_id: target_device_id.to_string(),
        quality: QualityPreset::Balanced,
        view_only,
        virtual_display: false,
        client_width: 1920,
        client_height: 1080,
        client_fps: 60,
        client_cert_pem: None,
        client_unique_id: None,
        client_name: Some("Test Mobile".to_string()),
        controller_spki_sha256: None,
        requested_permissions,
    })
    .unwrap();
    let map = obj.as_object_mut().unwrap();
    if let Some(aid) = attempt_id {
        map.insert("attempt_id".to_string(), json!(aid.to_string()));
    }
    if let Some(addr) = host_addr {
        map.insert("host_addr".to_string(), json!(addr));
    }
    if let Some(spki) = host_spki_sha256 {
        map.insert("host_spki_sha256".to_string(), json!(spki));
    }
    CString::new(serde_json::to_string(&obj).unwrap()).unwrap()
}

fn wait_until<F: Fn() -> bool>(timeout: Duration, predicate: F) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if predicate() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    predicate()
}

fn decode_b64_utf8(b64: &str) -> String {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = b64.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let mut out = Vec::new();
    for chunk in clean.chunks_exact(4) {
        let a = val(chunk[0]).unwrap();
        let b = val(chunk[1]).unwrap();
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]).unwrap();
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]).unwrap();
                out.push((c << 6) | d);
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn encode_b64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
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
        assert!(lp_ffi_client_create(ptr::null(), ptr::null()).is_null());
        assert!(lp_ffi_client_create(bad_utf8_ptr, ptr::null()).is_null());
        assert!(lp_ffi_client_create(empty_cstr.as_ptr(), ptr::null()).is_null());
        assert!(lp_ffi_client_create(temp.path_cstr().as_ptr(), bad_utf8_ptr).is_null());

        assert!(lp_ffi_list_devices_json(ptr::null()).is_null());
        assert!(lp_ffi_get_auth_state_json(ptr::null()).is_null());
        assert!(lp_ffi_get_capabilities_json(ptr::null()).is_null());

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
        assert!(out_ptr.is_null());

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

        let handle = lp_ffi_client_create(temp.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());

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
                bad_utf8_ptr,
                valid_cstr.as_ptr(),
                valid_cstr.as_ptr(),
                &mut out_ptr
            ),
            LpFfiStatus::ErrInvalidUtf8
        );
        assert_eq!(lp_ffi_revoke_host(handle, ptr::null()), LpFfiStatus::ErrNullPtr);
        assert_eq!(
            lp_ffi_revoke_host(handle, bad_utf8_ptr),
            LpFfiStatus::ErrInvalidUtf8
        );
        assert_eq!(
            lp_ffi_revoke_host(handle, empty_cstr.as_ptr()),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, valid_cstr.as_ptr(), ptr::null_mut()),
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
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, bad_utf8_ptr, valid_cstr.as_ptr()),
            LpFfiStatus::ErrInvalidUtf8
        );
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, bad_json.as_ptr(), &mut out_ptr),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_terminal_open_json(handle, bad_json.as_ptr(), &mut out_ptr),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, bad_utf8_ptr, valid_cstr.as_ptr()),
            LpFfiStatus::ErrInvalidUtf8
        );
        assert_eq!(
            lp_ffi_terminal_resize(handle, bad_utf8_ptr, 80, 24),
            LpFfiStatus::ErrInvalidUtf8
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

/// I20: Verifies controller SPKI identity persists across destroy + recreate on the same `data_dir`
/// and authenticates over real TLS 1.3 mTLS without regenerating a new identity.
#[test]
fn persistent_controller_identity_survives_recreate_and_authenticates_real_bus() {
    let client_dir = TempDirGuard::new("persist-id");
    let host_bus = TestHostBus::start("host-persist-id");
    host_bus.seed_client_trust(&client_dir.path);

    let (device_id_1, spki_1) = unsafe {
        let h1 = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
        assert!(!h1.is_null());
        let id = read_controller_identity(h1);
        lp_ffi_client_destroy(h1);
        id
    };

    assert!(spki_1.starts_with("spki-"));
    assert_eq!(spki_1.len(), 69);

    // Trust ONLY the first launch's SPKI on the host bus.
    host_bus.trust_controller(
        &device_id_1,
        &spki_1,
        LinkPulsePermission::full_control(),
        ToolPermission::none(),
    );

    // Second launch using the same `data_dir` MUST reload the exact same identity and authenticate!
    unsafe {
        let h2 = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
        assert!(!h2.is_null());
        let (device_id_2, spki_2) = read_controller_identity(h2);
        assert_eq!(device_id_2, device_id_1);
        assert_eq!(
            spki_2, spki_1,
            "recreating client on same data_dir MUST preserve identical controller SPKI"
        );

        let req = make_session_request_json(&host_bus.host_device_id, false, None, None, None, None);
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(h2, req.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert_eq!(desc.host_spki_sha256, host_bus.spki());
        lp_ffi_client_destroy(h2);
    }
}

/// C17 & C19: Verifies `start_session_json` fails closed without pinned SPKI, on SPKI mismatch,
/// when unreachable, or when host denies authorization — emitting `connecting` before network and
/// `error`/`disconnected` (NEVER `connected`) on every failure path.
#[test]
fn start_session_fails_closed_without_pin_on_mismatch_unreachable_or_denied_auth() {
    let client_dir = TempDirGuard::new("fail-closed");
    let host_bus = TestHostBus::start("host-fail-closed");
    let wrong_id =
        generate_self_signed_identity("wrong-host", &["localhost", "127.0.0.1"]).unwrap();

    let collector = Box::new(EventCollector::new());
    let collector_ptr = (&*collector as *const EventCollector) as *mut c_void;

    unsafe {
        let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());
        assert_eq!(
            lp_ffi_set_callbacks(handle, collector_ptr, Some(collect_event_cb), None, None),
            LpFfiStatus::Ok
        );

        let mut desc_ptr: *mut c_char = ptr::null_mut();

        // 1. Untrusted host (not in TrustStore and no explicit host_spki_sha256) -> ErrUnauthorized
        collector.clear();
        let req_untrusted =
            make_session_request_json("unknown-host", false, None, None, None, None);
        assert_eq!(
            lp_ffi_start_session_json(handle, req_untrusted.as_ptr(), &mut desc_ptr),
            LpFfiStatus::ErrUnauthorized
        );
        assert!(desc_ptr.is_null());
        let evs = collector.snapshot();
        assert!(evs.iter().any(|e| e["type"] == "error"));
        assert!(evs.iter().any(|e| e["phase"] == "disconnected"));
        assert!(!evs.iter().any(|e| e["phase"] == "connected"));

        // 2. Direct pinned connect with WRONG host_spki_sha256 -> ErrUnauthorized (MITM rejected)
        collector.clear();
        let attempt_mitm = Uuid::new_v4();
        let req_mitm = make_session_request_json(
            &host_bus.host_device_id,
            false,
            None,
            Some(attempt_mitm),
            Some(&host_bus.addr()),
            Some(&wrong_id.spki_sha256),
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_mitm.as_ptr(), &mut desc_ptr),
            LpFfiStatus::ErrUnauthorized
        );
        assert!(desc_ptr.is_null());
        let evs = collector.snapshot();
        assert_eq!(evs[0]["phase"], "connecting");
        assert_eq!(evs[0]["attempt_id"], attempt_mitm.to_string());
        assert!(evs.iter().any(|e| e["type"] == "error"));
        assert!(evs.iter().any(|e| e["phase"] == "disconnected"));
        assert!(!evs.iter().any(|e| e["phase"] == "connected"));

        // 3. Correct SPKI pin, but controller is NOT trusted on host -> host denies AuthorizeSession!
        collector.clear();
        let req_denied = make_session_request_json(
            &host_bus.host_device_id,
            false,
            None,
            None,
            Some(&host_bus.addr()),
            Some(host_bus.spki()),
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_denied.as_ptr(), &mut desc_ptr),
            LpFfiStatus::ErrUnauthorized
        );
        assert!(desc_ptr.is_null());
        let evs = collector.snapshot();
        assert_eq!(evs[0]["phase"], "connecting");
        assert!(evs.iter().any(|e| e["phase"] == "disconnected"));
        assert!(!evs.iter().any(|e| e["phase"] == "connected"));

        // 4. Unreachable port with pinned SPKI -> ErrNotConnected (never fabricated connected!)
        let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);
        let dead_addr = format!("127.0.0.1:{closed_port}");

        collector.clear();
        let req_unreachable = make_session_request_json(
            &host_bus.host_device_id,
            false,
            None,
            None,
            Some(&dead_addr),
            Some(host_bus.spki()),
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_unreachable.as_ptr(), &mut desc_ptr),
            LpFfiStatus::ErrNotConnected
        );
        assert!(desc_ptr.is_null());
        let evs = collector.snapshot();
        assert_eq!(evs[0]["phase"], "connecting");
        assert!(evs.iter().any(|e| e["phase"] == "disconnected"));
        assert!(!evs.iter().any(|e| e["phase"] == "connected"));

        // Auth state must remain Disconnected after all failed attempts.
        let auth: AuthSessionState =
            serde_json::from_str(&take_owned_json(lp_ffi_get_auth_state_json(handle))).unwrap();
        assert_eq!(auth.connection_state, ConnectionState::Disconnected);

        lp_ffi_client_destroy(handle);
    }
}

/// C17, C19, I21: Verifies real `Hello` + `AuthorizeSession` permission intersection, authoritative
/// caller-provided `attempt_id` propagation, exact `host_spki_sha256` field, and honest media-input
/// gating (ErrNotConnected / ErrUnauthorized / ErrUnsupported — NEVER fake local Ok counters).
#[test]
fn real_bus_session_negotiates_effective_permissions_attempt_id_and_gates_media_input() {
    let client_dir = TempDirGuard::new("negotiate");
    let host_bus = TestHostBus::start("workstation-01");
    host_bus.seed_client_trust(&client_dir.path);

    let collector = Box::new(EventCollector::new());
    let collector_ptr = (&*collector as *const EventCollector) as *mut c_void;

    unsafe {
        let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());
        let (ctrl_dev_id, ctrl_spki) = read_controller_identity(handle);

        // Host grants view + input + ONLY clipboard_write (denies terminal & file_upload!).
        let mut host_tools = ToolPermission::none();
        host_tools.clipboard_write = true;
        host_bus.trust_controller(
            &ctrl_dev_id,
            &ctrl_spki,
            LinkPulsePermission::full_control(),
            host_tools,
        );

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

        // Disconnected input -> ErrNotConnected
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

        // Request ALL tools with explicit caller-provided `attempt_id` (I21).
        let caller_attempt_id = Uuid::new_v4();
        let req_all = make_session_request_json(
            &host_bus.host_device_id,
            false,
            Some(SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission::all_enabled(),
            }),
            Some(caller_attempt_id),
            None,
            None,
        );
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req_all.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc_json = take_owned_json(desc_ptr);
        let desc_val: Value = serde_json::from_str(&desc_json).unwrap();
        // C19: Exact canonical JSON field name `host_spki_sha256`
        assert_eq!(desc_val["host_spki_sha256"].as_str(), Some(host_bus.spki()));
        assert!(desc_val.get("target_spki_sha256").is_none());

        let desc: MobileSessionDescriptor = serde_json::from_str(&desc_json).unwrap();
        assert_eq!(desc.attempt_id, caller_attempt_id);
        assert_eq!(desc.host_spki_sha256, host_bus.spki());
        assert!(!desc.view_only);
        // C17: Host intersected permissions — ONLY clipboard_write allowed, terminal/upload MUST be false!
        assert!(desc.effective_permissions.view);
        assert!(desc.effective_permissions.input);
        assert!(desc.effective_permissions.tools.clipboard_write);
        assert!(!desc.effective_permissions.tools.terminal);
        assert!(!desc.effective_permissions.tools.file_upload);
        assert!(!desc.effective_permissions.tools.file_download);

        // Verify `connecting` and `connected` events used the EXACT caller-provided `attempt_id`
        let events = collector.snapshot();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["phase"], "connecting");
        assert_eq!(events[0]["attempt_id"], caller_attempt_id.to_string());
        assert_eq!(events[0]["session_id"], desc.session_id.to_string());
        assert_eq!(events[0]["seq"], 1);
        assert_eq!(events[1]["phase"], "connected");
        assert_eq!(events[1]["attempt_id"], caller_attempt_id.to_string());
        assert_eq!(events[1]["session_id"], desc.session_id.to_string());
        assert_eq!(events[1]["seq"], 2);

        // Invalid input args still return ErrInvalidArg
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction(99), 0.5, 0.5, 0.5),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_MOVE, f32::NAN, 0.5, 0.5),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_send_mouse_abs(handle, -1, 540, 1920, 1080),
            LpFfiStatus::ErrInvalidArg
        );
        assert_eq!(
            lp_ffi_send_key(handle, 0, true, 0),
            LpFfiStatus::ErrInvalidArg
        );

        // C17: Valid hot-path inputs on a `:48191` bus-only session without an attached
        // Moonlight/ENet media transport MUST return ErrUnsupported (NEVER fake Ok!).
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_DOWN, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrUnsupported
        );
        assert_eq!(
            lp_ffi_send_mouse_abs(handle, 960, 540, 1920, 1080),
            LpFfiStatus::ErrUnsupported
        );
        assert_eq!(
            lp_ffi_send_key(handle, 0x41, true, 0x02),
            LpFfiStatus::ErrUnsupported
        );

        // Switch to view_only session -> input MUST return ErrUnauthorized
        collector.clear();
        let vo_attempt = Uuid::new_v4();
        let req_vo = make_session_request_json(
            &host_bus.host_device_id,
            true,
            None,
            Some(vo_attempt),
            None,
            None,
        );
        let mut vo_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req_vo.as_ptr(), &mut vo_ptr),
            LpFfiStatus::Ok
        );
        let vo_desc: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(vo_ptr)).unwrap();
        assert!(vo_desc.view_only);
        assert_eq!(vo_desc.attempt_id, vo_attempt);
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
        let ended = collector.snapshot();
        assert!(ended
            .iter()
            .any(|e| e["type"] == "session_ended" && e["session_id"] == vo_desc.session_id.to_string()));
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_DOWN, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrNotConnected
        );

        lp_ffi_client_destroy(handle);
    }
}

/// Real TLS 1.3 LAN pairing redemption followed by real TLS 1.3 BusServer session + host revocation.
#[test]
fn redeem_lan_pair_enforces_full_spki_tls13_pinning_and_revoke_disconnects_real_bus_session() {
    let client_dir = TempDirGuard::new("pair-client");
    let host_dir = TempDirGuard::new("pair-host");

    let server_rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("build server tokio runtime");

    let host_id =
        generate_self_signed_identity("host-win-pinned", &["localhost", "127.0.0.1"]).unwrap();
    let wrong_id =
        generate_self_signed_identity("host-mitm-wrong", &["localhost", "127.0.0.1"]).unwrap();

    let (pair_server, bus_server, ticket, plain_port, plain_captured) = server_rt.block_on(async {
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
        let pair_server = LanPairingServer::bind_tls(
            "127.0.0.1:0".parse().unwrap(),
            BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: false,
            },
            meta,
            Arc::clone(&host_trust),
            host_control,
            None,
            None,
            None,
        )
        .await
        .expect("bind TLS 1.3 LanPairingServer");

        let authority = Arc::new(DefaultSessionAuthority::new(
            "host-win-pinned",
            Arc::clone(&host_trust),
        ));
        let bus_server = BusServer::new(
            BusServerConfig {
                bind_addr: "127.0.0.1:0".parse().unwrap(),
                tls: BusTlsServerConfig {
                    identity: host_id.clone(),
                    require_client_auth: true,
                },
            },
            Arc::new(BusinessRegistry::new()),
        )
        .with_authority(authority)
        .start()
        .await
        .expect("start paired BusServer");

        let ticket = pair_server
            .create_trust_code(PermissionPreset::FullControl, None)
            .expect("create 6-digit trust code");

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

        (pair_server, bus_server, ticket, plain_port, plain_captured)
    });

    let target_addr = CString::new(format!("127.0.0.1:{}", pair_server.port())).unwrap();
    let code_cstr = CString::new(ticket.code.clone()).unwrap();
    let valid_spki_cstr = CString::new(host_id.spki_sha256.clone()).unwrap();
    let wrong_spki_cstr = CString::new(wrong_id.spki_sha256.clone()).unwrap();
    let bus_addr = format!("127.0.0.1:{}", bus_server.local_addr().port());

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

        // 1. Reject missing/truncated/malformed SPKI before sending any bytes
        for bad_spki in [
            "",
            "spki-",
            "spki-0123456789abcdef",
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde",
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
                LpFfiStatus::ErrInvalidArg
            );
            assert!(out_record.is_null());
        }

        // 2. Reject mismatched SPKI (MITM)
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

        // 3. Reject plaintext HTTP downgrade without transmitting the 6-digit code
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
        let captured_str = String::from_utf8_lossy(&plain_captured.lock().unwrap()).to_string();
        assert!(!captured_str.contains(&ticket.code));

        // 4. Legitimate pinned LAN pair redemption succeeds and persists to BOTH TrustStores!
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
        let record: TrustedHostRecord =
            serde_json::from_str(&take_owned_json(out_record)).unwrap();
        assert_eq!(record.device_id, "host-win-pinned");
        assert_eq!(record.spki_sha256, host_id.spki_sha256);

        // 5. Connect to the real TLS 1.3 BusServer using the newly paired TrustStore record
        //    (pointing host_addr to the BusServer listener; SPKI comes from TrustStore!)
        let req = make_session_request_json(
            "host-win-pinned",
            false,
            None,
            None,
            Some(&bus_addr),
            None,
        );
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert_eq!(desc.host_spki_sha256, host_id.spki_sha256);

        let devices_in_session: Vec<DeviceInfo> =
            serde_json::from_str(&take_owned_json(lp_ffi_list_devices_json(handle))).unwrap();
        assert_eq!(devices_in_session[0].status, DeviceStatus::InSession);

        // 6. Revoke host -> clears TrustStore and disconnects active bus session immediately!
        collector.clear();
        let host_id_cstr = CString::new("host-win-pinned").unwrap();
        assert_eq!(
            lp_ffi_revoke_host(handle, host_id_cstr.as_ptr()),
            LpFfiStatus::Ok
        );
        assert_eq!(
            lp_ffi_send_touch(handle, 1, LpTouchAction::LP_TOUCH_MOVE, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrNotConnected
        );
        let events = collector.snapshot();
        assert!(events
            .iter()
            .any(|e| e["type"] == "session_ended" && e["reason"] == "host_revoked"));

        let reopened = TrustStore::open(&client_dir.path).unwrap();
        assert!(reopened.get_host("host-win-pinned").is_none());

        lp_ffi_client_destroy(handle);
    }

    bus_server.shutdown();
    pair_server.shutdown();
    drop(server_rt);
}

/// C18: Real clipboard bus roundtrip verified against host `MemoryClipboardBackend` + 1 MiB ceiling + permissions.
#[test]
fn clipboard_sync_roundtrips_over_real_bus_and_enforces_1mib_and_permissions() {
    let client_dir = TempDirGuard::new("clipboard");
    let host_bus = TestHostBus::start("host-clip");
    host_bus.seed_client_trust(&client_dir.path);

    let target = CString::new("host-clip").unwrap();
    let hello = CString::new("你好 LinkPulse Mobile 📋").unwrap();

    unsafe {
        let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());
        let (ctrl_dev_id, ctrl_spki) = read_controller_identity(handle);

        // 1. Disconnected -> ErrNotConnected (never writes to host clipboard)
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target.as_ptr(), hello.as_ptr()),
            LpFfiStatus::ErrNotConnected
        );
        assert_eq!(host_bus.clipboard_backend.write_count(), 0);

        // 2. Host trusts controller WITHOUT clipboard_write -> ErrUnauthorized
        host_bus.trust_controller(
            &ctrl_dev_id,
            &ctrl_spki,
            LinkPulsePermission::full_control(),
            ToolPermission::none(),
        );
        let mut tools_clip = ToolPermission::none();
        tools_clip.clipboard_write = true;
        let req_clip = make_session_request_json(
            "host-clip",
            false,
            Some(SessionPermission {
                view: true,
                input: true,
                tools: tools_clip,
            }),
            None,
            None,
            None,
        );
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req_clip.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc_no_perm: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert!(!desc_no_perm.effective_permissions.tools.clipboard_write);
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target.as_ptr(), hello.as_ptr()),
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(host_bus.clipboard_backend.write_count(), 0);

        // 3. Grant clipboard_write on host, reconnect, and prove REAL bus delivery!
        host_bus.trust_controller(
            &ctrl_dev_id,
            &ctrl_spki,
            LinkPulsePermission::full_control(),
            tools_clip,
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_clip.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc_ok: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert!(desc_ok.effective_permissions.tools.clipboard_write);

        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target.as_ptr(), hello.as_ptr()),
            LpFfiStatus::Ok
        );
        assert_eq!(
            host_bus.clipboard_backend.current_text().as_deref(),
            Some("你好 LinkPulse Mobile 📋")
        );
        assert_eq!(host_bus.clipboard_backend.write_count(), 1);

        // 4. Exactly 1 MiB succeeds over real TLS 1.3 + HTTP/2 bus!
        let exact_1mib_str = "a".repeat(1024 * 1024);
        let exact_1mib = CString::new(exact_1mib_str.clone()).unwrap();
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target.as_ptr(), exact_1mib.as_ptr()),
            LpFfiStatus::Ok
        );
        assert_eq!(
            host_bus.clipboard_backend.current_text().as_deref(),
            Some(exact_1mib_str.as_str())
        );

        // 5. 1 MiB + 1 byte is rejected with ErrInvalidArg
        let over_1mib = CString::new(vec![b'b'; 1024 * 1024 + 1]).unwrap();
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target.as_ptr(), over_1mib.as_ptr()),
            LpFfiStatus::ErrInvalidArg
        );

        // 6. Wrong target device returns ErrNotConnected
        let other_target = CString::new("other-host").unwrap();
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, other_target.as_ptr(), hello.as_ptr()),
            LpFfiStatus::ErrNotConnected
        );

        lp_ffi_client_destroy(handle);
    }
}

/// C18 & I20: Real file transfer upload + download over `:48191` `Transfer` stream, rejecting
/// absent session (`ErrNotConnected`), missing tool permission (`ErrUnauthorized`), and traversal.
#[test]
fn file_transfer_roundtrips_over_real_bus_and_rejects_disconnected_or_unauthorized() {
    let client_dir = TempDirGuard::new("transfer");
    let host_bus = TestHostBus::start("host-ft");
    host_bus.seed_client_trust(&client_dir.path);

    let sample_file = client_dir.path.join("report.txt");
    let payload = b"LinkPulse mobile SAF/UIDocumentPicker real bus upload payload";
    fs::write(&sample_file, payload).expect("write sample file");

    unsafe {
        let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());
        let (ctrl_dev_id, ctrl_spki) = read_controller_identity(handle);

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

        // C18: MUST fail closed with ErrNotConnected when no active authenticated session exists!
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, req_cstr.as_ptr(), &mut out_item),
            LpFfiStatus::ErrNotConnected
        );
        assert!(out_item.is_null());

        // Path traversal rejected immediately with ErrInvalidArg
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

        // Connected WITHOUT file_upload permission -> ErrUnauthorized
        host_bus.trust_controller(
            &ctrl_dev_id,
            &ctrl_spki,
            LinkPulsePermission::full_control(),
            ToolPermission::none(),
        );
        let req_no_ft = make_session_request_json("host-ft", false, None, None, None, None);
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req_no_ft.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        lp_ffi_free_string(desc_ptr);
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, req_cstr.as_ptr(), &mut out_item),
            LpFfiStatus::ErrUnauthorized
        );

        // Grant file_upload + file_download on host, reconnect, and execute REAL bus upload!
        let mut tools_ft = ToolPermission::none();
        tools_ft.file_upload = true;
        tools_ft.file_download = true;
        host_bus.trust_controller(
            &ctrl_dev_id,
            &ctrl_spki,
            LinkPulsePermission::full_control(),
            tools_ft,
        );
        let req_with_ft = make_session_request_json(
            "host-ft",
            false,
            Some(SessionPermission {
                view: true,
                input: true,
                tools: tools_ft,
            }),
            None,
            None,
            None,
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_with_ft.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        lp_ffi_free_string(desc_ptr);

        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, req_cstr.as_ptr(), &mut out_item),
            LpFfiStatus::Ok
        );
        let item: TransferItem = serde_json::from_str(&take_owned_json(out_item)).unwrap();
        assert_eq!(item.transfer_id, tid);
        assert_eq!(item.file_name, "report.txt");
        assert_eq!(item.state, TransferState::Completed);
        assert_eq!(item.transferred_bytes, payload.len() as u64);
        assert!(item.sha256.is_some());

        // Verify the uploaded file ACTUALLY landed on the host's transfer root with identical bytes!
        let host_dest = host_bus
            .transfer_root
            .join("Downloads")
            .join("Mobile")
            .join("report.txt");
        assert_eq!(fs::read(&host_dest).expect("host received uploaded file"), payload);

        // Duplicate transfer_id within the SAME session rejected with ErrInvalidArg
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, req_cstr.as_ptr(), &mut out_item),
            LpFfiStatus::ErrInvalidArg
        );

        // Real bus DOWNLOAD roundtrip back into mobile transfers dir!
        let dl_tid = Uuid::new_v4();
        let dl_req = TransferRequest {
            transfer_id: dl_tid,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::FileManager,
            local_path: "pulled/report.txt".to_string(),
            remote_dir: "Downloads/Mobile".to_string(),
            conflict_policy: ConflictPolicy::Overwrite,
        };
        let dl_cstr = CString::new(serde_json::to_string(&dl_req).unwrap()).unwrap();
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, dl_cstr.as_ptr(), &mut out_item),
            LpFfiStatus::Ok
        );
        let dl_item: TransferItem = serde_json::from_str(&take_owned_json(out_item)).unwrap();
        assert_eq!(dl_item.state, TransferState::Completed);
        assert_eq!(dl_item.sha256, item.sha256);
        assert_eq!(
            fs::read(client_dir.path.join("transfers").join("pulled").join("report.txt"))
                .expect("mobile received downloaded file"),
            payload
        );

        // Stop session -> subsequent transfer MUST be rejected with ErrNotConnected!
        assert_eq!(lp_ffi_stop_session(handle), LpFfiStatus::Ok);
        let after_stop = TransferRequest {
            transfer_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            local_path: sample_file.to_string_lossy().into_owned(),
            remote_dir: "Downloads".to_string(),
            conflict_policy: ConflictPolicy::Rename,
        };
        let after_stop_cstr = CString::new(serde_json::to_string(&after_stop).unwrap()).unwrap();
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, after_stop_cstr.as_ptr(), &mut out_item),
            LpFfiStatus::ErrNotConnected
        );

        lp_ffi_client_destroy(handle);
    }
}

/// C18 & I20: Real host PTY execution over `:48191` `Terminal` stream (open/write/output/resize/close)
/// plus immediate session-keyed resource teardown on `stop_session`, session replacement, and `revoke_host`.
#[test]
fn terminal_bridge_executes_real_pty_over_bus_and_tears_down_on_stop_replace_and_revoke() {
    let client_dir = TempDirGuard::new("terminal");
    let host_bus = TestHostBus::start("host-term");
    host_bus.seed_client_trust(&client_dir.path);

    #[cfg(windows)]
    let shell_name = "cmd.exe";
    #[cfg(not(windows))]
    let shell_name = "sh";

    let open_ok_json = CString::new(
        json!({
            "target_device_id": "host-term",
            "cols": 120,
            "rows": 36,
            "shell": shell_name
        })
        .to_string(),
    )
    .unwrap();

    let collector = Box::new(EventCollector::new());
    let collector_ptr = (&*collector as *const EventCollector) as *mut c_void;

    unsafe {
        let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());
        let (ctrl_dev_id, ctrl_spki) = read_controller_identity(handle);
        assert_eq!(
            lp_ffi_set_callbacks(handle, collector_ptr, Some(collect_event_cb), None, None),
            LpFfiStatus::Ok
        );

        let mut sess_out: *mut c_char = ptr::null_mut();

        // 1. Disconnected -> ErrNotConnected
        assert_eq!(
            lp_ffi_terminal_open_json(handle, open_ok_json.as_ptr(), &mut sess_out),
            LpFfiStatus::ErrNotConnected
        );

        // 2. Connected WITHOUT terminal permission -> ErrUnauthorized
        host_bus.trust_controller(
            &ctrl_dev_id,
            &ctrl_spki,
            LinkPulsePermission::full_control(),
            ToolPermission::none(),
        );
        let req_no_term = make_session_request_json("host-term", false, None, None, None, None);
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

        // 3. Grant terminal permission and reconnect
        let mut tools_term = ToolPermission::none();
        tools_term.terminal = true;
        host_bus.trust_controller(
            &ctrl_dev_id,
            &ctrl_spki,
            LinkPulsePermission::full_control(),
            tools_term,
        );
        let req_term = make_session_request_json(
            "host-term",
            false,
            Some(SessionPermission {
                view: true,
                input: true,
                tools: tools_term,
            }),
            None,
            None,
            None,
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_term.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc1: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();

        // Invalid geometry & path traversal rejected locally with ErrInvalidArg
        let bad_cols =
            CString::new(r#"{"target_device_id":"host-term","cols":1,"rows":24}"#).unwrap();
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

        // 4. Open REAL host PTY over `:48191` Terminal stream!
        collector.clear();
        assert_eq!(
            lp_ffi_terminal_open_json(handle, open_ok_json.as_ptr(), &mut sess_out),
            LpFfiStatus::Ok
        );
        let term_val: Value = serde_json::from_str(&take_owned_json(sess_out)).unwrap();
        let term_id = term_val["terminal_id"].as_str().unwrap().to_string();
        assert!(
            term_val["pid"].as_u64().is_some(),
            "real host PTY must return actual OS pid, got {term_val}"
        );
        assert_eq!(
            host_bus
                .terminal_module
                .active_terminals_for_session(desc1.session_id),
            1
        );

        let term_id_cstr = CString::new(term_id).unwrap();

        // 5. Write real command and assert real PTY output arrives over bus callback!
        let cmd_b64 = CString::new(encode_b64(b"echo LINKPULSE_BUS_PTY_OK\r\n")).unwrap();
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, term_id_cstr.as_ptr(), cmd_b64.as_ptr()),
            LpFfiStatus::Ok
        );
        let saw_output = wait_until(Duration::from_secs(5), || {
            collector.snapshot().iter().any(|ev| {
                ev["type"] == "terminal_output"
                    && ev["data_b64"]
                        .as_str()
                        .is_some_and(|b64| decode_b64_utf8(b64).contains("LINKPULSE_BUS_PTY_OK"))
            })
        });
        assert!(saw_output, "expected real PTY output containing LINKPULSE_BUS_PTY_OK");

        // Invalid Base64 & oversized >64 KiB write rejected
        let bad_b64 = CString::new("!!!not-valid-base64!!!").unwrap();
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, term_id_cstr.as_ptr(), bad_b64.as_ptr()),
            LpFfiStatus::ErrInvalidArg
        );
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

        // Close & verify host cleans up PTY and post-close returns ErrNotConnected
        assert_eq!(
            lp_ffi_terminal_close(handle, term_id_cstr.as_ptr()),
            LpFfiStatus::Ok
        );
        assert!(wait_until(Duration::from_secs(4), || {
            host_bus
                .terminal_module
                .active_terminals_for_session(desc1.session_id)
                == 0
        }));
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, term_id_cstr.as_ptr(), cmd_b64.as_ptr()),
            LpFfiStatus::ErrNotConnected
        );

        // 6. I20: Open terminal in session 1, then REPLACE with session 2 -> old terminal MUST be
        //    destroyed immediately on BOTH client and host, and inaccessible from session 2!
        assert_eq!(
            lp_ffi_terminal_open_json(handle, open_ok_json.as_ptr(), &mut sess_out),
            LpFfiStatus::Ok
        );
        let term_s1: Value = serde_json::from_str(&take_owned_json(sess_out)).unwrap();
        let term_s1_cstr = CString::new(term_s1["terminal_id"].as_str().unwrap()).unwrap();
        assert_eq!(
            host_bus
                .terminal_module
                .active_terminals_for_session(desc1.session_id),
            1
        );

        assert_eq!(
            lp_ffi_start_session_json(handle, req_term.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc2: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert_ne!(desc2.session_id, desc1.session_id);
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, term_s1_cstr.as_ptr(), cmd_b64.as_ptr()),
            LpFfiStatus::ErrNotConnected,
            "terminal owned by replaced session 1 MUST NOT be writable from session 2"
        );
        assert!(wait_until(Duration::from_secs(4), || {
            host_bus
                .terminal_module
                .active_terminals_for_session(desc1.session_id)
                == 0
        }));

        // 7. I20: Open terminal in session 2, then call `stop_session` -> destroyed immediately!
        assert_eq!(
            lp_ffi_terminal_open_json(handle, open_ok_json.as_ptr(), &mut sess_out),
            LpFfiStatus::Ok
        );
        let term_s2: Value = serde_json::from_str(&take_owned_json(sess_out)).unwrap();
        let term_s2_cstr = CString::new(term_s2["terminal_id"].as_str().unwrap()).unwrap();
        assert_eq!(lp_ffi_stop_session(handle), LpFfiStatus::Ok);
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, term_s2_cstr.as_ptr(), cmd_b64.as_ptr()),
            LpFfiStatus::ErrNotConnected
        );
        assert!(wait_until(Duration::from_secs(4), || {
            host_bus
                .terminal_module
                .active_terminals_for_session(desc2.session_id)
                == 0
        }));

        // 8. Reconnect, open terminal in session 3, then `revoke_host` -> destroyed immediately!
        assert_eq!(
            lp_ffi_start_session_json(handle, req_term.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc3: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert_eq!(
            lp_ffi_terminal_open_json(handle, open_ok_json.as_ptr(), &mut sess_out),
            LpFfiStatus::Ok
        );
        let term_s3: Value = serde_json::from_str(&take_owned_json(sess_out)).unwrap();
        let term_s3_cstr = CString::new(term_s3["terminal_id"].as_str().unwrap()).unwrap();
        let host_cstr = CString::new("host-term").unwrap();
        assert_eq!(lp_ffi_revoke_host(handle, host_cstr.as_ptr()), LpFfiStatus::Ok);
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, term_s3_cstr.as_ptr(), cmd_b64.as_ptr()),
            LpFfiStatus::ErrNotConnected
        );
        assert!(wait_until(Duration::from_secs(4), || {
            host_bus
                .terminal_module
                .active_terminals_for_session(desc3.session_id)
                == 0
        }));

        lp_ffi_client_destroy(handle);
    }
}

#[test]
fn concurrent_handle_access_and_safe_destroy() {
    let client_dir = TempDirGuard::new("concurrent");
    let host_bus = TestHostBus::start("host-mt");
    host_bus.seed_client_trust(&client_dir.path);

    let collector = Arc::new(EventCollector::new());
    let collector_ptr = (Arc::as_ptr(&collector) as *const EventCollector) as *mut c_void;

    unsafe {
        let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());
        let (ctrl_dev_id, ctrl_spki) = read_controller_identity(handle);
        host_bus.trust_controller(
            &ctrl_dev_id,
            &ctrl_spki,
            LinkPulsePermission::full_control(),
            ToolPermission::none(),
        );

        assert_eq!(
            lp_ffi_set_callbacks(handle, collector_ptr, Some(collect_event_cb), None, None),
            LpFfiStatus::Ok
        );

        let req = make_session_request_json("host-mt", false, None, None, None, None);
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
                        LpFfiStatus::ErrUnsupported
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
