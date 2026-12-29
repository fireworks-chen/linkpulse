//! Comprehensive C-ABI integration, security, and memory-safety tests for `linkpulse-ffi`.
//!
//! Spins up a real in-process TLS 1.3 + HTTP/2 `:48191` `BusServer` backed by real
//! `DefaultSessionAuthority`, `TerminalModule`, `ClipboardModule` (`MemoryClipboardBackend`),
//! and `FileTransferModule` to verify Wave 4 fixes (C17, C18, C19, I20, I21) end-to-end.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::fs;
use std::future::Future;
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::pin::Pin;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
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
    PairedEngineClient, PermissionKind, PermissionPreset, QualityPreset, SessionGrant,
    SessionPermission, SessionRequest, ToolPermission, TransferDirection, TransferItem,
    TransferRequest, TransferSourceKind, TransferState, VirtualDisplayCapability,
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

/// Allocates an ephemeral unused localhost port (bound & immediately closed) so tests never
/// collide with a real host engine running on default ports (`48184`/`48189`/`48210`).
fn alloc_unused_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral unused port");
    listener.local_addr().unwrap().port()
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
    authority: Arc<DefaultSessionAuthority>,
    terminal_module: Arc<TerminalModule>,
    clipboard_backend: Arc<MemoryClipboardBackend>,
    stream_http_port: u16,
    stream_https_port: u16,
    server: BusServerHandle,
}

impl TestHostBus {
    fn start(host_device_id: &str) -> Self {
        let host_identity =
            generate_self_signed_identity(host_device_id, &["localhost", "127.0.0.1"])
                .expect("generate host cert");
        let unused_http = alloc_unused_port();
        let unused_https = alloc_unused_port();
        let unused_rtsp = alloc_unused_port();
        Self::start_with_identity_and_stream_ports(
            host_device_id,
            host_identity,
            unused_http,
            unused_https,
            unused_rtsp,
        )
    }

    fn start_with_identity_and_stream_ports(
        host_device_id: &str,
        host_identity: DeviceIdentityRef,
        stream_http_port: u16,
        stream_https_port: u16,
        rtsp_port: u16,
    ) -> Self {
        Self::start_with_identities_and_stream_ports(
            host_device_id,
            host_identity,
            None,
            stream_http_port,
            stream_https_port,
            rtsp_port,
        )
    }

    fn start_with_identities_and_stream_ports(
        host_device_id: &str,
        host_identity: DeviceIdentityRef,
        media_spki_sha256: Option<String>,
        stream_http_port: u16,
        stream_https_port: u16,
        rtsp_port: u16,
    ) -> Self {
        let host_dir = TempDirGuard::new("bus-host");
        let transfer_root = host_dir.path.join("host_transfers");
        fs::create_dir_all(&transfer_root).expect("create host transfer root");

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

        let mut host_caps = HostCapabilities::default();
        host_caps.stream_http_port = stream_http_port;
        host_caps.stream_https_port = stream_https_port;
        host_caps.rtsp_port = rtsp_port;
        host_caps.media_spki_sha256 = media_spki_sha256;

        let server = rt
            .block_on(async {
                BusServer::new(cfg, Arc::new(registry))
                    .with_authority(Arc::clone(&authority) as _)
                    .with_host_capabilities(host_caps)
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
            authority,
            terminal_module,
            clipboard_backend,
            stream_http_port,
            stream_https_port,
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
            media_spki_sha256: None,
            origin: TrustOrigin::LanOtpQr,
            last_known_addr: Some(self.addr()),
            stream_http_port: Some(self.stream_http_port),
            stream_https_port: Some(self.stream_https_port),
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

#[derive(Default)]
struct MobileSessionRequestExtras<'a> {
    attempt_id: Option<Uuid>,
    session_id: Option<Uuid>,
    grant_session_id: Option<Uuid>,
    grant_token: Option<&'a str>,
    host_addr: Option<&'a str>,
    host_spki_sha256: Option<&'a str>,
    allow_business_bus_only_fallback: Option<bool>,
}

fn make_mobile_session_request_json(
    target_device_id: &str,
    view_only: bool,
    requested_permissions: Option<SessionPermission>,
    extras: MobileSessionRequestExtras<'_>,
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
    if let Some(aid) = extras.attempt_id {
        map.insert("attempt_id".to_string(), json!(aid.to_string()));
    }
    if let Some(sid) = extras.session_id {
        map.insert("session_id".to_string(), json!(sid.to_string()));
    }
    if let Some(gsid) = extras.grant_session_id {
        map.insert("grant_session_id".to_string(), json!(gsid.to_string()));
    }
    if let Some(tok) = extras.grant_token {
        map.insert("grant_token".to_string(), json!(tok));
    }
    if let Some(addr) = extras.host_addr {
        map.insert("host_addr".to_string(), json!(addr));
    }
    if let Some(spki) = extras.host_spki_sha256 {
        map.insert("host_spki_sha256".to_string(), json!(spki));
    }
    if let Some(fallback) = extras.allow_business_bus_only_fallback {
        map.insert(
            "allow_business_bus_only_fallback".to_string(),
            json!(fallback),
        );
    }
    CString::new(serde_json::to_string(&obj).unwrap()).unwrap()
}

fn make_session_request_json(
    target_device_id: &str,
    view_only: bool,
    requested_permissions: Option<SessionPermission>,
    attempt_id: Option<Uuid>,
    host_addr: Option<&str>,
    host_spki_sha256: Option<&str>,
) -> CString {
    make_mobile_session_request_json(
        target_device_id,
        view_only,
        requested_permissions,
        MobileSessionRequestExtras {
            attempt_id,
            host_addr,
            host_spki_sha256,
            ..Default::default()
        },
    )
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
    let mut host_tools = ToolPermission::none();
    host_tools.clipboard_read = true;
    host_bus.trust_controller(
        &device_id_1,
        &spki_1,
        LinkPulsePermission::full_control(),
        host_tools,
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

        let req = make_session_request_json(
            &host_bus.host_device_id,
            false,
            Some(SessionPermission::tools_only(host_tools)),
            None,
            None,
            None,
        );
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(h2, req.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert_eq!(desc.host_spki_sha256, host_bus.spki());
        assert_eq!(desc.phase, "connected");
        assert!(desc.bus_connected);
        assert!(!desc.media_connected);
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

        // Request ALL tools + media WITHOUT bus-only fallback -> C17 MUST fail closed
        // when real Apollo HTTPS negotiation fails against the unreachable media port!
        let caller_attempt_id = Uuid::new_v4();
        let req_media_required = make_session_request_json(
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
            lp_ffi_start_session_json(handle, req_media_required.as_ptr(), &mut desc_ptr),
            LpFfiStatus::ErrNotConnected
        );
        assert!(desc_ptr.is_null());
        let fail_events = collector.snapshot();
        assert_eq!(fail_events[0]["phase"], "connecting");
        assert_eq!(fail_events[0]["attempt_id"], caller_attempt_id.to_string());
        assert!(fail_events.iter().any(|e| {
            e["type"] == "session_status"
                && e["phase"] == "error"
                && e["reason"] == "media_negotiation_failed"
                && e["media_connected"] == false
        }));
        assert!(!fail_events.iter().any(|e| e["phase"] == "connected"));

        // Explicit `allow_business_bus_only_fallback: true` degrades honestly to `phase: "bus_only"`
        // with `view = false`, `input = false`, `media_connected = false`, while keeping host-granted tools!
        collector.clear();
        let fallback_attempt_id = Uuid::new_v4();
        let req_bus_fallback = make_mobile_session_request_json(
            &host_bus.host_device_id,
            false,
            Some(SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission::all_enabled(),
            }),
            MobileSessionRequestExtras {
                attempt_id: Some(fallback_attempt_id),
                allow_business_bus_only_fallback: Some(true),
                ..Default::default()
            },
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_bus_fallback.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc_json = take_owned_json(desc_ptr);
        let desc_val: Value = serde_json::from_str(&desc_json).unwrap();
        // C19: Exact canonical JSON field name `host_spki_sha256`
        assert_eq!(desc_val["host_spki_sha256"].as_str(), Some(host_bus.spki()));
        assert!(desc_val.get("target_spki_sha256").is_none());

        let desc: MobileSessionDescriptor = serde_json::from_str(&desc_json).unwrap();
        assert_eq!(desc.attempt_id, fallback_attempt_id);
        assert_eq!(desc.host_spki_sha256, host_bus.spki());
        assert_eq!(desc.phase, "bus_only");
        assert_eq!(desc.state, "bus_only");
        assert!(desc.bus_connected);
        assert!(!desc.media_connected);
        assert!(desc.view_only);
        // C17: Media permissions stripped honestly; ONLY host-granted clipboard_write remains!
        assert!(!desc.effective_permissions.view);
        assert!(!desc.effective_permissions.input);
        assert!(desc.effective_permissions.tools.clipboard_write);
        assert!(!desc.effective_permissions.tools.terminal);
        assert!(!desc.effective_permissions.tools.file_upload);
        assert!(!desc.effective_permissions.tools.file_download);

        // Verify `connecting` and `bus_only` events used the EXACT caller-provided `attempt_id`
        let events = collector.snapshot();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["phase"], "connecting");
        assert_eq!(events[0]["attempt_id"], fallback_attempt_id.to_string());
        assert_eq!(events[0]["session_id"], desc.session_id.to_string());
        assert_eq!(events[0]["seq"], 1);
        assert_eq!(events[1]["phase"], "bus_only");
        assert_eq!(events[1]["bus_connected"], true);
        assert_eq!(events[1]["media_connected"], false);
        assert_eq!(events[1]["attempt_id"], fallback_attempt_id.to_string());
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

        // C17: Hot-path inputs on a degraded `bus_only` session MUST return ErrUnauthorized
        // (view = false, input = false, media_connected = false — NEVER fake Ok!).
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_DOWN, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(
            lp_ffi_send_mouse_abs(handle, 960, 540, 1920, 1080),
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(
            lp_ffi_send_key(handle, 0x41, true, 0x02),
            LpFfiStatus::ErrUnauthorized
        );

        // Switch to pure tools-only session -> connects cleanly to `phase: "connected"` with
        // `bus_connected: true`, `media_connected: false`, `view_only: true`, and input denied!
        collector.clear();
        let tools_attempt = Uuid::new_v4();
        let req_tools_only = make_session_request_json(
            &host_bus.host_device_id,
            false,
            Some(SessionPermission::tools_only(ToolPermission::all_enabled())),
            Some(tools_attempt),
            None,
            None,
        );
        let mut tools_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req_tools_only.as_ptr(), &mut tools_ptr),
            LpFfiStatus::Ok
        );
        let tools_desc: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(tools_ptr)).unwrap();
        assert!(tools_desc.view_only);
        assert_eq!(tools_desc.phase, "connected");
        assert!(tools_desc.bus_connected);
        assert!(!tools_desc.media_connected);
        assert!(!tools_desc.effective_permissions.view);
        assert!(!tools_desc.effective_permissions.input);
        assert!(tools_desc.effective_permissions.tools.clipboard_write);
        assert_eq!(tools_desc.attempt_id, tools_attempt);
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
        assert!(ended.iter().any(|e| {
            e["type"] == "session_ended" && e["session_id"] == tools_desc.session_id.to_string()
        }));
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
        let mut bus_caps = HostCapabilities::default();
        bus_caps.stream_http_port = alloc_unused_port();
        bus_caps.stream_https_port = alloc_unused_port();
        bus_caps.rtsp_port = alloc_unused_port();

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
        .with_host_capabilities(bus_caps)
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
        //    (explicitly opting into bus-only fallback since only `:48191` bus is running; SPKI comes from TrustStore!)
        let req = make_mobile_session_request_json(
            "host-win-pinned",
            false,
            None,
            MobileSessionRequestExtras {
                host_addr: Some(&bus_addr),
                allow_business_bus_only_fallback: Some(true),
                ..Default::default()
            },
        );
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert_eq!(desc.host_spki_sha256, host_id.spki_sha256);
        assert_eq!(desc.phase, "bus_only");
        assert!(desc.bus_connected);
        assert!(!desc.media_connected);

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
        let req_clip_fallback = make_mobile_session_request_json(
            "host-clip",
            false,
            Some(SessionPermission {
                view: true,
                input: true,
                tools: tools_clip,
            }),
            MobileSessionRequestExtras {
                allow_business_bus_only_fallback: Some(true),
                ..Default::default()
            },
        );
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, req_clip_fallback.as_ptr(), &mut desc_ptr),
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

        // 3. Grant clipboard_write on host, reconnect as tools-only, and prove REAL bus delivery!
        host_bus.trust_controller(
            &ctrl_dev_id,
            &ctrl_spki,
            LinkPulsePermission::full_control(),
            tools_clip,
        );
        let req_clip_tools = make_session_request_json(
            "host-clip",
            false,
            Some(SessionPermission::tools_only(tools_clip)),
            None,
            None,
            None,
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_clip_tools.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc_ok: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert_eq!(desc_ok.phase, "connected");
        assert!(desc_ok.bus_connected);
        assert!(!desc_ok.media_connected);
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
        let req_no_ft = make_mobile_session_request_json(
            "host-ft",
            false,
            None,
            MobileSessionRequestExtras {
                allow_business_bus_only_fallback: Some(true),
                ..Default::default()
            },
        );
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

        // Grant file_upload + file_download on host, reconnect as tools-only, and execute REAL bus upload!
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
            Some(SessionPermission::tools_only(tools_ft)),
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
        let req_no_term = make_mobile_session_request_json(
            "host-term",
            false,
            None,
            MobileSessionRequestExtras {
                allow_business_bus_only_fallback: Some(true),
                ..Default::default()
            },
        );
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

        // 3. Grant terminal permission and reconnect as tools-only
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
            Some(SessionPermission::tools_only(tools_term)),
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

        let req = make_mobile_session_request_json(
            "host-mt",
            false,
            None,
            MobileSessionRequestExtras {
                allow_business_bus_only_fallback: Some(true),
                ..Default::default()
            },
        );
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
                        LpFfiStatus::ErrUnauthorized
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

/// N04: Verifies `grant_token` REQUIRES a matching non-nil `session_id` (or `grant_session_id`)
/// — failing closed with `ErrInvalidArg` when omitted/nil/conflicting — and succeeds end-to-end
/// against a real `DefaultSessionAuthority` holding a registered `SessionGrant` (carrying the
/// exact bound `session_id` in `ControlMessage::AuthorizeSession`, descriptor, and events).
#[test]
fn n04_grant_token_requires_matching_session_id_and_authorizes_registered_grant() {
    let client_dir = TempDirGuard::new("n04-grant");
    let host_bus = TestHostBus::start("host-grant-n04");
    host_bus.seed_client_trust(&client_dir.path);
    // Require verified SessionGrant for all tool sessions on the host authority!
    host_bus.authority.set_require_grant_for_tools(true);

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

        // Trust controller with all tools so the SessionGrant scope strictly narrows permissions.
        host_bus.trust_controller(
            &ctrl_dev_id,
            &ctrl_spki,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );

        let mut grant_tools = ToolPermission::none();
        grant_tools.clipboard_write = true;
        let grant_session_id = Uuid::new_v4();
        let grant_token = "grant-token-n04-exact-match";
        let grant: SessionGrant = serde_json::from_value(json!({
            "session_id": grant_session_id.to_string(),
            "target_device_id": "host-grant-n04",
            "token": grant_token,
            "expires_at": "2099-12-31T23:59:59Z",
            "candidates": [],
            "controller_spki_sha256": ctrl_spki,
            "allowed_permissions": SessionPermission::tools_only(grant_tools),
            "revoked": false
        }))
        .expect("construct SessionGrant");
        host_bus.authority.register_grant(grant);

        let mut desc_ptr: *mut c_char = ptr::null_mut();

        // (a) `grant_token` WITHOUT `session_id` / `grant_session_id` -> fail closed with ErrInvalidArg!
        let req_missing_sid = make_mobile_session_request_json(
            "host-grant-n04",
            false,
            Some(SessionPermission::tools_only(ToolPermission::all_enabled())),
            MobileSessionRequestExtras {
                grant_token: Some(grant_token),
                ..Default::default()
            },
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_missing_sid.as_ptr(), &mut desc_ptr),
            LpFfiStatus::ErrInvalidArg
        );
        assert!(desc_ptr.is_null());

        // (b) `grant_token` with nil `session_id` -> fail closed with ErrInvalidArg!
        let req_nil_sid = make_mobile_session_request_json(
            "host-grant-n04",
            false,
            Some(SessionPermission::tools_only(ToolPermission::all_enabled())),
            MobileSessionRequestExtras {
                session_id: Some(Uuid::nil()),
                grant_token: Some(grant_token),
                ..Default::default()
            },
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_nil_sid.as_ptr(), &mut desc_ptr),
            LpFfiStatus::ErrInvalidArg
        );
        assert!(desc_ptr.is_null());

        // (c) `grant_token` with conflicting `session_id` != `grant_session_id` -> ErrInvalidArg!
        let req_conflict_sid = make_mobile_session_request_json(
            "host-grant-n04",
            false,
            Some(SessionPermission::tools_only(ToolPermission::all_enabled())),
            MobileSessionRequestExtras {
                session_id: Some(grant_session_id),
                grant_session_id: Some(Uuid::new_v4()),
                grant_token: Some(grant_token),
                ..Default::default()
            },
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_conflict_sid.as_ptr(), &mut desc_ptr),
            LpFfiStatus::ErrInvalidArg
        );
        assert!(desc_ptr.is_null());

        // (d) `grant_token` with wrong (unrelated) non-nil `session_id` -> host rejects with ErrUnauthorized!
        let req_wrong_sid = make_mobile_session_request_json(
            "host-grant-n04",
            false,
            Some(SessionPermission::tools_only(ToolPermission::all_enabled())),
            MobileSessionRequestExtras {
                session_id: Some(Uuid::new_v4()),
                grant_token: Some(grant_token),
                ..Default::default()
            },
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_wrong_sid.as_ptr(), &mut desc_ptr),
            LpFfiStatus::ErrUnauthorized
        );
        assert!(desc_ptr.is_null());

        // (e) `grant_token` + matching `session_id` -> SUCCEEDS against real DefaultSessionAuthority!
        collector.clear();
        let attempt_1 = Uuid::new_v4();
        let req_valid = make_mobile_session_request_json(
            "host-grant-n04",
            false,
            Some(SessionPermission::tools_only(ToolPermission::all_enabled())),
            MobileSessionRequestExtras {
                attempt_id: Some(attempt_1),
                session_id: Some(grant_session_id),
                grant_token: Some(grant_token),
                ..Default::default()
            },
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_valid.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert_eq!(desc.session_id, grant_session_id);
        assert_eq!(desc.attempt_id, attempt_1);
        assert_eq!(desc.phase, "connected");
        assert!(desc.bus_connected);
        assert!(!desc.media_connected);
        // Grant narrowed permissions strictly to clipboard_write (terminal denied!).
        assert!(desc.effective_permissions.tools.clipboard_write);
        assert!(!desc.effective_permissions.tools.terminal);
        assert!(!desc.effective_permissions.tools.file_upload);

        // Events MUST carry the exact bound grant `session_id`.
        let evs = collector.snapshot();
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0]["session_id"], grant_session_id.to_string());
        assert_eq!(evs[1]["session_id"], grant_session_id.to_string());
        assert_eq!(evs[1]["phase"], "connected");

        // Real bus clipboard sync succeeds over the grant-authorized session!
        let target_cstr = CString::new("host-grant-n04").unwrap();
        let clip_text = CString::new("N04 grant-authorized clipboard sync").unwrap();
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target_cstr.as_ptr(), clip_text.as_ptr()),
            LpFfiStatus::Ok
        );
        assert_eq!(
            host_bus.clipboard_backend.current_text().as_deref(),
            Some("N04 grant-authorized clipboard sync")
        );

        // (f) Also verify `grant_session_id` JSON alias works end-to-end with a second grant.
        let grant2_id = Uuid::new_v4();
        let grant2_token = "grant-token-n04-alias";
        let grant2: SessionGrant = serde_json::from_value(json!({
            "session_id": grant2_id.to_string(),
            "target_device_id": "host-grant-n04",
            "token": grant2_token,
            "expires_at": "2099-12-31T23:59:59Z",
            "candidates": [],
            "controller_spki_sha256": ctrl_spki,
            "allowed_permissions": SessionPermission::tools_only(grant_tools),
            "revoked": false
        }))
        .expect("construct second SessionGrant");
        host_bus.authority.register_grant(grant2);

        let req_alias = make_mobile_session_request_json(
            "host-grant-n04",
            false,
            Some(SessionPermission::tools_only(grant_tools)),
            MobileSessionRequestExtras {
                grant_session_id: Some(grant2_id),
                grant_token: Some(grant2_token),
                ..Default::default()
            },
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_alias.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let desc2: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert_eq!(desc2.session_id, grant2_id);

        lp_ffi_client_destroy(handle);
    }
}

/// C17: Proves 100% honest mobile media negotiation & connectivity state:
/// 1. Tools-only session connects cleanly over `:48191` (`bus_connected: true, media_connected: false`)
///    and executes real terminal, clipboard, and file transfer over the bus while denying media input.
/// 2. Media-requested session WITHOUT a negotiated media endpoint fails closed (NEVER falsely reports
///    `phase: "connected"` with unattached media input).
/// 3. Explicit `allow_business_bus_only_fallback: true` degrades honestly to `phase: "bus_only"`
///    with `view = false, input = false, media_connected = false, bus_connected = true`.
#[test]
fn c17_honest_media_negotiation_tools_only_fail_closed_and_bus_only_fallback() {
    let client_dir = TempDirGuard::new("c17-honest");
    let host_bus = TestHostBus::start("host-c17");
    host_bus.seed_client_trust(&client_dir.path);

    let upload_file = client_dir.path.join("c17_tools_only.txt");
    let upload_bytes = b"C17 tools-only real bus transfer payload";
    fs::write(&upload_file, upload_bytes).expect("write upload payload");

    let collector = Box::new(EventCollector::new());
    let collector_ptr = (&*collector as *const EventCollector) as *mut c_void;

    #[cfg(windows)]
    let shell_name = "cmd.exe";
    #[cfg(not(windows))]
    let shell_name = "sh";

    unsafe {
        let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());
        let (ctrl_dev_id, ctrl_spki) = read_controller_identity(handle);
        assert_eq!(
            lp_ffi_set_callbacks(handle, collector_ptr, Some(collect_event_cb), None, None),
            LpFfiStatus::Ok
        );

        let mut all_mobile_tools = ToolPermission::none();
        all_mobile_tools.clipboard_write = true;
        all_mobile_tools.file_upload = true;
        all_mobile_tools.file_download = true;
        all_mobile_tools.terminal = true;
        host_bus.trust_controller(
            &ctrl_dev_id,
            &ctrl_spki,
            LinkPulsePermission::full_control(),
            all_mobile_tools,
        );

        let mut desc_ptr: *mut c_char = ptr::null_mut();

        // 1. Tools-only session connects cleanly over `:48191` (`bus_connected: true, media_connected: false`)
        //    and runs real terminal, clipboard, and file transfer!
        collector.clear();
        let req_tools_only = make_session_request_json(
            "host-c17",
            false,
            Some(SessionPermission::tools_only(all_mobile_tools)),
            None,
            None,
            None,
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_tools_only.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let tools_desc: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert_eq!(tools_desc.phase, "connected");
        assert_eq!(tools_desc.state, "connected");
        assert!(tools_desc.bus_connected);
        assert!(!tools_desc.media_connected);
        assert!(tools_desc.view_only);
        assert!(!tools_desc.effective_permissions.view);
        assert!(!tools_desc.effective_permissions.input);
        assert!(tools_desc.effective_permissions.tools.terminal);
        assert!(tools_desc.effective_permissions.tools.clipboard_write);
        assert!(tools_desc.effective_permissions.tools.file_upload);

        let tools_evs = collector.snapshot();
        assert!(tools_evs.iter().any(|e| {
            e["type"] == "session_status"
                && e["phase"] == "connected"
                && e["bus_connected"] == true
                && e["media_connected"] == false
        }));

        // Media input is honestly rejected on a tools-only session.
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_DOWN, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(
            lp_ffi_send_mouse_abs(handle, 100, 100, 1920, 1080),
            LpFfiStatus::ErrUnauthorized
        );
        assert_eq!(
            lp_ffi_send_key(handle, 0x41, true, 0),
            LpFfiStatus::ErrUnauthorized
        );

        // Real clipboard roundtrip over `:48191`
        let target_cstr = CString::new("host-c17").unwrap();
        let clip_cstr = CString::new("C17 tools-only clipboard").unwrap();
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target_cstr.as_ptr(), clip_cstr.as_ptr()),
            LpFfiStatus::Ok
        );
        assert_eq!(
            host_bus.clipboard_backend.current_text().as_deref(),
            Some("C17 tools-only clipboard")
        );

        // Real file transfer upload over `:48191`
        let xfer_req = TransferRequest {
            transfer_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            local_path: upload_file.to_string_lossy().into_owned(),
            remote_dir: "C17".to_string(),
            conflict_policy: ConflictPolicy::Overwrite,
        };
        let xfer_cstr = CString::new(serde_json::to_string(&xfer_req).unwrap()).unwrap();
        let mut xfer_out: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_file_transfer_enqueue_json(handle, xfer_cstr.as_ptr(), &mut xfer_out),
            LpFfiStatus::Ok
        );
        let xfer_item: TransferItem = serde_json::from_str(&take_owned_json(xfer_out)).unwrap();
        assert_eq!(xfer_item.state, TransferState::Completed);
        assert_eq!(
            fs::read(host_bus.transfer_root.join("C17").join("c17_tools_only.txt")).unwrap(),
            upload_bytes
        );

        // Real host PTY execution over `:48191`
        let open_term = CString::new(
            json!({
                "target_device_id": "host-c17",
                "cols": 100,
                "rows": 30,
                "shell": shell_name
            })
            .to_string(),
        )
        .unwrap();
        let mut term_out: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_terminal_open_json(handle, open_term.as_ptr(), &mut term_out),
            LpFfiStatus::Ok
        );
        let term_val: Value = serde_json::from_str(&take_owned_json(term_out)).unwrap();
        let term_id_cstr = CString::new(term_val["terminal_id"].as_str().unwrap()).unwrap();
        let cmd_b64 = CString::new(encode_b64(b"echo C17_TOOLS_ONLY_PTY_OK\r\n")).unwrap();
        assert_eq!(
            lp_ffi_terminal_write_b64(handle, term_id_cstr.as_ptr(), cmd_b64.as_ptr()),
            LpFfiStatus::Ok
        );
        assert!(
            wait_until(Duration::from_secs(5), || {
                collector.snapshot().iter().any(|ev| {
                    ev["type"] == "terminal_output"
                        && ev["data_b64"]
                            .as_str()
                            .is_some_and(|b64| decode_b64_utf8(b64).contains("C17_TOOLS_ONLY_PTY_OK"))
                })
            }),
            "expected real PTY output on tools-only session"
        );
        assert_eq!(
            lp_ffi_terminal_close(handle, term_id_cstr.as_ptr()),
            LpFfiStatus::Ok
        );
        assert_eq!(lp_ffi_stop_session(handle), LpFfiStatus::Ok);

        // 2. Media-requested session WITHOUT a reachable Apollo media endpoint MUST fail closed!
        collector.clear();
        let req_media_fail = make_mobile_session_request_json(
            "host-c17",
            false,
            Some(SessionPermission {
                view: true,
                input: true,
                tools: all_mobile_tools,
            }),
            MobileSessionRequestExtras {
                allow_business_bus_only_fallback: Some(false),
                ..Default::default()
            },
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_media_fail.as_ptr(), &mut desc_ptr),
            LpFfiStatus::ErrNotConnected
        );
        assert!(desc_ptr.is_null());
        let media_fail_evs = collector.snapshot();
        assert_eq!(media_fail_evs[0]["phase"], "connecting");
        assert!(media_fail_evs.iter().any(|e| {
            e["type"] == "session_status"
                && e["phase"] == "error"
                && e["reason"] == "media_negotiation_failed"
                && e["bus_connected"] == false
                && e["media_connected"] == false
        }));
        assert!(!media_fail_evs
            .iter()
            .any(|e| e["phase"] == "connected" || e["media_connected"] == true));
        // Session MUST NOT be installed as connected after failing closed!
        let auth_after_fail: Value =
            serde_json::from_str(&take_owned_json(lp_ffi_get_auth_state_json(handle))).unwrap();
        assert_eq!(auth_after_fail["connection_state"], "disconnected");
        assert_eq!(auth_after_fail["media_connected"], false);
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_DOWN, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrNotConnected
        );

        // 3. Explicit `allow_business_bus_only_fallback: true` degrades honestly to `phase: "bus_only"`
        //    with `view = false`, `input = false`, `media_connected = false`, `bus_connected = true`!
        collector.clear();
        let req_fallback = make_mobile_session_request_json(
            "host-c17",
            false,
            Some(SessionPermission {
                view: true,
                input: true,
                tools: all_mobile_tools,
            }),
            MobileSessionRequestExtras {
                allow_business_bus_only_fallback: Some(true),
                ..Default::default()
            },
        );
        assert_eq!(
            lp_ffi_start_session_json(handle, req_fallback.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let bus_only_desc: MobileSessionDescriptor =
            serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
        assert_eq!(bus_only_desc.phase, "bus_only");
        assert_eq!(bus_only_desc.state, "bus_only");
        assert!(bus_only_desc.bus_connected);
        assert!(!bus_only_desc.media_connected);
        assert!(bus_only_desc.view_only);
        assert!(!bus_only_desc.effective_permissions.view);
        assert!(!bus_only_desc.effective_permissions.input);
        assert!(bus_only_desc.effective_permissions.tools.clipboard_write);

        let fallback_evs = collector.snapshot();
        assert_eq!(fallback_evs[0]["phase"], "connecting");
        assert!(fallback_evs.iter().any(|e| {
            e["type"] == "session_status"
                && e["phase"] == "bus_only"
                && e["bus_connected"] == true
                && e["media_connected"] == false
                && e["reason"] == "media_negotiation_failed"
        }));
        assert!(!fallback_evs
            .iter()
            .any(|e| e["phase"] == "connected" || e["media_connected"] == true));

        let auth_bus_only: Value =
            serde_json::from_str(&take_owned_json(lp_ffi_get_auth_state_json(handle))).unwrap();
        assert_eq!(auth_bus_only["bus_connected"], true);
        assert_eq!(auth_bus_only["media_connected"], false);
        assert_eq!(auth_bus_only["session_phase"], "bus_only");

        // Bus-only degraded session denies media input honestly while tools still work over `:48191`.
        assert_eq!(
            lp_ffi_send_touch(handle, 0, LpTouchAction::LP_TOUCH_DOWN, 0.5, 0.5, 0.5),
            LpFfiStatus::ErrUnauthorized
        );
        let clip_bus_only = CString::new("C17 bus_only fallback clipboard").unwrap();
        assert_eq!(
            lp_ffi_clipboard_sync_text(handle, target_cstr.as_ptr(), clip_bus_only.as_ptr()),
            LpFfiStatus::Ok
        );
        assert_eq!(
            host_bus.clipboard_backend.current_text().as_deref(),
            Some("C17 bus_only fallback clipboard")
        );

        lp_ffi_client_destroy(handle);
    }
}

// ============================================================================
// C17 Real Pinned mTLS HTTPS Mock Apollo Server + Local RTSP Handshake Harness
// (Links directly against the OpenSSL libssl statically bundled via linkpulse-stream)
// ============================================================================

const SSL_FILETYPE_PEM: c_int = 1;
const SSL_VERIFY_PEER: c_int = 0x01;
const SSL_VERIFY_FAIL_IF_NO_PEER_CERT: c_int = 0x02;

extern "C" {
    fn TLS_server_method() -> *const c_void;
    fn SSL_CTX_new(meth: *const c_void) -> *mut c_void;
    fn SSL_CTX_free(ctx: *mut c_void);
    fn SSL_CTX_use_certificate_file(ctx: *mut c_void, file: *const c_char, typ: c_int) -> c_int;
    fn SSL_CTX_use_PrivateKey_file(ctx: *mut c_void, file: *const c_char, typ: c_int) -> c_int;
    fn SSL_CTX_set_verify(
        ctx: *mut c_void,
        mode: c_int,
        cb: Option<unsafe extern "C" fn(c_int, *mut c_void) -> c_int>,
    );
    fn SSL_new(ctx: *mut c_void) -> *mut c_void;
    fn SSL_free(ssl: *mut c_void);
    fn SSL_set_fd(ssl: *mut c_void, fd: c_int) -> c_int;
    fn SSL_accept(ssl: *mut c_void) -> c_int;
    fn SSL_read(ssl: *mut c_void, buf: *mut c_void, num: c_int) -> c_int;
    fn SSL_write(ssl: *mut c_void, buf: *const c_void, num: c_int) -> c_int;
    fn SSL_shutdown(ssl: *mut c_void) -> c_int;
}

unsafe extern "C" fn accept_any_client_mtls_cert(_preverify: c_int, _store: *mut c_void) -> c_int {
    1
}

struct SendSslCtx(*mut c_void);
unsafe impl Send for SendSslCtx {}

struct MockApolloConfig {
    pair_status: bool,
    rtsp_port: u16,
}

struct MockApolloHttpsServer {
    port: u16,
    requests: Arc<Mutex<Vec<String>>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
    _pem_dir: TempDirGuard,
}

impl MockApolloHttpsServer {
    fn start(cert_pem: &str, key_pem: &str, config: MockApolloConfig) -> Self {
        let pem_dir = TempDirGuard::new("mock-apollo-tls");
        let cert_path = pem_dir.path.join("server_cert.pem");
        let key_path = pem_dir.path.join("server_key.pem");
        fs::write(&cert_path, cert_pem).expect("write mock apollo cert");
        fs::write(&key_path, key_pem).expect("write mock apollo key");

        let cert_c = CString::new(cert_path.to_string_lossy().as_ref()).unwrap();
        let key_c = CString::new(key_path.to_string_lossy().as_ref()).unwrap();

        let ctx_ptr = unsafe {
            let ctx = SSL_CTX_new(TLS_server_method());
            assert!(!ctx.is_null(), "SSL_CTX_new failed");
            assert_eq!(
                SSL_CTX_use_certificate_file(ctx, cert_c.as_ptr(), SSL_FILETYPE_PEM),
                1,
                "SSL_CTX_use_certificate_file failed"
            );
            assert_eq!(
                SSL_CTX_use_PrivateKey_file(ctx, key_c.as_ptr(), SSL_FILETYPE_PEM),
                1,
                "SSL_CTX_use_PrivateKey_file failed"
            );
            // Enforce real mTLS client certificate presentation from MobileClient's ClientIdentity.
            SSL_CTX_set_verify(
                ctx,
                SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
                Some(accept_any_client_mtls_cert),
            );
            ctx
        };

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock Apollo HTTPS");
        listener
            .set_nonblocking(true)
            .expect("set mock Apollo listener nonblocking");
        let port = listener.local_addr().unwrap().port();

        let requests = Arc::new(Mutex::new(Vec::<String>::new()));
        let reqs_bg = Arc::clone(&requests);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);
        let send_ctx = SendSslCtx(ctx_ptr);

        let handle = thread::spawn(move || {
            let ctx = send_ctx;
            while !shutdown_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

                        #[cfg(windows)]
                        let raw_fd = {
                            use std::os::windows::io::AsRawSocket;
                            stream.as_raw_socket() as c_int
                        };
                        #[cfg(unix)]
                        let raw_fd = {
                            use std::os::unix::io::AsRawFd;
                            stream.as_raw_fd()
                        };

                        unsafe {
                            let ssl = SSL_new(ctx.0);
                            if ssl.is_null() {
                                continue;
                            }
                            if SSL_set_fd(ssl, raw_fd) == 1 && SSL_accept(ssl) == 1 {
                                let mut raw_req = Vec::new();
                                let mut chunk = [0u8; 4096];
                                loop {
                                    let n = SSL_read(
                                        ssl,
                                        chunk.as_mut_ptr() as *mut c_void,
                                        chunk.len() as c_int,
                                    );
                                    if n <= 0 {
                                        break;
                                    }
                                    raw_req.extend_from_slice(&chunk[..n as usize]);
                                    if raw_req.windows(4).any(|w| w == b"\r\n\r\n")
                                        || raw_req.len() > 16384
                                    {
                                        break;
                                    }
                                }

                                let req_text = String::from_utf8_lossy(&raw_req);
                                let target = req_text
                                    .lines()
                                    .next()
                                    .and_then(|l| l.split_whitespace().nth(1))
                                    .unwrap_or("/")
                                    .to_string();
                                reqs_bg.lock().unwrap().push(target.clone());

                                let body = if target.starts_with("/serverinfo") {
                                    let paired = if config.pair_status { "1" } else { "0" };
                                    format!(
                                        concat!(
                                            r#"<?xml version="1.0" encoding="utf-8"?>"#,
                                            r#"<root status_code="200">"#,
                                            r#"<hostname>MockApolloHost</hostname>"#,
                                            r#"<appversion>7.1.431.-1</appversion>"#,
                                            r#"<GfeVersion>3.23.0.74</GfeVersion>"#,
                                            r#"<uniqueid>0123456789ABCDEF</uniqueid>"#,
                                            r#"<HttpsPort>{port}</HttpsPort>"#,
                                            r#"<PairStatus>{paired}</PairStatus>"#,
                                            r#"<currentgame>0</currentgame>"#,
                                            r#"<state>SUNSHINE_SERVER_FREE</state>"#,
                                            r#"<ServerCodecModeSupport>257</ServerCodecModeSupport>"#,
                                            r#"<VirtualDisplayCapable>1</VirtualDisplayCapable>"#,
                                            r#"</root>"#
                                        ),
                                        port = port,
                                        paired = paired
                                    )
                                } else if target.starts_with("/applist") {
                                    concat!(
                                        r#"<?xml version="1.0" encoding="utf-8"?>"#,
                                        r#"<root status_code="200">"#,
                                        r#"<App><ID>101</ID><AppTitle>Desktop</AppTitle><IsHdrSupported>1</IsHdrSupported></App>"#,
                                        r#"</root>"#
                                    )
                                    .to_string()
                                } else if target.starts_with("/launch") {
                                    format!(
                                        concat!(
                                            r#"<?xml version="1.0" encoding="utf-8"?>"#,
                                            r#"<root status_code="200">"#,
                                            r#"<gamesession>1</gamesession>"#,
                                            r#"<sessionUrl0>rtsp://127.0.0.1:{rtsp}</sessionUrl0>"#,
                                            r#"</root>"#
                                        ),
                                        rtsp = config.rtsp_port
                                    )
                                } else if target.starts_with("/resume") {
                                    format!(
                                        concat!(
                                            r#"<?xml version="1.0" encoding="utf-8"?>"#,
                                            r#"<root status_code="200">"#,
                                            r#"<resume>1</resume>"#,
                                            r#"<sessionUrl0>rtsp://127.0.0.1:{rtsp}</sessionUrl0>"#,
                                            r#"</root>"#
                                        ),
                                        rtsp = config.rtsp_port
                                    )
                                } else if target.starts_with("/cancel") {
                                    concat!(
                                        r#"<?xml version="1.0" encoding="utf-8"?>"#,
                                        r#"<root status_code="200"><cancel>1</cancel></root>"#
                                    )
                                    .to_string()
                                } else {
                                    concat!(
                                        r#"<?xml version="1.0" encoding="utf-8"?>"#,
                                        r#"<root status_code="404" status_message="not found"/>"#
                                    )
                                    .to_string()
                                };

                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = SSL_write(
                                    ssl,
                                    resp.as_ptr() as *const c_void,
                                    resp.len() as c_int,
                                );
                                let _ = SSL_shutdown(ssl);
                            }
                            SSL_free(ssl);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            unsafe {
                SSL_CTX_free(ctx.0);
            }
        });

        Self {
            port,
            requests,
            shutdown,
            handle: Some(handle),
            _pem_dir: pem_dir,
        }
    }

    fn recorded_requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }

    fn clear_requests(&self) {
        self.requests.lock().unwrap().clear();
    }
}

impl Drop for MockApolloHttpsServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Fast deterministic local RTSP responder that accepts `MoonlightSession::start`'s real TCP
/// RTSP connection, captures the authentic `OPTIONS` handshake payload, and immediately replies
/// with `503 Service Unavailable` so tests complete in < 1s without hanging on a remote host.
struct MockRtspProbeListener {
    port: u16,
    received_payloads: Arc<Mutex<Vec<String>>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockRtspProbeListener {
    fn start() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind mock RTSP");
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let received_payloads = Arc::new(Mutex::new(Vec::<String>::new()));
        let recv_bg = Arc::clone(&received_payloads);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_bg = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            while !shutdown_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 2048];
                        if let Ok(n) = stream.read(&mut buf) {
                            if n > 0 {
                                recv_bg
                                    .lock()
                                    .unwrap()
                                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                            }
                        }
                        let _ = stream.write_all(
                            b"RTSP/1.0 503 Service Unavailable\r\nCSeq: 1\r\n\r\n",
                        );
                        let _ = stream.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            port,
            received_payloads,
            shutdown,
            handle: Some(handle),
        }
    }

    fn payloads(&self) -> Vec<String> {
        self.received_payloads.lock().unwrap().clone()
    }
}

impl Drop for MockRtspProbeListener {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// Process-global guard serializing integration tests that invoke `moonlight-common-c`'s
/// singleton `LiStartConnection` C runtime in parallel test threads.
static MOONLIGHT_C_SINGLETON_TEST_LOCK: Mutex<()> = Mutex::new(());

/// C17 Real Apollo + Moonlight E2E integration test:
/// Spins up BOTH a real TLS 1.3 `:48191` `BusServer` AND a real local mTLS HTTPS Mock Apollo
/// server + local RTSP probe listener, verifying:
/// 1. Wrong SPKI on Apollo HTTPS is rejected with `ErrUnauthorized` (even with bus-only fallback!).
/// 2. Unpaired host (`PairStatus=0`) is rejected with `ErrUnauthorized` before `/applist` or `/launch`.
/// 3. Paired host runs real `/serverinfo` -> `/applist` -> `/launch` over pinned mTLS HTTPS AND
///    invokes real `MoonlightSession::start` which dials the returned RTSP URL (`OPTIONS rtsp://...`),
///    cleanly runs `/cancel` and reports authentic `media_negotiation_failed` (`ErrNotConnected`)
///    when RTSP handshake fails (and degrades honestly to `phase: "bus_only"` when opted in).
#[test]
fn c17_real_pinned_apollo_https_negotiation_and_moonlight_rtsp_handshake() {
    let _moonlight_guard = MOONLIGHT_C_SINGLETON_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let client_dir = TempDirGuard::new("c17-real-apollo");

    // 1. Generate real host identity & an impostor MITM identity.
    let host_id =
        generate_self_signed_identity("host-real-apollo", &["localhost", "127.0.0.1"]).unwrap();
    let mitm_id =
        generate_self_signed_identity("host-mitm-apollo", &["localhost", "127.0.0.1"]).unwrap();
    let rtsp_probe = MockRtspProbeListener::start();
    let unused_http_port = alloc_unused_port();

    // --- Sub-case A: Apollo HTTPS serves WRONG SPKI certificate (MITM) ---
    {
        let mitm_apollo = MockApolloHttpsServer::start(
            mitm_id.cert_pem.as_deref().unwrap(),
            mitm_id.key_pem.as_deref().unwrap(),
            MockApolloConfig {
                pair_status: true,
                rtsp_port: rtsp_probe.port,
            },
        );
        let host_bus = TestHostBus::start_with_identity_and_stream_ports(
            "host-real-apollo",
            host_id.clone(),
            unused_http_port,
            mitm_apollo.port,
            rtsp_probe.port,
        );
        host_bus.seed_client_trust(&client_dir.path);

        let collector = Box::new(EventCollector::new());
        let collector_ptr = (&*collector as *const EventCollector) as *mut c_void;

        unsafe {
            let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
            assert!(!handle.is_null());
            let (ctrl_dev_id, ctrl_spki) = read_controller_identity(handle);
            host_bus.trust_controller(
                &ctrl_dev_id,
                &ctrl_spki,
                LinkPulsePermission::full_control(),
                ToolPermission::all_enabled(),
            );
            assert_eq!(
                lp_ffi_set_callbacks(handle, collector_ptr, Some(collect_event_cb), None, None),
                LpFfiStatus::Ok
            );

            // Even with `allow_business_bus_only_fallback: true`, SPKI pin mismatch on Apollo HTTPS
            // MUST fail closed with `ErrUnauthorized` (never silently degrade on MITM!).
            let req = make_mobile_session_request_json(
                "host-real-apollo",
                false,
                None,
                MobileSessionRequestExtras {
                    allow_business_bus_only_fallback: Some(true),
                    ..Default::default()
                },
            );
            let mut desc_ptr: *mut c_char = ptr::null_mut();
            assert_eq!(
                lp_ffi_start_session_json(handle, req.as_ptr(), &mut desc_ptr),
                LpFfiStatus::ErrUnauthorized
            );
            assert!(desc_ptr.is_null());
            assert!(
                mitm_apollo.recorded_requests().is_empty(),
                "MITM Apollo server must never receive an HTTP request after TLS SPKI pin rejection"
            );
            assert!(collector.snapshot().iter().any(|e| {
                e["type"] == "session_status"
                    && e["phase"] == "error"
                    && e["reason"] == "media_negotiation_failed"
            }));

            lp_ffi_client_destroy(handle);
        }
    }

    // --- Sub-case B: Valid SPKI, but Apollo reports PairStatus=0 (unpaired) ---
    {
        let unpaired_apollo = MockApolloHttpsServer::start(
            host_id.cert_pem.as_deref().unwrap(),
            host_id.key_pem.as_deref().unwrap(),
            MockApolloConfig {
                pair_status: false,
                rtsp_port: rtsp_probe.port,
            },
        );
        let host_bus = TestHostBus::start_with_identity_and_stream_ports(
            "host-real-apollo",
            host_id.clone(),
            unused_http_port,
            unpaired_apollo.port,
            rtsp_probe.port,
        );
        host_bus.seed_client_trust(&client_dir.path);

        unsafe {
            let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
            assert!(!handle.is_null());
            let (ctrl_dev_id, ctrl_spki) = read_controller_identity(handle);
            host_bus.trust_controller(
                &ctrl_dev_id,
                &ctrl_spki,
                LinkPulsePermission::full_control(),
                ToolPermission::all_enabled(),
            );

            let req = make_session_request_json(
                "host-real-apollo",
                false,
                None,
                None,
                None,
                None,
            );
            let mut desc_ptr: *mut c_char = ptr::null_mut();
            assert_eq!(
                lp_ffi_start_session_json(handle, req.as_ptr(), &mut desc_ptr),
                LpFfiStatus::ErrUnauthorized
            );
            assert!(desc_ptr.is_null());

            let reqs = unpaired_apollo.recorded_requests();
            assert!(
                reqs.iter().any(|r| r.starts_with("/serverinfo")),
                "expected real pinned HTTPS /serverinfo request, got {reqs:?}"
            );
            assert!(
                !reqs.iter().any(|r| r.starts_with("/applist") || r.starts_with("/launch")),
                "unpaired host (PairStatus=0) must abort before /applist or /launch, got {reqs:?}"
            );

            lp_ffi_client_destroy(handle);
        }
    }

    // --- Sub-case C: Valid SPKI + PairStatus=1 -> full /serverinfo -> /applist -> /launch ->
    //     real MoonlightSession::start RTSP OPTIONS handshake -> /cancel cleanup ---
    {
        let paired_apollo = MockApolloHttpsServer::start(
            host_id.cert_pem.as_deref().unwrap(),
            host_id.key_pem.as_deref().unwrap(),
            MockApolloConfig {
                pair_status: true,
                rtsp_port: rtsp_probe.port,
            },
        );
        let host_bus = TestHostBus::start_with_identity_and_stream_ports(
            "host-real-apollo",
            host_id.clone(),
            unused_http_port,
            paired_apollo.port,
            rtsp_probe.port,
        );
        host_bus.seed_client_trust(&client_dir.path);

        let collector = Box::new(EventCollector::new());
        let collector_ptr = (&*collector as *const EventCollector) as *mut c_void;

        unsafe {
            let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
            assert!(!handle.is_null());
            let (ctrl_dev_id, ctrl_spki) = read_controller_identity(handle);
            host_bus.trust_controller(
                &ctrl_dev_id,
                &ctrl_spki,
                LinkPulsePermission::full_control(),
                ToolPermission::all_enabled(),
            );
            assert_eq!(
                lp_ffi_set_callbacks(handle, collector_ptr, Some(collect_event_cb), None, None),
                LpFfiStatus::Ok
            );

            // Fail-closed mode (default): runs full Apollo negotiation + real Moonlight RTSP
            // handshake; when RTSP server replies 503, cancels Apollo session & fails closed fast!
            let started = Instant::now();
            let req = make_session_request_json(
                "host-real-apollo",
                false,
                None,
                None,
                None,
                None,
            );
            let mut desc_ptr: *mut c_char = ptr::null_mut();
            assert_eq!(
                lp_ffi_start_session_json(handle, req.as_ptr(), &mut desc_ptr),
                LpFfiStatus::ErrNotConnected
            );
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "real Apollo + RTSP handshake probe must finish fast, took {:?}",
                started.elapsed()
            );
            assert!(desc_ptr.is_null());

            let reqs = paired_apollo.recorded_requests();
            assert!(
                reqs.iter().any(|r| r.starts_with("/serverinfo")),
                "expected /serverinfo over pinned HTTPS, got {reqs:?}"
            );
            assert!(
                reqs.iter().any(|r| r.starts_with("/applist")),
                "expected /applist over pinned HTTPS, got {reqs:?}"
            );
            assert!(
                reqs.iter()
                    .any(|r| r.starts_with("/launch") && r.contains("appid=101") && r.contains("rikey=")),
                "expected /launch with Desktop appid=101 & AES rikey, got {reqs:?}"
            );
            assert!(
                reqs.iter().any(|r| r.starts_with("/cancel")),
                "expected best-effort /cancel cleanup after MoonlightSession::start failed, got {reqs:?}"
            );

            let rtsp_packets = rtsp_probe.payloads();
            assert!(
                rtsp_packets.iter().any(|p| p.starts_with("OPTIONS rtsp://")),
                "expected real moonlight-common-c RTSP OPTIONS handshake on port {}, got {rtsp_packets:?}",
                rtsp_probe.port
            );

            let evs = collector.snapshot();
            assert!(evs.iter().any(|e| {
                e["type"] == "session_status"
                    && e["phase"] == "error"
                    && e["reason"] == "media_negotiation_failed"
                    && e["message"]
                        .as_str()
                        .is_some_and(|m| m.contains("Moonlight") || m.contains("RTSP"))
            }));

            // Explicit `allow_business_bus_only_fallback: true` after real Apollo+RTSP failure
            // degrades honestly to `phase: "bus_only"` while keeping `:48191` tools live!
            paired_apollo.clear_requests();
            collector.clear();
            let req_fallback = make_mobile_session_request_json(
                "host-real-apollo",
                false,
                None,
                MobileSessionRequestExtras {
                    allow_business_bus_only_fallback: Some(true),
                    ..Default::default()
                },
            );
            assert_eq!(
                lp_ffi_start_session_json(handle, req_fallback.as_ptr(), &mut desc_ptr),
                LpFfiStatus::Ok
            );
            let desc: MobileSessionDescriptor =
                serde_json::from_str(&take_owned_json(desc_ptr)).unwrap();
            assert_eq!(desc.phase, "bus_only");
            assert!(desc.bus_connected);
            assert!(!desc.media_connected);
            assert!(desc.view_only);
            assert!(!desc.effective_permissions.view);
            assert!(!desc.effective_permissions.input);
            assert!(
                paired_apollo
                    .recorded_requests()
                    .iter()
                    .any(|r| r.starts_with("/launch")),
                "fallback must occur AFTER attempting real Apollo negotiation, not before"
            );

            lp_ffi_client_destroy(handle);
        }
    }
}

/// C17 split-cert regression: real desktop hosts run `:48191` business bus and `:48184` Apollo
/// HTTPS with DISTINCT TLS certificates. Mobile pins `:48191` to `host_spki_sha256` (Cert A),
/// receives `HostCapabilities.media_spki_sha256` (Cert B) over the authenticated TLS 1.3 bus,
/// pins Apollo `:48184` strictly to Cert B (succeeding `/serverinfo` -> `/applist` -> `/launch`),
/// and STILL fails closed on a MITM Cert C even with bus-only fallback enabled!
#[test]
fn c17_split_cert_bus_and_apollo_uses_authenticated_media_spki_and_rejects_mitm() {
    let _moonlight_guard = MOONLIGHT_C_SINGLETON_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let client_dir = TempDirGuard::new("c17-split-cert");

    let bus_id =
        generate_self_signed_identity("host-split", &["localhost", "127.0.0.1"]).unwrap();
    let apollo_id =
        generate_self_signed_identity("host-split-apollo", &["localhost", "127.0.0.1"]).unwrap();
    let mitm_id =
        generate_self_signed_identity("host-split-mitm", &["localhost", "127.0.0.1"]).unwrap();
    assert_ne!(bus_id.spki_sha256, apollo_id.spki_sha256);
    assert_ne!(apollo_id.spki_sha256, mitm_id.spki_sha256);

    let rtsp_probe = MockRtspProbeListener::start();
    let unused_http_port = alloc_unused_port();

    // 1. Authentic split-cert desktop host: Bus uses `bus_id` and advertises `apollo_id.spki_sha256`
    //    in authenticated `Hello.capabilities.media_spki_sha256`; Apollo HTTPS serves `apollo_id`.
    {
        let split_apollo = MockApolloHttpsServer::start(
            apollo_id.cert_pem.as_deref().unwrap(),
            apollo_id.key_pem.as_deref().unwrap(),
            MockApolloConfig {
                pair_status: true,
                rtsp_port: rtsp_probe.port,
            },
        );
        let host_bus = TestHostBus::start_with_identities_and_stream_ports(
            "host-split",
            bus_id.clone(),
            Some(apollo_id.spki_sha256.clone()),
            unused_http_port,
            split_apollo.port,
            rtsp_probe.port,
        );
        host_bus.seed_client_trust(&client_dir.path);

        let collector = Box::new(EventCollector::new());
        let collector_ptr = (&*collector as *const EventCollector) as *mut c_void;

        unsafe {
            let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
            assert!(!handle.is_null());
            let (ctrl_dev_id, ctrl_spki) = read_controller_identity(handle);
            host_bus.trust_controller(
                &ctrl_dev_id,
                &ctrl_spki,
                LinkPulsePermission::full_control(),
                ToolPermission::all_enabled(),
            );
            assert_eq!(
                lp_ffi_set_callbacks(handle, collector_ptr, Some(collect_event_cb), None, None),
                LpFfiStatus::Ok
            );

            let req = make_mobile_session_request_json(
                "host-split",
                false,
                None,
                MobileSessionRequestExtras {
                    allow_business_bus_only_fallback: Some(true),
                    ..Default::default()
                },
            );
            let mut desc_ptr: *mut c_char = ptr::null_mut();
            let st = lp_ffi_start_session_json(handle, req.as_ptr(), &mut desc_ptr);
            assert_eq!(
                st,
                LpFfiStatus::Ok,
                "split-cert start_session failed; events={:?}",
                collector.snapshot()
            );
            let _ = take_owned_json(desc_ptr);

            let reqs = split_apollo.recorded_requests();
            assert!(
                reqs.iter().any(|r| r.starts_with("/serverinfo")),
                "split-cert mobile client must reach /serverinfo using authenticated media_spki_sha256, got {reqs:?}"
            );
            assert!(
                reqs.iter().any(|r| r.starts_with("/applist")),
                "split-cert mobile client must reach /applist, got {reqs:?}"
            );
            assert!(
                reqs.iter().any(|r| r.starts_with("/launch")),
                "split-cert mobile client must reach /launch, got {reqs:?}"
            );
            lp_ffi_client_destroy(handle);
        }
    }

    // 2. MITM on Apollo `:48184` serving `mitm_id` while Bus advertises `apollo_id.spki_sha256`
    //    MUST STILL fail closed with `ErrUnauthorized` and ZERO HTTP requests sent to MITM!
    {
        let mitm_apollo = MockApolloHttpsServer::start(
            mitm_id.cert_pem.as_deref().unwrap(),
            mitm_id.key_pem.as_deref().unwrap(),
            MockApolloConfig {
                pair_status: true,
                rtsp_port: rtsp_probe.port,
            },
        );
        let host_bus = TestHostBus::start_with_identities_and_stream_ports(
            "host-split",
            bus_id.clone(),
            Some(apollo_id.spki_sha256.clone()),
            unused_http_port,
            mitm_apollo.port,
            rtsp_probe.port,
        );
        host_bus.seed_client_trust(&client_dir.path);

        unsafe {
            let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
            assert!(!handle.is_null());
            let (ctrl_dev_id, ctrl_spki) = read_controller_identity(handle);
            host_bus.trust_controller(
                &ctrl_dev_id,
                &ctrl_spki,
                LinkPulsePermission::full_control(),
                ToolPermission::all_enabled(),
            );

            let req = make_mobile_session_request_json(
                "host-split",
                false,
                None,
                MobileSessionRequestExtras {
                    allow_business_bus_only_fallback: Some(true),
                    ..Default::default()
                },
            );
            let mut desc_ptr: *mut c_char = ptr::null_mut();
            assert_eq!(
                lp_ffi_start_session_json(handle, req.as_ptr(), &mut desc_ptr),
                LpFfiStatus::ErrUnauthorized
            );
            assert!(desc_ptr.is_null());
            assert!(
                mitm_apollo.recorded_requests().is_empty(),
                "MITM Apollo server must receive ZERO requests when split-cert media_spki_sha256 fails"
            );
            lp_ffi_client_destroy(handle);
        }
    }
}

/// C17 integration contract:
/// 1. Tools-only & `bus_only` sessions (`media_connected == false`) omit `video_codec` and
///    `video_format` from the serialized `MobileSessionDescriptor` JSON (never falsely claiming HEVC).
/// 2. `MobileSessionDescriptor` cleanly serializes/deserializes real negotiated `video_codec` and
///    `video_format` for H.264 (`0x0001`), HEVC Main10 (`0x0200`), and AV1 (`0x1000`).
#[test]
fn c17_mobile_session_descriptor_negotiated_video_codec_and_format_contract() {
    let host_bus = TestHostBus::start("host-c17-codec");
    let client_dir = TempDirGuard::new("c17-codec-abi");
    host_bus.seed_client_trust(&client_dir.path);

    unsafe {
        let handle = lp_ffi_client_create(client_dir.path_cstr().as_ptr(), ptr::null());
        assert!(!handle.is_null());
        let (ctrl_dev_id, ctrl_spki) = read_controller_identity(handle);
        host_bus.trust_controller(
            &ctrl_dev_id,
            &ctrl_spki,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );

        // Tools-only session -> media_connected == false -> video_codec & video_format must be None/omitted.
        let tools_req = make_session_request_json(
            "host-c17-codec",
            false,
            Some(SessionPermission::tools_only(ToolPermission::all_enabled())),
            None,
            None,
            None,
        );
        let mut desc_ptr: *mut c_char = ptr::null_mut();
        assert_eq!(
            lp_ffi_start_session_json(handle, tools_req.as_ptr(), &mut desc_ptr),
            LpFfiStatus::Ok
        );
        let raw_json = take_owned_json(desc_ptr);
        let raw_val: Value = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(raw_val["media_connected"], false);
        assert!(
            raw_val.get("video_codec").is_none(),
            "tools-only descriptor must omit video_codec: {raw_json}"
        );
        assert!(
            raw_val.get("video_format").is_none(),
            "tools-only descriptor must omit video_format: {raw_json}"
        );
        let parsed: MobileSessionDescriptor = serde_json::from_str(&raw_json).unwrap();
        assert_eq!(parsed.video_codec, None);
        assert_eq!(parsed.video_format, None);

        // Verify descriptor round-trip across H.264 (0x0001), HEVC Main10 (0x0200), and AV1 (0x1000).
        for (codec, mask) in [("h264", 0x0001u32), ("hevc", 0x0200u32), ("av1", 0x1000u32)] {
            let media_desc = MobileSessionDescriptor {
                media_connected: true,
                video_codec: Some(codec.to_string()),
                video_format: Some(mask),
                ..parsed.clone()
            };
            let encoded = serde_json::to_string(&media_desc).unwrap();
            let val: Value = serde_json::from_str(&encoded).unwrap();
            assert_eq!(val["video_codec"], codec);
            assert_eq!(val["video_format"], mask);
            let roundtrip: MobileSessionDescriptor = serde_json::from_str(&encoded).unwrap();
            assert_eq!(roundtrip.video_codec.as_deref(), Some(codec));
            assert_eq!(roundtrip.video_format, Some(mask));
        }

        lp_ffi_client_destroy(handle);
    }
}
