//! Integration tests for `HOST_CONTRACT_VERSION = 1` Windows host service stack:
//! - DPAPI / SecretVault encryption & isolation
//! - Loopback Bearer mock engine:
//!   - 256-bit Bearer token enforcement
//!   - 2nd-device Apollo `view|list` permission trap upgrade + hot view-only toggling
//!   - `set_allow_remote(false)` hard constraint: disconnect active sessions -> `/api/apps/close` -> `/api/quit` -> engine stopped
//! - Complete 12-method JSON-RPC 2.0 stream transport (cross-platform)
//! - Real Windows Named Pipe (`\\.\pipe\LinkPulse.Test.*`) with production SDDL (`#[cfg(target_os = "windows")]`)

use std::sync::{Arc, Mutex};

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use linkpulse_core::{
    host_control::rpc_methods, HostControlContract, HostControlError, SecretVault,
};
use linkpulse_host_win::{
    call_rpc_stream, generate_core_token, parse_engine_ready_line, serve_rpc_stream,
    CoreLoopbackClient, EngineProcessConfig, EngineProcessManager, ParsedEngineReady,
    ServiceHostController, WindowsDpapiVault,
};
use linkpulse_proto::{
    apollo_perm_bits, EngineOtpTicket, HostDegradationCode, HostRuntimeStatus, HostSupportLevel,
    LinkPulsePermission, PairedEngineClient, PermissionKind, PermissionPreset, VideoCodec,
    DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT, DEFAULT_LINKPULSE_LAN_CTRL_PORT,
    DEFAULT_LINKPULSE_RTSP_PORT, HOST_CONTRACT_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct MockClientRecord {
    uuid: String,
    name: String,
    perm: u32,
    always_use_virtual_display: bool,
    connected: bool,
}

#[derive(Debug, Default)]
struct MockEngineInner {
    clients: Vec<MockClientRecord>,
    active_sessions: u32,
    events: Vec<String>,
    submitted_pins: Vec<(String, String)>,
    issued_otps: Vec<(String, String)>,
    quit_called: bool,
    ignore_permission_updates: bool,
    fail_disconnect: bool,
    fail_unpair: bool,
    lie_on_unpair: bool,
    list_clients_override: Option<Value>,
}

#[derive(Clone)]
struct MockCoreEngineState {
    expected_bearer: String,
    spki_sha256: String,
    inner: Arc<Mutex<MockEngineInner>>,
}

impl MockCoreEngineState {
    fn check_auth(&self, headers: &HeaderMap) -> bool {
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            == Some(self.expected_bearer.as_str())
    }
}

async fn mock_status(
    State(state): State<MockCoreEngineState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    let inner = state.inner.lock().unwrap();
    (
        StatusCode::OK,
        Json(json!({
            "vdisplay_ready": true,
            "encoders": {
                "h264": true,
                "hevc": true,
                "hevc_10bit": true,
                "av1": true,
                "yuv444": true
            },
            "gpu_adapter": "NVIDIA GeForce RTX 4090",
            "active_sessions": inner.active_sessions,
            "http_port": DEFAULT_LINKPULSE_HTTP_PORT,
            "https_port": DEFAULT_LINKPULSE_HTTPS_PORT,
            "rtsp_port": DEFAULT_LINKPULSE_RTSP_PORT,
            "spki_sha256": state.spki_sha256,
            "max_width": 3840,
            "max_height": 2160,
            "max_fps": 120
        })),
    )
}

async fn mock_otp(
    State(state): State<MockCoreEngineState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    let passphrase = body
        .get("passphrase")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let device_name = body
        .get("deviceName")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if passphrase.len() < 4 {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "status": false, "error": "passphrase too short" })),
        );
    }
    let mut inner = state.inner.lock().unwrap();
    inner.issued_otps.push((device_name, passphrase));
    inner.events.push("otp".to_string());
    (
        StatusCode::OK,
        Json(json!({
            "status": true,
            "otp": "6428",
            "message": "OTP created"
        })),
    )
}

async fn mock_pin(
    State(state): State<MockCoreEngineState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    let pin = body
        .get("pin")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let name = body
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let mut inner = state.inner.lock().unwrap();
    inner.submitted_pins.push((pin, name.clone()));
    // Simulate Apollo's 2nd-device permission trap: newly paired 2nd client starts with ONLY view|list!
    let new_uuid = format!("client-{}", inner.clients.len() + 1);
    inner.clients.push(MockClientRecord {
        uuid: new_uuid,
        name,
        perm: apollo_perm_bits::VIEW | apollo_perm_bits::LIST,
        always_use_virtual_display: false,
        connected: false,
    });
    inner.events.push("pin".to_string());
    (StatusCode::OK, Json(json!({ "status": true })))
}

async fn mock_clients_list(
    State(state): State<MockCoreEngineState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    let inner = state.inner.lock().unwrap();
    if let Some(ref override_payload) = inner.list_clients_override {
        return (StatusCode::OK, Json(override_payload.clone()));
    }
    (
        StatusCode::OK,
        Json(json!({
            "status": true,
            "named_certs": inner.clients
        })),
    )
}

async fn mock_clients_update(
    State(state): State<MockCoreEngineState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    let uuid = body.get("uuid").and_then(Value::as_str).unwrap_or_default();
    let name = body.get("name").and_then(Value::as_str).unwrap_or_default();
    let perm = body.get("perm").and_then(Value::as_u64).unwrap_or(0) as u32;
    let always_vdisp = body
        .get("always_use_virtual_display")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut inner = state.inner.lock().unwrap();
    if inner.ignore_permission_updates {
        inner.events.push(format!("update_ignored:{uuid}:{perm}"));
        return (StatusCode::OK, Json(json!({ "status": true })));
    }
    if let Some(client) = inner.clients.iter_mut().find(|c| c.uuid == uuid) {
        client.name = name.to_string();
        client.perm = perm;
        client.always_use_virtual_display = always_vdisp;
        inner.events.push(format!("update:{uuid}:{perm}"));
        return (StatusCode::OK, Json(json!({ "status": true })));
    }
    (StatusCode::OK, Json(json!({ "status": false })))
}

async fn mock_clients_unpair(
    State(state): State<MockCoreEngineState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    let uuid = body.get("uuid").and_then(Value::as_str).unwrap_or_default();
    let mut inner = state.inner.lock().unwrap();
    if inner.fail_unpair {
        inner.events.push(format!("unpair_failed:{uuid}"));
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "status": false, "error": "simulated unpair failure" })),
        );
    }
    if inner.lie_on_unpair {
        inner.events.push(format!("unpair_lied:{uuid}"));
        return (StatusCode::OK, Json(json!({ "status": true })));
    }
    let before = inner.clients.len();
    inner.clients.retain(|c| c.uuid != uuid);
    let removed = inner.clients.len() < before;
    if removed {
        inner.events.push(format!("unpair:{uuid}"));
    }
    (StatusCode::OK, Json(json!({ "status": removed })))
}

async fn mock_clients_disconnect(
    State(state): State<MockCoreEngineState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    let uuid = body.get("uuid").and_then(Value::as_str).unwrap_or_default();
    let mut inner = state.inner.lock().unwrap();
    if inner.fail_disconnect {
        inner.events.push(format!("disconnect_failed:{uuid}"));
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "status": false, "error": "simulated disconnect failure" })),
        );
    }
    let mut disconnected_count = 0u32;
    for client in &mut inner.clients {
        if client.uuid == uuid && client.connected {
            client.connected = false;
            disconnected_count += 1;
        }
    }
    let disconnected = disconnected_count > 0;
    inner.active_sessions = inner.active_sessions.saturating_sub(disconnected_count);
    inner.events.push(format!("disconnect:{uuid}"));
    (StatusCode::OK, Json(json!({ "status": disconnected })))
}

async fn mock_apps_close(
    State(state): State<MockCoreEngineState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    let mut inner = state.inner.lock().unwrap();
    inner.active_sessions = 0;
    for client in &mut inner.clients {
        client.connected = false;
    }
    inner.events.push("apps_close".to_string());
    (StatusCode::OK, Json(json!({ "status": true })))
}

async fn mock_quit(
    State(state): State<MockCoreEngineState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    let mut inner = state.inner.lock().unwrap();
    inner.quit_called = true;
    inner.events.push("quit".to_string());
    (StatusCode::OK, Json(json!({ "status": true })))
}

async fn spawn_mock_core_engine() -> (ParsedEngineReady, String, MockCoreEngineState) {
    let token = generate_core_token();
    let spki = "spki-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string();

    let state = MockCoreEngineState {
        expected_bearer: format!("Bearer {token}"),
        spki_sha256: spki.clone(),
        inner: Arc::new(Mutex::new(MockEngineInner {
            clients: vec![MockClientRecord {
                uuid: "client-1".to_string(),
                name: "Primary MacBook".to_string(),
                perm: LinkPulsePermission::full_control().to_apollo_bits(),
                always_use_virtual_display: true,
                connected: true,
            }],
            active_sessions: 1,
            ..Default::default()
        })),
    };

    let app = Router::new()
        .route("/api/status", get(mock_status))
        .route("/api/otp", post(mock_otp))
        .route("/api/pin", post(mock_pin))
        .route("/api/clients/list", get(mock_clients_list))
        .route("/api/clients/update", post(mock_clients_update))
        .route("/api/clients/unpair", post(mock_clients_unpair))
        .route("/api/clients/disconnect", post(mock_clients_disconnect))
        .route("/api/apps/close", post(mock_apps_close))
        .route("/api/quit", post(mock_quit))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let ready_line = format!(
        r#"LINKPULSE_CORE_READY {{"port":{port},"pid":4242,"http_port":{DEFAULT_LINKPULSE_HTTP_PORT},"https_port":{DEFAULT_LINKPULSE_HTTPS_PORT},"spki_sha256":"{spki}"}}"#
    );
    let ready = parse_engine_ready_line(&ready_line).expect("parse ready handshake");
    (ready, token, state)
}

#[tokio::test]
async fn mock_bearer_engine_fixes_second_device_perm_trap_and_true_stops_on_disable() {
    let (ready, token, mock_state) = spawn_mock_core_engine().await;

    // 1. Verify wrong Bearer token is strictly rejected with 401.
    let bad_client = CoreLoopbackClient::new(ready.base_url(), "wrong-token").unwrap();
    assert!(bad_client.get_status().await.is_err());

    // 2. Wire ServiceHostController against attached mock loopback engine.
    let tmp = std::env::temp_dir().join(format!("lp-engine-v1-{}", Uuid::new_v4()));
    let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
        binary_path: None,
        data_dir: tmp.join("engine"),
        log_dir: tmp.join("logs"),
        run_in_session_0_service: false,
        ..Default::default()
    }));
    manager
        .attach_external_engine(ready, token)
        .await
        .expect("attach mock engine");
    let ctrl = ServiceHostController::new(Arc::clone(&manager));

    // 3. Verify live status reflects real capabilities and LinkPulse ports.
    let status = ctrl.status().await.expect("get status");
    assert_eq!(status.contract_version, HOST_CONTRACT_VERSION);
    assert_eq!(status.support_level, HostSupportLevel::FullHost);
    assert!(status.engine_running);
    assert!(status.allow_remote);
    assert_eq!(status.active_sessions, 1);
    assert_eq!(
        status.host_spki_sha256.as_deref(),
        Some(mock_state.spki_sha256.as_str())
    );
    assert_eq!(
        status.capabilities.stream_http_port,
        DEFAULT_LINKPULSE_HTTP_PORT
    );
    assert_eq!(
        status.capabilities.stream_https_port,
        DEFAULT_LINKPULSE_HTTPS_PORT
    );
    assert_eq!(
        status.capabilities.lan_ctrl_port,
        DEFAULT_LINKPULSE_LAN_CTRL_PORT
    );
    assert_eq!(status.capabilities.rtsp_port, DEFAULT_LINKPULSE_RTSP_PORT);
    assert!(status.capabilities.codecs.contains(&VideoCodec::Av1));
    assert!(status.capabilities.supports_hevc_10bit);
    assert!(status.capabilities.supports_yuv444);
    assert_eq!(
        status.capabilities.gpu_adapter.as_deref(),
        Some("NVIDIA GeForce RTX 4090")
    );

    // 4. Issue OTP & pair 2nd device (which Apollo initially restricts to view|list only!).
    let otp = ctrl
        .issue_engine_otp("MacBook Air")
        .await
        .expect("issue otp");
    assert_eq!(otp.pin, "6428");
    assert!(otp.passphrase.len() >= 16);
    assert_eq!(
        otp.host_spki_sha256.as_deref(),
        Some(mock_state.spki_sha256.as_str())
    );

    ctrl.submit_engine_pin("4829", "MacBook Air")
        .await
        .expect("submit pin");

    let clients = ctrl.list_clients().await.expect("list clients");
    assert_eq!(clients.len(), 2);
    let dev2 = clients.iter().find(|c| c.uuid == "client-2").unwrap();
    assert!(dev2.permission.is_view_only());
    assert!(!dev2.permission.launch);
    assert!(!dev2.permission.input_mouse);

    // 5. Promote 2nd device to FullControl + always_use_virtual_display (fixing the Apollo trap).
    ctrl.update_client_permission("client-2", LinkPulsePermission::full_control(), true)
        .await
        .expect("promote 2nd device");

    let clients_after = ctrl.list_clients().await.expect("list clients after promote");
    let dev2_after = clients_after.iter().find(|c| c.uuid == "client-2").unwrap();
    assert_eq!(dev2_after.name, "MacBook Air");
    assert_eq!(dev2_after.permission.preset(), PermissionPreset::FullControl);
    assert!(dev2_after.always_use_virtual_display);

    // 6. Hot-toggle 2nd device to ViewOnly without unpairing.
    ctrl.update_client_permission("client-2", LinkPulsePermission::view_only(), true)
        .await
        .expect("toggle view only");
    let clients_vo = ctrl.list_clients().await.expect("list clients after view only");
    let dev2_vo = clients_vo.iter().find(|c| c.uuid == "client-2").unwrap();
    assert_eq!(dev2_vo.permission.preset(), PermissionPreset::ViewOnly);
    assert!(!dev2_vo.permission.has_any_input());

    // 7. Revoke 2nd device and confirm unknown UUID fails with ClientNotFound.
    ctrl.revoke_client("client-2").await.expect("revoke client-2");
    assert!(matches!(
        ctrl.revoke_client("nonexistent-uuid").await,
        Err(HostControlError::ClientNotFound(_))
    ));
    assert_eq!(ctrl.list_clients().await.unwrap().len(), 1);

    // 8. Hard constraint: set_allow_remote(false) MUST disconnect active session(s),
    //    close apps, send /api/quit, and stop the engine (never fake-close!).
    let stopped_status = ctrl
        .set_allow_remote(false)
        .await
        .expect("set_allow_remote(false)");
    assert!(!stopped_status.allow_remote);
    assert!(!stopped_status.engine_running);
    assert_eq!(stopped_status.active_sessions, 0);

    {
        let inner = mock_state.inner.lock().unwrap();
        assert!(inner.quit_called, "/api/quit must be called on disable");
        assert_eq!(inner.active_sessions, 0);
        let disc_pos = inner
            .events
            .iter()
            .position(|e| e == "disconnect:client-1")
            .expect("active client-1 must be disconnected before quit");
        let close_pos = inner
            .events
            .iter()
            .position(|e| e == "apps_close")
            .expect("/api/apps/close must be called before quit");
        let quit_pos = inner
            .events
            .iter()
            .position(|e| e == "quit")
            .expect("/api/quit must be recorded");
        assert!(disc_pos < quit_pos);
        assert!(close_pos < quit_pos);
    }

    // Engine is genuinely stopped: subsequent client calls report EngineNotRunning.
    assert!(matches!(
        ctrl.list_clients().await,
        Err(HostControlError::EngineNotRunning)
    ));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn json_rpc_stream_covers_all_12_host_contract_methods() {
    let (ready, token, _mock_state) = spawn_mock_core_engine().await;
    let tmp = std::env::temp_dir().join(format!("lp-rpc-v1-{}", Uuid::new_v4()));
    let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
        binary_path: None,
        data_dir: tmp.join("engine"),
        log_dir: tmp.join("logs"),
        run_in_session_0_service: false,
        ..Default::default()
    }));
    manager.attach_external_engine(ready, token).await.unwrap();
    let handler: Arc<dyn HostControlContract> = Arc::new(ServiceHostController::new(manager));

    let (server_io, mut client_io) = tokio::io::duplex(64 * 1024);
    let server_task = tokio::spawn(serve_rpc_stream(server_io, handler));

    // 1. host.get_status
    let st: HostRuntimeStatus = call_rpc_stream(&mut client_io, rpc_methods::GET_STATUS, json!({}))
        .await
        .expect("rpc get_status");
    assert!(st.engine_running);

    // 2. host.probe
    let probed: HostRuntimeStatus = call_rpc_stream(
        &mut client_io,
        rpc_methods::PROBE,
        json!({ "allow_remote": true }),
    )
    .await
    .expect("rpc probe");
    assert!(probed.engine_running);

    // 3. host.issue_otp
    let otp: EngineOtpTicket = call_rpc_stream(
        &mut client_io,
        rpc_methods::ISSUE_OTP,
        json!({ "client_name": "iPad Pro" }),
    )
    .await
    .expect("rpc issue_otp");
    assert_eq!(otp.pin, "6428");

    // 4. host.submit_pin
    let _: Value = call_rpc_stream(
        &mut client_io,
        rpc_methods::SUBMIT_PIN,
        json!({ "pin": "1357", "client_name": "iPad Pro" }),
    )
    .await
    .expect("rpc submit_pin");

    // 5. host.clients.list
    let clients: Vec<PairedEngineClient> =
        call_rpc_stream(&mut client_io, rpc_methods::LIST_CLIENTS, json!({}))
            .await
            .expect("rpc list_clients");
    assert_eq!(clients.len(), 2);

    // 6. host.clients.update_permission
    let _: Value = call_rpc_stream(
        &mut client_io,
        rpc_methods::UPDATE_CLIENT_PERMISSION,
        json!({
            "uuid": "client-2",
            "permission": LinkPulsePermission::full_control(),
            "always_use_virtual_display": true
        }),
    )
    .await
    .expect("rpc update_client_permission");

    // 7. host.session.disconnect
    let _: Value = call_rpc_stream(
        &mut client_io,
        rpc_methods::DISCONNECT_SESSION,
        json!({ "uuid": "client-1" }),
    )
    .await
    .expect("rpc disconnect_session");

    // 8. host.clients.revoke
    let _: Value = call_rpc_stream(
        &mut client_io,
        rpc_methods::REVOKE_CLIENT,
        json!({ "uuid": "client-2" }),
    )
    .await
    .expect("rpc revoke_client");

    // 9. host.open_permission_settings
    let _: Value = call_rpc_stream(
        &mut client_io,
        rpc_methods::OPEN_PERMISSION_SETTINGS,
        json!({ "kind": PermissionKind::ScreenRecording }),
    )
    .await
    .expect("rpc open_permission_settings");

    // 10. host.input.send_sas (unsupported on non-Windows, Ok or Unavailable on Windows CI)
    let sas_res: Result<Value, HostControlError> =
        call_rpc_stream(&mut client_io, rpc_methods::SEND_SAS, json!({})).await;
    #[cfg(not(target_os = "windows"))]
    assert!(matches!(sas_res, Err(HostControlError::Unsupported)));
    #[cfg(target_os = "windows")]
    let _ = sas_res;

    // 11. host.set_allow_remote(false)
    let disabled: HostRuntimeStatus = call_rpc_stream(
        &mut client_io,
        rpc_methods::SET_ALLOW_REMOTE,
        json!({ "allow": false }),
    )
    .await
    .expect("rpc set_allow_remote(false)");
    assert!(!disabled.engine_running);

    // 12. host.shutdown
    let _: Value = call_rpc_stream(&mut client_io, rpc_methods::SHUTDOWN, json!({}))
        .await
        .expect("rpc shutdown");

    // Unknown method cleanly returns Unsupported
    let unknown_res: Result<Value, HostControlError> =
        call_rpc_stream(&mut client_io, "host.does_not_exist", json!({})).await;
    assert!(matches!(unknown_res, Err(HostControlError::Unsupported)));

    drop(client_io);
    let _ = server_task.await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn dpapi_secret_vault_persists_across_reopen() {
    let dir = std::env::temp_dir().join(format!("lp-dpapi-it-{}", Uuid::new_v4()));
    #[cfg(target_os = "windows")]
    {
        {
            let vault = WindowsDpapiVault::new(&dir);
            vault
                .set_secret("identity_key", b"pkcs8-private-key-material")
                .expect("store secret");
        }
        {
            let reopened = WindowsDpapiVault::new(&dir);
            let loaded = reopened
                .get_secret("identity_key")
                .expect("load secret")
                .expect("secret exists");
            assert_eq!(loaded, b"pkcs8-private-key-material");
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let vault = WindowsDpapiVault::new(&dir);
        assert!(vault
            .set_secret("identity_key", b"pkcs8-private-key-material")
            .is_err());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn real_windows_named_pipe_roundtrip_with_strict_dacl() {
    use linkpulse_host_win::{
        serve_named_pipe, WindowsHostControlClient, WindowsHostControlConfig,
    };
    use tokio::sync::watch;

    let (ready, token, _mock_state) = spawn_mock_core_engine().await;
    let tmp = std::env::temp_dir().join(format!("lp-win-pipe-{}", Uuid::new_v4()));
    let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
        binary_path: None,
        data_dir: tmp.join("engine"),
        log_dir: tmp.join("logs"),
        run_in_session_0_service: false,
        ..Default::default()
    }));
    manager.attach_external_engine(ready, token).await.unwrap();
    let handler: Arc<dyn HostControlContract> = Arc::new(ServiceHostController::new(manager));

    let pipe_name = format!(r"\\.\pipe\LinkPulse.Test.{}", Uuid::new_v4().simple());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let pipe_for_server = pipe_name.clone();
    let server_handle = tokio::spawn(async move {
        serve_named_pipe(pipe_for_server, handler, shutdown_rx).await
    });

    // Give the named pipe server a brief moment to bind the first instance.
    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let client = WindowsHostControlClient::with_config(WindowsHostControlConfig {
        pipe_name,
        data_dir: tmp.join("client"),
        allow_direct_dev_fallback: false,
        engine_binary_override: None,
    });

    let st = client.status().await.expect("pipe client status");
    assert!(st.engine_running);
    assert_eq!(st.support_level, HostSupportLevel::FullHost);

    client
        .submit_engine_pin("9012", "Windows Pipe Client")
        .await
        .expect("pipe submit_engine_pin");
    client
        .update_client_permission("client-2", LinkPulsePermission::full_control(), true)
        .await
        .expect("pipe update_client_permission");

    let list = client.list_clients().await.expect("pipe list_clients");
    assert_eq!(list.len(), 2);
    assert_eq!(list[1].permission.preset(), PermissionPreset::FullControl);

    let stopped = client
        .set_allow_remote(false)
        .await
        .expect("pipe set_allow_remote(false)");
    assert!(!stopped.engine_running);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), server_handle).await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn persisting_controller_fails_closed_on_corrupt_state_and_surfaces_write_errors() {
    use linkpulse_host_win::{PersistingServiceController, ServiceStateStore};

    let (ready, token, mock_state) = spawn_mock_core_engine().await;
    let tmp = std::env::temp_dir().join(format!("lp-persist-v1-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. Corrupt host-state.json fails closed to allow_remote = false.
    let state_file = tmp.join("host-state.json");
    std::fs::write(&state_file, "{corrupt json").unwrap();
    let store = ServiceStateStore::from_path(&state_file);
    assert!(!store.load_fail_closed().allow_remote);

    // 2. When state path is unwritable (directory collision):
    //    - set_allow_remote(true) must return Err and refuse to start.
    //    - set_allow_remote(false) must STILL stop the running engine AND return the save Err.
    let unwritable = tmp.join("blocked-state.json");
    std::fs::create_dir_all(&unwritable).unwrap();
    let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
        binary_path: None,
        data_dir: tmp.join("engine"),
        log_dir: tmp.join("logs"),
        run_in_session_0_service: false,
        ..Default::default()
    }));
    let ctrl = PersistingServiceController::with_store(
        Arc::clone(&manager),
        ServiceStateStore::from_path(&unwritable),
    );

    assert!(ctrl.set_allow_remote(true).await.is_err());

    // Attach running engine, then disable remote hosting with unwritable state path.
    manager.attach_external_engine(ready, token).await.unwrap();
    let disable_err = ctrl
        .set_allow_remote(false)
        .await
        .expect_err("disk persistence error must not be silently ignored");
    assert!(matches!(disable_err, HostControlError::Internal(_)));

    // Engine MUST still have been stopped and active sessions disconnected!
    let status = ctrl.status().await.unwrap();
    assert!(!status.engine_running);
    assert!(mock_state.inner.lock().unwrap().quit_called);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn non_console_session_change_does_not_kill_running_console_engine() {
    use linkpulse_host_win::ConsoleSessionEvent;

    let (ready, token, mock_state) = spawn_mock_core_engine().await;
    let tmp = std::env::temp_dir().join(format!("lp-session-v1-{}", Uuid::new_v4()));
    let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
        binary_path: None,
        data_dir: tmp.join("engine"),
        log_dir: tmp.join("logs"),
        run_in_session_0_service: false,
        ..Default::default()
    }));

    // Simulate engine running in active physical console session 1.
    manager
        .attach_external_engine_in_session(ready, token, Some(1))
        .await
        .unwrap();

    // Session 0 and 0xFFFFFFFF must be ignored without touching the running engine.
    manager
        .handle_session_change(ConsoleSessionEvent::ConsoleConnect, 0)
        .await;
    manager
        .handle_session_change(ConsoleSessionEvent::SessionLogon, 0xFFFF_FFFF)
        .await;

    // SessionLogon for the SAME active console session 1 must NOT kill/recreate the engine.
    manager
        .handle_session_change(ConsoleSessionEvent::SessionLogon, 1)
        .await;

    let st = manager.status().await.unwrap();
    assert!(st.engine_running);
    assert!(!mock_state.inner.lock().unwrap().quit_called);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn permission_readback_gate_rejects_stubborn_engine_and_verifies_exact_bits() {
    let (ready, token, mock_state) = spawn_mock_core_engine().await;
    let tmp = std::env::temp_dir().join(format!("lp-perm-gate-{}", Uuid::new_v4()));
    let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
        binary_path: None,
        data_dir: tmp.join("engine"),
        log_dir: tmp.join("logs"),
        run_in_session_0_service: false,
        ..Default::default()
    }));
    manager.attach_external_engine(ready, token).await.unwrap();
    let ctrl = ServiceHostController::new(Arc::clone(&manager));

    // Initial state: client-1 has full_control.
    assert!(ctrl
        .verify_client_permission("client-1", LinkPulsePermission::full_control())
        .await
        .expect("verify full_control"));
    assert!(!ctrl
        .verify_client_permission("client-1", LinkPulsePermission::view_only())
        .await
        .expect("verify view_only mismatch"));

    // Simulate a buggy/stubborn engine that returns {"status": true} for /api/clients/update
    // without actually revoking input permission bits.
    mock_state.inner.lock().unwrap().ignore_permission_updates = true;
    let err = ctrl
        .update_client_permission("client-1", LinkPulsePermission::view_only(), false)
        .await
        .expect_err("read-back mismatch MUST fail update_client_permission");
    assert!(matches!(err, HostControlError::Internal(_)));
    assert!(!ctrl
        .verify_client_permission("client-1", LinkPulsePermission::view_only())
        .await
        .unwrap());

    // Once the engine honors the write, both update and verify_client_permission pass.
    mock_state.inner.lock().unwrap().ignore_permission_updates = false;
    linkpulse_host_win::runtime::enforce_client_permission_with_readback(
        &ctrl,
        "client-1",
        LinkPulsePermission::view_only(),
        false,
    )
    .await
    .expect("read-back verified view_only update");
    assert!(ctrl
        .verify_client_permission("client-1", LinkPulsePermission::view_only())
        .await
        .unwrap());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn revoke_client_failures_isolate_engine_fail_closed_and_report_degradation() {
    for mode in ["disconnect_500", "unpair_500", "unpair_lied"] {
        let (ready, token, mock_state) = spawn_mock_core_engine().await;
        {
            let mut inner = mock_state.inner.lock().unwrap();
            match mode {
                "disconnect_500" => inner.fail_disconnect = true,
                "unpair_500" => inner.fail_unpair = true,
                "unpair_lied" => inner.lie_on_unpair = true,
                _ => unreachable!(),
            }
        }

        let tmp = std::env::temp_dir().join(format!("lp-revoke-iso-{mode}-{}", Uuid::new_v4()));
        let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
            binary_path: None,
            data_dir: tmp.join("engine"),
            log_dir: tmp.join("logs"),
            run_in_session_0_service: false,
            ..Default::default()
        }));
        manager.attach_external_engine(ready, token).await.unwrap();
        let ctrl = ServiceHostController::new(Arc::clone(&manager));

        let err = ctrl
            .revoke_client("client-1")
            .await
            .expect_err("revoke failure must return explicit error");
        assert!(
            matches!(err, HostControlError::Internal(_)),
            "mode={mode}: unexpected err={err:?}"
        );

        let st = ctrl.status().await.expect("status after isolation");
        assert!(!st.engine_running, "mode={mode}: engine must be stopped");
        assert!(!st.allow_remote, "mode={mode}: allow_remote must be false");
        assert_eq!(
            st.degradation,
            Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure),
            "mode={mode}: degradation must report EngineIsolatedAfterRevokeFailure"
        );
        assert!(
            mock_state.inner.lock().unwrap().quit_called,
            "mode={mode}: engine /api/quit must have been invoked during isolation"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn named_pipe_verify_permission_and_isolate_engine_roundtrip() {
    use linkpulse_host_win::{
        serve_named_pipe, WindowsHostControlClient, WindowsHostControlConfig,
    };
    use tokio::sync::watch;

    let (ready, token, mock_state) = spawn_mock_core_engine().await;
    let tmp = std::env::temp_dir().join(format!("lp-win-pipe-iso-{}", Uuid::new_v4()));
    let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
        binary_path: None,
        data_dir: tmp.join("engine"),
        log_dir: tmp.join("logs"),
        run_in_session_0_service: false,
        ..Default::default()
    }));
    manager.attach_external_engine(ready, token).await.unwrap();
    let handler: Arc<dyn HostControlContract> = Arc::new(ServiceHostController::new(manager));

    let pipe_name = format!(r"\\.\pipe\LinkPulse.IsoTest.{}", Uuid::new_v4().simple());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let pipe_for_server = pipe_name.clone();
    let server_handle = tokio::spawn(async move {
        serve_named_pipe(pipe_for_server, handler, shutdown_rx).await
    });

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    let client = WindowsHostControlClient::with_config(WindowsHostControlConfig {
        pipe_name,
        data_dir: tmp.join("client"),
        allow_direct_dev_fallback: false,
        engine_binary_override: None,
    });

    assert!(client
        .verify_client_permission("client-1", LinkPulsePermission::full_control())
        .await
        .expect("pipe verify full_control"));
    assert!(!client
        .verify_client_permission("client-1", LinkPulsePermission::view_only())
        .await
        .expect("pipe verify view_only"));

    let isolated = client
        .isolate_engine("revoke_failed_in_desktop")
        .await
        .expect("pipe isolate_engine");
    assert!(!isolated.engine_running);
    assert!(!isolated.allow_remote);
    assert_eq!(
        isolated.degradation,
        Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)
    );
    assert!(mock_state.inner.lock().unwrap().quit_called);

    // Subsequent status() reflects sticky isolation degradation until recovery.
    let status_after = client.status().await.expect("status after pipe isolate");
    assert_eq!(
        status_after.degradation,
        Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)
    );

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), server_handle).await;
    let _ = std::fs::remove_dir_all(&tmp);
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn direct_engine_launch_delivers_token_via_stdin_and_acl_file_without_env_and_rejects_legacy_engine() {
    let tmp = std::env::temp_dir().join(format!("lp-win-token-handoff-{}", Uuid::new_v4()));
    let data_dir = tmp.join("engine");
    let log_dir = tmp.join("logs");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&log_dir).unwrap();

    // 1. Mock loopback server that validates the token captured by the secure test engine script.
    let captured_token_path = tmp.join("captured_token.txt");
    let captured_for_srv = captured_token_path.clone();
    let app = Router::new().route(
        "/api/status",
        get(move |headers: HeaderMap| {
            let token_path = captured_for_srv.clone();
            async move {
                let expected = std::fs::read_to_string(&token_path)
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                if expected.is_empty() || auth != format!("Bearer {expected}") {
                    return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "vdisplay_ready": true,
                        "encoders": { "h264": true, "hevc": true },
                        "active_sessions": 0,
                        "http_port": DEFAULT_LINKPULSE_HTTP_PORT,
                        "https_port": DEFAULT_LINKPULSE_HTTPS_PORT,
                        "rtsp_port": DEFAULT_LINKPULSE_RTSP_PORT,
                        "spki_sha256": "spki-secure-token-handoff-verified"
                    })),
                )
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Secure fake engine (.cmd):
    // - Aborts with exit 42 if LINKPULSE_CORE_TOKEN is present in env
    // - Verifies LINKPULSE_CORE_TOKEN_FILE exists and matches stdin line `LINKPULSE_CORE_TOKEN=<hex>`
    // - Writes verified token to captured_token_path and prints LINKPULSE_CORE_READY
    let secure_script = tmp.join("secure-engine.cmd");
    let script_body = format!(
        "@echo off\r\n\
         if defined LINKPULSE_CORE_TOKEN exit /b 42\r\n\
         if not defined LINKPULSE_CORE_TOKEN_FILE exit /b 43\r\n\
         set /p FILE_TOKEN=<\"%LINKPULSE_CORE_TOKEN_FILE%\"\r\n\
         set /p STDIN_LINE=\r\n\
         if not \"%STDIN_LINE%\"==\"LINKPULSE_CORE_TOKEN=%FILE_TOKEN%\" exit /b 44\r\n\
         >\"{captured}\" echo %FILE_TOKEN%\r\n\
         echo LINKPULSE_CORE_READY {{\"port\":{port},\"pid\":9999,\"http_port\":{http},\"https_port\":{https},\"spki_sha256\":\"spki-secure-token-handoff-verified\"}}\r\n\
         ping -n 6 127.0.0.1 >nul\r\n",
        captured = captured_token_path.display(),
        port = mock_port,
        http = DEFAULT_LINKPULSE_HTTP_PORT,
        https = DEFAULT_LINKPULSE_HTTPS_PORT,
    );
    std::fs::write(&secure_script, script_body).unwrap();

    let manager = EngineProcessManager::new(EngineProcessConfig {
        binary_path: Some(secure_script),
        data_dir: data_dir.clone(),
        log_dir: log_dir.clone(),
        run_in_session_0_service: false,
        ready_timeout: std::time::Duration::from_secs(8),
        ..Default::default()
    });

    let status = manager
        .set_allow_remote(true)
        .await
        .expect("secure engine reading stdin + ACL token file must start cleanly");
    assert!(status.engine_running);
    assert_eq!(
        status.host_spki_sha256.as_deref(),
        Some("spki-secure-token-handoff-verified")
    );
    // Verify ephemeral token file has been wiped and removed from data_dir.
    let leftover_secrets: Vec<_> = std::fs::read_dir(&data_dir)
        .unwrap()
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.contains(".core-token-") && n.ends_with(".secret"))
        })
        .collect();
    assert!(
        leftover_secrets.is_empty(),
        "ephemeral core token file must be wiped & deleted after READY: {leftover_secrets:?}"
    );
    manager.shutdown().await;

    // 2. Legacy env-only engine (exits immediately because LINKPULSE_CORE_TOKEN is absent)
    //    MUST fail closed and report HostDegradationCode::EngineUpgradeRequired.
    let legacy_script = tmp.join("legacy-env-only-engine.cmd");
    std::fs::write(
        &legacy_script,
        "@echo off\r\nif not defined LINKPULSE_CORE_TOKEN exit /b 1\r\necho LINKPULSE_CORE_READY {\"port\":1,\"pid\":1}\r\n",
    )
    .unwrap();

    let legacy_mgr = EngineProcessManager::new(EngineProcessConfig {
        binary_path: Some(legacy_script),
        data_dir: tmp.join("legacy-engine"),
        log_dir: tmp.join("legacy-logs"),
        run_in_session_0_service: false,
        ready_timeout: std::time::Duration::from_secs(5),
        ..Default::default()
    });
    let err = legacy_mgr
        .set_allow_remote(true)
        .await
        .expect_err("legacy env-only engine must be refused");
    assert!(matches!(err, HostControlError::Unavailable(_)));
    let legacy_st = legacy_mgr.status().await.unwrap();
    assert!(!legacy_st.engine_running);
    assert_eq!(
        legacy_st.degradation,
        Some(HostDegradationCode::EngineUpgradeRequired)
    );

    // 3. Engine that emits LINKPULSE_CORE_READY but rejects the secure token with HTTP 401
    //    MUST also be killed and report HostDegradationCode::EngineUpgradeRequired.
    let reject_app = Router::new().route(
        "/api/status",
        get(|| async { (StatusCode::UNAUTHORIZED, Json(json!({ "status": false }))) }),
    );
    let reject_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reject_port = reject_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(reject_listener, reject_app).await.unwrap();
    });

    let bad_auth_script = tmp.join("bad-auth-engine.cmd");
    std::fs::write(
        &bad_auth_script,
        format!(
            "@echo off\r\n\
             echo LINKPULSE_CORE_READY {{\"port\":{reject_port},\"pid\":8888,\"http_port\":{DEFAULT_LINKPULSE_HTTP_PORT},\"https_port\":{DEFAULT_LINKPULSE_HTTPS_PORT},\"spki_sha256\":\"spki-bad\"}}\r\n\
             ping -n 6 127.0.0.1 >nul\r\n"
        ),
    )
    .unwrap();

    let bad_auth_mgr = EngineProcessManager::new(EngineProcessConfig {
        binary_path: Some(bad_auth_script),
        data_dir: tmp.join("bad-auth-engine"),
        log_dir: tmp.join("bad-auth-logs"),
        run_in_session_0_service: false,
        ready_timeout: std::time::Duration::from_secs(5),
        ..Default::default()
    });
    assert!(bad_auth_mgr.set_allow_remote(true).await.is_err());
    let bad_st = bad_auth_mgr.status().await.unwrap();
    assert!(!bad_st.engine_running);
    assert_eq!(
        bad_st.degradation,
        Some(HostDegradationCode::EngineUpgradeRequired)
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn clients_list_and_verify_permission_fail_closed_on_missing_named_certs_or_invalid_perm() {
    let (ready, token, mock_state) = spawn_mock_core_engine().await;
    let tmp = std::env::temp_dir().join(format!("lp-perm-strict-{}", Uuid::new_v4()));
    let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
        binary_path: None,
        data_dir: tmp.join("engine"),
        log_dir: tmp.join("logs"),
        run_in_session_0_service: false,
        ..Default::default()
    }));
    manager.attach_external_engine(ready, token).await.unwrap();
    let ctrl = ServiceHostController::new(Arc::clone(&manager));

    let malformed_payloads = [
        ("missing_named_certs", json!({ "status": true })),
        ("null_named_certs", json!({ "status": true, "named_certs": null })),
        ("object_named_certs", json!({ "status": true, "named_certs": {} })),
        ("status_false", json!({ "status": false, "named_certs": [] })),
        (
            "non_object_entry",
            json!({ "status": true, "named_certs": [null] }),
        ),
        (
            "missing_uuid",
            json!({
                "status": true,
                "named_certs": [{
                    "name": "Primary MacBook",
                    "perm": LinkPulsePermission::view_only().to_apollo_bits()
                }]
            }),
        ),
        (
            "missing_perm_must_not_default_to_view_only",
            json!({
                "status": true,
                "named_certs": [{
                    "uuid": "client-1",
                    "name": "Primary MacBook",
                    "always_use_virtual_display": true,
                    "connected": true
                }]
            }),
        ),
        (
            "string_perm",
            json!({
                "status": true,
                "named_certs": [{
                    "uuid": "client-1",
                    "name": "Primary MacBook",
                    "perm": "view_only"
                }]
            }),
        ),
        (
            "null_perm",
            json!({
                "status": true,
                "named_certs": [{
                    "uuid": "client-1",
                    "name": "Primary MacBook",
                    "perm": null
                }]
            }),
        ),
        (
            "negative_perm",
            json!({
                "status": true,
                "named_certs": [{
                    "uuid": "client-1",
                    "name": "Primary MacBook",
                    "perm": -1
                }]
            }),
        ),
        (
            "float_perm",
            json!({
                "status": true,
                "named_certs": [{
                    "uuid": "client-1",
                    "name": "Primary MacBook",
                    "perm": 1.5
                }]
            }),
        ),
        (
            "overflow_u32_perm",
            json!({
                "status": true,
                "named_certs": [{
                    "uuid": "client-1",
                    "name": "Primary MacBook",
                    "perm": 4_294_967_296u64
                }]
            }),
        ),
    ];

    for (label, payload) in malformed_payloads {
        mock_state.inner.lock().unwrap().list_clients_override = Some(payload);

        let list_err = ctrl
            .list_clients()
            .await
            .expect_err(&format!("case={label}: list_clients MUST fail closed"));
        assert!(
            matches!(list_err, HostControlError::Internal(_)),
            "case={label}: unexpected list_clients err={list_err:?}"
        );

        let verify_err = ctrl
            .verify_client_permission("client-1", LinkPulsePermission::view_only())
            .await
            .expect_err(&format!(
                "case={label}: verify_client_permission MUST fail closed (never false view_only success)"
            ));
        assert!(
            matches!(verify_err, HostControlError::Internal(_)),
            "case={label}: unexpected verify err={verify_err:?}"
        );

        let update_err = ctrl
            .update_client_permission("client-1", LinkPulsePermission::view_only(), false)
            .await
            .expect_err(&format!(
                "case={label}: update_client_permission read-back MUST fail closed"
            ));
        assert!(
            matches!(update_err, HostControlError::Internal(_)),
            "case={label}: unexpected update err={update_err:?}"
        );
    }

    // Explicit empty `named_certs: []` remains valid when no clients are paired.
    mock_state.inner.lock().unwrap().list_clients_override = Some(json!({
        "status": true,
        "named_certs": []
    }));
    assert!(ctrl.list_clients().await.expect("empty named_certs valid").is_empty());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn revoke_client_isolates_engine_on_malformed_clients_list_readback() {
    let cases = [
        ("missing_named_certs", json!({ "status": true })),
        ("null_named_certs", json!({ "status": true, "named_certs": null })),
        ("status_false", json!({ "status": false, "named_certs": [] })),
        (
            "entry_missing_perm",
            json!({
                "status": true,
                "named_certs": [{
                    "uuid": "client-other",
                    "name": "Other Device"
                }]
            }),
        ),
        (
            "entry_non_int_perm",
            json!({
                "status": true,
                "named_certs": [{
                    "uuid": "client-other",
                    "name": "Other Device",
                    "perm": "bad"
                }]
            }),
        ),
        (
            "entry_missing_uuid",
            json!({
                "status": true,
                "named_certs": [{
                    "name": "Unnamed",
                    "perm": 0
                }]
            }),
        ),
    ];

    for (label, malformed_list) in cases {
        let (ready, token, mock_state) = spawn_mock_core_engine().await;
        {
            let mut inner = mock_state.inner.lock().unwrap();
            inner.lie_on_unpair = true;
            inner.list_clients_override = Some(malformed_list);
        }

        let tmp = std::env::temp_dir().join(format!("lp-revoke-badlist-{label}-{}", Uuid::new_v4()));
        let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
            binary_path: None,
            data_dir: tmp.join("engine"),
            log_dir: tmp.join("logs"),
            run_in_session_0_service: false,
            ..Default::default()
        }));
        manager.attach_external_engine(ready, token).await.unwrap();
        let ctrl = ServiceHostController::new(Arc::clone(&manager));

        let err = ctrl
            .revoke_client("client-1")
            .await
            .expect_err(&format!("case={label}: revoke MUST fail closed on malformed read-back"));
        assert!(
            matches!(err, HostControlError::Internal(_)),
            "case={label}: unexpected err={err:?}"
        );

        let st = ctrl.status().await.expect("status after isolation");
        assert!(!st.engine_running, "case={label}: engine must be stopped");
        assert!(!st.allow_remote, "case={label}: allow_remote must be false");
        assert_eq!(
            st.degradation,
            Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure),
            "case={label}: must surface EngineIsolatedAfterRevokeFailure"
        );
        assert!(
            mock_state.inner.lock().unwrap().quit_called,
            "case={label}: /api/quit must be called during fail-closed isolation"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn real_windows_named_pipe_long_lived_connection_rejects_and_disconnects_on_session_switch() {
    use linkpulse_host_win::pipe_ipc::{
        resolve_runtime_pipe_auth_policy, serve_named_pipe_with_policy_provider, PipeAuthPolicy,
    };
    use linkpulse_host_win::{
        PipeRpcClient, HOST_CTRL_PIPE_SDDL, MAX_CONCURRENT_PIPE_CONNECTIONS, MAX_RPC_FRAME_BYTES,
    };
    use tokio::net::windows::named_pipe::ClientOptions;
    use tokio::sync::watch;

    let (ready, token, mock_state) = spawn_mock_core_engine().await;
    let tmp = std::env::temp_dir().join(format!("lp-win-pipe-switch-{}", Uuid::new_v4()));
    let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
        binary_path: None,
        data_dir: tmp.join("engine"),
        log_dir: tmp.join("logs"),
        run_in_session_0_service: false,
        ..Default::default()
    }));
    manager.attach_external_engine(ready, token).await.unwrap();
    let handler: Arc<dyn HostControlContract> = Arc::new(ServiceHostController::new(manager));

    let initial_policy = resolve_runtime_pipe_auth_policy();
    let initial_session = initial_policy
        .active_console_session_id
        .expect("Windows test host must have an active console session");
    let live_policy = Arc::new(Mutex::new(initial_policy.clone()));

    let pipe_name = format!(r"\\.\pipe\LinkPulse.SwitchTest.{}", Uuid::new_v4().simple());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let pipe_for_server = pipe_name.clone();
    let policy_for_server = Arc::clone(&live_policy);
    let server_handle = tokio::spawn(async move {
        serve_named_pipe_with_policy_provider(
            pipe_for_server,
            HOST_CTRL_PIPE_SDDL.to_string(),
            handler,
            shutdown_rx,
            MAX_CONCURRENT_PIPE_CONNECTIONS,
            MAX_RPC_FRAME_BYTES,
            std::time::Duration::from_secs(5),
            move || policy_for_server.lock().unwrap().clone(),
        )
        .await
    });

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;

    // Open a SINGLE long-lived Windows Named Pipe client connection.
    let mut long_lived_pipe = ClientOptions::new()
        .open(&pipe_name)
        .expect("open long-lived Named Pipe client");

    // 1. Before user switch, sensitive RPC (`host.clients.list`) succeeds on the long-lived pipe.
    let clients: Vec<PairedEngineClient> =
        call_rpc_stream(&mut long_lived_pipe, rpc_methods::LIST_CLIENTS, json!({}))
            .await
            .expect("initial list_clients must succeed on active console session");
    assert_eq!(clients.len(), 1);

    // 2. Simulate Fast User Switching: active console switches to a different session ID & user SID.
    let switched_session = if initial_session == 1 { 2 } else { 1 };
    *live_policy.lock().unwrap() = PipeAuthPolicy::production_default(
        Some(switched_session),
        Some("S-1-5-21-9999999999-8888888888-7777777777-1099".to_string()),
    );

    // 3. Subsequent sensitive RPC (`host.set_allow_remote(false)`) on the SAME pipe MUST be
    //    rejected with PermissionDenied, MUST NOT stop the engine, and MUST disconnect the pipe!
    let err = call_rpc_stream::<_, Value>(
        &mut long_lived_pipe,
        rpc_methods::SET_ALLOW_REMOTE,
        json!({ "allow": false }),
    )
    .await
    .expect_err("sensitive RPC after console session switch MUST be rejected");
    assert!(
        matches!(err, HostControlError::PermissionDenied(_)),
        "expected PermissionDenied, got {err:?}"
    );
    assert!(
        !mock_state.inner.lock().unwrap().quit_called,
        "rejected set_allow_remote(false) MUST NOT stop the engine"
    );

    // 4. Even after the original console session becomes active again, the old long-lived pipe
    //    handle MUST already be disconnected (cannot be reused for subsequent RPCs).
    *live_policy.lock().unwrap() = initial_policy;
    let reuse_err =
        call_rpc_stream::<_, Value>(&mut long_lived_pipe, rpc_methods::GET_STATUS, json!({}))
            .await
            .expect_err("disconnected Named Pipe MUST fail on subsequent reuse");
    assert!(
        matches!(reuse_err, HostControlError::Ipc(_)),
        "expected Ipc disconnect error on dead pipe, got {reuse_err:?}"
    );

    // 5. A fresh connection from the active console session succeeds cleanly (server healthy).
    let fresh_client = PipeRpcClient::new(&pipe_name);
    let st: HostRuntimeStatus = fresh_client
        .call(rpc_methods::GET_STATUS, json!({}))
        .await
        .expect("fresh connection after session returns must succeed");
    assert!(st.engine_running);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), server_handle).await;
    let _ = std::fs::remove_dir_all(&tmp);
}
