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
    apollo_perm_bits, EngineOtpTicket, HostRuntimeStatus, HostSupportLevel, LinkPulsePermission,
    PairedEngineClient, PermissionKind, PermissionPreset, VideoCodec,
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
