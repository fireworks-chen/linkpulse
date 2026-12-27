use std::{
    fs,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use linkpulse_core::{
    storage::MemoryCredentialStore, EngineConfig, EngineEvent, LinkPulseEngine,
};
use linkpulse_host_win::{
    inject_trusted_client_cert_at_path, probe_apollo_health, provision_apollo_credentials_at_base,
    run_doctor, submit_pin_to_apollo_endpoint, verify_apollo_credentials_at_base, ApolloAuthCheck,
    ApolloEnsureResult, ApolloEnvironment, ApolloProvisionResult, ApolloSupervisor,
    ApolloSupervisorConfig, CertInjectionAction, HostRuntime, HostRuntimeConfig, WinHostError,
    SUNSHINE_STATE_FILE,
};
use linkpulse_proto::{
    ConnectionState, DeviceStatus, QualityPreset, SessionRequest, SignalingMessage,
};
use linkpulse_server::{build_router, db::Database, AppState};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Debug, Clone)]
struct RecordedPinRequest {
    auth_header: Option<String>,
    pin: String,
    name: String,
}

#[derive(Clone)]
struct MockApolloState {
    expected_basic_auth: String,
    response_mode: Arc<Mutex<MockPinResponseMode>>,
    recorded: Arc<Mutex<Vec<RecordedPinRequest>>>,
}

#[derive(Debug, Clone)]
enum MockPinResponseMode {
    StatusStringTrue,
    StatusBoolTrue,
    PlainTrue,
    StatusStringFalse(String),
}

#[derive(Deserialize)]
struct PinPayload {
    pin: String,
    name: String,
}

async fn mock_apollo_pin_handler(
    State(state): State<MockApolloState>,
    headers: HeaderMap,
    Json(payload): Json<PinPayload>,
) -> (StatusCode, String) {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    state.recorded.lock().unwrap().push(RecordedPinRequest {
        auth_header: auth_header.clone(),
        pin: payload.pin,
        name: payload.name,
    });

    if auth_header.as_deref() != Some(state.expected_basic_auth.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            r#"{"status":"false","error":"Unauthorized"}"#.to_string(),
        );
    }

    let mode = state.response_mode.lock().unwrap().clone();
    match mode {
        MockPinResponseMode::StatusStringTrue => {
            (StatusCode::OK, r#"{"status":"true"}"#.to_string())
        }
        MockPinResponseMode::StatusBoolTrue => (StatusCode::OK, r#"{"status":true}"#.to_string()),
        MockPinResponseMode::PlainTrue => (StatusCode::OK, r#""true""#.to_string()),
        MockPinResponseMode::StatusStringFalse(err) => (
            StatusCode::OK,
            json!({"status": "false", "error": err}).to_string(),
        ),
    }
}

async fn spawn_mock_apollo_web_server(
    username: &str,
    password: &str,
    mode: MockPinResponseMode,
) -> (String, u16, MockApolloState) {
    let expected = format!(
        "Basic {}",
        base64_encode(format!("{username}:{password}").as_bytes())
    );
    let state = MockApolloState {
        expected_basic_auth: expected,
        response_mode: Arc::new(Mutex::new(mode)),
        recorded: Arc::new(Mutex::new(Vec::new())),
    };

    let app = Router::new()
        .route("/", get(|| async { (StatusCode::OK, "Apollo Web UI") }))
        .route("/api/pin", post(mock_apollo_pin_handler))
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{addr}"), addr.port(), state)
}

async fn spawn_control_server() -> String {
    let db = Database::open_in_memory().expect("in-memory db");
    let state = AppState::new(db, "win-host-e2e-jwt-secret-key-0123456789".to_string());
    let app = build_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{addr}")
}

async fn wait_for_condition<F>(mut check: F, timeout: Duration)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        if check() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for condition"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

/// Minimal RFC 4648 base64 encoder for asserting HTTP Basic Auth header in tests.
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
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

#[tokio::test]
async fn submit_pin_to_apollo_verifies_basic_auth_json_and_error_cases() {
    let (base_url, _port, state) =
        spawn_mock_apollo_web_server("apollo-admin", "P@ssw0rd!", MockPinResponseMode::StatusStringTrue)
            .await;
    let endpoint = format!("{base_url}/api/pin");

    // 1. Success with {"status":"true"}
    submit_pin_to_apollo_endpoint(&endpoint, "apollo-admin", "P@ssw0rd!", "4829", "MacBook Pro")
        .await
        .expect("submit_pin should succeed");

    {
        let recorded = state.recorded.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0].auth_header.as_deref(),
            Some(state.expected_basic_auth.as_str())
        );
        assert_eq!(recorded[0].pin, "4829");
        assert_eq!(recorded[0].name, "MacBook Pro");
    }

    // 2. Success with {"status":true} and default name fallback when empty
    *state.response_mode.lock().unwrap() = MockPinResponseMode::StatusBoolTrue;
    submit_pin_to_apollo_endpoint(&endpoint, "apollo-admin", "P@ssw0rd!", "1234", "   ")
        .await
        .expect("submit_pin bool true should succeed");
    assert_eq!(state.recorded.lock().unwrap()[1].name, "LinkPulse Client");

    // 3. Success with plain `"true"`
    *state.response_mode.lock().unwrap() = MockPinResponseMode::PlainTrue;
    submit_pin_to_apollo_endpoint(&endpoint, "apollo-admin", "P@ssw0rd!", "9999", "iPad")
        .await
        .expect("submit_pin plain true should succeed");

    // 4. Failure when Apollo rejects PIN (HTTP 200 + {"status":"false"})
    *state.response_mode.lock().unwrap() =
        MockPinResponseMode::StatusStringFalse("no pending pin challenge".to_string());
    let err = submit_pin_to_apollo_endpoint(&endpoint, "apollo-admin", "P@ssw0rd!", "0000", "Mac")
        .await
        .expect_err("rejected PIN should return error");
    assert!(matches!(err, WinHostError::ApolloPinRejected(_)));

    // 5. Failure on wrong Basic Auth credentials (HTTP 401)
    *state.response_mode.lock().unwrap() = MockPinResponseMode::StatusStringTrue;
    let auth_err =
        submit_pin_to_apollo_endpoint(&endpoint, "apollo-admin", "wrong-pass", "4829", "Mac")
            .await
            .expect_err("wrong password should fail with ApolloAuthFailed");
    assert!(matches!(auth_err, WinHostError::ApolloAuthFailed(_)));

    // 6. Failure when username is empty
    let missing_err = submit_pin_to_apollo_endpoint(&endpoint, "", "pw", "4829", "Mac")
        .await
        .expect_err("empty username should fail");
    assert!(matches!(missing_err, WinHostError::MissingApolloCredentials));
}

#[test]
fn sunshine_state_json_deduplicates_across_cert_and_uuid_and_preserves_file_on_corrupt_json() {
    let dir = std::env::temp_dir().join(format!("lp-host-dedup-{}", Uuid::new_v4()));
    fs::create_dir_all(&dir).unwrap();
    let state_path = dir.join(SUNSHINE_STATE_FILE);

    let cert_x = "-----BEGIN CERTIFICATE-----\nCERT_X_BODY\n-----END CERTIFICATE-----\n";
    let cert_y = "-----BEGIN CERTIFICATE-----\nCERT_Y_BODY\n-----END CERTIFICATE-----\n";

    // Seed with two conflicting entries: one matches cert_x, another matches uuid-target.
    let seeded = json!({
        "apollo_meta": { "version": "0.3.0" },
        "root": {
            "uniqueid": "SERVER-UID-1",
            "named_devices": [
                {
                    "uuid": "old-uid",
                    "name": "Old Mac",
                    "cert": cert_x,
                    "perm": 255
                },
                {
                    "uuid": "uuid-target",
                    "name": "Duplicate Entry",
                    "cert": cert_y
                }
            ]
        }
    });
    fs::write(&state_path, serde_json::to_string_pretty(&seeded).unwrap()).unwrap();

    let outcome = inject_trusted_client_cert_at_path(
        &state_path,
        cert_x,
        Some("uuid-target"),
        Some("MacBook Pro M4"),
    )
    .expect("deduplicate across cert and uuid");
    assert_eq!(outcome.action, CertInjectionAction::Updated);
    assert_eq!(outcome.removed_duplicates, 1);
    assert!(outcome.backup_path.as_ref().is_some_and(|p| p.is_file()));

    let updated: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(updated["apollo_meta"]["version"], "0.3.0");
    assert_eq!(updated["root"]["uniqueid"], "SERVER-UID-1");
    let devices = updated["root"]["named_devices"].as_array().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0]["uuid"], "uuid-target");
    assert_eq!(devices[0]["name"], "MacBook Pro M4");
    assert_eq!(devices[0]["perm"], 255);

    // Corrupt JSON must error and never destroy the existing file
    let corrupt_path = dir.join("corrupt_state.json");
    fs::write(&corrupt_path, "{ not valid json").unwrap();
    assert!(inject_trusted_client_cert_at_path(&corrupt_path, cert_x, None, None).is_err());
    assert_eq!(fs::read_to_string(&corrupt_path).unwrap(), "{ not valid json");

    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn apollo_health_probe_and_doctor_report_succeed_against_mock_services() {
    // 1. Mock Apollo HTTP /serverinfo
    let serverinfo_app = Router::new().route(
        "/serverinfo",
        get(|| async {
            (
                StatusCode::OK,
                r#"<?xml version="1.0" encoding="utf-8"?>
<root status_code="200">
  <hostname>WIN11-WORKSTATION</hostname>
  <appversion>7.1.431.-1</appversion>
  <HttpsPort>47984</HttpsPort>
  <PairStatus>0</PairStatus>
</root>"#,
            )
        }),
    );
    let http_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = http_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(http_listener, serverinfo_app).await.unwrap();
    });

    // 2. Mock Apollo HTTPS TCP listener
    let https_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let https_port = https_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((_sock, _)) = https_listener.accept().await {}
    });

    // 3. Mock Apollo Web UI server
    let (web_base_url, web_port, _state) =
        spawn_mock_apollo_web_server("admin", "pass", MockPinResponseMode::StatusStringTrue).await;

    // 4. Real Control Server
    let control_url = spawn_control_server().await;

    // Verify probe_apollo_health directly on HTTP + TCP listeners
    let env = ApolloEnvironment {
        binary_path: None,
        config_dir: None,
        state_file_path: None,
        config_file_path: None,
        http_port,
        https_port,
        web_port,
    };
    let raw_health = probe_apollo_health(&env).await;
    assert!(raw_health.http_port.reachable);
    assert!(raw_health.https_port.reachable);
    assert!(raw_health.web_ui_port.reachable);
    assert_eq!(
        raw_health
            .server_info
            .as_ref()
            .and_then(|s| s.hostname.as_deref()),
        Some("WIN11-WORKSTATION")
    );

    // Verify run_doctor end-to-end with control server + mock Apollo endpoints
    let temp_dir = std::env::temp_dir().join(format!("lp-doctor-{}", Uuid::new_v4()));
    let doctor_cfg = HostRuntimeConfig {
        data_dir: temp_dir.clone(),
        server_url: Some(control_url),
        apollo_user: Some("admin".to_string()),
        apollo_pass: Some("pass".to_string()),
        apollo_http_port: Some(http_port),
        apollo_https_port: Some(https_port),
        apollo_web_port: Some(web_port),
        apollo_api_base_url: Some(web_base_url),
        ..Default::default()
    };

    let report = run_doctor(&doctor_cfg).await;
    assert!(report.apollo.ready);
    assert!(report.apollo_credentials_configured);
    assert!(report.control_server.reachable);
    assert!(!report.network.local_ipv4.is_empty());
    assert!(!report.sudovda_guidance.is_empty());

    let text = report.format_human_readable();
    assert!(text.contains("WIN11-WORKSTATION"));
    assert!(text.contains("SudoVDA"));
    assert!(text.contains("Control Server 连通性: [OK]"));

    let _ = fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn end_to_end_silent_pairing_pin_and_state_json_via_host_runtime() {
    let server_url = spawn_control_server().await;
    let (apollo_base_url, apollo_web_port, mock_apollo) =
        spawn_mock_apollo_web_server("admin", "apollo-secret", MockPinResponseMode::StatusStringTrue)
            .await;

    let temp_root = std::env::temp_dir().join(format!("lp-e2e-winhost-{}", Uuid::new_v4()));
    let apollo_cfg_dir = temp_root.join("apollo-config");
    fs::create_dir_all(&apollo_cfg_dir).unwrap();
    let state_path = apollo_cfg_dir.join(SUNSHINE_STATE_FILE);
    fs::write(
        &state_path,
        r#"{"root":{"uniqueid":"HOST-1","named_devices":[]},"keep_me":true}"#,
    )
    .unwrap();

    // 1. Start Windows Host Runtime (registers account & joins Control Server WS)
    let host_cfg = HostRuntimeConfig {
        data_dir: temp_root.join("host-data"),
        server_url: Some(server_url.clone()),
        account: Some("workstation@linkpulse.dev".to_string()),
        password: Some("strong-pass-123".to_string()),
        register: true,
        device_name: Some("主力工作站".to_string()),
        apollo_user: Some("admin".to_string()),
        apollo_pass: Some("apollo-secret".to_string()),
        apollo_web_port: Some(apollo_web_port),
        apollo_config_dir: Some(apollo_cfg_dir.clone()),
        apollo_api_base_url: Some(apollo_base_url.clone()),
        enable_mdns: false,
        rtt_probe_interval: Duration::from_secs(10),
        ..Default::default()
    };

    let host_runtime = HostRuntime::start(host_cfg)
        .await
        .expect("start host runtime");
    let host_device_id = host_runtime.local_host_state().device_id.clone();

    // 2. Start Mac Controller Engine under the same account
    let mut ctrl_cfg = EngineConfig::new(temp_root.join("ctrl-data"));
    ctrl_cfg.server_url_override = Some(server_url.clone());
    ctrl_cfg.device_name_override = Some("MacBook Pro".to_string());
    ctrl_cfg.enable_mdns = false;
    ctrl_cfg.rtt_probe_interval = Duration::from_secs(10);

    let controller =
        LinkPulseEngine::start_with_store(ctrl_cfg, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start controller engine");
    let mut ctrl_rx = controller.subscribe();

    let ctrl_auth = controller
        .login(
            "workstation@linkpulse.dev".to_string(),
            "strong-pass-123".to_string(),
        )
        .await
        .expect("controller login");
    let ctrl_access_token = ctrl_auth.access_token.clone();

    // Wait until controller sees Windows Host online
    wait_for_condition(
        || {
            controller
                .devices()
                .iter()
                .any(|d| d.device_id == host_device_id && d.status == DeviceStatus::Online)
        },
        Duration::from_secs(8),
    )
    .await;

    // 3. Controller requests SessionGrant with a real X.509 client_cert_pem -> triggers SilentPairReceived on Host
    let ctrl_tls_id =
        linkpulse_core::foundation::tls::generate_self_signed_identity("macbook-pro", &["localhost"])
            .expect("generate controller self-signed X.509 identity");
    let client_cert = ctrl_tls_id.cert_pem.clone().expect("controller cert pem");
    let client_spki = ctrl_tls_id.spki_sha256.clone();
    let (grant, _route) = controller
        .request_session_grant(&SessionRequest {
            target_device_id: host_device_id.clone(),
            quality: QualityPreset::Original,
            view_only: false,
            virtual_display: true,
            client_width: 2560,
            client_height: 1600,
            client_fps: 120,
            client_cert_pem: Some(client_cert.clone()),
            client_unique_id: Some("0123456789abcdef".to_string()),
            client_name: Some("MacBook Pro".to_string()),
            controller_spki_sha256: Some(client_spki.clone()),
            requested_permissions: None,
        })
        .await
        .expect("request session grant");

    // Controller receives SilentPairResult from Host confirming sunshine_state.json injection
    // (Allow enough time for LinkPulseEngine's initial Snapshot RTT probes to finish draining.)
    let mut got_state_json_ack = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(EngineEvent::SilentPairResult {
            session_id,
            target_device_id,
            success,
            method,
            error,
        })) = tokio::time::timeout(Duration::from_millis(400), ctrl_rx.recv()).await
        {
            if session_id == grant.session_id && method == "apollo_state_json" {
                assert_eq!(target_device_id, host_device_id);
                assert!(success, "expected state json injection success, got err={error:?}");
                assert!(error.is_none());
                got_state_json_ack = true;
                break;
            }
        }
    }
    assert!(
        got_state_json_ack,
        "controller should receive SilentPairResult (apollo_state_json)"
    );

    // Verify sunshine_state.json was updated and .bak was created while preserving unknown keys
    assert!(apollo_cfg_dir.join("sunshine_state.json.bak").is_file());
    let state_doc: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
    assert_eq!(state_doc["keep_me"], true);
    assert_eq!(state_doc["root"]["named_devices"][0]["uuid"], "0123456789abcdef");
    assert_eq!(state_doc["root"]["named_devices"][0]["name"], "MacBook Pro");

    // 4. Consume the SPKI-bound SessionGrant first (P0 security invariant), then trigger zero-PIN silent pairing
    let http = reqwest::Client::new();
    let consume1 = http
        .post(format!("{server_url}/api/v1/sessions/{}/consume", grant.session_id))
        .bearer_auth(&ctrl_access_token)
        .json(&linkpulse_proto::ConsumeSessionRequest {
            token: grant.token.clone(),
            controller_spki_sha256: Some(client_spki.clone()),
        })
        .send()
        .await
        .expect("consume grant 1");
    assert!(consume1.status().is_success(), "consume grant 1 should succeed");

    controller
        .send_signaling(SignalingMessage::SilentPairPinRequested {
            session_id: grant.session_id,
            target_device_id: host_device_id.clone(),
            pin: "7391".to_string(),
            client_name: "MacBook Pro".to_string(),
            client_unique_id: "0123456789abcdef".to_string(),
        })
        .await
        .expect("send SilentPairPinRequested");

    // Controller receives SilentPairResult { success: true, method: "apollo_api_pin" }
    let mut got_pin_ack = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(EngineEvent::SilentPairResult {
            session_id,
            target_device_id,
            success,
            method,
            error,
        })) = tokio::time::timeout(Duration::from_millis(400), ctrl_rx.recv()).await
        {
            if session_id == grant.session_id && method == "apollo_api_pin" {
                assert_eq!(target_device_id, host_device_id);
                assert!(success, "expected apollo_api_pin success, got err={error:?}");
                assert!(error.is_none());
                got_pin_ack = true;
                break;
            }
        }
    }
    assert!(
        got_pin_ack,
        "controller should receive SilentPairResult (apollo_api_pin, success=true)"
    );

    // Confirm mock Apollo /api/pin received exact Basic Auth + JSON payload
    {
        let recorded = mock_apollo.recorded.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(
            recorded[0].auth_header.as_deref(),
            Some(mock_apollo.expected_basic_auth.as_str())
        );
        assert_eq!(recorded[0].pin, "7391");
        assert_eq!(recorded[0].name, "MacBook Pro");
    }

    // 5. Shut down Host, wait for Offline transition, then restart with ZERO account/password/apollo flags!
    host_runtime.shutdown().await;

    wait_for_condition(
        || {
            controller
                .devices()
                .iter()
                .any(|d| d.device_id == host_device_id && d.status == DeviceStatus::Offline)
        },
        Duration::from_secs(10),
    )
    .await;

    let zero_flag_cfg = HostRuntimeConfig {
        data_dir: temp_root.join("host-data"),
        apollo_api_base_url: Some(apollo_base_url),
        enable_mdns: false,
        rtt_probe_interval: Duration::from_secs(10),
        ..Default::default()
    };
    let restarted_host = HostRuntime::start(zero_flag_cfg)
        .await
        .expect("zero-flag restart should reuse persisted JWT and Apollo credentials");
    assert_eq!(restarted_host.local_host_state().device_id, host_device_id);
    assert_eq!(restarted_host.local_host_state().device_name, "主力工作站");
    assert!(restarted_host.resolved_config().apollo_credentials_configured);

    // Wait until restarted host is connected and controller observes it back Online
    wait_for_condition(
        || {
            restarted_host.auth_state().connection_state == ConnectionState::Connected
                && controller
                    .devices()
                    .iter()
                    .any(|d| d.device_id == host_device_id && d.status == DeviceStatus::Online)
        },
        Duration::from_secs(10),
    )
    .await;

    // Trigger another PIN pairing on the zero-flag restarted host via an authorized + consumed SessionGrant
    let (grant2, _route2) = controller
        .request_session_grant(&SessionRequest {
            target_device_id: host_device_id.clone(),
            quality: QualityPreset::Original,
            view_only: false,
            virtual_display: true,
            client_width: 2560,
            client_height: 1600,
            client_fps: 120,
            client_cert_pem: None,
            client_unique_id: Some("0123456789abcdef".to_string()),
            client_name: Some("MacBook Pro".to_string()),
            controller_spki_sha256: Some(client_spki.clone()),
            requested_permissions: None,
        })
        .await
        .expect("request second session grant");
    let consume2 = http
        .post(format!("{server_url}/api/v1/sessions/{}/consume", grant2.session_id))
        .bearer_auth(&ctrl_access_token)
        .json(&linkpulse_proto::ConsumeSessionRequest {
            token: grant2.token.clone(),
            controller_spki_sha256: Some(client_spki.clone()),
        })
        .send()
        .await
        .expect("consume grant 2");
    assert!(consume2.status().is_success(), "consume grant 2 should succeed");
    let session2 = grant2.session_id;
    controller
        .send_signaling(SignalingMessage::SilentPairPinRequested {
            session_id: session2,
            target_device_id: host_device_id.clone(),
            pin: "5512".to_string(),
            client_name: "MacBook Pro".to_string(),
            client_unique_id: "0123456789abcdef".to_string(),
        })
        .await
        .expect("send second SilentPairPinRequested");

    let mut got_second_pin_ack = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(EngineEvent::SilentPairResult {
            session_id,
            success,
            method,
            ..
        })) = tokio::time::timeout(Duration::from_millis(400), ctrl_rx.recv()).await
        {
            if session_id == session2 && method == "apollo_api_pin" {
                assert!(success);
                got_second_pin_ack = true;
                break;
            }
        }
    }
    assert!(
        got_second_pin_ack,
        "restarted zero-flag host should complete silent PIN pairing using persisted Apollo credentials"
    );
    assert_eq!(mock_apollo.recorded.lock().unwrap().len(), 2);
    assert_eq!(mock_apollo.recorded.lock().unwrap()[1].pin, "5512");

    restarted_host.shutdown().await;
    controller.shutdown().await;
    let _ = fs::remove_dir_all(&temp_root);
}

#[tokio::test]
async fn end_to_end_silent_pairing_reports_apollo_auth_failure_cleanly() {
    let server_url = spawn_control_server().await;
    let (apollo_base_url, apollo_web_port, _mock_apollo) =
        spawn_mock_apollo_web_server("admin", "correct-pass", MockPinResponseMode::StatusStringTrue)
            .await;

    let temp_root = std::env::temp_dir().join(format!("lp-e2e-authfail-{}", Uuid::new_v4()));

    // Host configured with wrong Apollo password
    let host_cfg = HostRuntimeConfig {
        data_dir: temp_root.join("host-data"),
        server_url: Some(server_url.clone()),
        account: Some("authfail@linkpulse.dev".to_string()),
        password: Some("strong-pass-123".to_string()),
        register: true,
        device_name: Some("测试工作站".to_string()),
        apollo_user: Some("admin".to_string()),
        apollo_pass: Some("wrong-pass".to_string()),
        apollo_web_port: Some(apollo_web_port),
        apollo_api_base_url: Some(apollo_base_url),
        enable_mdns: false,
        rtt_probe_interval: Duration::from_secs(10),
        ..Default::default()
    };

    let host_runtime = HostRuntime::start_with_store(
        host_cfg,
        Arc::new(MemoryCredentialStore::default()),
        false,
    )
    .await
    .expect("start host runtime");
    let host_device_id = host_runtime.local_host_state().device_id.clone();

    let mut ctrl_cfg = EngineConfig::new(temp_root.join("ctrl-data"));
    ctrl_cfg.server_url_override = Some(server_url.clone());
    ctrl_cfg.enable_mdns = false;
    ctrl_cfg.rtt_probe_interval = Duration::from_secs(10);

    let controller =
        LinkPulseEngine::start_with_store(ctrl_cfg, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start controller");
    let mut ctrl_rx = controller.subscribe();
    let ctrl_auth = controller
        .login(
            "authfail@linkpulse.dev".to_string(),
            "strong-pass-123".to_string(),
        )
        .await
        .expect("controller login");
    let ctrl_access_token = ctrl_auth.access_token.clone();

    wait_for_condition(
        || {
            controller
                .devices()
                .iter()
                .any(|d| d.device_id == host_device_id && d.status == DeviceStatus::Online)
        },
        Duration::from_secs(8),
    )
    .await;

    let ctrl_tls_id =
        linkpulse_core::foundation::tls::generate_self_signed_identity("macbook-401", &["localhost"])
            .expect("generate controller self-signed identity");
    let (grant, _route) = controller
        .request_session_grant(&SessionRequest {
            target_device_id: host_device_id.clone(),
            quality: QualityPreset::Balanced,
            view_only: false,
            virtual_display: false,
            client_width: 1920,
            client_height: 1080,
            client_fps: 60,
            client_cert_pem: None,
            client_unique_id: Some("fedcba9876543210".to_string()),
            client_name: Some("MacBook Pro".to_string()),
            controller_spki_sha256: Some(ctrl_tls_id.spki_sha256.clone()),
            requested_permissions: None,
        })
        .await
        .expect("request session grant before silent pair PIN");
    let consume_res = reqwest::Client::new()
        .post(format!("{server_url}/api/v1/sessions/{}/consume", grant.session_id))
        .bearer_auth(&ctrl_access_token)
        .json(&linkpulse_proto::ConsumeSessionRequest {
            token: grant.token.clone(),
            controller_spki_sha256: Some(ctrl_tls_id.spki_sha256.clone()),
        })
        .send()
        .await
        .expect("consume grant before silent pair PIN");
    assert!(consume_res.status().is_success(), "consume grant should succeed");
    let session_id = grant.session_id;
    controller
        .send_signaling(SignalingMessage::SilentPairPinRequested {
            session_id,
            target_device_id: host_device_id.clone(),
            pin: "1111".to_string(),
            client_name: "MacBook Pro".to_string(),
            client_unique_id: "fedcba9876543210".to_string(),
        })
        .await
        .expect("send SilentPairPinRequested");

    let mut got_failure = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Ok(EngineEvent::SilentPairResult {
            session_id: sid,
            success,
            method,
            error,
            ..
        })) = tokio::time::timeout(Duration::from_millis(400), ctrl_rx.recv()).await
        {
            if sid == session_id && method == "apollo_api_pin" {
                assert!(!success);
                assert!(
                    error
                        .as_deref()
                        .is_some_and(|e| e.contains("401") || e.contains("认证失败")),
                    "expected 401 auth failure message, got {error:?}"
                );
                got_failure = true;
                break;
            }
        }
    }
    assert!(got_failure, "controller should receive failure SilentPairResult on 401");

    host_runtime.shutdown().await;
    controller.shutdown().await;
    let _ = fs::remove_dir_all(&temp_root);
}

#[tokio::test]
async fn ensure_apollo_running_handles_not_managed_already_running_and_missing_binary() {
    // 1. Not managed -> returns NotManaged
    let sup_unmanaged = ApolloSupervisor::new(ApolloSupervisorConfig {
        manage_apollo: false,
        ..Default::default()
    });
    assert_eq!(
        sup_unmanaged.ensure_apollo_running().await.unwrap(),
        ApolloEnsureResult::NotManaged
    );

    // 2. Port already listening -> returns AlreadyRunning without spawning anything
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_port = listener.local_addr().unwrap().port();
    let _accept_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = listener.accept().await {}
    });
    let sup_running = ApolloSupervisor::new(ApolloSupervisorConfig {
        http_port: open_port,
        manage_apollo: true,
        ..Default::default()
    });
    assert_eq!(
        sup_running.ensure_apollo_running().await.unwrap(),
        ApolloEnsureResult::AlreadyRunning
    );

    // 3. Port closed and explicit non-existent binary -> returns ApolloBinaryNotFound
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let missing_bin = std::env::temp_dir().join(format!("nonexistent-apollo-{}", Uuid::new_v4()));
    let sup_missing = ApolloSupervisor::new(ApolloSupervisorConfig {
        binary_path: Some(missing_bin),
        http_port: closed_port,
        manage_apollo: true,
        ..Default::default()
    });
    let err = sup_missing
        .ensure_apollo_running()
        .await
        .expect_err("missing apollo binary should fail cleanly");
    assert!(matches!(err, WinHostError::ApolloBinaryNotFound(_)));
}

#[derive(Clone)]
struct MockApolloCookieState {
    creds: Arc<Mutex<Option<(String, String)>>>,
    active_token: Arc<Mutex<Option<String>>>,
    submitted_pins: Arc<Mutex<Vec<(String, String)>>>,
}

#[derive(Deserialize)]
struct ApolloLoginPayload {
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ApolloPasswordPayload {
    current_username: String,
    current_password: String,
    new_username: String,
    new_password: String,
    confirm_new_password: String,
}

#[tokio::test]
async fn apollo_046_cookie_auth_and_zero_touch_password_provisioning_e2e() {
    let state = MockApolloCookieState {
        creds: Arc::new(Mutex::new(None)),
        active_token: Arc::new(Mutex::new(None)),
        submitted_pins: Arc::new(Mutex::new(Vec::new())),
    };

    let app = Router::new()
        .route(
            "/",
            get(|State(st): State<MockApolloCookieState>| async move {
                if st.creds.lock().unwrap().is_none() {
                    return (
                        StatusCode::FOUND,
                        [(header::LOCATION, "/welcome")],
                        String::new(),
                    );
                }
                (StatusCode::OK, [(header::LOCATION, "")], "OK".to_string())
            }),
        )
        .route(
            "/api/password",
            post(
                |State(st): State<MockApolloCookieState>,
                 Json(payload): Json<ApolloPasswordPayload>| async move {
                    let mut guard = st.creds.lock().unwrap();
                    if let Some((ref cur_u, ref cur_p)) = *guard {
                        if &payload.current_username != cur_u || &payload.current_password != cur_p {
                            return (
                                StatusCode::UNAUTHORIZED,
                                r#"{"status":false,"error":"Invalid Current Credentials"}"#
                                    .to_string(),
                            );
                        }
                    }
                    if payload.new_username.is_empty()
                        || payload.new_password.is_empty()
                        || payload.new_password != payload.confirm_new_password
                    {
                        return (
                            StatusCode::BAD_REQUEST,
                            r#"{"status":false,"error":"Password Mismatch"}"#.to_string(),
                        );
                    }
                    *guard = Some((payload.new_username, payload.new_password));
                    (StatusCode::OK, r#"{"status":true}"#.to_string())
                },
            ),
        )
        .route(
            "/api/login",
            post(
                |State(st): State<MockApolloCookieState>,
                 Json(payload): Json<ApolloLoginPayload>| async move {
                    let guard = st.creds.lock().unwrap();
                    match &*guard {
                        Some((u, p)) if u == &payload.username && p == &payload.password => {
                            let token = "apollo-session-token-xyz".to_string();
                            *st.active_token.lock().unwrap() = Some(token.clone());
                            (
                                StatusCode::OK,
                                [(
                                    header::SET_COOKIE,
                                    format!(
                                        "auth={token}; Secure; SameSite=Strict; Max-Age=2592000; Path=/"
                                    ),
                                )],
                                String::new(),
                            )
                        }
                        _ => (
                            StatusCode::UNAUTHORIZED,
                            [(header::SET_COOKIE, String::new())],
                            String::new(),
                        ),
                    }
                },
            ),
        )
        .route(
            "/api/pin",
            post(
                |State(st): State<MockApolloCookieState>,
                 headers: HeaderMap,
                 Json(payload): Json<PinPayload>| async move {
                    let expected = st.active_token.lock().unwrap().clone();
                    let cookie = headers
                        .get(header::COOKIE)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    let expected_cookie = expected.map(|t| format!("auth={t}"));
                    if expected_cookie.as_deref() != Some(cookie) {
                        return (
                            StatusCode::UNAUTHORIZED,
                            r#"{"status":false,"error":"Unauthorized"}"#.to_string(),
                        );
                    }
                    st.submitted_pins
                        .lock()
                        .unwrap()
                        .push((payload.pin, payload.name));
                    (StatusCode::OK, r#"{"status":true}"#.to_string())
                },
            ),
        )
        .with_state(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // 1. Fresh Apollo reports Unconfigured before provisioning
    assert_eq!(
        verify_apollo_credentials_at_base(&base_url, "linkpulse", "secret-123").await,
        ApolloAuthCheck::Unconfigured
    );

    // 2. First-run zero-touch provisioning succeeds
    assert_eq!(
        provision_apollo_credentials_at_base(&base_url, "linkpulse", "secret-123").await,
        ApolloProvisionResult::Provisioned
    );

    // 3. Re-provisioning after credentials are set returns AlreadyConfigured
    assert_eq!(
        provision_apollo_credentials_at_base(&base_url, "other", "other-pass").await,
        ApolloProvisionResult::AlreadyConfigured
    );

    // 4. Verify credentials passes for valid password and rejects wrong password
    assert_eq!(
        verify_apollo_credentials_at_base(&base_url, "linkpulse", "secret-123").await,
        ApolloAuthCheck::Valid
    );
    assert_eq!(
        verify_apollo_credentials_at_base(&base_url, "linkpulse", "wrong").await,
        ApolloAuthCheck::Invalid
    );

    // 5. Submitting PIN authenticates via /api/login cookie and sends Cookie: auth=... to /api/pin
    let pin_endpoint = format!("{base_url}/api/pin");
    submit_pin_to_apollo_endpoint(
        &pin_endpoint,
        "linkpulse",
        "secret-123",
        "8421",
        "MacBook Pro",
    )
    .await
    .expect("cookie-auth /api/pin should succeed");

    let pins = state.submitted_pins.lock().unwrap();
    assert_eq!(pins.as_slice(), &[("8421".to_string(), "MacBook Pro".to_string())]);
}

#[tokio::test]
async fn host_runtime_enforces_permission_readback_and_fail_closed_revoke_isolation() {
    use async_trait::async_trait;
    use linkpulse_core::{HostControlContract, HostControlError};
    use linkpulse_host_win::runtime::{
        enforce_client_permission_with_readback, revoke_client_with_fail_closed_isolation,
    };
    use linkpulse_proto::{
        EngineOtpTicket, HostDegradationCode, HostRuntimeStatus, LinkPulsePermission,
        PairedEngineClient, PermissionKind,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MockGateHostControl {
        applied_perm: Mutex<LinkPulsePermission>,
        ignore_updates: AtomicBool,
        fail_revoke: AtomicBool,
        isolated: AtomicBool,
    }

    #[async_trait]
    impl HostControlContract for MockGateHostControl {
        async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
            let mut st = HostRuntimeStatus::unsupported("mock");
            st.engine_running = !self.isolated.load(Ordering::Acquire);
            if self.isolated.load(Ordering::Acquire) {
                st.degradation = Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure);
            }
            Ok(st)
        }
        async fn probe(&self, _allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
            self.status().await
        }
        async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
            self.status().await
        }
        async fn issue_engine_otp(&self, _name: &str) -> Result<EngineOtpTicket, HostControlError> {
            Err(HostControlError::Unsupported)
        }
        async fn submit_engine_pin(&self, _pin: &str, _name: &str) -> Result<(), HostControlError> {
            Err(HostControlError::Unsupported)
        }
        async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
            Ok(vec![PairedEngineClient {
                uuid: "peer-1".to_string(),
                name: "Controller".to_string(),
                permission: *self.applied_perm.lock().unwrap(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: None,
                paired_at: None,
            }])
        }
        async fn update_client_permission(
            &self,
            _uuid: &str,
            perm: LinkPulsePermission,
            _always_vdisp: bool,
        ) -> Result<(), HostControlError> {
            if !self.ignore_updates.load(Ordering::Acquire) {
                *self.applied_perm.lock().unwrap() = perm;
            }
            Ok(())
        }
        async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
            if self.fail_revoke.load(Ordering::Acquire) {
                Err(HostControlError::Ipc("engine unpair RPC timed out".to_string()))
            } else {
                Ok(())
            }
        }
        async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
            Ok(())
        }
        async fn send_sas(&self) -> Result<(), HostControlError> {
            Ok(())
        }
        async fn open_permission_settings(
            &self,
            _kind: PermissionKind,
        ) -> Result<(), HostControlError> {
            Ok(())
        }
        async fn shutdown(&self) -> Result<(), HostControlError> {
            Ok(())
        }
        async fn isolate_engine(&self, _reason: &str) -> Result<HostRuntimeStatus, HostControlError> {
            self.isolated.store(true, Ordering::Release);
            self.status().await
        }
    }

    let ctrl = MockGateHostControl {
        applied_perm: Mutex::new(LinkPulsePermission::full_control()),
        ignore_updates: AtomicBool::new(true),
        fail_revoke: AtomicBool::new(true),
        isolated: AtomicBool::new(false),
    };

    // 1. Read-back mismatch MUST fail enforce_client_permission_with_readback.
    assert!(enforce_client_permission_with_readback(
        &ctrl,
        "peer-1",
        LinkPulsePermission::view_only(),
        false
    )
    .await
    .is_err());

    // 2. When engine honors update, read-back passes cleanly.
    ctrl.ignore_updates.store(false, Ordering::Release);
    enforce_client_permission_with_readback(
        &ctrl,
        "peer-1",
        LinkPulsePermission::view_only(),
        false,
    )
    .await
    .expect("readback verified");

    // 3. When revoke_client fails, fail-closed wrapper MUST trigger isolate_engine.
    assert!(!ctrl.isolated.load(Ordering::Acquire));
    assert!(revoke_client_with_fail_closed_isolation(&ctrl, "peer-1")
        .await
        .is_err());
    assert!(ctrl.isolated.load(Ordering::Acquire));
    let st = ctrl.status().await.unwrap();
    assert!(!st.engine_running);
    assert_eq!(
        st.degradation,
        Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)
    );
}
