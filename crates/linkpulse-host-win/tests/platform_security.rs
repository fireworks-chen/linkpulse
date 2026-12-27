//! Wave 3 Platform Security Regression Suite for `linkpulse-host-win`.
//!
//! Covers:
//! 1. Named Pipe sensitive RPC per-request live console session / User SID refresh & immediate
//!    disconnect on Fast User Switching, same-session user switch, or console detach.
//! 2. Dual launch paths (`spawn_engine_direct` & `spawn_engine_session_0_handles`) having ZERO
//!    release-mode `LINKPULSE_CORE_TOKEN` environment-variable escape hatch (both runtime checks
//!    and static source assertions over `not(debug_assertions)`).
//! 3. Fail-closed engine isolation (`HostDegradationCode::EngineIsolatedAfterRevokeFailure`) when
//!    client revocation fails (disconnect error, unpair error, lying unpair, malformed read-back,
//!    and `runtime::revoke_client_with_fail_closed_isolation`).
//! 4. Strict `/api/clients/list` parsing (`parse_clients_list_json` and controller read-back)
//!    refusing missing/malformed `named_certs`, missing/invalid `perm`, duplicate UUIDs, and
//!    bad optional metadata types without ever silently defaulting to `view_only`.
//! 5. `scripts/windows/installer.nsi` compliance: forbids "微软签名" / WHQL misrepresentations,
//!    requires SudoVDA to be `Section /o` (unchecked by default) with transparent `CN=sudovda@su.mk`
//!    self-signed disclosure, registers SudoVDA before starting `LinkPulseService`, and defaults
//!    firewall rules to `profile=private,domain`.

use std::{
    path::Path,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use linkpulse_core::{host_control::rpc_methods, HostControlContract, HostControlError};
use linkpulse_host_win::{
    engine_proc::{
        build_engine_child_environment_block, build_token_file_sddl, format_stdin_token_line,
        generate_core_token, parse_clients_list_json, parse_engine_ready_line,
        resolve_legacy_env_token_policy, EngineProcessConfig, EngineProcessManager,
        ParsedEngineReady, ENV_CORE_TOKEN, ENV_CORE_TOKEN_FILE, ENV_ENGINE_DATA_DIR,
        ENV_PARENT_PID,
    },
    host_control::ServiceHostController,
    pipe_ipc::{
        call_rpc_stream, classify_rpc_method, is_disallowed_user_sid,
        serve_rpc_stream_with_live_policy, verify_client_identity_policy,
        verify_client_integrity_policy, verify_rpc_method_policy, PipeAuthPolicy,
        PipeClientIdentity, RpcMethodPrivilege, HOST_CTRL_PIPE_SDDL, INVALID_WTS_SESSION_ID,
        LOCAL_SYSTEM_SID, MAX_RPC_FRAME_BYTES, RPC_METHOD_ISOLATE_ENGINE,
        RPC_METHOD_VERIFY_CLIENT_PERMISSION, SECURITY_MANDATORY_HIGH_RID,
        SECURITY_MANDATORY_MEDIUM_RID, SECURITY_MANDATORY_SYSTEM_RID,
    },
    runtime::{enforce_client_permission_with_readback, revoke_client_with_fail_closed_isolation},
    WinHostError,
};
use linkpulse_proto::{
    EngineOtpTicket, HostDegradationCode, HostRuntimeStatus, LinkPulsePermission,
    PairedEngineClient, PermissionKind, DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
    DEFAULT_LINKPULSE_RTSP_PORT, HOST_CONTRACT_VERSION,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::net::TcpListener;
use uuid::Uuid;

// ============================================================================
// Shared Mock Helpers
// ============================================================================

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
    quit_called: bool,
    fail_disconnect: bool,
    fail_unpair: bool,
    lie_on_unpair: bool,
    ignore_permission_updates: bool,
    list_clients_override: Option<Value>,
}

#[derive(Clone)]
struct MockEngineState {
    expected_bearer: String,
    spki_sha256: String,
    inner: Arc<Mutex<MockEngineInner>>,
}

impl MockEngineState {
    fn check_auth(&self, headers: &HeaderMap) -> bool {
        headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            == Some(self.expected_bearer.as_str())
    }
}

async fn mock_status(
    State(state): State<MockEngineState>,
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
            "encoders": { "h264": true, "hevc": true },
            "active_sessions": inner.active_sessions,
            "http_port": DEFAULT_LINKPULSE_HTTP_PORT,
            "https_port": DEFAULT_LINKPULSE_HTTPS_PORT,
            "rtsp_port": DEFAULT_LINKPULSE_RTSP_PORT,
            "spki_sha256": state.spki_sha256
        })),
    )
}

async fn mock_clients_list(
    State(state): State<MockEngineState>,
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
    State(state): State<MockEngineState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    let uuid = body.get("uuid").and_then(Value::as_str).unwrap_or_default();
    let perm = body.get("perm").and_then(Value::as_u64).unwrap_or(0) as u32;
    let always_vdisp = body
        .get("always_use_virtual_display")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut inner = state.inner.lock().unwrap();
    if inner.ignore_permission_updates {
        return (StatusCode::OK, Json(json!({ "status": true })));
    }
    if let Some(client) = inner.clients.iter_mut().find(|c| c.uuid == uuid) {
        client.perm = perm;
        client.always_use_virtual_display = always_vdisp;
        return (StatusCode::OK, Json(json!({ "status": true })));
    }
    (StatusCode::OK, Json(json!({ "status": false })))
}

async fn mock_clients_unpair(
    State(state): State<MockEngineState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    let uuid = body.get("uuid").and_then(Value::as_str).unwrap_or_default();
    let mut inner = state.inner.lock().unwrap();
    if inner.fail_unpair {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "status": false, "error": "simulated unpair failure" })),
        );
    }
    if inner.lie_on_unpair {
        return (StatusCode::OK, Json(json!({ "status": true })));
    }
    let before = inner.clients.len();
    inner.clients.retain(|c| c.uuid != uuid);
    (StatusCode::OK, Json(json!({ "status": inner.clients.len() < before })))
}

async fn mock_clients_disconnect(
    State(state): State<MockEngineState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    let uuid = body.get("uuid").and_then(Value::as_str).unwrap_or_default();
    let mut inner = state.inner.lock().unwrap();
    if inner.fail_disconnect {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "status": false, "error": "simulated disconnect failure" })),
        );
    }
    let mut disconnected = 0u32;
    for client in &mut inner.clients {
        if client.uuid == uuid && client.connected {
            client.connected = false;
            disconnected += 1;
        }
    }
    inner.active_sessions = inner.active_sessions.saturating_sub(disconnected);
    (StatusCode::OK, Json(json!({ "status": true })))
}

async fn mock_apps_close(
    State(state): State<MockEngineState>,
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
    (StatusCode::OK, Json(json!({ "status": true })))
}

async fn mock_quit(
    State(state): State<MockEngineState>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if !state.check_auth(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "status": false })));
    }
    state.inner.lock().unwrap().quit_called = true;
    (StatusCode::OK, Json(json!({ "status": true })))
}

async fn spawn_mock_engine() -> (ParsedEngineReady, String, MockEngineState) {
    let token = generate_core_token();
    let spki = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();

    let state = MockEngineState {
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

struct SpyHostControl {
    sensitive_calls: AtomicUsize,
    isolate_calls: AtomicUsize,
    revoke_behavior: Mutex<Result<(), HostControlError>>,
}

impl SpyHostControl {
    fn new() -> Self {
        Self {
            sensitive_calls: AtomicUsize::new(0),
            isolate_calls: AtomicUsize::new(0),
            revoke_behavior: Mutex::new(Ok(())),
        }
    }

    fn with_revoke_result(res: Result<(), HostControlError>) -> Self {
        Self {
            sensitive_calls: AtomicUsize::new(0),
            isolate_calls: AtomicUsize::new(0),
            revoke_behavior: Mutex::new(res),
        }
    }

    fn sensitive_count(&self) -> usize {
        self.sensitive_calls.load(Ordering::SeqCst)
    }

    fn isolate_count(&self) -> usize {
        self.isolate_calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HostControlContract for SpyHostControl {
    async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
        Ok(HostRuntimeStatus::default())
    }

    async fn probe(&self, _allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        Ok(HostRuntimeStatus::default())
    }

    async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        Ok(HostRuntimeStatus::default())
    }

    async fn issue_engine_otp(&self, _client_name: &str) -> Result<EngineOtpTicket, HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        Err(HostControlError::Unsupported)
    }

    async fn submit_engine_pin(&self, _pin: &str, _client_name: &str) -> Result<(), HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        Ok(Vec::new())
    }

    async fn update_client_permission(
        &self,
        _uuid: &str,
        _perm: LinkPulsePermission,
        _always_vdisp: bool,
    ) -> Result<(), HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        let guard = self.revoke_behavior.lock().unwrap();
        match &*guard {
            Ok(()) => Ok(()),
            Err(HostControlError::ClientNotFound(id)) => Err(HostControlError::ClientNotFound(id.clone())),
            Err(HostControlError::Internal(msg)) => Err(HostControlError::Internal(msg.clone())),
            Err(HostControlError::Ipc(msg)) => Err(HostControlError::Ipc(msg.clone())),
            Err(other) => Err(HostControlError::Internal(other.to_string())),
        }
    }

    async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn send_sas(&self) -> Result<(), HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn open_permission_settings(&self, _kind: PermissionKind) -> Result<(), HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn shutdown(&self) -> Result<(), HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn verify_client_permission(
        &self,
        _uuid: &str,
        _expected: LinkPulsePermission,
    ) -> Result<bool, HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        Ok(true)
    }

    async fn isolate_engine(&self, reason: &str) -> Result<HostRuntimeStatus, HostControlError> {
        self.sensitive_calls.fetch_add(1, Ordering::SeqCst);
        self.isolate_calls.fetch_add(1, Ordering::SeqCst);
        let mut st = HostRuntimeStatus::default();
        st.engine_running = false;
        st.allow_remote = false;
        st.degradation = Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure);
        st.summary = reason.to_string();
        Ok(st)
    }
}

fn sample_console_user(session_id: u32, sid: &str) -> PipeClientIdentity {
    PipeClientIdentity {
        pid: 4242,
        user_sid: sid.to_string(),
        session_id,
        integrity_rid: SECURITY_MANDATORY_MEDIUM_RID,
        is_app_container: false,
        is_local_system: false,
        is_administrator: false,
    }
}

fn sample_local_system() -> PipeClientIdentity {
    PipeClientIdentity {
        pid: 500,
        user_sid: LOCAL_SYSTEM_SID.to_string(),
        session_id: 0,
        integrity_rid: SECURITY_MANDATORY_SYSTEM_RID,
        is_app_container: false,
        is_local_system: true,
        is_administrator: true,
    }
}

fn production_source_without_tests(source: &str) -> &str {
    source.split("\n#[cfg(test)]").next().unwrap_or(source)
}

fn extract_function_block<'a>(src: &'a str, fn_marker: &str) -> &'a str {
    let start = src
        .find(fn_marker)
        .unwrap_or_else(|| panic!("expected `{fn_marker}` in source"));
    let body = &src[start..];
    let mut depth = 0usize;
    let mut saw_open = false;
    for (idx, ch) in body.char_indices() {
        match ch {
            '{' => {
                depth += 1;
                saw_open = true;
            }
            '}' => {
                if saw_open {
                    depth -= 1;
                    if depth == 0 {
                        return &body[..=idx];
                    }
                }
            }
            _ => {}
        }
    }
    panic!("unterminated function block for `{fn_marker}`");
}

// ============================================================================
// 1. Named Pipe Sensitive RPC Live Console Session / SID Refresh & Disconnect
// ============================================================================

#[test]
fn pipe_sddl_and_identity_policy_enforce_strict_sid_session_and_privilege_tiers() {
    // Protected DACL + Medium IL + explicit AN/AC denies
    assert!(HOST_CTRL_PIPE_SDDL.starts_with("D:P"));
    assert!(HOST_CTRL_PIPE_SDDL.contains("(D;;GA;;;AN)"));
    assert!(HOST_CTRL_PIPE_SDDL.contains("(D;;GA;;;AC)"));
    assert!(HOST_CTRL_PIPE_SDDL.contains("S:(ML;;NW;;;ME)"));

    // Integrity policy rejects Untrusted, Low, and AppContainer.
    assert!(verify_client_integrity_policy(0x0000, false).is_err());
    assert!(verify_client_integrity_policy(0x1000, false).is_err());
    assert!(verify_client_integrity_policy(SECURITY_MANDATORY_MEDIUM_RID, true).is_err());
    assert!(verify_client_integrity_policy(SECURITY_MANDATORY_MEDIUM_RID, false).is_ok());

    let user_a = sample_console_user(1, "S-1-5-21-1000-2000-3000-1001");
    let policy = PipeAuthPolicy::production_default(Some(1), Some(user_a.user_sid.clone()));
    verify_client_identity_policy(&user_a, &policy).expect("matching console user allowed");
    verify_client_identity_policy(&sample_local_system(), &policy)
        .expect("LocalSystem allowed from Session 0");

    // Cross-session (RDP Session 2 vs console Session 1) rejected
    let mut cross_session = user_a.clone();
    cross_session.session_id = 2;
    assert!(matches!(
        verify_client_identity_policy(&cross_session, &policy),
        Err(HostControlError::PermissionDenied(_))
    ));

    // Non-SYSTEM in Session 0 or invalid session rejected
    let mut session0_user = user_a.clone();
    session0_user.session_id = 0;
    assert!(verify_client_identity_policy(&session0_user, &policy).is_err());
    let detached = PipeAuthPolicy::production_default(
        Some(INVALID_WTS_SESSION_ID),
        Some(user_a.user_sid.clone()),
    );
    assert!(verify_client_identity_policy(&user_a, &detached).is_err());

    // Different user SID in same session rejected
    let user_b = sample_console_user(1, "S-1-5-21-1000-2000-3000-1002");
    assert!(matches!(
        verify_client_identity_policy(&user_b, &policy),
        Err(HostControlError::PermissionDenied(_))
    ));

    // Restricted/untrusted SIDs always rejected
    for restricted in [
        "",
        "invalid",
        "S-1-0-0",
        "S-1-1-0",
        "S-1-5-7",
        "S-1-5-19",
        "S-1-5-20",
        "S-1-5-32-546",
        "S-1-15-2-1",
        "S-1-5-21-1000-2000-3000-501",
    ] {
        assert!(is_disallowed_user_sid(restricted), "must disallow {restricted}");
    }

    // Privilege tier classification & per-method gate
    assert_eq!(
        classify_rpc_method(rpc_methods::SHUTDOWN),
        Some(RpcMethodPrivilege::ServiceAdmin)
    );
    assert_eq!(
        classify_rpc_method(rpc_methods::SEND_SAS),
        Some(RpcMethodPrivilege::SecureAttention)
    );
    assert!(matches!(
        verify_rpc_method_policy(rpc_methods::SHUTDOWN, &user_a, &policy),
        Err(HostControlError::PermissionDenied(_))
    ));
    let mut elevated_admin = user_a.clone();
    elevated_admin.integrity_rid = SECURITY_MANDATORY_HIGH_RID;
    elevated_admin.is_administrator = true;
    verify_rpc_method_policy(rpc_methods::SHUTDOWN, &elevated_admin, &policy)
        .expect("elevated admin allowed shutdown");
}

#[tokio::test]
async fn sensitive_rpcs_refresh_live_console_policy_every_call_and_disconnect_on_mismatch() {
    let sensitive_rpcs: [(&str, Value); 11] = [
        (rpc_methods::SEND_SAS, json!({})),
        (rpc_methods::SET_ALLOW_REMOTE, json!({ "allow": false })),
        (rpc_methods::LIST_CLIENTS, json!({})),
        (
            rpc_methods::UPDATE_CLIENT_PERMISSION,
            json!({
                "uuid": "client-1",
                "permission": LinkPulsePermission::view_only(),
                "always_use_virtual_display": false
            }),
        ),
        (
            RPC_METHOD_VERIFY_CLIENT_PERMISSION,
            json!({
                "uuid": "client-1",
                "permission": LinkPulsePermission::view_only()
            }),
        ),
        (rpc_methods::REVOKE_CLIENT, json!({ "uuid": "client-1" })),
        (rpc_methods::ISSUE_OTP, json!({ "client_name": "Peer" })),
        (
            rpc_methods::SUBMIT_PIN,
            json!({ "pin": "1234", "client_name": "Peer" }),
        ),
        (rpc_methods::DISCONNECT_SESSION, json!({ "uuid": null })),
        (rpc_methods::SHUTDOWN, json!({})),
        (RPC_METHOD_ISOLATE_ENGINE, json!({ "reason": "test" })),
    ];

    let mismatch_scenarios: [(&str, PipeAuthPolicy); 3] = [
        (
            "fast_user_switch_session_2",
            PipeAuthPolicy::production_default(
                Some(2),
                Some("S-1-5-21-1000-2000-3000-1002".to_string()),
            ),
        ),
        (
            "same_session_user_sid_mismatch",
            PipeAuthPolicy::production_default(
                Some(1),
                Some("S-1-5-21-1000-2000-3000-1002".to_string()),
            ),
        ),
        (
            "console_detached",
            PipeAuthPolicy::production_default(None, None),
        ),
    ];

    for (scenario, mismatched_policy) in mismatch_scenarios {
        for (method, params) in &sensitive_rpcs {
            let spy = Arc::new(SpyHostControl::new());
            let handler: Arc<dyn HostControlContract> = spy.clone();

            // Even an elevated Administrator in Session 1 MUST be rejected & disconnected once
            // the active physical console session or user SID no longer matches.
            let mut caller = sample_console_user(1, "S-1-5-21-1000-2000-3000-1001");
            caller.integrity_rid = SECURITY_MANDATORY_HIGH_RID;
            caller.is_administrator = true;

            let initial_policy =
                PipeAuthPolicy::production_default(Some(1), Some(caller.user_sid.clone()));
            let live_policy = Arc::new(Mutex::new(initial_policy.clone()));
            let refreshes = Arc::new(AtomicUsize::new(0));

            let policy_srv = Arc::clone(&live_policy);
            let refreshes_srv = Arc::clone(&refreshes);
            let (server_io, mut client_io) = tokio::io::duplex(16 * 1024);
            let server_task = tokio::spawn(serve_rpc_stream_with_live_policy(
                server_io,
                handler,
                caller,
                move || {
                    refreshes_srv.fetch_add(1, Ordering::SeqCst);
                    policy_srv.lock().unwrap().clone()
                },
                MAX_RPC_FRAME_BYTES,
                Duration::from_secs(5),
            ));

            // 1. Initial call while console session + SID match succeeds (refresh #1).
            let st: HostRuntimeStatus =
                call_rpc_stream(&mut client_io, rpc_methods::GET_STATUS, json!({}))
                    .await
                    .expect("initial get_status must succeed");
            assert_eq!(st.contract_version, HOST_CONTRACT_VERSION);
            assert_eq!(refreshes.load(Ordering::SeqCst), 1);

            // 2. Flip live console policy to mismatch scenario.
            *live_policy.lock().unwrap() = mismatched_policy.clone();

            // 3. Sensitive RPC on the SAME connection MUST refresh policy (refresh #2), fail
            //    with PermissionDenied, NEVER reach the handler, and disconnect immediately!
            let err = call_rpc_stream::<_, Value>(&mut client_io, method, params.clone())
                .await
                .expect_err(&format!(
                    "[{scenario}][{method}] sensitive RPC MUST be rejected on session/SID mismatch"
                ));
            assert!(
                matches!(err, HostControlError::PermissionDenied(_)),
                "[{scenario}][{method}] expected PermissionDenied, got {err:?}"
            );
            assert_eq!(
                refreshes.load(Ordering::SeqCst),
                2,
                "[{scenario}][{method}] policy provider must refresh before EVERY RPC"
            );
            assert_eq!(
                spy.sensitive_count(),
                0,
                "[{scenario}][{method}] underlying handler MUST NOT run on mismatch"
            );

            tokio::time::timeout(Duration::from_millis(500), server_task)
                .await
                .expect(&format!(
                    "[{scenario}][{method}] server MUST disconnect stream immediately"
                ))
                .unwrap();

            // 4. Even if the console later returns to Session 1 / User A, the disconnected stream
            //    cannot be reused.
            *live_policy.lock().unwrap() = initial_policy;
            let reuse_err =
                call_rpc_stream::<_, Value>(&mut client_io, rpc_methods::GET_STATUS, json!({}))
                    .await
                    .expect_err("disconnected stream must reject reuse");
            assert!(
                matches!(reuse_err, HostControlError::Ipc(_)),
                "[{scenario}][{method}] expected Ipc error on dead stream, got {reuse_err:?}"
            );
        }
    }
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn real_windows_named_pipe_refreshes_session_sid_per_rpc_and_disconnects_on_mismatch() {
    use linkpulse_host_win::pipe_ipc::{
        current_process_user_sid, resolve_runtime_pipe_auth_policy,
        serve_named_pipe_with_policy_provider, PipeRpcClient, MAX_CONCURRENT_PIPE_CONNECTIONS,
    };
    use tokio::net::windows::named_pipe::ClientOptions;
    use tokio::sync::watch;

    let (ready, token, mock_state) = spawn_mock_engine().await;
    let tmp = std::env::temp_dir().join(format!("lp-plat-sec-pipe-{}", Uuid::new_v4()));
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
    let active_sid = initial_policy
        .active_console_session_id
        .expect("Windows test host must have an active console session");
    let my_sid = current_process_user_sid().expect("current process user SID");
    assert!(my_sid.starts_with("S-1-"));
    assert!(!is_disallowed_user_sid(&my_sid));

    let live_policy = Arc::new(Mutex::new(initial_policy.clone()));
    let pipe_name = format!(
        r"\\.\pipe\LinkPulse.PlatSec.{}",
        Uuid::new_v4().simple()
    );
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let pipe_for_srv = pipe_name.clone();
    let policy_for_srv = Arc::clone(&live_policy);

    let server_task = tokio::spawn(async move {
        serve_named_pipe_with_policy_provider(
            pipe_for_srv,
            HOST_CTRL_PIPE_SDDL.to_string(),
            handler,
            shutdown_rx,
            MAX_CONCURRENT_PIPE_CONNECTIONS,
            MAX_RPC_FRAME_BYTES,
            Duration::from_secs(5),
            move || policy_for_srv.lock().unwrap().clone(),
        )
        .await
    });

    tokio::time::sleep(Duration::from_millis(80)).await;

    // Open a single long-lived Named Pipe connection.
    let mut pipe = ClientOptions::new()
        .open(&pipe_name)
        .expect("open Windows Named Pipe");

    // 1. Authorized sensitive RPC succeeds before user switch.
    let clients: Vec<PairedEngineClient> =
        call_rpc_stream(&mut pipe, rpc_methods::LIST_CLIENTS, json!({}))
            .await
            .expect("list_clients must succeed on active console session");
    assert_eq!(clients.len(), 1);

    // 2. Simulate same-session User SID mismatch (or session switch).
    *live_policy.lock().unwrap() = PipeAuthPolicy::production_default(
        Some(active_sid),
        Some("S-1-5-21-9999999999-8888888888-7777777777-1099".to_string()),
    );

    // 3. Sensitive RPC on the same pipe MUST fail with PermissionDenied, leave engine running,
    //    and disconnect the pipe immediately.
    let err = call_rpc_stream::<_, Value>(
        &mut pipe,
        rpc_methods::SET_ALLOW_REMOTE,
        json!({ "allow": false }),
    )
    .await
    .expect_err("SID mismatch on long-lived Named Pipe MUST reject sensitive RPC");
    assert!(matches!(err, HostControlError::PermissionDenied(_)));
    assert!(
        !mock_state.inner.lock().unwrap().quit_called,
        "rejected RPC must not touch underlying engine"
    );

    // 4. Restore policy; old pipe handle is already dead and cannot be reused.
    *live_policy.lock().unwrap() = initial_policy;
    let dead_err = call_rpc_stream::<_, Value>(&mut pipe, rpc_methods::GET_STATUS, json!({}))
        .await
        .expect_err("disconnected Named Pipe must fail reuse");
    assert!(matches!(dead_err, HostControlError::Ipc(_)));

    // 5. Fresh connection succeeds cleanly.
    let fresh = PipeRpcClient::new(&pipe_name);
    let st: HostRuntimeStatus = fresh
        .call(rpc_methods::GET_STATUS, json!({}))
        .await
        .expect("fresh Named Pipe connection should succeed");
    assert!(st.engine_running);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), server_task).await;
    let _ = std::fs::remove_dir_all(&tmp);
}

// ============================================================================
// 2. Dual Launch Paths: No Release Env Token Escape Hatch (Source + Runtime)
// ============================================================================

#[test]
fn dual_launch_paths_forbid_release_env_token_escape_hatch_in_source_and_policy() {
    // 1. Runtime policy invariant: release builds (`is_debug_build = false`) ALWAYS return false.
    assert!(!resolve_legacy_env_token_policy(false, false));
    assert!(!resolve_legacy_env_token_policy(false, true));
    assert!(!resolve_legacy_env_token_policy(true, false));
    assert!(resolve_legacy_env_token_policy(true, true));

    // 2. Hardened child environment block strips LINKPULSE_CORE_TOKEN and injects token file.
    let data_dir = Path::new(r"C:\ProgramData\LinkPulse\engine");
    let token_file = Path::new(r"C:\ProgramData\LinkPulse\engine\.core-token-abc.secret");
    let block = build_engine_child_environment_block(data_dir, token_file, 9876);
    assert!(block.len() >= 2 && block[block.len() - 1] == 0 && block[block.len() - 2] == 0);
    let entries: Vec<String> = block
        .split(|&w| w == 0)
        .filter(|s| !s.is_empty())
        .map(String::from_utf16_lossy)
        .collect();
    assert!(
        !entries
            .iter()
            .any(|e| e.to_ascii_uppercase().starts_with(&format!("{ENV_CORE_TOKEN}="))),
        "hardened child env block must NEVER contain {ENV_CORE_TOKEN}="
    );
    assert!(entries
        .iter()
        .any(|e| e == &format!("{ENV_CORE_TOKEN_FILE}={}", token_file.display())));
    assert!(entries.iter().any(|e| e == &format!("{ENV_PARENT_PID}=9876")));
    assert!(entries
        .iter()
        .any(|e| e == &format!("{ENV_ENGINE_DATA_DIR}={}", data_dir.display())));

    // 3. Protected token file SDDL & stdin token framing.
    assert_eq!(build_token_file_sddl(None), "D:P(A;;FA;;;SY)");
    assert_eq!(build_token_file_sddl(Some(LOCAL_SYSTEM_SID)), "D:P(A;;FA;;;SY)");
    assert_eq!(
        build_token_file_sddl(Some("S-1-5-21-1-2-3-1001")),
        "D:P(A;;FA;;;SY)(A;;FA;;;S-1-5-21-1-2-3-1001)"
    );
    assert_eq!(
        format_stdin_token_line("deadbeef"),
        "LINKPULSE_CORE_TOKEN=deadbeef\n"
    );

    // 4. Static source audit of `crates/linkpulse-host-win/src/engine_proc.rs` (non-test code):
    //    verify BOTH `spawn_engine_direct` and `spawn_engine_session_0_handles` (plus
    //    `spawn_engine_detached` and `allow_legacy_env_token_fallback`) contain ZERO
    //    `LINKPULSE_CORE_TOKEN` env escape hatch under `#[cfg(not(debug_assertions))]`.
    let engine_proc_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/engine_proc.rs");
    let full_src = std::fs::read_to_string(&engine_proc_path)
        .expect("crates/linkpulse-host-win/src/engine_proc.rs must exist");
    let prod_src = production_source_without_tests(&full_src);

    // 4a. Debug escape-hatch env constant MUST be gated with `#[cfg(debug_assertions)]`.
    let dev_const_pos = prod_src
        .find("pub const ENV_DEV_ALLOW_LEGACY_ENV_TOKEN")
        .expect("ENV_DEV_ALLOW_LEGACY_ENV_TOKEN constant must exist");
    let prefix_before_dev_const = &prod_src[dev_const_pos.saturating_sub(120)..dev_const_pos];
    assert!(
        prefix_before_dev_const.contains("#[cfg(debug_assertions)]"),
        "ENV_DEV_ALLOW_LEGACY_ENV_TOKEN must be strictly gated under #[cfg(debug_assertions)]"
    );

    // 4b. `allow_legacy_env_token_fallback` under `not(debug_assertions)` must hardcode `(false, false)`.
    let fallback_fn = extract_function_block(prod_src, "pub fn allow_legacy_env_token_fallback()");
    let release_arm_start = fallback_fn
        .find("#[cfg(not(debug_assertions))]")
        .expect("allow_legacy_env_token_fallback must define #[cfg(not(debug_assertions))] arm");
    let release_arm = &fallback_fn[release_arm_start..];
    assert!(
        release_arm.contains("resolve_legacy_env_token_policy(false, false)"),
        "release arm of allow_legacy_env_token_fallback must unconditionally return false"
    );
    assert!(
        !release_arm.contains("non_empty_env") && !release_arm.contains("std::env::var"),
        "release arm of allow_legacy_env_token_fallback must NEVER read environment variables"
    );

    // 4c. Direct launch path (`spawn_engine_direct`):
    //     - Must unconditionally call `cmd.env_remove(ENV_CORE_TOKEN)`.
    //     - Any `cmd.env(ENV_CORE_TOKEN, ...)` MUST be immediately under `#[cfg(debug_assertions)]`.
    //     - Must have explicit `#[cfg(not(debug_assertions))]` ignoring `legacy_env_token`.
    let direct_fn = extract_function_block(prod_src, "async fn spawn_engine_direct(");
    assert!(
        direct_fn.contains("cmd.env_remove(ENV_CORE_TOKEN)"),
        "spawn_engine_direct must unconditionally strip LINKPULSE_CORE_TOKEN from child env"
    );
    assert!(
        direct_fn.contains("#[cfg(not(debug_assertions))]"),
        "spawn_engine_direct must have an explicit #[cfg(not(debug_assertions))] release guard"
    );
    for (idx, _) in direct_fn.match_indices("cmd.env(ENV_CORE_TOKEN") {
        let guard_window = &direct_fn[idx.saturating_sub(90)..idx];
        assert!(
            guard_window.contains("#[cfg(debug_assertions)]")
                && !guard_window.contains("#[cfg(not(debug_assertions))]"),
            "direct launch cmd.env(ENV_CORE_TOKEN, ...) must ONLY compile under #[cfg(debug_assertions)]"
        );
    }
    let direct_release_idx = direct_fn.find("#[cfg(not(debug_assertions))]").unwrap();
    let direct_release_tail = &direct_fn[direct_release_idx..direct_release_idx + 120];
    assert!(
        !direct_release_tail.contains("cmd.env(ENV_CORE_TOKEN"),
        "direct launch release branch must NEVER inject ENV_CORE_TOKEN"
    );

    // 4d. Session 0 launch path (`spawn_engine_session_0_handles`):
    //     - Must have an explicit `#[cfg(not(debug_assertions))]` branch calling
    //       `build_engine_child_environment_block(...)` (which strips `ENV_CORE_TOKEN`).
    //     - Any `(ENV_CORE_TOKEN, token)` in env block builder MUST be inside `#[cfg(debug_assertions)]`.
    let session0_fn = extract_function_block(prod_src, "fn spawn_engine_session_0_handles(");
    assert!(
        session0_fn.contains("#[cfg(not(debug_assertions))]"),
        "spawn_engine_session_0_handles must define an explicit #[cfg(not(debug_assertions))] arm"
    );
    let s0_release_idx = session0_fn.find("#[cfg(not(debug_assertions))]").unwrap();
    let s0_release_arm = &session0_fn[s0_release_idx..s0_release_idx + 220];
    assert!(
        s0_release_arm.contains("build_engine_child_environment_block("),
        "Session 0 release arm must unconditionally use build_engine_child_environment_block"
    );
    assert!(
        !s0_release_arm.contains("ENV_CORE_TOKEN"),
        "Session 0 release arm must NEVER reference or set ENV_CORE_TOKEN"
    );
    for (idx, _) in session0_fn.match_indices("(ENV_CORE_TOKEN,") {
        let guard_window = &session0_fn[idx.saturating_sub(400)..idx];
        assert!(
            guard_window.contains("#[cfg(debug_assertions)]") && idx < s0_release_idx,
            "Session 0 (ENV_CORE_TOKEN, ...) override must ONLY exist under #[cfg(debug_assertions)]"
        );
    }

    // 4e. Caller retry logic (`spawn_engine_detached`):
    //     BOTH Session 0 and direct legacy retry paths calling `allow_legacy_env_token_fallback()`
    //     MUST be strictly gated under `#[cfg(debug_assertions)]`.
    let detached_fn = extract_function_block(prod_src, "async fn spawn_engine_detached(");
    let fallback_calls: Vec<usize> = detached_fn
        .match_indices("allow_legacy_env_token_fallback()")
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        fallback_calls.len(),
        2,
        "expected exactly 2 debug-gated retry hooks (Session 0 + direct) in spawn_engine_detached"
    );
    for idx in fallback_calls {
        let guard_window = &detached_fn[idx.saturating_sub(80)..idx];
        assert!(
            guard_window.contains("#[cfg(debug_assertions)]"),
            "every allow_legacy_env_token_fallback() call in spawn_engine_detached must be #[cfg(debug_assertions)] gated"
        );
    }

    // 4f. Ensure `build_engine_child_environment_block` unconditionally passes `&[ENV_CORE_TOKEN]` to removals.
    let child_env_fn = extract_function_block(prod_src, "pub fn build_engine_child_environment_block(");
    assert!(
        child_env_fn.contains("&[ENV_CORE_TOKEN]"),
        "build_engine_child_environment_block must unconditionally strip ENV_CORE_TOKEN"
    );
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn direct_launch_uses_stdin_and_acl_token_file_and_fails_closed_on_legacy_env_only_engine() {
    let tmp = std::env::temp_dir().join(format!("lp-plat-sec-launch-{}", Uuid::new_v4()));
    let data_dir = tmp.join("engine");
    let log_dir = tmp.join("logs");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&log_dir).unwrap();

    // Legacy env-only engine exits immediately because LINKPULSE_CORE_TOKEN is stripped from env.
    let legacy_cmd = tmp.join("legacy-env-only.cmd");
    std::fs::write(
        &legacy_cmd,
        "@echo off\r\nif not defined LINKPULSE_CORE_TOKEN exit /b 9\r\necho LINKPULSE_CORE_READY {\"port\":1,\"pid\":1}\r\n",
    )
    .unwrap();

    let mgr = EngineProcessManager::new(EngineProcessConfig {
        binary_path: Some(legacy_cmd),
        data_dir: data_dir.clone(),
        log_dir: log_dir.clone(),
        run_in_session_0_service: false,
        ready_timeout: Duration::from_secs(5),
        ..Default::default()
    });

    let err = mgr
        .set_allow_remote(true)
        .await
        .expect_err("legacy env-only engine must fail closed without env token fallback");
    assert!(matches!(err, HostControlError::Unavailable(_)));

    let status = mgr.status().await.expect("status");
    assert!(!status.engine_running);
    assert_eq!(
        status.degradation,
        Some(HostDegradationCode::EngineUpgradeRequired)
    );

    // Ephemeral secret file must have been wiped and unlinked even on startup failure.
    let leftover: Vec<_> = std::fs::read_dir(&data_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".core-token-"))
        .collect();
    assert!(
        leftover.is_empty(),
        "ephemeral token file must be cleaned up after failed launch: {leftover:?}"
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

// ============================================================================
// 3. Revoke Failure Fail-Closed Engine Isolation
// ============================================================================

#[tokio::test]
async fn revoke_failure_modes_isolate_engine_with_engine_isolated_after_revoke_failure() {
    let cases: [(&str, fn(&mut MockEngineInner)); 5] = [
        ("disconnect_500", |m| m.fail_disconnect = true),
        ("unpair_500", |m| m.fail_unpair = true),
        ("unpair_lies_client_remains", |m| m.lie_on_unpair = true),
        ("readback_missing_named_certs", |m| {
            m.lie_on_unpair = true;
            m.list_clients_override = Some(json!({ "status": true }));
        }),
        ("readback_missing_perm_field", |m| {
            m.lie_on_unpair = true;
            m.list_clients_override = Some(json!({
                "status": true,
                "named_certs": [{ "uuid": "other-peer", "name": "Other" }]
            }));
        }),
    ];

    for (label, configure) in cases {
        let (ready, token, mock_state) = spawn_mock_engine().await;
        configure(&mut mock_state.inner.lock().unwrap());

        let tmp = std::env::temp_dir().join(format!("lp-plat-sec-iso-{label}-{}", Uuid::new_v4()));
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
            .expect_err(&format!("[{label}] revoke failure MUST error and isolate engine"));
        assert!(
            matches!(err, HostControlError::Internal(ref m) if m.contains("EngineIsolatedAfterRevokeFailure")),
            "[{label}] expected Internal(EngineIsolatedAfterRevokeFailure), got {err:?}"
        );

        let st = ctrl.status().await.expect("status after isolation");
        assert!(!st.engine_running, "[{label}] engine must be stopped");
        assert!(!st.allow_remote, "[{label}] allow_remote must be false");
        assert_eq!(
            st.degradation,
            Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure),
            "[{label}] must surface EngineIsolatedAfterRevokeFailure"
        );
        assert!(
            mock_state.inner.lock().unwrap().quit_called,
            "[{label}] engine /api/quit must be invoked during isolation"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    // Confirmed ClientNotFound (peer absent on unpair AND read-back) MUST NOT isolate engine.
    let (ready, token, mock_state) = spawn_mock_engine().await;
    let tmp = std::env::temp_dir().join(format!("lp-plat-sec-notfound-{}", Uuid::new_v4()));
    let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
        binary_path: None,
        data_dir: tmp.join("engine"),
        log_dir: tmp.join("logs"),
        run_in_session_0_service: false,
        ..Default::default()
    }));
    manager.attach_external_engine(ready, token).await.unwrap();
    let ctrl = ServiceHostController::new(Arc::clone(&manager));

    assert!(matches!(
        ctrl.revoke_client("unknown-uuid").await,
        Err(HostControlError::ClientNotFound(_))
    ));
    let st = ctrl.status().await.expect("status after ClientNotFound");
    assert!(st.engine_running, "ClientNotFound must NOT isolate healthy engine");
    assert!(!mock_state.inner.lock().unwrap().quit_called);
    let _ = std::fs::remove_dir_all(&tmp);

    // Wrapper `revoke_client_with_fail_closed_isolation`: isolates on IPC/internal failure,
    // preserves ClientNotFound without isolation.
    let spy_fail = SpyHostControl::with_revoke_result(Err(HostControlError::Ipc(
        "pipe broken".to_string(),
    )));
    let wrapper_err = revoke_client_with_fail_closed_isolation(&spy_fail, "client-1")
        .await
        .expect_err("wrapper must fail closed on IPC error");
    assert!(matches!(
        wrapper_err,
        HostControlError::Internal(ref msg) if msg.contains("EngineIsolatedAfterRevokeFailure")
    ));
    assert_eq!(spy_fail.isolate_count(), 1);

    let spy_not_found = SpyHostControl::with_revoke_result(Err(HostControlError::ClientNotFound(
        "ghost".to_string(),
    )));
    assert!(matches!(
        revoke_client_with_fail_closed_isolation(&spy_not_found, "ghost").await,
        Err(HostControlError::ClientNotFound(_))
    ));
    assert_eq!(spy_not_found.isolate_count(), 0);
}

// ============================================================================
// 4. Strict Client List Parsing (Fail-Closed)
// ============================================================================

#[test]
fn strict_parse_clients_list_json_rejects_malformed_missing_and_ambiguous_payloads() {
    let invalid_cases = [
        ("invalid_json", "{not-json"),
        ("array_root", "[]"),
        ("null_root", "null"),
        ("status_false_bool", r#"{"status":false,"named_certs":[]}"#),
        ("status_false_string", r#"{"status":"false","named_certs":[]}"#),
        ("status_number", r#"{"status":1,"named_certs":[]}"#),
        ("missing_named_certs", r#"{"status":true}"#),
        ("null_named_certs", r#"{"status":true,"named_certs":null}"#),
        ("object_named_certs", r#"{"status":true,"named_certs":{}}"#),
        ("non_object_entry", r#"{"status":true,"named_certs":[null]}"#),
        ("missing_uuid", r#"{"status":true,"named_certs":[{"name":"Mac","perm":1}]}"#),
        ("blank_uuid", r#"{"status":true,"named_certs":[{"uuid":"   ","name":"Mac","perm":1}]}"#),
        (
            "duplicate_uuid_case_insensitive",
            r#"{"status":true,"named_certs":[{"uuid":"AbC-1","perm":1},{"uuid":"abc-1","perm":1}]}"#,
        ),
        (
            "missing_perm_must_not_default_view_only",
            r#"{"status":true,"named_certs":[{"uuid":"c1","name":"Mac"}]}"#,
        ),
        ("null_perm", r#"{"status":true,"named_certs":[{"uuid":"c1","perm":null}]}"#),
        ("string_perm", r#"{"status":true,"named_certs":[{"uuid":"c1","perm":"1"}]}"#),
        ("negative_perm", r#"{"status":true,"named_certs":[{"uuid":"c1","perm":-1}]}"#),
        ("float_perm", r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1.5}]}"#),
        (
            "overflow_u32_perm",
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":4294967296}]}"#,
        ),
        (
            "invalid_name_type",
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1,"name":123}]}"#,
        ),
        (
            "invalid_vdisp_type",
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1,"always_use_virtual_display":"true"}]}"#,
        ),
        (
            "invalid_connected_type",
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1,"connected":1}]}"#,
        ),
        (
            "invalid_spki_type",
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1,"spki_sha256":false}]}"#,
        ),
        (
            "invalid_paired_at_type",
            r#"{"status":true,"named_certs":[{"uuid":"c1","perm":1,"paired_at":12345}]}"#,
        ),
    ];

    for (label, raw) in invalid_cases {
        let err = parse_clients_list_json(raw)
            .expect_err(&format!("[{label}] parse_clients_list_json MUST fail closed: {raw}"));
        assert!(
            matches!(err, WinHostError::ApolloApiError(_)),
            "[{label}] expected WinHostError::ApolloApiError, got {err:?}"
        );
    }

    // Valid empty list succeeds explicitly.
    let empty = parse_clients_list_json(r#"{"status":true,"named_certs":[]}"#)
        .expect("explicit empty named_certs is valid");
    assert!(empty.is_empty());

    // Valid entry decodes exact permission bits & metadata.
    let vo_bits = LinkPulsePermission::view_only().to_apollo_bits();
    let valid_json = json!({
        "status": true,
        "named_certs": [{
            "uuid": "peer-vo",
            "name": "iPad Viewer",
            "perm": vo_bits,
            "always_use_virtual_display": true,
            "connected": true,
            "spki_sha256": "spki-1234"
        }]
    })
    .to_string();
    let parsed = parse_clients_list_json(&valid_json).expect("valid client list must parse");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].uuid, "peer-vo");
    assert_eq!(parsed[0].name, "iPad Viewer");
    assert_eq!(parsed[0].permission, LinkPulsePermission::view_only());
    assert!(parsed[0].always_use_virtual_display);
    assert!(parsed[0].connected);
    assert_eq!(parsed[0].spki_sha256.as_deref(), Some("spki-1234"));
}

#[tokio::test]
async fn permission_readback_gate_fails_closed_on_ignored_write_or_malformed_clients_list() {
    let (ready, token, mock_state) = spawn_mock_engine().await;
    let tmp = std::env::temp_dir().join(format!("lp-plat-sec-perm-{}", Uuid::new_v4()));
    let manager = Arc::new(EngineProcessManager::new(EngineProcessConfig {
        binary_path: None,
        data_dir: tmp.join("engine"),
        log_dir: tmp.join("logs"),
        run_in_session_0_service: false,
        ..Default::default()
    }));
    manager.attach_external_engine(ready, token).await.unwrap();
    let ctrl = ServiceHostController::new(Arc::clone(&manager));

    // Stubborn engine ignoring write fails read-back verification.
    mock_state.inner.lock().unwrap().ignore_permission_updates = true;
    assert!(matches!(
        enforce_client_permission_with_readback(
            &ctrl,
            "client-1",
            LinkPulsePermission::view_only(),
            false,
        )
        .await,
        Err(HostControlError::Internal(_))
    ));
    mock_state.inner.lock().unwrap().ignore_permission_updates = false;

    // Missing `perm` field in `/api/clients/list` MUST NOT falsely verify as `view_only`.
    mock_state.inner.lock().unwrap().list_clients_override = Some(json!({
        "status": true,
        "named_certs": [{
            "uuid": "client-1",
            "name": "Primary MacBook"
        }]
    }));
    assert!(matches!(
        ctrl.verify_client_permission("client-1", LinkPulsePermission::view_only())
            .await,
        Err(HostControlError::Internal(_))
    ));
    assert!(matches!(
        ctrl.update_client_permission("client-1", LinkPulsePermission::view_only(), false)
            .await,
        Err(HostControlError::Internal(_))
    ));

    let _ = std::fs::remove_dir_all(&tmp);
}

// ============================================================================
// 5. Windows NSIS Installer Honesty & Secure Opt-In Defaults
// ============================================================================

#[test]
fn installer_nsi_forbids_microsoft_signed_or_whql_misrepresentation_and_leaves_sudovda_unchecked() {
    let nsi_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/windows/installer.nsi");
    let nsi = std::fs::read_to_string(&nsi_path)
        .expect("scripts/windows/installer.nsi must exist");
    let nsi_lower = nsi.to_ascii_lowercase();

    // 1. Strictly forbid any "微软签名" / "WHQL" / "Microsoft-signed" misrepresentation.
    for forbidden in [
        "微软签名",
        "微软官方签名",
        "微软数字签名",
        "微软认证",
        "whql",
        "microsoft-signed",
        "microsoft signed",
    ] {
        assert!(
            !nsi_lower.contains(forbidden),
            "installer.nsi MUST NOT contain misleading `{forbidden}` claim"
        );
    }

    // Any occurrence of "signed by microsoft" must be explicitly negated (e.g. "NOT signed by Microsoft").
    for (idx, _) in nsi_lower.match_indices("signed by microsoft") {
        let prefix = &nsi_lower[idx.saturating_sub(12)..idx];
        assert!(
            prefix.contains("not "),
            "installer.nsi contains unnegated 'signed by microsoft' near byte {idx}"
        );
    }

    // 2. SudoVDA MUST be optional & unchecked by default (`Section /o ... SEC_SUDOVDA`)
    //    and transparently disclose the `CN=sudovda@su.mk` self-signed certificate.
    let sudovda_section_line = nsi
        .lines()
        .find(|line| line.contains("SEC_SUDOVDA") && line.trim_start().starts_with("Section"))
        .expect("installer.nsi must define a Section for SEC_SUDOVDA");
    assert!(
        sudovda_section_line.trim_start().starts_with("Section /o "),
        "SEC_SUDOVDA MUST use `Section /o` so SudoVDA is UNCHECKED by default, got: {sudovda_section_line}"
    );
    assert!(
        sudovda_section_line.contains("CN=sudovda@su.mk") && sudovda_section_line.contains("自签"),
        "SEC_SUDOVDA label must transparently disclose CN=sudovda@su.mk self-signed cert, got: {sudovda_section_line}"
    );
    assert!(
        nsi.contains("默认不勾选"),
        "installer.nsi UI copy must state that SudoVDA is unchecked by default"
    );

    // 3. Ordering invariant: SudoVDA optional install runs BEFORE starting LinkPulseService.
    let sudovda_pos = nsi
        .find("SEC_SUDOVDA")
        .expect("SEC_SUDOVDA must exist");
    let start_svc_pos = nsi
        .find("Section \"-StartLinkPulseService\"")
        .expect("-StartLinkPulseService post-install section must exist");
    assert!(
        sudovda_pos < start_svc_pos,
        "SEC_SUDOVDA must run BEFORE starting LinkPulseService"
    );

    // 4. Firewall least-privilege defaults: private/domain by default; public LAN opt-in (`Section /o`).
    assert!(nsi.contains("profile=private,domain"));
    let pub_fw_line = nsi
        .lines()
        .find(|line| line.contains("SEC_PUBLIC_LAN_FW") && line.trim_start().starts_with("Section"))
        .expect("installer.nsi must define SEC_PUBLIC_LAN_FW");
    assert!(
        pub_fw_line.trim_start().starts_with("Section /o "),
        "SEC_PUBLIC_LAN_FW must be unchecked by default (`Section /o`)"
    );

    // 5. Uninstaller cleans up imported SudoVDA certs via `--cleanup-sudovda-cert`.
    assert!(nsi.contains("--cleanup-sudovda-cert"));
}
