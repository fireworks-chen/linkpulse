//! Wave 3 Platform Security Regression Suite for `linkpulse-host-mac`.
//!
//! Covers:
//! 1. `MacKeychainVault` never silently falls back to plaintext files on disk (runtime + source audit).
//! 2. Zero `LINKPULSE_CORE_TOKEN` environment-variable fallback in `ProcessEngineSpawner` /
//!    `supervisor.rs` (runtime legacy-engine rejection, 401 single-attempt enforcement, hardened
//!    stdin/`0600` file handoff, and source audit).
//! 3. View-only read-back verification failure (P1 startup + runtime P0->P1 downgrade) and
//!    client permission / revocation read-back anomalies triggering fail-closed isolation
//!    (`HostDegradationCode::EngineIsolatedAfterRevokeFailure`).
//! 4. `gate.rs` and `apps/desktop/src-tauri/tauri.macos.conf.json` minimum macOS version alignment
//!    (`DEFAULT_MIN_MACOS_MAJOR == 25` <-> `"minimumSystemVersion": "25.0"`), plus Intel / Rosetta 2
//!    / Sequoia vs Tahoe boundary enforcement.
//! 5. `scripts/macos/package_and_notarize.sh`, `Info.plist`, and `Entitlements.mac.plist`: forbids
//!    `NSMicrophoneUsageDescription` & microphone entitlements, enforces `LSMinimumSystemVersion >= 25`,
//!    and forbids skipping engine SHA-256 verification on formal release builds.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

use async_trait::async_trait;
use axum::{
    extract::State,
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use linkpulse_core::{HostControlContract, HostControlError};
use linkpulse_host_mac::{
    gate::{
        evaluate_gate, HardwareOsInfo, HostGateDecision, MainDisplayMode,
        DEFAULT_MIN_MACOS_MAJOR, MACOS_TAHOE_DARWIN_MAJOR, MACOS_TAHOE_MARKETING_MAJOR,
        TAURI_MIN_MACOS_SYSTEM_VERSION,
    },
    host_control::{MacHostConfig, MacHostController},
    keychain::{MacKeychainVault, KEYCHAIN_SERVICE_NAME},
    permissions::{verify_view_only_readback, CaptureHealthSnapshot, PermissionSnapshot},
    supervisor::{
        engine_upgrade_required_error, format_stdin_token_line, generate_core_token,
        is_engine_upgrade_required_error, is_strict_token_transport_enabled, EngineSpawner,
        ProcessEngineSpawner, SpawnedEngine, CORE_TOKEN_FILE_ENV_VAR,
    },
    MacPlatformAdapter, NativeVirtualDisplay,
};
use linkpulse_proto::{
    EngineReadyHandshake, HostDegradationCode, HostRuntimeStatus, HostSupportLevel,
    LinkPulsePermission, PairedEngineClient, PermissionKind, DEFAULT_LINKPULSE_HTTPS_PORT,
    DEFAULT_LINKPULSE_HTTP_PORT,
};
use serde_json::{json, Value};
use uuid::Uuid;

// ============================================================================
// Shared Controllable Mock Platform Adapter + Loopback Engine
// ============================================================================

struct MockMacAdapter {
    hw: Mutex<HardwareOsInfo>,
    screen_recording: AtomicBool,
    accessibility: AtomicBool,
    assertions_created: AtomicU32,
    assertions_released: AtomicU32,
}

impl MockMacAdapter {
    fn apple_silicon_26() -> Self {
        Self {
            hw: Mutex::new(HardwareOsInfo {
                arch: "arm64".to_string(),
                is_arm64: true,
                is_rosetta: false,
                os_major: MACOS_TAHOE_MARKETING_MAJOR,
                os_minor: 0,
                os_patch: 0,
                chip_brand: Some("Apple M4 Max".to_string()),
            }),
            screen_recording: AtomicBool::new(true),
            accessibility: AtomicBool::new(true),
            assertions_created: AtomicU32::new(0),
            assertions_released: AtomicU32::new(0),
        }
    }
}

impl MacPlatformAdapter for MockMacAdapter {
    fn probe_system_info(&self) -> HardwareOsInfo {
        self.hw.lock().unwrap().clone()
    }

    fn probe_main_display_mode(&self) -> Option<MainDisplayMode> {
        Some(MainDisplayMode {
            pixel_width: 3456,
            pixel_height: 2234,
            refresh_hz: 120,
        })
    }

    fn preflight_permissions(&self) -> PermissionSnapshot {
        PermissionSnapshot {
            screen_recording: self.screen_recording.load(Ordering::Acquire),
            accessibility: self.accessibility.load(Ordering::Acquire),
        }
    }

    fn request_screen_capture(&self) -> bool {
        self.screen_recording.load(Ordering::Acquire)
    }

    fn request_accessibility(&self) -> bool {
        self.accessibility.load(Ordering::Acquire)
    }

    fn open_permission_settings(&self, _kind: PermissionKind) -> bool {
        true
    }

    fn is_screen_locked(&self) -> bool {
        false
    }

    fn active_display_count(&self) -> u32 {
        1
    }

    fn wake_display(&self) -> bool {
        true
    }

    fn create_display_sleep_assertion(&self, _reason: &str) -> u32 {
        self.assertions_created.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn release_power_assertion(&self, _assertion_id: u32) {
        self.assertions_released.fetch_add(1, Ordering::SeqCst);
    }

    fn virtual_display_available(&self) -> bool {
        false
    }

    fn create_virtual_display(
        &self,
        _width: u32,
        _height: u32,
        _refresh_rate: u32,
        _hidpi: bool,
    ) -> Option<NativeVirtualDisplay> {
        None
    }
}

struct MockMacEngineState {
    expected_token: Mutex<String>,
    view_only_enforced: AtomicBool,
    fail_input_mode: AtomicBool,
    ignore_input_mode_update: AtomicBool,
    ignore_permission_update: AtomicBool,
    fail_revoke: AtomicBool,
    silent_noop_revoke: AtomicBool,
    clients: Mutex<HashMap<String, PairedEngineClient>>,
    clients_list_raw_override: Mutex<Option<String>>,
    call_log: Mutex<Vec<String>>,
}

impl MockMacEngineState {
    fn new() -> Self {
        Self {
            expected_token: Mutex::new(String::new()),
            view_only_enforced: AtomicBool::new(false),
            fail_input_mode: AtomicBool::new(false),
            ignore_input_mode_update: AtomicBool::new(false),
            ignore_permission_update: AtomicBool::new(false),
            fail_revoke: AtomicBool::new(false),
            silent_noop_revoke: AtomicBool::new(false),
            clients: Mutex::new(HashMap::new()),
            clients_list_raw_override: Mutex::new(None),
            call_log: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, item: impl Into<String>) {
        self.call_log.lock().unwrap().push(item.into());
    }
}

fn check_bearer(headers: &HeaderMap, st: &MockMacEngineState) -> Result<(), StatusCode> {
    let expected = st.expected_token.lock().unwrap().clone();
    let got = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if got == format!("Bearer {expected}") {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn mock_health(
    State(st): State<Arc<MockMacEngineState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, StatusCode> {
    check_bearer(&headers, &st)?;
    Ok(Json(json!({
        "ok": true,
        "active_sessions": 1,
        "view_only_enforced": st.view_only_enforced.load(Ordering::Acquire),
        "spki_sha256": "spki-2222222222222222222222222222222222222222222222222222222222222222"
    })))
}

async fn mock_input_mode(
    State(st): State<Arc<MockMacEngineState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    check_bearer(&headers, &st)?;
    if st.fail_input_mode.load(Ordering::Acquire) {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let vo = body
        .get("view_only_enforced")
        .and_then(Value::as_bool)
        .ok_or(StatusCode::BAD_REQUEST)?;
    if !st.ignore_input_mode_update.load(Ordering::Acquire) {
        st.view_only_enforced.store(vo, Ordering::Release);
    }
    st.record(format!("input_mode:{vo}"));
    Ok(Json(json!({ "view_only_enforced": vo })))
}

async fn mock_clients_list(
    State(st): State<Arc<MockMacEngineState>>,
    headers: HeaderMap,
) -> Result<(HeaderMap, String), StatusCode> {
    check_bearer(&headers, &st)?;
    let mut out_headers = HeaderMap::new();
    out_headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    if let Some(raw) = st.clients_list_raw_override.lock().unwrap().clone() {
        return Ok((out_headers, raw));
    }
    let clients: Vec<PairedEngineClient> = st.clients.lock().unwrap().values().cloned().collect();
    let payload = json!({ "clients": clients }).to_string();
    Ok((out_headers, payload))
}

async fn mock_clients_update(
    State(st): State<Arc<MockMacEngineState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    check_bearer(&headers, &st)?;
    let uuid = body
        .get("uuid")
        .and_then(Value::as_str)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let perm_bits = body
        .get("perm")
        .and_then(Value::as_u64)
        .ok_or(StatusCode::BAD_REQUEST)? as u32;
    let always_vdisp = body
        .get("always_use_virtual_display")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut clients = st.clients.lock().unwrap();
    let Some(entry) = clients.get_mut(uuid) else {
        return Err(StatusCode::NOT_FOUND);
    };
    if !st.ignore_permission_update.load(Ordering::Acquire) {
        entry.permission = LinkPulsePermission::from_apollo_bits(perm_bits);
        entry.always_use_virtual_display = always_vdisp;
    }
    Ok(Json(json!({ "ok": true })))
}

async fn mock_clients_revoke(
    State(st): State<Arc<MockMacEngineState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    check_bearer(&headers, &st)?;
    if st.fail_revoke.load(Ordering::Acquire) {
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }
    let uuid = body
        .get("uuid")
        .and_then(Value::as_str)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let mut clients = st.clients.lock().unwrap();
    if st.silent_noop_revoke.load(Ordering::Acquire) {
        if !clients.contains_key(uuid) {
            return Err(StatusCode::NOT_FOUND);
        }
        st.record(format!("revoke_noop:{uuid}"));
        return Ok(Json(json!({ "ok": true })));
    }
    if clients.remove(uuid).is_none() {
        return Err(StatusCode::NOT_FOUND);
    }
    st.record(format!("revoke:{uuid}"));
    Ok(Json(json!({ "ok": true })))
}

async fn mock_disconnect(
    State(st): State<Arc<MockMacEngineState>>,
    headers: HeaderMap,
    Json(_body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    check_bearer(&headers, &st)?;
    st.record("disconnect");
    Ok(Json(json!({ "ok": true })))
}

async fn mock_shutdown(
    State(st): State<Arc<MockMacEngineState>>,
    headers: HeaderMap,
    Json(_body): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    check_bearer(&headers, &st)?;
    st.record("shutdown");
    Ok(Json(json!({ "ok": true })))
}

struct MockMacEngineSpawner {
    state: Arc<MockMacEngineState>,
    fail_upgrade_required: AtomicBool,
}

impl MockMacEngineSpawner {
    fn new() -> Self {
        Self {
            state: Arc::new(MockMacEngineState::new()),
            fail_upgrade_required: AtomicBool::new(false),
        }
    }
}

#[async_trait]
impl EngineSpawner for MockMacEngineSpawner {
    fn is_installed(&self) -> bool {
        true
    }

    async fn spawn(&self, token: &str, _data_dir: &Path) -> Result<SpawnedEngine, HostControlError> {
        if self.fail_upgrade_required.load(Ordering::Acquire) {
            return Err(engine_upgrade_required_error("simulated legacy engine"));
        }
        *self.state.expected_token.lock().unwrap() = token.to_string();

        let app = Router::new()
            .route("/internal/health", get(mock_health))
            .route("/internal/input-mode", post(mock_input_mode))
            .route("/internal/clients/list", get(mock_clients_list))
            .route("/internal/clients/update_permission", post(mock_clients_update))
            .route("/internal/clients/revoke", post(mock_clients_revoke))
            .route("/internal/session/disconnect", post(mock_disconnect))
            .route("/internal/shutdown", post(mock_shutdown))
            .with_state(Arc::clone(&self.state));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| HostControlError::Internal(e.to_string()))?;
        let port = listener
            .local_addr()
            .map_err(|e| HostControlError::Internal(e.to_string()))?
            .port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Ok(SpawnedEngine {
            handshake: EngineReadyHandshake {
                port,
                pid: 55555,
                http_port: DEFAULT_LINKPULSE_HTTP_PORT,
                https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
                spki_sha256: "spki-2222222222222222222222222222222222222222222222222222222222222222"
                    .to_string(),
            },
            child: None,
            stdin_keepalive: None,
        })
    }
}

fn temp_dir(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()))
}

fn production_source_without_tests(source: &str) -> &str {
    source.split("\n#[cfg(test)]").next().unwrap_or(source)
}

fn write_test_script(dir: &Path, name: &str, windows_body: &str, unix_body: &str) -> PathBuf {
    std::fs::create_dir_all(dir).expect("create test script dir");
    #[cfg(windows)]
    {
        let _ = unix_body;
        let path = dir.join(format!("{name}.cmd"));
        std::fs::write(&path, windows_body).expect("write .cmd script");
        path
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = windows_body;
        let path = dir.join(format!("{name}.sh"));
        std::fs::write(&path, unix_body).expect("write .sh script");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod +x script");
        path
    }
}

// ============================================================================
// 1. MacKeychainVault Never Silently Falls Back to Plaintext
// ============================================================================

#[test]
fn mac_keychain_vault_never_silently_falls_back_to_plaintext_files() {
    let dir = temp_dir("lp-mac-sec-keychain");
    let custom_service = format!("{KEYCHAIN_SERVICE_NAME}.sec.{}", Uuid::new_v4().simple());

    let default_vault = MacKeychainVault::new(&dir);
    assert_eq!(default_vault.service_name(), KEYCHAIN_SERVICE_NAME);

    let custom_vault = MacKeychainVault::with_service(custom_service.clone(), Some(dir.clone()));
    assert_eq!(custom_vault.service_name(), custom_service);

    #[cfg(not(target_os = "macos"))]
    {
        use linkpulse_core::{SecretVault, TrustStoreError};

        for vault in [&default_vault, &custom_vault] {
            assert!(matches!(
                vault.set_secret("host_private_key", b"pkcs8-secret-material"),
                Err(TrustStoreError::Vault(_))
            ));
            assert!(matches!(
                vault.get_secret("host_private_key"),
                Err(TrustStoreError::Vault(_))
            ));
            assert!(matches!(
                vault.delete_secret("host_private_key"),
                Err(TrustStoreError::Vault(_))
            ));
        }
    }

    assert!(
        !dir.join("linkpulse_secrets.json").exists(),
        "MacKeychainVault must NEVER write plaintext linkpulse_secrets.json"
    );
    assert!(
        !dir.exists(),
        "MacKeychainVault must NEVER create the ignored fallback directory"
    );

    // Static source audit of `crates/linkpulse-host-mac/src/keychain.rs` (production code only).
    let keychain_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/keychain.rs"),
    )
    .expect("src/keychain.rs must exist");
    let prod_src = production_source_without_tests(&keychain_src);
    assert!(
        !prod_src.contains("FileSecretVault::")
            && !prod_src.contains("FileSecretVault,")
            && !prod_src.contains("FileSecretVault;"),
        "production keychain.rs must never import or instantiate FileSecretVault"
    );
    for line in prod_src.lines() {
        let trimmed = line.trim();
        if trimmed.contains("FileSecretVault") {
            assert!(
                trimmed.starts_with("//") || trimmed.contains("permanently disabled"),
                "unexpected FileSecretVault reference in production keychain.rs: {trimmed}"
            );
        }
    }
    assert!(
        !prod_src.contains("linkpulse_secrets.json"),
        "production keychain.rs must not reference plaintext linkpulse_secrets.json"
    );
    assert!(
        !prod_src.contains("std::fs::write") && !prod_src.contains("OpenOptions"),
        "production keychain.rs must not write secret files to disk"
    );
    assert!(
        prod_src.contains("TrustStoreError::Vault("),
        "production keychain.rs must surface explicit TrustStoreError::Vault on failure"
    );
}

// ============================================================================
// 2. Zero LINKPULSE_CORE_TOKEN Environment Variable Fallback
// ============================================================================

#[tokio::test]
async fn process_spawner_enforces_hardened_token_channel_with_zero_env_fallback() {
    assert!(is_strict_token_transport_enabled());
    assert_eq!(
        format_stdin_token_line("cafe1234"),
        "LINKPULSE_CORE_TOKEN=cafe1234\n"
    );

    // Static source audit: `supervisor.rs` production code must strip LINKPULSE_CORE_TOKEN and
    // must NEVER call `.env("LINKPULSE_CORE_TOKEN", ...)`.
    let sup_src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/supervisor.rs"),
    )
    .expect("src/supervisor.rs must exist");
    let prod_sup = production_source_without_tests(&sup_src);
    assert!(
        prod_sup.contains("env_remove(\"LINKPULSE_CORE_TOKEN\")"),
        "supervisor.rs must strip LINKPULSE_CORE_TOKEN from child environment"
    );
    assert!(
        !prod_sup.contains(".env(\"LINKPULSE_CORE_TOKEN\""),
        "supervisor.rs production code must NEVER inject LINKPULSE_CORE_TOKEN into child env"
    );
    assert!(
        prod_sup.contains("CORE_TOKEN_FILE_ENV_VAR"),
        "supervisor.rs must use ephemeral 0600 LINKPULSE_CORE_TOKEN_FILE channel"
    );

    // Case A: Legacy env-only engine fails closed with ENGINE_UPGRADE_REQUIRED and zero env leak.
    let dir_a = temp_dir("lp-mac-sec-legacy");
    let saw_env_marker = dir_a.join("saw_env.txt");
    let win_legacy = format!(
        "@echo off\r\nif not \"%LINKPULSE_CORE_TOKEN%\"==\"\" (\r\n  echo LEAKED>\"{}\"\r\n  echo LINKPULSE_CORE_READY {{\"port\":1,\"pid\":1,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-x\"}}\r\n  exit /b 0\r\n)\r\nexit /b 42\r\n",
        saw_env_marker.display()
    );
    let unix_legacy = format!(
        "#!/bin/sh\nif [ -n \"$LINKPULSE_CORE_TOKEN\" ]; then\n  echo LEAKED > \"{}\"\n  echo 'LINKPULSE_CORE_READY {{\"port\":1,\"pid\":1,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-x\"}}'\n  exit 0\nfi\nexit 42\n",
        saw_env_marker.display()
    );
    let legacy_bin = write_test_script(&dir_a, "legacy_env_engine", &win_legacy, &unix_legacy);
    let spawner_a = ProcessEngineSpawner::new(dir_a.clone(), Some(legacy_bin));
    let err_a = spawner_a
        .spawn(&generate_core_token(), &dir_a)
        .await
        .err()
        .expect("legacy env-only engine must be refused");
    assert!(
        is_engine_upgrade_required_error(&err_a),
        "expected ENGINE_UPGRADE_REQUIRED, got: {err_a}"
    );
    assert!(
        !saw_env_marker.exists(),
        "ProcessEngineSpawner must NEVER set LINKPULSE_CORE_TOKEN in child env"
    );

    // Case B: Engine that emits READY but returns 401 on /internal/health MUST fail on attempt #1
    //         with ENGINE_UPGRADE_REQUIRED and ZERO env-token retry.
    let listener_401 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_401 = listener_401.local_addr().unwrap().port();
    tokio::spawn(async move {
        let app = Router::new().route("/internal/health", get(|| async { StatusCode::UNAUTHORIZED }));
        let _ = axum::serve(listener_401, app).await;
    });

    let dir_b = temp_dir("lp-mac-sec-401");
    let runs_log = dir_b.join("runs.log");
    let win_401 = format!(
        "@echo off\r\necho RUN>>\"{}\"\r\nif not \"%LINKPULSE_CORE_TOKEN%\"==\"\" echo ENV_LEAK>>\"{}\"\r\necho LINKPULSE_CORE_READY {{\"port\":{port_401},\"pid\":1234,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-401\"}}\r\nping -n 6 127.0.0.1 >nul\r\n",
        runs_log.display(),
        runs_log.display(),
    );
    let unix_401 = format!(
        "#!/bin/sh\necho RUN >> \"{}\"\nif [ -n \"$LINKPULSE_CORE_TOKEN\" ]; then echo ENV_LEAK >> \"{}\"; fi\necho 'LINKPULSE_CORE_READY {{\"port\":{port_401},\"pid\":1234,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-401\"}}'\nsleep 5\n",
        runs_log.display(),
        runs_log.display(),
    );
    let bin_401 = write_test_script(&dir_b, "reject_401_engine", &win_401, &unix_401);
    let spawner_b = ProcessEngineSpawner::new(dir_b.clone(), Some(bin_401));
    let err_b = spawner_b
        .spawn(&generate_core_token(), &dir_b)
        .await
        .err()
        .expect("401 health engine must be rejected");
    assert!(is_engine_upgrade_required_error(&err_b));
    let runs_content = std::fs::read_to_string(&runs_log).unwrap_or_default();
    assert_eq!(
        runs_content.lines().filter(|l| l.trim() == "RUN").count(),
        1,
        "must spawn exactly once with zero env-token fallback retry"
    );
    assert!(!runs_content.contains("ENV_LEAK"));

    // Case C: Hardened engine receiving token over stdin + LINKPULSE_CORE_TOKEN_FILE succeeds,
    //         strips env token, and cleans up the ephemeral token file after READY.
    let token_c = generate_core_token();
    let expected_auth_c = format!("Bearer {token_c}");
    let listener_ok = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port_ok = listener_ok.local_addr().unwrap().port();
    tokio::spawn(async move {
        let app = Router::new()
            .route(
                "/internal/health",
                get(|State(exp): State<String>, headers: HeaderMap| async move {
                    let got = headers
                        .get(AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or_default();
                    if got == exp {
                        Ok(Json(json!({ "ok": true })))
                    } else {
                        Err(StatusCode::UNAUTHORIZED)
                    }
                }),
            )
            .with_state(expected_auth_c);
        let _ = axum::serve(listener_ok, app).await;
    });

    let dir_c = temp_dir("lp-mac-sec-hardened");
    let captured_path = dir_c.join("captured.txt");
    let win_ok = format!(
        "@echo off\r\nif defined LINKPULSE_CORE_TOKEN exit /b 91\r\nif not defined {CORE_TOKEN_FILE_ENV_VAR} exit /b 92\r\nset /p FILE_TOK=<\"%{CORE_TOKEN_FILE_ENV_VAR}%\"\r\nset /p STDIN_LINE=\r\nif not \"%STDIN_LINE%\"==\"LINKPULSE_CORE_TOKEN=%FILE_TOK%\" exit /b 93\r\n>\"{}\" echo %FILE_TOK%\r\necho LINKPULSE_CORE_READY {{\"port\":{port_ok},\"pid\":4321,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-ok\"}}\r\nping -n 6 127.0.0.1 >nul\r\n",
        captured_path.display()
    );
    let unix_ok = format!(
        "#!/bin/sh\nif [ -n \"$LINKPULSE_CORE_TOKEN\" ]; then exit 91; fi\nFILE_TOK=$(cat \"${CORE_TOKEN_FILE_ENV_VAR}\")\nIFS= read -r STDIN_LINE\nif [ \"$STDIN_LINE\" != \"LINKPULSE_CORE_TOKEN=$FILE_TOK\" ]; then exit 93; fi\nprintf '%s' \"$FILE_TOK\" > \"{}\"\necho 'LINKPULSE_CORE_READY {{\"port\":{port_ok},\"pid\":4321,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-ok\"}}'\nsleep 5\n",
        captured_path.display()
    );
    let bin_ok = write_test_script(&dir_c, "hardened_engine", &win_ok, &unix_ok);
    let spawner_c = ProcessEngineSpawner::new(dir_c.clone(), Some(bin_ok));
    let mut spawned = spawner_c
        .spawn(&token_c, &dir_c)
        .await
        .expect("hardened engine using stdin + token file must succeed");
    assert_eq!(
        std::fs::read_to_string(&captured_path)
            .expect("captured token")
            .trim(),
        token_c
    );
    // Ephemeral secret file must already be deleted after handshake.
    let leftover_c: Vec<_> = std::fs::read_dir(dir_c.join("host"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".core-token-"))
        .collect();
    assert!(leftover_c.is_empty());

    drop(spawned.stdin_keepalive.take());
    if let Some(mut child) = spawned.child.take() {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }

    // Controller surfaces EngineUpgradeRequired when spawner reports legacy binary.
    let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
    let mock_spawner = Arc::new(MockMacEngineSpawner::new());
    mock_spawner.fail_upgrade_required.store(true, Ordering::Release);
    let ctrl = MacHostController::with_adapters(
        MacHostConfig::new(temp_dir("lp-mac-sec-upg")),
        adapter,
        mock_spawner,
    );
    let st = ctrl.set_allow_remote(true).await.expect("returns degradation status");
    assert!(!st.engine_running);
    assert_eq!(st.degradation, Some(HostDegradationCode::EngineUpgradeRequired));

    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&dir_c);
}

// ============================================================================
// 3. View-Only Read-Back Failure & Revoke Parse Anomaly -> Fail-Closed Isolation
// ============================================================================

#[tokio::test]
async fn view_only_readback_failure_stops_engine_fail_closed_at_startup_and_runtime() {
    // 1. Direct helper check.
    let mismatched = CaptureHealthSnapshot {
        view_only_enforced: false,
        ..Default::default()
    };
    assert!(verify_view_only_readback(true, &mismatched).is_err());

    // 2. Startup P1 (Accessibility missing) where engine ignores POST /internal/input-mode
    //    so GET /internal/health still returns view_only_enforced=false -> MUST stop fail-closed!
    let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
    adapter.screen_recording.store(true, Ordering::Release);
    adapter.accessibility.store(false, Ordering::Release);

    let spawner = Arc::new(MockMacEngineSpawner::new());
    spawner
        .state
        .ignore_input_mode_update
        .store(true, Ordering::Release);

    let ctrl = MacHostController::with_adapters(
        MacHostConfig::new(temp_dir("lp-mac-sec-vo-startup")),
        adapter.clone(),
        spawner.clone(),
    );
    let err = ctrl
        .set_allow_remote(true)
        .await
        .expect_err("view-only read-back mismatch MUST fail closed");
    assert!(matches!(err, HostControlError::Ipc(ref m) if m.contains("read-back mismatch")));
    let st = ctrl.status().await.expect("status");
    assert!(!st.engine_running);
    assert!(!st.view_only_enforced);
    assert_eq!(adapter.assertions_created.load(Ordering::SeqCst), 0);

    // 3. Runtime P0 -> P1 downgrade when Accessibility is revoked while engine ignores input-mode:
    //    background monitor MUST stop engine fail-closed and release display sleep assertion!
    let adapter2 = Arc::new(MockMacAdapter::apple_silicon_26());
    let spawner2 = Arc::new(MockMacEngineSpawner::new());
    let events: Arc<Mutex<Vec<HostRuntimeStatus>>> = Arc::new(Mutex::new(Vec::new()));
    let events_cb = Arc::clone(&events);

    let cfg2 = MacHostConfig::new(temp_dir("lp-mac-sec-vo-runtime"))
        .with_accessibility_poll_interval(Duration::from_millis(20))
        .with_p0_monitor_interval(Duration::from_millis(20))
        .with_status_callback(Arc::new(move |s| {
            events_cb.lock().unwrap().push(s);
        }));
    let ctrl2 = MacHostController::with_adapters(cfg2, adapter2.clone(), spawner2.clone());
    let started = ctrl2.set_allow_remote(true).await.expect("start p0");
    assert!(started.engine_running);
    assert_eq!(adapter2.assertions_created.load(Ordering::SeqCst), 1);

    spawner2
        .state
        .ignore_input_mode_update
        .store(true, Ordering::Release);
    adapter2.accessibility.store(false, Ordering::Release);

    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if events.lock().unwrap().iter().any(|s| {
                !s.engine_running && s.degradation == Some(HostDegradationCode::EngineNotRunning)
            }) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("monitor must stop engine fail-closed on P0->P1 view-only read-back mismatch");

    assert_eq!(adapter2.assertions_released.load(Ordering::SeqCst), 1);
    ctrl2.shutdown().await.expect("shutdown");
}

#[tokio::test]
async fn revoke_failure_and_malformed_readback_parsing_trigger_fail_closed_isolation() {
    // Part A: Strict client permission read-back rejects missing permission (never defaults to view_only)
    //         and rejects missing `clients` array.
    {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner = Arc::new(MockMacEngineSpawner::new());
        spawner.state.clients.lock().unwrap().insert(
            "peer-1".to_string(),
            PairedEngineClient {
                uuid: "peer-1".to_string(),
                name: "Guest Mac".to_string(),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: None,
                paired_at: None,
            },
        );
        let ctrl = MacHostController::with_adapters(
            MacHostConfig::new(temp_dir("lp-mac-sec-perm-rb")),
            adapter,
            spawner.clone(),
        );
        ctrl.set_allow_remote(true).await.expect("start engine");

        let bad_payloads = [
            json!({ "clients": [{ "uuid": "peer-1", "name": "Guest Mac" }] }).to_string(),
            json!({
                "clients": [{
                    "uuid": "peer-1",
                    "name": "Guest Mac",
                    "permission": LinkPulsePermission::full_control(),
                    "perm": LinkPulsePermission::view_only().to_apollo_bits()
                }]
            })
            .to_string(),
            "{}".to_string(),
            r#"{"clients":null}"#.to_string(),
            "not-json".to_string(),
        ];

        for raw in bad_payloads {
            *spawner.state.clients_list_raw_override.lock().unwrap() = Some(raw.clone());
            assert!(
                matches!(
                    ctrl.verify_client_permission("peer-1", LinkPulsePermission::view_only())
                        .await,
                    Err(HostControlError::Ipc(_))
                ),
                "verify_client_permission must fail closed on payload: {raw}"
            );
            assert!(
                matches!(
                    ctrl.update_client_permission("peer-1", LinkPulsePermission::view_only(), false)
                        .await,
                    Err(HostControlError::Ipc(_))
                ),
                "update_client_permission must fail closed on read-back payload: {raw}"
            );
        }

        ctrl.shutdown().await.expect("shutdown");
    }

    // Part B: Revoke HTTP 500, lying HTTP 200 noop, AND malformed / missing-field post-revoke
    //         read-back responses ALL trigger `EngineIsolatedAfterRevokeFailure`.
    let revoke_cases: Vec<(&str, bool, bool, Option<String>)> = vec![
        ("revoke_http_500", true, false, None),
        ("revoke_lying_200_still_present", false, true, None),
        ("readback_missing_clients_array", false, false, Some("{}".to_string())),
        (
            "readback_clients_not_array",
            false,
            false,
            Some(r#"{"clients":"corrupted"}"#.to_string()),
        ),
        (
            "readback_entry_missing_permission",
            false,
            false,
            Some(
                json!({
                    "clients": [{ "uuid": "other-peer", "name": "Other" }]
                })
                .to_string(),
            ),
        ),
        (
            "readback_duplicate_uuid",
            false,
            false,
            Some(
                json!({
                    "clients": [
                        { "uuid": "dup-1", "name": "A", "permission": LinkPulsePermission::view_only() },
                        { "uuid": "dup-1", "name": "B", "permission": LinkPulsePermission::full_control() }
                    ]
                })
                .to_string(),
            ),
        ),
        (
            "readback_invalid_json",
            false,
            false,
            Some("{truncated-json".to_string()),
        ),
    ];

    for (label, fail_revoke, silent_noop, list_override) in revoke_cases {
        let adapter = Arc::new(MockMacAdapter::apple_silicon_26());
        let spawner = Arc::new(MockMacEngineSpawner::new());
        spawner.state.clients.lock().unwrap().insert(
            "peer-target".to_string(),
            PairedEngineClient {
                uuid: "peer-target".to_string(),
                name: "Revoked Peer".to_string(),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: None,
                paired_at: None,
            },
        );
        spawner.state.fail_revoke.store(fail_revoke, Ordering::Release);
        spawner
            .state
            .silent_noop_revoke
            .store(silent_noop, Ordering::Release);

        let events: Arc<Mutex<Vec<HostRuntimeStatus>>> = Arc::new(Mutex::new(Vec::new()));
        let events_cb = Arc::clone(&events);
        let ctrl: Arc<dyn HostControlContract> = Arc::new(MacHostController::with_adapters(
            MacHostConfig::new(temp_dir(&format!("lp-mac-sec-rev-{label}")))
                .with_status_callback(Arc::new(move |s| {
                    events_cb.lock().unwrap().push(s);
                })),
            adapter.clone(),
            spawner.clone(),
        ));

        ctrl.set_allow_remote(true).await.expect("start engine");
        assert_eq!(adapter.assertions_created.load(Ordering::SeqCst), 1);

        if let Some(raw) = list_override {
            *spawner.state.clients_list_raw_override.lock().unwrap() = Some(raw);
        }

        let err = ctrl
            .revoke_client("peer-target")
            .await
            .expect_err(&format!("[{label}] revoke_client MUST fail and isolate engine"));
        assert!(
            matches!(err, HostControlError::Ipc(_)),
            "[{label}] expected Ipc error, got {err:?}"
        );

        let st = ctrl.status().await.expect("status after isolation");
        assert!(!st.engine_running, "[{label}] engine must be stopped");
        assert!(!st.allow_remote, "[{label}] allow_remote must be false");
        assert_eq!(
            st.degradation,
            Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure),
            "[{label}] must report EngineIsolatedAfterRevokeFailure"
        );
        assert_eq!(
            adapter.assertions_released.load(Ordering::SeqCst),
            1,
            "[{label}] display sleep assertion must be released"
        );
        assert!(
            events
                .lock()
                .unwrap()
                .iter()
                .any(|s| s.degradation == Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)),
            "[{label}] status callback must broadcast EngineIsolatedAfterRevokeFailure"
        );
    }
}

// ============================================================================
// 4. gate.rs <-> tauri.macos.conf.json Minimum Version Alignment
// ============================================================================

#[test]
fn gate_rs_and_tauri_macos_conf_minimum_system_version_are_strictly_aligned() {
    assert_eq!(DEFAULT_MIN_MACOS_MAJOR, 25);
    assert_eq!(MACOS_TAHOE_DARWIN_MAJOR, 25);
    assert_eq!(MACOS_TAHOE_MARKETING_MAJOR, 26);
    assert_eq!(
        TAURI_MIN_MACOS_SYSTEM_VERSION,
        format!("{DEFAULT_MIN_MACOS_MAJOR}.0")
    );

    let conf_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../apps/desktop/src-tauri/tauri.macos.conf.json");
    let raw = std::fs::read_to_string(&conf_path)
        .expect("apps/desktop/src-tauri/tauri.macos.conf.json must exist");
    let parsed: Value = serde_json::from_str(&raw).expect("tauri.macos.conf.json valid JSON");

    let macos = parsed
        .get("bundle")
        .and_then(|b| b.get("macOS"))
        .expect("bundle.macOS must exist");
    let min_ver = macos
        .get("minimumSystemVersion")
        .and_then(Value::as_str)
        .expect("bundle.macOS.minimumSystemVersion must be set");
    assert_eq!(
        min_ver, TAURI_MIN_MACOS_SYSTEM_VERSION,
        "tauri.macos.conf.json minimumSystemVersion must match gate::DEFAULT_MIN_MACOS_MAJOR"
    );
    let parsed_major: u32 = min_ver
        .split('.')
        .next()
        .unwrap()
        .parse()
        .expect("numeric major version");
    assert_eq!(parsed_major, DEFAULT_MIN_MACOS_MAJOR);
    assert_eq!(macos.get("hardenedRuntime").and_then(Value::as_bool), Some(true));
    assert_eq!(
        macos.get("entitlements").and_then(Value::as_str),
        Some("Entitlements.mac.plist")
    );

    // Boundary checks on evaluate_gate:
    let hw = |arch: &str, is_arm64: bool, is_rosetta: bool, major: u32| HardwareOsInfo {
        arch: arch.to_string(),
        is_arm64,
        is_rosetta,
        os_major: major,
        os_minor: 0,
        os_patch: 0,
        chip_brand: Some("Apple M4".to_string()),
    };

    // Sequoia (15) and synthetic 24 fail default gate -> ControllerOnlyFallback.
    for old_major in [14, 15, 24] {
        let dec = evaluate_gate(&hw("arm64", true, false, old_major), DEFAULT_MIN_MACOS_MAJOR, false);
        assert!(!dec.is_eligible());
        let st = dec.to_fallback_status();
        assert_eq!(st.support_level, HostSupportLevel::ControllerOnlyFallback);
        assert_eq!(st.degradation, Some(HostDegradationCode::UnsupportedHardwareOrOs));
    }

    // Darwin 25 / Tahoe 26+ on native arm64 pass default gate.
    for ok_major in [25, 26, 27] {
        assert!(matches!(
            evaluate_gate(&hw("arm64", true, false, ok_major), DEFAULT_MIN_MACOS_MAJOR, false),
            HostGateDecision::Eligible { .. }
        ));
    }

    // Intel x86_64 and Rosetta 2 ALWAYS reject even on macOS 26.
    assert!(!evaluate_gate(&hw("x86_64", false, false, 26), DEFAULT_MIN_MACOS_MAJOR, false).is_eligible());
    assert!(!evaluate_gate(&hw("arm64", true, true, 26), DEFAULT_MIN_MACOS_MAJOR, false).is_eligible());
}

// ============================================================================
// 5. package_and_notarize.sh / Info.plist / Entitlements Hygiene & SHA Gates
// ============================================================================

#[test]
fn package_and_notarize_forbids_microphone_usage_and_formal_release_sha_skip() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));

    // 1. Source Info.plist MUST NOT declare NSMicrophoneUsageDescription.
    let info_plist = std::fs::read_to_string(
        manifest_dir.join("../../apps/desktop/src-tauri/Info.plist"),
    )
    .expect("apps/desktop/src-tauri/Info.plist must exist");
    assert!(
        !info_plist.contains("NSMicrophoneUsageDescription"),
        "Info.plist MUST NOT declare NSMicrophoneUsageDescription"
    );
    assert!(info_plist.contains("NSScreenCaptureUsageDescription"));
    assert!(info_plist.contains("NSAudioCaptureUsageDescription"));
    assert!(info_plist.contains("_linkpulse._udp"));

    // 2. Entitlements.mac.plist MUST NOT request microphone/audio-input entitlements.
    let entitlements = std::fs::read_to_string(
        manifest_dir.join("../../apps/desktop/src-tauri/Entitlements.mac.plist"),
    )
    .expect("apps/desktop/src-tauri/Entitlements.mac.plist must exist");
    assert!(!entitlements.contains("com.apple.security.device.audio-input"));
    assert!(!entitlements.contains("com.apple.security.device.microphone"));

    // 3. package_and_notarize.sh static policy gates:
    let script = std::fs::read_to_string(
        manifest_dir.join("../../scripts/macos/package_and_notarize.sh"),
    )
    .expect("scripts/macos/package_and_notarize.sh must exist");

    // 3a. Actively rejects NSMicrophoneUsageDescription in Info.plist & audio-input in Entitlements.
    assert!(
        script.contains("NSMicrophoneUsageDescription")
            && script.contains("Info.plist MUST NOT declare NSMicrophoneUsageDescription"),
        "package_and_notarize.sh must fail build if NSMicrophoneUsageDescription appears"
    );
    assert!(
        script.contains(r"com\.apple\.security\.device\.(audio-input|microphone)"),
        "package_and_notarize.sh must reject microphone/audio-input entitlements"
    );

    // 3b. Enforces LSMinimumSystemVersion >= 25 (aligned with gate.rs / tauri.macos.conf.json).
    assert!(script.contains("LSMinimumSystemVersion"));
    assert!(
        script.contains(r#""$MIN_SYS_MAJOR" -lt 25"#),
        "package_and_notarize.sh must enforce LSMinimumSystemVersion major >= 25"
    );

    // 3c. Formal release detection & hard ban on skipping SHA-256 verification.
    assert!(script.contains("IS_FORMAL_RELEASE=1"));
    assert!(script.contains("ALLOW_UNVERIFIED_ENGINE_SHA"));
    assert!(script.contains("SKIP_ENGINE_SHA_CHECK"));
    assert!(
        script.contains("Formal release builds MUST NOT skip engine SHA-256 verification"),
        "formal releases MUST hard-fail if ALLOW_UNVERIFIED_ENGINE_SHA or SKIP_ENGINE_SHA_CHECK is set"
    );
    assert!(
        script.contains("Missing engine SHA-256 checksum for formal release build!"),
        "formal releases MUST fail closed when engine SHA-256 checksum is missing"
    );
    assert!(
        script.contains("verify_engine_sha256 \"$ENGINE_BIN\""),
        "script must verify engine SHA-256 before embedding/signing"
    );

    // 3d. Inside-out signing: NEVER pass `--deep` to codesign signing commands (only `--verify --deep`).
    for line in script.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') {
            continue;
        }
        if trimmed.contains("codesign ") && trimmed.contains("--deep") {
            assert!(
                trimmed.contains("--verify"),
                "codesign MUST NOT use --deep when signing (only allowed with --verify): {trimmed}"
            );
        }
    }
}
