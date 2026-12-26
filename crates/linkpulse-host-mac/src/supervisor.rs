//! Lazy process supervisor and authenticated loopback HTTP client for
//! `Contents/MacOS/linkpulse-mac-engine`.
//!
//! Security & lifecycle invariants (Plan 00 §4 & Plan 03 §二–三):
//! - Generates a fresh 256-bit `LINKPULSE_CORE_TOKEN` per engine launch and sends it on
//!   every `/internal/*` request via `Authorization: Bearer <token>`.
//! - Always builds the loopback `reqwest::Client` with `.no_proxy()` so local VPN/proxy
//!   tools never intercept `127.0.0.1`.
//! - Parses the stdout handshake `LINKPULSE_CORE_READY {"port":...,"pid":...,"http_port":48189,"https_port":48184,"spki_sha256":"spki-..."}`.
//! - Hard stop constraint: stopping the engine (`allow_remote = false` or `shutdown`) ALWAYS
//!   disconnects all active sessions (`/internal/session/disconnect`) BEFORE requesting
//!   `/internal/shutdown` and terminating the child process.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use linkpulse_core::HostControlError;
use linkpulse_proto::{
    EngineOtpTicket, EngineReadyHandshake, LinkPulsePermission, PairedEngineClient,
    DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT, ENGINE_READY_PREFIX,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::permissions::CaptureHealthSnapshot;

/// Optional environment variable overriding the bundled `linkpulse-mac-engine` binary path.
pub const ENGINE_BIN_ENV_VAR: &str = "LINKPULSE_MAC_ENGINE_BIN";

/// Default binary name placed inside `瞬连 LinkPulse.app/Contents/MacOS/`.
pub const ENGINE_BINARY_NAME: &str = "linkpulse-mac-engine";

/// Default startup timeout while waiting for `LINKPULSE_CORE_READY` on stdout.
const ENGINE_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Grace period after `/internal/shutdown` before forcibly killing the child process.
const ENGINE_SHUTDOWN_GRACE: Duration = Duration::from_millis(1500);

/// Generates a 256-bit (64 lowercase hex characters) per-process Bearer token using OS CSPRNG.
pub fn generate_core_token() -> String {
    let a = *Uuid::new_v4().as_bytes();
    let b = *Uuid::new_v4().as_bytes();
    let c = *Uuid::new_v4().as_bytes();
    let mut raw = [0u8; 32];
    for i in 0..16 {
        raw[i] = a[i] ^ c[(i + 5) % 16];
        raw[16 + i] = b[i] ^ c[(i + 11) % 16];
    }
    let mut hex = String::with_capacity(64);
    for byte in raw {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Parses a single engine stdout line for the frozen `LINKPULSE_CORE_READY <json>` handshake.
pub fn parse_engine_ready_line(line: &str) -> Option<EngineReadyHandshake> {
    let trimmed = line.trim();
    let json_part = if let Some(rest) = trimmed.strip_prefix(ENGINE_READY_PREFIX) {
        rest
    } else if let Some(idx) = trimmed.find(ENGINE_READY_PREFIX) {
        &trimmed[idx + ENGINE_READY_PREFIX.len()..]
    } else {
        return None;
    };
    serde_json::from_str::<EngineReadyHandshake>(json_part.trim()).ok()
}

/// Resolves the path to `Contents/MacOS/linkpulse-mac-engine`.
pub fn resolve_engine_binary(explicit_override: Option<&Path>, data_dir: &Path) -> Option<PathBuf> {
    if let Some(path) = explicit_override {
        if path.is_file() {
            return Some(path.to_path_buf());
        }
    }
    if let Ok(env_path) = std::env::var(ENGINE_BIN_ENV_VAR) {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(ENGINE_BINARY_NAME);
            if sibling.is_file() {
                return Some(sibling);
            }
        }
    }
    let fallback = data_dir.join("bin").join(ENGINE_BINARY_NAME);
    if fallback.is_file() {
        return Some(fallback);
    }
    None
}

/// Health payload returned by `GET /internal/health`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EngineHealthResponse {
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub active_sessions: u32,
    #[serde(default)]
    pub view_only_enforced: bool,
    #[serde(default)]
    pub last_sc_error_code: Option<i32>,
    #[serde(default)]
    pub audio_state: Option<String>,
    #[serde(default)]
    pub audio_degraded: bool,
    #[serde(default)]
    pub spki_sha256: Option<String>,
}

impl EngineHealthResponse {
    pub fn to_capture_health(&self) -> CaptureHealthSnapshot {
        CaptureHealthSnapshot {
            last_sc_error_code: self.last_sc_error_code,
            audio_degraded: self.audio_degraded,
            audio_state: self.audio_state.clone(),
            view_only_enforced: self.view_only_enforced,
            active_sessions: self.active_sessions,
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawOtpResponse {
    pin: String,
    passphrase: String,
    #[serde(default)]
    expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    ttl_seconds: Option<i64>,
    #[serde(default)]
    host_spki_sha256: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawClientRecord {
    uuid: String,
    name: String,
    #[serde(default)]
    permission: Option<LinkPulsePermission>,
    #[serde(default)]
    perm: Option<u32>,
    #[serde(default)]
    always_use_virtual_display: bool,
    #[serde(default)]
    connected: bool,
    #[serde(default)]
    spki_sha256: Option<String>,
    #[serde(default)]
    paired_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum RawClientsPayload {
    Wrapped { clients: Vec<RawClientRecord> },
    Direct(Vec<RawClientRecord>),
}

impl RawClientRecord {
    fn into_paired_client(self) -> PairedEngineClient {
        let permission = self
            .permission
            .or_else(|| self.perm.map(LinkPulsePermission::from_apollo_bits))
            .unwrap_or_else(LinkPulsePermission::view_only);
        PairedEngineClient {
            uuid: self.uuid,
            name: self.name,
            permission,
            always_use_virtual_display: self.always_use_virtual_display,
            connected: self.connected,
            spki_sha256: self.spki_sha256,
            paired_at: self.paired_at,
        }
    }
}

/// Authenticated HTTP client talking exclusively to `http://127.0.0.1:<port>/internal/*`.
#[derive(Debug, Clone)]
pub struct LoopbackEngineClient {
    base_url: String,
    token: String,
    host_spki_sha256: Option<String>,
    http: reqwest::Client,
}

impl LoopbackEngineClient {
    pub fn new(
        port: u16,
        token: String,
        host_spki_sha256: Option<String>,
    ) -> Result<Self, HostControlError> {
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|err| HostControlError::Internal(format!("failed to build HTTP client: {err}")))?;
        Ok(Self {
            base_url: format!("http://127.0.0.1:{port}"),
            token,
            host_spki_sha256,
            http,
        })
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn host_spki_sha256(&self) -> Option<&str> {
        self.host_spki_sha256.as_deref()
    }

    async fn map_error_response(path: &str, resp: reqwest::Response) -> HostControlError {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if status == reqwest::StatusCode::NOT_FOUND {
            HostControlError::ClientNotFound(if body.trim().is_empty() {
                path.to_string()
            } else {
                body
            })
        } else if status == reqwest::StatusCode::BAD_REQUEST {
            HostControlError::InvalidRequest(body)
        } else if status == reqwest::StatusCode::UNAUTHORIZED
            || status == reqwest::StatusCode::FORBIDDEN
        {
            HostControlError::Ipc(format!("loopback auth rejected on {path} ({status})"))
        } else {
            HostControlError::Ipc(format!("loopback {path} failed ({status}): {body}"))
        }
    }

    /// `GET /internal/health`
    pub async fn health(&self) -> Result<EngineHealthResponse, HostControlError> {
        let path = "/internal/health";
        let resp = self
            .http
            .get(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|err| HostControlError::Ipc(format!("GET {path} failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(Self::map_error_response(path, resp).await);
        }
        resp.json::<EngineHealthResponse>()
            .await
            .map_err(|err| HostControlError::Ipc(format!("decode {path} failed: {err}")))
    }

    /// `POST /internal/otp` -> 180s one-time `{pin, passphrase}` ticket.
    pub async fn issue_otp(&self, client_name: &str) -> Result<EngineOtpTicket, HostControlError> {
        let trimmed = client_name.trim();
        if trimmed.is_empty() {
            return Err(HostControlError::InvalidRequest(
                "client_name must not be empty".to_string(),
            ));
        }
        let path = "/internal/otp";
        let resp = self
            .http
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({
                "client_name": trimmed,
                "name": trimmed,
            }))
            .send()
            .await
            .map_err(|err| HostControlError::Ipc(format!("POST {path} failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(Self::map_error_response(path, resp).await);
        }
        let raw = resp
            .json::<RawOtpResponse>()
            .await
            .map_err(|err| HostControlError::Ipc(format!("decode {path} failed: {err}")))?;
        let ttl = raw.ttl_seconds.unwrap_or(180).clamp(30, 600);
        Ok(EngineOtpTicket {
            pin: raw.pin,
            passphrase: raw.passphrase,
            expires_at: raw
                .expires_at
                .unwrap_or_else(|| Utc::now() + ChronoDuration::seconds(ttl)),
            host_spki_sha256: raw
                .host_spki_sha256
                .or_else(|| self.host_spki_sha256.clone()),
        })
    }

    /// `POST /internal/pin` -> 4-digit fallback PIN pairing submission without restart.
    pub async fn submit_pin(&self, pin: &str, client_name: &str) -> Result<(), HostControlError> {
        let trimmed_pin = pin.trim();
        if trimmed_pin.len() != 4 || !trimmed_pin.chars().all(|c| c.is_ascii_digit()) {
            return Err(HostControlError::InvalidRequest(
                "PIN must be exactly 4 ASCII digits".to_string(),
            ));
        }
        let path = "/internal/pin";
        let resp = self
            .http
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({
                "pin": trimmed_pin,
                "name": client_name.trim(),
                "client_name": client_name.trim(),
            }))
            .send()
            .await
            .map_err(|err| HostControlError::Ipc(format!("POST {path} failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(Self::map_error_response(path, resp).await);
        }
        Ok(())
    }

    /// `GET /internal/clients/list`
    pub async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
        let path = "/internal/clients/list";
        let resp = self
            .http
            .get(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .send()
            .await
            .map_err(|err| HostControlError::Ipc(format!("GET {path} failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(Self::map_error_response(path, resp).await);
        }
        let payload = resp
            .json::<RawClientsPayload>()
            .await
            .map_err(|err| HostControlError::Ipc(format!("decode {path} failed: {err}")))?;
        let records = match payload {
            RawClientsPayload::Wrapped { clients } => clients,
            RawClientsPayload::Direct(clients) => clients,
        };
        Ok(records
            .into_iter()
            .map(RawClientRecord::into_paired_client)
            .collect())
    }

    /// `POST /internal/clients/update_permission`
    pub async fn update_client_permission(
        &self,
        uuid: &str,
        perm: LinkPulsePermission,
        always_vdisp: bool,
    ) -> Result<(), HostControlError> {
        let trimmed = uuid.trim();
        if trimmed.is_empty() {
            return Err(HostControlError::InvalidRequest(
                "client uuid must not be empty".to_string(),
            ));
        }
        let path = "/internal/clients/update_permission";
        let resp = self
            .http
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({
                "uuid": trimmed,
                "permission": perm,
                "perm": perm.to_apollo_bits(),
                "view_only": perm.is_view_only(),
                "always_use_virtual_display": always_vdisp,
            }))
            .send()
            .await
            .map_err(|err| HostControlError::Ipc(format!("POST {path} failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(Self::map_error_response(path, resp).await);
        }
        Ok(())
    }

    /// `POST /internal/clients/revoke`
    pub async fn revoke_client(&self, uuid: &str) -> Result<(), HostControlError> {
        let trimmed = uuid.trim();
        if trimmed.is_empty() {
            return Err(HostControlError::InvalidRequest(
                "client uuid must not be empty".to_string(),
            ));
        }
        let path = "/internal/clients/revoke";
        let resp = self
            .http
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({ "uuid": trimmed }))
            .send()
            .await
            .map_err(|err| HostControlError::Ipc(format!("POST {path} failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(Self::map_error_response(path, resp).await);
        }
        Ok(())
    }

    /// `POST /internal/input-mode` — hot toggles `view_only_enforced` without interrupting video!
    pub async fn set_input_mode(&self, view_only_enforced: bool) -> Result<(), HostControlError> {
        let path = "/internal/input-mode";
        let resp = self
            .http
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({ "view_only_enforced": view_only_enforced }))
            .send()
            .await
            .map_err(|err| HostControlError::Ipc(format!("POST {path} failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(Self::map_error_response(path, resp).await);
        }
        Ok(())
    }

    /// `POST /internal/display-target` — selects capture target display ID (e.g. optional virtual display).
    pub async fn set_display_target(&self, display_id: u32) -> Result<(), HostControlError> {
        let path = "/internal/display-target";
        let resp = self
            .http
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({ "display_id": display_id }))
            .send()
            .await
            .map_err(|err| HostControlError::Ipc(format!("POST {path} failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(Self::map_error_response(path, resp).await);
        }
        Ok(())
    }

    /// `POST /internal/session/disconnect` — disconnects one client (`Some(uuid)`) or all (`None`).
    pub async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), HostControlError> {
        let path = "/internal/session/disconnect";
        let body = match uuid {
            Some(id) => serde_json::json!({ "uuid": id }),
            None => serde_json::json!({ "all": true }),
        };
        let resp = self
            .http
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(&body)
            .send()
            .await
            .map_err(|err| HostControlError::Ipc(format!("POST {path} failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(Self::map_error_response(path, resp).await);
        }
        Ok(())
    }

    /// `POST /internal/shutdown` — requests graceful teardown of the headless engine.
    pub async fn shutdown(&self) -> Result<(), HostControlError> {
        let path = "/internal/shutdown";
        let resp = self
            .http
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(&self.token)
            .json(&serde_json::json!({}))
            .send()
            .await
            .map_err(|err| HostControlError::Ipc(format!("POST {path} failed: {err}")))?;
        if !resp.status().is_success() {
            return Err(Self::map_error_response(path, resp).await);
        }
        Ok(())
    }
}

/// Result returned by an [`EngineSpawner`] once the loopback engine is listening.
pub struct SpawnedEngine {
    pub handshake: EngineReadyHandshake,
    pub child: Option<Child>,
}

/// Strategy trait for launching `linkpulse-mac-engine` (real child process in production,
/// in-process `axum` loopback mock in unit tests).
#[async_trait]
pub trait EngineSpawner: Send + Sync {
    fn is_installed(&self) -> bool;
    async fn spawn(&self, token: &str, data_dir: &Path) -> Result<SpawnedEngine, HostControlError>;
}

/// Production spawner launching `Contents/MacOS/linkpulse-mac-engine` as a supervised child process.
pub struct ProcessEngineSpawner {
    explicit_bin: Option<PathBuf>,
    data_dir: PathBuf,
}

impl ProcessEngineSpawner {
    pub fn new(data_dir: PathBuf, explicit_bin: Option<PathBuf>) -> Self {
        Self {
            explicit_bin,
            data_dir,
        }
    }

    pub fn resolved_binary(&self) -> Option<PathBuf> {
        resolve_engine_binary(self.explicit_bin.as_deref(), &self.data_dir)
    }
}

#[async_trait]
impl EngineSpawner for ProcessEngineSpawner {
    fn is_installed(&self) -> bool {
        self.resolved_binary().is_some()
    }

    async fn spawn(&self, token: &str, data_dir: &Path) -> Result<SpawnedEngine, HostControlError> {
        let bin = self.resolved_binary().ok_or_else(|| {
            HostControlError::Unavailable(format!(
                "bundled macOS host engine binary ({ENGINE_BINARY_NAME}) not found"
            ))
        })?;

        let engine_data_dir = data_dir.join("host");
        let _ = std::fs::create_dir_all(&engine_data_dir);

        let mut cmd = Command::new(&bin);
        cmd.env("LINKPULSE_CORE_TOKEN", token)
            .env("LINKPULSE_ENGINE_DATA_DIR", &engine_data_dir)
            .env("LINKPULSE_HTTP_PORT", DEFAULT_LINKPULSE_HTTP_PORT.to_string())
            .env(
                "LINKPULSE_HTTPS_PORT",
                DEFAULT_LINKPULSE_HTTPS_PORT.to_string(),
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = cmd.spawn().map_err(|err| {
            HostControlError::Unavailable(format!(
                "failed to spawn {} ({}): {err}",
                ENGINE_BINARY_NAME,
                bin.display()
            ))
        })?;

        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    tracing::debug!(target: "linkpulse_mac_engine", stderr = %line, "mac engine stderr");
                }
            });
        }

        let stdout = child.stdout.take().ok_or_else(|| {
            HostControlError::Internal("missing stdout pipe on linkpulse-mac-engine".to_string())
        })?;

        let mut lines = BufReader::new(stdout).lines();
        let ready = tokio::time::timeout(ENGINE_STARTUP_TIMEOUT, async {
            while let Ok(Some(line)) = lines.next_line().await {
                if let Some(handshake) = parse_engine_ready_line(&line) {
                    return Ok(handshake);
                }
                tracing::debug!(target: "linkpulse_mac_engine", stdout = %line, "mac engine stdout");
            }
            Err(HostControlError::Unavailable(
                "linkpulse-mac-engine exited before printing LINKPULSE_CORE_READY".to_string(),
            ))
        })
        .await;

        let handshake = match ready {
            Ok(Ok(hs)) => hs,
            Ok(Err(err)) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(err);
            }
            Err(_) => {
                let _ = child.kill().await;
                let _ = child.wait().await;
                return Err(HostControlError::Unavailable(
                    "timed out waiting for LINKPULSE_CORE_READY from linkpulse-mac-engine"
                        .to_string(),
                ));
            }
        };

        // Keep draining stdout so the child process never blocks on a full OS pipe buffer.
        tokio::spawn(async move {
            while let Ok(Some(line)) = lines.next_line().await {
                tracing::debug!(target: "linkpulse_mac_engine", stdout = %line, "mac engine stdout");
            }
        });

        tracing::info!(
            port = handshake.port,
            pid = handshake.pid,
            http_port = handshake.http_port,
            https_port = handshake.https_port,
            "linkpulse-mac-engine ready"
        );

        Ok(SpawnedEngine {
            handshake,
            child: Some(child),
        })
    }
}

struct RunningEngine {
    handshake: EngineReadyHandshake,
    client: LoopbackEngineClient,
    child: Option<Child>,
}

/// Supervises the lifecycle of the single headless `linkpulse-mac-engine` child process.
pub struct EngineSupervisor {
    data_dir: PathBuf,
    spawner: Arc<dyn EngineSpawner>,
    running: Mutex<Option<RunningEngine>>,
}

impl EngineSupervisor {
    pub fn new(data_dir: PathBuf, explicit_bin: Option<PathBuf>) -> Self {
        let spawner = Arc::new(ProcessEngineSpawner::new(data_dir.clone(), explicit_bin));
        Self {
            data_dir,
            spawner,
            running: Mutex::new(None),
        }
    }

    pub fn with_spawner(data_dir: PathBuf, spawner: Arc<dyn EngineSpawner>) -> Self {
        Self {
            data_dir,
            spawner,
            running: Mutex::new(None),
        }
    }

    pub fn is_installed(&self) -> bool {
        self.spawner.is_installed()
    }

    /// Checks whether the engine is currently running (reaping any exited child process).
    pub async fn is_running(&self) -> bool {
        let mut guard = self.running.lock().await;
        Self::reap_if_exited(&mut guard);
        guard.is_some()
    }

    /// Returns the live [`LoopbackEngineClient`] and [`EngineReadyHandshake`] if running.
    pub async fn active_client(&self) -> Option<(LoopbackEngineClient, EngineReadyHandshake)> {
        let mut guard = self.running.lock().await;
        Self::reap_if_exited(&mut guard);
        guard
            .as_ref()
            .map(|r| (r.client.clone(), r.handshake.clone()))
    }

    /// Lazily spawns the engine if not already running and returns its authenticated client.
    pub async fn ensure_started(
        &self,
    ) -> Result<(LoopbackEngineClient, EngineReadyHandshake), HostControlError> {
        let mut guard = self.running.lock().await;
        Self::reap_if_exited(&mut guard);
        if let Some(existing) = guard.as_ref() {
            return Ok((existing.client.clone(), existing.handshake.clone()));
        }

        let token = generate_core_token();
        let spawned = self.spawner.spawn(&token, &self.data_dir).await?;
        let spki = if spawned.handshake.spki_sha256.trim().is_empty() {
            None
        } else {
            Some(spawned.handshake.spki_sha256.clone())
        };
        let client = LoopbackEngineClient::new(spawned.handshake.port, token, spki)?;
        let handshake = spawned.handshake.clone();
        *guard = Some(RunningEngine {
            handshake: spawned.handshake,
            client: client.clone(),
            child: spawned.child,
        });
        Ok((client, handshake))
    }

    /// Cleanly disconnects all active sessions BEFORE shutting down and stopping the engine.
    ///
    /// Strictly enforces Plan 00 §4.2 hard constraint for `set_allow_remote(false)`.
    pub async fn stop_engine(&self) {
        let running = {
            let mut guard = self.running.lock().await;
            guard.take()
        };
        let Some(mut engine) = running else {
            return;
        };

        // Step 1: MUST disconnect all active remote sessions before stopping the process.
        if let Err(err) = engine.client.disconnect_session(None).await {
            tracing::warn!(error = %err, "disconnect_session(None) during engine stop returned error");
        }

        // Step 2: Request graceful shutdown over loopback API.
        if let Err(err) = engine.client.shutdown().await {
            tracing::warn!(error = %err, "shutdown RPC during engine stop returned error");
        }

        // Step 3: Wait briefly for child process exit, then force-kill if still alive.
        if let Some(mut child) = engine.child.take() {
            let exited = tokio::time::timeout(ENGINE_SHUTDOWN_GRACE, child.wait()).await;
            if exited.is_err() {
                tracing::warn!("linkpulse-mac-engine did not exit within grace period; killing");
                let _ = child.kill().await;
                let _ = child.wait().await;
            }
        }
    }

    fn reap_if_exited(slot: &mut Option<RunningEngine>) {
        if let Some(engine) = slot.as_mut() {
            if let Some(child) = engine.child.as_mut() {
                if let Ok(Some(exit_status)) = child.try_wait() {
                    tracing::warn!(?exit_status, "linkpulse-mac-engine exited unexpectedly");
                    *slot = None;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_distinct_256_bit_hex_tokens() {
        let t1 = generate_core_token();
        let t2 = generate_core_token();
        assert_eq!(t1.len(), 64);
        assert_eq!(t2.len(), 64);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_uppercase()));
        assert_ne!(t1, t2);
    }

    #[test]
    fn parses_engine_ready_handshake_lines() {
        let line = r#"LINKPULSE_CORE_READY {"port":54321,"pid":4321,"http_port":48189,"https_port":48184,"spki_sha256":"spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
        let parsed = parse_engine_ready_line(line).expect("should parse handshake");
        assert_eq!(parsed.port, 54321);
        assert_eq!(parsed.pid, 4321);
        assert_eq!(parsed.http_port, 48189);
        assert_eq!(parsed.https_port, 48184);
        assert!(parsed.spki_sha256.starts_with("spki-"));

        // Handles prefix log text cleanly.
        let prefixed = format!("[info] {line}");
        assert_eq!(parse_engine_ready_line(&prefixed), Some(parsed));

        // Ignores unrelated lines.
        assert!(parse_engine_ready_line("starting ScreenCaptureKit...").is_none());
    }
}
