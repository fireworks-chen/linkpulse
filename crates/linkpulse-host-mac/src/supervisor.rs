//! Lazy process supervisor and authenticated loopback HTTP client for
//! `Contents/MacOS/linkpulse-mac-engine`.
//!
//! Security & lifecycle invariants (Plan 00 §4 & Plan 03 §二–三):
//! - Generates a fresh 256-bit per-process Bearer token and sends it on every `/internal/*`
//!   request via `Authorization: Bearer <token>`.
//! - Hardened token transport (mandatory, zero env fallback): delivers the token ONLY via a
//!   piped `stdin` line (`LINKPULSE_CORE_TOKEN=<hex>\n`) AND an ephemeral `0600` owner-only
//!   credential file (`LINKPULSE_CORE_TOKEN_FILE`, wiped and unlinked immediately after startup),
//!   actively stripping `LINKPULSE_CORE_TOKEN` from child process environment variables so
//!   `ps eww` / `KERN_PROCARGS2` can never read the secret. The `stdin` write handle stays open
//!   for the child's lifetime as a kernel-guaranteed parent-death EOF keepalive pipe alongside
//!   `LINKPULSE_PARENT_PID`.
//! - Legacy binary fail-closed rejection: legacy `LINKPULSE_CORE_TOKEN` environment-variable
//!   fallback is permanently removed. If an older engine exits before ready or rejects
//!   `/internal/health` auth (401/403) because it does not read stdin / `0600` token file,
//!   startup is refused immediately with [`ENGINE_UPGRADE_REQUIRED_MARKER`] so callers surface
//!   `HostDegradationCode::EngineUpgradeRequired`.
//! - Always builds the loopback `reqwest::Client` with `.no_proxy()` so local VPN/proxy
//!   tools never intercept `127.0.0.1`.
//! - Parses the stdout handshake `LINKPULSE_CORE_READY {"port":...,"pid":...,"http_port":48189,"https_port":48184,"spki_sha256":"spki-..."}`.
//! - Hard stop constraint: stopping the engine (`allow_remote = false` or `shutdown`) ALWAYS
//!   disconnects all active sessions (`/internal/session/disconnect`) BEFORE requesting
//!   `/internal/shutdown` and terminating the child process.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::io::Write as _;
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
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::permissions::CaptureHealthSnapshot;

/// Optional environment variable overriding the bundled `linkpulse-mac-engine` binary path.
pub const ENGINE_BIN_ENV_VAR: &str = "LINKPULSE_MAC_ENGINE_BIN";

/// Environment variable pointing to the ephemeral `0600` credential file carrying the core token.
pub const CORE_TOKEN_FILE_ENV_VAR: &str = "LINKPULSE_CORE_TOKEN_FILE";

/// Environment variable carrying the parent supervisor PID for orphan self-termination checks.
pub const PARENT_PID_ENV_VAR: &str = "LINKPULSE_PARENT_PID";

/// Retained for API compatibility: strict non-env token transport is now unconditionally enforced
/// in all builds and legacy `LINKPULSE_CORE_TOKEN` env fallback has been permanently removed.
pub const ENGINE_STRICT_TOKEN_TRANSPORT_ENV_VAR: &str =
    "LINKPULSE_MAC_ENGINE_STRICT_TOKEN_TRANSPORT";

/// Machine-readable marker embedded in [`HostControlError::Unavailable`] when an external
/// `linkpulse-mac-engine` binary fails hardened stdin / `0600` token handoff and must be upgraded.
pub const ENGINE_UPGRADE_REQUIRED_MARKER: &str = "ENGINE_UPGRADE_REQUIRED";

/// Default binary name placed inside `瞬连 LinkPulse.app/Contents/MacOS/`.
pub const ENGINE_BINARY_NAME: &str = "linkpulse-mac-engine";

/// Default startup timeout while waiting for `LINKPULSE_CORE_READY` on stdout.
const ENGINE_STARTUP_TIMEOUT: Duration = Duration::from_secs(10);

/// Grace period after `/internal/shutdown` before forcibly killing the child process.
const ENGINE_SHUTDOWN_GRACE: Duration = Duration::from_millis(1500);

/// Bounded RPC timeout used during emergency fail-closed engine isolation.
const ENGINE_ISOLATION_RPC_TIMEOUT: Duration = Duration::from_millis(500);

/// Builds a [`HostControlError::Unavailable`] tagged with [`ENGINE_UPGRADE_REQUIRED_MARKER`].
pub fn engine_upgrade_required_error(reason: impl std::fmt::Display) -> HostControlError {
    HostControlError::Unavailable(format!(
        "{ENGINE_UPGRADE_REQUIRED_MARKER}: linkpulse-mac-engine failed hardened stdin/0600 token handoff ({reason}); legacy LINKPULSE_CORE_TOKEN env fallback is permanently disabled — upgrade linkpulse-mac-engine"
    ))
}

/// Returns `true` when `err` indicates the bundled engine failed hardened token transport and
/// must be upgraded (`HostDegradationCode::EngineUpgradeRequired`).
pub fn is_engine_upgrade_required_error(err: &HostControlError) -> bool {
    matches!(err, HostControlError::Unavailable(msg) if msg.contains(ENGINE_UPGRADE_REQUIRED_MARKER))
}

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
    pub engine_git_rev: Option<String>,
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
    #[serde(default)]
    pub capture_fps: Option<f64>,
    #[serde(default)]
    pub duplicate_fps: Option<f64>,
    #[serde(default)]
    pub vt_drop_count: Option<u64>,
    #[serde(default)]
    pub enobufs_drop_count: Option<u64>,
    #[serde(default)]
    pub capture_age_ms: Option<f64>,
    #[serde(default)]
    pub encode_ms: Option<f64>,
    #[serde(default)]
    pub pacer_ms: Option<f64>,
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
    permission: Option<LinkPulsePermission>,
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

impl RawClientRecord {
    fn try_into_paired_client(self, idx: usize) -> Result<PairedEngineClient, HostControlError> {
        const PATH: &str = "/internal/clients/list";
        let uuid = self.uuid.trim().to_string();
        if uuid.is_empty() {
            return Err(HostControlError::Ipc(format!(
                "decode {PATH} failed: client entry #{idx} has empty `uuid`"
            )));
        }

        // Fail-closed: NEVER default missing permission fields to `view_only()`.
        // Every paired client record MUST carry an explicit `permission` object or `perm`
        // bitmask, and if both are present they MUST agree.
        let permission = match (self.permission, self.perm) {
            (Some(permission), None) => permission,
            (None, Some(bits)) => LinkPulsePermission::from_apollo_bits(bits),
            (Some(permission), Some(bits)) => {
                let from_bits = LinkPulsePermission::from_apollo_bits(bits);
                if from_bits != permission {
                    return Err(HostControlError::Ipc(format!(
                        "decode {PATH} failed: client `{uuid}` has conflicting `permission` and `perm` (0x{bits:08x}) fields"
                    )));
                }
                permission
            }
            (None, None) => {
                return Err(HostControlError::Ipc(format!(
                    "decode {PATH} failed: client `{uuid}` missing required `permission` or `perm` field"
                )));
            }
        };

        Ok(PairedEngineClient {
            uuid,
            name: self.name,
            permission,
            always_use_virtual_display: self.always_use_virtual_display,
            connected: self.connected,
            spki_sha256: self.spki_sha256,
            paired_at: self.paired_at,
        })
    }
}

/// Strictly parses the JSON response from `GET /internal/clients/list`.
///
/// Fail-closed invariants:
/// - A JSON object response MUST contain an explicit `clients` array (never treats missing
///   or non-array `clients` as an empty list).
/// - Every entry MUST be a JSON object with non-empty `uuid`, string `name`, and an explicit
///   `permission` object or `perm` bitmask (never defaults missing permissions to `view_only`).
/// - Duplicate client UUIDs are rejected as malformed.
fn parse_clients_list_json(body: &str) -> Result<Vec<PairedEngineClient>, HostControlError> {
    const PATH: &str = "/internal/clients/list";
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|err| HostControlError::Ipc(format!("decode {PATH} failed: {err}")))?;

    let raw_items = match value {
        serde_json::Value::Object(mut map) => {
            let Some(clients_val) = map.remove("clients") else {
                return Err(HostControlError::Ipc(format!(
                    "decode {PATH} failed: missing required `clients` array"
                )));
            };
            match clients_val {
                serde_json::Value::Array(items) => items,
                other => {
                    return Err(HostControlError::Ipc(format!(
                        "decode {PATH} failed: `clients` must be a JSON array, got {other}"
                    )));
                }
            }
        }
        serde_json::Value::Array(items) => items,
        other => {
            return Err(HostControlError::Ipc(format!(
                "decode {PATH} failed: expected JSON object with `clients` array or JSON array, got {other}"
            )));
        }
    };

    let mut clients = Vec::with_capacity(raw_items.len());
    let mut seen_uuids = HashSet::with_capacity(raw_items.len());
    for (idx, item) in raw_items.into_iter().enumerate() {
        if !item.is_object() {
            return Err(HostControlError::Ipc(format!(
                "decode {PATH} failed: client entry #{idx} must be a JSON object"
            )));
        }
        let record: RawClientRecord = serde_json::from_value(item).map_err(|err| {
            HostControlError::Ipc(format!(
                "decode {PATH} failed: invalid client entry #{idx}: {err}"
            ))
        })?;
        let client = record.try_into_paired_client(idx)?;
        if !seen_uuids.insert(client.uuid.to_ascii_lowercase()) {
            return Err(HostControlError::Ipc(format!(
                "decode {PATH} failed: duplicate client uuid `{}`",
                client.uuid
            )));
        }
        clients.push(client);
    }
    Ok(clients)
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
        let body = resp
            .text()
            .await
            .map_err(|err| HostControlError::Ipc(format!("read {path} body failed: {err}")))?;
        parse_clients_list_json(&body)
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

    /// Reads back `GET /internal/clients/list` and verifies that `uuid` currently holds
    /// the exact expected permission mask (`LinkPulsePermission` + Apollo bits).
    pub async fn verify_client_permission(
        &self,
        uuid: &str,
        expected: LinkPulsePermission,
    ) -> Result<bool, HostControlError> {
        let trimmed = uuid.trim();
        if trimmed.is_empty() {
            return Err(HostControlError::InvalidRequest(
                "client uuid must not be empty".to_string(),
            ));
        }
        let clients = self.list_clients().await?;
        Ok(clients.iter().any(|c| {
            c.uuid == trimmed
                && c.permission == expected
                && c.permission.to_apollo_bits() == expected.to_apollo_bits()
        }))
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

    /// `POST /internal/input-mode` — hot toggles `view_only_enforced` without interrupting video,
    /// followed by mandatory live `GET /internal/health` read-back verification.
    pub async fn set_input_mode(&self, view_only_enforced: bool) -> Result<(), HostControlError> {
        let _ = self.set_input_mode_verified(view_only_enforced).await?;
        Ok(())
    }

    /// `POST /internal/input-mode` + mandatory `GET /internal/health` read-back returning the
    /// verified [`EngineHealthResponse`]. Returns an IPC error if read-back disagrees with
    /// `view_only_enforced`.
    pub async fn set_input_mode_verified(
        &self,
        view_only_enforced: bool,
    ) -> Result<EngineHealthResponse, HostControlError> {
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

        let health = self.health().await.map_err(|err| {
            HostControlError::Ipc(format!(
                "read-back GET /internal/health after POST {path} (view_only_enforced={view_only_enforced}) failed: {err}"
            ))
        })?;
        let snap = health.to_capture_health();
        crate::permissions::verify_view_only_readback(view_only_enforced, &snap)
            .map_err(HostControlError::Ipc)?;
        Ok(health)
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

/// Formats the newline-delimited stdin handshake line carrying the per-process Bearer token.
pub fn format_stdin_token_line(token: &str) -> String {
    format!("LINKPULSE_CORE_TOKEN={token}\n")
}

/// Strict non-env token transport is permanently enabled in all builds; always returns `true`.
pub fn is_strict_token_transport_enabled() -> bool {
    true
}

/// Ephemeral `0600` (owner-only on Unix) credential file wiped and unlinked on cleanup or `Drop`.
pub(crate) struct EphemeralTokenFile {
    path: PathBuf,
    byte_len: usize,
    cleaned: bool,
}

impl EphemeralTokenFile {
    pub(crate) fn create(dir: &Path, token: &str) -> Result<Self, HostControlError> {
        let _ = std::fs::create_dir_all(dir);
        let file_name = format!(".core-token-{}.secret", Uuid::new_v4().simple());
        let path = dir.join(file_name);

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }

        let mut file = opts.open(&path).map_err(|err| {
            HostControlError::Internal(format!(
                "failed to create ephemeral 0600 token file {}: {err}",
                path.display()
            ))
        })?;
        let bytes = token.as_bytes();
        file.write_all(bytes).and_then(|_| file.flush()).map_err(|err| {
            let _ = std::fs::remove_file(&path);
            HostControlError::Internal(format!(
                "failed to write ephemeral token file {}: {err}",
                path.display()
            ))
        })?;

        Ok(Self {
            path,
            byte_len: bytes.len(),
            cleaned: false,
        })
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn cleanup(&mut self) {
        if self.cleaned {
            return;
        }
        self.cleaned = true;
        // Best-effort zero-overwrite before unlinking so secret bytes do not linger on disk.
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&self.path) {
            let zeros = vec![0u8; self.byte_len.max(64)];
            let _ = f.write_all(&zeros);
            let _ = f.flush();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

impl Drop for EphemeralTokenFile {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Result returned by an [`EngineSpawner`] once the loopback engine is listening.
pub struct SpawnedEngine {
    pub handshake: EngineReadyHandshake,
    pub child: Option<Child>,
    /// Open write-end of the child's stdin pipe; dropping it (or parent crash/SIGKILL)
    /// delivers kernel-guaranteed EOF to `linkpulse-mac-engine` for orphan self-termination.
    pub stdin_keepalive: Option<ChildStdin>,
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

    async fn spawn_hardened(
        &self,
        bin: &Path,
        token: &str,
        engine_data_dir: &Path,
    ) -> Result<SpawnedEngine, HostControlError> {
        let mut token_file = EphemeralTokenFile::create(engine_data_dir, token)?;

        let mut cmd = Command::new(bin);
        // Hardened token transport ONLY: NEVER expose LINKPULSE_CORE_TOKEN in child env
        // and actively strip any stray value inherited from the parent process.
        cmd.env_remove("LINKPULSE_CORE_TOKEN")
            .env(CORE_TOKEN_FILE_ENV_VAR, token_file.path())
            .env(PARENT_PID_ENV_VAR, std::process::id().to_string())
            .env("LINKPULSE_ENGINE_DATA_DIR", engine_data_dir)
            .env("LINKPULSE_HTTP_PORT", DEFAULT_LINKPULSE_HTTP_PORT.to_string())
            .env(
                "LINKPULSE_HTTPS_PORT",
                DEFAULT_LINKPULSE_HTTPS_PORT.to_string(),
            )
            .stdin(Stdio::piped())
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

        // Deliver the Bearer token over the private stdin pipe and retain `ChildStdin`
        // open so the OS delivers EOF to the child immediately if the parent crashes.
        let mut stdin_keepalive = child.stdin.take();
        if let Some(stdin) = stdin_keepalive.as_mut() {
            let line = format_stdin_token_line(token);
            if let Err(err) = stdin.write_all(line.as_bytes()).await {
                tracing::debug!(error = %err, "writing core token to engine stdin pipe failed");
            } else {
                let _ = stdin.flush().await;
            }
        }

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
            Err("linkpulse-mac-engine exited before printing LINKPULSE_CORE_READY".to_string())
        })
        .await;

        // Wipe and remove the ephemeral 0600 token file as soon as startup finishes/fails.
        token_file.cleanup();

        let handshake = match ready {
            Ok(Ok(hs)) => hs,
            Ok(Err(msg)) => {
                drop(stdin_keepalive);
                let _ = child.kill().await;
                let _ = child.wait().await;
                tracing::error!(
                    reason = %msg,
                    "linkpulse-mac-engine exited during hardened stdin/0600 startup; env token fallback is forbidden"
                );
                return Err(engine_upgrade_required_error(msg));
            }
            Err(_) => {
                drop(stdin_keepalive);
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

        // Verify the engine actually accepted our stdin / 0600 file token by probing
        // `/internal/health`. Fail closed on ANY startup probe error: 401/403 maps to
        // EngineUpgradeRequired, and any transport/5xx/timeout error tears down the child
        // process cleanly instead of falsely reporting the engine as healthy.
        let probe_client = LoopbackEngineClient::new(handshake.port, token.to_string(), None)?;
        if let Err(err) = probe_client.health().await {
            let err_msg = err.to_string();
            drop(stdin_keepalive);
            let _ = child.kill().await;
            let _ = child.wait().await;
            if err_msg.contains("loopback auth rejected") {
                tracing::error!(
                    reason = %err_msg,
                    "linkpulse-mac-engine rejected hardened stdin/0600 token on /internal/health; env token fallback is forbidden"
                );
                return Err(engine_upgrade_required_error(err_msg));
            }
            tracing::error!(
                reason = %err_msg,
                "linkpulse-mac-engine failed startup /internal/health verification; stopping child fail-closed"
            );
            return Err(HostControlError::Unavailable(format!(
                "linkpulse-mac-engine startup /internal/health probe failed: {err_msg}"
            )));
        }

        tracing::info!(
            port = handshake.port,
            pid = handshake.pid,
            http_port = handshake.http_port,
            https_port = handshake.https_port,
            "linkpulse-mac-engine ready (hardened stdin/0600 token transport)"
        );

        Ok(SpawnedEngine {
            handshake,
            child: Some(child),
            stdin_keepalive,
        })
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

        // Hardened transport ONLY: pass token exclusively via stdin pipe + ephemeral 0600 file.
        // Legacy LINKPULSE_CORE_TOKEN environment variable fallback is permanently forbidden.
        self.spawn_hardened(&bin, token, &engine_data_dir).await
    }
}

struct RunningEngine {
    handshake: EngineReadyHandshake,
    client: LoopbackEngineClient,
    child: Option<Child>,
    stdin_keepalive: Option<ChildStdin>,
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
            stdin_keepalive: spawned.stdin_keepalive,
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

        // Step 2.5: Close the stdin keepalive pipe so engines watching stdin EOF exit promptly.
        drop(engine.stdin_keepalive.take());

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

    /// Emergency fail-closed engine isolation (e.g. after `revoke_client` fails).
    ///
    /// Immediately detaches the active engine handle, attempts bounded best-effort disconnect
    /// and shutdown RPCs, closes the stdin keepalive pipe, and forcibly kills the child process
    /// so a revoked peer can never continue streaming through a compromised/unresponsive engine.
    pub async fn isolate_engine(&self) {
        let running = {
            let mut guard = self.running.lock().await;
            guard.take()
        };
        let Some(mut engine) = running else {
            return;
        };

        let _ = tokio::time::timeout(
            ENGINE_ISOLATION_RPC_TIMEOUT,
            engine.client.disconnect_session(None),
        )
        .await;
        let _ = tokio::time::timeout(ENGINE_ISOLATION_RPC_TIMEOUT, engine.client.shutdown()).await;
        drop(engine.stdin_keepalive.take());

        if let Some(mut child) = engine.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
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

    #[test]
    fn ephemeral_token_file_writes_secret_and_cleans_up_on_drop() {
        let dir = std::env::temp_dir().join(format!("lp-mac-token-test-{}", Uuid::new_v4()));
        let token = generate_core_token();
        let path;
        {
            let file = EphemeralTokenFile::create(&dir, &token).expect("create token file");
            path = file.path().to_path_buf();
            assert!(path.is_file());
            let content = std::fs::read_to_string(&path).expect("read token file");
            assert_eq!(content, token);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600);
            }
        }
        assert!(!path.exists(), "ephemeral token file must be deleted on drop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stdin_token_line_has_expected_framing() {
        let token = "abcdef0123456789";
        assert_eq!(
            format_stdin_token_line(token),
            "LINKPULSE_CORE_TOKEN=abcdef0123456789\n"
        );
    }

    #[test]
    fn strict_token_transport_is_unconditionally_enabled() {
        assert!(is_strict_token_transport_enabled());
        let err = engine_upgrade_required_error("legacy 401");
        assert!(is_engine_upgrade_required_error(&err));
        assert!(!is_engine_upgrade_required_error(
            &HostControlError::Unavailable("generic spawn failure".to_string())
        ));
    }

    fn write_test_script(dir: &Path, name: &str, windows_body: &str, unix_body: &str) -> PathBuf {
        std::fs::create_dir_all(dir).expect("create test script dir");
        #[cfg(windows)]
        {
            let _ = unix_body;
            let path = dir.join(format!("{name}.cmd"));
            std::fs::write(&path, windows_body).expect("write .cmd test script");
            path
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = windows_body;
            let path = dir.join(format!("{name}.sh"));
            std::fs::write(&path, unix_body).expect("write .sh test script");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("chmod +x test script");
            path
        }
    }

    #[tokio::test]
    async fn process_spawner_rejects_legacy_env_only_engine_without_env_fallback() {
        let dir = std::env::temp_dir().join(format!("lp-mac-legacy-env-{}", Uuid::new_v4()));
        let env_seen_marker = dir.join("saw_env_token.txt");
        let win_script = format!(
            "@echo off\r\nif not \"%LINKPULSE_CORE_TOKEN%\"==\"\" (\r\n  echo SAW_ENV>\"{}\"\r\n  echo LINKPULSE_CORE_READY {{\"port\":1,\"pid\":1,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-test\"}}\r\n  exit /b 0\r\n)\r\nexit /b 42\r\n",
            env_seen_marker.display()
        );
        let unix_script = format!(
            "#!/bin/sh\nif [ -n \"$LINKPULSE_CORE_TOKEN\" ]; then\n  echo SAW_ENV > \"{}\"\n  echo 'LINKPULSE_CORE_READY {{\"port\":1,\"pid\":1,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-test\"}}'\n  exit 0\nfi\nexit 42\n",
            env_seen_marker.display()
        );
        let script_path = write_test_script(&dir, "legacy_engine", &win_script, &unix_script);
        let spawner = ProcessEngineSpawner::new(dir.clone(), Some(script_path));
        let token = generate_core_token();

        let err = spawner
            .spawn(&token, &dir)
            .await
            .err()
            .expect("legacy env-only engine must fail startup");
        assert!(
            is_engine_upgrade_required_error(&err),
            "expected ENGINE_UPGRADE_REQUIRED error, got: {err}"
        );
        assert!(
            !env_seen_marker.exists(),
            "ProcessEngineSpawner must NEVER retry with LINKPULSE_CORE_TOKEN in child env"
        );

        // Verify ephemeral 0600 token file was wiped and unlinked.
        let host_dir = dir.join("host");
        if host_dir.is_dir() {
            let leftover: Vec<_> = std::fs::read_dir(&host_dir)
                .unwrap()
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().contains(".core-token-"))
                .collect();
            assert!(
                leftover.is_empty(),
                "ephemeral token file must be cleaned up on failure"
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn process_spawner_rejects_401_health_engine_with_upgrade_required_and_no_env_retry() {
        use axum::{http::StatusCode, routing::get, Router};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind 401 listener");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let app = Router::new().route("/internal/health", get(|| async { StatusCode::UNAUTHORIZED }));
            let _ = axum::serve(listener, app).await;
        });

        let dir = std::env::temp_dir().join(format!("lp-mac-legacy-401-{}", Uuid::new_v4()));
        let spawn_count_file = dir.join("spawn_count.txt");
        let win_script = format!(
            "@echo off\r\necho RUN>>\"{}\"\r\nif not \"%LINKPULSE_CORE_TOKEN%\"==\"\" echo SAW_ENV>>\"{}\"\r\necho LINKPULSE_CORE_READY {{\"port\":{port},\"pid\":1234,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-test\"}}\r\nping -n 6 127.0.0.1 >nul\r\n",
            spawn_count_file.display(),
            spawn_count_file.display(),
        );
        let unix_script = format!(
            "#!/bin/sh\necho RUN >> \"{}\"\nif [ -n \"$LINKPULSE_CORE_TOKEN\" ]; then echo SAW_ENV >> \"{}\"; fi\necho 'LINKPULSE_CORE_READY {{\"port\":{port},\"pid\":1234,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-test\"}}'\nsleep 5\n",
            spawn_count_file.display(),
            spawn_count_file.display(),
        );
        let script_path = write_test_script(&dir, "legacy_401_engine", &win_script, &unix_script);
        let spawner = ProcessEngineSpawner::new(dir.clone(), Some(script_path));
        let token = generate_core_token();

        let err = spawner
            .spawn(&token, &dir)
            .await
            .err()
            .expect("engine rejecting hardened token with 401 must fail");
        assert!(
            is_engine_upgrade_required_error(&err),
            "expected ENGINE_UPGRADE_REQUIRED error, got: {err}"
        );

        let log = std::fs::read_to_string(&spawn_count_file).unwrap_or_default();
        assert_eq!(
            log.lines().filter(|l| l.trim() == "RUN").count(),
            1,
            "spawner must attempt exactly once (zero env fallback retry), got: {log:?}"
        );
        assert!(
            !log.contains("SAW_ENV"),
            "LINKPULSE_CORE_TOKEN must never be passed in child env"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn process_spawner_succeeds_with_0600_token_file_and_strips_env_token() {
        use axum::{
            extract::State,
            http::{header::AUTHORIZATION, HeaderMap, StatusCode},
            routing::get,
            Json, Router,
        };

        let token = generate_core_token();
        let expected_auth = format!("Bearer {token}");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind auth listener");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let app = Router::new()
                .route(
                    "/internal/health",
                    get(
                        |State(exp): State<String>, headers: HeaderMap| async move {
                            let got = headers
                                .get(AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or_default();
                            if got == exp {
                                Ok(Json(serde_json::json!({ "ok": true })))
                            } else {
                                Err(StatusCode::UNAUTHORIZED)
                            }
                        },
                    ),
                )
                .with_state(expected_auth);
            let _ = axum::serve(listener, app).await;
        });

        let dir = std::env::temp_dir().join(format!("lp-mac-hardened-ok-{}", Uuid::new_v4()));
        let captured_token_path = dir.join("captured_from_file.txt");
        let win_script = format!(
            "@echo off\r\nif not \"%LINKPULSE_CORE_TOKEN%\"==\"\" exit /b 99\r\ncopy /y \"%LINKPULSE_CORE_TOKEN_FILE%\" \"{}\" >nul\r\necho LINKPULSE_CORE_READY {{\"port\":{port},\"pid\":4321,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-ok\"}}\r\nping -n 6 127.0.0.1 >nul\r\n",
            captured_token_path.display()
        );
        let unix_script = format!(
            "#!/bin/sh\nif [ -n \"$LINKPULSE_CORE_TOKEN\" ]; then exit 99; fi\ncp \"$LINKPULSE_CORE_TOKEN_FILE\" \"{}\"\necho 'LINKPULSE_CORE_READY {{\"port\":{port},\"pid\":4321,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-ok\"}}'\nsleep 5\n",
            captured_token_path.display()
        );
        let script_path = write_test_script(&dir, "hardened_engine", &win_script, &unix_script);
        let spawner = ProcessEngineSpawner::new(dir.clone(), Some(script_path));

        let mut spawned = spawner
            .spawn(&token, &dir)
            .await
            .expect("hardened engine reading LINKPULSE_CORE_TOKEN_FILE should succeed");
        assert_eq!(spawned.handshake.port, port);
        assert_eq!(
            std::fs::read_to_string(&captured_token_path)
                .expect("captured token")
                .trim(),
            token
        );

        drop(spawned.stdin_keepalive.take());
        if let Some(mut child) = spawned.child.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    async fn spawn_raw_clients_list_server(
        body: Arc<std::sync::Mutex<String>>,
    ) -> (LoopbackEngineClient, u16) {
        use axum::{
            extract::State,
            http::{header::CONTENT_TYPE, HeaderMap, HeaderValue},
            routing::get,
            Router,
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind raw clients list listener");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let app = Router::new()
                .route(
                    "/internal/clients/list",
                    get(|State(raw): State<Arc<std::sync::Mutex<String>>>| async move {
                        let payload = raw.lock().unwrap().clone();
                        let mut headers = HeaderMap::new();
                        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
                        (headers, payload)
                    }),
                )
                .with_state(body);
            let _ = axum::serve(listener, app).await;
        });

        let client = LoopbackEngineClient::new(port, "test-token".to_string(), None)
            .expect("build loopback client");
        (client, port)
    }

    #[tokio::test]
    async fn list_clients_and_verify_permission_reject_missing_permission_without_view_only_default() {
        let raw_body = Arc::new(std::sync::Mutex::new(String::new()));
        let (client, _port) = spawn_raw_clients_list_server(Arc::clone(&raw_body)).await;

        let full_json = serde_json::to_value(LinkPulsePermission::full_control()).unwrap();
        let vo_json = serde_json::to_value(LinkPulsePermission::view_only()).unwrap();
        let vo_bits = LinkPulsePermission::view_only().to_apollo_bits();

        let invalid_cases = [
            // Missing both `permission` and `perm` must NEVER silently default to view_only.
            serde_json::json!({
                "clients": [{ "uuid": "client-1", "name": "iPad Pro" }]
            })
            .to_string(),
            // Explicit null `permission` and `perm` must fail closed.
            serde_json::json!({
                "clients": [{ "uuid": "client-1", "name": "iPad Pro", "permission": null, "perm": null }]
            })
            .to_string(),
            // Direct array entry missing permission must also fail closed.
            serde_json::json!([
                { "uuid": "client-1", "name": "iPad Pro" }
            ])
            .to_string(),
            // Conflicting `permission` object and `perm` bitmask must fail closed.
            serde_json::json!({
                "clients": [{
                    "uuid": "client-1",
                    "name": "iPad Pro",
                    "permission": full_json,
                    "perm": vo_bits
                }]
            })
            .to_string(),
            // Empty/whitespace uuid must fail closed.
            serde_json::json!({
                "clients": [{
                    "uuid": "   ",
                    "name": "iPad Pro",
                    "permission": vo_json
                }]
            })
            .to_string(),
            // Ambiguous duplicate uuid entries must fail closed.
            serde_json::json!({
                "clients": [
                    { "uuid": "client-1", "name": "iPad Pro", "permission": vo_json },
                    { "uuid": "client-1", "name": "iPad Pro", "permission": full_json }
                ]
            })
            .to_string(),
        ];

        for payload in invalid_cases {
            *raw_body.lock().unwrap() = payload.clone();
            let list_err = client.list_clients().await.expect_err(&format!(
                "list_clients must reject invalid payload: {payload}"
            ));
            assert!(
                matches!(list_err, HostControlError::Ipc(_)),
                "expected IPC error for payload {payload}, got: {list_err}"
            );

            let verify_err = client
                .verify_client_permission("client-1", LinkPulsePermission::view_only())
                .await
                .expect_err(&format!(
                    "verify_client_permission must reject invalid payload (no false view_only success): {payload}"
                ));
            assert!(
                matches!(verify_err, HostControlError::Ipc(_)),
                "expected IPC error on verify_client_permission for payload {payload}, got: {verify_err}"
            );
        }
    }

    #[tokio::test]
    async fn list_clients_rejects_missing_clients_array_and_malformed_responses() {
        let raw_body = Arc::new(std::sync::Mutex::new(String::new()));
        let (client, _port) = spawn_raw_clients_list_server(Arc::clone(&raw_body)).await;
        let vo_json = serde_json::to_value(LinkPulsePermission::view_only()).unwrap();

        let malformed_payloads = [
            "{}".to_string(),
            r#"{"ok":true}"#.to_string(),
            r#"{"named_certs":[]}"#.to_string(),
            r#"{"clients":null}"#.to_string(),
            r#"{"clients":{}}"#.to_string(),
            r#"{"clients":"[]"}"#.to_string(),
            r#"{"clients":123}"#.to_string(),
            r#"{"clients":[123]}"#.to_string(),
            r#"{"clients":[null]}"#.to_string(),
            r#"{"clients":[{}]}"#.to_string(),
            r#"{"clients":[{"uuid":"c1","name":"iPad","permission":{"view":true}}]}"#.to_string(),
            r#"{"clients":[{"uuid":"c1","name":"iPad","perm":"not-a-number"}]}"#.to_string(),
            r#"{"clients":[{"uuid":"c1","name":"iPad","perm":-1}]}"#.to_string(),
            serde_json::json!({ "clients": [{ "uuid": "c1", "permission": vo_json }] }).to_string(),
            serde_json::json!({ "clients": [{ "name": "iPad", "permission": vo_json }] }).to_string(),
            "null".to_string(),
            "123".to_string(),
            "\"bad\"".to_string(),
            "not-json".to_string(),
        ];

        for payload in malformed_payloads {
            *raw_body.lock().unwrap() = payload.clone();
            let err = client.list_clients().await.expect_err(&format!(
                "list_clients must reject malformed/missing-clients payload: {payload}"
            ));
            assert!(
                matches!(err, HostControlError::Ipc(_)),
                "expected IPC error for payload {payload}, got: {err}"
            );
        }
    }

    #[tokio::test]
    async fn list_clients_accepts_valid_strict_wrapped_and_direct_payloads() {
        let raw_body = Arc::new(std::sync::Mutex::new(String::new()));
        let (client, _port) = spawn_raw_clients_list_server(Arc::clone(&raw_body)).await;

        let vo = LinkPulsePermission::view_only();
        let full = LinkPulsePermission::full_control();

        // Explicit empty clients array is valid.
        *raw_body.lock().unwrap() = r#"{"clients":[]}"#.to_string();
        assert!(client.list_clients().await.expect("empty clients ok").is_empty());

        // Wrapped with structured `permission`.
        *raw_body.lock().unwrap() = serde_json::json!({
            "clients": [{
                "uuid": "c-vo",
                "name": "Viewer",
                "permission": vo
            }]
        })
        .to_string();
        let list = client.list_clients().await.expect("structured permission ok");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].permission, vo);
        assert!(client
            .verify_client_permission("c-vo", vo)
            .await
            .expect("verify vo"));
        assert!(!client
            .verify_client_permission("c-vo", full)
            .await
            .expect("verify full false"));

        // Wrapped with Apollo `perm` bitmask only.
        *raw_body.lock().unwrap() = serde_json::json!({
            "clients": [{
                "uuid": "c-full",
                "name": "Controller",
                "perm": full.to_apollo_bits()
            }]
        })
        .to_string();
        assert!(client
            .verify_client_permission("c-full", full)
            .await
            .expect("verify full via perm bits"));

        // Wrapped with matching `permission` and `perm`.
        *raw_body.lock().unwrap() = serde_json::json!({
            "clients": [{
                "uuid": "c-both",
                "name": "Consistent",
                "permission": vo,
                "perm": vo.to_apollo_bits()
            }]
        })
        .to_string();
        assert!(client
            .verify_client_permission("c-both", vo)
            .await
            .expect("verify consistent permission+perm"));

        // Direct JSON array with explicit `perm`.
        *raw_body.lock().unwrap() = serde_json::json!([{
            "uuid": "c-direct",
            "name": "Direct",
            "perm": vo.to_apollo_bits()
        }])
        .to_string();
        assert!(client
            .verify_client_permission("c-direct", vo)
            .await
            .expect("verify direct array"));
    }

    #[test]
    fn engine_health_response_parses_extended_macos_telemetry_and_legacy_payloads() {
        let extended = r#"{
            "ok": true,
            "engine_git_rev": "b945811",
            "active_sessions": 1,
            "view_only_enforced": false,
            "last_sc_error_code": 0,
            "audio_state": "running",
            "audio_degraded": false,
            "spki_sha256": "spki-abc",
            "capture_fps": 59.8,
            "duplicate_fps": 0.2,
            "vt_drop_count": 0,
            "enobufs_drop_count": 2,
            "capture_age_ms": 3.4,
            "encode_ms": 4.1,
            "pacer_ms": 1.8
        }"#;
        let parsed: EngineHealthResponse =
            serde_json::from_str(extended).expect("parse extended health");
        assert_eq!(parsed.engine_git_rev.as_deref(), Some("b945811"));
        assert_eq!(parsed.capture_fps, Some(59.8));
        assert_eq!(parsed.duplicate_fps, Some(0.2));
        assert_eq!(parsed.vt_drop_count, Some(0));
        assert_eq!(parsed.enobufs_drop_count, Some(2));
        assert_eq!(parsed.capture_age_ms, Some(3.4));
        assert_eq!(parsed.encode_ms, Some(4.1));
        assert_eq!(parsed.pacer_ms, Some(1.8));

        let legacy = r#"{"ok": true, "active_sessions": 0}"#;
        let legacy_parsed: EngineHealthResponse =
            serde_json::from_str(legacy).expect("parse legacy health");
        assert!(legacy_parsed.ok);
        assert_eq!(legacy_parsed.engine_git_rev, None);
        assert_eq!(legacy_parsed.capture_fps, None);
        assert_eq!(legacy_parsed.enobufs_drop_count, None);
    }

    #[tokio::test]
    async fn process_spawner_fails_closed_when_startup_health_probe_returns_500() {
        use axum::{http::StatusCode, routing::get, Router};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind 500 listener");
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let app = Router::new()
                .route("/internal/health", get(|| async { StatusCode::INTERNAL_SERVER_ERROR }));
            let _ = axum::serve(listener, app).await;
        });

        let dir = std::env::temp_dir().join(format!("lp-mac-500-health-{}", Uuid::new_v4()));
        let win_script = format!(
            "@echo off\r\necho LINKPULSE_CORE_READY {{\"port\":{port},\"pid\":1234,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-test\"}}\r\nping -n 6 127.0.0.1 >nul\r\n",
        );
        let unix_script = format!(
            "#!/bin/sh\necho 'LINKPULSE_CORE_READY {{\"port\":{port},\"pid\":1234,\"http_port\":48189,\"https_port\":48184,\"spki_sha256\":\"spki-test\"}}'\nsleep 5\n",
        );
        let script_path = write_test_script(&dir, "health_500_engine", &win_script, &unix_script);
        let spawner = ProcessEngineSpawner::new(dir.clone(), Some(script_path));
        let token = generate_core_token();

        let err = spawner
            .spawn(&token, &dir)
            .await
            .err()
            .expect("500 health response at startup must fail closed");
        assert!(
            matches!(err, HostControlError::Unavailable(ref msg) if msg.contains("startup /internal/health probe failed")),
            "expected Unavailable startup health error, got: {err}"
        );
        assert!(
            !is_engine_upgrade_required_error(&err),
            "non-401 error must not be misclassified as EngineUpgradeRequired"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
