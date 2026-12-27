use std::{
    collections::HashMap,
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use axum::{
    extract::{Path as AxumPath, State},
    http::StatusCode,
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Duration, Utc};
use linkpulse_proto::{CandidateType, ConnectionCandidate, RelayTicket, RelayTicketRequest};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    auth::{ct_eq_bytes, validate_spki_sha256, AuthenticatedUser},
    db::SessionGrantRecord,
    error::ApiError,
    AppState,
};

const DEFAULT_RELAY_URL: &str = "wss://relay.linkpulse.local/v1/bus";
const DEFAULT_RELAY_TICKET_TTL_SECS: i64 = 180;
const MAX_RELAY_TICKET_TTL_SECS: i64 = 300;
const DEFAULT_CANDIDATES_TTL_SECS: i64 = 600;
const MAX_CANDIDATES_TTL_SECS: i64 = 3600;
const MAX_CANDIDATES_PER_DEVICE: usize = 32;
const MAX_DEVICE_ID_LEN: usize = 128;
const MAX_CANDIDATE_ADDR_LEN: usize = 256;
const RELAY_TICKET_TOKEN_PREFIX: &str = "lpr1.";

#[derive(Clone)]
pub struct RelayStore {
    conn: Arc<Mutex<Connection>>,
}

impl RelayStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ApiError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    ApiError::Database(format!("create relay db dir failed: {err}"))
                })?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|err| ApiError::Database(format!("open relay sqlite failed: {err}")))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, ApiError> {
        let conn = Connection::open_in_memory().map_err(|err| {
            ApiError::Database(format!("open in-memory relay sqlite failed: {err}"))
        })?;
        Self::init(conn)
    }

    fn open_default() -> Self {
        match resolve_sqlite_path() {
            Some(path) => match Self::open(&path) {
                Ok(store) => store,
                Err(err) => {
                    tracing::error!(error = %err, ?path, "Failed to open file-backed RelayStore; falling back to in-memory SQLite");
                    Self::open_in_memory().expect("in-memory relay sqlite")
                }
            },
            None => Self::open_in_memory().expect("in-memory relay sqlite"),
        }
    }

    fn init(conn: Connection) -> Result<Self, ApiError> {
        conn.busy_timeout(StdDuration::from_secs(5))
            .map_err(|err| ApiError::Database(err.to_string()))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS relay_candidates (
                user_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                candidates_json TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                PRIMARY KEY (user_id, device_id)
            );

            CREATE INDEX IF NOT EXISTS idx_relay_candidates_expires
                ON relay_candidates(expires_at);

            CREATE TABLE IF NOT EXISTS relay_tickets (
                ticket_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                target_device_id TEXT NOT NULL,
                controller_spki_sha256 TEXT NOT NULL,
                relay_url TEXT NOT NULL,
                supports_business_bus INTEGER NOT NULL DEFAULT 1,
                supports_media_direct INTEGER NOT NULL DEFAULT 0,
                revoked INTEGER NOT NULL DEFAULT 0,
                issued_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_relay_tickets_session
                ON relay_tickets(session_id);
            ",
        )
        .map_err(|err| ApiError::Database(format!("relay schema init failed: {err}")))?;

        // Idempotent migration for pre-existing relay_tickets tables lacking `revoked`.
        if let Err(err) = conn.execute(
            "ALTER TABLE relay_tickets ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0",
            [],
        ) {
            let msg = err.to_string();
            if !msg.contains("duplicate column name") {
                return Err(ApiError::Database(format!(
                    "relay schema migration failed: {msg}"
                )));
            }
        }

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn record_ticket(
        &self,
        user_id: &str,
        ticket: &RelayTicket,
        issued_at: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("relay mutex poisoned".to_string()))?;
        conn.execute(
            "INSERT INTO relay_tickets (
                ticket_id, user_id, session_id, target_device_id, controller_spki_sha256,
                relay_url, supports_business_bus, supports_media_direct, issued_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                ticket.ticket_id.to_string(),
                user_id,
                ticket.session_id.to_string(),
                ticket.target_device_id,
                ticket.controller_spki_sha256,
                ticket.relay_url,
                if ticket.supports_business_bus { 1i64 } else { 0i64 },
                if ticket.supports_media_direct { 1i64 } else { 0i64 },
                issued_at.to_rfc3339(),
                ticket.expires_at.to_rfc3339(),
            ],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;
        Ok(())
    }

    pub fn is_ticket_revoked(&self, ticket_id: Uuid) -> Result<bool, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("relay mutex poisoned".to_string()))?;
        let revoked: Option<i64> = conn
            .query_row(
                "SELECT revoked FROM relay_tickets WHERE ticket_id = ?1",
                params![ticket_id.to_string()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;
        Ok(revoked.is_some_and(|v| v != 0))
    }

    pub fn revoke_tickets_for_session(&self, session_id: Uuid) -> Result<usize, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("relay mutex poisoned".to_string()))?;
        let updated = conn
            .execute(
                "UPDATE relay_tickets SET revoked = 1 WHERE session_id = ?1",
                params![session_id.to_string()],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;
        Ok(updated)
    }

    pub fn upsert_candidates(
        &self,
        user_id: &str,
        device_id: &str,
        candidates: &[ConnectionCandidate],
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let json = serde_json::to_string(candidates)
            .map_err(|err| ApiError::Internal(err.to_string()))?;
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("relay mutex poisoned".to_string()))?;
        conn.execute(
            "INSERT INTO relay_candidates (user_id, device_id, candidates_json, updated_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(user_id, device_id) DO UPDATE SET
                candidates_json = excluded.candidates_json,
                updated_at = excluded.updated_at,
                expires_at = excluded.expires_at",
            params![
                user_id,
                device_id,
                json,
                now.to_rfc3339(),
                expires_at.to_rfc3339(),
            ],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;
        Ok(())
    }

    pub fn get_candidates(
        &self,
        user_id: &str,
        device_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<RelayCandidatesResponse>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("relay mutex poisoned".to_string()))?;
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT candidates_json, updated_at, expires_at
                 FROM relay_candidates
                 WHERE user_id = ?1 AND device_id = ?2",
                params![user_id, device_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let Some((json, updated_raw, expires_raw)) = row else {
            return Ok(None);
        };
        let updated_at = DateTime::parse_from_rfc3339(&updated_raw)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or(now);
        let expires_at = DateTime::parse_from_rfc3339(&expires_raw)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or(now);

        if expires_at <= now {
            return Ok(None);
        }

        let candidates: Vec<ConnectionCandidate> = serde_json::from_str(&json).unwrap_or_default();
        Ok(Some(RelayCandidatesResponse {
            device_id: device_id.to_string(),
            candidates,
            updated_at,
            expires_at,
        }))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyRelayTicketRequest {
    pub ticket: RelayTicket,
    #[serde(default)]
    pub expected_controller_spki_sha256: Option<String>,
    #[serde(default)]
    pub expected_target_device_id: Option<String>,
    #[serde(default)]
    pub expected_session_id: Option<Uuid>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyRelayTicketResponse {
    pub valid: bool,
    pub ticket_id: Uuid,
    pub session_id: Uuid,
    pub target_device_id: String,
    pub controller_spki_sha256: String,
    pub expires_at: DateTime<Utc>,
    pub supports_business_bus: bool,
    pub supports_media_direct: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportRelayCandidatesRequest {
    pub device_id: String,
    pub candidates: Vec<ConnectionCandidate>,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayCandidatesResponse {
    pub device_id: String,
    pub candidates: Vec<ConnectionCandidate>,
    pub updated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

/// P4 cross-network candidate signaling and SPKI-bound business-bus relay ticket endpoints.
pub fn routes() -> Router<AppState> {
    routes_with_store(RelayStore::open_default())
}

/// Builds the cross-network relay sub-router backed by an explicit [`RelayStore`].
pub fn routes_with_store(store: RelayStore) -> Router<AppState> {
    Router::new()
        .route("/api/v1/relay/ticket", post(issue_relay_ticket))
        .route("/api/v1/relay/ticket/verify", post(verify_relay_ticket))
        .route("/api/v1/relay/candidates", post(report_candidates))
        .route("/api/v1/relay/candidates/{device_id}", get(get_candidates))
        .layer(Extension(store))
}

async fn issue_relay_ticket(
    State(state): State<AppState>,
    Extension(store): Extension<RelayStore>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<RelayTicketRequest>,
) -> Result<(StatusCode, Json<RelayTicket>), ApiError> {
    let target_device_id = validate_device_id(&req.target_device_id)?;
    let controller_spki_sha256 = validate_spki_sha256(&req.controller_spki_sha256)?;
    if req.session_id.is_nil() {
        return Err(ApiError::BadRequest("session_id 不能为全零 UUID".to_string()));
    }

    let now = Utc::now();
    let grant = authorize_relay_target(
        &state,
        &user.user_id,
        &target_device_id,
        &controller_spki_sha256,
        req.session_id,
        now,
    )?;

    let signing_key = derive_server_relay_signing_key(&state)?;
    let ttl_secs = state
        .grant_ttl_secs
        .clamp(1, MAX_RELAY_TICKET_TTL_SECS)
        .min(DEFAULT_RELAY_TICKET_TTL_SECS);
    let issued_at =
        DateTime::from_timestamp(now.timestamp(), now.timestamp_subsec_millis() * 1_000_000)
            .unwrap_or(now);
    let requested_expires_at = issued_at + Duration::seconds(ttl_secs);
    // Security invariant (I15): relay ticket lifetime MUST NEVER exceed its associated SessionGrant.
    let expires_at = requested_expires_at.min(grant.expires_at);
    if expires_at <= now {
        return Err(ApiError::Forbidden(
            "关联会话授权已过期，拒绝签发中转票据".to_string(),
        ));
    }
    let relay_url = std::env::var("LINKPULSE_RELAY_URL")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_RELAY_URL.to_string());

    // Honest architectural boundary: the Control Server business relay carries ONLY
    // the encrypted `:48191` host business bus (`supports_business_bus = true`) and
    // NEVER claims or fabricates direct media streaming (`supports_media_direct = false`).
    let mut ticket = RelayTicket {
        ticket_id: Uuid::new_v4(),
        relay_url,
        session_id: req.session_id,
        target_device_id,
        controller_spki_sha256,
        token: String::new(),
        expires_at,
        supports_business_bus: true,
        supports_media_direct: false,
    };
    ticket.token = sign_relay_ticket(&signing_key, &ticket);

    store.record_ticket(&user.user_id, &ticket, issued_at)?;
    Ok((StatusCode::CREATED, Json(ticket)))
}

async fn verify_relay_ticket(
    State(state): State<AppState>,
    Extension(store): Extension<RelayStore>,
    AuthenticatedUser(_user): AuthenticatedUser,
    Json(req): Json<VerifyRelayTicketRequest>,
) -> Result<Json<VerifyRelayTicketResponse>, ApiError> {
    let ticket = &req.ticket;
    if ticket.ticket_id.is_nil()
        || ticket.session_id.is_nil()
        || ticket.target_device_id.trim().is_empty()
        || ticket.relay_url.trim().is_empty()
        || ticket.token.trim().is_empty()
    {
        return Err(ApiError::Unauthorized("中转票据缺少必要字段".to_string()));
    }
    let _ = validate_spki_sha256(&ticket.controller_spki_sha256)
        .map_err(|_| ApiError::Unauthorized("中转票据 SPKI 指纹格式无效".to_string()))?;

    // Honest boundary check before and alongside cryptographic verification.
    if ticket.supports_media_direct {
        return Err(ApiError::Forbidden(
            "中转票据不支持媒体直通（supports_media_direct 必须为 false）".to_string(),
        ));
    }
    if !ticket.supports_business_bus {
        return Err(ApiError::Forbidden(
            "中转票据未启用 :48191 业务总线权限".to_string(),
        ));
    }

    let signing_key = derive_server_relay_signing_key(&state)?;
    let expected_token = sign_relay_ticket(&signing_key, ticket);
    if !ct_eq_bytes(ticket.token.as_bytes(), expected_token.as_bytes()) {
        return Err(ApiError::Unauthorized("中转票据签名校验失败".to_string()));
    }

    let now = Utc::now();
    if ticket.expires_at <= now {
        return Err(ApiError::Unauthorized("中转票据已过期".to_string()));
    }
    if store.is_ticket_revoked(ticket.ticket_id)? {
        return Err(ApiError::Forbidden("中转票据已被撤销".to_string()));
    }

    if let Some(expected_spki) = req.expected_controller_spki_sha256.as_deref() {
        let trimmed = expected_spki.trim();
        if trimmed.is_empty()
            || !ct_eq_bytes(ticket.controller_spki_sha256.as_bytes(), trimmed.as_bytes())
        {
            return Err(ApiError::Forbidden(
                "中转票据与主控端 SPKI 指纹不匹配".to_string(),
            ));
        }
    }

    if let Some(expected_target) = req.expected_target_device_id.as_deref() {
        let trimmed = expected_target.trim();
        if trimmed.is_empty() || ticket.target_device_id != trimmed {
            return Err(ApiError::Forbidden(
                "中转票据与目标设备不匹配".to_string(),
            ));
        }
    }

    if let Some(expected_session_id) = req.expected_session_id {
        if ticket.session_id != expected_session_id {
            return Err(ApiError::Forbidden(
                "中转票据与会话 ID 不匹配".to_string(),
            ));
        }
    }

    // Security invariant (I15): live associated SessionGrant MUST exist, be non-revoked,
    // unexpired (`now < grant.expires_at`), and match target device + bound SPKI.
    let Some(grant) = state.db.get_session_grant(ticket.session_id)? else {
        return Err(ApiError::Unauthorized(
            "关联会话授权不存在或已过期，中转票据失效".to_string(),
        ));
    };
    if grant.revoked {
        return Err(ApiError::Forbidden(
            "关联会话授权已被撤销，中转票据失效".to_string(),
        ));
    }
    if grant.expires_at <= now {
        return Err(ApiError::Unauthorized(
            "关联会话授权已过期，中转票据失效".to_string(),
        ));
    }
    if grant.target_device_id != ticket.target_device_id {
        return Err(ApiError::Forbidden(
            "关联会话授权与中转票据目标设备不匹配".to_string(),
        ));
    }
    let Some(ref bound_spki) = grant.controller_spki_sha256 else {
        return Err(ApiError::Forbidden(
            "关联会话授权未绑定主控端 SPKI 指纹，中转票据失效".to_string(),
        ));
    };
    if !ct_eq_bytes(bound_spki.as_bytes(), ticket.controller_spki_sha256.as_bytes()) {
        return Err(ApiError::Forbidden(
            "关联会话授权与中转票据主控端 SPKI 指纹不匹配".to_string(),
        ));
    }

    let effective_expires_at = ticket.expires_at.min(grant.expires_at);
    Ok(Json(VerifyRelayTicketResponse {
        valid: true,
        ticket_id: ticket.ticket_id,
        session_id: ticket.session_id,
        target_device_id: ticket.target_device_id.clone(),
        controller_spki_sha256: ticket.controller_spki_sha256.clone(),
        expires_at: effective_expires_at,
        supports_business_bus: ticket.supports_business_bus,
        supports_media_direct: ticket.supports_media_direct,
    }))
}

async fn report_candidates(
    State(state): State<AppState>,
    Extension(store): Extension<RelayStore>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<ReportRelayCandidatesRequest>,
) -> Result<Json<RelayCandidatesResponse>, ApiError> {
    let device_id = validate_device_id(&req.device_id)?;
    if req.candidates.len() > MAX_CANDIDATES_PER_DEVICE {
        return Err(ApiError::BadRequest(format!(
            "单设备上报候选数量不得超过 {MAX_CANDIDATES_PER_DEVICE}"
        )));
    }

    let Some(_) = state.db.get_device_for_user(&user.user_id, &device_id)? else {
        return Err(ApiError::NotFound(
            "目标设备不存在或不属于当前账号".to_string(),
        ));
    };

    let ttl_secs = match req.ttl_secs {
        Some(ttl) if ttl <= 0 => {
            return Err(ApiError::BadRequest("候选 ttl_secs 必须为正整数".to_string()));
        }
        Some(ttl) => ttl.min(MAX_CANDIDATES_TTL_SECS),
        None => DEFAULT_CANDIDATES_TTL_SECS,
    };

    let sanitized = sanitize_relay_candidates(req.candidates)?;
    let now = Utc::now();
    let expires_at = now + Duration::seconds(ttl_secs);

    store.upsert_candidates(&user.user_id, &device_id, &sanitized, now, expires_at)?;

    Ok(Json(RelayCandidatesResponse {
        device_id,
        candidates: sanitized,
        updated_at: now,
        expires_at,
    }))
}

async fn get_candidates(
    State(state): State<AppState>,
    Extension(store): Extension<RelayStore>,
    AuthenticatedUser(user): AuthenticatedUser,
    AxumPath(device_id): AxumPath<String>,
) -> Result<Json<RelayCandidatesResponse>, ApiError> {
    let device_id = validate_device_id(&device_id)?;
    let Some(_) = state.db.get_device_for_user(&user.user_id, &device_id)? else {
        return Err(ApiError::NotFound(
            "目标设备不存在或不属于当前账号".to_string(),
        ));
    };

    let now = Utc::now();
    let response = store
        .get_candidates(&user.user_id, &device_id, now)?
        .unwrap_or(RelayCandidatesResponse {
            device_id,
            candidates: Vec::new(),
            updated_at: now,
            expires_at: now,
        });
    Ok(Json(response))
}

fn authorize_relay_target(
    state: &AppState,
    user_id: &str,
    target_device_id: &str,
    controller_spki_sha256: &str,
    session_id: Uuid,
    now: DateTime<Utc>,
) -> Result<SessionGrantRecord, ApiError> {
    if let Some(device) = state.db.get_device_for_user(user_id, target_device_id)? {
        if !device.allow_remote {
            return Err(ApiError::Forbidden(
                "目标设备已关闭「允许本机被远程」开关".to_string(),
            ));
        }
        let Some(grant) = state.db.get_session_grant(session_id)? else {
            return Err(ApiError::Forbidden(
                "缺少有效的关联会话授权，拒绝签发中转票据".to_string(),
            ));
        };
        if grant.user_id != user_id || grant.target_device_id != target_device_id {
            return Err(ApiError::Forbidden(
                "会话授权与目标设备或当前账号不匹配".to_string(),
            ));
        }
        if grant.revoked || grant.expires_at <= now {
            return Err(ApiError::Forbidden(
                "会话授权已撤销或已过期，拒绝签发中转票据".to_string(),
            ));
        }
        let Some(ref bound_spki) = grant.controller_spki_sha256 else {
            return Err(ApiError::Forbidden(
                "会话授权未绑定主控端 SPKI 指纹，拒绝签发中转票据".to_string(),
            ));
        };
        if !ct_eq_bytes(bound_spki.as_bytes(), controller_spki_sha256.as_bytes()) {
            return Err(ApiError::Forbidden(
                "请求 SPKI 与会话授权绑定的主控端 SPKI 不一致".to_string(),
            ));
        }
        return Ok(grant);
    }

    // Cross-account remote assist path: allow issuing a relay ticket ONLY when a valid,
    // unexpired, non-revoked SessionGrant exists targeting `target_device_id` and explicitly
    // bound to `controller_spki_sha256`, and the host device still has `allow_remote = true`.
    if let Some(grant) = state.db.get_session_grant(session_id)? {
        if grant.target_device_id == target_device_id {
            let Some(host_device) = state
                .db
                .get_device_for_user(&grant.user_id, target_device_id)?
            else {
                return Err(ApiError::NotFound(
                    "目标设备不存在或不属于当前账号".to_string(),
                ));
            };
            if !host_device.allow_remote {
                return Err(ApiError::Forbidden(
                    "目标设备已关闭「允许本机被远程」开关".to_string(),
                ));
            }
            if grant.revoked || grant.expires_at <= now {
                return Err(ApiError::Forbidden(
                    "会话授权已撤销或已过期，拒绝签发中转票据".to_string(),
                ));
            }
            let spki_matches = grant.controller_spki_sha256.as_deref().is_some_and(|bound| {
                ct_eq_bytes(bound.as_bytes(), controller_spki_sha256.as_bytes())
            });
            if !spki_matches {
                return Err(ApiError::Forbidden(
                    "请求 SPKI 与会话授权绑定的主控端 SPKI 不一致".to_string(),
                ));
            }
            return Ok(grant);
        }
    }

    Err(ApiError::NotFound(
        "目标设备不存在或不属于当前账号".to_string(),
    ))
}

fn sanitize_relay_candidates(
    candidates: Vec<ConnectionCandidate>,
) -> Result<Vec<ConnectionCandidate>, ApiError> {
    let mut best_by_key: HashMap<(u8, String), ConnectionCandidate> = HashMap::new();
    for mut cand in candidates {
        let trimmed = cand.addr.trim().to_string();
        if trimmed.is_empty() || trimmed.len() > MAX_CANDIDATE_ADDR_LEN {
            return Err(ApiError::BadRequest(
                "候选地址不能为空且长度不得超过 256 字符".to_string(),
            ));
        }
        if trimmed.bytes().any(|b| b.is_ascii_control()) {
            return Err(ApiError::BadRequest(
                "候选地址包含非法控制字符".to_string(),
            ));
        }
        cand.addr = trimmed;

        // Always filter Clash/Mihomo fake-IP TUN range (`198.18.0.0/15`), while preserving
        // Tailscale / CGNAT virtual mesh addresses (`100.64.0.0/10`) for `P2pVirtual`.
        if let Ok(sock) = cand.addr.parse::<SocketAddr>() {
            if let IpAddr::V4(v4) = sock.ip() {
                if is_clash_fake_ip(v4) {
                    continue;
                }
            }
        }

        let key = (candidate_type_tag(cand.candidate_type), cand.addr.clone());
        match best_by_key.get_mut(&key) {
            Some(existing) if cand.priority > existing.priority => {
                existing.priority = cand.priority;
            }
            Some(_) => {}
            None => {
                best_by_key.insert(key, cand);
            }
        }
    }

    let mut out: Vec<ConnectionCandidate> = best_by_key.into_values().collect();
    out.sort_by(|a, b| {
        b.priority
            .cmp(&a.priority)
            .then_with(|| a.addr.cmp(&b.addr))
    });
    Ok(out)
}

fn is_clash_fake_ip(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

fn candidate_type_tag(ty: CandidateType) -> u8 {
    match ty {
        CandidateType::LanIpv4 => 1,
        CandidateType::LanIpv6 => 2,
        CandidateType::P2pVirtual => 3,
        CandidateType::Relay => 4,
    }
}

fn derive_server_relay_signing_key(state: &AppState) -> Result<[u8; 32], ApiError> {
    let base_secret = match std::env::var("LINKPULSE_RELAY_SIGNING_SECRET")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        Some(override_secret) => override_secret,
        None => state.db.get_or_init_jwt_secret()?,
    };
    Ok(derive_relay_key_from_secret(&base_secret))
}

fn derive_relay_key_from_secret(secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"linkpulse-relay-ticket-signing-key-v1:");
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    key
}

fn canonical_relay_ticket_bytes(ticket: &RelayTicket) -> Vec<u8> {
    fn push_len_str(buf: &mut Vec<u8>, s: &str) {
        let bytes = s.as_bytes();
        buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(bytes);
    }

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"LP-RELAY-TICKET-V1\0");
    out.extend_from_slice(ticket.ticket_id.as_bytes());
    push_len_str(&mut out, &ticket.relay_url);
    out.extend_from_slice(ticket.session_id.as_bytes());
    push_len_str(&mut out, &ticket.target_device_id);
    push_len_str(&mut out, &ticket.controller_spki_sha256);
    out.extend_from_slice(&ticket.expires_at.timestamp().to_be_bytes());
    out.extend_from_slice(&ticket.expires_at.timestamp_subsec_nanos().to_be_bytes());
    out.push(u8::from(ticket.supports_business_bus));
    out.push(u8::from(ticket.supports_media_direct));
    out
}

fn sign_relay_ticket(key: &[u8; 32], ticket: &RelayTicket) -> String {
    let payload = canonical_relay_ticket_bytes(ticket);
    let mac = hmac_sha256(key, &payload);
    format!("{RELAY_TICKET_TOKEN_PREFIX}{}", hex_encode(&mac))
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed[..32]);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash[..32]);
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

fn resolve_sqlite_path() -> Option<PathBuf> {
    if let Ok(raw) = std::env::var("LINKPULSE_P4_DB_PATH") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return (trimmed != ":memory:").then(|| PathBuf::from(trimmed));
        }
    }
    if let Ok(raw) = std::env::var("LINKPULSE_DB_PATH") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return (trimmed != ":memory:").then(|| PathBuf::from(trimmed));
        }
    }
    let is_server_bin = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .is_some_and(|stem| stem.eq_ignore_ascii_case("linkpulse-server"));
    if is_server_bin {
        return Some(PathBuf::from("./data/linkpulse.db"));
    }
    None
}

fn validate_device_id(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DEVICE_ID_LEN {
        return Err(ApiError::BadRequest(format!(
            "device_id 不能为空且长度不得超过 {MAX_DEVICE_ID_LEN} 字符"
        )));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(ApiError::BadRequest(
            "device_id 包含非法控制字符".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_hmac_matches_rfc4231_and_detects_tampering() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        let key = derive_relay_key_from_secret("server-secret-alpha");
        let mut ticket = RelayTicket {
            ticket_id: Uuid::new_v4(),
            relay_url: DEFAULT_RELAY_URL.to_string(),
            session_id: Uuid::new_v4(),
            target_device_id: "dev-win-1".to_string(),
            controller_spki_sha256: "spki-1111222233334444".to_string(),
            token: String::new(),
            expires_at: Utc::now() + Duration::seconds(120),
            supports_business_bus: true,
            supports_media_direct: false,
        };
        ticket.token = sign_relay_ticket(&key, &ticket);

        // Tampering supports_media_direct or target_device_id changes signature.
        let mut tampered_media = ticket.clone();
        tampered_media.supports_media_direct = true;
        assert_ne!(sign_relay_ticket(&key, &tampered_media), ticket.token);

        let mut tampered_target = ticket.clone();
        tampered_target.target_device_id = "dev-win-2".to_string();
        assert_ne!(sign_relay_ticket(&key, &tampered_target), ticket.token);
    }

    #[test]
    fn sanitize_candidates_strips_clash_fake_ip_but_keeps_tailscale_virtual_mesh() {
        let cleaned = sanitize_relay_candidates(vec![
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "198.18.0.1:48189".to_string(),
                priority: 100,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: "100.64.12.34:48189".to_string(),
                priority: 80,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: "100.64.12.34:48189".to_string(),
                priority: 95,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "192.168.1.50:48189".to_string(),
                priority: 100,
            },
        ])
        .expect("sanitize candidates");

        assert_eq!(cleaned.len(), 2);
        assert_eq!(cleaned[0].addr, "192.168.1.50:48189");
        assert_eq!(cleaned[1].addr, "100.64.12.34:48189");
        assert_eq!(cleaned[1].priority, 95);
    }

    #[tokio::test]
    async fn verify_relay_ticket_enforces_live_grant_expiry_and_revocation_independently_of_ticket_ttl()
    {
        use linkpulse_proto::{SessionPermission, UserProfile};

        let db = crate::db::Database::open_in_memory().expect("in-memory db");
        let user = db
            .create_user("i15-unit@example.com", "Unit", "hash")
            .expect("create user");
        let state = AppState::new(db.clone(), "i15-unit-secret-0123456789".to_string());
        let store = RelayStore::open_in_memory().expect("in-memory relay store");
        let signing_key = derive_server_relay_signing_key(&state).expect("signing key");
        let spki = "spki-1111111111111111111111111111111111111111111111111111111111111111";
        let now = Utc::now();

        let make_signed_ticket = |session_id: Uuid, ticket_expires_at: DateTime<Utc>| {
            let mut ticket = RelayTicket {
                ticket_id: Uuid::new_v4(),
                relay_url: DEFAULT_RELAY_URL.to_string(),
                session_id,
                target_device_id: "dev-unit-1".to_string(),
                controller_spki_sha256: spki.to_string(),
                token: String::new(),
                expires_at: ticket_expires_at,
                supports_business_bus: true,
                supports_media_direct: false,
            };
            ticket.token = sign_relay_ticket(&signing_key, &ticket);
            ticket
        };

        // 1. Ticket itself is unexpired (+120s), but associated session_grant expired (-5s) -> Unauthorized.
        let expired_grant_sid = Uuid::new_v4();
        db.insert_session_grant(
            expired_grant_sid,
            &user.user_id,
            "dev-unit-1",
            "tok-exp-grant",
            Some(spki),
            &SessionPermission::view_only(),
            None,
            now - Duration::seconds(60),
            now - Duration::seconds(5),
        )
        .expect("insert expired grant");
        let unexpired_ticket_for_expired_grant =
            make_signed_ticket(expired_grant_sid, now + Duration::seconds(120));
        let err = verify_relay_ticket(
            State(state.clone()),
            Extension(store.clone()),
            AuthenticatedUser(UserProfile {
                user_id: user.user_id.clone(),
                account: user.account.clone(),
                display_name: user.display_name.clone(),
            }),
            Json(VerifyRelayTicketRequest {
                ticket: unexpired_ticket_for_expired_grant,
                expected_controller_spki_sha256: Some(spki.to_string()),
                expected_target_device_id: Some("dev-unit-1".to_string()),
                expected_session_id: Some(expired_grant_sid),
            }),
        )
        .await
        .expect_err("ticket with expired associated session_grant MUST be rejected");
        assert!(matches!(err, ApiError::Unauthorized(_)));

        // 2. Live unexpired grant passes, and effective expires_at is capped to grant.expires_at.
        let live_sid = Uuid::new_v4();
        let grant_exp = now + Duration::seconds(20);
        db.insert_session_grant(
            live_sid,
            &user.user_id,
            "dev-unit-1",
            "tok-live-grant",
            Some(spki),
            &SessionPermission::view_only(),
            None,
            now,
            grant_exp,
        )
        .expect("insert live grant");
        let live_ticket = make_signed_ticket(live_sid, now + Duration::seconds(120));
        store
            .record_ticket(&user.user_id, &live_ticket, now)
            .expect("record ticket");
        let ok = verify_relay_ticket(
            State(state.clone()),
            Extension(store.clone()),
            AuthenticatedUser(UserProfile {
                user_id: user.user_id.clone(),
                account: user.account.clone(),
                display_name: user.display_name.clone(),
            }),
            Json(VerifyRelayTicketRequest {
                ticket: live_ticket.clone(),
                expected_controller_spki_sha256: Some(spki.to_string()),
                expected_target_device_id: Some("dev-unit-1".to_string()),
                expected_session_id: Some(live_sid),
            }),
        )
        .await
        .expect("valid ticket with live grant must verify");
        assert!(ok.0.valid);
        assert!(ok.0.expires_at <= grant_exp);

        // 3. Revoking the relay ticket itself in RelayStore rejects verification -> Forbidden.
        assert_eq!(store.revoke_tickets_for_session(live_sid).unwrap(), 1);
        let rev_ticket_err = verify_relay_ticket(
            State(state),
            Extension(store),
            AuthenticatedUser(user),
            Json(VerifyRelayTicketRequest {
                ticket: live_ticket,
                expected_controller_spki_sha256: Some(spki.to_string()),
                expected_target_device_id: Some("dev-unit-1".to_string()),
                expected_session_id: Some(live_sid),
            }),
        )
        .await
        .expect_err("revoked relay ticket MUST be rejected");
        assert!(matches!(rev_ticket_err, ApiError::Forbidden(_)));
    }
}
