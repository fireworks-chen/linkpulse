use std::{
    collections::HashMap,
    fmt::Write as _,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use axum::{
    extract::{
        ws::{Message as WsMessage, WebSocket, WebSocketUpgrade},
        Path as AxumPath, Query, State,
    },
    http::{header::AUTHORIZATION, HeaderMap, StatusCode},
    response::Response,
    routing::{get, post},
    Extension, Json, Router,
};
use chrono::{DateTime, Duration, Utc};
use futures_util::{SinkExt, StreamExt};
use linkpulse_proto::{CandidateType, ConnectionCandidate, RelayTicket, RelayTicketRequest};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc, watch};
use uuid::Uuid;

use crate::{
    auth::{ct_eq_bytes, validate_spki_sha256, AuthenticatedUser},
    db::SessionGrantRecord,
    error::ApiError,
    AppState,
};

pub const RELAY_TUNNEL_PATH: &str = "/api/v1/relay/tunnel";
pub const RELAY_TUNNEL_WS_ALIAS_PATH: &str = "/ws/relay";
pub const RELAY_PROTOCOL_VERSION: &str = "LP-RELAY-V1";
pub const RELAY_TICKET_HEADER: &str = "x-linkpulse-relay-ticket";
pub const RELAY_PROTOCOL_HEADER: &str = "x-linkpulse-protocol";
pub const RELAY_TICKET_ID_HEADER: &str = "x-linkpulse-ticket-id";
pub const RELAY_SESSION_ID_HEADER: &str = "x-linkpulse-session-id";
pub const RELAY_TARGET_DEVICE_HEADER: &str = "x-linkpulse-target-device-id";
pub const RELAY_CONTROLLER_SPKI_HEADER: &str = "x-linkpulse-controller-spki";
pub const RELAY_ROLE_HEADER: &str = "x-linkpulse-relay-role";

const DEFAULT_RELAY_TICKET_TTL_SECS: i64 = 180;
const MAX_RELAY_TICKET_TTL_SECS: i64 = 300;
const DEFAULT_CANDIDATES_TTL_SECS: i64 = 600;
const MAX_CANDIDATES_TTL_SECS: i64 = 3600;
const MAX_CANDIDATES_PER_DEVICE: usize = 32;
const MAX_DEVICE_ID_LEN: usize = 128;
const MAX_CANDIDATE_ADDR_LEN: usize = 256;
const RELAY_TICKET_TOKEN_PREFIX: &str = "lpr1.";
const RELAY_CHANNEL_CAPACITY: usize = 128;
const MAX_RELAY_FRAME_BYTES: usize = 4 * 1024 * 1024;
const MAX_ACTIVE_RELAY_SLOTS: usize = 2048;
const RELAY_LIVENESS_CHECK_INTERVAL: StdDuration = StdDuration::from_secs(1);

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

    pub fn open_shared(conn: Arc<Mutex<Connection>>) -> Result<Self, ApiError> {
        {
            let guard = conn
                .lock()
                .map_err(|_| ApiError::Database("relay mutex poisoned".to_string()))?;
            init_relay_schema_on_conn(&guard)?;
        }
        Ok(Self { conn })
    }

    pub fn from_database(db: &crate::db::Database) -> Result<Self, ApiError> {
        Self::open_shared(db.shared_connection())
    }

    fn init(conn: Connection) -> Result<Self, ApiError> {
        init_relay_schema_on_conn(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn get_ticket(&self, ticket_id: Uuid) -> Result<Option<(RelayTicket, bool)>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("relay mutex poisoned".to_string()))?;
        conn.query_row(
            "SELECT ticket_id, session_id, target_device_id, controller_spki_sha256,
                    relay_url, supports_business_bus, supports_media_direct, revoked, expires_at
             FROM relay_tickets
             WHERE ticket_id = ?1",
            params![ticket_id.to_string()],
            map_relay_ticket_row,
        )
        .optional()
        .map_err(|err| ApiError::Database(err.to_string()))
    }

    pub fn list_tickets_for_session(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<(RelayTicket, bool)>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("relay mutex poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT ticket_id, session_id, target_device_id, controller_spki_sha256,
                        relay_url, supports_business_bus, supports_media_direct, revoked, expires_at
                 FROM relay_tickets
                 WHERE session_id = ?1
                 ORDER BY issued_at DESC",
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;
        let rows = stmt
            .query_map(params![session_id.to_string()], map_relay_ticket_row)
            .map_err(|err| ApiError::Database(err.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|err| ApiError::Database(err.to_string()))?);
        }
        Ok(out)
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

#[derive(Clone)]
enum RelayStoreSlot {
    Explicit(RelayStore),
    SharedFromState {
        initialized_instance_id: Arc<Mutex<Option<String>>>,
    },
}

impl RelayStoreSlot {
    fn resolve(&self, db: &crate::db::Database) -> Result<RelayStore, ApiError> {
        match self {
            Self::Explicit(store) => Ok(store.clone()),
            Self::SharedFromState {
                initialized_instance_id,
            } => {
                let conn = db.shared_connection();
                let mut init_guard = initialized_instance_id
                    .lock()
                    .map_err(|_| ApiError::Database("relay init mutex poisoned".to_string()))?;
                if init_guard.as_deref() != Some(db.instance_id()) {
                    {
                        let conn_guard = conn.lock().map_err(|_| {
                            ApiError::Database("relay mutex poisoned".to_string())
                        })?;
                        init_relay_schema_on_conn(&conn_guard)?;
                    }
                    *init_guard = Some(db.instance_id().to_string());
                }
                Ok(RelayStore { conn })
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayPeerRole {
    Controller,
    Host,
}

type RelaySlotKey = (Uuid, Uuid);

struct RelaySlotGuard {
    slots: Arc<Mutex<HashMap<RelaySlotKey, RelaySlotEntry>>>,
    key: RelaySlotKey,
    slot_id: Uuid,
}

impl Drop for RelaySlotGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.slots.lock() {
            let should_remove = guard
                .get(&self.key)
                .is_some_and(|entry| entry.slot_id() == self.slot_id);
            if should_remove {
                guard.remove(&self.key);
            }
        }
    }
}

enum RelaySlotEntry {
    Waiting {
        slot_id: Uuid,
        waiting_role: RelayPeerRole,
        peer_outbound_tx: mpsc::Sender<Vec<u8>>,
        peer_inbound_rx: mpsc::Receiver<Vec<u8>>,
        shutdown_tx: watch::Sender<bool>,
        guard: Arc<RelaySlotGuard>,
    },
    Active {
        slot_id: Uuid,
    },
}

impl RelaySlotEntry {
    fn slot_id(&self) -> Uuid {
        match self {
            Self::Waiting { slot_id, .. } | Self::Active { slot_id } => *slot_id,
        }
    }
}

struct RelaySlotHandle {
    slot_id: Uuid,
    outbound_tx: mpsc::Sender<Vec<u8>>,
    inbound_rx: mpsc::Receiver<Vec<u8>>,
    shutdown_tx: watch::Sender<bool>,
    shutdown_rx: watch::Receiver<bool>,
    _guard: Arc<RelaySlotGuard>,
}

#[derive(Clone, Default)]
pub struct RelayTunnelHub {
    slots: Arc<Mutex<HashMap<RelaySlotKey, RelaySlotEntry>>>,
}

impl RelayTunnelHub {
    fn check_slot_available(
        &self,
        key: RelaySlotKey,
        role: RelayPeerRole,
    ) -> Result<(), ApiError> {
        let mut guard = self
            .slots
            .lock()
            .map_err(|_| ApiError::Internal("relay hub mutex poisoned".to_string()))?;
        if let Some(existing) = guard.get(&key) {
            match existing {
                RelaySlotEntry::Waiting {
                    waiting_role,
                    shutdown_tx,
                    ..
                } => {
                    if *shutdown_tx.borrow() {
                        guard.remove(&key);
                        return Ok(());
                    }
                    if *waiting_role == role {
                        return Err(ApiError::Conflict(
                            "该中转票据同角色连接已存在，拒绝重复接入".to_string(),
                        ));
                    }
                    return Ok(());
                }
                RelaySlotEntry::Active { .. } => {
                    return Err(ApiError::Conflict(
                        "该中转票据隧道已配对建立，拒绝第三方重复接入".to_string(),
                    ));
                }
            }
        }
        if guard.len() >= MAX_ACTIVE_RELAY_SLOTS {
            return Err(ApiError::TooManyRequests(
                "中转隧道活跃会话数已达上限，请稍后再试".to_string(),
            ));
        }
        Ok(())
    }

    fn join_or_create_slot(
        &self,
        key: RelaySlotKey,
        role: RelayPeerRole,
    ) -> Result<RelaySlotHandle, ApiError> {
        let mut guard = self
            .slots
            .lock()
            .map_err(|_| ApiError::Internal("relay hub mutex poisoned".to_string()))?;

        if let Some(existing) = guard.get(&key) {
            let remove_stale = matches!(
                existing,
                RelaySlotEntry::Waiting { shutdown_tx, .. } if *shutdown_tx.borrow()
            );
            if remove_stale {
                guard.remove(&key);
            }
        }

        if let Some(existing) = guard.remove(&key) {
            match existing {
                RelaySlotEntry::Waiting {
                    slot_id,
                    waiting_role,
                    peer_outbound_tx,
                    peer_inbound_rx,
                    shutdown_tx,
                    guard: slot_guard,
                } => {
                    if waiting_role == role {
                        // Restore waiting slot untouched and reject duplicate role.
                        guard.insert(
                            key,
                            RelaySlotEntry::Waiting {
                                slot_id,
                                waiting_role,
                                peer_outbound_tx,
                                peer_inbound_rx,
                                shutdown_tx,
                                guard: slot_guard,
                            },
                        );
                        return Err(ApiError::Conflict(
                            "该中转票据同角色连接已存在，拒绝重复接入".to_string(),
                        ));
                    }
                    guard.insert(key, RelaySlotEntry::Active { slot_id });
                    let shutdown_rx = shutdown_tx.subscribe();
                    return Ok(RelaySlotHandle {
                        slot_id,
                        outbound_tx: peer_outbound_tx,
                        inbound_rx: peer_inbound_rx,
                        shutdown_tx,
                        shutdown_rx,
                        _guard: slot_guard,
                    });
                }
                RelaySlotEntry::Active { slot_id } => {
                    guard.insert(key, RelaySlotEntry::Active { slot_id });
                    return Err(ApiError::Conflict(
                        "该中转票据隧道已配对建立，拒绝第三方重复接入".to_string(),
                    ));
                }
            }
        }

        if guard.len() >= MAX_ACTIVE_RELAY_SLOTS {
            return Err(ApiError::TooManyRequests(
                "中转隧道活跃会话数已达上限，请稍后再试".to_string(),
            ));
        }

        let slot_id = Uuid::new_v4();
        let (a_to_b_tx, a_to_b_rx) = mpsc::channel::<Vec<u8>>(RELAY_CHANNEL_CAPACITY);
        let (b_to_a_tx, b_to_a_rx) = mpsc::channel::<Vec<u8>>(RELAY_CHANNEL_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let slot_guard = Arc::new(RelaySlotGuard {
            slots: Arc::clone(&self.slots),
            key,
            slot_id,
        });

        guard.insert(
            key,
            RelaySlotEntry::Waiting {
                slot_id,
                waiting_role: role,
                peer_outbound_tx: b_to_a_tx,
                peer_inbound_rx: a_to_b_rx,
                shutdown_tx: shutdown_tx.clone(),
                guard: Arc::clone(&slot_guard),
            },
        );

        Ok(RelaySlotHandle {
            slot_id,
            outbound_tx: a_to_b_tx,
            inbound_rx: b_to_a_rx,
            shutdown_tx,
            shutdown_rx,
            _guard: slot_guard,
        })
    }

    fn cancel_waiting_slot(&self, key: RelaySlotKey, slot_id: Uuid) {
        if let Ok(mut guard) = self.slots.lock() {
            let is_matching_waiting = matches!(
                guard.get(&key),
                Some(RelaySlotEntry::Waiting { slot_id: existing_id, .. }) if *existing_id == slot_id
            );
            if is_matching_waiting {
                guard.remove(&key);
            }
        }
    }
}

fn routes_with_slot(slot: RelayStoreSlot) -> Router<AppState> {
    Router::new()
        .route("/api/v1/relay/ticket", post(issue_relay_ticket))
        .route("/api/v1/relay/ticket/verify", post(verify_relay_ticket))
        .route("/api/v1/relay/candidates", post(report_candidates))
        .route("/api/v1/relay/candidates/{device_id}", get(get_candidates))
        .route(RELAY_TUNNEL_PATH, get(ws_relay_tunnel))
        .route(RELAY_TUNNEL_WS_ALIAS_PATH, get(ws_relay_tunnel))
        .layer(Extension(slot))
        .layer(Extension(RelayTunnelHub::default()))
}

/// P4 cross-network candidate signaling, SPKI-bound business-bus relay ticket APIs, and the
/// authenticated opaque TLS 1.3 mTLS WebSocket relay tunnel (`/api/v1/relay/tunnel`, `/ws/relay`).
pub fn routes() -> Router<AppState> {
    routes_with_slot(RelayStoreSlot::SharedFromState {
        initialized_instance_id: Arc::new(Mutex::new(None)),
    })
}

/// Builds the cross-network relay sub-router backed by an explicit [`RelayStore`].
pub fn routes_with_store(store: RelayStore) -> Router<AppState> {
    routes_with_slot(RelayStoreSlot::Explicit(store))
}

async fn issue_relay_ticket(
    State(state): State<AppState>,
    Extension(slot): Extension<RelayStoreSlot>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<RelayTicketRequest>,
) -> Result<(StatusCode, Json<RelayTicket>), ApiError> {
    let store = slot.resolve(&state.db)?;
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
    // Security invariant (I15 + N09): relay ticket lifetime MUST NEVER exceed its associated
    // SessionGrant (nor its parent assist grant, already capped in `authorize_relay_target`).
    let expires_at = requested_expires_at.min(grant.expires_at);
    if expires_at <= now {
        return Err(ApiError::Forbidden(
            "关联会话授权已过期，拒绝签发中转票据".to_string(),
        ));
    }
    let relay_url = resolve_relay_tunnel_url();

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

    // I14: Push RelayTunnelRequested to the target host's live signaling WebSocket under
    // the host owner's account (`grant.user_id`, supporting both same-account and cross-account
    // assist sessions) so the host launches `RelayHostTunnel` automatically.
    let target_owner_user_id = grant.user_id;
    let notified = state
        .hub
        .notify_relay_tunnel_requested(&target_owner_user_id, ticket.clone())
        .await;
    tracing::info!(
        caller_user_id = %user.user_id,
        %target_owner_user_id,
        ticket_id = %ticket.ticket_id,
        session_id = %ticket.session_id,
        target_device_id = %ticket.target_device_id,
        notified,
        "Issued relay ticket and pushed RelayTunnelRequested to target host"
    );

    Ok((StatusCode::CREATED, Json(ticket)))
}

/// Verifies a signed [`RelayTicket`] against cryptographic HMAC signature, honest business-only
/// capability bounds, ticket revocation/expiry, SPKI/session/target bindings, and live
/// [`SessionGrantRecord`] validity (`min(ticket.expires_at, grant.expires_at)`).
pub fn verify_relay_ticket_for_state(
    state: &AppState,
    store: &RelayStore,
    ticket: &RelayTicket,
    expected_controller_spki_sha256: Option<&str>,
    expected_target_device_id: Option<&str>,
    expected_session_id: Option<Uuid>,
    now: DateTime<Utc>,
) -> Result<(VerifyRelayTicketResponse, SessionGrantRecord), ApiError> {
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

    let signing_key = derive_server_relay_signing_key(state)?;
    let expected_token = sign_relay_ticket(&signing_key, ticket);
    if !ct_eq_bytes(ticket.token.as_bytes(), expected_token.as_bytes()) {
        return Err(ApiError::Unauthorized("中转票据签名校验失败".to_string()));
    }

    if ticket.expires_at <= now {
        return Err(ApiError::Unauthorized("中转票据已过期".to_string()));
    }
    if store.is_ticket_revoked(ticket.ticket_id)? {
        return Err(ApiError::Forbidden("中转票据已被撤销".to_string()));
    }

    if let Some(expected_spki) = expected_controller_spki_sha256 {
        let trimmed = expected_spki.trim();
        if trimmed.is_empty()
            || !ct_eq_bytes(ticket.controller_spki_sha256.as_bytes(), trimmed.as_bytes())
        {
            return Err(ApiError::Forbidden(
                "中转票据与主控端 SPKI 指纹不匹配".to_string(),
            ));
        }
    }

    if let Some(expected_target) = expected_target_device_id {
        let trimmed = expected_target.trim();
        if trimmed.is_empty() || ticket.target_device_id != trimmed {
            return Err(ApiError::Forbidden(
                "中转票据与目标设备不匹配".to_string(),
            ));
        }
    }

    if let Some(expected_session_id) = expected_session_id {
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

    if let Some(device) = state
        .db
        .get_device_for_user(&grant.user_id, &grant.target_device_id)?
    {
        if !device.allow_remote {
            return Err(ApiError::Forbidden(
                "目标设备已关闭「允许本机被远程」开关，中转票据失效".to_string(),
            ));
        }
    }

    // Security invariant (N09): if `grant` is a secondary child grant, ALSO verify its parent
    // grant exists, is non-revoked, and is unexpired, capping effective expiry to
    // `min(ticket.expires_at, grant.expires_at, parent.expires_at)`.
    let mut effective_grant_expires_at = grant.expires_at;
    if let Some(parent_id) = grant.parent_session_id {
        if parent_id.is_nil() {
            return Err(ApiError::Unauthorized(
                "关联父级会话授权无效，中转票据失效".to_string(),
            ));
        }
        let Some(parent) = state.db.get_session_grant(parent_id)? else {
            return Err(ApiError::Unauthorized(
                "关联父级会话授权不存在或已过期，中转票据失效".to_string(),
            ));
        };
        if parent.revoked {
            return Err(ApiError::Forbidden(
                "关联父级会话授权已被撤销，中转票据失效".to_string(),
            ));
        }
        if parent.expires_at <= now {
            return Err(ApiError::Unauthorized(
                "关联父级会话授权已过期，中转票据失效".to_string(),
            ));
        }
        if parent.user_id != grant.user_id || parent.target_device_id != grant.target_device_id {
            return Err(ApiError::Forbidden(
                "关联父级会话授权与中转票据目标不匹配".to_string(),
            ));
        }
        effective_grant_expires_at = effective_grant_expires_at.min(parent.expires_at);
    }

    let effective_expires_at = ticket.expires_at.min(effective_grant_expires_at);
    if effective_expires_at <= now {
        return Err(ApiError::Unauthorized("中转票据或会话授权已过期".to_string()));
    }

    let response = VerifyRelayTicketResponse {
        valid: true,
        ticket_id: ticket.ticket_id,
        session_id: ticket.session_id,
        target_device_id: ticket.target_device_id.clone(),
        controller_spki_sha256: ticket.controller_spki_sha256.clone(),
        expires_at: effective_expires_at,
        supports_business_bus: ticket.supports_business_bus,
        supports_media_direct: ticket.supports_media_direct,
    };
    Ok((response, grant))
}

async fn verify_relay_ticket(
    State(state): State<AppState>,
    Extension(slot): Extension<RelayStoreSlot>,
    AuthenticatedUser(_user): AuthenticatedUser,
    Json(req): Json<VerifyRelayTicketRequest>,
) -> Result<Json<VerifyRelayTicketResponse>, ApiError> {
    let store = slot.resolve(&state.db)?;
    let (response, _grant) = verify_relay_ticket_for_state(
        &state,
        &store,
        &req.ticket,
        req.expected_controller_spki_sha256.as_deref(),
        req.expected_target_device_id.as_deref(),
        req.expected_session_id,
        Utc::now(),
    )?;
    Ok(Json(response))
}

#[derive(Debug, Default, Deserialize)]
struct RelayTunnelQuery {
    #[serde(default)]
    ticket_id: Option<String>,
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    target_device_id: Option<String>,
    #[serde(default)]
    controller_spki_sha256: Option<String>,
    #[serde(default)]
    role: Option<String>,
}

struct RelayTunnelCredentials {
    ticket_token: String,
    ticket_id: Option<Uuid>,
    session_id: Uuid,
    target_device_id: Option<String>,
    controller_spki_sha256: String,
    role: RelayPeerRole,
    caller_jwt: Option<String>,
}

/// Production WebSocket business-bus relay tunnel endpoint (`/api/v1/relay/tunnel` and `/ws/relay`).
///
/// Authenticates `LP-RELAY-V1` / `X-LinkPulse-Relay-Ticket` + `session_id` + `controller_spki_sha256`
/// against signed ticket state and live `session_grants` expiry/revocation BEFORE WebSocket upgrade,
/// pairs host and controller sockets by `(ticket_id, session_id)` with a hard
/// `min(ticket.expires_at, grant.expires_at)` timeout and instant revocation teardown, and relays
/// opaque TLS 1.3 mTLS binary frames end-to-end without terminating TLS.
async fn ws_relay_tunnel(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Extension(slot): Extension<RelayStoreSlot>,
    Extension(hub): Extension<RelayTunnelHub>,
    headers: HeaderMap,
    Query(query): Query<RelayTunnelQuery>,
) -> Result<Response, ApiError> {
    let store = slot.resolve(&state.db)?;
    let creds = extract_relay_tunnel_credentials(&headers, &query)?;
    let now = Utc::now();

    let mut stored_ticket = match creds.ticket_id {
        Some(ticket_id) => {
            let Some((ticket, _revoked)) = store.get_ticket(ticket_id)? else {
                return Err(ApiError::Unauthorized("未知或无效的中转票据".to_string()));
            };
            ticket
        }
        None => {
            let signing_key = derive_server_relay_signing_key(&state)?;
            let candidates = store.list_tickets_for_session(creds.session_id)?;
            candidates
                .into_iter()
                .map(|(t, _)| t)
                .find(|t| {
                    let expected = sign_relay_ticket(&signing_key, t);
                    ct_eq_bytes(expected.as_bytes(), creds.ticket_token.as_bytes())
                })
                .ok_or_else(|| {
                    ApiError::Unauthorized("中转票据无效或签名校验失败".to_string())
                })?
        }
    };
    stored_ticket.token = creds.ticket_token.clone();

    let (verified, grant) = verify_relay_ticket_for_state(
        &state,
        &store,
        &stored_ticket,
        Some(&creds.controller_spki_sha256),
        creds.target_device_id.as_deref(),
        Some(creds.session_id),
        now,
    )?;

    // Optional defense-in-depth: if caller also attached a user Bearer JWT alongside
    // `X-LinkPulse-Relay-Ticket`, verify account authorization for the requested role.
    if let Some(ref jwt) = creds.caller_jwt {
        let user = state.auth.verify_token(jwt)?;
        let authorized = match creds.role {
            RelayPeerRole::Host => user.user_id == grant.user_id,
            RelayPeerRole::Controller => {
                user.user_id == grant.user_id
                    || grant
                        .redeemer_user_id
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        == Some(user.user_id.as_str())
            }
        };
        if !authorized {
            return Err(ApiError::Forbidden(
                "当前账号无权以该角色接入此中转隧道".to_string(),
            ));
        }
    }

    let slot_key = (verified.ticket_id, verified.session_id);
    hub.check_slot_available(slot_key, creds.role)?;

    // Subscribe to revocation broadcasts BEFORE WebSocket upgrade to avoid any race window.
    let revocation_rx = state.db.subscribe_session_revocations();
    let effective_expires_at = verified.expires_at;
    let parent_session_id = grant.parent_session_id;
    let role = creds.role;

    Ok(ws.on_upgrade(move |socket| {
        handle_relay_tunnel_socket(
            socket,
            state,
            store,
            hub,
            slot_key,
            parent_session_id,
            role,
            effective_expires_at,
            revocation_rx,
        )
    }))
}

#[allow(clippy::too_many_arguments)]
async fn handle_relay_tunnel_socket(
    mut socket: WebSocket,
    state: AppState,
    store: RelayStore,
    hub: RelayTunnelHub,
    slot_key: RelaySlotKey,
    parent_session_id: Option<Uuid>,
    role: RelayPeerRole,
    effective_expires_at: DateTime<Utc>,
    mut revocation_rx: broadcast::Receiver<Uuid>,
) {
    let (ticket_id, session_id) = slot_key;
    let is_matching_revocation =
        |revoked_sid: Uuid| revoked_sid == session_id || parent_session_id == Some(revoked_sid);

    if !is_relay_session_still_live(&state, &store, ticket_id, session_id, effective_expires_at) {
        let _ = socket.send(WsMessage::Close(None)).await;
        return;
    }

    let remaining = match (effective_expires_at - Utc::now()).to_std() {
        Ok(dur) if !dur.is_zero() => dur,
        _ => {
            let _ = socket.send(WsMessage::Close(None)).await;
            return;
        }
    };

    let Ok(slot_handle) = hub.join_or_create_slot(slot_key, role) else {
        let _ = socket.send(WsMessage::Close(None)).await;
        return;
    };

    let RelaySlotHandle {
        slot_id,
        outbound_tx,
        mut inbound_rx,
        shutdown_tx,
        mut shutdown_rx,
        _guard,
    } = slot_handle;

    let (mut ws_tx, mut ws_rx) = socket.split();
    let deadline_sleep = tokio::time::sleep(remaining);
    tokio::pin!(deadline_sleep);
    let mut liveness_ticker = tokio::time::interval(RELAY_LIVENESS_CHECK_INTERVAL);
    liveness_ticker.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = &mut deadline_sleep => {
                let _ = shutdown_tx.send(true);
                break;
            }
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            rev = revocation_rx.recv() => {
                match rev {
                    Ok(revoked_sid) if is_matching_revocation(revoked_sid) => {
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                    Ok(_) => {}
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        if !is_relay_session_still_live(&state, &store, ticket_id, session_id, effective_expires_at) {
                            let _ = shutdown_tx.send(true);
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Closed) => {
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                }
            }
            _ = liveness_ticker.tick() => {
                if !is_relay_session_still_live(&state, &store, ticket_id, session_id, effective_expires_at) {
                    let _ = shutdown_tx.send(true);
                    break;
                }
            }
            from_peer = inbound_rx.recv() => {
                match from_peer {
                    Some(bytes) => {
                        if ws_tx.send(WsMessage::Binary(bytes.into())).await.is_err() {
                            let _ = shutdown_tx.send(true);
                            break;
                        }
                    }
                    None => {
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                }
            }
            incoming = ws_rx.next() => {
                match incoming {
                    Some(Ok(WsMessage::Binary(data))) => {
                        if data.len() > MAX_RELAY_FRAME_BYTES {
                            let _ = shutdown_tx.send(true);
                            break;
                        }
                        let mut payload = Some(data.to_vec());
                        let send_ok = loop {
                            let to_send = payload.take().expect("relay frame payload");
                            let send_fut = outbound_tx.reserve();
                            tokio::select! {
                                biased;
                                _ = &mut deadline_sleep => break false,
                                changed = shutdown_rx.changed() => {
                                    if changed.is_err() || *shutdown_rx.borrow() {
                                        break false;
                                    }
                                    payload = Some(to_send);
                                }
                                rev = revocation_rx.recv() => {
                                    match rev {
                                        Ok(revoked_sid) if is_matching_revocation(revoked_sid) => break false,
                                        Ok(_) => {
                                            payload = Some(to_send);
                                        }
                                        Err(broadcast::error::RecvError::Lagged(_)) => {
                                            if !is_relay_session_still_live(&state, &store, ticket_id, session_id, effective_expires_at) {
                                                break false;
                                            }
                                            payload = Some(to_send);
                                        }
                                        Err(broadcast::error::RecvError::Closed) => break false,
                                    }
                                }
                                permit = send_fut => {
                                    match permit {
                                        Ok(permit) => {
                                            permit.send(to_send);
                                            break true;
                                        }
                                        Err(_) => break false,
                                    }
                                }
                            }
                        };
                        if !send_ok {
                            let _ = shutdown_tx.send(true);
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Ping(payload))) => {
                        if ws_tx.send(WsMessage::Pong(payload)).await.is_err() {
                            let _ = shutdown_tx.send(true);
                            break;
                        }
                    }
                    Some(Ok(WsMessage::Pong(_))) => {}
                    Some(Ok(WsMessage::Close(_)))
                    | Some(Ok(WsMessage::Text(_)))
                    | Some(Err(_))
                    | None => {
                        let _ = shutdown_tx.send(true);
                        break;
                    }
                }
            }
        }
    }

    let _ = shutdown_tx.send(true);
    hub.cancel_waiting_slot(slot_key, slot_id);
    let _ = ws_tx.send(WsMessage::Close(None)).await;
    drop(_guard);
}

fn is_relay_session_still_live(
    state: &AppState,
    store: &RelayStore,
    ticket_id: Uuid,
    session_id: Uuid,
    effective_expires_at: DateTime<Utc>,
) -> bool {
    let now = Utc::now();
    if effective_expires_at <= now {
        return false;
    }
    if store.is_ticket_revoked(ticket_id).unwrap_or(true) {
        return false;
    }
    let Ok(Some(grant)) = state.db.get_session_grant(session_id) else {
        return false;
    };
    if grant.revoked || grant.expires_at <= now {
        return false;
    }
    if let Some(parent_id) = grant.parent_session_id {
        if parent_id.is_nil() {
            return false;
        }
        let Ok(Some(parent)) = state.db.get_session_grant(parent_id) else {
            return false;
        };
        if parent.revoked || parent.expires_at <= now {
            return false;
        }
    }
    true
}

fn extract_relay_tunnel_credentials(
    headers: &HeaderMap,
    query: &RelayTunnelQuery,
) -> Result<RelayTunnelCredentials, ApiError> {
    let header_str = |name: &str| -> Option<String> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    };

    if let Some(proto) = header_str(RELAY_PROTOCOL_HEADER) {
        if proto != RELAY_PROTOCOL_VERSION {
            return Err(ApiError::BadRequest(format!(
                "不支持的中转握手协议版本: {proto}"
            )));
        }
    }

    let auth_bearer = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let mut ticket_token: Option<String> = None;
    let mut preamble_ticket_id: Option<Uuid> = None;
    let mut preamble_session_id: Option<Uuid> = None;
    let mut preamble_target_device_id: Option<String> = None;
    let mut preamble_spki: Option<String> = None;
    let mut caller_jwt: Option<String> = None;

    if let Some(raw_ticket_hdr) = header_str(RELAY_TICKET_HEADER) {
        if raw_ticket_hdr.starts_with(RELAY_PROTOCOL_VERSION) {
            let parts: Vec<&str> = raw_ticket_hdr.split_whitespace().collect();
            if parts.len() != 6 || parts[0] != RELAY_PROTOCOL_VERSION {
                return Err(ApiError::Unauthorized(
                    "无效的 LP-RELAY-V1 中转票据握手头".to_string(),
                ));
            }
            let tid = Uuid::parse_str(parts[1])
                .map_err(|_| ApiError::Unauthorized("无效的 ticket_id".to_string()))?;
            let sid = Uuid::parse_str(parts[2])
                .map_err(|_| ApiError::Unauthorized("无效的 session_id".to_string()))?;
            if tid.is_nil() || sid.is_nil() {
                return Err(ApiError::Unauthorized(
                    "ticket_id 与 session_id 不能为全零 UUID".to_string(),
                ));
            }
            preamble_ticket_id = Some(tid);
            preamble_session_id = Some(sid);
            preamble_target_device_id = Some(validate_device_id(parts[3])?);
            preamble_spki = Some(validate_spki_sha256(parts[4])?);
            ticket_token = Some(parts[5].to_string());
        } else {
            ticket_token = Some(raw_ticket_hdr);
        }
        if let Some(bearer) = auth_bearer {
            if !bearer.starts_with(RELAY_TICKET_TOKEN_PREFIX) {
                caller_jwt = Some(bearer);
            }
        }
    } else if let Some(bearer) = auth_bearer {
        if bearer.starts_with(RELAY_TICKET_TOKEN_PREFIX) {
            ticket_token = Some(bearer);
        } else {
            return Err(ApiError::Unauthorized(
                "缺少有效的中转票据令牌（LP-RELAY-V1 / X-LinkPulse-Relay-Ticket）".to_string(),
            ));
        }
    }

    let ticket_token = ticket_token
        .filter(|tok| tok.starts_with(RELAY_TICKET_TOKEN_PREFIX))
        .ok_or_else(|| {
            ApiError::Unauthorized(
                "缺少有效的中转票据令牌（LP-RELAY-V1 / X-LinkPulse-Relay-Ticket）".to_string(),
            )
        })?;

    let explicit_ticket_id = match header_str(RELAY_TICKET_ID_HEADER)
        .or_else(|| query.ticket_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned))
    {
        Some(raw) => {
            let parsed = Uuid::parse_str(&raw)
                .map_err(|_| ApiError::Unauthorized("无效的 ticket_id".to_string()))?;
            if parsed.is_nil() {
                return Err(ApiError::Unauthorized("ticket_id 不能为全零 UUID".to_string()));
            }
            Some(parsed)
        }
        None => None,
    };
    let ticket_id = match (preamble_ticket_id, explicit_ticket_id) {
        (Some(a), Some(b)) if a != b => {
            return Err(ApiError::Forbidden("中转票据 ticket_id 不一致".to_string()));
        }
        (Some(a), _) => Some(a),
        (None, b) => b,
    };

    let explicit_session_id = match header_str(RELAY_SESSION_ID_HEADER)
        .or_else(|| query.session_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned))
    {
        Some(raw) => {
            let parsed = Uuid::parse_str(&raw)
                .map_err(|_| ApiError::Unauthorized("无效的 session_id".to_string()))?;
            if parsed.is_nil() {
                return Err(ApiError::Unauthorized("session_id 不能为全零 UUID".to_string()));
            }
            Some(parsed)
        }
        None => None,
    };
    let session_id = match (preamble_session_id, explicit_session_id) {
        (Some(a), Some(b)) if a != b => {
            return Err(ApiError::Forbidden("中转票据 session_id 不一致".to_string()));
        }
        (Some(a), _) | (None, Some(a)) => a,
        (None, None) => {
            return Err(ApiError::Unauthorized("缺少必需的 session_id".to_string()));
        }
    };

    let explicit_spki = match header_str(RELAY_CONTROLLER_SPKI_HEADER)
        .or_else(|| header_str("x-linkpulse-controller-spki-sha256"))
        .or_else(|| {
            query
                .controller_spki_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        }) {
        Some(raw) => Some(
            validate_spki_sha256(&raw)
                .map_err(|_| ApiError::Unauthorized("无效的 controller_spki_sha256".to_string()))?,
        ),
        None => None,
    };
    let controller_spki_sha256 = match (preamble_spki, explicit_spki) {
        (Some(a), Some(b)) if !ct_eq_bytes(a.as_bytes(), b.as_bytes()) => {
            return Err(ApiError::Forbidden(
                "中转票据 controller_spki_sha256 不一致".to_string(),
            ));
        }
        (Some(a), _) | (None, Some(a)) => a,
        (None, None) => {
            return Err(ApiError::Unauthorized(
                "缺少必需的 controller_spki_sha256".to_string(),
            ));
        }
    };

    let explicit_target = match header_str(RELAY_TARGET_DEVICE_HEADER).or_else(|| {
        query
            .target_device_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
    }) {
        Some(raw) => Some(validate_device_id(&raw)?),
        None => None,
    };
    let target_device_id = match (preamble_target_device_id, explicit_target) {
        (Some(a), Some(b)) if a != b => {
            return Err(ApiError::Forbidden(
                "中转票据 target_device_id 不一致".to_string(),
            ));
        }
        (Some(a), _) => Some(a),
        (None, b) => b,
    };

    let role_raw = header_str(RELAY_ROLE_HEADER)
        .or_else(|| header_str("x-linkpulse-role"))
        .or_else(|| {
            query
                .role
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
        });
    let role = match role_raw.as_deref().map(str::to_ascii_lowercase).as_deref() {
        None | Some("controller") => RelayPeerRole::Controller,
        Some("host") => RelayPeerRole::Host,
        Some(other) => {
            return Err(ApiError::BadRequest(format!(
                "无效的中转对端角色 role={other}（仅允许 controller 或 host）"
            )));
        }
    };

    Ok(RelayTunnelCredentials {
        ticket_token,
        ticket_id,
        session_id,
        target_device_id,
        controller_spki_sha256,
        role,
        caller_jwt,
    })
}

/// Resolves the relay tunnel URL strictly from trusted server-side environment configuration,
/// NEVER from caller-controlled HTTP headers (`Host`, `X-Forwarded-Proto`, etc.) (N10).
///
/// When no trusted server env URL is configured (or when configured env values are malformed),
/// returns the strict relative path [`RELAY_TUNNEL_PATH`] (`"/api/v1/relay/tunnel"`), which hosts
/// and controllers resolve exclusively against their own already-configured trusted `server_url`
/// origin.
fn resolve_relay_tunnel_url() -> String {
    let relay_url = std::env::var("LINKPULSE_RELAY_URL").ok();
    let public_url = std::env::var("LINKPULSE_PUBLIC_URL").ok();
    let server_url = std::env::var("LINKPULSE_SERVER_URL").ok();
    resolve_relay_tunnel_url_from_values(
        relay_url.as_deref(),
        public_url.as_deref(),
        server_url.as_deref(),
    )
}

fn resolve_relay_tunnel_url_from_values(
    relay_url: Option<&str>,
    public_url: Option<&str>,
    server_url: Option<&str>,
) -> String {
    if let Some(raw_relay) = relay_url {
        if let Some(url) = build_explicit_relay_url(raw_relay) {
            return url;
        }
    }
    for base in [public_url, server_url].into_iter().flatten() {
        if let Some(url) = build_ws_tunnel_url_from_base(base) {
            return url;
        }
    }

    RELAY_TUNNEL_PATH.to_string()
}

fn sanitize_raw_relay_url(raw: &str) -> Option<&str> {
    // Reject any ASCII or Unicode control char anywhere in the raw env value (including
    // leading/trailing `\r`, `\n`, `\t`, `\0`) before trimming plain ASCII spaces.
    if raw.chars().any(char::is_control) {
        return None;
    }
    let trimmed = raw.trim_matches(' ');
    if trimmed.is_empty() || !trimmed.is_ascii() {
        return None;
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_ascii_control())
    {
        return None;
    }
    if trimmed.contains(['@', '?', '#', '\\', '%']) || trimmed.contains("..") {
        return None;
    }
    Some(trimmed)
}

fn parse_strict_port(port_str: &str) -> Option<u16> {
    if port_str.is_empty()
        || port_str.starts_with('0')
        || !port_str.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

fn validate_non_ipv6_host(host: &str) -> Option<String> {
    if host.is_empty() || host.len() > 253 {
        return None;
    }
    if let Ok(ipv4) = host.parse::<Ipv4Addr>() {
        if ipv4.is_unspecified() {
            return None;
        }
        return Some(ipv4.to_string());
    }
    if host.starts_with('.') || host.ends_with('.') || host.contains("..") {
        return None;
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        last_label = label;
    }
    // Reject invalid dotted-quads or numeric shorthand hosts (e.g. `999.999.999.999`, `127.1`)
    // whose final DNS label is all-digits.
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn parse_strict_relay_authority(
    authority: &str,
    require_port: bool,
) -> Option<(String, bool, Option<u16>)> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip_part, tail) = rest.split_once(']')?;
        if ip_part.is_empty()
            || ip_part.contains(['[', ']'])
            || tail.contains(['[', ']'])
        {
            return None;
        }
        let ipv6: std::net::Ipv6Addr = ip_part.parse().ok()?;
        if ipv6.is_unspecified() {
            return None;
        }
        let port = if tail.is_empty() {
            if require_port {
                return None;
            }
            None
        } else if let Some(port_str) = tail.strip_prefix(':') {
            Some(parse_strict_port(port_str)?)
        } else {
            return None;
        };
        return Some((ipv6.to_string(), true, port));
    }
    if authority.contains(['[', ']']) {
        return None;
    }
    if let Some((host_part, port_str)) = authority.split_once(':') {
        if port_str.contains(':') {
            return None;
        }
        let host = validate_non_ipv6_host(host_part)?;
        let port = parse_strict_port(port_str)?;
        Some((host, false, Some(port)))
    } else {
        if require_port {
            return None;
        }
        let host = validate_non_ipv6_host(authority)?;
        Some((host, false, None))
    }
}

fn build_explicit_relay_url(raw: &str) -> Option<String> {
    let trimmed = sanitize_raw_relay_url(raw)?;
    let (scheme_raw, rest) = trimmed.split_once("://")?;
    if scheme_raw.eq_ignore_ascii_case("lprelay") {
        // Require explicit host:port authority with NO path for dedicated LP-RELAY-V1 relay nodes.
        if rest.is_empty() || rest.contains('/') {
            return None;
        }
        let (host, is_ipv6, port_opt) = parse_strict_relay_authority(rest, true)?;
        let port = port_opt?;
        let host_fmt = if is_ipv6 {
            format!("[{host}]")
        } else {
            host
        };
        return Some(format!("lprelay://{host_fmt}:{port}"));
    }
    build_ws_tunnel_url_from_base(trimmed)
}

fn build_ws_tunnel_url_from_base(raw: &str) -> Option<String> {
    let trimmed = sanitize_raw_relay_url(raw)?;
    let (scheme_raw, rest) = trimmed.split_once("://")?;
    let scheme = match scheme_raw.to_ascii_lowercase().as_str() {
        "https" | "wss" => "wss",
        "http" | "ws" => "ws",
        _ => return None,
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let (host, is_ipv6, port) = parse_strict_relay_authority(authority, false)?;
    let normalized_path = match path {
        "" | "/" | RELAY_TUNNEL_PATH => RELAY_TUNNEL_PATH,
        RELAY_TUNNEL_WS_ALIAS_PATH => RELAY_TUNNEL_WS_ALIAS_PATH,
        _ => return None,
    };
    let host_fmt = if is_ipv6 {
        format!("[{host}]")
    } else {
        host
    };
    let canonical_authority = match port {
        Some(p) => format!("{host_fmt}:{p}"),
        None => host_fmt,
    };
    Some(format!("{scheme}://{canonical_authority}{normalized_path}"))
}

async fn report_candidates(
    State(state): State<AppState>,
    Extension(slot): Extension<RelayStoreSlot>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<ReportRelayCandidatesRequest>,
) -> Result<Json<RelayCandidatesResponse>, ApiError> {
    let store = slot.resolve(&state.db)?;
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
    Extension(slot): Extension<RelayStoreSlot>,
    AuthenticatedUser(user): AuthenticatedUser,
    AxumPath(device_id): AxumPath<String>,
) -> Result<Json<RelayCandidatesResponse>, ApiError> {
    let store = slot.resolve(&state.db)?;
    let device_id = validate_device_id(&device_id)?;
    let now = Utc::now();
    let owner_user_id = if state
        .db
        .get_device_for_user(&user.user_id, &device_id)?
        .is_some()
    {
        user.user_id.clone()
    } else if let Some(host_owner) = state
        .db
        .find_active_cross_account_assist_owner(&user.user_id, &device_id, now)?
    {
        host_owner
    } else {
        return Err(ApiError::NotFound(
            "目标设备不存在或不属于当前账号".to_string(),
        ));
    };

    let response = store
        .get_candidates(&owner_user_id, &device_id, now)?
        .unwrap_or(RelayCandidatesResponse {
            device_id,
            candidates: Vec::new(),
            updated_at: now,
            expires_at: now,
        });
    Ok(Json(response))
}

fn validate_parent_grant_for_authorize(
    state: &AppState,
    grant: &mut SessionGrantRecord,
    now: DateTime<Utc>,
) -> Result<(), ApiError> {
    if let Some(parent_id) = grant.parent_session_id {
        if parent_id.is_nil() {
            return Err(ApiError::Forbidden(
                "父级会话授权无效，拒绝签发中转票据".to_string(),
            ));
        }
        let Some(parent) = state.db.get_session_grant(parent_id)? else {
            return Err(ApiError::Forbidden(
                "父级会话授权不存在或已失效，拒绝签发中转票据".to_string(),
            ));
        };
        if parent.revoked || parent.expires_at <= now {
            return Err(ApiError::Forbidden(
                "父级会话授权已撤销或已过期，拒绝签发中转票据".to_string(),
            ));
        }
        if parent.user_id != grant.user_id || parent.target_device_id != grant.target_device_id {
            return Err(ApiError::Forbidden(
                "父级会话授权与目标设备或账号不匹配，拒绝签发中转票据".to_string(),
            ));
        }
        grant.expires_at = grant.expires_at.min(parent.expires_at);
    }
    Ok(())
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
        let Some(mut grant) = state.db.get_session_grant(session_id)? else {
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
        validate_parent_grant_for_authorize(state, &mut grant, now)?;
        return Ok(grant);
    }

    // Cross-account remote assist path: allow issuing a relay ticket ONLY when a valid,
    // unexpired, non-revoked SessionGrant exists targeting `target_device_id`, explicitly
    // bound to BOTH `redeemer_user_id == user_id` and `controller_spki_sha256`, and the host
    // device still has `allow_remote = true`.
    if let Some(mut grant) = state.db.get_session_grant(session_id)? {
        if grant.target_device_id == target_device_id
            && grant
                .redeemer_user_id
                .as_deref()
                .filter(|s| !s.is_empty())
                == Some(user_id)
        {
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
            validate_parent_grant_for_authorize(state, &mut grant, now)?;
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

fn init_relay_schema_on_conn(conn: &Connection) -> Result<(), ApiError> {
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
    Ok(())
}

fn map_relay_ticket_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<(RelayTicket, bool)> {
    let ticket_id_raw: String = row.get(0)?;
    let session_id_raw: String = row.get(1)?;
    let expires_raw: String = row.get(8)?;
    let ticket_id = Uuid::parse_str(&ticket_id_raw).unwrap_or_else(|_| Uuid::nil());
    let session_id = Uuid::parse_str(&session_id_raw).unwrap_or_else(|_| Uuid::nil());
    let expires_at = DateTime::parse_from_rfc3339(&expires_raw)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_else(Utc::now));
    let revoked = row.get::<_, i64>(7)? != 0;
    Ok((
        RelayTicket {
            ticket_id,
            relay_url: row.get(4)?,
            session_id,
            target_device_id: row.get(2)?,
            controller_spki_sha256: row.get(3)?,
            token: String::new(),
            expires_at,
            supports_business_bus: row.get::<_, i64>(5)? != 0,
            supports_media_direct: row.get::<_, i64>(6)? != 0,
        },
        revoked,
    ))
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
            relay_url: RELAY_TUNNEL_PATH.to_string(),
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
                relay_url: RELAY_TUNNEL_PATH.to_string(),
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
            Extension(RelayStoreSlot::Explicit(store.clone())),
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
            Extension(RelayStoreSlot::Explicit(store.clone())),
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
            Extension(RelayStoreSlot::Explicit(store)),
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

    #[test]
    fn n10_build_ws_tunnel_url_and_relative_default() {
        // Valid http/https/ws/wss URLs with allowed paths, ports, host normalization, and IPv6.
        assert_eq!(
            build_ws_tunnel_url_from_base("https://relay.example.com"),
            Some("wss://relay.example.com/api/v1/relay/tunnel".to_string())
        );
        assert_eq!(
            build_ws_tunnel_url_from_base("HTTPS://Relay.Example.COM:8443/"),
            Some("wss://relay.example.com:8443/api/v1/relay/tunnel".to_string())
        );
        assert_eq!(
            build_ws_tunnel_url_from_base("http://127.0.0.1:8080/"),
            Some("ws://127.0.0.1:8080/api/v1/relay/tunnel".to_string())
        );
        assert_eq!(
            build_ws_tunnel_url_from_base("ws://localhost:9000/api/v1/relay/tunnel"),
            Some("ws://localhost:9000/api/v1/relay/tunnel".to_string())
        );
        assert_eq!(
            build_ws_tunnel_url_from_base("wss://relay.example.com/ws/relay"),
            Some("wss://relay.example.com/ws/relay".to_string())
        );
        assert_eq!(
            build_ws_tunnel_url_from_base("https://[::1]:8443"),
            Some("wss://[::1]:8443/api/v1/relay/tunnel".to_string())
        );
        assert_eq!(
            build_ws_tunnel_url_from_base("wss://[2001:0db8::0001]/ws/relay"),
            Some("wss://[2001:db8::1]/ws/relay".to_string())
        );
        assert_eq!(
            build_ws_tunnel_url_from_base("http://[::1]/"),
            Some("ws://[::1]/api/v1/relay/tunnel".to_string())
        );

        // Valid explicit lprelay://host:port (DNS, IPv4, IPv6) and delegated ws/https.
        assert_eq!(
            build_explicit_relay_url("lprelay://relay.example.com:9443"),
            Some("lprelay://relay.example.com:9443".to_string())
        );
        assert_eq!(
            build_explicit_relay_url("LPRELAY://Relay.Example.COM:9443"),
            Some("lprelay://relay.example.com:9443".to_string())
        );
        assert_eq!(
            build_explicit_relay_url("lprelay://127.0.0.1:9443"),
            Some("lprelay://127.0.0.1:9443".to_string())
        );
        assert_eq!(
            build_explicit_relay_url("lprelay://[::1]:9443"),
            Some("lprelay://[::1]:9443".to_string())
        );
        assert_eq!(
            build_explicit_relay_url("lprelay://[2001:0db8::1]:9443"),
            Some("lprelay://[2001:db8::1]:9443".to_string())
        );
        assert_eq!(
            build_explicit_relay_url("wss://relay.example.com:443/ws/relay"),
            Some("wss://relay.example.com:443/ws/relay".to_string())
        );

        // Malformed URLs MUST be strictly rejected by both builders.
        let malformed_ws_cases = [
            "",
            "   ",
            "ftp://bad.example.com",
            "ws://",
            "wss:///path",
            "wss:///ws/relay",
            // Userinfo (@)
            "https://user@relay.example.com",
            "https://user:pass@relay.example.com/ws/relay",
            "wss://attacker.com@relay.example.com",
            // Query strings (?) and fragments (#)
            "https://relay.example.com?foo=bar",
            "wss://relay.example.com/ws/relay?token=abc",
            "https://relay.example.com#frag",
            "wss://relay.example.com/api/v1/relay/tunnel#section",
            // Backslashes (\), traversal (..), percent-encoding (%)
            "https://relay.example.com\\evil",
            "https://relay.example.com/..",
            "https://relay.example.com/../ws/relay",
            "https://relay..example.com",
            "https://relay.example.com/%2e%2e/ws/relay",
            "https://relay.example.com/ws%2frelay",
            // Whitespace and ASCII control chars
            "https://re lay.example.com",
            "https://relay.example.com /ws/relay",
            "https://relay.example.com\t",
            "https://relay.example.com\r\n",
            "https://relay.example.com\nX-Injected: 1",
            "https://relay.example.com\x00",
            "https://relay.example.com\x1f",
            "https://relay.example.com\x7f",
            // Arbitrary/unexpected paths
            "https://relay.example.com/evil",
            "https://relay.example.com/evil/ws/relay",
            "https://relay.example.com/evil/api/v1/relay/tunnel",
            "wss://relay.example.com/ws/relay/extra",
            "wss://relay.example.com/api/v1/relay/tunnel/extra",
            "wss://relay.example.com/ws/relay/",
            "wss://relay.example.com/api/v1/relay/tunnel/",
            "https://relay.example.com//",
            // Invalid/empty hosts, unspecified IP, malformed DNS/IPv4
            "https://0.0.0.0:8080",
            "https://[::]:8080",
            "https://999.999.999.999:8080",
            "https://127.1:8080",
            "https://-bad.example.com",
            "https://bad-.example.com",
            "https://.example.com",
            "https://example.com.",
            "https://bad_host.example.com",
            // Invalid ports (0, out-of-range, empty, leading zero, non-numeric)
            "https://relay.example.com:0",
            "https://relay.example.com:080",
            "https://relay.example.com:65536",
            "https://relay.example.com:99999",
            "https://relay.example.com:",
            "https://relay.example.com:+443",
            "https://relay.example.com:-1",
            "https://relay.example.com:80:90",
            "https://[::1]:0",
            "https://[::1]:70000",
            // Unbalanced or malformed IPv6 brackets
            "https://[::1",
            "https://::1]",
            "https://[::1]]:8080",
            "https://[[::1]]:8080",
            "https://[::1]evil",
            "https://[not-ipv6]:8080",
            "https://::1:8080",
        ];
        for bad in malformed_ws_cases {
            assert_eq!(
                build_ws_tunnel_url_from_base(bad),
                None,
                "build_ws_tunnel_url_from_base MUST reject malformed URL: {bad:?}"
            );
            assert_eq!(
                build_explicit_relay_url(bad),
                None,
                "build_explicit_relay_url MUST reject malformed URL: {bad:?}"
            );
            assert_eq!(
                resolve_relay_tunnel_url_from_values(Some(bad), Some(bad), Some(bad)),
                RELAY_TUNNEL_PATH,
                "resolve_relay_tunnel_url_from_values MUST fall back to RELAY_TUNNEL_PATH for {bad:?}"
            );
        }

        // Malformed lprelay:// cases (missing port, port 0/overflow, path, userinfo, control, IPv6 errors).
        let malformed_lprelay_cases = [
            "lprelay://",
            "lprelay://relay.example.com",
            "lprelay://[::1]",
            "lprelay://relay.example.com:0",
            "lprelay://relay.example.com:65536",
            "lprelay://relay.example.com:09443",
            "lprelay://relay.example.com:9443/",
            "lprelay://relay.example.com:9443/evil",
            "lprelay://relay.example.com:9443/ws/relay",
            "lprelay://user@relay.example.com:9443",
            "lprelay://relay.example.com:9443?q=1",
            "lprelay://relay.example.com:9443#frag",
            "lprelay://relay.example.com:9443\\evil",
            "lprelay://relay.example.com:9443\r\n",
            "lprelay://[::1:9443",
            "lprelay://::1]:9443",
            "lprelay://0.0.0.0:9443",
            "lprelay://[::]:9443",
            "lprelay://999.999.999.999:9443",
        ];
        for bad in malformed_lprelay_cases {
            assert_eq!(
                build_explicit_relay_url(bad),
                None,
                "build_explicit_relay_url MUST reject malformed lprelay URL: {bad:?}"
            );
            assert_eq!(
                resolve_relay_tunnel_url_from_values(Some(bad), None, None),
                RELAY_TUNNEL_PATH,
                "malformed LINKPULSE_RELAY_URL MUST fall back cleanly to RELAY_TUNNEL_PATH: {bad:?}"
            );
        }

        // Fallback precedence: malformed LINKPULSE_RELAY_URL falls through to valid PUBLIC_URL,
        // and all-None falls back cleanly to relative RELAY_TUNNEL_PATH.
        assert_eq!(
            resolve_relay_tunnel_url_from_values(
                Some("https://user@evil.com/evil"),
                Some("https://public.example.com"),
                Some("http://127.0.0.1:8080"),
            ),
            "wss://public.example.com/api/v1/relay/tunnel"
        );
        assert_eq!(
            resolve_relay_tunnel_url_from_values(None, None, None),
            RELAY_TUNNEL_PATH
        );

        if std::env::var_os("LINKPULSE_RELAY_URL").is_none()
            && std::env::var_os("LINKPULSE_PUBLIC_URL").is_none()
            && std::env::var_os("LINKPULSE_SERVER_URL").is_none()
        {
            assert_eq!(resolve_relay_tunnel_url(), RELAY_TUNNEL_PATH);
        }
    }

    #[test]
    fn n09_relay_authorize_and_verify_revalidate_parent_grant_and_cap_expiry() {
        use linkpulse_proto::{
            DeviceCapabilities, DeviceOs, DeviceRegisterPayload, SessionPermission, ToolPermission,
        };
        use std::collections::HashSet;

        let db = crate::db::Database::open_in_memory().expect("in-memory db");
        let alice = db
            .create_user("n09-relay-alice@example.com", "Alice", "hash")
            .expect("create alice");
        let bob = db
            .create_user("n09-relay-bob@example.com", "Bob", "hash")
            .expect("create bob");
        let now = Utc::now();
        db.upsert_device(
            &alice.user_id,
            &DeviceRegisterPayload {
                device_id: "dev-n09-relay".to_string(),
                name: "N09 Relay Host".to_string(),
                os: DeviceOs::Windows,
                os_version: "Windows 11".to_string(),
                display_label: "1080p".to_string(),
                codec_label: "HEVC".to_string(),
                capabilities: DeviceCapabilities {
                    os: DeviceOs::Windows,
                    max_resolution: "1920x1080".to_string(),
                    max_fps: 60,
                    codecs: vec![],
                    chroma_444: false,
                    virtual_display: false,
                },
                candidates: vec![],
                mac_address: None,
                allow_remote: true,
                probe_port: None,
                apollo_http_port: None,
                apollo_https_port: None,
            },
            &HashSet::new(),
            now,
        )
        .expect("upsert host device");

        let state = AppState::new(db.clone(), "n09-relay-secret-0123456789".to_string());
        let store = RelayStore::from_database(&db).expect("shared relay store");
        let signing_key = derive_server_relay_signing_key(&state).expect("signing key");
        let spki = "spki-0909090909090909090909090909090909090909090909090909090909090909";

        // Parent expires in 30s; child row has a longer 180s expiry to verify capping.
        let parent_sid = Uuid::new_v4();
        let parent_exp = now + Duration::seconds(30);
        db.insert_session_grant_with_redeemer(
            parent_sid,
            &alice.user_id,
            Some(&bob.user_id),
            "dev-n09-relay",
            "tok-p",
            Some(spki),
            &SessionPermission {
                view: true,
                input: false,
                tools: ToolPermission {
                    terminal: true,
                    ..ToolPermission::none()
                },
            },
            Some("dev-bob"),
            now,
            parent_exp,
        )
        .expect("insert parent grant");

        let child_sid = Uuid::new_v4();
        db.insert_session_grant_with_parent(
            child_sid,
            &alice.user_id,
            Some(&bob.user_id),
            Some(parent_sid),
            "dev-n09-relay",
            "tok-c",
            Some(spki),
            &SessionPermission::tools_only(ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            }),
            Some("dev-bob"),
            now,
            now + Duration::seconds(180),
        )
        .expect("insert child grant");

        // 1. authorize_relay_target succeeds while parent is live AND caps grant.expires_at to parent_exp.
        let authorized = authorize_relay_target(
            &state,
            &bob.user_id,
            "dev-n09-relay",
            spki,
            child_sid,
            now,
        )
        .expect("child relay target authorized while parent is live");
        assert_eq!(authorized.expires_at, parent_exp);

        // 2. verify_relay_ticket_for_state caps effective_expires_at to parent_exp even when ticket & child are +180s.
        let mut child_ticket = RelayTicket {
            ticket_id: Uuid::new_v4(),
            relay_url: RELAY_TUNNEL_PATH.to_string(),
            session_id: child_sid,
            target_device_id: "dev-n09-relay".to_string(),
            controller_spki_sha256: spki.to_string(),
            token: String::new(),
            expires_at: now + Duration::seconds(180),
            supports_business_bus: true,
            supports_media_direct: false,
        };
        child_ticket.token = sign_relay_ticket(&signing_key, &child_ticket);
        store
            .record_ticket(&bob.user_id, &child_ticket, now)
            .expect("record child ticket");

        let (verified, _) = verify_relay_ticket_for_state(
            &state,
            &store,
            &child_ticket,
            Some(spki),
            Some("dev-n09-relay"),
            Some(child_sid),
            now,
        )
        .expect("child relay ticket verifies while parent is live");
        assert_eq!(verified.expires_at, parent_exp);

        // 3. Once parent expires (t = parent_exp + 1s), BOTH authorize and verify fail closed!
        let after_parent_exp = parent_exp + Duration::seconds(1);
        assert!(matches!(
            authorize_relay_target(
                &state,
                &bob.user_id,
                "dev-n09-relay",
                spki,
                child_sid,
                after_parent_exp,
            ),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            verify_relay_ticket_for_state(
                &state,
                &store,
                &child_ticket,
                Some(spki),
                Some("dev-n09-relay"),
                Some(child_sid),
                after_parent_exp,
            ),
            Err(ApiError::Unauthorized(_))
        ));

        // 4. Mark ONLY parent revoked in SQLite (child.revoked remains 0): BOTH authorize and verify fail closed (Forbidden)!
        {
            let conn = db.shared_connection();
            let guard = conn.lock().unwrap();
            guard
                .execute(
                    "UPDATE session_grants SET revoked = 1 WHERE session_id = ?1",
                    params![parent_sid.to_string()],
                )
                .unwrap();
        }
        assert!(matches!(
            authorize_relay_target(
                &state,
                &bob.user_id,
                "dev-n09-relay",
                spki,
                child_sid,
                now,
            ),
            Err(ApiError::Forbidden(_))
        ));
        assert!(matches!(
            verify_relay_ticket_for_state(
                &state,
                &store,
                &child_ticket,
                Some(spki),
                Some("dev-n09-relay"),
                Some(child_sid),
                now,
            ),
            Err(ApiError::Forbidden(_))
        ));
    }
}
