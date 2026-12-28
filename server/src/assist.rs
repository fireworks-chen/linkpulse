use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use argon2::password_hash::rand_core::{OsRng, RngCore};
use axum::{
    body::Bytes,
    extract::{connect_info::ConnectInfo, Path as AxumPath, Query, State},
    http::{Extensions, StatusCode},
    routing::{get, post, put},
    Extension, Json, Router,
};
use chrono::{DateTime, Duration, Utc};
use linkpulse_proto::{
    AssistCodeMode, AssistCodeTicket, AssistDeviceIdentity, AssistRedeemRequest,
    AssistRedeemResponse, AssistSessionState, ConnectionCandidate, SessionGrant, SessionPermission,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    auth::{
        compute_account_hash, ct_eq_bytes, hash_grant_token, validate_spki_sha256,
        AuthenticatedUser,
    },
    error::ApiError,
    AppState,
};

const MAX_DEVICE_ID_LEN: usize = 128;
const MAX_CONTROLLER_NAME_LEN: usize = 128;
const MAX_TEMP_CODE_LEN: usize = 32;
const TEMP_CODE_LEN: usize = 6;
const TEMP_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

const DEFAULT_ASSIST_TICKET_TTL_SECS: i64 = 300;
const MAX_ASSIST_TICKET_TTL_SECS: i64 = 3600;
const DEFAULT_ASSIST_MAX_DURATION_SECS: u64 = 1800;
const MAX_ASSIST_DURATION_SECS: u64 = 7200;

const REDEEM_RATE_WINDOW_SECS: i64 = 60;
const REDEEM_MAX_FAILURES_PER_CODE: usize = 5;
const REDEEM_MAX_FAILURES_PER_CALLER: usize = 10;
const MAX_RATE_BUCKETS: usize = 4096;

#[derive(Default)]
struct FailureBucket {
    failures: VecDeque<DateTime<Utc>>,
    last_seen: DateTime<Utc>,
}

impl FailureBucket {
    fn prune(&mut self, now: DateTime<Utc>, window_secs: i64) {
        let cutoff = now - Duration::seconds(window_secs);
        while self.failures.front().is_some_and(|&ts| ts <= cutoff) {
            self.failures.pop_front();
        }
        self.last_seen = now;
    }

    fn is_limited(&mut self, now: DateTime<Utc>, window_secs: i64, limit: usize) -> bool {
        self.prune(now, window_secs);
        self.failures.len() >= limit
    }

    fn record_failure(&mut self, now: DateTime<Utc>, window_secs: i64) {
        self.prune(now, window_secs);
        self.failures.push_back(now);
    }
}

#[derive(Default)]
struct RedeemRateLimiter {
    buckets: HashMap<String, FailureBucket>,
}

impl RedeemRateLimiter {
    fn evict_if_full(&mut self, key: &str, now: DateTime<Utc>) {
        if self.buckets.len() >= MAX_RATE_BUCKETS && !self.buckets.contains_key(key) {
            let cutoff = now - Duration::seconds(REDEEM_RATE_WINDOW_SECS);
            self.buckets.retain(|_, b| b.last_seen > cutoff);
            while self.buckets.len() >= MAX_RATE_BUCKETS {
                let oldest = self
                    .buckets
                    .iter()
                    .min_by_key(|(_, b)| b.last_seen)
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(k) => {
                        self.buckets.remove(&k);
                    }
                    None => break,
                }
            }
        }
    }

    fn check_not_limited(
        &mut self,
        nine_digit_code: &str,
        caller_user_id: &str,
        peer_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let code_key = format!("code:{nine_digit_code}");
        if let Some(bucket) = self.buckets.get_mut(&code_key) {
            if bucket.is_limited(now, REDEEM_RATE_WINDOW_SECS, REDEEM_MAX_FAILURES_PER_CODE) {
                return Err(ApiError::TooManyRequests(
                    "该协助码试错次数过多，请稍后再试".to_string(),
                ));
            }
        }
        let user_key = format!("user:{caller_user_id}");
        if let Some(bucket) = self.buckets.get_mut(&user_key) {
            if bucket.is_limited(
                now,
                REDEEM_RATE_WINDOW_SECS,
                REDEEM_MAX_FAILURES_PER_CALLER,
            ) {
                return Err(ApiError::TooManyRequests(
                    "远程协助兑换试错次数过多，请稍后再试".to_string(),
                ));
            }
        }
        if let Some(ip) = peer_ip {
            let ip_key = format!("ip:{ip}");
            if let Some(bucket) = self.buckets.get_mut(&ip_key) {
                if bucket.is_limited(
                    now,
                    REDEEM_RATE_WINDOW_SECS,
                    REDEEM_MAX_FAILURES_PER_CALLER,
                ) {
                    return Err(ApiError::TooManyRequests(
                        "当前来源远程协助兑换试错过于频繁，请稍后再试".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }

    fn record_failure(
        &mut self,
        nine_digit_code: &str,
        caller_user_id: &str,
        peer_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) {
        let code_key = format!("code:{nine_digit_code}");
        self.evict_if_full(&code_key, now);
        self.buckets
            .entry(code_key)
            .or_default()
            .record_failure(now, REDEEM_RATE_WINDOW_SECS);

        let user_key = format!("user:{caller_user_id}");
        self.evict_if_full(&user_key, now);
        self.buckets
            .entry(user_key)
            .or_default()
            .record_failure(now, REDEEM_RATE_WINDOW_SECS);

        if let Some(ip) = peer_ip {
            let ip_key = format!("ip:{ip}");
            self.evict_if_full(&ip_key, now);
            self.buckets
                .entry(ip_key)
                .or_default()
                .record_failure(now, REDEEM_RATE_WINDOW_SECS);
        }
    }
}

#[derive(Clone)]
pub struct AssistStore {
    conn: Arc<Mutex<Connection>>,
    redeem_limiter: Arc<Mutex<RedeemRateLimiter>>,
}

#[derive(Debug, Clone)]
struct IdentityRow {
    user_id: String,
    device_id: String,
    nine_digit_code: String,
    spki_sha256: Option<String>,
    allow_assist: bool,
    code_mode: AssistCodeMode,
}

#[derive(Debug, Clone)]
struct TicketRow {
    assist_id: Uuid,
    temp_code_hash: String,
    allowed_permissions: SessionPermission,
    max_duration_secs: u64,
    state: AssistSessionState,
    revoked: bool,
    expires_at: DateTime<Utc>,
}

enum ClaimAssistError {
    InvalidCredentials,
    AssistDisabled,
    ManualOnlyMode,
    TargetRemoteDisabled,
    Revoked,
    AlreadyRedeemed,
    Expired,
}

impl AssistStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ApiError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    ApiError::Database(format!("create assist db dir failed: {err}"))
                })?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|err| ApiError::Database(format!("open assist sqlite failed: {err}")))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, ApiError> {
        let conn = Connection::open_in_memory().map_err(|err| {
            ApiError::Database(format!("open in-memory assist sqlite failed: {err}"))
        })?;
        Self::init(conn)
    }

    /// Creates an [`AssistStore`] sharing an existing core SQLite connection handle so assist
    /// issuance, redemption, and revocation ALWAYS execute inside one atomic `BEGIN IMMEDIATE`
    /// transaction alongside `users`, `devices`, and `session_grants`.
    pub fn open_shared(conn: Arc<Mutex<Connection>>) -> Result<Self, ApiError> {
        {
            let guard = conn
                .lock()
                .map_err(|_| ApiError::Database("assist mutex poisoned".to_string()))?;
            init_schema_on_conn(&guard)?;
        }
        Ok(Self {
            conn,
            redeem_limiter: Arc::new(Mutex::new(RedeemRateLimiter::default())),
        })
    }

    /// Creates an [`AssistStore`] sharing the transactional SQLite connection of [`crate::db::Database`].
    pub fn from_database(db: &crate::db::Database) -> Result<Self, ApiError> {
        Self::open_shared(db.shared_connection())
    }

    fn init(conn: Connection) -> Result<Self, ApiError> {
        init_schema_on_conn(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            redeem_limiter: Arc::new(Mutex::new(RedeemRateLimiter::default())),
        })
    }

    pub fn get_or_create_identity(
        &self,
        user_id: &str,
        preferred_device_id: Option<&str>,
        fallback_device_id: &str,
        spki_sha256: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<AssistDeviceIdentity, ApiError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("assist mutex poisoned".to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| ApiError::Database(format!("begin assist identity tx failed: {err}")))?;

        let existing = if let Some(dev_id) = preferred_device_id {
            query_identity_tx(&tx, user_id, dev_id)?
        } else {
            query_latest_identity_for_user_tx(&tx, user_id)?
        };

        let result = if let Some(mut row) = existing {
            if let Some(spki) = spki_sha256 {
                if row.spki_sha256.as_deref() != Some(spki) {
                    tx.execute(
                        "UPDATE assist_identities
                         SET spki_sha256 = ?1, updated_at = ?2
                         WHERE user_id = ?3 AND device_id = ?4",
                        params![spki, now.to_rfc3339(), user_id, row.device_id],
                    )
                    .map_err(|err| ApiError::Database(err.to_string()))?;
                    row.spki_sha256 = Some(spki.to_string());
                }
            }
            identity_from_row(row)
        } else {
            let target_device_id = preferred_device_id.unwrap_or(fallback_device_id);
            let nine_digit_code = allocate_unique_nine_digit_code_tx(&tx, user_id, target_device_id)?;
            let now_str = now.to_rfc3339();
            tx.execute(
                "INSERT INTO assist_identities (
                    user_id, device_id, nine_digit_code, spki_sha256,
                    allow_assist, code_mode, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, 1, 'temporary', ?5, ?6)",
                params![
                    user_id,
                    target_device_id,
                    nine_digit_code,
                    spki_sha256,
                    now_str,
                    now_str,
                ],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

            AssistDeviceIdentity {
                device_id: target_device_id.to_string(),
                nine_digit_code,
                spki_sha256: spki_sha256.map(ToOwned::to_owned),
                allow_assist: true,
                code_mode: AssistCodeMode::Temporary,
            }
        };

        tx.commit()
            .map_err(|err| ApiError::Database(format!("commit assist identity tx failed: {err}")))?;
        Ok(result)
    }

    pub fn update_config(
        &self,
        user_id: &str,
        preferred_device_id: Option<&str>,
        fallback_device_id: &str,
        allow_assist: bool,
        code_mode: Option<AssistCodeMode>,
        spki_sha256: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<AssistDeviceIdentity, ApiError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("assist mutex poisoned".to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| ApiError::Database(format!("begin assist config tx failed: {err}")))?;

        let existing = if let Some(dev_id) = preferred_device_id {
            query_identity_tx(&tx, user_id, dev_id)?
        } else {
            query_latest_identity_for_user_tx(&tx, user_id)?
        };

        let now_str = now.to_rfc3339();
        let identity = if let Some(row) = existing {
            let next_mode = code_mode.unwrap_or(row.code_mode);
            let next_spki = spki_sha256.map(ToOwned::to_owned).or(row.spki_sha256);
            tx.execute(
                "UPDATE assist_identities
                 SET allow_assist = ?1, code_mode = ?2, spki_sha256 = ?3, updated_at = ?4
                 WHERE user_id = ?5 AND device_id = ?6",
                params![
                    if allow_assist { 1i64 } else { 0i64 },
                    serialize_code_mode(next_mode),
                    next_spki,
                    now_str,
                    user_id,
                    row.device_id,
                ],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

            AssistDeviceIdentity {
                device_id: row.device_id,
                nine_digit_code: row.nine_digit_code,
                spki_sha256: next_spki,
                allow_assist,
                code_mode: next_mode,
            }
        } else {
            let target_device_id = preferred_device_id.unwrap_or(fallback_device_id);
            let nine_digit_code = allocate_unique_nine_digit_code_tx(&tx, user_id, target_device_id)?;
            let next_mode = code_mode.unwrap_or(AssistCodeMode::Temporary);
            tx.execute(
                "INSERT INTO assist_identities (
                    user_id, device_id, nine_digit_code, spki_sha256,
                    allow_assist, code_mode, created_at, updated_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    user_id,
                    target_device_id,
                    nine_digit_code,
                    spki_sha256,
                    if allow_assist { 1i64 } else { 0i64 },
                    serialize_code_mode(next_mode),
                    now_str,
                    now_str,
                ],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

            AssistDeviceIdentity {
                device_id: target_device_id.to_string(),
                nine_digit_code,
                spki_sha256: spki_sha256.map(ToOwned::to_owned),
                allow_assist,
                code_mode: next_mode,
            }
        };

        tx.commit()
            .map_err(|err| ApiError::Database(format!("commit assist config tx failed: {err}")))?;
        Ok(identity)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_ticket_with_db(
        &self,
        db: &crate::db::Database,
        owner_user_id: &str,
        identity: &AssistDeviceIdentity,
        assist_id: Uuid,
        temp_code_hash: &str,
        allowed_permissions: &SessionPermission,
        max_duration_secs: u64,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let perms_json = serde_json::to_string(allowed_permissions)
            .map_err(|err| ApiError::Internal(err.to_string()))?;
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("assist mutex poisoned".to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| ApiError::Database(format!("begin assist insert tx failed: {err}")))?;

        require_shared_core_database_tx(&tx, db.instance_id(), owner_user_id)?;

        tx.execute(
            "INSERT INTO assist_tickets (
                assist_id, owner_user_id, device_id, nine_digit_code, temp_code_hash,
                allowed_permissions_json, max_duration_secs, state, created_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?9)",
            params![
                assist_id.to_string(),
                owner_user_id,
                identity.device_id,
                identity.nine_digit_code,
                temp_code_hash,
                perms_json,
                max_duration_secs as i64,
                now.to_rfc3339(),
                expires_at.to_rfc3339(),
            ],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;

        tx.commit()
            .map_err(|err| ApiError::Database(format!("commit assist insert tx failed: {err}")))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn redeem_ticket_atomic(
        &self,
        db: &crate::db::Database,
        nine_digit_code: &str,
        temp_code_hash: &str,
        redeemed_by_user_id: &str,
        controller_device_id: &str,
        controller_spki_sha256: &str,
        controller_name: &str,
        now: DateTime<Utc>,
    ) -> Result<Result<(String, AssistRedeemResponse), ClaimAssistError>, ApiError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("assist mutex poisoned".to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| ApiError::Database(format!("begin assist redeem tx failed: {err}")))?;

        let identity = query_identity_by_code_tx(&tx, nine_digit_code)?;
        let Some(identity) = identity else {
            return Ok(Err(ClaimAssistError::InvalidCredentials));
        };

        // C14: Fail closed unless `AssistStore` shares the exact transactional SQLite database
        // containing `users`, `devices`, and `session_grants`. Never commit grants outside this tx.
        require_shared_core_database_tx(&tx, db.instance_id(), &identity.user_id)?;

        if !identity.allow_assist {
            return Ok(Err(ClaimAssistError::AssistDisabled));
        }
        if identity.code_mode == AssistCodeMode::ManualOnly {
            return Ok(Err(ClaimAssistError::ManualOnlyMode));
        }

        let tickets = list_tickets_for_owner_device_tx(&tx, &identity.user_id, &identity.device_id)?;
        let matched = tickets
            .into_iter()
            .find(|t| ct_eq_bytes(t.temp_code_hash.as_bytes(), temp_code_hash.as_bytes()));

        let Some(ticket) = matched else {
            return Ok(Err(ClaimAssistError::InvalidCredentials));
        };

        if ticket.revoked || ticket.state == AssistSessionState::Revoked {
            return Ok(Err(ClaimAssistError::Revoked));
        }
        match ticket.state {
            AssistSessionState::Revoked => return Ok(Err(ClaimAssistError::Revoked)),
            AssistSessionState::Active => return Ok(Err(ClaimAssistError::AlreadyRedeemed)),
            AssistSessionState::Expired => return Ok(Err(ClaimAssistError::Expired)),
            AssistSessionState::Pending => {}
        }

        if now >= ticket.expires_at {
            let _ = tx.execute(
                "UPDATE assist_tickets SET state = 'expired'
                 WHERE assist_id = ?1 AND state = 'pending' AND revoked = 0",
                params![ticket.assist_id.to_string()],
            );
            tx.commit().map_err(|err| {
                ApiError::Database(format!("commit expired assist ticket tx failed: {err}"))
            })?;
            return Ok(Err(ClaimAssistError::Expired));
        }

        let device_row: Option<(i64, String)> = tx
            .query_row(
                "SELECT allow_remote, candidates_json
                 FROM devices
                 WHERE user_id = ?1 AND device_id = ?2",
                params![identity.user_id, identity.device_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;
        let candidates = match device_row {
            Some((allow_remote, candidates_json)) => {
                if allow_remote == 0 {
                    return Ok(Err(ClaimAssistError::TargetRemoteDisabled));
                }
                serde_json::from_str::<Vec<ConnectionCandidate>>(&candidates_json)
                    .unwrap_or_default()
            }
            None => Vec::new(),
        };

        let grant_session_id = Uuid::new_v4();
        let grant_token = format!("lpa_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        let grant_token_hash = hash_grant_token(&grant_token);
        let grant_ttl = (ticket.max_duration_secs as i64)
            .min(MAX_ASSIST_DURATION_SECS as i64)
            .max(1);
        let grant_expires_at = now + Duration::seconds(grant_ttl);

        let updated = tx
            .execute(
                "UPDATE assist_tickets
                 SET state = 'active',
                     grant_session_id = ?1,
                     redeemed_by_user_id = ?2,
                     controller_device_id = ?3,
                     controller_spki_sha256 = ?4,
                     controller_name = ?5,
                     redeemed_at = ?6
                 WHERE assist_id = ?7 AND state = 'pending' AND revoked = 0 AND revoked_at IS NULL",
                params![
                    grant_session_id.to_string(),
                    redeemed_by_user_id,
                    controller_device_id,
                    controller_spki_sha256,
                    controller_name,
                    now.to_rfc3339(),
                    ticket.assist_id.to_string(),
                ],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        if updated != 1 {
            return Ok(Err(ClaimAssistError::AlreadyRedeemed));
        }

        // C12 + C14: Persist `redeemer_user_id` alongside the host owner's `user_id` inside the
        // exact same atomic `BEGIN IMMEDIATE` transaction so cross-account consumption is
        // explicitly authorized and assist-ticket/session-grant state can never diverge.
        let allowed_permissions_json = serde_json::to_string(&ticket.allowed_permissions)
            .map_err(|err| ApiError::Internal(err.to_string()))?;
        tx.execute(
            "INSERT INTO session_grants (
                session_id, user_id, redeemer_user_id, target_device_id, token_hash,
                controller_spki_sha256, allowed_permissions_json, client_unique_id,
                consumed, revoked, pin_pair_claimed, expires_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0, 0, ?9, ?10)",
            params![
                grant_session_id.to_string(),
                identity.user_id,
                redeemed_by_user_id,
                identity.device_id,
                grant_token_hash,
                controller_spki_sha256,
                allowed_permissions_json,
                controller_device_id,
                grant_expires_at.to_rfc3339(),
                now.to_rfc3339(),
            ],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;

        tx.commit()
            .map_err(|err| ApiError::Database(format!("commit assist redeem tx failed: {err}")))?;

        let grant = SessionGrant {
            session_id: grant_session_id,
            target_device_id: identity.device_id.clone(),
            token: grant_token,
            expires_at: grant_expires_at,
            candidates,
            controller_spki_sha256: Some(controller_spki_sha256.to_string()),
            allowed_permissions: ticket.allowed_permissions,
            revoked: false,
        };

        Ok(Ok((
            identity.user_id,
            AssistRedeemResponse {
                assist_id: ticket.assist_id,
                target_device_id: identity.device_id,
                target_spki_sha256: identity.spki_sha256,
                grant,
            },
        )))
    }

    pub fn revoke_ticket_with_db(
        &self,
        db: &crate::db::Database,
        assist_id: Uuid,
        owner_user_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<(String, Option<Uuid>, bool)>, ApiError> {
        Ok(self
            .revoke_ticket_with_db_and_children(db, assist_id, owner_user_id, now)?
            .map(|(device_id, grant_session_id, grant_revoked, _)| {
                (device_id, grant_session_id, grant_revoked)
            }))
    }

    pub fn revoke_ticket_with_db_and_children(
        &self,
        db: &crate::db::Database,
        assist_id: Uuid,
        owner_user_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<(String, Option<Uuid>, bool, Vec<Uuid>)>, ApiError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("assist mutex poisoned".to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| ApiError::Database(format!("begin assist revoke tx failed: {err}")))?;

        // C14: Require shared transactional SQLite storage with core `session_grants`.
        require_shared_core_database_tx(&tx, db.instance_id(), owner_user_id)?;

        let existing: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT device_id, grant_session_id
                 FROM assist_tickets
                 WHERE assist_id = ?1 AND owner_user_id = ?2",
                params![assist_id.to_string(), owner_user_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let Some((device_id, grant_raw)) = existing else {
            return Ok(None);
        };

        tx.execute(
            "UPDATE assist_tickets
             SET state = 'revoked', revoked = 1, revoked_at = COALESCE(revoked_at, ?1)
             WHERE assist_id = ?2 AND owner_user_id = ?3",
            params![now.to_rfc3339(), assist_id.to_string(), owner_user_id],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;

        let grant_session_id = grant_raw.and_then(|s| Uuid::parse_str(&s).ok());
        let mut child_session_ids = Vec::new();
        let grant_revoked = if let Some(session_id) = grant_session_id {
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT session_id FROM session_grants
                         WHERE parent_session_id = ?1 AND user_id = ?2",
                    )
                    .map_err(|err| ApiError::Database(err.to_string()))?;
                let rows = stmt
                    .query_map(params![session_id.to_string(), owner_user_id], |row| {
                        row.get::<_, String>(0)
                    })
                    .map_err(|err| ApiError::Database(err.to_string()))?;
                for row in rows {
                    let raw = row.map_err(|err| ApiError::Database(err.to_string()))?;
                    if let Ok(cid) = Uuid::parse_str(&raw) {
                        if !cid.is_nil() && cid != session_id {
                            child_session_ids.push(cid);
                        }
                    }
                }
            }
            let rows = tx
                .execute(
                    "UPDATE session_grants
                     SET revoked = 1
                     WHERE (session_id = ?1 OR parent_session_id = ?1) AND user_id = ?2",
                    params![session_id.to_string(), owner_user_id],
                )
                .map_err(|err| ApiError::Database(err.to_string()))?;
            rows > 0
        } else {
            false
        };

        tx.commit()
            .map_err(|err| ApiError::Database(format!("commit assist revoke tx failed: {err}")))?;

        drop(conn);
        if let Some(session_id) = grant_session_id {
            db.notify_session_revoked(session_id);
        }
        for cid in &child_session_ids {
            db.notify_session_revoked(*cid);
        }

        Ok(Some((
            device_id,
            grant_session_id,
            grant_revoked,
            child_session_ids,
        )))
    }

    pub fn get_ticket_state(
        &self,
        assist_id: Uuid,
    ) -> Result<Option<(AssistSessionState, bool, Option<Uuid>)>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("assist mutex poisoned".to_string()))?;
        let row: Option<(String, i64, Option<String>)> = conn
            .query_row(
                "SELECT state, revoked, grant_session_id
                 FROM assist_tickets
                 WHERE assist_id = ?1",
                params![assist_id.to_string()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;
        Ok(row.map(|(state_raw, revoked, grant_raw)| {
            (
                deserialize_session_state(&state_raw),
                revoked != 0,
                grant_raw.and_then(|s| Uuid::parse_str(&s).ok()),
            )
        }))
    }

    pub fn revoke_ticket(
        &self,
        assist_id: Uuid,
        owner_user_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<(String, Option<Uuid>)>, ApiError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("assist mutex poisoned".to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| ApiError::Database(format!("begin assist revoke tx failed: {err}")))?;

        let existing: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT device_id, grant_session_id
                 FROM assist_tickets
                 WHERE assist_id = ?1 AND owner_user_id = ?2",
                params![assist_id.to_string(), owner_user_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let Some((device_id, grant_raw)) = existing else {
            return Ok(None);
        };

        tx.execute(
            "UPDATE assist_tickets
             SET state = 'revoked', revoked = 1, revoked_at = COALESCE(revoked_at, ?1)
             WHERE assist_id = ?2 AND owner_user_id = ?3",
            params![now.to_rfc3339(), assist_id.to_string(), owner_user_id],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;

        let grant_session_id = grant_raw.and_then(|s| Uuid::parse_str(&s).ok());
        if let Some(session_id) = grant_session_id {
            if !has_shared_core_tables_tx(&tx, owner_user_id)? {
                return Err(ApiError::Database(
                    "assist store must share transactional SQLite storage with core session_grants database"
                        .to_string(),
                ));
            }
            tx.execute(
                "UPDATE session_grants
                 SET revoked = 1
                 WHERE (session_id = ?1 OR parent_session_id = ?1) AND user_id = ?2",
                params![session_id.to_string(), owner_user_id],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;
        }

        tx.commit()
            .map_err(|err| ApiError::Database(format!("commit assist revoke tx failed: {err}")))?;

        Ok(Some((device_id, grant_session_id)))
    }

    fn check_redeem_rate_limit(
        &self,
        nine_digit_code: &str,
        caller_user_id: &str,
        peer_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let mut guard = self
            .redeem_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.check_not_limited(nine_digit_code, caller_user_id, peer_ip, now)
    }

    fn record_redeem_failure(
        &self,
        nine_digit_code: &str,
        caller_user_id: &str,
        peer_ip: Option<IpAddr>,
        now: DateTime<Utc>,
    ) {
        let mut guard = self
            .redeem_limiter
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.record_failure(nine_digit_code, caller_user_id, peer_ip, now);
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AssistIdentityQuery {
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub spki_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateAssistConfigRequest {
    #[serde(default)]
    pub device_id: Option<String>,
    pub allow_assist: bool,
    #[serde(default)]
    pub code_mode: Option<AssistCodeMode>,
    #[serde(default)]
    pub spki_sha256: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CreateAssistTicketRequest {
    #[serde(default)]
    pub device_id: Option<String>,
    #[serde(default)]
    pub spki_sha256: Option<String>,
    #[serde(default)]
    pub allowed_permissions: Option<SessionPermission>,
    #[serde(default)]
    pub ttl_secs: Option<i64>,
    #[serde(default)]
    pub max_duration_secs: Option<u64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RevokeAssistTicketRequest {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevokeAssistTicketResponse {
    pub assist_id: Uuid,
    pub device_id: String,
    pub state: AssistSessionState,
    pub revoked: bool,
    #[serde(default)]
    pub grant_session_id: Option<Uuid>,
    pub grant_revoked: bool,
}

#[derive(Clone)]
enum AssistStoreSlot {
    Explicit(AssistStore),
    SharedFromState {
        redeem_limiter: Arc<Mutex<RedeemRateLimiter>>,
        initialized_instance_id: Arc<Mutex<Option<String>>>,
    },
}

impl AssistStoreSlot {
    fn resolve(&self, db: &crate::db::Database) -> Result<AssistStore, ApiError> {
        match self {
            Self::Explicit(store) => Ok(store.clone()),
            Self::SharedFromState {
                redeem_limiter,
                initialized_instance_id,
            } => {
                let conn = db.shared_connection();
                let mut init_guard = initialized_instance_id
                    .lock()
                    .map_err(|_| ApiError::Database("assist init mutex poisoned".to_string()))?;
                if init_guard.as_deref() != Some(db.instance_id()) {
                    {
                        let conn_guard = conn.lock().map_err(|_| {
                            ApiError::Database("assist mutex poisoned".to_string())
                        })?;
                        init_schema_on_conn(&conn_guard)?;
                    }
                    *init_guard = Some(db.instance_id().to_string());
                }
                Ok(AssistStore {
                    conn,
                    redeem_limiter: Arc::clone(redeem_limiter),
                })
            }
        }
    }
}

fn routes_with_slot(slot: AssistStoreSlot) -> Router<AppState> {
    Router::new()
        .route("/api/v1/assist/identity", get(get_identity))
        .route("/api/v1/assist/config", put(update_config))
        .route("/api/v1/assist/tickets", post(create_ticket))
        .route("/api/v1/assist/redeem", post(redeem_ticket))
        .route(
            "/api/v1/assist/tickets/{assist_id}/revoke",
            post(revoke_ticket),
        )
        .layer(Extension(slot))
}

/// P4 remote-assist endpoints (9-digit identity, expiring assist tickets, redeem & revoke).
///
/// Always shares the transactional SQLite connection of [`AppState::db`] so ticket issuance,
/// redemption, grant insertion, and revocation execute inside one atomic `BEGIN IMMEDIATE`
/// SQLite transaction with zero cross-store compensation fallback.
pub fn routes() -> Router<AppState> {
    routes_with_slot(AssistStoreSlot::SharedFromState {
        redeem_limiter: Arc::new(Mutex::new(RedeemRateLimiter::default())),
        initialized_instance_id: Arc::new(Mutex::new(None)),
    })
}

/// Builds the remote-assist sub-router backed by an explicit [`AssistStore`].
///
/// Production issuance, redemption, and revocation still verify that `store` points at the exact
/// same transactional SQLite database instance as [`AppState::db`] and fail closed otherwise.
pub fn routes_with_store(store: AssistStore) -> Router<AppState> {
    routes_with_slot(AssistStoreSlot::Explicit(store))
}

async fn get_identity(
    State(state): State<AppState>,
    Extension(slot): Extension<AssistStoreSlot>,
    AuthenticatedUser(user): AuthenticatedUser,
    Query(query): Query<AssistIdentityQuery>,
) -> Result<Json<AssistDeviceIdentity>, ApiError> {
    let store = slot.resolve(&state.db)?;
    let preferred_device_id = match query.device_id.as_deref() {
        Some(raw) => Some(validate_device_id(raw)?),
        None => None,
    };
    let spki = match query.spki_sha256.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_spki_sha256(raw)?),
        _ => None,
    };
    let fallback_device_id = resolve_fallback_device_id(&state, &user.user_id)?;

    let identity = store.get_or_create_identity(
        &user.user_id,
        preferred_device_id.as_deref(),
        &fallback_device_id,
        spki.as_deref(),
        Utc::now(),
    )?;
    Ok(Json(identity))
}

async fn update_config(
    State(state): State<AppState>,
    Extension(slot): Extension<AssistStoreSlot>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<UpdateAssistConfigRequest>,
) -> Result<Json<AssistDeviceIdentity>, ApiError> {
    let store = slot.resolve(&state.db)?;
    let preferred_device_id = match req.device_id.as_deref() {
        Some(raw) => Some(validate_device_id(raw)?),
        None => None,
    };
    let spki = match req.spki_sha256.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_spki_sha256(raw)?),
        _ => None,
    };
    let fallback_device_id = resolve_fallback_device_id(&state, &user.user_id)?;

    let identity = store.update_config(
        &user.user_id,
        preferred_device_id.as_deref(),
        &fallback_device_id,
        req.allow_assist,
        req.code_mode,
        spki.as_deref(),
        Utc::now(),
    )?;
    Ok(Json(identity))
}

async fn create_ticket(
    State(state): State<AppState>,
    Extension(slot): Extension<AssistStoreSlot>,
    AuthenticatedUser(user): AuthenticatedUser,
    body: Bytes,
) -> Result<(StatusCode, Json<AssistCodeTicket>), ApiError> {
    let store = slot.resolve(&state.db)?;
    let req: CreateAssistTicketRequest = if body.is_empty() {
        CreateAssistTicketRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|err| ApiError::BadRequest(format!("创建协助票据请求格式无效: {err}")))?
    };

    let preferred_device_id = match req.device_id.as_deref() {
        Some(raw) => Some(validate_device_id(raw)?),
        None => None,
    };
    let spki = match req.spki_sha256.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_spki_sha256(raw)?),
        _ => None,
    };

    let max_duration_secs = match req.max_duration_secs {
        Some(0) => {
            return Err(ApiError::BadRequest(
                "max_duration_secs 必须为正整数".to_string(),
            ));
        }
        Some(secs) => secs.min(MAX_ASSIST_DURATION_SECS),
        None => DEFAULT_ASSIST_MAX_DURATION_SECS,
    };

    let ttl_secs = match req.ttl_secs {
        Some(ttl) if ttl <= 0 => {
            return Err(ApiError::BadRequest(
                "协助票据 ttl_secs 必须为正整数".to_string(),
            ));
        }
        Some(ttl) => ttl.min(MAX_ASSIST_TICKET_TTL_SECS),
        None => (max_duration_secs as i64).min(DEFAULT_ASSIST_TICKET_TTL_SECS),
    };

    let allowed_permissions = normalize_assist_permissions(req.allowed_permissions)?;
    let fallback_device_id = resolve_fallback_device_id(&state, &user.user_id)?;
    let now = Utc::now();

    let identity = store.get_or_create_identity(
        &user.user_id,
        preferred_device_id.as_deref(),
        &fallback_device_id,
        spki.as_deref(),
        now,
    )?;

    if !identity.allow_assist {
        return Err(ApiError::Forbidden(
            "当前设备已关闭远程协助开关，禁止签发协助票据".to_string(),
        ));
    }
    if identity.code_mode == AssistCodeMode::ManualOnly {
        return Err(ApiError::Forbidden(
            "当前设备为仅手动确认模式，禁止签发临时协助码".to_string(),
        ));
    }

    let assist_id = Uuid::new_v4();
    let temp_code = generate_temp_code();
    let temp_code_hash = hash_grant_token(&temp_code);
    let expires_at = now + Duration::seconds(ttl_secs);

    store.insert_ticket_with_db(
        &state.db,
        &user.user_id,
        &identity,
        assist_id,
        &temp_code_hash,
        &allowed_permissions,
        max_duration_secs,
        now,
        expires_at,
    )?;

    Ok((
        StatusCode::CREATED,
        Json(AssistCodeTicket {
            assist_id,
            device_id: identity.device_id,
            nine_digit_code: identity.nine_digit_code,
            temp_code,
            expires_at,
            allowed_permissions,
            max_duration_secs,
        }),
    ))
}

async fn redeem_ticket(
    State(state): State<AppState>,
    Extension(slot): Extension<AssistStoreSlot>,
    AuthenticatedUser(caller): AuthenticatedUser,
    extensions: Extensions,
    Json(req): Json<AssistRedeemRequest>,
) -> Result<Json<AssistRedeemResponse>, ApiError> {
    let store = slot.resolve(&state.db)?;
    let nine_digit_code = normalize_nine_digit_code(&req.nine_digit_code)?;
    let normalized_temp_code = normalize_temp_code(&req.temp_code)?;
    let controller_device_id = validate_device_id(&req.controller_device_id)?;
    let controller_spki_sha256 = validate_spki_sha256(&req.controller_spki_sha256)?;
    let controller_name = validate_controller_name(&req.controller_name)?;

    let peer_ip = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    let now = Utc::now();

    store.check_redeem_rate_limit(&nine_digit_code, &caller.user_id, peer_ip, now)?;

    let temp_code_hash = hash_grant_token(&normalized_temp_code);
    let (owner_user_id, redeemed) = match store.redeem_ticket_atomic(
        &state.db,
        &nine_digit_code,
        &temp_code_hash,
        &caller.user_id,
        &controller_device_id,
        &controller_spki_sha256,
        &controller_name,
        now,
    )? {
        Ok(redeemed) => redeemed,
        Err(ClaimAssistError::InvalidCredentials) => {
            store.record_redeem_failure(&nine_digit_code, &caller.user_id, peer_ip, now);
            return Err(ApiError::Unauthorized(
                "协助码或临时验证码无效".to_string(),
            ));
        }
        Err(ClaimAssistError::AssistDisabled) => {
            return Err(ApiError::Forbidden("目标设备已关闭远程协助开关".to_string()));
        }
        Err(ClaimAssistError::ManualOnlyMode) => {
            return Err(ApiError::Forbidden(
                "目标设备为仅手动确认模式，拒绝使用临时协助码兑换".to_string(),
            ));
        }
        Err(ClaimAssistError::TargetRemoteDisabled) => {
            return Err(ApiError::Forbidden(
                "目标设备已关闭「允许本机被远程」开关".to_string(),
            ));
        }
        Err(ClaimAssistError::Revoked) => {
            return Err(ApiError::Forbidden("该远程协助票据已被撤销".to_string()));
        }
        Err(ClaimAssistError::AlreadyRedeemed) => {
            return Err(ApiError::Conflict(
                "该临时协助码已被兑换使用，禁止重放".to_string(),
            ));
        }
        Err(ClaimAssistError::Expired) => {
            return Err(ApiError::Gone(
                "该临时协助码已过期，请重新获取".to_string(),
            ));
        }
    };

    // C13 + I18: Immediately after the atomic SQLite redeem transaction commits, notify the
    // target host's live signaling WebSocket so it learns the live `session_id`, controller
    // identity, effective permissions, and expiry for hosted-media tracking and directional
    // send-float authorization.
    let notified = state
        .hub
        .notify_assist_session_activated(
            &owner_user_id,
            redeemed.assist_id,
            redeemed.grant.session_id,
            &redeemed.target_device_id,
            &controller_device_id,
            &controller_spki_sha256,
            redeemed.grant.allowed_permissions,
            redeemed.grant.expires_at,
        )
        .await;

    tracing::info!(
        %owner_user_id,
        redeemer_user_id = %caller.user_id,
        assist_id = %redeemed.assist_id,
        session_id = %redeemed.grant.session_id,
        target_device_id = %redeemed.target_device_id,
        %controller_device_id,
        notified,
        "Redeemed remote assist ticket and pushed AssistSessionActivated to target host"
    );

    Ok(Json(redeemed))
}

async fn revoke_ticket(
    State(state): State<AppState>,
    Extension(slot): Extension<AssistStoreSlot>,
    AuthenticatedUser(user): AuthenticatedUser,
    AxumPath(assist_id): AxumPath<Uuid>,
    body: Bytes,
) -> Result<Json<RevokeAssistTicketResponse>, ApiError> {
    let store = slot.resolve(&state.db)?;
    let req: RevokeAssistTicketRequest = if body.is_empty() {
        RevokeAssistTicketRequest::default()
    } else {
        serde_json::from_slice(&body)
            .map_err(|err| ApiError::BadRequest(format!("撤权请求格式无效: {err}")))?
    };

    let Some((device_id, grant_session_id, grant_revoked, child_session_ids)) =
        store.revoke_ticket_with_db_and_children(&state.db, assist_id, &user.user_id, Utc::now())?
    else {
        return Err(ApiError::NotFound(
            "远程协助票据不存在或不属于当前账号".to_string(),
        ));
    };

    let mut notified = if let Some(session_id) = grant_session_id {
        state
            .hub
            .notify_session_grant_revoked(
                &user.user_id,
                &device_id,
                session_id,
                Some(assist_id),
                req.reason.clone(),
            )
            .await
    } else {
        0
    };
    for child_sid in child_session_ids {
        notified += state
            .hub
            .notify_session_grant_revoked(
                &user.user_id,
                &device_id,
                child_sid,
                Some(assist_id),
                req.reason.clone(),
            )
            .await;
    }

    tracing::info!(
        user_id = %user.user_id,
        %assist_id,
        %device_id,
        ?grant_session_id,
        grant_revoked,
        notified,
        reason = ?req.reason,
        "Revoked remote assist ticket"
    );

    Ok(Json(RevokeAssistTicketResponse {
        assist_id,
        device_id,
        state: AssistSessionState::Revoked,
        revoked: true,
        grant_session_id,
        grant_revoked,
    }))
}

fn init_schema_on_conn(conn: &Connection) -> Result<(), ApiError> {
    conn.busy_timeout(StdDuration::from_secs(5))
        .map_err(|err| ApiError::Database(err.to_string()))?;
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS assist_identities (
            user_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            nine_digit_code TEXT NOT NULL UNIQUE,
            spki_sha256 TEXT,
            allow_assist INTEGER NOT NULL DEFAULT 1,
            code_mode TEXT NOT NULL DEFAULT 'temporary',
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (user_id, device_id)
        );

        CREATE UNIQUE INDEX IF NOT EXISTS idx_assist_identities_code
            ON assist_identities(nine_digit_code);
        CREATE INDEX IF NOT EXISTS idx_assist_identities_user
            ON assist_identities(user_id, updated_at DESC);

        CREATE TABLE IF NOT EXISTS assist_tickets (
            assist_id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            nine_digit_code TEXT NOT NULL,
            temp_code_hash TEXT NOT NULL,
            allowed_permissions_json TEXT NOT NULL,
            max_duration_secs INTEGER NOT NULL,
            state TEXT NOT NULL DEFAULT 'pending',
            revoked INTEGER NOT NULL DEFAULT 0,
            grant_session_id TEXT,
            redeemed_by_user_id TEXT,
            controller_device_id TEXT,
            controller_spki_sha256 TEXT,
            controller_name TEXT,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            redeemed_at TEXT,
            revoked_at TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_assist_tickets_owner_device
            ON assist_tickets(owner_user_id, device_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_assist_tickets_code
            ON assist_tickets(nine_digit_code);
        ",
    )
    .map_err(|err| ApiError::Database(format!("assist schema init failed: {err}")))?;

    // Idempotent migration for pre-existing assist_tickets tables lacking `revoked`.
    if let Err(err) = conn.execute(
        "ALTER TABLE assist_tickets ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0",
        [],
    ) {
        let msg = err.to_string();
        if !msg.contains("duplicate column name") {
            return Err(ApiError::Database(format!(
                "assist schema migration failed: {msg}"
            )));
        }
    }
    conn.execute(
        "UPDATE assist_tickets SET revoked = 1 WHERE state = 'revoked' AND revoked = 0",
        [],
    )
    .map_err(|err| ApiError::Database(format!("assist revoked backfill failed: {err}")))?;
    Ok(())
}

fn resolve_fallback_device_id(state: &AppState, user_id: &str) -> Result<String, ApiError> {
    let devices = state.db.list_devices_for_user(user_id)?;
    if let Some(first) = devices.first() {
        return Ok(first.device_id.clone());
    }
    Ok(format!("assist-{}", compute_account_hash(user_id)))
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

fn validate_controller_name(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_CONTROLLER_NAME_LEN {
        return Err(ApiError::BadRequest(format!(
            "controller_name 不能为空且长度不得超过 {MAX_CONTROLLER_NAME_LEN} 字符"
        )));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(ApiError::BadRequest(
            "controller_name 包含非法控制字符".to_string(),
        ));
    }
    Ok(trimmed.to_string())
}

pub fn normalize_nine_digit_code(raw: &str) -> Result<String, ApiError> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    if cleaned.len() != 9 || !cleaned.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::BadRequest(
            "9 位设备协助码格式无效，需为 9 位数字".to_string(),
        ));
    }
    Ok(cleaned)
}

fn normalize_temp_code(raw: &str) -> Result<String, ApiError> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.is_empty() || cleaned.len() > MAX_TEMP_CODE_LEN {
        return Err(ApiError::BadRequest(
            "临时协助码不能为空且长度不得超过 32 字符".to_string(),
        ));
    }
    if !cleaned.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(ApiError::BadRequest("临时协助码包含非法字符".to_string()));
    }
    Ok(cleaned)
}

fn normalize_assist_permissions(
    requested: Option<SessionPermission>,
) -> Result<SessionPermission, ApiError> {
    match requested {
        None => Ok(SessionPermission::view_only()),
        Some(mut perms) => {
            if !perms.view {
                perms.input = false;
            }
            if !perms.view && !perms.tools.has_any() {
                return Err(ApiError::BadRequest(
                    "远程协助票据权限不能为空".to_string(),
                ));
            }
            Ok(perms)
        }
    }
}

fn derive_nine_digit_code(user_id: &str, device_id: &str, nonce: u32) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"linkpulse-assist-9digit-v1:");
    hasher.update(user_id.as_bytes());
    hasher.update(b":");
    hasher.update(device_id.as_bytes());
    hasher.update(b":");
    hasher.update(nonce.to_be_bytes());
    let digest = hasher.finalize();
    let mut num_bytes = [0u8; 8];
    num_bytes.copy_from_slice(&digest[..8]);
    let value = (u64::from_be_bytes(num_bytes) % 900_000_000) + 100_000_000;
    format!("{value:09}")
}

fn allocate_unique_nine_digit_code_tx(
    tx: &rusqlite::Transaction<'_>,
    user_id: &str,
    device_id: &str,
) -> Result<String, ApiError> {
    for nonce in 0..64u32 {
        let candidate = derive_nine_digit_code(user_id, device_id, nonce);
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM assist_identities WHERE nine_digit_code = ?1",
                params![candidate],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;
        if exists.is_none() {
            return Ok(candidate);
        }
    }
    Err(ApiError::Internal(
        "无法分配唯一的 9 位远程协助码".to_string(),
    ))
}

fn generate_temp_code() -> String {
    let mut bytes = [0u8; TEMP_CODE_LEN];
    OsRng.fill_bytes(&mut bytes);
    bytes
        .iter()
        .map(|b| TEMP_CODE_ALPHABET[(*b as usize) % TEMP_CODE_ALPHABET.len()] as char)
        .collect()
}

fn serialize_code_mode(mode: AssistCodeMode) -> &'static str {
    match mode {
        AssistCodeMode::Temporary => "temporary",
        AssistCodeMode::ManualOnly => "manual_only",
    }
}

fn deserialize_code_mode(raw: &str) -> AssistCodeMode {
    match raw {
        "manual_only" => AssistCodeMode::ManualOnly,
        _ => AssistCodeMode::Temporary,
    }
}

fn deserialize_session_state(raw: &str) -> AssistSessionState {
    match raw {
        "active" => AssistSessionState::Active,
        "expired" => AssistSessionState::Expired,
        "revoked" => AssistSessionState::Revoked,
        _ => AssistSessionState::Pending,
    }
}

fn identity_from_row(row: IdentityRow) -> AssistDeviceIdentity {
    AssistDeviceIdentity {
        device_id: row.device_id,
        nine_digit_code: row.nine_digit_code,
        spki_sha256: row.spki_sha256,
        allow_assist: row.allow_assist,
        code_mode: row.code_mode,
    }
}

fn map_identity_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<IdentityRow> {
    Ok(IdentityRow {
        user_id: row.get(0)?,
        device_id: row.get(1)?,
        nine_digit_code: row.get(2)?,
        spki_sha256: row.get(3)?,
        allow_assist: row.get::<_, i64>(4)? != 0,
        code_mode: deserialize_code_mode(&row.get::<_, String>(5)?),
    })
}

fn query_identity_tx(
    tx: &rusqlite::Transaction<'_>,
    user_id: &str,
    device_id: &str,
) -> Result<Option<IdentityRow>, ApiError> {
    tx.query_row(
        "SELECT user_id, device_id, nine_digit_code, spki_sha256, allow_assist, code_mode
         FROM assist_identities
         WHERE user_id = ?1 AND device_id = ?2",
        params![user_id, device_id],
        map_identity_row,
    )
    .optional()
    .map_err(|err| ApiError::Database(err.to_string()))
}

fn query_latest_identity_for_user_tx(
    tx: &rusqlite::Transaction<'_>,
    user_id: &str,
) -> Result<Option<IdentityRow>, ApiError> {
    tx.query_row(
        "SELECT user_id, device_id, nine_digit_code, spki_sha256, allow_assist, code_mode
         FROM assist_identities
         WHERE user_id = ?1
         ORDER BY updated_at DESC, device_id ASC
         LIMIT 1",
        params![user_id],
        map_identity_row,
    )
    .optional()
    .map_err(|err| ApiError::Database(err.to_string()))
}

fn query_identity_by_code_tx(
    tx: &rusqlite::Transaction<'_>,
    nine_digit_code: &str,
) -> Result<Option<IdentityRow>, ApiError> {
    tx.query_row(
        "SELECT user_id, device_id, nine_digit_code, spki_sha256, allow_assist, code_mode
         FROM assist_identities
         WHERE nine_digit_code = ?1",
        params![nine_digit_code],
        map_identity_row,
    )
    .optional()
    .map_err(|err| ApiError::Database(err.to_string()))
}

fn require_shared_core_database_tx(
    tx: &rusqlite::Transaction<'_>,
    expected_db_instance_id: &str,
    owner_user_id: &str,
) -> Result<(), ApiError> {
    let core_tables: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'table' AND name IN ('users', 'devices', 'session_grants', 'server_meta')",
            [],
            |row| row.get(0),
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;
    if core_tables != 4 {
        return Err(ApiError::Database(
            "assist store must share transactional SQLite storage with core session_grants database"
                .to_string(),
        ));
    }

    let stored_instance_id: Option<String> = tx
        .query_row(
            "SELECT value FROM server_meta WHERE key = 'db_instance_id'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| ApiError::Database(err.to_string()))?;
    if stored_instance_id.as_deref() != Some(expected_db_instance_id) {
        return Err(ApiError::Database(
            "assist store SQLite database instance does not match core Database; refusing non-transactional operation"
                .to_string(),
        ));
    }

    let owner_exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM users WHERE id = ?1",
            params![owner_user_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| ApiError::Database(err.to_string()))?;
    if owner_exists.is_none() {
        return Err(ApiError::Database(
            "assist owner user missing from shared transactional SQLite database".to_string(),
        ));
    }
    Ok(())
}

fn has_shared_core_tables_tx(
    tx: &rusqlite::Transaction<'_>,
    owner_user_id: &str,
) -> Result<bool, ApiError> {
    let core_tables: i64 = tx
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'table' AND name IN ('users', 'devices', 'session_grants')",
            [],
            |row| row.get(0),
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;
    if core_tables != 3 {
        return Ok(false);
    }
    let owner_exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM users WHERE id = ?1",
            params![owner_user_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| ApiError::Database(err.to_string()))?;
    Ok(owner_exists.is_some())
}

fn list_tickets_for_owner_device_tx(
    tx: &rusqlite::Transaction<'_>,
    owner_user_id: &str,
    device_id: &str,
) -> Result<Vec<TicketRow>, ApiError> {
    let mut stmt = tx
        .prepare(
            "SELECT assist_id, temp_code_hash, allowed_permissions_json,
                    max_duration_secs, state, revoked, expires_at
             FROM assist_tickets
             WHERE owner_user_id = ?1 AND device_id = ?2
             ORDER BY created_at DESC",
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;

    let rows = stmt
        .query_map(params![owner_user_id, device_id], |row| {
            let assist_id_raw: String = row.get(0)?;
            let perms_raw: String = row.get(2)?;
            let state_raw: String = row.get(4)?;
            let revoked = row.get::<_, i64>(5)? != 0;
            let expires_raw: String = row.get(6)?;
            let assist_id = Uuid::parse_str(&assist_id_raw).unwrap_or_else(|_| Uuid::nil());
            let allowed_permissions = serde_json::from_str::<SessionPermission>(&perms_raw)
                .unwrap_or_else(|_| SessionPermission::view_only());
            let expires_at = DateTime::parse_from_rfc3339(&expires_raw)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| {
                    DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_else(Utc::now)
                });
            Ok(TicketRow {
                assist_id,
                temp_code_hash: row.get(1)?,
                allowed_permissions,
                max_duration_secs: row.get::<_, i64>(3)?.max(0) as u64,
                state: deserialize_session_state(&state_raw),
                revoked,
                expires_at,
            })
        })
        .map_err(|err| ApiError::Database(err.to_string()))?;

    let mut out = Vec::new();
    for r in rows {
        out.push(r.map_err(|err| ApiError::Database(err.to_string()))?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nine_digit_code_normalization_and_determinism() {
        let code_a = derive_nine_digit_code("u-1", "dev-1", 0);
        let code_b = derive_nine_digit_code("u-1", "dev-1", 0);
        let code_c = derive_nine_digit_code("u-2", "dev-1", 0);
        assert_eq!(code_a, code_b);
        assert_ne!(code_a, code_c);
        assert_eq!(code_a.len(), 9);
        assert!(code_a.bytes().all(|b| b.is_ascii_digit()));

        assert_eq!(
            normalize_nine_digit_code("641 730-578").unwrap(),
            "641730578"
        );
        assert!(normalize_nine_digit_code("12345").is_err());
        assert!(normalize_nine_digit_code("12345678a").is_err());
    }

    #[test]
    fn assist_permissions_default_to_view_only_least_privilege() {
        let perms = normalize_assist_permissions(None).unwrap();
        assert!(perms.view);
        assert!(!perms.input);
        assert!(!perms.tools.has_any());

        // view=false must strip input=true and reject empty permission set.
        let empty = SessionPermission {
            view: false,
            input: true,
            tools: Default::default(),
        };
        assert!(normalize_assist_permissions(Some(empty)).is_err());
    }

    #[test]
    fn assist_store_idempotent_migration_and_file_persistence() {
        let db_path = std::env::temp_dir().join(format!(
            "lp-assist-store-test-{}.db",
            Uuid::new_v4()
        ));
        let now = Utc::now();
        let first_code = {
            let store = AssistStore::open(&db_path).expect("open assist store");
            let id = store
                .get_or_create_identity("u-1", Some("dev-1"), "dev-1", Some("spki-1111"), now)
                .expect("create identity");
            let updated = store
                .update_config(
                    "u-1",
                    Some("dev-1"),
                    "dev-1",
                    true,
                    Some(AssistCodeMode::ManualOnly),
                    None,
                    now,
                )
                .expect("update config");
            assert_eq!(updated.code_mode, AssistCodeMode::ManualOnly);
            id.nine_digit_code
        };

        // Reopen same file -> schema init is idempotent and data persists.
        {
            let store = AssistStore::open(&db_path).expect("reopen assist store");
            let id = store
                .get_or_create_identity("u-1", Some("dev-1"), "dev-1", None, now)
                .expect("read persisted identity");
            assert_eq!(id.nine_digit_code, first_code);
            assert_eq!(id.code_mode, AssistCodeMode::ManualOnly);
            assert_eq!(id.spki_sha256.as_deref(), Some("spki-1111"));
        }

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }
}
