use std::{
    collections::HashSet,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use chrono::{DateTime, Utc};
use linkpulse_proto::{
    ConnectionCandidate, DeviceCapabilities, DeviceInfo, DeviceOs, DeviceRegisterPayload,
    DeviceStatus, QrSessionState, SessionPermission, UserProfile,
};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::{auth::ct_eq_bytes, error::ApiError};

const REVOCATION_BROADCAST_CAPACITY: usize = 256;

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
    instance_id: String,
    revoked_sessions_tx: broadcast::Sender<Uuid>,
}

#[derive(Debug, Clone)]
pub struct QrSessionRecord {
    pub qr_id: String,
    pub status: QrSessionState,
    pub user_id: Option<String>,
    pub consumed: bool,
    pub poll_secret_hash: Option<String>,
    pub creator_ip: Option<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionGrantRecord {
    pub session_id: Uuid,
    pub user_id: String,
    pub redeemer_user_id: Option<String>,
    pub parent_session_id: Option<Uuid>,
    pub target_device_id: String,
    pub token_hash: String,
    pub controller_spki_sha256: Option<String>,
    pub allowed_permissions: SessionPermission,
    pub client_unique_id: Option<String>,
    pub consumed: bool,
    pub revoked: bool,
    pub pin_pair_claimed: bool,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InsertedSecondaryToolGrant {
    pub session_id: Uuid,
    pub parent_session_id: Uuid,
    pub host_owner_user_id: String,
    pub target_device_id: String,
    pub allowed_permissions: SessionPermission,
    pub expires_at: DateTime<Utc>,
    pub candidates: Vec<ConnectionCandidate>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertSecondaryGrantError {
    ParentNotFoundOrInvalid,
    ParentRevoked,
    ParentExpired,
    TargetRemoteDisabled,
    PermissionsNotGranted,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveAssistActivation {
    pub assist_id: Uuid,
    pub session_id: Uuid,
    pub target_device_id: String,
    pub controller_device_id: String,
    pub controller_spki_sha256: String,
    pub allowed_permissions: SessionPermission,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedHostedAssistSession {
    pub session_id: Uuid,
    pub target_device_id: String,
    pub assist_id: Option<Uuid>,
}

/// Deterministic keyset pagination cursor for replaying offline-revoked hosted sessions
/// in total order `(expires_at ASC, session_id ASC)` across `session_grants` and orphan
/// `assist_tickets` rows (N18).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RevocationReplayCursor {
    pub expires_at: DateTime<Utc>,
    pub session_id: Uuid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsumedSessionGrant {
    pub target_device_id: String,
    pub controller_spki_sha256: Option<String>,
    pub allowed_permissions: SessionPermission,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsumeGrantError {
    InvalidOrExpired,
    Revoked,
    SpkiMissing,
    SpkiMismatch,
    TargetRemoteDisabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimSilentPairPinError {
    NotFound,
    UserMismatch,
    TargetMismatch,
    Revoked,
    Expired,
    NotConsumed,
    AlreadyClaimed,
    SpkiUnbound,
    ClientUniqueIdMismatch,
    TargetRemoteDisabled,
}

impl Database {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ApiError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|err| ApiError::Database(format!("create db dir failed: {err}")))?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|err| ApiError::Database(format!("open sqlite failed: {err}")))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, ApiError> {
        let conn = Connection::open_in_memory()
            .map_err(|err| ApiError::Database(format!("open in-memory sqlite failed: {err}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, ApiError> {
        conn.busy_timeout(StdDuration::from_secs(5))
            .map_err(|err| ApiError::Database(err.to_string()))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                account TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS devices (
                user_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                name TEXT NOT NULL,
                os TEXT NOT NULL,
                os_version TEXT NOT NULL,
                display_label TEXT NOT NULL,
                codec_label TEXT NOT NULL,
                capabilities_json TEXT NOT NULL,
                candidates_json TEXT NOT NULL,
                mac_address TEXT,
                allow_remote INTEGER NOT NULL DEFAULT 1,
                probe_port INTEGER,
                last_seen_at TEXT NOT NULL,
                PRIMARY KEY (user_id, device_id),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id);

            CREATE TABLE IF NOT EXISTS qr_sessions (
                qr_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                user_id TEXT,
                consumed INTEGER NOT NULL DEFAULT 0,
                poll_secret_hash TEXT,
                creator_ip TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS session_grants (
                session_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                redeemer_user_id TEXT,
                parent_session_id TEXT,
                target_device_id TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                controller_spki_sha256 TEXT,
                allowed_permissions_json TEXT,
                client_unique_id TEXT,
                consumed INTEGER NOT NULL DEFAULT 0,
                revoked INTEGER NOT NULL DEFAULT 0,
                pin_pair_claimed INTEGER NOT NULL DEFAULT 0,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_session_grants_user ON session_grants(user_id);

            CREATE TABLE IF NOT EXISTS server_meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            ",
        )
        .map_err(|err| ApiError::Database(format!("schema init failed: {err}")))?;

        // Idempotent migrations for pre-existing SQLite databases.
        for ddl in [
            "ALTER TABLE qr_sessions ADD COLUMN poll_secret_hash TEXT",
            "ALTER TABLE qr_sessions ADD COLUMN creator_ip TEXT",
            "ALTER TABLE session_grants ADD COLUMN redeemer_user_id TEXT",
            "ALTER TABLE session_grants ADD COLUMN parent_session_id TEXT",
            "ALTER TABLE session_grants ADD COLUMN controller_spki_sha256 TEXT",
            "ALTER TABLE session_grants ADD COLUMN allowed_permissions_json TEXT",
            "ALTER TABLE session_grants ADD COLUMN client_unique_id TEXT",
            "ALTER TABLE session_grants ADD COLUMN revoked INTEGER NOT NULL DEFAULT 0",
            "ALTER TABLE session_grants ADD COLUMN pin_pair_claimed INTEGER NOT NULL DEFAULT 0",
        ] {
            if let Err(err) = conn.execute(ddl, []) {
                let msg = err.to_string();
                if !msg.contains("duplicate column name") {
                    return Err(ApiError::Database(format!("schema migration failed: {msg}")));
                }
            }
        }

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_session_grants_redeemer
             ON session_grants(redeemer_user_id)",
            [],
        )
        .map_err(|err| ApiError::Database(format!("create redeemer index failed: {err}")))?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_session_grants_parent
             ON session_grants(parent_session_id)",
            [],
        )
        .map_err(|err| ApiError::Database(format!("create parent index failed: {err}")))?;

        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_session_grants_target_owner_exp
             ON session_grants(target_device_id, user_id, expires_at, session_id)",
            [],
        )
        .map_err(|err| {
            ApiError::Database(format!("create target_owner_exp index failed: {err}"))
        })?;

        let generated_instance_id = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT OR IGNORE INTO server_meta (key, value) VALUES ('db_instance_id', ?1)",
            params![generated_instance_id],
        )
        .map_err(|err| ApiError::Database(format!("init db_instance_id failed: {err}")))?;
        let instance_id: String = conn
            .query_row(
                "SELECT value FROM server_meta WHERE key = 'db_instance_id'",
                [],
                |row| row.get(0),
            )
            .map_err(|err| ApiError::Database(format!("read db_instance_id failed: {err}")))?;

        let (revoked_sessions_tx, _) = broadcast::channel(REVOCATION_BROADCAST_CAPACITY);

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            instance_id,
            revoked_sessions_tx,
        })
    }

    /// Returns a shared handle to the underlying SQLite connection so co-located transactional
    /// stores (e.g. [`crate::assist::AssistStore`], [`crate::relay::RelayStore`]) run against
    /// the exact same database and execute atomic `BEGIN IMMEDIATE` transactions with zero
    /// cross-store compensation fallback.
    pub fn shared_connection(&self) -> Arc<Mutex<Connection>> {
        Arc::clone(&self.conn)
    }

    /// Returns the persistent SQLite instance identifier stored in `server_meta`, allowing
    /// transactional stores to fail closed if they are pointed at a different SQLite database.
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Subscribes to real-time session grant revocation notifications (used by active WebSocket
    /// business-bus relay tunnels to tear down immediately upon grant/assist revocation).
    pub fn subscribe_session_revocations(&self) -> broadcast::Receiver<Uuid> {
        self.revoked_sessions_tx.subscribe()
    }

    /// Broadcasts that `session_id` has been revoked in SQLite.
    pub fn notify_session_revoked(&self, session_id: Uuid) {
        let _ = self.revoked_sessions_tx.send(session_id);
    }

    pub fn get_or_init_jwt_secret(&self) -> Result<String, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let existing: Option<String> = conn
            .query_row(
                "SELECT value FROM server_meta WHERE key = 'jwt_secret'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;

        if let Some(secret) = existing {
            return Ok(secret);
        }

        let generated = format!("lp_sec_{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
        conn.execute(
            "INSERT INTO server_meta (key, value) VALUES ('jwt_secret', ?1)",
            params![generated],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;

        Ok(generated)
    }

    pub fn create_user(
        &self,
        account: &str,
        display_name: &str,
        password_hash: &str,
    ) -> Result<UserProfile, ApiError> {
        let normalized = normalize_account(account);
        let user_id = Uuid::new_v4().to_string();
        let now = Utc::now().to_rfc3339();

        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let result = conn.execute(
            "INSERT INTO users (id, account, display_name, password_hash, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![user_id, normalized, display_name, password_hash, now],
        );

        match result {
            Ok(_) => Ok(UserProfile {
                user_id,
                account: normalized,
                display_name: display_name.to_string(),
            }),
            Err(rusqlite::Error::SqliteFailure(err, _))
                if err.extended_code == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE =>
            {
                Err(ApiError::Conflict("该账号已注册，请直接登录".to_string()))
            }
            Err(err) => Err(ApiError::Database(err.to_string())),
        }
    }

    pub fn find_user_by_account(
        &self,
        account: &str,
    ) -> Result<Option<(UserProfile, String)>, ApiError> {
        let normalized = normalize_account(account);
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let mut stmt = conn
            .prepare(
                "SELECT id, account, display_name, password_hash FROM users WHERE account = ?1",
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        stmt.query_row(params![normalized], |row| {
            Ok((
                UserProfile {
                    user_id: row.get(0)?,
                    account: row.get(1)?,
                    display_name: row.get(2)?,
                },
                row.get::<_, String>(3)?,
            ))
        })
        .optional()
        .map_err(|err| ApiError::Database(err.to_string()))
    }

    pub fn find_user_by_id(&self, user_id: &str) -> Result<Option<UserProfile>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let mut stmt = conn
            .prepare("SELECT id, account, display_name FROM users WHERE id = ?1")
            .map_err(|err| ApiError::Database(err.to_string()))?;

        stmt.query_row(params![user_id], |row| {
            Ok(UserProfile {
                user_id: row.get(0)?,
                account: row.get(1)?,
                display_name: row.get(2)?,
            })
        })
        .optional()
        .map_err(|err| ApiError::Database(err.to_string()))
    }

    pub fn upsert_device(
        &self,
        user_id: &str,
        payload: &DeviceRegisterPayload,
        online_device_ids: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<DeviceInfo, ApiError> {
        let os_str = serialize_os(payload.os);
        let capabilities_json = serde_json::to_string(&payload.capabilities)
            .map_err(|err| ApiError::Internal(err.to_string()))?;
        let candidates_json = serde_json::to_string(&payload.candidates)
            .map_err(|err| ApiError::Internal(err.to_string()))?;
        let now_str = now.to_rfc3339();

        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let tx = conn
            .transaction()
            .map_err(|err| ApiError::Database(format!("begin upsert_device tx failed: {err}")))?;

        // Deduplicate reinstalls on the same physical machine inside the transaction:
        // query existing rows with matching (user_id, os, normalized MAC) and remove only
        // stale OFFLINE rows (determined from live `online_device_ids`, NOT a nonexistent DB column).
        if let Some(norm_mac) = normalize_real_mac(payload.mac_address.as_deref()) {
            let duplicate_ids: Vec<String> = {
                let mut stmt = tx
                    .prepare(
                        "SELECT device_id FROM devices
                         WHERE user_id = ?1
                           AND os = ?2
                           AND device_id != ?3
                           AND REPLACE(UPPER(COALESCE(mac_address, '')), '-', ':') = ?4",
                    )
                    .map_err(|err| ApiError::Database(err.to_string()))?;
                let rows = stmt
                    .query_map(
                        params![user_id, os_str, payload.device_id, norm_mac],
                        |row| row.get::<_, String>(0),
                    )
                    .map_err(|err| ApiError::Database(err.to_string()))?;
                let mut ids = Vec::new();
                for row in rows {
                    ids.push(row.map_err(|err| ApiError::Database(err.to_string()))?);
                }
                ids
            };

            for dup_id in duplicate_ids {
                if online_device_ids.contains(&dup_id) {
                    continue;
                }
                tx.execute(
                    "DELETE FROM devices WHERE user_id = ?1 AND device_id = ?2",
                    params![user_id, dup_id],
                )
                .map_err(|err| ApiError::Database(err.to_string()))?;
            }
        }

        tx.execute(
            "INSERT INTO devices (
                user_id, device_id, name, os, os_version, display_label, codec_label,
                capabilities_json, candidates_json, mac_address, allow_remote, probe_port, last_seen_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(user_id, device_id) DO UPDATE SET
                name = excluded.name,
                os = excluded.os,
                os_version = excluded.os_version,
                display_label = excluded.display_label,
                codec_label = excluded.codec_label,
                capabilities_json = excluded.capabilities_json,
                candidates_json = excluded.candidates_json,
                mac_address = COALESCE(excluded.mac_address, devices.mac_address),
                allow_remote = excluded.allow_remote,
                probe_port = excluded.probe_port,
                last_seen_at = excluded.last_seen_at",
            params![
                user_id,
                payload.device_id,
                payload.name,
                os_str,
                payload.os_version,
                payload.display_label,
                payload.codec_label,
                capabilities_json,
                candidates_json,
                payload.mac_address,
                if payload.allow_remote { 1i64 } else { 0i64 },
                payload.probe_port.map(i64::from),
                now_str,
            ],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;

        tx.commit()
            .map_err(|err| ApiError::Database(format!("commit upsert_device tx failed: {err}")))?;

        drop(conn);
        self.get_device_for_user(user_id, &payload.device_id)?
            .ok_or_else(|| ApiError::Internal("upserted device disappeared".to_string()))
    }

    pub fn update_device_host_state(
        &self,
        user_id: &str,
        device_id: &str,
        allow_remote: bool,
        candidates: &[ConnectionCandidate],
        mac_address: Option<&str>,
        probe_port: Option<u16>,
        now: DateTime<Utc>,
    ) -> Result<Option<DeviceInfo>, ApiError> {
        let candidates_json = serde_json::to_string(candidates)
            .map_err(|err| ApiError::Internal(err.to_string()))?;
        let now_str = now.to_rfc3339();

        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let updated = conn
            .execute(
                "UPDATE devices
                 SET allow_remote = ?1,
                     candidates_json = ?2,
                     mac_address = COALESCE(?3, mac_address),
                     probe_port = COALESCE(?4, probe_port),
                     last_seen_at = ?5
                 WHERE user_id = ?6 AND device_id = ?7",
                params![
                    if allow_remote { 1i64 } else { 0i64 },
                    candidates_json,
                    mac_address,
                    probe_port.map(i64::from),
                    now_str,
                    user_id,
                    device_id,
                ],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        drop(conn);
        if updated == 0 {
            return Ok(None);
        }
        self.get_device_for_user(user_id, device_id)
    }

    pub fn touch_device_last_seen(
        &self,
        user_id: &str,
        device_id: &str,
        now: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;
        conn.execute(
            "UPDATE devices SET last_seen_at = ?1 WHERE user_id = ?2 AND device_id = ?3",
            params![now.to_rfc3339(), user_id, device_id],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;
        Ok(())
    }

    pub fn list_devices_for_user(&self, user_id: &str) -> Result<Vec<DeviceInfo>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let mut stmt = conn
            .prepare(
                "SELECT device_id, name, os, os_version, display_label, codec_label,
                        capabilities_json, candidates_json, mac_address, allow_remote,
                        probe_port, last_seen_at
                 FROM devices
                 WHERE user_id = ?1
                 ORDER BY last_seen_at DESC, name ASC",
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let rows = stmt
            .query_map(params![user_id], map_device_row)
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let mut devices = Vec::new();
        for row in rows {
            devices.push(row.map_err(|err| ApiError::Database(err.to_string()))?);
        }
        Ok(devices)
    }

    pub fn get_device_for_user(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<Option<DeviceInfo>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let mut stmt = conn
            .prepare(
                "SELECT device_id, name, os, os_version, display_label, codec_label,
                        capabilities_json, candidates_json, mac_address, allow_remote,
                        probe_port, last_seen_at
                 FROM devices
                 WHERE user_id = ?1 AND device_id = ?2",
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        stmt.query_row(params![user_id, device_id], map_device_row)
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))
    }

    pub fn create_qr_session(
        &self,
        qr_id: &str,
        poll_secret_hash: &str,
        creator_ip: Option<&str>,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;
        conn.execute(
            "INSERT INTO qr_sessions (
                qr_id, status, user_id, consumed, poll_secret_hash, creator_ip, created_at, expires_at
             ) VALUES (?1, 'pending', NULL, 0, ?2, ?3, ?4, ?5)",
            params![
                qr_id,
                poll_secret_hash,
                creator_ip,
                now.to_rfc3339(),
                expires_at.to_rfc3339()
            ],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;
        Ok(())
    }

    pub fn get_qr_session(&self, qr_id: &str) -> Result<Option<QrSessionRecord>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT qr_id, status, user_id, consumed, poll_secret_hash, creator_ip, expires_at
                 FROM qr_sessions WHERE qr_id = ?1",
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        stmt.query_row(params![qr_id], |row| {
            let status_raw: String = row.get(1)?;
            let expires_raw: String = row.get(6)?;
            let expires_at = DateTime::parse_from_rfc3339(&expires_raw)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            let status = match status_raw.as_str() {
                "confirmed" => QrSessionState::Confirmed,
                "expired" => QrSessionState::Expired,
                _ => QrSessionState::Pending,
            };
            Ok(QrSessionRecord {
                qr_id: row.get(0)?,
                status,
                user_id: row.get(2)?,
                consumed: row.get::<_, i64>(3)? != 0,
                poll_secret_hash: row.get(4)?,
                creator_ip: row.get(5)?,
                expires_at,
            })
        })
        .optional()
        .map_err(|err| ApiError::Database(err.to_string()))
    }

    pub fn confirm_qr_session(
        &self,
        qr_id: &str,
        user_id: &str,
        now: DateTime<Utc>,
    ) -> Result<QrSessionState, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let existing: Option<(String, String)> = conn
            .query_row(
                "SELECT status, expires_at FROM qr_sessions WHERE qr_id = ?1",
                params![qr_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let Some((status, expires_raw)) = existing else {
            return Err(ApiError::NotFound("扫码会话不存在".to_string()));
        };

        let expires_at = DateTime::parse_from_rfc3339(&expires_raw)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| now);

        if now >= expires_at || status == "expired" {
            let _ = conn.execute(
                "UPDATE qr_sessions SET status = 'expired' WHERE qr_id = ?1",
                params![qr_id],
            );
            return Err(ApiError::Gone("二维码已过期，请刷新重试".to_string()));
        }

        if status == "confirmed" {
            return Err(ApiError::Conflict("二维码已被确认登录".to_string()));
        }

        conn.execute(
            "UPDATE qr_sessions SET status = 'confirmed', user_id = ?1
             WHERE qr_id = ?2 AND status = 'pending'",
            params![user_id, qr_id],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;

        Ok(QrSessionState::Confirmed)
    }

    pub fn claim_confirmed_qr_user(
        &self,
        qr_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<UserProfile>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let user_id: Option<String> = conn
            .query_row(
                "SELECT user_id FROM qr_sessions
                 WHERE qr_id = ?1 AND status = 'confirmed' AND consumed = 0 AND expires_at > ?2",
                params![qr_id, now.to_rfc3339()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?
            .flatten();

        let Some(uid) = user_id else {
            return Ok(None);
        };

        let updated = conn
            .execute(
                "UPDATE qr_sessions SET consumed = 1, user_id = NULL
                 WHERE qr_id = ?1 AND status = 'confirmed' AND consumed = 0",
                params![qr_id],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        drop(conn);
        if updated == 0 {
            return Ok(None);
        }

        self.find_user_by_id(&uid)
    }

    /// Removes expired `qr_sessions` and expired `session_grants` rows to prevent
    /// unbounded SQLite growth. Unexpired consumed/revoked grants are retained until expiry
    /// so replay detection, revocation checks, and silent-pair validation stay deterministic.
    pub fn cleanup_expired_auth_records(
        &self,
        qr_cutoff: DateTime<Utc>,
        grant_cutoff: DateTime<Utc>,
    ) -> Result<(usize, usize), ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let deleted_qr = conn
            .execute(
                "DELETE FROM qr_sessions WHERE expires_at <= ?1",
                params![qr_cutoff.to_rfc3339()],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let deleted_grants = conn
            .execute(
                "DELETE FROM session_grants WHERE expires_at <= ?1",
                params![grant_cutoff.to_rfc3339()],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        Ok((deleted_qr, deleted_grants))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_session_grant(
        &self,
        session_id: Uuid,
        user_id: &str,
        target_device_id: &str,
        token_hash: &str,
        controller_spki_sha256: Option<&str>,
        allowed_permissions: &SessionPermission,
        client_unique_id: Option<&str>,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        self.insert_session_grant_with_redeemer(
            session_id,
            user_id,
            None,
            target_device_id,
            token_hash,
            controller_spki_sha256,
            allowed_permissions,
            client_unique_id,
            now,
            expires_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_session_grant_with_redeemer(
        &self,
        session_id: Uuid,
        user_id: &str,
        redeemer_user_id: Option<&str>,
        target_device_id: &str,
        token_hash: &str,
        controller_spki_sha256: Option<&str>,
        allowed_permissions: &SessionPermission,
        client_unique_id: Option<&str>,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        self.insert_session_grant_with_parent(
            session_id,
            user_id,
            redeemer_user_id,
            None,
            target_device_id,
            token_hash,
            controller_spki_sha256,
            allowed_permissions,
            client_unique_id,
            now,
            expires_at,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_session_grant_with_parent(
        &self,
        session_id: Uuid,
        user_id: &str,
        redeemer_user_id: Option<&str>,
        parent_session_id: Option<Uuid>,
        target_device_id: &str,
        token_hash: &str,
        controller_spki_sha256: Option<&str>,
        allowed_permissions: &SessionPermission,
        client_unique_id: Option<&str>,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let allowed_permissions_json = serde_json::to_string(allowed_permissions)
            .map_err(|err| ApiError::Internal(err.to_string()))?;
        let normalized_redeemer = redeemer_user_id
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let parent_str = parent_session_id
            .filter(|id| !id.is_nil())
            .map(|id| id.to_string());
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        conn.execute(
            "INSERT INTO session_grants (
                session_id, user_id, redeemer_user_id, parent_session_id, target_device_id,
                token_hash, controller_spki_sha256, allowed_permissions_json, client_unique_id,
                consumed, revoked, pin_pair_claimed, expires_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, 0, 0, ?10, ?11)",
            params![
                session_id.to_string(),
                user_id,
                normalized_redeemer,
                parent_str,
                target_device_id,
                token_hash,
                controller_spki_sha256,
                allowed_permissions_json,
                client_unique_id,
                expires_at.to_rfc3339(),
                now.to_rfc3339(),
            ],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;
        Ok(())
    }

    /// Finds an active, unexpired, non-revoked root cross-account assist [`SessionGrantRecord`]
    /// bound to `(redeemer_user_id, target_device_id, controller_spki_sha256)` along with the
    /// host owner's [`DeviceInfo`], enabling media-first cross-account redeemers to mint a
    /// strictly scoped secondary tool-only grant bounded by the parent assist grant (C12).
    pub fn find_active_cross_account_assist_grant(
        &self,
        redeemer_user_id: &str,
        target_device_id: &str,
        controller_spki_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<(SessionGrantRecord, DeviceInfo)>, ApiError> {
        let matched_grant = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;
            let mut stmt = conn
                .prepare(
                    "SELECT session_id, user_id, redeemer_user_id, target_device_id, token_hash,
                            controller_spki_sha256, allowed_permissions_json, client_unique_id,
                            consumed, revoked, pin_pair_claimed, expires_at
                     FROM session_grants
                     WHERE redeemer_user_id = ?1
                       AND target_device_id = ?2
                       AND parent_session_id IS NULL
                       AND revoked = 0",
                )
                .map_err(|err| ApiError::Database(err.to_string()))?;

            let rows = stmt
                .query_map(params![redeemer_user_id, target_device_id], |row| {
                    let sid_raw: String = row.get(0)?;
                    let session_id = Uuid::parse_str(&sid_raw).unwrap_or_else(|_| Uuid::nil());
                    let permissions_raw: Option<String> = row.get(6)?;
                    let allowed_permissions = permissions_raw
                        .as_deref()
                        .and_then(|raw| serde_json::from_str::<SessionPermission>(raw).ok())
                        .unwrap_or_else(SessionPermission::view_only);
                    let expires_raw: String = row.get(11)?;
                    let expires_at = DateTime::parse_from_rfc3339(&expires_raw)
                        .map(|dt| dt.with_timezone(&Utc))
                        .unwrap_or_else(|_| {
                            DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_else(Utc::now)
                        });
                    Ok(SessionGrantRecord {
                        session_id,
                        user_id: row.get(1)?,
                        redeemer_user_id: row.get(2)?,
                        parent_session_id: None,
                        target_device_id: row.get(3)?,
                        token_hash: row.get(4)?,
                        controller_spki_sha256: row.get(5)?,
                        allowed_permissions,
                        client_unique_id: row.get(7)?,
                        consumed: row.get::<_, i64>(8)? != 0,
                        revoked: row.get::<_, i64>(9)? != 0,
                        pin_pair_claimed: row.get::<_, i64>(10)? != 0,
                        expires_at,
                    })
                })
                .map_err(|err| ApiError::Database(err.to_string()))?;

            let mut best: Option<SessionGrantRecord> = None;
            for row in rows {
                let rec = row.map_err(|err| ApiError::Database(err.to_string()))?;
                if rec.session_id.is_nil() || rec.revoked || rec.expires_at <= now {
                    continue;
                }
                let spki_ok = rec.controller_spki_sha256.as_deref().is_some_and(|bound| {
                    ct_eq_bytes(bound.as_bytes(), controller_spki_sha256.as_bytes())
                });
                if !spki_ok {
                    continue;
                }
                if best.as_ref().is_none_or(|b| rec.expires_at > b.expires_at) {
                    best = Some(rec);
                }
            }
            best
        };

        let Some(grant) = matched_grant else {
            return Ok(None);
        };
        let Some(device) = self.get_device_for_user(&grant.user_id, target_device_id)? else {
            return Ok(None);
        };
        Ok(Some((grant, device)))
    }

    /// Returns the host owner's `user_id` if `redeemer_user_id` holds an active, unexpired,
    /// non-revoked cross-account assist [`SessionGrantRecord`] targeting `target_device_id`
    /// whose host device still has `allow_remote = true`.
    pub fn find_active_cross_account_assist_owner(
        &self,
        redeemer_user_id: &str,
        target_device_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<String>, ApiError> {
        let owner_user_id = {
            let conn = self
                .conn
                .lock()
                .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;
            let mut stmt = conn
                .prepare(
                    "SELECT user_id, expires_at
                     FROM session_grants
                     WHERE redeemer_user_id = ?1
                       AND target_device_id = ?2
                       AND parent_session_id IS NULL
                       AND revoked = 0",
                )
                .map_err(|err| ApiError::Database(err.to_string()))?;
            let rows = stmt
                .query_map(params![redeemer_user_id, target_device_id], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|err| ApiError::Database(err.to_string()))?;
            let mut found: Option<String> = None;
            for row in rows {
                let (uid, exp_raw) = row.map_err(|err| ApiError::Database(err.to_string()))?;
                let expires_at = DateTime::parse_from_rfc3339(&exp_raw)
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|_| {
                        DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_else(Utc::now)
                    });
                if expires_at > now {
                    found = Some(uid);
                    break;
                }
            }
            found
        };

        let Some(owner_uid) = owner_user_id else {
            return Ok(None);
        };
        let Some(device) = self.get_device_for_user(&owner_uid, target_device_id)? else {
            return Ok(None);
        };
        if !device.allow_remote {
            return Ok(None);
        }
        Ok(Some(owner_uid))
    }

    /// Atomically verifies the parent cross-account assist [`SessionGrantRecord`], host device
    /// `allow_remote`, optional `assist_tickets` active status, intersected tool-only permissions,
    /// and bounded expiry, then inserts the derived child `session_grants` row in ONE
    /// `BEGIN IMMEDIATE` transaction (N09).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_secondary_tool_grant_atomic(
        &self,
        session_id: Uuid,
        parent_session_id: Uuid,
        caller_user_id: &str,
        target_device_id: &str,
        token_hash: &str,
        controller_spki_sha256: &str,
        requested_permissions: &SessionPermission,
        client_unique_id: Option<&str>,
        now: DateTime<Utc>,
        requested_expires_at: DateTime<Utc>,
    ) -> Result<Result<InsertedSecondaryToolGrant, InsertSecondaryGrantError>, ApiError> {
        if session_id.is_nil() || parent_session_id.is_nil() || session_id == parent_session_id {
            return Ok(Err(InsertSecondaryGrantError::ParentNotFoundOrInvalid));
        }

        let normalized_caller = caller_user_id.trim();
        let normalized_spki = controller_spki_sha256.trim();
        if normalized_caller.is_empty() || normalized_spki.is_empty() {
            return Ok(Err(InsertSecondaryGrantError::ParentNotFoundOrInvalid));
        }

        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| {
                ApiError::Database(format!("begin secondary tool grant tx failed: {err}"))
            })?;

        // (a) Re-verify the exact parent `session_grants` row inside the write transaction.
        let parent: Option<SessionGrantRecord> = tx
            .query_row(
                "SELECT user_id, redeemer_user_id, parent_session_id, target_device_id, token_hash,
                        controller_spki_sha256, allowed_permissions_json, client_unique_id,
                        consumed, revoked, pin_pair_claimed, expires_at
                 FROM session_grants
                 WHERE session_id = ?1",
                params![parent_session_id.to_string()],
                |row| map_session_grant_row(parent_session_id, row),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let Some(parent) = parent else {
            return Ok(Err(InsertSecondaryGrantError::ParentNotFoundOrInvalid));
        };

        if parent.parent_session_id.is_some()
            || parent.target_device_id != target_device_id
            || parent
                .redeemer_user_id
                .as_deref()
                .filter(|s| !s.is_empty())
                != Some(normalized_caller)
        {
            return Ok(Err(InsertSecondaryGrantError::ParentNotFoundOrInvalid));
        }

        let spki_ok = parent.controller_spki_sha256.as_deref().is_some_and(|bound| {
            ct_eq_bytes(bound.as_bytes(), normalized_spki.as_bytes())
        });
        if !spki_ok {
            return Ok(Err(InsertSecondaryGrantError::ParentNotFoundOrInvalid));
        }

        if parent.revoked {
            return Ok(Err(InsertSecondaryGrantError::ParentRevoked));
        }
        if parent.expires_at <= now {
            return Ok(Err(InsertSecondaryGrantError::ParentExpired));
        }

        // (b) Re-verify the host device exists under `parent.user_id` with `allow_remote = 1`.
        let host_device_row: Option<(i64, String)> = tx
            .query_row(
                "SELECT allow_remote, candidates_json
                 FROM devices
                 WHERE user_id = ?1 AND device_id = ?2",
                params![parent.user_id, target_device_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;
        let Some((allow_remote, candidates_json)) = host_device_row else {
            return Ok(Err(InsertSecondaryGrantError::TargetRemoteDisabled));
        };
        if allow_remote != 1 {
            return Ok(Err(InsertSecondaryGrantError::TargetRemoteDisabled));
        }
        let candidates: Vec<ConnectionCandidate> =
            serde_json::from_str(&candidates_json).unwrap_or_default();

        // (c) If `assist_tickets` table exists and has a row for `grant_session_id = parent_id`,
        // verify `revoked = 0 AND state = 'active'`.
        if let Some(err) = check_assist_ticket_active_tx(
            &tx,
            parent_session_id,
            &parent.user_id,
            target_device_id,
        )? {
            return Ok(Err(err));
        }

        // (d) Compute strictly tool-only intersected permissions & bounded expiry.
        if requested_permissions.view || requested_permissions.input {
            return Ok(Err(InsertSecondaryGrantError::PermissionsNotGranted));
        }
        let intersected = requested_permissions.intersect(&parent.allowed_permissions);
        let scoped_tools = SessionPermission::tools_only(intersected.tools);
        if !scoped_tools.tools.has_any() {
            return Ok(Err(InsertSecondaryGrantError::PermissionsNotGranted));
        }
        let bounded_expires_at = requested_expires_at.min(parent.expires_at);
        if bounded_expires_at <= now {
            return Ok(Err(InsertSecondaryGrantError::ParentExpired));
        }

        // (e) Insert child `session_grants` row with `parent_session_id = parent_id` in the
        // EXACT SAME `BEGIN IMMEDIATE` transaction.
        let allowed_permissions_json = serde_json::to_string(&scoped_tools)
            .map_err(|err| ApiError::Internal(err.to_string()))?;
        tx.execute(
            "INSERT INTO session_grants (
                session_id, user_id, redeemer_user_id, parent_session_id, target_device_id,
                token_hash, controller_spki_sha256, allowed_permissions_json, client_unique_id,
                consumed, revoked, pin_pair_claimed, expires_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, 0, 0, ?10, ?11)",
            params![
                session_id.to_string(),
                parent.user_id,
                normalized_caller,
                parent_session_id.to_string(),
                target_device_id,
                token_hash,
                normalized_spki,
                allowed_permissions_json,
                client_unique_id,
                bounded_expires_at.to_rfc3339(),
                now.to_rfc3339(),
            ],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;

        tx.commit().map_err(|err| {
            ApiError::Database(format!("commit secondary tool grant tx failed: {err}"))
        })?;

        Ok(Ok(InsertedSecondaryToolGrant {
            session_id,
            parent_session_id,
            host_owner_user_id: parent.user_id,
            target_device_id: target_device_id.to_string(),
            allowed_permissions: scoped_tools,
            expires_at: bounded_expires_at,
            candidates,
        }))
    }

    /// Lists all active, non-revoked, unexpired hosted assist sessions for `(owner_user_id,
    /// target_device_id)` so a host reconnecting over WebSocket immediately reconciles missed
    /// `AssistSessionActivated` pushes (C13). Gracefully returns an empty list if `assist_tickets`
    /// has not been initialized yet.
    pub fn list_active_hosted_assist_activations(
        &self,
        owner_user_id: &str,
        target_device_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<ActiveAssistActivation>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let has_assist_table: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'assist_tickets'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;
        if has_assist_table.is_none() {
            return Ok(Vec::new());
        }

        let mut stmt = conn
            .prepare(
                "SELECT t.assist_id,
                        g.session_id,
                        g.target_device_id,
                        COALESCE(t.controller_device_id, g.client_unique_id),
                        COALESCE(g.controller_spki_sha256, t.controller_spki_sha256),
                        COALESCE(g.allowed_permissions_json, t.allowed_permissions_json),
                        g.expires_at
                 FROM assist_tickets t
                 INNER JOIN session_grants g
                   ON g.session_id = t.grant_session_id
                 WHERE t.owner_user_id = ?1
                   AND t.device_id = ?2
                   AND g.user_id = ?1
                   AND g.target_device_id = ?2
                   AND t.state = 'active'
                   AND t.revoked = 0
                   AND g.revoked = 0
                 ORDER BY t.redeemed_at ASC, t.created_at ASC",
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let rows = stmt
            .query_map(params![owner_user_id, target_device_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, String>(6)?,
                ))
            })
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let mut activations = Vec::new();
        for row in rows {
            let (
                assist_id_raw,
                session_id_raw,
                device_id,
                ctrl_dev_opt,
                ctrl_spki_opt,
                perms_opt,
                expires_raw,
            ) = row.map_err(|err| ApiError::Database(err.to_string()))?;

            let Ok(assist_id) = Uuid::parse_str(&assist_id_raw) else {
                continue;
            };
            let Ok(session_id) = Uuid::parse_str(&session_id_raw) else {
                continue;
            };
            if assist_id.is_nil() || session_id.is_nil() {
                continue;
            }
            let Ok(expires_at) = DateTime::parse_from_rfc3339(&expires_raw)
                .map(|dt| dt.with_timezone(&Utc))
            else {
                continue;
            };
            if expires_at <= now {
                continue;
            }
            let Some(controller_device_id) = ctrl_dev_opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
            else {
                continue;
            };
            let Some(controller_spki_sha256) = ctrl_spki_opt
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
            else {
                continue;
            };
            let allowed_permissions = perms_opt
                .as_deref()
                .and_then(|raw| serde_json::from_str::<SessionPermission>(raw).ok())
                .unwrap_or_else(SessionPermission::view_only);

            activations.push(ActiveAssistActivation {
                assist_id,
                session_id,
                target_device_id: device_id,
                controller_device_id,
                controller_spki_sha256,
                allowed_permissions,
                expires_at,
            });
        }

        Ok(activations)
    }

    /// Lists recently revoked hosted session grants targeting `target_device_id` whose
    /// `expires_at >= now - lookback`, ordered deterministically by `(expires_at ASC, session_id ASC)`
    /// and capped at `limit` (C13 + N16 + N18).
    ///
    /// Covers root assist grants (`parent_session_id IS NULL`, with `assist_id = Some(...)` joined
    /// strictly on `t.grant_session_id = g.session_id`), derived child secondary tool grants
    /// (`parent_session_id IS NOT NULL`, ALWAYS with `assist_id = None` so child-only revocation
    /// never tears down a still-live parent assist session), direct revoked `session_grants` rows,
    /// and orphan revoked `assist_tickets` whose `session_grants` row was already swept.
    pub fn list_recently_revoked_hosted_assist_sessions(
        &self,
        target_device_id: &str,
        now: DateTime<Utc>,
        lookback: chrono::Duration,
        limit: usize,
    ) -> Result<Vec<RevokedHostedAssistSession>, ApiError> {
        let (items, _) = self.list_recently_revoked_hosted_assist_sessions_page_inner(
            None,
            target_device_id,
            now,
            lookback,
            limit,
            None,
        )?;
        Ok(items)
    }

    /// Tenant-scoped variant of [`Self::list_recently_revoked_hosted_assist_sessions`] restricted
    /// to grants owned by `owner_user_id`.
    pub fn list_recently_revoked_hosted_assist_sessions_for_owner(
        &self,
        owner_user_id: &str,
        target_device_id: &str,
        now: DateTime<Utc>,
        lookback: chrono::Duration,
        limit: usize,
    ) -> Result<Vec<RevokedHostedAssistSession>, ApiError> {
        let (items, _) = self.list_recently_revoked_hosted_assist_sessions_page_inner(
            Some(owner_user_id),
            target_device_id,
            now,
            lookback,
            limit,
            None,
        )?;
        Ok(items)
    }

    /// Keyset-paginated, tenant-scoped revocation reconciliation query ordered deterministically
    /// by `(expires_at ASC, session_id ASC)` across BOTH `session_grants` and orphan revoked
    /// `assist_tickets` rows (N16 + N18).
    ///
    /// Returns `(page_items, next_cursor)`. Callers iterate until `next_cursor` is `None` to
    /// reconcile every offline revocation without 128-row truncation or duplicates.
    pub fn list_recently_revoked_hosted_assist_sessions_page_for_owner(
        &self,
        owner_user_id: &str,
        target_device_id: &str,
        now: DateTime<Utc>,
        lookback: chrono::Duration,
        page_size: usize,
        after_cursor: Option<&RevocationReplayCursor>,
    ) -> Result<(Vec<RevokedHostedAssistSession>, Option<RevocationReplayCursor>), ApiError> {
        self.list_recently_revoked_hosted_assist_sessions_page_inner(
            Some(owner_user_id),
            target_device_id,
            now,
            lookback,
            page_size,
            after_cursor,
        )
    }

    fn list_recently_revoked_hosted_assist_sessions_page_inner(
        &self,
        owner_user_id: Option<&str>,
        target_device_id: &str,
        now: DateTime<Utc>,
        lookback: chrono::Duration,
        page_size: usize,
        after_cursor: Option<&RevocationReplayCursor>,
    ) -> Result<(Vec<RevokedHostedAssistSession>, Option<RevocationReplayCursor>), ApiError> {
        if page_size == 0 {
            return Ok((Vec::new(), None));
        }

        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let has_grants_table = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'session_grants'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?
            .is_some();
        if !has_grants_table {
            return Ok((Vec::new(), None));
        }

        let has_assist_table = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'assist_tickets'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?
            .is_some();

        let cutoff = now - lookback.max(chrono::Duration::zero());
        let cutoff_str = cutoff.to_rfc3339();
        let cursor_expires_str = after_cursor.map(|c| c.expires_at.to_rfc3339());
        let cursor_sid_str = after_cursor.map(|c| c.session_id.to_string());
        let fetch_limit = i64::try_from(page_size.saturating_add(1)).unwrap_or(i64::MAX);

        let sql = if has_assist_table {
            "WITH candidates AS (
                SELECT g.session_id AS session_id,
                       g.target_device_id AS target_device_id,
                       CASE
                           WHEN g.parent_session_id IS NULL THEN (
                               SELECT t.assist_id
                               FROM assist_tickets t
                               WHERE t.owner_user_id = g.user_id
                                 AND t.device_id = g.target_device_id
                                 AND t.grant_session_id = g.session_id
                               ORDER BY t.revoked DESC, t.created_at DESC
                               LIMIT 1
                           )
                           ELSE NULL
                       END AS assist_id,
                       g.expires_at AS expires_at
                FROM session_grants g
                WHERE g.target_device_id = ?1
                  AND (?2 IS NULL OR g.user_id = ?2)
                  AND g.session_id != '00000000-0000-0000-0000-000000000000'
                  AND (
                        g.expires_at >= ?3
                        OR (
                            g.parent_session_id IS NULL
                            AND EXISTS (
                                SELECT 1
                                FROM assist_tickets t
                                WHERE t.owner_user_id = g.user_id
                                  AND t.device_id = g.target_device_id
                                  AND t.grant_session_id = g.session_id
                                  AND t.revoked = 1
                                  AND COALESCE(t.revoked_at, t.expires_at) >= ?3
                            )
                        )
                      )
                  AND (
                        g.revoked = 1
                        OR (
                            g.parent_session_id IS NULL
                            AND EXISTS (
                                SELECT 1
                                FROM assist_tickets t
                                WHERE t.owner_user_id = g.user_id
                                  AND t.device_id = g.target_device_id
                                  AND t.grant_session_id = g.session_id
                                  AND t.revoked = 1
                            )
                        )
                        OR (
                            g.parent_session_id IS NOT NULL
                            AND (
                                EXISTS (
                                    SELECT 1
                                    FROM session_grants p
                                    WHERE p.session_id = g.parent_session_id
                                      AND p.user_id = g.user_id
                                      AND p.revoked = 1
                                )
                                OR EXISTS (
                                    SELECT 1
                                    FROM assist_tickets pt
                                    WHERE pt.owner_user_id = g.user_id
                                      AND pt.device_id = g.target_device_id
                                      AND pt.grant_session_id = g.parent_session_id
                                      AND pt.revoked = 1
                                )
                            )
                        )
                      )
                UNION ALL
                SELECT t.grant_session_id AS session_id,
                       MAX(t.device_id) AS target_device_id,
                       MAX(t.assist_id) AS assist_id,
                       MAX(t.expires_at) AS expires_at
                FROM assist_tickets t
                WHERE t.device_id = ?1
                  AND (?2 IS NULL OR t.owner_user_id = ?2)
                  AND t.revoked = 1
                  AND t.grant_session_id IS NOT NULL
                  AND t.grant_session_id != ''
                  AND t.grant_session_id != '00000000-0000-0000-0000-000000000000'
                  AND COALESCE(t.revoked_at, t.expires_at) >= ?3
                  AND NOT EXISTS (
                      SELECT 1
                      FROM session_grants g
                      WHERE g.session_id = t.grant_session_id
                  )
                GROUP BY t.grant_session_id
            )
            SELECT session_id, target_device_id, assist_id, expires_at
            FROM candidates
            WHERE (?4 IS NULL OR expires_at > ?4 OR (expires_at = ?4 AND session_id > ?5))
            ORDER BY expires_at ASC, session_id ASC
            LIMIT ?6"
        } else {
            "SELECT g.session_id AS session_id,
                    g.target_device_id AS target_device_id,
                    NULL AS assist_id,
                    g.expires_at AS expires_at
             FROM session_grants g
             WHERE g.target_device_id = ?1
               AND (?2 IS NULL OR g.user_id = ?2)
               AND g.session_id != '00000000-0000-0000-0000-000000000000'
               AND g.expires_at >= ?3
               AND (
                     g.revoked = 1
                     OR (
                         g.parent_session_id IS NOT NULL
                         AND EXISTS (
                             SELECT 1
                             FROM session_grants p
                             WHERE p.session_id = g.parent_session_id
                               AND p.user_id = g.user_id
                               AND p.revoked = 1
                         )
                     )
                   )
               AND (?4 IS NULL OR g.expires_at > ?4 OR (g.expires_at = ?4 AND g.session_id > ?5))
             ORDER BY g.expires_at ASC, g.session_id ASC
             LIMIT ?6"
        };

        let mut stmt = conn
            .prepare(sql)
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let raw_rows: Vec<(String, String, Option<String>, String)> = stmt
            .query_map(
                params![
                    target_device_id,
                    owner_user_id,
                    cutoff_str,
                    cursor_expires_str,
                    cursor_sid_str,
                    fetch_limit,
                ],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, String>(3)?,
                    ))
                },
            )
            .map_err(|err| ApiError::Database(err.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let has_more = raw_rows.len() > page_size;
        let mut items = Vec::with_capacity(raw_rows.len().min(page_size));
        let mut last_cursor: Option<RevocationReplayCursor> = None;

        for (session_id_raw, device_id, assist_id_opt, expires_raw) in
            raw_rows.into_iter().take(page_size)
        {
            let Ok(session_id) = Uuid::parse_str(&session_id_raw) else {
                continue;
            };
            if session_id.is_nil() {
                continue;
            }
            let Ok(expires_at) = DateTime::parse_from_rfc3339(&expires_raw)
                .map(|dt| dt.with_timezone(&Utc))
            else {
                continue;
            };
            let row_cursor = RevocationReplayCursor {
                expires_at,
                session_id,
            };
            if after_cursor.is_some_and(|prev| &row_cursor <= prev) {
                continue;
            }
            let assist_id = assist_id_opt
                .as_deref()
                .and_then(|raw| Uuid::parse_str(raw).ok())
                .filter(|id| !id.is_nil());
            items.push(RevokedHostedAssistSession {
                session_id,
                target_device_id: device_id,
                assist_id,
            });
            last_cursor = Some(row_cursor);
        }

        let next_cursor = if has_more { last_cursor } else { None };
        Ok((items, next_cursor))
    }

    pub fn get_session_grant(
        &self,
        session_id: Uuid,
    ) -> Result<Option<SessionGrantRecord>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        conn.query_row(
            "SELECT user_id, redeemer_user_id, parent_session_id, target_device_id, token_hash,
                    controller_spki_sha256, allowed_permissions_json, client_unique_id,
                    consumed, revoked, pin_pair_claimed, expires_at
             FROM session_grants
             WHERE session_id = ?1",
            params![session_id.to_string()],
            |row| map_session_grant_row(session_id, row),
        )
        .optional()
        .map_err(|err| ApiError::Database(err.to_string()))
    }

    /// Atomically verifies caller authorization (host owner `user_id` OR explicitly recorded
    /// cross-account assist `redeemer_user_id`), token hash, revocation, expiry, parent grant
    /// liveness (if secondary child grant), bound SPKI (if any), and live target device
    /// `allow_remote`, then marks the grant consumed in a single `IMMEDIATE` transaction.
    pub fn consume_session_grant(
        &self,
        session_id: Uuid,
        caller_user_id: &str,
        token_hash: &str,
        provided_spki_sha256: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Result<ConsumedSessionGrant, ConsumeGrantError>, ApiError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| ApiError::Database(format!("begin consume grant tx failed: {err}")))?;

        let record: Option<SessionGrantRecord> = tx
            .query_row(
                "SELECT user_id, redeemer_user_id, parent_session_id, target_device_id, token_hash,
                        controller_spki_sha256, allowed_permissions_json, client_unique_id,
                        consumed, revoked, pin_pair_claimed, expires_at
                 FROM session_grants
                 WHERE session_id = ?1",
                params![session_id.to_string()],
                |row| map_session_grant_row(session_id, row),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let Some(record) = record else {
            return Ok(Err(ConsumeGrantError::InvalidOrExpired));
        };

        let caller_authorized = record.user_id == caller_user_id
            || record
                .redeemer_user_id
                .as_deref()
                .filter(|s| !s.is_empty())
                == Some(caller_user_id);
        if !caller_authorized
            || !ct_eq_bytes(record.token_hash.as_bytes(), token_hash.as_bytes())
        {
            return Ok(Err(ConsumeGrantError::InvalidOrExpired));
        }

        if record.revoked {
            return Ok(Err(ConsumeGrantError::Revoked));
        }

        if record.consumed || record.expires_at <= now {
            return Ok(Err(ConsumeGrantError::InvalidOrExpired));
        }

        // N09 defense-in-depth: if this is a secondary child grant, re-verify its parent grant
        // inside the EXACT SAME `BEGIN IMMEDIATE` transaction and fail closed on revocation,
        // missing parent, or parent expiry.
        let mut effective_expires_at = record.expires_at;
        if let Some(parent_id) = record.parent_session_id {
            if parent_id.is_nil() {
                return Ok(Err(ConsumeGrantError::InvalidOrExpired));
            }
            let parent: Option<SessionGrantRecord> = tx
                .query_row(
                    "SELECT user_id, redeemer_user_id, parent_session_id, target_device_id, token_hash,
                            controller_spki_sha256, allowed_permissions_json, client_unique_id,
                            consumed, revoked, pin_pair_claimed, expires_at
                     FROM session_grants
                     WHERE session_id = ?1",
                    params![parent_id.to_string()],
                    |row| map_session_grant_row(parent_id, row),
                )
                .optional()
                .map_err(|err| ApiError::Database(err.to_string()))?;

            let Some(parent) = parent else {
                return Ok(Err(ConsumeGrantError::InvalidOrExpired));
            };
            if parent.revoked {
                return Ok(Err(ConsumeGrantError::Revoked));
            }
            if parent.expires_at <= now {
                return Ok(Err(ConsumeGrantError::InvalidOrExpired));
            }
            if parent.user_id != record.user_id
                || parent.target_device_id != record.target_device_id
            {
                return Ok(Err(ConsumeGrantError::InvalidOrExpired));
            }
            if let Some(assist_err) = check_assist_ticket_active_tx(
                &tx,
                parent_id,
                &parent.user_id,
                &parent.target_device_id,
            )? {
                return Ok(Err(match assist_err {
                    InsertSecondaryGrantError::ParentRevoked => ConsumeGrantError::Revoked,
                    _ => ConsumeGrantError::InvalidOrExpired,
                }));
            }
            effective_expires_at = effective_expires_at.min(parent.expires_at);
            if effective_expires_at <= now {
                return Ok(Err(ConsumeGrantError::InvalidOrExpired));
            }
        }

        if let Some(ref bound_spki) = record.controller_spki_sha256 {
            let Some(actual_spki) = provided_spki_sha256 else {
                return Ok(Err(ConsumeGrantError::SpkiMissing));
            };
            if !ct_eq_bytes(bound_spki.as_bytes(), actual_spki.as_bytes()) {
                return Ok(Err(ConsumeGrantError::SpkiMismatch));
            }
        }

        // Always validate the target host device under the host owner's account (`record.user_id`),
        // even when a cross-account assist redeemer (`record.redeemer_user_id`) consumes the grant.
        let target_allow_remote: Option<i64> = tx
            .query_row(
                "SELECT allow_remote FROM devices WHERE user_id = ?1 AND device_id = ?2",
                params![record.user_id, record.target_device_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;
        if target_allow_remote != Some(1) {
            return Ok(Err(ConsumeGrantError::TargetRemoteDisabled));
        }

        let rows = tx
            .execute(
                "UPDATE session_grants
                 SET consumed = 1
                 WHERE session_id = ?1
                   AND user_id = ?2
                   AND (user_id = ?3 OR (redeemer_user_id IS NOT NULL AND redeemer_user_id = ?3))
                   AND consumed = 0
                   AND revoked = 0",
                params![session_id.to_string(), record.user_id, caller_user_id],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        if rows != 1 {
            return Ok(Err(ConsumeGrantError::InvalidOrExpired));
        }

        tx.commit()
            .map_err(|err| ApiError::Database(format!("commit consume grant tx failed: {err}")))?;

        Ok(Ok(ConsumedSessionGrant {
            target_device_id: record.target_device_id,
            controller_spki_sha256: record.controller_spki_sha256,
            allowed_permissions: record.allowed_permissions,
            expires_at: effective_expires_at,
        }))
    }

    /// Atomically verifies that `session_id` belongs to `(user_id, target_device_id)`,
    /// has already been consumed (`consumed = 1`), is neither revoked nor expired, has not
    /// already claimed its one-time silent-pair PIN slot (`pin_pair_claimed = 0`), matches
    /// any bound `client_unique_id`, and targets an existing device with `allow_remote = 1`,
    /// then marks `pin_pair_claimed = 1` in a single `IMMEDIATE` transaction.
    pub fn claim_silent_pair_pin(
        &self,
        session_id: Uuid,
        user_id: &str,
        target_device_id: &str,
        client_unique_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Result<SessionGrantRecord, ClaimSilentPairPinError>, ApiError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| {
                ApiError::Database(format!("begin claim silent pair tx failed: {err}"))
            })?;

        let record: Option<SessionGrantRecord> = tx
            .query_row(
                "SELECT user_id, redeemer_user_id, parent_session_id, target_device_id, token_hash,
                        controller_spki_sha256, allowed_permissions_json, client_unique_id,
                        consumed, revoked, pin_pair_claimed, expires_at
                 FROM session_grants
                 WHERE session_id = ?1",
                params![session_id.to_string()],
                |row| map_session_grant_row(session_id, row),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let Some(mut record) = record else {
            return Ok(Err(ClaimSilentPairPinError::NotFound));
        };

        if record.user_id != user_id {
            return Ok(Err(ClaimSilentPairPinError::UserMismatch));
        }
        if record.target_device_id != target_device_id {
            return Ok(Err(ClaimSilentPairPinError::TargetMismatch));
        }
        if record.revoked {
            return Ok(Err(ClaimSilentPairPinError::Revoked));
        }
        if record.expires_at <= now {
            return Ok(Err(ClaimSilentPairPinError::Expired));
        }
        if !record.consumed {
            return Ok(Err(ClaimSilentPairPinError::NotConsumed));
        }
        if record.pin_pair_claimed {
            return Ok(Err(ClaimSilentPairPinError::AlreadyClaimed));
        }
        if record
            .controller_spki_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .is_none()
        {
            return Ok(Err(ClaimSilentPairPinError::SpkiUnbound));
        }
        if let Some(ref bound_uid) = record.client_unique_id {
            if bound_uid != client_unique_id.trim() {
                return Ok(Err(ClaimSilentPairPinError::ClientUniqueIdMismatch));
            }
        }

        let target_allow_remote: Option<i64> = tx
            .query_row(
                "SELECT allow_remote FROM devices WHERE user_id = ?1 AND device_id = ?2",
                params![user_id, target_device_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;
        if target_allow_remote != Some(1) {
            return Ok(Err(ClaimSilentPairPinError::TargetRemoteDisabled));
        }

        let rows = tx
            .execute(
                "UPDATE session_grants
                 SET pin_pair_claimed = 1
                 WHERE session_id = ?1
                   AND user_id = ?2
                   AND target_device_id = ?3
                   AND consumed = 1
                   AND revoked = 0
                   AND pin_pair_claimed = 0",
                params![session_id.to_string(), user_id, target_device_id],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        if rows != 1 {
            return Ok(Err(ClaimSilentPairPinError::AlreadyClaimed));
        }

        tx.commit().map_err(|err| {
            ApiError::Database(format!("commit claim silent pair tx failed: {err}"))
        })?;

        record.pin_pair_claimed = true;
        Ok(Ok(record))
    }

    /// Marks a session grant as revoked when called by either the host owner (`user_id`) or
    /// the explicitly recorded cross-account assist redeemer (`redeemer_user_id`). Returns
    /// `Ok(None)` if not found or called by an unrelated third-party account.
    pub fn revoke_session_grant(
        &self,
        session_id: Uuid,
        caller_user_id: &str,
    ) -> Result<Option<String>, ApiError> {
        Ok(self
            .revoke_session_grant_with_owner(session_id, caller_user_id)?
            .map(|(_, target_device_id)| target_device_id))
    }

    /// Same as [`Self::revoke_session_grant`], also returning the host owner's `user_id`
    /// alongside `target_device_id` so signaling notifications reach the host device even when
    /// a cross-account redeemer initiates self-revocation.
    pub fn revoke_session_grant_with_owner(
        &self,
        session_id: Uuid,
        caller_user_id: &str,
    ) -> Result<Option<(String, String)>, ApiError> {
        Ok(self
            .revoke_session_grant_with_children(session_id, caller_user_id)?
            .map(|(owner, target, _)| (owner, target)))
    }

    /// Atomically revokes `session_id` AND any secondary child grants whose `parent_session_id`
    /// matches `session_id`, returning `(owner_user_id, target_device_id, child_session_ids)`
    /// and broadcasting revocation for every revoked session ID.
    pub fn revoke_session_grant_with_children(
        &self,
        session_id: Uuid,
        caller_user_id: &str,
    ) -> Result<Option<(String, String, Vec<Uuid>)>, ApiError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|err| ApiError::Database(format!("begin revoke grant tx failed: {err}")))?;

        let existing: Option<(String, String)> = tx
            .query_row(
                "SELECT user_id, target_device_id FROM session_grants
                 WHERE session_id = ?1
                   AND (user_id = ?2 OR (redeemer_user_id IS NOT NULL AND redeemer_user_id = ?2))",
                params![session_id.to_string(), caller_user_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let Some((owner_user_id, target)) = existing else {
            return Ok(None);
        };

        let mut child_sids = Vec::new();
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
                        child_sids.push(cid);
                    }
                }
            }
        }

        tx.execute(
            "UPDATE session_grants SET revoked = 1
             WHERE (session_id = ?1 OR parent_session_id = ?1)
               AND user_id = ?2",
            params![session_id.to_string(), owner_user_id],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;

        tx.commit()
            .map_err(|err| ApiError::Database(format!("commit revoke grant tx failed: {err}")))?;

        drop(conn);
        self.notify_session_revoked(session_id);
        for cid in &child_sids {
            self.notify_session_revoked(*cid);
        }

        Ok(Some((owner_user_id, target, child_sids)))
    }
}

fn check_assist_ticket_active_tx(
    tx: &rusqlite::Transaction<'_>,
    parent_session_id: Uuid,
    expected_owner_user_id: &str,
    expected_target_device_id: &str,
) -> Result<Option<InsertSecondaryGrantError>, ApiError> {
    let has_assist_table: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'assist_tickets'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| ApiError::Database(err.to_string()))?;
    if has_assist_table.is_none() {
        return Ok(None);
    }

    let mut stmt = tx
        .prepare(
            "SELECT state, revoked, owner_user_id, device_id
             FROM assist_tickets
             WHERE grant_session_id = ?1",
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;
    let rows = stmt
        .query_map(params![parent_session_id.to_string()], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })
        .map_err(|err| ApiError::Database(err.to_string()))?;

    for row in rows {
        let (state, revoked, owner_user_id, device_id) =
            row.map_err(|err| ApiError::Database(err.to_string()))?;
        if owner_user_id != expected_owner_user_id || device_id != expected_target_device_id {
            return Ok(Some(InsertSecondaryGrantError::ParentNotFoundOrInvalid));
        }
        if revoked != 0 || state == "revoked" {
            return Ok(Some(InsertSecondaryGrantError::ParentRevoked));
        }
        if state == "expired" {
            return Ok(Some(InsertSecondaryGrantError::ParentExpired));
        }
        if state != "active" {
            return Ok(Some(InsertSecondaryGrantError::ParentRevoked));
        }
    }

    Ok(None)
}

fn map_session_grant_row(
    session_id: Uuid,
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<SessionGrantRecord> {
    let parent_raw: Option<String> = row.get(2)?;
    let parent_session_id = parent_raw
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|raw| Uuid::parse_str(raw).unwrap_or_else(|_| Uuid::nil()));
    let permissions_raw: Option<String> = row.get(6)?;
    let allowed_permissions = permissions_raw
        .as_deref()
        .and_then(|raw| serde_json::from_str::<SessionPermission>(raw).ok())
        .unwrap_or_else(SessionPermission::view_only);
    let expires_raw: String = row.get(11)?;
    let expires_at = DateTime::parse_from_rfc3339(&expires_raw)
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or_else(|_| DateTime::<Utc>::from_timestamp(0, 0).unwrap_or_else(Utc::now));

    Ok(SessionGrantRecord {
        session_id,
        user_id: row.get(0)?,
        redeemer_user_id: row.get(1)?,
        parent_session_id,
        target_device_id: row.get(3)?,
        token_hash: row.get(4)?,
        controller_spki_sha256: row.get(5)?,
        allowed_permissions,
        client_unique_id: row.get(7)?,
        consumed: row.get::<_, i64>(8)? != 0,
        revoked: row.get::<_, i64>(9)? != 0,
        pin_pair_claimed: row.get::<_, i64>(10)? != 0,
        expires_at,
    })
}

pub fn normalize_account(raw: &str) -> String {
    raw.trim().to_lowercase()
}

fn serialize_os(os: DeviceOs) -> &'static str {
    match os {
        DeviceOs::Windows => "windows",
        DeviceOs::Macos => "macos",
        DeviceOs::Ios => "ios",
        DeviceOs::Android => "android",
    }
}

fn deserialize_os(raw: &str) -> DeviceOs {
    match raw {
        "windows" => DeviceOs::Windows,
        "macos" => DeviceOs::Macos,
        "ios" => DeviceOs::Ios,
        "android" => DeviceOs::Android,
        _ => DeviceOs::Windows,
    }
}

fn map_device_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceInfo> {
    let os = deserialize_os(&row.get::<_, String>(2)?);
    let capabilities_json: String = row.get(6)?;
    let candidates_json: String = row.get(7)?;
    let allow_remote = row.get::<_, i64>(9)? != 0;
    let probe_port = row.get::<_, Option<i64>>(10)?.map(|p| p as u16);
    let last_seen_raw: String = row.get(11)?;
    let last_seen = DateTime::parse_from_rfc3339(&last_seen_raw)
        .ok()
        .map(|dt| dt.with_timezone(&Utc));

    let capabilities: DeviceCapabilities = serde_json::from_str(&capabilities_json).unwrap_or(
        DeviceCapabilities {
            os,
            max_resolution: "1920x1080".to_string(),
            max_fps: 60,
            codecs: vec![],
            chroma_444: false,
            virtual_display: false,
        },
    );
    let candidates: Vec<ConnectionCandidate> =
        serde_json::from_str(&candidates_json).unwrap_or_default();
    let http_port = candidates
        .iter()
        .find_map(|c| extract_port_from_addr(&c.addr))
        .unwrap_or(linkpulse_proto::DEFAULT_LINKPULSE_HTTP_PORT);
    let https_port = http_port.saturating_sub(5);

    Ok(DeviceInfo {
        device_id: row.get(0)?,
        name: row.get(1)?,
        os,
        os_version: row.get(3)?,
        status: DeviceStatus::Offline,
        latency_ms: None,
        connection_label: "离线".to_string(),
        display_label: row.get(4)?,
        codec_label: row.get(5)?,
        capabilities,
        candidates,
        mac_address: row.get(8)?,
        allow_remote,
        last_seen,
        probe_port,
        is_self: false,
        apollo_http_port: Some(http_port),
        apollo_https_port: Some(https_port),
        lan_ctrl_port: None,
        host_capabilities: None,
        is_trusted: true,
        trust_origin: Some("same_account".to_string()),
        spki_sha256: None,
    })
}

fn normalize_real_mac(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let upper = trimmed.replace('-', ":").to_ascii_uppercase();
    if upper == "00:00:00:00:00:00"
        || upper == "02:00:00:00:00:00"
        || upper == "FF:FF:FF:FF:FF:FF"
    {
        return None;
    }
    Some(upper)
}

fn extract_port_from_addr(addr: &str) -> Option<u16> {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (_, after) = rest.split_once("]:")?;
        return after.parse::<u16>().ok();
    }
    let (_, port_str) = trimmed.rsplit_once(':')?;
    port_str.parse::<u16>().ok()
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use linkpulse_proto::{CandidateType, VideoCodec};

    use super::*;

    fn test_payload(
        device_id: &str,
        os: DeviceOs,
        mac: Option<&str>,
    ) -> DeviceRegisterPayload {
        DeviceRegisterPayload {
            device_id: device_id.to_string(),
            name: format!("Host-{device_id}"),
            os,
            os_version: "Windows 11".to_string(),
            display_label: "4K 120Hz".to_string(),
            codec_label: "HEVC 硬件".to_string(),
            capabilities: DeviceCapabilities {
                os,
                max_resolution: "3840x2160".to_string(),
                max_fps: 120,
                codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
                chroma_444: true,
                virtual_display: true,
            },
            candidates: vec![ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "192.168.1.50:48189".to_string(),
                priority: 100,
            }],
            mac_address: mac.map(ToOwned::to_owned),
            allow_remote: true,
            probe_port: Some(47990),
            apollo_http_port: Some(48189),
            apollo_https_port: Some(48184),
        }
    }

    #[test]
    fn upsert_device_deduplicates_offline_same_mac_without_no_such_column_error() {
        let db = Database::open_in_memory().expect("open in-memory sqlite");
        let user = db
            .create_user("alice@example.com", "Alice", "hash")
            .expect("create user");
        let now = Utc::now();

        // Insert stale offline install with hyphenated lowercase MAC.
        db.upsert_device(
            &user.user_id,
            &test_payload("dev-stale-win", DeviceOs::Windows, Some("aa-bb-cc-dd-ee-01")),
            &HashSet::new(),
            now - Duration::minutes(10),
        )
        .expect("insert stale device");

        // Insert another sibling instance with same MAC that IS currently online.
        db.upsert_device(
            &user.user_id,
            &test_payload(
                "dev-online-sibling",
                DeviceOs::Windows,
                Some("AA:BB:CC:DD:EE:01"),
            ),
            &HashSet::from(["dev-stale-win".to_string()]),
            now - Duration::minutes(5),
        )
        .expect("insert online sibling");

        // Insert a different-OS device sharing the same MAC (e.g. dual boot) - must NOT be deleted.
        db.upsert_device(
            &user.user_id,
            &test_payload("dev-mac-dualboot", DeviceOs::Macos, Some("AA:BB:CC:DD:EE:01")),
            &HashSet::new(),
            now - Duration::minutes(4),
        )
        .expect("insert dual-boot mac");

        // Register a fresh Windows device ID on the same MAC while only `dev-online-sibling` is online.
        let online_ids = HashSet::from(["dev-online-sibling".to_string()]);
        let saved = db
            .upsert_device(
                &user.user_id,
                &test_payload("dev-fresh-win", DeviceOs::Windows, Some("AA:BB:CC:DD:EE:01")),
                &online_ids,
                now,
            )
            .expect("upsert with real MAC dedup must succeed without SQL errors");
        assert_eq!(saved.device_id, "dev-fresh-win");

        let remaining_ids: HashSet<String> = db
            .list_devices_for_user(&user.user_id)
            .expect("list devices")
            .into_iter()
            .map(|d| d.device_id)
            .collect();

        assert!(
            !remaining_ids.contains("dev-stale-win"),
            "offline duplicate with same (user_id, os, mac) must be removed"
        );
        assert!(
            remaining_ids.contains("dev-online-sibling"),
            "currently online sibling device must be preserved"
        );
        assert!(
            remaining_ids.contains("dev-mac-dualboot"),
            "different OS device must be preserved"
        );
        assert!(remaining_ids.contains("dev-fresh-win"));
    }

    #[test]
    fn cleanup_expired_auth_records_purges_expired_qr_sessions_and_grants() {
        let db = Database::open_in_memory().expect("open in-memory sqlite");
        let user = db
            .create_user("bob@example.com", "Bob", "hash")
            .expect("create user");
        let now = Utc::now();

        db.create_qr_session(
            "qr-expired",
            "hash-1",
            Some("127.0.0.1"),
            now - Duration::minutes(10),
            now - Duration::minutes(5),
        )
        .expect("insert expired qr");
        db.create_qr_session(
            "qr-active",
            "hash-2",
            Some("127.0.0.1"),
            now,
            now + Duration::minutes(5),
        )
        .expect("insert active qr");

        let expired_grant = Uuid::new_v4();
        let active_grant = Uuid::new_v4();
        db.upsert_device(
            &user.user_id,
            &test_payload("dev-1", DeviceOs::Windows, None),
            &HashSet::new(),
            now,
        )
        .expect("register dev-1 for grant consumption");
        db.insert_session_grant(
            expired_grant,
            &user.user_id,
            "dev-1",
            "tok-exp",
            None,
            &SessionPermission::view_only(),
            None,
            now - Duration::minutes(10),
            now - Duration::minutes(1),
        )
        .expect("insert expired grant");
        db.insert_session_grant(
            active_grant,
            &user.user_id,
            "dev-1",
            "tok-ok",
            None,
            &SessionPermission::control_only(),
            None,
            now,
            now + Duration::minutes(5),
        )
        .expect("insert active grant");

        let (del_qr, del_grants) = db
            .cleanup_expired_auth_records(now, now)
            .expect("cleanup expired records");
        assert_eq!(del_qr, 1);
        assert_eq!(del_grants, 1);

        assert!(db.get_qr_session("qr-expired").unwrap().is_none());
        assert!(db.get_qr_session("qr-active").unwrap().is_some());
        let consumed = db
            .consume_session_grant(active_grant, &user.user_id, "tok-ok", None, now)
            .unwrap()
            .expect("active grant must consume");
        assert_eq!(consumed.target_device_id, "dev-1");
        assert_eq!(consumed.allowed_permissions, SessionPermission::control_only());
    }

    #[test]
    fn migrates_legacy_session_grants_table_and_enforces_fail_closed_defaults() {
        let db_path = std::env::temp_dir().join(format!(
            "lp-legacy-grants-migration-{}.db",
            Uuid::new_v4()
        ));
        let legacy_session_id = Uuid::new_v4();
        let now = Utc::now();
        let expires_at = now + Duration::minutes(5);

        // Create a pre-v3 SQLite database lacking the new session_grants columns.
        {
            let conn = Connection::open(&db_path).expect("open raw legacy sqlite");
            conn.execute_batch(
                "
                CREATE TABLE users (
                    id TEXT PRIMARY KEY,
                    account TEXT NOT NULL UNIQUE,
                    display_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE session_grants (
                    session_id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    target_device_id TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    consumed INTEGER NOT NULL DEFAULT 0,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                ",
            )
            .expect("create legacy tables");
            conn.execute(
                "INSERT INTO users (id, account, display_name, password_hash, created_at)
                 VALUES ('u-legacy', 'legacy@example.com', 'Legacy', 'hash', ?1)",
                params![now.to_rfc3339()],
            )
            .expect("insert legacy user");
            conn.execute(
                "INSERT INTO session_grants (session_id, user_id, target_device_id, token_hash, consumed, expires_at, created_at)
                 VALUES (?1, 'u-legacy', 'dev-legacy', 'tok-legacy', 0, ?2, ?3)",
                params![
                    legacy_session_id.to_string(),
                    expires_at.to_rfc3339(),
                    now.to_rfc3339()
                ],
            )
            .expect("insert legacy grant");
        }

        // Opening via Database::open must idempotently migrate and keep legacy grant fail-closed.
        let db = Database::open(&db_path).expect("open migrated database");
        db.upsert_device(
            "u-legacy",
            &test_payload("dev-legacy", DeviceOs::Windows, None),
            &HashSet::new(),
            now,
        )
        .expect("register dev-legacy on migrated db");
        let legacy_consumed = db
            .consume_session_grant(legacy_session_id, "u-legacy", "tok-legacy", None, now)
            .expect("db ok")
            .expect("legacy grant consumes");
        assert_eq!(legacy_consumed.target_device_id, "dev-legacy");
        assert_eq!(legacy_consumed.controller_spki_sha256, None);
        assert_eq!(
            legacy_consumed.allowed_permissions,
            SessionPermission::view_only()
        );

        // New SPKI-bound grants work on the migrated schema.
        let new_session_id = Uuid::new_v4();
        let spki = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        db.insert_session_grant(
            new_session_id,
            "u-legacy",
            "dev-legacy",
            "tok-v3",
            Some(spki),
            &SessionPermission::control_only(),
            Some("uid-1"),
            now,
            expires_at,
        )
        .expect("insert v3 grant on migrated db");

        assert_eq!(
            db.consume_session_grant(new_session_id, "u-legacy", "tok-v3", None, now)
                .unwrap(),
            Err(ConsumeGrantError::SpkiMissing)
        );
        assert_eq!(
            db.consume_session_grant(
                new_session_id,
                "u-legacy",
                "tok-v3",
                Some("spki-wrong"),
                now
            )
            .unwrap(),
            Err(ConsumeGrantError::SpkiMismatch)
        );

        let v3_consumed = db
            .consume_session_grant(new_session_id, "u-legacy", "tok-v3", Some(spki), now)
            .unwrap()
            .expect("v3 grant consumes with matching SPKI");
        assert_eq!(v3_consumed.controller_spki_sha256.as_deref(), Some(spki));
        assert_eq!(
            v3_consumed.allowed_permissions,
            SessionPermission::control_only()
        );

        // Migrated DB must also support atomic one-shot pin_pair_claimed on consumed grants.
        let claimed = db
            .claim_silent_pair_pin(new_session_id, "u-legacy", "dev-legacy", "uid-1", now)
            .unwrap()
            .expect("first pin_pair_claimed on migrated db must succeed");
        assert!(claimed.pin_pair_claimed);
        assert_eq!(
            db.claim_silent_pair_pin(new_session_id, "u-legacy", "dev-legacy", "uid-1", now)
                .unwrap(),
            Err(ClaimSilentPairPinError::AlreadyClaimed)
        );

        drop(db);
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }

    #[test]
    fn consume_session_grant_requires_existing_device_with_allow_remote_enabled() {
        let db = Database::open_in_memory().expect("open in-memory sqlite");
        let user = db
            .create_user("allow-remote@example.com", "AllowRemote", "hash")
            .expect("create user");
        let now = Utc::now();
        let expires_at = now + Duration::minutes(5);

        // 1. Target device does not exist in `devices` table -> MUST reject (None != Some(1)).
        let missing_sid = Uuid::new_v4();
        db.insert_session_grant(
            missing_sid,
            &user.user_id,
            "dev-nonexistent",
            "tok-missing",
            None,
            &SessionPermission::control_only(),
            None,
            now,
            expires_at,
        )
        .expect("insert grant for nonexistent device");
        assert_eq!(
            db.consume_session_grant(missing_sid, &user.user_id, "tok-missing", None, now)
                .unwrap(),
            Err(ConsumeGrantError::TargetRemoteDisabled),
            "grant targeting nonexistent device must be rejected"
        );

        // 2. Target device exists with allow_remote = 0 -> MUST reject.
        let mut disabled_payload = test_payload("dev-disabled", DeviceOs::Windows, None);
        disabled_payload.allow_remote = false;
        db.upsert_device(&user.user_id, &disabled_payload, &HashSet::new(), now)
            .expect("upsert disabled device");
        let disabled_sid = Uuid::new_v4();
        db.insert_session_grant(
            disabled_sid,
            &user.user_id,
            "dev-disabled",
            "tok-disabled",
            None,
            &SessionPermission::control_only(),
            None,
            now,
            expires_at,
        )
        .expect("insert grant for disabled device");
        assert_eq!(
            db.consume_session_grant(disabled_sid, &user.user_id, "tok-disabled", None, now)
                .unwrap(),
            Err(ConsumeGrantError::TargetRemoteDisabled),
            "grant targeting allow_remote=0 device must be rejected"
        );

        // 3. Target device existed at issuance (allow_remote=1) and was deleted before consume -> MUST reject.
        db.upsert_device(
            &user.user_id,
            &test_payload("dev-deleted-old", DeviceOs::Windows, Some("AA:BB:CC:DD:EE:77")),
            &HashSet::new(),
            now,
        )
        .expect("upsert initial device");
        let deleted_sid = Uuid::new_v4();
        db.insert_session_grant(
            deleted_sid,
            &user.user_id,
            "dev-deleted-old",
            "tok-deleted",
            None,
            &SessionPermission::control_only(),
            None,
            now,
            expires_at,
        )
        .expect("insert grant for soon-deleted device");
        // Trigger real deletion of offline dev-deleted-old via MAC reinstall deduplication.
        db.upsert_device(
            &user.user_id,
            &test_payload("dev-deleted-new", DeviceOs::Windows, Some("AA:BB:CC:DD:EE:77")),
            &HashSet::new(),
            now + Duration::seconds(1),
        )
        .expect("replace offline duplicate device");
        assert!(db
            .get_device_for_user(&user.user_id, "dev-deleted-old")
            .unwrap()
            .is_none());
        assert_eq!(
            db.consume_session_grant(deleted_sid, &user.user_id, "tok-deleted", None, now)
                .unwrap(),
            Err(ConsumeGrantError::TargetRemoteDisabled),
            "grant targeting deleted device must be rejected"
        );

        // 4. Target device exists with allow_remote = 1 -> MUST succeed.
        let ok_sid = Uuid::new_v4();
        db.insert_session_grant(
            ok_sid,
            &user.user_id,
            "dev-deleted-new",
            "tok-ok",
            None,
            &SessionPermission::control_only(),
            None,
            now,
            expires_at,
        )
        .expect("insert grant for enabled device");
        let consumed = db
            .consume_session_grant(ok_sid, &user.user_id, "tok-ok", None, now)
            .unwrap()
            .expect("grant targeting existing allow_remote=1 device must succeed");
        assert_eq!(consumed.target_device_id, "dev-deleted-new");
    }

    #[test]
    fn claim_silent_pair_pin_enforces_consumed_and_one_shot_invariant() {
        let db = Database::open_in_memory().expect("open in-memory sqlite");
        let user = db
            .create_user("pin-claim@example.com", "PinClaim", "hash")
            .expect("create user");
        let now = Utc::now();
        let expires_at = now + Duration::minutes(5);

        db.upsert_device(
            &user.user_id,
            &test_payload("dev-pin-target", DeviceOs::Windows, None),
            &HashSet::new(),
            now,
        )
        .expect("upsert target device");

        let sid = Uuid::new_v4();
        db.insert_session_grant(
            sid,
            &user.user_id,
            "dev-pin-target",
            "tok-pin",
            Some("spki-1111"),
            &SessionPermission::control_only(),
            Some("uid-ctrl"),
            now,
            expires_at,
        )
        .expect("insert grant");

        // Unconsumed grant -> NotConsumed.
        assert_eq!(
            db.claim_silent_pair_pin(sid, &user.user_id, "dev-pin-target", "uid-ctrl", now)
                .unwrap(),
            Err(ClaimSilentPairPinError::NotConsumed)
        );

        // Consume grant first.
        db.consume_session_grant(sid, &user.user_id, "tok-pin", Some("spki-1111"), now)
            .unwrap()
            .expect("consume grant");

        // Wrong client_unique_id must fail without burning pin_pair_claimed.
        assert_eq!(
            db.claim_silent_pair_pin(sid, &user.user_id, "dev-pin-target", "uid-wrong", now)
                .unwrap(),
            Err(ClaimSilentPairPinError::ClientUniqueIdMismatch)
        );

        // First legitimate claim succeeds.
        let claimed = db
            .claim_silent_pair_pin(sid, &user.user_id, "dev-pin-target", "uid-ctrl", now)
            .unwrap()
            .expect("first claim after consume must succeed");
        assert!(claimed.consumed);
        assert!(claimed.pin_pair_claimed);

        // Second claim MUST fail with AlreadyClaimed.
        assert_eq!(
            db.claim_silent_pair_pin(sid, &user.user_id, "dev-pin-target", "uid-ctrl", now)
                .unwrap(),
            Err(ClaimSilentPairPinError::AlreadyClaimed)
        );

        // Consumed grant lacking a bound controller SPKI MUST be rejected for silent pairing.
        let unbound_sid = Uuid::new_v4();
        db.insert_session_grant(
            unbound_sid,
            &user.user_id,
            "dev-pin-target",
            "tok-unbound",
            None,
            &SessionPermission::control_only(),
            Some("uid-ctrl"),
            now,
            expires_at,
        )
        .expect("insert unbound grant");
        db.consume_session_grant(unbound_sid, &user.user_id, "tok-unbound", None, now)
            .unwrap()
            .expect("consume unbound grant");
        assert_eq!(
            db.claim_silent_pair_pin(
                unbound_sid,
                &user.user_id,
                "dev-pin-target",
                "uid-ctrl",
                now
            )
            .unwrap(),
            Err(ClaimSilentPairPinError::SpkiUnbound)
        );
    }

    #[test]
    fn cross_account_redeemer_user_id_migrates_and_enforces_exact_expires_at() {
        let db = Database::open_in_memory().expect("open in-memory sqlite");
        let host_owner = db
            .create_user("owner-c12@example.com", "Owner", "hash")
            .expect("create owner");
        let redeemer = db
            .create_user("redeemer-c12@example.com", "Redeemer", "hash")
            .expect("create redeemer");
        let third_party = db
            .create_user("third-c12@example.com", "Third", "hash")
            .expect("create third party");
        let now = Utc::now();
        let expires_at = now + Duration::seconds(42);

        db.upsert_device(
            &host_owner.user_id,
            &test_payload("dev-host-c12", DeviceOs::Windows, None),
            &HashSet::new(),
            now,
        )
        .expect("upsert host device");

        let sid = Uuid::new_v4();
        db.insert_session_grant_with_redeemer(
            sid,
            &host_owner.user_id,
            Some(&redeemer.user_id),
            "dev-host-c12",
            "tok-c12",
            Some("spki-c12"),
            &SessionPermission::view_only(),
            Some("dev-redeemer"),
            now,
            expires_at,
        )
        .expect("insert grant with redeemer");

        let stored = db.get_session_grant(sid).unwrap().expect("grant exists");
        assert_eq!(stored.user_id, host_owner.user_id);
        assert_eq!(stored.redeemer_user_id.as_deref(), Some(redeemer.user_id.as_str()));

        // Third party MUST be rejected without consuming.
        assert_eq!(
            db.consume_session_grant(sid, &third_party.user_id, "tok-c12", Some("spki-c12"), now)
                .unwrap(),
            Err(ConsumeGrantError::InvalidOrExpired)
        );
        assert!(db
            .revoke_session_grant(sid, &third_party.user_id)
            .unwrap()
            .is_none());

        // Redeemer consumes cleanly once and receives exact `expires_at`.
        let consumed = db
            .consume_session_grant(sid, &redeemer.user_id, "tok-c12", Some("spki-c12"), now)
            .unwrap()
            .expect("redeemer must be authorized to consume");
        assert_eq!(consumed.target_device_id, "dev-host-c12");
        assert_eq!(consumed.expires_at, expires_at);

        // Replay by owner or redeemer is rejected.
        assert_eq!(
            db.consume_session_grant(sid, &host_owner.user_id, "tok-c12", Some("spki-c12"), now)
                .unwrap(),
            Err(ConsumeGrantError::InvalidOrExpired)
        );
    }

    #[test]
    fn n09_atomic_secondary_grant_and_parent_revalidation_on_consume() {
        use linkpulse_proto::ToolPermission;

        let db = Database::open_in_memory().expect("open in-memory sqlite");
        let alice = db
            .create_user("n09-alice@example.com", "Alice", "hash")
            .expect("create alice");
        let bob = db
            .create_user("n09-bob@example.com", "Bob", "hash")
            .expect("create bob");
        let now = Utc::now();
        let parent_exp = now + Duration::seconds(120);
        let spki = "spki-0909090909090909090909090909090909090909090909090909090909090909";

        db.upsert_device(
            &alice.user_id,
            &test_payload("dev-n09-host", DeviceOs::Windows, None),
            &HashSet::new(),
            now,
        )
        .expect("upsert host device");

        let parent_perms = SessionPermission {
            view: true,
            input: true,
            tools: ToolPermission {
                terminal: true,
                clipboard_read: true,
                ..ToolPermission::none()
            },
        };
        let parent_sid = Uuid::new_v4();
        db.insert_session_grant_with_redeemer(
            parent_sid,
            &alice.user_id,
            Some(&bob.user_id),
            "dev-n09-host",
            "tok-parent",
            Some(spki),
            &parent_perms,
            Some("dev-bob"),
            now,
            parent_exp,
        )
        .expect("insert parent grant");

        // Consume parent grant (media-first flow) — child issuance and consumption MUST still work
        // while parent is unrevoked and unexpired.
        db.consume_session_grant(parent_sid, &bob.user_id, "tok-parent", Some(spki), now)
            .unwrap()
            .expect("parent consumes for media");

        // Reject view escalation, ungranted tool, wrong SPKI, wrong caller.
        let req_tools_ungranted = SessionPermission::tools_only(ToolPermission {
            file_upload: true,
            ..ToolPermission::none()
        });
        assert_eq!(
            db.insert_secondary_tool_grant_atomic(
                Uuid::new_v4(),
                parent_sid,
                &bob.user_id,
                "dev-n09-host",
                "tok-bad-perm",
                spki,
                &req_tools_ungranted,
                None,
                now,
                now + Duration::seconds(300),
            )
            .unwrap(),
            Err(InsertSecondaryGrantError::PermissionsNotGranted)
        );
        assert_eq!(
            db.insert_secondary_tool_grant_atomic(
                Uuid::new_v4(),
                parent_sid,
                &bob.user_id,
                "dev-n09-host",
                "tok-bad-view",
                spki,
                &SessionPermission::view_only(),
                None,
                now,
                now + Duration::seconds(300),
            )
            .unwrap(),
            Err(InsertSecondaryGrantError::PermissionsNotGranted)
        );
        assert_eq!(
            db.insert_secondary_tool_grant_atomic(
                Uuid::new_v4(),
                parent_sid,
                &bob.user_id,
                "dev-n09-host",
                "tok-bad-spki",
                "spki-wrong",
                &SessionPermission::tools_only(ToolPermission {
                    terminal: true,
                    ..ToolPermission::none()
                }),
                None,
                now,
                now + Duration::seconds(300),
            )
            .unwrap(),
            Err(InsertSecondaryGrantError::ParentNotFoundOrInvalid)
        );

        // Valid atomic secondary grant intersects tools and caps expires_at to parent_exp.
        let child1_sid = Uuid::new_v4();
        let inserted = db
            .insert_secondary_tool_grant_atomic(
                child1_sid,
                parent_sid,
                &bob.user_id,
                "dev-n09-host",
                "tok-child-1",
                spki,
                &SessionPermission::tools_only(ToolPermission {
                    terminal: true,
                    file_upload: true,
                    ..ToolPermission::none()
                }),
                Some("dev-bob"),
                now,
                now + Duration::seconds(600),
            )
            .unwrap()
            .expect("atomic secondary tool grant succeeds");
        assert_eq!(inserted.parent_session_id, parent_sid);
        assert_eq!(inserted.expires_at, parent_exp);
        assert!(!inserted.allowed_permissions.view);
        assert!(!inserted.allowed_permissions.input);
        assert!(inserted.allowed_permissions.tools.terminal);
        assert!(!inserted.allowed_permissions.tools.file_upload);

        // Stored child row exposes parent_session_id and CANNOT be used as a parent itself.
        let stored_child = db.get_session_grant(child1_sid).unwrap().expect("child exists");
        assert_eq!(stored_child.parent_session_id, Some(parent_sid));
        assert_eq!(
            db.insert_secondary_tool_grant_atomic(
                Uuid::new_v4(),
                child1_sid,
                &bob.user_id,
                "dev-n09-host",
                "tok-grandchild",
                spki,
                &SessionPermission::tools_only(ToolPermission {
                    terminal: true,
                    ..ToolPermission::none()
                }),
                None,
                now,
                now + Duration::seconds(60),
            )
            .unwrap(),
            Err(InsertSecondaryGrantError::ParentNotFoundOrInvalid)
        );

        // Child1 consumes cleanly while parent is live.
        let consumed_child1 = db
            .consume_session_grant(child1_sid, &bob.user_id, "tok-child-1", Some(spki), now)
            .unwrap()
            .expect("child1 consumes while parent is live");
        assert_eq!(consumed_child1.expires_at, parent_exp);

        // Defense-in-depth: even if a child grant row itself has `revoked = 0` and longer
        // `expires_at`, `consume_session_grant` MUST fail closed if parent is revoked, expired,
        // or missing!
        let orphan_revoked_child = Uuid::new_v4();
        db.insert_session_grant_with_parent(
            orphan_revoked_child,
            &alice.user_id,
            Some(&bob.user_id),
            Some(parent_sid),
            "dev-n09-host",
            "tok-orphan-rev",
            Some(spki),
            &SessionPermission::tools_only(ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            }),
            None,
            now,
            now + Duration::seconds(600),
        )
        .expect("insert child directly");

        // Mark ONLY parent revoked in SQLite (simulating out-of-band parent revocation).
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
        assert_eq!(
            db.consume_session_grant(
                orphan_revoked_child,
                &bob.user_id,
                "tok-orphan-rev",
                Some(spki),
                now,
            )
            .unwrap(),
            Err(ConsumeGrantError::Revoked),
            "child grant MUST fail closed with Revoked when parent is revoked"
        );
        assert_eq!(
            db.insert_secondary_tool_grant_atomic(
                Uuid::new_v4(),
                parent_sid,
                &bob.user_id,
                "dev-n09-host",
                "tok-after-rev",
                spki,
                &SessionPermission::tools_only(ToolPermission {
                    terminal: true,
                    ..ToolPermission::none()
                }),
                None,
                now,
                now + Duration::seconds(60),
            )
            .unwrap(),
            Err(InsertSecondaryGrantError::ParentRevoked)
        );

        // Parent expired -> child consume MUST fail with InvalidOrExpired.
        let expired_parent_sid = Uuid::new_v4();
        db.insert_session_grant_with_redeemer(
            expired_parent_sid,
            &alice.user_id,
            Some(&bob.user_id),
            "dev-n09-host",
            "tok-exp-parent",
            Some(spki),
            &parent_perms,
            None,
            now - Duration::seconds(60),
            now - Duration::seconds(1),
        )
        .expect("insert expired parent");
        let child_of_expired = Uuid::new_v4();
        db.insert_session_grant_with_parent(
            child_of_expired,
            &alice.user_id,
            Some(&bob.user_id),
            Some(expired_parent_sid),
            "dev-n09-host",
            "tok-child-exp-parent",
            Some(spki),
            &SessionPermission::tools_only(ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            }),
            None,
            now,
            now + Duration::seconds(300),
        )
        .expect("insert child pointing at expired parent");
        assert_eq!(
            db.consume_session_grant(
                child_of_expired,
                &bob.user_id,
                "tok-child-exp-parent",
                Some(spki),
                now,
            )
            .unwrap(),
            Err(ConsumeGrantError::InvalidOrExpired),
            "child grant MUST fail closed when parent has expired"
        );

        // Missing parent -> child consume MUST fail with InvalidOrExpired.
        let child_of_missing = Uuid::new_v4();
        db.insert_session_grant_with_parent(
            child_of_missing,
            &alice.user_id,
            Some(&bob.user_id),
            Some(Uuid::new_v4()),
            "dev-n09-host",
            "tok-child-missing-parent",
            Some(spki),
            &SessionPermission::tools_only(ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            }),
            None,
            now,
            now + Duration::seconds(300),
        )
        .expect("insert child pointing at missing parent");
        assert_eq!(
            db.consume_session_grant(
                child_of_missing,
                &bob.user_id,
                "tok-child-missing-parent",
                Some(spki),
                now,
            )
            .unwrap(),
            Err(ConsumeGrantError::InvalidOrExpired),
            "child grant MUST fail closed when parent row is missing"
        );
    }

    #[test]
    fn list_active_hosted_assist_activations_handles_missing_table_and_filters_state() {
        let db = Database::open_in_memory().expect("open in-memory sqlite");
        let now = Utc::now();
        // Before assist_tickets exists, must gracefully return empty list (not SQL error).
        let empty = db
            .list_active_hosted_assist_activations("u-none", "dev-none", now)
            .expect("graceful empty list without assist_tickets table");
        assert!(empty.is_empty());
    }

    #[test]
    fn list_recently_revoked_hosted_assist_sessions_reconciles_root_child_direct_and_limits() {
        use chrono::Duration;
        use linkpulse_proto::ToolPermission;

        let db = Database::open_in_memory().expect("open in-memory sqlite");
        let now = Utc::now();
        let lookback = Duration::hours(24);

        // 1. Before assist_tickets exists and with no grants, gracefully returns empty.
        let empty = db
            .list_recently_revoked_hosted_assist_sessions("dev-none", now, lookback, 128)
            .expect("graceful empty list without assist_tickets");
        assert!(empty.is_empty());

        let alice = db
            .create_user("c13-rev-alice@example.com", "Alice", "hash")
            .expect("create alice");
        let bob = db
            .create_user("c13-rev-bob@example.com", "Bob", "hash")
            .expect("create bob");
        let spki = "spki-c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13c13";

        // 2. Without assist_tickets table, a revoked direct session_grant still reconciles with assist_id=None.
        let direct_revoked_sid = Uuid::new_v4();
        db.insert_session_grant(
            direct_revoked_sid,
            &alice.user_id,
            "dev-c13-unit",
            "tok-direct",
            Some(spki),
            &SessionPermission::view_only(),
            None,
            now - Duration::minutes(30),
            now + Duration::minutes(30),
        )
        .expect("insert direct grant");
        db.revoke_session_grant(direct_revoked_sid, &alice.user_id)
            .expect("revoke direct grant");
        let no_assist_table_rows = db
            .list_recently_revoked_hosted_assist_sessions("dev-c13-unit", now, lookback, 128)
            .expect("query without assist_tickets table");
        assert_eq!(
            no_assist_table_rows,
            vec![RevokedHostedAssistSession {
                session_id: direct_revoked_sid,
                target_device_id: "dev-c13-unit".to_string(),
                assist_id: None,
            }]
        );

        // 3. Create assist_tickets table + revoked root assist grant, derived child tool grant,
        //    active (non-revoked) grant, stale revoked grant outside lookback, and other-owner grant.
        let assist_id = Uuid::new_v4();
        let root_sid = Uuid::new_v4();
        let child_sid = Uuid::new_v4();
        let active_sid = Uuid::new_v4();
        let stale_sid = Uuid::new_v4();
        let bob_same_dev_sid = Uuid::new_v4();

        db.insert_session_grant_with_redeemer(
            root_sid,
            &alice.user_id,
            Some(&bob.user_id),
            "dev-c13-unit",
            "tok-root",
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
            now - Duration::minutes(20),
            now + Duration::minutes(40),
        )
        .expect("insert root assist grant");
        db.insert_session_grant_with_parent(
            child_sid,
            &alice.user_id,
            Some(&bob.user_id),
            Some(root_sid),
            "dev-c13-unit",
            "tok-child",
            Some(spki),
            &SessionPermission::tools_only(ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            }),
            Some("dev-bob"),
            now - Duration::minutes(15),
            now + Duration::minutes(40),
        )
        .expect("insert child tool grant");
        db.insert_session_grant(
            active_sid,
            &alice.user_id,
            "dev-c13-unit",
            "tok-active",
            Some(spki),
            &SessionPermission::view_only(),
            None,
            now - Duration::minutes(10),
            now + Duration::minutes(50),
        )
        .expect("insert active grant");
        db.insert_session_grant(
            stale_sid,
            &alice.user_id,
            "dev-c13-unit",
            "tok-stale",
            Some(spki),
            &SessionPermission::view_only(),
            None,
            now - Duration::hours(30),
            now - Duration::hours(25),
        )
        .expect("insert stale grant");
        db.insert_session_grant(
            bob_same_dev_sid,
            &bob.user_id,
            "dev-c13-unit",
            "tok-bob-dev",
            Some(spki),
            &SessionPermission::view_only(),
            None,
            now - Duration::minutes(5),
            now + Duration::minutes(55),
        )
        .expect("insert bob same-device-id grant");

        // Revoke root (cascades to child), stale, and bob's grant; leave active_sid unrevoked.
        db.revoke_session_grant_with_children(root_sid, &alice.user_id)
            .expect("revoke root + child");
        db.revoke_session_grant(stale_sid, &alice.user_id)
            .expect("revoke stale");
        db.revoke_session_grant(bob_same_dev_sid, &bob.user_id)
            .expect("revoke bob grant");

        // Attach assist_tickets table with assist_id linked to root_sid and revoked_at = now - 2 min.
        {
            let conn = db.shared_connection();
            let guard = conn.lock().unwrap();
            guard
                .execute_batch(
                    "CREATE TABLE IF NOT EXISTS assist_tickets (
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
                    );",
                )
                .unwrap();
            guard
                .execute(
                    "INSERT INTO assist_tickets (
                        assist_id, owner_user_id, device_id, nine_digit_code, temp_code_hash,
                        allowed_permissions_json, max_duration_secs, state, revoked,
                        grant_session_id, created_at, expires_at, revoked_at
                    ) VALUES (?1, ?2, ?3, '123456789', 'hash', '{}', 3600, 'revoked', 1, ?4, ?5, ?6, ?7)",
                    params![
                        assist_id.to_string(),
                        alice.user_id,
                        "dev-c13-unit",
                        root_sid.to_string(),
                        (now - Duration::minutes(20)).to_rfc3339(),
                        (now + Duration::minutes(40)).to_rfc3339(),
                        (now - Duration::minutes(2)).to_rfc3339(),
                    ],
                )
                .unwrap();
        }

        // Tenant-scoped query for Alice returns direct_revoked_sid (expires_at = +30m, assist_id=None),
        // root_sid (expires_at = +40m, assist_id=Some(assist_id)), and child_sid (expires_at = +40m,
        // N16: ALWAYS assist_id=None!), ordered deterministically by (expires_at ASC, session_id ASC),
        // EXCLUDING active_sid, stale_sid, and bob_same_dev_sid.
        let alice_revoked = db
            .list_recently_revoked_hosted_assist_sessions_for_owner(
                &alice.user_id,
                "dev-c13-unit",
                now,
                lookback,
                128,
            )
            .expect("list alice revoked");
        assert_eq!(alice_revoked.len(), 3);
        assert_eq!(alice_revoked[0].session_id, direct_revoked_sid);
        assert_eq!(alice_revoked[0].assist_id, None);
        let root_item = alice_revoked
            .iter()
            .find(|r| r.session_id == root_sid)
            .expect("root_sid must be included");
        assert_eq!(root_item.assist_id, Some(assist_id));
        let child_item = alice_revoked
            .iter()
            .find(|r| r.session_id == child_sid)
            .expect("child_sid must be included");
        assert_eq!(
            child_item.assist_id, None,
            "N16: child secondary tool grants must ALWAYS have assist_id = None"
        );
        assert!(!alice_revoked.iter().any(|r| r.session_id == active_sid));
        assert!(!alice_revoked.iter().any(|r| r.session_id == stale_sid));
        assert!(!alice_revoked.iter().any(|r| r.session_id == bob_same_dev_sid));

        // Respects limit cap.
        let capped = db
            .list_recently_revoked_hosted_assist_sessions_for_owner(
                &alice.user_id,
                "dev-c13-unit",
                now,
                lookback,
                2,
            )
            .expect("list capped");
        assert_eq!(capped.len(), 2);

        // Unscoped helper returns both Alice's 3 and Bob's 1 for `dev-c13-unit`.
        let all_for_dev = db
            .list_recently_revoked_hosted_assist_sessions("dev-c13-unit", now, lookback, 128)
            .expect("list unscoped");
        assert_eq!(all_for_dev.len(), 4);

        // Missing session_grants table gracefully returns empty instead of error.
        {
            let conn = db.shared_connection();
            let guard = conn.lock().unwrap();
            guard.execute("DROP TABLE session_grants", []).unwrap();
        }
        let after_drop = db
            .list_recently_revoked_hosted_assist_sessions("dev-c13-unit", now, lookback, 128)
            .expect("graceful empty list when session_grants is absent");
        assert!(after_drop.is_empty());
    }

    #[test]
    fn n16_child_only_revocation_returns_none_assist_id_and_preserves_live_parent_and_orphan_ticket()
    {
        use chrono::Duration;
        use linkpulse_proto::ToolPermission;

        let db = Database::open_in_memory().expect("open in-memory sqlite");
        let now = Utc::now();
        let lookback = Duration::hours(24);
        let alice = db
            .create_user("n16-unit-alice@example.com", "Alice", "hash")
            .expect("create alice");
        let bob = db
            .create_user("n16-unit-bob@example.com", "Bob", "hash")
            .expect("create bob");
        let spki = "spki-1616161616161616161616161616161616161616161616161616161616161616";

        let live_assist_id = Uuid::new_v4();
        let live_parent_sid = Uuid::new_v4();
        let revoked_child_sid = Uuid::new_v4();
        let orphan_assist_id = Uuid::new_v4();
        let orphan_root_sid = Uuid::new_v4();

        db.insert_session_grant_with_redeemer(
            live_parent_sid,
            &alice.user_id,
            Some(&bob.user_id),
            "dev-n16-unit",
            "tok-live-parent",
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
            now - Duration::minutes(10),
            now + Duration::minutes(50),
        )
        .expect("insert live parent");
        db.insert_session_grant_with_parent(
            revoked_child_sid,
            &alice.user_id,
            Some(&bob.user_id),
            Some(live_parent_sid),
            "dev-n16-unit",
            "tok-revoked-child",
            Some(spki),
            &SessionPermission::tools_only(ToolPermission {
                terminal: true,
                ..ToolPermission::none()
            }),
            Some("dev-bob"),
            now - Duration::minutes(8),
            now + Duration::minutes(50),
        )
        .expect("insert child");

        // Revoke ONLY child; parent remains live.
        db.revoke_session_grant_with_children(revoked_child_sid, &bob.user_id)
            .expect("revoke child only");

        {
            let conn = db.shared_connection();
            let guard = conn.lock().unwrap();
            guard
                .execute_batch(
                    "CREATE TABLE IF NOT EXISTS assist_tickets (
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
                    );",
                )
                .unwrap();
            // Active parent assist ticket linked to live_parent_sid.
            guard
                .execute(
                    "INSERT INTO assist_tickets (
                        assist_id, owner_user_id, device_id, nine_digit_code, temp_code_hash,
                        allowed_permissions_json, max_duration_secs, state, revoked,
                        grant_session_id, controller_device_id, controller_spki_sha256,
                        created_at, expires_at, redeemed_at
                    ) VALUES (?1, ?2, ?3, '111222333', 'hash1', '{\"view\":true,\"input\":false}', 3600, 'active', 0, ?4, 'dev-bob', ?5, ?6, ?7, ?6)",
                    params![
                        live_assist_id.to_string(),
                        alice.user_id,
                        "dev-n16-unit",
                        live_parent_sid.to_string(),
                        spki,
                        (now - Duration::minutes(10)).to_rfc3339(),
                        (now + Duration::minutes(50)).to_rfc3339(),
                    ],
                )
                .unwrap();
            // Swept orphan revoked assist ticket (no session_grants row exists for orphan_root_sid).
            guard
                .execute(
                    "INSERT INTO assist_tickets (
                        assist_id, owner_user_id, device_id, nine_digit_code, temp_code_hash,
                        allowed_permissions_json, max_duration_secs, state, revoked,
                        grant_session_id, created_at, expires_at, revoked_at
                    ) VALUES (?1, ?2, ?3, '444555666', 'hash2', '{}', 3600, 'revoked', 1, ?4, ?5, ?6, ?7)",
                    params![
                        orphan_assist_id.to_string(),
                        alice.user_id,
                        "dev-n16-unit",
                        orphan_root_sid.to_string(),
                        (now - Duration::hours(2)).to_rfc3339(),
                        (now - Duration::hours(1)).to_rfc3339(),
                        (now - Duration::minutes(3)).to_rfc3339(),
                    ],
                )
                .unwrap();
        }

        let active = db
            .list_active_hosted_assist_activations(&alice.user_id, "dev-n16-unit", now)
            .expect("list active activations");
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].assist_id, live_assist_id);
        assert_eq!(active[0].session_id, live_parent_sid);

        let (revoked, next_cursor) = db
            .list_recently_revoked_hosted_assist_sessions_page_for_owner(
                &alice.user_id,
                "dev-n16-unit",
                now,
                lookback,
                128,
                None,
            )
            .expect("list revoked page");
        assert!(next_cursor.is_none());
        assert_eq!(
            revoked,
            vec![
                RevokedHostedAssistSession {
                    session_id: orphan_root_sid,
                    target_device_id: "dev-n16-unit".to_string(),
                    assist_id: Some(orphan_assist_id),
                },
                RevokedHostedAssistSession {
                    session_id: revoked_child_sid,
                    target_device_id: "dev-n16-unit".to_string(),
                    assist_id: None,
                },
            ],
            "child-only revocation MUST carry assist_id=None while orphan revoked root ticket keeps Some(assist_id)"
        );
    }

    #[test]
    fn n18_revocation_replay_keyset_pagination_covers_all_rows_including_ties_and_orphans() {
        use chrono::Duration;

        let db = Database::open_in_memory().expect("open in-memory sqlite");
        let now = Utc::now();
        let lookback = Duration::hours(24);
        let alice = db
            .create_user("n18-page-alice@example.com", "Alice", "hash")
            .expect("create alice");
        let bob = db
            .create_user("n18-page-bob@example.com", "Bob", "hash")
            .expect("create bob");
        let spki = "spki-1818181818181818181818181818181818181818181818181818181818181818";

        let mut expected: Vec<(DateTime<Utc>, Uuid, Option<Uuid>)> = Vec::new();
        let shared_tie_exp = now + Duration::minutes(15);

        // 270 revoked grants for Alice: 50 share identical expires_at to test tie-breaking across
        // page boundaries, 220 have distinct expires_at values.
        for i in 0..270usize {
            let sid = Uuid::new_v4();
            let exp = if (100..150).contains(&i) {
                shared_tie_exp
            } else {
                now + Duration::seconds(i as i64)
            };
            db.insert_session_grant(
                sid,
                &alice.user_id,
                "dev-n18-page",
                &format!("tok-{i}"),
                Some(spki),
                &SessionPermission::view_only(),
                None,
                now - Duration::minutes(1),
                exp,
            )
            .expect("insert grant");
            db.revoke_session_grant(sid, &alice.user_id)
                .expect("revoke grant");
            expected.push((exp, sid, None));
        }

        // Noise rows that MUST be excluded: active Alice grant, stale Alice grant, Bob grant.
        db.insert_session_grant(
            Uuid::new_v4(),
            &alice.user_id,
            "dev-n18-page",
            "tok-active",
            Some(spki),
            &SessionPermission::view_only(),
            None,
            now,
            now + Duration::minutes(30),
        )
        .unwrap();
        let stale_sid = Uuid::new_v4();
        db.insert_session_grant(
            stale_sid,
            &alice.user_id,
            "dev-n18-page",
            "tok-stale",
            Some(spki),
            &SessionPermission::view_only(),
            None,
            now - Duration::hours(30),
            now - Duration::hours(25),
        )
        .unwrap();
        db.revoke_session_grant(stale_sid, &alice.user_id).unwrap();
        let bob_sid = Uuid::new_v4();
        db.insert_session_grant(
            bob_sid,
            &bob.user_id,
            "dev-n18-page",
            "tok-bob",
            Some(spki),
            &SessionPermission::view_only(),
            None,
            now,
            now + Duration::minutes(10),
        )
        .unwrap();
        db.revoke_session_grant(bob_sid, &bob.user_id).unwrap();

        // Add 5 swept orphan revoked assist_tickets rows for Alice (total expected = 275).
        {
            let conn = db.shared_connection();
            let guard = conn.lock().unwrap();
            guard
                .execute_batch(
                    "CREATE TABLE IF NOT EXISTS assist_tickets (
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
                    );",
                )
                .unwrap();
            for j in 0..5usize {
                let orphan_aid = Uuid::new_v4();
                let orphan_sid = Uuid::new_v4();
                let orphan_exp = if j == 2 {
                    shared_tie_exp
                } else {
                    now + Duration::seconds((j as i64) * 50)
                };
                guard
                    .execute(
                        "INSERT INTO assist_tickets (
                            assist_id, owner_user_id, device_id, nine_digit_code, temp_code_hash,
                            allowed_permissions_json, max_duration_secs, state, revoked,
                            grant_session_id, created_at, expires_at, revoked_at
                        ) VALUES (?1, ?2, ?3, ?4, 'hash', '{}', 3600, 'revoked', 1, ?5, ?6, ?7, ?8)",
                        params![
                            orphan_aid.to_string(),
                            alice.user_id,
                            "dev-n18-page",
                            format!("90000000{j}"),
                            orphan_sid.to_string(),
                            (now - Duration::minutes(5)).to_rfc3339(),
                            orphan_exp.to_rfc3339(),
                            (now - Duration::minutes(1)).to_rfc3339(),
                        ],
                    )
                    .unwrap();
                expected.push((orphan_exp, orphan_sid, Some(orphan_aid)));
            }
        }

        expected.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let expected_pairs: Vec<(Uuid, Option<Uuid>)> =
            expected.iter().map(|(_, sid, aid)| (*sid, *aid)).collect();

        // Test both non-exact-divisor page_size (64 -> 5 pages) and exact divisor (55 -> 5 pages).
        for (page_size, expected_pages) in [(64usize, 5usize), (55usize, 5usize), (128usize, 3usize)]
        {
            let mut cursor = None;
            let mut collected = Vec::new();
            let mut pages = 0usize;
            loop {
                let (page, next) = db
                    .list_recently_revoked_hosted_assist_sessions_page_for_owner(
                        &alice.user_id,
                        "dev-n18-page",
                        now,
                        lookback,
                        page_size,
                        cursor.as_ref(),
                    )
                    .expect("fetch revocation page");
                pages += 1;
                assert!(page.len() <= page_size);
                collected.extend(page.into_iter().map(|r| (r.session_id, r.assist_id)));
                match next {
                    Some(c) => cursor = Some(c),
                    None => break,
                }
            }
            assert_eq!(pages, expected_pages, "page_size={page_size}");
            assert_eq!(
                collected, expected_pairs,
                "page_size={page_size} must yield exact deterministic total order with zero drops/duplicates"
            );
        }
    }
}
