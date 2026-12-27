use std::{
    collections::HashSet,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use chrono::{DateTime, Utc};
use linkpulse_proto::{
    ConnectionCandidate, DeviceCapabilities, DeviceInfo, DeviceOs, DeviceRegisterPayload,
    DeviceStatus, QrSessionState, UserProfile,
};
use rusqlite::{params, Connection, OptionalExtension};
use uuid::Uuid;

use crate::error::ApiError;

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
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
                target_device_id TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0,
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
        ] {
            if let Err(err) = conn.execute(ddl, []) {
                let msg = err.to_string();
                if !msg.contains("duplicate column name") {
                    return Err(ApiError::Database(format!("schema migration failed: {msg}")));
                }
            }
        }

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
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

    /// Removes expired `qr_sessions` and expired/consumed `session_grants` rows to prevent
    /// unbounded SQLite growth.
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
                "DELETE FROM session_grants WHERE expires_at <= ?1 OR consumed = 1",
                params![grant_cutoff.to_rfc3339()],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        Ok((deleted_qr, deleted_grants))
    }

    pub fn insert_session_grant(
        &self,
        session_id: Uuid,
        user_id: &str,
        target_device_id: &str,
        token_hash: &str,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        conn.execute(
            "INSERT INTO session_grants (
                session_id, user_id, target_device_id, token_hash, consumed, expires_at, created_at
             ) VALUES (?1, ?2, ?3, ?4, 0, ?5, ?6)",
            params![
                session_id.to_string(),
                user_id,
                target_device_id,
                token_hash,
                expires_at.to_rfc3339(),
                now.to_rfc3339(),
            ],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;
        Ok(())
    }

    pub fn consume_session_grant(
        &self,
        session_id: Uuid,
        user_id: &str,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<String>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        let target_device_id: Option<String> = conn
            .query_row(
                "SELECT target_device_id FROM session_grants
                 WHERE session_id = ?1 AND user_id = ?2 AND token_hash = ?3
                   AND consumed = 0 AND expires_at > ?4",
                params![session_id.to_string(), user_id, token_hash, now.to_rfc3339()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let Some(target) = target_device_id else {
            return Ok(None);
        };

        let rows = conn
            .execute(
                "UPDATE session_grants SET consumed = 1
                 WHERE session_id = ?1 AND consumed = 0",
                params![session_id.to_string()],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        if rows == 0 {
            return Ok(None);
        }

        Ok(Some(target))
    }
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
        db.insert_session_grant(
            expired_grant,
            &user.user_id,
            "dev-1",
            "tok-exp",
            now - Duration::minutes(10),
            now - Duration::minutes(1),
        )
        .expect("insert expired grant");
        db.insert_session_grant(
            active_grant,
            &user.user_id,
            "dev-1",
            "tok-ok",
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
        assert!(db
            .consume_session_grant(active_grant, &user.user_id, "tok-ok", now)
            .unwrap()
            .is_some());
    }
}
