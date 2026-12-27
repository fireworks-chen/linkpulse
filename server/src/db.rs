use std::{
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
        now: DateTime<Utc>,
    ) -> Result<DeviceInfo, ApiError> {
        let os_str = serialize_os(payload.os);
        let capabilities_json = serde_json::to_string(&payload.capabilities)
            .map_err(|err| ApiError::Internal(err.to_string()))?;
        let candidates_json = serde_json::to_string(&payload.candidates)
            .map_err(|err| ApiError::Internal(err.to_string()))?;
        let now_str = now.to_rfc3339();

        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;

        // Deduplicate reinstalls on the same physical machine: if a valid hardware MAC registers
        // under a fresh device_id for the same (user_id, os), drop stale OFFLINE duplicate rows
        // (preserving any concurrently online sibling instance on the same host).
        if let Some(norm_mac) = normalize_real_mac(payload.mac_address.as_deref()) {
            let _ = conn.execute(
                "DELETE FROM devices
                 WHERE user_id = ?1
                   AND os = ?2
                   AND device_id != ?3
                   AND status != 'online'
                   AND REPLACE(UPPER(COALESCE(mac_address, '')), '-', ':') = ?4",
                params![user_id, os_str, payload.device_id, norm_mac],
            );
        }

        conn.execute(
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
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("mutex poisoned".to_string()))?;
        conn.execute(
            "INSERT INTO qr_sessions (qr_id, status, user_id, consumed, created_at, expires_at)
             VALUES (?1, 'pending', NULL, 0, ?2, ?3)",
            params![qr_id, now.to_rfc3339(), expires_at.to_rfc3339()],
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
                "SELECT qr_id, status, user_id, consumed, expires_at
                 FROM qr_sessions WHERE qr_id = ?1",
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        stmt.query_row(params![qr_id], |row| {
            let status_raw: String = row.get(1)?;
            let expires_raw: String = row.get(4)?;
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
                "UPDATE qr_sessions SET consumed = 1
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
