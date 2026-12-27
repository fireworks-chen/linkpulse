use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};

use axum::{
    extract::{Path as AxumPath, State},
    http::StatusCode,
    routing::{delete, get, put},
    Extension, Json, Router,
};
use chrono::{DateTime, Utc};
use linkpulse_proto::{DeviceOs, DeviceRemarkRequest, PartnerFavorite};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::{
    assist::normalize_nine_digit_code,
    auth::{validate_spki_sha256, AuthenticatedUser},
    error::ApiError,
    AppState,
};

const MAX_DEVICE_ID_LEN: usize = 128;
const MAX_NAME_LEN: usize = 128;
const MAX_REMARK_CHARS: usize = 128;
const MAX_REMARK_BYTES: usize = 512;
const MAX_FAVORITES_PER_USER: usize = 200;

#[derive(Clone)]
pub struct PartnersStore {
    conn: Arc<Mutex<Connection>>,
}

impl PartnersStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, ApiError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|err| {
                    ApiError::Database(format!("create partners db dir failed: {err}"))
                })?;
            }
        }
        let conn = Connection::open(path)
            .map_err(|err| ApiError::Database(format!("open partners sqlite failed: {err}")))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, ApiError> {
        let conn = Connection::open_in_memory().map_err(|err| {
            ApiError::Database(format!("open in-memory partners sqlite failed: {err}"))
        })?;
        Self::init(conn)
    }

    fn open_default() -> Self {
        match resolve_sqlite_path() {
            Some(path) => match Self::open(&path) {
                Ok(store) => store,
                Err(err) => {
                    tracing::error!(error = %err, ?path, "Failed to open file-backed PartnersStore; falling back to in-memory SQLite");
                    Self::open_in_memory().expect("in-memory partners sqlite")
                }
            },
            None => Self::open_in_memory().expect("in-memory partners sqlite"),
        }
    }

    fn init(conn: Connection) -> Result<Self, ApiError> {
        conn.busy_timeout(StdDuration::from_secs(5))
            .map_err(|err| ApiError::Database(err.to_string()))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS partner_favorites (
                user_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                nine_digit_code TEXT,
                name TEXT NOT NULL,
                remark TEXT,
                os TEXT NOT NULL,
                spki_sha256 TEXT,
                added_at TEXT NOT NULL,
                PRIMARY KEY (user_id, device_id)
            );

            CREATE INDEX IF NOT EXISTS idx_partner_favorites_user
                ON partner_favorites(user_id, added_at DESC);

            CREATE TABLE IF NOT EXISTS device_remarks (
                user_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                remark TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (user_id, device_id)
            );

            CREATE INDEX IF NOT EXISTS idx_device_remarks_user
                ON device_remarks(user_id);
            ",
        )
        .map_err(|err| ApiError::Database(format!("partners schema init failed: {err}")))?;

        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn list_favorites(&self, user_id: &str) -> Result<Vec<PartnerFavorite>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("partners mutex poisoned".to_string()))?;

        let mut stmt = conn
            .prepare(
                "SELECT device_id, nine_digit_code, name, remark, os, spki_sha256, added_at
                 FROM partner_favorites
                 WHERE user_id = ?1
                 ORDER BY added_at DESC, device_id ASC",
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let rows = stmt
            .query_map(params![user_id], |row| {
                let os_raw: String = row.get(4)?;
                let added_raw: String = row.get(6)?;
                let added_at = DateTime::parse_from_rfc3339(&added_raw)
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now());
                Ok(PartnerFavorite {
                    device_id: row.get(0)?,
                    nine_digit_code: row.get(1)?,
                    name: row.get(2)?,
                    remark: row.get(3)?,
                    os: deserialize_os(&os_raw),
                    spki_sha256: row.get(5)?,
                    added_at,
                })
            })
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|err| ApiError::Database(err.to_string()))?);
        }
        Ok(out)
    }

    pub fn has_favorite(&self, user_id: &str, device_id: &str) -> Result<bool, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("partners mutex poisoned".to_string()))?;
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM partner_favorites WHERE user_id = ?1 AND device_id = ?2",
                params![user_id, device_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;
        Ok(exists.is_some())
    }

    pub fn upsert_favorite(
        &self,
        user_id: &str,
        favorite: &PartnerFavorite,
    ) -> Result<(), ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("partners mutex poisoned".to_string()))?;

        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM partner_favorites WHERE user_id = ?1 AND device_id = ?2",
                params![user_id, favorite.device_id],
                |row| row.get(0),
            )
            .optional()
            .map_err(|err| ApiError::Database(err.to_string()))?;

        if exists.is_none() {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM partner_favorites WHERE user_id = ?1",
                    params![user_id],
                    |row| row.get(0),
                )
                .map_err(|err| ApiError::Database(err.to_string()))?;
            if count as usize >= MAX_FAVORITES_PER_USER {
                return Err(ApiError::Conflict(format!(
                    "收藏伙伴数量已达上限 ({MAX_FAVORITES_PER_USER})"
                )));
            }
        }

        conn.execute(
            "INSERT INTO partner_favorites (
                user_id, device_id, nine_digit_code, name, remark, os, spki_sha256, added_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(user_id, device_id) DO UPDATE SET
                nine_digit_code = excluded.nine_digit_code,
                name = excluded.name,
                remark = excluded.remark,
                os = excluded.os,
                spki_sha256 = excluded.spki_sha256,
                added_at = excluded.added_at",
            params![
                user_id,
                favorite.device_id,
                favorite.nine_digit_code,
                favorite.name,
                favorite.remark,
                serialize_os(favorite.os),
                favorite.spki_sha256,
                favorite.added_at.to_rfc3339(),
            ],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;

        Ok(())
    }

    pub fn delete_favorite(&self, user_id: &str, device_id: &str) -> Result<bool, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("partners mutex poisoned".to_string()))?;
        let deleted = conn
            .execute(
                "DELETE FROM partner_favorites WHERE user_id = ?1 AND device_id = ?2",
                params![user_id, device_id],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;
        Ok(deleted > 0)
    }

    pub fn list_remarks(&self, user_id: &str) -> Result<BTreeMap<String, String>, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("partners mutex poisoned".to_string()))?;

        let mut stmt = conn
            .prepare(
                "SELECT device_id, remark
                 FROM device_remarks
                 WHERE user_id = ?1
                 ORDER BY device_id ASC",
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let rows = stmt
            .query_map(params![user_id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|err| ApiError::Database(err.to_string()))?;

        let mut map = BTreeMap::new();
        for r in rows {
            let (dev_id, remark) = r.map_err(|err| ApiError::Database(err.to_string()))?;
            map.insert(dev_id, remark);
        }
        Ok(map)
    }

    pub fn upsert_remark(
        &self,
        user_id: &str,
        device_id: &str,
        remark: &str,
        now: DateTime<Utc>,
    ) -> Result<DeviceRemarkRecord, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("partners mutex poisoned".to_string()))?;
        conn.execute(
            "INSERT INTO device_remarks (user_id, device_id, remark, updated_at)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(user_id, device_id) DO UPDATE SET
                remark = excluded.remark,
                updated_at = excluded.updated_at",
            params![user_id, device_id, remark, now.to_rfc3339()],
        )
        .map_err(|err| ApiError::Database(err.to_string()))?;

        Ok(DeviceRemarkRecord {
            device_id: device_id.to_string(),
            remark: remark.to_string(),
            updated_at: now,
        })
    }

    pub fn delete_remark(&self, user_id: &str, device_id: &str) -> Result<bool, ApiError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| ApiError::Database("partners mutex poisoned".to_string()))?;
        let deleted = conn
            .execute(
                "DELETE FROM device_remarks WHERE user_id = ?1 AND device_id = ?2",
                params![user_id, device_id],
            )
            .map_err(|err| ApiError::Database(err.to_string()))?;
        Ok(deleted > 0)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpsertFavoriteRequest {
    pub device_id: String,
    #[serde(default)]
    pub nine_digit_code: Option<String>,
    pub name: String,
    #[serde(default)]
    pub remark: Option<String>,
    pub os: DeviceOs,
    #[serde(default)]
    pub spki_sha256: Option<String>,
    #[serde(default)]
    pub added_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteFavoriteResponse {
    pub device_id: String,
    pub deleted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRemarkRecord {
    pub device_id: String,
    pub remark: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteRemarkResponse {
    pub device_id: String,
    pub deleted: bool,
}

/// P4 partner favorites and user-defined device remarks endpoints.
pub fn routes() -> Router<AppState> {
    routes_with_store(PartnersStore::open_default())
}

/// Builds the partner favorites and remarks sub-router backed by an explicit [`PartnersStore`].
pub fn routes_with_store(store: PartnersStore) -> Router<AppState> {
    Router::new()
        .route("/api/v1/favorites", get(list_favorites).post(upsert_favorite))
        .route("/api/v1/favorites/{device_id}", delete(delete_favorite))
        .route("/api/v1/devices/remarks", get(list_remarks))
        .route(
            "/api/v1/devices/{device_id}/remark",
            put(set_remark).delete(delete_remark),
        )
        .layer(Extension(store))
}

async fn list_favorites(
    Extension(store): Extension<PartnersStore>,
    AuthenticatedUser(user): AuthenticatedUser,
) -> Result<Json<Vec<PartnerFavorite>>, ApiError> {
    let favorites = store.list_favorites(&user.user_id)?;
    Ok(Json(favorites))
}

async fn upsert_favorite(
    Extension(store): Extension<PartnersStore>,
    AuthenticatedUser(user): AuthenticatedUser,
    Json(req): Json<UpsertFavoriteRequest>,
) -> Result<(StatusCode, Json<PartnerFavorite>), ApiError> {
    let device_id = validate_device_id(&req.device_id)?;
    let name = validate_name(&req.name)?;

    let nine_digit_code = match req.nine_digit_code.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(normalize_nine_digit_code(raw)?),
        _ => None,
    };
    let remark = match req.remark.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_remark(raw)?),
        _ => None,
    };
    let spki_sha256 = match req.spki_sha256.as_deref() {
        Some(raw) if !raw.trim().is_empty() => Some(validate_spki_sha256(raw)?),
        _ => None,
    };

    let favorite = PartnerFavorite {
        device_id,
        nine_digit_code,
        name,
        remark,
        os: req.os,
        spki_sha256,
        added_at: req.added_at.unwrap_or_else(Utc::now),
    };
    store.upsert_favorite(&user.user_id, &favorite)?;
    Ok((StatusCode::CREATED, Json(favorite)))
}

async fn delete_favorite(
    Extension(store): Extension<PartnersStore>,
    AuthenticatedUser(user): AuthenticatedUser,
    AxumPath(device_id): AxumPath<String>,
) -> Result<Json<DeleteFavoriteResponse>, ApiError> {
    let device_id = validate_device_id(&device_id)?;
    if !store.delete_favorite(&user.user_id, &device_id)? {
        return Err(ApiError::NotFound(
            "收藏伙伴不存在或不属于当前账号".to_string(),
        ));
    }
    Ok(Json(DeleteFavoriteResponse {
        device_id,
        deleted: true,
    }))
}

async fn list_remarks(
    Extension(store): Extension<PartnersStore>,
    AuthenticatedUser(user): AuthenticatedUser,
) -> Result<Json<BTreeMap<String, String>>, ApiError> {
    let remarks = store.list_remarks(&user.user_id)?;
    Ok(Json(remarks))
}

async fn set_remark(
    State(state): State<AppState>,
    Extension(store): Extension<PartnersStore>,
    AuthenticatedUser(user): AuthenticatedUser,
    AxumPath(device_id): AxumPath<String>,
    Json(req): Json<DeviceRemarkRequest>,
) -> Result<Json<DeviceRemarkRecord>, ApiError> {
    let device_id = validate_device_id(&device_id)?;
    let remark = validate_remark(&req.remark)?;

    // Account ownership enforcement: user may only annotate devices registered under
    // their own account or explicitly saved in their own partner favorites.
    let owns_device = state
        .db
        .get_device_for_user(&user.user_id, &device_id)?
        .is_some();
    let in_user_favorites = if owns_device {
        true
    } else {
        store.has_favorite(&user.user_id, &device_id)?
    };
    if !owns_device && !in_user_favorites {
        return Err(ApiError::NotFound(
            "目标设备不存在或不属于当前账号，拒绝设置备注".to_string(),
        ));
    }

    let record = store.upsert_remark(&user.user_id, &device_id, &remark, Utc::now())?;
    Ok(Json(record))
}

async fn delete_remark(
    Extension(store): Extension<PartnersStore>,
    AuthenticatedUser(user): AuthenticatedUser,
    AxumPath(device_id): AxumPath<String>,
) -> Result<Json<DeleteRemarkResponse>, ApiError> {
    let device_id = validate_device_id(&device_id)?;
    if !store.delete_remark(&user.user_id, &device_id)? {
        return Err(ApiError::NotFound(
            "设备备注不存在或不属于当前账号".to_string(),
        ));
    }
    Ok(Json(DeleteRemarkResponse {
        device_id,
        deleted: true,
    }))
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

fn validate_name(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_NAME_LEN {
        return Err(ApiError::BadRequest(format!(
            "设备名称不能为空且长度不得超过 {MAX_NAME_LEN} 字符"
        )));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(ApiError::BadRequest("设备名称包含非法控制字符".to_string()));
    }
    Ok(trimmed.to_string())
}

fn validate_remark(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ApiError::BadRequest(
            "设备备注不能为空；如需删除请调用删除接口".to_string(),
        ));
    }
    if trimmed.chars().count() > MAX_REMARK_CHARS || trimmed.len() > MAX_REMARK_BYTES {
        return Err(ApiError::BadRequest(format!(
            "设备备注长度不能超过 {MAX_REMARK_CHARS} 个字符"
        )));
    }
    if trimmed.bytes().any(|b| b.is_ascii_control()) {
        return Err(ApiError::BadRequest("设备备注包含非法控制字符".to_string()));
    }
    Ok(trimmed.to_string())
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

#[cfg(test)]
mod tests {
    use uuid::Uuid;

    use super::*;

    #[test]
    fn remark_validation_enforces_length_and_control_chars() {
        assert!(validate_remark("").is_err());
        assert!(validate_remark("   ").is_err());
        assert!(validate_remark("line1\nline2").is_err());
        let too_long = "备".repeat(MAX_REMARK_CHARS + 1);
        assert!(validate_remark(&too_long).is_err());
        let ok = "办公室主力工作站";
        assert_eq!(validate_remark(&format!("  {ok}  ")).unwrap(), ok);
    }

    #[test]
    fn partners_store_persists_and_isolates_accounts() {
        let db_path = std::env::temp_dir().join(format!(
            "lp-partners-store-test-{}.db",
            Uuid::new_v4()
        ));
        let now = Utc::now();
        {
            let store = PartnersStore::open(&db_path).expect("open partners store");
            store
                .upsert_favorite(
                    "user-a",
                    &PartnerFavorite {
                        device_id: "dev-1".to_string(),
                        nine_digit_code: Some("641730578".to_string()),
                        name: "Studio Mac".to_string(),
                        remark: Some("主控机".to_string()),
                        os: DeviceOs::Macos,
                        spki_sha256: Some("spki-1111".to_string()),
                        added_at: now,
                    },
                )
                .expect("insert fav for user-a");
            store
                .upsert_remark("user-a", "dev-1", "剪辑机", now)
                .expect("insert remark for user-a");
            assert!(store.list_favorites("user-b").unwrap().is_empty());
            assert!(store.list_remarks("user-b").unwrap().is_empty());
            assert!(!store.delete_favorite("user-b", "dev-1").unwrap());
            assert!(!store.delete_remark("user-b", "dev-1").unwrap());
        }

        // Reopen to verify idempotent migration and durability.
        {
            let store = PartnersStore::open(&db_path).expect("reopen partners store");
            let favs = store.list_favorites("user-a").expect("list favs");
            assert_eq!(favs.len(), 1);
            assert_eq!(favs[0].device_id, "dev-1");
            let remarks = store.list_remarks("user-a").expect("list remarks");
            assert_eq!(remarks.get("dev-1").map(String::as_str), Some("剪辑机"));
        }

        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
        let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
    }
}
