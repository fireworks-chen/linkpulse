//! Desktop persistent preferences (`desktop_prefs.json`) and Argon2id hashed client lock store.
//!
//! Security & durability invariants:
//! - Preferences are persisted atomically to `<data_dir>/desktop_prefs.json` using temp-file +
//!   `sync_all` + rename, sharing the exact `close_to_tray` key with `tray_lifecycle.rs`.
//! - Client lock passwords are NEVER stored in plaintext anywhere on disk. Only Argon2id PHC
//!   digests generated with a fresh CSPRNG salt (`OsRng`) are written atomically to
//!   `<data_dir>/client_lock.json` (and never exposed by `desktop_prefs_get`).

use std::fs;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use chrono::{DateTime, Utc};
use linkpulse_proto::AssistCodeMode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::tray_lifecycle::DESKTOP_PREFS_FILENAME;

pub(crate) const CLIENT_LOCK_FILENAME: &str = "client_lock.json";
const CLIENT_LOCK_MIN_PASSWORD_LEN: usize = 4;
const CLIENT_LOCK_MAX_PASSWORD_LEN: usize = 128;
const CLIENT_LOCK_MAX_FAILED_ATTEMPTS: u32 = 5;
const CLIENT_LOCK_COOLDOWN_SECS: u64 = 30;
const CLIENT_LOCK_SCHEMA_VERSION: u32 = 1;

fn default_true() -> bool {
    true
}

fn default_theme() -> String {
    "light".to_string()
}

fn default_proxy_host() -> String {
    "127.0.0.1".to_string()
}

fn default_receive_dir() -> String {
    "~/Downloads/LinkPulse".to_string()
}

fn default_win_key_map() -> String {
    "Command".to_string()
}

fn default_alt_key_map() -> String {
    "Option".to_string()
}

#[cfg(windows)]
fn replace_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;

    const MOVEFILE_REPLACE_EXISTING: u32 = 0x1;
    const MOVEFILE_WRITE_THROUGH: u32 = 0x8;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lpExistingFileName: *const u16,
            lpNewFileName: *const u16,
            dwFlags: u32,
        ) -> i32;
    }

    let src_wide: Vec<u16> = src
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dst_wide: Vec<u16> = dst
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    // SAFETY: `src_wide` and `dst_wide` are valid null-terminated UTF-16 slices alive across the call.
    let ok = unsafe {
        MoveFileExW(
            src_wide.as_ptr(),
            dst_wide.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(windows))]
fn replace_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}

fn write_bytes_atomic_with_replacer<F>(
    path: &Path,
    content: &[u8],
    restrict_owner_only: bool,
    replacer: F,
) -> Result<(), String>
where
    F: FnOnce(&Path, &Path) -> std::io::Result<()>,
{
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("创建持久化目录失败 ({}): {err}", parent.display()))?;
        }
    }

    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("state"),
        std::process::id(),
        Uuid::new_v4().simple()
    );
    let tmp_path = path.with_file_name(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if restrict_owner_only {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = restrict_owner_only;

        let mut file = opts.open(&tmp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("写入临时持久化文件失败 ({}): {err}", path.display()));
    }

    // Atomically replace destination WITHOUT ever deleting the prior good file first.
    if let Err(err) = replacer(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "原子替换持久化文件失败 ({}): {err}",
            path.display()
        ));
    }

    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }
    }

    Ok(())
}

/// Atomically writes bytes to `path` via a unique sibling temporary file + `sync_all` + atomic
/// replacement (`MoveFileExW` with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH` on
/// Windows, `fs::rename` on Unix), never pre-deleting the previous destination file.
pub(crate) fn write_bytes_atomic(
    path: &Path,
    content: &[u8],
    restrict_owner_only: bool,
) -> Result<(), String> {
    write_bytes_atomic_with_replacer(path, content, restrict_owner_only, replace_file_atomic)
}

/// Atomically serializes `value` as pretty JSON and writes it to `path`.
pub(crate) fn write_json_atomic<T: Serialize>(
    path: &Path,
    value: &T,
    restrict_owner_only: bool,
) -> Result<(), String> {
    let serialized = serde_json::to_vec_pretty(value)
        .map_err(|err| format!("序列化持久化配置失败: {err}"))?;
    write_bytes_atomic(path, &serialized, restrict_owner_only)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProxyProtocol {
    #[default]
    None,
    Http,
    Socks5,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ProxyConfig {
    #[serde(default)]
    pub(crate) protocol: ProxyProtocol,
    #[serde(default = "default_proxy_host")]
    pub(crate) host: String,
    #[serde(default)]
    pub(crate) port: Option<u16>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            protocol: ProxyProtocol::None,
            host: default_proxy_host(),
            port: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DesktopShortcutBinding {
    pub(crate) id: String,
    pub(crate) label: String,
    #[serde(default)]
    pub(crate) keys: Vec<String>,
}

/// Persistent desktop preferences stored atomically in `<data_dir>/desktop_prefs.json`.
///
/// Shares the canonical `close_to_tray` key with `tray_lifecycle.rs` and accepts both
/// backend canonical keys and frontend `DesktopPreferences` aliases on load & patch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DesktopPrefs {
    #[serde(default = "default_theme")]
    pub(crate) theme: String,
    #[serde(default = "default_true")]
    pub(crate) close_to_tray: bool,
    #[serde(default, alias = "auto_start")]
    pub(crate) launch_at_login: bool,
    #[serde(default = "default_true")]
    pub(crate) allow_wol: bool,
    #[serde(default = "default_true")]
    pub(crate) prevent_sleep_when_hosted: bool,
    #[serde(default = "default_true")]
    pub(crate) auto_update: bool,
    #[serde(default = "default_true", alias = "drag_file_send_float")]
    pub(crate) drag_drop_float_enabled: bool,
    #[serde(default, alias = "detect_clipboard_device_id")]
    pub(crate) paste_detect_device_id: bool,
    #[serde(default = "default_receive_dir", alias = "receive_dir")]
    pub(crate) file_receive_dir: String,
    #[serde(default)]
    pub(crate) proxy_config: ProxyConfig,
    #[serde(default = "default_true")]
    pub(crate) allow_assist: bool,
    #[serde(default = "default_true")]
    pub(crate) allow_same_account: bool,
    #[serde(default)]
    pub(crate) allow_assist_file_transfer: bool,
    #[serde(default)]
    pub(crate) assist_code_mode: AssistCodeMode,
    #[serde(default)]
    pub(crate) shortcuts: Vec<DesktopShortcutBinding>,
    #[serde(default)]
    pub(crate) local_only_keys: Vec<DesktopShortcutBinding>,
    #[serde(default = "default_win_key_map")]
    pub(crate) win_key_map: String,
    #[serde(default = "default_alt_key_map")]
    pub(crate) alt_key_map: String,
}

impl Default for DesktopPrefs {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            close_to_tray: true,
            launch_at_login: false,
            allow_wol: true,
            prevent_sleep_when_hosted: true,
            auto_update: true,
            drag_drop_float_enabled: true,
            paste_detect_device_id: false,
            file_receive_dir: default_receive_dir(),
            proxy_config: ProxyConfig::default(),
            allow_assist: true,
            allow_same_account: true,
            allow_assist_file_transfer: false,
            assist_code_mode: AssistCodeMode::Temporary,
            shortcuts: Vec::new(),
            local_only_keys: Vec::new(),
            win_key_map: default_win_key_map(),
            alt_key_map: default_alt_key_map(),
        }
    }
}

fn validate_theme(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    match norm.as_str() {
        "light" | "dark" => Ok(norm),
        _ => Err(format!("无效的主题设置「{raw}」，仅支持 light 或 dark")),
    }
}

fn validate_key_map(field: &str, raw: &str) -> Result<String, String> {
    match raw.trim() {
        "Command" | "Control" | "Option" => Ok(raw.trim().to_string()),
        other => Err(format!(
            "无效的按键映射 {field}=「{other}」，仅支持 Command / Control / Option"
        )),
    }
}

fn validate_receive_dir_string(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("文件接收目录不能为空".to_string());
    }
    if trimmed.contains('\0') {
        return Err("文件接收目录包含非法空字符".to_string());
    }
    if trimmed.starts_with('~')
        && trimmed.len() > 1
        && !trimmed.starts_with("~/")
        && !trimmed.starts_with("~\\")
    {
        return Err("文件接收目录不支持跨用户波浪号路径（~user）".to_string());
    }
    for segment in trimmed.split(['/', '\\']) {
        if segment == ".." {
            return Err("文件接收目录禁止包含路径穿越组件「..」".to_string());
        }
    }
    for comp in Path::new(trimmed).components() {
        if matches!(comp, Component::ParentDir) {
            return Err("文件接收目录禁止包含路径穿越组件「..」".to_string());
        }
    }
    Ok(trimmed.to_string())
}

fn validate_proxy_config(cfg: &ProxyConfig) -> Result<(), String> {
    if cfg.host.contains('\0') || cfg.host.chars().any(|c| c.is_whitespace()) {
        return Err("代理服务器地址包含非法空白或控制字符".to_string());
    }
    if let Some(port) = cfg.port {
        if port == 0 {
            return Err("代理端口必须在 1–65535 范围内".to_string());
        }
    }
    if cfg.protocol != ProxyProtocol::None {
        if cfg.host.trim().is_empty() {
            return Err("启用代理时必须填写有效的服务器地址".to_string());
        }
        if cfg.port.is_none() {
            return Err("启用代理时必须填写有效的代理端口（1–65535）".to_string());
        }
    }
    Ok(())
}

impl DesktopPrefs {
    /// Serializes preferences to a JSON payload matching both frontend `DesktopPreferences`
    /// (`apps/desktop/src/types.ts`) and canonical Rust preference field names.
    pub(crate) fn to_ipc_value(&self) -> Value {
        let close_action = if self.close_to_tray {
            "hide_to_tray"
        } else {
            "exit"
        };
        json!({
            "theme": self.theme,
            "close_to_tray": self.close_to_tray,
            "close_action": close_action,
            "auto_start": self.launch_at_login,
            "launch_at_login": self.launch_at_login,
            "prevent_sleep_when_hosted": self.prevent_sleep_when_hosted,
            "allow_wol": self.allow_wol,
            "auto_update": self.auto_update,
            "drag_file_send_float": self.drag_drop_float_enabled,
            "drag_drop_float_enabled": self.drag_drop_float_enabled,
            "detect_clipboard_device_id": self.paste_detect_device_id,
            "paste_detect_device_id": self.paste_detect_device_id,
            "receive_dir": self.file_receive_dir,
            "file_receive_dir": self.file_receive_dir,
            "allow_assist": self.allow_assist,
            "allow_same_account": self.allow_same_account,
            "allow_assist_file_transfer": self.allow_assist_file_transfer,
            "assist_code_mode": self.assist_code_mode,
            "proxy_protocol": self.proxy_config.protocol,
            "proxy_host": self.proxy_config.host,
            "proxy_port": self.proxy_config.port,
            "proxy_config": self.proxy_config,
            "shortcuts": self.shortcuts,
            "local_only_keys": self.local_only_keys,
            "win_key_map": self.win_key_map,
            "alt_key_map": self.alt_key_map,
        })
    }

    /// Applies a partial JSON patch to a cloned copy, validating all fields before committing.
    pub(crate) fn apply_patch(&mut self, patch: &Value) -> Result<(), String> {
        let Some(map) = patch.as_object() else {
            return Err("偏好更新参数必须是 JSON 对象".to_string());
        };

        let mut next = self.clone();

        if let Some(val) = map.get("theme") {
            let s = val
                .as_str()
                .ok_or_else(|| "theme 字段必须是字符串".to_string())?;
            next.theme = validate_theme(s)?;
        }

        if let Some(val) = map.get("close_action") {
            let s = val
                .as_str()
                .ok_or_else(|| "close_action 字段必须是字符串".to_string())?;
            next.close_to_tray = match s.trim() {
                "hide_to_tray" => true,
                "exit" => false,
                other => {
                    return Err(format!(
                        "无效的关闭窗口动作「{other}」，仅支持 hide_to_tray 或 exit"
                    ));
                }
            };
        }
        if let Some(val) = map.get("close_to_tray") {
            next.close_to_tray = val
                .as_bool()
                .ok_or_else(|| "close_to_tray 字段必须是布尔值".to_string())?;
        }

        if let Some(val) = map.get("auto_start").or_else(|| map.get("launch_at_login")) {
            next.launch_at_login = val
                .as_bool()
                .ok_or_else(|| "launch_at_login / auto_start 字段必须是布尔值".to_string())?;
        }

        if let Some(val) = map.get("allow_wol") {
            next.allow_wol = val
                .as_bool()
                .ok_or_else(|| "allow_wol 字段必须是布尔值".to_string())?;
        }

        if let Some(val) = map.get("prevent_sleep_when_hosted") {
            next.prevent_sleep_when_hosted = val
                .as_bool()
                .ok_or_else(|| "prevent_sleep_when_hosted 字段必须是布尔值".to_string())?;
        }

        if let Some(val) = map.get("auto_update") {
            next.auto_update = val
                .as_bool()
                .ok_or_else(|| "auto_update 字段必须是布尔值".to_string())?;
        }

        if let Some(val) = map
            .get("drag_drop_float_enabled")
            .or_else(|| map.get("drag_file_send_float"))
        {
            next.drag_drop_float_enabled = val.as_bool().ok_or_else(|| {
                "drag_drop_float_enabled / drag_file_send_float 字段必须是布尔值".to_string()
            })?;
        }

        if let Some(val) = map
            .get("paste_detect_device_id")
            .or_else(|| map.get("detect_clipboard_device_id"))
        {
            next.paste_detect_device_id = val.as_bool().ok_or_else(|| {
                "paste_detect_device_id / detect_clipboard_device_id 字段必须是布尔值".to_string()
            })?;
        }

        if let Some(val) = map
            .get("file_receive_dir")
            .or_else(|| map.get("receive_dir"))
        {
            let s = val
                .as_str()
                .ok_or_else(|| "file_receive_dir / receive_dir 字段必须是字符串".to_string())?;
            next.file_receive_dir = validate_receive_dir_string(s)?;
        }

        if let Some(val) = map.get("proxy_config") {
            let parsed: ProxyConfig = serde_json::from_value(val.clone())
                .map_err(|err| format!("proxy_config 格式无效: {err}"))?;
            next.proxy_config = parsed;
        }
        if let Some(val) = map.get("proxy_protocol") {
            next.proxy_config.protocol = serde_json::from_value(val.clone())
                .map_err(|err| format!("proxy_protocol 格式无效: {err}"))?;
        }
        if let Some(val) = map.get("proxy_host") {
            next.proxy_config.host = val
                .as_str()
                .ok_or_else(|| "proxy_host 字段必须是字符串".to_string())?
                .trim()
                .to_string();
        }
        if let Some(val) = map.get("proxy_port") {
            if val.is_null() {
                next.proxy_config.port = None;
            } else if let Some(n) = val.as_u64() {
                if n == 0 || n > u16::MAX as u64 {
                    return Err("proxy_port 必须在 1–65535 范围内".to_string());
                }
                next.proxy_config.port = Some(n as u16);
            } else {
                return Err("proxy_port 字段必须是 1–65535 整数或 null".to_string());
            }
        }
        validate_proxy_config(&next.proxy_config)?;

        if let Some(val) = map.get("allow_assist") {
            next.allow_assist = val
                .as_bool()
                .ok_or_else(|| "allow_assist 字段必须是布尔值".to_string())?;
        }

        if let Some(val) = map.get("allow_same_account") {
            next.allow_same_account = val
                .as_bool()
                .ok_or_else(|| "allow_same_account 字段必须是布尔值".to_string())?;
        }

        if let Some(val) = map.get("allow_assist_file_transfer") {
            next.allow_assist_file_transfer = val
                .as_bool()
                .ok_or_else(|| "allow_assist_file_transfer 字段必须是布尔值".to_string())?;
        }

        if let Some(val) = map.get("assist_code_mode") {
            next.assist_code_mode = serde_json::from_value(val.clone())
                .map_err(|err| format!("assist_code_mode 格式无效: {err}"))?;
        }

        if let Some(val) = map.get("shortcuts") {
            next.shortcuts = serde_json::from_value(val.clone())
                .map_err(|err| format!("shortcuts 格式无效: {err}"))?;
        }

        if let Some(val) = map.get("local_only_keys") {
            next.local_only_keys = serde_json::from_value(val.clone())
                .map_err(|err| format!("local_only_keys 格式无效: {err}"))?;
        }

        if let Some(val) = map.get("win_key_map") {
            let s = val
                .as_str()
                .ok_or_else(|| "win_key_map 字段必须是字符串".to_string())?;
            next.win_key_map = validate_key_map("win_key_map", s)?;
        }

        if let Some(val) = map.get("alt_key_map") {
            let s = val
                .as_str()
                .ok_or_else(|| "alt_key_map 字段必须是字符串".to_string())?;
            next.alt_key_map = validate_key_map("alt_key_map", s)?;
        }

        *self = next;
        Ok(())
    }
}

/// Thread-safe atomic store for `<data_dir>/desktop_prefs.json`.
pub(crate) struct DesktopPrefsStore {
    path: PathBuf,
    prefs: RwLock<DesktopPrefs>,
}

impl DesktopPrefsStore {
    pub(crate) fn open(data_dir: impl AsRef<Path>) -> Self {
        let path = data_dir.as_ref().join(DESKTOP_PREFS_FILENAME);
        let loaded = Self::load_from_disk(&path);
        Self {
            path,
            prefs: RwLock::new(loaded),
        }
    }

    fn load_from_disk(path: &Path) -> DesktopPrefs {
        if !path.exists() {
            return DesktopPrefs::default();
        }
        let raw = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "Failed to read desktop_prefs.json; falling back to defaults"
                );
                return DesktopPrefs::default();
            }
        };

        // First try direct typed deserialization; also support flat legacy proxy fields if present.
        let mut prefs = match serde_json::from_str::<DesktopPrefs>(&raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                tracing::warn!(
                    path = %path.display(),
                    error = %err,
                    "Failed to parse desktop_prefs.json; falling back to defaults"
                );
                return DesktopPrefs::default();
            }
        };

        if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw) {
            if !map.contains_key("proxy_config") {
                if let Some(proto_val) = map.get("proxy_protocol") {
                    if let Ok(proto) = serde_json::from_value::<ProxyProtocol>(proto_val.clone()) {
                        prefs.proxy_config.protocol = proto;
                    }
                }
                if let Some(host) = map.get("proxy_host").and_then(Value::as_str) {
                    prefs.proxy_config.host = host.trim().to_string();
                }
                if let Some(port) = map.get("proxy_port").and_then(Value::as_u64) {
                    if port > 0 && port <= u16::MAX as u64 {
                        prefs.proxy_config.port = Some(port as u16);
                    }
                }
            }
            if !map.contains_key("close_to_tray") {
                if let Some(action) = map.get("close_action").and_then(Value::as_str) {
                    if action == "exit" {
                        prefs.close_to_tray = false;
                    } else if action == "hide_to_tray" {
                        prefs.close_to_tray = true;
                    }
                }
            }
        }

        if validate_receive_dir_string(&prefs.file_receive_dir).is_err() {
            prefs.file_receive_dir = default_receive_dir();
        }
        if validate_theme(&prefs.theme).is_err() {
            prefs.theme = default_theme();
        }
        prefs
    }

    pub(crate) fn get(&self) -> DesktopPrefs {
        self.prefs
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub(crate) fn update_patch(&self, patch: &Value) -> Result<DesktopPrefs, String> {
        let mut guard = self.prefs.write().unwrap_or_else(|e| e.into_inner());
        let mut candidate = guard.clone();
        candidate.apply_patch(patch)?;
        write_json_atomic(&self.path, &candidate, false)?;
        *guard = candidate.clone();
        Ok(candidate)
    }

    pub(crate) fn update_assist_config(
        &self,
        allow_assist: bool,
        code_mode: AssistCodeMode,
    ) -> Result<DesktopPrefs, String> {
        let mut guard = self.prefs.write().unwrap_or_else(|e| e.into_inner());
        let mut candidate = guard.clone();
        candidate.allow_assist = allow_assist;
        candidate.assist_code_mode = code_mode;
        write_json_atomic(&self.path, &candidate, false)?;
        *guard = candidate.clone();
        Ok(candidate)
    }
}

/// Public client lock status matching `ClientLockStatus` in `apps/desktop/src/types.ts`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ClientLockStatus {
    pub(crate) enabled: bool,
    pub(crate) locked: bool,
    #[serde(default)]
    pub(crate) corrupted: bool,
    pub(crate) algorithm: String,
    pub(crate) updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedClientLock {
    version: u32,
    algorithm: String,
    password_hash: String,
    #[serde(default)]
    locked: bool,
    updated_at: DateTime<Utc>,
}

enum LoadedLockRecord {
    Unconfigured,
    Valid(PersistedClientLock),
    Corrupted(String),
}

struct ClientLockInner {
    record: Option<PersistedClientLock>,
    corrupted: bool,
    corruption_reason: Option<String>,
    failed_attempts: u32,
    cooldown_until: Option<Instant>,
}

/// Argon2id client lock password store persisted atomically in `<data_dir>/client_lock.json`.
///
/// Uses Argon2id v0x13 with OWASP-recommended parameters (19 MiB memory, 2 iterations, 1 lane)
/// and fresh per-password CSPRNG salts (`OsRng`). Plaintext passwords are never stored.
///
/// Security invariants (C16 & I17):
/// - Any existing `client_lock.json` that cannot be stat'd, read, parsed, or validated as a
///   complete Argon2id PHC record fails CLOSED (`enabled: true, locked: true, corrupted: true`)
///   and NEVER degrades to unlocked/unconfigured.
/// - All state transitions (`set_password`, `verify`, `lock_now`, `clear`) are serialized under
///   a single `Mutex<ClientLockInner>` held across cooldown checks, Argon2id verification,
///   failed-attempt accounting, atomic disk replacement, and in-memory state commits.
pub(crate) struct ClientLockStore {
    path: PathBuf,
    inner: Mutex<ClientLockInner>,
}

fn build_argon2id() -> Result<Argon2<'static>, String> {
    let params = Params::new(19 * 1024, 2, 1, None)
        .map_err(|err| format!("初始化 Argon2id 参数失败: {err}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn validate_lock_password(password: &str) -> Result<(), String> {
    if password.trim().is_empty() {
        return Err("锁定密码不能为空".to_string());
    }
    let char_len = password.chars().count();
    if char_len < CLIENT_LOCK_MIN_PASSWORD_LEN {
        return Err(format!(
            "锁定密码长度至少需要 {CLIENT_LOCK_MIN_PASSWORD_LEN} 位"
        ));
    }
    if char_len > CLIENT_LOCK_MAX_PASSWORD_LEN {
        return Err(format!(
            "锁定密码长度不能超过 {CLIENT_LOCK_MAX_PASSWORD_LEN} 位"
        ));
    }
    Ok(())
}

fn is_valid_argon2id_phc(phc: &str) -> bool {
    if !phc.starts_with("$argon2id$") {
        return false;
    }
    let Ok(parsed) = PasswordHash::new(phc) else {
        return false;
    };
    parsed.algorithm.as_str() == "argon2id"
        && parsed.salt.is_some()
        && parsed.hash.is_some()
        && Params::try_from(&parsed).is_ok()
}

impl ClientLockStore {
    pub(crate) fn open(data_dir: impl AsRef<Path>) -> Self {
        let path = data_dir.as_ref().join(CLIENT_LOCK_FILENAME);
        let (record, corrupted, corruption_reason) = match Self::load_record(&path) {
            LoadedLockRecord::Unconfigured => (None, false, None),
            LoadedLockRecord::Valid(rec) => (Some(rec), false, None),
            LoadedLockRecord::Corrupted(reason) => (None, true, Some(reason)),
        };
        Self {
            path,
            inner: Mutex::new(ClientLockInner {
                record,
                corrupted,
                corruption_reason,
                failed_attempts: 0,
                cooldown_until: None,
            }),
        }
    }

    fn load_record(path: &Path) -> LoadedLockRecord {
        match fs::symlink_metadata(path) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return LoadedLockRecord::Unconfigured;
            }
            Err(err) => {
                tracing::error!(
                    path = %path.display(),
                    error = %err,
                    "Failed to stat client_lock.json; failing closed as corrupted/locked"
                );
                return LoadedLockRecord::Corrupted(format!("无法访问客户端锁文件: {err}"));
            }
            Ok(meta) => {
                if !meta.is_file() {
                    tracing::error!(
                        path = %path.display(),
                        "client_lock.json is not a regular file; failing closed as corrupted/locked"
                    );
                    return LoadedLockRecord::Corrupted(
                        "客户端锁文件不是常规文件".to_string(),
                    );
                }
            }
        }

        let raw = match fs::read_to_string(path) {
            Ok(content) => content,
            Err(err) => {
                tracing::error!(
                    path = %path.display(),
                    error = %err,
                    "Failed to read client_lock.json; failing closed as corrupted/locked"
                );
                return LoadedLockRecord::Corrupted(format!("读取客户端锁文件失败: {err}"));
            }
        };

        let rec = match serde_json::from_str::<PersistedClientLock>(&raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                tracing::error!(
                    path = %path.display(),
                    error = %err,
                    "Failed to parse client_lock.json; failing closed as corrupted/locked"
                );
                return LoadedLockRecord::Corrupted(format!("解析客户端锁文件 JSON 失败: {err}"));
            }
        };

        if rec.version != CLIENT_LOCK_SCHEMA_VERSION {
            tracing::error!(
                path = %path.display(),
                version = rec.version,
                "Unsupported client_lock.json schema version; failing closed as corrupted/locked"
            );
            return LoadedLockRecord::Corrupted(format!(
                "不支持的客户端锁文件版本: {}",
                rec.version
            ));
        }

        if rec.algorithm != "argon2id" {
            tracing::error!(
                path = %path.display(),
                algorithm = %rec.algorithm,
                "Unknown client_lock.json hash algorithm; failing closed as corrupted/locked"
            );
            return LoadedLockRecord::Corrupted(format!(
                "不支持的客户端锁哈希算法: {}",
                rec.algorithm
            ));
        }

        // Reject non-Argon2id or malformed/incomplete PHC strings fail-closed.
        if !is_valid_argon2id_phc(&rec.password_hash) {
            tracing::error!(
                path = %path.display(),
                "Invalid Argon2id PHC hash in client_lock.json; failing closed as corrupted/locked"
            );
            return LoadedLockRecord::Corrupted(
                "客户端锁文件中的 Argon2id PHC 哈希无效或已损坏".to_string(),
            );
        }

        LoadedLockRecord::Valid(rec)
    }

    fn status_from_inner(inner: &ClientLockInner) -> ClientLockStatus {
        if inner.corrupted {
            return ClientLockStatus {
                enabled: true,
                locked: true,
                corrupted: true,
                algorithm: "argon2id".to_string(),
                updated_at: None,
            };
        }
        match inner.record.as_ref() {
            Some(r) => ClientLockStatus {
                enabled: true,
                locked: r.locked,
                corrupted: false,
                algorithm: "argon2id".to_string(),
                updated_at: Some(r.updated_at),
            },
            None => ClientLockStatus {
                enabled: false,
                locked: false,
                corrupted: false,
                algorithm: "none".to_string(),
                updated_at: None,
            },
        }
    }

    fn corrupted_error(inner: &ClientLockInner) -> String {
        match inner.corruption_reason.as_deref() {
            Some(detail) if !detail.is_empty() => format!(
                "客户端锁定状态文件损坏（{detail}），已按安全策略保持锁定，请先修复或重置本地锁定状态"
            ),
            _ => "客户端锁定状态文件损坏，已按安全策略保持锁定，请先修复或重置本地锁定状态"
                .to_string(),
        }
    }

    fn check_cooldown(inner: &ClientLockInner) -> Result<(), String> {
        if let Some(until) = inner.cooldown_until {
            let now = Instant::now();
            if now < until {
                let remaining = until.saturating_duration_since(now).as_secs().max(1);
                return Err(format!(
                    "锁定密码错误次数过多，请 {remaining} 秒后再试"
                ));
            }
        }
        Ok(())
    }

    fn record_failed_attempt(inner: &mut ClientLockInner) {
        inner.failed_attempts = inner.failed_attempts.saturating_add(1);
        if inner.failed_attempts >= CLIENT_LOCK_MAX_FAILED_ATTEMPTS {
            inner.cooldown_until =
                Some(Instant::now() + Duration::from_secs(CLIENT_LOCK_COOLDOWN_SECS));
            inner.failed_attempts = 0;
        }
    }

    fn verify_hash(password: &str, phc_hash: &str) -> Result<bool, String> {
        if !is_valid_argon2id_phc(phc_hash) {
            return Err("本地客户端锁密码哈希损坏或算法不受支持".to_string());
        }
        let parsed = PasswordHash::new(phc_hash)
            .map_err(|err| format!("本地客户端锁密码哈希损坏: {err}"))?;
        let argon2 = build_argon2id()?;
        Ok(argon2.verify_password(password.as_bytes(), &parsed).is_ok())
    }

    pub(crate) fn status(&self) -> ClientLockStatus {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        Self::status_from_inner(&guard)
    }

    /// Central Rust-side lock guard invoked before sensitive desktop IPC operations.
    pub(crate) fn require_unlocked(&self) -> Result<(), String> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.corrupted {
            return Err(Self::corrupted_error(&guard));
        }
        if guard.record.as_ref().is_some_and(|r| r.locked) {
            return Err("客户端当前已锁定，请先输入锁定密码解锁后再执行该操作".to_string());
        }
        Ok(())
    }

    /// Sets or updates the Argon2id client lock password (serialized; refuses overwrite while
    /// locked or corrupted).
    pub(crate) fn set_password(&self, password: &str) -> Result<ClientLockStatus, String> {
        validate_lock_password(password)?;
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.corrupted {
            return Err(Self::corrupted_error(&guard));
        }
        if guard.record.as_ref().is_some_and(|r| r.locked) {
            return Err("客户端当前处于锁定状态，请先输入原密码解锁后再修改锁定密码".to_string());
        }

        let argon2 = build_argon2id()?;
        let salt = SaltString::generate(&mut OsRng);
        let phc = argon2
            .hash_password(password.as_bytes(), &salt)
            .map_err(|err| format!("计算 Argon2id 密码哈希失败: {err}"))?
            .to_string();

        let record = PersistedClientLock {
            version: CLIENT_LOCK_SCHEMA_VERSION,
            algorithm: "argon2id".to_string(),
            password_hash: phc,
            locked: false,
            updated_at: Utc::now(),
        };

        write_json_atomic(&self.path, &record, true)?;
        guard.record = Some(record);
        guard.corrupted = false;
        guard.corruption_reason = None;
        guard.failed_attempts = 0;
        guard.cooldown_until = None;
        Ok(Self::status_from_inner(&guard))
    }

    /// Verifies `password` in constant time against the persisted Argon2id hash and unlocks on
    /// success (fully serialized across cooldown check, Argon2id verification, atomic write, and
    /// in-memory record update).
    pub(crate) fn verify(&self, password: &str) -> Result<bool, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.corrupted {
            return Err(Self::corrupted_error(&guard));
        }
        Self::check_cooldown(&guard)?;
        let Some(ref rec) = guard.record else {
            return Err("尚未设置客户端锁定密码".to_string());
        };
        let phc = rec.password_hash.clone();

        let matched = Self::verify_hash(password, &phc)?;
        if matched {
            if let Some(ref existing) = guard.record {
                if existing.locked {
                    let mut unlocked = existing.clone();
                    unlocked.locked = false;
                    unlocked.updated_at = Utc::now();
                    write_json_atomic(&self.path, &unlocked, true)?;
                    guard.record = Some(unlocked);
                }
            }
            guard.failed_attempts = 0;
            guard.cooldown_until = None;
            Ok(true)
        } else {
            Self::record_failed_attempt(&mut guard);
            Ok(false)
        }
    }

    /// Immediately locks the client if a lock password is configured (refuses to overwrite
    /// corrupted state).
    pub(crate) fn lock_now(&self) -> Result<ClientLockStatus, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.corrupted {
            return Err(Self::corrupted_error(&guard));
        }
        let Some(ref existing) = guard.record else {
            return Err("尚未设置客户端锁定密码，请先设置后再锁定".to_string());
        };
        let mut locked = existing.clone();
        locked.locked = true;
        locked.updated_at = Utc::now();
        write_json_atomic(&self.path, &locked, true)?;
        guard.record = Some(locked);
        Ok(Self::status_from_inner(&guard))
    }

    /// Verifies `current_password` before removing the client lock password hash from disk
    /// (fully serialized so stale passwords can never clear a concurrently updated password).
    pub(crate) fn clear(&self, current_password: &str) -> Result<ClientLockStatus, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.corrupted {
            return Err(Self::corrupted_error(&guard));
        }
        Self::check_cooldown(&guard)?;
        let Some(ref rec) = guard.record else {
            return Ok(Self::status_from_inner(&guard));
        };
        let phc = rec.password_hash.clone();

        let matched = Self::verify_hash(current_password, &phc)?;
        if !matched {
            Self::record_failed_attempt(&mut guard);
            return Err("当前锁定密码不正确，无法清除客户端锁定".to_string());
        }

        match fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("删除客户端锁文件失败: {err}")),
        }
        guard.record = None;
        guard.failed_attempts = 0;
        guard.cooldown_until = None;
        Ok(Self::status_from_inner(&guard))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tray_lifecycle::read_close_to_tray_preference;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("lp-prefs-{tag}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn desktop_prefs_atomic_roundtrip_and_tray_close_to_tray_compat() {
        let dir = temp_dir("roundtrip");
        let store = DesktopPrefsStore::open(&dir);

        let initial = store.get();
        assert_eq!(initial.theme, "light");
        assert!(initial.close_to_tray);
        assert!(initial.drag_drop_float_enabled);

        // Update using both brief canonical keys and frontend DesktopPreferences aliases.
        let updated = store
            .update_patch(&json!({
                "theme": "dark",
                "close_to_tray": false,
                "launch_at_login": true,
                "allow_wol": false,
                "prevent_sleep_when_hosted": false,
                "auto_update": false,
                "drag_drop_float_enabled": false,
                "paste_detect_device_id": true,
                "file_receive_dir": "~/Downloads/CustomDrop",
                "proxy_config": {
                    "protocol": "socks5",
                    "host": "127.0.0.1",
                    "port": 7890
                },
                "allow_assist": false,
                "assist_code_mode": "manual_only"
            }))
            .expect("patch should apply");

        assert_eq!(updated.theme, "dark");
        assert!(!updated.close_to_tray);
        assert!(updated.launch_at_login);
        assert!(!updated.drag_drop_float_enabled);
        assert!(updated.paste_detect_device_id);
        assert_eq!(updated.file_receive_dir, "~/Downloads/CustomDrop");
        assert_eq!(updated.proxy_config.protocol, ProxyProtocol::Socks5);
        assert_eq!(updated.proxy_config.port, Some(7890));
        assert_eq!(updated.assist_code_mode, AssistCodeMode::ManualOnly);

        // Must share the exact `close_to_tray` key with `tray_lifecycle.rs`.
        assert_eq!(read_close_to_tray_preference(&dir), Some(false));

        // IPC value includes both frontend and canonical keys cleanly.
        let ipc = updated.to_ipc_value();
        assert_eq!(ipc["close_action"], "exit");
        assert_eq!(ipc["close_to_tray"], false);
        assert_eq!(ipc["auto_start"], true);
        assert_eq!(ipc["launch_at_login"], true);
        assert_eq!(ipc["drag_file_send_float"], false);
        assert_eq!(ipc["drag_drop_float_enabled"], false);
        assert_eq!(ipc["receive_dir"], "~/Downloads/CustomDrop");
        assert_eq!(ipc["proxy_protocol"], "socks5");
        assert_eq!(ipc["proxy_port"], 7890);

        // Re-open from disk and verify durability + frontend alias patch.
        let reopened = DesktopPrefsStore::open(&dir);
        assert_eq!(reopened.get(), updated);

        let via_alias = reopened
            .update_patch(&json!({
                "close_action": "hide_to_tray",
                "drag_file_send_float": true,
                "receive_dir": "~/Downloads/LinkPulse"
            }))
            .expect("frontend alias patch should apply");
        assert!(via_alias.close_to_tray);
        assert!(via_alias.drag_drop_float_enabled);
        assert_eq!(read_close_to_tray_preference(&dir), Some(true));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_prefs_rejects_invalid_theme_proxy_and_traversal_receive_dir() {
        let dir = temp_dir("validation");
        let store = DesktopPrefsStore::open(&dir);

        assert!(store.update_patch(&json!({ "theme": "neon" })).is_err());
        assert!(store
            .update_patch(&json!({ "file_receive_dir": "~/Downloads/../../etc" }))
            .is_err());
        assert!(store
            .update_patch(&json!({ "receive_dir": "..\\secret" }))
            .is_err());
        assert!(store
            .update_patch(&json!({ "proxy_protocol": "http", "proxy_port": 0 }))
            .is_err());
        assert!(store
            .update_patch(&json!({ "proxy_protocol": "http", "proxy_host": "", "proxy_port": 8080 }))
            .is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_lock_argon2id_hash_never_stores_plaintext_and_rejects_wrong_password() {
        let dir = temp_dir("argon2");
        let store = ClientLockStore::open(&dir);

        // Initially disabled; locking without password must fail.
        let initial = store.status();
        assert!(!initial.enabled);
        assert!(!initial.locked);
        assert_eq!(initial.algorithm, "none");
        assert!(store.lock_now().is_err());

        // Short password rejected.
        assert!(store.set_password("123").is_err());

        let secret = "Lp#2026!Secret";
        let set_status = store.set_password(secret).expect("set lock password");
        assert!(set_status.enabled);
        assert!(!set_status.locked);
        assert_eq!(set_status.algorithm, "argon2id");

        // Inspect on-disk JSON: MUST contain Argon2id PHC string and NEVER plaintext password.
        let raw_disk = fs::read_to_string(dir.join(CLIENT_LOCK_FILENAME)).expect("read lock file");
        assert!(raw_disk.contains("$argon2id$v=19$"));
        assert!(!raw_disk.contains(secret));

        // Setting same password again yields a distinct random salt.
        let first_hash = raw_disk.clone();
        store.set_password(secret).expect("re-hash password");
        let second_hash =
            fs::read_to_string(dir.join(CLIENT_LOCK_FILENAME)).expect("read second lock file");
        assert_ne!(first_hash, second_hash);

        // Lock now persists across restarts and blocks overwriting password while locked.
        let locked = store.lock_now().expect("lock now");
        assert!(locked.locked);
        assert!(store.set_password("another-pass").is_err());

        let reopened = ClientLockStore::open(&dir);
        assert!(reopened.status().enabled);
        assert!(reopened.status().locked);

        // Wrong password must fail and stay locked; clear with wrong password must fail.
        assert!(!reopened.verify("wrong-pass").expect("verify wrong"));
        assert!(reopened.status().locked);
        assert!(reopened.clear("wrong-pass").is_err());
        assert!(reopened.status().enabled);

        // Correct password unlocks.
        assert!(reopened.verify(secret).expect("verify correct"));
        assert!(!reopened.status().locked);

        // Clear with correct current password removes file and disables lock.
        let cleared = reopened.clear(secret).expect("clear with correct password");
        assert!(!cleared.enabled);
        assert!(!cleared.locked);
        assert_eq!(cleared.algorithm, "none");
        assert!(!dir.join(CLIENT_LOCK_FILENAME).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_lock_corrupted_or_invalid_file_fails_closed_locked() {
        let cases: &[(&str, &str)] = &[
            ("invalid-json", "{not valid json"),
            (
                "unknown-algorithm",
                r#"{"version":1,"algorithm":"sha256","password_hash":"$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","locked":false,"updated_at":"2026-12-27T00:00:00Z"}"#,
            ),
            (
                "invalid-phc",
                r#"{"version":1,"algorithm":"argon2id","password_hash":"$argon2id$corrupted-phc","locked":false,"updated_at":"2026-12-27T00:00:00Z"}"#,
            ),
            (
                "incomplete-phc-no-hash",
                r#"{"version":1,"algorithm":"argon2id","password_hash":"$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0","locked":false,"updated_at":"2026-12-27T00:00:00Z"}"#,
            ),
            (
                "wrong-phc-alg",
                r#"{"version":1,"algorithm":"argon2id","password_hash":"$argon2i$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","locked":false,"updated_at":"2026-12-27T00:00:00Z"}"#,
            ),
            (
                "unsupported-version",
                r#"{"version":99,"algorithm":"argon2id","password_hash":"$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","locked":false,"updated_at":"2026-12-27T00:00:00Z"}"#,
            ),
        ];

        for (tag, payload) in cases {
            let dir = temp_dir(&format!("corrupt-{tag}"));
            fs::write(dir.join(CLIENT_LOCK_FILENAME), payload).expect("write corrupt lock file");

            let store = ClientLockStore::open(&dir);
            let status = store.status();
            assert_eq!(
                status,
                ClientLockStatus {
                    enabled: true,
                    locked: true,
                    corrupted: true,
                    algorithm: "argon2id".to_string(),
                    updated_at: None,
                },
                "case `{tag}` must fail closed as corrupted & locked"
            );
            assert!(
                store.require_unlocked().is_err(),
                "case `{tag}` must fail require_unlocked"
            );
            assert!(
                store.verify("anything").is_err(),
                "case `{tag}` must reject verify"
            );
            assert!(
                store.set_password("NewPass123").is_err(),
                "case `{tag}` must refuse set_password overwrite"
            );
            assert!(
                store.clear("anything").is_err(),
                "case `{tag}` must refuse clear"
            );
            assert!(
                store.lock_now().is_err(),
                "case `{tag}` must refuse lock_now overwrite"
            );
            assert!(store.status().corrupted && store.status().locked);

            let _ = fs::remove_dir_all(&dir);
        }

        // Directory at client_lock.json path (unreadable regular file) must also fail closed.
        let dir = temp_dir("corrupt-dir");
        fs::create_dir_all(dir.join(CLIENT_LOCK_FILENAME)).expect("create blocking dir");
        let store = ClientLockStore::open(&dir);
        assert!(store.status().corrupted);
        assert!(store.status().locked);
        assert!(store.status().enabled);
        assert_eq!(store.status().algorithm, "argon2id");
        assert!(store.status().updated_at.is_none());
        assert!(store.require_unlocked().is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_bytes_atomic_preserves_previous_file_on_replacement_failure() {
        let dir = temp_dir("atomic-preserve");
        let target = dir.join("state.json");
        let original = br#"{"version":1,"status":"good"}"#;
        write_bytes_atomic(&target, original, true).expect("initial atomic write");
        assert_eq!(fs::read(&target).expect("read original"), original);

        // Simulated replacement failure MUST preserve `target` intact and remove the temp file.
        let err = write_bytes_atomic_with_replacer(
            &target,
            br#"{"version":2,"status":"replacement"}"#,
            true,
            |_tmp, _dst| Err(std::io::Error::other("simulated atomic replace failure")),
        )
        .expect_err("simulated failure must propagate");
        assert!(err.contains("原子替换持久化文件失败"));
        assert_eq!(
            fs::read(&target).expect("original file must remain untouched"),
            original
        );
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "temp files must be cleaned up on failure");

        // On Windows, holding an exclusive non-shared handle causes MoveFileExW to fail
        // without ever deleting `target`.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let _exclusive_handle = fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&target)
                .expect("open target with exclusive share_mode(0)");
            let os_err = write_json_atomic(&target, &json!({ "version": 3 }), true)
                .expect_err("MoveFileExW against exclusive handle must fail");
            assert!(os_err.contains("原子替换持久化文件失败"));
            drop(_exclusive_handle);
            assert_eq!(
                fs::read(&target).expect("original file must survive OS replace failure"),
                original
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn client_lock_serializes_concurrent_set_verify_and_clear_operations() {
        use std::sync::{Arc, Barrier};

        // 1. Concurrent `set_password("pass-B")` vs `clear("pass-A")`:
        //    Serialization guarantees `clear("pass-A")` can NEVER wipe the newly set `"pass-B"`.
        for round in 0..4 {
            let dir = temp_dir(&format!("concurrent-clear-{round}"));
            let store = Arc::new(ClientLockStore::open(&dir));
            store.set_password("pass-A-1234").expect("seed pass-A");

            let barrier = Arc::new(Barrier::new(2));
            let s1 = Arc::clone(&store);
            let b1 = Arc::clone(&barrier);
            let t_set = std::thread::spawn(move || {
                b1.wait();
                s1.set_password("pass-B-5678")
            });

            let s2 = Arc::clone(&store);
            let b2 = Arc::clone(&barrier);
            let t_clear = std::thread::spawn(move || {
                b2.wait();
                s2.clear("pass-A-1234")
            });

            let set_res = t_set.join().expect("set thread");
            let clear_res = t_clear.join().expect("clear thread");

            // In EVERY valid serial schedule:
            // - Schedule 1 (set then clear): set=Ok, clear=Err (pass-A stale), final lock has pass-B.
            // - Schedule 2 (clear then set): clear=Ok, set=Ok, final lock has pass-B.
            // NEVER can pass-B be cleared by stale pass-A!
            assert!(set_res.is_ok(), "set_password must succeed: {set_res:?}");
            let st = store.status();
            assert!(
                st.enabled && !st.corrupted,
                "newly set pass-B must remain active (clear_res={clear_res:?})"
            );
            assert!(
                store.verify("pass-B-5678").expect("verify pass-B"),
                "pass-B must verify cleanly after concurrent clear(pass-A)"
            );
            assert!(
                !store.verify("pass-A-1234").expect("verify stale pass-A"),
                "stale pass-A must NOT verify"
            );

            let _ = fs::remove_dir_all(&dir);
        }

        // 2. Concurrent wrong-password verifications accurately enforce cooldown with no lost increments.
        let dir = temp_dir("concurrent-cooldown");
        let store = Arc::new(ClientLockStore::open(&dir));
        store.set_password("Correct#99").expect("seed password");
        store.lock_now().expect("lock store");

        let total_threads = CLIENT_LOCK_MAX_FAILED_ATTEMPTS as usize + 1;
        let barrier = Arc::new(Barrier::new(total_threads));
        let handles: Vec<_> = (0..total_threads)
            .map(|_| {
                let s = Arc::clone(&store);
                let b = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    b.wait();
                    s.verify("Wrong#00")
                })
            })
            .collect();

        let mut false_count = 0usize;
        let mut cooldown_err_count = 0usize;
        for h in handles {
            match h.join().expect("verify thread") {
                Ok(false) => false_count += 1,
                Err(msg) if msg.contains("错误次数过多") => cooldown_err_count += 1,
                other => panic!("unexpected concurrent verify result: {other:?}"),
            }
        }
        assert_eq!(
            false_count, CLIENT_LOCK_MAX_FAILED_ATTEMPTS as usize,
            "exactly max failed attempts should execute before cooldown engages"
        );
        assert_eq!(
            cooldown_err_count, 1,
            "the 6th concurrent attempt must hit cooldown"
        );
        assert!(store.status().locked);

        let _ = fs::remove_dir_all(&dir);
    }
}
