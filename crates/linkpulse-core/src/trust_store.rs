use std::{
    collections::HashMap,
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, RwLock},
};

use chrono::{DateTime, Utc};
use linkpulse_proto::{
    DeviceOs, LinkPulsePermission, RemoteAuthPolicy, SessionPermission, ToolPermission,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

const TRUST_STORE_FILENAME: &str = "linkpulse_trust.json";
const SECRET_VAULT_FILENAME: &str = "linkpulse_secrets.json";
const TRUST_SCHEMA_VERSION: u32 = 1;

fn default_trust_schema_version() -> u32 {
    TRUST_SCHEMA_VERSION
}

#[derive(Debug, Error)]
pub enum TrustStoreError {
    #[error("invalid PEM input: {0}")]
    InvalidPem(String),
    #[error("invalid ASN.1 DER X.509 structure: {0}")]
    InvalidDer(String),
    #[error("trust store I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("trust store serialization error: {0}")]
    Serialization(String),
    #[error("secret vault error: {0}")]
    Vault(String),
}

/// Provenance recording how a peer entered the local trust store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustOrigin {
    /// Approved interactively on the host screen via 6-digit SAS verification.
    LanInteractive,
    /// Paired via host-generated 6-digit trust code or QR URI.
    LanOtpQr,
    /// Auto-trusted via verified same-account assertion from the Control Server.
    SameAccount,
}

/// Trusted remote host record persisted on the controller side (used for SPKI pinning & offline WOL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedHostRecord {
    pub device_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub spki_sha256: String,
    /// Optional verified SPKI SHA-256 of the host's `:48184` media streaming engine when it uses
    /// a separate certificate from the `:48191` TLS 1.3 pairing/business bus (`spki_sha256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_spki_sha256: Option<String>,
    pub origin: TrustOrigin,
    #[serde(default)]
    pub last_known_addr: Option<String>,
    #[serde(default)]
    pub stream_http_port: Option<u16>,
    #[serde(default)]
    pub stream_https_port: Option<u16>,
    #[serde(default)]
    pub lan_ctrl_port: Option<u16>,
    #[serde(default)]
    pub mac_address: Option<String>,
    #[serde(default)]
    pub account_id: Option<String>,
    pub trusted_at: DateTime<Utc>,
    #[serde(default)]
    pub last_connected_at: Option<DateTime<Utc>>,
}

impl TrustedHostRecord {
    /// Returns the verified SPKI SHA-256 to pin on `:48184` media HTTPS mTLS connections:
    /// prefers `media_spki_sha256` on split-cert desktop hosts and falls back to `spki_sha256`
    /// for single-cert hosts or legacy trust records.
    pub fn effective_media_spki(&self) -> &str {
        self.media_spki_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(self.spki_sha256.as_str())
    }
}

/// Trusted remote controller record persisted on the host side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedControllerRecord {
    pub client_device_id: String,
    pub client_name: String,
    pub client_os: DeviceOs,
    pub client_spki_sha256: String,
    #[serde(default)]
    pub engine_client_uuid: Option<String>,
    pub permission: LinkPulsePermission,
    #[serde(default)]
    pub always_use_virtual_display: bool,
    pub origin: TrustOrigin,
    #[serde(default)]
    pub account_id: Option<String>,
    pub trusted_at: DateTime<Utc>,
    #[serde(default)]
    pub last_seen_at: Option<DateTime<Utc>>,
}

impl TrustedControllerRecord {
    /// Projects this controller's persisted media permission and explicit ordinary-user
    /// [`ToolPermission`] cap into a fail-closed [`SessionPermission`] ceiling.
    pub const fn session_permission_cap(&self, tool_permission: ToolPermission) -> SessionPermission {
        let view = self.permission.view;
        let input = view && self.permission.has_any_input();
        SessionPermission {
            view,
            input,
            tools: tool_permission,
        }
    }
}

/// Serializable root document persisted atomically to `linkpulse_trust.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustStoreSnapshot {
    #[serde(default = "default_trust_schema_version")]
    pub version: u32,
    #[serde(default)]
    pub auth_policy: RemoteAuthPolicy,
    #[serde(default)]
    pub trusted_hosts: HashMap<String, TrustedHostRecord>,
    #[serde(default)]
    pub trusted_controllers: HashMap<String, TrustedControllerRecord>,
    /// Persisted ordinary-user host tool permission ceilings keyed by controller `spki_sha256`.
    ///
    /// Legacy v1 `linkpulse_trust.json` snapshots omit this map and deserialize empty, defaulting
    /// every tool capability to `false` (fail-closed against privilege escalation).
    #[serde(default)]
    pub controller_tool_permissions: HashMap<String, ToolPermission>,
}

impl Default for TrustStoreSnapshot {
    fn default() -> Self {
        Self {
            version: TRUST_SCHEMA_VERSION,
            auth_policy: RemoteAuthPolicy::default(),
            trusted_hosts: HashMap::new(),
            trusted_controllers: HashMap::new(),
            controller_tool_permissions: HashMap::new(),
        }
    }
}

/// Thread-safe, atomically persisted trust store backed by `linkpulse_trust.json`.
///
/// Writers serialize on `write_mutex`, clone-and-mutate a Copy-on-Write snapshot, perform atomic
/// disk persistence completely outside `state: RwLock<...>`, and swap the new snapshot into RAM
/// only after disk persistence succeeds (zero reader stalls during `sync_all` and zero RAM drift
/// on disk failure).
pub struct TrustStore {
    path: PathBuf,
    write_mutex: Mutex<()>,
    state: RwLock<TrustStoreSnapshot>,
}

impl TrustStore {
    /// Opens an existing `linkpulse_trust.json` inside `data_dir` or initializes a clean store.
    pub fn open(data_dir: impl AsRef<Path>) -> Result<Self, TrustStoreError> {
        let path = data_dir.as_ref().join(TRUST_STORE_FILENAME);
        let snapshot = if path.exists() {
            let raw = fs::read_to_string(&path)?;
            serde_json::from_str::<TrustStoreSnapshot>(&raw)
                .map_err(|err| TrustStoreError::Serialization(err.to_string()))?
        } else {
            TrustStoreSnapshot::default()
        };

        Ok(Self {
            path,
            write_mutex: Mutex::new(()),
            state: RwLock::new(snapshot),
        })
    }

    fn mutate_and_persist<T, F>(&self, mutate: F) -> Result<T, TrustStoreError>
    where
        F: FnOnce(&mut TrustStoreSnapshot) -> Result<(bool, T), TrustStoreError>,
    {
        let _write_guard = self
            .write_mutex
            .lock()
            .map_err(|_| TrustStoreError::Vault("trust store write lock poisoned".to_string()))?;
        let mut next = self
            .state
            .read()
            .map_err(|_| TrustStoreError::Vault("trust store lock poisoned".to_string()))?
            .clone();
        let (changed, output) = mutate(&mut next)?;
        if changed {
            write_json_atomic(&self.path, &next)?;
            let mut state_guard = self
                .state
                .write()
                .map_err(|_| TrustStoreError::Vault("trust store lock poisoned".to_string()))?;
            *state_guard = next;
        }
        Ok(output)
    }

    /// Fail-closed Copy-on-Write persistence for security revocations (`P0-4`):
    /// performs disk I/O completely outside `state: RwLock<...>` (zero reader stall),
    /// always commits the revoked/narrowed state into RAM so a revoked controller cannot
    /// remain trusted in memory if disk persistence fails, and still propagates the I/O error.
    fn mutate_and_persist_fail_closed<T, F>(&self, mutate: F) -> Result<T, TrustStoreError>
    where
        F: FnOnce(&mut TrustStoreSnapshot) -> Result<(bool, T), TrustStoreError>,
    {
        let _write_guard = self
            .write_mutex
            .lock()
            .map_err(|_| TrustStoreError::Vault("trust store write lock poisoned".to_string()))?;
        let mut next = self
            .state
            .read()
            .map_err(|_| TrustStoreError::Vault("trust store lock poisoned".to_string()))?
            .clone();
        let (changed, output) = mutate(&mut next)?;
        if changed {
            let io_res = write_json_atomic(&self.path, &next);
            let mut state_guard = self
                .state
                .write()
                .map_err(|_| TrustStoreError::Vault("trust store lock poisoned".to_string()))?;
            *state_guard = next;
            drop(state_guard);
            io_res?;
        }
        Ok(output)
    }

    fn canonical_spki_key(spki_sha256: &str) -> String {
        let trimmed = spki_sha256.trim();
        if trimmed.is_empty() {
            return String::new();
        }
        let hex = trimmed
            .strip_prefix("spki-")
            .or_else(|| trimmed.strip_prefix("SPKI-"))
            .unwrap_or(trimmed);
        format!("spki-{}", hex.to_ascii_lowercase())
    }

    fn spki_matches(lhs: &str, rhs: &str) -> bool {
        let l = lhs.trim();
        let r = rhs.trim();
        if l.is_empty() || r.is_empty() {
            return false;
        }
        let lh = l
            .strip_prefix("spki-")
            .or_else(|| l.strip_prefix("SPKI-"))
            .unwrap_or(l);
        let rh = r
            .strip_prefix("spki-")
            .or_else(|| r.strip_prefix("SPKI-"))
            .unwrap_or(r);
        lh.eq_ignore_ascii_case(rh)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn snapshot(&self) -> TrustStoreSnapshot {
        self.state
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|e| e.into_inner().clone())
    }

    pub fn auth_policy(&self) -> RemoteAuthPolicy {
        self.state
            .read()
            .map(|g| g.auth_policy)
            .unwrap_or_else(|e| e.into_inner().auth_policy)
    }

    pub fn set_auth_policy(&self, policy: RemoteAuthPolicy) -> Result<(), TrustStoreError> {
        self.mutate_and_persist(|snap| {
            snap.auth_policy = policy;
            Ok((true, ()))
        })
    }

    pub fn list_hosts(&self) -> Vec<TrustedHostRecord> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<_> = guard.trusted_hosts.values().cloned().collect();
        list.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        list
    }

    pub fn get_host(&self, device_id: &str) -> Option<TrustedHostRecord> {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .trusted_hosts
            .get(device_id)
            .cloned()
    }

    pub fn get_host_by_spki(&self, spki_sha256: &str) -> Option<TrustedHostRecord> {
        self.state
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .trusted_hosts
            .values()
            .find(|r| Self::spki_matches(&r.spki_sha256, spki_sha256))
            .cloned()
    }

    pub fn upsert_host(&self, record: TrustedHostRecord) -> Result<(), TrustStoreError> {
        self.mutate_and_persist(|snap| {
            snap.trusted_hosts.insert(record.device_id.clone(), record);
            Ok((true, ()))
        })
    }

    pub fn remove_host(
        &self,
        device_id: &str,
    ) -> Result<Option<TrustedHostRecord>, TrustStoreError> {
        self.mutate_and_persist(|snap| {
            let removed = snap.trusted_hosts.remove(device_id);
            Ok((removed.is_some(), removed))
        })
    }

    pub fn list_controllers(&self) -> Vec<TrustedControllerRecord> {
        let guard = self
            .state
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let mut list: Vec<_> = guard.trusted_controllers.values().cloned().collect();
        list.sort_by(|a, b| a.client_spki_sha256.cmp(&b.client_spki_sha256));
        list
    }

    pub fn get_controller_by_spki(&self, spki_sha256: &str) -> Option<TrustedControllerRecord> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        let key = Self::resolve_controller_key(&guard.trusted_controllers, spki_sha256)?;
        guard.trusted_controllers.get(&key).cloned()
    }

    pub fn upsert_controller(
        &self,
        mut record: TrustedControllerRecord,
    ) -> Result<(), TrustStoreError> {
        self.mutate_and_persist(|snap| {
            let canonical = Self::canonical_spki_key(&record.client_spki_sha256);
            let key = if canonical.is_empty() {
                record.client_spki_sha256.clone()
            } else {
                record.client_spki_sha256 = canonical.clone();
                canonical
            };
            // Remove any non-canonical alias keys and migrate existing tool grants to canonical key.
            let stale_ctrl_keys: Vec<String> = snap
                .trusted_controllers
                .keys()
                .filter(|k| *k != &key && Self::spki_matches(k, &key))
                .cloned()
                .collect();
            for stale in stale_ctrl_keys {
                snap.trusted_controllers.remove(&stale);
            }
            let stale_tool_keys: Vec<String> = snap
                .controller_tool_permissions
                .keys()
                .filter(|k| *k != &key && Self::spki_matches(k, &key))
                .cloned()
                .collect();
            let mut migrated_perm = None;
            for stale in stale_tool_keys {
                if let Some(perm) = snap.controller_tool_permissions.remove(&stale) {
                    migrated_perm.get_or_insert(perm);
                }
            }
            if let Some(perm) = migrated_perm {
                snap.controller_tool_permissions
                    .entry(key.clone())
                    .or_insert(perm);
            }
            snap.trusted_controllers.insert(key, record);
            Ok((true, ()))
        })
    }

    /// Atomically persists a trusted controller alongside its explicit ordinary-user
    /// [`ToolPermission`] ceiling in a single `linkpulse_trust.json` write.
    pub fn upsert_controller_with_tools(
        &self,
        mut record: TrustedControllerRecord,
        tool_permission: ToolPermission,
    ) -> Result<(), TrustStoreError> {
        self.mutate_and_persist(|snap| {
            let canonical = Self::canonical_spki_key(&record.client_spki_sha256);
            let key = if canonical.is_empty() {
                record.client_spki_sha256.clone()
            } else {
                record.client_spki_sha256 = canonical.clone();
                canonical
            };
            let stale_ctrl_keys: Vec<String> = snap
                .trusted_controllers
                .keys()
                .filter(|k| *k != &key && Self::spki_matches(k, &key))
                .cloned()
                .collect();
            for stale in stale_ctrl_keys {
                snap.trusted_controllers.remove(&stale);
            }
            let stale_tool_keys: Vec<String> = snap
                .controller_tool_permissions
                .keys()
                .filter(|k| *k != &key && Self::spki_matches(k, &key))
                .cloned()
                .collect();
            for stale in stale_tool_keys {
                snap.controller_tool_permissions.remove(&stale);
            }
            snap.trusted_controllers.insert(key.clone(), record);
            snap.controller_tool_permissions
                .insert(key, tool_permission);
            Ok((true, ()))
        })
    }

    /// Resolves the canonical key stored in `trusted_controllers` for `spki_sha256` (exact or
    /// case-insensitive normalized `"spki-..."` match).
    fn resolve_controller_key(
        controllers: &HashMap<String, TrustedControllerRecord>,
        spki_sha256: &str,
    ) -> Option<String> {
        let trimmed = spki_sha256.trim();
        if trimmed.is_empty() {
            return None;
        }
        if controllers.contains_key(trimmed) {
            return Some(trimmed.to_string());
        }
        controllers
            .keys()
            .find(|k| Self::spki_matches(k, trimmed))
            .cloned()
    }

    /// Returns the persisted ordinary-user [`ToolPermission`] ceiling for `spki_sha256`.
    ///
    /// Fails closed to [`ToolPermission::none`] (all `false`) when the controller is unknown
    /// or was deserialized from a legacy snapshot without explicit tool grants.
    pub fn get_controller_tool_permission(&self, spki_sha256: &str) -> ToolPermission {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        let Some(key) = Self::resolve_controller_key(&guard.trusted_controllers, spki_sha256)
        else {
            return ToolPermission::none();
        };
        guard
            .controller_tool_permissions
            .get(&key)
            .or_else(|| {
                guard
                    .controller_tool_permissions
                    .iter()
                    .find(|(k, _)| Self::spki_matches(k, &key))
                    .map(|(_, perm)| perm)
            })
            .copied()
            .unwrap_or_else(ToolPermission::none)
    }

    /// Returns a snapshot of persisted ordinary-user [`ToolPermission`] consents keyed by
    /// canonical lowercase SPKI fingerprint (`spki-<64hex>`) for all currently trusted controllers
    /// so desktop settings hydrate faithfully across restarts (C03).
    pub fn list_controller_tool_permissions(&self) -> HashMap<String, ToolPermission> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        let mut out = HashMap::new();
        for (spki_key, rec) in &guard.trusted_controllers {
            let canonical = Self::canonical_spki_key(&rec.client_spki_sha256);
            if canonical.is_empty() {
                continue;
            }
            let perm = guard
                .controller_tool_permissions
                .get(spki_key)
                .or_else(|| guard.controller_tool_permissions.get(&canonical))
                .or_else(|| {
                    guard
                        .controller_tool_permissions
                        .iter()
                        .find(|(k, _)| Self::spki_matches(k, &canonical))
                        .map(|(_, p)| p)
                })
                .copied()
                .unwrap_or_else(ToolPermission::none);
            out.insert(canonical, perm);
        }
        out
    }

    /// Updates the persisted ordinary-user [`ToolPermission`] ceiling for an already trusted
    /// controller identified by `spki_sha256`.
    ///
    /// Never silently adds or grants tools to an untrusted controller.
    pub fn set_controller_tool_permission(
        &self,
        spki_sha256: &str,
        tool_permission: ToolPermission,
    ) -> Result<(), TrustStoreError> {
        let _ = self.grant_controller_tool_permission(spki_sha256, tool_permission)?;
        Ok(())
    }

    /// Explicitly provisions host-side ordinary-user [`ToolPermission`] consent for an already
    /// trusted controller identified by `spki_sha256`, persisting atomically to
    /// `linkpulse_trust.json` and returning the stored [`ToolPermission`].
    ///
    /// Fails closed if `spki_sha256` is not already in `trusted_controllers`.
    pub fn grant_controller_tool_permission(
        &self,
        spki_sha256: &str,
        tool_permission: ToolPermission,
    ) -> Result<ToolPermission, TrustStoreError> {
        self.mutate_and_persist(|snap| {
            let Some(key) = Self::resolve_controller_key(&snap.trusted_controllers, spki_sha256)
            else {
                return Err(TrustStoreError::Vault(format!(
                    "cannot update tool permissions for untrusted controller: {spki_sha256}"
                )));
            };
            snap.controller_tool_permissions
                .insert(key, tool_permission);
            Ok((true, tool_permission))
        })
    }

    /// Resets explicit ordinary-user [`ToolPermission`] consent for a trusted controller back to
    /// [`ToolPermission::none`] without removing its paired media trust record.
    pub fn revoke_controller_tool_permissions(
        &self,
        spki_sha256: &str,
    ) -> Result<(), TrustStoreError> {
        self.mutate_and_persist_fail_closed(|snap| {
            let Some(key) = Self::resolve_controller_key(&snap.trusted_controllers, spki_sha256)
            else {
                return Err(TrustStoreError::Vault(format!(
                    "cannot update tool permissions for untrusted controller: {spki_sha256}"
                )));
            };
            snap.controller_tool_permissions
                .insert(key, ToolPermission::none());
            Ok((true, ()))
        })
    }

    /// Computes the full [`SessionPermission`] ceiling (`media view/input + tool cap`) for a
    /// locally trusted controller, or `None` if `spki_sha256` is not trusted.
    pub fn controller_session_permission_cap(&self, spki_sha256: &str) -> Option<SessionPermission> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        let key = Self::resolve_controller_key(&guard.trusted_controllers, spki_sha256)?;
        let rec = guard.trusted_controllers.get(&key)?;
        let tools = guard
            .controller_tool_permissions
            .get(&key)
            .or_else(|| {
                guard
                    .controller_tool_permissions
                    .iter()
                    .find(|(k, _)| Self::spki_matches(k, &key))
                    .map(|(_, perm)| perm)
            })
            .copied()
            .unwrap_or_else(ToolPermission::none);
        Some(rec.session_permission_cap(tools))
    }

    pub fn remove_controller_by_spki(
        &self,
        spki_sha256: &str,
    ) -> Result<Option<TrustedControllerRecord>, TrustStoreError> {
        self.mutate_and_persist_fail_closed(|snap| {
            let mut removed_ctrl = None;
            if let Some(resolved_key) =
                Self::resolve_controller_key(&snap.trusted_controllers, spki_sha256)
            {
                removed_ctrl = snap.trusted_controllers.remove(&resolved_key);
            }
            let extra_ctrl_keys: Vec<String> = snap
                .trusted_controllers
                .keys()
                .filter(|k| Self::spki_matches(k, spki_sha256))
                .cloned()
                .collect();
            for k in extra_ctrl_keys {
                let extra = snap.trusted_controllers.remove(&k);
                if removed_ctrl.is_none() {
                    removed_ctrl = extra;
                }
            }

            let matching_tool_keys: Vec<String> = snap
                .controller_tool_permissions
                .keys()
                .filter(|k| Self::spki_matches(k, spki_sha256))
                .cloned()
                .collect();
            let mut removed_tools = false;
            for k in matching_tool_keys {
                if snap.controller_tool_permissions.remove(&k).is_some() {
                    removed_tools = true;
                }
            }

            Ok((removed_ctrl.is_some() || removed_tools, removed_ctrl))
        })
    }
}

/// Platform-extensible secret storage trait.
///
/// - Windows (`Track B2`): DPAPI (`CryptProtectData` / `CryptUnprotectData`)
/// - macOS (`Track C2`): `Security.framework` Keychain
/// - Tests only: [`InMemorySecretVault`] or explicit [`FileSecretVault::new_insecure_for_test`]
pub trait SecretVault: Send + Sync {
    fn get_secret(&self, key: &str) -> Result<Option<Vec<u8>>, TrustStoreError>;
    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), TrustStoreError>;
    fn delete_secret(&self, key: &str) -> Result<(), TrustStoreError>;
}

/// Ephemeral in-memory [`SecretVault`] suitable for unit and integration tests without
/// writing unencrypted secret material to disk.
#[derive(Default)]
pub struct InMemorySecretVault {
    entries: Mutex<HashMap<String, Vec<u8>>>,
}

impl InMemorySecretVault {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SecretVault for InMemorySecretVault {
    fn get_secret(&self, key: &str) -> Result<Option<Vec<u8>>, TrustStoreError> {
        let guard = self
            .entries
            .lock()
            .map_err(|_| TrustStoreError::Vault("in-memory secret vault lock poisoned".to_string()))?;
        Ok(guard.get(key).cloned())
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), TrustStoreError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| TrustStoreError::Vault("in-memory secret vault lock poisoned".to_string()))?;
        guard.insert(key.to_string(), value.to_vec());
        Ok(())
    }

    fn delete_secret(&self, key: &str) -> Result<(), TrustStoreError> {
        let mut guard = self
            .entries
            .lock()
            .map_err(|_| TrustStoreError::Vault("in-memory secret vault lock poisoned".to_string()))?;
        guard.remove(key);
        Ok(())
    }
}

/// File-backed [`SecretVault`] storing hex-encoded secrets.
///
/// Security invariant: silent plaintext fallback via [`FileSecretVault::new`] is **disabled**
/// (fails closed with [`TrustStoreError::Vault`]). Only [`FileSecretVault::new_insecure_for_test`]
/// permits writing hex-encoded test fixtures to disk.
pub struct FileSecretVault {
    path: PathBuf,
    lock: Mutex<()>,
    allow_insecure_plaintext: bool,
}

impl FileSecretVault {
    /// Disabled legacy constructor that refuses silent plaintext hex fallback.
    ///
    /// Production code must inject an OS-protected vault (`WindowsDpapiVault` / `MacKeychainVault`).
    /// Tests that explicitly need a disk-backed hex vault must call [`Self::new_insecure_for_test`].
    #[deprecated(
        note = "Plaintext FileSecretVault fallback is disabled by default; inject an OS SecretVault or call FileSecretVault::new_insecure_for_test in tests"
    )]
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            path: data_dir.as_ref().join(SECRET_VAULT_FILENAME),
            lock: Mutex::new(()),
            allow_insecure_plaintext: false,
        }
    }

    /// Explicit opt-in constructor for tests only; stores hex-encoded secrets in `data_dir`.
    pub fn new_insecure_for_test(data_dir: impl AsRef<Path>) -> Self {
        Self {
            path: data_dir.as_ref().join(SECRET_VAULT_FILENAME),
            lock: Mutex::new(()),
            allow_insecure_plaintext: true,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn ensure_plaintext_allowed(&self) -> Result<(), TrustStoreError> {
        if !self.allow_insecure_plaintext {
            return Err(TrustStoreError::Vault(
                "已禁用明文 FileSecretVault 静默回退，请配置系统安全凭据库 (DPAPI/Keychain) 或在测试中显式使用 new_insecure_for_test"
                    .to_string(),
            ));
        }
        Ok(())
    }

    fn load_map(&self) -> Result<HashMap<String, String>, TrustStoreError> {
        if !self.path.exists() {
            return Ok(HashMap::new());
        }
        let raw = fs::read_to_string(&self.path)?;
        serde_json::from_str(&raw).map_err(|err| TrustStoreError::Serialization(err.to_string()))
    }
}

impl SecretVault for FileSecretVault {
    fn get_secret(&self, key: &str) -> Result<Option<Vec<u8>>, TrustStoreError> {
        self.ensure_plaintext_allowed()?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| TrustStoreError::Vault("file secret vault lock poisoned".to_string()))?;
        let map = self.load_map()?;
        match map.get(key) {
            Some(hex_str) => Ok(Some(hex_decode(hex_str)?)),
            None => Ok(None),
        }
    }

    fn set_secret(&self, key: &str, value: &[u8]) -> Result<(), TrustStoreError> {
        self.ensure_plaintext_allowed()?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| TrustStoreError::Vault("file secret vault lock poisoned".to_string()))?;
        let mut map = self.load_map()?;
        map.insert(key.to_string(), hex_encode(value));
        write_json_atomic(&self.path, &map)
    }

    fn delete_secret(&self, key: &str) -> Result<(), TrustStoreError> {
        self.ensure_plaintext_allowed()?;
        let _guard = self
            .lock
            .lock()
            .map_err(|_| TrustStoreError::Vault("file secret vault lock poisoned".to_string()))?;
        let mut map = self.load_map()?;
        if map.remove(key).is_some() {
            write_json_atomic(&self.path, &map)?;
        }
        Ok(())
    }
}

/// Computes the canonical LinkPulse SPKI identity `"spki-<64 lowercase hex>"` strictly from a
/// PEM-encoded X.509 certificate (`-----BEGIN CERTIFICATE-----`).
///
/// Rejects empty input, non-certificate PEM blocks (such as bare `PUBLIC KEY`), malformed Base64,
/// and invalid ASN.1 DER structures.
pub fn compute_spki_sha256_id_from_cert_pem(cert_pem: &str) -> Result<String, TrustStoreError> {
    let (label, der) = decode_pem(cert_pem)?;
    match label.as_str() {
        "CERTIFICATE" | "TRUSTED CERTIFICATE" | "X509 CERTIFICATE" => {
            let spki_der = extract_spki_der_from_cert_der(&der)?;
            Ok(format_spki_sha256_id(spki_der))
        }
        other => Err(TrustStoreError::InvalidPem(format!(
            "expected X.509 CERTIFICATE PEM block, got: {other}"
        ))),
    }
}

/// Computes the canonical LinkPulse SPKI identity `"spki-<64 lowercase hex>"` from a PEM-encoded
/// X.509 certificate (`-----BEGIN CERTIFICATE-----`) or SPKI public key (`-----BEGIN PUBLIC KEY-----`).
///
/// Pure Rust implementation with zero C or OpenSSL dependencies.
pub fn compute_spki_sha256_id(pem: &str) -> Result<String, TrustStoreError> {
    let (label, der) = decode_pem(pem)?;
    let spki_der = match label.as_str() {
        "CERTIFICATE" | "TRUSTED CERTIFICATE" | "X509 CERTIFICATE" => {
            extract_spki_der_from_cert_der(&der)?
        }
        "PUBLIC KEY" => {
            validate_spki_tlv(&der)?;
            der.as_slice()
        }
        other => {
            return Err(TrustStoreError::InvalidPem(format!(
                "unsupported PEM block label: {other}"
            )));
        }
    };
    Ok(format_spki_sha256_id(spki_der))
}

/// Computes `"spki-<64 lowercase hex>"` directly from a DER-encoded X.509 certificate.
pub fn compute_spki_sha256_id_from_der_cert(cert_der: &[u8]) -> Result<String, TrustStoreError> {
    let spki = extract_spki_der_from_cert_der(cert_der)?;
    Ok(format_spki_sha256_id(spki))
}

/// Locates and returns the raw DER TLV bytes of `SubjectPublicKeyInfo` inside a DER-encoded
/// RFC 5280 X.509 certificate (`v1`, `v2`, or `v3`).
pub fn extract_spki_der_from_cert_der(cert_der: &[u8]) -> Result<&[u8], TrustStoreError> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let cert = parse_der_tlv(cert_der)?;
    if cert.tag != 0x30 {
        return Err(TrustStoreError::InvalidDer(
            "Certificate must start with SEQUENCE (0x30)".to_string(),
        ));
    }
    if !cert.rest.is_empty() {
        return Err(TrustStoreError::InvalidDer(
            "trailing bytes after Certificate SEQUENCE".to_string(),
        ));
    }

    // TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo, ... }
    let tbs = parse_der_tlv(cert.value)?;
    if tbs.tag != 0x30 {
        return Err(TrustStoreError::InvalidDer(
            "TBSCertificate must be a SEQUENCE (0x30)".to_string(),
        ));
    }

    let mut cursor = tbs.value;

    // Optional explicit [0] version tag (0xA0) for v2/v3 certificates.
    let first = parse_der_tlv(cursor)?;
    let serial = if first.tag == 0xA0 {
        cursor = first.rest;
        parse_der_tlv(cursor)?
    } else {
        first
    };
    if serial.tag != 0x02 {
        return Err(TrustStoreError::InvalidDer(format!(
            "expected serialNumber INTEGER (0x02), found 0x{:02x}",
            serial.tag
        )));
    }
    cursor = serial.rest;

    // signature (AlgorithmIdentifier SEQUENCE)
    let sig_alg = parse_der_tlv(cursor)?;
    if sig_alg.tag != 0x30 {
        return Err(TrustStoreError::InvalidDer(
            "expected TBS signature AlgorithmIdentifier SEQUENCE".to_string(),
        ));
    }
    cursor = sig_alg.rest;

    // issuer (Name SEQUENCE)
    let issuer = parse_der_tlv(cursor)?;
    if issuer.tag != 0x30 {
        return Err(TrustStoreError::InvalidDer(
            "expected issuer Name SEQUENCE".to_string(),
        ));
    }
    cursor = issuer.rest;

    // validity (Validity SEQUENCE)
    let validity = parse_der_tlv(cursor)?;
    if validity.tag != 0x30 {
        return Err(TrustStoreError::InvalidDer(
            "expected Validity SEQUENCE".to_string(),
        ));
    }
    cursor = validity.rest;

    // subject (Name SEQUENCE)
    let subject = parse_der_tlv(cursor)?;
    if subject.tag != 0x30 {
        return Err(TrustStoreError::InvalidDer(
            "expected subject Name SEQUENCE".to_string(),
        ));
    }
    cursor = subject.rest;

    // subjectPublicKeyInfo (SubjectPublicKeyInfo SEQUENCE)
    let spki = parse_der_tlv(cursor)?;
    validate_spki_tlv(spki.full)?;
    Ok(spki.full)
}

fn validate_spki_tlv(spki_der: &[u8]) -> Result<(), TrustStoreError> {
    let outer = parse_der_tlv(spki_der)?;
    if outer.tag != 0x30 || !outer.rest.is_empty() {
        return Err(TrustStoreError::InvalidDer(
            "SubjectPublicKeyInfo must be a single SEQUENCE".to_string(),
        ));
    }
    let alg = parse_der_tlv(outer.value)?;
    if alg.tag != 0x30 {
        return Err(TrustStoreError::InvalidDer(
            "SubjectPublicKeyInfo.algorithm must be a SEQUENCE".to_string(),
        ));
    }
    let pubkey_bits = parse_der_tlv(alg.rest)?;
    if pubkey_bits.tag != 0x03 || !pubkey_bits.rest.is_empty() {
        return Err(TrustStoreError::InvalidDer(
            "SubjectPublicKeyInfo.subjectPublicKey must be a trailing BIT STRING".to_string(),
        ));
    }
    Ok(())
}

fn format_spki_sha256_id(spki_der: &[u8]) -> String {
    let digest = Sha256::digest(spki_der);
    let mut out = String::with_capacity(5 + 64);
    out.push_str("spki-");
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

fn parse_der_tlv(input: &[u8]) -> Result<DerTlv<'_>, TrustStoreError> {
    if input.len() < 2 {
        return Err(TrustStoreError::InvalidDer(
            "unexpected end of DER TLV".to_string(),
        ));
    }
    let tag = input[0];
    if (tag & 0x1F) == 0x1F {
        return Err(TrustStoreError::InvalidDer(
            "high-tag-number DER tags are unsupported".to_string(),
        ));
    }
    let len0 = input[1];
    let (header_len, value_len) = if (len0 & 0x80) == 0 {
        (2usize, len0 as usize)
    } else {
        let num_octets = (len0 & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 {
            return Err(TrustStoreError::InvalidDer(format!(
                "invalid DER length octets count: {num_octets}"
            )));
        }
        if input.len() < 2 + num_octets {
            return Err(TrustStoreError::InvalidDer(
                "truncated DER long-form length".to_string(),
            ));
        }
        if input[2] == 0 {
            return Err(TrustStoreError::InvalidDer(
                "non-minimal DER length encoding".to_string(),
            ));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        if len < 128 {
            return Err(TrustStoreError::InvalidDer(
                "non-canonical long-form DER length".to_string(),
            ));
        }
        (2 + num_octets, len)
    };

    let total_len = header_len
        .checked_add(value_len)
        .ok_or_else(|| TrustStoreError::InvalidDer("DER length overflow".to_string()))?;
    if input.len() < total_len {
        return Err(TrustStoreError::InvalidDer(
            "truncated DER value payload".to_string(),
        ));
    }

    Ok(DerTlv {
        tag,
        full: &input[..total_len],
        value: &input[header_len..total_len],
        rest: &input[total_len..],
    })
}

fn decode_pem(pem: &str) -> Result<(String, Vec<u8>), TrustStoreError> {
    let mut label: Option<String> = None;
    let mut end_marker = String::new();
    let mut b64_bytes = Vec::new();
    let mut finished = false;

    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if label.is_none() {
            if let Some(rest) = line.strip_prefix("-----BEGIN ") {
                if let Some(lbl) = rest.strip_suffix("-----") {
                    let trimmed = lbl.trim();
                    if !trimmed.is_empty() {
                        end_marker = format!("-----END {trimmed}-----");
                        label = Some(trimmed.to_string());
                    }
                }
            }
        } else if line == end_marker {
            finished = true;
            break;
        } else if !line.is_empty() {
            b64_bytes.extend_from_slice(line.as_bytes());
        }
    }

    let label = label.ok_or_else(|| {
        TrustStoreError::InvalidPem("missing -----BEGIN <LABEL>----- header".to_string())
    })?;
    if !finished {
        return Err(TrustStoreError::InvalidPem(format!(
            "missing {end_marker} footer"
        )));
    }
    let der = base64_decode(&b64_bytes)?;
    Ok((label, der))
}

fn base64_val(byte: u8) -> Result<u8, TrustStoreError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        other => Err(TrustStoreError::InvalidPem(format!(
            "invalid base64 byte: 0x{other:02x}"
        ))),
    }
}

fn base64_decode(input: &[u8]) -> Result<Vec<u8>, TrustStoreError> {
    let filtered: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if filtered.is_empty() || filtered.len() % 4 != 0 {
        return Err(TrustStoreError::InvalidPem(
            "invalid base64 payload length".to_string(),
        ));
    }

    let mut out = Vec::with_capacity((filtered.len() / 4) * 3);
    for (idx, chunk) in filtered.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == filtered.len();
        let v0 = base64_val(chunk[0])?;
        let v1 = base64_val(chunk[1])?;

        if chunk[2] == b'=' {
            if chunk[3] != b'=' || !is_last {
                return Err(TrustStoreError::InvalidPem(
                    "misplaced base64 padding".to_string(),
                ));
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if chunk[3] == b'=' {
            if !is_last {
                return Err(TrustStoreError::InvalidPem(
                    "misplaced base64 padding".to_string(),
                ));
            }
            let v2 = base64_val(chunk[2])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
        } else {
            let v2 = base64_val(chunk[2])?;
            let v3 = base64_val(chunk[3])?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push(((v1 & 0x0F) << 4) | (v2 >> 2));
            out.push(((v2 & 0x03) << 6) | v3);
        }
    }

    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, TrustStoreError> {
    if s.len() % 2 != 0 {
        return Err(TrustStoreError::Vault(
            "corrupted secret vault hex encoding (odd length)".to_string(),
        ));
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, TrustStoreError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        other => Err(TrustStoreError::Vault(format!(
            "invalid hex byte in secret vault: 0x{other:02x}"
        ))),
    }
}

#[cfg(windows)]
pub(crate) fn replace_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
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
pub(crate) fn replace_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::rename(src, dst)
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), TrustStoreError> {
    use std::io::Write as _;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let serialized = serde_json::to_string_pretty(value)
        .map_err(|err| TrustStoreError::Serialization(err.to_string()))?;

    let unique = Uuid::new_v4().simple().to_string();
    let tmp_name = match path.file_name().and_then(|n| n.to_str()) {
        Some(name) => format!("{name}.tmp.{}.{unique}", std::process::id()),
        None => format!("linkpulse.tmp.{}.{unique}", std::process::id()),
    };
    let tmp_path = path.with_file_name(tmp_name);

    {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(serialized.as_bytes())?;
        file.sync_all()?;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
    }

    if let Err(err) = replace_file_atomic(&tmp_path, path) {
        // Never remove or corrupt the existing target file on atomic replace failure.
        let _ = fs::remove_file(&tmp_path);
        return Err(TrustStoreError::Io(err));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 128 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push(((len >> 8) & 0xFF) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(value);
        out
    }

    fn base64_encode_test(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in input.chunks(3) {
            let b0 = chunk[0];
            let b1 = *chunk.get(1).unwrap_or(&0);
            let b2 = *chunk.get(2).unwrap_or(&0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(b2 & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    fn wrap_pem(label: &str, der: &[u8]) -> String {
        let b64 = base64_encode_test(der);
        let mut out = format!("-----BEGIN {label}-----\r\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push_str("\r\n");
        }
        out.push_str(&format!("-----END {label}-----\r\n"));
        out
    }

    fn build_synthetic_x509_der(include_v3_version: bool, spki_der: &[u8]) -> Vec<u8> {
        let mut tbs_body = Vec::new();
        if include_v3_version {
            // [0] EXPLICIT INTEGER 2 (v3)
            let v3_int = der_tlv(0x02, &[0x02]);
            tbs_body.extend_from_slice(&der_tlv(0xA0, &v3_int));
        }
        // serialNumber INTEGER
        tbs_body.extend_from_slice(&der_tlv(0x02, &[0x01, 0x23, 0x45]));
        // signature AlgorithmIdentifier SEQUENCE { OID sha256WithRSAEncryption, NULL }
        let alg_id = der_tlv(
            0x30,
            &[
                0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00,
            ],
        );
        tbs_body.extend_from_slice(&alg_id);
        // issuer Name SEQUENCE
        let cn_name = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &[0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x04, b'T', b'e', b's', b't'])));
        tbs_body.extend_from_slice(&cn_name);
        // validity Validity SEQUENCE
        let validity = der_tlv(
            0x30,
            &[
                0x17, 0x0D, b'2', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0', b'0',
                b'Z', 0x17, 0x0D, b'3', b'6', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0', b'0',
                b'0', b'Z',
            ],
        );
        tbs_body.extend_from_slice(&validity);
        // subject Name SEQUENCE
        tbs_body.extend_from_slice(&cn_name);
        // subjectPublicKeyInfo
        tbs_body.extend_from_slice(spki_der);

        let tbs_seq = der_tlv(0x30, &tbs_body);
        let sig_bits = der_tlv(0x03, &[0x00, 0xDE, 0xAD, 0xBE, 0xEF]);

        let mut cert_body = Vec::new();
        cert_body.extend_from_slice(&tbs_seq);
        cert_body.extend_from_slice(&alg_id);
        cert_body.extend_from_slice(&sig_bits);
        der_tlv(0x30, &cert_body)
    }

    #[test]
    fn spki_sha256_extracts_exact_spki_from_v3_v1_and_public_key_pems() {
        // Construct a realistic >128-byte SubjectPublicKeyInfo (triggers long-form DER length 0x81).
        let spki_alg = der_tlv(
            0x30,
            &[
                0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00,
            ],
        );
        let mut fake_rsa_key = vec![0x00u8]; // BIT STRING unused bits = 0
        fake_rsa_key.extend((0u8..160u8).map(|i| i.wrapping_mul(17).wrapping_add(3)));
        let spki_bits = der_tlv(0x03, &fake_rsa_key);
        let mut spki_inner = Vec::new();
        spki_inner.extend_from_slice(&spki_alg);
        spki_inner.extend_from_slice(&spki_bits);
        let spki_der = der_tlv(0x30, &spki_inner);

        let expected = format_spki_sha256_id(&spki_der);
        assert_eq!(expected.len(), 69);
        assert!(expected.starts_with("spki-"));

        // 1. X.509 v3 certificate PEM (with CRLF)
        let cert_v3_der = build_synthetic_x509_der(true, &spki_der);
        let cert_v3_pem = wrap_pem("CERTIFICATE", &cert_v3_der);
        assert_eq!(
            compute_spki_sha256_id(&cert_v3_pem).expect("v3 cert spki"),
            expected
        );
        assert_eq!(
            compute_spki_sha256_id_from_der_cert(&cert_v3_der).expect("v3 der spki"),
            expected
        );

        // 2. X.509 v1 certificate PEM (omitted [0] version)
        let cert_v1_der = build_synthetic_x509_der(false, &spki_der);
        let cert_v1_pem = wrap_pem("CERTIFICATE", &cert_v1_der);
        assert_eq!(
            compute_spki_sha256_id(&cert_v1_pem).expect("v1 cert spki"),
            expected
        );

        // 3. Standalone PUBLIC KEY PEM
        let pubkey_pem = wrap_pem("PUBLIC KEY", &spki_der);
        assert_eq!(
            compute_spki_sha256_id(&pubkey_pem).expect("public key spki"),
            expected
        );
        // Certificate-only parser must reject bare PUBLIC KEY PEM blocks.
        assert!(compute_spki_sha256_id_from_cert_pem(&pubkey_pem).is_err());
        assert_eq!(
            compute_spki_sha256_id_from_cert_pem(&cert_v3_pem).expect("v3 cert pem"),
            expected
        );

        // 4. Reject invalid PEM and truncated DER
        assert!(compute_spki_sha256_id("not a pem").is_err());
        assert!(compute_spki_sha256_id_from_cert_pem("not a pem").is_err());
        assert!(compute_spki_sha256_id_from_der_cert(&cert_v3_der[..10]).is_err());
    }

    #[test]
    fn write_json_atomic_overwrites_cleanly_and_preserves_target_on_failure() {
        let dir = std::env::temp_dir().join(format!("linkpulse-atomic-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        let target = dir.join("linkpulse_trust.json");

        // Initial write + repeated overwrite should succeed atomically without leaving tmp files.
        let snap1 = TrustStoreSnapshot {
            auth_policy: RemoteAuthPolicy::LanLocalTrust,
            ..TrustStoreSnapshot::default()
        };
        write_json_atomic(&target, &snap1).expect("first atomic write");

        let snap2 = TrustStoreSnapshot {
            auth_policy: RemoteAuthPolicy::SameAccountRequired,
            ..TrustStoreSnapshot::default()
        };
        write_json_atomic(&target, &snap2).expect("overwrite existing target atomically");

        let reloaded: TrustStoreSnapshot =
            serde_json::from_str(&fs::read_to_string(&target).expect("read target"))
                .expect("parse overwritten json");
        assert_eq!(reloaded.auth_policy, RemoteAuthPolicy::SameAccountRequired);

        // When target cannot be replaced (e.g. destination is a directory), write fails without deleting target or leaking tmp files.
        let blocking_dir = dir.join("cannot_replace_dir");
        fs::create_dir_all(&blocking_dir).expect("create blocking dir");
        let sentinel = blocking_dir.join("sentinel.txt");
        fs::write(&sentinel, "preserve-me").expect("write sentinel");

        assert!(
            write_json_atomic(&blocking_dir, &snap2).is_err(),
            "replacing a directory must fail"
        );
        assert!(
            sentinel.exists(),
            "failed atomic replace must never delete existing destination"
        );
        let leftover_tmps: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(
            leftover_tmps.is_empty(),
            "failed atomic write must clean up temp files"
        );

        // On Windows, verify MoveFileExW failure against an exclusively locked file never deletes it.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let locked_handle = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&target)
                .expect("lock target exclusively");
            let snap3 = TrustStoreSnapshot {
                auth_policy: RemoteAuthPolicy::SameAccountPreferred,
                ..TrustStoreSnapshot::default()
            };
            assert!(
                write_json_atomic(&target, &snap3).is_err(),
                "MoveFileExW must fail while destination is exclusively locked"
            );
            drop(locked_handle);
            assert!(
                target.exists(),
                "original trust store file must remain intact after failed atomic replace"
            );
            let intact: TrustStoreSnapshot =
                serde_json::from_str(&fs::read_to_string(&target).expect("read intact target"))
                    .expect("parse intact json");
            assert_eq!(intact.auth_policy, RemoteAuthPolicy::SameAccountRequired);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trust_store_and_file_secret_vault_persist_atomically() {
        let dir = std::env::temp_dir().join(format!("linkpulse-trust-test-{}", Uuid::new_v4()));
        let store = TrustStore::open(&dir).expect("open empty trust store");
        assert_eq!(store.auth_policy(), RemoteAuthPolicy::LanLocalTrust);

        store
            .set_auth_policy(RemoteAuthPolicy::SameAccountPreferred)
            .expect("update policy");

        let host = TrustedHostRecord {
            device_id: "win-desktop".to_string(),
            name: "主力工作站".to_string(),
            os: DeviceOs::Windows,
            spki_sha256: "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            media_spki_sha256: Some(
                "spki-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                    .to_string(),
            ),
            origin: TrustOrigin::LanInteractive,
            last_known_addr: Some("192.168.1.88".to_string()),
            stream_http_port: Some(48189),
            stream_https_port: Some(48184),
            lan_ctrl_port: Some(48191),
            mac_address: Some("AA:BB:CC:DD:EE:FF".to_string()),
            account_id: None,
            trusted_at: Utc::now(),
            last_connected_at: None,
        };
        store.upsert_host(host.clone()).expect("upsert host");

        let ctrl = TrustedControllerRecord {
            client_device_id: "mac-client".to_string(),
            client_name: "MacBook Pro".to_string(),
            client_os: DeviceOs::Macos,
            client_spki_sha256:
                "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
            engine_client_uuid: Some("client-uuid-1".to_string()),
            permission: LinkPulsePermission::view_only(),
            always_use_virtual_display: true,
            origin: TrustOrigin::LanOtpQr,
            account_id: None,
            trusted_at: Utc::now(),
            last_seen_at: None,
        };
        store
            .upsert_controller(ctrl.clone())
            .expect("upsert controller");

        // Reopen from disk to verify atomic persistence
        let reloaded = TrustStore::open(&dir).expect("reopen trust store");
        assert_eq!(
            reloaded.auth_policy(),
            RemoteAuthPolicy::SameAccountPreferred
        );
        assert_eq!(reloaded.get_host("win-desktop"), Some(host.clone()));
        assert_eq!(
            host.effective_media_spki(),
            "spki-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
        );
        let legacy_json = r#"{
            "device_id": "legacy-win",
            "name": "Legacy",
            "os": "windows",
            "spki_sha256": "spki-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "origin": "lan_interactive",
            "trusted_at": "2026-12-27T00:00:00Z"
        }"#;
        let legacy_rec: TrustedHostRecord =
            serde_json::from_str(legacy_json).expect("deserialize legacy TrustedHostRecord");
        assert_eq!(legacy_rec.media_spki_sha256, None);
        assert_eq!(
            legacy_rec.effective_media_spki(),
            "spki-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
        );
        assert_eq!(
            reloaded.get_controller_by_spki(&ctrl.client_spki_sha256),
            Some(ctrl)
        );

        // SecretVault roundtrip (explicit test-only insecure file vault)
        let vault = FileSecretVault::new_insecure_for_test(&dir);
        assert_eq!(vault.get_secret("engine/token").expect("get missing"), None);
        vault
            .set_secret("engine/token", b"\x00\x01super-secret\xff")
            .expect("set secret");
        assert_eq!(
            vault.get_secret("engine/token").expect("get saved"),
            Some(b"\x00\x01super-secret\xff".to_vec())
        );
        vault
            .delete_secret("engine/token")
            .expect("delete secret");
        assert_eq!(vault.get_secret("engine/token").expect("get deleted"), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn file_secret_vault_default_constructor_refuses_plaintext_fallback() {
        let dir = std::env::temp_dir().join(format!("linkpulse-vault-deny-{}", Uuid::new_v4()));
        #[allow(deprecated)]
        let vault = FileSecretVault::new(&dir);

        assert!(matches!(
            vault.set_secret("jwt", b"super-secret-jwt"),
            Err(TrustStoreError::Vault(_))
        ));
        assert!(matches!(
            vault.get_secret("jwt"),
            Err(TrustStoreError::Vault(_))
        ));
        assert!(matches!(
            vault.delete_secret("jwt"),
            Err(TrustStoreError::Vault(_))
        ));
        assert!(
            !vault.path().exists(),
            "disabled default FileSecretVault must never create plaintext secrets file"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_trust_store_deserialization_defaults_tool_permissions_to_all_false() {
        let dir = std::env::temp_dir().join(format!("linkpulse-legacy-tools-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create dir");
        let spki = "spki-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let legacy_json = serde_json::json!({
            "version": 1,
            "auth_policy": "lan_local_trust",
            "trusted_hosts": {},
            "trusted_controllers": {
                spki: {
                    "client_device_id": "legacy-ctrl",
                    "client_name": "Legacy Mac",
                    "client_os": "macos",
                    "client_spki_sha256": spki,
                    "engine_client_uuid": "legacy-uuid",
                    "permission": LinkPulsePermission::full_control(),
                    "always_use_virtual_display": false,
                    "origin": "lan_interactive",
                    "account_id": null,
                    "trusted_at": Utc::now(),
                    "last_seen_at": null
                }
            }
        });
        fs::write(
            dir.join(TRUST_STORE_FILENAME),
            serde_json::to_string_pretty(&legacy_json).unwrap(),
        )
        .expect("write legacy trust json");

        let store = TrustStore::open(&dir).expect("open legacy trust store");
        let tools = store.get_controller_tool_permission(spki);
        assert_eq!(tools, linkpulse_proto::ToolPermission::none());
        assert!(!tools.clipboard_read);
        assert!(!tools.clipboard_write);
        assert!(!tools.file_upload);
        assert!(!tools.file_download);
        assert!(!tools.terminal);
        assert!(!tools.port_mapping);

        let cap = store
            .controller_session_permission_cap(spki)
            .expect("trusted controller session cap");
        assert!(cap.view);
        assert!(cap.input);
        assert_eq!(cap.tools, linkpulse_proto::ToolPermission::none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn controller_tool_permissions_persist_and_revoke_atomically_by_spki() {
        let dir = std::env::temp_dir().join(format!("linkpulse-tools-revoke-{}", Uuid::new_v4()));
        let store = TrustStore::open(&dir).expect("open trust store");
        let spki = "spki-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

        // Setting tool permissions for an unknown controller must fail closed.
        let requested_tools = linkpulse_proto::ToolPermission {
            clipboard_read: true,
            clipboard_write: false,
            file_upload: true,
            file_download: true,
            terminal: false,
            port_mapping: false,
        };
        assert!(store
            .set_controller_tool_permission(spki, requested_tools)
            .is_err());

        let ctrl = TrustedControllerRecord {
            client_device_id: "mac-pro".to_string(),
            client_name: "MacBook Pro".to_string(),
            client_os: DeviceOs::Macos,
            client_spki_sha256: spki.to_string(),
            engine_client_uuid: Some("uuid-1".to_string()),
            permission: LinkPulsePermission::full_control(),
            always_use_virtual_display: false,
            origin: TrustOrigin::LanInteractive,
            account_id: None,
            trusted_at: Utc::now(),
            last_seen_at: None,
        };
        store
            .upsert_controller_with_tools(ctrl.clone(), requested_tools)
            .expect("upsert controller with tools");

        let reopened = TrustStore::open(&dir).expect("reopen trust store");
        assert_eq!(reopened.get_controller_tool_permission(spki), requested_tools);

        // Atomic SPKI revocation purges both controller trust and persisted tool caps.
        let removed = reopened
            .remove_controller_by_spki(spki)
            .expect("atomic revoke");
        assert!(removed.is_some());
        assert_eq!(
            reopened.get_controller_tool_permission(spki),
            linkpulse_proto::ToolPermission::none()
        );
        assert!(reopened.controller_session_permission_cap(spki).is_none());

        let after_revoke = TrustStore::open(&dir).expect("reopen after revoke");
        assert!(after_revoke.get_controller_by_spki(spki).is_none());
        assert!(!after_revoke
            .snapshot()
            .controller_tool_permissions
            .contains_key(spki));

        // Re-adding the controller without explicit tool grants starts back at all-false.
        after_revoke
            .upsert_controller(ctrl)
            .expect("re-upsert controller");
        assert_eq!(
            after_revoke.get_controller_tool_permission(spki),
            linkpulse_proto::ToolPermission::none()
        );

        // Explicit host-side consent via `grant_controller_tool_permission` provisions tools
        // atomically (including case-insensitive SPKI matching) and `revoke_controller_tool_permissions`
        // resets back to none while preserving paired media trust.
        let granted = after_revoke
            .grant_controller_tool_permission(&spki.to_ascii_uppercase(), requested_tools)
            .expect("grant tool permission for trusted controller");
        assert_eq!(granted, requested_tools);
        assert_eq!(
            after_revoke.get_controller_tool_permission(spki),
            requested_tools
        );
        after_revoke
            .revoke_controller_tool_permissions(spki)
            .expect("revoke tool permissions only");
        assert_eq!(
            after_revoke.get_controller_tool_permission(spki),
            linkpulse_proto::ToolPermission::none()
        );
        assert!(
            after_revoke.get_controller_by_spki(spki).is_some(),
            "revoking tool permissions must preserve paired media controller record"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cow_disk_failure_leaves_in_memory_snapshot_untouched() {
        let dir = std::env::temp_dir().join(format!("lp-trust-cow-fail-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        let store = TrustStore::open(&dir).expect("open store");

        let host = TrustedHostRecord {
            device_id: "host-initial".to_string(),
            name: "Initial Host".to_string(),
            os: DeviceOs::Windows,
            spki_sha256: "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            media_spki_sha256: None,
            origin: TrustOrigin::LanInteractive,
            last_known_addr: None,
            stream_http_port: Some(48189),
            stream_https_port: Some(48184),
            lan_ctrl_port: Some(48191),
            mac_address: None,
            account_id: None,
            trusted_at: Utc::now(),
            last_connected_at: None,
        };
        let ctrl_spki = "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let ctrl = TrustedControllerRecord {
            client_device_id: "ctrl-initial".to_string(),
            client_name: "Initial Controller".to_string(),
            client_os: DeviceOs::Macos,
            client_spki_sha256: ctrl_spki.to_string(),
            engine_client_uuid: None,
            permission: LinkPulsePermission::full_control(),
            always_use_virtual_display: false,
            origin: TrustOrigin::LanInteractive,
            account_id: None,
            trusted_at: Utc::now(),
            last_seen_at: None,
        };
        store.upsert_host(host.clone()).expect("save host");
        store
            .upsert_controller_with_tools(ctrl.clone(), ToolPermission::all_enabled())
            .expect("save controller");
        let snapshot_before = store.snapshot();

        // Replace `linkpulse_trust.json` with a non-empty directory so atomic replacement fails
        // deterministically on Windows, macOS, and Linux.
        let trust_file = store.path().to_path_buf();
        fs::remove_file(&trust_file).expect("remove file");
        fs::create_dir_all(&trust_file).expect("replace file with blocking directory");
        fs::write(trust_file.join("blocker"), b"block").expect("populate blocking dir");

        // Non-revocation mutations MUST leave RAM snapshot 100% untouched on disk failure.
        assert!(store
            .set_auth_policy(RemoteAuthPolicy::SameAccountRequired)
            .is_err());
        assert!(store.remove_host("host-initial").is_err());
        let extra_host = TrustedHostRecord {
            device_id: "host-unpersisted".to_string(),
            ..host.clone()
        };
        assert!(store.upsert_host(extra_host).is_err());
        assert!(store
            .grant_controller_tool_permission(ctrl_spki, ToolPermission::none())
            .is_err());

        assert_eq!(store.snapshot(), snapshot_before);
        assert_eq!(store.auth_policy(), RemoteAuthPolicy::LanLocalTrust);
        assert_eq!(store.get_host("host-initial"), Some(host));
        assert!(store.get_host("host-unpersisted").is_none());
        assert_eq!(store.get_controller_by_spki(ctrl_spki), Some(ctrl));
        assert_eq!(
            store.get_controller_tool_permission(ctrl_spki),
            ToolPermission::all_enabled()
        );

        // Security revocation (`P0-4`) MUST still propagate the disk error while failing closed
        // in RAM so a revoked controller cannot remain trusted in memory.
        assert!(store.remove_controller_by_spki(ctrl_spki).is_err());
        assert!(store.get_controller_by_spki(ctrl_spki).is_none());
        assert_eq!(
            store.get_controller_tool_permission(ctrl_spki),
            ToolPermission::none()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn spki_normalization_canonicalizes_on_insert_and_revokes_legacy_casing() {
        let dir = std::env::temp_dir().join(format!("lp-trust-spki-norm-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");

        let bare_hex = "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
        let upper_spki = format!("SPKI-{bare_hex}");
        let canonical = format!("spki-{}", bare_hex.to_ascii_lowercase());

        // 1. Canonicalization on insert + normalized lookup & revoke via bare/uppercase SPKI.
        let store = TrustStore::open(&dir).expect("open store");
        let ctrl = TrustedControllerRecord {
            client_device_id: "ctrl-norm".to_string(),
            client_name: "Normalized Ctrl".to_string(),
            client_os: DeviceOs::Windows,
            client_spki_sha256: upper_spki.clone(),
            engine_client_uuid: None,
            permission: LinkPulsePermission::full_control(),
            always_use_virtual_display: false,
            origin: TrustOrigin::LanOtpQr,
            account_id: None,
            trusted_at: Utc::now(),
            last_seen_at: None,
        };
        store
            .upsert_controller_with_tools(ctrl, ToolPermission::all_enabled())
            .expect("upsert with uppercase SPKI");

        let snap = store.snapshot();
        assert!(
            snap.trusted_controllers.contains_key(&canonical),
            "controller key must be canonicalized to lowercase spki- prefix on insert"
        );
        assert!(snap.controller_tool_permissions.contains_key(&canonical));
        assert!(store.get_controller_by_spki(bare_hex).is_some());
        assert_eq!(
            store.get_controller_tool_permission(&upper_spki),
            ToolPermission::all_enabled()
        );

        // Revoke using bare hex (no `spki-` prefix, uppercase): must purge both maps.
        let removed = store
            .remove_controller_by_spki(bare_hex)
            .expect("revoke via bare hex SPKI");
        assert!(removed.is_some());
        assert!(store.get_controller_by_spki(&canonical).is_none());
        assert!(store.snapshot().trusted_controllers.is_empty());
        assert!(store.snapshot().controller_tool_permissions.is_empty());

        // 2. Legacy on-disk JSON containing mixed-case non-canonical keys must also revoke cleanly.
        let legacy_json = serde_json::json!({
            "version": 1,
            "auth_policy": "lan_local_trust",
            "trusted_hosts": {},
            "trusted_controllers": {
                upper_spki.clone(): {
                    "client_device_id": "legacy-ctrl",
                    "client_name": "Legacy",
                    "client_os": "macos",
                    "client_spki_sha256": upper_spki.clone(),
                    "permission": LinkPulsePermission::full_control(),
                    "origin": "lan_interactive",
                    "trusted_at": "2026-12-27T00:00:00Z"
                }
            },
            "controller_tool_permissions": {
                upper_spki.clone(): ToolPermission::all_enabled()
            }
        });
        fs::write(
            dir.join(TRUST_STORE_FILENAME),
            serde_json::to_string_pretty(&legacy_json).unwrap(),
        )
        .expect("write legacy store");

        let legacy_store = TrustStore::open(&dir).expect("reopen legacy store");
        let removed_legacy = legacy_store
            .remove_controller_by_spki(&canonical)
            .expect("revoke legacy mixed-case entry via canonical lowercase SPKI");
        assert!(removed_legacy.is_some());
        assert!(legacy_store.snapshot().trusted_controllers.is_empty());
        assert!(legacy_store.snapshot().controller_tool_permissions.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
