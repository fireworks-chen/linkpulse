use std::{
    fs,
    path::{Path, PathBuf},
    sync::Mutex,
};

use linkpulse_proto::{QualityPreset, UserProfile};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::CoreError;

pub const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:8787";

fn default_server_url() -> String {
    DEFAULT_SERVER_URL.to_string()
}

fn default_device_id() -> String {
    format!("lp-{}", &Uuid::new_v4().simple().to_string()[..12])
}

fn default_true() -> bool {
    true
}

fn default_quality() -> QualityPreset {
    QualityPreset::Balanced
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedState {
    #[serde(default = "default_server_url")]
    pub server_url: String,
    #[serde(default = "default_device_id")]
    pub device_id: String,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default = "default_true")]
    pub allow_remote: bool,
    #[serde(default = "default_quality")]
    pub quality: QualityPreset,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub user: Option<UserProfile>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self {
            server_url: default_server_url(),
            device_id: default_device_id(),
            device_name: None,
            allow_remote: true,
            quality: QualityPreset::Balanced,
            access_token: None,
            user: None,
        }
    }
}

pub trait CredentialStore: Send + Sync {
    fn load(&self) -> Result<PersistedState, CoreError>;
    fn save(&self, state: &PersistedState) -> Result<(), CoreError>;
}

pub struct FileCredentialStore {
    path: PathBuf,
}

impl FileCredentialStore {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            path: data_dir.as_ref().join("linkpulse_state.json"),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl CredentialStore for FileCredentialStore {
    fn load(&self) -> Result<PersistedState, CoreError> {
        if !self.path.exists() {
            let initial = PersistedState::default();
            let _ = self.save(&initial);
            return Ok(initial);
        }
        let content = fs::read_to_string(&self.path)
            .map_err(|err| CoreError::Storage(format!("read state failed: {err}")))?;
        let mut parsed: PersistedState = serde_json::from_str(&content)
            .map_err(|err| CoreError::Storage(format!("parse state failed: {err}")))?;
        if parsed.device_id.trim().is_empty() {
            parsed.device_id = default_device_id();
        }
        if parsed.server_url.trim().is_empty() {
            parsed.server_url = default_server_url();
        }
        Ok(parsed)
    }

    fn save(&self, state: &PersistedState) -> Result<(), CoreError> {
        use std::io::Write as _;

        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|err| CoreError::Storage(format!("create data dir failed: {err}")))?;
            }
        }
        let serialized = serde_json::to_string_pretty(state)
            .map_err(|err| CoreError::Storage(format!("serialize state failed: {err}")))?;
        let unique = Uuid::new_v4().simple().to_string();
        let tmp_name = match self.path.file_name().and_then(|n| n.to_str()) {
            Some(name) => format!("{name}.tmp.{}.{unique}", std::process::id()),
            None => format!("linkpulse_state.tmp.{}.{unique}", std::process::id()),
        };
        let tmp_path = self.path.with_file_name(tmp_name);

        {
            let mut file = fs::File::create(&tmp_path)
                .map_err(|err| CoreError::Storage(format!("write temp state failed: {err}")))?;
            file.write_all(serialized.as_bytes())
                .map_err(|err| CoreError::Storage(format!("write temp state failed: {err}")))?;
            file.sync_all()
                .map_err(|err| CoreError::Storage(format!("sync temp state failed: {err}")))?;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }

        if let Err(err) = crate::trust_store::replace_file_atomic(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(CoreError::Storage(format!("rename state failed: {err}")));
        }
        Ok(())
    }
}

pub struct MemoryCredentialStore {
    state: Mutex<PersistedState>,
}

impl Default for MemoryCredentialStore {
    fn default() -> Self {
        Self {
            state: Mutex::new(PersistedState::default()),
        }
    }
}

impl CredentialStore for MemoryCredentialStore {
    fn load(&self) -> Result<PersistedState, CoreError> {
        Ok(self
            .state
            .lock()
            .map_err(|_| CoreError::Storage("memory store poisoned".to_string()))?
            .clone())
    }

    fn save(&self, state: &PersistedState) -> Result<(), CoreError> {
        *self
            .state
            .lock()
            .map_err(|_| CoreError::Storage("memory store poisoned".to_string()))? = state.clone();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_credential_store_persists_and_reloads_state() {
        let dir = std::env::temp_dir().join(format!("linkpulse-store-test-{}", Uuid::new_v4()));
        let store = FileCredentialStore::new(&dir);

        let mut initial = store.load().expect("initial load");
        assert!(!initial.device_id.is_empty());
        assert_eq!(initial.server_url, DEFAULT_SERVER_URL);
        assert_eq!(initial.quality, QualityPreset::Balanced);

        initial.server_url = "http://192.168.1.10:8787".to_string();
        initial.allow_remote = false;
        initial.access_token = Some("jwt-token-abc".to_string());
        initial.user = Some(UserProfile {
            user_id: "u1".to_string(),
            account: "alice@example.com".to_string(),
            display_name: "Alice".to_string(),
        });
        store.save(&initial).expect("save state");

        let reloaded = store.load().expect("reload state");
        assert_eq!(reloaded.device_id, initial.device_id);
        assert_eq!(reloaded.server_url, "http://192.168.1.10:8787");
        assert!(!reloaded.allow_remote);
        assert_eq!(reloaded.access_token.as_deref(), Some("jwt-token-abc"));
        assert_eq!(
            reloaded.user.as_ref().map(|u| u.display_name.as_str()),
            Some("Alice")
        );

        // Verify atomic overwrite leaves no stray temp files behind.
        initial.allow_remote = true;
        store.save(&initial).expect("atomic overwrite state");
        let reloaded2 = store.load().expect("reload overwritten state");
        assert!(reloaded2.allow_remote);
        let stray_tmps: Vec<_> = fs::read_dir(&dir)
            .expect("read test dir")
            .flatten()
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.contains(".tmp."))
            })
            .collect();
        assert!(stray_tmps.is_empty(), "leftover tmp files: {stray_tmps:?}");

        let _ = fs::remove_dir_all(&dir);
    }
}
