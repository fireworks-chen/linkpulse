//! Fail-closed persistence and controller wrapper for `LinkPulseService` host state.
//!
//! Security model (`P0-6`):
//! - Missing, empty, unreadable, or corrupt state files ALWAYS fail closed
//!   (`allow_remote = false`), never defaulting to `true`.
//! - State writes are atomic (`*.tmp` + `sync_all` + replace) and propagate I/O or
//!   serialization errors to callers (never silently ignored).
//! - Disabling remote hosting (`set_allow_remote(false)`) ALWAYS stops the running engine
//!   immediately even if persisting to disk subsequently fails.

use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    sync::Arc,
};

use async_trait::async_trait;
use linkpulse_core::{HostControlContract, HostControlError};
use linkpulse_proto::{
    EngineOtpTicket, HostRuntimeStatus, LinkPulsePermission, PairedEngineClient, PermissionKind,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{engine_proc::EngineProcessManager, host_control::ServiceHostController};

/// Canonical persisted state filename inside the service data directory.
pub const SERVICE_STATE_FILENAME: &str = "service_state.json";

/// Persisted `LinkPulseService` runtime policy state.
///
/// Defaults strictly to `allow_remote = false` (Fail-Closed).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistedServiceState {
    #[serde(default)]
    pub allow_remote: bool,
}

/// Atomic, fail-closed file store for [`PersistedServiceState`].
#[derive(Debug, Clone)]
pub struct ServiceStateStore {
    path: PathBuf,
}

impl ServiceStateStore {
    /// Creates a store backed by `<data_dir>/service_state.json`.
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            path: data_dir.as_ref().join(SERVICE_STATE_FILENAME),
        }
    }

    /// Creates a store backed by an explicit file path (e.g. `host-state.json`).
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads and validates the state file.
    ///
    /// - Returns `Ok(PersistedServiceState { allow_remote: false })` if the file does not exist.
    /// - Returns `Err(...)` if the file is unreadable, empty/truncated, or contains invalid JSON.
    pub fn load_strict(&self) -> Result<PersistedServiceState, HostControlError> {
        if !self.path.exists() {
            return Ok(PersistedServiceState::default());
        }
        let raw = fs::read_to_string(&self.path).map_err(|err| {
            HostControlError::Internal(format!(
                "读取服务状态文件失败 ({}): {err}",
                self.path.display()
            ))
        })?;
        if raw.trim().is_empty() {
            return Err(HostControlError::Internal(format!(
                "服务状态文件为空或已截断 ({})",
                self.path.display()
            )));
        }
        serde_json::from_str::<PersistedServiceState>(&raw).map_err(|err| {
            HostControlError::Internal(format!(
                "解析服务状态文件失败 ({}): {err}",
                self.path.display()
            ))
        })
    }

    /// Loads the state fail-closed: missing, unreadable, empty, or corrupt files always yield
    /// `allow_remote = false` and emit an error log when corruption/I/O errors occur.
    pub fn load_fail_closed(&self) -> PersistedServiceState {
        match self.load_strict() {
            Ok(state) => state,
            Err(err) => {
                tracing::error!(
                    path = %self.path.display(),
                    error = %err,
                    "Service state file unreadable or corrupt; failing closed (allow_remote = false)"
                );
                PersistedServiceState {
                    allow_remote: false,
                }
            }
        }
    }

    /// Atomically persists `state` to disk and returns any error without ignoring failures.
    pub fn save(&self, state: &PersistedServiceState) -> Result<(), HostControlError> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));

        fs::create_dir_all(parent).map_err(|err| {
            tracing::error!(
                dir = %parent.display(),
                error = %err,
                "Failed to create service state directory"
            );
            HostControlError::Internal(format!(
                "创建服务状态目录失败 ({}): {err}",
                parent.display()
            ))
        })?;

        let serialized = serde_json::to_string_pretty(state).map_err(|err| {
            HostControlError::Internal(format!("序列化服务状态失败: {err}"))
        })?;

        let base_name = self
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(SERVICE_STATE_FILENAME);
        let tmp_path = parent.join(format!(
            ".{base_name}.{}.{}.tmp",
            std::process::id(),
            Uuid::new_v4().simple()
        ));

        let write_res = (|| -> std::io::Result<()> {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(serialized.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            tracing::error!(
                path = %tmp_path.display(),
                error = %err,
                "Failed writing temporary service state file"
            );
            return Err(HostControlError::Internal(format!(
                "写入服务状态临时文件失败 ({}): {err}",
                tmp_path.display()
            )));
        }

        if let Err(err) = replace_file_atomic(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            tracing::error!(
                src = %tmp_path.display(),
                dst = %self.path.display(),
                error = %err,
                "Failed atomically replacing service state file"
            );
            return Err(HostControlError::Internal(format!(
                "持久化服务状态文件失败 ({}): {err}",
                self.path.display()
            )));
        }

        Ok(())
    }

    pub fn save_allow_remote(&self, allow_remote: bool) -> Result<(), HostControlError> {
        self.save(&PersistedServiceState { allow_remote })
    }
}

fn replace_file_atomic(src: &Path, dst: &Path) -> std::io::Result<()> {
    #[cfg(target_os = "windows")]
    {
        use windows::core::PCWSTR;
        use windows::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };

        let src_wide: Vec<u16> = src
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let dst_wide: Vec<u16> = dst
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            MoveFileExW(
                PCWSTR(src_wide.as_ptr()),
                PCWSTR(dst_wide.as_ptr()),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        }
        .map_err(|err| std::io::Error::from_raw_os_error(err.code().0))
    }

    #[cfg(not(target_os = "windows"))]
    {
        fs::rename(src, dst)
    }
}

/// Wraps [`ServiceHostController`] to durably persist `allow_remote` across service restarts
/// with fail-closed error propagation.
pub struct PersistingServiceController {
    inner: ServiceHostController,
    store: ServiceStateStore,
}

impl PersistingServiceController {
    pub fn new(engine: Arc<EngineProcessManager>, state_dir: PathBuf) -> Self {
        Self::with_store(engine, ServiceStateStore::new(state_dir))
    }

    pub fn with_store(engine: Arc<EngineProcessManager>, store: ServiceStateStore) -> Self {
        Self {
            inner: ServiceHostController::new(engine),
            store,
        }
    }

    pub fn store(&self) -> &ServiceStateStore {
        &self.store
    }

    pub fn inner(&self) -> &ServiceHostController {
        &self.inner
    }
}

#[async_trait]
impl HostControlContract for PersistingServiceController {
    async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
        self.inner.status().await
    }

    async fn probe(&self, allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.inner.probe(allow_remote).await
    }

    async fn set_allow_remote(&self, allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
        if allow {
            // Fail-closed: refuse to enable remote hosting if we cannot persist the policy.
            self.store.save_allow_remote(true)?;
            self.inner.set_allow_remote(true).await
        } else {
            // Security priority: ALWAYS stop the streaming engine first, then persist `false`
            // and still surface any persistence error so callers know disk state was not updated.
            let stop_res = self.inner.set_allow_remote(false).await;
            let save_res = self.store.save_allow_remote(false);
            match (stop_res, save_res) {
                (Ok(status), Ok(())) => Ok(status),
                (Ok(_), Err(save_err)) => Err(save_err),
                (Err(stop_err), Ok(())) => Err(stop_err),
                (Err(stop_err), Err(save_err)) => Err(HostControlError::Internal(format!(
                    "关闭被控并持久化状态均失败: stop={stop_err}; save={save_err}"
                ))),
            }
        }
    }

    async fn issue_engine_otp(
        &self,
        client_name: &str,
    ) -> Result<EngineOtpTicket, HostControlError> {
        self.inner.issue_engine_otp(client_name).await
    }

    async fn submit_engine_pin(
        &self,
        pin: &str,
        client_name: &str,
    ) -> Result<(), HostControlError> {
        self.inner.submit_engine_pin(pin, client_name).await
    }

    async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
        self.inner.list_clients().await
    }

    async fn update_client_permission(
        &self,
        uuid: &str,
        perm: LinkPulsePermission,
        always_vdisp: bool,
    ) -> Result<(), HostControlError> {
        self.inner
            .update_client_permission(uuid, perm, always_vdisp)
            .await
    }

    async fn revoke_client(&self, uuid: &str) -> Result<(), HostControlError> {
        self.inner.revoke_client(uuid).await
    }

    async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), HostControlError> {
        self.inner.disconnect_session(uuid).await
    }

    async fn send_sas(&self) -> Result<(), HostControlError> {
        self.inner.send_sas().await
    }

    async fn open_permission_settings(
        &self,
        kind: PermissionKind,
    ) -> Result<(), HostControlError> {
        self.inner.open_permission_settings(kind).await
    }

    async fn shutdown(&self) -> Result<(), HostControlError> {
        self.inner.shutdown().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_state_missing_empty_or_corrupt_fails_closed() {
        let dir = std::env::temp_dir().join(format!("lp-svc-state-{}", Uuid::new_v4()));
        let state_path = dir.join("host-state.json");
        let store = ServiceStateStore::from_path(&state_path);

        // 1. Missing file -> Fail-Closed (allow_remote == false)
        assert!(!store.load_fail_closed().allow_remote);
        assert!(!store.load_strict().expect("missing defaults to false").allow_remote);

        // 2. Empty file -> Fail-Closed and strict load errors
        fs::create_dir_all(&dir).unwrap();
        fs::write(&state_path, "   \n  ").unwrap();
        assert!(store.load_strict().is_err());
        assert!(!store.load_fail_closed().allow_remote);

        // 3. Corrupt JSON -> Fail-Closed and strict load errors
        fs::write(&state_path, "{ invalid json !!!").unwrap();
        assert!(store.load_strict().is_err());
        assert!(!store.load_fail_closed().allow_remote);

        // 4. Empty JSON object (missing field) -> Fail-Closed (allow_remote == false)
        fs::write(&state_path, "{}").unwrap();
        assert!(!store.load_strict().expect("empty object").allow_remote);
        assert!(!store.load_fail_closed().allow_remote);

        // 5. Explicit true persists and reloads cleanly; atomic overwrite to false succeeds
        store.save_allow_remote(true).expect("save true");
        assert!(store.load_strict().expect("load true").allow_remote);
        assert!(store.load_fail_closed().allow_remote);

        store.save_allow_remote(false).expect("save false");
        assert!(!store.load_strict().expect("load false").allow_remote);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_returns_error_when_target_path_is_unwritable_directory() {
        let dir = std::env::temp_dir().join(format!("lp-svc-state-err-{}", Uuid::new_v4()));
        // Create a directory at the exact target file path so atomic replace must fail.
        let blocking_dir = dir.join("host-state.json");
        fs::create_dir_all(&blocking_dir).unwrap();
        let store = ServiceStateStore::from_path(&blocking_dir);

        let err = store
            .save_allow_remote(true)
            .expect_err("saving onto a directory must fail loudly");
        assert!(matches!(err, HostControlError::Internal(_)));

        let _ = fs::remove_dir_all(&dir);
    }
}
