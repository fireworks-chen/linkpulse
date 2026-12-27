//! Windows desktop host integration (`Track B2`, `HOST_CONTRACT_VERSION = 1`).
//!
//! Exposes:
//! - [`create_host_controller`]: frozen v1 entrypoint returning `Arc<dyn HostControlContract>`
//!   backed by [`linkpulse_host_win::WindowsHostControlClient`] (pure Named Pipe IPC client to
//!   `\\.\pipe\LinkPulse.HostCtrl`, zero child process handle leaks, zero 47990 Web UI credentials).
//! - [`WinHostController`] & [`WinHostStatus`]: minimal compatibility bridge for pre-merge
//!   `apps/desktop/src-tauri/src/lib.rs`, delegating cleanly to `WindowsHostControlClient`.

use std::path::Path;
use std::sync::Arc;

use linkpulse_core::{HostControlContract, LinkPulseEngine, SecretVault};
use serde::{Deserialize, Serialize};
use tauri::AppHandle;
use uuid::Uuid;

#[cfg(target_os = "windows")]
use std::sync::RwLock;
#[cfg(target_os = "windows")]
use linkpulse_host_win::{WindowsHostControlClient, WindowsHostControlConfig};
#[cfg(target_os = "windows")]
use linkpulse_proto::{HostRuntimeStatus, SignalingMessage};
#[cfg(target_os = "windows")]
use tauri::Emitter;

/// Determines whether the Windows desktop client may fall back to spawning a local user-mode
/// streaming engine when `LinkPulseService` is unreachable.
///
/// Security invariant (P1 split-brain prevention): Release builds MUST strictly return `false`
/// so transient `LinkPulseService` restarts can never trigger a second competing engine process
/// with conflicting ports or SPKI identity.
fn resolve_allow_direct_dev_fallback(is_debug_build: bool) -> bool {
    is_debug_build
}

#[cfg(target_os = "windows")]
fn default_windows_host_control_config(data_dir: &Path) -> WindowsHostControlConfig {
    let mut cfg = WindowsHostControlConfig::new(data_dir.to_path_buf());
    cfg.allow_direct_dev_fallback = resolve_allow_direct_dev_fallback(cfg!(debug_assertions));
    cfg
}

/// Returns the Windows OS [`SecretVault`] backed by DPAPI (`CryptProtectData` /
/// `CryptUnprotectData`), falling back to [`linkpulse_core::FileSecretVault`] on non-Windows.
pub fn create_secret_vault(data_dir: &Path) -> Arc<dyn SecretVault> {
    #[cfg(target_os = "windows")]
    {
        linkpulse_host_win::default_windows_secret_vault(data_dir)
    }
    #[cfg(not(target_os = "windows"))]
    {
        Arc::new(linkpulse_core::FileSecretVault::new(data_dir))
    }
}

/// Frozen v1 Windows [`HostControlContract`] factory invoked by `host_bridge.rs`.
///
/// On Windows, returns a lightweight asynchronous Named Pipe client connected to
/// `\\.\pipe\LinkPulse.HostCtrl` (`LinkPulseService.exe`), with zero child process handles
/// held in the desktop process and zero Apollo 47990 Web UI credential dependency.
#[allow(dead_code)]
pub fn create_host_controller(
    data_dir: &Path,
    app_handle: AppHandle,
) -> Arc<dyn HostControlContract> {
    let _ = app_handle;
    #[cfg(target_os = "windows")]
    {
        Arc::new(WindowsHostControlClient::with_config(
            default_windows_host_control_config(data_dir),
        ))
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = data_dir;
        Arc::new(linkpulse_core::NoopHostControl::default())
    }
}

/// Legacy status snapshot kept as a minimal compatibility bridge until `track-a-desktop`
/// migrates all Tauri commands to `HostRuntimeStatus`.
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WinHostStatus {
    pub supported: bool,
    pub apollo_installed: bool,
    pub apollo_running: bool,
    pub zero_pin_ready: bool,
    pub needs_credentials: bool,
    pub apollo_username: Option<String>,
    pub summary: String,
}

#[allow(dead_code)]
impl WinHostStatus {
    pub fn unsupported() -> Self {
        Self {
            supported: false,
            apollo_installed: false,
            apollo_running: false,
            zero_pin_ready: false,
            needs_credentials: false,
            apollo_username: None,
            summary: "非 Windows 平台".to_string(),
        }
    }

    #[cfg(target_os = "windows")]
    fn initializing() -> Self {
        Self {
            supported: true,
            apollo_installed: false,
            apollo_running: false,
            zero_pin_ready: false,
            needs_credentials: false,
            apollo_username: None,
            summary: "正在连接本机 LinkPulseService 被控服务…".to_string(),
        }
    }

    #[cfg(target_os = "windows")]
    fn from_runtime_status(rt: &HostRuntimeStatus) -> Self {
        Self {
            supported: true,
            apollo_installed: rt.engine_installed,
            apollo_running: rt.engine_running,
            zero_pin_ready: rt.engine_running,
            // De-shelled LinkPulse engine uses per-launch 256-bit ephemeral Bearer token
            // via LinkPulseService; manual 47990 Web UI credentials are permanently eliminated.
            needs_credentials: false,
            apollo_username: None,
            summary: rt.summary.clone(),
        }
    }
}

#[cfg(target_os = "windows")]
#[allow(dead_code)]
struct WinHostInner {
    client: Arc<WindowsHostControlClient>,
    status: RwLock<WinHostStatus>,
    probe_lock: tokio::sync::Mutex<()>,
}

/// Compatibility bridge around [`WindowsHostControlClient`] (pure Named Pipe IPC client;
/// never spawns or leaks legacy `ApolloSupervisor` child handles).
#[allow(dead_code)]
pub struct WinHostController {
    #[cfg(target_os = "windows")]
    inner: Arc<WinHostInner>,
}

#[allow(dead_code)]
impl WinHostController {
    pub fn init(data_dir: &Path) -> Self {
        #[cfg(target_os = "windows")]
        {
            Self {
                inner: Arc::new(WinHostInner {
                    client: Arc::new(WindowsHostControlClient::with_config(
                        default_windows_host_control_config(data_dir),
                    )),
                    status: RwLock::new(WinHostStatus::initializing()),
                    probe_lock: tokio::sync::Mutex::new(()),
                }),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = data_dir;
            Self {}
        }
    }

    /// Returns the underlying unified [`HostControlContract`] client.
    #[allow(dead_code)]
    pub fn contract(&self) -> Arc<dyn HostControlContract> {
        #[cfg(target_os = "windows")]
        {
            Arc::clone(&self.inner.client) as Arc<dyn HostControlContract>
        }
        #[cfg(not(target_os = "windows"))]
        {
            Arc::new(linkpulse_core::NoopHostControl::default())
        }
    }

    pub fn status(&self) -> WinHostStatus {
        #[cfg(target_os = "windows")]
        {
            self.inner
                .status
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| WinHostStatus::initializing())
        }
        #[cfg(not(target_os = "windows"))]
        {
            WinHostStatus::unsupported()
        }
    }

    pub async fn bootstrap_and_probe(
        &self,
        allow_remote: bool,
        app_handle: Option<&AppHandle>,
    ) -> WinHostStatus {
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (allow_remote, app_handle);
            WinHostStatus::unsupported()
        }

        #[cfg(target_os = "windows")]
        {
            let _guard = self.inner.probe_lock.lock().await;
            let result = self.inner.client.set_allow_remote(allow_remote).await;
            let status = match result {
                Ok(rt) => {
                    if let Some(handle) = app_handle {
                        let _ = handle.emit("linkpulse://host-status-updated", &rt);
                    }
                    WinHostStatus::from_runtime_status(&rt)
                }
                Err(err) => WinHostStatus {
                    supported: true,
                    apollo_installed: false,
                    apollo_running: false,
                    zero_pin_ready: false,
                    needs_credentials: false,
                    apollo_username: None,
                    summary: format!("连接 LinkPulseService 失败: {err}"),
                },
            };
            self.set_status(status.clone(), app_handle);
            status
        }
    }

    /// Legacy compatibility shim: de-shelled LinkPulse engine no longer requires manual 47990
    /// Web UI credentials; simply refreshes live status from `LinkPulseService`.
    pub async fn save_apollo_credentials(
        &self,
        _username: String,
        _password: String,
        app_handle: Option<&AppHandle>,
    ) -> Result<WinHostStatus, String> {
        #[cfg(not(target_os = "windows"))]
        {
            let _ = app_handle;
            Err("仅 Windows 端支持配置本地被控服务".to_string())
        }

        #[cfg(target_os = "windows")]
        {
            Ok(self.bootstrap_and_probe(true, app_handle).await)
        }
    }

    pub async fn handle_silent_pair_pin(
        &self,
        engine: Arc<LinkPulseEngine>,
        app_handle: AppHandle,
        session_id: Uuid,
        target_device_id: String,
        pin: String,
        client_name: String,
    ) {
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (
                engine,
                app_handle,
                session_id,
                target_device_id,
                pin,
                client_name,
            );
        }

        #[cfg(target_os = "windows")]
        {
            if !engine.local_host_state().allow_remote {
                let reply = SignalingMessage::SilentPairResult {
                    session_id,
                    target_device_id,
                    success: false,
                    method: "linkpulse_service_pin".to_string(),
                    error: Some("目标 Windows 设备已关闭「允许本机被远程」".to_string()),
                };
                let _ = engine.send_signaling(reply).await;
                return;
            }

            if !self.status().zero_pin_ready {
                let _ = self.bootstrap_and_probe(true, Some(&app_handle)).await;
            }

            let (success, error) = match self
                .inner
                .client
                .submit_engine_pin(&pin, &client_name)
                .await
            {
                Ok(()) => {
                    tracing::info!(
                        %session_id,
                        %target_device_id,
                        %client_name,
                        "Windows host completed zero-PIN pairing via LinkPulseService Named Pipe"
                    );
                    let _ = app_handle.emit(
                        "linkpulse://host-notice",
                        format!("已完成与 {client_name} 的免 PIN 自动配对"),
                    );
                    (true, None)
                }
                Err(err) => {
                    tracing::error!(
                        %session_id,
                        error = %err,
                        "Windows host failed zero-PIN pairing via LinkPulseService"
                    );
                    (false, Some(err.to_string()))
                }
            };

            let reply = SignalingMessage::SilentPairResult {
                session_id,
                target_device_id,
                success,
                method: "linkpulse_service_pin".to_string(),
                error,
            };
            if let Err(err) = engine.send_signaling(reply).await {
                tracing::error!(
                    %session_id,
                    error = %err,
                    "Failed to send SilentPairResult back to Control Server"
                );
            }
        }
    }

    pub async fn handle_silent_pair_cert(
        &self,
        session_id: Uuid,
        _client_cert_pem: String,
        _client_unique_id: Option<String>,
        _client_name: Option<String>,
    ) {
        // De-shelled `linkpulse-engine.exe` is managed exclusively via LinkPulseService Named Pipe
        // OTP / PIN APIs; direct `sunshine_state.json` mutation from the unprivileged UI process
        // is intentionally retired.
        tracing::debug!(
            %session_id,
            "Skipping legacy direct state-file injection; LinkPulseService IPC pairing is active"
        );
    }

    pub async fn shutdown(&self) {
        #[cfg(target_os = "windows")]
        {
            // Cleanly releases client handles (and any dev-only direct engine);
            // never terminates the system `LinkPulseService`.
            let _ = self.inner.client.shutdown().await;
        }
    }

    #[cfg(target_os = "windows")]
    fn set_status(&self, status: WinHostStatus, app_handle: Option<&AppHandle>) {
        if let Ok(mut guard) = self.inner.status.write() {
            *guard = status.clone();
        }
        if let Some(handle) = app_handle {
            let _ = handle.emit("linkpulse://win-host-status", &status);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_direct_dev_fallback_disabled_in_release_builds() {
        assert!(!resolve_allow_direct_dev_fallback(false));
        assert!(resolve_allow_direct_dev_fallback(true));

        #[cfg(target_os = "windows")]
        {
            let cfg = default_windows_host_control_config(Path::new("test-data"));
            assert_eq!(cfg.allow_direct_dev_fallback, cfg!(debug_assertions));
        }
    }

    #[test]
    fn windows_secret_vault_encrypts_and_roundtrips_without_plaintext_on_disk() {
        let dir = std::env::temp_dir().join(format!("lp-win-vault-{}", Uuid::new_v4()));
        let vault = create_secret_vault(&dir);

        assert_eq!(vault.get_secret("jwt").expect("get missing"), None);
        let secret = b"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig";
        vault.set_secret("jwt", secret).expect("set secret");
        assert_eq!(
            vault.get_secret("jwt").expect("get secret").as_deref(),
            Some(secret.as_slice())
        );

        #[cfg(target_os = "windows")]
        {
            let dpapi_path = dir.join("linkpulse_secrets_dpapi.json");
            let on_disk = std::fs::read_to_string(&dpapi_path).expect("read dpapi vault file");
            assert!(
                !on_disk.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"),
                "WindowsDpapiVault must never store plaintext JWT on disk"
            );
        }

        vault.delete_secret("jwt").expect("delete secret");
        assert_eq!(vault.get_secret("jwt").expect("get deleted"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
