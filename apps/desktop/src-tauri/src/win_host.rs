use std::path::Path;
use std::sync::Arc;

use linkpulse_core::LinkPulseEngine;
use serde::{Deserialize, Serialize};
use tauri::AppHandle;
use uuid::Uuid;

#[cfg(target_os = "windows")]
use std::{path::PathBuf, sync::RwLock, time::Duration};
#[cfg(target_os = "windows")]
use linkpulse_host_win::{
    discover_apollo_environment, probe_apollo_health, provision_apollo_credentials,
    verify_apollo_credentials, ApolloAuthCheck, ApolloProvisionResult, ApolloSupervisor,
    ApolloSupervisorConfig, HostConfigStore, HostPersistedConfig,
};
#[cfg(target_os = "windows")]
use linkpulse_proto::SignalingMessage;
#[cfg(target_os = "windows")]
use tauri::Emitter;

/// Live readiness snapshot for the integrated Windows Apollo + SudoVDA host runtime.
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
            summary: "正在检测本机 Apollo 与 SudoVDA 虚拟屏服务…".to_string(),
        }
    }
}

#[cfg(target_os = "windows")]
struct WinHostInner {
    data_dir: PathBuf,
    status: RwLock<WinHostStatus>,
    supervisor: tokio::sync::RwLock<Option<Arc<ApolloSupervisor>>>,
    bootstrap_lock: tokio::sync::Mutex<()>,
}

pub struct WinHostController {
    #[cfg(target_os = "windows")]
    inner: Arc<WinHostInner>,
}

impl WinHostController {
    pub fn init(data_dir: &Path) -> Self {
        #[cfg(target_os = "windows")]
        {
            Self {
                inner: Arc::new(WinHostInner {
                    data_dir: data_dir.to_path_buf(),
                    status: RwLock::new(WinHostStatus::initializing()),
                    supervisor: tokio::sync::RwLock::new(None),
                    bootstrap_lock: tokio::sync::Mutex::new(()),
                }),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = data_dir;
            Self {}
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
            return WinHostStatus::unsupported();
        }

        #[cfg(target_os = "windows")]
        {
            let _guard = self.inner.bootstrap_lock.lock().await;
            let status = self.bootstrap_locked(allow_remote).await;
            self.set_status(status.clone(), app_handle);
            status
        }
    }

    pub async fn save_apollo_credentials(
        &self,
        username: String,
        password: String,
        app_handle: Option<&AppHandle>,
    ) -> Result<WinHostStatus, String> {
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (username, password, app_handle);
            return Err("仅 Windows 端支持配置本地 Apollo 凭据".to_string());
        }

        #[cfg(target_os = "windows")]
        {
            let trimmed_user = username.trim().to_string();
            if trimmed_user.is_empty() || password.is_empty() {
                return Err("请填写完整的 Apollo Web UI 管理员用户名与密码".to_string());
            }

            let _guard = self.inner.bootstrap_lock.lock().await;
            let env = discover_apollo_environment(None, None, None, None, None);

            match verify_apollo_credentials(env.web_port, &trimmed_user, &password).await {
                ApolloAuthCheck::Valid => {}
                ApolloAuthCheck::Unconfigured => {
                    match provision_apollo_credentials(env.web_port, &trimmed_user, &password).await
                    {
                        ApolloProvisionResult::Provisioned => {}
                        ApolloProvisionResult::AlreadyConfigured => {
                            return Err(
                                "Apollo 已存在密码，请输入当前正确的 Web UI 管理员账号密码"
                                    .to_string(),
                            );
                        }
                        ApolloProvisionResult::Unreachable(err) => {
                            return Err(format!("无法连接本地 Apollo 服务 (47990): {err}"));
                        }
                    }
                }
                ApolloAuthCheck::Invalid => {
                    return Err(
                        "Apollo 管理员账号或密码不正确，请核对 https://localhost:47990 登录凭据"
                            .to_string(),
                    );
                }
                ApolloAuthCheck::Unreachable(err) => {
                    return Err(format!("无法连接本地 Apollo 服务 (47990): {err}"));
                }
            }

            let store = HostConfigStore::new(&self.inner.data_dir);
            let mut persisted = store.load().unwrap_or_default();
            persisted.apollo_username = Some(trimmed_user);
            persisted.apollo_password = Some(password);
            persisted.manage_apollo = Some(true);
            store
                .save(&persisted)
                .map_err(|err| format!("保存 Apollo 凭据失败: {err}"))?;

            let status = self.bootstrap_locked(true).await;
            self.set_status(status.clone(), app_handle);
            Ok(status)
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
            let _ = (engine, app_handle, session_id, target_device_id, pin, client_name);
        }

        #[cfg(target_os = "windows")]
        {
            if !engine.local_host_state().allow_remote {
                let reply = SignalingMessage::SilentPairResult {
                    session_id,
                    target_device_id,
                    success: false,
                    method: "apollo_api_pin".to_string(),
                    error: Some("目标 Windows 设备已关闭「允许本机被远程」".to_string()),
                };
                let _ = engine.send_signaling(reply).await;
                return;
            }

            // Re-bootstrap once if Apollo finished booting after app startup.
            if !self.status().zero_pin_ready {
                let _ = self.bootstrap_and_probe(true, Some(&app_handle)).await;
            }

            let supervisor = self.inner.supervisor.read().await.clone();
            let (success, error) = match supervisor {
                Some(sup) => match sup.submit_pin(&pin, &client_name).await {
                    Ok(()) => {
                        tracing::info!(
                            %session_id,
                            %target_device_id,
                            %client_name,
                            "Integrated Windows host completed zero-PIN pairing via Apollo /api/pin"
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
                            "Integrated Windows host failed zero-PIN pairing"
                        );
                        (false, Some(err.to_string()))
                    }
                },
                None => (
                    false,
                    Some(
                        "本机 Apollo 服务尚未就绪，请在 Windows 瞬连「偏好设置」中检查状态"
                            .to_string(),
                    ),
                ),
            };

            let reply = SignalingMessage::SilentPairResult {
                session_id,
                target_device_id,
                success,
                method: "apollo_api_pin".to_string(),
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
        client_cert_pem: String,
        client_unique_id: Option<String>,
        client_name: Option<String>,
    ) {
        #[cfg(not(target_os = "windows"))]
        {
            let _ = (session_id, client_cert_pem, client_unique_id, client_name);
        }

        #[cfg(target_os = "windows")]
        {
            let Some(supervisor) = self.inner.supervisor.read().await.clone() else {
                return;
            };
            if supervisor.state_file_path().is_none() {
                return;
            }
            match supervisor.inject_trusted_client_cert(
                &client_cert_pem,
                client_unique_id.as_deref(),
                client_name.as_deref(),
            ) {
                Ok(outcome) => {
                    tracing::info!(
                        %session_id,
                        state_path = %outcome.state_path.display(),
                        action = ?outcome.action,
                        "Updated sunshine_state.json trusted client entry"
                    );
                }
                Err(err) => {
                    // Non-fatal: Program Files config may require elevation while /api/pin succeeds without admin rights.
                    tracing::debug!(
                        %session_id,
                        error = %err,
                        "Skipped direct sunshine_state.json injection (zero-PIN /api/pin remains primary)"
                    );
                }
            }
        }
    }

    pub async fn shutdown(&self) {
        #[cfg(target_os = "windows")]
        {
            if let Some(sup) = self.inner.supervisor.read().await.clone() {
                sup.stop_managed_apollo().await;
            }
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

    #[cfg(target_os = "windows")]
    async fn bootstrap_locked(&self, allow_remote: bool) -> WinHostStatus {
        let store = HostConfigStore::new(&self.inner.data_dir);
        let mut persisted = store.load().unwrap_or_default();

        let env = discover_apollo_environment(
            persisted.apollo_bin.as_deref(),
            persisted.apollo_config_dir.as_deref(),
            persisted.apollo_http_port,
            persisted.apollo_https_port,
            persisted.apollo_web_port,
        );

        let apollo_installed = env.binary_path.as_ref().is_some_and(|p| p.is_file());

        let base_supervisor = Arc::new(ApolloSupervisor::new(ApolloSupervisorConfig {
            binary_path: env.binary_path.clone(),
            config_dir: env.config_dir.clone(),
            http_port: env.http_port,
            https_port: env.https_port,
            web_port: env.web_port,
            web_username: persisted.apollo_username.clone(),
            web_password: persisted.apollo_password.clone(),
            manage_apollo: allow_remote,
            enable_virtual_display: true,
            privacy_blank_screen: false,
            web_api_base_url: None,
            http_base_url: None,
        }));

        if allow_remote {
            if let Err(err) = base_supervisor.ensure_apollo_running().await {
                tracing::debug!(error = %err, "Apollo ensure_apollo_running did not start immediately");
            }
        }

        // Wait briefly on first boot right after installer launch if ApolloService is still initializing.
        let mut health = probe_apollo_health(&env).await;
        if !health.web_ui_port.reachable && allow_remote && apollo_installed {
            for _ in 0..4 {
                tokio::time::sleep(Duration::from_millis(800)).await;
                health = probe_apollo_health(&env).await;
                if health.web_ui_port.reachable {
                    break;
                }
            }
        }

        let apollo_running = health.http_port.reachable && health.web_ui_port.reachable;
        if !apollo_installed && !apollo_running {
            *self.inner.supervisor.write().await = Some(base_supervisor);
            return WinHostStatus {
                supported: true,
                apollo_installed: false,
                apollo_running: false,
                zero_pin_ready: false,
                needs_credentials: false,
                apollo_username: persisted.apollo_username,
                summary: "未检测到 Apollo 串流引擎，请使用瞬连 Windows 一体化安装包安装".to_string(),
            };
        }

        if !health.web_ui_port.reachable {
            *self.inner.supervisor.write().await = Some(base_supervisor);
            return WinHostStatus {
                supported: true,
                apollo_installed: true,
                apollo_running: false,
                zero_pin_ready: false,
                needs_credentials: false,
                apollo_username: persisted.apollo_username,
                summary: "Apollo 后台服务启动中，请稍候点击「重新检测」".to_string(),
            };
        }

        // Resolve or auto-provision Apollo Web UI credentials with zero user intervention on fresh installs.
        let (zero_pin_ready, needs_credentials, final_user, final_pass, summary) =
            resolve_or_provision_apollo_creds(env.web_port, &store, &mut persisted).await;

        let active_supervisor = Arc::new(ApolloSupervisor::new(ApolloSupervisorConfig {
            binary_path: env.binary_path,
            config_dir: env.config_dir,
            http_port: env.http_port,
            https_port: env.https_port,
            web_port: env.web_port,
            web_username: final_user.clone(),
            web_password: final_pass,
            manage_apollo: allow_remote,
            enable_virtual_display: true,
            privacy_blank_screen: false,
            web_api_base_url: None,
            http_base_url: None,
        }));
        *self.inner.supervisor.write().await = Some(active_supervisor);

        WinHostStatus {
            supported: true,
            apollo_installed: apollo_installed || apollo_running,
            apollo_running,
            zero_pin_ready: zero_pin_ready && apollo_running,
            needs_credentials,
            apollo_username: final_user,
            summary,
        }
    }
}

#[cfg(target_os = "windows")]
async fn resolve_or_provision_apollo_creds(
    web_port: u16,
    store: &HostConfigStore,
    persisted: &mut HostPersistedConfig,
) -> (bool, bool, Option<String>, Option<String>, String) {
    if let (Some(user), Some(pass)) = (
        persisted.apollo_username.clone().filter(|u| !u.trim().is_empty()),
        persisted.apollo_password.clone().filter(|p| !p.is_empty()),
    ) {
        match verify_apollo_credentials(web_port, &user, &pass).await {
            ApolloAuthCheck::Valid => {
                return (
                    true,
                    false,
                    Some(user),
                    Some(pass),
                    "Apollo + SudoVDA 已就绪 · 免 PIN 自动配对可用".to_string(),
                );
            }
            ApolloAuthCheck::Unconfigured => {
                if matches!(
                    provision_apollo_credentials(web_port, &user, &pass).await,
                    ApolloProvisionResult::Provisioned
                ) {
                    return (
                        true,
                        false,
                        Some(user),
                        Some(pass),
                        "Apollo + SudoVDA 已自动初始化 · 免 PIN 秒连可用".to_string(),
                    );
                }
            }
            ApolloAuthCheck::Invalid => {
                // Fall through: Apollo may already have a user-chosen password.
                return (
                    false,
                    true,
                    Some(user),
                    None,
                    "检测到已有 Apollo 管理员密码，请在下方填写一次即可启用免 PIN 配对".to_string(),
                );
            }
            ApolloAuthCheck::Unreachable(_) => {
                return (
                    false,
                    false,
                    Some(user),
                    Some(pass),
                    "正在等待 Apollo Web API 响应…".to_string(),
                );
            }
        }
    }

    // Fresh install with no persisted credentials: attempt zero-touch auto-provisioning!
    let auto_user = "linkpulse".to_string();
    let auto_pass = format!("lp-{}", Uuid::new_v4().simple());
    match provision_apollo_credentials(web_port, &auto_user, &auto_pass).await {
        ApolloProvisionResult::Provisioned => {
            persisted.apollo_username = Some(auto_user.clone());
            persisted.apollo_password = Some(auto_pass.clone());
            persisted.manage_apollo = Some(true);
            if let Err(err) = store.save(persisted) {
                tracing::warn!(error = %err, "Failed saving auto-provisioned Apollo credentials");
            }
            tracing::info!("Auto-provisioned fresh Apollo Web UI credentials with zero user interaction");
            (
                true,
                false,
                Some(auto_user),
                Some(auto_pass),
                "Apollo + SudoVDA 已自动配置 · 免 PIN 秒连可用".to_string(),
            )
        }
        ApolloProvisionResult::AlreadyConfigured => (
            false,
            true,
            persisted.apollo_username.clone(),
            None,
            "检测到本机已配置过 Apollo，请填写管理员账号密码以启用免 PIN 配对".to_string(),
        ),
        ApolloProvisionResult::Unreachable(_) => (
            false,
            false,
            persisted.apollo_username.clone(),
            persisted.apollo_password.clone(),
            "正在等待 Apollo 服务就绪…".to_string(),
        ),
    }
}

/// Wave 0 frozen contract entrypoint for Windows.
///
/// Track B2 replaces this placeholder with the `LinkPulseService` Named Pipe
/// (`\\.\pipe\LinkPulse.HostCtrl`) client while removing legacy `WinHostController`.
#[allow(dead_code)]
pub fn create_host_controller(
    data_dir: &Path,
    app_handle: AppHandle,
) -> Arc<dyn linkpulse_core::HostControlContract> {
    let _ = (data_dir, app_handle);
    Arc::new(linkpulse_core::NoopHostControl::default())
}
