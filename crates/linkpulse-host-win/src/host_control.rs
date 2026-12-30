//! Implementations of [`linkpulse_core::HostControlContract`] (`HOST_CONTRACT_VERSION = 1`)
//! for Windows:
//!
//! - [`ServiceHostController`]: runs inside `LinkPulseService.exe` (Session 0) and directly
//!   supervises `linkpulse-engine.exe` + `SendSAS(FALSE)`.
//! - [`WindowsHostControlClient`]: lightweight client embedded in the Tauri desktop app;
//!   connects to `LinkPulseService` over `\\.\pipe\LinkPulse.HostCtrl`, holding zero child
//!   process handles in production, with optional dev-mode fallback to a local de-shelled engine
//!   when the Windows service is not installed.

use std::{path::PathBuf, sync::Arc};

use async_trait::async_trait;
use chrono::Utc;
use linkpulse_core::{
    host_control::rpc_methods, HostControlContract, HostControlError,
};
use linkpulse_proto::{
    AudioCaptureMode, EngineOtpTicket, HostCapabilities, HostDegradationCode, HostRuntimeStatus,
    HostSupportLevel, LinkPulsePermission, PairedEngineClient, PermissionKind,
    VirtualDisplayCapability, DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
    DEFAULT_LINKPULSE_LAN_CTRL_PORT, DEFAULT_LINKPULSE_RTSP_PORT, HOST_CONTRACT_VERSION,
};
use serde_json::json;
use tokio::sync::Mutex;

use crate::{
    engine_proc::{discover_engine_binary, EngineProcessConfig, EngineProcessManager},
    pipe_ipc::{
        inject_sas_ctrl_alt_del, PipeRpcClient, HOST_CTRL_PIPE_NAME, RPC_METHOD_ISOLATE_ENGINE,
        RPC_METHOD_VERIFY_CLIENT_PERMISSION,
    },
    sudovda::detect_sudovda_driver,
};

/// Server-side [`HostControlContract`] implementation executed inside `LinkPulseService.exe`
/// (and used as the direct dev-mode fallback when the SCM service is not installed).
pub struct ServiceHostController {
    engine: Arc<EngineProcessManager>,
}

impl ServiceHostController {
    pub fn new(engine: Arc<EngineProcessManager>) -> Self {
        Self { engine }
    }

    pub fn engine(&self) -> &Arc<EngineProcessManager> {
        &self.engine
    }
}

#[async_trait]
impl HostControlContract for ServiceHostController {
    async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
        self.engine.status().await
    }

    async fn probe(&self, allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.engine.probe(allow_remote).await
    }

    async fn set_allow_remote(&self, allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.engine.set_allow_remote(allow).await
    }

    async fn issue_engine_otp(
        &self,
        client_name: &str,
    ) -> Result<EngineOtpTicket, HostControlError> {
        self.engine.issue_otp(client_name).await
    }

    async fn submit_engine_pin(
        &self,
        pin: &str,
        client_name: &str,
    ) -> Result<(), HostControlError> {
        self.engine.submit_pin(pin, client_name).await
    }

    async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
        self.engine.list_clients().await
    }

    async fn update_client_permission(
        &self,
        uuid: &str,
        perm: LinkPulsePermission,
        always_vdisp: bool,
    ) -> Result<(), HostControlError> {
        self.engine
            .update_client_permission(uuid, perm, always_vdisp)
            .await
    }

    async fn revoke_client(&self, uuid: &str) -> Result<(), HostControlError> {
        self.engine.revoke_client(uuid).await
    }

    async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), HostControlError> {
        self.engine.disconnect_session(uuid).await
    }

    async fn send_sas(&self) -> Result<(), HostControlError> {
        inject_sas_ctrl_alt_del()
    }

    async fn open_permission_settings(
        &self,
        _kind: PermissionKind,
    ) -> Result<(), HostControlError> {
        // Plan 00 §4.2: Windows returns Ok(()) (macOS opens System Settings deep-links).
        Ok(())
    }

    async fn shutdown(&self) -> Result<(), HostControlError> {
        self.engine.shutdown().await;
        Ok(())
    }

    async fn verify_client_permission(
        &self,
        uuid: &str,
        expected: LinkPulsePermission,
    ) -> Result<bool, HostControlError> {
        self.engine.verify_client_permission(uuid, expected).await
    }

    async fn isolate_engine(&self, reason: &str) -> Result<HostRuntimeStatus, HostControlError> {
        self.engine.isolate_engine(reason).await
    }
}

/// Configuration for [`WindowsHostControlClient`].
#[derive(Debug, Clone)]
pub struct WindowsHostControlConfig {
    /// Named Pipe endpoint served by `LinkPulseService.exe` (defaults to `\\.\pipe\LinkPulse.HostCtrl`).
    pub pipe_name: String,
    /// Desktop app data directory used only for dev-mode direct engine fallback.
    pub data_dir: PathBuf,
    /// When `true` and `LinkPulseService` is unreachable, falls back to launching a bundled
    /// `linkpulse-engine.exe` directly in user mode (dev/portable runs). When `false`, strictly
    /// reports `ServiceNotInstalled` / `ServiceUnavailable`.
    pub allow_direct_dev_fallback: bool,
    /// Optional explicit override for the de-shelled engine binary path in dev fallback mode.
    pub engine_binary_override: Option<PathBuf>,
}

impl WindowsHostControlConfig {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            pipe_name: HOST_CTRL_PIPE_NAME.to_string(),
            data_dir: data_dir.into(),
            allow_direct_dev_fallback: true,
            engine_binary_override: None,
        }
    }
}

/// Desktop-side Windows [`HostControlContract`] client.
///
/// Prefers `\\.\pipe\LinkPulse.HostCtrl` (owned by `LinkPulseService`), eliminating child process
/// handle leaks and manual 47990 Web UI credentials. If `LinkPulseService` is stopped or not
/// installed during local development, gracefully degrades to an optional direct de-shelled engine
/// supervisor or surfaces accurate `ServiceNotInstalled` / `ServiceUnavailable` status.
pub struct WindowsHostControlClient {
    config: WindowsHostControlConfig,
    pipe: PipeRpcClient,
    dev_fallback: Mutex<Option<Arc<ServiceHostController>>>,
}

impl WindowsHostControlClient {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self::with_config(WindowsHostControlConfig::new(data_dir))
    }

    pub fn with_config(config: WindowsHostControlConfig) -> Self {
        let pipe = PipeRpcClient::new(config.pipe_name.clone());
        Self {
            config,
            pipe,
            dev_fallback: Mutex::new(None),
        }
    }

    pub fn pipe_name(&self) -> &str {
        self.pipe.pipe_name()
    }

    async fn get_or_init_dev_fallback(&self) -> Option<Arc<ServiceHostController>> {
        if !self.config.allow_direct_dev_fallback {
            return None;
        }
        let mut guard = self.dev_fallback.lock().await;
        if let Some(ref existing) = *guard {
            return Some(Arc::clone(existing));
        }

        let bin = discover_engine_binary(self.config.engine_binary_override.as_deref())?;
        let engine_cfg = EngineProcessConfig {
            binary_path: Some(bin),
            data_dir: self.config.data_dir.join("engine"),
            log_dir: self.config.data_dir.join("logs"),
            run_in_session_0_service: false,
            ..Default::default()
        };
        let controller = Arc::new(ServiceHostController::new(Arc::new(
            EngineProcessManager::new(engine_cfg),
        )));
        *guard = Some(Arc::clone(&controller));
        Some(controller)
    }

    fn service_unavailable_status(&self, allow_remote: bool, detail: &str) -> HostRuntimeStatus {
        let service_installed = is_linkpulse_service_installed();
        let engine_installed =
            discover_engine_binary(self.config.engine_binary_override.as_deref()).is_some();
        let sudovda = detect_sudovda_driver();

        let (degradation, summary) = if !cfg!(target_os = "windows") {
            (
                HostDegradationCode::UnsupportedHardwareOrOs,
                "当前非 Windows 平台，Windows 被控客户端不可用".to_string(),
            )
        } else if !service_installed {
            (
                HostDegradationCode::ServiceNotInstalled,
                format!(
                    "未检测到 LinkPulseService 系统服务，请使用瞬连 Windows 一体化安装包安装（{detail}）"
                ),
            )
        } else {
            (
                HostDegradationCode::ServiceUnavailable,
                format!(
                    "LinkPulseService 后台服务未启动或暂不可达，请在服务管理器启动或重新安装（{detail}）"
                ),
            )
        };

        let support_level = if cfg!(target_os = "windows") {
            HostSupportLevel::FullHost
        } else {
            HostSupportLevel::ControllerOnlyFallback
        };

        HostRuntimeStatus {
            contract_version: HOST_CONTRACT_VERSION,
            support_level,
            allow_remote,
            engine_installed,
            engine_running: false,
            view_only_enforced: false,
            low_power_mode_enabled: false,
            active_sessions: 0,
            host_spki_sha256: None,
            degradation: Some(degradation),
            missing_permissions: Vec::new(),
            capabilities: HostCapabilities {
                contract_version: HOST_CONTRACT_VERSION,
                support_level,
                virtual_display: if sudovda.installed {
                    VirtualDisplayCapability::Ready
                } else {
                    VirtualDisplayCapability::DriverMissing
                },
                audio_capture: AudioCaptureMode::WasapiLoopback,
                supports_sas: cfg!(target_os = "windows"),
                supports_per_client_virtual_display: sudovda.installed,
                stream_http_port: DEFAULT_LINKPULSE_HTTP_PORT,
                stream_https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
                lan_ctrl_port: DEFAULT_LINKPULSE_LAN_CTRL_PORT,
                rtsp_port: DEFAULT_LINKPULSE_RTSP_PORT,
                ..HostCapabilities::default()
            },
            summary,
            updated_at: Utc::now(),
        }
    }
}

#[async_trait]
impl HostControlContract for WindowsHostControlClient {
    async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
        match self
            .pipe
            .call::<HostRuntimeStatus>(rpc_methods::GET_STATUS, json!({}))
            .await
        {
            Ok(st) => Ok(st),
            Err(HostControlError::Unavailable(reason)) => {
                if let Some(fallback) = self.get_or_init_dev_fallback().await {
                    return fallback.status().await;
                }
                Ok(self.service_unavailable_status(false, &reason))
            }
            Err(HostControlError::Unsupported) => {
                Ok(self.service_unavailable_status(false, "non-Windows"))
            }
            Err(err) => Err(err),
        }
    }

    async fn probe(&self, allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
        match self
            .pipe
            .call::<HostRuntimeStatus>(
                rpc_methods::PROBE,
                json!({ "allow_remote": allow_remote }),
            )
            .await
        {
            Ok(st) => Ok(st),
            Err(HostControlError::Unavailable(reason)) => {
                if let Some(fallback) = self.get_or_init_dev_fallback().await {
                    return fallback.probe(allow_remote).await;
                }
                Ok(self.service_unavailable_status(allow_remote, &reason))
            }
            Err(HostControlError::Unsupported) => {
                Ok(self.service_unavailable_status(allow_remote, "non-Windows"))
            }
            Err(err) => Err(err),
        }
    }

    async fn set_allow_remote(&self, allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
        match self
            .pipe
            .call::<HostRuntimeStatus>(rpc_methods::SET_ALLOW_REMOTE, json!({ "allow": allow }))
            .await
        {
            Ok(st) => Ok(st),
            Err(HostControlError::Unavailable(reason)) => {
                if let Some(fallback) = self.get_or_init_dev_fallback().await {
                    return fallback.set_allow_remote(allow).await;
                }
                Ok(self.service_unavailable_status(allow, &reason))
            }
            Err(HostControlError::Unsupported) => {
                Ok(self.service_unavailable_status(allow, "non-Windows"))
            }
            Err(err) => Err(err),
        }
    }

    async fn issue_engine_otp(
        &self,
        client_name: &str,
    ) -> Result<EngineOtpTicket, HostControlError> {
        match self
            .pipe
            .call::<EngineOtpTicket>(
                rpc_methods::ISSUE_OTP,
                json!({ "client_name": client_name }),
            )
            .await
        {
            Ok(ticket) => Ok(ticket),
            Err(HostControlError::Unavailable(reason)) => {
                if let Some(fallback) = self.get_or_init_dev_fallback().await {
                    return fallback.issue_engine_otp(client_name).await;
                }
                Err(HostControlError::Unavailable(reason))
            }
            Err(err) => Err(err),
        }
    }

    async fn submit_engine_pin(
        &self,
        pin: &str,
        client_name: &str,
    ) -> Result<(), HostControlError> {
        match self
            .pipe
            .call_unit(
                rpc_methods::SUBMIT_PIN,
                json!({ "pin": pin, "client_name": client_name }),
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(HostControlError::Unavailable(reason)) => {
                if let Some(fallback) = self.get_or_init_dev_fallback().await {
                    return fallback.submit_engine_pin(pin, client_name).await;
                }
                Err(HostControlError::Unavailable(reason))
            }
            Err(err) => Err(err),
        }
    }

    async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
        match self
            .pipe
            .call::<Vec<PairedEngineClient>>(rpc_methods::LIST_CLIENTS, json!({}))
            .await
        {
            Ok(clients) => Ok(clients),
            Err(HostControlError::Unavailable(reason)) => {
                if let Some(fallback) = self.get_or_init_dev_fallback().await {
                    return fallback.list_clients().await;
                }
                Err(HostControlError::Unavailable(reason))
            }
            Err(err) => Err(err),
        }
    }

    async fn update_client_permission(
        &self,
        uuid: &str,
        perm: LinkPulsePermission,
        always_vdisp: bool,
    ) -> Result<(), HostControlError> {
        match self
            .pipe
            .call_unit(
                rpc_methods::UPDATE_CLIENT_PERMISSION,
                json!({
                    "uuid": uuid,
                    "permission": perm,
                    "always_use_virtual_display": always_vdisp,
                }),
            )
            .await
        {
            Ok(()) => Ok(()),
            Err(HostControlError::Unavailable(reason)) => {
                if let Some(fallback) = self.get_or_init_dev_fallback().await {
                    return fallback
                        .update_client_permission(uuid, perm, always_vdisp)
                        .await;
                }
                Err(HostControlError::Unavailable(reason))
            }
            Err(err) => Err(err),
        }
    }

    async fn revoke_client(&self, uuid: &str) -> Result<(), HostControlError> {
        match self
            .pipe
            .call_unit(rpc_methods::REVOKE_CLIENT, json!({ "uuid": uuid }))
            .await
        {
            Ok(()) => Ok(()),
            Err(HostControlError::Unavailable(reason)) => {
                if let Some(fallback) = self.get_or_init_dev_fallback().await {
                    return fallback.revoke_client(uuid).await;
                }
                Err(HostControlError::Unavailable(reason))
            }
            Err(HostControlError::ClientNotFound(id)) => Err(HostControlError::ClientNotFound(id)),
            Err(HostControlError::EngineNotRunning) => Err(HostControlError::EngineNotRunning),
            Err(err) => {
                if !err
                    .to_string()
                    .contains("EngineIsolatedAfterRevokeFailure")
                {
                    let reason = format!("通过 Named Pipe 撤销客户端 {uuid} 失败: {err}");
                    let _ = self.isolate_engine(&reason).await;
                }
                Err(err)
            }
        }
    }

    async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), HostControlError> {
        match self
            .pipe
            .call_unit(rpc_methods::DISCONNECT_SESSION, json!({ "uuid": uuid }))
            .await
        {
            Ok(()) => Ok(()),
            Err(HostControlError::Unavailable(reason)) => {
                if let Some(fallback) = self.get_or_init_dev_fallback().await {
                    return fallback.disconnect_session(uuid).await;
                }
                Err(HostControlError::Unavailable(reason))
            }
            Err(err) => Err(err),
        }
    }

    async fn send_sas(&self) -> Result<(), HostControlError> {
        match self.pipe.call_unit(rpc_methods::SEND_SAS, json!({})).await {
            Ok(()) => Ok(()),
            Err(HostControlError::Unavailable(reason)) => {
                if let Some(fallback) = self.get_or_init_dev_fallback().await {
                    return fallback.send_sas().await;
                }
                Err(HostControlError::Unavailable(reason))
            }
            Err(err) => Err(err),
        }
    }

    async fn open_permission_settings(
        &self,
        _kind: PermissionKind,
    ) -> Result<(), HostControlError> {
        Ok(())
    }

    async fn shutdown(&self) -> Result<(), HostControlError> {
        // Plan 00 §4.2: Closing the Windows desktop app MUST NOT kill the system service
        // `LinkPulseService`; only tear down any dev-mode in-process fallback engine we started.
        if let Some(fallback) = self.dev_fallback.lock().await.take() {
            let _ = fallback.shutdown().await;
        }
        Ok(())
    }

    async fn verify_client_permission(
        &self,
        uuid: &str,
        expected: LinkPulsePermission,
    ) -> Result<bool, HostControlError> {
        match self
            .pipe
            .call::<bool>(
                RPC_METHOD_VERIFY_CLIENT_PERMISSION,
                json!({
                    "uuid": uuid,
                    "permission": expected,
                }),
            )
            .await
        {
            Ok(matched) => Ok(matched),
            Err(HostControlError::Unsupported) => {
                let clients = self.list_clients().await?;
                let trimmed = uuid.trim();
                let expected_bits = expected.to_apollo_bits();
                Ok(clients
                    .iter()
                    .find(|c| c.uuid.eq_ignore_ascii_case(trimmed))
                    .is_some_and(|c| {
                        c.permission == expected && c.permission.to_apollo_bits() == expected_bits
                    }))
            }
            Err(HostControlError::Unavailable(reason)) => {
                if let Some(fallback) = self.get_or_init_dev_fallback().await {
                    return fallback.verify_client_permission(uuid, expected).await;
                }
                Err(HostControlError::Unavailable(reason))
            }
            Err(err) => Err(err),
        }
    }

    async fn isolate_engine(&self, reason: &str) -> Result<HostRuntimeStatus, HostControlError> {
        match self
            .pipe
            .call::<HostRuntimeStatus>(
                RPC_METHOD_ISOLATE_ENGINE,
                json!({ "reason": reason }),
            )
            .await
        {
            Ok(mut status) => {
                if !status.engine_running
                    && status.degradation
                        != Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)
                {
                    status.degradation =
                        Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure);
                    status.summary = format!(
                        "因撤权失败已触发 Fail-Closed 隔离，串流引擎已强制停止（{reason}）"
                    );
                }
                Ok(status)
            }
            Err(HostControlError::Unsupported) => {
                let _ = self.disconnect_session(None).await;
                let mut status = self.set_allow_remote(false).await?;
                if !status.engine_running {
                    status.degradation =
                        Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure);
                    status.summary = format!(
                        "因撤权失败已触发 Fail-Closed 隔离，串流引擎已强制停止（{reason}）"
                    );
                }
                Ok(status)
            }
            Err(HostControlError::Unavailable(unavail)) => {
                if let Some(fallback) = self.get_or_init_dev_fallback().await {
                    return fallback.isolate_engine(reason).await;
                }
                Err(HostControlError::Unavailable(unavail))
            }
            Err(err) => Err(err),
        }
    }
}

/// Checks whether the `LinkPulseService` binary/service installation exists on this Windows host.
fn is_linkpulse_service_installed() -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::{Command, Stdio};

        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if let Ok(status) = Command::new("sc.exe")
            .args(["query", "LinkPulseService"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .status()
        {
            return status.success();
        }
        std::path::Path::new(r"C:\Program Files\LinkPulse\linkpulse-service.exe").is_file()
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}
