use async_trait::async_trait;
use linkpulse_proto::{
    EngineOtpTicket, HostRuntimeStatus, LinkPulsePermission, PairedEngineClient, PermissionKind,
};
use thiserror::Error;

/// Frozen JSON-RPC 2.0 method names (`HOST_CONTRACT_VERSION = 1`, `Plan 00 §4.2`).
///
/// Windows Named Pipe (`\\.\pipe\LinkPulse.HostCtrl`) and macOS host supervisors map
/// 1:1 between these method names and [`HostControlContract`].
pub mod rpc_methods {
    pub const GET_STATUS: &str = "host.get_status";
    pub const PROBE: &str = "host.probe";
    pub const SET_ALLOW_REMOTE: &str = "host.set_allow_remote";
    pub const ISSUE_OTP: &str = "host.issue_otp";
    pub const SUBMIT_PIN: &str = "host.submit_pin";
    pub const LIST_CLIENTS: &str = "host.clients.list";
    pub const UPDATE_CLIENT_PERMISSION: &str = "host.clients.update_permission";
    pub const REVOKE_CLIENT: &str = "host.clients.revoke";
    pub const DISCONNECT_SESSION: &str = "host.session.disconnect";
    pub const SEND_SAS: &str = "host.input.send_sas";
    pub const OPEN_PERMISSION_SETTINGS: &str = "host.open_permission_settings";
    pub const SHUTDOWN: &str = "host.shutdown";
}

/// Unified error type returned by platform host controllers implementing [`HostControlContract`].
#[derive(Debug, Error)]
pub enum HostControlError {
    #[error("当前平台不支持该被控操作")]
    Unsupported,
    #[error("本地被控服务不可用: {0}")]
    Unavailable(String),
    #[error("缺少系统权限: {0}")]
    PermissionDenied(String),
    #[error("请求参数无效: {0}")]
    InvalidRequest(String),
    #[error("串流引擎尚未运行")]
    EngineNotRunning,
    #[error("未找到已配对客户端: {0}")]
    ClientNotFound(String),
    #[error("宿主控制 IPC 通信失败: {0}")]
    Ipc(String),
    #[error("宿主控制内部错误: {0}")]
    Internal(String),
}

/// Frozen cross-platform host control contract (`HOST_CONTRACT_VERSION = 1`).
///
/// Strictly aligns with the 12 JSON-RPC 2.0 methods in `Plan 00 §4.2`:
/// - Windows (`Track B2`): asynchronous client over `\\.\pipe\LinkPulse.HostCtrl` to `LinkPulseService`
/// - macOS (`Track C2`): in-process supervisor managing `Contents/MacOS/linkpulse-mac-engine`
/// - Unsupported / controller-only platforms: [`NoopHostControl`]
#[async_trait]
pub trait HostControlContract: Send + Sync {
    /// `host.get_status`: returns live support level, engine state, SPKI fingerprint,
    /// degradation code, and real hardware capabilities.
    async fn status(&self) -> Result<HostRuntimeStatus, HostControlError>;

    /// `host.probe`: refreshes hardware/driver/permission probes and checks engine health.
    async fn probe(&self, allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError>;

    /// `host.set_allow_remote`: enables or disables hosting.
    ///
    /// Hard constraint: `allow = false` MUST disconnect all active sessions before stopping
    /// the underlying streaming engine process.
    async fn set_allow_remote(&self, allow: bool) -> Result<HostRuntimeStatus, HostControlError>;

    /// `host.issue_otp`: asks the loopback engine to issue a 180-second one-time `{pin, passphrase}`.
    async fn issue_engine_otp(&self, client_name: &str)
        -> Result<EngineOtpTicket, HostControlError>;

    /// `host.submit_pin`: compatibility/fallback 4-digit PIN pairing submission without restart.
    async fn submit_engine_pin(
        &self,
        pin: &str,
        client_name: &str,
    ) -> Result<(), HostControlError>;

    /// `host.clients.list`: lists all paired clients and their live permission flags in the engine.
    async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError>;

    /// `host.clients.update_permission`: updates a paired client's permission mask and
    /// per-client virtual display preference (must be invoked after pairing to overcome Apollo's
    /// 2nd-device `view|list` default trap, and supports hot view-only toggling).
    async fn update_client_permission(
        &self,
        uuid: &str,
        perm: LinkPulsePermission,
        always_vdisp: bool,
    ) -> Result<(), HostControlError>;

    /// `host.clients.revoke`: revokes a paired client and immediately disconnects its session.
    async fn revoke_client(&self, uuid: &str) -> Result<(), HostControlError>;

    /// `host.session.disconnect`: disconnects the specified client session, or all active sessions
    /// when `uuid` is `None`.
    async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), HostControlError>;

    /// `host.input.send_sas`: injects `Ctrl+Alt+Del` via Windows Session 0 `SendSAS`;
    /// macOS returns `Err(HostControlError::Unsupported)`.
    async fn send_sas(&self) -> Result<(), HostControlError>;

    /// `host.open_permission_settings`: opens OS privacy settings deep-link on macOS;
    /// returns `Ok(())` on Windows.
    async fn open_permission_settings(
        &self,
        kind: PermissionKind,
    ) -> Result<(), HostControlError>;

    /// `host.shutdown`: cleanly releases IPC handles / child engine on desktop exit
    /// (Windows desktop does NOT kill `LinkPulseService`).
    async fn shutdown(&self) -> Result<(), HostControlError>;

    /// Verifies by live read-back from the engine that `uuid` currently holds the expected
    /// media permission mask (never trusts a blind write-only call).
    async fn verify_client_permission(
        &self,
        uuid: &str,
        expected: LinkPulsePermission,
    ) -> Result<bool, HostControlError> {
        let clients = self.list_clients().await?;
        Ok(clients
            .iter()
            .find(|c| c.uuid == uuid)
            .is_some_and(|c| c.permission == expected))
    }

    /// Fail-closed engine isolation invoked when `revoke_client` fails so a revoked peer
    /// cannot continue connecting directly to the external media engine.
    async fn isolate_engine(&self, _reason: &str) -> Result<HostRuntimeStatus, HostControlError> {
        let _ = self.disconnect_session(None).await;
        self.set_allow_remote(false).await
    }
}

/// Controller-only / unsupported fallback implementation of [`HostControlContract`].
#[derive(Debug, Clone)]
pub struct NoopHostControl {
    reason: String,
}

impl Default for NoopHostControl {
    fn default() -> Self {
        Self {
            reason: "当前平台仅启用主控模式".to_string(),
        }
    }
}

impl NoopHostControl {
    pub fn with_reason(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
        }
    }
}

#[async_trait]
impl HostControlContract for NoopHostControl {
    async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
        Ok(HostRuntimeStatus::unsupported(&self.reason))
    }

    async fn probe(&self, _allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
        Ok(HostRuntimeStatus::unsupported(&self.reason))
    }

    async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
        Ok(HostRuntimeStatus::unsupported(&self.reason))
    }

    async fn issue_engine_otp(
        &self,
        _client_name: &str,
    ) -> Result<EngineOtpTicket, HostControlError> {
        Err(HostControlError::Unsupported)
    }

    async fn submit_engine_pin(
        &self,
        _pin: &str,
        _client_name: &str,
    ) -> Result<(), HostControlError> {
        Err(HostControlError::Unsupported)
    }

    async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
        Ok(Vec::new())
    }

    async fn update_client_permission(
        &self,
        _uuid: &str,
        _perm: LinkPulsePermission,
        _always_vdisp: bool,
    ) -> Result<(), HostControlError> {
        Err(HostControlError::Unsupported)
    }

    async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
        Err(HostControlError::Unsupported)
    }

    async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
        Err(HostControlError::Unsupported)
    }

    async fn send_sas(&self) -> Result<(), HostControlError> {
        Err(HostControlError::Unsupported)
    }

    async fn open_permission_settings(
        &self,
        _kind: PermissionKind,
    ) -> Result<(), HostControlError> {
        Ok(())
    }

    async fn shutdown(&self) -> Result<(), HostControlError> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use linkpulse_proto::{HostSupportLevel, HOST_CONTRACT_VERSION};

    use super::*;

    #[tokio::test]
    async fn noop_host_control_implements_trait_object() {
        let controller: Arc<dyn HostControlContract> = Arc::new(NoopHostControl::default());

        let st = controller.status().await.expect("status");
        assert_eq!(st.contract_version, HOST_CONTRACT_VERSION);
        assert_eq!(st.support_level, HostSupportLevel::ControllerOnlyFallback);
        assert!(!st.engine_running);

        assert!(controller.list_clients().await.expect("list").is_empty());
        assert!(matches!(
            controller.send_sas().await,
            Err(HostControlError::Unsupported)
        ));
        assert!(matches!(
            controller.issue_engine_otp("MacBook").await,
            Err(HostControlError::Unsupported)
        ));
        controller
            .open_permission_settings(PermissionKind::ScreenRecording)
            .await
            .expect("open_permission_settings noop");
        controller.shutdown().await.expect("shutdown noop");
    }
}
