//! Windows Host Supervisor & Daemon (`linkpulse-host-win`, GPL-3.0).
//!
//! Orchestrates Apollo (Sunshine fork + signed SudoVDA virtual display driver) on Windows,
//! keeps the host online on LinkPulse Control Server + mDNS, and performs zero-PIN silent
//! pairing via Apollo's local Web UI `/api/pin` endpoint and atomic `sunshine_state.json`
//! certificate injection.

pub mod apollo;
pub mod config;
pub mod runtime;

use std::path::PathBuf;

use thiserror::Error;

pub use crate::{
    apollo::{
        candidate_apollo_binary_paths, candidate_apollo_config_dirs, discover_apollo_binary,
        discover_apollo_config_dir, discover_apollo_environment, inject_trusted_client_cert_at_path,
        parse_apollo_pin_response, parse_server_info_xml, parse_sunshine_conf_port,
        probe_apollo_health, provision_apollo_credentials, provision_apollo_credentials_at_base,
        submit_pin_to_apollo_api, submit_pin_to_apollo_endpoint, verify_apollo_credentials,
        verify_apollo_credentials_at_base, ApolloAuthCheck, ApolloEnsureResult, ApolloEnvironment,
        ApolloHealthReport, ApolloProvisionResult, ApolloServerInfo, ApolloSupervisor,
        ApolloSupervisorConfig, CertInjectionAction, CertInjectionOutcome, PortProbeStatus,
        DEFAULT_APOLLO_HTTPS_PORT, DEFAULT_APOLLO_HTTP_PORT, DEFAULT_APOLLO_WEB_PORT,
        ENV_APOLLO_BIN, ENV_APOLLO_CONFIG_DIR, ENV_APOLLO_PASS, ENV_APOLLO_USER,
        SUNSHINE_CONF_FILE, SUNSHINE_STATE_FILE,
    },
    config::{
        cli_usage_text, default_data_dir, CliOptions, HostConfigStore, HostPersistedConfig,
        ENV_ACCOUNT, ENV_APOLLO_HTTPS_PORT, ENV_APOLLO_HTTP_PORT, ENV_APOLLO_WEB_PORT,
        ENV_DATA_DIR, ENV_DEVICE_NAME, ENV_PASSWORD, ENV_SERVER_URL, HOST_CONFIG_FILE_NAME,
    },
    runtime::{
        run_doctor, ControlServerCheck, DoctorReport, HostRuntime, HostRuntimeConfig,
        LocalNetworkCheck, ResolvedHostConfig,
    },
};

#[derive(Debug, Error)]
pub enum WinHostError {
    #[error("Windows host supervisor is only runnable on Windows hosts")]
    UnsupportedPlatform,
    #[error("配置错误: {0}")]
    Config(String),
    #[error("尚未登录 LinkPulse 账号，首次运行请提供 --account 与 --password（如需注册请追加 --register）")]
    AuthenticationRequired,
    #[error("未配置 Apollo Web UI 管理员凭据，请设置 --apollo-user / --apollo-pass 或环境变量 LINKPULSE_APOLLO_USER / LINKPULSE_APOLLO_PASS")]
    MissingApolloCredentials,
    #[error("Apollo 可执行文件未找到: {0}")]
    ApolloBinaryNotFound(String),
    #[error("Apollo 服务管理失败: {0}")]
    ServiceError(String),
    #[error("Apollo 状态文件处理失败: {0}")]
    StateFile(String),
    #[error("无效客户端证书: {0}")]
    InvalidCertificate(String),
    #[error("Apollo XML 解析失败: {0}")]
    XmlParse(String),
    #[error("{0}")]
    ApolloAuthFailed(String),
    #[error("{0}")]
    ApolloPinRejected(String),
    #[error("{0}")]
    ApolloApiError(String),
    #[error("LinkPulse 核心引擎错误: {0}")]
    Core(#[from] linkpulse_core::CoreError),
}

/// Backward-compatible configuration struct for direct library consumers.
#[derive(Debug, Clone)]
pub struct ApolloHostConfig {
    pub binary_path: String,
    pub state_dir: String,
    pub enable_virtual_display: bool,
    pub privacy_blank_screen: bool,
}

/// Backward-compatible wrapper around `ApolloSupervisor`.
pub struct WindowsHostSupervisor {
    config: ApolloHostConfig,
    inner: ApolloSupervisor,
}

impl WindowsHostSupervisor {
    pub fn new(config: ApolloHostConfig) -> Self {
        let binary_path = if config.binary_path.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(&config.binary_path))
        };
        let config_dir = if config.state_dir.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(&config.state_dir))
        };
        let inner = ApolloSupervisor::new(ApolloSupervisorConfig {
            binary_path,
            config_dir,
            enable_virtual_display: config.enable_virtual_display,
            privacy_blank_screen: config.privacy_blank_screen,
            ..Default::default()
        });
        Self { config, inner }
    }

    pub fn config(&self) -> &ApolloHostConfig {
        &self.config
    }

    pub fn supervisor(&self) -> &ApolloSupervisor {
        &self.inner
    }

    pub fn inject_trusted_client_cert(
        &self,
        client_cert_pem: &str,
        client_unique_id: Option<&str>,
        client_name: Option<&str>,
    ) -> Result<CertInjectionOutcome, WinHostError> {
        self.inner
            .inject_trusted_client_cert(client_cert_pem, client_unique_id, client_name)
    }
}
