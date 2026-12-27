//! Windows Host Service, IPC & Supervisor (`linkpulse-host-win`, GPL-3.0).
//!
//! Provides both:
//! - The frozen `HOST_CONTRACT_VERSION = 1` de-shelled Windows host service stack
//!   (`LinkPulseService.exe`, Session 0 `engine_proc`, strict-DACL Named Pipe JSON-RPC 2.0
//!   `pipe_ipc`, Windows DPAPI `SecretVault`, fail-closed `service_state`, idempotent `sudovda`
//!   Crypt32/SetupAPI helper, and `WindowsHostControlClient`).
//! - Backward-compatible `apollo` / `config` / `runtime` APIs for legacy `linkpulse-host` CLI
//!   consumers and existing integration tests.

pub mod apollo;
pub mod config;
pub mod dpapi;
pub mod engine_proc;
pub mod host_control;
pub mod pipe_ipc;
pub mod runtime;
pub mod service_state;
pub mod sudovda;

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
    dpapi::{
        default_windows_secret_vault, dpapi_protect, dpapi_unprotect, WindowsDpapiVault,
    },
    engine_proc::{
        build_unicode_environment_block, default_engine_data_dir, default_engine_log_dir,
        discover_engine_binary, ensure_managed_sunshine_conf, generate_core_token,
        is_valid_console_session_id, parse_engine_ready_line, should_handle_console_session_event,
        wait_for_active_console_session, ConsoleSessionEvent, CoreLoopbackClient, EngineApiStatus,
        EngineEncoderCaps, EngineProcessConfig, EngineProcessManager, EngineWatchdogAction,
        ParsedEngineReady, WatchdogBackoff, WatchdogConfig, CONSOLE_SESSION_RETRY_INTERVAL,
        DEFAULT_CONSOLE_SESSION_WAIT_TIMEOUT, DEFAULT_ENGINE_DATA_DIR, DEFAULT_ENGINE_EXE_NAME,
        DEFAULT_ENGINE_LOG_DIR, ENV_CORE_TOKEN, ENV_ENGINE_BIN, ENV_ENGINE_DATA_DIR,
        INVALID_CONSOLE_SESSION_ID, MANAGED_SUNSHINE_CONF_FILENAME,
    },
    host_control::{
        ServiceHostController, WindowsHostControlClient, WindowsHostControlConfig,
    },
    pipe_ipc::{
        call_rpc_stream, dispatch_rpc_request, inject_sas_ctrl_alt_del, serve_named_pipe,
        serve_named_pipe_with_options, serve_named_pipe_with_sddl, serve_rpc_stream,
        serve_rpc_stream_with_limits, verify_client_integrity_policy, JsonRpcError,
        JsonRpcRequest, JsonRpcResponse, PipeRpcClient, HOST_CTRL_PIPE_NAME, HOST_CTRL_PIPE_SDDL,
        MAX_CONCURRENT_PIPE_CONNECTIONS, MAX_RPC_FRAME_BYTES, RPC_READ_TIMEOUT,
        SECURITY_MANDATORY_MEDIUM_RID,
    },
    runtime::{
        run_doctor, ControlServerCheck, DoctorReport, HostRuntime, HostRuntimeConfig,
        LocalNetworkCheck, ResolvedHostConfig,
    },
    service_state::{
        PersistedServiceState, PersistingServiceController, ServiceStateStore,
        SERVICE_STATE_FILENAME,
    },
    sudovda::{
        cert_bytes_to_der, cert_sha256_hex, cleanup_imported_sudovda_cert, detect_sudovda_driver,
        discover_sudovda_driver_dir, import_cert_file_to_local_machine_stores,
        import_cert_to_local_machine_store, import_verified_cert_file_to_local_machine_stores,
        install_sudovda_idempotent, install_sudovda_idempotent_with_cert_pin,
        matches_sudovda_hardware_id, normalize_sha256_hex, parse_multi_sz_utf16,
        parse_sha256_sidecar_file, remove_cert_by_sha256_from_local_machine_store,
        validate_der_certificate_framing, verify_cert_sha256, verify_sudovda_certificate,
        ImportedCertManifest, SudoVdaCertCleanupOutcome, SudoVdaCertVerification,
        SudoVdaInstallOutcome, SudoVdaStatus, DISPLAY_CLASS_GUID, ENV_SUDOVDA_CERT_SHA256,
        IMPORTED_CERT_MANIFEST_NAME, SUDOVDA_CER_SHA256_NAME, SUDOVDA_HARDWARE_ID,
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
