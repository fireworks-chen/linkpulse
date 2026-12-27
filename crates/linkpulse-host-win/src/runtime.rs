use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use linkpulse_core::{
    client::ControlClient,
    network::{
        detect_local_ipv6, detect_mac_address, detect_machine_name, detect_os_version,
        detect_primary_lan_ipv4,
    },
    storage::{CredentialStore, FileCredentialStore, DEFAULT_SERVER_URL},
    AuthSessionState, EngineConfig, EngineEvent, HostControlContract, HostControlError,
    LinkPulseEngine,
};
use linkpulse_proto::{
    ConnectionState, HostDegradationCode, HostRuntimeStatus, LinkPulsePermission, LocalHostState,
    SignalingMessage,
};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{broadcast, watch},
    task::JoinHandle,
};

use crate::{
    apollo::{
        discover_apollo_environment, probe_apollo_health_with_overrides, ApolloEnsureResult,
        ApolloHealthReport, ApolloSupervisor, ApolloSupervisorConfig, DEFAULT_APOLLO_HTTPS_PORT,
        DEFAULT_APOLLO_HTTP_PORT, DEFAULT_APOLLO_WEB_PORT,
    },
    config::{default_data_dir, CliOptions, HostConfigStore, HostPersistedConfig},
    WinHostError,
};

const APOLLO_MONITOR_INTERVAL: Duration = Duration::from_secs(15);

/// Input configuration for starting `HostRuntime`.
#[derive(Debug, Clone)]
pub struct HostRuntimeConfig {
    pub data_dir: PathBuf,
    pub server_url: Option<String>,
    pub account: Option<String>,
    pub password: Option<String>,
    pub register: bool,
    pub device_name: Option<String>,
    pub apollo_user: Option<String>,
    pub apollo_pass: Option<String>,
    pub apollo_http_port: Option<u16>,
    pub apollo_https_port: Option<u16>,
    pub apollo_web_port: Option<u16>,
    pub apollo_config_dir: Option<PathBuf>,
    pub apollo_bin: Option<PathBuf>,
    pub manage_apollo: bool,
    pub enable_mdns: bool,
    pub rtt_probe_interval: Duration,
    /// Optional base URL override for Apollo Web API (e.g. `http://127.0.0.1:18080` in tests).
    pub apollo_api_base_url: Option<String>,
    /// Optional base URL override for Apollo HTTP `/serverinfo` (for tests).
    pub apollo_http_base_url: Option<String>,
}

impl Default for HostRuntimeConfig {
    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            server_url: None,
            account: None,
            password: None,
            register: false,
            device_name: None,
            apollo_user: None,
            apollo_pass: None,
            apollo_http_port: None,
            apollo_https_port: None,
            apollo_web_port: None,
            apollo_config_dir: None,
            apollo_bin: None,
            manage_apollo: false,
            enable_mdns: true,
            rtt_probe_interval: Duration::from_secs(4),
            apollo_api_base_url: None,
            apollo_http_base_url: None,
        }
    }
}

impl From<&CliOptions> for HostRuntimeConfig {
    fn from(cli: &CliOptions) -> Self {
        Self {
            data_dir: cli.data_dir.clone().unwrap_or_else(default_data_dir),
            server_url: cli.server_url.clone(),
            account: cli.account.clone(),
            password: cli.password.clone(),
            register: cli.register,
            device_name: cli.device_name.clone(),
            apollo_user: cli.apollo_user.clone(),
            apollo_pass: cli.apollo_pass.clone(),
            apollo_http_port: cli.apollo_http_port,
            apollo_https_port: cli.apollo_https_port,
            apollo_web_port: cli.apollo_web_port,
            apollo_config_dir: cli.apollo_config_dir.clone(),
            apollo_bin: cli.apollo_bin.clone(),
            manage_apollo: cli.manage_apollo,
            enable_mdns: !cli.disable_mdns,
            rtt_probe_interval: Duration::from_secs(4),
            apollo_api_base_url: None,
            apollo_http_base_url: None,
        }
    }
}

/// Effective runtime configuration after merging CLI flags, environment variables,
/// persisted `host_config.json`, and local Apollo auto-discovery.
#[derive(Debug, Clone)]
pub struct ResolvedHostConfig {
    pub data_dir: PathBuf,
    pub server_url: Option<String>,
    pub device_name: Option<String>,
    pub apollo_http_port: u16,
    pub apollo_https_port: u16,
    pub apollo_web_port: u16,
    pub apollo_config_dir: Option<PathBuf>,
    pub apollo_bin: Option<PathBuf>,
    pub apollo_credentials_configured: bool,
    pub manage_apollo: bool,
    pub enable_mdns: bool,
}

/// Running LinkPulse Windows Host runtime wiring `LinkPulseEngine` with `ApolloSupervisor`
/// and optional [`HostControlContract`] fail-closed engine gate / revoke isolation controls.
pub struct HostRuntime {
    engine: Arc<LinkPulseEngine>,
    apollo: Arc<ApolloSupervisor>,
    host_control: Option<Arc<dyn HostControlContract>>,
    isolated_reason: Arc<std::sync::Mutex<Option<String>>>,
    resolved: ResolvedHostConfig,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl HostRuntime {
    /// Starts the host daemon using file-backed persistence under `config.data_dir`.
    pub async fn start(config: HostRuntimeConfig) -> Result<Self, WinHostError> {
        let store: Arc<dyn CredentialStore> = Arc::new(FileCredentialStore::new(&config.data_dir));
        Self::start_with_store(config, store, true).await
    }

    /// Starts the host runtime with a custom `CredentialStore` (useful for automated tests).
    pub async fn start_with_store(
        config: HostRuntimeConfig,
        store: Arc<dyn CredentialStore>,
        persist_host_config: bool,
    ) -> Result<Self, WinHostError> {
        if config.account.is_some() != config.password.is_some() {
            return Err(WinHostError::Config(
                "请同时提供 --account 与 --password 参数".to_string(),
            ));
        }

        let host_store = HostConfigStore::new(&config.data_dir);
        let persisted_host = if persist_host_config {
            host_store.load()?
        } else {
            HostPersistedConfig::default()
        };

        let merged_server_url = config
            .server_url
            .clone()
            .or_else(|| persisted_host.server_url.clone());
        let merged_device_name = config
            .device_name
            .clone()
            .or_else(|| persisted_host.device_name.clone());
        let merged_apollo_user = config
            .apollo_user
            .clone()
            .or_else(|| persisted_host.apollo_username.clone());
        let merged_apollo_pass = config
            .apollo_pass
            .clone()
            .or_else(|| persisted_host.apollo_password.clone());
        let merged_config_dir = config
            .apollo_config_dir
            .clone()
            .or_else(|| persisted_host.apollo_config_dir.clone());
        let merged_bin = config
            .apollo_bin
            .clone()
            .or_else(|| persisted_host.apollo_bin.clone());
        let merged_manage_apollo =
            config.manage_apollo || persisted_host.manage_apollo.unwrap_or(false);

        let discovered = discover_apollo_environment(
            merged_bin.as_deref(),
            merged_config_dir.as_deref(),
            config.apollo_http_port.or(persisted_host.apollo_http_port),
            config
                .apollo_https_port
                .or(persisted_host.apollo_https_port),
            config.apollo_web_port.or(persisted_host.apollo_web_port),
        );

        let apollo_http_port = config
            .apollo_http_port
            .or(persisted_host.apollo_http_port)
            .unwrap_or(discovered.http_port);
        let apollo_https_port = config
            .apollo_https_port
            .or(persisted_host.apollo_https_port)
            .unwrap_or(discovered.https_port);
        let apollo_web_port = config
            .apollo_web_port
            .or(persisted_host.apollo_web_port)
            .unwrap_or(discovered.web_port);

        if persist_host_config {
            let updated_host_cfg = HostPersistedConfig {
                server_url: merged_server_url.clone(),
                device_name: merged_device_name.clone(),
                apollo_username: merged_apollo_user.clone(),
                apollo_password: merged_apollo_pass.clone(),
                apollo_http_port: config.apollo_http_port.or(persisted_host.apollo_http_port),
                apollo_https_port: config
                    .apollo_https_port
                    .or(persisted_host.apollo_https_port),
                apollo_web_port: config.apollo_web_port.or(persisted_host.apollo_web_port),
                apollo_config_dir: merged_config_dir.clone(),
                apollo_bin: merged_bin.clone(),
                manage_apollo: if merged_manage_apollo {
                    Some(true)
                } else {
                    persisted_host.manage_apollo
                },
            };
            host_store.save(&updated_host_cfg)?;
        }

        let apollo = Arc::new(ApolloSupervisor::new(ApolloSupervisorConfig {
            binary_path: discovered.binary_path.clone(),
            config_dir: discovered.config_dir.clone(),
            http_port: apollo_http_port,
            https_port: apollo_https_port,
            web_port: apollo_web_port,
            web_username: merged_apollo_user,
            web_password: merged_apollo_pass,
            manage_apollo: merged_manage_apollo,
            enable_virtual_display: true,
            privacy_blank_screen: false,
            web_api_base_url: config.apollo_api_base_url.clone(),
            http_base_url: config.apollo_http_base_url.clone(),
        }));

        if merged_manage_apollo {
            match apollo.ensure_apollo_running().await {
                Ok(ApolloEnsureResult::AlreadyRunning) => {
                    tracing::info!(
                        http_port = apollo_http_port,
                        "Apollo is already listening locally"
                    );
                }
                Ok(ApolloEnsureResult::Started { pid, binary_path }) => {
                    tracing::info!(
                        ?pid,
                        binary = %binary_path.display(),
                        "Started managed Apollo process"
                    );
                }
                Ok(ApolloEnsureResult::NotManaged) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "Initial Apollo auto-start did not succeed; supervisor will keep monitoring");
                }
            }
        }

        let mut engine_cfg = EngineConfig::new(config.data_dir.clone());
        engine_cfg.server_url_override = merged_server_url.clone();
        engine_cfg.device_name_override = merged_device_name.clone();
        engine_cfg.host_port = apollo_http_port;
        engine_cfg.enable_mdns = config.enable_mdns;
        engine_cfg.rtt_probe_interval = config.rtt_probe_interval;

        let engine = LinkPulseEngine::start_with_store(engine_cfg, store).await?;

        // Subscribe BEFORE login/register so zero EngineEvents can be missed.
        let events_rx = engine.subscribe();

        if let (Some(account), Some(password)) = (config.account.clone(), config.password.clone()) {
            if config.register {
                let auth = engine
                    .register(account, password, merged_device_name.clone())
                    .await?;
                tracing::info!(
                    user = %auth.user.account,
                    display_name = %auth.user.display_name,
                    "Registered and logged in to LinkPulse Control Server"
                );
            } else {
                let auth = engine.login(account, password).await?;
                tracing::info!(
                    user = %auth.user.account,
                    display_name = %auth.user.display_name,
                    "Logged in to LinkPulse Control Server"
                );
            }
        } else if engine.auth_state().authenticated {
            let auth = engine.auth_state();
            tracing::info!(
                user = auth.user.as_ref().map(|u| u.account.as_str()).unwrap_or("-"),
                server_url = %auth.server_url,
                "Reusing persisted LinkPulse JWT session"
            );
        } else {
            engine.shutdown().await;
            return Err(WinHostError::AuthenticationRequired);
        }

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        // Spawn EngineEvent supervisor loop
        let event_task = tokio::spawn(run_host_event_loop(
            Arc::clone(&engine),
            Arc::clone(&apollo),
            events_rx,
            shutdown_rx.clone(),
        ));
        tasks.push(event_task);

        // Optional Apollo subprocess health monitor loop
        if merged_manage_apollo {
            let apollo_for_monitor = Arc::clone(&apollo);
            let mut monitor_shutdown_rx = shutdown_rx;
            tasks.push(tokio::spawn(async move {
                let mut ticker = tokio::time::interval(APOLLO_MONITOR_INTERVAL);
                ticker.tick().await;
                loop {
                    tokio::select! {
                        _ = monitor_shutdown_rx.changed() => break,
                        _ = ticker.tick() => {
                            match apollo_for_monitor.ensure_apollo_running().await {
                                Ok(ApolloEnsureResult::Started { pid, binary_path }) => {
                                    tracing::info!(
                                        ?pid,
                                        binary = %binary_path.display(),
                                        "Restarted managed Apollo process"
                                    );
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    tracing::warn!(error = %err, "Apollo monitor check failed");
                                }
                            }
                        }
                    }
                }
            }));
        }

        let resolved = ResolvedHostConfig {
            data_dir: config.data_dir,
            server_url: Some(engine.server_url()),
            device_name: Some(engine.local_host_state().device_name),
            apollo_http_port,
            apollo_https_port,
            apollo_web_port,
            apollo_config_dir: apollo.config().config_dir.clone(),
            apollo_bin: apollo.config().binary_path.clone(),
            apollo_credentials_configured: apollo.has_web_credentials(),
            manage_apollo: merged_manage_apollo,
            enable_mdns: config.enable_mdns,
        };

        Ok(Self {
            engine,
            apollo,
            host_control: None,
            isolated_reason: Arc::new(std::sync::Mutex::new(None)),
            resolved,
            shutdown_tx,
            tasks,
        })
    }

    /// Attaches a [`HostControlContract`] supervisor (e.g. `ServiceHostController` or
    /// `WindowsHostControlClient`) to enable verified permission updates and fail-closed
    /// engine isolation on revocation failures.
    pub fn with_host_control(mut self, host_control: Arc<dyn HostControlContract>) -> Self {
        self.host_control = Some(host_control);
        self
    }

    pub fn host_control(&self) -> Option<&Arc<dyn HostControlContract>> {
        self.host_control.as_ref()
    }

    /// Returns `Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)` if this runtime
    /// has isolated the local media engine after a failed revocation.
    pub fn isolation_degradation(&self) -> Option<HostDegradationCode> {
        self.isolated_reason
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|_| HostDegradationCode::EngineIsolatedAfterRevokeFailure)
    }

    /// Writes `perm` to the host controller and enforces mandatory live `verify_client_permission`
    /// read-back verification before returning `Ok(())`.
    pub async fn apply_and_verify_client_permission(
        &self,
        uuid: &str,
        perm: LinkPulsePermission,
        always_vdisp: bool,
    ) -> Result<(), HostControlError> {
        let Some(ctrl) = self.host_control.as_ref() else {
            return Err(HostControlError::Unavailable(
                "HostRuntime 未绑定 HostControlContract，无法写入并复核客户端权限".to_string(),
            ));
        };
        enforce_client_permission_with_readback(ctrl.as_ref(), uuid, perm, always_vdisp).await
    }

    /// Revokes `uuid` via the attached [`HostControlContract`]; if revocation or disconnect fails
    /// (for anything other than confirmed `ClientNotFound`), immediately isolates the streaming
    /// engine & managed Apollo process Fail-Closed and records `EngineIsolatedAfterRevokeFailure`.
    pub async fn revoke_client_fail_closed(&self, uuid: &str) -> Result<(), HostControlError> {
        let Some(ctrl) = self.host_control.as_ref() else {
            return Err(HostControlError::Unavailable(
                "HostRuntime 未绑定 HostControlContract，无法执行受控撤权".to_string(),
            ));
        };
        match revoke_client_with_fail_closed_isolation(ctrl.as_ref(), uuid).await {
            Ok(()) => Ok(()),
            Err(HostControlError::ClientNotFound(id)) => Err(HostControlError::ClientNotFound(id)),
            Err(err) => {
                if let Ok(mut guard) = self.isolated_reason.lock() {
                    *guard = Some(err.to_string());
                }
                self.apollo.stop_managed_apollo().await;
                Err(err)
            }
        }
    }

    /// Explicitly isolates and stops the local media engine Fail-Closed, reporting
    /// `HostDegradationCode::EngineIsolatedAfterRevokeFailure`.
    pub async fn isolate_engine(&self, reason: &str) -> Result<HostRuntimeStatus, HostControlError> {
        let normalized = if reason.trim().is_empty() {
            "撤权失败触发 Fail-Closed 隔离".to_string()
        } else {
            reason.trim().to_string()
        };
        if let Ok(mut guard) = self.isolated_reason.lock() {
            *guard = Some(normalized.clone());
        }
        self.apollo.stop_managed_apollo().await;
        if let Some(ctrl) = self.host_control.as_ref() {
            let mut st = ctrl.isolate_engine(&normalized).await?;
            if !st.engine_running {
                st.degradation = Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure);
            }
            return Ok(st);
        }
        let mut fallback = HostRuntimeStatus::unsupported(format!(
            "因撤权失败已触发 Fail-Closed 隔离，被控引擎已停止（{normalized}）"
        ));
        fallback.degradation = Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure);
        Ok(fallback)
    }

    pub fn engine(&self) -> &Arc<LinkPulseEngine> {
        &self.engine
    }

    pub fn apollo(&self) -> &Arc<ApolloSupervisor> {
        &self.apollo
    }

    pub fn local_host_state(&self) -> LocalHostState {
        self.engine.local_host_state()
    }

    pub fn auth_state(&self) -> AuthSessionState {
        self.engine.auth_state()
    }

    pub fn resolved_config(&self) -> &ResolvedHostConfig {
        &self.resolved
    }

    pub async fn probe_apollo_health(&self) -> ApolloHealthReport {
        self.apollo.probe_health().await
    }

    /// Runs the daemon until Ctrl+C (or SIGTERM on Unix), then performs graceful shutdown.
    pub async fn run_until_ctrl_c(self) -> Result<(), WinHostError> {
        wait_for_shutdown_signal().await?;
        tracing::info!("Shutdown signal received; stopping LinkPulse Host daemon");
        self.shutdown().await;
        Ok(())
    }

    /// Gracefully stops background event handlers, disconnects signaling, and releases resources.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            task.abort();
        }
        self.apollo.stop_managed_apollo().await;
        self.engine.shutdown().await;
    }
}

async fn run_host_event_loop(
    engine: Arc<LinkPulseEngine>,
    apollo: Arc<ApolloSupervisor>,
    mut events_rx: broadcast::Receiver<EngineEvent>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => break,
            recv = events_rx.recv() => {
                match recv {
                    Ok(event) => {
                        handle_engine_event(Arc::clone(&engine), Arc::clone(&apollo), event).await;
                    }
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::warn!(skipped, "Host event receiver lagged; continuing");
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn handle_engine_event(
    engine: Arc<LinkPulseEngine>,
    apollo: Arc<ApolloSupervisor>,
    event: EngineEvent,
) {
    match event {
        EngineEvent::SilentPairPinRequested {
            session_id,
            target_device_id,
            pin,
            client_name,
            client_unique_id,
        } => {
            tracing::info!(
                %session_id,
                %target_device_id,
                %client_name,
                %client_unique_id,
                "Received SilentPairPinRequested; submitting zero-PIN pairing to Apollo Web API"
            );

            tokio::spawn(async move {
                let (success, error) = match apollo.submit_pin(&pin, &client_name).await {
                    Ok(()) => {
                        tracing::info!(
                            %session_id,
                            %target_device_id,
                            %client_name,
                            "Zero-PIN pairing succeeded via Apollo /api/pin (zero restart)"
                        );
                        (true, None)
                    }
                    Err(err) => {
                        tracing::error!(
                            %session_id,
                            %target_device_id,
                            %client_name,
                            error = %err,
                            "Zero-PIN pairing failed via Apollo /api/pin"
                        );
                        (false, Some(err.to_string()))
                    }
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
                        "Failed to send SilentPairResult (apollo_api_pin) to Control Server"
                    );
                }
            });
        }
        EngineEvent::SilentPairReceived {
            session_id,
            client_cert_pem,
            client_unique_id,
            client_name,
        } => {
            let local_device_id = engine.local_host_state().device_id;
            tracing::info!(
                %session_id,
                device_id = %local_device_id,
                client_unique_id = ?client_unique_id,
                client_name = ?client_name,
                "Received SilentPairCertificate over Control Server signaling"
            );

            if apollo.state_file_path().is_none() {
                tracing::info!(
                    %session_id,
                    "Apollo config directory not configured; skipping sunshine_state.json injection (zero-restart /api/pin remains active)"
                );
                return;
            }

            let (success, error) = match apollo.inject_trusted_client_cert(
                &client_cert_pem,
                client_unique_id.as_deref(),
                client_name.as_deref(),
            ) {
                Ok(outcome) => {
                    tracing::info!(
                        %session_id,
                        state_path = %outcome.state_path.display(),
                        backup_path = ?outcome.backup_path,
                        action = ?outcome.action,
                        client_uuid = %outcome.client_uuid,
                        client_name = %outcome.client_name,
                        removed_duplicates = outcome.removed_duplicates,
                        "Injected trusted client certificate into sunshine_state.json"
                    );
                    (true, None)
                }
                Err(err) => {
                    tracing::warn!(
                        %session_id,
                        error = %err,
                        "Failed to inject trusted client certificate into sunshine_state.json"
                    );
                    (false, Some(err.to_string()))
                }
            };

            let reply = SignalingMessage::SilentPairResult {
                session_id,
                target_device_id: local_device_id,
                success,
                method: "apollo_state_json".to_string(),
                error,
            };
            if let Err(err) = engine.send_signaling(reply).await {
                tracing::error!(
                    %session_id,
                    error = %err,
                    "Failed to send SilentPairResult (apollo_state_json) to Control Server"
                );
            }
        }
        EngineEvent::WolExecuted {
            target_device_id,
            mac_address,
        } => {
            tracing::info!(
                %target_device_id,
                %mac_address,
                "WOL proxy executed: broadcast magic packet on LAN"
            );
        }
        EngineEvent::ConnectionStateChanged(state) => {
            match state {
                ConnectionState::Connected => {
                    tracing::info!(?state, "Control Server signaling connected and host is online");
                }
                ConnectionState::Connecting | ConnectionState::Reconnecting => {
                    tracing::info!(?state, "Control Server signaling connection transitioning");
                }
                ConnectionState::Disconnected => {
                    tracing::warn!(?state, "Control Server signaling disconnected");
                }
            }
        }
        EngineEvent::HostStateUpdated(host_state) => {
            tracing::info!(
                device_id = %host_state.device_id,
                device_name = %host_state.device_name,
                local_ip = %host_state.local_ip,
                host_port = host_state.host_port,
                allow_remote = host_state.allow_remote,
                "Local host state updated"
            );
        }
        EngineEvent::DevicesUpdated(devices) => {
            tracing::debug!(device_count = devices.len(), "Account device list updated");
        }
        EngineEvent::SilentPairResult {
            session_id,
            target_device_id,
            success,
            method,
            error,
        } => {
            tracing::debug!(
                %session_id,
                %target_device_id,
                success,
                %method,
                ?error,
                "Observed SilentPairResult broadcast"
            );
        }
        #[allow(unreachable_patterns)]
        _ => {}
    }
}

/// Control Server reachability status returned by `--doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlServerCheck {
    pub url: String,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub detail: String,
}

/// Local network & identity info returned by `--doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalNetworkCheck {
    pub hostname: String,
    pub os_version: String,
    pub local_ipv4: String,
    pub primary_interface: Option<String>,
    pub local_ipv6: Vec<String>,
    pub mac_address: Option<String>,
    pub data_dir: PathBuf,
    pub persisted_device_id: Option<String>,
    pub persisted_account: Option<String>,
}

/// Complete self-diagnostic report generated by `linkpulse-host --doctor`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub apollo: ApolloHealthReport,
    pub apollo_credentials_configured: bool,
    pub control_server: ControlServerCheck,
    pub network: LocalNetworkCheck,
    pub sudovda_guidance: Vec<String>,
}

impl DoctorReport {
    /// Formats a clean, human-readable Chinese self-check report for terminal output.
    pub fn format_human_readable(&self) -> String {
        let mut out = String::new();
        out.push_str("============================================================\n");
        out.push_str(" LinkPulse Windows Host 自检报告 (--doctor)\n");
        out.push_str("============================================================\n\n");

        // 1. Apollo status
        let apollo_badge = if self.apollo.ready { "[OK]" } else { "[WARN]" };
        out.push_str(&format!("1. Apollo 状态: {apollo_badge} {}\n", self.apollo.summary));
        out.push_str(&format!(
            "   - 二进制路径: {}\n",
            self.apollo
                .binary_path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "未检测到 (可设置 --apollo-bin / LINKPULSE_APOLLO_BIN)".to_string())
        ));
        out.push_str(&format!(
            "   - 配置目录: {}\n",
            self.apollo
                .config_dir
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "未检测到 (可设置 --apollo-config-dir / LINKPULSE_APOLLO_CONFIG_DIR)".to_string())
        ));
        out.push_str(&format!(
            "   - sunshine_state.json: {} | sunshine.conf: {}\n",
            if self.apollo.state_file_exists { "存在" } else { "未发现" },
            if self.apollo.config_file_exists { "存在" } else { "未发现" },
        ));
        out.push_str(&format!(
            "   - HTTP  {} (/serverinfo): {} — {}\n",
            self.apollo.http_port.port,
            if self.apollo.http_port.reachable { "[OK]" } else { "[FAIL]" },
            self.apollo.http_port.detail
        ));
        out.push_str(&format!(
            "   - HTTPS {} (mTLS 流媒体): {} — {}\n",
            self.apollo.https_port.port,
            if self.apollo.https_port.reachable { "[OK]" } else { "[FAIL]" },
            self.apollo.https_port.detail
        ));
        out.push_str(&format!(
            "   - WebUI {} (/api/pin):     {} — {}\n",
            self.apollo.web_ui_port.port,
            if self.apollo.web_ui_port.reachable { "[OK]" } else { "[FAIL]" },
            self.apollo.web_ui_port.detail
        ));
        if let Some(ref info) = self.apollo.server_info {
            out.push_str(&format!(
                "   - /serverinfo: hostname={}, appversion={}, PairStatus={}, HttpsPort={}\n",
                info.hostname.as_deref().unwrap_or("-"),
                info.appversion.as_deref().unwrap_or("-"),
                info.pair_status
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                info.https_port
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "-".to_string()),
            ));
        }
        out.push_str(&format!(
            "   - Apollo Web UI 凭据: {}\n\n",
            if self.apollo_credentials_configured {
                "[OK] 已配置 (--apollo-user / --apollo-pass 或持久化配置)"
            } else {
                "[WARN] 未配置 — 零 PIN 自动配对需要 --apollo-user 与 --apollo-pass"
            }
        ));

        // 2. SudoVDA / Virtual Display guidance
        out.push_str("2. SudoVDA 虚拟显示器指引:\n");
        for tip in &self.sudovda_guidance {
            out.push_str(&format!("   - {tip}\n"));
        }
        out.push('\n');

        // 3. Local Network & Identity
        out.push_str("3. 本机网络与持久化状态:\n");
        out.push_str(&format!(
            "   - 主机名 / 系统: {} ({})\n",
            self.network.hostname, self.network.os_version
        ));
        out.push_str(&format!(
            "   - 局域网 IPv4: {} (网卡: {})\n",
            self.network.local_ipv4,
            self.network.primary_interface.as_deref().unwrap_or("-")
        ));
        if !self.network.local_ipv6.is_empty() {
            out.push_str(&format!(
                "   - 局域网 IPv6: {}\n",
                self.network.local_ipv6.join(", ")
            ));
        }
        out.push_str(&format!(
            "   - 网卡 MAC (WOL): {}\n",
            self.network
                .mac_address
                .as_deref()
                .unwrap_or("未检测到")
        ));
        out.push_str(&format!(
            "   - 数据目录: {}\n",
            self.network.data_dir.display()
        ));
        out.push_str(&format!(
            "   - 已登录账号: {} (device_id: {})\n\n",
            self.network
                .persisted_account
                .as_deref()
                .unwrap_or("尚未登录 (首次运行请传 --account / --password)"),
            self.network
                .persisted_device_id
                .as_deref()
                .unwrap_or("-")
        ));

        // 4. Control Server
        let cs_badge = if self.control_server.reachable {
            "[OK]"
        } else {
            "[FAIL]"
        };
        let latency = self
            .control_server
            .latency_ms
            .map(|ms| format!(" ({ms}ms)"))
            .unwrap_or_default();
        out.push_str(&format!(
            "4. Control Server 连通性: {cs_badge} {}{latency}\n",
            self.control_server.url
        ));
        out.push_str(&format!("   - 详情: {}\n", self.control_server.detail));

        if !self.apollo.warnings.is_empty() {
            out.push_str("\n注意事项:\n");
            for warn in &self.apollo.warnings {
                out.push_str(&format!("   ! {warn}\n"));
            }
        }

        out
    }
}

/// Runs the comprehensive `--doctor` diagnostic check.
pub async fn run_doctor(config: &HostRuntimeConfig) -> DoctorReport {
    let host_store = HostConfigStore::new(&config.data_dir);
    let persisted_host = host_store.load().unwrap_or_default();
    let cred_store = FileCredentialStore::new(&config.data_dir);
    let persisted_creds = if cred_store.path().is_file() {
        cred_store.load().ok()
    } else {
        None
    };

    let server_url = config
        .server_url
        .clone()
        .or_else(|| persisted_host.server_url.clone())
        .or_else(|| persisted_creds.as_ref().map(|c| c.server_url.clone()))
        .unwrap_or_else(|| DEFAULT_SERVER_URL.to_string());

    let merged_bin = config
        .apollo_bin
        .clone()
        .or_else(|| persisted_host.apollo_bin.clone());
    let merged_config_dir = config
        .apollo_config_dir
        .clone()
        .or_else(|| persisted_host.apollo_config_dir.clone());

    let apollo_env = discover_apollo_environment(
        merged_bin.as_deref(),
        merged_config_dir.as_deref(),
        config
            .apollo_http_port
            .or(persisted_host.apollo_http_port)
            .or(Some(DEFAULT_APOLLO_HTTP_PORT)),
        config
            .apollo_https_port
            .or(persisted_host.apollo_https_port)
            .or(Some(DEFAULT_APOLLO_HTTPS_PORT)),
        config
            .apollo_web_port
            .or(persisted_host.apollo_web_port)
            .or(Some(DEFAULT_APOLLO_WEB_PORT)),
    );

    let apollo_credentials_configured = config
        .apollo_user
        .as_deref()
        .or(persisted_host.apollo_username.as_deref())
        .is_some_and(|u| !u.trim().is_empty())
        && (config.apollo_pass.is_some() || persisted_host.apollo_password.is_some());

    let (apollo, control_server) = tokio::join!(
        probe_apollo_health_with_overrides(
            &apollo_env,
            config.apollo_http_base_url.as_deref(),
            config.apollo_api_base_url.as_deref(),
        ),
        probe_control_server(&server_url),
    );

    let (local_ipv4, primary_interface) = detect_primary_lan_ipv4();
    let local_ipv6 = detect_local_ipv6();
    let mac_address = detect_mac_address(primary_interface.as_deref());
    let network = LocalNetworkCheck {
        hostname: detect_machine_name(),
        os_version: detect_os_version(),
        local_ipv4,
        primary_interface,
        local_ipv6,
        mac_address,
        data_dir: config.data_dir.clone(),
        persisted_device_id: persisted_creds.as_ref().map(|c| c.device_id.clone()),
        persisted_account: persisted_creds
            .as_ref()
            .and_then(|c| c.user.as_ref().map(|u| u.account.clone())),
    };

    let sudovda_guidance = build_sudovda_guidance(&apollo_env);

    DoctorReport {
        apollo,
        apollo_credentials_configured,
        control_server,
        network,
        sudovda_guidance,
    }
}

async fn probe_control_server(server_url: &str) -> ControlServerCheck {
    match ControlClient::new(server_url) {
        Ok(client) => {
            let started = Instant::now();
            match client.health().await {
                Ok(()) => ControlServerCheck {
                    url: client.base_url().to_string(),
                    reachable: true,
                    latency_ms: Some(started.elapsed().as_millis() as u64),
                    detail: "GET /health 返回 200 OK".to_string(),
                },
                Err(err) => ControlServerCheck {
                    url: client.base_url().to_string(),
                    reachable: false,
                    latency_ms: None,
                    detail: err.to_string(),
                },
            }
        }
        Err(err) => ControlServerCheck {
            url: server_url.to_string(),
            reachable: false,
            latency_ms: None,
            detail: format!("服务器地址无效: {err}"),
        },
    }
}

fn build_sudovda_guidance(apollo_env: &crate::apollo::ApolloEnvironment) -> Vec<String> {
    let mut tips = Vec::new();

    #[cfg(not(target_os = "windows"))]
    {
        tips.push("当前运行在非 Windows 平台（开发/测试模式）；真实串流与 SudoVDA 虚拟屏需部署在 Windows 11 被控机上".to_string());
    }

    if let Some(ref bin) = apollo_env.binary_path {
        if let Some(dir) = bin.parent() {
            let has_vdd = dir.join("tools").exists() || dir.join("SudoVDA").exists();
            if has_vdd {
                tips.push(format!(
                    "已在 Apollo 目录 ({}) 下检测到辅助工具目录",
                    dir.display()
                ));
            }
        }
    }

    tips.push(
        "如需在合盖/无外接显示器或匹配 MacBook Retina 分辨率时使用虚拟屏，可在安装程序组件页按需勾选开源 SudoVDA 虚拟显示器驱动（CN=sudovda@su.mk 自签证书，默认不勾选）"
            .to_string(),
    );
    tips.push(
        "在 Apollo Web UI (https://localhost:47990) -> Configuration -> Audio/Video 中确认启用 Headless / Virtual Display（或在应用「Desktop」勾选 Always use Virtual Display）"
            .to_string(),
    );
    tips.push(
        "Windows 防火墙需放行 Apollo TCP 47984/47989/47990 与 UDP 47998-48010（局域网专用网络）"
            .to_string(),
    );

    tips
}

/// Enforces the P0 engine permission gate: applies `update_client_permission` and immediately
/// calls `verify_client_permission` (live `list_clients` read-back) to confirm the exact expected
/// permission bitmask took effect on the host engine.
pub async fn enforce_client_permission_with_readback(
    ctrl: &dyn HostControlContract,
    uuid: &str,
    perm: LinkPulsePermission,
    always_vdisp: bool,
) -> Result<(), HostControlError> {
    ctrl.update_client_permission(uuid, perm, always_vdisp)
        .await?;
    let verified = ctrl.verify_client_permission(uuid, perm).await?;
    if !verified {
        return Err(HostControlError::Internal(format!(
            "客户端 {uuid} 权限读回复核失败：引擎实际权限位掩码与预期 0x{:08x} 不一致",
            perm.to_apollo_bits()
        )));
    }
    Ok(())
}

/// Executes Fail-Closed client revocation against `ctrl`: if `revoke_client` fails for any reason
/// other than a confirmed `ClientNotFound`, immediately invokes `ctrl.isolate_engine(...)` so the
/// revoked peer can never continue connecting to the media engine.
pub async fn revoke_client_with_fail_closed_isolation(
    ctrl: &dyn HostControlContract,
    uuid: &str,
) -> Result<(), HostControlError> {
    match ctrl.revoke_client(uuid).await {
        Ok(()) => Ok(()),
        Err(HostControlError::ClientNotFound(id)) => Err(HostControlError::ClientNotFound(id)),
        Err(err) => {
            let reason = format!("撤销客户端 {uuid} 失败: {err}");
            let _ = ctrl.isolate_engine(&reason).await;
            Err(HostControlError::Internal(format!(
                "{reason}；已隔离停止引擎 (EngineIsolatedAfterRevokeFailure)"
            )))
        }
    }
}

async fn wait_for_shutdown_signal() -> Result<(), WinHostError> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())
            .map_err(|err| WinHostError::ServiceError(format!("register SIGTERM failed: {err}")))?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res.map_err(|err| WinHostError::ServiceError(format!("ctrl_c listener failed: {err}")))?;
            }
            _ = sigterm.recv() => {}
        }
        Ok(())
    }

    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c()
            .await
            .map_err(|err| WinHostError::ServiceError(format!("ctrl_c listener failed: {err}")))?;
        Ok(())
    }
}
