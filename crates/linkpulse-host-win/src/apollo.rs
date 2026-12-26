use std::{
    ffi::OsString,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tokio::{net::TcpStream, process::Child, sync::Mutex};
use uuid::Uuid;

use crate::{config::non_empty_env, WinHostError};

pub const DEFAULT_APOLLO_HTTP_PORT: u16 = 47989;
pub const DEFAULT_APOLLO_HTTPS_PORT: u16 = 47984;
pub const DEFAULT_APOLLO_WEB_PORT: u16 = 47990;

pub const ENV_APOLLO_BIN: &str = "LINKPULSE_APOLLO_BIN";
pub const ENV_APOLLO_CONFIG_DIR: &str = "LINKPULSE_APOLLO_CONFIG_DIR";
pub const ENV_APOLLO_USER: &str = "LINKPULSE_APOLLO_USER";
pub const ENV_APOLLO_PASS: &str = "LINKPULSE_APOLLO_PASS";

pub const SUNSHINE_STATE_FILE: &str = "sunshine_state.json";
pub const SUNSHINE_CONF_FILE: &str = "sunshine.conf";

const DEFAULT_CLIENT_NAME: &str = "LinkPulse Client";

/// Discovered local Apollo installation and config file locations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApolloEnvironment {
    pub binary_path: Option<PathBuf>,
    pub config_dir: Option<PathBuf>,
    pub state_file_path: Option<PathBuf>,
    pub config_file_path: Option<PathBuf>,
    pub http_port: u16,
    pub https_port: u16,
    pub web_port: u16,
}

/// Parsed fields from Apollo/Sunshine `GET /serverinfo` XML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApolloServerInfo {
    pub hostname: Option<String>,
    pub appversion: Option<String>,
    pub pair_status: Option<u8>,
    pub https_port: Option<u16>,
    pub external_port: Option<u16>,
    pub unique_id: Option<String>,
    pub mac: Option<String>,
    pub local_ip: Option<String>,
    pub state: Option<String>,
}

/// Probe result for a single local Apollo TCP/HTTP/HTTPS port.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortProbeStatus {
    pub port: u16,
    pub reachable: bool,
    pub detail: String,
}

/// Comprehensive local Apollo readiness & environment health report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApolloHealthReport {
    pub binary_path: Option<PathBuf>,
    pub config_dir: Option<PathBuf>,
    pub state_file_exists: bool,
    pub config_file_exists: bool,
    pub http_port: PortProbeStatus,
    pub https_port: PortProbeStatus,
    pub web_ui_port: PortProbeStatus,
    pub server_info: Option<ApolloServerInfo>,
    pub ready: bool,
    pub summary: String,
    pub warnings: Vec<String>,
}

/// Whether `inject_trusted_client_cert` added a brand-new entry or updated/deduplicated an existing one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertInjectionAction {
    Added,
    Updated,
}

/// Result returned after atomically updating `sunshine_state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertInjectionOutcome {
    pub state_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub client_uuid: String,
    pub client_name: String,
    pub action: CertInjectionAction,
    pub removed_duplicates: usize,
}

/// Result of attempting zero-touch initial credential provisioning on a fresh Apollo instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApolloProvisionResult {
    /// Fresh Apollo accepted `POST /api/password` and activated the new credentials immediately.
    Provisioned,
    /// Apollo already has credentials configured (not a fresh uninitialized install).
    AlreadyConfigured,
    /// Apollo Web UI endpoint was not reachable.
    Unreachable(String),
}

/// Result of verifying local Apollo Web UI credentials against `/api/login`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApolloAuthCheck {
    /// Credentials are valid and accepted by Apollo.
    Valid,
    /// Credentials were rejected by Apollo (401/403).
    Invalid,
    /// Apollo has no credentials configured yet (redirects to `/welcome`).
    Unconfigured,
    /// Apollo Web UI endpoint was not reachable.
    Unreachable(String),
}

/// Result of `ApolloSupervisor::ensure_apollo_running`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApolloEnsureResult {
    AlreadyRunning,
    Started {
        pid: Option<u32>,
        binary_path: PathBuf,
    },
    NotManaged,
}

/// Configuration for the Apollo host supervisor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApolloSupervisorConfig {
    pub binary_path: Option<PathBuf>,
    pub config_dir: Option<PathBuf>,
    pub http_port: u16,
    pub https_port: u16,
    pub web_port: u16,
    pub web_username: Option<String>,
    pub web_password: Option<String>,
    pub manage_apollo: bool,
    pub enable_virtual_display: bool,
    pub privacy_blank_screen: bool,
    /// Optional override for Apollo Web API base URL (e.g. `http://127.0.0.1:18080` for local tests).
    /// When `None`, defaults to `https://127.0.0.1:{web_port}`.
    #[serde(default)]
    pub web_api_base_url: Option<String>,
    /// Optional override for Apollo GameStream HTTP base URL (e.g. for local health probe tests).
    /// When `None`, defaults to `http://127.0.0.1:{http_port}`.
    #[serde(default)]
    pub http_base_url: Option<String>,
}

impl Default for ApolloSupervisorConfig {
    fn default() -> Self {
        Self {
            binary_path: None,
            config_dir: None,
            http_port: DEFAULT_APOLLO_HTTP_PORT,
            https_port: DEFAULT_APOLLO_HTTPS_PORT,
            web_port: DEFAULT_APOLLO_WEB_PORT,
            web_username: None,
            web_password: None,
            manage_apollo: false,
            enable_virtual_display: true,
            privacy_blank_screen: false,
            web_api_base_url: None,
            http_base_url: None,
        }
    }
}

/// Supervisor managing Apollo discovery, health checks, optional subprocess launching,
/// `sunshine_state.json` certificate injection, and zero-restart `/api/pin` pairing.
pub struct ApolloSupervisor {
    config: ApolloSupervisorConfig,
    managed_child: Mutex<Option<Child>>,
}

impl ApolloSupervisor {
    pub fn new(mut config: ApolloSupervisorConfig) -> Self {
        let env = discover_apollo_environment(
            config.binary_path.as_deref(),
            config.config_dir.as_deref(),
            Some(config.http_port),
            Some(config.https_port),
            Some(config.web_port),
        );
        if config.binary_path.is_none() {
            config.binary_path = env.binary_path;
        }
        if config.config_dir.is_none() {
            config.config_dir = env.config_dir;
        }
        Self {
            config,
            managed_child: Mutex::new(None),
        }
    }

    pub fn config(&self) -> &ApolloSupervisorConfig {
        &self.config
    }

    pub fn environment(&self) -> ApolloEnvironment {
        let state_file_path = self
            .config
            .config_dir
            .as_ref()
            .map(|dir| dir.join(SUNSHINE_STATE_FILE));
        let config_file_path = self
            .config
            .config_dir
            .as_ref()
            .map(|dir| dir.join(SUNSHINE_CONF_FILE));
        ApolloEnvironment {
            binary_path: self.config.binary_path.clone(),
            config_dir: self.config.config_dir.clone(),
            state_file_path,
            config_file_path,
            http_port: self.config.http_port,
            https_port: self.config.https_port,
            web_port: self.config.web_port,
        }
    }

    pub fn state_file_path(&self) -> Option<PathBuf> {
        self.config
            .config_dir
            .as_ref()
            .map(|dir| dir.join(SUNSHINE_STATE_FILE))
    }

    pub fn has_web_credentials(&self) -> bool {
        self.config
            .web_username
            .as_deref()
            .is_some_and(|u| !u.trim().is_empty())
            && self.config.web_password.is_some()
    }

    /// Probes local Apollo HTTP `/serverinfo` (47989), HTTPS (47984), and Web UI (47990).
    pub async fn probe_health(&self) -> ApolloHealthReport {
        probe_apollo_health_with_overrides(
            &self.environment(),
            self.config.http_base_url.as_deref(),
            self.config.web_api_base_url.as_deref(),
        )
        .await
    }

    /// Ensures Apollo is running when `manage_apollo` is enabled and port 47989 is not yet listening.
    pub async fn ensure_apollo_running(&self) -> Result<ApolloEnsureResult, WinHostError> {
        if !self.config.manage_apollo {
            return Ok(ApolloEnsureResult::NotManaged);
        }

        if is_local_port_open(self.config.http_port, Duration::from_millis(750)).await {
            return Ok(ApolloEnsureResult::AlreadyRunning);
        }

        // Reap any previously managed child that has already exited.
        let mut child_guard = self.managed_child.lock().await;
        if let Some(existing) = child_guard.as_mut() {
            match existing.try_wait() {
                Ok(None) => {
                    // Child is still starting up; wait briefly for its port.
                    if wait_for_local_port(self.config.http_port, Duration::from_secs(5)).await {
                        return Ok(ApolloEnsureResult::AlreadyRunning);
                    }
                }
                Ok(Some(status)) => {
                    tracing::warn!(?status, "Managed Apollo process exited; relaunching");
                    *child_guard = None;
                }
                Err(err) => {
                    tracing::warn!(error = %err, "Failed checking managed Apollo child status");
                    *child_guard = None;
                }
            }
        }

        // On Windows, if ApolloService is installed, try starting the service first so Apollo
        // runs with full lock-screen / UAC session privileges instead of a user-session child.
        #[cfg(target_os = "windows")]
        {
            if try_start_apollo_windows_service().await
                && wait_for_local_port(self.config.http_port, Duration::from_secs(6)).await
            {
                return Ok(ApolloEnsureResult::AlreadyRunning);
            }
        }

        let binary_path = self
            .config
            .binary_path
            .clone()
            .or_else(|| discover_apollo_binary(None))
            .ok_or_else(|| {
                WinHostError::ApolloBinaryNotFound(
                    "未找到 Apollo/Sunshine 可执行文件，请通过 --apollo-bin 或环境变量 LINKPULSE_APOLLO_BIN 指定".to_string(),
                )
            })?;

        if !binary_path.exists() {
            return Err(WinHostError::ApolloBinaryNotFound(format!(
                "指定的 Apollo 可执行文件不存在: {}",
                binary_path.display()
            )));
        }

        let mut cmd = tokio::process::Command::new(&binary_path);
        if let Some(parent) = binary_path.parent() {
            if !parent.as_os_str().is_empty() {
                cmd.current_dir(parent);
            }
        }
        if let Some(ref config_dir) = self.config.config_dir {
            let conf_path = config_dir.join(SUNSHINE_CONF_FILE);
            if conf_path.exists() {
                cmd.arg(conf_path);
            }
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(target_os = "windows")]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|err| {
            WinHostError::ServiceError(format!(
                "启动 Apollo 进程失败 ({}): {err}",
                binary_path.display()
            ))
        })?;
        let pid = child.id();

        tracing::info!(
            binary = %binary_path.display(),
            pid = ?pid,
            http_port = self.config.http_port,
            "Launched managed Apollo process; waiting for HTTP port readiness"
        );

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            if is_local_port_open(self.config.http_port, Duration::from_millis(400)).await {
                *child_guard = Some(child);
                return Ok(ApolloEnsureResult::Started { pid, binary_path });
            }

            if let Ok(Some(status)) = child.try_wait() {
                return Err(WinHostError::ServiceError(format!(
                    "Apollo 启动后立即退出 (status: {status})，请检查 Apollo 日志与配置"
                )));
            }

            if tokio::time::Instant::now() >= deadline {
                // Keep the handle tracked so shutdown or the next monitor tick can supervise it.
                *child_guard = Some(child);
                tracing::warn!(
                    http_port = self.config.http_port,
                    "Apollo launched (pid={:?}) but port {} is not reachable yet",
                    pid,
                    self.config.http_port
                );
                return Ok(ApolloEnsureResult::Started { pid, binary_path });
            }

            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Stops a managed Apollo subprocess if this supervisor spawned one.
    pub async fn stop_managed_apollo(&self) {
        let mut guard = self.managed_child.lock().await;
        if let Some(mut child) = guard.take() {
            let _ = child.start_kill();
            let _ = tokio::time::timeout(Duration::from_secs(3), child.wait()).await;
        }
    }

    /// Atomically injects a trusted client certificate into Apollo's `sunshine_state.json`.
    pub fn inject_trusted_client_cert(
        &self,
        client_cert_pem: &str,
        client_unique_id: Option<&str>,
        client_name: Option<&str>,
    ) -> Result<CertInjectionOutcome, WinHostError> {
        let state_path = self.state_file_path().ok_or_else(|| {
            WinHostError::StateFile(
                "未配置或未发现 Apollo 配置目录，无法定位 sunshine_state.json（请指定 --apollo-config-dir 或环境变量 LINKPULSE_APOLLO_CONFIG_DIR）".to_string(),
            )
        })?;
        inject_trusted_client_cert_at_path(
            &state_path,
            client_cert_pem,
            client_unique_id,
            client_name,
        )
    }

    /// Returns the effective Apollo Web UI base URL (without trailing slash).
    pub fn web_api_base_url(&self) -> String {
        if let Some(ref base) = self.config.web_api_base_url {
            base.trim_end_matches('/').to_string()
        } else {
            format!("https://127.0.0.1:{}", self.config.web_port)
        }
    }

    /// Attempts zero-touch initial credential provisioning on a freshly installed Apollo instance.
    pub async fn provision_credentials(
        &self,
        username: &str,
        password: &str,
    ) -> ApolloProvisionResult {
        provision_apollo_credentials_at_base(&self.web_api_base_url(), username, password).await
    }

    /// Verifies the currently configured Web UI credentials against Apollo's `/api/login`.
    pub async fn verify_credentials(&self) -> ApolloAuthCheck {
        let Some(username) = self
            .config
            .web_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return ApolloAuthCheck::Invalid;
        };
        let Some(password) = self.config.web_password.as_deref() else {
            return ApolloAuthCheck::Invalid;
        };
        verify_apollo_credentials_at_base(&self.web_api_base_url(), username, password).await
    }

    /// Submits a 4-digit Moonlight/Apollo pairing PIN to the local Apollo Web UI `/api/pin` endpoint.
    pub async fn submit_pin(&self, pin: &str, client_name: &str) -> Result<(), WinHostError> {
        let username = self
            .config
            .web_username
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(WinHostError::MissingApolloCredentials)?;
        let password = self
            .config
            .web_password
            .as_deref()
            .ok_or(WinHostError::MissingApolloCredentials)?;

        let endpoint = format!("{}/api/pin", self.web_api_base_url());
        submit_pin_to_apollo_endpoint(&endpoint, username, password, pin, client_name).await
    }
}

/// Returns candidate Apollo/Sunshine binary paths in priority order.
pub fn candidate_apollo_binary_paths(explicit: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(path) = explicit {
        if !path.as_os_str().is_empty() {
            candidates.push(path.to_path_buf());
        }
    }
    if let Some(env_bin) = non_empty_env(ENV_APOLLO_BIN) {
        candidates.push(PathBuf::from(env_bin));
    }

    // Standard Windows Apollo & Sunshine installation paths
    candidates.push(PathBuf::from(r"C:\Program Files\Apollo\apollo.exe"));
    candidates.push(PathBuf::from(r"C:\Program Files\Apollo\sunshine.exe"));

    if let Some(program_files) = non_empty_env("ProgramFiles") {
        let base = PathBuf::from(program_files);
        candidates.push(base.join("Apollo").join("apollo.exe"));
        candidates.push(base.join("Apollo").join("sunshine.exe"));
        candidates.push(base.join("Sunshine").join("sunshine.exe"));
    }
    if let Some(local_app_data) = non_empty_env("LOCALAPPDATA") {
        let base = PathBuf::from(local_app_data);
        candidates.push(base.join("Apollo").join("apollo.exe"));
        candidates.push(base.join("Apollo").join("sunshine.exe"));
        candidates.push(base.join("Programs").join("Apollo").join("apollo.exe"));
    }
    candidates.push(PathBuf::from(r"C:\Program Files\Sunshine\sunshine.exe"));

    dedup_paths(candidates)
}

/// Auto-discovers the Apollo executable binary path.
pub fn discover_apollo_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(path) = explicit {
        if !path.as_os_str().is_empty() && path.is_file() {
            return Some(path.to_path_buf());
        }
    }
    candidate_apollo_binary_paths(explicit)
        .into_iter()
        .find(|path| path.is_file())
}

/// Returns candidate Apollo configuration directories in priority order.
pub fn candidate_apollo_config_dirs(
    explicit: Option<&Path>,
    discovered_bin: Option<&Path>,
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(dir) = explicit {
        if !dir.as_os_str().is_empty() {
            candidates.push(dir.to_path_buf());
        }
    }
    if let Some(env_dir) = non_empty_env(ENV_APOLLO_CONFIG_DIR) {
        candidates.push(PathBuf::from(env_dir));
    }
    if let Some(bin) = discovered_bin {
        if let Some(parent) = bin.parent() {
            if !parent.as_os_str().is_empty() {
                candidates.push(parent.join("config"));
            }
        }
    }

    candidates.push(PathBuf::from(r"C:\Program Files\Apollo\config"));
    if let Some(program_files) = non_empty_env("ProgramFiles") {
        let base = PathBuf::from(program_files);
        candidates.push(base.join("Apollo").join("config"));
        candidates.push(base.join("Sunshine").join("config"));
    }
    if let Some(local_app_data) = non_empty_env("LOCALAPPDATA") {
        let base = PathBuf::from(local_app_data);
        candidates.push(base.join("Apollo").join("config"));
        candidates.push(base.join("Apollo"));
    }
    if let Some(app_data) = non_empty_env("APPDATA") {
        let base = PathBuf::from(app_data);
        candidates.push(base.join("Apollo"));
        candidates.push(base.join("Sunshine"));
    }
    candidates.push(PathBuf::from(r"C:\Program Files\Sunshine\config"));

    dedup_paths(candidates)
}

/// Auto-discovers the Apollo config/state directory containing `sunshine_state.json` / `sunshine.conf`.
pub fn discover_apollo_config_dir(
    explicit: Option<&Path>,
    discovered_bin: Option<&Path>,
) -> Option<PathBuf> {
    // If the caller explicitly provided a config directory, honor it even if it doesn't exist yet.
    if let Some(dir) = explicit {
        if !dir.as_os_str().is_empty() {
            return Some(dir.to_path_buf());
        }
    }
    if let Some(env_dir) = non_empty_env(ENV_APOLLO_CONFIG_DIR) {
        return Some(PathBuf::from(env_dir));
    }

    let candidates = candidate_apollo_config_dirs(None, discovered_bin);

    // Prefer a directory that already holds sunshine_state.json or sunshine.conf.
    if let Some(found) = candidates.iter().find(|dir| {
        dir.join(SUNSHINE_STATE_FILE).is_file() || dir.join(SUNSHINE_CONF_FILE).is_file()
    }) {
        return Some(found.clone());
    }

    candidates.into_iter().find(|dir| dir.is_dir())
}

/// Discovers the complete local Apollo environment (binary, config dir, ports).
pub fn discover_apollo_environment(
    explicit_bin: Option<&Path>,
    explicit_config_dir: Option<&Path>,
    http_port_override: Option<u16>,
    https_port_override: Option<u16>,
    web_port_override: Option<u16>,
) -> ApolloEnvironment {
    let binary_path = discover_apollo_binary(explicit_bin)
        .or_else(|| explicit_bin.filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf));
    let config_dir = discover_apollo_config_dir(explicit_config_dir, binary_path.as_deref());
    let state_file_path = config_dir.as_ref().map(|d| d.join(SUNSHINE_STATE_FILE));
    let config_file_path = config_dir.as_ref().map(|d| d.join(SUNSHINE_CONF_FILE));

    let conf_base_port = config_file_path
        .as_deref()
        .and_then(parse_sunshine_conf_port);

    let http_port = http_port_override
        .or(conf_base_port)
        .unwrap_or(DEFAULT_APOLLO_HTTP_PORT);
    let https_port = https_port_override
        .or_else(|| conf_base_port.map(|p| p.saturating_sub(5)))
        .unwrap_or(DEFAULT_APOLLO_HTTPS_PORT);
    let web_port = web_port_override
        .or_else(|| conf_base_port.map(|p| p.saturating_add(1)))
        .unwrap_or(DEFAULT_APOLLO_WEB_PORT);

    ApolloEnvironment {
        binary_path,
        config_dir,
        state_file_path,
        config_file_path,
        http_port,
        https_port,
        web_port,
    }
}

/// Parses optional `port = <num>` from `sunshine.conf`.
pub fn parse_sunshine_conf_port(conf_path: &Path) -> Option<u16> {
    let content = fs::read_to_string(conf_path).ok()?;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some((key, val)) = trimmed.split_once('=') {
            if key.trim().eq_ignore_ascii_case("port") {
                if let Ok(port) = val.trim().parse::<u16>() {
                    if port > 0 {
                        return Some(port);
                    }
                }
            }
        }
    }
    None
}

/// Probes local Apollo ports (47989 HTTP `/serverinfo`, 47984 HTTPS, 47990 Web UI) and builds `ApolloHealthReport`.
pub async fn probe_apollo_health(env: &ApolloEnvironment) -> ApolloHealthReport {
    probe_apollo_health_with_overrides(env, None, None).await
}

pub(crate) async fn probe_apollo_health_with_overrides(
    env: &ApolloEnvironment,
    http_base_override: Option<&str>,
    web_base_override: Option<&str>,
) -> ApolloHealthReport {
    let state_file_exists = env
        .state_file_path
        .as_ref()
        .is_some_and(|p| p.is_file());
    let config_file_exists = env
        .config_file_path
        .as_ref()
        .is_some_and(|p| p.is_file());

    let http_client = build_local_apollo_client(Duration::from_secs(2));

    let http_url = match http_base_override {
        Some(base) => format!("{}/serverinfo", base.trim_end_matches('/')),
        None => format!("http://127.0.0.1:{}/serverinfo", env.http_port),
    };
    let web_url = match web_base_override {
        Some(base) => format!("{}/", base.trim_end_matches('/')),
        None => format!("https://127.0.0.1:{}/", env.web_port),
    };

    let (http_res, https_res, web_res) = tokio::join!(
        probe_http_serverinfo(&http_client, env.http_port, &http_url),
        probe_https_port(env.https_port),
        probe_web_ui_port(&http_client, env.web_port, &web_url),
    );

    let (http_port, server_info) = http_res;
    let https_port = https_res;
    let web_ui_port = web_res;

    let mut warnings = Vec::new();
    if env.binary_path.is_none() {
        warnings.push(
            "未自动检测到 Apollo 可执行文件路径（如 Apollo 已作为服务运行则可忽略，或设置 LINKPULSE_APOLLO_BIN）"
                .to_string(),
        );
    }
    if env.config_dir.is_none() {
        warnings.push(
            "未自动检测到 Apollo config 目录（如需支持 sunshine_state.json 注入，请设置 --apollo-config-dir）"
                .to_string(),
        );
    }
    if !http_port.reachable {
        warnings.push(format!(
            "Apollo HTTP 端口 {} 不可达，请确认 Apollo 已启动（或加 --manage-apollo 自动拉起）",
            env.http_port
        ));
    } else if server_info.is_none() {
        warnings.push(format!(
            "Apollo 端口 {} 已连通，但 /serverinfo XML 解析失败",
            env.http_port
        ));
    }
    if !https_port.reachable {
        warnings.push(format!(
            "Apollo HTTPS mTLS 端口 {} 未监听",
            env.https_port
        ));
    }
    if !web_ui_port.reachable {
        warnings.push(format!(
            "Apollo Web UI API 端口 {} 不可达，零 PIN 自动配对需要访问 https://127.0.0.1:{}/api/pin",
            env.web_port, env.web_port
        ));
    }

    let ready = http_port.reachable
        && https_port.reachable
        && web_ui_port.reachable
        && server_info.is_some();

    let summary = if ready {
        let host_label = server_info
            .as_ref()
            .and_then(|i| i.hostname.as_deref())
            .unwrap_or("Apollo");
        let version_label = server_info
            .as_ref()
            .and_then(|i| i.appversion.as_deref())
            .unwrap_or("unknown");
        format!("Apollo 就绪 ({host_label}, appversion={version_label})")
    } else if !http_port.reachable && !web_ui_port.reachable {
        "Apollo 未运行或端口未监听".to_string()
    } else {
        "Apollo 部分端口异常，请查看诊断详情".to_string()
    };

    ApolloHealthReport {
        binary_path: env.binary_path.clone(),
        config_dir: env.config_dir.clone(),
        state_file_exists,
        config_file_exists,
        http_port,
        https_port,
        web_ui_port,
        server_info,
        ready,
        summary,
        warnings,
    }
}

/// Parses Apollo/Sunshine `/serverinfo` XML into `ApolloServerInfo`.
pub fn parse_server_info_xml(xml: &str) -> Result<ApolloServerInfo, WinHostError> {
    let trimmed = xml.trim();
    if trimmed.is_empty() || !trimmed.contains("<root") {
        return Err(WinHostError::XmlParse(
            "响应不是有效的 Apollo /serverinfo XML（缺少 <root> 节点）".to_string(),
        ));
    }

    let hostname = extract_xml_tag(trimmed, "hostname");
    let appversion = extract_xml_tag(trimmed, "appversion");
    let pair_status = extract_xml_tag(trimmed, "PairStatus")
        .and_then(|v| v.parse::<u8>().ok());
    let https_port = extract_xml_tag(trimmed, "HttpsPort")
        .and_then(|v| v.parse::<u16>().ok());
    let external_port = extract_xml_tag(trimmed, "ExternalPort")
        .and_then(|v| v.parse::<u16>().ok());
    let unique_id = extract_xml_tag(trimmed, "uniqueid");
    let mac = extract_xml_tag(trimmed, "mac");
    let local_ip = extract_xml_tag(trimmed, "LocalIP");
    let state = extract_xml_tag(trimmed, "state");

    if hostname.is_none()
        && appversion.is_none()
        && pair_status.is_none()
        && https_port.is_none()
    {
        return Err(WinHostError::XmlParse(
            "Apollo /serverinfo XML 未包含预期字段 (hostname/appversion/PairStatus/HttpsPort)"
                .to_string(),
        ));
    }

    Ok(ApolloServerInfo {
        hostname,
        appversion,
        pair_status,
        https_port,
        external_port,
        unique_id,
        mac,
        local_ip,
        state,
    })
}

/// Atomically injects a trusted Moonlight/LinkPulse client certificate into `sunshine_state.json`.
///
/// Guarantees:
/// - Creates `<state_path>.bak` backup whenever the state file already exists.
/// - Updates `root.named_devices`, deduplicating by existing `cert` or `uuid`.
/// - Preserves all unknown top-level keys, other `root` keys, and extra keys on device objects.
/// - Writes atomically via a same-directory temporary file + `sync_all` + rename.
pub fn inject_trusted_client_cert_at_path(
    state_path: &Path,
    client_cert_pem: &str,
    client_unique_id: Option<&str>,
    client_name: Option<&str>,
) -> Result<CertInjectionOutcome, WinHostError> {
    let normalized_pem = normalize_pem(client_cert_pem)?;
    let normalized_cmp_cert = normalized_pem.trim().to_string();

    let requested_uuid = client_unique_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let requested_name = client_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let backup_path = if state_path.exists() {
        let bak = append_extension(state_path, ".bak");
        fs::copy(state_path, &bak).map_err(|err| {
            WinHostError::StateFile(format!(
                "创建备份文件失败 ({} -> {}): {err}",
                state_path.display(),
                bak.display()
            ))
        })?;
        Some(bak)
    } else {
        None
    };

    let mut doc: Value = if state_path.exists() {
        let raw = fs::read_to_string(state_path).map_err(|err| {
            WinHostError::StateFile(format!(
                "读取 sunshine_state.json 失败 ({}): {err}",
                state_path.display()
            ))
        })?;
        if raw.trim().is_empty() {
            Value::Object(Map::new())
        } else {
            serde_json::from_str(&raw).map_err(|err| {
                WinHostError::StateFile(format!(
                    "解析 sunshine_state.json 失败 ({}): {err}",
                    state_path.display()
                ))
            })?
        }
    } else {
        Value::Object(Map::new())
    };

    let top_obj = doc.as_object_mut().ok_or_else(|| {
        WinHostError::StateFile("sunshine_state.json 顶层必须是 JSON Object".to_string())
    })?;

    let root_val = top_obj
        .entry("root".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let root_obj = root_val.as_object_mut().ok_or_else(|| {
        WinHostError::StateFile("sunshine_state.json 中 root 字段必须是 JSON Object".to_string())
    })?;

    let devices_val = root_obj
        .entry("named_devices".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let named_devices = devices_val.as_array_mut().ok_or_else(|| {
        WinHostError::StateFile(
            "sunshine_state.json 中 root.named_devices 字段必须是 JSON Array".to_string(),
        )
    })?;

    let mut matching_indices = Vec::new();
    for (idx, item) in named_devices.iter().enumerate() {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let cert_matches = obj
            .get("cert")
            .and_then(Value::as_str)
            .is_some_and(|existing| normalize_pem_for_compare(existing) == normalized_cmp_cert);
        let uuid_matches = requested_uuid.as_deref().is_some_and(|req_uuid| {
            obj.get("uuid")
                .and_then(Value::as_str)
                .is_some_and(|existing| existing.trim().eq_ignore_ascii_case(req_uuid))
        });

        if cert_matches || uuid_matches {
            matching_indices.push(idx);
        }
    }

    let (action, final_uuid, final_name, removed_duplicates) = if let Some(&first_idx) =
        matching_indices.first()
    {
        let existing_obj = named_devices[first_idx]
            .as_object_mut()
            .expect("matched item verified as JSON object");

        let resolved_uuid = requested_uuid
            .or_else(|| {
                existing_obj
                    .get("uuid")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        let resolved_name = requested_name
            .or_else(|| {
                existing_obj
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_else(|| DEFAULT_CLIENT_NAME.to_string());

        existing_obj.insert("uuid".to_string(), Value::String(resolved_uuid.clone()));
        existing_obj.insert("name".to_string(), Value::String(resolved_name.clone()));
        existing_obj.insert("cert".to_string(), Value::String(normalized_pem));

        // Remove any secondary duplicate entries (in reverse order to keep indices valid).
        let extra_dups = matching_indices.len().saturating_sub(1);
        for &dup_idx in matching_indices.iter().skip(1).rev() {
            named_devices.remove(dup_idx);
        }

        (
            CertInjectionAction::Updated,
            resolved_uuid,
            resolved_name,
            extra_dups,
        )
    } else {
        let resolved_uuid = requested_uuid.unwrap_or_else(|| Uuid::new_v4().to_string());
        let resolved_name = requested_name.unwrap_or_else(|| DEFAULT_CLIENT_NAME.to_string());

        let mut entry = Map::new();
        entry.insert("uuid".to_string(), Value::String(resolved_uuid.clone()));
        entry.insert("name".to_string(), Value::String(resolved_name.clone()));
        entry.insert("cert".to_string(), Value::String(normalized_pem));
        named_devices.push(Value::Object(entry));

        (
            CertInjectionAction::Added,
            resolved_uuid,
            resolved_name,
            0,
        )
    };

    if let Some(parent) = state_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|err| {
                WinHostError::StateFile(format!(
                    "创建配置目录失败 ({}): {err}",
                    parent.display()
                ))
            })?;
        }
    }

    let serialized = serde_json::to_string_pretty(&doc).map_err(|err| {
        WinHostError::StateFile(format!("序列化 sunshine_state.json 失败: {err}"))
    })?;

    let parent = state_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base_name = state_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(SUNSHINE_STATE_FILE);
    let tmp_path = parent.join(format!("{base_name}.{}.tmp", Uuid::new_v4().simple()));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(serialized.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(WinHostError::StateFile(format!(
            "写入临时状态文件失败 ({}): {err}",
            tmp_path.display()
        )));
    }

    if let Err(err) = fs::rename(&tmp_path, state_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(WinHostError::StateFile(format!(
            "原子替换 sunshine_state.json 失败 ({}): {err}",
            state_path.display()
        )));
    }

    Ok(CertInjectionOutcome {
        state_path: state_path.to_path_buf(),
        backup_path,
        client_uuid: final_uuid,
        client_name: final_name,
        action,
        removed_duplicates,
    })
}

/// Attempts zero-touch initial credential setup on a fresh Apollo instance via
/// `POST https://127.0.0.1:{web_port}/api/password`.
pub async fn provision_apollo_credentials(
    web_port: u16,
    username: &str,
    password: &str,
) -> ApolloProvisionResult {
    let base = format!("https://127.0.0.1:{web_port}");
    provision_apollo_credentials_at_base(&base, username, password).await
}

/// Attempts zero-touch initial credential setup against an explicit Apollo Web API base URL.
pub async fn provision_apollo_credentials_at_base(
    base_url: &str,
    username: &str,
    password: &str,
) -> ApolloProvisionResult {
    let client = match build_local_apollo_client(Duration::from_secs(6)) {
        Ok(c) => c,
        Err(err) => return ApolloProvisionResult::Unreachable(err.to_string()),
    };

    let endpoint = format!("{}/api/password", base_url.trim_end_matches('/'));
    let resp = match client
        .post(&endpoint)
        .json(&serde_json::json!({
            "currentUsername": "",
            "currentPassword": "",
            "newUsername": username.trim(),
            "newPassword": password,
            "confirmNewPassword": password,
        }))
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => return ApolloProvisionResult::Unreachable(err.to_string()),
    };

    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();

    if status.is_success() && parse_apollo_pin_response(&body).is_ok() {
        return ApolloProvisionResult::Provisioned;
    }

    ApolloProvisionResult::AlreadyConfigured
}

/// Verifies Apollo Web UI credentials against `POST https://127.0.0.1:{web_port}/api/login`.
pub async fn verify_apollo_credentials(
    web_port: u16,
    username: &str,
    password: &str,
) -> ApolloAuthCheck {
    let base = format!("https://127.0.0.1:{web_port}");
    verify_apollo_credentials_at_base(&base, username, password).await
}

/// Verifies Apollo Web UI credentials against an explicit Apollo Web API base URL.
pub async fn verify_apollo_credentials_at_base(
    base_url: &str,
    username: &str,
    password: &str,
) -> ApolloAuthCheck {
    let client = match build_local_apollo_client(Duration::from_secs(6)) {
        Ok(c) => c,
        Err(err) => return ApolloAuthCheck::Unreachable(err.to_string()),
    };

    let base = base_url.trim_end_matches('/');
    let login_url = format!("{base}/api/login");
    let resp = match client
        .post(&login_url)
        .json(&serde_json::json!({
            "username": username.trim(),
            "password": password,
        }))
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => return ApolloAuthCheck::Unreachable(err.to_string()),
    };

    let status = resp.status();
    if status.is_success() {
        return ApolloAuthCheck::Valid;
    }

    if status.is_redirection() {
        let loc = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if loc.contains("/welcome") {
            return ApolloAuthCheck::Unconfigured;
        }
    }

    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        // Distinguish fresh unconfigured Apollo (which redirects `/` -> `/welcome`) from wrong password.
        if let Ok(root_resp) = client.get(format!("{base}/")).send().await {
            if root_resp.status().is_redirection() {
                let loc = root_resp
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                if loc.contains("/welcome") {
                    return ApolloAuthCheck::Unconfigured;
                }
            }
        }
        return ApolloAuthCheck::Invalid;
    }

    // Legacy Sunshine fallback (no `/api/login` route -> probe `/api/config` with Basic Auth).
    if status == reqwest::StatusCode::NOT_FOUND
        || status == reqwest::StatusCode::METHOD_NOT_ALLOWED
    {
        if let Ok(cfg_resp) = client
            .get(format!("{base}/api/config"))
            .basic_auth(username.trim(), Some(password))
            .send()
            .await
        {
            if cfg_resp.status().is_success() {
                return ApolloAuthCheck::Valid;
            }
            if cfg_resp.status() == reqwest::StatusCode::UNAUTHORIZED
                || cfg_resp.status() == reqwest::StatusCode::FORBIDDEN
            {
                return ApolloAuthCheck::Invalid;
            }
        }
    }

    ApolloAuthCheck::Invalid
}

/// Submits a Moonlight/Apollo pairing PIN to `POST https://127.0.0.1:{web_port}/api/pin`
/// accepting Apollo's self-signed localhost TLS certificate. Authenticates via Apollo 0.4+
/// cookie login (`POST /api/login` -> `Cookie: auth=...`) and falls back to HTTP Basic Auth
/// for older Sunshine servers.
pub async fn submit_pin_to_apollo_api(
    web_port: u16,
    username: &str,
    password: &str,
    pin: &str,
    client_name: &str,
) -> Result<(), WinHostError> {
    let endpoint = format!("https://127.0.0.1:{web_port}/api/pin");
    submit_pin_to_apollo_endpoint(&endpoint, username, password, pin, client_name).await
}

/// Submits a pairing PIN to an explicit Apollo `/api/pin` endpoint URL (supports HTTPS self-signed
/// certificates in production and HTTP/HTTPS mock servers in automated tests).
pub async fn submit_pin_to_apollo_endpoint(
    endpoint_url: &str,
    username: &str,
    password: &str,
    pin: &str,
    client_name: &str,
) -> Result<(), WinHostError> {
    let trimmed_user = username.trim();
    if trimmed_user.is_empty() {
        return Err(WinHostError::MissingApolloCredentials);
    }

    let trimmed_pin = pin.trim();
    if trimmed_pin.is_empty() {
        return Err(WinHostError::ApolloPinRejected(
            "PIN 码不能为空".to_string(),
        ));
    }

    let effective_name = {
        let trimmed = client_name.trim();
        if trimmed.is_empty() {
            DEFAULT_CLIENT_NAME
        } else {
            trimmed
        }
    };

    let client = build_local_apollo_client(Duration::from_secs(10))?;

    // Apollo 0.4+ uses cookie-based Web UI authentication (`POST /api/login` -> `Set-Cookie: auth=...`).
    // Older Sunshine builds (and Basic Auth test mocks) do not expose `/api/login` (404/405), so we
    // seamlessly fall back to HTTP Basic Auth in that case.
    let mut auth_cookie: Option<String> = None;
    let base_url = apollo_api_base_from_pin_endpoint(endpoint_url);
    let login_url = format!("{base_url}/api/login");

    let login_resp = client
        .post(&login_url)
        .json(&serde_json::json!({
            "username": trimmed_user,
            "password": password,
        }))
        .send()
        .await
        .map_err(|err| {
            WinHostError::ApolloApiError(format!(
                "无法连接 Apollo Web API ({endpoint_url}): {err}"
            ))
        })?;

    let login_status = login_resp.status();
    if login_status.is_success() {
        auth_cookie = extract_auth_cookie(login_resp.headers());
    } else if login_status == reqwest::StatusCode::UNAUTHORIZED
        || login_status == reqwest::StatusCode::FORBIDDEN
    {
        return Err(WinHostError::ApolloAuthFailed(format!(
            "Apollo Web UI 认证失败 (HTTP {}): 请检查 Apollo 管理员账号密码",
            login_status.as_u16()
        )));
    } else if login_status.is_redirection() {
        let loc = login_resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        if loc.contains("/welcome") {
            return Err(WinHostError::ApolloAuthFailed(
                "Apollo Web UI 尚未完成初始化，请等待自动配置完成或前往设置重新检测".to_string(),
            ));
        }
    }
    // Note: 404/405 falls through to HTTP Basic Auth below.

    let mut req = client.post(endpoint_url).json(&serde_json::json!({
        "pin": trimmed_pin,
        "name": effective_name,
    }));

    if let Some(cookie) = auth_cookie {
        req = req.header(reqwest::header::COOKIE, cookie);
    } else {
        req = req.basic_auth(trimmed_user, Some(password));
    }

    let resp = req.send().await.map_err(|err| {
        WinHostError::ApolloApiError(format!(
            "无法连接 Apollo Web API ({endpoint_url}): {err}"
        ))
    })?;

    let status = resp.status();
    if status.is_redirection() {
        let loc = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        return Err(WinHostError::ApolloAuthFailed(format!(
            "Apollo Web UI 会话未认证或尚未初始化 (HTTP {} -> {loc})",
            status.as_u16()
        )));
    }

    let body = resp.text().await.unwrap_or_default();

    if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
        return Err(WinHostError::ApolloAuthFailed(format!(
            "Apollo Web UI 认证失败 (HTTP {}): 请检查 --apollo-user / --apollo-pass 账号密码",
            status.as_u16()
        )));
    }

    if !status.is_success() {
        return Err(WinHostError::ApolloApiError(format!(
            "Apollo /api/pin 返回异常状态 HTTP {}: {}",
            status.as_u16(),
            body.trim()
        )));
    }

    parse_apollo_pin_response(&body)
}

fn apollo_api_base_from_pin_endpoint(endpoint_url: &str) -> String {
    let trimmed = endpoint_url.trim_end_matches('/');
    trimmed
        .strip_suffix("/api/pin")
        .unwrap_or(trimmed)
        .trim_end_matches('/')
        .to_string()
}

fn extract_auth_cookie(headers: &reqwest::header::HeaderMap) -> Option<String> {
    for val in headers.get_all(reqwest::header::SET_COOKIE) {
        if let Ok(raw) = val.to_str() {
            let pair = raw.split(';').next().unwrap_or("").trim();
            if pair.starts_with("auth=") && pair.len() > "auth=".len() {
                return Some(pair.to_string());
            }
        }
    }
    None
}

/// Parses Apollo `/api/pin` HTTP 200 body (`{"status":"true"}`, `{"status":true}`, `"true"`, or `true`).
pub fn parse_apollo_pin_response(body: &str) -> Result<(), WinHostError> {
    let trimmed = body.trim();
    if trimmed.eq_ignore_ascii_case("true") {
        return Ok(());
    }

    if let Ok(json) = serde_json::from_str::<Value>(trimmed) {
        match &json {
            Value::Bool(true) => return Ok(()),
            Value::String(s) if s.trim().eq_ignore_ascii_case("true") => return Ok(()),
            Value::Object(map) => {
                if let Some(status_val) = map.get("status") {
                    match status_val {
                        Value::Bool(true) => return Ok(()),
                        Value::String(s) if s.trim().eq_ignore_ascii_case("true") => return Ok(()),
                        _ => {
                            let detail = map
                                .get("error")
                                .or_else(|| map.get("message"))
                                .and_then(Value::as_str)
                                .unwrap_or(trimmed);
                            return Err(WinHostError::ApolloPinRejected(format!(
                                "Apollo 拒绝 PIN 配对请求: {detail}"
                            )));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    Err(WinHostError::ApolloPinRejected(format!(
        "Apollo /api/pin 返回非预期响应: {trimmed}"
    )))
}

fn build_local_apollo_client(timeout: Duration) -> Result<reqwest::Client, WinHostError> {
    reqwest::Client::builder()
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
        .build()
        .map_err(|err| WinHostError::ApolloApiError(format!("初始化 HTTP 客户端失败: {err}")))
}

#[cfg(target_os = "windows")]
async fn try_start_apollo_windows_service() -> bool {
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut cmd = tokio::process::Command::new("sc.exe");
    cmd.args(["start", "ApolloService"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    match cmd.status().await {
        Ok(status) => status.success(),
        Err(_) => false,
    }
}

async fn probe_http_serverinfo(
    client_res: &Result<reqwest::Client, WinHostError>,
    port: u16,
    url: &str,
) -> (PortProbeStatus, Option<ApolloServerInfo>) {
    let Ok(client) = client_res else {
        return (
            PortProbeStatus {
                port,
                reachable: false,
                detail: "HTTP 客户端初始化失败".to_string(),
            },
            None,
        );
    };

    match client.get(url).send().await {
        Ok(resp) => {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            if status.is_success() {
                match parse_server_info_xml(&body) {
                    Ok(info) => {
                        let detail = format!(
                            "HTTP 200 (host={}, version={}, PairStatus={})",
                            info.hostname.as_deref().unwrap_or("-"),
                            info.appversion.as_deref().unwrap_or("-"),
                            info.pair_status
                                .map(|s| s.to_string())
                                .unwrap_or_else(|| "-".to_string()),
                        );
                        (
                            PortProbeStatus {
                                port,
                                reachable: true,
                                detail,
                            },
                            Some(info),
                        )
                    }
                    Err(err) => (
                        PortProbeStatus {
                            port,
                            reachable: true,
                            detail: format!("HTTP 200 但 XML 解析失败: {err}"),
                        },
                        None,
                    ),
                }
            } else {
                (
                    PortProbeStatus {
                        port,
                        reachable: true,
                        detail: format!("端口可达，但 /serverinfo 返回 HTTP {}", status.as_u16()),
                    },
                    None,
                )
            }
        }
        Err(err) => (
            PortProbeStatus {
                port,
                reachable: false,
                detail: format!("不可达 ({err})"),
            },
            None,
        ),
    }
}

async fn probe_https_port(port: u16) -> PortProbeStatus {
    // Apollo's 47984 port enforces GameStream mTLS, so a TCP handshake cleanly verifies
    // the listener is active without requiring a paired client certificate.
    if is_local_port_open(port, Duration::from_secs(2)).await {
        PortProbeStatus {
            port,
            reachable: true,
            detail: "TCP 已监听 (mTLS GameStream 端口)".to_string(),
        }
    } else {
        PortProbeStatus {
            port,
            reachable: false,
            detail: "未监听或连接超时".to_string(),
        }
    }
}

async fn probe_web_ui_port(
    client_res: &Result<reqwest::Client, WinHostError>,
    port: u16,
    url: &str,
) -> PortProbeStatus {
    if let Ok(client) = client_res {
        match client.get(url).send().await {
            Ok(resp) => {
                let code = resp.status().as_u16();
                return PortProbeStatus {
                    port,
                    reachable: true,
                    detail: format!("Web UI 可达 (HTTP {code})"),
                };
            }
            Err(err) => {
                if is_local_port_open(port, Duration::from_millis(750)).await {
                    return PortProbeStatus {
                        port,
                        reachable: true,
                        detail: format!("TCP 已监听 (HTTP 探测提示: {err})"),
                    };
                }
                return PortProbeStatus {
                    port,
                    reachable: false,
                    detail: format!("不可达 ({err})"),
                };
            }
        }
    }

    if is_local_port_open(port, Duration::from_secs(2)).await {
        PortProbeStatus {
            port,
            reachable: true,
            detail: "TCP 已监听".to_string(),
        }
    } else {
        PortProbeStatus {
            port,
            reachable: false,
            detail: "未监听".to_string(),
        }
    }
}

pub(crate) async fn is_local_port_open(port: u16, timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(timeout, TcpStream::connect(("127.0.0.1", port))).await,
        Ok(Ok(_))
    )
}

async fn wait_for_local_port(port: u16, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if is_local_port_open(port, Duration::from_millis(300)).await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    false
}

fn normalize_pem(pem: &str) -> Result<String, WinHostError> {
    let normalized = pem.replace("\r\n", "\n").trim().to_string();
    if !normalized.contains("-----BEGIN CERTIFICATE-----")
        || !normalized.contains("-----END CERTIFICATE-----")
    {
        return Err(WinHostError::InvalidCertificate(
            "客户端证书不是有效的 X.509 PEM 格式".to_string(),
        ));
    }
    Ok(format!("{normalized}\n"))
}

fn normalize_pem_for_compare(pem: &str) -> String {
    pem.replace("\r\n", "\n").trim().to_string()
}

fn append_extension(path: &Path, suffix: &str) -> PathBuf {
    let mut os: OsString = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn dedup_paths(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for path in paths {
        if !out.contains(&path) {
            out.push(path);
        }
    }
    out
}

/// Extracts the inner text of an XML element `<tag>value</tag>` (case-insensitive tag fallback).
fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    extract_xml_tag_exact(xml, tag).or_else(|| {
        let lower_xml = xml.to_ascii_lowercase();
        let lower_tag = tag.to_ascii_lowercase();
        extract_xml_tag_from_lower(xml, &lower_xml, &lower_tag)
    })
}

fn extract_xml_tag_exact(xml: &str, tag: &str) -> Option<String> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut search_from = 0usize;

    while let Some(rel_start) = xml[search_from..].find(&open_prefix) {
        let start = search_from + rel_start;
        let after_name = start + open_prefix.len();
        let next_byte = xml.as_bytes().get(after_name).copied();
        if !matches!(next_byte, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')) {
            search_from = after_name;
            continue;
        }
        let rel_gt = xml[after_name..].find('>')?;
        let gt_pos = after_name + rel_gt;
        // Self-closing tag `<tag/>`
        if gt_pos > start && xml.as_bytes()[gt_pos - 1] == b'/' {
            return None;
        }
        let content_start = gt_pos + 1;
        let rel_end = xml[content_start..].find(&close_tag)?;
        let raw = xml[content_start..content_start + rel_end].trim();
        return Some(unescape_xml(raw));
    }

    None
}

fn extract_xml_tag_from_lower(original: &str, lower_xml: &str, lower_tag: &str) -> Option<String> {
    let open_prefix = format!("<{lower_tag}");
    let close_tag = format!("</{lower_tag}>");
    let mut search_from = 0usize;

    while let Some(rel_start) = lower_xml[search_from..].find(&open_prefix) {
        let start = search_from + rel_start;
        let after_name = start + open_prefix.len();
        let next_byte = lower_xml.as_bytes().get(after_name).copied();
        if !matches!(next_byte, Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')) {
            search_from = after_name;
            continue;
        }
        let rel_gt = lower_xml[after_name..].find('>')?;
        let gt_pos = after_name + rel_gt;
        if gt_pos > start && lower_xml.as_bytes()[gt_pos - 1] == b'/' {
            return None;
        }
        let content_start = gt_pos + 1;
        let rel_end = lower_xml[content_start..].find(&close_tag)?;
        let raw = original[content_start..content_start + rel_end].trim();
        return Some(unescape_xml(raw));
    }

    None
}

fn unescape_xml(input: &str) -> String {
    input
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CERT_A: &str =
        "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestA\n-----END CERTIFICATE-----\n";
    const SAMPLE_CERT_B: &str =
        "-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAtestB\n-----END CERTIFICATE-----\n";

    #[test]
    fn parses_apollo_serverinfo_xml() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<root status_code="200">
  <hostname>GAMING-PC &amp; Studio</hostname>
  <appversion>7.1.431.-1</appversion>
  <GfeVersion>3.23.0.74</GfeVersion>
  <uniqueid>01234567-89AB-CDEF-0123-456789ABCDEF</uniqueid>
  <HttpsPort>47984</HttpsPort>
  <ExternalPort>47989</ExternalPort>
  <mac>AA:BB:CC:DD:EE:FF</mac>
  <LocalIP>192.168.1.88</LocalIP>
  <PairStatus>0</PairStatus>
  <state>SUNSHINE_SERVER_FREE</state>
</root>"#;

        let info = parse_server_info_xml(xml).expect("parse serverinfo");
        assert_eq!(info.hostname.as_deref(), Some("GAMING-PC & Studio"));
        assert_eq!(info.appversion.as_deref(), Some("7.1.431.-1"));
        assert_eq!(info.pair_status, Some(0));
        assert_eq!(info.https_port, Some(47984));
        assert_eq!(info.external_port, Some(47989));
        assert_eq!(
            info.unique_id.as_deref(),
            Some("01234567-89AB-CDEF-0123-456789ABCDEF")
        );
        assert_eq!(info.mac.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert_eq!(info.local_ip.as_deref(), Some("192.168.1.88"));
        assert_eq!(info.state.as_deref(), Some("SUNSHINE_SERVER_FREE"));
    }

    #[test]
    fn rejects_invalid_serverinfo_xml() {
        assert!(parse_server_info_xml("").is_err());
        assert!(parse_server_info_xml("<html>404</html>").is_err());
        assert!(parse_server_info_xml("<root></root>").is_err());
    }

    #[test]
    fn parses_apollo_pin_responses() {
        assert!(parse_apollo_pin_response(r#"{"status":"true"}"#).is_ok());
        assert!(parse_apollo_pin_response(r#"{"status":true}"#).is_ok());
        assert!(parse_apollo_pin_response(r#""true""#).is_ok());
        assert!(parse_apollo_pin_response("true").is_ok());
        assert!(parse_apollo_pin_response(r#"{"status":"false","error":"bad pin"}"#).is_err());
        assert!(parse_apollo_pin_response(r#"{"status":false}"#).is_err());
        assert!(parse_apollo_pin_response("false").is_err());
    }

    #[test]
    fn inject_cert_creates_backup_deduplicates_and_preserves_unknown_keys() {
        let dir = std::env::temp_dir().join(format!("lp-state-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join(SUNSHINE_STATE_FILE);

        let initial_json = serde_json::json!({
            "schema_version": 2,
            "custom_top_level": {"keep": true},
            "root": {
                "uniqueid": "HOST-UUID-9999",
                "extra_root_flag": 42,
                "named_devices": [
                    {
                        "uuid": "existing-other-uuid",
                        "name": "iPad Pro",
                        "cert": SAMPLE_CERT_B,
                        "perm": 16777215,
                        "hdr_profile": "HDR10"
                    }
                ]
            }
        });
        let initial_str = serde_json::to_string_pretty(&initial_json).unwrap();
        fs::write(&state_path, &initial_str).unwrap();

        // 1. Add new certificate A
        let out1 = inject_trusted_client_cert_at_path(
            &state_path,
            SAMPLE_CERT_A,
            Some("mac-uuid-001"),
            Some("MacBook Pro"),
        )
        .expect("add cert A");
        assert_eq!(out1.action, CertInjectionAction::Added);
        assert_eq!(out1.client_uuid, "mac-uuid-001");
        assert_eq!(out1.client_name, "MacBook Pro");
        assert_eq!(out1.removed_duplicates, 0);

        // Verify .bak backup matches original file content
        let bak_path = out1.backup_path.expect("backup path created");
        assert!(bak_path.ends_with("sunshine_state.json.bak"));
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), initial_str);

        // Verify unknown keys are preserved and both devices exist
        let doc1: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(doc1["schema_version"], 2);
        assert_eq!(doc1["custom_top_level"]["keep"], true);
        assert_eq!(doc1["root"]["uniqueid"], "HOST-UUID-9999");
        assert_eq!(doc1["root"]["extra_root_flag"], 42);
        assert_eq!(doc1["root"]["named_devices"].as_array().unwrap().len(), 2);

        // 2. Deduplicate by existing cert (with CRLF line endings & updated name)
        let cert_a_crlf = SAMPLE_CERT_A.replace('\n', "\r\n");
        let out2 = inject_trusted_client_cert_at_path(
            &state_path,
            &cert_a_crlf,
            None,
            Some("MacBook Pro M4"),
        )
        .expect("dedup by cert");
        assert_eq!(out2.action, CertInjectionAction::Updated);
        assert_eq!(out2.client_uuid, "mac-uuid-001");
        assert_eq!(out2.client_name, "MacBook Pro M4");

        let doc2: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(doc2["root"]["named_devices"].as_array().unwrap().len(), 2);

        // 3. Deduplicate by existing uuid (case-insensitive) while preserving extra keys like `perm` & `hdr_profile`
        let out3 = inject_trusted_client_cert_at_path(
            &state_path,
            SAMPLE_CERT_B,
            Some("EXISTING-OTHER-UUID"),
            Some("iPad Pro Updated"),
        )
        .expect("dedup by uuid");
        assert_eq!(out3.action, CertInjectionAction::Updated);

        let doc3: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        let devices = doc3["root"]["named_devices"].as_array().unwrap();
        assert_eq!(devices.len(), 2);
        assert_eq!(devices[0]["name"], "iPad Pro Updated");
        assert_eq!(devices[0]["perm"], 16777215);
        assert_eq!(devices[0]["hdr_profile"], "HDR10");

        // 4. Reject invalid PEM without clobbering file
        assert!(inject_trusted_client_cert_at_path(&state_path, "not-a-cert", None, None).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inject_cert_creates_new_state_file_when_missing() {
        let dir = std::env::temp_dir().join(format!("lp-state-new-{}", Uuid::new_v4()));
        let state_path = dir.join("config").join(SUNSHINE_STATE_FILE);

        let out = inject_trusted_client_cert_at_path(
            &state_path,
            SAMPLE_CERT_A,
            Some("abc123"),
            Some("Mac Studio"),
        )
        .expect("create new state file");
        assert_eq!(out.action, CertInjectionAction::Added);
        assert!(out.backup_path.is_none());
        assert!(state_path.is_file());

        let doc: Value = serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        assert_eq!(doc["root"]["named_devices"][0]["uuid"], "abc123");
        assert_eq!(doc["root"]["named_devices"][0]["name"], "Mac Studio");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_sunshine_conf_port_value() {
        let dir = std::env::temp_dir().join(format!("lp-conf-test-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let conf = dir.join(SUNSHINE_CONF_FILE);
        fs::write(&conf, "# comment\nencoder = nvenc\nport = 48000\n").unwrap();
        assert_eq!(parse_sunshine_conf_port(&conf), Some(48000));
        let _ = fs::remove_dir_all(&dir);
    }
}
