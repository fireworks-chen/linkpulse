use std::{
    env, fs,
    io::Write,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    apollo::{
        DEFAULT_APOLLO_HTTPS_PORT, DEFAULT_APOLLO_HTTP_PORT, DEFAULT_APOLLO_WEB_PORT,
        ENV_APOLLO_BIN, ENV_APOLLO_CONFIG_DIR, ENV_APOLLO_PASS, ENV_APOLLO_USER,
    },
    WinHostError,
};

pub const ENV_SERVER_URL: &str = "LINKPULSE_SERVER_URL";
pub const ENV_DATA_DIR: &str = "LINKPULSE_DATA_DIR";
pub const ENV_DEVICE_NAME: &str = "LINKPULSE_DEVICE_NAME";
pub const ENV_ACCOUNT: &str = "LINKPULSE_ACCOUNT";
pub const ENV_PASSWORD: &str = "LINKPULSE_PASSWORD";
pub const ENV_APOLLO_WEB_PORT: &str = "LINKPULSE_APOLLO_WEB_PORT";
pub const ENV_APOLLO_HTTP_PORT: &str = "LINKPULSE_APOLLO_HTTP_PORT";
pub const ENV_APOLLO_HTTPS_PORT: &str = "LINKPULSE_APOLLO_HTTPS_PORT";

pub const HOST_CONFIG_FILE_NAME: &str = "host_config.json";

/// Persisted Windows Host configuration stored alongside `linkpulse_state.json`
/// so subsequent runs of `linkpulse-host` require zero CLI flags.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPersistedConfig {
    #[serde(default)]
    pub server_url: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    #[serde(default)]
    pub apollo_username: Option<String>,
    #[serde(default)]
    pub apollo_password: Option<String>,
    #[serde(default)]
    pub apollo_http_port: Option<u16>,
    #[serde(default)]
    pub apollo_https_port: Option<u16>,
    #[serde(default)]
    pub apollo_web_port: Option<u16>,
    #[serde(default)]
    pub apollo_config_dir: Option<PathBuf>,
    #[serde(default)]
    pub apollo_bin: Option<PathBuf>,
    #[serde(default)]
    pub manage_apollo: Option<bool>,
}

/// Atomic file-backed persistence for `host_config.json`.
#[derive(Debug, Clone)]
pub struct HostConfigStore {
    path: PathBuf,
}

impl HostConfigStore {
    pub fn new(data_dir: impl AsRef<Path>) -> Self {
        Self {
            path: data_dir.as_ref().join(HOST_CONFIG_FILE_NAME),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<HostPersistedConfig, WinHostError> {
        if !self.path.exists() {
            return Ok(HostPersistedConfig::default());
        }
        let raw = fs::read_to_string(&self.path).map_err(|err| {
            WinHostError::Config(format!(
                "failed to read host config {}: {err}",
                self.path.display()
            ))
        })?;
        if raw.trim().is_empty() {
            return Ok(HostPersistedConfig::default());
        }
        serde_json::from_str(&raw).map_err(|err| {
            WinHostError::Config(format!(
                "failed to parse host config {}: {err}",
                self.path.display()
            ))
        })
    }

    pub fn save(&self, cfg: &HostPersistedConfig) -> Result<(), WinHostError> {
        if let Some(parent) = self.path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|err| {
                    WinHostError::Config(format!(
                        "failed to create data dir {}: {err}",
                        parent.display()
                    ))
                })?;
            }
        }

        let serialized = serde_json::to_string_pretty(cfg)
            .map_err(|err| WinHostError::Config(format!("serialize host config failed: {err}")))?;

        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let tmp_name = format!(
            "{}.{}.tmp",
            HOST_CONFIG_FILE_NAME,
            Uuid::new_v4().simple()
        );
        let tmp_path = parent.join(tmp_name);

        let write_result = (|| -> std::io::Result<()> {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(serialized.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(WinHostError::Config(format!(
                "failed to write temp host config {}: {err}",
                tmp_path.display()
            )));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }

        if let Err(err) = fs::rename(&tmp_path, &self.path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(WinHostError::Config(format!(
                "failed to replace host config {}: {err}",
                self.path.display()
            )));
        }

        Ok(())
    }
}

/// Resolves the default LinkPulse host data directory for the current OS.
pub fn default_data_dir() -> PathBuf {
    if let Some(env_dir) = non_empty_env(ENV_DATA_DIR) {
        return PathBuf::from(env_dir);
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = non_empty_env("APPDATA").or_else(|| non_empty_env("LOCALAPPDATA")) {
            return PathBuf::from(appdata).join("LinkPulse").join("host");
        }
        PathBuf::from(".linkpulse-host")
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = non_empty_env("HOME") {
            return PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("LinkPulse")
                .join("host");
        }
        PathBuf::from(".linkpulse-host")
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = non_empty_env("XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("linkpulse").join("host");
        }
        if let Some(home) = non_empty_env("HOME") {
            return PathBuf::from(home)
                .join(".config")
                .join("linkpulse")
                .join("host");
        }
        PathBuf::from(".linkpulse-host")
    }
}

/// Parsed CLI options for the `linkpulse-host` daemon binary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliOptions {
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
    pub doctor: bool,
    pub data_dir: Option<PathBuf>,
    pub disable_mdns: bool,
    pub show_help: bool,
    pub show_version: bool,
}

impl CliOptions {
    /// Parses CLI arguments (excluding argv[0]) and fills unspecified fields from environment variables.
    pub fn parse_from_args_and_env(args: &[String]) -> Result<Self, WinHostError> {
        let mut opts = Self::parse_args(args)?;
        opts.apply_env_fallbacks()?;
        Ok(opts)
    }

    /// Pure CLI argument parser (does not read environment variables).
    pub fn parse_args(args: &[String]) -> Result<Self, WinHostError> {
        let mut opts = Self::default();
        let mut idx = 0usize;

        while idx < args.len() {
            let raw = &args[idx];
            let (flag, inline_val) = match raw.split_once('=') {
                Some((k, v)) if k.starts_with("--") => (k, Some(v)),
                _ => (raw.as_str(), None),
            };

            let next_val = |flag_name: &str,
                            inline: Option<&str>,
                            idx: &mut usize,
                            args: &[String]|
             -> Result<String, WinHostError> {
                if let Some(v) = inline {
                    return Ok(v.to_string());
                }
                *idx += 1;
                args.get(*idx).cloned().ok_or_else(|| {
                    WinHostError::Config(format!("参数 {flag_name} 缺少对应的值"))
                })
            };

            match flag {
                "-h" | "--help" => opts.show_help = true,
                "-V" | "--version" => opts.show_version = true,
                "--register" => opts.register = true,
                "--manage-apollo" => opts.manage_apollo = true,
                "--doctor" => opts.doctor = true,
                "--no-mdns" => opts.disable_mdns = true,
                "--server" => {
                    opts.server_url = Some(next_val("--server", inline_val, &mut idx, args)?);
                }
                "--account" => {
                    opts.account = Some(next_val("--account", inline_val, &mut idx, args)?);
                }
                "--password" => {
                    opts.password = Some(next_val("--password", inline_val, &mut idx, args)?);
                }
                "--name" => {
                    opts.device_name = Some(next_val("--name", inline_val, &mut idx, args)?);
                }
                "--apollo-user" => {
                    opts.apollo_user = Some(next_val("--apollo-user", inline_val, &mut idx, args)?);
                }
                "--apollo-pass" => {
                    opts.apollo_pass = Some(next_val("--apollo-pass", inline_val, &mut idx, args)?);
                }
                "--apollo-web-port" => {
                    let val = next_val("--apollo-web-port", inline_val, &mut idx, args)?;
                    opts.apollo_web_port = Some(parse_port("--apollo-web-port", &val)?);
                }
                "--apollo-http-port" => {
                    let val = next_val("--apollo-http-port", inline_val, &mut idx, args)?;
                    opts.apollo_http_port = Some(parse_port("--apollo-http-port", &val)?);
                }
                "--apollo-https-port" => {
                    let val = next_val("--apollo-https-port", inline_val, &mut idx, args)?;
                    opts.apollo_https_port = Some(parse_port("--apollo-https-port", &val)?);
                }
                "--apollo-config-dir" => {
                    let val = next_val("--apollo-config-dir", inline_val, &mut idx, args)?;
                    opts.apollo_config_dir = Some(PathBuf::from(val));
                }
                "--apollo-bin" => {
                    let val = next_val("--apollo-bin", inline_val, &mut idx, args)?;
                    opts.apollo_bin = Some(PathBuf::from(val));
                }
                "--data-dir" => {
                    let val = next_val("--data-dir", inline_val, &mut idx, args)?;
                    opts.data_dir = Some(PathBuf::from(val));
                }
                unknown => {
                    return Err(WinHostError::Config(format!(
                        "未知参数: {unknown}（使用 --help 查看支持的参数）"
                    )));
                }
            }

            idx += 1;
        }

        Ok(opts)
    }

    /// Fills any unset options from standard `LINKPULSE_*` environment variables.
    pub fn apply_env_fallbacks(&mut self) -> Result<(), WinHostError> {
        if self.server_url.is_none() {
            self.server_url = non_empty_env(ENV_SERVER_URL);
        }
        if self.account.is_none() {
            self.account = non_empty_env(ENV_ACCOUNT);
        }
        if self.password.is_none() {
            self.password = non_empty_env(ENV_PASSWORD);
        }
        if self.device_name.is_none() {
            self.device_name = non_empty_env(ENV_DEVICE_NAME);
        }
        if self.apollo_user.is_none() {
            self.apollo_user = non_empty_env(ENV_APOLLO_USER);
        }
        if self.apollo_pass.is_none() {
            self.apollo_pass = non_empty_env(ENV_APOLLO_PASS);
        }
        if self.apollo_web_port.is_none() {
            if let Some(raw) = non_empty_env(ENV_APOLLO_WEB_PORT) {
                self.apollo_web_port = Some(parse_port(ENV_APOLLO_WEB_PORT, &raw)?);
            }
        }
        if self.apollo_http_port.is_none() {
            if let Some(raw) = non_empty_env(ENV_APOLLO_HTTP_PORT) {
                self.apollo_http_port = Some(parse_port(ENV_APOLLO_HTTP_PORT, &raw)?);
            }
        }
        if self.apollo_https_port.is_none() {
            if let Some(raw) = non_empty_env(ENV_APOLLO_HTTPS_PORT) {
                self.apollo_https_port = Some(parse_port(ENV_APOLLO_HTTPS_PORT, &raw)?);
            }
        }
        if self.apollo_config_dir.is_none() {
            self.apollo_config_dir = non_empty_env(ENV_APOLLO_CONFIG_DIR).map(PathBuf::from);
        }
        if self.apollo_bin.is_none() {
            self.apollo_bin = non_empty_env(ENV_APOLLO_BIN).map(PathBuf::from);
        }
        if self.data_dir.is_none() {
            self.data_dir = non_empty_env(ENV_DATA_DIR).map(PathBuf::from);
        }
        Ok(())
    }
}

pub fn cli_usage_text() -> String {
    format!(
        "\
LinkPulse Windows Host Daemon (linkpulse-host v{version})
管理本机 Apollo (Sunshine + SudoVDA) 并与 LinkPulse Control Server 保持在线与零 PIN 静默配对。

用法:
  linkpulse-host [选项]

常用选项:
  --server <url>              Control Server 地址 (环境变量 {ENV_SERVER_URL}, 默认 http://127.0.0.1:8787)
  --account <account>         LinkPulse 账号 (首次登录/注册后自动持久化 JWT)
  --password <password>       LinkPulse 密码
  --register                  首次运行时自动注册新账号
  --name <device_name>        设备显示名称，例如 \"主力工作站\"
  --apollo-user <user>        Apollo Web UI 管理员用户名 (环境变量 {ENV_APOLLO_USER}, 自动持久化)
  --apollo-pass <pass>        Apollo Web UI 管理员密码 (环境变量 {ENV_APOLLO_PASS}, 自动持久化)
  --apollo-web-port <port>    Apollo Web UI HTTPS 端口 (默认 {DEFAULT_APOLLO_WEB_PORT})
  --apollo-http-port <port>   Apollo GameStream HTTP 端口 (默认 {DEFAULT_APOLLO_HTTP_PORT})
  --apollo-https-port <port>  Apollo GameStream HTTPS 端口 (默认 {DEFAULT_APOLLO_HTTPS_PORT})
  --apollo-config-dir <dir>   Apollo 配置目录 (环境变量 {ENV_APOLLO_CONFIG_DIR})
  --apollo-bin <path>         Apollo 可执行文件路径 (环境变量 {ENV_APOLLO_BIN})
  --manage-apollo             当 Apollo 未监听 {DEFAULT_APOLLO_HTTP_PORT} 端口时自动拉起并监控进程
  --data-dir <dir>            本地凭据与配置持久化目录 (环境变量 {ENV_DATA_DIR})
  --no-mdns                   禁用局域网 mDNS 广播
  --doctor                    执行本机环境、Apollo 端口、SudoVDA 与控制面连通性自检
  -h, --help                  显示帮助信息
  -V, --version               显示版本号

首次配置示例:
  linkpulse-host --server http://192.168.1.10:8787 \\
    --account you@example.com --password yourpass \\
    --name \"主力工作站\" --apollo-user admin --apollo-pass apollopass

后续运行 (零参数，直接复用持久化配置与 JWT):
  linkpulse-host
",
        version = env!("CARGO_PKG_VERSION")
    )
}

pub(crate) fn non_empty_env(name: &str) -> Option<String> {
    env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_port(flag_name: &str, raw: &str) -> Result<u16, WinHostError> {
    let port: u16 = raw
        .trim()
        .parse()
        .map_err(|_| WinHostError::Config(format!("无效端口号 {flag_name}={raw}")))?;
    if port == 0 {
        return Err(WinHostError::Config(format!(
            "端口号 {flag_name} 不能为 0"
        )));
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parser_handles_all_flags_and_equals_syntax() {
        let args: Vec<String> = vec![
            "--server",
            "http://192.168.1.10:8787",
            "--account=alice@linkpulse.dev",
            "--password",
            "secret123",
            "--register",
            "--name",
            "主力工作站",
            "--apollo-user",
            "admin",
            "--apollo-pass=apollopw",
            "--apollo-web-port",
            "47991",
            "--apollo-config-dir",
            "/tmp/apollo/config",
            "--apollo-bin=/opt/apollo/apollo",
            "--manage-apollo",
            "--doctor",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let parsed = CliOptions::parse_args(&args).expect("parse args");
        assert_eq!(parsed.server_url.as_deref(), Some("http://192.168.1.10:8787"));
        assert_eq!(parsed.account.as_deref(), Some("alice@linkpulse.dev"));
        assert_eq!(parsed.password.as_deref(), Some("secret123"));
        assert!(parsed.register);
        assert_eq!(parsed.device_name.as_deref(), Some("主力工作站"));
        assert_eq!(parsed.apollo_user.as_deref(), Some("admin"));
        assert_eq!(parsed.apollo_pass.as_deref(), Some("apollopw"));
        assert_eq!(parsed.apollo_web_port, Some(47991));
        assert_eq!(
            parsed.apollo_config_dir.as_deref(),
            Some(Path::new("/tmp/apollo/config"))
        );
        assert_eq!(
            parsed.apollo_bin.as_deref(),
            Some(Path::new("/opt/apollo/apollo"))
        );
        assert!(parsed.manage_apollo);
        assert!(parsed.doctor);
    }

    #[test]
    fn cli_parser_rejects_unknown_flag_and_invalid_port() {
        let unknown = vec!["--not-a-flag".to_string()];
        assert!(CliOptions::parse_args(&unknown).is_err());

        let bad_port = vec!["--apollo-web-port".to_string(), "0".to_string()];
        assert!(CliOptions::parse_args(&bad_port).is_err());

        let missing_val = vec!["--server".to_string()];
        assert!(CliOptions::parse_args(&missing_val).is_err());
    }

    #[test]
    fn host_config_store_persists_and_reloads_atomically() {
        let dir = env::temp_dir().join(format!("lp-host-cfg-{}", Uuid::new_v4()));
        let store = HostConfigStore::new(&dir);

        assert_eq!(store.load().unwrap(), HostPersistedConfig::default());

        let cfg = HostPersistedConfig {
            server_url: Some("http://192.168.1.5:8787".to_string()),
            device_name: Some("主力工作站".to_string()),
            apollo_username: Some("admin".to_string()),
            apollo_password: Some("s3cr3t".to_string()),
            apollo_http_port: Some(47989),
            apollo_https_port: Some(47984),
            apollo_web_port: Some(47990),
            apollo_config_dir: Some(PathBuf::from("/tmp/apollo/config")),
            apollo_bin: Some(PathBuf::from("/tmp/apollo/apollo.exe")),
            manage_apollo: Some(true),
        };
        store.save(&cfg).expect("save host config");

        let loaded = store.load().expect("reload host config");
        assert_eq!(loaded, cfg);

        let _ = fs::remove_dir_all(&dir);
    }
}
