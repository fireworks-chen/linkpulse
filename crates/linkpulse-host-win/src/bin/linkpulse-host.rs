use std::{env, process::ExitCode};

use linkpulse_host_win::{
    cli_usage_text, run_doctor, CliOptions, HostRuntime, HostRuntimeConfig,
};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    init_tracing();

    let raw_args: Vec<String> = env::args().skip(1).collect();
    let cli = match CliOptions::parse_from_args_and_env(&raw_args) {
        Ok(opts) => opts,
        Err(err) => {
            eprintln!("错误: {err}\n");
            eprintln!("{}", cli_usage_text());
            return ExitCode::from(2);
        }
    };

    if cli.show_help {
        println!("{}", cli_usage_text());
        return ExitCode::SUCCESS;
    }

    if cli.show_version {
        println!("linkpulse-host {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    let runtime_cfg = HostRuntimeConfig::from(&cli);

    if cli.doctor {
        let report = run_doctor(&runtime_cfg).await;
        println!("{}", report.format_human_readable());
        if report.apollo.ready && report.control_server.reachable {
            return ExitCode::SUCCESS;
        }
        return ExitCode::from(1);
    }

    match HostRuntime::start(runtime_cfg).await {
        Ok(runtime) => {
            let host_state = runtime.local_host_state();
            let auth_state = runtime.auth_state();
            let resolved = runtime.resolved_config().clone();
            let apollo_health = runtime.probe_apollo_health().await;

            println!("============================================================");
            println!(" LinkPulse Windows Host Daemon 已启动 (v{})", env!("CARGO_PKG_VERSION"));
            println!("============================================================");
            println!("  设备名称   : {}", host_state.device_name);
            println!("  设备 ID    : {}", host_state.device_id);
            println!(
                "  登录账号   : {}",
                auth_state
                    .user
                    .as_ref()
                    .map(|u| format!("{} ({})", u.display_name, u.account))
                    .unwrap_or_else(|| "-".to_string())
            );
            println!("  控制服务器 : {}", auth_state.server_url);
            println!(
                "  局域网地址 : {}:{} (MAC: {})",
                host_state.local_ip,
                host_state.host_port,
                host_state.mac_address.as_deref().unwrap_or("-")
            );
            println!("  数据目录   : {}", resolved.data_dir.display());
            println!("  Apollo 状态: {}", apollo_health.summary);
            println!(
                "  零 PIN 配对: {}",
                if resolved.apollo_credentials_configured {
                    format!(
                        "已就绪 (https://127.0.0.1:{}/api/pin)",
                        resolved.apollo_web_port
                    )
                } else {
                    "未配置 Apollo 凭据 (请通过 --apollo-user / --apollo-pass 启用零 PIN 配对)"
                        .to_string()
                }
            );
            if let Some(ref cfg_dir) = resolved.apollo_config_dir {
                println!("  配置目录   : {}", cfg_dir.display());
            }
            println!("------------------------------------------------------------");
            println!("按 Ctrl+C 优雅停止服务。");

            if let Err(err) = runtime.run_until_ctrl_c().await {
                tracing::error!(error = %err, "Host daemon exited with error");
                eprintln!("错误: {err}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("启动失败: {err}");
            ExitCode::from(1)
        }
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("linkpulse_host_win=info,linkpulse_core=info,warn"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .try_init();
}
