mod host_bridge;
#[cfg(target_os = "macos")]
mod mac_host;
mod streaming;
mod tray_lifecycle;
#[cfg(target_os = "windows")]
mod win_host;

use std::{
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use chrono::Utc;
use linkpulse_core::{
    fetch_lan_host_banner, redeem_envelope_context, redeem_lan_trust_code, AuthSessionState,
    EngineConfig, EngineEvent, HostControlContract, HostControlError, LanPairIncomingEvent,
    LinkPulseEngine, OtpEnvelopeCipher, Sha256StreamOtpCipher, TrustOrigin, TrustStore,
    TrustedHostRecord,
};
use linkpulse_player_native::NativeSessionDescriptor;
use linkpulse_proto::{
    AuthResponse, DeviceInfo, DeviceOs, HostRuntimeStatus, LanPairDecision, LanRedeemRequest,
    LanTrustCodeTicket, LinkPulsePermission, LocalHostState, PairedEngineClient, PermissionKind,
    PermissionPreset, QrSessionConfirmResponse, QrSessionCreateResponse, QrSessionStatusResponse,
    QualityPreset, RemoteAuthPolicy, SessionRequest, SignalingMessage, WakeDeviceResponse,
    DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use linkpulse_stream::ApolloClient;
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use crate::streaming::LiveStreamingController;

pub(crate) struct DesktopState {
    pub(crate) engine: Arc<LinkPulseEngine>,
    pub(crate) streaming: Arc<LiveStreamingController>,
    pub(crate) host_control: Arc<dyn HostControlContract>,
    pub(crate) trust_store: Arc<TrustStore>,
}

#[derive(Clone, Serialize)]
struct WolEventPayload {
    target_device_id: String,
    mac_address: String,
}

#[tauri::command]
fn get_auth_state(state: State<'_, DesktopState>) -> AuthSessionState {
    state.engine.auth_state()
}

#[tauri::command]
async fn set_server_url(
    server_url: String,
    state: State<'_, DesktopState>,
) -> Result<AuthSessionState, String> {
    state
        .engine
        .set_server_url(server_url)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn register_account(
    account: String,
    password: String,
    display_name: Option<String>,
    state: State<'_, DesktopState>,
) -> Result<AuthResponse, String> {
    state
        .engine
        .register(account, password, display_name)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn login_account(
    account: String,
    password: String,
    state: State<'_, DesktopState>,
) -> Result<AuthResponse, String> {
    state
        .engine
        .login(account, password)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn logout_account(state: State<'_, DesktopState>) -> Result<(), String> {
    state.streaming.stop_session().await;
    state.engine.logout().await.map_err(|err| err.to_string())
}

#[tauri::command]
async fn create_qr_login(
    state: State<'_, DesktopState>,
) -> Result<QrSessionCreateResponse, String> {
    state
        .engine
        .create_qr_login()
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn poll_qr_login(
    qr_id: String,
    state: State<'_, DesktopState>,
) -> Result<QrSessionStatusResponse, String> {
    state
        .engine
        .poll_qr_login(&qr_id)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn confirm_qr_login(
    qr_id: String,
    state: State<'_, DesktopState>,
) -> Result<QrSessionConfirmResponse, String> {
    state
        .engine
        .confirm_qr_login(&qr_id)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
fn get_devices(state: State<'_, DesktopState>) -> Vec<DeviceInfo> {
    state.engine.devices()
}

#[tauri::command]
async fn refresh_devices(state: State<'_, DesktopState>) -> Result<Vec<DeviceInfo>, String> {
    state
        .engine
        .refresh_devices()
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
fn get_local_host_state(state: State<'_, DesktopState>) -> LocalHostState {
    state.engine.local_host_state()
}

#[tauri::command]
async fn set_allow_remote(
    allow: bool,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<LocalHostState, String> {
    let updated = state
        .engine
        .set_allow_remote(allow)
        .await
        .map_err(|err| err.to_string())?;

    // Propagate immediately to the unified HostControlContract so turning off
    // `allow_remote` genuinely disconnects active sessions and stops the host engine.
    match state.host_control.set_allow_remote(allow).await {
        Ok(status) => {
            let _ = app_handle.emit("linkpulse://host-runtime-status", &status);
            let _ = state.engine.refresh_host_status().await;
        }
        Err(HostControlError::Unsupported) => {
            if let Ok(status) = state.host_control.status().await {
                let _ = app_handle.emit("linkpulse://host-runtime-status", &status);
            }
        }
        Err(err) => {
            tracing::warn!(allow, error = %err, "host_control.set_allow_remote returned error");
            if let Ok(status) = state.host_control.status().await {
                let _ = app_handle.emit("linkpulse://host-runtime-status", &status);
            }
            if !allow {
                // Ensure engine state still reflects disabled hosting even if IPC was unreachable.
                return Ok(updated);
            }
            return Err(err.to_string());
        }
    }

    Ok(updated)
}

#[tauri::command]
async fn get_host_status(state: State<'_, DesktopState>) -> Result<HostRuntimeStatus, String> {
    state
        .host_control
        .status()
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn recheck_host(
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<HostRuntimeStatus, String> {
    let allow = state.engine.local_host_state().allow_remote;
    let status = state
        .host_control
        .probe(allow)
        .await
        .map_err(|err| err.to_string())?;
    let _ = app_handle.emit("linkpulse://host-runtime-status", &status);
    let _ = state.engine.refresh_host_status().await;
    Ok(status)
}

#[tauri::command]
async fn list_trusted_clients(
    state: State<'_, DesktopState>,
) -> Result<Vec<PairedEngineClient>, String> {
    match state.host_control.list_clients().await {
        Ok(clients) => Ok(clients),
        Err(HostControlError::Unsupported) => Ok(Vec::new()),
        Err(err) => Err(err.to_string()),
    }
}

#[tauri::command]
async fn update_client_permission(
    uuid: String,
    permission: LinkPulsePermission,
    always_use_virtual_display: bool,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state
        .host_control
        .update_client_permission(&uuid, permission, always_use_virtual_display)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn revoke_client(uuid: String, state: State<'_, DesktopState>) -> Result<(), String> {
    state
        .host_control
        .revoke_client(&uuid)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn disconnect_host_session(
    uuid: Option<String>,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state
        .host_control
        .disconnect_session(uuid.as_deref())
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn send_host_sas(state: State<'_, DesktopState>) -> Result<(), String> {
    state
        .host_control
        .send_sas()
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn open_permission_settings(
    kind: PermissionKind,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state
        .host_control
        .open_permission_settings(kind)
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
fn get_auth_policy(state: State<'_, DesktopState>) -> RemoteAuthPolicy {
    state.engine.auth_policy()
}

#[tauri::command]
fn set_auth_policy(
    policy: RemoteAuthPolicy,
    state: State<'_, DesktopState>,
) -> Result<RemoteAuthPolicy, String> {
    state
        .engine
        .set_auth_policy(policy)
        .map_err(|err| err.to_string())
}

#[tauri::command]
fn list_trusted_hosts(state: State<'_, DesktopState>) -> Vec<TrustedHostRecord> {
    state.trust_store.list_hosts()
}

#[tauri::command]
fn remove_trusted_host(
    device_id: String,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state
        .trust_store
        .remove_host(&device_id)
        .map_err(|err| err.to_string())?;
    let devices = state.engine.devices();
    let _ = app_handle.emit("linkpulse://devices-updated", &devices);
    Ok(())
}

#[tauri::command]
async fn create_lan_pair_code(
    preset: Option<PermissionPreset>,
    state: State<'_, DesktopState>,
) -> Result<LanTrustCodeTicket, String> {
    let local = state.engine.local_host_state();
    if !local.allow_remote {
        return Err("请先开启「允许本机被远程」后再生成局域网信任配对码".to_string());
    }

    // Refresh host runtime status first so the QR URI carries the live engine SPKI fingerprint.
    let _ = state.engine.refresh_host_status().await;

    let permission =
        LinkPulsePermission::from_preset(preset.unwrap_or(PermissionPreset::FullControl));
    state
        .engine
        .create_lan_trust_code_with_permission(permission)
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn redeem_lan_pair_code(
    target_addr: Option<String>,
    code: String,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<TrustedHostRecord, String> {
    let parsed = parse_pair_input(target_addr.as_deref(), &code)?;
    let local = state.engine.local_host_state();
    let identity = state.streaming.client_identity().clone();
    let cert_pem = identity.cert_pem().to_string();
    let client_spki = identity
        .spki_sha256()
        .map_err(|err| format!("计算本机证书指纹失败: {err}"))?;

    let banner = fetch_lan_host_banner(&parsed.host, parsed.lan_ctrl_port)
        .await
        .ok();

    let req_body = LanRedeemRequest {
        code: parsed.code.clone(),
        client_device_id: local.device_id,
        client_name: local.device_name.clone(),
        client_os: current_device_os(),
        client_spki_sha256: client_spki.clone(),
        client_cert_pem: cert_pem,
        account_assertion: None,
    };

    let redeemed = redeem_lan_trust_code(&parsed.host, parsed.lan_ctrl_port, &req_body)
        .await
        .map_err(|err| err.to_string())?;

    if let Some(expected_fp) = parsed.expected_spki.as_deref() {
        let actual_norm = redeemed.host_spki_sha256.trim().to_ascii_lowercase();
        let expected_norm = expected_fp.trim().to_ascii_lowercase();
        if !actual_norm.starts_with(&expected_norm) {
            return Err("目标主机证书指纹与二维码不匹配，已中止配对以防中间人攻击".to_string());
        }
    }

    // Unseal the one-time OTP envelope and execute real mTLS pairing against the host engine.
    let otp_context = redeem_envelope_context(&parsed.code, &redeemed.host_spki_sha256);
    let otp_payload = Sha256StreamOtpCipher::new()
        .open(&redeemed.otp_envelope, &client_spki, &otp_context)
        .map_err(|err| format!("解密局域网配对凭据失败: {err}"))?;

    let mut verified_spki = redeemed.host_spki_sha256.clone();
    if !otp_payload.fallback_pin_only && !otp_payload.passphrase.is_empty() {
        let apollo = ApolloClient::new(
            &parsed.host,
            redeemed.stream_http_port,
            redeemed.stream_https_port,
            identity,
        )
        .map_err(|err| format!("初始化远程配对客户端失败: {err}"))?
        .with_device_name(&local.device_name);

        let expected_prefix = parsed
            .expected_spki
            .as_deref()
            .or_else(|| {
                redeemed
                    .host_spki_sha256
                    .starts_with("spki-")
                    .then_some(redeemed.host_spki_sha256.as_str())
            });

        let paired = apollo
            .pair_with_otp(&otp_payload.pin, &otp_payload.passphrase, expected_prefix)
            .await
            .map_err(|err| format!("与目标主机完成 mTLS 证书配对失败: {err}"))?;
        verified_spki = paired.server_spki_sha256;
    }

    let host_os = banner.map(|b| b.os).unwrap_or(DeviceOs::Windows);
    let existing_mac = state
        .engine
        .devices()
        .into_iter()
        .find(|d| d.device_id == redeemed.host_device_id)
        .and_then(|d| d.mac_address);

    let record = TrustedHostRecord {
        device_id: redeemed.host_device_id,
        name: redeemed.host_device_name,
        os: host_os,
        spki_sha256: verified_spki,
        origin: TrustOrigin::LanOtpQr,
        last_known_addr: Some(parsed.host),
        stream_http_port: Some(redeemed.stream_http_port),
        stream_https_port: Some(redeemed.stream_https_port),
        lan_ctrl_port: Some(parsed.lan_ctrl_port),
        mac_address: existing_mac,
        account_id: None,
        trusted_at: Utc::now(),
        last_connected_at: None,
    };

    state
        .trust_store
        .upsert_host(record.clone())
        .map_err(|err| format!("保存局域网信任设备失败: {err}"))?;

    let devices = state.engine.devices();
    let _ = app_handle.emit("linkpulse://devices-updated", &devices);
    let _ = app_handle.emit(
        "linkpulse://host-notice",
        format!("已成功配对并信任设备：{}", record.name),
    );

    Ok(record)
}

#[tauri::command]
async fn respond_lan_pair(
    request_id: String,
    decision: LanPairDecision,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    let parsed_id = Uuid::parse_str(request_id.trim())
        .map_err(|_| "无效的局域网配对请求标识".to_string())?;
    let pending_spki = state
        .engine
        .list_pending_lan_pair_requests()
        .into_iter()
        .find(|req| req.request_id == parsed_id)
        .map(|req| req.client_spki_sha256);

    let granted = decision.resolved_permission();
    state
        .engine
        .respond_lan_pair(parsed_id, decision)
        .await
        .map_err(|err| err.to_string())?;

    // Schedule post-pair permission promotion on the local engine so 2nd+ clients are
    // elevated from Apollo's default `view | list` permission to the approved permission.
    if granted.is_some() {
        if let Some(client_spki) = pending_spki {
            let engine_for_promo = Arc::clone(&state.engine);
            tauri::async_runtime::spawn(async move {
                for delay_ms in [1000u64, 2000, 3500, 5000] {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    match engine_for_promo
                        .promote_paired_client_permission(&client_spki, None)
                        .await
                    {
                        Ok(Some(_)) => {
                            tracing::info!(
                                %client_spki,
                                "Promoted newly paired LAN client permission on host engine"
                            );
                            break;
                        }
                        Ok(None) => break,
                        Err(_) => continue,
                    }
                }
            });
        }
    }

    let msg = match granted {
        Some(perm) if perm.is_view_only() => "已批准对方以「仅观看」模式连接本机",
        Some(_) => "已批准对方「完整控制」本机",
        None => "已拒绝该设备的局域网配对请求",
    };
    let _ = app_handle.emit("linkpulse://host-notice", msg);
    Ok(())
}

#[tauri::command]
fn get_quality_preset(state: State<'_, DesktopState>) -> QualityPreset {
    state.engine.quality_preset()
}

#[tauri::command]
fn set_quality_preset(
    quality: QualityPreset,
    state: State<'_, DesktopState>,
) -> Result<QualityPreset, String> {
    state
        .engine
        .set_quality_preset(quality)
        .map_err(|err| err.to_string())
}

#[tauri::command]
fn get_active_session(state: State<'_, DesktopState>) -> Option<NativeSessionDescriptor> {
    state.streaming.active_descriptor()
}

/// Launches a remote desktop session in a dedicated pure-native GPU window (Metal / D3D11),
/// never rendering video in WebView. Works both in zero-account LAN mode and with account sync.
#[tauri::command]
async fn start_remote_session(
    request: SessionRequest,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<NativeSessionDescriptor, String> {
    let result = state
        .streaming
        .start_session(request, &state.engine, &state.trust_store, app_handle)
        .await;
    if let Err(ref err) = result {
        tracing::error!(error = %err, "start_remote_session failed");
    }
    result
}

#[tauri::command]
async fn stop_remote_session(state: State<'_, DesktopState>) -> Result<(), String> {
    state.streaming.stop_session().await;
    Ok(())
}

#[tauri::command]
async fn wake_device(
    device_id: String,
    state: State<'_, DesktopState>,
) -> Result<WakeDeviceResponse, String> {
    state
        .engine
        .wake_device(&device_id)
        .await
        .map_err(|err| err.to_string())
}

fn resolve_engine_config(app: &tauri::App) -> EngineConfig {
    let data_dir = std::env::var("LINKPULSE_DATA_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| app.path().app_data_dir().ok())
        .unwrap_or_else(|| std::env::temp_dir().join("linkpulse-desktop"));

    let mut config = EngineConfig::new(data_dir);
    config.server_url_override = std::env::var("LINKPULSE_SERVER_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());
    config.device_name_override = std::env::var("LINKPULSE_DEVICE_NAME")
        .ok()
        .filter(|s| !s.trim().is_empty());
    config.auto_approve_lan_pair = match std::env::var("LINKPULSE_DEV_AUTO_PAIR") {
        Ok(raw) => {
            let trimmed = raw.trim().to_ascii_lowercase();
            !matches!(trimmed.as_str(), "0" | "false" | "no" | "off")
        }
        Err(_) => true,
    };
    config
}

fn current_device_os() -> DeviceOs {
    #[cfg(target_os = "windows")]
    {
        DeviceOs::Windows
    }
    #[cfg(target_os = "macos")]
    {
        DeviceOs::Macos
    }
    #[cfg(target_os = "ios")]
    {
        DeviceOs::Ios
    }
    #[cfg(target_os = "android")]
    {
        DeviceOs::Android
    }
    #[cfg(not(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "ios",
        target_os = "android"
    )))]
    {
        DeviceOs::Windows
    }
}

struct ParsedPairInput {
    host: String,
    lan_ctrl_port: u16,
    code: String,
    expected_spki: Option<String>,
}

fn parse_pair_input(target_addr: Option<&str>, raw_code: &str) -> Result<ParsedPairInput, String> {
    let trimmed_code = raw_code.trim();
    if let Some(query) = trimmed_code.strip_prefix("linkpulse://pair?") {
        let mut ip = None;
        let mut cp = DEFAULT_LINKPULSE_LAN_CTRL_PORT;
        let mut code = None;
        let mut fp = None;

        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "host" | "ip" if !v.trim().is_empty() => ip = Some(v.trim().to_string()),
                    "port" | "cp" => {
                        if let Ok(port) = v.trim().parse::<u16>() {
                            cp = port;
                        }
                    }
                    "code" if !v.trim().is_empty() => {
                        code = Some(v.trim().replace('-', ""));
                    }
                    "fp" if !v.trim().is_empty() => fp = Some(v.trim().to_string()),
                    _ => {}
                }
            }
        }

        let host = ip
            .or_else(|| target_addr.map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned))
            .ok_or_else(|| "配对二维码中缺少目标主机局域网地址".to_string())?;
        let final_code =
            code.ok_or_else(|| "配对二维码中缺少 6 位信任码".to_string())?;

        return Ok(ParsedPairInput {
            host,
            lan_ctrl_port: cp,
            code: final_code,
            expected_spki: fp,
        });
    }

    let digits: String = trimmed_code.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 6 {
        return Err("请输入 6 位数字信任码，或粘贴完整的 linkpulse://pair 二维码内容".to_string());
    }

    let raw_target = target_addr
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "请输入目标主机的局域网 IP 地址（例如 192.168.1.88）".to_string())?;

    let (host, port) = split_host_and_port(raw_target, DEFAULT_LINKPULSE_LAN_CTRL_PORT);
    Ok(ParsedPairInput {
        host,
        lan_ctrl_port: port,
        code: digits,
        expected_spki: None,
    })
}

fn split_host_and_port(raw: &str, default_port: u16) -> (String, u16) {
    let trimmed = raw
        .trim()
        .strip_prefix("http://")
        .or_else(|| raw.trim().strip_prefix("https://"))
        .unwrap_or_else(|| raw.trim())
        .trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip, after)) = rest.split_once(']') {
            if let Some(port_str) = after.strip_prefix(':') {
                if let Ok(port) = port_str.parse::<u16>() {
                    return (ip.to_string(), port);
                }
            }
            return (ip.to_string(), default_port);
        }
    }
    if trimmed.matches(':').count() == 1 {
        if let Some((host, port_str)) = trimmed.rsplit_once(':') {
            if let Ok(port) = port_str.parse::<u16>() {
                return (host.to_string(), port);
            }
        }
    }
    (trimmed.to_string(), default_port)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| {
            "linkpulse_core=info,linkpulse_stream=info,linkpulse_player_native=info,linkpulse_host_win=info,linkpulse_host_mac=info,linkpulse_desktop=info".into()
        }))
        .try_init();

    let start_minimized = std::env::args().any(|arg| arg == "--minimized");

    let builder = tauri::Builder::default();

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
        tray_lifecycle::ensure_main_window(app);
    }));

    let app = builder
        .setup(move |app| {
            let mut config = resolve_engine_config(app);
            let data_dir = config.data_dir.clone();
            let host_control =
                crate::host_bridge::create_host_controller(&data_dir, app.handle().clone());
            config.host_control = Arc::clone(&host_control);

            let engine = tauri::async_runtime::block_on(LinkPulseEngine::start(config))
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error>)?;
            let streaming = Arc::new(
                LiveStreamingController::init(&data_dir).map_err(std::io::Error::other)?,
            );
            let trust_store = engine.trust_store();

            // Probe unified HostControlContract in background so the UI opens instantaneously,
            // then sync live host SPKI + capabilities into mDNS & LAN pairing server.
            {
                let hc_boot = Arc::clone(&host_control);
                let engine_boot = Arc::clone(&engine);
                let allow_remote = engine.local_host_state().allow_remote;
                let handle_boot = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    match hc_boot.probe(allow_remote).await {
                        Ok(status) => {
                            let _ = handle_boot.emit("linkpulse://host-runtime-status", &status);
                            let _ = engine_boot.refresh_host_status().await;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "Initial host_control.probe failed");
                            if let Ok(fallback) = hc_boot.status().await {
                                let _ = handle_boot
                                    .emit("linkpulse://host-runtime-status", &fallback);
                            }
                        }
                    }
                });
            }

            let mut events = engine.subscribe();
            let handle = app.handle().clone();
            let engine_for_events = Arc::clone(&engine);
            let host_control_for_events = Arc::clone(&host_control);
            tauri::async_runtime::spawn(async move {
                loop {
                    match events.recv().await {
                        Ok(EngineEvent::DevicesUpdated(devices)) => {
                            let _ = handle.emit("linkpulse://devices-updated", &devices);
                        }
                        Ok(EngineEvent::HostStateUpdated(host)) => {
                            let _ = handle.emit("linkpulse://host-state-updated", &host);
                        }
                        Ok(EngineEvent::ConnectionStateChanged(conn)) => {
                            let _ = handle.emit("linkpulse://connection-state", &conn);
                        }
                        Ok(EngineEvent::WolExecuted {
                            target_device_id,
                            mac_address,
                        }) => {
                            let _ = handle.emit(
                                "linkpulse://wol-executed",
                                WolEventPayload {
                                    target_device_id,
                                    mac_address,
                                },
                            );
                        }
                        Ok(EngineEvent::SilentPairReceived { session_id, .. }) => {
                            let _ = handle.emit("linkpulse://silent-pair", session_id.to_string());
                        }
                        Ok(EngineEvent::SilentPairPinRequested {
                            session_id,
                            target_device_id,
                            pin,
                            client_name,
                            ..
                        }) => {
                            let hc = Arc::clone(&host_control_for_events);
                            let eng = Arc::clone(&engine_for_events);
                            let h = handle.clone();
                            tauri::async_runtime::spawn(async move {
                                let (success, error) = if !eng.local_host_state().allow_remote {
                                    (false, Some("目标设备已关闭「允许本机被远程」".to_string()))
                                } else {
                                    match hc.submit_engine_pin(&pin, &client_name).await {
                                        Ok(()) => {
                                            // Promote the newly paired same-account client to full control
                                            // so Apollo's 2nd-device default `view | list` trap never blocks input.
                                            let hc_promo = Arc::clone(&hc);
                                            let promo_name = client_name.clone();
                                            tauri::async_runtime::spawn(async move {
                                                for delay_ms in [1000u64, 2000, 3500, 5000] {
                                                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                                    if let Ok(clients) = hc_promo.list_clients().await {
                                                        if let Some(matched) = clients
                                                            .iter()
                                                            .rev()
                                                            .find(|c| c.name == promo_name)
                                                        {
                                                            if hc_promo
                                                                .update_client_permission(
                                                                    &matched.uuid,
                                                                    LinkPulsePermission::full_control(),
                                                                    false,
                                                                )
                                                                .await
                                                                .is_ok()
                                                            {
                                                                tracing::info!(
                                                                    client_name = %promo_name,
                                                                    uuid = %matched.uuid,
                                                                    "Promoted same-account paired client to full control"
                                                                );
                                                                break;
                                                            }
                                                        }
                                                    }
                                                }
                                            });
                                            let _ = h.emit(
                                                "linkpulse://host-notice",
                                                format!("已完成与 {client_name} 的自动配对"),
                                            );
                                            (true, None)
                                        }
                                        Err(err) => (false, Some(err.to_string())),
                                    }
                                };
                                let _ = eng
                                    .send_signaling(SignalingMessage::SilentPairResult {
                                        session_id,
                                        target_device_id,
                                        success,
                                        method: "host_control_pin".to_string(),
                                        error,
                                    })
                                    .await;
                            });
                        }
                        Ok(EngineEvent::SilentPairResult { .. }) => {}
                        Ok(EngineEvent::LanPairIncoming {
                            request_id,
                            client_device_id,
                            client_name,
                            client_os,
                            client_spki_sha256,
                            sas_code,
                            requested_permission,
                            expires_at,
                        }) => {
                            let _ = handle.emit(
                                "linkpulse://lan-pair-incoming",
                                LanPairIncomingEvent {
                                    request_id,
                                    client_device_id,
                                    client_name,
                                    client_os,
                                    client_spki_sha256,
                                    sas_code,
                                    requested_permission,
                                    expires_at,
                                },
                            );
                        }
                        Ok(EngineEvent::HostStatusUpdated(status)) => {
                            let _ = handle.emit("linkpulse://host-runtime-status", &status);
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
            });

            app.manage(DesktopState {
                engine,
                streaming,
                host_control,
                trust_store,
            });

            tray_lifecycle::setup_tray(app)?;
            tray_lifecycle::configure_initial_window(app, start_minimized);
            Ok(())
        })
        .on_window_event(tray_lifecycle::handle_window_event)
        .invoke_handler(tauri::generate_handler![
            get_auth_state,
            set_server_url,
            register_account,
            login_account,
            logout_account,
            create_qr_login,
            poll_qr_login,
            confirm_qr_login,
            get_devices,
            refresh_devices,
            get_local_host_state,
            set_allow_remote,
            get_host_status,
            recheck_host,
            list_trusted_clients,
            update_client_permission,
            revoke_client,
            disconnect_host_session,
            send_host_sas,
            open_permission_settings,
            get_auth_policy,
            set_auth_policy,
            list_trusted_hosts,
            remove_trusted_host,
            create_lan_pair_code,
            redeem_lan_pair_code,
            respond_lan_pair,
            get_quality_preset,
            set_quality_preset,
            get_active_session,
            start_remote_session,
            stop_remote_session,
            wake_device,
        ])
        .build(tauri::generate_context!())
        .expect("error while building LinkPulse desktop application");

    app.run(tray_lifecycle::handle_run_event);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pair_input_supports_qr_uri_and_manual_code() {
        let from_qr = parse_pair_input(
            None,
            "linkpulse://pair?v=1&id=win-1&ip=192.168.1.88&cp=48191&code=482-910&fp=spki-abcd",
        )
        .expect("qr uri should parse");
        assert_eq!(from_qr.host, "192.168.1.88");
        assert_eq!(from_qr.lan_ctrl_port, 48191);
        assert_eq!(from_qr.code, "482910");
        assert_eq!(from_qr.expected_spki.as_deref(), Some("spki-abcd"));

        let from_qr_host = parse_pair_input(
            None,
            "linkpulse://pair?v=1&id=win-2&host=192.168.1.90&port=48191&code=112233&fp=spki-1234",
        )
        .expect("qr uri with host/port should parse");
        assert_eq!(from_qr_host.host, "192.168.1.90");
        assert_eq!(from_qr_host.lan_ctrl_port, 48191);
        assert_eq!(from_qr_host.code, "112233");
        assert_eq!(from_qr_host.expected_spki.as_deref(), Some("spki-1234"));

        let manual = parse_pair_input(Some("http://192.168.1.99:48195/"), "123-456")
            .expect("manual input should parse");
        assert_eq!(manual.host, "192.168.1.99");
        assert_eq!(manual.lan_ctrl_port, 48195);
        assert_eq!(manual.code, "123456");
        assert!(manual.expected_spki.is_none());

        assert!(parse_pair_input(Some("192.168.1.88"), "1234").is_err());
        assert!(parse_pair_input(None, "123456").is_err());
    }
}
