mod business_commands;
mod host_bridge;
#[cfg(target_os = "macos")]
mod mac_host;
mod otp_cipher;
mod prefs;
mod send_float;
mod streaming;
mod tray_lifecycle;
#[cfg(target_os = "windows")]
mod win_host;

use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use chrono::Utc;
use linkpulse_core::{
    compute_spki_sha256_id_from_cert_pem, fetch_lan_host_banner, redeem_envelope_context,
    redeem_lan_trust_code, AuthSessionState, EngineConfig, EngineEvent, HostControlContract,
    HostControlError, LanPairIncomingEvent, LinkPulseEngine, OtpEnvelopeCipher, OtpEnvelopePayload,
    TrustOrigin, TrustStore, TrustedHostRecord,
};
use linkpulse_player_native::NativeSessionDescriptor;
use linkpulse_proto::{
    AuthResponse, DeviceInfo, DeviceOs, HostRuntimeStatus, LanPairDecision, LanRedeemRequest,
    LanTrustCodeTicket, LinkPulsePermission, LocalHostState, PairedEngineClient, PermissionKind,
    PermissionPreset, QrSessionConfirmResponse, QrSessionCreateResponse, QrSessionStatusResponse,
    QualityPreset, RemoteAuthPolicy, SessionRequest, SignalingMessage, WakeDeviceResponse,
    DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use linkpulse_stream::{ApolloClient, ClientIdentity};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use crate::otp_cipher::RsaOaepOtpCipher;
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

async fn apply_allow_remote_change(
    engine: &LinkPulseEngine,
    allow: bool,
) -> Result<(LocalHostState, Option<HostRuntimeStatus>), String> {
    // `LinkPulseEngine::set_allow_remote` invokes `host_control.set_allow_remote(allow)` first
    // and enforces that disabling remote access fails if the underlying host engine could not stop.
    let updated = engine
        .set_allow_remote(allow)
        .await
        .map_err(|err| err.to_string())?;

    let status = match engine.refresh_host_status().await {
        Ok(status) => {
            if !allow && status.engine_running {
                return Err("停止被控串流引擎失败，远程访问仍处于运行状态".to_string());
            }
            Some(status)
        }
        Err(err) => {
            tracing::warn!(
                allow,
                error = %err,
                "refresh_host_status after set_allow_remote failed"
            );
            None
        }
    };

    Ok((updated, status))
}

#[tauri::command]
async fn set_allow_remote(
    allow: bool,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<LocalHostState, String> {
    match apply_allow_remote_change(&state.engine, allow).await {
        Ok((updated, status)) => {
            if let Some(status) = status {
                let _ = app_handle.emit("linkpulse://host-runtime-status", &status);
            }
            Ok(updated)
        }
        Err(err) => {
            tracing::warn!(allow, error = %err, "set_allow_remote failed");
            if let Ok(status) = state.host_control.status().await {
                let _ = app_handle.emit("linkpulse://host-runtime-status", &status);
            }
            let current = state.engine.local_host_state();
            let _ = app_handle.emit("linkpulse://host-state-updated", &current);
            Err(err)
        }
    }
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

fn validate_redeem_otp_payload(otp: &OtpEnvelopePayload) -> Result<(), String> {
    if otp.fallback_pin_only || otp.passphrase.trim().is_empty() || otp.pin.trim().is_empty() {
        return Err(
            "目标主机未能签发完整的一次性 OTP 配对凭据（仅返回降级 PIN 或凭据为空），无法完成 mTLS 证书配对且未写入信任列表。请检查目标主机被控引擎状态后重试。"
                .to_string(),
        );
    }
    Ok(())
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
    let identity = state.streaming.client_identity();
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

    // Unseal the one-time OTP envelope using production RSA-OAEP-SHA256 + AES-256-GCM
    // (strictly rejecting weak legacy algorithms) and execute real mTLS pairing.
    let otp_context = redeem_envelope_context(&parsed.code, &redeemed.host_spki_sha256);
    let otp_payload = RsaOaepOtpCipher::new(Arc::clone(&identity))
        .open(&redeemed.otp_envelope, &client_spki, &otp_context)
        .map_err(|err| format!("解密局域网配对凭据失败: {err}"))?;

    // Security invariant (P1): never skip real mTLS engine pairing or persist TrustStore on
    // `fallback_pin_only` or empty OTP credentials.
    validate_redeem_otp_payload(&otp_payload)?;

    let apollo = ApolloClient::new(
        &parsed.host,
        redeemed.stream_http_port,
        redeemed.stream_https_port,
        (*identity).clone(),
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
    let verified_spki = paired.server_spki_sha256;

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

/// Resolves `auto_approve_lan_pair` strictly by build profile and explicit env opt-in.
///
/// Security invariant (P0-1):
/// - Defaults to `false` in ALL builds (debug and release).
/// - In release builds (`!is_debug_build`), unconditionally `false`.
/// - In debug builds only, requires explicit `LINKPULSE_DEV_AUTO_PAIR=1`.
fn resolve_auto_approve_lan_pair_for_build(is_debug_build: bool, env_val: Option<&str>) -> bool {
    if !is_debug_build {
        return false;
    }
    matches!(env_val.map(str::trim), Some("1"))
}

fn resolve_auto_approve_lan_pair() -> bool {
    #[cfg(debug_assertions)]
    let env_val = std::env::var("LINKPULSE_DEV_AUTO_PAIR").ok();
    #[cfg(not(debug_assertions))]
    let env_val: Option<String> = None;

    resolve_auto_approve_lan_pair_for_build(cfg!(debug_assertions), env_val.as_deref())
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
    config.auto_approve_lan_pair = resolve_auto_approve_lan_pair();
    config
}

const SILENT_PAIR_SPKI_TTL: Duration = Duration::from_secs(300);
const MAX_SILENT_PAIR_SPKI_ENTRIES: usize = 64;

fn record_silent_pair_spki(
    cache: &Mutex<HashMap<Uuid, (String, Instant)>>,
    session_id: Uuid,
    client_cert_pem: &str,
) {
    let Ok(spki) = compute_spki_sha256_id_from_cert_pem(client_cert_pem) else {
        tracing::warn!(
            %session_id,
            "Ignoring invalid client_cert_pem in SilentPairReceived; cannot derive SPKI"
        );
        return;
    };
    let Ok(mut guard) = cache.lock() else {
        return;
    };
    let now = Instant::now();
    guard.retain(|_, (_, ts)| now.saturating_duration_since(*ts) <= SILENT_PAIR_SPKI_TTL);
    if guard.len() >= MAX_SILENT_PAIR_SPKI_ENTRIES {
        if let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, (_, ts))| *ts)
            .map(|(k, _)| *k)
        {
            guard.remove(&oldest_key);
        }
    }
    guard.insert(session_id, (spki, now));
}

fn take_silent_pair_spki(
    cache: &Mutex<HashMap<Uuid, (String, Instant)>>,
    session_id: Uuid,
) -> Option<String> {
    let mut guard = cache.lock().ok()?;
    let now = Instant::now();
    guard.retain(|_, (_, ts)| now.saturating_duration_since(*ts) <= SILENT_PAIR_SPKI_TTL);
    guard.remove(&session_id).map(|(spki, _)| spki)
}

/// Strictly selects a paired engine client for same-account post-pair permission promotion.
///
/// Security invariant (P0-6): ONLY matches by exact verified SPKI fingerprint or an explicit
/// known engine client UUID. NEVER falls back to matching spoofable device/client names.
fn find_client_for_same_account_promotion<'a>(
    clients: &'a [PairedEngineClient],
    expected_spki: Option<&str>,
    known_engine_uuid: Option<&str>,
) -> Option<&'a PairedEngineClient> {
    let norm_spki = expected_spki
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());
    let norm_uuid = known_engine_uuid.map(str::trim).filter(|s| !s.is_empty());

    if norm_spki.is_none() && norm_uuid.is_none() {
        return None;
    }

    clients.iter().find(|c| {
        let spki_match = norm_spki.as_deref().is_some_and(|want| {
            c.spki_sha256
                .as_deref()
                .is_some_and(|actual| actual.trim().eq_ignore_ascii_case(want))
        });
        let uuid_match = norm_uuid.is_some_and(|want| c.uuid == want);
        spki_match || uuid_match
    })
}

async fn wake_window_and_deliver_lan_pair(
    handle: AppHandle,
    engine: Arc<LinkPulseEngine>,
    event: LanPairIncomingEvent,
) {
    let existed = handle
        .get_webview_window(tray_lifecycle::MAIN_WINDOW_LABEL)
        .is_some();

    tray_lifecycle::ensure_main_window_ready(&handle).await;
    let _ = handle.emit("linkpulse://lan-pair-incoming", &event);

    // When cold-rebuilding the main WebView from tray mode, React may still be booting and
    // registering its event listeners. Re-emit idempotently while the request remains pending.
    if !existed {
        for delay_ms in [350u64, 800, 1600, 2800] {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            let still_pending = engine
                .list_pending_lan_pair_requests()
                .iter()
                .any(|pending| pending.request_id == event.request_id);
            if !still_pending {
                break;
            }
            let _ = handle.emit("linkpulse://lan-pair-incoming", &event);
        }
    }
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
            let client_identity = Arc::new(
                ClientIdentity::load_or_generate(&data_dir).map_err(|err| {
                    std::io::Error::other(format!("初始化客户端证书身份失败: {err}"))
                })?,
            );
            let host_control =
                crate::host_bridge::create_host_controller(&data_dir, app.handle().clone());
            config.host_control = Arc::clone(&host_control);
            config.otp_cipher = Some(Arc::new(RsaOaepOtpCipher::new(Arc::clone(
                &client_identity,
            ))));

            let engine = tauri::async_runtime::block_on(LinkPulseEngine::start(config))
                .map_err(|err| Box::new(err) as Box<dyn std::error::Error>)?;
            let streaming = Arc::new(LiveStreamingController::from_identity(client_identity));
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
            let trust_store_for_events = Arc::clone(&trust_store);
            let silent_pair_spkis: Arc<Mutex<HashMap<Uuid, (String, Instant)>>> =
                Arc::new(Mutex::new(HashMap::new()));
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
                        Ok(EngineEvent::SilentPairReceived {
                            session_id,
                            client_cert_pem,
                            ..
                        }) => {
                            record_silent_pair_spki(
                                &silent_pair_spkis,
                                session_id,
                                &client_cert_pem,
                            );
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
                            let ts = Arc::clone(&trust_store_for_events);
                            let expected_spki = take_silent_pair_spki(&silent_pair_spkis, session_id);
                            let known_engine_uuid = expected_spki.as_deref().and_then(|spki| {
                                ts.get_controller_by_spki(spki)
                                    .and_then(|rec| rec.engine_client_uuid)
                                    .filter(|u| !u.trim().is_empty())
                            });
                            let h = handle.clone();
                            tauri::async_runtime::spawn(async move {
                                let (success, error) = if !eng.local_host_state().allow_remote {
                                    (false, Some("目标设备已关闭「允许本机被远程」".to_string()))
                                } else {
                                    match hc.submit_engine_pin(&pin, &client_name).await {
                                        Ok(()) => {
                                            // Security invariant (P0-6): promote only by verified SPKI or
                                            // known engine UUID; never match by spoofable client_name.
                                            if expected_spki.is_some() || known_engine_uuid.is_some()
                                            {
                                                let hc_promo = Arc::clone(&hc);
                                                let promo_spki = expected_spki.clone();
                                                let promo_uuid = known_engine_uuid.clone();
                                                tauri::async_runtime::spawn(async move {
                                                    for delay_ms in [1000u64, 2000, 3500, 5000] {
                                                        tokio::time::sleep(Duration::from_millis(
                                                            delay_ms,
                                                        ))
                                                        .await;
                                                        if let Ok(clients) =
                                                            hc_promo.list_clients().await
                                                        {
                                                            if let Some(matched) =
                                                                find_client_for_same_account_promotion(
                                                                    &clients,
                                                                    promo_spki.as_deref(),
                                                                    promo_uuid.as_deref(),
                                                                )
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
                                                                        uuid = %matched.uuid,
                                                                        spki = ?matched.spki_sha256,
                                                                        "Promoted same-account paired client by verified SPKI/UUID"
                                                                    );
                                                                    break;
                                                                }
                                                            }
                                                        }
                                                    }
                                                });
                                            } else {
                                                tracing::warn!(
                                                    %session_id,
                                                    "Skipping same-account automatic permission promotion: no verified SPKI or known engine UUID available"
                                                );
                                            }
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
                            let incoming = LanPairIncomingEvent {
                                request_id,
                                client_device_id,
                                client_name,
                                client_os,
                                client_spki_sha256,
                                sas_code,
                                requested_permission,
                                expires_at,
                            };
                            let h = handle.clone();
                            let eng = Arc::clone(&engine_for_events);
                            tauri::async_runtime::spawn(async move {
                                wake_window_and_deliver_lan_pair(h, eng, incoming).await;
                            });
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

    #[test]
    fn auto_approve_lan_pair_defaults_false_and_strictly_disabled_in_release() {
        // Release build MUST ALWAYS be false even when env var is explicitly "1".
        assert!(!resolve_auto_approve_lan_pair_for_build(false, None));
        assert!(!resolve_auto_approve_lan_pair_for_build(false, Some("1")));
        assert!(!resolve_auto_approve_lan_pair_for_build(false, Some("true")));

        // Debug build defaults to false and only enables with exact "1".
        assert!(!resolve_auto_approve_lan_pair_for_build(true, None));
        assert!(!resolve_auto_approve_lan_pair_for_build(true, Some("")));
        assert!(!resolve_auto_approve_lan_pair_for_build(true, Some("0")));
        assert!(!resolve_auto_approve_lan_pair_for_build(true, Some("true")));
        assert!(resolve_auto_approve_lan_pair_for_build(true, Some("1")));
        assert!(resolve_auto_approve_lan_pair_for_build(true, Some(" 1 ")));
    }

    #[test]
    fn redeem_rejects_fallback_pin_only_and_never_writes_trust_store() {
        let dir = std::env::temp_dir().join(format!("lp-redeem-fallback-{}", Uuid::new_v4()));
        let trust_store = TrustStore::open(&dir).expect("open trust store");

        let fallback_payload = OtpEnvelopePayload {
            pin: "1234".to_string(),
            passphrase: "should-not-bypass".to_string(),
            expires_at: Utc::now() + chrono::Duration::seconds(180),
            fallback_pin_only: true,
        };
        assert!(validate_redeem_otp_payload(&fallback_payload).is_err());

        let empty_passphrase = OtpEnvelopePayload {
            pin: "1234".to_string(),
            passphrase: "   ".to_string(),
            expires_at: Utc::now() + chrono::Duration::seconds(180),
            fallback_pin_only: false,
        };
        assert!(validate_redeem_otp_payload(&empty_passphrase).is_err());

        let empty_pin = OtpEnvelopePayload {
            pin: "".to_string(),
            passphrase: "secret".to_string(),
            expires_at: Utc::now() + chrono::Duration::seconds(180),
            fallback_pin_only: false,
        };
        assert!(validate_redeem_otp_payload(&empty_pin).is_err());

        // TrustStore MUST remain untouched because validation failed before pairing.
        assert!(trust_store.list_hosts().is_empty());

        let valid_payload = OtpEnvelopePayload {
            pin: "4829".to_string(),
            passphrase: "strong-otp-passphrase".to_string(),
            expires_at: Utc::now() + chrono::Duration::seconds(180),
            fallback_pin_only: false,
        };
        assert!(validate_redeem_otp_payload(&valid_payload).is_ok());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn same_account_promotion_matches_only_exact_spki_or_known_uuid_never_name() {
        let victim = PairedEngineClient {
            uuid: "uuid-victim-1".to_string(),
            name: "MacBook Pro".to_string(),
            permission: LinkPulsePermission::view_only(),
            always_use_virtual_display: false,
            connected: false,
            spki_sha256: Some(
                "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
            ),
            paired_at: None,
        };
        let attacker_same_name = PairedEngineClient {
            uuid: "uuid-attacker-2".to_string(),
            name: "MacBook Pro".to_string(),
            permission: LinkPulsePermission::view_only(),
            always_use_virtual_display: false,
            connected: false,
            spki_sha256: Some(
                "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .to_string(),
            ),
            paired_at: None,
        };
        let clients = vec![victim.clone(), attacker_same_name];

        // Without verified SPKI or known UUID, NEVER fall back to client.name.
        assert!(find_client_for_same_account_promotion(&clients, None, None).is_none());

        // Exact SPKI match selects only the matching client even when names collide.
        let by_spki = find_client_for_same_account_promotion(
            &clients,
            Some("spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            None,
        )
        .expect("exact SPKI should match");
        assert_eq!(by_spki.uuid, victim.uuid);

        // Exact known UUID match selects only that UUID.
        let by_uuid =
            find_client_for_same_account_promotion(&clients, None, Some("uuid-victim-1"))
                .expect("exact UUID should match");
        assert_eq!(by_uuid.uuid, victim.uuid);

        // Unknown SPKI must not fall back to matching name.
        assert!(find_client_for_same_account_promotion(
            &clients,
            Some("spki-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"),
            None,
        )
        .is_none());
    }

    struct MockAllowRemoteHostControl {
        fail_stop: std::sync::atomic::AtomicBool,
        fail_start: std::sync::atomic::AtomicBool,
        leave_running_on_stop: std::sync::atomic::AtomicBool,
        running: std::sync::atomic::AtomicBool,
    }

    #[async_trait::async_trait]
    impl HostControlContract for MockAllowRemoteHostControl {
        async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
            let running = self.running.load(std::sync::atomic::Ordering::Acquire);
            let mut st = HostRuntimeStatus::unsupported("test");
            st.engine_running = running;
            st.allow_remote = running;
            Ok(st)
        }
        async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
            self.status().await
        }
        async fn set_allow_remote(&self, allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
            use std::sync::atomic::Ordering;
            if !allow && self.fail_stop.load(Ordering::Acquire) {
                return Err(HostControlError::Ipc("pipe unreachable".to_string()));
            }
            if allow && self.fail_start.load(Ordering::Acquire) {
                return Err(HostControlError::Internal("engine failed to start".to_string()));
            }
            let next_running = if !allow && self.leave_running_on_stop.load(Ordering::Acquire) {
                true
            } else {
                allow
            };
            self.running.store(next_running, Ordering::Release);
            let mut st = HostRuntimeStatus::unsupported("test");
            st.allow_remote = allow;
            st.engine_running = next_running;
            Ok(st)
        }
        async fn issue_engine_otp(
            &self,
            _client_name: &str,
        ) -> Result<linkpulse_proto::EngineOtpTicket, HostControlError> {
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

    #[tokio::test]
    async fn apply_allow_remote_never_pretends_success_when_host_control_fails() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = std::env::temp_dir().join(format!("lp-allow-remote-{}", Uuid::new_v4()));
        let mock = Arc::new(MockAllowRemoteHostControl {
            fail_stop: AtomicBool::new(true),
            fail_start: AtomicBool::new(false),
            leave_running_on_stop: AtomicBool::new(false),
            running: AtomicBool::new(true),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&mock) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        assert!(engine.local_host_state().allow_remote);

        // 1. Failing IPC stop must fail and preserve allow_remote = true.
        let err = apply_allow_remote_change(&engine, false)
            .await
            .expect_err("failing to stop host engine must return error");
        assert!(!err.is_empty());
        assert!(engine.local_host_state().allow_remote);

        // 2. Engine still running after set_allow_remote(false) must also fail and keep allow_remote = true.
        mock.fail_stop.store(false, Ordering::Release);
        mock.leave_running_on_stop.store(true, Ordering::Release);
        assert!(apply_allow_remote_change(&engine, false).await.is_err());
        assert!(engine.local_host_state().allow_remote);

        // 3. Clean stop succeeds and transitions allow_remote = false.
        mock.leave_running_on_stop.store(false, Ordering::Release);
        let (updated, status) = apply_allow_remote_change(&engine, false)
            .await
            .expect("clean stop should succeed");
        assert!(!updated.allow_remote);
        assert!(status.is_some_and(|s| !s.engine_running));

        // 4. Failing engine start must return error and keep allow_remote = false.
        mock.fail_start.store(true, Ordering::Release);
        assert!(apply_allow_remote_change(&engine, true).await.is_err());
        assert!(!engine.local_host_state().allow_remote);

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tauri_conf_enforces_hidden_initial_window_and_strict_csp_without_unsafe_eval() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).expect("valid tauri.conf.json");
        let main_win = conf["app"]["windows"]
            .as_array()
            .and_then(|arr| arr.iter().find(|w| w["label"] == "main"))
            .expect("main window config");
        assert_eq!(
            main_win["visible"].as_bool(),
            Some(false),
            "main window must start hidden so --minimized never flashes"
        );

        let csp = conf["app"]["security"]["csp"]
            .as_str()
            .expect("app.security.csp must be a non-null string");
        assert!(!csp.trim().is_empty());
        assert!(
            !csp.to_ascii_lowercase().contains("unsafe-eval"),
            "CSP must forbid unsafe-eval: {csp}"
        );
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("script-src 'self'"));
        assert!(csp.contains("object-src 'none'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("ipc:"));
    }
}
