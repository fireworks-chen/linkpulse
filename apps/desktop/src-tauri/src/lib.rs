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
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use chrono::Utc;
use linkpulse_core::{
    compute_spki_sha256_id_from_cert_pem, fetch_lan_host_banner,
    foundation::{NoopTransferSink, TransferSink},
    redeem_envelope_context, redeem_lan_trust_code,
    storage::{CredentialStore, FileCredentialStore, PersistedState},
    AuthSessionState, CoreError, EngineConfig, EngineEvent, HostControlContract, HostControlError,
    LanPairIncomingEvent, LinkPulseEngine, OtpEnvelopeCipher, OtpEnvelopePayload, SecretVault,
    TrustOrigin, TrustStore, TrustedHostRecord,
};
use linkpulse_player_native::NativeSessionDescriptor;
use linkpulse_proto::{
    AuthResponse, DeviceInfo, DeviceOs, HostDegradationCode, HostRuntimeStatus, LanPairDecision,
    LanRedeemRequest, LanTrustCodeTicket, LinkPulsePermission, LocalHostState, PairedEngineClient,
    PermissionKind, PermissionPreset, QrSessionConfirmResponse, QrSessionCreateResponse,
    QrSessionStatusResponse, QualityPreset, RemoteAuthPolicy, SessionPermission, SessionRequest,
    SignalingMessage, WakeDeviceResponse, DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use linkpulse_stream::{ApolloClient, ClientIdentity};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, State};
use tracing_subscriber::EnvFilter;
use uuid::Uuid;

use crate::otp_cipher::RsaOaepOtpCipher;
use crate::streaming::LiveStreamingController;

const VAULT_KEY_ACCESS_TOKEN: &str = "auth.access_token.jwt";
const VAULT_KEY_CLIENT_PRIVATE_KEY: &str = "identity.client_private_key.pem";
const CLIENT_UNIQUE_ID_FILE: &str = "unique_id";
const CLIENT_CERT_FILE: &str = "client_cert.pem";
const LEGACY_CLIENT_KEY_FILE: &str = "client_key.pem";

/// OS-Vault-backed [`CredentialStore`] wrapping [`FileCredentialStore`].
///
/// Non-sensitive desktop configuration stays in `linkpulse_state.json`, while the account JWT
/// (`access_token`) is stored exclusively inside the OS [`SecretVault`] (`WindowsDpapiVault` on
/// Windows, `MacKeychainVault` on macOS) and never persisted in plaintext JSON. Any legacy
/// plaintext JWT found in `linkpulse_state.json` is migrated into the OS vault and scrubbed.
pub(crate) struct VaultCredentialStore {
    file_store: FileCredentialStore,
    vault: Arc<dyn SecretVault>,
}

impl VaultCredentialStore {
    pub(crate) fn new(data_dir: impl AsRef<Path>, vault: Arc<dyn SecretVault>) -> Self {
        Self {
            file_store: FileCredentialStore::new(data_dir),
            vault,
        }
    }
}

impl CredentialStore for VaultCredentialStore {
    fn load(&self) -> Result<PersistedState, CoreError> {
        let mut state = self.file_store.load()?;
        let legacy_plaintext_token = state
            .access_token
            .take()
            .filter(|t| !t.trim().is_empty());

        let vault_token = self
            .vault
            .get_secret(VAULT_KEY_ACCESS_TOKEN)
            .map_err(|err| CoreError::Storage(format!("读取 OS Vault 登录凭据失败: {err}")))?
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|t| !t.trim().is_empty());

        match (vault_token, legacy_plaintext_token) {
            (Some(token), Some(_)) => {
                // Vault already holds the token; scrub legacy plaintext copy from disk.
                let mut scrubbed = state.clone();
                scrubbed.access_token = None;
                let _ = self.file_store.save(&scrubbed);
                state.access_token = Some(token);
            }
            (Some(token), None) => {
                state.access_token = Some(token);
            }
            (None, Some(legacy)) => {
                // One-time seamless migration of legacy plaintext JWT into OS Vault.
                self.vault
                    .set_secret(VAULT_KEY_ACCESS_TOKEN, legacy.as_bytes())
                    .map_err(|err| {
                        CoreError::Storage(format!("迁移登录凭据至 OS Vault 失败: {err}"))
                    })?;
                let mut scrubbed = state.clone();
                scrubbed.access_token = None;
                self.file_store.save(&scrubbed)?;
                state.access_token = Some(legacy);
            }
            (None, None) => {
                state.access_token = None;
            }
        }

        Ok(state)
    }

    fn save(&self, state: &PersistedState) -> Result<(), CoreError> {
        match state
            .access_token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
        {
            Some(token) => self
                .vault
                .set_secret(VAULT_KEY_ACCESS_TOKEN, token.as_bytes())
                .map_err(|err| CoreError::Storage(format!("保存登录凭据至 OS Vault 失败: {err}")))?,
            None => self
                .vault
                .delete_secret(VAULT_KEY_ACCESS_TOKEN)
                .map_err(|err| CoreError::Storage(format!("清除 OS Vault 登录凭据失败: {err}")))?,
        }

        let mut redacted = state.clone();
        redacted.access_token = None;
        self.file_store.save(&redacted)
    }
}

fn write_public_identity_file_atomic(path: &Path, content: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("创建身份数据目录失败 ({}): {err}", parent.display()))?;
        }
    }
    let tmp_name = format!(
        "{}.tmp.{}.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("identity"),
        std::process::id(),
        Uuid::new_v4().simple()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let write_res = (|| -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        f.write_all(content)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("写入客户端身份文件失败: {err}"));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(path);
        if let Err(err2) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("替换客户端身份文件失败: {err} / {err2}"));
        }
    }
    Ok(())
}

fn scrub_legacy_plaintext_key_file(path: &Path) {
    if !path.exists() {
        return;
    }
    if let Ok(meta) = fs::metadata(path) {
        let zeros = vec![0u8; meta.len().min(64 * 1024) as usize];
        if let Ok(mut file) = fs::OpenOptions::new().write(true).open(path) {
            let _ = file.write_all(&zeros);
            let _ = file.sync_all();
        }
    }
    if let Err(err) = fs::remove_file(path) {
        tracing::warn!(
            path = %path.display(),
            error = %err,
            "Failed to delete legacy plaintext client_key.pem after OS Vault migration"
        );
    }
}

fn is_valid_client_unique_id(raw: &str) -> bool {
    raw.len() == 16 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Loads or generates the desktop [`ClientIdentity`] keeping the RSA-2048 private key strictly
/// inside the OS [`SecretVault`] (`WindowsDpapiVault` / `MacKeychainVault`) instead of plaintext
/// `client_key.pem`. Transparently migrates any pre-existing plaintext `client_key.pem` into the
/// vault and scrubs the plaintext file so existing pairings remain intact.
pub(crate) fn load_or_generate_vault_client_identity(
    data_dir: &Path,
    vault: &dyn SecretVault,
) -> Result<ClientIdentity, String> {
    fs::create_dir_all(data_dir)
        .map_err(|err| format!("创建客户端身份目录失败: {err}"))?;

    let uid_path = data_dir.join(CLIENT_UNIQUE_ID_FILE);
    let cert_path = data_dir.join(CLIENT_CERT_FILE);
    let legacy_key_path = data_dir.join(LEGACY_CLIENT_KEY_FILE);

    let existing_uid = fs::read_to_string(&uid_path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| is_valid_client_unique_id(s));
    let existing_cert = fs::read_to_string(&cert_path).ok();

    // 1. Primary path: load private key from OS Vault + public cert/uid from disk.
    if let (Some(uid), Some(cert_pem)) = (existing_uid.as_ref(), existing_cert.as_ref()) {
        if let Ok(Some(vault_key_bytes)) = vault.get_secret(VAULT_KEY_CLIENT_PRIVATE_KEY) {
            if let Ok(key_pem) = String::from_utf8(vault_key_bytes) {
                if let Ok(identity) =
                    ClientIdentity::from_pem(uid.clone(), cert_pem.clone(), key_pem)
                {
                    scrub_legacy_plaintext_key_file(&legacy_key_path);
                    return Ok(identity);
                }
            }
        }
    }

    // 2. One-time seamless migration from legacy plaintext `client_key.pem` -> OS Vault.
    if let (Some(uid), Some(cert_pem)) = (existing_uid.as_ref(), existing_cert.as_ref()) {
        if legacy_key_path.exists() {
            if let Ok(legacy_key_pem) = fs::read_to_string(&legacy_key_path) {
                if let Ok(identity) =
                    ClientIdentity::from_pem(uid.clone(), cert_pem.clone(), legacy_key_pem.clone())
                {
                    vault
                        .set_secret(VAULT_KEY_CLIENT_PRIVATE_KEY, legacy_key_pem.as_bytes())
                        .map_err(|err| {
                            format!("迁移客户端私钥至 OS Vault 失败: {err}")
                        })?;
                    let roundtrip = vault
                        .get_secret(VAULT_KEY_CLIENT_PRIVATE_KEY)
                        .map_err(|err| format!("回读校验 OS Vault 客户端私钥失败: {err}"))?;
                    if roundtrip.as_deref() != Some(legacy_key_pem.as_bytes()) {
                        return Err("OS Vault 客户端私钥迁移回读校验不一致".to_string());
                    }
                    scrub_legacy_plaintext_key_file(&legacy_key_path);
                    tracing::info!(
                        dir = %data_dir.display(),
                        "Migrated legacy plaintext client_key.pem into OS SecretVault"
                    );
                    return Ok(identity);
                }
            }
        }
    }

    // 3. Fresh RSA-2048 identity generation: private key goes ONLY to OS Vault, never disk.
    let ephemeral = ClientIdentity::generate_ephemeral()
        .map_err(|err| format!("生成客户端 RSA-2048 身份证书失败: {err}"))?;
    let identity = if let Some(uid) = existing_uid {
        ClientIdentity::from_pem(
            uid,
            ephemeral.cert_pem().to_string(),
            ephemeral.key_pem().to_string(),
        )
        .map_err(|err| format!("组装客户端身份证书失败: {err}"))?
    } else {
        ephemeral
    };

    vault
        .set_secret(VAULT_KEY_CLIENT_PRIVATE_KEY, identity.key_pem().as_bytes())
        .map_err(|err| format!("写入客户端私钥至 OS Vault 失败: {err}"))?;
    write_public_identity_file_atomic(&uid_path, identity.unique_id().as_bytes())?;
    write_public_identity_file_atomic(&cert_path, identity.cert_pem().as_bytes())?;
    scrub_legacy_plaintext_key_file(&legacy_key_path);

    Ok(identity)
}

pub(crate) struct DesktopState {
    pub(crate) data_dir: PathBuf,
    pub(crate) engine: Arc<LinkPulseEngine>,
    pub(crate) streaming: Arc<LiveStreamingController>,
    pub(crate) host_control: Arc<dyn HostControlContract>,
    pub(crate) trust_store: Arc<TrustStore>,
    #[allow(dead_code)]
    pub(crate) secret_vault: Arc<dyn SecretVault>,
    #[allow(dead_code)]
    pub(crate) transfer_sink: Arc<dyn TransferSink>,
}

impl DesktopState {
    pub(crate) fn effective_close_to_tray(&self) -> Option<bool> {
        tray_lifecycle::effective_close_to_tray_preference(Some(&self.data_dir))
    }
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

async fn update_and_verify_client_permission_on_host(
    host_control: &dyn HostControlContract,
    trust_store: &TrustStore,
    uuid: &str,
    permission: LinkPulsePermission,
    always_use_virtual_display: bool,
) -> Result<(), String> {
    host_control
        .update_client_permission(uuid, permission, always_use_virtual_display)
        .await
        .map_err(|err| err.to_string())?;

    let verified = host_control
        .verify_client_permission(uuid, permission)
        .await
        .map_err(|err| format!("核验客户端权限落盘状态失败: {err}"))?;
    if !verified {
        return Err(
            "被控引擎权限落盘核验未生效（verify_client_permission 返回 false），请检查被控服务状态"
                .to_string(),
        );
    }

    if let Some(mut rec) = trust_store
        .list_controllers()
        .into_iter()
        .find(|c| c.engine_client_uuid.as_deref() == Some(uuid))
    {
        rec.permission = permission;
        rec.always_use_virtual_display = always_use_virtual_display;
        rec.last_seen_at = Some(Utc::now());
        let _ = trust_store.upsert_controller(rec);
    }
    Ok(())
}

#[tauri::command]
async fn update_client_permission(
    uuid: String,
    permission: LinkPulsePermission,
    always_use_virtual_display: bool,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    update_and_verify_client_permission_on_host(
        state.host_control.as_ref(),
        &state.trust_store,
        &uuid,
        permission,
        always_use_virtual_display,
    )
    .await
}

#[derive(Debug)]
struct RevokeAtomicFailure {
    message: String,
    isolated_status: Option<HostRuntimeStatus>,
}

/// Atomic fail-closed revocation pipeline:
/// 1. Synchronously removes all matching controller records via `TrustStore::remove_controller_by_spki()`.
/// 2. Cancels associated active/pending desktop sessions.
/// 3. Disconnects active media session on the host engine.
/// 4. Revokes the client certificate on the host engine; if revocation fails, IMMEDIATELY invokes
///    `host_control.isolate_engine(...)` fail-closed and returns an explicit error.
async fn revoke_client_atomic(
    uuid: &str,
    trust_store: &TrustStore,
    host_control: &dyn HostControlContract,
    streaming: Option<&LiveStreamingController>,
) -> Result<(), RevokeAtomicFailure> {
    let trimmed = uuid.trim();
    if trimmed.is_empty() {
        return Err(RevokeAtomicFailure {
            message: "无效的客户端标识".to_string(),
            isolated_status: None,
        });
    }

    let mut matched_spkis: Vec<String> = Vec::new();
    let mut matched_device_ids: Vec<String> = Vec::new();
    let mut resolved_engine_uuid = trimmed.to_string();

    for rec in trust_store.list_controllers() {
        let uuid_hit = rec
            .engine_client_uuid
            .as_deref()
            .is_some_and(|u| u == trimmed);
        let spki_hit = rec.client_spki_sha256.eq_ignore_ascii_case(trimmed);
        let dev_hit = rec.client_device_id == trimmed;
        if uuid_hit || spki_hit || dev_hit {
            if !matched_spkis
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&rec.client_spki_sha256))
            {
                matched_spkis.push(rec.client_spki_sha256.clone());
            }
            if !matched_device_ids.contains(&rec.client_device_id) {
                matched_device_ids.push(rec.client_device_id.clone());
            }
            if let Some(ref eng_uuid) = rec.engine_client_uuid {
                if !eng_uuid.trim().is_empty() {
                    resolved_engine_uuid = eng_uuid.clone();
                }
            }
        }
    }

    if let Ok(clients) = host_control.list_clients().await {
        for client in clients {
            let uuid_hit = client.uuid == trimmed || client.uuid == resolved_engine_uuid;
            let spki_hit = client.spki_sha256.as_deref().is_some_and(|spki| {
                spki.eq_ignore_ascii_case(trimmed)
                    || matched_spkis.iter().any(|m| m.eq_ignore_ascii_case(spki))
            });
            if uuid_hit || spki_hit {
                resolved_engine_uuid = client.uuid.clone();
                if let Some(spki) = client.spki_sha256.filter(|s| !s.trim().is_empty()) {
                    if !matched_spkis.iter().any(|m| m.eq_ignore_ascii_case(&spki)) {
                        matched_spkis.push(spki.clone());
                    }
                    // Ensure exact TrustStore key casing is also collected for synchronous purge.
                    for rec in trust_store.list_controllers() {
                        if rec.client_spki_sha256.eq_ignore_ascii_case(&spki)
                            && !matched_spkis.contains(&rec.client_spki_sha256)
                        {
                            matched_spkis.push(rec.client_spki_sha256);
                        }
                    }
                }
            }
        }
    }

    // Step 1: Synchronously purge local TrustStore BEFORE disconnecting or revoking engine cert.
    for spki in &matched_spkis {
        if let Err(err) = trust_store.remove_controller_by_spki(spki) {
            return Err(RevokeAtomicFailure {
                message: format!("同步清理本地信任库失败（spki={spki}）: {err}"),
                isolated_status: None,
            });
        }
    }

    // Step 2: Cancel associated active or in-flight sessions.
    if let Some(stream_ctrl) = streaming {
        let _ = stream_ctrl
            .stop_session_if_matching_peer(&matched_device_ids, &matched_spkis)
            .await;
    }

    // Step 3: Disconnect active media session on the host engine.
    if let Err(err) = host_control
        .disconnect_session(Some(&resolved_engine_uuid))
        .await
    {
        tracing::warn!(
            uuid = %resolved_engine_uuid,
            error = %err,
            "disconnect_session before revoke_client returned non-fatal result"
        );
    }

    // Step 4: Revoke engine client certificate; FAIL-CLOSED via isolate_engine on any error!
    if let Err(revoke_err) = host_control.revoke_client(&resolved_engine_uuid).await {
        let iso_reason = format!(
            "revoke_client failed for {resolved_engine_uuid}: {revoke_err}"
        );
        tracing::error!(
            uuid = %resolved_engine_uuid,
            error = %revoke_err,
            "Engine certificate revocation failed; triggering fail-closed isolate_engine()"
        );
        match host_control.isolate_engine(&iso_reason).await {
            Ok(mut isolated_status) => {
                isolated_status.degradation =
                    Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure);
                return Err(RevokeAtomicFailure {
                    message: format!(
                        "撤销被控引擎客户端证书失败（{revoke_err}）；已立即触发 Fail-Closed 隔离并停止被控引擎以阻断未授权直连"
                    ),
                    isolated_status: Some(isolated_status),
                });
            }
            Err(iso_err) => {
                return Err(RevokeAtomicFailure {
                    message: format!(
                        "撤销被控引擎客户端证书失败（{revoke_err}），且 Fail-Closed 引擎隔离亦失败（{iso_err}），请立即手动停止本机被控服务"
                    ),
                    isolated_status: None,
                });
            }
        }
    }

    Ok(())
}

#[tauri::command]
async fn revoke_client(
    uuid: String,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    match revoke_client_atomic(
        &uuid,
        &state.trust_store,
        state.host_control.as_ref(),
        Some(state.streaming.as_ref()),
    )
    .await
    {
        Ok(()) => Ok(()),
        Err(failure) => {
            if let Some(status) = failure.isolated_status {
                let _ = state.engine.set_allow_remote(false).await;
                let _ = state.engine.refresh_host_status().await;
                let _ = app_handle.emit("linkpulse://host-runtime-status", &status);
            }
            let _ = app_handle.emit("linkpulse://host-notice", &failure.message);
            Err(failure.message)
        }
    }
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
    if state.streaming.has_active_session() {
        return state.streaming.send_host_sas(&state.host_control).await;
    }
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

    let permission = match preset.unwrap_or(PermissionPreset::FullControl) {
        PermissionPreset::FullControl => same_account_default_media_permission(),
        PermissionPreset::ViewOnly | PermissionPreset::Custom => {
            SessionPermission::view_only().to_media_permission()
        }
    };
    state
        .engine
        .create_lan_trust_code_with_permission(permission)
        .map_err(|err| err.to_string())
}

/// Least-privilege default media permission for same-account and LAN control pairing:
/// enables view + app launch + mouse/keyboard/touch/pen/controller while explicitly keeping
/// `server_cmd`, engine `file_transfer`, and engine clipboard disabled.
fn same_account_default_media_permission() -> LinkPulsePermission {
    SessionPermission::control_only().to_media_permission()
}

fn normalize_full_spki(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    let Some(hex) = norm.strip_prefix("spki-") else {
        return Err(format!("无效的主机证书指纹格式: {raw}"));
    };
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("主机证书指纹长度或字符无效: {raw}"));
    }
    Ok(norm)
}

fn spki_matches_expected_qr_prefix(full_spki: &str, expected_qr_prefix: &str) -> Result<bool, String> {
    let norm_expected = expected_qr_prefix.trim().to_ascii_lowercase();
    let hex_prefix = norm_expected
        .strip_prefix("spki-")
        .unwrap_or(&norm_expected);
    if hex_prefix.len() < 8
        || hex_prefix.len() > 64
        || !hex_prefix.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(
            "配对二维码中的主机证书指纹前缀过短或格式非法，已拒绝继续配对".to_string(),
        );
    }
    let full_hex = full_spki.strip_prefix("spki-").unwrap_or(full_spki);
    Ok(full_hex.starts_with(hex_prefix))
}

/// Cryptographically validates target host SPKI identity BEFORE redeeming a 6-digit trust code.
///
/// Security invariant (P0): prevents leaking or burning a one-time 6-digit trust code to a LAN
/// MITM by verifying:
/// 1. Live TLS handshake certificate SPKI (`probed_tls_spki`) matches `:48191` banner SPKI;
/// 2. If QR code carries `fp`, BOTH banner and live TLS SPKI match `expected_qr_spki` (>= 8 hex);
/// 3. If the host is already trusted in `TrustStore`, live TLS SPKI matches the pinned SPKI.
fn verify_host_fingerprint_before_redeem(
    expected_qr_spki: Option<&str>,
    pinned_trust_spki: Option<&str>,
    banner_spki: &str,
    probed_tls_spki: &str,
) -> Result<String, String> {
    let norm_banner = normalize_full_spki(banner_spki)
        .map_err(|_| "目标主机广播的证书指纹无效，已中止配对".to_string())?;
    let norm_probed = normalize_full_spki(probed_tls_spki)
        .map_err(|_| "目标主机 TLS 握手返回的证书指纹无效，已中止配对".to_string())?;

    if norm_probed != norm_banner {
        return Err(
            "目标主机 TLS 握手证书指纹与控制口声明不一致，疑似中间人攻击，已中止兑换信任码"
                .to_string(),
        );
    }

    if let Some(qr_fp) = expected_qr_spki {
        if !spki_matches_expected_qr_prefix(&norm_probed, qr_fp)? {
            return Err(
                "目标主机 TLS 证书指纹与二维码不匹配，已中止配对（未发送 6 位信任码）".to_string(),
            );
        }
    }

    if let Some(pinned) = pinned_trust_spki {
        let norm_pinned = normalize_full_spki(pinned)?;
        if norm_probed != norm_pinned {
            return Err(
                "目标主机 TLS 证书指纹与本地已固定信任记录不匹配，已中止兑换信任码".to_string(),
            );
        }
    }

    Ok(norm_probed)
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

    // Security invariant (P0): Fetch host banner AND cryptographically probe live TLS server SPKI
    // BEFORE transmitting the 6-digit trust code to `/lp/v1/pair/redeem`.
    let banner = fetch_lan_host_banner(&parsed.host, parsed.lan_ctrl_port)
        .await
        .map_err(|err| format!("无法获取目标主机配对信息与证书指纹（已中止兑换）: {err}"))?;

    let existing_pinned_spki = state
        .trust_store
        .get_host(&banner.device_id)
        .map(|h| h.spki_sha256)
        .filter(|s| !s.trim().is_empty());

    // Early QR prefix validation before even opening a TLS probe socket.
    if let Some(expected_fp) = parsed.expected_spki.as_deref() {
        let norm_banner = normalize_full_spki(&banner.host_spki_sha256)
            .map_err(|_| "目标主机尚未生成有效证书指纹，已中止兑换".to_string())?;
        if !spki_matches_expected_qr_prefix(&norm_banner, expected_fp)? {
            return Err("目标主机证书指纹与二维码不匹配，已中止配对以防中间人攻击".to_string());
        }
    }

    let probe_apollo = ApolloClient::new(
        &parsed.host,
        banner.stream_http_port,
        banner.stream_https_port,
        (*identity).clone(),
    )
    .map_err(|err| format!("初始化主机指纹探测客户端失败: {err}"))?
    .with_device_name(&local.device_name);

    let (probed_tls_spki, _probed_cert_pem) = probe_apollo
        .probe_unpaired_server_spki()
        .await
        .map_err(|err| {
            format!("兑换信任码前校验目标主机 TLS 证书指纹失败（未发送信任码）: {err}")
        })?;

    let pre_verified_spki = verify_host_fingerprint_before_redeem(
        parsed.expected_spki.as_deref(),
        existing_pinned_spki.as_deref(),
        &banner.host_spki_sha256,
        &probed_tls_spki,
    )?;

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

    let redeemed_spki = normalize_full_spki(&redeemed.host_spki_sha256)
        .map_err(|_| "配对响应返回的证书指纹格式无效，已中止配对".to_string())?;
    if redeemed_spki != pre_verified_spki {
        return Err(
            "配对兑换响应的主机证书指纹与预校验 TLS 指纹不一致，已中止配对以防中间人攻击"
                .to_string(),
        );
    }

    // Unseal the one-time OTP envelope using production RSA-OAEP-SHA256 + AES-256-GCM
    // (strictly rejecting weak legacy algorithms) and execute real mTLS pairing.
    let otp_context = redeem_envelope_context(&parsed.code, &pre_verified_spki);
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
    .with_device_name(&local.device_name)
    .with_pinned_server_spki(pre_verified_spki.clone());

    let paired = apollo
        .pair_with_otp(
            &otp_payload.pin,
            &otp_payload.passphrase,
            Some(&pre_verified_spki),
        )
        .await
        .map_err(|err| format!("与目标主机完成 mTLS 证书配对失败: {err}"))?;
    let verified_spki = paired.server_spki_sha256;
    if !verified_spki.eq_ignore_ascii_case(&pre_verified_spki) {
        return Err("mTLS 证书配对完成后的主机指纹与预校验指纹不一致，已中止信任落盘".to_string());
    }

    let host_os = banner.os;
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
        .start_session(
            request,
            &state.engine,
            &state.trust_store,
            &state.host_control,
            app_handle,
        )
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
            let secret_vault = crate::host_bridge::create_secret_vault(&data_dir);
            let client_identity = Arc::new(
                load_or_generate_vault_client_identity(&data_dir, secret_vault.as_ref()).map_err(
                    |err| std::io::Error::other(format!("初始化客户端证书身份失败: {err}")),
                )?,
            );
            let credential_store: Arc<dyn CredentialStore> = Arc::new(VaultCredentialStore::new(
                &data_dir,
                Arc::clone(&secret_vault),
            ));
            let host_control =
                crate::host_bridge::create_host_controller(&data_dir, app.handle().clone());
            config.host_control = Arc::clone(&host_control);
            config.otp_cipher = Some(Arc::new(RsaOaepOtpCipher::new(Arc::clone(
                &client_identity,
            ))));

            let engine = tauri::async_runtime::block_on(LinkPulseEngine::start_with_store(
                config,
                Arc::clone(&credential_store),
            ))
            .map_err(|err| Box::new(err) as Box<dyn std::error::Error>)?;
            let transfer_sink: Arc<dyn TransferSink> = Arc::new(NoopTransferSink);
            let streaming = Arc::new(LiveStreamingController::new(
                client_identity,
                credential_store,
                Arc::clone(&transfer_sink),
            ));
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
                                                                // Security invariant (P0): least-privilege control_only
                                                                // media mask — NEVER grant full_control()/server_cmd/
                                                                // engine file_transfer automatically on same-account pair.
                                                                let target_perm =
                                                                    same_account_default_media_permission();
                                                                if hc_promo
                                                                    .update_client_permission(
                                                                        &matched.uuid,
                                                                        target_perm,
                                                                        false,
                                                                    )
                                                                    .await
                                                                    .is_ok()
                                                                    && hc_promo
                                                                        .verify_client_permission(
                                                                            &matched.uuid,
                                                                            target_perm,
                                                                        )
                                                                        .await
                                                                        .unwrap_or(false)
                                                                {
                                                                    tracing::info!(
                                                                        uuid = %matched.uuid,
                                                                        spki = ?matched.spki_sha256,
                                                                        "Promoted same-account paired client to least-privilege control_only media permission and verified read-back"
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
                data_dir,
                engine,
                streaming,
                host_control,
                trust_store,
                secret_vault,
                transfer_sink,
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

    #[test]
    fn same_account_default_media_permission_enforces_least_privilege_without_full_control() {
        let perm = same_account_default_media_permission();
        assert_eq!(perm, SessionPermission::control_only().to_media_permission());
        assert_ne!(perm, LinkPulsePermission::full_control());
        assert!(perm.view && perm.list_apps && perm.launch);
        assert!(perm.input_mouse && perm.input_keyboard);
        // Critical P0 invariants: no server_cmd, no engine file_transfer, no engine clipboard.
        assert!(!perm.server_cmd);
        assert!(!perm.file_transfer);
        assert!(!perm.clipboard_read);
        assert!(!perm.clipboard_write);
    }

    struct MockAtomicRevokeHostControl {
        clients: Mutex<Vec<PairedEngineClient>>,
        fail_revoke: std::sync::atomic::AtomicBool,
        ignore_perm_update: std::sync::atomic::AtomicBool,
        calls: Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl HostControlContract for MockAtomicRevokeHostControl {
        async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
            let mut st = HostRuntimeStatus::unsupported("mock");
            st.engine_running = true;
            st.allow_remote = true;
            Ok(st)
        }
        async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
            self.status().await
        }
        async fn set_allow_remote(&self, allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("set_allow_remote:{allow}"));
            let mut st = HostRuntimeStatus::unsupported("mock");
            st.engine_running = allow;
            st.allow_remote = allow;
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
            Ok(self.clients.lock().unwrap().clone())
        }
        async fn update_client_permission(
            &self,
            uuid: &str,
            perm: LinkPulsePermission,
            always_vdisp: bool,
        ) -> Result<(), HostControlError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("update_perm:{uuid}"));
            if self.ignore_perm_update.load(std::sync::atomic::Ordering::Acquire) {
                return Ok(());
            }
            let mut guard = self.clients.lock().unwrap();
            let c = guard
                .iter_mut()
                .find(|c| c.uuid == uuid)
                .ok_or_else(|| HostControlError::ClientNotFound(uuid.to_string()))?;
            c.permission = perm;
            c.always_use_virtual_display = always_vdisp;
            Ok(())
        }
        async fn revoke_client(&self, uuid: &str) -> Result<(), HostControlError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("revoke:{uuid}"));
            if self.fail_revoke.load(std::sync::atomic::Ordering::Acquire) {
                return Err(HostControlError::Ipc("engine pipe timeout".to_string()));
            }
            self.clients.lock().unwrap().retain(|c| c.uuid != uuid);
            Ok(())
        }
        async fn disconnect_session(&self, uuid: Option<&str>) -> Result<(), HostControlError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("disconnect:{uuid:?}"));
            Ok(())
        }
        async fn send_sas(&self) -> Result<(), HostControlError> {
            Ok(())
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
        async fn isolate_engine(&self, reason: &str) -> Result<HostRuntimeStatus, HostControlError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("isolate_engine:{reason}"));
            let mut st = HostRuntimeStatus::unsupported("isolated");
            st.engine_running = false;
            st.allow_remote = false;
            Ok(st)
        }
    }

    #[tokio::test]
    async fn revoke_client_atomic_purges_trust_store_and_isolates_engine_fail_closed_on_error() {
        use std::sync::atomic::AtomicBool;
        use linkpulse_core::TrustedControllerRecord;

        let dir = std::env::temp_dir().join(format!("lp-atomic-revoke-{}", Uuid::new_v4()));
        let trust_store = TrustStore::open(&dir).expect("open trust store");
        let spki_ok = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let spki_fail = "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        trust_store
            .upsert_controller(TrustedControllerRecord {
                client_device_id: "mac-1".to_string(),
                client_name: "Mac 1".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: spki_ok.to_string(),
                engine_client_uuid: Some("eng-uuid-ok".to_string()),
                permission: same_account_default_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now(),
                last_seen_at: None,
            })
            .expect("insert ok controller");
        trust_store
            .upsert_controller(TrustedControllerRecord {
                client_device_id: "mac-2".to_string(),
                client_name: "Mac 2".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: spki_fail.to_string(),
                engine_client_uuid: Some("eng-uuid-fail".to_string()),
                permission: same_account_default_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanOtpQr,
                account_id: None,
                trusted_at: Utc::now(),
                last_seen_at: None,
            })
            .expect("insert fail controller");

        let hc = MockAtomicRevokeHostControl {
            clients: Mutex::new(vec![
                PairedEngineClient {
                    uuid: "eng-uuid-ok".to_string(),
                    name: "Mac 1".to_string(),
                    permission: same_account_default_media_permission(),
                    always_use_virtual_display: false,
                    connected: true,
                    spki_sha256: Some(spki_ok.to_string()),
                    paired_at: None,
                },
                PairedEngineClient {
                    uuid: "eng-uuid-fail".to_string(),
                    name: "Mac 2".to_string(),
                    permission: same_account_default_media_permission(),
                    always_use_virtual_display: false,
                    connected: true,
                    spki_sha256: Some(spki_fail.to_string()),
                    paired_at: None,
                },
            ]),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        };

        // 1. Happy path: TrustStore purged -> disconnect -> revoke -> no isolation.
        revoke_client_atomic("eng-uuid-ok", &trust_store, &hc, None)
            .await
            .expect("atomic revoke should succeed");
        assert!(trust_store.get_controller_by_spki(spki_ok).is_none());
        let calls_ok = hc.calls.lock().unwrap().clone();
        assert_eq!(
            calls_ok,
            vec![
                "disconnect:Some(\"eng-uuid-ok\")".to_string(),
                "revoke:eng-uuid-ok".to_string(),
            ]
        );

        // 2. Engine revoke fails -> TrustStore STILL purged AND isolate_engine triggered Fail-Closed!
        hc.calls.lock().unwrap().clear();
        hc.fail_revoke
            .store(true, std::sync::atomic::Ordering::Release);
        let failure = revoke_client_atomic("eng-uuid-fail", &trust_store, &hc, None)
            .await
            .expect_err("engine revoke failure must return explicit error");
        assert!(
            trust_store.get_controller_by_spki(spki_fail).is_none(),
            "TrustStore must be synchronously purged even when engine revoke fails"
        );
        assert!(failure.message.contains("Fail-Closed"));
        let iso_status = failure
            .isolated_status
            .expect("isolated status must be returned");
        assert!(!iso_status.engine_running);
        assert_eq!(
            iso_status.degradation,
            Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)
        );
        let calls_fail = hc.calls.lock().unwrap().clone();
        assert_eq!(calls_fail.len(), 3);
        assert_eq!(calls_fail[0], "disconnect:Some(\"eng-uuid-fail\")");
        assert_eq!(calls_fail[1], "revoke:eng-uuid-fail");
        assert!(calls_fail[2].starts_with("isolate_engine:"));

        // 3. update_and_verify_client_permission_on_host rejects unverified write.
        hc.ignore_perm_update
            .store(true, std::sync::atomic::Ordering::Release);
        assert!(update_and_verify_client_permission_on_host(
            &hc,
            &trust_store,
            "eng-uuid-fail",
            LinkPulsePermission::view_only(),
            false,
        )
        .await
        .is_err());

        hc.ignore_perm_update
            .store(false, std::sync::atomic::Ordering::Release);
        update_and_verify_client_permission_on_host(
            &hc,
            &trust_store,
            "eng-uuid-fail",
            LinkPulsePermission::view_only(),
            false,
        )
        .await
        .expect("verified permission write must succeed");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_host_fingerprint_before_redeem_blocks_mitm_and_short_prefixes() {
        let host_spki =
            "spki-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let mitm_spki =
            "spki-fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

        // Matching banner + live TLS probe + QR prefix passes.
        let verified = verify_host_fingerprint_before_redeem(
            Some("spki-0123456789abcdef"),
            None,
            host_spki,
            host_spki,
        )
        .expect("matching SPKI should verify before redeem");
        assert_eq!(verified, host_spki);

        // Plaintext :48191 banner spoofed to match QR while TLS cert belongs to MITM -> REJECTED!
        assert!(verify_host_fingerprint_before_redeem(
            Some("spki-0123456789abcdef"),
            None,
            host_spki,
            mitm_spki,
        )
        .is_err());

        // QR prefix mismatch -> REJECTED!
        assert!(verify_host_fingerprint_before_redeem(
            Some("spki-fedcba98765432"),
            None,
            host_spki,
            host_spki,
        )
        .is_err());

        // Degenerate short QR prefix (too few hex chars) -> REJECTED!
        assert!(verify_host_fingerprint_before_redeem(
            Some("spki-01"),
            None,
            host_spki,
            host_spki,
        )
        .is_err());

        // Pinned TrustStore host mismatch -> REJECTED!
        assert!(verify_host_fingerprint_before_redeem(
            None,
            Some(mitm_spki),
            host_spki,
            host_spki,
        )
        .is_err());
    }

    #[test]
    fn vault_credential_store_and_client_identity_keep_jwt_and_private_key_out_of_plaintext_files() {
        let dir = std::env::temp_dir().join(format!("lp-os-vault-{}", Uuid::new_v4()));
        let vault = crate::host_bridge::create_secret_vault(&dir);
        let cred_store = VaultCredentialStore::new(&dir, Arc::clone(&vault));

        // 1. Save JWT via VaultCredentialStore -> linkpulse_state.json must NOT contain JWT.
        let mut state = cred_store.load().expect("initial load");
        state.access_token = Some("jwt.secret.token.value.999".to_string());
        cred_store.save(&state).expect("save with jwt");

        let raw_json =
            std::fs::read_to_string(dir.join("linkpulse_state.json")).expect("read state json");
        assert!(
            !raw_json.contains("jwt.secret.token.value.999"),
            "linkpulse_state.json must NEVER persist plaintext JWT"
        );
        let reloaded = cred_store.load().expect("reload from vault");
        assert_eq!(
            reloaded.access_token.as_deref(),
            Some("jwt.secret.token.value.999")
        );

        // Logout clears vault token.
        let mut logged_out = reloaded;
        logged_out.access_token = None;
        cred_store.save(&logged_out).expect("save logged out");
        assert_eq!(cred_store.load().expect("reload logged out").access_token, None);

        // 2. Legacy plaintext JWT in linkpulse_state.json is migrated into OS Vault & scrubbed.
        let file_store = FileCredentialStore::new(&dir);
        let mut legacy_state = file_store.load().expect("load file store");
        legacy_state.access_token = Some("legacy.plaintext.jwt.123".to_string());
        file_store.save(&legacy_state).expect("write legacy jwt");

        let migrated = cred_store.load().expect("migrate legacy jwt");
        assert_eq!(
            migrated.access_token.as_deref(),
            Some("legacy.plaintext.jwt.123")
        );
        let scrubbed_json =
            std::fs::read_to_string(dir.join("linkpulse_state.json")).expect("read scrubbed json");
        assert!(
            !scrubbed_json.contains("legacy.plaintext.jwt.123"),
            "legacy plaintext JWT must be scrubbed from linkpulse_state.json after migration"
        );

        // 3. Fresh ClientIdentity stores RSA private key ONLY in OS Vault (never client_key.pem).
        let id1 = load_or_generate_vault_client_identity(&dir, vault.as_ref())
            .expect("generate vault identity");
        assert!(
            !dir.join(LEGACY_CLIENT_KEY_FILE).exists(),
            "client_key.pem must NEVER be written to disk for new vault identity"
        );
        assert!(dir.join(CLIENT_CERT_FILE).exists());
        assert!(dir.join(CLIENT_UNIQUE_ID_FILE).exists());
        let spki1 = id1.spki_sha256().expect("spki1");

        let id2 = load_or_generate_vault_client_identity(&dir, vault.as_ref())
            .expect("reload vault identity");
        assert_eq!(id2.unique_id(), id1.unique_id());
        assert_eq!(id2.spki_sha256().expect("spki2"), spki1);

        // 4. Legacy plaintext client_key.pem migrates seamlessly into OS Vault and deletes file.
        let legacy_dir = std::env::temp_dir().join(format!("lp-os-vault-mig-{}", Uuid::new_v4()));
        let legacy_id = ClientIdentity::load_or_generate(&legacy_dir).expect("legacy identity");
        let legacy_spki = legacy_id.spki_sha256().expect("legacy spki");
        assert!(legacy_dir.join(LEGACY_CLIENT_KEY_FILE).exists());

        let mig_vault = crate::host_bridge::create_secret_vault(&legacy_dir);
        let migrated_id = load_or_generate_vault_client_identity(&legacy_dir, mig_vault.as_ref())
            .expect("migrate legacy client_key.pem");
        assert_eq!(migrated_id.unique_id(), legacy_id.unique_id());
        assert_eq!(migrated_id.spki_sha256().expect("migrated spki"), legacy_spki);
        assert!(
            !legacy_dir.join(LEGACY_CLIENT_KEY_FILE).exists(),
            "plaintext client_key.pem must be deleted after migration to OS Vault"
        );

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&legacy_dir);
    }
}
