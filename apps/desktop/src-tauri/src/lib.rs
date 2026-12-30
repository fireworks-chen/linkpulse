mod business_commands;
mod host_bridge;
mod host_controlled;
#[cfg(target_os = "macos")]
mod mac_host;
mod otp_cipher;
mod prefs;
mod send_float;
mod streaming;
mod tray_lifecycle;
#[cfg(target_os = "windows")]
mod win_host;

#[cfg(target_os = "macos")]
use std::sync::atomic::AtomicBool;
#[cfg(any(target_os = "macos", test))]
use std::sync::atomic::Ordering;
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
    business::{
        file_transfer::{FileTransferModule, TransferConfig, TransferManager},
        PortMappingModule, TerminalModule,
    },
    compute_spki_sha256_id_from_cert_pem,
    foundation::{BusinessRegistry, TransferSink},
    lan_pair::{fetch_lan_host_banner_pinned, redeem_lan_trust_code_pinned},
    redeem_envelope_context,
    storage::{CredentialStore, FileCredentialStore, PersistedState},
    AuthSessionState, CoreError, EngineConfig, EngineEvent, HostControlContract, HostControlError,
    LanPairIncomingEvent, LinkPulseEngine, OtpEnvelopeCipher, OtpEnvelopePayload, SecretVault,
    TrustOrigin, TrustStore, TrustedHostRecord,
};
use linkpulse_player_native::NativeSessionDescriptor;
use linkpulse_proto::{
    AuthResponse, DeviceInfo, DeviceOs, HostDegradationCode, HostRuntimeStatus, HostSupportLevel,
    LanPairDecision, LanRedeemRequest, LanTrustCodeTicket, LinkPulsePermission, LocalHostState,
    MacPermissionStatus, PairedEngineClient, PermissionKind, PermissionPreset,
    QrSessionConfirmResponse, QrSessionCreateResponse, QrSessionStatusResponse, QualityPreset,
    RemoteAuthPolicy, SessionPermission, SessionRequest, SignalingMessage, ToolPermission,
    WakeDeviceResponse, DEFAULT_LINKPULSE_LAN_CTRL_PORT,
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
const VAULT_KEY_HOST_BUS_PRIVATE_KEY: &str = "identity.host_bus_private_key.pem";
const CLIENT_UNIQUE_ID_FILE: &str = "unique_id";
const CLIENT_CERT_FILE: &str = "client_cert.pem";
const HOST_BUS_CERT_FILE: &str = "host_bus_cert.pem";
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
    prefs::write_bytes_atomic(path, content, false)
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

    // 1. Primary path: strictly query OS Vault FIRST and fail closed on ANY vault error!
    // Never fall back to reading legacy plaintext `client_key.pem` or regenerating a new identity
    // when the OS Vault is locked, unreachable, or returns an error.
    let vault_key = vault.get_secret(VAULT_KEY_CLIENT_PRIVATE_KEY).map_err(|err| {
        format!("读取 OS Vault 客户端私钥失败（已按 Fail-Closed 中止，未回退明文或覆盖既有身份）: {err}")
    })?;

    if let Some(vault_key_bytes) = vault_key {
        let (Some(uid), Some(cert_pem)) = (existing_uid, existing_cert) else {
            return Err(
                "OS Vault 中已存在客户端私钥，但本地 unique_id 或 client_cert.pem 缺失，为防止覆盖既有身份已中止"
                    .to_string(),
            );
        };
        let key_pem = String::from_utf8(vault_key_bytes).map_err(|err| {
            format!("OS Vault 客户端私钥编码损坏（非有效 UTF-8 PEM），已中止以防覆盖既有身份: {err}")
        })?;
        let identity = ClientIdentity::from_pem(uid, cert_pem, key_pem).map_err(|err| {
            format!("OS Vault 客户端私钥与本地证书不匹配或已损坏，已中止以防覆盖既有身份: {err}")
        })?;
        scrub_legacy_plaintext_key_file(&legacy_key_path);
        return Ok(identity);
    }

    // 2. Vault explicitly confirmed `Ok(None)`: one-time seamless migration from legacy plaintext
    //    `client_key.pem` -> OS Vault. Fail closed if legacy key exists but cannot be parsed.
    if legacy_key_path.exists() {
        let (Some(uid), Some(cert_pem)) = (existing_uid.as_ref(), existing_cert.as_ref()) else {
            return Err(
                "检测到旧版明文私钥 client_key.pem，但缺少对应的 unique_id 或 client_cert.pem，已中止迁移以防覆盖既有身份"
                    .to_string(),
            );
        };
        let legacy_key_pem = fs::read_to_string(&legacy_key_path)
            .map_err(|err| format!("读取旧版客户端私钥文件失败: {err}"))?;
        let identity =
            ClientIdentity::from_pem(uid.clone(), cert_pem.clone(), legacy_key_pem.clone())
                .map_err(|err| format!("解析旧版客户端私钥或证书失败，已中止迁移以防覆盖: {err}"))?;
        vault
            .set_secret(VAULT_KEY_CLIENT_PRIVATE_KEY, legacy_key_pem.as_bytes())
            .map_err(|err| format!("迁移客户端私钥至 OS Vault 失败: {err}"))?;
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

    // 3. Vault confirmed `Ok(None)` and no legacy plaintext key exists: generate fresh RSA-2048
    //    identity with private key stored ONLY in OS Vault, never disk.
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

/// Loads or generates the persistent desktop `:48191` TLS 1.3 host identity keeping the private
/// key strictly inside the OS [`SecretVault`] (`WindowsDpapiVault` / `MacKeychainVault`) so the
/// host's `:48191` SPKI remains stable across app restarts without writing plaintext keys to disk.
pub(crate) fn load_or_generate_vault_host_bus_identity(
    data_dir: &Path,
    vault: &dyn SecretVault,
) -> Result<linkpulse_core::foundation::DeviceIdentityRef, String> {
    use linkpulse_core::foundation::{
        tls::{generate_self_signed_identity, parse_identity_cert_and_key},
        DeviceIdentityRef,
    };

    fs::create_dir_all(data_dir)
        .map_err(|err| format!("创建主机总线身份目录失败: {err}"))?;

    let cert_path = data_dir.join(HOST_BUS_CERT_FILE);
    let existing_cert = fs::read_to_string(&cert_path).ok();

    let vault_key = vault
        .get_secret(VAULT_KEY_HOST_BUS_PRIVATE_KEY)
        .map_err(|err| {
            format!("读取 OS Vault 主机总线私钥失败（已按 Fail-Closed 中止）: {err}")
        })?;

    if let Some(vault_key_bytes) = vault_key {
        let Some(cert_pem) = existing_cert else {
            return Err(
                "OS Vault 中已存在主机总线私钥，但本地 host_bus_cert.pem 缺失，已中止以防覆盖既有指纹"
                    .to_string(),
            );
        };
        let key_pem = String::from_utf8(vault_key_bytes).map_err(|err| {
            format!("OS Vault 主机总线私钥编码损坏（非有效 UTF-8 PEM）: {err}")
        })?;
        let candidate = DeviceIdentityRef {
            device_id: "linkpulse-host-bus".to_string(),
            spki_sha256: String::new(),
            cert_pem: Some(cert_pem),
            key_pem: Some(key_pem),
        };
        let (_, _, computed_spki) = parse_identity_cert_and_key(&candidate).map_err(|err| {
            format!("OS Vault 主机总线私钥与本地证书不匹配或已损坏: {err}")
        })?;
        return Ok(DeviceIdentityRef {
            spki_sha256: computed_spki,
            ..candidate
        });
    }

    let generated =
        generate_self_signed_identity("linkpulse-host-bus", &["localhost", "127.0.0.1", "::1"])
            .map_err(|err| format!("生成主机总线 TLS 1.3 证书失败: {err}"))?;
    let cert_pem = generated
        .cert_pem
        .as_deref()
        .ok_or_else(|| "生成的主机总线证书缺少 cert_pem".to_string())?;
    let key_pem = generated
        .key_pem
        .as_deref()
        .ok_or_else(|| "生成的主机总线证书缺少 key_pem".to_string())?;

    vault
        .set_secret(VAULT_KEY_HOST_BUS_PRIVATE_KEY, key_pem.as_bytes())
        .map_err(|err| format!("写入主机总线私钥至 OS Vault 失败: {err}"))?;
    write_public_identity_file_atomic(&cert_path, cert_pem.as_bytes())?;

    Ok(generated)
}

const MAX_HOSTED_MEDIA_SESSIONS: usize = 256;

/// Independent host-side active media session tracker record (C13 + N07 + N12).
///
/// Maps an authorized/paired/active hosted `session_id` to `(peer_device_id, peer_spki_sha256,
/// host_client_uuid)` completely independently of whether `send-float` is enabled, visible, or
/// populated, so `SessionGrantRevoked` ALWAYS terminates confirmed hosted media sessions cleanly.
///
/// Security invariants (N07 + N12):
/// - `media_confirmed` is ONLY `true` when this specific `session_id` has positive media ownership
///   proof (explicit confirmed media registration, verified post-pair promotion, or observing the
///   peer transition from disconnected at activation (`baseline_peer_connected == false`) to
///   connected afterwards with no other confirmed session owning the peer).
/// - Unconfirmed or tool-only sessions (`media_confirmed == false`) NEVER call
///   `host_control.disconnect_session` on revocation, protecting both tracked and untracked
///   pre-existing media streams belonging to the same peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostedMediaSessionRecord {
    pub(crate) session_id: Uuid,
    pub(crate) peer_device_id: Option<String>,
    pub(crate) peer_spki_sha256: Option<String>,
    pub(crate) host_client_uuid: Option<String>,
    pub(crate) view_permitted: bool,
    pub(crate) media_confirmed: bool,
    pub(crate) baseline_peer_connected: bool,
    pub(crate) account_id: Option<String>,
    pub(crate) recorded_at: chrono::DateTime<Utc>,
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
    pub(crate) client_lock: Arc<prefs::ClientLockStore>,
    pub(crate) hosted_media_sessions: Arc<Mutex<HashMap<Uuid, HostedMediaSessionRecord>>>,
    pub(crate) host_controlled: Arc<host_controlled::HostControlledTracker>,
    #[allow(dead_code)]
    pub(crate) business: Arc<business_commands::BusinessRuntime>,
    #[cfg(target_os = "macos")]
    pub(crate) mac_screen_recording_settings_opened: Arc<AtomicBool>,
}

impl DesktopState {
    pub(crate) fn effective_close_to_tray(&self) -> Option<bool> {
        tray_lifecycle::effective_close_to_tray_preference(Some(&self.data_dir))
    }

    #[allow(dead_code)]
    pub(crate) fn record_hosted_media_session(
        &self,
        session_id: Uuid,
        peer_device_id: Option<&str>,
        peer_spki_sha256: Option<&str>,
        host_client_uuid: Option<&str>,
        media_confirmed: bool,
        account_id: Option<&str>,
    ) -> bool {
        record_hosted_media_session(
            &self.hosted_media_sessions,
            session_id,
            peer_device_id,
            peer_spki_sha256,
            host_client_uuid,
            media_confirmed,
            account_id,
        )
    }

    #[allow(dead_code)]
    pub(crate) fn hosted_media_session(&self, session_id: Uuid) -> Option<HostedMediaSessionRecord> {
        self.hosted_media_sessions
            .lock()
            .ok()
            .and_then(|guard| guard.get(&session_id).cloned())
    }
}

#[derive(Clone, Serialize)]
struct WolEventPayload {
    target_device_id: String,
    mac_address: String,
}

fn current_authenticated_account_id(engine: &LinkPulseEngine) -> Option<String> {
    let auth = engine.auth_state();
    if auth.authenticated {
        auth.user
            .map(|u| u.user_id)
            .filter(|id| !id.trim().is_empty())
    } else {
        None
    }
}

/// Purges account-bound hosted media records, cached assist bus handles, redeemed assist grants,
/// active send-float overlay, and account-bound tool sessions on logout / account switch /
/// server URL change (N06). Purely local offline LAN media sessions (`account_id == None`) are
/// preserved across account transitions.
#[allow(clippy::too_many_arguments)]
async fn handle_account_identity_transition(
    engine: &LinkPulseEngine,
    streaming: &LiveStreamingController,
    host_control: &dyn HostControlContract,
    hosted_media_sessions: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    business: &business_commands::BusinessRuntime,
    prev_account_id: Option<&str>,
    next_account_id: Option<&str>,
    purge_all_account_entries: bool,
    app_handle: Option<&AppHandle>,
) {
    let reason = "账号身份已变更或退出登录，已自动清理旧账号会话与缓存";
    let trust_store = engine.trust_store();

    // 1. Purge account-bound hosted media session records (preserving offline LAN `account_id: None`).
    let removed_hosted = purge_account_bound_hosted_media_sessions(
        hosted_media_sessions,
        prev_account_id,
        purge_all_account_entries,
    );
    for rec in removed_hosted {
        let spki = rec.peer_spki_sha256.as_deref().unwrap_or("");
        let _ = linkpulse_core::foundation::SessionAuthority::revoke_session(
            engine.session_authority().as_ref(),
            rec.session_id,
            spki,
            reason,
        )
        .await;
        if rec.media_confirmed {
            if let Some(peer_uuid) =
                resolve_hosted_client_uuid_for_record(&rec, &trust_store, host_control).await
            {
                if !has_other_confirmed_media_session_for_peer(
                    hosted_media_sessions,
                    rec.session_id,
                    rec.peer_spki_sha256.as_deref(),
                    Some(&peer_uuid),
                ) {
                    let _ = host_control.disconnect_session(Some(&peer_uuid)).await;
                }
            }
        }
    }

    // 2. Tear down any active host send-float overlay so old-account drop context never lingers.
    business.send_float.on_account_identity_changed(app_handle);

    // 3. Synchronize account identity across BOTH `DesktopAssistManager` and
    //    `LiveStreamingController` FIRST (dropping prior-account cached `AuthorizedBusHandle`s
    //    and collecting BOTH primary assist `session_id`s AND secondary `bus_session_id`s, N06).
    let mut sids_to_close: Vec<(Uuid, Option<String>)> = Vec::new();
    let push_sid = |list: &mut Vec<(Uuid, Option<String>)>, sid: Uuid, spki: Option<String>| {
        if sid.is_nil() {
            return;
        }
        if let Some(existing) = list.iter_mut().find(|(s, _)| *s == sid) {
            if existing.1.is_none() && spki.is_some() {
                existing.1 = spki;
            }
        } else {
            list.push((sid, spki));
        }
    };

    for sid in business.assist.sync_account_identity(next_account_id) {
        push_sid(&mut sids_to_close, sid, None);
    }
    streaming.sync_account_identity(next_account_id);

    if purge_all_account_entries {
        for sid in business.assist.drain_all_cached_bus_handles() {
            push_sid(&mut sids_to_close, sid, None);
        }
    }

    // 4. Drain remaining cached redeemed/consumed assist grants and collect primary + ALL
    //    secondary `bus_session_id`s so every open tool stream and transfer is terminated (N06).
    let far_future = Utc::now() + chrono::Duration::days(3650);
    for exp in business.assist.reap_expired(far_future) {
        streaming.remove_redeemed_assist_grant(exp.assist_id, exp.session_id);
        if let Some(sid) = exp.session_id {
            push_sid(&mut sids_to_close, sid, exp.controller_spki_sha256.clone());
        }
        for sec_sid in &exp.secondary_bus_session_ids {
            push_sid(
                &mut sids_to_close,
                *sec_sid,
                exp.controller_spki_sha256.clone(),
            );
        }
        if let Some(sec_sid) = exp.secondary_bus_session_id {
            push_sid(&mut sids_to_close, sec_sid, exp.controller_spki_sha256);
        }
    }
    for resp in streaming.reap_expired_redeemed_assist_grants(far_future) {
        streaming.remove_redeemed_assist_grant(resp.assist_id, Some(resp.grant.session_id));
        push_sid(
            &mut sids_to_close,
            resp.grant.session_id,
            resp.grant.controller_spki_sha256,
        );
    }

    let mut idx = 0;
    while idx < sids_to_close.len() {
        let (sid, spki) = sids_to_close[idx].clone();
        idx += 1;
        for secondary in business.assist.remove_all_cached_assist_bus_handles(sid) {
            push_sid(&mut sids_to_close, secondary, spki.clone());
        }
        business.terminals.close_sessions_for_bus_session(sid).await;
        business.port_forwards.shutdown_for_bus_session(sid).await;
        business.clipboard.close_for_bus_session(sid);
        business
            .transfers
            .clear_active_window_drop_context_if_session(sid);
        business.transfers.cancel_for_session(sid, reason);
        let _ = linkpulse_core::foundation::SessionAuthority::revoke_session(
            engine.session_authority().as_ref(),
            sid,
            spki.as_deref().unwrap_or(""),
            reason,
        )
        .await;
    }
}

#[tauri::command]
fn get_auth_state(state: State<'_, DesktopState>) -> AuthSessionState {
    state.engine.auth_state()
}

#[tauri::command]
async fn set_server_url(
    server_url: String,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<AuthSessionState, String> {
    state.client_lock.require_unlocked()?;
    let prev_auth = state.engine.auth_state();
    let prev_account_id = if prev_auth.authenticated {
        prev_auth.user.map(|u| u.user_id)
    } else {
        None
    };

    let updated = state
        .engine
        .set_server_url(server_url)
        .await
        .map_err(|err| err.to_string())?;
    let next_account_id = if updated.authenticated {
        updated.user.as_ref().map(|u| u.user_id.clone())
    } else {
        None
    };

    if prev_auth.server_url != updated.server_url
        || prev_account_id != next_account_id
        || !updated.authenticated
    {
        state.streaming.stop_session().await;
        handle_account_identity_transition(
            &state.engine,
            &state.streaming,
            state.host_control.as_ref(),
            &state.hosted_media_sessions,
            &state.business,
            prev_account_id.as_deref(),
            next_account_id.as_deref(),
            true,
            Some(&app_handle),
        )
        .await;
    }

    Ok(updated)
}

#[tauri::command]
async fn register_account(
    account: String,
    password: String,
    display_name: Option<String>,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<AuthResponse, String> {
    state.client_lock.require_unlocked()?;
    let prev_account_id = current_authenticated_account_id(&state.engine);
    let auth = state
        .engine
        .register(account, password, display_name)
        .await
        .map_err(|err| err.to_string())?;
    let next_account_id = Some(auth.user.user_id.clone());

    if prev_account_id != next_account_id {
        if prev_account_id.is_some() {
            state.streaming.stop_session().await;
        }
        handle_account_identity_transition(
            &state.engine,
            &state.streaming,
            state.host_control.as_ref(),
            &state.hosted_media_sessions,
            &state.business,
            prev_account_id.as_deref(),
            next_account_id.as_deref(),
            true,
            Some(&app_handle),
        )
        .await;
    }

    Ok(auth)
}

#[tauri::command]
async fn login_account(
    account: String,
    password: String,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<AuthResponse, String> {
    state.client_lock.require_unlocked()?;
    let prev_account_id = current_authenticated_account_id(&state.engine);
    let auth = state
        .engine
        .login(account, password)
        .await
        .map_err(|err| err.to_string())?;
    let next_account_id = Some(auth.user.user_id.clone());

    if prev_account_id != next_account_id {
        if prev_account_id.is_some() {
            state.streaming.stop_session().await;
        }
        handle_account_identity_transition(
            &state.engine,
            &state.streaming,
            state.host_control.as_ref(),
            &state.hosted_media_sessions,
            &state.business,
            prev_account_id.as_deref(),
            next_account_id.as_deref(),
            true,
            Some(&app_handle),
        )
        .await;
    }

    Ok(auth)
}

#[tauri::command]
async fn logout_account(
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.client_lock.require_unlocked()?;
    let prev_account_id = current_authenticated_account_id(&state.engine);
    state.streaming.stop_session().await;
    handle_account_identity_transition(
        &state.engine,
        &state.streaming,
        state.host_control.as_ref(),
        &state.hosted_media_sessions,
        &state.business,
        prev_account_id.as_deref(),
        None,
        true,
        Some(&app_handle),
    )
    .await;
    state.engine.logout().await.map_err(|err| err.to_string())
}

#[tauri::command]
async fn create_qr_login(
    state: State<'_, DesktopState>,
) -> Result<QrSessionCreateResponse, String> {
    state.client_lock.require_unlocked()?;
    state
        .engine
        .create_qr_login()
        .await
        .map_err(|err| err.to_string())
}

#[tauri::command]
async fn poll_qr_login(
    qr_id: String,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<QrSessionStatusResponse, String> {
    state.client_lock.require_unlocked()?;
    let prev_account_id = current_authenticated_account_id(&state.engine);
    let status = state
        .engine
        .poll_qr_login(&qr_id)
        .await
        .map_err(|err| err.to_string())?;
    let next_account_id = current_authenticated_account_id(&state.engine);
    if prev_account_id != next_account_id {
        if prev_account_id.is_some() {
            state.streaming.stop_session().await;
        }
        handle_account_identity_transition(
            &state.engine,
            &state.streaming,
            state.host_control.as_ref(),
            &state.hosted_media_sessions,
            &state.business,
            prev_account_id.as_deref(),
            next_account_id.as_deref(),
            true,
            Some(&app_handle),
        )
        .await;
    }
    Ok(status)
}

#[tauri::command]
async fn confirm_qr_login(
    qr_id: String,
    state: State<'_, DesktopState>,
) -> Result<QrSessionConfirmResponse, String> {
    state.client_lock.require_unlocked()?;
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
    state.client_lock.require_unlocked()?;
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

/// Single authoritative host-status reconciliation & broadcast entrypoint shared across all
/// commands, background probes, tray disconnects, macOS callbacks, and `EngineEvent` handlers.
///
/// Serializes emissions via `host_controlled.lock_emit()` and enforces monotonic sample
/// generations so older in-flight probes can never resurrect cleared/newer controlled state.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn reconcile_and_broadcast_host_status_opt(
    app_handle: &AppHandle,
    engine: Option<&LinkPulseEngine>,
    trust_store: Option<&TrustStore>,
    host_controlled: &Arc<host_controlled::HostControlledTracker>,
    raw_status: HostRuntimeStatus,
    clients: Option<&[PairedEngineClient]>,
    sample_gen: u64,
    apply_to_engine: bool,
    force_emit: bool,
) -> Option<HostRuntimeStatus> {
    let _emit_guard = host_controlled.lock_emit().await;
    let diff = host_controlled.reconcile_with_generation(
        sample_gen,
        raw_status,
        clients,
        trust_store,
        Utc::now().timestamp_millis(),
    )?;
    if apply_to_engine && (diff.engine_sync_needed || force_emit) {
        if let Some(eng) = engine {
            let _ = eng.apply_host_runtime_status(&diff.effective_status);
            host_controlled.mark_engine_synced(&diff.effective_status);
        }
    }
    if diff.status_changed || diff.controlled_changed || force_emit {
        let _ = app_handle.emit("linkpulse://host-runtime-status", &diff.effective_status);
        host_controlled::sync_host_controlled_ui(app_handle, host_controlled, &diff);
    }
    Some(diff.effective_status)
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn reconcile_and_broadcast_host_status(
    app_handle: &AppHandle,
    engine: &LinkPulseEngine,
    trust_store: &TrustStore,
    host_controlled: &Arc<host_controlled::HostControlledTracker>,
    raw_status: HostRuntimeStatus,
    clients: Option<&[PairedEngineClient]>,
    sample_gen: u64,
    apply_to_engine: bool,
    force_emit: bool,
) -> Option<HostRuntimeStatus> {
    reconcile_and_broadcast_host_status_opt(
        app_handle,
        Some(engine),
        Some(trust_store),
        host_controlled,
        raw_status,
        clients,
        sample_gen,
        apply_to_engine,
        force_emit,
    )
    .await
}

async fn clear_host_controlled_and_notify(
    app_handle: &AppHandle,
    host_controlled: &Arc<host_controlled::HostControlledTracker>,
) {
    let _emit_guard = host_controlled.lock_emit().await;
    let cleared = host_controlled.clear();
    host_controlled::destroy_host_controlled_window(app_handle);
    tray_lifecycle::update_tray_controlled_status(app_handle, 0);
    let _ = app_handle.emit(host_controlled::HOST_CONTROLLED_EVENT_NAME, &cleared);
}

#[tauri::command]
async fn set_allow_remote(
    allow: bool,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<LocalHostState, String> {
    state.client_lock.require_unlocked()?;
    let sample_gen = state.host_controlled.begin_generation();
    match apply_allow_remote_change(&state.engine, allow).await {
        Ok((updated, status)) => {
            if !allow {
                clear_hosted_media_sessions(&state.hosted_media_sessions);
                state
                    .business
                    .send_float
                    .on_session_ended_or_revoked(false, Some(&app_handle));
                clear_host_controlled_and_notify(&app_handle, &state.host_controlled).await;
                let post_clear_gen = state.host_controlled.begin_generation();
                let latest = state.host_control.status().await.ok().or(status);
                if let Some(st) = latest {
                    let clients: Option<&[PairedEngineClient]> =
                        if !st.allow_remote || !st.engine_running {
                            Some(&[])
                        } else {
                            None
                        };
                    let _ = reconcile_and_broadcast_host_status(
                        &app_handle,
                        &state.engine,
                        &state.trust_store,
                        &state.host_controlled,
                        st,
                        clients,
                        post_clear_gen,
                        true,
                        true,
                    )
                    .await;
                }
            } else if let Some(status) = status {
                let _ = reconcile_and_broadcast_host_status(
                    &app_handle,
                    &state.engine,
                    &state.trust_store,
                    &state.host_controlled,
                    status,
                    None,
                    sample_gen,
                    true,
                    true,
                )
                .await;
            }
            Ok(updated)
        }
        Err(err) => {
            tracing::warn!(allow, error = %err, "set_allow_remote failed");
            let sample_gen = state.host_controlled.begin_generation();
            if let Ok(status) = state.host_control.status().await {
                let _ = reconcile_and_broadcast_host_status(
                    &app_handle,
                    &state.engine,
                    &state.trust_store,
                    &state.host_controlled,
                    status,
                    None,
                    sample_gen,
                    true,
                    true,
                )
                .await;
            }
            let current = state.engine.local_host_state();
            let _ = app_handle.emit("linkpulse://host-state-updated", &current);
            Err(err)
        }
    }
}

async fn fetch_and_reconcile_host_status_inner(
    host_control: &dyn HostControlContract,
    hosted_media_sessions: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    trust_store: &TrustStore,
    host_controlled: &Arc<host_controlled::HostControlledTracker>,
    engine: Option<&LinkPulseEngine>,
    app_handle: Option<&AppHandle>,
) -> Result<HostRuntimeStatus, String> {
    let sample_gen = host_controlled.begin_generation();
    let status = host_control
        .status()
        .await
        .map_err(|err| err.to_string())?;
    let tracked_active = host_controlled.current_active_sessions();
    let should_query_clients =
        status.allow_remote && status.engine_running && (status.active_sessions > 0 || tracked_active > 0);
    let prefetched_clients = if should_query_clients {
        host_control.list_clients().await.ok()
    } else if !status.allow_remote || !status.engine_running {
        Some(Vec::new())
    } else {
        None
    };

    // C13: Reconcile any pending unconfirmed view assist grants against live host clients on
    // ordinary status reads as well (reusing already-fetched clients when available; zero extra
    // IPC when idle with no pending grants).
    if status.engine_running {
        let _ = reconcile_pending_hosted_media_sessions(
            host_control,
            hosted_media_sessions,
            prefetched_clients.as_deref(),
        )
        .await;
    }

    if let (Some(app), Some(eng)) = (app_handle, engine) {
        let effective = match reconcile_and_broadcast_host_status(
            app,
            eng,
            trust_store,
            host_controlled,
            status.clone(),
            prefetched_clients.as_deref(),
            sample_gen,
            true,
            false,
        )
        .await
        {
            Some(effective) => effective,
            None => host_controlled.latest_effective_status_or_clamped(status),
        };
        return Ok(effective);
    }

    let _emit_guard = host_controlled.lock_emit().await;
    let effective = match host_controlled.reconcile_with_generation(
        sample_gen,
        status.clone(),
        prefetched_clients.as_deref(),
        Some(trust_store),
        Utc::now().timestamp_millis(),
    ) {
        Some(diff) => diff.effective_status,
        None => host_controlled.latest_effective_status_or_clamped(status),
    };
    Ok(effective)
}

#[tauri::command]
async fn get_host_status(
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<HostRuntimeStatus, String> {
    fetch_and_reconcile_host_status_inner(
        state.host_control.as_ref(),
        state.hosted_media_sessions.as_ref(),
        &state.trust_store,
        &state.host_controlled,
        Some(&state.engine),
        Some(&app_handle),
    )
    .await
}

#[tauri::command]
fn get_host_controlled_state(
    state: State<'_, DesktopState>,
) -> host_controlled::HostControlledSnapshot {
    state.host_controlled.current_snapshot()
}

#[tauri::command]
async fn recheck_host(
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<HostRuntimeStatus, String> {
    state.client_lock.require_unlocked()?;
    let allow = state.engine.local_host_state().allow_remote;
    let sample_gen = state.host_controlled.begin_generation();
    let status = state
        .host_control
        .probe(allow)
        .await
        .map_err(|err| err.to_string())?;
    let clients = if status.allow_remote && status.engine_running {
        state.host_control.list_clients().await.ok()
    } else {
        Some(Vec::new())
    };
    let effective = match reconcile_and_broadcast_host_status(
        &app_handle,
        &state.engine,
        &state.trust_store,
        &state.host_controlled,
        status.clone(),
        clients.as_deref(),
        sample_gen,
        true,
        true,
    )
    .await
    {
        Some(effective) => effective,
        None => state
            .host_controlled
            .latest_effective_status_or_clamped(status),
    };
    Ok(effective)
}

#[tauri::command]
async fn list_trusted_clients(
    state: State<'_, DesktopState>,
) -> Result<Vec<PairedEngineClient>, String> {
    state.client_lock.require_unlocked()?;
    match state.host_control.list_clients().await {
        Ok(clients) => {
            // C13: Reuse the already-fetched client list to confirm any single unambiguous
            // pending hosted media session without extra host_control IPC.
            let _ = reconcile_pending_hosted_media_sessions(
                state.host_control.as_ref(),
                state.hosted_media_sessions.as_ref(),
                Some(&clients),
            )
            .await;
            Ok(clients)
        }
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
    state.client_lock.require_unlocked()?;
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
    disable_remote_requested: bool,
}

/// Atomic fail-closed revocation pipeline:
/// 1. Cancels and blocks associated active/pending desktop sessions FIRST.
/// 2. Purges all matching controller records via `TrustStore::remove_controller_by_spki()`,
///    recording any persistence error WITHOUT returning early.
/// 3. Disconnects active media session on the host engine.
/// 4. Revokes the client certificate on the host engine.
/// 5. If EITHER engine revocation OR TrustStore persistence failed, IMMEDIATELY invokes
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
            disable_remote_requested: false,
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

    // Step 1: Cancel & block associated active or in-flight sessions FIRST so traffic halts
    // immediately even if TrustStore disk persistence later fails.
    if let Some(stream_ctrl) = streaming {
        let _ = stream_ctrl
            .stop_session_if_matching_peer(&matched_device_ids, &matched_spkis)
            .await;
    }

    // Step 2: Purge local TrustStore, recording any persistence failure WITHOUT returning early
    // so disconnect_session, revoke_client, and Fail-Closed isolate_engine ALWAYS execute.
    let mut trust_store_errors: Vec<String> = Vec::new();
    for spki in &matched_spkis {
        if let Err(err) = trust_store.remove_controller_by_spki(spki) {
            tracing::error!(
                %spki,
                error = %err,
                "Failed to persist TrustStore controller removal during revoke; continuing to disconnect/revoke/isolate fail-closed"
            );
            trust_store_errors.push(format!("spki={spki}: {err}"));
        }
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

    // Step 4: Revoke engine client certificate.
    let revoke_err = host_control
        .revoke_client(&resolved_engine_uuid)
        .await
        .err()
        .map(|err| err.to_string());

    // Step 5: Fail-Closed isolation on EITHER engine revocation failure OR TrustStore write failure!
    if revoke_err.is_some() || !trust_store_errors.is_empty() {
        let mut reason_parts: Vec<String> = Vec::new();
        let mut user_parts: Vec<String> = Vec::new();
        if let Some(ref err) = revoke_err {
            reason_parts.push(format!("revoke_client({resolved_engine_uuid}) failed: {err}"));
            user_parts.push(format!("撤销被控引擎客户端证书失败（{err}）"));
        }
        if !trust_store_errors.is_empty() {
            let joined = trust_store_errors.join("; ");
            reason_parts.push(format!("TrustStore persistence failed: {joined}"));
            user_parts.push(format!("本地信任库撤权持久化失败（{joined}）"));
        }
        let iso_reason = reason_parts.join("; ");
        let failure_summary = user_parts.join("；");

        tracing::error!(
            uuid = %resolved_engine_uuid,
            reason = %iso_reason,
            "Revocation pipeline encountered critical failure; triggering fail-closed isolate_engine()"
        );
        match host_control.isolate_engine(&iso_reason).await {
            Ok(mut isolated_status) => {
                isolated_status.degradation =
                    Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure);
                return Err(RevokeAtomicFailure {
                    message: format!(
                        "{failure_summary}；已立即触发 Fail-Closed 隔离并停止被控引擎以阻断未授权直连"
                    ),
                    isolated_status: Some(isolated_status),
                    disable_remote_requested: true,
                });
            }
            Err(iso_err) => {
                return Err(RevokeAtomicFailure {
                    message: format!(
                        "{failure_summary}，且 Fail-Closed 引擎隔离亦失败（{iso_err}），请立即手动停止本机被控服务"
                    ),
                    isolated_status: None,
                    disable_remote_requested: true,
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
    state.client_lock.require_unlocked()?;
    let trimmed_uuid = uuid.trim();
    let float_gate = state.business.send_float.gate_state();
    let float_matches = float_gate.active_peer_id.as_deref() == Some(trimmed_uuid)
        || float_gate.session_id.is_some_and(|sid| {
            hosted_media_session_matches_peer(&state.hosted_media_sessions, sid, trimmed_uuid)
        });
    if float_matches {
        state
            .business
            .send_float
            .on_session_ended_or_revoked(true, Some(&app_handle));
    }
    remove_hosted_media_sessions_for_peer(&state.hosted_media_sessions, trimmed_uuid);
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
            if failure.disable_remote_requested {
                let _ = state.engine.set_allow_remote(false).await;
            }
            let isolated_stopped = failure
                .isolated_status
                .as_ref()
                .is_some_and(|st| !st.allow_remote || !st.engine_running);
            // Only clear the controlled indicator immediately when engine isolation actually
            // confirmed shutdown; otherwise preserve the indicator until a live status sample
            // confirms inactivity.
            if isolated_stopped {
                clear_host_controlled_and_notify(&app_handle, &state.host_controlled).await;
            }
            if failure.disable_remote_requested || failure.isolated_status.is_some() {
                let expected_degradation = failure
                    .isolated_status
                    .as_ref()
                    .and_then(|st| st.degradation);
                // Always allocate `sample_gen` right before sampling live status rather than
                // stamping a post-clear generation onto the older `failure.isolated_status`.
                let sample_gen = state.host_controlled.begin_generation();
                if let Ok(mut live_status) = state.host_control.status().await {
                    let live_stopped = !live_status.allow_remote || !live_status.engine_running;
                    if live_stopped && live_status.degradation.is_none() {
                        live_status.degradation = expected_degradation;
                    }
                    let live_clients = if live_stopped {
                        Some(Vec::new())
                    } else {
                        state.host_control.list_clients().await.ok()
                    };
                    let _ = reconcile_and_broadcast_host_status(
                        &app_handle,
                        &state.engine,
                        &state.trust_store,
                        &state.host_controlled,
                        live_status,
                        live_clients.as_deref(),
                        sample_gen,
                        true,
                        true,
                    )
                    .await;
                }
            }
            let _ = app_handle.emit("linkpulse://host-notice", &failure.message);
            Err(failure.message)
        }
    }
}

#[tauri::command]
async fn disconnect_host_session(
    uuid: Option<String>,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.client_lock.require_unlocked()?;
    state
        .host_control
        .disconnect_session(uuid.as_deref())
        .await
        .map_err(|err| err.to_string())?;
    match uuid.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(target) => {
            let float_gate = state.business.send_float.gate_state();
            let float_matches = float_gate.active_peer_id.as_deref() == Some(target)
                || float_gate.session_id.is_some_and(|sid| {
                    hosted_media_session_matches_peer(&state.hosted_media_sessions, sid, target)
                });
            remove_hosted_media_sessions_for_peer(&state.hosted_media_sessions, target);
            if float_matches {
                state
                    .business
                    .send_float
                    .on_session_ended_or_revoked(false, Some(&app_handle));
            }
        }
        None => {
            clear_hosted_media_sessions(&state.hosted_media_sessions);
            state
                .business
                .send_float
                .on_session_ended_or_revoked(false, Some(&app_handle));
        }
    }

    // Immediately reconcile live controlled-host state, floating bar, tray tooltip, and UI events
    // so clicking "断开" / "断开所有远控" reflects instantly without waiting for the 2s monitor tick.
    if uuid.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_none() {
        clear_host_controlled_and_notify(&app_handle, &state.host_controlled).await;
    }
    let sample_gen = state.host_controlled.begin_generation();
    if let Ok(status) = state.host_control.status().await {
        let clients = if status.allow_remote && status.engine_running {
            state.host_control.list_clients().await.ok()
        } else {
            Some(Vec::new())
        };
        let _ = reconcile_and_broadcast_host_status(
            &app_handle,
            &state.engine,
            &state.trust_store,
            &state.host_controlled,
            status,
            clients.as_deref(),
            sample_gen,
            true,
            true,
        )
        .await;
    }
    Ok(())
}

#[tauri::command]
async fn send_host_sas(state: State<'_, DesktopState>) -> Result<(), String> {
    state.client_lock.require_unlocked()?;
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
    state.client_lock.require_unlocked()?;
    state
        .host_control
        .open_permission_settings(kind)
        .await
        .map_err(|err| err.to_string())?;
    #[cfg(target_os = "macos")]
    if matches!(
        kind,
        PermissionKind::ScreenRecording | PermissionKind::SystemAudio
    ) {
        state
            .mac_screen_recording_settings_opened
            .store(true, Ordering::Release);
    }
    Ok(())
}

#[tauri::command]
async fn get_mac_permission_status(
    state: State<'_, DesktopState>,
) -> Result<MacPermissionStatus, String> {
    #[cfg(target_os = "macos")]
    {
        let settings_opened = state
            .mac_screen_recording_settings_opened
            .load(Ordering::Acquire);
        tokio::task::spawn_blocking(move || {
            linkpulse_host_mac::probe_mac_permission_status(settings_opened)
        })
        .await
        .map_err(|err| format!("probe macOS permissions failed: {err}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = state;
        Ok(MacPermissionStatus::non_macos())
    }
}

#[tauri::command]
async fn request_mac_permissions(
    kinds: Option<Vec<PermissionKind>>,
    open_settings: Option<bool>,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<MacPermissionStatus, String> {
    state.client_lock.require_unlocked()?;
    #[cfg(target_os = "macos")]
    {
        let req_kinds = kinds.unwrap_or_default();
        let should_open = open_settings.unwrap_or(false);
        let previously_opened = state
            .mac_screen_recording_settings_opened
            .load(Ordering::Acquire);

        let (status, sc_settings_opened) = tokio::task::spawn_blocking(move || {
            linkpulse_host_mac::request_mac_permissions(
                &req_kinds,
                should_open,
                previously_opened,
            )
        })
        .await
        .map_err(|err| format!("request macOS permissions failed: {err}"))?;

        if sc_settings_opened {
            state
                .mac_screen_recording_settings_opened
                .store(true, Ordering::Release);
        }

        if state.engine.local_host_state().allow_remote {
            let sample_gen = state.host_controlled.begin_generation();
            if let Ok(runtime_status) = state.host_control.probe(true).await {
                let clients = if runtime_status.allow_remote && runtime_status.engine_running {
                    state.host_control.list_clients().await.ok()
                } else {
                    Some(Vec::new())
                };
                let _ = reconcile_and_broadcast_host_status(
                    &app_handle,
                    &state.engine,
                    &state.trust_store,
                    &state.host_controlled,
                    runtime_status,
                    clients.as_deref(),
                    sample_gen,
                    true,
                    true,
                )
                .await;
            }
        }
        Ok(status)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (kinds, open_settings, app_handle, state);
        Ok(MacPermissionStatus::non_macos())
    }
}

#[tauri::command]
async fn relaunch_app(app_handle: AppHandle, state: State<'_, DesktopState>) -> Result<(), String> {
    state.client_lock.require_unlocked()?;
    tray_lifecycle::trigger_graceful_restart(&app_handle).await;
    Ok(())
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
    state.client_lock.require_unlocked()?;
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
    state.client_lock.require_unlocked()?;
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
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<LanTrustCodeTicket, String> {
    state.client_lock.require_unlocked()?;
    let local = state.engine.local_host_state();
    if !local.allow_remote {
        return Err("请先开启「允许本机被远程」后再生成局域网信任配对码".to_string());
    }

    // Refresh host runtime status first through the generation-guarded reconciler so the QR URI
    // carries the live engine SPKI fingerprint. Engine sync happens strictly inside `lock_emit()`
    // via `diff.engine_sync_needed` so concurrent disconnects cannot be overwritten out-of-lock.
    let sample_gen = state.host_controlled.begin_generation();
    if let Ok(status) = state.host_control.status().await {
        let clients: Option<&[PairedEngineClient]> =
            if !status.allow_remote || !status.engine_running {
                Some(&[])
            } else {
                None
            };
        let _ = reconcile_and_broadcast_host_status(
            &app_handle,
            &state.engine,
            &state.trust_store,
            &state.host_controlled,
            status,
            clients,
            sample_gen,
            true,
            false,
        )
        .await;
    }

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
        return Err(format!("主机证书指纹长度或字符无效（要求完整 64 位 hex）: {raw}"));
    }
    Ok(norm)
}

/// Resolves and strictly validates the **complete 64-hex SPKI SHA-256 fingerprint prior** required
/// before opening a TLS 1.3 + ALPN `h2` connection to redeem a 6-digit trust code.
///
/// Security invariant (Critical #1):
/// - Rejects missing SPKI priors and rejects truncated SPKI prefixes (< 64 hex chars).
/// - If both QR `fp` and a local `TrustStore` pinned SPKI exist, they MUST match identically.
fn resolve_pinned_spki_for_redeem(
    expected_qr_spki: Option<&str>,
    pinned_trust_spki: Option<&str>,
) -> Result<String, String> {
    let qr_norm = match expected_qr_spki.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(normalize_full_spki(raw).map_err(|_| {
            "配对二维码中的主机证书指纹不完整或格式无效（必须为完整 64 位 spki-<64hex> 指纹），已拒绝发送信任码"
                .to_string()
        })?),
        None => None,
    };

    let pinned_norm = match pinned_trust_spki.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(normalize_full_spki(raw)?),
        None => None,
    };

    match (qr_norm, pinned_norm) {
        (Some(qr), Some(pinned)) => {
            if qr != pinned {
                return Err(
                    "配对二维码中的主机证书指纹与本地已固定信任记录不一致，疑似中间人攻击，已中止兑换信任码"
                        .to_string(),
                );
            }
            Ok(qr)
        }
        (Some(qr), None) => Ok(qr),
        (None, Some(pinned)) => Ok(pinned),
        (None, None) => Err(
            "首次局域网配对必须携带完整的 64 位主机证书 SPKI 指纹（请扫描或粘贴完整 linkpulse://pair 二维码），未校验 TLS 指纹前禁止发送 6 位信任码"
                .to_string(),
        ),
    }
}

/// Cryptographically validates full 64-hex target host SPKI identity before redeeming a 6-digit
/// trust code (strictly rejecting truncated prefixes, missing priors, or banner/TLS mismatches).
#[cfg_attr(not(test), allow(dead_code))]
fn verify_host_fingerprint_before_redeem(
    expected_qr_spki: Option<&str>,
    pinned_trust_spki: Option<&str>,
    banner_spki: &str,
    probed_tls_spki: &str,
) -> Result<String, String> {
    let expected_prior = resolve_pinned_spki_for_redeem(expected_qr_spki, pinned_trust_spki)?;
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

    if norm_probed != expected_prior {
        return Err(
            "目标主机 TLS 证书指纹与预期 64 位 SPKI 指纹先验不匹配，已中止配对（未发送 6 位信任码）"
                .to_string(),
        );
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

fn lookup_existing_pinned_spki_for_redeem(
    trust_store: &TrustStore,
    parsed: &ParsedPairInput,
) -> Option<String> {
    if let Some(ref host_id) = parsed.host_device_id {
        if let Some(rec) = trust_store.get_host(host_id) {
            if !rec.spki_sha256.trim().is_empty() {
                return Some(rec.spki_sha256);
            }
        }
    }
    let matches: Vec<String> = trust_store
        .list_hosts()
        .into_iter()
        .filter(|h| {
            h.last_known_addr.as_deref().is_some_and(|addr| {
                split_host_and_port(addr, DEFAULT_LINKPULSE_LAN_CTRL_PORT)
                    .0
                    .eq_ignore_ascii_case(&parsed.host)
            }) && !h.spki_sha256.trim().is_empty()
        })
        .map(|h| h.spki_sha256)
        .collect();
    if matches.len() == 1 {
        return matches.into_iter().next();
    }
    None
}

struct PinnedLanRedeemOutcome {
    parsed: ParsedPairInput,
    bus_spki_sha256: String,
    expected_media_spki_sha256: String,
    host_os: DeviceOs,
    redeemed: linkpulse_proto::LanRedeemResponse,
}

async fn execute_pinned_lan_redeem(
    target_addr: Option<&str>,
    code: &str,
    trust_store: &TrustStore,
    local_device_id: &str,
    local_device_name: &str,
    identity: &ClientIdentity,
) -> Result<PinnedLanRedeemOutcome, String> {
    let parsed = parse_pair_input(target_addr, code)?;
    let cert_pem = identity.cert_pem().to_string();
    let client_spki = identity
        .spki_sha256()
        .map_err(|err| format!("计算本机证书指纹失败: {err}"))?;

    let existing_pinned_spki = lookup_existing_pinned_spki_for_redeem(trust_store, &parsed);
    let expected_spki = resolve_pinned_spki_for_redeem(
        parsed.expected_spki.as_deref(),
        existing_pinned_spki.as_deref(),
    )?;

    // Security invariant (Critical #1): verify the pairing server's TLS 1.3 + ALPN `h2`
    // certificate SPKI in constant time BEFORE transmitting a single byte of the 6-digit trust code.
    // Never fall back to plaintext HTTP `fetch_lan_host_banner` or `redeem_lan_trust_code`.
    let banner = fetch_lan_host_banner_pinned(&parsed.host, parsed.lan_ctrl_port, &expected_spki)
        .await
        .map_err(|err| {
            format!("通过 TLS 1.3 指纹先验获取目标主机配对信息失败（未发送信任码）: {err}")
        })?;

    if let Some(existing) = trust_store.get_host(&banner.device_id) {
        if !existing.spki_sha256.trim().is_empty() {
            let norm_existing = normalize_full_spki(&existing.spki_sha256)?;
            if norm_existing != expected_spki {
                return Err(
                    "目标主机 TLS 证书指纹与本地已固定信任记录不匹配，已中止兑换信任码（未发送 6 位信任码）"
                        .to_string(),
                );
            }
        }
    }

    let expected_media_spki_sha256 = match banner
        .capabilities
        .media_spki_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => normalize_full_spki(raw)
            .map_err(|_| "目标主机媒体通道 SPKI 证书指纹格式无效，已中止配对".to_string())?,
        None => expected_spki.clone(),
    };

    let req_body = LanRedeemRequest {
        code: parsed.code.clone(),
        client_device_id: local_device_id.to_string(),
        client_name: local_device_name.to_string(),
        client_os: current_device_os(),
        client_spki_sha256: client_spki,
        client_cert_pem: cert_pem,
        account_assertion: None,
    };

    let redeemed = redeem_lan_trust_code_pinned(
        &parsed.host,
        parsed.lan_ctrl_port,
        &expected_spki,
        &req_body,
    )
    .await
    .map_err(|err| err.to_string())?;

    let redeemed_spki = normalize_full_spki(&redeemed.host_spki_sha256)
        .map_err(|_| "配对响应返回的证书指纹格式无效，已中止配对".to_string())?;
    if redeemed_spki != expected_spki {
        return Err(
            "配对兑换响应的主机证书指纹与 TLS 1.3 握手先验指纹不一致，已中止配对以防中间人攻击"
                .to_string(),
        );
    }

    if let Some(existing) = trust_store.get_host(&redeemed.host_device_id) {
        if !existing.spki_sha256.trim().is_empty() {
            let norm_existing = normalize_full_spki(&existing.spki_sha256)?;
            if norm_existing != expected_spki {
                return Err(
                    "目标设备 ID 对应的本地已固定信任指纹与本次配对指纹不一致，已中止配对"
                        .to_string(),
                );
            }
        }
    }

    Ok(PinnedLanRedeemOutcome {
        parsed,
        bus_spki_sha256: expected_spki,
        expected_media_spki_sha256,
        host_os: banner.os,
        redeemed,
    })
}

#[tauri::command]
async fn redeem_lan_pair_code(
    target_addr: Option<String>,
    code: String,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<TrustedHostRecord, String> {
    state.client_lock.require_unlocked()?;
    let local = state.engine.local_host_state();
    let identity = state.streaming.client_identity();
    let client_spki = identity
        .spki_sha256()
        .map_err(|err| format!("计算本机证书指纹失败: {err}"))?;

    let outcome = execute_pinned_lan_redeem(
        target_addr.as_deref(),
        &code,
        &state.trust_store,
        &local.device_id,
        &local.device_name,
        identity.as_ref(),
    )
    .await?;

    // Unseal the one-time OTP envelope using production RSA-OAEP-SHA256 + AES-256-GCM
    // (strictly rejecting weak legacy algorithms) and execute real mTLS pairing.
    let otp_context = redeem_envelope_context(&outcome.parsed.code, &outcome.bus_spki_sha256);
    let otp_payload = RsaOaepOtpCipher::new(Arc::clone(&identity))
        .open(&outcome.redeemed.otp_envelope, &client_spki, &otp_context)
        .map_err(|err| format!("解密局域网配对凭据失败: {err}"))?;

    // Security invariant (P1): never skip real mTLS engine pairing or persist TrustStore on
    // `fallback_pin_only` or empty OTP credentials.
    validate_redeem_otp_payload(&otp_payload)?;

    let apollo = ApolloClient::new(
        &outcome.parsed.host,
        outcome.redeemed.stream_http_port,
        outcome.redeemed.stream_https_port,
        (*identity).clone(),
    )
    .map_err(|err| format!("初始化远程配对客户端失败: {err}"))?
    .with_device_name(&local.device_name)
    .with_pinned_server_spki(outcome.expected_media_spki_sha256.clone());

    let paired = apollo
        .pair_with_otp(
            &otp_payload.pin,
            &otp_payload.passphrase,
            Some(&outcome.expected_media_spki_sha256),
        )
        .await
        .map_err(|err| format!("与目标主机完成 mTLS 证书配对失败: {err}"))?;
    let verified_media_spki = paired.server_spki_sha256;
    if !verified_media_spki.eq_ignore_ascii_case(&outcome.expected_media_spki_sha256) {
        return Err("mTLS 证书配对完成后的主机指纹与预校验指纹不一致，已中止信任落盘".to_string());
    }

    let existing_mac = state
        .engine
        .devices()
        .into_iter()
        .find(|d| d.device_id == outcome.redeemed.host_device_id)
        .and_then(|d| d.mac_address);

    let record = TrustedHostRecord {
        device_id: outcome.redeemed.host_device_id,
        name: outcome.redeemed.host_device_name,
        os: outcome.host_os,
        spki_sha256: outcome.bus_spki_sha256,
        media_spki_sha256: Some(verified_media_spki),
        origin: TrustOrigin::LanOtpQr,
        last_known_addr: Some(outcome.parsed.host),
        stream_http_port: Some(outcome.redeemed.stream_http_port),
        stream_https_port: Some(outcome.redeemed.stream_https_port),
        lan_ctrl_port: Some(outcome.parsed.lan_ctrl_port),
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

/// Approves or rejects a pending LAN pairing request and forwards explicit optional host-side
/// [`ToolPermission`] consent into [`LinkPulseEngine::approve_lan_pair`] (C03).
///
/// Defaults strictly to `None` (`ToolPermission::none()`) unless the host explicitly toggles tools
/// during approval, and always passes `None` when rejecting.
async fn approve_lan_pair_for_desktop(
    engine: &LinkPulseEngine,
    request_id: &str,
    decision: LanPairDecision,
    tool_permission: Option<ToolPermission>,
) -> Result<(Option<LinkPulsePermission>, Option<String>), String> {
    let parsed_id = Uuid::parse_str(request_id.trim())
        .map_err(|_| "无效的局域网配对请求标识".to_string())?;
    let pending_spki = engine
        .list_pending_lan_pair_requests()
        .into_iter()
        .find(|req| req.request_id == parsed_id)
        .map(|req| req.client_spki_sha256);

    let granted = decision.resolved_permission();
    let effective_tool_permission = if granted.is_some() {
        tool_permission
    } else {
        None
    };

    engine
        .approve_lan_pair(parsed_id, decision, effective_tool_permission)
        .await
        .map_err(|err| err.to_string())?;

    Ok((granted, pending_spki))
}

#[tauri::command]
async fn respond_lan_pair(
    request_id: String,
    decision: LanPairDecision,
    tool_permission: Option<ToolPermission>,
    app_handle: AppHandle,
    state: State<'_, DesktopState>,
) -> Result<(), String> {
    state.client_lock.require_unlocked()?;
    let (granted, pending_spki) =
        approve_lan_pair_for_desktop(&state.engine, &request_id, decision, tool_permission)
            .await?;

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
    state.client_lock.require_unlocked()?;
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
    state.client_lock.require_unlocked()?;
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
    state.client_lock.require_unlocked()?;
    state.streaming.stop_session().await;
    Ok(())
}

#[tauri::command]
async fn wake_device(
    device_id: String,
    state: State<'_, DesktopState>,
) -> Result<WakeDeviceResponse, String> {
    state.client_lock.require_unlocked()?;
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
    config.auth_policy = RemoteAuthPolicy::SameAccountPreferred;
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

#[derive(Debug, Clone)]
struct SilentPairPendingEntry {
    spki_sha256: String,
    grant_allowed_permissions: Option<SessionPermission>,
    requested_permissions: Option<SessionPermission>,
    recorded_at: Instant,
}

fn record_silent_pair_entry(
    cache: &Mutex<HashMap<Uuid, SilentPairPendingEntry>>,
    session_id: Uuid,
    client_cert_pem: &str,
    grant_allowed_permissions: Option<SessionPermission>,
    requested_permissions: Option<SessionPermission>,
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
    guard.retain(|_, entry| now.saturating_duration_since(entry.recorded_at) <= SILENT_PAIR_SPKI_TTL);
    if guard.len() >= MAX_SILENT_PAIR_SPKI_ENTRIES {
        if let Some(oldest_key) = guard
            .iter()
            .min_by_key(|(_, entry)| entry.recorded_at)
            .map(|(k, _)| *k)
        {
            guard.remove(&oldest_key);
        }
    }
    guard.insert(
        session_id,
        SilentPairPendingEntry {
            spki_sha256: spki,
            grant_allowed_permissions,
            requested_permissions,
            recorded_at: now,
        },
    );
}

fn take_silent_pair_entry(
    cache: &Mutex<HashMap<Uuid, SilentPairPendingEntry>>,
    session_id: Uuid,
) -> Option<SilentPairPendingEntry> {
    let mut guard = cache.lock().ok()?;
    let now = Instant::now();
    guard.retain(|_, entry| now.saturating_duration_since(entry.recorded_at) <= SILENT_PAIR_SPKI_TTL);
    guard.remove(&session_id)
}

/// Resolves the fail-closed media permission for same-account post-pair promotion by intersecting:
/// 1. Least-privilege ceiling (`SessionPermission::control_only()` — never `server_cmd`/engine `file_transfer`),
/// 2. Grant-allowed permissions (defaults Fail-Closed to `SessionPermission::view_only()` when
///    explicit grant scope is absent so a view-only grant can NEVER be escalated to control),
/// 3. Requested session permissions (if present),
/// 4. Local `TrustStore` controller permission ceiling (if already present),
/// 5. Host runtime capability (`HostSupportLevel::ViewOnlyHost` caps to `view_only()`).
fn resolve_same_account_promotion_permission(
    grant_allowed: Option<SessionPermission>,
    requested: Option<SessionPermission>,
    local_trust_cap: Option<SessionPermission>,
    host_support_level: Option<HostSupportLevel>,
) -> SessionPermission {
    let mut effective = SessionPermission::control_only();
    let grant_scope = grant_allowed.unwrap_or_else(SessionPermission::view_only);
    effective = effective.intersect(&grant_scope);
    if let Some(req) = requested {
        effective = effective.intersect(&req);
    }
    if let Some(cap) = local_trust_cap {
        effective = effective.intersect(&cap);
    }
    if host_support_level == Some(HostSupportLevel::ViewOnlyHost) {
        effective = effective.intersect(&SessionPermission::view_only());
    }
    effective
}

#[derive(Debug)]
struct SilentPairPinOutcome {
    success: bool,
    error: Option<String>,
    accepted_entry: Option<SilentPairPendingEntry>,
    known_engine_uuid: Option<String>,
}

/// Handles an incoming `SilentPairPinRequested` strictly Fail-Closed (Critical #4):
/// - If `silent_pair_spkis` has NO matching expected SPKI entry for `session_id` (missing,
///   expired, invalid cert, or already consumed), IMMEDIATELY rejects WITHOUT submitting the PIN!
/// - Rejects when `allow_remote == false`.
async fn process_silent_pair_pin_request(
    cache: &Mutex<HashMap<Uuid, SilentPairPendingEntry>>,
    session_id: Uuid,
    pin: &str,
    client_name: &str,
    allow_remote: bool,
    trust_store: &TrustStore,
    host_control: &dyn HostControlContract,
) -> SilentPairPinOutcome {
    let Some(pending) = take_silent_pair_entry(cache, session_id) else {
        tracing::warn!(
            %session_id,
            %client_name,
            "Rejected SilentPairPinRequested: no matching expected SPKI recorded for session_id"
        );
        return SilentPairPinOutcome {
            success: false,
            error: Some(
                "未找到与本次会话匹配的预期客户端证书指纹，已拒绝静默配对提交 PIN".to_string(),
            ),
            accepted_entry: None,
            known_engine_uuid: None,
        };
    };

    if !allow_remote {
        return SilentPairPinOutcome {
            success: false,
            error: Some("目标设备已关闭「允许本机被远程」".to_string()),
            accepted_entry: None,
            known_engine_uuid: None,
        };
    }

    let known_engine_uuid = trust_store
        .get_controller_by_spki(&pending.spki_sha256)
        .and_then(|rec| rec.engine_client_uuid)
        .filter(|u| !u.trim().is_empty());

    match host_control.submit_engine_pin(pin, client_name).await {
        Ok(()) => SilentPairPinOutcome {
            success: true,
            error: None,
            accepted_entry: Some(pending),
            known_engine_uuid,
        },
        Err(err) => SilentPairPinOutcome {
            success: false,
            error: Some(err.to_string()),
            accepted_entry: None,
            known_engine_uuid: None,
        },
    }
}

/// Promotes and verifies a newly same-account-paired engine client strictly by exact verified SPKI
/// or known engine UUID, applying the intersected permission (never unconditionally escalating to
/// `control_only`), verifying read-back via `verify_client_permission`, and returning both the
/// applied permission and the resolved host engine client UUID.
async fn promote_and_verify_same_account_client_resolved(
    host_control: &dyn HostControlContract,
    trust_store: &TrustStore,
    pending: &SilentPairPendingEntry,
    known_engine_uuid: Option<&str>,
) -> Result<Option<(LinkPulsePermission, String)>, String> {
    let clients = host_control
        .list_clients()
        .await
        .map_err(|err| format!("查询被控引擎客户端列表失败: {err}"))?;
    let Some(matched) = find_client_for_same_account_promotion(
        &clients,
        Some(&pending.spki_sha256),
        known_engine_uuid,
    ) else {
        return Ok(None);
    };

    let local_trust_cap = trust_store.controller_session_permission_cap(&pending.spki_sha256);
    let host_support_level = host_control
        .status()
        .await
        .ok()
        .map(|st| st.capabilities.support_level);
    let effective = resolve_same_account_promotion_permission(
        pending.grant_allowed_permissions,
        pending.requested_permissions,
        local_trust_cap,
        host_support_level,
    );
    let target_perm = effective.to_media_permission();
    let always_vdisp = trust_store
        .get_controller_by_spki(&pending.spki_sha256)
        .map(|rec| rec.always_use_virtual_display)
        .unwrap_or(false);

    host_control
        .update_client_permission(&matched.uuid, target_perm, always_vdisp)
        .await
        .map_err(|err| format!("写入同账号配对客户端权限失败: {err}"))?;

    let verified = host_control
        .verify_client_permission(&matched.uuid, target_perm)
        .await
        .map_err(|err| format!("核验同账号配对客户端权限落盘状态失败: {err}"))?;
    if !verified {
        return Err("同账号配对客户端权限落盘核验返回 false".to_string());
    }

    if let Some(mut rec) = trust_store.get_controller_by_spki(&pending.spki_sha256) {
        rec.engine_client_uuid = Some(matched.uuid.clone());
        rec.permission = target_perm;
        rec.last_seen_at = Some(Utc::now());
        let _ = trust_store.upsert_controller(rec);
    }

    tracing::info!(
        uuid = %matched.uuid,
        spki = ?matched.spki_sha256,
        view_only = target_perm.is_view_only(),
        "Applied intersected same-account paired client permission and verified read-back"
    );
    Ok(Some((target_perm, matched.uuid.clone())))
}

#[cfg(test)]
async fn promote_and_verify_same_account_client(
    host_control: &dyn HostControlContract,
    trust_store: &TrustStore,
    pending: &SilentPairPendingEntry,
    known_engine_uuid: Option<&str>,
) -> Result<Option<LinkPulsePermission>, String> {
    Ok(promote_and_verify_same_account_client_resolved(
        host_control,
        trust_store,
        pending,
        known_engine_uuid,
    )
    .await?
    .map(|(perm, _)| perm))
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
    host_device_id: Option<String>,
    host: String,
    lan_ctrl_port: u16,
    code: String,
    expected_spki: Option<String>,
}

fn parse_pair_input(target_addr: Option<&str>, raw_code: &str) -> Result<ParsedPairInput, String> {
    let trimmed_code = raw_code.trim();
    if let Some(query) = trimmed_code.strip_prefix("linkpulse://pair?") {
        let mut host_device_id = None;
        let mut ip = None;
        let mut cp = DEFAULT_LINKPULSE_LAN_CTRL_PORT;
        let mut code = None;
        let mut fp = None;

        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                match k {
                    "id" if !v.trim().is_empty() => host_device_id = Some(v.trim().to_string()),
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
            host_device_id,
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
        host_device_id: None,
        host,
        lan_ctrl_port: port,
        code: digits,
        expected_spki: None,
    })
}

/// Constructs [`business_commands::BusinessRuntime`] and wires **ONE** shared host
/// [`TransferManager`] into **BOTH** [`EngineConfig::business_registry`] (`FileTransferModule`)
/// AND [`EngineConfig::transfer_sink`] (inbound `ClipboardModule` file handoff) **before**
/// [`LinkPulseEngine::start_with_store`] starts the unified `:48191` host bus listener (C11).
///
/// Security & architecture invariants (C11):
/// - The host `:48191` `FileTransferModule` and `ClipboardModule`'s `ctx.transfer_sink` share the
///   EXACT SAME [`Arc<TransferManager>`] rooted at Desktop's validated ordinary-user receive dir
///   (ZERO separate default `TransferManager` constructed by `engine.rs`, ZERO `NoopTransferSink`).
/// - Inbound `ClipboardModule::FileRequest` handoff enqueues directly onto this shared
///   [`TransferManager`] after authenticated peer/session permission checks, WITHOUT requiring any
///   outbound active GPU window context.
/// - Outbound GPU window drag-and-drop (`active_file_drop_sink` for [`LiveStreamingController`])
///   continues to use `BusinessRuntime::transfer_wiring()` so outbound drops remain strictly
///   fail-closed without an active connected peer window context.
fn attach_business_runtime_transfer_sink(
    config: &mut EngineConfig,
    data_dir: PathBuf,
) -> (
    Arc<business_commands::BusinessRuntime>,
    Arc<TransferManager>,
    Arc<dyn TransferSink>,
    Option<Arc<dyn TransferSink>>,
) {
    let business = Arc::new(business_commands::BusinessRuntime::new(data_dir.clone()));
    let (_biz_coordinator_sink, active_file_drop_sink) = business.transfer_wiring();

    let receive_root = business
        .transfers
        .resolve_receive_root()
        .unwrap_or_else(|_| data_dir.join("received"));
    let shared_transfer_manager = Arc::new(TransferManager::new(
        TransferConfig::with_root(receive_root),
    ));
    let shared_transfer_sink: Arc<dyn TransferSink> =
        Arc::clone(&shared_transfer_manager) as Arc<dyn TransferSink>;

    let mut registry = BusinessRegistry::new();
    registry.register(Arc::new(TerminalModule::default()));
    registry.register(Arc::new(PortMappingModule::default()));
    registry.register(business.host_clipboard_module());
    registry.register(Arc::new(FileTransferModule::new(Arc::clone(
        &shared_transfer_manager,
    ))));

    config.business_registry = Some(Arc::new(registry));
    config.transfer_sink = Some(Arc::clone(&shared_transfer_sink));

    (
        business,
        shared_transfer_manager,
        shared_transfer_sink,
        active_file_drop_sink,
    )
}

fn normalize_opt_nonempty(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

/// Records or enriches an independent host-side media session record (C13 + N07).
///
/// Rejects nil `session_id` fail-closed and bounds stored entries to `MAX_HOSTED_MEDIA_SESSIONS`.
/// `media_confirmed` is ONLY `true` when backed by an actual confirmed media grant/session; an
/// unconfirmed record (`media_confirmed == false`) NEVER triggers `host_control.disconnect_session`.
pub(crate) fn record_hosted_media_session(
    tracker: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    session_id: Uuid,
    peer_device_id: Option<&str>,
    peer_spki_sha256: Option<&str>,
    host_client_uuid: Option<&str>,
    media_confirmed: bool,
    account_id: Option<&str>,
) -> bool {
    record_hosted_media_session_with_flags(
        tracker,
        session_id,
        peer_device_id,
        peer_spki_sha256,
        host_client_uuid,
        media_confirmed,
        media_confirmed,
        false,
        account_id,
    )
}

#[allow(clippy::too_many_arguments)]
fn record_hosted_media_session_with_flags(
    tracker: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    session_id: Uuid,
    peer_device_id: Option<&str>,
    peer_spki_sha256: Option<&str>,
    host_client_uuid: Option<&str>,
    view_permitted: bool,
    media_confirmed: bool,
    baseline_peer_connected: bool,
    account_id: Option<&str>,
) -> bool {
    if session_id.is_nil() {
        return false;
    }
    let norm_peer = normalize_opt_nonempty(peer_device_id);
    let norm_spki = normalize_opt_nonempty(peer_spki_sha256).map(|s| s.to_ascii_lowercase());
    let norm_uuid = normalize_opt_nonempty(host_client_uuid);
    let norm_account = normalize_opt_nonempty(account_id);
    if norm_peer.is_none() && norm_spki.is_none() && norm_uuid.is_none() {
        return false;
    }

    let Ok(mut guard) = tracker.lock() else {
        return false;
    };
    let now = Utc::now();
    if let Some(existing) = guard.get_mut(&session_id) {
        if norm_peer.is_some() {
            existing.peer_device_id = norm_peer;
        }
        if norm_spki.is_some() {
            existing.peer_spki_sha256 = norm_spki;
        }
        if norm_uuid.is_some() {
            existing.host_client_uuid = norm_uuid;
        }
        if norm_account.is_some() {
            existing.account_id = norm_account;
        }
        existing.view_permitted = existing.view_permitted || view_permitted || media_confirmed;
        existing.media_confirmed = existing.media_confirmed || media_confirmed;
        // N21: Duplicate `AssistSessionActivated` deliveries for the SAME `session_id` MUST be
        // idempotent and preserve the ORIGINAL `baseline_peer_connected` (sampled on the first
        // activation before the peer connected!) as well as original `recorded_at`, so a peer
        // connecting between two duplicate activations never poisons `baseline_peer_connected`
        // to `true` and blocks later media confirmation / revocation!
        return true;
    }

    if guard.len() >= MAX_HOSTED_MEDIA_SESSIONS {
        if let Some(oldest_sid) = guard
            .iter()
            .min_by_key(|(_, rec)| rec.recorded_at)
            .map(|(k, _)| *k)
        {
            guard.remove(&oldest_sid);
        }
    }
    guard.insert(
        session_id,
        HostedMediaSessionRecord {
            session_id,
            peer_device_id: norm_peer,
            peer_spki_sha256: norm_spki,
            host_client_uuid: norm_uuid,
            view_permitted: view_permitted || media_confirmed,
            media_confirmed,
            baseline_peer_connected,
            account_id: norm_account,
            recorded_at: now,
        },
    );
    true
}

pub(crate) fn take_hosted_media_session(
    tracker: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    session_id: Uuid,
) -> Option<HostedMediaSessionRecord> {
    tracker.lock().ok()?.remove(&session_id)
}

pub(crate) fn has_other_confirmed_media_session_for_peer(
    tracker: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    exclude_session_id: Uuid,
    peer_spki_sha256: Option<&str>,
    host_client_uuid: Option<&str>,
) -> bool {
    let norm_spki = normalize_opt_nonempty(peer_spki_sha256);
    let norm_uuid = normalize_opt_nonempty(host_client_uuid);
    let Ok(guard) = tracker.lock() else {
        return false;
    };
    guard.values().any(|rec| {
        if !rec.media_confirmed || rec.session_id == exclude_session_id {
            return false;
        }
        let uuid_match = norm_uuid
            .as_deref()
            .is_some_and(|u| rec.host_client_uuid.as_deref() == Some(u));
        let spki_match = norm_spki.as_deref().is_some_and(|s| {
            rec.peer_spki_sha256
                .as_deref()
                .is_some_and(|existing| existing.eq_ignore_ascii_case(s))
        });
        uuid_match || spki_match
    })
}

fn has_pending_unconfirmed_hosted_media_sessions(
    tracker: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
) -> bool {
    let Ok(guard) = tracker.lock() else {
        return false;
    };
    guard.values().any(|rec| {
        (rec.view_permitted && !rec.media_confirmed && !rec.baseline_peer_connected)
            || (rec.media_confirmed && rec.host_client_uuid.is_none())
    })
}

/// Reconciles pending unconfirmed hosted media sessions against live host engine clients (C13).
///
/// Called by `get_host_status`, `list_trusted_clients`, and the lightweight 2-second background
/// reconciliation tick so host media confirmation never depends solely on manual `recheck_host`
/// or `EngineEvent::HostStatusUpdated`:
/// - Returns `false` immediately with **zero** `host_control.list_clients()` calls when there are
///   no pending unconfirmed view assist grants or confirmed records missing a client UUID.
/// - Reuses `prefetched_clients` directly when provided (e.g. `list_trusted_clients`).
async fn reconcile_pending_hosted_media_sessions(
    host_control: &dyn HostControlContract,
    tracker: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    prefetched_clients: Option<&[PairedEngineClient]>,
) -> bool {
    if !has_pending_unconfirmed_hosted_media_sessions(tracker) {
        return false;
    }
    if let Some(clients) = prefetched_clients {
        enrich_confirmed_hosted_media_uuids(tracker, clients);
        return true;
    }
    let Ok(Ok(clients)) =
        tokio::time::timeout(Duration::from_millis(800), host_control.list_clients()).await
    else {
        return false;
    };
    enrich_confirmed_hosted_media_uuids(tracker, &clients);
    true
}

fn hosted_media_record_matches_connected_client(
    rec: &HostedMediaSessionRecord,
    client: &PairedEngineClient,
) -> bool {
    if !client.connected {
        return false;
    }
    rec.peer_spki_sha256.as_deref().is_some_and(|spki| {
        client
            .spki_sha256
            .as_deref()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case(spki))
    }) || rec.host_client_uuid.as_deref() == Some(client.uuid.as_str())
        || rec.peer_device_id.as_deref() == Some(client.uuid.as_str())
}

fn enrich_confirmed_hosted_media_uuids(
    tracker: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    clients: &[PairedEngineClient],
) {
    let Ok(mut guard) = tracker.lock() else {
        return;
    };

    // Pass 1: Enrich missing `host_client_uuid` on already-confirmed sessions and build the
    // authoritative set of peers already owned by a confirmed media session (N07 + N12).
    let mut confirmed_owners: Vec<(Uuid, Option<String>, Option<String>)> = Vec::new();
    for rec in guard.values_mut() {
        if !rec.media_confirmed {
            continue;
        }
        if rec.host_client_uuid.is_none() {
            if let Some(live) = clients.iter().find(|c| {
                c.connected
                    && (rec.peer_spki_sha256.as_deref().is_some_and(|spki| {
                        c.spki_sha256
                            .as_deref()
                            .is_some_and(|s| s.trim().eq_ignore_ascii_case(spki))
                    }) || rec.peer_device_id.as_deref() == Some(c.uuid.as_str()))
            }) {
                rec.host_client_uuid = Some(live.uuid.clone());
            }
        }
        confirmed_owners.push((
            rec.session_id,
            rec.peer_spki_sha256.clone(),
            rec.host_client_uuid.clone(),
        ));
    }

    // Pass 2 (N12 strict non-guessing confirmation):
    // Group ALL pending `view_permitted && !media_confirmed` records by the connected `live.uuid`
    // they match. Promote to `media_confirmed = true` ONLY when:
    //   1. `matching_pending_sids.len() == 1` for that connected `live.uuid` (strictly unambiguous
    //      single pending grant for that peer — NEVER guess by chronological order when >=2
    //      concurrent pending view grants exist for the same peer!),
    //   2. No other pending `view_permitted && !media_confirmed` record shares the same peer
    //      identity (`peer_spki_sha256`, `host_client_uuid`, or `peer_device_id`),
    //   3. That single pending record matches strictly ONE connected engine client,
    //   4. `rec.baseline_peer_connected == false` (peer was NOT already streaming independently
    //      before this assist grant was activated), AND
    //   5. No already-confirmed media session in `confirmed_owners` owns that peer.
    let pending_records: Vec<(Uuid, Option<String>, Option<String>, Option<String>)> = guard
        .values()
        .filter(|rec| rec.view_permitted && !rec.media_confirmed)
        .map(|rec| {
            (
                rec.session_id,
                rec.peer_spki_sha256.clone(),
                rec.host_client_uuid.clone(),
                rec.peer_device_id.clone(),
            )
        })
        .collect();

    if pending_records.is_empty() {
        return;
    }

    let mut pending_by_live_uuid: HashMap<&str, Vec<Uuid>> = HashMap::new();
    let mut matched_live_count_by_sid: HashMap<Uuid, usize> = HashMap::new();

    for rec in guard
        .values()
        .filter(|rec| rec.view_permitted && !rec.media_confirmed)
    {
        for live in clients
            .iter()
            .filter(|c| hosted_media_record_matches_connected_client(rec, c))
        {
            pending_by_live_uuid
                .entry(live.uuid.as_str())
                .or_default()
                .push(rec.session_id);
            *matched_live_count_by_sid.entry(rec.session_id).or_insert(0) += 1;
        }
    }

    let mut live_uuids: Vec<&str> = pending_by_live_uuid.keys().copied().collect();
    live_uuids.sort_unstable();

    for live_uuid in live_uuids {
        let Some(matching_pending_sids) = pending_by_live_uuid.get(live_uuid) else {
            continue;
        };
        // N12: >=2 pending view grants for the same connected peer are ambiguous without
        // session-scoped cryptographic proof (e.g., silent_pair_pin) — NEVER guess chronologically!
        if matching_pending_sids.len() != 1 {
            continue;
        }
        let sid = matching_pending_sids[0];
        if matched_live_count_by_sid.get(&sid).copied().unwrap_or(0) != 1 {
            continue;
        }
        let Some(live) = clients.iter().find(|c| c.connected && c.uuid == live_uuid) else {
            continue;
        };
        let Some(rec_snapshot) = guard.get(&sid) else {
            continue;
        };
        if rec_snapshot.media_confirmed
            || !rec_snapshot.view_permitted
            || rec_snapshot.baseline_peer_connected
        {
            continue;
        }

        let shares_peer_with_other_pending =
            pending_records
                .iter()
                .any(|(other_sid, other_spki, other_uuid, other_dev)| {
                    *other_sid != sid
                        && (rec_snapshot.peer_spki_sha256.as_deref().is_some_and(|spki| {
                            other_spki
                                .as_deref()
                                .is_some_and(|o| o.eq_ignore_ascii_case(spki))
                        }) || rec_snapshot
                            .host_client_uuid
                            .as_deref()
                            .is_some_and(|u| other_uuid.as_deref() == Some(u))
                            || rec_snapshot
                                .peer_device_id
                                .as_deref()
                                .is_some_and(|d| other_dev.as_deref() == Some(d)))
                });
        if shares_peer_with_other_pending {
            continue;
        }

        let live_spki = live
            .spki_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let owned_by_confirmed =
            confirmed_owners
                .iter()
                .any(|(other_sid, other_spki, other_uuid)| {
                    *other_sid != sid
                        && (other_uuid.as_deref() == Some(live.uuid.as_str())
                            || rec_snapshot.peer_spki_sha256.as_deref().is_some_and(|spki| {
                                other_spki
                                    .as_deref()
                                    .is_some_and(|o| o.eq_ignore_ascii_case(spki))
                            })
                            || live_spki.is_some_and(|spki| {
                                other_spki
                                    .as_deref()
                                    .is_some_and(|o| o.eq_ignore_ascii_case(spki))
                            }))
                });
        if owned_by_confirmed {
            continue;
        }

        if let Some(rec) = guard.get_mut(&sid) {
            rec.host_client_uuid = Some(live.uuid.clone());
            rec.media_confirmed = true;
            let claimed_spki = rec
                .peer_spki_sha256
                .clone()
                .or_else(|| live_spki.map(|s| s.to_ascii_lowercase()));
            confirmed_owners.push((rec.session_id, claimed_spki, Some(live.uuid.clone())));
        }
    }
}

fn find_connected_client_uuid_for_peer(
    peer_spki_sha256: Option<&str>,
    host_client_uuid: Option<&str>,
    peer_device_id: Option<&str>,
    trust_store: &TrustStore,
    clients: &[PairedEngineClient],
) -> Option<String> {
    if let Some(spki) = peer_spki_sha256.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(live) = clients.iter().find(|c| {
            c.connected
                && c.spki_sha256
                    .as_deref()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case(spki))
        }) {
            return Some(live.uuid.clone());
        }
        if let Some(trusted_uuid) = trust_store
            .get_controller_by_spki(spki)
            .and_then(|rec| rec.engine_client_uuid)
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
        {
            if let Some(live) = clients
                .iter()
                .find(|c| c.connected && c.uuid == trusted_uuid)
            {
                return Some(live.uuid.clone());
            }
        }
    }
    if let Some(uuid) = host_client_uuid.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(live) = clients.iter().find(|c| c.connected && c.uuid == uuid) {
            return Some(live.uuid.clone());
        }
    }
    if let Some(peer_dev) = peer_device_id.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(live) = clients.iter().find(|c| c.connected && c.uuid == peer_dev) {
            return Some(live.uuid.clone());
        }
        if let Some(trusted_uuid) = trust_store
            .list_controllers()
            .into_iter()
            .find(|rec| rec.client_device_id == peer_dev)
            .and_then(|rec| rec.engine_client_uuid)
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
        {
            if let Some(live) = clients
                .iter()
                .find(|c| c.connected && c.uuid == trusted_uuid)
            {
                return Some(live.uuid.clone());
            }
        }
    }
    None
}

/// Checks whether a peer (identified by controller SPKI and/or device ID) ALREADY has an active
/// connected media client in `host_control.list_clients()` at assist-activation baseline (N12).
async fn is_peer_currently_connected(
    host_control: &dyn HostControlContract,
    trust_store: &TrustStore,
    controller_spki_sha256: &str,
    controller_device_id: &str,
) -> bool {
    let norm_spki = normalize_full_spki(controller_spki_sha256).ok();
    let trusted_uuid = norm_spki
        .as_deref()
        .and_then(|spki| trust_store.get_controller_by_spki(spki))
        .and_then(|rec| rec.engine_client_uuid)
        .filter(|u| !u.trim().is_empty());
    let clients =
        match tokio::time::timeout(Duration::from_millis(800), host_control.list_clients()).await {
            Ok(Ok(clients)) => clients,
            Ok(Err(HostControlError::Unsupported | HostControlError::EngineNotRunning)) => {
                return false;
            }
            Ok(Err(_)) | Err(_) => {
                // Fail-closed (N12): if live host client state cannot be queried, assume the
                // peer might already be streaming so an unverified assist grant never claims or
                // disconnects an unrelated pre-existing media session.
                return true;
            }
        };
    find_connected_client_uuid_for_peer(
        norm_spki.as_deref(),
        trusted_uuid.as_deref(),
        normalize_opt_nonempty(Some(controller_device_id)).as_deref(),
        trust_store,
        &clients,
    )
    .is_some()
}

fn purge_account_bound_hosted_media_sessions(
    tracker: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    prev_account_id: Option<&str>,
    purge_all_account_entries: bool,
) -> Vec<HostedMediaSessionRecord> {
    let norm_prev = normalize_opt_nonempty(prev_account_id);
    let Ok(mut guard) = tracker.lock() else {
        return Vec::new();
    };
    let mut removed = Vec::new();
    guard.retain(|_, rec| {
        let should_remove = match rec.account_id.as_deref() {
            Some(acct) => purge_all_account_entries || norm_prev.as_deref() == Some(acct),
            None => false,
        };
        if should_remove {
            removed.push(rec.clone());
            false
        } else {
            true
        }
    });
    removed
}

fn hosted_media_session_matches_peer(
    tracker: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    session_id: Uuid,
    identifier: &str,
) -> bool {
    let trimmed = identifier.trim();
    if trimmed.is_empty() || session_id.is_nil() {
        return false;
    }
    let Ok(guard) = tracker.lock() else {
        return false;
    };
    guard.get(&session_id).is_some_and(|rec| {
        rec.host_client_uuid.as_deref() == Some(trimmed)
            || rec.peer_device_id.as_deref() == Some(trimmed)
            || rec
                .peer_spki_sha256
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(trimmed))
    })
}

fn remove_hosted_media_sessions_for_peer(
    tracker: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    identifier: &str,
) {
    let trimmed = identifier.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut guard) = tracker.lock() {
        guard.retain(|_, rec| {
            let uuid_match = rec.host_client_uuid.as_deref() == Some(trimmed);
            let dev_match = rec.peer_device_id.as_deref() == Some(trimmed);
            let spki_match = rec
                .peer_spki_sha256
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case(trimmed));
            !(uuid_match || dev_match || spki_match)
        });
    }
}

fn clear_hosted_media_sessions(tracker: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>) {
    if let Ok(mut guard) = tracker.lock() {
        guard.clear();
    }
}

/// Processes a server-pushed `EngineEvent::AssistSessionActivated` synchronously (C13 + N07 + N12 + I18):
/// - Rejects nil `session_id`, expired `expires_at`, empty `controller_device_id`, or events
///   targeting a different host device.
/// - Records `hosted_media_sessions` with `view_permitted = true`, `media_confirmed = false`, and
///   the activation-time `baseline_peer_connected` snapshot **ONLY** when `allowed_permissions.view == true`
///   (NEVER marking tool-only sessions as media sessions and NEVER claiming a pre-existing stream!).
/// - Emits `linkpulse://assist-session-activated` to desktop WebViews.
/// - Does NOT unilaterally mutate `send_float` (I18): `business_commands.rs::handle_engine_event_for_runtime`
///   + `refresh_live_send_float_gate` is the SINGLE authoritative owner of `send_float` activation
///   after verifying SPKI-to-device mapping and intersecting live `:48191` bus permissions.
#[allow(clippy::too_many_arguments)]
fn handle_assist_session_activated_event_with_baseline(
    assist_id: Uuid,
    session_id: Uuid,
    target_device_id: &str,
    controller_device_id: &str,
    controller_spki_sha256: &str,
    allowed_permissions: SessionPermission,
    expires_at: chrono::DateTime<Utc>,
    baseline_peer_connected: bool,
    engine: &LinkPulseEngine,
    trust_store: &TrustStore,
    hosted_media_sessions: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    app_handle: Option<&AppHandle>,
) -> bool {
    let local_host = engine.local_host_state();
    let trimmed_target = target_device_id.trim();
    if !trimmed_target.is_empty() && trimmed_target != local_host.device_id {
        return false;
    }

    let trimmed_ctrl_dev = controller_device_id.trim();
    let trimmed_ctrl_spki = controller_spki_sha256.trim();
    if session_id.is_nil() || trimmed_ctrl_dev.is_empty() || expires_at <= Utc::now() {
        tracing::warn!(
            %assist_id,
            %session_id,
            "Ignoring invalid or expired AssistSessionActivated event"
        );
        return false;
    }

    let norm_spki = if trimmed_ctrl_spki.is_empty() {
        None
    } else {
        match normalize_full_spki(trimmed_ctrl_spki) {
            Ok(spki) => Some(spki),
            Err(_) => {
                tracing::warn!(
                    %assist_id,
                    %session_id,
                    "Ignoring AssistSessionActivated with invalid controller_spki_sha256"
                );
                return false;
            }
        }
    };

    let host_client_uuid = norm_spki
        .as_deref()
        .and_then(|spki| trust_store.get_controller_by_spki(spki))
        .and_then(|rec| rec.engine_client_uuid)
        .filter(|u| !u.trim().is_empty());

    let account_id = current_authenticated_account_id(engine);

    // N07 + N12 + C13: Record `view_permitted = true`, `media_confirmed = false`, and
    // `baseline_peer_connected` upon initial `AssistSessionActivated`. An unused assist grant
    // (`media_confirmed == false`) NEVER disconnects any connected peer, and if the peer was
    // ALREADY streaming at baseline (`baseline_peer_connected == true`), reconciliation enrichment
    // MUST NOT promote this grant to `media_confirmed = true`.
    // Tool-only assist sessions (`view == false`) are NEVER tracked as hosted media sessions.
    if allowed_permissions.view {
        record_hosted_media_session_with_flags(
            hosted_media_sessions,
            session_id,
            Some(trimmed_ctrl_dev),
            norm_spki.as_deref(),
            host_client_uuid.as_deref(),
            true,
            false,
            baseline_peer_connected,
            account_id.as_deref(),
        );
    } else {
        let _ = take_hosted_media_session(hosted_media_sessions, session_id);
    }

    if let Some(app) = app_handle {
        let _ = app.emit(
            "linkpulse://assist-session-activated",
            serde_json::json!({
                "assist_id": assist_id,
                "session_id": session_id,
                "target_device_id": target_device_id,
                "controller_device_id": controller_device_id,
                "controller_spki_sha256": controller_spki_sha256,
                "allowed_permissions": allowed_permissions,
                "expires_at": expires_at,
            }),
        );
    }

    true
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn handle_assist_session_activated_event(
    assist_id: Uuid,
    session_id: Uuid,
    target_device_id: &str,
    controller_device_id: &str,
    controller_spki_sha256: &str,
    allowed_permissions: SessionPermission,
    expires_at: chrono::DateTime<Utc>,
    engine: &LinkPulseEngine,
    trust_store: &TrustStore,
    hosted_media_sessions: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    app_handle: Option<&AppHandle>,
) -> bool {
    handle_assist_session_activated_event_with_baseline(
        assist_id,
        session_id,
        target_device_id,
        controller_device_id,
        controller_spki_sha256,
        allowed_permissions,
        expires_at,
        false,
        engine,
        trust_store,
        hosted_media_sessions,
        app_handle,
    )
}

/// Resolves a concrete host engine client UUID for an independent [`HostedMediaSessionRecord`],
/// checking the recorded `host_client_uuid`, `TrustStore`, and live `host_control.list_clients()`.
async fn resolve_hosted_client_uuid_for_record(
    record: &HostedMediaSessionRecord,
    trust_store: &TrustStore,
    host_control: &dyn HostControlContract,
) -> Option<String> {
    if let Some(uuid) = record
        .host_client_uuid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(uuid.to_string());
    }

    if let Some(spki) = record
        .peer_spki_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(uuid) = trust_store
            .get_controller_by_spki(spki)
            .and_then(|rec| rec.engine_client_uuid)
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
        {
            return Some(uuid);
        }
        if let Ok(clients) = host_control.list_clients().await {
            if let Some(matched) = clients.iter().find(|c| {
                c.spki_sha256
                    .as_deref()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case(spki))
            }) {
                return Some(matched.uuid.clone());
            }
        }
    }

    if let Some(peer_dev) = record
        .peer_device_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(uuid) = trust_store
            .list_controllers()
            .into_iter()
            .find(|rec| rec.client_device_id == peer_dev)
            .and_then(|rec| rec.engine_client_uuid)
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
        {
            return Some(uuid);
        }
        if let Ok(clients) = host_control.list_clients().await {
            if let Some(matched) = clients.iter().find(|c| c.uuid == peer_dev) {
                return Some(matched.uuid.clone());
            }
        }
        return Some(peer_dev.to_string());
    }

    None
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

/// Handles server-pushed `EngineEvent::SessionGrantRevoked` with targeted teardown (C13):
/// 1. Looks up & removes `session_id` from the independent host-side `hosted_media_sessions`
///    tracker (works even when `send-float` is disabled, hidden, or unpopulated).
/// 2. Revokes ONLY `session_id` on `engine.session_authority()` (preserving independent persistent trust).
/// 3. Tears down any matching active outbound streaming session (exact `session_id` match) or
///    matching pending handshake attempt without interrupting unrelated active sessions.
/// 4. Hides & destroys the host `send-float` overlay if it belonged to the revoked session AND
///    issues targeted `host_control.disconnect_session(Some(peer_uuid))` whenever a hosted media
///    session exists in `hosted_media_sessions` OR `send_float` (never untargeted `None`).
/// 5. Emits `linkpulse://session-grant-revoked` to desktop WebViews.
#[allow(clippy::too_many_arguments)]
async fn handle_session_grant_revoked_event(
    session_id: Uuid,
    target_device_id: &str,
    assist_id: Option<Uuid>,
    reason: Option<&str>,
    engine: &LinkPulseEngine,
    streaming: &LiveStreamingController,
    host_control: &dyn HostControlContract,
    hosted_media_sessions: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    send_float: &send_float::SendFloatController,
    app_handle: Option<&AppHandle>,
) {
    let reason_text = reason
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("会话授权已被服务端撤销");
    let local_device_id = engine.local_host_state().device_id;

    // 1. Remove any independent hosted media session record for `session_id` first (C13).
    let hosted_record = take_hosted_media_session(hosted_media_sessions, session_id);
    let revoked_spki = hosted_record
        .as_ref()
        .and_then(|rec| rec.peer_spki_sha256.as_deref())
        .unwrap_or("");

    // 2. Mark ONLY this specific session revoked in SessionAuthority (never purges TrustStore).
    let _ = linkpulse_core::foundation::SessionAuthority::revoke_session(
        engine.session_authority().as_ref(),
        session_id,
        revoked_spki,
        reason_text,
    )
    .await;

    // 3. Targeted session-scoped outbound controller streaming teardown (C13 + N11):
    //    Primary path: `disconnect_session(session_id, reason_text)` cancels ONLY the matching
    //    pending attempt OR matching active session for this exact `session_id`, without ever
    //    collaterally cancelling an unrelated replacement attempt.
    //    Fallback: if nothing matched by `session_id`, atomically cancel ONLY a pending attempt
    //    that has since bound `session_id` OR is still sessionless and matches `target_device_id`
    //    (synchronized against `set_session_id`). This fallback NEVER inspects or removes
    //    `self.active` and NEVER cancels a pending attempt bound to another `session_id`.
    let disconnected_by_sid = streaming.disconnect_session(session_id, reason_text).await;
    if !disconnected_by_sid {
        let target_ids: Vec<String> = {
            let trimmed = target_device_id.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_string()]
            }
        };
        let _ = streaming.cancel_pending_for_revoked_session_or_sessionless_peer(
            session_id,
            &target_ids,
            &[],
        );
    }

    // 4. Targeted host-side media session teardown (C13 + N07) + `send-float` teardown.
    //    Security invariant (N07): ONLY disconnect the host media engine when `session_id`
    //    matches a CONFIRMED media session (`hosted_record.media_confirmed == true`) with
    //    verified session binding (`record.session_id == session_id`). Revoking a tool-only
    //    session (`view == false`) tears down `send-float` if bound to `session_id`, but NEVER
    //    disconnects an independent media stream belonging to the same peer!
    let _float_torn_down = send_float.on_session_grant_revoked(
        session_id,
        Some(target_device_id),
        Some(&local_device_id),
        app_handle,
    );

    let trust_store = engine.trust_store();
    let is_local_host_target =
        target_device_id.trim().is_empty() || local_device_id == target_device_id.trim();

    if is_local_host_target {
        if let Some(ref record) = hosted_record {
            if record.session_id == session_id {
                // Critical N12 + C13 + N07 invariant: ONLY disconnect when this exact `session_id`
                // has positive `media_confirmed == true` ownership AND no other confirmed media
                // session owns the same peer. An unconfirmed / unused view grant
                // (`media_confirmed == false`) MUST NEVER disconnect a connected peer!
                let target_disconnect_uuid = if record.media_confirmed {
                    let resolved =
                        resolve_hosted_client_uuid_for_record(record, &trust_store, host_control)
                            .await;
                    resolved.filter(|uuid| {
                        !has_other_confirmed_media_session_for_peer(
                            hosted_media_sessions,
                            session_id,
                            record.peer_spki_sha256.as_deref(),
                            Some(uuid.as_str()),
                        )
                    })
                } else {
                    None
                };

                if let Some(peer_uuid) = target_disconnect_uuid {
                    if let Err(err) = host_control.disconnect_session(Some(&peer_uuid)).await {
                        tracing::debug!(
                            %session_id,
                            %peer_uuid,
                            error = %err,
                            "Targeted host_control.disconnect_session after SessionGrantRevoked returned non-fatal result"
                        );
                    }
                } else {
                    tracing::info!(
                        %session_id,
                        media_confirmed = record.media_confirmed,
                        view_permitted = record.view_permitted,
                        baseline_peer_connected = record.baseline_peer_connected,
                        "Skipping host_control.disconnect_session: unconfirmed/unused grant or independent media owns peer (N07/N12)"
                    );
                }
            }
        }
    }

    // 5. Always emit the revocation notification event for UI synchronization.
    if let Some(app) = app_handle {
        let _ = app.emit(
            "linkpulse://session-grant-revoked",
            serde_json::json!({
                "session_id": session_id,
                "target_device_id": target_device_id,
                "assist_id": assist_id,
                "reason": reason,
            }),
        );
    }
}

/// Lossless desktop lag-recovery helper for `broadcast::RecvError::Lagged` (C13).
///
/// Replays every missed `SessionGrantRevoked` record from [`LinkPulseEngine`]'s durable
/// revocation journal since `last_revoked_seq`, and additionally sweeps `hosted_media_sessions`
/// against [`LinkPulseEngine::is_session_revoked`] so even bursts exceeding journal capacity
/// can NEVER leave an already-confirmed hosted media session running.
#[allow(clippy::too_many_arguments)]
async fn recover_lagged_revocations_for_host(
    last_revoked_seq: u64,
    engine: &LinkPulseEngine,
    streaming: &LiveStreamingController,
    host_control: &dyn HostControlContract,
    hosted_media_sessions: &Mutex<HashMap<Uuid, HostedMediaSessionRecord>>,
    send_float: &send_float::SendFloatController,
    app_handle: Option<&AppHandle>,
) -> u64 {
    let (new_seq, missed) = engine.recent_revoked_sessions_since(last_revoked_seq);
    let mut handled: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    for rec in missed {
        handled.insert(rec.session_id);
        handle_session_grant_revoked_event(
            rec.session_id,
            &rec.target_device_id,
            rec.assist_id,
            rec.reason.as_deref(),
            engine,
            streaming,
            host_control,
            hosted_media_sessions,
            send_float,
            app_handle,
        )
        .await;
    }

    // Belt-and-suspenders sweep for any tracked hosted media session OR pending/active
    // outbound streaming session (using promotion-safe pending-first snapshot!) marked revoked
    // in engine even if a massive burst wrapped the bounded journal entries (C13).
    let local_device_id = engine.local_host_state().device_id;
    let mut remaining_revoked_sids: Vec<Uuid> = {
        let guard = hosted_media_sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard
            .keys()
            .copied()
            .filter(|sid| !handled.contains(sid) && engine.is_session_revoked(*sid))
            .collect()
    };
    for sid in streaming.tracked_session_ids() {
        if !sid.is_nil()
            && !handled.contains(&sid)
            && !remaining_revoked_sids.contains(&sid)
            && engine.is_session_revoked(sid)
        {
            remaining_revoked_sids.push(sid);
        }
    }
    for sid in remaining_revoked_sids {
        handle_session_grant_revoked_event(
            sid,
            &local_device_id,
            None,
            Some("会话授权已在广播拥塞期间撤销，已自动补全断开"),
            engine,
            streaming,
            host_control,
            hosted_media_sessions,
            send_float,
            app_handle,
        )
        .await;
    }
    new_seq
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
            let host_bus_identity =
                load_or_generate_vault_host_bus_identity(&data_dir, secret_vault.as_ref())
                    .map_err(|err| {
                        std::io::Error::other(format!("初始化主机总线 TLS 证书身份失败: {err}"))
                    })?;
            config.lan_pair_tls_identity = Some(host_bus_identity);
            let credential_store: Arc<dyn CredentialStore> = Arc::new(VaultCredentialStore::new(
                &data_dir,
                Arc::clone(&secret_vault),
            ));
            // Register the shared `HostControlledTracker` BEFORE constructing `host_control` so
            // macOS startup status callbacks allocate creation-time generations and reconcile
            // through the exact same tracker even before `app.manage(DesktopState)` runs.
            let host_controlled = Arc::new(host_controlled::HostControlledTracker::new());
            app.manage(Arc::clone(&host_controlled));
            let host_control =
                crate::host_bridge::create_host_controller(&data_dir, app.handle().clone());
            config.host_control = Arc::clone(&host_control);
            config.otp_cipher = Some(Arc::new(RsaOaepOtpCipher::new(Arc::clone(
                &client_identity,
            ))));

            // C11: Construct BusinessRuntime and wire ONE shared host TransferManager into BOTH
            // EngineConfig.business_registry (FileTransferModule) and EngineConfig.transfer_sink
            // (ClipboardModule file handoff) BEFORE starting LinkPulseEngine.
            let (business, _host_transfer_manager, transfer_sink, active_file_drop_sink) =
                attach_business_runtime_transfer_sink(&mut config, data_dir.clone());

            let engine = tauri::async_runtime::block_on(LinkPulseEngine::start_with_store(
                config,
                Arc::clone(&credential_store),
            ))
            .map_err(|err| Box::new(err) as Box<dyn std::error::Error>)?;
            let streaming = Arc::new(LiveStreamingController::new(
                client_identity,
                credential_store,
                active_file_drop_sink,
            ));
            let trust_store = engine.trust_store();
            let hosted_media_sessions: Arc<Mutex<HashMap<Uuid, HostedMediaSessionRecord>>> =
                Arc::new(Mutex::new(HashMap::new()));

            let mut last_revoked_seq = engine.latest_revoked_session_seq();
            let mut events = engine.subscribe();
            let handle = app.handle().clone();
            let engine_for_events = Arc::clone(&engine);
            let streaming_for_events = Arc::clone(&streaming);
            let host_control_for_events = Arc::clone(&host_control);
            let trust_store_for_events = Arc::clone(&trust_store);
            let business_for_events = Arc::clone(&business);
            let hosted_media_sessions_for_events = Arc::clone(&hosted_media_sessions);
            let host_controlled_for_events = Arc::clone(&host_controlled);
            let silent_pair_spkis: Arc<Mutex<HashMap<Uuid, SilentPairPendingEntry>>> =
                Arc::new(Mutex::new(HashMap::new()));
            tauri::async_runtime::spawn(async move {
                // C13: Lightweight 2-second reconciliation tick with zero IPC overhead when idle
                // for assist media reconciliation, plus live host-controlled session monitoring
                // so incoming remote connections surface immediately in the UI & floating bar.
                let mut media_reconcile_tick = tokio::time::interval(Duration::from_secs(2));
                media_reconcile_tick
                    .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                media_reconcile_tick.tick().await;
                let mut host_poll_tick: u64 = 0;
                loop {
                    tokio::select! {
                        _ = media_reconcile_tick.tick() => {
                            host_poll_tick = host_poll_tick.wrapping_add(1);
                            let allow_remote_now = engine_for_events.local_host_state().allow_remote;
                            let had_active_controlled =
                                host_controlled_for_events.current_active_sessions() > 0;

                            let mut prefetched_clients: Option<Vec<PairedEngineClient>> = None;
                            if allow_remote_now || had_active_controlled {
                                let sample_gen = host_controlled_for_events.begin_generation();
                                if let Ok(status) = host_control_for_events.status().await {
                                    let should_query_clients = status.allow_remote
                                        && status.engine_running
                                        && (status.active_sessions > 0
                                            || had_active_controlled
                                            || host_poll_tick % 3 == 0);
                                    if should_query_clients {
                                        prefetched_clients =
                                            host_control_for_events.list_clients().await.ok();
                                    }
                                    let reconcile_clients = if !status.allow_remote
                                        || !status.engine_running
                                    {
                                        Some(&[][..])
                                    } else {
                                        prefetched_clients.as_deref()
                                    };
                                    let _ = reconcile_and_broadcast_host_status(
                                        &handle,
                                        &engine_for_events,
                                        &trust_store_for_events,
                                        &host_controlled_for_events,
                                        status,
                                        reconcile_clients,
                                        sample_gen,
                                        true,
                                        false,
                                    )
                                    .await;
                                }
                            }

                            if has_pending_unconfirmed_hosted_media_sessions(
                                &hosted_media_sessions_for_events,
                            ) && allow_remote_now
                            {
                                let _ = reconcile_pending_hosted_media_sessions(
                                    host_control_for_events.as_ref(),
                                    hosted_media_sessions_for_events.as_ref(),
                                    prefetched_clients.as_deref(),
                                )
                                .await;
                            }
                        }
                        recv_res = events.recv() => match recv_res {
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
                            // N07: NEVER record unconfirmed SilentPairReceived events as confirmed
                            // hosted media sessions — only retain the expected SPKI for Critical #4
                            // PIN verification.
                            record_silent_pair_entry(
                                &silent_pair_spkis,
                                session_id,
                                &client_cert_pem,
                                None,
                                None,
                            );
                            let _ = handle.emit("linkpulse://silent-pair", session_id.to_string());
                        }
                        Ok(EngineEvent::SilentPairPinRequested {
                            session_id,
                            target_device_id,
                            pin,
                            client_name,
                            client_unique_id,
                        }) => {
                            let hc = Arc::clone(&host_control_for_events);
                            let eng = Arc::clone(&engine_for_events);
                            let ts = Arc::clone(&trust_store_for_events);
                            let spki_cache = Arc::clone(&silent_pair_spkis);
                            let hosted_sessions = Arc::clone(&hosted_media_sessions_for_events);
                            let h = handle.clone();
                            tauri::async_runtime::spawn(async move {
                                let allow_remote = eng.local_host_state().allow_remote;
                                let outcome = process_silent_pair_pin_request(
                                    &spki_cache,
                                    session_id,
                                    &pin,
                                    &client_name,
                                    allow_remote,
                                    &ts,
                                    hc.as_ref(),
                                )
                                .await;

                                if outcome.success {
                                    if let Some(pending) = outcome.accepted_entry {
                                        let trust_rec =
                                            ts.get_controller_by_spki(&pending.spki_sha256);
                                        let peer_dev = trust_rec
                                            .as_ref()
                                            .map(|r| r.client_device_id.clone())
                                            .or_else(|| {
                                                let trimmed = client_unique_id.trim();
                                                if trimmed.is_empty() {
                                                    None
                                                } else {
                                                    Some(trimmed.to_string())
                                                }
                                            });
                                        let account_id = current_authenticated_account_id(&eng);

                                        // N07: Do NOT unconditionally mark SilentPairPinRequested
                                        // as a confirmed media session; confirm ONLY after media
                                        // permission promotion (`perm.view == true`) AND active
                                        // host runtime connection for that exact peer UUID/SPKI.
                                        let hc_promo = Arc::clone(&hc);
                                        let ts_promo = Arc::clone(&ts);
                                        let hosted_promo = Arc::clone(&hosted_sessions);
                                        let known_uuid = outcome.known_engine_uuid;
                                        tauri::async_runtime::spawn(async move {
                                            for delay_ms in [1000u64, 2000, 3500, 5000] {
                                                tokio::time::sleep(Duration::from_millis(delay_ms))
                                                    .await;
                                                match promote_and_verify_same_account_client_resolved(
                                                    hc_promo.as_ref(),
                                                    &ts_promo,
                                                    &pending,
                                                    known_uuid.as_deref(),
                                                )
                                                .await
                                                {
                                                    Ok(Some((perm, matched_uuid))) => {
                                                        let host_active = hc_promo
                                                            .status()
                                                            .await
                                                            .ok()
                                                            .is_some_and(|st| {
                                                                st.engine_running
                                                                    && st.active_sessions > 0
                                                            });
                                                        let client_connected = host_active
                                                            && hc_promo
                                                                .list_clients()
                                                                .await
                                                                .ok()
                                                                .is_some_and(|clients| {
                                                                    clients.iter().any(|c| {
                                                                        c.uuid == matched_uuid
                                                                            && c.connected
                                                                            && c.spki_sha256
                                                                                .as_deref()
                                                                                .is_some_and(|s| {
                                                                                    s.trim()
                                                                                        .eq_ignore_ascii_case(
                                                                                            &pending
                                                                                                .spki_sha256,
                                                                                        )
                                                                                })
                                                                    })
                                                                });
                                                        let other_media_owns_peer =
                                                            has_other_confirmed_media_session_for_peer(
                                                                &hosted_promo,
                                                                session_id,
                                                                Some(&pending.spki_sha256),
                                                                Some(&matched_uuid),
                                                            );
                                                        let media_confirmed = perm.view
                                                            && client_connected
                                                            && !other_media_owns_peer;
                                                        record_hosted_media_session(
                                                            &hosted_promo,
                                                            session_id,
                                                            peer_dev.as_deref(),
                                                            Some(&pending.spki_sha256),
                                                            Some(&matched_uuid),
                                                            media_confirmed,
                                                            account_id.as_deref(),
                                                        );
                                                        break;
                                                    }
                                                    Ok(None) => continue,
                                                    Err(err) => {
                                                        tracing::warn!(
                                                            %session_id,
                                                            error = %err,
                                                            "Same-account post-pair permission promotion attempt failed"
                                                        );
                                                    }
                                                }
                                            }
                                        });
                                    }
                                    let _ = h.emit(
                                        "linkpulse://host-notice",
                                        format!("已完成与 {client_name} 的自动配对"),
                                    );
                                }

                                let _ = eng
                                    .send_signaling(SignalingMessage::SilentPairResult {
                                        session_id,
                                        target_device_id,
                                        success: outcome.success,
                                        method: "host_control_pin".to_string(),
                                        error: outcome.error,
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
                        Ok(EngineEvent::HostStatusUpdated(_queued_status)) => {
                            // Do NOT run destructive side effects or allocate a generation on the
                            // queued `HostStatusUpdated` payload at consumption time (it may
                            // predate a newer disconnect/enable); treat it strictly as a wakeup
                            // signal to sample fresh status with a creation-time generation and
                            // run assist/media reconciliation ONLY on the accepted fresh result.
                            let h_sync = handle.clone();
                            let eng_sync = Arc::clone(&engine_for_events);
                            let hc_sync = Arc::clone(&host_control_for_events);
                            let ts_sync = Arc::clone(&trust_store_for_events);
                            let biz_sync = Arc::clone(&business_for_events);
                            let hosted_sync = Arc::clone(&hosted_media_sessions_for_events);
                            let controlled_sync = Arc::clone(&host_controlled_for_events);
                            tauri::async_runtime::spawn(async move {
                                let sample_gen = controlled_sync.begin_generation();
                                let Ok(fresh_status) = hc_sync.status().await else {
                                    return;
                                };
                                let tracked_active = controlled_sync.current_active_sessions();
                                let clients = if fresh_status.allow_remote
                                    && fresh_status.engine_running
                                    && (fresh_status.active_sessions > 0 || tracked_active > 0)
                                {
                                    hc_sync.list_clients().await.ok()
                                } else if !fresh_status.allow_remote
                                    || !fresh_status.engine_running
                                {
                                    Some(Vec::new())
                                } else {
                                    None
                                };
                                let Some(effective) = reconcile_and_broadcast_host_status(
                                    &h_sync,
                                    &eng_sync,
                                    &ts_sync,
                                    &controlled_sync,
                                    fresh_status,
                                    clients.as_deref(),
                                    sample_gen,
                                    true,
                                    false,
                                )
                                .await
                                else {
                                    return;
                                };

                                if !effective.allow_remote || !effective.engine_running {
                                    clear_hosted_media_sessions(&hosted_sync);
                                    biz_sync
                                        .send_float
                                        .on_session_ended_or_revoked(false, Some(&h_sync));
                                } else if effective.active_sessions > 0 {
                                    // N07: Strictly filter to assist sessions that explicitly grant
                                    // media view (`allowed_permissions.view == true`).
                                    let active_media_assists: Vec<_> = biz_sync
                                        .assist
                                        .active_hosted_sessions(Utc::now())
                                        .into_iter()
                                        .filter(|assist| assist.allowed_permissions.view)
                                        .collect();
                                    let account_id =
                                        current_authenticated_account_id(&eng_sync);
                                    let live_clients = match clients {
                                        Some(list) => list,
                                        None => match hc_sync.list_clients().await {
                                            Ok(list) => list,
                                            Err(_) => return,
                                        },
                                    };
                                    for assist in active_media_assists {
                                        let already_tracked = hosted_sync
                                            .lock()
                                            .ok()
                                            .is_some_and(|g| g.contains_key(&assist.session_id));
                                        if !already_tracked {
                                            let trust_rec = ts_sync.get_controller_by_spki(
                                                &assist.controller_spki_sha256,
                                            );
                                            let live_connected_uuid = live_clients
                                                .iter()
                                                .find(|c| {
                                                    c.connected
                                                        && c.spki_sha256.as_deref().is_some_and(
                                                            |s| {
                                                                s.trim().eq_ignore_ascii_case(
                                                                    &assist.controller_spki_sha256,
                                                                )
                                                            },
                                                        )
                                                })
                                                .map(|c| c.uuid.as_str());
                                            let fallback_uuid = live_connected_uuid.or_else(|| {
                                                trust_rec
                                                    .as_ref()
                                                    .and_then(|r| r.engine_client_uuid.as_deref())
                                            });
                                            // N12: If a view assist session was not tracked before
                                            // this poll and the peer is ALREADY connected, mark
                                            // `baseline_peer_connected = true` fail-closed so we
                                            // never falsely claim an unrelated pre-existing stream.
                                            record_hosted_media_session_with_flags(
                                                &hosted_sync,
                                                assist.session_id,
                                                Some(assist.controller_device_id.as_str()),
                                                Some(&assist.controller_spki_sha256),
                                                fallback_uuid,
                                                true,
                                                false,
                                                live_connected_uuid.is_some(),
                                                account_id.as_deref(),
                                            );
                                        }
                                    }
                                    enrich_confirmed_hosted_media_uuids(
                                        &hosted_sync,
                                        &live_clients,
                                    );
                                }
                            });
                        }
                        Ok(EngineEvent::SessionGrantRevoked {
                            session_id,
                            target_device_id,
                            assist_id,
                            reason,
                        }) => {
                            // Snapshot any matching `view == true` assist session's SPKI for
                            // SessionAuthority::revoke_session without forcing `media_confirmed = true`
                            // (N07 + N12 + C13). Tool-only assist sessions (`view == false`) are NEVER
                            // recorded here, and already-confirmed records preserve `media_confirmed = true`.
                            let account_id = current_authenticated_account_id(&engine_for_events);
                            for active_assist in
                                business_for_events.assist.active_hosted_sessions(Utc::now())
                            {
                                if active_assist.allowed_permissions.view
                                    && active_assist.session_id == session_id
                                {
                                    let trust_rec = trust_store_for_events
                                        .get_controller_by_spki(
                                            &active_assist.controller_spki_sha256,
                                        );
                                    record_hosted_media_session_with_flags(
                                        &hosted_media_sessions_for_events,
                                        session_id,
                                        Some(active_assist.controller_device_id.as_str()),
                                        Some(&active_assist.controller_spki_sha256),
                                        trust_rec
                                            .as_ref()
                                            .and_then(|r| r.engine_client_uuid.as_deref()),
                                        true,
                                        false,
                                        true,
                                        account_id.as_deref(),
                                    );
                                }
                            }
                            let h = handle.clone();
                            let eng = Arc::clone(&engine_for_events);
                            let stream_ctrl = Arc::clone(&streaming_for_events);
                            let hc = Arc::clone(&host_control_for_events);
                            let hosted_sessions = Arc::clone(&hosted_media_sessions_for_events);
                            let send_float = Arc::clone(&business_for_events.send_float);
                            tauri::async_runtime::spawn(async move {
                                handle_session_grant_revoked_event(
                                    session_id,
                                    &target_device_id,
                                    assist_id,
                                    reason.as_deref(),
                                    eng.as_ref(),
                                    stream_ctrl.as_ref(),
                                    hc.as_ref(),
                                    hosted_sessions.as_ref(),
                                    send_float.as_ref(),
                                    Some(&h),
                                )
                                .await;
                            });
                        }
                        Ok(EngineEvent::AssistSessionActivated {
                            assist_id,
                            session_id,
                            target_device_id,
                            controller_device_id,
                            controller_spki_sha256,
                            allowed_permissions,
                            expires_at,
                        }) => {
                            // N12 + C13 + N07 + I18: Inspect whether this peer is ALREADY connected
                            // to the host media engine BEFORE recording `AssistSessionActivated` so
                            // an unused assist grant can NEVER claim or disconnect an unrelated
                            // pre-existing media stream. Run inline before reading the next event so
                            // subsequent `HostStatusUpdated` / `SessionGrantRevoked` stay ordered.
                            let baseline_peer_connected = if allowed_permissions.view {
                                is_peer_currently_connected(
                                    host_control_for_events.as_ref(),
                                    trust_store_for_events.as_ref(),
                                    &controller_spki_sha256,
                                    &controller_device_id,
                                )
                                .await
                            } else {
                                false
                            };
                            handle_assist_session_activated_event_with_baseline(
                                assist_id,
                                session_id,
                                &target_device_id,
                                &controller_device_id,
                                &controller_spki_sha256,
                                allowed_permissions,
                                expires_at,
                                baseline_peer_connected,
                                engine_for_events.as_ref(),
                                trust_store_for_events.as_ref(),
                                hosted_media_sessions_for_events.as_ref(),
                                Some(&handle),
                            );
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                            tracing::warn!(
                                skipped,
                                last_revoked_seq,
                                "Desktop host EngineEvent broadcast lagged; recovering missed SessionGrantRevoked events from durable engine journal (C13)"
                            );
                            last_revoked_seq = recover_lagged_revocations_for_host(
                                last_revoked_seq,
                                engine_for_events.as_ref(),
                                streaming_for_events.as_ref(),
                                host_control_for_events.as_ref(),
                                hosted_media_sessions_for_events.as_ref(),
                                business_for_events.send_float.as_ref(),
                                Some(&handle),
                            )
                            .await;
                            continue;
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                    }
                }
            });

            let client_lock = Arc::clone(&business.client_lock);
            app.manage(DesktopState {
                data_dir,
                engine,
                streaming,
                host_control,
                trust_store,
                secret_vault,
                transfer_sink,
                client_lock,
                hosted_media_sessions,
                host_controlled,
                business,
                #[cfg(target_os = "macos")]
                mac_screen_recording_settings_opened: Arc::new(AtomicBool::new(false)),
            });
            {
                let managed = app.state::<DesktopState>();
                managed
                    .business
                    .bind_runtime_handles(&managed, Some(app.handle().clone()));

                // Probe unified HostControlContract in background AFTER `DesktopState` is managed
                // so no pre-`DesktopState` macOS startup callback can allocate a newer generation
                // than the initial boot probe, then sync live host SPKI + capabilities into mDNS &
                // LAN pairing server.
                let hc_boot = Arc::clone(&managed.host_control);
                let engine_boot = Arc::clone(&managed.engine);
                let trust_boot = Arc::clone(&managed.trust_store);
                let controlled_boot = Arc::clone(&managed.host_controlled);
                let allow_remote = managed.engine.local_host_state().allow_remote;
                let handle_boot = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    let probe_gen = controlled_boot.begin_generation();
                    match hc_boot.probe(allow_remote).await {
                        Ok(status) => {
                            let clients = if status.allow_remote && status.engine_running {
                                hc_boot.list_clients().await.ok()
                            } else {
                                Some(Vec::new())
                            };
                            let _ = reconcile_and_broadcast_host_status(
                                &handle_boot,
                                &engine_boot,
                                &trust_boot,
                                &controlled_boot,
                                status,
                                clients.as_deref(),
                                probe_gen,
                                true,
                                true,
                            )
                            .await;
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "Initial host_control.probe failed");
                            let fallback_gen = controlled_boot.begin_generation();
                            if let Ok(fallback) = hc_boot.status().await {
                                let clients = if fallback.allow_remote && fallback.engine_running {
                                    None
                                } else {
                                    Some(Vec::new())
                                };
                                let _ = reconcile_and_broadcast_host_status(
                                    &handle_boot,
                                    &engine_boot,
                                    &trust_boot,
                                    &controlled_boot,
                                    fallback,
                                    clients.as_deref(),
                                    fallback_gen,
                                    true,
                                    true,
                                )
                                .await;
                            }
                        }
                    }
                });
            }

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
            get_host_controlled_state,
            recheck_host,
            list_trusted_clients,
            update_client_permission,
            revoke_client,
            disconnect_host_session,
            send_host_sas,
            open_permission_settings,
            get_mac_permission_status,
            request_mac_permissions,
            relaunch_app,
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
            business_commands::terminal_open,
            business_commands::terminal_write,
            business_commands::terminal_resize,
            business_commands::terminal_close,
            business_commands::port_forward_list,
            business_commands::port_forward_upsert,
            business_commands::port_forward_remove,
            business_commands::clipboard_get_state,
            business_commands::clipboard_sync_text,
            business_commands::clipboard_offer_files,
            business_commands::clipboard_request_files,
            business_commands::file_transfer_list_dir,
            business_commands::file_transfer_list_queue,
            business_commands::file_transfer_start,
            business_commands::file_transfer_pause,
            business_commands::file_transfer_resume,
            business_commands::file_transfer_cancel,
            business_commands::send_float_set_visible,
            business_commands::send_float_enqueue_drop,
            business_commands::assist_get_identity,
            business_commands::assist_set_config,
            business_commands::assist_create_ticket,
            business_commands::assist_redeem,
            business_commands::assist_revoke_ticket,
            business_commands::favorite_list,
            business_commands::favorite_add,
            business_commands::favorite_remove,
            business_commands::device_remark_list,
            business_commands::device_remark_set,
            business_commands::device_remark_remove,
            business_commands::desktop_prefs_get,
            business_commands::desktop_prefs_update,
            business_commands::client_lock_status,
            business_commands::client_lock_set_password,
            business_commands::client_lock_verify,
            business_commands::client_lock_clear,
            business_commands::client_lock_now,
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

        // Complete 64-hex SPKI prior matching banner + live TLS probe passes.
        let verified = verify_host_fingerprint_before_redeem(
            Some(host_spki),
            None,
            host_spki,
            host_spki,
        )
        .expect("matching full 64-hex SPKI should verify before redeem");
        assert_eq!(verified, host_spki);

        // Missing prior SPKI (neither QR nor TrustStore) -> REJECTED!
        assert!(verify_host_fingerprint_before_redeem(
            None,
            None,
            host_spki,
            host_spki,
        )
        .is_err());

        // Truncated 16-hex QR prefix -> REJECTED (Critical #1 requires full 64-hex SPKI prior)!
        assert!(verify_host_fingerprint_before_redeem(
            Some("spki-0123456789abcdef"),
            None,
            host_spki,
            host_spki,
        )
        .is_err());

        // Banner spoofed to match QR while TLS cert belongs to MITM -> REJECTED!
        assert!(verify_host_fingerprint_before_redeem(
            Some(host_spki),
            None,
            host_spki,
            mitm_spki,
        )
        .is_err());

        // QR full SPKI mismatch -> REJECTED!
        assert!(verify_host_fingerprint_before_redeem(
            Some(mitm_spki),
            None,
            host_spki,
            host_spki,
        )
        .is_err());

        // Degenerate short QR prefix -> REJECTED!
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

        // QR full SPKI conflicting with pinned TrustStore host -> REJECTED!
        assert!(resolve_pinned_spki_for_redeem(Some(host_spki), Some(mitm_spki)).is_err());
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

    #[test]
    fn vault_error_fails_closed_without_reading_legacy_key_or_regenerating_identity() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use linkpulse_core::TrustStoreError;

        struct FailingSecretVault {
            set_calls: AtomicUsize,
        }

        impl SecretVault for FailingSecretVault {
            fn get_secret(&self, _key: &str) -> Result<Option<Vec<u8>>, TrustStoreError> {
                Err(TrustStoreError::Vault("OS Keychain locked".to_string()))
            }
            fn set_secret(&self, _key: &str, _value: &[u8]) -> Result<(), TrustStoreError> {
                self.set_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn delete_secret(&self, _key: &str) -> Result<(), TrustStoreError> {
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("lp-vault-err-fc-{}", Uuid::new_v4()));
        let orig = ClientIdentity::load_or_generate(&dir).expect("create initial legacy identity");
        let orig_uid = std::fs::read_to_string(dir.join(CLIENT_UNIQUE_ID_FILE)).unwrap();
        let orig_cert = std::fs::read_to_string(dir.join(CLIENT_CERT_FILE)).unwrap();
        let orig_key = std::fs::read_to_string(dir.join(LEGACY_CLIENT_KEY_FILE)).unwrap();
        assert_eq!(orig.unique_id(), orig_uid.trim());

        let failing_vault = FailingSecretVault {
            set_calls: AtomicUsize::new(0),
        };
        let err = load_or_generate_vault_client_identity(&dir, &failing_vault)
            .expect_err("Vault Err must fail closed and never fall back to legacy plaintext or regenerate");
        assert!(!err.is_empty());
        assert_eq!(
            failing_vault.set_calls.load(Ordering::SeqCst),
            0,
            "must never write/overwrite vault on get_secret Err"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join(CLIENT_UNIQUE_ID_FILE)).unwrap(),
            orig_uid
        );
        assert_eq!(
            std::fs::read_to_string(dir.join(CLIENT_CERT_FILE)).unwrap(),
            orig_cert
        );
        assert_eq!(
            std::fs::read_to_string(dir.join(LEGACY_CLIENT_KEY_FILE)).unwrap(),
            orig_key,
            "legacy key must remain untouched when vault errors"
        );

        // Also test corrupt vault value (`Ok(Some(corrupt))`) fails closed without overwriting disk/vault.
        struct CorruptSecretVault {
            set_calls: AtomicUsize,
        }
        impl SecretVault for CorruptSecretVault {
            fn get_secret(&self, _key: &str) -> Result<Option<Vec<u8>>, TrustStoreError> {
                Ok(Some(b"NOT A VALID PRIVATE KEY".to_vec()))
            }
            fn set_secret(&self, _key: &str, _value: &[u8]) -> Result<(), TrustStoreError> {
                self.set_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn delete_secret(&self, _key: &str) -> Result<(), TrustStoreError> {
                Ok(())
            }
        }
        let corrupt_vault = CorruptSecretVault {
            set_calls: AtomicUsize::new(0),
        };
        assert!(load_or_generate_vault_client_identity(&dir, &corrupt_vault).is_err());
        assert_eq!(corrupt_vault.set_calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            std::fs::read_to_string(dir.join(CLIENT_CERT_FILE)).unwrap(),
            orig_cert
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn execute_pinned_lan_redeem_enforces_tls13_spki_and_never_leaks_code_over_plaintext() {
        use std::net::SocketAddr;
        use linkpulse_core::{
            foundation::tls::{generate_self_signed_identity, BusTlsServerConfig},
            LanPairHostMetadata, LanPairingServer,
        };
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        struct MockOtpHostControl;
        #[async_trait::async_trait]
        impl HostControlContract for MockOtpHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
                Ok(HostRuntimeStatus::unsupported("test"))
            }
            async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
            }
            async fn issue_engine_otp(
                &self,
                _client_name: &str,
            ) -> Result<linkpulse_proto::EngineOtpTicket, HostControlError> {
                Ok(linkpulse_proto::EngineOtpTicket {
                    pin: "4829".to_string(),
                    passphrase: "strong-tls-pinned-passphrase".to_string(),
                    expires_at: Utc::now() + chrono::Duration::seconds(180),
                    host_spki_sha256: None,
                })
            }
            async fn submit_engine_pin(&self, _pin: &str, _client_name: &str) -> Result<(), HostControlError> {
                Ok(())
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
                Ok(())
            }
            async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(&self, _kind: PermissionKind) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), HostControlError> {
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("lp-pinned-redeem-{}", Uuid::new_v4()));
        let host_trust = Arc::new(TrustStore::open(dir.join("host")).expect("host trust store"));
        let ctrl_trust = TrustStore::open(dir.join("ctrl")).expect("ctrl trust store");
        let client_identity = Arc::new(ClientIdentity::generate_ephemeral().expect("client id"));

        let legit_tls_id =
            generate_self_signed_identity("win-legit", &["127.0.0.1", "localhost"]).unwrap();
        let mitm_tls_id =
            generate_self_signed_identity("win-mitm", &["127.0.0.1", "localhost"]).unwrap();
        let legit_spki = legit_tls_id.spki_sha256.clone();

        let mut meta = LanPairHostMetadata::new(
            "win-legit",
            "Legit Host",
            DeviceOs::Windows,
            "127.0.0.1",
            legit_spki.clone(),
        );
        meta.allow_remote = true;

        let cipher: Arc<dyn OtpEnvelopeCipher> =
            Arc::new(RsaOaepOtpCipher::new(Arc::clone(&client_identity)));
        let legit_srv = LanPairingServer::bind_tls(
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            BusTlsServerConfig {
                identity: legit_tls_id,
                require_client_auth: false,
            },
            meta.clone(),
            Arc::clone(&host_trust),
            Arc::new(MockOtpHostControl),
            Some(Arc::clone(&cipher)),
            None,
            None,
        )
        .await
        .expect("start legit TLS pairing server");

        let ticket = legit_srv
            .create_trust_code(PermissionPreset::FullControl, Some(same_account_default_media_permission()))
            .expect("create trust code");
        let secret_code = ticket.code.clone();

        // 1. Plaintext HTTP downgrade trap -> TLS 1.3 handshake fails and NEVER leaks the 6-digit code!
        let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_port = trap_listener.local_addr().unwrap().port();
        let secret_for_trap = secret_code.clone();
        let trap_task = tokio::spawn(async move {
            let (mut sock, _) = trap_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = tokio::time::timeout(Duration::from_millis(500), sock.read(&mut buf))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(0);
            let seen = String::from_utf8_lossy(&buf[..n]);
            assert!(
                !seen.contains(&secret_for_trap) && !seen.contains("/lp/v1/pair/redeem"),
                "plaintext trap must NEVER receive trust code or plaintext HTTP request"
            );
        });
        let trap_qr = format!(
            "linkpulse://pair?v=1&id=win-legit&host=127.0.0.1&port={trap_port}&code={secret_code}&fp={legit_spki}"
        );
        assert!(execute_pinned_lan_redeem(
            None,
            &trap_qr,
            &ctrl_trust,
            "ctrl-1",
            "MacBook",
            client_identity.as_ref(),
        )
        .await
        .is_err());
        let _ = trap_task.await;

        // 2. MITM TLS 1.3 server with wrong certificate -> rejected in TLS handshake before sending code!
        let mut mitm_meta = meta.clone();
        mitm_meta.host_spki_sha256 = mitm_tls_id.spki_sha256.clone();
        let mitm_srv = LanPairingServer::bind_tls(
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            BusTlsServerConfig {
                identity: mitm_tls_id,
                require_client_auth: false,
            },
            mitm_meta,
            Arc::new(TrustStore::open(dir.join("mitm")).unwrap()),
            Arc::new(MockOtpHostControl),
            Some(Arc::clone(&cipher)),
            None,
            None,
        )
        .await
        .expect("start mitm TLS server");
        let mitm_qr = format!(
            "linkpulse://pair?v=1&id=win-legit&host=127.0.0.1&port={}&code={secret_code}&fp={legit_spki}",
            mitm_srv.port()
        );
        assert!(execute_pinned_lan_redeem(
            None,
            &mitm_qr,
            &ctrl_trust,
            "ctrl-1",
            "MacBook",
            client_identity.as_ref(),
        )
        .await
        .is_err());

        // 3. Missing SPKI or short prefix -> rejected immediately before any network traffic!
        assert!(execute_pinned_lan_redeem(
            Some(&format!("127.0.0.1:{}", legit_srv.port())),
            &secret_code,
            &ctrl_trust,
            "ctrl-1",
            "MacBook",
            client_identity.as_ref(),
        )
        .await
        .is_err());

        // 4. Legitimate TLS 1.3 + ALPN h2 server with matching full 64-hex SPKI succeeds and unseals OTP!
        let outcome = execute_pinned_lan_redeem(
            None,
            &ticket.qr_uri,
            &ctrl_trust,
            "ctrl-1",
            "MacBook",
            client_identity.as_ref(),
        )
        .await
        .expect("legitimate pinned TLS 1.3 redeem must succeed");
        assert_eq!(outcome.parsed.code, secret_code);
        assert_eq!(outcome.bus_spki_sha256, legit_spki);
        assert_eq!(outcome.expected_media_spki_sha256, legit_spki);
        assert_eq!(outcome.host_os, DeviceOs::Windows);
        assert_eq!(outcome.redeemed.host_device_id, "win-legit");

        let client_spki = client_identity.spki_sha256().unwrap();
        let otp_ctx = redeem_envelope_context(&outcome.parsed.code, &outcome.bus_spki_sha256);
        let otp = RsaOaepOtpCipher::new(Arc::clone(&client_identity))
            .open(&outcome.redeemed.otp_envelope, &client_spki, &otp_ctx)
            .expect("open sealed OTP envelope");
        assert_eq!(otp.pin, "4829");
        assert_eq!(otp.passphrase, "strong-tls-pinned-passphrase");
        assert!(!otp.fallback_pin_only);

        mitm_srv.shutdown();
        legit_srv.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn execute_pinned_lan_redeem_resolves_split_cert_media_spki_and_vault_host_bus_identity_persists() {
        use std::net::SocketAddr;
        use linkpulse_core::{
            foundation::tls::{generate_self_signed_identity, BusTlsServerConfig},
            LanPairHostMetadata, LanPairingServer,
        };

        // Part 1: Persisted OS-Vault host bus TLS identity stays stable across restarts,
        // never stores plaintext private keys on disk, and fails closed on vault errors.
        let dir = std::env::temp_dir().join(format!("lp-host-bus-id-{}", Uuid::new_v4()));
        let vault = crate::host_bridge::create_secret_vault(&dir);
        let id1 = load_or_generate_vault_host_bus_identity(&dir, vault.as_ref())
            .expect("generate persisted host bus TLS identity");
        let id2 = load_or_generate_vault_host_bus_identity(&dir, vault.as_ref())
            .expect("reload persisted host bus TLS identity");
        assert_eq!(id1.spki_sha256, id2.spki_sha256);
        assert_eq!(id1.cert_pem, id2.cert_pem);
        assert!(dir.join("host_bus_cert.pem").exists());
        assert!(!dir.join("host_bus_key.pem").exists());

        // Part 2: Split-cert QR/6-digit redeem returns distinct bus SPKI (:48191) and
        // authenticated media SPKI (:48184) so ApolloClient pins :48184 correctly!
        struct SplitCertRedeemHostControl {
            media_spki: String,
        }
        #[async_trait::async_trait]
        impl HostControlContract for SplitCertRedeemHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
                let mut st = HostRuntimeStatus::unsupported("split-cert-redeem");
                st.allow_remote = true;
                st.engine_installed = true;
                st.engine_running = true;
                st.host_spki_sha256 = Some(self.media_spki.clone());
                Ok(st)
            }
            async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
            }
            async fn issue_engine_otp(
                &self,
                _client_name: &str,
            ) -> Result<linkpulse_proto::EngineOtpTicket, HostControlError> {
                Ok(linkpulse_proto::EngineOtpTicket {
                    pin: "1357".to_string(),
                    passphrase: "split-cert-qr-passphrase".to_string(),
                    expires_at: Utc::now() + chrono::Duration::seconds(180),
                    host_spki_sha256: Some(self.media_spki.clone()),
                })
            }
            async fn submit_engine_pin(&self, _pin: &str, _client_name: &str) -> Result<(), HostControlError> {
                Ok(())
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
                Ok(())
            }
            async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(&self, _kind: PermissionKind) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), HostControlError> {
                Ok(())
            }
        }

        let host_trust = Arc::new(TrustStore::open(dir.join("host-trust")).unwrap());
        let ctrl_trust = TrustStore::open(dir.join("ctrl-trust")).unwrap();
        let client_identity = Arc::new(ClientIdentity::generate_ephemeral().unwrap());
        let bus_tls_id =
            generate_self_signed_identity("mac-split", &["127.0.0.1", "localhost"]).unwrap();
        let bus_spki = bus_tls_id.spki_sha256.clone();
        let media_spki =
            "spki-8888888888888888888888888888888888888888888888888888888888888888".to_string();
        assert_ne!(bus_spki, media_spki);

        let mut meta = LanPairHostMetadata::new(
            "mac-split",
            "Split Mac",
            DeviceOs::Macos,
            "127.0.0.1",
            bus_spki.clone(),
        );
        meta.allow_remote = true;

        let cipher: Arc<dyn OtpEnvelopeCipher> =
            Arc::new(RsaOaepOtpCipher::new(Arc::clone(&client_identity)));
        let srv = LanPairingServer::bind_tls(
            "127.0.0.1:0".parse::<SocketAddr>().unwrap(),
            BusTlsServerConfig {
                identity: bus_tls_id,
                require_client_auth: false,
            },
            meta,
            host_trust,
            Arc::new(SplitCertRedeemHostControl {
                media_spki: media_spki.clone(),
            }),
            Some(cipher),
            None,
            None,
        )
        .await
        .expect("bind split-cert TLS pairing server");

        let ticket = srv
            .create_trust_code(
                PermissionPreset::FullControl,
                Some(same_account_default_media_permission()),
            )
            .expect("create trust code");

        let outcome = execute_pinned_lan_redeem(
            None,
            &ticket.qr_uri,
            &ctrl_trust,
            "win-ctrl",
            "Win Desktop",
            client_identity.as_ref(),
        )
        .await
        .expect("pinned split-cert redeem must succeed");
        assert_eq!(outcome.bus_spki_sha256, bus_spki);
        assert_eq!(outcome.expected_media_spki_sha256, media_spki);
        assert_eq!(outcome.host_os, DeviceOs::Macos);
        assert_eq!(outcome.redeemed.host_device_id, "mac-split");

        srv.shutdown();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn silent_pair_pin_rejects_missing_or_replayed_spki_and_respects_intersected_permissions() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use linkpulse_core::TrustedControllerRecord;

        struct MockSilentPairHostControl {
            submit_pin_calls: AtomicUsize,
            support_level: Mutex<HostSupportLevel>,
            clients: Mutex<Vec<PairedEngineClient>>,
        }

        #[async_trait::async_trait]
        impl HostControlContract for MockSilentPairHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
                let mut st = HostRuntimeStatus::unsupported("mock");
                st.engine_running = true;
                st.allow_remote = true;
                st.capabilities.support_level = *self.support_level.lock().unwrap();
                Ok(st)
            }
            async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
            }
            async fn issue_engine_otp(
                &self,
                _client_name: &str,
            ) -> Result<linkpulse_proto::EngineOtpTicket, HostControlError> {
                Err(HostControlError::Unsupported)
            }
            async fn submit_engine_pin(&self, _pin: &str, _client_name: &str) -> Result<(), HostControlError> {
                self.submit_pin_calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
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
                let mut guard = self.clients.lock().unwrap();
                let c = guard
                    .iter_mut()
                    .find(|c| c.uuid == uuid)
                    .ok_or_else(|| HostControlError::ClientNotFound(uuid.to_string()))?;
                c.permission = perm;
                c.always_use_virtual_display = always_vdisp;
                Ok(())
            }
            async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(&self, _kind: PermissionKind) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), HostControlError> {
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("lp-silent-pair-c4-i5-{}", Uuid::new_v4()));
        let trust_store = TrustStore::open(&dir).expect("open trust store");
        let cache: Mutex<HashMap<Uuid, SilentPairPendingEntry>> = Mutex::new(HashMap::new());
        let client_id = ClientIdentity::generate_ephemeral().expect("gen client cert");
        let client_spki = client_id.spki_sha256().expect("spki");

        let hc = MockSilentPairHostControl {
            submit_pin_calls: AtomicUsize::new(0),
            support_level: Mutex::new(HostSupportLevel::FullHost),
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "eng-silent-1".to_string(),
                name: "MacBook".to_string(),
                permission: LinkPulsePermission::from_apollo_bits(
                    linkpulse_proto::apollo_perm_bits::VIEW | linkpulse_proto::apollo_perm_bits::LIST,
                ),
                always_use_virtual_display: false,
                connected: false,
                spki_sha256: Some(client_spki.clone()),
                paired_at: None,
            }]),
        };

        // 1. Critical #4: Missing expected SPKI for session_id MUST reject immediately WITHOUT submitting PIN!
        let unknown_sid = Uuid::new_v4();
        let rejected = process_silent_pair_pin_request(
            &cache,
            unknown_sid,
            "1234",
            "Attacker",
            true,
            &trust_store,
            &hc,
        )
        .await;
        assert!(!rejected.success);
        assert!(rejected.error.is_some());
        assert_eq!(hc.submit_pin_calls.load(Ordering::SeqCst), 0);

        // 2. Critical #4: Invalid PEM in SilentPairReceived must NOT record SPKI and must still reject PIN!
        let bad_pem_sid = Uuid::new_v4();
        record_silent_pair_entry(&cache, bad_pem_sid, "NOT A PEM CERT", None, None);
        let bad_res = process_silent_pair_pin_request(
            &cache,
            bad_pem_sid,
            "1234",
            "BadCert",
            true,
            &trust_store,
            &hc,
        )
        .await;
        assert!(!bad_res.success);
        assert_eq!(hc.submit_pin_calls.load(Ordering::SeqCst), 0);

        // 3. Critical #4: Valid SilentPairReceived allows single PIN submission; replay is rejected!
        let sid_view = Uuid::new_v4();
        record_silent_pair_entry(
            &cache,
            sid_view,
            client_id.cert_pem(),
            Some(SessionPermission::view_only()),
            Some(SessionPermission::control_only()),
        );
        let ok_res = process_silent_pair_pin_request(
            &cache,
            sid_view,
            "5678",
            "MacBook",
            true,
            &trust_store,
            &hc,
        )
        .await;
        assert!(ok_res.success);
        assert_eq!(hc.submit_pin_calls.load(Ordering::SeqCst), 1);

        let replay = process_silent_pair_pin_request(
            &cache,
            sid_view,
            "5678",
            "MacBook",
            true,
            &trust_store,
            &hc,
        )
        .await;
        assert!(!replay.success, "replayed SilentPairPinRequested must be rejected");
        assert_eq!(hc.submit_pin_calls.load(Ordering::SeqCst), 1);

        // 4. Important #5: Grant with view_only MUST NOT be escalated to control_only on promotion!
        let pending_view = ok_res.accepted_entry.expect("accepted entry");
        let applied_view = promote_and_verify_same_account_client(&hc, &trust_store, &pending_view, None)
            .await
            .expect("promote should succeed")
            .expect("matched client");
        assert!(
            applied_view.is_view_only(),
            "view_only grant must remain view_only and never escalate to control_only"
        );
        assert!(!applied_view.has_any_input());
        assert!(applied_view.launch, "should still have launch so viewing works");

        // 5. Important #5: Missing/unknown grant scope (`None`) fails closed to view_only!
        let pending_unknown = SilentPairPendingEntry {
            spki_sha256: client_spki.clone(),
            grant_allowed_permissions: None,
            requested_permissions: None,
            recorded_at: Instant::now(),
        };
        let applied_unknown =
            promote_and_verify_same_account_client(&hc, &trust_store, &pending_unknown, None)
                .await
                .expect("promote unknown grant")
                .expect("matched client");
        assert!(
            applied_unknown.is_view_only(),
            "missing grant permissions must fail closed to view_only"
        );

        // 6. Important #5: Local TrustStore view_only cap restricts even a control_only grant!
        trust_store
            .upsert_controller(TrustedControllerRecord {
                client_device_id: "mac-1".to_string(),
                client_name: "MacBook".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: client_spki.clone(),
                engine_client_uuid: Some("eng-silent-1".to_string()),
                permission: LinkPulsePermission::view_only(),
                always_use_virtual_display: false,
                origin: TrustOrigin::SameAccount,
                account_id: Some("alice".to_string()),
                trusted_at: Utc::now(),
                last_seen_at: None,
            })
            .expect("persist view_only controller cap");
        let pending_ctrl = SilentPairPendingEntry {
            spki_sha256: client_spki.clone(),
            grant_allowed_permissions: Some(SessionPermission::control_only()),
            requested_permissions: Some(SessionPermission::control_only()),
            recorded_at: Instant::now(),
        };
        let applied_capped = promote_and_verify_same_account_client(
            &hc,
            &trust_store,
            &pending_ctrl,
            Some("eng-silent-1"),
        )
        .await
        .expect("promote capped")
        .expect("matched client");
        assert!(
            applied_capped.is_view_only(),
            "local TrustStore view_only cap must prevent escalation to control_only"
        );

        // 7. Important #5: Explicit control_only grant + control_only local cap + FullHost -> control_only (no server_cmd)!
        trust_store
            .upsert_controller(TrustedControllerRecord {
                client_device_id: "mac-1".to_string(),
                client_name: "MacBook".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: client_spki.clone(),
                engine_client_uuid: Some("eng-silent-1".to_string()),
                permission: same_account_default_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::SameAccount,
                account_id: Some("alice".to_string()),
                trusted_at: Utc::now(),
                last_seen_at: None,
            })
            .expect("update controller cap to control_only");
        let applied_ctrl = promote_and_verify_same_account_client(
            &hc,
            &trust_store,
            &pending_ctrl,
            Some("eng-silent-1"),
        )
        .await
        .expect("promote control_only")
        .expect("matched client");
        assert_eq!(applied_ctrl, SessionPermission::control_only().to_media_permission());
        assert!(!applied_ctrl.server_cmd && !applied_ctrl.file_transfer);

        // 8. ViewOnlyHost capability still caps to view_only!
        *hc.support_level.lock().unwrap() = HostSupportLevel::ViewOnlyHost;
        let applied_vo_host = promote_and_verify_same_account_client(
            &hc,
            &trust_store,
            &pending_ctrl,
            Some("eng-silent-1"),
        )
        .await
        .expect("promote view_only host")
        .expect("matched client");
        assert!(applied_vo_host.is_view_only());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn desktop_transfer_wiring_disables_file_drop_while_noop_placeholder_is_active() {
        let state_sink: Arc<dyn TransferSink> =
            Arc::new(linkpulse_core::foundation::NoopTransferSink);
        let streaming_drop_sink: Option<Arc<dyn TransferSink>> = None;
        assert!(
            streaming_drop_sink.is_none(),
            "Minor #15: placeholder NoopTransferSink must not enable NativePlayerConfig.on_file_drop"
        );
        let id = Arc::new(ClientIdentity::generate_ephemeral().expect("id"));
        let ctrl = LiveStreamingController::new(
            id,
            Arc::new(linkpulse_core::storage::MemoryCredentialStore::default()),
            streaming_drop_sink,
        );
        assert!(!ctrl.file_drop_enabled());
        let _retained: Arc<dyn TransferSink> = state_sink;
    }

    #[tokio::test]
    async fn c11_attach_business_runtime_transfer_sink_wires_shared_sink_before_engine_start() {
        use linkpulse_core::{
            foundation::{
                bus::BusClient,
                tls::generate_self_signed_identity,
                FoundationError,
            },
            TrustedControllerRecord,
        };
        use linkpulse_proto::{
            BusFrame, BusStreamKind, ClipboardFileDescriptor, ClipboardMessage, ConflictPolicy,
            TransferDirection, TransferRequest, TransferSourceKind,
        };

        let dir = std::env::temp_dir().join(format!("lp-c11-shared-sink-{}", Uuid::new_v4()));
        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = true;
        cfg.lan_ctrl_port = 0;

        let (business, shared_manager, transfer_sink, active_file_drop_sink) =
            attach_business_runtime_transfer_sink(&mut cfg, dir.clone());

        // C11: BOTH EngineConfig.business_registry (FileTransferModule) AND EngineConfig.transfer_sink
        // (ClipboardModule file handoff) MUST be attached BEFORE LinkPulseEngine::start_with_store
        // using ONE single shared TransferManager!
        let attached_registry = cfg
            .business_registry
            .clone()
            .expect("config.business_registry must be attached prior to engine start");
        assert!(attached_registry.contains(BusStreamKind::Terminal));
        assert!(attached_registry.contains(BusStreamKind::Forward));
        assert!(attached_registry.contains(BusStreamKind::Clipboard));
        assert!(attached_registry.contains(BusStreamKind::Transfer));

        let attached_sink = cfg
            .transfer_sink
            .clone()
            .expect("config.transfer_sink must be attached prior to engine start");
        assert!(
            Arc::ptr_eq(&attached_sink, &transfer_sink),
            "EngineConfig.transfer_sink must share the exact same host TransferManager sink Arc"
        );
        let drop_sink = active_file_drop_sink.expect("BusinessRuntime must enable active drop sink");

        let engine = LinkPulseEngine::start_with_store(
            cfg,
            Arc::new(linkpulse_core::storage::MemoryCredentialStore::default()),
        )
        .await
        .expect("start engine with pre-attached shared BusinessRegistry + TransferSink");
        let port = engine
            .lan_ctrl_port()
            .expect("unified :48191 host bus listener must start with the shared TransferSink");
        let host_spki = engine.lan_pair_tls_spki().expect("host tls spki");

        // 1. Inbound host TransferSink (shared TransferManager) MUST succeed WITHOUT any outbound
        //    active GPU window drop context (`active_drop == None`)!
        let sample_file = dir.join("handoff.txt");
        std::fs::write(&sample_file, b"c11 shared sink payload").expect("write sample file");
        let direct_tid = Uuid::new_v4();
        let direct_item = attached_sink
            .enqueue(TransferRequest {
                transfer_id: direct_tid,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::ClipboardFile,
                local_path: sample_file.to_string_lossy().to_string(),
                remote_dir: "Downloads".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .expect("C11: host TransferSink must NOT require an outbound active GPU window context");
        assert_eq!(direct_item.transfer_id, direct_tid);
        assert!(
            shared_manager.get_item(direct_tid).is_some(),
            "C11: item enqueued via host TransferSink must appear on the shared FileTransferModule TransferManager"
        );

        // 2. Real end-to-end `:48191` ClipboardMessage::FileOffer -> FileRequest over TLS 1.3 + h2
        //    with ZERO outbound GPU window context lands in the EXACT SAME shared TransferManager!
        let ctrl_id =
            generate_self_signed_identity("ctrl-c11-clip", &["localhost", "127.0.0.1"]).unwrap();
        engine
            .trust_store()
            .upsert_controller(TrustedControllerRecord {
                client_device_id: ctrl_id.device_id.clone(),
                client_name: "Ctrl C11".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: ctrl_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: same_account_default_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanOtpQr,
                account_id: None,
                trusted_at: Utc::now(),
                last_seen_at: None,
            })
            .expect("seed trusted controller");
        let clip_upload_tools = ToolPermission {
            clipboard_read: true,
            clipboard_write: true,
            file_upload: true,
            file_download: true,
            terminal: false,
            port_mapping: false,
        };
        engine
            .trust_store()
            .grant_controller_tool_permission(&ctrl_id.spki_sha256, clip_upload_tools)
            .expect("grant clipboard + file_upload tool consent");

        let route = linkpulse_core::transport::PreparedRoute {
            dial_host: "127.0.0.1".to_string(),
            stream_http_port: 48189,
            stream_https_port: 48184,
            lan_ctrl_port: port,
            kind: linkpulse_core::transport::RouteKind::LanDirect,
            is_remote: false,
            mtu_packet_size: 1392,
            candidate: linkpulse_proto::ConnectionCandidate {
                candidate_type: linkpulse_proto::CandidateType::LanIpv4,
                addr: format!("127.0.0.1:{port}"),
                priority: 100,
            },
            transport_name: "lan-direct-c11-test",
            lease: Box::new(linkpulse_core::transport::NoopRouteLease),
        };
        let bus_client = BusClient::connect_pinned(&route, &ctrl_id, &host_spki)
            .await
            .expect("connect pinned :48191 bus client");
        let mut control = bus_client
            .open_stream(BusStreamKind::Control)
            .await
            .expect("open Control stream");
        let _hello = bus_client
            .hello(&mut control, linkpulse_proto::HostCapabilities::default())
            .await
            .expect("Control Hello handshake");
        let auth_sid = Uuid::new_v4();
        let auth_res = bus_client
            .authorize_session(
                &mut control,
                auth_sid,
                None,
                SessionPermission::tools_only(clip_upload_tools),
            )
            .await
            .expect("authorize clipboard + file_upload bus session");
        assert!(matches!(
            auth_res,
            linkpulse_proto::ControlMessage::AuthorizeResult { allowed: true, .. }
        ));

        let mut clip_stream = bus_client
            .open_stream(BusStreamKind::Clipboard)
            .await
            .expect("open Clipboard stream");
        clip_stream
            .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                origin_device_id: ctrl_id.device_id.clone(),
                seq: 1,
                files: vec![ClipboardFileDescriptor {
                    id: "c11-clip-f1".to_string(),
                    name: "shared_handoff.txt".to_string(),
                    size_bytes: 23,
                    is_dir: false,
                    sha256: None,
                }],
            }))
            .await
            .expect("send FileOffer");
        let offer_deadline = Instant::now() + Duration::from_secs(3);
        let mut offer_acked = false;
        while Instant::now() < offer_deadline {
            let rem = offer_deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, clip_stream.recv()).await {
                Ok(Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                    seq: 1,
                    accepted: true,
                    ..
                }))) => {
                    offer_acked = true;
                    break;
                }
                Ok(Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate { .. }))) => continue,
                Ok(other) => panic!("unexpected Clipboard frame waiting for FileOffer Ack: {other:?}"),
                Err(_) => break,
            }
        }
        assert!(offer_acked, "Clipboard FileOffer must be acknowledged");

        let clip_tid = Uuid::new_v4();
        clip_stream
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: clip_tid,
                descriptor_ids: vec!["c11-clip-f1".to_string()],
            }))
            .await
            .expect("send FileRequest");
        let req_deadline = Instant::now() + Duration::from_secs(3);
        let mut req_ack: Option<(bool, Option<String>)> = None;
        while Instant::now() < req_deadline {
            let rem = req_deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(rem, clip_stream.recv()).await {
                Ok(Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                    accepted,
                    reason,
                    ..
                }))) => {
                    req_ack = Some((accepted, reason));
                    break;
                }
                Ok(Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate { .. }))) => continue,
                Ok(other) => panic!("unexpected Clipboard frame waiting for FileRequest Ack: {other:?}"),
                Err(_) => break,
            }
        }
        let (accepted, reason) = req_ack.expect("Clipboard FileRequest Ack timeout");
        assert!(
            accepted,
            "C11: inbound Clipboard FileRequest must succeed without outbound window context, got reason={reason:?}"
        );
        assert!(
            shared_manager.get_item(clip_tid).is_some(),
            "C11: inbound Clipboard FileRequest must enqueue directly into the shared FileTransferModule TransferManager"
        );

        // 3. Outbound GPU window drop sink (`active_file_drop_sink`) STILL fails closed without
        //    an active outbound window drop context, and routes into BusinessRuntime when active.
        let make_drop_req = || TransferRequest {
            transfer_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::WindowDrop,
            local_path: sample_file.to_string_lossy().to_string(),
            remote_dir: "Downloads".to_string(),
            conflict_policy: ConflictPolicy::Rename,
        };
        let no_ctx_err = drop_sink
            .enqueue(make_drop_req())
            .await
            .expect_err("outbound drop sink without active window context must fail closed Unauthorized");
        assert!(matches!(no_ctx_err, FoundationError::Unauthorized(_)));

        let drop_sid = Uuid::new_v4();
        business
            .transfers
            .set_active_window_drop_context(drop_sid, "peer-c11-target".to_string(), true);
        let enqueued_req = make_drop_req();
        let drop_tid = enqueued_req.transfer_id;
        let item = drop_sink
            .enqueue(enqueued_req)
            .await
            .expect("active outbound drop sink must enqueue into BusinessRuntime queue");
        assert_eq!(item.transfer_id, drop_tid);
        assert!(
            business
                .transfers
                .list_queue(Some("peer-c11-target"))
                .iter()
                .any(|it| it.transfer_id == drop_tid)
        );

        drop(clip_stream);
        drop(control);
        drop(bus_client);
        engine.shutdown().await;
        drop(business);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c03_respond_lan_pair_passes_explicit_tool_permission_and_defaults_to_none() {
        use linkpulse_core::{
            foundation::tls::generate_self_signed_identity,
            lan_pair::request_lan_pair_pinned,
        };
        use linkpulse_proto::{EngineOtpTicket, LanPairRequest, LanPairStatus};

        struct MockPairHostControl {
            host_spki: String,
        }

        #[async_trait::async_trait]
        impl HostControlContract for MockPairHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
                let mut st = HostRuntimeStatus::unsupported("mock-c03");
                st.support_level = HostSupportLevel::FullHost;
                st.allow_remote = true;
                st.engine_installed = true;
                st.engine_running = true;
                st.host_spki_sha256 = Some(self.host_spki.clone());
                Ok(st)
            }
            async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
            }
            async fn issue_engine_otp(
                &self,
                _client_name: &str,
            ) -> Result<EngineOtpTicket, HostControlError> {
                Ok(EngineOtpTicket {
                    pin: "4821".to_string(),
                    passphrase: "c03-desktop-pair-otp".to_string(),
                    expires_at: Utc::now() + chrono::Duration::seconds(180),
                    host_spki_sha256: Some(self.host_spki.clone()),
                })
            }
            async fn submit_engine_pin(&self, _pin: &str, _client_name: &str) -> Result<(), HostControlError> {
                Ok(())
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
                Ok(())
            }
            async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn send_sas(&self) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn open_permission_settings(&self, _kind: PermissionKind) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn shutdown(&self) -> Result<(), HostControlError> {
                Ok(())
            }
        }

        let dir = std::env::temp_dir().join(format!("lp-desktop-c03-pair-{}", Uuid::new_v4()));
        let host_id =
            generate_self_signed_identity("host-desktop-c03", &["localhost", "127.0.0.1"]).unwrap();
        let ctrl_default =
            generate_self_signed_identity("ctrl-desktop-c03-none", &["localhost", "127.0.0.1"])
                .unwrap();
        let ctrl_consented =
            generate_self_signed_identity("ctrl-desktop-c03-tools", &["localhost", "127.0.0.1"])
                .unwrap();
        let ctrl_rejected =
            generate_self_signed_identity("ctrl-desktop-c03-rej", &["localhost", "127.0.0.1"])
                .unwrap();

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = true;
        cfg.lan_ctrl_port = 0;
        cfg.lan_pair_tls_identity = Some(host_id.clone());
        cfg.host_control = Arc::new(MockPairHostControl {
            host_spki: host_id.spki_sha256.clone(),
        });

        let engine = LinkPulseEngine::start_with_store(
            cfg,
            Arc::new(linkpulse_core::storage::MemoryCredentialStore::default()),
        )
        .await
        .expect("start engine for c03");
        let port = engine.lan_ctrl_port().expect("lan ctrl port");
        let host_spki = engine.lan_pair_tls_spki().expect("host spki");

        // 1. Omitted `tool_permission: None` defaults strictly to `ToolPermission::none()`.
        let pair_none = request_lan_pair_pinned(
            "127.0.0.1",
            port,
            &host_spki,
            &LanPairRequest {
                request_id: Uuid::new_v4(),
                client_device_id: ctrl_default.device_id.clone(),
                client_name: "Default No-Tools".to_string(),
                client_os: DeviceOs::Windows,
                client_spki_sha256: ctrl_default.spki_sha256.clone(),
                client_cert_pem: ctrl_default.cert_pem.clone().unwrap(),
                client_nonce: "c03-nonce-1".to_string(),
                requested_permission: PermissionPreset::FullControl,
                account_assertion: None,
            },
        )
        .await
        .expect("pair request 1");
        assert_eq!(pair_none.status, LanPairStatus::Pending);

        let (granted_1, spki_1) = approve_lan_pair_for_desktop(
            &engine,
            &pair_none.request_id.to_string(),
            LanPairDecision::ApproveFullControl,
            None,
        )
        .await
        .expect("approve with None tool_permission");
        assert!(granted_1.is_some());
        assert_eq!(spki_1.as_deref(), Some(ctrl_default.spki_sha256.as_str()));
        assert_eq!(
            engine.get_controller_tool_permission(&ctrl_default.spki_sha256),
            ToolPermission::none()
        );

        // 2. Explicit `tool_permission: Some(subset)` persists exact host-consented tools into TrustStore!
        let pair_tools = request_lan_pair_pinned(
            "127.0.0.1",
            port,
            &host_spki,
            &LanPairRequest {
                request_id: Uuid::new_v4(),
                client_device_id: ctrl_consented.device_id.clone(),
                client_name: "Explicit Tools".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: ctrl_consented.spki_sha256.clone(),
                client_cert_pem: ctrl_consented.cert_pem.clone().unwrap(),
                client_nonce: "c03-nonce-2".to_string(),
                requested_permission: PermissionPreset::FullControl,
                account_assertion: None,
            },
        )
        .await
        .expect("pair request 2");
        assert_eq!(pair_tools.status, LanPairStatus::Pending);

        let explicit_tools = ToolPermission {
            clipboard_read: true,
            clipboard_write: false,
            file_upload: true,
            file_download: false,
            terminal: false,
            port_mapping: true,
        };
        let (granted_2, _) = approve_lan_pair_for_desktop(
            &engine,
            &pair_tools.request_id.to_string(),
            LanPairDecision::ApproveFullControl,
            Some(explicit_tools),
        )
        .await
        .expect("approve with explicit tool_permission");
        assert!(granted_2.is_some());
        assert_eq!(
            engine.get_controller_tool_permission(&ctrl_consented.spki_sha256),
            explicit_tools,
            "C03: respond_lan_pair must forward explicit tool_permission to engine.approve_lan_pair"
        );

        // 3. Reject decision MUST ignore any supplied tool_permission and leave TrustStore at none().
        let pair_reject = request_lan_pair_pinned(
            "127.0.0.1",
            port,
            &host_spki,
            &LanPairRequest {
                request_id: Uuid::new_v4(),
                client_device_id: ctrl_rejected.device_id.clone(),
                client_name: "Rejected Ctrl".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: ctrl_rejected.spki_sha256.clone(),
                client_cert_pem: ctrl_rejected.cert_pem.clone().unwrap(),
                client_nonce: "c03-nonce-3".to_string(),
                requested_permission: PermissionPreset::FullControl,
                account_assertion: None,
            },
        )
        .await
        .expect("pair request 3");
        let (granted_3, _) = approve_lan_pair_for_desktop(
            &engine,
            &pair_reject.request_id.to_string(),
            LanPairDecision::Reject,
            Some(ToolPermission::all_enabled()),
        )
        .await
        .expect("reject pair request");
        assert!(granted_3.is_none());
        assert_eq!(
            engine.get_controller_tool_permission(&ctrl_rejected.spki_sha256),
            ToolPermission::none()
        );

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn revoke_client_atomic_isolates_engine_even_when_trust_store_write_fails() {
        use std::sync::atomic::AtomicBool;
        use linkpulse_core::TrustedControllerRecord;

        let dir = std::env::temp_dir().join(format!("lp-revoke-ts-fail-{}", Uuid::new_v4()));
        let trust_store = TrustStore::open(&dir).expect("open trust store");
        let spki = "spki-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";

        trust_store
            .upsert_controller(TrustedControllerRecord {
                client_device_id: "mac-ts-fail".to_string(),
                client_name: "Mac TS Fail".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: spki.to_string(),
                engine_client_uuid: Some("eng-uuid-ts-fail".to_string()),
                permission: same_account_default_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanOtpQr,
                account_id: None,
                trusted_at: Utc::now(),
                last_seen_at: None,
            })
            .expect("insert controller");

        // Replace linkpulse_trust.json with a directory so atomic replace deterministically fails.
        let trust_file = trust_store.path().to_path_buf();
        std::fs::remove_file(&trust_file).expect("remove trust json file");
        std::fs::create_dir_all(&trust_file).expect("create blocking directory at trust json path");

        let hc = MockAtomicRevokeHostControl {
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "eng-uuid-ts-fail".to_string(),
                name: "Mac TS Fail".to_string(),
                permission: same_account_default_media_permission(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: Some(spki.to_string()),
                paired_at: None,
            }]),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        };

        // Also register an in-flight connection attempt matching the revoked peer to verify
        // Step 1 cancels it BEFORE TrustStore write failure / disconnect / revoke / isolate!
        let stream_ctrl = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        stream_ctrl.register_test_pending_attempt("mac-ts-fail", Some(spki));
        assert!(!stream_ctrl.is_test_pending_attempt_cancelled());

        let failure = revoke_client_atomic("eng-uuid-ts-fail", &trust_store, &hc, Some(&stream_ctrl))
            .await
            .expect_err("TrustStore write failure must fail closed and isolate engine");
        assert!(
            stream_ctrl.is_test_pending_attempt_cancelled(),
            "matching in-flight session attempt MUST be cancelled even when TrustStore write fails"
        );
        let iso_status = failure
            .isolated_status
            .expect("must return isolated status when TrustStore persistence fails");
        assert!(!iso_status.engine_running);
        assert_eq!(
            iso_status.degradation,
            Some(HostDegradationCode::EngineIsolatedAfterRevokeFailure)
        );

        let calls = hc.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 3, "must still disconnect, revoke, and isolate: {calls:?}");
        assert_eq!(calls[0], "disconnect:Some(\"eng-uuid-ts-fail\")");
        assert_eq!(calls[1], "revoke:eng-uuid-ts-fail");
        assert!(calls[2].starts_with("isolate_engine:"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn session_grant_revoked_tears_down_matching_session_and_send_float_without_touching_unrelated_trust() {
        use std::sync::atomic::AtomicBool;
        use linkpulse_core::foundation::{SessionAuthRequest, SessionAuthority};
        use linkpulse_core::TrustedControllerRecord;

        let dir = std::env::temp_dir().join(format!("lp-grant-revoked-{}", Uuid::new_v4()));
        let assist_spki =
            "spki-abababababababababababababababababababababababababababababababab";
        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "peer-assist-1".to_string(),
                name: "Peer Assist 1".to_string(),
                permission: LinkPulsePermission::view_only(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: Some(assist_spki.to_string()),
                paired_at: None,
            }]),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let local_id = engine.local_host_state().device_id;

        // Seed persistent controller trust to prove SessionGrantRevoked does NOT purge it.
        let persistent_spki =
            "spki-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        engine
            .trust_store()
            .upsert_controller(TrustedControllerRecord {
                client_device_id: "trusted-mac".to_string(),
                client_name: "Trusted Mac".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: persistent_spki.to_string(),
                engine_client_uuid: Some("eng-persistent".to_string()),
                permission: same_account_default_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanOtpQr,
                account_id: None,
                trusted_at: Utc::now(),
                last_seen_at: None,
            })
            .expect("seed persistent trust");

        let stream_ctrl = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());
        let send_float = send_float::SendFloatController::new(true);
        let sid_active = Uuid::new_v4();
        let sid_other = Uuid::new_v4();

        // Activate a media + file_upload assist session (`sid_active`).
        // I18: `lib.rs` tracks `hosted_media_sessions` & emits UI events only — it MUST NOT
        // unilaterally enable `send_float` without `business_commands.rs`'s validated SPKI/bus gate.
        assert!(handle_assist_session_activated_event(
            Uuid::new_v4(),
            sid_active,
            &local_id,
            "peer-assist-1",
            assist_spki,
            SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    file_upload: true,
                    ..ToolPermission::none()
                },
            },
            Utc::now() + chrono::Duration::minutes(10),
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));
        assert!(
            !send_float.gate_state().active_hosted_session && send_float.set_visible(true, None).is_err(),
            "I18: lib.rs AssistSessionActivated handler must not unilaterally enable send_float"
        );
        // Simulate `business_commands.rs` validated SPKI + live bus gate enabling `send_float`.
        send_float.sync_hosted_session(
            true,
            Some(sid_active),
            Some("peer-assist-1".to_string()),
            true,
            false,
            None,
        );
        assert_eq!(send_float.set_visible(true, None).expect("show send float"), true);

        // Peer connects media AFTER assist activation (`baseline_peer_connected == false`),
        // earning positive `media_confirmed = true` ownership (C13 + N12).
        let live_clients = hc.clients.lock().unwrap().clone();
        enrich_confirmed_hosted_media_uuids(&hosted_media_sessions, &live_clients);
        assert!(
            hosted_media_sessions
                .lock()
                .unwrap()
                .get(&sid_active)
                .unwrap()
                .media_confirmed
        );

        // 1. Revoking an UNRELATED session_id must NOT hide send-float or disconnect peer-assist-1.
        handle_session_grant_revoked_event(
            sid_other,
            &local_id,
            None,
            Some("unrelated session expired"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert!(send_float.is_visible(), "unrelated session revocation must not hide send-float");
        assert!(hc.calls.lock().unwrap().is_empty());

        // 2. Revoking `sid_active` tears down send-float, issues TARGETED disconnect_session(Some(peer)),
        //    marks `sid_active` revoked in SessionAuthority, and preserves persistent TrustStore!
        stream_ctrl.register_test_pending_attempt(&local_id, None);
        handle_session_grant_revoked_event(
            sid_active,
            &local_id,
            Some(Uuid::new_v4()),
            Some("host revoked assist grant"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;

        assert!(!send_float.is_visible(), "matching send-float must be hidden & destroyed");
        assert!(send_float.gate_state().revoked);
        assert!(
            stream_ctrl.is_test_pending_attempt_cancelled(),
            "matching pending handshake attempt must be cancelled"
        );
        assert_eq!(
            hc.calls.lock().unwrap().clone(),
            vec!["disconnect:Some(\"peer-assist-1\")".to_string()],
            "must issue targeted disconnect_session(Some(peer)), never untargeted None"
        );
        assert!(
            engine
                .trust_store()
                .get_controller_by_spki(persistent_spki)
                .is_some(),
            "persistent TrustStore controller record must remain intact"
        );

        // SessionAuthority must now reject `sid_active` as revoked.
        let auth_res = engine
            .session_authority()
            .authorize(SessionAuthRequest {
                session_id: sid_active,
                controller_device_id: "trusted-mac".to_string(),
                controller_spki_sha256: persistent_spki.to_string(),
                target_device_id: local_id,
                requested_permissions: SessionPermission::view_only(),
                grant: None,
                grant_token: None,
                account_assertion: None,
                now: Utc::now(),
            })
            .await;
        assert!(auth_res.is_err(), "revoked session_id must be rejected by SessionAuthority");

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn handle_session_grant_revoked_disconnects_hosted_media_session_when_send_float_disabled_or_unpopulated() {
        use std::sync::atomic::AtomicBool;
        use linkpulse_core::foundation::{SessionAuthRequest, SessionAuthority};
        use linkpulse_core::TrustedControllerRecord;

        let dir = std::env::temp_dir().join(format!("lp-c13-hosted-media-{}", Uuid::new_v4()));
        let spki_a = "spki-1111111111111111111111111111111111111111111111111111111111111111";
        let spki_b = "spki-2222222222222222222222222222222222222222222222222222222222222222";
        let spki_c = "spki-3333333333333333333333333333333333333333333333333333333333333333";

        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "eng-client-c".to_string(),
                name: "Controller C".to_string(),
                permission: same_account_default_media_permission(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: Some(spki_c.to_string()),
                paired_at: None,
            }]),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let local_id = engine.local_host_state().device_id;

        engine
            .trust_store()
            .upsert_controller(TrustedControllerRecord {
                client_device_id: "ctrl-dev-a".to_string(),
                client_name: "Controller A".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: spki_a.to_string(),
                engine_client_uuid: Some("eng-client-a".to_string()),
                permission: same_account_default_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanOtpQr,
                account_id: None,
                trusted_at: Utc::now(),
                last_seen_at: None,
            })
            .expect("seed persistent trust");

        let stream_ctrl = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());
        // Explicitly DISABLE send-float (`drag_drop_float_enabled == false`) and NEVER populate it!
        let send_float = send_float::SendFloatController::new(false);
        assert!(!send_float.gate_state().drag_drop_float_enabled);
        assert!(send_float.gate_state().session_id.is_none());
        assert!(!send_float.is_visible());

        // Nil session_id MUST be rejected fail-closed.
        assert!(!record_hosted_media_session(
            &hosted_media_sessions,
            Uuid::nil(),
            Some("ctrl-dev-a"),
            Some(spki_a),
            Some("eng-client-a"),
            true,
            None,
        ));

        let sid_revoked = Uuid::new_v4();
        let sid_unrelated = Uuid::new_v4();
        let sid_spki_only = Uuid::new_v4();

        assert!(record_hosted_media_session(
            &hosted_media_sessions,
            sid_revoked,
            Some("ctrl-dev-a"),
            Some(spki_a),
            Some("eng-client-a"),
            true,
            None,
        ));
        assert!(record_hosted_media_session(
            &hosted_media_sessions,
            sid_unrelated,
            Some("ctrl-dev-b"),
            Some(spki_b),
            Some("eng-client-b"),
            true,
            None,
        ));
        assert!(record_hosted_media_session(
            &hosted_media_sessions,
            sid_spki_only,
            Some("ctrl-dev-c"),
            Some(spki_c),
            None,
            true,
            None,
        ));

        // 1. Revoking `sid_revoked` MUST disconnect `eng-client-a` EVEN THOUGH send_float is
        //    disabled & completely unpopulated, remove ONLY `sid_revoked`, and preserve `sid_unrelated`!
        handle_session_grant_revoked_event(
            sid_revoked,
            &local_id,
            Some(Uuid::new_v4()),
            Some("host revoked temporary assist"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;

        assert_eq!(
            hc.calls.lock().unwrap().clone(),
            vec!["disconnect:Some(\"eng-client-a\")".to_string()],
            "C13: hosted media session MUST be disconnected even when send_float is disabled/unpopulated"
        );
        {
            let guard = hosted_media_sessions.lock().unwrap();
            assert!(
                !guard.contains_key(&sid_revoked),
                "revoked session_id must be removed from hosted_media_sessions"
            );
            assert!(
                guard.contains_key(&sid_unrelated),
                "unrelated hosted media session must remain tracked"
            );
        }

        // SessionAuthority must reject `sid_revoked` while persistent trust remains intact.
        assert!(engine
            .session_authority()
            .authorize(SessionAuthRequest {
                session_id: sid_revoked,
                controller_device_id: "ctrl-dev-a".to_string(),
                controller_spki_sha256: spki_a.to_string(),
                target_device_id: local_id.clone(),
                requested_permissions: SessionPermission::view_only(),
                grant: None,
                grant_token: None,
                account_assertion: None,
                now: Utc::now(),
            })
            .await
            .is_err());
        assert!(engine.trust_store().get_controller_by_spki(spki_a).is_some());

        // 2. Revoking `sid_spki_only` (where `host_client_uuid` was not cached yet) resolves the
        //    live client UUID from `host_control.list_clients()` via `peer_spki_sha256` and disconnects!
        hc.calls.lock().unwrap().clear();
        handle_session_grant_revoked_event(
            sid_spki_only,
            &local_id,
            None,
            Some("revoked before promotion"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert_eq!(
            hc.calls.lock().unwrap().clone(),
            vec!["disconnect:Some(\"eng-client-c\")".to_string()],
            "C13: SPKI-only hosted media record must resolve live engine client UUID and disconnect"
        );
        assert!(!hosted_media_sessions.lock().unwrap().contains_key(&sid_spki_only));
        assert!(hosted_media_sessions.lock().unwrap().contains_key(&sid_unrelated));

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn central_client_lock_guard_blocks_when_locked_or_corrupted_and_allows_when_unlocked() {
        let dir = std::env::temp_dir().join(format!("lp-lib-lock-guard-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");

        let lock = prefs::ClientLockStore::open(&dir);
        assert!(lock.require_unlocked().is_ok(), "unconfigured lock allows commands");

        lock.set_password("Guard#2026").expect("set password");
        assert!(lock.require_unlocked().is_ok(), "unlocked client allows commands");

        lock.lock_now().expect("lock client");
        assert!(lock.require_unlocked().is_err(), "locked client MUST block sensitive commands");

        assert!(lock.verify("Guard#2026").expect("unlock"));
        assert!(lock.require_unlocked().is_ok(), "re-unlocked client allows commands");

        // Corrupt client_lock.json on disk and reopen -> MUST fail closed!
        fs::write(dir.join(prefs::CLIENT_LOCK_FILENAME), "{broken-json").expect("corrupt lock");
        let corrupted = prefs::ClientLockStore::open(&dir);
        assert!(corrupted.status().corrupted && corrupted.status().locked);
        assert!(
            corrupted.require_unlocked().is_err(),
            "corrupted client_lock.json MUST fail closed and block sensitive commands"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n07_c13_tool_only_revocation_never_disconnects_independent_media_while_confirmed_assist_does() {
        use std::sync::atomic::AtomicBool;
        use linkpulse_core::foundation::{SessionAuthRequest, SessionAuthority};
        use linkpulse_core::TrustedControllerRecord;

        let dir = std::env::temp_dir().join(format!("lp-n07-c13-media-only-{}", Uuid::new_v4()));
        let spki_peer = "spki-4444444444444444444444444444444444444444444444444444444444444444";
        let spki_helper =
            "spki-5555555555555555555555555555555555555555555555555555555555555555";

        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(vec![
                PairedEngineClient {
                    uuid: "eng-peer-p".to_string(),
                    name: "Peer P".to_string(),
                    permission: same_account_default_media_permission(),
                    always_use_virtual_display: false,
                    connected: true,
                    spki_sha256: Some(spki_peer.to_string()),
                    paired_at: None,
                },
                PairedEngineClient {
                    uuid: "eng-assist-helper".to_string(),
                    name: "Remote Helper".to_string(),
                    permission: LinkPulsePermission::view_only(),
                    always_use_virtual_display: false,
                    connected: true,
                    spki_sha256: Some(spki_helper.to_string()),
                    paired_at: None,
                },
            ]),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let local_id = engine.local_host_state().device_id;

        engine
            .trust_store()
            .upsert_controller(TrustedControllerRecord {
                client_device_id: "peer-dev-p".to_string(),
                client_name: "Peer P".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: spki_peer.to_string(),
                engine_client_uuid: Some("eng-peer-p".to_string()),
                permission: same_account_default_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanOtpQr,
                account_id: None,
                trusted_at: Utc::now(),
                last_seen_at: None,
            })
            .expect("seed peer p");

        let stream_ctrl = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());
        let send_float = send_float::SendFloatController::new(true);

        let sid_independent_media = Uuid::new_v4();
        let sid_tool_only = Uuid::new_v4();
        let sid_unconfirmed = Uuid::new_v4();
        let sid_assist_media = Uuid::new_v4();

        // 1. Peer P has an independent confirmed media session.
        assert!(record_hosted_media_session(
            &hosted_media_sessions,
            sid_independent_media,
            Some("peer-dev-p"),
            Some(spki_peer),
            Some("eng-peer-p"),
            true,
            None,
        ));

        // 2. Peer P ALSO activates a tool-only assist session (`view == false`, `file_upload == true`,
        //    `terminal == true`) via `AssistSessionActivated`.
        //    - `hosted_media_sessions` MUST NOT register `sid_tool_only` as `media_confirmed` (N07)!
        //    - `lib.rs` MUST NOT unilaterally unlock `send_float` (I18); `business_commands.rs`
        //      authorizes `send_float` via `sync_hosted_session` after SPKI/bus validation.
        assert!(handle_assist_session_activated_event(
            Uuid::new_v4(),
            sid_tool_only,
            &local_id,
            "peer-dev-p",
            spki_peer,
            SessionPermission::tools_only(ToolPermission {
                terminal: true,
                file_upload: true,
                ..ToolPermission::none()
            }),
            Utc::now() + chrono::Duration::minutes(10),
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));
        assert!(
            !hosted_media_sessions.lock().unwrap().contains_key(&sid_tool_only),
            "N07: tool-only assist activation (`view == false`) must NOT be recorded as hosted media"
        );
        assert!(
            !send_float.gate_state().active_hosted_session,
            "I18: lib.rs must not unilaterally unlock send_float on tool-only AssistSessionActivated"
        );
        send_float.sync_hosted_session(
            true,
            Some(sid_tool_only),
            Some("peer-dev-p".to_string()),
            true,
            false,
            None,
        );
        assert_eq!(send_float.set_visible(true, None).expect("show tool send-float"), true);
        assert!(send_float
            .authorize_drop_for_session_and_peer(sid_tool_only, "peer-dev-p")
            .is_ok());

        // 3. Also record an unconfirmed entry (`media_confirmed == false`) for the same peer.
        assert!(record_hosted_media_session(
            &hosted_media_sessions,
            sid_unconfirmed,
            Some("peer-dev-p"),
            Some(spki_peer),
            Some("eng-peer-p"),
            false,
            None,
        ));

        // 4. Revoking `sid_tool_only` MUST tear down `send_float` and revoke `sid_tool_only` in
        //    SessionAuthority, while NEVER calling `host_control.disconnect_session` (preserving
        //    Peer P's independent media stream `sid_independent_media`)!
        handle_session_grant_revoked_event(
            sid_tool_only,
            &local_id,
            None,
            Some("tool-only grant revoked"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert!(!send_float.is_visible(), "send_float bound to revoked tool session must tear down");
        assert!(
            hc.calls.lock().unwrap().is_empty(),
            "N07: revoking a tool-only grant MUST NEVER disconnect Peer P's independent media stream!"
        );
        assert!(
            hosted_media_sessions
                .lock()
                .unwrap()
                .contains_key(&sid_independent_media),
            "Peer P's independent media session record must remain intact"
        );

        // 5. Revoking `sid_unconfirmed` (`media_confirmed == false`) MUST ALSO NOT disconnect media!
        handle_session_grant_revoked_event(
            sid_unconfirmed,
            &local_id,
            None,
            Some("unconfirmed silent pair revoked"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert!(
            hc.calls.lock().unwrap().is_empty(),
            "N07: revoking an unconfirmed (`media_confirmed == false`) session must NEVER disconnect media!"
        );

        // 6. Activating a remote media assist session (`view == true`) via
        //    `AssistSessionActivated` populates `hosted_media_sessions` (`view_permitted: true`,
        //    `media_confirmed: false`); once confirmed via peer connection, revoking it MUST
        //    disconnect `eng-assist-helper` via SPKI independently of `send_float` (C13).
        let assist_id = Uuid::new_v4();
        assert!(handle_assist_session_activated_event(
            assist_id,
            sid_assist_media,
            &local_id,
            "remote-helper-dev",
            spki_helper,
            SessionPermission {
                view: true,
                input: false,
                tools: ToolPermission {
                    file_upload: true,
                    ..ToolPermission::none()
                },
            },
            Utc::now() + chrono::Duration::minutes(10),
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));
        {
            let guard = hosted_media_sessions.lock().unwrap();
            let rec = guard
                .get(&sid_assist_media)
                .expect("view-permitted media assist must be tracked");
            assert!(rec.view_permitted);
            assert!(
                !rec.media_confirmed,
                "AssistSessionActivated alone must not blindly mark media_confirmed=true before connection verification"
            );
            assert_eq!(rec.peer_spki_sha256.as_deref(), Some(spki_helper));
        }

        // Simulate `remote-helper-dev` connecting media AFTER activation (`baseline_peer_connected == false`),
        // promoting `sid_assist_media.media_confirmed = true` via `HostStatusUpdated` enrichment (C13 + N12).
        let live_clients = hc.clients.lock().unwrap().clone();
        enrich_confirmed_hosted_media_uuids(&hosted_media_sessions, &live_clients);
        assert!(
            hosted_media_sessions
                .lock()
                .unwrap()
                .get(&sid_assist_media)
                .unwrap()
                .media_confirmed,
            "C13 + N12: peer connecting after activation must promote media_confirmed = true"
        );

        // Disable send-float to prove C13 disconnect works completely independently of send-float.
        send_float.sync_drag_drop_enabled(false, None);
        handle_session_grant_revoked_event(
            sid_assist_media,
            &local_id,
            Some(assist_id),
            Some("host revoked remote assist"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert_eq!(
            hc.calls.lock().unwrap().clone(),
            vec!["disconnect:Some(\"eng-assist-helper\")".to_string()],
            "C13: revoking a confirmed AssistSessionActivated media session MUST disconnect via host_control"
        );
        assert!(engine
            .session_authority()
            .authorize(SessionAuthRequest {
                session_id: sid_assist_media,
                controller_device_id: "remote-helper-dev".to_string(),
                controller_spki_sha256: spki_helper.to_string(),
                target_device_id: local_id.clone(),
                requested_permissions: SessionPermission::view_only(),
                grant: None,
                grant_token: None,
                account_assertion: None,
                now: Utc::now(),
            })
            .await
            .is_err());

        // 7. Finally revoking Peer P's confirmed independent media session DOES disconnect `eng-peer-p`.
        hc.calls.lock().unwrap().clear();
        handle_session_grant_revoked_event(
            sid_independent_media,
            &local_id,
            None,
            Some("independent media session ended"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert_eq!(
            hc.calls.lock().unwrap().clone(),
            vec!["disconnect:Some(\"eng-peer-p\")".to_string()]
        );

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n06_account_identity_transition_purges_account_sessions_and_send_float_preserving_offline_lan() {
        use std::sync::atomic::AtomicBool;
        use linkpulse_proto::{AssistRedeemResponse, SessionGrant};

        let dir = std::env::temp_dir().join(format!("lp-n06-acct-purge-{}", Uuid::new_v4()));
        let spki_acct =
            "spki-6666666666666666666666666666666666666666666666666666666666666666";
        let spki_lan =
            "spki-7777777777777777777777777777777777777777777777777777777777777777";

        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(Vec::new()),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let business = Arc::new(business_commands::BusinessRuntime::new(dir.clone()));
        let stream_ctrl = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());

        let sid_acct = Uuid::new_v4();
        let sid_lan = Uuid::new_v4();
        let sid_redeemed = Uuid::new_v4();

        assert!(record_hosted_media_session(
            &hosted_media_sessions,
            sid_acct,
            Some("acct-a-ctrl"),
            Some(spki_acct),
            Some("eng-acct-a"),
            true,
            Some("user-acct-a"),
        ));
        assert!(record_hosted_media_session(
            &hosted_media_sessions,
            sid_lan,
            Some("offline-lan-ctrl"),
            Some(spki_lan),
            Some("eng-lan-local"),
            true,
            None,
        ));

        // Populate active send-float and redeemed assist grants for Account A.
        business.send_float.sync_hosted_session(
            true,
            Some(sid_acct),
            Some("acct-a-ctrl".to_string()),
            true,
            false,
            None,
        );
        assert_eq!(business.send_float.set_visible(true, None).expect("show float"), true);

        let redeemed_resp = AssistRedeemResponse {
            assist_id: Uuid::new_v4(),
            target_device_id: "remote-host-a".to_string(),
            target_spki_sha256: Some(spki_acct.to_string()),
            grant: SessionGrant {
                session_id: sid_redeemed,
                target_device_id: "remote-host-a".to_string(),
                token: "grant-token-acct-a".to_string(),
                expires_at: Utc::now() + chrono::Duration::minutes(10),
                candidates: vec![],
                allowed_permissions: SessionPermission::control_only(),
                controller_spki_sha256: Some(spki_acct.to_string()),
                revoked: false,
            },
        };
        business.assist.store_redeemed_grant(redeemed_resp.clone());
        stream_ctrl.store_redeemed_assist_grant(redeemed_resp);
        assert!(business
            .assist
            .active_redeemed_grant("remote-host-a", Utc::now())
            .is_some());
        assert!(stream_ctrl
            .peek_redeemed_assist_grant("remote-host-a", Utc::now())
            .is_some());

        // Trigger account identity change (Account A -> Logged Out).
        handle_account_identity_transition(
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &business,
            Some("user-acct-a"),
            None,
            true,
            None,
        )
        .await;

        assert!(
            !business.send_float.is_visible(),
            "N06: logout/account switch must tear down active send-float overlay"
        );
        assert!(
            business
                .assist
                .active_redeemed_grant("remote-host-a", Utc::now())
                .is_none(),
            "N06: logout/account switch must clear cached BusinessRuntime redeemed assist grants"
        );
        assert!(
            stream_ctrl
                .peek_redeemed_assist_grant("remote-host-a", Utc::now())
                .is_none(),
            "N06: logout/account switch must clear cached LiveStreamingController redeemed assist grants"
        );
        {
            let guard = hosted_media_sessions.lock().unwrap();
            assert!(
                !guard.contains_key(&sid_acct),
                "N06: old-account hosted media session must be purged"
            );
            assert!(
                guard.contains_key(&sid_lan),
                "purely offline LAN hosted media session (`account_id: None`) must remain intact"
            );
        }
        assert_eq!(
            hc.calls.lock().unwrap().clone(),
            vec!["disconnect:Some(\"eng-acct-a\")".to_string()],
            "N06: old-account confirmed media session must be disconnected while offline LAN stays untouched"
        );

        engine.shutdown().await;
        drop(business);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unused_view_assist_revocation_never_disconnects_unconnected_or_independent_media_session() {
        use std::sync::atomic::AtomicBool;
        use linkpulse_core::TrustedControllerRecord;

        let dir = std::env::temp_dir().join(format!("lp-n07-unused-assist-{}", Uuid::new_v4()));
        let spki_peer = "spki-8888888888888888888888888888888888888888888888888888888888888888";
        let spki_unused =
            "spki-9999999999999999999999999999999999999999999999999999999999999999";

        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(vec![
                PairedEngineClient {
                    uuid: "eng-peer-indep".to_string(),
                    name: "Peer Independent".to_string(),
                    permission: same_account_default_media_permission(),
                    always_use_virtual_display: false,
                    connected: true,
                    spki_sha256: Some(spki_peer.to_string()),
                    paired_at: None,
                },
                PairedEngineClient {
                    uuid: "eng-helper-idle".to_string(),
                    name: "Unused Helper".to_string(),
                    permission: LinkPulsePermission::view_only(),
                    always_use_virtual_display: false,
                    connected: false,
                    spki_sha256: Some(spki_unused.to_string()),
                    paired_at: None,
                },
            ]),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let local_id = engine.local_host_state().device_id;

        engine
            .trust_store()
            .upsert_controller(TrustedControllerRecord {
                client_device_id: "peer-indep".to_string(),
                client_name: "Peer Independent".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: spki_peer.to_string(),
                engine_client_uuid: Some("eng-peer-indep".to_string()),
                permission: same_account_default_media_permission(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanOtpQr,
                account_id: None,
                trusted_at: Utc::now(),
                last_seen_at: None,
            })
            .expect("seed independent peer");

        let stream_ctrl = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());
        let send_float = send_float::SendFloatController::new(true);

        let sid_indep = Uuid::new_v4();
        let sid_assist_same_peer = Uuid::new_v4();
        let sid_assist_idle_peer = Uuid::new_v4();

        // 1. Peer already owns an independent confirmed media session.
        assert!(record_hosted_media_session(
            &hosted_media_sessions,
            sid_indep,
            Some("peer-indep"),
            Some(spki_peer),
            Some("eng-peer-indep"),
            true,
            None,
        ));

        // 2. Same peer redeems an assist grant with `view: true` that does NOT replace `sid_indep`.
        assert!(handle_assist_session_activated_event(
            Uuid::new_v4(),
            sid_assist_same_peer,
            &local_id,
            "peer-indep",
            spki_peer,
            SessionPermission::view_only(),
            Utc::now() + chrono::Duration::minutes(10),
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));

        // Even after a HostStatusUpdated enrichment pass, `sid_assist_same_peer` must NOT steal
        // `media_confirmed` ownership from `sid_indep`!
        let live_clients = hc.clients.lock().unwrap().clone();
        enrich_confirmed_hosted_media_uuids(&hosted_media_sessions, &live_clients);
        assert!(
            !hosted_media_sessions
                .lock()
                .unwrap()
                .get(&sid_assist_same_peer)
                .unwrap()
                .media_confirmed,
            "pending assist grant must not steal media_confirmed while independent session owns peer"
        );

        // Revoking `sid_assist_same_peer` MUST NOT disconnect `eng-peer-indep`!
        handle_session_grant_revoked_event(
            sid_assist_same_peer,
            &local_id,
            None,
            Some("unused assist revoked"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert!(
            hc.calls.lock().unwrap().is_empty(),
            "N07: revoking an assist grant for a peer with an independent confirmed media session MUST NOT disconnect media"
        );

        // 3. Idle helper redeems an assist grant with `view: true` but NEVER connects media (`connected: false`).
        assert!(handle_assist_session_activated_event(
            Uuid::new_v4(),
            sid_assist_idle_peer,
            &local_id,
            "helper-idle-dev",
            spki_unused,
            SessionPermission::view_only(),
            Utc::now() + chrono::Duration::minutes(10),
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));
        handle_session_grant_revoked_event(
            sid_assist_idle_peer,
            &local_id,
            None,
            Some("idle assist revoked"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert!(
            hc.calls.lock().unwrap().is_empty(),
            "N07: revoking an unused assist media grant (`connected == false`) MUST NOT invoke disconnect_session"
        );

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n06_account_identity_transition_closes_secondary_bus_session_id_and_drops_cached_handle() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use linkpulse_core::foundation::{SessionAuthRequest, SessionAuthority};
        use linkpulse_proto::{
            AssistRedeemResponse, ConflictPolicy, SessionGrant, TransferDirection,
            TransferRequest, TransferSourceKind,
        };

        let dir = std::env::temp_dir().join(format!("lp-n06-secondary-bus-{}", Uuid::new_v4()));
        let spki_acct =
            "spki-7878787878787878787878787878787878787878787878787878787878787878";

        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(Vec::new()),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let business = Arc::new(business_commands::BusinessRuntime::new(dir.clone()));
        let stream_ctrl = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());

        let sid_assist = Uuid::new_v4();
        let sid_secondary_bus = Uuid::new_v4();
        let sid_secondary_bus_2 = Uuid::new_v4();
        assert_ne!(sid_assist, sid_secondary_bus);
        assert_ne!(sid_secondary_bus, sid_secondary_bus_2);

        let perms = SessionPermission::tools_only(ToolPermission {
            terminal: true,
            file_upload: true,
            ..ToolPermission::none()
        });
        let perms_port = SessionPermission::tools_only(ToolPermission {
            port_mapping: true,
            ..ToolPermission::none()
        });
        let redeemed_resp = AssistRedeemResponse {
            assist_id: Uuid::new_v4(),
            target_device_id: "remote-host-sec".to_string(),
            target_spki_sha256: Some(spki_acct.to_string()),
            grant: SessionGrant {
                session_id: sid_assist,
                target_device_id: "remote-host-sec".to_string(),
                token: "grant-token-sec".to_string(),
                expires_at: Utc::now() + chrono::Duration::minutes(10),
                candidates: vec![],
                allowed_permissions: perms,
                controller_spki_sha256: Some(spki_acct.to_string()),
                revoked: false,
            },
        };
        business
            .assist
            .store_redeemed_grant_for_account(Some("user-acct-a"), redeemed_resp.clone());
        stream_ctrl.store_redeemed_assist_grant_for_account(Some("user-acct-a"), redeemed_resp);

        // Seed TWO cached AuthorizedBusHandles keyed by `sid_assist` with DISTINCT secondary child
        // bus session IDs (C12 + N06 multi-handle secondary tool grants).
        let lease_dropped = business
            .assist
            .test_seed_cached_assist_bus_handle(
                Some("user-acct-a"),
                sid_assist,
                sid_secondary_bus,
                "remote-host-sec",
                perms,
                Utc::now() + chrono::Duration::minutes(10),
            )
            .await;
        let lease_dropped_2 = business
            .assist
            .test_seed_cached_assist_bus_handle(
                Some("user-acct-a"),
                sid_assist,
                sid_secondary_bus_2,
                "remote-host-sec",
                perms_port,
                Utc::now() + chrono::Duration::minutes(10),
            )
            .await;
        assert_eq!(business.assist.cached_assist_bus_handle_count(), 2);
        assert!(!lease_dropped.load(Ordering::SeqCst));
        assert!(!lease_dropped_2.load(Ordering::SeqCst));

        // Enqueue a transfer bound to `sid_secondary_bus` via transport_session_id so we verify
        // logout tears down tools/transfers attached to the secondary bus session too!
        let sample_file = dir.join("n06_secondary.bin");
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(&sample_file, b"secondary-bus-payload").expect("write sample file");
        let transfer_id = Uuid::new_v4();
        let queued = business
            .transfers
            .enqueue_for_peer_with_session(
                "remote-host-sec".to_string(),
                Some(sid_assist),
                TransferRequest {
                    transfer_id,
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::FileManager,
                    local_path: sample_file.to_string_lossy().to_string(),
                    remote_dir: "uploads".to_string(),
                    conflict_policy: ConflictPolicy::Rename,
                },
                None,
                None,
                None,
            )
            .await
            .expect("enqueue upload");
        business
            .transfers
            .set_test_transport_session_id(queued.transfer_id, sid_secondary_bus);

        // Logout Account A (`next_account_id = None`).
        handle_account_identity_transition(
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &business,
            Some("user-acct-a"),
            None,
            true,
            None,
        )
        .await;

        assert_eq!(
            business.assist.cached_assist_bus_handle_count(),
            0,
            "N06: logout MUST drop cached AuthorizedBusHandle immediately"
        );
        assert!(
            lease_dropped.load(Ordering::SeqCst),
            "N06: logout MUST drop underlying RouteLease of first cached AuthorizedBusHandle"
        );
        assert!(
            lease_dropped_2.load(Ordering::SeqCst),
            "N06: logout MUST drop underlying RouteLease of second cached AuthorizedBusHandle"
        );

        let transfer_after = business
            .transfers
            .list_queue(Some("remote-host-sec"))
            .into_iter()
            .find(|t| t.transfer_id == queued.transfer_id)
            .expect("transfer record exists");
        assert_eq!(
            transfer_after.state,
            linkpulse_proto::TransferState::Cancelled,
            "N06: logout MUST cancel transfers bound to secondary bus_session_id"
        );

        // `sid_assist` AND BOTH secondary child bus session IDs MUST be revoked in SessionAuthority!
        let local_id = engine.local_host_state().device_id;
        for sid in [sid_assist, sid_secondary_bus, sid_secondary_bus_2] {
            let auth_res = engine
                .session_authority()
                .authorize(SessionAuthRequest {
                    session_id: sid,
                    controller_device_id: "ctrl-a".to_string(),
                    controller_spki_sha256: spki_acct.to_string(),
                    target_device_id: local_id.clone(),
                    requested_permissions: perms,
                    grant: None,
                    grant_token: None,
                    account_assertion: None,
                    now: Utc::now(),
                })
                .await;
            assert!(
                auth_res.is_err(),
                "N06: logout MUST revoke session {sid} in SessionAuthority"
            );
        }

        engine.shutdown().await;
        drop(business);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n12_unused_view_grant_never_disconnects_unrelated_or_preexisting_media_while_confirmed_assist_does() {
        use std::sync::atomic::AtomicBool;

        let dir = std::env::temp_dir().join(format!("lp-n12-media-ownership-{}", Uuid::new_v4()));
        let spki_p = "spki-1212121212121212121212121212121212121212121212121212121212121212";
        let spki_q = "spki-3434343434343434343434343434343434343434343434343434343434343434";
        let spki_r = "spki-5656565656565656565656565656565656565656565656565656565656565656";

        // Initial host engine client state:
        // - Peer P is ALREADY streaming independently (untracked in `hosted_media_sessions`, e.g., LAN Moonlight).
        // - Peer Q is NOT connected (`connected: false`).
        // - Peer R is NOT connected (`connected: false`).
        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(vec![
                PairedEngineClient {
                    uuid: "eng-peer-p".to_string(),
                    name: "Peer P (Pre-existing LAN)".to_string(),
                    permission: same_account_default_media_permission(),
                    always_use_virtual_display: false,
                    connected: true,
                    spki_sha256: Some(spki_p.to_string()),
                    paired_at: None,
                },
                PairedEngineClient {
                    uuid: "eng-peer-q".to_string(),
                    name: "Peer Q (Unused Grant)".to_string(),
                    permission: LinkPulsePermission::view_only(),
                    always_use_virtual_display: false,
                    connected: false,
                    spki_sha256: Some(spki_q.to_string()),
                    paired_at: None,
                },
                PairedEngineClient {
                    uuid: "eng-peer-r".to_string(),
                    name: "Peer R (Real Assist)".to_string(),
                    permission: LinkPulsePermission::view_only(),
                    always_use_virtual_display: false,
                    connected: false,
                    spki_sha256: Some(spki_r.to_string()),
                    paired_at: None,
                },
            ]),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let local_id = engine.local_host_state().device_id;
        let stream_ctrl = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());
        let send_float = send_float::SendFloatController::new(false);

        // === Case 1 (Untracked pre-existing stream): Peer P ALREADY connected before activation ===
        let sid_unused_p = Uuid::new_v4();
        let baseline_p = is_peer_currently_connected(
            hc.as_ref(),
            engine.trust_store().as_ref(),
            spki_p,
            "peer-p-dev",
        )
        .await;
        assert!(
            baseline_p,
            "N12 Case 1: Peer P must be detected as already connected at activation baseline"
        );
        assert!(handle_assist_session_activated_event_with_baseline(
            Uuid::new_v4(),
            sid_unused_p,
            &local_id,
            "peer-p-dev",
            spki_p,
            SessionPermission::view_only(),
            Utc::now() + chrono::Duration::minutes(10),
            baseline_p,
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));
        // Even after enrichment runs while Peer P is connected, `sid_unused_p`
        // MUST stay `media_confirmed == false` because `baseline_peer_connected == true`!
        let clients_snap = hc.clients.lock().unwrap().clone();
        enrich_confirmed_hosted_media_uuids(&hosted_media_sessions, &clients_snap);
        {
            let guard = hosted_media_sessions.lock().unwrap();
            let rec = guard.get(&sid_unused_p).expect("record exists");
            assert!(rec.view_permitted);
            assert!(rec.baseline_peer_connected);
            assert!(
                !rec.media_confirmed,
                "N12 Case 1: baseline-connected peer MUST NOT promote unused assist to media_confirmed"
            );
        }
        handle_session_grant_revoked_event(
            sid_unused_p,
            &local_id,
            None,
            Some("unused view assist revoked"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert!(
            hc.calls.lock().unwrap().is_empty(),
            "N12 Case 1: revoking unused assist grant MUST NEVER disconnect Peer P's untracked pre-existing stream!"
        );

        // === Case 2 (Unused assist grant never confirmed): Peer Q disconnected at activation ===
        let sid_unused_q = Uuid::new_v4();
        let baseline_q = is_peer_currently_connected(
            hc.as_ref(),
            engine.trust_store().as_ref(),
            spki_q,
            "peer-q-dev",
        )
        .await;
        assert!(!baseline_q, "Peer Q is disconnected at activation baseline");
        assert!(handle_assist_session_activated_event_with_baseline(
            Uuid::new_v4(),
            sid_unused_q,
            &local_id,
            "peer-q-dev",
            spki_q,
            SessionPermission::view_only(),
            Utc::now() + chrono::Duration::minutes(10),
            baseline_q,
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));
        // Suppose an unrelated stream for Peer Q connects later WITHOUT confirming `sid_unused_q`.
        {
            let mut guard = hc.clients.lock().unwrap();
            guard
                .iter_mut()
                .find(|c| c.uuid == "eng-peer-q")
                .unwrap()
                .connected = true;
        }
        assert!(
            !hosted_media_sessions
                .lock()
                .unwrap()
                .get(&sid_unused_q)
                .unwrap()
                .media_confirmed
        );
        handle_session_grant_revoked_event(
            sid_unused_q,
            &local_id,
            None,
            Some("unconfirmed assist revoked"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert!(
            hc.calls.lock().unwrap().is_empty(),
            "N12 Case 2: revoking unconfirmed (`media_confirmed == false`) assist grant MUST NEVER call disconnect_session!"
        );

        // === Case 3 (Single unambiguous pending assist media stream — C13 + N12) ===
        let sid_assist_r = Uuid::new_v4();
        let baseline_r = is_peer_currently_connected(
            hc.as_ref(),
            engine.trust_store().as_ref(),
            spki_r,
            "peer-r-dev",
        )
        .await;
        assert!(!baseline_r, "Peer R is disconnected at activation baseline");
        assert!(handle_assist_session_activated_event_with_baseline(
            Uuid::new_v4(),
            sid_assist_r,
            &local_id,
            "peer-r-dev",
            spki_r,
            SessionPermission::view_only(),
            Utc::now() + chrono::Duration::minutes(10),
            baseline_r,
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));
        // Peer R now transitions disconnected -> connected AFTER activation with strictly ONE pending grant!
        {
            let mut guard = hc.clients.lock().unwrap();
            guard
                .iter_mut()
                .find(|c| c.uuid == "eng-peer-r")
                .unwrap()
                .connected = true;
        }
        let clients_after_r = hc.clients.lock().unwrap().clone();
        enrich_confirmed_hosted_media_uuids(&hosted_media_sessions, &clients_after_r);
        {
            let guard = hosted_media_sessions.lock().unwrap();
            assert!(
                guard.get(&sid_assist_r).unwrap().media_confirmed,
                "N12 Case 3 (C13): single unambiguous pending grant MUST promote media_confirmed = true when Peer R connects"
            );
        }
        // Revoking the confirmed `sid_assist_r` DOES issue targeted `disconnect_session(Some("eng-peer-r"))`!
        handle_session_grant_revoked_event(
            sid_assist_r,
            &local_id,
            None,
            Some("confirmed assist revoked"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert_eq!(
            hc.calls.lock().unwrap().clone(),
            vec!["disconnect:Some(\"eng-peer-r\")".to_string()],
            "N12 Case 3 (C13): revoking confirmed assist media session MUST call targeted disconnect_session(Some(\"eng-peer-r\"))"
        );

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n12_two_concurrent_pending_view_grants_for_same_peer_remain_ambiguous_and_never_guess_chronologically() {
        use std::sync::atomic::AtomicBool;

        let dir = std::env::temp_dir().join(format!("lp-n12-ambiguous-{}", Uuid::new_v4()));
        let spki_p = "spki-a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
        let spki_p2 = "spki-b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";

        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(vec![
                PairedEngineClient {
                    uuid: "eng-peer-p".to_string(),
                    name: "Peer P (Two Concurrent Grants)".to_string(),
                    permission: LinkPulsePermission::view_only(),
                    always_use_virtual_display: false,
                    connected: false,
                    spki_sha256: Some(spki_p.to_string()),
                    paired_at: None,
                },
                PairedEngineClient {
                    uuid: "eng-peer-p2".to_string(),
                    name: "Peer P2 (Single Unambiguous Grant)".to_string(),
                    permission: LinkPulsePermission::view_only(),
                    always_use_virtual_display: false,
                    connected: false,
                    spki_sha256: Some(spki_p2.to_string()),
                    paired_at: None,
                },
            ]),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let local_id = engine.local_host_state().device_id;
        let stream_ctrl = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());
        let send_float = send_float::SendFloatController::new(false);

        let sid_s1 = Uuid::new_v4();
        let sid_s2 = Uuid::new_v4();
        let sid_only = Uuid::new_v4();

        // 1. Activate TWO pending `view_permitted` grants S1 and S2 for the SAME peer P while P is disconnected.
        assert!(!is_peer_currently_connected(
            hc.as_ref(),
            engine.trust_store().as_ref(),
            spki_p,
            "peer-p-dev",
        )
        .await);
        assert!(handle_assist_session_activated_event_with_baseline(
            Uuid::new_v4(),
            sid_s1,
            &local_id,
            "peer-p-dev",
            spki_p,
            SessionPermission::view_only(),
            Utc::now() + chrono::Duration::minutes(10),
            false,
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));
        tokio::time::sleep(Duration::from_millis(5)).await;
        assert!(handle_assist_session_activated_event_with_baseline(
            Uuid::new_v4(),
            sid_s2,
            &local_id,
            "peer-p-dev",
            spki_p,
            SessionPermission::view_only(),
            Utc::now() + chrono::Duration::minutes(10),
            false,
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));

        // 2. Also activate a SINGLE unambiguous pending grant S_only for another peer P2.
        assert!(handle_assist_session_activated_event_with_baseline(
            Uuid::new_v4(),
            sid_only,
            &local_id,
            "peer-p2-dev",
            spki_p2,
            SessionPermission::view_only(),
            Utc::now() + chrono::Duration::minutes(10),
            false,
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));

        // 3. Both P and P2 transition disconnected -> connected.
        {
            let mut guard = hc.clients.lock().unwrap();
            for c in guard.iter_mut() {
                c.connected = true;
            }
        }
        let live_clients = hc.clients.lock().unwrap().clone();
        enrich_confirmed_hosted_media_uuids(&hosted_media_sessions, &live_clients);

        {
            let guard = hosted_media_sessions.lock().unwrap();
            assert!(
                !guard.get(&sid_s1).unwrap().media_confirmed,
                "N12: S1 MUST remain media_confirmed == false when >=2 pending grants exist for peer P (no chronological guessing)"
            );
            assert!(
                !guard.get(&sid_s2).unwrap().media_confirmed,
                "N12: S2 MUST remain media_confirmed == false when >=2 pending grants exist for peer P (no chronological guessing)"
            );
            let only_rec = guard.get(&sid_only).unwrap();
            assert!(
                only_rec.media_confirmed,
                "N12: single unambiguous pending grant S_only for peer P2 MUST transition to media_confirmed == true"
            );
            assert_eq!(only_rec.host_client_uuid.as_deref(), Some("eng-peer-p2"));
        }

        // 4. Revoking S1 MUST NOT invoke disconnect_session (0 disconnects)!
        handle_session_grant_revoked_event(
            sid_s1,
            &local_id,
            None,
            Some("ambiguous S1 revoked"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert!(
            hc.calls.lock().unwrap().is_empty(),
            "N12: revoking ambiguous unconfirmed grant S1 MUST call disconnect_session 0 times"
        );

        // 5. Revoking confirmed S_only for peer P2 DOES invoke targeted disconnect_session(Some("eng-peer-p2"))!
        handle_session_grant_revoked_event(
            sid_only,
            &local_id,
            None,
            Some("confirmed S_only revoked"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert_eq!(
            hc.calls.lock().unwrap().clone(),
            vec!["disconnect:Some(\"eng-peer-p2\")".to_string()],
            "N12: revoking single confirmed grant S_only MUST disconnect eng-peer-p2"
        );

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c13_reconcile_pending_hosted_media_sessions_confirms_without_host_status_updated() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingReconcileHostControl {
            clients: Mutex<Vec<PairedEngineClient>>,
            list_clients_calls: AtomicUsize,
            disconnect_calls: Mutex<Vec<Option<String>>>,
        }

        #[async_trait::async_trait]
        impl HostControlContract for CountingReconcileHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
                let mut st = HostRuntimeStatus::unsupported("mock");
                st.engine_running = true;
                st.allow_remote = true;
                Ok(st)
            }
            async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(
                &self,
                _allow: bool,
            ) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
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
                self.list_clients_calls.fetch_add(1, Ordering::SeqCst);
                Ok(self.clients.lock().unwrap().clone())
            }
            async fn update_client_permission(
                &self,
                _uuid: &str,
                _perm: LinkPulsePermission,
                _always_vdisp: bool,
            ) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn disconnect_session(
                &self,
                client_uuid: Option<&str>,
            ) -> Result<(), HostControlError> {
                self.disconnect_calls
                    .lock()
                    .unwrap()
                    .push(client_uuid.map(ToOwned::to_owned));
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
        }

        let dir = std::env::temp_dir().join(format!("lp-c13-reconcile-{}", Uuid::new_v4()));
        let spki_poll = "spki-c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1";
        let spki_prefetched =
            "spki-d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2";

        let hc = Arc::new(CountingReconcileHostControl {
            clients: Mutex::new(vec![
                PairedEngineClient {
                    uuid: "eng-c13-poll".to_string(),
                    name: "Poll Peer".to_string(),
                    permission: LinkPulsePermission::view_only(),
                    always_use_virtual_display: false,
                    connected: false,
                    spki_sha256: Some(spki_poll.to_string()),
                    paired_at: None,
                },
                PairedEngineClient {
                    uuid: "eng-c13-prefetched".to_string(),
                    name: "Prefetched Peer".to_string(),
                    permission: LinkPulsePermission::view_only(),
                    always_use_virtual_display: false,
                    connected: false,
                    spki_sha256: Some(spki_prefetched.to_string()),
                    paired_at: None,
                },
            ]),
            list_clients_calls: AtomicUsize::new(0),
            disconnect_calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let local_id = engine.local_host_state().device_id;
        let stream_ctrl = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());
        let send_float = send_float::SendFloatController::new(false);

        // 1. Idle path: zero pending sessions -> zero `list_clients()` IPC overhead!
        assert!(!has_pending_unconfirmed_hosted_media_sessions(&hosted_media_sessions));
        assert!(
            !reconcile_pending_hosted_media_sessions(hc.as_ref(), &hosted_media_sessions, None)
                .await
        );
        assert_eq!(
            hc.list_clients_calls.load(Ordering::SeqCst),
            0,
            "C13: idle reconciliation MUST NOT call host_control.list_clients()"
        );

        // 2. Activate a single unambiguous pending assist grant while peer is disconnected.
        let sid_poll = Uuid::new_v4();
        assert!(handle_assist_session_activated_event_with_baseline(
            Uuid::new_v4(),
            sid_poll,
            &local_id,
            "poll-peer-dev",
            spki_poll,
            SessionPermission::view_only(),
            Utc::now() + chrono::Duration::minutes(10),
            false,
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));
        assert!(has_pending_unconfirmed_hosted_media_sessions(&hosted_media_sessions));

        // Still disconnected -> reconciliation queries `list_clients()` once, remains unconfirmed.
        assert!(
            reconcile_pending_hosted_media_sessions(hc.as_ref(), &hosted_media_sessions, None).await
        );
        assert_eq!(hc.list_clients_calls.load(Ordering::SeqCst), 1);
        assert!(
            !hosted_media_sessions
                .lock()
                .unwrap()
                .get(&sid_poll)
                .unwrap()
                .media_confirmed
        );

        // 3. Peer transitions `connected == true` WITHOUT any `EngineEvent::HostStatusUpdated`!
        {
            let mut guard = hc.clients.lock().unwrap();
            guard
                .iter_mut()
                .find(|c| c.uuid == "eng-c13-poll")
                .unwrap()
                .connected = true;
        }
        assert!(
            reconcile_pending_hosted_media_sessions(hc.as_ref(), &hosted_media_sessions, None).await
        );
        assert_eq!(hc.list_clients_calls.load(Ordering::SeqCst), 2);
        {
            let guard = hosted_media_sessions.lock().unwrap();
            let rec = guard.get(&sid_poll).unwrap();
            assert!(
                rec.media_confirmed,
                "C13: reconcile_pending_hosted_media_sessions must confirm pending assist session without HostStatusUpdated"
            );
            assert_eq!(rec.host_client_uuid.as_deref(), Some("eng-c13-poll"));
        }

        // 4. Once confirmed with UUID populated, reconciliation returns to zero-overhead idle!
        assert!(!has_pending_unconfirmed_hosted_media_sessions(&hosted_media_sessions));
        assert!(
            !reconcile_pending_hosted_media_sessions(hc.as_ref(), &hosted_media_sessions, None)
                .await
        );
        assert_eq!(
            hc.list_clients_calls.load(Ordering::SeqCst),
            2,
            "C13: confirmed session must not trigger further list_clients() polling"
        );

        // Revoking `sid_poll` now disconnects `eng-c13-poll` reliably without manual `recheck_host`!
        handle_session_grant_revoked_event(
            sid_poll,
            &local_id,
            None,
            Some("c13 reconciled assist revoked"),
            &engine,
            &stream_ctrl,
            hc.as_ref(),
            &hosted_media_sessions,
            &send_float,
            None,
        )
        .await;
        assert_eq!(
            hc.disconnect_calls.lock().unwrap().clone(),
            vec![Some("eng-c13-poll".to_string())]
        );

        // 5. Prefetched path (used by `list_trusted_clients`): confirms using passed slice with 0 extra IPC calls!
        let sid_prefetched = Uuid::new_v4();
        assert!(handle_assist_session_activated_event_with_baseline(
            Uuid::new_v4(),
            sid_prefetched,
            &local_id,
            "prefetched-peer-dev",
            spki_prefetched,
            SessionPermission::view_only(),
            Utc::now() + chrono::Duration::minutes(10),
            false,
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));
        {
            let mut guard = hc.clients.lock().unwrap();
            guard
                .iter_mut()
                .find(|c| c.uuid == "eng-c13-prefetched")
                .unwrap()
                .connected = true;
        }
        let prefetched = hc.clients.lock().unwrap().clone();
        assert!(
            reconcile_pending_hosted_media_sessions(
                hc.as_ref(),
                &hosted_media_sessions,
                Some(&prefetched),
            )
            .await
        );
        assert_eq!(
            hc.list_clients_calls.load(Ordering::SeqCst),
            2,
            "C13: list_trusted_clients prefetched reconciliation must not make a duplicate list_clients() IPC call"
        );
        assert!(
            hosted_media_sessions
                .lock()
                .unwrap()
                .get(&sid_prefetched)
                .unwrap()
                .media_confirmed
        );

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn i18_lib_assist_activation_does_not_unilaterally_enable_send_float_without_validated_gate() {
        use std::sync::atomic::AtomicBool;

        let dir = std::env::temp_dir().join(format!("lp-i18-single-owner-{}", Uuid::new_v4()));
        let spki_ctrl = "spki-e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3e3";

        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(Vec::new()),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let local_id = engine.local_host_state().device_id;
        let business = Arc::new(business_commands::BusinessRuntime::new(dir.clone()));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());

        let sid_view_upload = Uuid::new_v4();
        let sid_tool_upload = Uuid::new_v4();

        // Activate a view + file_upload assist session through `lib.rs` handler.
        assert!(handle_assist_session_activated_event_with_baseline(
            Uuid::new_v4(),
            sid_view_upload,
            &local_id,
            "unverified-ctrl-1",
            spki_ctrl,
            SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    file_upload: true,
                    ..ToolPermission::none()
                },
            },
            Utc::now() + chrono::Duration::minutes(10),
            false,
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));

        // Activate a tool-only + file_upload assist session through `lib.rs` handler.
        assert!(handle_assist_session_activated_event_with_baseline(
            Uuid::new_v4(),
            sid_tool_upload,
            &local_id,
            "unverified-ctrl-2",
            spki_ctrl,
            SessionPermission::tools_only(ToolPermission {
                file_upload: true,
                ..ToolPermission::none()
            }),
            Utc::now() + chrono::Duration::minutes(10),
            false,
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));

        // `lib.rs` owns `hosted_media_sessions` tracking (`view == true` only)...
        {
            let guard = hosted_media_sessions.lock().unwrap();
            let rec = guard.get(&sid_view_upload).expect("view session tracked");
            assert!(rec.view_permitted);
            assert!(!rec.media_confirmed);
            assert!(!guard.contains_key(&sid_tool_upload));
        }

        // ...while `business_commands.rs` is the SINGLE authoritative owner of `send_float` activation!
        // `lib.rs` MUST NEVER unilaterally enable `send_float` without validated SPKI/bus intersection.
        let gate = business.send_float.gate_state();
        assert!(!gate.active_hosted_session);
        assert!(gate.session_id.is_none());
        assert!(gate.active_peer_id.is_none());
        assert!(!gate.file_upload_granted);
        assert!(!gate.file_permission_granted);
        assert!(business.send_float.evaluate_gate().is_err());
        assert!(business.send_float.set_visible(true, None).is_err());

        engine.shutdown().await;
        drop(business);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w10_c13_lagged_broadcast_consumer_recovers_missed_revocation_and_disconnects_confirmed_media() {
        use std::sync::atomic::AtomicBool;

        let dir = std::env::temp_dir().join(format!("lp-w10-c13-host-lag-{}", Uuid::new_v4()));
        let spki = "spki-4242424242424242424242424242424242424242424242424242424242424242";
        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "eng-lag-uuid".to_string(),
                name: "Lag Ctrl".to_string(),
                connected: true,
                spki_sha256: Some(spki.to_string()),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                paired_at: None,
            }]),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let business = Arc::new(business_commands::BusinessRuntime::new(dir.clone()));
        let streaming = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());

        let sid_confirmed = Uuid::new_v4();
        assert!(record_hosted_media_session(
            &hosted_media_sessions,
            sid_confirmed,
            Some("ctrl-lag"),
            Some(spki),
            Some("eng-lag-uuid"),
            true,
            None,
        ));

        let local_dev = engine.local_host_state().device_id;
        let before_seq = engine.latest_revoked_session_seq();
        let mut lagged_rx = engine.subscribe();

        // Emit target revocation followed by 4,200 extra events (>4,096 journal cap!) so BOTH
        // `lagged_rx` lags AND the bounded revocation journal genuinely wraps around!
        engine.record_and_broadcast_session_grant_revoked(
            sid_confirmed,
            local_dev.clone(),
            None,
            Some("offline replay burst".to_string()),
        );
        for _ in 0..4200 {
            engine.record_and_broadcast_session_grant_revoked(
                Uuid::new_v4(),
                local_dev.clone(),
                None,
                None,
            );
        }
        assert!(matches!(
            lagged_rx.recv().await,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_))
        ));

        // Recovering via `recover_lagged_revocations_for_host` MUST disconnect the confirmed media!
        let after_seq = recover_lagged_revocations_for_host(
            before_seq,
            &engine,
            &streaming,
            hc.as_ref(),
            &hosted_media_sessions,
            &business.send_float,
            None,
        )
        .await;
        assert!(after_seq > before_seq);
        assert!(
            !hosted_media_sessions.lock().unwrap().contains_key(&sid_confirmed),
            "C13: lagged recovery must remove revoked hosted_media_sessions record"
        );
        let calls = hc.calls.lock().unwrap().clone();
        assert!(
            calls.iter().any(|c| c == "disconnect:Some(\"eng-lag-uuid\")"),
            "C13: lagged recovery MUST invoke targeted disconnect_session for confirmed media; saw {calls:?}"
        );

        engine.shutdown().await;
        drop(business);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w12_n21_duplicate_assist_activation_preserves_initial_baseline_and_allows_media_revocation() {
        use std::sync::atomic::AtomicBool;

        let dir = std::env::temp_dir().join(format!("lp-w12-n21-dup-act-{}", Uuid::new_v4()));
        let spki = "spki-2121212121212121212121212121212121212121212121212121212121212121";
        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(Vec::new()), // Disconnected at first activation!
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let _ = engine.set_allow_remote(true).await;
        let business = Arc::new(business_commands::BusinessRuntime::new(dir.clone()));
        let streaming = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());

        let local_id = engine.local_host_state().device_id;
        let assist_id = Uuid::new_v4();
        let sid = Uuid::new_v4();
        let exp = Utc::now() + chrono::Duration::minutes(10);

        // 1. First `AssistSessionActivated` arrives while peer is disconnected -> baseline = false.
        let baseline_1 = is_peer_currently_connected(
            hc.as_ref(),
            engine.trust_store().as_ref(),
            spki,
            "ctrl-n21",
        )
        .await;
        assert!(!baseline_1);
        assert!(handle_assist_session_activated_event_with_baseline(
            assist_id,
            sid,
            &local_id,
            "ctrl-n21",
            spki,
            SessionPermission::view_only(),
            exp,
            baseline_1,
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));

        // 2. Peer connects to host media engine BEFORE confirmation runs.
        hc.clients.lock().unwrap().push(PairedEngineClient {
            uuid: "eng-n21-uuid".to_string(),
            name: "Ctrl N21".to_string(),
            connected: true,
            spki_sha256: Some(spki.to_string()),
            permission: LinkPulsePermission::full_control(),
            always_use_virtual_display: false,
            paired_at: None,
        });

        // 3. Duplicate `AssistSessionActivated` arrives (e.g. live push + Phase 3 replay).
        //    Resampled `baseline_2` is `true`, but the existing record MUST preserve its
        //    original `baseline_peer_connected == false` (N21)!
        let baseline_2 = is_peer_currently_connected(
            hc.as_ref(),
            engine.trust_store().as_ref(),
            spki,
            "ctrl-n21",
        )
        .await;
        assert!(baseline_2);
        assert!(handle_assist_session_activated_event_with_baseline(
            assist_id,
            sid,
            &local_id,
            "ctrl-n21",
            spki,
            SessionPermission::view_only(),
            exp,
            baseline_2,
            &engine,
            engine.trust_store().as_ref(),
            &hosted_media_sessions,
            None,
        ));

        {
            let guard = hosted_media_sessions.lock().unwrap();
            let rec = guard.get(&sid).expect("hosted media record must exist");
            assert!(
                !rec.baseline_peer_connected,
                "N21 violation: duplicate activation overwrote initial baseline_peer_connected=false with true!"
            );
        }

        // 4. Reconciliation now confirms media ownership and revocation disconnects the peer!
        let clients_now = hc.clients.lock().unwrap().clone();
        enrich_confirmed_hosted_media_uuids(&hosted_media_sessions, &clients_now);
        assert!(
            hosted_media_sessions
                .lock()
                .unwrap()
                .get(&sid)
                .expect("record")
                .media_confirmed,
            "N21: single unambiguous pending grant must confirm after duplicate activation preserved baseline=false"
        );

        handle_session_grant_revoked_event(
            sid,
            &local_id,
            Some(assist_id),
            Some("revoked after duplicate activation"),
            &engine,
            &streaming,
            hc.as_ref(),
            &hosted_media_sessions,
            &business.send_float,
            None,
        )
        .await;
        let calls = hc.calls.lock().unwrap().clone();
        assert!(
            calls.iter().any(|c| c == "disconnect:Some(\"eng-n21-uuid\")"),
            "N21: revocation after duplicate activation MUST disconnect confirmed media; saw {calls:?}"
        );

        engine.shutdown().await;
        drop(business);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w13_c13_host_only_wraparound_cancels_revoked_pending_stream_without_collateral_replacement_cancel() {
        use std::sync::atomic::AtomicBool;

        let dir = std::env::temp_dir().join(format!("lp-w13-c13-host-wrap-{}", Uuid::new_v4()));
        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(Vec::new()),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let business = Arc::new(business_commands::BusinessRuntime::new(dir.clone()));
        let streaming = LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        ));
        let hosted_media_sessions: Mutex<HashMap<Uuid, HostedMediaSessionRecord>> =
            Mutex::new(HashMap::new());

        let local_dev = engine.local_host_state().device_id;
        let sid_revoked_pending = Uuid::new_v4();
        let remote_peer_id = "remote-target-different-from-local";
        assert_ne!(remote_peer_id, local_dev);

        // Part A: Host-only wraparound (>4,096) with a revoked pending outbound stream targeting
        // a remote peer (distinct from `local_dev`) MUST cancel that pending stream by session_id!
        streaming.register_test_pending_attempt_with_session(
            remote_peer_id,
            Some(sid_revoked_pending),
            None,
        );
        assert!(!streaming.is_test_pending_attempt_cancelled());

        let before_seq = engine.latest_revoked_session_seq();
        let mut lagged_rx = engine.subscribe();
        engine.record_and_broadcast_session_grant_revoked(
            sid_revoked_pending,
            remote_peer_id.to_string(),
            None,
            Some("revoked pending outbound session".to_string()),
        );
        for _ in 0..4200 {
            engine.record_and_broadcast_session_grant_revoked(
                Uuid::new_v4(),
                local_dev.clone(),
                None,
                None,
            );
        }
        assert!(matches!(
            lagged_rx.recv().await,
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_))
        ));

        let after_seq = recover_lagged_revocations_for_host(
            before_seq,
            &engine,
            &streaming,
            hc.as_ref(),
            &hosted_media_sessions,
            &business.send_float,
            None,
        )
        .await;
        assert!(after_seq > before_seq);
        assert!(
            streaming.is_test_pending_attempt_cancelled(),
            "C13: host-only wraparound recovery MUST cancel revoked pending stream via disconnect_session(sid)!"
        );

        // Part B: Revoking an older session_id targeting the EXACT SAME `remote_peer_id` MUST NOT
        // collaterally cancel a same-peer replacement pending attempt bound to a new `session_id`!
        let sid_older_revoked = Uuid::new_v4();
        let sid_replacement_pending = Uuid::new_v4();
        streaming.register_test_pending_attempt_with_session(
            remote_peer_id,
            Some(sid_replacement_pending),
            None,
        );
        assert!(!streaming.is_test_pending_attempt_cancelled());

        handle_session_grant_revoked_event(
            sid_older_revoked,
            remote_peer_id,
            None,
            Some("older session revoked on same peer"),
            &engine,
            &streaming,
            hc.as_ref(),
            &hosted_media_sessions,
            &business.send_float,
            None,
        )
        .await;
        assert!(
            !streaming.is_test_pending_attempt_cancelled(),
            "C13: revoking older session_id for the SAME peer MUST NOT collaterally cancel replacement pending attempt!"
        );

        // Part C: A genuinely sessionless pending handshake (`session_id: None`) targeting the
        // same `remote_peer_id` IS still cancelled cleanly by the atomic sessionless fallback.
        streaming.register_test_pending_attempt_with_session(remote_peer_id, None, None);
        assert!(!streaming.is_test_pending_attempt_cancelled());
        handle_session_grant_revoked_event(
            sid_older_revoked,
            remote_peer_id,
            None,
            Some("sessionless handshake cancelled on same peer"),
            &engine,
            &streaming,
            hc.as_ref(),
            &hosted_media_sessions,
            &business.send_float,
            None,
        )
        .await;
        assert!(
            streaming.is_test_pending_attempt_cancelled(),
            "C13: genuinely sessionless pending handshake for the revoked peer MUST still be cancelled!"
        );

        engine.shutdown().await;
        drop(business);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w13_n19_signaling_expired_assist_activation_propagates_to_desktop_teardown() {
        use std::sync::atomic::AtomicBool;
        use linkpulse_proto::SignalingMessage;

        let dir = std::env::temp_dir().join(format!("lp-w13-n19-sig-exp-{}", Uuid::new_v4()));
        let spki = "spki-1313131313131313131313131313131313131313131313131313131313131313";
        let hc = Arc::new(MockAtomicRevokeHostControl {
            clients: Mutex::new(vec![PairedEngineClient {
                uuid: "eng-sig-exp-uuid".to_string(),
                name: "Ctrl Sig Exp".to_string(),
                connected: true,
                spki_sha256: Some(spki.to_string()),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                paired_at: None,
            }]),
            fail_revoke: AtomicBool::new(false),
            ignore_perm_update: AtomicBool::new(false),
            calls: Mutex::new(Vec::new()),
        });

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.host_control = Arc::clone(&hc) as Arc<dyn HostControlContract>;

        let engine = LinkPulseEngine::start(cfg).await.expect("start engine");
        let _ = engine.set_allow_remote(true).await;
        let business = Arc::new(business_commands::BusinessRuntime::new(dir.clone()));
        let streaming = Arc::new(LiveStreamingController::from_identity(Arc::new(
            ClientIdentity::generate_ephemeral().expect("gen client id"),
        )));
        let hosted_media_sessions = Arc::new(Mutex::new(HashMap::new()));
        business.bind_test_reaper_with_host_control_and_media_sessions(
            engine.session_authority(),
            &streaming,
            Arc::clone(&hc) as Arc<dyn HostControlContract>,
            engine.trust_store(),
            Arc::clone(&hosted_media_sessions),
        );

        let local_dev = engine.local_host_state().device_id;
        let assist_id = Uuid::new_v4();
        let sid = Uuid::new_v4();

        // Seed confirmed hosted media + active send-float record for `sid`.
        assert!(record_hosted_media_session(
            hosted_media_sessions.as_ref(),
            sid,
            Some("ctrl-sig-exp"),
            Some(spki),
            Some("eng-sig-exp-uuid"),
            true,
            None,
        ));
        business.assist.record_activated_hosted_session(
            assist_id,
            sid,
            local_dev.clone(),
            "ctrl-sig-exp".to_string(),
            spki.to_string(),
            SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    file_upload: true,
                    ..ToolPermission::none()
                },
            },
            Utc::now() + chrono::Duration::minutes(5),
            Utc::now(),
        );
        business.send_float.sync_hosted_session(
            true,
            Some(sid),
            Some("ctrl-sig-exp".to_string()),
            true,
            false,
            None,
        );
        assert!(business.send_float.gate_state().file_upload_granted);

        // Feed an ALREADY-EXPIRED `SignalingMessage::AssistSessionActivated` through the REAL
        // production `engine.handle_signaling_message(...)` entry point!
        let mut ev_rx = engine.subscribe();
        engine
            .handle_signaling_message(SignalingMessage::AssistSessionActivated {
                assist_id,
                session_id: sid,
                target_device_id: local_dev.clone(),
                controller_device_id: "ctrl-sig-exp".to_string(),
                controller_spki_sha256: spki.to_string(),
                allowed_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        file_upload: true,
                        ..ToolPermission::none()
                    },
                },
                expires_at: Utc::now() - chrono::Duration::seconds(5),
            })
            .await;

        let ev = tokio::time::timeout(Duration::from_secs(2), ev_rx.recv())
            .await
            .expect("must emit lifecycle event")
            .unwrap();
        let (rev_sid, rev_target, rev_assist, rev_reason) = match ev.clone() {
            EngineEvent::SessionGrantRevoked {
                session_id,
                target_device_id,
                assist_id,
                reason,
            } => (session_id, target_device_id, assist_id, reason),
            other => panic!("N19: expected SessionGrantRevoked from expired signaling activation, got {other:?}"),
        };
        assert_eq!(rev_sid, sid);
        assert_eq!(rev_assist, Some(assist_id));

        // Dispatch to BOTH desktop consumers (`lib.rs` host handler + `BusinessRuntime`).
        handle_session_grant_revoked_event(
            rev_sid,
            &rev_target,
            rev_assist,
            rev_reason.as_deref(),
            &engine,
            streaming.as_ref(),
            hc.as_ref(),
            hosted_media_sessions.as_ref(),
            &business.send_float,
            None,
        )
        .await;
        business.handle_test_engine_event(&engine, ev).await;

        assert!(!business.send_float.gate_state().file_upload_granted);
        assert!(business.assist.active_hosted_sessions(Utc::now()).is_empty());
        let calls = hc.calls.lock().unwrap().clone();
        assert!(
            calls.iter().any(|c| c == "disconnect:Some(\"eng-sig-exp-uuid\")"),
            "N19: expired signaling AssistSessionActivated MUST immediately disconnect confirmed hosted media; saw {calls:?}"
        );

        engine.shutdown().await;
        drop(business);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn get_host_status_reconciles_1_to_0_immediately_without_stale_high_water_clamp() {
        use std::sync::atomic::AtomicU32;

        struct DynamicSessionHostControl {
            active_sessions: AtomicU32,
            connected_clients: Mutex<Vec<PairedEngineClient>>,
        }

        #[async_trait::async_trait]
        impl HostControlContract for DynamicSessionHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
                let mut st = HostRuntimeStatus::unsupported("dynamic-session-test");
                st.allow_remote = true;
                st.engine_installed = true;
                st.engine_running = true;
                st.active_sessions = self.active_sessions.load(Ordering::Acquire);
                Ok(st)
            }
            async fn probe(&self, _allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
            }
            async fn set_allow_remote(
                &self,
                _allow: bool,
            ) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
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
                Ok(())
            }
            async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
                Ok(self.connected_clients.lock().unwrap().clone())
            }
            async fn update_client_permission(
                &self,
                _uuid: &str,
                _perm: LinkPulsePermission,
                _always_vdisp: bool,
            ) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn disconnect_session(
                &self,
                _uuid: Option<&str>,
            ) -> Result<(), HostControlError> {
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
        }

        let dir = std::env::temp_dir().join(format!("lp-host-status-reconcile-{}", Uuid::new_v4()));
        let trust_store = TrustStore::open(&dir).expect("trust store");
        let hosted_media = Mutex::new(HashMap::new());
        let tracker = Arc::new(host_controlled::HostControlledTracker::new());
        let hc = DynamicSessionHostControl {
            active_sessions: AtomicU32::new(0),
            connected_clients: Mutex::new(vec![PairedEngineClient {
                uuid: "ctrl-mac".to_string(),
                name: "fireworksdeMacBook-Air".to_string(),
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                connected: true,
                spki_sha256: None,
                paired_at: None,
            }]),
        };

        // Seed tracker with active session = 1 (even if status.active_sessions lagged at 0)
        let seed_clients = hc.list_clients().await.unwrap();
        let _ = tracker.reconcile(
            hc.status().await.unwrap(),
            Some(&seed_clients),
            Some(&trust_store),
            1000,
        );
        assert_eq!(tracker.current_active_sessions(), 1);

        // While client is still connected, get_host_status reconciles active_sessions == 1
        let st_active = fetch_and_reconcile_host_status_inner(
            &hc,
            &hosted_media,
            &trust_store,
            &tracker,
            None,
            None,
        )
        .await
        .expect("fetch active status");
        assert_eq!(st_active.active_sessions, 1);
        assert_eq!(tracker.current_active_sessions(), 1);

        // Once the controller disconnects, get_host_status MUST immediately drop 1 -> 0
        // (no stale monotonic high-water clamp returning 1!)
        hc.connected_clients.lock().unwrap().clear();
        hc.active_sessions.store(0, Ordering::Release);

        let st_ended = fetch_and_reconcile_host_status_inner(
            &hc,
            &hosted_media,
            &trust_store,
            &tracker,
            None,
            None,
        )
        .await
        .expect("fetch ended status");
        assert_eq!(st_ended.active_sessions, 0);
        assert_eq!(tracker.current_active_sessions(), 0);
        assert!(tracker.current_snapshot().controllers.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn fetch_and_reconcile_host_status_returns_latest_effective_status_on_stale_rejection() {
        use linkpulse_proto::{HostCapabilities, HostSupportLevel, HOST_CONTRACT_VERSION};

        struct GatedStaleHostControl {
            entered_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
            release_rx: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
        }

        #[async_trait::async_trait]
        impl HostControlContract for GatedStaleHostControl {
            async fn probe(&self, _allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
            }
            async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
                if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                let rx = self.release_rx.lock().unwrap().take();
                if let Some(rx) = rx {
                    let _ = rx.await;
                }
                Ok(HostRuntimeStatus {
                    contract_version: HOST_CONTRACT_VERSION,
                    support_level: HostSupportLevel::FullHost,
                    allow_remote: true,
                    engine_installed: true,
                    engine_running: true,
                    view_only_enforced: false,
                    low_power_mode_enabled: false,
                    active_sessions: 1,
                    host_spki_sha256: None,
                    degradation: None,
                    missing_permissions: Vec::new(),
                    capabilities: HostCapabilities::default(),
                    summary: "stale active status".to_string(),
                    updated_at: Utc::now(),
                })
            }
            async fn set_allow_remote(
                &self,
                _allow: bool,
            ) -> Result<HostRuntimeStatus, HostControlError> {
                self.status().await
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
                Ok(())
            }
            async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
                Ok(vec![PairedEngineClient {
                    uuid: "ctrl-stale".to_string(),
                    name: "StaleMac".to_string(),
                    permission: LinkPulsePermission::full_control(),
                    always_use_virtual_display: false,
                    connected: true,
                    spki_sha256: None,
                    paired_at: None,
                }])
            }
            async fn update_client_permission(
                &self,
                _uuid: &str,
                _perm: LinkPulsePermission,
                _always_vdisp: bool,
            ) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
                Ok(())
            }
            async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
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
        }

        let dir = std::env::temp_dir().join(format!("lp-host-stale-reject-{}", Uuid::new_v4()));
        let trust_store = Arc::new(TrustStore::open(&dir).expect("trust store"));
        let hosted_media = Arc::new(Mutex::new(HashMap::new()));
        let tracker = Arc::new(host_controlled::HostControlledTracker::new());

        // Seed tracker with an active session first so `last_effective_status` exists.
        let initial_status = HostRuntimeStatus {
            contract_version: HOST_CONTRACT_VERSION,
            support_level: HostSupportLevel::FullHost,
            allow_remote: true,
            engine_installed: true,
            engine_running: true,
            view_only_enforced: false,
            low_power_mode_enabled: false,
            active_sessions: 1,
            host_spki_sha256: Some("spki-1111111111111111111111111111111111111111111111111111111111111111".to_string()),
            degradation: None,
            missing_permissions: Vec::new(),
            capabilities: HostCapabilities::default(),
            summary: String::new(),
            updated_at: Utc::now(),
        };
        let _ = tracker.reconcile(initial_status, None, Some(&trust_store), 1000);
        assert_eq!(tracker.current_active_sessions(), 1);

        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let hc = Arc::new(GatedStaleHostControl {
            entered_tx: Mutex::new(Some(entered_tx)),
            release_rx: Mutex::new(Some(release_rx)),
        });

        let hc_task = Arc::clone(&hc);
        let hosted_task = Arc::clone(&hosted_media);
        let ts_task = Arc::clone(&trust_store);
        let tracker_task = Arc::clone(&tracker);
        let probe_handle = tokio::spawn(async move {
            fetch_and_reconcile_host_status_inner(
                hc_task.as_ref(),
                hosted_task.as_ref(),
                ts_task.as_ref(),
                &tracker_task,
                None,
                None,
            )
            .await
        });

        // Wait until the slow IPC probe has allocated its pre-clear `sample_gen` and entered `status()`.
        entered_rx.await.expect("probe entered status()");

        // Explicit disconnect clears controlled state while the probe is still in flight.
        let cleared = tracker.clear();
        assert_eq!(cleared.active_sessions, 0);

        // Release the stale probe (which still reports active_sessions == 1).
        release_tx.send(()).expect("release stale probe");
        let returned = probe_handle
            .await
            .expect("probe task join")
            .expect("probe ok");

        assert_eq!(
            returned.active_sessions, 0,
            "rejected stale IPC status read must return latest effective status (0), never stale 1"
        );
        assert_eq!(tracker.current_active_sessions(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
