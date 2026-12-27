use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use linkpulse_proto::{
    AccountTrustAssertion, ConsumeSessionRequest, SessionGrant, SessionPermission,
};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::{
    auth_policy::{AccountDirectoryProvider, AuthGate, ControlServerAccountDirectory},
    foundation::tls::{constant_time_eq, normalize_spki_sha256, verify_spki_sha256_constant_time},
    foundation::FoundationError,
    trust_store::TrustStore,
};

/// Unified authorization request evaluated by [`SessionAuthority::authorize`].
#[derive(Debug, Clone)]
pub struct SessionAuthRequest {
    pub session_id: Uuid,
    pub controller_device_id: String,
    pub controller_spki_sha256: String,
    pub target_device_id: String,
    pub requested_permissions: SessionPermission,
    pub grant: Option<SessionGrant>,
    pub grant_token: Option<String>,
    pub account_assertion: Option<AccountTrustAssertion>,
    pub now: DateTime<Utc>,
}

/// Host-side one-time session grant token verifier (e.g. Control Server `/sessions/{id}/consume`).
#[async_trait]
pub trait SessionGrantVerifier: Send + Sync {
    async fn verify_and_consume_grant(
        &self,
        session_id: Uuid,
        grant_token: &str,
        controller_spki_sha256: &str,
    ) -> Result<SessionGrant, FoundationError>;
}

/// Production [`SessionGrantVerifier`] delegating to [`ControlServerAccountDirectory::consume_session`].
pub struct ControlServerGrantVerifier {
    directory: Arc<ControlServerAccountDirectory>,
}

impl ControlServerGrantVerifier {
    pub fn new(directory: Arc<ControlServerAccountDirectory>) -> Self {
        Self { directory }
    }
}

#[async_trait]
impl SessionGrantVerifier for ControlServerGrantVerifier {
    async fn verify_and_consume_grant(
        &self,
        session_id: Uuid,
        grant_token: &str,
        controller_spki_sha256: &str,
    ) -> Result<SessionGrant, FoundationError> {
        let req = ConsumeSessionRequest {
            token: grant_token.to_string(),
            controller_spki_sha256: Some(controller_spki_sha256.to_string()),
        };
        let consumed = self
            .directory
            .consume_session(session_id, &req)
            .await
            .map_err(|err| {
                FoundationError::Unauthorized(format!("核销会话授权 Grant 失败: {err}"))
            })?;
        if !consumed.valid {
            return Err(FoundationError::Unauthorized(
                "控制服务器拒绝该会话授权 Grant".to_string(),
            ));
        }
        Ok(SessionGrant {
            session_id: consumed.session_id,
            target_device_id: consumed.target_device_id,
            token: grant_token.to_string(),
            expires_at: Utc::now() + ChronoDuration::minutes(5),
            candidates: Vec::new(),
            controller_spki_sha256: consumed.controller_spki_sha256,
            allowed_permissions: consumed.allowed_permissions,
            revoked: false,
        })
    }
}

/// Host-side authorization decision returning the intersected effective permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAuthDecision {
    pub allowed: bool,
    pub effective_permissions: SessionPermission,
    pub reason: String,
}

/// Broadcast notification emitted whenever [`DefaultSessionAuthority::revoke`] or
/// [`DefaultSessionAuthority::revoke_session`] revokes a controller SPKI or a specific temporary session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRevocationEvent {
    pub spki_sha256: String,
    pub session_id: Option<Uuid>,
    pub reason: String,
    pub revoked_at: DateTime<Utc>,
}

/// Frozen unified Layer-3/4 session authorization & revocation contract.
#[async_trait]
pub trait SessionAuthority: Send + Sync {
    async fn authorize(
        &self,
        req: SessionAuthRequest,
    ) -> Result<SessionAuthDecision, FoundationError>;

    /// Host-local administrative revocation entrypoint.
    ///
    /// Remote bus callers MUST NOT invoke this for arbitrary targets; use [`Self::revoke_from_peer`]
    /// so cross-device revocation is strictly denied.
    async fn revoke(&self, spki_sha256: &str, reason: &str) -> Result<(), FoundationError>;

    /// Remote bus peer revocation entrypoint: strictly permits ONLY authenticated self-revocation
    /// (`caller_spki_sha256 == target_spki_sha256`). Cross-device revocation is restricted to
    /// host-local administrative interfaces.
    async fn revoke_from_peer(
        &self,
        caller_spki_sha256: &str,
        target_spki_sha256: &str,
        reason: &str,
    ) -> Result<(), FoundationError> {
        let caller = caller_spki_sha256.trim();
        let target = target_spki_sha256.trim();
        if caller.is_empty()
            || target.is_empty()
            || !verify_spki_sha256_constant_time(caller, target)
        {
            return Err(FoundationError::Unauthorized(
                "跨设备撤权被拒绝：总线仅允许已认证会话自撤（跨设备撤权仅限本机管理接口）"
                    .to_string(),
            ));
        }
        self.revoke(target, reason).await
    }

    /// Optional broadcast subscription for out-of-band host revocations so active bus servers
    /// immediately cancel live streams and block new openings.
    fn subscribe_revocation_events(&self) -> Option<broadcast::Receiver<SessionRevocationEvent>> {
        None
    }

    /// Revokes ONLY a specific temporary session (e.g., expiring assist grant) without deleting
    /// independent persistent paired controller trust in `TrustStore`.
    async fn revoke_session(
        &self,
        _session_id: Uuid,
        spki_sha256: &str,
        reason: &str,
    ) -> Result<(), FoundationError> {
        self.revoke(spki_sha256, reason).await
    }

    /// Returns the authoritative expiration deadline for an authorized session grant, if any,
    /// so the bus immediately cancels live streams upon grant expiration.
    fn grant_expires_at(&self, _session_id: Uuid) -> Option<DateTime<Utc>> {
        None
    }
}

#[derive(Debug, Clone)]
struct SpkiRevocationRecord {
    revoked_at: DateTime<Utc>,
    reason: String,
}

/// Concrete host-side [`SessionAuthority`] enforcing:
/// - Active [`RemoteAuthPolicy`] via [`AuthGate`] (strict fail-closed under `SameAccountRequired`)
/// - Strict `SessionGrant` / `grant_token` SPKI, target device, session ID, expiry, and revocation verification
/// - Exact permission intersection: `requested ∩ trust_cap ∩ grant_scope`
/// - Block-first SPKI revocation: blocks new sessions + broadcasts revocation before persisting to [`TrustStore`]
pub struct DefaultSessionAuthority {
    local_device_id: String,
    trust_store: Arc<TrustStore>,
    local_account_id: RwLock<Option<String>>,
    account_provider: RwLock<Option<Arc<dyn AccountDirectoryProvider>>>,
    grant_verifier: RwLock<Option<Arc<dyn SessionGrantVerifier>>>,
    registered_grants: RwLock<HashMap<Uuid, SessionGrant>>,
    revoked_spkis: RwLock<HashMap<String, SpkiRevocationRecord>>,
    revoked_sessions: RwLock<HashMap<Uuid, String>>,
    revocation_tx: broadcast::Sender<SessionRevocationEvent>,
}

impl DefaultSessionAuthority {
    pub fn new(local_device_id: impl Into<String>, trust_store: Arc<TrustStore>) -> Self {
        let (revocation_tx, _) = broadcast::channel(64);
        Self {
            local_device_id: local_device_id.into(),
            trust_store,
            local_account_id: RwLock::new(None),
            account_provider: RwLock::new(None),
            grant_verifier: RwLock::new(None),
            registered_grants: RwLock::new(HashMap::new()),
            revoked_spkis: RwLock::new(HashMap::new()),
            revoked_sessions: RwLock::new(HashMap::new()),
            revocation_tx,
        }
    }

    pub fn with_local_account(self, account_id: Option<String>) -> Self {
        if let Ok(mut guard) = self.local_account_id.write() {
            *guard = account_id;
        }
        self
    }

    pub fn with_account_provider(
        self,
        provider: Option<Arc<dyn AccountDirectoryProvider>>,
    ) -> Self {
        if let Ok(mut guard) = self.account_provider.write() {
            *guard = provider;
        }
        self
    }

    pub fn with_grant_verifier(
        self,
        verifier: Option<Arc<dyn SessionGrantVerifier>>,
    ) -> Self {
        if let Ok(mut guard) = self.grant_verifier.write() {
            *guard = verifier;
        }
        self
    }

    pub fn set_grant_verifier(&self, verifier: Option<Arc<dyn SessionGrantVerifier>>) {
        if let Ok(mut guard) = self.grant_verifier.write() {
            *guard = verifier;
        }
    }

    /// Registers a host-verified one-time [`SessionGrant`] that [`Self::authorize`] can validate
    /// and consume when a controller submits its `grant_token` over the `:48191` bus.
    pub fn register_grant(&self, grant: SessionGrant) {
        if let Ok(mut guard) = self.registered_grants.write() {
            guard.insert(grant.session_id, grant);
        }
    }

    pub fn set_account_context(
        &self,
        account_id: Option<String>,
        provider: Option<Arc<dyn AccountDirectoryProvider>>,
    ) {
        if let Ok(mut guard) = self.local_account_id.write() {
            *guard = account_id;
        }
        if let Ok(mut guard) = self.account_provider.write() {
            *guard = provider;
        }
    }

    pub fn revoke_session(&self, session_id: Uuid, reason: impl Into<String>) {
        if let Ok(mut guard) = self.revoked_sessions.write() {
            guard.insert(session_id, reason.into());
        }
    }

    pub fn subscribe_revocations(&self) -> broadcast::Receiver<SessionRevocationEvent> {
        self.revocation_tx.subscribe()
    }
}

#[async_trait]
impl SessionAuthority for DefaultSessionAuthority {
    async fn authorize(
        &self,
        req: SessionAuthRequest,
    ) -> Result<SessionAuthDecision, FoundationError> {
        let spki = req.controller_spki_sha256.trim();
        if spki.is_empty() {
            return Err(FoundationError::Unauthorized(
                "缺少主控端 SPKI 公钥指纹".to_string(),
            ));
        }
        if req.target_device_id.trim().is_empty() || req.target_device_id != self.local_device_id {
            return Err(FoundationError::Unauthorized(
                "会话请求目标设备与本机不匹配".to_string(),
            ));
        }

        if let Some(reason) = self
            .revoked_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&req.session_id)
            .cloned()
        {
            return Err(FoundationError::Revoked(format!(
                "会话已被撤销: {reason}"
            )));
        }

        let canonical_spki = normalize_spki_sha256(spki).unwrap_or_else(|_| spki.to_string());
        let trusted_controller = self
            .trust_store
            .get_controller_by_spki(spki)
            .or_else(|| self.trust_store.get_controller_by_spki(&canonical_spki));

        // Enforce explicit SPKI revocation unless the controller was explicitly re-paired afterward.
        let matching_revocation = {
            let guard = self
                .revoked_spkis
                .read()
                .unwrap_or_else(|e| e.into_inner());
            guard
                .get(&canonical_spki)
                .or_else(|| guard.get(spki))
                .or_else(|| {
                    guard
                        .iter()
                        .find(|(k, _)| verify_spki_sha256_constant_time(k, spki))
                        .map(|(_, v)| v)
                })
                .cloned()
        };
        if let Some(rev) = matching_revocation {
            let re_trusted_after_revoke = trusted_controller
                .as_ref()
                .is_some_and(|ctrl| ctrl.trusted_at > rev.revoked_at);
            if !re_trusted_after_revoke {
                return Err(FoundationError::Revoked(format!(
                    "主控端设备已被撤销: {}",
                    rev.reason
                )));
            }
        }

        // Resolve grant_token into a verified SessionGrant when provided (strict fail-closed).
        let resolved_grant: Option<SessionGrant> = match (&req.grant, &req.grant_token) {
            (Some(grant), Some(raw_token)) => {
                let tok = raw_token.trim();
                if tok.is_empty() || !constant_time_eq(tok.as_bytes(), grant.token.as_bytes()) {
                    return Err(FoundationError::Unauthorized(
                        "会话授权 grant_token 与 Grant 凭据不匹配".to_string(),
                    ));
                }
                Some(grant.clone())
            }
            (Some(grant), None) => Some(grant.clone()),
            (None, Some(raw_token)) => {
                let tok = raw_token.trim();
                if tok.is_empty() {
                    return Err(FoundationError::Unauthorized(
                        "会话授权 grant_token 不能为空".to_string(),
                    ));
                }
                let local_lookup = {
                    let mut guard = self
                        .registered_grants
                        .write()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some(entry) = guard.get(&req.session_id) {
                        if constant_time_eq(tok.as_bytes(), entry.token.as_bytes()) {
                            Some(Ok(guard.remove(&req.session_id).expect("grant exists")))
                        } else {
                            Some(Err(FoundationError::Unauthorized(
                                "会话授权 grant_token 校验失败".to_string(),
                            )))
                        }
                    } else {
                        None
                    }
                };
                match local_lookup {
                    Some(res) => Some(res?),
                    None => {
                        let verifier = self
                            .grant_verifier
                            .read()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone();
                        if let Some(verifier) = verifier {
                            Some(
                                verifier
                                    .verify_and_consume_grant(req.session_id, tok, spki)
                                    .await?,
                            )
                        } else {
                            return Err(FoundationError::Unauthorized(
                                "未找到匹配的会话授权 Grant 或未配置 Grant 校验器，已拒绝授权"
                                    .to_string(),
                            ));
                        }
                    }
                }
            }
            (None, None) => None,
        };

        // Strictly verify SessionGrant whenever present (zero downgrade on failure).
        if let Some(ref grant) = resolved_grant {
            if grant.revoked {
                return Err(FoundationError::Revoked(
                    "会话授权 Grant 已被撤销".to_string(),
                ));
            }
            if grant.session_id != req.session_id {
                return Err(FoundationError::Unauthorized(
                    "会话授权 Grant 的 session_id 不匹配".to_string(),
                ));
            }
            if grant.target_device_id != self.local_device_id
                || grant.target_device_id != req.target_device_id
            {
                return Err(FoundationError::Unauthorized(
                    "会话授权 Grant 目标设备不匹配".to_string(),
                ));
            }
            if req.now >= grant.expires_at {
                return Err(FoundationError::Unauthorized(
                    "会话授权 Grant 已过期".to_string(),
                ));
            }
            match grant
                .controller_spki_sha256
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(bound_spki)
                    if verify_spki_sha256_constant_time(bound_spki, spki)
                        || bound_spki == spki => {}
                Some(_) => {
                    return Err(FoundationError::Unauthorized(
                        "会话授权 Grant 的 SPKI 指纹与主控端不匹配".to_string(),
                    ));
                }
                None => {
                    return Err(FoundationError::Unauthorized(
                        "会话授权 Grant 缺少主控端 SPKI 绑定".to_string(),
                    ));
                }
            }
        }

        // Enforce active RemoteAuthPolicy through AuthGate (never downgrade on failure).
        let policy = self.trust_store.auth_policy();
        let local_account = self
            .local_account_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let account_provider = self
            .account_provider
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        let gate = AuthGate::new(policy)
            .with_local_account(local_account)
            .with_target_device_id(Some(self.local_device_id.clone()))
            .with_account_provider(account_provider);

        gate.evaluate_session_at(
            spki,
            trusted_controller.is_some(),
            req.account_assertion.as_ref(),
            req.now,
        )
        .await
        .map_err(|err| FoundationError::Unauthorized(err.to_string()))?;

        // Compute permission intersection: requested ∩ trust_cap ∩ grant_scope.
        let trust_cap = if trusted_controller.is_some() {
            self.trust_store
                .controller_session_permission_cap(spki)
                .or_else(|| self.trust_store.controller_session_permission_cap(&canonical_spki))
                .unwrap_or_else(SessionPermission::deny_all)
        } else {
            // Same-account verified peer without a local controller record gets least-privilege
            // view + input only (all host tools disabled by default).
            SessionPermission::control_only()
        };

        let mut effective = req.requested_permissions.intersect(&trust_cap);
        if let Some(ref grant) = resolved_grant {
            effective = effective.intersect(&grant.allowed_permissions);
        }
        if !effective.view {
            effective.input = false;
        }
        if !effective.view && !effective.input && !effective.tools.has_any() {
            return Err(FoundationError::Unauthorized(
                "请求权限与本地信任/Grant 上限交集为空，已拒绝授权".to_string(),
            ));
        }

        Ok(SessionAuthDecision {
            allowed: true,
            effective_permissions: effective,
            reason: "authorized".to_string(),
        })
    }

    async fn revoke(&self, spki_sha256: &str, reason: &str) -> Result<(), FoundationError> {
        let spki = spki_sha256.trim();
        if spki.is_empty() {
            return Err(FoundationError::InvalidInput(
                "撤权 SPKI 指纹不能为空".to_string(),
            ));
        }
        let canonical_spki = normalize_spki_sha256(spki).unwrap_or_else(|_| spki.to_string());
        let revoked_at = Utc::now();
        let reason_owned = if reason.trim().is_empty() {
            "revoked".to_string()
        } else {
            reason.trim().to_string()
        };

        // Step 1: Block all new authorize() requests immediately BEFORE touching disk.
        if let Ok(mut guard) = self.revoked_spkis.write() {
            guard.insert(
                canonical_spki.clone(),
                SpkiRevocationRecord {
                    revoked_at,
                    reason: reason_owned.clone(),
                },
            );
            if spki != canonical_spki {
                guard.insert(
                    spki.to_string(),
                    SpkiRevocationRecord {
                        revoked_at,
                        reason: reason_owned.clone(),
                    },
                );
            }
        }

        // Step 2: Broadcast revocation immediately so subscribed BusServer instances cancel all
        // active logical streams BEFORE persistence I/O (never skipped on disk error).
        let _ = self.revocation_tx.send(SessionRevocationEvent {
            spki_sha256: canonical_spki.clone(),
            session_id: None,
            reason: reason_owned,
            revoked_at,
        });

        // Step 3: Persist removal from TrustStore and NEVER swallow persistence errors.
        let mut persist_err: Option<String> = None;
        if let Err(err) = self.trust_store.remove_controller_by_spki(spki) {
            persist_err = Some(err.to_string());
        }
        if canonical_spki != spki {
            if let Err(err) = self.trust_store.remove_controller_by_spki(&canonical_spki) {
                if persist_err.is_none() {
                    persist_err = Some(err.to_string());
                }
            }
        }
        if let Some(err_msg) = persist_err {
            return Err(FoundationError::Io(format!(
                "已阻断活动会话与新授权，但持久化撤权到 TrustStore 失败: {err_msg}"
            )));
        }

        Ok(())
    }

    fn subscribe_revocation_events(&self) -> Option<broadcast::Receiver<SessionRevocationEvent>> {
        Some(self.revocation_tx.subscribe())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::Duration;
    use linkpulse_proto::{
        DeviceInfo, DeviceOs, LinkPulsePermission, RemoteAuthPolicy, ToolPermission,
    };

    use super::*;
    use crate::{
        auth_policy::{AccountDirectoryProvider, AuthGateError},
        trust_store::{TrustOrigin, TrustStore, TrustedControllerRecord},
        CoreError,
    };

    struct StubAccountProvider {
        local_account: String,
    }

    #[async_trait]
    impl AccountDirectoryProvider for StubAccountProvider {
        async fn current_account_id(&self) -> Option<String> {
            Some(self.local_account.clone())
        }

        async fn verify_assertion(
            &self,
            assertion: &AccountTrustAssertion,
            expected_client_spki: &str,
        ) -> Result<String, AuthGateError> {
            if assertion.client_spki_sha256 != expected_client_spki {
                return Err(AuthGateError::AccountAssertionInvalid(
                    "spki mismatch".to_string(),
                ));
            }
            if assertion.signature != "valid-sig" {
                return Err(AuthGateError::AccountAssertionInvalid(
                    "bad sig".to_string(),
                ));
            }
            Ok(assertion.account_id.clone())
        }

        async fn list_account_devices(&self) -> Result<Vec<DeviceInfo>, CoreError> {
            Ok(Vec::new())
        }
    }

    fn seed_controller(
        store: &TrustStore,
        spki: &str,
        media_perm: LinkPulsePermission,
        tools: ToolPermission,
    ) {
        let rec = TrustedControllerRecord {
            client_device_id: "ctrl-1".to_string(),
            client_name: "Controller".to_string(),
            client_os: DeviceOs::Macos,
            client_spki_sha256: spki.to_string(),
            engine_client_uuid: Some("eng-1".to_string()),
            permission: media_perm,
            always_use_virtual_display: false,
            origin: TrustOrigin::LanInteractive,
            account_id: None,
            trusted_at: Utc::now() - Duration::minutes(1),
            last_seen_at: None,
        };
        store
            .upsert_controller_with_tools(rec, tools)
            .expect("seed controller");
    }

    #[tokio::test]
    async fn default_session_authority_intersects_requested_trust_cap_and_grant_scope() {
        let dir = std::env::temp_dir().join(format!("lp-auth-intersect-{}", Uuid::new_v4()));
        let store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let spki = "spki-1111111111111111111111111111111111111111111111111111111111111111";

        seed_controller(
            &store,
            spki,
            LinkPulsePermission::full_control(),
            ToolPermission {
                clipboard_read: true,
                clipboard_write: true,
                file_upload: true,
                file_download: false,
                terminal: true,
                port_mapping: false,
            },
        );

        let authority = DefaultSessionAuthority::new("host-1", Arc::clone(&store));
        let now = Utc::now();
        let session_id = Uuid::new_v4();

        let grant = SessionGrant {
            session_id,
            target_device_id: "host-1".to_string(),
            token: "tok-1".to_string(),
            expires_at: now + Duration::minutes(5),
            candidates: Vec::new(),
            controller_spki_sha256: Some(spki.to_string()),
            allowed_permissions: SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    clipboard_read: true,
                    clipboard_write: false,
                    file_upload: true,
                    file_download: true,
                    terminal: false,
                    port_mapping: true,
                },
            },
            revoked: false,
        };

        let req = SessionAuthRequest {
            session_id,
            controller_device_id: "ctrl-1".to_string(),
            controller_spki_sha256: spki.to_string(),
            target_device_id: "host-1".to_string(),
            requested_permissions: SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission::all_enabled(),
            },
            grant: Some(grant),
            grant_token: None,
            account_assertion: None,
            now,
        };

        let decision = authority.authorize(req).await.expect("authorized");
        assert!(decision.allowed);
        assert_eq!(
            decision.effective_permissions,
            SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    clipboard_read: true,
                    clipboard_write: false,
                    file_upload: true,
                    file_download: false,
                    terminal: false,
                    port_mapping: false,
                },
            }
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn default_session_authority_rejects_invalid_grant_and_never_downgrades() {
        let dir = std::env::temp_dir().join(format!("lp-auth-grant-err-{}", Uuid::new_v4()));
        let store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let spki = "spki-2222222222222222222222222222222222222222222222222222222222222222";
        seed_controller(
            &store,
            spki,
            LinkPulsePermission::full_control(),
            ToolPermission::none(),
        );

        let authority = DefaultSessionAuthority::new("host-1", Arc::clone(&store));
        let now = Utc::now();
        let session_id = Uuid::new_v4();

        let base_grant = SessionGrant {
            session_id,
            target_device_id: "host-1".to_string(),
            token: "tok".to_string(),
            expires_at: now + Duration::minutes(5),
            candidates: Vec::new(),
            controller_spki_sha256: Some(spki.to_string()),
            allowed_permissions: SessionPermission::control_only(),
            revoked: false,
        };

        let make_req = |grant: SessionGrant| SessionAuthRequest {
            session_id,
            controller_device_id: "ctrl-1".to_string(),
            controller_spki_sha256: spki.to_string(),
            target_device_id: "host-1".to_string(),
            requested_permissions: SessionPermission::control_only(),
            grant: Some(grant),
            grant_token: None,
            account_assertion: None,
            now,
        };

        // 1. Mismatched SPKI
        let mut bad_spki = base_grant.clone();
        bad_spki.controller_spki_sha256 = Some("spki-other".to_string());
        assert!(matches!(
            authority.authorize(make_req(bad_spki)).await,
            Err(FoundationError::Unauthorized(_))
        ));

        // 2. Missing SPKI binding on grant
        let mut missing_spki = base_grant.clone();
        missing_spki.controller_spki_sha256 = None;
        assert!(matches!(
            authority.authorize(make_req(missing_spki)).await,
            Err(FoundationError::Unauthorized(_))
        ));

        // 3. Wrong target_device_id
        let mut bad_target = base_grant.clone();
        bad_target.target_device_id = "host-other".to_string();
        assert!(matches!(
            authority.authorize(make_req(bad_target)).await,
            Err(FoundationError::Unauthorized(_))
        ));

        // 4. Expired grant
        let mut expired = base_grant.clone();
        expired.expires_at = now - Duration::seconds(1);
        assert!(matches!(
            authority.authorize(make_req(expired)).await,
            Err(FoundationError::Unauthorized(_))
        ));

        // 5. Revoked grant
        let mut revoked = base_grant;
        revoked.revoked = true;
        assert!(matches!(
            authority.authorize(make_req(revoked)).await,
            Err(FoundationError::Revoked(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn default_session_authority_same_account_required_never_downgrades_to_lan_and_revokes() {
        let dir = std::env::temp_dir().join(format!("lp-auth-strict-{}", Uuid::new_v4()));
        let store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        store
            .set_auth_policy(RemoteAuthPolicy::SameAccountRequired)
            .expect("set strict policy");

        let spki = "spki-3333333333333333333333333333333333333333333333333333333333333333";
        seed_controller(
            &store,
            spki,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );

        let provider = Arc::new(StubAccountProvider {
            local_account: "user-alice".to_string(),
        });
        let authority = DefaultSessionAuthority::new("host-1", Arc::clone(&store))
            .with_local_account(Some("user-alice".to_string()))
            .with_account_provider(Some(provider));

        let now = Utc::now();
        let make_req = |assertion: Option<AccountTrustAssertion>| SessionAuthRequest {
            session_id: Uuid::new_v4(),
            controller_device_id: "ctrl-1".to_string(),
            controller_spki_sha256: spki.to_string(),
            target_device_id: "host-1".to_string(),
            requested_permissions: SessionPermission::control_only(),
            grant: None,
            grant_token: None,
            account_assertion: assertion,
            now,
        };

        // Even though locally trusted, missing assertion MUST be denied under SameAccountRequired.
        assert!(matches!(
            authority.authorize(make_req(None)).await,
            Err(FoundationError::Unauthorized(_))
        ));

        // Different account assertion MUST be denied.
        let bob_assn = AccountTrustAssertion {
            issuer: "http://127.0.0.1:8787".to_string(),
            account_id: "user-bob".to_string(),
            account_hash: "h".to_string(),
            client_device_id: "ctrl-1".to_string(),
            client_spki_sha256: spki.to_string(),
            target_device_id: Some("host-1".to_string()),
            issued_at: now - Duration::seconds(5),
            expires_at: now + Duration::minutes(5),
            signature: "valid-sig".to_string(),
        };
        assert!(matches!(
            authority.authorize(make_req(Some(bob_assn))).await,
            Err(FoundationError::Unauthorized(_))
        ));

        // Valid same-account assertion succeeds.
        let alice_assn = AccountTrustAssertion {
            issuer: "http://127.0.0.1:8787".to_string(),
            account_id: "user-alice".to_string(),
            account_hash: "h".to_string(),
            client_device_id: "ctrl-1".to_string(),
            client_spki_sha256: spki.to_string(),
            target_device_id: Some("host-1".to_string()),
            issued_at: now - Duration::seconds(5),
            expires_at: now + Duration::minutes(5),
            signature: "valid-sig".to_string(),
        };
        assert!(authority
            .authorize(make_req(Some(alice_assn.clone())))
            .await
            .is_ok());

        // Atomic SPKI revoke purges trust store and rejects future sessions with Revoked.
        let mut rev_rx = authority.subscribe_revocations();
        authority
            .revoke(spki, "user clicked revoke")
            .await
            .expect("revoke");
        assert!(store.get_controller_by_spki(spki).is_none());
        let ev = rev_rx.try_recv().expect("revocation event broadcast");
        assert_eq!(ev.spki_sha256, spki);
        assert!(matches!(
            authority.authorize(make_req(Some(alice_assn))).await,
            Err(FoundationError::Revoked(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn revoke_blocks_new_sessions_and_broadcasts_before_trust_store_persistence_failure() {
        let dir = std::env::temp_dir().join(format!("lp-auth-persist-fail-{}", Uuid::new_v4()));
        let store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let spki = "spki-4444444444444444444444444444444444444444444444444444444444444444";
        seed_controller(
            &store,
            spki,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );

        let authority = DefaultSessionAuthority::new("host-1", Arc::clone(&store));
        let mut rev_rx = authority.subscribe_revocations();

        // Force deterministic atomic-replace failure by replacing linkpulse_trust.json with a directory.
        std::fs::remove_file(store.path()).expect("remove trust json");
        std::fs::create_dir(store.path()).expect("create blocking directory");

        let revoke_res = authority.revoke(spki, "emergency revoke").await;
        assert!(
            matches!(revoke_res, Err(FoundationError::Io(_))),
            "TrustStore persistence error must be surfaced, got {revoke_res:?}"
        );

        // Even though persistence failed, revocation broadcast MUST have fired to cut active sessions!
        let ev = rev_rx
            .try_recv()
            .expect("revocation broadcast must fire even when TrustStore persistence fails");
        assert_eq!(ev.spki_sha256, spki);

        // Future authorize attempts for this SPKI MUST be rejected as Revoked immediately!
        let req = SessionAuthRequest {
            session_id: Uuid::new_v4(),
            controller_device_id: "ctrl-1".to_string(),
            controller_spki_sha256: spki.to_string(),
            target_device_id: "host-1".to_string(),
            requested_permissions: SessionPermission::control_only(),
            grant: None,
            grant_token: None,
            account_assertion: None,
            now: Utc::now(),
        };
        assert!(
            matches!(authority.authorize(req).await, Err(FoundationError::Revoked(_))),
            "SPKI must remain blocked as Revoked after persistence failure"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn revoke_from_peer_rejects_cross_device_and_allows_self_only() {
        let dir = std::env::temp_dir().join(format!("lp-auth-peer-revoke-{}", Uuid::new_v4()));
        let store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let spki_a = "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let spki_b = "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        seed_controller(
            &store,
            spki_a,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );
        seed_controller(
            &store,
            spki_b,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );

        let authority = DefaultSessionAuthority::new("host-1", Arc::clone(&store));

        // Cross-device revoke via remote peer entrypoint MUST be denied with Unauthorized.
        let cross = authority
            .revoke_from_peer(spki_a, spki_b, "cross revoke attempt")
            .await;
        assert!(
            matches!(cross, Err(FoundationError::Unauthorized(_))),
            "expected Unauthorized for cross-device revoke, got {cross:?}"
        );
        assert!(
            store.get_controller_by_spki(spki_b).is_some(),
            "victim SPKI must stay intact in TrustStore"
        );

        // Self-revoke succeeds and removes only caller SPKI.
        authority
            .revoke_from_peer(spki_a, spki_a, "self revoke")
            .await
            .expect("self revoke succeeds");
        assert!(store.get_controller_by_spki(spki_a).is_none());
        assert!(store.get_controller_by_spki(spki_b).is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
