use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, RwLock,
    },
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use linkpulse_proto::{
    AccountTrustAssertion, ConsumeSessionRequest, RemoteAuthPolicy, SessionGrant,
    SessionPermission,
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
        let now = Utc::now();
        let Some(expires_at) = consumed.expires_at.filter(|exp| *exp > now) else {
            return Err(FoundationError::Unauthorized(
                "控制服务器未返回有效的会话 Grant 过期时间或授权已过期".to_string(),
            ));
        };
        Ok(SessionGrant {
            session_id: consumed.session_id,
            target_device_id: consumed.target_device_id,
            token: grant_token.to_string(),
            expires_at,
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

    /// Notifies the authority when a bus session disconnects or tears down so cached
    /// authorization records (including grantless local-trust records) are cleaned up cleanly.
    fn on_session_ended(&self, _session_id: Uuid) {}
}

/// Hard upper bound on tracked session authorization / revocation / registered-grant records
/// retained in memory by [`DefaultSessionAuthority`] (prevents unbounded growth from disconnected
/// or grantless sessions).
pub const MAX_TRACKED_AUTH_SESSIONS: usize = 4096;

#[derive(Debug, Clone)]
struct SpkiRevocationRecord {
    revoked_at: DateTime<Utc>,
    reason: String,
}

#[derive(Debug, Clone)]
struct AuthorizedSessionRecord {
    spki_sha256: String,
    grant_expires_at: Option<DateTime<Utc>>,
    recorded_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
struct RevokedSessionRecord {
    reason: String,
    revoked_at: DateTime<Utc>,
}

/// Concrete host-side [`SessionAuthority`] enforcing:
/// - Active [`RemoteAuthPolicy`] via [`AuthGate`] (strict fail-closed under `SameAccountRequired`)
/// - Strict `SessionGrant` / `grant_token` SPKI, target device, session ID, expiry, and revocation verification
/// - Optional strict grant requirement for tool sessions (`require_grant_for_tools` / remote policy)
/// - Exact permission intersection: `requested ∩ trust_cap ∩ grant_scope`
/// - Per-session grant expiration tracking via [`SessionAuthority::grant_expires_at`]
/// - Bounded authorization & revocation caches cleaned up via [`SessionAuthority::on_session_ended`]
/// - Scoped single-session revocation via [`SessionAuthority::revoke_session`] (preserving independent TrustStore trust)
/// - Block-first SPKI revocation via [`SessionAuthority::revoke`]: blocks new sessions + broadcasts revocation before persisting to [`TrustStore`]
pub struct DefaultSessionAuthority {
    local_device_id: String,
    trust_store: Arc<TrustStore>,
    local_account_id: RwLock<Option<String>>,
    account_provider: RwLock<Option<Arc<dyn AccountDirectoryProvider>>>,
    grant_verifier: RwLock<Option<Arc<dyn SessionGrantVerifier>>>,
    require_grant_for_tools: AtomicBool,
    registered_grants: RwLock<HashMap<Uuid, SessionGrant>>,
    authorized_sessions: RwLock<HashMap<Uuid, AuthorizedSessionRecord>>,
    revoked_spkis: RwLock<HashMap<String, SpkiRevocationRecord>>,
    revoked_sessions: RwLock<HashMap<Uuid, RevokedSessionRecord>>,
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
            require_grant_for_tools: AtomicBool::new(false),
            registered_grants: RwLock::new(HashMap::new()),
            authorized_sessions: RwLock::new(HashMap::new()),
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

    /// Configures whether ordinary-user host tool authorization requires an explicit verified
    /// [`SessionGrant`] (fail-closed rejection of `grant: None` when requesting any tool).
    pub fn with_require_grant_for_tools(self, required: bool) -> Self {
        self.require_grant_for_tools
            .store(required, Ordering::Release);
        self
    }

    pub fn set_require_grant_for_tools(&self, required: bool) {
        self.require_grant_for_tools
            .store(required, Ordering::Release);
    }

    pub fn require_grant_for_tools(&self) -> bool {
        self.require_grant_for_tools.load(Ordering::Acquire)
    }

    /// Registers a host-verified one-time [`SessionGrant`] that [`Self::authorize`] can validate
    /// and consume when a controller submits its `grant_token` over the `:48191` bus.
    pub fn register_grant(&self, grant: SessionGrant) {
        if let Ok(mut guard) = self.registered_grants.write() {
            let now = Utc::now();
            guard.retain(|_, existing| existing.expires_at > now);
            while guard.len() >= MAX_TRACKED_AUTH_SESSIONS
                && !guard.contains_key(&grant.session_id)
            {
                let oldest = guard
                    .iter()
                    .min_by_key(|(_, g)| g.expires_at)
                    .map(|(k, _)| *k);
                match oldest {
                    Some(k) => {
                        guard.remove(&k);
                    }
                    None => break,
                }
            }
            guard.insert(grant.session_id, grant);
        }
    }

    pub fn tracked_authorized_session_count(&self) -> usize {
        self.authorized_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    pub fn has_authorized_session(&self, session_id: Uuid) -> bool {
        self.authorized_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&session_id)
    }

    pub fn tracked_revoked_session_count(&self) -> usize {
        self.revoked_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    fn has_active_control_account(&self) -> bool {
        let has_account = self
            .local_account_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            .is_some_and(|id| !id.trim().is_empty());
        let has_verifier = self
            .grant_verifier
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        has_account && has_verifier
    }

    fn prune_and_cap_authorized_sessions(
        guard: &mut HashMap<Uuid, AuthorizedSessionRecord>,
        incoming_session_id: Uuid,
        now: DateTime<Utc>,
    ) {
        guard.retain(|_, rec| rec.grant_expires_at.is_none_or(|exp| exp > now));
        while guard.len() >= MAX_TRACKED_AUTH_SESSIONS && !guard.contains_key(&incoming_session_id)
        {
            // Evict oldest grantless authorization records first so local-trust grantless
            // sessions can never push out active grant-bounded session deadlines.
            let candidate = guard
                .iter()
                .filter(|(_, rec)| rec.grant_expires_at.is_none())
                .min_by_key(|(_, rec)| rec.recorded_at)
                .map(|(k, _)| *k)
                .or_else(|| {
                    guard
                        .iter()
                        .min_by_key(|(_, rec)| rec.recorded_at)
                        .map(|(k, _)| *k)
                });
            match candidate {
                Some(key) => {
                    guard.remove(&key);
                }
                None => break,
            }
        }
    }

    fn cap_revoked_sessions(
        guard: &mut HashMap<Uuid, RevokedSessionRecord>,
        incoming_session_id: Uuid,
    ) {
        while guard.len() >= MAX_TRACKED_AUTH_SESSIONS && !guard.contains_key(&incoming_session_id)
        {
            let oldest = guard
                .iter()
                .min_by_key(|(_, rec)| rec.revoked_at)
                .map(|(k, _)| *k);
            match oldest {
                Some(key) => {
                    guard.remove(&key);
                }
                None => break,
            }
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

        if let Some(rev) = self
            .revoked_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&req.session_id)
            .cloned()
        {
            return Err(FoundationError::Revoked(format!(
                "会话已被撤销: {}",
                rev.reason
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

        // Enforce previously recorded grant expiration for this session_id (never silently extend).
        let prior_grant_expires_at = self
            .authorized_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&req.session_id)
            .and_then(|rec| rec.grant_expires_at);
        if let Some(prev_exp) = prior_grant_expires_at {
            if req.now >= prev_exp {
                return Err(FoundationError::Unauthorized(
                    "会话授权 Grant 已过期".to_string(),
                ));
            }
        }

        // Enforce active RemoteAuthPolicy through AuthGate (never downgrade on failure).
        let policy = self.trust_store.auth_policy();
        let require_grant_for_tools = self.require_grant_for_tools.load(Ordering::Acquire);
        if require_grant_for_tools
            && resolved_grant.is_none()
            && req.requested_permissions.tools.has_any()
        {
            return Err(FoundationError::Unauthorized(
                "当前策略要求工具会话提供有效的 SessionGrant 授权凭据，已拒绝无 Grant 的工具请求"
                    .to_string(),
            ));
        }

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
        // Persisted controller tool permissions default strictly to ToolPermission::none()
        // until explicitly provisioned on the host via TrustStore::grant_controller_tool_permission.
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
        } else if (policy != RemoteAuthPolicy::LanLocalTrust || self.has_active_control_account())
            && effective.tools.has_any()
        {
            return Err(FoundationError::Unauthorized(
                "当前控制面账号策略下工具会话必须提供有效的 SessionGrant，已拒绝无 Grant 的工具授权"
                    .to_string(),
            ));
        }
        // Strictly never widen beyond requested_permissions.
        effective = effective.intersect(&req.requested_permissions);
        if !effective.view {
            effective.input = false;
        }
        if !effective.view && !effective.input && !effective.tools.has_any() {
            return Err(FoundationError::Unauthorized(
                "请求权限与本地信任/Grant 上限交集为空，已拒绝授权".to_string(),
            ));
        }

        let effective_grant_expires_at = match (
            prior_grant_expires_at,
            resolved_grant.as_ref().map(|g| g.expires_at),
        ) {
            (Some(prev), Some(curr)) => Some(prev.min(curr)),
            (Some(prev), None) => Some(prev),
            (None, Some(curr)) => Some(curr),
            (None, None) => None,
        };
        if let Ok(mut guard) = self.authorized_sessions.write() {
            Self::prune_and_cap_authorized_sessions(&mut guard, req.session_id, req.now);
            guard.insert(
                req.session_id,
                AuthorizedSessionRecord {
                    spki_sha256: canonical_spki.clone(),
                    grant_expires_at: effective_grant_expires_at,
                    recorded_at: req.now,
                },
            );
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

    async fn revoke_session(
        &self,
        session_id: Uuid,
        spki_sha256: &str,
        reason: &str,
    ) -> Result<(), FoundationError> {
        if session_id.is_nil() {
            return Err(FoundationError::InvalidInput(
                "撤销会话的 session_id 不能为空 UUID".to_string(),
            ));
        }
        let revoked_at = Utc::now();
        let reason_owned = if reason.trim().is_empty() {
            "session revoked".to_string()
        } else {
            reason.trim().to_string()
        };

        // Step 1: Record ONLY this session_id as revoked (NEVER add SPKI to revoked_spkis and
        // NEVER remove independent persistent paired controller trust from TrustStore).
        if let Ok(mut guard) = self.revoked_sessions.write() {
            Self::cap_revoked_sessions(&mut guard, session_id);
            guard.insert(
                session_id,
                RevokedSessionRecord {
                    reason: reason_owned.clone(),
                    revoked_at,
                },
            );
        }

        // Step 2: Purge any cached registered grant and authorized session record for this session_id.
        let cached_grant_spki = self
            .registered_grants
            .write()
            .ok()
            .and_then(|mut g| g.remove(&session_id))
            .and_then(|g| g.controller_spki_sha256);
        let cached_auth_spki = self
            .authorized_sessions
            .write()
            .ok()
            .and_then(|mut g| g.remove(&session_id))
            .map(|rec| rec.spki_sha256);

        let raw_spki = spki_sha256.trim();
        let resolved_spki = if !raw_spki.is_empty() {
            normalize_spki_sha256(raw_spki).unwrap_or_else(|_| raw_spki.to_string())
        } else if let Some(cached) = cached_auth_spki.or(cached_grant_spki) {
            normalize_spki_sha256(&cached).unwrap_or(cached)
        } else {
            String::new()
        };

        // Step 3: Broadcast targeted session revocation event (`session_id: Some(session_id)`).
        let _ = self.revocation_tx.send(SessionRevocationEvent {
            spki_sha256: resolved_spki,
            session_id: Some(session_id),
            reason: reason_owned,
            revoked_at,
        });

        Ok(())
    }

    fn grant_expires_at(&self, session_id: Uuid) -> Option<DateTime<Utc>> {
        if let Some(exp) = self
            .authorized_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session_id)
            .and_then(|rec| rec.grant_expires_at)
        {
            return Some(exp);
        }
        self.registered_grants
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session_id)
            .map(|g| g.expires_at)
    }

    fn on_session_ended(&self, session_id: Uuid) {
        let now = Utc::now();
        if let Ok(mut guard) = self.authorized_sessions.write() {
            if !session_id.is_nil() {
                guard.remove(&session_id);
            }
            guard.retain(|_, rec| rec.grant_expires_at.is_none_or(|exp| exp > now));
        }
        if let Ok(mut guard) = self.registered_grants.write() {
            guard.retain(|_, grant| grant.expires_at > now);
        }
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

    #[tokio::test]
    async fn c03_require_grant_for_tools_and_same_account_required_reject_grantless_tools() {
        let dir = std::env::temp_dir().join(format!("lp-auth-c03-grant-req-{}", Uuid::new_v4()));
        let store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let spki = "spki-5555555555555555555555555555555555555555555555555555555555555555";
        seed_controller(
            &store,
            spki,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );

        // 1. require_grant_for_tools = true rejects grant: None when requesting any tool.
        let authority = DefaultSessionAuthority::new("host-1", Arc::clone(&store))
            .with_require_grant_for_tools(true);
        let now = Utc::now();
        let tool_req = SessionAuthRequest {
            session_id: Uuid::new_v4(),
            controller_device_id: "ctrl-1".to_string(),
            controller_spki_sha256: spki.to_string(),
            target_device_id: "host-1".to_string(),
            requested_permissions: SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission {
                    terminal: true,
                    ..ToolPermission::none()
                },
            },
            grant: None,
            grant_token: None,
            account_assertion: None,
            now,
        };
        assert!(
            matches!(
                authority.authorize(tool_req).await,
                Err(FoundationError::Unauthorized(_))
            ),
            "require_grant_for_tools=true must reject grant: None when tools are requested"
        );

        // Providing a valid SessionGrant succeeds, records grant_expires_at, and intersects strictly.
        let sid = Uuid::new_v4();
        let exp = now + Duration::minutes(3);
        let grant = SessionGrant {
            session_id: sid,
            target_device_id: "host-1".to_string(),
            token: "tok-c03".to_string(),
            expires_at: exp,
            candidates: Vec::new(),
            controller_spki_sha256: Some(spki.to_string()),
            allowed_permissions: SessionPermission {
                view: true,
                input: false,
                tools: ToolPermission {
                    terminal: true,
                    clipboard_read: true,
                    ..ToolPermission::none()
                },
            },
            revoked: false,
        };
        let dec = authority
            .authorize(SessionAuthRequest {
                session_id: sid,
                controller_device_id: "ctrl-1".to_string(),
                controller_spki_sha256: spki.to_string(),
                target_device_id: "host-1".to_string(),
                requested_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        terminal: true,
                        ..ToolPermission::none()
                    },
                },
                grant: Some(grant),
                grant_token: None,
                account_assertion: None,
                now,
            })
            .await
            .expect("authorized with valid grant");
        // Never widens beyond requested_permissions (clipboard_read stays false!).
        assert!(dec.effective_permissions.tools.terminal);
        assert!(!dec.effective_permissions.tools.clipboard_read);
        assert!(!dec.effective_permissions.input);
        assert_eq!(authority.grant_expires_at(sid), Some(exp));

        // 2. Under SameAccountRequired (even with require_grant_for_tools=false), grantless tool
        //    requests for a locally trusted controller with persisted tools MUST fail closed.
        store
            .set_auth_policy(RemoteAuthPolicy::SameAccountRequired)
            .expect("strict policy");
        let strict_auth = DefaultSessionAuthority::new("host-1", Arc::clone(&store))
            .with_local_account(Some("user-alice".to_string()))
            .with_account_provider(Some(Arc::new(StubAccountProvider {
                local_account: "user-alice".to_string(),
            })));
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
        assert!(
            matches!(
                strict_auth
                    .authorize(SessionAuthRequest {
                        session_id: Uuid::new_v4(),
                        controller_device_id: "ctrl-1".to_string(),
                        controller_spki_sha256: spki.to_string(),
                        target_device_id: "host-1".to_string(),
                        requested_permissions: SessionPermission {
                            view: true,
                            input: true,
                            tools: ToolPermission {
                                terminal: true,
                                ..ToolPermission::none()
                            },
                        },
                        grant: None,
                        grant_token: None,
                        account_assertion: Some(alice_assn),
                        now,
                    })
                    .await,
                Err(FoundationError::Unauthorized(_))
            ),
            "SameAccountRequired must reject grantless tool authorization"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn i16_revoke_session_revokes_only_target_session_and_preserves_trust_store() {
        let dir = std::env::temp_dir().join(format!("lp-auth-i16-revoke-sid-{}", Uuid::new_v4()));
        let store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let spki = "spki-6666666666666666666666666666666666666666666666666666666666666666";
        seed_controller(
            &store,
            spki,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );

        let authority = DefaultSessionAuthority::new("host-1", Arc::clone(&store));
        let mut rev_rx = authority.subscribe_revocations();
        let now = Utc::now();
        let assist_sid = Uuid::new_v4();
        let persistent_sid = Uuid::new_v4();

        authority.register_grant(SessionGrant {
            session_id: assist_sid,
            target_device_id: "host-1".to_string(),
            token: "tok-assist".to_string(),
            expires_at: now + Duration::minutes(5),
            candidates: Vec::new(),
            controller_spki_sha256: Some(spki.to_string()),
            allowed_permissions: SessionPermission::view_only(),
            revoked: false,
        });

        // Revoke ONLY the temporary assist session_id.
        SessionAuthority::revoke_session(&authority, assist_sid, spki, "assist expired")
            .await
            .expect("scoped revoke_session succeeds");

        // Broadcast carries exact session_id: Some(assist_sid).
        let ev = rev_rx.try_recv().expect("session revocation event");
        assert_eq!(ev.session_id, Some(assist_sid));
        assert_eq!(ev.spki_sha256, spki);

        // Persistent TrustStore controller record & tool permissions MUST remain intact!
        assert!(store.get_controller_by_spki(spki).is_some());
        assert_eq!(
            store.get_controller_tool_permission(spki),
            ToolPermission::all_enabled()
        );

        // Revoked assist_sid is rejected as Revoked (and its grant was purged).
        assert!(authority.grant_expires_at(assist_sid).is_none());
        assert!(matches!(
            authority
                .authorize(SessionAuthRequest {
                    session_id: assist_sid,
                    controller_device_id: "ctrl-1".to_string(),
                    controller_spki_sha256: spki.to_string(),
                    target_device_id: "host-1".to_string(),
                    requested_permissions: SessionPermission::view_only(),
                    grant: None,
                    grant_token: Some("tok-assist".to_string()),
                    account_assertion: None,
                    now,
                })
                .await,
            Err(FoundationError::Revoked(_))
        ));

        // Independent persistent session for the SAME SPKI still authorizes cleanly!
        let ok = authority
            .authorize(SessionAuthRequest {
                session_id: persistent_sid,
                controller_device_id: "ctrl-1".to_string(),
                controller_spki_sha256: spki.to_string(),
                target_device_id: "host-1".to_string(),
                requested_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission::all_enabled(),
                },
                grant: None,
                grant_token: None,
                account_assertion: None,
                now,
            })
            .await
            .expect("independent persistent session must remain authorized");
        assert_eq!(ok.effective_permissions.tools, ToolPermission::all_enabled());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c04_control_server_grant_verifier_enforces_exact_server_expires_at_and_fails_closed() {
        use axum::{extract::Path as AxumPath, routing::post, Json, Router};
        use linkpulse_proto::ConsumeSessionResponse;
        use tokio::net::TcpListener;

        use crate::client::ControlClient;

        let spki = "spki-7777777777777777777777777777777777777777777777777777777777777777";
        let sid_valid = Uuid::new_v4();
        let sid_missing_exp = Uuid::new_v4();
        let sid_expired = Uuid::new_v4();

        let exact_2s_expiry = Utc::now() + Duration::seconds(2);
        let past_expiry = Utc::now() - Duration::seconds(5);
        let spki_owned = spki.to_string();

        let app = Router::new().route(
            "/api/v1/sessions/{session_id}/consume",
            post(move |AxumPath(session_id): AxumPath<Uuid>| {
                let spki_c = spki_owned.clone();
                async move {
                    let expires_at = if session_id == sid_valid {
                        Some(exact_2s_expiry)
                    } else if session_id == sid_expired {
                        Some(past_expiry)
                    } else {
                        None
                    };
                    Json(ConsumeSessionResponse {
                        valid: true,
                        session_id,
                        target_device_id: "host-c04".to_string(),
                        controller_spki_sha256: Some(spki_c),
                        allowed_permissions: SessionPermission {
                            view: true,
                            input: true,
                            tools: ToolPermission {
                                terminal: true,
                                ..ToolPermission::none()
                            },
                        },
                        expires_at,
                    })
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = ControlClient::new(&base_url).expect("control client");
        let directory = Arc::new(ControlServerAccountDirectory::with_credentials(
            client,
            "jwt-c04".to_string(),
            None,
        ));
        let verifier = Arc::new(ControlServerGrantVerifier::new(directory));

        // 1. Exact server-returned 2s expires_at MUST be preserved verbatim (NEVER 5 minutes!).
        let grant = verifier
            .verify_and_consume_grant(sid_valid, "tok-2s", spki)
            .await
            .expect("valid server expires_at succeeds");
        assert_eq!(
            grant.expires_at, exact_2s_expiry,
            "ControlServerGrantVerifier must return exact server expires_at, never invented +5m"
        );
        assert!(
            grant.expires_at < Utc::now() + Duration::seconds(10),
            "expiry must NOT be extended to 5 minutes"
        );

        // 2. Missing expires_at (None) MUST fail closed with exact Unauthorized error.
        let missing_err = verifier
            .verify_and_consume_grant(sid_missing_exp, "tok-none", spki)
            .await
            .expect_err("expires_at: None must fail closed");
        assert!(
            matches!(
                &missing_err,
                FoundationError::Unauthorized(msg)
                    if msg.contains("控制服务器未返回有效的会话 Grant 过期时间或授权已过期")
            ),
            "expected fail-closed Unauthorized for expires_at: None, got {missing_err:?}"
        );

        // 3. Already-expired server expires_at (<= now) MUST fail closed.
        let expired_err = verifier
            .verify_and_consume_grant(sid_expired, "tok-past", spki)
            .await
            .expect_err("expired server expires_at must fail closed");
        assert!(matches!(expired_err, FoundationError::Unauthorized(_)));

        // 4. Wiring into DefaultSessionAuthority stores the exact server-returned expires_at.
        let dir = std::env::temp_dir().join(format!("lp-auth-c04-verifier-{}", Uuid::new_v4()));
        let store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        seed_controller(
            &store,
            spki,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );
        let authority = DefaultSessionAuthority::new("host-c04", Arc::clone(&store))
            .with_grant_verifier(Some(verifier));
        let dec = authority
            .authorize(SessionAuthRequest {
                session_id: sid_valid,
                controller_device_id: "ctrl-1".to_string(),
                controller_spki_sha256: spki.to_string(),
                target_device_id: "host-c04".to_string(),
                requested_permissions: SessionPermission {
                    view: true,
                    input: true,
                    tools: ToolPermission {
                        terminal: true,
                        ..ToolPermission::none()
                    },
                },
                grant: None,
                grant_token: Some("tok-2s".to_string()),
                account_assertion: None,
                now: Utc::now(),
            })
            .await
            .expect("authorize with server-verified grant");
        assert!(dec.effective_permissions.tools.terminal);
        assert_eq!(authority.grant_expires_at(sid_valid), Some(exact_2s_expiry));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn n05_on_session_ended_cleans_up_and_caps_authorized_and_revoked_sessions() {
        let dir = std::env::temp_dir().join(format!("lp-auth-n05-cap-{}", Uuid::new_v4()));
        let store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let spki = "spki-8888888888888888888888888888888888888888888888888888888888888888";
        seed_controller(
            &store,
            spki,
            LinkPulsePermission::full_control(),
            ToolPermission::all_enabled(),
        );

        let authority = DefaultSessionAuthority::new("host-n05", Arc::clone(&store));
        let now = Utc::now();

        // 1. Grantless session is tracked, then removed cleanly by on_session_ended().
        let sid_1 = Uuid::new_v4();
        authority
            .authorize(SessionAuthRequest {
                session_id: sid_1,
                controller_device_id: "ctrl-1".to_string(),
                controller_spki_sha256: spki.to_string(),
                target_device_id: "host-n05".to_string(),
                requested_permissions: SessionPermission::control_only(),
                grant: None,
                grant_token: None,
                account_assertion: None,
                now,
            })
            .await
            .expect("grantless auth succeeds");
        assert!(authority.has_authorized_session(sid_1));
        assert_eq!(authority.tracked_authorized_session_count(), 1);

        authority.on_session_ended(sid_1);
        assert!(!authority.has_authorized_session(sid_1));
        assert_eq!(authority.tracked_authorized_session_count(), 0);

        // 2. Hard cap MAX_TRACKED_AUTH_SESSIONS bounds authorized_sessions AND prioritizes evicting
        //    grantless records before active grant-bounded records.
        let grant_sid = Uuid::new_v4();
        let grant_exp = now + Duration::minutes(10);
        authority
            .authorize(SessionAuthRequest {
                session_id: grant_sid,
                controller_device_id: "ctrl-1".to_string(),
                controller_spki_sha256: spki.to_string(),
                target_device_id: "host-n05".to_string(),
                requested_permissions: SessionPermission::control_only(),
                grant: Some(SessionGrant {
                    session_id: grant_sid,
                    target_device_id: "host-n05".to_string(),
                    token: "tok-active".to_string(),
                    expires_at: grant_exp,
                    candidates: Vec::new(),
                    controller_spki_sha256: Some(spki.to_string()),
                    allowed_permissions: SessionPermission::control_only(),
                    revoked: false,
                }),
                grant_token: None,
                account_assertion: None,
                now,
            })
            .await
            .expect("grant-bounded auth succeeds");

        for i in 0..(MAX_TRACKED_AUTH_SESSIONS + 32) {
            let sid = Uuid::new_v4();
            authority
                .authorize(SessionAuthRequest {
                    session_id: sid,
                    controller_device_id: "ctrl-1".to_string(),
                    controller_spki_sha256: spki.to_string(),
                    target_device_id: "host-n05".to_string(),
                    requested_permissions: SessionPermission::control_only(),
                    grant: None,
                    grant_token: None,
                    account_assertion: None,
                    now: now + Duration::milliseconds(i as i64),
                })
                .await
                .expect("grantless flood auth");
        }
        assert_eq!(
            authority.tracked_authorized_session_count(),
            MAX_TRACKED_AUTH_SESSIONS,
            "authorized_sessions MUST be strictly capped at MAX_TRACKED_AUTH_SESSIONS"
        );
        assert_eq!(
            authority.grant_expires_at(grant_sid),
            Some(grant_exp),
            "grantless flood MUST NOT evict active grant-bounded session deadline"
        );

        // 3. Hard cap MAX_TRACKED_AUTH_SESSIONS also bounds revoked_sessions.
        for _ in 0..(MAX_TRACKED_AUTH_SESSIONS + 32) {
            authority
                .revoke_session(Uuid::new_v4(), spki, "cap-test")
                .await
                .expect("revoke_session");
        }
        assert_eq!(
            authority.tracked_revoked_session_count(),
            MAX_TRACKED_AUTH_SESSIONS,
            "revoked_sessions MUST be strictly capped at MAX_TRACKED_AUTH_SESSIONS"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c03_same_account_preferred_and_active_control_account_reject_grantless_tools() {
        let dir = std::env::temp_dir().join(format!("lp-auth-c03-pref-{}", Uuid::new_v4()));
        let store = Arc::new(TrustStore::open(&dir).expect("open trust store"));
        let spki = "spki-9999999999999999999999999999999999999999999999999999999999999999";

        // Newly paired controller starts with ZERO tool permissions (offline LanLocalTrust).
        seed_controller(
            &store,
            spki,
            LinkPulsePermission::full_control(),
            ToolPermission::none(),
        );
        let offline_auth = DefaultSessionAuthority::new("host-c03", Arc::clone(&store));
        let now = Utc::now();
        let all_tools_req = SessionPermission {
            view: true,
            input: true,
            tools: ToolPermission::all_enabled(),
        };
        let dec_unconsented = offline_auth
            .authorize(SessionAuthRequest {
                session_id: Uuid::new_v4(),
                controller_device_id: "ctrl-1".to_string(),
                controller_spki_sha256: spki.to_string(),
                target_device_id: "host-c03".to_string(),
                requested_permissions: all_tools_req,
                grant: None,
                grant_token: None,
                account_assertion: None,
                now,
            })
            .await
            .expect("media control allowed, tools stripped");
        assert_eq!(
            dec_unconsented.effective_permissions,
            SessionPermission::control_only(),
            "offline LanLocalTrust MUST NEVER pass through unconsented requested tools"
        );

        // Explicitly provision terminal-only consent on TrustStore -> offline LAN gets terminal only.
        store
            .grant_controller_tool_permission(
                spki,
                ToolPermission {
                    terminal: true,
                    ..ToolPermission::none()
                },
            )
            .expect("grant terminal");
        let dec_consented = offline_auth
            .authorize(SessionAuthRequest {
                session_id: Uuid::new_v4(),
                controller_device_id: "ctrl-1".to_string(),
                controller_spki_sha256: spki.to_string(),
                target_device_id: "host-c03".to_string(),
                requested_permissions: all_tools_req,
                grant: None,
                grant_token: None,
                account_assertion: None,
                now,
            })
            .await
            .expect("consented terminal allowed");
        assert!(dec_consented.effective_permissions.tools.terminal);
        assert!(!dec_consented.effective_permissions.tools.file_upload);

        // Under SameAccountPreferred (non-LanLocalTrust), grantless tools MUST fail closed even
        // when controller has persisted tool consent!
        store
            .set_auth_policy(RemoteAuthPolicy::SameAccountPreferred)
            .expect("set SameAccountPreferred");
        assert!(
            matches!(
                offline_auth
                    .authorize(SessionAuthRequest {
                        session_id: Uuid::new_v4(),
                        controller_device_id: "ctrl-1".to_string(),
                        controller_spki_sha256: spki.to_string(),
                        target_device_id: "host-c03".to_string(),
                        requested_permissions: all_tools_req,
                        grant: None,
                        grant_token: None,
                        account_assertion: None,
                        now,
                    })
                    .await,
                Err(FoundationError::Unauthorized(_))
            ),
            "SameAccountPreferred MUST reject grantless tool authorization"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
