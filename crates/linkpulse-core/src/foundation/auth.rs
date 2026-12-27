use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use linkpulse_proto::{AccountTrustAssertion, SessionGrant, SessionPermission};
use tokio::sync::broadcast;
use uuid::Uuid;

use crate::{
    auth_policy::{AccountDirectoryProvider, AuthGate},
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
    pub account_assertion: Option<AccountTrustAssertion>,
    pub now: DateTime<Utc>,
}

/// Host-side authorization decision returning the intersected effective permissions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionAuthDecision {
    pub allowed: bool,
    pub effective_permissions: SessionPermission,
    pub reason: String,
}

/// Broadcast notification emitted whenever [`DefaultSessionAuthority::revoke`] revokes a controller SPKI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRevocationEvent {
    pub spki_sha256: String,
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

    async fn revoke(&self, spki_sha256: &str, reason: &str) -> Result<(), FoundationError>;
}

#[derive(Debug, Clone)]
struct SpkiRevocationRecord {
    revoked_at: DateTime<Utc>,
    reason: String,
}

/// Concrete host-side [`SessionAuthority`] enforcing:
/// - Active [`RemoteAuthPolicy`] via [`AuthGate`] (strict fail-closed under `SameAccountRequired`)
/// - Strict `SessionGrant` SPKI, target device, session ID, expiry, and revocation verification
/// - Exact permission intersection: `requested ∩ trust_cap ∩ grant_scope`
/// - Atomic SPKI revocation across [`TrustStore`] + broadcast revocation event
pub struct DefaultSessionAuthority {
    local_device_id: String,
    trust_store: Arc<TrustStore>,
    local_account_id: RwLock<Option<String>>,
    account_provider: RwLock<Option<Arc<dyn AccountDirectoryProvider>>>,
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

        let trusted_controller = self.trust_store.get_controller_by_spki(spki);

        // Enforce explicit SPKI revocation unless the controller was explicitly re-paired afterward.
        if let Some(rev) = self
            .revoked_spkis
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(spki)
            .cloned()
        {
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

        // Strictly verify SessionGrant whenever present (zero downgrade on failure).
        if let Some(ref grant) = req.grant {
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
                Some(bound_spki) if bound_spki == spki => {}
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
                .unwrap_or_else(SessionPermission::deny_all)
        } else {
            // Same-account verified peer without a local controller record gets least-privilege
            // view + input only (all host tools disabled by default).
            SessionPermission::control_only()
        };

        let mut effective = req.requested_permissions.intersect(&trust_cap);
        if let Some(ref grant) = req.grant {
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
        let revoked_at = Utc::now();
        let reason_owned = if reason.trim().is_empty() {
            "revoked".to_string()
        } else {
            reason.trim().to_string()
        };

        // Atomically purge both controller trust and persisted tool caps from TrustStore.
        self.trust_store
            .remove_controller_by_spki(spki)
            .map_err(|err| FoundationError::Io(err.to_string()))?;

        if let Ok(mut guard) = self.revoked_spkis.write() {
            guard.insert(
                spki.to_string(),
                SpkiRevocationRecord {
                    revoked_at,
                    reason: reason_owned.clone(),
                },
            );
        }

        let _ = self.revocation_tx.send(SessionRevocationEvent {
            spki_sha256: spki.to_string(),
            reason: reason_owned,
            revoked_at,
        });

        Ok(())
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
}
