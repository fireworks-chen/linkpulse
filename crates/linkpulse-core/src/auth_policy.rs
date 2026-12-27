use std::{
    fmt::Write as _,
    sync::{Arc, RwLock},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use linkpulse_proto::{
    AccountTrustAssertion, ConsumeSessionRequest, ConsumeSessionResponse, DeviceInfo,
    RemoteAuthPolicy, UserProfile,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

use crate::{
    client::{normalize_base_url, ControlClient, TrustAssertionVerifyRequest},
    lan_pair::compute_account_hash,
    CoreError,
};

/// Errors returned when [`AuthGate`] denies a pairing or session request under the active policy.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthGateError {
    #[error("当前策略要求同账号验证，缺少账号信任凭证")]
    AccountAssertionRequired,
    #[error("账号信任凭证已过期，请刷新登录状态")]
    AccountAssertionExpired,
    #[error("账号信任凭证无效: {0}")]
    AccountAssertionInvalid(String),
    #[error("非同一瞬连账号，已拒绝远程访问")]
    AccountMismatch { expected: String, actual: String },
    #[error("本机尚未登录瞬连账号，无法在同账号强校验模式下放行")]
    LocalAccountUnconfigured,
    #[error("该主控端尚未完成本地信任配对")]
    ControllerNotTrusted,
}

/// Result of evaluating an incoming pairing request against [`RemoteAuthPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthDecision {
    /// Request may be auto-approved without interactive prompt (verified same-account).
    AllowTrusted,
    /// Request requires interactive user confirmation (SAS dialog or 6-digit trust code / QR).
    RequireUserConfirmation,
    /// Request is rejected.
    Deny,
}

/// Optional account directory & assertion verifier hook implemented by the Control Server
/// client when account sign-in or `SameAccountRequired` mode is active.
#[async_trait]
pub trait AccountDirectoryProvider: Send + Sync {
    /// Returns the currently signed-in account ID on this host, if any.
    async fn current_account_id(&self) -> Option<String>;

    /// Verifies the cryptographic signature and subject binding of an [`AccountTrustAssertion`],
    /// returning the verified `account_id`.
    async fn verify_assertion(
        &self,
        assertion: &AccountTrustAssertion,
        expected_client_spki: &str,
    ) -> Result<String, AuthGateError>;

    /// Fetches devices registered under the signed-in account for three-source device merging.
    async fn list_account_devices(&self) -> Result<Vec<DeviceInfo>, CoreError>;
}

/// Policy enforcement gate supporting `LanLocalTrust` (default), `SameAccountPreferred`,
/// and `SameAccountRequired`.
pub struct AuthGate {
    policy: RemoteAuthPolicy,
    local_account_id: Option<String>,
    target_device_id: Option<String>,
    account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
}

impl Default for AuthGate {
    fn default() -> Self {
        Self::new(RemoteAuthPolicy::LanLocalTrust)
    }
}

impl AuthGate {
    pub fn new(policy: RemoteAuthPolicy) -> Self {
        Self {
            policy,
            local_account_id: None,
            target_device_id: None,
            account_provider: None,
        }
    }

    pub fn with_local_account(mut self, account_id: Option<String>) -> Self {
        self.local_account_id = account_id;
        self
    }

    pub fn with_target_device_id(mut self, target_device_id: Option<String>) -> Self {
        self.target_device_id = target_device_id;
        self
    }

    pub fn with_account_provider(
        mut self,
        provider: Option<Arc<dyn AccountDirectoryProvider>>,
    ) -> Self {
        self.account_provider = provider;
        self
    }

    pub fn policy(&self) -> RemoteAuthPolicy {
        self.policy
    }

    /// Evaluates whether an incoming pairing request should auto-approve, prompt the user, or fail.
    pub async fn evaluate_pair(
        &self,
        client_spki_sha256: &str,
        assertion: Option<&AccountTrustAssertion>,
    ) -> Result<AuthDecision, AuthGateError> {
        self.evaluate_pair_at(client_spki_sha256, assertion, Utc::now())
            .await
    }

    /// Evaluates an incoming pairing request at an explicit clock timestamp `now`.
    pub async fn evaluate_pair_at(
        &self,
        client_spki_sha256: &str,
        assertion: Option<&AccountTrustAssertion>,
        now: DateTime<Utc>,
    ) -> Result<AuthDecision, AuthGateError> {
        match self.policy {
            RemoteAuthPolicy::LanLocalTrust => Ok(AuthDecision::RequireUserConfirmation),
            RemoteAuthPolicy::SameAccountPreferred => match assertion {
                Some(assn) => match self.verify_same_account(client_spki_sha256, assn, now).await {
                    Ok(()) => Ok(AuthDecision::AllowTrusted),
                    Err(_) => Ok(AuthDecision::RequireUserConfirmation),
                },
                None => Ok(AuthDecision::RequireUserConfirmation),
            },
            RemoteAuthPolicy::SameAccountRequired => {
                let assn = assertion.ok_or(AuthGateError::AccountAssertionRequired)?;
                self.verify_same_account(client_spki_sha256, assn, now).await?;
                Ok(AuthDecision::AllowTrusted)
            }
        }
    }

    /// Evaluates whether a controller may open a remote streaming session under the active policy.
    pub async fn evaluate_session(
        &self,
        client_spki_sha256: &str,
        is_locally_trusted: bool,
        assertion: Option<&AccountTrustAssertion>,
    ) -> Result<(), AuthGateError> {
        self.evaluate_session_at(client_spki_sha256, is_locally_trusted, assertion, Utc::now())
            .await
    }

    /// Evaluates whether a controller may open a remote session at an explicit clock timestamp `now`.
    pub async fn evaluate_session_at(
        &self,
        client_spki_sha256: &str,
        is_locally_trusted: bool,
        assertion: Option<&AccountTrustAssertion>,
        now: DateTime<Utc>,
    ) -> Result<(), AuthGateError> {
        match self.policy {
            RemoteAuthPolicy::LanLocalTrust => {
                if is_locally_trusted {
                    Ok(())
                } else {
                    Err(AuthGateError::ControllerNotTrusted)
                }
            }
            RemoteAuthPolicy::SameAccountPreferred => {
                if is_locally_trusted {
                    return Ok(());
                }
                if let Some(assn) = assertion {
                    if self
                        .verify_same_account(client_spki_sha256, assn, now)
                        .await
                        .is_ok()
                    {
                        return Ok(());
                    }
                }
                Err(AuthGateError::ControllerNotTrusted)
            }
            RemoteAuthPolicy::SameAccountRequired => {
                let assn = assertion.ok_or(AuthGateError::AccountAssertionRequired)?;
                self.verify_same_account(client_spki_sha256, assn, now).await
            }
        }
    }

    async fn verify_same_account(
        &self,
        client_spki_sha256: &str,
        assertion: &AccountTrustAssertion,
        now: DateTime<Utc>,
    ) -> Result<(), AuthGateError> {
        if assertion.is_expired(now) {
            return Err(AuthGateError::AccountAssertionExpired);
        }
        if assertion.issued_at >= assertion.expires_at {
            return Err(AuthGateError::AccountAssertionInvalid(
                "assertion time window invalid".to_string(),
            ));
        }
        if assertion.client_spki_sha256 != client_spki_sha256 {
            return Err(AuthGateError::AccountAssertionInvalid(
                "client SPKI mismatch".to_string(),
            ));
        }
        if let (Some(expected_target), Some(actual_target)) = (
            self.target_device_id.as_deref(),
            assertion
                .target_device_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) {
            if actual_target != expected_target {
                return Err(AuthGateError::AccountAssertionInvalid(
                    "assertion target device mismatch".to_string(),
                ));
            }
        }

        let provider = self.account_provider.as_ref().ok_or_else(|| {
            AuthGateError::AccountAssertionInvalid("账号验签服务不可用".to_string())
        })?;

        let expected_account = match &self.local_account_id {
            Some(id) => Some(id.clone()),
            None => provider.current_account_id().await,
        }
        .ok_or(AuthGateError::LocalAccountUnconfigured)?;

        let verified_account = provider
            .verify_assertion(assertion, client_spki_sha256)
            .await?;

        if verified_account != expected_account {
            return Err(AuthGateError::AccountMismatch {
                expected: expected_account,
                actual: verified_account,
            });
        }
        Ok(())
    }
}

/// Computes the canonical HMAC-SHA256 signature (`"hmac-sha256:<hex>"`) over an
/// [`AccountTrustAssertion`] using the shared versioned [`linkpulse_proto::canonical_trust_assertion_bytes`]
/// encoding, matching `linkpulse-server` byte-for-byte.
pub fn compute_assertion_hmac_signature(
    secret: &[u8],
    assertion: &AccountTrustAssertion,
) -> String {
    let canonical = linkpulse_proto::canonical_trust_assertion_bytes(assertion);
    let mac = hmac_sha256(secret, &canonical);
    let mut out = String::with_capacity(
        linkpulse_proto::TRUST_ASSERTION_SIG_PREFIX.len() + mac.len() * 2,
    );
    out.push_str(linkpulse_proto::TRUST_ASSERTION_SIG_PREFIX);
    for b in mac {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Derives the 32-byte HMAC-SHA256 assertion signing key from the Control Server `jwt_secret`,
/// matching `linkpulse-server`'s `derive_assertion_signing_key` byte-for-byte.
pub fn derive_assertion_hmac_key_from_jwt_secret(jwt_secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"linkpulse-account-trust-assertion-key-v1:");
    hasher.update(jwt_secret.as_bytes());
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest[..32]);
    key
}

/// Verifies an [`AccountTrustAssertion`] signature (`"hmac-sha256:<hex>"`) in constant time
/// against `secret` using [`linkpulse_proto::canonical_trust_assertion_bytes`].
pub fn verify_assertion_hmac_signature(secret: &[u8], assertion: &AccountTrustAssertion) -> bool {
    let provided = assertion.signature.trim();
    if !provided.starts_with(linkpulse_proto::TRUST_ASSERTION_SIG_PREFIX) {
        return false;
    }
    let expected = compute_assertion_hmac_signature(secret, assertion);
    let provided_lower = provided.to_ascii_lowercase();
    ct_eq_bytes(provided_lower.as_bytes(), expected.as_bytes())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Clone)]
struct AccountDirectoryCredentials {
    access_token: String,
    user: Option<UserProfile>,
}

/// Real [`AccountDirectoryProvider`] backed by the LinkPulse Control Server HTTP API.
///
/// Supports dynamic credential updates (login / logout / server switch), `/api/v1/auth/me`
/// account resolution, `/api/v1/devices` directory queries, `/api/v1/sessions/{id}/consume`,
/// and fail-closed cryptographic verification of [`AccountTrustAssertion`].
pub struct ControlServerAccountDirectory {
    client: RwLock<ControlClient>,
    credentials: RwLock<Option<AccountDirectoryCredentials>>,
    local_hmac_secret: RwLock<Option<Vec<u8>>>,
}

impl ControlServerAccountDirectory {
    pub fn new(client: ControlClient) -> Self {
        Self {
            client: RwLock::new(client),
            credentials: RwLock::new(None),
            local_hmac_secret: RwLock::new(None),
        }
    }

    pub fn with_credentials(
        client: ControlClient,
        access_token: String,
        user: Option<UserProfile>,
    ) -> Self {
        let trimmed = access_token.trim().to_string();
        let creds = (!trimmed.is_empty()).then_some(AccountDirectoryCredentials {
            access_token: trimmed,
            user,
        });
        Self {
            client: RwLock::new(client),
            credentials: RwLock::new(creds),
            local_hmac_secret: RwLock::new(None),
        }
    }

    /// Configures an optional local HMAC-SHA256 verifier secret for offline/in-process
    /// assertion verification (e.g. shared server key in integrated tests).
    pub fn with_hmac_verifier_secret(self, secret: Vec<u8>) -> Self {
        if let Ok(mut guard) = self.local_hmac_secret.write() {
            *guard = Some(secret);
        }
        self
    }

    pub fn client(&self) -> ControlClient {
        self.client
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn update_server_client(&self, client: ControlClient) {
        if let Ok(mut guard) = self.client.write() {
            *guard = client;
        }
    }

    pub fn set_credentials(&self, access_token: String, user: Option<UserProfile>) {
        let trimmed = access_token.trim().to_string();
        if let Ok(mut guard) = self.credentials.write() {
            *guard = (!trimmed.is_empty()).then_some(AccountDirectoryCredentials {
                access_token: trimmed,
                user,
            });
        }
    }

    pub fn clear_credentials(&self) {
        if let Ok(mut guard) = self.credentials.write() {
            *guard = None;
        }
    }

    pub fn access_token(&self) -> Option<String> {
        self.credentials
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|c| c.access_token.clone())
    }

    pub async fn consume_session(
        &self,
        session_id: Uuid,
        req: &ConsumeSessionRequest,
    ) -> Result<ConsumeSessionResponse, CoreError> {
        let token = self.access_token().ok_or(CoreError::Unauthenticated)?;
        let client = self.client();
        client.consume_session(&token, session_id, req).await
    }
}

#[async_trait]
impl AccountDirectoryProvider for ControlServerAccountDirectory {
    async fn current_account_id(&self) -> Option<String> {
        let snapshot = self
            .credentials
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()?;
        if let Some(user) = snapshot.user {
            return Some(user.user_id);
        }
        let client = self.client();
        match client.me(&snapshot.access_token).await {
            Ok(profile) => {
                let uid = profile.user_id.clone();
                if let Ok(mut guard) = self.credentials.write() {
                    if let Some(ref mut creds) = *guard {
                        if creds.access_token == snapshot.access_token {
                            creds.user = Some(profile);
                        }
                    }
                }
                Some(uid)
            }
            Err(_) => None,
        }
    }

    async fn verify_assertion(
        &self,
        assertion: &AccountTrustAssertion,
        expected_client_spki: &str,
    ) -> Result<String, AuthGateError> {
        if assertion.is_expired(Utc::now()) {
            return Err(AuthGateError::AccountAssertionExpired);
        }
        if assertion.issued_at >= assertion.expires_at {
            return Err(AuthGateError::AccountAssertionInvalid(
                "assertion time window invalid".to_string(),
            ));
        }
        if assertion.client_spki_sha256.trim().is_empty()
            || assertion.client_spki_sha256 != expected_client_spki
        {
            return Err(AuthGateError::AccountAssertionInvalid(
                "client SPKI mismatch".to_string(),
            ));
        }
        if assertion.account_id.trim().is_empty() {
            return Err(AuthGateError::AccountAssertionInvalid(
                "missing account_id".to_string(),
            ));
        }
        if assertion.signature.trim().is_empty() {
            return Err(AuthGateError::AccountAssertionInvalid(
                "missing signature".to_string(),
            ));
        }
        if !assertion.account_hash.trim().is_empty()
            && assertion.account_hash != compute_account_hash(&assertion.account_id)
        {
            return Err(AuthGateError::AccountAssertionInvalid(
                "account hash mismatch".to_string(),
            ));
        }

        let client = self.client();
        let issuer_trimmed = assertion.issuer.trim();
        let issuer_matches_configured = issuer_trimmed == "linkpulse-control-server"
            || normalize_base_url(issuer_trimmed)
                .map(|normalized| normalized == client.base_url())
                .unwrap_or(false);
        if issuer_trimmed.is_empty() || !issuer_matches_configured {
            return Err(AuthGateError::AccountAssertionInvalid(
                "assertion issuer does not match configured Control Server".to_string(),
            ));
        }

        let local_secret = self
            .local_hmac_secret
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(secret) = local_secret {
            if !verify_assertion_hmac_signature(&secret, assertion) {
                return Err(AuthGateError::AccountAssertionInvalid(
                    "invalid HMAC assertion signature".to_string(),
                ));
            }
            return Ok(assertion.account_id.clone());
        }

        let token = self
            .access_token()
            .ok_or(AuthGateError::LocalAccountUnconfigured)?;
        let verify_req = TrustAssertionVerifyRequest {
            assertion: assertion.clone(),
            expected_client_spki: expected_client_spki.to_string(),
        };
        match client.verify_trust_assertion(&token, &verify_req).await {
            Ok(resp) if resp.valid && resp.account_id == assertion.account_id => {
                Ok(resp.account_id)
            }
            Ok(_) => Err(AuthGateError::AccountAssertionInvalid(
                "Control Server rejected account trust assertion".to_string(),
            )),
            Err(CoreError::Server { message, .. }) => {
                Err(AuthGateError::AccountAssertionInvalid(message))
            }
            Err(err) => Err(AuthGateError::AccountAssertionInvalid(format!(
                "控制服务器验签不可用，已拒绝放行: {err}"
            ))),
        }
    }

    async fn list_account_devices(&self) -> Result<Vec<DeviceInfo>, CoreError> {
        let token = self.access_token().ok_or(CoreError::Unauthenticated)?;
        let client = self.client();
        client.list_devices(&token).await
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

    struct TestAccountProvider {
        local_account_id: Option<String>,
        expected_signature: String,
    }

    #[async_trait]
    impl AccountDirectoryProvider for TestAccountProvider {
        async fn current_account_id(&self) -> Option<String> {
            self.local_account_id.clone()
        }

        async fn verify_assertion(
            &self,
            assertion: &AccountTrustAssertion,
            expected_client_spki: &str,
        ) -> Result<String, AuthGateError> {
            if assertion.client_spki_sha256 != expected_client_spki {
                return Err(AuthGateError::AccountAssertionInvalid(
                    "client SPKI mismatch".to_string(),
                ));
            }
            if assertion.signature != self.expected_signature {
                return Err(AuthGateError::AccountAssertionInvalid(
                    "invalid signature".to_string(),
                ));
            }
            Ok(assertion.account_id.clone())
        }

        async fn list_account_devices(&self) -> Result<Vec<DeviceInfo>, CoreError> {
            Ok(Vec::new())
        }
    }

    fn sample_assertion(account_id: &str, spki: &str, expired: bool) -> AccountTrustAssertion {
        let now = Utc::now();
        AccountTrustAssertion {
            issuer: "https://control.linkpulse.local".to_string(),
            account_id: account_id.to_string(),
            account_hash: "hash-acc".to_string(),
            client_device_id: "mac-1".to_string(),
            client_spki_sha256: spki.to_string(),
            target_device_id: None,
            issued_at: now - Duration::minutes(1),
            expires_at: if expired {
                now - Duration::seconds(5)
            } else {
                now + Duration::minutes(5)
            },
            signature: "sig-valid".to_string(),
        }
    }

    #[tokio::test]
    async fn lan_local_trust_allows_zero_account_pairing_and_trusted_sessions() {
        let gate = AuthGate::new(RemoteAuthPolicy::LanLocalTrust);
        let spki = "spki-1111";

        assert_eq!(
            gate.evaluate_pair(spki, None).await.expect("pair"),
            AuthDecision::RequireUserConfirmation
        );
        gate.evaluate_session(spki, true, None)
            .await
            .expect("trusted session allowed");
        assert_eq!(
            gate.evaluate_session(spki, false, None).await,
            Err(AuthGateError::ControllerNotTrusted)
        );
    }

    #[tokio::test]
    async fn auth_gate_fails_closed_when_account_provider_is_none() {
        let spki = "spki-failclosed";
        let forged = sample_assertion("user-alice", spki, false);

        // SameAccountRequired must reject when no cryptographic verifier is configured.
        let required_gate = AuthGate::new(RemoteAuthPolicy::SameAccountRequired)
            .with_local_account(Some("user-alice".to_string()));
        assert_eq!(
            required_gate.evaluate_pair(spki, Some(&forged)).await,
            Err(AuthGateError::AccountAssertionInvalid(
                "账号验签服务不可用".to_string()
            ))
        );
        assert_eq!(
            required_gate
                .evaluate_session(spki, true, Some(&forged))
                .await,
            Err(AuthGateError::AccountAssertionInvalid(
                "账号验签服务不可用".to_string()
            ))
        );

        // SameAccountPreferred must NOT auto-approve forged assertions without a verifier.
        let preferred_gate = AuthGate::new(RemoteAuthPolicy::SameAccountPreferred)
            .with_local_account(Some("user-alice".to_string()));
        assert_eq!(
            preferred_gate
                .evaluate_pair(spki, Some(&forged))
                .await
                .expect("fallback to interactive"),
            AuthDecision::RequireUserConfirmation
        );
        assert_eq!(
            preferred_gate
                .evaluate_session(spki, false, Some(&forged))
                .await,
            Err(AuthGateError::ControllerNotTrusted)
        );
    }

    #[test]
    fn account_mismatch_display_is_sanitized_and_never_leaks_account_ids() {
        let err = AuthGateError::AccountMismatch {
            expected: "secret-alice-uid-999".to_string(),
            actual: "secret-bob-uid-888".to_string(),
        };
        let rendered = err.to_string();
        assert_eq!(rendered, "非同一瞬连账号，已拒绝远程访问");
        assert!(!rendered.contains("secret-alice-uid-999"));
        assert!(!rendered.contains("secret-bob-uid-888"));
    }

    #[tokio::test]
    async fn same_account_required_blocks_unauthenticated_and_mismatched_lan() {
        let provider = Arc::new(TestAccountProvider {
            local_account_id: Some("user-alice".to_string()),
            expected_signature: "sig-valid".to_string(),
        });
        let gate = AuthGate::new(RemoteAuthPolicy::SameAccountRequired)
            .with_local_account(Some("user-alice".to_string()))
            .with_account_provider(Some(provider));
        let spki = "spki-2222";

        assert_eq!(
            gate.evaluate_pair(spki, None).await,
            Err(AuthGateError::AccountAssertionRequired)
        );
        assert_eq!(
            gate.evaluate_session(spki, true, None).await,
            Err(AuthGateError::AccountAssertionRequired)
        );

        let expired = sample_assertion("user-alice", spki, true);
        assert_eq!(
            gate.evaluate_pair(spki, Some(&expired)).await,
            Err(AuthGateError::AccountAssertionExpired)
        );

        let other = sample_assertion("user-bob", spki, false);
        let mismatch_err = gate
            .evaluate_pair(spki, Some(&other))
            .await
            .expect_err("mismatch rejected");
        assert_eq!(
            mismatch_err,
            AuthGateError::AccountMismatch {
                expected: "user-alice".to_string(),
                actual: "user-bob".to_string(),
            }
        );
        assert_eq!(mismatch_err.to_string(), "非同一瞬连账号，已拒绝远程访问");

        let valid = sample_assertion("user-alice", spki, false);
        assert_eq!(
            gate.evaluate_pair(spki, Some(&valid)).await.expect("match"),
            AuthDecision::AllowTrusted
        );
        gate.evaluate_session(spki, false, Some(&valid))
            .await
            .expect("verified same-account session allowed");
    }

    #[tokio::test]
    async fn same_account_preferred_auto_approves_matching_and_falls_back_to_lan() {
        let provider = Arc::new(TestAccountProvider {
            local_account_id: Some("user-alice".to_string()),
            expected_signature: "sig-valid".to_string(),
        });
        let gate = AuthGate::new(RemoteAuthPolicy::SameAccountPreferred)
            .with_local_account(Some("user-alice".to_string()))
            .with_account_provider(Some(provider));
        let spki = "spki-3333";

        let valid = sample_assertion("user-alice", spki, false);
        assert_eq!(
            gate.evaluate_pair(spki, Some(&valid)).await.expect("match"),
            AuthDecision::AllowTrusted
        );
        assert_eq!(
            gate.evaluate_pair(spki, None).await.expect("fallback"),
            AuthDecision::RequireUserConfirmation
        );
    }

    #[tokio::test]
    async fn control_server_account_directory_verifies_hmac_and_server_endpoints_fail_closed() {
        use axum::{routing::get, routing::post, Json, Router};
        use tokio::net::TcpListener;

        let shared_secret = b"control-server-assertion-hmac-secret".to_vec();
        let secret_for_route = shared_secret.clone();

        let app = Router::new()
            .route(
                "/api/v1/auth/me",
                get(|| async {
                    Json(linkpulse_proto::UserProfile {
                        user_id: "user-alice".to_string(),
                        account: "alice@linkpulse.dev".to_string(),
                        display_name: "Alice".to_string(),
                    })
                }),
            )
            .route(
                "/api/v1/devices",
                get(|| async { Json(Vec::<DeviceInfo>::new()) }),
            )
            .route(
                "/api/v1/auth/trust-assertion/verify",
                post(
                    move |Json(req): Json<crate::client::TrustAssertionVerifyRequest>| {
                        let secret = secret_for_route.clone();
                        async move {
                            let valid = req.assertion.client_spki_sha256
                                == req.expected_client_spki
                                && verify_assertion_hmac_signature(&secret, &req.assertion);
                            Json(crate::client::TrustAssertionVerifyResponse {
                                valid,
                                account_id: req.assertion.account_id,
                            })
                        }
                    },
                ),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let client = crate::client::ControlClient::new(&base_url).unwrap();
        let dir = ControlServerAccountDirectory::with_credentials(
            client.clone(),
            "jwt-token-alice".to_string(),
            None,
        );

        // Resolves account via /api/v1/auth/me and caches it.
        assert_eq!(
            dir.current_account_id().await.as_deref(),
            Some("user-alice")
        );
        assert!(dir.list_account_devices().await.is_ok());

        let spki = "spki-4444";
        let now = Utc::now();
        let mut assn = AccountTrustAssertion {
            issuer: base_url.clone(),
            account_id: "user-alice".to_string(),
            account_hash: crate::lan_pair::compute_account_hash("user-alice"),
            client_device_id: "mac-1".to_string(),
            client_spki_sha256: spki.to_string(),
            target_device_id: None,
            issued_at: now - Duration::seconds(5),
            expires_at: now + Duration::minutes(5),
            signature: String::new(),
        };
        assn.signature = compute_assertion_hmac_signature(&shared_secret, &assn);
        assert!(
            assn.signature
                .starts_with(linkpulse_proto::TRUST_ASSERTION_SIG_PREFIX),
            "canonical assertion HMAC signature must carry hmac-sha256: prefix"
        );

        // Raw hex without the canonical prefix must be rejected.
        let mut unprefixed = assn.clone();
        unprefixed.signature = assn
            .signature
            .trim_start_matches(linkpulse_proto::TRUST_ASSERTION_SIG_PREFIX)
            .to_string();
        assert!(!verify_assertion_hmac_signature(&shared_secret, &unprefixed));

        // Local HMAC verifier mode accepts valid canonical server-format signature.
        let local_dir = ControlServerAccountDirectory::new(client.clone())
            .with_hmac_verifier_secret(shared_secret.clone());
        assert_eq!(
            local_dir.verify_assertion(&assn, spki).await,
            Ok("user-alice".to_string())
        );

        // Valid signature passes against Control Server verify endpoint.
        assert_eq!(
            dir.verify_assertion(&assn, spki).await,
            Ok("user-alice".to_string())
        );

        // Forged signature fails closed.
        let mut forged = assn.clone();
        forged.signature = "deadbeef".to_string();
        assert!(matches!(
            dir.verify_assertion(&forged, spki).await,
            Err(AuthGateError::AccountAssertionInvalid(_))
        ));

        // Wrong issuer fails closed.
        let mut wrong_issuer = assn.clone();
        wrong_issuer.issuer = "https://evil.example.com".to_string();
        assert!(matches!(
            dir.verify_assertion(&wrong_issuer, spki).await,
            Err(AuthGateError::AccountAssertionInvalid(_))
        ));

        // Unreachable Control Server without local verifier key fails closed.
        let dead_client = crate::client::ControlClient::new("http://127.0.0.1:9").unwrap();
        let dead_dir = ControlServerAccountDirectory::with_credentials(
            dead_client,
            "jwt".to_string(),
            Some(linkpulse_proto::UserProfile {
                user_id: "user-alice".to_string(),
                account: "alice@linkpulse.dev".to_string(),
                display_name: "Alice".to_string(),
            }),
        );
        let mut dead_assn = assn.clone();
        dead_assn.issuer = "http://127.0.0.1:9".to_string();
        assert!(matches!(
            dead_dir.verify_assertion(&dead_assn, spki).await,
            Err(AuthGateError::AccountAssertionInvalid(_))
        ));
    }
}
