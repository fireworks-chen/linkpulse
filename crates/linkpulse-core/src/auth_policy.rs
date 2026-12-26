use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use linkpulse_proto::{AccountTrustAssertion, DeviceInfo, RemoteAuthPolicy};
use thiserror::Error;

use crate::CoreError;

/// Errors returned when [`AuthGate`] denies a pairing or session request under the active policy.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AuthGateError {
    #[error("当前策略要求同账号验证，缺少账号信任凭证")]
    AccountAssertionRequired,
    #[error("账号信任凭证已过期，请刷新登录状态")]
    AccountAssertionExpired,
    #[error("账号信任凭证无效: {0}")]
    AccountAssertionInvalid(String),
    #[error("非同一瞬连账号，已拒绝远程访问 (expected={expected}, actual={actual})")]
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
            account_provider: None,
        }
    }

    pub fn with_local_account(mut self, account_id: Option<String>) -> Self {
        self.local_account_id = account_id;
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
        match self.policy {
            RemoteAuthPolicy::LanLocalTrust => Ok(AuthDecision::RequireUserConfirmation),
            RemoteAuthPolicy::SameAccountPreferred => match assertion {
                Some(assn) => match self.verify_same_account(client_spki_sha256, assn).await {
                    Ok(()) => Ok(AuthDecision::AllowTrusted),
                    Err(_) => Ok(AuthDecision::RequireUserConfirmation),
                },
                None => Ok(AuthDecision::RequireUserConfirmation),
            },
            RemoteAuthPolicy::SameAccountRequired => {
                let assn = assertion.ok_or(AuthGateError::AccountAssertionRequired)?;
                self.verify_same_account(client_spki_sha256, assn).await?;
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
                    if self.verify_same_account(client_spki_sha256, assn).await.is_ok() {
                        return Ok(());
                    }
                }
                Err(AuthGateError::ControllerNotTrusted)
            }
            RemoteAuthPolicy::SameAccountRequired => {
                let assn = assertion.ok_or(AuthGateError::AccountAssertionRequired)?;
                self.verify_same_account(client_spki_sha256, assn).await
            }
        }
    }

    async fn verify_same_account(
        &self,
        client_spki_sha256: &str,
        assertion: &AccountTrustAssertion,
    ) -> Result<(), AuthGateError> {
        if assertion.is_expired(Utc::now()) {
            return Err(AuthGateError::AccountAssertionExpired);
        }
        if assertion.client_spki_sha256 != client_spki_sha256 {
            return Err(AuthGateError::AccountAssertionInvalid(
                "client SPKI mismatch".to_string(),
            ));
        }

        let expected_account = match &self.local_account_id {
            Some(id) => Some(id.clone()),
            None => match &self.account_provider {
                Some(provider) => provider.current_account_id().await,
                None => None,
            },
        }
        .ok_or(AuthGateError::LocalAccountUnconfigured)?;

        let verified_account = match &self.account_provider {
            Some(provider) => {
                provider
                    .verify_assertion(assertion, client_spki_sha256)
                    .await?
            }
            None => {
                if assertion.signature.trim().is_empty() {
                    return Err(AuthGateError::AccountAssertionInvalid(
                        "missing signature".to_string(),
                    ));
                }
                assertion.account_id.clone()
            }
        };

        if verified_account != expected_account {
            return Err(AuthGateError::AccountMismatch {
                expected: expected_account,
                actual: verified_account,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;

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
    async fn same_account_required_blocks_unauthenticated_and_mismatched_lan() {
        let gate = AuthGate::new(RemoteAuthPolicy::SameAccountRequired)
            .with_local_account(Some("user-alice".to_string()));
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
        assert_eq!(
            gate.evaluate_pair(spki, Some(&other)).await,
            Err(AuthGateError::AccountMismatch {
                expected: "user-alice".to_string(),
                actual: "user-bob".to_string(),
            })
        );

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
        let gate = AuthGate::new(RemoteAuthPolicy::SameAccountPreferred)
            .with_local_account(Some("user-alice".to_string()));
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
}
