use async_trait::async_trait;
use chrono::{DateTime, Utc};
use linkpulse_proto::{AccountTrustAssertion, SessionGrant, SessionPermission};
use uuid::Uuid;

use crate::foundation::FoundationError;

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

/// Frozen unified Layer-3/4 session authorization & revocation contract.
#[async_trait]
pub trait SessionAuthority: Send + Sync {
    async fn authorize(
        &self,
        req: SessionAuthRequest,
    ) -> Result<SessionAuthDecision, FoundationError>;

    async fn revoke(&self, spki_sha256: &str, reason: &str) -> Result<(), FoundationError>;
}
