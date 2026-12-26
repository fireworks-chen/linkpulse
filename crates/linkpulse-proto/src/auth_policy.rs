use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Policy governing how incoming LAN pairing and remote session requests are authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteAuthPolicy {
    /// Default LAN-first mode: zero account or Control Server required; relies on local
    /// interactive SAS/QR approval and `spki-sha256` certificate pinning.
    #[default]
    LanLocalTrust,
    /// Transition mode: devices signed into the same LinkPulse account can auto-trust,
    /// while previously trusted or manually approved LAN peers remain allowed.
    SameAccountPreferred,
    /// Strict account-bound mode: requires a valid Control Server [`AccountTrustAssertion`]
    /// proving the caller belongs to the exact same account.
    SameAccountRequired,
}

impl RemoteAuthPolicy {
    /// Compact code stored in `_linkpulse._udp.local.` mDNS TXT `pol` field.
    pub const fn as_txt_code(self) -> &'static str {
        match self {
            Self::LanLocalTrust => "lan",
            Self::SameAccountPreferred => "preferred",
            Self::SameAccountRequired => "required",
        }
    }

    /// Parses the mDNS TXT `pol` code back into a [`RemoteAuthPolicy`].
    pub fn from_txt_code(code: &str) -> Option<Self> {
        match code.trim().to_ascii_lowercase().as_str() {
            "lan" | "lan_local_trust" => Some(Self::LanLocalTrust),
            "preferred" | "same_account_preferred" => Some(Self::SameAccountPreferred),
            "required" | "same_account_required" => Some(Self::SameAccountRequired),
            _ => None,
        }
    }
}

/// Short-lived signed proof issued by the Control Server asserting that a controller's
/// `spki-sha256` identity belongs to a specific LinkPulse account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTrustAssertion {
    pub issuer: String,
    pub account_id: String,
    #[serde(default)]
    pub account_hash: String,
    pub client_device_id: String,
    pub client_spki_sha256: String,
    #[serde(default)]
    pub target_device_id: Option<String>,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub signature: String,
}

impl AccountTrustAssertion {
    /// Returns `true` if `now` is at or past [`Self::expires_at`].
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_auth_policy_is_lan_local_trust() {
        assert_eq!(RemoteAuthPolicy::default(), RemoteAuthPolicy::LanLocalTrust);
        for policy in [
            RemoteAuthPolicy::LanLocalTrust,
            RemoteAuthPolicy::SameAccountPreferred,
            RemoteAuthPolicy::SameAccountRequired,
        ] {
            assert_eq!(
                RemoteAuthPolicy::from_txt_code(policy.as_txt_code()),
                Some(policy)
            );
        }
    }
}
