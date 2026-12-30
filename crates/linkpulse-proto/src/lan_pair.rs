use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    AccountTrustAssertion, DeviceOs, HostCapabilities, LinkPulsePermission, PermissionPreset,
    RemoteAuthPolicy,
};

/// Public host discovery banner returned by `GET /lp/v1/info` on the LAN pairing control port (`48191`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanHostBanner {
    pub contract_version: u32,
    pub device_id: String,
    pub device_name: String,
    pub os: DeviceOs,
    pub arch: String,
    pub allow_remote: bool,
    #[serde(default)]
    pub low_power_mode_enabled: bool,
    pub auth_policy: RemoteAuthPolicy,
    #[serde(default)]
    pub account_hash: Option<String>,
    pub host_spki_sha256: String,
    pub stream_http_port: u16,
    pub stream_https_port: u16,
    pub lan_ctrl_port: u16,
    /// Whether the host's built-in streaming engine (`linkpulse-engine`) is currently running.
    /// `None` when omitted by older hosts or unsupported/mock host controllers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_running: Option<bool>,
    pub capabilities: HostCapabilities,
}

/// Interactive LAN pairing request posted to `POST /lp/v1/pair/request` (Track A SAS flow).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanPairRequest {
    pub request_id: Uuid,
    pub client_device_id: String,
    pub client_name: String,
    pub client_os: DeviceOs,
    pub client_spki_sha256: String,
    pub client_cert_pem: String,
    pub client_nonce: String,
    #[serde(default)]
    pub requested_permission: PermissionPreset,
    #[serde(default)]
    pub account_assertion: Option<AccountTrustAssertion>,
}

/// Decision made by the host user (or same-account auto-approval) for a pending LAN pair request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum LanPairDecision {
    ApproveFullControl,
    ApproveViewOnly,
    ApproveCustom { permission: LinkPulsePermission },
    Reject,
}

impl LanPairDecision {
    /// Resolves the granted [`LinkPulsePermission`], or `None` if rejected.
    pub const fn resolved_permission(&self) -> Option<LinkPulsePermission> {
        match self {
            Self::ApproveFullControl => {
                Some(LinkPulsePermission::from_preset(PermissionPreset::FullControl))
            }
            Self::ApproveViewOnly => {
                Some(LinkPulsePermission::from_preset(PermissionPreset::ViewOnly))
            }
            Self::ApproveCustom { permission } => Some(*permission),
            Self::Reject => None,
        }
    }
}

/// Lifecycle state of an interactive LAN pairing request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanPairStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
}

/// RSA-OAEP encrypted OTP envelope (`{pin, passphrase}`) sealed to the controller's certificate public key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedOtpEnvelope {
    pub algorithm: String,
    pub recipient_spki_sha256: String,
    pub ciphertext_b64: String,
    pub expires_at: DateTime<Utc>,
}

/// Immediate response to `POST /lp/v1/pair/request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanPairRequestResponse {
    pub request_id: Uuid,
    pub status: LanPairStatus,
    pub host_device_id: String,
    pub host_spki_sha256: String,
    pub host_nonce: String,
    pub sas_code: String,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub otp_envelope: Option<EncryptedOtpEnvelope>,
}

/// Polling response from `GET /lp/v1/pair/status/{request_id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanPairStatusResponse {
    pub request_id: Uuid,
    pub status: LanPairStatus,
    pub host_spki_sha256: String,
    #[serde(default)]
    pub granted_permission: Option<LinkPulsePermission>,
    #[serde(default)]
    pub otp_envelope: Option<EncryptedOtpEnvelope>,
    #[serde(default)]
    pub message: Option<String>,
}

/// Host-issued 180-second 6-digit trust code and QR URI (`linkpulse://pair?...`) for Track B pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanTrustCodeTicket {
    pub code: String,
    pub qr_uri: String,
    pub host_device_id: String,
    pub host_spki_sha256: String,
    pub permission: LinkPulsePermission,
    pub expires_at: DateTime<Utc>,
}

/// Request posted to `POST /lp/v1/pair/redeem` with a 6-digit trust code / QR token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanRedeemRequest {
    pub code: String,
    pub client_device_id: String,
    pub client_name: String,
    pub client_os: DeviceOs,
    pub client_spki_sha256: String,
    pub client_cert_pem: String,
    #[serde(default)]
    pub account_assertion: Option<AccountTrustAssertion>,
}

/// Successful response from `POST /lp/v1/pair/redeem`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LanRedeemResponse {
    pub host_device_id: String,
    pub host_device_name: String,
    pub host_spki_sha256: String,
    pub granted_permission: LinkPulsePermission,
    pub stream_http_port: u16,
    pub stream_https_port: u16,
    pub otp_envelope: EncryptedOtpEnvelope,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lan_pair_decision_resolves_permissions_and_serializes_cleanly() {
        assert_eq!(
            LanPairDecision::ApproveFullControl.resolved_permission(),
            Some(LinkPulsePermission::full_control())
        );
        assert_eq!(
            LanPairDecision::ApproveViewOnly.resolved_permission(),
            Some(LinkPulsePermission::view_only())
        );
        assert_eq!(LanPairDecision::Reject.resolved_permission(), None);

        let custom = LanPairDecision::ApproveCustom {
            permission: LinkPulsePermission::view_only(),
        };
        let json = serde_json::to_string(&custom).expect("serialize custom decision");
        assert!(json.contains("\"action\":\"approve_custom\""));
        let decoded: LanPairDecision = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, custom);
    }

    #[test]
    fn lan_host_banner_low_power_mode_wire_compat() {
        let banner = LanHostBanner {
            contract_version: crate::HOST_CONTRACT_VERSION,
            device_id: "host-1".to_string(),
            device_name: "Host 1".to_string(),
            os: DeviceOs::Macos,
            arch: "aarch64".to_string(),
            allow_remote: true,
            low_power_mode_enabled: true,
            auth_policy: RemoteAuthPolicy::LanLocalTrust,
            account_hash: None,
            host_spki_sha256: "spki-00".to_string(),
            stream_http_port: 48189,
            stream_https_port: 48184,
            lan_ctrl_port: 48191,
            engine_running: Some(true),
            capabilities: HostCapabilities::default(),
        };
        let json = serde_json::to_string(&banner).expect("serialize banner");
        let decoded: LanHostBanner = serde_json::from_str(&json).expect("deserialize banner");
        assert!(decoded.low_power_mode_enabled);

        let mut legacy = serde_json::to_value(&banner).expect("banner to value");
        legacy
            .as_object_mut()
            .expect("json object")
            .remove("low_power_mode_enabled");
        let legacy_decoded: LanHostBanner =
            serde_json::from_value(legacy).expect("deserialize legacy banner");
        assert!(!legacy_decoded.low_power_mode_enabled);
    }
}
