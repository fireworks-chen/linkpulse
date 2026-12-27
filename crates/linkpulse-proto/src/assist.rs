use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{DeviceOs, SessionGrant, SessionPermission};

/// Verification mode for incoming remote-assist sessions (no static plaintext password backdoors).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssistCodeMode {
    #[default]
    Temporary,
    ManualOnly,
}

/// Lifecycle state of an expiring remote-assist grant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AssistSessionState {
    Pending,
    Active,
    Expired,
    Revoked,
}

/// Public lookup identity for 9-digit remote-assist discovery (discovery only, never trust).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistDeviceIdentity {
    pub device_id: String,
    pub nine_digit_code: String,
    #[serde(default)]
    pub spki_sha256: Option<String>,
    #[serde(default)]
    pub allow_assist: bool,
    #[serde(default)]
    pub code_mode: AssistCodeMode,
}

/// Expiring temporary assist ticket issued by the controlled host or Control Server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistCodeTicket {
    pub assist_id: Uuid,
    pub device_id: String,
    pub nine_digit_code: String,
    pub temp_code: String,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub allowed_permissions: SessionPermission,
    pub max_duration_secs: u64,
}

/// Request to redeem an expiring assist code into an SPKI-bound [`SessionGrant`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistRedeemRequest {
    pub nine_digit_code: String,
    pub temp_code: String,
    pub controller_device_id: String,
    pub controller_spki_sha256: String,
    pub controller_name: String,
}

/// Response returned after redeeming a temporary assist ticket.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssistRedeemResponse {
    pub assist_id: Uuid,
    pub target_device_id: String,
    #[serde(default)]
    pub target_spki_sha256: Option<String>,
    pub grant: SessionGrant,
}

/// Saved favorite partner entry persisted per account or locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartnerFavorite {
    pub device_id: String,
    #[serde(default)]
    pub nine_digit_code: Option<String>,
    pub name: String,
    #[serde(default)]
    pub remark: Option<String>,
    pub os: DeviceOs,
    #[serde(default)]
    pub spki_sha256: Option<String>,
    pub added_at: DateTime<Utc>,
}

/// Request payload for updating a user-defined remark on a device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRemarkRequest {
    pub remark: String,
}

/// Request to obtain an SPKI-bound cross-network relay ticket for the `:48191` business bus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTicketRequest {
    pub target_device_id: String,
    pub controller_spki_sha256: String,
    pub session_id: Uuid,
}

/// Signed relay routing ticket issued by Control Server for driverless cross-network business bus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTicket {
    pub ticket_id: Uuid,
    pub relay_url: String,
    pub session_id: Uuid,
    pub target_device_id: String,
    pub controller_spki_sha256: String,
    pub token: String,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub supports_business_bus: bool,
    #[serde(default)]
    pub supports_media_direct: bool,
}

/// Explicit reason reported when Moonlight media has no direct/virtual-mesh path while business relay works.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaRouteUnreachableReason {
    NoDirectOrVirtualMeshPath,
    RelayBusinessOnly,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assist_ticket_defaults_least_privilege() {
        let ticket = AssistCodeTicket {
            assist_id: Uuid::new_v4(),
            device_id: "lp-abc".to_string(),
            nine_digit_code: "641730578".to_string(),
            temp_code: "K7M9P2".to_string(),
            expires_at: Utc::now(),
            allowed_permissions: SessionPermission::default(),
            max_duration_secs: 1800,
        };
        assert!(ticket.allowed_permissions.view);
        assert!(!ticket.allowed_permissions.input);
        assert!(!ticket.allowed_permissions.tools.has_any());
    }
}
