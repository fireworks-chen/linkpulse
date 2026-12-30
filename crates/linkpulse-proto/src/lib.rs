pub mod assist;
pub mod auth_policy;
pub mod bus;
pub mod host_contract;
pub mod lan_pair;
pub mod permission;
pub mod tool_perm;
pub mod transfer;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Unified LinkPulse port allocation (`Plan 00 §3`), coexisting cleanly with Sunshine / Apollo.
pub const DEFAULT_LINKPULSE_HTTPS_PORT: u16 = 48184;
pub const DEFAULT_LINKPULSE_HTTP_PORT: u16 = 48189;
pub const DEFAULT_LINKPULSE_LAN_CTRL_PORT: u16 = 48191;
pub const DEFAULT_LINKPULSE_VIDEO_PORT: u16 = 48198;
pub const DEFAULT_LINKPULSE_CONTROL_PORT: u16 = 48199;
pub const DEFAULT_LINKPULSE_AUDIO_PORT: u16 = 48200;
pub const DEFAULT_LINKPULSE_RTSP_PORT: u16 = 48210;

pub use assist::{
    AssistCodeMode, AssistCodeTicket, AssistDeviceIdentity, AssistRedeemRequest,
    AssistRedeemResponse, AssistSessionState, DeviceRemarkRequest, MediaRouteUnreachableReason,
    PartnerFavorite, RelayTicket, RelayTicketRequest,
};
pub use auth_policy::{AccountTrustAssertion, RemoteAuthPolicy};
pub use bus::{
    BusEnvelope, BusEventMessage, BusFrame, BusStreamKind, ClipboardFileDescriptor,
    ClipboardMessage, ControlMessage, ForwardMessage, PortForwardRule, TerminalMessage,
    BUS_ALPN_H2, BUS_PROTOCOL_VERSION,
};
pub use host_contract::{
    AudioCaptureMode, EngineOtpTicket, EngineReadyHandshake, HostCapabilities, HostDegradationCode,
    HostRuntimeStatus, HostSupportLevel, MacPermissionStatus, PairedEngineClient, PermissionKind,
    ToolCapabilities, VirtualDisplayCapability, ENGINE_READY_PREFIX, HOST_CONTRACT_VERSION,
};
pub use lan_pair::{
    EncryptedOtpEnvelope, LanHostBanner, LanPairDecision, LanPairRequest, LanPairRequestResponse,
    LanPairStatus, LanPairStatusResponse, LanRedeemRequest, LanRedeemResponse, LanTrustCodeTicket,
};
pub use permission::{apollo_perm_bits, LinkPulsePermission, PermissionPreset};
pub use tool_perm::{SessionPermission, ToolPermission};
pub use transfer::{
    ConflictPolicy, RemoteDirEntry, TransferDirection, TransferItem, TransferMessage,
    TransferRequest, TransferSourceKind, TransferState,
};

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceOs {
    Windows,
    Macos,
    Ios,
    Android,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceStatus {
    Online,
    Offline,
    Connecting,
    InSession,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum VideoCodec {
    Hevc,
    Av1,
    H264,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QualityPreset {
    Smooth,
    Balanced,
    Original,
}

impl QualityPreset {
    pub fn target_profile(self) -> (&'static str, u32, u32) {
        match self {
            Self::Smooth => ("1080P", 60, 15_000),
            Self::Balanced => ("2K", 60, 35_000),
            Self::Original => ("4K", 120, 90_000),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateType {
    LanIpv4,
    LanIpv6,
    P2pVirtual,
    Relay,
}

/// Network reachability candidate used for v1 LAN direct connections and v2 P2P / relay upgrades.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionCandidate {
    #[serde(rename = "type")]
    pub candidate_type: CandidateType,
    pub addr: String,
    pub priority: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCapabilities {
    pub os: DeviceOs,
    pub max_resolution: String,
    pub max_fps: u32,
    pub codecs: Vec<VideoCodec>,
    pub chroma_444: bool,
    pub virtual_display: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    pub device_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub os_version: String,
    pub status: DeviceStatus,
    pub latency_ms: Option<u32>,
    pub connection_label: String,
    pub display_label: String,
    pub codec_label: String,
    pub capabilities: DeviceCapabilities,
    pub candidates: Vec<ConnectionCandidate>,
    #[serde(default)]
    pub mac_address: Option<String>,
    #[serde(default = "default_true")]
    pub allow_remote: bool,
    #[serde(default)]
    pub last_seen: Option<DateTime<Utc>>,
    #[serde(default)]
    pub probe_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan_ctrl_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_capabilities: Option<HostCapabilities>,
    #[serde(default)]
    pub is_self: bool,
    #[serde(default)]
    pub apollo_http_port: Option<u16>,
    #[serde(default)]
    pub apollo_https_port: Option<u16>,
    #[serde(default)]
    pub is_trusted: bool,
    #[serde(default)]
    pub trust_origin: Option<String>,
    #[serde(default)]
    pub spki_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalHostState {
    pub allow_remote: bool,
    pub local_ip: String,
    pub host_port: u16,
    pub active_sessions: u32,
    #[serde(default)]
    pub probe_port: u16,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub mac_address: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub account: String,
    pub password: String,
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginRequest {
    pub account: String,
    pub password: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserProfile {
    pub user_id: String,
    pub account: String,
    pub display_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthResponse {
    pub access_token: String,
    pub expires_at: DateTime<Utc>,
    pub user: UserProfile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QrSessionState {
    Pending,
    Confirmed,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrSessionCreateResponse {
    pub qr_id: String,
    pub qr_payload: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrSessionStatusResponse {
    pub qr_id: String,
    pub status: QrSessionState,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub auth: Option<AuthResponse>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrSessionConfirmResponse {
    pub qr_id: String,
    pub status: QrSessionState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceRegisterPayload {
    pub device_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub os_version: String,
    pub display_label: String,
    pub codec_label: String,
    pub capabilities: DeviceCapabilities,
    pub candidates: Vec<ConnectionCandidate>,
    #[serde(default)]
    pub mac_address: Option<String>,
    #[serde(default = "default_true")]
    pub allow_remote: bool,
    #[serde(default)]
    pub probe_port: Option<u16>,
    #[serde(default)]
    pub apollo_http_port: Option<u16>,
    #[serde(default)]
    pub apollo_https_port: Option<u16>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WakeDeviceResponse {
    pub target_device_id: String,
    #[serde(default)]
    pub mac_address: Option<String>,
    pub relayed_agents: usize,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRequest {
    pub target_device_id: String,
    pub quality: QualityPreset,
    pub view_only: bool,
    pub virtual_display: bool,
    pub client_width: u32,
    pub client_height: u32,
    pub client_fps: u32,
    #[serde(default)]
    pub client_cert_pem: Option<String>,
    #[serde(default)]
    pub client_unique_id: Option<String>,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub controller_spki_sha256: Option<String>,
    #[serde(default)]
    pub requested_permissions: Option<SessionPermission>,
}

/// Canonical prefix attached to HMAC-SHA256 signatures over [`AccountTrustAssertion`].
pub const TRUST_ASSERTION_SIG_PREFIX: &str = "hmac-sha256:";

/// Versioned canonical byte serialization for [`AccountTrustAssertion`] shared by Control Server
/// signing and Core verification (eliminates canonicalization drift).
pub fn canonical_trust_assertion_bytes(assertion: &AccountTrustAssertion) -> Vec<u8> {
    fn push_len_str(buf: &mut Vec<u8>, s: &str) {
        let bytes = s.as_bytes();
        buf.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        buf.extend_from_slice(bytes);
    }

    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(b"LP-ACCOUNT-TRUST-ASSERTION-V1\0");
    push_len_str(&mut out, &assertion.issuer);
    push_len_str(&mut out, &assertion.account_id);
    push_len_str(&mut out, &assertion.account_hash);
    push_len_str(&mut out, &assertion.client_device_id);
    push_len_str(&mut out, &assertion.client_spki_sha256);
    match assertion.target_device_id.as_deref() {
        Some(target) => {
            out.push(1);
            push_len_str(&mut out, target);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&assertion.issued_at.timestamp().to_be_bytes());
    out.extend_from_slice(&assertion.issued_at.timestamp_subsec_nanos().to_be_bytes());
    out.extend_from_slice(&assertion.expires_at.timestamp().to_be_bytes());
    out.extend_from_slice(&assertion.expires_at.timestamp_subsec_nanos().to_be_bytes());
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionGrant {
    pub session_id: Uuid,
    pub target_device_id: String,
    pub token: String,
    pub expires_at: DateTime<Utc>,
    pub candidates: Vec<ConnectionCandidate>,
    #[serde(default)]
    pub controller_spki_sha256: Option<String>,
    #[serde(default)]
    pub allowed_permissions: SessionPermission,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumeSessionRequest {
    pub token: String,
    #[serde(default)]
    pub controller_spki_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsumeSessionResponse {
    pub valid: bool,
    pub session_id: Uuid,
    pub target_device_id: String,
    #[serde(default)]
    pub controller_spki_sha256: Option<String>,
    #[serde(default)]
    pub allowed_permissions: SessionPermission,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

/// Correlation metadata attached to desktop streaming/session lifecycle events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SessionEventMeta {
    #[serde(default)]
    pub attempt_id: Option<Uuid>,
    #[serde(default)]
    pub session_id: Option<Uuid>,
    #[serde(default)]
    pub seq: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalingMessage {
    RegisterDevice {
        device: DeviceRegisterPayload,
    },
    UpdateHostState {
        device_id: String,
        allow_remote: bool,
        candidates: Vec<ConnectionCandidate>,
        #[serde(default)]
        mac_address: Option<String>,
        #[serde(default)]
        probe_port: Option<u16>,
    },
    Heartbeat {
        device_id: String,
        timestamp: DateTime<Utc>,
    },
    Snapshot {
        devices: Vec<DeviceInfo>,
    },
    DeviceStateUpdated {
        device: DeviceInfo,
    },
    DeviceOffline {
        device_id: String,
        last_seen: DateTime<Utc>,
    },
    SilentPairCertificate {
        session_id: Uuid,
        client_cert_pem: String,
        #[serde(default)]
        client_unique_id: Option<String>,
        #[serde(default)]
        client_name: Option<String>,
        expires_at: DateTime<Utc>,
    },
    SilentPairPinRequested {
        session_id: Uuid,
        target_device_id: String,
        pin: String,
        client_name: String,
        client_unique_id: String,
    },
    SilentPairResult {
        session_id: Uuid,
        target_device_id: String,
        success: bool,
        method: String,
        #[serde(default)]
        error: Option<String>,
    },
    WakeOnLanRequested {
        target_device_id: String,
        #[serde(default)]
        mac_address: Option<String>,
    },
    SessionGrantRevoked {
        session_id: Uuid,
        target_device_id: String,
        #[serde(default)]
        assist_id: Option<Uuid>,
        #[serde(default)]
        reason: Option<String>,
    },
    /// Server push instructing a connected host to open an authenticated `RelayHostTunnel`
    /// bridging its local `:48191` TLS 1.3 bus to the server's `/api/v1/relay/tunnel` endpoint.
    RelayTunnelRequested {
        ticket: RelayTicket,
    },
    /// Server push notifying the controlled host that a temporary assist ticket was redeemed
    /// remotely, binding the live `session_id`, controller identity, effective permissions, and expiry.
    AssistSessionActivated {
        assist_id: Uuid,
        session_id: Uuid,
        target_device_id: String,
        controller_device_id: String,
        controller_spki_sha256: String,
        allowed_permissions: SessionPermission,
        expires_at: DateTime<Utc>,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamTelemetry {
    pub rtt_ms: u32,
    pub fps: u32,
    pub width: u32,
    pub height: u32,
    pub bitrate_kbps: u32,
    pub codec: VideoCodec,
    pub virtual_display: bool,
    pub audio_enabled: bool,
    pub view_only: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputEvent {
    MouseMoveRelative { dx: i16, dy: i16 },
    MouseButton { button: u8, pressed: bool },
    MouseWheel { delta_x: i16, delta_y: i16 },
    Key { scancode: u32, pressed: bool },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_info_lan_ctrl_port_and_host_capabilities_wire_compat() {
        let dev = DeviceInfo {
            device_id: "dev-1".to_string(),
            name: "Dev 1".to_string(),
            os: DeviceOs::Windows,
            os_version: "Windows 11".to_string(),
            status: DeviceStatus::Online,
            latency_ms: Some(2),
            connection_label: "LAN".to_string(),
            display_label: "1080P 60Hz".to_string(),
            codec_label: "HEVC".to_string(),
            capabilities: DeviceCapabilities {
                os: DeviceOs::Windows,
                max_resolution: "1920x1080".to_string(),
                max_fps: 60,
                codecs: vec![VideoCodec::Hevc],
                chroma_444: false,
                virtual_display: true,
            },
            candidates: Vec::new(),
            mac_address: None,
            allow_remote: true,
            last_seen: None,
            probe_port: Some(47990),
            lan_ctrl_port: None,
            host_capabilities: None,
            is_self: false,
            apollo_http_port: Some(48189),
            apollo_https_port: Some(48184),
            is_trusted: true,
            trust_origin: Some("lan_pair".to_string()),
            spki_sha256: None,
        };

        let val = serde_json::to_value(&dev).expect("serialize DeviceInfo");
        let obj = val.as_object().expect("json object");
        assert!(!obj.contains_key("lan_ctrl_port"));
        assert!(!obj.contains_key("host_capabilities"));
        assert_eq!(obj.get("probe_port").and_then(|v| v.as_u64()), Some(47990));

        let decoded: DeviceInfo = serde_json::from_value(val).expect("deserialize DeviceInfo");
        assert_eq!(decoded.lan_ctrl_port, None);
        assert_eq!(decoded.host_capabilities, None);
        assert_eq!(decoded.probe_port, Some(47990));

        let mut dev_with_caps = dev;
        dev_with_caps.lan_ctrl_port = Some(48191);
        dev_with_caps.host_capabilities = Some(HostCapabilities::default());
        let roundtrip: DeviceInfo = serde_json::from_str(
            &serde_json::to_string(&dev_with_caps).expect("serialize populated DeviceInfo"),
        )
        .expect("deserialize populated DeviceInfo");
        assert_eq!(roundtrip.lan_ctrl_port, Some(48191));
        assert!(roundtrip.host_capabilities.is_some());
    }
}
