pub mod auth_policy;
pub mod business;
pub mod client;
pub mod discovery;
pub mod engine;
pub mod foundation;
pub mod host_control;
pub mod lan_pair;
pub mod network;
pub mod rtt;
pub mod session;
pub mod storage;
pub mod transport;
pub mod trust_store;
pub mod wol;

use linkpulse_proto::{
    CandidateType, ConnectionCandidate, DeviceCapabilities, DeviceInfo, DeviceOs, DeviceStatus,
    VideoCodec, DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
    DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use thiserror::Error;

pub use crate::auth_policy::{AccountDirectoryProvider, AuthDecision, AuthGate, AuthGateError};
pub use crate::discovery::{
    decode_txt_properties, encode_txt_properties, DeviceRole, DiscoveredPeer, DiscoveryError,
    InMemoryDiscoveryBackend, LanBrowserBackend, LanDiscovery, LocalMdnsAnnouncement,
    MdnsSdBackend, UdpBroadcastDiscovery, UdpDiscoveryPacket, DEFAULT_UDP_DISCOVERY_PORT,
    MDNS_SERVICE_TYPE, MDNS_TXT_PROTOCOL_VERSION,
};
pub use crate::engine::{
    merge_device_registry, AuthSessionState, DeviceRegistry, EngineConfig, EngineEvent,
    LinkPulseEngine, MergedDeviceView, RevokedSessionEventRecord,
};
pub use crate::host_control::{HostControlContract, HostControlError, NoopHostControl};
pub use crate::lan_pair::{
    compute_account_hash, compute_sas_code, fetch_lan_host_banner, fetch_lan_host_banner_pinned,
    fetch_lan_host_banner_tls, normalize_trust_code, poll_lan_pair_status,
    poll_lan_pair_status_pinned, redeem_envelope_context, redeem_lan_trust_code,
    redeem_lan_trust_code_pinned, request_lan_pair, request_lan_pair_pinned,
    request_lan_pair_tls_sas, sas_envelope_context, verify_client_cert_pem_spki, LanPairError,
    LanPairHostMetadata, LanPairIncomingEvent, LanPairingServer, OtpEnvelopeCipher,
    OtpEnvelopePayload, Sha256StreamOtpCipher, MAX_FAILED_PAIR_ATTEMPTS, MAX_LIMITER_ENTRIES,
    MAX_PENDING_PAIR_REQUESTS, PAIR_COOLDOWN_SECS, PAIR_REQUEST_TTL_SECS, RSA_OAEP_HYBRID_OTP_ALG,
    TRUST_CODE_TTL_SECS,
};
pub use crate::transport::{
    LanDirectTransport, NoopRouteLease, PreparedRoute, ResolvedRoute, RouteKind, RouteLease,
    RouteRequest, TransportError, TransportLayer,
};
pub use crate::trust_store::{
    compute_spki_sha256_id, compute_spki_sha256_id_from_cert_pem,
    compute_spki_sha256_id_from_der_cert, extract_spki_der_from_cert_der, FileSecretVault,
    SecretVault, TrustOrigin, TrustStore, TrustStoreError, TrustStoreSnapshot,
    TrustedControllerRecord, TrustedHostRecord,
};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("未登录，请先登录账号")]
    Unauthenticated,
    #[error("配置无效: {0}")]
    InvalidConfig(String),
    #[error("本地存储错误: {0}")]
    Storage(String),
    #[error("网络请求错误: {0}")]
    Network(String),
    #[error("{message}")]
    Server { status: u16, message: String },
    #[error("传输协商失败: {0}")]
    Transport(String),
    #[error("WOL 发送失败: {0}")]
    Wol(#[from] wol::WolError),
    #[error("信任库错误: {0}")]
    TrustStore(#[from] trust_store::TrustStoreError),
    #[error("局域网配对失败: {0}")]
    LanPair(#[from] lan_pair::LanPairError),
    #[error("本机被控服务错误: {0}")]
    HostControl(#[from] host_control::HostControlError),
    #[error("鉴权策略拒绝: {0}")]
    AuthGate(#[from] auth_policy::AuthGateError),
}

/// Phase 0 reference demo devices retained for standalone UI preview / FFI scaffold compatibility.
pub fn demo_devices() -> Vec<DeviceInfo> {
    let http_port = DEFAULT_LINKPULSE_HTTP_PORT;
    let https_port = DEFAULT_LINKPULSE_HTTPS_PORT;

    vec![
        DeviceInfo {
            device_id: "workstation".to_string(),
            name: "主力工作站".to_string(),
            os: DeviceOs::Windows,
            os_version: "Windows 11".to_string(),
            status: DeviceStatus::Online,
            latency_ms: Some(4),
            connection_label: "4ms · 局域网直连".to_string(),
            display_label: "4K 120Hz".to_string(),
            codec_label: "HEVC 硬件".to_string(),
            capabilities: DeviceCapabilities {
                os: DeviceOs::Windows,
                max_resolution: "3840x2160".to_string(),
                max_fps: 120,
                codecs: vec![VideoCodec::Hevc, VideoCodec::Av1, VideoCodec::H264],
                chroma_444: true,
                virtual_display: true,
            },
            candidates: vec![
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: format!("192.168.1.88:{http_port}"),
                    priority: 100,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv6,
                    addr: format!("[fe80::1]:{http_port}"),
                    priority: 90,
                },
            ],
            mac_address: Some("AA:BB:CC:DD:EE:01".to_string()),
            allow_remote: true,
            last_seen: None,
            probe_port: Some(47990),
            lan_ctrl_port: Some(DEFAULT_LINKPULSE_LAN_CTRL_PORT),
            host_capabilities: None,
            is_self: false,
            apollo_http_port: Some(http_port),
            apollo_https_port: Some(https_port),
            is_trusted: true,
            trust_origin: Some("same_account".to_string()),
            spki_sha256: None,
        },
        DeviceInfo {
            device_id: "macbook".to_string(),
            name: "MacBook Pro".to_string(),
            os: DeviceOs::Macos,
            os_version: "macOS Sequoia".to_string(),
            status: DeviceStatus::Online,
            latency_ms: Some(6),
            connection_label: "6ms · 局域网直连".to_string(),
            display_label: "3024×1964 120Hz".to_string(),
            codec_label: "HEVC 硬件".to_string(),
            capabilities: DeviceCapabilities {
                os: DeviceOs::Macos,
                max_resolution: "3024x1964".to_string(),
                max_fps: 120,
                codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
                chroma_444: false,
                virtual_display: false,
            },
            candidates: vec![ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: format!("192.168.1.104:{http_port}"),
                priority: 100,
            }],
            mac_address: Some("AA:BB:CC:DD:EE:02".to_string()),
            allow_remote: true,
            last_seen: None,
            probe_port: Some(47990),
            lan_ctrl_port: Some(DEFAULT_LINKPULSE_LAN_CTRL_PORT),
            host_capabilities: None,
            is_self: false,
            apollo_http_port: Some(http_port),
            apollo_https_port: Some(https_port),
            is_trusted: true,
            trust_origin: Some("same_account".to_string()),
            spki_sha256: None,
        },
        DeviceInfo {
            device_id: "homepc".to_string(),
            name: "家用主机".to_string(),
            os: DeviceOs::Windows,
            os_version: "Windows 11".to_string(),
            status: DeviceStatus::Offline,
            latency_ms: None,
            connection_label: "离线".to_string(),
            display_label: "2560×1440 144Hz".to_string(),
            codec_label: "HEVC 硬件".to_string(),
            capabilities: DeviceCapabilities {
                os: DeviceOs::Windows,
                max_resolution: "2560x1440".to_string(),
                max_fps: 144,
                codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
                chroma_444: true,
                virtual_display: true,
            },
            candidates: vec![ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: format!("192.168.1.120:{http_port}"),
                priority: 100,
            }],
            mac_address: Some("AA:BB:CC:DD:EE:03".to_string()),
            allow_remote: true,
            last_seen: None,
            probe_port: Some(47990),
            lan_ctrl_port: Some(DEFAULT_LINKPULSE_LAN_CTRL_PORT),
            host_capabilities: None,
            is_self: false,
            apollo_http_port: Some(http_port),
            apollo_https_port: Some(https_port),
            is_trusted: true,
            trust_origin: Some("same_account".to_string()),
            spki_sha256: None,
        },
    ]
}
