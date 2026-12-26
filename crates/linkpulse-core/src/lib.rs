pub mod auth_policy;
pub mod client;
pub mod discovery;
pub mod engine;
pub mod host_control;
pub mod network;
pub mod rtt;
pub mod session;
pub mod storage;
pub mod transport;
pub mod trust_store;
pub mod wol;

use linkpulse_proto::{
    CandidateType, ConnectionCandidate, DeviceCapabilities, DeviceInfo, DeviceOs, DeviceStatus,
    VideoCodec,
};
use thiserror::Error;

pub use crate::auth_policy::{AccountDirectoryProvider, AuthDecision, AuthGate, AuthGateError};
pub use crate::engine::{AuthSessionState, EngineConfig, EngineEvent, LinkPulseEngine};
pub use crate::host_control::{HostControlContract, HostControlError, NoopHostControl};
pub use crate::transport::{
    LanDirectTransport, NoopRouteLease, PreparedRoute, ResolvedRoute, RouteKind, RouteLease,
    RouteRequest, TransportError, TransportLayer,
};
pub use crate::trust_store::{
    compute_spki_sha256_id, compute_spki_sha256_id_from_der_cert, extract_spki_der_from_cert_der,
    FileSecretVault, SecretVault, TrustOrigin, TrustStore, TrustStoreError, TrustStoreSnapshot,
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
}

/// Phase 0 reference demo devices retained for standalone UI preview / FFI scaffold compatibility.
pub fn demo_devices() -> Vec<DeviceInfo> {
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
                    addr: "192.168.1.88:47989".to_string(),
                    priority: 100,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv6,
                    addr: "[fe80::1]:47989".to_string(),
                    priority: 90,
                },
            ],
            mac_address: Some("AA:BB:CC:DD:EE:01".to_string()),
            allow_remote: true,
            last_seen: None,
            probe_port: Some(47990),
            is_self: false,
            apollo_http_port: Some(47989),
            apollo_https_port: Some(47984),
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
                addr: "192.168.1.104:47989".to_string(),
                priority: 100,
            }],
            mac_address: Some("AA:BB:CC:DD:EE:02".to_string()),
            allow_remote: true,
            last_seen: None,
            probe_port: Some(47990),
            is_self: false,
            apollo_http_port: Some(47989),
            apollo_https_port: Some(47984),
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
                addr: "192.168.1.120:47989".to_string(),
                priority: 100,
            }],
            mac_address: Some("AA:BB:CC:DD:EE:03".to_string()),
            allow_remote: true,
            last_seen: None,
            probe_port: Some(47990),
            is_self: false,
            apollo_http_port: Some(47989),
            apollo_https_port: Some(47984),
        },
    ]
}
