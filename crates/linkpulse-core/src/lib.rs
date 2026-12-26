pub mod discovery;
pub mod session;
pub mod transport;

use linkpulse_proto::{
    CandidateType, ConnectionCandidate, DeviceCapabilities, DeviceInfo, DeviceOs, DeviceStatus,
    VideoCodec,
};

/// Returns Phase 0 mock devices aligned with the approved LinkPulse desktop prototype.
/// Phase 1 replaces this with Control Server WebSocket state + LAN mDNS discovery.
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
        },
    ]
}
