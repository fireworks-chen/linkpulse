use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{HostCapabilities, SessionPermission, TransferMessage};

/// Frozen HTTP/2 ALPN identifier enforced on the unified `:48191` TLS 1.3 host bus.
pub const BUS_ALPN_H2: &[u8] = b"h2";

/// Frozen `:48191` unified host business bus protocol version.
pub const BUS_PROTOCOL_VERSION: u32 = 1;

/// Reserved port ranges belonging to LinkPulse / Apollo / Sunshine control, bus, RTT, and media
/// endpoints that MUST NEVER be exposed via TCP port forwarding (checked before any allowlist).
///
/// Covers:
/// - `47984..=48010`: Sunshine/Apollo standard HTTP/HTTPS/RTSP/video/audio/control ports
/// - `48100..=48299`: LinkPulse `:48191` TLS bus, `:48192` RTT probe, and LinkPulse-hosted
///   Apollo engine `481xx`/`482xx` port blocks.
pub const RESERVED_LINKPULSE_PORT_RANGES: &[(u16, u16)] = &[(47984, 48010), (48100, 48299)];

/// Returns `true` if `port` falls inside LinkPulse/Apollo reserved control, bus, or media ranges.
pub fn is_reserved_linkpulse_port(port: u16) -> bool {
    RESERVED_LINKPULSE_PORT_RANGES
        .iter()
        .any(|&(start, end)| (start..=end).contains(&port))
}

/// Validates a port-forwarding target port against zero and reserved LinkPulse/engine ranges.
pub fn validate_forward_target_port(port: u16) -> Result<(), String> {
    if port == 0 {
        return Err("转发目标端口不能为 0".to_string());
    }
    if is_reserved_linkpulse_port(port) {
        return Err(format!(
            "拒绝转发保留的 LinkPulse/媒体引擎控制或总线端口 ({port})"
        ));
    }
    Ok(())
}

/// Six logical streams multiplexed over the unified `:48191` TLS 1.3 + HTTP/2 host bus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BusStreamKind {
    Control,
    Events,
    Terminal,
    Forward,
    Transfer,
    Clipboard,
}

impl BusStreamKind {
    /// Canonical HTTP/2 route path for this logical stream.
    pub const fn path(self) -> &'static str {
        match self {
            Self::Control => "/lp/bus/v1/control",
            Self::Events => "/lp/bus/v1/events",
            Self::Terminal => "/lp/bus/v1/terminal",
            Self::Forward => "/lp/bus/v1/forward",
            Self::Transfer => "/lp/bus/v1/transfer",
            Self::Clipboard => "/lp/bus/v1/clipboard",
        }
    }

    /// Parses a canonical HTTP/2 route path back into a [`BusStreamKind`].
    pub fn from_path(path: &str) -> Option<Self> {
        match path {
            "/lp/bus/v1/control" => Some(Self::Control),
            "/lp/bus/v1/events" => Some(Self::Events),
            "/lp/bus/v1/terminal" => Some(Self::Terminal),
            "/lp/bus/v1/forward" => Some(Self::Forward),
            "/lp/bus/v1/transfer" => Some(Self::Transfer),
            "/lp/bus/v1/clipboard" => Some(Self::Clipboard),
            _ => None,
        }
    }

    /// Relative scheduling priority (`0` = highest priority, `5` = lowest/rate-limited).
    pub const fn priority(self) -> u8 {
        match self {
            Self::Control => 0,
            Self::Events => 1,
            Self::Terminal => 2,
            Self::Clipboard => 3,
            Self::Forward => 4,
            Self::Transfer => 5,
        }
    }
}

/// TCP port forwarding rule managed by the ordinary-user LinkPulse host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortForwardRule {
    pub id: String,
    pub name: String,
    #[serde(default = "default_loopback_bind")]
    pub local_bind: String,
    pub local_port: u16,
    pub remote_host: String,
    pub remote_port: u16,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub active_connections: u32,
    #[serde(default)]
    pub bytes_tx: u64,
    #[serde(default)]
    pub bytes_rx: u64,
}

fn default_loopback_bind() -> String {
    "127.0.0.1".to_string()
}

/// Metadata descriptor for a file placed on the shared clipboard (bulk bytes go via `Transfer`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardFileDescriptor {
    pub id: String,
    pub name: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub is_dir: bool,
    #[serde(default)]
    pub sha256: Option<String>,
}

/// Control stream payloads (`Control`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ControlMessage {
    Hello {
        protocol_version: u32,
        device_id: String,
        spki_sha256: String,
        capabilities: HostCapabilities,
    },
    AuthorizeSession {
        session_id: Uuid,
        #[serde(default)]
        grant_token: Option<String>,
        requested_permissions: SessionPermission,
    },
    AuthorizeResult {
        allowed: bool,
        effective_permissions: SessionPermission,
        #[serde(default)]
        reason: Option<String>,
    },
    Ping {
        sent_at_ms: u64,
    },
    Pong {
        sent_at_ms: u64,
        host_at_ms: u64,
    },
    Revoke {
        target_spki_sha256: String,
        #[serde(default)]
        reason: Option<String>,
    },
    Disconnect {
        #[serde(default)]
        reason: Option<String>,
    },
    Error {
        code: String,
        message: String,
    },
}

/// Bidirectional host/controller notification payloads (`Events`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum BusEventMessage {
    PeerConnected {
        peer_device_id: String,
        peer_name: String,
        peer_spki_sha256: String,
        view_only: bool,
    },
    PeerDisconnected {
        peer_device_id: String,
        reason: String,
    },
    PermissionsUpdated {
        effective_permissions: SessionPermission,
    },
    CapabilitiesChanged {
        capabilities: HostCapabilities,
    },
    TransferOffered {
        transfer_id: Uuid,
        file_name: String,
        size_bytes: u64,
        from_host: bool,
    },
    Notice {
        level: String,
        message: String,
    },
}

/// Remote PTY terminal stream payloads (`Terminal`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TerminalMessage {
    Open {
        terminal_id: Uuid,
        cols: u16,
        rows: u16,
        #[serde(default)]
        shell: Option<String>,
        #[serde(default)]
        cwd: Option<String>,
    },
    Opened {
        terminal_id: Uuid,
        shell: String,
        #[serde(default)]
        pid: Option<u32>,
    },
    Input {
        terminal_id: Uuid,
        data_b64: String,
    },
    Output {
        terminal_id: Uuid,
        data_b64: String,
    },
    Resize {
        terminal_id: Uuid,
        cols: u16,
        rows: u16,
    },
    Close {
        terminal_id: Uuid,
    },
    Exited {
        terminal_id: Uuid,
        #[serde(default)]
        exit_code: Option<i32>,
        #[serde(default)]
        reason: Option<String>,
    },
    Error {
        terminal_id: Uuid,
        message: String,
    },
}

/// TCP port forwarding stream payloads (`Forward`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ForwardMessage {
    ListRules,
    RulesSnapshot {
        rules: Vec<PortForwardRule>,
    },
    UpsertRule {
        rule: PortForwardRule,
    },
    RemoveRule {
        rule_id: String,
    },
    OpenStream {
        rule_id: String,
        conn_id: Uuid,
        target_host: String,
        target_port: u16,
    },
    StreamOpened {
        conn_id: Uuid,
        ok: bool,
        #[serde(default)]
        error: Option<String>,
    },
    Data {
        conn_id: Uuid,
        data_b64: String,
    },
    CloseStream {
        conn_id: Uuid,
        #[serde(default)]
        reason: Option<String>,
    },
    HalfClose {
        conn_id: Uuid,
    },
    Stats {
        rule_id: String,
        active_connections: u32,
        bytes_tx: u64,
        bytes_rx: u64,
    },
}

/// Bidirectional clipboard stream payloads (`Clipboard`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ClipboardMessage {
    TextUpdate {
        origin_device_id: String,
        seq: u64,
        sha256: String,
        text: String,
    },
    FileOffer {
        origin_device_id: String,
        seq: u64,
        files: Vec<ClipboardFileDescriptor>,
    },
    FileRequest {
        transfer_id: Uuid,
        descriptor_ids: Vec<String>,
    },
    Ack {
        seq: u64,
        accepted: bool,
        #[serde(default)]
        reason: Option<String>,
    },
}

impl ClipboardMessage {
    /// High-bit tag reserving `seq` values `>= 2^63` exclusively for `FileRequest` ACK
    /// correlation, completely disjoint from monotonic `TextUpdate`/`FileOffer` sequence
    /// numbers (`1..2^63`) and strictly non-zero (N08).
    pub const FILE_REQUEST_ACK_SEQ_BIT: u64 = 1u64 << 63;

    /// Derives a collision-resistant, deterministic, non-zero `Ack.seq` correlation token for
    /// `ClipboardMessage::FileRequest { transfer_id, .. }` so a delayed ACK from a timed-out
    /// request can NEVER match or corrupt a subsequent `FileRequest` (N08).
    pub fn file_request_ack_seq(transfer_id: Uuid) -> u64 {
        let b = transfer_id.as_bytes();
        let lo = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        let hi = u64::from_be_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]);
        Self::FILE_REQUEST_ACK_SEQ_BIT | ((lo ^ hi) & !Self::FILE_REQUEST_ACK_SEQ_BIT)
    }

    /// Returns `true` if `seq` carries the `FileRequest` correlation tag bit.
    pub const fn is_file_request_ack_seq(seq: u64) -> bool {
        (seq & Self::FILE_REQUEST_ACK_SEQ_BIT) != 0
    }
}

/// Unified typed frame carried on any logical `:48191` host bus stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "stream", content = "payload", rename_all = "snake_case")]
pub enum BusFrame {
    Control(ControlMessage),
    Events(BusEventMessage),
    Terminal(TerminalMessage),
    Forward(ForwardMessage),
    Transfer(TransferMessage),
    Clipboard(ClipboardMessage),
}

impl BusFrame {
    /// Returns the logical stream class that owns this frame.
    pub const fn stream_kind(&self) -> BusStreamKind {
        match self {
            Self::Control(_) => BusStreamKind::Control,
            Self::Events(_) => BusStreamKind::Events,
            Self::Terminal(_) => BusStreamKind::Terminal,
            Self::Forward(_) => BusStreamKind::Forward,
            Self::Transfer(_) => BusStreamKind::Transfer,
            Self::Clipboard(_) => BusStreamKind::Clipboard,
        }
    }
}

/// Envelope carrying monotonic sequence and correlation IDs across bus and UI events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BusEnvelope {
    pub session_id: Uuid,
    #[serde(default)]
    pub attempt_id: Option<Uuid>,
    pub seq: u64,
    pub frame: BusFrame,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_kind_paths_and_priority_ordering() {
        assert!(BusStreamKind::Control.priority() < BusStreamKind::Terminal.priority());
        assert!(BusStreamKind::Terminal.priority() < BusStreamKind::Transfer.priority());
        for kind in [
            BusStreamKind::Control,
            BusStreamKind::Events,
            BusStreamKind::Terminal,
            BusStreamKind::Forward,
            BusStreamKind::Transfer,
            BusStreamKind::Clipboard,
        ] {
            assert_eq!(BusStreamKind::from_path(kind.path()), Some(kind));
        }
    }

    #[test]
    fn bus_envelope_serde_roundtrip() {
        let env = BusEnvelope {
            session_id: Uuid::new_v4(),
            attempt_id: Some(Uuid::new_v4()),
            seq: 7,
            frame: BusFrame::Control(ControlMessage::Ping { sent_at_ms: 42 }),
        };
        let json = serde_json::to_string(&env).expect("serialize envelope");
        let back: BusEnvelope = serde_json::from_str(&json).expect("deserialize envelope");
        assert_eq!(back, env);
    }
}
