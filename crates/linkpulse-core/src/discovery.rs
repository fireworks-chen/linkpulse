use linkpulse_proto::ConnectionCandidate;
use thiserror::Error;

pub const MDNS_SERVICE_TYPE: &str = "_linkpulse._udp.local.";

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("mDNS discovery unavailable on this platform or network")]
    Unavailable,
}

#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub candidate: ConnectionCandidate,
    pub rtt_ms: Option<u32>,
}

/// Phase 1 will implement real mDNS browsing and UDP RTT probing over LAN.
pub struct LanDiscovery;

impl LanDiscovery {
    pub fn service_type() -> &'static str {
        MDNS_SERVICE_TYPE
    }
}
