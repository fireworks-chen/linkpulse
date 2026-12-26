use std::net::{IpAddr, SocketAddr};

use async_trait::async_trait;
use linkpulse_proto::{CandidateType, ConnectionCandidate};
use thiserror::Error;

use crate::network::is_proxy_tun_ipv4;

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("no reachable connection candidate available")]
    NoReachableCandidate,
    #[error("transport dial failed: {0}")]
    DialFailed(String),
}

#[derive(Debug, Clone)]
pub struct ResolvedRoute {
    pub candidate: ConnectionCandidate,
    pub transport_name: &'static str,
}

/// Pluggable transport abstraction:
/// - v1 implements direct LAN UDP selection (`LanDirectTransport`).
/// - v2 mounts EasyTier or ICE/STUN + relay fallback without touching UI or streaming core.
#[async_trait]
pub trait TransportLayer: Send + Sync {
    async fn select_route(
        &self,
        candidates: &[ConnectionCandidate],
    ) -> Result<ResolvedRoute, TransportError>;
}

pub struct LanDirectTransport;

fn is_tun_candidate(c: &ConnectionCandidate) -> bool {
    if let Ok(sock) = c.addr.parse::<SocketAddr>() {
        if let IpAddr::V4(v4) = sock.ip() {
            return is_proxy_tun_ipv4(v4);
        }
    }
    false
}

#[async_trait]
impl TransportLayer for LanDirectTransport {
    async fn select_route(
        &self,
        candidates: &[ConnectionCandidate],
    ) -> Result<ResolvedRoute, TransportError> {
        let lan_candidates = candidates.iter().filter(|c| {
            matches!(
                c.candidate_type,
                CandidateType::LanIpv4 | CandidateType::LanIpv6
            )
        });

        lan_candidates
            .clone()
            .filter(|c| !is_tun_candidate(c))
            .max_by_key(|c| c.priority)
            .or_else(|| lan_candidates.max_by_key(|c| c.priority))
            .cloned()
            .map(|candidate| ResolvedRoute {
                candidate,
                transport_name: "lan-direct-v1",
            })
            .ok_or(TransportError::NoReachableCandidate)
    }
}
