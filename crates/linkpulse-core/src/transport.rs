use async_trait::async_trait;
use linkpulse_proto::{CandidateType, ConnectionCandidate};
use thiserror::Error;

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

#[async_trait]
impl TransportLayer for LanDirectTransport {
    async fn select_route(
        &self,
        candidates: &[ConnectionCandidate],
    ) -> Result<ResolvedRoute, TransportError> {
        candidates
            .iter()
            .filter(|c| {
                matches!(
                    c.candidate_type,
                    CandidateType::LanIpv4 | CandidateType::LanIpv6
                )
            })
            .max_by_key(|c| c.priority)
            .cloned()
            .map(|candidate| ResolvedRoute {
                candidate,
                transport_name: "lan-direct-v1",
            })
            .ok_or(TransportError::NoReachableCandidate)
    }
}
