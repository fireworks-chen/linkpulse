use std::fmt;
use std::net::{IpAddr, SocketAddr};

use async_trait::async_trait;
use linkpulse_proto::{
    CandidateType, ConnectionCandidate, DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
    DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::network::is_proxy_tun_ipv4;

const LAN_MTU_PACKET_SIZE: u16 = 1392;
const REMOTE_MTU_PACKET_SIZE: u16 = 1024;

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

/// Classification of the selected transport path for a prepared remote session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    LanDirect,
    P2pTunnel,
    Relay,
}

/// Parameters for preparing a routable session endpoint (LAN direct today, P2P/relay in v2).
#[derive(Debug, Clone)]
pub struct RouteRequest {
    pub target_device_id: String,
    pub candidates: Vec<ConnectionCandidate>,
    pub stream_http_port: u16,
    pub stream_https_port: u16,
    pub lan_ctrl_port: u16,
    pub expected_host_spki: Option<String>,
}

impl RouteRequest {
    pub fn new(target_device_id: impl Into<String>, candidates: Vec<ConnectionCandidate>) -> Self {
        Self {
            target_device_id: target_device_id.into(),
            candidates,
            stream_http_port: DEFAULT_LINKPULSE_HTTP_PORT,
            stream_https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
            lan_ctrl_port: DEFAULT_LINKPULSE_LAN_CTRL_PORT,
            expected_host_spki: None,
        }
    }
}

/// RAII lease representing any temporary transport resources (e.g., future P2P/relay tunnel sockets)
/// released automatically when [`PreparedRoute`] is dropped.
pub trait RouteLease: Send + Sync + fmt::Debug {
    fn label(&self) -> &'static str;
}

/// No-op RAII lease used by direct LAN routes.
#[derive(Debug, Default)]
pub struct NoopRouteLease;

impl RouteLease for NoopRouteLease {
    fn label(&self) -> &'static str {
        "lan-direct-noop"
    }
}

/// Fully resolved route returned by [`TransportLayer::prepare_route`].
#[derive(Debug)]
pub struct PreparedRoute {
    pub dial_host: String,
    pub stream_http_port: u16,
    pub stream_https_port: u16,
    pub lan_ctrl_port: u16,
    pub kind: RouteKind,
    pub is_remote: bool,
    pub mtu_packet_size: u16,
    pub candidate: ConnectionCandidate,
    pub transport_name: &'static str,
    pub lease: Box<dyn RouteLease>,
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

    /// Prepares a full [`PreparedRoute`] (including dial host, ports, MTU, and RAII lease).
    ///
    /// Default implementation delegates to [`Self::select_route`] and returns a direct route.
    async fn prepare_route(&self, request: &RouteRequest) -> Result<PreparedRoute, TransportError> {
        let resolved = self.select_route(&request.candidates).await?;
        let dial_host = extract_host_from_addr(&resolved.candidate.addr);
        let kind = match resolved.candidate.candidate_type {
            CandidateType::LanIpv4 | CandidateType::LanIpv6 => RouteKind::LanDirect,
            CandidateType::P2pVirtual => RouteKind::P2pTunnel,
            CandidateType::Relay => RouteKind::Relay,
        };
        let is_remote = !matches!(kind, RouteKind::LanDirect);
        let mtu_packet_size = if is_remote {
            REMOTE_MTU_PACKET_SIZE
        } else {
            LAN_MTU_PACKET_SIZE
        };

        Ok(PreparedRoute {
            dial_host,
            stream_http_port: request.stream_http_port,
            stream_https_port: request.stream_https_port,
            lan_ctrl_port: request.lan_ctrl_port,
            kind,
            is_remote,
            mtu_packet_size,
            candidate: resolved.candidate,
            transport_name: resolved.transport_name,
            lease: Box::new(NoopRouteLease),
        })
    }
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

fn extract_host_from_addr(addr: &str) -> String {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return sock.ip().to_string();
    }
    if let Ok(ip) = addr.parse::<IpAddr>() {
        return ip.to_string();
    }
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            return ip.to_string();
        }
    }
    if let Some((host, _)) = addr.rsplit_once(':') {
        return host.to_string();
    }
    addr.to_string()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prepare_route_delegates_to_select_route_and_ignores_proxy_tun() {
        let req = RouteRequest::new(
            "win-1",
            vec![
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "198.18.0.1:48189".to_string(),
                    priority: 200,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "192.168.1.42:48189".to_string(),
                    priority: 100,
                },
            ],
        );

        let prepared = LanDirectTransport
            .prepare_route(&req)
            .await
            .expect("prepare_route should succeed");
        assert_eq!(prepared.dial_host, "192.168.1.42");
        assert_eq!(prepared.stream_http_port, DEFAULT_LINKPULSE_HTTP_PORT);
        assert_eq!(prepared.stream_https_port, DEFAULT_LINKPULSE_HTTPS_PORT);
        assert_eq!(prepared.lan_ctrl_port, DEFAULT_LINKPULSE_LAN_CTRL_PORT);
        assert_eq!(prepared.kind, RouteKind::LanDirect);
        assert!(!prepared.is_remote);
        assert_eq!(prepared.mtu_packet_size, 1392);
        assert_eq!(prepared.lease.label(), "lan-direct-noop");
    }
}
