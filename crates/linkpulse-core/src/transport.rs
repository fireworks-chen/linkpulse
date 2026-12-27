use std::fmt;
use std::net::{IpAddr, SocketAddr};

use async_trait::async_trait;
use linkpulse_proto::{
    CandidateType, ConnectionCandidate, DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
    DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::network::{classify_ipv4_addr, is_proxy_tun_ipv4, EndpointKind};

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
    /// Default implementation delegates to [`Self::select_route`] and maps `LanDirect` to
    /// `1392` MTU (`is_remote = false`) and `P2pVirtual` / `Relay` to `1024` MTU
    /// (`is_remote = true`, matching upstream Moonlight `RI_VPN` / `STREAM_CFG_REMOTE`).
    async fn prepare_route(&self, request: &RouteRequest) -> Result<PreparedRoute, TransportError> {
        let resolved = self.select_route(&request.candidates).await?;
        Ok(build_prepared_route(
            resolved,
            request,
            Box::new(NoopRouteLease),
        ))
    }
}

pub struct LanDirectTransport;

pub(crate) fn build_prepared_route(
    resolved: ResolvedRoute,
    request: &RouteRequest,
    lease: Box<dyn RouteLease>,
) -> PreparedRoute {
    let dial_host = extract_host_from_addr(&resolved.candidate.addr);
    let kind = effective_route_kind(&resolved.candidate);
    let is_remote = !matches!(kind, RouteKind::LanDirect);
    let mtu_packet_size = if is_remote {
        REMOTE_MTU_PACKET_SIZE
    } else {
        LAN_MTU_PACKET_SIZE
    };

    PreparedRoute {
        dial_host,
        stream_http_port: request.stream_http_port,
        stream_https_port: request.stream_https_port,
        lan_ctrl_port: request.lan_ctrl_port,
        kind,
        is_remote,
        mtu_packet_size,
        candidate: resolved.candidate,
        transport_name: resolved.transport_name,
        lease,
    }
}

fn candidate_ip(c: &ConnectionCandidate) -> Option<IpAddr> {
    if let Ok(sock) = c.addr.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    extract_host_from_addr(&c.addr).parse::<IpAddr>().ok()
}

fn candidate_ipv4(c: &ConnectionCandidate) -> Option<std::net::Ipv4Addr> {
    match candidate_ip(c)? {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

fn is_tailscale_ipv6(ip: std::net::Ipv6Addr) -> bool {
    let segs = ip.segments();
    segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0
}

fn is_proxy_tun_candidate(c: &ConnectionCandidate) -> bool {
    candidate_ipv4(c).is_some_and(is_proxy_tun_ipv4)
}

pub(crate) fn effective_route_kind(c: &ConnectionCandidate) -> RouteKind {
    match c.candidate_type {
        CandidateType::Relay => RouteKind::Relay,
        CandidateType::P2pVirtual => RouteKind::P2pTunnel,
        CandidateType::LanIpv4 | CandidateType::LanIpv6 => match candidate_ip(c) {
            Some(IpAddr::V4(v4)) if classify_ipv4_addr(v4) == EndpointKind::P2pVirtual => {
                RouteKind::P2pTunnel
            }
            Some(IpAddr::V6(v6)) if is_tailscale_ipv6(v6) => RouteKind::P2pTunnel,
            _ => RouteKind::LanDirect,
        },
    }
}

pub(crate) fn select_direct_or_virtual_route(
    candidates: &[ConnectionCandidate],
) -> Result<ResolvedRoute, TransportError> {
    // Tier 1: Direct physical LAN (LanIpv4 / LanIpv6), excluding local proxy TUN fake-IPs
    // (`198.18.0.0/15`) and separating Tailscale/WireGuard/ZeroTier/EasyTier into Tier 2.
    if let Some(lan) = candidates
        .iter()
        .filter(|c| !is_proxy_tun_candidate(c))
        .filter(|c| effective_route_kind(c) == RouteKind::LanDirect)
        .max_by_key(|c| {
            let v4_tiebreak = u8::from(candidate_ipv4(c).is_some());
            (c.priority, v4_tiebreak)
        })
    {
        return Ok(ResolvedRoute {
            candidate: lan.clone(),
            transport_name: "lan-direct-v1",
        });
    }

    // Tier 2: Existing virtual mesh VPN (`P2pVirtual`: Tailscale / WireGuard / ZeroTier / EasyTier),
    // prioritized below `LanDirect` and above `Relay` with remote MTU (`1024`).
    if let Some(p2p) = candidates
        .iter()
        .filter(|c| !is_proxy_tun_candidate(c))
        .filter(|c| effective_route_kind(c) == RouteKind::P2pTunnel)
        .max_by_key(|c| {
            let v4_tiebreak = u8::from(candidate_ipv4(c).is_some());
            (c.priority, v4_tiebreak)
        })
    {
        let mut normalized = p2p.clone();
        normalized.candidate_type = CandidateType::P2pVirtual;
        return Ok(ResolvedRoute {
            candidate: normalized,
            transport_name: "p2p-virtual-v1",
        });
    }

    Err(TransportError::NoReachableCandidate)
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
        select_direct_or_virtual_route(candidates)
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

    #[tokio::test]
    async fn lan_direct_beats_p2p_virtual_and_relay() {
        let req = RouteRequest::new(
            "win-1",
            vec![
                ConnectionCandidate {
                    candidate_type: CandidateType::Relay,
                    addr: "203.0.113.10:48189".to_string(),
                    priority: 200,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::P2pVirtual,
                    addr: "100.64.12.34:48189".to_string(),
                    priority: 150,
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
            .expect("LanDirect should be selected");
        assert_eq!(prepared.dial_host, "192.168.1.42");
        assert_eq!(prepared.kind, RouteKind::LanDirect);
        assert!(!prepared.is_remote);
        assert_eq!(prepared.mtu_packet_size, 1392);
        assert_eq!(prepared.transport_name, "lan-direct-v1");
    }

    #[tokio::test]
    async fn p2p_virtual_routes_direct_with_remote_mtu_and_beats_relay() {
        let req = RouteRequest::new(
            "win-tailscale",
            vec![
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "198.18.0.1:48189".to_string(),
                    priority: 250,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::Relay,
                    addr: "203.0.113.10:48189".to_string(),
                    priority: 180,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::P2pVirtual,
                    addr: "100.64.20.8:48189".to_string(),
                    priority: 70,
                },
            ],
        );

        let prepared = LanDirectTransport
            .prepare_route(&req)
            .await
            .expect("P2pVirtual should succeed");
        assert_eq!(prepared.dial_host, "100.64.20.8");
        assert_eq!(prepared.candidate.candidate_type, CandidateType::P2pVirtual);
        assert_eq!(prepared.kind, RouteKind::P2pTunnel);
        assert!(prepared.is_remote);
        assert_eq!(prepared.mtu_packet_size, 1024);
        assert_eq!(prepared.transport_name, "p2p-virtual-v1");
    }

    #[tokio::test]
    async fn tailscale_ipv4_tagged_as_lan_is_promoted_to_p2p_virtual_remote_mtu() {
        let req = RouteRequest::new(
            "win-ts-legacy",
            vec![ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "100.100.8.9:48189".to_string(),
                priority: 95,
            }],
        );

        let prepared = LanDirectTransport
            .prepare_route(&req)
            .await
            .expect("Tailscale 100.64.0.0/10 should be routed as P2pTunnel");
        assert_eq!(prepared.dial_host, "100.100.8.9");
        assert_eq!(prepared.candidate.candidate_type, CandidateType::P2pVirtual);
        assert_eq!(prepared.kind, RouteKind::P2pTunnel);
        assert!(prepared.is_remote);
        assert_eq!(prepared.mtu_packet_size, 1024);
    }

    #[tokio::test]
    async fn zerotier_and_wireguard_p2p_virtual_are_allowed_and_proxy_tun_is_rejected() {
        let zt_req = RouteRequest::new(
            "win-zt",
            vec![ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: "10.147.20.5:48189".to_string(),
                priority: 70,
            }],
        );
        let prepared = LanDirectTransport
            .prepare_route(&zt_req)
            .await
            .expect("ZeroTier/WireGuard P2pVirtual should succeed");
        assert_eq!(prepared.dial_host, "10.147.20.5");
        assert_eq!(prepared.kind, RouteKind::P2pTunnel);
        assert!(prepared.is_remote);
        assert_eq!(prepared.mtu_packet_size, 1024);

        let proxy_only = RouteRequest::new(
            "clash-fake",
            vec![
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "198.18.0.1:48189".to_string(),
                    priority: 100,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::P2pVirtual,
                    addr: "198.19.0.2:48189".to_string(),
                    priority: 90,
                },
            ],
        );
        assert!(matches!(
            LanDirectTransport.prepare_route(&proxy_only).await,
            Err(TransportError::NoReachableCandidate)
        ));
    }
}
