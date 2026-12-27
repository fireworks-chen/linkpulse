use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use linkpulse_proto::{CandidateType, ConnectionCandidate, MediaRouteUnreachableReason};
use tokio::net::TcpStream;

use crate::foundation::p2p_relay::{check_media_reachability, P2pRelayTransport};
use crate::network::is_proxy_tun_ipv4;
use crate::transport::{
    build_prepared_route, effective_route_kind, select_direct_or_virtual_route, NoopRouteLease,
    PreparedRoute, ResolvedRoute, RouteKind, RouteRequest, TransportError, TransportLayer,
};

/// Unified route selector delegating across:
/// 1. Physical LAN direct (`LanIpv4` / `LanIpv6`, MTU 1392, `is_remote = false`)
/// 2. Existing virtual mesh networks (`Tailscale` / `WireGuard` / `ZeroTier` / `EasyTier`,
///    MTU 1024, `is_remote = true`)
/// 3. Optional cross-NAT P2P / authenticated `:48191` business-relay fallback
///    ([`P2pRelayTransport`] or any [`TransportLayer`])
///
/// Always filters out local proxy fake-IP TUN ranges (`198.18.0.0/15`, including IPv4-mapped IPv6)
/// and preserves the honest [`MediaRouteUnreachableReason::RelayBusinessOnly`] boundary.
pub struct UnifiedRouteSelector {
    fallback: RwLock<Option<Arc<dyn TransportLayer>>>,
    direct_probe_timeout: RwLock<Option<Duration>>,
}

impl Default for UnifiedRouteSelector {
    fn default() -> Self {
        Self::new()
    }
}

impl UnifiedRouteSelector {
    pub fn new() -> Self {
        Self {
            fallback: RwLock::new(None),
            direct_probe_timeout: RwLock::new(None),
        }
    }

    /// Creates a [`UnifiedRouteSelector`] with a pluggable fallback transport (e.g. P4 P2P/Relay)
    /// used only when neither direct physical LAN nor existing virtual mesh candidates are reachable.
    pub fn with_fallback(fallback: Arc<dyn TransportLayer>) -> Self {
        Self {
            fallback: RwLock::new(Some(fallback)),
            direct_probe_timeout: RwLock::new(None),
        }
    }

    /// Creates a [`UnifiedRouteSelector`] pre-configured with a [`P2pRelayTransport`] fallback for
    /// driverless `:48191` encrypted business-bus relay routing.
    pub fn with_relay_transport(relay: Arc<P2pRelayTransport>) -> Self {
        Self::with_fallback(relay)
    }

    /// Installs, replaces, or clears the fallback [`TransportLayer`] on an existing selector
    /// (safe through `Arc<UnifiedRouteSelector>`).
    pub fn set_fallback(&self, fallback: Option<Arc<dyn TransportLayer>>) {
        let mut guard = self.fallback.write().unwrap_or_else(|e| e.into_inner());
        *guard = fallback;
    }

    /// Installs, replaces, or clears a [`P2pRelayTransport`] fallback on an existing selector
    /// (safe through `Arc<UnifiedRouteSelector>`).
    pub fn set_relay_transport(&self, relay: Option<Arc<P2pRelayTransport>>) {
        let as_layer = relay.map(|r| r as Arc<dyn TransportLayer>);
        self.set_fallback(as_layer);
    }

    /// Returns `true` when a relay / fallback transport is currently installed.
    pub fn has_relay_transport(&self) -> bool {
        self.fallback
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Configures an optional TCP reachability probe timeout for direct LAN and virtual-mesh
    /// candidates during [`Self::prepare_route`]. When configured, unreachable LAN/mesh endpoints
    /// automatically fall back to the installed [`P2pRelayTransport`].
    pub fn with_direct_probe_timeout(self, timeout: Option<Duration>) -> Self {
        self.set_direct_probe_timeout(timeout);
        self
    }

    /// Updates the optional TCP reachability probe timeout on an existing selector.
    pub fn set_direct_probe_timeout(&self, timeout: Option<Duration>) {
        let normalized = timeout.filter(|d| !d.is_zero());
        let mut guard = self
            .direct_probe_timeout
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = normalized;
    }

    /// Evaluates Moonlight media reachability for a prepared route while preserving the honest
    /// [`MediaRouteUnreachableReason::RelayBusinessOnly`] boundary.
    pub fn check_media_reachability(
        &self,
        route: &PreparedRoute,
    ) -> Result<(), MediaRouteUnreachableReason> {
        check_media_reachability(route)
    }

    fn current_fallback(&self) -> Option<Arc<dyn TransportLayer>> {
        self.fallback
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn current_direct_probe_timeout(&self) -> Option<Duration> {
        *self
            .direct_probe_timeout
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }

    pub async fn select_route(
        &self,
        candidates: &[ConnectionCandidate],
    ) -> Result<ResolvedRoute, TransportError> {
        let filtered = filter_blocked_candidates(candidates);
        match select_direct_or_virtual_route(&filtered) {
            Ok(resolved) => Ok(resolved),
            Err(TransportError::NoReachableCandidate) => match self.current_fallback() {
                Some(fb) => fb.select_route(&filtered).await,
                None => Err(TransportError::NoReachableCandidate),
            },
            Err(err) => Err(err),
        }
    }

    pub async fn prepare_route(&self, req: &RouteRequest) -> Result<PreparedRoute, TransportError> {
        if let Some(probe_timeout) = self.current_direct_probe_timeout() {
            return self.prepare_route_with_probe(req, probe_timeout).await;
        }
        let filtered = filter_blocked_candidates(&req.candidates);
        match select_direct_or_virtual_route(&filtered) {
            Ok(resolved) => Ok(build_prepared_route(
                resolved,
                req,
                Box::new(NoopRouteLease),
            )),
            Err(TransportError::NoReachableCandidate) => match self.current_fallback() {
                Some(fb) => {
                    let mut fallback_req = req.clone();
                    fallback_req.candidates = filtered;
                    fb.prepare_route(&fallback_req).await
                }
                None => Err(TransportError::NoReachableCandidate),
            },
            Err(err) => Err(err),
        }
    }

    /// Prepares a route by actively probing direct LAN candidates first, then virtual-mesh
    /// candidates, and automatically falling back to the installed [`P2pRelayTransport`] when
    /// direct LAN and virtual-mesh candidates are absent or unreachable.
    pub async fn prepare_route_with_probe(
        &self,
        req: &RouteRequest,
        probe_timeout: Duration,
    ) -> Result<PreparedRoute, TransportError> {
        let timeout = if probe_timeout.is_zero() {
            Duration::from_millis(250)
        } else {
            probe_timeout
        };
        let filtered = filter_blocked_candidates(&req.candidates);

        // Tier 1: Direct physical LAN candidates (highest priority first, IPv4 tie-break).
        let mut lan_candidates: Vec<ConnectionCandidate> = filtered
            .iter()
            .filter(|c| effective_route_kind(c) == RouteKind::LanDirect)
            .cloned()
            .collect();
        sort_candidates_desc(&mut lan_candidates);
        for cand in lan_candidates {
            if probe_candidate_reachable(&cand, req, timeout).await {
                let resolved = ResolvedRoute {
                    candidate: cand,
                    transport_name: "lan-direct-v1",
                };
                return Ok(build_prepared_route(
                    resolved,
                    req,
                    Box::new(NoopRouteLease),
                ));
            }
        }

        // Tier 2: Existing virtual-mesh candidates (Tailscale / WireGuard / ZeroTier / EasyTier).
        let mut mesh_candidates: Vec<ConnectionCandidate> = filtered
            .iter()
            .filter(|c| effective_route_kind(c) == RouteKind::P2pTunnel)
            .cloned()
            .collect();
        sort_candidates_desc(&mut mesh_candidates);
        for mut cand in mesh_candidates {
            if probe_candidate_reachable(&cand, req, timeout).await {
                cand.candidate_type = CandidateType::P2pVirtual;
                let resolved = ResolvedRoute {
                    candidate: cand,
                    transport_name: "p2p-virtual-v1",
                };
                return Ok(build_prepared_route(
                    resolved,
                    req,
                    Box::new(NoopRouteLease),
                ));
            }
        }

        // Tier 3: Relay fallback — strip the probed-and-unreachable LAN/mesh candidates so the
        // installed relay transport selects `RouteKind::Relay` cleanly.
        match self.current_fallback() {
            Some(fb) => {
                let mut relay_req = req.clone();
                relay_req.candidates = filtered
                    .into_iter()
                    .filter(|c| c.candidate_type == CandidateType::Relay)
                    .collect();
                fb.prepare_route(&relay_req).await
            }
            None => Err(TransportError::NoReachableCandidate),
        }
    }
}

fn filter_blocked_candidates(candidates: &[ConnectionCandidate]) -> Vec<ConnectionCandidate> {
    candidates
        .iter()
        .filter(|c| !is_blocked_candidate(c))
        .cloned()
        .collect()
}

fn is_blocked_candidate(c: &ConnectionCandidate) -> bool {
    let trimmed = c.addr.trim();
    if trimmed.is_empty() {
        return true;
    }
    let Some(ip) = extract_candidate_ip(trimmed) else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => is_proxy_tun_ipv4(v4) || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_unspecified() || v6.to_ipv4_mapped().is_some_and(is_proxy_tun_ipv4)
        }
    }
}

fn extract_candidate_ip(addr: &str) -> Option<IpAddr> {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    if let Ok(ip) = addr.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((ip_str, _)) = rest.split_once(']') {
            return ip_str.parse::<IpAddr>().ok();
        }
    }
    if let Some((host, _)) = addr.rsplit_once(':') {
        return host.parse::<IpAddr>().ok();
    }
    None
}

fn sort_candidates_desc(candidates: &mut [ConnectionCandidate]) {
    candidates.sort_by(|a, b| {
        let a_v4 = u8::from(matches!(
            extract_candidate_ip(a.addr.trim()),
            Some(IpAddr::V4(_))
        ));
        let b_v4 = u8::from(matches!(
            extract_candidate_ip(b.addr.trim()),
            Some(IpAddr::V4(_))
        ));
        (b.priority, b_v4).cmp(&(a.priority, a_v4))
    });
}

async fn probe_candidate_reachable(
    cand: &ConnectionCandidate,
    req: &RouteRequest,
    timeout: Duration,
) -> bool {
    let trimmed = cand.addr.trim();
    let (host, cand_port) = if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        (sock.ip().to_string(), Some(sock.port()))
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        (ip.to_string(), None)
    } else if let Some(rest) = trimmed.strip_prefix('[') {
        match rest.split_once(']') {
            Some((ip, tail)) => (
                ip.to_string(),
                tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()),
            ),
            None => return false,
        }
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().ok())
    } else {
        (trimmed.to_string(), None)
    };

    // If the candidate explicitly specifies a non-stream port (e.g. a dedicated `:48191` bus port
    // or ephemeral test listener port), probe that exact port; otherwise probe `req.lan_ctrl_port`.
    let port = match cand_port {
        Some(p) if p != 0 && p != req.stream_http_port && p != req.stream_https_port => p,
        _ if req.lan_ctrl_port != 0 => req.lan_ctrl_port,
        Some(p) if p != 0 => p,
        _ => return false,
    };
    let target = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    matches!(
        tokio::time::timeout(timeout, TcpStream::connect(&target)).await,
        Ok(Ok(_))
    )
}

#[async_trait]
impl TransportLayer for UnifiedRouteSelector {
    async fn select_route(
        &self,
        candidates: &[ConnectionCandidate],
    ) -> Result<ResolvedRoute, TransportError> {
        UnifiedRouteSelector::select_route(self, candidates).await
    }

    async fn prepare_route(&self, request: &RouteRequest) -> Result<PreparedRoute, TransportError> {
        UnifiedRouteSelector::prepare_route(self, request).await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use async_trait::async_trait;
    use linkpulse_proto::{CandidateType, ConnectionCandidate};

    use super::*;
    use crate::transport::{NoopRouteLease, ResolvedRoute, RouteKind};

    struct StubRelayFallback;

    #[async_trait]
    impl TransportLayer for StubRelayFallback {
        async fn select_route(
            &self,
            candidates: &[ConnectionCandidate],
        ) -> Result<ResolvedRoute, TransportError> {
            let relay = candidates
                .iter()
                .find(|c| c.candidate_type == CandidateType::Relay)
                .ok_or(TransportError::NoReachableCandidate)?;
            Ok(ResolvedRoute {
                candidate: relay.clone(),
                transport_name: "p4-relay-stub",
            })
        }

        async fn prepare_route(
            &self,
            request: &RouteRequest,
        ) -> Result<PreparedRoute, TransportError> {
            let resolved = self.select_route(&request.candidates).await?;
            Ok(PreparedRoute {
                dial_host: "203.0.113.99".to_string(),
                stream_http_port: request.stream_http_port,
                stream_https_port: request.stream_https_port,
                lan_ctrl_port: request.lan_ctrl_port,
                kind: RouteKind::Relay,
                is_remote: true,
                mtu_packet_size: 1024,
                candidate: resolved.candidate,
                transport_name: resolved.transport_name,
                lease: Box::new(NoopRouteLease),
            })
        }
    }

    #[tokio::test]
    async fn unified_route_selector_prioritizes_lan_over_virtual_mesh_and_supports_fallback() {
        let selector = UnifiedRouteSelector::with_fallback(Arc::new(StubRelayFallback));

        // 1. LAN direct beats Tailscale / WireGuard / EasyTier virtual mesh and Relay.
        let lan_req = RouteRequest::new(
            "host-1",
            vec![
                ConnectionCandidate {
                    candidate_type: CandidateType::Relay,
                    addr: "203.0.113.99:48189".to_string(),
                    priority: 200,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::P2pVirtual,
                    addr: "10.126.126.5:48189".to_string(),
                    priority: 150,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "192.168.1.25:48189".to_string(),
                    priority: 100,
                },
            ],
        );
        let prepared = selector.prepare_route(&lan_req).await.expect("lan route");
        assert_eq!(prepared.kind, RouteKind::LanDirect);
        assert_eq!(prepared.dial_host, "192.168.1.25");
        assert!(!prepared.is_remote);
        assert_eq!(prepared.mtu_packet_size, 1392);

        // 2. When no physical LAN is present, existing virtual mesh (Tailscale/WireGuard/EasyTier)
        //    beats Relay and sets remote MTU 1024.
        let mesh_req = RouteRequest::new(
            "host-mesh",
            vec![
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "198.18.0.1:48189".to_string(),
                    priority: 250,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::Relay,
                    addr: "203.0.113.99:48189".to_string(),
                    priority: 180,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::P2pVirtual,
                    addr: "10.126.126.5:48189".to_string(),
                    priority: 75,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "100.88.12.34:48189".to_string(),
                    priority: 90,
                },
            ],
        );
        let mesh_route = selector
            .prepare_route(&mesh_req)
            .await
            .expect("virtual mesh route");
        assert_eq!(mesh_route.kind, RouteKind::P2pTunnel);
        assert_eq!(mesh_route.dial_host, "100.88.12.34");
        assert!(mesh_route.is_remote);
        assert_eq!(mesh_route.mtu_packet_size, 1024);

        // 3. When only Relay is available, fallback transport handles it cleanly.
        let relay_req = RouteRequest::new(
            "host-relay",
            vec![ConnectionCandidate {
                candidate_type: CandidateType::Relay,
                addr: "203.0.113.99:48189".to_string(),
                priority: 50,
            }],
        );
        let relay_route = selector
            .prepare_route(&relay_req)
            .await
            .expect("relay fallback route");
        assert_eq!(relay_route.kind, RouteKind::Relay);
        assert_eq!(relay_route.transport_name, "p4-relay-stub");
        assert!(relay_route.is_remote);
        assert_eq!(relay_route.mtu_packet_size, 1024);
        assert_eq!(
            selector.check_media_reachability(&relay_route),
            Err(MediaRouteUnreachableReason::RelayBusinessOnly)
        );
    }

    #[tokio::test]
    async fn unified_route_selector_supports_dynamic_set_relay_transport_and_probe_fallback() {
        let selector = UnifiedRouteSelector::new();
        assert!(!selector.has_relay_transport());

        let relay_only = RouteRequest::new(
            "host-dynamic",
            vec![
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv6,
                    addr: "[::ffff:198.18.12.34]:48189".to_string(),
                    priority: 300,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::Relay,
                    addr: "lprelay://203.0.113.99:48191".to_string(),
                    priority: 50,
                },
            ],
        );
        assert!(matches!(
            selector.prepare_route(&relay_only).await,
            Err(TransportError::NoReachableCandidate)
        ));

        // Install fallback dynamically through &self (Arc-compatible API).
        selector.set_fallback(Some(Arc::new(StubRelayFallback)));
        assert!(selector.has_relay_transport());

        let prepared = selector
            .prepare_route(&relay_only)
            .await
            .expect("dynamic relay fallback succeeds");
        assert_eq!(prepared.kind, RouteKind::Relay);
        assert_eq!(
            selector.check_media_reachability(&prepared),
            Err(MediaRouteUnreachableReason::RelayBusinessOnly)
        );

        // Unreachable direct LAN + virtual mesh candidates fall back to Relay under probe mode.
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let mut unreachable_direct = RouteRequest::new(
            "host-dynamic",
            vec![
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: format!("127.0.0.1:{closed_port}"),
                    priority: 100,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::P2pVirtual,
                    addr: format!("127.0.0.1:{closed_port}"),
                    priority: 80,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::Relay,
                    addr: "lprelay://203.0.113.99:48191".to_string(),
                    priority: 10,
                },
            ],
        );
        unreachable_direct.lan_ctrl_port = closed_port;
        let probed = selector
            .prepare_route_with_probe(&unreachable_direct, Duration::from_millis(150))
            .await
            .expect("probe fallback selects Relay when LAN/mesh are unreachable");
        assert_eq!(probed.kind, RouteKind::Relay);
        assert_eq!(
            selector.check_media_reachability(&probed),
            Err(MediaRouteUnreachableReason::RelayBusinessOnly)
        );

        selector.set_relay_transport(None);
        assert!(!selector.has_relay_transport());
    }
}
