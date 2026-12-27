use std::sync::Arc;

use async_trait::async_trait;
use linkpulse_proto::ConnectionCandidate;

use crate::transport::{
    build_prepared_route, select_direct_or_virtual_route, NoopRouteLease, PreparedRoute,
    ResolvedRoute, RouteRequest, TransportError, TransportLayer,
};

/// Unified route selector delegating across:
/// 1. Physical LAN direct (`LanIpv4` / `LanIpv6`, MTU 1392, `is_remote = false`)
/// 2. Existing virtual mesh networks (`Tailscale` / `WireGuard` / `ZeroTier` / `EasyTier`,
///    MTU 1024, `is_remote = true`)
/// 3. Optional cross-NAT P2P / Relay fallback (`TransportLayer`)
///
/// Always filters out local proxy fake-IP TUN ranges (`198.18.0.0/15`).
pub struct UnifiedRouteSelector {
    fallback: Option<Arc<dyn TransportLayer>>,
}

impl Default for UnifiedRouteSelector {
    fn default() -> Self {
        Self::new()
    }
}

impl UnifiedRouteSelector {
    pub fn new() -> Self {
        Self { fallback: None }
    }

    /// Creates a [`UnifiedRouteSelector`] with a pluggable fallback transport (e.g. P4 P2P/Relay)
    /// used only when neither direct physical LAN nor existing virtual mesh candidates exist.
    pub fn with_fallback(fallback: Arc<dyn TransportLayer>) -> Self {
        Self {
            fallback: Some(fallback),
        }
    }

    pub async fn select_route(
        &self,
        candidates: &[ConnectionCandidate],
    ) -> Result<ResolvedRoute, TransportError> {
        match select_direct_or_virtual_route(candidates) {
            Ok(resolved) => Ok(resolved),
            Err(TransportError::NoReachableCandidate) => match &self.fallback {
                Some(fb) => fb.select_route(candidates).await,
                None => Err(TransportError::NoReachableCandidate),
            },
            Err(err) => Err(err),
        }
    }

    pub async fn prepare_route(&self, req: &RouteRequest) -> Result<PreparedRoute, TransportError> {
        match select_direct_or_virtual_route(&req.candidates) {
            Ok(resolved) => Ok(build_prepared_route(
                resolved,
                req,
                Box::new(NoopRouteLease),
            )),
            Err(TransportError::NoReachableCandidate) => match &self.fallback {
                Some(fb) => fb.prepare_route(req).await,
                None => Err(TransportError::NoReachableCandidate),
            },
            Err(err) => Err(err),
        }
    }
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
    }
}
