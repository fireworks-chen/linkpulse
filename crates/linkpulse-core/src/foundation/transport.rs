use crate::transport::{
    LanDirectTransport, PreparedRoute, RouteRequest, TransportError, TransportLayer,
};

/// Unified route selector delegating between LAN direct, existing virtual mesh networks,
/// and optional P2P/Relay transports without patching Moonlight's C network stack.
pub struct UnifiedRouteSelector {
    lan: LanDirectTransport,
}

impl Default for UnifiedRouteSelector {
    fn default() -> Self {
        Self::new()
    }
}

impl UnifiedRouteSelector {
    pub fn new() -> Self {
        Self {
            lan: LanDirectTransport,
        }
    }

    pub async fn prepare_route(&self, req: &RouteRequest) -> Result<PreparedRoute, TransportError> {
        self.lan.prepare_route(req).await
    }
}
