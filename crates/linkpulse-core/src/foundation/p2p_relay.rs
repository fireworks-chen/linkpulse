use async_trait::async_trait;
use linkpulse_proto::ConnectionCandidate;

use crate::transport::{
    PreparedRoute, ResolvedRoute, RouteRequest, TransportError, TransportLayer,
};

/// Cross-network P2P / encrypted business-relay transport (implemented in Wave 2 `w2-transport-p4`).
#[derive(Debug, Default)]
pub struct P2pRelayTransport;

#[async_trait]
impl TransportLayer for P2pRelayTransport {
    async fn select_route(
        &self,
        _candidates: &[ConnectionCandidate],
    ) -> Result<ResolvedRoute, TransportError> {
        Err(TransportError::DialFailed(
            "P4 跨网 P2P/Relay 路由尚未实现".to_string(),
        ))
    }

    async fn prepare_route(&self, _req: &RouteRequest) -> Result<PreparedRoute, TransportError> {
        Err(TransportError::DialFailed(
            "P4 跨网 P2P/Relay 路由尚未实现".to_string(),
        ))
    }
}
