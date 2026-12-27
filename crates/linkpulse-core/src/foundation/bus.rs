use std::net::SocketAddr;
use std::sync::Arc;

use linkpulse_proto::BusStreamKind;

use crate::foundation::{
    BusStream, BusTlsServerConfig, BusinessRegistry, DeviceIdentityRef, FoundationError,
};
use crate::transport::PreparedRoute;

/// Server configuration for the unified `:48191` TLS 1.3 + HTTP/2 host bus.
#[derive(Debug, Clone)]
pub struct BusServerConfig {
    pub bind_addr: SocketAddr,
    pub tls: BusTlsServerConfig,
}

/// Unified host bus server skeleton (implemented in Wave 1 `w1-core-bus-p0`).
pub struct BusServer {
    pub config: BusServerConfig,
    pub registry: Arc<BusinessRegistry>,
}

impl BusServer {
    pub fn new(config: BusServerConfig, registry: Arc<BusinessRegistry>) -> Self {
        Self { config, registry }
    }
}

/// Unified controller bus client handle (implemented in Wave 1 `w1-core-bus-p0`).
#[derive(Debug)]
pub struct BusClient {
    pub peer_addr: SocketAddr,
    pub server_spki_sha256: String,
}

impl BusClient {
    /// Connects to the peer's `:48191` TLS 1.3 + HTTP/2 host bus over a [`PreparedRoute`].
    pub async fn connect(
        _route: &PreparedRoute,
        _identity: &DeviceIdentityRef,
    ) -> Result<Self, FoundationError> {
        Err(FoundationError::Unsupported(
            "统一 :48191 TLS 1.3 + HTTP/2 总线客户端尚未实现".to_string(),
        ))
    }

    /// Opens a typed logical stream on this multiplexed bus connection.
    pub async fn open_stream(&self, _kind: BusStreamKind) -> Result<BusStream, FoundationError> {
        Err(FoundationError::Unsupported(
            "统一 :48191 业务流尚未实现".to_string(),
        ))
    }
}
