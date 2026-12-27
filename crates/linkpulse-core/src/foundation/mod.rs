pub mod auth;
pub mod bus;
pub mod capabilities;
pub mod context;
pub mod identity;
pub mod messaging;
pub mod p2p_relay;
pub mod session;
pub mod tls;
pub mod transport;

use thiserror::Error;

/// Unified error type across the `foundation/*` host bus and `business/*` modules.
#[derive(Debug, Error)]
pub enum FoundationError {
    #[error("功能暂未开放或不受支持: {0}")]
    Unsupported(String),
    #[error("权限不足或授权被拒绝: {0}")]
    Unauthorized(String),
    #[error("会话或设备已被撤销: {0}")]
    Revoked(String),
    #[error("协议或消息格式错误: {0}")]
    Protocol(String),
    #[error("网络或传输失败: {0}")]
    Transport(String),
    #[error("参数无效: {0}")]
    InvalidInput(String),
    #[error("本地 IO 错误: {0}")]
    Io(String),
    #[error("内部状态错误: {0}")]
    Internal(String),
}

impl From<std::io::Error> for FoundationError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

pub use auth::{SessionAuthDecision, SessionAuthRequest, SessionAuthority};
pub use bus::{BusClient, BusServer, BusServerConfig};
pub use capabilities::HostCapabilityRegistry;
pub use context::{
    BusStream, BusinessContext, BusinessModule, BusinessRegistry, NoopTransferSink, TransferSink,
};
pub use identity::DeviceIdentityRef;
pub use messaging::{StreamScheduler, TokenBucketLimiter};
pub use p2p_relay::P2pRelayTransport;
pub use session::SessionLifecycleTracker;
pub use tls::{BusTlsClientConfig, BusTlsServerConfig};
pub use transport::UnifiedRouteSelector;
