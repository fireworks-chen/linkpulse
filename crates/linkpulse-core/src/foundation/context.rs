use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use linkpulse_proto::{
    BusEnvelope, BusFrame, BusStreamKind, HostCapabilities, SessionPermission, TransferItem,
    TransferRequest,
};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::foundation::FoundationError;

/// Unified transfer ingress shared by File Manager, native GPU window drop,
/// host send-float overlay, and clipboard file paste.
#[async_trait]
pub trait TransferSink: Send + Sync {
    async fn enqueue(&self, req: TransferRequest) -> Result<TransferItem, FoundationError>;
}

/// Default no-op sink used until the `file_transfer` business module is attached.
#[derive(Debug, Default)]
pub struct NoopTransferSink;

#[async_trait]
impl TransferSink for NoopTransferSink {
    async fn enqueue(&self, _req: TransferRequest) -> Result<TransferItem, FoundationError> {
        Err(FoundationError::Unsupported(
            "文件传输模块尚未启用".to_string(),
        ))
    }
}

/// Logical bidirectional stream handle passed to a [`BusinessModule`].
pub struct BusStream {
    pub kind: BusStreamKind,
    pub tx: mpsc::Sender<BusFrame>,
    pub rx: mpsc::Receiver<BusFrame>,
}

impl BusStream {
    /// Creates a connected in-memory pair of logical streams (useful for unit tests and bus dispatch).
    pub fn pair(kind: BusStreamKind, capacity: usize) -> (Self, Self) {
        let (tx_a, rx_b) = mpsc::channel(capacity.max(1));
        let (tx_b, rx_a) = mpsc::channel(capacity.max(1));
        (
            Self {
                kind,
                tx: tx_a,
                rx: rx_a,
            },
            Self {
                kind,
                tx: tx_b,
                rx: rx_b,
            },
        )
    }

    pub async fn send(&self, frame: BusFrame) -> Result<(), FoundationError> {
        self.tx
            .send(frame)
            .await
            .map_err(|_| FoundationError::Transport("业务逻辑流已关闭".to_string()))
    }

    pub async fn recv(&mut self) -> Option<BusFrame> {
        self.rx.recv().await
    }
}

/// Per-session authorization, cancellation, and event context shared across all business modules.
pub struct BusinessContext {
    pub session_id: Uuid,
    pub attempt_id: Option<Uuid>,
    pub peer_device_id: String,
    pub peer_spki_sha256: String,
    pub effective_permissions: SessionPermission,
    pub host_capabilities: HostCapabilities,
    pub cancel_rx: watch::Receiver<bool>,
    pub event_tx: mpsc::Sender<BusEnvelope>,
    pub transfer_sink: Arc<dyn TransferSink>,
}

impl BusinessContext {
    /// Checks whether the session has been cancelled or revoked.
    pub fn is_cancelled(&self) -> bool {
        *self.cancel_rx.borrow()
    }

    /// Checks whether this session authorizes the given logical bus stream.
    pub fn check_stream_allowed(&self, kind: BusStreamKind) -> Result<(), FoundationError> {
        if self.is_cancelled() {
            return Err(FoundationError::Revoked("会话已断开或撤销".to_string()));
        }
        if !self.effective_permissions.tools.allows_stream(kind) {
            return Err(FoundationError::Unauthorized(format!(
                "当前会话未授予 {:?} 工具权限",
                kind
            )));
        }
        Ok(())
    }
}

/// Compile-time registered business module contract mirroring UU's `BusinessContext` dispatcher.
#[async_trait]
pub trait BusinessModule: Send + Sync {
    fn stream_kind(&self) -> BusStreamKind;

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        stream: BusStream,
    ) -> Result<(), FoundationError>;
}

/// Static compile-time registry routing `:48191` logical streams to ordinary-user business modules.
#[derive(Default)]
pub struct BusinessRegistry {
    modules: HashMap<BusStreamKind, Arc<dyn BusinessModule>>,
}

impl BusinessRegistry {
    pub fn new() -> Self {
        Self {
            modules: HashMap::new(),
        }
    }

    pub fn register(&mut self, module: Arc<dyn BusinessModule>) {
        self.modules.insert(module.stream_kind(), module);
    }

    pub fn get(&self, kind: BusStreamKind) -> Option<Arc<dyn BusinessModule>> {
        self.modules.get(&kind).cloned()
    }

    pub async fn dispatch(
        &self,
        ctx: Arc<BusinessContext>,
        stream: BusStream,
    ) -> Result<(), FoundationError> {
        let kind = stream.kind;
        ctx.check_stream_allowed(kind)?;
        let Some(module) = self.get(kind) else {
            return Err(FoundationError::Unsupported(format!(
                "未注册业务模块: {:?}",
                kind
            )));
        };
        module.handle(ctx, stream).await
    }
}
