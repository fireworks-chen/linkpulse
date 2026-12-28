use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use linkpulse_proto::{
    BusEnvelope, BusEventMessage, BusFrame, BusStreamKind, HostCapabilities, SessionPermission,
    TransferItem, TransferRequest,
};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

use crate::foundation::FoundationError;

/// Unified transfer ingress shared by File Manager, native GPU window drop,
/// host send-float overlay, and clipboard file paste.
#[async_trait]
pub trait TransferSink: Send + Sync {
    async fn enqueue(&self, req: TransferRequest) -> Result<TransferItem, FoundationError>;

    /// Enqueues a transfer explicitly bound to an authenticated `(session_id, peer_spki_sha256)`
    /// owner so no other peer or session can claim the pending transfer record (C11).
    async fn enqueue_for_session(
        &self,
        req: TransferRequest,
        _session_id: Uuid,
        _peer_spki_sha256: &str,
    ) -> Result<TransferItem, FoundationError> {
        self.enqueue(req).await
    }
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
#[derive(Debug)]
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

    pub fn from_parts(
        kind: BusStreamKind,
        tx: mpsc::Sender<BusFrame>,
        rx: mpsc::Receiver<BusFrame>,
    ) -> Self {
        Self { kind, tx, rx }
    }

    pub fn split(self) -> (BusStreamKind, mpsc::Sender<BusFrame>, mpsc::Receiver<BusFrame>) {
        (self.kind, self.tx, self.rx)
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }

    pub fn try_send(&self, frame: BusFrame) -> Result<(), FoundationError> {
        self.tx
            .try_send(frame)
            .map_err(|_| FoundationError::Transport("业务逻辑流发送队列已满或已关闭".to_string()))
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

    /// Resolves as soon as this session is cancelled, revoked, or its cancel broadcaster drops.
    pub async fn cancelled(&self) {
        let mut rx = self.cancel_rx.clone();
        if *rx.borrow() {
            return;
        }
        while rx.changed().await.is_ok() {
            if *rx.borrow() {
                return;
            }
        }
    }

    /// Emits a structured bus event onto this session's `Events` channel.
    pub async fn emit_event(
        &self,
        seq: u64,
        event: BusEventMessage,
    ) -> Result<(), FoundationError> {
        let envelope = BusEnvelope {
            session_id: self.session_id,
            attempt_id: self.attempt_id,
            seq,
            frame: BusFrame::Events(event),
        };
        self.event_tx
            .send(envelope)
            .await
            .map_err(|_| FoundationError::Transport("事件总线通道已关闭".to_string()))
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

    pub fn contains(&self, kind: BusStreamKind) -> bool {
        self.modules.contains_key(&kind)
    }

    pub fn registered_kinds(&self) -> Vec<BusStreamKind> {
        self.modules.keys().copied().collect()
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
