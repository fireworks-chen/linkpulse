use std::sync::Arc;

use async_trait::async_trait;
use linkpulse_proto::{BusStreamKind, TransferItem, TransferRequest};

use crate::foundation::{
    BusStream, BusinessContext, BusinessModule, FoundationError, TransferSink,
};

/// Single unified transfer kernel serving File Manager, GPU window drop, host send-float,
/// and clipboard file paste (implemented in Wave 2 `w2-biz-file-transfer`).
#[derive(Debug, Default)]
pub struct TransferManager;

#[async_trait]
impl TransferSink for TransferManager {
    async fn enqueue(&self, _req: TransferRequest) -> Result<TransferItem, FoundationError> {
        Err(FoundationError::Unsupported(
            "TransferManager 尚未实现".to_string(),
        ))
    }
}

/// Ordinary-user file transfer business module bound to `:48191` `Transfer` stream.
#[derive(Debug, Default)]
pub struct FileTransferModule {
    pub manager: Arc<TransferManager>,
}

#[async_trait]
impl BusinessModule for FileTransferModule {
    fn stream_kind(&self) -> BusStreamKind {
        BusStreamKind::Transfer
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        _stream: BusStream,
    ) -> Result<(), FoundationError> {
        ctx.check_stream_allowed(BusStreamKind::Transfer)?;
        Err(FoundationError::Unsupported(
            "文件传输业务模块尚未实现".to_string(),
        ))
    }
}
