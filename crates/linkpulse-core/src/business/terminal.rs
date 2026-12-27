use std::sync::Arc;

use async_trait::async_trait;
use linkpulse_proto::BusStreamKind;

use crate::foundation::{BusStream, BusinessContext, BusinessModule, FoundationError};

/// Ordinary-user PTY remote terminal business module (implemented in Wave 2 `w2-biz-terminal`).
#[derive(Debug, Default)]
pub struct TerminalModule;

#[async_trait]
impl BusinessModule for TerminalModule {
    fn stream_kind(&self) -> BusStreamKind {
        BusStreamKind::Terminal
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        _stream: BusStream,
    ) -> Result<(), FoundationError> {
        ctx.check_stream_allowed(BusStreamKind::Terminal)?;
        Err(FoundationError::Unsupported(
            "远程终端业务模块尚未实现".to_string(),
        ))
    }
}
