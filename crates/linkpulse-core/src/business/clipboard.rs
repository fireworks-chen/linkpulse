use std::sync::Arc;

use async_trait::async_trait;
use linkpulse_proto::BusStreamKind;

use crate::foundation::{BusStream, BusinessContext, BusinessModule, FoundationError};

/// Ordinary-user bidirectional clipboard business module (implemented in Wave 2 `w2-biz-clipboard`).
#[derive(Debug, Default)]
pub struct ClipboardModule;

#[async_trait]
impl BusinessModule for ClipboardModule {
    fn stream_kind(&self) -> BusStreamKind {
        BusStreamKind::Clipboard
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        _stream: BusStream,
    ) -> Result<(), FoundationError> {
        ctx.check_stream_allowed(BusStreamKind::Clipboard)?;
        Err(FoundationError::Unsupported(
            "剪贴板同步业务模块尚未实现".to_string(),
        ))
    }
}
