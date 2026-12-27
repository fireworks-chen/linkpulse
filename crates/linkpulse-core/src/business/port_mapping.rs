use std::sync::Arc;

use async_trait::async_trait;
use linkpulse_proto::BusStreamKind;

use crate::foundation::{BusStream, BusinessContext, BusinessModule, FoundationError};

/// Ordinary-user TCP port forwarding business module (implemented in Wave 2 `w2-biz-port-mapping`).
#[derive(Debug, Default)]
pub struct PortMappingModule;

#[async_trait]
impl BusinessModule for PortMappingModule {
    fn stream_kind(&self) -> BusStreamKind {
        BusStreamKind::Forward
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        _stream: BusStream,
    ) -> Result<(), FoundationError> {
        ctx.check_stream_allowed(BusStreamKind::Forward)?;
        Err(FoundationError::Unsupported(
            "端口映射业务模块尚未实现".to_string(),
        ))
    }
}
