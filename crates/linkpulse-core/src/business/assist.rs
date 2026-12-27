use crate::foundation::FoundationError;
use linkpulse_proto::AssistDeviceIdentity;

/// Remote-assist, partner favorites, and device remarks coordinator (implemented in Wave 2 `w2-biz-assist`).
#[derive(Debug, Default)]
pub struct AssistModule;

impl AssistModule {
    pub fn local_identity(&self) -> Result<AssistDeviceIdentity, FoundationError> {
        Err(FoundationError::Unsupported(
            "远程协助模块尚未实现".to_string(),
        ))
    }
}
