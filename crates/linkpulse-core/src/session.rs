use linkpulse_proto::{QualityPreset, SessionRequest};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionPhase {
    Idle,
    NegotiatingGrant,
    ConnectingStream,
    Streaming,
    Disconnecting,
}

#[derive(Debug, Clone)]
pub struct SessionStateMachine {
    pub session_id: Option<Uuid>,
    pub target_device_id: Option<String>,
    pub quality: QualityPreset,
    pub phase: SessionPhase,
}

impl Default for SessionStateMachine {
    fn default() -> Self {
        Self {
            session_id: None,
            target_device_id: None,
            quality: QualityPreset::Original,
            phase: SessionPhase::Idle,
        }
    }
}

impl SessionStateMachine {
    pub fn begin(&mut self, request: &SessionRequest) -> Uuid {
        let id = Uuid::new_v4();
        self.session_id = Some(id);
        self.target_device_id = Some(request.target_device_id.clone());
        self.quality = request.quality;
        self.phase = SessionPhase::NegotiatingGrant;
        id
    }

    pub fn mark_streaming(&mut self) {
        self.phase = SessionPhase::Streaming;
    }

    pub fn stop(&mut self) {
        self.session_id = None;
        self.target_device_id = None;
        self.phase = SessionPhase::Idle;
    }
}
