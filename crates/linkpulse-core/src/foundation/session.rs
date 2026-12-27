use std::sync::atomic::{AtomicU64, Ordering};

use linkpulse_proto::SessionEventMeta;
use uuid::Uuid;

/// Tracks monotonic event sequencing and attempt correlation for a single connection lifecycle.
#[derive(Debug)]
pub struct SessionLifecycleTracker {
    attempt_id: Uuid,
    session_id: Option<Uuid>,
    seq: AtomicU64,
}

impl SessionLifecycleTracker {
    pub fn new_attempt() -> Self {
        Self {
            attempt_id: Uuid::new_v4(),
            session_id: None,
            seq: AtomicU64::new(0),
        }
    }

    pub fn bind_session(&mut self, session_id: Uuid) {
        self.session_id = Some(session_id);
    }

    pub fn attempt_id(&self) -> Uuid {
        self.attempt_id
    }

    pub fn session_id(&self) -> Option<Uuid> {
        self.session_id
    }

    pub fn next_meta(&self) -> SessionEventMeta {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        SessionEventMeta {
            attempt_id: Some(self.attempt_id),
            session_id: self.session_id,
            seq,
        }
    }
}
