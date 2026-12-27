use linkpulse_proto::{HostCapabilities, ToolCapabilities};

/// Combines platform media engine capabilities with ordinary-user host tool capabilities.
#[derive(Debug, Clone, Default)]
pub struct HostCapabilityRegistry {
    media: HostCapabilities,
    tools: ToolCapabilities,
}

impl HostCapabilityRegistry {
    pub fn new(media: HostCapabilities, tools: ToolCapabilities) -> Self {
        Self { media, tools }
    }

    pub fn set_media(&mut self, media: HostCapabilities) {
        self.media = media;
    }

    pub fn set_tools(&mut self, tools: ToolCapabilities) {
        self.tools = tools;
    }

    pub fn effective(&self) -> HostCapabilities {
        let mut merged = self.media.clone();
        merged.tools = self.tools;
        merged
    }
}
