pub mod assist;
pub mod clipboard;
pub mod file_transfer;
pub mod port_mapping;
pub mod terminal;

use std::sync::Arc;

use linkpulse_proto::ToolCapabilities;

use crate::foundation::{BusinessRegistry, TransferSink};

pub use assist::AssistModule;
pub use clipboard::ClipboardModule;
pub use file_transfer::{FileTransferModule, TransferManager};
pub use port_mapping::PortMappingModule;
pub use terminal::TerminalModule;

/// Registers all compile-time LinkPulse host business modules into a [`BusinessRegistry`] and
/// returns the shared [`TransferSink`] backed by the exact same [`FileTransferModule::manager`]
/// instance so host clipboard file handoff and file transfer never fall back to
/// [`crate::foundation::NoopTransferSink`].
pub fn build_default_registry_and_sink() -> (BusinessRegistry, Arc<dyn TransferSink>) {
    let file_transfer = Arc::new(FileTransferModule::default());
    let sink: Arc<dyn TransferSink> = Arc::clone(&file_transfer.manager) as Arc<dyn TransferSink>;
    let mut registry = BusinessRegistry::new();
    registry.register(Arc::new(TerminalModule::default()));
    registry.register(Arc::new(PortMappingModule::default()));
    registry.register(Arc::new(ClipboardModule::default()));
    registry.register(file_transfer);
    (registry, sink)
}

/// Registers all compile-time LinkPulse host business modules into a [`BusinessRegistry`].
pub fn build_default_registry() -> BusinessRegistry {
    build_default_registry_and_sink().0
}

/// Returns the [`ToolCapabilities`] advertised by a host running [`build_default_registry`]
/// on the unified `:48191` TLS 1.3 + HTTP/2 bus listener.
pub const fn default_tool_capabilities() -> ToolCapabilities {
    ToolCapabilities {
        bus_tls_h2: true,
        terminal: true,
        port_mapping: true,
        clipboard_text: true,
        clipboard_files: true,
        file_transfer: true,
        drag_drop: true,
        host_send_float: true,
    }
}
