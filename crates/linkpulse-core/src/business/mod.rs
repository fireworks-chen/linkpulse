pub mod assist;
pub mod clipboard;
pub mod file_transfer;
pub mod port_mapping;
pub mod terminal;

use std::sync::Arc;

use crate::foundation::BusinessRegistry;

pub use assist::AssistModule;
pub use clipboard::ClipboardModule;
pub use file_transfer::{FileTransferModule, TransferManager};
pub use port_mapping::PortMappingModule;
pub use terminal::TerminalModule;

/// Registers all compile-time LinkPulse host business modules into a [`BusinessRegistry`].
pub fn build_default_registry() -> BusinessRegistry {
    let mut registry = BusinessRegistry::new();
    registry.register(Arc::new(TerminalModule::default()));
    registry.register(Arc::new(PortMappingModule::default()));
    registry.register(Arc::new(ClipboardModule::default()));
    registry.register(Arc::new(FileTransferModule::default()));
    registry
}
