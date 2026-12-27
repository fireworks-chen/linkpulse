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

/// Registers all compile-time LinkPulse host business modules into a [`BusinessRegistry`] bound
/// to the supplied shared [`TransferManager`], returning both the registry and the exact same
/// manager as an [`Arc<dyn TransferSink>`] so desktop and standalone host listeners never
/// construct two separate [`TransferManager`] instances (C11).
pub fn build_default_registry_with_manager(
    manager: Arc<TransferManager>,
) -> (BusinessRegistry, Arc<dyn TransferSink>) {
    let sink: Arc<dyn TransferSink> = Arc::clone(&manager) as Arc<dyn TransferSink>;
    let file_transfer = Arc::new(FileTransferModule::new(manager));
    let mut registry = BusinessRegistry::new();
    registry.register(Arc::new(TerminalModule::default()));
    registry.register(Arc::new(PortMappingModule::default()));
    registry.register(Arc::new(ClipboardModule::default()));
    registry.register(file_transfer);
    (registry, sink)
}

/// Registers all compile-time LinkPulse host business modules into a [`BusinessRegistry`] and
/// returns the shared [`TransferSink`] backed by the exact same [`FileTransferModule::manager`]
/// instance so host clipboard file handoff and file transfer never fall back to
/// [`crate::foundation::NoopTransferSink`].
pub fn build_default_registry_and_sink() -> (BusinessRegistry, Arc<dyn TransferSink>) {
    build_default_registry_with_manager(Arc::new(TransferManager::default()))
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

#[cfg(test)]
mod tests {
    use super::*;
    use linkpulse_proto::{
        BusStreamKind, ConflictPolicy, TransferDirection, TransferRequest, TransferSourceKind,
    };
    use uuid::Uuid;

    #[tokio::test]
    async fn c11_build_default_registry_with_manager_shares_exact_manager_and_keeps_compat() {
        let dir = std::env::temp_dir().join(format!("lp-biz-mod-c11-{}", Uuid::new_v4()));
        let manager = Arc::new(TransferManager::with_root(&dir));
        let (registry, sink) = build_default_registry_with_manager(Arc::clone(&manager));

        assert!(registry.get(BusStreamKind::Terminal).is_some());
        assert!(registry.get(BusStreamKind::Forward).is_some());
        assert!(registry.get(BusStreamKind::Clipboard).is_some());
        assert!(registry.get(BusStreamKind::Transfer).is_some());

        let tid = Uuid::new_v4();
        sink.enqueue(TransferRequest {
            transfer_id: tid,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            local_path: "c11-shared.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            conflict_policy: ConflictPolicy::Rename,
        })
        .await
        .expect("enqueue via returned TransferSink");
        assert!(
            manager.get_item(tid).is_some(),
            "returned TransferSink MUST back the exact shared Arc<TransferManager>"
        );

        // Backward-compatible constructors keep all four modules wired.
        let compat_reg = build_default_registry();
        assert!(compat_reg.get(BusStreamKind::Transfer).is_some());
        let (compat_reg_2, compat_sink) = build_default_registry_and_sink();
        assert!(compat_reg_2.get(BusStreamKind::Clipboard).is_some());
        compat_sink
            .enqueue(TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::ClipboardFile,
                local_path: "c11-compat.bin".to_string(),
                remote_dir: "clipboard".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .expect("compat sink enqueues via real TransferManager");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
