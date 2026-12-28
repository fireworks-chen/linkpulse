use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use linkpulse_core::business::build_default_registry;
use linkpulse_core::business::clipboard::{
    compute_text_sha256, derive_clipboard_file_transfer_id, ClipboardConfig, ClipboardModule,
    ClipboardSessionKey, MemoryClipboardBackend, DEFAULT_MAX_TEXT_BYTES,
};
use linkpulse_core::foundation::bus::{BusClient, BusServer, BusServerConfig};
use linkpulse_core::foundation::context::{
    BusStream, BusinessContext, BusinessModule, BusinessRegistry, TransferSink,
};
use linkpulse_core::foundation::tls::{generate_self_signed_identity, BusTlsServerConfig};
use linkpulse_core::foundation::{
    FoundationError, NoopTransferSink, SessionAuthDecision, SessionAuthRequest, SessionAuthority,
};
use linkpulse_core::{NoopRouteLease, PreparedRoute, RouteKind};
use linkpulse_proto::{
    BusFrame, BusStreamKind, CandidateType, ClipboardFileDescriptor, ClipboardMessage,
    ConnectionCandidate, HostCapabilities, SessionPermission, ToolPermission, TransferDirection,
    TransferItem, TransferRequest, TransferSourceKind, TransferState,
};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

#[derive(Debug, Default)]
struct RecordingTransferSink {
    requests: Mutex<Vec<TransferRequest>>,
}

impl RecordingTransferSink {
    fn recorded(&self) -> Vec<TransferRequest> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl TransferSink for RecordingTransferSink {
    async fn enqueue(&self, req: TransferRequest) -> Result<TransferItem, FoundationError> {
        self.requests.lock().unwrap().push(req.clone());
        Ok(TransferItem {
            transfer_id: req.transfer_id,
            direction: req.direction,
            source_kind: req.source_kind,
            file_name: req.local_path.clone(),
            local_path: req.local_path,
            remote_path: req.remote_dir,
            total_bytes: 0,
            transferred_bytes: 0,
            sha256: None,
            state: TransferState::Pending,
            conflict_policy: req.conflict_policy,
            error: None,
        })
    }
}

fn build_context_with_identity(
    peer_device_id: &str,
    peer_spki_sha256: &str,
    session_id: Uuid,
    tools: ToolPermission,
    transfer_sink: Arc<dyn TransferSink>,
) -> (Arc<BusinessContext>, watch::Sender<bool>) {
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (event_tx, _event_rx) = mpsc::channel(32);
    let ctx = Arc::new(BusinessContext {
        session_id,
        attempt_id: None,
        peer_device_id: peer_device_id.to_string(),
        peer_spki_sha256: peer_spki_sha256.to_string(),
        effective_permissions: SessionPermission {
            view: true,
            input: true,
            tools,
        },
        host_capabilities: HostCapabilities::default(),
        cancel_rx,
        event_tx,
        transfer_sink,
    });
    (ctx, cancel_tx)
}

fn build_context(
    peer_device_id: &str,
    tools: ToolPermission,
    transfer_sink: Arc<dyn TransferSink>,
) -> (Arc<BusinessContext>, watch::Sender<bool>) {
    build_context_with_identity(
        peer_device_id,
        &"0".repeat(64),
        Uuid::new_v4(),
        tools,
        transfer_sink,
    )
}

async fn wait_for_text(
    backend: &MemoryClipboardBackend,
    expected: &str,
    timeout: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if backend.current_text().as_deref() == Some(expected) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    backend.current_text().as_deref() == Some(expected)
}

#[tokio::test]
async fn bidirectional_text_sync_and_anti_loop_no_ping_pong() {
    let (mod_a, mem_a) = ClipboardModule::with_memory_backend("dev-a");
    let (mod_b, mem_b) = ClipboardModule::with_memory_backend("dev-b");
    let mod_a = Arc::new(mod_a);
    let mod_b = Arc::new(mod_b);

    let full_clip = ToolPermission {
        clipboard_read: true,
        clipboard_write: true,
        ..ToolPermission::none()
    };
    let (ctx_a, cancel_a) = build_context("dev-b", full_clip, Arc::new(NoopTransferSink));
    let (ctx_b, cancel_b) = build_context("dev-a", full_clip, Arc::new(NoopTransferSink));
    let (stream_a, stream_b) = BusStream::pair(BusStreamKind::Clipboard, 64);

    let task_a = tokio::spawn({
        let m = Arc::clone(&mod_a);
        async move { m.handle(ctx_a, stream_a).await }
    });
    let task_b = tokio::spawn({
        let m = Arc::clone(&mod_b);
        async move { m.handle(ctx_b, stream_b).await }
    });

    // 1. User copies on A -> syncs to B.
    let first_text = "hello from A — 双向剪贴板同步";
    mem_a.set_local_text(first_text);
    assert!(
        wait_for_text(&mem_b, first_text, Duration::from_secs(2)).await,
        "B should receive clipboard text copied on A"
    );

    // Wait multiple poll intervals to verify zero A->B->A ping-pong loop.
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(mem_b.write_count(), 1, "B should write once without loops");
    assert_eq!(
        mem_a.write_count(),
        0,
        "A must never receive its own text echoed back"
    );
    assert_eq!(
        mod_b.snapshot().last_text_sha256.as_deref(),
        Some(compute_text_sha256(first_text).as_str())
    );

    // 2. User copies on B -> syncs back to A.
    let second_text = "reply from B 🚀";
    mem_b.set_local_text(second_text);
    assert!(
        wait_for_text(&mem_a, second_text, Duration::from_secs(2)).await,
        "A should receive clipboard text copied on B"
    );

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(mem_a.write_count(), 1, "A should write once without loops");
    assert_eq!(
        mem_b.write_count(),
        1,
        "B must not be rewritten by an echo from A"
    );

    // 3. Legitimate re-copy of earlier text on A after B changed clipboard must still sync.
    mem_a.set_local_text(first_text);
    assert!(
        wait_for_text(&mem_b, first_text, Duration::from_secs(2)).await,
        "B should accept legitimate re-copy of earlier text after clipboard diverged"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(mem_b.write_count(), 2);
    assert_eq!(mem_a.write_count(), 1);

    let _ = cancel_a.send(true);
    let _ = cancel_b.send(true);
    assert!(matches!(task_a.await.unwrap(), Err(FoundationError::Revoked(_))));
    assert!(matches!(task_b.await.unwrap(), Err(FoundationError::Revoked(_))));
}

#[tokio::test]
async fn anti_loop_rejects_self_origin_duplicate_hash_replay_and_bad_sha256() {
    let (module, mem) = ClipboardModule::with_memory_backend("host-local");
    let module = Arc::new(module);
    let tools = ToolPermission {
        clipboard_read: false,
        clipboard_write: true,
        ..ToolPermission::none()
    };
    let (ctx, _cancel_tx) = build_context("ctrl-peer", tools, Arc::new(NoopTransferSink));
    let (mut peer, host_stream) = BusStream::pair(BusStreamKind::Clipboard, 32);

    let task = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx, host_stream).await }
    });

    // 1. Self-origin frame must be rejected by anti-loop guard.
    let text1 = "self loop payload";
    peer.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
        origin_device_id: "host-local".to_string(),
        seq: 1,
        sha256: compute_text_sha256(text1),
        text: text1.to_string(),
    }))
    .await
    .unwrap();
    let ack = tokio::time::timeout(Duration::from_secs(1), peer.recv())
        .await
        .unwrap();
    assert!(matches!(
        ack,
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 1,
            accepted: false,
            reason: Some(ref r),
        })) if r.contains("防回环")
    ));
    assert_eq!(mem.write_count(), 0);

    // 2. Tampered SHA-256 must be rejected.
    peer.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
        origin_device_id: "ctrl-peer".to_string(),
        seq: 2,
        sha256: "deadbeef".repeat(8),
        text: text1.to_string(),
    }))
    .await
    .unwrap();
    let ack = tokio::time::timeout(Duration::from_secs(1), peer.recv())
        .await
        .unwrap();
    assert!(matches!(
        ack,
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 2,
            accepted: false,
            reason: Some(ref r),
        })) if r.contains("SHA-256")
    ));
    assert_eq!(mem.write_count(), 0);

    // 3. Valid update from peer is accepted and written once.
    let hash1 = compute_text_sha256(text1);
    peer.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
        origin_device_id: "ctrl-peer".to_string(),
        seq: 3,
        sha256: hash1.clone(),
        text: text1.to_string(),
    }))
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 3,
            accepted: true,
            reason: None,
        }))
    ));
    assert_eq!(mem.current_text().as_deref(), Some(text1));
    assert_eq!(mem.write_count(), 1);

    // 4. Duplicate content hash is deduplicated without writing again.
    peer.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
        origin_device_id: "ctrl-peer".to_string(),
        seq: 4,
        sha256: hash1.clone(),
        text: text1.to_string(),
    }))
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 4,
            accepted: false,
            reason: Some(ref r),
        })) if r.contains("防回环")
    ));
    assert_eq!(mem.write_count(), 1);

    // 5. Move clipboard to text2, then replay stale (origin, seq=3, hash1) -> rejected!
    let text2 = "second distinct text";
    peer.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
        origin_device_id: "ctrl-peer".to_string(),
        seq: 5,
        sha256: compute_text_sha256(text2),
        text: text2.to_string(),
    }))
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 5,
            accepted: true,
            reason: None,
        }))
    ));
    assert_eq!(mem.write_count(), 2);

    peer.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
        origin_device_id: "ctrl-peer".to_string(),
        seq: 3,
        sha256: hash1,
        text: text1.to_string(),
    }))
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 3,
            accepted: false,
            reason: Some(ref r),
        })) if r.contains("防回环")
    ));
    assert_eq!(mem.write_count(), 2);
    assert_eq!(mem.current_text().as_deref(), Some(text2));

    drop(peer);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn clipboard_read_vs_write_unidirectional_permission_isolation() {
    // Case A: clipboard_read=true, clipboard_write=false
    // Must reject inbound writes with Ack{accepted:false}, while still pushing local reads.
    {
        let (module, mem) = ClipboardModule::with_memory_backend("host-ro");
        let module = Arc::new(module);
        let read_only = ToolPermission {
            clipboard_read: true,
            clipboard_write: false,
            ..ToolPermission::none()
        };
        let (ctx, _cancel_tx) = build_context("ctrl-1", read_only, Arc::new(NoopTransferSink));
        let (mut peer, host_stream) = BusStream::pair(BusStreamKind::Clipboard, 32);

        let task = tokio::spawn({
            let m = Arc::clone(&module);
            async move { m.handle(ctx, host_stream).await }
        });

        let incoming = "unauthorized write attempt";
        peer.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: "ctrl-1".to_string(),
            seq: 11,
            sha256: compute_text_sha256(incoming),
            text: incoming.to_string(),
        }))
        .await
        .unwrap();

        let ack = tokio::time::timeout(Duration::from_secs(1), peer.recv())
            .await
            .unwrap();
        assert!(matches!(
            ack,
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 11,
                accepted: false,
                reason: Some(ref r),
            })) if r.contains("clipboard_write")
        ));
        assert_eq!(mem.write_count(), 0);
        assert_eq!(mem.current_text(), None);

        // Local copy MUST be pushed outbound because clipboard_read is enabled.
        let local_copy = "allowed outbound read";
        mem.set_local_text(local_copy);
        let outbound = tokio::time::timeout(Duration::from_secs(1), peer.recv())
            .await
            .unwrap();
        match outbound {
            Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
                origin_device_id,
                sha256,
                text,
                ..
            })) => {
                assert_eq!(origin_device_id, "host-ro");
                assert_eq!(text, local_copy);
                assert_eq!(sha256, compute_text_sha256(local_copy));
            }
            other => panic!("expected outbound TextUpdate, got {other:?}"),
        }

        drop(peer);
        task.await.unwrap().unwrap();
    }

    // Case B: clipboard_read=false, clipboard_write=true
    // Must NEVER read local clipboard or push outbound, while accepting inbound writes.
    {
        let (module, mem) = ClipboardModule::with_memory_backend("host-wo");
        let module = Arc::new(module);
        mem.set_local_text("host-private-secret");
        let write_only = ToolPermission {
            clipboard_read: false,
            clipboard_write: true,
            ..ToolPermission::none()
        };
        let (ctx, _cancel_tx) = build_context("ctrl-2", write_only, Arc::new(NoopTransferSink));
        let (mut peer, host_stream) = BusStream::pair(BusStreamKind::Clipboard, 32);

        let task = tokio::spawn({
            let m = Arc::clone(&module);
            async move { m.handle(ctx, host_stream).await }
        });

        // Wait several poll cycles -> zero reads, zero outbound frames.
        assert!(
            tokio::time::timeout(Duration::from_millis(120), peer.recv())
                .await
                .is_err(),
            "clipboard_read=false must never push local clipboard outbound"
        );
        assert_eq!(
            mem.read_count(),
            0,
            "clipboard_read=false must never call backend.read_text()"
        );

        // Inbound write MUST succeed.
        let remote_text = "authorized write from controller";
        peer.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: "ctrl-2".to_string(),
            seq: 21,
            sha256: compute_text_sha256(remote_text),
            text: remote_text.to_string(),
        }))
        .await
        .unwrap();

        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 21,
                accepted: true,
                reason: None,
            }))
        ));
        assert_eq!(mem.current_text().as_deref(), Some(remote_text));
        assert_eq!(mem.write_count(), 1);
        assert_eq!(mem.read_count(), 0);

        drop(peer);
        task.await.unwrap().unwrap();
    }

    // Case C: neither clipboard_read nor clipboard_write -> fail closed immediately.
    {
        let (module, _mem) = ClipboardModule::with_memory_backend("host-none");
        let (ctx, _cancel_tx) =
            build_context("ctrl-3", ToolPermission::none(), Arc::new(NoopTransferSink));
        let (_peer, host_stream) = BusStream::pair(BusStreamKind::Clipboard, 8);
        let res = module.handle(ctx, host_stream).await;
        assert!(matches!(res, Err(FoundationError::Unauthorized(_))));
    }
}

#[tokio::test]
async fn oversized_text_rejected_at_default_1mib_limit_and_outbound_cap() {
    assert_eq!(DEFAULT_MAX_TEXT_BYTES, 1024 * 1024);

    let mem = Arc::new(MemoryClipboardBackend::new());
    let module = Arc::new(ClipboardModule::new(
        Arc::clone(&mem) as _,
        ClipboardConfig::default()
            .with_device_id("host-oom-guard")
            .with_poll_interval(Duration::from_millis(15)),
    ));
    let full_clip = ToolPermission {
        clipboard_read: true,
        clipboard_write: true,
        ..ToolPermission::none()
    };
    let (ctx, _cancel_tx) = build_context("ctrl-oom", full_clip, Arc::new(NoopTransferSink));
    let (mut peer, host_stream) = BusStream::pair(BusStreamKind::Clipboard, 16);

    let task = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx, host_stream).await }
    });

    // 1. Exact 1 MiB payload is accepted.
    let exact_1mib = "a".repeat(DEFAULT_MAX_TEXT_BYTES);
    peer.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
        origin_device_id: "ctrl-oom".to_string(),
        seq: 1,
        sha256: compute_text_sha256(&exact_1mib),
        text: exact_1mib.clone(),
    }))
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), peer.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 1,
            accepted: true,
            reason: None,
        }))
    ));
    assert_eq!(mem.write_count(), 1);
    assert_eq!(mem.current_text().as_ref().map(String::len), Some(DEFAULT_MAX_TEXT_BYTES));

    // 2. 1 MiB + 1 byte payload is rejected with explicit reason and NOT written.
    let over_1mib = "b".repeat(DEFAULT_MAX_TEXT_BYTES + 1);
    peer.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
        origin_device_id: "ctrl-oom".to_string(),
        seq: 2,
        sha256: compute_text_sha256(&over_1mib),
        text: over_1mib,
    }))
    .await
    .unwrap();
    let ack = tokio::time::timeout(Duration::from_secs(2), peer.recv())
        .await
        .unwrap();
    assert!(matches!(
        ack,
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 2,
            accepted: false,
            reason: Some(ref r),
        })) if r.contains("上限")
    ));
    assert_eq!(
        mem.write_count(),
        1,
        "oversized inbound text must not write to clipboard"
    );

    // 3. Oversized local text must not be pushed outbound either.
    mem.set_local_text("c".repeat(DEFAULT_MAX_TEXT_BYTES + 16));
    assert!(
        tokio::time::timeout(Duration::from_millis(100), peer.recv())
            .await
            .is_err(),
        "oversized local clipboard text must not be pushed over bus"
    );

    // 4. Subsequent normal-sized local text resumes outbound push normally.
    mem.set_local_text("small-again");
    let frame = tokio::time::timeout(Duration::from_secs(1), peer.recv())
        .await
        .unwrap();
    assert!(matches!(
        frame,
        Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate { ref text, .. }))
            if text == "small-again"
    ));

    drop(peer);
    task.await.unwrap().unwrap();

    // 5. Custom small byte limit enforces UTF-8 byte count (not char count).
    let mem_utf8 = Arc::new(MemoryClipboardBackend::new());
    let mod_utf8 = Arc::new(ClipboardModule::new(
        Arc::clone(&mem_utf8) as _,
        ClipboardConfig::default()
            .with_device_id("host-utf8-cap")
            .with_max_text_bytes(10)
            .with_poll_interval(Duration::from_millis(15)),
    ));
    let (ctx_utf8, _c_utf8) = build_context("ctrl-utf8", full_clip, Arc::new(NoopTransferSink));
    let (mut peer_utf8, host_utf8) = BusStream::pair(BusStreamKind::Clipboard, 16);
    let task_utf8 = tokio::spawn({
        let m = Arc::clone(&mod_utf8);
        async move { m.handle(ctx_utf8, host_utf8).await }
    });

    // 4 CJK characters = 12 UTF-8 bytes (> 10 byte limit) -> rejected.
    let four_cjk = "你好世界";
    assert_eq!(four_cjk.chars().count(), 4);
    assert_eq!(four_cjk.len(), 12);
    peer_utf8
        .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: "ctrl-utf8".to_string(),
            seq: 1,
            sha256: compute_text_sha256(four_cjk),
            text: four_cjk.to_string(),
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer_utf8.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 1,
            accepted: false,
            reason: Some(ref r),
        })) if r.contains("上限")
    ));
    assert_eq!(mem_utf8.write_count(), 0);

    drop(peer_utf8);
    task_utf8.await.unwrap().unwrap();
}

#[tokio::test]
async fn runtime_one_click_toggle_silences_reads_and_writes_then_resumes() {
    let mem = Arc::new(MemoryClipboardBackend::new());
    let module = Arc::new(ClipboardModule::new(
        Arc::clone(&mem) as _,
        ClipboardConfig::default()
            .with_device_id("host-toggle")
            .with_poll_interval(Duration::from_millis(15))
            .with_enabled(false),
    ));
    let full_clip = ToolPermission {
        clipboard_read: true,
        clipboard_write: true,
        ..ToolPermission::none()
    };
    let (ctx, _cancel_tx) = build_context("ctrl-toggle", full_clip, Arc::new(NoopTransferSink));
    let (mut peer, host_stream) = BusStream::pair(BusStreamKind::Clipboard, 32);

    let task = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx, host_stream).await }
    });

    // While paused/disabled: local clipboard changes must NOT trigger any read or outbound frame.
    mem.set_local_text("local-while-disabled");
    assert!(
        tokio::time::timeout(Duration::from_millis(120), peer.recv())
            .await
            .is_err(),
        "disabled clipboard must remain completely silent outbound"
    );
    assert_eq!(mem.read_count(), 0, "disabled clipboard must not read backend");
    assert!(!module.is_enabled());
    assert!(!module.snapshot().enabled);

    // While disabled: inbound TextUpdate must be rejected without writing to backend.
    let incoming = "remote-while-disabled";
    peer.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
        origin_device_id: "ctrl-toggle".to_string(),
        seq: 1,
        sha256: compute_text_sha256(incoming),
        text: incoming.to_string(),
    }))
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 1,
            accepted: false,
            reason: Some(_),
        }))
    ));
    assert_eq!(mem.write_count(), 0, "disabled clipboard must not write backend");
    assert_eq!(mem.current_text().as_deref(), Some("local-while-disabled"));

    // Flip runtime one-click switch ON -> local text syncs outbound & remote writes succeed.
    module.set_enabled(true);
    assert!(module.is_enabled());

    let pushed = tokio::time::timeout(Duration::from_secs(1), peer.recv())
        .await
        .unwrap();
    assert!(matches!(
        pushed,
        Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate { ref text, .. }))
            if text == "local-while-disabled"
    ));
    assert!(mem.read_count() >= 1);

    let remote_after_resume = "remote-after-resume";
    peer.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
        origin_device_id: "ctrl-toggle".to_string(),
        seq: 2,
        sha256: compute_text_sha256(remote_after_resume),
        text: remote_after_resume.to_string(),
    }))
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 2,
            accepted: true,
            reason: None,
        }))
    ));
    assert_eq!(mem.write_count(), 1);
    assert_eq!(mem.current_text().as_deref(), Some(remote_after_resume));

    // Flip OFF again mid-session -> immediately stops reading & writing again.
    module.set_enabled(false);
    tokio::time::sleep(Duration::from_millis(30)).await;
    mem.reset_counters();
    mem.set_local_text("local-after-second-pause");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), peer.recv())
            .await
            .is_err()
    );
    assert_eq!(mem.read_count(), 0);
    assert_eq!(mem.write_count(), 0);

    drop(peer);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn file_clipboard_offer_and_request_handoff_to_transfer_sink() {
    let desc1 = ClipboardFileDescriptor {
        id: "clip-f1".to_string(),
        name: "design-spec.pdf".to_string(),
        size_bytes: 4096,
        is_dir: false,
        sha256: Some("11".repeat(32)),
    };
    let desc2 = ClipboardFileDescriptor {
        id: "clip-f2".to_string(),
        name: "assets.zip".to_string(),
        size_bytes: 8192,
        is_dir: false,
        sha256: None,
    };

    // Part A: Remote FileOffer -> FileRequest denied without file_upload, accepted with file_upload.
    {
        let sink = Arc::new(RecordingTransferSink::default());
        let (module, _mem) = ClipboardModule::with_memory_backend("host-files");
        let module = Arc::new(module);

        // Session 1: clipboard_write=true + file_download=true, but file_upload=false.
        let no_upload_perms = ToolPermission {
            clipboard_read: true,
            clipboard_write: true,
            file_download: true,
            file_upload: false,
            ..ToolPermission::none()
        };
        let (ctx1, _cancel1) =
            build_context("ctrl-files", no_upload_perms, Arc::clone(&sink) as _);
        let ctx1_spki = ctx1.peer_spki_sha256.clone();
        let ctx1_sid = ctx1.session_id;
        let (mut peer1, host_stream1) = BusStream::pair(BusStreamKind::Clipboard, 32);
        let task1 = tokio::spawn({
            let m = Arc::clone(&module);
            let c = Arc::clone(&ctx1);
            async move { m.handle(c, host_stream1).await }
        });

        // Reject unsafe path traversal descriptor name.
        peer1
            .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                origin_device_id: "ctrl-files".to_string(),
                seq: 1,
                files: vec![ClipboardFileDescriptor {
                    id: "bad".to_string(),
                    name: "../secret.txt".to_string(),
                    size_bytes: 12,
                    is_dir: false,
                    sha256: None,
                }],
            }))
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer1.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 1,
                accepted: false,
                reason: Some(_),
            }))
        ));
        assert!(module.pending_remote_files().is_empty());

        // Duplicate descriptor IDs in FileOffer are rejected.
        peer1
            .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                origin_device_id: "ctrl-files".to_string(),
                seq: 10,
                files: vec![desc1.clone(), desc1.clone()],
            }))
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer1.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 10,
                accepted: false,
                reason: Some(ref r),
            })) if r.contains("重复")
        ));

        // Valid FileOffer records descriptors in session-scoped snapshot.
        peer1
            .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                origin_device_id: "ctrl-files".to_string(),
                seq: 2,
                files: vec![desc1.clone(), desc2.clone()],
            }))
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer1.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 2,
                accepted: true,
                reason: None,
            }))
        ));
        assert_eq!(
            module.pending_remote_files_for_session(&ctx1_spki, ctx1_sid),
            vec![desc1.clone(), desc2.clone()]
        );
        assert_eq!(module.snapshot().pending_files.len(), 2);

        // FileRequest for remote-offered descriptors requires file_upload -> denied here.
        peer1
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: Uuid::new_v4(),
                descriptor_ids: vec!["clip-f1".to_string()],
            }))
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer1.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                accepted: false,
                reason: Some(ref r),
                ..
            })) if r.contains("file_upload")
        ));
        assert!(sink.recorded().is_empty());

        // Local pull helper (`enqueue_remote_file_request`) with Download direction on the SAME
        // authenticated session checks file_download -> allowed!
        let pull_tid = Uuid::new_v4();
        let pulled = module
            .enqueue_remote_file_request(
                &ctx1,
                pull_tid,
                &["clip-f1".to_string()],
                Some("Downloads/Clipboard"),
                TransferDirection::Download,
            )
            .await
            .unwrap();
        assert_eq!(pulled.len(), 1);
        assert_eq!(pulled[0].transfer_id, pull_tid);
        assert_eq!(pulled[0].source_kind, TransferSourceKind::ClipboardFile);
        assert_eq!(pulled[0].direction, TransferDirection::Download);
        assert_eq!(pulled[0].remote_path, "Downloads/Clipboard");

        drop(peer1);
        task1.await.unwrap().unwrap();
        // Disconnect must immediately purge session 1's remote offers!
        assert!(module
            .pending_remote_files_for_session(&ctx1_spki, ctx1_sid)
            .is_empty());
        assert_eq!(module.active_session_count(), 0);

        // Session 2: with file_upload=true, must re-offer in its own session (cannot reuse purged session 1 offers).
        let sink2 = Arc::new(RecordingTransferSink::default());
        let upload_perms = ToolPermission {
            clipboard_read: true,
            clipboard_write: true,
            file_upload: true,
            file_download: false,
            ..ToolPermission::none()
        };
        let (ctx2, _cancel2) = build_context("ctrl-files", upload_perms, Arc::clone(&sink2) as _);
        let (mut peer2, host_stream2) = BusStream::pair(BusStreamKind::Clipboard, 32);
        let task2 = tokio::spawn({
            let m = Arc::clone(&module);
            async move { m.handle(ctx2, host_stream2).await }
        });

        // Session 2 CANNOT request session 1's purged `clip-f1` before offering its own!
        peer2
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: Uuid::new_v4(),
                descriptor_ids: vec!["clip-f1".to_string()],
            }))
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer2.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                accepted: false,
                reason: Some(_),
                ..
            }))
        ));
        assert!(sink2.recorded().is_empty());

        // Session 2 sends its own FileOffer.
        peer2
            .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
                origin_device_id: "ctrl-files".to_string(),
                seq: 2,
                files: vec![desc1.clone(), desc2.clone()],
            }))
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer2.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 2,
                accepted: true,
                reason: None,
            }))
        ));

        // Unknown descriptor rejected atomically without enqueuing anything.
        peer2
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: Uuid::new_v4(),
                descriptor_ids: vec!["clip-f1".to_string(), "does-not-exist".to_string()],
            }))
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer2.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                accepted: false,
                reason: Some(_),
                ..
            }))
        ));
        assert!(sink2.recorded().is_empty());

        // Duplicate descriptor IDs in FileRequest rejected atomically.
        peer2
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: Uuid::new_v4(),
                descriptor_ids: vec!["clip-f1".to_string(), "clip-f1".to_string()],
            }))
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer2.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                accepted: false,
                reason: Some(ref r),
                ..
            })) if r.contains("重复")
        ));
        assert!(sink2.recorded().is_empty());

        // Disabled toggle also blocks FileRequest without touching TransferSink.
        module.set_enabled(false);
        peer2
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: Uuid::new_v4(),
                descriptor_ids: vec!["clip-f1".to_string()],
            }))
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer2.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                accepted: false,
                reason: Some(ref r),
                ..
            })) if r.contains("关闭")
        ));
        assert!(sink2.recorded().is_empty());
        module.set_enabled(true);

        // Valid FileRequest hands off both descriptors to TransferSink with ClipboardFile source kind.
        let req_transfer_id = Uuid::new_v4();
        peer2
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: req_transfer_id,
                descriptor_ids: vec!["clip-f1".to_string(), "clip-f2".to_string()],
            }))
            .await
            .unwrap();
        let expected_req_seq = ClipboardMessage::file_request_ack_seq(req_transfer_id);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer2.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq,
                accepted: true,
                reason: None,
            })) if seq == expected_req_seq
        ));

        let recorded = sink2.recorded();
        assert_eq!(recorded.len(), 2);
        assert_eq!(recorded[0].transfer_id, req_transfer_id);
        assert_eq!(recorded[0].source_kind, TransferSourceKind::ClipboardFile);
        assert_eq!(recorded[0].direction, TransferDirection::Upload);
        assert_eq!(recorded[0].local_path, "design-spec.pdf");
        assert_eq!(
            recorded[1].transfer_id,
            derive_clipboard_file_transfer_id(req_transfer_id, 1)
        );
        assert_eq!(recorded[1].source_kind, TransferSourceKind::ClipboardFile);
        assert_eq!(recorded[1].direction, TransferDirection::Upload);
        assert_eq!(recorded[1].local_path, "assets.zip");

        drop(peer2);
        task2.await.unwrap().unwrap();
    }

    // Part B: Host local file offer scoped per session -> peer FileRequest requires file_download and owner match.
    {
        let sink = Arc::new(RecordingTransferSink::default());
        let (module, _mem) = ClipboardModule::with_memory_backend("host-local-offer");
        let module = Arc::new(module);

        let local_desc = ClipboardFileDescriptor {
            id: "host-f1".to_string(),
            name: "build-artifact.tar.gz".to_string(),
            size_bytes: 65536,
            is_dir: false,
            sha256: Some("aa".repeat(32)),
        };

        // Denied when file_download=false (even if file_upload=true and owner matches).
        let (ctx_denied, _c1) = build_context(
            "ctrl-dl",
            ToolPermission {
                clipboard_read: true,
                clipboard_write: true,
                file_upload: true,
                file_download: false,
                ..ToolPermission::none()
            },
            Arc::clone(&sink) as _,
        );
        let owner_denied = ClipboardSessionKey::from_context(&ctx_denied);
        let offer_msg = module
            .build_local_file_offer(
                &owner_denied,
                vec![(local_desc.clone(), "/var/tmp/build-artifact.tar.gz".to_string())],
            )
            .unwrap();
        assert!(matches!(
            offer_msg,
            ClipboardMessage::FileOffer {
                ref origin_device_id,
                seq: 1,
                ref files,
            } if origin_device_id == "host-local-offer" && files.len() == 1
        ));
        assert_eq!(
            module.local_offered_files_for_session(
                &owner_denied.peer_spki_sha256,
                owner_denied.session_id
            ),
            vec![local_desc.clone()]
        );

        let (mut peer_denied, host_denied) = BusStream::pair(BusStreamKind::Clipboard, 16);
        let task_denied = tokio::spawn({
            let m = Arc::clone(&module);
            async move { m.handle(ctx_denied, host_denied).await }
        });
        peer_denied
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: Uuid::new_v4(),
                descriptor_ids: vec!["host-f1".to_string()],
            }))
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer_denied.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                accepted: false,
                reason: Some(ref r),
                ..
            })) if r.contains("file_download")
        ));
        assert!(sink.recorded().is_empty());
        drop(peer_denied);
        task_denied.await.unwrap().unwrap();

        // Allowed when file_download=true and offer is scoped to that exact session.
        let (ctx_ok, _c2) = build_context(
            "ctrl-dl",
            ToolPermission {
                clipboard_read: true,
                clipboard_write: true,
                file_upload: false,
                file_download: true,
                ..ToolPermission::none()
            },
            Arc::clone(&sink) as _,
        );
        let owner_ok = ClipboardSessionKey::from_context(&ctx_ok);
        module
            .register_local_file_offer(
                &owner_ok,
                local_desc.clone(),
                "/var/tmp/build-artifact.tar.gz",
            )
            .unwrap();
        let (mut peer_ok, host_ok) = BusStream::pair(BusStreamKind::Clipboard, 16);
        let task_ok = tokio::spawn({
            let m = Arc::clone(&module);
            async move { m.handle(ctx_ok, host_ok).await }
        });
        let dl_transfer_id = Uuid::new_v4();
        peer_ok
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: dl_transfer_id,
                descriptor_ids: vec!["host-f1".to_string()],
            }))
            .await
            .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer_ok.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                accepted: true,
                reason: None,
                ..
            }))
        ));

        let recorded = sink.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].transfer_id, dl_transfer_id);
        assert_eq!(recorded[0].direction, TransferDirection::Download);
        assert_eq!(recorded[0].source_kind, TransferSourceKind::ClipboardFile);
        assert_eq!(recorded[0].local_path, "/var/tmp/build-artifact.tar.gz");

        drop(peer_ok);
        task_ok.await.unwrap().unwrap();
    }

    // Part C: Sink failure (NoopTransferSink) returns Ack{accepted:false} without killing stream.
    {
        let (module, _mem) = ClipboardModule::with_memory_backend("host-noop-sink");
        let module = Arc::new(module);
        let (ctx, _cancel) = build_context(
            "ctrl-noop",
            ToolPermission {
                clipboard_read: true,
                clipboard_write: true,
                file_upload: true,
                file_download: true,
                ..ToolPermission::none()
            },
            Arc::new(NoopTransferSink),
        );
        let (mut peer, host_stream) = BusStream::pair(BusStreamKind::Clipboard, 16);
        let task = tokio::spawn({
            let m = Arc::clone(&module);
            async move { m.handle(ctx, host_stream).await }
        });

        peer.send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
            origin_device_id: "ctrl-noop".to_string(),
            seq: 1,
            files: vec![desc1.clone()],
        }))
        .await
        .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 1,
                accepted: true,
                ..
            }))
        ));

        let fail_tid = Uuid::new_v4();
        let expected_fail_seq = ClipboardMessage::file_request_ack_seq(fail_tid);
        peer.send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
            transfer_id: fail_tid,
            descriptor_ids: vec![desc1.id.clone()],
        }))
        .await
        .unwrap();
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), peer.recv())
                .await
                .unwrap(),
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq,
                accepted: false,
                reason: Some(ref r),
            })) if seq == expected_fail_seq && r.contains("转交文件传输队列失败")
        ));

        drop(peer);
        task.await.unwrap().unwrap();
    }
}

struct AllowAllClipboardAuthority {
    perms: SessionPermission,
}

#[async_trait]
impl SessionAuthority for AllowAllClipboardAuthority {
    async fn authorize(
        &self,
        req: SessionAuthRequest,
    ) -> Result<SessionAuthDecision, FoundationError> {
        let effective = req.requested_permissions.intersect(&self.perms);
        Ok(SessionAuthDecision {
            allowed: effective.view,
            effective_permissions: effective,
            reason: "ok".to_string(),
        })
    }

    async fn revoke(&self, _spki_sha256: &str, _reason: &str) -> Result<(), FoundationError> {
        Ok(())
    }
}

fn loopback_route(addr: SocketAddr) -> PreparedRoute {
    PreparedRoute {
        dial_host: addr.ip().to_string(),
        stream_http_port: 48189,
        stream_https_port: 48184,
        lan_ctrl_port: addr.port(),
        kind: RouteKind::LanDirect,
        is_remote: false,
        mtu_packet_size: 1392,
        candidate: ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: addr.to_string(),
            priority: 100,
        },
        transport_name: "lan-direct-clipboard-test",
        lease: Box::new(NoopRouteLease),
    }
}

#[tokio::test]
async fn bus_server_h2_end_to_end_and_default_registry_compatibility() {
    // 1. Default registry registers ClipboardModule without panicking in headless envs.
    let default_reg = build_default_registry();
    assert!(default_reg.contains(BusStreamKind::Clipboard));
    assert_eq!(ClipboardModule::default().stream_kind(), BusStreamKind::Clipboard);

    // 2. End-to-end TLS 1.3 + HTTP/2 BusServer -> BusClient Clipboard stream test.
    let host_id =
        generate_self_signed_identity("host-clip-bus", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-clip-bus", &["localhost", "127.0.0.1"]).unwrap();

    let (clip_mod, host_mem) = ClipboardModule::with_memory_backend("host-clip-bus");
    let sink = Arc::new(RecordingTransferSink::default());

    let mut registry = BusinessRegistry::new();
    registry.register(Arc::new(clip_mod));

    let full_perms = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission {
            clipboard_read: true,
            clipboard_write: true,
            file_upload: true,
            file_download: true,
            ..ToolPermission::none()
        },
    };

    let server_cfg = BusServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        tls: BusTlsServerConfig {
            identity: host_id.clone(),
            require_client_auth: true,
        },
    };
    let handle = BusServer::new(server_cfg, Arc::new(registry))
        .with_authority(Arc::new(AllowAllClipboardAuthority { perms: full_perms }))
        .with_transfer_sink(Arc::clone(&sink) as _)
        .start()
        .await
        .unwrap();

    let route = loopback_route(handle.local_addr());
    let client = BusClient::connect_pinned(&route, &client_id, &host_id.spki_sha256)
        .await
        .unwrap();
    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut control, Uuid::new_v4(), None, full_perms)
        .await
        .unwrap();

    let mut clip_stream = client.open_stream(BusStreamKind::Clipboard).await.unwrap();

    // Controller -> Host text update over real TLS 1.3 + HTTP/2 bus.
    let msg_text = "e2e clipboard text over :48191";
    clip_stream
        .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: "ctrl-clip-bus".to_string(),
            seq: 1,
            sha256: compute_text_sha256(msg_text),
            text: msg_text.to_string(),
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clip_stream.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 1,
            accepted: true,
            reason: None,
        }))
    ));
    assert_eq!(host_mem.current_text().as_deref(), Some(msg_text));

    // Host -> Controller local clipboard copy pushed back over HTTP/2 stream.
    let host_reply = "host copied text over :48191";
    host_mem.set_local_text(host_reply);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clip_stream.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            ref origin_device_id,
            ref text,
            ..
        })) if origin_device_id == "host-clip-bus" && text == host_reply
    ));

    // FileOffer -> FileRequest over real bus hands off to TransferSink.
    let file_desc = ClipboardFileDescriptor {
        id: "bus-f1".to_string(),
        name: "photo.png".to_string(),
        size_bytes: 2048,
        is_dir: false,
        sha256: None,
    };
    clip_stream
        .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
            origin_device_id: "ctrl-clip-bus".to_string(),
            seq: 2,
            files: vec![file_desc],
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clip_stream.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 2,
            accepted: true,
            reason: None,
        }))
    ));

    let tid = Uuid::new_v4();
    clip_stream
        .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
            transfer_id: tid,
            descriptor_ids: vec!["bus-f1".to_string()],
        }))
        .await
        .unwrap();
    let expected_tid_seq = ClipboardMessage::file_request_ack_seq(tid);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clip_stream.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        })) if seq == expected_tid_seq
    ));
    let enqueued = sink.recorded();
    assert_eq!(enqueued.len(), 1);
    assert_eq!(enqueued[0].transfer_id, tid);
    assert_eq!(enqueued[0].source_kind, TransferSourceKind::ClipboardFile);
    assert_eq!(enqueued[0].local_path, "photo.png");

    // Revoking client SPKI immediately tears down the live Clipboard stream.
    let revoked_count = handle
        .revoke_spki(&client_id.spki_sha256, "clipboard-e2e-revoke")
        .await
        .unwrap();
    assert_eq!(revoked_count, 1);
    let closed = tokio::time::timeout(Duration::from_secs(2), clip_stream.recv())
        .await
        .expect("clipboard stream should close promptly after revoke");
    assert!(closed.is_none());

    handle.shutdown();
}

#[tokio::test]
async fn cross_peer_offer_and_anti_loop_isolation_plus_revocation_purge() {
    let sink_a = Arc::new(RecordingTransferSink::default());
    let sink_b = Arc::new(RecordingTransferSink::default());
    let (module, mem) = ClipboardModule::with_memory_backend("host-isolated");
    let module = Arc::new(module);

    let all_tools = ToolPermission {
        clipboard_read: true,
        clipboard_write: true,
        file_upload: true,
        file_download: true,
        ..ToolPermission::none()
    };

    let spki_a = "a".repeat(64);
    let spki_b = "b".repeat(64);
    let sid_a = Uuid::new_v4();
    let sid_b = Uuid::new_v4();
    let (ctx_a, cancel_a) =
        build_context_with_identity("peer-a", &spki_a, sid_a, all_tools, Arc::clone(&sink_a) as _);
    let (ctx_b, _cancel_b) =
        build_context_with_identity("peer-b", &spki_b, sid_b, all_tools, Arc::clone(&sink_b) as _);

    let owner_a = ClipboardSessionKey::from_context(&ctx_a);
    let local_for_a = ClipboardFileDescriptor {
        id: "host-secret-for-a".to_string(),
        name: "peer_a_only.zip".to_string(),
        size_bytes: 1024,
        is_dir: false,
        sha256: None,
    };
    module
        .register_local_file_offer(&owner_a, local_for_a.clone(), "/tmp/peer_a_only.zip")
        .unwrap();

    let (mut peer_a, host_stream_a) = BusStream::pair(BusStreamKind::Clipboard, 32);
    let (mut peer_b, host_stream_b) = BusStream::pair(BusStreamKind::Clipboard, 32);

    let task_a = tokio::spawn({
        let m = Arc::clone(&module);
        let c = Arc::clone(&ctx_a);
        async move { m.handle(c, host_stream_a).await }
    });
    let task_b = tokio::spawn({
        let m = Arc::clone(&module);
        let c = Arc::clone(&ctx_b);
        async move { m.handle(c, host_stream_b).await }
    });

    // 1. Peer A offers a remote file descriptor `desc-from-a`.
    let desc_a = ClipboardFileDescriptor {
        id: "desc-from-a".to_string(),
        name: "from_a.txt".to_string(),
        size_bytes: 128,
        is_dir: false,
        sha256: None,
    };
    peer_a
        .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
            origin_device_id: "peer-a".to_string(),
            seq: 1,
            files: vec![desc_a.clone()],
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer_a.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 1,
            accepted: true,
            reason: None,
        }))
    ));
    assert_eq!(module.active_session_count(), 2);
    assert_eq!(
        module.pending_remote_files_for_session(&spki_a, sid_a),
        vec![desc_a.clone()]
    );
    assert!(module
        .pending_remote_files_for_session(&spki_b, sid_b)
        .is_empty());

    // 2. Peer B CANNOT request Peer A's remote offer (`desc-from-a`) OR local offer (`host-secret-for-a`)!
    for stolen_id in ["desc-from-a", "host-secret-for-a"] {
        peer_b
            .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
                transfer_id: Uuid::new_v4(),
                descriptor_ids: vec![stolen_id.to_string()],
            }))
            .await
            .unwrap();
        assert!(
            matches!(
                tokio::time::timeout(Duration::from_secs(1), peer_b.recv())
                    .await
                    .unwrap(),
                Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                    accepted: false,
                    reason: Some(_),
                    ..
                }))
            ),
            "Peer B must NOT access Peer A's clipboard descriptor `{stolen_id}`"
        );
    }
    assert!(sink_b.recorded().is_empty());

    // `enqueue_remote_file_request` with Peer B's context MUST also reject Peer A's descriptor.
    let cross_enqueue = module
        .enqueue_remote_file_request(
            &ctx_b,
            Uuid::new_v4(),
            &["desc-from-a".to_string()],
            None,
            TransferDirection::Download,
        )
        .await;
    assert!(cross_enqueue.is_err());

    // Peer A CAN still legitimately request its own local offer.
    let legit_tid = Uuid::new_v4();
    peer_a
        .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
            transfer_id: legit_tid,
            descriptor_ids: vec!["host-secret-for-a".to_string()],
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer_a.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            accepted: true,
            reason: None,
            ..
        }))
    ));
    assert_eq!(sink_a.recorded().len(), 1);
    assert_eq!(sink_a.recorded()[0].transfer_id, legit_tid);

    // 3. Anti-loop state is scoped per session: Peer A writing `shared-text` must NOT suppress
    //    Peer B's independent anti-loop guard from accepting or tracking its own state.
    let shared_text = "isolated-anti-loop-payload";
    let shared_hash = compute_text_sha256(shared_text);
    peer_a
        .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: "peer-a".to_string(),
            seq: 10,
            sha256: shared_hash.clone(),
            text: shared_text.to_string(),
        }))
        .await
        .unwrap();
    loop {
        match tokio::time::timeout(Duration::from_secs(1), peer_a.recv())
            .await
            .unwrap()
        {
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 10,
                accepted: true,
                ..
            })) => break,
            Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate { .. })) => continue,
            other => panic!("expected Ack(seq=10) on peer_a, got {other:?}"),
        }
    }
    assert_eq!(
        module
            .snapshot_for_session(&spki_a, sid_a)
            .last_text_sha256
            .as_deref(),
        Some(shared_hash.as_str())
    );
    // Peer B's own TextUpdate with the same content is evaluated against Peer B's own guard (not A's).
    peer_b
        .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: "peer-b".to_string(),
            seq: 1,
            sha256: shared_hash.clone(),
            text: shared_text.to_string(),
        }))
        .await
        .unwrap();
    // Wait for Ack on peer_b (draining any outbound poll TextUpdate first).
    let mut b_ack_accepted = None;
    for _ in 0..4 {
        match tokio::time::timeout(Duration::from_secs(1), peer_b.recv())
            .await
            .unwrap()
        {
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                seq: 1, accepted, ..
            })) => {
                b_ack_accepted = Some(accepted);
                break;
            }
            Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate { .. })) => continue,
            other => panic!("unexpected frame on peer_b: {other:?}"),
        }
    }
    assert!(b_ack_accepted.is_some());
    assert_eq!(mem.current_text().as_deref(), Some(shared_text));

    // 4. Revocation (`ctx.cancelled()`) IMMEDIATELY purges Peer A's offers & anti-loop state
    //    while keeping Peer B's session intact!
    cancel_a.send(true).unwrap();
    assert!(matches!(
        task_a.await.unwrap(),
        Err(FoundationError::Revoked(_))
    ));
    assert!(module
        .pending_remote_files_for_session(&spki_a, sid_a)
        .is_empty());
    assert!(module
        .local_offered_files_for_session(&spki_a, sid_a)
        .is_empty());
    assert_eq!(
        module.snapshot_for_session(&spki_a, sid_a).last_text_sha256,
        None
    );
    assert_eq!(module.active_session_count(), 1);

    // Same SPKI opening a new session_id must start with a clean slate (cannot access purged offers).
    let sid_a2 = Uuid::new_v4();
    let (ctx_a2, _cancel_a2) = build_context_with_identity(
        "peer-a",
        &spki_a,
        sid_a2,
        all_tools,
        Arc::clone(&sink_a) as _,
    );
    let (mut peer_a2, host_stream_a2) = BusStream::pair(BusStreamKind::Clipboard, 16);
    let task_a2 = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx_a2, host_stream_a2).await }
    });
    peer_a2
        .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
            transfer_id: Uuid::new_v4(),
            descriptor_ids: vec!["desc-from-a".to_string()],
        }))
        .await
        .unwrap();
    loop {
        match tokio::time::timeout(Duration::from_secs(1), peer_a2.recv())
            .await
            .unwrap()
        {
            Some(BusFrame::Clipboard(ClipboardMessage::Ack {
                accepted: false,
                ..
            })) => break,
            Some(BusFrame::Clipboard(ClipboardMessage::TextUpdate { .. })) => continue,
            other => panic!("expected rejected Ack for purged offer, got {other:?}"),
        }
    }

    drop(peer_a2);
    drop(peer_b);
    task_a2.await.unwrap().unwrap();
    task_b.await.unwrap().unwrap();
    assert_eq!(module.active_session_count(), 0);
}

#[tokio::test]
async fn c11_file_request_enqueues_with_authenticated_session_owner_on_transfer_manager() {
    use linkpulse_core::business::file_transfer::{TransferManager, TransferOwner};

    let tmp_root = std::env::temp_dir().join(format!("lp-c11-clip-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&tmp_root).unwrap();
    let manager = Arc::new(TransferManager::with_root(&tmp_root));
    let (module, _mem) = ClipboardModule::with_memory_backend("host-c11-clip");
    let module = Arc::new(module);

    let all_tools = ToolPermission {
        clipboard_read: true,
        clipboard_write: true,
        file_upload: true,
        file_download: true,
        ..ToolPermission::none()
    };

    let spki_a = "a".repeat(64);
    let spki_b = "b".repeat(64);
    let sid_a1 = Uuid::new_v4();
    let sid_a2 = Uuid::new_v4();
    let sid_b = Uuid::new_v4();

    // Direct TransferSink::enqueue_for_session rejects nil session_id and malformed SPKI fail-closed.
    assert!(matches!(
        manager
            .enqueue_for_session(
                TransferRequest {
                    transfer_id: Uuid::new_v4(),
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::ClipboardFile,
                    local_path: "bad.txt".to_string(),
                    remote_dir: "clipboard".to_string(),
                    conflict_policy: linkpulse_proto::ConflictPolicy::Rename,
                },
                Uuid::nil(),
                &spki_a,
            )
            .await,
        Err(FoundationError::InvalidInput(_))
    ));
    assert!(matches!(
        manager
            .enqueue_for_session(
                TransferRequest {
                    transfer_id: Uuid::new_v4(),
                    direction: TransferDirection::Upload,
                    source_kind: TransferSourceKind::ClipboardFile,
                    local_path: "bad.txt".to_string(),
                    remote_dir: "clipboard".to_string(),
                    conflict_policy: linkpulse_proto::ConflictPolicy::Rename,
                },
                sid_a1,
                "not-a-valid-spki",
            )
            .await,
        Err(FoundationError::InvalidInput(_))
    ));

    let (ctx_a, _cancel_a) = build_context_with_identity(
        "peer-a",
        &spki_a,
        sid_a1,
        all_tools,
        Arc::clone(&manager) as Arc<dyn TransferSink>,
    );
    let (mut peer_a, host_stream_a) = BusStream::pair(BusStreamKind::Clipboard, 32);
    let task_a = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx_a, host_stream_a).await }
    });

    peer_a
        .send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
            origin_device_id: "peer-a".to_string(),
            seq: 1,
            files: vec![ClipboardFileDescriptor {
                id: "c11-f1".to_string(),
                name: "owned_paste.bin".to_string(),
                size_bytes: 512,
                is_dir: false,
                sha256: None,
            }],
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer_a.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 1,
            accepted: true,
            reason: None,
        }))
    ));

    let tid = Uuid::new_v4();
    peer_a
        .send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
            transfer_id: tid,
            descriptor_ids: vec!["c11-f1".to_string()],
        }))
        .await
        .unwrap();
    let expected_seq = ClipboardMessage::file_request_ack_seq(tid);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer_a.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        })) if seq == expected_seq
    ));

    let owner_a1 = TransferOwner::new(&spki_a, sid_a1);
    let owner_a1_prefixed = TransferOwner::new(format!("spki-{spki_a}"), sid_a1);
    let owner_a2 = TransferOwner::new(&spki_a, sid_a2);
    let owner_b = TransferOwner::new(&spki_b, sid_b);

    // Queued TransferRecord MUST be strictly bound to (sid_a1, normalized spki_a).
    assert!(manager.get_item_for_owner(&owner_a1, tid).is_some());
    assert!(manager.get_item_for_owner(&owner_a1_prefixed, tid).is_some());
    assert!(manager.get_item_for_owner(&owner_a2, tid).is_none());
    assert!(manager.get_item_for_owner(&owner_b, tid).is_none());

    // Cross-peer / cross-session pause & cancel MUST fail closed with Unauthorized.
    assert!(matches!(
        manager.pause_for_owner(&owner_b, tid),
        Err(FoundationError::Unauthorized(_))
    ));
    assert!(matches!(
        manager.cancel_for_owner(&owner_a2, tid, Some("hijack".to_string())),
        Err(FoundationError::Unauthorized(_))
    ));
    assert_eq!(manager.get_item(tid).unwrap().state, TransferState::Pending);

    drop(peer_a);
    task_a.await.unwrap().unwrap();
    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn i09_deterministic_multi_file_transfer_ids_across_handle_and_enqueue() {
    // 1. Pure derivation properties: idx 0 == base; idx 1, 2 deterministic across repeated calls & distinct.
    let base_a = Uuid::new_v4();
    let base_b = Uuid::new_v4();
    let d0 = derive_clipboard_file_transfer_id(base_a, 0);
    let d1 = derive_clipboard_file_transfer_id(base_a, 1);
    let d2 = derive_clipboard_file_transfer_id(base_a, 2);

    assert_eq!(d0, base_a);
    assert_eq!(d1, derive_clipboard_file_transfer_id(base_a, 1));
    assert_eq!(d2, derive_clipboard_file_transfer_id(base_a, 2));
    assert_ne!(d0, d1);
    assert_ne!(d0, d2);
    assert_ne!(d1, d2);
    assert_ne!(d1, derive_clipboard_file_transfer_id(base_b, 1));
    assert_eq!(d1.get_version_num(), 5);
    assert_eq!(d2.get_version_num(), 5);
    assert_eq!(d1.get_variant(), uuid::Variant::RFC4122);
    assert_eq!(d2.get_variant(), uuid::Variant::RFC4122);

    let all_tools = ToolPermission {
        clipboard_read: true,
        clipboard_write: true,
        file_upload: true,
        file_download: true,
        ..ToolPermission::none()
    };

    let make_desc = |id: &str, name: &str| ClipboardFileDescriptor {
        id: id.to_string(),
        name: name.to_string(),
        size_bytes: 128,
        is_dir: false,
        sha256: None,
    };

    // 2. handle_file_request (local offers -> Download) AND handle_file_request (remote offers -> Upload)
    //    AND enqueue_remote_file_request ALL derive exact deterministic transfer IDs for indices 0..3.
    let sink = Arc::new(RecordingTransferSink::default());
    let (module, _mem) = ClipboardModule::with_memory_backend("host-i09-det");
    let module = Arc::new(module);
    let (ctx, _cancel) = build_context("ctrl-i09", all_tools, Arc::clone(&sink) as _);
    let owner = ClipboardSessionKey::from_context(&ctx);

    let local_descs = vec![
        (make_desc("loc-0", "one.bin"), "/tmp/one.bin".to_string()),
        (make_desc("loc-1", "two.bin"), "/tmp/two.bin".to_string()),
        (make_desc("loc-2", "three.bin"), "/tmp/three.bin".to_string()),
    ];
    module
        .build_local_file_offer(&owner, local_descs)
        .expect("register 3 local offers");

    let (mut peer, host_stream) = BusStream::pair(BusStreamKind::Clipboard, 32);
    let task = tokio::spawn({
        let m = Arc::clone(&module);
        let c = Arc::clone(&ctx);
        async move { m.handle(c, host_stream).await }
    });

    // 2a. Local file offer request -> Download with deterministic IDs 0, 1, 2.
    let local_base_tid = Uuid::new_v4();
    peer.send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
        transfer_id: local_base_tid,
        descriptor_ids: vec![
            "loc-0".to_string(),
            "loc-1".to_string(),
            "loc-2".to_string(),
        ],
    }))
    .await
    .unwrap();
    let local_ack_seq = ClipboardMessage::file_request_ack_seq(local_base_tid);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        })) if seq == local_ack_seq
    ));

    let rec_after_local = sink.recorded();
    assert_eq!(rec_after_local.len(), 3);
    for (idx, req) in rec_after_local.iter().enumerate() {
        assert_eq!(
            req.transfer_id,
            derive_clipboard_file_transfer_id(local_base_tid, idx)
        );
        assert_eq!(req.direction, TransferDirection::Download);
        assert_eq!(req.source_kind, TransferSourceKind::ClipboardFile);
    }

    // 2b. Remote FileOffer -> inbound FileRequest (Upload) AND local enqueue_remote_file_request (Download).
    let remote_descs = vec![
        make_desc("rem-0", "alpha.txt"),
        make_desc("rem-1", "beta.txt"),
        make_desc("rem-2", "gamma.txt"),
    ];
    peer.send(BusFrame::Clipboard(ClipboardMessage::FileOffer {
        origin_device_id: "ctrl-i09".to_string(),
        seq: 1,
        files: remote_descs,
    }))
    .await
    .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq: 1,
            accepted: true,
            reason: None,
        }))
    ));

    let remote_base_tid = Uuid::new_v4();
    peer.send(BusFrame::Clipboard(ClipboardMessage::FileRequest {
        transfer_id: remote_base_tid,
        descriptor_ids: vec![
            "rem-0".to_string(),
            "rem-1".to_string(),
            "rem-2".to_string(),
        ],
    }))
    .await
    .unwrap();
    let remote_ack_seq = ClipboardMessage::file_request_ack_seq(remote_base_tid);
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), peer.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack {
            seq,
            accepted: true,
            reason: None,
        })) if seq == remote_ack_seq
    ));

    let rec_after_remote = sink.recorded();
    assert_eq!(rec_after_remote.len(), 6);
    for idx in 0..3 {
        assert_eq!(
            rec_after_remote[3 + idx].transfer_id,
            derive_clipboard_file_transfer_id(remote_base_tid, idx)
        );
        assert_eq!(rec_after_remote[3 + idx].direction, TransferDirection::Upload);
    }

    // 2c. enqueue_remote_file_request produces the exact same deterministic IDs for indices 0..3.
    let enqueue_base_tid = Uuid::new_v4();
    let enqueued_items = module
        .enqueue_remote_file_request(
            &ctx,
            enqueue_base_tid,
            &[
                "rem-0".to_string(),
                "rem-1".to_string(),
                "rem-2".to_string(),
            ],
            Some("clipboard"),
            TransferDirection::Download,
        )
        .await
        .expect("enqueue_remote_file_request 3 items");
    assert_eq!(enqueued_items.len(), 3);
    for (idx, item) in enqueued_items.iter().enumerate() {
        assert_eq!(
            item.transfer_id,
            derive_clipboard_file_transfer_id(enqueue_base_tid, idx)
        );
        assert_eq!(item.source_kind, TransferSourceKind::ClipboardFile);
        assert_eq!(item.direction, TransferDirection::Download);
    }

    drop(peer);
    task.await.unwrap().unwrap();
}
