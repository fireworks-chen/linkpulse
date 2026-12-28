use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine as _;
use linkpulse_core::business::file_transfer::{
    compute_file_sha256, default_transfer_root_dir, resolve_safe_path, staging_meta_path_for,
    staging_part_path_for, FileTransferModule, TransferConfig, TransferManager, TransferOwner,
    DEFAULT_CHUNK_SIZE_BYTES, DEFAULT_TRANSFER_SUBDIR_NAME,
};
use linkpulse_core::foundation::bus::{BusClient, BusServer, BusServerConfig};
use linkpulse_core::foundation::context::{
    BusStream, BusinessContext, BusinessModule, BusinessRegistry, TransferSink,
};
use linkpulse_core::foundation::messaging::StreamSchedulerConfig;
use linkpulse_core::foundation::tls::{
    generate_self_signed_identity, BusTlsServerConfig,
};
use linkpulse_core::foundation::{
    FoundationError, SessionAuthDecision, SessionAuthRequest, SessionAuthority,
};
use linkpulse_core::{NoopRouteLease, PreparedRoute, RouteKind};
use linkpulse_proto::{
    BusFrame, BusStreamKind, CandidateType, ConflictPolicy, ConnectionCandidate, ControlMessage,
    HostCapabilities, SessionPermission, ToolPermission, TransferDirection, TransferMessage,
    TransferRequest, TransferSourceKind, TransferState,
};
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

struct TempTestDir {
    path: PathBuf,
}

impl TempTestDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("lp-xfer-{label}-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

fn make_deterministic_payload(len: usize, seed: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed as u32 + 17;
    for i in 0..len {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        out.push(((state >> 16) as u8) ^ (i as u8));
    }
    out
}

fn build_test_context_with_identity(
    manager: Arc<TransferManager>,
    peer_device_id: &str,
    peer_spki_sha256: &str,
    session_id: Uuid,
    tools: ToolPermission,
) -> (Arc<BusinessContext>, watch::Sender<bool>) {
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (event_tx, _event_rx) = mpsc::channel(32);
    let ctx = Arc::new(BusinessContext {
        session_id,
        attempt_id: Some(Uuid::new_v4()),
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
        transfer_sink: manager,
    });
    (ctx, cancel_tx)
}

fn build_test_context(
    manager: Arc<TransferManager>,
    tools: ToolPermission,
) -> (Arc<BusinessContext>, watch::Sender<bool>) {
    build_test_context_with_identity(
        manager,
        "ctrl-test",
        &"a".repeat(64),
        Uuid::new_v4(),
        tools,
    )
}

fn prepared_loopback_route(addr: SocketAddr) -> PreparedRoute {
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
        transport_name: "lan-direct-test",
        lease: Box::new(NoopRouteLease),
    }
}

struct StaticAuthority {
    max_permissions: SessionPermission,
    revoked: Mutex<Vec<String>>,
}

impl StaticAuthority {
    fn new(max_permissions: SessionPermission) -> Self {
        Self {
            max_permissions,
            revoked: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl SessionAuthority for StaticAuthority {
    async fn authorize(
        &self,
        req: SessionAuthRequest,
    ) -> Result<SessionAuthDecision, FoundationError> {
        if self
            .revoked
            .lock()
            .unwrap()
            .iter()
            .any(|s| s == &req.controller_spki_sha256)
        {
            return Err(FoundationError::Revoked("控制器已被撤销".to_string()));
        }
        let effective = req.requested_permissions.intersect(&self.max_permissions);
        Ok(SessionAuthDecision {
            allowed: effective.view,
            effective_permissions: effective,
            reason: "ok".to_string(),
        })
    }

    async fn revoke(&self, spki_sha256: &str, _reason: &str) -> Result<(), FoundationError> {
        self.revoked.lock().unwrap().push(spki_sha256.to_string());
        Ok(())
    }
}

async fn recv_transfer_msg(stream: &mut BusStream) -> TransferMessage {
    let frame = tokio::time::timeout(Duration::from_secs(5), stream.recv())
        .await
        .expect("timed out waiting for TransferMessage")
        .expect("stream unexpectedly closed");
    match frame {
        BusFrame::Transfer(msg) => msg,
        other => panic!("expected Transfer frame, got {other:?}"),
    }
}

fn has_any_part_files(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                if has_any_part_files(&path) {
                    return true;
                }
            } else {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.ends_with(".part") || name.ends_with(".lp.part.meta") || name.ends_with(".lp.upload.meta") {
                    return true;
                }
            }
        }
    }
    false
}

/// Creates a directory symlink (or NTFS directory junction on unprivileged Windows) pointing from
/// `link_path` to `target_dir`.
fn create_dir_link_for_test(link_path: &Path, target_dir: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target_dir, link_path).is_ok()
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(target_dir, link_path).is_ok() {
            return true;
        }
        // Fallback to NTFS directory junction (`mklink /J`), which needs no elevation on Windows.
        std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_path.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

/// Attempts to create a file symlink (`link_path` -> `target_file`). Returns `false` if the host
/// OS denies unprivileged file symlink creation (e.g. Windows without Developer Mode).
fn try_create_file_symlink_for_test(link_path: &Path, target_file: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target_file, link_path).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target_file, link_path).is_ok()
    }
}

#[tokio::test]
async fn unified_transfer_manager_serves_all_four_entry_points_and_snapshots() {
    // Verify Default compatibility with `business/mod.rs`.
    let default_module = FileTransferModule::default();
    assert_eq!(default_module.stream_kind(), BusStreamKind::Transfer);
    assert!(default_module.manager.list_items().is_empty());

    let root = TempTestDir::new("unified-queue");
    let src_file = root.path().join("sample.txt");
    std::fs::write(&src_file, b"hello unified transfer manager").unwrap();

    let manager = Arc::new(TransferManager::with_root(root.path()));
    let sources = [
        TransferSourceKind::FileManager,
        TransferSourceKind::WindowDrop,
        TransferSourceKind::HostSendFloat,
        TransferSourceKind::ClipboardFile,
    ];

    let mut ids = Vec::new();
    for (idx, source_kind) in sources.into_iter().enumerate() {
        let id = Uuid::new_v4();
        ids.push(id);
        let item = manager
            .enqueue(TransferRequest {
                transfer_id: id,
                direction: if idx % 2 == 0 {
                    TransferDirection::Upload
                } else {
                    TransferDirection::Download
                },
                source_kind,
                local_path: src_file.to_string_lossy().into_owned(),
                remote_dir: "inbox".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            })
            .await
            .expect("enqueue transfer request");
        assert_eq!(item.transfer_id, id);
        assert_eq!(item.source_kind, source_kind);
        assert_eq!(item.file_name, "sample.txt");
        assert_eq!(item.remote_path, "inbox/sample.txt");
        assert_eq!(item.state, TransferState::Pending);
        assert_eq!(item.total_bytes, 30);
    }

    // Traversal remote_dir must be rejected right at TransferSink::enqueue.
    let bad_enqueue = manager
        .enqueue(TransferRequest {
            transfer_id: Uuid::new_v4(),
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::WindowDrop,
            local_path: src_file.to_string_lossy().into_owned(),
            remote_dir: "../../escape".to_string(),
            conflict_policy: ConflictPolicy::Rename,
        })
        .await;
    assert!(matches!(bad_enqueue, Err(FoundationError::InvalidInput(_))));

    let snapshot = manager.list_items();
    assert_eq!(snapshot.len(), 4);
    assert_eq!(
        manager
            .list_items_by_source(TransferSourceKind::ClipboardFile)
            .len(),
        1
    );
    assert_eq!(
        manager
            .list_items_by_source(TransferSourceKind::HostSendFloat)
            .len(),
        1
    );

    // Pause -> Resume -> Cancel queue lifecycle on single manager.
    let paused = manager.pause(ids[0]).expect("pause pending");
    assert_eq!(paused.state, TransferState::Paused);
    assert_eq!(manager.get_item(ids[0]).unwrap().state, TransferState::Paused);

    let resumed = manager.resume(ids[0]).expect("resume paused");
    assert_eq!(resumed.state, TransferState::Active);

    let cancelled = manager
        .cancel(ids[0], Some("operator cancelled".to_string()))
        .expect("cancel item");
    assert_eq!(cancelled.state, TransferState::Cancelled);
    assert_eq!(cancelled.error.as_deref(), Some("operator cancelled"));
}

#[tokio::test]
async fn dir_listing_and_path_traversal_absolute_drive_symlink_rejected() {
    let root = TempTestDir::new("safe-root");
    let outside = TempTestDir::new("outside-secret");
    std::fs::write(outside.path().join("secret.txt"), b"TOP_SECRET").unwrap();

    std::fs::create_dir_all(root.path().join("docs")).unwrap();
    std::fs::write(root.path().join("docs").join("readme.md"), b"hello world").unwrap();
    std::fs::write(root.path().join("alpha.bin"), b"12345").unwrap();

    // Create symlink / NTFS junction inside root pointing outside root_dir.
    let link_escape = root.path().join("escape_link");
    let link_created = create_dir_link_for_test(&link_escape, outside.path());
    assert!(
        link_created,
        "test environment should create symlink or Windows NTFS junction"
    );

    // Direct `resolve_safe_path` unit checks.
    let canonical_root = std::fs::canonicalize(root.path()).unwrap();
    assert_eq!(resolve_safe_path(root.path(), "").unwrap(), canonical_root);
    assert_eq!(resolve_safe_path(root.path(), ".").unwrap(), canonical_root);
    assert!(resolve_safe_path(root.path(), "docs/readme.md")
        .unwrap()
        .starts_with(&canonical_root));
    assert!(resolve_safe_path(root.path(), "docs\\new_file.txt")
        .unwrap()
        .starts_with(&canonical_root));

    for malicious in [
        "../../secret",
        "../outside-secret/secret.txt",
        "docs/../../secret",
        "docs/..",
        "..\\..\\Windows\\win.ini",
        "/etc/passwd",
        "\\Windows\\System32",
        "C:\\Windows\\win.ini",
        "C:/Windows/win.ini",
        "c:relative.txt",
        "\\\\server\\share\\file",
        "\\\\?\\C:\\Windows",
        "docs/file.txt:ads",
        "bad\0name",
        ".. ",
        "escape_link",
        "escape_link/secret.txt",
        "escape_link/new_write.txt",
    ] {
        let res = resolve_safe_path(root.path(), malicious);
        assert!(
            res.is_err(),
            "malicious path {malicious:?} MUST be rejected, got {res:?}"
        );
    }

    // Wire-level ListDir test via FileTransferModule.
    let module = Arc::new(FileTransferModule::with_root(root.path()));
    let (ctx, _cancel_tx) = build_test_context(
        Arc::clone(&module.manager),
        ToolPermission {
            file_download: true,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 16);
    let mod_c = Arc::clone(&module);
    let server_task = tokio::spawn(async move { mod_c.handle(ctx, server_stream).await });

    // Valid ListDir must list docs & alpha.bin while filtering out escaping symlink `escape_link`!
    client_stream
        .send(BusFrame::Transfer(TransferMessage::ListDir {
            path: String::new(),
        }))
        .await
        .unwrap();
    match recv_transfer_msg(&mut client_stream).await {
        TransferMessage::DirListing { path, entries } => {
            assert_eq!(path, "");
            let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
            assert_eq!(names, vec!["docs", "alpha.bin"]);
            assert!(entries[0].is_dir);
            assert!(!entries[1].is_dir);
            assert_eq!(entries[1].size_bytes, 5);
        }
        other => panic!("expected DirListing, got {other:?}"),
    }

    // Malicious ListDir queries MUST return Error and never leak outside directory contents.
    for bad_dir in [
        "../../secret",
        "/etc",
        "C:\\Windows",
        "escape_link",
    ] {
        client_stream
            .send(BusFrame::Transfer(TransferMessage::ListDir {
                path: bad_dir.to_string(),
            }))
            .await
            .unwrap();
        match recv_transfer_msg(&mut client_stream).await {
            TransferMessage::Error { transfer_id, message } => {
                assert!(transfer_id.is_nil());
                assert!(!message.is_empty());
            }
            other => panic!("expected Error for ListDir({bad_dir:?}), got {other:?}"),
        }
    }

    // Remove the junction/symlink before TempTestDir drops to avoid any OS quirk.
    let _ = std::fs::remove_dir(&link_escape).or_else(|_| std::fs::remove_file(&link_escape));
    drop(client_stream);
    server_task.await.unwrap().expect("clean stream close");
}

#[tokio::test]
async fn bidirectional_chunked_upload_and_download_with_sha256_over_tls_h2_bus() {
    let host_root = TempTestDir::new("bus-host-root");
    let ctrl_root = TempTestDir::new("bus-ctrl-root");

    // Prepare 260 KiB payload (> 4 chunks of 64 KiB) + 0-byte empty file.
    let upload_payload = make_deterministic_payload(260 * 1024 + 37, 11);
    let upload_expected_sha = sha256_hex(&upload_payload);
    let local_upload_src = ctrl_root.path().join("upload_blob.bin");
    std::fs::write(&local_upload_src, &upload_payload).unwrap();

    let empty_src = ctrl_root.path().join("empty.dat");
    std::fs::write(&empty_src, b"").unwrap();
    let empty_sha = sha256_hex(b"");

    let download_payload = make_deterministic_payload(210 * 1024 + 19, 29);
    let download_expected_sha = sha256_hex(&download_payload);
    std::fs::create_dir_all(host_root.path().join("shared")).unwrap();
    std::fs::write(
        host_root.path().join("shared").join("from_host.bin"),
        &download_payload,
    )
    .unwrap();

    // Spin up real TLS 1.3 + HTTP/2 `:48191` BusServer with FileTransferModule.
    let host_id =
        generate_self_signed_identity("host-xfer", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-xfer", &["localhost", "127.0.0.1"]).unwrap();

    let host_module = Arc::new(FileTransferModule::with_root(host_root.path()));
    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&host_module) as Arc<dyn BusinessModule>);

    let full_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission {
            file_upload: true,
            file_download: true,
            ..ToolPermission::none()
        },
    };

    let server_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(Arc::new(StaticAuthority::new(full_perm)))
    .with_transfer_sink(Arc::clone(&host_module.manager) as Arc<dyn TransferSink>)
    .start()
    .await
    .expect("start bus server");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(server_handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect pinned bus client");

    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut control, Uuid::new_v4(), None, full_perm)
        .await
        .unwrap();

    let mut transfer_stream = client.open_stream(BusStreamKind::Transfer).await.unwrap();
    let ctrl_manager = TransferManager::with_root(ctrl_root.path());
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);

    // 1. Multi-chunk Upload (Controller -> Host) via WindowDrop source kind.
    let upload_id = Uuid::new_v4();
    let uploaded = ctrl_manager
        .upload_file(
            &mut transfer_stream,
            TransferRequest {
                transfer_id: upload_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::WindowDrop,
                local_path: local_upload_src.to_string_lossy().into_owned(),
                remote_dir: "uploads/nested".to_string(),
                conflict_policy: ConflictPolicy::Rename,
            },
            &mut cancel_rx,
        )
        .await
        .expect("upload 260 KiB file");

    assert_eq!(uploaded.state, TransferState::Completed);
    assert_eq!(uploaded.sha256.as_deref(), Some(upload_expected_sha.as_str()));
    assert_eq!(uploaded.remote_path, "uploads/nested/upload_blob.bin");
    let host_saved = host_root
        .path()
        .join("uploads")
        .join("nested")
        .join("upload_blob.bin");
    assert_eq!(std::fs::read(&host_saved).unwrap(), upload_payload);
    assert_eq!(
        compute_file_sha256(&host_saved).await.unwrap(),
        upload_expected_sha
    );
    assert!(!has_any_part_files(host_root.path()));

    let host_item = host_module
        .manager
        .get_item(upload_id)
        .expect("host recorded upload item");
    assert_eq!(host_item.state, TransferState::Completed);
    assert_eq!(host_item.source_kind, TransferSourceKind::WindowDrop);
    assert_eq!(host_item.sha256.as_deref(), Some(upload_expected_sha.as_str()));

    // 2. 0-byte empty file upload.
    let empty_id = Uuid::new_v4();
    let empty_uploaded = ctrl_manager
        .upload_file(
            &mut transfer_stream,
            TransferRequest {
                transfer_id: empty_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::ClipboardFile,
                local_path: empty_src.to_string_lossy().into_owned(),
                remote_dir: String::new(),
                conflict_policy: ConflictPolicy::Overwrite,
            },
            &mut cancel_rx,
        )
        .await
        .expect("upload empty file");
    assert_eq!(empty_uploaded.sha256.as_deref(), Some(empty_sha.as_str()));
    assert_eq!(std::fs::read(host_root.path().join("empty.dat")).unwrap(), b"");

    // 3. Multi-chunk Download (Host -> Controller) via FileManager source kind.
    let download_id = Uuid::new_v4();
    let downloaded = ctrl_manager
        .download_file(
            &mut transfer_stream,
            TransferRequest {
                transfer_id: download_id,
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::FileManager,
                local_path: "downloads/from_host.bin".to_string(),
                remote_dir: "shared".to_string(),
                conflict_policy: ConflictPolicy::Overwrite,
            },
            "from_host.bin",
            &mut cancel_rx,
        )
        .await
        .expect("download 210 KiB file");

    assert_eq!(downloaded.state, TransferState::Completed);
    assert_eq!(
        downloaded.sha256.as_deref(),
        Some(download_expected_sha.as_str())
    );
    let ctrl_saved = ctrl_root.path().join("downloads").join("from_host.bin");
    assert_eq!(std::fs::read(&ctrl_saved).unwrap(), download_payload);
    assert_eq!(
        compute_file_sha256(&ctrl_saved).await.unwrap(),
        download_expected_sha
    );
    assert!(!has_any_part_files(ctrl_root.path()));

    server_handle.shutdown();
}

#[tokio::test]
async fn conflict_policies_rename_overwrite_and_skip() {
    let host_root = TempTestDir::new("conflict-host");
    let existing_path = host_root.path().join("report.txt");
    std::fs::write(&existing_path, b"ORIGINAL_V1").unwrap();

    let module = Arc::new(FileTransferModule::with_root(host_root.path()));
    let (ctx, _cancel_tx) = build_test_context(
        Arc::clone(&module.manager),
        ToolPermission {
            file_upload: true,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 32);
    let mod_c = Arc::clone(&module);
    let server_task = tokio::spawn(async move { mod_c.handle(ctx, server_stream).await });

    // 1. Skip: rejected, existing file untouched, no `.part` created.
    let skip_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: skip_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "report.txt".to_string(),
            remote_dir: String::new(),
            total_bytes: 6,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Skip,
        }))
        .await
        .unwrap();
    match recv_transfer_msg(&mut client_stream).await {
        TransferMessage::Accept {
            transfer_id,
            accepted,
            reason,
            ..
        } => {
            assert_eq!(transfer_id, skip_id);
            assert!(!accepted);
            assert!(reason.is_some());
        }
        other => panic!("expected rejected Accept for Skip, got {other:?}"),
    }
    assert_eq!(std::fs::read(&existing_path).unwrap(), b"ORIGINAL_V1");
    assert!(!has_any_part_files(host_root.path()));

    // 2. Rename: resolves to `report (1).txt`, keeping original untouched.
    let rename_id = Uuid::new_v4();
    let rename_body = b"RENAMED_V2_PAYLOAD";
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: rename_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::WindowDrop,
            file_name: "report.txt".to_string(),
            remote_dir: String::new(),
            total_bytes: rename_body.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Rename,
        }))
        .await
        .unwrap();
    match recv_transfer_msg(&mut client_stream).await {
        TransferMessage::Accept {
            transfer_id,
            accepted,
            resolved_path,
            ..
        } => {
            assert_eq!(transfer_id, rename_id);
            assert!(accepted);
            assert_eq!(resolved_path.as_deref(), Some("report (1).txt"));
        }
        other => panic!("expected accepted Accept for Rename, got {other:?}"),
    }
    client_stream
        .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: rename_id,
            expected_sha256: sha256_hex(rename_body),
        }))
        .await
        .unwrap();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: rename_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(rename_body),
            eof: true,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress { .. }
    ));
    match recv_transfer_msg(&mut client_stream).await {
        TransferMessage::Complete {
            transfer_id,
            sha256,
            saved_path,
        } => {
            assert_eq!(transfer_id, rename_id);
            assert_eq!(saved_path, "report (1).txt");
            assert_eq!(sha256, sha256_hex(rename_body));
        }
        other => panic!("expected Complete for Rename, got {other:?}"),
    }
    assert_eq!(std::fs::read(&existing_path).unwrap(), b"ORIGINAL_V1");
    assert_eq!(
        std::fs::read(host_root.path().join("report (1).txt")).unwrap(),
        rename_body
    );

    // 3. Overwrite: writes via `.part` and atomically replaces `report.txt`.
    let overwrite_id = Uuid::new_v4();
    let overwrite_body = b"OVERWRITTEN_V3_CONTENT_OK";
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: overwrite_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "report.txt".to_string(),
            remote_dir: String::new(),
            total_bytes: overwrite_body.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    match recv_transfer_msg(&mut client_stream).await {
        TransferMessage::Accept {
            transfer_id,
            accepted,
            resolved_path,
            ..
        } => {
            assert_eq!(transfer_id, overwrite_id);
            assert!(accepted);
            assert_eq!(resolved_path.as_deref(), Some("report.txt"));
        }
        other => panic!("expected accepted Accept for Overwrite, got {other:?}"),
    }
    client_stream
        .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: overwrite_id,
            expected_sha256: sha256_hex(overwrite_body),
        }))
        .await
        .unwrap();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: overwrite_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(overwrite_body),
            eof: true,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress { .. }
    ));
    match recv_transfer_msg(&mut client_stream).await {
        TransferMessage::Complete {
            transfer_id,
            sha256,
            saved_path,
        } => {
            assert_eq!(transfer_id, overwrite_id);
            assert_eq!(saved_path, "report.txt");
            assert_eq!(sha256, sha256_hex(overwrite_body));
        }
        other => panic!("expected Complete for Overwrite, got {other:?}"),
    }
    assert_eq!(std::fs::read(&existing_path).unwrap(), overwrite_body);
    assert!(!has_any_part_files(host_root.path()));

    drop(client_stream);
    server_task.await.unwrap().expect("clean stream close");
}

#[tokio::test]
async fn pause_resume_and_part_offset_validation_for_upload_and_download() {
    let host_root = TempTestDir::new("resume-host");
    let full_payload = make_deterministic_payload(192 * 1024 + 13, 77);
    let expected_sha = sha256_hex(&full_payload);
    let split1 = DEFAULT_CHUNK_SIZE_BYTES;
    let split2 = DEFAULT_CHUNK_SIZE_BYTES * 2;

    let module = Arc::new(FileTransferModule::with_root(host_root.path()));
    let shared_spki = "a".repeat(64);
    let shared_session_id = Uuid::new_v4();
    let (ctx1, _cancel1) = build_test_context_with_identity(
        Arc::clone(&module.manager),
        "ctrl-resume",
        &shared_spki,
        shared_session_id,
        ToolPermission {
            file_upload: true,
            file_download: true,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 32);
    let mod_c = Arc::clone(&module);
    let server_task1 = tokio::spawn(async move { mod_c.handle(ctx1, server_stream).await });

    // --- Part A: Same-stream Upload Pause + Wrong Offset Rejection + Valid Resume ---
    let id1 = Uuid::new_v4();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: id1,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "resumable.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: full_payload.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, resume_offset: 0, .. }
    ));

    // Send chunk 0 (64 KiB)
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: id1,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&full_payload[..split1]),
            eof: false,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress { transferred_bytes, state: TransferState::Active, .. }
            if transferred_bytes == split1 as u64
    ));

    // Pause upload
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Pause { transfer_id: id1 }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress { transferred_bytes, state: TransferState::Paused, .. }
            if transferred_bytes == split1 as u64
    ));

    let final_dest = host_root.path().join("resumable.bin");
    let part_file = staging_part_path_for(&final_dest, id1);
    assert!(!final_dest.exists(), "final file must not exist before EOF");
    assert_eq!(std::fs::metadata(&part_file).unwrap().len(), split1 as u64);

    // Mismatched Resume offset MUST be rejected without corrupting `.lp.part`!
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Resume {
            transfer_id: id1,
            offset: 12345,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Error { transfer_id, .. } if transfer_id == id1
    ));

    // Valid Resume at exact `.lp.part` length
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Resume {
            transfer_id: id1,
            offset: split1 as u64,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress { transferred_bytes, state: TransferState::Active, .. }
            if transferred_bytes == split1 as u64
    ));

    // Send chunk 1 (64 KiB), then pause and close stream 1 to test cross-stream `Start.resume_offset`!
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: id1,
            offset: split1 as u64,
            data_b64: base64::engine::general_purpose::STANDARD
                .encode(&full_payload[split1..split2]),
            eof: false,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress { transferred_bytes, state: TransferState::Active, .. }
            if transferred_bytes == split2 as u64
    ));

    client_stream
        .send(BusFrame::Transfer(TransferMessage::Pause { transfer_id: id1 }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress { state: TransferState::Paused, .. }
    ));

    drop(client_stream);
    server_task1.await.unwrap().expect("clean stream1 close");
    assert_eq!(std::fs::metadata(&part_file).unwrap().len(), split2 as u64);

    // --- Part B: Cross-stream `Start.resume_offset` validation & completion (SAME authenticated session!) ---
    let (ctx2, _cancel2) = build_test_context_with_identity(
        Arc::clone(&module.manager),
        "ctrl-resume",
        &shared_spki,
        shared_session_id,
        ToolPermission {
            file_upload: true,
            file_download: true,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream2, server_stream2) = BusStream::pair(BusStreamKind::Transfer, 32);
    let mod_c2 = Arc::clone(&module);
    let server_task2 = tokio::spawn(async move { mod_c2.handle(ctx2, server_stream2).await });

    // Wrong `Start.resume_offset` MUST be rejected and report actual `.lp.part` length.
    client_stream2
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: id1,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "resumable.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: full_payload.len() as u64,
            resume_offset: 1024,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    match recv_transfer_msg(&mut client_stream2).await {
        TransferMessage::Accept {
            accepted,
            resume_offset,
            ..
        } => {
            assert!(!accepted);
            assert_eq!(resume_offset, split2 as u64);
        }
        other => panic!("expected rejected Accept with actual offset, got {other:?}"),
    }

    // Matching `Start.resume_offset` succeeds and completes full-file SHA-256 with VerifyUpload!
    client_stream2
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: id1,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "resumable.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: full_payload.len() as u64,
            resume_offset: split2 as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream2).await,
        TransferMessage::Accept { accepted: true, resume_offset, .. }
            if resume_offset == split2 as u64
    ));

    client_stream2
        .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: id1,
            expected_sha256: expected_sha.clone(),
        }))
        .await
        .unwrap();
    client_stream2
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: id1,
            offset: split2 as u64,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&full_payload[split2..]),
            eof: true,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream2).await,
        TransferMessage::Progress { .. }
    ));
    match recv_transfer_msg(&mut client_stream2).await {
        TransferMessage::Complete {
            transfer_id,
            sha256,
            saved_path,
        } => {
            assert_eq!(transfer_id, id1);
            assert_eq!(saved_path, "resumable.bin");
            assert_eq!(sha256, expected_sha);
        }
        other => panic!("expected Complete after cross-stream resume, got {other:?}"),
    }
    assert_eq!(std::fs::read(&final_dest).unwrap(), full_payload);
    assert!(!part_file.exists());

    // --- Part C: Download resume from non-zero `Start.resume_offset` ---
    let dl_id = Uuid::new_v4();
    client_stream2
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: dl_id,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::FileManager,
            file_name: "resumable.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 0,
            resume_offset: split1 as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream2).await,
        TransferMessage::Accept { accepted: true, resume_offset, .. }
            if resume_offset == split1 as u64
    ));

    let mut reassembled = full_payload[..split1].to_vec();
    let dl_sha = loop {
        match recv_transfer_msg(&mut client_stream2).await {
            TransferMessage::Chunk {
                transfer_id,
                offset,
                data_b64,
                ..
            } if transfer_id == dl_id => {
                assert_eq!(offset, reassembled.len() as u64);
                let chunk = base64::engine::general_purpose::STANDARD
                    .decode(&data_b64)
                    .unwrap();
                reassembled.extend_from_slice(&chunk);
            }
            TransferMessage::Complete {
                transfer_id,
                sha256,
                ..
            } if transfer_id == dl_id => break sha256,
            TransferMessage::Progress { .. } => {}
            other => panic!("unexpected download resume msg: {other:?}"),
        }
    };
    assert_eq!(reassembled, full_payload);
    assert_eq!(dl_sha, expected_sha);

    drop(client_stream2);
    server_task2.await.unwrap().expect("clean stream2 close");
}

#[tokio::test]
async fn cancel_upload_and_download_cleans_up_part_files_without_residue() {
    let host_root = TempTestDir::new("cancel-host");
    let dl_payload = make_deterministic_payload(256 * 1024, 53);
    std::fs::write(host_root.path().join("slow_download.bin"), &dl_payload).unwrap();

    // Moderate rate limit so download stays active long enough to cancel mid-flight cleanly.
    let cfg = TransferConfig::with_root(host_root.path())
        .with_rate_limit(128 * 1024, 16 * 1024)
        .with_chunk_size(16 * 1024);
    let module = Arc::new(FileTransferModule::with_config(cfg));
    let (ctx, _cancel_tx) = build_test_context(
        Arc::clone(&module.manager),
        ToolPermission {
            file_upload: true,
            file_download: true,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 32);
    let mod_c = Arc::clone(&module);
    let server_task = tokio::spawn(async move { mod_c.handle(ctx, server_stream).await });

    // 1. Cancel active upload mid-way -> `.part` MUST be removed with zero residue.
    let up_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: up_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::WindowDrop,
            file_name: "aborted.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 128 * 1024,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));

    let partial = make_deterministic_payload(32 * 1024, 9);
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: up_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&partial),
            eof: false,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress { state: TransferState::Active, .. }
    ));

    let target_file = host_root.path().join("aborted.bin");
    let part_file = staging_part_path_for(&target_file, up_id);
    assert!(part_file.exists(), ".lp.part should exist before cancel");

    client_stream
        .send(BusFrame::Transfer(TransferMessage::Cancel {
            transfer_id: up_id,
            reason: Some("user clicked cancel".to_string()),
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress {
            transfer_id,
            state: TransferState::Cancelled,
            ..
        } if transfer_id == up_id
    ));

    assert!(!part_file.exists(), ".part MUST be cleaned up after Cancel");
    assert!(!target_file.exists(), "final file MUST not exist after Cancel");
    assert!(!has_any_part_files(host_root.path()));
    assert_eq!(
        module.manager.get_item(up_id).unwrap().state,
        TransferState::Cancelled
    );

    // 2. Cancel paused upload -> `.part` MUST also be removed.
    let paused_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: paused_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "paused_abort.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 64 * 1024,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: paused_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&partial[..8192]),
            eof: false,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut client_stream).await;
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Pause {
            transfer_id: paused_id,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress { state: TransferState::Paused, .. }
    ));
    assert!(staging_part_path_for(&host_root.path().join("paused_abort.bin"), paused_id).exists());

    client_stream
        .send(BusFrame::Transfer(TransferMessage::Cancel {
            transfer_id: paused_id,
            reason: Some("drop paused".to_string()),
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress {
            transfer_id,
            state: TransferState::Cancelled,
            ..
        } if transfer_id == paused_id
    ));
    assert!(!has_any_part_files(host_root.path()));

    // 3. Cancel active rate-limited download mid-flight.
    let dl_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: dl_id,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::FileManager,
            file_name: "slow_download.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    // Read one chunk, then cancel.
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Chunk { transfer_id, eof: false, .. } if transfer_id == dl_id
    ));
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Cancel {
            transfer_id: dl_id,
            reason: Some("cancel download".to_string()),
        }))
        .await
        .unwrap();

    loop {
        match recv_transfer_msg(&mut client_stream).await {
            TransferMessage::Chunk { transfer_id, .. } if transfer_id == dl_id => continue,
            TransferMessage::Progress {
                transfer_id,
                state: TransferState::Cancelled,
                ..
            } if transfer_id == dl_id => break,
            other => panic!("expected Cancelled progress for download, got {other:?}"),
        }
    }
    assert_eq!(
        module.manager.get_item(dl_id).unwrap().state,
        TransferState::Cancelled
    );

    drop(client_stream);
    server_task.await.unwrap().expect("clean stream close");
}

#[tokio::test]
async fn separate_file_upload_and_file_download_permissions_strictly_enforced() {
    let host_root = TempTestDir::new("perm-host");
    std::fs::write(host_root.path().join("existing.txt"), b"DOWNLOAD_OK").unwrap();

    // Case 1: Neither upload nor download -> module handle immediately returns Unauthorized.
    {
        let module = Arc::new(FileTransferModule::with_root(host_root.path()));
        let (ctx, _cancel) =
            build_test_context(Arc::clone(&module.manager), ToolPermission::none());
        let (_client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 8);
        let err = module.handle(ctx, server_stream).await;
        assert!(matches!(err, Err(FoundationError::Unauthorized(_))));
    }

    // Case 2: Download-only (`file_download = true, file_upload = false`) rejects Upload, allows Download.
    {
        let module = Arc::new(FileTransferModule::with_root(host_root.path()));
        let (ctx, _cancel) = build_test_context(
            Arc::clone(&module.manager),
            ToolPermission {
                file_download: true,
                file_upload: false,
                ..ToolPermission::none()
            },
        );
        let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 16);
        let mod_c = Arc::clone(&module);
        let task = tokio::spawn(async move { mod_c.handle(ctx, server_stream).await });

        let up_id = Uuid::new_v4();
        client_stream
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: up_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: "blocked_upload.txt".to_string(),
                remote_dir: String::new(),
                total_bytes: 10,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        match recv_transfer_msg(&mut client_stream).await {
            TransferMessage::Accept {
                transfer_id,
                accepted,
                reason,
                ..
            } => {
                assert_eq!(transfer_id, up_id);
                assert!(!accepted, "upload MUST be denied when only file_download is enabled");
                assert!(reason.unwrap_or_default().contains("file_upload"));
            }
            other => panic!("expected rejected Accept, got {other:?}"),
        }
        assert!(!host_root.path().join("blocked_upload.txt").exists());
        assert!(!has_any_part_files(host_root.path()));

        // Download MUST succeed on the same download-only session.
        let dl_id = Uuid::new_v4();
        client_stream
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: dl_id,
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::FileManager,
                file_name: "existing.txt".to_string(),
                remote_dir: String::new(),
                total_bytes: 0,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut client_stream).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
        assert!(matches!(
            recv_transfer_msg(&mut client_stream).await,
            TransferMessage::Chunk { eof: true, .. }
        ));
        assert!(matches!(
            recv_transfer_msg(&mut client_stream).await,
            TransferMessage::Complete { .. }
        ));

        drop(client_stream);
        task.await.unwrap().expect("clean close");
    }

    // Case 3: Upload-only (`file_upload = true, file_download = false`) rejects Download, allows Upload.
    {
        let module = Arc::new(FileTransferModule::with_root(host_root.path()));
        let (ctx, _cancel) = build_test_context(
            Arc::clone(&module.manager),
            ToolPermission {
                file_upload: true,
                file_download: false,
                ..ToolPermission::none()
            },
        );
        let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 16);
        let mod_c = Arc::clone(&module);
        let task = tokio::spawn(async move { mod_c.handle(ctx, server_stream).await });

        let dl_id = Uuid::new_v4();
        client_stream
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: dl_id,
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::FileManager,
                file_name: "existing.txt".to_string(),
                remote_dir: String::new(),
                total_bytes: 0,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        match recv_transfer_msg(&mut client_stream).await {
            TransferMessage::Accept {
                transfer_id,
                accepted,
                reason,
                ..
            } => {
                assert_eq!(transfer_id, dl_id);
                assert!(!accepted, "download MUST be denied when only file_upload is enabled");
                assert!(reason.unwrap_or_default().contains("file_download"));
            }
            other => panic!("expected rejected Accept, got {other:?}"),
        }

        // Upload-only session MUST ALSO reject ListDir (C07)!
        client_stream
            .send(BusFrame::Transfer(TransferMessage::ListDir {
                path: String::new(),
            }))
            .await
            .unwrap();
        match recv_transfer_msg(&mut client_stream).await {
            TransferMessage::Error {
                transfer_id,
                message,
            } => {
                assert!(transfer_id.is_nil());
                assert!(
                    message.contains("file_download"),
                    "upload-only ListDir rejection must cite file_download, got: {message}"
                );
            }
            other => panic!("upload-only ListDir MUST return Error, got {other:?}"),
        }

        // Upload MUST succeed on the same upload-only session (with mandatory VerifyUpload).
        let up_id = Uuid::new_v4();
        let body = b"UPLOAD_ONLY_OK";
        client_stream
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: up_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::HostSendFloat,
                file_name: "allowed_upload.txt".to_string(),
                remote_dir: String::new(),
                total_bytes: body.len() as u64,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut client_stream).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
        client_stream
            .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
                transfer_id: up_id,
                expected_sha256: sha256_hex(body),
            }))
            .await
            .unwrap();
        client_stream
            .send(BusFrame::Transfer(TransferMessage::Chunk {
                transfer_id: up_id,
                offset: 0,
                data_b64: base64::engine::general_purpose::STANDARD.encode(body),
                eof: true,
            }))
            .await
            .unwrap();
        let _ = recv_transfer_msg(&mut client_stream).await; // Progress
        assert!(matches!(
            recv_transfer_msg(&mut client_stream).await,
            TransferMessage::Complete { .. }
        ));
        assert_eq!(
            std::fs::read(host_root.path().join("allowed_upload.txt")).unwrap(),
            body
        );

        drop(client_stream);
        task.await.unwrap().expect("clean close");
    }
}

#[tokio::test]
async fn rate_limiter_throttles_bandwidth_enforces_concurrency_and_protects_control_latency() {
    let host_root = TempTestDir::new("ratelimit-host");
    // 96 KiB file at 128 KiB/s with 16 KiB initial burst -> 80 KiB throttled -> ~625 ms minimum!
    let payload = make_deterministic_payload(96 * 1024, 41);
    let expected_sha = sha256_hex(&payload);
    std::fs::write(host_root.path().join("paced.bin"), &payload).unwrap();

    let host_id =
        generate_self_signed_identity("host-pace", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-pace", &["localhost", "127.0.0.1"]).unwrap();

    let xfer_cfg = TransferConfig::with_root(host_root.path())
        .with_rate_limit(128 * 1024, 16 * 1024)
        .with_chunk_size(16 * 1024)
        .with_max_concurrent_transfers(2);
    let host_module = Arc::new(FileTransferModule::with_config(xfer_cfg));
    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&host_module) as Arc<dyn BusinessModule>);

    let perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission {
            file_upload: true,
            file_download: true,
            ..ToolPermission::none()
        },
    };
    let server_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(Arc::new(StaticAuthority::new(perm)))
    .with_scheduler_config(StreamSchedulerConfig {
        transfer_rate_bytes_per_sec: 16 * 1024 * 1024,
        transfer_burst_bytes: 512 * 1024,
        ..StreamSchedulerConfig::default()
    })
    .start()
    .await
    .expect("start bus server");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(server_handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect");

    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut control, Uuid::new_v4(), None, perm)
        .await
        .unwrap();
    let mut transfer = client.open_stream(BusStreamKind::Transfer).await.unwrap();

    // Verify concurrency cap (max = 2): 2 active uploads accepted, 3rd rejected.
    let c1 = Uuid::new_v4();
    let c2 = Uuid::new_v4();
    let c3 = Uuid::new_v4();
    for (idx, id) in [c1, c2].into_iter().enumerate() {
        transfer
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: format!("slot_{idx}.bin"),
                remote_dir: String::new(),
                total_bytes: 1024,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
    }
    transfer
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: c3,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "slot_overflow.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 1024,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut transfer).await,
        TransferMessage::Accept { accepted: false, .. }
    ));

    // Cancel the two test uploads to free permits cleanly.
    for id in [c1, c2] {
        transfer
            .send(BusFrame::Transfer(TransferMessage::Cancel {
                transfer_id: id,
                reason: None,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut transfer).await,
            TransferMessage::Progress { state: TransferState::Cancelled, .. }
        ));
    }

    // Start paced 96 KiB download while firing interactive Control Pings concurrently.
    let dl_id = Uuid::new_v4();
    let started = Instant::now();
    transfer
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: dl_id,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::FileManager,
            file_name: "paced.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut transfer).await,
        TransferMessage::Accept { accepted: true, .. }
    ));

    // Fire interactive Control Pings while bulk transfer is actively running!
    let ping_started = Instant::now();
    for seq in 1u64..=3 {
        let pong = client.ping(&mut control, seq).await.expect("control ping");
        assert!(matches!(pong, ControlMessage::Pong { sent_at_ms, .. } if sent_at_ms == seq));
    }
    let ping_elapsed = ping_started.elapsed();
    assert!(
        ping_elapsed < Duration::from_millis(250),
        "Control Ping/Pong MUST not experience HoL blocking during transfer, took {ping_elapsed:?}"
    );

    let mut received = Vec::with_capacity(payload.len());
    let sha = loop {
        match recv_transfer_msg(&mut transfer).await {
            TransferMessage::Chunk {
                transfer_id,
                data_b64,
                ..
            } if transfer_id == dl_id => {
                received.extend_from_slice(
                    &base64::engine::general_purpose::STANDARD
                        .decode(&data_b64)
                        .unwrap(),
                );
            }
            TransferMessage::Complete {
                transfer_id,
                sha256,
                ..
            } if transfer_id == dl_id => break sha256,
            _ => {}
        }
    };
    let elapsed = started.elapsed();

    assert_eq!(received, payload);
    assert_eq!(sha, expected_sha);
    assert!(
        host_module.manager.throttled_events() > 0,
        "TokenBucketLimiter MUST record throttling events"
    );
    // 80 KiB beyond initial 16 KiB burst at 128 KiB/s = 625 ms; assert >= 450 ms with generous margin.
    assert!(
        elapsed >= Duration::from_millis(450),
        "rate limiter MUST visibly throttle transfer (expected >= 450ms, actual {elapsed:?})"
    );

    server_handle.shutdown();
}

#[tokio::test]
async fn revocation_cancel_rx_immediately_aborts_transfer_and_cleans_up_part() {
    let host_root = TempTestDir::new("revoke-host");
    let big_payload = make_deterministic_payload(256 * 1024, 99);
    std::fs::write(host_root.path().join("large_dl.bin"), &big_payload).unwrap();

    // Very slow rate limit (32 KiB/s) so a 256 KiB download would take ~7.5s without cancellation.
    let cfg = TransferConfig::with_root(host_root.path())
        .with_rate_limit(32 * 1024, 16 * 1024)
        .with_chunk_size(16 * 1024);
    let module = Arc::new(FileTransferModule::with_config(cfg));
    let (ctx, cancel_tx) = build_test_context(
        Arc::clone(&module.manager),
        ToolPermission {
            file_upload: true,
            file_download: true,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 32);
    let mod_c = Arc::clone(&module);
    let server_task = tokio::spawn(async move { mod_c.handle(ctx, server_stream).await });

    // Start an in-flight upload (creates `.part`) AND an in-flight slow download simultaneously.
    let up_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: up_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::WindowDrop,
            file_name: "revoked_upload.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 128 * 1024,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: up_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD
                .encode(&make_deterministic_payload(16 * 1024, 3)),
            eof: false,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress { state: TransferState::Active, .. }
    ));
    let up_part = staging_part_path_for(&host_root.path().join("revoked_upload.bin"), up_id);
    assert!(up_part.exists(), ".lp.part should exist prior to revocation");

    let dl_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: dl_id,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::FileManager,
            file_name: "large_dl.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    // Wait for first chunk so download task enters rate-limited pacing.
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Chunk { transfer_id, eof: false, .. } if transfer_id == dl_id
    ));

    // Fire session revocation via `ctx.cancel_rx`!
    let revoke_started = Instant::now();
    cancel_tx.send(true).unwrap();

    let server_result = tokio::time::timeout(Duration::from_millis(500), server_task)
        .await
        .expect("revocation MUST abort FileTransferModule::handle immediately without waiting out rate limit")
        .expect("server task join");
    let revoke_elapsed = revoke_started.elapsed();

    assert!(
        matches!(server_result, Err(FoundationError::Revoked(_))),
        "expected FoundationError::Revoked, got {server_result:?}"
    );
    assert!(
        revoke_elapsed < Duration::from_millis(300),
        "revocation abort should be immediate, took {revoke_elapsed:?}"
    );
    assert!(
        !up_part.exists(),
        "uncompleted upload .part MUST be cleaned up on revocation"
    );
    assert!(!has_any_part_files(host_root.path()));
    assert_eq!(
        module.manager.get_item(up_id).unwrap().state,
        TransferState::Cancelled
    );
    assert_eq!(
        module.manager.get_item(dl_id).unwrap().state,
        TransferState::Cancelled
    );
    assert_eq!(
        module.manager.active_transfer_count(),
        0,
        "all concurrency permits MUST be released after revocation"
    );
}

#[tokio::test]
async fn sha256_mismatch_and_truncated_eof_clean_part_and_preserve_existing_file() {
    let host_root = TempTestDir::new("sha-fail-host");
    let existing = host_root.path().join("important.bin");
    std::fs::write(&existing, b"SAFE_ORIGINAL_DATA").unwrap();

    let module = Arc::new(FileTransferModule::with_root(host_root.path()));
    let (ctx, _cancel) = build_test_context(
        Arc::clone(&module.manager),
        ToolPermission {
            file_upload: true,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 32);
    let mod_c = Arc::clone(&module);
    let server_task = tokio::spawn(async move { mod_c.handle(ctx, server_stream).await });

    // 1. Pre-register an expected SHA-256 that intentionally mismatches uploaded bytes.
    let bad_sha_id = Uuid::new_v4();
    module
        .manager
        .enqueue(TransferRequest {
            transfer_id: bad_sha_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            local_path: "important.bin".to_string(),
            remote_dir: String::new(),
            conflict_policy: ConflictPolicy::Overwrite,
        })
        .await
        .unwrap();
    module
        .manager
        .set_expected_sha256(bad_sha_id, "0".repeat(64))
        .unwrap();

    let corrupt_body = b"TAMPERED_NEW_CONTENT";
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: bad_sha_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "important.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: corrupt_body.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));

    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: bad_sha_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(corrupt_body),
            eof: true,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut client_stream).await; // Progress
    match recv_transfer_msg(&mut client_stream).await {
        TransferMessage::Error {
            transfer_id,
            message,
        } => {
            assert_eq!(transfer_id, bad_sha_id);
            assert!(message.contains("SHA-256"));
        }
        other => panic!("expected SHA-256 mismatch Error, got {other:?}"),
    }

    // Existing file MUST be completely preserved and `.part` MUST be cleaned up!
    assert_eq!(std::fs::read(&existing).unwrap(), b"SAFE_ORIGINAL_DATA");
    assert!(!has_any_part_files(host_root.path()));
    assert_eq!(
        module.manager.get_item(bad_sha_id).unwrap().state,
        TransferState::Failed
    );

    // 2. Premature EOF with fewer bytes than declared `total_bytes` MUST fail & clean `.part`.
    let trunc_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: trunc_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "truncated.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 1024,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: trunc_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(b"only-16-bytes!!!"),
            eof: true,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut client_stream).await; // Progress
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Error { transfer_id, .. } if transfer_id == trunc_id
    ));
    assert!(!host_root.path().join("truncated.bin").exists());
    assert!(!has_any_part_files(host_root.path()));
    assert_eq!(
        module.manager.get_item(trunc_id).unwrap().state,
        TransferState::Failed
    );

    drop(client_stream);
    server_task.await.unwrap().expect("clean close");
}

#[tokio::test]
async fn download_same_stream_pause_and_resume_completes_with_exact_sha256() {
    let host_root = TempTestDir::new("dl-pause-host");
    let payload = make_deterministic_payload(128 * 1024 + 7, 131);
    let expected_sha = sha256_hex(&payload);
    std::fs::write(host_root.path().join("stream_dl.bin"), &payload).unwrap();

    // Paced download so we can pause cleanly after the first chunk.
    let cfg = TransferConfig::with_root(host_root.path())
        .with_rate_limit(128 * 1024, 16 * 1024)
        .with_chunk_size(16 * 1024);
    let module = Arc::new(FileTransferModule::with_config(cfg));
    let (ctx, _cancel) = build_test_context(
        Arc::clone(&module.manager),
        ToolPermission {
            file_download: true,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 32);
    let mod_c = Arc::clone(&module);
    let server_task = tokio::spawn(async move { mod_c.handle(ctx, server_stream).await });

    let dl_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: dl_id,
            direction: TransferDirection::Download,
            source_kind: TransferSourceKind::FileManager,
            file_name: "stream_dl.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 0,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));

    let mut buf = Vec::with_capacity(payload.len());
    // Receive first chunk, then pause.
    match recv_transfer_msg(&mut client_stream).await {
        TransferMessage::Chunk {
            transfer_id,
            offset,
            data_b64,
            eof,
        } => {
            assert_eq!(transfer_id, dl_id);
            assert_eq!(offset, 0);
            assert!(!eof);
            buf.extend_from_slice(
                &base64::engine::general_purpose::STANDARD
                    .decode(&data_b64)
                    .unwrap(),
            );
        }
        other => panic!("expected first Chunk, got {other:?}"),
    }

    client_stream
        .send(BusFrame::Transfer(TransferMessage::Pause {
            transfer_id: dl_id,
        }))
        .await
        .unwrap();

    // Drain any in-flight chunk until `Progress { state: Paused }` arrives.
    let paused_offset = loop {
        match recv_transfer_msg(&mut client_stream).await {
            TransferMessage::Chunk {
                transfer_id,
                offset,
                data_b64,
                ..
            } if transfer_id == dl_id => {
                assert_eq!(offset, buf.len() as u64);
                buf.extend_from_slice(
                    &base64::engine::general_purpose::STANDARD
                        .decode(&data_b64)
                        .unwrap(),
                );
            }
            TransferMessage::Progress {
                transfer_id,
                transferred_bytes,
                state: TransferState::Paused,
                ..
            } if transfer_id == dl_id => break transferred_bytes,
            other => panic!("expected Paused progress, got {other:?}"),
        }
    };
    assert_eq!(paused_offset, buf.len() as u64);
    assert!(paused_offset < payload.len() as u64);

    // Resume from exact paused offset and finish download.
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Resume {
            transfer_id: dl_id,
            offset: paused_offset,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress {
            transfer_id,
            transferred_bytes,
            state: TransferState::Active,
            ..
        } if transfer_id == dl_id && transferred_bytes == paused_offset
    ));

    let completed_sha = loop {
        match recv_transfer_msg(&mut client_stream).await {
            TransferMessage::Chunk {
                transfer_id,
                offset,
                data_b64,
                ..
            } if transfer_id == dl_id => {
                assert_eq!(offset, buf.len() as u64);
                buf.extend_from_slice(
                    &base64::engine::general_purpose::STANDARD
                        .decode(&data_b64)
                        .unwrap(),
                );
            }
            TransferMessage::Complete {
                transfer_id,
                sha256,
                ..
            } if transfer_id == dl_id => break sha256,
            TransferMessage::Progress { .. } => {}
            other => panic!("unexpected frame after resume: {other:?}"),
        }
    };

    assert_eq!(buf, payload);
    assert_eq!(completed_sha, expected_sha);

    drop(client_stream);
    server_task.await.unwrap().expect("clean close");
}

#[tokio::test]
async fn bus_server_revoke_spki_terminates_live_transfer_and_cleans_part() {
    let host_root = TempTestDir::new("bus-revoke-host");
    let big_payload = make_deterministic_payload(256 * 1024, 61);
    std::fs::write(host_root.path().join("slow.bin"), &big_payload).unwrap();

    let host_id =
        generate_self_signed_identity("host-rev-xfer", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-rev-xfer", &["localhost", "127.0.0.1"]).unwrap();

    let cfg = TransferConfig::with_root(host_root.path())
        .with_rate_limit(32 * 1024, 16 * 1024)
        .with_chunk_size(16 * 1024);
    let host_module = Arc::new(FileTransferModule::with_config(cfg));
    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&host_module) as Arc<dyn BusinessModule>);

    let perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission {
            file_upload: true,
            file_download: true,
            ..ToolPermission::none()
        },
    };
    let server_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(Arc::new(StaticAuthority::new(perm)))
    .start()
    .await
    .expect("start bus server");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(server_handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect");

    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut control, Uuid::new_v4(), None, perm)
        .await
        .unwrap();
    let mut transfer = client.open_stream(BusStreamKind::Transfer).await.unwrap();

    // Start an upload so a `.part` file exists on disk.
    let up_id = Uuid::new_v4();
    transfer
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: up_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::WindowDrop,
            file_name: "in_flight.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 64 * 1024,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut transfer).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    transfer
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: up_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&big_payload[..8192]),
            eof: false,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut transfer).await,
        TransferMessage::Progress { state: TransferState::Active, .. }
    ));
    let up_part = staging_part_path_for(&host_root.path().join("in_flight.bin"), up_id);
    assert!(up_part.exists());

    // Revoke the controller SPKI at BusServer level!
    let revoked_at = Instant::now();
    let cancelled_sessions = server_handle
        .revoke_spki(&client_id.spki_sha256, "admin revoked controller")
        .await
        .expect("revoke spki");
    assert_eq!(cancelled_sessions, 1);

    // Live transfer stream must terminate promptly.
    let recv_after_revoke = tokio::time::timeout(Duration::from_millis(500), transfer.recv())
        .await
        .expect("stream must close promptly upon BusServer revocation");
    assert!(recv_after_revoke.is_none());
    assert!(revoked_at.elapsed() < Duration::from_millis(500));

    // Allow host task cleanup to settle briefly and verify `.part` is gone.
    for _ in 0..20 {
        if !up_part.exists() && host_module.manager.active_transfer_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(!up_part.exists(), "revoked upload .part MUST be removed");
    assert!(!has_any_part_files(host_root.path()));
    assert_eq!(host_module.manager.active_transfer_count(), 0);

    // Reopening Transfer stream after revocation MUST be rejected with Revoked.
    let reopen = client.open_stream(BusStreamKind::Transfer).await;
    assert!(
        matches!(reopen, Err(FoundationError::Revoked(_))),
        "expected Revoked on reopen, got {reopen:?}"
    );

    server_handle.shutdown();
}

// ============================================================================
// Wave 4 Remediation Regression Tests: C07, C08, C09, C10, I10, I11, I12
// ============================================================================

#[tokio::test]
async fn c07_default_root_is_dedicated_subfolder_and_upload_only_cannot_list_dir() {
    let default_root = default_transfer_root_dir();
    assert_eq!(
        default_root.file_name().and_then(|n| n.to_str()),
        Some(DEFAULT_TRANSFER_SUBDIR_NAME)
    );
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        assert_ne!(
            default_root,
            PathBuf::from(home.trim()),
            "default_transfer_root_dir must NEVER be bare user home directory"
        );
    }

    let host_root = TempTestDir::new("c07-upload-only-listdir");
    std::fs::create_dir_all(host_root.path().join("private_docs")).unwrap();
    std::fs::write(host_root.path().join("private_docs").join("secret.txt"), b"secret").unwrap();

    let module = Arc::new(FileTransferModule::with_root(host_root.path()));
    let (ctx, _cancel) = build_test_context(
        Arc::clone(&module.manager),
        ToolPermission {
            file_upload: true,
            file_download: false,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 16);
    let mod_c = Arc::clone(&module);
    let server_task = tokio::spawn(async move { mod_c.handle(ctx, server_stream).await });

    for query in ["", "private_docs"] {
        client_stream
            .send(BusFrame::Transfer(TransferMessage::ListDir {
                path: query.to_string(),
            }))
            .await
            .unwrap();
        match recv_transfer_msg(&mut client_stream).await {
            TransferMessage::Error { transfer_id, message } => {
                assert!(transfer_id.is_nil());
                assert!(
                    message.contains("file_download"),
                    "expected file_download denial for ListDir({query:?}), got: {message}"
                );
            }
            other => panic!("ListDir({query:?}) must fail when file_download=false, got {other:?}"),
        }
    }

    drop(client_stream);
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn c08_over_capacity_and_duplicate_rejections_never_truncate_existing_part_files() {
    let host_root = TempTestDir::new("c08-capacity-part");
    let cfg = TransferConfig::with_root(host_root.path()).with_max_concurrent_transfers(1);
    let module = Arc::new(FileTransferModule::with_config(cfg));

    let spki_a = "1".repeat(64);
    let sid_a = Uuid::new_v4();
    let (ctx_a, _cancel_a) = build_test_context_with_identity(
        Arc::clone(&module.manager),
        "peer-a",
        &spki_a,
        sid_a,
        ToolPermission {
            file_upload: true,
            file_download: true,
            ..ToolPermission::none()
        },
    );
    let (mut stream_a, server_a) = BusStream::pair(BusStreamKind::Transfer, 32);
    let task_a = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx_a, server_a).await }
    });

    // Seed a pre-existing legacy `.part` file AND start a real active transfer occupying capacity (max = 1).
    let legacy_part = host_root.path().join("target.bin.part");
    std::fs::write(&legacy_part, b"EXISTING_LEGACY_PART_DO_NOT_TRUNCATE").unwrap();

    let id_a = Uuid::new_v4();
    let payload_a = make_deterministic_payload(32 * 1024, 5);
    stream_a
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: id_a,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "target.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 64 * 1024,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream_a).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    stream_a
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: id_a,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&payload_a),
            eof: false,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream_a).await,
        TransferMessage::Progress { state: TransferState::Active, .. }
    ));

    let part_a = staging_part_path_for(&host_root.path().join("target.bin"), id_a);
    assert_eq!(std::fs::read(&part_a).unwrap(), payload_a);

    // 1. Over-capacity upload targeting the SAME filename with Overwrite MUST be rejected BEFORE
    //    creating/opening/truncating ANY `.part` file!
    let id_over = Uuid::new_v4();
    stream_a
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: id_over,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "target.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 1024,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream_a).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == id_over
    ));

    // Zero existing files truncated and ZERO staging file created for `id_over`!
    assert_eq!(
        std::fs::read(&legacy_part).unwrap(),
        b"EXISTING_LEGACY_PART_DO_NOT_TRUNCATE"
    );
    assert_eq!(std::fs::read(&part_a).unwrap(), payload_a);
    assert!(!staging_part_path_for(&host_root.path().join("target.bin"), id_over).exists());

    // 2. Duplicate transfer_id rejected without touching `part_a`.
    stream_a
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: id_a,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "target.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 1024,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream_a).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == id_a
    ));
    assert_eq!(std::fs::read(&part_a).unwrap(), payload_a);

    // 3. Even if an attacker pre-plants a file at the exact transfer-scoped staging path before
    //    a fresh start, `create_new(true)` refuses to truncate or overwrite it!
    stream_a
        .send(BusFrame::Transfer(TransferMessage::Cancel {
            transfer_id: id_a,
            reason: None,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut stream_a).await;

    let id_preplanted = Uuid::new_v4();
    let preplanted_part =
        staging_part_path_for(&host_root.path().join("preplanted.bin"), id_preplanted);
    std::fs::write(&preplanted_part, b"PREPLANTED_MUST_NOT_TRUNCATE").unwrap();
    stream_a
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: id_preplanted,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "preplanted.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 16,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream_a).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == id_preplanted
    ));
    assert_eq!(
        std::fs::read(&preplanted_part).unwrap(),
        b"PREPLANTED_MUST_NOT_TRUNCATE"
    );

    drop(stream_a);
    task_a.await.unwrap().unwrap();
}

#[tokio::test]
async fn c10_cross_peer_and_cross_session_resume_pause_cancel_rejected() {
    let host_root = TempTestDir::new("c10-owner-isolation");
    let full_payload = make_deterministic_payload(128 * 1024 + 9, 43);
    let expected_sha = sha256_hex(&full_payload);
    let half = 64 * 1024;

    let module = Arc::new(FileTransferModule::with_root(host_root.path()));
    let all_xfer = ToolPermission {
        file_upload: true,
        file_download: true,
        ..ToolPermission::none()
    };

    let spki_a = "a".repeat(64);
    let spki_b = "b".repeat(64);
    let sid_a1 = Uuid::new_v4();
    let sid_a2 = Uuid::new_v4();
    let sid_b = Uuid::new_v4();

    let (ctx_a1, _c_a1) =
        build_test_context_with_identity(Arc::clone(&module.manager), "peer-a", &spki_a, sid_a1, all_xfer);
    let (ctx_a2, _c_a2) =
        build_test_context_with_identity(Arc::clone(&module.manager), "peer-a", &spki_a, sid_a2, all_xfer);
    let (ctx_b, _c_b) =
        build_test_context_with_identity(Arc::clone(&module.manager), "peer-b", &spki_b, sid_b, all_xfer);

    let (mut stream_a1, server_a1) = BusStream::pair(BusStreamKind::Transfer, 32);
    let (mut stream_a2, server_a2) = BusStream::pair(BusStreamKind::Transfer, 32);
    let (mut stream_b, server_b) = BusStream::pair(BusStreamKind::Transfer, 32);

    let task_a1 = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx_a1, server_a1).await }
    });
    let task_a2 = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx_a2, server_a2).await }
    });
    let task_b = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx_b, server_b).await }
    });

    // Peer A (session A1) starts an upload, writes first 64 KiB, and pauses.
    let tid_a = Uuid::new_v4();
    stream_a1
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_a,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "peer_a_file.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream_a1).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    stream_a1
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: tid_a,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&full_payload[..half]),
            eof: false,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut stream_a1).await; // Progress

    // Owner-scoped inspection API isolates records per `(owner_spki, session_id)`.
    let owner_a1 = TransferOwner::new(&spki_a, sid_a1);
    let owner_b = TransferOwner::new(&spki_b, sid_b);
    assert!(module.manager.get_item_for_owner(&owner_a1, tid_a).is_some());
    assert!(module.manager.get_item_for_owner(&owner_b, tid_a).is_none());
    assert!(module.manager.list_items_for_owner(&owner_b).is_empty());

    // 1. Peer B CANNOT pause, resume, cancel, or verify Peer A's active transfer UUID!
    for msg in [
        TransferMessage::Pause { transfer_id: tid_a },
        TransferMessage::Resume {
            transfer_id: tid_a,
            offset: half as u64,
        },
        TransferMessage::Cancel {
            transfer_id: tid_a,
            reason: Some("hijack attempt".to_string()),
        },
        TransferMessage::VerifyUpload {
            transfer_id: tid_a,
            expected_sha256: expected_sha.clone(),
        },
    ] {
        stream_b.send(BusFrame::Transfer(msg)).await.unwrap();
        assert!(
            matches!(
                recv_transfer_msg(&mut stream_b).await,
                TransferMessage::Error { transfer_id, .. } if transfer_id == tid_a
            ),
            "Peer B MUST be denied operating on Peer A's transfer_id"
        );
    }

    // 2. Different session (sid_a2) of the SAME peer SPKI ALSO CANNOT pause or cancel sid_a1's transfer!
    for msg in [
        TransferMessage::Pause { transfer_id: tid_a },
        TransferMessage::Cancel {
            transfer_id: tid_a,
            reason: Some("cross-session hijack".to_string()),
        },
    ] {
        stream_a2.send(BusFrame::Transfer(msg)).await.unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut stream_a2).await,
            TransferMessage::Error { transfer_id, .. } if transfer_id == tid_a
        ));
    }

    // Peer A1 pauses and closes stream A1 so transfer is paused in manager.
    stream_a1
        .send(BusFrame::Transfer(TransferMessage::Pause { transfer_id: tid_a }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream_a1).await,
        TransferMessage::Progress { state: TransferState::Paused, .. }
    ));
    drop(stream_a1);
    task_a1.await.unwrap().unwrap();

    let part_a = staging_part_path_for(
        &host_root.path().join("vault").join("peer_a_file.bin"),
        tid_a,
    );
    assert_eq!(std::fs::metadata(&part_a).unwrap().len(), half as u64);

    // 3. Peer B CANNOT resume Peer A's paused transfer UUID (and receives resume_offset: 0 — no length leak!).
    stream_b
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_a,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "peer_a_file.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: half as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream_b).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            resume_offset: 0,
            ..
        } if transfer_id == tid_a
    ));

    // 4. Different session (sid_a2) CANNOT resume sid_a1's paused in-memory transfer either!
    stream_a2
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_a,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "peer_a_file.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: half as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream_a2).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            resume_offset: 0,
            ..
        } if transfer_id == tid_a
    ));

    // 5. Same owner (spki_a, sid_a1) trying to resume with mismatched filename or size MUST be rejected!
    let (ctx_a1_resume, _c_a1r) = build_test_context_with_identity(
        Arc::clone(&module.manager),
        "peer-a",
        &spki_a,
        sid_a1,
        all_xfer,
    );
    let (mut stream_a1_resume, server_a1_resume) = BusStream::pair(BusStreamKind::Transfer, 32);
    let task_a1_resume = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx_a1_resume, server_a1_resume).await }
    });

    stream_a1_resume
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_a,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "different_name.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: half as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream_a1_resume).await,
        TransferMessage::Accept { accepted: false, .. }
    ));

    // 6. Legitimate owner (spki_a, sid_a1) with matching metadata + VerifyUpload succeeds!
    stream_a1_resume
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_a,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "peer_a_file.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: half as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut stream_a1_resume).await,
        TransferMessage::Accept {
            accepted: true,
            resume_offset,
            ..
        } if resume_offset == half as u64
    ));
    stream_a1_resume
        .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: tid_a,
            expected_sha256: expected_sha.clone(),
        }))
        .await
        .unwrap();
    stream_a1_resume
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: tid_a,
            offset: half as u64,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&full_payload[half..]),
            eof: true,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut stream_a1_resume).await; // Progress
    assert!(matches!(
        recv_transfer_msg(&mut stream_a1_resume).await,
        TransferMessage::Complete { transfer_id, ref sha256, .. }
            if transfer_id == tid_a && sha256 == &expected_sha
    ));
    assert_eq!(
        std::fs::read(host_root.path().join("vault").join("peer_a_file.bin")).unwrap(),
        full_payload
    );
    assert!(!has_any_part_files(host_root.path()));

    drop(stream_a1_resume);
    drop(stream_a2);
    drop(stream_b);
    task_a1_resume.await.unwrap().unwrap();
    task_a2.await.unwrap().unwrap();
    task_b.await.unwrap().unwrap();
}

#[tokio::test]
async fn i11_upload_requires_verify_upload_before_commit_and_cleans_on_mismatch() {
    let host_root = TempTestDir::new("i11-verify-upload");
    let existing = host_root.path().join("guarded.bin");
    std::fs::write(&existing, b"SAFE_BASELINE_CONTENT").unwrap();

    let module = Arc::new(FileTransferModule::with_root(host_root.path()));
    let (ctx, _cancel) = build_test_context(
        Arc::clone(&module.manager),
        ToolPermission {
            file_upload: true,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 32);
    let server_task = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx, server_stream).await }
    });

    // Case 1: Post-EOF VerifyUpload with WRONG SHA-256 -> rejected BEFORE commit, existing preserved!
    let bad_id = Uuid::new_v4();
    let bad_payload = b"CORRUPTED_POST_EOF_BYTES";
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: bad_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "guarded.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: bad_payload.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: bad_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(bad_payload),
            eof: true,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Progress { state: TransferState::Active, .. }
    ));
    // Must NOT have committed yet before VerifyUpload!
    assert_eq!(std::fs::read(&existing).unwrap(), b"SAFE_BASELINE_CONTENT");

    client_stream
        .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: bad_id,
            expected_sha256: "f".repeat(64),
        }))
        .await
        .unwrap();
    match recv_transfer_msg(&mut client_stream).await {
        TransferMessage::Error { transfer_id, message } => {
            assert_eq!(transfer_id, bad_id);
            assert!(message.contains("SHA-256"));
        }
        other => panic!("expected SHA-256 mismatch Error, got {other:?}"),
    }
    assert_eq!(std::fs::read(&existing).unwrap(), b"SAFE_BASELINE_CONTENT");
    assert!(!has_any_part_files(host_root.path()));

    // Case 2: Post-EOF VerifyUpload with VALID SHA-256 -> commits atomically & emits Complete!
    let ok_id = Uuid::new_v4();
    let ok_payload = b"VERIFIED_POST_EOF_COMMIT";
    let ok_sha = sha256_hex(ok_payload);
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: ok_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "verified_post_eof.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: ok_payload.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: ok_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(ok_payload),
            eof: true,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut client_stream).await; // Progress
    assert!(!host_root.path().join("verified_post_eof.bin").exists());

    client_stream
        .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: ok_id,
            expected_sha256: ok_sha.clone(),
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Complete { transfer_id, ref sha256, .. }
            if transfer_id == ok_id && sha256 == &ok_sha
    ));
    assert_eq!(
        std::fs::read(host_root.path().join("verified_post_eof.bin")).unwrap(),
        ok_payload
    );

    // Case 3: Stream closes after `Chunk { eof: true }` WITHOUT ever sending `VerifyUpload` ->
    // NEVER commits final file and removes staging `.lp.part` cleanly!
    let unverified_id = Uuid::new_v4();
    let unverified_payload = b"UNVERIFIED_MUST_NOT_COMMIT";
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: unverified_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "never_committed.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: unverified_payload.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: unverified_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(unverified_payload),
            eof: true,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut client_stream).await; // Progress

    drop(client_stream);
    server_task.await.unwrap().unwrap();
    assert!(!host_root.path().join("never_committed.bin").exists());
    assert!(!has_any_part_files(host_root.path()));
    assert_eq!(
        module.manager.get_item(unverified_id).unwrap().state,
        TransferState::Failed
    );
}

#[tokio::test]
async fn i10_controller_helpers_resume_upload_and_download_with_nonzero_offset_e2e() {
    let host_root = TempTestDir::new("i10-host");
    let ctrl_root = TempTestDir::new("i10-ctrl");

    // 192 KiB upload & download payloads with 16 KiB chunks + moderate rate limit so mid-flight
    // controller pause deterministically leaves non-zero partial bytes on disk.
    let up_payload = make_deterministic_payload(192 * 1024 + 31, 71);
    let up_expected_sha = sha256_hex(&up_payload);
    let up_src = ctrl_root.path().join("resume_up_src.bin");
    std::fs::write(&up_src, &up_payload).unwrap();

    let dl_payload = make_deterministic_payload(192 * 1024 + 59, 89);
    let dl_expected_sha = sha256_hex(&dl_payload);
    std::fs::write(host_root.path().join("resume_dl_src.bin"), &dl_payload).unwrap();

    let host_id =
        generate_self_signed_identity("host-i10", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-i10", &["localhost", "127.0.0.1"]).unwrap();

    let host_cfg = TransferConfig::with_root(host_root.path())
        .with_rate_limit(128 * 1024, 16 * 1024)
        .with_chunk_size(16 * 1024)
        .with_max_concurrent_transfers(4);
    let host_module = Arc::new(FileTransferModule::with_config(host_cfg));
    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&host_module) as Arc<dyn BusinessModule>);

    let perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission {
            file_upload: true,
            file_download: true,
            ..ToolPermission::none()
        },
    };
    let server_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(registry),
    )
    .with_authority(Arc::new(StaticAuthority::new(perm)))
    .start()
    .await
    .expect("start bus server");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(server_handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect pinned");
    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut control, Uuid::new_v4(), None, perm)
        .await
        .unwrap();

    let ctrl_manager = Arc::new(TransferManager::new(
        TransferConfig::with_root(ctrl_root.path())
            .with_rate_limit(128 * 1024, 16 * 1024)
            .with_chunk_size(16 * 1024)
            .with_max_concurrent_transfers(4),
    ));

    // --- Part A: Controller Upload Pause -> Non-zero `resume_upload` E2E ---
    let up_id = Uuid::new_v4();
    let up_req = TransferRequest {
        transfer_id: up_id,
        direction: TransferDirection::Upload,
        source_kind: TransferSourceKind::FileManager,
        local_path: up_src.to_string_lossy().into_owned(),
        remote_dir: "resumed_ups".to_string(),
        conflict_policy: ConflictPolicy::Overwrite,
    };
    let (_cancel_tx, cancel_rx) = watch::channel(false);

    let mut up_stream1 = client.open_stream(BusStreamKind::Transfer).await.unwrap();
    let up_mgr = Arc::clone(&ctrl_manager);
    let up_req_clone = up_req.clone();
    let mut up_crx = cancel_rx.clone();
    let up_task1 = tokio::spawn(async move {
        up_mgr.upload_file(&mut up_stream1, up_req_clone, &mut up_crx).await
    });

    // Wait until controller has uploaded at least 2 chunks (> 0 bytes) then pause!
    let wait_up = Instant::now();
    while ctrl_manager
        .get_item(up_id)
        .map(|i| i.transferred_bytes)
        .unwrap_or(0)
        < 32 * 1024
    {
        assert!(wait_up.elapsed() < Duration::from_secs(5), "upload did not progress");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    ctrl_manager.pause(up_id).expect("pause controller upload");
    let paused_up = up_task1.await.unwrap().expect("upload_file returns Paused item");
    assert_eq!(paused_up.state, TransferState::Paused);
    assert!(
        paused_up.transferred_bytes > 0 && paused_up.transferred_bytes < up_payload.len() as u64,
        "paused upload offset must be strictly non-zero partial: {}",
        paused_up.transferred_bytes
    );

    // Wait briefly for host stream1 cleanup to release path claim on pause/close.
    for _ in 0..40 {
        if host_module.manager.active_transfer_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let host_up_part = staging_part_path_for(
        &host_root.path().join("resumed_ups").join("resume_up_src.bin"),
        up_id,
    );
    let host_part_len = std::fs::metadata(&host_up_part).unwrap().len();
    assert!(host_part_len > 0 && host_part_len < up_payload.len() as u64);

    // Resume on a fresh Transfer stream of the SAME authorized session using `resume_upload`!
    let mut up_stream2 = client.open_stream(BusStreamKind::Transfer).await.unwrap();
    let mut up_crx2 = cancel_rx.clone();
    let completed_up = ctrl_manager
        .resume_upload(&mut up_stream2, up_req, &mut up_crx2)
        .await
        .expect("controller resume_upload must succeed with non-zero offset");
    assert_eq!(completed_up.state, TransferState::Completed);
    assert_eq!(completed_up.sha256.as_deref(), Some(up_expected_sha.as_str()));
    let host_up_final = host_root.path().join("resumed_ups").join("resume_up_src.bin");
    assert_eq!(std::fs::read(&host_up_final).unwrap(), up_payload);
    assert!(!has_any_part_files(host_root.path()));

    // --- Part B: Controller Download Pause -> Non-zero `resume_download` (NO truncation!) E2E ---
    let dl_id = Uuid::new_v4();
    let dl_req = TransferRequest {
        transfer_id: dl_id,
        direction: TransferDirection::Download,
        source_kind: TransferSourceKind::FileManager,
        local_path: "resumed_dls/from_host.bin".to_string(),
        remote_dir: String::new(),
        conflict_policy: ConflictPolicy::Overwrite,
    };

    let mut dl_stream1 = client.open_stream(BusStreamKind::Transfer).await.unwrap();
    let dl_mgr = Arc::clone(&ctrl_manager);
    let dl_req_clone = dl_req.clone();
    let mut dl_crx = cancel_rx.clone();
    let dl_task1 = tokio::spawn(async move {
        dl_mgr
            .download_file(&mut dl_stream1, dl_req_clone, "resume_dl_src.bin", &mut dl_crx)
            .await
    });

    // Wait until controller received at least 2 chunks (> 0 bytes) then pause!
    let wait_dl = Instant::now();
    while ctrl_manager
        .get_item(dl_id)
        .map(|i| i.transferred_bytes)
        .unwrap_or(0)
        < 32 * 1024
    {
        assert!(wait_dl.elapsed() < Duration::from_secs(5), "download did not progress");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    ctrl_manager.pause(dl_id).expect("pause controller download");
    let paused_dl = dl_task1.await.unwrap().expect("download_file returns Paused item");
    assert_eq!(paused_dl.state, TransferState::Paused);
    assert!(
        paused_dl.transferred_bytes > 0 && paused_dl.transferred_bytes < dl_payload.len() as u64,
        "paused download offset must be strictly non-zero partial: {}",
        paused_dl.transferred_bytes
    );

    let ctrl_dl_final = ctrl_root.path().join("resumed_dls").join("from_host.bin");
    let ctrl_dl_part = staging_part_path_for(&ctrl_dl_final, dl_id);
    let ctrl_dl_meta = staging_meta_path_for(&ctrl_dl_part);
    assert!(ctrl_dl_part.exists(), "paused download .lp.part must be preserved");
    assert!(ctrl_dl_meta.exists(), "paused download .lp.part.meta must be persisted");
    let partial_len = std::fs::metadata(&ctrl_dl_part).unwrap().len();
    assert_eq!(partial_len, paused_dl.transferred_bytes);
    assert_eq!(
        std::fs::read(&ctrl_dl_part).unwrap(),
        dl_payload[..partial_len as usize]
    );

    // Wait for host download task to release permit cleanly.
    for _ in 0..40 {
        if host_module.manager.active_transfer_count() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    // Resume using a BRAND-NEW controller `TransferManager` reading persisted `.lp.part` + `.meta`
    // to prove on-disk resumable metadata works even across controller restarts without truncation!
    let ctrl_manager_restarted = TransferManager::new(
        TransferConfig::with_root(ctrl_root.path())
            .with_rate_limit(128 * 1024, 16 * 1024)
            .with_chunk_size(16 * 1024)
            .with_max_concurrent_transfers(4),
    );
    let mut dl_stream2 = client.open_stream(BusStreamKind::Transfer).await.unwrap();
    let mut dl_crx2 = cancel_rx.clone();
    let completed_dl = ctrl_manager_restarted
        .resume_download(&mut dl_stream2, dl_req, "resume_dl_src.bin", &mut dl_crx2)
        .await
        .expect("restarted controller resume_download must succeed from non-zero offset");
    assert_eq!(completed_dl.state, TransferState::Completed);
    assert_eq!(completed_dl.sha256.as_deref(), Some(dl_expected_sha.as_str()));
    assert_eq!(std::fs::read(&ctrl_dl_final).unwrap(), dl_payload);
    assert!(!ctrl_dl_part.exists());
    assert!(!ctrl_dl_meta.exists());
    assert!(!has_any_part_files(ctrl_root.path()));

    server_handle.shutdown();
}

#[tokio::test]
async fn c09_reparse_point_and_junction_blocked_for_upload_download_and_commit() {
    let host_root = TempTestDir::new("c09-root");
    let outside = TempTestDir::new("c09-outside");
    let outside_secret = outside.path().join("outside_secret.txt");
    std::fs::write(&outside_secret, b"OUTSIDE_SECRET_CONTENT").unwrap();

    let inner_real = host_root.path().join("real_sub");
    std::fs::create_dir_all(&inner_real).unwrap();
    std::fs::write(inner_real.join("inside.txt"), b"INSIDE_FILE").unwrap();

    // Create BOTH an escaping junction/symlink AND an internal junction/symlink.
    let escape_link = host_root.path().join("escape_junc");
    let inner_link = host_root.path().join("inner_junc");
    assert!(create_dir_link_for_test(&escape_link, outside.path()));
    assert!(create_dir_link_for_test(&inner_link, &inner_real));

    // C09: Every symlink / NTFS junction / reparse point segment MUST be rejected!
    assert!(resolve_safe_path(host_root.path(), "escape_junc").is_err());
    assert!(resolve_safe_path(host_root.path(), "escape_junc/outside_secret.txt").is_err());
    assert!(resolve_safe_path(host_root.path(), "inner_junc").is_err());
    assert!(resolve_safe_path(host_root.path(), "inner_junc/inside.txt").is_err());

    let module = Arc::new(FileTransferModule::with_root(host_root.path()));
    let (ctx, _cancel) = build_test_context(
        Arc::clone(&module.manager),
        ToolPermission {
            file_upload: true,
            file_download: true,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 32);
    let server_task = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx, server_stream).await }
    });

    // Upload & Download through BOTH escaping and internal reparse points MUST be rejected.
    for (dir, file) in [
        ("escape_junc", "outside_secret.txt"),
        ("escape_junc/nested", "pwn.txt"),
        ("inner_junc", "inside.txt"),
    ] {
        let up_id = Uuid::new_v4();
        client_stream
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: up_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: file.to_string(),
                remote_dir: dir.to_string(),
                total_bytes: 12,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut client_stream).await,
            TransferMessage::Accept {
                transfer_id,
                accepted: false,
                ..
            } if transfer_id == up_id
        ));

        let dl_id = Uuid::new_v4();
        client_stream
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: dl_id,
                direction: TransferDirection::Download,
                source_kind: TransferSourceKind::FileManager,
                file_name: file.to_string(),
                remote_dir: dir.to_string(),
                total_bytes: 0,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut client_stream).await,
            TransferMessage::Accept {
                transfer_id,
                accepted: false,
                ..
            } if transfer_id == dl_id
        ));
    }

    assert_eq!(
        std::fs::read(&outside_secret).unwrap(),
        b"OUTSIDE_SECRET_CONTENT"
    );
    assert!(!outside.path().join("nested").exists());
    assert!(!has_any_part_files(outside.path()));
    assert!(!has_any_part_files(host_root.path()));

    let _ = std::fs::remove_dir(&escape_link).or_else(|_| std::fs::remove_file(&escape_link));
    let _ = std::fs::remove_dir(&inner_link).or_else(|_| std::fs::remove_file(&inner_link));
    drop(client_stream);
    server_task.await.unwrap().unwrap();
}

// ============================================================================
// Wave 5 Final Polish Regression Tests: N03, C08, C09, C10, I12
// ============================================================================

#[tokio::test]
async fn n03_evicting_completed_transfer_preserves_active_transfer_path_reservation_wire() {
    let host_root = TempTestDir::new("n03-wire");
    let cfg = TransferConfig::with_root(host_root.path())
        .with_max_concurrent_transfers(4)
        .with_max_terminal_history(2);
    let module = Arc::new(FileTransferModule::with_config(cfg));
    let (ctx, _cancel) = build_test_context(
        Arc::clone(&module.manager),
        ToolPermission {
            file_upload: true,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 64);
    let server_task = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx, server_stream).await }
    });

    // 1. Transfer 1 completes on `shared.bin`.
    let id1 = Uuid::new_v4();
    let body1 = b"FIRST_COMPLETED_UPLOAD";
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: id1,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "shared.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: body1.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    client_stream
        .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: id1,
            expected_sha256: sha256_hex(body1),
        }))
        .await
        .unwrap();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: id1,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(body1),
            eof: true,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut client_stream).await; // Progress
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Complete { transfer_id, .. } if transfer_id == id1
    ));

    // 2. Transfer 2 starts ACTIVE on the exact same `shared.bin` and holds the reservation.
    let id2 = Uuid::new_v4();
    let body2 = b"SECOND_ACTIVE_UPLOAD_CONTENT";
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: id2,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "shared.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: body2.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: id2,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&body2[..10]),
            eof: false,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut client_stream).await; // Progress

    // 3. Complete 2 unrelated uploads so Transfer 1 is EVICTED from `terminal_history` (cap = 2).
    for name in ["evict_a.bin", "evict_b.bin"] {
        let fid = Uuid::new_v4();
        let fbody = b"filler";
        client_stream
            .send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: fid,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: name.to_string(),
                remote_dir: String::new(),
                total_bytes: fbody.len() as u64,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut client_stream).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
        client_stream
            .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
                transfer_id: fid,
                expected_sha256: sha256_hex(fbody),
            }))
            .await
            .unwrap();
        client_stream
            .send(BusFrame::Transfer(TransferMessage::Chunk {
                transfer_id: fid,
                offset: 0,
                data_b64: base64::engine::general_purpose::STANDARD.encode(fbody),
                eof: true,
            }))
            .await
            .unwrap();
        let _ = recv_transfer_msg(&mut client_stream).await; // Progress
        assert!(matches!(
            recv_transfer_msg(&mut client_stream).await,
            TransferMessage::Complete { transfer_id, .. } if transfer_id == fid
        ));
    }
    assert!(
        module.manager.get_item(id1).is_none(),
        "Transfer 1 must have been evicted by max_terminal_history=2"
    );

    // 4. Transfer 3 targeting `shared.bin` MUST STILL be rejected because Transfer 2 owns P!
    let id3 = Uuid::new_v4();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: id3,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "shared.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 16,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == id3
    ));

    // 5. Transfer 2 completes cleanly -> path reservation is released.
    client_stream
        .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: id2,
            expected_sha256: sha256_hex(body2),
        }))
        .await
        .unwrap();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: id2,
            offset: 10,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&body2[10..]),
            eof: true,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut client_stream).await; // Progress
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Complete { transfer_id, .. } if transfer_id == id2
    ));
    assert_eq!(std::fs::read(host_root.path().join("shared.bin")).unwrap(), body2);

    drop(client_stream);
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn c09_handle_anchored_dir_creation_confined_commit_and_reparse_at_parent_and_target_rejected() {
    let host_root = TempTestDir::new("c09-anchored-root");
    let outside = TempTestDir::new("c09-anchored-outside");
    let outside_secret = outside.path().join("secret.txt");
    std::fs::write(&outside_secret, b"OUTSIDE_UNTOUCHED_SECRET").unwrap();

    // Create an intermediate parent directory containing a nested junction/symlink to `outside`.
    let parent_wrap = host_root.path().join("parent_wrap");
    std::fs::create_dir_all(&parent_wrap).unwrap();
    let mid_reparse = parent_wrap.join("mid_link");
    assert!(create_dir_link_for_test(&mid_reparse, outside.path()));

    let module = Arc::new(FileTransferModule::with_root(host_root.path()));
    let (ctx, _cancel) = build_test_context(
        Arc::clone(&module.manager),
        ToolPermission {
            file_upload: true,
            file_download: true,
            ..ToolPermission::none()
        },
    );
    let (mut client_stream, server_stream) = BusStream::pair(BusStreamKind::Transfer, 64);
    let server_task = tokio::spawn({
        let m = Arc::clone(&module);
        async move { m.handle(ctx, server_stream).await }
    });

    // 1. Handle-anchored nested directory creation + non-overwrite commit (`ConflictPolicy::Rename`)
    //    followed by overwrite handle commit (`ConflictPolicy::Overwrite`) into the same nested path.
    let nested_id1 = Uuid::new_v4();
    let payload_v1 = b"ANCHORED_NESTED_PAYLOAD_V1";
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: nested_id1,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "nested.bin".to_string(),
            remote_dir: "deep/lvl1/lvl2".to_string(),
            total_bytes: payload_v1.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Rename,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    client_stream
        .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: nested_id1,
            expected_sha256: sha256_hex(payload_v1),
        }))
        .await
        .unwrap();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: nested_id1,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(payload_v1),
            eof: true,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut client_stream).await; // Progress
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Complete { transfer_id, ref saved_path, .. }
            if transfer_id == nested_id1 && saved_path == "deep/lvl1/lvl2/nested.bin"
    ));

    let nested_file = host_root
        .path()
        .join("deep")
        .join("lvl1")
        .join("lvl2")
        .join("nested.bin");
    assert_eq!(std::fs::read(&nested_file).unwrap(), payload_v1);

    // Overwrite same file via open-handle confined commit.
    let nested_id2 = Uuid::new_v4();
    let payload_v2 = b"ANCHORED_NESTED_OVERWRITE_V2_LONGER";
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: nested_id2,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "nested.bin".to_string(),
            remote_dir: "deep/lvl1/lvl2".to_string(),
            total_bytes: payload_v2.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    client_stream
        .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: nested_id2,
            expected_sha256: sha256_hex(payload_v2),
        }))
        .await
        .unwrap();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: nested_id2,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(payload_v2),
            eof: true,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut client_stream).await; // Progress
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Complete { transfer_id, .. } if transfer_id == nested_id2
    ));
    assert_eq!(std::fs::read(&nested_file).unwrap(), payload_v2);

    // 2. Intermediate parent directory reparse point (`parent_wrap/mid_link/sub/pwn.txt`) MUST be rejected!
    let mid_up_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: mid_up_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "pwn.txt".to_string(),
            remote_dir: "parent_wrap/mid_link/sub".to_string(),
            total_bytes: 16,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == mid_up_id
    ));
    assert!(!outside.path().join("sub").exists());

    // 3. Reparse point planted at the FINAL target path AFTER Start accepted and BEFORE commit
    //    (simulating commit-time TOCTOU swap!) MUST be rejected at commit time without modifying
    //    the external target, and `.lp.part` must be cleaned up!
    let swap_id = Uuid::new_v4();
    let swap_payload = b"ATTEMPT_COMMIT_INTO_REPARSE";
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: swap_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "swapped_target.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: swap_payload.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut client_stream).await,
        TransferMessage::Accept { accepted: true, .. }
    ));
    client_stream
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: swap_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(swap_payload),
            eof: true,
        }))
        .await
        .unwrap();
    let _ = recv_transfer_msg(&mut client_stream).await; // Progress (waiting for VerifyUpload)

    // Now plant a reparse point / junction right at `swapped_target.bin` before VerifyUpload triggers commit!
    let swapped_target = host_root.path().join("swapped_target.bin");
    assert!(create_dir_link_for_test(&swapped_target, outside.path()));

    client_stream
        .send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: swap_id,
            expected_sha256: sha256_hex(swap_payload),
        }))
        .await
        .unwrap();
    assert!(
        matches!(
            recv_transfer_msg(&mut client_stream).await,
            TransferMessage::Error { transfer_id, .. } if transfer_id == swap_id
        ),
        "commit MUST reject reparse point swapped at final target path"
    );
    assert_eq!(
        std::fs::read(&outside_secret).unwrap(),
        b"OUTSIDE_UNTOUCHED_SECRET"
    );
    assert!(!has_any_part_files(host_root.path()));

    let _ = std::fs::remove_dir(&swapped_target).or_else(|_| std::fs::remove_file(&swapped_target));
    let _ = std::fs::remove_dir(&mid_reparse).or_else(|_| std::fs::remove_file(&mid_reparse));
    drop(client_stream);
    server_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn c10_disk_backed_resume_enforces_conflict_policy_and_same_instance_session_id() {
    let host_root = TempTestDir::new("c10-disk-resume");
    let full_payload = make_deterministic_payload(128 * 1024 + 23, 67);
    let expected_sha = sha256_hex(&full_payload);
    let half = 64 * 1024;

    let all_xfer = ToolPermission {
        file_upload: true,
        file_download: true,
        ..ToolPermission::none()
    };
    let spki_a = "a".repeat(64);
    let spki_b = "b".repeat(64);
    let sid_1 = Uuid::new_v4();
    let sid_2 = Uuid::new_v4();
    let sid_restarted = Uuid::new_v4();

    // Use `max_terminal_history = 1` on `module1` so we can cleanly test SAME-INSTANCE disk-backed
    // resume when the in-memory `entries` map no longer holds the record!
    let cfg1 = TransferConfig::with_root(host_root.path()).with_max_terminal_history(1);
    let module1 = Arc::new(FileTransferModule::with_config(cfg1));

    // --- Part 1: Upload first half on (spki_a, sid_1) with Overwrite, then pause & close stream ---
    let tid_main = Uuid::new_v4();
    {
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&module1.manager),
            "peer-a",
            &spki_a,
            sid_1,
            all_xfer,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
        let task = tokio::spawn({
            let m = Arc::clone(&module1);
            async move { m.handle(ctx, srv).await }
        });
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_main,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "persisted.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
        s.send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: tid_main,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&full_payload[..half]),
            eof: false,
        }))
        .await
        .unwrap();
        let _ = recv_transfer_msg(&mut s).await; // Progress
        drop(s);
        task.await.unwrap().unwrap();
    }

    let final_dest = host_root.path().join("vault").join("persisted.bin");
    let part_path = staging_part_path_for(&final_dest, tid_main);
    let meta_path = staging_meta_path_for(&part_path);
    assert!(part_path.exists() && meta_path.exists());
    let saved_part_bytes = std::fs::read(&part_path).unwrap();
    let saved_meta_bytes = std::fs::read(&meta_path).unwrap();

    // In-memory resume with MISMATCHED `conflict_policy` (`Rename` instead of `Overwrite`) MUST fail!
    {
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&module1.manager),
            "peer-a",
            &spki_a,
            sid_1,
            all_xfer,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 16);
        let task = tokio::spawn({
            let m = Arc::clone(&module1);
            async move { m.handle(ctx, srv).await }
        });
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_main,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "persisted.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: half as u64,
            conflict_policy: ConflictPolicy::Rename,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept {
                transfer_id,
                accepted: false,
                resume_offset: 0,
                ..
            } if transfer_id == tid_main
        ));
        drop(s);
        task.await.unwrap().unwrap();
    }

    // --- Part 2: Disk-backed resume on the SAME live server instance `module1` ---
    // Evict `tid_main` from `module1`'s in-memory map (cancel + push 1 terminal filler), then
    // restore the exact `.lp.part` + `.lp.part.meta` written by `module1` so `handle_start_upload`
    // hits the disk-backed resume path inside the SAME live instance!
    module1
        .manager
        .cancel_for_owner(&TransferOwner::new(&spki_a, sid_1), tid_main, None)
        .unwrap();
    let filler_id = Uuid::new_v4();
    module1
        .manager
        .enqueue(TransferRequest {
            transfer_id: filler_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            local_path: "filler.bin".to_string(),
            remote_dir: String::new(),
            conflict_policy: ConflictPolicy::Overwrite,
        })
        .await
        .unwrap();
    module1.manager.cancel(filler_id, None).unwrap();
    assert!(
        module1.manager.get_item(tid_main).is_none(),
        "tid_main must be absent from in-memory map to exercise disk-backed same-instance resume"
    );
    std::fs::write(&part_path, &saved_part_bytes).unwrap();
    std::fs::write(&meta_path, &saved_meta_bytes).unwrap();

    // 2a. Same live instance `module1`, SAME `spki_a`, DIFFERENT `session_id = sid_2` -> REJECTED!
    {
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&module1.manager),
            "peer-a",
            &spki_a,
            sid_2,
            all_xfer,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 16);
        let task = tokio::spawn({
            let m = Arc::clone(&module1);
            async move { m.handle(ctx, srv).await }
        });
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_main,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "persisted.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: half as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(
            matches!(
                recv_transfer_msg(&mut s).await,
                TransferMessage::Accept {
                    transfer_id,
                    accepted: false,
                    resume_offset: 0,
                    ..
                } if transfer_id == tid_main
            ),
            "same-instance disk-backed resume with mismatched session_id MUST be rejected"
        );
        drop(s);
        task.await.unwrap().unwrap();
    }

    // --- Part 3: Cross-restart disk-backed resume on BRAND-NEW server instances (C10) ---
    let sid_3 = Uuid::new_v4();

    // 3a. Cross-restart resume with PRESERVED `session_id = sid_1` (same peer, same session,
    //     matching full metadata) SUCCEEDS without needing a session-rebinding grant!
    {
        let module2_preserved = Arc::new(FileTransferModule::with_root(host_root.path()));
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&module2_preserved.manager),
            "peer-a",
            &spki_a,
            sid_1,
            all_xfer,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
        let task = tokio::spawn({
            let m = Arc::clone(&module2_preserved);
            async move { m.handle(ctx, srv).await }
        });
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_main,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "persisted.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: half as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept {
                transfer_id,
                accepted: true,
                resume_offset,
                ..
            } if transfer_id == tid_main && resume_offset == half as u64
        ));
        s.send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: tid_main,
            expected_sha256: expected_sha.clone(),
        }))
        .await
        .unwrap();
        s.send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: tid_main,
            offset: half as u64,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&full_payload[half..]),
            eof: true,
        }))
        .await
        .unwrap();
        let _ = recv_transfer_msg(&mut s).await; // Progress
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Complete { transfer_id, ref sha256, .. }
                if transfer_id == tid_main && sha256 == &expected_sha
        ));
        drop(s);
        task.await.unwrap().unwrap();
        assert_eq!(std::fs::read(&final_dest).unwrap(), full_payload);
        assert!(!has_any_part_files(host_root.path()));
    }

    // Restore the paused pre-restart staging state to test different-session cross-restart rules!
    let _ = std::fs::remove_file(&final_dest);
    std::fs::write(&part_path, &saved_part_bytes).unwrap();
    std::fs::write(&meta_path, &saved_meta_bytes).unwrap();

    let module2 = Arc::new(FileTransferModule::with_root(host_root.path()));

    // 3b. UNAUTHORIZED different-session cross-restart resume (`sid_restarted != sid_1`) MUST BE
    //     REJECTED FAIL-CLOSED even when `owner_spki_sha256` and the FULL metadata tuple match!
    {
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&module2.manager),
            "peer-a",
            &spki_a,
            sid_restarted,
            all_xfer,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 16);
        let task = tokio::spawn({
            let m = Arc::clone(&module2);
            async move { m.handle(ctx, srv).await }
        });
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_main,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "persisted.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: half as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(
            matches!(
                recv_transfer_msg(&mut s).await,
                TransferMessage::Accept {
                    transfer_id,
                    accepted: false,
                    resume_offset: 0,
                    ..
                } if transfer_id == tid_main
            ),
            "C10: unauthorized different-session cross-restart resume MUST be rejected fail-closed"
        );
        drop(s);
        task.await.unwrap().unwrap();
    }

    // 3c. Legacy metadata missing `manager_instance_id` ALSO fails closed on mismatched `session_id`!
    {
        let mut legacy_json: serde_json::Value =
            serde_json::from_slice(&saved_meta_bytes).unwrap();
        legacy_json
            .as_object_mut()
            .unwrap()
            .remove("manager_instance_id");
        std::fs::write(&meta_path, serde_json::to_vec(&legacy_json).unwrap()).unwrap();

        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&module2.manager),
            "peer-a",
            &spki_a,
            sid_restarted,
            all_xfer,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 16);
        let task = tokio::spawn({
            let m = Arc::clone(&module2);
            async move { m.handle(ctx, srv).await }
        });
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_main,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "persisted.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: half as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept {
                transfer_id,
                accepted: false,
                resume_offset: 0,
                ..
            } if transfer_id == tid_main
        ));
        drop(s);
        task.await.unwrap().unwrap();

        // Restore real metadata written by `module1`.
        std::fs::write(&meta_path, &saved_meta_bytes).unwrap();
    }

    // 3d. `authorize_restart_resume` MUST verify persisted `(owner_spki, original_session_id)`:
    //     wrong SPKI or wrong original_session_id MUST be rejected with Unauthorized!
    assert!(matches!(
        module2
            .manager
            .authorize_restart_resume(tid_main, &spki_b, sid_1, sid_restarted),
        Err(FoundationError::Unauthorized(_))
    ));
    assert!(matches!(
        module2
            .manager
            .authorize_restart_resume(tid_main, &spki_a, sid_2, sid_restarted),
        Err(FoundationError::Unauthorized(_))
    ));

    // Register explicit one-time restart-resume grant for `(tid_main, spki_a, sid_1 -> sid_restarted)`.
    module2
        .manager
        .authorize_restart_resume(tid_main, &spki_a, sid_1, sid_restarted)
        .expect("explicit restart-resume authorization should succeed");

    // 3e. Even WITH a valid grant for `(spki_a, sid_restarted)`:
    //     - Different peer (`spki_b`) -> REJECTED!
    //     - Different unauthorized session (`sid_3`) -> REJECTED!
    //     - Mismatched `conflict_policy`, `remote_dir`, or `total_bytes` -> REJECTED!
    for (spki, sid, policy, remote_dir, total_len) in [
        (&spki_b, sid_restarted, ConflictPolicy::Overwrite, "vault", full_payload.len() as u64),
        (&spki_a, sid_3, ConflictPolicy::Overwrite, "vault", full_payload.len() as u64),
        (&spki_a, sid_restarted, ConflictPolicy::Rename, "vault", full_payload.len() as u64),
        (&spki_a, sid_restarted, ConflictPolicy::Skip, "vault", full_payload.len() as u64),
        (&spki_a, sid_restarted, ConflictPolicy::Overwrite, "other_dir", full_payload.len() as u64),
        (&spki_a, sid_restarted, ConflictPolicy::Overwrite, "vault", (full_payload.len() + 1) as u64),
    ] {
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&module2.manager),
            "peer-check",
            spki,
            sid,
            all_xfer,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 16);
        let task = tokio::spawn({
            let m = Arc::clone(&module2);
            async move { m.handle(ctx, srv).await }
        });
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_main,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "persisted.bin".to_string(),
            remote_dir: remote_dir.to_string(),
            total_bytes: total_len,
            resume_offset: half as u64,
            conflict_policy: policy,
        }))
        .await
        .unwrap();
        assert!(
            matches!(
                recv_transfer_msg(&mut s).await,
                TransferMessage::Accept {
                    transfer_id,
                    accepted: false,
                    resume_offset: 0,
                    ..
                } if transfer_id == tid_main
            ),
            "cross-restart resume with mismatched identity/tuple ({sid}, {policy:?}, {remote_dir}, {total_len}) MUST be rejected"
        );
        drop(s);
        task.await.unwrap().unwrap();
    }

    // 3f. Legitimate explicitly authorized restart-resume on `module2` with `(spki_a, sid_restarted)`
    //     and matching FULL tuple SUCCEEDS, consumes the one-time grant, and rebinds to `sid_restarted`!
    let split_mid = half + 16 * 1024;
    {
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&module2.manager),
            "peer-a",
            &spki_a,
            sid_restarted,
            all_xfer,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
        let task = tokio::spawn({
            let m = Arc::clone(&module2);
            async move { m.handle(ctx, srv).await }
        });
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_main,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "persisted.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: half as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept {
                transfer_id,
                accepted: true,
                resume_offset,
                ..
            } if transfer_id == tid_main && resume_offset == half as u64
        ));
        // Upload an intermediate chunk and pause cleanly so `.lp.part.meta` persists `sid_restarted`.
        s.send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: tid_main,
            offset: half as u64,
            data_b64: base64::engine::general_purpose::STANDARD
                .encode(&full_payload[half..split_mid]),
            eof: false,
        }))
        .await
        .unwrap();
        let _ = recv_transfer_msg(&mut s).await; // Progress
        drop(s);
        task.await.unwrap().unwrap();
    }

    // 3g. Verify one-time consumption & rebinding: old `sid_1` AND third `sid_3` are BOTH rejected!
    for rejected_sid in [sid_1, sid_3] {
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&module2.manager),
            "peer-a",
            &spki_a,
            rejected_sid,
            all_xfer,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 16);
        let task = tokio::spawn({
            let m = Arc::clone(&module2);
            async move { m.handle(ctx, srv).await }
        });
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_main,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "persisted.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: split_mid as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(
            matches!(
                recv_transfer_msg(&mut s).await,
                TransferMessage::Accept {
                    transfer_id,
                    accepted: false,
                    resume_offset: 0,
                    ..
                } if transfer_id == tid_main
            ),
            "after one-time grant rebinding to sid_restarted, session {rejected_sid} MUST be rejected"
        );
        drop(s);
        task.await.unwrap().unwrap();
    }

    // 3h. Rebound session `sid_restarted` completes the remaining bytes with exact SHA-256 fidelity!
    {
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&module2.manager),
            "peer-a",
            &spki_a,
            sid_restarted,
            all_xfer,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
        let task = tokio::spawn({
            let m = Arc::clone(&module2);
            async move { m.handle(ctx, srv).await }
        });
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: tid_main,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "persisted.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: split_mid as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept {
                transfer_id,
                accepted: true,
                resume_offset,
                ..
            } if transfer_id == tid_main && resume_offset == split_mid as u64
        ));
        s.send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: tid_main,
            expected_sha256: expected_sha.clone(),
        }))
        .await
        .unwrap();
        s.send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: tid_main,
            offset: split_mid as u64,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&full_payload[split_mid..]),
            eof: true,
        }))
        .await
        .unwrap();
        let _ = recv_transfer_msg(&mut s).await; // Progress
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Complete { transfer_id, ref sha256, .. }
                if transfer_id == tid_main && sha256 == &expected_sha
        ));
        drop(s);
        task.await.unwrap().unwrap();
    }

    assert_eq!(std::fs::read(&final_dest).unwrap(), full_payload);
    assert!(!has_any_part_files(host_root.path()));
}

#[tokio::test]
async fn i12_stream_cleanup_paused_records_bounded_by_cap_and_ttl_with_staging_cleanup() {
    let host_root = TempTestDir::new("i12-stream-cleanup");
    let spki = "c".repeat(64);
    let sid = Uuid::new_v4();
    let perms = ToolPermission {
        file_upload: true,
        ..ToolPermission::none()
    };

    // --- Part A: Paused cap (max_paused_transfers = 2) under generous TTL ---
    let cfg_cap = TransferConfig::with_root(host_root.path())
        .with_max_paused_transfers(2)
        .with_paused_retention_ttl(Duration::from_secs(60));
    let module_cap = Arc::new(FileTransferModule::with_config(cfg_cap));

    let mut ids = Vec::new();
    let mut parts = Vec::new();
    let mut metas = Vec::new();

    // Open and abruptly close 3 streams mid-upload so `cleanup_on_stream_end` marks each Paused.
    for idx in 0..3 {
        let id = Uuid::new_v4();
        let name = format!("abandoned_{idx}.bin");
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&module_cap.manager),
            "ctrl-i12",
            &spki,
            sid,
            perms,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 16);
        let task = tokio::spawn({
            let m = Arc::clone(&module_cap);
            async move { m.handle(ctx, srv).await }
        });

        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::WindowDrop,
            file_name: name.clone(),
            remote_dir: String::new(),
            total_bytes: 16 * 1024,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
        s.send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(b"partial-chunk-bytes"),
            eof: false,
        }))
        .await
        .unwrap();
        let _ = recv_transfer_msg(&mut s).await; // Progress

        // Closing stream triggers `cleanup_on_stream_end` -> Paused + I12 cap enforcement!
        drop(s);
        task.await.unwrap().unwrap();

        let part = staging_part_path_for(&host_root.path().join(&name), id);
        let meta = staging_meta_path_for(&part);
        ids.push(id);
        parts.push(part);
        metas.push(meta);
    }

    // Cap = 2: oldest paused entry (idx 0) MUST be evicted and its `.lp.part` + `.meta` deleted!
    assert_eq!(module_cap.manager.paused_transfer_count(), 2);
    assert!(module_cap.manager.get_item(ids[0]).is_none());
    assert!(!parts[0].exists(), "evicted stream-cleanup .lp.part must be deleted");
    assert!(!metas[0].exists(), "evicted stream-cleanup .lp.part.meta must be deleted");
    assert!(module_cap.manager.get_item(ids[1]).is_some());
    assert!(module_cap.manager.get_item(ids[2]).is_some());
    assert!(parts[1].exists() && metas[1].exists());
    assert!(parts[2].exists() && metas[2].exists());

    // --- Part B: Paused TTL expiration cleans up stream-cleanup `.lp.part` + `.meta` ---
    let ttl_root = TempTestDir::new("i12-stream-ttl");
    let cfg_ttl = TransferConfig::with_root(ttl_root.path())
        .with_max_paused_transfers(8)
        .with_paused_retention_ttl(Duration::from_millis(60));
    let module_ttl = Arc::new(FileTransferModule::with_config(cfg_ttl));

    let ttl_id = Uuid::new_v4();
    {
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&module_ttl.manager),
            "ctrl-i12-ttl",
            &spki,
            sid,
            perms,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 16);
        let task = tokio::spawn({
            let m = Arc::clone(&module_ttl);
            async move { m.handle(ctx, srv).await }
        });
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: ttl_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::WindowDrop,
            file_name: "ttl_stream.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 16 * 1024,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
        s.send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: ttl_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(b"partial-chunk-bytes"),
            eof: false,
        }))
        .await
        .unwrap();
        let _ = recv_transfer_msg(&mut s).await; // Progress
        drop(s);
        task.await.unwrap().unwrap();
    }

    let ttl_part = staging_part_path_for(&ttl_root.path().join("ttl_stream.bin"), ttl_id);
    let ttl_meta = staging_meta_path_for(&ttl_part);
    assert_eq!(module_ttl.manager.paused_transfer_count(), 1);
    assert!(ttl_part.exists() && ttl_meta.exists());

    // Wait past `paused_retention_ttl` (60ms) and trigger resume attempt on a new stream.
    tokio::time::sleep(Duration::from_millis(120)).await;

    let (ctx, _cancel) = build_test_context_with_identity(
        Arc::clone(&module_ttl.manager),
        "ctrl-i12-ttl",
        &spki,
        sid,
        perms,
    );
    let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 16);
    let task = tokio::spawn({
        let m = Arc::clone(&module_ttl);
        async move { m.handle(ctx, srv).await }
    });

    // Trying to resume expired `ttl_id` triggers TTL sweep and MUST be rejected with files cleaned up!
    s.send(BusFrame::Transfer(TransferMessage::Start {
        transfer_id: ttl_id,
        direction: TransferDirection::Upload,
        source_kind: TransferSourceKind::WindowDrop,
        file_name: "ttl_stream.bin".to_string(),
        remote_dir: String::new(),
        total_bytes: 16 * 1024,
        resume_offset: 19,
        conflict_policy: ConflictPolicy::Overwrite,
    }))
    .await
    .unwrap();
    assert!(matches!(
        recv_transfer_msg(&mut s).await,
        TransferMessage::Accept {
            transfer_id,
            accepted: false,
            ..
        } if transfer_id == ttl_id
    ));

    assert_eq!(module_ttl.manager.paused_transfer_count(), 0);
    assert!(module_ttl.manager.get_item(ttl_id).is_none());
    assert!(!ttl_part.exists() && !ttl_meta.exists());
    assert!(!has_any_part_files(ttl_root.path()));

    drop(s);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn c09_staging_cleanup_refuses_reparse_or_symlink_and_preserves_external_targets() {
    let host_root = TempTestDir::new("c09-cleanup-root");
    let outside = TempTestDir::new("c09-cleanup-outside");

    let outside_secret = outside.path().join("external_secret.txt");
    let secret_bytes = b"EXTERNAL_SECRET_MUST_NEVER_BE_TRUNCATED_OR_DELETED_BY_CLEANUP";
    std::fs::write(&outside_secret, secret_bytes).unwrap();

    let spki = "d".repeat(64);
    let sid = Uuid::new_v4();
    let owner = TransferOwner::new(&spki, sid);
    let perms = ToolPermission {
        file_upload: true,
        ..ToolPermission::none()
    };
    let module = Arc::new(FileTransferModule::with_root(host_root.path()));

    // Helper: start an upload, send partial chunk, close stream cleanly so the transfer is Paused
    // with `.lp.part` + `.lp.part.meta` persisted on disk and no open file handle.
    let start_and_pause = |file_name: &'static str, remote_dir: &'static str| {
        let m = Arc::clone(&module);
        let spki = spki.clone();
        async move {
            let tid = Uuid::new_v4();
            let (ctx, _cancel) = build_test_context_with_identity(
                Arc::clone(&m.manager),
                "ctrl-c09-clean",
                &spki,
                sid,
                perms,
            );
            let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 16);
            let task = tokio::spawn(async move { m.handle(ctx, srv).await });
            s.send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: tid,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                file_name: file_name.to_string(),
                remote_dir: remote_dir.to_string(),
                total_bytes: 32 * 1024,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
            assert!(matches!(
                recv_transfer_msg(&mut s).await,
                TransferMessage::Accept { accepted: true, .. }
            ));
            s.send(BusFrame::Transfer(TransferMessage::Chunk {
                transfer_id: tid,
                offset: 0,
                data_b64: base64::engine::general_purpose::STANDARD.encode(b"partial-staging-data"),
                eof: false,
            }))
            .await
            .unwrap();
            let _ = recv_transfer_msg(&mut s).await; // Progress
            drop(s);
            task.await.unwrap().unwrap();
            tid
        }
    };

    // --- Case 1: Reparse point / junction planted at `.lp.part.meta` ---
    let tid_meta_junc = start_and_pause("meta_junc.bin", "").await;
    let part_1 = staging_part_path_for(&host_root.path().join("meta_junc.bin"), tid_meta_junc);
    let meta_1 = staging_meta_path_for(&part_1);
    assert!(part_1.exists() && meta_1.exists());
    std::fs::remove_file(&meta_1).unwrap();
    assert!(
        create_dir_link_for_test(&meta_1, outside.path()),
        "test environment must support directory symlink or Windows NTFS junction"
    );

    module
        .manager
        .cancel_for_owner(&owner, tid_meta_junc, Some("c09 meta junction".to_string()))
        .expect("cancel proceeds safely");
    assert!(
        !part_1.exists(),
        "legitimate regular .lp.part sibling must still be deleted via handle-based cleanup"
    );
    assert!(
        std::fs::symlink_metadata(&meta_1).is_ok(),
        "reparse point / junction at .lp.part.meta must be refused, not followed"
    );
    assert_eq!(std::fs::read(&outside_secret).unwrap(), secret_bytes);
    let _ = std::fs::remove_dir(&meta_1).or_else(|_| std::fs::remove_file(&meta_1));

    // --- Case 2: Reparse point / junction planted at `.lp.part` ---
    let tid_part_junc = start_and_pause("part_junc.bin", "").await;
    let part_2 = staging_part_path_for(&host_root.path().join("part_junc.bin"), tid_part_junc);
    let meta_2 = staging_meta_path_for(&part_2);
    assert!(part_2.exists() && meta_2.exists());
    std::fs::remove_file(&part_2).unwrap();
    assert!(create_dir_link_for_test(&part_2, outside.path()));

    module
        .manager
        .cancel_for_owner(&owner, tid_part_junc, Some("c09 part junction".to_string()))
        .expect("cancel proceeds safely");
    assert!(
        !meta_2.exists(),
        "legitimate regular .lp.part.meta sibling must still be deleted via handle-based cleanup"
    );
    assert!(
        std::fs::symlink_metadata(&part_2).is_ok(),
        "reparse point / junction at .lp.part must be refused, not followed"
    );
    assert_eq!(std::fs::read(&outside_secret).unwrap(), secret_bytes);
    let _ = std::fs::remove_dir(&part_2).or_else(|_| std::fs::remove_file(&part_2));

    // --- Case 3: File symlink planted at `.lp.part` AND `.lp.part.meta` pointing directly to
    //     `outside_secret` (runs whenever OS permits file symlinks) ---
    let tid_file_link = start_and_pause("file_link.bin", "").await;
    let part_3 = staging_part_path_for(&host_root.path().join("file_link.bin"), tid_file_link);
    let meta_3 = staging_meta_path_for(&part_3);
    assert!(part_3.exists() && meta_3.exists());
    std::fs::remove_file(&part_3).unwrap();
    std::fs::remove_file(&meta_3).unwrap();
    let created_part_sym = try_create_file_symlink_for_test(&part_3, &outside_secret);
    let created_meta_sym = try_create_file_symlink_for_test(&meta_3, &outside_secret);
    if created_part_sym || created_meta_sym {
        module
            .manager
            .cancel_for_owner(&owner, tid_file_link, Some("c09 file symlink".to_string()))
            .expect("cancel proceeds safely");
        assert_eq!(
            std::fs::read(&outside_secret).unwrap(),
            secret_bytes,
            "C09: external symlink target MUST NOT be truncated, modified, or deleted by cleanup"
        );
        if created_part_sym {
            assert!(
                std::fs::symlink_metadata(&part_3).is_ok(),
                "file symlink at .lp.part must be refused by handle-anchored cleanup"
            );
            let _ = std::fs::remove_file(&part_3);
        }
        if created_meta_sym {
            assert!(
                std::fs::symlink_metadata(&meta_3).is_ok(),
                "file symlink at .lp.part.meta must be refused by handle-anchored cleanup"
            );
            let _ = std::fs::remove_file(&meta_3);
        }
    }

    // --- Case 4: Parent subdir swapped with junction pointing to `outside` containing EXACT
    //     same-basename decoy `.lp.part` & `.lp.part.meta` files! ---
    let tid_parent_junc = start_and_pause("nested_victim.bin", "swap_parent").await;
    let parent_dir = host_root.path().join("swap_parent");
    let part_4 = staging_part_path_for(&parent_dir.join("nested_victim.bin"), tid_parent_junc);
    let part_4_name = part_4.file_name().unwrap().to_os_string();
    let meta_4_name = staging_meta_path_for(&part_4)
        .file_name()
        .unwrap()
        .to_os_string();

    let decoy_part = outside.path().join(&part_4_name);
    let decoy_meta = outside.path().join(&meta_4_name);
    std::fs::write(&decoy_part, b"OUTSIDE_DECOY_PART_UNTOUCHED").unwrap();
    std::fs::write(&decoy_meta, b"OUTSIDE_DECOY_META_UNTOUCHED").unwrap();

    std::fs::remove_dir_all(&parent_dir).unwrap();
    assert!(create_dir_link_for_test(&parent_dir, outside.path()));

    module
        .manager
        .cancel_for_owner(
            &owner,
            tid_parent_junc,
            Some("c09 parent dir junction".to_string()),
        )
        .expect("cancel proceeds safely");

    assert_eq!(
        std::fs::read(&decoy_part).unwrap(),
        b"OUTSIDE_DECOY_PART_UNTOUCHED",
        "C09: anchored cleanup MUST refuse parent directory junction and leave external decoy .lp.part untouched"
    );
    assert_eq!(
        std::fs::read(&decoy_meta).unwrap(),
        b"OUTSIDE_DECOY_META_UNTOUCHED",
        "C09: anchored cleanup MUST refuse parent directory junction and leave external decoy .lp.part.meta untouched"
    );
    assert_eq!(std::fs::read(&outside_secret).unwrap(), secret_bytes);
    let _ = std::fs::remove_dir(&parent_dir).or_else(|_| std::fs::remove_file(&parent_dir));
}

#[tokio::test]
async fn c11_resume_rejects_source_kind_mismatch_for_upload_and_download() {
    let host_root = TempTestDir::new("c11-resume-src-kind");
    let full_payload = make_deterministic_payload(160 * 1024 + 19, 61);
    let expected_sha = sha256_hex(&full_payload);
    let split = DEFAULT_CHUNK_SIZE_BYTES;

    let dl_clip_payload = make_deterministic_payload(160 * 1024 + 37, 73);
    let dl_clip_sha = sha256_hex(&dl_clip_payload);
    std::fs::create_dir_all(host_root.path().join("clipboard")).unwrap();
    std::fs::write(
        host_root.path().join("clipboard").join("clip_dl.bin"),
        &dl_clip_payload,
    )
    .unwrap();

    let dl_fm_payload = make_deterministic_payload(160 * 1024 + 53, 89);
    let dl_fm_sha = sha256_hex(&dl_fm_payload);
    std::fs::write(host_root.path().join("fm_dl.bin"), &dl_fm_payload).unwrap();

    let cfg = TransferConfig::with_root(host_root.path())
        .with_chunk_size(16 * 1024)
        .with_rate_limit(256 * 1024, 16 * 1024);
    let module = Arc::new(FileTransferModule::with_config(cfg));
    let spki = "b".repeat(64);
    let sid = Uuid::new_v4();
    let tools = ToolPermission {
        file_upload: true,
        file_download: true,
        ..ToolPermission::none()
    };

    // --- 1. In-memory Upload resume: ClipboardFile paused -> FileManager / WindowDrop rejected ---
    let up_clip_id = Uuid::new_v4();
    {
        let (ctx, _cancel) =
            build_test_context_with_identity(Arc::clone(&module.manager), "ctrl-c11", &spki, sid, tools);
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
        let m = Arc::clone(&module);
        let task = tokio::spawn(async move { m.handle(ctx, srv).await });

        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: up_clip_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "clip_up.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept { accepted: true, resume_offset: 0, .. }
        ));
        s.send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: up_clip_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&full_payload[..split]),
            eof: false,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Progress { state: TransferState::Active, .. }
        ));
        // Close stream mid-upload -> transitions entry to Paused with preserved `.lp.part`.
        drop(s);
        task.await.unwrap().unwrap();
    }

    let paused_item = module.manager.get_item(up_clip_id).expect("paused upload");
    assert_eq!(paused_item.state, TransferState::Paused);
    assert_eq!(paused_item.source_kind, TransferSourceKind::ClipboardFile);

    // Attempt upload resume with wrong source_kind (FileManager and WindowDrop) -> REJECTED,
    // and `existing.source_kind` MUST remain `ClipboardFile` (never overwritten)!
    {
        let (ctx, _cancel) =
            build_test_context_with_identity(Arc::clone(&module.manager), "ctrl-c11", &spki, sid, tools);
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
        let m = Arc::clone(&module);
        let task = tokio::spawn(async move { m.handle(ctx, srv).await });

        for wrong_kind in [TransferSourceKind::FileManager, TransferSourceKind::WindowDrop] {
            s.send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: up_clip_id,
                direction: TransferDirection::Upload,
                source_kind: wrong_kind,
                file_name: "clip_up.bin".to_string(),
                remote_dir: "clipboard".to_string(),
                total_bytes: full_payload.len() as u64,
                resume_offset: split as u64,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
            assert!(
                matches!(
                    recv_transfer_msg(&mut s).await,
                    TransferMessage::Accept { transfer_id, accepted: false, .. }
                        if transfer_id == up_clip_id
                ),
                "resuming paused ClipboardFile upload as {wrong_kind:?} must be rejected"
            );
            let still_paused = module.manager.get_item(up_clip_id).unwrap();
            assert_eq!(still_paused.state, TransferState::Paused);
            assert_eq!(
                still_paused.source_kind,
                TransferSourceKind::ClipboardFile,
                "existing.source_kind must NEVER be overwritten on rejected resume"
            );
        }

        // Resuming with matching ClipboardFile source_kind succeeds cleanly!
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: up_clip_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "clip_up.bin".to_string(),
            remote_dir: "clipboard".to_string(),
            total_bytes: full_payload.len() as u64,
            resume_offset: split as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept { accepted: true, resume_offset, .. }
                if resume_offset == split as u64
        ));
        s.send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: up_clip_id,
            expected_sha256: expected_sha.clone(),
        }))
        .await
        .unwrap();
        s.send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: up_clip_id,
            offset: split as u64,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&full_payload[split..]),
            eof: true,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Progress { .. }
        ));
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Complete { transfer_id, ref sha256, .. }
                if transfer_id == up_clip_id && sha256 == &expected_sha
        ));
        assert_eq!(
            module.manager.get_item(up_clip_id).unwrap().source_kind,
            TransferSourceKind::ClipboardFile
        );

        drop(s);
        task.await.unwrap().unwrap();
    }

    // --- 2. Vice versa: Paused FileManager upload -> ClipboardFile rejected; disk-backed restart
    //        resume also enforces persisted source_kind equality ---
    let up_fm_id = Uuid::new_v4();
    {
        let (ctx, _cancel) =
            build_test_context_with_identity(Arc::clone(&module.manager), "ctrl-c11", &spki, sid, tools);
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
        let m = Arc::clone(&module);
        let task = tokio::spawn(async move { m.handle(ctx, srv).await });

        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: up_fm_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "fm_up.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: full_payload.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept { accepted: true, .. }
        ));
        s.send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: up_fm_id,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&full_payload[..split]),
            eof: false,
        }))
        .await
        .unwrap();
        let _ = recv_transfer_msg(&mut s).await;
        drop(s);
        task.await.unwrap().unwrap();
    }

    // Fresh module instance simulating host restart reading `.lp.part.meta` from disk:
    let restarted_module = Arc::new(FileTransferModule::with_root(host_root.path()));
    let sid_after_restart = Uuid::new_v4();
    restarted_module
        .manager
        .authorize_restart_resume(up_fm_id, &spki, sid, sid_after_restart)
        .expect("authorize restart resume for FileManager upload");
    {
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&restarted_module.manager),
            "ctrl-c11",
            &spki,
            sid_after_restart,
            tools,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
        let m = Arc::clone(&restarted_module);
        let task = tokio::spawn(async move { m.handle(ctx, srv).await });

        // Mismatched ClipboardFile on disk-backed resume MUST be rejected!
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: up_fm_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "fm_up.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: full_payload.len() as u64,
            resume_offset: split as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept { transfer_id, accepted: false, .. }
                if transfer_id == up_fm_id
        ));

        // Matching FileManager completes cleanly on disk-backed resume!
        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: up_fm_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "fm_up.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: full_payload.len() as u64,
            resume_offset: split as u64,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept { accepted: true, resume_offset, .. }
                if resume_offset == split as u64
        ));
        s.send(BusFrame::Transfer(TransferMessage::VerifyUpload {
            transfer_id: up_fm_id,
            expected_sha256: expected_sha.clone(),
        }))
        .await
        .unwrap();
        s.send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: up_fm_id,
            offset: split as u64,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&full_payload[split..]),
            eof: true,
        }))
        .await
        .unwrap();
        let _ = recv_transfer_msg(&mut s).await;
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Complete { transfer_id, ref sha256, .. }
                if transfer_id == up_fm_id && sha256 == &expected_sha
        ));

        drop(s);
        task.await.unwrap().unwrap();
    }

    // --- 3. Download resume: BOTH ClipboardFile -> FileManager/WindowDrop AND FileManager ->
    //        ClipboardFile MUST be rejected without overwriting `existing.source_kind`! ---
    for (orig_kind, wrong_kinds, remote_dir, file_name, expected_bytes, expected_dl_sha) in [
        (
            TransferSourceKind::ClipboardFile,
            vec![TransferSourceKind::FileManager, TransferSourceKind::WindowDrop],
            "clipboard",
            "clip_dl.bin",
            dl_clip_payload.as_slice(),
            dl_clip_sha.as_str(),
        ),
        (
            TransferSourceKind::FileManager,
            vec![TransferSourceKind::ClipboardFile, TransferSourceKind::WindowDrop],
            "",
            "fm_dl.bin",
            dl_fm_payload.as_slice(),
            dl_fm_sha.as_str(),
        ),
    ] {
        let dl_id = Uuid::new_v4();
        let mut received = Vec::new();
        {
            let (ctx, _cancel) = build_test_context_with_identity(
                Arc::clone(&module.manager),
                "ctrl-c11",
                &spki,
                sid,
                tools,
            );
            let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
            let m = Arc::clone(&module);
            let task = tokio::spawn(async move { m.handle(ctx, srv).await });

            s.send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: dl_id,
                direction: TransferDirection::Download,
                source_kind: orig_kind,
                file_name: file_name.to_string(),
                remote_dir: remote_dir.to_string(),
                total_bytes: 0,
                resume_offset: 0,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
            assert!(matches!(
                recv_transfer_msg(&mut s).await,
                TransferMessage::Accept { accepted: true, resume_offset: 0, .. }
            ));

            // Receive first chunk, then close stream so download transitions to Paused on host.
            loop {
                match recv_transfer_msg(&mut s).await {
                    TransferMessage::Chunk {
                        transfer_id,
                        offset,
                        data_b64,
                        eof,
                    } if transfer_id == dl_id => {
                        assert_eq!(offset, received.len() as u64);
                        let bytes = base64::engine::general_purpose::STANDARD
                            .decode(data_b64)
                            .unwrap();
                        received.extend_from_slice(&bytes);
                        assert!(!eof, "expected multi-chunk download before pause");
                        break;
                    }
                    TransferMessage::Progress { .. } => continue,
                    other => panic!("unexpected frame before pause: {other:?}"),
                }
            }
            drop(s);
            task.await.unwrap().unwrap();
        }

        let paused_dl = module.manager.get_item(dl_id).expect("paused download");
        assert_eq!(paused_dl.state, TransferState::Paused);
        assert_eq!(paused_dl.source_kind, orig_kind);

        // Resume on a new stream with mismatched source_kind -> REJECTED; matching -> SUCCEEDS!
        {
            let (ctx, _cancel) = build_test_context_with_identity(
                Arc::clone(&module.manager),
                "ctrl-c11",
                &spki,
                sid,
                tools,
            );
            let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
            let m = Arc::clone(&module);
            let task = tokio::spawn(async move { m.handle(ctx, srv).await });

            let resume_off = received.len() as u64;
            for wrong_kind in wrong_kinds {
                s.send(BusFrame::Transfer(TransferMessage::Start {
                    transfer_id: dl_id,
                    direction: TransferDirection::Download,
                    source_kind: wrong_kind,
                    file_name: file_name.to_string(),
                    remote_dir: remote_dir.to_string(),
                    total_bytes: 0,
                    resume_offset: resume_off,
                    conflict_policy: ConflictPolicy::Overwrite,
                }))
                .await
                .unwrap();
                assert!(
                    matches!(
                        recv_transfer_msg(&mut s).await,
                        TransferMessage::Accept { transfer_id, accepted: false, .. }
                            if transfer_id == dl_id
                    ),
                    "resuming paused {orig_kind:?} download as {wrong_kind:?} must be rejected"
                );
                let intact = module.manager.get_item(dl_id).unwrap();
                assert_eq!(intact.state, TransferState::Paused);
                assert_eq!(
                    intact.source_kind, orig_kind,
                    "download existing.source_kind must NEVER be overwritten on rejected resume"
                );
            }

            // Matching source_kind resumes cleanly and delivers verified SHA-256!
            s.send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: dl_id,
                direction: TransferDirection::Download,
                source_kind: orig_kind,
                file_name: file_name.to_string(),
                remote_dir: remote_dir.to_string(),
                total_bytes: 0,
                resume_offset: resume_off,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
            assert!(matches!(
                recv_transfer_msg(&mut s).await,
                TransferMessage::Accept { accepted: true, resume_offset, .. }
                    if resume_offset == resume_off
            ));

            loop {
                match recv_transfer_msg(&mut s).await {
                    TransferMessage::Chunk {
                        transfer_id,
                        offset,
                        data_b64,
                        ..
                    } if transfer_id == dl_id => {
                        assert_eq!(offset, received.len() as u64);
                        let bytes = base64::engine::general_purpose::STANDARD
                            .decode(data_b64)
                            .unwrap();
                        received.extend_from_slice(&bytes);
                    }
                    TransferMessage::Progress { .. } => continue,
                    TransferMessage::Complete {
                        transfer_id,
                        sha256,
                        ..
                    } if transfer_id == dl_id => {
                        assert_eq!(sha256, expected_dl_sha);
                        break;
                    }
                    other => panic!("unexpected frame during download resume: {other:?}"),
                }
            }
            assert_eq!(received, expected_bytes);
            assert_eq!(
                module.manager.get_item(dl_id).unwrap().source_kind,
                orig_kind
            );

            drop(s);
            task.await.unwrap().unwrap();
        }
    }

    // --- 4. Pending queue start also rejects reverse mismatch (FileManager -> ClipboardFile) ---
    let pending_fm_id = Uuid::new_v4();
    module
        .manager
        .enqueue_for_session(
            TransferRequest {
                transfer_id: pending_fm_id,
                direction: TransferDirection::Upload,
                source_kind: TransferSourceKind::FileManager,
                local_path: "pending_fm.bin".to_string(),
                remote_dir: String::new(),
                conflict_policy: ConflictPolicy::Overwrite,
            },
            sid,
            &spki,
        )
        .await
        .unwrap();
    {
        let (ctx, _cancel) =
            build_test_context_with_identity(Arc::clone(&module.manager), "ctrl-c11", &spki, sid, tools);
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
        let m = Arc::clone(&module);
        let task = tokio::spawn(async move { m.handle(ctx, srv).await });

        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: pending_fm_id,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::ClipboardFile,
            file_name: "pending_fm.bin".to_string(),
            remote_dir: String::new(),
            total_bytes: 8,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept { transfer_id, accepted: false, .. }
                if transfer_id == pending_fm_id
        ));
        let still_pending = module.manager.get_item(pending_fm_id).unwrap();
        assert_eq!(still_pending.state, TransferState::Pending);
        assert_eq!(still_pending.source_kind, TransferSourceKind::FileManager);

        drop(s);
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn c11_persisted_resume_metadata_missing_source_kind_fails_closed() {
    const EXPECTED_MISSING_SOURCE_KIND_ERR: &str =
        "断点续传元数据缺少受信任的来源类型 (source_kind)，拒绝恢复";

    let host_root = TempTestDir::new("c11-missing-sk-host");
    let ctrl_root = TempTestDir::new("c11-missing-sk-ctrl");
    let payload = make_deterministic_payload(128 * 1024 + 17, 107);
    let split = DEFAULT_CHUNK_SIZE_BYTES;

    let spki = "c".repeat(64);
    let sid = Uuid::new_v4();
    let tools = ToolPermission {
        file_upload: true,
        file_download: true,
        ..ToolPermission::none()
    };

    // --- 1. Host persisted upload staging metadata (`.lp.part.meta`) omitting `source_kind` ---
    let staging_tid = Uuid::new_v4();
    let host_mod = Arc::new(FileTransferModule::with_root(host_root.path()));
    {
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&host_mod.manager),
            "ctrl-c11-legacy",
            &spki,
            sid,
            tools,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
        let m = Arc::clone(&host_mod);
        let task = tokio::spawn(async move { m.handle(ctx, srv).await });

        s.send(BusFrame::Transfer(TransferMessage::Start {
            transfer_id: staging_tid,
            direction: TransferDirection::Upload,
            source_kind: TransferSourceKind::FileManager,
            file_name: "legacy_stage.bin".to_string(),
            remote_dir: "vault".to_string(),
            total_bytes: payload.len() as u64,
            resume_offset: 0,
            conflict_policy: ConflictPolicy::Overwrite,
        }))
        .await
        .unwrap();
        assert!(matches!(
            recv_transfer_msg(&mut s).await,
            TransferMessage::Accept { accepted: true, resume_offset: 0, .. }
        ));
        s.send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: staging_tid,
            offset: 0,
            data_b64: base64::engine::general_purpose::STANDARD.encode(&payload[..split]),
            eof: false,
        }))
        .await
        .unwrap();
        let _ = recv_transfer_msg(&mut s).await;
        drop(s);
        task.await.unwrap().unwrap();
    }

    // Verify normal write includes `source_kind`, then strip `source_kind` to simulate legacy/tampered JSON.
    let part_path = staging_part_path_for(
        &host_root.path().join("vault").join("legacy_stage.bin"),
        staging_tid,
    );
    let meta_path = staging_meta_path_for(&part_path);
    assert!(part_path.exists() && meta_path.exists());
    let mut meta_val: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&meta_path).unwrap()).unwrap();
    assert!(
        meta_val.get("source_kind").is_some() && !meta_val["source_kind"].is_null(),
        "normal host write must persist authoritative source_kind"
    );
    meta_val
        .as_object_mut()
        .expect("staging meta JSON object")
        .remove("source_kind");
    std::fs::write(&meta_path, serde_json::to_vec(&meta_val).unwrap()).unwrap();

    // Fresh restarted host module reading disk `.lp.part.meta`:
    let restarted_host = Arc::new(FileTransferModule::with_root(host_root.path()));

    // 1a. `authorize_restart_resume` MUST fail closed when persisted `source_kind` is missing!
    let grant_err = restarted_host.manager.authorize_restart_resume(
        staging_tid,
        &spki,
        sid,
        Uuid::new_v4(),
    );
    assert!(
        matches!(
            grant_err,
            Err(FoundationError::InvalidInput(ref msg)) if msg == EXPECTED_MISSING_SOURCE_KIND_ERR
        ),
        "authorize_restart_resume must reject missing source_kind fail-closed, got {grant_err:?}"
    );

    // 1b. Same-session disk resume (`handle_start_upload`) MUST fail closed for EVERY source_kind!
    {
        let (ctx, _cancel) = build_test_context_with_identity(
            Arc::clone(&restarted_host.manager),
            "ctrl-c11-legacy",
            &spki,
            sid,
            tools,
        );
        let (mut s, srv) = BusStream::pair(BusStreamKind::Transfer, 32);
        let m = Arc::clone(&restarted_host);
        let task = tokio::spawn(async move { m.handle(ctx, srv).await });

        for attempted_kind in [
            TransferSourceKind::FileManager,
            TransferSourceKind::ClipboardFile,
            TransferSourceKind::WindowDrop,
        ] {
            s.send(BusFrame::Transfer(TransferMessage::Start {
                transfer_id: staging_tid,
                direction: TransferDirection::Upload,
                source_kind: attempted_kind,
                file_name: "legacy_stage.bin".to_string(),
                remote_dir: "vault".to_string(),
                total_bytes: payload.len() as u64,
                resume_offset: split as u64,
                conflict_policy: ConflictPolicy::Overwrite,
            }))
            .await
            .unwrap();
            match recv_transfer_msg(&mut s).await {
                TransferMessage::Accept {
                    transfer_id,
                    accepted: false,
                    reason: Some(reason),
                    ..
                } => {
                    assert_eq!(transfer_id, staging_tid);
                    assert_eq!(
                        reason, EXPECTED_MISSING_SOURCE_KIND_ERR,
                        "disk staging resume with missing source_kind must reject explicitly for {attempted_kind:?}"
                    );
                }
                other => panic!(
                    "expected rejected Accept for missing staging source_kind ({attempted_kind:?}), got {other:?}"
                ),
            }
        }

        drop(s);
        task.await.unwrap().unwrap();
    }

    // --- 2. Controller persisted upload metadata (`.<tid>.lp.upload.meta`) omitting `source_kind` ---
    let ctrl_up_tid = Uuid::new_v4();
    let local_src_path = ctrl_root.path().join("legacy_ctrl_upload.bin");
    std::fs::write(&local_src_path, &payload).unwrap();
    let ctrl_up_meta_path = ctrl_root
        .path()
        .join(format!(".{ctrl_up_tid}.lp.upload.meta"));
    let ctrl_up_json = serde_json::json!({
        "transfer_id": ctrl_up_tid,
        "local_path": local_src_path.to_string_lossy(),
        "file_name": "legacy_ctrl_upload.bin",
        "remote_dir": "uploads",
        "total_bytes": payload.len() as u64,
        "transferred_bytes": split as u64,
        "conflict_policy": ConflictPolicy::Overwrite
    });
    std::fs::write(
        &ctrl_up_meta_path,
        serde_json::to_vec(&ctrl_up_json).unwrap(),
    )
    .unwrap();

    let ctrl_mgr_up = TransferManager::with_root(ctrl_root.path());
    let (_cancel_tx, mut cancel_rx) = watch::channel(false);
    let (mut ctrl_up_stream, _unused_peer) = BusStream::pair(BusStreamKind::Transfer, 8);
    let up_req = TransferRequest {
        transfer_id: ctrl_up_tid,
        direction: TransferDirection::Upload,
        source_kind: TransferSourceKind::FileManager,
        local_path: local_src_path.to_string_lossy().into_owned(),
        remote_dir: "uploads".to_string(),
        conflict_policy: ConflictPolicy::Overwrite,
    };
    let up_resume_err = ctrl_mgr_up
        .resume_upload(&mut ctrl_up_stream, up_req.clone(), &mut cancel_rx)
        .await;
    assert!(
        matches!(
            up_resume_err,
            Err(FoundationError::InvalidInput(ref msg)) if msg == EXPECTED_MISSING_SOURCE_KIND_ERR
        ),
        "controller resume_upload must fail closed when persisted source_kind is omitted, got {up_resume_err:?}"
    );
    let up_start_err = ctrl_mgr_up
        .upload_file(&mut ctrl_up_stream, up_req, &mut cancel_rx)
        .await;
    assert!(
        matches!(
            up_start_err,
            Err(FoundationError::InvalidInput(ref msg)) if msg == EXPECTED_MISSING_SOURCE_KIND_ERR
        ),
        "controller upload_file picking up persisted meta without source_kind must fail closed, got {up_start_err:?}"
    );

    // --- 3. Controller persisted download metadata (`.<dest>.<tid>.lp.part.meta`) omitting `source_kind` ---
    let ctrl_dl_tid = Uuid::new_v4();
    let dl_dir = ctrl_root.path().join("downloads");
    std::fs::create_dir_all(&dl_dir).unwrap();
    let canonical_dl_final = std::fs::canonicalize(&dl_dir)
        .unwrap()
        .join("legacy_ctrl_download.bin");
    let ctrl_dl_part = staging_part_path_for(&canonical_dl_final, ctrl_dl_tid);
    let ctrl_dl_meta = staging_meta_path_for(&ctrl_dl_part);
    std::fs::write(&ctrl_dl_part, &payload[..split]).unwrap();
    let ctrl_dl_json = serde_json::json!({
        "transfer_id": ctrl_dl_tid,
        "remote_file_name": "legacy_ctrl_download.bin",
        "remote_dir": "clipboard",
        "local_rel_path": "downloads/legacy_ctrl_download.bin",
        "final_path": canonical_dl_final.to_string_lossy(),
        "conflict_policy": ConflictPolicy::Overwrite
    });
    std::fs::write(&ctrl_dl_meta, serde_json::to_vec(&ctrl_dl_json).unwrap()).unwrap();

    let ctrl_mgr_dl = TransferManager::with_root(ctrl_root.path());
    let (mut ctrl_dl_stream, _unused_peer_dl) = BusStream::pair(BusStreamKind::Transfer, 8);
    let dl_req = TransferRequest {
        transfer_id: ctrl_dl_tid,
        direction: TransferDirection::Download,
        source_kind: TransferSourceKind::ClipboardFile,
        local_path: "downloads/legacy_ctrl_download.bin".to_string(),
        remote_dir: "clipboard".to_string(),
        conflict_policy: ConflictPolicy::Overwrite,
    };
    let dl_resume_err = ctrl_mgr_dl
        .resume_download(
            &mut ctrl_dl_stream,
            dl_req,
            "legacy_ctrl_download.bin",
            &mut cancel_rx,
        )
        .await;
    assert!(
        matches!(
            dl_resume_err,
            Err(FoundationError::InvalidInput(ref msg)) if msg == EXPECTED_MISSING_SOURCE_KIND_ERR
        ),
        "controller resume_download must fail closed when persisted source_kind is omitted, got {dl_resume_err:?}"
    );
}
