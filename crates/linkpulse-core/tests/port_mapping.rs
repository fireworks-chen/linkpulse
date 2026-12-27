use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use linkpulse_core::business::port_mapping::{
    LocalForwardListener, PortForwardClient, PortForwardPolicy, PortMappingModule,
    DEFAULT_LOCAL_BIND,
};
use linkpulse_core::foundation::bus::{BusClient, BusServer, BusServerConfig};
use linkpulse_core::foundation::tls::{generate_self_signed_identity, BusTlsServerConfig};
use linkpulse_core::foundation::{
    BusStream, BusinessContext, BusinessModule, BusinessRegistry, FoundationError,
    NoopTransferSink, SessionAuthDecision, SessionAuthRequest, SessionAuthority,
};
use linkpulse_core::{NoopRouteLease, PreparedRoute, RouteKind};
use linkpulse_proto::{
    BusFrame, BusStreamKind, CandidateType, ConnectionCandidate, ForwardMessage, HostCapabilities,
    PortForwardRule, SessionPermission, ToolCapabilities, ToolPermission,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use uuid::Uuid;

fn build_context(
    permissions: SessionPermission,
) -> (Arc<BusinessContext>, watch::Sender<bool>) {
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let (event_tx, _event_rx) = mpsc::channel(32);
    let ctx = Arc::new(BusinessContext {
        session_id: Uuid::new_v4(),
        attempt_id: Some(Uuid::new_v4()),
        peer_device_id: "ctrl-test".to_string(),
        peer_spki_sha256: "a".repeat(64),
        effective_permissions: permissions,
        host_capabilities: HostCapabilities::default(),
        cancel_rx,
        event_tx,
        transfer_sink: Arc::new(NoopTransferSink),
    });
    (ctx, cancel_tx)
}

fn port_mapping_permission() -> SessionPermission {
    SessionPermission {
        view: true,
        input: false,
        tools: ToolPermission {
            port_mapping: true,
            ..ToolPermission::none()
        },
    }
}

fn sample_rule(id: &str, local_bind: &str, local_port: u16, remote_host: &str, remote_port: u16) -> PortForwardRule {
    PortForwardRule {
        id: id.to_string(),
        name: format!("rule-{id}"),
        local_bind: local_bind.to_string(),
        local_port,
        remote_host: remote_host.to_string(),
        remote_port,
        enabled: true,
        active_connections: 0,
        bytes_tx: 0,
        bytes_rx: 0,
    }
}

async fn spawn_tcp_echo_server() -> (SocketAddr, Arc<AtomicUsize>, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind local echo server");
    let addr = listener.local_addr().expect("echo local_addr");
    let active = Arc::new(AtomicUsize::new(0));
    let active_loop = Arc::clone(&active);
    let (stop_tx, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                biased;
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = listener.accept() => res,
            };
            let Ok((mut socket, _)) = accepted else {
                break;
            };
            let _ = socket.set_nodelay(true);
            let active_conn = Arc::clone(&active_loop);
            active_conn.fetch_add(1, Ordering::SeqCst);
            let mut conn_stop = stop_rx.clone();

            tokio::spawn(async move {
                struct ActiveGuard(Arc<AtomicUsize>);
                impl Drop for ActiveGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::SeqCst);
                    }
                }
                let _guard = ActiveGuard(active_conn);
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    let read_res = tokio::select! {
                        biased;
                        _ = conn_stop.changed() => {
                            if *conn_stop.borrow() {
                                break;
                            }
                            continue;
                        }
                        res = socket.read(&mut buf) => res,
                    };
                    match read_res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if socket.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });

    (addr, active, stop_tx)
}

async fn wait_until<F>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    while !pred() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "condition did not become true within {:?}",
            timeout
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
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
        transport_name: "lan-direct-port-mapping-test",
        lease: Box::new(NoopRouteLease),
    }
}

#[tokio::test]
async fn unauthorized_without_port_mapping_permission_is_rejected() {
    let module = PortMappingModule::default();

    // 1. Default view-only / control-only permission (port_mapping == false) MUST return Unauthorized.
    let (ctx_denied, _cancel) = build_context(SessionPermission::control_only());
    let (_client_stream, host_stream) = BusStream::pair(BusStreamKind::Forward, 32);
    let err = module
        .handle(ctx_denied, host_stream)
        .await
        .expect_err("missing port_mapping permission must fail");
    assert!(
        matches!(err, FoundationError::Unauthorized(_)),
        "expected Unauthorized, got {err:?}"
    );

    // 2. All OTHER tools enabled, ONLY port_mapping == false -> MUST STILL return Unauthorized.
    let other_tools = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission {
            clipboard_read: true,
            clipboard_write: true,
            file_upload: true,
            file_download: true,
            terminal: true,
            port_mapping: false,
        },
    };
    let (ctx_other_tools, _cancel2) = build_context(other_tools);
    let (_client_stream2, host_stream2) = BusStream::pair(BusStreamKind::Forward, 32);
    let err2 = module
        .handle(ctx_other_tools, host_stream2)
        .await
        .expect_err("other tool grants must not unlock port_mapping");
    assert!(
        matches!(err2, FoundationError::Unauthorized(_)),
        "expected Unauthorized, got {err2:?}"
    );

    // 3. Pre-cancelled context MUST fail with Revoked.
    let (ctx_revoked, cancel_revoked) = build_context(port_mapping_permission());
    let _ = cancel_revoked.send(true);
    let (_client_stream3, host_stream3) = BusStream::pair(BusStreamKind::Forward, 32);
    let err3 = module
        .handle(ctx_revoked, host_stream3)
        .await
        .expect_err("cancelled session must fail");
    assert!(
        matches!(err3, FoundationError::Revoked(_)),
        "expected Revoked, got {err3:?}"
    );
}

#[tokio::test]
async fn non_loopback_local_bind_is_rejected_by_default() {
    for bad_bind in [
        "0.0.0.0",
        "::",
        "192.168.1.10",
        "10.0.0.5",
        "127.0.0.2",
        "localhost",
        "",
        "invalid-bind",
    ] {
        let (client_stream, _host_stream) = BusStream::pair(BusStreamKind::Forward, 16);
        let rule = sample_rule("bad-bind", bad_bind, 0, "127.0.0.1", 8080);
        let err = LocalForwardListener::bind(client_stream, rule)
            .await
            .expect_err("non-loopback local bind must be rejected");
        assert!(
            matches!(err, FoundationError::InvalidInput(_)),
            "expected InvalidInput for local_bind={bad_bind:?}, got {err:?}"
        );
    }

    // Host PortMappingModule MUST also reject UpsertRule with non-loopback local_bind.
    let module = Arc::new(PortMappingModule::default());
    let (ctx, _cancel) = build_context(port_mapping_permission());
    let (mut client_stream, host_stream) = BusStream::pair(BusStreamKind::Forward, 32);
    let mod_task = {
        let m = Arc::clone(&module);
        tokio::spawn(async move { m.handle(ctx, host_stream).await })
    };

    client_stream
        .send(BusFrame::Forward(ForwardMessage::UpsertRule {
            rule: sample_rule("r-expose", "0.0.0.0", 9000, "127.0.0.1", 8080),
        }))
        .await
        .unwrap();
    let reply = tokio::time::timeout(Duration::from_secs(2), client_stream.recv())
        .await
        .expect("timeout waiting for RulesSnapshot")
        .expect("RulesSnapshot frame");
    match reply {
        BusFrame::Forward(ForwardMessage::RulesSnapshot { rules }) => {
            assert!(
                rules.is_empty(),
                "non-loopback local_bind rule must not be accepted: {rules:?}"
            );
        }
        other => panic!("expected RulesSnapshot, got {other:?}"),
    }

    drop(client_stream);
    let _ = mod_task.await;
}

#[tokio::test]
async fn non_allowlisted_target_is_rejected_with_stream_opened_false() {
    let module = Arc::new(PortMappingModule::default());
    let (ctx, _cancel) = build_context(port_mapping_permission());
    let (mut client_stream, host_stream) = BusStream::pair(BusStreamKind::Forward, 64);

    let mod_task = {
        let m = Arc::clone(&module);
        tokio::spawn(async move { m.handle(ctx, host_stream).await })
    };

    let disallowed_targets = [
        ("192.168.1.50", 80),
        ("10.0.0.1", 22),
        ("172.16.0.10", 5432),
        ("169.254.169.254", 80),
        ("0.0.0.0", 8080),
        ("::", 8080),
        ("127.0.0.2", 8080),
        ("::ffff:127.0.0.1", 8080),
        ("internal.intranet.local", 8080),
        ("127.0.0.1", 0),
    ];

    for (host, port) in disallowed_targets {
        let conn_id = Uuid::new_v4();
        client_stream
            .send(BusFrame::Forward(ForwardMessage::OpenStream {
                rule_id: "probe-deny".to_string(),
                conn_id,
                target_host: host.to_string(),
                target_port: port,
            }))
            .await
            .unwrap();

        let frame = tokio::time::timeout(Duration::from_secs(2), client_stream.recv())
            .await
            .expect("disallowed target must fail promptly without DNS/TCP hang")
            .expect("StreamOpened frame");
        match frame {
            BusFrame::Forward(ForwardMessage::StreamOpened {
                conn_id: got_id,
                ok,
                error,
            }) => {
                assert_eq!(got_id, conn_id);
                assert!(!ok, "target {host}:{port} MUST be rejected");
                assert!(
                    error.as_deref().is_some_and(|e| !e.is_empty()),
                    "rejection must include diagnostic error for {host}:{port}"
                );
            }
            other => panic!("expected StreamOpened(ok=false), got {other:?}"),
        }
    }
    assert_eq!(module.active_connection_count(), 0);

    drop(client_stream);
    mod_task.await.unwrap().unwrap();

    // Also verify strict explicit (host, port) allowlist rejects non-listed loopback ports and
    // permits only the explicitly authorized (host, port).
    let (echo_addr, _echo_active, echo_stop) = spawn_tcp_echo_server().await;
    let strict_policy = PortForwardPolicy::strict_allowlist([("127.0.0.1", echo_addr.port())])
        .expect("build strict policy");
    let strict_module = Arc::new(PortMappingModule::new(strict_policy));
    let (ctx2, _cancel2) = build_context(port_mapping_permission());
    let (mut client_stream2, host_stream2) = BusStream::pair(BusStreamKind::Forward, 32);
    let mod_task2 = {
        let m = Arc::clone(&strict_module);
        tokio::spawn(async move { m.handle(ctx2, host_stream2).await })
    };

    let forbidden_port = if echo_addr.port() == u16::MAX {
        echo_addr.port() - 1
    } else {
        echo_addr.port() + 1
    };
    let denied_id = Uuid::new_v4();
    client_stream2
        .send(BusFrame::Forward(ForwardMessage::OpenStream {
            rule_id: "strict".to_string(),
            conn_id: denied_id,
            target_host: "127.0.0.1".to_string(),
            target_port: forbidden_port,
        }))
        .await
        .unwrap();
    let denied_reply = tokio::time::timeout(Duration::from_secs(2), client_stream2.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        denied_reply,
        BusFrame::Forward(ForwardMessage::StreamOpened { conn_id, ok: false, .. }) if conn_id == denied_id
    ));

    let allowed_id = Uuid::new_v4();
    client_stream2
        .send(BusFrame::Forward(ForwardMessage::OpenStream {
            rule_id: "strict".to_string(),
            conn_id: allowed_id,
            target_host: "127.0.0.1".to_string(),
            target_port: echo_addr.port(),
        }))
        .await
        .unwrap();
    let allowed_reply = tokio::time::timeout(Duration::from_secs(2), client_stream2.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        allowed_reply,
        BusFrame::Forward(ForwardMessage::StreamOpened { conn_id, ok: true, error: None }) if conn_id == allowed_id
    ));

    drop(client_stream2);
    let _ = echo_stop.send(true);
    mod_task2.await.unwrap().unwrap();
}

#[tokio::test]
async fn loopback_tcp_echo_multiplexed_connections_and_byte_stats() {
    let (echo_addr, echo_active, echo_stop) = spawn_tcp_echo_server().await;

    let module = Arc::new(PortMappingModule::default());
    let (ctx, _cancel) = build_context(port_mapping_permission());
    let (client_stream, host_stream) = BusStream::pair(BusStreamKind::Forward, 128);

    let mod_task = {
        let m = Arc::clone(&module);
        tokio::spawn(async move { m.handle(ctx, host_stream).await })
    };

    let rule = sample_rule(
        "echo-rule",
        DEFAULT_LOCAL_BIND,
        0,
        "127.0.0.1",
        echo_addr.port(),
    );
    let listener = LocalForwardListener::bind(client_stream, rule.clone())
        .await
        .expect("bind LocalForwardListener on loopback");
    let local_addr = listener.local_addr();
    assert!(local_addr.ip().is_loopback());

    // Register rule via UpsertRule and confirm ListRules snapshot.
    let mut persisted_rule = rule.clone();
    persisted_rule.local_port = local_addr.port();
    let rules_after_upsert = listener
        .client()
        .upsert_rule(persisted_rule)
        .await
        .expect("upsert_rule");
    assert_eq!(rules_after_upsert.len(), 1);
    assert_eq!(rules_after_upsert[0].id, "echo-rule");
    assert_eq!(rules_after_upsert[0].local_bind, "127.0.0.1");

    // Open 6 concurrent TCP clients through LocalForwardListener -> BusStream -> PortMappingModule -> Echo Server.
    let num_conns: usize = 6;
    let payload_size: usize = 40 * 1024 + 137; // spans multiple 16 KiB Base64 chunks
    let (barrier_tx, barrier_rx) = watch::channel(false);

    let mut handles = Vec::with_capacity(num_conns);
    for idx in 0..num_conns {
        let mut hold_rx = barrier_rx.clone();
        handles.push(tokio::spawn(async move {
            let tcp = TcpStream::connect(local_addr)
                .await
                .expect("connect to local forward port");
            let _ = tcp.set_nodelay(true);

            let payload: Vec<u8> = (0..payload_size)
                .map(|i| ((i.wrapping_mul(31) ^ idx.wrapping_mul(17)) & 0xff) as u8)
                .collect();

            let (mut r, mut w) = tcp.into_split();
            let to_send = payload.clone();
            let writer = tokio::spawn(async move {
                w.write_all(&to_send).await.expect("write payload");
                w
            });

            let mut received = vec![0u8; payload_size];
            r.read_exact(&mut received).await.expect("read echoed payload");
            assert_eq!(received, payload, "conn {idx} echoed payload mismatch");
            let w = writer.await.unwrap();

            // Hold all 6 connections open briefly so active_connections == 6 can be observed live.
            while !*hold_rx.borrow() {
                if hold_rx.changed().await.is_err() {
                    break;
                }
            }
            drop(w);
            drop(r);
        }));
    }

    // Wait until all 6 connections are established on both Echo Server and Host Module.
    wait_until(Duration::from_secs(5), || {
        echo_active.load(Ordering::SeqCst) == num_conns
            && module.active_connection_count() == num_conns
            && listener.active_connections() == num_conns
    })
    .await;

    let live_remote_stats = listener.remote_stats().await.expect("query live stats");
    assert_eq!(live_remote_stats.rule_id, "echo-rule");
    assert_eq!(live_remote_stats.active_connections, num_conns as u32);

    // Release all connections and await full completion.
    let _ = barrier_tx.send(true);
    for h in handles {
        h.await.expect("client task panicked");
    }

    wait_until(Duration::from_secs(5), || {
        module.active_connection_count() == 0
            && listener.active_connections() == 0
            && echo_active.load(Ordering::SeqCst) == 0
    })
    .await;

    let expected_total_bytes = (num_conns * payload_size) as u64;
    let final_remote_stats = listener.remote_stats().await.expect("query final stats");
    assert_eq!(final_remote_stats.active_connections, 0);
    assert_eq!(final_remote_stats.bytes_tx, expected_total_bytes);
    assert_eq!(final_remote_stats.bytes_rx, expected_total_bytes);

    let local_stats = listener.local_stats();
    assert_eq!(local_stats.active_connections, 0);
    assert_eq!(local_stats.bytes_tx, expected_total_bytes);
    assert_eq!(local_stats.bytes_rx, expected_total_bytes);

    // Verify ListRules also reflects the exact atomic stats.
    let listed = listener.client().list_rules().await.expect("list_rules");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].active_connections, 0);
    assert_eq!(listed[0].bytes_tx, expected_total_bytes);
    assert_eq!(listed[0].bytes_rx, expected_total_bytes);

    // Verify RemoveRule removes rule and stops the local listener cleanly.
    let remaining = listener
        .client()
        .remove_rule("echo-rule")
        .await
        .expect("remove_rule");
    assert!(remaining.is_empty());

    listener.shutdown().await;
    let _ = echo_stop.send(true);
    mod_task.await.unwrap().unwrap();
}

#[tokio::test]
async fn concurrency_limit_blocks_excess_connections() {
    let (echo_addr, _echo_active, echo_stop) = spawn_tcp_echo_server().await;

    let host_policy = PortForwardPolicy::default()
        .with_max_concurrent_connections(2)
        .with_max_connections_per_rule(2);
    let module = Arc::new(PortMappingModule::new(host_policy));
    let (ctx, _cancel) = build_context(port_mapping_permission());
    let (client_stream, host_stream) = BusStream::pair(BusStreamKind::Forward, 64);

    let mod_task = {
        let m = Arc::clone(&module);
        tokio::spawn(async move { m.handle(ctx, host_stream).await })
    };

    // Keep client local limit generous so the HOST concurrency limit is explicitly exercised!
    let client_policy = PortForwardPolicy::default()
        .with_max_concurrent_connections(16)
        .with_max_connections_per_rule(16);
    let rule = sample_rule(
        "cap-rule",
        DEFAULT_LOCAL_BIND,
        0,
        "127.0.0.1",
        echo_addr.port(),
    );
    let listener = LocalForwardListener::bind_with_policy(client_stream, rule, client_policy, None)
        .await
        .expect("bind listener");
    let local_addr = listener.local_addr();

    // Establish connection #1 and verify echo.
    let mut c1 = TcpStream::connect(local_addr).await.unwrap();
    c1.write_all(b"ping-1").await.unwrap();
    let mut buf1 = [0u8; 6];
    c1.read_exact(&mut buf1).await.unwrap();
    assert_eq!(&buf1, b"ping-1");

    // Establish connection #2 and verify echo.
    let mut c2 = TcpStream::connect(local_addr).await.unwrap();
    c2.write_all(b"ping-2").await.unwrap();
    let mut buf2 = [0u8; 6];
    c2.read_exact(&mut buf2).await.unwrap();
    assert_eq!(&buf2, b"ping-2");

    assert_eq!(module.active_connection_count(), 2);

    // Connection #3 MUST be intercepted by host max_concurrent_connections == 2.
    let mut c3 = TcpStream::connect(local_addr).await.unwrap();
    let mut probe = [0u8; 16];
    let c3_res = tokio::time::timeout(Duration::from_secs(2), c3.read(&mut probe))
        .await
        .expect("excess connection must be closed promptly");
    assert!(
        matches!(c3_res, Ok(0) | Err(_)),
        "3rd connection must be rejected and closed, got {c3_res:?}"
    );

    wait_until(Duration::from_secs(2), || {
        listener.rejected_connections() >= 1 && listener.last_open_error().is_some()
    })
    .await;
    let err_msg = listener.last_open_error().unwrap();
    assert!(
        err_msg.contains("并发"),
        "expected concurrency limit diagnostic, got: {err_msg}"
    );
    assert_eq!(module.active_connection_count(), 2);

    // Existing connections #1 and #2 MUST remain healthy.
    c2.write_all(b"still-ok").await.unwrap();
    let mut buf2b = [0u8; 8];
    c2.read_exact(&mut buf2b).await.unwrap();
    assert_eq!(&buf2b, b"still-ok");

    // Closing connection #1 frees a slot so a new connection #4 succeeds.
    drop(c1);
    wait_until(Duration::from_secs(2), || {
        module.active_connection_count() == 1
    })
    .await;

    let mut c4 = TcpStream::connect(local_addr).await.unwrap();
    c4.write_all(b"slot-ok").await.unwrap();
    let mut buf4 = [0u8; 7];
    c4.read_exact(&mut buf4).await.unwrap();
    assert_eq!(&buf4, b"slot-ok");

    drop(c2);
    drop(c4);
    listener.shutdown().await;
    let _ = echo_stop.send(true);
    mod_task.await.unwrap().unwrap();
    assert_eq!(module.active_connection_count(), 0);
}

#[tokio::test]
async fn per_connection_buffer_limit_protects_against_oom() {
    // Bind a TCP listener that accepts a connection and deliberately never reads from it.
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stall_addr = stall_listener.local_addr().unwrap();
    let (stall_stop_tx, mut stall_stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = stall_stop_rx.changed() => {
                    if *stall_stop_rx.borrow() {
                        break;
                    }
                }
                accepted = stall_listener.accept() => {
                    if let Ok((sock, _)) = accepted {
                        held.push(sock);
                    } else {
                        break;
                    }
                }
            }
        }
    });

    let tiny_buf_policy = PortForwardPolicy::default().with_per_conn_buffer_limits(2, 1024);
    let module = Arc::new(PortMappingModule::new(tiny_buf_policy));
    let (ctx, _cancel) = build_context(port_mapping_permission());
    let (mut client_stream, host_stream) = BusStream::pair(BusStreamKind::Forward, 256);

    let mod_task = {
        let m = Arc::clone(&module);
        tokio::spawn(async move { m.handle(ctx, host_stream).await })
    };

    let conn_id = Uuid::new_v4();
    client_stream
        .send(BusFrame::Forward(ForwardMessage::OpenStream {
            rule_id: "oom-guard".to_string(),
            conn_id,
            target_host: "127.0.0.1".to_string(),
            target_port: stall_addr.port(),
        }))
        .await
        .unwrap();

    let opened = tokio::time::timeout(Duration::from_secs(2), client_stream.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        opened,
        BusFrame::Forward(ForwardMessage::StreamOpened { conn_id: id, ok: true, .. }) if id == conn_id
    ));

    // Send an oversized single chunk (>1024 bytes) which immediately exceeds the 1024-byte
    // per-connection write buffer cap without hanging or OOMing.
    let big_b64 = base64::engine::general_purpose::STANDARD.encode(vec![0xABu8; 2048]);
    client_stream
        .send(BusFrame::Forward(ForwardMessage::Data {
            conn_id,
            data_b64: big_b64,
        }))
        .await
        .unwrap();

    let closed = tokio::time::timeout(Duration::from_secs(2), client_stream.recv())
        .await
        .expect("overflowed connection must close promptly")
        .expect("CloseStream frame");
    match closed {
        BusFrame::Forward(ForwardMessage::CloseStream {
            conn_id: id,
            reason,
        }) => {
            assert_eq!(id, conn_id);
            assert!(
                reason.as_deref().is_some_and(|r| r.contains("OOM") || r.contains("超限")),
                "expected OOM/buffer overflow reason, got {reason:?}"
            );
        }
        other => panic!("expected CloseStream on buffer overflow, got {other:?}"),
    }

    // The Forward BusStream itself MUST remain operational after isolating the offending conn.
    client_stream
        .send(BusFrame::Forward(ForwardMessage::ListRules))
        .await
        .unwrap();
    let snap = tokio::time::timeout(Duration::from_secs(2), client_stream.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        snap,
        BusFrame::Forward(ForwardMessage::RulesSnapshot { .. })
    ));

    drop(client_stream);
    let _ = stall_stop_tx.send(true);
    mod_task.await.unwrap().unwrap();
    assert_eq!(module.active_connection_count(), 0);
}

#[tokio::test]
async fn revocation_releases_local_port_and_disconnects_active_connections() {
    let (echo_addr, echo_active, echo_stop) = spawn_tcp_echo_server().await;

    let module = Arc::new(PortMappingModule::default());
    let (ctx, cancel_tx) = build_context(port_mapping_permission());
    let (client_stream, host_stream) = BusStream::pair(BusStreamKind::Forward, 64);

    let mod_task = {
        let m = Arc::clone(&module);
        tokio::spawn(async move { m.handle(ctx, host_stream).await })
    };

    let rule = sample_rule(
        "revoke-rule",
        DEFAULT_LOCAL_BIND,
        0,
        "127.0.0.1",
        echo_addr.port(),
    );
    let listener = LocalForwardListener::bind(client_stream, rule)
        .await
        .expect("bind listener");
    let bound_addr = listener.local_addr();

    // Verify active forwarded connection works before revocation.
    let mut tcp = TcpStream::connect(bound_addr).await.unwrap();
    tcp.write_all(b"before-revoke").await.unwrap();
    let mut echo_buf = [0u8; 13];
    tcp.read_exact(&mut echo_buf).await.unwrap();
    assert_eq!(&echo_buf, b"before-revoke");
    assert_eq!(echo_active.load(Ordering::SeqCst), 1);

    // Trigger session revocation on host context!
    let _ = cancel_tx.send(true);

    // Host module MUST exit with Revoked and clean up every remote connection.
    let mod_res = tokio::time::timeout(Duration::from_secs(2), mod_task)
        .await
        .expect("PortMappingModule must exit promptly on cancel")
        .expect("PortMappingModule task panicked");
    assert!(
        matches!(mod_res, Err(FoundationError::Revoked(_))),
        "expected Revoked error from PortMappingModule, got {mod_res:?}"
    );
    assert_eq!(module.active_connection_count(), 0);

    // LocalForwardListener MUST detect stream closure and release the local TCP listener port!
    tokio::time::timeout(Duration::from_secs(2), listener.wait_closed())
        .await
        .expect("LocalForwardListener must close promptly after host revocation");

    // Re-binding the EXACT SAME local address MUST succeed immediately (proves port 100% released).
    let rebound = TcpListener::bind(bound_addr)
        .await
        .expect("re-binding released local forward port must succeed immediately");
    drop(rebound);

    // Existing client TCP connection MUST be disconnected immediately.
    let mut drain = [0u8; 16];
    let read_after_revoke = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut drain))
        .await
        .expect("active local TCP client must observe disconnect promptly");
    assert!(
        matches!(read_after_revoke, Ok(0) | Err(_)),
        "active connection must close on revocation, got {read_after_revoke:?}"
    );

    // Remote TCP connection on Echo Server MUST also be closed (0 leaks).
    wait_until(Duration::from_secs(2), || {
        echo_active.load(Ordering::SeqCst) == 0
    })
    .await;

    let _ = echo_stop.send(true);
}

#[tokio::test]
async fn end_to_end_over_tls13_h2_bus_and_session_revocation() {
    let (echo_addr, echo_active, echo_stop) = spawn_tcp_echo_server().await;

    let host_id =
        generate_self_signed_identity("host-fwd-e2e", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-fwd-e2e", &["localhost", "127.0.0.1"]).unwrap();

    let port_module = Arc::new(PortMappingModule::default());
    let mut registry = BusinessRegistry::new();
    registry.register(Arc::clone(&port_module) as Arc<dyn BusinessModule>);

    let perm = port_mapping_permission();
    let mut caps = HostCapabilities::default();
    caps.tools = ToolCapabilities {
        bus_tls_h2: true,
        port_mapping: true,
        ..ToolCapabilities::default()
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
    .with_host_capabilities(caps)
    .start()
    .await
    .expect("start BusServer");

    let bus_client = BusClient::connect_pinned(
        &prepared_loopback_route(server_handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect BusClient over TLS 1.3 + H2");

    let session_id = Uuid::new_v4();
    let mut control = bus_client
        .open_stream(BusStreamKind::Control)
        .await
        .expect("open control stream");
    bus_client
        .authorize_session(&mut control, session_id, None, perm)
        .await
        .expect("authorize port_mapping session");

    let forward_stream = bus_client
        .open_stream(BusStreamKind::Forward)
        .await
        .expect("open Forward logical stream over :48191");

    let forward_client = PortForwardClient::new(forward_stream).expect("create PortForwardClient");
    let rule = sample_rule(
        "h2-echo",
        DEFAULT_LOCAL_BIND,
        0,
        "127.0.0.1",
        echo_addr.port(),
    );
    let handle = forward_client
        .start_listener(&rule)
        .await
        .expect("start local loopback listener");
    let bound_addr = handle.local_addr();

    let mut tcp = TcpStream::connect(bound_addr).await.unwrap();
    let msg = b"hello-over-tls13-h2-48191-port-mapping";
    tcp.write_all(msg).await.unwrap();
    let mut echoed = vec![0u8; msg.len()];
    tcp.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, msg);

    let remote_stats = forward_client
        .query_stats("h2-echo")
        .await
        .expect("query remote stats over H2");
    assert_eq!(remote_stats.active_connections, 1);
    assert_eq!(remote_stats.bytes_tx, msg.len() as u64);
    assert_eq!(remote_stats.bytes_rx, msg.len() as u64);

    // Revoke the live session on BusServer and verify immediate port release + disconnect.
    assert!(
        server_handle
            .revoke_session(session_id, "admin-revoke-test")
            .await
    );

    tokio::time::timeout(Duration::from_secs(3), forward_client.wait_closed())
        .await
        .expect("PortForwardClient must close promptly after BusServer session revocation");

    let rebound = TcpListener::bind(bound_addr)
        .await
        .expect("re-bind local port after BusServer revocation must succeed");
    drop(rebound);

    let mut drain = [0u8; 16];
    let after = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut drain))
        .await
        .expect("client socket must close promptly");
    assert!(matches!(after, Ok(0) | Err(_)));

    wait_until(Duration::from_secs(2), || {
        port_module.active_connection_count() == 0 && echo_active.load(Ordering::SeqCst) == 0
    })
    .await;

    server_handle.shutdown();
    let _ = echo_stop.send(true);
}

#[tokio::test]
async fn rule_disable_target_mismatch_and_controller_cancel_cleanup() {
    let (echo_addr, echo_active, echo_stop) = spawn_tcp_echo_server().await;

    let module = Arc::new(PortMappingModule::default());
    let (ctx, _host_cancel_tx) = build_context(port_mapping_permission());
    let (client_stream, host_stream) = BusStream::pair(BusStreamKind::Forward, 64);

    let mod_task = {
        let m = Arc::clone(&module);
        tokio::spawn(async move { m.handle(ctx, host_stream).await })
    };

    let (ctrl_cancel_tx, ctrl_cancel_rx) = watch::channel(false);
    let mut rule = sample_rule(
        "toggle-rule",
        DEFAULT_LOCAL_BIND,
        0,
        "127.0.0.1",
        echo_addr.port(),
    );
    let listener = LocalForwardListener::bind_with_policy(
        client_stream,
        rule.clone(),
        PortForwardPolicy::default(),
        Some(ctrl_cancel_rx),
    )
    .await
    .expect("bind listener with controller cancel_rx");
    let bound_addr = listener.local_addr();
    rule.local_port = bound_addr.port();

    // Upsert enabled rule and open an active TCP connection.
    let snap = listener
        .client()
        .upsert_rule(rule.clone())
        .await
        .expect("upsert enabled rule");
    assert_eq!(snap.len(), 1);
    assert!(snap[0].enabled);

    let mut tcp = TcpStream::connect(bound_addr).await.unwrap();
    tcp.write_all(b"active").await.unwrap();
    let mut buf = [0u8; 6];
    tcp.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"active");
    assert_eq!(module.active_connection_count(), 1);

    // Disable rule via UpsertRule: existing active connection MUST be closed immediately, and
    // subsequent connections to the disabled rule MUST be rejected by host.
    let mut disabled_rule = rule.clone();
    disabled_rule.enabled = false;
    let snap_disabled = listener
        .client()
        .upsert_rule(disabled_rule)
        .await
        .expect("disable rule");
    assert!(!snap_disabled[0].enabled);

    let mut drain = [0u8; 16];
    let after_disable = tokio::time::timeout(Duration::from_secs(2), tcp.read(&mut drain))
        .await
        .expect("disabling rule must close active connection");
    assert!(matches!(after_disable, Ok(0) | Err(_)));
    wait_until(Duration::from_secs(2), || {
        module.active_connection_count() == 0 && echo_active.load(Ordering::SeqCst) == 0
    })
    .await;

    let mut rejected = TcpStream::connect(bound_addr).await.unwrap();
    let rej_read = tokio::time::timeout(Duration::from_secs(2), rejected.read(&mut drain))
        .await
        .expect("disabled rule must reject new connection");
    assert!(matches!(rej_read, Ok(0) | Err(_)));
    wait_until(Duration::from_secs(2), || {
        listener.rejected_connections() >= 1
    })
    .await;

    // Trigger controller-side cancel_rx: local listener port MUST be released immediately.
    let _ = ctrl_cancel_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), listener.wait_closed())
        .await
        .expect("controller cancel_rx must close LocalForwardListener promptly");

    let rebound = TcpListener::bind(bound_addr)
        .await
        .expect("re-binding local port after controller cancel must succeed");
    drop(rebound);

    let _ = echo_stop.send(true);
    mod_task.await.unwrap().unwrap();
}
