use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use linkpulse_core::foundation::bus::{BusClient, BusServer, BusServerConfig};
use linkpulse_core::foundation::context::{
    BusStream, BusinessContext, BusinessModule, BusinessRegistry,
};
use linkpulse_core::foundation::messaging::StreamSchedulerConfig;
use linkpulse_core::foundation::tls::{
    generate_self_signed_identity, ring_crypto_provider, tls_server_name, BusTlsClientConfig,
    BusTlsServerConfig,
};
use linkpulse_core::foundation::{
    FoundationError, SessionAuthDecision, SessionAuthRequest, SessionAuthority,
};
use linkpulse_core::lan_pair::{
    parse_pair_qr_uri, redeem_envelope_context, redeem_lan_trust_code_pinned, LanPairError,
    LanPairHostMetadata, LanPairingServer, OtpEnvelopeCipher, Sha256StreamOtpCipher,
};
use linkpulse_core::{
    HostControlContract, HostControlError, NoopRouteLease, PreparedRoute, RouteKind, TrustStore,
};
use linkpulse_proto::{
    BusEventMessage, BusFrame, BusStreamKind, CandidateType, ClipboardMessage,
    ConnectionCandidate, ControlMessage, DeviceOs, EngineOtpTicket, ForwardMessage,
    HostCapabilities, HostRuntimeStatus, HostSupportLevel, LanRedeemRequest, LinkPulsePermission,
    PairedEngineClient, PermissionKind, PermissionPreset, SessionPermission, TerminalMessage,
    ToolCapabilities, ToolPermission, TransferMessage, BUS_ALPN_H2, BUS_PROTOCOL_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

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

struct EchoTerminalModule {
    invocations: Arc<AtomicUsize>,
    cancelled_tx: watch::Sender<bool>,
}

#[async_trait]
impl BusinessModule for EchoTerminalModule {
    fn stream_kind(&self) -> BusStreamKind {
        BusStreamKind::Terminal
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        mut stream: BusStream,
    ) -> Result<(), FoundationError> {
        ctx.check_stream_allowed(BusStreamKind::Terminal)?;
        self.invocations.fetch_add(1, Ordering::SeqCst);
        loop {
            tokio::select! {
                biased;
                _ = ctx.cancelled() => {
                    let _ = self.cancelled_tx.send(true);
                    return Err(FoundationError::Revoked("terminal cancelled".to_string()));
                }
                maybe_frame = stream.recv() => {
                    match maybe_frame {
                        Some(BusFrame::Terminal(TerminalMessage::Open { terminal_id, .. })) => {
                            stream.send(BusFrame::Terminal(TerminalMessage::Opened {
                                terminal_id,
                                shell: "mock-sh".to_string(),
                                pid: Some(4242),
                            })).await?;
                        }
                        Some(BusFrame::Terminal(TerminalMessage::Input { terminal_id, data_b64 })) => {
                            stream.send(BusFrame::Terminal(TerminalMessage::Output {
                                terminal_id,
                                data_b64,
                            })).await?;
                        }
                        Some(_) => {}
                        None => {
                            if ctx.is_cancelled() {
                                let _ = self.cancelled_tx.send(true);
                                return Err(FoundationError::Revoked("terminal cancelled".to_string()));
                            }
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

struct EchoForwardModule;

#[async_trait]
impl BusinessModule for EchoForwardModule {
    fn stream_kind(&self) -> BusStreamKind {
        BusStreamKind::Forward
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        mut stream: BusStream,
    ) -> Result<(), FoundationError> {
        ctx.check_stream_allowed(BusStreamKind::Forward)?;
        while let Some(frame) = stream.recv().await {
            if let BusFrame::Forward(ForwardMessage::ListRules) = frame {
                stream
                    .send(BusFrame::Forward(ForwardMessage::RulesSnapshot {
                        rules: Vec::new(),
                    }))
                    .await?;
            }
        }
        Ok(())
    }
}

struct EchoClipboardModule;

#[async_trait]
impl BusinessModule for EchoClipboardModule {
    fn stream_kind(&self) -> BusStreamKind {
        BusStreamKind::Clipboard
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        mut stream: BusStream,
    ) -> Result<(), FoundationError> {
        ctx.check_stream_allowed(BusStreamKind::Clipboard)?;
        while let Some(frame) = stream.recv().await {
            if let BusFrame::Clipboard(ClipboardMessage::TextUpdate { seq, .. }) = frame {
                stream
                    .send(BusFrame::Clipboard(ClipboardMessage::Ack {
                        seq,
                        accepted: true,
                        reason: None,
                    }))
                    .await?;
            }
        }
        Ok(())
    }
}

struct EchoTransferModule {
    cancelled_tx: watch::Sender<bool>,
}

#[async_trait]
impl BusinessModule for EchoTransferModule {
    fn stream_kind(&self) -> BusStreamKind {
        BusStreamKind::Transfer
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        mut stream: BusStream,
    ) -> Result<(), FoundationError> {
        ctx.check_stream_allowed(BusStreamKind::Transfer)?;
        loop {
            tokio::select! {
                biased;
                _ = ctx.cancelled() => {
                    let _ = self.cancelled_tx.send(true);
                    return Err(FoundationError::Revoked("transfer cancelled".to_string()));
                }
                maybe_frame = stream.recv() => {
                    match maybe_frame {
                        Some(BusFrame::Transfer(TransferMessage::Chunk {
                            transfer_id,
                            offset,
                            data_b64,
                            eof,
                        })) => {
                            // Echo back so server->client transfer writer also exercises token bucket.
                            stream.send(BusFrame::Transfer(TransferMessage::Chunk {
                                transfer_id,
                                offset,
                                data_b64,
                                eof,
                            })).await?;
                        }
                        Some(BusFrame::Transfer(TransferMessage::Cancel { transfer_id, reason })) => {
                            stream.send(BusFrame::Transfer(TransferMessage::Cancel {
                                transfer_id,
                                reason,
                            })).await?;
                        }
                        Some(_) => {}
                        None => {
                            if ctx.is_cancelled() {
                                let _ = self.cancelled_tx.send(true);
                                return Err(FoundationError::Revoked("transfer cancelled".to_string()));
                            }
                            return Ok(());
                        }
                    }
                }
            }
        }
    }
}

struct MockPairingHostControl {
    host_spki: String,
}

#[async_trait]
impl HostControlContract for MockPairingHostControl {
    async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
        let mut st = HostRuntimeStatus::unsupported("mock");
        st.support_level = HostSupportLevel::FullHost;
        st.allow_remote = true;
        st.engine_installed = true;
        st.engine_running = true;
        st.host_spki_sha256 = Some(self.host_spki.clone());
        Ok(st)
    }

    async fn probe(&self, _allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
        self.status().await
    }

    async fn set_allow_remote(
        &self,
        _allow: bool,
    ) -> Result<HostRuntimeStatus, HostControlError> {
        self.status().await
    }

    async fn issue_engine_otp(
        &self,
        _client_name: &str,
    ) -> Result<EngineOtpTicket, HostControlError> {
        Ok(EngineOtpTicket {
            pin: "8421".to_string(),
            passphrase: "tls-pinned-otp-passphrase".to_string(),
            expires_at: Utc::now() + ChronoDuration::seconds(180),
            host_spki_sha256: Some(self.host_spki.clone()),
        })
    }

    async fn submit_engine_pin(
        &self,
        _pin: &str,
        _client_name: &str,
    ) -> Result<(), HostControlError> {
        Ok(())
    }

    async fn list_clients(&self) -> Result<Vec<PairedEngineClient>, HostControlError> {
        Ok(Vec::new())
    }

    async fn update_client_permission(
        &self,
        _uuid: &str,
        _perm: LinkPulsePermission,
        _always_vdisp: bool,
    ) -> Result<(), HostControlError> {
        Ok(())
    }

    async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
        Ok(())
    }

    async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
        Ok(())
    }

    async fn send_sas(&self) -> Result<(), HostControlError> {
        Ok(())
    }

    async fn open_permission_settings(
        &self,
        _kind: PermissionKind,
    ) -> Result<(), HostControlError> {
        Ok(())
    }

    async fn shutdown(&self) -> Result<(), HostControlError> {
        Ok(())
    }
}

#[tokio::test]
async fn tls13_alpn_h2_connect_and_control_hello_ping_pong() {
    let host_id =
        generate_self_signed_identity("host-loopback", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-loopback", &["localhost", "127.0.0.1"]).unwrap();

    let registry = Arc::new(BusinessRegistry::new());
    let server_cfg = BusServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        tls: BusTlsServerConfig {
            identity: host_id.clone(),
            require_client_auth: true,
        },
    };
    let handle = BusServer::new(server_cfg, registry)
        .start()
        .await
        .expect("start bus server");

    let route = prepared_loopback_route(handle.local_addr());
    let tls_client_cfg = BusTlsClientConfig {
        identity: client_id.clone(),
        expected_server_spki_sha256: Some(host_id.spki_sha256.clone()),
    };

    let client = BusClient::connect(&route, &tls_client_cfg)
        .await
        .expect("connect over TLS 1.3 + ALPN h2");

    assert_eq!(
        client.negotiated_tls_version(),
        rustls::ProtocolVersion::TLSv1_3
    );
    assert_eq!(client.negotiated_alpn(), BUS_ALPN_H2);
    assert_eq!(client.server_spki_sha256, host_id.spki_sha256);

    let mut control = client
        .open_stream(BusStreamKind::Control)
        .await
        .expect("open control stream");

    let hello_reply = client
        .hello(&mut control, HostCapabilities::default())
        .await
        .expect("control hello");
    match hello_reply {
        ControlMessage::Hello {
            protocol_version,
            device_id,
            spki_sha256,
            capabilities,
        } => {
            assert_eq!(protocol_version, BUS_PROTOCOL_VERSION);
            assert_eq!(device_id, "host-loopback");
            assert_eq!(spki_sha256, host_id.spki_sha256);
            assert!(capabilities.tools.bus_tls_h2);
        }
        other => panic!("expected Hello reply, got {other:?}"),
    }

    let auth_reply = client
        .authorize_session(
            &mut control,
            Uuid::new_v4(),
            None,
            SessionPermission::control_only(),
        )
        .await
        .expect("authorize session");
    assert_eq!(
        auth_reply,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: SessionPermission::control_only(),
            reason: None,
        }
    );

    let pong = client.ping(&mut control, 987_654).await.expect("ping pong");
    match pong {
        ControlMessage::Pong {
            sent_at_ms,
            host_at_ms,
        } => {
            assert_eq!(sent_at_ms, 987_654);
            assert!(host_at_ms > 0);
        }
        other => panic!("expected Pong, got {other:?}"),
    }

    handle.shutdown();
}

#[tokio::test]
async fn wrong_spki_and_protocol_downgrade_are_strictly_rejected() {
    let host_id =
        generate_self_signed_identity("host-real", &["localhost", "127.0.0.1"]).unwrap();
    let wrong_host_id =
        generate_self_signed_identity("host-fake", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-pin", &["localhost", "127.0.0.1"]).unwrap();
    let unlisted_client =
        generate_self_signed_identity("ctrl-unlisted", &["localhost", "127.0.0.1"]).unwrap();

    let registry = Arc::new(BusinessRegistry::new());
    let server_cfg = BusServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        tls: BusTlsServerConfig {
            identity: host_id.clone(),
            require_client_auth: true,
        },
    };
    let handle = BusServer::new(server_cfg, registry)
        .with_allowed_client_spkis(vec![client_id.spki_sha256.clone()])
        .start()
        .await
        .expect("start bus server");
    let addr = handle.local_addr();
    let route = prepared_loopback_route(addr);

    // 1. Missing server SPKI pin must fail closed.
    let unpinned_cfg = BusTlsClientConfig {
        identity: client_id.clone(),
        expected_server_spki_sha256: None,
    };
    assert!(matches!(
        BusClient::connect(&route, &unpinned_cfg).await,
        Err(FoundationError::InvalidInput(_))
    ));

    // 2. Wrong server SPKI pin must be rejected at TLS handshake.
    let wrong_pin_cfg = BusTlsClientConfig {
        identity: client_id.clone(),
        expected_server_spki_sha256: Some(wrong_host_id.spki_sha256.clone()),
    };
    assert!(
        BusClient::connect(&route, &wrong_pin_cfg).await.is_err(),
        "wrong server SPKI must be rejected"
    );

    // 3. Unlisted mTLS client cert must be rejected by server allowlist.
    let unlisted_cfg = BusTlsClientConfig {
        identity: unlisted_client,
        expected_server_spki_sha256: Some(host_id.spki_sha256.clone()),
    };
    let unlisted_attempt = BusClient::connect(&route, &unlisted_cfg).await;
    if let Ok(cli) = unlisted_attempt {
        // In TLS 1.3 post-handshake client-cert alert arrives on first read/open_stream.
        assert!(
            cli.open_stream(BusStreamKind::Control).await.is_err(),
            "unlisted client SPKI must fail TLS 1.3 mTLS verification"
        );
    }

    // 4. TLS 1.2-only client must be rejected (TLS 1.3 strictly enforced).
    let provider = ring_crypto_provider();
    let tls12_cfg = BusTlsClientConfig {
        identity: client_id.clone(),
        expected_server_spki_sha256: Some(host_id.spki_sha256.clone()),
    };
    // Build a raw TLS 1.2-only config with wrong ALPN test as well.
    let tls12_raw = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS12])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(
            linkpulse_core::foundation::tls::SpkiServerCertVerifier::pinned(
                &host_id.spki_sha256,
            )
            .unwrap(),
        ))
        .with_no_client_auth();
    let tcp12 = TcpStream::connect(addr).await.unwrap();
    assert!(
        TlsConnector::from(Arc::new(tls12_raw))
            .connect(tls_server_name("127.0.0.1"), tcp12)
            .await
            .is_err(),
        "TLS 1.2 client MUST be rejected by TLS 1.3-only bus server"
    );

    // 5. Wrong ALPN (http/1.1 instead of h2) must be rejected.
    let wrong_alpn_cfg = tls12_cfg
        .build_client_config_with_alpn(vec![b"http/1.1".to_vec()])
        .unwrap();
    let tcp_alpn = TcpStream::connect(addr).await.unwrap();
    assert!(
        TlsConnector::from(wrong_alpn_cfg)
            .connect(tls_server_name("127.0.0.1"), tcp_alpn)
            .await
            .is_err(),
        "non-h2 ALPN MUST be rejected"
    );

    // 6. TLS 1.3 client omitting ALPN completely must be rejected post-handshake by the server.
    let mut no_alpn_cfg = (*tls12_cfg.build_client_config().unwrap()).clone();
    no_alpn_cfg.alpn_protocols.clear();
    let tcp_no_alpn = TcpStream::connect(addr).await.unwrap();
    if let Ok(mut tls_no_alpn) = TlsConnector::from(Arc::new(no_alpn_cfg))
        .connect(tls_server_name("127.0.0.1"), tcp_no_alpn)
        .await
    {
        assert!(tls_no_alpn.get_ref().1.alpn_protocol().is_none());
        let mut buf = [0u8; 64];
        let read_res = tokio::time::timeout(Duration::from_secs(1), tls_no_alpn.read(&mut buf))
            .await
            .expect("server must close non-ALPN connection promptly");
        assert!(
            matches!(read_res, Ok(0) | Err(_)),
            "server must reject TLS 1.3 connection missing ALPN h2, got {read_res:?}"
        );
    }

    handle.shutdown();
}

#[tokio::test]
async fn permission_gating_denies_ungranted_terminal_and_multiplexes_all_six_streams() {
    let host_id =
        generate_self_signed_identity("host-perm", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-perm", &["localhost", "127.0.0.1"]).unwrap();

    let term_invocations = Arc::new(AtomicUsize::new(0));
    let mut reg = BusinessRegistry::new();
    reg.register(Arc::new(EchoTerminalModule {
        invocations: Arc::clone(&term_invocations),
        cancelled_tx: watch::channel(false).0,
    }));
    reg.register(Arc::new(EchoForwardModule));
    reg.register(Arc::new(EchoClipboardModule));
    reg.register(Arc::new(EchoTransferModule {
        cancelled_tx: watch::channel(false).0,
    }));

    // Part A: control_only() session MUST reject Terminal, Forward, Transfer, Clipboard.
    let handle_restricted = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(reg),
    )
    .with_authority(Arc::new(StaticAuthority::new(
        SessionPermission::control_only(),
    )))
    .start()
    .await
    .expect("start restricted server");

    let client_restricted = BusClient::connect_pinned(
        &prepared_loopback_route(handle_restricted.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect restricted");

    let mut ctrl = client_restricted
        .open_stream(BusStreamKind::Control)
        .await
        .unwrap();
    // Even if controller asks for all_enabled(), host authority intersects down to control_only().
    let auth = client_restricted
        .authorize_session(
            &mut ctrl,
            Uuid::new_v4(),
            None,
            SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission::all_enabled(),
            },
        )
        .await
        .unwrap();
    match auth {
        ControlMessage::AuthorizeResult {
            allowed,
            effective_permissions,
            ..
        } => {
            assert!(allowed);
            assert!(!effective_permissions.tools.terminal);
            assert!(!effective_permissions.tools.has_any());
        }
        other => panic!("unexpected auth result: {other:?}"),
    }

    for denied_kind in [
        BusStreamKind::Terminal,
        BusStreamKind::Forward,
        BusStreamKind::Transfer,
        BusStreamKind::Clipboard,
    ] {
        let res = client_restricted.open_stream(denied_kind).await;
        assert!(
            matches!(res, Err(FoundationError::Unauthorized(_))),
            "expected Unauthorized for {denied_kind:?}, got {res:?}"
        );
    }
    assert_eq!(
        term_invocations.load(Ordering::SeqCst),
        0,
        "denied Terminal stream must NEVER reach BusinessModule::handle"
    );
    handle_restricted.shutdown();

    // Part B: fully granted session multiplexes ALL 6 logical streams on one connection.
    let term_invocations_b = Arc::new(AtomicUsize::new(0));
    let mut reg_b = BusinessRegistry::new();
    reg_b.register(Arc::new(EchoTerminalModule {
        invocations: Arc::clone(&term_invocations_b),
        cancelled_tx: watch::channel(false).0,
    }));
    reg_b.register(Arc::new(EchoForwardModule));
    reg_b.register(Arc::new(EchoClipboardModule));
    reg_b.register(Arc::new(EchoTransferModule {
        cancelled_tx: watch::channel(false).0,
    }));

    let full_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };
    let mut host_caps = HostCapabilities::default();
    host_caps.tools = ToolCapabilities {
        bus_tls_h2: true,
        terminal: true,
        port_mapping: true,
        clipboard_text: true,
        clipboard_files: true,
        file_transfer: true,
        drag_drop: true,
        host_send_float: true,
    };

    let handle_full = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(reg_b),
    )
    .with_authority(Arc::new(StaticAuthority::new(full_perm)))
    .with_host_capabilities(host_caps)
    .start()
    .await
    .expect("start full server");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(handle_full.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect full");

    let session_id = Uuid::new_v4();
    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut control, session_id, None, full_perm)
        .await
        .unwrap();

    // Open remaining 5 streams concurrently on the same HTTP/2 connection.
    let mut events = client.open_stream(BusStreamKind::Events).await.unwrap();
    let mut terminal = client.open_stream(BusStreamKind::Terminal).await.unwrap();
    let mut forward = client.open_stream(BusStreamKind::Forward).await.unwrap();
    let mut transfer = client.open_stream(BusStreamKind::Transfer).await.unwrap();
    let mut clipboard = client.open_stream(BusStreamKind::Clipboard).await.unwrap();

    // 1. Control Ping/Pong
    assert!(matches!(
        client.ping(&mut control, 77).await.unwrap(),
        ControlMessage::Pong { sent_at_ms: 77, .. }
    ));

    // 2. Events server broadcast
    handle_full
        .broadcast_event(
            session_id,
            BusEventMessage::Notice {
                level: "info".to_string(),
                message: "bus-ready".to_string(),
            },
        )
        .await
        .unwrap();
    let ev = tokio::time::timeout(Duration::from_secs(2), events.recv())
        .await
        .expect("event timeout")
        .expect("event frame");
    assert_eq!(
        ev,
        BusFrame::Events(BusEventMessage::Notice {
            level: "info".to_string(),
            message: "bus-ready".to_string(),
        })
    );

    // 3. Terminal
    let term_id = Uuid::new_v4();
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: term_id,
            cols: 120,
            rows: 36,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), terminal.recv())
            .await
            .unwrap(),
        Some(BusFrame::Terminal(TerminalMessage::Opened { terminal_id, .. })) if terminal_id == term_id
    ));
    assert_eq!(term_invocations_b.load(Ordering::SeqCst), 1);

    // 4. Forward
    forward
        .send(BusFrame::Forward(ForwardMessage::ListRules))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), forward.recv())
            .await
            .unwrap(),
        Some(BusFrame::Forward(ForwardMessage::RulesSnapshot { .. }))
    ));

    // 5. Transfer
    let xfer_id = Uuid::new_v4();
    transfer
        .send(BusFrame::Transfer(TransferMessage::Cancel {
            transfer_id: xfer_id,
            reason: Some("probe".to_string()),
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), transfer.recv())
            .await
            .unwrap(),
        Some(BusFrame::Transfer(TransferMessage::Cancel { transfer_id, .. })) if transfer_id == xfer_id
    ));

    // 6. Clipboard
    clipboard
        .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: "ctrl-perm".to_string(),
            seq: 9,
            sha256: "abc".to_string(),
            text: "hello bus".to_string(),
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), clipboard.recv())
            .await
            .unwrap(),
        Some(BusFrame::Clipboard(ClipboardMessage::Ack { seq: 9, accepted: true, .. }))
    ));

    handle_full.shutdown();
}

#[tokio::test]
async fn revoke_broadcasts_cancel_and_terminates_all_session_streams() {
    let host_id =
        generate_self_signed_identity("host-revoke", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-revoke", &["localhost", "127.0.0.1"]).unwrap();

    let (term_cancelled_tx, mut term_cancelled_rx) = watch::channel(false);
    let (xfer_cancelled_tx, mut xfer_cancelled_rx) = watch::channel(false);

    let mut reg = BusinessRegistry::new();
    reg.register(Arc::new(EchoTerminalModule {
        invocations: Arc::new(AtomicUsize::new(0)),
        cancelled_tx: term_cancelled_tx.clone(),
    }));
    reg.register(Arc::new(EchoTransferModule {
        cancelled_tx: xfer_cancelled_tx,
    }));

    let full_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };
    let handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(reg),
    )
    .with_default_permission_cap(full_perm)
    .start()
    .await
    .expect("start revoke server");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect");

    let session_id = Uuid::new_v4();
    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut control, session_id, None, full_perm)
        .await
        .unwrap();

    let mut events = client.open_stream(BusStreamKind::Events).await.unwrap();
    let mut terminal = client.open_stream(BusStreamKind::Terminal).await.unwrap();
    let mut transfer = client.open_stream(BusStreamKind::Transfer).await.unwrap();

    // Ensure Terminal and Transfer handlers are actively running before Revoke.
    let term_id = Uuid::new_v4();
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: term_id,
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), terminal.recv())
        .await
        .unwrap()
        .is_some());

    // Send Control Revoke targeting this controller SPKI -> must trigger cancel_tx immediately!
    client
        .revoke(
            &mut control,
            client_id.spki_sha256.clone(),
            Some("security-revoke".to_string()),
        )
        .await
        .unwrap();

    // Both Terminal and Transfer server modules MUST observe cancel_rx promptly.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !*term_cancelled_rx.borrow() {
            term_cancelled_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("terminal module must receive cancel_tx broadcast");

    tokio::time::timeout(Duration::from_secs(2), async {
        while !*xfer_cancelled_rx.borrow() {
            xfer_cancelled_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("transfer module must receive cancel_tx broadcast");

    // Client-side logical streams MUST close immediately.
    assert!(
        tokio::time::timeout(Duration::from_secs(2), events.recv())
            .await
            .expect("events close timeout")
            .is_none(),
        "events stream must terminate after revoke"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), terminal.recv())
            .await
            .expect("terminal close timeout")
            .is_none(),
        "terminal stream must terminate after revoke"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), transfer.recv())
            .await
            .expect("transfer close timeout")
            .is_none(),
        "transfer stream must terminate after revoke"
    );

    assert!(handle.is_spki_revoked(&client_id.spki_sha256));

    // Opening any new stream after revoke MUST be rejected with Revoked.
    let after_revoke = client.open_stream(BusStreamKind::Terminal).await;
    assert!(
        matches!(after_revoke, Err(FoundationError::Revoked(_))),
        "expected Revoked after revocation, got {after_revoke:?}"
    );

    // Part B: Host-initiated out-of-band `revoke_spki` must also broadcast `cancel_tx` immediately.
    let client_b =
        generate_self_signed_identity("ctrl-revoke-oob", &["localhost", "127.0.0.1"]).unwrap();
    let _ = term_cancelled_tx.send(false);
    let _ = term_cancelled_rx.borrow_and_update();
    let conn_b = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_b,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect client_b");
    let mut ctrl_b = conn_b.open_stream(BusStreamKind::Control).await.unwrap();
    conn_b
        .authorize_session(&mut ctrl_b, Uuid::new_v4(), None, full_perm)
        .await
        .unwrap();
    let mut term_b = conn_b.open_stream(BusStreamKind::Terminal).await.unwrap();
    term_b
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: Uuid::new_v4(),
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), term_b.recv())
        .await
        .unwrap()
        .is_some());

    let revoked_count = handle
        .revoke_spki(&client_b.spki_sha256, "host-admin-revoke")
        .await;
    assert_eq!(revoked_count, 1);
    tokio::time::timeout(Duration::from_secs(2), async {
        while !*term_cancelled_rx.borrow() {
            term_cancelled_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("host-side revoke_spki must cancel Terminal module");
    assert!(
        tokio::time::timeout(Duration::from_secs(2), term_b.recv())
            .await
            .expect("term_b close timeout")
            .is_none()
    );

    handle.shutdown();
}

#[tokio::test]
async fn transfer_token_bucket_and_concurrency_cap_protect_high_priority_streams() {
    let host_id =
        generate_self_signed_identity("host-sched", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-sched", &["localhost", "127.0.0.1"]).unwrap();

    let mut reg = BusinessRegistry::new();
    reg.register(Arc::new(EchoTerminalModule {
        invocations: Arc::new(AtomicUsize::new(0)),
        cancelled_tx: watch::channel(false).0,
    }));
    reg.register(Arc::new(EchoTransferModule {
        cancelled_tx: watch::channel(false).0,
    }));

    let full_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };
    let sched_cfg = StreamSchedulerConfig {
        max_concurrent_streams: 6,
        max_transfer_streams: 2,
        interactive_reserve_slots: 2,
        transfer_rate_bytes_per_sec: 40_000,
        transfer_burst_bytes: 8_000,
    };

    let handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(reg),
    )
    .with_default_permission_cap(full_perm)
    .with_scheduler_config(sched_cfg)
    .start()
    .await
    .expect("start scheduler server");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect");

    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(&mut control, Uuid::new_v4(), None, full_perm)
        .await
        .unwrap();

    // Open up to max_transfer_streams (2) -> succeeds.
    let mut xfer1 = client.open_stream(BusStreamKind::Transfer).await.unwrap();
    let _xfer2 = client.open_stream(BusStreamKind::Transfer).await.unwrap();

    // Opening a 3rd Transfer stream MUST be rejected due to Transfer concurrency cap!
    assert!(
        client.open_stream(BusStreamKind::Transfer).await.is_err(),
        "3rd concurrent Transfer stream must exceed max_transfer_streams=2"
    );
    assert!(handle.scheduler().rejected_concurrency_count() >= 1);

    // High-priority interactive streams (Control Ping & Terminal) MUST still succeed!
    let mut terminal = client
        .open_stream(BusStreamKind::Terminal)
        .await
        .expect("interactive Terminal stream must bypass Transfer cap via reserved slots");
    let tid = Uuid::new_v4();
    terminal
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: tid,
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), terminal.recv())
        .await
        .unwrap()
        .is_some());

    // Push bulk Transfer payload exceeding burst (8 KB) at 40 KB/s -> must throttle & still keep Ping fast!
    let big_payload = "A".repeat(14_000);
    let xfer_id = Uuid::new_v4();
    let start = Instant::now();
    xfer1
        .send(BusFrame::Transfer(TransferMessage::Chunk {
            transfer_id: xfer_id,
            offset: 0,
            data_b64: big_payload,
            eof: true,
        }))
        .await
        .unwrap();

    // Meanwhile Ping on Control completes immediately while Transfer is being paced.
    let ping_start = Instant::now();
    assert!(matches!(
        client.ping(&mut control, 555).await.unwrap(),
        ControlMessage::Pong {
            sent_at_ms: 555,
            ..
        }
    ));
    assert!(
        ping_start.elapsed() < Duration::from_millis(500),
        "Control Ping must remain low-latency during Transfer load"
    );

    let echoed = tokio::time::timeout(Duration::from_secs(3), xfer1.recv())
        .await
        .expect("transfer echo timeout");
    assert!(echoed.is_some());
    assert!(
        start.elapsed() >= Duration::from_millis(120),
        "Transfer token bucket must pace payloads above burst (elapsed={:?})",
        start.elapsed()
    );
    assert!(handle.scheduler().transfer_throttled_count() >= 1);

    handle.shutdown();
}

#[tokio::test]
async fn first_pair_verifies_tls_spki_before_sending_trust_code_and_blocks_mitm() {
    let dir = std::env::temp_dir().join(format!("lp-tls-pair-test-{}", Uuid::new_v4()));
    let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));

    let legit_host_id =
        generate_self_signed_identity("host-legit", &["localhost", "127.0.0.1"]).unwrap();
    let mitm_host_id =
        generate_self_signed_identity("host-mitm", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-first-pair", &["localhost", "127.0.0.1"]).unwrap();

    let mock_host = Arc::new(MockPairingHostControl {
        host_spki: legit_host_id.spki_sha256.clone(),
    });
    let meta = LanPairHostMetadata::new(
        "host-legit",
        "主力主机",
        DeviceOs::Windows,
        "127.0.0.1",
        legit_host_id.spki_sha256.clone(),
    );

    // Start legitimate TLS 1.3 + HTTP/2 pairing server.
    let legit_server = LanPairingServer::bind_tls(
        "127.0.0.1:0".parse().unwrap(),
        BusTlsServerConfig {
            identity: legit_host_id.clone(),
            require_client_auth: false,
        },
        meta,
        Arc::clone(&trust_store),
        mock_host,
        None,
        None,
        None,
    )
    .await
    .expect("bind TLS pairing server");

    let ticket = legit_server
        .create_trust_code(PermissionPreset::ViewOnly, None)
        .expect("create trust code");
    let parsed_qr = parse_pair_qr_uri(&ticket.qr_uri).expect("parse QR URI");
    assert_eq!(parsed_qr.host_spki_sha256, legit_host_id.spki_sha256);
    assert_eq!(parsed_qr.code, ticket.code);

    let redeem_req = LanRedeemRequest {
        code: parsed_qr.code.clone(),
        client_device_id: client_id.device_id.clone(),
        client_name: "Controller Laptop".to_string(),
        client_os: DeviceOs::Macos,
        client_spki_sha256: client_id.spki_sha256.clone(),
        client_cert_pem: client_id.cert_pem.clone().unwrap(),
        account_assertion: None,
    };

    // --- Attack 1: Active TLS MITM presenting attacker's certificate ---
    // Must abort at TLS 1.3 handshake BEFORE sending a single byte of the trust code!
    let mitm_app_bytes_seen = Arc::new(AtomicUsize::new(0));
    let mitm_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mitm_port = mitm_listener.local_addr().unwrap().port();
    let mitm_tls_cfg = BusTlsServerConfig {
        identity: mitm_host_id.clone(),
        require_client_auth: false,
    }
    .build_server_config()
    .unwrap();
    let mitm_acceptor = tokio_rustls::TlsAcceptor::from(mitm_tls_cfg);
    let mitm_counter = Arc::clone(&mitm_app_bytes_seen);
    let mitm_task = tokio::spawn(async move {
        if let Ok((stream, _)) = mitm_listener.accept().await {
            if let Ok(mut tls_stream) = mitm_acceptor.accept(stream).await {
                let mut buf = [0u8; 4096];
                if let Ok(n) = tls_stream.read(&mut buf).await {
                    mitm_counter.fetch_add(n, Ordering::SeqCst);
                }
            }
        }
    });

    let mitm_res = redeem_lan_trust_code_pinned(
        "127.0.0.1",
        mitm_port,
        &parsed_qr.host_spki_sha256,
        &redeem_req,
    )
    .await;
    assert!(
        matches!(mitm_res, Err(LanPairError::SpkiMismatch(_))),
        "MITM certificate MUST trigger SpkiMismatch before sending trust code, got {mitm_res:?}"
    );
    let _ = tokio::time::timeout(Duration::from_secs(1), mitm_task).await;
    assert_eq!(
        mitm_app_bytes_seen.load(Ordering::SeqCst),
        0,
        "ZERO application bytes (including trust code) may be sent to MITM server!"
    );

    // --- Attack 2: Plaintext HTTP downgrade MITM ---
    let raw_bytes_captured = Arc::new(Mutex::new(Vec::<u8>::new()));
    let plain_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_port = plain_listener.local_addr().unwrap().port();
    let raw_capture_clone = Arc::clone(&raw_bytes_captured);
    let plain_task = tokio::spawn(async move {
        if let Ok((mut stream, _)) = plain_listener.accept().await {
            let mut buf = [0u8; 2048];
            if let Ok(n) = stream.read(&mut buf).await {
                raw_capture_clone
                    .lock()
                    .unwrap()
                    .extend_from_slice(&buf[..n]);
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                    .await;
            }
        }
    });

    let plain_res = redeem_lan_trust_code_pinned(
        "127.0.0.1",
        plain_port,
        &parsed_qr.host_spki_sha256,
        &redeem_req,
    )
    .await;
    assert!(
        plain_res.is_err(),
        "plaintext downgrade server MUST be rejected"
    );
    let _ = tokio::time::timeout(Duration::from_secs(1), plain_task).await;
    let captured_text = String::from_utf8_lossy(&raw_bytes_captured.lock().unwrap()).to_string();
    assert!(
        !captured_text.contains(&ticket.code),
        "plaintext capture must NEVER contain the 6-digit trust code!"
    );

    // --- Legitimate TLS 1.3 + SPKI-pinned redemption succeeds! ---
    let redeemed = redeem_lan_trust_code_pinned(
        "127.0.0.1",
        legit_server.port(),
        &parsed_qr.host_spki_sha256,
        &redeem_req,
    )
    .await
    .expect("legitimate TLS 1.3 SPKI-pinned redeem must succeed");

    assert_eq!(redeemed.host_device_id, "host-legit");
    assert_eq!(redeemed.host_spki_sha256, legit_host_id.spki_sha256);
    assert_eq!(redeemed.granted_permission, LinkPulsePermission::view_only());

    let ctx = redeem_envelope_context(&ticket.code, &redeemed.host_spki_sha256);
    let otp = Sha256StreamOtpCipher::new()
        .open(&redeemed.otp_envelope, &client_id.spki_sha256, &ctx)
        .expect("unseal OTP envelope");
    assert_eq!(otp.pin, "8421");
    assert_eq!(otp.passphrase, "tls-pinned-otp-passphrase");

    legit_server.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}
