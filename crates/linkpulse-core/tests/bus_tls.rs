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
        .with_authority(Arc::new(StaticAuthority::new(
            SessionPermission::control_only(),
        )))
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
    .with_authority(Arc::new(StaticAuthority::new(full_perm)))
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
        .await
        .expect("host-side revoke_spki should succeed");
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
    .with_authority(Arc::new(StaticAuthority::new(full_perm)))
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

#[tokio::test]
async fn bus_server_without_authority_fails_closed_for_authorize_and_business_streams() {
    let host_id =
        generate_self_signed_identity("host-no-auth", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-no-auth", &["localhost", "127.0.0.1"]).unwrap();

    let term_invocations = Arc::new(AtomicUsize::new(0));
    let mut reg = BusinessRegistry::new();
    reg.register(Arc::new(EchoTerminalModule {
        invocations: Arc::clone(&term_invocations),
        cancelled_tx: watch::channel(false).0,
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
    // Even if default_permission_cap was set, missing SessionAuthority MUST fail closed!
    .with_default_permission_cap(full_perm)
    .start()
    .await
    .expect("start bus server without authority");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect");

    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    let auth_res = client
        .authorize_session(&mut control, Uuid::new_v4(), None, full_perm)
        .await
        .expect("receive AuthorizeResult");
    match auth_res {
        ControlMessage::AuthorizeResult {
            allowed,
            effective_permissions,
            ..
        } => {
            assert!(
                !allowed,
                "BusServer without SessionAuthority MUST fail closed and deny AuthorizeSession"
            );
            assert_eq!(effective_permissions, SessionPermission::deny_all());
        }
        other => panic!("expected AuthorizeResult, got {other:?}"),
    }

    for kind in [BusStreamKind::Events, BusStreamKind::Terminal] {
        let res = client.open_stream(kind).await;
        assert!(
            matches!(res, Err(FoundationError::Unauthorized(_))),
            "expected Unauthorized for {kind:?} without SessionAuthority, got {res:?}"
        );
    }
    assert_eq!(term_invocations.load(Ordering::SeqCst), 0);

    handle.shutdown();
}

#[tokio::test]
async fn authorize_session_rejects_unverified_grant_token_even_for_trusted_controller() {
    use linkpulse_core::foundation::auth::DefaultSessionAuthority;
    use linkpulse_core::{TrustOrigin, TrustedControllerRecord};

    let dir = std::env::temp_dir().join(format!("lp-bus-grant-reject-{}", Uuid::new_v4()));
    let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));

    let host_id =
        generate_self_signed_identity("host-grant", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-grant", &["localhost", "127.0.0.1"]).unwrap();

    trust_store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: client_id.device_id.clone(),
                client_name: "Trusted Ctrl".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: client_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::seconds(10),
                last_seen_at: None,
            },
            ToolPermission::all_enabled(),
        )
        .expect("seed trusted controller");

    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));

    let handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(BusinessRegistry::new()),
    )
    .with_authority(authority)
    .start()
    .await
    .expect("start bus server");

    let client = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect");

    let mut control = client.open_stream(BusStreamKind::Control).await.unwrap();
    let res = client
        .authorize_session(
            &mut control,
            Uuid::new_v4(),
            Some("forged-invalid-grant-token".to_string()),
            SessionPermission::control_only(),
        )
        .await
        .expect("receive AuthorizeResult");
    match res {
        ControlMessage::AuthorizeResult {
            allowed,
            effective_permissions,
            ..
        } => {
            assert!(
                !allowed,
                "forged/unverified grant_token MUST NOT be ignored or downgraded to local trust"
            );
            assert_eq!(effective_permissions, SessionPermission::deny_all());
        }
        other => panic!("expected AuthorizeResult, got {other:?}"),
    }

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn control_revoke_denies_cross_device_and_unauthenticated_and_allows_self_only() {
    use linkpulse_core::foundation::auth::DefaultSessionAuthority;
    use linkpulse_core::{TrustOrigin, TrustedControllerRecord};

    let dir = std::env::temp_dir().join(format!("lp-bus-cross-revoke-{}", Uuid::new_v4()));
    let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));

    let host_id =
        generate_self_signed_identity("host-xrev", &["localhost", "127.0.0.1"]).unwrap();
    let client_a =
        generate_self_signed_identity("ctrl-a", &["localhost", "127.0.0.1"]).unwrap();
    let client_b =
        generate_self_signed_identity("ctrl-b", &["localhost", "127.0.0.1"]).unwrap();

    for c in [&client_a, &client_b] {
        trust_store
            .upsert_controller_with_tools(
                TrustedControllerRecord {
                    client_device_id: c.device_id.clone(),
                    client_name: c.device_id.clone(),
                    client_os: DeviceOs::Macos,
                    client_spki_sha256: c.spki_sha256.clone(),
                    engine_client_uuid: None,
                    permission: LinkPulsePermission::full_control(),
                    always_use_virtual_display: false,
                    origin: TrustOrigin::LanInteractive,
                    account_id: None,
                    trusted_at: Utc::now() - ChronoDuration::seconds(10),
                    last_seen_at: None,
                },
                ToolPermission::all_enabled(),
            )
            .expect("seed controller");
    }

    let mut reg = BusinessRegistry::new();
    reg.register(Arc::new(EchoTerminalModule {
        invocations: Arc::new(AtomicUsize::new(0)),
        cancelled_tx: watch::channel(false).0,
    }));

    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));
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
    .with_authority(authority)
    .start()
    .await
    .expect("start bus server");

    let full_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };

    // Connect & authorize victim client_b with an active Terminal stream.
    let conn_b = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_b,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl_b = conn_b.open_stream(BusStreamKind::Control).await.unwrap();
    conn_b
        .authorize_session(&mut ctrl_b, Uuid::new_v4(), None, full_perm)
        .await
        .unwrap();
    let mut term_b = conn_b.open_stream(BusStreamKind::Terminal).await.unwrap();
    let term_b_id = Uuid::new_v4();
    term_b
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: term_b_id,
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

    // 1. Unauthenticated connection attempts to revoke client_b (and itself) -> MUST be rejected.
    let conn_a = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_a,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl_a = conn_a.open_stream(BusStreamKind::Control).await.unwrap();
    conn_a
        .revoke(&mut ctrl_a, client_b.spki_sha256.clone(), Some("unauth".to_string()))
        .await
        .unwrap();
    let unauth_reply = tokio::time::timeout(Duration::from_secs(2), ctrl_a.recv())
        .await
        .expect("unauth revoke reply timeout")
        .expect("unauth revoke reply frame");
    assert!(
        matches!(unauth_reply, BusFrame::Control(ControlMessage::Error { .. })),
        "unauthenticated Revoke must return Error, got {unauth_reply:?}"
    );
    assert!(trust_store.get_controller_by_spki(&client_b.spki_sha256).is_some());
    assert!(!handle.is_spki_revoked(&client_b.spki_sha256));

    // 2. Authenticated client_a attempts cross-device revoke targeting client_b -> MUST be rejected with Unauthorized!
    conn_a
        .authorize_session(&mut ctrl_a, Uuid::new_v4(), None, full_perm)
        .await
        .unwrap();
    let cross_res = conn_a
        .revoke_and_wait(
            &mut ctrl_a,
            client_b.spki_sha256.clone(),
            Some("malicious cross revoke".to_string()),
        )
        .await;
    assert!(
        matches!(cross_res, Err(FoundationError::Unauthorized(_))),
        "cross-device Revoke must be rejected with FoundationError::Unauthorized, got {cross_res:?}"
    );

    // Victim client_b MUST remain trusted in TrustStore, not revoked, and its Terminal still works!
    assert!(
        trust_store
            .get_controller_by_spki(&client_b.spki_sha256)
            .is_some(),
        "victim client_b must NOT be purged from TrustStore by another peer"
    );
    assert!(!handle.is_spki_revoked(&client_b.spki_sha256));
    term_b
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id: term_b_id,
            data_b64: "cGluZw==".to_string(),
        }))
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), term_b.recv())
            .await
            .unwrap()
            .is_some(),
        "victim client_b terminal stream must remain alive after rejected cross-device revoke"
    );

    // 3. Authenticated client_a self-revoke succeeds and removes ONLY client_a!
    conn_a
        .revoke(&mut ctrl_a, client_a.spki_sha256.clone(), Some("self-exit".to_string()))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(handle.is_spki_revoked(&client_a.spki_sha256));
    assert!(trust_store.get_controller_by_spki(&client_a.spki_sha256).is_none());
    assert!(trust_store.get_controller_by_spki(&client_b.spki_sha256).is_some());

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn authority_revoke_broadcast_terminates_active_bus_sessions_even_on_persist_error() {
    use linkpulse_core::foundation::auth::DefaultSessionAuthority;
    use linkpulse_core::{TrustOrigin, TrustedControllerRecord};

    let dir = std::env::temp_dir().join(format!("lp-bus-auth-bcast-rev-{}", Uuid::new_v4()));
    let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));

    let host_id =
        generate_self_signed_identity("host-bcast", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-bcast", &["localhost", "127.0.0.1"]).unwrap();

    trust_store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: client_id.device_id.clone(),
                client_name: "Bcast Ctrl".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: client_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::seconds(10),
                last_seen_at: None,
            },
            ToolPermission::all_enabled(),
        )
        .expect("seed controller");

    let (term_cancelled_tx, mut term_cancelled_rx) = watch::channel(false);
    let mut reg = BusinessRegistry::new();
    reg.register(Arc::new(EchoTerminalModule {
        invocations: Arc::new(AtomicUsize::new(0)),
        cancelled_tx: term_cancelled_tx,
    }));

    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));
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
    .with_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start bus server");

    let full_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };
    let conn = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl = conn.open_stream(BusStreamKind::Control).await.unwrap();
    conn.authorize_session(&mut ctrl, Uuid::new_v4(), None, full_perm)
        .await
        .unwrap();
    let mut term = conn.open_stream(BusStreamKind::Terminal).await.unwrap();
    term.send(BusFrame::Terminal(TerminalMessage::Open {
        terminal_id: Uuid::new_v4(),
        cols: 80,
        rows: 24,
        shell: None,
        cwd: None,
    }))
    .await
    .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), term.recv())
        .await
        .unwrap()
        .is_some());

    // Force deterministic TrustStore persistence failure before host-local admin revoke!
    std::fs::remove_file(trust_store.path()).unwrap();
    std::fs::create_dir(trust_store.path()).unwrap();

    let revoke_err = authority
        .revoke(&client_id.spki_sha256, "host-local-admin-revoke")
        .await;
    assert!(
        matches!(revoke_err, Err(FoundationError::Io(_))),
        "TrustStore persistence failure must return Err(Io), got {revoke_err:?}"
    );

    // BusServer subscribed to DefaultSessionAuthority MUST terminate the active Terminal stream immediately!
    tokio::time::timeout(Duration::from_secs(2), async {
        while !*term_cancelled_rx.borrow() {
            term_cancelled_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("BusServer must receive DefaultSessionAuthority revocation broadcast and cancel Terminal");

    assert!(
        tokio::time::timeout(Duration::from_secs(2), term.recv())
            .await
            .expect("term close timeout")
            .is_none(),
        "client terminal stream must close after authority revocation broadcast"
    );
    assert!(handle.is_spki_revoked(&client_id.spki_sha256));
    assert!(matches!(
        conn.open_stream(BusStreamKind::Terminal).await,
        Err(FoundationError::Revoked(_))
    ));

    // Also verify BusServerHandle::revoke_spki never swallows TrustStore persistence errors
    // while still cancelling active sessions FIRST.
    let client_b =
        generate_self_signed_identity("ctrl-bcast-2", &["localhost", "127.0.0.1"]).unwrap();
    // Temporarily restore trust store file to seed client_b, then break persistence again.
    std::fs::remove_dir(trust_store.path()).unwrap();
    trust_store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: client_b.device_id.clone(),
                client_name: "Bcast Ctrl 2".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: client_b.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::seconds(10),
                last_seen_at: None,
            },
            ToolPermission::all_enabled(),
        )
        .expect("seed client_b");

    let conn_b = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_b,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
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

    // Break TrustStore persistence again and call handle.revoke_spki -> must cancel stream AND return Err(Io)!
    std::fs::remove_file(trust_store.path()).unwrap();
    std::fs::create_dir(trust_store.path()).unwrap();
    let bus_revoke_err = handle
        .revoke_spki(&client_b.spki_sha256, "host-bus-revoke-persist-fail")
        .await;
    assert!(
        matches!(bus_revoke_err, Err(FoundationError::Io(_))),
        "BusServerHandle::revoke_spki MUST NOT swallow TrustStore persistence errors, got {bus_revoke_err:?}"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), term_b.recv())
            .await
            .expect("term_b close timeout")
            .is_none(),
        "active stream must still be terminated even when revoke_spki persistence fails"
    );
    assert!(handle.is_spki_revoked(&client_b.spki_sha256));

    // Also verify remote Control self-revoke surfaces TrustStore persistence error while still
    // immediately cancelling active logical streams.
    let client_c =
        generate_self_signed_identity("ctrl-bcast-3", &["localhost", "127.0.0.1"]).unwrap();
    std::fs::remove_dir(trust_store.path()).unwrap();
    trust_store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: client_c.device_id.clone(),
                client_name: "Bcast Ctrl 3".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: client_c.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::seconds(10),
                last_seen_at: None,
            },
            ToolPermission::all_enabled(),
        )
        .expect("seed client_c");

    let conn_c = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_c,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl_c = conn_c.open_stream(BusStreamKind::Control).await.unwrap();
    conn_c
        .authorize_session(&mut ctrl_c, Uuid::new_v4(), None, full_perm)
        .await
        .unwrap();
    let mut term_c = conn_c.open_stream(BusStreamKind::Terminal).await.unwrap();
    term_c
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: Uuid::new_v4(),
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), term_c.recv())
        .await
        .unwrap()
        .is_some());

    std::fs::remove_file(trust_store.path()).unwrap();
    std::fs::create_dir(trust_store.path()).unwrap();
    let self_rev_res = conn_c
        .revoke_and_wait(
            &mut ctrl_c,
            client_c.spki_sha256.clone(),
            Some("self-revoke-persist-fail".to_string()),
        )
        .await;
    assert!(
        matches!(self_rev_res, Err(FoundationError::Io(_))),
        "self-revoke must surface TrustStore persistence error, got {self_rev_res:?}"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), term_c.recv())
            .await
            .expect("term_c close timeout")
            .is_none(),
        "active stream must still close when self-revoke persistence fails"
    );
    assert!(handle.is_spki_revoked(&client_c.spki_sha256));

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn authorize_session_verifies_grant_token_spki_intersection_and_single_use() {
    use linkpulse_core::foundation::auth::DefaultSessionAuthority;
    use linkpulse_core::foundation::bus::BusAuthCredential;
    use linkpulse_core::{
        AccountDirectoryProvider, AuthGateError, CoreError, TrustOrigin, TrustedControllerRecord,
    };
    use linkpulse_proto::{AccountTrustAssertion, DeviceInfo, RemoteAuthPolicy, SessionGrant};

    struct TestAcctProvider {
        local_account: String,
    }
    #[async_trait]
    impl AccountDirectoryProvider for TestAcctProvider {
        async fn current_account_id(&self) -> Option<String> {
            Some(self.local_account.clone())
        }
        async fn verify_assertion(
            &self,
            assertion: &AccountTrustAssertion,
            expected_client_spki: &str,
        ) -> Result<String, AuthGateError> {
            if assertion.client_spki_sha256 != expected_client_spki {
                return Err(AuthGateError::AccountAssertionInvalid("spki".to_string()));
            }
            if assertion.signature != "valid-bus-sig" {
                return Err(AuthGateError::AccountAssertionInvalid("sig".to_string()));
            }
            Ok(assertion.account_id.clone())
        }
        async fn list_account_devices(&self) -> Result<Vec<DeviceInfo>, CoreError> {
            Ok(Vec::new())
        }
    }

    let dir = std::env::temp_dir().join(format!("lp-bus-grant-intersect-{}", Uuid::new_v4()));
    let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));

    let host_id =
        generate_self_signed_identity("host-grant-2", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-grant-2", &["localhost", "127.0.0.1"]).unwrap();
    let other_client =
        generate_self_signed_identity("ctrl-other-2", &["localhost", "127.0.0.1"]).unwrap();

    trust_store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: client_id.device_id.clone(),
                client_name: "Grant Ctrl".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: client_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::seconds(10),
                last_seen_at: None,
            },
            ToolPermission::all_enabled(),
        )
        .expect("seed controller");

    let mut reg = BusinessRegistry::new();
    reg.register(Arc::new(EchoTerminalModule {
        invocations: Arc::new(AtomicUsize::new(0)),
        cancelled_tx: watch::channel(false).0,
    }));
    reg.register(Arc::new(EchoClipboardModule));

    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));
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
    .with_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start bus server");

    let conn = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl = conn.open_stream(BusStreamKind::Control).await.unwrap();

    let full_req = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };

    // 1. Whitespace-only grant_token is rejected (never downgraded to None).
    let empty_res = conn
        .authorize_session(&mut ctrl, Uuid::new_v4(), Some("   ".to_string()), full_req)
        .await
        .unwrap();
    assert!(matches!(
        empty_res,
        ControlMessage::AuthorizeResult { allowed: false, .. }
    ));

    // 2. Grant bound to another controller SPKI is rejected even with valid token.
    let wrong_spki_sid = Uuid::new_v4();
    authority.register_grant(SessionGrant {
        session_id: wrong_spki_sid,
        target_device_id: host_id.device_id.clone(),
        token: "tok-wrong-spki".to_string(),
        expires_at: Utc::now() + ChronoDuration::minutes(5),
        candidates: Vec::new(),
        controller_spki_sha256: Some(other_client.spki_sha256.clone()),
        allowed_permissions: full_req,
        revoked: false,
    });
    let wrong_spki_res = conn
        .authorize_session(
            &mut ctrl,
            wrong_spki_sid,
            Some("tok-wrong-spki".to_string()),
            full_req,
        )
        .await
        .unwrap();
    assert!(matches!(
        wrong_spki_res,
        ControlMessage::AuthorizeResult { allowed: false, .. }
    ));

    // 3. Valid grant restricts permissions down to clipboard_read ONLY (no terminal, no input).
    let valid_sid = Uuid::new_v4();
    let grant_scope = SessionPermission {
        view: true,
        input: false,
        tools: ToolPermission {
            clipboard_read: true,
            clipboard_write: false,
            file_upload: false,
            file_download: false,
            terminal: false,
            port_mapping: false,
        },
    };
    authority.register_grant(SessionGrant {
        session_id: valid_sid,
        target_device_id: host_id.device_id.clone(),
        token: "tok-valid-once".to_string(),
        expires_at: Utc::now() + ChronoDuration::minutes(5),
        candidates: Vec::new(),
        controller_spki_sha256: Some(client_id.spki_sha256.clone()),
        allowed_permissions: grant_scope,
        revoked: false,
    });

    let ok_res = conn
        .authorize_session(
            &mut ctrl,
            valid_sid,
            Some("tok-valid-once".to_string()),
            full_req,
        )
        .await
        .unwrap();
    assert_eq!(
        ok_res,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: grant_scope,
            reason: None,
        }
    );

    // Terminal is denied by grant intersection; Clipboard succeeds!
    assert!(matches!(
        conn.open_stream(BusStreamKind::Terminal).await,
        Err(FoundationError::Unauthorized(_))
    ));
    let mut cb = conn
        .open_stream(BusStreamKind::Clipboard)
        .await
        .expect("clipboard allowed by grant");
    cb.send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
        origin_device_id: client_id.device_id.clone(),
        seq: 1,
        sha256: "h".to_string(),
        text: "ok".to_string(),
    }))
    .await
    .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), cb.recv())
        .await
        .unwrap()
        .is_some());

    // 4. Replaying the one-time grant_token MUST fail!
    let replay_res = conn
        .authorize_session(
            &mut ctrl,
            valid_sid,
            Some("tok-valid-once".to_string()),
            full_req,
        )
        .await
        .unwrap();
    assert!(matches!(
        replay_res,
        ControlMessage::AuthorizeResult { allowed: false, .. }
    ));

    // 5. Under SameAccountRequired, BusAuthCredential forwards both grant_token & account_assertion.
    trust_store
        .set_auth_policy(RemoteAuthPolicy::SameAccountRequired)
        .expect("strict policy");
    authority.set_account_context(
        Some("user-alice".to_string()),
        Some(Arc::new(TestAcctProvider {
            local_account: "user-alice".to_string(),
        })),
    );
    let strict_sid = Uuid::new_v4();
    authority.register_grant(SessionGrant {
        session_id: strict_sid,
        target_device_id: host_id.device_id.clone(),
        token: "tok-strict".to_string(),
        expires_at: Utc::now() + ChronoDuration::minutes(5),
        candidates: Vec::new(),
        controller_spki_sha256: Some(client_id.spki_sha256.clone()),
        allowed_permissions: SessionPermission::view_only(),
        revoked: false,
    });
    let now = Utc::now();
    let cred = BusAuthCredential {
        grant_token: Some("tok-strict".to_string()),
        account_assertion: Some(AccountTrustAssertion {
            issuer: "http://127.0.0.1:8787".to_string(),
            account_id: "user-alice".to_string(),
            account_hash: "h".to_string(),
            client_device_id: client_id.device_id.clone(),
            client_spki_sha256: client_id.spki_sha256.clone(),
            target_device_id: Some(host_id.device_id.clone()),
            issued_at: now - ChronoDuration::seconds(5),
            expires_at: now + ChronoDuration::minutes(5),
            signature: "valid-bus-sig".to_string(),
        }),
    };
    let strict_res = conn
        .authorize_session(
            &mut ctrl,
            strict_sid,
            Some(cred.encode_token().unwrap()),
            full_req,
        )
        .await
        .unwrap();
    assert_eq!(
        strict_res,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: SessionPermission::view_only(),
            reason: None,
        }
    );

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn c04_reauth_permission_downgrade_and_grant_expiry_immediately_cancel_live_streams() {
    use linkpulse_core::foundation::auth::DefaultSessionAuthority;
    use linkpulse_core::{TrustOrigin, TrustedControllerRecord};
    use linkpulse_proto::SessionGrant;

    let dir = std::env::temp_dir().join(format!("lp-bus-c04-gen-expiry-{}", Uuid::new_v4()));
    let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));

    let host_id =
        generate_self_signed_identity("host-c04", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-c04", &["localhost", "127.0.0.1"]).unwrap();

    trust_store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: client_id.device_id.clone(),
                client_name: "C04 Ctrl".to_string(),
                client_os: DeviceOs::Windows,
                client_spki_sha256: client_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::seconds(10),
                last_seen_at: None,
            },
            ToolPermission::all_enabled(),
        )
        .expect("seed trusted controller");

    let (term_cancel_tx, mut term_cancel_rx) = watch::channel(false);
    let (xfer_cancel_tx, mut xfer_cancel_rx) = watch::channel(false);
    let mut reg = BusinessRegistry::new();
    reg.register(Arc::new(EchoTerminalModule {
        invocations: Arc::new(AtomicUsize::new(0)),
        cancelled_tx: term_cancel_tx,
    }));
    reg.register(Arc::new(EchoTransferModule {
        cancelled_tx: xfer_cancel_tx,
    }));
    reg.register(Arc::new(EchoClipboardModule));

    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));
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
    .with_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start bus server");

    // ------------------------------------------------------------------------
    // Part A: Re-auth / permission downgrade IMMEDIATELY cancels live streams from generation 1.
    // ------------------------------------------------------------------------
    let conn = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect client");
    let mut ctrl = conn.open_stream(BusStreamKind::Control).await.unwrap();

    let full_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };
    let sid_1 = Uuid::new_v4();
    let res1 = conn
        .authorize_session(&mut ctrl, sid_1, None, full_perm)
        .await
        .unwrap();
    assert!(matches!(
        res1,
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));

    let mut term_g1 = conn.open_stream(BusStreamKind::Terminal).await.unwrap();
    let mut xfer_g1 = conn.open_stream(BusStreamKind::Transfer).await.unwrap();
    let mut events_g1 = conn.open_stream(BusStreamKind::Events).await.unwrap();

    // Confirm gen 1 Terminal stream is live before downgrade.
    let tid = Uuid::new_v4();
    term_g1
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: tid,
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), term_g1.recv())
            .await
            .unwrap(),
        Some(BusFrame::Terminal(TerminalMessage::Opened { .. }))
    ));

    // Re-authorize on the SAME connection downgrading permissions to clipboard_read ONLY!
    let downgraded = SessionPermission {
        view: true,
        input: false,
        tools: ToolPermission {
            clipboard_read: true,
            ..ToolPermission::none()
        },
    };
    let res2 = conn
        .authorize_session(&mut ctrl, sid_1, None, downgraded)
        .await
        .unwrap();
    assert_eq!(
        res2,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: downgraded,
            reason: None,
        }
    );

    // ALL gen 1 live streams (Terminal, Transfer, Events) MUST receive ctx.cancelled() & close immediately!
    tokio::time::timeout(Duration::from_secs(2), async {
        while !*term_cancel_rx.borrow() {
            term_cancel_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("gen 1 Terminal module must be cancelled immediately on permission downgrade");

    tokio::time::timeout(Duration::from_secs(2), async {
        while !*xfer_cancel_rx.borrow() {
            xfer_cancel_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("gen 1 Transfer module must be cancelled immediately on permission downgrade");

    assert!(
        tokio::time::timeout(Duration::from_secs(2), term_g1.recv())
            .await
            .expect("term_g1 close timeout")
            .is_none(),
        "gen 1 client Terminal stream must close on downgrade"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), xfer_g1.recv())
            .await
            .expect("xfer_g1 close timeout")
            .is_none(),
        "gen 1 client Transfer stream must close on downgrade"
    );
    // Drain optional PermissionsUpdated event then observe gen 1 Events stream close!
    let mut events_closed = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(400), events_g1.recv()).await {
            Ok(None) => {
                events_closed = true;
                break;
            }
            Ok(Some(_)) => continue,
            Err(_) => break,
        }
    }
    assert!(events_closed, "gen 1 Events stream must close on re-auth");

    // Under gen 2, Terminal is now forbidden while Clipboard succeeds cleanly.
    assert!(matches!(
        conn.open_stream(BusStreamKind::Terminal).await,
        Err(FoundationError::Unauthorized(_))
    ));
    let mut cb_g2 = conn
        .open_stream(BusStreamKind::Clipboard)
        .await
        .expect("Clipboard allowed in gen 2");
    cb_g2
        .send(BusFrame::Clipboard(ClipboardMessage::TextUpdate {
            origin_device_id: client_id.device_id.clone(),
            seq: 1,
            sha256: "h".to_string(),
            text: "gen2-ok".to_string(),
        }))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), cb_g2.recv())
        .await
        .unwrap()
        .is_some());

    // ------------------------------------------------------------------------
    // Part B: Grant expiration deadline IMMEDIATELY cancels live streams automatically!
    // ------------------------------------------------------------------------
    let (exp_term_cancel_tx, mut exp_term_cancel_rx) = watch::channel(false);
    let mut reg_exp = BusinessRegistry::new();
    reg_exp.register(Arc::new(EchoTerminalModule {
        invocations: Arc::new(AtomicUsize::new(0)),
        cancelled_tx: exp_term_cancel_tx,
    }));

    let authority_exp = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));
    let handle_exp = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(reg_exp),
    )
    .with_authority(Arc::clone(&authority_exp) as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start expiry bus server");

    let exp_sid = Uuid::new_v4();
    let expires_at = Utc::now() + ChronoDuration::milliseconds(300);
    authority_exp.register_grant(SessionGrant {
        session_id: exp_sid,
        target_device_id: host_id.device_id.clone(),
        token: "tok-short-lived-300ms".to_string(),
        expires_at,
        candidates: Vec::new(),
        controller_spki_sha256: Some(client_id.spki_sha256.clone()),
        allowed_permissions: full_perm,
        revoked: false,
    });
    assert_eq!(authority_exp.grant_expires_at(exp_sid), Some(expires_at));

    let conn_exp = BusClient::connect_pinned(
        &prepared_loopback_route(handle_exp.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl_exp = conn_exp.open_stream(BusStreamKind::Control).await.unwrap();
    let auth_exp = conn_exp
        .authorize_session(
            &mut ctrl_exp,
            exp_sid,
            Some("tok-short-lived-300ms".to_string()),
            full_perm,
        )
        .await
        .unwrap();
    assert!(matches!(
        auth_exp,
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));

    let mut term_exp = conn_exp.open_stream(BusStreamKind::Terminal).await.unwrap();
    let mut events_exp = conn_exp.open_stream(BusStreamKind::Events).await.unwrap();
    term_exp
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: Uuid::new_v4(),
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(1), term_exp.recv())
            .await
            .unwrap(),
        Some(BusFrame::Terminal(TerminalMessage::Opened { .. }))
    ));

    // Wait for grant expiration deadline — NO manual revoke call!
    tokio::time::timeout(Duration::from_secs(2), async {
        while !*exp_term_cancel_rx.borrow() {
            exp_term_cancel_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("live Terminal stream must be cancelled automatically when grant_expires_at passes");

    assert!(
        tokio::time::timeout(Duration::from_secs(2), term_exp.recv())
            .await
            .expect("term_exp close timeout")
            .is_none(),
        "client Terminal stream must close upon grant expiration"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), events_exp.recv())
            .await
            .expect("events_exp close timeout")
            .is_none(),
        "client Events stream must close upon grant expiration"
    );
    assert!(
        matches!(
            conn_exp.open_stream(BusStreamKind::Terminal).await,
            Err(FoundationError::Unauthorized(_))
        ),
        "opening new stream after grant expiry must be rejected fail-closed"
    );

    handle_exp.shutdown();
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn i16_scoped_session_revocation_cancels_only_target_session_and_preserves_persistent_trust() {
    use linkpulse_core::foundation::auth::DefaultSessionAuthority;
    use linkpulse_core::{TrustOrigin, TrustedControllerRecord};
    use linkpulse_proto::SessionGrant;

    let dir = std::env::temp_dir().join(format!("lp-bus-i16-scoped-revoke-{}", Uuid::new_v4()));
    let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));

    let host_id =
        generate_self_signed_identity("host-i16", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-i16", &["localhost", "127.0.0.1"]).unwrap();

    // Seed persistent TrustStore controller trust for client_id.
    trust_store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: client_id.device_id.clone(),
                client_name: "Persistent Ctrl".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: client_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::seconds(10),
                last_seen_at: None,
            },
            ToolPermission::all_enabled(),
        )
        .expect("seed persistent trust");

    let mut reg = BusinessRegistry::new();
    reg.register(Arc::new(EchoTerminalModule {
        invocations: Arc::new(AtomicUsize::new(0)),
        cancelled_tx: watch::channel(false).0,
    }));

    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));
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
    .with_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start bus server");

    let full_perm = SessionPermission {
        view: true,
        input: true,
        tools: ToolPermission::all_enabled(),
    };

    // Connection 1: independent long-term persistent session using client_id's SPKI.
    let persistent_sid = Uuid::new_v4();
    let conn_persistent = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl_persistent = conn_persistent
        .open_stream(BusStreamKind::Control)
        .await
        .unwrap();
    conn_persistent
        .authorize_session(&mut ctrl_persistent, persistent_sid, None, full_perm)
        .await
        .unwrap();
    let mut term_persistent = conn_persistent
        .open_stream(BusStreamKind::Terminal)
        .await
        .unwrap();
    let persistent_tid = Uuid::new_v4();
    term_persistent
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: persistent_tid,
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), term_persistent.recv())
        .await
        .unwrap()
        .is_some());

    // Connection 2: temporary assist session using the SAME controller SPKI.
    let assist_sid = Uuid::new_v4();
    authority.register_grant(SessionGrant {
        session_id: assist_sid,
        target_device_id: host_id.device_id.clone(),
        token: "tok-temp-assist".to_string(),
        expires_at: Utc::now() + ChronoDuration::minutes(5),
        candidates: Vec::new(),
        controller_spki_sha256: Some(client_id.spki_sha256.clone()),
        allowed_permissions: full_perm,
        revoked: false,
    });
    let conn_assist = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl_assist = conn_assist
        .open_stream(BusStreamKind::Control)
        .await
        .unwrap();
    conn_assist
        .authorize_session(
            &mut ctrl_assist,
            assist_sid,
            Some("tok-temp-assist".to_string()),
            full_perm,
        )
        .await
        .unwrap();
    let mut term_assist = conn_assist
        .open_stream(BusStreamKind::Terminal)
        .await
        .unwrap();
    let mut events_assist = conn_assist
        .open_stream(BusStreamKind::Events)
        .await
        .unwrap();
    term_assist
        .send(BusFrame::Terminal(TerminalMessage::Open {
            terminal_id: Uuid::new_v4(),
            cols: 80,
            rows: 24,
            shell: None,
            cwd: None,
        }))
        .await
        .unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(2), term_assist.recv())
        .await
        .unwrap()
        .is_some());

    // Revoke ONLY the temporary assist session!
    authority
        .revoke_session(assist_sid, &client_id.spki_sha256, "assist finished")
        .await
        .expect("revoke_session must succeed");

    // 1. Assist session's Terminal & Events streams close IMMEDIATELY.
    assert!(
        tokio::time::timeout(Duration::from_secs(2), term_assist.recv())
            .await
            .expect("assist term close timeout")
            .is_none(),
        "temporary assist Terminal stream must terminate immediately"
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(2), events_assist.recv())
            .await
            .expect("assist events close timeout")
            .is_none(),
        "temporary assist Events stream must terminate immediately"
    );
    assert!(handle.is_session_revoked(assist_sid));
    assert!(
        !handle.is_spki_revoked(&client_id.spki_sha256),
        "controller SPKI must NOT be marked globally revoked by scoped revoke_session"
    );

    // 2. Persistent TrustStore controller record & tool permissions MUST remain intact!
    assert!(
        trust_store
            .get_controller_by_spki(&client_id.spki_sha256)
            .is_some(),
        "independent persistent TrustStore controller trust must be preserved"
    );
    assert_eq!(
        trust_store.get_controller_tool_permission(&client_id.spki_sha256),
        ToolPermission::all_enabled()
    );

    // 3. Independent persistent session's live Terminal & Control streams stay 100% ALIVE!
    assert!(matches!(
        conn_persistent
            .ping(&mut ctrl_persistent, 4242)
            .await
            .expect("persistent control ping still alive"),
        ControlMessage::Pong {
            sent_at_ms: 4242,
            ..
        }
    ));
    term_persistent
        .send(BusFrame::Terminal(TerminalMessage::Input {
            terminal_id: persistent_tid,
            data_b64: "c3RpbGwtYWxpdmU=".to_string(),
        }))
        .await
        .expect("send input to persistent terminal");
    assert!(matches!(
        tokio::time::timeout(Duration::from_secs(2), term_persistent.recv())
            .await
            .expect("persistent terminal still echoing"),
        Some(BusFrame::Terminal(TerminalMessage::Output { ref data_b64, .. }))
            if data_b64 == "c3RpbGwtYWxpdmU="
    ));

    // 4. Fresh connection from the same controller SPKI authorizes cleanly for a new session_id,
    //    while reusing assist_sid is rejected!
    let conn_new = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .unwrap();
    let mut ctrl_new = conn_new.open_stream(BusStreamKind::Control).await.unwrap();
    let denied_replay = conn_new
        .authorize_session(&mut ctrl_new, assist_sid, None, full_perm)
        .await
        .unwrap();
    assert!(matches!(
        denied_replay,
        ControlMessage::AuthorizeResult { allowed: false, .. }
    ));
    let allowed_fresh = conn_new
        .authorize_session(&mut ctrl_new, Uuid::new_v4(), None, full_perm)
        .await
        .unwrap();
    assert!(matches!(
        allowed_fresh,
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));

    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn n05_bus_connection_teardown_and_reauth_remove_grantless_authorization_records() {
    use linkpulse_core::foundation::auth::DefaultSessionAuthority;
    use linkpulse_core::{TrustOrigin, TrustedControllerRecord};

    let dir = std::env::temp_dir().join(format!("lp-bus-n05-teardown-{}", Uuid::new_v4()));
    let trust_store = Arc::new(TrustStore::open(&dir).expect("open trust store"));

    let host_id =
        generate_self_signed_identity("host-n05", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-n05", &["localhost", "127.0.0.1"]).unwrap();

    trust_store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: client_id.device_id.clone(),
                client_name: "N05 Ctrl".to_string(),
                client_os: DeviceOs::Windows,
                client_spki_sha256: client_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                trusted_at: Utc::now() - ChronoDuration::seconds(10),
                last_seen_at: None,
            },
            ToolPermission::all_enabled(),
        )
        .expect("seed trusted controller");

    let authority = Arc::new(DefaultSessionAuthority::new(
        host_id.device_id.clone(),
        Arc::clone(&trust_store),
    ));
    let handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(BusinessRegistry::new()),
    )
    .with_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start bus server");

    // 1. Grantless local-trust authorization records sid_1.
    let conn = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect client");
    let mut ctrl = conn.open_stream(BusStreamKind::Control).await.unwrap();

    let sid_1 = Uuid::new_v4();
    let res_1 = conn
        .authorize_session(&mut ctrl, sid_1, None, SessionPermission::control_only())
        .await
        .unwrap();
    assert!(matches!(
        res_1,
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));
    assert!(authority.has_authorized_session(sid_1));
    assert_eq!(authority.tracked_authorized_session_count(), 1);

    // 2. Re-authorizing the same connection with sid_2 removes sid_1 immediately.
    let sid_2 = Uuid::new_v4();
    let res_2 = conn
        .authorize_session(&mut ctrl, sid_2, None, SessionPermission::control_only())
        .await
        .unwrap();
    assert!(matches!(
        res_2,
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));
    assert!(
        !authority.has_authorized_session(sid_1),
        "re-auth replacing sid_1 with sid_2 MUST invoke on_session_ended(sid_1)"
    );
    assert!(authority.has_authorized_session(sid_2));
    assert_eq!(authority.tracked_authorized_session_count(), 1);

    // 3. Connection teardown (dropping BusClient) invokes on_session_ended(sid_2).
    drop(ctrl);
    drop(conn);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && authority.tracked_authorized_session_count() > 0 {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !authority.has_authorized_session(sid_2),
        "connection teardown MUST remove sid_2 from DefaultSessionAuthority::authorized_sessions"
    );
    assert_eq!(authority.tracked_authorized_session_count(), 0);

    // 4. Graceful ControlMessage::Disconnect also immediately cleans up sid_3.
    let conn2 = BusClient::connect_pinned(
        &prepared_loopback_route(handle.local_addr()),
        &client_id,
        &host_id.spki_sha256,
    )
    .await
    .expect("connect second client");
    let mut ctrl2 = conn2.open_stream(BusStreamKind::Control).await.unwrap();
    let sid_3 = Uuid::new_v4();
    conn2
        .authorize_session(&mut ctrl2, sid_3, None, SessionPermission::control_only())
        .await
        .unwrap();
    assert!(authority.has_authorized_session(sid_3));

    conn2
        .disconnect(&mut ctrl2, Some("graceful close".to_string()))
        .await
        .unwrap();
    let deadline2 = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline2 && authority.has_authorized_session(sid_3) {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !authority.has_authorized_session(sid_3),
        "ControlMessage::Disconnect MUST remove sid_3 immediately"
    );
    assert_eq!(authority.tracked_authorized_session_count(), 0);

    drop(ctrl2);
    drop(conn2);
    handle.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn i14_bus_client_keeps_prepared_route_and_relay_lease_alive_until_drop() {
    use std::sync::atomic::AtomicBool;
    use linkpulse_core::foundation::p2p_relay::{
        AuthenticatedRelayEndpoint, P2pRelayConfig, P2pRelayTransport, StaticRelayTicketProvider,
        StaticRelayTicketVerifier, LEASE_LABEL_RELAY_BUS_BRIDGE,
    };
    use linkpulse_core::{RouteLease, RouteRequest, TransportLayer};
    use linkpulse_proto::RelayTicket;

    #[derive(Debug)]
    struct TrackingRouteLease {
        dropped: Arc<AtomicBool>,
    }
    impl RouteLease for TrackingRouteLease {
        fn label(&self) -> &'static str {
            "tracking-route-lease"
        }
    }
    impl Drop for TrackingRouteLease {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::SeqCst);
        }
    }

    let host_id =
        generate_self_signed_identity("host-i14-lease", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-i14-lease", &["localhost", "127.0.0.1"]).unwrap();

    let handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(BusinessRegistry::new()),
    )
    .with_authority(Arc::new(StaticAuthority::new(
        SessionPermission::control_only(),
    )))
    .start()
    .await
    .expect("start bus server");

    // Part A: Generic PreparedRoute lease transferred into BusClient via connect_pinned_route
    // stays alive after PreparedRoute is consumed and drops ONLY when BusClient drops!
    let lease_dropped = Arc::new(AtomicBool::new(false));
    let tracked_route = PreparedRoute {
        dial_host: handle.local_addr().ip().to_string(),
        stream_http_port: 48189,
        stream_https_port: 48184,
        lan_ctrl_port: handle.local_addr().port(),
        kind: RouteKind::LanDirect,
        is_remote: false,
        mtu_packet_size: 1392,
        candidate: ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: handle.local_addr().to_string(),
            priority: 100,
        },
        transport_name: "lan-direct-tracking",
        lease: Box::new(TrackingRouteLease {
            dropped: Arc::clone(&lease_dropped),
        }),
    };

    let client = BusClient::connect_pinned_route(tracked_route, &client_id, &host_id.spki_sha256)
        .await
        .expect("connect_pinned_route");
    assert!(client.has_route_lease());
    assert_eq!(client.route_lease_label(), Some("tracking-route-lease"));
    assert!(
        !lease_dropped.load(Ordering::SeqCst),
        "PreparedRoute lease MUST stay alive while BusClient is alive"
    );

    let mut ctrl = client.open_stream(BusStreamKind::Control).await.unwrap();
    client
        .authorize_session(
            &mut ctrl,
            Uuid::new_v4(),
            None,
            SessionPermission::control_only(),
        )
        .await
        .unwrap();
    assert!(matches!(
        client.ping(&mut ctrl, 1234).await.unwrap(),
        ControlMessage::Pong {
            sent_at_ms: 1234,
            ..
        }
    ));
    assert!(!lease_dropped.load(Ordering::SeqCst));

    drop(ctrl);
    drop(client);
    assert!(
        lease_dropped.load(Ordering::SeqCst),
        "RouteLease MUST drop immediately when BusClient drops"
    );

    // Part B: Real RelayRouteLease from P2pRelayTransport + AuthenticatedRelayEndpoint stays alive
    // inside BusClient after PreparedRoute is consumed, keeping live bridged Control traffic working
    // until BusClient drops!
    let ticket_id = Uuid::new_v4();
    let session_id = Uuid::new_v4();
    let base_ticket = RelayTicket {
        ticket_id,
        relay_url: String::new(),
        session_id,
        target_device_id: host_id.device_id.clone(),
        controller_spki_sha256: client_id.spki_sha256.clone(),
        token: "lpr1.i14-bus-client-lease-token".to_string(),
        expires_at: Utc::now() + ChronoDuration::minutes(2),
        supports_business_bus: true,
        supports_media_direct: false,
    };
    let verifier = Arc::new(StaticRelayTicketVerifier::new());
    let endpoint = AuthenticatedRelayEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        handle.local_addr(),
        Arc::clone(&verifier) as Arc<dyn linkpulse_core::foundation::p2p_relay::RelayTicketVerifier>,
    )
    .await
    .expect("start authenticated relay endpoint");

    let mut ticket = base_ticket;
    ticket.relay_url = endpoint.relay_url();
    verifier.register_ticket(ticket.clone(), None);

    let transport = P2pRelayTransport::new(P2pRelayConfig::default())
        .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(ticket)))
        .with_allowed_relay_origins(vec![endpoint.relay_url()])
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(client_id.spki_sha256.clone());

    let prepared_relay = transport
        .prepare_route(&RouteRequest::new(&host_id.device_id, vec![]))
        .await
        .expect("prepare relay route");
    let metrics = transport.last_relay_metrics().expect("relay metrics");
    assert!(!metrics.is_closed());

    // Transfer prepared_relay into BusClient (simulating helper returning BusClient while dropping
    // its local PreparedRoute variable).
    let relay_client =
        BusClient::connect_pinned_route(prepared_relay, &client_id, &host_id.spki_sha256)
            .await
            .expect("connect_pinned_route over relay");
    assert_eq!(
        relay_client.route_lease_label(),
        Some(LEASE_LABEL_RELAY_BUS_BRIDGE)
    );
    assert!(
        !metrics.is_closed(),
        "RelayBusBridge MUST remain open while BusClient owns RelayRouteLease"
    );

    let mut relay_ctrl = relay_client
        .open_stream(BusStreamKind::Control)
        .await
        .expect("open Control over retained relay lease");
    relay_client
        .authorize_session(
            &mut relay_ctrl,
            session_id,
            None,
            SessionPermission::control_only(),
        )
        .await
        .unwrap();
    assert!(matches!(
        relay_client.ping(&mut relay_ctrl, 5678).await.unwrap(),
        ControlMessage::Pong {
            sent_at_ms: 5678,
            ..
        }
    ));
    assert!(!metrics.is_closed());

    drop(relay_ctrl);
    drop(relay_client);
    assert!(
        metrics.is_closed(),
        "RelayBusBridge MUST close immediately once BusClient drops"
    );

    endpoint.shutdown();
    handle.shutdown();
}

#[tokio::test]
async fn i14_control_client_relay_provider_and_host_tunnel_end_to_end_over_ws_relay_tunnel() {
    use std::collections::HashMap;
    use axum::{
        extract::{
            ws::{Message as AxumWsMsg, WebSocket, WebSocketUpgrade},
            State,
        },
        http::HeaderMap as AxumHeaderMap,
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };
    use futures_util::{SinkExt, StreamExt};
    use linkpulse_core::client::ControlClient;
    use linkpulse_core::foundation::p2p_relay::{
        parse_ws_relay_headers, ControlClientRelayTicketProvider, P2pRelayConfig,
        P2pRelayTransport, RelayHostTunnel, RelayTicketVerifyRequest, RelayTicketVerifyResponse,
    };
    use linkpulse_core::{RouteRequest, TransportLayer};
    use linkpulse_proto::{RelayTicket, RelayTicketRequest};
    use tokio::sync::oneshot;

    #[derive(Clone)]
    struct MockRelayTunnelState {
        tickets: Arc<Mutex<HashMap<Uuid, RelayTicket>>>,
        waiting_peers: Arc<Mutex<HashMap<(Uuid, Uuid, String), oneshot::Sender<WebSocket>>>>,
    }

    async fn bridge_two_ws(a: WebSocket, b: WebSocket) {
        let (mut a_tx, mut a_rx) = a.split();
        let (mut b_tx, mut b_rx) = b.split();
        let a2b = async {
            while let Some(Ok(msg)) = a_rx.next().await {
                match msg {
                    AxumWsMsg::Binary(data) => {
                        if b_tx.send(AxumWsMsg::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    AxumWsMsg::Close(_) => {
                        let _ = b_tx.send(AxumWsMsg::Close(None)).await;
                        break;
                    }
                    _ => {}
                }
            }
        };
        let b2a = async {
            while let Some(Ok(msg)) = b_rx.next().await {
                match msg {
                    AxumWsMsg::Binary(data) => {
                        if a_tx.send(AxumWsMsg::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    AxumWsMsg::Close(_) => {
                        let _ = a_tx.send(AxumWsMsg::Close(None)).await;
                        break;
                    }
                    _ => {}
                }
            }
        };
        let _ = tokio::join!(a2b, b2a);
    }

    let host_id =
        generate_self_signed_identity("host-ws-tunnel", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-ws-tunnel", &["localhost", "127.0.0.1"]).unwrap();

    let bus_handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(BusinessRegistry::new()),
    )
    .with_authority(Arc::new(StaticAuthority::new(
        SessionPermission::control_only(),
    )))
    .start()
    .await
    .expect("start bus server");

    let tunnel_state = MockRelayTunnelState {
        tickets: Arc::new(Mutex::new(HashMap::new())),
        waiting_peers: Arc::new(Mutex::new(HashMap::new())),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server_http_url = format!("http://{server_addr}");
    let tunnel_ws_url = format!("ws://{server_addr}/api/v1/relay/tunnel");
    let tunnel_ws_url_for_issue = tunnel_ws_url.clone();

    let app = Router::new()
        .route(
            "/api/v1/relay/ticket",
            post(
                move |State(st): State<MockRelayTunnelState>,
                      Json(req): Json<RelayTicketRequest>| {
                    let ws_url = tunnel_ws_url_for_issue.clone();
                    async move {
                        let ticket = RelayTicket {
                            ticket_id: Uuid::new_v4(),
                            relay_url: ws_url,
                            session_id: req.session_id,
                            target_device_id: req.target_device_id,
                            controller_spki_sha256: req.controller_spki_sha256,
                            token: format!("lpr1.{}", Uuid::new_v4().simple()),
                            expires_at: Utc::now() + ChronoDuration::minutes(2),
                            supports_business_bus: true,
                            supports_media_direct: false,
                        };
                        st.tickets
                            .lock()
                            .unwrap()
                            .insert(ticket.ticket_id, ticket.clone());
                        Json(ticket)
                    }
                },
            ),
        )
        .route(
            "/api/v1/relay/ticket/verify",
            post(
                |State(st): State<MockRelayTunnelState>,
                 Json(req): Json<RelayTicketVerifyRequest>| async move {
                    let valid = st
                        .tickets
                        .lock()
                        .unwrap()
                        .get(&req.ticket.ticket_id)
                        .is_some_and(|stored| stored.token == req.ticket.token);
                    Json(RelayTicketVerifyResponse {
                        valid,
                        ticket_id: req.ticket.ticket_id,
                        session_id: req.ticket.session_id,
                        target_device_id: req.ticket.target_device_id,
                        controller_spki_sha256: req.ticket.controller_spki_sha256,
                        expires_at: req.ticket.expires_at,
                        supports_business_bus: req.ticket.supports_business_bus,
                        supports_media_direct: req.ticket.supports_media_direct,
                    })
                },
            ),
        )
        .route(
            "/api/v1/relay/tunnel",
            get(
                |State(st): State<MockRelayTunnelState>,
                 headers: AxumHeaderMap,
                 ws: WebSocketUpgrade| async move {
                    let parsed =
                        parse_ws_relay_headers(&headers).expect("valid LP-RELAY-V1 WS headers");
                    let role = headers
                        .get("x-linkpulse-relay-role")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("controller")
                        .to_string();
                    let peer_role = if role == "host" {
                        "controller".to_string()
                    } else {
                        "host".to_string()
                    };
                    let valid = st
                        .tickets
                        .lock()
                        .unwrap()
                        .get(&parsed.ticket_id)
                        .is_some_and(|t| {
                            t.token == parsed.token && t.session_id == parsed.session_id
                        });
                    assert!(valid, "relay tunnel ticket authentication must succeed");

                    let my_key = (parsed.ticket_id, parsed.session_id, role);
                    let peer_key = (parsed.ticket_id, parsed.session_id, peer_role);
                    ws.on_upgrade(move |socket| async move {
                        let maybe_peer_tx = st.waiting_peers.lock().unwrap().remove(&peer_key);
                        if let Some(peer_tx) = maybe_peer_tx {
                            let _ = peer_tx.send(socket);
                        } else {
                            let (tx, rx) = oneshot::channel();
                            st.waiting_peers.lock().unwrap().insert(my_key, tx);
                            if let Ok(peer_sock) = rx.await {
                                bridge_two_ws(socket, peer_sock).await;
                            }
                        }
                    })
                    .into_response()
                },
            ),
        )
        .with_state(tunnel_state);

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Acquire ticket via production ControlClientRelayTicketProvider (verifying /ticket + /verify).
    let session_id = Uuid::new_v4();
    let provider = Arc::new(
        ControlClientRelayTicketProvider::new(
            ControlClient::new(&server_http_url).unwrap(),
            "jwt-ws-tunnel",
            &client_id.spki_sha256,
        )
        .expect("init ControlClientRelayTicketProvider")
        .with_session_id(session_id),
    );
    assert_eq!(provider.default_relay_tunnel_url().unwrap(), tunnel_ws_url);

    let transport = P2pRelayTransport::new(P2pRelayConfig::default())
        .with_ticket_provider(Arc::clone(&provider) as Arc<dyn linkpulse_core::foundation::p2p_relay::RelayTicketProvider>)
        .with_trusted_server_url(server_http_url.clone())
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(client_id.spki_sha256.clone());

    let prepared = transport
        .prepare_route(&RouteRequest::new(&host_id.device_id, vec![]))
        .await
        .expect("prepare route via ControlClientRelayTicketProvider");
    let issued_ticket = provider.last_ticket().expect("issued ticket cached");
    assert_eq!(issued_ticket.relay_url, tunnel_ws_url);

    // Host joins /api/v1/relay/tunnel (role=host) forwarding opaque TLS 1.3 mTLS to local BusServer.
    let host_tunnel = RelayHostTunnel::connect(
        issued_ticket,
        bus_handle.local_addr(),
        None,
        Duration::from_secs(5),
    )
    .await
    .expect("host joins WS relay tunnel");

    // Controller connects over prepared route via connect_pinned_route (retaining RelayRouteLease).
    let client = BusClient::connect_pinned_route(prepared, &client_id, &host_id.spki_sha256)
        .await
        .expect("controller connects TLS 1.3 + h2 mTLS through WS relay tunnel");
    let mut ctrl = client.open_stream(BusStreamKind::Control).await.unwrap();
    let hello = client
        .hello(&mut ctrl, HostCapabilities::default())
        .await
        .expect("Hello over WS relay tunnel");
    assert!(matches!(
        hello,
        ControlMessage::Hello {
            ref spki_sha256,
            ..
        } if spki_sha256 == &host_id.spki_sha256
    ));
    let auth = client
        .authorize_session(&mut ctrl, session_id, None, SessionPermission::control_only())
        .await
        .unwrap();
    assert!(matches!(
        auth,
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));
    let pong = client.ping(&mut ctrl, 77_889).await.unwrap();
    assert!(matches!(
        pong,
        ControlMessage::Pong {
            sent_at_ms: 77_889,
            ..
        }
    ));

    drop(ctrl);
    drop(client);
    host_tunnel.shutdown();
    bus_handle.shutdown();
}

#[tokio::test]
async fn w6_c13_i18_active_authorized_sessions_tracks_directional_permissions_and_clears_on_revoke_disconnect_expiry() {
    use chrono::DateTime;
    use linkpulse_core::foundation::bus::LiveAuthorizedBusSession;

    struct ExpiringAuthority {
        max_permissions: SessionPermission,
        expiries: Mutex<std::collections::HashMap<Uuid, DateTime<Utc>>>,
    }

    impl ExpiringAuthority {
        fn new(max_permissions: SessionPermission) -> Self {
            Self {
                max_permissions,
                expiries: Mutex::new(std::collections::HashMap::new()),
            }
        }

        fn set_expiry(&self, sid: Uuid, exp: DateTime<Utc>) {
            self.expiries.lock().unwrap().insert(sid, exp);
        }
    }

    #[async_trait]
    impl SessionAuthority for ExpiringAuthority {
        async fn authorize(
            &self,
            req: SessionAuthRequest,
        ) -> Result<SessionAuthDecision, FoundationError> {
            let effective = req.requested_permissions.intersect(&self.max_permissions);
            let allowed = effective.view || effective.input || effective.tools.has_any();
            Ok(SessionAuthDecision {
                allowed,
                effective_permissions: if allowed {
                    effective
                } else {
                    SessionPermission::deny_all()
                },
                reason: if allowed {
                    "ok".to_string()
                } else {
                    "denied".to_string()
                },
            })
        }

        async fn revoke(&self, _spki_sha256: &str, _reason: &str) -> Result<(), FoundationError> {
            Ok(())
        }

        fn grant_expires_at(&self, session_id: Uuid) -> Option<DateTime<Utc>> {
            self.expiries.lock().unwrap().get(&session_id).copied()
        }
    }

    let host_id =
        generate_self_signed_identity("host-live-sessions", &["localhost", "127.0.0.1"]).unwrap();
    let client_a =
        generate_self_signed_identity("ctrl-live-a", &["localhost", "127.0.0.1"]).unwrap();
    let client_b =
        generate_self_signed_identity("ctrl-live-b", &["localhost", "127.0.0.1"]).unwrap();
    let client_c =
        generate_self_signed_identity("ctrl-live-c", &["localhost", "127.0.0.1"]).unwrap();

    let authority = Arc::new(ExpiringAuthority::new(SessionPermission {
        view: true,
        input: false,
        tools: ToolPermission {
            clipboard_read: true,
            clipboard_write: false,
            file_upload: true,
            file_download: false,
            terminal: false,
            port_mapping: false,
        },
    }));

    let handle = BusServer::new(
        BusServerConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            tls: BusTlsServerConfig {
                identity: host_id.clone(),
                require_client_auth: true,
            },
        },
        Arc::new(BusinessRegistry::new()),
    )
    .with_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
    .start()
    .await
    .expect("start bus server");

    let route = prepared_loopback_route(handle.local_addr());

    // 1. Connected + Hello BEFORE AuthorizeSession MUST NOT appear in active_authorized_sessions().
    let conn_a = BusClient::connect_pinned(&route, &client_a, &host_id.spki_sha256)
        .await
        .unwrap();
    let mut ctrl_a = conn_a.open_stream(BusStreamKind::Control).await.unwrap();
    conn_a
        .hello(&mut ctrl_a, HostCapabilities::default())
        .await
        .unwrap();
    assert!(
        handle.active_authorized_sessions().is_empty(),
        "unauthenticated connection must never appear in active_authorized_sessions()"
    );

    // 2. Authorize client A with directional permissions; server cap intersects cleanly.
    let sid_a = Uuid::new_v4();
    let exp_a = Utc::now() + ChronoDuration::minutes(5);
    authority.set_expiry(sid_a, exp_a);
    let auth_a = conn_a
        .authorize_session(
            &mut ctrl_a,
            sid_a,
            None,
            SessionPermission {
                view: true,
                input: true, // capped to false by authority!
                tools: ToolPermission::all_enabled(),
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        auth_a,
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));

    let expected_effective_a = SessionPermission {
        view: true,
        input: false,
        tools: ToolPermission {
            clipboard_read: true,
            clipboard_write: false,
            file_upload: true,
            file_download: false,
            terminal: false,
            port_mapping: false,
        },
    };
    let snap = handle.active_authorized_sessions();
    assert_eq!(
        snap,
        vec![LiveAuthorizedBusSession {
            session_id: sid_a,
            peer_device_id: client_a.device_id.clone(),
            peer_spki_sha256: client_a.spki_sha256.clone(),
            effective_permissions: expected_effective_a,
            expires_at: Some(exp_a),
        }]
    );

    // 3. Authorize client B (file_upload=false, clipboard_read=true) and verify both appear,
    //    then revoke ONLY sid_a -> sid_a disappears immediately while sid_b stays live!
    let conn_b = BusClient::connect_pinned(&route, &client_b, &host_id.spki_sha256)
        .await
        .unwrap();
    let mut ctrl_b = conn_b.open_stream(BusStreamKind::Control).await.unwrap();
    conn_b
        .hello(&mut ctrl_b, HostCapabilities::default())
        .await
        .unwrap();
    let sid_b = Uuid::new_v4();
    let req_b = SessionPermission {
        view: false,
        input: false,
        tools: ToolPermission {
            clipboard_read: true,
            clipboard_write: false,
            file_upload: false,
            file_download: false,
            terminal: false,
            port_mapping: false,
        },
    };
    let auth_b = conn_b
        .authorize_session(&mut ctrl_b, sid_b, None, req_b)
        .await
        .unwrap();
    assert!(matches!(
        auth_b,
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));
    assert_eq!(handle.active_authorized_sessions().len(), 2);

    assert!(handle.revoke_session(sid_a, "revoked-a").await);
    let after_revoke_a = handle.active_authorized_sessions();
    assert_eq!(after_revoke_a.len(), 1);
    assert_eq!(after_revoke_a[0].session_id, sid_b);
    assert_eq!(after_revoke_a[0].peer_device_id, client_b.device_id);
    assert!(!after_revoke_a[0].effective_permissions.tools.file_upload);
    assert!(after_revoke_a[0].effective_permissions.tools.clipboard_read);

    // 4. Disconnect client B -> immediately removed from active_authorized_sessions()!
    conn_b
        .disconnect(&mut ctrl_b, Some("bye".to_string()))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while !handle.active_authorized_sessions().is_empty() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        handle.active_authorized_sessions().is_empty(),
        "disconnected session must be removed from active_authorized_sessions()"
    );

    // 5. Short-lived expiring session C -> present while valid, removed immediately upon expiry!
    let conn_c = BusClient::connect_pinned(&route, &client_c, &host_id.spki_sha256)
        .await
        .unwrap();
    let mut ctrl_c = conn_c.open_stream(BusStreamKind::Control).await.unwrap();
    conn_c
        .hello(&mut ctrl_c, HostCapabilities::default())
        .await
        .unwrap();
    let sid_c = Uuid::new_v4();
    let short_exp = Utc::now() + ChronoDuration::milliseconds(300);
    authority.set_expiry(sid_c, short_exp);
    let auth_c = conn_c
        .authorize_session(&mut ctrl_c, sid_c, None, expected_effective_a)
        .await
        .unwrap();
    assert!(matches!(
        auth_c,
        ControlMessage::AuthorizeResult { allowed: true, .. }
    ));
    assert_eq!(handle.active_authorized_sessions().len(), 1);
    assert_eq!(handle.active_authorized_sessions()[0].expires_at, Some(short_exp));

    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(
        handle.active_authorized_sessions().is_empty(),
        "expired session must be filtered out immediately from active_authorized_sessions()"
    );

    drop(ctrl_a);
    drop(conn_a);
    drop(ctrl_b);
    drop(conn_b);
    drop(ctrl_c);
    drop(conn_c);
    handle.shutdown();
}

#[tokio::test]
async fn w6_i14_c13_i18_production_engine_signaling_relay_tunnel_requested_spawns_host_tunnel_and_serves_remote_mtls_bus() {
    use std::collections::HashMap;
    use axum::{
        extract::{
            ws::{Message as AxumWsMsg, WebSocket, WebSocketUpgrade},
            Path as AxumPath, State,
        },
        http::HeaderMap as AxumHeaderMap,
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };
    use futures_util::{SinkExt, StreamExt};
    use linkpulse_core::client::ControlClient;
    use linkpulse_core::foundation::p2p_relay::{
        parse_ws_relay_headers, ControlClientRelayTicketProvider, P2pRelayConfig,
        P2pRelayTransport, RelayTicketVerifyRequest, RelayTicketVerifyResponse,
    };
    use linkpulse_core::storage::{CredentialStore, MemoryCredentialStore, PersistedState};
    use linkpulse_core::{EngineConfig, EngineEvent, LinkPulseEngine, RouteRequest, TransportLayer};
    use linkpulse_proto::{
        ConsumeSessionResponse, QualityPreset, RelayTicket, RelayTicketRequest, SignalingMessage,
        UserProfile,
    };
    use tokio::sync::{mpsc, oneshot};

    #[derive(Clone)]
    struct MockControlAndRelayState {
        tickets: Arc<Mutex<HashMap<Uuid, RelayTicket>>>,
        waiting_peers: Arc<Mutex<HashMap<(Uuid, Uuid, String), oneshot::Sender<WebSocket>>>>,
        host_signal_tx: Arc<Mutex<Option<mpsc::UnboundedSender<SignalingMessage>>>>,
        host_registered_tx: Arc<Mutex<Option<oneshot::Sender<String>>>>,
        host_device_id: String,
        ctrl_spki: String,
        grant_session_id: Uuid,
        grant_perms: SessionPermission,
        grant_expires_at: chrono::DateTime<Utc>,
    }

    async fn bridge_ws_binary(a: WebSocket, b: WebSocket) {
        let (mut a_tx, mut a_rx) = a.split();
        let (mut b_tx, mut b_rx) = b.split();
        let a2b = async {
            while let Some(Ok(msg)) = a_rx.next().await {
                match msg {
                    AxumWsMsg::Binary(data) => {
                        if b_tx.send(AxumWsMsg::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    AxumWsMsg::Close(_) => {
                        let _ = b_tx.send(AxumWsMsg::Close(None)).await;
                        break;
                    }
                    _ => {}
                }
            }
        };
        let b2a = async {
            while let Some(Ok(msg)) = b_rx.next().await {
                match msg {
                    AxumWsMsg::Binary(data) => {
                        if a_tx.send(AxumWsMsg::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    AxumWsMsg::Close(_) => {
                        let _ = a_tx.send(AxumWsMsg::Close(None)).await;
                        break;
                    }
                    _ => {}
                }
            }
        };
        let _ = tokio::join!(a2b, b2a);
    }

    let client_id =
        generate_self_signed_identity("ctrl-w6-e2e", &["localhost", "127.0.0.1"]).unwrap();
    let host_device_id = format!("host-w6-e2e-{}", Uuid::new_v4().simple());
    let session_id = Uuid::new_v4();
    let assist_id = Uuid::new_v4();
    let grant_perms = SessionPermission {
        view: true,
        input: false,
        tools: ToolPermission {
            clipboard_read: true,
            clipboard_write: false,
            file_upload: true,
            file_download: false,
            terminal: false,
            port_mapping: false,
        },
    };
    let grant_expires_at = Utc::now() + ChronoDuration::minutes(3);

    let (host_registered_tx, host_registered_rx) = oneshot::channel();
    let state = MockControlAndRelayState {
        tickets: Arc::new(Mutex::new(HashMap::new())),
        waiting_peers: Arc::new(Mutex::new(HashMap::new())),
        host_signal_tx: Arc::new(Mutex::new(None)),
        host_registered_tx: Arc::new(Mutex::new(Some(host_registered_tx))),
        host_device_id: host_device_id.clone(),
        ctrl_spki: client_id.spki_sha256.clone(),
        grant_session_id: session_id,
        grant_perms,
        grant_expires_at,
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server_addr = listener.local_addr().unwrap();
    let server_http_url = format!("http://{server_addr}");
    let tunnel_ws_url = format!("ws://{server_addr}/api/v1/relay/tunnel");
    let tunnel_ws_url_for_issue = tunnel_ws_url.clone();

    let app = Router::new()
        .route(
            "/ws/v1/signal",
            get(|State(st): State<MockControlAndRelayState>, ws: WebSocketUpgrade| async move {
                ws.on_upgrade(move |socket| async move {
                    let (mut ws_tx, mut ws_rx) = socket.split();
                    let (tx, mut rx) = mpsc::unbounded_channel::<SignalingMessage>();
                    *st.host_signal_tx.lock().unwrap() = Some(tx);

                    let writer = tokio::spawn(async move {
                        while let Some(msg) = rx.recv().await {
                            let json = serde_json::to_string(&msg).unwrap();
                            if ws_tx.send(AxumWsMsg::Text(json.into())).await.is_err() {
                                break;
                            }
                        }
                    });

                    while let Some(Ok(msg)) = ws_rx.next().await {
                        if let AxumWsMsg::Text(text) = msg {
                            if let Ok(SignalingMessage::RegisterDevice { device }) =
                                serde_json::from_str::<SignalingMessage>(&text)
                            {
                                if let Some(done_tx) = st.host_registered_tx.lock().unwrap().take() {
                                    let _ = done_tx.send(device.device_id);
                                }
                            }
                        } else if matches!(msg, AxumWsMsg::Close(_)) {
                            break;
                        }
                    }
                    writer.abort();
                })
                .into_response()
            }),
        )
        .route(
            "/api/v1/sessions/{session_id}/consume",
            post(
                |State(st): State<MockControlAndRelayState>, AxumPath(sid): AxumPath<Uuid>| async move {
                    Json(ConsumeSessionResponse {
                        valid: sid == st.grant_session_id,
                        session_id: sid,
                        target_device_id: st.host_device_id.clone(),
                        controller_spki_sha256: Some(st.ctrl_spki.clone()),
                        allowed_permissions: st.grant_perms,
                        expires_at: Some(st.grant_expires_at),
                    })
                },
            ),
        )
        .route(
            "/api/v1/relay/ticket",
            post(
                move |State(st): State<MockControlAndRelayState>,
                      Json(req): Json<RelayTicketRequest>| {
                    let ws_url = tunnel_ws_url_for_issue.clone();
                    async move {
                        let ticket = RelayTicket {
                            ticket_id: Uuid::new_v4(),
                            relay_url: ws_url,
                            session_id: req.session_id,
                            target_device_id: req.target_device_id,
                            controller_spki_sha256: req.controller_spki_sha256,
                            token: format!("lpr1.{}", Uuid::new_v4().simple()),
                            expires_at: Utc::now() + ChronoDuration::minutes(2),
                            supports_business_bus: true,
                            supports_media_direct: false,
                        };
                        st.tickets
                            .lock()
                            .unwrap()
                            .insert(ticket.ticket_id, ticket.clone());
                        // Production server pushes RelayTunnelRequested over /ws/v1/signal!
                        if let Some(sig_tx) = st.host_signal_tx.lock().unwrap().clone() {
                            let _ = sig_tx.send(SignalingMessage::RelayTunnelRequested {
                                ticket: ticket.clone(),
                            });
                        }
                        Json(ticket)
                    }
                },
            ),
        )
        .route(
            "/api/v1/relay/ticket/verify",
            post(
                |State(st): State<MockControlAndRelayState>,
                 Json(req): Json<RelayTicketVerifyRequest>| async move {
                    let valid = st
                        .tickets
                        .lock()
                        .unwrap()
                        .get(&req.ticket.ticket_id)
                        .is_some_and(|stored| stored.token == req.ticket.token);
                    Json(RelayTicketVerifyResponse {
                        valid,
                        ticket_id: req.ticket.ticket_id,
                        session_id: req.ticket.session_id,
                        target_device_id: req.ticket.target_device_id,
                        controller_spki_sha256: req.ticket.controller_spki_sha256,
                        expires_at: req.ticket.expires_at,
                        supports_business_bus: req.ticket.supports_business_bus,
                        supports_media_direct: req.ticket.supports_media_direct,
                    })
                },
            ),
        )
        .route(
            "/api/v1/relay/tunnel",
            get(
                |State(st): State<MockControlAndRelayState>,
                 headers: AxumHeaderMap,
                 ws: WebSocketUpgrade| async move {
                    let parsed =
                        parse_ws_relay_headers(&headers).expect("valid LP-RELAY-V1 WS headers");
                    let role = headers
                        .get("x-linkpulse-relay-role")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("controller")
                        .to_string();
                    let peer_role = if role == "host" {
                        "controller".to_string()
                    } else {
                        "host".to_string()
                    };
                    let valid = st
                        .tickets
                        .lock()
                        .unwrap()
                        .get(&parsed.ticket_id)
                        .is_some_and(|t| t.token == parsed.token && t.session_id == parsed.session_id);
                    assert!(valid, "relay tunnel ticket auth must succeed");

                    let my_key = (parsed.ticket_id, parsed.session_id, role);
                    let peer_key = (parsed.ticket_id, parsed.session_id, peer_role);
                    ws.on_upgrade(move |socket| async move {
                        let maybe_peer_tx = st.waiting_peers.lock().unwrap().remove(&peer_key);
                        if let Some(peer_tx) = maybe_peer_tx {
                            let _ = peer_tx.send(socket);
                        } else {
                            let (tx, rx) = oneshot::channel();
                            st.waiting_peers.lock().unwrap().insert(my_key, tx);
                            if let Ok(peer_sock) = rx.await {
                                bridge_ws_binary(socket, peer_sock).await;
                            }
                        }
                    })
                    .into_response()
                },
            ),
        )
        .with_state(state.clone());

    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Boot real production LinkPulseEngine hosting :48191 TLS 1.3 + HTTP/2 bus & connected to /ws/v1/signal.
    let dir = std::env::temp_dir().join(format!("lp-w6-i14-e2e-{}", Uuid::new_v4()));
    let mut cfg = EngineConfig::new(dir.clone());
    cfg.server_url_override = Some(server_http_url.clone());
    cfg.enable_mdns = false;
    cfg.enable_udp_discovery = false;
    cfg.enable_lan_pair_server = true;
    cfg.lan_ctrl_port = 0;

    let mem_store = Arc::new(MemoryCredentialStore::default());
    mem_store
        .save(&PersistedState {
            server_url: server_http_url.clone(),
            device_id: host_device_id.clone(),
            device_name: Some("Host W6 E2E".to_string()),
            access_token: Some("jwt-host-w6".to_string()),
            user: Some(UserProfile {
                user_id: "user-w6-e2e".to_string(),
                account: "w6@linkpulse.dev".to_string(),
                display_name: "W6".to_string(),
            }),
            quality: QualityPreset::Balanced,
            allow_remote: true,
        })
        .unwrap();

    let host_engine = LinkPulseEngine::start_with_store(cfg, mem_store)
        .await
        .expect("start host LinkPulseEngine");
    // Seed paired controller trust + tool consent on host so AuthGate + ControlServerGrantVerifier
    // intersect down to the exact server-issued `grant_perms`.
    host_engine
        .trust_store()
        .upsert_controller_with_tools(
            linkpulse_core::TrustedControllerRecord {
                client_device_id: client_id.device_id.clone(),
                client_name: "Ctrl W6 E2E".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: client_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: LinkPulsePermission::full_control(),
                always_use_virtual_display: false,
                origin: linkpulse_core::TrustOrigin::LanInteractive,
                account_id: Some("user-w6-e2e".to_string()),
                trusted_at: Utc::now() - ChronoDuration::seconds(10),
                last_seen_at: None,
            },
            ToolPermission::all_enabled(),
        )
        .expect("seed trusted controller on host");
    let mut engine_events = host_engine.subscribe();
    let host_tls_spki = host_engine
        .lan_pair_tls_spki()
        .expect("host :48191 TLS SPKI");

    // Wait for host engine's real signaling loop to register on /ws/v1/signal.
    let registered_id = tokio::time::timeout(Duration::from_secs(5), host_registered_rx)
        .await
        .expect("signaling register timeout")
        .expect("registered device_id");
    assert_eq!(registered_id, host_device_id);

    // Push AssistSessionActivated over live /ws/v1/signal -> engine emits EngineEvent::AssistSessionActivated!
    state
        .host_signal_tx
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .send(SignalingMessage::AssistSessionActivated {
            assist_id,
            session_id,
            target_device_id: host_device_id.clone(),
            controller_device_id: client_id.device_id.clone(),
            controller_spki_sha256: client_id.spki_sha256.clone(),
            allowed_permissions: grant_perms,
            expires_at: grant_expires_at,
        })
        .unwrap();

    let activated_ev = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if let Ok(EngineEvent::AssistSessionActivated {
                assist_id: a,
                session_id: s,
                allowed_permissions: p,
                ..
            }) = engine_events.recv().await
            {
                break (a, s, p);
            }
        }
    })
    .await
    .expect("receive EngineEvent::AssistSessionActivated");
    assert_eq!(activated_ev, (assist_id, session_id, grant_perms));

    // Controller acquires relay ticket -> server automatically pushes RelayTunnelRequested over /ws/v1/signal
    // -> host LinkPulseEngine AUTOMATICALLY spawns RelayHostTunnel::connect (NO manual test call!).
    let provider = Arc::new(
        ControlClientRelayTicketProvider::new(
            ControlClient::new(&server_http_url).unwrap(),
            "jwt-ctrl-w6",
            &client_id.spki_sha256,
        )
        .unwrap()
        .with_session_id(session_id),
    );
    let transport = P2pRelayTransport::new(P2pRelayConfig::default())
        .with_ticket_provider(
            Arc::clone(&provider)
                as Arc<dyn linkpulse_core::foundation::p2p_relay::RelayTicketProvider>,
        )
        .with_trusted_server_url(server_http_url.clone())
        .with_expected_server_spki(host_tls_spki.clone())
        .with_controller_spki(client_id.spki_sha256.clone());

    let prepared = transport
        .prepare_route(&RouteRequest::new(&host_device_id, vec![]))
        .await
        .expect("prepare relay route");

    // Connect remote BusClient through the relay tunnel over opaque TLS 1.3 mTLS to host_engine :48191!
    let client = BusClient::connect_pinned_route(prepared, &client_id, &host_tls_spki)
        .await
        .expect("remote BusClient connects via engine-spawned RelayHostTunnel");
    assert_eq!(host_engine.active_relay_host_tunnel_count(), 1);

    let mut ctrl = client.open_stream(BusStreamKind::Control).await.unwrap();
    let hello = client
        .hello(&mut ctrl, HostCapabilities::default())
        .await
        .expect("Hello over engine-spawned relay tunnel");
    assert!(matches!(
        hello,
        ControlMessage::Hello { ref spki_sha256, .. } if spki_sha256 == &host_tls_spki
    ));

    let auth = client
        .authorize_session(
            &mut ctrl,
            session_id,
            Some("grant-token-w6-e2e".to_string()),
            SessionPermission {
                view: true,
                input: true,
                tools: ToolPermission::all_enabled(),
            },
        )
        .await
        .expect("AuthorizeSession over engine-spawned relay tunnel");
    assert!(matches!(
        auth,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions,
            ..
        } if effective_permissions == grant_perms
    ));

    let pong = client.ping(&mut ctrl, 99_112).await.unwrap();
    assert!(matches!(
        pong,
        ControlMessage::Pong {
            sent_at_ms: 99_112,
            ..
        }
    ));

    // Verify LinkPulseEngine::active_hosted_bus_sessions() exposes this exact live remote session!
    let live_sessions = host_engine.active_hosted_bus_sessions();
    assert_eq!(live_sessions.len(), 1);
    assert_eq!(live_sessions[0].session_id, session_id);
    assert_eq!(live_sessions[0].peer_device_id, client_id.device_id);
    assert_eq!(live_sessions[0].peer_spki_sha256, client_id.spki_sha256);
    assert_eq!(live_sessions[0].effective_permissions, grant_perms);
    assert_eq!(live_sessions[0].expires_at, Some(grant_expires_at));

    // Sending duplicate RelayTunnelRequested for the same (session_id, ticket_id) is deduplicated.
    let issued_ticket = provider.last_ticket().expect("issued ticket");
    assert_eq!(
        host_engine
            .handle_relay_tunnel_request(issued_ticket)
            .await
            .expect("dedup returns Ok(false)"),
        false
    );
    assert_eq!(host_engine.active_relay_host_tunnel_count(), 1);

    // Server pushes SessionGrantRevoked over /ws/v1/signal -> cancels BOTH RelayHostTunnel AND live bus session!
    state
        .host_signal_tx
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .send(SignalingMessage::SessionGrantRevoked {
            session_id,
            target_device_id: host_device_id.clone(),
            assist_id: Some(assist_id),
            reason: Some("e2e revoked".to_string()),
        })
        .unwrap();

    let revoke_deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while (host_engine.active_relay_host_tunnel_count() > 0
        || !host_engine.active_hosted_bus_sessions().is_empty())
        && tokio::time::Instant::now() < revoke_deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        host_engine.active_relay_host_tunnel_count(),
        0,
        "SessionGrantRevoked must cancel managed RelayHostTunnel"
    );
    assert!(
        host_engine.active_hosted_bus_sessions().is_empty(),
        "SessionGrantRevoked must clear live hosted bus session immediately"
    );

    drop(ctrl);
    drop(client);
    host_engine.shutdown().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn n10_relay_endpoint_origin_pinning_blocks_untrusted_downgrade_and_relative_succeeds_e2e() {
    use std::collections::HashMap;

    use axum::{
        extract::{
            ws::{Message as AxumWsMessage, WebSocket, WebSocketUpgrade},
            State,
        },
        http::HeaderMap as AxumHeaderMap,
        response::IntoResponse,
        routing::{get, post},
        Json, Router,
    };
    use futures_util::{SinkExt, StreamExt};
    use linkpulse_core::client::ControlClient;
    use linkpulse_core::engine::{EngineConfig, LinkPulseEngine};
    use linkpulse_core::foundation::p2p_relay::{
        parse_ws_relay_headers, ControlClientRelayTicketProvider, P2pRelayConfig,
        P2pRelayTransport, RelayTicketVerifyRequest, RelayTicketVerifyResponse,
        StaticRelayTicketProvider,
    };
    use linkpulse_core::storage::{CredentialStore, MemoryCredentialStore, PersistedState};
    use linkpulse_core::{RouteRequest, TransportLayer};
    use linkpulse_proto::{
        QualityPreset, RelayTicket, RelayTicketRequest, UserProfile,
    };
    use tokio::sync::oneshot;

    // 1. Start a live reachable "evil" TCP listener counting EVERY inbound connection attempt
    //    so we prove ZERO outbound dials occur for untrusted/downgraded relay URLs.
    let evil_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let evil_addr = evil_listener.local_addr().unwrap();
    let evil_dial_count = Arc::new(AtomicUsize::new(0));
    let evil_dial_loop = Arc::clone(&evil_dial_count);
    let evil_task = tokio::spawn(async move {
        while let Ok((stream, _)) = evil_listener.accept().await {
            evil_dial_loop.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    // 2. Start a trusted Control Server + /api/v1/relay/tunnel WS bridge whose issued `relay_url`
    //    can be switched between relative, matching-origin, and adversarial URLs.
    #[derive(Clone)]
    struct TrustedRelayMock {
        issued_relay_url: Arc<Mutex<String>>,
        tickets: Arc<Mutex<HashMap<Uuid, RelayTicket>>>,
        waiting_peers: Arc<Mutex<HashMap<(Uuid, Uuid, String), oneshot::Sender<WebSocket>>>>,
    }

    async fn bridge_ws_binary(a: WebSocket, b: WebSocket) {
        let (mut a_tx, mut a_rx) = a.split();
        let (mut b_tx, mut b_rx) = b.split();
        let a2b = async {
            while let Some(Ok(msg)) = a_rx.next().await {
                match msg {
                    AxumWsMessage::Binary(data) => {
                        if b_tx.send(AxumWsMessage::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    AxumWsMessage::Close(_) => {
                        let _ = b_tx.send(AxumWsMessage::Close(None)).await;
                        break;
                    }
                    _ => {}
                }
            }
        };
        let b2a = async {
            while let Some(Ok(msg)) = b_rx.next().await {
                match msg {
                    AxumWsMessage::Binary(data) => {
                        if a_tx.send(AxumWsMessage::Binary(data)).await.is_err() {
                            break;
                        }
                    }
                    AxumWsMessage::Close(_) => {
                        let _ = a_tx.send(AxumWsMessage::Close(None)).await;
                        break;
                    }
                    _ => {}
                }
            }
        };
        tokio::join!(a2b, b2a);
    }

    let trusted_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let trusted_addr = trusted_listener.local_addr().unwrap();
    let server_http_url = format!("http://{trusted_addr}");
    let matching_ws_url = format!("ws://{trusted_addr}/api/v1/relay/tunnel");

    let mock_state = TrustedRelayMock {
        issued_relay_url: Arc::new(Mutex::new("/api/v1/relay/tunnel".to_string())),
        tickets: Arc::new(Mutex::new(HashMap::new())),
        waiting_peers: Arc::new(Mutex::new(HashMap::new())),
    };

    let app = Router::new()
        .route(
            "/api/v1/relay/ticket",
            post(
                |State(st): State<TrustedRelayMock>, Json(req): Json<RelayTicketRequest>| async move {
                    let relay_url = st.issued_relay_url.lock().unwrap().clone();
                    let ticket = RelayTicket {
                        ticket_id: Uuid::new_v4(),
                        relay_url,
                        session_id: req.session_id,
                        target_device_id: req.target_device_id,
                        controller_spki_sha256: req.controller_spki_sha256,
                        token: format!("lpr1.{}", Uuid::new_v4().simple()),
                        expires_at: Utc::now() + ChronoDuration::minutes(2),
                        supports_business_bus: true,
                        supports_media_direct: false,
                    };
                    st.tickets
                        .lock()
                        .unwrap()
                        .insert(ticket.ticket_id, ticket.clone());
                    Json(ticket)
                },
            ),
        )
        .route(
            "/api/v1/relay/ticket/verify",
            post(
                |State(st): State<TrustedRelayMock>, Json(req): Json<RelayTicketVerifyRequest>| async move {
                    let valid = st
                        .tickets
                        .lock()
                        .unwrap()
                        .get(&req.ticket.ticket_id)
                        .is_some_and(|stored| {
                            stored.token == req.ticket.token
                                && stored.relay_url == req.ticket.relay_url
                        });
                    Json(RelayTicketVerifyResponse {
                        valid,
                        ticket_id: req.ticket.ticket_id,
                        session_id: req.ticket.session_id,
                        target_device_id: req.ticket.target_device_id,
                        controller_spki_sha256: req.ticket.controller_spki_sha256,
                        expires_at: req.ticket.expires_at,
                        supports_business_bus: req.ticket.supports_business_bus,
                        supports_media_direct: req.ticket.supports_media_direct,
                    })
                },
            ),
        )
        .route(
            "/api/v1/relay/tunnel",
            get(
                |State(st): State<TrustedRelayMock>,
                 headers: AxumHeaderMap,
                 ws: WebSocketUpgrade| async move {
                    let parsed =
                        parse_ws_relay_headers(&headers).expect("valid LP-RELAY-V1 WS headers");
                    let role = headers
                        .get("x-linkpulse-relay-role")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("controller")
                        .to_string();
                    let peer_role = if role == "host" {
                        "controller".to_string()
                    } else {
                        "host".to_string()
                    };
                    let my_key = (parsed.ticket_id, parsed.session_id, role);
                    let peer_key = (parsed.ticket_id, parsed.session_id, peer_role);
                    ws.on_upgrade(move |socket| async move {
                        let maybe_peer_tx = st.waiting_peers.lock().unwrap().remove(&peer_key);
                        if let Some(peer_tx) = maybe_peer_tx {
                            let _ = peer_tx.send(socket);
                        } else {
                            let (tx, rx) = oneshot::channel();
                            st.waiting_peers.lock().unwrap().insert(my_key, tx);
                            if let Ok(peer_sock) = rx.await {
                                bridge_ws_binary(socket, peer_sock).await;
                            }
                        }
                    })
                    .into_response()
                },
            ),
        )
        .with_state(mock_state.clone());

    let trusted_srv_task = tokio::spawn(async move {
        axum::serve(trusted_listener, app).await.unwrap();
    });

    // Boot real host LinkPulseEngine configured with server_http_url (allowed_relay_origins empty).
    let client_id =
        generate_self_signed_identity("ctrl-n10-e2e", &["localhost", "127.0.0.1"]).unwrap();
    let host_dir = std::env::temp_dir().join(format!("lp-n10-host-{}", Uuid::new_v4()));
    let mut host_cfg = EngineConfig::new(host_dir.clone());
    host_cfg.server_url_override = Some(server_http_url.clone());
    host_cfg.enable_mdns = false;
    host_cfg.enable_udp_discovery = false;
    host_cfg.enable_lan_pair_server = true;
    host_cfg.lan_ctrl_port = 0;

    let host_engine =
        LinkPulseEngine::start_with_store(host_cfg, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start host engine");
    let host_dev_id = host_engine.local_host_state().device_id;
    let host_tls_spki = host_engine.lan_pair_tls_spki().expect("host :48191 TLS SPKI");
    assert!(host_engine.allowed_relay_origins().is_empty());

    // 3. Relative "/api/v1/relay/tunnel" resolves strictly against server_url and succeeds E2E!
    let sid_rel = Uuid::new_v4();
    let provider = Arc::new(
        ControlClientRelayTicketProvider::new(
            ControlClient::new(&server_http_url).unwrap(),
            "jwt-n10-ctrl",
            &client_id.spki_sha256,
        )
        .unwrap()
        .with_session_id(sid_rel),
    );
    let ctrl_transport = P2pRelayTransport::new(P2pRelayConfig::default())
        .with_ticket_provider(
            Arc::clone(&provider)
                as Arc<dyn linkpulse_core::foundation::p2p_relay::RelayTicketProvider>,
        )
        .with_trusted_server_url(server_http_url.clone())
        .with_expected_server_spki(host_tls_spki.clone())
        .with_controller_spki(client_id.spki_sha256.clone());

    let prepared_rel = ctrl_transport
        .prepare_route(&RouteRequest::new(&host_dev_id, vec![]))
        .await
        .expect("relative /api/v1/relay/tunnel must resolve & succeed");
    assert_eq!(prepared_rel.candidate.addr, matching_ws_url);
    let mut host_rel_ticket = provider.last_ticket().expect("relative ticket");
    host_rel_ticket.relay_url = "/api/v1/relay/tunnel".to_string();
    assert_eq!(
        host_engine
            .handle_relay_tunnel_request(host_rel_ticket)
            .await
            .expect("host accepts relative /api/v1/relay/tunnel"),
        true
    );
    let bus_rel = BusClient::connect_pinned_route(prepared_rel, &client_id, &host_tls_spki)
        .await
        .expect("BusClient connects E2E over relative relay URL");
    let mut ctrl_stream_rel = bus_rel.open_stream(BusStreamKind::Control).await.unwrap();
    let hello_rel = bus_rel
        .hello(&mut ctrl_stream_rel, HostCapabilities::default())
        .await
        .unwrap();
    assert!(matches!(
        hello_rel,
        ControlMessage::Hello { ref spki_sha256, .. } if spki_sha256 == &host_tls_spki
    ));
    drop(ctrl_stream_rel);
    drop(bus_rel);

    // 4. Matching configured server_url absolute origin succeeds E2E!
    *mock_state.issued_relay_url.lock().unwrap() = matching_ws_url.clone();
    let sid_abs = Uuid::new_v4();
    provider.set_session_id(Some(sid_abs));
    let prepared_abs = ctrl_transport
        .prepare_route(&RouteRequest::new(&host_dev_id, vec![]))
        .await
        .expect("matching server_url origin must succeed");
    assert_eq!(prepared_abs.candidate.addr, matching_ws_url);
    let host_abs_ticket = provider.last_ticket().expect("abs ticket");
    assert_eq!(
        host_engine
            .handle_relay_tunnel_request(host_abs_ticket)
            .await
            .expect("host accepts matching origin"),
        true
    );
    let bus_abs = BusClient::connect_pinned_route(prepared_abs, &client_id, &host_tls_spki)
        .await
        .expect("BusClient connects E2E over matching origin URL");
    let mut ctrl_stream_abs = bus_abs.open_stream(BusStreamKind::Control).await.unwrap();
    let _ = bus_abs
        .hello(&mut ctrl_stream_abs, HostCapabilities::default())
        .await
        .unwrap();
    drop(ctrl_stream_abs);
    drop(bus_abs);

    // 5. Untrusted origins, protocol-relative URLs, traversal, and userinfo smuggling are ALL
    //    rejected fail-closed on BOTH host AND controller with ZERO outbound dials!
    let evil_ws_url = format!("ws://{evil_addr}/api/v1/relay/tunnel");
    let evil_cases = vec![
        evil_ws_url.clone(),
        "ws://evil.attacker:9999/api/v1/relay/tunnel".to_string(),
        "//evil.attacker/api/v1/relay/tunnel".to_string(),
        format!("//{evil_addr}/api/v1/relay/tunnel"),
        "/api/v1/relay/tunnel/../../admin".to_string(),
        format!("ws://{trusted_addr}@{evil_addr}/api/v1/relay/tunnel"),
    ];

    for bad_url in &evil_cases {
        // 5a. Host LinkPulseEngine::handle_relay_tunnel_request rejects fail-closed.
        let bad_ticket = RelayTicket {
            ticket_id: Uuid::new_v4(),
            relay_url: bad_url.clone(),
            session_id: Uuid::new_v4(),
            target_device_id: host_dev_id.clone(),
            controller_spki_sha256: client_id.spki_sha256.clone(),
            token: format!("lpr1.{}", Uuid::new_v4().simple()),
            expires_at: Utc::now() + ChronoDuration::minutes(2),
            supports_business_bus: true,
            supports_media_direct: false,
        };
        assert!(
            host_engine.handle_relay_tunnel_request(bad_ticket.clone()).await.is_err(),
            "host MUST reject untrusted relay_url {bad_url:?}"
        );

        // 5b. Controller ControlClientRelayTicketProvider + P2pRelayTransport rejects fail-closed.
        *mock_state.issued_relay_url.lock().unwrap() = bad_url.clone();
        provider.set_session_id(Some(Uuid::new_v4()));
        assert!(
            ctrl_transport
                .prepare_route(&RouteRequest::new(&host_dev_id, vec![]))
                .await
                .is_err(),
            "controller ControlClientRelayTicketProvider MUST reject untrusted relay_url {bad_url:?}"
        );

        // 5c. Controller P2pRelayTransport with StaticRelayTicketProvider ALSO rejects fail-closed.
        let static_transport = P2pRelayTransport::new(P2pRelayConfig::default())
            .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(bad_ticket)))
            .with_trusted_server_url(server_http_url.clone())
            .with_expected_server_spki(host_tls_spki.clone())
            .with_controller_spki(client_id.spki_sha256.clone());
        assert!(
            static_transport
                .prepare_route(&RouteRequest::new(&host_dev_id, vec![]))
                .await
                .is_err(),
            "P2pRelayTransport MUST reject untrusted relay_url {bad_url:?}"
        );
    }

    // 5c-bis. Standalone P2pRelayTransport with NEITHER trusted_server_url NOR allowed_relay_origins
    // MUST fail closed on arbitrary absolute ws:// and lprelay:// URLs with 0 outbound dials (N10).
    for unanchored_url in [
        evil_ws_url.clone(),
        format!("lprelay://{evil_addr}"),
        "/api/v1/relay/tunnel".to_string(),
    ] {
        let unanchored_ticket = RelayTicket {
            ticket_id: Uuid::new_v4(),
            relay_url: unanchored_url.clone(),
            session_id: Uuid::new_v4(),
            target_device_id: host_dev_id.clone(),
            controller_spki_sha256: client_id.spki_sha256.clone(),
            token: format!("lpr1.{}", Uuid::new_v4().simple()),
            expires_at: Utc::now() + ChronoDuration::minutes(2),
            supports_business_bus: true,
            supports_media_direct: false,
        };
        let unanchored_transport = P2pRelayTransport::default()
            .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(unanchored_ticket)))
            .with_expected_server_spki(host_tls_spki.clone())
            .with_controller_spki(client_id.spki_sha256.clone());
        assert!(
            unanchored_transport
                .prepare_route(&RouteRequest::new(&host_dev_id, vec![]))
                .await
                .is_err(),
            "standalone unanchored P2pRelayTransport MUST fail closed for {unanchored_url:?}"
        );
    }

    // 5d. Authenticated controller LinkPulseEngine::prepare_route also rejects untrusted relay_url!
    *mock_state.issued_relay_url.lock().unwrap() = evil_ws_url.clone();
    let ctrl_dir = std::env::temp_dir().join(format!("lp-n10-ctrl-{}", Uuid::new_v4()));
    let mut ctrl_cfg = EngineConfig::new(ctrl_dir.clone());
    ctrl_cfg.server_url_override = Some(server_http_url.clone());
    ctrl_cfg.enable_mdns = false;
    ctrl_cfg.enable_udp_discovery = false;
    ctrl_cfg.enable_lan_pair_server = false;
    let ctrl_store = Arc::new(MemoryCredentialStore::default());
    ctrl_store
        .save(&PersistedState {
            server_url: server_http_url.clone(),
            device_id: "ctrl-n10-engine".to_string(),
            device_name: Some("Ctrl N10".to_string()),
            access_token: Some("jwt-n10-engine".to_string()),
            user: Some(UserProfile {
                user_id: "user-n10".to_string(),
                account: "n10@linkpulse.dev".to_string(),
                display_name: "N10".to_string(),
            }),
            quality: QualityPreset::Balanced,
            allow_remote: false,
        })
        .unwrap();
    let ctrl_engine = LinkPulseEngine::start_with_store(ctrl_cfg, ctrl_store)
        .await
        .expect("start ctrl engine");
    ctrl_engine
        .trust_store()
        .upsert_host(linkpulse_core::TrustedHostRecord {
            device_id: host_dev_id.clone(),
            name: "Host N10".to_string(),
            os: DeviceOs::Windows,
            spki_sha256: host_tls_spki.clone(),
            media_spki_sha256: None,
            origin: linkpulse_core::TrustOrigin::LanInteractive,
            last_known_addr: None,
            stream_http_port: Some(48189),
            stream_https_port: Some(48184),
            lan_ctrl_port: Some(48191),
            mac_address: None,
            account_id: Some("user-n10".to_string()),
            trusted_at: Utc::now(),
            last_connected_at: None,
        })
        .unwrap();
    ctrl_engine.register_relay_session_context(
        &host_dev_id,
        Uuid::new_v4(),
        client_id.spki_sha256.clone(),
    );
    assert!(
        ctrl_engine.prepare_route(&host_dev_id).await.is_err(),
        "LinkPulseEngine::prepare_route MUST reject untrusted relay_url from server"
    );

    // 6. https:// -> ws:// cleartext downgrade MUST be rejected fail-closed on BOTH host and controller!
    let https_dir = std::env::temp_dir().join(format!("lp-n10-https-{}", Uuid::new_v4()));
    let mut https_cfg = EngineConfig::new(https_dir.clone());
    https_cfg.server_url_override = Some(format!("https://{evil_addr}"));
    https_cfg.enable_mdns = false;
    https_cfg.enable_udp_discovery = false;
    https_cfg.enable_lan_pair_server = true;
    https_cfg.lan_ctrl_port = 0;
    let https_host_engine =
        LinkPulseEngine::start_with_store(https_cfg, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start https host engine");
    let https_host_id = https_host_engine.local_host_state().device_id;
    let downgrade_ticket = RelayTicket {
        ticket_id: Uuid::new_v4(),
        relay_url: evil_ws_url.clone(), // SAME host:port as https://{evil_addr}, downgraded to ws://!
        session_id: Uuid::new_v4(),
        target_device_id: https_host_id.clone(),
        controller_spki_sha256: client_id.spki_sha256.clone(),
        token: format!("lpr1.{}", Uuid::new_v4().simple()),
        expires_at: Utc::now() + ChronoDuration::minutes(2),
        supports_business_bus: true,
        supports_media_direct: false,
    };
    assert!(
        https_host_engine
            .handle_relay_tunnel_request(downgrade_ticket.clone())
            .await
            .is_err(),
        "host MUST reject https:// -> ws:// downgrade"
    );
    let downgrade_transport = P2pRelayTransport::new(P2pRelayConfig::default())
        .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(downgrade_ticket)))
        .with_trusted_server_url(format!("https://{evil_addr}"))
        .with_expected_server_spki(host_tls_spki.clone())
        .with_controller_spki(client_id.spki_sha256.clone());
    assert!(
        downgrade_transport
            .prepare_route(&RouteRequest::new(&https_host_id, vec![]))
            .await
            .is_err(),
        "controller MUST reject https:// -> ws:// downgrade"
    );

    // 7. Explicit allowed_relay_origins permits approved secondary origin while STILL blocking evil.
    let allow_dir = std::env::temp_dir().join(format!("lp-n10-allow-{}", Uuid::new_v4()));
    let mut allow_cfg = EngineConfig::new(allow_dir.clone())
        .with_allowed_relay_origins(vec![format!("ws://{trusted_addr}")]);
    allow_cfg.server_url_override = Some("http://127.0.0.1:19999".to_string());
    allow_cfg.enable_mdns = false;
    allow_cfg.enable_udp_discovery = false;
    allow_cfg.enable_lan_pair_server = true;
    allow_cfg.lan_ctrl_port = 0;
    let allow_engine =
        LinkPulseEngine::start_with_store(allow_cfg, Arc::new(MemoryCredentialStore::default()))
            .await
            .expect("start allowlisted engine");
    let allow_host_id = allow_engine.local_host_state().device_id;
    let allow_ok_ticket = RelayTicket {
        ticket_id: Uuid::new_v4(),
        relay_url: matching_ws_url.clone(),
        session_id: Uuid::new_v4(),
        target_device_id: allow_host_id.clone(),
        controller_spki_sha256: client_id.spki_sha256.clone(),
        token: format!("lpr1.{}", Uuid::new_v4().simple()),
        expires_at: Utc::now() + ChronoDuration::minutes(2),
        supports_business_bus: true,
        supports_media_direct: false,
    };
    assert_eq!(
        allow_engine
            .handle_relay_tunnel_request(allow_ok_ticket)
            .await
            .expect("explicitly allowlisted relay origin must succeed"),
        true
    );
    let allow_evil_ticket = RelayTicket {
        ticket_id: Uuid::new_v4(),
        relay_url: evil_ws_url,
        session_id: Uuid::new_v4(),
        target_device_id: allow_host_id,
        controller_spki_sha256: client_id.spki_sha256.clone(),
        token: format!("lpr1.{}", Uuid::new_v4().simple()),
        expires_at: Utc::now() + ChronoDuration::minutes(2),
        supports_business_bus: true,
        supports_media_direct: false,
    };
    assert!(
        allow_engine
            .handle_relay_tunnel_request(allow_evil_ticket)
            .await
            .is_err(),
        "unlisted evil origin must still be rejected even with allowed_relay_origins set"
    );

    // Give any hypothetical background dial a window to fire, then assert ZERO outbound dials!
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        evil_dial_count.load(Ordering::SeqCst),
        0,
        "ZERO outbound TCP/WS dials may ever hit an untrusted or downgraded relay endpoint"
    );

    allow_engine.shutdown().await;
    https_host_engine.shutdown().await;
    ctrl_engine.shutdown().await;
    host_engine.shutdown().await;
    evil_task.abort();
    trusted_srv_task.abort();
    let _ = std::fs::remove_dir_all(&host_dir);
    let _ = std::fs::remove_dir_all(&ctrl_dir);
    let _ = std::fs::remove_dir_all(&https_dir);
    let _ = std::fs::remove_dir_all(&allow_dir);
}
