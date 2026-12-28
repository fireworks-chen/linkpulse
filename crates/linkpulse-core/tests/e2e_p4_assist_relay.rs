use std::{
    collections::{BTreeMap, HashMap},
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration as StdDuration,
};

use async_trait::async_trait;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use linkpulse_core::{
    auth_policy::ControlServerAccountDirectory,
    business::{
        assist::{format_nine_digit_code, AssistRevocationEvent},
        AssistModule,
    },
    client::ControlClient,
    foundation::{
        auth::{ControlServerGrantVerifier, DefaultSessionAuthority},
        bus::{BusClient, BusServer, BusServerConfig, BusServerHandle},
        context::{BusStream, BusinessContext, BusinessModule, BusinessRegistry},
        p2p_relay::{
            check_media_reachability, format_lprelay_handshake, parse_lprelay_handshake,
            AuthenticatedRelayEndpoint, ControlClientRelayTicketProvider,
            ControlClientRelayTicketVerifier, P2pRelayTransport, RelayTicketProvider,
            RelayTicketVerifier, LEASE_LABEL_RELAY_BUS_BRIDGE, TRANSPORT_NAME_LAN_DIRECT,
            TRANSPORT_NAME_P2P_VIRTUAL,
        },
        tls::{generate_self_signed_identity, BusTlsClientConfig, BusTlsServerConfig},
        DeviceIdentityRef, FoundationError, SessionAuthRequest, SessionAuthority,
        UnifiedRouteSelector,
    },
    trust_store::{TrustOrigin, TrustStore, TrustedControllerRecord},
    NoopRouteLease, PreparedRoute, RouteKind, RouteRequest, TransportError, TransportLayer,
};
use linkpulse_proto::{
    AssistCodeMode, AssistCodeTicket, AssistDeviceIdentity, AssistRedeemRequest,
    AssistRedeemResponse, AssistSessionState, AuthResponse, BusEventMessage, BusFrame,
    BusStreamKind, CandidateType, ConnectionCandidate, ConsumeSessionRequest, ControlMessage,
    DeviceCapabilities, DeviceOs, DeviceRegisterPayload, DeviceRemarkRequest, HostCapabilities,
    LinkPulsePermission, MediaRouteUnreachableReason, PartnerFavorite, QualityPreset,
    RegisterRequest, RelayTicket, RelayTicketRequest, SessionPermission, SessionRequest,
    SignalingMessage, ToolCapabilities, ToolPermission, VideoCodec, BUS_ALPN_H2,
    BUS_PROTOCOL_VERSION, DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
};
use linkpulse_server::{
    assist::{CreateAssistTicketRequest, RevokeAssistTicketResponse},
    build_router,
    db::Database,
    partners::{DeviceRemarkRecord, UpsertFavoriteRequest},
    relay::{
        RelayCandidatesResponse, ReportRelayCandidatesRequest, VerifyRelayTicketRequest,
        VerifyRelayTicketResponse,
    },
    AppState,
};
use reqwest::StatusCode;
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    sync::{watch, Mutex as AsyncMutex},
    task::JoinHandle,
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, http::HeaderValue, Message},
};
use uuid::Uuid;

static RELAY_URL_ENV_LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();

fn relay_url_env_lock() -> &'static AsyncMutex<()> {
    RELAY_URL_ENV_LOCK.get_or_init(|| AsyncMutex::new(()))
}

struct RelayUrlEnvGuard {
    previous: Option<String>,
}

impl RelayUrlEnvGuard {
    fn set(relay_url: &str) -> Self {
        let previous = std::env::var("LINKPULSE_RELAY_URL").ok();
        std::env::set_var("LINKPULSE_RELAY_URL", relay_url);
        Self { previous }
    }
}

impl Drop for RelayUrlEnvGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(prev) => std::env::set_var("LINKPULSE_RELAY_URL", prev),
            None => std::env::remove_var("LINKPULSE_RELAY_URL"),
        }
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn local_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(StdDuration::from_secs(10))
        .build()
        .expect("build local reqwest client")
}

async fn spawn_control_server(grant_ttl_secs: i64) -> (String, String) {
    let db = Database::open_in_memory().expect("open in-memory sqlite");
    let mut state = AppState::new(
        db,
        format!("p4-e2e-jwt-secret-{}", Uuid::new_v4().simple()),
    );
    state.grant_ttl_secs = grant_ttl_secs;
    let app = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind control server");
    let addr = listener.local_addr().expect("control server local_addr");
    tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("serve linkpulse-server");
    });

    (format!("http://{addr}"), format!("ws://{addr}"))
}

async fn register_user(
    http: &reqwest::Client,
    http_base: &str,
    account: &str,
    display_name: &str,
) -> AuthResponse {
    http.post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: account.to_string(),
            password: "StrongPassword!123".to_string(),
            display_name: Some(display_name.to_string()),
        })
        .send()
        .await
        .expect("register request")
        .error_for_status()
        .expect("register status")
        .json()
        .await
        .expect("register json")
}

fn sample_host_device(device_id: &str, name: &str, bus_port: u16) -> DeviceRegisterPayload {
    DeviceRegisterPayload {
        device_id: device_id.to_string(),
        name: name.to_string(),
        os: DeviceOs::Windows,
        os_version: "Windows 11".to_string(),
        display_label: "3840x2160 120Hz".to_string(),
        codec_label: "HEVC".to_string(),
        capabilities: DeviceCapabilities {
            os: DeviceOs::Windows,
            max_resolution: "3840x2160".to_string(),
            max_fps: 120,
            codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
            chroma_444: true,
            virtual_display: true,
        },
        candidates: vec![ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: format!("127.0.0.1:{bus_port}"),
            priority: 100,
        }],
        mac_address: Some("AA:BB:CC:DD:EE:11".to_string()),
        allow_remote: true,
        probe_port: Some(47990),
        apollo_http_port: Some(DEFAULT_LINKPULSE_HTTP_PORT),
        apollo_https_port: Some(DEFAULT_LINKPULSE_HTTPS_PORT),
    }
}

async fn recv_ws_signal<S>(ws: &mut S) -> SignalingMessage
where
    S: StreamExt<Item = Result<Message, tokio_tungstenite::tungstenite::Error>> + Unpin,
{
    let fut = async {
        while let Some(Ok(frame)) = ws.next().await {
            if let Message::Text(text) = frame {
                if let Ok(msg) = serde_json::from_str::<SignalingMessage>(&text) {
                    return msg;
                }
            }
        }
        panic!("ws signaling stream closed unexpectedly");
    };
    tokio::time::timeout(StdDuration::from_secs(5), fut)
        .await
        .expect("timed out waiting for ws signaling message")
}

async fn register_device_via_ws(
    ws_base: &str,
    access_token: &str,
    payload: DeviceRegisterPayload,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let mut req = format!("{ws_base}/ws/v1/signal")
        .into_client_request()
        .expect("ws request");
    req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {access_token}")).expect("auth header"),
    );
    let (mut ws, _) = connect_async(req).await.expect("connect ws signaling");
    let _ = recv_ws_signal(&mut ws).await; // initial Snapshot

    ws.send(Message::Text(
        serde_json::to_string(&SignalingMessage::RegisterDevice { device: payload })
            .unwrap()
            .into(),
    ))
    .await
    .expect("send RegisterDevice");
    let _ = recv_ws_signal(&mut ws).await;
    let _ = recv_ws_signal(&mut ws).await;
    ws
}

fn seed_trusted_controller(
    store: &TrustStore,
    controller_id: &DeviceIdentityRef,
    media_perm: LinkPulsePermission,
    tools: ToolPermission,
) {
    store
        .upsert_controller_with_tools(
            TrustedControllerRecord {
                client_device_id: controller_id.device_id.clone(),
                client_name: format!("Controller {}", controller_id.device_id),
                client_os: DeviceOs::Macos,
                client_spki_sha256: controller_id.spki_sha256.clone(),
                engine_client_uuid: None,
                permission: media_perm,
                always_use_virtual_display: false,
                origin: TrustOrigin::LanInteractive,
                account_id: None,
                // Backdate slightly so immediate revocation timestamps strictly exceed trusted_at.
                trusted_at: Utc::now() - ChronoDuration::minutes(2),
                last_seen_at: None,
            },
            tools,
        )
        .expect("seed trusted controller");
}

fn loopback_lan_route(addr: SocketAddr) -> PreparedRoute {
    PreparedRoute {
        dial_host: addr.ip().to_string(),
        stream_http_port: DEFAULT_LINKPULSE_HTTP_PORT,
        stream_https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
        lan_ctrl_port: addr.port(),
        kind: RouteKind::LanDirect,
        is_remote: false,
        mtu_packet_size: 1392,
        candidate: ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: addr.to_string(),
            priority: 100,
        },
        transport_name: TRANSPORT_NAME_LAN_DIRECT,
        lease: Box::new(NoopRouteLease),
    }
}

struct ProbeTerminalModule {
    invocations: Arc<AtomicUsize>,
}

#[async_trait]
impl BusinessModule for ProbeTerminalModule {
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
        while stream.recv().await.is_some() {}
        Ok(())
    }
}

async fn start_real_bus_server(
    host_id: DeviceIdentityRef,
    authority: Arc<dyn SessionAuthority>,
    allowed_client_spkis: Option<Vec<String>>,
    terminal_invocations: Option<Arc<AtomicUsize>>,
) -> BusServerHandle {
    let mut registry = BusinessRegistry::new();
    if let Some(counter) = terminal_invocations {
        registry.register(Arc::new(ProbeTerminalModule {
            invocations: counter,
        }));
    }

    let mut host_caps = HostCapabilities::default();
    host_caps.tools = ToolCapabilities {
        bus_tls_h2: true,
        terminal: true,
        ..ToolCapabilities::default()
    };

    let cfg = BusServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        tls: BusTlsServerConfig {
            identity: host_id,
            require_client_auth: true,
        },
    };
    let mut server = BusServer::new(cfg, Arc::new(registry))
        .with_authority(authority)
        .with_host_capabilities(host_caps);
    if let Some(spkis) = allowed_client_spkis {
        server = server.with_allowed_client_spkis(spkis);
    }
    server.start().await.expect("start real TLS 1.3 + h2 BusServer")
}

/// Real local `lprelay://` server that verifies every incoming `LPRELAY/1` ticket preamble
/// directly against `linkpulse-server` (`POST /api/v1/relay/ticket/verify`) and then splices
/// raw encrypted TLS 1.3 + HTTP/2 mTLS octets directly to `BusServer` without terminating TLS.
struct ServerVerifiedLpRelayServer {
    addr: SocketAddr,
    ticket_expiries: Arc<Mutex<HashMap<Uuid, DateTime<Utc>>>>,
    verified_count: Arc<AtomicUsize>,
    rejected_count: Arc<AtomicUsize>,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl ServerVerifiedLpRelayServer {
    async fn start(
        control_http_base: String,
        verifier_bearer_token: String,
        target_bus_addr: SocketAddr,
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local lprelay server");
        let addr = listener.local_addr().expect("lprelay local_addr");
        let relay_url = format!("lprelay://{addr}");
        let ticket_expiries: Arc<Mutex<HashMap<Uuid, DateTime<Utc>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let verified_count = Arc::new(AtomicUsize::new(0));
        let rejected_count = Arc::new(AtomicUsize::new(0));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let expiries_loop = Arc::clone(&ticket_expiries);
        let verified_loop = Arc::clone(&verified_count);
        let rejected_loop = Arc::clone(&rejected_count);
        let http = local_http_client();

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut downstream, _)) = accepted else {
                            continue;
                        };
                        let expiries = Arc::clone(&expiries_loop);
                        let verified = Arc::clone(&verified_loop);
                        let rejected = Arc::clone(&rejected_loop);
                        let http = http.clone();
                        let server_base = control_http_base.clone();
                        let bearer = verifier_bearer_token.clone();
                        let relay_url = relay_url.clone();

                        tokio::spawn(async move {
                            let mut reader = BufReader::new(&mut downstream);
                            let mut line = String::new();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            let Ok(parsed) = parse_lprelay_handshake(&line) else {
                                rejected.fetch_add(1, Ordering::SeqCst);
                                let _ = downstream.write_all(b"ERR invalid_handshake\n").await;
                                return;
                            };

                            let maybe_expires_at = expiries
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&parsed.ticket_id)
                                .copied();
                            let Some(expires_at) = maybe_expires_at else {
                                rejected.fetch_add(1, Ordering::SeqCst);
                                let _ = downstream.write_all(b"ERR unknown_ticket\n").await;
                                return;
                            };

                            let candidate_ticket = RelayTicket {
                                ticket_id: parsed.ticket_id,
                                relay_url,
                                session_id: parsed.session_id,
                                target_device_id: parsed.target_device_id.clone(),
                                controller_spki_sha256: parsed.controller_spki_sha256.clone(),
                                token: parsed.token.clone(),
                                expires_at,
                                supports_business_bus: true,
                                supports_media_direct: false,
                            };

                            let verify_resp = http
                                .post(format!("{server_base}/api/v1/relay/ticket/verify"))
                                .bearer_auth(&bearer)
                                .json(&VerifyRelayTicketRequest {
                                    ticket: candidate_ticket,
                                    expected_controller_spki_sha256: Some(
                                        parsed.controller_spki_sha256.clone(),
                                    ),
                                    expected_target_device_id: Some(parsed.target_device_id.clone()),
                                    expected_session_id: Some(parsed.session_id),
                                })
                                .send()
                                .await;

                            let server_approved = match verify_resp {
                                Ok(resp) if resp.status() == StatusCode::OK => resp
                                    .json::<VerifyRelayTicketResponse>()
                                    .await
                                    .is_ok_and(|v| {
                                        v.valid
                                            && v.supports_business_bus
                                            && !v.supports_media_direct
                                    }),
                                _ => false,
                            };

                            if !server_approved {
                                rejected.fetch_add(1, Ordering::SeqCst);
                                let _ = downstream.write_all(b"ERR server_rejected_ticket\n").await;
                                return;
                            }

                            verified.fetch_add(1, Ordering::SeqCst);

                            let Ok(mut upstream) = TcpStream::connect(target_bus_addr).await else {
                                let _ = downstream.write_all(b"ERR upstream_unreachable\n").await;
                                return;
                            };
                            let _ = upstream.set_nodelay(true);
                            let leftover = reader.buffer().to_vec();
                            if downstream.write_all(b"OK\n").await.is_err() {
                                return;
                            }
                            let _ = downstream.flush().await;
                            if !leftover.is_empty() && upstream.write_all(&leftover).await.is_err() {
                                return;
                            }
                            let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
                        });
                    }
                }
            }
        });

        Self {
            addr,
            ticket_expiries,
            verified_count,
            rejected_count,
            shutdown_tx,
            task: Mutex::new(Some(task)),
        }
    }

    fn relay_url(&self) -> String {
        format!("lprelay://{}", self.addr)
    }

    fn verified_handshakes(&self) -> usize {
        self.verified_count.load(Ordering::SeqCst)
    }

    fn rejected_handshakes(&self) -> usize {
        self.rejected_count.load(Ordering::SeqCst)
    }
}

impl Drop for ServerVerifiedLpRelayServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.task.lock() {
            if let Some(t) = guard.take() {
                t.abort();
            }
        }
    }
}

/// Real `RelayTicketProvider` that mints and verifies SPKI-bound `RelayTicket`s against
/// `linkpulse-server` (`/api/v1/relay/ticket` + `/api/v1/relay/ticket/verify`).
struct ControlServerRelayTicketProvider {
    http: reqwest::Client,
    control_http_base: String,
    access_token: String,
    controller_spki: String,
    session_id: Mutex<Uuid>,
    relay_url: String,
    ticket_expiries: Arc<Mutex<HashMap<Uuid, DateTime<Utc>>>>,
    last_issued_ticket: Mutex<Option<RelayTicket>>,
}

impl std::fmt::Debug for ControlServerRelayTicketProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlServerRelayTicketProvider")
            .field("control_http_base", &self.control_http_base)
            .field("relay_url", &self.relay_url)
            .finish()
    }
}

impl ControlServerRelayTicketProvider {
    fn new(
        control_http_base: String,
        access_token: String,
        controller_spki: String,
        session_id: Uuid,
        relay_server: &ServerVerifiedLpRelayServer,
    ) -> Self {
        Self {
            http: local_http_client(),
            control_http_base,
            access_token,
            controller_spki,
            session_id: Mutex::new(session_id),
            relay_url: relay_server.relay_url(),
            ticket_expiries: Arc::clone(&relay_server.ticket_expiries),
            last_issued_ticket: Mutex::new(None),
        }
    }

    fn last_issued_ticket(&self) -> Option<RelayTicket> {
        self.last_issued_ticket
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[async_trait]
impl RelayTicketProvider for ControlServerRelayTicketProvider {
    async fn acquire_ticket(
        &self,
        req: &RouteRequest,
    ) -> Result<Option<RelayTicket>, TransportError> {
        let session_id = *self.session_id.lock().unwrap_or_else(|e| e.into_inner());

        let ticket: RelayTicket = {
            let _env_lock = relay_url_env_lock().lock().await;
            let _env_guard = RelayUrlEnvGuard::set(&self.relay_url);

            let resp = self
                .http
                .post(format!("{}/api/v1/relay/ticket", self.control_http_base))
                .bearer_auth(&self.access_token)
                .json(&RelayTicketRequest {
                    target_device_id: req.target_device_id.clone(),
                    controller_spki_sha256: self.controller_spki.clone(),
                    session_id,
                })
                .send()
                .await
                .map_err(|err| {
                    TransportError::DialFailed(format!("请求控制服务器签发中转票据失败: {err}"))
                })?;

            if !resp.status().is_success() {
                return Err(TransportError::DialFailed(format!(
                    "控制服务器拒绝签发中转票据: HTTP {}",
                    resp.status().as_u16()
                )));
            }

            resp.json().await.map_err(|err| {
                TransportError::DialFailed(format!("解析控制服务器中转票据失败: {err}"))
            })?
        };

        // Fail-closed server verification right after issuance.
        let verify_resp = self
            .http
            .post(format!(
                "{}/api/v1/relay/ticket/verify",
                self.control_http_base
            ))
            .bearer_auth(&self.access_token)
            .json(&VerifyRelayTicketRequest {
                ticket: ticket.clone(),
                expected_controller_spki_sha256: Some(self.controller_spki.clone()),
                expected_target_device_id: Some(req.target_device_id.clone()),
                expected_session_id: Some(session_id),
            })
            .send()
            .await
            .map_err(|err| {
                TransportError::DialFailed(format!("向控制服务器验签中转票据失败: {err}"))
            })?;

        if !verify_resp.status().is_success() {
            return Err(TransportError::DialFailed(format!(
                "控制服务器验签中转票据失败: HTTP {}",
                verify_resp.status().as_u16()
            )));
        }

        let verified: VerifyRelayTicketResponse = verify_resp.json().await.map_err(|err| {
            TransportError::DialFailed(format!("解析中转票据验签响应失败: {err}"))
        })?;
        if !verified.valid || !verified.supports_business_bus || verified.supports_media_direct {
            return Err(TransportError::DialFailed(
                "控制服务器返回的中转票据边界不符合业务专用约束".to_string(),
            ));
        }

        self.ticket_expiries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(ticket.ticket_id, ticket.expires_at);
        *self
            .last_issued_ticket
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(ticket.clone());

        Ok(Some(ticket))
    }
}

async fn connect_and_verify_control_mtls(
    route: &PreparedRoute,
    client_id: &DeviceIdentityRef,
    expected_host_spki: &str,
    expected_host_device_id: &str,
    session_id: Uuid,
    grant_token: Option<String>,
    requested_permissions: SessionPermission,
    expected_effective: SessionPermission,
) -> (BusClient, BusStream) {
    let tls_cfg = BusTlsClientConfig {
        identity: client_id.clone(),
        expected_server_spki_sha256: Some(expected_host_spki.to_string()),
    };
    let client = BusClient::connect(route, &tls_cfg)
        .await
        .expect("BusClient::connect over TLS 1.3 + ALPN h2 + SPKI mTLS");
    assert_eq!(
        client.negotiated_tls_version(),
        rustls::ProtocolVersion::TLSv1_3
    );
    assert_eq!(client.negotiated_alpn(), BUS_ALPN_H2);
    assert_eq!(client.server_spki_sha256, expected_host_spki);

    let mut control = client
        .open_stream(BusStreamKind::Control)
        .await
        .expect("open Control stream");
    let hello = client
        .hello(&mut control, HostCapabilities::default())
        .await
        .expect("Control Hello");
    match hello {
        ControlMessage::Hello {
            protocol_version,
            device_id,
            spki_sha256,
            capabilities,
        } => {
            assert_eq!(protocol_version, BUS_PROTOCOL_VERSION);
            assert_eq!(device_id, expected_host_device_id);
            assert_eq!(spki_sha256, expected_host_spki);
            assert!(capabilities.tools.bus_tls_h2);
        }
        other => panic!("expected Hello reply, got {other:?}"),
    }

    let auth = client
        .authorize_session(&mut control, session_id, grant_token, requested_permissions)
        .await
        .expect("Control AuthorizeSession");
    assert_eq!(
        auth,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: expected_effective,
            reason: None,
        }
    );

    let pong = client
        .ping(&mut control, 48_191)
        .await
        .expect("Control Ping/Pong");
    match pong {
        ControlMessage::Pong {
            sent_at_ms,
            host_at_ms,
        } => {
            assert_eq!(sent_at_ms, 48_191);
            assert!(host_at_ms > 0);
        }
        other => panic!("expected Pong reply, got {other:?}"),
    }

    (client, control)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_assist_server_core_redeem_consume_replay_and_manual_revoke_kicks_bus() {
    let (http_base, ws_base) = spawn_control_server(300).await;
    let http = local_http_client();

    let alice = register_user(&http, &http_base, "p4-e2e-alice@example.com", "Alice").await;
    let bob = register_user(&http, &http_base, "p4-e2e-bob@example.com", "Bob").await;

    let host_id =
        generate_self_signed_identity("host-assist-e2e", &["localhost", "127.0.0.1"]).unwrap();
    let helper_id =
        generate_self_signed_identity("ctrl-bob-helper", &["localhost", "127.0.0.1"]).unwrap();
    let impostor_id =
        generate_self_signed_identity("ctrl-impostor", &["localhost", "127.0.0.1"]).unwrap();

    // Wire real host-side TrustStore + ControlServerGrantVerifier + DefaultSessionAuthority
    // + AssistModule + real TLS 1.3 / HTTP/2 BusServer.
    let host_dir = TempDirGuard::new("lp-e2e-assist-manual");
    let trust_store = Arc::new(TrustStore::open(host_dir.path()).expect("open trust store"));
    // Seed broad local permissions on helper_id to prove that the assist SessionGrant strictly
    // narrows effective permissions down to least-privilege `view_only`.
    seed_trusted_controller(
        &trust_store,
        &helper_id,
        LinkPulsePermission::full_control(),
        ToolPermission::all_enabled(),
    );

    let host_control_client = ControlClient::new(&http_base).expect("host control client");
    let host_account_dir = Arc::new(ControlServerAccountDirectory::with_credentials(
        host_control_client,
        alice.access_token.clone(),
        Some(alice.user.clone()),
    ));
    let grant_verifier = Arc::new(ControlServerGrantVerifier::new(host_account_dir));

    let authority = Arc::new(
        DefaultSessionAuthority::new(&host_id.device_id, Arc::clone(&trust_store))
            .with_grant_verifier(Some(grant_verifier)),
    );

    let terminal_invocations = Arc::new(AtomicUsize::new(0));
    let bus_handle = start_real_bus_server(
        host_id.clone(),
        Arc::clone(&authority) as Arc<dyn SessionAuthority>,
        None,
        Some(Arc::clone(&terminal_invocations)),
    )
    .await;

    let manual_media_revocations: Arc<Mutex<Vec<(Uuid, String, String)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let manual_media_cb = Arc::clone(&manual_media_revocations);
    let assist_module = AssistModule::new(host_dir.path(), &host_id.device_id, &host_id.spki_sha256)
        .expect("init AssistModule")
        .with_session_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
        .with_media_revocation_callback(move |sid, spki, reason| {
            manual_media_cb
                .lock()
                .unwrap()
                .push((sid, spki.to_string(), reason.to_string()));
        });
    let mut assist_rev_rx = assist_module.subscribe_revocations();

    // Register Alice's host device on linkpulse-server over WebSocket signaling.
    let _ws_alice = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_host_device(
            &host_id.device_id,
            "Alice Assist Host",
            bus_handle.local_addr().port(),
        ),
    )
    .await;

    // 1. Generate 9-digit device code + short-lived temporary ticket on BOTH Server and Core AssistModule.
    let server_ident: AssistDeviceIdentity = http
        .get(format!(
            "{http_base}/api/v1/assist/identity?device_id={}&spki_sha256={}",
            host_id.device_id, host_id.spki_sha256
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(server_ident.device_id, host_id.device_id);
    assert_eq!(server_ident.nine_digit_code.len(), 9);
    assert!(server_ident
        .nine_digit_code
        .bytes()
        .all(|b| b.is_ascii_digit()));
    assert_eq!(
        server_ident.spki_sha256.as_deref(),
        Some(host_id.spki_sha256.as_str())
    );
    assert!(server_ident.allow_assist);
    assert_eq!(server_ident.code_mode, AssistCodeMode::Temporary);

    let server_ticket: AssistCodeTicket = http
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some(host_id.device_id.clone()),
            spki_sha256: Some(host_id.spki_sha256.clone()),
            allowed_permissions: None, // defaults to least-privilege view_only
            ttl_secs: Some(120),
            max_duration_secs: Some(300),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(server_ticket.nine_digit_code, server_ident.nine_digit_code);
    assert_eq!(server_ticket.temp_code.len(), 6);
    assert_eq!(
        server_ticket.allowed_permissions,
        SessionPermission::view_only()
    );

    let core_ident = assist_module.local_identity().expect("core assist ident");
    assert_eq!(core_ident.nine_digit_code.len(), 9);
    assert!(core_ident
        .nine_digit_code
        .bytes()
        .all(|b| b.is_ascii_digit()));
    let core_ticket = assist_module
        .create_ticket(None, Some(300))
        .expect("core assist ticket");
    assert_eq!(
        core_ticket.allowed_permissions,
        SessionPermission::view_only()
    );

    // 2. Redeem without SPKI MUST fail closed on both Server and AssistModule.
    let server_missing_spki = http
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: server_ticket.nine_digit_code.clone(),
            temp_code: server_ticket.temp_code.clone(),
            controller_device_id: helper_id.device_id.clone(),
            controller_spki_sha256: "   ".to_string(),
            controller_name: "Bob Helper".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(server_missing_spki.status(), StatusCode::BAD_REQUEST);
    assert!(assist_module
        .redeem_ticket(&core_ticket.nine_digit_code, &core_ticket.temp_code, "")
        .is_err());

    // 3. Cross-account helper Bob redeems the temporary ticket with controller SPKI -> SPKI-bound SessionGrant.
    let formatted_server_code =
        format_nine_digit_code(&server_ticket.nine_digit_code).expect("format 9-digit");
    let server_redeemed: AssistRedeemResponse = http
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: formatted_server_code,
            temp_code: server_ticket.temp_code.to_ascii_lowercase(),
            controller_device_id: helper_id.device_id.clone(),
            controller_spki_sha256: helper_id.spki_sha256.clone(),
            controller_name: "Bob Helper".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(server_redeemed.assist_id, server_ticket.assist_id);
    assert_eq!(server_redeemed.target_device_id, host_id.device_id);
    assert_eq!(
        server_redeemed.target_spki_sha256.as_deref(),
        Some(host_id.spki_sha256.as_str())
    );
    assert_eq!(
        server_redeemed.grant.controller_spki_sha256.as_deref(),
        Some(helper_id.spki_sha256.as_str())
    );
    assert_eq!(
        server_redeemed.grant.allowed_permissions,
        SessionPermission::view_only()
    );
    assert!(!server_redeemed.grant.revoked);

    // Replay redemption MUST be strictly rejected on Server (409 Conflict).
    for replay_spki in [&helper_id.spki_sha256, &impostor_id.spki_sha256] {
        let replay = http
            .post(format!("{http_base}/api/v1/assist/redeem"))
            .bearer_auth(&bob.access_token)
            .json(&AssistRedeemRequest {
                nine_digit_code: server_ticket.nine_digit_code.clone(),
                temp_code: server_ticket.temp_code.clone(),
                controller_device_id: helper_id.device_id.clone(),
                controller_spki_sha256: replay_spki.clone(),
                controller_name: "Replay Attempt".to_string(),
            })
            .send()
            .await
            .unwrap();
        assert_eq!(
            replay.status(),
            StatusCode::CONFLICT,
            "replayed assist redeem must be rejected with 409 Conflict"
        );
    }

    // Track active assist session in host AssistModule and confirm Core single-use replay rejection.
    let core_redeemed = assist_module
        .redeem_request(&AssistRedeemRequest {
            nine_digit_code: format_nine_digit_code(&core_ticket.nine_digit_code).unwrap(),
            temp_code: core_ticket.temp_code.clone(),
            controller_device_id: helper_id.device_id.clone(),
            controller_spki_sha256: helper_id.spki_sha256.clone(),
            controller_name: "Bob Helper".to_string(),
        })
        .expect("core redeem");
    assert!(assist_module.is_session_active(core_redeemed.grant.session_id));
    assert!(matches!(
        assist_module.redeem_ticket(
            &core_ticket.nine_digit_code,
            &core_ticket.temp_code,
            &helper_id.spki_sha256
        ),
        Err(FoundationError::Unauthorized(_))
    ));

    // 4. Wrong-SPKI consumption attempt against linkpulse-server MUST fail (403 Forbidden) without
    //    consuming the legitimate SPKI-bound SessionGrant.
    let wrong_spki_consume = http
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            server_redeemed.grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: server_redeemed.grant.token.clone(),
            controller_spki_sha256: Some(impostor_id.spki_sha256.clone()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_spki_consume.status(), StatusCode::FORBIDDEN);

    // 5. Real BusClient connects to BusServer over TLS 1.3 + HTTP/2 mTLS and presents the
    //    server-issued SessionGrant token -> ControlServerGrantVerifier consumes it on linkpulse-server!
    let route = loopback_lan_route(bus_handle.local_addr());
    let (bus_client, control_stream) = connect_and_verify_control_mtls(
        &route,
        &helper_id,
        &host_id.spki_sha256,
        &host_id.device_id,
        server_redeemed.grant.session_id,
        Some(server_redeemed.grant.token.clone()),
        SessionPermission {
            view: true,
            input: true,
            tools: ToolPermission::all_enabled(),
        },
        SessionPermission::view_only(),
    )
    .await;

    // Ungranted business stream (Terminal) MUST be rejected because grant capped session to view_only.
    let denied_terminal = bus_client.open_stream(BusStreamKind::Terminal).await;
    assert!(
        matches!(denied_terminal, Err(FoundationError::Unauthorized(_))),
        "Terminal must be denied under view_only assist grant, got {denied_terminal:?}"
    );
    assert_eq!(terminal_invocations.load(Ordering::SeqCst), 0);

    // Open Events stream and verify real live broadcast on the authorized assist session.
    let mut events_stream = bus_client
        .open_stream(BusStreamKind::Events)
        .await
        .expect("open Events stream on active assist session");
    bus_handle
        .broadcast_event(
            server_redeemed.grant.session_id,
            BusEventMessage::Notice {
                level: "info".to_string(),
                message: "assist-live".to_string(),
            },
        )
        .await
        .expect("broadcast live event");
    let live_ev = tokio::time::timeout(StdDuration::from_secs(2), events_stream.recv())
        .await
        .expect("events recv timeout")
        .expect("events frame");
    assert_eq!(
        live_ev,
        BusFrame::Events(BusEventMessage::Notice {
            level: "info".to_string(),
            message: "assist-live".to_string(),
        })
    );

    // Second consumption of the already-consumed SessionGrant on linkpulse-server MUST fail (401).
    let second_consume = http
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            server_redeemed.grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: server_redeemed.grant.token.clone(),
            controller_spki_sha256: Some(helper_id.spki_sha256.clone()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(
        second_consume.status(),
        StatusCode::UNAUTHORIZED,
        "already-consumed assist grant must reject second consumption"
    );

    // 6. Server-side manual revoke of a redeemed-but-unconsumed assist ticket MUST reject consume (403).
    let ticket_for_revoke: AssistCodeTicket = http
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some(host_id.device_id.clone()),
            ttl_secs: Some(120),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let redeemed_for_revoke: AssistRedeemResponse = http
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: ticket_for_revoke.nine_digit_code.clone(),
            temp_code: ticket_for_revoke.temp_code.clone(),
            controller_device_id: helper_id.device_id.clone(),
            controller_spki_sha256: helper_id.spki_sha256.clone(),
            controller_name: "Bob Helper".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Cross-account helper Bob CANNOT revoke Alice's assist ticket (404 NotFound).
    let cross_revoke = http
        .post(format!(
            "{http_base}/api/v1/assist/tickets/{}/revoke",
            ticket_for_revoke.assist_id
        ))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(cross_revoke.status(), StatusCode::NOT_FOUND);

    // Owner Alice revokes the server assist ticket -> linked SessionGrant is revoked immediately.
    let revoke_resp: RevokeAssistTicketResponse = http
        .post(format!(
            "{http_base}/api/v1/assist/tickets/{}/revoke",
            ticket_for_revoke.assist_id
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(revoke_resp.revoked);
    assert_eq!(revoke_resp.state, AssistSessionState::Revoked);
    assert_eq!(
        revoke_resp.grant_session_id,
        Some(redeemed_for_revoke.grant.session_id)
    );
    assert!(revoke_resp.grant_revoked);

    // Consuming the revoked grant MUST fail with 403 Forbidden on Control Server AND be rejected
    // by DefaultSessionAuthority + ControlServerGrantVerifier on the host.
    let consume_after_revoke = http
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            redeemed_for_revoke.grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: redeemed_for_revoke.grant.token.clone(),
            controller_spki_sha256: Some(helper_id.spki_sha256.clone()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(consume_after_revoke.status(), StatusCode::FORBIDDEN);
    assert!(matches!(
        authority
            .authorize(SessionAuthRequest {
                session_id: redeemed_for_revoke.grant.session_id,
                controller_device_id: helper_id.device_id.clone(),
                controller_spki_sha256: helper_id.spki_sha256.clone(),
                target_device_id: host_id.device_id.clone(),
                requested_permissions: SessionPermission::view_only(),
                grant: None,
                grant_token: Some(redeemed_for_revoke.grant.token.clone()),
                account_assertion: None,
                now: Utc::now(),
            })
            .await,
        Err(FoundationError::Unauthorized(_))
    ));

    // 7. Manual revoke on host AssistModule cascades via session-scoped revoke_session + media
    //    callback to DefaultSessionAuthority + BusServer, IMMEDIATELY kicking the live temporary
    //    assist BusClient session for `core_redeemed.grant.session_id`!
    authority.register_grant(core_redeemed.grant.clone());
    let (core_bus_client, mut core_control_stream) = connect_and_verify_control_mtls(
        &route,
        &helper_id,
        &host_id.spki_sha256,
        &host_id.device_id,
        core_redeemed.grant.session_id,
        Some(core_redeemed.grant.token.clone()),
        SessionPermission::control_only(),
        SessionPermission::view_only(),
    )
    .await;
    let mut core_events_stream = core_bus_client
        .open_stream(BusStreamKind::Events)
        .await
        .expect("open Events stream on core assist session");

    let host_rev_ev = assist_module
        .revoke_ticket_with_reason(core_ticket.assist_id, "host_user_manual_revoke")
        .await
        .expect("manual revoke on AssistModule");
    assert_eq!(host_rev_ev.state, AssistSessionState::Revoked);
    assert_eq!(host_rev_ev.session_id, Some(core_redeemed.grant.session_id));
    assert_eq!(
        host_rev_ev.controller_spki_sha256.as_deref(),
        Some(helper_id.spki_sha256.as_str())
    );
    let broadcast_ev = assist_rev_rx.try_recv().expect("revocation broadcast");
    assert_eq!(broadcast_ev.assist_id, core_ticket.assist_id);
    assert_eq!(
        *manual_media_revocations.lock().unwrap(),
        vec![(
            core_redeemed.grant.session_id,
            helper_id.spki_sha256.clone(),
            "host_user_manual_revoke".to_string()
        )]
    );

    // Active Events stream for the revoked temporary assist session MUST terminate promptly.
    let kicked_ev = tokio::time::timeout(StdDuration::from_secs(2), core_events_stream.recv())
        .await
        .expect("live Events stream must close promptly on manual revoke");
    assert!(
        kicked_ev.is_none(),
        "expected Events stream EOF after revocation kick, got {kicked_ev:?}"
    );

    // Active Control stream for the revoked temporary assist session MUST fail promptly on Ping.
    let kicked_ping = tokio::time::timeout(
        StdDuration::from_secs(2),
        core_bus_client.ping(&mut core_control_stream, 2),
    )
    .await
    .expect("Control ping after revoke must not hang");
    assert!(
        kicked_ping.is_err(),
        "Control stream must be terminated on manual revoke"
    );

    // Direct SessionAuthority::authorize for the revoked temporary assist session_id MUST return Revoked.
    assert!(matches!(
        authority
            .authorize(SessionAuthRequest {
                session_id: core_redeemed.grant.session_id,
                controller_device_id: helper_id.device_id.clone(),
                controller_spki_sha256: helper_id.spki_sha256.clone(),
                target_device_id: host_id.device_id.clone(),
                requested_permissions: SessionPermission::view_only(),
                grant: None,
                grant_token: None,
                account_assertion: None,
                now: Utc::now(),
            })
            .await,
        Err(FoundationError::Revoked(_))
    ));

    drop(events_stream);
    drop(control_stream);
    drop(bus_client);
    bus_handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_assist_auto_expiry_reaper_revokes_authority_and_kicks_live_bus_session() {
    // 1. Server-side short-lived assist ticket & SessionGrant expiry (1s TTL).
    let (http_base, ws_base) = spawn_control_server(1).await;
    let http = local_http_client();

    let alice = register_user(&http, &http_base, "p4-exp-alice@example.com", "Alice").await;
    let bob = register_user(&http, &http_base, "p4-exp-bob@example.com", "Bob").await;

    let host_id =
        generate_self_signed_identity("host-assist-expiry", &["localhost", "127.0.0.1"]).unwrap();
    let helper_id =
        generate_self_signed_identity("ctrl-helper-expiry", &["localhost", "127.0.0.1"]).unwrap();

    let host_dir = TempDirGuard::new("lp-e2e-assist-expiry");
    let trust_store = Arc::new(TrustStore::open(host_dir.path()).expect("open trust store"));
    seed_trusted_controller(
        &trust_store,
        &helper_id,
        LinkPulsePermission::full_control(),
        ToolPermission::none(),
    );

    let authority = Arc::new(DefaultSessionAuthority::new(
        &host_id.device_id,
        Arc::clone(&trust_store),
    ));
    let bus_handle = start_real_bus_server(
        host_id.clone(),
        Arc::clone(&authority) as Arc<dyn SessionAuthority>,
        None,
        None,
    )
    .await;

    let _ws_alice = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_host_device(
            &host_id.device_id,
            "Alice Expiry Host",
            bus_handle.local_addr().port(),
        ),
    )
    .await;

    // Server ticket A: expires before redemption (ttl_secs = 1) -> 410 Gone.
    let unredeemed_short: AssistCodeTicket = http
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some(host_id.device_id.clone()),
            spki_sha256: Some(host_id.spki_sha256.clone()),
            ttl_secs: Some(1),
            max_duration_secs: Some(1),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // Server ticket B: redeemed immediately with max_duration_secs = 1 -> grant expires after 1s.
    let redeemed_short_ticket: AssistCodeTicket = http
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some(host_id.device_id.clone()),
            spki_sha256: Some(host_id.spki_sha256.clone()),
            ttl_secs: Some(30),
            max_duration_secs: Some(1),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let redeemed_short: AssistRedeemResponse = http
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: redeemed_short_ticket.nine_digit_code,
            temp_code: redeemed_short_ticket.temp_code,
            controller_device_id: helper_id.device_id.clone(),
            controller_spki_sha256: helper_id.spki_sha256.clone(),
            controller_name: "Bob Expiry".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    // 2. Host AssistModule + background expiry reaper wired to DefaultSessionAuthority + BusServer
    //    + media-session revocation callback.
    let expiry_media_revocations: Arc<Mutex<Vec<(Uuid, String, String)>>> =
        Arc::new(Mutex::new(Vec::new()));
    let expiry_media_cb = Arc::clone(&expiry_media_revocations);
    let assist_module = Arc::new(
        AssistModule::new(host_dir.path(), &host_id.device_id, &host_id.spki_sha256)
            .expect("init AssistModule")
            .with_session_authority(Arc::clone(&authority) as Arc<dyn SessionAuthority>)
            .with_media_revocation_callback(move |sid, spki, reason| {
                expiry_media_cb
                    .lock()
                    .unwrap()
                    .push((sid, spki.to_string(), reason.to_string()));
            }),
    );
    let mut rev_rx = assist_module.subscribe_revocations();
    let reaper = assist_module.spawn_expiry_reaper(StdDuration::from_millis(50));

    let live_ticket = assist_module
        .create_ticket(Some(SessionPermission::view_only()), Some(2))
        .expect("create 2s live assist ticket");
    let live_redeemed = assist_module
        .redeem_ticket(
            &live_ticket.nine_digit_code,
            &live_ticket.temp_code,
            &helper_id.spki_sha256,
        )
        .expect("redeem 1s live assist ticket");
    // Single-use replay rejected immediately.
    assert!(matches!(
        assist_module.redeem_ticket(
            &live_ticket.nine_digit_code,
            &live_ticket.temp_code,
            &helper_id.spki_sha256
        ),
        Err(FoundationError::Unauthorized(_))
    ));

    // Register the SPKI-bound SessionGrant with DefaultSessionAuthority so BusServer consumes it once.
    authority.register_grant(live_redeemed.grant.clone());

    let route = loopback_lan_route(bus_handle.local_addr());
    let (bus_client, mut control_stream) = connect_and_verify_control_mtls(
        &route,
        &helper_id,
        &host_id.spki_sha256,
        &host_id.device_id,
        live_redeemed.grant.session_id,
        Some(live_redeemed.grant.token.clone()),
        SessionPermission::control_only(),
        SessionPermission::view_only(),
    )
    .await;

    // Second attempt to consume the same single-use grant token over Control MUST be denied.
    let second_auth = bus_client
        .authorize_session(
            &mut control_stream,
            live_redeemed.grant.session_id,
            Some(live_redeemed.grant.token.clone()),
            SessionPermission::view_only(),
        )
        .await
        .expect("receive AuthorizeResult for replayed grant token");
    assert!(
        matches!(
            second_auth,
            ControlMessage::AuthorizeResult { allowed: false, .. }
        ),
        "replayed single-use grant token must be denied, got {second_auth:?}"
    );

    // Re-authorize cleanly without grant_token before expiry so session stays authorized & active,
    // and open an Events stream to observe the immediate expiry kick.
    let ok_reauth = bus_client
        .authorize_session(
            &mut control_stream,
            live_redeemed.grant.session_id,
            None,
            SessionPermission::view_only(),
        )
        .await
        .expect("re-auth active session before expiry");
    assert_eq!(
        ok_reauth,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: SessionPermission::view_only(),
            reason: None,
        }
    );

    let mut events_stream = bus_client
        .open_stream(BusStreamKind::Events)
        .await
        .expect("open Events stream");
    bus_handle
        .broadcast_event(
            live_redeemed.grant.session_id,
            BusEventMessage::Notice {
                level: "info".to_string(),
                message: "pre-expiry-ok".to_string(),
            },
        )
        .await
        .expect("broadcast pre-expiry notice");
    let pre_ev = tokio::time::timeout(StdDuration::from_secs(2), events_stream.recv())
        .await
        .expect("pre-expiry recv timeout")
        .expect("pre-expiry frame");
    assert!(matches!(pre_ev, BusFrame::Events(_)));

    // 3. Wait for automatic background expiry reaper (NO manual revoke call!).
    let exp_ev: AssistRevocationEvent =
        tokio::time::timeout(StdDuration::from_secs(6), rev_rx.recv())
            .await
            .expect("background expiry reaper timed out")
            .expect("expiry broadcast event");
    assert_eq!(exp_ev.assist_id, live_ticket.assist_id);
    assert_eq!(exp_ev.session_id, Some(live_redeemed.grant.session_id));
    assert_eq!(
        exp_ev.controller_spki_sha256.as_deref(),
        Some(helper_id.spki_sha256.as_str())
    );
    assert_eq!(exp_ev.state, AssistSessionState::Expired);
    assert!(!assist_module.is_session_active(live_redeemed.grant.session_id));
    assert_eq!(
        assist_module.ticket_state(live_ticket.assist_id),
        Some(AssistSessionState::Expired)
    );

    // Live BusClient Events & Control streams MUST be kicked immediately by BusServer, and
    // the media-session revocation callback MUST have fired for this expired assist session!
    assert_eq!(
        *expiry_media_revocations.lock().unwrap(),
        vec![(
            live_redeemed.grant.session_id,
            helper_id.spki_sha256.clone(),
            "assist_session_expired".to_string()
        )]
    );

    let kicked_ev = tokio::time::timeout(StdDuration::from_secs(2), events_stream.recv())
        .await
        .expect("Events stream must terminate on auto-expiry");
    assert!(kicked_ev.is_none());

    let kicked_ping =
        tokio::time::timeout(StdDuration::from_secs(2), bus_client.ping(&mut control_stream, 99))
            .await
            .expect("Control ping after auto-expiry must not hang");
    assert!(kicked_ping.is_err());

    // Re-authorizing the expired temporary assist session_id MUST fail with Revoked!
    assert!(matches!(
        authority
            .authorize(SessionAuthRequest {
                session_id: live_redeemed.grant.session_id,
                controller_device_id: helper_id.device_id.clone(),
                controller_spki_sha256: helper_id.spki_sha256.clone(),
                target_device_id: host_id.device_id.clone(),
                requested_permissions: SessionPermission::view_only(),
                grant: None,
                grant_token: None,
                account_assertion: None,
                now: Utc::now(),
            })
            .await,
        Err(FoundationError::Revoked(_))
    ));

    // Attempting to reuse the expired temporary assist session_id on a new BusClient MUST be rejected.
    let reconnect_cli = BusClient::connect_pinned(&route, &helper_id, &host_id.spki_sha256)
        .await
        .expect("reconnect TCP/TLS");
    match reconnect_cli.open_stream(BusStreamKind::Control).await {
        Err(FoundationError::Revoked(_)) => {}
        Ok(mut re_ctrl) => {
            let reauth = reconnect_cli
                .authorize_session(
                    &mut re_ctrl,
                    live_redeemed.grant.session_id,
                    None,
                    SessionPermission::view_only(),
                )
                .await;
            assert!(
                matches!(
                    reauth,
                    Err(_) | Ok(ControlMessage::AuthorizeResult { allowed: false, .. })
                ),
                "re-authorizing expired temporary assist session_id must be rejected, got {reauth:?}"
            );
        }
        Err(other) => panic!("unexpected error reopening Control after expiry: {other:?}"),
    }

    // Also verify server-side expired ticket redemption (410 Gone) and expired grant consumption (401).
    let expired_redeem = http
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: unredeemed_short.nine_digit_code,
            temp_code: unredeemed_short.temp_code,
            controller_device_id: helper_id.device_id.clone(),
            controller_spki_sha256: helper_id.spki_sha256.clone(),
            controller_name: "Bob Late".to_string(),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(expired_redeem.status(), StatusCode::GONE);

    let expired_consume = http
        .post(format!(
            "{http_base}/api/v1/sessions/{}/consume",
            redeemed_short.grant.session_id
        ))
        .bearer_auth(&alice.access_token)
        .json(&ConsumeSessionRequest {
            token: redeemed_short.grant.token,
            controller_spki_sha256: Some(helper_id.spki_sha256.clone()),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(expired_consume.status(), StatusCode::UNAUTHORIZED);

    reaper.stop().await;
    bus_handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_cross_account_favorites_and_device_remarks_strict_isolation() {
    let (http_base, ws_base) = spawn_control_server(300).await;
    let http = local_http_client();

    // Unauthenticated endpoints MUST fail with 401 Unauthorized.
    assert_eq!(
        http.get(format!("{http_base}/api/v1/favorites"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        http.get(format!("{http_base}/api/v1/devices/remarks"))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        http.put(format!("{http_base}/api/v1/devices/dev-alice-rig/remark"))
            .json(&DeviceRemarkRequest {
                remark: "unauth".to_string(),
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    let alice = register_user(&http, &http_base, "iso-alice@example.com", "Alice").await;
    let bob = register_user(&http, &http_base, "iso-bob@example.com", "Bob").await;

    let _ws_alice = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_host_device("dev-alice-rig", "Alice Workstation", 48191),
    )
    .await;
    let _ws_bob = register_device_via_ws(
        &ws_base,
        &bob.access_token,
        sample_host_device("dev-bob-book", "Bob MacBook", 48191),
    )
    .await;

    let spki_a = "spki-1111111111111111111111111111111111111111111111111111111111111111";
    let spki_b = "spki-2222222222222222222222222222222222222222222222222222222222222222";

    // 1. Account A (Alice) adds two favorites, including one device_id later also used by Bob.
    let alice_fav_only: PartnerFavorite = http
        .post(format!("{http_base}/api/v1/favorites"))
        .bearer_auth(&alice.access_token)
        .json(&UpsertFavoriteRequest {
            device_id: "partner-alice-only".to_string(),
            nine_digit_code: Some("641 730 578".to_string()),
            name: "Alice Studio Partner".to_string(),
            remark: Some("Alice 专属剪辑机".to_string()),
            os: DeviceOs::Macos,
            spki_sha256: Some(spki_a.to_string()),
            added_at: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_fav_only.nine_digit_code.as_deref(), Some("641730578"));

    http.post(format!("{http_base}/api/v1/favorites"))
        .bearer_auth(&alice.access_token)
        .json(&UpsertFavoriteRequest {
            device_id: "partner-shared-id".to_string(),
            nine_digit_code: Some("555 666 777".to_string()),
            name: "Alice View of Shared".to_string(),
            remark: Some("Alice 备注".to_string()),
            os: DeviceOs::Windows,
            spki_sha256: Some(spki_a.to_string()),
            added_at: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    // 2. Account B (Bob) CANNOT read or delete Account A's favorites.
    let bob_favs_initial: Vec<PartnerFavorite> = http
        .get(format!("{http_base}/api/v1/favorites"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        bob_favs_initial.is_empty(),
        "Account B must not read Account A's favorites"
    );

    let bob_del_alice_fav = http
        .delete(format!("{http_base}/api/v1/favorites/partner-alice-only"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(bob_del_alice_fav.status(), StatusCode::NOT_FOUND);

    // 3. Account B writes its own favorites (including colliding device_id `partner-shared-id`).
    //    Account A's entries MUST remain untouched and invisible to Account B.
    http.post(format!("{http_base}/api/v1/favorites"))
        .bearer_auth(&bob.access_token)
        .json(&UpsertFavoriteRequest {
            device_id: "partner-shared-id".to_string(),
            nine_digit_code: Some("888 999 111".to_string()),
            name: "Bob View of Shared".to_string(),
            remark: Some("Bob 备注".to_string()),
            os: DeviceOs::Windows,
            spki_sha256: Some(spki_b.to_string()),
            added_at: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    http.post(format!("{http_base}/api/v1/favorites"))
        .bearer_auth(&bob.access_token)
        .json(&UpsertFavoriteRequest {
            device_id: "partner-bob-only".to_string(),
            nine_digit_code: Some("123 456 789".to_string()),
            name: "Bob Only Node".to_string(),
            remark: None,
            os: DeviceOs::Macos,
            spki_sha256: Some(spki_b.to_string()),
            added_at: None,
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let alice_favs: Vec<PartnerFavorite> = http
        .get(format!("{http_base}/api/v1/favorites"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_favs.len(), 2);
    assert!(alice_favs.iter().all(|f| f.device_id != "partner-bob-only"));
    let alice_shared = alice_favs
        .iter()
        .find(|f| f.device_id == "partner-shared-id")
        .expect("Alice's shared favorite intact");
    assert_eq!(alice_shared.name, "Alice View of Shared");
    assert_eq!(alice_shared.remark.as_deref(), Some("Alice 备注"));

    // Account A CANNOT delete Account B's favorite.
    assert_eq!(
        http.delete(format!("{http_base}/api/v1/favorites/partner-bob-only"))
            .bearer_auth(&alice.access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // 4. Device remarks cross-account isolation (read, write, overwrite, delete).
    let alice_dev_rem: DeviceRemarkRecord = http
        .put(format!("{http_base}/api/v1/devices/dev-alice-rig/remark"))
        .bearer_auth(&alice.access_token)
        .json(&DeviceRemarkRequest {
            remark: "Alice 主力工作站".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_dev_rem.remark, "Alice 主力工作站");

    http.put(format!(
        "{http_base}/api/v1/devices/partner-alice-only/remark"
    ))
    .bearer_auth(&alice.access_token)
    .json(&DeviceRemarkRequest {
        remark: "Alice 合作方备注".to_string(),
    })
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();

    // Account B CANNOT read, overwrite, or delete Account A's device/partner remarks!
    let bob_remarks_before: BTreeMap<String, String> = http
        .get(format!("{http_base}/api/v1/devices/remarks"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        bob_remarks_before.is_empty(),
        "Account B must not read Account A's device remarks"
    );

    assert_eq!(
        http.put(format!("{http_base}/api/v1/devices/dev-alice-rig/remark"))
            .bearer_auth(&bob.access_token)
            .json(&DeviceRemarkRequest {
                remark: "Bob 越权篡改".to_string(),
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        http.put(format!(
            "{http_base}/api/v1/devices/partner-alice-only/remark"
        ))
        .bearer_auth(&bob.access_token)
        .json(&DeviceRemarkRequest {
            remark: "Bob 越权篡改收藏".to_string(),
        })
        .send()
        .await
        .unwrap()
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        http.delete(format!("{http_base}/api/v1/devices/dev-alice-rig/remark"))
            .bearer_auth(&bob.access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    // Account B sets its own device remark; Account A CANNOT read, overwrite, or delete it.
    http.put(format!("{http_base}/api/v1/devices/dev-bob-book/remark"))
        .bearer_auth(&bob.access_token)
        .json(&DeviceRemarkRequest {
            remark: "Bob 随身本".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let alice_remarks: BTreeMap<String, String> = http
        .get(format!("{http_base}/api/v1/devices/remarks"))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(alice_remarks.len(), 2);
    assert_eq!(
        alice_remarks.get("dev-alice-rig").map(String::as_str),
        Some("Alice 主力工作站")
    );
    assert_eq!(
        alice_remarks.get("partner-alice-only").map(String::as_str),
        Some("Alice 合作方备注")
    );
    assert!(!alice_remarks.contains_key("dev-bob-book"));

    assert_eq!(
        http.put(format!("{http_base}/api/v1/devices/dev-bob-book/remark"))
            .bearer_auth(&alice.access_token)
            .json(&DeviceRemarkRequest {
                remark: "Alice 越权写入".to_string(),
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        http.delete(format!("{http_base}/api/v1/devices/dev-bob-book/remark"))
            .bearer_auth(&alice.access_token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );

    let bob_remarks_after: BTreeMap<String, String> = http
        .get(format!("{http_base}/api/v1/devices/remarks"))
        .bearer_auth(&bob.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(bob_remarks_after.len(), 1);
    assert_eq!(
        bob_remarks_after.get("dev-bob-book").map(String::as_str),
        Some("Bob 随身本")
    );

    // 5. Verify isolated local AssistModule persistence per account workspace matches server state.
    let dir_a = TempDirGuard::new("lp-e2e-acct-a");
    let dir_b = TempDirGuard::new("lp-e2e-acct-b");
    {
        let mod_a = AssistModule::new(dir_a.path(), "dev-alice-rig", spki_a).unwrap();
        let mod_b = AssistModule::new(dir_b.path(), "dev-bob-book", spki_b).unwrap();
        mod_a.upsert_favorite(alice_fav_only.clone()).unwrap();
        mod_a
            .set_remark("dev-alice-rig", "Alice 主力工作站")
            .unwrap();
        mod_b.set_remark("dev-bob-book", "Bob 随身本").unwrap();

        assert!(mod_b.list_favorites().unwrap().is_empty());
        assert_eq!(mod_b.get_remark("dev-alice-rig").unwrap(), None);
        assert_eq!(mod_a.get_remark("dev-bob-book").unwrap(), None);
    }
    let reopened_a = AssistModule::new(dir_a.path(), "dev-alice-rig", spki_a).unwrap();
    let reopened_b = AssistModule::new(dir_b.path(), "dev-bob-book", spki_b).unwrap();
    assert_eq!(reopened_a.list_favorites().unwrap().len(), 1);
    assert_eq!(
        reopened_a.get_remark("dev-alice-rig").unwrap().as_deref(),
        Some("Alice 主力工作站")
    );
    assert!(reopened_b.list_favorites().unwrap().is_empty());
    assert_eq!(
        reopened_b.get_remark("dev-bob-book").unwrap().as_deref(),
        Some("Bob 随身本")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_relay_ticket_bus_mtls_route_switching_spki_continuity_lease_drop_and_media_boundary() {
    let (http_base, ws_base) = spawn_control_server(300).await;
    let http = local_http_client();

    let alice = register_user(&http, &http_base, "p4-rt-alice@example.com", "Alice").await;
    let bob = register_user(&http, &http_base, "p4-rt-bob@example.com", "Bob").await;

    let host_id =
        generate_self_signed_identity("host-relay-e2e", &["localhost", "127.0.0.1"]).unwrap();
    let impostor_host_id =
        generate_self_signed_identity("host-relay-impostor", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-relay-e2e", &["localhost", "127.0.0.1"]).unwrap();
    let rogue_client_id =
        generate_self_signed_identity("ctrl-relay-rogue", &["localhost", "127.0.0.1"]).unwrap();

    // Real `:48191` BusServer enforcing TLS 1.3 + ALPN h2 + strict mTLS client SPKI allowlist.
    let host_dir = TempDirGuard::new("lp-e2e-relay-host");
    let trust_store = Arc::new(TrustStore::open(host_dir.path()).expect("open trust store"));
    seed_trusted_controller(
        &trust_store,
        &client_id,
        LinkPulsePermission::full_control(),
        ToolPermission::none(),
    );
    let authority = Arc::new(DefaultSessionAuthority::new(
        &host_id.device_id,
        Arc::clone(&trust_store),
    ));
    let bus_handle = start_real_bus_server(
        host_id.clone(),
        Arc::clone(&authority) as Arc<dyn SessionAuthority>,
        Some(vec![client_id.spki_sha256.clone()]),
        None,
    )
    .await;
    let bus_port = bus_handle.local_addr().port();

    // Register Alice's host device over WS signaling on linkpulse-server.
    let _ws_alice = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_host_device(&host_id.device_id, "Alice Relay Host", bus_port),
    )
    .await;

    // Report candidates (including poisoned Clash 198.18.x.x + Tailscale 100.64.x.x + LAN) to
    // linkpulse-server and verify server strips Clash fake-IP while preserving 100.64.x.x.
    let reported_cands: RelayCandidatesResponse = http
        .post(format!("{http_base}/api/v1/relay/candidates"))
        .bearer_auth(&alice.access_token)
        .json(&ReportRelayCandidatesRequest {
            device_id: host_id.device_id.clone(),
            candidates: vec![
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "198.18.0.12:48189".to_string(),
                    priority: 500,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::P2pVirtual,
                    addr: "100.64.42.88:48189".to_string(),
                    priority: 85,
                },
                ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: format!("127.0.0.1:{bus_port}"),
                    priority: 100,
                },
            ],
            ttl_secs: Some(300),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(reported_cands.candidates.len(), 2);
    assert!(reported_cands
        .candidates
        .iter()
        .all(|c| !c.addr.starts_with("198.18.")));
    assert!(reported_cands
        .candidates
        .iter()
        .any(|c| c.candidate_type == CandidateType::P2pVirtual && c.addr == "100.64.42.88:48189"));

    let fetched_cands: RelayCandidatesResponse = http
        .get(format!(
            "{http_base}/api/v1/relay/candidates/{}",
            host_id.device_id
        ))
        .bearer_auth(&alice.access_token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(fetched_cands.candidates, reported_cands.candidates);

    // Real local `lprelay://` server backed by live `linkpulse-server` `/api/v1/relay/ticket/verify`.
    let relay_srv = ServerVerifiedLpRelayServer::start(
        http_base.clone(),
        alice.access_token.clone(),
        bus_handle.local_addr(),
    )
    .await;

    // Create a real persisted SPKI-bound SessionGrant via ControlClient (`POST /api/v1/sessions`)
    // so `/api/v1/relay/ticket` & `/api/v1/relay/ticket/verify` validate a genuine grant binding.
    let alice_control_client = ControlClient::new(&http_base).expect("alice control client");
    let alice_grant = alice_control_client
        .create_session(
            &alice.access_token,
            &SessionRequest {
                target_device_id: host_id.device_id.clone(),
                quality: QualityPreset::Balanced,
                view_only: false,
                virtual_display: false,
                client_width: 1920,
                client_height: 1080,
                client_fps: 60,
                client_cert_pem: None,
                client_unique_id: None,
                client_name: Some("Alice Relay Controller".to_string()),
                controller_spki_sha256: Some(client_id.spki_sha256.clone()),
                requested_permissions: Some(SessionPermission::control_only()),
            },
        )
        .await
        .expect("create persisted SPKI-bound SessionGrant for relay");
    let session_id = alice_grant.session_id;
    let ticket_provider = Arc::new(ControlServerRelayTicketProvider::new(
        http_base.clone(),
        alice.access_token.clone(),
        client_id.spki_sha256.clone(),
        session_id,
        &relay_srv,
    ));

    let transport = P2pRelayTransport::default()
        .with_trusted_server_url(http_base.clone())
        .with_ticket_provider(Arc::clone(&ticket_provider) as Arc<dyn RelayTicketProvider>)
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(client_id.spki_sha256.clone());

    // =========================================================================
    // Stage 1: LAN Direct (`RouteKind::LanDirect`, MTU 1392)
    // =========================================================================
    let mut lan_req = RouteRequest::new(&host_id.device_id, fetched_cands.candidates.clone());
    lan_req.lan_ctrl_port = bus_port;
    lan_req.expected_host_spki = Some(host_id.spki_sha256.clone());

    let lan_route = transport
        .prepare_route(&lan_req)
        .await
        .expect("prepare LAN direct route");
    assert_eq!(lan_route.kind, RouteKind::LanDirect);
    assert_eq!(lan_route.mtu_packet_size, 1392);
    assert_eq!(lan_route.transport_name, TRANSPORT_NAME_LAN_DIRECT);
    assert_eq!(check_media_reachability(&lan_route), Ok(()));

    let (cli_lan, _ctrl_lan) = connect_and_verify_control_mtls(
        &lan_route,
        &client_id,
        &host_id.spki_sha256,
        &host_id.device_id,
        Uuid::new_v4(),
        None,
        SessionPermission::control_only(),
        SessionPermission::control_only(),
    )
    .await;
    assert_eq!(cli_lan.server_spki_sha256, host_id.spki_sha256);

    // Wrong server SPKI MUST fail closed on LAN route (both prepare_route & BusClient).
    assert!(matches!(
        BusClient::connect_pinned(&lan_route, &client_id, impostor_host_id.spki_sha256.clone())
            .await,
        Err(FoundationError::Unauthorized(_))
    ));
    let mut bad_lan_req = lan_req.clone();
    bad_lan_req.expected_host_spki = Some(impostor_host_id.spki_sha256.clone());
    assert!(matches!(
        transport.prepare_route(&bad_lan_req).await,
        Err(TransportError::DialFailed(_))
    ));

    // =========================================================================
    // Stage 2: Virtual Mesh (`100.64.x.x` Tailscale CGNAT, `RouteKind::P2pTunnel`, MTU 1024)
    // =========================================================================
    // Stage 2a: Exact `100.64.x.x` virtual mesh candidate selected over Clash fake-IP & Relay,
    //           enforcing fixed SPKI pin and media reachability Ok(()).
    let mut mesh_100_64_req = RouteRequest::new(
        &host_id.device_id,
        vec![
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "198.18.0.1:48189".to_string(),
                priority: 400,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4, // 100.64.0.0/10 promoted to P2pVirtual
                addr: "100.64.42.88:48189".to_string(),
                priority: 85,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::Relay,
                addr: relay_srv.relay_url(),
                priority: 500,
            },
        ],
    );
    mesh_100_64_req.lan_ctrl_port = bus_port;
    mesh_100_64_req.expected_host_spki = Some(host_id.spki_sha256.clone());

    let mesh_100_64_route = transport
        .prepare_route(&mesh_100_64_req)
        .await
        .expect("prepare 100.64.x.x virtual mesh route");
    assert_eq!(mesh_100_64_route.kind, RouteKind::P2pTunnel);
    assert_eq!(mesh_100_64_route.dial_host, "100.64.42.88");
    assert_eq!(
        mesh_100_64_route.candidate.candidate_type,
        CandidateType::P2pVirtual
    );
    assert_eq!(mesh_100_64_route.mtu_packet_size, 1024);
    assert!(mesh_100_64_route.is_remote);
    assert_eq!(mesh_100_64_route.transport_name, TRANSPORT_NAME_P2P_VIRTUAL);
    assert_eq!(check_media_reachability(&mesh_100_64_route), Ok(()));

    // Wrong server SPKI MUST be rejected on 100.64.x.x virtual-mesh route switch.
    let mut bad_mesh_req = mesh_100_64_req.clone();
    bad_mesh_req.expected_host_spki = Some(impostor_host_id.spki_sha256.clone());
    assert!(matches!(
        transport.prepare_route(&bad_mesh_req).await,
        Err(TransportError::DialFailed(_))
    ));

    // Stage 2b: Dialable P2pVirtual route completes live TLS 1.3 + HTTP/2 mTLS Control with
    //           identical pinned SPKI.
    let mut dialable_mesh_req = RouteRequest::new(
        &host_id.device_id,
        vec![ConnectionCandidate {
            candidate_type: CandidateType::P2pVirtual,
            addr: format!("127.0.0.1:{bus_port}"),
            priority: 85,
        }],
    );
    dialable_mesh_req.lan_ctrl_port = bus_port;
    dialable_mesh_req.expected_host_spki = Some(host_id.spki_sha256.clone());

    let dialable_mesh_route = transport
        .prepare_route(&dialable_mesh_req)
        .await
        .expect("prepare dialable virtual mesh route");
    assert_eq!(dialable_mesh_route.kind, RouteKind::P2pTunnel);
    assert_eq!(dialable_mesh_route.mtu_packet_size, 1024);

    let (cli_mesh, _ctrl_mesh) = connect_and_verify_control_mtls(
        &dialable_mesh_route,
        &client_id,
        &host_id.spki_sha256,
        &host_id.device_id,
        Uuid::new_v4(),
        None,
        SessionPermission::control_only(),
        SessionPermission::control_only(),
    )
    .await;
    assert_eq!(cli_mesh.server_spki_sha256, host_id.spki_sha256);
    assert!(matches!(
        BusClient::connect_pinned(
            &dialable_mesh_route,
            &client_id,
            impostor_host_id.spki_sha256.clone()
        )
        .await,
        Err(FoundationError::Unauthorized(_))
    ));

    // =========================================================================
    // Stage 3: Pure Business Relay (`:48191` via linkpulse-server RelayTicket + RelayBusBridge)
    // =========================================================================
    let mut relay_req = RouteRequest::new(
        &host_id.device_id,
        vec![ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: "198.18.0.1:48189".to_string(),
            priority: 300,
        }],
    );
    relay_req.lan_ctrl_port = bus_port;
    relay_req.expected_host_spki = Some(host_id.spki_sha256.clone());

    let relay_route = transport
        .prepare_route(&relay_req)
        .await
        .expect("prepare Tier-3 Relay route via server-signed RelayTicket + RelayBusBridge");
    assert_eq!(relay_route.kind, RouteKind::Relay);
    assert_eq!(relay_route.dial_host, "127.0.0.1");
    assert_eq!(relay_route.stream_http_port, 0);
    assert_eq!(relay_route.stream_https_port, 0);
    assert_ne!(relay_route.lan_ctrl_port, 0);
    assert_ne!(
        relay_route.lan_ctrl_port, bus_port,
        "BusClient must connect through RelayBusBridge, not directly to BusServer"
    );
    assert_eq!(relay_route.mtu_packet_size, 1024);
    assert!(relay_route.is_remote);
    assert_eq!(relay_route.lease.label(), LEASE_LABEL_RELAY_BUS_BRIDGE);

    // Honest media boundary: pure Relay MUST explicitly return RelayBusinessOnly!
    assert_eq!(
        check_media_reachability(&relay_route),
        Err(MediaRouteUnreachableReason::RelayBusinessOnly)
    );
    assert_eq!(
        transport.check_media_reachability(&relay_route),
        Err(MediaRouteUnreachableReason::RelayBusinessOnly)
    );

    // Inspect the real server-signed RelayTicket and verify negative server tampering checks.
    let issued_ticket = ticket_provider
        .last_issued_ticket()
        .expect("server issued RelayTicket");
    assert_eq!(issued_ticket.relay_url, relay_srv.relay_url());
    assert!(issued_ticket.supports_business_bus);
    assert!(!issued_ticket.supports_media_direct);

    // Tampering supports_media_direct -> true rejected by linkpulse-server (403 Forbidden).
    let mut tampered_media = issued_ticket.clone();
    tampered_media.supports_media_direct = true;
    assert_eq!(
        http.post(format!("{http_base}/api/v1/relay/ticket/verify"))
            .bearer_auth(&alice.access_token)
            .json(&VerifyRelayTicketRequest {
                ticket: tampered_media,
                expected_controller_spki_sha256: Some(client_id.spki_sha256.clone()),
                expected_target_device_id: Some(host_id.device_id.clone()),
                expected_session_id: Some(session_id),
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Tampering signature token rejected by linkpulse-server (401 Unauthorized).
    let mut tampered_token = issued_ticket.clone();
    tampered_token.token.push('f');
    assert_eq!(
        http.post(format!("{http_base}/api/v1/relay/ticket/verify"))
            .bearer_auth(&alice.access_token)
            .json(&VerifyRelayTicketRequest {
                ticket: tampered_token,
                expected_controller_spki_sha256: Some(client_id.spki_sha256.clone()),
                expected_target_device_id: Some(host_id.device_id.clone()),
                expected_session_id: Some(session_id),
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // Mismatched expected controller SPKI rejected by linkpulse-server (403 Forbidden).
    assert_eq!(
        http.post(format!("{http_base}/api/v1/relay/ticket/verify"))
            .bearer_auth(&alice.access_token)
            .json(&VerifyRelayTicketRequest {
                ticket: issued_ticket.clone(),
                expected_controller_spki_sha256: Some(rogue_client_id.spki_sha256.clone()),
                expected_target_device_id: Some(host_id.device_id.clone()),
                expected_session_id: Some(session_id),
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Live TLS 1.3 + HTTP/2 mTLS Control through RelayBusBridge -> ServerVerifiedLpRelayServer -> BusServer!
    let bridge_addr: SocketAddr = format!("{}:{}", relay_route.dial_host, relay_route.lan_ctrl_port)
        .parse()
        .unwrap();
    let metrics = transport
        .last_relay_metrics()
        .expect("RelayBridgeMetrics recorded");
    assert_eq!(metrics.local_addr(), bridge_addr);
    assert!(!metrics.is_closed());

    let (cli_relay, mut ctrl_relay) = connect_and_verify_control_mtls(
        &relay_route,
        &client_id,
        &host_id.spki_sha256,
        &host_id.device_id,
        session_id,
        None,
        SessionPermission::control_only(),
        SessionPermission::control_only(),
    )
    .await;

    assert!(relay_srv.verified_handshakes() >= 1);
    assert!(metrics.total_connections() >= 1);
    assert!(metrics.active_connections() >= 1);
    assert!(metrics.bytes_client_to_upstream() > 0);
    assert!(metrics.bytes_upstream_to_client() > 0);

    // Strict SPKI identity continuity across LAN -> Virtual Mesh -> Relay!
    assert_eq!(cli_lan.server_spki_sha256, host_id.spki_sha256);
    assert_eq!(cli_lan.server_spki_sha256, cli_mesh.server_spki_sha256);
    assert_eq!(cli_mesh.server_spki_sha256, cli_relay.server_spki_sha256);

    // Wrong server SPKI MUST be rejected over Relay (both BusClient and prepare_route).
    assert!(matches!(
        BusClient::connect_pinned(&relay_route, &client_id, impostor_host_id.spki_sha256.clone())
            .await,
        Err(FoundationError::Unauthorized(_))
    ));
    let mut bad_relay_req = relay_req.clone();
    bad_relay_req.expected_host_spki = Some(impostor_host_id.spki_sha256.clone());
    assert!(matches!(
        transport.prepare_route(&bad_relay_req).await,
        Err(TransportError::DialFailed(_))
    ));

    // Untrusted mTLS client cert MUST be rejected by BusServer even over RelayBusBridge.
    let rogue_relay =
        BusClient::connect_pinned(&relay_route, &rogue_client_id, host_id.spki_sha256.clone())
            .await;
    if let Ok(rogue_cli) = rogue_relay {
        assert!(
            rogue_cli.open_stream(BusStreamKind::Control).await.is_err(),
            "untrusted client SPKI must fail TLS 1.3 mTLS verification over Relay"
        );
    }

    // Relay transport without pinned server SPKI MUST fail closed.
    let unpinned_transport = P2pRelayTransport::default()
        .with_ticket_provider(Arc::clone(&ticket_provider) as Arc<dyn RelayTicketProvider>);
    assert!(matches!(
        unpinned_transport
            .prepare_route(&RouteRequest::new(&host_id.device_id, vec![]))
            .await,
        Err(TransportError::DialFailed(_))
    ));

    // =========================================================================
    // Stage 4: RAII Drop immediately tears down RelayRouteLease & releases port
    // =========================================================================
    drop(relay_route);
    assert!(
        metrics.is_closed(),
        "RelayRouteLease::drop must synchronously mark bridge closed"
    );

    let ping_after_drop = tokio::time::timeout(
        StdDuration::from_secs(2),
        cli_relay.ping(&mut ctrl_relay, 99_999),
    )
    .await
    .expect("ping after lease drop must not hang");
    assert!(
        ping_after_drop.is_err(),
        "active BusClient over RelayBusBridge must fail immediately on route drop"
    );

    drop(ctrl_relay);
    drop(cli_relay);

    let mut port_released = false;
    for _ in 0..60 {
        let connect_failed = TcpStream::connect(bridge_addr).await.is_err();
        let active_zero = metrics.active_connections() == 0;
        if connect_failed && active_zero {
            if let Ok(rebound) = TcpListener::bind(bridge_addr).await {
                drop(rebound);
                port_released = true;
                break;
            }
        }
        tokio::time::sleep(StdDuration::from_millis(25)).await;
    }
    assert!(
        port_released,
        "RAII Drop must release RelayBusBridge listening port {bridge_addr} (stats={:?})",
        metrics.snapshot()
    );

    // =========================================================================
    // Stage 5: Cross-account Assist + Relay Ticket revocation linkage on Server
    // =========================================================================
    let assist_ticket: AssistCodeTicket = http
        .post(format!("{http_base}/api/v1/assist/tickets"))
        .bearer_auth(&alice.access_token)
        .json(&CreateAssistTicketRequest {
            device_id: Some(host_id.device_id.clone()),
            spki_sha256: Some(host_id.spki_sha256.clone()),
            ..Default::default()
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let assist_redeemed: AssistRedeemResponse = http
        .post(format!("{http_base}/api/v1/assist/redeem"))
        .bearer_auth(&bob.access_token)
        .json(&AssistRedeemRequest {
            nine_digit_code: assist_ticket.nine_digit_code,
            temp_code: assist_ticket.temp_code,
            controller_device_id: client_id.device_id.clone(),
            controller_spki_sha256: client_id.spki_sha256.clone(),
            controller_name: "Bob Cross-Account Relay Helper".to_string(),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let bob_provider = Arc::new(ControlServerRelayTicketProvider::new(
        http_base.clone(),
        bob.access_token.clone(),
        client_id.spki_sha256.clone(),
        assist_redeemed.grant.session_id,
        &relay_srv,
    ));
    let bob_transport = P2pRelayTransport::default()
        .with_trusted_server_url(http_base.clone())
        .with_ticket_provider(Arc::clone(&bob_provider) as Arc<dyn RelayTicketProvider>)
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(client_id.spki_sha256.clone());

    let bob_relay_route = bob_transport
        .prepare_route(&relay_req)
        .await
        .expect("cross-account Bob prepares Relay route using assist grant session_id");
    assert_eq!(
        check_media_reachability(&bob_relay_route),
        Err(MediaRouteUnreachableReason::RelayBusinessOnly)
    );
    let (bob_cli, _bob_ctrl) = connect_and_verify_control_mtls(
        &bob_relay_route,
        &client_id,
        &host_id.spki_sha256,
        &host_id.device_id,
        assist_redeemed.grant.session_id,
        None,
        SessionPermission::view_only(),
        SessionPermission::view_only(),
    )
    .await;
    assert_eq!(bob_cli.server_spki_sha256, host_id.spki_sha256);

    // Owner Alice revokes the assist ticket -> server immediately rejects further RelayTicket verification!
    http.post(format!(
        "{http_base}/api/v1/assist/tickets/{}/revoke",
        assist_ticket.assist_id
    ))
    .bearer_auth(&alice.access_token)
    .send()
    .await
    .unwrap()
    .error_for_status()
    .unwrap();

    let rejected_before = relay_srv.rejected_handshakes();
    let post_revoke_connect =
        BusClient::connect_pinned(&bob_relay_route, &client_id, host_id.spki_sha256.clone()).await;
    assert!(
        post_revoke_connect.is_err(),
        "revoked assist grant must cause Relay server verification to reject new tunnel connections"
    );
    assert!(
        relay_srv.rejected_handshakes() > rejected_before,
        "relay server must record rejected ticket handshake after assist revocation"
    );

    drop(bob_relay_route);
    bus_handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_i15_relay_rejects_unauthenticated_spki_mismatch_and_terminates_at_min_ticket_grant_expiry() {
    // Spawn real linkpulse-server with long grant TTL (120s) while we also test shorter grant
    // deadlines to verify `min(relay_expires_at, grant_expires_at)` live termination!
    let (http_base, ws_base) = spawn_control_server(120).await;
    let http = local_http_client();

    let alice = register_user(&http, &http_base, "p4-i15-alice@example.com", "Alice I15").await;
    let host_id =
        generate_self_signed_identity("host-i15-e2e", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-i15-e2e", &["localhost", "127.0.0.1"]).unwrap();
    let rogue_id =
        generate_self_signed_identity("ctrl-i15-rogue", &["localhost", "127.0.0.1"]).unwrap();

    let host_dir = TempDirGuard::new("lp-e2e-i15-host");
    let trust_store = Arc::new(TrustStore::open(host_dir.path()).expect("open trust store"));
    seed_trusted_controller(
        &trust_store,
        &client_id,
        LinkPulsePermission::full_control(),
        ToolPermission::none(),
    );
    let authority = Arc::new(DefaultSessionAuthority::new(
        &host_id.device_id,
        Arc::clone(&trust_store),
    ));
    let bus_handle = start_real_bus_server(
        host_id.clone(),
        Arc::clone(&authority) as Arc<dyn SessionAuthority>,
        Some(vec![client_id.spki_sha256.clone()]),
        None,
    )
    .await;

    let _ws_alice = register_device_via_ws(
        &ws_base,
        &alice.access_token,
        sample_host_device(
            &host_id.device_id,
            "Alice I15 Host",
            bus_handle.local_addr().port(),
        ),
    )
    .await;

    let control_client = ControlClient::new(&http_base).expect("control client");
    let grant = control_client
        .create_session(
            &alice.access_token,
            &SessionRequest {
                target_device_id: host_id.device_id.clone(),
                quality: QualityPreset::Balanced,
                view_only: false,
                virtual_display: false,
                client_width: 1920,
                client_height: 1080,
                client_fps: 60,
                client_cert_pem: None,
                client_unique_id: None,
                client_name: Some("Alice I15 Ctrl".to_string()),
                controller_spki_sha256: Some(client_id.spki_sha256.clone()),
                requested_permissions: Some(SessionPermission::control_only()),
            },
        )
        .await
        .expect("create real SessionGrant");

    // Production AuthenticatedRelayEndpoint + ControlClientRelayTicketVerifier backed by linkpulse-server.
    let verifier = Arc::new(
        ControlClientRelayTicketVerifier::new(control_client.clone(), &alice.access_token, "")
            .expect("verifier"),
    );
    let relay_endpoint = AuthenticatedRelayEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        bus_handle.local_addr(),
        Arc::clone(&verifier) as Arc<dyn RelayTicketVerifier>,
    )
    .await
    .expect("start AuthenticatedRelayEndpoint");
    verifier.set_relay_url(relay_endpoint.relay_url());

    // Cap grant_expires_at to +1.2s (much shorter than server's 120s RelayTicket lifetime) to
    // prove live termination occurs strictly at `min(relay_expires_at, grant_expires_at)`!
    let short_grant_deadline = Utc::now() + ChronoDuration::milliseconds(1200);
    let provider = Arc::new(
        ControlClientRelayTicketProvider::new(
            control_client,
            &alice.access_token,
            &client_id.spki_sha256,
        )
        .expect("provider")
        .with_session_id(grant.session_id)
        .with_grant_expires_at(short_grant_deadline),
    );
    let transport = Arc::new(
        P2pRelayTransport::default()
            .with_trusted_server_url(http_base.clone())
            .with_ticket_provider(Arc::clone(&provider) as Arc<dyn RelayTicketProvider>)
            .with_expected_server_spki(host_id.spki_sha256.clone())
            .with_controller_spki(client_id.spki_sha256.clone()),
    );
    let selector = UnifiedRouteSelector::with_relay_transport(Arc::clone(&transport));

    let mut relay_req = RouteRequest::new(&host_id.device_id, vec![]);
    relay_req.expected_host_spki = Some(host_id.spki_sha256.clone());

    let relay_route = {
        let _env_lock = relay_url_env_lock().lock().await;
        let _env_guard = RelayUrlEnvGuard::set(&relay_endpoint.relay_url());
        selector
            .prepare_route(&relay_req)
            .await
            .expect("UnifiedRouteSelector prepares authenticated Relay route")
    };
    let issued_ticket = provider.last_ticket().expect("server issued RelayTicket");
    assert!(
        issued_ticket.expires_at > short_grant_deadline,
        "test setup expects ticket expiry > short_grant_deadline"
    );
    verifier.register_ticket_metadata(&issued_ticket, Some(short_grant_deadline));

    // Part A: Unauthenticated raw TLS ClientHello, forged token, and SPKI-mismatched LP-RELAY-V1
    //         handshakes MUST all be rejected BEFORE any byte is bridged!
    {
        let mut raw = TcpStream::connect(relay_endpoint.local_addr()).await.unwrap();
        raw.write_all(b"\x16\x03\x01\x00\x08raw-tls!").await.unwrap();
        let mut resp = String::new();
        let _ = BufReader::new(&mut raw).read_line(&mut resp).await;
        assert!(resp.starts_with("ERR "), "raw TLS must be rejected: {resp:?}");
    }
    {
        let mut forged = issued_ticket.clone();
        forged.token.push_str("tampered");
        let line = format_lprelay_handshake(&forged).unwrap();
        let mut s = TcpStream::connect(relay_endpoint.local_addr()).await.unwrap();
        s.write_all(line.as_bytes()).await.unwrap();
        let mut resp = String::new();
        let _ = BufReader::new(&mut s).read_line(&mut resp).await;
        assert!(resp.starts_with("ERR "), "forged token must be rejected: {resp:?}");
    }
    {
        let mut wrong_spki = issued_ticket.clone();
        wrong_spki.controller_spki_sha256 = rogue_id.spki_sha256.clone();
        let line = format_lprelay_handshake(&wrong_spki).unwrap();
        let mut s = TcpStream::connect(relay_endpoint.local_addr()).await.unwrap();
        s.write_all(line.as_bytes()).await.unwrap();
        let mut resp = String::new();
        let _ = BufReader::new(&mut s).read_line(&mut resp).await;
        assert!(resp.starts_with("ERR "), "SPKI mismatch must be rejected: {resp:?}");
    }
    tokio::time::sleep(StdDuration::from_millis(50)).await;
    assert_eq!(relay_endpoint.verified_handshakes(), 0);
    assert_eq!(relay_endpoint.rejected_handshakes(), 3);
    assert_eq!(
        relay_endpoint.bridged_bytes(),
        0,
        "unauthenticated/forged/SPKI-mismatched handshakes must bridge ZERO bytes"
    );

    // Part B: Legitimate TLS 1.3 + HTTP/2 mTLS BusClient succeeds before deadline, and the live
    //         bridge terminates strictly at `min(ticket.expires_at, grant_expires_at)`!
    let metrics = transport.last_relay_metrics().expect("relay metrics");
    assert_eq!(metrics.effective_expires_at(), short_grant_deadline);

    let (live_cli, mut live_ctrl) = connect_and_verify_control_mtls(
        &relay_route,
        &client_id,
        &host_id.spki_sha256,
        &host_id.device_id,
        grant.session_id,
        None,
        SessionPermission::control_only(),
        SessionPermission::control_only(),
    )
    .await;
    assert_eq!(relay_endpoint.verified_handshakes(), 1);
    assert!(relay_endpoint.bridged_bytes() > 0);

    let mut terminated_on_deadline = false;
    for _ in 0..60 {
        if metrics.is_closed() && metrics.is_expired() {
            terminated_on_deadline = true;
            break;
        }
        tokio::time::sleep(StdDuration::from_millis(50)).await;
    }
    assert!(
        terminated_on_deadline,
        "RelayBusBridge must terminate automatically at min(ticket.expires_at, grant_expires_at): {:?}",
        metrics.snapshot()
    );

    let ping_after_deadline = tokio::time::timeout(
        StdDuration::from_secs(2),
        live_cli.ping(&mut live_ctrl, 15_000),
    )
    .await
    .expect("ping after deadline must not hang");
    assert!(
        ping_after_deadline.is_err(),
        "active BusClient over RelayBusBridge must terminate immediately on min(ticket, grant) expiry"
    );

    drop(relay_route);
    bus_handle.shutdown();
}
