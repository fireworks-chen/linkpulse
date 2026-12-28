use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use futures_util::{SinkExt, StreamExt};
use linkpulse_core::client::ControlClient;
use linkpulse_core::foundation::bus::{BusClient, BusServer, BusServerConfig, BusServerHandle};
use linkpulse_core::foundation::context::BusinessRegistry;
use linkpulse_core::foundation::p2p_relay::{
    check_media_reachability, check_media_reachability_for_candidates, format_lprelay_handshake,
    parse_lprelay_handshake, parse_ws_relay_headers, AuthenticatedRelayEndpoint,
    ControlClientRelayTicketProvider, ControlClientRelayTicketVerifier, NetworkQualitySample,
    P2pRelayConfig, P2pRelayTransport, RelayEndpoint, RelayTicketProvider, RelayTicketVerifier,
    StaticRelayTicketProvider, StaticRelayTicketVerifier, WeakNetworkReconnectPolicy,
    WeakNetworkState, LEASE_LABEL_RELAY_BUS_BRIDGE, TRANSPORT_NAME_BUSINESS_RELAY,
    TRANSPORT_NAME_LAN_DIRECT, TRANSPORT_NAME_P2P_VIRTUAL,
};
use linkpulse_core::foundation::tls::{
    generate_self_signed_identity, verify_spki_sha256_constant_time, BusTlsClientConfig,
    BusTlsServerConfig,
};
use linkpulse_core::foundation::{
    DeviceIdentityRef, FoundationError, SessionAuthDecision, SessionAuthRequest, SessionAuthority,
    UnifiedRouteSelector,
};
use linkpulse_core::{
    NoopRouteLease, PreparedRoute, RouteKind, RouteRequest, TransportError, TransportLayer,
};
use linkpulse_proto::{
    AuthResponse, BusStreamKind, CandidateType, ConnectionCandidate, ControlMessage,
    DeviceCapabilities, DeviceOs, DeviceRegisterPayload, HostCapabilities,
    MediaRouteUnreachableReason, QualityPreset, RegisterRequest, RelayTicket, SessionPermission,
    SessionRequest, SignalingMessage, VideoCodec, BUS_ALPN_H2, BUS_PROTOCOL_VERSION,
    DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT,
};
use linkpulse_server::{build_router, db::Database, AppState};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::server::{
    ErrorResponse, Request as WsRequest, Response as WsResponse,
};
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

static ROUTE_P4_RELAY_URL_ENV_LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();

fn relay_url_env_lock() -> &'static AsyncMutex<()> {
    ROUTE_P4_RELAY_URL_ENV_LOCK.get_or_init(|| AsyncMutex::new(()))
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

struct AllowControlAuthority;

#[async_trait]
impl SessionAuthority for AllowControlAuthority {
    async fn authorize(
        &self,
        req: SessionAuthRequest,
    ) -> Result<SessionAuthDecision, FoundationError> {
        let effective = req
            .requested_permissions
            .intersect(&SessionPermission::control_only());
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

async fn start_real_bus_server(
    host_id: DeviceIdentityRef,
    allowed_client_spkis: Vec<String>,
) -> BusServerHandle {
    let registry = Arc::new(BusinessRegistry::new());
    let server_cfg = BusServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        tls: BusTlsServerConfig {
            identity: host_id,
            require_client_auth: true,
        },
    };
    BusServer::new(server_cfg, registry)
        .with_authority(Arc::new(AllowControlAuthority))
        .with_allowed_client_spkis(allowed_client_spkis)
        .start()
        .await
        .expect("start real TLS 1.3 + HTTP/2 BusServer")
}

/// Real local ticket-authenticated TCP relay server (`lprelay://`) that verifies the signed
/// `RelayTicket` preamble and splices opaque bytes to the host's `:48191` `BusServer` WITHOUT
/// terminating TLS or touching SPKI mTLS certificates.
struct LocalTicketRelayServer {
    addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl LocalTicketRelayServer {
    async fn start(expected_ticket: RelayTicket, target_bus_addr: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local ticket relay");
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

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
                        let expected = expected_ticket.clone();
                        tokio::spawn(async move {
                            let mut reader = BufReader::new(&mut downstream);
                            let mut line = String::new();
                            if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                                return;
                            }
                            let Ok(parsed) = parse_lprelay_handshake(&line) else {
                                let _ = downstream.write_all(b"ERR invalid_handshake\n").await;
                                return;
                            };
                            let valid = parsed.ticket_id == expected.ticket_id
                                && parsed.session_id == expected.session_id
                                && parsed.target_device_id == expected.target_device_id
                                && parsed.token == expected.token
                                && verify_spki_sha256_constant_time(
                                    &parsed.controller_spki_sha256,
                                    &expected.controller_spki_sha256,
                                );
                            if !valid {
                                let _ = downstream.write_all(b"ERR unauthorized_ticket\n").await;
                                return;
                            }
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
            shutdown_tx,
            task: Mutex::new(Some(task)),
        }
    }

    fn relay_url(&self) -> String {
        format!("lprelay://{}", self.addr)
    }
}

impl Drop for LocalTicketRelayServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.task.lock() {
            if let Some(t) = guard.take() {
                t.abort();
            }
        }
    }
}

/// Real local binary WebSocket relay server (`ws://`) verifying ticket headers and forwarding
/// opaque TLS 1.3 + SPKI mTLS bytes without terminating inner TLS.
struct LocalWsRelayServer {
    addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl LocalWsRelayServer {
    async fn start(expected_ticket: RelayTicket, target_bus_addr: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local ws relay");
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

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
                        let Ok((stream, _)) = accepted else {
                            continue;
                        };
                        let expected = expected_ticket.clone();
                        tokio::spawn(async move {
                            let ws_res = tokio_tungstenite::accept_hdr_async(
                                stream,
                                |req: &WsRequest, resp: WsResponse| -> Result<WsResponse, ErrorResponse> {
                                    let auth_ok = parse_ws_relay_headers(req.headers()).is_ok_and(|parsed| {
                                        parsed.ticket_id == expected.ticket_id
                                            && parsed.session_id == expected.session_id
                                            && parsed.target_device_id == expected.target_device_id
                                            && parsed.token == expected.token
                                            && verify_spki_sha256_constant_time(
                                                &parsed.controller_spki_sha256,
                                                &expected.controller_spki_sha256,
                                            )
                                    });
                                    if auth_ok {
                                        Ok(resp)
                                    } else {
                                        let mut err_resp = ErrorResponse::new(Some(
                                            "unauthorized relay ticket headers".to_string(),
                                        ));
                                        *err_resp.status_mut() =
                                            tokio_tungstenite::tungstenite::http::StatusCode::UNAUTHORIZED;
                                        Err(err_resp)
                                    }
                                },
                            )
                            .await;
                            let Ok(ws_stream) = ws_res else {
                                return;
                            };
                            let Ok(mut upstream) = TcpStream::connect(target_bus_addr).await else {
                                return;
                            };
                            let _ = upstream.set_nodelay(true);
                            let (mut ws_sink, mut ws_source) = ws_stream.split();
                            let (mut up_r, mut up_w) = upstream.split();
                            let mut buf = vec![0u8; 16 * 1024];
                            loop {
                                tokio::select! {
                                    read_res = up_r.read(&mut buf) => {
                                        match read_res {
                                            Ok(0) | Err(_) => {
                                                let _ = ws_sink.send(WsMessage::Close(None)).await;
                                                break;
                                            }
                                            Ok(n) => {
                                                if ws_sink.send(WsMessage::Binary(buf[..n].to_vec().into())).await.is_err() {
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    ws_next = ws_source.next() => {
                                        match ws_next {
                                            Some(Ok(WsMessage::Binary(data))) => {
                                                if up_w.write_all(&data).await.is_err() {
                                                    break;
                                                }
                                            }
                                            Some(Ok(WsMessage::Ping(p))) => {
                                                let _ = ws_sink.send(WsMessage::Pong(p)).await;
                                            }
                                            Some(Ok(WsMessage::Close(_))) | None | Some(Err(_)) => break,
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });

        Self {
            addr,
            shutdown_tx,
            task: Mutex::new(Some(task)),
        }
    }

    fn relay_url(&self) -> String {
        format!("ws://{}/api/v1/relay/tunnel", self.addr)
    }
}

impl Drop for LocalWsRelayServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.task.lock() {
            if let Some(t) = guard.take() {
                t.abort();
            }
        }
    }
}

fn make_relay_ticket(
    target_device_id: &str,
    controller_spki: &str,
    relay_url: String,
    token: &str,
) -> RelayTicket {
    RelayTicket {
        ticket_id: Uuid::new_v4(),
        relay_url,
        session_id: Uuid::new_v4(),
        target_device_id: target_device_id.to_string(),
        controller_spki_sha256: controller_spki.to_string(),
        token: token.to_string(),
        expires_at: Utc::now() + ChronoDuration::seconds(180),
        supports_business_bus: true,
        supports_media_direct: false,
    }
}

async fn run_control_ping_pong(
    route: &PreparedRoute,
    client_id: &DeviceIdentityRef,
    expected_host_spki: &str,
    expected_host_device_id: &str,
) -> (BusClient, linkpulse_core::foundation::BusStream) {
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
        .authorize_session(
            &mut control,
            Uuid::new_v4(),
            None,
            SessionPermission::control_only(),
        )
        .await
        .expect("AuthorizeSession");
    assert_eq!(
        auth,
        ControlMessage::AuthorizeResult {
            allowed: true,
            effective_permissions: SessionPermission::control_only(),
            reason: None,
        }
    );

    let pong = client.ping(&mut control, 42_007).await.expect("Control Ping/Pong");
    match pong {
        ControlMessage::Pong {
            sent_at_ms,
            host_at_ms,
        } => {
            assert_eq!(sent_at_ms, 42_007);
            assert!(host_at_ms > 0);
        }
        other => panic!("expected Pong reply, got {other:?}"),
    }

    (client, control)
}

#[tokio::test]
async fn route_priority_lan_beats_virtual_mesh_beats_relay_and_blocks_clash_fake_ip() {
    let host_id =
        generate_self_signed_identity("host-rank", &["localhost", "127.0.0.1"]).unwrap();
    let ctrl_id =
        generate_self_signed_identity("ctrl-rank", &["localhost", "127.0.0.1"]).unwrap();

    // Default compatibility check: `P2pRelayTransport::default()` works for LAN & virtual mesh
    // and rejects Clash proxy fake-IP `198.18.0.0/15`.
    let default_transport = P2pRelayTransport::default();
    let clash_only = RouteRequest::new(
        "host-rank",
        vec![
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "198.18.0.1:48189".to_string(),
                priority: 300,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: "198.19.255.254:48189".to_string(),
                priority: 290,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv6,
                addr: "[::ffff:198.18.12.34]:48189".to_string(),
                priority: 280,
            },
        ],
    );
    assert!(matches!(
        default_transport.prepare_route(&clash_only).await,
        Err(TransportError::NoReachableCandidate)
    ));

    // Configured transport with RelayTicket + injected virtual candidate (including a poisoned
    // Clash fake-IP that MUST be stripped).
    let ticket = make_relay_ticket(
        "host-rank",
        &ctrl_id.spki_sha256,
        "lprelay://127.0.0.1:49999".to_string(),
        "tok-rank-1",
    );
    let ticket_provider = Arc::new(StaticRelayTicketProvider::new(ticket));
    let transport = P2pRelayTransport::new(P2pRelayConfig::default())
        .with_ticket_provider(ticket_provider.clone())
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(ctrl_id.spki_sha256.clone())
        .with_allowed_virtual_candidates(vec![
            ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: "198.18.0.99:48189".to_string(),
                priority: 999,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: "10.126.126.8:48189".to_string(), // EasyTier virtual mesh
                priority: 65,
            },
        ]);

    // 1. Tier 1 (Physical LAN) beats Virtual Mesh & Relay even when Relay/Virtual have higher priority numbers.
    let lan_req = RouteRequest::new(
        "host-rank",
        vec![
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "198.18.0.1:48189".to_string(),
                priority: 500,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::Relay,
                addr: "203.0.113.10:48189".to_string(),
                priority: 400,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: "100.64.22.33:48189".to_string(),
                priority: 300,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "192.168.1.50:48189".to_string(),
                priority: 100,
            },
        ],
    );
    let lan_route = transport.prepare_route(&lan_req).await.expect("LAN route");
    assert_eq!(lan_route.kind, RouteKind::LanDirect);
    assert_eq!(lan_route.dial_host, "192.168.1.50");
    assert_eq!(lan_route.mtu_packet_size, 1392);
    assert!(!lan_route.is_remote);
    assert_eq!(lan_route.transport_name, TRANSPORT_NAME_LAN_DIRECT);
    assert!(check_media_reachability(&lan_route).is_ok());

    // 2. Tier 2 (Virtual Mesh: Tailscale 100.64.0.0/10, WireGuard, ZeroTier, EasyTier) beats Relay,
    //    blocks Clash 198.18.0.0/15, and uses MTU 1024.
    let mesh_req = RouteRequest::new(
        "host-rank",
        vec![
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "198.18.0.2:48189".to_string(),
                priority: 500,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::Relay,
                addr: "203.0.113.10:48189".to_string(),
                priority: 400,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "100.88.14.2:48189".to_string(), // Tailscale CGNAT promoted to P2pVirtual
                priority: 80,
            },
        ],
    );
    let mesh_route = transport
        .prepare_route(&mesh_req)
        .await
        .expect("Tailscale virtual mesh route");
    assert_eq!(mesh_route.kind, RouteKind::P2pTunnel);
    assert_eq!(mesh_route.dial_host, "100.88.14.2");
    assert_eq!(mesh_route.candidate.candidate_type, CandidateType::P2pVirtual);
    assert_eq!(mesh_route.mtu_packet_size, 1024);
    assert!(mesh_route.is_remote);
    assert_eq!(mesh_route.transport_name, TRANSPORT_NAME_P2P_VIRTUAL);
    assert!(check_media_reachability(&mesh_route).is_ok());

    // 2b. Tailscale IPv6 (`fd7a:115c:a1e0::/48`) is promoted to P2pTunnel (MTU 1024),
    //     WireGuard (`P2pVirtual`) is routed directly, and explicit `virtual_mesh_allowlist`
    //     filters out unlisted virtual IPs.
    let ts6_req = RouteRequest::new(
        "host-rank",
        vec![ConnectionCandidate {
            candidate_type: CandidateType::LanIpv6,
            addr: "[fd7a:115c:a1e0::42]:48189".to_string(),
            priority: 90,
        }],
    );
    let ts6_route = default_transport
        .prepare_route(&ts6_req)
        .await
        .expect("Tailscale IPv6 route");
    assert_eq!(ts6_route.kind, RouteKind::P2pTunnel);
    assert_eq!(ts6_route.dial_host, "fd7a:115c:a1e0::42");
    assert_eq!(ts6_route.candidate.candidate_type, CandidateType::P2pVirtual);
    assert_eq!(ts6_route.mtu_packet_size, 1024);
    assert!(check_media_reachability(&ts6_route).is_ok());

    let wg_req = RouteRequest::new(
        "host-rank",
        vec![ConnectionCandidate {
            candidate_type: CandidateType::P2pVirtual,
            addr: "10.8.0.9:48189".to_string(), // WireGuard virtual mesh
            priority: 75,
        }],
    );
    let wg_route = default_transport
        .prepare_route(&wg_req)
        .await
        .expect("WireGuard virtual mesh route");
    assert_eq!(wg_route.kind, RouteKind::P2pTunnel);
    assert_eq!(wg_route.dial_host, "10.8.0.9");
    assert_eq!(wg_route.mtu_packet_size, 1024);

    let allowlist_transport = P2pRelayTransport::default()
        .with_virtual_mesh_allowlist(vec![IpAddr::V4(Ipv4Addr::new(10, 147, 20, 5))]);
    let filtered_mesh_req = RouteRequest::new(
        "host-rank",
        vec![
            ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: "10.8.0.9:48189".to_string(), // WireGuard IP not in allowlist
                priority: 200,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: "10.147.20.5:48189".to_string(), // ZeroTier IP in allowlist
                priority: 70,
            },
        ],
    );
    let zt_route = allowlist_transport
        .prepare_route(&filtered_mesh_req)
        .await
        .expect("ZeroTier allowlisted route");
    assert_eq!(zt_route.kind, RouteKind::P2pTunnel);
    assert_eq!(zt_route.dial_host, "10.147.20.5");
    assert_eq!(zt_route.mtu_packet_size, 1024);

    // 2c. Injected `allowed_virtual_candidates` (EasyTier 10.126.126.8) is used when request has
    //     only Clash fake-IP + Relay, still beating Relay!
    let injected_mesh_req = RouteRequest::new(
        "host-rank",
        vec![
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "198.18.0.5:48189".to_string(),
                priority: 500,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::Relay,
                addr: "203.0.113.10:48189".to_string(),
                priority: 200,
            },
        ],
    );
    let et_route = transport
        .prepare_route(&injected_mesh_req)
        .await
        .expect("injected EasyTier virtual mesh");
    assert_eq!(et_route.kind, RouteKind::P2pTunnel);
    assert_eq!(et_route.dial_host, "10.126.126.8");
    assert_eq!(et_route.mtu_packet_size, 1024);

    // 3. Tier 3 (Business Relay): when no LAN and no virtual-mesh candidates exist (only Clash fake
    //    IP + RelayTicket), falls back to Relay with MTU 1024 both directly (blocking IPv4 & IPv4-mapped
    //    IPv6 Clash fake-IPs) and when plugged into `UnifiedRouteSelector::with_fallback`.
    let relay_only_transport = Arc::new(
        P2pRelayTransport::default()
            .with_ticket_provider(ticket_provider)
            .with_allowed_relay_origins(vec!["lprelay://127.0.0.1:49999".to_string()])
            .with_expected_server_spki(host_id.spki_sha256.clone())
            .with_controller_spki(ctrl_id.spki_sha256.clone()),
    );

    // Direct `select_route` & `prepare_route` on `P2pRelayTransport` reject IPv4 + IPv4-mapped IPv6 Clash fake-IPs
    // and fall back cleanly to Tier 3 Relay via `RelayTicketProvider`.
    let resolved_relay = relay_only_transport
        .select_route(&clash_only.candidates)
        .await
        .expect("select_route falls back to RelayTicket candidate");
    assert_eq!(resolved_relay.candidate.candidate_type, CandidateType::Relay);
    assert_eq!(resolved_relay.transport_name, TRANSPORT_NAME_BUSINESS_RELAY);

    let direct_relay_route = relay_only_transport
        .prepare_route(&clash_only)
        .await
        .expect("P2pRelayTransport blocks IPv4 & ::ffff:198.18/15 and falls back to Relay");
    assert_eq!(direct_relay_route.kind, RouteKind::Relay);
    drop(direct_relay_route);

    // `UnifiedRouteSelector::with_fallback` filters Clash 198.18.0.0/15 and delegates to P2pRelayTransport.
    let selector = UnifiedRouteSelector::with_fallback(relay_only_transport);
    let clash_ipv4_only = RouteRequest::new(
        "host-rank",
        vec![
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "198.18.0.1:48189".to_string(),
                priority: 300,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: "198.19.255.254:48189".to_string(),
                priority: 290,
            },
        ],
    );
    let relay_route = selector
        .prepare_route(&clash_ipv4_only)
        .await
        .expect("UnifiedRouteSelector falls back to P2pRelayTransport Relay");
    assert_eq!(relay_route.kind, RouteKind::Relay);
    assert_eq!(relay_route.dial_host, "127.0.0.1");
    assert_ne!(relay_route.lan_ctrl_port, 0);
    assert_eq!(relay_route.stream_http_port, 0);
    assert_eq!(relay_route.stream_https_port, 0);
    assert_eq!(relay_route.mtu_packet_size, 1024);
    assert!(relay_route.is_remote);
    assert_eq!(relay_route.transport_name, TRANSPORT_NAME_BUSINESS_RELAY);
    assert_eq!(relay_route.lease.label(), LEASE_LABEL_RELAY_BUS_BRIDGE);

    // 4. Poisoned RelayTicket pointing at Clash `198.18.0.0/15` MUST be rejected.
    assert!(RelayEndpoint::parse("tcp://198.18.0.1:443").is_err());
    assert!(RelayEndpoint::parse("lprelay://198.19.1.2:48191").is_err());
    assert!(RelayEndpoint::parse("ws://198.18.5.5:8080/relay").is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_business_bridge_e2e_tls13_mtls_ping_pong_and_raii_lease_cleanup() {
    let host_id =
        generate_self_signed_identity("host-p4-relay", &["host-p4.internal"]).unwrap();
    let wrong_host_id =
        generate_self_signed_identity("host-p4-impostor", &["host-p4.internal"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-p4-relay", &["ctrl-p4.internal"]).unwrap();
    let untrusted_client =
        generate_self_signed_identity("ctrl-p4-rogue", &["ctrl-p4.internal"]).unwrap();

    // Real `:48191` TLS 1.3 + HTTP/2 BusServer enforcing strict client SPKI mTLS allowlist.
    let bus_handle =
        start_real_bus_server(host_id.clone(), vec![client_id.spki_sha256.clone()]).await;

    // Real local ticket-authenticated relay server (`lprelay://`) bridging to BusServer.
    let mut ticket = make_relay_ticket(
        "host-p4-relay",
        &client_id.spki_sha256,
        String::new(),
        "signed-p4-relay-token-001",
    );
    let relay_srv = LocalTicketRelayServer::start(ticket.clone(), bus_handle.local_addr()).await;
    ticket.relay_url = relay_srv.relay_url();

    let ticket_provider = Arc::new(StaticRelayTicketProvider::new(ticket.clone()));
    let transport = P2pRelayTransport::default()
        .with_ticket_provider(ticket_provider.clone())
        .with_allowed_relay_origins(vec![relay_srv.relay_url()])
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(client_id.spki_sha256.clone());

    // Only blocked Clash fake-IP is in candidates -> transport MUST take Tier 3 Relay via RelayTicket.
    let mut req = RouteRequest::new(
        "host-p4-relay",
        vec![ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: "198.18.0.1:48189".to_string(),
            priority: 200,
        }],
    );
    req.expected_host_spki = Some(host_id.spki_sha256.clone());

    let prepared_route = transport
        .prepare_route(&req)
        .await
        .expect("prepare_route via driverless RelayBusBridge");
    assert_eq!(prepared_route.kind, RouteKind::Relay);
    assert_eq!(prepared_route.dial_host, "127.0.0.1");
    assert_eq!(prepared_route.stream_http_port, 0);
    assert_eq!(prepared_route.stream_https_port, 0);
    assert_ne!(prepared_route.lan_ctrl_port, 0);
    assert_ne!(
        prepared_route.lan_ctrl_port,
        bus_handle.local_addr().port(),
        "BusClient must dial RelayBusBridge port, not BusServer directly"
    );
    assert_eq!(prepared_route.lease.label(), LEASE_LABEL_RELAY_BUS_BRIDGE);

    let bridge_addr: SocketAddr =
        format!("{}:{}", prepared_route.dial_host, prepared_route.lan_ctrl_port)
            .parse()
            .unwrap();
    let metrics = transport
        .last_relay_metrics()
        .expect("RelayBridgeMetrics recorded");
    assert_eq!(metrics.local_addr(), bridge_addr);
    assert!(!metrics.is_closed());

    // 1. End-to-end TLS 1.3 + ALPN h2 + SPKI mTLS Control Hello / Authorize / Ping / Pong
    //    through RelayBusBridge -> LocalTicketRelayServer -> BusServer!
    let (live_client, mut live_control) = run_control_ping_pong(
        &prepared_route,
        &client_id,
        &host_id.spki_sha256,
        "host-p4-relay",
    )
    .await;
    assert!(metrics.total_connections() >= 1);
    assert!(metrics.active_connections() >= 1);
    assert!(
        metrics.bytes_client_to_upstream() > 0 && metrics.bytes_upstream_to_client() > 0,
        "real encrypted TLS 1.3 + HTTP/2 bytes must flow through RelayBusBridge: {:?}",
        metrics.snapshot()
    );

    // 2. Wrong expected server SPKI MUST be strictly rejected even over RelayBusBridge!
    let wrong_pin_res =
        BusClient::connect_pinned(&prepared_route, &client_id, wrong_host_id.spki_sha256.clone())
            .await;
    assert!(
        matches!(wrong_pin_res, Err(FoundationError::Unauthorized(_))),
        "wrong server SPKI must be rejected with Unauthorized over Relay, got {wrong_pin_res:?}"
    );

    // 3. Untrusted mTLS client cert MUST be rejected by BusServer even over RelayBusBridge!
    let rogue_attempt = BusClient::connect_pinned(
        &prepared_route,
        &untrusted_client,
        host_id.spki_sha256.clone(),
    )
    .await;
    if let Ok(rogue_cli) = rogue_attempt {
        assert!(
            rogue_cli.open_stream(BusStreamKind::Control).await.is_err(),
            "untrusted mTLS client cert must fail TLS 1.3 mTLS verification over Relay"
        );
    }

    // 4. Invalid/expired/tampered tickets fail closed!
    let mut expired_ticket = ticket.clone();
    expired_ticket.expires_at = Utc::now() - ChronoDuration::seconds(5);
    ticket_provider.set_ticket(Some(expired_ticket));
    assert!(
        transport.prepare_route(&req).await.is_err(),
        "expired RelayTicket must be rejected"
    );

    let mut disabled_bus_ticket = ticket.clone();
    disabled_bus_ticket.supports_business_bus = false;
    ticket_provider.set_ticket(Some(disabled_bus_ticket));
    assert!(
        transport.prepare_route(&req).await.is_err(),
        "RelayTicket with supports_business_bus=false must be rejected"
    );

    let mut bad_token_ticket = ticket.clone();
    bad_token_ticket.token = "tampered-wrong-token".to_string();
    ticket_provider.set_ticket(Some(bad_token_ticket));
    let bad_token_route = transport
        .prepare_route(&req)
        .await
        .expect("bridge binds locally before upstream ticket rejection");
    assert!(
        BusClient::connect_pinned(&bad_token_route, &client_id, host_id.spki_sha256.clone())
            .await
            .is_err(),
        "relay server must reject tampered token before splicing to BusServer"
    );
    drop(bad_token_route);

    // 5. RAII RelayRouteLease cleanup: dropping `prepared_route` MUST immediately stop forwarding
    //    tasks, terminate the active bridged BusClient session, and close/release the listening port!
    drop(prepared_route);
    assert!(
        metrics.is_closed(),
        "RelayRouteLease::drop must synchronously mark bridge closed"
    );

    // Active BusClient over the dropped relay route must fail promptly.
    let ping_after_drop = tokio::time::timeout(
        Duration::from_secs(2),
        live_client.ping(&mut live_control, 999),
    )
    .await
    .expect("ping after lease drop must not hang");
    assert!(
        ping_after_drop.is_err(),
        "forwarding task must terminate immediately on PreparedRoute drop"
    );

    // Wait briefly for aborted tasks to finalize OS socket closure, then prove the listening port
    // is closed (connect fails) AND can be cleanly re-bound by the OS!
    let mut port_released = false;
    for _ in 0..40 {
        let connect_failed = TcpStream::connect(bridge_addr).await.is_err();
        let active_zero = metrics.active_connections() == 0;
        if connect_failed && active_zero {
            if let Ok(rebound) = TcpListener::bind(bridge_addr).await {
                drop(rebound);
                port_released = true;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        port_released,
        "RAII RelayRouteLease drop must stop forwarding tasks and release listening port {bridge_addr} (stats={:?})",
        metrics.snapshot()
    );

    bus_handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_business_bridge_forbids_raw_tcp_and_bridges_authenticated_lprelay_and_websocket() {
    let host_id =
        generate_self_signed_identity("host-p4-ws", &["host-ws.internal"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-p4-ws", &["ctrl-ws.internal"]).unwrap();
    let bus_handle =
        start_real_bus_server(host_id.clone(), vec![client_id.spki_sha256.clone()]).await;

    // A. Unauthenticated raw TCP (`tcp://` or bare `host:port`) MUST be rejected fail-closed (I15).
    let raw_ticket = make_relay_ticket(
        "host-p4-ws",
        &client_id.spki_sha256,
        format!("tcp://{}", bus_handle.local_addr()),
        "tok-raw-tcp",
    );
    let raw_transport = P2pRelayTransport::default()
        .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(raw_ticket)))
        .with_trusted_server_url(format!("http://{}", bus_handle.local_addr()))
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(client_id.spki_sha256.clone());
    assert!(
        matches!(
            raw_transport
                .prepare_route(&RouteRequest::new("host-p4-ws", vec![]))
                .await,
            Err(TransportError::DialFailed(_))
        ),
        "unauthenticated tcp:// raw bridge MUST be rejected"
    );
    assert!(RelayEndpoint::parse(&bus_handle.local_addr().to_string()).is_err());

    // B. Authenticated `lprelay://` endpoint (`LP-RELAY-V1` + `StaticRelayTicketVerifier`).
    let mut lp_ticket = make_relay_ticket(
        "host-p4-ws",
        &client_id.spki_sha256,
        String::new(),
        "tok-auth-lprelay",
    );
    let lp_verifier = Arc::new(StaticRelayTicketVerifier::new());
    let lp_endpoint = AuthenticatedRelayEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        bus_handle.local_addr(),
        Arc::clone(&lp_verifier) as Arc<dyn RelayTicketVerifier>,
    )
    .await
    .expect("start authenticated lprelay endpoint");
    lp_ticket.relay_url = lp_endpoint.relay_url();
    lp_verifier.register_ticket(lp_ticket.clone(), None);

    let lp_transport = P2pRelayTransport::default()
        .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(lp_ticket)))
        .with_ticket_verifier(Arc::clone(&lp_verifier) as Arc<dyn RelayTicketVerifier>)
        .with_allowed_relay_origins(vec![lp_endpoint.relay_url()])
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(client_id.spki_sha256.clone());

    let lp_route = lp_transport
        .prepare_route(&RouteRequest::new("host-p4-ws", vec![]))
        .await
        .expect("prepare authenticated lprelay route");
    let (_cli_lp, _ctrl_lp) =
        run_control_ping_pong(&lp_route, &client_id, &host_id.spki_sha256, "host-p4-ws").await;
    assert_eq!(lp_endpoint.verified_handshakes(), 1);
    assert_eq!(lp_endpoint.rejected_handshakes(), 0);
    assert!(lp_endpoint.bridged_bytes() > 0);
    drop(lp_route);

    // C. Binary WebSocket tunnel (`ws://127.0.0.1:<ws_port>/api/v1/relay/tunnel`) verifying mandatory
    //    `LP-RELAY-V1` ticket headers and carrying end-to-end TLS 1.3 + HTTP/2 + SPKI mTLS.
    let mut ws_ticket = make_relay_ticket(
        "host-p4-ws",
        &client_id.spki_sha256,
        String::new(),
        "tok-ws-secret",
    );
    let ws_srv = LocalWsRelayServer::start(ws_ticket.clone(), bus_handle.local_addr()).await;
    ws_ticket.relay_url = ws_srv.relay_url();
    let ws_transport = P2pRelayTransport::default()
        .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(ws_ticket)))
        .with_trusted_server_url(format!("http://{}", ws_srv.addr))
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(client_id.spki_sha256.clone());

    let ws_route = ws_transport
        .prepare_route(&RouteRequest::new("host-p4-ws", vec![]))
        .await
        .expect("prepare ws relay route");
    let ws_metrics = ws_transport.last_relay_metrics().unwrap();
    let (_cli_ws, _ctrl_ws) =
        run_control_ping_pong(&ws_route, &client_id, &host_id.spki_sha256, "host-p4-ws").await;
    assert!(ws_metrics.bytes_client_to_upstream() > 0);
    assert!(ws_metrics.bytes_upstream_to_client() > 0);
    drop(ws_route);
    assert!(ws_metrics.is_closed());

    bus_handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_switching_lan_to_virtual_mesh_to_relay_preserves_spki_identity_no_downgrade() {
    let host_id =
        generate_self_signed_identity("host-switch", &["host-switch.internal"]).unwrap();
    let attacker_id =
        generate_self_signed_identity("host-attacker", &["host-switch.internal"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-switch", &["ctrl-switch.internal"]).unwrap();

    let bus_handle =
        start_real_bus_server(host_id.clone(), vec![client_id.spki_sha256.clone()]).await;
    let bus_port = bus_handle.local_addr().port();

    let mut ticket = make_relay_ticket(
        "host-switch",
        &client_id.spki_sha256,
        String::new(),
        "tok-switch-relay",
    );
    let relay_srv = LocalTicketRelayServer::start(ticket.clone(), bus_handle.local_addr()).await;
    ticket.relay_url = relay_srv.relay_url();

    let transport = P2pRelayTransport::default()
        .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(ticket)))
        .with_allowed_relay_origins(vec![relay_srv.relay_url()])
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(client_id.spki_sha256.clone());

    // Phase 1: Physical LAN Direct (MTU 1392)
    let mut lan_req = RouteRequest::new(
        "host-switch",
        vec![
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: format!("127.0.0.1:{bus_port}"),
                priority: 100,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: format!("127.0.0.1:{bus_port}"),
                priority: 70,
            },
        ],
    );
    lan_req.lan_ctrl_port = bus_port;
    lan_req.expected_host_spki = Some(host_id.spki_sha256.clone());

    let route_lan = transport.prepare_route(&lan_req).await.expect("LAN route");
    assert_eq!(route_lan.kind, RouteKind::LanDirect);
    assert_eq!(route_lan.mtu_packet_size, 1392);
    let (cli_lan, _) =
        run_control_ping_pong(&route_lan, &client_id, &host_id.spki_sha256, "host-switch").await;
    assert_eq!(cli_lan.server_spki_sha256, host_id.spki_sha256);

    // Phase 2: Switch to Virtual Mesh (MTU 1024; LAN disappeared)
    let mut mesh_req = RouteRequest::new(
        "host-switch",
        vec![
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "198.18.0.1:48189".to_string(),
                priority: 250,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: format!("127.0.0.1:{bus_port}"),
                priority: 70,
            },
        ],
    );
    mesh_req.lan_ctrl_port = bus_port;
    mesh_req.expected_host_spki = Some(host_id.spki_sha256.clone());

    let route_mesh = transport
        .prepare_route(&mesh_req)
        .await
        .expect("Virtual mesh route");
    assert_eq!(route_mesh.kind, RouteKind::P2pTunnel);
    assert_eq!(route_mesh.mtu_packet_size, 1024);
    let (cli_mesh, _) =
        run_control_ping_pong(&route_mesh, &client_id, &host_id.spki_sha256, "host-switch").await;
    assert_eq!(cli_mesh.server_spki_sha256, host_id.spki_sha256);

    // Phase 3: Switch to Business Relay (MTU 1024; LAN & Virtual Mesh disappeared)
    let mut relay_req = RouteRequest::new("host-switch", vec![]);
    relay_req.lan_ctrl_port = bus_port;
    relay_req.expected_host_spki = Some(host_id.spki_sha256.clone());

    let route_relay = transport
        .prepare_route(&relay_req)
        .await
        .expect("Business relay route");
    assert_eq!(route_relay.kind, RouteKind::Relay);
    assert_eq!(route_relay.mtu_packet_size, 1024);
    let (cli_relay, _) =
        run_control_ping_pong(&route_relay, &client_id, &host_id.spki_sha256, "host-switch").await;
    assert_eq!(cli_relay.server_spki_sha256, host_id.spki_sha256);

    // Identity MUST stay pinned identically across all three route hops.
    assert_eq!(cli_lan.server_spki_sha256, cli_mesh.server_spki_sha256);
    assert_eq!(cli_mesh.server_spki_sha256, cli_relay.server_spki_sha256);

    // Phase 4: Attempting to swap or drop SPKI pin during route switch MUST fail closed!
    for mut tampered_req in [lan_req, mesh_req, relay_req] {
        tampered_req.expected_host_spki = Some(attacker_id.spki_sha256.clone());
        assert!(
            matches!(
                transport.prepare_route(&tampered_req).await,
                Err(TransportError::DialFailed(_))
            ),
            "SPKI mismatch during route switch must be rejected"
        );
    }

    // Relay transport without ANY pinned expected server SPKI MUST also fail closed.
    let unpinned_ticket = make_relay_ticket(
        "host-switch",
        &client_id.spki_sha256,
        relay_srv.relay_url(),
        "tok-switch-relay",
    );
    let unpinned_relay_transport = P2pRelayTransport::default()
        .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(unpinned_ticket)));
    let unpinned_req = RouteRequest::new("host-switch", vec![]);
    assert!(
        matches!(
            unpinned_relay_transport.prepare_route(&unpinned_req).await,
            Err(TransportError::DialFailed(_))
        ),
        "Relay path without expected server SPKI pin must fail closed"
    );

    drop(route_relay);
    bus_handle.shutdown();
}

#[tokio::test]
async fn honest_media_reachability_boundary_relay_business_only() {
    let host_id =
        generate_self_signed_identity("host-honest", &["localhost"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-honest", &["localhost"]).unwrap();

    let ticket = make_relay_ticket(
        "host-honest",
        &client_id.spki_sha256,
        "lprelay://127.0.0.1:49998".to_string(),
        "tok-honest",
    );
    let transport = P2pRelayTransport::default()
        .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(ticket)))
        .with_allowed_relay_origins(vec!["lprelay://127.0.0.1:49998".to_string()])
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(client_id.spki_sha256.clone());

    // LAN Direct supports Moonlight media.
    let lan_route = transport
        .prepare_route(&RouteRequest::new(
            "host-honest",
            vec![ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "192.168.1.99:48189".to_string(),
                priority: 100,
            }],
        ))
        .await
        .unwrap();
    assert_eq!(check_media_reachability(&lan_route), Ok(()));
    assert_eq!(transport.check_media_reachability(&lan_route), Ok(()));

    // Existing Virtual Mesh (Tailscale / WireGuard / ZeroTier / EasyTier) supports Moonlight media.
    let mesh_route = transport
        .prepare_route(&RouteRequest::new(
            "host-honest",
            vec![ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: "100.64.55.66:48189".to_string(),
                priority: 70,
            }],
        ))
        .await
        .unwrap();
    assert_eq!(check_media_reachability(&mesh_route), Ok(()));
    assert_eq!(transport.check_media_reachability(&mesh_route), Ok(()));

    // Pure Relay route MUST honestly return `Err(MediaRouteUnreachableReason::RelayBusinessOnly)`
    // and expose zero media proxy ports!
    let relay_route = transport
        .prepare_route(&RouteRequest::new("host-honest", vec![]))
        .await
        .unwrap();
    assert_eq!(relay_route.kind, RouteKind::Relay);
    assert_eq!(relay_route.stream_http_port, 0);
    assert_eq!(relay_route.stream_https_port, 0);
    assert_eq!(
        check_media_reachability(&relay_route),
        Err(MediaRouteUnreachableReason::RelayBusinessOnly)
    );
    assert_eq!(
        transport.check_media_reachability(&relay_route),
        Err(MediaRouteUnreachableReason::RelayBusinessOnly)
    );
    drop(relay_route);

    // Crafted fake-IP route without direct/mesh path returns NoDirectOrVirtualMeshPath.
    let bogus_proxy_route = PreparedRoute {
        dial_host: "198.18.0.1".to_string(),
        stream_http_port: 48189,
        stream_https_port: 48184,
        lan_ctrl_port: 48191,
        kind: RouteKind::LanDirect,
        is_remote: false,
        mtu_packet_size: 1392,
        candidate: ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: "198.18.0.1:48189".to_string(),
            priority: 100,
        },
        transport_name: "invalid",
        lease: Box::new(NoopRouteLease),
    };
    assert_eq!(
        check_media_reachability(&bogus_proxy_route),
        Err(MediaRouteUnreachableReason::NoDirectOrVirtualMeshPath)
    );

    // Candidate-level reachability helper honors the same boundary.
    assert_eq!(
        check_media_reachability_for_candidates(&[ConnectionCandidate {
            candidate_type: CandidateType::Relay,
            addr: "203.0.113.10:48191".to_string(),
            priority: 10,
        }]),
        Err(MediaRouteUnreachableReason::RelayBusinessOnly)
    );
    assert_eq!(
        check_media_reachability_for_candidates(&[ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: "198.18.0.1:48189".to_string(),
            priority: 100,
        }]),
        Err(MediaRouteUnreachableReason::NoDirectOrVirtualMeshPath)
    );
}

#[test]
fn weak_network_reconnect_policy_predictable_transitions_without_fake_abr() {
    let mut policy = WeakNetworkReconnectPolicy::new(QualityPreset::Original);
    assert_eq!(policy.current_preset(), QualityPreset::Original);
    assert_eq!(policy.state(), &WeakNetworkState::Steady);

    // 1. Healthy link stays Steady; a single transient spike does not trigger noise.
    assert_eq!(
        policy.observe(NetworkQualitySample::healthy(12)),
        WeakNetworkState::Steady
    );
    assert_eq!(
        policy.observe(NetworkQualitySample::degraded(110, 4, 60)),
        WeakNetworkState::Steady
    );

    // 2. Sustained high RTT / frame drops -> DegradedNotice.
    let notice = policy.observe(NetworkQualitySample::degraded(125, 5, 60));
    assert!(
        matches!(
            notice,
            WeakNetworkState::DegradedNotice {
                rtt_ms: Some(125),
                consecutive_degraded: 2,
                ..
            }
        ),
        "expected DegradedNotice on 2nd degraded sample, got {notice:?}"
    );

    // 3. Recovery hysteresis: 1-2 healthy samples don't flicker immediately, 3rd returns to Steady.
    assert!(matches!(
        policy.observe(NetworkQualitySample::healthy(18)),
        WeakNetworkState::DegradedNotice { .. }
    ));
    assert!(matches!(
        policy.observe(NetworkQualitySample::healthy(15)),
        WeakNetworkState::DegradedNotice { .. }
    ));
    assert_eq!(
        policy.observe(NetworkQualitySample::healthy(14)),
        WeakNetworkState::Steady
    );
    assert_eq!(policy.consecutive_degraded(), 0);

    // 4. Full progression: Steady -> DegradedNotice -> RecommendedDowngrade { Original -> Balanced } -> ReconnectRequired.
    assert_eq!(
        policy.observe(NetworkQualitySample::degraded(95, 3, 60)),
        WeakNetworkState::Steady
    );
    assert!(matches!(
        policy.observe(NetworkQualitySample::degraded(115, 4, 60)),
        WeakNetworkState::DegradedNotice {
            consecutive_degraded: 2,
            ..
        }
    ));
    assert!(matches!(
        policy.observe(NetworkQualitySample::degraded(140, 6, 60)),
        WeakNetworkState::DegradedNotice {
            consecutive_degraded: 3,
            ..
        }
    ));
    let downgrade = policy.observe(NetworkQualitySample::degraded(165, 8, 60));
    assert!(
        matches!(
            downgrade,
            WeakNetworkState::RecommendedDowngrade {
                from: QualityPreset::Original,
                to: QualityPreset::Balanced,
                ..
            }
        ),
        "expected RecommendedDowngrade Original -> Balanced, got {downgrade:?}"
    );
    // Honest boundary: policy MUST NOT silently mutate current_preset (no fake fixed-bitrate hot ABR).
    assert_eq!(policy.current_preset(), QualityPreset::Original);

    // Continued degradation + timeouts escalate to ReconnectRequired.
    assert!(matches!(
        policy.observe(NetworkQualitySample::timeout()),
        WeakNetworkState::RecommendedDowngrade {
            from: QualityPreset::Original,
            to: QualityPreset::Balanced,
            ..
        }
    ));
    let reconnect = policy.observe(NetworkQualitySample::timeout());
    assert!(
        matches!(
            reconnect,
            WeakNetworkState::ReconnectRequired {
                recommended_preset: QualityPreset::Balanced,
                consecutive_timeouts: 2,
                ..
            }
        ),
        "expected ReconnectRequired at Balanced, got {reconnect:?}"
    );
    // Sticky once ReconnectRequired until explicit reconnect is applied.
    assert!(matches!(
        policy.observe(NetworkQualitySample::healthy(10)),
        WeakNetworkState::ReconnectRequired { .. }
    ));

    // 5. Explicit reconnect applies Balanced and resets to Steady.
    policy.apply_reconnect(QualityPreset::Balanced);
    assert_eq!(policy.current_preset(), QualityPreset::Balanced);
    assert_eq!(policy.state(), &WeakNetworkState::Steady);
    assert_eq!(policy.consecutive_timeouts(), 0);

    // Second downgrade tier: Balanced -> Smooth.
    for _ in 0..3 {
        policy.observe(NetworkQualitySample::degraded(130, 5, 60));
    }
    let second_downgrade = policy.observe(NetworkQualitySample::degraded(150, 7, 60));
    assert!(
        matches!(
            second_downgrade,
            WeakNetworkState::RecommendedDowngrade {
                from: QualityPreset::Balanced,
                to: QualityPreset::Smooth,
                ..
            }
        ),
        "expected RecommendedDowngrade Balanced -> Smooth, got {second_downgrade:?}"
    );

    // 6. Three consecutive timeouts from any state immediately trigger ReconnectRequired.
    policy.apply_reconnect(QualityPreset::Smooth);
    assert_eq!(policy.current_preset(), QualityPreset::Smooth);

    // Already at lowest Smooth preset: NEVER emits a bogus Smooth -> Smooth downgrade!
    for i in 1..=5 {
        let st = policy.observe(NetworkQualitySample::degraded(190, 10, 60));
        assert!(
            !matches!(st, WeakNetworkState::RecommendedDowngrade { .. }),
            "must never emit bogus Smooth -> Smooth downgrade on sample #{i}, got {st:?}"
        );
    }
    let smooth_reconnect = policy.observe(NetworkQualitySample::degraded(210, 12, 60));
    assert!(
        matches!(
            smooth_reconnect,
            WeakNetworkState::ReconnectRequired {
                recommended_preset: QualityPreset::Smooth,
                ..
            }
        ),
        "expected ReconnectRequired at Smooth after sustained degradation, got {smooth_reconnect:?}"
    );

    // Verify fast timeout escalation (3 consecutive timeouts -> ReconnectRequired).
    policy.apply_reconnect(QualityPreset::Original);
    assert_eq!(
        policy.observe(NetworkQualitySample::timeout()),
        WeakNetworkState::Steady
    );
    assert!(matches!(
        policy.observe(NetworkQualitySample::timeout()),
        WeakNetworkState::DegradedNotice { .. }
    ));
    let fast_timeout = policy.observe(NetworkQualitySample::timeout());
    assert!(
        matches!(
            fast_timeout,
            WeakNetworkState::ReconnectRequired {
                recommended_preset: QualityPreset::Balanced,
                consecutive_timeouts: 3,
                ..
            }
        ),
        "expected ReconnectRequired after 3 consecutive timeouts, got {fast_timeout:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unified_route_selector_falls_back_to_p2p_relay_with_control_client_ticket_provider() {
    // 1. Spawn real linkpulse-server and register Alice + her host device + real SPKI-bound SessionGrant.
    let db = Database::open_in_memory().expect("in-memory sqlite");
    let state = AppState::new(
        db,
        format!("route-p4-i14-secret-{}", Uuid::new_v4().simple()),
    );
    let app = build_router(state);
    let srv_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind server");
    let srv_addr = srv_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(srv_listener, app).await.expect("serve");
    });
    let http_base = format!("http://{srv_addr}");
    let ws_base = format!("ws://{srv_addr}");

    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let alice: AuthResponse = http
        .post(format!("{http_base}/api/v1/auth/register"))
        .json(&RegisterRequest {
            account: format!("i14-alice-{}@example.com", Uuid::new_v4().simple()),
            password: "StrongPassword!123".to_string(),
            display_name: Some("Alice I14".to_string()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();

    let host_id =
        generate_self_signed_identity("host-i14-relay", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-i14-relay", &["localhost", "127.0.0.1"]).unwrap();

    let bus_handle =
        start_real_bus_server(host_id.clone(), vec![client_id.spki_sha256.clone()]).await;

    // Register host device over WS signaling so Control Server knows it is online & allow_remote=true.
    let mut ws_req = format!("{ws_base}/ws/v1/signal")
        .into_client_request()
        .unwrap();
    ws_req.headers_mut().insert(
        "Authorization",
        HeaderValue::from_str(&format!("Bearer {}", alice.access_token)).unwrap(),
    );
    let (mut ws_stream, _) = tokio_tungstenite::connect_async(ws_req)
        .await
        .expect("connect ws signaling");
    let _ = ws_stream.next().await; // Snapshot
    let reg_payload = DeviceRegisterPayload {
        device_id: host_id.device_id.clone(),
        name: "Alice I14 Host".to_string(),
        os: DeviceOs::Windows,
        os_version: "Windows 11".to_string(),
        display_label: "2560x1440 60Hz".to_string(),
        codec_label: "HEVC".to_string(),
        capabilities: DeviceCapabilities {
            os: DeviceOs::Windows,
            max_resolution: "2560x1440".to_string(),
            max_fps: 60,
            codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
            chroma_444: true,
            virtual_display: true,
        },
        candidates: vec![ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: format!("127.0.0.1:{}", bus_handle.local_addr().port()),
            priority: 100,
        }],
        mac_address: None,
        allow_remote: true,
        probe_port: None,
        apollo_http_port: Some(DEFAULT_LINKPULSE_HTTP_PORT),
        apollo_https_port: Some(DEFAULT_LINKPULSE_HTTPS_PORT),
    };
    ws_stream
        .send(WsMessage::Text(
            serde_json::to_string(&SignalingMessage::RegisterDevice {
                device: reg_payload,
            })
            .unwrap()
            .into(),
        ))
        .await
        .unwrap();
    let _ = ws_stream.next().await;
    let _ = ws_stream.next().await;

    // Create a real SPKI-bound SessionGrant via ControlClient (`POST /api/v1/sessions`).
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
                client_name: Some("I14 Controller".to_string()),
                controller_spki_sha256: Some(client_id.spki_sha256.clone()),
                requested_permissions: Some(SessionPermission::control_only()),
            },
        )
        .await
        .expect("create real SessionGrant");

    // 2. Start production AuthenticatedRelayEndpoint backed by ControlClientRelayTicketVerifier.
    let server_verifier = Arc::new(
        ControlClientRelayTicketVerifier::new(
            control_client.clone(),
            &alice.access_token,
            "",
        )
        .expect("verifier"),
    );
    let relay_endpoint = AuthenticatedRelayEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        bus_handle.local_addr(),
        Arc::clone(&server_verifier) as Arc<dyn RelayTicketVerifier>,
    )
    .await
    .expect("start AuthenticatedRelayEndpoint");
    server_verifier.set_relay_url(relay_endpoint.relay_url());

    // 3. Construct production ControlClientRelayTicketProvider + P2pRelayTransport.
    let ticket_provider = Arc::new(
        ControlClientRelayTicketProvider::new(
            control_client,
            &alice.access_token,
            &client_id.spki_sha256,
        )
        .expect("ticket provider")
        .with_session_grant(&grant)
        .with_relay_hint_url(relay_endpoint.relay_url()),
    );
    let relay_transport = Arc::new(
        P2pRelayTransport::default()
            .with_trusted_server_url(http_base.clone())
            .with_ticket_provider(Arc::clone(&ticket_provider) as Arc<dyn RelayTicketProvider>)
            .with_expected_server_spki(host_id.spki_sha256.clone())
            .with_controller_spki(client_id.spki_sha256.clone()),
    );

    // 4a. UnifiedRouteSelector::new() + set_relay_transport() falls back cleanly when LAN/mesh are absent.
    let selector = UnifiedRouteSelector::new();
    selector.set_relay_transport(Some(Arc::clone(&relay_transport)));
    assert!(selector.has_relay_transport());

    let mut clash_only_req = RouteRequest::new(
        &host_id.device_id,
        vec![ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: "198.18.0.1:48189".to_string(),
            priority: 300,
        }],
    );
    clash_only_req.expected_host_spki = Some(host_id.spki_sha256.clone());

    let relay_route = {
        let _env_lock = relay_url_env_lock().lock().await;
        let _env_guard = RelayUrlEnvGuard::set(&relay_endpoint.relay_url());
        selector
            .prepare_route(&clash_only_req)
            .await
            .expect("UnifiedRouteSelector falls back to P2pRelayTransport")
    };
    let issued_ticket = ticket_provider
        .last_ticket()
        .expect("ControlClientRelayTicketProvider recorded issued ticket");
    server_verifier.register_ticket_metadata(&issued_ticket, Some(grant.expires_at));

    assert_eq!(relay_route.kind, RouteKind::Relay);
    assert_eq!(relay_route.stream_http_port, 0);
    assert_eq!(relay_route.stream_https_port, 0);
    assert_eq!(relay_route.mtu_packet_size, 1024);
    assert_eq!(
        selector.check_media_reachability(&relay_route),
        Err(MediaRouteUnreachableReason::RelayBusinessOnly)
    );
    let (_cli1, _ctrl1) = run_control_ping_pong(
        &relay_route,
        &client_id,
        &host_id.spki_sha256,
        &host_id.device_id,
    )
    .await;
    assert_eq!(relay_endpoint.verified_handshakes(), 1);
    drop(relay_route);

    // 4b. UnifiedRouteSelector::with_relay_transport() with direct reachability probe falls back
    //     automatically to RouteKind::Relay when LAN and virtual-mesh endpoints are unreachable!
    let dead_lan = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_lan_port = dead_lan.local_addr().unwrap().port();
    drop(dead_lan);
    let dead_mesh = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_mesh_port = dead_mesh.local_addr().unwrap().port();
    drop(dead_mesh);

    let probing_selector = UnifiedRouteSelector::with_relay_transport(Arc::clone(&relay_transport))
        .with_direct_probe_timeout(Some(Duration::from_millis(200)));

    let mut unreachable_req = RouteRequest::new(
        &host_id.device_id,
        vec![
            ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: format!("127.0.0.1:{dead_lan_port}"),
                priority: 120,
            },
            ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr: format!("127.0.0.1:{dead_mesh_port}"),
                priority: 80,
            },
        ],
    );
    unreachable_req.lan_ctrl_port = dead_lan_port;
    unreachable_req.expected_host_spki = Some(host_id.spki_sha256.clone());

    let probed_relay_route = {
        let _env_lock = relay_url_env_lock().lock().await;
        let _env_guard = RelayUrlEnvGuard::set(&relay_endpoint.relay_url());
        probing_selector
            .prepare_route(&unreachable_req)
            .await
            .expect("probing selector falls back to Relay when LAN and mesh are unreachable")
    };
    let issued_ticket2 = ticket_provider
        .last_ticket()
        .expect("second issued ticket");
    server_verifier.register_ticket_metadata(&issued_ticket2, Some(grant.expires_at));

    assert_eq!(probed_relay_route.kind, RouteKind::Relay);
    assert_eq!(
        probing_selector.check_media_reachability(&probed_relay_route),
        Err(MediaRouteUnreachableReason::RelayBusinessOnly)
    );
    let (_cli2, _ctrl2) = run_control_ping_pong(
        &probed_relay_route,
        &client_id,
        &host_id.spki_sha256,
        &host_id.device_id,
    )
    .await;
    assert_eq!(relay_endpoint.verified_handshakes(), 2);
    assert_eq!(relay_endpoint.rejected_handshakes(), 0);

    drop(probed_relay_route);
    drop(ws_stream);
    bus_handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_rejects_unauthenticated_forged_revoked_expired_and_spki_mismatched_before_bridging_any_byte() {
    let host_id =
        generate_self_signed_identity("host-i15-auth", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-i15-auth", &["localhost", "127.0.0.1"]).unwrap();
    let rogue_id =
        generate_self_signed_identity("ctrl-i15-rogue", &["localhost", "127.0.0.1"]).unwrap();

    let bus_handle =
        start_real_bus_server(host_id.clone(), vec![client_id.spki_sha256.clone()]).await;

    let verifier = Arc::new(StaticRelayTicketVerifier::new());
    let endpoint = AuthenticatedRelayEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        bus_handle.local_addr(),
        Arc::clone(&verifier) as Arc<dyn RelayTicketVerifier>,
    )
    .await
    .expect("start AuthenticatedRelayEndpoint");

    let valid_ticket = make_relay_ticket(
        &host_id.device_id,
        &client_id.spki_sha256,
        endpoint.relay_url(),
        "lpr1.valid-signed-token-001",
    );
    verifier.register_ticket(valid_ticket.clone(), None);

    // 1. Missing preamble / raw TLS ClientHello bytes sent directly to relay endpoint -> rejected
    //    immediately with ZERO bytes bridged.
    {
        let mut raw = TcpStream::connect(endpoint.local_addr()).await.unwrap();
        let fake_tls_client_hello = b"\x16\x03\x01\x00\x10\x01\x00\x00\x0c\x03\x03raw-tls-hello";
        raw.write_all(fake_tls_client_hello).await.unwrap();
        let mut resp = String::new();
        let _ = tokio::time::timeout(Duration::from_secs(2), BufReader::new(&mut raw).read_line(&mut resp))
            .await
            .expect("raw TLS rejection must not hang");
        assert!(
            resp.starts_with("ERR "),
            "expected ERR response for raw TLS ClientHello, got {resp:?}"
        );
    }

    // 2. Forged/tampered token in LP-RELAY-V1 preamble -> rejected before bridging any byte.
    {
        let mut forged = valid_ticket.clone();
        forged.token = "lpr1.forged-tampered-token".to_string();
        let line = format_lprelay_handshake(&forged).unwrap();
        let mut s = TcpStream::connect(endpoint.local_addr()).await.unwrap();
        s.write_all(line.as_bytes()).await.unwrap();
        s.write_all(b"\x16\x03\x01should-never-be-bridged").await.unwrap();
        let mut resp = String::new();
        let _ = BufReader::new(&mut s).read_line(&mut resp).await;
        assert!(resp.starts_with("ERR "), "expected ERR on forged token, got {resp:?}");
    }

    // 3. SPKI-mismatched LP-RELAY-V1 preamble (valid ticket_id + token, wrong controller SPKI)
    //    -> rejected before bridging any byte!
    {
        let mut wrong_spki = valid_ticket.clone();
        wrong_spki.controller_spki_sha256 = rogue_id.spki_sha256.clone();
        let line = format_lprelay_handshake(&wrong_spki).unwrap();
        let mut s = TcpStream::connect(endpoint.local_addr()).await.unwrap();
        s.write_all(line.as_bytes()).await.unwrap();
        let mut resp = String::new();
        let _ = BufReader::new(&mut s).read_line(&mut resp).await;
        assert!(resp.starts_with("ERR "), "expected ERR on SPKI mismatch, got {resp:?}");
    }

    // 4. Expired associated grant (ticket unexpired, grant already expired) -> rejected before bridging.
    let expired_grant_ticket = make_relay_ticket(
        &host_id.device_id,
        &client_id.spki_sha256,
        endpoint.relay_url(),
        "lpr1.expired-grant-token",
    );
    verifier.register_ticket(
        expired_grant_ticket.clone(),
        Some(Utc::now() - ChronoDuration::seconds(2)),
    );
    {
        let line = format_lprelay_handshake(&expired_grant_ticket).unwrap();
        let mut s = TcpStream::connect(endpoint.local_addr()).await.unwrap();
        s.write_all(line.as_bytes()).await.unwrap();
        let mut resp = String::new();
        let _ = BufReader::new(&mut s).read_line(&mut resp).await;
        assert!(resp.starts_with("ERR "), "expected ERR on expired grant, got {resp:?}");
    }

    // 5. Revoked ticket -> rejected before bridging any byte.
    let revoked_ticket = make_relay_ticket(
        &host_id.device_id,
        &client_id.spki_sha256,
        endpoint.relay_url(),
        "lpr1.revoked-token",
    );
    verifier.register_ticket(revoked_ticket.clone(), None);
    verifier.revoke_ticket(revoked_ticket.ticket_id);
    {
        let line = format_lprelay_handshake(&revoked_ticket).unwrap();
        let mut s = TcpStream::connect(endpoint.local_addr()).await.unwrap();
        s.write_all(line.as_bytes()).await.unwrap();
        let mut resp = String::new();
        let _ = BufReader::new(&mut s).read_line(&mut resp).await;
        assert!(resp.starts_with("ERR "), "expected ERR on revoked ticket, got {resp:?}");
    }

    // Wait briefly so all rejected connection handlers finalize counters, then assert ZERO bytes
    // were bridged across all 5 unauthorized attempts!
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(endpoint.verified_handshakes(), 0);
    assert_eq!(endpoint.rejected_handshakes(), 5);
    assert_eq!(
        endpoint.bridged_bytes(),
        0,
        "ZERO bytes may be bridged for missing/forged/SPKI-mismatched/expired/revoked handshakes"
    );

    // 6. Legitimate authenticated LP-RELAY-V1 connection succeeds and bridges TLS 1.3 + h2 mTLS.
    let transport = P2pRelayTransport::default()
        .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(valid_ticket)))
        .with_ticket_verifier(Arc::clone(&verifier) as Arc<dyn RelayTicketVerifier>)
        .with_allowed_relay_origins(vec![endpoint.relay_url()])
        .with_expected_server_spki(host_id.spki_sha256.clone())
        .with_controller_spki(client_id.spki_sha256.clone());
    let route = transport
        .prepare_route(&RouteRequest::new(&host_id.device_id, vec![]))
        .await
        .expect("legitimate authenticated relay route");
    let (_cli, _ctrl) =
        run_control_ping_pong(&route, &client_id, &host_id.spki_sha256, &host_id.device_id).await;
    assert_eq!(endpoint.verified_handshakes(), 1);
    assert!(endpoint.bridged_bytes() > 0);

    drop(route);
    bus_handle.shutdown();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn relay_bridge_terminates_live_tunnel_at_min_ticket_or_grant_expiry() {
    let host_id =
        generate_self_signed_identity("host-i15-ttl", &["localhost", "127.0.0.1"]).unwrap();
    let client_id =
        generate_self_signed_identity("ctrl-i15-ttl", &["localhost", "127.0.0.1"]).unwrap();

    let bus_handle =
        start_real_bus_server(host_id.clone(), vec![client_id.spki_sha256.clone()]).await;

    let verifier = Arc::new(StaticRelayTicketVerifier::new());
    let endpoint = AuthenticatedRelayEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        bus_handle.local_addr(),
        Arc::clone(&verifier) as Arc<dyn RelayTicketVerifier>,
    )
    .await
    .expect("start AuthenticatedRelayEndpoint");

    // Case 1: grant_expires_at (1s) < ticket.expires_at (60s) -> bridge MUST terminate at grant_expires_at!
    {
        let now = Utc::now();
        let grant_deadline = now + ChronoDuration::milliseconds(900);
        let mut ticket = make_relay_ticket(
            &host_id.device_id,
            &client_id.spki_sha256,
            endpoint.relay_url(),
            "lpr1.grant-shorter-than-ticket",
        );
        ticket.expires_at = now + ChronoDuration::seconds(60);
        verifier.register_ticket(ticket.clone(), Some(grant_deadline));

        let provider = Arc::new(
            StaticRelayTicketProvider::new(ticket).with_grant_expires_at(grant_deadline),
        );
        let transport = P2pRelayTransport::default()
            .with_ticket_provider(provider)
            .with_ticket_verifier(Arc::clone(&verifier) as Arc<dyn RelayTicketVerifier>)
            .with_allowed_relay_origins(vec![endpoint.relay_url()])
            .with_expected_server_spki(host_id.spki_sha256.clone())
            .with_controller_spki(client_id.spki_sha256.clone());

        let route = transport
            .prepare_route(&RouteRequest::new(&host_id.device_id, vec![]))
            .await
            .expect("prepare route with grant_deadline < ticket.expires_at");
        let metrics = transport.last_relay_metrics().unwrap();
        assert_eq!(metrics.effective_expires_at(), grant_deadline);

        let (live_cli, mut live_ctrl) =
            run_control_ping_pong(&route, &client_id, &host_id.spki_sha256, &host_id.device_id)
                .await;
        assert!(!metrics.is_closed());
        assert!(!metrics.is_expired());

        // Wait past grant_deadline (well before ticket.expires_at = +60s).
        let mut expired = false;
        for _ in 0..50 {
            if metrics.is_closed() && metrics.is_expired() {
                expired = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            expired,
            "RelayBusBridge MUST terminate immediately at grant_expires_at (min deadline), stats={:?}",
            metrics.snapshot()
        );

        let ping_after_exp = tokio::time::timeout(
            Duration::from_secs(2),
            live_cli.ping(&mut live_ctrl, 777),
        )
        .await
        .expect("ping after grant expiry must not hang");
        assert!(
            ping_after_exp.is_err(),
            "live bridged BusClient must terminate when grant_expires_at elapses"
        );
        assert!(
            TcpStream::connect(metrics.local_addr()).await.is_err(),
            "expired bridge must stop accepting new connections"
        );
        drop(route);
    }

    // Case 2: ticket.expires_at (1s) < grant_expires_at (60s) -> bridge MUST terminate at ticket.expires_at!
    {
        let now = Utc::now();
        let ticket_deadline = now + ChronoDuration::milliseconds(900);
        let grant_deadline = now + ChronoDuration::seconds(60);
        let mut ticket = make_relay_ticket(
            &host_id.device_id,
            &client_id.spki_sha256,
            endpoint.relay_url(),
            "lpr1.ticket-shorter-than-grant",
        );
        ticket.expires_at = ticket_deadline;
        verifier.register_ticket(ticket.clone(), Some(grant_deadline));

        let transport = P2pRelayTransport::default()
            .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(ticket)))
            .with_grant_expires_at(grant_deadline)
            .with_ticket_verifier(Arc::clone(&verifier) as Arc<dyn RelayTicketVerifier>)
            .with_allowed_relay_origins(vec![endpoint.relay_url()])
            .with_expected_server_spki(host_id.spki_sha256.clone())
            .with_controller_spki(client_id.spki_sha256.clone());

        let route = transport
            .prepare_route(&RouteRequest::new(&host_id.device_id, vec![]))
            .await
            .expect("prepare route with ticket_deadline < grant_deadline");
        let metrics = transport.last_relay_metrics().unwrap();
        assert_eq!(metrics.effective_expires_at(), ticket_deadline);

        let (live_cli, mut live_ctrl) =
            run_control_ping_pong(&route, &client_id, &host_id.spki_sha256, &host_id.device_id)
                .await;

        let mut expired = false;
        for _ in 0..50 {
            if metrics.is_closed() && metrics.is_expired() {
                expired = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            expired,
            "RelayBusBridge MUST terminate immediately at ticket.expires_at (min deadline), stats={:?}",
            metrics.snapshot()
        );

        let ping_after_exp = tokio::time::timeout(
            Duration::from_secs(2),
            live_cli.ping(&mut live_ctrl, 888),
        )
        .await
        .expect("ping after ticket expiry must not hang");
        assert!(
            ping_after_exp.is_err(),
            "live bridged BusClient must terminate when ticket.expires_at elapses"
        );
        drop(route);
    }

    bus_handle.shutdown();
}
