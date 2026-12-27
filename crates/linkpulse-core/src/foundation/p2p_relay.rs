use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use futures_util::{SinkExt, StreamExt};
use linkpulse_proto::{
    CandidateType, ConnectionCandidate, MediaRouteUnreachableReason, QualityPreset, RelayTicket,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

use crate::foundation::tls::{normalize_spki_sha256, verify_spki_sha256_constant_time};
use crate::network::{classify_ipv4_addr, is_proxy_tun_ipv4, EndpointKind};
use crate::transport::{
    build_prepared_route, NoopRouteLease, PreparedRoute, ResolvedRoute, RouteKind, RouteLease,
    RouteRequest, TransportError, TransportLayer,
};

const REMOTE_MTU_PACKET_SIZE: u16 = 1024;
const DEFAULT_RELAY_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const LPRELAY_PROTOCOL_PREFIX: &str = "LPRELAY/1";
const MAX_LPRELAY_RESPONSE_BYTES: usize = 256;
const WS_CHUNK_SIZE: usize = 32 * 1024;

pub const TRANSPORT_NAME_LAN_DIRECT: &str = "lan-direct-v1";
pub const TRANSPORT_NAME_P2P_VIRTUAL: &str = "p2p-virtual-v1";
pub const TRANSPORT_NAME_BUSINESS_RELAY: &str = "p4-business-relay-v1";
pub const LEASE_LABEL_RELAY_BUS_BRIDGE: &str = "p4-relay-bus-bridge";

/// Asynchronous provider supplying SPKI-bound [`RelayTicket`]s when neither physical LAN nor
/// existing virtual-mesh direct candidates are reachable.
#[async_trait]
pub trait RelayTicketProvider: Send + Sync + fmt::Debug {
    /// Requests a short-lived SPKI-bound [`RelayTicket`] for the target device in `req`.
    ///
    /// Returning `Ok(None)` indicates no relay ticket is available for this target.
    async fn acquire_ticket(
        &self,
        req: &RouteRequest,
    ) -> Result<Option<RelayTicket>, TransportError>;

    /// Optional synchronous hint returning a [`CandidateType::Relay`] candidate for
    /// [`TransportLayer::select_route`] when callers inspect candidate ranking without full
    /// route preparation.
    fn peek_relay_candidate(&self) -> Option<ConnectionCandidate> {
        None
    }
}

/// In-memory [`RelayTicketProvider`] backed by a rotatable [`RelayTicket`] slot.
#[derive(Debug, Default)]
pub struct StaticRelayTicketProvider {
    ticket: RwLock<Option<RelayTicket>>,
}

impl StaticRelayTicketProvider {
    pub fn new(ticket: RelayTicket) -> Self {
        Self {
            ticket: RwLock::new(Some(ticket)),
        }
    }

    pub fn empty() -> Self {
        Self {
            ticket: RwLock::new(None),
        }
    }

    pub fn set_ticket(&self, ticket: Option<RelayTicket>) {
        *self.ticket.write().unwrap_or_else(|e| e.into_inner()) = ticket;
    }

    pub fn current_ticket(&self) -> Option<RelayTicket> {
        self.ticket
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[async_trait]
impl RelayTicketProvider for StaticRelayTicketProvider {
    async fn acquire_ticket(
        &self,
        req: &RouteRequest,
    ) -> Result<Option<RelayTicket>, TransportError> {
        let maybe_ticket = self.current_ticket();
        match maybe_ticket {
            Some(ticket) if ticket.target_device_id == req.target_device_id => Ok(Some(ticket)),
            Some(ticket) => Err(TransportError::DialFailed(format!(
                "中转票据目标设备不匹配: ticket={}, request={}",
                ticket.target_device_id, req.target_device_id
            ))),
            None => Ok(None),
        }
    }

    fn peek_relay_candidate(&self) -> Option<ConnectionCandidate> {
        let ticket = self.current_ticket()?;
        if !ticket.supports_business_bus || ticket.expires_at <= Utc::now() {
            return None;
        }
        Some(ConnectionCandidate {
            candidate_type: CandidateType::Relay,
            addr: ticket.relay_url,
            priority: 10,
        })
    }
}

/// Configuration for [`P2pRelayTransport`].
#[derive(Clone)]
pub struct P2pRelayConfig {
    /// Optional provider supplying SPKI-bound business-bus [`RelayTicket`]s.
    pub ticket_provider: Option<Arc<dyn RelayTicketProvider>>,
    /// Additional allowed virtual-mesh candidates (Tailscale / WireGuard / ZeroTier / EasyTier)
    /// merged into candidate ranking. Proxy fake-IP TUN addresses (`198.18.0.0/15`) are always
    /// rejected even if passed here.
    pub allowed_virtual_candidates: Vec<ConnectionCandidate>,
    /// Optional explicit IP allowlist restricting which virtual-mesh candidates may be chosen.
    /// When `None`, any non-proxy-TUN virtual-mesh candidate is allowed.
    pub virtual_mesh_allowlist: Option<Vec<IpAddr>>,
    /// Expected pinned target host SPKI SHA-256 fingerprint (`spki-<64hex>`).
    /// Enforced consistently across LAN -> virtual-mesh -> Relay transitions so identity never
    /// downgrades.
    pub expected_server_spki: Option<String>,
    /// Optional local controller SPKI SHA-256 fingerprint checked against
    /// [`RelayTicket::controller_spki_sha256`].
    pub controller_spki_sha256: Option<String>,
    /// Upstream connect/handshake timeout used by [`RelayBusBridge`].
    pub relay_dial_timeout: Duration,
}

impl Default for P2pRelayConfig {
    fn default() -> Self {
        Self {
            ticket_provider: None,
            allowed_virtual_candidates: Vec::new(),
            virtual_mesh_allowlist: None,
            expected_server_spki: None,
            controller_spki_sha256: None,
            relay_dial_timeout: DEFAULT_RELAY_DIAL_TIMEOUT,
        }
    }
}

impl fmt::Debug for P2pRelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P2pRelayConfig")
            .field("has_ticket_provider", &self.ticket_provider.is_some())
            .field(
                "allowed_virtual_candidates",
                &self.allowed_virtual_candidates,
            )
            .field("virtual_mesh_allowlist", &self.virtual_mesh_allowlist)
            .field("expected_server_spki", &self.expected_server_spki)
            .field("controller_spki_sha256", &self.controller_spki_sha256)
            .field("relay_dial_timeout", &self.relay_dial_timeout)
            .finish()
    }
}

/// Cross-network P2P / virtual-mesh / driverless `:48191` encrypted business-relay transport.
///
/// Routing priority and honest capability boundary:
/// 1. Physical LAN direct (`RouteKind::LanDirect`, MTU `1392`, media + `:48191` business bus).
/// 2. Existing virtual mesh (`CandidateType::P2pVirtual`, Tailscale `100.64.0.0/10`, WireGuard,
///    ZeroTier, EasyTier; Clash fake-IP `198.18.0.0/15` strictly rejected; `RouteKind::P2pTunnel`,
///    MTU `1024`, media + `:48191` business bus).
/// 3. Driverless encrypted `:48191` business relay via [`RelayBusBridge`] + RAII
///    [`RelayRouteLease`] (`RouteKind::Relay`, MTU `1024`, `:48191` business bus ONLY;
///    0 Moonlight C patches, 0 7-port loopback media proxies).
pub struct P2pRelayTransport {
    config: P2pRelayConfig,
    last_relay_metrics: Mutex<Option<RelayBridgeMetrics>>,
}

impl Default for P2pRelayTransport {
    fn default() -> Self {
        Self::new(P2pRelayConfig::default())
    }
}

impl fmt::Debug for P2pRelayTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P2pRelayTransport")
            .field("config", &self.config)
            .finish()
    }
}

impl P2pRelayTransport {
    /// Creates a new [`P2pRelayTransport`] with the given [`P2pRelayConfig`].
    pub fn new(config: P2pRelayConfig) -> Self {
        Self {
            config,
            last_relay_metrics: Mutex::new(None),
        }
    }

    /// Injects a [`RelayTicketProvider`] for Tier-3 driverless business-bus relay fallback.
    pub fn with_ticket_provider(mut self, provider: Arc<dyn RelayTicketProvider>) -> Self {
        self.config.ticket_provider = Some(provider);
        self
    }

    /// Injects additional allowed virtual-mesh candidates (proxy TUN `198.18.0.0/15` is always
    /// filtered out).
    pub fn with_allowed_virtual_candidates(
        mut self,
        candidates: Vec<ConnectionCandidate>,
    ) -> Self {
        self.config.allowed_virtual_candidates = candidates;
        self
    }

    /// Restricts Tier-2 virtual-mesh routing to the given allowlist of IP addresses.
    pub fn with_virtual_mesh_allowlist(mut self, ips: Vec<IpAddr>) -> Self {
        self.config.virtual_mesh_allowlist = Some(ips);
        self
    }

    /// Pins the expected remote host SPKI SHA-256 fingerprint enforced across all route tiers.
    pub fn with_expected_server_spki(mut self, spki_sha256: impl Into<String>) -> Self {
        self.config.expected_server_spki = Some(spki_sha256.into());
        self
    }

    /// Pins the expected local controller SPKI SHA-256 fingerprint verified against `RelayTicket`.
    pub fn with_controller_spki(mut self, spki_sha256: impl Into<String>) -> Self {
        self.config.controller_spki_sha256 = Some(spki_sha256.into());
        self
    }

    /// Configures the upstream connect/handshake timeout for [`RelayBusBridge`].
    pub fn with_relay_dial_timeout(mut self, timeout: Duration) -> Self {
        self.config.relay_dial_timeout = timeout;
        self
    }

    /// Returns the configured expected server SPKI SHA-256 fingerprint, if any.
    pub fn expected_server_spki(&self) -> Option<&str> {
        self.config.expected_server_spki.as_deref()
    }

    /// Returns a read-only handle to the most recently spawned [`RelayBusBridge`]'s lifecycle and
    /// byte counters, if any.
    pub fn last_relay_metrics(&self) -> Option<RelayBridgeMetrics> {
        self.last_relay_metrics
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Evaluates Moonlight media reachability for a prepared route under the honest P4 boundary.
    pub fn check_media_reachability(
        &self,
        route: &PreparedRoute,
    ) -> Result<(), MediaRouteUnreachableReason> {
        check_media_reachability(route)
    }

    fn merge_candidates(&self, input: &[ConnectionCandidate]) -> Vec<ConnectionCandidate> {
        let mut merged = Vec::with_capacity(
            input.len() + self.config.allowed_virtual_candidates.len(),
        );
        for c in input {
            merged.push(c.clone());
        }
        for extra in &self.config.allowed_virtual_candidates {
            if let Some(existing) = merged
                .iter_mut()
                .find(|c| c.candidate_type == extra.candidate_type && c.addr == extra.addr)
            {
                existing.priority = existing.priority.max(extra.priority);
            } else {
                merged.push(extra.clone());
            }
        }
        merged
    }

    fn is_virtual_candidate_allowed(&self, candidate: &ConnectionCandidate) -> bool {
        if is_blocked_candidate(candidate) {
            return false;
        }
        let Some(ref allowlist) = self.config.virtual_mesh_allowlist else {
            return true;
        };
        if self
            .config
            .allowed_virtual_candidates
            .iter()
            .any(|extra| extra.addr == candidate.addr && !is_blocked_candidate(extra))
        {
            return true;
        }
        candidate_ip(candidate).is_some_and(|ip| allowlist.contains(&ip))
    }

    fn select_tier1_or_tier2(&self, merged: &[ConnectionCandidate]) -> Option<ResolvedRoute> {
        // Tier 1: Physical LAN direct (`LanDirect`, MTU 1392).
        if let Some(lan) = merged
            .iter()
            .filter(|c| !is_blocked_candidate(c))
            .filter(|c| classify_candidate_route_kind(c) == RouteKind::LanDirect)
            .max_by_key(|c| {
                let v4_tiebreak = u8::from(candidate_ipv4(c).is_some());
                (c.priority, v4_tiebreak)
            })
        {
            return Some(ResolvedRoute {
                candidate: lan.clone(),
                transport_name: TRANSPORT_NAME_LAN_DIRECT,
            });
        }

        // Tier 2: Existing virtual mesh (`P2pTunnel`, MTU 1024; Tailscale / WireGuard / ZeroTier / EasyTier).
        if let Some(p2p) = merged
            .iter()
            .filter(|c| classify_candidate_route_kind(c) == RouteKind::P2pTunnel)
            .filter(|c| self.is_virtual_candidate_allowed(c))
            .max_by_key(|c| {
                let v4_tiebreak = u8::from(candidate_ipv4(c).is_some());
                (c.priority, v4_tiebreak)
            })
        {
            let mut normalized = p2p.clone();
            normalized.candidate_type = CandidateType::P2pVirtual;
            return Some(ResolvedRoute {
                candidate: normalized,
                transport_name: TRANSPORT_NAME_P2P_VIRTUAL,
            });
        }

        None
    }

    fn select_relay_candidate(&self, merged: &[ConnectionCandidate]) -> Option<ConnectionCandidate> {
        merged
            .iter()
            .filter(|c| c.candidate_type == CandidateType::Relay)
            .filter(|c| !is_blocked_candidate(c))
            .max_by_key(|c| c.priority)
            .cloned()
    }
}

#[async_trait]
impl TransportLayer for P2pRelayTransport {
    async fn select_route(
        &self,
        candidates: &[ConnectionCandidate],
    ) -> Result<ResolvedRoute, TransportError> {
        let merged = self.merge_candidates(candidates);
        if let Some(direct_or_virtual) = self.select_tier1_or_tier2(&merged) {
            return Ok(direct_or_virtual);
        }

        if let Some(relay) = self.select_relay_candidate(&merged) {
            return Ok(ResolvedRoute {
                candidate: relay,
                transport_name: TRANSPORT_NAME_BUSINESS_RELAY,
            });
        }

        if let Some(ref provider) = self.config.ticket_provider {
            if let Some(relay) = provider.peek_relay_candidate() {
                if !is_blocked_candidate(&relay) {
                    return Ok(ResolvedRoute {
                        candidate: relay,
                        transport_name: TRANSPORT_NAME_BUSINESS_RELAY,
                    });
                }
            }
        }

        Err(TransportError::NoReachableCandidate)
    }

    async fn prepare_route(&self, req: &RouteRequest) -> Result<PreparedRoute, TransportError> {
        // Validate SPKI pin consistency up front so switching between LAN, virtual mesh, and
        // Relay can NEVER silently swap or downgrade the expected host identity.
        let expected_server_spki = resolve_expected_server_spki(
            self.config.expected_server_spki.as_deref(),
            req.expected_host_spki.as_deref(),
        )?;

        let merged = self.merge_candidates(&req.candidates);

        // Tier 1 (LAN) & Tier 2 (Virtual Mesh): direct dial without starting any relay bridge.
        if let Some(resolved) = self.select_tier1_or_tier2(&merged) {
            return Ok(build_prepared_route(
                resolved,
                req,
                Box::new(NoopRouteLease),
            ));
        }

        // Tier 3 (Business Relay): requires a valid SPKI-bound RelayTicket and pinned server SPKI.
        let relay_candidate = self.select_relay_candidate(&merged);
        let Some(ref provider) = self.config.ticket_provider else {
            return if relay_candidate.is_some() {
                Err(TransportError::DialFailed(
                    "缺少业务中转票据提供者 (RelayTicketProvider)，拒绝无票据建立 :48191 中转"
                        .to_string(),
                ))
            } else {
                Err(TransportError::NoReachableCandidate)
            };
        };

        let Some(ticket) = provider.acquire_ticket(req).await? else {
            return Err(TransportError::NoReachableCandidate);
        };

        let pinned_server_spki = expected_server_spki.ok_or_else(|| {
            TransportError::DialFailed(
                "建立 :48191 业务中转路径必须固定预期服务端 SPKI 指纹，拒绝降级身份校验"
                    .to_string(),
            )
        })?;

        validate_relay_ticket(
            &ticket,
            req,
            self.config.controller_spki_sha256.as_deref(),
        )?;

        if ticket.supports_media_direct {
            tracing::warn!(
                ticket_id = %ticket.ticket_id,
                target_device_id = %ticket.target_device_id,
                "RelayTicket claimed supports_media_direct=true, but P4 enforces honest business-only relay (0 media proxies)"
            );
        }

        let endpoint = RelayEndpoint::parse(&ticket.relay_url)?;
        let bridge = RelayBusBridge::start(
            endpoint,
            ticket.clone(),
            Some(pinned_server_spki),
            self.config.relay_dial_timeout,
        )
        .await?;

        let bridge_addr = bridge.local_addr();
        let metrics = bridge.metrics();
        if let Ok(mut guard) = self.last_relay_metrics.lock() {
            *guard = Some(metrics);
        }
        let lease = bridge.into_lease();

        let priority = relay_candidate.map_or(10, |c| c.priority);
        Ok(PreparedRoute {
            dial_host: bridge_addr.ip().to_string(),
            // Honest P4 boundary: ZERO media ports are proxied over Relay. Only `:48191`
            // business bus is bridged on `lan_ctrl_port`.
            stream_http_port: 0,
            stream_https_port: 0,
            lan_ctrl_port: bridge_addr.port(),
            kind: RouteKind::Relay,
            is_remote: true,
            mtu_packet_size: REMOTE_MTU_PACKET_SIZE,
            candidate: ConnectionCandidate {
                candidate_type: CandidateType::Relay,
                addr: ticket.relay_url,
                priority,
            },
            transport_name: TRANSPORT_NAME_BUSINESS_RELAY,
            lease: Box::new(lease),
        })
    }
}

/// Checks whether Moonlight media streaming can honestly run over `route`.
///
/// - `RouteKind::LanDirect` and `RouteKind::P2pTunnel` (existing virtual mesh such as Tailscale /
///   WireGuard / ZeroTier / EasyTier) support direct Moonlight media + `:48191` business bus.
/// - `RouteKind::Relay` is strictly a driverless `:48191` encrypted business-bus tunnel and NEVER
///   fabricates a 7-port loopback media proxy, so it explicitly returns
///   `Err(MediaRouteUnreachableReason::RelayBusinessOnly)`.
pub fn check_media_reachability(route: &PreparedRoute) -> Result<(), MediaRouteUnreachableReason> {
    match route.kind {
        RouteKind::Relay => Err(MediaRouteUnreachableReason::RelayBusinessOnly),
        RouteKind::LanDirect | RouteKind::P2pTunnel => {
            let trimmed = route.dial_host.trim();
            if trimmed.is_empty() || is_blocked_host_str(trimmed) {
                return Err(MediaRouteUnreachableReason::NoDirectOrVirtualMeshPath);
            }
            if route.stream_http_port == 0 || route.stream_https_port == 0 {
                return Err(MediaRouteUnreachableReason::NoDirectOrVirtualMeshPath);
            }
            Ok(())
        }
    }
}

/// Evaluates media reachability directly from raw candidates before route preparation.
pub fn check_media_reachability_for_candidates(
    candidates: &[ConnectionCandidate],
) -> Result<(), MediaRouteUnreachableReason> {
    let has_direct_or_virtual = candidates.iter().any(|c| {
        !is_blocked_candidate(c)
            && matches!(
                classify_candidate_route_kind(c),
                RouteKind::LanDirect | RouteKind::P2pTunnel
            )
    });
    if has_direct_or_virtual {
        return Ok(());
    }

    let has_relay = candidates
        .iter()
        .any(|c| c.candidate_type == CandidateType::Relay && !is_blocked_candidate(c));
    if has_relay {
        Err(MediaRouteUnreachableReason::RelayBusinessOnly)
    } else {
        Err(MediaRouteUnreachableReason::NoDirectOrVirtualMeshPath)
    }
}

/// Parsed upstream relay endpoint carried in [`RelayTicket::relay_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayEndpoint {
    /// Transparent raw TCP relay hop (`tcp://host:port` or `host:port`).
    RawTcp { host: String, port: u16 },
    /// Ticket-authenticated LinkPulse TCP relay (`lprelay://host:port`).
    /// Sends one `LPRELAY/1 ...` ticket authorization line and awaits `OK\n`, then splices raw
    /// bytes end-to-end without terminating the inner TLS 1.3 + SPKI mTLS stream.
    TicketTcp { host: String, port: u16 },
    /// Binary WebSocket relay (`ws://...` or `wss://...`) carrying opaque TLS 1.3 + SPKI mTLS
    /// bytes inside WebSocket `Binary` frames.
    WebSocket { url: String },
}

impl RelayEndpoint {
    /// Parses and validates a [`RelayTicket::relay_url`], rejecting malformed endpoints and Clash
    /// proxy fake-IP TUN addresses (`198.18.0.0/15`).
    pub fn parse(raw_url: &str) -> Result<Self, TransportError> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err(TransportError::DialFailed(
                "中转地址 relay_url 不能为空".to_string(),
            ));
        }

        if let Some(rest) = trimmed.strip_prefix("lprelay://") {
            let (host, port) = parse_host_port_authority(rest)?;
            reject_blocked_relay_host(&host)?;
            return Ok(Self::TicketTcp { host, port });
        }

        if let Some(rest) = trimmed.strip_prefix("tcp://") {
            let (host, port) = parse_host_port_authority(rest)?;
            reject_blocked_relay_host(&host)?;
            return Ok(Self::RawTcp { host, port });
        }

        if let Some(rest) = trimmed
            .strip_prefix("ws://")
            .or_else(|| trimmed.strip_prefix("wss://"))
        {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host = extract_authority_host(authority)?;
            reject_blocked_relay_host(&host)?;
            return Ok(Self::WebSocket {
                url: trimmed.to_string(),
            });
        }

        if trimmed.contains("://") {
            return Err(TransportError::DialFailed(format!(
                "不支持的业务中转协议方案: {trimmed}"
            )));
        }

        let (host, port) = parse_host_port_authority(trimmed)?;
        reject_blocked_relay_host(&host)?;
        Ok(Self::RawTcp { host, port })
    }
}

/// Formats the single-line `lprelay://` ticket authentication preamble sent before switching to
/// transparent end-to-end TLS 1.3 + SPKI mTLS byte passthrough.
pub fn format_lprelay_handshake(ticket: &RelayTicket) -> Result<String, TransportError> {
    let fields = [
        ticket.target_device_id.as_str(),
        ticket.controller_spki_sha256.as_str(),
        ticket.token.as_str(),
    ];
    for field in fields {
        if field.is_empty()
            || field
                .chars()
                .any(|c| c.is_ascii_control() || c.is_ascii_whitespace())
        {
            return Err(TransportError::DialFailed(
                "RelayTicket 字段包含非法空白或控制字符".to_string(),
            ));
        }
    }
    Ok(format!(
        "{LPRELAY_PROTOCOL_PREFIX} {} {} {} {} {}\n",
        ticket.ticket_id,
        ticket.session_id,
        ticket.target_device_id,
        ticket.controller_spki_sha256,
        ticket.token
    ))
}

/// Parsed fields of an incoming `LPRELAY/1` ticket authentication preamble.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLpRelayHandshake {
    pub ticket_id: Uuid,
    pub session_id: Uuid,
    pub target_device_id: String,
    pub controller_spki_sha256: String,
    pub token: String,
}

/// Parses a single-line `LPRELAY/1` ticket authentication preamble received by a relay server.
pub fn parse_lprelay_handshake(line: &str) -> Result<ParsedLpRelayHandshake, TransportError> {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let parts: Vec<&str> = trimmed.split(' ').collect();
    if parts.len() != 6 || parts[0] != LPRELAY_PROTOCOL_PREFIX {
        return Err(TransportError::DialFailed(
            "无效的 LPRELAY/1 票据握手头".to_string(),
        ));
    }
    let ticket_id = Uuid::parse_str(parts[1])
        .map_err(|err| TransportError::DialFailed(format!("无效的 ticket_id: {err}")))?;
    let session_id = Uuid::parse_str(parts[2])
        .map_err(|err| TransportError::DialFailed(format!("无效的 session_id: {err}")))?;
    let controller_spki_sha256 = normalize_spki_sha256(parts[4])
        .map_err(|err| TransportError::DialFailed(format!("无效的控制器 SPKI: {err}")))?;
    Ok(ParsedLpRelayHandshake {
        ticket_id,
        session_id,
        target_device_id: parts[3].to_string(),
        controller_spki_sha256,
        token: parts[5].to_string(),
    })
}

/// Snapshot of runtime statistics for a [`RelayBusBridge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayBridgeStats {
    pub local_addr: SocketAddr,
    pub closed: bool,
    pub total_connections: u64,
    pub active_connections: usize,
    pub bytes_client_to_upstream: u64,
    pub bytes_upstream_to_client: u64,
}

/// Cloneable read-only observer handle for inspecting a [`RelayBusBridge`] / [`RelayRouteLease`]
/// lifecycle even after ownership has been moved into [`PreparedRoute::lease`].
#[derive(Clone)]
pub struct RelayBridgeMetrics {
    local_addr: SocketAddr,
    inner: Arc<RelayBridgeInner>,
}

impl fmt::Debug for RelayBridgeMetrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayBridgeMetrics")
            .field("local_addr", &self.local_addr)
            .field("closed", &self.is_closed())
            .field("active_connections", &self.active_connections())
            .field("total_connections", &self.total_connections())
            .field("bytes_client_to_upstream", &self.bytes_client_to_upstream())
            .field("bytes_upstream_to_client", &self.bytes_upstream_to_client())
            .finish()
    }
}

impl RelayBridgeMetrics {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    pub fn active_connections(&self) -> usize {
        self.inner.active_connections.load(Ordering::Acquire)
    }

    pub fn total_connections(&self) -> u64 {
        self.inner.total_connections.load(Ordering::Acquire)
    }

    pub fn bytes_client_to_upstream(&self) -> u64 {
        self.inner.bytes_client_to_upstream.load(Ordering::Acquire)
    }

    pub fn bytes_upstream_to_client(&self) -> u64 {
        self.inner.bytes_upstream_to_client.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> RelayBridgeStats {
        RelayBridgeStats {
            local_addr: self.local_addr,
            closed: self.is_closed(),
            total_connections: self.total_connections(),
            active_connections: self.active_connections(),
            bytes_client_to_upstream: self.bytes_client_to_upstream(),
            bytes_upstream_to_client: self.bytes_upstream_to_client(),
        }
    }
}

struct RelayBridgeInner {
    closed: AtomicBool,
    total_connections: AtomicU64,
    active_connections: AtomicUsize,
    bytes_client_to_upstream: AtomicU64,
    bytes_upstream_to_client: AtomicU64,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Mutex<Option<JoinHandle<()>>>,
    forward_tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl RelayBridgeInner {
    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.accept_task.lock() {
            if let Some(task) = guard.take() {
                task.abort();
            }
        }
        if let Ok(mut guard) = self.forward_tasks.lock() {
            for task in guard.drain(..) {
                task.abort();
            }
        }
    }

    fn register_forward_task(&self, handle: JoinHandle<()>) {
        let mut guard = self.forward_tasks.lock().unwrap_or_else(|e| e.into_inner());
        if self.closed.load(Ordering::Acquire) {
            handle.abort();
            return;
        }
        guard.retain(|t| !t.is_finished());
        guard.push(handle);
    }
}

struct ActiveConnectionGuard {
    inner: Arc<RelayBridgeInner>,
}

impl ActiveConnectionGuard {
    fn new(inner: Arc<RelayBridgeInner>) -> Self {
        inner.total_connections.fetch_add(1, Ordering::AcqRel);
        inner.active_connections.fetch_add(1, Ordering::AcqRel);
        Self { inner }
    }
}

impl Drop for ActiveConnectionGuard {
    fn drop(&mut self) {
        self.inner.active_connections.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII lease bound to [`PreparedRoute::lease`] for a driverless `:48191` business-bus relay
/// bridge. Dropping this lease immediately stops the accept loop, cancels all active forwarding
/// tasks, and releases the local loopback listening port.
pub struct RelayRouteLease {
    bridge_addr: SocketAddr,
    ticket_id: Uuid,
    target_device_id: String,
    expected_server_spki: Option<String>,
    inner: Arc<RelayBridgeInner>,
}

impl RelayRouteLease {
    pub fn bridge_addr(&self) -> SocketAddr {
        self.bridge_addr
    }

    pub fn ticket_id(&self) -> Uuid {
        self.ticket_id
    }

    pub fn target_device_id(&self) -> &str {
        &self.target_device_id
    }

    pub fn expected_server_spki(&self) -> Option<&str> {
        self.expected_server_spki.as_deref()
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    pub fn metrics(&self) -> RelayBridgeMetrics {
        RelayBridgeMetrics {
            local_addr: self.bridge_addr,
            inner: Arc::clone(&self.inner),
        }
    }

    pub fn shutdown(&self) {
        self.inner.shutdown();
    }
}

impl fmt::Debug for RelayRouteLease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayRouteLease")
            .field("bridge_addr", &self.bridge_addr)
            .field("ticket_id", &self.ticket_id)
            .field("target_device_id", &self.target_device_id)
            .field("expected_server_spki", &self.expected_server_spki)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl RouteLease for RelayRouteLease {
    fn label(&self) -> &'static str {
        LEASE_LABEL_RELAY_BUS_BRIDGE
    }
}

impl Drop for RelayRouteLease {
    fn drop(&mut self) {
        self.inner.shutdown();
    }
}

/// Lightweight local driverless bridge carrying the unified `:48191` TLS 1.3 + HTTP/2 business
/// bus across an authenticated relay tunnel.
///
/// The bridge **never** terminates TLS or strips client/server certificates; it forwards raw
/// encrypted TLS 1.3 + ALPN `h2` + SPKI mTLS octets end-to-end between [`crate::foundation::BusClient`]
/// and [`crate::foundation::BusServer`]. Only a single loopback TCP port is bound (zero media
/// ports, zero TUN drivers).
pub struct RelayBusBridge {
    lease: Option<RelayRouteLease>,
    ticket: RelayTicket,
}

impl fmt::Debug for RelayBusBridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayBusBridge")
            .field("lease", &self.lease)
            .field("ticket_id", &self.ticket.ticket_id)
            .finish()
    }
}

impl RelayBusBridge {
    /// Starts a local loopback `:48191` business-bus bridge bound to `127.0.0.1:0` and returns
    /// an RAII handle that can be converted into a [`RelayRouteLease`] via [`Self::into_lease`].
    pub async fn start(
        endpoint: RelayEndpoint,
        ticket: RelayTicket,
        expected_server_spki: Option<String>,
        dial_timeout: Duration,
    ) -> Result<Self, TransportError> {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|err| TransportError::DialFailed(format!("绑定本地中继桥端口失败: {err}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| TransportError::DialFailed(format!("读取中继桥监听地址失败: {err}")))?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let inner = Arc::new(RelayBridgeInner {
            closed: AtomicBool::new(false),
            total_connections: AtomicU64::new(0),
            active_connections: AtomicUsize::new(0),
            bytes_client_to_upstream: AtomicU64::new(0),
            bytes_upstream_to_client: AtomicU64::new(0),
            shutdown_tx,
            accept_task: Mutex::new(None),
            forward_tasks: Mutex::new(Vec::new()),
        });

        let inner_loop = Arc::clone(&inner);
        let ticket_loop = ticket.clone();
        let endpoint_loop = endpoint.clone();
        let timeout = if dial_timeout.is_zero() {
            DEFAULT_RELAY_DIAL_TIMEOUT
        } else {
            dial_timeout
        };

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => {
                        drop(listener);
                        break;
                    }
                    accept_res = listener.accept() => {
                        let (local_stream, peer_addr) = match accept_res {
                            Ok(pair) => pair,
                            Err(err) => {
                                if inner_loop.closed.load(Ordering::Acquire) {
                                    break;
                                }
                                tracing::debug!(error = %err, "RelayBusBridge accept error");
                                continue;
                            }
                        };
                        if inner_loop.closed.load(Ordering::Acquire) {
                            drop(local_stream);
                            break;
                        }
                        let _ = local_stream.set_nodelay(true);
                        let inner_conn = Arc::clone(&inner_loop);
                        let endpoint_conn = endpoint_loop.clone();
                        let ticket_conn = ticket_loop.clone();
                        let conn_shutdown = inner_loop.shutdown_tx.subscribe();
                        let task = tokio::spawn(async move {
                            let _guard = ActiveConnectionGuard::new(Arc::clone(&inner_conn));
                            if let Err(err) = relay_connection(
                                local_stream,
                                endpoint_conn,
                                ticket_conn,
                                timeout,
                                Arc::clone(&inner_conn),
                                conn_shutdown,
                            )
                            .await
                            {
                                tracing::debug!(
                                    %peer_addr,
                                    error = %err,
                                    "RelayBusBridge tunnel closed"
                                );
                            }
                        });
                        inner_loop.register_forward_task(task);
                    }
                }
            }
        });

        if let Ok(mut guard) = inner.accept_task.lock() {
            *guard = Some(accept_task);
        }

        let lease = RelayRouteLease {
            bridge_addr: local_addr,
            ticket_id: ticket.ticket_id,
            target_device_id: ticket.target_device_id.clone(),
            expected_server_spki,
            inner,
        };

        Ok(Self {
            lease: Some(lease),
            ticket,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.lease
            .as_ref()
            .expect("RelayBusBridge lease present")
            .bridge_addr()
    }

    pub fn ticket(&self) -> &RelayTicket {
        &self.ticket
    }

    pub fn metrics(&self) -> RelayBridgeMetrics {
        self.lease
            .as_ref()
            .expect("RelayBusBridge lease present")
            .metrics()
    }

    pub fn is_closed(&self) -> bool {
        self.lease
            .as_ref()
            .map_or(true, RelayRouteLease::is_closed)
    }

    pub fn shutdown(&self) {
        if let Some(ref lease) = self.lease {
            lease.shutdown();
        }
    }

    /// Transfers RAII ownership of the running bridge into a [`RelayRouteLease`] suitable for
    /// [`PreparedRoute::lease`].
    pub fn into_lease(mut self) -> RelayRouteLease {
        self.lease
            .take()
            .expect("RelayBusBridge already converted into RelayRouteLease")
    }
}

async fn relay_connection(
    mut local: TcpStream,
    endpoint: RelayEndpoint,
    ticket: RelayTicket,
    dial_timeout: Duration,
    inner: Arc<RelayBridgeInner>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), TransportError> {
    if ticket.expires_at <= Utc::now() {
        return Err(TransportError::DialFailed(
            "中转票据已过期，拒绝建立转发连接".to_string(),
        ));
    }

    match endpoint {
        RelayEndpoint::RawTcp { host, port } => {
            let mut upstream = connect_tcp_cancellable(&host, port, dial_timeout, &mut shutdown_rx).await?;
            pump_tcp_bidirectional(&mut local, &mut upstream, &inner, &mut shutdown_rx).await
        }
        RelayEndpoint::TicketTcp { host, port } => {
            let mut upstream = connect_tcp_cancellable(&host, port, dial_timeout, &mut shutdown_rx).await?;
            let handshake = format_lprelay_handshake(&ticket)?;
            tokio::select! {
                biased;
                _ = wait_watch_true(&mut shutdown_rx) => {
                    return Ok(());
                }
                res = tokio::time::timeout(dial_timeout, async {
                    upstream.write_all(handshake.as_bytes()).await?;
                    upstream.flush().await?;
                    let mut reader = BufReader::new(&mut upstream);
                    let mut resp = Vec::with_capacity(64);
                    let mut limited = (&mut reader).take(MAX_LPRELAY_RESPONSE_BYTES as u64);
                    let n = limited.read_until(b'\n', &mut resp).await?;
                    if n == 0 || !resp.ends_with(b"\n") {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "中继服务端在票据握手阶段关闭连接或响应未以换行结束",
                        ));
                    }
                    let text = String::from_utf8_lossy(&resp);
                    let trimmed = text.trim();
                    if trimmed != "OK" {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            format!("中继服务端拒绝票据: {trimmed}"),
                        ));
                    }
                    // Ensure no extra buffered server bytes are lost if server pipelined.
                    let leftover = reader.buffer().to_vec();
                    Ok::<Vec<u8>, std::io::Error>(leftover)
                }) => {
                    match res {
                        Ok(Ok(leftover)) => {
                            if !leftover.is_empty() {
                                local.write_all(&leftover).await.map_err(|err| {
                                    TransportError::DialFailed(format!("回写中继首包失败: {err}"))
                                })?;
                                inner
                                    .bytes_upstream_to_client
                                    .fetch_add(leftover.len() as u64, Ordering::Relaxed);
                            }
                        }
                        Ok(Err(err)) => {
                            return Err(TransportError::DialFailed(format!(
                                "LPRELAY/1 票据握手失败: {err}"
                            )));
                        }
                        Err(_) => {
                            return Err(TransportError::DialFailed(
                                "LPRELAY/1 票据握手超时".to_string(),
                            ));
                        }
                    }
                }
            }
            pump_tcp_bidirectional(&mut local, &mut upstream, &inner, &mut shutdown_rx).await
        }
        RelayEndpoint::WebSocket { url } => {
            let mut ws_req = url
                .into_client_request()
                .map_err(|err| TransportError::DialFailed(format!("构造 WS 中继请求失败: {err}")))?;
            let headers = ws_req.headers_mut();
            let auth_val = HeaderValue::from_str(&format!("Bearer {}", ticket.token))
                .map_err(|err| TransportError::DialFailed(format!("构造中继令牌头失败: {err}")))?;
            let ticket_val = HeaderValue::from_str(&ticket.ticket_id.to_string())
                .map_err(|err| TransportError::DialFailed(format!("构造票据 ID 头失败: {err}")))?;
            let session_val = HeaderValue::from_str(&ticket.session_id.to_string())
                .map_err(|err| TransportError::DialFailed(format!("构造会话 ID 头失败: {err}")))?;
            let spki_val = HeaderValue::from_str(&ticket.controller_spki_sha256)
                .map_err(|err| TransportError::DialFailed(format!("构造控制器 SPKI 头失败: {err}")))?;
            headers.insert("authorization", auth_val);
            headers.insert("x-linkpulse-ticket-id", ticket_val);
            headers.insert("x-linkpulse-session-id", session_val);
            headers.insert("x-linkpulse-controller-spki", spki_val);

            let ws_stream = tokio::select! {
                biased;
                _ = wait_watch_true(&mut shutdown_rx) => return Ok(()),
                res = tokio::time::timeout(dial_timeout, tokio_tungstenite::connect_async(ws_req)) => {
                    match res {
                        Ok(Ok((stream, _))) => stream,
                        Ok(Err(err)) => {
                            return Err(TransportError::DialFailed(format!(
                                "连接 WebSocket 业务中继失败: {err}"
                            )));
                        }
                        Err(_) => {
                            return Err(TransportError::DialFailed(
                                "连接 WebSocket 业务中继超时".to_string(),
                            ));
                        }
                    }
                }
            };

            let (mut ws_sink, mut ws_source) = ws_stream.split();
            let (mut tcp_read, mut tcp_write) = local.split();
            let mut buf = vec![0u8; WS_CHUNK_SIZE];

            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => {
                        let _ = ws_sink.send(WsMessage::Close(None)).await;
                        break;
                    }
                    read_res = tcp_read.read(&mut buf) => {
                        match read_res {
                            Ok(0) => {
                                let _ = ws_sink.send(WsMessage::Close(None)).await;
                                break;
                            }
                            Ok(n) => {
                                inner.bytes_client_to_upstream.fetch_add(n as u64, Ordering::Relaxed);
                                if ws_sink.send(WsMessage::Binary(buf[..n].to_vec().into())).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    ws_next = ws_source.next() => {
                        match ws_next {
                            Some(Ok(WsMessage::Binary(data))) => {
                                inner.bytes_upstream_to_client.fetch_add(data.len() as u64, Ordering::Relaxed);
                                if tcp_write.write_all(&data).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(WsMessage::Ping(payload))) => {
                                let _ = ws_sink.send(WsMessage::Pong(payload)).await;
                            }
                            Some(Ok(WsMessage::Pong(_))) => {}
                            Some(Ok(WsMessage::Close(_))) | None => break,
                            Some(Ok(_)) | Some(Err(_)) => break,
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

async fn connect_tcp_cancellable(
    host: &str,
    port: u16,
    dial_timeout: Duration,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<TcpStream, TransportError> {
    let target = format_host_port(host, port);
    tokio::select! {
        biased;
        _ = wait_watch_true(shutdown_rx) => {
            Err(TransportError::DialFailed("中继桥已关闭".to_string()))
        }
        res = tokio::time::timeout(dial_timeout, TcpStream::connect(&target)) => {
            match res {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    Ok(stream)
                }
                Ok(Err(err)) => Err(TransportError::DialFailed(format!(
                    "连接上游中继 {target} 失败: {err}"
                ))),
                Err(_) => Err(TransportError::DialFailed(format!(
                    "连接上游中继 {target} 超时"
                ))),
            }
        }
    }
}

async fn copy_half_with_counter(
    mut reader: tokio::net::tcp::ReadHalf<'_>,
    mut writer: tokio::net::tcp::WriteHalf<'_>,
    counter: &AtomicU64,
) -> std::io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        writer.write_all(&buf[..n]).await?;
        counter.fetch_add(n as u64, Ordering::Relaxed);
    }
}

async fn pump_tcp_bidirectional(
    local: &mut TcpStream,
    upstream: &mut TcpStream,
    inner: &RelayBridgeInner,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), TransportError> {
    let (local_r, local_w) = local.split();
    let (up_r, up_w) = upstream.split();
    let c2u = copy_half_with_counter(local_r, up_w, &inner.bytes_client_to_upstream);
    let u2c = copy_half_with_counter(up_r, local_w, &inner.bytes_upstream_to_client);
    tokio::select! {
        biased;
        _ = wait_watch_true(shutdown_rx) => Ok(()),
        res = async { tokio::try_join!(c2u, u2c) } => {
            res.map(|_| ()).map_err(|err| TransportError::DialFailed(format!("中继转发中断: {err}")))
        }
    }
}

async fn wait_watch_true(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

// ============================================================================
// Weak-Network Predictable Downgrade & Reconnect Policy (No Fake Hot ABR)
// ============================================================================

/// Real network observation fed into [`WeakNetworkReconnectPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkQualitySample {
    /// Measured RTT in milliseconds (`None` when probe/heartbeat timed out).
    pub rtt_ms: Option<u32>,
    /// Frames dropped during the observation window.
    pub dropped_frames: u32,
    /// Total frames expected during the observation window (`0` when unavailable).
    pub total_frames: u32,
    /// Explicit timeout signal (probe timeout, heartbeat miss, or frame stall).
    pub timed_out: bool,
}

impl NetworkQualitySample {
    pub const fn healthy(rtt_ms: u32) -> Self {
        Self {
            rtt_ms: Some(rtt_ms),
            dropped_frames: 0,
            total_frames: 60,
            timed_out: false,
        }
    }

    pub const fn degraded(rtt_ms: u32, dropped_frames: u32, total_frames: u32) -> Self {
        Self {
            rtt_ms: Some(rtt_ms),
            dropped_frames,
            total_frames,
            timed_out: false,
        }
    }

    pub const fn timeout() -> Self {
        Self {
            rtt_ms: None,
            dropped_frames: 0,
            total_frames: 0,
            timed_out: true,
        }
    }
}

/// Configurable thresholds controlling [`WeakNetworkReconnectPolicy`] state transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WeakNetworkThresholds {
    /// RTT threshold (ms) marking a sample as degraded.
    pub degraded_rtt_ms: u32,
    /// Severe RTT threshold (ms) marking a sample as critically degraded.
    pub severe_rtt_ms: u32,
    /// Minimum dropped frames in an observation interval marking a sample as degraded.
    pub degraded_dropped_frames: u32,
    /// Drop-rate percentage (`0..=100`) marking a sample as degraded when `total_frames > 0`.
    pub degraded_drop_percent: u32,
    /// Consecutive degraded samples required to enter [`WeakNetworkState::DegradedNotice`].
    pub notice_after_degraded: u32,
    /// Consecutive degraded samples required to enter [`WeakNetworkState::RecommendedDowngrade`].
    pub downgrade_after_degraded: u32,
    /// Consecutive degraded samples required to escalate to [`WeakNetworkState::ReconnectRequired`].
    pub reconnect_after_degraded: u32,
    /// Consecutive timeout samples required to immediately trigger [`WeakNetworkState::ReconnectRequired`].
    pub reconnect_after_timeouts: u32,
    /// Consecutive healthy samples required to recover back to [`WeakNetworkState::Steady`].
    pub recover_after_healthy: u32,
}

impl Default for WeakNetworkThresholds {
    fn default() -> Self {
        Self {
            degraded_rtt_ms: 80,
            severe_rtt_ms: 180,
            degraded_dropped_frames: 3,
            degraded_drop_percent: 5,
            notice_after_degraded: 2,
            downgrade_after_degraded: 4,
            reconnect_after_degraded: 6,
            reconnect_after_timeouts: 3,
            recover_after_healthy: 3,
        }
    }
}

/// Explicit state emitted by [`WeakNetworkReconnectPolicy`].
///
/// LinkPulse never fabricates fixed-bitrate mid-stream hot ABR; instead it surfaces predictable
/// user-visible transitions (`Steady` -> `DegradedNotice` -> `RecommendedDowngrade { from, to }`
/// -> `ReconnectRequired`) driven strictly by real RTT, frame-drop, and timeout signals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum WeakNetworkState {
    Steady,
    DegradedNotice {
        rtt_ms: Option<u32>,
        consecutive_degraded: u32,
        reason: String,
    },
    RecommendedDowngrade {
        from: QualityPreset,
        to: QualityPreset,
        reason: String,
    },
    ReconnectRequired {
        recommended_preset: QualityPreset,
        consecutive_timeouts: u32,
        reason: String,
    },
}

/// Predictable weak-network downgrade and reconnect state machine.
#[derive(Debug, Clone)]
pub struct WeakNetworkReconnectPolicy {
    current_preset: QualityPreset,
    thresholds: WeakNetworkThresholds,
    state: WeakNetworkState,
    consecutive_degraded: u32,
    consecutive_timeouts: u32,
    consecutive_healthy: u32,
}

impl WeakNetworkReconnectPolicy {
    pub fn new(initial_preset: QualityPreset) -> Self {
        Self::with_thresholds(initial_preset, WeakNetworkThresholds::default())
    }

    pub fn with_thresholds(
        initial_preset: QualityPreset,
        thresholds: WeakNetworkThresholds,
    ) -> Self {
        Self {
            current_preset: initial_preset,
            thresholds,
            state: WeakNetworkState::Steady,
            consecutive_degraded: 0,
            consecutive_timeouts: 0,
            consecutive_healthy: 0,
        }
    }

    pub fn current_preset(&self) -> QualityPreset {
        self.current_preset
    }

    pub fn state(&self) -> &WeakNetworkState {
        &self.state
    }

    pub fn thresholds(&self) -> WeakNetworkThresholds {
        self.thresholds
    }

    pub fn consecutive_degraded(&self) -> u32 {
        self.consecutive_degraded
    }

    pub fn consecutive_timeouts(&self) -> u32 {
        self.consecutive_timeouts
    }

    /// Returns the next lower [`QualityPreset`] tier (`Original -> Balanced -> Smooth -> None`).
    pub const fn next_lower_preset(preset: QualityPreset) -> Option<QualityPreset> {
        match preset {
            QualityPreset::Original => Some(QualityPreset::Balanced),
            QualityPreset::Balanced => Some(QualityPreset::Smooth),
            QualityPreset::Smooth => None,
        }
    }

    /// Processes a real [`NetworkQualitySample`] and returns the updated [`WeakNetworkState`].
    ///
    /// Note: this method NEVER silently mutates `current_preset` (no fabricated mid-stream ABR).
    /// Call [`Self::apply_reconnect`] once the session actually reconnects with a lower preset.
    pub fn observe(&mut self, sample: NetworkQualitySample) -> WeakNetworkState {
        if matches!(self.state, WeakNetworkState::ReconnectRequired { .. }) {
            return self.state.clone();
        }

        let is_timeout = sample.timed_out || sample.rtt_ms.is_none();
        let drop_percent = if sample.total_frames > 0 {
            sample
                .dropped_frames
                .saturating_mul(100)
                / sample.total_frames
        } else {
            0
        };
        let high_rtt = sample
            .rtt_ms
            .is_some_and(|rtt| rtt >= self.thresholds.degraded_rtt_ms);
        let severe_rtt = sample
            .rtt_ms
            .is_some_and(|rtt| rtt >= self.thresholds.severe_rtt_ms);
        let high_drops = sample.dropped_frames >= self.thresholds.degraded_dropped_frames
            || (sample.total_frames > 0 && drop_percent >= self.thresholds.degraded_drop_percent);
        let is_degraded = is_timeout || high_rtt || severe_rtt || high_drops;

        if is_timeout {
            self.consecutive_timeouts = self.consecutive_timeouts.saturating_add(1);
            self.consecutive_degraded = self.consecutive_degraded.saturating_add(1);
            self.consecutive_healthy = 0;
        } else if is_degraded {
            self.consecutive_timeouts = 0;
            self.consecutive_degraded = self.consecutive_degraded.saturating_add(1);
            self.consecutive_healthy = 0;
        } else {
            self.consecutive_timeouts = 0;
            self.consecutive_healthy = self.consecutive_healthy.saturating_add(1);
            if self.consecutive_healthy >= self.thresholds.recover_after_healthy.max(1) {
                self.consecutive_degraded = 0;
                self.state = WeakNetworkState::Steady;
            }
            return self.state.clone();
        }

        let downgrade_target = Self::next_lower_preset(self.current_preset);
        let reconnect_preset = downgrade_target.unwrap_or(QualityPreset::Smooth);

        if self.consecutive_timeouts >= self.thresholds.reconnect_after_timeouts.max(1) {
            self.state = WeakNetworkState::ReconnectRequired {
                recommended_preset: reconnect_preset,
                consecutive_timeouts: self.consecutive_timeouts,
                reason: format!(
                    "连续 {} 次探测/帧超时，需以 {:?} 预设重新建连",
                    self.consecutive_timeouts, reconnect_preset
                ),
            };
        } else if self.consecutive_degraded >= self.thresholds.reconnect_after_degraded.max(1) {
            self.state = WeakNetworkState::ReconnectRequired {
                recommended_preset: reconnect_preset,
                consecutive_timeouts: self.consecutive_timeouts,
                reason: format!(
                    "连续 {} 次弱网恶化（RTT={:?}ms, 丢帧={}），需以 {:?} 预设重新建连",
                    self.consecutive_degraded,
                    sample.rtt_ms,
                    sample.dropped_frames,
                    reconnect_preset
                ),
            };
        } else if self.consecutive_degraded >= self.thresholds.downgrade_after_degraded.max(1) {
            if let Some(to) = downgrade_target {
                let (res, fps, kbps) = to.target_profile();
                self.state = WeakNetworkState::RecommendedDowngrade {
                    from: self.current_preset,
                    to,
                    reason: format!(
                        "连续 {} 次弱网（RTT={:?}ms, 丢帧={}），建议重连降档至 {:?} ({res} {fps}fps / {}Mbps)",
                        self.consecutive_degraded,
                        sample.rtt_ms,
                        sample.dropped_frames,
                        to,
                        kbps / 1000
                    ),
                };
            } else {
                self.state = WeakNetworkState::DegradedNotice {
                    rtt_ms: sample.rtt_ms,
                    consecutive_degraded: self.consecutive_degraded,
                    reason: format!(
                        "当前已处于最低档位 Smooth，仍持续弱网（RTT={:?}ms, 丢帧={}）",
                        sample.rtt_ms, sample.dropped_frames
                    ),
                };
            }
        } else if self.consecutive_degraded >= self.thresholds.notice_after_degraded.max(1) {
            self.state = WeakNetworkState::DegradedNotice {
                rtt_ms: sample.rtt_ms,
                consecutive_degraded: self.consecutive_degraded,
                reason: format!(
                    "检测到连续 {} 次网络波动（RTT={:?}ms, 丢帧={}）",
                    self.consecutive_degraded, sample.rtt_ms, sample.dropped_frames
                ),
            };
        }

        self.state.clone()
    }

    /// Commits an explicit reconnect with `new_preset`, resetting degradation counters back to
    /// [`WeakNetworkState::Steady`].
    pub fn apply_reconnect(&mut self, new_preset: QualityPreset) {
        self.current_preset = new_preset;
        self.consecutive_degraded = 0;
        self.consecutive_timeouts = 0;
        self.consecutive_healthy = 0;
        self.state = WeakNetworkState::Steady;
    }
}

// ============================================================================
// Internal helpers
// ============================================================================

fn resolve_expected_server_spki(
    config_spki: Option<&str>,
    request_spki: Option<&str>,
) -> Result<Option<String>, TransportError> {
    let norm_cfg = match config_spki.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(normalize_spki_sha256(raw).map_err(|err| {
            TransportError::DialFailed(format!("传输层预期服务端 SPKI 无效: {err}"))
        })?),
        None => None,
    };
    let norm_req = match request_spki.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(normalize_spki_sha256(raw).map_err(|err| {
            TransportError::DialFailed(format!("路由请求预期服务端 SPKI 无效: {err}"))
        })?),
        None => None,
    };

    match (norm_cfg, norm_req) {
        (Some(cfg), Some(req)) => {
            if !verify_spki_sha256_constant_time(&cfg, &req) {
                return Err(TransportError::DialFailed(
                    "预期服务端 SPKI 指纹不匹配，拒绝在路由切换中降级或篡改身份校验".to_string(),
                ));
            }
            Ok(Some(cfg))
        }
        (Some(cfg), None) => Ok(Some(cfg)),
        (None, Some(req)) => Ok(Some(req)),
        (None, None) => Ok(None),
    }
}

fn validate_relay_ticket(
    ticket: &RelayTicket,
    req: &RouteRequest,
    expected_controller_spki: Option<&str>,
) -> Result<(), TransportError> {
    if ticket.target_device_id != req.target_device_id {
        return Err(TransportError::DialFailed(format!(
            "中转票据目标设备不匹配: ticket={}, request={}",
            ticket.target_device_id, req.target_device_id
        )));
    }
    if ticket.expires_at <= Utc::now() {
        return Err(TransportError::DialFailed(
            "中转票据已过期，请重新申请有效票据".to_string(),
        ));
    }
    if ticket.token.trim().is_empty() {
        return Err(TransportError::DialFailed(
            "中转票据缺少签名 token".to_string(),
        ));
    }
    if !ticket.supports_business_bus {
        return Err(TransportError::DialFailed(
            "中转票据未授权 :48191 业务总线转发".to_string(),
        ));
    }
    let normalized_ctrl = normalize_spki_sha256(&ticket.controller_spki_sha256).map_err(|err| {
        TransportError::DialFailed(format!("中转票据缺少有效的控制器 SPKI 指纹: {err}"))
    })?;
    if let Some(expected_ctrl) = expected_controller_spki
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !verify_spki_sha256_constant_time(&normalized_ctrl, expected_ctrl) {
            return Err(TransportError::DialFailed(
                "中转票据绑定的控制器 SPKI 与当前客户端身份不匹配".to_string(),
            ));
        }
    }
    Ok(())
}

fn is_tailscale_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    segs[0] == 0xfd7a && segs[1] == 0x115c && segs[2] == 0xa1e0
}

fn is_proxy_tun_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_proxy_tun_ipv4(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped().is_some_and(is_proxy_tun_ipv4),
    }
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    is_proxy_tun_ip(ip) || ip.is_unspecified()
}

fn is_blocked_host_str(host: &str) -> bool {
    let stripped = host.trim().trim_start_matches('[').trim_end_matches(']');
    if stripped.is_empty() {
        return true;
    }
    stripped.parse::<IpAddr>().is_ok_and(is_blocked_ip)
}

fn reject_blocked_relay_host(host: &str) -> Result<(), TransportError> {
    if is_blocked_host_str(host) {
        return Err(TransportError::DialFailed(format!(
            "拒绝使用代理假 IP 或无效地址作为中继端点: {host}"
        )));
    }
    Ok(())
}

fn candidate_ip(c: &ConnectionCandidate) -> Option<IpAddr> {
    let trimmed = c.addr.trim();
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        return Some(sock.ip());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ip);
    }
    if let Some(rest) = trimmed
        .strip_prefix("tcp://")
        .or_else(|| trimmed.strip_prefix("lprelay://"))
        .or_else(|| trimmed.strip_prefix("ws://"))
        .or_else(|| trimmed.strip_prefix("wss://"))
    {
        let authority = rest.split('/').next().unwrap_or("");
        if let Ok(host) = extract_authority_host(authority) {
            return host.parse::<IpAddr>().ok();
        }
    }
    extract_host_only(trimmed).parse::<IpAddr>().ok()
}

fn candidate_ipv4(c: &ConnectionCandidate) -> Option<Ipv4Addr> {
    match candidate_ip(c)? {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(v6) => v6.to_ipv4_mapped(),
    }
}

fn is_blocked_candidate(c: &ConnectionCandidate) -> bool {
    if c.addr.trim().is_empty() {
        return true;
    }
    candidate_ip(c).is_some_and(is_blocked_ip)
}

fn classify_candidate_route_kind(c: &ConnectionCandidate) -> RouteKind {
    match c.candidate_type {
        CandidateType::Relay => RouteKind::Relay,
        CandidateType::P2pVirtual => RouteKind::P2pTunnel,
        CandidateType::LanIpv4 | CandidateType::LanIpv6 => match candidate_ip(c) {
            Some(IpAddr::V4(v4)) if classify_ipv4_addr(v4) == EndpointKind::P2pVirtual => {
                RouteKind::P2pTunnel
            }
            Some(IpAddr::V6(v6))
                if is_tailscale_ipv6(v6)
                    || v6
                        .to_ipv4_mapped()
                        .is_some_and(|v4| classify_ipv4_addr(v4) == EndpointKind::P2pVirtual) =>
            {
                RouteKind::P2pTunnel
            }
            _ => RouteKind::LanDirect,
        },
    }
}

fn extract_host_only(addr: &str) -> String {
    if let Ok(sock) = addr.parse::<SocketAddr>() {
        return sock.ip().to_string();
    }
    if let Ok(ip) = addr.parse::<IpAddr>() {
        return ip.to_string();
    }
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            return ip.to_string();
        }
    }
    if let Some((host, _)) = addr.rsplit_once(':') {
        return host.to_string();
    }
    addr.to_string()
}

fn extract_authority_host(authority: &str) -> Result<String, TransportError> {
    let without_userinfo = authority
        .trim()
        .rsplit_once('@')
        .map_or(authority.trim(), |(_, host_port)| host_port.trim());
    if without_userinfo.is_empty() {
        return Err(TransportError::DialFailed(
            "中继 URL 缺少主机名".to_string(),
        ));
    }
    if let Some(rest) = without_userinfo.strip_prefix('[') {
        let (ip, _) = rest.split_once(']').ok_or_else(|| {
            TransportError::DialFailed(format!("无效的 IPv6 中继地址: {authority}"))
        })?;
        return Ok(ip.to_string());
    }
    if let Some((host, _)) = without_userinfo.rsplit_once(':') {
        if !host.is_empty() {
            return Ok(host.to_string());
        }
    }
    Ok(without_userinfo.to_string())
}

fn parse_host_port_authority(raw: &str) -> Result<(String, u16), TransportError> {
    let authority = raw.split(['/', '?', '#']).next().unwrap_or("").trim();
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host_port)| host_port.trim());
    if authority.is_empty() {
        return Err(TransportError::DialFailed(
            "中继地址缺少主机与端口".to_string(),
        ));
    }
    if let Ok(sock) = authority.parse::<SocketAddr>() {
        if sock.port() == 0 {
            return Err(TransportError::DialFailed(
                "中继端口不能为 0".to_string(),
            ));
        }
        return Ok((sock.ip().to_string(), sock.port()));
    }
    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let (ip, tail) = rest.split_once(']').ok_or_else(|| {
            TransportError::DialFailed(format!("无效的 IPv6 地址格式: {authority}"))
        })?;
        let port_str = tail.strip_prefix(':').ok_or_else(|| {
            TransportError::DialFailed(format!("IPv6 中继地址缺少端口: {authority}"))
        })?;
        (ip.to_string(), port_str)
    } else {
        let (host, port_str) = authority.rsplit_once(':').ok_or_else(|| {
            TransportError::DialFailed(format!("中继地址缺少端口: {authority}"))
        })?;
        (host.trim().to_string(), port_str)
    };
    if host.is_empty() {
        return Err(TransportError::DialFailed(format!(
            "中继地址缺少主机名: {authority}"
        )));
    }
    let port: u16 = port_str.parse().map_err(|_| {
        TransportError::DialFailed(format!("中继端口无效: {port_str}"))
    })?;
    if port == 0 {
        return Err(TransportError::DialFailed(
            "中继端口不能为 0".to_string(),
        ));
    }
    Ok((host, port))
}

fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}
