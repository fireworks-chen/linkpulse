use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures_util::{SinkExt, StreamExt};
use linkpulse_proto::{
    CandidateType, ConnectionCandidate, MediaRouteUnreachableReason, QualityPreset, RelayTicket,
    RelayTicketRequest, SessionGrant,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::{HeaderMap, HeaderValue};
use tokio_tungstenite::tungstenite::Message as WsMessage;
use uuid::Uuid;

use crate::client::ControlClient;
use crate::foundation::bus::{
    ConnectionAdmissionLimiter, RELAY_MAX_GLOBAL_CONNECTIONS, RELAY_MAX_PER_IP_CONNECTIONS,
};
use crate::foundation::tls::{
    constant_time_eq, normalize_spki_sha256, verify_spki_sha256_constant_time,
};
use crate::network::{classify_ipv4_addr, is_proxy_tun_ipv4, EndpointKind};
use crate::transport::{
    build_prepared_route, NoopRouteLease, PreparedRoute, ResolvedRoute, RouteKind, RouteLease,
    RouteRequest, TransportError, TransportLayer,
};

const REMOTE_MTU_PACKET_SIZE: u16 = 1024;
const DEFAULT_RELAY_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_RELAY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// Mandatory ticket-binding preamble prefix enforced on every `lprelay://` and WebSocket relay
/// connection before a single encrypted TLS/bus byte is bridged.
pub const LP_RELAY_HANDSHAKE_PREFIX: &str = "LP-RELAY-V1";
const MAX_LPRELAY_HANDSHAKE_BYTES: usize = 1024;
const MAX_LPRELAY_RESPONSE_BYTES: usize = 256;
const WS_CHUNK_SIZE: usize = 32 * 1024;

pub const TRANSPORT_NAME_LAN_DIRECT: &str = "lan-direct-v1";
pub const TRANSPORT_NAME_P2P_VIRTUAL: &str = "p2p-virtual-v1";
pub const TRANSPORT_NAME_BUSINESS_RELAY: &str = "p4-business-relay-v1";
pub const LEASE_LABEL_RELAY_BUS_BRIDGE: &str = "p4-relay-bus-bridge";

/// Computes the authoritative hard expiration deadline for an active relay tunnel:
/// `min(ticket_expires_at, grant_expires_at)` when an associated session grant expiry is known,
/// or `ticket_expires_at` otherwise.
pub fn compute_effective_relay_deadline(
    ticket_expires_at: DateTime<Utc>,
    grant_expires_at: Option<DateTime<Utc>>,
) -> DateTime<Utc> {
    match grant_expires_at {
        Some(grant_exp) => ticket_expires_at.min(grant_exp),
        None => ticket_expires_at,
    }
}

/// Request payload for `POST /api/v1/relay/ticket/verify` on Control Server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayTicketVerifyRequest {
    pub ticket: RelayTicket,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_controller_spki_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_target_device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_session_id: Option<Uuid>,
}

/// Response payload returned by `POST /api/v1/relay/ticket/verify` on Control Server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayTicketVerifyResponse {
    pub valid: bool,
    pub ticket_id: Uuid,
    pub session_id: Uuid,
    pub target_device_id: String,
    pub controller_spki_sha256: String,
    pub expires_at: DateTime<Utc>,
    pub supports_business_bus: bool,
    pub supports_media_direct: bool,
}

/// Verified relay authorization returned by [`RelayTicketVerifier::verify_handshake`] before any
/// encrypted TLS/bus byte may be forwarded across a relay hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRelayTicket {
    pub ticket_id: Uuid,
    pub session_id: Uuid,
    pub target_device_id: String,
    pub controller_spki_sha256: String,
    /// Hard expiration deadline enforced on the live relay tunnel (`min(ticket.expires_at, grant_expires_at)`).
    pub effective_expires_at: DateTime<Utc>,
}

/// Asynchronous verifier validating every incoming `LP-RELAY-V1` ticket handshake against signed
/// token authenticity, SPKI binding, revocation status, and live grant/ticket expiration BEFORE a
/// single encrypted business-bus byte is bridged.
#[async_trait]
pub trait RelayTicketVerifier: Send + Sync + fmt::Debug {
    async fn verify_handshake(
        &self,
        handshake: &ParsedLpRelayHandshake,
    ) -> Result<VerifiedRelayTicket, TransportError>;
}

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

    /// Optional expiration deadline of the associated session grant so [`RelayBusBridge`]
    /// enforces `min(ticket.expires_at, grant_expires_at)` as a live hard deadline.
    fn grant_expires_at(&self, _req: &RouteRequest) -> Option<DateTime<Utc>> {
        None
    }
}

/// In-memory [`RelayTicketProvider`] backed by a rotatable [`RelayTicket`] slot.
#[derive(Debug, Default)]
pub struct StaticRelayTicketProvider {
    ticket: RwLock<Option<RelayTicket>>,
    grant_expires_at: RwLock<Option<DateTime<Utc>>>,
}

impl StaticRelayTicketProvider {
    pub fn new(ticket: RelayTicket) -> Self {
        Self {
            ticket: RwLock::new(Some(ticket)),
            grant_expires_at: RwLock::new(None),
        }
    }

    pub fn empty() -> Self {
        Self {
            ticket: RwLock::new(None),
            grant_expires_at: RwLock::new(None),
        }
    }

    pub fn with_grant_expires_at(self, expires_at: DateTime<Utc>) -> Self {
        self.set_grant_expires_at(Some(expires_at));
        self
    }

    pub fn set_ticket(&self, ticket: Option<RelayTicket>) {
        *self.ticket.write().unwrap_or_else(|e| e.into_inner()) = ticket;
    }

    pub fn set_grant_expires_at(&self, expires_at: Option<DateTime<Utc>>) {
        *self
            .grant_expires_at
            .write()
            .unwrap_or_else(|e| e.into_inner()) = expires_at;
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
        let grant_exp = *self
            .grant_expires_at
            .read()
            .unwrap_or_else(|e| e.into_inner());
        let deadline = compute_effective_relay_deadline(ticket.expires_at, grant_exp);
        if !ticket.supports_business_bus || deadline <= Utc::now() {
            return None;
        }
        Some(ConnectionCandidate {
            candidate_type: CandidateType::Relay,
            addr: ticket.relay_url,
            priority: 10,
        })
    }

    fn grant_expires_at(&self, _req: &RouteRequest) -> Option<DateTime<Utc>> {
        *self
            .grant_expires_at
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }
}

/// Production [`RelayTicketProvider`] backed by [`ControlClient`] and the authenticated
/// Control Server relay ticket API (`POST /api/v1/relay/ticket` + `POST /api/v1/relay/ticket/verify`).
pub struct ControlClientRelayTicketProvider {
    control_client: ControlClient,
    http: reqwest::Client,
    access_token: RwLock<String>,
    controller_spki_sha256: String,
    session_id: RwLock<Option<Uuid>>,
    grant_expires_at: RwLock<Option<DateTime<Utc>>>,
    relay_hint_url: RwLock<Option<String>>,
    allowed_relay_origins: RwLock<Vec<String>>,
    verify_after_issue: bool,
    last_ticket: RwLock<Option<RelayTicket>>,
}

impl fmt::Debug for ControlClientRelayTicketProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlClientRelayTicketProvider")
            .field("base_url", &self.control_client.base_url())
            .field("controller_spki_sha256", &self.controller_spki_sha256)
            .field(
                "has_session_id",
                &self
                    .session_id
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_some(),
            )
            .field("verify_after_issue", &self.verify_after_issue)
            .finish()
    }
}

impl ControlClientRelayTicketProvider {
    /// Creates a production [`ControlClientRelayTicketProvider`] bound to a canonical controller
    /// SPKI fingerprint and Bearer access token for the given [`ControlClient`].
    pub fn new(
        control_client: ControlClient,
        access_token: impl Into<String>,
        controller_spki_sha256: impl Into<String>,
    ) -> Result<Self, TransportError> {
        let token = access_token.into().trim().to_string();
        if token.is_empty() {
            return Err(TransportError::DialFailed(
                "缺少控制服务器访问令牌，无法初始化业务中转票据提供者".to_string(),
            ));
        }
        let canonical_spki = normalize_spki_sha256(&controller_spki_sha256.into()).map_err(|err| {
            TransportError::DialFailed(format!("业务中转控制器 SPKI 指纹无效: {err}"))
        })?;
        let http = build_control_http_client(control_client.base_url());
        Ok(Self {
            control_client,
            http,
            access_token: RwLock::new(token),
            controller_spki_sha256: canonical_spki,
            session_id: RwLock::new(None),
            grant_expires_at: RwLock::new(None),
            relay_hint_url: RwLock::new(None),
            allowed_relay_origins: RwLock::new(Vec::new()),
            verify_after_issue: true,
            last_ticket: RwLock::new(None),
        })
    }

    pub fn with_http_client(mut self, http: reqwest::Client) -> Self {
        self.http = http;
        self
    }

    pub fn with_session_id(self, session_id: Uuid) -> Self {
        self.set_session_id(Some(session_id));
        self
    }

    pub fn set_session_id(&self, session_id: Option<Uuid>) {
        *self.session_id.write().unwrap_or_else(|e| e.into_inner()) = session_id;
    }

    pub fn with_grant_expires_at(self, grant_expires_at: DateTime<Utc>) -> Self {
        self.set_grant_expires_at(Some(grant_expires_at));
        self
    }

    pub fn set_grant_expires_at(&self, grant_expires_at: Option<DateTime<Utc>>) {
        *self
            .grant_expires_at
            .write()
            .unwrap_or_else(|e| e.into_inner()) = grant_expires_at;
    }

    /// Binds both `session_id` and `grant_expires_at` directly from an authoritative [`SessionGrant`].
    pub fn with_session_grant(self, grant: &SessionGrant) -> Self {
        self.set_session_grant(Some(grant));
        self
    }

    /// Updates or clears the bound [`SessionGrant`] metadata (`session_id` + `grant_expires_at`).
    pub fn set_session_grant(&self, grant: Option<&SessionGrant>) {
        match grant {
            Some(g) => {
                self.set_session_id(Some(g.session_id));
                self.set_grant_expires_at(Some(g.expires_at));
            }
            None => {
                self.set_session_id(None);
                self.set_grant_expires_at(None);
            }
        }
    }

    pub fn set_access_token(&self, access_token: impl Into<String>) {
        *self.access_token.write().unwrap_or_else(|e| e.into_inner()) =
            access_token.into().trim().to_string();
    }

    pub fn with_relay_hint_url(self, relay_url: impl Into<String>) -> Self {
        *self
            .relay_hint_url
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(relay_url.into().trim().to_string());
        self
    }

    /// Configures additional explicitly trusted relay origins alongside the Control Server origin (N10).
    pub fn with_allowed_relay_origins(self, origins: Vec<String>) -> Self {
        self.set_allowed_relay_origins(origins);
        self
    }

    pub fn set_allowed_relay_origins(&self, origins: Vec<String>) {
        *self
            .allowed_relay_origins
            .write()
            .unwrap_or_else(|e| e.into_inner()) = origins;
    }

    pub fn with_verify_after_issue(mut self, verify: bool) -> Self {
        self.verify_after_issue = verify;
        self
    }

    pub fn control_client(&self) -> &ControlClient {
        &self.control_client
    }

    pub fn controller_spki_sha256(&self) -> &str {
        &self.controller_spki_sha256
    }

    pub fn last_ticket(&self) -> Option<RelayTicket> {
        self.last_ticket
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Requests a fresh SPKI-bound [`RelayTicket`] from `POST /api/v1/relay/ticket`, enforcing
    /// honest business-only bounds and optional immediate server-side verification.
    pub async fn request_ticket(
        &self,
        target_device_id: &str,
        session_id: Uuid,
    ) -> Result<RelayTicket, TransportError> {
        let target = target_device_id.trim();
        if target.is_empty() {
            return Err(TransportError::DialFailed(
                "目标设备 ID 不能为空，拒绝申请业务中转票据".to_string(),
            ));
        }
        if session_id.is_nil() {
            return Err(TransportError::DialFailed(
                "session_id 不能为全零 UUID，拒绝申请业务中转票据".to_string(),
            ));
        }
        let token = self
            .access_token
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if token.is_empty() {
            return Err(TransportError::DialFailed(
                "控制服务器访问令牌为空，无法申请业务中转票据".to_string(),
            ));
        }
        if let Some(grant_exp) = *self
            .grant_expires_at
            .read()
            .unwrap_or_else(|e| e.into_inner())
        {
            if grant_exp <= Utc::now() {
                return Err(TransportError::DialFailed(
                    "关联会话授权已过期，拒绝申请业务中转票据".to_string(),
                ));
            }
        }

        let resp = self
            .http
            .post(format!("{}/api/v1/relay/ticket", self.control_client.base_url()))
            .bearer_auth(&token)
            .json(&RelayTicketRequest {
                target_device_id: target.to_string(),
                controller_spki_sha256: self.controller_spki_sha256.clone(),
                session_id,
            })
            .send()
            .await
            .map_err(|err| {
                TransportError::DialFailed(format!("请求控制服务器签发中转票据失败: {err}"))
            })?;

        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let detail = resp.text().await.unwrap_or_default();
            return Err(TransportError::DialFailed(format!(
                "控制服务器拒绝签发中转票据 (HTTP {status}): {}",
                detail.trim()
            )));
        }

        let mut ticket: RelayTicket = resp.json().await.map_err(|err| {
            TransportError::DialFailed(format!("解析控制服务器中转票据失败: {err}"))
        })?;

        // Fail-closed local structural, SPKI, and honest business-only checks.
        if ticket.ticket_id.is_nil()
            || ticket.session_id != session_id
            || ticket.target_device_id != target
            || ticket.token.trim().is_empty()
            || !verify_spki_sha256_constant_time(
                &ticket.controller_spki_sha256,
                &self.controller_spki_sha256,
            )
        {
            return Err(TransportError::DialFailed(
                "控制服务器返回的中转票据绑定字段与请求不一致".to_string(),
            ));
        }
        if !ticket.supports_business_bus || ticket.supports_media_direct {
            return Err(TransportError::DialFailed(
                "控制服务器返回的中转票据违反业务专用边界 (supports_business_bus=true, supports_media_direct=false)"
                    .to_string(),
            ));
        }
        if ticket.expires_at <= Utc::now() {
            return Err(TransportError::DialFailed(
                "控制服务器返回的中转票据已过期".to_string(),
            ));
        }

        // N10: Enforce relay endpoint origin pinning & relative resolution fail-closed BEFORE
        // ticket verification or any outbound dial. Keep original `ticket.relay_url` intact during
        // `verify_ticket` so server HMAC verification matches the issued value, then replace it
        // with the canonical verified URL.
        let allowed_origins = self
            .allowed_relay_origins
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let verified_relay_url = resolve_and_verify_controller_relay_url(
            &ticket.relay_url,
            self.control_client.base_url(),
            &allowed_origins,
        )?;
        let _ = RelayEndpoint::parse(&verified_relay_url)?;

        if self.verify_after_issue {
            self.verify_ticket(&ticket, Some(target), Some(session_id))
                .await?;
        }

        ticket.relay_url = verified_relay_url;

        *self.last_ticket.write().unwrap_or_else(|e| e.into_inner()) = Some(ticket.clone());
        Ok(ticket)
    }

    /// Derives the default production WebSocket business-bus relay tunnel URL
    /// (`ws(s)://<control_host>/api/v1/relay/tunnel`) from the configured Control Server base URL.
    pub fn default_relay_tunnel_url(&self) -> Result<String, TransportError> {
        resolve_and_verify_trusted_relay_url(
            "/api/v1/relay/tunnel",
            self.control_client.base_url(),
            &[],
        )
    }

    /// Verifies a [`RelayTicket`] against `POST /api/v1/relay/ticket/verify` on Control Server.
    pub async fn verify_ticket(
        &self,
        ticket: &RelayTicket,
        expected_target_device_id: Option<&str>,
        expected_session_id: Option<Uuid>,
    ) -> Result<RelayTicketVerifyResponse, TransportError> {
        let token = self
            .access_token
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if token.is_empty() {
            return Err(TransportError::DialFailed(
                "控制服务器访问令牌为空，无法验签中转票据".to_string(),
            ));
        }
        verify_relay_ticket_via_http(
            &self.http,
            self.control_client.base_url(),
            &token,
            ticket,
            Some(self.controller_spki_sha256.as_str()),
            expected_target_device_id,
            expected_session_id,
        )
        .await
    }
}

#[async_trait]
impl RelayTicketProvider for ControlClientRelayTicketProvider {
    async fn acquire_ticket(
        &self,
        req: &RouteRequest,
    ) -> Result<Option<RelayTicket>, TransportError> {
        let session_id = self
            .session_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .ok_or_else(|| {
                TransportError::DialFailed(
                    "缺少关联会话 ID（请先绑定 SessionGrant），拒绝申请业务中转票据".to_string(),
                )
            })?;
        let ticket = self
            .request_ticket(&req.target_device_id, session_id)
            .await?;
        Ok(Some(ticket))
    }

    fn peek_relay_candidate(&self) -> Option<ConnectionCandidate> {
        let grant_exp = *self
            .grant_expires_at
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ticket) = self.last_ticket() {
            let deadline = compute_effective_relay_deadline(ticket.expires_at, grant_exp);
            if ticket.supports_business_bus && !ticket.supports_media_direct && deadline > Utc::now() {
                return Some(ConnectionCandidate {
                    candidate_type: CandidateType::Relay,
                    addr: ticket.relay_url,
                    priority: 10,
                });
            }
        }
        if let Some(hint) = self
            .relay_hint_url
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|s| !s.is_empty())
        {
            let allowed_origins = self
                .allowed_relay_origins
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Ok(verified_hint) = resolve_and_verify_controller_relay_url(
                &hint,
                self.control_client.base_url(),
                &allowed_origins,
            ) {
                return Some(ConnectionCandidate {
                    candidate_type: CandidateType::Relay,
                    addr: verified_hint,
                    priority: 10,
                });
            }
        }
        None
    }

    fn grant_expires_at(&self, _req: &RouteRequest) -> Option<DateTime<Utc>> {
        *self
            .grant_expires_at
            .read()
            .unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Debug, Clone)]
struct StaticTicketEntry {
    ticket: RelayTicket,
    grant_expires_at: Option<DateTime<Utc>>,
    revoked: bool,
}

/// In-memory [`RelayTicketVerifier`] enforcing signed token match, SPKI binding, revocation, and
/// `min(ticket.expires_at, grant_expires_at)` before bridging any bytes.
#[derive(Debug, Default)]
pub struct StaticRelayTicketVerifier {
    entries: RwLock<HashMap<Uuid, StaticTicketEntry>>,
    revoked_sessions: RwLock<HashMap<Uuid, bool>>,
}

impl StaticRelayTicketVerifier {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_ticket(
        ticket: RelayTicket,
        grant_expires_at: Option<DateTime<Utc>>,
    ) -> Self {
        let verifier = Self::new();
        verifier.register_ticket(ticket, grant_expires_at);
        verifier
    }

    pub fn register_ticket(
        &self,
        ticket: RelayTicket,
        grant_expires_at: Option<DateTime<Utc>>,
    ) {
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                ticket.ticket_id,
                StaticTicketEntry {
                    ticket,
                    grant_expires_at,
                    revoked: false,
                },
            );
    }

    pub fn revoke_ticket(&self, ticket_id: Uuid) {
        if let Some(entry) = self
            .entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&ticket_id)
        {
            entry.revoked = true;
        }
    }

    pub fn revoke_session(&self, session_id: Uuid) {
        self.revoked_sessions
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(session_id, true);
    }
}

#[async_trait]
impl RelayTicketVerifier for StaticRelayTicketVerifier {
    async fn verify_handshake(
        &self,
        handshake: &ParsedLpRelayHandshake,
    ) -> Result<VerifiedRelayTicket, TransportError> {
        if self
            .revoked_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&handshake.session_id)
            .copied()
            .unwrap_or(false)
        {
            return Err(TransportError::DialFailed(
                "关联会话授权已被撤销，拒绝中继握手".to_string(),
            ));
        }

        let entry = self
            .entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&handshake.ticket_id)
            .cloned()
            .ok_or_else(|| {
                TransportError::DialFailed("未知的业务中转票据 ID，拒绝中继握手".to_string())
            })?;

        if entry.revoked {
            return Err(TransportError::DialFailed(
                "业务中转票据已被撤销，拒绝中继握手".to_string(),
            ));
        }
        if !entry.ticket.supports_business_bus || entry.ticket.supports_media_direct {
            return Err(TransportError::DialFailed(
                "业务中转票据能力标志非法，拒绝中继握手".to_string(),
            ));
        }
        if entry.ticket.session_id != handshake.session_id
            || entry.ticket.target_device_id != handshake.target_device_id
            || !constant_time_eq(entry.ticket.token.as_bytes(), handshake.token.as_bytes())
            || !verify_spki_sha256_constant_time(
                &entry.ticket.controller_spki_sha256,
                &handshake.controller_spki_sha256,
            )
        {
            return Err(TransportError::DialFailed(
                "中转票据凭据、会话或 SPKI 指纹校验失败，拒绝中继握手".to_string(),
            ));
        }

        let effective_expires_at =
            compute_effective_relay_deadline(entry.ticket.expires_at, entry.grant_expires_at);
        if effective_expires_at <= Utc::now() {
            return Err(TransportError::DialFailed(
                "中转票据或关联会话授权已过期，拒绝中继握手".to_string(),
            ));
        }

        Ok(VerifiedRelayTicket {
            ticket_id: entry.ticket.ticket_id,
            session_id: entry.ticket.session_id,
            target_device_id: entry.ticket.target_device_id,
            controller_spki_sha256: normalize_spki_sha256(&entry.ticket.controller_spki_sha256)
                .map_err(|err| TransportError::DialFailed(err.to_string()))?,
            effective_expires_at,
        })
    }
}

#[derive(Debug, Clone)]
struct RegisteredServerTicketMeta {
    relay_url: String,
    ticket_expires_at: DateTime<Utc>,
    grant_expires_at: Option<DateTime<Utc>>,
}

/// Production [`RelayTicketVerifier`] delegating every incoming `LP-RELAY-V1` handshake to the
/// Control Server `POST /api/v1/relay/ticket/verify` endpoint and enforcing
/// `min(ticket.expires_at, grant_expires_at)` before bridging any bytes.
pub struct ControlClientRelayTicketVerifier {
    control_client: ControlClient,
    http: reqwest::Client,
    access_token: RwLock<String>,
    default_relay_url: RwLock<String>,
    known_tickets: RwLock<HashMap<Uuid, RegisteredServerTicketMeta>>,
}

impl fmt::Debug for ControlClientRelayTicketVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlClientRelayTicketVerifier")
            .field("base_url", &self.control_client.base_url())
            .finish()
    }
}

impl ControlClientRelayTicketVerifier {
    pub fn new(
        control_client: ControlClient,
        access_token: impl Into<String>,
        relay_url: impl Into<String>,
    ) -> Result<Self, TransportError> {
        let token = access_token.into().trim().to_string();
        if token.is_empty() {
            return Err(TransportError::DialFailed(
                "缺少控制服务器验签访问令牌".to_string(),
            ));
        }
        let http = build_control_http_client(control_client.base_url());
        Ok(Self {
            control_client,
            http,
            access_token: RwLock::new(token),
            default_relay_url: RwLock::new(relay_url.into().trim().to_string()),
            known_tickets: RwLock::new(HashMap::new()),
        })
    }

    pub fn set_relay_url(&self, relay_url: impl Into<String>) {
        *self
            .default_relay_url
            .write()
            .unwrap_or_else(|e| e.into_inner()) = relay_url.into().trim().to_string();
    }

    /// Registers authoritative ticket expiration metadata (and optional `grant_expires_at`) for
    /// reconstructing the canonical `RelayTicket` verified against Control Server.
    pub fn register_ticket_metadata(
        &self,
        ticket: &RelayTicket,
        grant_expires_at: Option<DateTime<Utc>>,
    ) {
        self.known_tickets
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                ticket.ticket_id,
                RegisteredServerTicketMeta {
                    relay_url: ticket.relay_url.clone(),
                    ticket_expires_at: ticket.expires_at,
                    grant_expires_at,
                },
            );
    }
}

#[async_trait]
impl RelayTicketVerifier for ControlClientRelayTicketVerifier {
    async fn verify_handshake(
        &self,
        handshake: &ParsedLpRelayHandshake,
    ) -> Result<VerifiedRelayTicket, TransportError> {
        let meta = self
            .known_tickets
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&handshake.ticket_id)
            .cloned()
            .ok_or_else(|| {
                TransportError::DialFailed("未知的中转票据 ID，拒绝向控制服务器放行".to_string())
            })?;

        let relay_url = if meta.relay_url.trim().is_empty() {
            self.default_relay_url
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        } else {
            meta.relay_url
        };

        let candidate = RelayTicket {
            ticket_id: handshake.ticket_id,
            relay_url,
            session_id: handshake.session_id,
            target_device_id: handshake.target_device_id.clone(),
            controller_spki_sha256: handshake.controller_spki_sha256.clone(),
            token: handshake.token.clone(),
            expires_at: meta.ticket_expires_at,
            supports_business_bus: true,
            supports_media_direct: false,
        };

        let token = self
            .access_token
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let verified = verify_relay_ticket_via_http(
            &self.http,
            self.control_client.base_url(),
            &token,
            &candidate,
            Some(&handshake.controller_spki_sha256),
            Some(&handshake.target_device_id),
            Some(handshake.session_id),
        )
        .await?;

        let effective_expires_at =
            compute_effective_relay_deadline(verified.expires_at, meta.grant_expires_at);
        if effective_expires_at <= Utc::now() {
            return Err(TransportError::DialFailed(
                "中转票据或关联会话授权已过期，拒绝放行".to_string(),
            ));
        }

        Ok(VerifiedRelayTicket {
            ticket_id: verified.ticket_id,
            session_id: verified.session_id,
            target_device_id: verified.target_device_id,
            controller_spki_sha256: verified.controller_spki_sha256,
            effective_expires_at,
        })
    }
}

/// Configuration for [`P2pRelayTransport`].
#[derive(Clone)]
pub struct P2pRelayConfig {
    /// Optional provider supplying SPKI-bound business-bus [`RelayTicket`]s.
    pub ticket_provider: Option<Arc<dyn RelayTicketProvider>>,
    /// Optional local/server [`RelayTicketVerifier`] invoked BEFORE bridging any bytes to reject
    /// tampered, revoked, expired, or SPKI-mismatched relay tickets fail-closed.
    pub ticket_verifier: Option<Arc<dyn RelayTicketVerifier>>,
    /// Optional expiration deadline of the associated session grant; enforced as
    /// `min(ticket.expires_at, grant_expires_at)` on the live [`RelayBusBridge`].
    pub grant_expires_at: Option<DateTime<Utc>>,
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
    /// Optional configured Control Server base URL (`http(s)://host[:port]`) used to resolve
    /// relative `ticket.relay_url` paths and strictly enforce relay origin pinning before
    /// dialing (N10).
    pub trusted_server_url: Option<String>,
    /// Optional explicit allowlist of additional trusted relay origins (e.g.
    /// `wss://relay.linkpulse.dev:8443`) accepted alongside `trusted_server_url` (N10).
    pub allowed_relay_origins: Vec<String>,
}

impl Default for P2pRelayConfig {
    fn default() -> Self {
        Self {
            ticket_provider: None,
            ticket_verifier: None,
            grant_expires_at: None,
            allowed_virtual_candidates: Vec::new(),
            virtual_mesh_allowlist: None,
            expected_server_spki: None,
            controller_spki_sha256: None,
            relay_dial_timeout: DEFAULT_RELAY_DIAL_TIMEOUT,
            trusted_server_url: None,
            allowed_relay_origins: Vec::new(),
        }
    }
}

impl fmt::Debug for P2pRelayConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P2pRelayConfig")
            .field("has_ticket_provider", &self.ticket_provider.is_some())
            .field("has_ticket_verifier", &self.ticket_verifier.is_some())
            .field("grant_expires_at", &self.grant_expires_at)
            .field(
                "allowed_virtual_candidates",
                &self.allowed_virtual_candidates,
            )
            .field("virtual_mesh_allowlist", &self.virtual_mesh_allowlist)
            .field("expected_server_spki", &self.expected_server_spki)
            .field("controller_spki_sha256", &self.controller_spki_sha256)
            .field("relay_dial_timeout", &self.relay_dial_timeout)
            .field("trusted_server_url", &self.trusted_server_url)
            .field("allowed_relay_origins", &self.allowed_relay_origins)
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
    trusted_server_url: RwLock<Option<String>>,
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
        let initial_server_url = config.trusted_server_url.clone();
        Self {
            config,
            trusted_server_url: RwLock::new(initial_server_url),
            last_relay_metrics: Mutex::new(None),
        }
    }

    /// Injects a [`RelayTicketProvider`] for Tier-3 driverless business-bus relay fallback.
    pub fn with_ticket_provider(mut self, provider: Arc<dyn RelayTicketProvider>) -> Self {
        self.config.ticket_provider = Some(provider);
        self
    }

    /// Injects a [`RelayTicketVerifier`] invoked fail-closed before bridging any bytes.
    pub fn with_ticket_verifier(mut self, verifier: Arc<dyn RelayTicketVerifier>) -> Self {
        self.config.ticket_verifier = Some(verifier);
        self
    }

    /// Sets the associated session grant expiration deadline enforced as
    /// `min(ticket.expires_at, grant_expires_at)` on active [`RelayBusBridge`] tasks.
    pub fn with_grant_expires_at(mut self, grant_expires_at: DateTime<Utc>) -> Self {
        self.config.grant_expires_at = Some(grant_expires_at);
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

    /// Configures the trusted Control Server base URL (`http(s)://host[:port]`) used to resolve
    /// relative relay paths and pin absolute relay endpoint origins before controller dialing (N10).
    pub fn with_trusted_server_url(mut self, server_url: impl Into<String>) -> Self {
        let url = server_url.into();
        self.config.trusted_server_url = Some(url.clone());
        *self
            .trusted_server_url
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Some(url);
        self
    }

    /// Updates the live trusted Control Server base URL enforced during [`Self::prepare_route`].
    pub fn set_trusted_server_url(&self, server_url: Option<String>) {
        *self
            .trusted_server_url
            .write()
            .unwrap_or_else(|e| e.into_inner()) = server_url;
    }

    /// Configures additional explicitly allowed relay origins alongside `trusted_server_url` (N10).
    pub fn with_allowed_relay_origins(mut self, origins: Vec<String>) -> Self {
        self.config.allowed_relay_origins = origins;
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

        let Some(mut ticket) = provider.acquire_ticket(req).await? else {
            return Err(TransportError::NoReachableCandidate);
        };

        let pinned_server_spki = expected_server_spki.ok_or_else(|| {
            TransportError::DialFailed(
                "建立 :48191 业务中转路径必须固定预期服务端 SPKI 指纹，拒绝降级身份校验"
                    .to_string(),
            )
        })?;

        let effective_grant_expires_at = match (
            self.config.grant_expires_at,
            provider.grant_expires_at(req),
        ) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        validate_relay_ticket(
            &ticket,
            req,
            self.config.controller_spki_sha256.as_deref(),
            effective_grant_expires_at,
        )?;

        if ticket.supports_media_direct {
            tracing::warn!(
                ticket_id = %ticket.ticket_id,
                target_device_id = %ticket.target_device_id,
                "RelayTicket claimed supports_media_direct=true, but P4 enforces honest business-only relay (0 media proxies)"
            );
        }

        // N10: Resolve relative relay paths and enforce trusted origin pinning BEFORE parsing or
        // starting the local bridge / dialing upstream! Fail closed whenever BOTH
        // `trusted_server_url` and `allowed_relay_origins` are unconfigured.
        let trusted_server_url = self
            .trusted_server_url
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|s| !s.trim().is_empty());
        if let Some(ref server_url) = trusted_server_url {
            ticket.relay_url = resolve_and_verify_controller_relay_url(
                &ticket.relay_url,
                server_url,
                &self.config.allowed_relay_origins,
            )?;
        } else if !self.config.allowed_relay_origins.is_empty() {
            ticket.relay_url = verify_controller_relay_url_against_allowlist_only(
                &ticket.relay_url,
                &self.config.allowed_relay_origins,
            )?;
        } else {
            return Err(TransportError::DialFailed(
                "未配置受信任控制服务器地址 (trusted_server_url) 或 allowed_relay_origins 白名单，拒绝拨号未锚定的中继端点"
                    .to_string(),
            ));
        }

        let endpoint = RelayEndpoint::parse(&ticket.relay_url)?;
        let bridge = RelayBusBridge::start_with_options(
            endpoint,
            ticket.clone(),
            Some(pinned_server_spki),
            effective_grant_expires_at,
            self.config.ticket_verifier.clone(),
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

/// Parsed authenticated upstream relay endpoint carried in [`RelayTicket::relay_url`].
///
/// Unauthenticated raw TCP bridging (`tcp://` or bare `host:port`) is strictly forbidden; every
/// relay connection MUST present a signed, SPKI-bound `LP-RELAY-V1` ticket handshake or
/// equivalent WebSocket authorization headers before any encrypted business-bus byte is bridged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayEndpoint {
    /// Ticket-authenticated LinkPulse TCP relay (`lprelay://host:port`).
    /// Sends one `LP-RELAY-V1 ...` ticket authorization preamble and awaits `OK\n`, then splices
    /// raw bytes end-to-end without terminating the inner TLS 1.3 + SPKI mTLS stream.
    TicketTcp { host: String, port: u16 },
    /// Binary WebSocket relay (`ws://...` or `wss://...`) carrying mandatory `LP-RELAY-V1` ticket
    /// authentication headers and opaque TLS 1.3 + SPKI mTLS bytes inside WebSocket `Binary`
    /// frames.
    WebSocket { url: String },
}

impl RelayEndpoint {
    /// Parses and validates a [`RelayTicket::relay_url`], rejecting unauthenticated raw TCP
    /// endpoints (`tcp://` or bare `host:port`), malformed endpoints, and Clash proxy fake-IP TUN
    /// addresses (`198.18.0.0/15`).
    pub fn parse(raw_url: &str) -> Result<Self, TransportError> {
        let trimmed = raw_url.trim();
        if trimmed.is_empty() {
            return Err(TransportError::DialFailed(
                "中转地址 relay_url 不能为空".to_string(),
            ));
        }
        if trimmed
            .chars()
            .any(|c| c.is_ascii_control() || c.is_ascii_whitespace() || c == '\\' || c == '#')
        {
            return Err(TransportError::DialFailed(
                "中转地址 relay_url 包含非法控制字符、空白、反斜杠或片段符".to_string(),
            ));
        }

        if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "lprelay://") {
            let (host, _, port) = parse_lprelay_authority(rest)?;
            return Ok(Self::TicketTcp { host, port });
        }

        if strip_ascii_prefix_ignore_case(trimmed, "tcp://").is_some() {
            return Err(TransportError::DialFailed(
                "禁止无鉴权裸 TCP 中继转发 (tcp://)；请使用带 LP-RELAY-V1 票据握手的 lprelay:// 或 ws:// / wss:// 中继端点"
                    .to_string(),
            ));
        }

        if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "ws://")
            .or_else(|| strip_ascii_prefix_ignore_case(trimmed, "wss://"))
        {
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            if authority.contains('@') {
                return Err(TransportError::DialFailed(
                    "WebSocket 中继地址禁止包含 userinfo (@)".to_string(),
                ));
            }
            let host = extract_authority_host(authority)?;
            let canonical_input = if host.contains(':') {
                format!("[{host}]")
            } else {
                host
            };
            canonicalize_url_host(&canonical_input)?;
            return Ok(Self::WebSocket {
                url: trimmed.to_string(),
            });
        }

        if trimmed.contains("://") {
            return Err(TransportError::DialFailed(format!(
                "不支持的业务中转协议方案: {trimmed}"
            )));
        }

        Err(TransportError::DialFailed(format!(
            "禁止无协议方案的裸 TCP 中继地址 ({trimmed})；请使用 lprelay:// 或 ws:// / wss:// 鉴权中继端点"
        )))
    }
}

/// Formats the mandatory single-line `LP-RELAY-V1` ticket authentication preamble sent before
/// switching to transparent end-to-end TLS 1.3 + SPKI mTLS byte passthrough.
pub fn format_lprelay_handshake(ticket: &RelayTicket) -> Result<String, TransportError> {
    if ticket.ticket_id.is_nil() || ticket.session_id.is_nil() {
        return Err(TransportError::DialFailed(
            "RelayTicket 缺少有效的 ticket_id 或 session_id".to_string(),
        ));
    }
    let canonical_spki = normalize_spki_sha256(&ticket.controller_spki_sha256).map_err(|err| {
        TransportError::DialFailed(format!("RelayTicket 控制器 SPKI 指纹无效: {err}"))
    })?;
    let fields = [
        ticket.target_device_id.as_str(),
        canonical_spki.as_str(),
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
    let line = format!(
        "{LP_RELAY_HANDSHAKE_PREFIX} {} {} {} {} {}\n",
        ticket.ticket_id, ticket.session_id, ticket.target_device_id, canonical_spki, ticket.token
    );
    if line.len() > MAX_LPRELAY_HANDSHAKE_BYTES {
        return Err(TransportError::DialFailed(
            "LP-RELAY-V1 握手头超过长度上限".to_string(),
        ));
    }
    Ok(line)
}

/// Parsed fields of an incoming `LP-RELAY-V1` ticket authentication preamble or WebSocket upgrade
/// header set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedLpRelayHandshake {
    pub ticket_id: Uuid,
    pub session_id: Uuid,
    pub target_device_id: String,
    pub controller_spki_sha256: String,
    pub token: String,
}

/// Parses a mandatory single-line `LP-RELAY-V1` ticket authentication preamble received by a relay
/// server before any TLS/bus byte is bridged.
pub fn parse_lprelay_handshake(line: &str) -> Result<ParsedLpRelayHandshake, TransportError> {
    if line.len() > MAX_LPRELAY_HANDSHAKE_BYTES {
        return Err(TransportError::DialFailed(
            "LP-RELAY-V1 票据握手头超过最大长度限制".to_string(),
        ));
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let parts: Vec<&str> = trimmed.split(' ').collect();
    if parts.len() != 6 || parts[0] != LP_RELAY_HANDSHAKE_PREFIX {
        return Err(TransportError::DialFailed(
            "无效的 LP-RELAY-V1 票据握手头".to_string(),
        ));
    }
    let ticket_id = Uuid::parse_str(parts[1])
        .map_err(|err| TransportError::DialFailed(format!("无效的 ticket_id: {err}")))?;
    let session_id = Uuid::parse_str(parts[2])
        .map_err(|err| TransportError::DialFailed(format!("无效的 session_id: {err}")))?;
    if ticket_id.is_nil() || session_id.is_nil() {
        return Err(TransportError::DialFailed(
            "ticket_id 和 session_id 不能为全零 UUID".to_string(),
        ));
    }
    let target_device_id = parts[3];
    let token = parts[5];
    if target_device_id.is_empty()
        || token.is_empty()
        || target_device_id
            .chars()
            .any(|c| c.is_ascii_control() || c.is_ascii_whitespace())
        || token
            .chars()
            .any(|c| c.is_ascii_control() || c.is_ascii_whitespace())
    {
        return Err(TransportError::DialFailed(
            "LP-RELAY-V1 目标设备或票据令牌字段无效".to_string(),
        ));
    }
    let controller_spki_sha256 = normalize_spki_sha256(parts[4])
        .map_err(|err| TransportError::DialFailed(format!("无效的控制器 SPKI: {err}")))?;
    Ok(ParsedLpRelayHandshake {
        ticket_id,
        session_id,
        target_device_id: target_device_id.to_string(),
        controller_spki_sha256,
        token: token.to_string(),
    })
}

/// Peer role presented during WebSocket business-bus relay tunnel upgrade
/// (`/api/v1/relay/tunnel` or `/ws/relay`) so Control Server pairs host & controller ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayPeerRole {
    Controller,
    Host,
}

impl RelayPeerRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Controller => "controller",
            Self::Host => "host",
        }
    }
}

/// Builds an authenticated WebSocket client upgrade request carrying the mandatory `LP-RELAY-V1`
/// ticket, session, target device, controller SPKI, and peer role headers expected by the
/// production Control Server `/api/v1/relay/tunnel` endpoint.
pub fn build_ws_relay_client_request(
    url: &str,
    ticket: &RelayTicket,
    role: RelayPeerRole,
) -> Result<tokio_tungstenite::tungstenite::http::Request<()>, TransportError> {
    let mut ws_req = url
        .into_client_request()
        .map_err(|err| TransportError::DialFailed(format!("构造 WS 中继请求失败: {err}")))?;
    let headers = ws_req.headers_mut();
    let proto_val = HeaderValue::from_static(LP_RELAY_HANDSHAKE_PREFIX);
    let auth_val = HeaderValue::from_str(&format!("Bearer {}", ticket.token))
        .map_err(|err| TransportError::DialFailed(format!("构造中继令牌头失败: {err}")))?;
    let relay_ticket_val = HeaderValue::from_str(&ticket.token)
        .map_err(|err| TransportError::DialFailed(format!("构造中继票据头失败: {err}")))?;
    let ticket_val = HeaderValue::from_str(&ticket.ticket_id.to_string())
        .map_err(|err| TransportError::DialFailed(format!("构造票据 ID 头失败: {err}")))?;
    let session_val = HeaderValue::from_str(&ticket.session_id.to_string())
        .map_err(|err| TransportError::DialFailed(format!("构造会话 ID 头失败: {err}")))?;
    let target_val = HeaderValue::from_str(&ticket.target_device_id)
        .map_err(|err| TransportError::DialFailed(format!("构造目标设备头失败: {err}")))?;
    let canonical_spki = normalize_spki_sha256(&ticket.controller_spki_sha256)
        .map_err(|err| TransportError::DialFailed(format!("构造控制器 SPKI 头失败: {err}")))?;
    let spki_val = HeaderValue::from_str(&canonical_spki)
        .map_err(|err| TransportError::DialFailed(format!("构造控制器 SPKI 头失败: {err}")))?;
    let role_val = HeaderValue::from_static(role.as_str());

    headers.insert("x-linkpulse-protocol", proto_val);
    headers.insert("authorization", auth_val);
    headers.insert("x-linkpulse-relay-ticket", relay_ticket_val);
    headers.insert("x-linkpulse-ticket-id", ticket_val);
    headers.insert("x-linkpulse-session-id", session_val);
    headers.insert("x-linkpulse-target-device-id", target_val);
    headers.insert("x-linkpulse-controller-spki", spki_val);
    headers.insert("x-linkpulse-relay-role", role_val);
    Ok(ws_req)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrustedOrigin {
    host: String,
    is_ipv6: bool,
    port: u16,
    is_secure: bool,
    base_path: String,
}

impl TrustedOrigin {
    fn format_authority(&self, default_port: u16) -> String {
        let host_fmt = if self.is_ipv6 {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host_fmt
        } else {
            format!("{host_fmt}:{}", self.port)
        }
    }

    fn is_loopback_host(&self) -> bool {
        if self.host.eq_ignore_ascii_case("localhost") {
            return true;
        }
        self.host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    }
}

fn validate_no_unsafe_url_chars(raw: &str, label: &str) -> Result<(), TransportError> {
    if raw
        .chars()
        .any(|c| c.is_ascii_control() || c.is_ascii_whitespace() || c == '\\' || c == '#')
    {
        return Err(TransportError::DialFailed(format!(
            "{label} 包含非法控制字符、空白、反斜杠或片段符"
        )));
    }
    Ok(())
}

fn canonicalize_url_host(raw_host: &str) -> Result<(String, bool), TransportError> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() {
        return Err(TransportError::DialFailed("中继 URL 缺少主机名".to_string()));
    }
    if trimmed.starts_with('[') || trimmed.ends_with(']') {
        let inner = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| {
                TransportError::DialFailed(format!("无效的 IPv6 主机格式: {raw_host}"))
            })?;
        let ip: Ipv6Addr = inner.parse().map_err(|_| {
            TransportError::DialFailed(format!("无效的 IPv6 地址: {raw_host}"))
        })?;
        reject_blocked_relay_host(&ip.to_string())?;
        return Ok((ip.to_string(), true));
    }
    if trimmed.contains(':') {
        return Err(TransportError::DialFailed(format!(
            "主机名包含未加括号的冒号: {raw_host}"
        )));
    }
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        reject_blocked_relay_host(&ip.to_string())?;
        return Ok((ip.to_string(), false));
    }
    // Reject IPv4-like non-canonical forms or malformed DNS labels.
    if trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    {
        return Err(TransportError::DialFailed(format!(
            "中继 URL 主机名格式非法: {raw_host}"
        )));
    }
    let lower = trimmed.to_ascii_lowercase();
    reject_blocked_relay_host(&lower)?;
    Ok((lower, false))
}

fn parse_authority_host_and_port(
    authority: &str,
    default_port: u16,
) -> Result<(String, bool, u16), TransportError> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return Err(TransportError::DialFailed(
            "中继 URL 缺少主机与端口".to_string(),
        ));
    }
    if trimmed.contains('@') {
        return Err(TransportError::DialFailed(
            "中继 URL 禁止包含 userinfo (@)".to_string(),
        ));
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ip_part, tail) = rest.split_once(']').ok_or_else(|| {
            TransportError::DialFailed(format!("无效的 IPv6 中继地址: {authority}"))
        })?;
        let (canonical_host, is_ipv6) = canonicalize_url_host(&format!("[{ip_part}]"))?;
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            let p: u16 = port_str.parse().map_err(|_| {
                TransportError::DialFailed(format!("中继端口无效: {port_str}"))
            })?;
            if p == 0 {
                return Err(TransportError::DialFailed("中继端口不能为 0".to_string()));
            }
            p
        } else {
            return Err(TransportError::DialFailed(format!(
                "无效的 IPv6 端口后缀: {authority}"
            )));
        };
        return Ok((canonical_host, is_ipv6, port));
    }

    if let Some((host_part, port_str)) = trimmed.rsplit_once(':') {
        let (canonical_host, is_ipv6) = canonicalize_url_host(host_part)?;
        let p: u16 = port_str.parse().map_err(|_| {
            TransportError::DialFailed(format!("中继端口无效: {port_str}"))
        })?;
        if p == 0 {
            return Err(TransportError::DialFailed("中继端口不能为 0".to_string()));
        }
        Ok((canonical_host, is_ipv6, p))
    } else {
        let (canonical_host, is_ipv6) = canonicalize_url_host(trimmed)?;
        Ok((canonical_host, is_ipv6, default_port))
    }
}

fn parse_trusted_origin(raw: &str, allow_ws_schemes: bool) -> Result<TrustedOrigin, TransportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(TransportError::DialFailed(
            "受信任服务器或中继源地址不能为空".to_string(),
        ));
    }
    validate_no_unsafe_url_chars(trimmed, "受信任源地址")?;
    let (scheme_raw, rest) = trimmed.split_once("://").ok_or_else(|| {
        TransportError::DialFailed(format!("受信任源地址缺少协议方案: {trimmed}"))
    })?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let (is_secure, default_port) = match scheme.as_str() {
        "https" => (true, 443u16),
        "http" => (false, 80u16),
        "wss" if allow_ws_schemes => (true, 443u16),
        "ws" if allow_ws_schemes => (false, 80u16),
        _ => {
            return Err(TransportError::DialFailed(format!(
                "不受支持的受信任源协议方案: {scheme_raw}"
            )));
        }
    };
    if rest.contains('?') {
        return Err(TransportError::DialFailed(format!(
            "受信任源地址不应包含查询参数: {trimmed}"
        )));
    }
    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => rest.split_at(idx),
        None => (rest, ""),
    };
    let (host, is_ipv6, port) = parse_authority_host_and_port(authority, default_port)?;
    let base_path = raw_path.trim_end_matches('/');
    if !base_path.is_empty() {
        if base_path.contains("//")
            || base_path
                .split('/')
                .any(|seg| seg == "." || seg == "..")
        {
            return Err(TransportError::DialFailed(format!(
                "受信任源路径包含非法目录穿越段: {trimmed}"
            )));
        }
    }
    Ok(TrustedOrigin {
        host,
        is_ipv6,
        port,
        is_secure,
        base_path: base_path.to_string(),
    })
}

fn has_forbidden_percent_escape(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return true;
            }
            let hi = bytes[i + 1].to_ascii_lowercase();
            let lo = bytes[i + 2].to_ascii_lowercase();
            if !hi.is_ascii_hexdigit() || !lo.is_ascii_hexdigit() {
                return true;
            }
            // Block encoded `.` (%2e), `/` (%2f), `\` (%5c), NUL (%00), and double-encoding (`%25`).
            if matches!(
                (hi, lo),
                (b'2', b'e') | (b'2', b'f') | (b'5', b'c') | (b'0', b'0') | (b'2', b'5')
            ) {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

fn validate_relay_path_and_query(raw_path_and_query: &str) -> Result<String, TransportError> {
    validate_no_unsafe_url_chars(raw_path_and_query, "中继路径")?;
    if !raw_path_and_query.starts_with('/') {
        return Err(TransportError::DialFailed(format!(
            "中继路径必须以 / 开头: {raw_path_and_query}"
        )));
    }
    if raw_path_and_query.starts_with("//") {
        return Err(TransportError::DialFailed(format!(
            "禁止协议相对 URL (//...) 作为中继地址: {raw_path_and_query}"
        )));
    }

    let (path_part, query_part) = match raw_path_and_query.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_path_and_query, None),
    };

    if path_part.contains("//")
        || path_part.contains("..")
        || has_forbidden_percent_escape(path_part)
    {
        return Err(TransportError::DialFailed(format!(
            "中继路径包含非法路径穿越或编码字符: {path_part}"
        )));
    }
    for seg in path_part.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." {
            return Err(TransportError::DialFailed(format!(
                "中继路径禁止包含相对目录穿越段: {path_part}"
            )));
        }
    }

    let allowed_prefix = path_part == "/api/v1/relay/tunnel"
        || path_part.starts_with("/api/v1/relay/tunnel/")
        || path_part == "/ws/relay"
        || path_part.starts_with("/ws/relay/");
    if !allowed_prefix {
        return Err(TransportError::DialFailed(format!(
            "中继路径必须以 /api/v1/relay/tunnel 或 /ws/relay 开头，拒绝: {path_part}"
        )));
    }

    match query_part {
        Some(q) => Ok(format!("{path_part}?{q}")),
        None => Ok(path_part.to_string()),
    }
}

fn parse_allowed_ws_origins(allowed_relay_origins: &[String]) -> Vec<TrustedOrigin> {
    let mut origins = Vec::new();
    for raw in allowed_relay_origins {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_trusted_origin(trimmed, true) {
            Ok(origin) => origins.push(origin),
            Err(err) => {
                tracing::warn!(
                    origin = trimmed,
                    error = %err,
                    "Ignoring invalid entry in allowed_relay_origins"
                );
            }
        }
    }
    origins
}

/// Resolves a relative relay path (e.g. `"/api/v1/relay/tunnel"` or `"/ws/relay"`) strictly
/// against `trusted_server_url`, or verifies an absolute `ws://` / `wss://` relay URL against
/// `trusted_server_url` and `allowed_relay_origins` BEFORE any outbound socket dial (N10).
///
/// Security guarantees:
/// - Relative paths (`/...`): rejects `//...` protocol-relative URLs, path traversal (`..` and
///   encoded `%2e`/`%2f`/`%5c`/`%00`), requires `/api/v1/relay/tunnel` or `/ws/relay`, and
///   resolves strictly against `trusted_server_url` (`https://` -> `wss://`, `http://` -> `ws://`).
/// - Absolute `ws://` / `wss://` URLs: requires path starting with `/api/v1/relay/tunnel` or
///   `/ws/relay`, rejects userinfo (`@`), backslashes, fragments, traversal, and blocked proxy
///   TUN IPs, and STRICTLY requires `(host, effective_port)` AND scheme security (never
///   downgrading `https://` / `wss://` to cleartext `ws://`) to match EITHER `trusted_server_url`
///   OR an entry in `allowed_relay_origins`.
pub fn resolve_and_verify_trusted_relay_url(
    raw_relay_url: &str,
    trusted_server_url: &str,
    allowed_relay_origins: &[String],
) -> Result<String, TransportError> {
    let trimmed = raw_relay_url.trim();
    if trimmed.is_empty() {
        return Err(TransportError::DialFailed(
            "中转地址 relay_url 不能为空".to_string(),
        ));
    }
    validate_no_unsafe_url_chars(trimmed, "中转地址 relay_url")?;

    let server_origin = parse_trusted_origin(trusted_server_url, false)?;

    // 1. Relative relay path: strictly resolve against `trusted_server_url`.
    if trimmed.starts_with('/') {
        let validated_path = validate_relay_path_and_query(trimmed)?;
        let (ws_scheme, default_port) = if server_origin.is_secure {
            ("wss", 443u16)
        } else {
            ("ws", 80u16)
        };
        let authority = server_origin.format_authority(default_port);
        return Ok(format!(
            "{ws_scheme}://{authority}{}{validated_path}",
            server_origin.base_path
        ));
    }

    // 2. Absolute WebSocket URL (`ws://` or `wss://`): strictly enforce path + origin + TLS floor.
    let (scheme_raw, rest) = trimmed.split_once("://").ok_or_else(|| {
        TransportError::DialFailed(format!(
            "中继地址必须为相对路径或绝对 ws:// / wss:// URL: {trimmed}"
        ))
    })?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let (cand_is_secure, default_port) = match scheme.as_str() {
        "wss" => (true, 443u16),
        "ws" => (false, 80u16),
        _ => {
            return Err(TransportError::DialFailed(format!(
                "不支持的中继协议方案 ({scheme_raw})，仅允许 ws:// 或 wss://"
            )));
        }
    };

    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => rest.split_at(idx),
        None => {
            return Err(TransportError::DialFailed(format!(
                "中继 URL 缺少有效路径 (/api/v1/relay/tunnel 或 /ws/relay): {trimmed}"
            )));
        }
    };
    let (cand_host, cand_is_ipv6, cand_port) =
        parse_authority_host_and_port(authority, default_port)?;
    let validated_path = validate_relay_path_and_query(path_and_query)?;

    let mut trusted_origins = Vec::with_capacity(1 + allowed_relay_origins.len());
    trusted_origins.push(server_origin);
    trusted_origins.extend(parse_allowed_ws_origins(allowed_relay_origins));

    let mut host_port_matched_but_downgraded = false;
    let mut origin_allowed = false;
    for origin in &trusted_origins {
        if origin.host == cand_host && origin.port == cand_port {
            if origin.is_secure && !cand_is_secure {
                host_port_matched_but_downgraded = true;
            } else {
                origin_allowed = true;
                break;
            }
        }
    }

    if !origin_allowed {
        if host_port_matched_but_downgraded {
            return Err(TransportError::DialFailed(format!(
                "安全拦截：拒绝将受信任 HTTPS/WSS 中继源降级为明文 ws:// ({trimmed})"
            )));
        }
        return Err(TransportError::DialFailed(format!(
            "安全拦截：中继端点源 ({cand_host}:{cand_port}) 未在受信任服务器或 allowed_relay_origins 白名单内，拒绝拨号"
        )));
    }

    let canonical_origin = TrustedOrigin {
        host: cand_host,
        is_ipv6: cand_is_ipv6,
        port: cand_port,
        is_secure: cand_is_secure,
        base_path: String::new(),
    };
    let canonical_authority = canonical_origin.format_authority(default_port);
    Ok(format!("{scheme}://{canonical_authority}{validated_path}"))
}

/// UTF-8 char-boundary-safe case-insensitive ASCII prefix stripping (N14).
fn strip_ascii_prefix_ignore_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let head = input.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        input.get(prefix.len()..)
    } else {
        None
    }
}

/// Controller-side relay URL resolver and origin verifier used by [`ControlClientRelayTicketProvider`],
/// [`P2pRelayTransport`], and [`crate::engine::LinkPulseEngine`].
///
/// - Relative paths (`/...`) and absolute `ws://` / `wss://` URLs are delegated strictly to
///   [`resolve_and_verify_trusted_relay_url`].
/// - Authenticated `lprelay://host:port` endpoints are accepted ONLY when explicitly allowlisted
///   in `allowed_relay_origins` (`lprelay://host:port`) OR when `trusted_server_url` is a
///   non-TLS loopback `http://` server on the exact same canonical loopback host.
pub fn resolve_and_verify_controller_relay_url(
    raw_relay_url: &str,
    trusted_server_url: &str,
    allowed_relay_origins: &[String],
) -> Result<String, TransportError> {
    let trimmed = raw_relay_url.trim();
    if trimmed.is_empty() {
        return Err(TransportError::DialFailed(
            "中转地址 relay_url 不能为空".to_string(),
        ));
    }
    validate_no_unsafe_url_chars(trimmed, "中转地址 relay_url")?;

    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "lprelay://") {
        let server_origin = parse_trusted_origin(trusted_server_url, false)?;
        let (cand_host, cand_is_ipv6, cand_port) = parse_lprelay_authority(rest)?;

        let explicitly_allowlisted = allowed_relay_origins.iter().any(|entry| {
            let e = entry.trim();
            if let Some(allow_rest) = strip_ascii_prefix_ignore_case(e, "lprelay://") {
                if let Ok((allow_host, _, allow_port)) = parse_lprelay_authority(allow_rest) {
                    return allow_host == cand_host && allow_port == cand_port;
                }
            }
            false
        });

        let same_loopback_http_dev = !server_origin.is_secure
            && server_origin.is_loopback_host()
            && server_origin.host == cand_host;

        if !explicitly_allowlisted && !same_loopback_http_dev {
            return Err(TransportError::DialFailed(format!(
                "安全拦截：lprelay:// 中继端点 ({cand_host}:{cand_port}) 未在受信任源或 allowed_relay_origins 白名单内，拒绝拨号"
            )));
        }

        let host_fmt = if cand_is_ipv6 {
            format!("[{cand_host}]")
        } else {
            cand_host
        };
        return Ok(format!("lprelay://{host_fmt}:{cand_port}"));
    }

    resolve_and_verify_trusted_relay_url(trimmed, trusted_server_url, allowed_relay_origins)
}

fn parse_lprelay_authority(rest: &str) -> Result<(String, bool, u16), TransportError> {
    if rest.contains(['/', '?', '#']) {
        return Err(TransportError::DialFailed(format!(
            "lprelay:// 地址不应包含路径或查询参数: lprelay://{rest}"
        )));
    }
    if rest.contains('@') {
        return Err(TransportError::DialFailed(
            "lprelay:// 地址禁止包含 userinfo (@)".to_string(),
        ));
    }
    let (host_raw, port) = parse_host_port_authority(rest)?;
    let (canonical_host, is_ipv6) = if host_raw.contains(':') {
        canonicalize_url_host(&format!("[{host_raw}]"))?
    } else {
        canonicalize_url_host(&host_raw)?
    };
    Ok((canonical_host, is_ipv6, port))
}

fn verify_controller_relay_url_against_allowlist_only(
    raw_relay_url: &str,
    allowed_relay_origins: &[String],
) -> Result<String, TransportError> {
    let trimmed = raw_relay_url.trim();
    if trimmed.is_empty() {
        return Err(TransportError::DialFailed(
            "中转地址 relay_url 不能为空".to_string(),
        ));
    }
    validate_no_unsafe_url_chars(trimmed, "中转地址 relay_url")?;
    if trimmed.starts_with('/') {
        return Err(TransportError::DialFailed(
            "相对中继路径缺少受信任控制服务器地址 (trusted_server_url)，拒绝拨号".to_string(),
        ));
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "lprelay://") {
        let (cand_host, cand_is_ipv6, cand_port) = parse_lprelay_authority(rest)?;
        let matched = allowed_relay_origins.iter().any(|entry| {
            let e = entry.trim();
            if let Some(allow_rest) = strip_ascii_prefix_ignore_case(e, "lprelay://") {
                if let Ok((allow_host, _, allow_port)) = parse_lprelay_authority(allow_rest) {
                    return allow_host == cand_host && allow_port == cand_port;
                }
            }
            false
        });
        if !matched {
            return Err(TransportError::DialFailed(format!(
                "安全拦截：lprelay:// 中继端点 ({cand_host}:{cand_port}) 未在 allowed_relay_origins 白名单内"
            )));
        }
        let host_fmt = if cand_is_ipv6 {
            format!("[{cand_host}]")
        } else {
            cand_host
        };
        return Ok(format!("lprelay://{host_fmt}:{cand_port}"));
    }

    let (scheme_raw, rest) = trimmed.split_once("://").ok_or_else(|| {
        TransportError::DialFailed(format!("中继地址缺少有效协议方案: {trimmed}"))
    })?;
    let scheme = scheme_raw.to_ascii_lowercase();
    let (cand_is_secure, default_port) = match scheme.as_str() {
        "wss" => (true, 443u16),
        "ws" => (false, 80u16),
        _ => {
            return Err(TransportError::DialFailed(format!(
                "不支持的中继协议方案 ({scheme_raw})"
            )));
        }
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => rest.split_at(idx),
        None => {
            return Err(TransportError::DialFailed(format!(
                "中继 URL 缺少有效路径 (/api/v1/relay/tunnel 或 /ws/relay): {trimmed}"
            )));
        }
    };
    let (cand_host, cand_is_ipv6, cand_port) =
        parse_authority_host_and_port(authority, default_port)?;
    let validated_path = validate_relay_path_and_query(path_and_query)?;
    let origins = parse_allowed_ws_origins(allowed_relay_origins);
    let mut matched = false;
    let mut downgraded = false;
    for origin in &origins {
        if origin.host == cand_host && origin.port == cand_port {
            if origin.is_secure && !cand_is_secure {
                downgraded = true;
            } else {
                matched = true;
                break;
            }
        }
    }
    if !matched {
        if downgraded {
            return Err(TransportError::DialFailed(format!(
                "安全拦截：拒绝将受信任 HTTPS/WSS 中继白名单源降级为明文 ws:// ({trimmed})"
            )));
        }
        return Err(TransportError::DialFailed(format!(
            "安全拦截：中继端点源 ({cand_host}:{cand_port}) 未在 allowed_relay_origins 白名单内"
        )));
    }
    let canonical_origin = TrustedOrigin {
        host: cand_host,
        is_ipv6: cand_is_ipv6,
        port: cand_port,
        is_secure: cand_is_secure,
        base_path: String::new(),
    };
    Ok(format!(
        "{scheme}://{}{validated_path}",
        canonical_origin.format_authority(default_port)
    ))
}

/// Resolves a potentially relative relay path (e.g. `/api/v1/relay/tunnel`) against the Control
/// Server HTTP(S) base URL into an explicit `ws://` / `wss://` endpoint while leaving full
/// `lprelay://` / `ws://` / `wss://` URLs untouched.
///
/// For full origin pinning and anti-downgrade validation before dialing, callers SHOULD use
/// [`resolve_and_verify_trusted_relay_url`].
pub fn resolve_relay_url_against_control_base(
    raw_relay_url: &str,
    control_base_url: &str,
) -> Result<String, TransportError> {
    let trimmed = raw_relay_url.trim();
    if trimmed.is_empty() {
        return Err(TransportError::DialFailed(
            "中转地址 relay_url 不能为空".to_string(),
        ));
    }
    if trimmed.starts_with('/') {
        return resolve_and_verify_trusted_relay_url(trimmed, control_base_url, &[]);
    }
    Ok(trimmed.to_string())
}

/// Parses mandatory `LP-RELAY-V1` authentication headers from an incoming WebSocket relay upgrade
/// request so WebSocket relay servers validate the exact same ticket/SPKI bindings as `lprelay://`.
pub fn parse_ws_relay_headers(headers: &HeaderMap) -> Result<ParsedLpRelayHandshake, TransportError> {
    let get_hdr = |name: &str| -> Result<&str, TransportError> {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TransportError::DialFailed(format!("缺少必需的 WebSocket 中继鉴权头: {name}"))
            })
    };

    let proto = get_hdr("x-linkpulse-protocol")?;
    if proto != LP_RELAY_HANDSHAKE_PREFIX {
        return Err(TransportError::DialFailed(format!(
            "不支持的 WebSocket 中继握手协议: {proto}"
        )));
    }
    let token = if let Ok(auth) = get_hdr("authorization") {
        auth.strip_prefix("Bearer ")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                TransportError::DialFailed("WebSocket 中继缺少 Bearer 票据令牌".to_string())
            })?
    } else {
        get_hdr("x-linkpulse-relay-ticket")?
    };
    let ticket_id = Uuid::parse_str(get_hdr("x-linkpulse-ticket-id")?)
        .map_err(|err| TransportError::DialFailed(format!("无效的 ticket_id 头: {err}")))?;
    let session_id = Uuid::parse_str(get_hdr("x-linkpulse-session-id")?)
        .map_err(|err| TransportError::DialFailed(format!("无效的 session_id 头: {err}")))?;
    if ticket_id.is_nil() || session_id.is_nil() {
        return Err(TransportError::DialFailed(
            "WebSocket 中继头中的 ticket_id / session_id 不能为全零 UUID".to_string(),
        ));
    }
    let target_device_id = get_hdr("x-linkpulse-target-device-id")?.to_string();
    let raw_spki = get_hdr("x-linkpulse-controller-spki")
        .or_else(|_| get_hdr("x-linkpulse-controller-spki-sha256"))?;
    let controller_spki_sha256 = normalize_spki_sha256(raw_spki)
        .map_err(|err| TransportError::DialFailed(format!("无效的控制器 SPKI 头: {err}")))?;

    Ok(ParsedLpRelayHandshake {
        ticket_id,
        session_id,
        target_device_id,
        controller_spki_sha256,
        token: token.to_string(),
    })
}

/// Authenticated server-side `lprelay://` TCP relay endpoint enforcing mandatory `LP-RELAY-V1`
/// ticket handshake verification via [`RelayTicketVerifier`] BEFORE connecting to the upstream
/// host `:48191` bus or forwarding a single byte, and enforcing `min(ticket.expires_at, grant_expires_at)`
/// as a live hard deadline on every active bridged connection.
pub struct AuthenticatedRelayEndpoint {
    addr: SocketAddr,
    verified_handshakes: Arc<AtomicUsize>,
    rejected_handshakes: Arc<AtomicUsize>,
    bridged_bytes: Arc<AtomicU64>,
    active_connections: Arc<AtomicUsize>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for AuthenticatedRelayEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticatedRelayEndpoint")
            .field("addr", &self.addr)
            .field("verified_handshakes", &self.verified_handshakes())
            .field("rejected_handshakes", &self.rejected_handshakes())
            .field("bridged_bytes", &self.bridged_bytes())
            .field("active_connections", &self.active_connections())
            .finish()
    }
}

impl AuthenticatedRelayEndpoint {
    /// Starts an authenticated `lprelay://` TCP endpoint bound to `bind_addr` forwarding verified
    /// opaque TLS 1.3 + HTTP/2 mTLS business-bus streams to `target_bus_addr`.
    pub async fn start(
        bind_addr: SocketAddr,
        target_bus_addr: SocketAddr,
        verifier: Arc<dyn RelayTicketVerifier>,
    ) -> Result<Self, TransportError> {
        let listener = TcpListener::bind(bind_addr).await.map_err(|err| {
            TransportError::DialFailed(format!("绑定鉴权中继端点失败 ({bind_addr}): {err}"))
        })?;
        let addr = listener
            .local_addr()
            .map_err(|err| TransportError::DialFailed(format!("读取鉴权中继监听地址失败: {err}")))?;

        let verified_handshakes = Arc::new(AtomicUsize::new(0));
        let rejected_handshakes = Arc::new(AtomicUsize::new(0));
        let bridged_bytes = Arc::new(AtomicU64::new(0));
        let active_connections = Arc::new(AtomicUsize::new(0));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let verified_loop = Arc::clone(&verified_handshakes);
        let rejected_loop = Arc::clone(&rejected_handshakes);
        let bridged_loop = Arc::clone(&bridged_bytes);
        let active_loop = Arc::clone(&active_connections);
        let shutdown_tx_loop = shutdown_tx.clone();
        let admission = ConnectionAdmissionLimiter::new(
            RELAY_MAX_GLOBAL_CONNECTIONS,
            RELAY_MAX_PER_IP_CONNECTIONS,
        );

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => {
                        drop(listener);
                        break;
                    }
                    accepted = listener.accept() => {
                        let Ok((downstream, peer_addr)) = accepted else {
                            continue;
                        };
                        let Some(admission_guard) = admission.try_acquire(peer_addr.ip()) else {
                            rejected_loop.fetch_add(1, Ordering::AcqRel);
                            tracing::warn!(%peer_addr, "AuthenticatedRelayEndpoint connection rejected by global/per-IP admission limit");
                            drop(downstream);
                            continue;
                        };
                        let _ = downstream.set_nodelay(true);
                        let verifier_conn = Arc::clone(&verifier);
                        let verified_conn = Arc::clone(&verified_loop);
                        let rejected_conn = Arc::clone(&rejected_loop);
                        let bridged_conn = Arc::clone(&bridged_loop);
                        let active_conn = Arc::clone(&active_loop);
                        let conn_shutdown = shutdown_tx_loop.subscribe();

                        tokio::spawn(async move {
                            let _admission_guard = admission_guard;
                            handle_authenticated_relay_client(
                                downstream,
                                target_bus_addr,
                                verifier_conn,
                                verified_conn,
                                rejected_conn,
                                bridged_conn,
                                active_conn,
                                conn_shutdown,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            verified_handshakes,
            rejected_handshakes,
            bridged_bytes,
            active_connections,
            shutdown_tx,
            accept_task: Mutex::new(Some(accept_task)),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn relay_url(&self) -> String {
        format!("lprelay://{}", self.addr)
    }

    pub fn verified_handshakes(&self) -> usize {
        self.verified_handshakes.load(Ordering::Acquire)
    }

    pub fn rejected_handshakes(&self) -> usize {
        self.rejected_handshakes.load(Ordering::Acquire)
    }

    pub fn bridged_bytes(&self) -> u64 {
        self.bridged_bytes.load(Ordering::Acquire)
    }

    pub fn active_connections(&self) -> usize {
        self.active_connections.load(Ordering::Acquire)
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.accept_task.lock() {
            if let Some(task) = guard.take() {
                task.abort();
            }
        }
    }
}

impl Drop for AuthenticatedRelayEndpoint {
    fn drop(&mut self) {
        self.shutdown();
    }
}

async fn handle_authenticated_relay_client(
    mut downstream: TcpStream,
    target_bus_addr: SocketAddr,
    verifier: Arc<dyn RelayTicketVerifier>,
    verified_handshakes: Arc<AtomicUsize>,
    rejected_handshakes: Arc<AtomicUsize>,
    bridged_bytes: Arc<AtomicU64>,
    active_connections: Arc<AtomicUsize>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // Read the mandatory `LP-RELAY-V1 ...` preamble line with fail-fast prefix validation so raw
    // unauthenticated TCP / TLS ClientHello bytes are rejected on the first read without ever
    // dialing upstream or bridging a single byte.
    let expected_prefix = format!("{LP_RELAY_HANDSHAKE_PREFIX} ");
    let prefix_bytes = expected_prefix.as_bytes();
    let mut raw = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    let preamble_result = tokio::select! {
        biased;
        _ = wait_watch_true(&mut shutdown_rx) => return,
        res = tokio::time::timeout(DEFAULT_RELAY_HANDSHAKE_TIMEOUT, async {
            loop {
                let n = downstream.read(&mut chunk).await?;
                if n == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "empty_handshake",
                    ));
                }
                raw.extend_from_slice(&chunk[..n]);
                let check_len = raw.len().min(prefix_bytes.len());
                if raw[..check_len] != prefix_bytes[..check_len] {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unauthenticated_preamble",
                    ));
                }
                if let Some(nl_pos) = raw.iter().position(|&b| b == b'\n') {
                    let line_bytes = raw[..=nl_pos].to_vec();
                    let leftover = raw[nl_pos + 1..].to_vec();
                    return Ok((line_bytes, leftover));
                }
                if raw.len() > MAX_LPRELAY_HANDSHAKE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "handshake_too_large",
                    ));
                }
            }
        }) => res,
    };

    let (line_bytes, leftover) = match preamble_result {
        Ok(Ok(pair)) => pair,
        _ => {
            rejected_handshakes.fetch_add(1, Ordering::AcqRel);
            let _ = downstream.write_all(b"ERR unauthenticated_preamble\n").await;
            let _ = downstream.shutdown().await;
            return;
        }
    };

    let Ok(line_str) = std::str::from_utf8(&line_bytes) else {
        rejected_handshakes.fetch_add(1, Ordering::AcqRel);
        let _ = downstream.write_all(b"ERR invalid_utf8_handshake\n").await;
        let _ = downstream.shutdown().await;
        return;
    };

    let Ok(parsed) = parse_lprelay_handshake(line_str) else {
        rejected_handshakes.fetch_add(1, Ordering::AcqRel);
        let _ = downstream.write_all(b"ERR invalid_handshake\n").await;
        let _ = downstream.shutdown().await;
        return;
    };

    let verified = match verifier.verify_handshake(&parsed).await {
        Ok(v) => v,
        Err(_) => {
            rejected_handshakes.fetch_add(1, Ordering::AcqRel);
            let _ = downstream.write_all(b"ERR unauthorized_ticket\n").await;
            let _ = downstream.shutdown().await;
            return;
        }
    };

    let Ok(remaining) = deadline_remaining(verified.effective_expires_at) else {
        rejected_handshakes.fetch_add(1, Ordering::AcqRel);
        let _ = downstream.write_all(b"ERR ticket_or_grant_expired\n").await;
        let _ = downstream.shutdown().await;
        return;
    };

    let mut upstream = match tokio::time::timeout(
        DEFAULT_RELAY_DIAL_TIMEOUT.min(remaining),
        TcpStream::connect(target_bus_addr),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        _ => {
            let _ = downstream.write_all(b"ERR upstream_unreachable\n").await;
            let _ = downstream.shutdown().await;
            return;
        }
    };
    let _ = upstream.set_nodelay(true);

    if downstream.write_all(b"OK\n").await.is_err() || downstream.flush().await.is_err() {
        return;
    }

    verified_handshakes.fetch_add(1, Ordering::AcqRel);
    active_connections.fetch_add(1, Ordering::AcqRel);
    struct EndpointActiveGuard(Arc<AtomicUsize>);
    impl Drop for EndpointActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }
    let _active_guard = EndpointActiveGuard(active_connections);

    if !leftover.is_empty() {
        if upstream.write_all(&leftover).await.is_err() {
            return;
        }
        bridged_bytes.fetch_add(leftover.len() as u64, Ordering::Relaxed);
    }

    let Ok(remaining_after_ok) = deadline_remaining(verified.effective_expires_at) else {
        let _ = downstream.shutdown().await;
        let _ = upstream.shutdown().await;
        return;
    };

    let (down_r, down_w) = downstream.split();
    let (up_r, up_w) = upstream.split();
    let c2u = copy_half_with_counter(down_r, up_w, &bridged_bytes);
    let u2c = copy_half_with_counter(up_r, down_w, &bridged_bytes);

    tokio::select! {
        biased;
        _ = wait_watch_true(&mut shutdown_rx) => {}
        _ = tokio::time::sleep(remaining_after_ok) => {}
        _ = async { tokio::try_join!(c2u, u2c) } => {}
    }
}

/// Snapshot of runtime statistics for a [`RelayBusBridge`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayBridgeStats {
    pub local_addr: SocketAddr,
    pub closed: bool,
    pub expired: bool,
    pub effective_expires_at: DateTime<Utc>,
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
    effective_expires_at: DateTime<Utc>,
    inner: Arc<RelayBridgeInner>,
}

impl fmt::Debug for RelayBridgeMetrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayBridgeMetrics")
            .field("local_addr", &self.local_addr)
            .field("closed", &self.is_closed())
            .field("expired", &self.is_expired())
            .field("effective_expires_at", &self.effective_expires_at)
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

    pub fn is_expired(&self) -> bool {
        self.inner.expired.load(Ordering::Acquire)
    }

    pub fn effective_expires_at(&self) -> DateTime<Utc> {
        self.effective_expires_at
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
            expired: self.is_expired(),
            effective_expires_at: self.effective_expires_at,
            total_connections: self.total_connections(),
            active_connections: self.active_connections(),
            bytes_client_to_upstream: self.bytes_client_to_upstream(),
            bytes_upstream_to_client: self.bytes_upstream_to_client(),
        }
    }
}

struct RelayBridgeInner {
    closed: AtomicBool,
    expired: AtomicBool,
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

    fn mark_expired_and_shutdown(&self) {
        self.expired.store(true, Ordering::Release);
        self.closed.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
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
    effective_expires_at: DateTime<Utc>,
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

    pub fn effective_expires_at(&self) -> DateTime<Utc> {
        self.effective_expires_at
    }

    pub fn is_closed(&self) -> bool {
        self.inner.closed.load(Ordering::Acquire)
    }

    pub fn is_expired(&self) -> bool {
        self.inner.expired.load(Ordering::Acquire)
    }

    pub fn metrics(&self) -> RelayBridgeMetrics {
        RelayBridgeMetrics {
            local_addr: self.bridge_addr,
            effective_expires_at: self.effective_expires_at,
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
            .field("effective_expires_at", &self.effective_expires_at)
            .field("closed", &self.is_closed())
            .field("expired", &self.is_expired())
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
/// bus across an authenticated relay tunnel (`lprelay://` with `LP-RELAY-V1` preamble or
/// authenticated `ws://` / `wss://`).
///
/// The bridge **never** terminates TLS or strips client/server certificates; it forwards raw
/// encrypted TLS 1.3 + ALPN `h2` + SPKI mTLS octets end-to-end between [`crate::foundation::BusClient`]
/// and [`crate::foundation::BusServer`], and enforces `min(ticket.expires_at, grant_expires_at)`
/// as a live hard deadline on both the accept loop and every active forwarding task.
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
    /// Starts a local loopback `:48191` business-bus bridge bound to `127.0.0.1:0` enforcing the
    /// ticket's `expires_at` deadline and mandatory `LP-RELAY-V1` authentication.
    pub async fn start(
        endpoint: RelayEndpoint,
        ticket: RelayTicket,
        expected_server_spki: Option<String>,
        dial_timeout: Duration,
    ) -> Result<Self, TransportError> {
        Self::start_with_options(
            endpoint,
            ticket,
            expected_server_spki,
            None,
            None,
            dial_timeout,
        )
        .await
    }

    /// Starts a local loopback `:48191` business-bus bridge with an optional associated session
    /// grant deadline (`min(ticket.expires_at, grant_expires_at)`) and optional
    /// [`RelayTicketVerifier`] invoked fail-closed before binding or bridging a single byte.
    pub async fn start_with_options(
        endpoint: RelayEndpoint,
        ticket: RelayTicket,
        expected_server_spki: Option<String>,
        grant_expires_at: Option<DateTime<Utc>>,
        ticket_verifier: Option<Arc<dyn RelayTicketVerifier>>,
        dial_timeout: Duration,
    ) -> Result<Self, TransportError> {
        // Validate handshake syntax and ticket/grant deadline fail-closed BEFORE binding.
        let handshake_line = format_lprelay_handshake(&ticket)?;
        let parsed_handshake = parse_lprelay_handshake(&handshake_line)?;

        let mut effective_expires_at =
            compute_effective_relay_deadline(ticket.expires_at, grant_expires_at);
        if let Some(ref verifier) = ticket_verifier {
            let verified = verifier.verify_handshake(&parsed_handshake).await?;
            effective_expires_at = effective_expires_at.min(verified.effective_expires_at);
        }
        let initial_remaining = deadline_remaining(effective_expires_at)?;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|err| TransportError::DialFailed(format!("绑定本地中继桥端口失败: {err}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| TransportError::DialFailed(format!("读取中继桥监听地址失败: {err}")))?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let inner = Arc::new(RelayBridgeInner {
            closed: AtomicBool::new(false),
            expired: AtomicBool::new(false),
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
        let verifier_loop = ticket_verifier.clone();
        let timeout = if dial_timeout.is_zero() {
            DEFAULT_RELAY_DIAL_TIMEOUT
        } else {
            dial_timeout
        };

        let admission = ConnectionAdmissionLimiter::new(
            RELAY_MAX_GLOBAL_CONNECTIONS,
            RELAY_MAX_PER_IP_CONNECTIONS,
        );
        let accept_task = tokio::spawn(async move {
            let deadline_sleep = tokio::time::sleep(initial_remaining);
            tokio::pin!(deadline_sleep);
            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => {
                        drop(listener);
                        break;
                    }
                    _ = &mut deadline_sleep => {
                        inner_loop.mark_expired_and_shutdown();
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
                        if inner_loop.closed.load(Ordering::Acquire)
                            || Utc::now() >= effective_expires_at
                        {
                            drop(local_stream);
                            inner_loop.mark_expired_and_shutdown();
                            drop(listener);
                            break;
                        }
                        let Some(admission_guard) = admission.try_acquire(peer_addr.ip()) else {
                            tracing::warn!(%peer_addr, "RelayBusBridge connection rejected by global/per-IP admission limit");
                            drop(local_stream);
                            continue;
                        };
                        let _ = local_stream.set_nodelay(true);
                        let inner_conn = Arc::clone(&inner_loop);
                        let endpoint_conn = endpoint_loop.clone();
                        let ticket_conn = ticket_loop.clone();
                        let verifier_conn = verifier_loop.clone();
                        let conn_shutdown = inner_loop.shutdown_tx.subscribe();
                        let task = tokio::spawn(async move {
                            let _admission_guard = admission_guard;
                            let _guard = ActiveConnectionGuard::new(Arc::clone(&inner_conn));
                            if let Err(err) = relay_connection(
                                local_stream,
                                endpoint_conn,
                                ticket_conn,
                                effective_expires_at,
                                verifier_conn,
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
            effective_expires_at,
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

    pub fn effective_expires_at(&self) -> DateTime<Utc> {
        self.lease
            .as_ref()
            .expect("RelayBusBridge lease present")
            .effective_expires_at()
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
    mut effective_expires_at: DateTime<Utc>,
    ticket_verifier: Option<Arc<dyn RelayTicketVerifier>>,
    dial_timeout: Duration,
    inner: Arc<RelayBridgeInner>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), TransportError> {
    let handshake = format_lprelay_handshake(&ticket)?;
    if let Some(ref verifier) = ticket_verifier {
        let parsed = parse_lprelay_handshake(&handshake)?;
        let verified = verifier.verify_handshake(&parsed).await?;
        effective_expires_at = effective_expires_at.min(verified.effective_expires_at);
    }

    let remaining_before_dial = deadline_remaining(effective_expires_at)?;
    let effective_dial_timeout = dial_timeout.min(remaining_before_dial);

    match endpoint {
        RelayEndpoint::TicketTcp { host, port } => {
            let mut upstream =
                connect_tcp_cancellable(&host, port, effective_dial_timeout, &mut shutdown_rx)
                    .await?;
            let remaining_for_hs = deadline_remaining(effective_expires_at)?;
            let hs_timeout = dial_timeout.min(remaining_for_hs);
            tokio::select! {
                biased;
                _ = wait_watch_true(&mut shutdown_rx) => {
                    return Ok(());
                }
                res = tokio::time::timeout(hs_timeout, async {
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
                                "LP-RELAY-V1 票据握手失败: {err}"
                            )));
                        }
                        Err(_) => {
                            return Err(TransportError::DialFailed(
                                "LP-RELAY-V1 票据握手超时".to_string(),
                            ));
                        }
                    }
                }
            }
            pump_tcp_bidirectional(
                &mut local,
                &mut upstream,
                &inner,
                effective_expires_at,
                &mut shutdown_rx,
            )
            .await
        }
        RelayEndpoint::WebSocket { url } => {
            let ws_req = build_ws_relay_client_request(&url, &ticket, RelayPeerRole::Controller)?;

            let ws_stream = tokio::select! {
                biased;
                _ = wait_watch_true(&mut shutdown_rx) => return Ok(()),
                res = tokio::time::timeout(effective_dial_timeout, tokio_tungstenite::connect_async(ws_req)) => {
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

            let remaining = deadline_remaining(effective_expires_at)?;
            let deadline_sleep = tokio::time::sleep(remaining);
            tokio::pin!(deadline_sleep);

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
                    _ = &mut deadline_sleep => {
                        inner.mark_expired_and_shutdown();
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

/// Host-side RAII relay tunnel joining a Control Server WebSocket relay endpoint
/// (`/api/v1/relay/tunnel` with `x-linkpulse-relay-role: host`) and forwarding opaque encrypted
/// TLS 1.3 + HTTP/2 mTLS frames directly to the host's local `:48191` [`crate::foundation::BusServer`]
/// without terminating TLS, bounded by `min(ticket.expires_at, grant_expires_at)`.
pub struct RelayHostTunnel {
    ticket_id: Uuid,
    effective_expires_at: DateTime<Utc>,
    closed: Arc<AtomicBool>,
    shutdown_tx: watch::Sender<bool>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for RelayHostTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayHostTunnel")
            .field("ticket_id", &self.ticket_id)
            .field("effective_expires_at", &self.effective_expires_at)
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl RelayHostTunnel {
    pub async fn connect(
        ticket: RelayTicket,
        local_bus_addr: SocketAddr,
        grant_expires_at: Option<DateTime<Utc>>,
        dial_timeout: Duration,
    ) -> Result<Self, TransportError> {
        let _ = format_lprelay_handshake(&ticket)?;
        let effective_expires_at =
            compute_effective_relay_deadline(ticket.expires_at, grant_expires_at);
        let remaining = deadline_remaining(effective_expires_at)?;
        let timeout = if dial_timeout.is_zero() {
            DEFAULT_RELAY_DIAL_TIMEOUT
        } else {
            dial_timeout
        }
        .min(remaining);

        let RelayEndpoint::WebSocket { url } = RelayEndpoint::parse(&ticket.relay_url)? else {
            return Err(TransportError::DialFailed(
                "RelayHostTunnel 仅支持鉴权 WebSocket 中继端点 (ws:// / wss://)".to_string(),
            ));
        };
        let ws_req = build_ws_relay_client_request(&url, &ticket, RelayPeerRole::Host)?;

        let (ws_stream, _) = tokio::time::timeout(timeout, tokio_tungstenite::connect_async(ws_req))
            .await
            .map_err(|_| TransportError::DialFailed("主机连接 WebSocket 业务中继超时".to_string()))?
            .map_err(|err| {
                TransportError::DialFailed(format!("主机连接 WebSocket 业务中继失败: {err}"))
            })?;

        let local_tcp = tokio::time::timeout(timeout, TcpStream::connect(local_bus_addr))
            .await
            .map_err(|_| TransportError::DialFailed("主机连接本地 :48191 总线超时".to_string()))?
            .map_err(|err| {
                TransportError::DialFailed(format!("主机连接本地 :48191 总线失败: {err}"))
            })?;
        let _ = local_tcp.set_nodelay(true);

        let closed = Arc::new(AtomicBool::new(false));
        let closed_loop = Arc::clone(&closed);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            let Ok(rem) = deadline_remaining(effective_expires_at) else {
                closed_loop.store(true, Ordering::Release);
                return;
            };
            let deadline_sleep = tokio::time::sleep(rem);
            tokio::pin!(deadline_sleep);

            let (mut ws_sink, mut ws_source) = ws_stream.split();
            let (mut tcp_read, mut tcp_write) = local_tcp.into_split();
            let mut buf = vec![0u8; WS_CHUNK_SIZE];

            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => {
                        let _ = ws_sink.send(WsMessage::Close(None)).await;
                        break;
                    }
                    _ = &mut deadline_sleep => {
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
                                if tcp_write.write_all(&data).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(WsMessage::Ping(payload))) => {
                                let _ = ws_sink.send(WsMessage::Pong(payload)).await;
                            }
                            Some(Ok(WsMessage::Pong(_))) => {}
                            Some(Ok(WsMessage::Close(_))) | None | Some(Ok(_)) | Some(Err(_)) => break,
                        }
                    }
                }
            }
            closed_loop.store(true, Ordering::Release);
        });

        Ok(Self {
            ticket_id: ticket.ticket_id,
            effective_expires_at,
            closed,
            shutdown_tx,
            task: Mutex::new(Some(task)),
        })
    }

    pub fn ticket_id(&self) -> Uuid {
        self.ticket_id
    }

    pub fn effective_expires_at(&self) -> DateTime<Utc> {
        self.effective_expires_at
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut guard) = self.task.lock() {
            if let Some(task) = guard.take() {
                task.abort();
            }
        }
    }
}

impl Drop for RelayHostTunnel {
    fn drop(&mut self) {
        self.shutdown();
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
    effective_expires_at: DateTime<Utc>,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> Result<(), TransportError> {
    let remaining = deadline_remaining(effective_expires_at)?;
    let (local_r, local_w) = local.split();
    let (up_r, up_w) = upstream.split();
    let c2u = copy_half_with_counter(local_r, up_w, &inner.bytes_client_to_upstream);
    let u2c = copy_half_with_counter(up_r, local_w, &inner.bytes_upstream_to_client);
    tokio::select! {
        biased;
        _ = wait_watch_true(shutdown_rx) => Ok(()),
        _ = tokio::time::sleep(remaining) => {
            inner.mark_expired_and_shutdown();
            Ok(())
        }
        res = async { tokio::try_join!(c2u, u2c) } => {
            res.map(|_| ()).map_err(|err| TransportError::DialFailed(format!("中继转发中断: {err}")))
        }
    }
}

fn deadline_remaining(effective_expires_at: DateTime<Utc>) -> Result<Duration, TransportError> {
    let delta = effective_expires_at - Utc::now();
    match delta.to_std() {
        Ok(dur) if !dur.is_zero() => Ok(dur),
        _ => Err(TransportError::DialFailed(
            "中转票据或关联会话授权已到期，拒绝继续转发".to_string(),
        )),
    }
}

fn build_control_http_client(base_url: &str) -> reqwest::Client {
    let mut builder = reqwest::Client::builder().timeout(Duration::from_secs(10));
    if is_loopback_http_url(base_url) {
        builder = builder.no_proxy();
    }
    builder.build().unwrap_or_else(|_| reqwest::Client::new())
}

fn is_loopback_http_url(base_url: &str) -> bool {
    let rest = base_url
        .trim()
        .strip_prefix("http://")
        .or_else(|| base_url.trim().strip_prefix("https://"))
        .unwrap_or(base_url.trim());
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let Ok(host) = extract_authority_host(authority) else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

async fn verify_relay_ticket_via_http(
    http: &reqwest::Client,
    base_url: &str,
    access_token: &str,
    ticket: &RelayTicket,
    expected_controller_spki_sha256: Option<&str>,
    expected_target_device_id: Option<&str>,
    expected_session_id: Option<Uuid>,
) -> Result<RelayTicketVerifyResponse, TransportError> {
    let expected_spki = match expected_controller_spki_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => Some(normalize_spki_sha256(raw).map_err(|err| {
            TransportError::DialFailed(format!("预期控制器 SPKI 指纹无效: {err}"))
        })?),
        None => None,
    };

    let resp = http
        .post(format!("{base_url}/api/v1/relay/ticket/verify"))
        .bearer_auth(access_token)
        .json(&RelayTicketVerifyRequest {
            ticket: ticket.clone(),
            expected_controller_spki_sha256: expected_spki.clone(),
            expected_target_device_id: expected_target_device_id.map(ToOwned::to_owned),
            expected_session_id,
        })
        .send()
        .await
        .map_err(|err| {
            TransportError::DialFailed(format!("向控制服务器验签中转票据失败: {err}"))
        })?;

    if !resp.status().is_success() {
        let status = resp.status().as_u16();
        let detail = resp.text().await.unwrap_or_default();
        return Err(TransportError::DialFailed(format!(
            "控制服务器拒绝中转票据验签 (HTTP {status}): {}",
            detail.trim()
        )));
    }

    let verified: RelayTicketVerifyResponse = resp.json().await.map_err(|err| {
        TransportError::DialFailed(format!("解析控制服务器中转票据验签响应失败: {err}"))
    })?;

    if !verified.valid
        || !verified.supports_business_bus
        || verified.supports_media_direct
        || verified.ticket_id != ticket.ticket_id
        || verified.session_id != ticket.session_id
        || verified.target_device_id != ticket.target_device_id
        || verified.expires_at <= Utc::now()
    {
        return Err(TransportError::DialFailed(
            "控制服务器验签返回的中转票据无效、已过期或违反业务专用边界".to_string(),
        ));
    }
    if let Some(ref exp_spki) = expected_spki {
        if !verify_spki_sha256_constant_time(&verified.controller_spki_sha256, exp_spki) {
            return Err(TransportError::DialFailed(
                "控制服务器验签返回的控制器 SPKI 与预期不匹配".to_string(),
            ));
        }
    }
    Ok(verified)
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
    grant_expires_at: Option<DateTime<Utc>>,
) -> Result<(), TransportError> {
    if ticket.target_device_id != req.target_device_id {
        return Err(TransportError::DialFailed(format!(
            "中转票据目标设备不匹配: ticket={}, request={}",
            ticket.target_device_id, req.target_device_id
        )));
    }
    let effective_deadline = compute_effective_relay_deadline(ticket.expires_at, grant_expires_at);
    if effective_deadline <= Utc::now() {
        return Err(TransportError::DialFailed(
            "中转票据或关联会话授权已过期，请重新申请有效票据".to_string(),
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
    if ticket.supports_media_direct {
        return Err(TransportError::DialFailed(
            "中转票据违反诚实业务专用边界 (supports_media_direct 必须为 false)".to_string(),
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

#[cfg(test)]
mod tests {
    use chrono::Duration as ChronoDuration;

    use super::*;

    const TEST_CTRL_SPKI: &str =
        "spki-1111111111111111111111111111111111111111111111111111111111111111";
    const OTHER_CTRL_SPKI: &str =
        "spki-2222222222222222222222222222222222222222222222222222222222222222";

    fn sample_ticket(expires_at: DateTime<Utc>) -> RelayTicket {
        RelayTicket {
            ticket_id: Uuid::new_v4(),
            relay_url: "lprelay://127.0.0.1:48191".to_string(),
            session_id: Uuid::new_v4(),
            target_device_id: "host-unit-1".to_string(),
            controller_spki_sha256: TEST_CTRL_SPKI.to_string(),
            token: "lpr1.deadbeefcafebabe".to_string(),
            expires_at,
            supports_business_bus: true,
            supports_media_direct: false,
        }
    }

    #[test]
    fn relay_endpoint_parse_forbids_unauthenticated_raw_tcp_and_accepts_authenticated_schemes() {
        // Unauthenticated raw TCP and bare host:port MUST fail closed (I15).
        assert!(RelayEndpoint::parse("tcp://127.0.0.1:48191").is_err());
        assert!(RelayEndpoint::parse("tcp://relay.example.com:443").is_err());
        assert!(RelayEndpoint::parse("127.0.0.1:48191").is_err());
        assert!(RelayEndpoint::parse("relay.example.com:48191").is_err());
        // Clash proxy fake-IP TUN addresses MUST fail closed.
        assert!(RelayEndpoint::parse("lprelay://198.18.0.1:48191").is_err());
        assert!(RelayEndpoint::parse("ws://198.19.1.2:8080/relay").is_err());

        assert_eq!(
            RelayEndpoint::parse("lprelay://127.0.0.1:48191").expect("lprelay"),
            RelayEndpoint::TicketTcp {
                host: "127.0.0.1".to_string(),
                port: 48191,
            }
        );
        assert_eq!(
            RelayEndpoint::parse("wss://relay.linkpulse.local/v1/bus").expect("wss"),
            RelayEndpoint::WebSocket {
                url: "wss://relay.linkpulse.local/v1/bus".to_string(),
            }
        );
    }

    #[test]
    fn lp_relay_v1_handshake_roundtrip_and_strict_rejection() {
        let ticket = sample_ticket(Utc::now() + ChronoDuration::seconds(60));
        let line = format_lprelay_handshake(&ticket).expect("format LP-RELAY-V1");
        assert!(line.starts_with("LP-RELAY-V1 "));
        let parsed = parse_lprelay_handshake(&line).expect("parse LP-RELAY-V1");
        assert_eq!(parsed.ticket_id, ticket.ticket_id);
        assert_eq!(parsed.session_id, ticket.session_id);
        assert_eq!(parsed.target_device_id, ticket.target_device_id);
        assert_eq!(parsed.controller_spki_sha256, TEST_CTRL_SPKI);
        assert_eq!(parsed.token, ticket.token);

        // Legacy/forged/unauthenticated prefixes and malformed lines MUST be rejected.
        assert!(parse_lprelay_handshake("LPRELAY/1 bad line\n").is_err());
        assert!(parse_lprelay_handshake("GET / HTTP/1.1\r\n").is_err());
        assert!(parse_lprelay_handshake("\x16\x03\x01\x00\x05hello\n").is_err());
        assert!(parse_lprelay_handshake(&format!(
            "LP-RELAY-V1 {} {} host-unit-1 {TEST_CTRL_SPKI} tok\n",
            Uuid::nil(),
            ticket.session_id
        ))
        .is_err());
    }

    #[tokio::test]
    async fn static_verifier_enforces_spki_revocation_and_min_ticket_grant_deadline() {
        let now = Utc::now();
        let ticket_exp = now + ChronoDuration::seconds(120);
        let grant_exp = now + ChronoDuration::seconds(20);
        let ticket = sample_ticket(ticket_exp);
        let verifier = StaticRelayTicketVerifier::with_ticket(ticket.clone(), Some(grant_exp));

        let line = format_lprelay_handshake(&ticket).unwrap();
        let parsed = parse_lprelay_handshake(&line).unwrap();

        let verified = verifier
            .verify_handshake(&parsed)
            .await
            .expect("valid ticket");
        assert_eq!(
            verified.effective_expires_at,
            compute_effective_relay_deadline(ticket_exp, Some(grant_exp))
        );
        assert_eq!(verified.effective_expires_at, grant_exp);

        // Mismatched controller SPKI MUST be rejected.
        let mut wrong_spki = parsed.clone();
        wrong_spki.controller_spki_sha256 = OTHER_CTRL_SPKI.to_string();
        assert!(verifier.verify_handshake(&wrong_spki).await.is_err());

        // Forged token MUST be rejected.
        let mut bad_tok = parsed.clone();
        bad_tok.token = "lpr1.forged".to_string();
        assert!(verifier.verify_handshake(&bad_tok).await.is_err());

        // Revoked ticket MUST be rejected.
        verifier.revoke_ticket(ticket.ticket_id);
        assert!(verifier.verify_handshake(&parsed).await.is_err());

        // Expired grant with unexpired ticket MUST be rejected.
        let ticket2 = sample_ticket(now + ChronoDuration::seconds(120));
        let verifier2 = StaticRelayTicketVerifier::with_ticket(
            ticket2.clone(),
            Some(now - ChronoDuration::seconds(1)),
        );
        let parsed2 = parse_lprelay_handshake(&format_lprelay_handshake(&ticket2).unwrap()).unwrap();
        assert!(verifier2.verify_handshake(&parsed2).await.is_err());
    }

    #[test]
    fn i14_ws_relay_headers_and_relative_url_resolution_match_server_tunnel_contract() {
        let ticket = sample_ticket(Utc::now() + ChronoDuration::seconds(60));
        let ctrl_req = build_ws_relay_client_request(
            "ws://127.0.0.1:8787/api/v1/relay/tunnel",
            &ticket,
            RelayPeerRole::Controller,
        )
        .expect("build controller ws request");
        assert_eq!(
            ctrl_req
                .headers()
                .get("x-linkpulse-relay-role")
                .and_then(|v| v.to_str().ok()),
            Some("controller")
        );
        assert_eq!(
            ctrl_req
                .headers()
                .get("x-linkpulse-relay-ticket")
                .and_then(|v| v.to_str().ok()),
            Some(ticket.token.as_str())
        );
        let parsed = parse_ws_relay_headers(ctrl_req.headers()).expect("parse ws relay headers");
        assert_eq!(parsed.ticket_id, ticket.ticket_id);
        assert_eq!(parsed.session_id, ticket.session_id);
        assert_eq!(parsed.target_device_id, ticket.target_device_id);
        assert_eq!(parsed.controller_spki_sha256, TEST_CTRL_SPKI);
        assert_eq!(parsed.token, ticket.token);

        // Host role request sets x-linkpulse-relay-role: host and also parses when Authorization
        // is absent (using x-linkpulse-relay-ticket fallback).
        let mut host_req = build_ws_relay_client_request(
            "wss://ctrl.linkpulse.dev/api/v1/relay/tunnel",
            &ticket,
            RelayPeerRole::Host,
        )
        .expect("build host ws request");
        assert_eq!(
            host_req
                .headers()
                .get("x-linkpulse-relay-role")
                .and_then(|v| v.to_str().ok()),
            Some("host")
        );
        host_req.headers_mut().remove("authorization");
        let parsed_ticket_hdr =
            parse_ws_relay_headers(host_req.headers()).expect("parse x-linkpulse-relay-ticket");
        assert_eq!(parsed_ticket_hdr.token, ticket.token);

        // Relative relay paths resolve to ws(s):// against Control Server base URL.
        assert_eq!(
            resolve_relay_url_against_control_base("/api/v1/relay/tunnel", "http://127.0.0.1:8787")
                .unwrap(),
            "ws://127.0.0.1:8787/api/v1/relay/tunnel"
        );
        assert_eq!(
            resolve_relay_url_against_control_base(
                "/api/v1/relay/tunnel",
                "https://control.linkpulse.dev/"
            )
            .unwrap(),
            "wss://control.linkpulse.dev/api/v1/relay/tunnel"
        );
        assert_eq!(
            resolve_relay_url_against_control_base(
                "lprelay://127.0.0.1:48191",
                "http://127.0.0.1:8787"
            )
            .unwrap(),
            "lprelay://127.0.0.1:48191"
        );
    }

    #[test]
    fn n10_resolve_and_verify_trusted_relay_url_enforces_origin_path_and_tls_floor() {
        // 1. Valid relative paths resolve strictly against trusted_server_url.
        assert_eq!(
            resolve_and_verify_trusted_relay_url(
                "/api/v1/relay/tunnel",
                "https://control.linkpulse.dev/",
                &[],
            )
            .expect("relative https -> wss"),
            "wss://control.linkpulse.dev/api/v1/relay/tunnel"
        );
        assert_eq!(
            resolve_and_verify_trusted_relay_url(
                "/ws/relay",
                "https://control.linkpulse.dev:8443",
                &[],
            )
            .expect("relative /ws/relay with custom port"),
            "wss://control.linkpulse.dev:8443/ws/relay"
        );
        assert_eq!(
            resolve_and_verify_trusted_relay_url(
                "/api/v1/relay/tunnel",
                "http://127.0.0.1:8787",
                &[],
            )
            .expect("relative http -> ws"),
            "ws://127.0.0.1:8787/api/v1/relay/tunnel"
        );
        assert_eq!(
            resolve_and_verify_trusted_relay_url(
                "/api/v1/relay/tunnel?role=host",
                "https://control.linkpulse.dev",
                &[],
            )
            .expect("relative with query"),
            "wss://control.linkpulse.dev/api/v1/relay/tunnel?role=host"
        );

        // 2. Valid absolute URLs matching trusted_server_url (including case, default port, IPv6).
        assert_eq!(
            resolve_and_verify_trusted_relay_url(
                "WSS://Control.LinkPulse.Dev:443/api/v1/relay/tunnel",
                "https://control.linkpulse.dev",
                &[],
            )
            .expect("canonicalized default wss port"),
            "wss://control.linkpulse.dev/api/v1/relay/tunnel"
        );
        assert_eq!(
            resolve_and_verify_trusted_relay_url(
                "ws://127.0.0.1:8787/ws/relay",
                "http://127.0.0.1:8787",
                &[],
            )
            .expect("matching loopback http/ws"),
            "ws://127.0.0.1:8787/ws/relay"
        );
        assert_eq!(
            resolve_and_verify_trusted_relay_url(
                "ws://[0:0:0:0:0:0:0:1]:8787/api/v1/relay/tunnel",
                "http://[::1]:8787",
                &[],
            )
            .expect("canonicalized IPv6 loopback"),
            "ws://[::1]:8787/api/v1/relay/tunnel"
        );

        // 3. Explicit allowed_relay_origins allowlist works while preserving TLS floor & port pin.
        let allowlist = vec!["wss://relay-eu.linkpulse.dev:8443".to_string()];
        assert_eq!(
            resolve_and_verify_trusted_relay_url(
                "wss://relay-eu.linkpulse.dev:8443/api/v1/relay/tunnel",
                "https://control.linkpulse.dev",
                &allowlist,
            )
            .expect("explicitly allowed wss relay origin"),
            "wss://relay-eu.linkpulse.dev:8443/api/v1/relay/tunnel"
        );
        assert!(
            resolve_and_verify_trusted_relay_url(
                "ws://relay-eu.linkpulse.dev:8443/api/v1/relay/tunnel",
                "https://control.linkpulse.dev",
                &allowlist,
            )
            .is_err(),
            "allowed wss:// origin MUST NOT downgrade to ws://"
        );
        assert!(
            resolve_and_verify_trusted_relay_url(
                "wss://relay-eu.linkpulse.dev:9443/api/v1/relay/tunnel",
                "https://control.linkpulse.dev",
                &allowlist,
            )
            .is_err(),
            "port mismatch against allowed origin MUST be rejected"
        );

        // 4. Fail-closed rejection of ALL untrusted origins, downgrades, traversal, smuggling.
        let rejected_against_https = [
            "ws://evil.attacker:9999/api/v1/relay/tunnel",
            "wss://evil.attacker/api/v1/relay/tunnel",
            "ws://control.linkpulse.dev/api/v1/relay/tunnel",
            "ws://control.linkpulse.dev:443/api/v1/relay/tunnel",
            "wss://control.linkpulse.dev:8443/api/v1/relay/tunnel",
            "//evil.attacker/api/v1/relay/tunnel",
            "/\\evil.attacker/api/v1/relay/tunnel",
            "/api/v1/relay/tunnel/../../admin",
            "/api/v1/relay/tunnel/%2e%2e/admin",
            "/api/v1/relay/tunnel/%2E%2E/admin",
            "/api/v1/relay/tunnel/%252e%252e/admin",
            "/ws/relay/../secret",
            "/api/v1/relay/tunnel//sub",
            "/ws/relay-evil",
            "/api/v1/relay/tunnel-evil",
            "/api/v1/admin",
            "/api/v1/relay/tunnel#frag",
            "/api/v1/relay/tunnel\r\nX-Injected: 1",
            "wss://control.linkpulse.dev@evil.attacker/api/v1/relay/tunnel",
            "wss://control.linkpulse.dev",
            "wss://control.linkpulse.dev/",
            "https://control.linkpulse.dev/api/v1/relay/tunnel",
            "http://control.linkpulse.dev/api/v1/relay/tunnel",
            "lprelay://control.linkpulse.dev:443",
            "tcp://control.linkpulse.dev:443",
            "",
        ];
        for bad in rejected_against_https {
            assert!(
                resolve_and_verify_trusted_relay_url(bad, "https://control.linkpulse.dev", &[])
                    .is_err(),
                "resolve_and_verify_trusted_relay_url MUST reject {bad:?}"
            );
        }

        // Same host+port https -> ws downgrade on custom port MUST also fail closed.
        assert!(resolve_and_verify_trusted_relay_url(
            "ws://control.linkpulse.dev:8443/api/v1/relay/tunnel",
            "https://control.linkpulse.dev:8443",
            &[],
        )
        .is_err());

        // Untrusted port on loopback MUST fail closed.
        assert!(resolve_and_verify_trusted_relay_url(
            "ws://127.0.0.1:9999/api/v1/relay/tunnel",
            "http://127.0.0.1:8787",
            &[],
        )
        .is_err());

        // Proxy fake-IP TUN MUST fail closed even if server URL is spoofed.
        assert!(resolve_and_verify_trusted_relay_url(
            "/api/v1/relay/tunnel",
            "http://198.18.0.1:8787",
            &[],
        )
        .is_err());

        // Controller helper rejects remote lprelay:// and https -> lprelay://, while allowing
        // explicit allowlist or local loopback http dev server.
        assert!(resolve_and_verify_controller_relay_url(
            "lprelay://evil.attacker:48191",
            "http://127.0.0.1:8787",
            &[],
        )
        .is_err());
        assert!(resolve_and_verify_controller_relay_url(
            "lprelay://127.0.0.1:48191",
            "https://control.linkpulse.dev",
            &[],
        )
        .is_err());
        assert_eq!(
            resolve_and_verify_controller_relay_url(
                "lprelay://127.0.0.1:48999",
                "http://127.0.0.1:8787",
                &[],
            )
            .expect("loopback dev lprelay"),
            "lprelay://127.0.0.1:48999"
        );
        assert_eq!(
            resolve_and_verify_controller_relay_url(
                "lprelay://relay.corp.internal:48191",
                "https://control.linkpulse.dev",
                &["lprelay://relay.corp.internal:48191".to_string()],
            )
            .expect("explicitly allowlisted lprelay"),
            "lprelay://relay.corp.internal:48191"
        );
    }

    #[test]
    fn n14_multibyte_utf8_relay_urls_and_allowlist_entries_never_panic() {
        let malformed_inputs = [
            "中文中文中文://host:1234",
            "🦀🦀🦀🦀://evil:1",
            "éééééé://host:443",
            "aééééé://host:443",
            "中文中文中文中文/api/v1/relay/tunnel",
            "🦀🦀🦀/ws/relay",
            "lprelay://中文主机:48191",
            "ws://中文主机:8080/api/v1/relay/tunnel",
            "wss://🦀.example:443/ws/relay",
        ];
        let malformed_allowlist: Vec<String> = vec![
            "中文中文中文://allow:1".to_string(),
            "🦀🦀🦀🦀://allow:2".to_string(),
            "éééééé://allow:3".to_string(),
            "aééééé://allow:4".to_string(),
        ];

        for bad in malformed_inputs {
            assert!(
                resolve_and_verify_trusted_relay_url(
                    bad,
                    "https://control.linkpulse.dev",
                    &malformed_allowlist,
                )
                .is_err(),
                "resolve_and_verify_trusted_relay_url must return Err without panicking for {bad:?}"
            );
            assert!(
                resolve_and_verify_controller_relay_url(
                    bad,
                    "https://control.linkpulse.dev",
                    &malformed_allowlist,
                )
                .is_err(),
                "resolve_and_verify_controller_relay_url must return Err without panicking for {bad:?}"
            );
            assert!(
                verify_controller_relay_url_against_allowlist_only(bad, &malformed_allowlist)
                    .is_err(),
                "verify_controller_relay_url_against_allowlist_only must return Err without panicking for {bad:?}"
            );
            assert!(
                RelayEndpoint::parse(bad).is_err(),
                "RelayEndpoint::parse must return Err without panicking for {bad:?}"
            );
        }

        // Valid lprelay:// alongside malformed multibyte entries in allowed_relay_origins MUST still
        // match cleanly without panicking!
        let mut mixed_allowlist = malformed_allowlist.clone();
        mixed_allowlist.push("LpReLaY://relay.corp.internal:48191".to_string());
        assert_eq!(
            resolve_and_verify_controller_relay_url(
                "LPRELAY://relay.corp.internal:48191",
                "https://control.linkpulse.dev",
                &mixed_allowlist,
            )
            .expect("case-insensitive lprelay with mixed multibyte allowlist"),
            "lprelay://relay.corp.internal:48191"
        );
        assert_eq!(
            verify_controller_relay_url_against_allowlist_only(
                "LPRELAY://relay.corp.internal:48191",
                &mixed_allowlist,
            )
            .expect("allowlist-only case-insensitive lprelay with mixed multibyte allowlist"),
            "lprelay://relay.corp.internal:48191"
        );
    }

    #[tokio::test]
    async fn n10_standalone_p2p_relay_transport_fails_closed_without_trust_anchors_and_zero_dials()
    {
        let trap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let trap_addr = trap_listener.local_addr().unwrap();
        let dial_count = Arc::new(AtomicUsize::new(0));
        let dial_count_bg = Arc::clone(&dial_count);
        let trap_task = tokio::spawn(async move {
            loop {
                if trap_listener.accept().await.is_ok() {
                    dial_count_bg.fetch_add(1, Ordering::SeqCst);
                }
            }
        });

        let candidate_urls = [
            format!("ws://{trap_addr}/api/v1/relay/tunnel"),
            format!("wss://{trap_addr}/api/v1/relay/tunnel"),
            format!("lprelay://{trap_addr}"),
            "/api/v1/relay/tunnel".to_string(),
        ];

        for relay_url in &candidate_urls {
            let mut ticket = sample_ticket(Utc::now() + ChronoDuration::seconds(60));
            ticket.relay_url = relay_url.clone();
            let transport = P2pRelayTransport::default()
                .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(ticket)))
                .with_expected_server_spki(OTHER_CTRL_SPKI)
                .with_controller_spki(TEST_CTRL_SPKI);

            let res = transport
                .prepare_route(&RouteRequest::new("host-unit-1", vec![]))
                .await;
            match res {
                Err(TransportError::DialFailed(msg)) => {
                    assert!(
                        msg.contains("trusted_server_url") && msg.contains("allowed_relay_origins"),
                        "unexpected N10 fail-closed message for {relay_url}: {msg}"
                    );
                }
                other => panic!(
                    "P2pRelayTransport::default() without trust anchors MUST reject {relay_url}, got {other:?}"
                ),
            }
        }

        // Also test whitespace-only `trusted_server_url` with empty allowlist fails closed.
        let mut ws_ticket = sample_ticket(Utc::now() + ChronoDuration::seconds(60));
        ws_ticket.relay_url = format!("ws://{trap_addr}/api/v1/relay/tunnel");
        let blank_transport = P2pRelayTransport::default()
            .with_trusted_server_url("   ")
            .with_ticket_provider(Arc::new(StaticRelayTicketProvider::new(ws_ticket)))
            .with_expected_server_spki(OTHER_CTRL_SPKI)
            .with_controller_spki(TEST_CTRL_SPKI);
        assert!(matches!(
            blank_transport
                .prepare_route(&RouteRequest::new("host-unit-1", vec![]))
                .await,
            Err(TransportError::DialFailed(_))
        ));

        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(
            dial_count.load(Ordering::SeqCst),
            0,
            "unanchored standalone P2pRelayTransport must make ZERO outbound dials"
        );
        trap_task.abort();
    }

    #[tokio::test]
    async fn authenticated_relay_endpoint_enforces_per_ip_admission_cap_before_spawn() {
        let dummy_upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = dummy_upstream.local_addr().unwrap();

        #[derive(Debug)]
        struct RejectAllVerifier;
        #[async_trait]
        impl RelayTicketVerifier for RejectAllVerifier {
            async fn verify_handshake(
                &self,
                _handshake: &ParsedLpRelayHandshake,
            ) -> Result<VerifiedRelayTicket, TransportError> {
                Err(TransportError::DialFailed("rejected".to_string()))
            }
        }

        let endpoint = AuthenticatedRelayEndpoint::start(
            "127.0.0.1:0".parse().unwrap(),
            upstream_addr,
            Arc::new(RejectAllVerifier),
        )
        .await
        .expect("start relay endpoint");

        // Hold RELAY_MAX_PER_IP_CONNECTIONS (32) silent connections open from loopback without
        // sending the preamble; the 33rd connection must be rejected immediately before spawn.
        let mut held = Vec::with_capacity(RELAY_MAX_PER_IP_CONNECTIONS);
        for _ in 0..RELAY_MAX_PER_IP_CONNECTIONS {
            let stream = TcpStream::connect(endpoint.local_addr())
                .await
                .expect("connect within per-IP relay cap");
            held.push(stream);
        }

        // Give the accept loop a moment to register all 32 guards.
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut overflow = TcpStream::connect(endpoint.local_addr())
            .await
            .expect("tcp connect for overflow test");
        let mut buf = [0u8; 32];
        let read_res = tokio::time::timeout(Duration::from_millis(500), overflow.read(&mut buf))
            .await
            .expect("overflow connection must be dropped immediately without waiting 5s handshake timeout");
        match read_res {
            Ok(0) | Err(_) => {}
            Ok(n) => panic!("expected immediate EOF/reset on relay cap overflow, read {n} bytes"),
        }
        assert!(
            endpoint.rejected_handshakes() >= 1,
            "admission rejection must increment rejected_handshakes counter"
        );

        drop(held);
        endpoint.shutdown();
    }
}
