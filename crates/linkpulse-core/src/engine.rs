use std::{
    collections::{HashMap, HashSet, VecDeque},
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex as StdMutex, RwLock},
    time::Duration,
};

use chrono::{DateTime, Utc};
use linkpulse_proto::{
    AuthResponse, CandidateType, ConnectionCandidate, ConnectionState, ConsumeSessionRequest,
    ConsumeSessionResponse, DeviceCapabilities, DeviceInfo, DeviceOs, DeviceStatus,
    HostCapabilities, HostRuntimeStatus, LanHostBanner, LanPairDecision, LanPairStatusResponse,
    LanTrustCodeTicket,
    LinkPulsePermission, LocalHostState, LoginRequest, PermissionPreset, QrSessionConfirmResponse,
    QrSessionCreateResponse, QrSessionStatusResponse, QualityPreset, RegisterRequest, RelayTicket,
    RelayTicketRequest, RemoteAuthPolicy, SessionGrant, SessionRequest, SignalingMessage,
    ToolPermission, UserProfile, VideoCodec, WakeDeviceResponse, DEFAULT_LINKPULSE_HTTP_PORT,
    DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{broadcast, mpsc, watch, Mutex as AsyncMutex},
    task::JoinHandle,
};
use uuid::Uuid;

use crate::{
    auth_policy::{AccountDirectoryProvider, ControlServerAccountDirectory},
    business::{build_default_registry_with_manager, default_tool_capabilities, TransferManager},
    client::{normalize_base_url, run_signaling_loop, ControlClient},
    discovery::{
        DeviceRole, DiscoveredPeer, LanBrowserBackend, LanDiscovery, LocalMdnsAnnouncement,
        DEFAULT_UDP_DISCOVERY_PORT,
    },
    foundation::{
        auth::{
            ControlServerGrantVerifier, DefaultSessionAuthority, SessionAuthority,
            SessionGrantVerifier,
        },
        bus::{BusServerHandle, LiveAuthorizedBusSession},
        p2p_relay::{
            format_lprelay_handshake, resolve_and_verify_controller_relay_url,
            resolve_and_verify_trusted_relay_url, P2pRelayConfig, P2pRelayTransport, RelayEndpoint,
            RelayHostTunnel, RelayTicketProvider,
        },
        tls::{generate_self_signed_identity, BusTlsServerConfig},
        transport::UnifiedRouteSelector,
        BusinessRegistry, DeviceIdentityRef, TransferSink,
    },
    host_control::{HostControlContract, HostControlError, NoopHostControl},
    lan_pair::{
        compute_account_hash, fetch_lan_host_banner_pinned, LanPairError, LanPairHostMetadata,
        LanPairIncomingEvent, LanPairingServer, OtpEnvelopeCipher,
    },
    network::LocalMachineProfile,
    rtt::{probe_device_rtt, RttResponder},
    storage::{CredentialStore, FileCredentialStore, PersistedState, DEFAULT_SERVER_URL},
    transport::{PreparedRoute, ResolvedRoute, RouteRequest, TransportError, TransportLayer},
    trust_store::{SecretVault, TrustOrigin, TrustStore, TrustedHostRecord},
    wol, CoreError,
};

#[derive(Clone)]
pub struct EngineConfig {
    pub data_dir: PathBuf,
    pub server_url_override: Option<String>,
    pub device_name_override: Option<String>,
    pub host_port: u16,
    pub enable_mdns: bool,
    pub rtt_probe_interval: Duration,
    /// LAN role (`HostAndController` by default; `ControllerOnly` never advertises or binds 48191).
    pub role: DeviceRole,
    /// Built-in LAN pairing HTTP control port (default `48191`; pass `0` for ephemeral in tests).
    pub lan_ctrl_port: u16,
    /// Initial LAN pairing and session policy. An existing trust store takes precedence.
    pub auth_policy: RemoteAuthPolicy,
    /// Cross-platform host controller (`NoopHostControl` by default).
    pub host_control: Arc<dyn HostControlContract>,
    /// Optional explicit host SPKI fingerprint override (`"spki-<64hex>"`).
    pub host_spki_sha256: Option<String>,
    /// Optional explicit TLS 1.3 server identity for the `:48191` LAN pairing server.
    /// When `None`, `LinkPulseEngine` automatically generates a self-signed TLS 1.3 identity
    /// so `:48191` never falls back to plaintext HTTP.
    pub lan_pair_tls_identity: Option<DeviceIdentityRef>,
    /// Enables lightweight UDP broadcast discovery fallback (`48192`).
    pub enable_udp_discovery: bool,
    /// UDP broadcast discovery fallback port (default `48192`).
    pub udp_discovery_port: u16,
    /// Starts the embedded LAN pairing HTTP server when `role == HostAndController`.
    pub enable_lan_pair_server: bool,
    /// Dev / auto-trust toggle: when `true`, incoming LAN `/lp/v1/pair/request` calls under
    /// `LanLocalTrust` or `SameAccountPreferred` are approved automatically without manual SAS.
    pub auto_approve_lan_pair: bool,
    /// Optional custom [`LanBrowserBackend`] (e.g. mobile native bridge or `InMemoryDiscoveryBackend`).
    pub discovery_backend: Option<Arc<dyn LanBrowserBackend>>,
    /// Optional custom [`OtpEnvelopeCipher`] (e.g. OpenSSL RSA-OAEP from `linkpulse-stream`).
    pub otp_cipher: Option<Arc<dyn OtpEnvelopeCipher>>,
    /// Optional Control Server account verifier / directory hook for `SameAccountRequired`.
    pub account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
    /// Optional OS-protected [`SecretVault`] used by [`FileCredentialStore`] to encrypt JWTs.
    pub secret_vault: Option<Arc<dyn SecretVault>>,
    /// Optional explicit relay/P2P fallback [`TransportLayer`] installed into `UnifiedRouteSelector`.
    /// When `None`, `LinkPulseEngine` automatically wires a [`P2pRelayTransport`] backed by the
    /// configured Control Server relay ticket endpoint whenever authenticated.
    pub relay_transport: Option<Arc<dyn TransportLayer>>,
    /// Optional custom [`RelayTicketProvider`] used when constructing the default [`P2pRelayTransport`].
    pub relay_ticket_provider: Option<Arc<dyn RelayTicketProvider>>,
    /// Explicit allowlist of additional trusted relay origins (e.g. `wss://relay.linkpulse.dev:8443`)
    /// accepted alongside the configured Control Server origin when dialing host/controller relay
    /// tunnels (N10). Empty by default so ONLY the configured Control Server origin is trusted.
    pub allowed_relay_origins: Vec<String>,
    /// Optional custom [`BusinessRegistry`] for the unified `:48191` bus listener
    /// (defaults to [`crate::business::build_default_registry`]).
    pub business_registry: Option<Arc<BusinessRegistry>>,
    /// Optional custom [`TransferSink`] attached to the unified `:48191` bus listener.
    pub transfer_sink: Option<Arc<dyn TransferSink>>,
}

impl fmt::Debug for EngineConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EngineConfig")
            .field("data_dir", &self.data_dir)
            .field("server_url_override", &self.server_url_override)
            .field("device_name_override", &self.device_name_override)
            .field("host_port", &self.host_port)
            .field("enable_mdns", &self.enable_mdns)
            .field("rtt_probe_interval", &self.rtt_probe_interval)
            .field("role", &self.role)
            .field("lan_ctrl_port", &self.lan_ctrl_port)
            .field("auth_policy", &self.auth_policy)
            .field("host_spki_sha256", &self.host_spki_sha256)
            .field("has_lan_pair_tls_identity", &self.lan_pair_tls_identity.is_some())
            .field("enable_udp_discovery", &self.enable_udp_discovery)
            .field("udp_discovery_port", &self.udp_discovery_port)
            .field("enable_lan_pair_server", &self.enable_lan_pair_server)
            .field("auto_approve_lan_pair", &self.auto_approve_lan_pair)
            .field("has_custom_discovery_backend", &self.discovery_backend.is_some())
            .field("has_custom_otp_cipher", &self.otp_cipher.is_some())
            .field("has_account_provider", &self.account_provider.is_some())
            .field("has_secret_vault", &self.secret_vault.is_some())
            .field("has_relay_transport", &self.relay_transport.is_some())
            .field("has_relay_ticket_provider", &self.relay_ticket_provider.is_some())
            .field("allowed_relay_origins", &self.allowed_relay_origins)
            .field("has_custom_business_registry", &self.business_registry.is_some())
            .field("has_transfer_sink", &self.transfer_sink.is_some())
            .finish()
    }
}

impl EngineConfig {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            data_dir,
            server_url_override: None,
            device_name_override: None,
            host_port: DEFAULT_LINKPULSE_HTTP_PORT,
            enable_mdns: true,
            rtt_probe_interval: Duration::from_secs(4),
            role: DeviceRole::HostAndController,
            lan_ctrl_port: DEFAULT_LINKPULSE_LAN_CTRL_PORT,
            auth_policy: RemoteAuthPolicy::LanLocalTrust,
            host_control: Arc::new(NoopHostControl::default()),
            host_spki_sha256: None,
            lan_pair_tls_identity: None,
            enable_udp_discovery: true,
            udp_discovery_port: DEFAULT_UDP_DISCOVERY_PORT,
            enable_lan_pair_server: true,
            auto_approve_lan_pair: false,
            discovery_backend: None,
            otp_cipher: None,
            account_provider: None,
            secret_vault: None,
            relay_transport: None,
            relay_ticket_provider: None,
            allowed_relay_origins: Vec::new(),
            business_registry: None,
            transfer_sink: None,
        }
    }

    /// Configures a custom relay/P2P fallback [`TransportLayer`] for [`LinkPulseEngine`].
    pub fn with_relay_transport(mut self, transport: Arc<dyn TransportLayer>) -> Self {
        self.relay_transport = Some(transport);
        self
    }

    /// Configures a custom [`RelayTicketProvider`] for the built-in [`P2pRelayTransport`] fallback.
    pub fn with_relay_ticket_provider(mut self, provider: Arc<dyn RelayTicketProvider>) -> Self {
        self.relay_ticket_provider = Some(provider);
        self
    }

    /// Configures additional explicitly trusted relay origins alongside the Control Server origin (N10).
    pub fn with_allowed_relay_origins(mut self, origins: Vec<String>) -> Self {
        self.allowed_relay_origins = origins;
        self
    }

    /// Configures a custom [`BusinessRegistry`] for the unified `:48191` listener.
    pub fn with_business_registry(mut self, registry: Arc<BusinessRegistry>) -> Self {
        self.business_registry = Some(registry);
        self
    }

    /// Configures a custom [`TransferSink`] for the unified `:48191` listener.
    pub fn with_transfer_sink(mut self, sink: Arc<dyn TransferSink>) -> Self {
        self.transfer_sink = Some(sink);
        self
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthSessionState {
    pub authenticated: bool,
    pub server_url: String,
    pub user: Option<UserProfile>,
    pub connection_state: ConnectionState,
}

/// Rich three-source merged device view (`TrustStore ∪ LanDiscovery ∪ Option<ServerDevices>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergedDeviceView {
    pub device: DeviceInfo,
    pub is_trusted: bool,
    pub discovered_on_lan: bool,
    pub from_account_directory: bool,
    /// Verified host SPKI SHA-256 anchored strictly from persisted `TrustStore` or authenticated
    /// Control Server account-directory records — NEVER populated from raw unverified LAN
    /// mDNS/UDP broadcasts.
    #[serde(default)]
    pub host_spki_sha256: Option<String>,
    /// Unverified SPKI SHA-256 advertised via raw LAN mDNS/UDP discovery broadcasts.
    /// Useful for pairing UI hints/deduplication only — MUST NOT be treated as a trusted pin.
    #[serde(default)]
    pub unverified_lan_spki_sha256: Option<String>,
    pub lan_ctrl_port: u16,
    pub auth_policy: RemoteAuthPolicy,
    #[serde(default)]
    pub trust_origin: Option<TrustOrigin>,
}

impl MergedDeviceView {
    /// Returns the verified trusted SPKI SHA-256 fingerprint if anchored in `TrustStore` or
    /// authenticated Control Server account directory records, NEVER raw unverified LAN metadata.
    pub fn verified_host_spki(&self) -> Option<&str> {
        if !(self.is_trusted || self.from_account_directory) {
            return None;
        }
        self.host_spki_sha256
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }
}

#[derive(Debug, Clone)]
pub enum EngineEvent {
    DevicesUpdated(Vec<DeviceInfo>),
    HostStateUpdated(LocalHostState),
    ConnectionStateChanged(ConnectionState),
    WolExecuted {
        target_device_id: String,
        mac_address: String,
    },
    SilentPairReceived {
        session_id: Uuid,
        client_cert_pem: String,
        client_unique_id: Option<String>,
        client_name: Option<String>,
    },
    SilentPairPinRequested {
        session_id: Uuid,
        target_device_id: String,
        pin: String,
        client_name: String,
        client_unique_id: String,
    },
    SilentPairResult {
        session_id: Uuid,
        target_device_id: String,
        success: bool,
        method: String,
        error: Option<String>,
    },
    /// Incoming Track A interactive LAN pairing request requiring user confirmation & SAS check.
    LanPairIncoming {
        request_id: Uuid,
        client_device_id: String,
        client_name: String,
        client_os: DeviceOs,
        client_spki_sha256: String,
        sas_code: String,
        requested_permission: PermissionPreset,
        expires_at: DateTime<Utc>,
    },
    /// Real-time host status snapshot emitted after [`LinkPulseEngine::refresh_host_status`].
    HostStatusUpdated(HostRuntimeStatus),
    /// Server-pushed or host-triggered session/assist grant revocation requiring immediate teardown.
    SessionGrantRevoked {
        session_id: Uuid,
        target_device_id: String,
        assist_id: Option<Uuid>,
        reason: Option<String>,
    },
    /// Server-pushed notification that a temporary assist ticket was redeemed remotely for this host.
    AssistSessionActivated {
        assist_id: Uuid,
        session_id: Uuid,
        target_device_id: String,
        controller_device_id: String,
        controller_spki_sha256: String,
        allowed_permissions: linkpulse_proto::SessionPermission,
        expires_at: DateTime<Utc>,
    },
}

/// Bounded outbound capacity for the WebSocket signaling channel.
pub const SIGNALING_OUTBOUND_CAPACITY: usize = 256;
const SIGNALING_INBOUND_CAPACITY: usize = 256;
const SIGNALING_STATE_CAPACITY: usize = 64;
const MAX_QR_POLL_TOKENS: usize = 16;
const MAX_ACTIVE_RELAY_HOST_TUNNELS: usize = 64;
const DEFAULT_RELAY_HOST_TUNNEL_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

struct ManagedRelayHostTunnel {
    cancel_tx: watch::Sender<bool>,
    tunnel: Arc<StdMutex<Option<Arc<RelayHostTunnel>>>>,
    task: JoinHandle<()>,
    expires_at: DateTime<Utc>,
}

impl ManagedRelayHostTunnel {
    fn cancel_and_abort(self) {
        let _ = self.cancel_tx.send(true);
        if let Ok(mut guard) = self.tunnel.lock() {
            if let Some(tunnel) = guard.take() {
                tunnel.shutdown();
            }
        }
        self.task.abort();
    }
}

async fn wait_watch_true_engine(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

fn prune_relay_host_tunnels_locked(
    tunnels: &mut HashMap<(Uuid, Uuid), ManagedRelayHostTunnel>,
    now: DateTime<Utc>,
) {
    let stale_keys: Vec<(Uuid, Uuid)> = tunnels
        .iter()
        .filter(|(_, entry)| entry.task.is_finished() || entry.expires_at <= now)
        .map(|(k, _)| *k)
        .collect();
    for key in stale_keys {
        if let Some(entry) = tunnels.remove(&key) {
            entry.cancel_and_abort();
        }
    }
}

struct SignalingRuntime {
    outbound_tx: mpsc::Sender<SignalingMessage>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl SignalingRuntime {
    fn stop(self) {
        let _ = self.shutdown_tx.send(true);
        for task in self.tasks {
            task.abort();
        }
    }
}

struct SharedState {
    persisted: PersistedState,
    profile: LocalMachineProfile,
    role: DeviceRole,
    auth_policy: RemoteAuthPolicy,
    #[cfg(debug_assertions)]
    auto_approve_lan_pair: bool,
    host_spki_sha256: Option<String>,
    lan_ctrl_port: u16,
    connection_state: ConnectionState,
    server_devices: HashMap<String, DeviceInfo>,
    server_updated_at: HashMap<String, DateTime<Utc>>,
    rtt_map: HashMap<String, u32>,
    host_capabilities_cache: HashMap<String, HostCapabilities>,
    local_host_capabilities: Option<HostCapabilities>,
    qr_poll_tokens: HashMap<String, String>,
    active_sessions: u32,
}

impl SharedState {
    fn build_announcement(&self) -> LocalMdnsAnnouncement {
        let account_hash = self
            .persisted
            .user
            .as_ref()
            .map(|u| compute_account_hash(&u.user_id));
        LocalMdnsAnnouncement {
            protocol_version: crate::discovery::MDNS_TXT_PROTOCOL_VERSION,
            device_id: self.profile.device_id.clone(),
            name: self.profile.device_name.clone(),
            os: self.profile.os,
            arch: std::env::consts::ARCH.to_string(),
            role: self.role,
            local_ip: self.profile.local_ip.clone(),
            host_port: self.profile.host_port,
            https_port: self.profile.host_port.saturating_sub(5),
            lan_ctrl_port: self.lan_ctrl_port,
            probe_port: if self.role.can_host() {
                self.profile.probe_port
            } else {
                0
            },
            allow_remote: self.role.can_host() && self.persisted.allow_remote,
            virtual_display: self.profile.capabilities.virtual_display,
            codecs: self.profile.capabilities.codecs.clone(),
            // Never broadcast a fabricated SPKI before the host streaming engine provides one.
            host_spki_sha256: self.host_spki_sha256.clone(),
            mac_address: self.profile.mac_address.clone(),
            auth_policy: self.auth_policy,
            account_hash,
        }
    }
}

/// Stateless helper namespace implementing three-source LAN-first device merging.
pub struct DeviceRegistry;

impl DeviceRegistry {
    /// Merges `TrustStore ∪ LanDiscovery ∪ Option<ServerDevices>`, deduplicating by both
    /// `device_id` and `spki_sha256`, enriching real RTT and trust provenance.
    pub fn merge(
        trusted_hosts: &[TrustedHostRecord],
        lan_peers: &HashMap<String, DiscoveredPeer>,
        server_devices: &HashMap<String, DeviceInfo>,
        server_updated_at: &HashMap<String, DateTime<Utc>>,
        rtt_map: &HashMap<String, u32>,
        self_device_id: &str,
    ) -> Vec<MergedDeviceView> {
        merge_device_registry(
            trusted_hosts,
            lan_peers,
            server_devices,
            server_updated_at,
            rtt_map,
            self_device_id,
        )
    }
}

#[derive(Debug, Clone)]
struct RelaySessionContext {
    session_id: Uuid,
    controller_spki_sha256: String,
    grant_expires_at: Option<DateTime<Utc>>,
}

/// Production [`RelayTicketProvider`] backed by the engine's configured Control Server HTTP API
/// (`POST /api/v1/relay/ticket`) whenever authenticated.
struct ControlServerEngineRelayTicketProvider {
    shared: Arc<RwLock<SharedState>>,
    allowed_relay_origins: Vec<String>,
    http: reqwest::Client,
    http_no_proxy: reqwest::Client,
    session_contexts: RwLock<HashMap<String, RelaySessionContext>>,
}

impl fmt::Debug for ControlServerEngineRelayTicketProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlServerEngineRelayTicketProvider")
            .field("allowed_relay_origins", &self.allowed_relay_origins)
            .finish()
    }
}

impl ControlServerEngineRelayTicketProvider {
    fn new(shared: Arc<RwLock<SharedState>>, allowed_relay_origins: Vec<String>) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let http_no_proxy = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            shared,
            allowed_relay_origins,
            http,
            http_no_proxy,
            session_contexts: RwLock::new(HashMap::new()),
        }
    }

    fn http_for_url(&self, base_url: &str) -> &reqwest::Client {
        let rest = base_url
            .trim()
            .strip_prefix("http://")
            .or_else(|| base_url.trim().strip_prefix("https://"))
            .unwrap_or(base_url.trim());
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = if let Some(inner) = authority.strip_prefix('[') {
            inner.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if host.eq_ignore_ascii_case("localhost")
            || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
        {
            &self.http_no_proxy
        } else {
            &self.http
        }
    }

    fn register_session_context(
        &self,
        target_device_id: &str,
        session_id: Uuid,
        controller_spki_sha256: String,
        grant_expires_at: Option<DateTime<Utc>>,
    ) {
        let target = target_device_id.trim();
        let spki = controller_spki_sha256.trim();
        if target.is_empty() || spki.is_empty() || session_id.is_nil() {
            return;
        }
        if let Ok(mut guard) = self.session_contexts.write() {
            if guard.len() >= 128 && !guard.contains_key(target) {
                if let Some(first) = guard.keys().next().cloned() {
                    guard.remove(&first);
                }
            }
            guard.insert(
                target.to_string(),
                RelaySessionContext {
                    session_id,
                    controller_spki_sha256: spki.to_string(),
                    grant_expires_at,
                },
            );
        }
    }

    fn clear_session_contexts(&self) {
        if let Ok(mut guard) = self.session_contexts.write() {
            guard.clear();
        }
    }
}

#[async_trait::async_trait]
impl RelayTicketProvider for ControlServerEngineRelayTicketProvider {
    async fn acquire_ticket(
        &self,
        req: &RouteRequest,
    ) -> Result<Option<RelayTicket>, TransportError> {
        let (server_url, access_token) = {
            let guard = self.shared.read().unwrap_or_else(|e| e.into_inner());
            let Some(token) = guard
                .persisted
                .access_token
                .clone()
                .filter(|s| !s.trim().is_empty())
            else {
                return Ok(None);
            };
            (guard.persisted.server_url.clone(), token)
        };

        let base_url = normalize_base_url(&server_url)
            .map_err(|err| TransportError::DialFailed(format!("控制服务器地址无效: {err}")))?;

        // I14: NEVER fabricate a random session_id or substitute local host_spki_sha256.
        // Require a real authorized session context registered via `prepare_route_with_session`
        // or `register_relay_session_context`.
        let ctx = {
            let guard = self
                .session_contexts
                .read()
                .unwrap_or_else(|e| e.into_inner());
            guard.get(&req.target_device_id).cloned()
        };
        let Some(ctx) = ctx else {
            let has_relay_candidate = req
                .candidates
                .iter()
                .any(|c| c.candidate_type == CandidateType::Relay);
            if has_relay_candidate {
                return Err(TransportError::DialFailed(
                    "缺少已注册的授权会话上下文 (session_id / controller_spki)，请先调用 prepare_route_with_session 或 register_relay_session_context"
                        .to_string(),
                ));
            }
            return Ok(None);
        };
        if let Some(exp) = ctx.grant_expires_at {
            if exp <= Utc::now() {
                return Err(TransportError::DialFailed(
                    "关联会话授权 Grant 已过期，拒绝向控制服务器申请中转票据".to_string(),
                ));
            }
        }

        let payload = RelayTicketRequest {
            session_id: ctx.session_id,
            target_device_id: req.target_device_id.clone(),
            controller_spki_sha256: ctx.controller_spki_sha256,
        };
        let resp = self
            .http_for_url(&base_url)
            .post(format!("{base_url}/api/v1/relay/ticket"))
            .bearer_auth(&access_token)
            .json(&payload)
            .send()
            .await
            .map_err(|err| {
                TransportError::DialFailed(format!("请求控制服务器中转票据失败: {err}"))
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let detail = resp.text().await.unwrap_or_default();
            return Err(TransportError::DialFailed(format!(
                "控制服务器拒绝签发中转票据 ({status}): {detail}"
            )));
        }

        let mut ticket = resp.json::<RelayTicket>().await.map_err(|err| {
            TransportError::DialFailed(format!("解析控制服务器中转票据失败: {err}"))
        })?;
        // N10: Resolve relative relay paths and enforce trusted origin pinning fail-closed BEFORE
        // returning the ticket to the controller relay bridge.
        ticket.relay_url = resolve_and_verify_controller_relay_url(
            &ticket.relay_url,
            &base_url,
            &self.allowed_relay_origins,
        )?;
        Ok(Some(ticket))
    }

    fn grant_expires_at(&self, req: &RouteRequest) -> Option<DateTime<Utc>> {
        self.session_contexts
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&req.target_device_id)
            .and_then(|ctx| ctx.grant_expires_at)
    }
}

fn should_require_grant_for_tools(
    policy: RemoteAuthPolicy,
    has_active_control_account: bool,
) -> bool {
    policy != RemoteAuthPolicy::LanLocalTrust || has_active_control_account
}

const ENGINE_EVENT_BROADCAST_CAPACITY: usize = 1024;
const MAX_REVOKED_SESSION_JOURNAL_ENTRIES: usize = 4096;

/// Durable revocation journal record retained on [`LinkPulseEngine`] so desktop consumers that
/// experience `broadcast::RecvError::Lagged` during high-volume reconnect bursts can recover
/// EVERY missed `SessionGrantRevoked` event deterministically without dropping hosted media
/// disconnection or tool teardown (C13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedSessionEventRecord {
    pub seq: u64,
    pub session_id: Uuid,
    pub target_device_id: String,
    pub assist_id: Option<Uuid>,
    pub reason: Option<String>,
}

#[derive(Debug, Default)]
struct RevokedSessionJournal {
    next_seq: u64,
    entries: VecDeque<RevokedSessionEventRecord>,
    revoked_ids: HashSet<Uuid>,
}

impl RevokedSessionJournal {
    fn record(
        &mut self,
        session_id: Uuid,
        target_device_id: String,
        assist_id: Option<Uuid>,
        reason: Option<String>,
    ) -> RevokedSessionEventRecord {
        self.next_seq = self.next_seq.saturating_add(1);
        let rec = RevokedSessionEventRecord {
            seq: self.next_seq,
            session_id,
            target_device_id,
            assist_id,
            reason,
        };
        if !session_id.is_nil() {
            self.revoked_ids.insert(session_id);
        }
        while self.entries.len() >= MAX_REVOKED_SESSION_JOURNAL_ENTRIES {
            self.entries.pop_front();
        }
        self.entries.push_back(rec.clone());
        rec
    }

    fn latest_seq(&self) -> u64 {
        self.next_seq
    }

    fn since(&self, after_seq: u64) -> (u64, Vec<RevokedSessionEventRecord>) {
        let missed = self
            .entries
            .iter()
            .filter(|rec| rec.seq > after_seq)
            .cloned()
            .collect();
        (self.next_seq, missed)
    }

    fn is_revoked(&self, session_id: Uuid) -> bool {
        !session_id.is_nil() && self.revoked_ids.contains(&session_id)
    }
}

pub struct LinkPulseEngine {
    store: Arc<dyn CredentialStore>,
    trust_store: Arc<TrustStore>,
    host_control: Arc<dyn HostControlContract>,
    account_provider: Option<Arc<dyn AccountDirectoryProvider>>,
    default_account_directory: Option<Arc<ControlServerAccountDirectory>>,
    session_authority: Arc<DefaultSessionAuthority>,
    route_selector: RwLock<Arc<UnifiedRouteSelector>>,
    default_relay_ticket_provider: Arc<ControlServerEngineRelayTicketProvider>,
    default_relay_transport: Arc<P2pRelayTransport>,
    allowed_relay_origins: Vec<String>,
    shared: Arc<RwLock<SharedState>>,
    discovery: Option<Arc<LanDiscovery>>,
    lan_pair_server: Option<Arc<LanPairingServer>>,
    host_transfer_manager: Option<Arc<TransferManager>>,
    relay_host_tunnels: Arc<StdMutex<HashMap<(Uuid, Uuid), ManagedRelayHostTunnel>>>,
    _rtt_responder: Option<RttResponder>,
    signaling: AsyncMutex<Option<SignalingRuntime>>,
    events_tx: broadcast::Sender<EngineEvent>,
    revoked_journal: StdMutex<RevokedSessionJournal>,
    background_tasks: AsyncMutex<Vec<JoinHandle<()>>>,
}

impl Drop for LinkPulseEngine {
    fn drop(&mut self) {
        self.cancel_all_relay_host_tunnels();
    }
}

impl LinkPulseEngine {
    pub async fn start(config: EngineConfig) -> Result<Arc<Self>, CoreError> {
        let store: Arc<dyn CredentialStore> = match config.secret_vault.clone() {
            Some(vault) => Arc::new(FileCredentialStore::with_vault(&config.data_dir, vault)),
            None => Arc::new(FileCredentialStore::new(&config.data_dir)),
        };
        Self::start_with_store(config, store).await
    }

    pub async fn start_with_store(
        config: EngineConfig,
        store: Arc<dyn CredentialStore>,
    ) -> Result<Arc<Self>, CoreError> {
        let mut persisted = store.load()?;
        if let Some(ref url_override) = config.server_url_override {
            persisted.server_url = normalize_base_url(url_override)?;
        }
        if persisted.server_url.trim().is_empty() {
            persisted.server_url = DEFAULT_SERVER_URL.to_string();
        }

        let trust_store_existed = config.data_dir.join("linkpulse_trust.json").exists();
        let trust_store = Arc::new(TrustStore::open(&config.data_dir)?);
        let effective_policy = if trust_store_existed {
            trust_store.auth_policy()
        } else {
            trust_store.set_auth_policy(config.auth_policy)?;
            config.auth_policy
        };

        // Wire real ControlServerAccountDirectory automatically unless a custom AccountDirectoryProvider
        // was injected by the caller or test harness.
        let (effective_account_provider, default_account_directory): (
            Option<Arc<dyn AccountDirectoryProvider>>,
            Option<Arc<ControlServerAccountDirectory>>,
        ) = match config.account_provider.clone() {
            Some(custom) => (Some(custom), None),
            None => match ControlClient::new(&persisted.server_url) {
                Ok(client) => {
                    let dir = Arc::new(match persisted.access_token.clone() {
                        Some(tok) => ControlServerAccountDirectory::with_credentials(
                            client,
                            tok,
                            persisted.user.clone(),
                        ),
                        None => ControlServerAccountDirectory::new(client),
                    });
                    let trait_obj: Arc<dyn AccountDirectoryProvider> = dir.clone();
                    (Some(trait_obj), Some(dir))
                }
                Err(_) => (None, None),
            },
        };

        // Initial probe_port placeholder: ControllerOnly strictly uses `0` and never binds an RTT
        // responder; HostAndController multiplexes RTT onto the `:48192` UDP discovery socket
        // (or falls back to an ephemeral responder only when UDP discovery is disabled).
        let initial_probe_port = if config.role.can_host() && config.enable_udp_discovery {
            config.udp_discovery_port
        } else {
            0
        };

        let name_override = config
            .device_name_override
            .clone()
            .or_else(|| persisted.device_name.clone());
        let profile = LocalMachineProfile::detect(
            persisted.device_id.clone(),
            name_override,
            config.host_port,
            initial_probe_port,
        );

        let initial_host_status = config.host_control.status().await.ok();
        // Security invariant (P0-6): never fabricate a fake `spki-<64hex>` when the streaming engine
        // is not ready yet; remain `None` until an explicit config override or real engine SPKI exists.
        let mut host_spki_sha256 = config
            .host_spki_sha256
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                initial_host_status
                    .as_ref()
                    .and_then(|s| s.host_spki_sha256.clone())
                    .filter(|s| !s.trim().is_empty())
            });

        #[cfg(debug_assertions)]
        let effective_auto_approve = config.auto_approve_lan_pair;
        #[cfg(not(debug_assertions))]
        let effective_auto_approve = false;

        let should_connect = persisted.access_token.is_some();
        let initial_account_id = persisted.user.as_ref().map(|u| u.user_id.clone());
        let local_device_id = profile.device_id.clone();

        let grant_verifier: Option<Arc<dyn SessionGrantVerifier>> = default_account_directory
            .as_ref()
            .map(|dir| {
                Arc::new(ControlServerGrantVerifier::new(Arc::clone(dir)))
                    as Arc<dyn SessionGrantVerifier>
            });
        let has_active_control_account =
            persisted.access_token.is_some() && persisted.user.is_some() && grant_verifier.is_some();

        let session_authority = Arc::new(
            DefaultSessionAuthority::new(local_device_id.clone(), Arc::clone(&trust_store))
                .with_local_account(initial_account_id)
                .with_account_provider(effective_account_provider.clone())
                .with_grant_verifier(grant_verifier)
                .with_require_grant_for_tools(should_require_grant_for_tools(
                    effective_policy,
                    has_active_control_account,
                )),
        );

        let (pair_incoming_tx, mut pair_incoming_rx) =
            mpsc::unbounded_channel::<LanPairIncomingEvent>();

        let mut bound_lan_ctrl_port = config.lan_ctrl_port;
        let mut host_transfer_manager: Option<Arc<TransferManager>> = None;
        let lan_pair_server = if config.role.can_host() && config.enable_lan_pair_server {
            let explicit_tls_identity = config.lan_pair_tls_identity.clone();
            let tls_identity = match explicit_tls_identity.as_ref() {
                Some(identity) => Some(identity.clone()),
                None => {
                    let mut sans: Vec<&str> = vec!["localhost", "127.0.0.1", "::1"];
                    let local_ip = profile.local_ip.trim();
                    if !local_ip.is_empty() && !sans.contains(&local_ip) {
                        sans.push(local_ip);
                    }
                    match generate_self_signed_identity(&profile.device_id, &sans) {
                        Ok(identity) => Some(identity),
                        Err(err) => {
                            tracing::error!(
                                error = %err,
                                "Failed to generate TLS 1.3 identity for :48191 unified server; refusing insecure plaintext HTTP fallback"
                            );
                            None
                        }
                    }
                }
            };

            if let Some(mut tls_identity) = tls_identity {
                // If an explicit TLS identity was supplied together with an explicit `config.host_spki_sha256`
                // override, keep `meta.host_spki_sha256` equal to that explicit override so `start_tls_with_bus`
                // enforces strict consistency. NEVER substitute `initial_host_status.host_spki_sha256` (which is
                // the separate `:48184` media engine cert SPKI on split-cert Windows/macOS hosts!) here, or
                // `:48191` fails to bind whenever the media engine is already running at startup.
                let explicit_host_spki = config
                    .host_spki_sha256
                    .clone()
                    .filter(|s| !s.trim().is_empty());
                let pair_meta_spki = if explicit_tls_identity.is_some() {
                    explicit_host_spki.unwrap_or_else(|| tls_identity.spki_sha256.clone())
                } else {
                    tls_identity.spki_sha256.clone()
                };
                tls_identity.device_id = profile.device_id.clone();

                let mut meta = LanPairHostMetadata::new(
                    profile.device_id.clone(),
                    profile.device_name.clone(),
                    profile.os,
                    profile.local_ip.clone(),
                    pair_meta_spki,
                );
                meta.allow_remote = persisted.allow_remote;
                meta.stream_http_port = profile.host_port;
                meta.stream_https_port = profile.host_port.saturating_sub(5);
                meta.lan_ctrl_port = config.lan_ctrl_port;
                meta.auth_policy = effective_policy;
                meta.auto_approve_lan_pair = effective_auto_approve;
                meta.account_id = persisted.user.as_ref().map(|u| u.user_id.clone());
                meta.account_hash = persisted
                    .user
                    .as_ref()
                    .map(|u| compute_account_hash(&u.user_id));
                if let Some(ref st) = initial_host_status {
                    if st.engine_installed || st.engine_running {
                        meta.capabilities = st.capabilities.clone();
                    }
                    if meta.capabilities.media_spki_sha256.is_none() {
                        meta.capabilities.media_spki_sha256 = st
                            .host_spki_sha256
                            .as_deref()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned);
                    }
                }
                meta.capabilities.tools = default_tool_capabilities();

                // C11: Construct ONE shared Arc<TransferManager> for BOTH FileTransferModule and
                // BusServer::with_transfer_sink whenever the caller did not supply custom overrides,
                // guaranteeing host clipboard file handoff and file transfer share the exact same
                // TransferManager instance with ZERO NoopTransferSink fallback.
                let (bus_registry, bus_transfer_sink, constructed_manager) = match (
                    config.business_registry.clone(),
                    config.transfer_sink.clone(),
                ) {
                    (Some(registry), Some(sink)) => (registry, Some(sink), None),
                    (Some(registry), None) => {
                        let shared_mgr = Arc::new(TransferManager::default());
                        let default_sink: Arc<dyn TransferSink> =
                            Arc::clone(&shared_mgr) as Arc<dyn TransferSink>;
                        (registry, Some(default_sink), Some(shared_mgr))
                    }
                    (None, Some(sink)) => {
                        let shared_mgr = Arc::new(TransferManager::default());
                        let (registry, _) =
                            build_default_registry_with_manager(Arc::clone(&shared_mgr));
                        (Arc::new(registry), Some(sink), Some(shared_mgr))
                    }
                    (None, None) => {
                        let shared_mgr = Arc::new(TransferManager::default());
                        let (registry, default_sink) =
                            build_default_registry_with_manager(Arc::clone(&shared_mgr));
                        (Arc::new(registry), Some(default_sink), Some(shared_mgr))
                    }
                };

                let tls_cfg = BusTlsServerConfig {
                    identity: tls_identity,
                    require_client_auth: false,
                };
                match LanPairingServer::start_tls_with_bus(
                    config.lan_ctrl_port,
                    tls_cfg,
                    meta,
                    Arc::clone(&trust_store),
                    Arc::clone(&config.host_control),
                    config.otp_cipher.clone(),
                    effective_account_provider.clone(),
                    Some(pair_incoming_tx),
                    Arc::clone(&session_authority) as Arc<dyn SessionAuthority>,
                    bus_registry,
                    bus_transfer_sink,
                )
                .await
                {
                    Ok(server) => {
                        bound_lan_ctrl_port = server.port();
                        if let Some(tls_spki) = server.tls_spki_sha256() {
                            host_spki_sha256 = Some(tls_spki.to_string());
                        }
                        host_transfer_manager = constructed_manager;
                        Some(server)
                    }
                    Err(err) => {
                        tracing::error!(
                            error = %err,
                            "Failed to start unified TLS 1.3 :48191 pairing & business bus server; refusing plaintext HTTP fallback"
                        );
                        None
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        let (events_tx, _) = broadcast::channel(ENGINE_EVENT_BROADCAST_CAPACITY);
        let shared = Arc::new(RwLock::new(SharedState {
            persisted,
            profile,
            role: config.role,
            auth_policy: effective_policy,
            #[cfg(debug_assertions)]
            auto_approve_lan_pair: effective_auto_approve,
            host_spki_sha256,
            lan_ctrl_port: bound_lan_ctrl_port,
            connection_state: ConnectionState::Disconnected,
            server_devices: HashMap::new(),
            server_updated_at: HashMap::new(),
            rtt_map: HashMap::new(),
            host_capabilities_cache: HashMap::new(),
            local_host_capabilities: None,
            qr_poll_tokens: HashMap::new(),
            active_sessions: 0,
        }));

        let initial_announcement = {
            let guard = shared.read().expect("shared state poisoned");
            guard.build_announcement()
        };

        let discovery = if let Some(custom_backend) = config.discovery_backend {
            let udp = if config.enable_udp_discovery {
                crate::discovery::UdpBroadcastDiscovery::start(
                    config.udp_discovery_port,
                    initial_announcement.clone(),
                )
                .ok()
                .map(Arc::new)
            } else {
                None
            };
            let mut backend_ann = initial_announcement;
            if let Some(ref u) = udp {
                backend_ann.probe_port = if config.role.can_host() {
                    u.local_addr().port()
                } else {
                    0
                };
            }
            let _ = custom_backend.update_announcement(&backend_ann);
            Some(Arc::new(LanDiscovery::with_backend(custom_backend, udp)))
        } else if config.enable_mdns || config.enable_udp_discovery {
            match LanDiscovery::start_with_options(
                initial_announcement,
                config.enable_mdns,
                config.enable_udp_discovery,
                config.udp_discovery_port,
            ) {
                Ok(disc) => Some(Arc::new(disc)),
                Err(err) => {
                    tracing::warn!(error = %err, "LAN discovery unavailable; continuing with TrustStore / optional Control Server");
                    None
                }
            }
        } else {
            None
        };

        // Strictly gate RTT responder by DeviceRole:
        // - ControllerOnly: never starts any RTT responder (`probe_port = 0`).
        // - HostAndController: reuses the bound `:48192` UDP discovery socket (never double-binds
        //   `:48192` and never binds legacy `47990`); only starts an ephemeral responder if UDP
        //   discovery is disabled.
        let (resolved_probe_port, rtt_responder) = if !config.role.can_host() {
            (0u16, None)
        } else if let Some(udp_port) = discovery.as_ref().and_then(|d| d.udp_local_port()) {
            (udp_port, None)
        } else {
            let responder = RttResponder::start(None)
                .await
                .map_err(|err| CoreError::Network(format!("failed to bind ephemeral RTT probe port: {err}")))?;
            let port = responder.port();
            (port, Some(responder))
        };

        {
            let mut guard = shared.write().expect("shared state poisoned");
            if guard.profile.probe_port != resolved_probe_port {
                guard.profile.probe_port = resolved_probe_port;
                let updated_ann = guard.build_announcement();
                drop(guard);
                if let Some(ref disc) = discovery {
                    let _ = disc.update_announcement(&updated_ann);
                }
            }
        }

        let allowed_relay_origins = config.allowed_relay_origins.clone();
        let initial_server_url = shared
            .read()
            .expect("shared state poisoned")
            .persisted
            .server_url
            .clone();
        let default_relay_ticket_provider = Arc::new(ControlServerEngineRelayTicketProvider::new(
            Arc::clone(&shared),
            allowed_relay_origins.clone(),
        ));
        let default_relay_provider: Arc<dyn RelayTicketProvider> = match config.relay_ticket_provider
        {
            Some(custom_provider) => custom_provider,
            None => Arc::clone(&default_relay_ticket_provider) as Arc<dyn RelayTicketProvider>,
        };
        let default_relay_transport = Arc::new(
            P2pRelayTransport::new(P2pRelayConfig::default())
                .with_ticket_provider(default_relay_provider)
                .with_trusted_server_url(initial_server_url)
                .with_allowed_relay_origins(allowed_relay_origins.clone()),
        );
        let fallback_transport: Arc<dyn TransportLayer> = match config.relay_transport {
            Some(custom) => custom,
            None => Arc::clone(&default_relay_transport) as Arc<dyn TransportLayer>,
        };
        let route_selector = RwLock::new(Arc::new(UnifiedRouteSelector::with_fallback(
            fallback_transport,
        )));

        let engine = Arc::new(Self {
            store,
            trust_store,
            host_control: config.host_control,
            account_provider: effective_account_provider,
            default_account_directory,
            session_authority,
            route_selector,
            default_relay_ticket_provider,
            default_relay_transport,
            allowed_relay_origins,
            shared,
            discovery,
            lan_pair_server,
            host_transfer_manager,
            relay_host_tunnels: Arc::new(StdMutex::new(HashMap::new())),
            _rtt_responder: rtt_responder,
            signaling: AsyncMutex::new(None),
            events_tx,
            revoked_journal: StdMutex::new(RevokedSessionJournal::default()),
            background_tasks: AsyncMutex::new(Vec::new()),
        });

        // Forward incoming Track A LAN pairing notifications into EngineEvent::LanPairIncoming.
        {
            let events_tx_pair = engine.events_tx.clone();
            let mut tasks = engine.background_tasks.lock().await;
            tasks.push(tokio::spawn(async move {
                while let Some(ev) = pair_incoming_rx.recv().await {
                    let _ = events_tx_pair.send(EngineEvent::LanPairIncoming {
                        request_id: ev.request_id,
                        client_device_id: ev.client_device_id,
                        client_name: ev.client_name,
                        client_os: ev.client_os,
                        client_spki_sha256: ev.client_spki_sha256,
                        sas_code: ev.sas_code,
                        requested_permission: ev.requested_permission,
                        expires_at: ev.expires_at,
                    });
                }
            }));
        }

        engine.sync_protected_discovery_hosts();
        engine.spawn_background_workers(config.rtt_probe_interval).await;

        // Only open Control Server WS when explicitly signed in (LAN-first zero-account by default).
        if should_connect {
            engine.start_signaling().await;
        }

        Ok(engine)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.events_tx.subscribe()
    }

    /// Records a `SessionGrantRevoked` event into the durable in-memory revocation journal
    /// BEFORE broadcasting it to subscribers, so lagged desktop consumers can recover every
    /// missed revocation deterministically on `broadcast::RecvError::Lagged` (C13).
    pub fn record_and_broadcast_session_grant_revoked(
        &self,
        session_id: Uuid,
        target_device_id: String,
        assist_id: Option<Uuid>,
        reason: Option<String>,
    ) -> u64 {
        let seq = {
            let mut guard = self
                .revoked_journal
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard
                .record(
                    session_id,
                    target_device_id.clone(),
                    assist_id,
                    reason.clone(),
                )
                .seq
        };
        let _ = self.events_tx.send(EngineEvent::SessionGrantRevoked {
            session_id,
            target_device_id,
            assist_id,
            reason,
        });
        seq
    }

    /// Returns the latest monotonic sequence number recorded in the revocation journal (C13).
    pub fn latest_revoked_session_seq(&self) -> u64 {
        self.revoked_journal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .latest_seq()
    }

    /// Returns `(latest_seq, missed_records)` for all `SessionGrantRevoked` events strictly
    /// newer than `after_seq`, enabling lossless desktop recovery after broadcast lag (C13).
    pub fn recent_revoked_sessions_since(
        &self,
        after_seq: u64,
    ) -> (u64, Vec<RevokedSessionEventRecord>) {
        self.revoked_journal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .since(after_seq)
    }

    /// Returns true if `session_id` has been marked revoked on this engine instance (C13).
    pub fn is_session_revoked(&self, session_id: Uuid) -> bool {
        self.revoked_journal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_revoked(session_id)
    }

    pub fn trust_store(&self) -> Arc<TrustStore> {
        Arc::clone(&self.trust_store)
    }

    pub fn host_control(&self) -> Arc<dyn HostControlContract> {
        Arc::clone(&self.host_control)
    }

    pub fn session_authority(&self) -> Arc<DefaultSessionAuthority> {
        Arc::clone(&self.session_authority)
    }

    pub fn route_selector(&self) -> Arc<UnifiedRouteSelector> {
        Arc::clone(
            &self
                .route_selector
                .read()
                .expect("route_selector lock poisoned"),
        )
    }

    /// Installs a custom relay/P2P fallback [`TransportLayer`] into this engine's
    /// [`UnifiedRouteSelector`] so [`Self::prepare_route`] and [`Self::request_session_grant_prepared`]
    /// seamlessly use it when direct LAN and virtual-mesh paths are unavailable.
    pub fn install_relay_transport(&self, transport: Arc<dyn TransportLayer>) {
        self.set_relay_transport(Some(transport));
    }

    /// Returns the configured explicit allowlist of additional trusted relay origins (N10).
    pub fn allowed_relay_origins(&self) -> &[String] {
        &self.allowed_relay_origins
    }

    /// Replaces or clears the relay fallback [`TransportLayer`] on this engine's
    /// [`UnifiedRouteSelector`]. Passing `None` restores the built-in Control Server
    /// [`P2pRelayTransport`] fallback.
    pub fn set_relay_transport(&self, transport: Option<Arc<dyn TransportLayer>>) {
        let fallback: Arc<dyn TransportLayer> = match transport {
            Some(custom) => custom,
            None => {
                self.default_relay_transport
                    .set_trusted_server_url(Some(self.server_url()));
                Arc::clone(&self.default_relay_transport) as Arc<dyn TransportLayer>
            }
        };
        let mut guard = self
            .route_selector
            .write()
            .expect("route_selector lock poisoned");
        *guard = Arc::new(UnifiedRouteSelector::with_fallback(fallback));
    }

    /// Associates a verified `session_id` and `controller_spki_sha256` with `target_device_id`
    /// so the built-in Control Server relay ticket provider can request SPKI-bound relay tickets
    /// during [`Self::prepare_route`].
    pub fn register_relay_session_context(
        &self,
        target_device_id: &str,
        session_id: Uuid,
        controller_spki_sha256: String,
    ) {
        self.register_relay_session_context_with_expiry(
            target_device_id,
            session_id,
            controller_spki_sha256,
            None,
        );
    }

    /// Associates a verified `session_id`, `controller_spki_sha256`, and optional authoritative
    /// `grant_expires_at` deadline with `target_device_id` so the built-in Control Server relay
    /// ticket provider requests SPKI-bound relay tickets and caps tunnel lifetime to
    /// `min(ticket.expires_at, grant_expires_at)`.
    pub fn register_relay_session_context_with_expiry(
        &self,
        target_device_id: &str,
        session_id: Uuid,
        controller_spki_sha256: String,
        grant_expires_at: Option<DateTime<Utc>>,
    ) {
        self.default_relay_ticket_provider
            .register_session_context(
                target_device_id,
                session_id,
                controller_spki_sha256,
                grant_expires_at,
            );
    }

    /// Returns the embedded unified `:48191` [`BusServerHandle`] when hosting is active.
    pub fn bus_handle(&self) -> Option<Arc<BusServerHandle>> {
        self.lan_pair_server.as_ref().and_then(|s| s.bus_handle())
    }

    /// Returns the shared host-side [`TransferManager`] constructed for the unified `:48191`
    /// business bus when the engine built its own default [`TransferManager`] (C11).
    pub fn host_transfer_manager(&self) -> Option<Arc<TransferManager>> {
        self.host_transfer_manager.as_ref().map(Arc::clone)
    }

    /// Returns the live authorized sessions currently active on this host's unified `:48191`
    /// TLS 1.3 + HTTP/2 business bus listener, excluding revoked, cancelled, or expired sessions
    /// (C13 / I18).
    pub fn active_hosted_bus_sessions(&self) -> Vec<LiveAuthorizedBusSession> {
        self.bus_handle()
            .map(|bus| bus.active_authorized_sessions())
            .unwrap_or_default()
    }

    /// Returns the number of currently active managed host-side [`RelayHostTunnel`] tasks (I14).
    pub fn active_relay_host_tunnel_count(&self) -> usize {
        self.prune_relay_host_tunnels();
        self.relay_host_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Validates an incoming business-bus [`RelayTicket`] targeting this host and spawns a
    /// managed background [`RelayHostTunnel::connect`] bridging the Control Server's relay
    /// endpoint to this host's local `:48191` TLS 1.3 + HTTP/2 bus listener (`127.0.0.1:<port>`).
    ///
    /// Returns:
    /// - `Ok(true)` when a new managed tunnel task is spawned for `(session_id, ticket_id)`
    /// - `Ok(false)` when a live tunnel for `(session_id, ticket_id)` is already active (deduplicated)
    /// - `Err(_)` when validation fails (target mismatch, non-business ticket, expired/revoked
    ///   ticket or session, invalid relay endpoint, or `:48191` bus listener unavailable).
    pub async fn handle_relay_tunnel_request(
        &self,
        mut ticket: RelayTicket,
    ) -> Result<bool, CoreError> {
        let now = Utc::now();
        if ticket.ticket_id.is_nil() || ticket.session_id.is_nil() {
            return Err(CoreError::InvalidConfig(
                "中转隧道请求缺少有效的 ticket_id 或 session_id".to_string(),
            ));
        }

        let (local_device_id, server_url) = {
            let guard = self.shared.read().expect("shared state poisoned");
            (
                guard.profile.device_id.clone(),
                guard.persisted.server_url.clone(),
            )
        };
        if ticket.target_device_id.trim() != local_device_id {
            return Err(CoreError::InvalidConfig(format!(
                "中转隧道请求目标设备不匹配: ticket={}, local={local_device_id}",
                ticket.target_device_id
            )));
        }
        if !ticket.supports_business_bus {
            return Err(CoreError::InvalidConfig(
                "中转票据不支持业务总线 (supports_business_bus=false)，拒绝建立主机中转隧道"
                    .to_string(),
            ));
        }
        if ticket.expires_at <= now {
            return Err(CoreError::Transport(
                "中转票据已过期，拒绝建立主机中转隧道".to_string(),
            ));
        }
        if let Err(err) = format_lprelay_handshake(&ticket) {
            return Err(CoreError::InvalidConfig(err.to_string()));
        }

        let Some(bus_handle) = self.bus_handle() else {
            return Err(CoreError::Transport(
                "本机未启用 :48191 业务总线监听，无法建立主机中转隧道".to_string(),
            ));
        };
        let Some(bound_lan_ctrl_port) = self.lan_ctrl_port().filter(|p| *p > 0) else {
            return Err(CoreError::Transport(
                "本机 :48191 业务总线监听端口不可用，无法建立主机中转隧道".to_string(),
            ));
        };

        if bus_handle.is_session_revoked(ticket.session_id)
            || bus_handle.is_spki_revoked(&ticket.controller_spki_sha256)
        {
            return Err(CoreError::Transport(
                "关联会话或主控端 SPKI 已被撤销，拒绝建立主机中转隧道".to_string(),
            ));
        }

        let grant_expires_at = self.session_authority.grant_expires_at(ticket.session_id);
        if grant_expires_at.is_some_and(|exp| exp <= now) {
            return Err(CoreError::Transport(
                "关联会话授权已过期，拒绝建立主机中转隧道".to_string(),
            ));
        }

        // N10: Strictly resolve relative relay paths against `server_url` and enforce origin
        // pinning + anti-downgrade against `server_url` / `self.allowed_relay_origins` BEFORE
        // spawning `RelayHostTunnel::connect` (zero outbound dial on untrusted relay endpoints!).
        let resolved_url = resolve_and_verify_trusted_relay_url(
            &ticket.relay_url,
            &server_url,
            &self.allowed_relay_origins,
        )
        .map_err(|err| CoreError::Transport(err.to_string()))?;
        match RelayEndpoint::parse(&resolved_url)
            .map_err(|err| CoreError::Transport(err.to_string()))?
        {
            RelayEndpoint::WebSocket { .. } => {}
            RelayEndpoint::TicketTcp { .. } => {
                return Err(CoreError::Transport(
                    "RelayHostTunnel 仅支持鉴权 WebSocket 中继端点 (ws:// / wss://)".to_string(),
                ));
            }
        }
        ticket.relay_url = resolved_url;

        let local_bus_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, bound_lan_ctrl_port));
        let key = (ticket.session_id, ticket.ticket_id);
        let effective_expires_at = match grant_expires_at {
            Some(grant_exp) => ticket.expires_at.min(grant_exp),
            None => ticket.expires_at,
        };

        let mut guard = self
            .relay_host_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        prune_relay_host_tunnels_locked(&mut guard, now);

        if guard.contains_key(&key) {
            return Ok(false);
        }
        if guard.len() >= MAX_ACTIVE_RELAY_HOST_TUNNELS {
            return Err(CoreError::Transport(format!(
                "活跃主机中转隧道数已达上限 ({MAX_ACTIVE_RELAY_HOST_TUNNELS})"
            )));
        }

        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let cancel_tx_for_cleanup = cancel_tx.clone();
        let tunnel_slot: Arc<StdMutex<Option<Arc<RelayHostTunnel>>>> =
            Arc::new(StdMutex::new(None));
        let tunnel_slot_for_task = Arc::clone(&tunnel_slot);
        let tunnels_map = Arc::clone(&self.relay_host_tunnels);

        let task = tokio::spawn(async move {
            let connect_fut = RelayHostTunnel::connect(
                ticket,
                local_bus_addr,
                grant_expires_at,
                DEFAULT_RELAY_HOST_TUNNEL_DIAL_TIMEOUT,
            );
            let connected = tokio::select! {
                biased;
                _ = wait_watch_true_engine(&mut cancel_rx) => None,
                res = connect_fut => {
                    match res {
                        Ok(tunnel) => Some(Arc::new(tunnel)),
                        Err(err) => {
                            tracing::warn!(
                                session_id = %key.0,
                                ticket_id = %key.1,
                                error = %err,
                                "RelayHostTunnel::connect failed"
                            );
                            None
                        }
                    }
                }
            };

            if let Some(tunnel) = connected {
                let cancelled_before_store = {
                    let mut slot = tunnel_slot_for_task
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if *cancel_rx.borrow() {
                        true
                    } else {
                        *slot = Some(Arc::clone(&tunnel));
                        false
                    }
                };

                if cancelled_before_store || *cancel_rx.borrow() {
                    if let Ok(mut slot) = tunnel_slot_for_task.lock() {
                        slot.take();
                    }
                    tunnel.shutdown();
                } else {
                    let wait_closed = async {
                        while !tunnel.is_closed() {
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    };
                    tokio::select! {
                        biased;
                        _ = wait_watch_true_engine(&mut cancel_rx) => {
                            tunnel.shutdown();
                        }
                        _ = wait_closed => {}
                    }
                    if let Ok(mut slot) = tunnel_slot_for_task.lock() {
                        slot.take();
                    }
                    tunnel.shutdown();
                }
            }

            if let Ok(mut map) = tunnels_map.lock() {
                if map
                    .get(&key)
                    .is_some_and(|entry| entry.cancel_tx.same_channel(&cancel_tx_for_cleanup))
                {
                    map.remove(&key);
                }
            }
        });

        guard.insert(
            key,
            ManagedRelayHostTunnel {
                cancel_tx,
                tunnel: tunnel_slot,
                task,
                expires_at: effective_expires_at,
            },
        );
        Ok(true)
    }

    fn prune_relay_host_tunnels(&self) {
        let mut guard = self
            .relay_host_tunnels
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        prune_relay_host_tunnels_locked(&mut guard, Utc::now());
    }

    fn cancel_relay_host_tunnels_for_session(&self, session_id: Uuid) -> usize {
        let removed: Vec<ManagedRelayHostTunnel> = {
            let mut guard = self
                .relay_host_tunnels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let keys: Vec<(Uuid, Uuid)> = guard
                .keys()
                .copied()
                .filter(|(sid, _)| *sid == session_id)
                .collect();
            let mut entries = Vec::with_capacity(keys.len());
            for key in keys {
                if let Some(entry) = guard.remove(&key) {
                    entries.push(entry);
                }
            }
            entries
        };
        let count = removed.len();
        for entry in removed {
            entry.cancel_and_abort();
        }
        count
    }

    fn cancel_all_relay_host_tunnels(&self) {
        let removed: Vec<ManagedRelayHostTunnel> = {
            let mut guard = self
                .relay_host_tunnels
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, entry)| entry).collect()
        };
        for entry in removed {
            entry.cancel_and_abort();
        }
    }

    /// Returns `true` when the unified `:48191` TLS 1.3 + HTTP/2 business bus listener is active.
    pub fn is_bus_enabled(&self) -> bool {
        self.lan_pair_server
            .as_ref()
            .is_some_and(|s| s.is_bus_enabled())
    }

    /// Returns a verified host SPKI SHA-256 fingerprint for `device_id` sourced ONLY from
    /// persisted [`TrustStore`] records or authenticated Control Server account-directory records.
    ///
    /// NEVER returns raw unverified SPKI advertisements received from LAN mDNS/UDP broadcasts.
    pub fn verified_host_spki(&self, device_id: &str) -> Option<String> {
        let target = device_id.trim();
        if target.is_empty() {
            return None;
        }
        if let Some(spki) = self
            .trust_store
            .get_host(target)
            .map(|h| h.spki_sha256)
            .filter(|s| !s.trim().is_empty())
        {
            return Some(spki);
        }
        let guard = self.shared.read().expect("shared state poisoned");
        guard
            .server_devices
            .get(target)
            .and_then(|d| d.spki_sha256.clone())
            .filter(|s| !s.trim().is_empty())
    }

    /// Returns the host-side persisted ordinary-user [`ToolPermission`] ceiling for `spki_sha256`
    /// (fails closed to [`ToolPermission::none`] if untrusted or never explicitly granted).
    pub fn get_controller_tool_permission(&self, spki_sha256: &str) -> ToolPermission {
        self.trust_store.get_controller_tool_permission(spki_sha256)
    }

    /// Explicitly sets persisted ordinary-user [`ToolPermission`] consent for an already trusted
    /// controller in [`TrustStore`]. Never grants tools to an untrusted controller.
    pub fn set_controller_tool_permission(
        &self,
        spki_sha256: &str,
        tool_permission: ToolPermission,
    ) -> Result<(), CoreError> {
        self.trust_store
            .set_controller_tool_permission(spki_sha256, tool_permission)?;
        Ok(())
    }

    /// Explicitly grants persisted ordinary-user [`ToolPermission`] consent for an already trusted
    /// controller in [`TrustStore`], returning the persisted [`ToolPermission`].
    pub fn grant_controller_tool_permission(
        &self,
        spki_sha256: &str,
        tool_permission: ToolPermission,
    ) -> Result<ToolPermission, CoreError> {
        Ok(self
            .trust_store
            .grant_controller_tool_permission(spki_sha256, tool_permission)?)
    }

    /// Resets explicit ordinary-user [`ToolPermission`] consent for a trusted controller back to
    /// [`ToolPermission::none`] without removing its paired media trust record.
    pub fn revoke_controller_tool_permissions(&self, spki_sha256: &str) -> Result<(), CoreError> {
        self.trust_store
            .revoke_controller_tool_permissions(spki_sha256)?;
        Ok(())
    }

    pub fn account_provider(&self) -> Option<Arc<dyn AccountDirectoryProvider>> {
        self.account_provider.clone()
    }

    pub fn device_role(&self) -> DeviceRole {
        self.shared
            .read()
            .expect("shared state poisoned")
            .role
    }

    pub fn lan_ctrl_port(&self) -> Option<u16> {
        self.lan_pair_server.as_ref().map(|s| s.port())
    }

    pub fn is_lan_pair_tls_enabled(&self) -> bool {
        self.lan_pair_server
            .as_ref()
            .is_some_and(|s| s.is_tls_enabled())
    }

    pub fn lan_pair_tls_spki(&self) -> Option<String> {
        self.lan_pair_server
            .as_ref()
            .and_then(|s| s.tls_spki_sha256())
            .map(ToOwned::to_owned)
    }

    pub fn auth_policy(&self) -> RemoteAuthPolicy {
        self.shared
            .read()
            .expect("shared state poisoned")
            .auth_policy
    }

    pub fn auto_approve_lan_pair(&self) -> bool {
        #[cfg(debug_assertions)]
        {
            self.shared
                .read()
                .expect("shared state poisoned")
                .auto_approve_lan_pair
        }
        #[cfg(not(debug_assertions))]
        {
            false
        }
    }

    fn sync_session_authority_tool_grant_policy(&self) {
        let (policy, authenticated) = {
            let guard = self.shared.read().expect("shared state poisoned");
            (
                guard.auth_policy,
                guard.persisted.access_token.is_some() && guard.persisted.user.is_some(),
            )
        };
        let has_active_control_account =
            authenticated && self.default_account_directory.is_some();
        self.session_authority.set_require_grant_for_tools(
            should_require_grant_for_tools(policy, has_active_control_account),
        );
    }

    pub fn set_auth_policy(&self, policy: RemoteAuthPolicy) -> Result<RemoteAuthPolicy, CoreError> {
        self.trust_store.set_auth_policy(policy)?;
        let ann = {
            let mut guard = self.shared.write().expect("shared state poisoned");
            guard.auth_policy = policy;
            guard.build_announcement()
        };
        self.sync_session_authority_tool_grant_policy();
        if let Some(ref server) = self.lan_pair_server {
            server.set_auth_policy(policy);
        }
        if let Some(ref disc) = self.discovery {
            let _ = disc.update_announcement(&ann);
        }
        Ok(policy)
    }

    pub fn auth_state(&self) -> AuthSessionState {
        let guard = self.shared.read().expect("shared state poisoned");
        AuthSessionState {
            authenticated: guard.persisted.access_token.is_some() && guard.persisted.user.is_some(),
            server_url: guard.persisted.server_url.clone(),
            user: guard.persisted.user.clone(),
            connection_state: guard.connection_state,
        }
    }

    pub fn server_url(&self) -> String {
        self.shared
            .read()
            .expect("shared state poisoned")
            .persisted
            .server_url
            .clone()
    }

    pub async fn set_server_url(
        self: &Arc<Self>,
        raw_url: String,
    ) -> Result<AuthSessionState, CoreError> {
        let normalized = normalize_base_url(&raw_url)?;
        let (changed, ann) = {
            let mut guard = self.shared.write().expect("shared state poisoned");
            let changed = guard.persisted.server_url != normalized;
            guard.persisted.server_url = normalized;
            if changed {
                guard.persisted.access_token = None;
                guard.persisted.user = None;
                guard.server_devices.clear();
                guard.server_updated_at.clear();
                guard.rtt_map.clear();
                guard.connection_state = ConnectionState::Disconnected;
            }
            self.store.save(&guard.persisted)?;
            (changed, guard.build_announcement())
        };

        if changed {
            self.cancel_all_relay_host_tunnels();
            self.stop_signaling().await;
            self.default_relay_ticket_provider.clear_session_contexts();
            self.default_relay_transport
                .set_trusted_server_url(Some(self.server_url()));
            if let Some(ref dir) = self.default_account_directory {
                dir.clear_credentials();
                if let Ok(client) = ControlClient::new(&self.server_url()) {
                    dir.update_server_client(client);
                }
            }
            self.session_authority
                .set_account_context(None, self.account_provider.clone());
            self.sync_session_authority_tool_grant_policy();
            if let Some(ref server) = self.lan_pair_server {
                server.set_account_context(None, None, self.account_provider.clone());
            }
            if let Some(ref disc) = self.discovery {
                let _ = disc.update_announcement(&ann);
            }
            self.emit_devices_updated();
            let _ = self
                .events_tx
                .send(EngineEvent::ConnectionStateChanged(ConnectionState::Disconnected));
        }

        Ok(self.auth_state())
    }

    pub async fn register(
        self: &Arc<Self>,
        account: String,
        password: String,
        display_name: Option<String>,
    ) -> Result<AuthResponse, CoreError> {
        let client = self.control_client()?;
        let auth = client
            .register(&RegisterRequest {
                account,
                password,
                display_name,
            })
            .await?;
        self.apply_auth_response(&auth).await?;
        Ok(auth)
    }

    pub async fn login(
        self: &Arc<Self>,
        account: String,
        password: String,
    ) -> Result<AuthResponse, CoreError> {
        let client = self.control_client()?;
        let auth = client.login(&LoginRequest { account, password }).await?;
        self.apply_auth_response(&auth).await?;
        Ok(auth)
    }

    pub async fn logout(self: &Arc<Self>) -> Result<(), CoreError> {
        self.cancel_all_relay_host_tunnels();
        self.stop_signaling().await;
        self.default_relay_ticket_provider.clear_session_contexts();
        let ann = {
            let mut guard = self.shared.write().expect("shared state poisoned");
            guard.persisted.access_token = None;
            guard.persisted.user = None;
            guard.server_devices.clear();
            guard.server_updated_at.clear();
            guard.rtt_map.clear();
            guard.connection_state = ConnectionState::Disconnected;
            self.store.save(&guard.persisted)?;
            guard.build_announcement()
        };
        if let Some(ref dir) = self.default_account_directory {
            dir.clear_credentials();
        }
        self.session_authority
            .set_account_context(None, self.account_provider.clone());
        self.sync_session_authority_tool_grant_policy();
        if let Some(ref server) = self.lan_pair_server {
            server.set_account_context(None, None, self.account_provider.clone());
        }
        if let Some(ref disc) = self.discovery {
            let _ = disc.update_announcement(&ann);
        }
        self.emit_devices_updated();
        let _ = self
            .events_tx
            .send(EngineEvent::ConnectionStateChanged(ConnectionState::Disconnected));
        Ok(())
    }

    pub async fn create_qr_login(&self) -> Result<QrSessionCreateResponse, CoreError> {
        let client = self.control_client()?;
        let (resp, poll_token) = client.create_qr_with_token().await?;
        if let Some(token) = poll_token {
            let mut guard = self.shared.write().expect("shared state poisoned");
            if guard.qr_poll_tokens.len() >= MAX_QR_POLL_TOKENS {
                if let Some(first_key) = guard.qr_poll_tokens.keys().next().cloned() {
                    guard.qr_poll_tokens.remove(&first_key);
                }
            }
            guard.qr_poll_tokens.insert(resp.qr_id.clone(), token);
        }
        Ok(resp)
    }

    pub async fn poll_qr_login(
        self: &Arc<Self>,
        qr_id: &str,
    ) -> Result<QrSessionStatusResponse, CoreError> {
        let poll_token = self
            .shared
            .read()
            .expect("shared state poisoned")
            .qr_poll_tokens
            .get(qr_id)
            .cloned();
        let client = self.control_client()?;
        let status = client
            .poll_qr_with_token(qr_id, poll_token.as_deref())
            .await?;
        if status.status != linkpulse_proto::QrSessionState::Pending {
            let mut guard = self.shared.write().expect("shared state poisoned");
            guard.qr_poll_tokens.remove(qr_id);
        }
        if let Some(ref auth) = status.auth {
            self.apply_auth_response(auth).await?;
        }
        Ok(status)
    }

    pub async fn confirm_qr_login(&self, qr_id: &str) -> Result<QrSessionConfirmResponse, CoreError> {
        let token = self.require_token()?;
        let client = self.control_client()?;
        client.confirm_qr(&token, qr_id).await
    }

    /// Refreshes the device list.
    ///
    /// - When signed in (or backed by an [`AccountDirectoryProvider`]), refreshes remote account devices.
    /// - When unauthenticated (LAN-first mode), triggers an active LAN discovery probe and RTT refresh
    ///   without requiring an account login.
    pub async fn refresh_devices(&self) -> Result<Vec<DeviceInfo>, CoreError> {
        if let Some(ref disc) = self.discovery {
            disc.trigger_probe();
        }

        if let Some(ref provider) = self.account_provider {
            if let Ok(list) = provider.list_account_devices().await {
                let now = Utc::now();
                let mut guard = self.shared.write().expect("shared state poisoned");
                guard.server_devices.clear();
                guard.server_updated_at.clear();
                for dev in list {
                    guard.server_updated_at.insert(dev.device_id.clone(), now);
                    guard.server_devices.insert(dev.device_id.clone(), dev);
                }
            }
        } else if let Ok(token) = self.require_token() {
            let client = self.control_client()?;
            let list = client.list_devices(&token).await?;
            let now = Utc::now();
            let mut guard = self.shared.write().expect("shared state poisoned");
            guard.server_devices.clear();
            guard.server_updated_at.clear();
            for dev in list {
                guard.server_updated_at.insert(dev.device_id.clone(), now);
                guard.server_devices.insert(dev.device_id.clone(), dev);
            }
        }

        self.probe_all_online_once().await;
        let merged = self.devices();
        let _ = self
            .events_tx
            .send(EngineEvent::DevicesUpdated(merged.clone()));
        Ok(merged)
    }

    /// Records a live authenticated `/lp/v1/info` [`LanHostBanner`] so its `lan_ctrl_port` and
    /// `host_capabilities` immediately propagate onto merged [`DeviceInfo`] snapshots.
    pub fn record_host_banner(&self, device_id: &str, banner: &LanHostBanner) {
        let mut caps = banner.capabilities.clone();
        if banner.lan_ctrl_port > 0 {
            caps.lan_ctrl_port = banner.lan_ctrl_port;
        }
        let changed = {
            let mut guard = self.shared.write().expect("shared state poisoned");
            let mut any = false;
            for key in [device_id.trim(), banner.device_id.trim()] {
                if key.is_empty() {
                    continue;
                }
                if guard.host_capabilities_cache.get(key) != Some(&caps) {
                    guard
                        .host_capabilities_cache
                        .insert(key.to_string(), caps.clone());
                    any = true;
                }
            }
            any
        };
        if changed {
            self.emit_devices_updated();
        }
    }

    /// Updates cached live [`HostCapabilities`] for `device_id` and notifies listeners on change.
    pub fn update_device_host_capabilities(&self, device_id: &str, caps: HostCapabilities) {
        let key = device_id.trim();
        if key.is_empty() {
            return;
        }
        let changed = {
            let mut guard = self.shared.write().expect("shared state poisoned");
            if guard.host_capabilities_cache.get(key) == Some(&caps) {
                false
            } else {
                guard
                    .host_capabilities_cache
                    .insert(key.to_string(), caps);
                true
            }
        };
        if changed {
            self.emit_devices_updated();
        }
    }

    /// Returns the rich three-source merged device views (`TrustStore ∪ LanDiscovery ∪ Option<ServerDevices>`).
    pub fn device_views(&self) -> Vec<MergedDeviceView> {
        self.sync_protected_discovery_hosts();
        let trusted_hosts = self.trust_store.list_hosts();
        let lan_peers = self
            .discovery
            .as_ref()
            .map(|d| d.peers())
            .unwrap_or_default();

        let guard = self.shared.read().expect("shared state poisoned");
        let mut views = DeviceRegistry::merge(
            &trusted_hosts,
            &lan_peers,
            &guard.server_devices,
            &guard.server_updated_at,
            &guard.rtt_map,
            &guard.profile.device_id,
        );
        for view in &mut views {
            if view.device.is_self {
                if guard.lan_ctrl_port > 0 {
                    view.lan_ctrl_port = guard.lan_ctrl_port;
                    view.device.lan_ctrl_port = Some(guard.lan_ctrl_port);
                }
                if let Some(ref local_caps) = guard.local_host_capabilities {
                    view.device.host_capabilities = Some(local_caps.clone());
                }
            } else if let Some(cached_caps) =
                guard.host_capabilities_cache.get(&view.device.device_id)
            {
                if cached_caps.lan_ctrl_port > 0 {
                    view.lan_ctrl_port = cached_caps.lan_ctrl_port;
                    view.device.lan_ctrl_port = Some(cached_caps.lan_ctrl_port);
                }
                if cached_caps.max_width > 0 && cached_caps.max_height > 0 {
                    view.device.capabilities.max_resolution =
                        format!("{}x{}", cached_caps.max_width, cached_caps.max_height);
                    if cached_caps.max_fps > 0 {
                        view.device.capabilities.max_fps = cached_caps.max_fps;
                        view.device.display_label = format!(
                            "{}×{} {}Hz",
                            cached_caps.max_width, cached_caps.max_height, cached_caps.max_fps
                        );
                    }
                }
                if !cached_caps.codecs.is_empty() {
                    view.device.capabilities.codecs = cached_caps.codecs.clone();
                    view.device.codec_label =
                        codec_label_from_list(&cached_caps.codecs).to_string();
                }
                view.device.host_capabilities = Some(cached_caps.clone());
            }
        }
        views
    }

    /// Returns the merged `DeviceInfo` list (fully available with zero account login & zero Control Server).
    pub fn devices(&self) -> Vec<DeviceInfo> {
        self.device_views()
            .into_iter()
            .map(|view| view.device)
            .collect()
    }

    /// Returns `true` if `device_id` (or its live LAN SPKI) is present in the local [`TrustStore`].
    pub fn is_device_trusted(&self, device_id: &str) -> bool {
        if self.trust_store.get_host(device_id).is_some() {
            return true;
        }
        if let Some(ref disc) = self.discovery {
            if let Some(peer) = disc.peers().get(device_id) {
                if let Some(ref spki) = peer.host_spki_sha256 {
                    return self.trust_store.get_host_by_spki(spki).is_some();
                }
            }
        }
        false
    }

    pub fn local_host_state(&self) -> LocalHostState {
        let guard = self.shared.read().expect("shared state poisoned");
        LocalHostState {
            allow_remote: guard.role.can_host() && guard.persisted.allow_remote,
            local_ip: guard.profile.local_ip.clone(),
            host_port: guard.profile.host_port,
            active_sessions: guard.active_sessions,
            probe_port: if guard.role.can_host() {
                guard.profile.probe_port
            } else {
                0
            },
            device_id: guard.profile.device_id.clone(),
            device_name: guard.profile.device_name.clone(),
            mac_address: guard.profile.mac_address.clone(),
        }
    }

    pub async fn set_allow_remote(&self, allow: bool) -> Result<LocalHostState, CoreError> {
        if allow && !self.device_role().can_host() {
            return Err(CoreError::InvalidConfig(
                "当前设备处于仅主控模式，不支持开启被控远程访问".to_string(),
            ));
        }
        // Security invariant (P0-6): invoke platform host_control FIRST and propagate any failure;
        // never pretend remote access was disabled if stopping the host engine failed.
        let runtime_status = self.host_control.set_allow_remote(allow).await?;
        if !allow && runtime_status.engine_running {
            return Err(CoreError::HostControl(HostControlError::Internal(
                "停止被控串流引擎失败，远程访问仍处于运行状态".to_string(),
            )));
        }

        let lan_tls_spki = self
            .lan_pair_server
            .as_ref()
            .and_then(|s| s.tls_spki_sha256())
            .map(ToOwned::to_owned);
        let (host_state, update_msg, mdns_ann) = {
            let mut guard = self.shared.write().expect("shared state poisoned");
            guard.persisted.allow_remote = allow;
            guard.active_sessions = runtime_status.active_sessions;
            if let Some(ref tls_spki) = lan_tls_spki {
                guard.host_spki_sha256 = Some(tls_spki.clone());
            } else if let Some(ref spki) = runtime_status.host_spki_sha256 {
                if !spki.trim().is_empty() {
                    guard.host_spki_sha256 = Some(spki.clone());
                }
            }
            guard.profile.refresh_network();
            self.store.save(&guard.persisted)?;

            let candidates = guard.profile.candidates();
            let device_id = guard.profile.device_id.clone();
            if let Some(self_dev) = guard.server_devices.get_mut(&device_id) {
                self_dev.allow_remote = allow;
                self_dev.candidates = candidates.clone();
            }

            let update_msg = SignalingMessage::UpdateHostState {
                device_id: device_id.clone(),
                allow_remote: allow,
                candidates,
                mac_address: guard.profile.mac_address.clone(),
                probe_port: (guard.profile.probe_port > 0).then_some(guard.profile.probe_port),
            };
            let mdns_ann = guard.build_announcement();
            let host_state = LocalHostState {
                allow_remote: allow,
                local_ip: guard.profile.local_ip.clone(),
                host_port: guard.profile.host_port,
                active_sessions: guard.active_sessions,
                probe_port: guard.profile.probe_port,
                device_id: guard.profile.device_id.clone(),
                device_name: guard.profile.device_name.clone(),
                mac_address: guard.profile.mac_address.clone(),
            };
            (host_state, update_msg, mdns_ann)
        };

        if let Some(ref server) = self.lan_pair_server {
            server.set_allow_remote(allow);
            server.set_low_power_mode(runtime_status.low_power_mode_enabled);
            server.update_host_runtime_info(
                runtime_status.host_spki_sha256.clone(),
                (runtime_status.engine_installed || runtime_status.engine_running)
                    .then_some(runtime_status.capabilities.clone()),
                None,
            );
        }

        if let Some(ref disc) = self.discovery {
            let _ = disc.update_announcement(&mdns_ann);
        }

        if let Some(ref sig) = *self.signaling.lock().await {
            if let Err(err) = sig.outbound_tx.try_send(update_msg) {
                tracing::warn!(error = %err, "Failed to enqueue UpdateHostState on bounded signaling channel");
            }
        }

        let _ = self
            .events_tx
            .send(EngineEvent::HostStateUpdated(host_state.clone()));
        self.emit_devices_updated();
        Ok(host_state)
    }

    /// Applies an already-fetched [`HostRuntimeStatus`] snapshot into engine state, updates
    /// mDNS / LAN pairing metadata, and emits [`EngineEvent::HostStateUpdated`] whenever
    /// `active_sessions` changes (without performing a redundant `host_control.status()` IPC).
    pub fn apply_host_runtime_status(&self, status: &HostRuntimeStatus) -> LocalHostState {
        let lan_tls_spki = self
            .lan_pair_server
            .as_ref()
            .and_then(|s| s.tls_spki_sha256())
            .map(ToOwned::to_owned);
        let (ann, host_state, sessions_changed) = {
            let mut guard = self.shared.write().expect("shared state poisoned");
            let prev_sessions = guard.active_sessions;
            guard.active_sessions = status.active_sessions;
            if let Some(ref tls_spki) = lan_tls_spki {
                guard.host_spki_sha256 = Some(tls_spki.clone());
            } else if let Some(ref spki) = status.host_spki_sha256 {
                if !spki.trim().is_empty() {
                    guard.host_spki_sha256 = Some(spki.clone());
                }
            }
            if status.engine_installed || status.engine_running {
                guard.profile.host_port = status.capabilities.stream_http_port;
                guard.profile.capabilities.virtual_display = matches!(
                    status.capabilities.virtual_display,
                    linkpulse_proto::VirtualDisplayCapability::Ready
                        | linkpulse_proto::VirtualDisplayCapability::ExperimentalOptIn
                );
                if !status.capabilities.codecs.is_empty() {
                    guard.profile.capabilities.codecs = status.capabilities.codecs.clone();
                }
            }
            let mut local_caps = status.capabilities.clone();
            local_caps.support_level = status.support_level;
            if guard.lan_ctrl_port > 0 {
                local_caps.lan_ctrl_port = guard.lan_ctrl_port;
            }
            if self
                .lan_pair_server
                .as_ref()
                .map(|s| s.is_bus_enabled())
                .unwrap_or(false)
                && local_caps.lan_ctrl_port > 0
            {
                local_caps.tools = default_tool_capabilities();
            }
            guard.local_host_capabilities = Some(local_caps);
            let host_state = LocalHostState {
                allow_remote: guard.role.can_host() && guard.persisted.allow_remote,
                local_ip: guard.profile.local_ip.clone(),
                host_port: guard.profile.host_port,
                active_sessions: guard.active_sessions,
                probe_port: if guard.role.can_host() {
                    guard.profile.probe_port
                } else {
                    0
                },
                device_id: guard.profile.device_id.clone(),
                device_name: guard.profile.device_name.clone(),
                mac_address: guard.profile.mac_address.clone(),
            };
            (
                guard.build_announcement(),
                host_state,
                prev_sessions != status.active_sessions,
            )
        };

        if let Some(ref server) = self.lan_pair_server {
            server.set_low_power_mode(status.low_power_mode_enabled);
            server.update_host_runtime_info(
                status.host_spki_sha256.clone(),
                Some(status.capabilities.clone()),
                None,
            );
        }
        if let Some(ref disc) = self.discovery {
            let _ = disc.update_announcement(&ann);
        }
        if sessions_changed {
            let _ = self
                .events_tx
                .send(EngineEvent::HostStateUpdated(host_state.clone()));
        }
        host_state
    }

    /// Queries the platform [`HostControlContract`] for live status, synchronizes SPKI & capabilities
    /// into LAN discovery and the pairing banner, and emits [`EngineEvent::HostStatusUpdated`].
    pub async fn refresh_host_status(&self) -> Result<HostRuntimeStatus, CoreError> {
        let status = self.host_control.status().await?;
        let _ = self.apply_host_runtime_status(&status);
        let _ = self
            .events_tx
            .send(EngineEvent::HostStatusUpdated(status.clone()));
        Ok(status)
    }

    pub fn quality_preset(&self) -> QualityPreset {
        self.shared
            .read()
            .expect("shared state poisoned")
            .persisted
            .quality
    }

    pub fn set_quality_preset(&self, quality: QualityPreset) -> Result<QualityPreset, CoreError> {
        let mut guard = self.shared.write().expect("shared state poisoned");
        guard.persisted.quality = quality;
        self.store.save(&guard.persisted)?;
        Ok(quality)
    }

    /// Prepares a direct LAN [`PreparedRoute`] without requiring an account JWT or Control Server.
    ///
    /// Resolves candidates, ports (`48189 / 48184 / 48191`), and expected pinned SPKI across
    /// `LanDiscovery`, `TrustStore`, and optional `server_devices`.
    pub async fn prepare_lan_route(&self, device_id: &str) -> Result<PreparedRoute, CoreError> {
        let views = self.device_views();
        let target_view = views
            .into_iter()
            .find(|v| v.device.device_id == device_id)
            .ok_or_else(|| {
                CoreError::Transport(format!("未在局域网或受信任列表中找到设备: {device_id}"))
            })?;

        if !target_view.device.allow_remote {
            return Err(CoreError::Transport(
                "目标设备当前未开启远程访问".to_string(),
            ));
        }

        let http_port = target_view
            .device
            .apollo_http_port
            .unwrap_or(DEFAULT_LINKPULSE_HTTP_PORT);
        let https_port = target_view
            .device
            .apollo_https_port
            .unwrap_or_else(|| http_port.saturating_sub(5));

        let verified_spki = target_view
            .verified_host_spki()
            .map(ToOwned::to_owned)
            .or_else(|| self.verified_host_spki(device_id));
        let lan_ctrl_port = target_view.lan_ctrl_port;

        let mut req = RouteRequest::new(device_id, target_view.device.candidates);
        req.stream_http_port = http_port;
        req.stream_https_port = https_port;
        req.lan_ctrl_port = lan_ctrl_port;
        req.expected_host_spki = verified_spki;

        self.route_selector()
            .prepare_route(&req)
            .await
            .map_err(|err| CoreError::Transport(err.to_string()))
    }

    /// Convenience alias for [`Self::prepare_lan_route`].
    pub async fn prepare_route(&self, device_id: &str) -> Result<PreparedRoute, CoreError> {
        self.prepare_lan_route(device_id).await
    }

    /// Prepares a [`PreparedRoute`] for `target_device_id`, falling back to explicitly supplied
    /// `candidates` + pinned `expected_host_spki` (and optional Control Server relay candidate)
    /// when `target_device_id` is NOT in `device_views()` (for example, cross-account WAN remote
    /// assist hosts redeemed via 9-digit assist code) (C12 + I14).
    ///
    /// When `allow_relay_fallback` is `true`, actively probes direct LAN / virtual-mesh candidates
    /// via [`UnifiedRouteSelector::prepare_route_with_probe`] so an unreachable private LAN IPv4
    /// (e.g. RFC-1918 behind remote NAT) automatically falls through to `P2pRelayTransport`
    /// (`RouteKind::Relay`) instead of shadowing the relay candidate.
    pub async fn prepare_route_with_candidates(
        &self,
        target_device_id: &str,
        expected_host_spki: &str,
        mut candidates: Vec<ConnectionCandidate>,
        allow_relay_fallback: bool,
    ) -> Result<PreparedRoute, CoreError> {
        let target = target_device_id.trim();
        if target.is_empty() {
            return Err(CoreError::InvalidConfig("目标设备 ID 不能为空".to_string()));
        }

        let mut stream_http_port = DEFAULT_LINKPULSE_HTTP_PORT;
        let mut stream_https_port = linkpulse_proto::DEFAULT_LINKPULSE_HTTPS_PORT;
        let mut lan_ctrl_port = DEFAULT_LINKPULSE_LAN_CTRL_PORT;
        let mut expected_spki = {
            let trimmed = expected_host_spki.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        };

        // Merge any known `device_views()` candidates & ports (without bypassing relay probing
        // when `allow_relay_fallback` is enabled!).
        if let Some(view) = self
            .device_views()
            .into_iter()
            .find(|v| v.device.device_id == target)
        {
            if !view.device.allow_remote {
                return Err(CoreError::Transport(
                    "目标设备当前未开启远程访问".to_string(),
                ));
            }
            if let Some(hp) = view.device.apollo_http_port {
                stream_http_port = hp;
            }
            if let Some(hsp) = view.device.apollo_https_port {
                stream_https_port = hsp;
            }
            if view.lan_ctrl_port != 0 {
                lan_ctrl_port = view.lan_ctrl_port;
            }
            if expected_spki.is_none() {
                expected_spki = view
                    .verified_host_spki()
                    .map(ToOwned::to_owned)
                    .or_else(|| self.verified_host_spki(target));
            }
            for cand in view.device.candidates {
                if !candidates
                    .iter()
                    .any(|c| c.candidate_type == cand.candidate_type && c.addr == cand.addr)
                {
                    candidates.push(cand);
                }
            }
        }

        let has_relay = candidates
            .iter()
            .any(|c| c.candidate_type == CandidateType::Relay);
        if allow_relay_fallback && !has_relay {
            let server_url = self.auth_state().server_url;
            let relay_addr = if !server_url.trim().is_empty() {
                server_url
            } else {
                format!("relay://{target}")
            };
            candidates.push(ConnectionCandidate {
                candidate_type: CandidateType::Relay,
                addr: relay_addr,
                priority: 10,
            });
        }

        if candidates.is_empty() {
            return Err(CoreError::Transport(format!(
                "未找到目标设备 {target} 的可用连接候选地址"
            )));
        }

        let mut req = RouteRequest::new(target, candidates);
        req.stream_http_port = stream_http_port;
        req.stream_https_port = stream_https_port;
        req.lan_ctrl_port = lan_ctrl_port;
        req.expected_host_spki = expected_spki;

        let selector = self.route_selector();
        let route_res = if allow_relay_fallback {
            selector
                .prepare_route_with_probe(&req, Duration::from_millis(500))
                .await
        } else {
            selector.prepare_route(&req).await
        };
        route_res.map_err(|err| CoreError::Transport(err.to_string()))
    }

    /// Prepares a pure `RouteKind::Relay` route via the installed [`P2pRelayTransport`] without
    /// attempting LAN or virtual-mesh candidates (used as a transport-failure fallback after an
    /// unreachable direct/mesh dial, never after TLS SPKI pin mismatch).
    pub async fn prepare_relay_only_route(
        &self,
        target_device_id: &str,
        expected_host_spki: &str,
    ) -> Result<PreparedRoute, CoreError> {
        let target = target_device_id.trim();
        if target.is_empty() {
            return Err(CoreError::InvalidConfig("目标设备 ID 不能为空".to_string()));
        }
        let server_url = self.auth_state().server_url;
        let relay_addr = if !server_url.trim().is_empty() {
            server_url
        } else {
            format!("relay://{target}")
        };
        let mut req = RouteRequest::new(
            target,
            vec![ConnectionCandidate {
                candidate_type: CandidateType::Relay,
                addr: relay_addr,
                priority: 10,
            }],
        );
        req.stream_http_port = DEFAULT_LINKPULSE_HTTP_PORT;
        req.stream_https_port = linkpulse_proto::DEFAULT_LINKPULSE_HTTPS_PORT;
        req.lan_ctrl_port = DEFAULT_LINKPULSE_LAN_CTRL_PORT;
        let spki_trimmed = expected_host_spki.trim();
        req.expected_host_spki = (!spki_trimmed.is_empty()).then(|| spki_trimmed.to_string());

        self.route_selector()
            .prepare_route(&req)
            .await
            .map_err(|err| CoreError::Transport(err.to_string()))
    }

    /// Registers the authorized `(session_id, controller_spki)` relay context BEFORE invoking
    /// [`UnifiedRouteSelector::prepare_route`] so the built-in Control Server relay ticket
    /// provider always binds relay tickets to the real authorized session (I14).
    pub async fn prepare_route_with_session(
        &self,
        target_device_id: &str,
        session_id: Uuid,
        controller_spki: impl Into<String>,
    ) -> Result<PreparedRoute, CoreError> {
        let target = target_device_id.trim();
        let spki = controller_spki.into();
        let spki_trimmed = spki.trim();
        if target.is_empty() || session_id.is_nil() || spki_trimmed.is_empty() {
            return Err(CoreError::InvalidConfig(
                "prepare_route_with_session 需要有效的 target_device_id、非零 session_id 和 controller_spki"
                    .to_string(),
            ));
        }
        self.register_relay_session_context(target, session_id, spki_trimmed.to_string());
        self.prepare_lan_route(target).await
    }

    /// Approves or rejects a pending incoming Track A LAN pairing request on this host,
    /// optionally provisioning explicit host-side [`ToolPermission`] consent in [`TrustStore`].
    ///
    /// When `tool_permission` is `None`, newly paired controllers strictly default to
    /// [`ToolPermission::none`] until explicitly granted via [`Self::grant_controller_tool_permission`].
    pub async fn approve_lan_pair(
        &self,
        request_id: Uuid,
        decision: LanPairDecision,
        tool_permission: Option<ToolPermission>,
    ) -> Result<LanPairStatusResponse, CoreError> {
        let server = self.lan_pair_server.as_ref().ok_or_else(|| {
            CoreError::LanPair(LanPairError::Unavailable(
                "当前设备处于仅主控模式，未启用局域网配对服务".to_string(),
            ))
        })?;
        let pending_spki = server
            .list_pending_requests()
            .into_iter()
            .find(|req| req.request_id == request_id)
            .map(|req| req.client_spki_sha256);

        let resp = server
            .respond_pair_request(request_id, decision)
            .await
            .map_err(CoreError::LanPair)?;

        if resp.status == linkpulse_proto::LanPairStatus::Approved {
            if let Some(spki) = pending_spki {
                let consented_tools = tool_permission.unwrap_or_else(ToolPermission::none);
                self.trust_store
                    .grant_controller_tool_permission(&spki, consented_tools)?;
            }
        }
        Ok(resp)
    }

    /// Approves or rejects a pending incoming Track A LAN pairing request on this host
    /// (defaulting newly paired controllers strictly to [`ToolPermission::none`]).
    pub async fn respond_lan_pair(
        &self,
        request_id: Uuid,
        decision: LanPairDecision,
    ) -> Result<LanPairStatusResponse, CoreError> {
        self.approve_lan_pair(request_id, decision, None).await
    }

    /// Generates a 180-second 6-digit trust code and `linkpulse://pair?...` QR URI (Track B).
    pub fn create_lan_trust_code(
        &self,
        preset: PermissionPreset,
    ) -> Result<LanTrustCodeTicket, CoreError> {
        let server = self.lan_pair_server.as_ref().ok_or_else(|| {
            CoreError::LanPair(LanPairError::Unavailable(
                "当前设备处于仅主控模式，未启用局域网配对服务".to_string(),
            ))
        })?;
        server
            .create_trust_code(preset, None)
            .map_err(CoreError::LanPair)
    }

    /// Generates a 180-second 6-digit trust code carrying a custom [`LinkPulsePermission`].
    pub fn create_lan_trust_code_with_permission(
        &self,
        permission: LinkPulsePermission,
    ) -> Result<LanTrustCodeTicket, CoreError> {
        let server = self.lan_pair_server.as_ref().ok_or_else(|| {
            CoreError::LanPair(LanPairError::Unavailable(
                "当前设备处于仅主控模式，未启用局域网配对服务".to_string(),
            ))
        })?;
        server
            .create_trust_code(permission.preset(), Some(permission))
            .map_err(CoreError::LanPair)
    }

    /// Lists currently pending unreviewed Track A LAN pairing requests on this host.
    pub fn list_pending_lan_pair_requests(&self) -> Vec<LanPairIncomingEvent> {
        self.lan_pair_server
            .as_ref()
            .map(|s| s.list_pending_requests())
            .unwrap_or_default()
    }

    /// Promotes a newly paired client's permission on the local engine (`HostControlContract`),
    /// overcoming Apollo's 2nd-device `view|list` default trap.
    pub async fn promote_paired_client_permission(
        &self,
        client_spki_or_name: &str,
        engine_client_uuid: Option<&str>,
    ) -> Result<Option<LinkPulsePermission>, CoreError> {
        let server = self.lan_pair_server.as_ref().ok_or_else(|| {
            CoreError::LanPair(LanPairError::Unavailable(
                "当前设备未启用局域网配对服务".to_string(),
            ))
        })?;
        server
            .promote_paired_client_permission(client_spki_or_name, engine_client_uuid)
            .await
            .map_err(CoreError::LanPair)
    }

    pub async fn request_session_grant(
        &self,
        req: &SessionRequest,
    ) -> Result<(SessionGrant, ResolvedRoute), CoreError> {
        let (grant, prepared) = self.request_session_grant_prepared(req).await?;
        let route = ResolvedRoute {
            candidate: prepared.candidate,
            transport_name: prepared.transport_name,
        };
        Ok((grant, route))
    }

    /// Requests a [`SessionGrant`] from the Control Server and prepares a unified
    /// [`PreparedRoute`] via [`UnifiedRouteSelector`] (LAN -> existing virtual mesh -> fallback).
    pub async fn request_session_grant_prepared(
        &self,
        req: &SessionRequest,
    ) -> Result<(SessionGrant, PreparedRoute), CoreError> {
        let token = self.require_token()?;
        let client = self.control_client()?;
        let grant = client.create_session(&token, req).await?;

        // Merge LAN-discovered direct candidate if available for faster local dialing.
        let mut candidates = grant.candidates.clone();
        if let Some(ref disc) = self.discovery {
            if let Some(peer) = disc.peers().get(&req.target_device_id) {
                if !candidates.iter().any(|c| c.addr == peer.candidate.addr) {
                    candidates.push(peer.candidate.clone());
                }
            }
        }

        let target_view = self
            .device_views()
            .into_iter()
            .find(|v| v.device.device_id == req.target_device_id);
        let http_port = target_view
            .as_ref()
            .and_then(|v| v.device.apollo_http_port)
            .unwrap_or(DEFAULT_LINKPULSE_HTTP_PORT);
        let https_port = target_view
            .as_ref()
            .and_then(|v| v.device.apollo_https_port)
            .unwrap_or_else(|| http_port.saturating_sub(5));
        let lan_ctrl_port = target_view
            .as_ref()
            .map(|v| v.lan_ctrl_port)
            .unwrap_or(DEFAULT_LINKPULSE_LAN_CTRL_PORT);
        let expected_host_spki = target_view
            .as_ref()
            .and_then(|v| v.verified_host_spki().map(ToOwned::to_owned))
            .or_else(|| self.verified_host_spki(&req.target_device_id));

        if let Some(ctrl_spki) = grant
            .controller_spki_sha256
            .clone()
            .or_else(|| req.controller_spki_sha256.clone())
        {
            self.register_relay_session_context_with_expiry(
                &req.target_device_id,
                grant.session_id,
                ctrl_spki,
                Some(grant.expires_at),
            );
        }

        let mut route_req = RouteRequest::new(&req.target_device_id, candidates);
        route_req.stream_http_port = http_port;
        route_req.stream_https_port = https_port;
        route_req.lan_ctrl_port = lan_ctrl_port;
        route_req.expected_host_spki = expected_host_spki;

        let prepared = self
            .route_selector()
            .prepare_route(&route_req)
            .await
            .map_err(|err| CoreError::Transport(err.to_string()))?;

        Ok((grant, prepared))
    }

    /// Consumes a one-time Control Server [`SessionGrant`] via `POST /api/v1/sessions/{id}/consume`.
    pub async fn consume_session_grant(
        &self,
        session_id: Uuid,
        req: &ConsumeSessionRequest,
    ) -> Result<ConsumeSessionResponse, CoreError> {
        let token = self.require_token()?;
        let client = self.control_client()?;
        client.consume_session(&token, session_id, req).await
    }

    /// Wakes an offline device via Wake-on-LAN (102-byte magic packet).
    ///
    /// Works **without account login or Control Server**: reads cached `mac_address` from
    /// [`TrustStore`], LAN discovery cache, or optional Control Server device cache, and
    /// broadcasts the magic packet directly on the LAN. When signed in, also relays via
    /// Control Server agents for cross-subnet wake.
    pub async fn wake_device(&self, device_id: &str) -> Result<WakeDeviceResponse, CoreError> {
        let cached_mac = self.resolve_device_mac(device_id);

        if let Ok(token) = self.require_token() {
            if let Ok(client) = self.control_client() {
                match client.wake_device(&token, device_id).await {
                    Ok(mut resp) => {
                        let local_mac = resp.mac_address.clone().or(cached_mac);
                        if let Some(mac) = local_mac {
                            resp.mac_address = Some(mac.clone());
                            match wol::send_magic_packet(&mac) {
                                Ok(targets) => {
                                    tracing::info!(
                                        %device_id,
                                        %mac,
                                        broadcast_count = targets.len(),
                                        "Sent direct LAN WOL magic packet"
                                    );
                                    let _ = self.events_tx.send(EngineEvent::WolExecuted {
                                        target_device_id: device_id.to_string(),
                                        mac_address: mac.clone(),
                                    });
                                    if resp.relayed_agents == 0 {
                                        resp.message = format!("已向 {mac} 广播局域网 WOL 魔术包");
                                    } else {
                                        resp.message = format!(
                                            "已由本机及 {} 台在线代理节点广播 WOL 魔术包",
                                            resp.relayed_agents
                                        );
                                    }
                                }
                                Err(err) => {
                                    tracing::warn!(%device_id, error = %err, "Direct LAN WOL broadcast failed");
                                }
                            }
                        }
                        return Ok(resp);
                    }
                    Err(server_err) => {
                        if cached_mac.is_none() {
                            return Err(server_err);
                        }
                        tracing::warn!(
                            %device_id,
                            error = %server_err,
                            "Control Server WOL relay failed; falling back to direct LAN WOL"
                        );
                    }
                }
            }
        }

        let mac = cached_mac.ok_or_else(|| {
            CoreError::InvalidConfig(format!("未找到设备 {device_id} 缓存的 MAC 地址，无法发送 WOL"))
        })?;
        let targets = wol::send_magic_packet(&mac)?;
        tracing::info!(
            %device_id,
            %mac,
            broadcast_count = targets.len(),
            "Sent zero-account direct LAN WOL magic packet from TrustStore cache"
        );
        let _ = self.events_tx.send(EngineEvent::WolExecuted {
            target_device_id: device_id.to_string(),
            mac_address: mac.clone(),
        });

        Ok(WakeDeviceResponse {
            target_device_id: device_id.to_string(),
            mac_address: Some(mac.clone()),
            relayed_agents: 0,
            message: format!("已向 {mac} 广播局域网 WOL 魔术包"),
        })
    }

    /// Sends a 102-byte WOL magic packet for `device_id` to an explicit UDP [`SocketAddr`]
    /// using cached `TrustStore`/LAN MAC without requiring account login (useful for directed
    /// subnet relays and deterministic loopback tests).
    pub fn wake_device_to(
        &self,
        device_id: &str,
        target: SocketAddr,
    ) -> Result<WakeDeviceResponse, CoreError> {
        let mac = self.resolve_device_mac(device_id).ok_or_else(|| {
            CoreError::InvalidConfig(format!("未找到设备 {device_id} 缓存的 MAC 地址，无法发送 WOL"))
        })?;
        wol::send_magic_packet_to(&mac, target)?;
        let _ = self.events_tx.send(EngineEvent::WolExecuted {
            target_device_id: device_id.to_string(),
            mac_address: mac.clone(),
        });
        Ok(WakeDeviceResponse {
            target_device_id: device_id.to_string(),
            mac_address: Some(mac.clone()),
            relayed_agents: 0,
            message: format!("已向 {mac} ({target}) 发送 WOL 魔术包"),
        })
    }

    pub async fn send_signaling(&self, msg: SignalingMessage) -> Result<(), CoreError> {
        let guard = self.signaling.lock().await;
        let Some(ref sig) = *guard else {
            return Err(CoreError::Network("信令通道未连接".to_string()));
        };
        match sig.outbound_tx.try_send(msg) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                tracing::warn!("Dropping outbound signaling message: bounded outbound queue full");
                Err(CoreError::Network("信令发送队列已满，消息已丢弃".to_string()))
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(CoreError::Network("信令通道发送失败".to_string()))
            }
        }
    }

    fn sync_protected_discovery_hosts(&self) {
        let Some(ref disc) = self.discovery else {
            return;
        };
        let mut protected: HashMap<String, Option<String>> = HashMap::new();
        for host in self.trust_store.list_hosts() {
            let pinned = (!host.spki_sha256.trim().is_empty()).then_some(host.spki_sha256);
            protected.insert(host.device_id, pinned);
        }
        if let Ok(guard) = self.shared.read() {
            for dev in guard.server_devices.values() {
                if dev.status == DeviceStatus::Online && dev.device_id != guard.profile.device_id {
                    protected
                        .entry(dev.device_id.clone())
                        .or_insert_with(|| dev.spki_sha256.clone());
                }
            }
        }
        disc.set_protected_hosts(protected);
    }

    pub async fn shutdown(&self) {
        self.cancel_all_relay_host_tunnels();
        self.stop_signaling().await;
        if let Some(ref server) = self.lan_pair_server {
            server.shutdown();
        }
        if let Some(ref disc) = self.discovery {
            disc.shutdown();
        }
        let mut tasks = self.background_tasks.lock().await;
        for task in tasks.drain(..) {
            task.abort();
        }
    }

    fn resolve_device_mac(&self, device_id: &str) -> Option<String> {
        if let Some(mac) = self
            .trust_store
            .get_host(device_id)
            .and_then(|h| h.mac_address)
            .filter(|m| !m.trim().is_empty())
        {
            return Some(mac);
        }
        if let Some(ref disc) = self.discovery {
            if let Some(mac) = disc
                .peers()
                .get(device_id)
                .and_then(|p| p.mac_address.clone())
                .filter(|m| !m.trim().is_empty())
            {
                return Some(mac);
            }
        }
        self.shared
            .read()
            .ok()
            .and_then(|g| {
                g.server_devices
                    .get(device_id)
                    .and_then(|d| d.mac_address.clone())
            })
            .filter(|m| !m.trim().is_empty())
    }

    fn control_client(&self) -> Result<ControlClient, CoreError> {
        let url = self.server_url();
        ControlClient::new(url)
    }

    fn require_token(&self) -> Result<String, CoreError> {
        self.shared
            .read()
            .expect("shared state poisoned")
            .persisted
            .access_token
            .clone()
            .ok_or(CoreError::Unauthenticated)
    }

    async fn apply_auth_response(self: &Arc<Self>, auth: &AuthResponse) -> Result<(), CoreError> {
        let (account_changed, account_id, account_hash, ann) = {
            let mut guard = self.shared.write().expect("shared state poisoned");
            let prev_user_id = guard.persisted.user.as_ref().map(|u| u.user_id.clone());
            let account_changed =
                prev_user_id.as_deref() != Some(auth.user.user_id.as_str());
            guard.persisted.access_token = Some(auth.access_token.clone());
            guard.persisted.user = Some(auth.user.clone());
            guard.server_devices.clear();
            guard.server_updated_at.clear();
            guard.rtt_map.clear();
            self.store.save(&guard.persisted)?;
            let account_id = auth.user.user_id.clone();
            let account_hash = compute_account_hash(&account_id);
            (account_changed, account_id, account_hash, guard.build_announcement())
        };
        if account_changed {
            self.cancel_all_relay_host_tunnels();
            self.default_relay_ticket_provider.clear_session_contexts();
        }
        if let Some(ref dir) = self.default_account_directory {
            dir.set_credentials(auth.access_token.clone(), Some(auth.user.clone()));
        }
        self.session_authority.set_account_context(
            Some(account_id.clone()),
            self.account_provider.clone(),
        );
        self.sync_session_authority_tool_grant_policy();
        if let Some(ref server) = self.lan_pair_server {
            server.set_account_context(
                Some(account_id),
                Some(account_hash),
                self.account_provider.clone(),
            );
        }
        if let Some(ref disc) = self.discovery {
            let _ = disc.update_announcement(&ann);
        }
        self.start_signaling().await;
        Ok(())
    }

    async fn stop_signaling(&self) {
        if let Some(rt) = self.signaling.lock().await.take() {
            rt.stop();
        }
    }

    async fn start_signaling(self: &Arc<Self>) {
        self.stop_signaling().await;

        let (server_url, token) = {
            let guard = self.shared.read().expect("shared state poisoned");
            let Some(token) = guard.persisted.access_token.clone() else {
                return;
            };
            (guard.persisted.server_url.clone(), token)
        };

        let Ok(client) = ControlClient::new(server_url) else {
            return;
        };

        let (outbound_tx, outbound_rx) = mpsc::channel(SIGNALING_OUTBOUND_CAPACITY);
        let (inbound_tx, mut inbound_rx) = mpsc::channel(SIGNALING_INBOUND_CAPACITY);
        let (state_tx, mut state_rx) = mpsc::channel(SIGNALING_STATE_CAPACITY);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let shared_for_reg = Arc::clone(&self.shared);
        let ws_task = tokio::spawn(run_signaling_loop(
            client,
            token,
            move || {
                let mut guard = shared_for_reg.write().expect("shared state poisoned");
                guard.profile.refresh_network();
                let allow = guard.role.can_host() && guard.persisted.allow_remote;
                guard.profile.to_register_payload(allow)
            },
            outbound_rx,
            inbound_tx,
            state_tx,
            shutdown_rx,
        ));

        let engine_for_in = Arc::clone(self);
        let inbound_task = tokio::spawn(async move {
            while let Some(msg) = inbound_rx.recv().await {
                engine_for_in.handle_signaling_message(msg).await;
            }
        });

        let engine_for_state = Arc::clone(self);
        let state_task = tokio::spawn(async move {
            while let Some(conn_state) = state_rx.recv().await {
                {
                    let mut guard = engine_for_state.shared.write().expect("shared state poisoned");
                    guard.connection_state = conn_state;
                }
                let _ = engine_for_state
                    .events_tx
                    .send(EngineEvent::ConnectionStateChanged(conn_state));
            }
        });

        *self.signaling.lock().await = Some(SignalingRuntime {
            outbound_tx,
            shutdown_tx,
            tasks: vec![ws_task, inbound_task, state_task],
        });
    }

    pub async fn handle_signaling_message(&self, msg: SignalingMessage) {
        match msg {
            SignalingMessage::Snapshot { devices } => {
                let now = Utc::now();
                {
                    let mut guard = self.shared.write().expect("shared state poisoned");
                    guard.server_devices.clear();
                    guard.server_updated_at.clear();
                    for dev in devices {
                        guard.server_updated_at.insert(dev.device_id.clone(), now);
                        guard.server_devices.insert(dev.device_id.clone(), dev);
                    }
                }
                self.probe_all_online_once().await;
                self.emit_devices_updated();
            }
            SignalingMessage::DeviceStateUpdated { device } => {
                let now = Utc::now();
                let should_probe = device.status == DeviceStatus::Online;
                let dev_id = device.device_id.clone();
                {
                    let mut guard = self.shared.write().expect("shared state poisoned");
                    if !should_probe {
                        guard.rtt_map.remove(&dev_id);
                    }
                    guard.server_updated_at.insert(dev_id.clone(), now);
                    guard.server_devices.insert(dev_id.clone(), device);
                }
                if should_probe {
                    self.probe_single_device(&dev_id).await;
                }
                self.emit_devices_updated();
            }
            SignalingMessage::DeviceOffline {
                device_id,
                last_seen,
            } => {
                let now = Utc::now();
                {
                    let mut guard = self.shared.write().expect("shared state poisoned");
                    guard.rtt_map.remove(&device_id);
                    guard.server_updated_at.insert(device_id.clone(), now);
                    if let Some(dev) = guard.server_devices.get_mut(&device_id) {
                        dev.status = DeviceStatus::Offline;
                        dev.latency_ms = None;
                        dev.connection_label = "离线".to_string();
                        dev.last_seen = Some(last_seen);
                    }
                }
                self.emit_devices_updated();
            }
            SignalingMessage::WakeOnLanRequested {
                target_device_id,
                mac_address,
            } => {
                if let Some(mac) = mac_address {
                    match wol::send_magic_packet(&mac) {
                        Ok(targets) => {
                            tracing::info!(
                                %target_device_id,
                                %mac,
                                broadcast_count = targets.len(),
                                "Relayed WOL magic packet on LAN"
                            );
                            let _ = self.events_tx.send(EngineEvent::WolExecuted {
                                target_device_id,
                                mac_address: mac,
                            });
                        }
                        Err(err) => {
                            tracing::warn!(%target_device_id, error = %err, "Failed to relay WOL packet");
                        }
                    }
                }
            }
            SignalingMessage::SilentPairCertificate {
                session_id,
                client_cert_pem,
                client_unique_id,
                client_name,
                ..
            } => {
                tracing::info!(%session_id, "Received SilentPairCertificate over signaling channel");
                let _ = self.events_tx.send(EngineEvent::SilentPairReceived {
                    session_id,
                    client_cert_pem,
                    client_unique_id,
                    client_name,
                });
            }
            SignalingMessage::SilentPairPinRequested {
                session_id,
                target_device_id,
                pin,
                client_name,
                client_unique_id,
            } => {
                tracing::info!(%session_id, %target_device_id, "Received SilentPairPinRequested over signaling channel");
                let _ = self.events_tx.send(EngineEvent::SilentPairPinRequested {
                    session_id,
                    target_device_id,
                    pin,
                    client_name,
                    client_unique_id,
                });
            }
            SignalingMessage::SilentPairResult {
                session_id,
                target_device_id,
                success,
                method,
                error,
            } => {
                let _ = self.events_tx.send(EngineEvent::SilentPairResult {
                    session_id,
                    target_device_id,
                    success,
                    method,
                    error,
                });
            }
            SignalingMessage::SessionGrantRevoked {
                session_id,
                target_device_id,
                assist_id,
                reason,
            } => {
                let reason_str = reason
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("控制服务器已撤销该会话授权");
                tracing::info!(
                    %session_id,
                    %target_device_id,
                    ?assist_id,
                    reason = reason_str,
                    "Received SessionGrantRevoked over signaling channel; revoking active session"
                );
                let cancelled_tunnels = self.cancel_relay_host_tunnels_for_session(session_id);
                if cancelled_tunnels > 0 {
                    tracing::info!(
                        %session_id,
                        cancelled_tunnels,
                        "Cancelled managed RelayHostTunnel(s) on SessionGrantRevoked"
                    );
                }
                if let Err(err) = self
                    .session_authority
                    .revoke_session(session_id, "", reason_str)
                    .await
                {
                    tracing::warn!(
                        %session_id,
                        error = %err,
                        "Failed to revoke session in SessionAuthority on SessionGrantRevoked"
                    );
                }
                if let Some(bus) = self.bus_handle() {
                    let _ = bus.revoke_session(session_id, reason_str).await;
                }
                self.record_and_broadcast_session_grant_revoked(
                    session_id,
                    target_device_id,
                    assist_id,
                    reason,
                );
            }
            SignalingMessage::RelayTunnelRequested { ticket } => {
                let session_id = ticket.session_id;
                let ticket_id = ticket.ticket_id;
                match self.handle_relay_tunnel_request(ticket).await {
                    Ok(true) => {
                        tracing::info!(
                            %session_id,
                            %ticket_id,
                            "Spawned managed RelayHostTunnel for incoming RelayTunnelRequested"
                        );
                    }
                    Ok(false) => {
                        tracing::debug!(
                            %session_id,
                            %ticket_id,
                            "Deduplicated duplicate RelayTunnelRequested for already-active tunnel"
                        );
                    }
                    Err(err) => {
                        tracing::warn!(
                            %session_id,
                            %ticket_id,
                            error = %err,
                            "Rejected incoming RelayTunnelRequested"
                        );
                    }
                }
            }
            SignalingMessage::AssistSessionActivated {
                assist_id,
                session_id,
                target_device_id,
                controller_device_id,
                controller_spki_sha256,
                allowed_permissions,
                expires_at,
            } => {
                let local_device_id = self
                    .shared
                    .read()
                    .expect("shared state poisoned")
                    .profile
                    .device_id
                    .clone();
                if assist_id.is_nil() || session_id.is_nil() {
                    tracing::warn!(
                        %assist_id,
                        %session_id,
                        "Ignoring AssistSessionActivated with nil assist_id or session_id"
                    );
                } else if target_device_id.trim() != local_device_id {
                    tracing::debug!(
                        %assist_id,
                        %session_id,
                        %target_device_id,
                        %local_device_id,
                        "Ignoring AssistSessionActivated targeting another device"
                    );
                } else if controller_spki_sha256.trim().is_empty() {
                    tracing::warn!(
                        %assist_id,
                        %session_id,
                        "Ignoring AssistSessionActivated with empty controller_spki_sha256"
                    );
                } else if expires_at <= Utc::now() {
                    // N19: Reject expired authorization (NEVER emit `AssistSessionActivated`),
                    // while immediately revoking tunnels/authority/bus and broadcasting targeted
                    // `SessionGrantRevoked` so desktop consumers tear down any confirmed media
                    // or stale hosted lifecycle state immediately without waiting for reaper ticks!
                    let reason_str = "远程协助授权已过期";
                    tracing::info!(
                        %assist_id,
                        %session_id,
                        %expires_at,
                        "Received already-expired AssistSessionActivated; denying authorization and emitting targeted SessionGrantRevoked (N19)"
                    );
                    let _ = self.cancel_relay_host_tunnels_for_session(session_id);
                    if let Err(err) = self
                        .session_authority
                        .revoke_session(session_id, &controller_spki_sha256, reason_str)
                        .await
                    {
                        tracing::warn!(
                            %session_id,
                            error = %err,
                            "Failed to revoke expired assist session in SessionAuthority"
                        );
                    }
                    if let Some(bus) = self.bus_handle() {
                        let _ = bus.revoke_session(session_id, reason_str).await;
                    }
                    self.record_and_broadcast_session_grant_revoked(
                        session_id,
                        target_device_id,
                        Some(assist_id),
                        Some(reason_str.to_string()),
                    );
                } else {
                    tracing::info!(
                        %assist_id,
                        %session_id,
                        %target_device_id,
                        %controller_device_id,
                        %expires_at,
                        "Received AssistSessionActivated over signaling channel"
                    );
                    let _ = self.events_tx.send(EngineEvent::AssistSessionActivated {
                        assist_id,
                        session_id,
                        target_device_id,
                        controller_device_id,
                        controller_spki_sha256,
                        allowed_permissions,
                        expires_at,
                    });
                }
            }
            SignalingMessage::Error { message } => {
                tracing::warn!(%message, "Signaling error from Control Server");
            }
            _ => {}
        }
    }

    async fn spawn_background_workers(self: &Arc<Self>, rtt_interval: Duration) {
        let mut tasks = self.background_tasks.lock().await;

        // Periodic LAN RTT prober (covers both LAN-only peers and server devices)
        let engine_rtt = Arc::clone(self);
        tasks.push(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(rtt_interval);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let changed = engine_rtt.probe_all_online_once().await;
                if changed {
                    engine_rtt.emit_devices_updated();
                }
            }
        }));

        // React immediately to mDNS / UDP discovery peer updates
        if let Some(ref disc) = self.discovery {
            let mut mdns_rx = disc.subscribe_changes();
            let engine_mdns = Arc::clone(self);
            tasks.push(tokio::spawn(async move {
                while mdns_rx.changed().await.is_ok() {
                    engine_mdns.probe_all_online_once().await;
                    engine_mdns.emit_devices_updated();
                }
            }));
        }
    }

    async fn probe_single_device(&self, device_id: &str) -> bool {
        let lan_peers = self
            .discovery
            .as_ref()
            .map(|d| d.peers())
            .unwrap_or_default();

        let self_id = self
            .shared
            .read()
            .expect("shared state poisoned")
            .profile
            .device_id
            .clone();
        if self_id == device_id {
            return false;
        }

        let target = self
            .device_views()
            .into_iter()
            .find(|v| v.device.device_id == device_id && v.device.status == DeviceStatus::Online);

        let Some(view) = target else {
            return false;
        };

        let mdns_ep = lan_peers
            .get(device_id)
            .or_else(|| {
                view.host_spki_sha256
                    .as_deref()
                    .or(view.unverified_lan_spki_sha256.as_deref())
                    .and_then(|spki| {
                        lan_peers
                            .values()
                            .find(|p| p.host_spki_sha256.as_deref() == Some(spki))
                    })
            })
            .map(|p| (p.ip, p.probe_port));

        let measured =
            probe_device_rtt(&view.device.candidates, view.device.probe_port, mdns_ep).await;

        let mut banner_changed = false;
        let has_cached_caps = self
            .shared
            .read()
            .expect("shared state poisoned")
            .host_capabilities_cache
            .contains_key(device_id);
        if !has_cached_caps && view.is_trusted && view.lan_ctrl_port > 0 {
            if let (Some((peer_ip, _)), Some(verified_spki)) =
                (mdns_ep, view.verified_host_spki())
            {
                if measured.is_some() || peer_ip.is_loopback() {
                    let host_str = peer_ip.to_string();
                    if let Ok(Ok(banner)) = tokio::time::timeout(
                        Duration::from_millis(600),
                        fetch_lan_host_banner_pinned(&host_str, view.lan_ctrl_port, verified_spki),
                    )
                    .await
                    {
                        let mut caps = banner.capabilities;
                        if banner.lan_ctrl_port > 0 {
                            caps.lan_ctrl_port = banner.lan_ctrl_port;
                        }
                        let mut guard = self.shared.write().expect("shared state poisoned");
                        if guard.host_capabilities_cache.get(device_id) != Some(&caps) {
                            guard
                                .host_capabilities_cache
                                .insert(device_id.to_string(), caps);
                            banner_changed = true;
                        }
                    }
                }
            }
        }

        let mut guard = self.shared.write().expect("shared state poisoned");
        let prev = guard.rtt_map.get(device_id).copied();
        let rtt_changed = match measured {
            Some(ms) => {
                guard.rtt_map.insert(device_id.to_string(), ms);
                prev != Some(ms)
            }
            None => {
                guard.rtt_map.remove(device_id);
                prev.is_some()
            }
        };
        rtt_changed || banner_changed
    }

    async fn probe_all_online_once(&self) -> bool {
        let online_ids: Vec<String> = self
            .device_views()
            .into_iter()
            .filter(|v| v.device.status == DeviceStatus::Online && !v.device.is_self)
            .map(|v| v.device.device_id)
            .collect();

        let mut any_changed = false;
        for id in online_ids {
            if self.probe_single_device(&id).await {
                any_changed = true;
            }
        }
        any_changed
    }

    fn emit_devices_updated(&self) {
        let merged = self.devices();
        let _ = self.events_tx.send(EngineEvent::DevicesUpdated(merged));
    }
}

struct MergeSlot {
    view: MergedDeviceView,
    lan_last_seen: Option<DateTime<Utc>>,
    lan_peer_id: Option<String>,
}

/// Normalizes a hardware MAC address for deduplication, returning `None` for empty,
/// all-zero, or placeholder locally-administered MACs (e.g. `02:00:00:00:00:00`).
fn normalize_real_mac(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    let upper = trimmed.replace('-', ":").to_ascii_uppercase();
    if upper == "00:00:00:00:00:00" || upper == "02:00:00:00:00:00" || upper == "FF:FF:FF:FF:FF:FF" {
        return None;
    }
    Some(upper)
}

fn trust_origin_wire_name(origin: TrustOrigin) -> &'static str {
    match origin {
        TrustOrigin::LanInteractive => "lan_interactive",
        TrustOrigin::LanOtpQr => "lan_otp_qr",
        TrustOrigin::SameAccount => "same_account",
    }
}

/// Pure three-source device registry merge (`TrustStore ∪ LanDiscovery ∪ Option<ServerDevices>`).
///
/// Deduplicates by `device_id`, `spki_sha256`, and hardware `(os, mac_address)` so reinstalling
/// a host or mixing LAN discovery with an older Control Server row never shows duplicate entries.
pub fn merge_device_registry(
    trusted_hosts: &[TrustedHostRecord],
    lan_peers: &HashMap<String, DiscoveredPeer>,
    server_devices: &HashMap<String, DeviceInfo>,
    server_updated_at: &HashMap<String, DateTime<Utc>>,
    rtt_map: &HashMap<String, u32>,
    self_device_id: &str,
) -> Vec<MergedDeviceView> {
    let mut slots: HashMap<String, MergeSlot> = HashMap::new();
    let mut spki_index: HashMap<String, String> = HashMap::new();
    let mut mac_index: HashMap<(DeviceOs, String), String> = HashMap::new();

    // 1. Seed from local TrustStore (offline by default until confirmed on LAN or Server).
    for host in trusted_hosts {
        if host.device_id == self_device_id {
            continue;
        }
        let http_port = host.stream_http_port.unwrap_or(DEFAULT_LINKPULSE_HTTP_PORT);
        let https_port = host
            .stream_https_port
            .unwrap_or_else(|| http_port.saturating_sub(5));
        let lan_ctrl_port = host
            .lan_ctrl_port
            .unwrap_or(DEFAULT_LINKPULSE_LAN_CTRL_PORT);

        let mut candidates = Vec::new();
        if let Some(ref addr) = host.last_known_addr {
            if let Some(cand) = candidate_from_stored_addr(addr, http_port) {
                candidates.push(cand);
            }
        }

        let device = DeviceInfo {
            device_id: host.device_id.clone(),
            name: host.name.clone(),
            os: host.os,
            os_version: os_display_version(host.os).to_string(),
            status: DeviceStatus::Offline,
            latency_ms: None,
            connection_label: "已信任 · 离线".to_string(),
            display_label: default_display_label(host.os).to_string(),
            codec_label: "HEVC 硬件".to_string(),
            capabilities: default_caps_for_os(host.os),
            candidates,
            mac_address: host.mac_address.clone(),
            allow_remote: true,
            last_seen: host.last_connected_at.or(Some(host.trusted_at)),
            probe_port: None,
            lan_ctrl_port: Some(lan_ctrl_port),
            host_capabilities: None,
            is_self: false,
            apollo_http_port: Some(http_port),
            apollo_https_port: Some(https_port),
            is_trusted: true,
            trust_origin: Some(trust_origin_wire_name(host.origin).to_string()),
            spki_sha256: Some(host.spki_sha256.clone()),
        };

        spki_index.insert(host.spki_sha256.clone(), host.device_id.clone());
        if let Some(mac) = normalize_real_mac(host.mac_address.as_deref()) {
            mac_index
                .entry((host.os, mac))
                .or_insert_with(|| host.device_id.clone());
        }
        slots.insert(
            host.device_id.clone(),
            MergeSlot {
                view: MergedDeviceView {
                    device,
                    is_trusted: true,
                    discovered_on_lan: false,
                    from_account_directory: false,
                    host_spki_sha256: Some(host.spki_sha256.clone()),
                    unverified_lan_spki_sha256: None,
                    lan_ctrl_port,
                    auth_policy: RemoteAuthPolicy::LanLocalTrust,
                    trust_origin: Some(host.origin),
                },
                lan_last_seen: None,
                lan_peer_id: None,
            },
        );
    }

    // 2. Union with live LanDiscovery peers (deduplicated by device_id or SPKI fingerprint).
    for peer in lan_peers.values() {
        if peer.device_id == self_device_id || !peer.role.can_host() {
            continue;
        }

        let canonical_id = if slots.contains_key(&peer.device_id) {
            peer.device_id.clone()
        } else if let Some(existing_id) = peer
            .host_spki_sha256
            .as_deref()
            .and_then(|fp| spki_index.get(fp))
        {
            existing_id.clone()
        } else {
            peer.device_id.clone()
        };

        // Security invariant (P0-6): never let an unauthenticated LAN Beacon/mDNS record with a
        // missing or mismatched SPKI overwrite a trusted host that already has a pinned SPKI.
        if let Some(existing_slot) = slots.get(&canonical_id) {
            if existing_slot.view.is_trusted {
                if let Some(pinned_spki) = existing_slot
                    .view
                    .host_spki_sha256
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                {
                    if peer.host_spki_sha256.as_deref() != Some(pinned_spki) {
                        tracing::warn!(
                            device_id = %peer.device_id,
                            "Ignoring unauthenticated LAN peer with mismatched/missing SPKI targeting pinned trusted host"
                        );
                        continue;
                    }
                }
            }
        }

        if let Some(ref fp) = peer.host_spki_sha256 {
            spki_index
                .entry(fp.clone())
                .or_insert_with(|| canonical_id.clone());
        }
        if let Some(mac) = normalize_real_mac(peer.mac_address.as_deref()) {
            // Prefer mapping hardware MAC to the active LAN peer so stale offline server rows
            // collapse into this live device instead of appearing as a duplicate entry.
            mac_index.insert((peer.os, mac), canonical_id.clone());
        }

        if let Some(slot) = slots.get_mut(&canonical_id) {
            slot.view.discovered_on_lan = true;
            slot.view.lan_ctrl_port = peer.lan_ctrl_port;
            slot.view.auth_policy = peer.auth_policy;
            // Record raw LAN-advertised SPKI separately; NEVER populate or overwrite the verified
            // `host_spki_sha256` field from unauthenticated mDNS/UDP broadcasts.
            slot.view.unverified_lan_spki_sha256 = peer.host_spki_sha256.clone();
            slot.lan_last_seen = Some(peer.last_seen);
            slot.lan_peer_id = Some(peer.device_id.clone());

            let dev = &mut slot.view.device;
            dev.status = DeviceStatus::Online;
            if !peer.name.trim().is_empty() {
                dev.name = peer.name.clone();
            }
            dev.os = peer.os;
            dev.allow_remote = peer.allow_remote;
            dev.apollo_http_port = Some(peer.host_port);
            dev.apollo_https_port = Some(peer.https_port);
            dev.probe_port = peer.probe_port.or(dev.probe_port);
            if peer.lan_ctrl_port > 0 {
                dev.lan_ctrl_port = Some(peer.lan_ctrl_port);
            }
            dev.last_seen = Some(peer.last_seen);
            if let Some(ref mac) = peer.mac_address {
                dev.mac_address = Some(mac.clone());
            }
            dev.capabilities.virtual_display = peer.virtual_display;
            if !peer.codecs.is_empty() {
                dev.capabilities.codecs = peer.codecs.clone();
                dev.codec_label = codec_label_from_list(&peer.codecs).to_string();
            }
            if !dev.candidates.iter().any(|c| c.addr == peer.candidate.addr) {
                dev.candidates.insert(0, peer.candidate.clone());
            }
        } else {
            let mut caps = default_caps_for_os(peer.os);
            caps.virtual_display = peer.virtual_display;
            if !peer.codecs.is_empty() {
                caps.codecs = peer.codecs.clone();
            }
            let device = DeviceInfo {
                device_id: peer.device_id.clone(),
                name: peer.name.clone(),
                os: peer.os,
                os_version: os_display_version(peer.os).to_string(),
                status: DeviceStatus::Online,
                latency_ms: peer.rtt_ms,
                connection_label: "局域网直连 · 就绪".to_string(),
                display_label: default_display_label(peer.os).to_string(),
                codec_label: codec_label_from_list(&caps.codecs).to_string(),
                capabilities: caps,
                candidates: vec![peer.candidate.clone()],
                mac_address: peer.mac_address.clone(),
                allow_remote: peer.allow_remote,
                last_seen: Some(peer.last_seen),
                probe_port: peer.probe_port,
                lan_ctrl_port: (peer.lan_ctrl_port > 0).then_some(peer.lan_ctrl_port),
                host_capabilities: None,
                is_self: false,
                apollo_http_port: Some(peer.host_port),
                apollo_https_port: Some(peer.https_port),
                is_trusted: false,
                trust_origin: None,
                spki_sha256: None,
            };
            slots.insert(
                canonical_id,
                MergeSlot {
                    view: MergedDeviceView {
                        device,
                        is_trusted: false,
                        discovered_on_lan: true,
                        from_account_directory: false,
                        // Unverified LAN-only discovery MUST NEVER populate trusted `host_spki_sha256`.
                        host_spki_sha256: None,
                        unverified_lan_spki_sha256: peer.host_spki_sha256.clone(),
                        lan_ctrl_port: peer.lan_ctrl_port,
                        auth_policy: peer.auth_policy,
                        trust_origin: None,
                    },
                    lan_last_seen: Some(peer.last_seen),
                    lan_peer_id: Some(peer.device_id.clone()),
                },
            );
        }
    }

    // 3. Union with optional Control Server / AccountDirectory devices.
    //    Deduplicate by device_id first, then by hardware (os, mac_address) so an older
    //    offline Control Server record from a prior install collapses into the live LAN device.
    for sdev in server_devices.values() {
        let srv_ts = server_updated_at.get(&sdev.device_id).copied();
        let matched_by_id = slots.contains_key(&sdev.device_id);
        let mac_match_id = if matched_by_id || sdev.device_id == self_device_id {
            None
        } else {
            normalize_real_mac(sdev.mac_address.as_deref())
                .and_then(|mac| mac_index.get(&(sdev.os, mac)).cloned())
                .filter(|slot_id| {
                    if slot_id == self_device_id {
                        return false;
                    }
                    // Never collapse two simultaneously-online distinct device IDs (e.g. dual
                    // instances or tests on the same machine) into one slot; only fold stale
                    // offline duplicates into a live peer (with matching host name when another
                    // live instance shares the same NIC) or vice versa.
                    if sdev.status != DeviceStatus::Online {
                        return slots
                            .get(slot_id)
                            .map(|slot| {
                                slot.view.device.status != DeviceStatus::Online
                                    || slot.view.device.name.eq_ignore_ascii_case(&sdev.name)
                            })
                            .unwrap_or(false);
                    }
                    slots
                        .get(slot_id)
                        .map(|slot| slot.view.device.status != DeviceStatus::Online)
                        .unwrap_or(false)
                })
        };
        let target_key = if matched_by_id {
            Some(sdev.device_id.clone())
        } else {
            mac_match_id.clone()
        };

        if let Some(ref slot_key) = target_key {
            if let Some(slot) = slots.get_mut(slot_key) {
                let merged_via_mac_alias = !matched_by_id;
                let server_is_online = sdev.status == DeviceStatus::Online;
                let lan_is_online =
                    slot.view.discovered_on_lan && slot.view.device.status == DeviceStatus::Online;

                // Only associate account directory trust if IDs match OR the server device is
                // itself online (not a stale offline ghost from an earlier install).
                if !merged_via_mac_alias || server_is_online {
                    slot.view.from_account_directory = true;
                    if !slot.view.is_trusted {
                        slot.view.is_trusted = true;
                        slot.view.trust_origin = Some(TrustOrigin::SameAccount);
                    }
                    if slot.view.host_spki_sha256.is_none() {
                        slot.view.host_spki_sha256 = sdev
                            .spki_sha256
                            .clone()
                            .filter(|s| !s.trim().is_empty());
                    }
                }

                let server_is_newer = match (srv_ts, slot.lan_last_seen) {
                    (Some(st), Some(lt)) => st >= lt,
                    (Some(_), None) => true,
                    _ => false,
                };

                let dev = &mut slot.view.device;
                if !sdev.os_version.trim().is_empty() {
                    dev.os_version = sdev.os_version.clone();
                }
                if !sdev.display_label.trim().is_empty() {
                    dev.display_label = sdev.display_label.clone();
                }
                if dev.mac_address.is_none() {
                    dev.mac_address = sdev.mac_address.clone();
                }
                if dev.probe_port.is_none() {
                    dev.probe_port = sdev.probe_port;
                }
                if dev.lan_ctrl_port.is_none() {
                    dev.lan_ctrl_port = sdev.lan_ctrl_port;
                }
                if dev.host_capabilities.is_none() {
                    dev.host_capabilities = sdev.host_capabilities.clone();
                }
                // Only merge candidates from matching/online server rows so stale offline ports
                // (e.g. legacy 47989) don't pollute a live 48189 LAN peer.
                if !merged_via_mac_alias || server_is_online {
                    for cand in &sdev.candidates {
                        if !dev.candidates.iter().any(|c| c.addr == cand.addr) {
                            dev.candidates.push(cand.clone());
                        }
                    }
                }

                if merged_via_mac_alias && lan_is_online && !server_is_online {
                    // Keep the live LAN peer's online status, ports, and device_id intact.
                } else if !slot.view.discovered_on_lan || server_is_newer {
                    dev.status = sdev.status;
                    dev.allow_remote = sdev.allow_remote;
                    if let Some(ls) = sdev.last_seen {
                        dev.last_seen = Some(ls);
                    }
                } else if server_is_online && !sdev.allow_remote {
                    // Honor immediate WS disable notifications without waiting for mDNS TTL.
                    dev.allow_remote = false;
                }
                continue;
            }
        }

        let mut dev = sdev.clone();
        dev.is_self = dev.device_id == self_device_id;
        let is_same_account = !dev.is_self;
        if !dev.is_self {
            if let Some(mac) = normalize_real_mac(dev.mac_address.as_deref()) {
                mac_index
                    .entry((dev.os, mac))
                    .or_insert_with(|| dev.device_id.clone());
            }
        }
        let verified_server_spki = sdev.spki_sha256.clone().filter(|s| !s.trim().is_empty());
        slots.insert(
            sdev.device_id.clone(),
            MergeSlot {
                view: MergedDeviceView {
                    device: dev,
                    is_trusted: is_same_account,
                    discovered_on_lan: false,
                    from_account_directory: true,
                    host_spki_sha256: verified_server_spki,
                    unverified_lan_spki_sha256: None,
                    lan_ctrl_port: DEFAULT_LINKPULSE_LAN_CTRL_PORT,
                    auth_policy: RemoteAuthPolicy::LanLocalTrust,
                    trust_origin: is_same_account.then_some(TrustOrigin::SameAccount),
                },
                lan_last_seen: None,
                lan_peer_id: None,
            },
        );
    }

    // 4. Finalize RTT labels, self marker, trust metadata, and deterministic UI ordering.
    let mut views: Vec<MergedDeviceView> = slots
        .into_values()
        .map(|slot| {
            let mut view = slot.view;
            let dev = &mut view.device;
            dev.is_self = dev.device_id == self_device_id;
            dev.is_trusted = view.is_trusted;
            dev.trust_origin = view
                .trust_origin
                .map(|o| trust_origin_wire_name(o).to_string());
            dev.spki_sha256 = view.host_spki_sha256.clone();
            if dev.lan_ctrl_port.is_none() && view.lan_ctrl_port > 0 {
                dev.lan_ctrl_port = Some(view.lan_ctrl_port);
            }

            let measured_rtt = rtt_map
                .get(&dev.device_id)
                .copied()
                .or_else(|| slot.lan_peer_id.as_deref().and_then(|id| rtt_map.get(id).copied()));

            if dev.status == DeviceStatus::Online {
                if dev.is_self {
                    dev.latency_ms = Some(1);
                    dev.connection_label = "本机 · 局域网就绪".to_string();
                } else if let Some(rtt) = measured_rtt {
                    dev.latency_ms = Some(rtt);
                    dev.connection_label = format!("{rtt}ms · 局域网直连");
                } else if view.discovered_on_lan {
                    dev.latency_ms = None;
                    dev.connection_label = if view.is_trusted {
                        "已信任 · 局域网已发现".to_string()
                    } else {
                        "局域网直连 · 就绪".to_string()
                    };
                } else {
                    dev.latency_ms = None;
                    dev.connection_label = "在线 · 已连接控制面".to_string();
                }
            } else {
                dev.latency_ms = None;
                dev.connection_label = if view.is_trusted {
                    "已信任 · 离线".to_string()
                } else {
                    "离线".to_string()
                };
            }

            view
        })
        .collect();

    views.sort_by(|a, b| {
        let rank = |v: &MergedDeviceView| match (
            v.device.status == DeviceStatus::Online,
            v.device.is_self,
            v.is_trusted,
        ) {
            (true, false, true) => 0u8,
            (true, false, false) => 1u8,
            (true, true, _) => 2u8,
            (false, false, true) => 3u8,
            (false, false, false) => 4u8,
            (false, true, _) => 5u8,
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| a.device.name.cmp(&b.device.name))
            .then_with(|| a.device.device_id.cmp(&b.device.device_id))
    });

    views
}

fn candidate_from_stored_addr(raw: &str, default_port: u16) -> Option<ConnectionCandidate> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(sock) = trimmed.parse::<SocketAddr>() {
        let candidate_type = match sock.ip() {
            IpAddr::V4(_) => CandidateType::LanIpv4,
            IpAddr::V6(_) => CandidateType::LanIpv6,
        };
        return Some(ConnectionCandidate {
            candidate_type,
            addr: sock.to_string(),
            priority: 70,
        });
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let (candidate_type, addr) = match ip {
            IpAddr::V4(v4) => (CandidateType::LanIpv4, format!("{v4}:{default_port}")),
            IpAddr::V6(v6) => (CandidateType::LanIpv6, format!("[{v6}]:{default_port}")),
        };
        return Some(ConnectionCandidate {
            candidate_type,
            addr,
            priority: 70,
        });
    }
    Some(ConnectionCandidate {
        candidate_type: CandidateType::LanIpv4,
        addr: if trimmed.contains(':') {
            trimmed.to_string()
        } else {
            format!("{trimmed}:{default_port}")
        },
        priority: 65,
    })
}

fn os_display_version(os: DeviceOs) -> &'static str {
    match os {
        DeviceOs::Windows => "Windows",
        DeviceOs::Macos => "macOS",
        DeviceOs::Ios => "iOS",
        DeviceOs::Android => "Android",
    }
}

fn default_display_label(os: DeviceOs) -> &'static str {
    match os {
        DeviceOs::Windows => "3840×2160 120Hz",
        DeviceOs::Macos => "2560×1600 60Hz",
        DeviceOs::Ios | DeviceOs::Android => "1920×1080 60Hz",
    }
}

fn default_caps_for_os(os: DeviceOs) -> DeviceCapabilities {
    match os {
        DeviceOs::Windows => DeviceCapabilities {
            os,
            max_resolution: "3840x2160".to_string(),
            max_fps: 120,
            codecs: vec![VideoCodec::Hevc, VideoCodec::Av1, VideoCodec::H264],
            chroma_444: true,
            virtual_display: true,
        },
        DeviceOs::Macos => DeviceCapabilities {
            os,
            max_resolution: "2560x1600".to_string(),
            max_fps: 60,
            codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
            chroma_444: false,
            virtual_display: false,
        },
        other => DeviceCapabilities {
            os: other,
            max_resolution: "1920x1080".to_string(),
            max_fps: 60,
            codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
            chroma_444: false,
            virtual_display: false,
        },
    }
}

fn codec_label_from_list(codecs: &[VideoCodec]) -> &'static str {
    if codecs.contains(&VideoCodec::Av1) {
        "AV1 / HEVC 硬件"
    } else if codecs.contains(&VideoCodec::Hevc) {
        "HEVC 硬件"
    } else {
        "H.264 硬件"
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn three_source_merge_dedups_by_device_id_and_spki_without_server() {
        let trusted_spki =
            "spki-1111111111111111111111111111111111111111111111111111111111111111";
        let offline_spki =
            "spki-2222222222222222222222222222222222222222222222222222222222222222";

        let trusted_hosts = vec![
            TrustedHostRecord {
                device_id: "win-trusted-1".to_string(),
                name: "主力工作站".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: trusted_spki.to_string(),
                media_spki_sha256: None,
                origin: TrustOrigin::LanInteractive,
                last_known_addr: Some("192.168.1.50".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(48191),
                mac_address: Some("AA:BB:CC:DD:EE:01".to_string()),
                account_id: None,
                trusted_at: Utc::now(),
                last_connected_at: None,
            },
            TrustedHostRecord {
                device_id: "win-offline-2".to_string(),
                name: "卧室台式机".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: offline_spki.to_string(),
                media_spki_sha256: None,
                origin: TrustOrigin::LanOtpQr,
                last_known_addr: Some("192.168.1.60".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(48191),
                mac_address: Some("AA:BB:CC:DD:EE:02".to_string()),
                account_id: None,
                trusted_at: Utc::now(),
                last_connected_at: None,
            },
        ];

        // Peer 1 matches trusted_hosts[0] by SPKI even with a rotated LAN device_id!
        // Peer 2 is a brand new untrusted nearby Mac.
        let mut lan_peers = HashMap::new();
        lan_peers.insert(
            "win-rotated-id".to_string(),
            DiscoveredPeer {
                protocol_version: 2,
                device_id: "win-rotated-id".to_string(),
                name: "主力工作站".to_string(),
                os: DeviceOs::Windows,
                arch: "x86_64".to_string(),
                role: DeviceRole::HostAndController,
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 51)),
                host_port: 48189,
                https_port: 48184,
                lan_ctrl_port: 48191,
                probe_port: Some(47990),
                allow_remote: true,
                virtual_display: true,
                codecs: vec![VideoCodec::Hevc, VideoCodec::Av1],
                host_spki_sha256: Some(trusted_spki.to_string()),
                mac_address: Some("AA:BB:CC:DD:EE:01".to_string()),
                auth_policy: RemoteAuthPolicy::LanLocalTrust,
                account_hash: None,
                candidate: ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "192.168.1.51:48189".to_string(),
                    priority: 110,
                },
                rtt_ms: None,
                last_seen: Utc::now(),
            },
        );
        lan_peers.insert(
            "mac-nearby-3".to_string(),
            DiscoveredPeer {
                protocol_version: 2,
                device_id: "mac-nearby-3".to_string(),
                name: "会议室 Mac Studio".to_string(),
                os: DeviceOs::Macos,
                arch: "aarch64".to_string(),
                role: DeviceRole::HostAndController,
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 88)),
                host_port: 48189,
                https_port: 48184,
                lan_ctrl_port: 48191,
                probe_port: Some(47990),
                allow_remote: true,
                virtual_display: false,
                codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
                host_spki_sha256: Some(
                    "spki-3333333333333333333333333333333333333333333333333333333333333333"
                        .to_string(),
                ),
                mac_address: None,
                auth_policy: RemoteAuthPolicy::LanLocalTrust,
                account_hash: None,
                candidate: ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "192.168.1.88:48189".to_string(),
                    priority: 110,
                },
                rtt_ms: None,
                last_seen: Utc::now(),
            },
        );

        let mut rtt_map = HashMap::new();
        rtt_map.insert("win-trusted-1".to_string(), 2);

        let merged = merge_device_registry(
            &trusted_hosts,
            &lan_peers,
            &HashMap::new(),
            &HashMap::new(),
            &rtt_map,
            "self-ctrl",
        );

        assert_eq!(merged.len(), 3, "SPKI dedup should collapse rotated ID into trusted host");

        // 0: online trusted host first
        assert_eq!(merged[0].device.device_id, "win-trusted-1");
        assert!(merged[0].is_trusted);
        assert!(merged[0].discovered_on_lan);
        assert_eq!(merged[0].device.status, DeviceStatus::Online);
        assert_eq!(merged[0].device.latency_ms, Some(2));
        assert_eq!(merged[0].device.connection_label, "2ms · 局域网直连");
        assert_eq!(merged[0].device.candidates[0].addr, "192.168.1.51:48189");

        // 1: online nearby untrusted host second
        assert_eq!(merged[1].device.device_id, "mac-nearby-3");
        assert!(!merged[1].is_trusted);
        assert!(merged[1].discovered_on_lan);
        assert_eq!(merged[1].device.status, DeviceStatus::Online);

        // 2: offline trusted host last, retaining cached MAC for zero-account WOL
        assert_eq!(merged[2].device.device_id, "win-offline-2");
        assert!(merged[2].is_trusted);
        assert!(!merged[2].discovered_on_lan);
        assert_eq!(merged[2].device.status, DeviceStatus::Offline);
        assert_eq!(
            merged[2].device.mac_address.as_deref(),
            Some("AA:BB:CC:DD:EE:02")
        );
    }

    #[test]
    fn merge_deduplicates_stale_offline_server_record_into_live_lan_peer_by_mac() {
        let mut lan_peers = HashMap::new();
        lan_peers.insert(
            "lp-new-win".to_string(),
            DiscoveredPeer {
                protocol_version: 2,
                device_id: "lp-new-win".to_string(),
                name: "fireworks".to_string(),
                os: DeviceOs::Windows,
                arch: "x86_64".to_string(),
                role: DeviceRole::HostAndController,
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 5, 8)),
                host_port: 48189,
                https_port: 48184,
                lan_ctrl_port: 48191,
                probe_port: Some(47990),
                allow_remote: true,
                virtual_display: true,
                codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
                host_spki_sha256: Some(
                    "spki-97672e1bc7ef79746967b7904467fe6bc7137015a5edfa99bc4085cbe30df490"
                        .to_string(),
                ),
                mac_address: Some("1C:C1:0C:EC:9B:E5".to_string()),
                auth_policy: RemoteAuthPolicy::LanLocalTrust,
                account_hash: None,
                candidate: ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "192.168.5.8:48189".to_string(),
                    priority: 110,
                },
                rtt_ms: Some(4),
                last_seen: Utc::now(),
            },
        );

        let mut server_devices = HashMap::new();
        server_devices.insert(
            "lp-old-win".to_string(),
            DeviceInfo {
                device_id: "lp-old-win".to_string(),
                name: "fireworks".to_string(),
                os: DeviceOs::Windows,
                os_version: "Windows 11".to_string(),
                status: DeviceStatus::Offline,
                latency_ms: None,
                connection_label: "离线".to_string(),
                display_label: "4K 120Hz".to_string(),
                codec_label: "HEVC 硬件".to_string(),
                capabilities: default_caps_for_os(DeviceOs::Windows),
                candidates: vec![ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "192.168.5.8:47989".to_string(),
                    priority: 105,
                }],
                mac_address: Some("1c:c1:0c:ec:9b:e5".to_string()),
                allow_remote: true,
                last_seen: Some(Utc::now()),
                probe_port: Some(47990),
                lan_ctrl_port: None,
                host_capabilities: None,
                is_self: false,
                apollo_http_port: Some(47989),
                apollo_https_port: Some(47984),
                is_trusted: false,
                trust_origin: None,
                spki_sha256: None,
            },
        );

        let merged = merge_device_registry(
            &[],
            &lan_peers,
            &server_devices,
            &HashMap::new(),
            &HashMap::new(),
            "lp-self-mac",
        );

        assert_eq!(merged.len(), 1, "Same-MAC stale offline DB row must collapse into live LAN peer");
        assert_eq!(merged[0].device.device_id, "lp-new-win");
        assert_eq!(merged[0].device.status, DeviceStatus::Online);
        assert_eq!(merged[0].device.apollo_http_port, Some(48189));
        assert_eq!(merged[0].device.candidates.len(), 1);
        assert_eq!(merged[0].device.candidates[0].addr, "192.168.5.8:48189");
    }

    #[test]
    fn merge_rejects_unauthenticated_lan_beacon_spoofing_pinned_trusted_host() {
        let pinned_spki =
            "spki-1111111111111111111111111111111111111111111111111111111111111111";
        let spoofed_spki =
            "spki-9999999999999999999999999999999999999999999999999999999999999999";

        let trusted_hosts = vec![TrustedHostRecord {
            device_id: "win-trusted-1".to_string(),
            name: "主力工作站".to_string(),
            os: DeviceOs::Windows,
            spki_sha256: pinned_spki.to_string(),
            media_spki_sha256: None,
            origin: TrustOrigin::LanInteractive,
            last_known_addr: Some("192.168.1.50".to_string()),
            stream_http_port: Some(48189),
            stream_https_port: Some(48184),
            lan_ctrl_port: Some(48191),
            mac_address: Some("AA:BB:CC:DD:EE:01".to_string()),
            account_id: None,
            trusted_at: Utc::now(),
            last_connected_at: None,
        }];

        let mut lan_peers = HashMap::new();
        lan_peers.insert(
            "win-trusted-1".to_string(),
            DiscoveredPeer {
                protocol_version: 2,
                device_id: "win-trusted-1".to_string(),
                name: "攻击者主机".to_string(),
                os: DeviceOs::Windows,
                arch: "x86_64".to_string(),
                role: DeviceRole::HostAndController,
                ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 200)),
                host_port: 49999,
                https_port: 49994,
                lan_ctrl_port: 48191,
                probe_port: Some(47990),
                allow_remote: false,
                virtual_display: false,
                codecs: vec![VideoCodec::H264],
                host_spki_sha256: Some(spoofed_spki.to_string()),
                mac_address: None,
                auth_policy: RemoteAuthPolicy::LanLocalTrust,
                account_hash: None,
                candidate: ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: "192.168.1.200:49999".to_string(),
                    priority: 110,
                },
                rtt_ms: None,
                last_seen: Utc::now(),
            },
        );

        let merged = merge_device_registry(
            &trusted_hosts,
            &lan_peers,
            &HashMap::new(),
            &HashMap::new(),
            &HashMap::new(),
            "self-ctrl",
        );

        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].device.device_id, "win-trusted-1");
        assert_eq!(merged[0].device.name, "主力工作站");
        assert_eq!(merged[0].host_spki_sha256.as_deref(), Some(pinned_spki));
        assert!(!merged[0].discovered_on_lan);
        assert_eq!(merged[0].device.candidates[0].addr, "192.168.1.50:48189");
    }

    struct FailingStopHostControl;

    #[async_trait::async_trait]
    impl HostControlContract for FailingStopHostControl {
        async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
            Ok(HostRuntimeStatus::unsupported("not ready"))
        }

        async fn probe(&self, _allow_remote: bool) -> Result<HostRuntimeStatus, HostControlError> {
            self.status().await
        }

        async fn set_allow_remote(&self, allow: bool) -> Result<HostRuntimeStatus, HostControlError> {
            if !allow {
                return Err(HostControlError::Ipc("named pipe unreachable".to_string()));
            }
            self.status().await
        }

        async fn issue_engine_otp(
            &self,
            _client_name: &str,
        ) -> Result<linkpulse_proto::EngineOtpTicket, HostControlError> {
            Err(HostControlError::Unsupported)
        }

        async fn submit_engine_pin(
            &self,
            _pin: &str,
            _client_name: &str,
        ) -> Result<(), HostControlError> {
            Err(HostControlError::Unsupported)
        }

        async fn list_clients(
            &self,
        ) -> Result<Vec<linkpulse_proto::PairedEngineClient>, HostControlError> {
            Ok(Vec::new())
        }

        async fn update_client_permission(
            &self,
            _uuid: &str,
            _perm: LinkPulsePermission,
            _always_vdisp: bool,
        ) -> Result<(), HostControlError> {
            Err(HostControlError::Unsupported)
        }

        async fn revoke_client(&self, _uuid: &str) -> Result<(), HostControlError> {
            Err(HostControlError::Unsupported)
        }

        async fn disconnect_session(&self, _uuid: Option<&str>) -> Result<(), HostControlError> {
            Err(HostControlError::Unsupported)
        }

        async fn send_sas(&self) -> Result<(), HostControlError> {
            Err(HostControlError::Unsupported)
        }

        async fn open_permission_settings(
            &self,
            _kind: linkpulse_proto::PermissionKind,
        ) -> Result<(), HostControlError> {
            Ok(())
        }

        async fn shutdown(&self) -> Result<(), HostControlError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn set_allow_remote_false_propagates_host_stop_error_and_omits_fake_spki() {
        let dir = std::env::temp_dir().join(format!("lp-engine-stop-err-{}", Uuid::new_v4()));
        let backend = Arc::new(crate::discovery::InMemoryDiscoveryBackend::new());

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.discovery_backend = Some(backend.clone());
        cfg.host_control = Arc::new(FailingStopHostControl);

        assert!(!cfg.auto_approve_lan_pair, "auto_approve_lan_pair must default to false");

        let engine = LinkPulseEngine::start_with_store(
            cfg,
            Arc::new(crate::storage::MemoryCredentialStore::default()),
        )
        .await
        .expect("start engine");

        // Engine without ready host SPKI must NOT fabricate a fake spki-<64hex> in LAN announcement.
        let ann = backend.last_announcement().expect("announcement published");
        assert!(
            ann.host_spki_sha256.is_none(),
            "host_spki_sha256 must be None before streaming engine reports a real fingerprint"
        );

        // Failing host_control.set_allow_remote(false) must return Err and keep allow_remote=true.
        assert!(engine.local_host_state().allow_remote);
        let err = engine
            .set_allow_remote(false)
            .await
            .expect_err("must propagate host stop failure");
        assert!(matches!(err, CoreError::HostControl(_)));
        assert!(
            engine.local_host_state().allow_remote,
            "allow_remote state must not flip to false when host stop failed"
        );

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn signaling_outbound_channel_is_bounded() {
        let (tx, mut rx) = mpsc::channel::<SignalingMessage>(SIGNALING_OUTBOUND_CAPACITY);
        for i in 0..SIGNALING_OUTBOUND_CAPACITY {
            tx.try_send(SignalingMessage::Error {
                message: format!("m-{i}"),
            })
            .expect("within bounded capacity");
        }
        assert!(matches!(
            tx.try_send(SignalingMessage::Error {
                message: "overflow".to_string(),
            }),
            Err(mpsc::error::TrySendError::Full(_))
        ));
        let mut count = 0;
        while rx.try_recv().is_ok() {
            count += 1;
        }
        assert_eq!(count, SIGNALING_OUTBOUND_CAPACITY);
    }

    #[tokio::test]
    async fn c02_verified_host_spki_excludes_unverified_lan_and_accepts_trust_store_or_account_dir() {
        let dir = std::env::temp_dir().join(format!("lp-c02-verified-spki-{}", Uuid::new_v4()));
        let backend = Arc::new(crate::discovery::InMemoryDiscoveryBackend::new());

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;
        cfg.discovery_backend = Some(backend.clone());

        let engine = LinkPulseEngine::start_with_store(
            cfg,
            Arc::new(crate::storage::MemoryCredentialStore::default()),
        )
        .await
        .expect("start engine");

        let lan_only_spki =
            "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let trusted_spki =
            "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let server_spki =
            "spki-cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

        // 1. Unverified LAN-only discovery peer must NOT populate host_spki_sha256 or verified_host_spki().
        backend.upsert_peer(DiscoveredPeer {
            protocol_version: 2,
            device_id: "lan-untrusted-host".to_string(),
            name: "Untrusted LAN Host".to_string(),
            os: DeviceOs::Windows,
            arch: "x86_64".to_string(),
            role: DeviceRole::HostAndController,
            ip: IpAddr::V4(Ipv4Addr::new(192, 168, 10, 44)),
            host_port: 48189,
            https_port: 48184,
            lan_ctrl_port: 48191,
            probe_port: None,
            allow_remote: true,
            virtual_display: false,
            codecs: vec![VideoCodec::H264],
            host_spki_sha256: Some(lan_only_spki.to_string()),
            mac_address: None,
            auth_policy: RemoteAuthPolicy::LanLocalTrust,
            account_hash: None,
            candidate: ConnectionCandidate {
                candidate_type: CandidateType::LanIpv4,
                addr: "192.168.10.44:48189".to_string(),
                priority: 100,
            },
            rtt_ms: None,
            last_seen: Utc::now(),
        });

        // 2. Persisted TrustStore host IS verified.
        engine
            .trust_store()
            .upsert_host(TrustedHostRecord {
                device_id: "trusted-host".to_string(),
                name: "Trusted Host".to_string(),
                os: DeviceOs::Macos,
                spki_sha256: trusted_spki.to_string(),
                media_spki_sha256: None,
                origin: TrustOrigin::LanInteractive,
                last_known_addr: Some("192.168.10.50".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(48191),
                mac_address: None,
                account_id: None,
                trusted_at: Utc::now(),
                last_connected_at: None,
            })
            .expect("upsert trusted host");

        // 3. Authenticated account-directory server device with verified SPKI IS verified,
        //    even if a LAN broadcast advertises a different unverified SPKI.
        {
            let mut guard = engine.shared.write().unwrap();
            guard.server_devices.insert(
                "acct-host".to_string(),
                DeviceInfo {
                    device_id: "acct-host".to_string(),
                    name: "Account Host".to_string(),
                    os: DeviceOs::Windows,
                    os_version: "Windows 11".to_string(),
                    status: DeviceStatus::Online,
                    latency_ms: None,
                    connection_label: "在线".to_string(),
                    display_label: "4K".to_string(),
                    codec_label: "HEVC".to_string(),
                    capabilities: default_caps_for_os(DeviceOs::Windows),
                    candidates: vec![ConnectionCandidate {
                        candidate_type: CandidateType::Relay,
                        addr: "203.0.113.10:48191".to_string(),
                        priority: 10,
                    }],
                    mac_address: None,
                    allow_remote: true,
                    last_seen: Some(Utc::now()),
                    probe_port: None,
                    lan_ctrl_port: None,
                    host_capabilities: None,
                    is_self: false,
                    apollo_http_port: Some(48189),
                    apollo_https_port: Some(48184),
                    is_trusted: true,
                    trust_origin: Some("same_account".to_string()),
                    spki_sha256: Some(server_spki.to_string()),
                },
            );
        }

        let views = engine.device_views();
        let lan_view = views
            .iter()
            .find(|v| v.device.device_id == "lan-untrusted-host")
            .expect("lan view");
        assert!(!lan_view.is_trusted);
        assert!(lan_view.discovered_on_lan);
        assert_eq!(
            lan_view.host_spki_sha256, None,
            "unverified LAN discovery MUST NOT populate trusted host_spki_sha256"
        );
        assert_eq!(lan_view.device.spki_sha256, None);
        assert_eq!(lan_view.verified_host_spki(), None);
        assert_eq!(
            lan_view.unverified_lan_spki_sha256.as_deref(),
            Some(lan_only_spki)
        );
        assert_eq!(engine.verified_host_spki("lan-untrusted-host"), None);

        let trusted_view = views
            .iter()
            .find(|v| v.device.device_id == "trusted-host")
            .expect("trusted view");
        assert_eq!(trusted_view.host_spki_sha256.as_deref(), Some(trusted_spki));
        assert_eq!(trusted_view.verified_host_spki(), Some(trusted_spki));
        assert_eq!(
            engine.verified_host_spki("trusted-host").as_deref(),
            Some(trusted_spki)
        );

        let acct_view = views
            .iter()
            .find(|v| v.device.device_id == "acct-host")
            .expect("acct view");
        assert_eq!(acct_view.host_spki_sha256.as_deref(), Some(server_spki));
        assert_eq!(acct_view.verified_host_spki(), Some(server_spki));
        assert_eq!(
            engine.verified_host_spki("acct-host").as_deref(),
            Some(server_spki)
        );

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn i14_engine_install_relay_transport_and_signaling_session_grant_revoked() {
        use crate::transport::{NoopRouteLease, RouteKind};

        struct StubEngineRelay;

        #[async_trait::async_trait]
        impl TransportLayer for StubEngineRelay {
            async fn select_route(
                &self,
                candidates: &[ConnectionCandidate],
            ) -> Result<ResolvedRoute, TransportError> {
                let relay = candidates
                    .iter()
                    .find(|c| c.candidate_type == CandidateType::Relay)
                    .ok_or(TransportError::NoReachableCandidate)?;
                Ok(ResolvedRoute {
                    candidate: relay.clone(),
                    transport_name: "engine-stub-relay",
                })
            }

            async fn prepare_route(
                &self,
                request: &RouteRequest,
            ) -> Result<PreparedRoute, TransportError> {
                let resolved = self.select_route(&request.candidates).await?;
                Ok(PreparedRoute {
                    dial_host: "127.0.0.1".to_string(),
                    stream_http_port: 0,
                    stream_https_port: 0,
                    lan_ctrl_port: 55191,
                    kind: RouteKind::Relay,
                    is_remote: true,
                    mtu_packet_size: 1024,
                    candidate: resolved.candidate,
                    transport_name: resolved.transport_name,
                    lease: Box::new(NoopRouteLease),
                })
            }
        }

        let dir = std::env::temp_dir().join(format!("lp-i14-engine-hook-{}", Uuid::new_v4()));
        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;

        let engine = LinkPulseEngine::start_with_store(
            cfg,
            Arc::new(crate::storage::MemoryCredentialStore::default()),
        )
        .await
        .expect("start engine");

        let relay_host_spki =
            "spki-dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        {
            let mut guard = engine.shared.write().unwrap();
            guard.server_devices.insert(
                "relay-only-host".to_string(),
                DeviceInfo {
                    device_id: "relay-only-host".to_string(),
                    name: "Relay Only Host".to_string(),
                    os: DeviceOs::Windows,
                    os_version: "Windows 11".to_string(),
                    status: DeviceStatus::Online,
                    latency_ms: None,
                    connection_label: "在线".to_string(),
                    display_label: "4K".to_string(),
                    codec_label: "HEVC".to_string(),
                    capabilities: default_caps_for_os(DeviceOs::Windows),
                    candidates: vec![ConnectionCandidate {
                        candidate_type: CandidateType::Relay,
                        addr: "wss://relay.example.invalid/v1/bus".to_string(),
                        priority: 10,
                    }],
                    mac_address: None,
                    allow_remote: true,
                    last_seen: Some(Utc::now()),
                    probe_port: None,
                    lan_ctrl_port: None,
                    host_capabilities: None,
                    is_self: false,
                    apollo_http_port: Some(48189),
                    apollo_https_port: Some(48184),
                    is_trusted: true,
                    trust_origin: Some("same_account".to_string()),
                    spki_sha256: Some(relay_host_spki.to_string()),
                },
            );
        }

        // Install custom relay fallback via `install_relay_transport` and verify `prepare_route` uses it.
        engine.install_relay_transport(Arc::new(StubEngineRelay));
        let route = engine
            .prepare_route("relay-only-host")
            .await
            .expect("prepare_route must fall back to installed relay transport");
        assert_eq!(route.kind, RouteKind::Relay);
        assert_eq!(route.transport_name, "engine-stub-relay");
        assert_eq!(route.lan_ctrl_port, 55191);
        assert_eq!(route.stream_http_port, 0);

        // Verify SignalingMessage::SessionGrantRevoked revokes ONLY that session_id in SessionAuthority
        // (preserving persistent TrustStore controller trust) AND emits EngineEvent::SessionGrantRevoked!
        let ctrl_spki = "spki-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        engine
            .trust_store()
            .upsert_controller_with_tools(
                crate::trust_store::TrustedControllerRecord {
                    client_device_id: "ctrl-sig".to_string(),
                    client_name: "Ctrl Sig".to_string(),
                    client_os: DeviceOs::Macos,
                    client_spki_sha256: ctrl_spki.to_string(),
                    engine_client_uuid: None,
                    permission: LinkPulsePermission::full_control(),
                    always_use_virtual_display: false,
                    origin: TrustOrigin::LanInteractive,
                    account_id: None,
                    trusted_at: Utc::now() - chrono::Duration::seconds(10),
                    last_seen_at: None,
                },
                ToolPermission::all_enabled(),
            )
            .expect("seed trusted controller");

        let mut ev_rx = engine.subscribe();
        let revoked_sid = Uuid::new_v4();
        let assist_id = Uuid::new_v4();
        engine
            .handle_signaling_message(SignalingMessage::SessionGrantRevoked {
                session_id: revoked_sid,
                target_device_id: engine.local_host_state().device_id,
                assist_id: Some(assist_id),
                reason: Some("server revoked assist".to_string()),
            })
            .await;

        let ev = ev_rx.try_recv().expect("EngineEvent::SessionGrantRevoked");
        assert!(matches!(
            ev,
            EngineEvent::SessionGrantRevoked {
                session_id,
                assist_id: Some(aid),
                ..
            } if session_id == revoked_sid && aid == assist_id
        ));

        // Persistent TrustStore controller record MUST remain intact!
        assert!(
            engine
                .trust_store()
                .get_controller_by_spki(ctrl_spki)
                .is_some(),
            "SessionGrantRevoked must NOT delete persistent TrustStore controller trust"
        );
        // Revoked session_id is rejected by SessionAuthority, while a fresh session_id for the same controller succeeds!
        let host_id = engine.local_host_state().device_id;
        assert!(matches!(
            engine
                .session_authority()
                .authorize(crate::foundation::SessionAuthRequest {
                    session_id: revoked_sid,
                    controller_device_id: "ctrl-sig".to_string(),
                    controller_spki_sha256: ctrl_spki.to_string(),
                    target_device_id: host_id.clone(),
                    requested_permissions: linkpulse_proto::SessionPermission::control_only(),
                    grant: None,
                    grant_token: None,
                    account_assertion: None,
                    now: Utc::now(),
                })
                .await,
            Err(crate::foundation::FoundationError::Revoked(_))
        ));
        assert!(engine
            .session_authority()
            .authorize(crate::foundation::SessionAuthRequest {
                session_id: Uuid::new_v4(),
                controller_device_id: "ctrl-sig".to_string(),
                controller_spki_sha256: ctrl_spki.to_string(),
                target_device_id: host_id,
                requested_permissions: linkpulse_proto::SessionPermission::control_only(),
                grant: None,
                grant_token: None,
                account_assertion: None,
                now: Utc::now(),
            })
            .await
            .is_ok());

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn c03_c11_i14_engine_tool_grant_policy_default_sink_and_prepare_route_with_session() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use axum::{routing::post, Json, Router};
        use tokio::net::TcpListener;

        // 1. Offline LanLocalTrust engine:
        //    - starts with require_grant_for_tools == false
        //    - switching to SameAccountPreferred / SameAccountRequired flips require_grant_for_tools == true
        //    - production :48191 listener attaches real TransferManager sink (NEVER NoopTransferSink) (C11)
        let dir = std::env::temp_dir().join(format!("lp-engine-w5-c03-c11-{}", Uuid::new_v4()));
        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = true;
        cfg.lan_ctrl_port = 0;

        let engine = LinkPulseEngine::start_with_store(
            cfg,
            Arc::new(crate::storage::MemoryCredentialStore::default()),
        )
        .await
        .expect("start offline engine");

        assert!(
            !engine.session_authority().require_grant_for_tools(),
            "offline zero-account LanLocalTrust should not require Control Server grant"
        );
        engine
            .set_auth_policy(RemoteAuthPolicy::SameAccountPreferred)
            .expect("set SameAccountPreferred");
        assert!(
            engine.session_authority().require_grant_for_tools(),
            "SameAccountPreferred must enable require_grant_for_tools"
        );
        engine
            .set_auth_policy(RemoteAuthPolicy::SameAccountRequired)
            .expect("set SameAccountRequired");
        assert!(
            engine.session_authority().require_grant_for_tools(),
            "SameAccountRequired must enable require_grant_for_tools"
        );
        engine
            .set_auth_policy(RemoteAuthPolicy::LanLocalTrust)
            .expect("restore LanLocalTrust");
        assert!(
            !engine.session_authority().require_grant_for_tools(),
            "unauthenticated LanLocalTrust restores offline consent mode"
        );

        // C11: default bus transfer_sink MUST be a real TransferManager, NOT NoopTransferSink!
        let bus = engine.bus_handle().expect("unified :48191 bus handle");
        let sink = bus.transfer_sink();
        let enqueue_res = sink
            .enqueue(linkpulse_proto::TransferRequest {
                transfer_id: Uuid::new_v4(),
                direction: linkpulse_proto::TransferDirection::Upload,
                source_kind: linkpulse_proto::TransferSourceKind::ClipboardFile,
                local_path: "c11-probe.txt".to_string(),
                remote_dir: "clipboard".to_string(),
                conflict_policy: linkpulse_proto::ConflictPolicy::Rename,
            })
            .await;
        assert!(
            enqueue_res.is_ok(),
            "production engine :48191 default transfer_sink MUST enqueue via shared TransferManager (not NoopTransferSink), got {enqueue_res:?}"
        );
        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);

        // 2. Authenticated engine:
        //    - starts with require_grant_for_tools == true even under LanLocalTrust (C03)
        //    - prepare_route WITHOUT registered session context fails closed & never fabricates Uuid::new_v4() (I14)
        //    - prepare_route_with_session registers real (session_id, controller_spki) BEFORE prepare_route (I14)
        let relay_hits = Arc::new(AtomicUsize::new(0));
        let seen_req: Arc<std::sync::Mutex<Option<RelayTicketRequest>>> =
            Arc::new(std::sync::Mutex::new(None));
        let hits_c = Arc::clone(&relay_hits);
        let seen_c = Arc::clone(&seen_req);
        let app = Router::new().route(
            "/api/v1/relay/ticket",
            post(move |Json(req): Json<RelayTicketRequest>| {
                let hits = Arc::clone(&hits_c);
                let seen = Arc::clone(&seen_c);
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    *seen.lock().unwrap() = Some(req.clone());
                    Json(RelayTicket {
                        ticket_id: Uuid::new_v4(),
                        relay_url: "lprelay://127.0.0.1:49991".to_string(),
                        session_id: req.session_id,
                        target_device_id: req.target_device_id,
                        controller_spki_sha256: req.controller_spki_sha256,
                        token: "lpr1.i14-session-bound".to_string(),
                        expires_at: Utc::now() + chrono::Duration::minutes(3),
                        supports_business_bus: true,
                        supports_media_direct: false,
                    })
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let auth_dir = std::env::temp_dir().join(format!("lp-engine-w5-i14-{}", Uuid::new_v4()));
        let mut auth_cfg = EngineConfig::new(auth_dir.clone());
        auth_cfg.server_url_override = Some(server_url.clone());
        auth_cfg.enable_mdns = false;
        auth_cfg.enable_udp_discovery = false;
        auth_cfg.enable_lan_pair_server = false;

        let mem_store = Arc::new(crate::storage::MemoryCredentialStore::default());
        mem_store
            .save(&PersistedState {
                server_url,
                device_id: "ctrl-w5-i14".to_string(),
                device_name: Some("Ctrl W5".to_string()),
                access_token: Some("jwt-w5".to_string()),
                user: Some(UserProfile {
                    user_id: "user-w5".to_string(),
                    account: "w5@linkpulse.dev".to_string(),
                    display_name: "W5".to_string(),
                }),
                quality: QualityPreset::Balanced,
                allow_remote: false,
            })
            .unwrap();

        let auth_engine = LinkPulseEngine::start_with_store(auth_cfg, mem_store)
            .await
            .expect("start authenticated engine");
        assert!(
            auth_engine.session_authority().require_grant_for_tools(),
            "authenticated engine with active Control Server grant_verifier MUST enable require_grant_for_tools"
        );

        let host_spki =
            "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let ctrl_spki =
            "spki-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        auth_engine
            .trust_store()
            .upsert_host(TrustedHostRecord {
                device_id: "relay-target-w5".to_string(),
                name: "Relay Target".to_string(),
                os: DeviceOs::Windows,
                spki_sha256: host_spki.to_string(),
                media_spki_sha256: None,
                origin: TrustOrigin::LanInteractive,
                last_known_addr: None,
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(48191),
                mac_address: None,
                account_id: Some("user-w5".to_string()),
                trusted_at: Utc::now(),
                last_connected_at: None,
            })
            .expect("seed remote host");

        // Without session context registered, prepare_route MUST fail closed with ZERO relay HTTP calls.
        assert!(
            auth_engine.prepare_route("relay-target-w5").await.is_err(),
            "prepare_route without registered session context must not fabricate a random session_id"
        );
        assert_eq!(relay_hits.load(Ordering::SeqCst), 0);

        // With prepare_route_with_session, the exact authorized (session_id, controller_spki) is sent!
        let real_sid = Uuid::new_v4();
        let route = auth_engine
            .prepare_route_with_session("relay-target-w5", real_sid, ctrl_spki)
            .await
            .expect("prepare_route_with_session succeeds");
        assert_eq!(route.kind, crate::transport::RouteKind::Relay);
        assert_eq!(relay_hits.load(Ordering::SeqCst), 1);
        let recorded = seen_req.lock().unwrap().clone().expect("recorded request");
        assert_eq!(recorded.session_id, real_sid);
        assert_eq!(recorded.controller_spki_sha256, ctrl_spki);
        assert_eq!(recorded.target_device_id, "relay-target-w5");

        drop(route);
        auth_engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&auth_dir);
    }

    #[tokio::test]
    async fn c03_approve_lan_pair_defaults_to_none_and_supports_explicit_tool_consent() {
        use crate::lan_pair::request_lan_pair_pinned;
        use linkpulse_proto::{
            EngineOtpTicket, HostSupportLevel, LanPairRequest, LanPairStatus, PairedEngineClient,
            PermissionKind,
        };

        struct MockPairHostControl {
            host_spki: String,
        }

        #[async_trait::async_trait]
        impl HostControlContract for MockPairHostControl {
            async fn status(&self) -> Result<HostRuntimeStatus, HostControlError> {
                let mut st = HostRuntimeStatus::unsupported("mock-pair");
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
                    pin: "4821".to_string(),
                    passphrase: "c03-pair-otp-passphrase".to_string(),
                    expires_at: Utc::now() + chrono::Duration::seconds(180),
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

        let dir = std::env::temp_dir().join(format!("lp-engine-c03-pair-{}", Uuid::new_v4()));
        let host_id =
            generate_self_signed_identity("host-c03-pair", &["localhost", "127.0.0.1"]).unwrap();
        let ctrl_default =
            generate_self_signed_identity("ctrl-c03-default", &["localhost", "127.0.0.1"]).unwrap();
        let ctrl_consented =
            generate_self_signed_identity("ctrl-c03-consent", &["localhost", "127.0.0.1"]).unwrap();

        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = true;
        cfg.lan_ctrl_port = 0;
        cfg.lan_pair_tls_identity = Some(host_id.clone());
        cfg.host_control = Arc::new(MockPairHostControl {
            host_spki: host_id.spki_sha256.clone(),
        });

        let engine = LinkPulseEngine::start_with_store(
            cfg,
            Arc::new(crate::storage::MemoryCredentialStore::default()),
        )
        .await
        .expect("start host engine");
        let port = engine.lan_ctrl_port().expect("lan ctrl port");
        let host_spki = engine.lan_pair_tls_spki().expect("host tls spki");

        // 1. Default approval (`tool_permission: None`) MUST leave controller at ToolPermission::none().
        let req1_id = Uuid::new_v4();
        let pair1 = request_lan_pair_pinned(
            "127.0.0.1",
            port,
            &host_spki,
            &LanPairRequest {
                request_id: req1_id,
                client_device_id: ctrl_default.device_id.clone(),
                client_name: "Ctrl Default".to_string(),
                client_os: DeviceOs::Windows,
                client_spki_sha256: ctrl_default.spki_sha256.clone(),
                client_cert_pem: ctrl_default.cert_pem.clone().unwrap(),
                client_nonce: "nonce-default-1".to_string(),
                requested_permission: PermissionPreset::FullControl,
                account_assertion: None,
            },
        )
        .await
        .expect("submit Track A pair request 1");
        assert_eq!(pair1.status, LanPairStatus::Pending);

        let resp1 = engine
            .approve_lan_pair(pair1.request_id, LanPairDecision::ApproveFullControl, None)
            .await
            .expect("approve pair 1 without tools");
        assert_eq!(resp1.status, LanPairStatus::Approved);
        assert_eq!(
            engine.get_controller_tool_permission(&ctrl_default.spki_sha256),
            ToolPermission::none(),
            "newly paired controller must default to ToolPermission::none()"
        );

        // 2. Explicit host consent during approval persists the exact consented ToolPermission subset.
        let req2_id = Uuid::new_v4();
        let pair2 = request_lan_pair_pinned(
            "127.0.0.1",
            port,
            &host_spki,
            &LanPairRequest {
                request_id: req2_id,
                client_device_id: ctrl_consented.device_id.clone(),
                client_name: "Ctrl Consented".to_string(),
                client_os: DeviceOs::Macos,
                client_spki_sha256: ctrl_consented.spki_sha256.clone(),
                client_cert_pem: ctrl_consented.cert_pem.clone().unwrap(),
                client_nonce: "nonce-consent-2".to_string(),
                requested_permission: PermissionPreset::FullControl,
                account_assertion: None,
            },
        )
        .await
        .expect("submit Track A pair request 2");
        assert_eq!(pair2.status, LanPairStatus::Pending);

        let consented_subset = ToolPermission {
            clipboard_read: true,
            clipboard_write: false,
            file_upload: true,
            file_download: false,
            terminal: true,
            port_mapping: false,
        };
        let resp2 = engine
            .approve_lan_pair(
                pair2.request_id,
                LanPairDecision::ApproveFullControl,
                Some(consented_subset),
            )
            .await
            .expect("approve pair 2 with explicit tool consent");
        assert_eq!(resp2.status, LanPairStatus::Approved);
        assert_eq!(
            engine.get_controller_tool_permission(&ctrl_consented.spki_sha256),
            consented_subset,
            "approve_lan_pair must persist explicit host tool consent"
        );

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w6_c11_host_transfer_manager_shares_single_instance_with_bus_transfer_sink() {
        let dir = std::env::temp_dir().join(format!("lp-engine-w6-c11-{}", Uuid::new_v4()));
        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = true;
        cfg.lan_ctrl_port = 0;

        let engine = LinkPulseEngine::start_with_store(
            cfg,
            Arc::new(crate::storage::MemoryCredentialStore::default()),
        )
        .await
        .expect("start host engine");

        let host_mgr = engine
            .host_transfer_manager()
            .expect("default engine must expose shared host_transfer_manager");
        let bus = engine.bus_handle().expect("unified :48191 bus handle");
        let transfer_id = Uuid::new_v4();
        let item = bus
            .transfer_sink()
            .enqueue(linkpulse_proto::TransferRequest {
                transfer_id,
                direction: linkpulse_proto::TransferDirection::Upload,
                source_kind: linkpulse_proto::TransferSourceKind::ClipboardFile,
                local_path: "shared-manager-proof.txt".to_string(),
                remote_dir: "clipboard".to_string(),
                conflict_policy: linkpulse_proto::ConflictPolicy::Rename,
            })
            .await
            .expect("bus transfer_sink enqueue succeeds");
        assert_eq!(item.transfer_id, transfer_id);

        let observed = host_mgr
            .get_item(transfer_id)
            .expect("enqueued transfer must appear directly in engine.host_transfer_manager()");
        assert_eq!(observed.file_name, "shared-manager-proof.txt");
        assert_eq!(
            observed.source_kind,
            linkpulse_proto::TransferSourceKind::ClipboardFile
        );

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w6_i14_relay_tunnel_request_validation_dedup_revocation_logout_and_shutdown() {
        use axum::{
            extract::ws::{Message as AxumWsMsg, WebSocketUpgrade},
            response::IntoResponse,
            routing::get,
            Router,
        };
        use futures_util::StreamExt;
        use tokio::net::TcpListener;

        let connected_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let closed_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let conn_c = Arc::clone(&connected_count);
        let closed_c = Arc::clone(&closed_count);

        let app = Router::new().route(
            "/api/v1/relay/tunnel",
            get(move |ws: WebSocketUpgrade| {
                let conn_c = Arc::clone(&conn_c);
                let closed_c = Arc::clone(&closed_c);
                async move {
                    ws.on_upgrade(move |mut socket| async move {
                        conn_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        while let Some(Ok(msg)) = socket.next().await {
                            if matches!(msg, AxumWsMsg::Close(_)) {
                                break;
                            }
                        }
                        closed_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    })
                    .into_response()
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_url = format!("ws://{addr}/api/v1/relay/tunnel");
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let dir = std::env::temp_dir().join(format!("lp-engine-w6-i14-{}", Uuid::new_v4()));
        let mut cfg = EngineConfig::new(dir.clone());
        cfg.server_url_override = Some(format!("http://{addr}"));
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = true;
        cfg.lan_ctrl_port = 0;

        let engine = LinkPulseEngine::start_with_store(
            cfg,
            Arc::new(crate::storage::MemoryCredentialStore::default()),
        )
        .await
        .expect("start host engine");
        let local_dev_id = engine.local_host_state().device_id;
        let ctrl_spki =
            "spki-1111111111111111111111111111111111111111111111111111111111111111";

        let make_ticket = |sid: Uuid, tid: Uuid, target: &str, url: &str| RelayTicket {
            ticket_id: tid,
            relay_url: url.to_string(),
            session_id: sid,
            target_device_id: target.to_string(),
            controller_spki_sha256: ctrl_spki.to_string(),
            token: format!("lpr1.{}", Uuid::new_v4().simple()),
            expires_at: Utc::now() + chrono::Duration::minutes(2),
            supports_business_bus: true,
            supports_media_direct: false,
        };

        // 1. Rejects wrong target_device_id, non-business ticket, expired ticket, and non-WS endpoint.
        let sid_bad = Uuid::new_v4();
        assert!(engine
            .handle_relay_tunnel_request(make_ticket(sid_bad, Uuid::new_v4(), "other-host", &ws_url))
            .await
            .is_err());

        let mut no_bus_ticket = make_ticket(sid_bad, Uuid::new_v4(), &local_dev_id, &ws_url);
        no_bus_ticket.supports_business_bus = false;
        assert!(engine.handle_relay_tunnel_request(no_bus_ticket).await.is_err());

        let mut expired_ticket = make_ticket(sid_bad, Uuid::new_v4(), &local_dev_id, &ws_url);
        expired_ticket.expires_at = Utc::now() - chrono::Duration::seconds(5);
        assert!(engine.handle_relay_tunnel_request(expired_ticket).await.is_err());

        let tcp_ticket = make_ticket(
            sid_bad,
            Uuid::new_v4(),
            &local_dev_id,
            "lprelay://127.0.0.1:49991",
        );
        assert!(engine.handle_relay_tunnel_request(tcp_ticket).await.is_err());
        assert_eq!(engine.active_relay_host_tunnel_count(), 0);

        // 2. Valid request (including relative /api/v1/relay/tunnel URL) spawns & deduplicates!
        let sid_1 = Uuid::new_v4();
        let tid_1 = Uuid::new_v4();
        let t1 = make_ticket(sid_1, tid_1, &local_dev_id, "/api/v1/relay/tunnel");
        assert_eq!(
            engine
                .handle_relay_tunnel_request(t1.clone())
                .await
                .expect("first request spawns tunnel"),
            true
        );
        assert_eq!(
            engine
                .handle_relay_tunnel_request(t1)
                .await
                .expect("duplicate request deduplicated"),
            false
        );

        let sid_2 = Uuid::new_v4();
        let tid_2 = Uuid::new_v4();
        let t2 = make_ticket(sid_2, tid_2, &local_dev_id, &ws_url);
        assert_eq!(
            engine
                .handle_relay_tunnel_request(t2)
                .await
                .expect("second independent session spawns tunnel"),
            true
        );
        assert_eq!(engine.active_relay_host_tunnel_count(), 2);

        // Wait until both RelayHostTunnels connect to the mock relay WS.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while connected_count.load(std::sync::atomic::Ordering::SeqCst) < 2
            && tokio::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            connected_count.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "both managed RelayHostTunnels must connect (and duplicate must NOT open a 3rd)"
        );

        // 3. SessionGrantRevoked for sid_1 cancels ONLY sid_1's tunnel and preserves sid_2!
        engine
            .handle_signaling_message(SignalingMessage::SessionGrantRevoked {
                session_id: sid_1,
                target_device_id: local_dev_id.clone(),
                assist_id: None,
                reason: Some("revoke sid_1".to_string()),
            })
            .await;
        assert_eq!(
            engine.active_relay_host_tunnel_count(),
            1,
            "revoking sid_1 must cancel only sid_1's tunnel and keep sid_2 alive"
        );
        // Re-requesting a tunnel for already-revoked sid_1 MUST be rejected fail-closed!
        assert!(engine
            .handle_relay_tunnel_request(make_ticket(
                sid_1,
                Uuid::new_v4(),
                &local_dev_id,
                &ws_url
            ))
            .await
            .is_err());

        // 4. logout() cancels all remaining managed relay host tunnels!
        engine.logout().await.expect("logout succeeds");
        assert_eq!(
            engine.active_relay_host_tunnel_count(),
            0,
            "logout() must cancel all active RelayHostTunnels"
        );

        // 5. shutdown() also cancels active managed relay host tunnels!
        let sid_3 = Uuid::new_v4();
        assert_eq!(
            engine
                .handle_relay_tunnel_request(make_ticket(
                    sid_3,
                    Uuid::new_v4(),
                    &local_dev_id,
                    &ws_url
                ))
                .await
                .expect("third session spawns tunnel"),
            true
        );
        assert_eq!(engine.active_relay_host_tunnel_count(), 1);
        engine.shutdown().await;
        assert_eq!(
            engine.active_relay_host_tunnel_count(),
            0,
            "shutdown() must cancel all active RelayHostTunnels"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn w6_c13_i18_assist_session_activated_signaling_emits_event_and_filters_invalid() {
        let dir = std::env::temp_dir().join(format!("lp-engine-w6-assist-act-{}", Uuid::new_v4()));
        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;

        let engine = LinkPulseEngine::start_with_store(
            cfg,
            Arc::new(crate::storage::MemoryCredentialStore::default()),
        )
        .await
        .expect("start engine");
        let local_dev_id = engine.local_host_state().device_id;
        let mut ev_rx = engine.subscribe();

        let assist_id = Uuid::new_v4();
        let session_id = Uuid::new_v4();
        let ctrl_spki =
            "spki-2222222222222222222222222222222222222222222222222222222222222222";
        let allowed_permissions = linkpulse_proto::SessionPermission {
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
        let expires_at = Utc::now() + chrono::Duration::minutes(10);

        // Wrong target_device_id and nil UUIDs must be ignored completely.
        engine
            .handle_signaling_message(SignalingMessage::AssistSessionActivated {
                assist_id,
                session_id,
                target_device_id: "different-host".to_string(),
                controller_device_id: "ctrl-1".to_string(),
                controller_spki_sha256: ctrl_spki.to_string(),
                allowed_permissions,
                expires_at,
            })
            .await;
        engine
            .handle_signaling_message(SignalingMessage::AssistSessionActivated {
                assist_id: Uuid::nil(),
                session_id,
                target_device_id: local_dev_id.clone(),
                controller_device_id: "ctrl-1".to_string(),
                controller_spki_sha256: ctrl_spki.to_string(),
                allowed_permissions,
                expires_at,
            })
            .await;
        assert!(
            ev_rx.try_recv().is_err(),
            "invalid or mismatched AssistSessionActivated must not emit EngineEvent"
        );

        // N19: Already-expired AssistSessionActivated targeting this host MUST NOT emit
        // `AssistSessionActivated`, and MUST instead emit targeted `SessionGrantRevoked` and
        // record the session as revoked in the durable journal for immediate desktop teardown!
        let expired_sid = Uuid::new_v4();
        engine
            .handle_signaling_message(SignalingMessage::AssistSessionActivated {
                assist_id,
                session_id: expired_sid,
                target_device_id: local_dev_id.clone(),
                controller_device_id: "ctrl-1".to_string(),
                controller_spki_sha256: ctrl_spki.to_string(),
                allowed_permissions,
                expires_at: Utc::now() - chrono::Duration::seconds(1),
            })
            .await;
        let expired_ev = ev_rx
            .try_recv()
            .expect("N19: already-expired AssistSessionActivated must emit targeted SessionGrantRevoked");
        assert!(
            matches!(
                expired_ev,
                EngineEvent::SessionGrantRevoked {
                    session_id: s,
                    target_device_id: ref t,
                    assist_id: Some(a),
                    ..
                } if s == expired_sid && t == &local_dev_id && a == assist_id
            ),
            "N19: expected SessionGrantRevoked for expired activation, got {expired_ev:?}"
        );
        assert!(
            engine.is_session_revoked(expired_sid),
            "N19: expired activation must be recorded in durable revocation journal"
        );
        assert!(ev_rx.try_recv().is_err());

        // Valid AssistSessionActivated targeting this host emits EngineEvent::AssistSessionActivated.
        engine
            .handle_signaling_message(SignalingMessage::AssistSessionActivated {
                assist_id,
                session_id,
                target_device_id: local_dev_id.clone(),
                controller_device_id: "ctrl-remote-1".to_string(),
                controller_spki_sha256: ctrl_spki.to_string(),
                allowed_permissions,
                expires_at,
            })
            .await;

        let ev = ev_rx
            .try_recv()
            .expect("EngineEvent::AssistSessionActivated emitted");
        assert!(matches!(
            ev,
            EngineEvent::AssistSessionActivated {
                assist_id: a,
                session_id: s,
                target_device_id: t,
                controller_device_id: c,
                controller_spki_sha256: spki,
                allowed_permissions: perms,
                expires_at: exp,
            } if a == assist_id
                && s == session_id
                && t == local_dev_id
                && c == "ctrl-remote-1"
                && spki == ctrl_spki
                && perms == allowed_permissions
                && exp == expires_at
        ));

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn macos_fallback_caps_and_live_banner_propagation_on_device_info() {
        let mac_caps = default_caps_for_os(DeviceOs::Macos);
        assert_eq!(mac_caps.max_resolution, "2560x1600");
        assert_eq!(mac_caps.max_fps, 60);
        assert_eq!(default_display_label(DeviceOs::Macos), "2560×1600 60Hz");

        let dir = std::env::temp_dir().join(format!("lp-banner-prop-{}", Uuid::new_v4()));
        let mut cfg = EngineConfig::new(dir.clone());
        cfg.enable_mdns = false;
        cfg.enable_udp_discovery = false;
        cfg.enable_lan_pair_server = false;

        let engine = LinkPulseEngine::start_with_store(
            cfg,
            Arc::new(crate::storage::MemoryCredentialStore::default()),
        )
        .await
        .expect("start engine");

        let host_spki =
            "spki-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
        engine
            .trust_store()
            .upsert_host(TrustedHostRecord {
                device_id: "mac-host-1".to_string(),
                name: "Mac Studio".to_string(),
                os: DeviceOs::Macos,
                spki_sha256: host_spki.to_string(),
                media_spki_sha256: None,
                origin: TrustOrigin::LanInteractive,
                last_known_addr: Some("192.168.1.50".to_string()),
                stream_http_port: Some(48189),
                stream_https_port: Some(48184),
                lan_ctrl_port: Some(48191),
                mac_address: None,
                account_id: None,
                trusted_at: Utc::now(),
                last_connected_at: None,
            })
            .expect("upsert trusted host");

        // Before live banner, trust store seeds lan_ctrl_port and 2560x1600@60 fallback.
        let before = engine
            .devices()
            .into_iter()
            .find(|d| d.device_id == "mac-host-1")
            .expect("trusted mac host");
        assert_eq!(before.lan_ctrl_port, Some(48191));
        assert_eq!(before.capabilities.max_resolution, "2560x1600");
        assert_eq!(before.capabilities.max_fps, 60);
        assert!(before.host_capabilities.is_none());

        // After recording a live `/lp/v1/info` banner, DeviceInfo reflects real port & tools.
        let mut live_caps = HostCapabilities::default();
        live_caps.support_level = linkpulse_proto::HostSupportLevel::FullHost;
        live_caps.max_width = 3456;
        live_caps.max_height = 2234;
        live_caps.max_fps = 120;
        live_caps.lan_ctrl_port = 48291;
        live_caps.tools = default_tool_capabilities();
        let banner = LanHostBanner {
            contract_version: linkpulse_proto::HOST_CONTRACT_VERSION,
            device_id: "mac-host-1".to_string(),
            device_name: "Mac Studio".to_string(),
            os: DeviceOs::Macos,
            arch: "aarch64".to_string(),
            allow_remote: true,
            low_power_mode_enabled: false,
            auth_policy: RemoteAuthPolicy::LanLocalTrust,
            account_hash: None,
            host_spki_sha256: host_spki.to_string(),
            stream_http_port: 48189,
            stream_https_port: 48184,
            lan_ctrl_port: 48291,
            engine_running: Some(true),
            capabilities: live_caps.clone(),
        };
        engine.record_host_banner("mac-host-1", &banner);

        let after = engine
            .devices()
            .into_iter()
            .find(|d| d.device_id == "mac-host-1")
            .expect("trusted mac host after banner");
        assert_eq!(after.lan_ctrl_port, Some(48291));
        assert_eq!(after.capabilities.max_resolution, "3456x2234");
        assert_eq!(after.capabilities.max_fps, 120);
        assert_eq!(after.host_capabilities.as_ref(), Some(&live_caps));
        assert!(
            after
                .host_capabilities
                .as_ref()
                .unwrap()
                .tools
                .bus_tls_h2
        );

        engine.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
