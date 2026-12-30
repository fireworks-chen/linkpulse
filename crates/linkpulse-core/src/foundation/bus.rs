use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use linkpulse_proto::{
    AccountTrustAssertion, BusEnvelope, BusEventMessage, BusFrame, BusStreamKind, ControlMessage,
    HostCapabilities, SessionPermission, ToolCapabilities, BUS_ALPN_H2, BUS_PROTOCOL_VERSION,
};
use rustls::ProtocolVersion;
use serde::{Deserialize, Serialize};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use uuid::Uuid;

use crate::foundation::auth::SessionRevocationEvent;
use crate::foundation::messaging::{
    encode_bus_frame, FrameDecoder, StreamPermit, StreamScheduler, StreamSchedulerConfig,
};
use crate::foundation::tls::{
    extract_peer_spki_sha256, normalize_spki_sha256, parse_identity_cert_and_key, tls_server_name,
    verify_spki_sha256_constant_time, verify_tls13_h2_negotiated, BusTlsClientConfig,
    BusTlsServerConfig,
};
use crate::foundation::{
    BusStream, BusinessContext, BusinessRegistry, DeviceIdentityRef, FoundationError,
    NoopTransferSink, SessionAuthRequest, SessionAuthority, TransferSink,
};
use crate::transport::{PreparedRoute, RouteLease};

const HEADER_BUS_VERSION: &str = "x-linkpulse-bus-version";
const HEADER_STREAM_KIND: &str = "x-linkpulse-stream-kind";
const HEADER_STREAM_PRIORITY: &str = "x-linkpulse-priority";
const HEADER_ERROR_B64: &str = "x-linkpulse-error-b64";
const HEADER_REVOKED: &str = "x-linkpulse-revoked";

const STREAM_CHANNEL_CAPACITY: usize = 64;
const EVENT_BROADCAST_CAPACITY: usize = 128;

/// Global concurrent connection cap for `:48191` TLS/H2 pairing & business bus listeners.
pub(crate) const BUS_MAX_GLOBAL_CONNECTIONS: usize = 128;
/// Per-source-IP concurrent connection cap for `:48191` listeners.
pub(crate) const BUS_MAX_PER_IP_CONNECTIONS: usize = 16;
/// Global concurrent connection cap for Relay endpoints & bridges.
pub(crate) const RELAY_MAX_GLOBAL_CONNECTIONS: usize = 256;
/// Per-source-IP concurrent connection cap for Relay endpoints & bridges.
pub(crate) const RELAY_MAX_PER_IP_CONNECTIONS: usize = 32;
/// Hard timeout for TLS 1.3 and HTTP/2 server-side handshakes (slowloris protection).
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Pre-spawn connection admission limiter enforcing a global semaphore cap and an RAII per-IP cap.
#[derive(Debug, Clone)]
pub(crate) struct ConnectionAdmissionLimiter {
    global: Arc<Semaphore>,
    per_ip_limit: usize,
    per_ip_counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

/// RAII guard releasing both the global semaphore permit and per-IP counter entry on drop.
#[derive(Debug)]
pub(crate) struct ConnectionAdmissionGuard {
    _global_permit: OwnedSemaphorePermit,
    ip: IpAddr,
    per_ip_counts: Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl Drop for ConnectionAdmissionGuard {
    fn drop(&mut self) {
        let mut counts = self
            .per_ip_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(count) = counts.get_mut(&self.ip) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

impl ConnectionAdmissionLimiter {
    pub(crate) fn new(global_limit: usize, per_ip_limit: usize) -> Self {
        Self {
            global: Arc::new(Semaphore::new(global_limit.max(1))),
            per_ip_limit: per_ip_limit.max(1),
            per_ip_counts: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Synchronously tries to acquire both a global slot and a per-IP slot before spawning a task.
    pub(crate) fn try_acquire(&self, ip: IpAddr) -> Option<ConnectionAdmissionGuard> {
        let global_permit = Arc::clone(&self.global).try_acquire_owned().ok()?;
        let mut counts = self
            .per_ip_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = counts.entry(ip).or_insert(0);
        if *entry >= self.per_ip_limit {
            if *entry == 0 {
                counts.remove(&ip);
            }
            return None;
        }
        *entry += 1;
        Some(ConnectionAdmissionGuard {
            _global_permit: global_permit,
            ip,
            per_ip_counts: Arc::clone(&self.per_ip_counts),
        })
    }

    #[cfg(test)]
    pub(crate) fn active_for_ip(&self, ip: IpAddr) -> usize {
        self.per_ip_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&ip)
            .copied()
            .unwrap_or(0)
    }

    #[cfg(test)]
    pub(crate) fn tracked_ip_count(&self) -> usize {
        self.per_ip_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

/// Optional structured credential envelope serialized into `ControlMessage::AuthorizeSession::grant_token`
/// when a controller needs to carry an [`AccountTrustAssertion`] alongside an optional `grant_token`
/// over the frozen `:48191` Control wire schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BusAuthCredential {
    #[serde(default)]
    pub grant_token: Option<String>,
    #[serde(default)]
    pub account_assertion: Option<AccountTrustAssertion>,
}

impl BusAuthCredential {
    pub fn encode_token(&self) -> Result<String, FoundationError> {
        serde_json::to_string(self)
            .map_err(|err| FoundationError::InvalidInput(format!("序列化总线授权凭据失败: {err}")))
    }
}

fn parse_wire_grant_token(
    raw: Option<String>,
) -> Result<(Option<String>, Option<AccountTrustAssertion>), FoundationError> {
    let Some(raw_token) = raw else {
        return Ok((None, None));
    };
    let trimmed = raw_token.trim();
    if trimmed.is_empty() {
        return Err(FoundationError::Unauthorized(
            "会话授权 grant_token 不能为空".to_string(),
        ));
    }
    if trimmed.starts_with('{') {
        let cred: BusAuthCredential = serde_json::from_str(trimmed).map_err(|err| {
            FoundationError::Unauthorized(format!("会话授权 grant_token 载荷格式无效: {err}"))
        })?;
        let token = match cred.grant_token {
            Some(t) => {
                let inner = t.trim();
                if inner.is_empty() {
                    return Err(FoundationError::Unauthorized(
                        "会话授权凭据中的 grant_token 不能为空".to_string(),
                    ));
                }
                Some(inner.to_string())
            }
            None => None,
        };
        if token.is_none() && cred.account_assertion.is_none() {
            return Err(FoundationError::Unauthorized(
                "会话授权凭据未包含有效 grant_token 或账号断言".to_string(),
            ));
        }
        return Ok((token, cred.account_assertion));
    }
    Ok((Some(trimmed.to_string()), None))
}

/// Server configuration for the unified `:48191` TLS 1.3 + HTTP/2 host bus.
#[derive(Debug, Clone)]
pub struct BusServerConfig {
    pub bind_addr: SocketAddr,
    pub tls: BusTlsServerConfig,
}

/// Live snapshot of an active, authorized, non-revoked, non-expired session on the unified
/// `:48191` TLS 1.3 + HTTP/2 host business bus listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveAuthorizedBusSession {
    pub session_id: Uuid,
    pub peer_device_id: String,
    pub peer_spki_sha256: String,
    pub effective_permissions: SessionPermission,
    pub expires_at: Option<DateTime<Utc>>,
}

/// Unified `:48191` TLS 1.3 + HTTP/2 host bus server builder and dispatcher.
pub struct BusServer {
    pub config: BusServerConfig,
    pub registry: Arc<BusinessRegistry>,
    authority: Option<Arc<dyn SessionAuthority>>,
    revocation_rx: Option<broadcast::Receiver<SessionRevocationEvent>>,
    default_permission_cap: SessionPermission,
    host_capabilities: HostCapabilities,
    transfer_sink: Arc<dyn TransferSink>,
    scheduler_config: StreamSchedulerConfig,
    allowed_client_spkis: Option<Vec<String>>,
}

impl BusServer {
    pub fn new(config: BusServerConfig, registry: Arc<BusinessRegistry>) -> Self {
        let mut host_capabilities = HostCapabilities::default();
        host_capabilities.tools = ToolCapabilities {
            bus_tls_h2: true,
            ..ToolCapabilities::default()
        };
        Self {
            config,
            registry,
            authority: None,
            revocation_rx: None,
            default_permission_cap: SessionPermission::deny_all(),
            host_capabilities,
            transfer_sink: Arc::new(NoopTransferSink),
            scheduler_config: StreamSchedulerConfig::default(),
            allowed_client_spkis: None,
        }
    }

    pub fn with_authority(mut self, authority: Arc<dyn SessionAuthority>) -> Self {
        self.authority = Some(authority);
        self
    }

    /// Attaches an additional revocation broadcast receiver (note: [`DefaultSessionAuthority`]
    /// passed via [`Self::with_authority`] is subscribed automatically).
    pub fn with_revocation_rx(
        mut self,
        rx: broadcast::Receiver<SessionRevocationEvent>,
    ) -> Self {
        self.revocation_rx = Some(rx);
        self
    }

    /// Retains compatibility with builder chains, but **never** authorizes sessions when
    /// [`Self::with_authority`] has not been configured (fail-closed).
    pub fn with_default_permission_cap(mut self, cap: SessionPermission) -> Self {
        self.default_permission_cap = cap;
        self
    }

    pub fn with_host_capabilities(mut self, mut caps: HostCapabilities) -> Self {
        caps.tools.bus_tls_h2 = true;
        self.host_capabilities = caps;
        self
    }

    pub fn with_transfer_sink(mut self, sink: Arc<dyn TransferSink>) -> Self {
        self.transfer_sink = sink;
        self
    }

    pub fn with_scheduler_config(mut self, scheduler_config: StreamSchedulerConfig) -> Self {
        self.scheduler_config = scheduler_config;
        self
    }

    pub fn with_allowed_client_spkis(mut self, spkis: Vec<String>) -> Self {
        self.allowed_client_spkis = Some(spkis);
        self
    }

    /// Builds a [`BusServerHandle`] wired to `SessionAuthority` and revocation subscribers
    /// without binding its own TCP listener, enabling unified `:48191` TLS 1.3 + HTTP/2
    /// multiplexing alongside `/lp/v1/*` pairing endpoints.
    pub(crate) fn into_embedded_handle(
        self,
        local_addr: SocketAddr,
        server_spki_sha256: String,
        enforce_client_auth_on_bus: bool,
    ) -> Result<BusServerHandle, FoundationError> {
        let mut host_capabilities = self.host_capabilities;
        host_capabilities.lan_ctrl_port = local_addr.port();
        host_capabilities.tools.bus_tls_h2 = true;

        let scheduler = Arc::new(StreamScheduler::new(self.scheduler_config));
        let (shutdown_tx, _) = watch::channel(false);

        let mut revocation_receivers = Vec::new();
        if let Some(rx) = self
            .authority
            .as_ref()
            .and_then(|auth| auth.subscribe_revocation_events())
        {
            revocation_receivers.push(rx);
        }
        if let Some(extra_rx) = self.revocation_rx {
            revocation_receivers.push(extra_rx);
        }

        let shared = Arc::new(BusServerState {
            server_device_id: self.config.tls.identity.device_id.clone(),
            server_spki_sha256: server_spki_sha256.clone(),
            require_client_auth: enforce_client_auth_on_bus,
            registry: self.registry,
            authority: self.authority,
            _default_permission_cap: self.default_permission_cap,
            host_capabilities: RwLock::new(host_capabilities),
            transfer_sink: self.transfer_sink,
            scheduler: Arc::clone(&scheduler),
            sessions: RwLock::new(HashMap::new()),
            revoked_spkis: RwLock::new(HashSet::new()),
            revoked_sessions: RwLock::new(HashSet::new()),
            shutdown_rx: shutdown_tx.subscribe(),
        });

        let revocation_tasks =
            spawn_revocation_subscriber_tasks(revocation_receivers, Arc::clone(&shared), &shutdown_tx);

        Ok(BusServerHandle {
            local_addr,
            server_spki_sha256,
            state: shared,
            shutdown_tx,
            accept_task: Mutex::new(None),
            revocation_tasks: Mutex::new(revocation_tasks),
        })
    }

    /// Binds the TCP listener and starts accepting TLS 1.3 + ALPN `h2` bus connections.
    pub async fn start(self) -> Result<BusServerHandle, FoundationError> {
        self.config.tls.validate()?;
        let (_, _, server_spki_sha256) = parse_identity_cert_and_key(&self.config.tls.identity)?;
        let rustls_cfg = self.config.tls.build_server_config_with_options(
            self.allowed_client_spkis.as_deref(),
            vec![BUS_ALPN_H2.to_vec()],
        )?;
        let listener = TcpListener::bind(self.config.bind_addr)
            .await
            .map_err(|err| FoundationError::Transport(format!("绑定总线端口失败: {err}")))?;
        let local_addr = listener
            .local_addr()
            .map_err(|err| FoundationError::Transport(format!("获取监听地址失败: {err}")))?;

        let require_client_auth = self.config.tls.require_client_auth;
        let handle = self.into_embedded_handle(
            local_addr,
            server_spki_sha256.clone(),
            require_client_auth,
        )?;
        let mut shutdown_rx = handle.shutdown_tx.subscribe();

        let tls_acceptor = TlsAcceptor::from(rustls_cfg);
        let shared_loop = Arc::clone(&handle.state);
        let admission = ConnectionAdmissionLimiter::new(
            BUS_MAX_GLOBAL_CONNECTIONS,
            BUS_MAX_PER_IP_CONNECTIONS,
        );
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => {
                        break;
                    }
                    accept_res = listener.accept() => {
                        let (tcp_stream, peer_addr) = match accept_res {
                            Ok(pair) => pair,
                            Err(err) => {
                                tracing::warn!(error = %err, "BusServer accept error");
                                continue;
                            }
                        };
                        let Some(admission_guard) = admission.try_acquire(peer_addr.ip()) else {
                            tracing::warn!(%peer_addr, "BusServer connection rejected by global/per-IP admission limit");
                            drop(tcp_stream);
                            continue;
                        };
                        let _ = tcp_stream.set_nodelay(true);
                        let acceptor = tls_acceptor.clone();
                        let state = Arc::clone(&shared_loop);
                        tokio::spawn(async move {
                            let _admission_guard = admission_guard;
                            if let Err(err) = serve_tls_h2_connection(acceptor, tcp_stream, peer_addr, state).await {
                                tracing::debug!(%peer_addr, error = %err, "BusServer connection closed");
                            }
                        });
                    }
                }
            }
        });

        if let Ok(mut guard) = handle.accept_task.lock() {
            *guard = Some(accept_task);
        }

        tracing::info!(%local_addr, spki = %server_spki_sha256, "Started unified TLS 1.3 + HTTP/2 host bus server");

        Ok(handle)
    }
}

fn spawn_revocation_subscriber_tasks(
    revocation_receivers: Vec<broadcast::Receiver<SessionRevocationEvent>>,
    shared: Arc<BusServerState>,
    shutdown_tx: &watch::Sender<bool>,
) -> Vec<JoinHandle<()>> {
    let mut revocation_tasks = Vec::with_capacity(revocation_receivers.len());
    for mut rev_rx in revocation_receivers {
        let rev_state = Arc::clone(&shared);
        let mut rev_shutdown_rx = shutdown_tx.subscribe();
        revocation_tasks.push(tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut rev_shutdown_rx) => break,
                    recv_res = rev_rx.recv() => {
                        match recv_res {
                            Ok(ev) => {
                                if let Some(sid) = ev.session_id {
                                    // Scoped single-session revocation: cancel ONLY sessions with
                                    // `session_id == sid` while preserving independent SPKI trust.
                                    let spki_filter = (!ev.spki_sha256.trim().is_empty())
                                        .then_some(ev.spki_sha256.as_str());
                                    let _ = rev_state.revoke_session_internal(
                                        sid,
                                        spki_filter,
                                        &ev.reason,
                                    );
                                } else {
                                    // Full SPKI revocation: block new streams and cancel all live
                                    // streams for this SPKI immediately without recursing.
                                    let _ = rev_state
                                        .revoke_spki_internal(&ev.spki_sha256, &ev.reason, false)
                                        .await;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                tracing::warn!(
                                    skipped,
                                    "BusServer revocation subscriber lagged; failing closed by cancelling active sessions"
                                );
                                rev_state.cancel_all_sessions(
                                    "撤权广播队列溢出，已按 Fail-Closed 策略断开活动会话",
                                );
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        }));
    }
    revocation_tasks
}

/// Live handle to a running [`BusServer`]. Automatically shuts down on drop.
pub struct BusServerHandle {
    local_addr: SocketAddr,
    server_spki_sha256: String,
    state: Arc<BusServerState>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Mutex<Option<JoinHandle<()>>>,
    revocation_tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl BusServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn server_spki_sha256(&self) -> &str {
        &self.server_spki_sha256
    }

    pub fn scheduler(&self) -> Arc<StreamScheduler> {
        Arc::clone(&self.state.scheduler)
    }

    pub fn transfer_sink(&self) -> Arc<dyn TransferSink> {
        Arc::clone(&self.state.transfer_sink)
    }

    pub fn active_session_count(&self) -> usize {
        self.state
            .sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Returns the live authorized sessions currently active on this `:48191` bus listener,
    /// strictly filtering out unauthenticated, revoked, cancelled, or expired sessions.
    pub fn active_authorized_sessions(&self) -> Vec<LiveAuthorizedBusSession> {
        if *self.shutdown_tx.borrow() {
            return Vec::new();
        }
        let connections: Vec<Arc<ConnectionSession>> = self
            .state
            .sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let now = Utc::now();
        let mut sessions = Vec::with_capacity(connections.len());
        for conn in connections {
            if let Some(snapshot) = conn.live_authorized_snapshot(&self.state, now) {
                sessions.push(snapshot);
            }
        }
        sessions.sort_by(|a, b| {
            a.session_id
                .cmp(&b.session_id)
                .then_with(|| a.peer_spki_sha256.cmp(&b.peer_spki_sha256))
        });
        sessions
    }

    pub fn is_spki_revoked(&self, spki_sha256: &str) -> bool {
        self.state.is_spki_revoked(spki_sha256)
    }

    pub fn is_session_revoked(&self, session_id: Uuid) -> bool {
        self.state.is_session_revoked(session_id)
    }

    /// Host-local administrative revocation: immediately blocks new openings & broadcasts
    /// `cancel_tx` to terminate every logical stream belonging to `target_spki_sha256`, then
    /// persists the revocation via [`SessionAuthority::revoke`] and propagates any error.
    pub async fn revoke_spki(
        &self,
        target_spki_sha256: &str,
        reason: impl Into<String>,
    ) -> Result<usize, FoundationError> {
        let reason_str = reason.into();
        self.state
            .revoke_spki_internal(target_spki_sha256, &reason_str, true)
            .await
    }

    /// Revokes a single active session by `session_id` and broadcasts `cancel_tx` without revoking
    /// the controller's SPKI or unrelated sessions.
    pub async fn revoke_session(&self, session_id: Uuid, reason: impl Into<String>) -> bool {
        let reason_str = reason.into();
        self.state
            .revoke_session_internal(session_id, None, &reason_str)
            > 0
    }

    /// Broadcasts a [`BusEventMessage`] onto all active `Events` streams of `session_id`.
    pub async fn broadcast_event(
        &self,
        session_id: Uuid,
        event: BusEventMessage,
    ) -> Result<(), FoundationError> {
        let matched: Vec<Arc<ConnectionSession>> = {
            let guard = self.state.sessions.read().unwrap_or_else(|e| e.into_inner());
            guard
                .values()
                .filter(|s| s.current_session_id() == Some(session_id))
                .cloned()
                .collect()
        };
        if matched.is_empty() {
            return Err(FoundationError::InvalidInput(format!(
                "未找到活动会话: {session_id}"
            )));
        }
        for session in matched {
            let _ = session.event_broadcast.send(event.clone());
        }
        Ok(())
    }

    /// Updates the live [`HostCapabilities`] advertised in `:48191` `ControlMessage::Hello`
    /// and injected into newly opened [`BusinessContext`] instances (e.g. after async
    /// `host_control.probe()` resolves the media engine's `:48184` `media_spki_sha256`).
    pub fn update_host_capabilities(&self, mut caps: HostCapabilities) {
        caps.lan_ctrl_port = self.local_addr.port();
        caps.tools.bus_tls_h2 = true;
        if let Ok(mut guard) = self.state.host_capabilities.write() {
            if caps.media_spki_sha256.is_none() {
                caps.media_spki_sha256 = guard.media_spki_sha256.clone();
            }
            *guard = caps;
        }
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let sessions: Vec<Arc<ConnectionSession>> = {
            let mut guard = self.state.sessions.write().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, s)| s).collect()
        };
        for s in sessions {
            s.cancel_only();
            if let Some(sid) = s.take_session_id() {
                self.state.notify_session_ended(sid);
            }
        }
        if let Ok(mut guard) = self.accept_task.lock() {
            if let Some(task) = guard.take() {
                task.abort();
            }
        }
        if let Ok(mut guard) = self.revocation_tasks.lock() {
            for task in guard.drain(..) {
                task.abort();
            }
        }
    }
}

impl Drop for BusServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct BusServerState {
    server_device_id: String,
    server_spki_sha256: String,
    require_client_auth: bool,
    registry: Arc<BusinessRegistry>,
    authority: Option<Arc<dyn SessionAuthority>>,
    _default_permission_cap: SessionPermission,
    host_capabilities: RwLock<HostCapabilities>,
    transfer_sink: Arc<dyn TransferSink>,
    scheduler: Arc<StreamScheduler>,
    sessions: RwLock<HashMap<Uuid, Arc<ConnectionSession>>>,
    revoked_spkis: RwLock<HashSet<String>>,
    revoked_sessions: RwLock<HashSet<Uuid>>,
    shutdown_rx: watch::Receiver<bool>,
}

impl BusServerState {
    fn is_spki_revoked(&self, spki_sha256: &str) -> bool {
        let Ok(norm) = normalize_spki_sha256(spki_sha256) else {
            return false;
        };
        let guard = self.revoked_spkis.read().unwrap_or_else(|e| e.into_inner());
        guard
            .iter()
            .any(|entry| verify_spki_sha256_constant_time(entry, &norm))
    }

    fn is_session_revoked(&self, session_id: Uuid) -> bool {
        self.revoked_sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&session_id)
    }

    fn notify_session_ended(&self, session_id: Uuid) {
        if session_id.is_nil() {
            return;
        }
        let still_active_elsewhere = self
            .sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|s| s.current_session_id() == Some(session_id));
        if still_active_elsewhere {
            return;
        }
        if let Some(ref auth) = self.authority {
            auth.on_session_ended(session_id);
        }
    }

    fn revoke_session_internal(
        &self,
        session_id: Uuid,
        spki_filter: Option<&str>,
        reason: &str,
    ) -> usize {
        {
            let mut guard = self
                .revoked_sessions
                .write()
                .unwrap_or_else(|e| e.into_inner());
            guard.insert(session_id);
        }

        let normalized_filter = spki_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| normalize_spki_sha256(s).unwrap_or_else(|_| s.to_ascii_lowercase()));

        let matched: Vec<Arc<ConnectionSession>> = {
            let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            guard
                .values()
                .filter(|s| {
                    if s.current_session_id() != Some(session_id) {
                        return false;
                    }
                    if let Some(ref filter) = normalized_filter {
                        let spki = s.current_spki();
                        !spki.is_empty() && verify_spki_sha256_constant_time(&spki, filter)
                    } else {
                        true
                    }
                })
                .cloned()
                .collect()
        };

        let count = matched.len();
        for session in matched {
            session.mark_revoked_and_cancel(reason);
        }
        count
    }

    fn cancel_all_sessions(&self, reason: &str) {
        let all: Vec<Arc<ConnectionSession>> = {
            let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            guard.values().cloned().collect()
        };
        for session in all {
            session.mark_revoked_and_cancel(reason);
        }
    }

    fn block_and_cancel_spki_sessions(&self, normalized: &str, reason: &str) -> usize {
        {
            let mut guard = self.revoked_spkis.write().unwrap_or_else(|e| e.into_inner());
            guard.insert(normalized.to_string());
        }

        let matched: Vec<Arc<ConnectionSession>> = {
            let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            guard
                .values()
                .filter(|s| {
                    let spki = s.peer_spki_sha256.read().unwrap_or_else(|e| e.into_inner());
                    !spki.is_empty() && verify_spki_sha256_constant_time(&spki, normalized)
                })
                .cloned()
                .collect()
        };

        let count = matched.len();
        for session in matched {
            session.mark_revoked_and_cancel(reason);
        }
        count
    }

    async fn revoke_spki_internal(
        &self,
        target_spki_sha256: &str,
        reason: &str,
        notify_authority: bool,
    ) -> Result<usize, FoundationError> {
        let normalized = normalize_spki_sha256(target_spki_sha256)
            .unwrap_or_else(|_| target_spki_sha256.trim().to_ascii_lowercase());

        // Step 1 & 2: Block new streams & terminate active sessions FIRST (never delayed or skipped
        // by persistence I/O failures).
        let count = self.block_and_cancel_spki_sessions(&normalized, reason);

        // Step 3: Persist via SessionAuthority and strictly propagate any failure.
        if notify_authority {
            if let Some(ref auth) = self.authority {
                auth.revoke(&normalized, reason).await?;
            }
        }
        Ok(count)
    }

    async fn revoke_self_from_peer(
        &self,
        caller_spki_sha256: &str,
        target_spki_sha256: &str,
        reason: &str,
    ) -> Result<usize, FoundationError> {
        let caller_norm = normalize_spki_sha256(caller_spki_sha256)?;
        let target_norm = normalize_spki_sha256(target_spki_sha256)?;
        if !verify_spki_sha256_constant_time(&caller_norm, &target_norm) {
            return Err(FoundationError::Unauthorized(
                "跨设备撤权被拒绝：总线仅允许已认证会话自撤（跨设备撤权仅限本机管理接口）"
                    .to_string(),
            ));
        }

        // Step 1 & 2: Block new streams & cancel active streams for self immediately.
        let count = self.block_and_cancel_spki_sessions(&target_norm, reason);

        // Step 3: Persist self-revocation through SessionAuthority::revoke_from_peer and propagate errors.
        if let Some(ref auth) = self.authority {
            auth.revoke_from_peer(&caller_norm, &target_norm, reason)
                .await?;
        }
        Ok(count)
    }
}

struct AuthGenerationState {
    generation: u64,
    session_id: Option<Uuid>,
    effective_permissions: SessionPermission,
    grant_expires_at: Option<DateTime<Utc>>,
    grant_expired: bool,
    /// Per-authorization-generation cancellation sender; fires immediately on re-auth,
    /// permission change/downgrade, grant expiration, session/SPKI revocation, or disconnect.
    gen_cancel_tx: watch::Sender<bool>,
    expiry_task: Option<JoinHandle<()>>,
}

struct ConnectionSession {
    conn_id: Uuid,
    tls_verified_spki: Option<String>,
    peer_spki_sha256: RwLock<String>,
    peer_device_id: RwLock<String>,
    attempt_id: RwLock<Option<Uuid>>,
    authorized: AtomicBool,
    revoked: AtomicBool,
    auth_state: Mutex<AuthGenerationState>,
    cancel_tx: watch::Sender<bool>,
    event_broadcast: broadcast::Sender<BusEventMessage>,
    event_tx: mpsc::Sender<BusEnvelope>,
}

impl ConnectionSession {
    fn new(tls_verified_spki: Option<String>) -> (Arc<Self>, mpsc::Receiver<BusEnvelope>) {
        let (cancel_tx, _) = watch::channel(false);
        let (gen_cancel_tx, _) = watch::channel(true);
        let (event_broadcast, _) = broadcast::channel(EVENT_BROADCAST_CAPACITY);
        let (event_tx, event_rx) = mpsc::channel(EVENT_BROADCAST_CAPACITY);
        let initial_spki = tls_verified_spki.clone().unwrap_or_default();
        (
            Arc::new(Self {
                conn_id: Uuid::new_v4(),
                tls_verified_spki,
                peer_spki_sha256: RwLock::new(initial_spki),
                peer_device_id: RwLock::new(String::new()),
                attempt_id: RwLock::new(None),
                authorized: AtomicBool::new(false),
                revoked: AtomicBool::new(false),
                auth_state: Mutex::new(AuthGenerationState {
                    generation: 0,
                    session_id: None,
                    effective_permissions: SessionPermission::deny_all(),
                    grant_expires_at: None,
                    grant_expired: false,
                    gen_cancel_tx,
                    expiry_task: None,
                }),
                cancel_tx,
                event_broadcast,
                event_tx,
            }),
            event_rx,
        )
    }

    fn is_cancelled(&self) -> bool {
        *self.cancel_tx.borrow()
    }

    fn is_revoked(&self) -> bool {
        self.revoked.load(Ordering::Acquire)
    }

    fn is_grant_expired(&self) -> bool {
        let mut guard = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.grant_expired {
            return true;
        }
        if let Some(deadline) = guard.grant_expires_at {
            if Utc::now() >= deadline {
                self.authorized.store(false, Ordering::Release);
                guard.effective_permissions = SessionPermission::deny_all();
                guard.grant_expired = true;
                let _ = guard.gen_cancel_tx.send(true);
                if let Some(task) = guard.expiry_task.take() {
                    task.abort();
                }
                return true;
            }
        }
        false
    }

    fn current_session_id(&self) -> Option<Uuid> {
        self.auth_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .session_id
    }

    fn take_session_id(&self) -> Option<Uuid> {
        self.auth_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .session_id
            .take()
    }

    fn cancel_only(&self) {
        self.authorized.store(false, Ordering::Release);
        {
            let mut guard = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
            let _ = guard.gen_cancel_tx.send(true);
            if let Some(task) = guard.expiry_task.take() {
                task.abort();
            }
        }
        let _ = self.cancel_tx.send(true);
    }

    fn mark_revoked_and_cancel(&self, _reason: &str) {
        self.revoked.store(true, Ordering::Release);
        self.authorized.store(false, Ordering::Release);
        {
            let mut guard = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
            guard.effective_permissions = SessionPermission::deny_all();
            guard.grant_expires_at = None;
            let _ = guard.gen_cancel_tx.send(true);
            if let Some(task) = guard.expiry_task.take() {
                task.abort();
            }
        }
        let _ = self.cancel_tx.send(true);
    }

    /// Cancels all live streams belonging to the current authorization generation without tearing
    /// down the underlying Control stream (used when a re-authorization fails), returning any
    /// previously bound `session_id` so the authority can clean up its cached session record.
    fn invalidate_current_generation(&self) -> Option<Uuid> {
        self.authorized.store(false, Ordering::Release);
        let mut guard = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
        guard.generation = guard.generation.saturating_add(1);
        let previous_sid = guard.session_id.take();
        guard.effective_permissions = SessionPermission::deny_all();
        guard.grant_expires_at = None;
        let _ = guard.gen_cancel_tx.send(true);
        if let Some(task) = guard.expiry_task.take() {
            task.abort();
        }
        previous_sid
    }

    /// Advances `auth_generation`, cancels every stream from the previous generation immediately,
    /// activates a fresh per-generation `watch::Sender<bool>`, and schedules a live expiration
    /// deadline timer whenever `grant_expires_at` is `Some`.
    ///
    /// Returns any previously bound `session_id` replaced by this authorization so the authority
    /// can clean up the superseded session record when `old_sid != session_id`.
    fn activate_new_generation(
        self: &Arc<Self>,
        session_id: Uuid,
        effective_permissions: SessionPermission,
        grant_expires_at: Option<DateTime<Utc>>,
    ) -> Option<Uuid> {
        let mut guard = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
        // Step 1: Immediately cancel all live streams from the prior authorization generation.
        let _ = guard.gen_cancel_tx.send(true);
        if let Some(old_timer) = guard.expiry_task.take() {
            old_timer.abort();
        }

        // Step 2: Advance generation and install fresh cancellation channel.
        let new_gen = guard.generation.saturating_add(1);
        let (new_gen_cancel_tx, _) = watch::channel(false);
        let previous_sid = guard.session_id.replace(session_id);
        guard.generation = new_gen;
        guard.effective_permissions = effective_permissions;
        guard.grant_expires_at = grant_expires_at;
        guard.grant_expired = false;
        guard.gen_cancel_tx = new_gen_cancel_tx;
        self.authorized.store(true, Ordering::Release);

        // Step 3: If connection already closed/revoked in a race, immediately cancel the new gen.
        if self.is_cancelled() || self.is_revoked() {
            self.authorized.store(false, Ordering::Release);
            guard.effective_permissions = SessionPermission::deny_all();
            let _ = guard.gen_cancel_tx.send(true);
            return previous_sid;
        }

        // Step 4: Spawn live grant-expiry timer task cancelling this generation at `deadline`.
        if let Some(deadline) = grant_expires_at {
            let weak_session = Arc::downgrade(self);
            let timer = tokio::spawn(async move {
                loop {
                    let now = Utc::now();
                    if now >= deadline {
                        break;
                    }
                    let remaining = (deadline - now)
                        .to_std()
                        .unwrap_or(std::time::Duration::from_millis(1));
                    tokio::time::sleep(remaining).await;
                }
                if let Some(sess) = weak_session.upgrade() {
                    sess.expire_generation_if_current(new_gen);
                }
            });
            guard.expiry_task = Some(timer);
        }
        previous_sid
    }

    fn expire_generation_if_current(&self, expected_gen: u64) {
        let mut guard = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.generation != expected_gen {
            return;
        }
        self.authorized.store(false, Ordering::Release);
        guard.effective_permissions = SessionPermission::deny_all();
        guard.grant_expired = true;
        let _ = guard.gen_cancel_tx.send(true);
        guard.expiry_task = None;
    }

    fn current_spki(&self) -> String {
        self.peer_spki_sha256
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn live_authorized_snapshot(
        &self,
        state: &BusServerState,
        now: DateTime<Utc>,
    ) -> Option<LiveAuthorizedBusSession> {
        if self.is_revoked() || self.is_cancelled() {
            return None;
        }

        let (session_id, effective_permissions, expires_at) = {
            let mut guard = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
            if !self.authorized.load(Ordering::Acquire) || guard.grant_expired {
                return None;
            }
            let sid = guard.session_id?;
            if sid.is_nil() {
                return None;
            }
            if state.is_session_revoked(sid) {
                self.authorized.store(false, Ordering::Release);
                guard.effective_permissions = SessionPermission::deny_all();
                let _ = guard.gen_cancel_tx.send(true);
                if let Some(task) = guard.expiry_task.take() {
                    task.abort();
                }
                return None;
            }
            if let Some(deadline) = guard.grant_expires_at {
                if now >= deadline {
                    self.authorized.store(false, Ordering::Release);
                    guard.effective_permissions = SessionPermission::deny_all();
                    guard.grant_expired = true;
                    let _ = guard.gen_cancel_tx.send(true);
                    if let Some(task) = guard.expiry_task.take() {
                        task.abort();
                    }
                    return None;
                }
            }
            let effective = guard.effective_permissions;
            if !(effective.view || effective.input || effective.tools.has_any()) {
                return None;
            }
            (sid, effective, guard.grant_expires_at)
        };

        let peer_spki_sha256 = self
            .tls_verified_spki
            .clone()
            .unwrap_or_else(|| self.current_spki());
        if peer_spki_sha256.trim().is_empty() || state.is_spki_revoked(&peer_spki_sha256) {
            return None;
        }
        if self.is_revoked() || self.is_cancelled() || !self.authorized.load(Ordering::Acquire) {
            return None;
        }

        let peer_device_id = self
            .peer_device_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();

        Some(LiveAuthorizedBusSession {
            session_id,
            peer_device_id,
            peer_spki_sha256,
            effective_permissions,
            expires_at,
        })
    }

    fn build_business_context(
        &self,
        state: &BusServerState,
    ) -> Result<Arc<BusinessContext>, FoundationError> {
        let mut guard = self.auth_state.lock().unwrap_or_else(|e| e.into_inner());
        if self.is_revoked() || self.is_cancelled() {
            return Err(FoundationError::Revoked("会话已断开或撤销".to_string()));
        }
        if !self.authorized.load(Ordering::Acquire) {
            return Err(FoundationError::Unauthorized(
                "会话尚未通过 Control AuthorizeSession 鉴权".to_string(),
            ));
        }
        if let Some(sid) = guard.session_id {
            if state.is_session_revoked(sid) {
                self.authorized.store(false, Ordering::Release);
                guard.effective_permissions = SessionPermission::deny_all();
                let _ = guard.gen_cancel_tx.send(true);
                return Err(FoundationError::Revoked("会话已被撤销".to_string()));
            }
        }
        if let Some(deadline) = guard.grant_expires_at {
            if Utc::now() >= deadline {
                self.authorized.store(false, Ordering::Release);
                guard.effective_permissions = SessionPermission::deny_all();
                let _ = guard.gen_cancel_tx.send(true);
                if let Some(task) = guard.expiry_task.take() {
                    task.abort();
                }
                return Err(FoundationError::Unauthorized(
                    "会话授权 Grant 已过期".to_string(),
                ));
            }
        }

        let session_id = guard.session_id.unwrap_or_else(Uuid::nil);
        let effective_permissions = guard.effective_permissions;
        let cancel_rx = guard.gen_cancel_tx.subscribe();
        drop(guard);

        let attempt_id = *self.attempt_id.read().unwrap_or_else(|e| e.into_inner());
        let peer_device_id = self
            .peer_device_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let peer_spki_sha256 = self.current_spki();

        Ok(Arc::new(BusinessContext {
            session_id,
            attempt_id,
            peer_device_id,
            peer_spki_sha256,
            effective_permissions,
            host_capabilities: state
                .host_capabilities
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            cancel_rx,
            event_tx: self.event_tx.clone(),
            transfer_sink: Arc::clone(&state.transfer_sink),
        }))
    }
}

/// RAII connection teardown guard guaranteeing that normal disconnect, transport error, task
/// cancellation, or server shutdown ALWAYS removes the connection from `BusServerState::sessions`
/// AND invokes `SessionAuthority::on_session_ended` for any bound `session_id` (N05).
struct ConnectionCleanupGuard {
    state: Arc<BusServerState>,
    session: Arc<ConnectionSession>,
    event_forwarder: Option<JoinHandle<()>>,
}

impl Drop for ConnectionCleanupGuard {
    fn drop(&mut self) {
        self.session.cancel_only();
        if let Some(task) = self.event_forwarder.take() {
            task.abort();
        }
        let ended_sid = self.session.take_session_id();
        {
            let mut guard = self
                .state
                .sessions
                .write()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.session.conn_id);
        }
        if let Some(sid) = ended_sid {
            self.state.notify_session_ended(sid);
        }
    }
}

/// Serves an already-accepted TLS 1.3 + ALPN `h2` connection on a unified `:48191` listener,
/// routing `/lp/bus/v1/*` streams (fail-closed: mandatory verified TLS 1.3 client cert SPKI)
/// into [`BusServerHandle`] and delegating non-bus paths (e.g. `/lp/v1/*` pairing) to
/// `on_non_bus_stream`.
pub(crate) async fn serve_unified_tls_h2_connection<F>(
    bus_handle: &BusServerHandle,
    tls_stream: tokio_rustls::server::TlsStream<TcpStream>,
    peer_addr: SocketAddr,
    on_non_bus_stream: Arc<F>,
) -> Result<(), FoundationError>
where
    F: Fn(SocketAddr, Request<h2::RecvStream>, h2::server::SendResponse<Bytes>)
        + Send
        + Sync
        + 'static,
{
    let state = Arc::clone(&bus_handle.state);
    let (_, server_conn) = tls_stream.get_ref();
    verify_tls13_h2_negotiated(server_conn)?;
    let tls_peer_spki = extract_peer_spki_sha256(server_conn)?;

    let max_streams = state.scheduler.config().max_concurrent_streams as u32;
    let mut h2_conn = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        h2::server::Builder::new()
            .max_concurrent_streams(max_streams)
            .handshake::<_, Bytes>(tls_stream),
    )
    .await
    .map_err(|_| FoundationError::Transport("HTTP/2 服务端握手超时".to_string()))?
    .map_err(|err| FoundationError::Transport(format!("HTTP/2 服务端握手失败: {err}")))?;

    let mut cleanup_guard: Option<ConnectionCleanupGuard> = None;
    if let Some(ref spki) = tls_peer_spki {
        let (session, mut event_rx) = ConnectionSession::new(Some(spki.clone()));
        if state.is_spki_revoked(spki) {
            session.mark_revoked_and_cancel("设备已被撤销");
        }
        let event_fwd_broadcast = session.event_broadcast.clone();
        let mut event_fwd_cancel = session.cancel_tx.subscribe();
        let event_forwarder = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut event_fwd_cancel) => break,
                    maybe_env = event_rx.recv() => {
                        match maybe_env {
                            Some(env) => {
                                if let BusFrame::Events(ev) = env.frame {
                                    let _ = event_fwd_broadcast.send(ev);
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
        });
        {
            let mut guard = state.sessions.write().unwrap_or_else(|e| e.into_inner());
            guard.insert(session.conn_id, Arc::clone(&session));
        }
        cleanup_guard = Some(ConnectionCleanupGuard {
            state: Arc::clone(&state),
            session,
            event_forwarder: Some(event_forwarder),
        });
    }

    let mut shutdown_rx = state.shutdown_rx.clone();
    loop {
        tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => {
                h2_conn.graceful_shutdown();
                break;
            }
            next_stream = h2_conn.accept() => {
                match next_stream {
                    Some(Ok((req, respond))) => {
                        let path = req.uri().path();
                        if path.starts_with("/lp/bus/v1/") {
                            if let Some(ref guard) = cleanup_guard {
                                let state_c = Arc::clone(&state);
                                let session_c = Arc::clone(&guard.session);
                                tokio::spawn(async move {
                                    handle_incoming_h2_stream(state_c, session_c, peer_addr, req, respond).await;
                                });
                            } else {
                                // Fail-closed: /lp/bus/v1/* strictly requires a verified TLS 1.3
                                // mTLS client certificate even though /lp/v1/* pairing allows none.
                                respond_error_status(
                                    respond,
                                    StatusCode::UNAUTHORIZED,
                                    "访问 /lp/bus/v1/* 总线必须提供已验证的 TLS 1.3 客户端证书",
                                    false,
                                );
                            }
                        } else {
                            (on_non_bus_stream)(peer_addr, req, respond);
                        }
                    }
                    Some(Err(err)) => {
                        tracing::debug!(%peer_addr, error = %err, "Unified HTTP/2 stream accept ended");
                        break;
                    }
                    None => break,
                }
            }
        }
    }

    drop(cleanup_guard);
    Ok(())
}

async fn serve_tls_h2_connection(
    acceptor: TlsAcceptor,
    tcp_stream: TcpStream,
    peer_addr: SocketAddr,
    state: Arc<BusServerState>,
) -> Result<(), FoundationError> {
    let tls_stream = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp_stream))
        .await
        .map_err(|_| FoundationError::Transport("TLS 1.3 服务端握手超时".to_string()))?
        .map_err(|err| FoundationError::Transport(format!("TLS 1.3 服务端握手失败: {err}")))?;

    let (_, server_conn) = tls_stream.get_ref();
    verify_tls13_h2_negotiated(server_conn)?;
    let tls_peer_spki = extract_peer_spki_sha256(server_conn)?;
    if state.require_client_auth && tls_peer_spki.is_none() {
        return Err(FoundationError::Unauthorized(
            "mTLS 模式下客户端未提供有效证书".to_string(),
        ));
    }

    let max_streams = state.scheduler.config().max_concurrent_streams as u32;
    let mut h2_conn = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        h2::server::Builder::new()
            .max_concurrent_streams(max_streams)
            .handshake::<_, Bytes>(tls_stream),
    )
    .await
    .map_err(|_| FoundationError::Transport("HTTP/2 服务端握手超时".to_string()))?
    .map_err(|err| FoundationError::Transport(format!("HTTP/2 服务端握手失败: {err}")))?;

    let (session, mut event_rx) = ConnectionSession::new(tls_peer_spki.clone());
    if let Some(ref spki) = tls_peer_spki {
        if state.is_spki_revoked(spki) {
            session.mark_revoked_and_cancel("设备已被撤销");
        }
    }

    let event_fwd_broadcast = session.event_broadcast.clone();
    let mut event_fwd_cancel = session.cancel_tx.subscribe();
    let event_forwarder = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = wait_watch_true(&mut event_fwd_cancel) => break,
                maybe_env = event_rx.recv() => {
                    match maybe_env {
                        Some(env) => {
                            if let BusFrame::Events(ev) = env.frame {
                                let _ = event_fwd_broadcast.send(ev);
                            }
                        }
                        None => break,
                    }
                }
            }
        }
    });

    {
        let mut guard = state.sessions.write().unwrap_or_else(|e| e.into_inner());
        guard.insert(session.conn_id, Arc::clone(&session));
    }
    let cleanup_guard = ConnectionCleanupGuard {
        state: Arc::clone(&state),
        session: Arc::clone(&session),
        event_forwarder: Some(event_forwarder),
    };

    let mut shutdown_rx = state.shutdown_rx.clone();
    loop {
        tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => {
                h2_conn.graceful_shutdown();
                break;
            }
            next_stream = h2_conn.accept() => {
                match next_stream {
                    Some(Ok((req, respond))) => {
                        let state_c = Arc::clone(&state);
                        let session_c = Arc::clone(&session);
                        tokio::spawn(async move {
                            handle_incoming_h2_stream(state_c, session_c, peer_addr, req, respond).await;
                        });
                    }
                    Some(Err(err)) => {
                        tracing::debug!(%peer_addr, error = %err, "HTTP/2 stream accept ended");
                        break;
                    }
                    None => break,
                }
            }
        }
    }

    drop(cleanup_guard);
    Ok(())
}

fn respond_error_status(
    mut respond: h2::server::SendResponse<Bytes>,
    status: StatusCode,
    message: &str,
    revoked: bool,
) {
    let encoded = base64::engine::general_purpose::STANDARD.encode(message.as_bytes());
    let mut builder = Response::builder()
        .status(status)
        .header(HEADER_BUS_VERSION, BUS_PROTOCOL_VERSION.to_string())
        .header(HEADER_ERROR_B64, encoded);
    if revoked {
        builder = builder.header(HEADER_REVOKED, "1");
    }
    if let Ok(resp) = builder.body(()) {
        let _ = respond.send_response(resp, true);
    }
}

async fn handle_incoming_h2_stream(
    state: Arc<BusServerState>,
    session: Arc<ConnectionSession>,
    _peer_addr: SocketAddr,
    req: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
) {
    let Some(kind) = BusStreamKind::from_path(req.uri().path()) else {
        respond_error_status(
            respond,
            StatusCode::NOT_FOUND,
            &format!("未知的总线逻辑流路径: {}", req.uri().path()),
            false,
        );
        return;
    };

    let current_spki = session.current_spki();
    if session.is_revoked()
        || (!current_spki.is_empty() && state.is_spki_revoked(&current_spki))
        || session
            .current_session_id()
            .is_some_and(|sid| state.is_session_revoked(sid))
    {
        respond_error_status(respond, StatusCode::GONE, "会话或设备已被撤销", true);
        return;
    }

    if session.is_cancelled() {
        respond_error_status(respond, StatusCode::GONE, "会话已断开或取消", true);
        return;
    }

    // Fail-closed mTLS gate: enforce client certificate presence for every /lp/bus/v1/* stream.
    if state.require_client_auth && session.tls_verified_spki.is_none() {
        respond_error_status(
            respond,
            StatusCode::UNAUTHORIZED,
            "访问 /lp/bus/v1/* 总线必须提供已验证的 TLS 1.3 客户端证书",
            false,
        );
        return;
    }

    // Control stream handles Hello / AuthorizeSession / Ping / Revoke / Disconnect directly.
    if kind == BusStreamKind::Control {
        let permit = match state.scheduler.try_acquire_stream(BusStreamKind::Control) {
            Ok(p) => Arc::new(p),
            Err(err) => {
                respond_error_status(
                    respond,
                    StatusCode::TOO_MANY_REQUESTS,
                    &err.to_string(),
                    false,
                );
                return;
            }
        };
        let resp = Response::builder()
            .status(StatusCode::OK)
            .header(HEADER_BUS_VERSION, BUS_PROTOCOL_VERSION.to_string())
            .header(HEADER_STREAM_KIND, stream_kind_label(kind))
            .header(HEADER_STREAM_PRIORITY, kind.priority().to_string())
            .body(())
            .expect("valid HTTP/2 OK response");
        let send_stream = match respond.send_response(resp, false) {
            Ok(s) => s,
            Err(_) => return,
        };
        let recv_stream = req.into_body();
        run_control_stream(state, session, recv_stream, send_stream, permit).await;
        return;
    }

    // Fail-closed: business streams are NEVER allowed when SessionAuthority is unconfigured.
    if state.authority.is_none() {
        respond_error_status(
            respond,
            StatusCode::UNAUTHORIZED,
            "未配置 SessionAuthority，已按 Fail-Closed 策略拒绝业务流",
            false,
        );
        return;
    }

    // All non-Control streams require prior AuthorizeSession and permission gate approval.
    if !session.authorized.load(Ordering::Acquire) {
        respond_error_status(
            respond,
            StatusCode::UNAUTHORIZED,
            "会话尚未通过 Control AuthorizeSession 鉴权",
            false,
        );
        return;
    }

    let ctx = match session.build_business_context(&state) {
        Ok(ctx) => ctx,
        Err(FoundationError::Revoked(msg)) => {
            respond_error_status(respond, StatusCode::GONE, &msg, true);
            return;
        }
        Err(FoundationError::Unauthorized(msg)) => {
            respond_error_status(respond, StatusCode::UNAUTHORIZED, &msg, false);
            return;
        }
        Err(other) => {
            respond_error_status(respond, StatusCode::FORBIDDEN, &other.to_string(), false);
            return;
        }
    };
    if let Err(err) = ctx.check_stream_allowed(kind) {
        match err {
            FoundationError::Revoked(msg) => {
                respond_error_status(respond, StatusCode::GONE, &msg, true);
            }
            FoundationError::Unauthorized(msg) => {
                respond_error_status(respond, StatusCode::FORBIDDEN, &msg, false);
            }
            other => {
                respond_error_status(respond, StatusCode::FORBIDDEN, &other.to_string(), false);
            }
        }
        return;
    }

    let registered_module = state.registry.get(kind);
    if kind != BusStreamKind::Events && registered_module.is_none() {
        respond_error_status(
            respond,
            StatusCode::NOT_IMPLEMENTED,
            &format!("未注册业务模块: {:?}", kind),
            false,
        );
        return;
    }

    // Enforce scheduler concurrency caps + interactive slot reservation before accepting stream.
    let permit = match state.scheduler.try_acquire_stream(kind) {
        Ok(p) => Arc::new(p),
        Err(err) => {
            respond_error_status(
                respond,
                StatusCode::TOO_MANY_REQUESTS,
                &err.to_string(),
                false,
            );
            return;
        }
    };

    // Subscribe to the Events broadcast BEFORE sending 200 OK so immediate broadcasts never race.
    let events_sub = if kind == BusStreamKind::Events && registered_module.is_none() {
        Some(session.event_broadcast.subscribe())
    } else {
        None
    };

    let resp = Response::builder()
        .status(StatusCode::OK)
        .header(HEADER_BUS_VERSION, BUS_PROTOCOL_VERSION.to_string())
        .header(HEADER_STREAM_KIND, stream_kind_label(kind))
        .header(HEADER_STREAM_PRIORITY, kind.priority().to_string())
        .body(())
        .expect("valid HTTP/2 OK response");
    let send_stream = match respond.send_response(resp, false) {
        Ok(s) => s,
        Err(_) => return,
    };
    let recv_stream = req.into_body();

    let (bridge_stream, module_stream) = BusStream::pair(kind, STREAM_CHANNEL_CAPACITY);
    let (_, bridge_tx, bridge_rx) = bridge_stream.split();

    let scheduler_for_read = Arc::clone(&state.scheduler);
    let scheduler_for_write = Arc::clone(&state.scheduler);
    // Link stream I/O pumps and Events forwarder to this authorization generation's cancel_rx
    // (which ALSO fires on connection close, SPKI revoke, session revoke, re-auth, and expiry).
    let cancel_for_read = ctx.cancel_rx.clone();
    let cancel_for_write = ctx.cancel_rx.clone();
    let permit_read = Arc::clone(&permit);
    let permit_write = Arc::clone(&permit);

    let reader_task = tokio::spawn(async move {
        let _permit = permit_read;
        pump_h2_recv_to_channel(
            kind,
            recv_stream,
            bridge_tx,
            Some(scheduler_for_read),
            cancel_for_read,
        )
        .await;
    });

    let writer_task = tokio::spawn(async move {
        let _permit = permit_write;
        pump_channel_to_h2_send(
            kind,
            bridge_rx,
            send_stream,
            Some(scheduler_for_write),
            cancel_for_write,
        )
        .await;
    });

    if let Some(mut sub) = events_sub {
        // Built-in Events stream forwarder bound to this generation's cancel_rx.
        let mut cancel_rx = ctx.cancel_rx.clone();
        let (_kind, tx, mut rx) = module_stream.split();
        loop {
            tokio::select! {
                biased;
                _ = wait_watch_true(&mut cancel_rx) => break,
                recv_res = sub.recv() => {
                    match recv_res {
                        Ok(ev) => {
                            if tx.send(BusFrame::Events(ev)).await.is_err() {
                                break;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(broadcast::error::RecvError::Closed) => break,
                    }
                }
                client_ev = rx.recv() => {
                    // Drain/accept optional client->host event frames until stream closes.
                    if client_ev.is_none() {
                        break;
                    }
                }
            }
        }
    } else {
        let _ = state.registry.dispatch(ctx, module_stream).await;
    }

    let _ = reader_task.await;
    let _ = writer_task.await;
    drop(permit);
}

async fn run_control_stream(
    state: Arc<BusServerState>,
    session: Arc<ConnectionSession>,
    mut recv_stream: h2::RecvStream,
    mut send_stream: h2::SendStream<Bytes>,
    permit: Arc<StreamPermit>,
) {
    let _permit = permit;
    let mut decoder = FrameDecoder::new();
    let mut cancel_rx = session.cancel_tx.subscribe();

    loop {
        let chunk_opt = tokio::select! {
            biased;
            _ = wait_watch_true(&mut cancel_rx) => {
                send_stream.send_reset(h2::Reason::CANCEL);
                return;
            }
            next = recv_stream.data() => next,
        };

        let Some(chunk_res) = chunk_opt else {
            break;
        };
        let Ok(chunk) = chunk_res else {
            break;
        };
        let len = chunk.len();
        let _ = recv_stream.flow_control().release_capacity(len);
        if decoder.push(&chunk).is_err() {
            send_stream.send_reset(h2::Reason::PROTOCOL_ERROR);
            return;
        }

        loop {
            let frame = match decoder.next_frame() {
                Ok(Some(f)) => f,
                Ok(None) => break,
                Err(err) => {
                    let _ = send_control_reply(
                        &mut send_stream,
                        ControlMessage::Error {
                            code: "protocol_error".to_string(),
                            message: err.to_string(),
                        },
                    )
                    .await;
                    send_stream.send_reset(h2::Reason::PROTOCOL_ERROR);
                    return;
                }
            };

            let BusFrame::Control(msg) = frame else {
                let _ = send_control_reply(
                    &mut send_stream,
                    ControlMessage::Error {
                        code: "invalid_stream_frame".to_string(),
                        message: "Control 流仅允许接收 Control 帧".to_string(),
                    },
                )
                .await;
                continue;
            };

            match msg {
                ControlMessage::Hello {
                    protocol_version,
                    device_id,
                    spki_sha256,
                    capabilities: _,
                } => {
                    if protocol_version != BUS_PROTOCOL_VERSION {
                        let _ = send_control_reply(
                            &mut send_stream,
                            ControlMessage::Error {
                                code: "unsupported_version".to_string(),
                                message: format!(
                                    "不支持的总线协议版本: {protocol_version} (需要 {BUS_PROTOCOL_VERSION})"
                                ),
                            },
                        )
                        .await;
                        continue;
                    }
                    if let Some(ref tls_spki) = session.tls_verified_spki {
                        if !verify_spki_sha256_constant_time(&spki_sha256, tls_spki) {
                            let _ = send_control_reply(
                                &mut send_stream,
                                ControlMessage::Error {
                                    code: "spki_mismatch".to_string(),
                                    message: "Hello 声明的 SPKI 与 mTLS 客户端证书指纹不一致"
                                        .to_string(),
                                },
                            )
                            .await;
                            send_stream.send_reset(h2::Reason::REFUSED_STREAM);
                            return;
                        }
                    } else {
                        let norm = match normalize_spki_sha256(&spki_sha256) {
                            Ok(n) => n,
                            Err(err) => {
                                let _ = send_control_reply(
                                    &mut send_stream,
                                    ControlMessage::Error {
                                        code: "invalid_spki".to_string(),
                                        message: err.to_string(),
                                    },
                                )
                                .await;
                                continue;
                            }
                        };
                        if state.is_spki_revoked(&norm) {
                            let _ = send_control_reply(
                                &mut send_stream,
                                ControlMessage::Error {
                                    code: "revoked".to_string(),
                                    message: "该设备已被撤销".to_string(),
                                },
                            )
                            .await;
                            session.mark_revoked_and_cancel("设备已被撤销");
                            send_stream.send_reset(h2::Reason::CANCEL);
                            return;
                        }
                        *session
                            .peer_spki_sha256
                            .write()
                            .unwrap_or_else(|e| e.into_inner()) = norm;
                    }
                    *session
                        .peer_device_id
                        .write()
                        .unwrap_or_else(|e| e.into_inner()) = device_id;

                    let capabilities = state
                        .host_capabilities
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone();
                    if send_control_reply(
                        &mut send_stream,
                        ControlMessage::Hello {
                            protocol_version: BUS_PROTOCOL_VERSION,
                            device_id: state.server_device_id.clone(),
                            spki_sha256: state.server_spki_sha256.clone(),
                            capabilities,
                        },
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                }
                ControlMessage::AuthorizeSession {
                    session_id,
                    grant_token,
                    requested_permissions,
                } => {
                    let peer_spki = session
                        .tls_verified_spki
                        .clone()
                        .unwrap_or_else(|| session.current_spki());
                    if session.is_revoked()
                        || (!peer_spki.is_empty() && state.is_spki_revoked(&peer_spki))
                        || state.is_session_revoked(session_id)
                    {
                        if let Some(old_sid) = session.invalidate_current_generation() {
                            state.notify_session_ended(old_sid);
                        }
                        let _ = send_control_reply(
                            &mut send_stream,
                            ControlMessage::AuthorizeResult {
                                allowed: false,
                                effective_permissions: SessionPermission::deny_all(),
                                reason: Some("会话或设备已被撤销".to_string()),
                            },
                        )
                        .await;
                        continue;
                    }

                    let (allowed, effective_permissions, reason, grant_expires_at) = if state
                        .require_client_auth
                        && session.tls_verified_spki.is_none()
                    {
                        (
                            false,
                            SessionPermission::deny_all(),
                            Some("mTLS 模式下缺少已验证的客户端证书 SPKI".to_string()),
                            None,
                        )
                    } else if peer_spki.trim().is_empty() {
                        (
                            false,
                            SessionPermission::deny_all(),
                            Some("缺少主控端 SPKI 公钥指纹，拒绝授权".to_string()),
                            None,
                        )
                    } else if let Some(ref auth) = state.authority {
                        match parse_wire_grant_token(grant_token) {
                            Ok((parsed_grant_token, account_assertion)) => {
                                let req = SessionAuthRequest {
                                    session_id,
                                    controller_device_id: session
                                        .peer_device_id
                                        .read()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .clone(),
                                    controller_spki_sha256: peer_spki.clone(),
                                    target_device_id: state.server_device_id.clone(),
                                    requested_permissions,
                                    grant: None,
                                    grant_token: parsed_grant_token,
                                    account_assertion,
                                    now: Utc::now(),
                                };
                                match auth.authorize(req).await {
                                    Ok(decision) => {
                                        let effective = if decision.allowed {
                                            decision
                                                .effective_permissions
                                                .intersect(&requested_permissions)
                                        } else {
                                            SessionPermission::deny_all()
                                        };
                                        let expires_at = auth.grant_expires_at(session_id);
                                        if expires_at.is_some_and(|exp| exp <= Utc::now()) {
                                            (
                                                false,
                                                SessionPermission::deny_all(),
                                                Some("会话授权 Grant 已过期".to_string()),
                                                None,
                                            )
                                        } else {
                                            let granted = decision.allowed
                                                && (effective.view
                                                    || effective.input
                                                    || effective.tools.has_any());
                                            (
                                                granted,
                                                if granted {
                                                    effective
                                                } else {
                                                    SessionPermission::deny_all()
                                                },
                                                if granted {
                                                    None
                                                } else {
                                                    Some(decision.reason)
                                                },
                                                if granted { expires_at } else { None },
                                            )
                                        }
                                    }
                                    Err(err) => (
                                        false,
                                        SessionPermission::deny_all(),
                                        Some(err.to_string()),
                                        None,
                                    ),
                                }
                            }
                            Err(err) => (
                                false,
                                SessionPermission::deny_all(),
                                Some(err.to_string()),
                                None,
                            ),
                        }
                    } else {
                        // Fail-closed: NEVER authorize business streams without a configured SessionAuthority.
                        (
                            false,
                            SessionPermission::deny_all(),
                            Some("未配置 SessionAuthority，已按 Fail-Closed 策略拒绝业务流授权".to_string()),
                            None,
                        )
                    };

                    if allowed {
                        // Advance auth_generation, cancel all live streams from any prior
                        // authorization generation immediately, and arm the grant expiry timer.
                        let previous_sid = session.activate_new_generation(
                            session_id,
                            effective_permissions,
                            grant_expires_at,
                        );
                        if let Some(old_sid) = previous_sid {
                            if old_sid != session_id {
                                state.notify_session_ended(old_sid);
                            }
                        }
                        let _ = session.event_broadcast.send(
                            BusEventMessage::PermissionsUpdated {
                                effective_permissions,
                            },
                        );
                    } else if let Some(old_sid) = session.invalidate_current_generation() {
                        state.notify_session_ended(old_sid);
                    }

                    if send_control_reply(
                        &mut send_stream,
                        ControlMessage::AuthorizeResult {
                            allowed,
                            effective_permissions,
                            reason,
                        },
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                }
                ControlMessage::Ping { sent_at_ms } => {
                    if session.is_grant_expired() {
                        let _ = send_control_reply(
                            &mut send_stream,
                            ControlMessage::Error {
                                code: "revoked".to_string(),
                                message: "会话授权 Grant 已过期".to_string(),
                            },
                        )
                        .await;
                        continue;
                    }
                    let host_at_ms = Utc::now().timestamp_millis().max(0) as u64;
                    if send_control_reply(
                        &mut send_stream,
                        ControlMessage::Pong {
                            sent_at_ms,
                            host_at_ms,
                        },
                    )
                    .await
                    .is_err()
                    {
                        return;
                    }
                }
                ControlMessage::Revoke {
                    target_spki_sha256,
                    reason,
                } => {
                    // Only authenticated, non-revoked sessions may invoke self-revocation over Control.
                    if !session.authorized.load(Ordering::Acquire) || session.is_revoked() {
                        let _ = send_control_reply(
                            &mut send_stream,
                            ControlMessage::Error {
                                code: "unauthorized".to_string(),
                                message: "未认证会话禁止执行撤权指令".to_string(),
                            },
                        )
                        .await;
                        continue;
                    }

                    let caller_spki = session
                        .tls_verified_spki
                        .clone()
                        .unwrap_or_else(|| session.current_spki());
                    if caller_spki.trim().is_empty() {
                        let _ = send_control_reply(
                            &mut send_stream,
                            ControlMessage::Error {
                                code: "unauthorized".to_string(),
                                message: "缺少已验证的主控端 SPKI，拒绝撤权".to_string(),
                            },
                        )
                        .await;
                        continue;
                    }

                    let target = if target_spki_sha256.trim().is_empty() {
                        caller_spki.clone()
                    } else {
                        target_spki_sha256.trim().to_string()
                    };
                    let reason_str = reason
                        .clone()
                        .unwrap_or_else(|| "会话已收到自撤 Revoke 指令".to_string());

                    // Strictly deny cross-device revocation on the bus (host-local admin API only).
                    let is_self_target = verify_spki_sha256_constant_time(&target, &caller_spki);
                    if !is_self_target {
                        let _ = send_control_reply(
                            &mut send_stream,
                            ControlMessage::Error {
                                code: "unauthorized".to_string(),
                                message: "跨设备撤权被拒绝：总线仅允许已认证会话自撤（跨设备撤权仅限本机管理接口）"
                                    .to_string(),
                            },
                        )
                        .await;
                        continue;
                    }

                    match state
                        .revoke_self_from_peer(&caller_spki, &target, &reason_str)
                        .await
                    {
                        Ok(_) => {
                            let _ = send_control_reply(
                                &mut send_stream,
                                ControlMessage::Revoke {
                                    target_spki_sha256: target,
                                    reason: Some(reason_str),
                                },
                            )
                            .await;
                        }
                        Err(err) => {
                            let code = match err {
                                FoundationError::Unauthorized(_) => "unauthorized",
                                _ => "revoke_persist_failed",
                            };
                            let _ = send_control_reply(
                                &mut send_stream,
                                ControlMessage::Error {
                                    code: code.to_string(),
                                    message: err.to_string(),
                                },
                            )
                            .await;
                        }
                    }
                    let _ = send_stream.send_data(Bytes::new(), true);
                    return;
                }
                ControlMessage::Disconnect { .. } => {
                    session.cancel_only();
                    if let Some(ended_sid) = session.take_session_id() {
                        state.notify_session_ended(ended_sid);
                    }
                    let _ = send_stream.send_data(Bytes::new(), true);
                    return;
                }
                ControlMessage::AuthorizeResult { .. }
                | ControlMessage::Pong { .. }
                | ControlMessage::Error { .. } => {}
            }
        }
    }
}

async fn send_control_reply(
    send_stream: &mut h2::SendStream<Bytes>,
    msg: ControlMessage,
) -> Result<(), FoundationError> {
    let wire = encode_bus_frame(&BusFrame::Control(msg))?;
    h2_send_bytes(send_stream, wire).await
}

pub(crate) async fn h2_send_bytes_and_finish(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
) -> Result<(), FoundationError> {
    if data.is_empty() {
        send.send_data(Bytes::new(), true)
            .map_err(|err| FoundationError::Transport(format!("HTTP/2 结束发送流失败: {err}")))?;
        return Ok(());
    }
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let cap = std::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or_else(|| FoundationError::Transport("HTTP/2 发送流已关闭".to_string()))?
            .map_err(|err| FoundationError::Transport(format!("HTTP/2 流量控制错误: {err}")))?;
        if cap == 0 {
            continue;
        }
        let take = cap.min(data.len());
        let chunk = data.split_to(take);
        let end_stream = data.is_empty();
        send.send_data(chunk, end_stream)
            .map_err(|err| FoundationError::Transport(format!("HTTP/2 写帧失败: {err}")))?;
    }
    Ok(())
}

async fn h2_send_bytes(
    send: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
) -> Result<(), FoundationError> {
    while !data.is_empty() {
        send.reserve_capacity(data.len());
        let cap = std::future::poll_fn(|cx| send.poll_capacity(cx))
            .await
            .ok_or_else(|| FoundationError::Transport("HTTP/2 发送流已关闭".to_string()))?
            .map_err(|err| FoundationError::Transport(format!("HTTP/2 流量控制错误: {err}")))?;
        if cap == 0 {
            continue;
        }
        let chunk = data.split_to(cap.min(data.len()));
        send.send_data(chunk, false)
            .map_err(|err| FoundationError::Transport(format!("HTTP/2 写帧失败: {err}")))?;
    }
    Ok(())
}

async fn pump_h2_recv_to_channel(
    expected_kind: BusStreamKind,
    mut recv: h2::RecvStream,
    tx: mpsc::Sender<BusFrame>,
    scheduler: Option<Arc<StreamScheduler>>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    let mut decoder = FrameDecoder::new();
    loop {
        let next = tokio::select! {
            biased;
            _ = wait_watch_true(&mut cancel_rx) => break,
            _ = tx.closed() => break,
            chunk = recv.data() => chunk,
        };
        let Some(chunk_res) = next else {
            break;
        };
        let Ok(chunk) = chunk_res else {
            break;
        };
        let len = chunk.len();
        if expected_kind == BusStreamKind::Transfer {
            if let Some(ref sched) = scheduler {
                if sched
                    .acquire_transfer_bytes(len as u64, &mut cancel_rx)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
        let _ = recv.flow_control().release_capacity(len);
        if decoder.push(&chunk).is_err() {
            break;
        }
        loop {
            match decoder.next_frame() {
                Ok(Some(frame)) => {
                    if frame.stream_kind() != expected_kind {
                        return;
                    }
                    let send_ok = tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut cancel_rx) => false,
                        res = tx.send(frame) => res.is_ok(),
                    };
                    if !send_ok {
                        return;
                    }
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
}

async fn pump_channel_to_h2_send(
    kind: BusStreamKind,
    mut rx: mpsc::Receiver<BusFrame>,
    mut send: h2::SendStream<Bytes>,
    scheduler: Option<Arc<StreamScheduler>>,
    mut cancel_rx: watch::Receiver<bool>,
) {
    loop {
        let maybe_frame = tokio::select! {
            biased;
            _ = wait_watch_true(&mut cancel_rx) => {
                send.send_reset(h2::Reason::CANCEL);
                return;
            }
            frame = rx.recv() => frame,
        };
        let Some(frame) = maybe_frame else {
            let _ = send.send_data(Bytes::new(), true);
            return;
        };
        let Ok(mut wire) = encode_bus_frame(&frame) else {
            send.send_reset(h2::Reason::INTERNAL_ERROR);
            return;
        };

        if kind == BusStreamKind::Transfer {
            if let Some(ref sched) = scheduler {
                let slice_limit = sched.transfer_chunk_limit();
                while !wire.is_empty() {
                    let take = wire.len().min(slice_limit);
                    let piece = wire.split_to(take);
                    if sched
                        .acquire_transfer_bytes(piece.len() as u64, &mut cancel_rx)
                        .await
                        .is_err()
                    {
                        send.send_reset(h2::Reason::CANCEL);
                        return;
                    }
                    let send_res = tokio::select! {
                        biased;
                        _ = wait_watch_true(&mut cancel_rx) => {
                            send.send_reset(h2::Reason::CANCEL);
                            return;
                        }
                        res = h2_send_bytes(&mut send, piece) => res,
                    };
                    if send_res.is_err() {
                        return;
                    }
                    tokio::task::yield_now().await;
                }
                continue;
            }
        }

        let send_res = tokio::select! {
            biased;
            _ = wait_watch_true(&mut cancel_rx) => {
                send.send_reset(h2::Reason::CANCEL);
                return;
            }
            res = h2_send_bytes(&mut send, wire) => res,
        };
        if send_res.is_err() {
            return;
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

fn stream_kind_label(kind: BusStreamKind) -> &'static str {
    match kind {
        BusStreamKind::Control => "control",
        BusStreamKind::Events => "events",
        BusStreamKind::Terminal => "terminal",
        BusStreamKind::Forward => "forward",
        BusStreamKind::Transfer => "transfer",
        BusStreamKind::Clipboard => "clipboard",
    }
}

fn decode_error_header(resp: &Response<h2::RecvStream>) -> String {
    resp.headers()
        .get(HEADER_ERROR_B64)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| base64::engine::general_purpose::STANDARD.decode(s).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| format!("总线对端返回 HTTP {}", resp.status().as_u16()))
}

/// Unified controller bus client handle over TLS 1.3 + ALPN `h2`.
pub struct BusClient {
    pub peer_addr: SocketAddr,
    pub server_spki_sha256: String,
    identity: DeviceIdentityRef,
    negotiated_tls_version: ProtocolVersion,
    negotiated_alpn: Vec<u8>,
    sender: h2::client::SendRequest<Bytes>,
    close_tx: watch::Sender<bool>,
    conn_task: Mutex<Option<JoinHandle<()>>>,
    /// Optional RAII transport route lease (e.g., [`crate::foundation::p2p_relay::RelayRouteLease`])
    /// kept alive for the entire lifetime of this [`BusClient`] and released only after this
    /// client drops (I14).
    route_lease: Option<Arc<dyn RouteLease>>,
}

impl fmt::Debug for BusClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BusClient")
            .field("peer_addr", &self.peer_addr)
            .field("server_spki_sha256", &self.server_spki_sha256)
            .field("negotiated_tls_version", &self.negotiated_tls_version)
            .field(
                "negotiated_alpn",
                &String::from_utf8_lossy(&self.negotiated_alpn),
            )
            .field(
                "route_lease",
                &self.route_lease.as_ref().map(|l| l.label()),
            )
            .finish()
    }
}

impl Drop for BusClient {
    fn drop(&mut self) {
        let _ = self.close_tx.send(true);
        if let Ok(mut guard) = self.conn_task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
    }
}

impl BusClient {
    /// Connects to the peer's `:48191` TLS 1.3 + HTTP/2 host bus over a [`PreparedRoute`]
    /// using the SPKI-pinned [`BusTlsClientConfig`].
    pub async fn connect(
        route: &PreparedRoute,
        tls_config: &BusTlsClientConfig,
    ) -> Result<Self, FoundationError> {
        let addr_str = format_host_port(&route.dial_host, route.lan_ctrl_port);
        let peer_addr = tokio::net::lookup_host(&addr_str)
            .await
            .map_err(|err| {
                FoundationError::Transport(format!("解析总线地址 {addr_str} 失败: {err}"))
            })?
            .next()
            .ok_or_else(|| {
                FoundationError::Transport(format!("未解析到有效总线地址: {addr_str}"))
            })?;
        Self::connect_with_sni(peer_addr, &route.dial_host, tls_config).await
    }

    /// Connects to the peer's `:48191` TLS 1.3 + HTTP/2 host bus and takes ownership of
    /// `route.lease` inside this [`BusClient`], ensuring relay/tunnel leases remain alive for
    /// the entire lifetime of the client and its logical streams (I14).
    pub async fn connect_route(
        route: PreparedRoute,
        tls_config: &BusTlsClientConfig,
    ) -> Result<Self, FoundationError> {
        let client = Self::connect(&route, tls_config).await?;
        Ok(client.with_prepared_route(route))
    }

    /// Convenience helper pinning an exact server SPKI SHA-256 over a [`PreparedRoute`].
    pub async fn connect_pinned(
        route: &PreparedRoute,
        identity: &DeviceIdentityRef,
        expected_server_spki_sha256: impl Into<String>,
    ) -> Result<Self, FoundationError> {
        let cfg = BusTlsClientConfig {
            identity: identity.clone(),
            expected_server_spki_sha256: Some(expected_server_spki_sha256.into()),
        };
        Self::connect(route, &cfg).await
    }

    /// Convenience helper pinning an exact server SPKI SHA-256 over an owned [`PreparedRoute`],
    /// retaining `route.lease` inside this [`BusClient`] until the client is dropped (I14).
    pub async fn connect_pinned_route(
        route: PreparedRoute,
        identity: &DeviceIdentityRef,
        expected_server_spki_sha256: impl Into<String>,
    ) -> Result<Self, FoundationError> {
        let cfg = BusTlsClientConfig {
            identity: identity.clone(),
            expected_server_spki_sha256: Some(expected_server_spki_sha256.into()),
        };
        Self::connect_route(route, &cfg).await
    }

    /// Attaches an explicit [`RouteLease`] to this [`BusClient`] so it stays alive until drop.
    pub fn with_route_lease(mut self, lease: Arc<dyn RouteLease>) -> Self {
        self.route_lease = Some(lease);
        self
    }

    /// Transfers ownership of `route.lease` into this [`BusClient`] so dropping the caller's
    /// [`PreparedRoute`] never terminates an active relay bridge prematurely (I14).
    pub fn with_prepared_route(mut self, route: PreparedRoute) -> Self {
        let lease: Arc<dyn RouteLease> = Arc::from(route.lease);
        self.route_lease = Some(lease);
        self
    }

    /// Attaches an explicit [`RouteLease`] in place.
    pub fn attach_route_lease(&mut self, lease: Arc<dyn RouteLease>) {
        self.route_lease = Some(lease);
    }

    /// Transfers ownership of `route.lease` into this [`BusClient`] in place.
    pub fn attach_prepared_route(&mut self, route: PreparedRoute) {
        let lease: Arc<dyn RouteLease> = Arc::from(route.lease);
        self.route_lease = Some(lease);
    }

    pub fn has_route_lease(&self) -> bool {
        self.route_lease.is_some()
    }

    pub fn route_lease_label(&self) -> Option<&'static str> {
        self.route_lease.as_ref().map(|l| l.label())
    }

    /// Connects directly to a [`SocketAddr`] using the SPKI-pinned [`BusTlsClientConfig`].
    pub async fn connect_addr(
        peer_addr: SocketAddr,
        tls_config: &BusTlsClientConfig,
    ) -> Result<Self, FoundationError> {
        let host = peer_addr.ip().to_string();
        Self::connect_with_sni(peer_addr, &host, tls_config).await
    }

    async fn connect_with_sni(
        peer_addr: SocketAddr,
        sni_host: &str,
        tls_config: &BusTlsClientConfig,
    ) -> Result<Self, FoundationError> {
        let (rustls_cfg, verifier) =
            tls_config.build_client_config_with_verifier(vec![BUS_ALPN_H2.to_vec()])?;
        let tcp_stream = TcpStream::connect(peer_addr)
            .await
            .map_err(|err| FoundationError::Transport(format!("连接总线 TCP 失败: {err}")))?;
        let _ = tcp_stream.set_nodelay(true);

        let connector = TlsConnector::from(rustls_cfg);
        let tls_stream = match connector
            .connect(tls_server_name(sni_host), tcp_stream)
            .await
        {
            Ok(s) => s,
            Err(err) => {
                if let Some(mismatch) = verifier.take_mismatch() {
                    return Err(FoundationError::Unauthorized(mismatch.to_string()));
                }
                return Err(FoundationError::Transport(format!(
                    "TLS 1.3 + SPKI 握手失败: {err}"
                )));
            }
        };

        let (_, client_conn) = tls_stream.get_ref();
        verify_tls13_h2_negotiated(client_conn)?;
        let negotiated_tls_version = client_conn
            .protocol_version()
            .ok_or_else(|| FoundationError::Transport("缺少协商 TLS 版本".to_string()))?;
        let negotiated_alpn = client_conn
            .alpn_protocol()
            .ok_or_else(|| FoundationError::Transport("缺少协商 ALPN 协议".to_string()))?
            .to_vec();
        let server_spki_sha256 = extract_peer_spki_sha256(client_conn)?
            .or_else(|| verifier.verified_spki())
            .ok_or_else(|| FoundationError::Protocol("无法提取服务端证书 SPKI".to_string()))?;

        let (sender, h2_conn) = h2::client::Builder::new()
            .handshake::<_, Bytes>(tls_stream)
            .await
            .map_err(|err| FoundationError::Transport(format!("HTTP/2 客户端握手失败: {err}")))?;

        let (close_tx, mut close_rx) = watch::channel(false);
        let close_tx_for_task = close_tx.clone();
        let conn_task = tokio::spawn(async move {
            tokio::select! {
                _ = wait_watch_true(&mut close_rx) => {}
                res = h2_conn => {
                    if let Err(err) = res {
                        tracing::debug!(error = %err, "BusClient HTTP/2 driver exited");
                    }
                    let _ = close_tx_for_task.send(true);
                }
            }
        });

        Ok(Self {
            peer_addr,
            server_spki_sha256,
            identity: tls_config.identity.clone(),
            negotiated_tls_version,
            negotiated_alpn,
            sender,
            close_tx,
            conn_task: Mutex::new(Some(conn_task)),
            route_lease: None,
        })
    }

    pub fn negotiated_tls_version(&self) -> ProtocolVersion {
        self.negotiated_tls_version
    }

    pub fn negotiated_alpn(&self) -> &[u8] {
        &self.negotiated_alpn
    }

    /// Opens a typed logical bidirectional stream on this multiplexed HTTP/2 connection.
    pub async fn open_stream(&self, kind: BusStreamKind) -> Result<BusStream, FoundationError> {
        let mut sender = self.sender.clone();
        sender = sender
            .ready()
            .await
            .map_err(|err| FoundationError::Transport(format!("HTTP/2 连接不可用: {err}")))?;

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("https://linkpulse.local{}", kind.path()))
            .header(
                HEADER_BUS_VERSION,
                HeaderValue::from_str(&BUS_PROTOCOL_VERSION.to_string()).unwrap(),
            )
            .header(
                HEADER_STREAM_KIND,
                HeaderValue::from_static(stream_kind_label(kind)),
            )
            .header(
                HEADER_STREAM_PRIORITY,
                HeaderValue::from_str(&kind.priority().to_string()).unwrap(),
            )
            .body(())
            .map_err(|err| FoundationError::Protocol(format!("构造总线流请求失败: {err}")))?;

        let (response_fut, send_stream) = sender
            .send_request(req, false)
            .map_err(|err| FoundationError::Transport(format!("打开 HTTP/2 逻辑流失败: {err}")))?;

        let response = response_fut
            .await
            .map_err(|err| FoundationError::Transport(format!("等待总线流响应失败: {err}")))?;

        let status = response.status();
        if status != StatusCode::OK {
            let msg = decode_error_header(&response);
            let is_revoked = status == StatusCode::GONE
                || response
                    .headers()
                    .get(HEADER_REVOKED)
                    .and_then(|v| v.to_str().ok())
                    == Some("1");
            if is_revoked {
                return Err(FoundationError::Revoked(msg));
            }
            return match status {
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                    Err(FoundationError::Unauthorized(msg))
                }
                StatusCode::NOT_IMPLEMENTED | StatusCode::NOT_FOUND => {
                    Err(FoundationError::Unsupported(msg))
                }
                StatusCode::TOO_MANY_REQUESTS | StatusCode::SERVICE_UNAVAILABLE => {
                    Err(FoundationError::Transport(msg))
                }
                _ => Err(FoundationError::Protocol(msg)),
            };
        }

        let recv_stream = response.into_body();
        let (bridge_stream, client_stream) = BusStream::pair(kind, STREAM_CHANNEL_CAPACITY);
        let (_, bridge_tx, bridge_rx) = bridge_stream.split();

        let cancel_read = self.close_tx.subscribe();
        let cancel_write = self.close_tx.subscribe();
        tokio::spawn(async move {
            pump_h2_recv_to_channel(kind, recv_stream, bridge_tx, None, cancel_read).await;
        });
        tokio::spawn(async move {
            pump_channel_to_h2_send(kind, bridge_rx, send_stream, None, cancel_write).await;
        });

        Ok(client_stream)
    }

    /// Sends `ControlMessage::Hello` over an opened `Control` stream and awaits the server's `Hello`.
    pub async fn hello(
        &self,
        control: &mut BusStream,
        capabilities: HostCapabilities,
    ) -> Result<ControlMessage, FoundationError> {
        ensure_control_stream(control)?;
        control
            .send(BusFrame::Control(ControlMessage::Hello {
                protocol_version: BUS_PROTOCOL_VERSION,
                device_id: self.identity.device_id.clone(),
                spki_sha256: self.identity.spki_sha256.clone(),
                capabilities,
            }))
            .await?;
        expect_control_reply(control).await
    }

    /// Sends `ControlMessage::AuthorizeSession` and awaits `ControlMessage::AuthorizeResult`.
    pub async fn authorize_session(
        &self,
        control: &mut BusStream,
        session_id: Uuid,
        grant_token: Option<String>,
        requested_permissions: SessionPermission,
    ) -> Result<ControlMessage, FoundationError> {
        ensure_control_stream(control)?;
        control
            .send(BusFrame::Control(ControlMessage::AuthorizeSession {
                session_id,
                grant_token,
                requested_permissions,
            }))
            .await?;
        expect_control_reply(control).await
    }

    /// Sends `ControlMessage::Ping` and awaits `ControlMessage::Pong`.
    pub async fn ping(
        &self,
        control: &mut BusStream,
        sent_at_ms: u64,
    ) -> Result<ControlMessage, FoundationError> {
        ensure_control_stream(control)?;
        control
            .send(BusFrame::Control(ControlMessage::Ping { sent_at_ms }))
            .await?;
        expect_control_reply(control).await
    }

    /// Sends `ControlMessage::Revoke` on the `Control` stream, triggering immediate host-side
    /// `cancel_tx` broadcast across all logical streams for `target_spki_sha256`.
    pub async fn revoke(
        &self,
        control: &mut BusStream,
        target_spki_sha256: impl Into<String>,
        reason: Option<String>,
    ) -> Result<(), FoundationError> {
        ensure_control_stream(control)?;
        control
            .send(BusFrame::Control(ControlMessage::Revoke {
                target_spki_sha256: target_spki_sha256.into(),
                reason,
            }))
            .await
    }

    /// Sends `ControlMessage::Revoke` on the `Control` stream and awaits the server's reply,
    /// mapping unauthorized cross-device revocation errors to [`FoundationError::Unauthorized`].
    pub async fn revoke_and_wait(
        &self,
        control: &mut BusStream,
        target_spki_sha256: impl Into<String>,
        reason: Option<String>,
    ) -> Result<ControlMessage, FoundationError> {
        self.revoke(control, target_spki_sha256, reason).await?;
        expect_control_reply(control).await
    }

    /// Gracefully disconnects the active session on the `Control` stream.
    pub async fn disconnect(
        &self,
        control: &mut BusStream,
        reason: Option<String>,
    ) -> Result<(), FoundationError> {
        ensure_control_stream(control)?;
        control
            .send(BusFrame::Control(ControlMessage::Disconnect { reason }))
            .await
    }
}

fn ensure_control_stream(stream: &BusStream) -> Result<(), FoundationError> {
    if stream.kind != BusStreamKind::Control {
        return Err(FoundationError::InvalidInput(format!(
            "期望 Control 流，实际收到 {:?}",
            stream.kind
        )));
    }
    Ok(())
}

async fn expect_control_reply(control: &mut BusStream) -> Result<ControlMessage, FoundationError> {
    match control.recv().await {
        Some(BusFrame::Control(ControlMessage::Error { code, message })) => match code.as_str() {
            "unauthorized" | "unauthorized_revoke" => Err(FoundationError::Unauthorized(message)),
            "revoked" => Err(FoundationError::Revoked(message)),
            "revoke_persist_failed" => Err(FoundationError::Io(message)),
            _ => Err(FoundationError::Protocol(format!(
                "Control 错误 ({code}): {message}"
            ))),
        },
        Some(BusFrame::Control(msg)) => Ok(msg),
        Some(other) => Err(FoundationError::Protocol(format!(
            "Control 流收到非预期帧: {:?}",
            other.stream_kind()
        ))),
        None => Err(FoundationError::Transport("Control 流已被对端关闭".to_string())),
    }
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
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn connection_admission_limiter_enforces_global_and_per_ip_caps_with_raii_cleanup() {
        let limiter = ConnectionAdmissionLimiter::new(3, 2);
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        let g1 = limiter.try_acquire(ip1).expect("ip1 #1");
        let g2 = limiter.try_acquire(ip1).expect("ip1 #2");
        assert!(
            limiter.try_acquire(ip1).is_none(),
            "per-IP cap must reject 3rd connection from ip1"
        );
        assert_eq!(limiter.active_for_ip(ip1), 2);

        let g3 = limiter.try_acquire(ip2).expect("ip2 #1 fills global cap 3");
        assert!(
            limiter.try_acquire(ip2).is_none(),
            "global cap must reject 4th connection across all IPs"
        );

        drop(g1);
        assert_eq!(limiter.active_for_ip(ip1), 1);
        let g4 = limiter.try_acquire(ip2).expect("ip2 #2 after ip1 release");
        assert_eq!(limiter.active_for_ip(ip2), 2);

        drop(g2);
        drop(g3);
        drop(g4);
        assert_eq!(limiter.active_for_ip(ip1), 0);
        assert_eq!(limiter.active_for_ip(ip2), 0);
        assert_eq!(
            limiter.tracked_ip_count(),
            0,
            "per-IP map must prune zero entries on RAII drop"
        );
    }
}
