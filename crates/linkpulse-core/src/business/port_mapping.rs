use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use linkpulse_proto::bus::validate_forward_target_port;
use linkpulse_proto::{
    BusEnvelope, BusEventMessage, BusFrame, BusStreamKind, ForwardMessage, PortForwardRule,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex};
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::foundation::{BusStream, BusinessContext, BusinessModule, FoundationError};

/// Default loopback-only bind address for local TCP forward listeners.
pub const DEFAULT_LOCAL_BIND: &str = "127.0.0.1";
/// Default host-wide maximum simultaneous forwarded TCP connections.
pub const DEFAULT_MAX_CONCURRENT_CONNECTIONS: usize = 64;
/// Default maximum simultaneous forwarded TCP connections per rule.
pub const DEFAULT_MAX_CONNECTIONS_PER_RULE: usize = 32;
/// Default maximum number of port forwarding rules per module instance.
pub const DEFAULT_MAX_RULES: usize = 64;
/// Default TCP read chunk size before Base64 encoding (16 KiB).
pub const DEFAULT_DATA_CHUNK_BYTES: usize = 16 * 1024;
/// Default maximum accepted decoded payload bytes per inbound `Data` frame (256 KiB).
pub const DEFAULT_MAX_INBOUND_CHUNK_BYTES: usize = 256 * 1024;
/// Default maximum queued outbound write frames per single forwarded TCP connection.
pub const DEFAULT_PER_CONN_WRITE_QUEUE_FRAMES: usize = 64;
/// Default maximum queued outbound write bytes per single forwarded TCP connection (1 MiB).
pub const DEFAULT_PER_CONN_WRITE_BUFFER_BYTES: usize = 1024 * 1024;
/// Default TCP connect timeout when opening a forwarded remote target.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default control RPC / `StreamOpened` handshake timeout on the controller side.
pub const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(5);

const CONTROL_OUTBOUND_CAPACITY: usize = 256;
const DATA_OUTBOUND_CAPACITY: usize = 256;
const MAX_RULE_ID_LEN: usize = 128;

/// Explicit `(host, port)` target allowlist entry for [`PortForwardPolicy`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AllowedForwardTarget {
    pub host: String,
    pub port: u16,
}

fn validate_target_port_policy(port: u16) -> Result<(), FoundationError> {
    validate_forward_target_port(port).map_err(|msg| {
        if port == 0 {
            FoundationError::InvalidInput(msg)
        } else {
            FoundationError::Unauthorized(msg)
        }
    })
}

impl AllowedForwardTarget {
    /// Creates and normalizes an explicit allowlisted `(host, port)` target.
    ///
    /// Rejects port `0` and all reserved LinkPulse / media-engine ports (`47984..=48010`,
    /// `48100..=48299`) unconditionally.
    pub fn new(host: impl AsRef<str>, port: u16) -> Result<Self, FoundationError> {
        validate_target_port_policy(port)?;
        let normalized = normalize_target_host(host.as_ref())?;
        Ok(Self {
            host: normalized.canonical,
            port,
        })
    }
}

/// Canonicalized and policy-approved target endpoint ready to dial.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedTarget {
    pub host: String,
    pub port: u16,
    pub ip: Option<IpAddr>,
}

impl ValidatedTarget {
    async fn connect(&self) -> std::io::Result<TcpStream> {
        if let Some(ip) = self.ip {
            TcpStream::connect(SocketAddr::new(ip, self.port)).await
        } else {
            TcpStream::connect((self.host.as_str(), self.port)).await
        }
    }
}

/// Least-exposure security policy and resource bounds for TCP port forwarding.
///
/// By default:
/// - Local listeners may ONLY bind loopback (`127.0.0.1` / `::1`), refusing `0.0.0.0`, `::`,
///   LAN/WAN IPs, and hostnames.
/// - Remote dial targets may ONLY reach host loopback (`127.0.0.1` / `::1`) or explicitly
///   allowlisted `(host, port)` pairs; arbitrary intranet probing is strictly denied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortForwardPolicy {
    pub allow_non_loopback_bind: bool,
    pub allow_loopback_targets: bool,
    pub allowed_targets: HashSet<AllowedForwardTarget>,
    pub max_concurrent_connections: usize,
    pub max_connections_per_rule: usize,
    pub max_rules: usize,
    pub data_chunk_bytes: usize,
    pub max_inbound_chunk_bytes: usize,
    pub per_conn_write_queue_frames: usize,
    pub per_conn_write_buffer_bytes: usize,
    pub connect_timeout: Duration,
    pub rpc_timeout: Duration,
}

impl Default for PortForwardPolicy {
    fn default() -> Self {
        Self {
            allow_non_loopback_bind: false,
            allow_loopback_targets: true,
            allowed_targets: HashSet::new(),
            max_concurrent_connections: DEFAULT_MAX_CONCURRENT_CONNECTIONS,
            max_connections_per_rule: DEFAULT_MAX_CONNECTIONS_PER_RULE,
            max_rules: DEFAULT_MAX_RULES,
            data_chunk_bytes: DEFAULT_DATA_CHUNK_BYTES,
            max_inbound_chunk_bytes: DEFAULT_MAX_INBOUND_CHUNK_BYTES,
            per_conn_write_queue_frames: DEFAULT_PER_CONN_WRITE_QUEUE_FRAMES,
            per_conn_write_buffer_bytes: DEFAULT_PER_CONN_WRITE_BUFFER_BYTES,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
        }
    }
}

impl PortForwardPolicy {
    /// Builds a strict allowlist-only policy that disables wildcard loopback targets and permits
    /// ONLY the explicitly supplied `(host, port)` entries.
    pub fn strict_allowlist<I, S>(targets: I) -> Result<Self, FoundationError>
    where
        I: IntoIterator<Item = (S, u16)>,
        S: AsRef<str>,
    {
        let mut policy = Self {
            allow_loopback_targets: false,
            ..Self::default()
        };
        for (host, port) in targets {
            policy
                .allowed_targets
                .insert(AllowedForwardTarget::new(host, port)?);
        }
        Ok(policy)
    }

    pub fn with_allowed_target(
        mut self,
        host: impl AsRef<str>,
        port: u16,
    ) -> Result<Self, FoundationError> {
        self.allowed_targets
            .insert(AllowedForwardTarget::new(host, port)?);
        Ok(self)
    }

    pub fn with_allow_loopback_targets(mut self, allow: bool) -> Self {
        self.allow_loopback_targets = allow;
        self
    }

    pub fn with_allow_non_loopback_bind(mut self, allow: bool) -> Self {
        self.allow_non_loopback_bind = allow;
        self
    }

    pub fn with_max_concurrent_connections(mut self, max: usize) -> Self {
        self.max_concurrent_connections = max.max(1);
        self
    }

    pub fn with_max_connections_per_rule(mut self, max: usize) -> Self {
        self.max_connections_per_rule = max.max(1);
        self
    }

    pub fn with_max_rules(mut self, max: usize) -> Self {
        self.max_rules = max.max(1);
        self
    }

    pub fn with_per_conn_buffer_limits(mut self, max_frames: usize, max_bytes: usize) -> Self {
        self.per_conn_write_queue_frames = max_frames.max(1);
        self.per_conn_write_buffer_bytes = max_bytes.max(1);
        self
    }

    pub fn with_data_chunk_bytes(
        mut self,
        chunk_bytes: usize,
        max_inbound_bytes: usize,
    ) -> Self {
        self.data_chunk_bytes = chunk_bytes.clamp(256, 256 * 1024);
        self.max_inbound_chunk_bytes = max_inbound_bytes.max(self.data_chunk_bytes);
        self
    }

    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout.max(Duration::from_millis(50));
        self
    }

    pub fn with_rpc_timeout(mut self, timeout: Duration) -> Self {
        self.rpc_timeout = timeout.max(Duration::from_millis(50));
        self
    }

    /// Validates a local listener bind address. Defaults strictly to `127.0.0.1` / `::1`.
    pub fn validate_local_bind(&self, local_bind: &str) -> Result<IpAddr, FoundationError> {
        let trimmed = strip_ipv6_brackets(local_bind.trim());
        if trimmed.is_empty() {
            return Err(FoundationError::InvalidInput(
                "本地监听地址不能为空，默认请使用 127.0.0.1".to_string(),
            ));
        }
        let ip: IpAddr = trimmed.parse().map_err(|_| {
            FoundationError::InvalidInput(format!(
                "非法的本地监听 IP 地址: {local_bind:?}（仅接受字面 IP，默认仅允许 127.0.0.1 / ::1）"
            ))
        })?;
        if !self.allow_non_loopback_bind && !is_canonical_loopback_ip(ip) {
            return Err(FoundationError::InvalidInput(format!(
                "默认安全策略仅允许绑定回环地址 127.0.0.1 / ::1，拒绝非回环监听: {ip}"
            )));
        }
        Ok(ip)
    }

    /// Validates a remote TCP dial target against reserved LinkPulse/engine ports, explicit
    /// `(host, port)` allowlists, and loopback rules.
    ///
    /// Reserved control, bus, and media ports (`0`, `47984..=48010`, `48100..=48299`) are ALWAYS
    /// rejected before EVERY allowlist and loopback decision, even if manually inserted into
    /// `allowed_targets`.
    pub fn validate_target(
        &self,
        host: &str,
        port: u16,
    ) -> Result<ValidatedTarget, FoundationError> {
        validate_target_port_policy(port)?;
        let normalized = normalize_target_host(host)?;

        let explicit_key = AllowedForwardTarget {
            host: normalized.canonical.clone(),
            port,
        };
        if self.allowed_targets.contains(&explicit_key) {
            return Ok(ValidatedTarget {
                host: normalized.canonical,
                port,
                ip: normalized.ip,
            });
        }

        if self.allow_loopback_targets {
            if let Some(ip) = normalized.ip {
                if is_canonical_loopback_ip(ip) {
                    return Ok(ValidatedTarget {
                        host: normalized.canonical,
                        port,
                        ip: Some(ip),
                    });
                }
            }
        }

        Err(FoundationError::Unauthorized(format!(
            "目标地址 {}:{} 不在端口映射安全白名单中（默认仅允许 127.0.0.1 / ::1 或显式授权目标）",
            normalized.canonical, port
        )))
    }

    /// Validates all security-relevant fields of a [`PortForwardRule`].
    pub fn validate_rule(&self, rule: &PortForwardRule) -> Result<(), FoundationError> {
        validate_rule_id(&rule.id)?;
        validate_target_port_policy(rule.remote_port)?;
        self.validate_local_bind(&rule.local_bind)?;
        self.validate_target(&rule.remote_host, rule.remote_port)?;
        Ok(())
    }
}

/// Snapshot of live atomic counters for a port forwarding rule.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PortForwardStats {
    pub rule_id: String,
    pub active_connections: u32,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
}

#[derive(Debug, Default)]
struct AtomicRuleCounters {
    active_connections: AtomicUsize,
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
}

impl AtomicRuleCounters {
    fn snapshot(&self, rule_id: &str) -> PortForwardStats {
        PortForwardStats {
            rule_id: rule_id.to_string(),
            active_connections: self
                .active_connections
                .load(Ordering::SeqCst)
                .min(u32::MAX as usize) as u32,
            bytes_tx: self.bytes_tx.load(Ordering::SeqCst),
            bytes_rx: self.bytes_rx.load(Ordering::SeqCst),
        }
    }
}

struct NormalizedHost {
    canonical: String,
    ip: Option<IpAddr>,
}

fn strip_ipv6_brackets(raw: &str) -> &str {
    if raw.starts_with('[') && raw.ends_with(']') && raw.len() >= 2 {
        &raw[1..raw.len() - 1]
    } else {
        raw
    }
}

fn is_canonical_loopback_ip(ip: IpAddr) -> bool {
    ip == IpAddr::V4(Ipv4Addr::LOCALHOST) || ip == IpAddr::V6(Ipv6Addr::LOCALHOST)
}

fn normalize_target_host(host: &str) -> Result<NormalizedHost, FoundationError> {
    let trimmed = strip_ipv6_brackets(host.trim());
    if trimmed.is_empty() {
        return Err(FoundationError::InvalidInput(
            "转发目标主机不能为空".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(FoundationError::InvalidInput(format!(
            "转发目标主机包含非法空白或控制字符: {host:?}"
        )));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(NormalizedHost {
            canonical: ip.to_string(),
            ip: Some(ip),
        });
    }
    if trimmed.contains(':') || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(FoundationError::InvalidInput(format!(
            "转发目标主机格式无效: {host:?}"
        )));
    }
    Ok(NormalizedHost {
        canonical: trimmed.to_ascii_lowercase(),
        ip: None,
    })
}

fn validate_rule_id(rule_id: &str) -> Result<(), FoundationError> {
    let trimmed = rule_id.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_RULE_ID_LEN {
        return Err(FoundationError::InvalidInput(format!(
            "转发规则 ID 非法（长度需为 1..={MAX_RULE_ID_LEN}）"
        )));
    }
    Ok(())
}

fn try_increment_bounded(counter: &AtomicUsize, limit: usize) -> bool {
    let mut cur = counter.load(Ordering::SeqCst);
    loop {
        if cur >= limit {
            return false;
        }
        match counter.compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

fn try_reserve_bytes(counter: &AtomicUsize, add: usize, limit: usize) -> bool {
    let mut cur = counter.load(Ordering::SeqCst);
    loop {
        let Some(next) = cur.checked_add(add) else {
            return false;
        };
        if next > limit {
            return false;
        }
        match counter.compare_exchange(cur, next, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => return true,
            Err(actual) => cur = actual,
        }
    }
}

fn max_base64_len(max_decoded_bytes: usize) -> usize {
    max_decoded_bytes.div_ceil(3).saturating_mul(4).saturating_add(4)
}

fn decode_data_b64(data_b64: &str, max_decoded_bytes: usize) -> Result<Vec<u8>, String> {
    if data_b64.len() > max_base64_len(max_decoded_bytes) {
        return Err(format!(
            "单帧 Base64 数据长度 {} 超过上限 {}",
            data_b64.len(),
            max_base64_len(max_decoded_bytes)
        ));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(data_b64)
        .map_err(|err| format!("Base64 数据解码失败: {err}"))?;
    if decoded.len() > max_decoded_bytes {
        return Err(format!(
            "单帧解码后字节数 {} 超过上限 {}",
            decoded.len(),
            max_decoded_bytes
        ));
    }
    Ok(decoded)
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnqueueError {
    Overflow,
    Closed,
}

#[derive(Clone)]
struct BoundedWriteQueue {
    tx: mpsc::Sender<Vec<u8>>,
    queued_bytes: Arc<AtomicUsize>,
    max_bytes: usize,
}

impl BoundedWriteQueue {
    fn new(max_frames: usize, max_bytes: usize) -> (Self, BoundedWriteReceiver) {
        let (tx, rx) = mpsc::channel(max_frames.max(1));
        let queued_bytes = Arc::new(AtomicUsize::new(0));
        (
            Self {
                tx,
                queued_bytes: Arc::clone(&queued_bytes),
                max_bytes: max_bytes.max(1),
            },
            BoundedWriteReceiver { rx, queued_bytes },
        )
    }

    fn try_enqueue(&self, chunk: Vec<u8>) -> Result<(), EnqueueError> {
        let len = chunk.len();
        if !try_reserve_bytes(&self.queued_bytes, len, self.max_bytes) {
            return Err(EnqueueError::Overflow);
        }
        match self.tx.try_send(chunk) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.queued_bytes.fetch_sub(len, Ordering::SeqCst);
                Err(EnqueueError::Overflow)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.queued_bytes.fetch_sub(len, Ordering::SeqCst);
                Err(EnqueueError::Closed)
            }
        }
    }
}

struct BoundedWriteReceiver {
    rx: mpsc::Receiver<Vec<u8>>,
    queued_bytes: Arc<AtomicUsize>,
}

impl BoundedWriteReceiver {
    async fn recv(&mut self) -> Option<Vec<u8>> {
        let chunk = self.rx.recv().await?;
        self.queued_bytes.fetch_sub(chunk.len(), Ordering::SeqCst);
        Some(chunk)
    }
}

/// Prioritized non-blocking outbound pump so control replies (`RulesSnapshot`, `StreamOpened`,
/// `Stats`) never deadlock behind bulk `Data` frames on the multiplexed `BusStream`.
#[derive(Clone)]
struct OutboundBusSender {
    control_tx: mpsc::Sender<BusFrame>,
    data_tx: mpsc::Sender<BusFrame>,
}

impl OutboundBusSender {
    fn spawn(
        bus_tx: mpsc::Sender<BusFrame>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> (Self, JoinHandle<()>) {
        let (control_tx, mut control_rx) = mpsc::channel::<BusFrame>(CONTROL_OUTBOUND_CAPACITY);
        let (data_tx, mut data_rx) = mpsc::channel::<BusFrame>(DATA_OUTBOUND_CAPACITY);

        let task = tokio::spawn(async move {
            let mut control_open = true;
            let mut data_open = true;
            while control_open || data_open {
                let next_frame = tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => break,
                    ctrl = control_rx.recv(), if control_open => {
                        match ctrl {
                            Some(frame) => Some(frame),
                            None => {
                                control_open = false;
                                continue;
                            }
                        }
                    }
                    data = data_rx.recv(), if data_open => {
                        match data {
                            Some(frame) => Some(frame),
                            None => {
                                data_open = false;
                                continue;
                            }
                        }
                    }
                };
                let Some(frame) = next_frame else {
                    break;
                };
                let send_res = tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut shutdown_rx) => break,
                    res = bus_tx.send(frame) => res,
                };
                if send_res.is_err() {
                    break;
                }
            }
        });

        (
            Self {
                control_tx,
                data_tx,
            },
            task,
        )
    }

    fn try_send_control(&self, msg: ForwardMessage) -> Result<(), FoundationError> {
        self.control_tx
            .try_send(BusFrame::Forward(msg))
            .map_err(|_| FoundationError::Transport("端口映射控制响应队列已满或已关闭".to_string()))
    }

    async fn send_control(
        &self,
        msg: ForwardMessage,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Result<(), FoundationError> {
        tokio::select! {
            biased;
            _ = wait_watch_true(shutdown_rx) => Err(FoundationError::Revoked("端口映射流已关闭".to_string())),
            res = self.control_tx.send(BusFrame::Forward(msg)) => {
                res.map_err(|_| FoundationError::Transport("端口映射流已关闭".to_string()))
            }
        }
    }

    async fn send_data(
        &self,
        msg: ForwardMessage,
        shutdown_rx: &mut watch::Receiver<bool>,
    ) -> Result<(), FoundationError> {
        tokio::select! {
            biased;
            _ = wait_watch_true(shutdown_rx) => Err(FoundationError::Revoked("端口映射流已关闭".to_string())),
            res = self.data_tx.send(BusFrame::Forward(msg)) => {
                res.map_err(|_| FoundationError::Transport("端口映射数据通道已关闭".to_string()))
            }
        }
    }

    fn try_send_data(&self, msg: ForwardMessage) {
        let _ = self.data_tx.try_send(BusFrame::Forward(msg));
    }
}

/// RAII connection slot reservation guaranteeing global and per-rule active connection counters
/// are never exceeded and never leaked on error, timeout, cancellation, or abort.
struct ConnectionPermit {
    global_active: Arc<AtomicUsize>,
    rule_counters: Arc<AtomicRuleCounters>,
}

impl ConnectionPermit {
    fn try_acquire(
        global_active: &Arc<AtomicUsize>,
        global_limit: usize,
        rule_counters: &Arc<AtomicRuleCounters>,
        rule_limit: usize,
    ) -> Option<Self> {
        if !try_increment_bounded(global_active, global_limit) {
            return None;
        }
        if !try_increment_bounded(&rule_counters.active_connections, rule_limit) {
            global_active.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Self {
            global_active: Arc::clone(global_active),
            rule_counters: Arc::clone(rule_counters),
        })
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.rule_counters
            .active_connections
            .fetch_sub(1, Ordering::SeqCst);
        self.global_active.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RuleOwner {
    owner_spki_sha256: String,
    session_id: Uuid,
}

impl RuleOwner {
    fn from_ctx(ctx: &BusinessContext) -> Self {
        Self {
            owner_spki_sha256: ctx.peer_spki_sha256.clone(),
            session_id: ctx.session_id,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct OwnedRuleKey {
    owner: RuleOwner,
    rule_id: String,
}

#[derive(Debug)]
struct OwnedRuleEntry {
    rule: PortForwardRule,
    counters: Arc<AtomicRuleCounters>,
}

#[derive(Debug)]
struct ForwardRuntimeState {
    policy: PortForwardPolicy,
    active_total: Arc<AtomicUsize>,
    /// Rules and their per-rule atomic counters live together under one bounded owner-scoped map
    /// so counters can NEVER leak or accumulate independently of the bounded rule table.
    rules: RwLock<HashMap<OwnedRuleKey, OwnedRuleEntry>>,
    /// Reference count of active `Forward` logical streams per authenticated `(spki, session_id)`
    /// owner so a secondary stream closing does not wipe rules belonging to an active sibling
    /// stream of the same session, while session end or revocation cleans up all owned rules.
    active_owner_streams: Mutex<HashMap<RuleOwner, usize>>,
}

impl ForwardRuntimeState {
    fn new(policy: PortForwardPolicy) -> Self {
        Self {
            policy,
            active_total: Arc::new(AtomicUsize::new(0)),
            rules: RwLock::new(HashMap::new()),
            active_owner_streams: Mutex::new(HashMap::new()),
        }
    }

    fn register_owner_stream(&self, owner: &RuleOwner) {
        let mut guard = self
            .active_owner_streams
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *guard.entry(owner.clone()).or_insert(0) += 1;
    }

    fn release_owner_stream(&self, owner: &RuleOwner, force_cleanup_rules: bool) {
        let should_cleanup = {
            let mut guard = self
                .active_owner_streams
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let remaining = match guard.get_mut(owner) {
                Some(count) if *count > 1 => {
                    *count -= 1;
                    *count
                }
                Some(_) => {
                    guard.remove(owner);
                    0
                }
                None => 0,
            };
            force_cleanup_rules || remaining == 0
        };
        if should_cleanup {
            self.remove_all_rules_for_owner(owner);
        }
    }

    fn remove_all_rules_for_owner(&self, owner: &RuleOwner) -> usize {
        let mut guard = self.rules.write().unwrap_or_else(|e| e.into_inner());
        let before = guard.len();
        guard.retain(|k, _| &k.owner != owner);
        before.saturating_sub(guard.len())
    }

    fn tracked_rule_count(&self) -> usize {
        self.rules.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    fn rule_stats_for_owner(&self, owner: &RuleOwner, rule_id: &str) -> Option<PortForwardStats> {
        let key = OwnedRuleKey {
            owner: owner.clone(),
            rule_id: rule_id.trim().to_string(),
        };
        let guard = self.rules.read().unwrap_or_else(|e| e.into_inner());
        guard.get(&key).map(|entry| entry.counters.snapshot(&key.rule_id))
    }

    fn aggregate_stats_for_owner(&self, owner: &RuleOwner) -> PortForwardStats {
        let guard = self.rules.read().unwrap_or_else(|e| e.into_inner());
        let mut active: u64 = 0;
        let mut tx: u64 = 0;
        let mut rx: u64 = 0;
        for (key, entry) in guard.iter() {
            if &key.owner != owner {
                continue;
            }
            active = active.saturating_add(
                entry.counters.active_connections.load(Ordering::SeqCst) as u64,
            );
            tx = tx.saturating_add(entry.counters.bytes_tx.load(Ordering::SeqCst));
            rx = rx.saturating_add(entry.counters.bytes_rx.load(Ordering::SeqCst));
        }
        PortForwardStats {
            rule_id: String::new(),
            active_connections: active.min(u32::MAX as u64) as u32,
            bytes_tx: tx,
            bytes_rx: rx,
        }
    }

    fn rule_stats_snapshot_any_owner(&self, rule_id: &str) -> Option<PortForwardStats> {
        let target_id = rule_id.trim();
        let guard = self.rules.read().unwrap_or_else(|e| e.into_inner());
        let mut found = false;
        let mut active: u64 = 0;
        let mut tx: u64 = 0;
        let mut rx: u64 = 0;
        for (key, entry) in guard.iter() {
            if key.rule_id != target_id {
                continue;
            }
            found = true;
            active = active.saturating_add(
                entry.counters.active_connections.load(Ordering::SeqCst) as u64,
            );
            tx = tx.saturating_add(entry.counters.bytes_tx.load(Ordering::SeqCst));
            rx = rx.saturating_add(entry.counters.bytes_rx.load(Ordering::SeqCst));
        }
        found.then(|| PortForwardStats {
            rule_id: target_id.to_string(),
            active_connections: active.min(u32::MAX as u64) as u32,
            bytes_tx: tx,
            bytes_rx: rx,
        })
    }

    fn rules_snapshot_for_owner(&self, owner: &RuleOwner) -> Vec<PortForwardRule> {
        let guard = self.rules.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<PortForwardRule> = guard
            .iter()
            .filter(|(k, _)| &k.owner == owner)
            .map(|(_, entry)| {
                let mut r = entry.rule.clone();
                let snap = entry.counters.snapshot(&r.id);
                r.active_connections = snap.active_connections;
                r.bytes_tx = snap.bytes_tx;
                r.bytes_rx = snap.bytes_rx;
                r
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }

    fn rules_snapshot_all(&self) -> Vec<PortForwardRule> {
        let guard = self.rules.read().unwrap_or_else(|e| e.into_inner());
        let mut out: Vec<PortForwardRule> = guard
            .values()
            .map(|entry| {
                let mut r = entry.rule.clone();
                let snap = entry.counters.snapshot(&r.id);
                r.active_connections = snap.active_connections;
                r.bytes_tx = snap.bytes_tx;
                r.bytes_rx = snap.bytes_rx;
                r
            })
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    }
}

struct HostConnEntry {
    rule_id: String,
    write_queue: Option<BoundedWriteQueue>,
    cancel_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

struct HostSessionGuard {
    state: Arc<ForwardRuntimeState>,
    owner: RuleOwner,
    owner_released: AtomicBool,
    shutdown_tx: watch::Sender<bool>,
    connections: Arc<Mutex<HashMap<Uuid, HostConnEntry>>>,
    writer_task: Option<JoinHandle<()>>,
}

impl HostSessionGuard {
    fn release_owner_once(&self, force_cleanup_rules: bool) {
        if !self.owner_released.swap(true, Ordering::SeqCst) {
            self.state
                .release_owner_stream(&self.owner, force_cleanup_rules);
        }
    }

    async fn shutdown_and_await(mut self, force_cleanup_rules: bool) {
        let _ = self.shutdown_tx.send_replace(true);
        let entries: Vec<HostConnEntry> = {
            let mut guard = self.connections.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, entry)| entry).collect()
        };
        for entry in entries {
            let _ = entry.cancel_tx.send_replace(true);
            drop(entry.write_queue);
            entry.task.abort();
            let _ = entry.task.await;
        }
        if let Some(writer) = self.writer_task.take() {
            writer.abort();
            let _ = writer.await;
        }
        self.release_owner_once(force_cleanup_rules);
    }
}

impl Drop for HostSessionGuard {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send_replace(true);
        let entries: Vec<HostConnEntry> = {
            let mut guard = self.connections.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, entry)| entry).collect()
        };
        for entry in entries {
            let _ = entry.cancel_tx.send_replace(true);
            drop(entry.write_queue);
            entry.task.abort();
        }
        if let Some(writer) = self.writer_task.take() {
            writer.abort();
        }
        self.release_owner_once(false);
    }
}

/// Ordinary-user TCP port forwarding business module mounted on `:48191` `Forward` stream.
#[derive(Debug)]
pub struct PortMappingModule {
    state: Arc<ForwardRuntimeState>,
}

impl Default for PortMappingModule {
    fn default() -> Self {
        Self::new(PortForwardPolicy::default())
    }
}

impl PortMappingModule {
    /// Creates a [`PortMappingModule`] governed by the given [`PortForwardPolicy`].
    pub fn new(policy: PortForwardPolicy) -> Self {
        Self {
            state: Arc::new(ForwardRuntimeState::new(policy)),
        }
    }

    pub fn policy(&self) -> &PortForwardPolicy {
        &self.state.policy
    }

    /// Returns the total live active + dialing TCP connection count across this module.
    pub fn active_connection_count(&self) -> usize {
        self.state.active_total.load(Ordering::SeqCst)
    }

    /// Returns the total number of currently tracked owned rules (and 1:1 scoped counters).
    pub fn tracked_rule_count(&self) -> usize {
        self.state.tracked_rule_count()
    }

    /// Returns live atomic stats for a specific `rule_id` if currently active in the rule table.
    pub fn rule_stats(&self, rule_id: &str) -> Option<PortForwardStats> {
        self.state.rule_stats_snapshot_any_owner(rule_id)
    }

    /// Returns live atomic stats for a specific `(owner_spki_sha256, session_id, rule_id)` tuple.
    pub fn rule_stats_for_session(
        &self,
        owner_spki_sha256: &str,
        session_id: Uuid,
        rule_id: &str,
    ) -> Option<PortForwardStats> {
        let owner = RuleOwner {
            owner_spki_sha256: owner_spki_sha256.to_string(),
            session_id,
        };
        self.state.rule_stats_for_owner(&owner, rule_id)
    }

    /// Returns the current rules list across active sessions populated with live atomic counters.
    pub fn rules_snapshot(&self) -> Vec<PortForwardRule> {
        self.state.rules_snapshot_all()
    }

    fn emit_notice_best_effort(ctx: &BusinessContext, message: String) {
        let _ = ctx.event_tx.try_send(BusEnvelope {
            session_id: ctx.session_id,
            attempt_id: ctx.attempt_id,
            seq: 0,
            frame: BusFrame::Events(BusEventMessage::Notice {
                level: "warn".to_string(),
                message,
            }),
        });
    }

    fn close_connections_for_rule(
        connections: &Arc<Mutex<HashMap<Uuid, HostConnEntry>>>,
        outbound: &OutboundBusSender,
        rule_id: &str,
        reason: &str,
    ) {
        let victims: Vec<(Uuid, HostConnEntry)> = {
            let mut guard = connections.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<Uuid> = guard
                .iter()
                .filter(|(_, entry)| entry.rule_id == rule_id)
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter()
                .filter_map(|id| guard.remove(&id).map(|e| (id, e)))
                .collect()
        };
        for (conn_id, entry) in victims {
            let _ = entry.cancel_tx.send_replace(true);
            drop(entry.write_queue);
            entry.task.abort();
            outbound.try_send_data(ForwardMessage::CloseStream {
                conn_id,
                reason: Some(reason.to_string()),
            });
        }
    }

    fn handle_upsert_rule(
        &self,
        ctx: &BusinessContext,
        owner: &RuleOwner,
        connections: &Arc<Mutex<HashMap<Uuid, HostConnEntry>>>,
        outbound: &OutboundBusSender,
        mut rule: PortForwardRule,
    ) -> Result<(), FoundationError> {
        if let Err(err) = self.state.policy.validate_rule(&rule) {
            tracing::warn!(
                session_id = %owner.session_id,
                rule_id = %rule.id,
                error = %err,
                "Rejected invalid port forward rule"
            );
            Self::emit_notice_best_effort(ctx, format!("拒绝端口映射规则 {}: {err}", rule.id));
            return outbound.try_send_control(ForwardMessage::RulesSnapshot {
                rules: self.state.rules_snapshot_for_owner(owner),
            });
        }

        let normalized_bind = self
            .state
            .policy
            .validate_local_bind(&rule.local_bind)?
            .to_string();
        let validated_target = self
            .state
            .policy
            .validate_target(&rule.remote_host, rule.remote_port)?;
        rule.id = rule.id.trim().to_string();
        rule.local_bind = normalized_bind;
        rule.remote_host = validated_target.host;

        let key = OwnedRuleKey {
            owner: owner.clone(),
            rule_id: rule.id.clone(),
        };

        let mut should_close_existing_reason: Option<&'static str> = None;
        {
            let mut guard = self
                .state
                .rules
                .write()
                .unwrap_or_else(|e| e.into_inner());
            if !guard.contains_key(&key) && guard.len() >= self.state.policy.max_rules {
                Self::emit_notice_best_effort(
                    ctx,
                    format!(
                        "端口映射规则数已达上限 ({})",
                        self.state.policy.max_rules
                    ),
                );
                drop(guard);
                return outbound.try_send_control(ForwardMessage::RulesSnapshot {
                    rules: self.state.rules_snapshot_for_owner(owner),
                });
            }
            if let Some(existing) = guard.get_mut(&key) {
                if !rule.enabled {
                    should_close_existing_reason = Some("转发规则已禁用");
                } else if existing.rule.remote_host != rule.remote_host
                    || existing.rule.remote_port != rule.remote_port
                {
                    should_close_existing_reason = Some("转发规则目标地址已变更");
                }
                existing.rule = rule.clone();
            } else {
                guard.insert(
                    key,
                    OwnedRuleEntry {
                        rule: rule.clone(),
                        counters: Arc::new(AtomicRuleCounters::default()),
                    },
                );
            }
        }

        if let Some(reason) = should_close_existing_reason {
            Self::close_connections_for_rule(connections, outbound, &rule.id, reason);
        }

        outbound.try_send_control(ForwardMessage::RulesSnapshot {
            rules: self.state.rules_snapshot_for_owner(owner),
        })
    }

    fn handle_remove_rule(
        &self,
        ctx: &BusinessContext,
        owner: &RuleOwner,
        connections: &Arc<Mutex<HashMap<Uuid, HostConnEntry>>>,
        outbound: &OutboundBusSender,
        rule_id: &str,
    ) -> Result<(), FoundationError> {
        let normalized_id = rule_id.trim();
        let key = OwnedRuleKey {
            owner: owner.clone(),
            rule_id: normalized_id.to_string(),
        };
        let removed = {
            let mut guard = self
                .state
                .rules
                .write()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove(&key)
        };
        if removed.is_some() {
            Self::close_connections_for_rule(
                connections,
                outbound,
                normalized_id,
                "转发规则已删除",
            );
        } else {
            tracing::warn!(
                session_id = %owner.session_id,
                rule_id = %normalized_id,
                "Rejected removal of missing or foreign-owned port forward rule"
            );
            Self::emit_notice_best_effort(
                ctx,
                format!("拒绝删除不存在或不属于当前会话的端口映射规则: {normalized_id}"),
            );
        }
        outbound.try_send_control(ForwardMessage::RulesSnapshot {
            rules: self.state.rules_snapshot_for_owner(owner),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_open_stream(
        &self,
        owner: &RuleOwner,
        connections: &Arc<Mutex<HashMap<Uuid, HostConnEntry>>>,
        outbound: &OutboundBusSender,
        session_shutdown_rx: &watch::Receiver<bool>,
        rule_id: String,
        conn_id: Uuid,
        target_host: String,
        target_port: u16,
    ) -> Result<(), FoundationError> {
        if let Err(err) = validate_rule_id(&rule_id) {
            return outbound.try_send_control(ForwardMessage::StreamOpened {
                conn_id,
                ok: false,
                error: Some(err.to_string()),
            });
        }
        let normalized_rule_id = rule_id.trim().to_string();

        let validated_target = match self.state.policy.validate_target(&target_host, target_port) {
            Ok(target) => target,
            Err(err) => {
                tracing::warn!(
                    session_id = %owner.session_id,
                    %conn_id,
                    rule_id = %normalized_rule_id,
                    %target_host,
                    target_port,
                    error = %err,
                    "Denied disallowed forward target"
                );
                return outbound.try_send_control(ForwardMessage::StreamOpened {
                    conn_id,
                    ok: false,
                    error: Some(err.to_string()),
                });
            }
        };

        // Require an existing, enabled rule owned by the caller's `(peer_spki_sha256, session_id)`
        // whose `remote_host` and `remote_port` strictly match the requested target.
        let rule_counters = {
            let key = OwnedRuleKey {
                owner: owner.clone(),
                rule_id: normalized_rule_id.clone(),
            };
            let rules_guard = self.state.rules.read().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = rules_guard.get(&key) else {
                tracing::warn!(
                    session_id = %owner.session_id,
                    %conn_id,
                    rule_id = %normalized_rule_id,
                    "Denied OpenStream for missing or foreign-owned port forward rule"
                );
                return outbound.try_send_control(ForwardMessage::StreamOpened {
                    conn_id,
                    ok: false,
                    error: Some(format!(
                        "转发规则 {normalized_rule_id} 不存在或不属于当前会话"
                    )),
                });
            };
            if !entry.rule.enabled {
                return outbound.try_send_control(ForwardMessage::StreamOpened {
                    conn_id,
                    ok: false,
                    error: Some(format!("转发规则 {normalized_rule_id} 未启用")),
                });
            }
            if entry.rule.remote_host != validated_target.host
                || entry.rule.remote_port != validated_target.port
            {
                return outbound.try_send_control(ForwardMessage::StreamOpened {
                    conn_id,
                    ok: false,
                    error: Some(format!(
                        "目标 {}:{} 与规则 {} 绑定的 {}:{} 不一致",
                        validated_target.host,
                        validated_target.port,
                        normalized_rule_id,
                        entry.rule.remote_host,
                        entry.rule.remote_port
                    )),
                });
            }
            Arc::clone(&entry.counters)
        };

        // Reject duplicate connection IDs before acquiring permits.
        {
            let guard = connections.lock().unwrap_or_else(|e| e.into_inner());
            if guard.contains_key(&conn_id) {
                return outbound.try_send_control(ForwardMessage::StreamOpened {
                    conn_id,
                    ok: false,
                    error: Some(format!("转发连接 ID 重复: {conn_id}")),
                });
            }
        }

        let Some(permit) = ConnectionPermit::try_acquire(
            &self.state.active_total,
            self.state.policy.max_concurrent_connections,
            &rule_counters,
            self.state.policy.max_connections_per_rule,
        ) else {
            return outbound.try_send_control(ForwardMessage::StreamOpened {
                conn_id,
                ok: false,
                error: Some(format!(
                    "已达到最大并发转发连接数上限 (全局 {}, 单规则 {})",
                    self.state.policy.max_concurrent_connections,
                    self.state.policy.max_connections_per_rule
                )),
            });
        };

        let (write_queue, write_rx) = BoundedWriteQueue::new(
            self.state.policy.per_conn_write_queue_frames,
            self.state.policy.per_conn_write_buffer_bytes,
        );
        let (conn_cancel_tx, conn_cancel_rx) = watch::channel(false);

        let outbound_task = outbound.clone();
        let connections_task = Arc::clone(connections);
        let session_rx = session_shutdown_rx.clone();
        let connect_timeout = self.state.policy.connect_timeout;
        let data_chunk_bytes = self.state.policy.data_chunk_bytes;

        {
            // Hold the connections map lock across spawn+insert so a fast-finishing task can
            // never execute `remove(&conn_id)` before `insert(conn_id, ...)` completes.
            let mut guard = connections.lock().unwrap_or_else(|e| e.into_inner());
            let task = tokio::spawn(async move {
                let _permit = permit;
                run_host_tcp_connection(
                    conn_id,
                    validated_target,
                    connect_timeout,
                    data_chunk_bytes,
                    rule_counters,
                    write_rx,
                    outbound_task,
                    conn_cancel_rx,
                    session_rx,
                )
                .await;

                let mut guard = connections_task.lock().unwrap_or_else(|e| e.into_inner());
                guard.remove(&conn_id);
            });
            guard.insert(
                conn_id,
                HostConnEntry {
                    rule_id: normalized_rule_id,
                    write_queue: Some(write_queue),
                    cancel_tx: conn_cancel_tx,
                    task,
                },
            );
        }

        Ok(())
    }

    fn handle_inbound_data(
        &self,
        connections: &Arc<Mutex<HashMap<Uuid, HostConnEntry>>>,
        outbound: &OutboundBusSender,
        conn_id: Uuid,
        data_b64: String,
    ) {
        let decoded = match decode_data_b64(&data_b64, self.state.policy.max_inbound_chunk_bytes) {
            Ok(bytes) => bytes,
            Err(err) => {
                Self::abort_single_connection(connections, outbound, conn_id, &err);
                return;
            }
        };
        if decoded.is_empty() {
            return;
        }

        let enqueue_res = {
            let guard = connections.lock().unwrap_or_else(|e| e.into_inner());
            let Some(entry) = guard.get(&conn_id) else {
                return;
            };
            let Some(ref queue) = entry.write_queue else {
                return;
            };
            queue.try_enqueue(decoded)
        };

        if let Err(EnqueueError::Overflow) = enqueue_res {
            Self::abort_single_connection(
                connections,
                outbound,
                conn_id,
                "单连接发送队列或缓冲字节数超限，已关闭以防 OOM",
            );
        }
    }

    fn abort_single_connection(
        connections: &Arc<Mutex<HashMap<Uuid, HostConnEntry>>>,
        outbound: &OutboundBusSender,
        conn_id: Uuid,
        reason: &str,
    ) {
        let removed = {
            let mut guard = connections.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&conn_id)
        };
        if let Some(entry) = removed {
            let _ = entry.cancel_tx.send_replace(true);
            drop(entry.write_queue);
            entry.task.abort();
            outbound.try_send_data(ForwardMessage::CloseStream {
                conn_id,
                reason: Some(reason.to_string()),
            });
        }
    }

    fn handle_peer_half_close(
        connections: &Arc<Mutex<HashMap<Uuid, HostConnEntry>>>,
        conn_id: Uuid,
    ) {
        // Drop write_queue so any already-queued bytes flush to the remote TCP target and then
        // `write_half.shutdown().await` sends TCP FIN while keeping the reverse read half open.
        let mut guard = connections.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(&conn_id) {
            entry.write_queue.take();
        }
    }

    fn handle_peer_close_stream(
        connections: &Arc<Mutex<HashMap<Uuid, HostConnEntry>>>,
        conn_id: Uuid,
    ) {
        // Full/abortive close tears down both directions immediately.
        let mut guard = connections.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.get_mut(&conn_id) {
            entry.write_queue.take();
            let _ = entry.cancel_tx.send_replace(true);
        }
    }

    fn handle_stats_query(
        &self,
        owner: &RuleOwner,
        outbound: &OutboundBusSender,
        rule_id: &str,
    ) -> Result<(), FoundationError> {
        let stats = if rule_id.is_empty() {
            self.state.aggregate_stats_for_owner(owner)
        } else {
            self.state
                .rule_stats_for_owner(owner, rule_id)
                .unwrap_or_else(|| PortForwardStats {
                    rule_id: rule_id.to_string(),
                    active_connections: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                })
        };
        outbound.try_send_control(ForwardMessage::Stats {
            rule_id: stats.rule_id,
            active_connections: stats.active_connections,
            bytes_tx: stats.bytes_tx,
            bytes_rx: stats.bytes_rx,
        })
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_host_tcp_connection(
    conn_id: Uuid,
    target: ValidatedTarget,
    connect_timeout: Duration,
    data_chunk_bytes: usize,
    rule_counters: Arc<AtomicRuleCounters>,
    mut write_rx: BoundedWriteReceiver,
    outbound: OutboundBusSender,
    mut conn_cancel_rx: watch::Receiver<bool>,
    mut session_shutdown_rx: watch::Receiver<bool>,
) {
    let connect_result = tokio::select! {
        biased;
        _ = wait_watch_true(&mut session_shutdown_rx) => return,
        _ = wait_watch_true(&mut conn_cancel_rx) => return,
        res = tokio::time::timeout(connect_timeout, target.connect()) => res,
    };

    let tcp_stream = match connect_result {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => {
            let _ = outbound
                .send_control(
                    ForwardMessage::StreamOpened {
                        conn_id,
                        ok: false,
                        error: Some(format!(
                            "连接目标 {}:{} 失败: {err}",
                            target.host, target.port
                        )),
                    },
                    &mut session_shutdown_rx,
                )
                .await;
            return;
        }
        Err(_) => {
            let _ = outbound
                .send_control(
                    ForwardMessage::StreamOpened {
                        conn_id,
                        ok: false,
                        error: Some(format!(
                            "连接目标 {}:{} 超时 ({}ms)",
                            target.host,
                            target.port,
                            connect_timeout.as_millis()
                        )),
                    },
                    &mut session_shutdown_rx,
                )
                .await;
            return;
        }
    };

    let _ = tcp_stream.set_nodelay(true);
    if outbound
        .send_control(
            ForwardMessage::StreamOpened {
                conn_id,
                ok: true,
                error: None,
            },
            &mut session_shutdown_rx,
        )
        .await
        .is_err()
    {
        return;
    }

    let (mut read_half, mut write_half) = tcp_stream.into_split();
    // Only abnormal I/O errors abort the opposite direction; clean EOF propagates directionally
    // via `ForwardMessage::HalfClose` so half-closed protocols drain completely.
    let (error_abort_tx, error_abort_rx) = watch::channel(false);

    let counters_tx = Arc::clone(&rule_counters);
    let mut writer_cancel_rx = conn_cancel_rx.clone();
    let mut writer_session_rx = session_shutdown_rx.clone();
    let mut writer_err_rx = error_abort_rx.clone();
    let writer_err_tx = error_abort_tx.clone();
    let outbound_writer = outbound.clone();

    let writer_fut = async move {
        loop {
            let maybe_chunk = tokio::select! {
                biased;
                _ = wait_watch_true(&mut writer_session_rx) => break,
                _ = wait_watch_true(&mut writer_cancel_rx) => break,
                _ = wait_watch_true(&mut writer_err_rx) => break,
                chunk = write_rx.recv() => chunk,
            };
            let Some(chunk) = maybe_chunk else {
                let _ = write_half.shutdown().await;
                break;
            };
            let write_res = tokio::select! {
                biased;
                _ = wait_watch_true(&mut writer_session_rx) => break,
                _ = wait_watch_true(&mut writer_cancel_rx) => break,
                _ = wait_watch_true(&mut writer_err_rx) => break,
                res = write_half.write_all(&chunk) => res,
            };
            match write_res {
                Ok(()) => {
                    counters_tx
                        .bytes_tx
                        .fetch_add(chunk.len() as u64, Ordering::SeqCst);
                }
                Err(err) => {
                    let _ = writer_err_tx.send_replace(true);
                    let _ = outbound_writer
                        .send_data(
                            ForwardMessage::CloseStream {
                                conn_id,
                                reason: Some(format!("写入远端目标 TCP 失败: {err}")),
                            },
                            &mut writer_session_rx,
                        )
                        .await;
                    break;
                }
            }
        }
    };

    let counters_rx = Arc::clone(&rule_counters);
    let mut reader_cancel_rx = conn_cancel_rx.clone();
    let mut reader_session_rx = session_shutdown_rx.clone();
    let mut reader_err_rx = error_abort_rx;
    let reader_err_tx = error_abort_tx;
    let outbound_reader = outbound.clone();

    let reader_fut = async move {
        let mut buf = vec![0u8; data_chunk_bytes];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = wait_watch_true(&mut reader_session_rx) => break,
                _ = wait_watch_true(&mut reader_cancel_rx) => break,
                _ = wait_watch_true(&mut reader_err_rx) => break,
                res = read_half.read(&mut buf) => res,
            };
            match read_res {
                Ok(0) => {
                    let _ = outbound_reader
                        .send_data(ForwardMessage::HalfClose { conn_id }, &mut reader_session_rx)
                        .await;
                    break;
                }
                Ok(n) => {
                    counters_rx.bytes_rx.fetch_add(n as u64, Ordering::SeqCst);
                    let data_b64 = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
                    if outbound_reader
                        .send_data(
                            ForwardMessage::Data { conn_id, data_b64 },
                            &mut reader_session_rx,
                        )
                        .await
                        .is_err()
                    {
                        let _ = reader_err_tx.send_replace(true);
                        break;
                    }
                }
                Err(err) => {
                    let _ = reader_err_tx.send_replace(true);
                    let _ = outbound_reader
                        .send_data(
                            ForwardMessage::CloseStream {
                                conn_id,
                                reason: Some(format!("读取远端目标 TCP 失败: {err}")),
                            },
                            &mut reader_session_rx,
                        )
                        .await;
                    break;
                }
            }
        }
    };

    tokio::join!(writer_fut, reader_fut);
}

#[async_trait]
impl BusinessModule for PortMappingModule {
    fn stream_kind(&self) -> BusStreamKind {
        BusStreamKind::Forward
    }

    async fn handle(
        &self,
        ctx: Arc<BusinessContext>,
        stream: BusStream,
    ) -> Result<(), FoundationError> {
        ctx.check_stream_allowed(BusStreamKind::Forward)?;
        if !ctx.effective_permissions.tools.port_mapping {
            return Err(FoundationError::Unauthorized(
                "当前会话未授予端口映射 (port_mapping) 权限".to_string(),
            ));
        }
        if stream.kind != BusStreamKind::Forward {
            return Err(FoundationError::Protocol(format!(
                "PortMappingModule 收到非 Forward 逻辑流: {:?}",
                stream.kind
            )));
        }

        let owner = RuleOwner::from_ctx(&ctx);
        self.state.register_owner_stream(&owner);

        let (_kind, bus_tx, mut bus_rx) = stream.split();
        let (session_shutdown_tx, session_shutdown_rx) = watch::channel(false);
        let (outbound, writer_task) =
            OutboundBusSender::spawn(bus_tx, session_shutdown_rx.clone());
        let connections: Arc<Mutex<HashMap<Uuid, HostConnEntry>>> =
            Arc::new(Mutex::new(HashMap::new()));

        let guard = HostSessionGuard {
            state: Arc::clone(&self.state),
            owner: owner.clone(),
            owner_released: AtomicBool::new(false),
            shutdown_tx: session_shutdown_tx,
            connections: Arc::clone(&connections),
            writer_task: Some(writer_task),
        };

        let result: Result<(), FoundationError> = loop {
            tokio::select! {
                biased;
                _ = ctx.cancelled() => {
                    break Err(FoundationError::Revoked(
                        "端口映射会话已撤销或断开，已关闭全部转发连接".to_string(),
                    ));
                }
                maybe_frame = bus_rx.recv() => {
                    let Some(frame) = maybe_frame else {
                        if ctx.is_cancelled() {
                            break Err(FoundationError::Revoked(
                                "端口映射会话已撤销或断开".to_string(),
                            ));
                        }
                        break Ok(());
                    };
                    let BusFrame::Forward(msg) = frame else {
                        break Err(FoundationError::Protocol(
                            "Forward 逻辑流收到非 Forward 业务帧".to_string(),
                        ));
                    };

                    let step_res = match msg {
                        ForwardMessage::ListRules => outbound.try_send_control(
                            ForwardMessage::RulesSnapshot {
                                rules: self.state.rules_snapshot_for_owner(&owner),
                            },
                        ),
                        ForwardMessage::UpsertRule { rule } => {
                            self.handle_upsert_rule(&ctx, &owner, &connections, &outbound, rule)
                        }
                        ForwardMessage::RemoveRule { rule_id } => {
                            self.handle_remove_rule(&ctx, &owner, &connections, &outbound, &rule_id)
                        }
                        ForwardMessage::OpenStream {
                            rule_id,
                            conn_id,
                            target_host,
                            target_port,
                        } => self.handle_open_stream(
                            &owner,
                            &connections,
                            &outbound,
                            &session_shutdown_rx,
                            rule_id,
                            conn_id,
                            target_host,
                            target_port,
                        ),
                        ForwardMessage::Data { conn_id, data_b64 } => {
                            self.handle_inbound_data(&connections, &outbound, conn_id, data_b64);
                            Ok(())
                        }
                        ForwardMessage::HalfClose { conn_id } => {
                            Self::handle_peer_half_close(&connections, conn_id);
                            Ok(())
                        }
                        ForwardMessage::CloseStream { conn_id, .. } => {
                            Self::handle_peer_close_stream(&connections, conn_id);
                            Ok(())
                        }
                        ForwardMessage::Stats { rule_id, .. } => {
                            self.handle_stats_query(&owner, &outbound, &rule_id)
                        }
                        ForwardMessage::RulesSnapshot { .. }
                        | ForwardMessage::StreamOpened { .. } => Ok(()),
                    };

                    if let Err(err) = step_res {
                        break Err(err);
                    }
                }
            }
        };

        let force_cleanup_rules = ctx.is_cancelled() || matches!(result, Err(FoundationError::Revoked(_)));
        guard.shutdown_and_await(force_cleanup_rules).await;
        result
    }
}

// ============================================================================
// Controller-side Multiplexing Client (`PortForwardClient`) & Local Loopback
// Listener (`LocalForwardListener`)
// ============================================================================

struct ClientConnEntry {
    rule_id: String,
    write_queue: Option<BoundedWriteQueue>,
    cancel_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

struct ClientListenerEntry {
    local_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

struct ClientInner {
    policy: PortForwardPolicy,
    outbound: OutboundBusSender,
    shutdown_tx: watch::Sender<bool>,
    closed_tx: watch::Sender<bool>,
    rules_rpc_lock: AsyncMutex<()>,
    rules_waiters: Mutex<VecDeque<oneshot::Sender<Vec<PortForwardRule>>>>,
    stats_waiters: Mutex<HashMap<String, VecDeque<oneshot::Sender<PortForwardStats>>>>,
    open_waiters: Mutex<HashMap<Uuid, oneshot::Sender<Result<(), String>>>>,
    connections: Mutex<HashMap<Uuid, ClientConnEntry>>,
    listeners: Mutex<HashMap<String, ClientListenerEntry>>,
    rule_stats: RwLock<HashMap<String, Arc<AtomicRuleCounters>>>,
    active_total: Arc<AtomicUsize>,
    rejected_total: AtomicU64,
    last_open_error: Mutex<Option<String>>,
    writer_task: Mutex<Option<JoinHandle<()>>>,
    demux_task: Mutex<Option<JoinHandle<()>>>,
}

impl ClientInner {
    fn get_or_create_rule_counters(&self, rule_id: &str) -> Arc<AtomicRuleCounters> {
        if let Some(existing) = self
            .rule_stats
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(rule_id)
            .cloned()
        {
            return existing;
        }
        let mut guard = self.rule_stats.write().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            guard
                .entry(rule_id.to_string())
                .or_insert_with(|| Arc::new(AtomicRuleCounters::default())),
        )
    }

    fn record_open_rejection(&self, reason: String) {
        self.rejected_total.fetch_add(1, Ordering::SeqCst);
        *self
            .last_open_error
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(reason);
    }

    fn fail_all_waiters(&self) {
        {
            let mut guard = self.rules_waiters.lock().unwrap_or_else(|e| e.into_inner());
            guard.clear();
        }
        {
            let mut guard = self.stats_waiters.lock().unwrap_or_else(|e| e.into_inner());
            guard.clear();
        }
        {
            let mut guard = self.open_waiters.lock().unwrap_or_else(|e| e.into_inner());
            for (_, tx) in guard.drain() {
                let _ = tx.send(Err("端口映射总线流已断开".to_string()));
            }
        }
    }

    fn begin_shutdown_sync(&self) {
        let _ = self.shutdown_tx.send_replace(true);
        self.fail_all_waiters();

        let listeners: Vec<ClientListenerEntry> = {
            let mut guard = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, e)| e).collect()
        };
        for listener in listeners {
            let _ = listener.stop_tx.send_replace(true);
            listener.accept_task.abort();
        }

        let conns: Vec<ClientConnEntry> = {
            let mut guard = self.connections.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, e)| e).collect()
        };
        for conn in conns {
            let _ = conn.cancel_tx.send_replace(true);
            drop(conn.write_queue);
            conn.task.abort();
        }

        if let Some(writer) = self
            .writer_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            writer.abort();
        }
    }

    async fn teardown_listeners_and_conns_await(&self) {
        let _ = self.shutdown_tx.send_replace(true);
        self.fail_all_waiters();

        let listeners: Vec<ClientListenerEntry> = {
            let mut guard = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, e)| e).collect()
        };
        for listener in listeners {
            let _ = listener.stop_tx.send_replace(true);
            listener.accept_task.abort();
            let _ = listener.accept_task.await;
        }

        let conns: Vec<ClientConnEntry> = {
            let mut guard = self.connections.lock().unwrap_or_else(|e| e.into_inner());
            guard.drain().map(|(_, e)| e).collect()
        };
        for conn in conns {
            let _ = conn.cancel_tx.send_replace(true);
            drop(conn.write_queue);
            conn.task.abort();
            let _ = conn.task.await;
        }

        let writer = self
            .writer_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take();
        if let Some(writer) = writer {
            writer.abort();
            let _ = writer.await;
        }

        let _ = self.closed_tx.send_replace(true);
    }

    async fn stop_listener_for_rule(&self, rule_id: &str) -> bool {
        let removed = {
            let mut guard = self.listeners.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(rule_id)
        };
        let Some(listener) = removed else {
            return false;
        };
        let _ = listener.stop_tx.send_replace(true);
        listener.accept_task.abort();
        let _ = listener.accept_task.await;

        let victims: Vec<(Uuid, ClientConnEntry)> = {
            let mut guard = self.connections.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<Uuid> = guard
                .iter()
                .filter(|(_, c)| c.rule_id == rule_id)
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter()
                .filter_map(|id| guard.remove(&id).map(|c| (id, c)))
                .collect()
        };
        for (conn_id, conn) in victims {
            let _ = conn.cancel_tx.send_replace(true);
            drop(conn.write_queue);
            conn.task.abort();
            let _ = conn.task.await;
            self.outbound.try_send_data(ForwardMessage::CloseStream {
                conn_id,
                reason: Some("本地端口监听器已停止".to_string()),
            });
        }
        true
    }
}

/// Controller-side handle to a single active local loopback TCP listener managed by
/// [`PortForwardClient`].
#[derive(Clone)]
pub struct LocalListenerHandle {
    rule_id: String,
    local_addr: SocketAddr,
    inner: Arc<ClientInner>,
}

impl std::fmt::Debug for LocalListenerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalListenerHandle")
            .field("rule_id", &self.rule_id)
            .field("local_addr", &self.local_addr)
            .finish()
    }
}

impl LocalListenerHandle {
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn stats(&self) -> PortForwardStats {
        self.inner
            .rule_stats
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(&self.rule_id)
            .map(|c| c.snapshot(&self.rule_id))
            .unwrap_or_else(|| PortForwardStats {
                rule_id: self.rule_id.clone(),
                active_connections: 0,
                bytes_tx: 0,
                bytes_rx: 0,
            })
    }

    /// Stops this local listener immediately and awaits release of its bound TCP port.
    pub async fn stop(&self) -> bool {
        self.inner.stop_listener_for_rule(&self.rule_id).await
    }
}

/// Controller-side TCP port forwarding client multiplexing rule RPCs and one or more local
/// loopback listeners onto a single `:48191` `Forward` [`BusStream`].
pub struct PortForwardClient {
    inner: Arc<ClientInner>,
}

impl std::fmt::Debug for PortForwardClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PortForwardClient")
            .field("active_listeners", &self.active_listener_count())
            .field("active_connections", &self.active_connection_count())
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl PortForwardClient {
    /// Creates a client with default least-exposure loopback-only bind policy.
    pub fn new(stream: BusStream) -> Result<Self, FoundationError> {
        Self::with_policy(stream, PortForwardPolicy::default())
    }

    /// Creates a client with an explicit [`PortForwardPolicy`].
    pub fn with_policy(
        stream: BusStream,
        policy: PortForwardPolicy,
    ) -> Result<Self, FoundationError> {
        Self::new_internal(stream, policy, None)
    }

    /// Creates a client bound to a session cancellation channel (`cancel_rx`) so revocation
    /// immediately closes every local listener port and active forwarded connection.
    pub fn with_policy_and_cancel(
        stream: BusStream,
        policy: PortForwardPolicy,
        cancel_rx: watch::Receiver<bool>,
    ) -> Result<Self, FoundationError> {
        Self::new_internal(stream, policy, Some(cancel_rx))
    }

    fn new_internal(
        stream: BusStream,
        policy: PortForwardPolicy,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<Self, FoundationError> {
        if stream.kind != BusStreamKind::Forward {
            return Err(FoundationError::Protocol(format!(
                "PortForwardClient 仅支持 Forward 逻辑流，收到 {:?}",
                stream.kind
            )));
        }
        if let Some(ref rx) = cancel_rx {
            if *rx.borrow() {
                return Err(FoundationError::Revoked(
                    "会话已撤销或断开，拒绝启动端口转发客户端".to_string(),
                ));
            }
        }

        let (_kind, bus_tx, bus_rx) = stream.split();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (closed_tx, _closed_rx) = watch::channel(false);
        let (outbound, writer_task) = OutboundBusSender::spawn(bus_tx, shutdown_rx.clone());

        let inner = Arc::new(ClientInner {
            policy,
            outbound,
            shutdown_tx,
            closed_tx,
            rules_rpc_lock: AsyncMutex::new(()),
            rules_waiters: Mutex::new(VecDeque::new()),
            stats_waiters: Mutex::new(HashMap::new()),
            open_waiters: Mutex::new(HashMap::new()),
            connections: Mutex::new(HashMap::new()),
            listeners: Mutex::new(HashMap::new()),
            rule_stats: RwLock::new(HashMap::new()),
            active_total: Arc::new(AtomicUsize::new(0)),
            rejected_total: AtomicU64::new(0),
            last_open_error: Mutex::new(None),
            writer_task: Mutex::new(Some(writer_task)),
            demux_task: Mutex::new(None),
        });

        let demux_inner = Arc::clone(&inner);
        let demux_task = tokio::spawn(async move {
            run_client_demux(demux_inner, bus_rx, shutdown_rx, cancel_rx).await;
        });
        *inner.demux_task.lock().unwrap_or_else(|e| e.into_inner()) = Some(demux_task);

        Ok(Self { inner })
    }

    pub fn policy(&self) -> &PortForwardPolicy {
        &self.inner.policy
    }

    pub fn is_closed(&self) -> bool {
        *self.inner.closed_tx.borrow()
    }

    /// Resolves once the client has closed and all bound local TCP ports and connections have
    /// been completely released.
    pub async fn wait_closed(&self) {
        let mut rx = self.inner.closed_tx.subscribe();
        wait_watch_true(&mut rx).await;
    }

    /// Immediately stops all local listeners and active connections and waits until all TCP
    /// sockets and listening ports are fully released.
    pub async fn shutdown(&self) {
        let _ = self.inner.shutdown_tx.send_replace(true);
        self.wait_closed().await;
    }

    pub fn active_listener_count(&self) -> usize {
        self.inner
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Returns a snapshot of `rule_id -> bound SocketAddr` for all active local listeners.
    pub fn listener_addrs(&self) -> HashMap<String, SocketAddr> {
        self.inner
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(id, entry)| (id.clone(), entry.local_addr))
            .collect()
    }

    pub fn active_connection_count(&self) -> usize {
        self.inner.active_total.load(Ordering::SeqCst)
    }

    pub fn rejected_connection_count(&self) -> u64 {
        self.inner.rejected_total.load(Ordering::SeqCst)
    }

    pub fn last_open_error(&self) -> Option<String> {
        self.inner
            .last_open_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn local_stats(&self, rule_id: &str) -> Option<PortForwardStats> {
        self.inner
            .rule_stats
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(rule_id)
            .map(|c| c.snapshot(rule_id))
    }

    /// Requests the current rules snapshot from the remote [`PortMappingModule`].
    pub async fn list_rules(&self) -> Result<Vec<PortForwardRule>, FoundationError> {
        self.rules_rpc(ForwardMessage::ListRules).await
    }

    /// Validates local bind safety and upserts a forwarding rule on the remote host.
    pub async fn upsert_rule(
        &self,
        mut rule: PortForwardRule,
    ) -> Result<Vec<PortForwardRule>, FoundationError> {
        validate_rule_id(&rule.id)?;
        validate_target_port_policy(rule.remote_port)?;
        let bind_ip = self.inner.policy.validate_local_bind(&rule.local_bind)?;
        let target = normalize_target_host(&rule.remote_host)?;
        rule.id = rule.id.trim().to_string();
        rule.local_bind = bind_ip.to_string();
        rule.remote_host = target.canonical;

        self.rules_rpc(ForwardMessage::UpsertRule { rule }).await
    }

    /// Stops any local listener for `rule_id`, removes its client-side counters, and removes the
    /// rule on the remote host.
    pub async fn remove_rule(
        &self,
        rule_id: impl Into<String>,
    ) -> Result<Vec<PortForwardRule>, FoundationError> {
        let rule_id = rule_id.into();
        validate_rule_id(&rule_id)?;
        let trimmed = rule_id.trim().to_string();
        let _ = self.inner.stop_listener_for_rule(&trimmed).await;
        {
            let mut guard = self
                .inner
                .rule_stats
                .write()
                .unwrap_or_else(|e| e.into_inner());
            guard.remove(&trimmed);
        }
        self.rules_rpc(ForwardMessage::RemoveRule { rule_id: trimmed })
            .await
    }

    /// Queries authoritative live atomic stats from the remote [`PortMappingModule`].
    pub async fn query_stats(
        &self,
        rule_id: impl Into<String>,
    ) -> Result<PortForwardStats, FoundationError> {
        if *self.inner.shutdown_tx.borrow() || self.is_closed() {
            return Err(FoundationError::Revoked("端口转发客户端已关闭".to_string()));
        }
        let rule_id = rule_id.into();
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self
                .inner
                .stats_waiters
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.entry(rule_id.clone()).or_default().push_back(tx);
        }
        let mut shutdown_rx = self.inner.shutdown_tx.subscribe();
        if let Err(err) = self
            .inner
            .outbound
            .send_control(
                ForwardMessage::Stats {
                    rule_id: rule_id.clone(),
                    active_connections: 0,
                    bytes_tx: 0,
                    bytes_rx: 0,
                },
                &mut shutdown_rx,
            )
            .await
        {
            return Err(err);
        }
        tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => Err(FoundationError::Revoked("端口转发流已断开".to_string())),
            res = tokio::time::timeout(self.inner.policy.rpc_timeout, rx) => {
                match res {
                    Ok(Ok(stats)) => Ok(stats),
                    Ok(Err(_)) => Err(FoundationError::Transport("端口转发流已关闭".to_string())),
                    Err(_) => Err(FoundationError::Transport("查询端口转发统计超时".to_string())),
                }
            }
        }
    }

    async fn rules_rpc(
        &self,
        msg: ForwardMessage,
    ) -> Result<Vec<PortForwardRule>, FoundationError> {
        if *self.inner.shutdown_tx.borrow() || self.is_closed() {
            return Err(FoundationError::Revoked("端口转发客户端已关闭".to_string()));
        }
        let _rpc_guard = self.inner.rules_rpc_lock.lock().await;
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self
                .inner
                .rules_waiters
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.push_back(tx);
        }
        let mut shutdown_rx = self.inner.shutdown_tx.subscribe();
        self.inner
            .outbound
            .send_control(msg, &mut shutdown_rx)
            .await?;

        tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => Err(FoundationError::Revoked("端口转发流已断开".to_string())),
            res = tokio::time::timeout(self.inner.policy.rpc_timeout, rx) => {
                match res {
                    Ok(Ok(rules)) => Ok(rules),
                    Ok(Err(_)) => Err(FoundationError::Transport("端口转发流已关闭".to_string())),
                    Err(_) => Err(FoundationError::Transport("端口转发规则请求超时".to_string())),
                }
            }
        }
    }

    /// Binds a local loopback TCP listener for `rule`, registers the rule with the remote host,
    /// and multiplexes accepted TCP connections onto the underlying `Forward` [`BusStream`].
    pub async fn start_listener(
        &self,
        rule: &PortForwardRule,
    ) -> Result<LocalListenerHandle, FoundationError> {
        if *self.inner.shutdown_tx.borrow() || self.is_closed() {
            return Err(FoundationError::Revoked("端口转发客户端已关闭".to_string()));
        }
        validate_rule_id(&rule.id)?;
        validate_target_port_policy(rule.remote_port)?;
        let bind_ip = self.inner.policy.validate_local_bind(&rule.local_bind)?;
        let target = normalize_target_host(&rule.remote_host)?;
        let rule_id = rule.id.trim().to_string();

        // Replace any existing listener for the same rule_id cleanly so its port is released first.
        let _ = self.inner.stop_listener_for_rule(&rule_id).await;

        let listener = TcpListener::bind(SocketAddr::new(bind_ip, rule.local_port))
            .await
            .map_err(|err| {
                FoundationError::Transport(format!(
                    "绑定本地转发端口 {bind_ip}:{} 失败: {err}",
                    rule.local_port
                ))
            })?;
        let local_addr = listener.local_addr()?;

        // Register the rule with the remote host so `OpenStream` finds the caller-owned rule.
        let mut synced_rule = rule.clone();
        synced_rule.id = rule_id.clone();
        synced_rule.local_bind = bind_ip.to_string();
        synced_rule.local_port = local_addr.port();
        synced_rule.remote_host = target.canonical.clone();
        let _ = self.upsert_rule(synced_rule).await?;

        let _ = self.inner.get_or_create_rule_counters(&rule_id);
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let mut global_shutdown_rx = self.inner.shutdown_tx.subscribe();
        let inner_loop = Arc::clone(&self.inner);
        let rule_id_loop = rule_id.clone();
        let target_host = target.canonical;
        let target_port = rule.remote_port;

        let accept_task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    _ = wait_watch_true(&mut global_shutdown_rx) => break,
                    _ = wait_watch_true(&mut stop_rx) => break,
                    res = listener.accept() => res,
                };
                match accepted {
                    Ok((tcp_stream, _peer)) => {
                        let _ = tcp_stream.set_nodelay(true);
                        spawn_client_forwarded_connection(
                            Arc::clone(&inner_loop),
                            rule_id_loop.clone(),
                            target_host.clone(),
                            target_port,
                            tcp_stream,
                        );
                    }
                    Err(err) => {
                        tracing::warn!(%local_addr, error = %err, "LocalForwardListener accept failed");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
            drop(listener);
        });

        // Re-check shutdown race in case shutdown occurred while binding.
        if *self.inner.shutdown_tx.borrow() {
            let _ = stop_tx.send_replace(true);
            accept_task.abort();
            let _ = accept_task.await;
            return Err(FoundationError::Revoked("端口转发客户端已关闭".to_string()));
        }

        {
            let mut guard = self
                .inner
                .listeners
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            guard.insert(
                rule_id.clone(),
                ClientListenerEntry {
                    local_addr,
                    stop_tx,
                    accept_task,
                },
            );
        }

        Ok(LocalListenerHandle {
            rule_id,
            local_addr,
            inner: Arc::clone(&self.inner),
        })
    }

    /// Stops the local listener associated with `rule_id` and waits until its TCP port is freed.
    pub async fn stop_listener(&self, rule_id: &str) -> bool {
        self.inner.stop_listener_for_rule(rule_id).await
    }
}

impl Drop for PortForwardClient {
    fn drop(&mut self) {
        self.inner.begin_shutdown_sync();
        if let Some(demux) = self
            .inner
            .demux_task
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            demux.abort();
        }
    }
}

/// Standalone controller-side loopback TCP listener that binds a local loopback port and
/// multiplexes inbound TCP connections over a `Forward` [`BusStream`] to the remote
/// [`PortMappingModule`].
#[derive(Debug)]
pub struct LocalForwardListener {
    client: PortForwardClient,
    rule_id: String,
    local_addr: SocketAddr,
}

impl LocalForwardListener {
    /// Binds a local loopback listener using [`PortForwardPolicy::default()`] (`127.0.0.1` / `::1`
    /// only).
    pub async fn bind(
        stream: BusStream,
        rule: PortForwardRule,
    ) -> Result<Self, FoundationError> {
        Self::bind_with_policy(stream, rule, PortForwardPolicy::default(), None).await
    }

    /// Binds a local loopback listener with an explicit [`PortForwardPolicy`] and optional session
    /// cancellation receiver (`cancel_rx`).
    pub async fn bind_with_policy(
        stream: BusStream,
        rule: PortForwardRule,
        policy: PortForwardPolicy,
        cancel_rx: Option<watch::Receiver<bool>>,
    ) -> Result<Self, FoundationError> {
        // Validate local bind before taking ownership of stream tasks.
        policy.validate_local_bind(&rule.local_bind)?;
        let client = match cancel_rx {
            Some(rx) => PortForwardClient::with_policy_and_cancel(stream, policy, rx)?,
            None => PortForwardClient::with_policy(stream, policy)?,
        };
        let handle = client.start_listener(&rule).await?;
        Ok(Self {
            rule_id: handle.rule_id().to_string(),
            local_addr: handle.local_addr(),
            client,
        })
    }

    pub fn client(&self) -> &PortForwardClient {
        &self.client
    }

    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn local_stats(&self) -> PortForwardStats {
        self.client
            .local_stats(&self.rule_id)
            .unwrap_or_else(|| PortForwardStats {
                rule_id: self.rule_id.clone(),
                active_connections: 0,
                bytes_tx: 0,
                bytes_rx: 0,
            })
    }

    pub async fn remote_stats(&self) -> Result<PortForwardStats, FoundationError> {
        self.client.query_stats(&self.rule_id).await
    }

    pub fn active_connections(&self) -> usize {
        self.client.active_connection_count()
    }

    pub fn rejected_connections(&self) -> u64 {
        self.client.rejected_connection_count()
    }

    pub fn last_open_error(&self) -> Option<String> {
        self.client.last_open_error()
    }

    pub fn is_closed(&self) -> bool {
        self.client.is_closed()
    }

    pub async fn wait_closed(&self) {
        self.client.wait_closed().await;
    }

    pub async fn shutdown(&self) {
        self.client.shutdown().await;
    }
}

fn spawn_client_forwarded_connection(
    inner: Arc<ClientInner>,
    rule_id: String,
    target_host: String,
    target_port: u16,
    tcp_stream: TcpStream,
) {
    let conn_id = Uuid::new_v4();
    let rule_counters = inner.get_or_create_rule_counters(&rule_id);
    let Some(permit) = ConnectionPermit::try_acquire(
        &inner.active_total,
        inner.policy.max_concurrent_connections,
        &rule_counters,
        inner.policy.max_connections_per_rule,
    ) else {
        inner.record_open_rejection("本地转发并发连接数超过上限".to_string());
        drop(tcp_stream);
        return;
    };

    let (open_tx, open_rx) = oneshot::channel();
    {
        let mut guard = inner.open_waiters.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(conn_id, open_tx);
    }

    let (write_queue, write_rx) = BoundedWriteQueue::new(
        inner.policy.per_conn_write_queue_frames,
        inner.policy.per_conn_write_buffer_bytes,
    );
    let (conn_cancel_tx, conn_cancel_rx) = watch::channel(false);

    let inner_task = Arc::clone(&inner);
    let rule_id_task = rule_id.clone();

    {
        // Hold the connections map lock across spawn+insert so a fast-finishing task can never
        // execute `remove(&conn_id)` before `insert(conn_id, ...)` completes.
        let mut guard = inner.connections.lock().unwrap_or_else(|e| e.into_inner());
        let task = tokio::spawn(async move {
            let _permit = permit;
            run_client_tcp_connection(
                Arc::clone(&inner_task),
                conn_id,
                rule_id_task,
                target_host,
                target_port,
                tcp_stream,
                rule_counters,
                open_rx,
                write_rx,
                conn_cancel_rx,
            )
            .await;

            {
                let mut guard = inner_task
                    .open_waiters
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.remove(&conn_id);
            }
            {
                let mut guard = inner_task
                    .connections
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                guard.remove(&conn_id);
            }
        });
        guard.insert(
            conn_id,
            ClientConnEntry {
                rule_id,
                write_queue: Some(write_queue),
                cancel_tx: conn_cancel_tx,
                task,
            },
        );
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_client_tcp_connection(
    inner: Arc<ClientInner>,
    conn_id: Uuid,
    rule_id: String,
    target_host: String,
    target_port: u16,
    tcp_stream: TcpStream,
    rule_counters: Arc<AtomicRuleCounters>,
    open_rx: oneshot::Receiver<Result<(), String>>,
    mut write_rx: BoundedWriteReceiver,
    mut conn_cancel_rx: watch::Receiver<bool>,
) {
    let mut shutdown_rx = inner.shutdown_tx.subscribe();
    if inner
        .outbound
        .send_control(
            ForwardMessage::OpenStream {
                rule_id,
                conn_id,
                target_host,
                target_port,
            },
            &mut shutdown_rx,
        )
        .await
        .is_err()
    {
        return;
    }

    let open_res = tokio::select! {
        biased;
        _ = wait_watch_true(&mut shutdown_rx) => return,
        _ = wait_watch_true(&mut conn_cancel_rx) => return,
        res = tokio::time::timeout(inner.policy.rpc_timeout, open_rx) => res,
    };

    match open_res {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(reason))) => {
            inner.record_open_rejection(reason);
            drop(tcp_stream);
            return;
        }
        Ok(Err(_)) => {
            inner.record_open_rejection("端口映射流已关闭".to_string());
            drop(tcp_stream);
            return;
        }
        Err(_) => {
            inner.record_open_rejection("等待对端打开转发连接超时".to_string());
            inner.outbound.try_send_data(ForwardMessage::CloseStream {
                conn_id,
                reason: Some("打开转发连接超时".to_string()),
            });
            drop(tcp_stream);
            return;
        }
    }

    let (mut read_half, mut write_half) = tcp_stream.into_split();
    // Only abnormal I/O errors abort the opposite direction; clean EOF propagates directionally
    // via `ForwardMessage::HalfClose` so half-closed protocols drain completely.
    let (error_abort_tx, error_abort_rx) = watch::channel(false);

    let counters_rx = Arc::clone(&rule_counters);
    let mut writer_cancel_rx = conn_cancel_rx.clone();
    let mut writer_shutdown_rx = shutdown_rx.clone();
    let mut writer_err_rx = error_abort_rx.clone();
    let writer_err_tx = error_abort_tx.clone();
    let outbound_writer = inner.outbound.clone();

    let writer_fut = async move {
        loop {
            let maybe_chunk = tokio::select! {
                biased;
                _ = wait_watch_true(&mut writer_shutdown_rx) => break,
                _ = wait_watch_true(&mut writer_cancel_rx) => break,
                _ = wait_watch_true(&mut writer_err_rx) => break,
                chunk = write_rx.recv() => chunk,
            };
            let Some(chunk) = maybe_chunk else {
                let _ = write_half.shutdown().await;
                break;
            };
            let write_res = tokio::select! {
                biased;
                _ = wait_watch_true(&mut writer_shutdown_rx) => break,
                _ = wait_watch_true(&mut writer_cancel_rx) => break,
                _ = wait_watch_true(&mut writer_err_rx) => break,
                res = write_half.write_all(&chunk) => res,
            };
            match write_res {
                Ok(()) => {
                    counters_rx
                        .bytes_rx
                        .fetch_add(chunk.len() as u64, Ordering::SeqCst);
                }
                Err(err) => {
                    let _ = writer_err_tx.send_replace(true);
                    let _ = outbound_writer
                        .send_data(
                            ForwardMessage::CloseStream {
                                conn_id,
                                reason: Some(format!("写入本地 TCP 客户端失败: {err}")),
                            },
                            &mut writer_shutdown_rx,
                        )
                        .await;
                    break;
                }
            }
        }
    };

    let counters_tx = Arc::clone(&rule_counters);
    let mut reader_cancel_rx = conn_cancel_rx.clone();
    let mut reader_shutdown_rx = shutdown_rx.clone();
    let mut reader_err_rx = error_abort_rx;
    let reader_err_tx = error_abort_tx;
    let outbound_reader = inner.outbound.clone();
    let chunk_size = inner.policy.data_chunk_bytes;

    let reader_fut = async move {
        let mut buf = vec![0u8; chunk_size];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = wait_watch_true(&mut reader_shutdown_rx) => break,
                _ = wait_watch_true(&mut reader_cancel_rx) => break,
                _ = wait_watch_true(&mut reader_err_rx) => break,
                res = read_half.read(&mut buf) => res,
            };
            match read_res {
                Ok(0) => {
                    let _ = outbound_reader
                        .send_data(
                            ForwardMessage::HalfClose { conn_id },
                            &mut reader_shutdown_rx,
                        )
                        .await;
                    break;
                }
                Ok(n) => {
                    counters_tx.bytes_tx.fetch_add(n as u64, Ordering::SeqCst);
                    let data_b64 = base64::engine::general_purpose::STANDARD.encode(&buf[..n]);
                    if outbound_reader
                        .send_data(
                            ForwardMessage::Data { conn_id, data_b64 },
                            &mut reader_shutdown_rx,
                        )
                        .await
                        .is_err()
                    {
                        let _ = reader_err_tx.send_replace(true);
                        break;
                    }
                }
                Err(err) => {
                    let _ = reader_err_tx.send_replace(true);
                    let _ = outbound_reader
                        .send_data(
                            ForwardMessage::CloseStream {
                                conn_id,
                                reason: Some(format!("读取本地 TCP 客户端失败: {err}")),
                            },
                            &mut reader_shutdown_rx,
                        )
                        .await;
                    break;
                }
            }
        }
    };

    tokio::join!(writer_fut, reader_fut);
}

async fn wait_optional_watch_true(rx: &mut Option<watch::Receiver<bool>>) {
    match rx {
        Some(inner) => wait_watch_true(inner).await,
        None => std::future::pending::<()>().await,
    }
}

async fn run_client_demux(
    inner: Arc<ClientInner>,
    mut bus_rx: mpsc::Receiver<BusFrame>,
    mut shutdown_rx: watch::Receiver<bool>,
    mut cancel_rx: Option<watch::Receiver<bool>>,
) {
    loop {
        let maybe_frame = tokio::select! {
            biased;
            _ = wait_watch_true(&mut shutdown_rx) => break,
            _ = wait_optional_watch_true(&mut cancel_rx) => break,
            frame = bus_rx.recv() => frame,
        };
        let Some(frame) = maybe_frame else {
            break;
        };
        let BusFrame::Forward(msg) = frame else {
            tracing::warn!("PortForwardClient received non-Forward frame; closing stream");
            break;
        };

        match msg {
            ForwardMessage::RulesSnapshot { rules } => {
                let waiter = {
                    let mut guard = inner
                        .rules_waiters
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    guard.pop_front()
                };
                if let Some(tx) = waiter {
                    let _ = tx.send(rules);
                }
            }
            ForwardMessage::StreamOpened { conn_id, ok, error } => {
                let waiter = {
                    let mut guard = inner
                        .open_waiters
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    guard.remove(&conn_id)
                };
                if let Some(tx) = waiter {
                    if ok {
                        let _ = tx.send(Ok(()));
                    } else {
                        let _ = tx.send(Err(
                            error.unwrap_or_else(|| "对端拒绝建立端口转发连接".to_string())
                        ));
                    }
                }
            }
            ForwardMessage::Data { conn_id, data_b64 } => {
                let decoded =
                    match decode_data_b64(&data_b64, inner.policy.max_inbound_chunk_bytes) {
                        Ok(bytes) => bytes,
                        Err(err) => {
                            abort_client_connection(&inner, conn_id, &err);
                            continue;
                        }
                    };
                if decoded.is_empty() {
                    continue;
                }
                let enqueue_res = {
                    let guard = inner.connections.lock().unwrap_or_else(|e| e.into_inner());
                    let Some(entry) = guard.get(&conn_id) else {
                        continue;
                    };
                    let Some(ref queue) = entry.write_queue else {
                        continue;
                    };
                    queue.try_enqueue(decoded)
                };
                if let Err(EnqueueError::Overflow) = enqueue_res {
                    abort_client_connection(
                        &inner,
                        conn_id,
                        "本地连接写缓冲超限，已关闭以防 OOM",
                    );
                }
            }
            ForwardMessage::HalfClose { conn_id } => {
                let mut guard = inner.connections.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = guard.get_mut(&conn_id) {
                    // Drop write queue so buffered Data drains to local TCP and write_half.shutdown()
                    // sends TCP FIN while keeping the reverse read half open.
                    entry.write_queue.take();
                }
            }
            ForwardMessage::CloseStream { conn_id, .. } => {
                let mut guard = inner.connections.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = guard.get_mut(&conn_id) {
                    entry.write_queue.take();
                    let _ = entry.cancel_tx.send_replace(true);
                }
            }
            ForwardMessage::Stats {
                rule_id,
                active_connections,
                bytes_tx,
                bytes_rx,
            } => {
                let stats = PortForwardStats {
                    rule_id: rule_id.clone(),
                    active_connections,
                    bytes_tx,
                    bytes_rx,
                };
                let waiter = {
                    let mut guard = inner
                        .stats_waiters
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    guard.get_mut(&rule_id).and_then(|q| q.pop_front())
                };
                if let Some(tx) = waiter {
                    let _ = tx.send(stats);
                }
            }
            ForwardMessage::ListRules
            | ForwardMessage::UpsertRule { .. }
            | ForwardMessage::RemoveRule { .. }
            | ForwardMessage::OpenStream { .. } => {}
        }
    }

    inner.teardown_listeners_and_conns_await().await;
}

fn abort_client_connection(inner: &ClientInner, conn_id: Uuid, reason: &str) {
    let removed = {
        let mut guard = inner.connections.lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&conn_id)
    };
    if let Some(entry) = removed {
        let _ = entry.cancel_tx.send_replace(true);
        drop(entry.write_queue);
        entry.task.abort();
        inner.outbound.try_send_data(ForwardMessage::CloseStream {
            conn_id,
            reason: Some(reason.to_string()),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_enforces_loopback_bind_and_target_allowlist() {
        let policy = PortForwardPolicy::default();

        // Loopback local binds allowed.
        assert_eq!(
            policy.validate_local_bind("127.0.0.1").unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            policy.validate_local_bind("::1").unwrap(),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        assert_eq!(
            policy.validate_local_bind("[::1]").unwrap(),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );

        // Non-loopback or malformed local binds MUST be denied by default.
        for bad in [
            "",
            "0.0.0.0",
            "::",
            "192.168.1.10",
            "10.0.0.1",
            "172.16.0.1",
            "127.0.0.2",
            "::ffff:127.0.0.1",
            "localhost",
            "not-an-ip",
        ] {
            assert!(
                policy.validate_local_bind(bad).is_err(),
                "expected local_bind {bad:?} to be rejected by default policy"
            );
        }

        // Loopback targets allowed by default (non-zero port).
        assert!(policy.validate_target("127.0.0.1", 8080).is_ok());
        assert!(policy.validate_target("::1", 8080).is_ok());
        assert!(policy.validate_target("[::1]", 8080).is_ok());
        assert!(policy.validate_target("127.0.0.1", 0).is_err());

        // Arbitrary intranet / metadata / hostnames MUST be denied by default.
        for (host, port) in [
            ("192.168.1.1", 80),
            ("10.0.0.1", 22),
            ("172.16.0.5", 5432),
            ("169.254.169.254", 80),
            ("0.0.0.0", 8080),
            ("::", 8080),
            ("127.0.0.2", 8080),
            ("::ffff:127.0.0.1", 8080),
            ("localhost", 8080),
            ("internal.corp.local", 8080),
            ("8.8.8.8", 53),
        ] {
            assert!(
                policy.validate_target(host, port).is_err(),
                "expected target {host}:{port} to be rejected by default policy"
            );
        }
    }

    #[test]
    fn explicit_allowlist_and_strict_mode_work_as_configured() {
        let policy = PortForwardPolicy::default()
            .with_allowed_target("192.168.1.50", 5432)
            .unwrap();
        assert!(policy.validate_target("192.168.1.50", 5432).is_ok());
        assert!(policy.validate_target("192.168.1.50", 22).is_err());
        assert!(policy.validate_target("127.0.0.1", 8080).is_ok());

        let strict = PortForwardPolicy::strict_allowlist([("127.0.0.1", 9001)]).unwrap();
        assert!(strict.validate_target("127.0.0.1", 9001).is_ok());
        assert!(strict.validate_target("127.0.0.1", 9002).is_err());
        assert!(strict.validate_target("::1", 9001).is_err());
    }

    #[test]
    fn reserved_linkpulse_and_engine_ports_are_always_rejected_before_allowlist_and_loopback() {
        let reserved_ports = [
            0u16, 47984, 47989, 48010, 48100, 48150, 48191, 48192, 48210, 48299,
        ];
        let default_policy = PortForwardPolicy::default();

        for port in reserved_ports {
            // 1. Default loopback policy MUST reject reserved ports on IPv4 & IPv6 loopback.
            assert!(
                default_policy.validate_target("127.0.0.1", port).is_err(),
                "loopback 127.0.0.1:{port} MUST be rejected"
            );
            assert!(
                default_policy.validate_target("::1", port).is_err(),
                "loopback [::1]:{port} MUST be rejected"
            );

            // 2. Explicit allowlist builders MUST reject reserved ports.
            assert!(
                AllowedForwardTarget::new("127.0.0.1", port).is_err(),
                "AllowedForwardTarget::new(127.0.0.1, {port}) MUST fail"
            );
            assert!(
                PortForwardPolicy::default()
                    .with_allowed_target("127.0.0.1", port)
                    .is_err(),
                "with_allowed_target(127.0.0.1, {port}) MUST fail"
            );
            assert!(
                PortForwardPolicy::strict_allowlist([("127.0.0.1", port)]).is_err(),
                "strict_allowlist([(127.0.0.1, {port})]) MUST fail"
            );

            // 3. Even if a caller manually bypasses AllowedForwardTarget::new and injects a
            //    reserved port directly into `allowed_targets`, validate_target and validate_rule
            //    MUST STILL reject it before checking `allowed_targets` or loopback!
            let mut bypassed = PortForwardPolicy::default();
            bypassed.allowed_targets.insert(AllowedForwardTarget {
                host: "127.0.0.1".to_string(),
                port,
            });
            bypassed.allowed_targets.insert(AllowedForwardTarget {
                host: "192.168.1.50".to_string(),
                port,
            });
            assert!(
                bypassed.validate_target("127.0.0.1", port).is_err(),
                "manually allowlisted 127.0.0.1:{port} MUST still be rejected"
            );
            assert!(
                bypassed.validate_target("192.168.1.50", port).is_err(),
                "manually allowlisted 192.168.1.50:{port} MUST still be rejected"
            );

            let rule = PortForwardRule {
                id: format!("r-{port}"),
                name: format!("rule-{port}"),
                local_bind: "127.0.0.1".to_string(),
                local_port: 0,
                remote_host: "127.0.0.1".to_string(),
                remote_port: port,
                enabled: true,
                active_connections: 0,
                bytes_tx: 0,
                bytes_rx: 0,
            };
            assert!(
                bypassed.validate_rule(&rule).is_err(),
                "validate_rule for reserved port {port} MUST fail"
            );
        }

        // Adjacent boundary ports outside reserved ranges remain permitted on loopback.
        for allowed_port in [47983u16, 48011, 48099, 48300] {
            assert!(
                default_policy
                    .validate_target("127.0.0.1", allowed_port)
                    .is_ok(),
                "boundary port {allowed_port} should remain allowed"
            );
        }
    }
}
