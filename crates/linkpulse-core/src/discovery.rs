use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, RwLock,
    },
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use linkpulse_proto::{
    CandidateType, ConnectionCandidate, DeviceOs, RemoteAuthPolicy, VideoCodec,
    DEFAULT_LINKPULSE_HTTPS_PORT, DEFAULT_LINKPULSE_HTTP_PORT, DEFAULT_LINKPULSE_LAN_CTRL_PORT,
};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::watch;

use crate::network::{is_proxy_tun_ipv4, lan_broadcast_ipv4_addrs};

pub const MDNS_SERVICE_TYPE: &str = "_linkpulse._udp.local.";
pub const MDNS_TXT_PROTOCOL_VERSION: u8 = 2;
pub const DEFAULT_UDP_DISCOVERY_PORT: u16 = 48192;

const UDP_BEACON_INTERVAL: Duration = Duration::from_secs(10);
const UDP_PEER_TTL: Duration = Duration::from_secs(45);
const UDP_MAX_PACKET_BYTES: usize = 2048;

/// All TXT keys read from `mdns_sd::ServiceInfo` (v2 spec + v1 legacy fallbacks).
const KNOWN_TXT_KEYS: &[&str] = &[
    "v",
    "id",
    "device_id",
    "name",
    "os",
    "arch",
    "role",
    "hp",
    "host_port",
    "sp",
    "cp",
    "pp",
    "probe_port",
    "ar",
    "allow_remote",
    "vdisp",
    "codecs",
    "fp",
    "mac",
    "pol",
    "ah",
];

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("LAN discovery unavailable on this platform or network: {0}")]
    Unavailable(String),
}

/// Role of this device on the LAN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceRole {
    /// Full desktop node: advertises presence on LAN and accepts incoming sessions when allowed.
    #[default]
    HostAndController,
    /// Pure controller (mobile, Intel/old Mac fallback, or locked-down client): browses LAN only,
    /// never broadcasts mDNS/UDP host beacons and never binds host control ports.
    ControllerOnly,
}

impl DeviceRole {
    pub const fn as_txt_code(self) -> &'static str {
        match self {
            Self::HostAndController => "host",
            Self::ControllerOnly => "controller",
        }
    }

    pub fn from_txt_code(code: &str) -> Option<Self> {
        match code.trim().to_ascii_lowercase().as_str() {
            "host" | "host_and_controller" | "both" => Some(Self::HostAndController),
            "controller" | "controller_only" => Some(Self::ControllerOnly),
            _ => None,
        }
    }

    pub const fn can_host(self) -> bool {
        matches!(self, Self::HostAndController)
    }
}

/// Extended LAN peer metadata decoded from `_linkpulse._udp.local.` TXT records or UDP beacons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredPeer {
    pub protocol_version: u8,
    pub device_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub arch: String,
    pub role: DeviceRole,
    pub ip: IpAddr,
    pub host_port: u16,
    pub https_port: u16,
    pub lan_ctrl_port: u16,
    pub probe_port: Option<u16>,
    pub allow_remote: bool,
    pub virtual_display: bool,
    pub codecs: Vec<VideoCodec>,
    pub host_spki_sha256: Option<String>,
    pub mac_address: Option<String>,
    pub auth_policy: RemoteAuthPolicy,
    pub account_hash: Option<String>,
    pub candidate: ConnectionCandidate,
    pub rtt_ms: Option<u32>,
    pub last_seen: DateTime<Utc>,
}

/// Local announcement payload broadcast over mDNS TXT (`v/id/name/os/arch/role/hp/sp/cp/pp/ar/vdisp/codecs/fp/mac/pol/ah`)
/// and UDP JSON fallback beacons (suppressed automatically when `role == DeviceRole::ControllerOnly`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalMdnsAnnouncement {
    pub protocol_version: u8,
    pub device_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub arch: String,
    pub role: DeviceRole,
    pub local_ip: String,
    pub host_port: u16,
    pub https_port: u16,
    pub lan_ctrl_port: u16,
    pub probe_port: u16,
    pub allow_remote: bool,
    pub virtual_display: bool,
    pub codecs: Vec<VideoCodec>,
    pub host_spki_sha256: Option<String>,
    pub mac_address: Option<String>,
    pub auth_policy: RemoteAuthPolicy,
    pub account_hash: Option<String>,
}

impl LocalMdnsAnnouncement {
    pub fn new(
        device_id: impl Into<String>,
        name: impl Into<String>,
        os: DeviceOs,
        local_ip: impl Into<String>,
    ) -> Self {
        Self {
            protocol_version: MDNS_TXT_PROTOCOL_VERSION,
            device_id: device_id.into(),
            name: name.into(),
            os,
            arch: std::env::consts::ARCH.to_string(),
            role: DeviceRole::HostAndController,
            local_ip: local_ip.into(),
            host_port: DEFAULT_LINKPULSE_HTTP_PORT,
            https_port: DEFAULT_LINKPULSE_HTTPS_PORT,
            lan_ctrl_port: DEFAULT_LINKPULSE_LAN_CTRL_PORT,
            probe_port: DEFAULT_UDP_DISCOVERY_PORT,
            allow_remote: true,
            virtual_display: false,
            codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
            host_spki_sha256: None,
            mac_address: None,
            auth_policy: RemoteAuthPolicy::LanLocalTrust,
            account_hash: None,
        }
    }
}

/// Encodes a [`LocalMdnsAnnouncement`] into the full v2 `_linkpulse._udp.local.` TXT map:
/// `v/id/name/os/arch/role/hp/sp/cp/pp/ar/vdisp/codecs/fp/mac/pol/ah`.
pub fn encode_txt_properties(announcement: &LocalMdnsAnnouncement) -> HashMap<String, String> {
    let mut props = HashMap::with_capacity(17);
    props.insert("v".to_string(), announcement.protocol_version.to_string());
    props.insert("id".to_string(), announcement.device_id.clone());
    props.insert("name".to_string(), announcement.name.clone());
    props.insert("os".to_string(), os_to_txt(announcement.os).to_string());
    props.insert("arch".to_string(), announcement.arch.clone());
    props.insert(
        "role".to_string(),
        announcement.role.as_txt_code().to_string(),
    );
    props.insert("hp".to_string(), announcement.host_port.to_string());
    props.insert("sp".to_string(), announcement.https_port.to_string());
    props.insert("cp".to_string(), announcement.lan_ctrl_port.to_string());
    props.insert("pp".to_string(), announcement.probe_port.to_string());
    props.insert(
        "ar".to_string(),
        if announcement.allow_remote { "1" } else { "0" }.to_string(),
    );
    props.insert(
        "vdisp".to_string(),
        if announcement.virtual_display {
            "1"
        } else {
            "0"
        }
        .to_string(),
    );
    props.insert("codecs".to_string(), encode_codecs(&announcement.codecs));
    props.insert(
        "pol".to_string(),
        announcement.auth_policy.as_txt_code().to_string(),
    );

    if let Some(fp) = announcement
        .host_spki_sha256
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        props.insert("fp".to_string(), fp.to_string());
    }
    if let Some(mac) = announcement
        .mac_address
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        props.insert("mac".to_string(), mac.to_string());
    }
    if let Some(ah) = announcement
        .account_hash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        props.insert("ah".to_string(), ah.to_string());
    }

    props
}

/// Decodes a `_linkpulse._udp.local.` TXT map (supporting both v2 short keys and v1 legacy keys)
/// into a [`DiscoveredPeer`].
pub fn decode_txt_properties(
    props: &HashMap<String, String>,
    ip: IpAddr,
    fallback_port: u16,
) -> Option<DiscoveredPeer> {
    let device_id = get_non_empty(props, "id")
        .or_else(|| get_non_empty(props, "device_id"))?
        .to_string();

    let protocol_version = props
        .get("v")
        .and_then(|v| v.trim().parse::<u8>().ok())
        .unwrap_or(1);

    let name = get_non_empty(props, "name")
        .unwrap_or(&device_id)
        .to_string();
    let os = props
        .get("os")
        .and_then(|v| os_from_txt(v))
        .unwrap_or(DeviceOs::Windows);
    let arch = get_non_empty(props, "arch")
        .unwrap_or("unknown")
        .to_string();
    let role = props
        .get("role")
        .and_then(|v| DeviceRole::from_txt_code(v))
        .unwrap_or(DeviceRole::HostAndController);

    let host_port = props
        .get("hp")
        .or_else(|| props.get("host_port"))
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or_else(|| {
            if fallback_port > 0 {
                fallback_port
            } else {
                DEFAULT_LINKPULSE_HTTP_PORT
            }
        });
    let https_port = props
        .get("sp")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or_else(|| host_port.saturating_sub(5));
    let lan_ctrl_port = props
        .get("cp")
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_LINKPULSE_LAN_CTRL_PORT);
    let probe_port = props
        .get("pp")
        .or_else(|| props.get("probe_port"))
        .and_then(|v| v.trim().parse::<u16>().ok())
        .filter(|&p| p > 0);
    let allow_remote = props
        .get("ar")
        .or_else(|| props.get("allow_remote"))
        .map(|v| parse_bool_flag(v))
        .unwrap_or(true);
    let virtual_display = props
        .get("vdisp")
        .map(|v| parse_bool_flag(v))
        .unwrap_or(false);
    let codecs = props
        .get("codecs")
        .map(|v| decode_codecs(v))
        .filter(|list| !list.is_empty())
        .unwrap_or_else(|| vec![VideoCodec::Hevc, VideoCodec::H264]);
    let host_spki_sha256 = get_non_empty(props, "fp").map(ToOwned::to_owned);
    let mac_address = get_non_empty(props, "mac").map(|m| m.to_ascii_uppercase());
    let auth_policy = props
        .get("pol")
        .and_then(|v| RemoteAuthPolicy::from_txt_code(v))
        .unwrap_or(RemoteAuthPolicy::LanLocalTrust);
    let account_hash = get_non_empty(props, "ah").map(ToOwned::to_owned);

    let candidate = build_lan_candidate(ip, host_port);

    Some(DiscoveredPeer {
        protocol_version,
        device_id,
        name,
        os,
        arch,
        role,
        ip,
        host_port,
        https_port,
        lan_ctrl_port,
        probe_port,
        allow_remote,
        virtual_display,
        codecs,
        host_spki_sha256,
        mac_address,
        auth_policy,
        account_hash,
        candidate,
        rtt_ms: None,
        last_seen: Utc::now(),
    })
}

/// Platform-extensible LAN discovery browser backend trait.
///
/// - Desktop default: [`MdnsSdBackend`] (`mdns-sd`)
/// - Future mobile bridges: iOS `NWBrowser`, Android `NsdManager`
/// - Tests / FFI harness: [`InMemoryDiscoveryBackend`]
pub trait LanBrowserBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;

    /// Publishes or updates this device's announcement.
    ///
    /// When `announcement.role == DeviceRole::ControllerOnly`, implementations MUST NOT advertise
    /// and must withdraw any previously registered service.
    fn update_announcement(&self, announcement: &LocalMdnsAnnouncement)
        -> Result<(), DiscoveryError>;

    /// Unregisters any local advertisement while keeping peer browsing active.
    fn withdraw_announcement(&self) -> Result<(), DiscoveryError>;

    /// Returns a snapshot of currently discovered remote peers keyed by `device_id`.
    fn peers(&self) -> HashMap<String, DiscoveredPeer>;

    /// Subscribes to peer-table change sequence ticks.
    fn subscribe_changes(&self) -> watch::Receiver<u64>;

    /// Gracefully stops the backend.
    fn shutdown(&self);
}

/// Default desktop mDNS-SD backend (`_linkpulse._udp.local.`).
pub struct MdnsSdBackend {
    daemon: ServiceDaemon,
    registered_fullname: RwLock<Option<String>>,
    peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
    change_tx: Arc<watch::Sender<u64>>,
    change_rx: watch::Receiver<u64>,
    stopped: AtomicBool,
}

impl MdnsSdBackend {
    pub fn start(
        local_device_id: String,
        initial_announcement: Option<&LocalMdnsAnnouncement>,
    ) -> Result<Self, DiscoveryError> {
        let (change_tx, change_rx) = watch::channel(0u64);
        Self::start_with_notifier(
            local_device_id,
            initial_announcement,
            Arc::new(change_tx),
            change_rx,
        )
    }

    fn start_with_notifier(
        local_device_id: String,
        initial_announcement: Option<&LocalMdnsAnnouncement>,
        change_tx: Arc<watch::Sender<u64>>,
        change_rx: watch::Receiver<u64>,
    ) -> Result<Self, DiscoveryError> {
        let daemon =
            ServiceDaemon::new().map_err(|err| DiscoveryError::Unavailable(err.to_string()))?;

        let peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>> =
            Arc::new(RwLock::new(HashMap::new()));

        let browse_rx = daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|err| DiscoveryError::Unavailable(err.to_string()))?;

        let peers_bg = Arc::clone(&peers);
        let notify_bg = Arc::clone(&change_tx);
        std::thread::Builder::new()
            .name("linkpulse-mdns-browser".to_string())
            .spawn(move || {
                let mut fullname_to_device: HashMap<String, String> = HashMap::new();
                while let Ok(event) = browse_rx.recv() {
                    match event {
                        ServiceEvent::ServiceResolved(info) => {
                            let Some(ip) = pick_preferred_ip(info.get_addresses()) else {
                                continue;
                            };

                            let mut props = HashMap::new();
                            for &key in KNOWN_TXT_KEYS {
                                if let Some(val) = info.get_property_val_str(key) {
                                    props.insert(key.to_string(), val.to_string());
                                }
                            }

                            let Some(peer) = decode_txt_properties(&props, ip, info.get_port())
                            else {
                                continue;
                            };

                            if peer.device_id == local_device_id || !peer.role.can_host() {
                                continue;
                            }

                            let device_id = peer.device_id.clone();
                            fullname_to_device
                                .insert(info.get_fullname().to_string(), device_id.clone());
                            if let Ok(mut map) = peers_bg.write() {
                                map.insert(device_id, peer);
                            }
                            notify_bg.send_modify(|seq| *seq = seq.wrapping_add(1));
                        }
                        ServiceEvent::ServiceRemoved(_ty, fullname) => {
                            if let Some(device_id) = fullname_to_device.remove(&fullname) {
                                if let Ok(mut map) = peers_bg.write() {
                                    map.remove(&device_id);
                                }
                                notify_bg.send_modify(|seq| *seq = seq.wrapping_add(1));
                            }
                        }
                        ServiceEvent::SearchStopped(_) => break,
                        _ => {}
                    }
                }
            })
            .map_err(|err| DiscoveryError::Unavailable(err.to_string()))?;

        let backend = Self {
            daemon,
            registered_fullname: RwLock::new(None),
            peers,
            change_tx,
            change_rx,
            stopped: AtomicBool::new(false),
        };

        if let Some(ann) = initial_announcement {
            backend.update_announcement(ann)?;
        }
        Ok(backend)
    }
}

impl LanBrowserBackend for MdnsSdBackend {
    fn backend_name(&self) -> &'static str {
        "mdns-sd"
    }

    fn update_announcement(
        &self,
        announcement: &LocalMdnsAnnouncement,
    ) -> Result<(), DiscoveryError> {
        if !announcement.role.can_host() {
            return self.withdraw_announcement();
        }

        let ip: IpAddr = announcement
            .local_ip
            .parse()
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

        let instance_name = sanitize_mdns_label(&announcement.device_id);
        let host_name = format!("{instance_name}.local.");
        let props = encode_txt_properties(announcement);

        let service_info = ServiceInfo::new(
            MDNS_SERVICE_TYPE,
            &instance_name,
            &host_name,
            ip,
            announcement.host_port,
            props,
        )
        .map_err(|err| DiscoveryError::Unavailable(err.to_string()))?;

        let fullname = service_info.get_fullname().to_string();
        self.daemon
            .register(service_info)
            .map_err(|err| DiscoveryError::Unavailable(err.to_string()))?;

        if let Ok(mut guard) = self.registered_fullname.write() {
            *guard = Some(fullname);
        }
        Ok(())
    }

    fn withdraw_announcement(&self) -> Result<(), DiscoveryError> {
        let existing = self
            .registered_fullname
            .write()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(fullname) = existing {
            let _ = self.daemon.unregister(&fullname);
        }
        Ok(())
    }

    fn peers(&self) -> HashMap<String, DiscoveredPeer> {
        self.peers
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn subscribe_changes(&self) -> watch::Receiver<u64> {
        let _ = &self.change_tx;
        self.change_rx.clone()
    }

    fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.withdraw_announcement();
        let _ = self.daemon.shutdown();
    }
}

impl Drop for MdnsSdBackend {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Deterministic in-memory [`LanBrowserBackend`] for unit/E2E tests and external native bridges.
pub struct InMemoryDiscoveryBackend {
    peers: RwLock<HashMap<String, DiscoveredPeer>>,
    last_announcement: RwLock<Option<LocalMdnsAnnouncement>>,
    change_tx: watch::Sender<u64>,
    change_rx: watch::Receiver<u64>,
}

impl Default for InMemoryDiscoveryBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryDiscoveryBackend {
    pub fn new() -> Self {
        let (change_tx, change_rx) = watch::channel(0u64);
        Self {
            peers: RwLock::new(HashMap::new()),
            last_announcement: RwLock::new(None),
            change_tx,
            change_rx,
        }
    }

    pub fn upsert_peer(&self, peer: DiscoveredPeer) {
        if let Ok(mut map) = self.peers.write() {
            map.insert(peer.device_id.clone(), peer);
        }
        self.change_tx.send_modify(|seq| *seq = seq.wrapping_add(1));
    }

    pub fn remove_peer(&self, device_id: &str) {
        if let Ok(mut map) = self.peers.write() {
            map.remove(device_id);
        }
        self.change_tx.send_modify(|seq| *seq = seq.wrapping_add(1));
    }

    pub fn last_announcement(&self) -> Option<LocalMdnsAnnouncement> {
        self.last_announcement
            .read()
            .ok()
            .and_then(|g| g.clone())
    }
}

impl LanBrowserBackend for InMemoryDiscoveryBackend {
    fn backend_name(&self) -> &'static str {
        "in-memory"
    }

    fn update_announcement(
        &self,
        announcement: &LocalMdnsAnnouncement,
    ) -> Result<(), DiscoveryError> {
        if !announcement.role.can_host() {
            return self.withdraw_announcement();
        }
        if let Ok(mut guard) = self.last_announcement.write() {
            *guard = Some(announcement.clone());
        }
        Ok(())
    }

    fn withdraw_announcement(&self) -> Result<(), DiscoveryError> {
        if let Ok(mut guard) = self.last_announcement.write() {
            *guard = None;
        }
        Ok(())
    }

    fn peers(&self) -> HashMap<String, DiscoveredPeer> {
        self.peers
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.change_rx.clone()
    }

    fn shutdown(&self) {
        let _ = self.withdraw_announcement();
    }
}

/// JSON wire protocol for the lightweight UDP broadcast LAN discovery fallback (port `48192`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UdpDiscoveryPacket {
    /// Sent by any node (including `ControllerOnly`) to solicit immediate unicast `Beacon` replies.
    Discover {
        protocol_version: u8,
        sender_device_id: String,
    },
    /// Advertised by `HostAndController` nodes periodically and in response to `Discover`.
    Beacon {
        protocol_version: u8,
        device_id: String,
        name: String,
        os: DeviceOs,
        arch: String,
        role: DeviceRole,
        host_port: u16,
        https_port: u16,
        lan_ctrl_port: u16,
        probe_port: u16,
        allow_remote: bool,
        virtual_display: bool,
        codecs: Vec<VideoCodec>,
        #[serde(default)]
        host_spki_sha256: Option<String>,
        #[serde(default)]
        mac_address: Option<String>,
        #[serde(default)]
        auth_policy: RemoteAuthPolicy,
        #[serde(default)]
        account_hash: Option<String>,
    },
    /// Sent on graceful shutdown so LAN peers immediately mark this host offline.
    Goodbye {
        protocol_version: u8,
        device_id: String,
    },
}

impl UdpDiscoveryPacket {
    pub fn beacon_from_announcement(ann: &LocalMdnsAnnouncement) -> Self {
        Self::Beacon {
            protocol_version: ann.protocol_version,
            device_id: ann.device_id.clone(),
            name: ann.name.clone(),
            os: ann.os,
            arch: ann.arch.clone(),
            role: ann.role,
            host_port: ann.host_port,
            https_port: ann.https_port,
            lan_ctrl_port: ann.lan_ctrl_port,
            probe_port: ann.probe_port,
            allow_remote: ann.allow_remote,
            virtual_display: ann.virtual_display,
            codecs: ann.codecs.clone(),
            host_spki_sha256: ann.host_spki_sha256.clone(),
            mac_address: ann.mac_address.clone(),
            auth_policy: ann.auth_policy,
            account_hash: ann.account_hash.clone(),
        }
    }
}

/// Lightweight LAN UDP broadcast discovery fallback (default port `48192`) for routers/VLANs
/// that block mDNS multicast (`224.0.0.251:5353`).
pub struct UdpBroadcastDiscovery {
    local_addr: SocketAddr,
    target_port: u16,
    explicit_targets: Option<Vec<SocketAddr>>,
    socket: Arc<UdpSocket>,
    announcement: Arc<RwLock<LocalMdnsAnnouncement>>,
    peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
    /// Protected (trusted / active same-account) hosts keyed by `device_id -> pinned_spki_sha256`.
    /// Prevents unauthenticated UDP `Beacon`/`Goodbye` packets from hijacking or evicting them.
    protected_hosts: Arc<RwLock<HashMap<String, Option<String>>>>,
    change_tx: Arc<watch::Sender<u64>>,
    change_rx: watch::Receiver<u64>,
    stopped: Arc<AtomicBool>,
}

impl UdpBroadcastDiscovery {
    /// Starts UDP broadcast discovery on `port` (default `48192`), falling back to an ephemeral
    /// port if `port` is already occupied on this host so dual-instance testing still probes cleanly.
    pub fn start(
        port: u16,
        announcement: LocalMdnsAnnouncement,
    ) -> Result<Self, DiscoveryError> {
        let (change_tx, change_rx) = watch::channel(0u64);
        Self::start_with_notifier(port, announcement, Arc::new(change_tx), change_rx)
    }

    fn start_with_notifier(
        port: u16,
        announcement: LocalMdnsAnnouncement,
        change_tx: Arc<watch::Sender<u64>>,
        change_rx: watch::Receiver<u64>,
    ) -> Result<Self, DiscoveryError> {
        let target_port = if port == 0 {
            DEFAULT_UDP_DISCOVERY_PORT
        } else {
            port
        };
        // Security & role isolation: ControllerOnly must NEVER bind the fixed host discovery/RTT
        // port (`48192`); it uses an ephemeral probe socket to send `Discover` and receive unicast
        // `Beacon` responses only.
        let socket = if !announcement.role.can_host() {
            UdpSocket::bind("0.0.0.0:0")
                .map_err(|e| DiscoveryError::Unavailable(e.to_string()))?
        } else {
            match UdpSocket::bind(("0.0.0.0", port)) {
                Ok(sock) => sock,
                Err(err) if port != 0 => {
                    tracing::debug!(
                        port,
                        error = %err,
                        "UDP discovery port busy; falling back to ephemeral probe socket"
                    );
                    UdpSocket::bind("0.0.0.0:0")
                        .map_err(|e| DiscoveryError::Unavailable(e.to_string()))?
                }
                Err(err) => return Err(DiscoveryError::Unavailable(err.to_string())),
            }
        };
        Self::spawn_with_socket(socket, target_port, None, announcement, change_tx, change_rx)
    }

    /// Starts UDP discovery bound to a specific address with explicit probe/beacon destinations
    /// (ideal for deterministic loopback unit tests without broadcasting onto the real LAN).
    pub fn start_bound(
        bind_addr: SocketAddr,
        broadcast_targets: Vec<SocketAddr>,
        announcement: LocalMdnsAnnouncement,
    ) -> Result<Self, DiscoveryError> {
        let (change_tx, change_rx) = watch::channel(0u64);
        let socket = UdpSocket::bind(bind_addr)
            .map_err(|err| DiscoveryError::Unavailable(err.to_string()))?;
        let target_port = broadcast_targets
            .first()
            .map(|a| a.port())
            .unwrap_or(DEFAULT_UDP_DISCOVERY_PORT);
        Self::spawn_with_socket(
            socket,
            target_port,
            Some(broadcast_targets),
            announcement,
            Arc::new(change_tx),
            change_rx,
        )
    }

    fn spawn_with_socket(
        socket: UdpSocket,
        target_port: u16,
        explicit_targets: Option<Vec<SocketAddr>>,
        mut announcement: LocalMdnsAnnouncement,
        change_tx: Arc<watch::Sender<u64>>,
        change_rx: watch::Receiver<u64>,
    ) -> Result<Self, DiscoveryError> {
        let _ = socket.set_broadcast(true);
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .map_err(|err| DiscoveryError::Unavailable(err.to_string()))?;

        let local_addr = socket
            .local_addr()
            .map_err(|err| DiscoveryError::Unavailable(err.to_string()))?;

        // Advertise the exact multiplexed UDP socket port for HostAndController and `0` for
        // ControllerOnly so RTT probes target this shared socket without binding a second port.
        announcement.probe_port = if announcement.role.can_host() {
            local_addr.port()
        } else {
            0
        };

        let socket = Arc::new(socket);
        let announcement = Arc::new(RwLock::new(announcement));
        let peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let protected_hosts: Arc<RwLock<HashMap<String, Option<String>>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let stopped = Arc::new(AtomicBool::new(false));

        let sock_bg = Arc::clone(&socket);
        let ann_bg = Arc::clone(&announcement);
        let peers_bg = Arc::clone(&peers);
        let protected_bg = Arc::clone(&protected_hosts);
        let notify_bg = Arc::clone(&change_tx);
        let stopped_bg = Arc::clone(&stopped);
        let explicit_targets_bg = explicit_targets.clone();

        std::thread::Builder::new()
            .name("linkpulse-udp-discovery".to_string())
            .spawn(move || {
                let mut buf = [0u8; UDP_MAX_PACKET_BYTES];
                let mut seen_at: HashMap<String, Instant> = HashMap::new();
                let mut last_tick: Option<Instant> = None;

                while !stopped_bg.load(Ordering::Relaxed) {
                    if last_tick.map_or(true, |t| t.elapsed() >= UDP_BEACON_INTERVAL) {
                        last_tick = Some(Instant::now());
                        send_udp_discovery_round(
                            &sock_bg,
                            &ann_bg,
                            target_port,
                            explicit_targets_bg.as_deref(),
                        );

                        // Prune expired UDP peers.
                        let now = Instant::now();
                        let expired: Vec<String> = seen_at
                            .iter()
                            .filter(|(_, ts)| now.duration_since(**ts) > UDP_PEER_TTL)
                            .map(|(id, _)| id.clone())
                            .collect();
                        if !expired.is_empty() {
                            for id in &expired {
                                seen_at.remove(id);
                            }
                            if let Ok(mut map) = peers_bg.write() {
                                for id in &expired {
                                    map.remove(id);
                                }
                            }
                            notify_bg.send_modify(|seq| *seq = seq.wrapping_add(1));
                        }
                    }

                    match sock_bg.recv_from(&mut buf) {
                        Ok((len, peer_addr)) => {
                            // Multiplex lightweight 16-byte LPNG->LPON RTT echo on the same :48192
                            // UDP socket (strictly gated by DeviceRole::can_host()).
                            if let Some(pong) = crate::rtt::build_rtt_pong_reply(&buf[..len]) {
                                let can_host = ann_bg
                                    .read()
                                    .map(|g| g.role.can_host())
                                    .unwrap_or_else(|e| e.into_inner().role.can_host());
                                if can_host {
                                    let _ = sock_bg.send_to(&pong, peer_addr);
                                }
                                continue;
                            }

                            let Ok(packet) =
                                serde_json::from_slice::<UdpDiscoveryPacket>(&buf[..len])
                            else {
                                continue;
                            };

                            let local_ann = match ann_bg.read() {
                                Ok(g) => g.clone(),
                                Err(e) => e.into_inner().clone(),
                            };

                            match packet {
                                UdpDiscoveryPacket::Discover {
                                    sender_device_id, ..
                                } => {
                                    if sender_device_id != local_ann.device_id
                                        && local_ann.role.can_host()
                                    {
                                        let beacon =
                                            UdpDiscoveryPacket::beacon_from_announcement(&local_ann);
                                        if let Ok(bytes) = serde_json::to_vec(&beacon) {
                                            let _ = sock_bg.send_to(&bytes, peer_addr);
                                        }
                                    }
                                }
                                UdpDiscoveryPacket::Beacon {
                                    protocol_version,
                                    device_id,
                                    name,
                                    os,
                                    arch,
                                    role,
                                    host_port,
                                    https_port,
                                    lan_ctrl_port,
                                    probe_port,
                                    allow_remote,
                                    virtual_display,
                                    codecs,
                                    host_spki_sha256,
                                    mac_address,
                                    auth_policy,
                                    account_hash,
                                } => {
                                    if device_id == local_ann.device_id || !role.can_host() {
                                        continue;
                                    }
                                    let peer_ip = peer_addr.ip();
                                    if let IpAddr::V4(v4) = peer_ip {
                                        if is_proxy_tun_ipv4(v4) {
                                            continue;
                                        }
                                    }
                                    let resolved_http = if host_port > 0 {
                                        host_port
                                    } else {
                                        DEFAULT_LINKPULSE_HTTP_PORT
                                    };
                                    let resolved_https = if https_port > 0 {
                                        https_port
                                    } else {
                                        resolved_http.saturating_sub(5)
                                    };
                                    let resolved_ctrl = if lan_ctrl_port > 0 {
                                        lan_ctrl_port
                                    } else {
                                        DEFAULT_LINKPULSE_LAN_CTRL_PORT
                                    };
                                    let incoming_spki =
                                        host_spki_sha256.filter(|s| !s.trim().is_empty());

                                    // Security invariant (P0-6): protect trusted/pinned hosts against
                                    // unauthenticated UDP Beacon spoofing or SPKI downgrade/overwrite.
                                    let protected_spki = protected_bg
                                        .read()
                                        .ok()
                                        .and_then(|map| map.get(&device_id).cloned());
                                    if let Some(pinned_opt) = protected_spki.as_ref() {
                                        if let Some(pinned) = pinned_opt.as_deref() {
                                            if incoming_spki.as_deref() != Some(pinned) {
                                                tracing::warn!(
                                                    %device_id,
                                                    %peer_ip,
                                                    "Ignoring unauthenticated UDP Beacon with mismatched/missing SPKI for protected host"
                                                );
                                                continue;
                                            }
                                        }
                                    }

                                    let conflict_with_existing = peers_bg
                                        .read()
                                        .ok()
                                        .and_then(|map| {
                                            map.get(&device_id).map(|existing| {
                                                if let Some(existing_spki) =
                                                    existing.host_spki_sha256.as_deref()
                                                {
                                                    if incoming_spki.as_deref()
                                                        != Some(existing_spki)
                                                    {
                                                        return true;
                                                    }
                                                }
                                                if protected_spki.is_some()
                                                    && existing.ip != peer_ip
                                                    && incoming_spki.is_none()
                                                {
                                                    return true;
                                                }
                                                false
                                            })
                                        })
                                        .unwrap_or(false);
                                    if conflict_with_existing {
                                        tracing::warn!(
                                            %device_id,
                                            %peer_ip,
                                            "Ignoring conflicting unauthenticated UDP Beacon for active host"
                                        );
                                        continue;
                                    }

                                    let peer = DiscoveredPeer {
                                        protocol_version,
                                        device_id: device_id.clone(),
                                        name: if name.trim().is_empty() {
                                            device_id.clone()
                                        } else {
                                            name
                                        },
                                        os,
                                        arch: if arch.trim().is_empty() {
                                            "unknown".to_string()
                                        } else {
                                            arch
                                        },
                                        role,
                                        ip: peer_ip,
                                        host_port: resolved_http,
                                        https_port: resolved_https,
                                        lan_ctrl_port: resolved_ctrl,
                                        probe_port: (probe_port > 0).then_some(probe_port),
                                        allow_remote,
                                        virtual_display,
                                        codecs: if codecs.is_empty() {
                                            vec![VideoCodec::Hevc, VideoCodec::H264]
                                        } else {
                                            codecs
                                        },
                                        host_spki_sha256: incoming_spki,
                                        mac_address: mac_address
                                            .filter(|s| !s.trim().is_empty())
                                            .map(|m| m.to_ascii_uppercase()),
                                        auth_policy,
                                        account_hash: account_hash.filter(|s| !s.trim().is_empty()),
                                        candidate: build_lan_candidate(peer_ip, resolved_http),
                                        rtt_ms: None,
                                        last_seen: Utc::now(),
                                    };

                                    seen_at.insert(device_id.clone(), Instant::now());
                                    if let Ok(mut map) = peers_bg.write() {
                                        map.insert(device_id, peer);
                                    }
                                    notify_bg.send_modify(|seq| *seq = seq.wrapping_add(1));
                                }
                                UdpDiscoveryPacket::Goodbye { device_id, .. } => {
                                    // Security invariant (P0-6): never evict active trusted/same-account
                                    // hosts via unauthenticated UDP Goodbye packets, and for all other
                                    // peers require source IP match before removal.
                                    let is_protected = protected_bg
                                        .read()
                                        .ok()
                                        .is_some_and(|map| map.contains_key(&device_id));
                                    if is_protected {
                                        tracing::debug!(
                                            %device_id,
                                            peer_ip = %peer_addr.ip(),
                                            "Ignoring unauthenticated UDP Goodbye for protected host"
                                        );
                                        continue;
                                    }
                                    let ip_matches = peers_bg
                                        .read()
                                        .ok()
                                        .and_then(|map| map.get(&device_id).map(|p| p.ip))
                                        .is_some_and(|existing_ip| existing_ip == peer_addr.ip());
                                    if !ip_matches {
                                        tracing::debug!(
                                            %device_id,
                                            peer_ip = %peer_addr.ip(),
                                            "Ignoring UDP Goodbye from non-matching source IP"
                                        );
                                        continue;
                                    }
                                    seen_at.remove(&device_id);
                                    let removed = peers_bg
                                        .write()
                                        .ok()
                                        .and_then(|mut map| map.remove(&device_id))
                                        .is_some();
                                    if removed {
                                        notify_bg.send_modify(|seq| *seq = seq.wrapping_add(1));
                                    }
                                }
                            }
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) => {}
                        Err(err) => {
                            if !stopped_bg.load(Ordering::Relaxed) {
                                tracing::debug!(error = %err, "UDP discovery recv error");
                                std::thread::sleep(Duration::from_millis(50));
                            }
                        }
                    }
                }
            })
            .map_err(|err| DiscoveryError::Unavailable(err.to_string()))?;

        Ok(Self {
            local_addr,
            target_port,
            explicit_targets,
            socket,
            announcement,
            peers,
            protected_hosts,
            change_tx,
            change_rx,
            stopped,
        })
    }

    /// Updates the set of protected (trusted / active same-account) hosts whose pinned SPKIs
    /// and online presence must not be overwritten or evicted by unauthenticated UDP packets.
    pub fn set_protected_hosts(&self, hosts: HashMap<String, Option<String>>) {
        if let Ok(mut guard) = self.protected_hosts.write() {
            *guard = hosts;
        }
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn update_announcement(&self, announcement: &LocalMdnsAnnouncement) {
        let mut adjusted = announcement.clone();
        adjusted.probe_port = if adjusted.role.can_host() {
            self.local_addr.port()
        } else {
            0
        };
        if let Ok(mut guard) = self.announcement.write() {
            *guard = adjusted;
        }
        self.trigger_probe();
    }

    /// Immediately emits a `Discover` probe (and a `Beacon` when `role == HostAndController`).
    pub fn trigger_probe(&self) {
        send_udp_discovery_round(
            &self.socket,
            &self.announcement,
            self.target_port,
            self.explicit_targets.as_deref(),
        );
    }

    pub fn peers(&self) -> HashMap<String, DiscoveredPeer> {
        self.peers
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        let _ = &self.change_tx;
        self.change_rx.clone()
    }

    pub fn shutdown(&self) {
        if self.stopped.swap(true, Ordering::SeqCst) {
            return;
        }
        let ann = match self.announcement.read() {
            Ok(g) => g.clone(),
            Err(e) => e.into_inner().clone(),
        };
        if ann.role.can_host() {
            let targets: Vec<SocketAddr> = match self.explicit_targets.as_deref() {
                Some(list) => list.to_vec(),
                None => lan_broadcast_ipv4_addrs()
                    .into_iter()
                    .map(|ip| SocketAddr::from((ip, self.target_port)))
                    .collect(),
            };
            let bye = UdpDiscoveryPacket::Goodbye {
                protocol_version: ann.protocol_version,
                device_id: ann.device_id,
            };
            if let Ok(bytes) = serde_json::to_vec(&bye) {
                for target in &targets {
                    let _ = self.socket.send_to(&bytes, target);
                }
            }
        }
    }
}

impl Drop for UdpBroadcastDiscovery {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn send_udp_discovery_round(
    socket: &UdpSocket,
    announcement: &RwLock<LocalMdnsAnnouncement>,
    target_port: u16,
    explicit_targets: Option<&[SocketAddr]>,
) {
    let ann = match announcement.read() {
        Ok(g) => g.clone(),
        Err(e) => e.into_inner().clone(),
    };

    let targets: Vec<SocketAddr> = match explicit_targets {
        Some(list) => list.to_vec(),
        None => lan_broadcast_ipv4_addrs()
            .into_iter()
            .map(|ip| SocketAddr::from((ip, target_port)))
            .collect(),
    };

    let discover = UdpDiscoveryPacket::Discover {
        protocol_version: ann.protocol_version,
        sender_device_id: ann.device_id.clone(),
    };
    if let Ok(bytes) = serde_json::to_vec(&discover) {
        for target in &targets {
            let _ = socket.send_to(&bytes, target);
        }
    }

    if ann.role.can_host() {
        let beacon = UdpDiscoveryPacket::beacon_from_announcement(&ann);
        if let Ok(bytes) = serde_json::to_vec(&beacon) {
            for target in &targets {
                let _ = socket.send_to(&bytes, target);
            }
        }
    }
}

/// Unified LAN discovery coordinator combining a pluggable [`LanBrowserBackend`] (default
/// [`MdnsSdBackend`]) and the lightweight UDP broadcast fallback (`48192`).
pub struct LanDiscovery {
    backend: Option<Arc<dyn LanBrowserBackend>>,
    udp_fallback: Option<Arc<UdpBroadcastDiscovery>>,
    change_rx: watch::Receiver<u64>,
    forwarder_tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl LanDiscovery {
    pub fn service_type() -> &'static str {
        MDNS_SERVICE_TYPE
    }

    /// Starts LAN discovery with default [`MdnsSdBackend`] + UDP broadcast fallback (`48192`).
    pub fn start(announcement: LocalMdnsAnnouncement) -> Result<Self, DiscoveryError> {
        Self::start_with_options(announcement, true, true, DEFAULT_UDP_DISCOVERY_PORT)
    }

    /// Starts LAN discovery with explicit toggles for mDNS and UDP broadcast fallback.
    pub fn start_with_options(
        mut announcement: LocalMdnsAnnouncement,
        enable_mdns: bool,
        enable_udp_fallback: bool,
        udp_port: u16,
    ) -> Result<Self, DiscoveryError> {
        let (change_tx, change_rx) = watch::channel(0u64);
        let shared_tx = Arc::new(change_tx);

        let mut last_err: Option<DiscoveryError> = None;

        // Start UDP discovery FIRST so the exact bound multiplexed RTT/discovery port (`48192` or
        // ephemeral fallback on multi-instance hosts) is known before mDNS registers TXT `pp`.
        let udp_fallback = if enable_udp_fallback {
            match UdpBroadcastDiscovery::start_with_notifier(
                udp_port,
                announcement.clone(),
                Arc::clone(&shared_tx),
                change_rx.clone(),
            ) {
                Ok(udp) => {
                    announcement.probe_port = if announcement.role.can_host() {
                        udp.local_addr().port()
                    } else {
                        0
                    };
                    Some(Arc::new(udp))
                }
                Err(err) => {
                    tracing::warn!(error = %err, "UDP broadcast discovery fallback unavailable");
                    last_err = Some(err);
                    None
                }
            }
        } else {
            if !announcement.role.can_host() {
                announcement.probe_port = 0;
            }
            None
        };

        let backend: Option<Arc<dyn LanBrowserBackend>> = if enable_mdns {
            let initial = if announcement.role.can_host() {
                Some(&announcement)
            } else {
                None
            };
            match MdnsSdBackend::start_with_notifier(
                announcement.device_id.clone(),
                initial,
                Arc::clone(&shared_tx),
                change_rx.clone(),
            ) {
                Ok(mdns) => Some(Arc::new(mdns)),
                Err(err) => {
                    tracing::warn!(error = %err, "mDNS backend unavailable; relying on UDP fallback");
                    if last_err.is_none() {
                        last_err = Some(err);
                    }
                    None
                }
            }
        } else {
            None
        };

        if backend.is_none() && udp_fallback.is_none() {
            return Err(last_err.unwrap_or_else(|| {
                DiscoveryError::Unavailable("no LAN discovery backend enabled".to_string())
            }));
        }

        Ok(Self {
            backend,
            udp_fallback,
            change_rx,
            forwarder_tasks: Vec::new(),
        })
    }

    /// Returns the local UDP port bound by the multiplexed discovery/RTT fallback socket, if active.
    pub fn udp_local_port(&self) -> Option<u16> {
        self.udp_fallback.as_ref().map(|u| u.local_addr().port())
    }

    /// Constructs a [`LanDiscovery`] backed by an injected [`LanBrowserBackend`] (and optional UDP fallback).
    pub fn with_backend(
        backend: Arc<dyn LanBrowserBackend>,
        udp_fallback: Option<Arc<UdpBroadcastDiscovery>>,
    ) -> Self {
        let mut forwarder_tasks = Vec::new();
        let change_rx = match &udp_fallback {
            None => backend.subscribe_changes(),
            Some(udp) => {
                let (tx, rx) = watch::channel(0u64);
                let tx = Arc::new(tx);
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    let mut b_rx = backend.subscribe_changes();
                    let tx1 = Arc::clone(&tx);
                    forwarder_tasks.push(handle.spawn(async move {
                        while b_rx.changed().await.is_ok() {
                            tx1.send_modify(|seq| *seq = seq.wrapping_add(1));
                        }
                    }));

                    let mut u_rx = udp.subscribe_changes();
                    let tx2 = Arc::clone(&tx);
                    forwarder_tasks.push(handle.spawn(async move {
                        while u_rx.changed().await.is_ok() {
                            tx2.send_modify(|seq| *seq = seq.wrapping_add(1));
                        }
                    }));
                }
                rx
            }
        };

        Self {
            backend: Some(backend),
            udp_fallback,
            change_rx,
            forwarder_tasks,
        }
    }

    pub fn update_announcement(
        &self,
        announcement: &LocalMdnsAnnouncement,
    ) -> Result<(), DiscoveryError> {
        let mut backend_err = None;
        if let Some(ref backend) = self.backend {
            if let Err(err) = backend.update_announcement(announcement) {
                backend_err = Some(err);
            }
        }
        if let Some(ref udp) = self.udp_fallback {
            udp.update_announcement(announcement);
        }
        match (backend_err, &self.udp_fallback) {
            (Some(err), None) => Err(err),
            _ => Ok(()),
        }
    }

    pub fn withdraw_announcement(&self) -> Result<(), DiscoveryError> {
        if let Some(ref backend) = self.backend {
            backend.withdraw_announcement()?;
        }
        Ok(())
    }

    /// Solicits fresh peer beacons over the UDP broadcast fallback (if enabled).
    pub fn trigger_probe(&self) {
        if let Some(ref udp) = self.udp_fallback {
            udp.trigger_probe();
        }
    }

    /// Updates the set of protected (trusted / active same-account) hosts in UDP discovery.
    pub fn set_protected_hosts(&self, hosts: HashMap<String, Option<String>>) {
        if let Some(ref udp) = self.udp_fallback {
            udp.set_protected_hosts(hosts);
        }
    }

    /// Returns the merged view of peers discovered by mDNS and UDP broadcast fallback.
    pub fn peers(&self) -> HashMap<String, DiscoveredPeer> {
        let mut merged = self
            .udp_fallback
            .as_ref()
            .map(|u| u.peers())
            .unwrap_or_default();

        if let Some(ref backend) = self.backend {
            for (id, peer) in backend.peers() {
                match merged.entry(id) {
                    std::collections::hash_map::Entry::Occupied(mut occ) => {
                        let existing = occ.get_mut();
                        if existing.last_seen > peer.last_seen {
                            if existing.host_spki_sha256.is_none() {
                                existing.host_spki_sha256 = peer.host_spki_sha256;
                            }
                            if existing.mac_address.is_none() {
                                existing.mac_address = peer.mac_address;
                            }
                        } else {
                            let mut combined = peer;
                            if combined.host_spki_sha256.is_none() {
                                combined.host_spki_sha256 = existing.host_spki_sha256.clone();
                            }
                            if combined.mac_address.is_none() {
                                combined.mac_address = existing.mac_address.clone();
                            }
                            *existing = combined;
                        }
                    }
                    std::collections::hash_map::Entry::Vacant(vac) => {
                        vac.insert(peer);
                    }
                }
            }
        }

        merged
    }

    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.change_rx.clone()
    }

    pub fn shutdown(&self) {
        if let Some(ref backend) = self.backend {
            backend.shutdown();
        }
        if let Some(ref udp) = self.udp_fallback {
            udp.shutdown();
        }
    }
}

impl Drop for LanDiscovery {
    fn drop(&mut self) {
        for task in self.forwarder_tasks.drain(..) {
            task.abort();
        }
        self.shutdown();
    }
}

fn build_lan_candidate(ip: IpAddr, host_port: u16) -> ConnectionCandidate {
    let (candidate_type, addr, priority) = match ip {
        IpAddr::V4(v4) => (CandidateType::LanIpv4, format!("{v4}:{host_port}"), 110),
        IpAddr::V6(v6) => (CandidateType::LanIpv6, format!("[{v6}]:{host_port}"), 95),
    };
    ConnectionCandidate {
        candidate_type,
        addr,
        priority,
    }
}

fn get_non_empty<'a>(props: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    props
        .get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

fn parse_bool_flag(raw: &str) -> bool {
    let trimmed = raw.trim();
    trimmed == "1" || trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("yes")
}

fn os_to_txt(os: DeviceOs) -> &'static str {
    match os {
        DeviceOs::Windows => "windows",
        DeviceOs::Macos => "macos",
        DeviceOs::Ios => "ios",
        DeviceOs::Android => "android",
    }
}

fn os_from_txt(raw: &str) -> Option<DeviceOs> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "windows" | "win" => Some(DeviceOs::Windows),
        "macos" | "mac" | "darwin" => Some(DeviceOs::Macos),
        "ios" => Some(DeviceOs::Ios),
        "android" => Some(DeviceOs::Android),
        _ => None,
    }
}

fn encode_codecs(codecs: &[VideoCodec]) -> String {
    let mut parts = Vec::with_capacity(codecs.len());
    for codec in codecs {
        let label = match codec {
            VideoCodec::Hevc => "hevc",
            VideoCodec::Av1 => "av1",
            VideoCodec::H264 => "h264",
        };
        if !parts.contains(&label) {
            parts.push(label);
        }
    }
    if parts.is_empty() {
        "hevc,h264".to_string()
    } else {
        parts.join(",")
    }
}

fn decode_codecs(raw: &str) -> Vec<VideoCodec> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        let codec = match item.trim().to_ascii_lowercase().as_str() {
            "hevc" | "h265" => Some(VideoCodec::Hevc),
            "av1" => Some(VideoCodec::Av1),
            "h264" | "avc" => Some(VideoCodec::H264),
            _ => None,
        };
        if let Some(c) = codec {
            if !out.contains(&c) {
                out.push(c);
            }
        }
    }
    out
}

fn pick_preferred_ip(addrs: &HashSet<IpAddr>) -> Option<IpAddr> {
    // 1. Strongly prefer real non-TUN, non-loopback LAN IPv4 addresses.
    if let Some(v4) = addrs
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_link_local() && !is_proxy_tun_ipv4(*v4) => {
                Some(*v4)
            }
            _ => None,
        })
        .min_by_key(|v4| {
            let [a, b, _, _] = v4.octets();
            if a == 192 && b == 168 {
                0u8
            } else if a == 10 || (a == 172 && (16..=31).contains(&b)) {
                1u8
            } else {
                2u8
            }
        })
    {
        return Some(IpAddr::V4(v4));
    }

    // 2. Fallback to non-loopback IPv6.
    if let Some(v6) = addrs
        .iter()
        .find(|ip| ip.is_ipv6() && !ip.is_loopback())
        .copied()
    {
        return Some(v6);
    }

    // 3. Final fallback (excluding TUN fake-IPs when alternatives exist).
    addrs
        .iter()
        .find(|ip| match ip {
            IpAddr::V4(v4) => !is_proxy_tun_ipv4(*v4),
            IpAddr::V6(_) => true,
        })
        .copied()
        .or_else(|| addrs.iter().next().copied())
}

fn sanitize_mdns_label(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '-'
            }
        })
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "linkpulse-node".to_string()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn txt_properties_encode_and_decode_all_17_v2_fields() {
        let mut ann = LocalMdnsAnnouncement::new(
            "lp-host-001",
            "主力工作站",
            DeviceOs::Windows,
            "192.168.1.88",
        );
        ann.arch = "x86_64".to_string();
        ann.role = DeviceRole::HostAndController;
        ann.host_port = DEFAULT_LINKPULSE_HTTP_PORT;
        ann.https_port = DEFAULT_LINKPULSE_HTTPS_PORT;
        ann.lan_ctrl_port = DEFAULT_LINKPULSE_LAN_CTRL_PORT;
        ann.probe_port = 47990;
        ann.allow_remote = true;
        ann.virtual_display = true;
        ann.codecs = vec![VideoCodec::Hevc, VideoCodec::Av1, VideoCodec::H264];
        ann.host_spki_sha256 =
            Some("spki-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string());
        ann.mac_address = Some("AA:BB:CC:DD:EE:FF".to_string());
        ann.auth_policy = RemoteAuthPolicy::SameAccountPreferred;
        ann.account_hash = Some("acc-hash-01234567".to_string());

        let props = encode_txt_properties(&ann);
        for key in [
            "v", "id", "name", "os", "arch", "role", "hp", "sp", "cp", "pp", "ar", "vdisp",
            "codecs", "fp", "mac", "pol", "ah",
        ] {
            assert!(props.contains_key(key), "missing TXT key: {key}");
        }

        let peer = decode_txt_properties(&props, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 88)), 0)
            .expect("decode peer");
        assert_eq!(peer.protocol_version, MDNS_TXT_PROTOCOL_VERSION);
        assert_eq!(peer.device_id, "lp-host-001");
        assert_eq!(peer.name, "主力工作站");
        assert_eq!(peer.os, DeviceOs::Windows);
        assert_eq!(peer.arch, "x86_64");
        assert_eq!(peer.role, DeviceRole::HostAndController);
        assert_eq!(peer.host_port, 48189);
        assert_eq!(peer.https_port, 48184);
        assert_eq!(peer.lan_ctrl_port, 48191);
        assert_eq!(peer.probe_port, Some(47990));
        assert!(peer.allow_remote);
        assert!(peer.virtual_display);
        assert_eq!(
            peer.codecs,
            vec![VideoCodec::Hevc, VideoCodec::Av1, VideoCodec::H264]
        );
        assert_eq!(peer.host_spki_sha256, ann.host_spki_sha256);
        assert_eq!(peer.mac_address, Some("AA:BB:CC:DD:EE:FF".to_string()));
        assert_eq!(peer.auth_policy, RemoteAuthPolicy::SameAccountPreferred);
        assert_eq!(peer.account_hash, Some("acc-hash-01234567".to_string()));
        assert_eq!(peer.candidate.addr, "192.168.1.88:48189");
    }

    #[test]
    fn txt_decoder_remains_backward_compatible_with_v1_keys() {
        let mut props = HashMap::new();
        props.insert("device_id".to_string(), "legacy-win".to_string());
        props.insert("name".to_string(), "Old Win".to_string());
        props.insert("os".to_string(), "windows".to_string());
        props.insert("host_port".to_string(), "47989".to_string());
        props.insert("probe_port".to_string(), "47990".to_string());
        props.insert("allow_remote".to_string(), "0".to_string());

        let peer = decode_txt_properties(&props, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)), 47989)
            .expect("decode legacy peer");
        assert_eq!(peer.device_id, "legacy-win");
        assert_eq!(peer.host_port, 47989);
        assert_eq!(peer.https_port, 47984);
        assert_eq!(peer.lan_ctrl_port, DEFAULT_LINKPULSE_LAN_CTRL_PORT);
        assert_eq!(peer.probe_port, Some(47990));
        assert!(!peer.allow_remote);
        assert_eq!(peer.auth_policy, RemoteAuthPolicy::LanLocalTrust);
    }

    #[test]
    fn controller_only_role_never_advertises_on_backend() {
        let backend = InMemoryDiscoveryBackend::new();
        let mut ann = LocalMdnsAnnouncement::new(
            "lp-ios-1",
            "iPhone",
            DeviceOs::Ios,
            "192.168.1.50",
        );
        ann.role = DeviceRole::ControllerOnly;

        backend
            .update_announcement(&ann)
            .expect("controller-only update succeeds silently");
        assert!(
            backend.last_announcement().is_none(),
            "ControllerOnly must never register an announcement"
        );
    }

    #[test]
    fn pick_preferred_ip_ignores_proxy_tun_fake_ips() {
        let mut addrs = HashSet::new();
        addrs.insert(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)));
        addrs.insert(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2)));
        addrs.insert(IpAddr::V4(Ipv4Addr::new(192, 168, 31, 42)));

        assert_eq!(
            pick_preferred_ip(&addrs),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 31, 42)))
        );
    }

    #[test]
    fn udp_broadcast_fallback_discovers_host_from_controller_only_over_loopback() {
        let mut host_ann = LocalMdnsAnnouncement::new(
            "udp-host-1",
            "局域网主机",
            DeviceOs::Windows,
            "127.0.0.1",
        );
        host_ann.host_spki_sha256 =
            Some("spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string());
        host_ann.mac_address = Some("DE:AD:BE:EF:11:22".to_string());
        host_ann.virtual_display = true;

        let host_udp = UdpBroadcastDiscovery::start_bound(
            "127.0.0.1:0".parse().unwrap(),
            vec![],
            host_ann.clone(),
        )
        .expect("start host udp");
        let host_addr = host_udp.local_addr();

        let mut ctrl_ann = LocalMdnsAnnouncement::new(
            "udp-ctrl-1",
            "纯主控笔记本",
            DeviceOs::Macos,
            "127.0.0.1",
        );
        ctrl_ann.role = DeviceRole::ControllerOnly;

        let ctrl_udp = UdpBroadcastDiscovery::start_bound(
            "127.0.0.1:0".parse().unwrap(),
            vec![host_addr],
            ctrl_ann,
        )
        .expect("start controller udp");

        ctrl_udp.trigger_probe();

        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if ctrl_udp.peers().contains_key("udp-host-1") {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }

        let peers = ctrl_udp.peers();
        let discovered = peers
            .get("udp-host-1")
            .expect("controller should discover host via UDP fallback");
        assert_eq!(discovered.name, "局域网主机");
        assert_eq!(discovered.host_port, DEFAULT_LINKPULSE_HTTP_PORT);
        assert_eq!(discovered.lan_ctrl_port, DEFAULT_LINKPULSE_LAN_CTRL_PORT);
        assert!(discovered.virtual_display);
        assert_eq!(discovered.host_spki_sha256, host_ann.host_spki_sha256);
        assert_eq!(discovered.mac_address.as_deref(), Some("DE:AD:BE:EF:11:22"));

        // ControllerOnly never emits beacons, so host must not see controller as a remote host.
        assert!(
            !host_udp.peers().contains_key("udp-ctrl-1"),
            "ControllerOnly must not emit UDP beacons"
        );

        ctrl_udp.shutdown();
        host_udp.shutdown();
    }

    #[test]
    fn udp_discovery_protects_pinned_hosts_against_spoofed_beacon_and_goodbye() {
        let pinned_spki =
            "spki-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
        let spoofed_spki =
            "spki-ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff".to_string();

        let mut host_ann = LocalMdnsAnnouncement::new(
            "trusted-host-1",
            "受信任工作站",
            DeviceOs::Windows,
            "127.0.0.1",
        );
        host_ann.host_spki_sha256 = Some(pinned_spki.clone());

        let host_udp = UdpBroadcastDiscovery::start_bound(
            "127.0.0.1:0".parse().unwrap(),
            vec![],
            host_ann,
        )
        .expect("start host udp");
        let host_addr = host_udp.local_addr();

        let mut ctrl_ann = LocalMdnsAnnouncement::new(
            "ctrl-1",
            "主控",
            DeviceOs::Macos,
            "127.0.0.1",
        );
        ctrl_ann.role = DeviceRole::ControllerOnly;

        let ctrl_udp = UdpBroadcastDiscovery::start_bound(
            "127.0.0.1:0".parse().unwrap(),
            vec![host_addr],
            ctrl_ann,
        )
        .expect("start ctrl udp");
        let ctrl_addr = ctrl_udp.local_addr();

        // Mark trusted-host-1 as protected with pinned_spki.
        let mut protected = HashMap::new();
        protected.insert("trusted-host-1".to_string(), Some(pinned_spki.clone()));
        ctrl_udp.set_protected_hosts(protected);

        // Discover genuine host first.
        ctrl_udp.trigger_probe();
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if ctrl_udp.peers().contains_key("trusted-host-1") {
                break;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        assert_eq!(
            ctrl_udp.peers().get("trusted-host-1").map(|p| p.name.as_str()),
            Some("受信任工作站")
        );

        // Attacker sends spoofed Beacon with wrong SPKI and allow_remote=false.
        let attacker = UdpSocket::bind("127.0.0.1:0").expect("bind attacker");
        let spoofed_beacon = UdpDiscoveryPacket::Beacon {
            protocol_version: MDNS_TXT_PROTOCOL_VERSION,
            device_id: "trusted-host-1".to_string(),
            name: "假冒主机".to_string(),
            os: DeviceOs::Windows,
            arch: "x86_64".to_string(),
            role: DeviceRole::HostAndController,
            host_port: 49999,
            https_port: 49994,
            lan_ctrl_port: 48191,
            probe_port: 47990,
            allow_remote: false,
            virtual_display: false,
            codecs: vec![VideoCodec::H264],
            host_spki_sha256: Some(spoofed_spki),
            mac_address: None,
            auth_policy: RemoteAuthPolicy::LanLocalTrust,
            account_hash: None,
        };
        attacker
            .send_to(&serde_json::to_vec(&spoofed_beacon).unwrap(), ctrl_addr)
            .unwrap();

        // Attacker sends spoofed Goodbye trying to evict protected host.
        let spoofed_bye = UdpDiscoveryPacket::Goodbye {
            protocol_version: MDNS_TXT_PROTOCOL_VERSION,
            device_id: "trusted-host-1".to_string(),
        };
        attacker
            .send_to(&serde_json::to_vec(&spoofed_bye).unwrap(), ctrl_addr)
            .unwrap();

        std::thread::sleep(Duration::from_millis(250));

        let peer = ctrl_udp
            .peers()
            .get("trusted-host-1")
            .cloned()
            .expect("protected host must not be evicted by unauthenticated Goodbye");
        assert_eq!(peer.name, "受信任工作站");
        assert_eq!(peer.host_spki_sha256.as_deref(), Some(pinned_spki.as_str()));
        assert!(peer.allow_remote);
        assert_eq!(peer.host_port, DEFAULT_LINKPULSE_HTTP_PORT);

        ctrl_udp.shutdown();
        host_udp.shutdown();
    }

    #[tokio::test]
    async fn udp_discovery_socket_multiplexes_rtt_for_host_and_blocks_controller_only() {
        let host_ann = LocalMdnsAnnouncement::new(
            "udp-rtt-host",
            "RTT 复用主机",
            DeviceOs::Windows,
            "127.0.0.1",
        );
        assert_eq!(host_ann.probe_port, DEFAULT_UDP_DISCOVERY_PORT);

        let host_udp = UdpBroadcastDiscovery::start_bound(
            "127.0.0.1:0".parse().unwrap(),
            vec![],
            host_ann,
        )
        .expect("start host udp");
        let host_addr = host_udp.local_addr();

        // HostAndController must reply to LPNG RTT pings directly on the discovery UDP socket.
        let host_rtt = crate::rtt::measure_udp_rtt(host_addr, Duration::from_millis(400)).await;
        assert!(
            host_rtt.is_some(),
            "HostAndController UDP discovery socket must multiplex LPNG->LPON RTT echo"
        );

        // ControllerOnly must NEVER reply to LPNG RTT pings on its UDP discovery socket.
        let mut ctrl_ann = LocalMdnsAnnouncement::new(
            "udp-rtt-ctrl",
            "纯主控",
            DeviceOs::Macos,
            "127.0.0.1",
        );
        ctrl_ann.role = DeviceRole::ControllerOnly;
        let ctrl_udp = UdpBroadcastDiscovery::start_bound(
            "127.0.0.1:0".parse().unwrap(),
            vec![],
            ctrl_ann,
        )
        .expect("start ctrl udp");
        let ctrl_addr = ctrl_udp.local_addr();
        let ctrl_rtt = crate::rtt::measure_udp_rtt(ctrl_addr, Duration::from_millis(150)).await;
        assert!(
            ctrl_rtt.is_none(),
            "ControllerOnly UDP socket must never answer RTT pings"
        );

        ctrl_udp.shutdown();
        host_udp.shutdown();
    }
}
