use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, RwLock},
};

use chrono::{DateTime, Utc};
use linkpulse_proto::{CandidateType, ConnectionCandidate, DeviceOs};
use mdns_sd::{ServiceDaemon, ServiceEvent, ServiceInfo};
use thiserror::Error;
use tokio::sync::watch;

pub const MDNS_SERVICE_TYPE: &str = "_linkpulse._udp.local.";

#[derive(Debug, Error)]
pub enum DiscoveryError {
    #[error("mDNS discovery unavailable on this platform or network: {0}")]
    Unavailable(String),
}

#[derive(Debug, Clone)]
pub struct DiscoveredPeer {
    pub device_id: String,
    pub name: String,
    pub ip: IpAddr,
    pub host_port: u16,
    pub probe_port: Option<u16>,
    pub allow_remote: bool,
    pub candidate: ConnectionCandidate,
    pub rtt_ms: Option<u32>,
    pub last_seen: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct LocalMdnsAnnouncement {
    pub device_id: String,
    pub name: String,
    pub os: DeviceOs,
    pub local_ip: String,
    pub host_port: u16,
    pub probe_port: u16,
    pub allow_remote: bool,
}

/// Real LAN mDNS announcer & browser for `_linkpulse._udp.local.`.
pub struct LanDiscovery {
    daemon: ServiceDaemon,
    registered_fullname: RwLock<Option<String>>,
    peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>>,
    change_rx: watch::Receiver<u64>,
}

impl LanDiscovery {
    pub fn service_type() -> &'static str {
        MDNS_SERVICE_TYPE
    }

    pub fn start(announcement: LocalMdnsAnnouncement) -> Result<Self, DiscoveryError> {
        let daemon =
            ServiceDaemon::new().map_err(|err| DiscoveryError::Unavailable(err.to_string()))?;

        let peers: Arc<RwLock<HashMap<String, DiscoveredPeer>>> =
            Arc::new(RwLock::new(HashMap::new()));
        let (change_tx, change_rx) = watch::channel(0u64);

        let browse_rx = daemon
            .browse(MDNS_SERVICE_TYPE)
            .map_err(|err| DiscoveryError::Unavailable(err.to_string()))?;

        let local_device_id = announcement.device_id.clone();
        let peers_bg = Arc::clone(&peers);
        std::thread::Builder::new()
            .name("linkpulse-mdns-browser".to_string())
            .spawn(move || {
                let mut fullname_to_device: HashMap<String, String> = HashMap::new();
                while let Ok(event) = browse_rx.recv() {
                    match event {
                        ServiceEvent::ServiceResolved(info) => {
                            let Some(device_id) = info
                                .get_property_val_str("device_id")
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(ToOwned::to_owned)
                            else {
                                continue;
                            };

                            if device_id == local_device_id {
                                continue;
                            }

                            let preferred_ip = pick_preferred_ip(info.get_addresses());
                            let Some(ip) = preferred_ip else {
                                continue;
                            };

                            let host_port = info.get_port();
                            let probe_port = info
                                .get_property_val_str("probe_port")
                                .and_then(|v| v.parse::<u16>().ok());
                            let allow_remote = info
                                .get_property_val_str("allow_remote")
                                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                                .unwrap_or(true);
                            let name = info
                                .get_property_val_str("name")
                                .unwrap_or(&device_id)
                                .to_string();

                            let (candidate_type, addr, priority) = match ip {
                                IpAddr::V4(v4) => (
                                    CandidateType::LanIpv4,
                                    format!("{v4}:{host_port}"),
                                    110,
                                ),
                                IpAddr::V6(v6) => (
                                    CandidateType::LanIpv6,
                                    format!("[{v6}]:{host_port}"),
                                    95,
                                ),
                            };

                            let peer = DiscoveredPeer {
                                device_id: device_id.clone(),
                                name,
                                ip,
                                host_port,
                                probe_port,
                                allow_remote,
                                candidate: ConnectionCandidate {
                                    candidate_type,
                                    addr,
                                    priority,
                                },
                                rtt_ms: None,
                                last_seen: Utc::now(),
                            };

                            fullname_to_device.insert(info.get_fullname().to_string(), device_id.clone());
                            if let Ok(mut map) = peers_bg.write() {
                                map.insert(device_id, peer);
                            }
                            let _ = change_tx.send_modify(|seq| *seq = seq.wrapping_add(1));
                        }
                        ServiceEvent::ServiceRemoved(_ty, fullname) => {
                            if let Some(device_id) = fullname_to_device.remove(&fullname) {
                                if let Ok(mut map) = peers_bg.write() {
                                    map.remove(&device_id);
                                }
                                let _ = change_tx.send_modify(|seq| *seq = seq.wrapping_add(1));
                            }
                        }
                        ServiceEvent::SearchStopped(_) => break,
                        _ => {}
                    }
                }
            })
            .map_err(|err| DiscoveryError::Unavailable(err.to_string()))?;

        let discovery = Self {
            daemon,
            registered_fullname: RwLock::new(None),
            peers,
            change_rx,
        };
        discovery.update_announcement(&announcement)?;
        Ok(discovery)
    }

    pub fn update_announcement(
        &self,
        announcement: &LocalMdnsAnnouncement,
    ) -> Result<(), DiscoveryError> {
        let ip: IpAddr = announcement
            .local_ip
            .parse()
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));

        let instance_name = sanitize_mdns_label(&announcement.device_id);
        let host_name = format!("{instance_name}.local.");

        let mut props = HashMap::new();
        props.insert("device_id".to_string(), announcement.device_id.clone());
        props.insert("name".to_string(), announcement.name.clone());
        props.insert(
            "os".to_string(),
            match announcement.os {
                DeviceOs::Windows => "windows",
                DeviceOs::Macos => "macos",
                DeviceOs::Ios => "ios",
                DeviceOs::Android => "android",
            }
            .to_string(),
        );
        props.insert("host_port".to_string(), announcement.host_port.to_string());
        props.insert("probe_port".to_string(), announcement.probe_port.to_string());
        props.insert(
            "allow_remote".to_string(),
            if announcement.allow_remote { "1" } else { "0" }.to_string(),
        );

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

    pub fn peers(&self) -> HashMap<String, DiscoveredPeer> {
        self.peers
            .read()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    pub fn subscribe_changes(&self) -> watch::Receiver<u64> {
        self.change_rx.clone()
    }
}

impl Drop for LanDiscovery {
    fn drop(&mut self) {
        if let Ok(guard) = self.registered_fullname.read() {
            if let Some(fullname) = guard.as_ref() {
                let _ = self.daemon.unregister(fullname);
            }
        }
        let _ = self.daemon.shutdown();
    }
}

fn pick_preferred_ip(addrs: &std::collections::HashSet<IpAddr>) -> Option<IpAddr> {
    if let Some(v4) = addrs
        .iter()
        .find(|ip| ip.is_ipv4() && !ip.is_loopback())
        .copied()
    {
        return Some(v4);
    }
    addrs
        .iter()
        .find(|ip| !ip.is_loopback())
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
