use std::net::{IpAddr, Ipv4Addr, UdpSocket};

use if_addrs::{get_if_addrs, IfAddr};
use linkpulse_proto::{
    CandidateType, ConnectionCandidate, DeviceCapabilities, DeviceOs, DeviceRegisterPayload,
    VideoCodec, DEFAULT_LINKPULSE_HTTP_PORT,
};

pub const DEFAULT_HOST_PORT: u16 = DEFAULT_LINKPULSE_HTTP_PORT;

#[derive(Debug, Clone)]
pub struct LocalMachineProfile {
    pub device_id: String,
    pub device_name: String,
    pub os: DeviceOs,
    pub os_version: String,
    pub local_ip: String,
    pub ipv6_addrs: Vec<String>,
    pub mac_address: Option<String>,
    pub display_label: String,
    pub codec_label: String,
    pub capabilities: DeviceCapabilities,
    pub host_port: u16,
    pub probe_port: u16,
}

impl LocalMachineProfile {
    pub fn detect(
        device_id: String,
        name_override: Option<String>,
        host_port: u16,
        probe_port: u16,
    ) -> Self {
        let os = detect_device_os();
        let os_version = detect_os_version();
        let (local_ip, primary_iface) = detect_primary_lan_ipv4();
        let ipv6_addrs = detect_local_ipv6();
        let mac_address = detect_mac_address(primary_iface.as_deref());
        let device_name = name_override
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(detect_machine_name);

        let (display_label, codec_label, capabilities) = default_capabilities_for_os(os);

        Self {
            device_id,
            device_name,
            os,
            os_version,
            local_ip,
            ipv6_addrs,
            mac_address,
            display_label,
            codec_label,
            capabilities,
            host_port,
            probe_port,
        }
    }

    pub fn refresh_network(&mut self) {
        let (local_ip, primary_iface) = detect_primary_lan_ipv4();
        self.local_ip = local_ip;
        self.ipv6_addrs = detect_local_ipv6();
        if let Some(mac) = detect_mac_address(primary_iface.as_deref()) {
            self.mac_address = Some(mac);
        }
    }

    pub fn candidates(&self) -> Vec<ConnectionCandidate> {
        build_candidates(&self.local_ip, &self.ipv6_addrs, self.host_port)
    }

    pub fn to_register_payload(&self, allow_remote: bool) -> DeviceRegisterPayload {
        DeviceRegisterPayload {
            device_id: self.device_id.clone(),
            name: self.device_name.clone(),
            os: self.os,
            os_version: self.os_version.clone(),
            display_label: self.display_label.clone(),
            codec_label: self.codec_label.clone(),
            capabilities: self.capabilities.clone(),
            candidates: self.candidates(),
            mac_address: self.mac_address.clone(),
            allow_remote,
            probe_port: Some(self.probe_port),
            apollo_http_port: Some(self.host_port),
            apollo_https_port: Some(self.host_port.saturating_sub(5)),
        }
    }
}

pub fn build_candidates(
    local_ip: &str,
    ipv6_addrs: &[String],
    host_port: u16,
) -> Vec<ConnectionCandidate> {
    let mut out = Vec::new();
    if !local_ip.is_empty() {
        out.push(ConnectionCandidate {
            candidate_type: CandidateType::LanIpv4,
            addr: format!("{local_ip}:{host_port}"),
            priority: 100,
        });
    }
    for (idx, ip6) in ipv6_addrs.iter().take(2).enumerate() {
        out.push(ConnectionCandidate {
            candidate_type: CandidateType::LanIpv6,
            addr: format!("[{ip6}]:{host_port}"),
            priority: 90u16.saturating_sub(idx as u16),
        });
    }
    out
}

pub fn detect_device_os() -> DeviceOs {
    #[cfg(target_os = "macos")]
    {
        DeviceOs::Macos
    }
    #[cfg(target_os = "windows")]
    {
        DeviceOs::Windows
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        DeviceOs::Windows
    }
}

pub fn detect_machine_name() -> String {
    hostname::get()
        .ok()
        .and_then(|s| s.into_string().ok())
        .map(|s| s.trim_end_matches(".local").trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "我的电脑".to_string())
}

pub fn detect_os_version() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Ok(output) = std::process::Command::new("sw_vers")
            .arg("-productVersion")
            .output()
        {
            if output.status.success() {
                let ver = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !ver.is_empty() {
                    return format!("macOS {ver}");
                }
            }
        }
        "macOS".to_string()
    }
    #[cfg(target_os = "windows")]
    {
        "Windows 11".to_string()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        format!("Linux ({})", std::env::consts::ARCH)
    }
}

fn default_capabilities_for_os(os: DeviceOs) -> (String, String, DeviceCapabilities) {
    match os {
        DeviceOs::Macos => (
            "3024×1964 120Hz".to_string(),
            "HEVC 硬件".to_string(),
            DeviceCapabilities {
                os,
                max_resolution: "3024x1964".to_string(),
                max_fps: 120,
                codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
                chroma_444: false,
                virtual_display: false,
            },
        ),
        DeviceOs::Windows => (
            "3840×2160 120Hz".to_string(),
            "HEVC 硬件".to_string(),
            DeviceCapabilities {
                os,
                max_resolution: "3840x2160".to_string(),
                max_fps: 120,
                codecs: vec![VideoCodec::Hevc, VideoCodec::Av1, VideoCodec::H264],
                chroma_444: true,
                virtual_display: true,
            },
        ),
        other => (
            "1920×1080 60Hz".to_string(),
            "HEVC 硬件".to_string(),
            DeviceCapabilities {
                os: other,
                max_resolution: "1920x1080".to_string(),
                max_fps: 60,
                codecs: vec![VideoCodec::Hevc, VideoCodec::H264],
                chroma_444: false,
                virtual_display: false,
            },
        ),
    }
}

/// Detects the primary LAN IPv4 address and its OS interface name.
pub fn detect_primary_lan_ipv4() -> (String, Option<String>) {
    let ifaces = get_if_addrs().unwrap_or_default();

    // First ask OS routing table for an outbound LAN IPv4, but ONLY accept it if it is a
    // real RFC1918 LAN address on a non-virtual interface (ignoring Clash/Surge/Mihomo
    // 198.18.0.0/15 TUN fake-IP adapters and Tailscale/VPN tunnels).
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("192.168.255.254:80").is_ok() || sock.connect("10.255.255.254:80").is_ok() {
            if let Ok(local_addr) = sock.local_addr() {
                if let IpAddr::V4(ip) = local_addr.ip() {
                    if is_usable_lan_ipv4(ip) {
                        let iface_name = ifaces.iter().find_map(|iface| match &iface.addr {
                            IfAddr::V4(v4) if v4.ip == ip && !is_virtual_iface(&iface.name) => {
                                Some(iface.name.clone())
                            }
                            _ => None,
                        });
                        if iface_name.is_some() {
                            return (ip.to_string(), iface_name);
                        }
                    }
                }
            }
        }
    }

    // Score interfaces to strongly prefer physical RFC1918 LAN adapters (Wi-Fi / Ethernet)
    // and exclude TUN/proxy fake-IP ranges like 198.18.0.0/15.
    let mut best: Option<(i32, Ipv4Addr, String)> = None;
    for iface in &ifaces {
        if iface.is_loopback() {
            continue;
        }
        if let IfAddr::V4(v4) = &iface.addr {
            let ip = v4.ip;
            if !is_usable_lan_ipv4(ip) {
                continue;
            }
            let mut score = 0;
            let [a, b, _, _] = ip.octets();
            if a == 192 && b == 168 {
                score += 100;
            } else if a == 10 || (a == 172 && (16..=31).contains(&b)) {
                score += 80;
            }
            if is_virtual_iface(&iface.name) {
                score -= 120;
            } else {
                score += 40;
            }
            if best.as_ref().is_none_or(|(s, _, _)| score > *s) {
                best = Some((score, ip, iface.name.clone()));
            }
        }
    }

    if let Some((_, ip, name)) = best {
        return (ip.to_string(), Some(name));
    }

    ("127.0.0.1".to_string(), None)
}

pub fn detect_local_ipv6() -> Vec<String> {
    let mut addrs = Vec::new();
    if let Ok(ifaces) = get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() || is_virtual_iface(&iface.name) {
                continue;
            }
            if let IfAddr::V6(v6) = iface.addr {
                let ip = v6.ip;
                if !ip.is_loopback() && !ip.is_unspecified() {
                    addrs.push(ip.to_string());
                }
            }
        }
    }
    addrs
}

pub fn detect_mac_address(preferred_iface: Option<&str>) -> Option<String> {
    let is_valid_mac = |m: &str| m != "00:00:00:00:00:00" && m != "02:00:00:00:00:00";
    if let Some(iface) = preferred_iface {
        if let Ok(Some(mac)) = mac_address::mac_address_by_name(iface) {
            let formatted = mac.to_string().to_uppercase();
            if is_valid_mac(&formatted) {
                return Some(formatted);
            }
        }
    }
    mac_address::get_mac_address()
        .ok()
        .flatten()
        .map(|m| m.to_string().to_uppercase())
        .filter(|m| is_valid_mac(m))
}

/// Returns IPv4 broadcast addresses for all active non-loopback LAN interfaces.
pub fn lan_broadcast_ipv4_addrs() -> Vec<Ipv4Addr> {
    let mut result = vec![Ipv4Addr::BROADCAST];
    if let Ok(ifaces) = get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            if let IfAddr::V4(v4) = iface.addr {
                if let Some(bcast) = v4.broadcast {
                    if !bcast.is_loopback() && !result.contains(&bcast) {
                        result.push(bcast);
                    }
                } else {
                    let ip_u32 = u32::from(v4.ip);
                    let mask_u32 = u32::from(v4.netmask);
                    let bcast = Ipv4Addr::from(ip_u32 | !mask_u32);
                    if !bcast.is_loopback() && !result.contains(&bcast) {
                        result.push(bcast);
                    }
                }
            }
        }
    }
    result
}

pub fn is_proxy_tun_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    // 198.18.0.0/15 (Clash / Mihomo / Surge / Sing-Box fake-ip TUN) and 100.64.0.0/10 (CGNAT/Tailscale)
    (a == 198 && (b == 18 || b == 19)) || (a == 100 && (64..=127).contains(&b))
}

fn is_usable_lan_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !ip.is_link_local() && !is_proxy_tun_ipv4(ip)
}

fn is_virtual_iface(name: &str) -> bool {
    let lower = name.to_lowercase();
    lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("awdl")
        || lower.starts_with("llw")
        || lower.starts_with("bridge")
        || lower.starts_with("docker")
        || lower.starts_with("veth")
        || lower.starts_with("tailscale")
        || lower.starts_with("wg")
        || lower.starts_with("lo")
        || lower.contains("wintun")
        || lower.contains("clash")
        || lower.contains("mihomo")
        || lower.contains("meta")
        || lower.contains("sing")
        || lower.contains("vethernet")
        || lower.contains("wsl")
        || lower.contains("vmware")
        || lower.contains("vmnet")
        || lower.contains("virtual")
        || lower.contains("vbox")
        || lower.contains("zerotier")
        || lower.contains("radmin")
}
