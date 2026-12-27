use std::net::{IpAddr, Ipv4Addr, UdpSocket};

use if_addrs::{get_if_addrs, IfAddr};
use linkpulse_proto::{
    CandidateType, ConnectionCandidate, DeviceCapabilities, DeviceOs, DeviceRegisterPayload,
    VideoCodec, DEFAULT_LINKPULSE_HTTP_PORT,
};

pub const DEFAULT_HOST_PORT: u16 = DEFAULT_LINKPULSE_HTTP_PORT;

/// Classification of a local IPv4 interface/endpoint for LAN direct vs cross-network Mesh VPN
/// (`RI_VPN`) vs local proxy fake-IP TUN filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndpointKind {
    /// Physical RFC1918 / local LAN adapter (Wi-Fi / Ethernet).
    LanDirect,
    /// Cross-network Mesh VPN interface (Tailscale `100.64.0.0/10`, WireGuard `wg*`,
    /// ZeroTier `zt*`/`zerotier*`, `utun*` carrying `100.64.0.0/10`, WinTun/WireGuardNT).
    P2pVirtual,
    /// Local proxy fake-IP TUN adapter (Clash / Mihomo / Surge / Sing-Box `198.18.0.0/15`, etc.).
    ProxyTun,
    /// Loopback, link-local, or non-routable local hypervisor/container bridge.
    Ignored,
}

#[derive(Debug, Clone)]
pub struct LocalMachineProfile {
    pub device_id: String,
    pub device_name: String,
    pub os: DeviceOs,
    pub os_version: String,
    pub local_ip: String,
    pub ipv6_addrs: Vec<String>,
    pub virtual_ipv4_addrs: Vec<String>,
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
        let virtual_ipv4_addrs = detect_p2p_virtual_ipv4s();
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
            virtual_ipv4_addrs,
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
        self.virtual_ipv4_addrs = detect_p2p_virtual_ipv4s();
        if let Some(mac) = detect_mac_address(primary_iface.as_deref()) {
            self.mac_address = Some(mac);
        }
    }

    pub fn candidates(&self) -> Vec<ConnectionCandidate> {
        build_candidates_with_virtual(
            &self.local_ip,
            &self.ipv6_addrs,
            &self.virtual_ipv4_addrs,
            self.host_port,
        )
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
            probe_port: (self.probe_port > 0).then_some(self.probe_port),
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
    build_candidates_with_virtual(local_ip, ipv6_addrs, &[], host_port)
}

pub fn build_candidates_with_virtual(
    local_ip: &str,
    ipv6_addrs: &[String],
    virtual_ipv4_addrs: &[String],
    host_port: u16,
) -> Vec<ConnectionCandidate> {
    let mut out = Vec::new();
    let trimmed_local = local_ip.trim();
    if !trimmed_local.is_empty() {
        let local_kind = trimmed_local
            .parse::<Ipv4Addr>()
            .map(classify_ipv4_addr)
            .unwrap_or(EndpointKind::LanDirect);
        match local_kind {
            EndpointKind::ProxyTun => {}
            EndpointKind::P2pVirtual => {
                out.push(ConnectionCandidate {
                    candidate_type: CandidateType::P2pVirtual,
                    addr: format!("{trimmed_local}:{host_port}"),
                    priority: 70,
                });
            }
            EndpointKind::LanDirect | EndpointKind::Ignored => {
                out.push(ConnectionCandidate {
                    candidate_type: CandidateType::LanIpv4,
                    addr: format!("{trimmed_local}:{host_port}"),
                    priority: 100,
                });
            }
        }
    }
    for (idx, ip6) in ipv6_addrs.iter().take(2).enumerate() {
        let addr = format!("[{ip6}]:{host_port}");
        if !out.iter().any(|c| c.addr == addr) {
            out.push(ConnectionCandidate {
                candidate_type: CandidateType::LanIpv6,
                addr,
                priority: 90u16.saturating_sub(idx as u16),
            });
        }
    }
    let mut virtual_priority: u16 = 70;
    for vip in virtual_ipv4_addrs.iter().take(4) {
        let trimmed = vip.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
            if is_proxy_tun_ipv4(v4) || v4.is_loopback() || v4.is_unspecified() {
                continue;
            }
        }
        let addr = format!("{trimmed}:{host_port}");
        if !out.iter().any(|c| c.addr == addr) {
            out.push(ConnectionCandidate {
                candidate_type: CandidateType::P2pVirtual,
                addr,
                priority: virtual_priority,
            });
            virtual_priority = virtual_priority.saturating_sub(1);
        }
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
///
/// Strongly prefers physical LAN adapters (`EndpointKind::LanDirect`), ignoring local proxy
/// fake-IP TUN adapters (`198.18.0.0/15`), and gracefully falls back to a Mesh VPN
/// (`EndpointKind::P2pVirtual`, e.g. Tailscale/WireGuard/ZeroTier) if no physical LAN exists.
pub fn detect_primary_lan_ipv4() -> (String, Option<String>) {
    let ifaces = get_if_addrs().unwrap_or_default();

    // First ask OS routing table for an outbound LAN IPv4, accepting only real physical
    // `EndpointKind::LanDirect` adapters (ignoring Clash/Mihomo 198.18.0.0/15 TUN fake-IPs
    // and keeping Mesh VPN tunnels separated as P2pVirtual).
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("192.168.255.254:80").is_ok() || sock.connect("10.255.255.254:80").is_ok() {
            if let Ok(local_addr) = sock.local_addr() {
                if let IpAddr::V4(ip) = local_addr.ip() {
                    let iface_name = ifaces.iter().find_map(|iface| match &iface.addr {
                        IfAddr::V4(v4)
                            if v4.ip == ip
                                && classify_ipv4_endpoint(&iface.name, v4.ip)
                                    == EndpointKind::LanDirect =>
                        {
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

    // Score interfaces: prefer physical RFC1918 LAN adapters (`LanDirect`), fall back to
    // Mesh VPN (`P2pVirtual`) when no physical LAN is present, and always reject `ProxyTun`.
    let mut best_lan: Option<(i32, Ipv4Addr, String)> = None;
    let mut best_p2p: Option<(i32, Ipv4Addr, String)> = None;
    for iface in &ifaces {
        if iface.is_loopback() {
            continue;
        }
        if let IfAddr::V4(v4) = &iface.addr {
            let ip = v4.ip;
            match classify_ipv4_endpoint(&iface.name, ip) {
                EndpointKind::LanDirect => {
                    let mut score = 40;
                    let [a, b, _, _] = ip.octets();
                    if a == 192 && b == 168 {
                        score += 100;
                    } else if a == 10 || (a == 172 && (16..=31).contains(&b)) {
                        score += 80;
                    }
                    if best_lan.as_ref().is_none_or(|(s, _, _)| score > *s) {
                        best_lan = Some((score, ip, iface.name.clone()));
                    }
                }
                EndpointKind::P2pVirtual => {
                    let mut score = 20;
                    if is_cgnat_tailscale_ipv4(ip) {
                        score += 30;
                    }
                    if best_p2p.as_ref().is_none_or(|(s, _, _)| score > *s) {
                        best_p2p = Some((score, ip, iface.name.clone()));
                    }
                }
                EndpointKind::ProxyTun | EndpointKind::Ignored => continue,
            }
        }
    }

    if let Some((_, ip, name)) = best_lan {
        return (ip.to_string(), Some(name));
    }
    if let Some((_, ip, name)) = best_p2p {
        return (ip.to_string(), Some(name));
    }

    ("127.0.0.1".to_string(), None)
}

/// Collects usable cross-network Mesh VPN IPv4 addresses (Tailscale `100.64.0.0/10`,
/// WireGuard `wg*`, ZeroTier `zt*`/`zerotier*`, WinTun, `utun*` on `100.64.0.0/10`)
/// while excluding local proxy fake-IP TUN adapters (`198.18.0.0/15`).
pub fn detect_p2p_virtual_ipv4s() -> Vec<String> {
    let mut addrs = Vec::new();
    if let Ok(ifaces) = get_if_addrs() {
        for iface in ifaces {
            if iface.is_loopback() {
                continue;
            }
            if let IfAddr::V4(v4) = iface.addr {
                if classify_ipv4_endpoint(&iface.name, v4.ip) == EndpointKind::P2pVirtual {
                    let s = v4.ip.to_string();
                    if !addrs.contains(&s) {
                        addrs.push(s);
                    }
                }
            }
        }
    }
    addrs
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
                if is_proxy_tun_ipv4(v4.ip) {
                    continue;
                }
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

/// Returns `true` ONLY for local proxy fake-IP TUN ranges (`198.18.0.0/15`, used by Clash /
/// Mihomo / Surge / Sing-Box). Tailscale / CGNAT (`100.64.0.0/10`) is NOT treated as a proxy TUN
/// and is instead classified as [`EndpointKind::P2pVirtual`].
pub fn is_proxy_tun_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 198 && (b == 18 || b == 19)
}

/// Returns `true` for RFC 6598 CGNAT / Tailscale overlay IPv4 addresses (`100.64.0.0/10`).
pub fn is_cgnat_tailscale_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 100 && (64..=127).contains(&b)
}

/// Returns `true` when the OS adapter name explicitly belongs to a local proxy TUN tool.
pub fn is_proxy_tun_iface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("clash")
        || lower.contains("mihomo")
        || lower.contains("meta")
        || lower.contains("sing")
        || lower.contains("surge")
        || lower.contains("loon")
        || lower.contains("shadowrocket")
        || lower.contains("nekoray")
        || lower.contains("v2ray")
}

/// Returns `true` when the OS adapter name belongs to a cross-network Mesh VPN
/// (Tailscale, WireGuard, ZeroTier, WinTun / WireGuardNT, Radmin, EasyTier).
pub fn is_mesh_vpn_iface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("tailscale")
        || lower.starts_with("wg")
        || lower.starts_with("zt")
        || lower == "et0"
        || lower.starts_with("et-")
        || lower.contains("zerotier")
        || lower.contains("wireguard")
        || lower.contains("wintun")
        || lower.contains("radmin")
        || lower.contains("easytier")
}

/// Classifies an `(interface_name, ipv4)` pair into [`EndpointKind`], distinguishing physical
/// LAN interfaces, cross-network Mesh VPNs (`P2pVirtual`), local proxy fake-IP TUNs (`ProxyTun`),
/// and non-routable local/hypervisor bridges (`Ignored`).
pub fn classify_ipv4_endpoint(iface_name: &str, ip: Ipv4Addr) -> EndpointKind {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() {
        return EndpointKind::Ignored;
    }
    // Check proxy fake-IP / proxy adapter names FIRST so Clash/Mihomo running on `utun*` or
    // `wintun` with `198.18.0.0/15` is never mistaken for a usable Mesh VPN.
    if is_proxy_tun_ipv4(ip) || is_proxy_tun_iface(iface_name) {
        return EndpointKind::ProxyTun;
    }
    // Tailscale (`100.64.0.0/10`) on `tailscale*`, `utun*`, `Tailscale`, etc.
    if is_cgnat_tailscale_ipv4(ip) {
        return EndpointKind::P2pVirtual;
    }
    // Explicit Mesh VPN adapters (`wg*`, `zt*`/`zerotier*`, `tailscale*`, `wintun`, etc.).
    if is_mesh_vpn_iface(iface_name) {
        return EndpointKind::P2pVirtual;
    }
    if is_non_lan_virtual_iface(iface_name) {
        return EndpointKind::Ignored;
    }
    EndpointKind::LanDirect
}

/// Classifies a standalone IPv4 address without an OS interface name (used when inspecting
/// remote connection candidates or cached addresses).
pub fn classify_ipv4_addr(ip: Ipv4Addr) -> EndpointKind {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_link_local() {
        return EndpointKind::Ignored;
    }
    if is_proxy_tun_ipv4(ip) {
        return EndpointKind::ProxyTun;
    }
    if is_cgnat_tailscale_ipv4(ip) {
        return EndpointKind::P2pVirtual;
    }
    EndpointKind::LanDirect
}

fn is_non_lan_virtual_iface(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("utun")
        || lower.starts_with("tun")
        || lower.starts_with("tap")
        || lower.starts_with("awdl")
        || lower.starts_with("llw")
        || lower.starts_with("bridge")
        || lower.starts_with("docker")
        || lower.starts_with("veth")
        || lower.starts_with("lo")
        || lower.contains("vethernet")
        || lower.contains("wsl")
        || lower.contains("vmware")
        || lower.contains("vmnet")
        || lower.contains("virtual")
        || lower.contains("vbox")
}

fn is_virtual_iface(name: &str) -> bool {
    is_proxy_tun_iface(name) || is_mesh_vpn_iface(name) || is_non_lan_virtual_iface(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_mesh_vpn_vs_proxy_tun_vs_physical_lan() {
        // Physical LAN
        assert_eq!(
            classify_ipv4_endpoint("en0", Ipv4Addr::new(192, 168, 1, 88)),
            EndpointKind::LanDirect
        );
        assert_eq!(
            classify_ipv4_endpoint("Ethernet", Ipv4Addr::new(10, 0, 0, 15)),
            EndpointKind::LanDirect
        );

        // Tailscale 100.64.0.0/10 on tailscale* and macOS utun*
        assert!(!is_proxy_tun_ipv4(Ipv4Addr::new(100, 64, 12, 34)));
        assert!(!is_proxy_tun_ipv4(Ipv4Addr::new(100, 100, 1, 2)));
        assert_eq!(
            classify_ipv4_endpoint("tailscale0", Ipv4Addr::new(100, 64, 12, 34)),
            EndpointKind::P2pVirtual
        );
        assert_eq!(
            classify_ipv4_endpoint("utun4", Ipv4Addr::new(100, 100, 20, 5)),
            EndpointKind::P2pVirtual
        );

        // WireGuard / ZeroTier / WinTun Mesh VPNs
        assert_eq!(
            classify_ipv4_endpoint("wg0", Ipv4Addr::new(10, 8, 0, 2)),
            EndpointKind::P2pVirtual
        );
        assert_eq!(
            classify_ipv4_endpoint("zt3j2k1l", Ipv4Addr::new(10, 147, 20, 5)),
            EndpointKind::P2pVirtual
        );
        assert_eq!(
            classify_ipv4_endpoint("ZeroTier One", Ipv4Addr::new(172, 24, 0, 8)),
            EndpointKind::P2pVirtual
        );
        assert_eq!(
            classify_ipv4_endpoint("WinTun Userspace Tunnel", Ipv4Addr::new(10, 200, 0, 2)),
            EndpointKind::P2pVirtual
        );
        assert_eq!(
            classify_ipv4_endpoint("easytier0", Ipv4Addr::new(10, 126, 126, 5)),
            EndpointKind::P2pVirtual
        );
        assert_eq!(
            classify_ipv4_endpoint("et0", Ipv4Addr::new(10, 144, 144, 9)),
            EndpointKind::P2pVirtual
        );

        // Clash / Mihomo / Sing-Box proxy fake-IP TUN must remain blocked as ProxyTun
        assert!(is_proxy_tun_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_proxy_tun_ipv4(Ipv4Addr::new(198, 19, 255, 254)));
        assert_eq!(
            classify_ipv4_endpoint("utun3", Ipv4Addr::new(198, 18, 0, 1)),
            EndpointKind::ProxyTun
        );
        assert_eq!(
            classify_ipv4_endpoint("wintun", Ipv4Addr::new(198, 18, 0, 1)),
            EndpointKind::ProxyTun
        );
        assert_eq!(
            classify_ipv4_endpoint("Clash Meta", Ipv4Addr::new(10, 0, 0, 1)),
            EndpointKind::ProxyTun
        );

        // Loopback, link-local, and local container/VM bridges are Ignored
        assert_eq!(
            classify_ipv4_endpoint("lo0", Ipv4Addr::LOCALHOST),
            EndpointKind::Ignored
        );
        assert_eq!(
            classify_ipv4_endpoint("docker0", Ipv4Addr::new(172, 17, 0, 1)),
            EndpointKind::Ignored
        );
        assert_eq!(
            classify_ipv4_endpoint("en0", Ipv4Addr::new(169, 254, 1, 2)),
            EndpointKind::Ignored
        );
    }

    #[test]
    fn build_candidates_with_virtual_publishes_lan_and_p2p_virtual_candidates() {
        let candidates = build_candidates_with_virtual(
            "192.168.1.88",
            &["fe80::1".to_string()],
            &["100.64.10.20".to_string(), "198.18.0.1".to_string()],
            48189,
        );
        assert_eq!(candidates.len(), 3);
        assert_eq!(candidates[0].candidate_type, CandidateType::LanIpv4);
        assert_eq!(candidates[0].addr, "192.168.1.88:48189");
        assert_eq!(candidates[0].priority, 100);
        assert_eq!(candidates[1].candidate_type, CandidateType::LanIpv6);
        assert_eq!(candidates[2].candidate_type, CandidateType::P2pVirtual);
        assert_eq!(candidates[2].addr, "100.64.10.20:48189");
        assert_eq!(candidates[2].priority, 70);

        // Tailscale-only local_ip is automatically tagged as P2pVirtual (not LanIpv4).
        let ts_only = build_candidates_with_virtual("100.100.5.6", &[], &[], 48189);
        assert_eq!(ts_only.len(), 1);
        assert_eq!(ts_only[0].candidate_type, CandidateType::P2pVirtual);
        assert_eq!(ts_only[0].addr, "100.100.5.6:48189");
    }
}
