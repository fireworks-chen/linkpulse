use std::{
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

use linkpulse_proto::{CandidateType, ConnectionCandidate};
use tokio::{
    net::{TcpStream, UdpSocket},
    task::JoinHandle,
};
use uuid::Uuid;

pub const RTT_PING_MAGIC: &[u8; 4] = b"LPNG";
pub const RTT_PONG_MAGIC: &[u8; 4] = b"LPON";
pub const RTT_PACKET_LEN: usize = 16;

/// Unified LinkPulse UDP RTT probe port, multiplexed onto the existing `:48192` UDP discovery socket.
pub const DEFAULT_RTT_PROBE_PORT: u16 = crate::discovery::DEFAULT_UDP_DISCOVERY_PORT;

/// Builds a 16-byte `LPON` RTT echo reply if `packet` is a valid `LPNG` probe packet.
///
/// Returns `None` for non-RTT packets (such as JSON `UdpDiscoveryPacket` frames sharing `:48192`).
pub fn build_rtt_pong_reply(packet: &[u8]) -> Option<[u8; RTT_PACKET_LEN]> {
    if packet.len() < RTT_PACKET_LEN || &packet[..4] != RTT_PING_MAGIC {
        return None;
    }
    let mut reply = [0u8; RTT_PACKET_LEN];
    reply[..4].copy_from_slice(RTT_PONG_MAGIC);
    reply[4..RTT_PACKET_LEN].copy_from_slice(&packet[4..RTT_PACKET_LEN]);
    Some(reply)
}

/// Lightweight UDP Ping/Echo responder for sub-millisecond LAN RTT probing when UDP discovery
/// multiplexing is disabled (or in standalone tests).
pub struct RttResponder {
    port: u16,
    task: JoinHandle<()>,
}

impl RttResponder {
    pub async fn start(preferred_port: Option<u16>) -> std::io::Result<Self> {
        let socket = match preferred_port {
            Some(port) => match UdpSocket::bind(("0.0.0.0", port)).await {
                Ok(s) => s,
                Err(_) => UdpSocket::bind("0.0.0.0:0").await?,
            },
            None => UdpSocket::bind("0.0.0.0:0").await?,
        };
        let port = socket.local_addr()?.port();
        tracing::debug!(probe_port = port, "Started LinkPulse LAN RTT UDP responder");

        let task = tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                match socket.recv_from(&mut buf).await {
                    Ok((len, peer)) => {
                        if let Some(reply) = build_rtt_pong_reply(&buf[..len]) {
                            let _ = socket.send_to(&reply, peer).await;
                        }
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "RTT responder socket receive error");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                }
            }
        });

        Ok(Self { port, task })
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

impl Drop for RttResponder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Measures single-hop LAN UDP RTT against a peer's `:48192` UDP socket or `RttResponder`.
pub async fn measure_udp_rtt(target: SocketAddr, timeout: Duration) -> Option<u32> {
    let bind_addr = if target.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind_addr).await.ok()?;

    let mut best_ms: Option<u32> = None;
    for seq in 0u32..2 {
        let nonce_bytes = Uuid::new_v4();
        let mut req = [0u8; RTT_PACKET_LEN];
        req[..4].copy_from_slice(RTT_PING_MAGIC);
        req[4..12].copy_from_slice(&nonce_bytes.as_bytes()[..8]);
        req[12..16].copy_from_slice(&seq.to_be_bytes());

        let started = Instant::now();
        if socket.send_to(&req, target).await.is_err() {
            continue;
        }

        let mut resp = [0u8; 64];
        let recv_result = tokio::time::timeout(timeout, socket.recv_from(&mut resp)).await;
        if let Ok(Ok((len, _))) = recv_result {
            if len >= RTT_PACKET_LEN
                && &resp[..4] == RTT_PONG_MAGIC
                && resp[4..16] == req[4..16]
            {
                let elapsed = started.elapsed();
                let ms = (elapsed.as_secs_f64() * 1000.0).ceil().max(1.0) as u32;
                best_ms = Some(best_ms.map_or(ms, |prev| prev.min(ms)));
            }
        }
    }

    best_ms
}

/// Fallback TCP handshake RTT probe when a peer's UDP RTT responder is unavailable.
pub async fn measure_tcp_rtt(target: SocketAddr, timeout: Duration) -> Option<u32> {
    let started = Instant::now();
    match tokio::time::timeout(timeout, TcpStream::connect(target)).await {
        Ok(Ok(_stream)) => {
            let ms = (started.elapsed().as_secs_f64() * 1000.0)
                .ceil()
                .max(1.0) as u32;
            Some(ms)
        }
        _ => None,
    }
}

/// Probes LAN RTT for a remote device using mDNS endpoint first, then reported LAN candidates.
pub async fn probe_device_rtt(
    candidates: &[ConnectionCandidate],
    reported_probe_port: Option<u16>,
    mdns_endpoint: Option<(IpAddr, Option<u16>)>,
) -> Option<u32> {
    let timeout = Duration::from_millis(500);

    // 1. Prefer mDNS-discovered direct LAN IP + probe_port
    if let Some((ip, mdns_probe_port)) = mdns_endpoint {
        if let Some(port) = mdns_probe_port.or(reported_probe_port) {
            if let Some(rtt) = measure_udp_rtt(SocketAddr::new(ip, port), timeout).await {
                return Some(rtt);
            }
        }
    }

    // 2. Try Control Server LAN & virtual mesh candidates with reported probe port
    let mut direct_addrs: Vec<(u8, SocketAddr)> = candidates
        .iter()
        .filter_map(|c| {
            let tier = match c.candidate_type {
                CandidateType::LanIpv4 => 0u8,
                CandidateType::LanIpv6 => 1u8,
                CandidateType::P2pVirtual => 2u8,
                CandidateType::Relay => return None,
            };
            c.addr.parse::<SocketAddr>().ok().map(|addr| (tier, addr))
        })
        .collect();

    // Prioritize LAN IPv4 -> LAN IPv6 -> existing virtual mesh (Tailscale/WireGuard/EasyTier).
    direct_addrs.sort_by_key(|(tier, a)| (*tier, if a.is_ipv4() { 0u8 } else { 1u8 }));
    let lan_addrs: Vec<SocketAddr> = direct_addrs.into_iter().map(|(_, a)| a).collect();

    if let Some(probe_port) = reported_probe_port {
        for addr in &lan_addrs {
            let udp_target = SocketAddr::new(addr.ip(), probe_port);
            if let Some(rtt) = measure_udp_rtt(udp_target, timeout).await {
                return Some(rtt);
            }
        }
    }

    // 3. Fallback: TCP connect timing on the candidate host port
    for addr in lan_addrs {
        if let Some(rtt) = measure_tcp_rtt(addr, timeout).await {
            return Some(rtt);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn measures_real_udp_rtt_over_loopback() {
        let responder = RttResponder::start(None).await.expect("start responder");
        let target: SocketAddr = format!("127.0.0.1:{}", responder.port()).parse().unwrap();

        let rtt = measure_udp_rtt(target, Duration::from_millis(500)).await;
        assert!(rtt.is_some(), "expected UDP echo RTT response");
        assert!(rtt.unwrap() >= 1 && rtt.unwrap() < 200);
    }

    #[test]
    fn default_rtt_probe_port_reuses_48192_and_never_legacy_47990() {
        assert_eq!(
            DEFAULT_RTT_PROBE_PORT,
            crate::discovery::DEFAULT_UDP_DISCOVERY_PORT
        );
        assert_eq!(DEFAULT_RTT_PROBE_PORT, 48192);
        assert_ne!(DEFAULT_RTT_PROBE_PORT, 47990);

        let mut ping = [0u8; RTT_PACKET_LEN];
        ping[..4].copy_from_slice(RTT_PING_MAGIC);
        ping[4..16].copy_from_slice(b"123456789012");
        let pong = build_rtt_pong_reply(&ping).expect("valid LPNG should build LPON");
        assert_eq!(&pong[..4], RTT_PONG_MAGIC);
        assert_eq!(&pong[4..16], b"123456789012");

        // JSON UDP discovery packets must never be treated as RTT pings.
        assert!(build_rtt_pong_reply(br#"{"kind":"discover","protocol_version":2}"#).is_none());
    }
}
