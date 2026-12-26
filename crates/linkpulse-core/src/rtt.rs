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

const PING_MAGIC: &[u8; 4] = b"LPNG";
const PONG_MAGIC: &[u8; 4] = b"LPON";
const PACKET_LEN: usize = 16;

pub const DEFAULT_PROBE_PORT: u16 = 47990;

/// Lightweight UDP Ping/Echo responder for sub-millisecond LAN RTT probing.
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
                    Ok((len, peer)) if len >= PACKET_LEN && &buf[..4] == PING_MAGIC => {
                        let mut reply = [0u8; PACKET_LEN];
                        reply[..4].copy_from_slice(PONG_MAGIC);
                        reply[4..PACKET_LEN].copy_from_slice(&buf[4..PACKET_LEN]);
                        let _ = socket.send_to(&reply, peer).await;
                    }
                    Ok(_) => {}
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

/// Measures single-hop LAN UDP RTT against a peer's `RttResponder`.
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
        let mut req = [0u8; PACKET_LEN];
        req[..4].copy_from_slice(PING_MAGIC);
        req[4..12].copy_from_slice(&nonce_bytes.as_bytes()[..8]);
        req[12..16].copy_from_slice(&seq.to_be_bytes());

        let started = Instant::now();
        if socket.send_to(&req, target).await.is_err() {
            continue;
        }

        let mut resp = [0u8; 64];
        let recv_result = tokio::time::timeout(timeout, socket.recv_from(&mut resp)).await;
        if let Ok(Ok((len, _))) = recv_result {
            if len >= PACKET_LEN
                && &resp[..4] == PONG_MAGIC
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

    // 2. Try Control Server LAN candidates with reported probe port
    let mut lan_addrs: Vec<SocketAddr> = candidates
        .iter()
        .filter(|c| {
            matches!(
                c.candidate_type,
                CandidateType::LanIpv4 | CandidateType::LanIpv6
            )
        })
        .filter_map(|c| c.addr.parse::<SocketAddr>().ok())
        .collect();

    // Prioritize IPv4 first for deterministic LAN probing.
    lan_addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });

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
}
