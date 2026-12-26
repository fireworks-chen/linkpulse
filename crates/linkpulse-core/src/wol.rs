use std::net::{SocketAddr, UdpSocket};

use thiserror::Error;

use crate::network::lan_broadcast_ipv4_addrs;

pub const WOL_MAGIC_PACKET_LEN: usize = 102;
pub const WOL_DEFAULT_PORT: u16 = 9;

#[derive(Debug, Error)]
pub enum WolError {
    #[error("invalid MAC address format: {0}")]
    InvalidMac(String),
    #[error("failed to send WOL magic packet: {0}")]
    Io(#[from] std::io::Error),
}

pub fn parse_mac(mac: &str) -> Result<[u8; 6], WolError> {
    let parts: Vec<&str> = mac
        .trim()
        .split([':', '-'])
        .filter(|s| !s.is_empty())
        .collect();
    if parts.len() != 6 {
        return Err(WolError::InvalidMac(mac.to_string()));
    }
    let mut bytes = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        if part.len() != 2 {
            return Err(WolError::InvalidMac(mac.to_string()));
        }
        bytes[idx] =
            u8::from_str_radix(part, 16).map_err(|_| WolError::InvalidMac(mac.to_string()))?;
    }
    Ok(bytes)
}

/// Constructs a standard 102-byte Wake-on-LAN magic packet (`6 * 0xFF + 16 * MAC`).
pub fn build_magic_packet(mac: [u8; 6]) -> [u8; WOL_MAGIC_PACKET_LEN] {
    let mut packet = [0u8; WOL_MAGIC_PACKET_LEN];
    packet[..6].fill(0xFF);
    for idx in 0..16 {
        let start = 6 + idx * 6;
        packet[start..start + 6].copy_from_slice(&mac);
    }
    packet
}

/// Broadcasts a WOL magic packet across the global broadcast and all detected IPv4 LAN subnets.
pub fn send_magic_packet(mac_str: &str) -> Result<Vec<SocketAddr>, WolError> {
    let mac = parse_mac(mac_str)?;
    let packet = build_magic_packet(mac);

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_broadcast(true)?;

    let mut sent = Vec::new();
    for bcast_ip in lan_broadcast_ipv4_addrs() {
        let target = SocketAddr::from((bcast_ip, WOL_DEFAULT_PORT));
        if socket.send_to(&packet, target).is_ok() {
            sent.push(target);
        }
    }

    if sent.is_empty() {
        let fallback = SocketAddr::from(([255, 255, 255, 255], WOL_DEFAULT_PORT));
        socket.send_to(&packet, fallback)?;
        sent.push(fallback);
    }

    Ok(sent)
}

/// Sends a WOL magic packet to a specific target address (useful for subnet relays & tests).
pub fn send_magic_packet_to(mac_str: &str, target: SocketAddr) -> Result<usize, WolError> {
    let mac = parse_mac(mac_str)?;
    let packet = build_magic_packet(mac);
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    let _ = socket.set_broadcast(true);
    let n = socket.send_to(&packet, target)?;
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constructs_valid_102_byte_magic_packet() {
        let mac = parse_mac("AA:bb:CC-11-22:33").expect("valid mac");
        assert_eq!(mac, [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33]);

        let packet = build_magic_packet(mac);
        assert_eq!(packet.len(), 102);
        assert_eq!(&packet[..6], &[0xFF; 6]);
        for chunk in packet[6..].chunks_exact(6) {
            assert_eq!(chunk, &mac);
        }
    }

    #[test]
    fn rejects_invalid_mac() {
        assert!(parse_mac("not-a-mac").is_err());
        assert!(parse_mac("AA:BB:CC:DD:EE").is_err());
        assert!(parse_mac("ZZ:BB:CC:DD:EE:FF").is_err());
    }

    #[test]
    fn sends_magic_packet_over_udp_loopback() {
        let rx = UdpSocket::bind("127.0.0.1:0").expect("bind loopback");
        rx.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let addr = rx.local_addr().unwrap();

        let sent = send_magic_packet_to("DE:AD:BE:EF:01:02", addr).expect("send wol");
        assert_eq!(sent, 102);

        let mut buf = [0u8; 128];
        let (len, _) = rx.recv_from(&mut buf).expect("recv wol");
        assert_eq!(len, 102);
        assert_eq!(&buf[..6], &[0xFF; 6]);
        assert_eq!(&buf[6..12], &[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]);
    }
}
