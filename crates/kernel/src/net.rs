//! Safe kernel networking foundation (`#![forbid(unsafe_code)]`).
//!
//! Zero-unsafe Ethernet II + IPv4 + UDP packet framing and RFC 1071 checksums,
//! designed to sit directly atop `hal::ena` TX/RX DMA descriptor rings.

extern crate alloc;

use alloc::vec::Vec;

pub const ETH_TYPE_IPV4: u16 = 0x0800;
pub const IP_PROTO_UDP: u8 = 17;

/// Compute RFC 1071 16-bit one's-complement Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a complete Ethernet II + IPv4 + UDP frame ready for `hal::ena` TX DMA.
pub fn build_udp_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let ip_len = 20 + udp_len;
    let mut frame = Vec::with_capacity(14 + ip_len as usize);

    // Ethernet II header (14 bytes)
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());

    // IPv4 header (20 bytes)
    let ip_start = frame.len();
    frame.push(0x45); // version=4, IHL=5
    frame.push(0x00); // DSCP/ECN
    frame.extend_from_slice(&ip_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01]); // ID
    frame.extend_from_slice(&[0x40, 0x00]); // Don't Fragment
    frame.push(64); // TTL
    frame.push(IP_PROTO_UDP);
    frame.extend_from_slice(&[0x00, 0x00]); // checksum placeholder
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    let csum = internet_checksum(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&csum.to_be_bytes());

    // UDP header (8 bytes) + payload
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00]); // optional UDP checksum
    frame.extend_from_slice(payload);
    frame
}

/// Parse an Ethernet II + IPv4 + UDP frame, validating the IPv4 header checksum.
pub fn parse_udp_frame(frame: &[u8]) -> Option<([u8; 4], u16, u16, &[u8])> {
    if frame.len() < 42 {
        return None;
    }
    let eth_type = u16::from_be_bytes([frame[12], frame[13]]);
    if eth_type != ETH_TYPE_IPV4 || frame[14] != 0x45 || frame[23] != IP_PROTO_UDP {
        return None;
    }
    if internet_checksum(&frame[14..34]) != 0 {
        return None;
    }
    let src_ip = [frame[26], frame[27], frame[28], frame[29]];
    let src_port = u16::from_be_bytes([frame[34], frame[35]]);
    let dst_port = u16::from_be_bytes([frame[36], frame[37]]);
    let udp_len = u16::from_be_bytes([frame[38], frame[39]]) as usize;
    if udp_len < 8 || 34 + udp_len > frame.len() {
        return None;
    }
    Some((src_ip, src_port, dst_port, &frame[42..34 + udp_len]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_frame_roundtrip_and_checksum() {
        let frame = build_udp_frame(
            [0x02, 0, 0, 0, 0, 1],
            [0x02, 0, 0, 0, 0, 2],
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            4000,
            8080,
            b"rust-kernel-ena",
        );
        let (src_ip, sport, dport, payload) = parse_udp_frame(&frame).expect("valid udp frame");
        assert_eq!(src_ip, [10, 0, 0, 1]);
        assert_eq!(sport, 4000);
        assert_eq!(dport, 8080);
        assert_eq!(payload, b"rust-kernel-ena");
    }
}
