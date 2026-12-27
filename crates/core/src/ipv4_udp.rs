use std::net::Ipv4Addr;
use thiserror::Error;

const IPV4_MIN_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpIpv4Packet<'a> {
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
    pub source_port: u16,
    pub destination_port: u16,
    pub payload: &'a [u8],
}

impl<'a> UdpIpv4Packet<'a> {
    pub fn parse(packet: &'a [u8]) -> Result<Self, Ipv4UdpError> {
        if packet.len() < IPV4_MIN_HEADER_LEN {
            return Err(Ipv4UdpError::Truncated);
        }

        if packet[0] >> 4 != 4 {
            return Err(Ipv4UdpError::NotIpv4);
        }

        let header_len = usize::from(packet[0] & 0x0f) * 4;
        if header_len < IPV4_MIN_HEADER_LEN || header_len > packet.len() {
            return Err(Ipv4UdpError::InvalidHeaderLength);
        }

        if packet[9] != 17 {
            return Err(Ipv4UdpError::UnsupportedProtocol(packet[9]));
        }

        let fragment_field = u16::from_be_bytes([packet[6], packet[7]]);
        if fragment_field & 0x3fff != 0 {
            return Err(Ipv4UdpError::Fragmented);
        }

        let total_len = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        if total_len < header_len + UDP_HEADER_LEN || total_len > packet.len() {
            return Err(Ipv4UdpError::InvalidTotalLength);
        }

        let udp_start = header_len;
        let udp_len = usize::from(u16::from_be_bytes([
            packet[udp_start + 4],
            packet[udp_start + 5],
        ]));
        if udp_len < UDP_HEADER_LEN || udp_len > total_len - header_len {
            return Err(Ipv4UdpError::InvalidUdpLength);
        }

        let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
        let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        let source_port =
            u16::from_be_bytes([packet[udp_start], packet[udp_start + 1]]);
        let destination_port =
            u16::from_be_bytes([packet[udp_start + 2], packet[udp_start + 3]]);

        Ok(Self {
            source,
            destination,
            source_port,
            destination_port,
            payload: &packet[udp_start + UDP_HEADER_LEN..udp_start + udp_len],
        })
    }
}

pub fn build_udp_ipv4_packet(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
) -> Result<Vec<u8>, Ipv4UdpError> {
    let udp_len = UDP_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(Ipv4UdpError::PayloadTooLarge)?;
    let total_len = IPV4_MIN_HEADER_LEN
        .checked_add(udp_len)
        .ok_or(Ipv4UdpError::PayloadTooLarge)?;

    if total_len > usize::from(u16::MAX) {
        return Err(Ipv4UdpError::PayloadTooLarge);
    }

    let mut packet = vec![0_u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = 17;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&destination.octets());

    let udp_start = IPV4_MIN_HEADER_LEN;
    packet[udp_start..udp_start + 2].copy_from_slice(&source_port.to_be_bytes());
    packet[udp_start + 2..udp_start + 4]
        .copy_from_slice(&destination_port.to_be_bytes());
    packet[udp_start + 4..udp_start + 6]
        .copy_from_slice(&(udp_len as u16).to_be_bytes());
    packet[udp_start + UDP_HEADER_LEN..].copy_from_slice(payload);

    let header_checksum = internet_checksum(&packet[..IPV4_MIN_HEADER_LEN]);
    packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());

    let udp_checksum = udp_ipv4_checksum(source, destination, &packet[udp_start..]);
    let encoded_udp_checksum = if udp_checksum == 0 { u16::MAX } else { udp_checksum };
    packet[udp_start + 6..udp_start + 8]
        .copy_from_slice(&encoded_udp_checksum.to_be_bytes());

    Ok(packet)
}

fn udp_ipv4_checksum(source: Ipv4Addr, destination: Ipv4Addr, udp: &[u8]) -> u16 {
    let mut sum = 0_u32;

    for pair in source.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    for pair in destination.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }

    sum += u32::from(17_u16);
    sum += udp.len() as u32;

    for chunk in udp.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from(chunk[0]) << 8
        };
        sum += u32::from(word);
    }

    finish_checksum(sum)
}

fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    for chunk in bytes.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from(chunk[0]) << 8
        };
        sum += u32::from(word);
    }
    finish_checksum(sum)
}

fn finish_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Ipv4UdpError {
    #[error("packet is truncated")]
    Truncated,
    #[error("packet is not IPv4")]
    NotIpv4,
    #[error("invalid IPv4 header length")]
    InvalidHeaderLength,
    #[error("IPv4 packet is not UDP (protocol {0})")]
    UnsupportedProtocol(u8),
    #[error("fragmented IPv4 packets are not supported by this adapter")]
    Fragmented,
    #[error("invalid IPv4 total length")]
    InvalidTotalLength,
    #[error("invalid UDP length")]
    InvalidUdpLength,
    #[error("UDP payload is too large for an IPv4 packet")]
    PayloadTooLarge,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_udp_ipv4_packet() {
        let source = Ipv4Addr::new(10, 0, 0, 2);
        let destination = Ipv4Addr::new(203, 0, 113, 8);
        let packet = build_udp_ipv4_packet(
            source,
            destination,
            40000,
            27015,
            b"game-datagram",
        )
        .expect("build packet");

        let parsed = UdpIpv4Packet::parse(&packet).expect("parse packet");
        assert_eq!(parsed.source, source);
        assert_eq!(parsed.destination, destination);
        assert_eq!(parsed.source_port, 40000);
        assert_eq!(parsed.destination_port, 27015);
        assert_eq!(parsed.payload, b"game-datagram");
        assert_eq!(internet_checksum(&packet[..20]), 0);
    }

    #[test]
    fn rejects_non_udp_packets() {
        let mut packet = build_udp_ipv4_packet(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(203, 0, 113, 8),
            1,
            2,
            b"x",
        )
        .expect("build packet");
        packet[9] = 6;
        assert_eq!(
            UdpIpv4Packet::parse(&packet),
            Err(Ipv4UdpError::UnsupportedProtocol(6))
        );
    }

    #[test]
    fn rejects_fragmented_packets() {
        let mut packet = build_udp_ipv4_packet(
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(203, 0, 113, 8),
            1,
            2,
            b"x",
        )
        .expect("build packet");
        packet[6] = 0x20;
        assert_eq!(UdpIpv4Packet::parse(&packet), Err(Ipv4UdpError::Fragmented));
    }

    #[test]
    fn rejects_payloads_that_exceed_ipv4_size() {
        let payload = vec![0; usize::from(u16::MAX)];
        assert_eq!(
            build_udp_ipv4_packet(
                Ipv4Addr::LOCALHOST,
                Ipv4Addr::BROADCAST,
                1,
                2,
                &payload
            ),
            Err(Ipv4UdpError::PayloadTooLarge)
        );
    }
}
