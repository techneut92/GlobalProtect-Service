//! ICMP echoes in IPv4 and IPv6 packets: what the device sends, the probes
//! of the engines, and the gateway's answers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const ICMP: u8 = 1;
const ICMPV6: u8 = 58;

/// An ICMP echo request or reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Echo {
  pub source: IpAddr,
  pub destination: IpAddr,
  pub request: bool,
  pub id: u16,
  pub seq: u16,
  pub payload: Vec<u8>,
}

impl Echo {
  /// The echo `packet` carries, if it is one.
  pub fn parse(packet: &[u8]) -> Option<Echo> {
    match packet.first()? >> 4 {
      4 => {
        let header = usize::from(packet[0] & 0x0f) * 4;
        let total = usize::from(u16::from_be_bytes([*packet.get(2)?, *packet.get(3)?]));
        if header < 20 || packet.len() < header + 8 || packet[9] != ICMP || total > packet.len() || total < header + 8 {
          return None;
        }
        let icmp = &packet[header..total];
        let request = match icmp[0] {
          8 => true,
          0 => false,
          _ => return None,
        };
        Some(Echo {
          source: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?)),
          destination: IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?)),
          request,
          id: u16::from_be_bytes([icmp[4], icmp[5]]),
          seq: u16::from_be_bytes([icmp[6], icmp[7]]),
          payload: icmp[8..].to_vec(),
        })
      }
      6 => {
        let length = usize::from(u16::from_be_bytes([*packet.get(4)?, *packet.get(5)?]));
        if packet.len() < 48 || packet[6] != ICMPV6 || 40 + length > packet.len() || length < 8 {
          return None;
        }
        let icmp = &packet[40..40 + length];
        let request = match icmp[0] {
          128 => true,
          129 => false,
          _ => return None,
        };
        Some(Echo {
          source: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?)),
          destination: IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?)),
          request,
          id: u16::from_be_bytes([icmp[4], icmp[5]]),
          seq: u16::from_be_bytes([icmp[6], icmp[7]]),
          payload: icmp[8..].to_vec(),
        })
      }
      _ => None,
    }
  }

  /// The packet: an IPv4 one with TTL 64 and DF, or an IPv6 one with hop
  /// limit 64, both with valid checksums.
  pub fn packet(&self) -> Vec<u8> {
    let mut icmp = Vec::with_capacity(8 + self.payload.len());
    let kind = match (self.source, self.request) {
      (IpAddr::V4(_), true) => 8,
      (IpAddr::V4(_), false) => 0,
      (IpAddr::V6(_), true) => 128,
      (IpAddr::V6(_), false) => 129,
    };
    icmp.extend([kind, 0, 0, 0]);
    icmp.extend(self.id.to_be_bytes());
    icmp.extend(self.seq.to_be_bytes());
    icmp.extend(&self.payload);
    match (self.source, self.destination) {
      (IpAddr::V4(source), IpAddr::V4(destination)) => {
        let sum = checksum(&[&icmp]);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        let total = (20 + icmp.len()) as u16;
        let mut packet = vec![0x45, 0];
        packet.extend(total.to_be_bytes());
        packet.extend(self.seq.to_be_bytes());
        packet.extend([0x40, 0, 64, ICMP, 0, 0]);
        packet.extend(source.octets());
        packet.extend(destination.octets());
        let sum = checksum(&[&packet]);
        packet[10..12].copy_from_slice(&sum.to_be_bytes());
        packet.extend(icmp);
        packet
      }
      (IpAddr::V6(source), IpAddr::V6(destination)) => {
        let length = (icmp.len() as u32).to_be_bytes();
        let sum = checksum(&[
          &source.octets(),
          &destination.octets(),
          &length,
          &[0, 0, 0, ICMPV6],
          &icmp,
        ]);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        let mut packet = vec![0x60, 0, 0, 0];
        packet.extend((icmp.len() as u16).to_be_bytes());
        packet.extend([ICMPV6, 64]);
        packet.extend(source.octets());
        packet.extend(destination.octets());
        packet.extend(icmp);
        packet
      }
      _ => panic!("an echo between two address families"),
    }
  }

  /// The reply to this request: the addresses swapped, the rest kept.
  pub fn reply(&self) -> Echo {
    Echo {
      source: self.destination,
      destination: self.source,
      request: false,
      ..self.clone()
    }
  }
}

/// The internet checksum over the concatenation of `parts`, each of which
/// but the last has an even length.
pub fn checksum(parts: &[&[u8]]) -> u16 {
  let mut sum = 0u32;
  for part in parts {
    let (words, rest) = part.as_chunks::<2>();
    for word in words {
      sum += u32::from(u16::from_be_bytes(*word));
    }
    if let [last] = rest {
      sum += u32::from(*last) << 8;
    }
  }
  while sum > 0xffff {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  !(sum as u16)
}

#[cfg(test)]
mod tests {
  use super::*;

  fn echo(source: &str, destination: &str) -> Echo {
    Echo {
      source: source.parse().unwrap(),
      destination: destination.parse().unwrap(),
      request: true,
      id: 0x4747,
      seq: 3,
      payload: b"monitor\0\0pan ha ".to_vec(),
    }
  }

  #[test]
  fn an_ipv4_echo_has_valid_checksums_and_reads_back() {
    let request = echo("10.0.0.2", "10.99.0.1");
    let packet = request.packet();
    assert_eq!(packet.len(), 20 + 8 + 16);
    assert_eq!(checksum(&[&packet[..20]]), 0, "IP header");
    assert_eq!(checksum(&[&packet[20..]]), 0, "ICMP");
    assert_eq!(Echo::parse(&packet), Some(request.clone()));

    let reply = Echo::parse(&request.reply().packet()).unwrap();
    assert!(!reply.request);
    assert_eq!(reply.source, request.destination);
    assert_eq!(reply.payload, request.payload);
  }

  #[test]
  fn an_ipv6_echo_has_a_valid_checksum_with_the_pseudo_header() {
    let request = echo("fd00::2", "fd00::1");
    let packet = request.packet();
    let length = ((packet.len() - 40) as u32).to_be_bytes();
    assert_eq!(
      checksum(&[&packet[8..24], &packet[24..40], &length, &[0, 0, 0, 58], &packet[40..]]),
      0
    );
    assert_eq!(Echo::parse(&packet), Some(request));
  }

  #[test]
  fn other_packets_are_no_echo() {
    assert_eq!(Echo::parse(b"E ping"), None);
    assert_eq!(Echo::parse(&[]), None);
    let mut udp = echo("10.0.0.2", "10.99.0.9").packet();
    udp[9] = 17;
    assert_eq!(Echo::parse(&udp), None);
    let mut short = echo("10.0.0.2", "10.99.0.9").packet();
    short.truncate(25);
    assert_eq!(Echo::parse(&short), None);
  }
}
