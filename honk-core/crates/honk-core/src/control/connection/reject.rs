//! Fast-fail `reject` / `reject(rst)` / `reject(icmp)` connection helpers.
//!
//! Unlike `block` (silent blackhole), `reject` actively notifies the client:
//! - TCP: `SO_LINGER = 0` prior to socket retirement emits an immediate `RST`
//!   (and `reject(icmp)` additionally sends a best-effort ICMP Port Unreachable).
//! - UDP: `reject` and `reject(icmp)` emit a best-effort RFC 792 / RFC 4443
//!   ICMP Destination/Port Unreachable datagram containing the reconstructed
//!   inner IP + 8-byte L4 header + up to 24 payload bytes.

use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};

use honk_config::Config;
use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use tokio::net::TcpStream;

use super::handoff::HandoffResult;
use crate::routing::{PredicateInput, Router};

const MAX_QUOTED_PAYLOAD_BYTES: usize = 24;

#[inline]
pub(in crate::control) fn is_reject_outbound(name: &str) -> bool {
    Config::is_builtin_reject_target(name)
}

/// Returns `true` when `router.simulate` with `domain: None` already resolves
/// deterministically across all possible SNI/Host values to a `reject*` target.
pub(super) fn should_skip_sniff_for_reject(
    router: &Router,
    original_dst: SocketAddr,
    client_addr: SocketAddr,
    protocol: &'static str,
    handoff: Option<&HandoffResult>,
) -> bool {
    let process_name = handoff.and_then(|ho| ho.process_name());
    let mac = handoff.and_then(|ho| ho.mac_address());
    let input = PredicateInput {
        domain: None,
        dst_ip: Some(original_dst.ip()),
        dst_port: Some(original_dst.port()),
        src_ip: Some(client_addr.ip()),
        src_port: Some(client_addr.port()),
        protocol,
        process_name: process_name.as_deref(),
        mac: mac.as_deref(),
        dscp: handoff.map(|ho| ho.dscp),
    };
    let steps = router.trace_steps();
    let deadline = Instant::now() + Duration::from_millis(50);
    router
        .simulate(input, steps, deadline)
        .ok()
        .and_then(|eval| eval.outbound)
        .is_some_and(is_reject_outbound)
}

/// Configure `SO_LINGER = 0` on `stream` so socket retirement emits an
/// immediate TCP `RST`, and optionally send a best-effort ICMP Port Unreachable
/// when `outbound_name == "reject(icmp)"`.
pub(super) fn reject_tcp_stream(
    stream: &TcpStream,
    outbound_name: &str,
    client_addr: SocketAddr,
    original_dst: SocketAddr,
    buffered_payload: &[u8],
) {
    if let Err(error) = SockRef::from(stream).set_linger(Some(Duration::ZERO)) {
        tracing::debug!(%error, %client_addr, %original_dst, "failed to set SO_LINGER=0 for TCP reject");
    }
    if outbound_name == "reject(icmp)" {
        send_icmp_port_unreachable(client_addr, original_dst, 6, buffered_payload);
    }
}

/// Best-effort RFC 792 (ICMPv4 Type 3 Code 3) / RFC 4443 (ICMPv6 Type 1 Code 4)
/// Port Unreachable sender. Gracefully no-ops on `EPERM` / `EACCES` or socket
/// errors in unprivileged environments.
pub(super) fn send_icmp_port_unreachable(
    client_addr: SocketAddr,
    original_dst: SocketAddr,
    l4proto: u8,
    payload: &[u8],
) {
    let Some((is_v6, packet, dest_sockaddr)) =
        build_icmp_port_unreachable_packet(client_addr, original_dst, l4proto, payload)
    else {
        return;
    };
    let socket = if is_v6 {
        Socket::new(Domain::IPV6, Type::RAW, Some(Protocol::ICMPV6))
    } else {
        Socket::new(Domain::IPV4, Type::RAW, Some(Protocol::ICMPV4))
    };
    let socket = match socket {
        Ok(sock) => sock,
        Err(error) => {
            tracing::trace!(%error, %client_addr, "skipping ICMP reject send (raw socket unavailable)");
            return;
        }
    };
    let _ = socket.set_nonblocking(true);
    if let Err(error) = socket.send_to(&packet, &dest_sockaddr) {
        tracing::trace!(%error, %client_addr, %original_dst, "ICMP port unreachable send failed");
    }
}

pub(crate) fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let &[last] = chunks.remainder() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn icmpv6_checksum(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, icmp_body: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in src.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    for chunk in dst.octets().chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    let len = icmp_body.len() as u32;
    sum += len >> 16;
    sum += len & 0xffff;
    sum += 58u32; // Next Header = IPPROTO_ICMPV6 (58)
    let mut chunks = icmp_body.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let &[last] = chunks.remainder() {
        sum += u32::from(u16::from_be_bytes([last, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_inner_l4_header(src_port: u16, dst_port: u16, l4proto: u8, full_payload_len: usize) -> [u8; 8] {
    let mut hdr = [0u8; 8];
    hdr[0..2].copy_from_slice(&src_port.to_be_bytes());
    hdr[2..4].copy_from_slice(&dst_port.to_be_bytes());
    if l4proto == 17 {
        let udp_len = 8usize.saturating_add(full_payload_len).min(u16::MAX as usize) as u16;
        hdr[4..6].copy_from_slice(&udp_len.to_be_bytes());
    }
    hdr
}

pub(crate) fn build_icmp_port_unreachable_packet(
    client_addr: SocketAddr,
    original_dst: SocketAddr,
    l4proto: u8,
    payload: &[u8],
) -> Option<(bool, Vec<u8>, SockAddr)> {
    let quoted = &payload[..payload.len().min(MAX_QUOTED_PAYLOAD_BYTES)];
    let l4_hdr = build_inner_l4_header(client_addr.port(), original_dst.port(), l4proto, payload.len());

    match (client_addr.ip().to_canonical(), original_dst.ip().to_canonical()) {
        (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) => {
            let mut inner_ip = [0u8; 20];
            inner_ip[0] = 0x45; // Version 4, IHL 5
            let total_len = (20usize + 8 + payload.len()).min(u16::MAX as usize) as u16;
            inner_ip[2..4].copy_from_slice(&total_len.to_be_bytes());
            inner_ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
            inner_ip[8] = 64; // TTL
            inner_ip[9] = l4proto;
            inner_ip[12..16].copy_from_slice(&src_ip.octets());
            inner_ip[16..20].copy_from_slice(&dst_ip.octets());
            let ip_csum = internet_checksum(&inner_ip);
            inner_ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            let mut pkt = Vec::with_capacity(8 + 20 + 8 + quoted.len());
            pkt.extend_from_slice(&[3, 3, 0, 0, 0, 0, 0, 0]); // Type 3 (Dest Unreach), Code 3 (Port Unreach)
            pkt.extend_from_slice(&inner_ip);
            pkt.extend_from_slice(&l4_hdr);
            pkt.extend_from_slice(quoted);
            let icmp_csum = internet_checksum(&pkt);
            pkt[2..4].copy_from_slice(&icmp_csum.to_be_bytes());

            let dest = SockAddr::from(SocketAddr::new(IpAddr::V4(src_ip), 0));
            Some((false, pkt, dest))
        }
        (IpAddr::V6(src_ip), IpAddr::V6(dst_ip)) => {
            let mut inner_ip6 = [0u8; 40];
            inner_ip6[0] = 0x60; // Version 6
            let payload_len = (8usize + payload.len()).min(u16::MAX as usize) as u16;
            inner_ip6[4..6].copy_from_slice(&payload_len.to_be_bytes());
            inner_ip6[6] = l4proto;
            inner_ip6[7] = 64; // Hop Limit
            inner_ip6[8..24].copy_from_slice(&src_ip.octets());
            inner_ip6[24..40].copy_from_slice(&dst_ip.octets());

            let mut pkt = Vec::with_capacity(8 + 40 + 8 + quoted.len());
            pkt.extend_from_slice(&[1, 4, 0, 0, 0, 0, 0, 0]); // Type 1 (Dest Unreach), Code 4 (Port Unreach)
            pkt.extend_from_slice(&inner_ip6);
            pkt.extend_from_slice(&l4_hdr);
            pkt.extend_from_slice(quoted);
            let csum = icmpv6_checksum(dst_ip, src_ip, &pkt);
            pkt[2..4].copy_from_slice(&csum.to_be_bytes());

            let scope_id = match client_addr {
                SocketAddr::V6(v6) => v6.scope_id(),
                SocketAddr::V4(_) => 0,
            };
            // Raw AF_INET6 sendto on Linux requires sin6_port == 0 to avoid EINVAL.
            let dest = SockAddr::from(SocketAddr::V6(SocketAddrV6::new(src_ip, 0, 0, scope_id)));
            Some((true, pkt, dest))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use honk_config::parser::parse_dae_config;

    #[test]
    fn test_is_reject_outbound() {
        assert!(is_reject_outbound("reject"));
        assert!(is_reject_outbound("reject(rst)"));
        assert!(is_reject_outbound("reject(icmp)"));
        assert!(!is_reject_outbound("block"));
        assert!(!is_reject_outbound("direct"));
        assert!(!is_reject_outbound("proxy"));
    }

    #[test]
    fn test_should_skip_sniff_for_reject_l4_and_domain_disagreement() {
        let cfg = parse_dae_config(
            r#"
routing {
    dport(853) -> reject(rst)
    domain(suffix: example.com) -> proxy
    l4proto(udp) && dport(443) -> reject(icmp)
    fallback: direct
}
"#,
        )
        .unwrap();
        let router = Router::from_config(&cfg.routing).unwrap();
        let client: SocketAddr = "192.168.1.50:54321".parse().unwrap();

        // dport(853) precedes all domain rules -> deterministic reject(rst) with 0ms sniff.
        assert!(should_skip_sniff_for_reject(
            &router,
            "1.1.1.1:853".parse().unwrap(),
            client,
            "tcp",
            None,
        ));

        // udp:443 follows `domain(suffix: example.com) -> proxy`, so SNI could route to proxy -> must NOT skip sniff!
        assert!(!should_skip_sniff_for_reject(
            &router,
            "1.1.1.1:443".parse().unwrap(),
            client,
            "udp",
            None,
        ));

        // When QUIC reject rule precedes domain rules, udp:443 skips sniff immediately.
        let quic_first = parse_dae_config(
            r#"
routing {
    l4proto(udp) && dport(443) -> reject(icmp)
    domain(suffix: example.com) -> proxy
    fallback: direct
}
"#,
        )
        .unwrap();
        let quic_router = Router::from_config(&quic_first.routing).unwrap();
        assert!(should_skip_sniff_for_reject(
            &quic_router,
            "1.1.1.1:443".parse().unwrap(),
            client,
            "udp",
            None,
        ));
    }

    #[test]
    fn test_build_icmpv4_port_unreachable_packet() {
        let client: SocketAddr = "192.168.1.10:51234".parse().unwrap();
        let dst: SocketAddr = "8.8.4.4:443".parse().unwrap();
        let payload = [0xaa_u8; 40];
        let (is_v6, pkt, sock_addr) =
            build_icmp_port_unreachable_packet(client, dst, 17, &payload).unwrap();
        assert!(!is_v6);
        assert_eq!(sock_addr.as_socket(), Some("192.168.1.10:0".parse().unwrap()));
        // 8B ICMP + 20B IPv4 + 8B UDP + 24B capped payload = 60 bytes
        assert_eq!(pkt.len(), 60);
        assert_eq!(pkt[0], 3); // Type 3
        assert_eq!(pkt[1], 3); // Code 3
        assert_eq!(internet_checksum(&pkt), 0, "outer ICMPv4 checksum must verify to 0");
        assert_eq!(internet_checksum(&pkt[8..28]), 0, "inner IPv4 checksum must verify to 0");
        assert_eq!(&pkt[20..24], &[192, 168, 1, 10]);
        assert_eq!(&pkt[24..28], &[8, 8, 4, 4]);
        assert_eq!(u16::from_be_bytes([pkt[28], pkt[29]]), 51234);
        assert_eq!(u16::from_be_bytes([pkt[30], pkt[31]]), 443);
        assert_eq!(&pkt[36..], &[0xaa_u8; 24]);
    }

    #[test]
    fn test_build_icmpv6_port_unreachable_packet() {
        let client: SocketAddr = "[2001:db8::10]:60001".parse().unwrap();
        let dst: SocketAddr = "[2001:4860:4860::8888]:443".parse().unwrap();
        let payload = b"quic-initial";
        let (is_v6, pkt, sock_addr) =
            build_icmp_port_unreachable_packet(client, dst, 17, payload).unwrap();
        assert!(is_v6);
        assert_eq!(sock_addr.as_socket(), Some("[2001:db8::10]:0".parse().unwrap()));
        // 8B ICMPv6 + 40B IPv6 + 8B UDP + 12B payload = 68 bytes
        assert_eq!(pkt.len(), 68);
        assert_eq!(pkt[0], 1); // Type 1
        assert_eq!(pkt[1], 4); // Code 4
        assert_eq!(pkt[8] >> 4, 6);
        assert_eq!(pkt[14], 17); // Next Header UDP
        assert_eq!(u16::from_be_bytes([pkt[48], pkt[49]]), 60001);
        assert_eq!(u16::from_be_bytes([pkt[50], pkt[51]]), 443);
        assert_eq!(&pkt[56..], payload);
    }

    #[test]
    fn test_send_icmp_port_unreachable_unprivileged_noop() {
        send_icmp_port_unreachable(
            "127.0.0.1:50000".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
            17,
            b"hello",
        );
    }
}
