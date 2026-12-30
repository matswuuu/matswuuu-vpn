//! Raw ICMP sockets and the "time exceeded" messages routers send back for a TTL-limited TCP
//! segment: which router, for which flow.

use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use etherparse::{
    icmpv4, icmpv6, Icmpv4Type, Icmpv6Slice, Icmpv6Type, IpNumber, LaxNetSlice, LaxSlicedPacket,
    TransportSlice,
};
use socket2::{Domain, Protocol, Socket, Type};

/// A TCP flow, as a router quotes it back.
#[derive(Debug, Clone, Copy)]
pub(super) struct Flow {
    /// The local address, when known (a flow is told apart by its port otherwise).
    pub(super) local_ip: Option<IpAddr>,
    pub(super) local_port: u16,
    pub(super) target: SocketAddr,
}

/// A raw socket for the ICMP of `target`'s family. Needs root or `CAP_NET_RAW`.
pub(super) fn socket(target: IpAddr) -> io::Result<Socket> {
    let (domain, protocol) = match target {
        IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4),
        IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6),
    };
    Socket::new(domain, Type::RAW, Some(protocol))
}

/// A datagram from `socket`, read into `buffer`, and its sender.
pub(super) fn recv<'b>(
    socket: &Socket,
    buffer: &'b mut [u8],
) -> io::Result<(&'b [u8], Option<SocketAddr>)> {
    // SAFETY: `MaybeUninit<u8>` has `u8`'s layout, and `recv_from` only writes to it.
    let uninit = unsafe {
        std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast::<MaybeUninit<u8>>(), buffer.len())
    };
    let (len, source) = socket.recv_from(uninit)?;
    let datagram = buffer.get(..len).ok_or_else(|| {
        io::Error::other("recv_from reported more bytes than it was given room for")
    })?;
    Ok((datagram, source.as_socket()))
}

/// Throw away what `socket` has queued.
pub(super) fn drain(socket: &Socket) -> io::Result<()> {
    let timeout = socket.read_timeout()?;
    socket.set_nonblocking(true)?;
    let mut buffer = [0u8; 65_535];
    let drained = loop {
        match recv(socket, &mut buffer) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break Ok(()),
            Err(e) => break Err(e),
        }
    };
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(timeout)?;
    drained
}

/// The router that says `flow` expired, if one does within `timeout`.
pub(super) fn wait_for_time_exceeded(
    socket: &Socket,
    flow: Flow,
    timeout: Duration,
) -> io::Result<Option<IpAddr>> {
    let deadline = Instant::now() + timeout;
    let mut buffer = [0u8; 65_535];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        socket.set_read_timeout(Some(remaining))?;
        match recv(socket, &mut buffer) {
            Ok((datagram, source)) => {
                if let Some(router) = time_exceeded(datagram, source, flow) {
                    return Ok(Some(router));
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                return Ok(None);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// The router that sent `packet` if it says `flow`'s segment expired. Raw IPv6 sockets
/// deliver ICMPv6 without the IPv6 header; `source` is the router then.
pub(super) fn time_exceeded(
    packet: &[u8],
    source: Option<SocketAddr>,
    flow: Flow,
) -> Option<IpAddr> {
    let (quoted, router) = match flow.target {
        SocketAddr::V4(_) => {
            let outer = LaxSlicedPacket::from_ip(packet).ok()?;
            let Some(LaxNetSlice::Ipv4(ip)) = &outer.net else {
                return None;
            };
            let router = IpAddr::V4(ip.header().source_addr());
            let Some(TransportSlice::Icmpv4(icmp)) = outer.transport else {
                return None;
            };
            if !matches!(
                icmp.icmp_type(),
                Icmpv4Type::TimeExceeded(icmpv4::TimeExceededCode::TtlExceededInTransit)
            ) {
                return None;
            }
            (icmp.payload(), Some(router))
        }
        SocketAddr::V6(_) => {
            let (icmp, router) = if packet.first().map(|b| b >> 4) == Some(6) {
                let outer = LaxSlicedPacket::from_ip(packet).ok()?;
                let Some(LaxNetSlice::Ipv6(ip)) = &outer.net else {
                    return None;
                };
                let router = IpAddr::V6(ip.header().source_addr());
                let Some(TransportSlice::Icmpv6(icmp)) = outer.transport else {
                    return None;
                };
                (icmp, Some(router))
            } else {
                (Icmpv6Slice::from_slice(packet).ok()?, None)
            };
            if !matches!(
                icmp.icmp_type(),
                Icmpv6Type::TimeExceeded(icmpv6::TimeExceededCode::HopLimitExceeded)
            ) {
                return None;
            }
            (icmp.payload(), router)
        }
    };
    if !quotes(quoted, flow) {
        return None;
    }
    router.or_else(|| source.map(|s| s.ip()))
}

/// `packet` (the start of an expired IP packet) is a TCP segment of `flow`.
fn quotes(packet: &[u8], flow: Flow) -> bool {
    let Ok(quoted) = LaxSlicedPacket::from_ip(packet) else {
        return false;
    };
    let (source, destination, payload) = match &quoted.net {
        Some(LaxNetSlice::Ipv4(ip)) if ip.payload().ip_number == IpNumber::TCP => (
            IpAddr::V4(ip.header().source_addr()),
            IpAddr::V4(ip.header().destination_addr()),
            ip.payload().payload,
        ),
        Some(LaxNetSlice::Ipv6(ip)) if ip.payload().ip_number == IpNumber::TCP => (
            IpAddr::V6(ip.header().source_addr()),
            IpAddr::V6(ip.header().destination_addr()),
            ip.payload().payload,
        ),
        _ => return false,
    };
    let Some([sp0, sp1, dp0, dp1]) = payload.get(..4).and_then(|p| <[u8; 4]>::try_from(p).ok())
    else {
        return false;
    };
    destination == flow.target.ip()
        && flow.local_ip.is_none_or(|local| local == source)
        && u16::from_be_bytes([sp0, sp1]) == flow.local_port
        && u16::from_be_bytes([dp0, dp1]) == flow.target.port()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flow(local: &str, port: u16, target: &str) -> Flow {
        Flow {
            local_ip: Some(local.parse().unwrap()),
            local_port: port,
            target: target.parse().unwrap(),
        }
    }

    /// An ICMPv4 time exceeded from 198.51.100.1 quoting 192.0.2.10:45000 → 203.0.113.10:443.
    fn v4_time_exceeded(quoted_port: u16) -> Vec<u8> {
        let mut packet = vec![0; 20 + 8 + 20 + 4];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&52u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = IpNumber::ICMP.0;
        packet[12..16].copy_from_slice(&[198, 51, 100, 1]);
        packet[20] = 11;
        packet[28] = 0x45;
        packet[30..32].copy_from_slice(&24u16.to_be_bytes());
        packet[36] = 1;
        packet[37] = IpNumber::TCP.0;
        packet[40..44].copy_from_slice(&[192, 0, 2, 10]);
        packet[44..48].copy_from_slice(&[203, 0, 113, 10]);
        packet[48..50].copy_from_slice(&45_000u16.to_be_bytes());
        packet[50..52].copy_from_slice(&quoted_port.to_be_bytes());
        packet
    }

    #[test]
    fn matches_an_ipv4_quote_by_its_flow() {
        let packet = v4_time_exceeded(443);
        let router = Some("198.51.100.1".parse().unwrap());
        assert_eq!(
            time_exceeded(
                &packet,
                None,
                flow("192.0.2.10", 45_000, "203.0.113.10:443")
            ),
            router
        );
        let any_local = Flow {
            local_ip: None,
            ..flow("192.0.2.10", 45_000, "203.0.113.10:443")
        };
        assert_eq!(time_exceeded(&packet, None, any_local), router);
        assert_eq!(
            time_exceeded(
                &packet,
                None,
                flow("192.0.2.10", 45_001, "203.0.113.10:443")
            ),
            None
        );
        assert_eq!(
            time_exceeded(
                &v4_time_exceeded(444),
                None,
                flow("192.0.2.10", 45_000, "203.0.113.10:443")
            ),
            None
        );
    }

    #[test]
    fn matches_a_headerless_ipv6_quote_from_its_sender() {
        let mut packet = vec![0; 8 + 40 + 4];
        packet[0] = 3;
        packet[8] = 0x60;
        packet[14] = IpNumber::TCP.0;
        let local: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let target: std::net::Ipv6Addr = "2001:db8::10".parse().unwrap();
        packet[16..32].copy_from_slice(&local.octets());
        packet[32..48].copy_from_slice(&target.octets());
        packet[48..50].copy_from_slice(&45_000u16.to_be_bytes());
        packet[50..52].copy_from_slice(&443u16.to_be_bytes());
        let router: SocketAddr = "[2001:db8::ff]:0".parse().unwrap();
        let flow = flow("2001:db8::1", 45_000, "[2001:db8::10]:443");
        assert_eq!(
            time_exceeded(&packet, Some(router), flow),
            Some(router.ip())
        );
        packet[50..52].copy_from_slice(&444u16.to_be_bytes());
        assert_eq!(time_exceeded(&packet, Some(router), flow), None);
    }
}
