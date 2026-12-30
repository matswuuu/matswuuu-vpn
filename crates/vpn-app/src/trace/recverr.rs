//! Probes on Linux and Android: a UDP datagram per probe, each from its own socket with
//! `IP_RECVERR`, so the ICMP error it causes (a router's "time exceeded", the node's "port
//! unreachable") is queued on that socket, with who sent it. Unlike raw ICMP, this needs no
//! privileges (it is how `traceroute` works unprivileged).

use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

use super::{Answer, Context, MAX_HOPS, TRIES, WAIT};

/// The first port probed, as traceroute's: each probe has its own port above it.
const BASE_PORT: u16 = 33434;
/// Between one round of probes (one at each distance) and the next.
const ROUND_GAP: Duration = Duration::from_millis(40);
/// What a probe carries.
const PAYLOAD: &[u8] = b"matswuuu-vpn trace";

/// `sock_extended_err.ee_origin` for ICMP and ICMPv6 errors.
const ORIGIN_ICMP: u8 = 2;
const ORIGIN_ICMP6: u8 = 3;
/// ICMP: time exceeded, destination unreachable.
const ICMP_TIME_EXCEEDED: u8 = 11;
const ICMP_UNREACHABLE: u8 = 3;
/// ICMPv6: destination unreachable, time exceeded.
const ICMP6_UNREACHABLE: u8 = 1;
const ICMP6_TIME_EXCEEDED: u8 = 3;
/// The size of `struct sock_extended_err`, before the sender's address.
const EXTENDED_ERR_LEN: usize = 16;

struct Probe {
    ttl: u8,
    round: u8,
    socket: UdpSocket,
    sent: Option<Instant>,
    done: bool,
}

pub(super) async fn probe(target: IpAddr, context: &Context) -> io::Result<Vec<Answer>> {
    let probes = tokio::task::spawn_blocking(move || open(target))
        .await
        .map_err(io::Error::other)??;
    // With a VPN that doesn't leave this app out (AmneziaWG), the probes would go into it.
    #[cfg(target_os = "android")]
    {
        use tauri_plugin_vpn_tunnel::VpnTunnelExt;
        let fds: Vec<i32> = probes.iter().map(|p| p.socket.as_raw_fd()).collect();
        // False or an error only means no VPN is up to keep them out of.
        let _ = context.app.vpn_tunnel().protect(&fds).await;
    }
    let _ = context;
    tokio::task::spawn_blocking(move || run(probes, target))
        .await
        .map_err(io::Error::other)?
}

/// A socket for each probe, `TRIES` rounds of one at each distance.
fn open(target: IpAddr) -> io::Result<Vec<Probe>> {
    let any = match target {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let mut probes = Vec::with_capacity(usize::from(MAX_HOPS) * usize::from(TRIES));
    for round in 0..TRIES {
        for ttl in 1..=MAX_HOPS {
            let socket = UdpSocket::bind(SocketAddr::new(any, 0))?;
            socket.set_nonblocking(true)?;
            let fd = socket.as_raw_fd();
            match target {
                IpAddr::V4(_) => {
                    socket.set_ttl(u32::from(ttl))?;
                    set_option(fd, libc::IPPROTO_IP, libc::IP_RECVERR, 1)?;
                }
                IpAddr::V6(_) => {
                    set_option(
                        fd,
                        libc::IPPROTO_IPV6,
                        libc::IPV6_UNICAST_HOPS,
                        i32::from(ttl),
                    )?;
                    set_option(fd, libc::IPPROTO_IPV6, libc::IPV6_RECVERR, 1)?;
                }
            }
            probes.push(Probe {
                ttl,
                round,
                socket,
                sent: None,
                done: false,
            });
        }
    }
    Ok(probes)
}

fn set_option(fd: RawFd, level: i32, name: i32, value: i32) -> io::Result<()> {
    // SAFETY: `value` is an int, as these options take, and lives through the call.
    let r = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            size_of::<i32>() as libc::socklen_t,
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Send the rounds of probes, a little apart, and read what comes back until every probe up
/// to the target has an answer or [`WAIT`] is over.
fn run(mut probes: Vec<Probe>, target: IpAddr) -> io::Result<Vec<Answer>> {
    let started = Instant::now();
    let deadline = started + WAIT;
    let mut answers = Vec::new();
    // Only sent probes are polled: a negative fd is skipped.
    let mut polled: Vec<libc::pollfd> = probes
        .iter()
        .map(|_| libc::pollfd {
            fd: -1,
            events: libc::POLLERR,
            revents: 0,
        })
        .collect();
    let mut rounds_sent = 0u8;
    loop {
        let now = Instant::now();
        let next_round = started + ROUND_GAP * u32::from(rounds_sent);
        if rounds_sent < TRIES && now >= next_round {
            for (probe, poll) in probes.iter_mut().zip(&mut polled) {
                if probe.round != rounds_sent {
                    continue;
                }
                let port =
                    BASE_PORT + u16::from(probe.round) * u16::from(MAX_HOPS) + u16::from(probe.ttl);
                match probe.socket.send_to(PAYLOAD, SocketAddr::new(target, port)) {
                    Ok(_) => {
                        probe.sent = Some(Instant::now());
                        poll.fd = probe.socket.as_raw_fd();
                    }
                    // No route at all, or the like: this probe has nothing to wait for.
                    Err(_) => probe.done = true,
                }
            }
            rounds_sent += 1;
            continue;
        }
        if rounds_sent == TRIES && finished(&probes, &answers, target) {
            break;
        }
        if now >= deadline {
            break;
        }
        let until = if rounds_sent < TRIES {
            next_round.min(deadline)
        } else {
            deadline
        };
        let timeout = i32::try_from(until.saturating_duration_since(now).as_millis())
            .unwrap_or(i32::MAX)
            .max(1);
        // SAFETY: `polled` is a live, mutable array of `polled.len()` pollfds.
        let ready =
            unsafe { libc::poll(polled.as_mut_ptr(), polled.len() as libc::nfds_t, timeout) };
        if ready < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        for (probe, poll) in probes.iter_mut().zip(&mut polled) {
            if poll.revents == 0 {
                continue;
            }
            poll.revents = 0;
            while let Some(error) = read_error(probe.socket.as_raw_fd())? {
                let (Some(sent), false) = (probe.sent, probe.done) else {
                    continue;
                };
                let rtt = sent.elapsed();
                probe.done = true;
                if let Some(from) = error.hop() {
                    answers.push(Answer {
                        ttl: probe.ttl,
                        from,
                        rtt,
                    });
                }
            }
            if probe.done {
                poll.fd = -1;
            }
        }
    }
    Ok(answers)
}

/// Every probe up to where the target answered has its answer.
fn finished(probes: &[Probe], answers: &[Answer], target: IpAddr) -> bool {
    let reached = answers
        .iter()
        .filter(|a| a.from == target)
        .map(|a| a.ttl)
        .min()
        .unwrap_or(u8::MAX);
    probes.iter().filter(|p| p.ttl <= reached).all(|p| p.done)
}

/// An error queued on a socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Queued {
    origin: u8,
    kind: u8,
    code: u8,
    /// Who sent the ICMP error.
    offender: Option<IpAddr>,
}

impl Queued {
    /// The router (or the target) that answered, for an error that is an answer to a probe.
    fn hop(self) -> Option<IpAddr> {
        let answer = match self.origin {
            ORIGIN_ICMP => matches!(self.kind, ICMP_TIME_EXCEEDED | ICMP_UNREACHABLE),
            ORIGIN_ICMP6 => matches!(self.kind, ICMP6_TIME_EXCEEDED | ICMP6_UNREACHABLE),
            _ => false,
        };
        let _ = self.code;
        if answer {
            self.offender
        } else {
            None
        }
    }
}

/// The next error queued on `fd`, if any.
fn read_error(fd: RawFd) -> io::Result<Option<Queued>> {
    let mut data = [0u8; 64];
    // Aligned for the control messages' headers.
    let mut control = [0u64; 64];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // SAFETY: an all-zero msghdr is a valid empty one.
    let mut msg: libc::msghdr = unsafe { MaybeUninit::zeroed().assume_init() };
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = size_of_val(&control) as _;
    // SAFETY: `msg` points at `iov` and `control`, which live through the call.
    let r = unsafe { libc::recvmsg(fd, &raw mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
    if r < 0 {
        let e = io::Error::last_os_error();
        return match e.kind() {
            io::ErrorKind::WouldBlock => Ok(None),
            io::ErrorKind::Interrupted => read_error(fd),
            _ => Err(e),
        };
    }
    let mut found = None;
    // SAFETY: `msg` was filled by recvmsg; the CMSG macros walk its control buffer within
    // `msg_controllen`, and each message's data is `cmsg_len` minus its header long.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&raw const msg);
        while !cmsg.is_null() {
            let header = &*cmsg;
            let start = libc::CMSG_DATA(cmsg);
            let len = (header.cmsg_len as usize).saturating_sub(libc::CMSG_LEN(0) as usize);
            let bytes = std::slice::from_raw_parts(start, len);
            let recverr = (header.cmsg_level == libc::IPPROTO_IP
                && header.cmsg_type == libc::IP_RECVERR)
                || (header.cmsg_level == libc::IPPROTO_IPV6
                    && header.cmsg_type == libc::IPV6_RECVERR);
            if recverr {
                found = parse_extended_err(bytes);
            }
            cmsg = libc::CMSG_NXTHDR(&raw const msg, cmsg);
        }
    }
    // An error without its details (it shouldn't happen): it still ends the probe.
    Ok(Some(found.unwrap_or(Queued {
        origin: 0,
        kind: 0,
        code: 0,
        offender: None,
    })))
}

/// A `struct sock_extended_err` and the sender's address right after it (`SO_EE_OFFENDER`).
fn parse_extended_err(bytes: &[u8]) -> Option<Queued> {
    let (head, address) = bytes.split_at_checked(EXTENDED_ERR_LEN)?;
    let [_, _, _, _, origin, kind, code, ..] = *head else {
        return None;
    };
    let family = address
        .get(..2)
        .and_then(|f| <[u8; 2]>::try_from(f).ok())
        .map(|f| i32::from(u16::from_ne_bytes(f)));
    let offender = match family {
        Some(libc::AF_INET) => address
            .get(4..8)
            .and_then(|a| <[u8; 4]>::try_from(a).ok())
            .map(|a| IpAddr::V4(a.into())),
        Some(libc::AF_INET6) => address
            .get(8..24)
            .and_then(|a| <[u8; 16]>::try_from(a).ok())
            .map(|a| {
                let v6 = Ipv6Addr::from(a);
                v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)
            }),
        _ => None,
    };
    Some(Queued {
        origin,
        kind,
        code,
        offender,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn extended_err(origin: u8, kind: u8, family: i32, address: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0u8; EXTENDED_ERR_LEN];
        bytes[0..4].copy_from_slice(&113u32.to_ne_bytes());
        bytes[4] = origin;
        bytes[5] = kind;
        bytes.extend_from_slice(&(family as u16).to_ne_bytes());
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(address);
        bytes
    }

    #[test]
    fn reads_the_router_of_a_time_exceeded() {
        let mut v4 = vec![198, 51, 100, 1];
        v4.extend_from_slice(&[0; 8]);
        let q = parse_extended_err(&extended_err(
            ORIGIN_ICMP,
            ICMP_TIME_EXCEEDED,
            libc::AF_INET,
            &v4,
        ))
        .unwrap();
        assert_eq!(q.hop(), Some("198.51.100.1".parse().unwrap()));

        let mut v6 = vec![0; 4];
        v6.extend_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        let q = parse_extended_err(&extended_err(
            ORIGIN_ICMP6,
            ICMP6_TIME_EXCEEDED,
            libc::AF_INET6,
            &v6,
        ))
        .unwrap();
        assert_eq!(q.hop(), Some("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn a_local_error_is_no_hop() {
        let q = parse_extended_err(&extended_err(1, 0, libc::AF_UNSPEC, &[0; 12])).unwrap();
        assert_eq!(q.hop(), None);
        assert_eq!(parse_extended_err(&[0; 8]), None);
    }

    /// The real thing, against the loopback: its "port unreachable" comes from the target.
    #[tokio::test]
    async fn traces_the_loopback() {
        let target: IpAddr = "127.0.0.1".parse().unwrap();
        let probes = open(target).unwrap();
        let answers = tokio::task::spawn_blocking(move || run(probes, target))
            .await
            .unwrap()
            .unwrap();
        let first = answers
            .iter()
            .filter(|a| a.from == target)
            .map(|a| a.ttl)
            .min();
        assert_eq!(first, Some(1));
    }
}
