//! A TCP traceroute to port 443 of a target, only the few hops past the network's DPI: an
//! address the DPI blocks gets no answer from them (its SYNs are dropped there), while any
//! other gets a "time exceeded", a reset or a connection.
//!
//! Needs raw ICMP sockets (root, or `CAP_NET_RAW` on Linux).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use polling::{Event, Events, Poller};
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use super::icmp::{self, Flow};

const HTTPS_PORT: u16 = 443;
const HOP_TIMEOUT: Duration = Duration::from_secs(1);
/// Hops past the DPI tried.
pub(super) const HOP_LIMIT: u8 = 3;
/// SYNs sent per hop.
const RETRIES: u8 = 3;

/// How far the traceroute got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TracerouteOutcome {
    /// Reset at `hop`.
    Rst { hop: u8 },
    /// Connected with `hop` hops.
    Connected { hop: u8 },
    /// A router at `hop` answered.
    IcmpTimeExceeded { hop: u8 },
    /// Nothing answered.
    Timeout,
}

/// Trace `target` from `start_hop` on, [`HOP_LIMIT`] hops.
pub(crate) async fn past_dpi(target: IpAddr, start_hop: u8) -> Result<TracerouteOutcome, String> {
    tokio::task::spawn_blocking(move || trace(target, start_hop))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

fn trace(target: IpAddr, start_hop: u8) -> io::Result<TracerouteOutcome> {
    let receiver = icmp::socket(target)?;
    let destination = SockAddr::from(SocketAddr::new(target, HTTPS_PORT));
    for ttl in (0..HOP_LIMIT).map_while(|offset| start_hop.checked_add(offset)) {
        let mut attempts = Vec::with_capacity(usize::from(RETRIES));
        let mut last_error = None;
        for _ in 0..RETRIES {
            let tcp = syn_socket(target, ttl)?;
            if let Err(e) = tcp.connect(&destination) {
                if e.kind() == io::ErrorKind::ConnectionRefused {
                    return Ok(TracerouteOutcome::Rst { hop: ttl });
                }
                if !connect_in_progress(&e) {
                    last_error = Some(e);
                    continue;
                }
            }
            let port = tcp.local_addr()?.as_socket().map_or(0, |a| a.port());
            attempts.push((tcp, port));
        }
        if attempts.is_empty() {
            return Err(last_error.unwrap_or_else(|| io::Error::other("no traceroute attempts")));
        }
        match wait(&receiver, &attempts, target)? {
            Some(Reply::Expired) => return Ok(TracerouteOutcome::IcmpTimeExceeded { hop: ttl }),
            Some(Reply::Rst) => return Ok(TracerouteOutcome::Rst { hop: ttl }),
            Some(Reply::Connected) => return Ok(TracerouteOutcome::Connected { hop: ttl }),
            None => {}
        }
    }
    Ok(TracerouteOutcome::Timeout)
}

/// A non-blocking TCP socket whose SYN leaves with `ttl`.
fn syn_socket(target: IpAddr, ttl: u8) -> io::Result<Socket> {
    let (domain, unspecified) = match target {
        IpAddr::V4(_) => (Domain::IPV4, IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        IpAddr::V6(_) => (Domain::IPV6, IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
    };
    let tcp = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    tcp.set_nonblocking(true)?;
    match target {
        IpAddr::V4(_) => tcp.set_ttl_v4(u32::from(ttl))?,
        IpAddr::V6(_) => tcp.set_unicast_hops_v6(u32::from(ttl))?,
    }
    tcp.bind(&SocketAddr::new(unspecified, 0).into())?;
    Ok(tcp)
}

fn connect_in_progress(error: &io::Error) -> bool {
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::EINPROGRESS) {
        return true;
    }
    error.kind() == io::ErrorKind::WouldBlock
}

enum Reply {
    Expired,
    Rst,
    Connected,
}

const ICMP_KEY: usize = 0;

/// The first reply to any of `attempts` within [`HOP_TIMEOUT`].
fn wait(
    receiver: &Socket,
    attempts: &[(Socket, u16)],
    target: IpAddr,
) -> io::Result<Option<Reply>> {
    let poller = Poller::new()?;
    // SAFETY: the sockets outlive their registration: they are deleted from `poller` below,
    // and `poller` itself is dropped before them when adding fails.
    unsafe {
        poller.add(receiver, Event::readable(ICMP_KEY))?;
        for (key, (tcp, _)) in attempts.iter().enumerate() {
            poller.add(tcp, Event::writable(key + 1))?;
        }
    }
    let reply = wait_on(&poller, receiver, attempts, target);
    for (tcp, _) in attempts {
        // korsai-ignore[silent-error]: deregistering only fails for sockets never added, and `poller` goes away with this function anyway
        drop(poller.delete(tcp));
    }
    drop(poller.delete(receiver));
    reply
}

fn wait_on(
    poller: &Poller,
    receiver: &Socket,
    attempts: &[(Socket, u16)],
    target: IpAddr,
) -> io::Result<Option<Reply>> {
    let deadline = Instant::now() + HOP_TIMEOUT;
    let mut pending = vec![true; attempts.len()];
    let mut buffer = [0u8; 2048];
    let mut events = Events::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(None);
        }
        events.clear();
        match poller.wait(&mut events, Some(remaining)) {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        for event in events.iter().filter(|e| e.key != ICMP_KEY) {
            let at = event.key - 1;
            let (Some(waiting), Some((tcp, _))) = (pending.get_mut(at), attempts.get(at)) else {
                continue;
            };
            if !*waiting {
                continue;
            }
            match tcp.take_error()? {
                None => return Ok(Some(Reply::Connected)),
                Some(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    return Ok(Some(Reply::Rst))
                }
                Some(_) => *waiting = false,
            }
        }
        if events.iter().any(|e| e.key == ICMP_KEY) {
            match icmp::recv(receiver, &mut buffer) {
                Ok((datagram, source)) => {
                    let expired = attempts.iter().any(|(_, port)| {
                        let flow = Flow {
                            local_ip: None,
                            local_port: *port,
                            target: SocketAddr::new(target, HTTPS_PORT),
                        };
                        icmp::time_exceeded(datagram, source, flow).is_some()
                    });
                    if expired {
                        return Ok(Some(Reply::Expired));
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
            poller.modify(receiver, Event::readable(ICMP_KEY))?;
        }
    }
}
