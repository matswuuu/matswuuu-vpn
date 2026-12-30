//! Where the network's DPI (TSPU) is: how many hops out. A connection to a known host sends a
//! ClientHello for a blocked name (which DPI flags), then a segment with a growing TTL. Routers
//! before the DPI answer "time exceeded"; past it the flagged flow is dropped, so the last hop
//! that answers is the DPI's. When a reset ends the flow first, or nothing answers, separate
//! ClientHellos with a limited TTL find where a blocked name, unlike a harmless one, is reset
//! or dropped (`calibration`).
//!
//! Needs raw sockets (root, or `CAP_NET_RAW` on Linux); without them nothing is found.

use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::calibration;
use super::icmp::{self, Flow};
use super::ttl::{client_hello, set_ttl, CONNECT_TIMEOUT, HOP_TIMEOUT};

/// A name the DPI flags: blocked in Russia.
const BLOCKED_SNI: &str = "rutracker.org";
/// A host far enough out (hil-speed.hetzner.com).
const TARGET_V4: SocketAddr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(5, 78, 7, 195), 443));
const TARGET_V6: SocketAddr = SocketAddr::V6(SocketAddrV6::new(
    Ipv6Addr::new(0x2a01, 0x4ff, 0x1ef, 0, 0, 0, 0xfa57, 1),
    443,
    0,
    0,
));
const MAX_TTL: u8 = 15;
/// The TTL-limited segment, after the ClientHello.
const PROBE_BYTES: usize = 256;
/// Time for DPI to classify the flow after the ClientHello.
const CLASSIFICATION_DELAY: Duration = Duration::from_millis(100);

/// What a TTL-limited segment got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpiHopOutcome {
    IcmpTimeExceeded,
    Timeout,
    /// The connection was reset or closed: later hops can't be measured.
    TcpClosed,
    /// The segment reached the host: there is no DPI dropping it on the way.
    TcpAcknowledged,
}

impl DpiHopOutcome {
    fn ends_measurement(self) -> bool {
        matches!(self, Self::TcpClosed | Self::TcpAcknowledged)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpiHop {
    pub ttl: u8,
    /// The router that answered.
    pub router: Option<IpAddr>,
    pub outcome: DpiHopOutcome,
}

/// How a DPI hop was looked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DpiMethod {
    /// TTL-limited segments after a flagged ClientHello.
    PostClientHello,
    /// TTL-limited ClientHellos: a blocked name is reset where a harmless one isn't.
    RstClientHello,
    /// TTL-limited ClientHellos: a blocked name is dropped where a harmless one expires.
    SilentDropClientHello,
}

/// Where the network's DPI is, and how that was found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpiMeasurement {
    pub target: SocketAddr,
    /// Hops out the DPI is (0: at the first hop); `None` if it was not found.
    pub hop: Option<u8>,
    pub method: DpiMethod,
    /// Why it was not found.
    pub failure_reason: Option<String>,
    /// Why the first method gave way to calibration.
    pub fallback_reason: Option<String>,
    pub hops: Vec<DpiHop>,
    /// The calibration's boundaries.
    pub last_clear_ttl: Option<u8>,
    pub first_reset_ttl: Option<u8>,
    pub first_drop_ttl: Option<u8>,
    pub control_witness_ttl: Option<u8>,
}

impl DpiMeasurement {
    fn failed(target: SocketAddr, method: DpiMethod, reason: String) -> Self {
        Self {
            target,
            hop: None,
            method,
            failure_reason: Some(reason),
            fallback_reason: None,
            hops: Vec::new(),
            last_clear_ttl: None,
            first_reset_ttl: None,
            first_drop_ttl: None,
            control_witness_ttl: None,
        }
    }
}

/// Look for the DPI on the way to IPv4 or IPv6 hosts.
pub(crate) async fn measure(ipv6: bool) -> DpiMeasurement {
    let target = if ipv6 { TARGET_V6 } else { TARGET_V4 };
    match tokio::task::spawn_blocking(move || measure_blocking(target)).await {
        Ok(measurement) => measurement,
        Err(e) => DpiMeasurement::failed(target, DpiMethod::PostClientHello, e.to_string()),
    }
}

fn measure_blocking(target: SocketAddr) -> DpiMeasurement {
    let mut measurement = match post_client_hello(target) {
        Ok(measurement) => measurement,
        Err(e) => return DpiMeasurement::failed(target, DpiMethod::PostClientHello, e.to_string()),
    };
    if let Some(reason) = measurement
        .failure_reason
        .take_if(|r| matches!(r.as_str(), "early_close" | "no_icmp"))
    {
        // A reset can close the flagged flow before a TTL-limited segment leaves it.
        measurement.fallback_reason = Some(reason);
        measurement.method = DpiMethod::RstClientHello;
        match calibration::calibrate(target, BLOCKED_SNI, MAX_TTL) {
            Ok(boundary) => {
                if boundary.silent {
                    measurement.method = DpiMethod::SilentDropClientHello;
                    measurement.first_drop_ttl = Some(boundary.first);
                } else {
                    measurement.first_reset_ttl = Some(boundary.first);
                }
                measurement.hop = Some(boundary.hop);
                measurement.last_clear_ttl = boundary.last_clear;
                measurement.control_witness_ttl = boundary.witness;
            }
            Err(reason) => measurement.failure_reason = Some(reason),
        }
    }
    measurement
}

fn post_client_hello(target: SocketAddr) -> io::Result<DpiMeasurement> {
    let icmp = icmp::socket(target.ip())?;
    icmp.set_read_timeout(Some(HOP_TIMEOUT))?;
    let client_hello = client_hello(BLOCKED_SNI)?;
    let mut hops = Vec::with_capacity(usize::from(MAX_TTL));
    let mut last_expired = None;
    let mut local_ip: Option<IpAddr> = None;
    let mut early_close = false;
    let mut connect_failed = false;
    let mut send_failed = false;

    for ttl in 1..=MAX_TTL {
        // A fresh connection per TTL: a lost segment would hold later writes of the stream
        // behind it, and retransmissions could leave with another TTL.
        let mut tcp = match TcpStream::connect_timeout(&target, CONNECT_TIMEOUT) {
            Ok(tcp) => tcp,
            Err(e) => {
                connect_failed = true;
                let outcome = if e.kind() == io::ErrorKind::ConnectionRefused {
                    DpiHopOutcome::TcpClosed
                } else {
                    DpiHopOutcome::Timeout
                };
                hops.push(DpiHop {
                    ttl,
                    router: None,
                    outcome,
                });
                break;
            }
        };
        tcp.set_nodelay(true)?;
        tcp.set_write_timeout(Some(CONNECT_TIMEOUT))?;
        let local = tcp.local_addr()?;
        if local.is_ipv4() != target.is_ipv4() {
            return Err(io::Error::other(
                "DPI probe local and target address families differ",
            ));
        }
        match local_ip {
            Some(ip) if ip != local.ip() => {
                return Err(io::Error::other(
                    "DPI probe changed local address between TTL attempts",
                ));
            }
            Some(_) => {}
            None => {
                // Bound after the route is chosen: replies only from that interface (and
                // Windows needs a bound raw socket to receive).
                icmp.bind(&SocketAddr::new(local.ip(), 0).into())?;
                local_ip = Some(local.ip());
            }
        }
        // The ClientHello leaves with the normal TTL, for DPI to see and flag the flow.
        if let Err(e) = tcp.write_all(&client_hello) {
            std::thread::sleep(HOP_TIMEOUT);
            let reset = matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
            );
            early_close |= reset;
            send_failed |= !reset;
            hops.push(DpiHop {
                ttl,
                router: None,
                outcome: if reset {
                    DpiHopOutcome::TcpClosed
                } else {
                    DpiHopOutcome::Timeout
                },
            });
            break;
        }
        std::thread::sleep(CLASSIFICATION_DELAY);
        icmp::drain(&icmp)?;
        if peer_closed(&tcp)? {
            early_close = true;
            hops.push(DpiHop {
                ttl,
                router: None,
                outcome: DpiHopOutcome::TcpClosed,
            });
            break;
        }
        let mut payload = [0u8; PROBE_BYTES];
        getrandom::fill(&mut payload).map_err(io::Error::other)?;
        if !send_with_ttl(&mut tcp, target, &payload, ttl)? {
            early_close = true;
            hops.push(DpiHop {
                ttl,
                router: None,
                outcome: DpiHopOutcome::TcpClosed,
            });
            break;
        }
        let flow = Flow {
            local_ip: Some(local.ip()),
            local_port: local.port(),
            target,
        };
        let router = icmp::wait_for_time_exceeded(&icmp, flow, HOP_TIMEOUT)?;
        let closed = peer_closed(&tcp)?;
        let acknowledged = !closed && payload_acknowledged(&tcp)?;
        let outcome = classify(router, closed, acknowledged);
        if outcome == DpiHopOutcome::IcmpTimeExceeded {
            last_expired = Some(ttl);
        }
        hops.push(DpiHop {
            ttl,
            router,
            outcome,
        });
        if outcome.ends_measurement() {
            break;
        }
    }

    let failure_reason = if connect_failed {
        Some("connect_error")
    } else if early_close {
        Some("early_close")
    } else if send_failed || hops.iter().any(|h| h.outcome.ends_measurement()) {
        Some("invalid_tcp_state")
    } else if last_expired.is_none() {
        Some("no_icmp")
    } else {
        None
    };
    Ok(DpiMeasurement {
        target,
        hop: last_expired.filter(|_| failure_reason.is_none()),
        method: DpiMethod::PostClientHello,
        failure_reason: failure_reason.map(str::to_string),
        fallback_reason: None,
        hops,
        last_clear_ttl: None,
        first_reset_ttl: None,
        first_drop_ttl: None,
        control_witness_ttl: None,
    })
}

fn classify(router: Option<IpAddr>, closed: bool, acknowledged: bool) -> DpiHopOutcome {
    if router.is_some() {
        DpiHopOutcome::IcmpTimeExceeded
    } else if closed {
        DpiHopOutcome::TcpClosed
    } else if acknowledged {
        DpiHopOutcome::TcpAcknowledged
    } else {
        DpiHopOutcome::Timeout
    }
}

/// Send `payload` with `ttl`, kept until the connection is dropped so retransmissions expire
/// at the same hop; `false` if the connection was reset.
fn send_with_ttl(
    tcp: &mut TcpStream,
    target: SocketAddr,
    payload: &[u8],
    ttl: u8,
) -> io::Result<bool> {
    set_ttl(tcp, target, ttl)?;
    match tcp.write_all(payload) {
        Ok(()) => Ok(true),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// The other end closed or reset the connection.
fn peer_closed(tcp: &TcpStream) -> io::Result<bool> {
    tcp.set_nonblocking(true)?;
    let mut byte = [0u8; 1];
    let closed = match tcp.peek(&mut byte) {
        Ok(0) => Ok(true),
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
            ) =>
        {
            Ok(true)
        }
        Err(e) => Err(e),
    };
    tcp.set_nonblocking(false)?;
    closed
}

/// Everything sent on `tcp` was acknowledged.
#[cfg(target_os = "linux")]
fn payload_acknowledged(tcp: &TcpStream) -> io::Result<bool> {
    use std::os::fd::AsRawFd;

    let mut info = std::mem::MaybeUninit::<libc::tcp_info>::zeroed();
    let mut length = libc::socklen_t::try_from(std::mem::size_of::<libc::tcp_info>())
        .map_err(io::Error::other)?;
    // SAFETY: `info` is writable storage of `length` bytes, valid during the call.
    let result = unsafe {
        libc::getsockopt(
            tcp.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &raw mut length,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: zeroed, then the kernel filled in (a prefix of) it; all-zero is a valid
    // `tcp_info`.
    let info = unsafe { info.assume_init() };
    Ok(info.tcpi_unacked == 0)
}

/// Not known elsewhere: never taken as a delivery.
#[cfg(not(target_os = "linux"))]
fn payload_acknowledged(_tcp: &TcpStream) -> io::Result<bool> {
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_from_a_router_comes_first() {
        let router = Some(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(
            classify(router, true, true),
            DpiHopOutcome::IcmpTimeExceeded
        );
        assert_eq!(classify(None, true, true), DpiHopOutcome::TcpClosed);
        assert_eq!(classify(None, false, true), DpiHopOutcome::TcpAcknowledged);
        assert_eq!(classify(None, false, false), DpiHopOutcome::Timeout);
        assert!(DpiHopOutcome::TcpAcknowledged.ends_measurement());
        assert!(!DpiHopOutcome::Timeout.ends_measurement());
    }
}
