//! Watching a TCP flow's incoming headers on a raw socket, without taking its data: the only
//! way to tell a reset (injected by DPI, say) from a FIN or a TLS alert. Needs raw sockets
//! (root or `CAP_NET_RAW`); Linux delivers TCP to them, BSDs and macOS don't.

use std::io;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use etherparse::{LaxNetSlice, LaxSlicedPacket, TcpSlice, TransportSlice};
use socket2::{Domain, Protocol, Socket, Type};

/// Packets kept per capture, whatever other flows run at the same time.
const MAX_PACKETS: usize = 256;

/// An incoming TCP segment of the watched flow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Segment {
    /// When it came, since the capture started.
    pub(super) observed_ms: u64,
    /// The local port it is for.
    pub(super) port: u16,
    pub(super) rst: bool,
    pub(super) fin: bool,
    pub(super) payload_bytes: usize,
}

/// What a capture saw.
#[derive(Debug, Default)]
pub(super) struct Captured {
    pub(super) segments: Vec<Segment>,
    pub(super) error: Option<String>,
}

/// A reader of the segments `target` sends, started before connecting so a SYN-ACK or an
/// immediate reset is not missed.
pub(super) struct TcpCapture {
    started: Instant,
    stop: Arc<AtomicBool>,
    reader: Option<JoinHandle<Captured>>,
    error: Option<String>,
}

impl TcpCapture {
    pub(super) fn start(target: SocketAddr) -> Self {
        let started = Instant::now();
        let stop = Arc::new(AtomicBool::new(false));
        let socket = (|| {
            let domain = if target.is_ipv4() {
                Domain::IPV4
            } else {
                Domain::IPV6
            };
            let socket = Socket::new(domain, Type::RAW, Some(Protocol::TCP))?;
            socket.set_read_timeout(Some(Duration::from_millis(20)))?;
            Ok::<_, io::Error>(socket)
        })();
        match socket {
            Ok(socket) => {
                let reader_stop = stop.clone();
                let reader =
                    std::thread::spawn(move || read(&socket, target, started, &reader_stop));
                Self {
                    started,
                    stop,
                    reader: Some(reader),
                    error: None,
                }
            }
            Err(e) => Self {
                started,
                stop,
                reader: None,
                error: Some(e.to_string()),
            },
        }
    }

    pub(super) fn elapsed_ms(&self) -> u64 {
        millis(self.started.elapsed())
    }

    /// Stop, and the segments for the local `port`.
    pub(super) fn finish(mut self, port: Option<u16>) -> Captured {
        self.stop.store(true, Ordering::Relaxed);
        let mut captured = match self.reader.take() {
            // korsai-ignore[silent-error]: the panic becomes the capture's error, which fails the calibration attempt using it
            Some(reader) => reader.join().unwrap_or_else(|_| Captured {
                error: Some("TCP capture reader panicked".into()),
                ..Captured::default()
            }),
            None => Captured {
                error: self.error.take(),
                ..Captured::default()
            },
        };
        captured.segments.retain(|s| Some(s.port) == port);
        captured
    }
}

impl Drop for TcpCapture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(reader) = self.reader.take() {
            // Its result is only wanted from `finish`.
            drop(reader.join());
        }
    }
}

fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn read(socket: &Socket, target: SocketAddr, started: Instant, stop: &AtomicBool) -> Captured {
    let mut captured = Captured::default();
    let mut buffer = vec![MaybeUninit::<u8>::uninit(); 65_535];
    // After `stop`, read what is queued (without waiting, and not forever while other flows
    // keep coming), then end.
    let mut draining = false;
    let mut drained = 0;
    loop {
        if stop.load(Ordering::Relaxed) {
            if !draining {
                draining = true;
                if let Err(e) = socket.set_nonblocking(true) {
                    captured.error = Some(e.to_string());
                    break;
                }
            }
            drained += 1;
            if drained > MAX_PACKETS {
                break;
            }
        }
        match socket.recv_from(&mut buffer) {
            Ok((len, source)) => {
                // SAFETY: `recv_from` initialized the first `len` bytes.
                let bytes =
                    unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), len) };
                let segment = parse(bytes, source.as_socket(), target, millis(started.elapsed()));
                if let Some(segment) = segment {
                    if captured.segments.len() < MAX_PACKETS {
                        captured.segments.push(segment);
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if draining {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => {
                captured.error = Some(e.to_string());
                break;
            }
        }
    }
    captured
}

/// The segment in `bytes` if `target` sent it. Raw IPv6 sockets on Linux deliver the TCP
/// segment without its IPv6 header; `source` says who sent it then.
fn parse(
    bytes: &[u8],
    source: Option<SocketAddr>,
    target: SocketAddr,
    observed_ms: u64,
) -> Option<Segment> {
    let headerless_v6 = target.is_ipv6()
        && source.is_some_and(|s| s.ip() == target.ip())
        && !matches!(
            LaxSlicedPacket::from_ip(bytes).map(|p| p.net),
            Ok(Some(LaxNetSlice::Ipv6(_)))
        );
    let (from, tcp) = if headerless_v6 {
        (target.ip(), TcpSlice::from_slice(bytes).ok()?)
    } else {
        let packet = LaxSlicedPacket::from_ip(bytes).ok()?;
        let from = match &packet.net {
            Some(LaxNetSlice::Ipv4(ip)) => IpAddr::V4(ip.header().source_addr()),
            Some(LaxNetSlice::Ipv6(ip)) => IpAddr::V6(ip.header().source_addr()),
            _ => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        };
        let Some(TransportSlice::Tcp(tcp)) = packet.transport else {
            return None;
        };
        (from, tcp)
    };
    if from != target.ip() || tcp.source_port() != target.port() {
        return None;
    }
    Some(Segment {
        observed_ms,
        port: tcp.destination_port(),
        rst: tcp.rst(),
        fin: tcp.fin(),
        payload_bytes: tcp.payload().len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::PacketBuilder;

    #[test]
    fn sees_a_reset_from_the_target() {
        let mut bytes = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [192, 0, 2, 2], 117)
            .tcp(443, 45_000, 1234, 2048)
            .rst()
            .ack(5678)
            .write(&mut bytes, b"")
            .unwrap();
        let target: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let segment = parse(&bytes, None, target, 12).unwrap();
        assert!(segment.rst && !segment.fin);
        assert_eq!(segment.port, 45_000);
        assert_eq!(segment.observed_ms, 12);
        assert_eq!(
            parse(&bytes, None, "192.0.2.9:443".parse().unwrap(), 0),
            None
        );
    }

    #[test]
    fn reads_headerless_ipv6_segments() {
        let mut bytes = Vec::new();
        PacketBuilder::ipv6([0x20; 16], [0x21; 16], 64)
            .tcp(443, 45_000, 1, 2048)
            .fin()
            .write(&mut bytes, b"hi")
            .unwrap();
        let tcp = &bytes[40..];
        let target = SocketAddr::new(IpAddr::V6([0x20; 16].into()), 443);
        let segment = parse(tcp, Some(target), target, 0).unwrap();
        assert!(segment.fin);
        assert_eq!(segment.payload_bytes, 2);
    }
}
