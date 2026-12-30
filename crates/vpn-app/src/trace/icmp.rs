//! Probes on macOS and iOS: ICMP echo requests over a datagram ICMP socket, which needs no
//! privileges there, each sent with its own TTL. Such a socket gets the ICMP messages the
//! device receives, routers' "time exceeded" too: each is matched to its probe by the echo it
//! quotes. IPv4 only.

#[cfg(target_vendor = "apple")]
pub(super) use socket::probe;

/// An echo request's type, and the answers to one.
const ECHO_REQUEST: u8 = 8;
const ECHO_REPLY: u8 = 0;
const TIME_EXCEEDED: u8 = 11;
const UNREACHABLE: u8 = 3;

/// An echo request with `id` and `seq`, carrying `payload`.
fn echo_request(id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
    let (id, seq) = (id.to_be_bytes(), seq.to_be_bytes());
    let sum = checksum(&[&[ECHO_REQUEST, 0, 0, 0][..], &id, &seq, payload].concat());
    [
        &[ECHO_REQUEST, 0][..],
        &sum.to_be_bytes(),
        &id,
        &seq,
        payload,
    ]
    .concat()
}

/// The Internet checksum (RFC 1071).
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = bytes
        .chunks(2)
        .map(|c| match *c {
            [high, low] => u32::from(u16::from_be_bytes([high, low])),
            // An odd length: the last byte is padded with a zero.
            [high] => u32::from(high) << 8,
            _ => 0,
        })
        .sum::<u32>();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// What an ICMP packet received says of the probe `id`'s echo `seq`, if it is about one: its
/// echo reply (`true`: from the target), or a router's error quoting it (`false`). `packet`
/// may start with its IPv4 header (Darwin's datagram sockets deliver it).
fn answer_to(packet: &[u8], id: u16) -> Option<(u16, bool)> {
    let icmp = skip_ip_header(packet)?;
    let kind = *icmp.first()?;
    let echo = |e: &[u8]| -> Option<(u16, u16)> {
        let id = u16::from_be_bytes([*e.get(4)?, *e.get(5)?]);
        let seq = u16::from_be_bytes([*e.get(6)?, *e.get(7)?]);
        Some((id, seq))
    };
    match kind {
        ECHO_REPLY => {
            let (got, seq) = echo(icmp)?;
            (got == id).then_some((seq, true))
        }
        TIME_EXCEEDED | UNREACHABLE => {
            // The expired packet: its IP header, then the start of the echo request.
            let quoted = skip_ip_header(icmp.get(8..)?)?;
            if quoted.first() != Some(&ECHO_REQUEST) {
                return None;
            }
            let (got, seq) = echo(quoted)?;
            (got == id).then_some((seq, false))
        }
        _ => None,
    }
}

/// `packet` past its IPv4 header, if it starts with one.
fn skip_ip_header(packet: &[u8]) -> Option<&[u8]> {
    let first = *packet.first()?;
    if first >> 4 != 4 {
        return Some(packet);
    }
    packet.get(usize::from(first & 0x0f) * 4..)
}

#[cfg(target_vendor = "apple")]
mod socket {
    use std::collections::HashMap;
    use std::io;
    use std::mem::MaybeUninit;
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::time::{Duration, Instant, SystemTime};

    use super::super::{Answer, MAX_HOPS, TRIES, WAIT};
    use super::{answer_to, echo_request};

    /// Between one round of probes (one at each distance) and the next.
    const ROUND_GAP: Duration = Duration::from_millis(40);
    const PAYLOAD: &[u8] = b"matswuuu-vpn trace";

    pub(in super::super) async fn probe(target: IpAddr) -> io::Result<Vec<Answer>> {
        let IpAddr::V4(target) = target else {
            return Err(io::ErrorKind::Unsupported.into());
        };
        tokio::task::spawn_blocking(move || run(target))
            .await
            .map_err(io::Error::other)?
    }

    /// A probe's sequence number: its round and distance.
    fn seq_of(round: u8, ttl: u8) -> u16 {
        u16::from_be_bytes([round, ttl])
    }

    fn run(target: Ipv4Addr) -> io::Result<Vec<Answer>> {
        // SAFETY: plain socket(2); the descriptor is owned right away.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and nothing else owns it.
        let socket = unsafe { OwnedFd::from_raw_fd(fd) };
        let fd = socket.as_raw_fd();
        // SAFETY: fcntl on an open descriptor.
        if unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let id = (std::process::id() ^ nanos) as u16;
        // SAFETY: an all-zero sockaddr_in is valid; its fields are set below.
        let mut to: libc::sockaddr_in = unsafe { MaybeUninit::zeroed().assume_init() };
        to.sin_len = size_of::<libc::sockaddr_in>() as u8;
        to.sin_family = libc::AF_INET as libc::sa_family_t;
        to.sin_addr.s_addr = u32::from_ne_bytes(target.octets());

        let started = Instant::now();
        let deadline = started + WAIT;
        // The probes waiting for their answer, by sequence number, with when each went.
        let mut waiting = HashMap::<u16, Instant>::new();
        let mut answers = Vec::new();
        let mut rounds_sent = 0u8;
        let mut buffer = [0u8; 1500];
        loop {
            let now = Instant::now();
            let next_round = started + ROUND_GAP * u32::from(rounds_sent);
            if rounds_sent < TRIES && now >= next_round {
                for ttl in 1..=MAX_HOPS {
                    let packet = echo_request(id, seq_of(rounds_sent, ttl), PAYLOAD);
                    let value = i32::from(ttl);
                    // SAFETY: IP_TTL takes an int, which lives through the call; `packet` and
                    // `to` are valid for their lengths.
                    let ok = unsafe {
                        libc::setsockopt(
                            fd,
                            libc::IPPROTO_IP,
                            libc::IP_TTL,
                            (&raw const value).cast(),
                            size_of::<i32>() as libc::socklen_t,
                        ) == 0
                            && libc::sendto(
                                fd,
                                packet.as_ptr().cast(),
                                packet.len(),
                                0,
                                (&raw const to).cast(),
                                size_of::<libc::sockaddr_in>() as libc::socklen_t,
                            ) >= 0
                    };
                    // One that couldn't go has nothing to wait for.
                    if ok {
                        waiting.insert(seq_of(rounds_sent, ttl), Instant::now());
                    }
                }
                rounds_sent += 1;
                continue;
            }
            if rounds_sent == TRIES && finished(&waiting, &answers, target) {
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
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one live pollfd.
            let ready = unsafe { libc::poll(&raw mut poll, 1, timeout) };
            if ready < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e);
            }
            loop {
                // SAFETY: an all-zero sockaddr_in is valid for recvfrom to fill.
                let mut from: libc::sockaddr_in = unsafe { MaybeUninit::zeroed().assume_init() };
                let mut from_len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
                // SAFETY: `buffer` and `from` are valid for the lengths given.
                let n = unsafe {
                    libc::recvfrom(
                        fd,
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                        0,
                        (&raw mut from).cast(),
                        &raw mut from_len,
                    )
                };
                let Ok(n) = usize::try_from(n) else {
                    let e = io::Error::last_os_error();
                    match e.kind() {
                        io::ErrorKind::WouldBlock => break,
                        io::ErrorKind::Interrupted => continue,
                        _ => return Err(e),
                    }
                };
                let Some(packet) = buffer.get(..n) else {
                    continue;
                };
                // Anything else the device receives over ICMP comes here too.
                let Some((seq, _)) = answer_to(packet, id) else {
                    continue;
                };
                let Some(at) = waiting.remove(&seq) else {
                    continue;
                };
                answers.push(Answer {
                    ttl: ttl_of(seq),
                    from: IpAddr::V4(Ipv4Addr::from(from.sin_addr.s_addr.to_ne_bytes())),
                    rtt: at.elapsed(),
                });
            }
        }
        Ok(answers)
    }

    /// The distance of the probe `seq`.
    fn ttl_of(seq: u16) -> u8 {
        let [_, ttl] = seq.to_be_bytes();
        ttl
    }

    /// Every probe up to where the target answered has its answer.
    fn finished(waiting: &HashMap<u16, Instant>, answers: &[Answer], target: Ipv4Addr) -> bool {
        let reached = answers
            .iter()
            .filter(|a| a.from == IpAddr::V4(target))
            .map(|a| a.ttl)
            .min()
            .unwrap_or(u8::MAX);
        waiting.keys().all(|seq| ttl_of(*seq) > reached)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_sums_to_zero() {
        let packet = echo_request(0x1234, 0x0105, b"abc");
        assert_eq!(packet[0], ECHO_REQUEST);
        assert_eq!(checksum(&packet), 0);
    }

    /// An IPv4 header from `source`, with `protocol`.
    fn ip_header(protocol: u8) -> Vec<u8> {
        let mut h = vec![0u8; 20];
        h[0] = 0x45;
        h[9] = protocol;
        h
    }

    #[test]
    fn matches_a_time_exceeded_by_the_echo_it_quotes() {
        let request = echo_request(7, 0x0203, b"payload!");
        let mut packet = ip_header(1);
        packet.extend_from_slice(&[TIME_EXCEEDED, 0, 0, 0, 0, 0, 0, 0]);
        packet.extend_from_slice(&ip_header(1));
        packet.extend_from_slice(&request[..8]);
        assert_eq!(answer_to(&packet, 7), Some((0x0203, false)));
        assert_eq!(answer_to(&packet, 8), None);
    }

    #[test]
    fn matches_an_echo_reply_with_or_without_its_header() {
        let mut reply = echo_request(7, 0x0105, b"x");
        reply[0] = ECHO_REPLY;
        assert_eq!(answer_to(&reply, 7), Some((0x0105, true)));
        let mut packet = ip_header(1);
        packet.extend_from_slice(&reply);
        assert_eq!(answer_to(&packet, 7), Some((0x0105, true)));
        reply[0] = 5;
        assert_eq!(answer_to(&reply, 7), None);
    }
}
