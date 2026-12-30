//! Probes on Windows: `IcmpSendEcho` with a TTL, which needs no privileges and says which
//! router the echo expired at. One blocking call per probe, so each distance is probed on its
//! own thread, all at once. IPv4 only.

use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use tokio::task::JoinSet;
use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, ICMP_ECHO_REPLY, IP_DEST_HOST_UNREACHABLE,
    IP_DEST_NET_UNREACHABLE, IP_DEST_PORT_UNREACHABLE, IP_DEST_PROT_UNREACHABLE,
    IP_OPTION_INFORMATION, IP_SUCCESS, IP_TTL_EXPIRED_TRANSIT,
};

use super::{Answer, MAX_HOPS, TRIES, WAIT};

const PAYLOAD: &[u8] = b"matswuuu-vpn trace";
/// How long one echo waits for its answer.
const ECHO_TIMEOUT: Duration = Duration::from_millis(1000);

pub(super) async fn probe(target: IpAddr) -> io::Result<Vec<Answer>> {
    let IpAddr::V4(target) = target else {
        return Err(io::ErrorKind::Unsupported.into());
    };
    let mut set = JoinSet::new();
    for ttl in 1..=MAX_HOPS {
        set.spawn_blocking(move || echoes(target, ttl));
    }
    let mut answers = Vec::new();
    let mut failed = None;
    while let Some(joined) = set.join_next().await {
        match joined.map_err(io::Error::other).and_then(|r| r) {
            Ok(mine) => answers.extend(mine),
            Err(e) => failed = Some(e),
        }
    }
    match failed {
        Some(e) if answers.is_empty() => Err(e),
        _ => Ok(answers),
    }
}

/// [`TRIES`] echoes to `target` with `ttl`, one after another, within [`WAIT`] or so.
fn echoes(target: Ipv4Addr, ttl: u8) -> io::Result<Vec<Answer>> {
    // SAFETY: IcmpCreateFile takes nothing; its handle is closed below.
    let handle = unsafe { IcmpCreateFile() };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let started = Instant::now();
    let mut answers = Vec::new();
    for _ in 0..TRIES {
        if started.elapsed() >= WAIT {
            break;
        }
        let options = IP_OPTION_INFORMATION {
            Ttl: ttl,
            ..Default::default()
        };
        // Room for the reply, the echoed data and an ICMP error's 8 bytes; u64s for alignment.
        let mut reply = [0u64; 32];
        let sent = Instant::now();
        // SAFETY: the request data, options and reply buffer are valid for the sizes given
        // and live through the call; `handle` is open.
        unsafe {
            IcmpSendEcho(
                handle,
                u32::from_ne_bytes(target.octets()),
                PAYLOAD.as_ptr().cast(),
                PAYLOAD.len() as u16,
                &raw const options,
                reply.as_mut_ptr().cast(),
                size_of_val(&reply) as u32,
                ECHO_TIMEOUT.as_millis() as u32,
            );
        }
        let rtt = sent.elapsed();
        // The reply is there for a router's error too, though the call then returns 0.
        // SAFETY: `reply` is aligned for and larger than an ICMP_ECHO_REPLY, all zero but
        // what IcmpSendEcho wrote.
        let r = unsafe { reply.as_ptr().cast::<ICMP_ECHO_REPLY>().read() };
        let answered = matches!(
            r.Status,
            IP_SUCCESS
                | IP_TTL_EXPIRED_TRANSIT
                | IP_DEST_NET_UNREACHABLE
                | IP_DEST_HOST_UNREACHABLE
                | IP_DEST_PROT_UNREACHABLE
                | IP_DEST_PORT_UNREACHABLE
        );
        if answered && r.Address != 0 {
            answers.push(Answer {
                ttl,
                from: IpAddr::V4(Ipv4Addr::from(r.Address.to_ne_bytes())),
                rtt,
            });
        }
    }
    // SAFETY: `handle` came from IcmpCreateFile and is closed once.
    unsafe { IcmpCloseHandle(handle) };
    Ok(answers)
}
