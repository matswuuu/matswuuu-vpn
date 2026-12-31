//! Tracing the route from a server to a host: the routers its packets to it pass, and how long
//! each takes to answer, as the server sees them (a traceroute run on it).
//!
//! It needs no privileges and nothing installed on most servers: with `python3`, a small
//! script sends UDP probes at every distance at once, each from its own socket with
//! `IP_RECVERR`, so the ICMP error each causes comes back on its socket with who sent it (as the
//! app's own trace does on Linux). Without it, `traceroute -n` if there is one. Hosts mostly
//! drop what they don't serve, so the host's own round trip is also a TCP connect to `port`.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use vpn_i18n::tr;

use super::{config_err, validate_host};
use crate::error::BackendError;
use crate::runner::CommandRunner;

/// The farthest distance probed, in routers (the probe's `MAX`, traceroute's `-m`).
const MAX_HOPS: u8 = 30;

/// The route from a server to a host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostTrace {
    /// What was traced to, as asked.
    pub host: String,
    /// The address the server resolved it to.
    pub ip: Option<String>,
    /// A step for every distance up to the host (or the farthest router that answered).
    pub hops: Vec<TraceHop>,
    /// The host answered a probe: the last hop is it.
    pub reached: bool,
    /// The best of a few TCP connects from the server to the host's port, in milliseconds.
    pub connect_ms: Option<f64>,
}

/// One step of a server's route.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TraceHop {
    /// How many routers away it is.
    pub ttl: u8,
    /// Who answered; `None` when nothing did.
    pub ip: Option<String>,
    /// Each answer's round trip, in milliseconds, the fastest first.
    pub ms: Vec<f64>,
}

/// Exit status of the script when the server has no way to trace.
const NO_TRACER: i32 = 127;
/// Exit status of the probe when the host has no address.
const NO_ADDRESS: i32 = 2;

/// Picks a tool and runs it: `$1` the host, `$2` the port, `$3` the Python probe. Prints the
/// Python probe's lines, or `traceroute -n`'s output and a `connect-s` line with curl's connect
/// time, in seconds.
const SCRIPT: &str = r#"host=$1; port=$2
if command -v python3 >/dev/null 2>&1; then
  exec python3 -c "$3" "$host" "$port"
fi
command -v traceroute >/dev/null 2>&1 || exit 127
traceroute -n -q 3 -w 2 -m 30 "$host" 2>&1
case $host in *:*) url="http://[$host]:$port/" ;; *) url="http://$host:$port/" ;; esac
if command -v curl >/dev/null 2>&1; then
  echo "connect-s $(curl -s -o /dev/null --connect-timeout 3 --max-time 4 -w '%{time_connect}' "$url" 2>/dev/null)"
fi
exit 0"#;

/// Every distance probed at once, a few times, with UDP datagrams whose ICMP errors come back on
/// their own sockets (`IP_RECVERR`); then a few TCP connects to the host's port. Prints `ip
/// <address>`, a `hop <ttl> <address> <ms>` line for each answer and `connect <ms>`. Kept to
/// Python 3.3 and no constants newer Pythons name.
const PROBE: &str = r#"import select, socket, struct, sys, time
host, port = sys.argv[1], int(sys.argv[2])
MAX, TRIES, WAIT, BASE = 30, 3, 3.0, 33434
try:
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)
except OSError as e:
    sys.stderr.write("%s\n" % e)
    sys.exit(2)
info = next((i for i in infos if i[0] == socket.AF_INET), infos[0])
fam, ip = info[0], info[4][0]
print("ip %s" % ip)
sys.stdout.flush()
v6 = fam == socket.AF_INET6
# IPPROTO_IPV6, IPV6_UNICAST_HOPS, IPV6_RECVERR; IPPROTO_IP, IP_TTL, IP_RECVERR.
level, hops_opt, recverr = (41, 16, 25) if v6 else (0, 2, 11)
MSG_ERRQUEUE = 0x2000
probes = {}
poller = select.poll()
reached = [None]

def read(timeout):
    # The answers that come within `timeout` seconds, each as soon as it comes.
    until = time.monotonic() + timeout
    while probes:
        left = until - time.monotonic()
        if left <= 0:
            return
        if reached[0] is not None and all(t > reached[0] for (_, t, _) in probes.values()):
            return
        for fd, _ in poller.poll(max(1, int(left * 1000))):
            if fd not in probes:
                continue
            s, ttl, sent = probes.pop(fd)
            ms = (time.monotonic() - sent) * 1000
            poller.unregister(fd)
            try:
                _, ancillary, _, _ = s.recvmsg(512, 512, MSG_ERRQUEUE)
            except OSError:
                ancillary = []
            s.close()
            for lvl, kind, data in ancillary:
                # sock_extended_err: ee_origin 2 is ICMP, 3 ICMPv6; the sender's address after it.
                if lvl != level or kind != recverr or len(data) < 16 or data[4] not in (2, 3):
                    continue
                if v6 and len(data) >= 40:
                    addr = socket.inet_ntop(socket.AF_INET6, data[24:40])
                elif not v6 and len(data) >= 24:
                    addr = socket.inet_ntop(socket.AF_INET, data[20:24])
                else:
                    continue
                print("hop %d %s %.1f" % (ttl, addr, ms))
                if addr == ip and (reached[0] is None or ttl < reached[0]):
                    reached[0] = ttl

started = time.monotonic()
for r in range(TRIES):
    for ttl in range(1, MAX + 1):
        s = socket.socket(fam, socket.SOCK_DGRAM)
        try:
            s.setsockopt(level, hops_opt, ttl)
            s.setsockopt(level, recverr, 1)
            s.setblocking(False)
            s.sendto(b"vpn-manager trace", (ip, BASE + r * MAX + ttl))
        except OSError:
            s.close()
            continue
        probes[s.fileno()] = (s, ttl, time.monotonic())
        poller.register(s.fileno(), select.POLLERR)
    read(0.04)
read(WAIT - (time.monotonic() - started))
for s, _, _ in probes.values():
    s.close()
best = None
for _ in range(3):
    try:
        start = time.monotonic()
        c = socket.create_connection((ip, port), 2)
        ms = (time.monotonic() - start) * 1000
        c.close()
        best = ms if best is None else min(best, ms)
    except OSError:
        pass
if best is not None:
    print("connect %.1f" % best)
"#;

/// Trace the route from the server `runner` reaches to `host`, its round trip measured with
/// TCP connects to `port`.
pub async fn trace<R: CommandRunner + ?Sized>(
    runner: &R,
    host: &str,
    port: u16,
) -> Result<HostTrace, BackendError> {
    validate_host(host)?;
    // Not to be taken for an option of traceroute's.
    if host.starts_with('-') || port == 0 {
        return Err(config_err(tr!("invalid address: {host:?}")));
    }
    let args: Vec<String> = ["-c", SCRIPT, "sh", host, &port.to_string(), PROBE]
        .into_iter()
        .map(str::to_string)
        .collect();
    let out = runner.run("sh", &args).await?;
    match out.status {
        NO_TRACER => Err(BackendError::Unsupported(tr!(
            "the server has neither python3 nor traceroute to trace with"
        ))),
        NO_ADDRESS => Err(config_err(tr!(
            "could not resolve {host}: {e}",
            e = out.stderr.trim()
        ))),
        _ => Ok(parse(host, &out.check("traceroute")?.stdout)),
    }
}

/// One router's answer to a probe.
struct Answer {
    ttl: u8,
    from: IpAddr,
    ms: f64,
}

/// The trace from what the script printed: the Python probe's lines, or `traceroute -n`'s.
fn parse(host: &str, output: &str) -> HostTrace {
    let mut ip: Option<IpAddr> = None;
    let mut answers = Vec::new();
    let mut connect_ms: Option<f64> = None;
    for line in output.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.as_slice() {
            ["ip", addr] => ip = addr.parse().ok().or(ip),
            ["hop", ttl, from, ms] => {
                if let (Ok(ttl), Ok(from), Ok(ms)) = (ttl.parse(), from.parse(), ms.parse()) {
                    answers.push(Answer { ttl, from, ms });
                }
            }
            ["connect", ms] => connect_ms = ms.parse().ok().filter(|ms: &f64| *ms > 0.0),
            // curl prints 0 when it could not connect.
            ["connect-s", secs] => {
                connect_ms = secs
                    .parse::<f64>()
                    .ok()
                    .filter(|s| *s > 0.0)
                    .map(|s| (s * 10_000.0).round() / 10.0);
            }
            ["traceroute", "to", _, addr, ..] => {
                ip = addr
                    .trim_start_matches('(')
                    .trim_end_matches([')', ','])
                    .parse()
                    .ok()
                    .or(ip);
            }
            [ttl, rest @ ..] => {
                // korsai-ignore[silent-error]: only traceroute's hop lines start with their distance; any other line the node printed (a warning, a wrapped header) is no hop and is skipped
                if let Ok(ttl) = ttl.parse::<u8>() {
                    answers.extend(traceroute_line(ttl, rest));
                }
            }
            [] => {}
        }
    }
    let (hops, reached) = hops_of(ip, &answers);
    HostTrace {
        host: host.to_string(),
        ip: ip.map(|ip| ip.to_string()),
        hops,
        reached,
        connect_ms,
    }
}

/// The answers on one of `traceroute -n`'s lines, after its distance: `192.0.2.1  0.512 ms
/// 0.480 ms *`, another address where a probe went elsewhere, `!H` and the like after a time.
fn traceroute_line(ttl: u8, fields: &[&str]) -> Vec<Answer> {
    let mut from: Option<IpAddr> = None;
    let mut answers = Vec::new();
    for (i, field) in fields.iter().enumerate() {
        if let Ok(ip) = field.parse::<IpAddr>() {
            from = Some(ip);
        } else if fields.get(i + 1) == Some(&"ms") {
            if let (Some(from), Ok(ms)) = (from, field.parse::<f64>()) {
                answers.push(Answer { ttl, from, ms });
            }
        }
    }
    answers
}

/// The hops up to the host (or the farthest that answered), and whether the host did.
fn hops_of(target: Option<IpAddr>, answers: &[Answer]) -> (Vec<TraceHop>, bool) {
    let answers: Vec<&Answer> = answers
        .iter()
        .filter(|a| (1..=MAX_HOPS).contains(&a.ttl))
        .collect();
    let reached = answers
        .iter()
        .filter(|a| Some(a.from) == target)
        .map(|a| a.ttl)
        .min();
    let Some(last) = reached.or_else(|| answers.iter().map(|a| a.ttl).max()) else {
        return (Vec::new(), false);
    };
    let hops = (1..=last)
        .map(|ttl| {
            let here: Vec<&&Answer> = answers.iter().filter(|a| a.ttl == ttl).collect();
            // Where most answers came from: load balancing may send probes different ways.
            let from = here
                .iter()
                .map(|a| a.from)
                .max_by_key(|ip| here.iter().filter(|a| a.from == *ip).count());
            let mut ms: Vec<f64> = here
                .iter()
                .filter(|a| Some(a.from) == from)
                .map(|a| (a.ms * 10.0).round() / 10.0)
                .collect();
            ms.sort_by(f64::total_cmp);
            TraceHop {
                ttl,
                ip: from.map(|ip| ip.to_string()),
                ms,
            }
        })
        .collect();
    (hops, reached.is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::CommandOutput;
    use crate::test_support::FakeRunner;

    #[test]
    fn reads_the_python_probe() {
        let out = "ip 93.184.216.34\n\
                   hop 1 10.0.0.1 0.42\n\
                   hop 1 10.0.0.1 0.51\n\
                   hop 3 198.51.100.1 4.0\n\
                   hop 4 93.184.216.34 9.86\n\
                   hop 5 93.184.216.34 9.9\n\
                   connect 10.2\n";
        let t = parse("example.com", out);
        assert_eq!(t.ip.as_deref(), Some("93.184.216.34"));
        assert!(t.reached);
        assert_eq!(t.hops.len(), 4);
        assert_eq!(t.hops[0].ms, vec![0.4, 0.5]);
        assert_eq!(t.hops[1].ip, None);
        assert_eq!(t.hops[3].ip.as_deref(), Some("93.184.216.34"));
        assert_eq!(t.hops[3].ms, vec![9.9]);
        assert_eq!(t.connect_ms, Some(10.2));
    }

    #[test]
    fn reads_traceroute() {
        let out = "traceroute to example.com (93.184.216.34), 30 hops max, 60 byte packets\n \
                   1  10.0.0.1  0.512 ms  0.480 ms  0.470 ms\n \
                   2  * * *\n \
                   3  198.51.100.1  5.1 ms 198.51.100.2  6.0 ms !H  5.5 ms\n \
                   4  93.184.216.34  9.861 ms * *\n\
                   connect-s 0.010204\n";
        let t = parse("example.com", out);
        assert_eq!(t.ip.as_deref(), Some("93.184.216.34"));
        assert!(t.reached);
        assert_eq!(t.hops.len(), 4);
        assert_eq!(t.hops[0].ms, vec![0.5, 0.5, 0.5]);
        assert_eq!(t.hops[1].ip, None);
        assert_eq!(t.hops[2].ip.as_deref(), Some("198.51.100.2"));
        assert_eq!(t.hops[2].ms, vec![5.5, 6.0]);
        assert_eq!(t.connect_ms, Some(10.2));
    }

    #[test]
    fn a_silent_host_leaves_the_farthest_router() {
        let t = parse(
            "example.com",
            "ip 203.0.113.9\nhop 2 198.51.100.1 3\nconnect-s 0.000000\n",
        );
        assert!(!t.reached);
        assert_eq!(t.hops.len(), 2);
        assert_eq!(t.connect_ms, None);
        assert_eq!(parse("example.com", "").hops, Vec::new());
    }

    #[tokio::test]
    async fn runs_the_script_with_the_host_as_an_argument() {
        let runner = FakeRunner::new(vec![CommandOutput::ok("ip 203.0.113.9\n")]);
        let t = trace(&runner, "example.com", 443).await.unwrap();
        assert_eq!(t.ip.as_deref(), Some("203.0.113.9"));
        let calls = runner.calls();
        assert_eq!(calls[0].0, "sh");
        assert_eq!(calls[0].1[3], "example.com");
        assert_eq!(calls[0].1[4], "443");
        for bad in ["-x", "a b", "a;b", ""] {
            assert!(trace(&runner, bad, 443).await.is_err(), "{bad}");
        }
    }

    /// A real trace from this machine, when it has internet and python3:
    /// `cargo test -p vpn-core --lib trace::tests::real -- --ignored --nocapture`; to another
    /// host than Cloudflare's with `TRACE_HOST`.
    #[tokio::test]
    #[ignore = "needs internet"]
    async fn real_trace() {
        let host = std::env::var("TRACE_HOST").unwrap_or_else(|_| "one.one.one.one".into());
        let t = trace(&crate::runner::SystemRunner, &host, 443)
            .await
            .unwrap();
        for hop in &t.hops {
            println!("{hop:?}");
        }
        println!(
            "ip {:?}, reached {}, connect {:?}",
            t.ip, t.reached, t.connect_ms
        );
        assert!(t.ip.is_some());
        assert!(!t.hops.is_empty());
        assert!(t.connect_ms.is_some());
    }

    #[tokio::test]
    async fn names_what_is_missing() {
        let runner = FakeRunner::new(vec![CommandOutput {
            status: 127,
            stdout: String::new(),
            stderr: String::new(),
        }]);
        let e = trace(&runner, "example.com", 443).await.unwrap_err();
        assert!(e.to_string().contains("python3"), "{e}");
    }
}
