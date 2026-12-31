//! Tracing the route to a node: the routers this device's packets to it go through, how long
//! each takes to answer (a traceroute), and roughly where each is, for the route's globe.
//!
//! It needs no privileges: on Linux and Android, UDP probes whose "time exceeded" comes back on
//! the socket's error queue (`IP_RECVERR`); on macOS and iOS, ICMP echo over a datagram socket;
//! on Windows, `IcmpSendEcho`. Every distance is probed at once, so a trace takes a few seconds
//! however long the route is. Nodes mostly drop what they don't serve, so the node's own round
//! trip is a TCP connect to the port the device connects to.
//!
//! The route is the one the VPN's own packets take to the node: the node's address is left out
//! of the VPN (on Android the probes' sockets are protected from it).
//!
//! On from the node, to a site, the route is the node's own: the vpn-server traces it there
//! (see `vpn_api::trace`), and [`onward`] adds it to the device's.

mod geo;
#[cfg(any(target_vendor = "apple", test))]
mod icmp;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod recverr;
#[cfg(windows)]
mod windows;

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use serde::Serialize;
use vpn_api::trace::HostTrace;
use vpn_i18n::tr;

pub use geo::Place;

use crate::net;
use crate::tunnel::check::Probe;

/// The farthest distance probed, in routers.
const MAX_HOPS: u8 = 30;
/// Probes sent at each distance.
const TRIES: u8 = 3;
/// How long answers are waited for, from the first probe.
const WAIT: Duration = Duration::from_millis(2500);
/// TCP round trips to the node: attempts (the best counts), and time for each.
const PING_TRIES: usize = 3;
const PING_TIMEOUT: Duration = Duration::from_secs(2);

/// What a probe's packet said: a router, `ttl` routers away, answered after `rtt` (the node
/// itself, where `from` is its address).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Answer {
    ttl: u8,
    from: IpAddr,
    rtt: Duration,
}

/// What the probes need of the app: on Android, protecting their sockets from the VPN.
#[derive(Clone)]
pub struct Context {
    #[cfg(target_os = "android")]
    app: tauri::AppHandle,
}

impl Context {
    pub fn new(app: &tauri::AppHandle) -> Self {
        let _ = app;
        Self {
            #[cfg(target_os = "android")]
            app: app.clone(),
        }
    }
}

/// Where to trace to: where the device connects to the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    /// The node machine's TCP address, for its round trip when `port` speaks no TCP
    /// (AmneziaWG, mKCP).
    pub fallback: Option<(String, u16)>,
}

/// One step of the route.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Hop {
    /// How many routers away it is; `None` for the node when only a TCP connect reached it.
    pub ttl: Option<u8>,
    /// Who answered; `None` when nothing did.
    pub ip: Option<String>,
    /// Each answer's round trip, in milliseconds.
    pub ms: Vec<f64>,
    /// The node itself.
    pub node: bool,
    /// An address of a local network (the home router, the provider's NAT): no place.
    pub private: bool,
    pub place: Option<Place>,
}

/// The route to a node.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Route {
    /// What was traced to, as the device connects to it, and the address it is.
    pub host: String,
    pub ip: String,
    pub hops: Vec<Hop>,
    /// The node answered (the last hop is it).
    pub reached: bool,
    /// On from the node to a site, when one was asked for and the node could trace it.
    pub onward: Option<Onward>,
    /// What could not be found out, if anything: the routers, the node, the site, the places.
    pub notes: Vec<String>,
}

/// The route on from the node to a site, as the node traced it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Onward {
    /// The site as asked for, and the address the node found for it.
    pub host: String,
    pub ip: Option<String>,
    /// The routers from the node on; a hop's `node` marks the site itself here. Round trips are
    /// the node's.
    pub hops: Vec<Hop>,
    /// The site answered (the last hop is it).
    pub reached: bool,
}

/// A site to trace to: its host, and the port its connections go to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Site {
    pub host: String,
    pub port: u16,
}

/// The site `url` points to: a URL (`https://example.com/path`), or a bare host, `host:port`,
/// or address. Its port is the URL's, else HTTP's for `http://`, else HTTPS's.
// korsai-ignore[stringly-error]: the one caller, the trace_route command, shows the message as is
pub fn site(url: &str) -> Result<Site, String> {
    let bad = || tr!("{url:?} is not an address of a site", url = url.trim());
    let text = url.trim();
    let (scheme, rest) = match text.split_once("://") {
        Some((scheme, rest)) => (Some(scheme.to_ascii_lowercase()), rest),
        None => (None, text),
    };
    let default_port = if scheme.as_deref() == Some("http") {
        80
    } else {
        443
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let (host, after) = inner.split_once(']').ok_or_else(bad)?;
        (host, after.strip_prefix(':'))
    } else {
        match authority.split_once(':') {
            // One colon: `host:port`; more: an IPv6 address without brackets.
            Some((host, port)) if !port.contains(':') => (host, Some(port)),
            _ => (authority, None),
        }
    };
    let port = match port {
        Some(p) => p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(bad)?,
        None => default_port,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let fine = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
    if !fine || (host.contains(':') && host.parse::<IpAddr>().is_err()) {
        return Err(bad());
    }
    Ok(Site { host, port })
}

/// Add the node's trace on to a site to `route`; `traced` is what the node said, or why it
/// couldn't.
pub fn onward(route: &mut Route, site: &Site, traced: Result<HostTrace, String>) {
    let trace = match traced {
        Ok(trace) => trace,
        Err(e) => {
            route
                .notes
                .push(tr!("the route on from the server could not be traced: {e}"));
            return;
        }
    };
    let target: Option<IpAddr> = trace.ip.as_deref().and_then(|ip| ip.parse().ok());
    let mut hops: Vec<Hop> = trace
        .hops
        .into_iter()
        .map(|h| {
            let ip: Option<IpAddr> = h.ip.as_deref().and_then(|ip| ip.parse().ok());
            Hop {
                ttl: Some(h.ttl),
                ip: h.ip,
                ms: h.ms,
                node: ip.is_some() && ip == target,
                private: ip.is_some_and(is_local),
                place: None,
            }
        })
        .collect();
    let mut reached = trace.reached;
    if !reached {
        match (trace.connect_ms, &trace.ip) {
            (Some(ms), Some(ip)) => {
                hops.push(Hop {
                    ttl: None,
                    ip: Some(ip.clone()),
                    ms: vec![ms],
                    node: true,
                    private: target.is_some_and(is_local),
                    place: None,
                });
                reached = true;
            }
            _ => route
                .notes
                .push(tr!("{host} did not answer the server", host = site.host)),
        }
    }
    route.onward = Some(Onward {
        host: site.host.clone(),
        ip: trace.ip,
        hops,
        reached,
    });
}

/// Where the route's routers are, as well as the service knows (all in one lookup).
pub async fn locate(probe: &Probe, route: &mut Route) {
    let onward = route.onward.iter().flat_map(|o| &o.hops);
    let public: Vec<IpAddr> = route
        .hops
        .iter()
        .chain(onward)
        .filter(|h| !h.private)
        .filter_map(|h| h.ip.as_deref()?.parse().ok())
        .collect();
    if public.is_empty() {
        return;
    }
    match geo::locate(probe, &public).await {
        Ok(places) => {
            place(&mut route.hops, &places);
            if let Some(onward) = &mut route.onward {
                place(&mut onward.hops, &places);
            }
        }
        Err(e) => route
            .notes
            .push(tr!("where the routers are could not be found out: {e}")),
    }
}

/// Trace the route to `target`; where its routers are is [`locate`]'s.
// korsai-ignore[stringly-error]: the one caller, the trace_route command, shows the message as is
pub async fn trace(target: Target, context: Context) -> Result<Route, String> {
    let ip = resolve(vpn_api::bare_host(&target.host), target.port).await?;
    let mut notes = Vec::new();
    let (answers, ping) = tokio::join!(probe_all(ip, &context), node_ping(ip, &target));
    let answers = answers.unwrap_or_else(|e| {
        notes.push(if e.kind() == io::ErrorKind::Unsupported {
            tr!("the routers on the way can't be found out here")
        } else {
            tr!("the routers on the way could not be found out: {e}")
        });
        Vec::new()
    });
    let (mut hops, mut reached) = hops_of(ip, &answers);
    if !reached {
        match ping {
            Ok(ms) => {
                hops.push(Hop {
                    ttl: None,
                    ip: Some(ip.to_string()),
                    ms: vec![ms as f64],
                    node: true,
                    private: is_local(ip),
                    place: None,
                });
                reached = true;
            }
            Err(e) => notes.push(tr!("the server did not answer: {e}")),
        }
    }
    Ok(Route {
        host: target.host,
        ip: ip.to_string(),
        hops,
        reached,
        onward: None,
        notes,
    })
}

/// `host`'s address: its first IPv4 one, as probes go over IPv4 everywhere.
async fn resolve(host: &str, port: u16) -> Result<IpAddr, String> {
    let addrs: Vec<IpAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| tr!("could not resolve {host}: {e}"))?
        .map(|a| a.ip())
        .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .ok_or_else(|| tr!("could not resolve {host}"))
}

/// The node's round trip: a TCP connect to where the device connects, else to its machine.
async fn node_ping(ip: IpAddr, target: &Target) -> Result<u64, String> {
    let at = ip.to_string();
    let first = net::ping(&Probe::Direct, &at, target.port, PING_TRIES, PING_TIMEOUT).await;
    match (first, &target.fallback) {
        (Err(e), Some((host, port))) => {
            net::ping(&Probe::Direct, host, *port, PING_TRIES, PING_TIMEOUT)
                .await
                .map_err(|_| e)
        }
        (result, _) => result,
    }
}

/// Every probe's answer, `TRIES` at each distance up to [`MAX_HOPS`].
async fn probe_all(target: IpAddr, context: &Context) -> io::Result<Vec<Answer>> {
    let _ = context;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    return recverr::probe(target, context).await;
    #[cfg(target_vendor = "apple")]
    return icmp::probe(target).await;
    #[cfg(windows)]
    return windows::probe(target).await;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        windows
    )))]
    {
        let _ = target;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// The hops up to the node (or the last that answered), and whether the node did.
fn hops_of(target: IpAddr, answers: &[Answer]) -> (Vec<Hop>, bool) {
    let reached = answers
        .iter()
        .filter(|a| a.from == target)
        .map(|a| a.ttl)
        .min();
    let Some(last) = reached.or_else(|| answers.iter().map(|a| a.ttl).max()) else {
        return (Vec::new(), false);
    };
    let hops = (1..=last)
        .map(|ttl| {
            let here: Vec<&Answer> = answers.iter().filter(|a| a.ttl == ttl).collect();
            // Where most answers came from: load balancing may send probes different ways.
            let from = here
                .iter()
                .map(|a| a.from)
                .max_by_key(|ip| here.iter().filter(|a| a.from == *ip).count());
            let mut ms: Vec<f64> = here
                .iter()
                .filter(|a| Some(a.from) == from)
                // In tenths of a millisecond: finer is noise.
                .map(|a| (a.rtt.as_secs_f64() * 10_000.0).round() / 10.0)
                .collect();
            ms.sort_by(f64::total_cmp);
            Hop {
                ttl: Some(ttl),
                ip: from.map(|ip| ip.to_string()),
                ms,
                node: from == Some(target),
                private: from.is_some_and(is_local),
                place: None,
            }
        })
        .collect();
    (hops, reached.is_some())
}

/// Each hop's place, where known.
fn place(hops: &mut [Hop], places: &HashMap<IpAddr, Place>) {
    for hop in hops {
        let ip = hop.ip.as_deref().and_then(|ip| ip.parse::<IpAddr>().ok());
        hop.place = ip.and_then(|ip| places.get(&ip).cloned());
    }
}

/// An address no geolocation knows: of a local network, the provider's NAT, or loopback.
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                // Carrier-grade NAT, 100.64.0.0/10.
                || (a == 100 && (64..128).contains(&b))
                // Benchmarking, 198.18.0.0/15 (also what fake-IP DNS hands out).
                || (a == 198 && (18..20).contains(&b))
        }
        IpAddr::V6(v6) => {
            let first = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                // Unique local, fc00::/7; link-local, fe80::/10.
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
                || v6.to_ipv4_mapped().is_some_and(|v4| is_local(IpAddr::V4(v4)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(ttl: u8, from: &str, ms: u64) -> Answer {
        Answer {
            ttl,
            from: from.parse().unwrap(),
            rtt: Duration::from_millis(ms),
        }
    }

    #[test]
    fn hops_end_at_the_node() {
        let node: IpAddr = "203.0.113.10".parse().unwrap();
        let answers = [
            answer(1, "192.168.1.1", 2),
            answer(1, "192.168.1.1", 1),
            answer(3, "198.51.100.1", 20),
            answer(4, "203.0.113.10", 30),
            // Farther probes reach the node too: not more hops.
            answer(5, "203.0.113.10", 31),
        ];
        let (hops, reached) = hops_of(node, &answers);
        assert!(reached);
        assert_eq!(hops.len(), 4);
        assert_eq!(hops[0].ip.as_deref(), Some("192.168.1.1"));
        assert_eq!(hops[0].ms, vec![1.0, 2.0]);
        assert!(hops[0].private);
        // Nothing answered at 2.
        assert_eq!(hops[1].ip, None);
        assert!(hops[1].ms.is_empty());
        assert!(!hops[2].node);
        assert!(hops[3].node);
        assert_eq!(hops[3].ttl, Some(4));
    }

    #[test]
    fn a_silent_node_leaves_the_last_router() {
        let node: IpAddr = "203.0.113.10".parse().unwrap();
        let answers = [answer(1, "10.0.0.1", 1), answer(2, "198.51.100.1", 9)];
        let (hops, reached) = hops_of(node, &answers);
        assert!(!reached);
        assert_eq!(hops.len(), 2);
        assert_eq!(hops_of(node, &[]), (Vec::new(), false));
    }

    #[test]
    fn the_router_most_answers_came_from() {
        let node: IpAddr = "203.0.113.10".parse().unwrap();
        let answers = [
            answer(1, "198.51.100.2", 5),
            answer(1, "198.51.100.1", 4),
            answer(1, "198.51.100.2", 6),
        ];
        let (hops, _) = hops_of(node, &answers);
        assert_eq!(hops[0].ip.as_deref(), Some("198.51.100.2"));
        assert_eq!(hops[0].ms, vec![5.0, 6.0]);
    }

    /// A real route, with its places, when this machine has internet:
    /// `cargo test -p vpn-app --lib trace::tests::real -- --ignored --nocapture`; to another
    /// host than Cloudflare's with `TRACE_HOST`.
    #[tokio::test]
    #[ignore = "needs internet"]
    async fn real_route() {
        let target = Target {
            host: std::env::var("TRACE_HOST").unwrap_or_else(|_| "one.one.one.one".into()),
            port: 443,
            fallback: None,
        };
        let mut route = trace(target, Context {}).await.unwrap();
        locate(&Probe::Direct, &mut route).await;
        for hop in &route.hops {
            println!("{hop:?}");
        }
        println!("{:?}", route.notes);
        assert!(route.reached);
        assert!(route.hops.len() > 1);
        assert!(route.hops.iter().any(|h| h.place.is_some()));
    }

    #[test]
    fn sites_from_what_is_typed() {
        let s = |url: &str| site(url).map(|s| (s.host, s.port));
        assert_eq!(s("youtube.com"), Ok(("youtube.com".into(), 443)));
        assert_eq!(
            s(" https://WWW.Example.com./watch?v=1#t "),
            Ok(("www.example.com".into(), 443))
        );
        assert_eq!(s("http://example.com"), Ok(("example.com".into(), 80)));
        assert_eq!(
            s("https://user:pw@example.com:8443/x"),
            Ok(("example.com".into(), 8443))
        );
        assert_eq!(s("1.1.1.1:53"), Ok(("1.1.1.1".into(), 53)));
        assert_eq!(
            s("[2606:4700::1111]:80"),
            Ok(("2606:4700::1111".into(), 80))
        );
        assert_eq!(s("2606:4700::1111"), Ok(("2606:4700::1111".into(), 443)));
        for bad in [
            "",
            "https://",
            "-x.com",
            "a b.com",
            "a;b",
            "example.com:0",
            "x.com:99999",
            "[::1",
        ] {
            assert!(site(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_route_goes_on_to_the_site() {
        let mut route = Route {
            host: "node".into(),
            ip: "203.0.113.10".into(),
            hops: Vec::new(),
            reached: true,
            onward: None,
            notes: Vec::new(),
        };
        let site = Site {
            host: "example.com".into(),
            port: 443,
        };
        let hop = |ttl, ip: Option<&str>, ms: Vec<f64>| vpn_api::trace::TraceHop {
            ttl,
            ip: ip.map(str::to_string),
            ms,
        };
        // The site drops probes but takes connections: it is still reached, over TCP.
        let traced = HostTrace {
            host: "example.com".into(),
            ip: Some("93.184.216.34".into()),
            hops: vec![
                hop(1, Some("10.0.0.1"), vec![0.4]),
                hop(2, Some("198.51.100.1"), vec![3.0]),
            ],
            reached: false,
            connect_ms: Some(9.5),
        };
        onward(&mut route, &site, Ok(traced));
        let o = route.onward.as_ref().unwrap();
        assert!(o.reached);
        assert_eq!(o.hops.len(), 3);
        assert!(o.hops[0].private);
        assert!(!o.hops[1].node);
        assert!(o.hops[2].node);
        assert_eq!(o.hops[2].ttl, None);
        assert!(route.notes.is_empty());

        onward(&mut route, &site, Err("no python3".into()));
        assert_eq!(route.notes.len(), 1);
    }

    #[test]
    fn local_addresses() {
        for ip in [
            "10.1.2.3",
            "192.168.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "fe80::1",
            "fd00::1",
        ] {
            assert!(is_local(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "100.128.0.1", "2001:4860::8888"] {
            assert!(!is_local(ip.parse().unwrap()), "{ip}");
        }
    }
}
