//! What is checked: a domain, an address, a subnet or an autonomous system, as typed (a URL
//! gives its host), and the addresses that stand for it.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use vpn_i18n::tr;

/// The widest subnets checked: wider ones say little from a dozen samples.
const MIN_V4_PREFIX: u8 = 8;
const MIN_V6_PREFIX: u8 = 32;
/// Addresses taken from a subnet wider than this are samples, not all of them.
const SAMPLES: u64 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Target {
    /// Lower case, in ASCII (punycode), without a trailing dot.
    Domain(String),
    Ip(IpAddr),
    Subnet(IpNet),
    Asn(u32),
}

/// What kind of target a check was about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Domain,
    Ipv4,
    Ipv6,
    Ipv4Subnet,
    Ipv6Subnet,
    Asn,
}

impl Target {
    /// `AS<n>`, a subnet (`/8` or narrower for IPv4, `/32` for IPv6), an address, a URL (its
    /// host) or a domain.
    pub(crate) fn parse(input: &str) -> Result<Self, String> {
        let input = input.trim();
        if input.is_empty() {
            return Err(tr!(
                "nothing to check: give a domain, an address, a subnet or an AS"
            ));
        }
        if let Some(asn) = input
            .get(..2)
            .filter(|p| p.eq_ignore_ascii_case("as"))
            .and_then(|_| input.get(2..)?.parse::<u32>().ok())
            .filter(|asn| *asn >= 1)
        {
            return Ok(Self::Asn(asn));
        }
        if input.contains('/') {
            if let Ok(net) = input.parse::<IpNet>() {
                let min = match net {
                    IpNet::V4(_) => MIN_V4_PREFIX,
                    IpNet::V6(_) => MIN_V6_PREFIX,
                };
                if net.prefix_len() < min {
                    return Err(tr!(
                        "subnet {net} is too wide: check /{MIN_V4_PREFIX} or narrower for IPv4, \
                         /{MIN_V6_PREFIX} or narrower for IPv6"
                    ));
                }
                return Ok(Self::Subnet(net.trunc()));
            }
        }
        let host = host_of(input);
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(Self::Ip(ip));
        }
        let host = host.trim_end_matches('.');
        let domain = idna::domain_to_ascii(host)
            .map_err(|_| tr!("{host:?} is not a domain, an address, a subnet or an AS"))?;
        if domain.is_empty() {
            return Err(tr!(
                "{host:?} is not a domain, an address, a subnet or an AS"
            ));
        }
        Ok(Self::Domain(domain))
    }

    pub(crate) fn kind(&self) -> TargetKind {
        match self {
            Self::Domain(_) => TargetKind::Domain,
            Self::Ip(IpAddr::V4(_)) => TargetKind::Ipv4,
            Self::Ip(IpAddr::V6(_)) => TargetKind::Ipv6,
            Self::Subnet(IpNet::V4(_)) => TargetKind::Ipv4Subnet,
            Self::Subnet(IpNet::V6(_)) => TargetKind::Ipv6Subnet,
            Self::Asn(_) => TargetKind::Asn,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(domain) => f.write_str(domain),
            Self::Ip(ip) => ip.fmt(f),
            Self::Subnet(net) => net.fmt(f),
            Self::Asn(asn) => write!(f, "AS{asn}"),
        }
    }
}

/// The host of a URL (`https://user@host:8443/path`), or `input` itself.
fn host_of(input: &str) -> &str {
    let rest = input.split_once("://").map_or(input, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    if let Some(bracketed) = host.strip_prefix('[') {
        return bracketed.split(']').next().unwrap_or(bracketed);
    }
    // One colon is a port; more are an IPv6 address.
    match host.split_once(':') {
        Some((name, port)) if !port.contains(':') => name,
        _ => host,
    }
}

/// Addresses that are not on the internet: private, loopback, link-local, documentation,
/// multicast, … Probes are never sent to them.
pub(crate) fn is_bogon(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, d] = ip.octets();
            a == 0
                || a == 10
                || a == 127
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 0 && c == 0 && d != 9 && d != 10)
                || (a == 192 && b == 0 && c == 2)
                || (a == 192 && b == 88 && c == 99)
                || (a == 192 && b == 168)
                || (a == 198 && (b == 18 || b == 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
                || a >= 224
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            let first = segments[0];
            first & 0xe000 != 0x2000
                || (first == 0x2001 && segments[1] < 0x0200)
                || (first == 0x2001 && segments[1] == 0x0db8)
                || (first == 0x3fff && segments[1] < 0x1000)
        }
    }
}

/// The addresses of `net`: all of them up to a `/24` (`/124`), else its first address, ten
/// spread evenly over it and its last.
pub(crate) fn sample(net: IpNet) -> Vec<IpAddr> {
    match net {
        IpNet::V4(net) => sample_v4(net),
        IpNet::V6(net) => sample_v6(net),
    }
}

fn sample_v4(net: Ipv4Net) -> Vec<IpAddr> {
    if net.prefix_len() >= 24 {
        return net.hosts().map(IpAddr::V4).collect();
    }
    let base = u32::from(net.network());
    let max = (1u64 << (32 - u32::from(net.prefix_len()))) - 1;
    let spread = (1..=SAMPLES).map(|i| {
        // `max * i / SAMPLES <= max < 2^32`.
        let offset = u32::try_from(max * i / SAMPLES).unwrap_or(u32::MAX);
        Ipv4Addr::from(base.saturating_add(offset))
    });
    std::iter::once(net.network())
        .chain(spread)
        .chain(std::iter::once(net.broadcast()))
        .map(IpAddr::V4)
        .collect()
}

fn sample_v6(net: Ipv6Net) -> Vec<IpAddr> {
    if net.prefix_len() >= 124 {
        return net.hosts().map(IpAddr::V6).collect();
    }
    let base = u128::from(net.network());
    let bits = 128 - u32::from(net.prefix_len());
    // Spread over the first 2^64 addresses of wider subnets, like Cheburcheck.
    let max = if bits >= 64 {
        u128::from(u64::MAX)
    } else {
        (1u128 << bits) - 1
    };
    let spread = (1..=u128::from(SAMPLES))
        .map(|i| Ipv6Addr::from(base.saturating_add(max * i / u128::from(SAMPLES))));
    std::iter::once(net.network())
        .chain(spread)
        .chain(std::iter::once(net.broadcast()))
        .map(IpAddr::V6)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_kind_of_target() {
        assert_eq!(Target::parse("AS13335"), Ok(Target::Asn(13335)));
        assert_eq!(Target::parse("as13335"), Ok(Target::Asn(13335)));
        assert_eq!(
            Target::parse("1.2.3.4/24"),
            Ok(Target::Subnet("1.2.3.0/24".parse().unwrap()))
        );
        assert_eq!(
            Target::parse("2001:db8::/48"),
            Ok(Target::Subnet("2001:db8::/48".parse().unwrap()))
        );
        assert_eq!(
            Target::parse(" 1.1.1.1 "),
            Ok(Target::Ip("1.1.1.1".parse().unwrap()))
        );
        assert_eq!(
            Target::parse("[2001:db8::1]:443"),
            Ok(Target::Ip("2001:db8::1".parse().unwrap()))
        );
        assert_eq!(
            Target::parse("2001:db8::1"),
            Ok(Target::Ip("2001:db8::1".parse().unwrap()))
        );
        assert_eq!(
            Target::parse("https://user@WWW.YouTube.com:443/watch?v=1"),
            Ok(Target::Domain("www.youtube.com".into()))
        );
        assert_eq!(
            Target::parse("example.com."),
            Ok(Target::Domain("example.com".into()))
        );
        assert_eq!(
            Target::parse("пример.рф"),
            Ok(Target::Domain("xn--e1afmkfd.xn--p1ai".into()))
        );
    }

    #[test]
    fn refuses_empty_and_too_wide_targets() {
        assert!(Target::parse("  ").is_err());
        assert!(Target::parse("10.0.0.0/7").is_err());
        assert!(Target::parse("2001::/31").is_err());
        assert!(Target::parse("AS0").is_ok_and(|t| t == Target::Domain("as0".into())));
    }

    #[test]
    fn identifies_bogon_addresses() {
        for address in [
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "::1",
            "2001:db8::1",
            "fc00::1",
            "fe80::1",
        ] {
            assert!(is_bogon(address.parse().unwrap()), "{address}");
        }
        for address in ["1.1.1.1", "8.8.8.8", "2001:4860:4860::8888"] {
            assert!(!is_bogon(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn samples_wide_subnets_and_lists_narrow_ones() {
        let narrow = sample("192.0.2.0/30".parse().unwrap());
        assert_eq!(narrow.len(), 2);
        let wide = sample("10.0.0.0/8".parse().unwrap());
        assert_eq!(wide.len(), 12);
        assert_eq!(wide[0], "10.0.0.0".parse::<IpAddr>().unwrap());
        assert_eq!(wide[11], "10.255.255.255".parse::<IpAddr>().unwrap());
        assert_eq!(wide[10], "10.255.255.255".parse::<IpAddr>().unwrap());
        let v6 = sample("2001:db8::/32".parse().unwrap());
        assert_eq!(v6.len(), 12);
        assert!(v6.iter().all(|ip| matches!(ip, IpAddr::V6(_))));
    }
}
