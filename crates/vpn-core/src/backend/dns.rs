//! Custom upstream DNS servers: given once, in one syntax, and written into the server config
//! of whichever backend is installed.
//!
//! | Syntax                         | Server                           |
//! |--------------------------------|----------------------------------|
//! | `IP`, `IP:PORT`, `udp://IP[:PORT]` | plain DNS over UDP (port 53)  |
//! | `tcp://HOST[:PORT]`            | DNS over TCP (53)                |
//! | `tls://HOST[:PORT]`            | DNS over TLS (853); sing-box only |
//! | `https://HOST[:PORT][/PATH]`   | DNS over HTTPS (443, `/dns-query`) |
//! | `quic://HOST[:PORT]`           | DNS over QUIC (853)              |
//! | `h3://HOST[:PORT][/PATH]`      | DNS over HTTP/3 (443, `/dns-query`); sing-box only |
//! | `local`                        | the server's own resolver        |
//!
//! `HOST` is an IP address (IPv6 in brackets when a port or path follows) or a domain name.
//! What each backend gets:
//!
//! - xray: `dns.servers` is replaced with the list, in order (xray falls back to the next one
//!   when a server fails); plain DNS with a port becomes an `{address, port}` object, since
//!   xray can't parse `[v6]:port`. A server given by domain name is queried in xray's local mode
//!   (`https+local://`, `tcp+local://`; DoQ always is), so resolving its own name can't loop
//!   back into the built-in DNS. Freedom outbounds without a domain strategy get
//!   `sockopt.domainStrategy: UseIPv4v6`, so the sites clients visit are resolved through these
//!   servers rather than the system resolver.
//! - sing-box: the servers go first in `dns.servers`, tagged `dns-custom-0`, `dns-custom-1`, …;
//!   the first becomes `dns.final` and `route.default_domain_resolver` (what `direct` outbounds
//!   resolve domains with). sing-box has no fallback between servers, so the others are only
//!   there for the config's own DNS rules. A server given by domain name resolves it through a
//!   `local` server (the listed one, else `dns-custom-local`).
//! - AmneziaWG: the client configs' `DNS`, which takes plain IP addresses only.

use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

use serde_json::{json, Map, Value};

use super::amneziawg::AmneziaWgServerSettings;
use super::is_name;
use super::json::{array_mut, object_mut};
use super::singbox::SingBoxServerSettings;
use super::xray::XrayServerSettings;
use crate::error::{config_err, BackendError};

/// Prefix of the sing-box DNS server tags this module writes.
pub const SINGBOX_TAG_PREFIX: &str = "dns-custom-";
/// The `local` server domain-named sing-box servers resolve their name with, when the list has
/// no `local` of its own.
const SINGBOX_LOCAL_TAG: &str = "dns-custom-local";
/// Freedom outbounds' domain strategy with custom servers: resolve through xray's built-in DNS,
/// preferring IPv4 (servers without IPv6 connectivity are common).
const XRAY_FREEDOM_STRATEGY: &str = "UseIPv4v6";
const DEFAULT_PATH: &str = "/dns-query";

/// How a [`DnsServer`] is spoken to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsTransport {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    H3,
    /// The server's own resolver (`/etc/resolv.conf`).
    Local,
}

impl DnsTransport {
    fn scheme(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Tcp => "tcp",
            Self::Tls => "tls",
            Self::Https => "https",
            Self::Quic => "quic",
            Self::H3 => "h3",
            Self::Local => "local",
        }
    }

    fn from_scheme(s: &str) -> Option<Self> {
        Some(match s {
            "udp" => Self::Udp,
            "tcp" => Self::Tcp,
            "tls" => Self::Tls,
            "https" => Self::Https,
            "quic" => Self::Quic,
            "h3" => Self::H3,
            _ => return None,
        })
    }

    fn has_path(self) -> bool {
        matches!(self, Self::Https | Self::H3)
    }
}

/// Where a [`DnsServer`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsHost {
    Ip(IpAddr),
    Domain(String),
}

impl fmt::Display for DnsHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]"),
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Domain(d) => f.write_str(d),
        }
    }
}

impl DnsHost {
    /// The bare address, without brackets: what sing-box's `server` takes.
    fn bare(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Domain(d) => d.clone(),
        }
    }
}

/// One upstream DNS server, as parsed from the syntax in the [module docs](self).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsServer {
    pub transport: DnsTransport,
    /// `None` for [`DnsTransport::Local`] only.
    pub host: Option<DnsHost>,
    pub port: Option<u16>,
    /// HTTPS and HTTP/3 only; starts with `/`.
    pub path: Option<String>,
}

impl fmt::Display for DnsServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(host) = &self.host else {
            return f.write_str("local");
        };
        write!(f, "{}://{host}", self.transport.scheme())?;
        if let Some(port) = self.port {
            write!(f, ":{port}")?;
        }
        if let Some(path) = &self.path {
            f.write_str(path)?;
        }
        Ok(())
    }
}

fn invalid(s: &str, why: impl fmt::Display) -> BackendError {
    config_err(format!("DNS server {s:?}: {why}"))
}

impl FromStr for DnsServer {
    type Err = BackendError;

    fn from_str(input: &str) -> Result<Self, BackendError> {
        let s = input.trim();
        if s.is_empty() {
            return Err(config_err("empty DNS server"));
        }
        if s.eq_ignore_ascii_case("local") || s.eq_ignore_ascii_case("localhost") {
            return Ok(Self {
                transport: DnsTransport::Local,
                host: None,
                port: None,
                path: None,
            });
        }
        let (transport, rest) = match s.split_once("://") {
            Some((scheme, rest)) => {
                let transport = DnsTransport::from_scheme(&scheme.to_ascii_lowercase())
                    .ok_or_else(|| {
                        invalid(
                            s,
                            format!(
                                "unknown scheme {scheme:?}; use udp, tcp, tls, https, quic or h3"
                            ),
                        )
                    })?;
                (transport, rest)
            }
            None => (DnsTransport::Udp, s),
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], Some(&rest[i..])),
            None => (rest, None),
        };
        let path = match path {
            Some(p) if !transport.has_path() => {
                return Err(invalid(
                    s,
                    format!("only https:// and h3:// servers take a path, not {p:?}"),
                ))
            }
            Some(p) if !p.chars().all(|c| c.is_ascii_graphic()) || p.contains(['?', '#']) => {
                return Err(invalid(s, format!("invalid path {p:?}")))
            }
            Some("/") | None => None,
            Some(p) => Some(p.to_string()),
        };
        let (host, port) =
            split_host_port(authority).ok_or_else(|| invalid(s, "invalid address"))?;
        let host = match host.parse::<IpAddr>() {
            Ok(ip) => DnsHost::Ip(ip),
            Err(_) if is_domain(host) => DnsHost::Domain(host.to_ascii_lowercase()),
            Err(_) => {
                return Err(invalid(
                    s,
                    format!("{host:?} is no IP address or domain name"),
                ))
            }
        };
        if transport == DnsTransport::Udp && matches!(host, DnsHost::Domain(_)) {
            return Err(invalid(s, "plain DNS needs an IP address"));
        }
        let port = match port {
            None => None,
            Some(p) => Some(
                p.parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| invalid(s, format!("invalid port {p:?}")))?,
            ),
        };
        Ok(Self {
            transport,
            host: Some(host),
            port,
            path,
        })
    }
}

/// `host[:port]`, `[v6][:port]` or a bare IPv6 address.
fn split_host_port(authority: &str) -> Option<(&str, Option<&str>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        host.parse::<Ipv6Addr>().ok()?;
        return match after {
            "" => Some((host, None)),
            _ => Some((host, Some(after.strip_prefix(':')?))),
        };
    }
    if authority.parse::<Ipv6Addr>().is_ok() {
        return Some((authority, None));
    }
    match authority.split_once(':') {
        Some((host, port)) if !host.is_empty() => Some((host, Some(port))),
        Some(_) => None,
        None => (!authority.is_empty()).then_some((authority, None)),
    }
}

fn is_domain(s: &str) -> bool {
    is_name(s, 253, &['.', '-'])
        && s.contains('.')
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// Parse a list of servers in the syntax of the [module docs](self); at least one.
pub fn parse_servers<S: AsRef<str>>(list: &[S]) -> Result<Vec<DnsServer>, BackendError> {
    let servers = list
        .iter()
        .map(|s| s.as_ref().parse())
        .collect::<Result<Vec<DnsServer>, _>>()?;
    if servers.is_empty() {
        return Err(config_err("no DNS servers given"));
    }
    Ok(servers)
}

fn root_mut<'a>(
    config: &'a mut Value,
    backend: &str,
) -> Result<&'a mut Map<String, Value>, BackendError> {
    config
        .as_object_mut()
        .ok_or_else(|| config_err(format!("{backend} settings must be a JSON object")))
}

impl DnsServer {
    fn is_domain(&self) -> bool {
        matches!(self.host, Some(DnsHost::Domain(_)))
    }

    /// The server as an entry of xray's `dns.servers`.
    fn xray_server(&self) -> Result<Value, BackendError> {
        let Some(host) = &self.host else {
            return Ok(json!("localhost"));
        };
        let port = self.port.map_or_else(String::new, |p| format!(":{p}"));
        let local = if self.is_domain() { "+local" } else { "" };
        Ok(json!(match self.transport {
            // xray can't parse `[v6]:port`, so a port goes into a server object.
            DnsTransport::Udp => match self.port {
                None => host.bare(),
                Some(port) => return Ok(json!({ "address": host.bare(), "port": port })),
            },
            DnsTransport::Tcp => format!("tcp{local}://{host}{port}"),
            DnsTransport::Https => format!(
                "https{local}://{host}{port}{}",
                self.path.as_deref().unwrap_or(DEFAULT_PATH)
            ),
            DnsTransport::Quic => format!("quic+local://{host}{port}"),
            DnsTransport::Tls | DnsTransport::H3 => {
                return Err(config_err(format!(
                    "DNS server {self}: xray has no DNS over {}; use https:// or quic://",
                    if self.transport == DnsTransport::Tls {
                        "TLS"
                    } else {
                        "HTTP/3"
                    }
                )));
            }
            DnsTransport::Local => unreachable!("local servers have no host"),
        }))
    }

    /// The server as an entry of sing-box's `dns.servers`; `local` resolves a domain name.
    fn singbox_server(&self, tag: &str, local: &str) -> Value {
        let mut server = json!({ "type": self.transport.scheme(), "tag": tag });
        if let Some(host) = &self.host {
            server["server"] = json!(host.bare());
            if let Some(port) = self.port {
                server["server_port"] = json!(port);
            }
            if let Some(path) = &self.path {
                server["path"] = json!(path);
            }
            if self.is_domain() {
                server["domain_resolver"] = json!(local);
            }
        }
        server
    }

    /// The server as a client's `DNS =` entry: a plain IP address.
    fn plain_ip(&self) -> Result<String, BackendError> {
        match (&self.transport, &self.host, self.port) {
            (DnsTransport::Udp, Some(DnsHost::Ip(ip)), None) => Ok(ip.to_string()),
            _ => Err(config_err(format!(
                "DNS server {self}: AmneziaWG clients take plain IP addresses only (port 53)"
            ))),
        }
    }
}

/// Write `servers` into an xray server config (see the [module docs](self)).
fn apply_xray(config: &mut Value, servers: &[DnsServer]) -> Result<(), BackendError> {
    let addresses = servers
        .iter()
        .map(DnsServer::xray_server)
        .collect::<Result<Vec<_>, _>>()?;
    let root = root_mut(config, "xray")?;
    object_mut(root, "dns")?.insert("servers".into(), json!(addresses));
    for outbound in root
        .get_mut("outbounds")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        if outbound.get("protocol").and_then(Value::as_str) != Some("freedom") {
            continue;
        }
        // The deprecated `settings.domainStrategy` still counts as the config's own choice.
        let chosen = outbound.pointer("/settings/domainStrategy").is_some()
            || outbound
                .pointer("/streamSettings/sockopt/domainStrategy")
                .is_some();
        let Some(outbound) = outbound.as_object_mut().filter(|_| !chosen) else {
            continue;
        };
        let stream = object_mut(outbound, "streamSettings")?;
        object_mut(stream, "sockopt")?
            .insert("domainStrategy".into(), json!(XRAY_FREEDOM_STRATEGY));
    }
    Ok(())
}

/// Write `servers` into a sing-box server config (see the [module docs](self)). Servers an
/// earlier run tagged `dns-custom-*` are replaced.
fn apply_singbox(config: &mut Value, servers: &[DnsServer]) -> Result<(), BackendError> {
    let tag = |i: usize| format!("{SINGBOX_TAG_PREFIX}{i}");
    let listed_local = servers
        .iter()
        .position(|s| s.transport == DnsTransport::Local)
        .map(tag);
    let needs_local = servers.iter().any(DnsServer::is_domain);
    let local = listed_local
        .clone()
        .unwrap_or_else(|| SINGBOX_LOCAL_TAG.to_string());
    let mut ours: Vec<Value> = servers
        .iter()
        .enumerate()
        .map(|(i, s)| s.singbox_server(&tag(i), &local))
        .collect();
    if needs_local && listed_local.is_none() {
        ours.push(json!({ "type": "local", "tag": SINGBOX_LOCAL_TAG }));
    }

    let root = root_mut(config, "sing-box")?;
    let dns = object_mut(root, "dns")?;
    let list = array_mut(dns, "servers")?;
    list.retain(|s| {
        !s.get("tag")
            .and_then(Value::as_str)
            .is_some_and(|t| t.starts_with(SINGBOX_TAG_PREFIX))
    });
    list.splice(0..0, ours);
    dns.insert("final".into(), json!(tag(0)));
    object_mut(root, "route")?.insert("default_domain_resolver".into(), json!(tag(0)));
    Ok(())
}

impl XrayServerSettings {
    /// Make the config resolve through `servers` (see the [module docs](self)).
    pub fn set_dns(&mut self, servers: &[DnsServer]) -> Result<(), BackendError> {
        apply_xray(self.config_mut(), servers)
    }
}

impl SingBoxServerSettings {
    /// Make the config resolve through `servers` (see the [module docs](self)).
    pub fn set_dns(&mut self, servers: &[DnsServer]) -> Result<(), BackendError> {
        apply_singbox(self.config_mut(), servers)
    }
}

impl AmneziaWgServerSettings {
    /// Hand `servers` to clients as their DNS; plain IP addresses only.
    pub fn set_dns(&mut self, servers: &[DnsServer]) -> Result<(), BackendError> {
        self.dns = servers
            .iter()
            .map(DnsServer::plain_ip)
            .collect::<Result<_, _>>()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &str) -> DnsServer {
        s.parse().unwrap_or_else(|e| panic!("{s}: {e}"))
    }

    fn servers(list: &[&str]) -> Vec<DnsServer> {
        parse_servers(list).unwrap()
    }

    #[test]
    fn parses_every_form() {
        let udp = parse("1.1.1.1");
        assert_eq!(udp.transport, DnsTransport::Udp);
        assert_eq!(udp.host, Some(DnsHost::Ip("1.1.1.1".parse().unwrap())));
        assert_eq!(parse("9.9.9.9:5353").port, Some(5353));
        assert_eq!(parse("udp://9.9.9.9").to_string(), "udp://9.9.9.9");
        assert_eq!(
            parse("2606:4700::1111").to_string(),
            "udp://[2606:4700::1111]"
        );
        assert_eq!(parse("[2606:4700::1111]:53").port, Some(53));
        assert_eq!(
            parse("HTTPS://Dns.Google/resolve").to_string(),
            "https://dns.google/resolve"
        );
        assert_eq!(parse("https://1.1.1.1/").path, None);
        assert_eq!(parse("tls://[2620:fe::fe]:853").port, Some(853));
        assert_eq!(
            parse("quic://dns.adguard-dns.com").transport,
            DnsTransport::Quic
        );
        assert_eq!(
            parse("h3://1.1.1.1/dns-query").path.as_deref(),
            Some("/dns-query")
        );
        assert_eq!(parse(" localhost ").transport, DnsTransport::Local);
        assert_eq!(parse("local").to_string(), "local");
    }

    #[test]
    fn rejects_bad_servers() {
        for bad in [
            "",
            "dns.google",
            "ftp://1.1.1.1",
            "tcp://1.1.1.1/path",
            "1.1.1.1:0",
            "1.1.1.1:99999",
            "https://not a host/",
            "https://1.1.1.1/a b",
            "https://1.1.1.1/q?x=1",
            "[1.1.1.1]:53",
            "tcp://:53",
            "localhostx",
        ] {
            assert!(bad.parse::<DnsServer>().is_err(), "{bad:?} parsed");
        }
        assert!(parse_servers::<&str>(&[]).is_err());
    }

    #[test]
    fn xray_replaces_servers_and_resolves_freedom_through_them() {
        let mut config = json!({
            "dns": { "servers": ["8.8.8.8"], "hosts": { "a.example": "1.2.3.4" } },
            "outbounds": [
                { "tag": "direct", "protocol": "freedom" },
                { "tag": "ipv6", "protocol": "freedom", "streamSettings": { "sockopt": { "domainStrategy": "UseIPv6" } } },
                { "tag": "old", "protocol": "freedom", "settings": { "domainStrategy": "AsIs" } },
                { "tag": "block", "protocol": "blackhole" }
            ]
        });
        let list = servers(&[
            "1.1.1.1",
            "[2606:4700::1111]:53",
            "tcp://9.9.9.9",
            "https://1.1.1.1",
            "https://dns.google/dns-query",
            "quic://94.140.14.14:853",
            "local",
        ]);
        apply_xray(&mut config, &list).unwrap();
        assert_eq!(
            config["dns"],
            json!({
                "servers": [
                    "1.1.1.1",
                    { "address": "2606:4700::1111", "port": 53 },
                    "tcp://9.9.9.9",
                    "https://1.1.1.1/dns-query",
                    "https+local://dns.google/dns-query",
                    "quic+local://94.140.14.14:853",
                    "localhost"
                ],
                "hosts": { "a.example": "1.2.3.4" }
            })
        );
        let strategy = |i: usize| {
            config["outbounds"][i]
                .pointer("/streamSettings/sockopt/domainStrategy")
                .cloned()
        };
        assert_eq!(strategy(0), Some(json!("UseIPv4v6")));
        assert_eq!(strategy(1), Some(json!("UseIPv6")));
        assert_eq!(strategy(2), None);
        assert!(config["outbounds"][3].get("streamSettings").is_none());

        for unsupported in ["tls://1.1.1.1", "h3://1.1.1.1"] {
            let err = apply_xray(&mut json!({}), &servers(&[unsupported])).unwrap_err();
            assert!(err.to_string().contains("xray has no DNS over"), "{err}");
        }
    }

    #[test]
    fn singbox_puts_servers_first_and_makes_the_first_the_default() {
        let mut config = json!({
            "dns": {
                "servers": [
                    { "type": "udp", "tag": "dns-custom-7", "server": "8.8.8.8" },
                    { "type": "local", "tag": "mine" }
                ],
                "rules": [{ "domain_suffix": [".lan"], "server": "mine" }],
                "final": "mine"
            },
            "route": { "rules": [], "default_domain_resolver": "mine" }
        });
        apply_singbox(
            &mut config,
            &servers(&[
                "https://dns.google",
                "[2620:fe::fe]:5353",
                "tls://1.1.1.1",
                "h3://1.1.1.1/q",
            ]),
        )
        .unwrap();
        assert_eq!(
            config["dns"]["servers"],
            json!([
                { "type": "https", "tag": "dns-custom-0", "server": "dns.google", "domain_resolver": "dns-custom-local" },
                { "type": "udp", "tag": "dns-custom-1", "server": "2620:fe::fe", "server_port": 5353 },
                { "type": "tls", "tag": "dns-custom-2", "server": "1.1.1.1" },
                { "type": "h3", "tag": "dns-custom-3", "server": "1.1.1.1", "path": "/q" },
                { "type": "local", "tag": "dns-custom-local" },
                { "type": "local", "tag": "mine" }
            ])
        );
        assert_eq!(config["dns"]["final"], "dns-custom-0");
        assert_eq!(config["dns"]["rules"][0]["server"], "mine");
        assert_eq!(config["route"]["default_domain_resolver"], "dns-custom-0");

        // A listed `local` resolves the others' names; nothing else is added.
        let mut config = json!({});
        apply_singbox(
            &mut config,
            &servers(&["quic://dns.adguard-dns.com", "local"]),
        )
        .unwrap();
        assert_eq!(
            config["dns"]["servers"],
            json!([
                { "type": "quic", "tag": "dns-custom-0", "server": "dns.adguard-dns.com", "domain_resolver": "dns-custom-1" },
                { "type": "local", "tag": "dns-custom-1" }
            ])
        );
    }

    #[test]
    fn amneziawg_takes_plain_ips_only() {
        let mut settings = AmneziaWgServerSettings::default();
        settings
            .set_dns(&servers(&["9.9.9.9", "2620:fe::fe"]))
            .unwrap();
        assert_eq!(settings.dns, ["9.9.9.9", "2620:fe::fe"]);
        settings.validate().unwrap();
        for bad in ["9.9.9.9:5353", "https://1.1.1.1", "local"] {
            assert!(settings.set_dns(&servers(&[bad])).is_err(), "{bad}");
        }
    }

    #[test]
    fn settings_types_rewrite_their_config() {
        let mut xray = XrayServerSettings::from_value(json!({ "inbounds": [] }));
        xray.set_dns(&servers(&["1.1.1.1"])).unwrap();
        assert_eq!(xray.config()["dns"]["servers"], json!(["1.1.1.1"]));
        let mut singbox = SingBoxServerSettings::from_value(json!({ "inbounds": [] }));
        singbox.set_dns(&servers(&["1.1.1.1"])).unwrap();
        assert_eq!(singbox.config()["dns"]["final"], "dns-custom-0");
        assert!(XrayServerSettings::from_value(json!([]))
            .set_dns(&servers(&["1.1.1.1"]))
            .is_err());
    }
}
