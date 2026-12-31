//! Core configs for connecting this device through a protocol user, built from its client
//! config:
//!
//! - desktop: sing-box owns the TUN (auto routes, DNS hijack) and sends everything to the
//!   proxy: to the server for sing-box users, to a local xray SOCKS inbound for xray users;
//! - Android: the core only serves a password-protected SOCKS inbound on loopback, and
//!   tun2proxy feeds it the packets of the VpnService's TUN; AmneziaWG users get amneziawg-go
//!   on the TUN itself, configured through its UAPI settings ([`awg_uapi`]);
//! - iOS: xray, inside the Network Extension, reads the tunnel's fd itself.
//!
//! Neither config needs geo files: private ranges are listed out.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vpn_api::amneziawg::{AmneziaWgClientConfig, PERSISTENT_KEEPALIVE};
use vpn_api::singbox::{self, Credentials, SingBoxClientConfig};
use vpn_api::{ClientSecurity, InboundProtocol, Transport, XrayClientConfig};
use vpn_i18n::tr;

/// The TUN's own addresses (the same as sing-box's apps use) and its MTU.
pub const TUN_ADDRESS4: &str = "172.19.0.1";
pub const TUN_PREFIX4: u8 = 30;
pub const TUN_ADDRESS6: &str = "fdfe:dcba:9876::1";
pub const TUN_PREFIX6: u8 = 126;
pub const TUN_MTU: u16 = 1500;
/// DNS server the device is given; its queries go through the tunnel.
pub const TUN_DNS: &str = "1.1.1.1";

/// Addresses that stay off the tunnel: loopback, link-local, the LAN, CGNAT.
pub const PRIVATE_CIDRS: &[&str] = &[
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "224.0.0.0/4",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

/// A SOCKS5 inbound on 127.0.0.1 that only this app may use: other apps on the device can
/// reach loopback too.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalSocks {
    pub port: u16,
    pub user: String,
    pub pass: String,
}

impl LocalSocks {
    pub fn new(port: u16) -> Self {
        Self {
            port,
            user: random_hex()[..16].to_string(),
            pass: random_hex(),
        }
    }

    /// `socks5://user:pass@127.0.0.1:port`; user and password are hex, so need no escaping.
    #[allow(
        dead_code,
        reason = "used by the Android build, tunnel/mobile.rs (tun2proxy's SOCKS proxy)"
    )]
    pub fn url(&self) -> String {
        format!(
            "socks5://{}:{}@127.0.0.1:{}",
            self.user, self.pass, self.port
        )
    }
}

/// 32 random hex digits (122 random bits).
pub fn random_hex() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// `line` without terminal color codes (`ESC [ … m`), for messages.
pub fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // Skip to the end of the escape sequence.
            for c in chars.by_ref() {
                if c.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

// ---- xray -----------------------------------------------------------------------------------

/// The outbounds and routing every xray tunnel config shares: `proxy` (the user's outbound),
/// `direct` for private addresses, `block`. `AsIs`: xray resolves nothing itself.
fn xray_tunnel(c: &XrayClientConfig, inbound: Value) -> Value {
    let mut v = c.client_json();
    v["log"] = json!({ "loglevel": "warning" });
    v["inbounds"] = json!([inbound]);
    v["routing"] = json!({
        "domainStrategy": "AsIs",
        "rules": [{ "type": "field", "ip": PRIVATE_CIDRS, "outboundTag": "direct" }],
    });
    v
}

/// xray serving `socks` (UDP too) for the user's outbound.
pub fn xray_socks(c: &XrayClientConfig, socks: &LocalSocks) -> Value {
    xray_tunnel(
        c,
        json!({
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": socks.port,
            "protocol": "socks",
            "settings": {
                "auth": "password",
                "accounts": [{ "user": socks.user, "pass": socks.pass }],
                "udp": true,
                "ip": "127.0.0.1",
            },
            "sniffing": vpn_api::lint::sniffing(),
        }),
    )
}

/// xray reading packets from a TUN whose fd it gets through the `xray.tun.fd` environment
/// variable (iOS: NetworkExtension's utun).
#[allow(
    dead_code,
    reason = "used by the iOS build, tunnel/mobile.rs (xray reads the utun)"
)]
pub fn xray_tun(c: &XrayClientConfig) -> Value {
    xray_tunnel(
        c,
        json!({
            "tag": "tun-in",
            "port": 0,
            "protocol": "tun",
            "settings": { "name": "xray0", "mtu": TUN_MTU },
            "sniffing": vpn_api::lint::sniffing(),
        }),
    )
}

/// The xray equivalent of a sing-box user, for platforms that only have xray (iOS). xray has
/// no Hysteria2 or TUIC client here, so those can't be converted.
fn checked_fingerprint(fp: String) -> Result<String, String> {
    vpn_api::validate_fingerprint(&fp).map_err(|e| e.to_string())?;
    Ok(fp)
}

#[allow(
    dead_code,
    reason = "used, with `checked_fingerprint`, by the iOS build, tunnel/mobile.rs (only xray runs there)"
)]
// korsai-ignore[stringly-error]: the message ends up as the connection's error (the helper's `Failed`, or what `Tunnel::connect` returns), shown to the user as is; nothing tells failures apart
pub fn xray_from_singbox(c: &SingBoxClientConfig) -> Result<XrayClientConfig, String> {
    let (inbound_protocol, secret, flow) = match &c.credentials {
        Credentials::Vless { uuid, flow } => (InboundProtocol::Vless, uuid.clone(), flow.clone()),
        Credentials::Vmess { uuid } => (InboundProtocol::Vmess, uuid.clone(), None),
        Credentials::Trojan { password } => (InboundProtocol::Trojan, password.clone(), None),
        other => {
            return Err(tr!(
                "{} users can't connect on this device yet; import the share link into a \
                 client app instead",
                other.kind()
            ))
        }
    };
    let transport = match &c.transport {
        singbox::Transport::Tcp => Transport::Tcp,
        singbox::Transport::WebSocket { path, host } => Transport::WebSocket {
            path: path.clone(),
            host: host.clone(),
        },
        singbox::Transport::Grpc { service_name } => Transport::Grpc {
            service_name: service_name.clone(),
        },
        singbox::Transport::HttpUpgrade { path, host } => Transport::HttpUpgrade {
            path: path.clone(),
            host: host.clone(),
        },
        singbox::Transport::XHttp {
            path,
            host,
            mode,
            tuning,
        } => Transport::XHttp {
            path: path.clone(),
            host: host.clone(),
            mode: *mode,
            tuning: tuning.clone(),
        },
    };
    let security = match &c.security {
        singbox::ClientSecurity::None => ClientSecurity::None,
        singbox::ClientSecurity::Tls {
            server_name,
            fingerprint,
            alpn,
        } => ClientSecurity::Tls {
            server_name: server_name.clone(),
            fingerprint: checked_fingerprint(
                fingerprint
                    .clone()
                    .unwrap_or_else(|| vpn_api::DEFAULT_FINGERPRINT.into()),
            )?,
            alpn: alpn.clone(),
        },
        singbox::ClientSecurity::Reality {
            server_name,
            fingerprint,
            public_key,
            short_id,
        } => ClientSecurity::Reality {
            server_name: server_name.clone(),
            fingerprint: checked_fingerprint(fingerprint.clone())?,
            public_key: public_key.clone(),
            short_id: short_id.clone(),
        },
    };
    Ok(XrayClientConfig {
        name: c.name.clone(),
        inbound: c.inbound.clone(),
        inbound_protocol,
        transport,
        security,
        address: c.address.clone(),
        port: c.port,
        secret,
        flow,
        remark: c.remark.clone(),
    })
}

// ---- AmneziaWG ------------------------------------------------------------------------------

/// MTU of an AmneziaWG TUN whose config sets none (wg-quick's for a 1500 network).
pub const AWG_DEFAULT_MTU: u16 = 1420;

/// The tunnel of an AmneziaWG user (Android's TUN, the desktop program's netstack): the
/// user's own tunnel addresses (the server only takes packets from them), MTU, DNS servers
/// and routes (its `AllowedIPs`).
#[cfg_attr(target_os = "ios", allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwgTun {
    pub address4: Option<(String, u8)>,
    pub address6: Option<(String, u8)>,
    pub mtu: u16,
    pub dns: Vec<String>,
    pub routes: Vec<String>,
}

#[cfg_attr(target_os = "ios", allow(dead_code))]
// korsai-ignore[stringly-error]: the message ends up as the connection's error (the helper's `Failed`, or what `Tunnel::connect` returns), shown to the user as is; nothing tells failures apart
pub fn awg_tun(c: &AmneziaWgClientConfig) -> Result<AwgTun, String> {
    let mut tun = AwgTun {
        address4: None,
        address6: None,
        mtu: c.mtu.unwrap_or(AWG_DEFAULT_MTU),
        dns: c.dns.clone(),
        routes: Vec::new(),
    };
    for address in c.tunnel_address.split(',').map(str::trim) {
        let (ip, prefix) = cidr(address)
            .ok_or_else(|| tr!("the tunnel address {address:?} is not an IP address"))?;
        let slot = if ip.is_ipv4() {
            &mut tun.address4
        } else {
            &mut tun.address6
        };
        slot.get_or_insert((ip.to_string(), prefix));
    }
    if tun.address4.is_none() && tun.address6.is_none() {
        return Err(tr!("the config has no tunnel address"));
    }
    for route in &c.allowed_ips {
        let (ip, prefix) =
            cidr(route).ok_or_else(|| tr!("AllowedIPs {route:?} is not an IP range"))?;
        tun.routes.push(format!("{ip}/{prefix}"));
    }
    if tun.dns.is_empty() {
        tun.dns.push(TUN_DNS.into());
    }
    Ok(tun)
}

/// `ip/prefix`, or a bare `ip` (a host route).
fn cidr(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.trim();
    let (ip, prefix) = s.split_once('/').map_or((s, None), |(a, p)| (a, Some(p)));
    let ip: IpAddr = ip.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) => p.parse::<u8>().ok().filter(|p| *p <= max)?,
        None => max,
    };
    Some((ip, prefix))
}

/// The routes of a TUN that takes everything but the LAN (Android), from `routes` (empty: all
/// traffic): each default route (`0.0.0.0/0`, `::/0`) becomes the ranges of its family outside
/// [`PRIVATE_CIDRS`], so private addresses go to the network the device is on, as on desktop.
/// Routes narrower than that are the user's choice and stay. `inside`: addresses (`ip` or
/// `ip/prefix`; others are skipped) that must still reach the tunnel when private, such as
/// an AmneziaWG server's tunnel subnet and DNS server; they're added back as routes of their
/// own. Loopback isn't left out: it never goes into a VPN, and `::1/128` would cost a hundred
/// routes.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
pub fn lan_bypass_routes(routes: &[String], inside: &[String]) -> Vec<String> {
    let defaults = ["0.0.0.0/0".to_string(), "::/0".to_string()];
    let routes = if routes.is_empty() {
        &defaults[..]
    } else {
        routes
    };
    let private: Vec<Range> = PRIVATE_CIDRS
        .iter()
        .filter_map(|c| cidr(c))
        .filter(|(ip, _)| !ip.is_loopback())
        .map(Range::new)
        .collect();
    let mut out: Vec<String> = Vec::new();
    let push = |route: String, out: &mut Vec<String>| {
        if !out.contains(&route) {
            out.push(route);
        }
    };
    let mut replaced = Vec::new();
    for route in routes {
        match cidr(route) {
            Some((ip, 0)) => {
                let root = Range::new((ip, 0));
                let excluded: Vec<Range> = private
                    .iter()
                    .filter(|r| r.width == root.width)
                    .copied()
                    .collect();
                let mut ranges = Vec::new();
                complement(root, &excluded, &mut ranges);
                for r in ranges {
                    push(r.to_string(), &mut out);
                }
                replaced.push(root.width);
            }
            _ => push(route.clone(), &mut out),
        }
    }
    for address in inside {
        let Some(range) = cidr(address).map(Range::new) else {
            continue;
        };
        if replaced.contains(&range.width) && private.iter().any(|p| p.overlaps(&range)) {
            push(range.to_string(), &mut out);
        }
    }
    out
}

/// An IPv4 or IPv6 range as bits: `base` (the network, in the low `width` bits) and `prefix`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Range {
    base: u128,
    prefix: u8,
    width: u8,
}

impl Range {
    fn new((ip, prefix): (IpAddr, u8)) -> Self {
        let (bits, width) = match ip {
            IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
            IpAddr::V6(v6) => (u128::from(v6), 128),
        };
        Self {
            base: bits & mask(prefix, width),
            prefix,
            width,
        }
    }

    /// Whether the two share an address (one holds the other: they're prefixes).
    fn overlaps(&self, other: &Self) -> bool {
        let m = mask(self.prefix.min(other.prefix), self.width);
        self.width == other.width && self.base & m == other.base & m
    }

    /// Whether `other` holds all of this one.
    fn within(&self, other: &Self) -> bool {
        other.prefix <= self.prefix && self.overlaps(other)
    }
}

impl std::fmt::Display for Range {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ip = if self.width == 32 {
            // The base of a 32-bit range fits in 32 bits.
            IpAddr::from(std::net::Ipv4Addr::from(self.base as u32))
        } else {
            IpAddr::from(std::net::Ipv6Addr::from(self.base))
        };
        write!(f, "{ip}/{}", self.prefix)
    }
}

/// The first `prefix` bits of a `width`-bit address.
fn mask(prefix: u8, width: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        (u128::MAX << (128 - u32::from(prefix))) >> (128 - u32::from(width))
    }
}

/// The fewest ranges that cover `range` except `excluded`, into `out`, in address order.
fn complement(range: Range, excluded: &[Range], out: &mut Vec<Range>) {
    if !excluded.iter().any(|e| e.overlaps(&range)) {
        out.push(range);
    } else if !excluded.iter().any(|e| range.within(e)) && range.prefix < range.width {
        let half = |bit: u128| Range {
            base: range.base | bit,
            prefix: range.prefix + 1,
            width: range.width,
        };
        complement(half(0), excluded, out);
        complement(half(1 << (range.width - range.prefix - 1)), excluded, out);
    }
}

/// How a `.conf` obfuscation parameter is written for amneziawg-go's UAPI.
#[derive(Clone, Copy)]
enum AwgValue {
    /// As it is: numbers, ranges, `I1`-`I5` packet specs.
    Plain,
    /// A base64 key, as hex.
    Key,
    /// `1`/`0`/`true`/`false`, as `true`/`false`.
    Bool,
}

/// The UAPI key (and value kind) of an obfuscation parameter of the `.conf`, case-insensitively
/// (awg reads them so).
fn awg_param(key: &str) -> Option<(&'static str, AwgValue)> {
    use AwgValue::{Bool, Key, Plain};
    const PARAMS: &[(&str, &str, AwgValue)] = &[
        ("Jc", "jc", Plain),
        ("Jmin", "jmin", Plain),
        ("Jmax", "jmax", Plain),
        ("S1", "s1", Plain),
        ("S2", "s2", Plain),
        ("S3", "s3", Plain),
        ("S4", "s4", Plain),
        ("H1", "h1", Plain),
        ("H2", "h2", Plain),
        ("H3", "h3", Plain),
        ("H4", "h4", Plain),
        ("I1", "i1", Plain),
        ("I2", "i2", Plain),
        ("I3", "i3", Plain),
        ("I4", "i4", Plain),
        ("I5", "i5", Plain),
        ("HeaderProtectionKey", "header_protection_key", Key),
        ("ContentPaddingAddition", "content_padding_addition", Plain),
        ("RekeyAfterTime", "rekey_after_time", Plain),
        ("RekeyTimeout", "rekey_timeout", Plain),
        ("RejectAfterTime", "reject_after_time", Plain),
        ("KeepaliveTimeout", "keepalive_timeout", Plain),
        ("MaxHandshakeAttempts", "max_handshake_attempts", Plain),
        ("RandomTrailers", "random_trailers", Bool),
        ("DisableCookies", "disable_cookies", Bool),
    ];
    PARAMS
        .iter()
        .find(|(conf, _, _)| conf.eq_ignore_ascii_case(key))
        .map(|&(_, uapi, kind)| (uapi, kind))
}

/// A WireGuard key (base64 of 32 bytes) as the hex the UAPI takes.
fn key_hex(key: &str, what: &str) -> Result<String, String> {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(key.trim())
        .ok()
        .filter(|b| b.len() == 32)
        .ok_or_else(|| tr!("{what} is not a WireGuard key (32 bytes of base64)"))?;
    Ok(bytes.iter().fold(String::with_capacity(64), |mut hex, b| {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
        hex
    }))
}

/// The settings amneziawg-go's device takes (the UAPI `set` format, without `set=1` and the
/// closing blank line) for connecting through `c`, whose server address is already an IP.
#[cfg_attr(target_os = "ios", allow(dead_code))]
// korsai-ignore[stringly-error]: the message ends up as the connection's error (the helper's `Failed`, or what `Tunnel::connect` returns), shown to the user as is; nothing tells failures apart
pub fn awg_uapi(c: &AmneziaWgClientConfig) -> Result<String, String> {
    let mut out = String::new();
    let mut put = |key: &str, value: &str| -> Result<(), String> {
        // A line break would add a line of its own.
        if value.is_empty() || value.chars().any(char::is_control) {
            return Err(tr!("the config has a bad value for {key}: {value:?}"));
        }
        out.push_str(key);
        out.push('=');
        out.push_str(value);
        out.push('\n');
        Ok(())
    };
    put("private_key", &key_hex(&c.private_key, "PrivateKey")?)?;
    put("replace_peers", "true")?;
    for (key, value) in &c.obfuscation {
        let (uapi, kind) = awg_param(key).ok_or_else(|| {
            tr!("the AmneziaWG parameter {key} can't be used for connecting from this app yet")
        })?;
        let value = value.trim();
        let value = match kind {
            AwgValue::Plain => value.to_string(),
            AwgValue::Key => key_hex(value, key)?,
            AwgValue::Bool => match value.to_ascii_lowercase().as_str() {
                "1" | "true" => "true".into(),
                "0" | "false" => "false".into(),
                _ => return Err(tr!("{key} is {value:?}, not true or false")),
            },
        };
        put(uapi, &value)?;
    }
    put("public_key", &key_hex(&c.server_public_key, "PublicKey")?)?;
    if !c.preshared_key.trim().is_empty() {
        put("preshared_key", &key_hex(&c.preshared_key, "PresharedKey")?)?;
    }
    let host = vpn_api::bare_host(&c.address);
    let ip: IpAddr = host
        .parse()
        .map_err(|_| tr!("the server address {host} is not resolved to an IP"))?;
    put(
        "endpoint",
        &std::net::SocketAddr::new(ip, c.port).to_string(),
    )?;
    put(
        "persistent_keepalive_interval",
        &PERSISTENT_KEEPALIVE.to_string(),
    )?;
    put("replace_allowed_ips", "true")?;
    for route in &c.allowed_ips {
        let (ip, prefix) =
            cidr(route).ok_or_else(|| tr!("AllowedIPs {route:?} is not an IP range"))?;
        put("allowed_ip", &format!("{ip}/{prefix}"))?;
    }
    Ok(out)
}

/// Datagrams, sent and received, per UDP port with AmneziaWG port hopping on (`hop.go` in the
/// amneziawg program). Some networks let a UDP flow to a foreign host carry about 25 and then
/// drop it; on one, 2-5 kept up with the line (1.2-1.6 MB/s) and 12 or more lost so many
/// replies still on their way to the previous port that downloads crawled.
#[cfg(any(desktop, target_os = "android"))]
pub(crate) const AWG_HOP_PACKETS: u32 = 4;

/// The desktop AmneziaWG program's own settings (the block before [`awg_uapi`]'s): where to
/// serve `socks`, the tunnel's addresses, DNS servers and MTU, and with `hop`, the datagrams
/// per UDP port (port hopping).
#[cfg_attr(not(desktop), allow(dead_code))]
// korsai-ignore[stringly-error]: the message ends up as the connection's error (the helper's `Failed`, or what `Tunnel::connect` returns), shown to the user as is; nothing tells failures apart
pub fn awg_local(
    c: &AmneziaWgClientConfig,
    socks: &LocalSocks,
    hop: Option<u32>,
) -> Result<String, String> {
    use std::fmt::Write;
    let tun = awg_tun(c)?;
    let mut out = format!(
        "socks=127.0.0.1:{}\nusername={}\npassword={}\n",
        socks.port, socks.user, socks.pass
    );
    for (ip, _) in [&tun.address4, &tun.address6].into_iter().flatten() {
        let _ = writeln!(out, "address={ip}");
    }
    let mut dns: Vec<String> = tun
        .dns
        .iter()
        .filter_map(|d| d.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
        .collect();
    if dns.is_empty() {
        dns.push(TUN_DNS.into());
    }
    for ip in dns {
        let _ = writeln!(out, "dns={ip}");
    }
    let _ = writeln!(out, "mtu={}", tun.mtu);
    if let Some(hop) = hop {
        let _ = writeln!(out, "hop_packets={hop}");
    }
    Ok(out)
}

/// An AmneziaWG user whose `AllowedIPs` don't take everything: what they leave out goes
/// around the tunnel (as it would with awg-quick), and so does DNS, whose server may be
/// among it.
#[cfg_attr(not(desktop), allow(dead_code))]
// korsai-ignore[stringly-error]: the message ends up as the connection's error (the helper's `Failed`, or what `Tunnel::connect` returns), shown to the user as is; nothing tells failures apart
pub fn awg_split(singbox: &mut Value, c: &AmneziaWgClientConfig) -> Result<(), String> {
    let routes = awg_tun(c)?.routes;
    let everything = ["0.0.0.0/0", "::/0"]
        .iter()
        .all(|all| routes.iter().any(|r| r == all));
    // No AllowedIPs at all: a broken config, nothing to route around.
    if everything || routes.is_empty() {
        return Ok(());
    }
    let rule = json!({ "ip_cidr": routes, "invert": true, "outbound": "direct" });
    if let Some(rules) = singbox["route"]["rules"].as_array_mut() {
        rules.push(rule);
    }
    singbox["dns"]["final"] = json!("local");
    Ok(())
}

/// An AmneziaWG user without an IPv6 tunnel address whose `AllowedIPs` still send IPv6 into
/// the tunnel: the amneziawg program can't send IPv6 (it has no address to send it from), so
/// such connections would be accepted by the TUN and then closed at once. Browsers take
/// that as the site failing and don't retry over IPv4, so Cloudflare-hosted sites and others
/// with AAAA records fail instantly. Instead DNS answers IPv4 only, and IPv6 for the tunnel
/// is refused before the handshake (TUN rules with `reject` are matched on the first packet),
/// which makes clients fall back to IPv4. Call after [`awg_split`], so IPv6 it routes around
/// the tunnel still goes there.
#[cfg_attr(not(desktop), allow(dead_code))]
// korsai-ignore[stringly-error]: the message ends up as the connection's error (the helper's `Failed`, or what `Tunnel::connect` returns), shown to the user as is; nothing tells failures apart
pub fn awg_ipv4_only(singbox: &mut Value, c: &AmneziaWgClientConfig) -> Result<(), String> {
    let tun = awg_tun(c)?;
    let ipv6_into_tunnel = tun.routes.iter().any(|r| {
        r.split('/')
            .next()
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .is_some_and(|ip| ip.is_ipv6())
    });
    if tun.address6.is_some() || !ipv6_into_tunnel {
        return Ok(());
    }
    singbox["dns"]["strategy"] = json!("ipv4_only");
    if let Some(rules) = singbox["route"]["rules"].as_array_mut() {
        rules.push(json!({ "ip_version": 6, "action": "reject" }));
    }
    Ok(())
}

// ---- sing-box -------------------------------------------------------------------------------

/// Why a naive user can't connect from this app on any platform: naive needs a sing-box
/// built with cronet, and the bundled sing-box-extended isn't (iOS only has xray).
pub fn singbox_unsupported_naive() -> String {
    tr!(
        "naive users can't connect from this app (its sing-box has no naive client); import \
         the share link into a client app with NaiveProxy support instead"
    )
}

/// [`singbox_unsupported_naive`] for `c`, if it is a naive user.
pub fn singbox_unsupported(c: &SingBoxClientConfig) -> Option<String> {
    c.credentials
        .needs_naive_outbound()
        .then(singbox_unsupported_naive)
}

/// The user's sing-box outbound, tagged `proxy`.
pub fn singbox_outbound(c: &SingBoxClientConfig) -> Value {
    c.client_json()["outbounds"][0].clone()
}

/// A sing-box outbound to a local SOCKS inbound (xray's), tagged `proxy`.
pub fn socks_outbound(socks: &LocalSocks) -> Value {
    json!({
        "type": "socks",
        "tag": "proxy",
        "server": "127.0.0.1",
        "server_port": socks.port,
        "version": "5",
        "username": socks.user,
        "password": socks.pass,
    })
}

/// sing-box serving `socks` for the user's outbound.
#[allow(
    dead_code,
    reason = "used by the Android build, tunnel/mobile.rs (sing-box serving the SOCKS inbound)"
)]
pub fn singbox_socks(c: &SingBoxClientConfig, socks: &LocalSocks) -> Value {
    json!({
        "log": { "level": "warn" },
        "inbounds": [{
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": socks.port,
            "users": [{ "username": socks.user, "password": socks.pass }],
        }],
        "outbounds": [singbox_outbound(c), { "type": "direct", "tag": "direct" }],
        "route": {
            "rules": [
                { "action": "sniff" },
                { "ip_cidr": PRIVATE_CIDRS, "outbound": "direct" },
            ],
            "final": "proxy",
        },
    })
}

/// sing-box owning a TUN that takes all of the device's traffic (desktop), sending it to
/// `proxy`. `exclude`: the server's addresses, routed around the TUN so the connection to the
/// server can't loop into it. DNS queries, whatever server they're for, are answered through
/// the proxy. The LAN stays off the TUN but for `resolvers` ([`lan_route_exclude`]).
/// `interface`: the TUN's name (macOS picks a `utunN` itself).
pub fn singbox_tun(
    proxy: Value,
    exclude: &[IpAddr],
    resolvers: &[IpAddr],
    interface: Option<&str>,
) -> Value {
    json!({
        "log": { "level": "warn" },
        "dns": {
            "servers": [
                { "type": "tcp", "tag": "remote", "server": TUN_DNS, "detour": "proxy" },
                { "type": "local", "tag": "local" },
            ],
            "final": "remote",
            "strategy": "prefer_ipv4",
        },
        "inbounds": [tun_inbound(exclude, resolvers, interface)],
        "outbounds": [proxy, { "type": "direct", "tag": "direct" }],
        "route": {
            "rules": [
                { "action": "sniff" },
                { "protocol": "dns", "action": "hijack-dns" },
                { "ip_is_private": true, "outbound": "direct" },
            ],
            "final": "proxy",
            "auto_detect_interface": true,
            "default_domain_resolver": "local",
        },
    })
}

/// The ranges a desktop TUN routes around so the LAN keeps working: [`PRIVATE_CIDRS`]
/// (without loopback, which never enters it) and the limited broadcast. Without them, the
/// specific routes sing-box puts in its table once anything is excluded cover the LAN too,
/// and win over the LAN's own route: replies to connections from other devices (Syncthing,
/// KDE Connect, SSH) and LAN broadcasts and multicast (their discovery) would go into the TUN
/// and be lost. The ranges keep out the TUN's own subnets and `resolvers` (the system's DNS
/// servers; others are skipped), so DNS queries to a LAN resolver are still answered by
/// sing-box instead of leaving around the tunnel.
pub fn lan_route_exclude(resolvers: &[IpAddr]) -> Vec<String> {
    let inside: Vec<Range> = [
        (TUN_ADDRESS4.parse().ok(), TUN_PREFIX4),
        (TUN_ADDRESS6.parse().ok(), TUN_PREFIX6),
    ]
    .into_iter()
    .filter_map(|(ip, prefix)| ip.map(|ip| Range::new((ip, prefix))))
    .chain(resolvers.iter().map(|ip| {
        let width = if ip.is_ipv4() { 32 } else { 128 };
        Range::new((*ip, width))
    }))
    .collect();
    let mut out = Vec::new();
    for (ip, prefix) in PRIVATE_CIDRS.iter().filter_map(|c| cidr(c)) {
        if ip.is_loopback() {
            continue;
        }
        let mut ranges = Vec::new();
        complement(Range::new((ip, prefix)), &inside, &mut ranges);
        out.extend(ranges.iter().map(Range::to_string));
    }
    out.push("255.255.255.255/32".into());
    out
}

/// The DNS servers of `/etc/resolv.conf` (Linux, macOS); none where there is no such file.
#[cfg_attr(not(desktop), allow(dead_code))]
pub fn system_resolvers() -> Vec<IpAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|text| parse_resolv_conf(&text))
        // korsai-ignore[silent-error]: Windows has no resolv.conf; without one no LAN resolver is kept in the TUN, which only matters for a LAN resolver and must not stop connecting
        .unwrap_or_default()
}

/// The `nameserver` addresses of a `resolv.conf` (a scope id, `%eth0`, dropped).
fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "nameserver").then_some(())?;
            let address = words.next()?;
            address.split('%').next()?.parse().ok()
        })
        .collect()
}

/// sing-box's TUN inbound taking all of the device's traffic (desktop), with routes around it
/// for `exclude` and the LAN ([`lan_route_exclude`], keeping `resolvers` inside), named
/// `interface` when given.
pub fn tun_inbound(exclude: &[IpAddr], resolvers: &[IpAddr], interface: Option<&str>) -> Value {
    let mut tun = json!({
        "type": "tun",
        "tag": "tun-in",
        "address": [
            format!("{TUN_ADDRESS4}/{TUN_PREFIX4}"),
            format!("{TUN_ADDRESS6}/{TUN_PREFIX6}"),
        ],
        "mtu": 9000,
        "auto_route": true,
        "strict_route": true,
    });
    if let Some(name) = interface {
        tun["interface_name"] = json!(name);
    }
    let mut routes_around: Vec<String> = exclude
        .iter()
        .map(|ip| match ip {
            IpAddr::V4(_) => format!("{ip}/32"),
            IpAddr::V6(_) => format!("{ip}/128"),
        })
        .collect();
    routes_around.extend(lan_route_exclude(resolvers));
    tun["route_exclude_address"] = json!(routes_around);
    tun
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn xray_user() -> XrayClientConfig {
        XrayClientConfig {
            name: "alice".into(),
            inbound: "vless-reality".into(),
            inbound_protocol: InboundProtocol::Vless,
            transport: Transport::Tcp,
            security: ClientSecurity::Reality {
                server_name: "www.microsoft.com".into(),
                fingerprint: "chrome".into(),
                public_key: "7DGQ2d5yDXN_Ea9yPGtD8eUuAzd6E4ICnkOqzXyD6mI".into(),
                short_id: Some("0123456789abcdef".into()),
            },
            address: "203.0.113.10".into(),
            port: 443,
            secret: "11111111-2222-3333-4444-555555555555".into(),
            flow: Some("xtls-rprx-vision".into()),
            remark: "alice".into(),
        }
    }

    pub fn singbox_user(credentials: Credentials) -> SingBoxClientConfig {
        SingBoxClientConfig {
            name: "bob".into(),
            inbound: "in".into(),
            credentials,
            transport: singbox::Transport::WebSocket {
                path: "/ws".into(),
                host: Some("cdn.example.com".into()),
            },
            security: singbox::ClientSecurity::Tls {
                server_name: "vpn.example.com".into(),
                fingerprint: None,
                alpn: vec![],
            },
            address: "203.0.113.20".into(),
            port: 8443,
            remark: "bob".into(),
        }
    }

    /// 32 bytes of `b`, as base64 and as hex.
    fn key(b: u8) -> (String, String) {
        use base64::Engine;
        (
            base64::engine::general_purpose::STANDARD.encode([b; 32]),
            format!("{b:02x}").repeat(32),
        )
    }

    pub fn awg_user() -> AmneziaWgClientConfig {
        AmneziaWgClientConfig {
            name: "carol".into(),
            private_key: key(1).0,
            tunnel_address: "10.8.0.2/32".into(),
            dns: vec!["1.1.1.1".into(), "1.0.0.1".into()],
            mtu: Some(1380),
            obfuscation: [
                ("Jc", "4"),
                ("Jmin", "40"),
                ("Jmax", "70"),
                ("S1", "24"),
                ("H1", "120000000-139999999"),
                ("I1", "<b 0xc0ffee>"),
                ("HeaderProtectionKey", &key(4).0),
                ("RandomTrailers", "1"),
            ]
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .into(),
            server_public_key: key(2).0,
            preshared_key: key(3).0,
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            address: "203.0.113.30".into(),
            port: 51820,
        }
    }

    #[test]
    fn awg_uapi_has_the_device_then_the_peer() {
        let uapi = awg_uapi(&awg_user()).unwrap();
        let expected = format!(
            "private_key={}
replace_peers=true
h1=120000000-139999999
header_protection_key={}
i1=<b 0xc0ffee>
jc=4
jmax=70
jmin=40
random_trailers=true
s1=24
public_key={}
preshared_key={}
endpoint=203.0.113.30:51820
persistent_keepalive_interval=25
replace_allowed_ips=true
allowed_ip=0.0.0.0/0
allowed_ip=::/0
",
            key(1).1,
            key(4).1,
            key(2).1,
            key(3).1,
        );
        assert_eq!(uapi, expected);

        let mut v6 = awg_user();
        v6.address = "[2001:db8::30]".into();
        v6.preshared_key = String::new();
        let uapi = awg_uapi(&v6).unwrap();
        assert!(uapi.contains("endpoint=[2001:db8::30]:51820\n"), "{uapi}");
        assert!(!uapi.contains("preshared_key"));
    }

    #[test]
    fn awg_uapi_refuses_what_it_cant_write() {
        let with = |f: fn(&mut AmneziaWgClientConfig)| {
            let mut c = awg_user();
            f(&mut c);
            awg_uapi(&c).unwrap_err()
        };
        assert!(with(|c| c.private_key = "short".into()).contains("PrivateKey"));
        assert!(with(|c| c.address = "vpn.example.com".into()).contains("not resolved"));
        let unknown = with(|c| {
            c.obfuscation.insert("Future".into(), "1".into());
        });
        assert!(unknown.contains("Future"), "{unknown}");
        let injected = with(|c| {
            c.obfuscation
                .insert("I2".into(), "<b 0x00>\nendpoint=1.2.3.4:1".into());
        });
        assert!(injected.contains("bad value"), "{injected}");
        assert!(with(|c| {
            c.obfuscation.insert("DisableCookies".into(), "yes".into());
        })
        .contains("DisableCookies"));
        // Case doesn't matter, as for awg.
        let mut c = awg_user();
        c.obfuscation = [("jc".to_string(), "3".to_string())].into();
        assert!(awg_uapi(&c).unwrap().contains("\njc=3\n"));
    }

    #[test]
    fn awg_tun_takes_the_users_addresses() {
        let tun = awg_tun(&awg_user()).unwrap();
        assert_eq!(
            tun,
            AwgTun {
                address4: Some(("10.8.0.2".into(), 32)),
                address6: None,
                mtu: 1380,
                dns: vec!["1.1.1.1".into(), "1.0.0.1".into()],
                routes: vec!["0.0.0.0/0".into(), "::/0".into()],
            }
        );
        let mut c = awg_user();
        c.tunnel_address = "10.8.0.2, fd00::2/128".into();
        c.mtu = None;
        c.dns.clear();
        c.allowed_ips = vec!["10.0.0.0/8".into(), "192.0.2.1".into()];
        let tun = awg_tun(&c).unwrap();
        assert_eq!(tun.address4, Some(("10.8.0.2".into(), 32)));
        assert_eq!(tun.address6, Some(("fd00::2".into(), 128)));
        assert_eq!(tun.mtu, AWG_DEFAULT_MTU);
        assert_eq!(tun.dns, [TUN_DNS]);
        assert_eq!(tun.routes, ["10.0.0.0/8", "192.0.2.1/32"]);
        c.tunnel_address = "10.8.0.2/33".into();
        assert!(awg_tun(&c).is_err());
    }

    #[test]
    fn lan_bypass_routes_leave_private_ranges_out() {
        let routes = lan_bypass_routes(&[], &[]);
        let v4: Vec<&str> = routes
            .iter()
            .map(String::as_str)
            .filter(|r| !r.contains(':'))
            .collect();
        assert_eq!(
            v4,
            [
                "0.0.0.0/5",
                "8.0.0.0/7",
                "11.0.0.0/8",
                "12.0.0.0/6",
                "16.0.0.0/4",
                "32.0.0.0/3",
                "64.0.0.0/3",
                "96.0.0.0/6",
                "100.0.0.0/10",
                "100.128.0.0/9",
                "101.0.0.0/8",
                "102.0.0.0/7",
                "104.0.0.0/5",
                "112.0.0.0/4",
                "128.0.0.0/3",
                "160.0.0.0/5",
                "168.0.0.0/8",
                "169.0.0.0/9",
                "169.128.0.0/10",
                "169.192.0.0/11",
                "169.224.0.0/12",
                "169.240.0.0/13",
                "169.248.0.0/14",
                "169.252.0.0/15",
                "169.255.0.0/16",
                "170.0.0.0/7",
                "172.0.0.0/12",
                "172.32.0.0/11",
                "172.64.0.0/10",
                "172.128.0.0/9",
                "173.0.0.0/8",
                "174.0.0.0/7",
                "176.0.0.0/4",
                "192.0.0.0/9",
                "192.128.0.0/11",
                "192.160.0.0/13",
                "192.169.0.0/16",
                "192.170.0.0/15",
                "192.172.0.0/14",
                "192.176.0.0/12",
                "192.192.0.0/10",
                "193.0.0.0/8",
                "194.0.0.0/7",
                "196.0.0.0/6",
                "200.0.0.0/5",
                "208.0.0.0/4",
                "240.0.0.0/4",
            ]
        );
        let v6: Vec<&str> = routes
            .iter()
            .map(String::as_str)
            .filter(|r| r.contains(':'))
            .collect();
        assert_eq!(
            v6,
            [
                "::/1",
                "8000::/2",
                "c000::/3",
                "e000::/4",
                "f000::/5",
                "f800::/6",
                "fe00::/9",
                "fec0::/10",
            ]
        );
    }

    #[test]
    fn lan_bypass_routes_keep_the_tunnels_own_addresses_and_narrow_routes() {
        let all = ["0.0.0.0/0".to_string()];
        let inside = [
            "10.8.0.2/24".to_string(),
            "10.8.0.1".to_string(),
            "1.1.1.1".to_string(),
            "dns.example".to_string(),
            "fd00::2/128".to_string(),
        ];
        let routes = lan_bypass_routes(&all, &inside);
        assert!(routes.contains(&"10.8.0.0/24".to_string()));
        assert!(routes.contains(&"10.8.0.1/32".to_string()));
        // Public: the default's replacement already covers it. IPv6: not replaced, so no
        // IPv6 goes into the tunnel.
        assert!(!routes.iter().any(|r| r == "1.1.1.1/32" || r.contains(':')));

        let narrow = ["10.0.0.0/8".to_string(), "192.0.2.1/32".to_string()];
        assert_eq!(lan_bypass_routes(&narrow, &inside), narrow);
    }

    #[test]
    fn awg_local_has_the_socks_and_the_tunnel() {
        let mut c = awg_user();
        c.tunnel_address = "10.8.0.2/32, fd00::2/128".into();
        c.dns = vec!["9.9.9.9".into(), "dns.example".into()];
        assert_eq!(
            awg_local(&c, &socks(), None).unwrap(),
            "socks=127.0.0.1:10808\nusername=u\npassword=p\naddress=10.8.0.2\n\
             address=fd00::2\ndns=9.9.9.9\nmtu=1380\n"
        );
        assert!(awg_local(&c, &socks(), Some(4))
            .unwrap()
            .ends_with("\nmtu=1380\nhop_packets=4\n"));
        c.dns = vec!["dns.example".into()];
        assert!(awg_local(&c, &socks(), None)
            .unwrap()
            .contains("\ndns=1.1.1.1\n"));
    }

    #[test]
    fn awg_split_routes_the_rest_around_the_tunnel() {
        let tun = || singbox_tun(socks_outbound(&socks()), &[], &[], None);
        let mut full = tun();
        awg_split(&mut full, &awg_user()).unwrap();
        assert_eq!(full, tun());

        let mut c = awg_user();
        c.allowed_ips = vec!["10.0.0.0/8".into(), "192.0.2.1".into()];
        let mut split = tun();
        awg_split(&mut split, &c).unwrap();
        assert_eq!(
            split["route"]["rules"].as_array().unwrap().last().unwrap(),
            &json!({ "ip_cidr": ["10.0.0.0/8", "192.0.2.1/32"], "invert": true, "outbound": "direct" })
        );
        assert_eq!(split["dns"]["final"], "local");
    }

    #[test]
    fn awg_without_ipv6_refuses_ipv6_instead_of_breaking_it() {
        let tun = || singbox_tun(socks_outbound(&socks()), &[], &[], None);
        let v6_reject = json!({ "ip_version": 6, "action": "reject" });

        // IPv4 address only, ::/0 into the tunnel: IPv4-only DNS, IPv6 refused.
        let mut v4_only = tun();
        awg_ipv4_only(&mut v4_only, &awg_user()).unwrap();
        assert_eq!(v4_only["dns"]["strategy"], "ipv4_only");
        let rules = v4_only["route"]["rules"].as_array().unwrap();
        assert_eq!(rules.last().unwrap(), &v6_reject);
        // DNS is still hijacked first, and private addresses still go direct.
        assert_eq!(rules[1]["action"], "hijack-dns");
        assert_eq!(rules[2]["ip_is_private"], true);

        // An IPv6 tunnel address: IPv6 works through the tunnel, nothing changes.
        let mut c = awg_user();
        c.tunnel_address = "10.8.0.2/32, fd00::2/128".into();
        let mut dual = tun();
        awg_ipv4_only(&mut dual, &c).unwrap();
        assert_eq!(dual, tun());

        // No IPv6 into the tunnel: awg_split sends it around, nothing to refuse.
        let mut c = awg_user();
        c.allowed_ips = vec!["0.0.0.0/0".into()];
        let mut around = tun();
        awg_split(&mut around, &c).unwrap();
        let split_only = around.clone();
        awg_ipv4_only(&mut around, &c).unwrap();
        assert_eq!(around, split_only);

        // Split with some IPv6 into the tunnel: the split rule stays before the refusal,
        // so IPv6 outside AllowedIPs still goes direct.
        let mut c = awg_user();
        c.allowed_ips = vec!["10.0.0.0/8".into(), "2001:db8::/32".into()];
        let mut split = tun();
        awg_split(&mut split, &c).unwrap();
        awg_ipv4_only(&mut split, &c).unwrap();
        let rules = split["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[rules.len() - 2]["invert"], true);
        assert_eq!(rules[rules.len() - 1], v6_reject);
    }

    fn socks() -> LocalSocks {
        LocalSocks {
            port: 10808,
            user: "u".into(),
            pass: "p".into(),
        }
    }

    #[test]
    fn local_socks_is_random_and_has_a_url() {
        let a = LocalSocks::new(1080);
        let b = LocalSocks::new(1080);
        assert_ne!(a.pass, b.pass);
        assert_eq!(a.pass.len(), 32);
        assert_eq!(
            a.url(),
            format!("socks5://{}:{}@127.0.0.1:1080", a.user, a.pass)
        );
    }

    #[test]
    fn colors_are_stripped() {
        assert_eq!(
            strip_ansi("\u{1b}[31mFATAL\u{1b}[0m[0000] start"),
            "FATAL[0000] start"
        );
        assert_eq!(strip_ansi("plain"), "plain");
    }

    #[test]
    fn xray_socks_has_one_protected_inbound() {
        let v = xray_socks(&xray_user(), &socks());
        let inbounds = v["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 1);
        assert_eq!(inbounds[0]["listen"], "127.0.0.1");
        assert_eq!(inbounds[0]["settings"]["auth"], "password");
        assert_eq!(inbounds[0]["settings"]["accounts"][0]["pass"], "p");
        assert_eq!(v["outbounds"][0]["tag"], "proxy");
        assert_eq!(v["routing"]["domainStrategy"], "AsIs");
        // No geoip:/geosite: rules, so no geo files are needed.
        assert!(!v.to_string().contains("geoip:"));
    }

    #[test]
    fn xray_tun_reads_a_tun() {
        let v = xray_tun(&xray_user());
        assert_eq!(v["inbounds"][0]["protocol"], "tun");
        assert_eq!(v["outbounds"][0]["streamSettings"]["security"], "reality");
    }

    #[test]
    fn singbox_users_convert_to_xray_where_possible() {
        let x = xray_from_singbox(&singbox_user(Credentials::Trojan {
            password: "pw".into(),
        }))
        .unwrap();
        assert_eq!(x.inbound_protocol, InboundProtocol::Trojan);
        assert_eq!(x.secret, "pw");
        assert!(matches!(x.transport, Transport::WebSocket { .. }));
        assert!(matches!(
            x.security,
            ClientSecurity::Tls { ref fingerprint, .. } if fingerprint == "chrome"
        ));
        let err = xray_from_singbox(&singbox_user(Credentials::Hysteria2 {
            password: "pw".into(),
            obfs_password: None,
        }))
        .unwrap_err();
        assert!(err.contains("hysteria2"), "{err}");
    }

    #[test]
    fn singbox_conversion_rejects_insecure_or_unknown_fingerprints_without_fallback() {
        let mut user = singbox_user(Credentials::Vless {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            flow: None,
        });
        for fingerprint in [
            "go", "Go", "GO", "golang", "none", "off", "raw", "", "unknown",
        ] {
            user.security = singbox::ClientSecurity::Tls {
                server_name: "vpn.example.com".into(),
                fingerprint: Some(fingerprint.into()),
                alpn: vec![],
            };
            let err = xray_from_singbox(&user).unwrap_err();
            assert!(
                err.contains("invalid fingerprint"),
                "{fingerprint:?}: {err}"
            );
        }
    }

    #[test]
    fn naive_users_are_refused_before_connecting() {
        let naive = singbox_user(Credentials::Naive {
            username: "bob".into(),
            password: "pw".into(),
            quic: false,
            congestion_control: None,
        });
        assert!(singbox_unsupported(&naive).is_some_and(|e| e.contains("naive")));
        let trojan = singbox_user(Credentials::Trojan {
            password: "pw".into(),
        });
        assert!(singbox_unsupported(&trojan).is_none());
    }

    #[test]
    fn singbox_socks_serves_the_user_outbound() {
        let user = singbox_user(Credentials::Vless {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            flow: None,
        });
        let v = singbox_socks(&user, &socks());
        assert_eq!(v["inbounds"][0]["type"], "socks");
        assert_eq!(v["inbounds"][0]["users"][0]["password"], "p");
        assert_eq!(v["outbounds"][0]["tag"], "proxy");
        assert_eq!(v["outbounds"][0]["type"], "vless");
        assert_eq!(v["route"]["final"], "proxy");
    }

    #[test]
    fn singbox_tun_excludes_the_server() {
        let ips: Vec<IpAddr> = vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        let v = singbox_tun(socks_outbound(&socks()), &ips, &[], Some("mvpn0"));
        let tun = &v["inbounds"][0];
        assert_eq!(tun["auto_route"], true);
        assert_eq!(tun["interface_name"], "mvpn0");
        let mut expected = vec!["203.0.113.10/32".to_string(), "2001:db8::1/128".to_string()];
        expected.extend(lan_route_exclude(&[]));
        assert_eq!(tun["route_exclude_address"], json!(expected));
        assert_eq!(v["outbounds"][0]["type"], "socks");
        assert_eq!(v["outbounds"][0]["username"], "u");
        assert_eq!(
            singbox_tun(json!({}), &[], &[], None)["inbounds"][0]["route_exclude_address"],
            json!(lan_route_exclude(&[]))
        );
    }

    #[test]
    fn lan_stays_off_the_tun_but_for_its_own_subnet_and_resolvers() {
        let has = |routes: &[String], r: &str| routes.iter().any(|x| x == r);
        let routes = lan_route_exclude(&[]);
        for lan in [
            "10.0.0.0/8",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "224.0.0.0/4",
            "255.255.255.255/32",
            "fe80::/10",
            "ff00::/8",
        ] {
            assert!(has(&routes, lan), "{lan}: {routes:?}");
        }
        // Loopback never enters the TUN; the TUN's own subnets must stay in it.
        assert!(!routes
            .iter()
            .any(|r| r.starts_with("127.") || r == "::1/128"));
        assert!(!has(&routes, "172.16.0.0/12"));
        assert!(has(&routes, "172.19.0.4/30") && has(&routes, "172.18.0.0/16"));
        assert!(!has(&routes, "fc00::/7") && has(&routes, "fc00::/8"));

        // A LAN resolver stays inside (its queries are hijacked); public ones change nothing.
        let resolvers = ["192.168.1.1".parse().unwrap(), "77.88.8.8".parse().unwrap()];
        let routes = lan_route_exclude(&resolvers);
        assert!(!has(&routes, "192.168.0.0/16"));
        assert!(has(&routes, "192.168.1.0/32") && has(&routes, "192.168.1.2/31"));
        assert!(has(&routes, "10.0.0.0/8"));
        assert!(!routes.iter().any(|r| r.starts_with("77.")));
    }

    #[test]
    fn resolv_conf_nameservers() {
        let text = "# generated\nsearch lan\nnameserver 192.168.1.1\n  nameserver\tfe80::1%wlan0\n\
                    nameserver bogus\noptions edns0\n";
        assert_eq!(
            parse_resolv_conf(text),
            [
                "192.168.1.1".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap()
            ]
        );
    }

    /// Checks every generated config with the real cores, when they're in `PATH`:
    /// `cargo test -p vpn-app -- --ignored`.
    #[test]
    #[ignore = "needs xray and sing-box in PATH"]
    fn cores_accept_the_configs() {
        let dir = tempfile::tempdir().unwrap();
        let check = |name: &str, v: &Value, cmd: &[&str]| {
            let path = dir.path().join(name);
            std::fs::write(&path, serde_json::to_vec_pretty(v).unwrap()).unwrap();
            let out = std::process::Command::new(cmd[0])
                .args(&cmd[1..])
                .arg(&path)
                .output()
                .unwrap_or_else(|e| panic!("{}: {e}", cmd[0]));
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(out.status.success(), "{name}: {text}");
            // Deprecated options stop working in a later version. (xray also calls whole
            // transports deprecated, e.g. WebSocket: that's the server's choice.)
            if cmd[0] == "sing-box" {
                assert!(!text.to_lowercase().contains("deprecat"), "{name}: {text}");
            }
        };
        let xray = &["xray", "run", "-test", "-c"];
        let singbox = &["sing-box", "check", "-c"];
        check("xray-socks.json", &xray_socks(&xray_user(), &socks()), xray);
        check("xray-tun.json", &xray_tun(&xray_user()), xray);
        // AmneziaWG on the desktop: sing-box's TUN to the amneziawg program's SOCKS port,
        // with the AllowedIPs it leaves out around the tunnel.
        let mut awg = awg_user();
        awg.allowed_ips = vec!["10.0.0.0/8".into()];
        let mut tun = singbox_tun(socks_outbound(&socks()), &[], &[], Some("mvpn0"));
        awg_split(&mut tun, &awg).unwrap();
        check("sb-tun-awg-split.json", &tun, singbox);
        // An IPv4-only AmneziaWG tunnel taking everything: IPv6 refused.
        let mut tun = singbox_tun(socks_outbound(&socks()), &[], &[], Some("mvpn0"));
        awg_split(&mut tun, &awg_user()).unwrap();
        awg_ipv4_only(&mut tun, &awg_user()).unwrap();
        check("sb-tun-awg-ipv4-only.json", &tun, singbox);
        let users = [
            Credentials::Vless {
                uuid: "11111111-2222-3333-4444-555555555555".into(),
                flow: None,
            },
            Credentials::Vmess {
                uuid: "11111111-2222-3333-4444-555555555555".into(),
            },
            Credentials::Trojan {
                password: "pw".into(),
            },
        ];
        for (i, credentials) in users.into_iter().enumerate() {
            let user = singbox_user(credentials);
            check(
                &format!("sb-socks-{i}.json"),
                &singbox_socks(&user, &socks()),
                singbox,
            );
            let ips = ["203.0.113.20".parse().unwrap()];
            let tun = singbox_tun(singbox_outbound(&user), &ips, &[], Some("mvpn0"));
            check(&format!("sb-tun-{i}.json"), &tun, singbox);
            let as_xray = xray_from_singbox(&user).unwrap();
            check(&format!("xray-from-sb-{i}.json"), &xray_tun(&as_xray), xray);
        }
        let tun = singbox_tun(socks_outbound(&socks()), &[], &[], None);
        check("sb-tun-socks.json", &tun, singbox);
        // Split routing through exits of every kind; the AmneziaWG exit's endpoint needs
        // sing-box-extended (the bundled one), plain sing-box rejects its `amnezia` options.
        let split = super::super::split::tests::split();
        let ips = ["203.0.113.10".parse().unwrap()];
        let tun = super::super::split::singbox_split_tun(&split, &ips, &[], Some("mvpn0")).unwrap();
        check("sb-split-tun.json", &tun, singbox);
        let socks_config = super::super::split::singbox_split_socks(&split, &socks()).unwrap();
        check("sb-split-socks.json", &socks_config, singbox);
    }
}
