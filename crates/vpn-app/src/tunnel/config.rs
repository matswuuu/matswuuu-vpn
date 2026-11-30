//! Core configs for connecting this device through a protocol user, built from its client
//! config:
//!
//! - desktop: sing-box owns the TUN (auto routes, DNS hijack) and sends everything to the
//!   proxy: to the server for sing-box users, to a local xray SOCKS inbound for xray users;
//! - Android: the core only serves a password-protected SOCKS inbound on loopback, and
//!   tun2proxy feeds it the packets of the VpnService's TUN;
//! - iOS: xray, inside the Network Extension, reads the tunnel's fd itself.
//!
//! Neither config needs geo files: private ranges are listed out.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vpn_api::singbox::{self, Credentials, SingBoxClientConfig};
use vpn_api::{ClientSecurity, InboundProtocol, Transport, XrayClientConfig};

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

fn sniffing() -> Value {
    json!({ "enabled": true, "destOverride": ["http", "tls", "quic"] })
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
            "sniffing": sniffing(),
        }),
    )
}

/// xray reading packets from a TUN whose fd it gets through the `xray.tun.fd` environment
/// variable (iOS: NetworkExtension's utun).
pub fn xray_tun(c: &XrayClientConfig) -> Value {
    xray_tunnel(
        c,
        json!({
            "tag": "tun-in",
            "port": 0,
            "protocol": "tun",
            "settings": { "name": "xray0", "mtu": TUN_MTU },
            "sniffing": sniffing(),
        }),
    )
}

/// The xray equivalent of a sing-box user, for platforms that only have xray (iOS). xray has
/// no Hysteria2 or TUIC client here, so those can't be converted.
pub fn xray_from_singbox(c: &SingBoxClientConfig) -> Result<XrayClientConfig, String> {
    let (inbound_protocol, secret, flow) = match &c.credentials {
        Credentials::Vless { uuid, flow } => (InboundProtocol::Vless, uuid.clone(), flow.clone()),
        Credentials::Vmess { uuid } => (InboundProtocol::Vmess, uuid.clone(), None),
        Credentials::Trojan { password } => (InboundProtocol::Trojan, password.clone(), None),
        other => {
            return Err(format!(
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
    };
    let security = match &c.security {
        singbox::ClientSecurity::None => ClientSecurity::None,
        singbox::ClientSecurity::Tls {
            server_name,
            fingerprint,
            alpn,
        } => ClientSecurity::Tls {
            server_name: server_name.clone(),
            fingerprint: fingerprint.clone().unwrap_or_else(|| "chrome".into()),
            alpn: alpn.clone(),
        },
        singbox::ClientSecurity::Reality {
            server_name,
            fingerprint,
            public_key,
            short_id,
        } => ClientSecurity::Reality {
            server_name: server_name.clone(),
            fingerprint: fingerprint.clone(),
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

// ---- sing-box -------------------------------------------------------------------------------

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
/// the proxy. `interface`: the TUN's name (macOS picks a `utunN` itself).
pub fn singbox_tun(proxy: Value, exclude: &[IpAddr], interface: Option<&str>) -> Value {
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
    if !exclude.is_empty() {
        tun["route_exclude_address"] = exclude
            .iter()
            .map(|ip| match ip {
                IpAddr::V4(_) => format!("{ip}/32"),
                IpAddr::V6(_) => format!("{ip}/128"),
            })
            .collect();
    }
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
        "inbounds": [tun],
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
        let v = singbox_tun(socks_outbound(&socks()), &ips, Some("mvpn0"));
        let tun = &v["inbounds"][0];
        assert_eq!(tun["auto_route"], true);
        assert_eq!(tun["interface_name"], "mvpn0");
        assert_eq!(
            tun["route_exclude_address"],
            json!(["203.0.113.10/32", "2001:db8::1/128"])
        );
        assert_eq!(v["outbounds"][0]["type"], "socks");
        assert_eq!(v["outbounds"][0]["username"], "u");
        assert!(singbox_tun(json!({}), &[], None)["inbounds"][0]
            .get("route_exclude_address")
            .is_none());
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
            let tun = singbox_tun(singbox_outbound(&user), &ips, Some("mvpn0"));
            check(&format!("sb-tun-{i}.json"), &tun, singbox);
            let as_xray = xray_from_singbox(&user).unwrap();
            check(&format!("xray-from-sb-{i}.json"), &xray_tun(&as_xray), xray);
        }
        let tun = singbox_tun(socks_outbound(&socks()), &[], None);
        check("sb-tun-socks.json", &tun, singbox);
    }
}
