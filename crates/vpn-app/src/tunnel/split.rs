//! Split routing on this device: sing-box alone, with several exits (protocol users of the
//! account, on different nodes). Private addresses and Region sites go out directly, the rest
//! through the exit chosen by the destination's country, as split routing on a sing-box entry
//! node does: the same [`vpn_api::routing::apply`] merges the plan into the device's config.
//!
//! - desktop ([`singbox_split_tun`]): sing-box owns the TUN, as for one sing-box user;
//! - Android ([`singbox_split_socks`]): sing-box serves the password-protected SOCKS inbound
//!   tun2proxy feeds, and runs as the app's child process, which the VPN leaves out, so
//!   `direct` leaves the device directly;
//! - iOS has only xray: no split routing there.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vpn_api::routing::{
    self, BlockedInRegion, DefaultExit, DnsSettings, ExitOutbound, RoutingExit, RoutingPlan,
    ServiceRule, REGION_DOMAIN_SUFFIXES, REGION_GEOIP, REGION_GEOSITE,
};
use vpn_api::AddUserResponse;
use vpn_i18n::tr;

use super::config::{tun_inbound, LocalSocks};

/// What a connection goes through: one protocol user, or split routing through several.
/// Untagged, so a bare [`AddUserResponse`] (what older versions saved) still reads as
/// `Single`: it has a `protocol` tag, which a [`SplitConfig`] doesn't.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
// One per connection: not worth a box.
#[allow(clippy::large_enum_variant)]
pub enum TunnelConfig {
    Single(AddUserResponse),
    Split(SplitConfig),
}

/// Split routing through several exits, as a sing-box entry node does it (see
/// [`RoutingPlan`]), with this device as the entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitConfig {
    /// At least one.
    pub exits: Vec<SplitExit>,
    /// Names exit tags.
    #[serde(default)]
    pub default: DefaultExit,
    #[serde(default)]
    pub services: Vec<ServiceRule>,
    #[serde(default)]
    pub dns: DnsSettings,
    /// Its `target` is left empty: blocked sites go to the default exit.
    #[serde(default)]
    pub blocked_in_region: BlockedInRegion,
    #[serde(default)]
    pub available_only_inside: Vec<String>,
}

/// One exit: a protocol user of the account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitExit {
    /// `exit-<name>`, as the caller makes it.
    pub tag: String,
    /// ISO 3166-1 alpha-2 of the exit's node; without one the exit only serves as the default.
    #[serde(default)]
    pub country: Option<String>,
    /// For messages.
    pub label: String,
    pub config: AddUserResponse,
}

/// The [`RoutingPlan`] for `split`: each exit's user as a sing-box outbound (AmneziaWG users
/// as a `wireguard` endpoint), with no Region gateway.
// korsai-ignore[stringly-error]: the message ends up as the connection's error (the helper's `Failed`, or what `Tunnel::connect` returns), shown to the user as is; nothing tells failures apart
pub fn split_plan(split: &SplitConfig) -> Result<RoutingPlan, String> {
    if split.exits.is_empty() {
        return Err(tr!("split routing needs at least one exit"));
    }
    let exits = split
        .exits
        .iter()
        .map(|exit| {
            let outbound = routing::exit_outbound(&exit.config, &exit.tag)
                .map_err(|e| tr!("exit {label}: {e}", label = exit.label))?;
            Ok(RoutingExit {
                tag: exit.tag.clone(),
                country: exit.country.clone(),
                outbound: ExitOutbound::Outbound(outbound),
            })
        })
        .collect::<Result<_, String>>()?;
    Ok(RoutingPlan {
        exits,
        default: split.default.clone(),
        services: split.services.clone(),
        dns: split.dns.clone(),
        blocked_in_region: split.blocked_in_region.clone(),
        available_only_inside: split.available_only_inside.clone(),
        region_gateway: None,
    })
}

/// What both split configs start from, before the plan: `inbound`, `direct`, the device's own
/// resolver (for exits and rule sets given by name), and the rules sing-box entry nodes ship
/// (`configs/sing-box/split-ru.json`): sniff, DNS answered by sing-box, private addresses and
/// Region sites directly.
fn split_base(inbound: Value) -> Value {
    json!({
        "log": { "level": "warn" },
        "dns": {
            "servers": [{ "type": "local", "tag": "local" }],
            "strategy": "prefer_ipv4",
        },
        "inbounds": [inbound],
        "outbounds": [{ "type": "direct", "tag": "direct" }],
        "route": {
            "rules": [
                { "action": "sniff" },
                hijack_dns(),
                { "ip_is_private": true, "outbound": "direct" },
                { "domain_suffix": REGION_DOMAIN_SUFFIXES, "outbound": "direct" },
                { "rule_set": [REGION_GEOSITE, REGION_GEOIP], "outbound": "direct" },
            ],
            "rule_set": [region_rule_set(REGION_GEOSITE), region_rule_set(REGION_GEOIP)],
            "auto_detect_interface": true,
            "default_domain_resolver": "local",
        },
    })
}

fn hijack_dns() -> Value {
    json!({ "protocol": "dns", "action": "hijack-dns" })
}

/// A sing-geosite / sing-geoip rule set, downloaded directly, as the entry nodes' are.
fn region_rule_set(tag: &str) -> Value {
    let repo = if tag.starts_with("geoip-") {
        "sing-geoip"
    } else {
        "sing-geosite"
    };
    json!({
        "type": "remote",
        "tag": tag,
        "format": "binary",
        "url": format!("https://raw.githubusercontent.com/SagerNet/{repo}/rule-set/{tag}.srs"),
        "download_detour": "direct",
    })
}

/// [`split_base`] with `split`'s plan applied. `apply` puts its first checks right after
/// `sniff` when it finds no Region check to put them before; DNS is then taken back to just
/// after `sniff`, so queries to any resolver (a Region one too) are answered by sing-box.
fn split_config(inbound: Value, split: &SplitConfig) -> Result<Value, String> {
    let plan = split_plan(split)?;
    let mut config = split_base(inbound);
    routing::apply(&mut config, &plan).map_err(|e| e.to_string())?;
    if let Some(rules) = config["route"]["rules"].as_array_mut() {
        let hijack = hijack_dns();
        rules.retain(|r| r != &hijack);
        let at = usize::from(rules.first().is_some_and(|r| r["action"] == "sniff"));
        rules.insert(at, hijack);
    }
    Ok(config)
}

/// sing-box owning a TUN that takes all of the device's traffic (desktop) and routing it as
/// `split` says. `exclude`: the exits' addresses, routed around the TUN. DNS queries are
/// answered by sing-box: Region names by the device's resolver, the rest over DoH through the
/// default exit. The LAN stays off the TUN but for `resolvers` ([`lan_route_exclude`]).
/// `interface`: the TUN's name (macOS picks a `utunN` itself).
///
/// [`lan_route_exclude`]: super::config::lan_route_exclude
// korsai-ignore[stringly-error]: the message ends up as the connection's error (the helper's `Failed`, or what `Tunnel::connect` returns), shown to the user as is; nothing tells failures apart
pub fn singbox_split_tun(
    split: &SplitConfig,
    exclude: &[IpAddr],
    resolvers: &[IpAddr],
    interface: Option<&str>,
) -> Result<Value, String> {
    split_config(tun_inbound(exclude, resolvers, interface), split)
}

/// sing-box serving `socks` (Android, for tun2proxy) and routing it as `split` says.
/// tun2proxy sends DNS over TCP to the TUN's DNS server; sing-box answers it like the TUN's.
#[cfg_attr(not(target_os = "android"), allow(dead_code))]
// korsai-ignore[stringly-error]: the message ends up as the connection's error (the helper's `Failed`, or what `Tunnel::connect` returns), shown to the user as is; nothing tells failures apart
pub fn singbox_split_socks(split: &SplitConfig, socks: &LocalSocks) -> Result<Value, String> {
    split_config(
        json!({
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "listen_port": socks.port,
            "users": [{ "username": socks.user, "password": socks.pass }],
        }),
        split,
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::tunnel::config::tests::{awg_user, singbox_user, xray_user};
    use vpn_api::singbox::Credentials;

    fn exit(tag: &str, country: Option<&str>, config: AddUserResponse) -> SplitExit {
        SplitExit {
            tag: tag.into(),
            country: country.map(str::to_string),
            label: format!("{tag} label"),
            config,
        }
    }

    /// Exits of every kind: sing-box VLESS REALITY, VMess over WebSocket and Trojan, an xray
    /// user and an AmneziaWG user; services and blocked-in-region set.
    pub fn split() -> SplitConfig {
        let mut reality = singbox_user(Credentials::Vless {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            flow: Some("xtls-rprx-vision".into()),
        });
        reality.transport = vpn_api::singbox::Transport::Tcp;
        reality.security = vpn_api::singbox::ClientSecurity::Reality {
            server_name: "www.microsoft.com".into(),
            fingerprint: "chrome".into(),
            public_key: "7DGQ2d5yDXN_Ea9yPGtD8eUuAzd6E4ICnkOqzXyD6mI".into(),
            short_id: Some("0123456789abcdef".into()),
        };
        let vmess = singbox_user(Credentials::Vmess {
            uuid: "11111111-2222-3333-4444-555555555555".into(),
        });
        let mut trojan = singbox_user(Credentials::Trojan {
            password: "pw".into(),
        });
        trojan.address = "203.0.113.21".into();
        SplitConfig {
            exits: vec![
                exit("exit-de", Some("DE"), AddUserResponse::SingBox(reality)),
                exit("exit-nl1", Some("NL"), AddUserResponse::SingBox(vmess)),
                exit("exit-nl2", Some("NL"), AddUserResponse::SingBox(trojan)),
                exit("exit-us", Some("US"), AddUserResponse::Xray(xray_user())),
                exit(
                    "exit-fi",
                    Some("FI"),
                    AddUserResponse::AmneziaWg(awg_user()),
                ),
            ],
            default: DefaultExit::Country("NL".into()),
            services: vec![ServiceRule {
                geosite: vec!["openai".into()],
                countries: vec!["US".into(), "NL".into()],
            }],
            dns: DnsSettings::default(),
            blocked_in_region: BlockedInRegion {
                domain_suffix: vec!["example-blocked.com".into()],
                ip_cidr: vec!["198.51.100.0/24".into()],
                ..BlockedInRegion::default()
            },
            available_only_inside: vec!["gosuslugi.ru".into()],
        }
    }

    fn socks() -> LocalSocks {
        LocalSocks {
            port: 10808,
            user: "u".into(),
            pass: "p".into(),
        }
    }

    fn tags(v: &Value, section: &str) -> Vec<String> {
        v[section]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|o| o["tag"].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn old_saved_configs_read_as_single_and_split_round_trips() {
        // What older versions saved: a bare AddUserResponse.
        let old = serde_json::to_value(AddUserResponse::Xray(xray_user())).unwrap();
        let read: TunnelConfig = serde_json::from_value(old.clone()).unwrap();
        assert_eq!(
            read,
            TunnelConfig::Single(AddUserResponse::Xray(xray_user()))
        );
        assert_eq!(serde_json::to_value(&read).unwrap(), old);

        let split = TunnelConfig::Split(split());
        let json = serde_json::to_value(&split).unwrap();
        assert!(json.get("protocol").is_none());
        assert!(json.get("blockedInRegion").is_some());
        assert_eq!(json["exits"][0]["config"]["protocol"], "singbox");
        assert_eq!(serde_json::from_value::<TunnelConfig>(json).unwrap(), split);

        // Only what is needed, the rest defaults.
        let minimal: TunnelConfig = serde_json::from_value(json!({
            "exits": [{ "tag": "exit-a", "label": "a", "config": old }],
        }))
        .unwrap();
        let TunnelConfig::Split(minimal) = minimal else {
            panic!("{minimal:?}")
        };
        assert_eq!(minimal.default, DefaultExit::Auto);
        assert!(minimal.dns.resolve);
    }

    #[test]
    fn the_plan_has_every_exit() {
        let plan = split_plan(&split()).unwrap();
        assert_eq!(plan.exits.len(), 5);
        assert_eq!(plan.region_gateway, None);
        let ExitOutbound::Outbound(us) = &plan.exits[3].outbound else {
            panic!()
        };
        // The xray user, converted.
        assert_eq!(us["type"], "vless");
        assert_eq!(us["tag"], "exit-us");
        let ExitOutbound::Outbound(fi) = &plan.exits[4].outbound else {
            panic!()
        };
        assert_eq!(fi["type"], "wireguard");

        let mut none = split();
        none.exits.clear();
        assert!(split_plan(&none).is_err());
        let mut naive = split();
        naive.exits[1].config = AddUserResponse::SingBox(singbox_user(Credentials::Naive {
            username: "bob".into(),
            password: "pw".into(),
            quic: false,
            congestion_control: None,
        }));
        let err = split_plan(&naive).unwrap_err();
        assert!(err.contains("exit-nl1 label"), "{err}");
    }

    #[test]
    fn split_tun_hijacks_dns_first_then_private_then_generated() {
        let ips: Vec<IpAddr> = vec![
            "203.0.113.10".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ];
        let v = singbox_split_tun(&split(), &ips, &[], Some("mvpn0")).unwrap();
        let tun = &v["inbounds"][0];
        assert_eq!(tun["type"], "tun");
        assert_eq!(tun["interface_name"], "mvpn0");
        assert_eq!(tun["strict_route"], true);
        let mut expected = vec!["203.0.113.10/32".to_string(), "2001:db8::1/128".to_string()];
        expected.extend(crate::tunnel::config::lan_route_exclude(&[]));
        assert_eq!(tun["route_exclude_address"], json!(expected));

        let rules = v["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0], json!({ "action": "sniff" }));
        assert_eq!(rules[1], hijack_dns());
        assert_eq!(rules.iter().filter(|r| **r == hijack_dns()).count(), 1);
        assert_eq!(
            rules[2],
            json!({ "ip_is_private": true, "outbound": "direct" })
        );
        // Blocked sites first, before any Region check.
        assert_eq!(rules[3]["type"], "logical");
        assert_eq!(rules[3]["outbound"], "exit-country-nl");
        let pos = |f: &dyn Fn(&Value) -> bool| rules.iter().position(f).unwrap();
        let resolve = pos(&|r| r["action"] == "resolve");
        let region = pos(&|r| r["domain_suffix"] == json!(REGION_DOMAIN_SUFFIXES));
        let service = pos(&|r| r["rule_set"] == json!(["geosite-openai"]));
        let country = pos(&|r| r["rule_set"] == json!(["geoip-de"]));
        assert!(3 < resolve && resolve < region && region < service && service < country);
        assert_eq!(rules[service]["outbound"], "exit-us");

        // No `proxy` left: every outbound a rule names is there.
        assert!(!v.to_string().contains("\"proxy\""));
        let mut targets = tags(&v, "outbounds");
        targets.extend(tags(&v, "endpoints"));
        for rule in rules {
            if let Some(out) = rule["outbound"].as_str() {
                assert!(targets.iter().any(|t| t == out), "{out} in {targets:?}");
            }
        }
        for exit in ["exit-de", "exit-nl1", "exit-nl2", "exit-us", "direct"] {
            assert!(tags(&v, "outbounds").iter().any(|t| t == exit), "{exit}");
        }
        assert_eq!(tags(&v, "endpoints"), ["exit-fi"]);
        assert_eq!(v["route"]["final"], "exit-country-nl");
        assert_eq!(v["route"]["auto_detect_interface"], true);
        assert_eq!(v["route"]["default_domain_resolver"], "local");

        // DNS: Region names locally, the rest over DoH through the default exit.
        assert_eq!(v["dns"]["final"], "dns-remote");
        let servers = v["dns"]["servers"].as_array().unwrap();
        let remote = servers.iter().find(|s| s["tag"] == "dns-remote").unwrap();
        assert_eq!(remote["type"], "https");
        assert_eq!(remote["detour"], "exit-country-nl");
        assert!(servers
            .iter()
            .all(|s| s.get("detour") != Some(&json!("proxy"))));
    }

    #[test]
    fn route_final_follows_the_default() {
        let final_of = |default: DefaultExit| {
            let mut s = split();
            s.default = default;
            singbox_split_tun(&s, &[], &[], None).unwrap()["route"]["final"].clone()
        };
        assert_eq!(final_of(DefaultExit::Auto), "exit-auto");
        assert_eq!(final_of(DefaultExit::Exit("exit-us".into())), "exit-us");
        assert_eq!(final_of(DefaultExit::Country("DE".into())), "exit-de");
        let mut bad = split();
        bad.default = DefaultExit::Exit("exit-gone".into());
        assert!(singbox_split_tun(&bad, &[], &[], None).is_err());
        assert_eq!(
            singbox_split_tun(&split(), &[], &[], None).unwrap()["inbounds"][0]
                ["route_exclude_address"],
            json!(crate::tunnel::config::lan_route_exclude(&[]))
        );
    }

    #[test]
    fn split_socks_has_one_protected_inbound() {
        let v = singbox_split_socks(&split(), &socks()).unwrap();
        let inbounds = v["inbounds"].as_array().unwrap();
        assert_eq!(inbounds.len(), 1);
        assert_eq!(inbounds[0]["type"], "socks");
        assert_eq!(inbounds[0]["listen"], "127.0.0.1");
        assert_eq!(inbounds[0]["listen_port"], 10808);
        assert_eq!(
            inbounds[0]["users"],
            json!([{ "username": "u", "password": "p" }])
        );
        let rules = v["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[1], hijack_dns());
        assert_eq!(rules[2]["ip_is_private"], true);
        assert_eq!(v["route"]["final"], "exit-country-nl");
        assert_eq!(v["dns"]["final"], "dns-remote");
    }
}
