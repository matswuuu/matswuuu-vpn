//! Turning connector [`Bound`]s into sing-box inbounds/outbounds.
//!
//! Everything added for connector `id` is tagged `connector-<id>-in` / `-out`. sing-box rejects
//! unknown fields, so the routing rule added for both sides can't carry a tag of its own; it is
//! recognised as the rule whose `inbound` is exactly the connector's inbound.

use serde_json::{json, Value};
use vpn_i18n::tr;

use crate::backend::connector::{
    default_outbound_tag, AwgTun, Bound, Connector, ConnectorSide, LinuxInterface, Socks5,
};
use crate::backend::json::{array_mut, has_str, object_mut};
use crate::error::{config_err, BackendError};
use crate::ssh::bare_host;

fn unsupported(bound: &dyn Bound, direction: &str) -> BackendError {
    crate::backend::connector::unsupported(super::NAME, bound, direction)
}

/// sing-box's socks inbound always accepts UDP ASSOCIATE, so `udp` only affects outbounds.
fn inbound(bound: &dyn Bound, tag: &str) -> Result<Value, BackendError> {
    if let Some(socks) = bound.as_any().downcast_ref::<Socks5>() {
        let mut inbound = json!({
            "type": "socks",
            "tag": tag,
            "listen": bare_host(&socks.address),
            "listen_port": socks.port,
        });
        if let Some(auth) = &socks.auth {
            inbound["users"] = json!([{ "username": auth.user, "password": auth.pass }]);
        }
        return Ok(inbound);
    }
    if let Some(iface) = bound.as_any().downcast_ref::<LinuxInterface>() {
        let mut inbound = json!({ "type": "tun", "tag": tag, "interface_name": iface.name });
        if let Some(mtu) = iface.mtu {
            inbound["mtu"] = json!(mtu);
        }
        return Ok(inbound);
    }
    if let Some(tun) = bound.as_any().downcast_ref::<AwgTun>() {
        // Only the AmneziaWG side's policy routing sends packets in: `auto_route` would take
        // the whole server's traffic (SSH included). The gVisor stack takes packets for any
        // destination, as forwarded ones are.
        return Ok(json!({
            "type": "tun",
            "tag": tag,
            "interface_name": tun.name,
            "address": [tun.address],
            "mtu": tun.mtu,
            "auto_route": false,
            "stack": "gvisor",
        }));
    }
    Err(unsupported(bound, "inbound"))
}

/// Refuse an amneziawg tun whose interface another tun inbound of the config already creates.
fn check_tun_name(inbounds: &[Value], bound: &dyn Bound) -> Result<(), BackendError> {
    let Some(tun) = bound.as_any().downcast_ref::<AwgTun>() else {
        return Ok(());
    };
    match inbounds
        .iter()
        .find(|i| has_str(i, "type", "tun") && has_str(i, "interface_name", &tun.name))
    {
        Some(other) => Err(config_err(tr!(
            "inbound {} already creates tun {:?}; give the connector another \"tun\"",
            other.get("tag").unwrap_or(&Value::Null),
            tun.name
        ))),
        None => Ok(()),
    }
}

fn outbound(bound: &dyn Bound, tag: &str) -> Result<Value, BackendError> {
    if let Some(socks) = bound.as_any().downcast_ref::<Socks5>() {
        let mut outbound = json!({
            "type": "socks",
            "tag": tag,
            "server": bare_host(&socks.address),
            "server_port": socks.port,
            "version": "5",
        });
        if let Some(auth) = &socks.auth {
            outbound["username"] = json!(auth.user);
            outbound["password"] = json!(auth.pass);
        }
        if !socks.udp {
            outbound["network"] = json!("tcp");
        }
        return Ok(outbound);
    }
    if let Some(iface) = bound.as_any().downcast_ref::<LinuxInterface>() {
        return Ok(json!({ "type": "direct", "tag": tag, "bind_interface": iface.name }));
    }
    Err(unsupported(bound, "outbound"))
}

fn is_loop_rule(rule: &Value, in_tag: &str) -> bool {
    rule.get("inbound") == Some(&json!([in_tag]))
}

/// Edit `config` so this instance plays `side` of `connector`.
///
/// - Inbound: adds the inbound; its traffic follows the config's routing like any other. An
///   amneziawg tun is only taken as an inbound (its other end is AmneziaWG, never sing-box),
///   so it never gets the loop rule below and its traffic meets split routing's rules.
/// - Outbound: adds the outbound as the first one, which makes it sing-box's default route
///   (so `route.final` must not be set), so traffic not matched by a rule goes through it.
///   On a split-routed entry (`route.final` is an `exit-*` tag, see `routing`) the outbound is
///   added but the default stays; name the connector as an exit to route traffic to it.
/// - Both: as above, plus a routing rule sending the connector inbound's traffic to the
///   outbound that was the default before (or the split-routing `route.final`), so it doesn't
///   loop back into the connector.
pub(crate) fn apply(
    config: &mut Value,
    connector: &Connector,
    side: ConnectorSide,
) -> Result<(), BackendError> {
    connector.validate()?;
    let (in_tag, out_tag) = (connector.inbound_tag(), connector.outbound_tag());
    let root = config
        .as_object_mut()
        .ok_or_else(|| config_err(tr!("sing-box config must be a JSON object")))?;

    // Drop what an earlier apply of this connector added.
    array_mut(root, "inbounds")?.retain(|i| !has_str(i, "tag", &in_tag));
    array_mut(root, "outbounds")?.retain(|o| !has_str(o, "tag", &out_tag));
    if let Some(rules) = root
        .get_mut("route")
        .and_then(|r| r.get_mut("rules"))
        .and_then(Value::as_array_mut)
    {
        rules.retain(|r| !is_loop_rule(r, &in_tag));
    }

    if side.has_inbound() {
        let inbound = inbound(connector.inbound.as_ref(), &in_tag)?;
        let inbounds = array_mut(root, "inbounds")?;
        check_tun_name(inbounds, connector.inbound.as_ref())?;
        inbounds.push(inbound);
    }
    if side.has_outbound() {
        // A route.final set by split routing (an `exit-*` tag) stays the default: the
        // connector's outbound is then one more outbound that split routing can name as an
        // exit. Any other route.final would silently keep the connector from being the
        // default, so it is refused.
        let routed_final = match root
            .get("route")
            .and_then(|r| r.get("final"))
            .and_then(Value::as_str)
        {
            Some(fin) if super::routing::is_generated_tag(fin) => Some(fin.to_string()),
            Some(fin) => {
                return Err(config_err(tr!(
                    "route.final is {fin:?}, so the connector outbound would not be the \
                     default; remove route.final (the first outbound is then the default)"
                )))
            }
            None => None,
        };
        let outbound = outbound(connector.outbound.as_ref(), &out_tag)?;
        let outbounds = array_mut(root, "outbounds")?;
        let target = (side == ConnectorSide::Both)
            .then(|| match &routed_final {
                Some(fin) => Ok(fin.clone()),
                None => default_outbound_tag(outbounds),
            })
            .transpose()?;
        outbounds.insert(0, outbound);

        if let Some(target) = target {
            array_mut(object_mut(root, "route")?, "rules")?
                .insert(0, json!({ "inbound": [in_tag], "outbound": target }));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Value {
        json!({
            "inbounds": [{ "type": "vless", "tag": "vless", "listen_port": 443 }],
            "outbounds": [{ "type": "direct", "tag": "direct" }],
        })
    }

    fn socks_connector() -> Connector {
        Connector::new(
            "a-b",
            Socks5::new("0.0.0.0", 1080).with_auth("u", "p"),
            Socks5::new("10.0.0.2", 1080).with_auth("u", "p"),
        )
    }

    #[test]
    fn socks_pair_splits_across_servers() {
        let connector = socks_connector();

        let mut a = base();
        apply(&mut a, &connector, ConnectorSide::Outbound).unwrap();
        assert_eq!(a["inbounds"].as_array().unwrap().len(), 1);
        assert_eq!(
            a["outbounds"][0],
            json!({
                "type": "socks",
                "tag": "connector-a-b-out",
                "server": "10.0.0.2",
                "server_port": 1080,
                "version": "5",
                "username": "u",
                "password": "p"
            })
        );
        assert_eq!(a["outbounds"][1]["tag"], "direct");
        assert!(a.get("route").is_none());

        let mut b = base();
        apply(&mut b, &connector, ConnectorSide::Inbound).unwrap();
        assert_eq!(b["outbounds"], base()["outbounds"]);
        assert_eq!(
            b["inbounds"][1],
            json!({
                "type": "socks",
                "tag": "connector-a-b-in",
                "listen": "0.0.0.0",
                "listen_port": 1080,
                "users": [{ "username": "u", "password": "p" }]
            })
        );
    }

    #[test]
    fn reapplying_replaces_instead_of_duplicating() {
        let mut config = base();
        apply(&mut config, &socks_connector(), ConnectorSide::Both).unwrap();
        let once = config.clone();
        apply(&mut config, &socks_connector(), ConnectorSide::Both).unwrap();
        assert_eq!(config, once);

        apply(&mut config, &socks_connector(), ConnectorSide::Inbound).unwrap();
        assert_eq!(config["outbounds"], base()["outbounds"]);
        assert_eq!(config["route"]["rules"], json!([]));
        assert_eq!(config["inbounds"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn both_sides_route_inbound_to_previous_default() {
        let mut config = base();
        config["route"] = json!({ "rules": [{ "ip_is_private": true, "outbound": "direct" }] });
        apply(&mut config, &socks_connector(), ConnectorSide::Both).unwrap();
        assert_eq!(config["outbounds"][0]["tag"], "connector-a-b-out");
        assert_eq!(
            config["route"]["rules"],
            json!([
                { "inbound": ["connector-a-b-in"], "outbound": "direct" },
                { "ip_is_private": true, "outbound": "direct" }
            ])
        );
    }

    #[test]
    fn outbound_side_rejects_route_final_and_untagged_fallback() {
        let mut with_final = base();
        with_final["route"] = json!({ "final": "direct" });
        assert!(apply(&mut with_final, &socks_connector(), ConnectorSide::Outbound).is_err());
        apply(&mut with_final, &socks_connector(), ConnectorSide::Inbound).unwrap();

        let mut empty = json!({ "inbounds": [] });
        assert!(apply(&mut empty, &socks_connector(), ConnectorSide::Both).is_err());
        let mut untagged = json!({ "inbounds": [], "outbounds": [{ "type": "direct" }] });
        assert!(apply(&mut untagged, &socks_connector(), ConnectorSide::Both).is_err());
    }

    #[test]
    fn outbound_side_accepts_a_split_routing_final() {
        let mut routed = base();
        routed["route"] = json!({ "final": "exit-auto" });
        apply(&mut routed, &socks_connector(), ConnectorSide::Outbound).unwrap();
        assert_eq!(routed["outbounds"][0]["tag"], "connector-a-b-out");
        assert_eq!(routed["route"]["final"], "exit-auto");

        // Both sides: the connector's own traffic follows route.final, not the first outbound.
        let mut routed = base();
        routed["route"] = json!({ "final": "exit-b", "rules": [] });
        apply(&mut routed, &socks_connector(), ConnectorSide::Both).unwrap();
        assert_eq!(
            routed["route"]["rules"][0],
            json!({ "inbound": ["connector-a-b-in"], "outbound": "exit-b" })
        );
    }

    #[test]
    fn interface_bounds_and_tcp_only_socks() {
        let mut tun = LinuxInterface::new("sb-tun0");
        tun.mtu = Some(1400);
        let connector = Connector::new("wg", tun, LinuxInterface::new("awg0"));
        let mut config = base();
        apply(&mut config, &connector, ConnectorSide::Both).unwrap();
        assert_eq!(
            config["inbounds"][1],
            json!({ "type": "tun", "tag": "connector-wg-in", "interface_name": "sb-tun0", "mtu": 1400 })
        );
        assert_eq!(
            config["outbounds"][0],
            json!({ "type": "direct", "tag": "connector-wg-out", "bind_interface": "awg0" })
        );

        let mut socks = Socks5::new("[::1]", 1080);
        socks.udp = false;
        let connector = Connector::new("t", Socks5::new("::1", 1080), socks);
        let mut config = base();
        apply(&mut config, &connector, ConnectorSide::Outbound).unwrap();
        assert_eq!(config["outbounds"][0]["server"], "::1");
        assert_eq!(config["outbounds"][0]["network"], "tcp");
    }

    fn awg_connector() -> Connector {
        use crate::backend::connector::{sample_awg_route, sample_awg_tun};
        Connector::new("ru", sample_awg_tun(), sample_awg_route())
    }

    #[test]
    fn amneziawg_tun_inbound_follows_the_routing() {
        let mut config = base();
        config["route"] = json!({ "rules": [{ "ip_is_private": true, "outbound": "direct" }] });
        let before = config.clone();
        apply(&mut config, &awg_connector(), ConnectorSide::Inbound).unwrap();
        assert_eq!(
            config["inbounds"][1],
            json!({
                "type": "tun",
                "tag": "connector-ru-in",
                "interface_name": "awg-sb",
                "address": ["172.19.0.1/30"],
                "mtu": 1420,
                "auto_route": false,
                "stack": "gvisor"
            })
        );
        // No loop rule and nothing else: the tun's traffic follows the config's own rules.
        assert_eq!(config["route"], before["route"]);
        assert_eq!(config["outbounds"], before["outbounds"]);

        // Applied again: replaced, not added.
        let once = config.clone();
        apply(&mut config, &awg_connector(), ConnectorSide::Inbound).unwrap();
        assert_eq!(config, once);

        // sing-box can't play the AmneziaWG side.
        for side in [ConnectorSide::Outbound, ConnectorSide::Both] {
            let err = apply(&mut base(), &awg_connector(), side).unwrap_err();
            assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
        }
    }

    #[test]
    fn amneziawg_tun_name_must_be_free() {
        let mut config = base();
        config["inbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "type": "tun", "tag": "mine", "interface_name": "awg-sb" }));
        let before = config.clone();
        let err = apply(&mut config, &awg_connector(), ConnectorSide::Inbound).unwrap_err();
        assert!(err.to_string().contains("\"mine\""), "{err}");
        assert!(err.to_string().contains("awg-sb"), "{err}");
        assert_eq!(config["inbounds"], before["inbounds"]);
    }

    /// `install-split` keeps connector entries, so the tun survives a routing applied after it,
    /// and its traffic meets the split rules and `route.final` like any inbound's.
    #[test]
    fn amneziawg_tun_coexists_with_split_routing() {
        use crate::backend::singbox::routing::{self, ExitOutbound, RoutingExit, RoutingPlan};
        let plan = RoutingPlan {
            exits: vec![RoutingExit {
                tag: "exit-nl".into(),
                country: Some("NL".into()),
                outbound: ExitOutbound::Outbound(json!({
                    "type": "socks", "server": "203.0.113.30", "server_port": 1080
                })),
            }],
            ..Default::default()
        };
        let mut config = base();
        config["route"] = json!({ "rules": [{ "domain_suffix": ["ru"], "outbound": "direct" }] });

        // Connector first, routing after (and again).
        apply(&mut config, &awg_connector(), ConnectorSide::Inbound).unwrap();
        routing::apply(&mut config, &plan).unwrap();
        routing::apply(&mut config, &plan).unwrap();
        let tun = |c: &Value| {
            c["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|i| i["tag"] == "connector-ru-in")
                .count()
        };
        assert_eq!(tun(&config), 1);
        assert_eq!(config["route"]["final"], "exit-nl");
        let rules = config["route"]["rules"].as_array().unwrap();
        assert!(
            !rules.iter().any(|r| r.get("inbound").is_some()),
            "{rules:?}"
        );
        // Sniffing, then the settings' Russian `direct` rule, before any exit.
        assert_eq!(rules[0], json!({ "action": "sniff" }));
        assert_eq!(rules[1]["outbound"], "direct");

        // Routing first, connector after: the same.
        let mut other = base();
        other["route"] = json!({ "rules": [{ "domain_suffix": ["ru"], "outbound": "direct" }] });
        routing::apply(&mut other, &plan).unwrap();
        apply(&mut other, &awg_connector(), ConnectorSide::Inbound).unwrap();
        assert_eq!(other, config);

        // An empty plan takes the routing away and leaves the tun.
        routing::apply(&mut config, &RoutingPlan::default()).unwrap();
        assert_eq!(tun(&config), 1);
    }
}
