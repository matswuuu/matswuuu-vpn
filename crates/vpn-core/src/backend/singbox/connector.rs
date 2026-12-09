//! Turning connector [`Bound`]s into sing-box inbounds/outbounds.
//!
//! Everything added for connector `id` is tagged `connector-<id>-in` / `-out`. sing-box rejects
//! unknown fields, so the routing rule added for both sides can't carry a tag of its own; it is
//! recognised as the rule whose `inbound` is exactly the connector's inbound.

use serde_json::{json, Map, Value};
use vpn_i18n::tr;

use crate::backend::connector::{
    default_outbound_tag, AwgTun, Bound, Connector, ConnectorSide, LinuxInterface, Socks5, Warp,
    WarpMode,
};
use crate::backend::json::{array_mut, has_str, object_mut};
use crate::backend::region_constants::{REGION_DOMAIN_SUFFIXES, REGION_GEOIP, REGION_GEOSITE};
use crate::backend::singbox::routing::remote_rule_set;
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

fn split_endpoint(endpoint: &str) -> Result<(&str, u16), BackendError> {
    match endpoint.rsplit_once(':') {
        Some((host, port)) => port
            .parse::<u16>()
            .map(|port| (bare_host(host), port))
            .map_err(|_| {
                config_err(tr!(
                    "invalid WARP endpoint {endpoint:?}: expected host:port"
                ))
            }),
        None => Err(config_err(tr!(
            "invalid WARP endpoint {endpoint:?}: expected host:port"
        ))),
    }
}

/// Whether `tag` is something this WARP connector generates: its outbound tag or any
/// `connector-<id>-…` helper.
fn warp_owns(id: &str, out_tag: &str, tag: &str) -> bool {
    tag == out_tag || tag.starts_with(&format!("connector-{id}-"))
}

/// Remove what an earlier WARP apply of this connector generated.
fn cleanup_warp(root: &mut Map<String, Value>, id: &str, out_tag: &str) {
    if let Some(outbounds) = root.get_mut("outbounds").and_then(Value::as_array_mut) {
        outbounds.retain(|o| {
            o.get("tag")
                .and_then(Value::as_str)
                .is_none_or(|t| !warp_owns(id, out_tag, t))
        });
    }
    let mut remove_endpoints = false;
    if let Some(endpoints) = root.get_mut("endpoints").and_then(Value::as_array_mut) {
        endpoints.retain(|e| {
            e.get("tag")
                .and_then(Value::as_str)
                .is_none_or(|t| !warp_owns(id, out_tag, t))
        });
        remove_endpoints = endpoints.is_empty();
    }
    if remove_endpoints {
        root.remove("endpoints");
    }
    if let Some(route) = root.get_mut("route") {
        if let Some(rules) = route.get_mut("rules").and_then(Value::as_array_mut) {
            rules.retain(|r| {
                r.get("outbound")
                    .and_then(Value::as_str)
                    .is_none_or(|t| !warp_owns(id, out_tag, t))
            });
        }
        let final_ours = route
            .get("final")
            .and_then(Value::as_str)
            .is_some_and(|t| warp_owns(id, out_tag, t));
        if final_ours {
            if let Some(obj) = route.as_object_mut() {
                obj.remove("final");
            }
        }
    }
}

/// The tag of a plain `direct` outbound (not bound to an interface), adding one if needed.
fn ensure_direct(root: &mut Map<String, Value>, id: &str) -> Result<String, BackendError> {
    let outbounds = array_mut(root, "outbounds")?;
    if let Some(tag) = outbounds
        .iter()
        .find(|o| has_str(o, "type", "direct") && o.get("bind_interface").is_none())
        .and_then(|o| o.get("tag"))
        .and_then(Value::as_str)
    {
        return Ok(tag.to_string());
    }
    let tag = format!("connector-{id}-direct");
    outbounds.push(json!({ "type": "direct", "tag": tag }));
    Ok(tag)
}

/// A rule that matches every connection (a final action or outbound with no matcher), so
/// rules added after it would never run.
fn is_catch_all(rule: &Value) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    let has_matcher = obj.keys().any(|k| {
        !matches!(
            k.as_str(),
            "action" | "outbound" | "method" | "no_drop" | "invert"
        )
    });
    if has_matcher {
        return false;
    }
    obj.contains_key("outbound")
        || matches!(
            obj.get("action").and_then(Value::as_str),
            Some("route" | "reject" | "bypass")
        )
}

/// Insert `rules` before the config's first catch-all (or at the end).
fn insert_rules(root: &mut Map<String, Value>, rules: Vec<Value>) -> Result<(), BackendError> {
    let all = array_mut(object_mut(root, "route")?, "rules")?;
    let at = all.iter().position(is_catch_all).unwrap_or(all.len());
    for (i, rule) in rules.into_iter().enumerate() {
        all.insert(at + i, rule);
    }
    Ok(())
}

fn has_target(root: &Map<String, Value>, tag: &str) -> bool {
    ["outbounds", "endpoints"].iter().any(|key| {
        root.get(*key)
            .and_then(Value::as_array)
            .is_some_and(|items| items.iter().any(|o| has_str(o, "tag", tag)))
    })
}

/// Render the WARP end (an outbound for an existing interface, a WireGuard endpoint
/// otherwise), an explicit `block` target and fail-closed routing. The WireGuard endpoint
/// shape is verified against the pinned sing-box's endpoint docs (`type`, `tag`, `address`,
/// `private_key`, `mtu`, `peers[]` with `address`, `port`, `public_key`, `pre_shared_key`,
/// `allowed_ips`, `reserved`); the sing-box 1.11 WireGuard *outbound* is deprecated and gone
/// in 1.13, so it is not rendered.
fn apply_warp(
    root: &mut Map<String, Value>,
    warp: &Warp,
    id: &str,
    out_tag: &str,
    previous_gateway: Option<&str>,
) -> Result<(), BackendError> {
    let prefix = format!("connector-{id}-");
    let block = format!("{prefix}block");
    let auto = format!("{prefix}auto");

    if warp.mode == WarpMode::ExistingInterface {
        let interface = warp.interface.as_deref().unwrap_or_default();
        array_mut(root, "outbounds")?.insert(
            0,
            json!({ "type": "direct", "tag": out_tag, "bind_interface": interface }),
        );
    } else {
        let wg = warp
            .wireguard
            .as_ref()
            .ok_or_else(|| config_err(tr!("WARP connector has no WireGuard credentials")))?;
        let (host, port) = split_endpoint(&wg.endpoint)?;
        let mut peer = json!({
            "address": host,
            "port": port,
            "public_key": wg.peer_public_key,
            "allowed_ips": wg.allowed_ips(),
        });
        if let Some(psk) = &wg.preshared_key {
            peer["pre_shared_key"] = json!(psk);
        }
        if let Some(reserved) = &wg.reserved {
            peer["reserved"] = json!(reserved);
        }
        // Dial the WARP endpoint itself outside WARP, or its name lookup and UDP
        // socket could loop through the tunnel it is establishing.
        let direct = ensure_direct(root, id)?;
        array_mut(root, "endpoints")?.push(json!({
            "type": "wireguard",
            "tag": out_tag,
            "address": wg.addresses(),
            "private_key": wg.private_key,
            "mtu": wg.mtu.unwrap_or(1280),
            "peers": [peer],
            "detour": direct,
        }));
    }

    // The explicit fail-closed target, present whatever the mode.
    let outbounds = array_mut(root, "outbounds")?;
    if !outbounds.iter().any(|o| has_str(o, "tag", &block)) {
        outbounds.push(json!({ "type": "block", "tag": block }));
    }

    match warp.mode {
        WarpMode::WarpOnly | WarpMode::ExistingInterface => {
            object_mut(root, "route")?.insert("final".into(), json!(out_tag));
            // A catch-all the config already had must not send this traffic direct.
            insert_rules(root, vec![json!({ "outbound": out_tag })])?;
        }
        WarpMode::GatewayFallback | WarpMode::WarpFallback => {
            let gateway = previous_gateway.map(str::to_string);
            let gateway = gateway.ok_or_else(|| {
                config_err(tr!(
                    "WARP fallback connector needs a gateway outbound: set \"gateway\""
                ))
            })?;
            if !has_target(root, &gateway) {
                return Err(config_err(tr!(
                    "WARP gateway outbound {gateway:?} is not in the config"
                )));
            }
            let members = if warp.mode == WarpMode::GatewayFallback {
                vec![gateway, out_tag.to_string()]
            } else {
                vec![out_tag.to_string(), gateway]
            };
            array_mut(root, "outbounds")?.push(json!({
                "type": "urltest",
                "tag": auto,
                "outbounds": members,
            }));
            object_mut(root, "route")?.insert("final".into(), json!(auto));
            insert_rules(root, vec![json!({ "outbound": auto })])?;
        }
        WarpMode::RegionDirectRestWarp => {
            let region_direct = format!("{prefix}region-direct");
            let outbounds = array_mut(root, "outbounds")?;
            if !outbounds.iter().any(|o| has_str(o, "tag", &region_direct)) {
                outbounds.push(json!({ "type": "direct", "tag": region_direct }));
            }
            let has_resolve = root
                .get("route")
                .and_then(|r| r.get("rules"))
                .and_then(Value::as_array)
                .is_some_and(|rules| rules.iter().any(|r| has_str(r, "action", "resolve")));
            let mut added = vec![
                json!({ "domain_suffix": REGION_DOMAIN_SUFFIXES, "outbound": region_direct }),
                json!({ "rule_set": [REGION_GEOSITE], "outbound": region_direct }),
            ];
            if !has_resolve {
                added.push(json!({ "action": "resolve" }));
            }
            added.push(json!({ "rule_set": [REGION_GEOIP], "outbound": region_direct }));
            added.push(json!({ "outbound": out_tag }));
            insert_rules(root, added)?;
            let sets = array_mut(object_mut(root, "route")?, "rule_set")?;
            for tag in [REGION_GEOSITE, REGION_GEOIP] {
                if !sets.iter().any(|s| has_str(s, "tag", tag)) {
                    sets.push(remote_rule_set(tag));
                }
            }
            object_mut(root, "route")?.insert("final".into(), json!(out_tag));
        }
    }
    Ok(())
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
    let warp = connector.outbound.as_any().downcast_ref::<Warp>();
    let root = config
        .as_object_mut()
        .ok_or_else(|| config_err(tr!("sing-box config must be a JSON object")))?;
    let previous_final = root
        .get("route")
        .and_then(|r| r.get("final"))
        .and_then(Value::as_str)
        .map(str::to_string);
    // The gateway of an earlier WARP apply: its explicit tag, or the other member of the
    // urltest it generated, or a split-routing final. Read before the cleanup removes them.
    let previous_gateway = warp.and_then(|w| {
        w.gateway.clone().or_else(|| {
            let auto = format!("connector-{}-auto", connector.id);
            root.get("outbounds")
                .and_then(Value::as_array)?
                .iter()
                .find(|o| o.get("tag").and_then(Value::as_str) == Some(auto.as_str()))?
                .get("outbounds")?
                .as_array()?
                .iter()
                .filter_map(Value::as_str)
                .find(|m| *m != out_tag)
                .map(str::to_string)
        })
    });

    // Drop what an earlier apply of this connector added.
    if warp.is_some() {
        cleanup_warp(root, &connector.id, &out_tag);
    }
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
    if let Some(warp) = warp {
        if side.has_outbound() {
            let gateway = previous_gateway.as_deref().or_else(|| {
                previous_final
                    .as_deref()
                    .filter(|t| !warp_owns(&connector.id, &out_tag, t))
            });
            apply_warp(root, warp, &connector.id, &out_tag, gateway)?;
        }
        return Ok(());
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

    fn warp_connector(warp: Warp) -> Connector {
        Connector::new("warp", crate::backend::connector::WarpInbound, warp)
    }

    fn warp_with(mode: WarpMode) -> Connector {
        let mut warp = crate::backend::connector::sample_warp();
        warp.mode = mode;
        warp.gateway = mode.has_gateway().then(|| "direct".to_string());
        warp_connector(warp)
    }

    #[test]
    fn warp_native_endpoint_and_routing_shapes() {
        let mut config = base();
        apply(
            &mut config,
            &warp_with(WarpMode::WarpOnly),
            ConnectorSide::Outbound,
        )
        .unwrap();
        assert_eq!(config["route"]["final"], "connector-warp-out");
        assert_eq!(config["endpoints"][0]["type"], "wireguard");
        assert_eq!(config["endpoints"][0]["tag"], "connector-warp-out");
        assert_eq!(config["endpoints"][0]["address"][0], "172.16.0.2/32");
        assert_eq!(config["endpoints"][0]["mtu"], 1280);
        assert_eq!(
            config["endpoints"][0]["peers"][0]["allowed_ips"],
            json!(["0.0.0.0/0", "::/0"])
        );
        assert_eq!(
            config["endpoints"][0]["peers"][0]["reserved"],
            json!([0, 0, 0])
        );
        // The explicit fail-closed target exists, and nothing points at direct.
        let block = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["type"] == "block")
            .unwrap();
        assert_eq!(block["tag"], "connector-warp-block");

        // Idempotent.
        let once = config.clone();
        apply(
            &mut config,
            &warp_with(WarpMode::WarpOnly),
            ConnectorSide::Outbound,
        )
        .unwrap();
        assert_eq!(config, once);

        // Existing interface: a bound direct outbound, no endpoint.
        let existing = Connector::new(
            "warp",
            crate::backend::connector::WarpInbound,
            Warp {
                mode: WarpMode::ExistingInterface,
                interface: Some("CloudflareWARP".into()),
                gateway: None,
                wireguard: None,
                fail_open: false,
            },
        );
        let mut config = base();
        apply(&mut config, &existing, ConnectorSide::Outbound).unwrap();
        assert_eq!(
            config["outbounds"][0],
            json!({ "type": "direct", "tag": "connector-warp-out", "bind_interface": "CloudflareWARP" })
        );
        assert!(config.get("endpoints").is_none());

        // Fallback: a urltest over the gateway and WARP becomes the final route.
        for mode in [WarpMode::GatewayFallback, WarpMode::WarpFallback] {
            let mut config = base();
            apply(&mut config, &warp_with(mode), ConnectorSide::Outbound).unwrap();
            assert_eq!(config["route"]["final"], "connector-warp-auto");
            let auto = config["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == "connector-warp-auto")
                .unwrap();
            assert_eq!(auto["type"], "urltest");
            assert_eq!(auto["outbounds"].as_array().unwrap().len(), 2);
            assert!(auto["outbounds"]
                .as_array()
                .unwrap()
                .contains(&json!("direct")));
            assert!(auto["outbounds"]
                .as_array()
                .unwrap()
                .contains(&json!("connector-warp-out")));
        }

        // Region direct, then resolve, then geoip, with WARP as the final route.
        let mut config = base();
        apply(
            &mut config,
            &warp_with(WarpMode::RegionDirectRestWarp),
            ConnectorSide::Outbound,
        )
        .unwrap();
        assert_eq!(config["route"]["final"], "connector-warp-out");
        let rules = config["route"]["rules"].as_array().unwrap();
        let pos = |needle: &str| {
            rules
                .iter()
                .position(|r| r.to_string().contains(needle))
                .unwrap_or_else(|| panic!("{needle} in {rules:?}"))
        };
        assert!(pos("connector-warp-region-direct") < pos("geosite-category-ru"));
        assert!(pos("geosite-category-ru") < pos("\"resolve\""));
        assert!(pos("\"resolve\"") < pos("geoip-ru"));
        assert!(config["route"]["rule_set"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["tag"] == "geosite-category-ru"));
    }

    #[test]
    fn warp_gateway_fallback_reuses_its_gateway_on_reapply() {
        let mut warp = crate::backend::connector::sample_warp();
        warp.mode = WarpMode::GatewayFallback;
        let connector = warp_connector(warp);
        let mut config = base();
        config["route"] = json!({ "final": "direct" });
        apply(&mut config, &connector, ConnectorSide::Outbound).unwrap();
        assert_eq!(config["route"]["final"], "connector-warp-auto");
        let auto = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "connector-warp-auto")
            .unwrap();
        assert!(auto["outbounds"]
            .as_array()
            .unwrap()
            .contains(&json!("direct")));
        let once = config.clone();
        apply(&mut config, &connector, ConnectorSide::Outbound).unwrap();
        assert_eq!(config, once);
    }

    #[test]
    #[ignore = "needs a sing-box binary in PATH"]
    fn warp_modes_pass_sing_box_check() {
        use crate::test_support::{assert_command_ok, temp_config};
        for mode in [
            WarpMode::WarpOnly,
            WarpMode::GatewayFallback,
            WarpMode::WarpFallback,
            WarpMode::RegionDirectRestWarp,
        ] {
            let mut config = base();
            apply(&mut config, &warp_with(mode), ConnectorSide::Outbound).unwrap();
            let (_d, path) = temp_config(&config.to_string());
            assert_command_ok("sing-box", &["check", "-c"], &path);
        }
        let existing = Connector::new(
            "warp",
            crate::backend::connector::WarpInbound,
            Warp {
                mode: WarpMode::ExistingInterface,
                interface: Some("CloudflareWARP".into()),
                gateway: None,
                wireguard: None,
                fail_open: false,
            },
        );
        let mut config = base();
        apply(&mut config, &existing, ConnectorSide::Outbound).unwrap();
        let (_d, path) = temp_config(&config.to_string());
        assert_command_ok("sing-box", &["check", "-c"], &path);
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
        // Sniffing, then the settings' region `direct` rule, before any exit.
        assert_eq!(rules[0], json!({ "action": "sniff" }));
        let shipped_region = rules.iter().position(|r| {
            r.get("domain_suffix")
                .and_then(Value::as_array)
                .is_some_and(|suffixes| suffixes.iter().any(|s| s.as_str() == Some("ru")))
                && r.get("outbound").and_then(Value::as_str) == Some("direct")
        });
        let first_exit = rules.iter().position(|r| {
            r.get("outbound")
                .and_then(Value::as_str)
                .is_some_and(|tag| tag.starts_with("exit-"))
        });
        assert!(
            shipped_region.is_some() && shipped_region < first_exit,
            "{rules:?}"
        );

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
