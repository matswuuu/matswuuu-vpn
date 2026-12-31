//! Turning connector [`Bound`]s into xray inbounds/outbounds.
//!
//! Everything added for connector `id` is tagged `connector-<id>-in` / `-out` (and the routing
//! rule `connector-<id>-loop`), so applying the connector again replaces it.

use serde_json::{json, Map, Value};
use vpn_i18n::tr;

use super::settings::OutboundSettings;
use crate::backend::connector::{
    default_outbound_tag, AwgTun, Bound, Connector, ConnectorSide, LinuxInterface, Socks5,
    VlessKcp, VlessReality, Warp, WarpMode,
};
use crate::backend::json::{array_mut, has_str, object_mut};
use crate::backend::region_constants::{
    REGION_DOMAIN_SUFFIXES, REGION_GEOIP_XRAY, REGION_GEOSITE_XRAY,
};
use crate::error::{config_err, BackendError};
use crate::ssh::bare_host;

/// Probe URL the WARP balancer's observatory uses. The probe itself leaves through the
/// observed outbound, not through the routing, so it can't loop.
const WARP_PROBE_URL: &str = "https://cp.cloudflare.com/generate_204";
const WARP_PROBE_INTERVAL: &str = "10s";

fn unsupported(bound: &dyn Bound, direction: &str) -> BackendError {
    crate::backend::connector::unsupported(super::NAME, bound, direction)
}

fn loop_rule_tag(id: &str) -> String {
    format!("connector-{id}-loop")
}

fn kcp_stream(kcp: &VlessKcp) -> Value {
    json!({
        "network": "kcp",
        "finalmask": {
            "udp": [{ "type": "mkcp-aes128gcm", "settings": { "password": kcp.password } }],
        },
    })
}

fn inbound(bound: &dyn Bound, tag: &str) -> Result<Value, BackendError> {
    if let Some(socks) = bound.as_any().downcast_ref::<Socks5>() {
        let mut settings = json!({ "auth": "noauth", "udp": socks.udp });
        if let Some(auth) = &socks.auth {
            settings["auth"] = json!("password");
            settings["accounts"] = json!([{ "user": auth.user, "pass": auth.pass }]);
        }
        return Ok(json!({
            "tag": tag,
            "listen": bare_host(&socks.address),
            "port": socks.port,
            "protocol": "socks",
            "settings": settings,
        }));
    }
    if let Some(iface) = bound.as_any().downcast_ref::<LinuxInterface>() {
        let mut settings = json!({ "name": iface.name });
        if let Some(mtu) = iface.mtu {
            settings["MTU"] = json!(mtu);
        }
        return Ok(json!({ "tag": tag, "protocol": "tun", "settings": settings }));
    }
    if let Some(tun) = bound.as_any().downcast_ref::<AwgTun>() {
        // No `autoSystemRoutingTable`: only the AmneziaWG side's policy routing sends packets
        // in. On Linux xray puts the `gateway` prefixes on the interface; without an address
        // there, AmneziaWG's NAT (MASQUERADE out of anything but its interface) would drop
        // the packets it forwards into the tun.
        return Ok(json!({
            "tag": tag,
            "protocol": "tun",
            "settings": { "name": tun.name, "mtu": tun.mtu, "gateway": [tun.address] },
        }));
    }
    if let Some(vless) = bound.as_any().downcast_ref::<VlessReality>() {
        return Ok(json!({
            "tag": tag,
            "listen": bare_host(&vless.address),
            "port": vless.port,
            "protocol": "vless",
            "settings": {
                "clients": [{ "id": vless.uuid, "email": tag }],
                "decryption": "none",
            },
            "streamSettings": {
                "network": "xhttp",
                "xhttpSettings": { "path": vless.path, "mode": "auto" },
                "security": "reality",
                "realitySettings": {
                    "target": vless.target,
                    "serverNames": [vless.server_name],
                    "privateKey": vless.private_key,
                    "shortIds": [vless.short_id],
                },
            },
        }));
    }
    if let Some(kcp) = bound.as_any().downcast_ref::<VlessKcp>() {
        return Ok(json!({
            "tag": tag,
            "listen": bare_host(&kcp.address),
            "port": kcp.port,
            "protocol": "vless",
            "settings": {
                "clients": [{ "id": kcp.uuid, "email": tag }],
                "decryption": kcp.decryption(),
            },
            "streamSettings": kcp_stream(kcp),
        }));
    }
    Err(unsupported(bound, "inbound"))
}

/// Refuse an amneziawg tun whose interface another tun inbound of the config already creates.
fn check_tun_name(inbounds: &[Value], bound: &dyn Bound) -> Result<(), BackendError> {
    let Some(tun) = bound.as_any().downcast_ref::<AwgTun>() else {
        return Ok(());
    };
    let creates = |i: &&Value| {
        has_str(i, "protocol", "tun")
            && i.get("settings")
                .is_some_and(|s| has_str(s, "name", &tun.name))
    };
    match inbounds.iter().find(creates) {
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
        // Flat `settings`: xray 26.12 rejects the nested `servers` form.
        let mut settings = json!({
            "address": bare_host(&socks.address),
            "port": socks.port,
        });
        if let Some(auth) = &socks.auth {
            settings["user"] = json!(auth.user);
            settings["pass"] = json!(auth.pass);
        }
        return Ok(json!({
            "tag": tag,
            "protocol": "socks",
            "settings": settings,
        }));
    }
    if let Some(iface) = bound.as_any().downcast_ref::<LinuxInterface>() {
        return Ok(json!({
            "tag": tag,
            "protocol": "freedom",
            "streamSettings": { "sockopt": { "interface": iface.name } },
        }));
    }
    if let Some(warp) = bound.as_any().downcast_ref::<Warp>() {
        return warp_outbound(warp, tag);
    }
    if let Some(vless) = bound.as_any().downcast_ref::<VlessReality>() {
        let mut settings =
            OutboundSettings::new(bare_host(&vless.address), vless.port, &vless.uuid);
        settings.encryption = Some("none".into());
        return Ok(json!({
            "tag": tag,
            "protocol": "vless",
            "settings": settings,
            "streamSettings": {
                "network": "xhttp",
                "xhttpSettings": { "path": vless.path, "mode": "auto" },
                "security": "reality",
                "realitySettings": {
                    "serverName": vless.server_name,
                    "fingerprint": vless.fingerprint,
                    "publicKey": vless.public_key()?,
                    "shortId": vless.short_id,
                    "spiderX": "",
                },
            },
        }));
    }
    if let Some(kcp) = bound.as_any().downcast_ref::<VlessKcp>() {
        let mut settings = OutboundSettings::new(bare_host(&kcp.address), kcp.port, &kcp.uuid);
        settings.encryption = Some(kcp.encryption()?);
        return Ok(json!({
            "tag": tag,
            "protocol": "vless",
            "settings": settings,
            "streamSettings": kcp_stream(kcp),
        }));
    }
    Err(unsupported(bound, "outbound"))
}

/// The WARP outbound: an existing WARP interface, or a WireGuard endpoint. Verified shapes
/// against the pinned Xray-core's WireGuard outbound docs (`secretKey`, `address`, `peers[]`
/// with `endpoint`, `publicKey`, `preSharedKey`, `allowedIPs`, and `reserved`, `mtu`,
/// `noKernelTun` at settings level).
fn warp_outbound(warp: &Warp, tag: &str) -> Result<Value, BackendError> {
    if warp.mode == WarpMode::ExistingInterface {
        let interface = warp.interface.as_deref().unwrap_or_default();
        return Ok(json!({
            "tag": tag,
            "protocol": "freedom",
            "streamSettings": { "sockopt": { "interface": interface } },
        }));
    }
    let wg = warp
        .wireguard
        .as_ref()
        .ok_or_else(|| config_err(tr!("WARP connector has no WireGuard credentials")))?;
    let mut peer = json!({
        "endpoint": wg.endpoint,
        "publicKey": wg.peer_public_key,
        "allowedIPs": wg.allowed_ips(),
    });
    if let Some(psk) = &wg.preshared_key {
        peer["preSharedKey"] = json!(psk);
    }
    let mut settings = json!({
        "secretKey": wg.private_key,
        "address": wg.addresses(),
        "peers": [peer],
        // Userspace WireGuard: no kernel tun, so the xray service needs no extra privilege.
        "noKernelTun": true,
        "mtu": wg.mtu.unwrap_or(1280),
    });
    if let Some(reserved) = &wg.reserved {
        settings["reserved"] = json!(reserved);
    }
    Ok(json!({ "tag": tag, "protocol": "wireguard", "settings": settings }))
}

/// A tag not used yet, `base` or `base-1`, `base-2`, ...
fn free_tag(outbounds: &[Value], base: &str) -> String {
    let taken = |tag: &str| outbounds.iter().any(|o| has_str(o, "tag", tag));
    if !taken(base) {
        return base.to_string();
    }
    (1..)
        .map(|n| format!("{base}-{n}"))
        .find(|tag| !taken(tag))
        .expect("an unused tag")
}

fn outbound_tag(outbounds: &[Value], tag: &str) -> bool {
    outbounds.iter().any(|o| has_str(o, "tag", tag))
}

/// The tag of a `blackhole` outbound, adding one if the config has none.
fn ensure_block(root: &mut Map<String, Value>, id: &str) -> Result<String, BackendError> {
    let outbounds = array_mut(root, "outbounds")?;
    if let Some(tag) = outbounds
        .iter()
        .find(|o| has_str(o, "protocol", "blackhole"))
        .and_then(|o| o.get("tag"))
        .and_then(Value::as_str)
    {
        return Ok(tag.to_string());
    }
    let tag = free_tag(outbounds, &format!("connector-{id}-block"));
    outbounds.push(json!({ "tag": tag, "protocol": "blackhole" }));
    Ok(tag)
}

/// The tag of a plain `freedom` outbound (not bound to an interface), adding one if needed.
fn ensure_direct(root: &mut Map<String, Value>, id: &str) -> Result<String, BackendError> {
    let outbounds = array_mut(root, "outbounds")?;
    let plain = outbounds.iter().find(|o| {
        has_str(o, "protocol", "freedom")
            && o.get("streamSettings")
                .and_then(|s| s.get("sockopt"))
                .and_then(|s| s.get("interface"))
                .is_none()
    });
    if let Some(tag) = plain.and_then(|o| o.get("tag")).and_then(Value::as_str) {
        return Ok(tag.to_string());
    }
    let tag = free_tag(outbounds, &format!("connector-{id}-direct"));
    outbounds.push(json!({ "tag": tag, "protocol": "freedom" }));
    Ok(tag)
}

/// A rule that matches every connection, so it acts as the default route: xray's
/// `network: tcp,udp` catch-all.
fn is_catch_all(rule: &Value) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    // `network: tcp,udp` is a catch-all too (the docs name it as the way to set a default).
    let network = obj.get("network").and_then(Value::as_str);
    let network_catch_all = network.is_some_and(|n| {
        let parts: Vec<_> = n.split(',').map(str::trim).collect();
        parts.contains(&"tcp") && parts.contains(&"udp")
    });
    if network.is_some() && !network_catch_all {
        return false;
    }
    let has_other_matcher = obj.keys().any(|k| {
        !matches!(
            k.as_str(),
            "type" | "network" | "outboundTag" | "balancerTag" | "ruleTag"
        )
    });
    !has_other_matcher && (obj.contains_key("outboundTag") || obj.contains_key("balancerTag"))
}

/// Add `rules` before the config's first catch-all (after it, they would never match), or at
/// the end when it has none.
fn insert_rules(root: &mut Map<String, Value>, rules: Vec<Value>) -> Result<(), BackendError> {
    let all = array_mut(object_mut(root, "routing")?, "rules")?;
    let at = all.iter().position(is_catch_all).unwrap_or(all.len());
    for (i, rule) in rules.into_iter().enumerate() {
        all.insert(at + i, rule);
    }
    Ok(())
}

fn add_balancer(
    root: &mut Map<String, Value>,
    tag: &str,
    selector: &[String],
    fallback: &str,
) -> Result<(), BackendError> {
    let balancers = array_mut(object_mut(root, "routing")?, "balancers")?;
    balancers.retain(|b| !has_str(b, "tag", tag));
    balancers.push(json!({
        "tag": tag,
        "selector": selector,
        "strategy": { "type": "leastPing" },
        "fallbackTag": fallback,
    }));
    Ok(())
}

/// Add the WARP outbound tags to the observatory (creating one if needed), so a balancer
/// excludes the ones that fail their probe and uses `fallbackTag` when all do.
fn add_observatory(
    root: &mut Map<String, Value>,
    id: &str,
    subjects: &[String],
) -> Result<(), BackendError> {
    let prefix = format!("connector-{id}-");
    let ours = |s: &str| s.starts_with(&prefix);
    let observatory = object_mut(root, "observatory")?;
    observatory
        .entry("probeUrl")
        .or_insert_with(|| json!(WARP_PROBE_URL));
    observatory
        .entry("probeInterval")
        .or_insert_with(|| json!(WARP_PROBE_INTERVAL));
    let selector = array_mut(observatory, "subjectSelector")?;
    selector.retain(|s| s.as_str().is_none_or(|s| !ours(s)));
    for subject in subjects {
        if !selector.iter().any(|s| s == subject) {
            selector.push(json!(subject));
        }
    }
    Ok(())
}

/// Remove what an earlier WARP apply of this connector generated.
fn cleanup_warp(root: &mut Map<String, Value>, id: &str) {
    let prefix = format!("connector-{id}-");
    let rule = |r: &Value| {
        r.get("ruleTag")
            .and_then(Value::as_str)
            .is_some_and(|t| t.starts_with(&prefix))
    };
    if let Some(rules) = root
        .get_mut("routing")
        .and_then(|r| r.get_mut("rules"))
        .and_then(Value::as_array_mut)
    {
        rules.retain(|r| !rule(r));
    }
    if let Some(balancers) = root
        .get_mut("routing")
        .and_then(|r| r.get_mut("balancers"))
        .and_then(Value::as_array_mut)
    {
        balancers.retain(|b| !has_str(b, "tag", &format!("{prefix}balance")));
    }
    let mut remove_observatory = false;
    if let Some(observatory) = root.get_mut("observatory") {
        let ours = |s: &Value| s.as_str().is_some_and(|s| s.starts_with(&prefix));
        let probe_ours = has_str(observatory, "probeUrl", WARP_PROBE_URL)
            && has_str(observatory, "probeInterval", WARP_PROBE_INTERVAL);
        if let Some(selector) = observatory
            .get_mut("subjectSelector")
            .and_then(Value::as_array_mut)
        {
            selector.retain(|s| !ours(s));
            remove_observatory = selector.is_empty() && probe_ours;
        }
    }
    if remove_observatory {
        root.remove("observatory");
    }
    if let Some(outbounds) = root.get_mut("outbounds").and_then(Value::as_array_mut) {
        outbounds.retain(|o| {
            !(has_str(o, "tag", &format!("{prefix}block"))
                || has_str(o, "tag", &format!("{prefix}direct")))
        });
    }
}

/// Route WARP traffic fail-closed: a balancer over the live WARP (and gateway) outbounds
/// whose `fallbackTag` is a `blackhole`-backed `block`, never `freedom`/`direct`.
fn apply_warp(
    root: &mut Map<String, Value>,
    warp: &Warp,
    id: &str,
    out_tag: &str,
    previous_default: Option<&str>,
) -> Result<(), BackendError> {
    let block = ensure_block(root, id)?;
    let balancer = format!("connector-{id}-balance");
    let catch_all = json!({
        "type": "field",
        "network": "tcp,udp",
        "balancerTag": balancer,
        "ruleTag": format!("connector-{id}-warp"),
    });

    // The WARP endpoint itself must stay reachable outside WARP, or resolving and
    // dialing it would loop through the tunnel it establishes. Only a native
    // WireGuard endpoint has one; an existing interface is already up.
    let mut rules = Vec::new();
    let mut direct = None;
    if let Some(wg) = warp.wireguard.as_ref() {
        let tag = ensure_direct(root, id)?;
        let (host, _) = wg.endpoint_parts();
        let mut rule = match host.parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(ip)) => json!({ "type": "field", "ip": [format!("{ip}/32")] }),
            Ok(std::net::IpAddr::V6(ip)) => json!({ "type": "field", "ip": [format!("{ip}/128")] }),
            Err(_) => json!({ "type": "field", "domain": [format!("full:{host}")] }),
        };
        rule["outboundTag"] = json!(tag);
        rule["ruleTag"] = json!(format!("connector-{id}-warp-endpoint"));
        rules.push(rule);
        direct = Some(tag);
    }

    match warp.mode {
        WarpMode::WarpOnly | WarpMode::ExistingInterface => {
            add_balancer(root, &balancer, &[out_tag.to_string()], &block)?;
            add_observatory(root, id, &[out_tag.to_string()])?;
            rules.push(catch_all);
        }
        WarpMode::GatewayFallback | WarpMode::WarpFallback => {
            let gateway = warp
                .gateway
                .as_deref()
                .or(previous_default)
                .ok_or_else(|| {
                    config_err(tr!(
                        "WARP fallback connector needs a gateway outbound: set \"gateway\""
                    ))
                })?
                .to_string();
            if !outbound_tag(array_mut(root, "outbounds")?, &gateway) {
                return Err(config_err(tr!(
                    "WARP gateway outbound {gateway:?} is not in the config"
                )));
            }
            let selector = if warp.mode == WarpMode::GatewayFallback {
                vec![gateway, out_tag.to_string()]
            } else {
                vec![out_tag.to_string(), gateway]
            };
            add_balancer(root, &balancer, &selector, &block)?;
            add_observatory(root, id, &selector)?;
            rules.push(catch_all);
        }
        WarpMode::RegionDirectRestWarp => {
            let direct = match direct {
                Some(tag) => tag,
                None => ensure_direct(root, id)?,
            };
            {
                let routing = object_mut(root, "routing")?;
                if !matches!(
                    routing.get("domainStrategy").and_then(Value::as_str),
                    Some("IPOnDemand" | "IPIfNonMatch")
                ) {
                    routing.insert("domainStrategy".into(), json!("IPOnDemand"));
                }
            }
            let domains: Vec<String> = REGION_DOMAIN_SUFFIXES
                .iter()
                .map(|suffix| format!("domain:{suffix}"))
                .chain([REGION_GEOSITE_XRAY.to_string()])
                .collect();
            add_balancer(root, &balancer, &[out_tag.to_string()], &block)?;
            add_observatory(root, id, &[out_tag.to_string()])?;
            rules.push(json!({
                "type": "field",
                "domain": domains,
                "outboundTag": direct,
                "ruleTag": format!("connector-{id}-region-domain"),
            }));
            rules.push(json!({
                "type": "field",
                "ip": [REGION_GEOIP_XRAY],
                "outboundTag": direct,
                "ruleTag": format!("connector-{id}-region-ip"),
            }));
            rules.push(catch_all);
        }
    }
    insert_rules(root, rules)?;
    Ok(())
}

/// Edit `config` so this instance plays `side` of `connector`.
///
/// - Inbound: adds the inbound; its traffic follows the config's routing like any other.
/// - Outbound: adds the outbound as the first one, which makes it xray's default route, so
///   traffic not matched by a routing rule goes through the connector.
/// - Both: as above, plus a routing rule sending the connector inbound's traffic to the
///   outbound that was the default before, so it doesn't loop back into the connector.
pub(crate) fn apply(
    config: &mut Value,
    connector: &Connector,
    side: ConnectorSide,
) -> Result<(), BackendError> {
    connector.validate()?;
    let (in_tag, out_tag) = (connector.inbound_tag(), connector.outbound_tag());
    let rule_tag = loop_rule_tag(&connector.id);
    let root = config
        .as_object_mut()
        .ok_or_else(|| config_err(tr!("xray config must be a JSON object")))?;

    // Drop what an earlier apply of this connector added.
    let warp = connector.outbound.as_any().downcast_ref::<Warp>();
    if warp.is_some() {
        cleanup_warp(root, &connector.id);
    }
    array_mut(root, "inbounds")?.retain(|i| !has_str(i, "tag", &in_tag));
    array_mut(root, "outbounds")?.retain(|o| !has_str(o, "tag", &out_tag));
    if let Some(rules) = root
        .get_mut("routing")
        .and_then(|r| r.get_mut("rules"))
        .and_then(Value::as_array_mut)
    {
        rules.retain(|r| !has_str(r, "ruleTag", &rule_tag));
    }

    if side.has_inbound() {
        let inbound = inbound(connector.inbound.as_ref(), &in_tag)?;
        let inbounds = array_mut(root, "inbounds")?;
        check_tun_name(inbounds, connector.inbound.as_ref())?;
        inbounds.push(inbound);
    }
    if side.has_outbound() {
        let outbound = outbound(connector.outbound.as_ref(), &out_tag)?;
        let outbounds = array_mut(root, "outbounds")?;
        let previous_default = outbounds
            .first()
            .and_then(|o| o.get("tag"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let target = (side == ConnectorSide::Both)
            .then(|| default_outbound_tag(outbounds))
            .transpose()?;
        outbounds.insert(0, outbound);

        if let Some(target) = target {
            array_mut(object_mut(root, "routing")?, "rules")?.insert(
                0,
                json!({ "ruleTag": rule_tag, "inboundTag": [in_tag], "outboundTag": target }),
            );
        }
        if let Some(warp) = warp {
            apply_warp(
                root,
                warp,
                &connector.id,
                &out_tag,
                previous_default.as_deref(),
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> Value {
        json!({
            "inbounds": [{ "tag": "vless", "port": 443, "protocol": "vless" }],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }],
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
                "tag": "connector-a-b-out",
                "protocol": "socks",
                "settings": { "address": "10.0.0.2", "port": 1080, "user": "u", "pass": "p" }
            })
        );
        assert_eq!(a["outbounds"][1]["tag"], "direct");
        assert!(a.get("routing").is_none());

        let mut b = base();
        apply(&mut b, &connector, ConnectorSide::Inbound).unwrap();
        assert_eq!(b["outbounds"], base()["outbounds"]);
        assert_eq!(
            b["inbounds"][1],
            json!({
                "tag": "connector-a-b-in",
                "listen": "0.0.0.0",
                "port": 1080,
                "protocol": "socks",
                "settings": {
                    "auth": "password",
                    "accounts": [{ "user": "u", "pass": "p" }],
                    "udp": true
                }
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

        // Switching to one side removes the other side's leftovers.
        apply(&mut config, &socks_connector(), ConnectorSide::Inbound).unwrap();
        assert_eq!(config["outbounds"], base()["outbounds"]);
        assert_eq!(config["routing"]["rules"], json!([]));
        assert_eq!(config["inbounds"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn both_sides_route_inbound_to_previous_default() {
        let mut config = base();
        config["routing"] = json!({ "rules": [{ "ruleTag": "mine", "outboundTag": "direct" }] });
        apply(&mut config, &socks_connector(), ConnectorSide::Both).unwrap();
        assert_eq!(config["outbounds"][0]["tag"], "connector-a-b-out");
        assert_eq!(
            config["routing"]["rules"],
            json!([
                {
                    "ruleTag": "connector-a-b-loop",
                    "inboundTag": ["connector-a-b-in"],
                    "outboundTag": "direct"
                },
                { "ruleTag": "mine", "outboundTag": "direct" }
            ])
        );
    }

    #[test]
    fn both_sides_need_a_tagged_fallback_outbound() {
        let mut config = json!({ "inbounds": [] });
        assert!(apply(&mut config, &socks_connector(), ConnectorSide::Both).is_err());
        let mut untagged = json!({ "inbounds": [], "outbounds": [{ "protocol": "freedom" }] });
        assert!(apply(&mut untagged, &socks_connector(), ConnectorSide::Both).is_err());
    }

    #[test]
    fn interface_bounds() {
        let mut tun = LinuxInterface::new("xray0");
        tun.mtu = Some(1400);
        let connector = Connector::new("wg", tun, LinuxInterface::new("awg0"));
        let mut config = base();
        apply(&mut config, &connector, ConnectorSide::Both).unwrap();
        assert_eq!(
            config["inbounds"][1],
            json!({
                "tag": "connector-wg-in",
                "protocol": "tun",
                "settings": { "name": "xray0", "MTU": 1400 }
            })
        );
        assert_eq!(
            config["outbounds"][0],
            json!({
                "tag": "connector-wg-out",
                "protocol": "freedom",
                "streamSettings": { "sockopt": { "interface": "awg0" } }
            })
        );
    }

    #[test]
    fn vless_reality_pair_shares_keys() {
        use crate::backend::connector::sample_vless;
        let connector =
            Connector::new("a-b", sample_vless("0.0.0.0"), sample_vless("203.0.113.20"));
        let mut b = base();
        apply(&mut b, &connector, ConnectorSide::Inbound).unwrap();
        let inbound = &b["inbounds"][1];
        assert_eq!(inbound["port"], 443);
        assert_eq!(
            inbound["settings"]["clients"][0]["id"],
            "11111111-2222-3333-4444-555555555555"
        );
        let private = inbound["streamSettings"]["realitySettings"]["privateKey"]
            .as_str()
            .unwrap();

        let mut a = base();
        apply(&mut a, &connector, ConnectorSide::Outbound).unwrap();
        let out = &a["outbounds"][0];
        assert_eq!(
            out["settings"],
            json!({
                "address": "203.0.113.20",
                "port": 443,
                "id": "11111111-2222-3333-4444-555555555555",
                "encryption": "none"
            })
        );
        assert_eq!(
            out["streamSettings"]["realitySettings"]["publicKey"],
            crate::backend::keys::reality_public_key(private).unwrap()
        );
        assert_eq!(
            out["streamSettings"]["xhttpSettings"],
            inbound["streamSettings"]["xhttpSettings"]
        );
    }

    #[test]
    fn vless_kcp_pair_shares_keys() {
        use crate::backend::connector::sample_vless_kcp;
        let connector = Connector::new(
            "a-b",
            sample_vless_kcp("0.0.0.0"),
            sample_vless_kcp("203.0.113.20"),
        );
        let mut b = base();
        apply(&mut b, &connector, ConnectorSide::Inbound).unwrap();
        let inbound = &b["inbounds"][1];
        assert_eq!(inbound["listen"], "0.0.0.0");
        assert_eq!(inbound["port"], 8444);
        let private = &sample_vless_kcp("h").private_key;
        assert_eq!(
            inbound["settings"]["decryption"],
            format!("mlkem768x25519plus.native.600s.{private}")
        );

        let mut a = base();
        apply(&mut a, &connector, ConnectorSide::Outbound).unwrap();
        let out = &a["outbounds"][0];
        assert_eq!(out["settings"]["address"], "203.0.113.20");
        assert_eq!(out["settings"]["port"], 8444);
        assert_eq!(
            out["settings"]["encryption"],
            format!(
                "mlkem768x25519plus.native.0rtt.{}",
                crate::backend::keys::reality_public_key(private).unwrap()
            )
        );
        assert!(out["settings"].get("vnext").is_none());
        assert_eq!(out["streamSettings"], inbound["streamSettings"]);
        assert_eq!(
            out["streamSettings"],
            json!({
                "network": "kcp",
                "finalmask": { "udp": [{
                    "type": "mkcp-aes128gcm",
                    "settings": { "password": "0123456789abcdef" }
                }] }
            })
        );
    }

    #[test]
    fn amneziawg_tun_inbound() {
        use crate::backend::connector::{sample_awg_route, sample_awg_tun};
        let connector = Connector::new("ru", sample_awg_tun(), sample_awg_route());
        let mut config = base();
        config["routing"] = json!({ "rules": [{ "ruleTag": "mine", "outboundTag": "direct" }] });
        let before = config.clone();
        apply(&mut config, &connector, ConnectorSide::Inbound).unwrap();
        assert_eq!(
            config["inbounds"][1],
            json!({
                "tag": "connector-ru-in",
                "protocol": "tun",
                "settings": { "name": "awg-sb", "mtu": 1420, "gateway": ["172.19.0.1/30"] }
            })
        );
        // No loop rule, no outbound: the tun's traffic follows the config's routing.
        assert_eq!(config["routing"], before["routing"]);
        assert_eq!(config["outbounds"], before["outbounds"]);
        let once = config.clone();
        apply(&mut config, &connector, ConnectorSide::Inbound).unwrap();
        assert_eq!(config, once);

        for side in [ConnectorSide::Outbound, ConnectorSide::Both] {
            let err = apply(&mut base(), &connector, side).unwrap_err();
            assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
        }

        let mut taken = base();
        taken["inbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "tag": "t", "protocol": "tun", "settings": { "name": "awg-sb" } }));
        let err = apply(&mut taken, &connector, ConnectorSide::Inbound).unwrap_err();
        assert!(err.to_string().contains("awg-sb"), "{err}");
    }

    fn warp_connector(warp: crate::backend::connector::Warp) -> Connector {
        Connector::new("warp", crate::backend::connector::WarpInbound, warp)
    }

    fn warp_existing() -> crate::backend::connector::Warp {
        crate::backend::connector::Warp {
            mode: WarpMode::ExistingInterface,
            interface: Some("CloudflareWARP".into()),
            gateway: None,
            wireguard: None,
            fail_open: false,
        }
    }

    #[test]
    fn warp_existing_interface_is_outbound_only_and_fail_closed() {
        let connector = warp_connector(warp_existing());
        let mut config = base();
        apply(&mut config, &connector, ConnectorSide::Outbound).unwrap();

        assert_eq!(
            config["outbounds"][0],
            json!({
                "tag": "connector-warp-out",
                "protocol": "freedom",
                "streamSettings": { "sockopt": { "interface": "CloudflareWARP" } }
            })
        );
        let block = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["protocol"] == "blackhole")
            .unwrap()["tag"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(
            config["routing"]["balancers"][0]["fallbackTag"],
            json!(block)
        );
        assert_eq!(
            config["routing"]["balancers"][0]["selector"],
            json!(["connector-warp-out"])
        );
        assert_eq!(
            config["observatory"]["subjectSelector"],
            json!(["connector-warp-out"])
        );
        let rule = config["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["ruleTag"] == "connector-warp-warp")
            .unwrap();
        assert_eq!(rule["balancerTag"], "connector-warp-balance");
        // The fallback is the blackhole, not the direct/freedom outbound.
        let fallback = rule["outboundTag"].as_str();
        assert_eq!(fallback, None);

        // Applying again replaces, and the inbound side is unsupported.
        let once = config.clone();
        apply(&mut config, &connector, ConnectorSide::Outbound).unwrap();
        assert_eq!(config, once);
        let err = apply(&mut config, &connector, ConnectorSide::Both).unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
    }

    #[test]
    fn warp_native_wireguard_shape() {
        use crate::backend::connector::sample_warp;
        let connector = warp_connector(sample_warp());
        let mut config = base();
        apply(&mut config, &connector, ConnectorSide::Outbound).unwrap();
        let out = &config["outbounds"][0];
        assert_eq!(out["protocol"], "wireguard");
        let settings = &out["settings"];
        assert_eq!(settings["noKernelTun"], true);
        assert_eq!(settings["mtu"], 1280);
        assert_eq!(settings["reserved"], json!([0, 0, 0]));
        assert_eq!(settings["address"].as_array().unwrap().len(), 2);
        assert_eq!(
            settings["peers"][0]["endpoint"],
            "engage.cloudflareclient.com:2408"
        );
        assert_eq!(
            settings["peers"][0]["allowedIPs"],
            json!(["0.0.0.0/0", "::/0"])
        );
        assert!(settings["peers"][0].get("preSharedKey").is_none());
        assert!(settings["secretKey"].as_str().unwrap().len() > 10);
    }

    #[test]
    fn warp_ipv4_only_does_not_route_ipv6() {
        use crate::backend::connector::{sample_warp, WarpWireGuard};
        let mut warp = sample_warp();
        warp.wireguard = Some(WarpWireGuard {
            address: vec!["172.16.0.2/32".into()],
            ..warp.wireguard.unwrap()
        });
        let mut config = base();
        apply(&mut config, &warp_connector(warp), ConnectorSide::Outbound).unwrap();
        assert_eq!(
            config["outbounds"][0]["settings"]["peers"][0]["allowedIPs"],
            json!(["0.0.0.0/0"])
        );
    }

    #[test]
    fn warp_gateway_fallback_uses_previous_default_and_blocks() {
        use crate::backend::connector::sample_warp;
        let mut warp = sample_warp();
        warp.mode = WarpMode::GatewayFallback;
        let mut config = base();
        apply(&mut config, &warp_connector(warp), ConnectorSide::Outbound).unwrap();
        let balancer = &config["routing"]["balancers"][0];
        assert_eq!(
            balancer["selector"],
            json!(["direct", "connector-warp-out"])
        );
        assert_eq!(balancer["strategy"]["type"], "leastPing");
        let block = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["protocol"] == "blackhole")
            .unwrap()["tag"]
            .clone();
        assert_eq!(balancer["fallbackTag"], block);
        assert_eq!(
            config["observatory"]["subjectSelector"],
            json!(["direct", "connector-warp-out"])
        );
    }

    #[test]
    fn warp_region_direct_rules_come_before_the_warp_catch_all() {
        use crate::backend::connector::sample_warp;
        let mut warp = sample_warp();
        warp.mode = WarpMode::RegionDirectRestWarp;
        let mut config = base();
        config["routing"] = json!({
            "rules": [{ "type": "field", "network": "tcp,udp", "outboundTag": "direct" }],
        });
        apply(&mut config, &warp_connector(warp), ConnectorSide::Outbound).unwrap();
        assert_eq!(config["routing"]["domainStrategy"], "IPOnDemand");
        let rules = config["routing"]["rules"].as_array().unwrap();
        let tags: Vec<_> = rules
            .iter()
            .map(|r| r["ruleTag"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(
            tags,
            [
                "connector-warp-warp-endpoint",
                "connector-warp-region-domain",
                "connector-warp-region-ip",
                "connector-warp-warp",
                ""
            ]
        );
        assert_eq!(
            rules[0]["domain"],
            json!(["full:engage.cloudflareclient.com"])
        );
        assert_eq!(rules[1]["outboundTag"], "direct");
        assert_eq!(rules[2]["outboundTag"], "direct");
        assert_eq!(rules[3]["balancerTag"], "connector-warp-balance");
        assert!(rules[1]["domain"]
            .as_array()
            .unwrap()
            .contains(&json!("domain:ru")));

        let once = config.clone();
        let mut warp = sample_warp();
        warp.mode = WarpMode::RegionDirectRestWarp;
        apply(&mut config, &warp_connector(warp), ConnectorSide::Outbound).unwrap();
        assert_eq!(config, once);
    }

    #[test]
    fn warp_fail_open_is_rejected_before_any_change() {
        use crate::backend::connector::sample_warp;
        let warp = crate::backend::connector::Warp {
            fail_open: true,
            ..sample_warp()
        };
        let mut config = base();
        let before = config.clone();
        let err = apply(&mut config, &warp_connector(warp), ConnectorSide::Outbound).unwrap_err();
        assert!(err.to_string().contains("fail_open"), "{err}");
        assert_eq!(config, before);
    }

    #[test]
    #[ignore = "needs an xray binary in PATH"]
    fn warp_modes_pass_xray_test() {
        use crate::backend::connector::sample_warp;
        use crate::test_support::{assert_command_ok, temp_config};
        for mode in [
            WarpMode::WarpOnly,
            WarpMode::GatewayFallback,
            WarpMode::WarpFallback,
            WarpMode::RegionDirectRestWarp,
        ] {
            let mut warp = sample_warp();
            warp.mode = mode;
            let mut config = json!({
                "log": { "loglevel": "warning" },
                "inbounds": [{
                    "tag": "socks", "listen": "127.0.0.1", "port": 10808,
                    "protocol": "socks", "settings": { "auth": "noauth", "udp": true }
                }],
                "outbounds": [{ "tag": "direct", "protocol": "freedom" }],
            });
            apply(&mut config, &warp_connector(warp), ConnectorSide::Outbound).unwrap();
            let (_d, path) = temp_config(&config.to_string());
            assert_command_ok("xray", &["run", "-test", "-config"], &path);
        }
        let mut config = json!({
            "log": { "loglevel": "warning" },
            "inbounds": [{
                "tag": "socks", "listen": "127.0.0.1", "port": 10808,
                "protocol": "socks", "settings": { "auth": "noauth", "udp": true }
            }],
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }],
        });
        apply(
            &mut config,
            &warp_connector(warp_existing()),
            ConnectorSide::Outbound,
        )
        .unwrap();
        let (_d, path) = temp_config(&config.to_string());
        assert_command_ok("xray", &["run", "-test", "-config"], &path);
    }

    #[test]
    fn vless_fingerprint_is_validated_and_preserved_on_reapply() {
        use crate::backend::connector::sample_vless;

        for fingerprint in [
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "random",
            "randomized",
            "360",
            "qq",
        ] {
            let inbound = sample_vless("127.0.0.1");
            let mut outbound = sample_vless("1.2.3.4");
            outbound.fingerprint = fingerprint.into();
            let connector = Connector::new("fp", inbound, outbound);
            let mut config = base();
            apply(&mut config, &connector, ConnectorSide::Outbound).unwrap();
            let once = config.clone();
            apply(&mut config, &connector, ConnectorSide::Outbound).unwrap();
            assert_eq!(config, once, "{fingerprint}");
            let rendered = config["outbounds"]
                .as_array()
                .unwrap()
                .iter()
                .find(|o| o["tag"] == "connector-fp-out")
                .unwrap();
            assert_eq!(
                rendered["streamSettings"]["realitySettings"]["fingerprint"],
                fingerprint
            );
        }

        for invalid in [
            "go", "Go", "GO", "golang", "none", "off", "raw", "", "unknown",
        ] {
            let inbound = sample_vless("127.0.0.1");
            let mut outbound = sample_vless("1.2.3.4");
            outbound.fingerprint = invalid.into();
            let connector = Connector::new("fp", inbound, outbound);
            let mut config = base();
            let before = config.clone();
            let err = apply(&mut config, &connector, ConnectorSide::Outbound).unwrap_err();
            assert!(
                err.to_string().contains("invalid fingerprint"),
                "{invalid}: {err}"
            );
            assert_eq!(config, before, "{invalid}");
        }
    }

    #[test]
    fn unknown_bound_is_unsupported() {
        #[derive(Debug)]
        struct Carrier;
        impl Bound for Carrier {
            fn kind(&self) -> &'static str {
                "pigeon"
            }
            fn validate(&self) -> Result<(), BackendError> {
                Ok(())
            }
            fn as_any(&self) -> &dyn std::any::Any {
                self
            }
        }
        let connector = Connector::new("p", Carrier, Socks5::new("1.2.3.4", 1));
        let mut config = base();
        let err = apply(&mut config, &connector, ConnectorSide::Inbound).unwrap_err();
        assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
        apply(&mut config, &connector, ConnectorSide::Outbound).unwrap();
    }
}
