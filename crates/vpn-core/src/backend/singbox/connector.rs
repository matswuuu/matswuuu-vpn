//! Turning connector [`Bound`]s into sing-box inbounds/outbounds.
//!
//! Everything added for connector `id` is tagged `connector-<id>-in` / `-out`. sing-box rejects
//! unknown fields, so the routing rule added for both sides can't carry a tag of its own; it is
//! recognised as the rule whose `inbound` is exactly the connector's inbound.

use serde_json::{json, Map, Value};

use crate::backend::connector::{Bound, Connector, ConnectorSide, LinuxInterface, Socks5};
use crate::error::BackendError;

fn config_err(msg: impl Into<String>) -> BackendError {
    BackendError::Config(msg.into())
}

fn unsupported(bound: &dyn Bound, direction: &str) -> BackendError {
    BackendError::Unsupported(format!(
        "sing-box has no {} {direction} connector",
        bound.kind()
    ))
}

pub(crate) fn inbound_tag(id: &str) -> String {
    format!("connector-{id}-in")
}

pub(crate) fn outbound_tag(id: &str) -> String {
    format!("connector-{id}-out")
}

fn bare(address: &str) -> &str {
    address.trim_start_matches('[').trim_end_matches(']')
}

/// sing-box's socks inbound always accepts UDP ASSOCIATE, so `udp` only affects outbounds.
fn inbound(bound: &dyn Bound, tag: String) -> Result<Value, BackendError> {
    if let Some(socks) = bound.as_any().downcast_ref::<Socks5>() {
        let mut inbound = json!({
            "type": "socks",
            "tag": tag,
            "listen": bare(&socks.address),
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
    Err(unsupported(bound, "inbound"))
}

fn outbound(bound: &dyn Bound, tag: String) -> Result<Value, BackendError> {
    if let Some(socks) = bound.as_any().downcast_ref::<Socks5>() {
        let mut outbound = json!({
            "type": "socks",
            "tag": tag,
            "server": bare(&socks.address),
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

fn array_mut<'a>(
    obj: &'a mut Map<String, Value>,
    key: &str,
) -> Result<&'a mut Vec<Value>, BackendError> {
    obj.entry(key)
        .or_insert_with(|| json!([]))
        .as_array_mut()
        .ok_or_else(|| config_err(format!("config {key} must be an array")))
}

fn has_tag(v: &Value, tag: &str) -> bool {
    v.get("tag").and_then(Value::as_str) == Some(tag)
}

fn is_loop_rule(rule: &Value, in_tag: &str) -> bool {
    rule.get("inbound") == Some(&json!([in_tag]))
}

/// Edit `config` so this instance plays `side` of `connector`.
///
/// - Inbound: adds the inbound; its traffic follows the config's routing like any other.
/// - Outbound: adds the outbound as the first one, which makes it sing-box's default route
///   (so `route.final` must not be set), so traffic not matched by a rule goes through it.
/// - Both: as above, plus a routing rule sending the connector inbound's traffic to the
///   outbound that was the default before, so it doesn't loop back into the connector.
pub(crate) fn apply(
    config: &mut Value,
    connector: &Connector,
    side: ConnectorSide,
) -> Result<(), BackendError> {
    let id = &connector.id;
    let (in_tag, out_tag) = (inbound_tag(id), outbound_tag(id));
    let root = config
        .as_object_mut()
        .ok_or_else(|| config_err("sing-box config must be a JSON object"))?;

    // Drop what an earlier apply of this connector added.
    array_mut(root, "inbounds")?.retain(|i| !has_tag(i, &in_tag));
    array_mut(root, "outbounds")?.retain(|o| !has_tag(o, &out_tag));
    if let Some(rules) = root
        .get_mut("route")
        .and_then(|r| r.get_mut("rules"))
        .and_then(Value::as_array_mut)
    {
        rules.retain(|r| !is_loop_rule(r, &in_tag));
    }

    if side.has_inbound() {
        let inbound = inbound(connector.inbound.as_ref(), in_tag.clone())?;
        array_mut(root, "inbounds")?.push(inbound);
    }
    if side.has_outbound() {
        if let Some(fin) = root
            .get("route")
            .and_then(|r| r.get("final"))
            .and_then(Value::as_str)
        {
            return Err(config_err(format!(
                "route.final is {fin:?}, so the connector outbound would not be the default; \
                 remove route.final (the first outbound is then the default)"
            )));
        }
        let outbound = outbound(connector.outbound.as_ref(), out_tag)?;
        let outbounds = array_mut(root, "outbounds")?;
        let previous_default = outbounds
            .first()
            .map(|o| o.get("tag").and_then(Value::as_str).map(str::to_string));
        outbounds.insert(0, outbound);

        if side == ConnectorSide::Both {
            let target =
                match previous_default {
                    Some(Some(tag)) => tag,
                    Some(None) => {
                        return Err(config_err(
                            "the first outbound needs a tag to route the connector's inbound to it",
                        ))
                    }
                    None => return Err(config_err(
                        "connector with both sides needs another outbound for its inbound traffic",
                    )),
                };
            let route = root
                .entry("route")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| config_err("config route must be an object"))?;
            array_mut(route, "rules")?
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
}
