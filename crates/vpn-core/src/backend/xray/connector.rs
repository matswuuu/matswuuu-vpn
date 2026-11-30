//! Turning connector [`Bound`]s into xray inbounds/outbounds.
//!
//! Everything added for connector `id` is tagged `connector-<id>-in` / `-out` (and the routing
//! rule `connector-<id>-loop`), so applying the connector again replaces it.

use serde_json::{json, Map, Value};

use crate::backend::connector::{
    Bound, Connector, ConnectorSide, LinuxInterface, Socks5, VlessKcp, VlessReality,
};
use crate::error::BackendError;

fn config_err(msg: impl Into<String>) -> BackendError {
    BackendError::Config(msg.into())
}

fn unsupported(bound: &dyn Bound, direction: &str) -> BackendError {
    BackendError::Unsupported(format!(
        "xray has no {} {direction} connector",
        bound.kind()
    ))
}

pub(crate) fn inbound_tag(id: &str) -> String {
    format!("connector-{id}-in")
}

pub(crate) fn outbound_tag(id: &str) -> String {
    format!("connector-{id}-out")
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

fn inbound(bound: &dyn Bound, tag: String) -> Result<Value, BackendError> {
    if let Some(socks) = bound.as_any().downcast_ref::<Socks5>() {
        let mut settings = json!({ "auth": "noauth", "udp": socks.udp });
        if let Some(auth) = &socks.auth {
            settings["auth"] = json!("password");
            settings["accounts"] = json!([{ "user": auth.user, "pass": auth.pass }]);
        }
        return Ok(json!({
            "tag": tag,
            "listen": socks.address.trim_start_matches('[').trim_end_matches(']'),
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
    if let Some(vless) = bound.as_any().downcast_ref::<VlessReality>() {
        return Ok(json!({
            "tag": tag,
            "listen": vless.address.trim_start_matches('[').trim_end_matches(']'),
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
            "listen": kcp.address.trim_start_matches('[').trim_end_matches(']'),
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

fn outbound(bound: &dyn Bound, tag: String) -> Result<Value, BackendError> {
    if let Some(socks) = bound.as_any().downcast_ref::<Socks5>() {
        let mut server = json!({
            "address": socks.address.trim_start_matches('[').trim_end_matches(']'),
            "port": socks.port,
        });
        if let Some(auth) = &socks.auth {
            server["users"] = json!([{ "user": auth.user, "pass": auth.pass }]);
        }
        return Ok(json!({
            "tag": tag,
            "protocol": "socks",
            "settings": { "servers": [server] },
        }));
    }
    if let Some(iface) = bound.as_any().downcast_ref::<LinuxInterface>() {
        return Ok(json!({
            "tag": tag,
            "protocol": "freedom",
            "streamSettings": { "sockopt": { "interface": iface.name } },
        }));
    }
    if let Some(vless) = bound.as_any().downcast_ref::<VlessReality>() {
        return Ok(json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": vless.address.trim_start_matches('[').trim_end_matches(']'),
                    "port": vless.port,
                    "users": [{ "id": vless.uuid, "encryption": "none" }],
                }],
            },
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
        return Ok(json!({
            "tag": tag,
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": kcp.address.trim_start_matches('[').trim_end_matches(']'),
                    "port": kcp.port,
                    "users": [{ "id": kcp.uuid, "encryption": kcp.encryption()? }],
                }],
            },
            "streamSettings": kcp_stream(kcp),
        }));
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

fn has_tag(v: &Value, key: &str, tag: &str) -> bool {
    v.get(key).and_then(Value::as_str) == Some(tag)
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
    let id = &connector.id;
    let (in_tag, out_tag, rule_tag) = (inbound_tag(id), outbound_tag(id), loop_rule_tag(id));
    let root = config
        .as_object_mut()
        .ok_or_else(|| config_err("xray config must be a JSON object"))?;

    // Drop what an earlier apply of this connector added.
    array_mut(root, "inbounds")?.retain(|i| !has_tag(i, "tag", &in_tag));
    array_mut(root, "outbounds")?.retain(|o| !has_tag(o, "tag", &out_tag));
    if let Some(rules) = root
        .get_mut("routing")
        .and_then(|r| r.get_mut("rules"))
        .and_then(Value::as_array_mut)
    {
        rules.retain(|r| !has_tag(r, "ruleTag", &rule_tag));
    }

    if side.has_inbound() {
        let inbound = inbound(connector.inbound.as_ref(), in_tag.clone())?;
        array_mut(root, "inbounds")?.push(inbound);
    }
    if side.has_outbound() {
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
            let routing = root
                .entry("routing")
                .or_insert_with(|| json!({}))
                .as_object_mut()
                .ok_or_else(|| config_err("config routing must be an object"))?;
            array_mut(routing, "rules")?.insert(
                0,
                json!({ "ruleTag": rule_tag, "inboundTag": [in_tag], "outboundTag": target }),
            );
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
                "settings": { "servers": [{
                    "address": "10.0.0.2", "port": 1080, "users": [{ "user": "u", "pass": "p" }]
                }] }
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
        assert_eq!(out["settings"]["vnext"][0]["address"], "203.0.113.20");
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
        let server = &out["settings"]["vnext"][0];
        assert_eq!(server["address"], "203.0.113.20");
        assert_eq!(
            server["users"][0]["encryption"],
            format!(
                "mlkem768x25519plus.native.0rtt.{}",
                crate::backend::keys::reality_public_key(private).unwrap()
            )
        );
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
