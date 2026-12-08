//! Turning connector [`Bound`]s into xray inbounds/outbounds.
//!
//! Everything added for connector `id` is tagged `connector-<id>-in` / `-out` (and the routing
//! rule `connector-<id>-loop`), so applying the connector again replaces it.

use serde_json::{json, Value};
use vpn_i18n::tr;

use crate::backend::connector::{
    default_outbound_tag, AwgTun, Bound, Connector, ConnectorSide, LinuxInterface, Socks5,
    VlessKcp, VlessReality,
};
use crate::backend::json::{array_mut, has_str, object_mut};
use crate::error::{config_err, BackendError};
use crate::ssh::bare_host;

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
        let mut server = json!({
            "address": bare_host(&socks.address),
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
                    "address": bare_host(&vless.address),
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
                    "address": bare_host(&kcp.address),
                    "port": kcp.port,
                    "users": [{ "id": kcp.uuid, "encryption": kcp.encryption()? }],
                }],
            },
            "streamSettings": kcp_stream(kcp),
        }));
    }
    Err(unsupported(bound, "outbound"))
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
