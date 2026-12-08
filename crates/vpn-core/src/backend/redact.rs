//! Server configs with their secrets hidden, to show to someone without handing out what lets
//! clients in or impersonates the server: user ids and passwords, private and preshared keys,
//! REALITY short ids, TLS keys, API tokens.

use serde_json::Value;

use crate::error::{config_err, BackendError};

/// What a hidden secret reads as.
pub const HIDDEN: &str = "<hidden>";

/// Whether a JSON key or `Key = Value` entry named `name` holds a secret, in xray (`id`,
/// `privateKey`, `shortIds`), sing-box (`uuid`, `private_key`, `short_id`) or AmneziaWG
/// (`PrivateKey`, `PresharedKey`) spelling.
fn is_secret(name: &str) -> bool {
    let n: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    matches!(
        n.as_str(),
        // xray user ids; sing-box user ids
        "id" | "uuid"
            // inline TLS keys (`key_path`/`keyFile` are paths and stay)
            | "key"
            // REALITY short ids
            | "shortid" | "shortids"
            // xray ECH server keys
            | "echserverkeys"
            // VLESS post-quantum decryption (its private key)
            | "decryption"
            // hysteria (v1)
            | "authstr"
            | "psk" // mKCP's `seed`, REALITY's `mldsa65Seed`
    ) || [
        "password",
        "secret",
        "token",
        "privatekey",
        "presharedkey",
        "seed",
    ]
    .iter()
    .any(|s| n.contains(s))
}

/// Replace every non-empty string under `value` with [`HIDDEN`], keeping the shape: an empty
/// short id (which lets clients send none) stays visible, as does `"none"`.
fn hide(value: &mut Value) {
    match value {
        Value::String(s) if !s.is_empty() && s != "none" => *s = HIDDEN.to_string(),
        Value::Number(_) => *value = Value::String(HIDDEN.to_string()),
        Value::Array(items) => items.iter_mut().for_each(hide),
        Value::Object(map) => map.values_mut().for_each(hide),
        _ => {}
    }
}

/// `config` (xray or sing-box JSON) with the secrets hidden.
pub fn json(mut config: Value) -> Value {
    fn walk(value: &mut Value) {
        match value {
            Value::Object(map) => {
                for (k, v) in map.iter_mut() {
                    if is_secret(k) {
                        hide(v);
                    } else {
                        walk(v);
                    }
                }
            }
            Value::Array(items) => items.iter_mut().for_each(walk),
            _ => {}
        }
    }
    walk(&mut config);
    config
}

/// [`json`], pretty-printed as the backends write their configs.
pub(crate) fn json_text(config: Value) -> Result<String, BackendError> {
    serde_json::to_string_pretty(&json(config)).map_err(|e| config_err(e.to_string()))
}

/// An AmneziaWG (wg-quick) config text with the secret entries' values hidden; everything
/// else, comments included, stays as it is.
pub fn conf(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let trimmed = line.trim_start();
        let secret = !trimmed.starts_with('#')
            && trimmed
                .split_once('=')
                .is_some_and(|(k, v)| is_secret(k.trim()) && !v.trim().is_empty());
        match line.split_once('=') {
            Some((key, _)) if secret => {
                out.push_str(key.trim_end());
                out.push_str(" = ");
                out.push_str(HIDDEN);
            }
            _ => out.push_str(line),
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn hides_xray_secrets() {
        let config = json!({
            "inbounds": [{
                "tag": "main",
                "port": 443,
                "protocol": "vless",
                "settings": {
                    "clients": [{"id": "b831381d-6324-4d53-ad4f-8cda48b30811", "email": "alice", "flow": "xtls-rprx-vision"}],
                    "decryption": "none"
                },
                "streamSettings": {
                    "security": "reality",
                    "realitySettings": {
                        "target": "www.microsoft.com:443",
                        "serverNames": ["www.microsoft.com"],
                        "privateKey": "kDn3oY0JdIjYsvVxsO0YbN3wD1ECqhGsE0ysR3XYJ2A",
                        "shortIds": ["", "6ba85179e30d4fc2"]
                    },
                    "tlsSettings": {"certificates": [{"certificateFile": "/c.pem", "keyFile": "/k.pem", "key": ["-----BEGIN", "x"]}]}
                }
            }, {
                "protocol": "trojan",
                "settings": {"clients": [{"password": "hunter2", "email": "bob"}]}
            }],
            "outbounds": [{"protocol": "wireguard", "settings": {"secretKey": "abc", "peers": [{"publicKey": "pub", "preSharedKey": "psk"}]}}]
        });
        let shown = json(config);
        let main = &shown["inbounds"][0];
        assert_eq!(main["settings"]["clients"][0]["id"], HIDDEN);
        assert_eq!(main["settings"]["clients"][0]["email"], "alice");
        assert_eq!(main["settings"]["decryption"], "none");
        let reality = &main["streamSettings"]["realitySettings"];
        assert_eq!(reality["privateKey"], HIDDEN);
        assert_eq!(reality["shortIds"], json!(["", HIDDEN]));
        assert_eq!(reality["target"], "www.microsoft.com:443");
        let cert = &main["streamSettings"]["tlsSettings"]["certificates"][0];
        assert_eq!(cert["keyFile"], "/k.pem");
        assert_eq!(cert["key"], json!([HIDDEN, HIDDEN]));
        assert_eq!(main["port"], 443);
        assert_eq!(
            shown["inbounds"][1]["settings"]["clients"][0]["password"],
            HIDDEN
        );
        let wg = &shown["outbounds"][0]["settings"];
        assert_eq!(wg["secretKey"], HIDDEN);
        assert_eq!(wg["peers"][0]["publicKey"], "pub");
        assert_eq!(wg["peers"][0]["preSharedKey"], HIDDEN);
    }

    #[test]
    fn hides_sing_box_secrets() {
        let config = json!({
            "inbounds": [{
                "type": "vless",
                "listen_port": 443,
                "users": [{"name": "alice", "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"}],
                "tls": {
                    "server_name": "www.microsoft.com",
                    "key_path": "/k.pem",
                    "reality": {"private_key": "kDn3", "short_id": ["6ba8"], "handshake": {"server": "www.microsoft.com"}}
                }
            }, {
                "type": "shadowsocks",
                "method": "2022-blake3-aes-128-gcm",
                "password": "c2VydmVy",
                "users": [{"name": "bob", "password": "dXNlcg=="}]
            }, {
                "type": "hysteria2",
                "obfs": {"type": "salamander", "password": "obfs"},
                "users": [{"name": "carol", "password": "pw"}]
            }],
            "experimental": {"clash_api": {"secret": "s"}},
            "certificate_provider": {"dns01_challenge": {"api_token": "t", "access_key_secret": "x"}}
        });
        let shown = json(config);
        let vless = &shown["inbounds"][0];
        assert_eq!(vless["users"][0]["uuid"], HIDDEN);
        assert_eq!(vless["users"][0]["name"], "alice");
        assert_eq!(vless["tls"]["key_path"], "/k.pem");
        assert_eq!(vless["tls"]["reality"]["private_key"], HIDDEN);
        assert_eq!(vless["tls"]["reality"]["short_id"], json!([HIDDEN]));
        assert_eq!(
            vless["tls"]["reality"]["handshake"]["server"],
            "www.microsoft.com"
        );
        let ss = &shown["inbounds"][1];
        assert_eq!(ss["password"], HIDDEN);
        assert_eq!(ss["users"][0]["password"], HIDDEN);
        assert_eq!(ss["method"], "2022-blake3-aes-128-gcm");
        assert_eq!(shown["inbounds"][2]["obfs"]["password"], HIDDEN);
        assert_eq!(shown["inbounds"][2]["obfs"]["type"], "salamander");
        assert_eq!(shown["experimental"]["clash_api"]["secret"], HIDDEN);
        let acme = &shown["certificate_provider"]["dns01_challenge"];
        assert_eq!(acme["api_token"], HIDDEN);
        assert_eq!(acme["access_key_secret"], HIDDEN);
    }

    #[test]
    fn hides_warp_secrets() {
        let config = json!({
            "outbounds": [{
                "protocol": "wireguard",
                "settings": {
                    "secretKey": "priv",
                    "reserved": [0, 0, 0],
                    "peers": [{ "publicKey": "pub", "preSharedKey": "psk" }]
                }
            }],
            "endpoints": [{
                "type": "wireguard",
                "private_key": "priv2",
                "peers": [{ "public_key": "pub2", "pre_shared_key": "psk2" }]
            }]
        });
        let shown = json(config);
        let xray = &shown["outbounds"][0]["settings"];
        assert_eq!(xray["secretKey"], HIDDEN);
        assert_eq!(xray["reserved"], json!([0, 0, 0]));
        assert_eq!(xray["peers"][0]["preSharedKey"], HIDDEN);
        assert_eq!(xray["peers"][0]["publicKey"], "pub");
        let singbox = &shown["endpoints"][0];
        assert_eq!(singbox["private_key"], HIDDEN);
        assert_eq!(singbox["peers"][0]["pre_shared_key"], HIDDEN);
        assert_eq!(singbox["peers"][0]["public_key"], "pub2");
    }

    #[test]
    fn hides_amneziawg_keys() {
        let text = "# Managed by matswuuu-vpn\n[Interface]\n# ClientDNS = 1.1.1.1\nPrivateKey = abc=\nAddress = 10.8.0.1/24\nListenPort = 51820\nJc = 4\n\n[Peer]\n# Name = alice\nPublicKey = pub=\npresharedkey=psk= # note\nAllowedIPs = 10.8.0.2/32\n";
        assert_eq!(
            conf(text),
            "# Managed by matswuuu-vpn\n[Interface]\n# ClientDNS = 1.1.1.1\nPrivateKey = <hidden>\nAddress = 10.8.0.1/24\nListenPort = 51820\nJc = 4\n\n[Peer]\n# Name = alice\nPublicKey = pub=\npresharedkey = <hidden>\nAllowedIPs = 10.8.0.2/32\n"
        );
    }
}
