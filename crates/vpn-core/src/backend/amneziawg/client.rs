use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use vpn_i18n::tr;

use super::conf::{self, Conf, Section};
use super::settings::param_rank;
use crate::backend::uri::url_host;
use crate::backend::{ClientConfig, Protocol};
use crate::error::{config_err, BackendError};

/// Keeps NAT mappings on the way to the server open while the client is idle.
pub const PERSISTENT_KEEPALIVE: u16 = 25;

/// Everything a client needs to connect to an AmneziaWG server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmneziaWgClientConfig {
    pub name: String,
    /// The client's private key; the server only keeps the public one.
    pub private_key: String,
    /// The client's tunnel address, e.g. `10.8.0.2/32`.
    pub tunnel_address: String,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    /// AmneziaWG parameters, the same as the server's.
    pub obfuscation: BTreeMap<String, String>,
    pub server_public_key: String,
    pub preshared_key: String,
    pub allowed_ips: Vec<String>,
    /// Server address and port of the `Endpoint`.
    pub address: String,
    pub port: u16,
}

impl AmneziaWgClientConfig {
    /// The client's `.conf` file, which AmneziaWG apps import (as a file or QR code).
    pub fn conf(&self) -> String {
        let mut interface = Section::default();
        interface.push("PrivateKey", &self.private_key);
        interface.push("Address", &self.tunnel_address);
        if !self.dns.is_empty() {
            interface.push("DNS", self.dns.join(", "));
        }
        if let Some(mtu) = self.mtu {
            interface.push("MTU", mtu.to_string());
        }
        let mut params: Vec<(&String, &String)> = self.obfuscation.iter().collect();
        params.sort_by_key(|(k, _)| param_rank(k));
        for (key, value) in params {
            interface.push(key, value);
        }
        let mut peer = Section::default();
        peer.push("PublicKey", &self.server_public_key);
        peer.push("PresharedKey", &self.preshared_key);
        peer.push("AllowedIPs", self.allowed_ips.join(", "));
        peer.push(
            "Endpoint",
            format!("{}:{}", url_host(&self.address), self.port),
        );
        peer.push("PersistentKeepalive", PERSISTENT_KEEPALIVE.to_string());
        conf::render(
            &Conf {
                interface,
                peers: vec![peer],
            },
            "",
        )
    }

    /// The same client as a sing-box-extended `wireguard` endpoint tagged `tag`, with the
    /// AmneziaWG parameters in its `amnezia` object, so a sing-box entry connects to this
    /// server natively (as a split-routing exit). The shape follows the pinned
    /// sing-box-extended's `option.WireGuardEndpointOptions` / `WireGuardAmnezia`: `jc`,
    /// `jmin`, `jmax`, `s1`-`s4` are numbers, `h1`-`h4` and the 3.x timings are ranges
    /// (`"x"` or `"x-y"`), `i1`-`i5` and `header_protection_key` strings, `random_trailers`
    /// and `disable_cookies` booleans. A parameter it has no field for is an error, since
    /// leaving it out would make the handshake differ from the server's.
    pub fn singbox_endpoint(&self, tag: &str) -> Result<Value, BackendError> {
        let mut amnezia = Map::new();
        for (key, value) in &self.obfuscation {
            let (field, kind) = amnezia_field(key).ok_or_else(|| {
                BackendError::Unsupported(tr!(
                    "the AmneziaWG parameter {key} has no sing-box equivalent"
                ))
            })?;
            let value = value.trim();
            let bad = || {
                config_err(tr!(
                    "AmneziaWG parameter {key} = {value:?} is not valid for sing-box"
                ))
            };
            let rendered = match kind {
                ParamKind::Number => json!(value.parse::<u32>().map_err(|_| bad())?),
                ParamKind::Range => {
                    let ok = value
                        .split_once('-')
                        .map_or(value.parse::<u32>().is_ok(), |(a, b)| {
                            a.parse::<u32>().is_ok() && b.parse::<u32>().is_ok()
                        });
                    if !ok {
                        return Err(bad());
                    }
                    json!(value)
                }
                ParamKind::Text => json!(value),
                ParamKind::Bool => match value {
                    "1" | "true" => json!(true),
                    "0" | "false" => json!(false),
                    _ => return Err(bad()),
                },
            };
            amnezia.insert(field.to_string(), rendered);
        }
        let address: Vec<&str> = self
            .tunnel_address
            .split(',')
            .map(str::trim)
            .filter(|a| !a.is_empty())
            .collect();
        let mut peer = json!({
            "address": self.address,
            "port": self.port,
            "public_key": self.server_public_key,
            "allowed_ips": self.allowed_ips,
            "persistent_keepalive_interval": PERSISTENT_KEEPALIVE,
        });
        if !self.preshared_key.is_empty() {
            peer["pre_shared_key"] = json!(self.preshared_key);
        }
        let mut endpoint = json!({
            "type": "wireguard",
            "tag": tag,
            "address": address,
            "private_key": self.private_key,
            "peers": [peer],
        });
        if let Some(mtu) = self.mtu {
            endpoint["mtu"] = json!(mtu);
        }
        if !amnezia.is_empty() {
            endpoint["amnezia"] = Value::Object(amnezia);
        }
        Ok(endpoint)
    }
}

/// How sing-box-extended's `amnezia` object takes a parameter.
#[derive(Clone, Copy)]
enum ParamKind {
    Number,
    Range,
    Text,
    Bool,
}

/// The `amnezia` field for the `.conf` parameter `key` (matched like awg does, ignoring case).
fn amnezia_field(key: &str) -> Option<(&'static str, ParamKind)> {
    use ParamKind::{Bool, Number, Range, Text};
    const FIELDS: [(&str, &str, ParamKind); 25] = [
        ("Jc", "jc", Number),
        ("Jmin", "jmin", Number),
        ("Jmax", "jmax", Number),
        ("S1", "s1", Number),
        ("S2", "s2", Number),
        ("S3", "s3", Number),
        ("S4", "s4", Number),
        ("H1", "h1", Range),
        ("H2", "h2", Range),
        ("H3", "h3", Range),
        ("H4", "h4", Range),
        ("I1", "i1", Text),
        ("I2", "i2", Text),
        ("I3", "i3", Text),
        ("I4", "i4", Text),
        ("I5", "i5", Text),
        ("HeaderProtectionKey", "header_protection_key", Text),
        ("RandomTrailers", "random_trailers", Bool),
        ("DisableCookies", "disable_cookies", Bool),
        ("ContentPaddingAddition", "content_padding_addition", Range),
        ("RekeyAfterTime", "rekey_after_time", Range),
        ("RekeyTimeout", "rekey_timeout", Range),
        ("RejectAfterTime", "reject_after_time", Range),
        ("KeepaliveTimeout", "keepalive_timeout", Range),
        ("MaxHandshakeAttempts", "max_handshake_attempts", Range),
    ];
    FIELDS
        .iter()
        .find(|(conf, _, _)| conf.eq_ignore_ascii_case(key))
        .map(|(_, field, kind)| (*field, *kind))
}

impl ClientConfig for AmneziaWgClientConfig {
    fn name(&self) -> &str {
        &self.name
    }

    fn protocol(&self) -> Protocol {
        Protocol::AmneziaWg
    }

    /// The client `.conf` text (see [`AmneziaWgClientConfig::conf`]).
    fn share_string(&self) -> String {
        self.conf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conf_text() {
        let cfg = AmneziaWgClientConfig {
            name: "alice".into(),
            private_key: "cpriv=".into(),
            tunnel_address: "10.8.0.2/32".into(),
            dns: vec!["1.1.1.1".into(), "1.0.0.1".into()],
            mtu: Some(1280),
            obfuscation: [("H1", "5"), ("Jc", "4"), ("I1", "<b 0xc0>"), ("S1", "20")]
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .into(),
            server_public_key: "spub=".into(),
            preshared_key: "psk=".into(),
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            address: "2001:db8::1".into(),
            port: 51820,
        };
        assert_eq!(
            cfg.share_string(),
            "[Interface]
PrivateKey = cpriv=
Address = 10.8.0.2/32
DNS = 1.1.1.1, 1.0.0.1
MTU = 1280
Jc = 4
S1 = 20
H1 = 5
I1 = <b 0xc0>

[Peer]
PublicKey = spub=
PresharedKey = psk=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = [2001:db8::1]:51820
PersistentKeepalive = 25
"
        );
        assert_eq!(cfg.protocol(), Protocol::AmneziaWg);
    }

    fn exit_user(obfuscation: &[(&str, &str)]) -> AmneziaWgClientConfig {
        AmneziaWgClientConfig {
            name: "exit-entry".into(),
            private_key: "cpriv=".into(),
            tunnel_address: "10.8.0.2/32".into(),
            dns: vec!["1.1.1.1".into()],
            mtu: Some(1380),
            obfuscation: obfuscation
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            server_public_key: "spub=".into(),
            preshared_key: "psk=".into(),
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            address: "203.0.113.20".into(),
            port: 51820,
        }
    }

    #[test]
    fn singbox_endpoint() {
        let cfg = exit_user(&[
            ("Jc", "4"),
            ("Jmin", "40"),
            ("Jmax", "70"),
            ("S1", "12"),
            ("S2", "20"),
            ("S3", "12"),
            ("S4", "16"),
            ("H1", "100-200"),
            ("H2", "300"),
            ("I1", "<b 0xc0>"),
            ("HeaderProtectionKey", "hpk="),
            ("RandomTrailers", "1"),
            ("RekeyTimeout", "4-6"),
        ]);
        assert_eq!(
            cfg.singbox_endpoint("exit-b").unwrap(),
            json!({
                "type": "wireguard",
                "tag": "exit-b",
                "address": ["10.8.0.2/32"],
                "private_key": "cpriv=",
                "mtu": 1380,
                "peers": [{
                    "address": "203.0.113.20",
                    "port": 51820,
                    "public_key": "spub=",
                    "pre_shared_key": "psk=",
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                    "persistent_keepalive_interval": 25,
                }],
                "amnezia": {
                    "jc": 4, "jmin": 40, "jmax": 70,
                    "s1": 12, "s2": 20, "s3": 12, "s4": 16,
                    "h1": "100-200", "h2": "300",
                    "i1": "<b 0xc0>",
                    "header_protection_key": "hpk=",
                    "random_trailers": true,
                    "rekey_timeout": "4-6",
                },
            })
        );
        // Plain WireGuard: no `amnezia` object.
        let plain = exit_user(&[]).singbox_endpoint("exit-b").unwrap();
        assert!(plain.get("amnezia").is_none());
    }

    #[test]
    fn singbox_endpoint_rejects_what_it_cant_carry() {
        assert!(exit_user(&[("Itime", "60")]).singbox_endpoint("x").is_err());
        assert!(exit_user(&[("Jc", "many")]).singbox_endpoint("x").is_err());
        assert!(exit_user(&[("H1", "1-x")]).singbox_endpoint("x").is_err());
        assert!(exit_user(&[("RandomTrailers", "yes")])
            .singbox_endpoint("x")
            .is_err());
    }
}
