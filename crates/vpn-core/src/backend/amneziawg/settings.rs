use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};

use super::conf::{Conf, Section};
use crate::backend::template::resolve_placeholder;
use crate::backend::{default_true, keys, validate_host, MIN_MTU};
use crate::error::{config_err, BackendError};

pub const DEFAULT_LISTEN_PORT: u16 = 51820;
/// Server's tunnel address; clients get the free addresses of its subnet.
pub const DEFAULT_ADDRESS: &str = "10.8.0.1/24";
const DEFAULT_DNS: [&str; 2] = ["1.1.1.1", "1.0.0.1"];
/// What a client routes through the tunnel unless `add_user` says otherwise.
pub const DEFAULT_ALLOWED_IPS: [&str; 2] = ["0.0.0.0/0", "::/0"];

/// `[Interface]` keys of WireGuard / wg-quick itself; every other key is an AmneziaWG
/// obfuscation parameter, which the client config must repeat.
const STANDARD_KEYS: [&str; 12] = [
    "PrivateKey",
    "ListenPort",
    "FwMark",
    "Address",
    "DNS",
    "MTU",
    "Table",
    "PreUp",
    "PostUp",
    "PreDown",
    "PostDown",
    "SaveConfig",
];

/// Order obfuscation parameters are written in; others follow alphabetically.
const PARAM_ORDER: [&str; 16] = [
    "Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4", "I1", "I2", "I3", "I4",
    "I5",
];

/// Metadata comment in `[Interface]` with the DNS servers handed to clients.
pub(crate) const META_CLIENT_DNS: &str = "ClientDNS";

pub(crate) fn is_standard_key(key: &str) -> bool {
    STANDARD_KEYS.iter().any(|k| k.eq_ignore_ascii_case(key))
}

/// Sort key putting obfuscation parameters in [`PARAM_ORDER`].
pub(crate) fn param_rank(key: &str) -> (usize, String) {
    let rank = PARAM_ORDER
        .iter()
        .position(|k| k.eq_ignore_ascii_case(key))
        .unwrap_or(PARAM_ORDER.len());
    (rank, key.to_string())
}

/// The obfuscation parameters of an `[Interface]`, in file order.
pub(crate) fn obfuscation_of(interface: &Section) -> Vec<(String, String)> {
    interface
        .entries
        .iter()
        .filter(|(k, _)| !is_standard_key(k))
        .cloned()
        .collect()
}

/// `a.b.c.d/len` or `a:b::c/len`.
pub(crate) fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let (ip, len) = s.trim().split_once('/')?;
    let ip: IpAddr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    (len <= max).then_some((ip, len))
}

/// Broadcast address of the IPv4 network `net`/`len`.
pub(crate) fn broadcast(net: Ipv4Addr, len: u8) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(net) | (u32::MAX >> len))
}

/// IPv4 network of a `Address` value (`10.8.0.1/24` -> `10.8.0.0/24`), with the host address.
pub(crate) fn ipv4_net(s: &str) -> Option<(Ipv4Addr, Ipv4Addr, u8)> {
    match parse_cidr(s)? {
        (IpAddr::V4(host), len) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            Some((host, Ipv4Addr::from(u32::from(host) & mask), len))
        }
        _ => None,
    }
}

fn validate_ips(what: &str, ips: &[String]) -> Result<(), BackendError> {
    match ips.iter().find(|ip| ip.trim().parse::<IpAddr>().is_err()) {
        Some(bad) => Err(config_err(format!("{what}: {bad:?} is not an IP address"))),
        None => Ok(()),
    }
}

/// A config value written after `Key = `: no line breaks, and no `#` (wg-quick drops the rest
/// of the line after one).
fn validate_value(key: &str, value: &str) -> Result<(), BackendError> {
    if value.is_empty() || value.chars().any(|c| c.is_control() || c == '#') {
        return Err(config_err(format!(
            "invalid value for {key}: {value:?} (must be non-empty, one line, without '#')"
        )));
    }
    Ok(())
}

/// An obfuscation parameter as written in the settings: a number or a string (ranges such as
/// `"100000-200000"`, CPS packets such as `"<b 0xc000><r 16>"`, or a placeholder).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ParamValue {
    Number(u64),
    Text(String),
}

impl fmt::Display for ParamValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(n) => write!(f, "{n}"),
            Self::Text(s) => f.write_str(s),
        }
    }
}

fn default_listen_port() -> u16 {
    DEFAULT_LISTEN_PORT
}
fn default_address() -> String {
    DEFAULT_ADDRESS.into()
}
fn default_dns() -> Vec<String> {
    DEFAULT_DNS.map(String::from).to_vec()
}
/// Server settings for `AmneziaWgBackend::install`. Everything has a default, so `{}` installs
/// a working server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmneziaWgServerSettings {
    /// UDP port the server listens on.
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    /// Server's IPv4 tunnel address with the clients' subnet, e.g. `10.8.0.1/24`.
    #[serde(default = "default_address")]
    pub address: String,
    /// Server's private key (base64). When unset, the current config's key is kept, or a new
    /// one is generated.
    #[serde(default)]
    pub private_key: Option<String>,
    /// MTU of the server and client interfaces; awg-quick picks one when unset.
    #[serde(default)]
    pub mtu: Option<u16>,
    /// DNS servers put into client configs.
    #[serde(default = "default_dns")]
    pub dns: Vec<String>,
    /// Masquerade client traffic out of the server (and turn on IPv4 forwarding) while the
    /// interface is up, so clients reach the internet.
    #[serde(default = "default_true")]
    pub nat: bool,
    /// AmneziaWG parameters (`Jc`, `Jmin`, `Jmax`, `S1`-`S4`, `H1`-`H4`, `I1`-`I5`, and those
    /// of newer versions), written to the server and every client config as they are; string
    /// values may be placeholders, which keep the value they had on reinstall. When unset, the
    /// current config's parameters are kept, or random `Jc`/`Jmin`/`Jmax`/`S1`/`S2`/`H1`-`H4`
    /// (understood by every AmneziaWG version) are generated.
    #[serde(default)]
    pub obfuscation: Option<BTreeMap<String, ParamValue>>,
}

impl Default for AmneziaWgServerSettings {
    fn default() -> Self {
        Self {
            listen_port: DEFAULT_LISTEN_PORT,
            address: default_address(),
            private_key: None,
            mtu: None,
            dns: default_dns(),
            nat: true,
            obfuscation: None,
        }
    }
}

impl AmneziaWgServerSettings {
    pub fn from_json(bytes: &[u8]) -> Result<Self, BackendError> {
        serde_json::from_slice(bytes).map_err(|e| config_err(format!("amneziawg settings: {e}")))
    }

    pub fn validate(&self) -> Result<(), BackendError> {
        if self.listen_port == 0 {
            return Err(config_err("listen_port must be non-zero"));
        }
        let (host, net, len) = ipv4_net(&self.address).ok_or_else(|| {
            config_err(format!(
                "address {:?} must be an IPv4 address with prefix length, e.g. {DEFAULT_ADDRESS}",
                self.address
            ))
        })?;
        if !(8..=30).contains(&len) {
            return Err(config_err("address prefix length must be 8-30"));
        }
        if host == net || host == broadcast(net, len) {
            return Err(config_err(format!(
                "address {:?} is not a host address of its subnet",
                self.address
            )));
        }
        if let Some(key) = &self.private_key {
            if keys::wg_key_bytes(key).is_none() {
                return Err(config_err("private_key must be a 32-byte base64 key"));
            }
        }
        if self.mtu.is_some_and(|mtu| mtu < MIN_MTU) {
            return Err(config_err(format!("mtu must be at least {MIN_MTU}")));
        }
        validate_ips("dns", &self.dns)?;
        for (key, value) in self.obfuscation.iter().flatten() {
            if !key.chars().all(|c| c.is_ascii_alphanumeric())
                || !key.starts_with(|c: char| c.is_ascii_alphabetic())
            {
                return Err(config_err(format!("invalid obfuscation parameter {key:?}")));
            }
            if is_standard_key(key) {
                return Err(config_err(format!("{key} is not an obfuscation parameter")));
            }
            if let ParamValue::Text(text) = value {
                validate_value(key, text)?;
                // Rejects unknown placeholders.
                if text.starts_with("{{") {
                    resolve_placeholder(text)?;
                }
            }
        }
        let mut lower: Vec<String> = self
            .obfuscation
            .iter()
            .flatten()
            .map(|(k, _)| k.to_ascii_lowercase())
            .collect();
        lower.sort();
        if let Some(dup) = lower.windows(2).find(|w| w[0] == w[1]) {
            return Err(config_err(format!(
                "obfuscation parameter {:?} is given twice",
                dup[0]
            )));
        }
        Ok(())
    }

    fn obfuscation(
        &self,
        previous: Option<&Section>,
    ) -> Result<Vec<(String, String)>, BackendError> {
        let mut params = match &self.obfuscation {
            None => match previous.map(obfuscation_of).filter(|p| !p.is_empty()) {
                Some(kept) => kept,
                None => random_obfuscation()?,
            },
            Some(map) => map
                .iter()
                .map(|(key, value)| {
                    let value = match value {
                        ParamValue::Text(text) if text.starts_with("{{") => {
                            match previous.and_then(|p| p.get(key)) {
                                Some(old) if !old.starts_with("{{") => old.to_string(),
                                _ => resolve_placeholder(text)?,
                            }
                        }
                        other => other.to_string(),
                    };
                    Ok((key.clone(), value))
                })
                .collect::<Result<_, BackendError>>()?,
        };
        params.sort_by_key(|(k, _)| param_rank(k));
        Ok(params)
    }

    /// The server config: the settings applied over `previous`, whose peers are kept (and whose
    /// private key and obfuscation parameters are reused unless the settings set them).
    pub(crate) fn resolve(&self, previous: Option<&Conf>) -> Result<Conf, BackendError> {
        let old = previous.map(|p| &p.interface);
        let private_key = match (&self.private_key, old.and_then(|o| o.get("PrivateKey"))) {
            (Some(key), _) => key.trim().to_string(),
            (None, Some(key)) if keys::wg_key_bytes(key).is_some() => key.to_string(),
            (None, _) => keys::generate_wg_private_key()?,
        };
        let mut interface = Section::default();
        if !self.dns.is_empty() {
            interface.push_meta(META_CLIENT_DNS, self.dns.join(", "));
        }
        interface.push("PrivateKey", private_key);
        interface.push("Address", self.address.trim());
        interface.push("ListenPort", self.listen_port.to_string());
        if let Some(mtu) = self.mtu {
            interface.push("MTU", mtu.to_string());
        }
        for (key, value) in self.obfuscation(old)? {
            interface.push(&key, value);
        }
        if self.nat {
            let (_, net, len) = ipv4_net(&self.address)
                .ok_or_else(|| config_err(format!("invalid address {:?}", self.address)))?;
            let rules = |op: &str| {
                format!(
                    "iptables -t nat -{op} POSTROUTING -s {net}/{len} ! -o %i -j MASQUERADE; \
                     iptables -{op} FORWARD -i %i -j ACCEPT; iptables -{op} FORWARD -o %i -j ACCEPT"
                )
            };
            interface.push(
                "PostUp",
                format!("sysctl -qw net.ipv4.ip_forward=1; {}", rules("I")),
            );
            interface.push("PostDown", rules("D"));
        }
        Ok(Conf {
            interface,
            peers: previous.map(|p| p.peers.clone()).unwrap_or_default(),
        })
    }
}

fn random_in(lo: u32, hi: u32) -> Result<u32, BackendError> {
    let n = u32::from_le_bytes(keys::random_bytes::<4>()?);
    Ok(lo + n % (hi - lo + 1))
}

/// AmneziaWG 1.0 parameters in the ranges the AmneziaWG docs recommend: `Jc` 4-12, `Jmin` 8,
/// `Jmax` 80, `S1`/`S2` 15-150 with `S1 + 56 != S2`, and distinct `H1`-`H4` in 5-2^31-1.
pub(crate) fn random_obfuscation() -> Result<Vec<(String, String)>, BackendError> {
    let s1 = random_in(15, 150)?;
    let s2 = loop {
        let s2 = random_in(15, 150)?;
        if s1 + 56 != s2 {
            break s2;
        }
    };
    let mut headers: Vec<u32> = Vec::with_capacity(4);
    while headers.len() < 4 {
        let h = random_in(5, i32::MAX as u32)?;
        if !headers.contains(&h) {
            headers.push(h);
        }
    }
    let mut params = vec![
        ("Jc".to_string(), random_in(4, 12)?.to_string()),
        ("Jmin".to_string(), "8".to_string()),
        ("Jmax".to_string(), "80".to_string()),
        ("S1".to_string(), s1.to_string()),
        ("S2".to_string(), s2.to_string()),
    ];
    for (i, h) in headers.into_iter().enumerate() {
        params.push((format!("H{}", i + 1), h.to_string()));
    }
    Ok(params)
}

/// Per-user options for `AmneziaWgBackend::add_user`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AmneziaWgClientOptions {
    /// Server address in the client's `Endpoint`; defaults to the backend's server host.
    pub address: Option<String>,
    /// Port in the client's `Endpoint`; defaults to the server's listen port.
    pub port: Option<u16>,
    /// What the client routes through the tunnel; defaults to everything
    /// (`0.0.0.0/0, ::/0`).
    pub allowed_ips: Option<Vec<String>>,
    /// DNS servers for the client; defaults to the server settings' `dns`.
    pub dns: Option<Vec<String>>,
}

impl AmneziaWgClientOptions {
    pub fn validate(&self) -> Result<(), BackendError> {
        if let Some(address) = &self.address {
            validate_host(address)?;
        }
        if self.port == Some(0) {
            return Err(config_err("client port must be non-zero"));
        }
        if let Some(ips) = &self.allowed_ips {
            if ips.is_empty() {
                return Err(config_err("allowed_ips must not be empty"));
            }
            if let Some(bad) = ips.iter().find(|ip| parse_cidr(ip).is_none()) {
                return Err(config_err(format!(
                    "allowed_ips: {bad:?} is not an address with prefix length"
                )));
            }
        }
        if let Some(dns) = &self.dns {
            validate_ips("dns", dns)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn settings(v: serde_json::Value) -> AmneziaWgServerSettings {
        AmneziaWgServerSettings::from_json(v.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn defaults_from_empty_object() {
        let s = settings(json!({}));
        assert_eq!(s, AmneziaWgServerSettings::default());
        s.validate().unwrap();
        assert!(AmneziaWgServerSettings::from_json(b"{\"port\": 1}").is_err());
    }

    #[test]
    fn validate_rejects_bad_values() {
        for bad in [
            json!({ "listen_port": 0 }),
            json!({ "address": "10.8.0.1" }),
            json!({ "address": "10.8.0.0/24" }),
            json!({ "address": "10.8.0.255/24" }),
            json!({ "address": "10.8.0.1/31" }),
            json!({ "address": "fd00::1/64" }),
            json!({ "private_key": "short" }),
            json!({ "mtu": 100 }),
            json!({ "dns": ["dns.google"] }),
            json!({ "obfuscation": { "PostUp": "rm -rf /" } }),
            json!({ "obfuscation": { "Jc": "1\nPostUp = x" } }),
            json!({ "obfuscation": { "I1": "<b 0x01> # x" } }),
            json!({ "obfuscation": { "J c": 1 } }),
            json!({ "obfuscation": { "Jc": 1, "jc": 2 } }),
            json!({ "obfuscation": { "S3": "{{RANDOM_NOPE}}" } }),
        ] {
            assert!(settings(bad.clone()).validate().is_err(), "{bad}");
        }
    }

    #[test]
    fn random_obfuscation_follows_constraints() {
        for _ in 0..50 {
            let params: BTreeMap<String, u32> = random_obfuscation()
                .unwrap()
                .into_iter()
                .map(|(k, v)| (k, v.parse().unwrap()))
                .collect();
            assert!((4..=12).contains(&params["Jc"]));
            assert!(params["Jmin"] < params["Jmax"]);
            assert!((15..=150).contains(&params["S1"]));
            assert_ne!(params["S1"] + 56, params["S2"]);
            let mut h: Vec<u32> = (1..=4).map(|i| params[&format!("H{i}")]).collect();
            assert!(h.iter().all(|h| *h >= 5 && *h <= i32::MAX as u32));
            h.dedup();
            assert_eq!(h.len(), 4);
        }
    }

    #[test]
    fn resolve_builds_interface_and_keeps_previous_values() {
        let s = settings(json!({
            "listen_port": 443,
            "address": "10.9.0.1/16",
            "mtu": 1280,
            "obfuscation": { "I1": "<b 0xc000>", "Jc": 5, "S3": "{{RANDOM_HEX}}" }
        }));
        s.validate().unwrap();
        let first = s.resolve(None).unwrap();
        let i = &first.interface;
        assert_eq!(i.meta(META_CLIENT_DNS), Some("1.1.1.1, 1.0.0.1"));
        assert_eq!(i.get("ListenPort"), Some("443"));
        assert_eq!(i.get("MTU"), Some("1280"));
        assert!(keys::wg_key_bytes(i.get("PrivateKey").unwrap()).is_some());
        let keys: Vec<String> = obfuscation_of(i).into_iter().map(|(k, _)| k).collect();
        assert_eq!(keys, ["Jc", "S3", "I1"]);
        assert_eq!(i.get("S3").unwrap().len(), 16);
        assert!(i
            .get("PostUp")
            .unwrap()
            .contains("-s 10.9.0.0/16 ! -o %i -j MASQUERADE"));

        let mut previous = first.clone();
        previous.peers.push(Section::default());
        let second = s.resolve(Some(&previous)).unwrap();
        assert_eq!(second.interface, first.interface);
        assert_eq!(second.peers.len(), 1);

        // Unset obfuscation keeps the previous parameters; nat off drops the rules.
        let plain = settings(json!({ "nat": false }));
        let third = plain.resolve(Some(&previous)).unwrap();
        assert_eq!(
            obfuscation_of(&third.interface),
            obfuscation_of(&first.interface)
        );
        assert_eq!(third.interface.get("PrivateKey"), i.get("PrivateKey"));
        assert_eq!(third.interface.get("PostUp"), None);
        // Without a previous config, it generates the defaults.
        assert_eq!(
            obfuscation_of(&plain.resolve(None).unwrap().interface).len(),
            9
        );
    }

    #[test]
    fn client_options_validate() {
        AmneziaWgClientOptions::default().validate().unwrap();
        let ok = AmneziaWgClientOptions {
            allowed_ips: Some(vec!["10.0.0.0/8".into(), "fd00::/8".into()]),
            dns: Some(vec!["9.9.9.9".into()]),
            ..Default::default()
        };
        ok.validate().unwrap();
        for bad in [
            AmneziaWgClientOptions {
                port: Some(0),
                ..Default::default()
            },
            AmneziaWgClientOptions {
                allowed_ips: Some(vec!["10.0.0.0".into()]),
                ..Default::default()
            },
            AmneziaWgClientOptions {
                allowed_ips: Some(vec![]),
                ..Default::default()
            },
            AmneziaWgClientOptions {
                address: Some("bad host".into()),
                ..Default::default()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }
    }
}
