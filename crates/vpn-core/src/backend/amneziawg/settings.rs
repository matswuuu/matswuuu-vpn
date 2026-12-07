use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use vpn_i18n::tr;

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
const PARAM_ORDER: [&str; 25] = [
    "Jc",
    "Jmin",
    "Jmax",
    "S1",
    "S2",
    "S3",
    "S4",
    "H1",
    "H2",
    "H3",
    "H4",
    "I1",
    "I2",
    "I3",
    "I4",
    "I5",
    HEADER_PROTECTION_KEY,
    "RandomTrailers",
    "DisableCookies",
    "ContentPaddingAddition",
    "RekeyAfterTime",
    "RekeyTimeout",
    "RejectAfterTime",
    "KeepaliveTimeout",
    "MaxHandshakeAttempts",
];

/// AmneziaWG 3.x key shared by server and clients for header protection (`awg genkey`).
const HEADER_PROTECTION_KEY: &str = "HeaderProtectionKey";
/// Header protection uses `S1`-`S4` padding as its nonce, so each must be at least this.
const HEADER_PROTECTION_MIN_PADDING: u32 = 12;
/// Plain numbers: junk packets and message paddings.
const NUMBER_KEYS: [&str; 7] = ["Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4"];
const PADDING_KEYS: [&str; 4] = ["S1", "S2", "S3", "S4"];
/// Message header ranges (`x` or `x-y`, 32-bit); they must not overlap.
const HEADER_KEYS: [&str; 4] = ["H1", "H2", "H3", "H4"];
/// AmneziaWG 3.x content padding and timings: 16-bit ranges (`x` or `x-y`). awg reads them
/// into 16 bits, silently truncating larger values.
const U16_RANGE_KEYS: [&str; 6] = [
    "ContentPaddingAddition",
    "RekeyAfterTime",
    "RekeyTimeout",
    "RejectAfterTime",
    "KeepaliveTimeout",
    "MaxHandshakeAttempts",
];
/// AmneziaWG 3.1 switches, written as `1` / `0`.
const BOOL_KEYS: [&str; 2] = ["RandomTrailers", "DisableCookies"];

/// Metadata comment in `[Interface]` with the DNS servers handed to clients.
pub(crate) const META_CLIENT_DNS: &str = "ClientDNS";
/// Metadata comment in `[Interface]` with the [`AwgVersion`] the parameters were generated for.
pub(crate) const META_AWG_VERSION: &str = "AwgVersion";

fn is_one_of(key: &str, keys: &[&str]) -> bool {
    keys.iter().any(|k| k.eq_ignore_ascii_case(key))
}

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
        Some(bad) => Err(config_err(tr!("{what}: {bad:?} is not an IP address"))),
        None => Ok(()),
    }
}

/// A config value written after `Key = `: no line breaks, and no `#` (wg-quick drops the rest
/// of the line after one).
fn validate_value(key: &str, value: &str) -> Result<(), BackendError> {
    if value.is_empty() || value.chars().any(|c| c.is_control() || c == '#') {
        return Err(config_err(tr!(
            "invalid value for {key}: {value:?} (must be non-empty, one line, without '#')"
        )));
    }
    Ok(())
}

/// `x` or `x-y` with `x <= y`, as awg reads `H1`-`H4` and the 3.x ranges.
fn parse_range(value: &str) -> Option<(u32, u32)> {
    let (lo, hi) = value.split_once('-').unwrap_or((value, value));
    let (lo, hi) = (lo.parse::<u32>().ok()?, hi.parse::<u32>().ok()?);
    (lo <= hi).then_some((lo, hi))
}

/// Checks the format of a known obfuscation parameter's (resolved) value; others pass.
fn check_param(key: &str, value: &str) -> Result<(), BackendError> {
    let ok = if is_one_of(key, &NUMBER_KEYS) {
        value.parse::<u32>().is_ok()
    } else if is_one_of(key, &HEADER_KEYS) {
        parse_range(value).is_some()
    } else if is_one_of(key, &U16_RANGE_KEYS) {
        parse_range(value).is_some_and(|(_, hi)| hi <= u32::from(u16::MAX))
    } else if is_one_of(key, &BOOL_KEYS) {
        matches!(value, "0" | "1")
    } else if key.eq_ignore_ascii_case(HEADER_PROTECTION_KEY) {
        keys::wg_key_bytes(value).is_some()
    } else {
        true
    };
    if ok {
        return Ok(());
    }
    let expected = if is_one_of(key, &NUMBER_KEYS) {
        tr!("a number (0-4294967295)")
    } else if is_one_of(key, &HEADER_KEYS) {
        tr!("a number or a range x-y (0-4294967295)")
    } else if is_one_of(key, &U16_RANGE_KEYS) {
        tr!("a number or a range x-y (0-65535)")
    } else if is_one_of(key, &BOOL_KEYS) {
        tr!("true / false (or 1 / 0)")
    } else {
        tr!("a 32-byte base64 key, e.g. from `awg genkey` or \"{{{{RANDOM_BASE64_32}}}}\"")
    };
    Err(config_err(tr!(
        "invalid value for {key}: {value:?} (expected {expected})"
    )))
}

/// Checks that go across parameters, which AmneziaWG would otherwise reject when the
/// interface comes up: `Jmin <= Jmax`, `H1`-`H4` ranges that don't overlap, and `S1`-`S4` of at
/// least 12 with header protection (an unset padding is 0). Values that aren't parsed yet
/// (placeholders) are skipped.
fn check_combination(params: &[(&str, &str)]) -> Result<(), BackendError> {
    let get = |key: &str| {
        params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| *v)
    };
    let number = |key: &str| get(key).and_then(|v| v.parse::<u32>().ok());
    if let (Some(min), Some(max)) = (number("Jmin"), number("Jmax")) {
        if min > max {
            return Err(config_err(tr!(
                "Jmin ({min}) must not be greater than Jmax ({max})"
            )));
        }
    }
    let headers: Vec<(&str, (u32, u32))> = HEADER_KEYS
        .iter()
        .filter_map(|k| Some((*k, parse_range(get(k)?)?)))
        .collect();
    for (i, (a, (a_lo, a_hi))) in headers.iter().enumerate() {
        for (b, (b_lo, b_hi)) in &headers[i + 1..] {
            if a_lo <= b_hi && b_lo <= a_hi {
                return Err(config_err(tr!("{a} and {b} must not overlap")));
            }
        }
    }
    if get(HEADER_PROTECTION_KEY).is_some_and(|v| !v.starts_with("{{")) {
        for key in PADDING_KEYS {
            let value = get(key);
            if value.is_some_and(|v| v.starts_with("{{")) {
                continue;
            }
            let padding = value.and_then(|v| v.parse::<u32>().ok()).unwrap_or(0);
            if padding < HEADER_PROTECTION_MIN_PADDING {
                return Err(config_err(tr!(
                    "{key} must be at least {HEADER_PROTECTION_MIN_PADDING} to use \
                     {HEADER_PROTECTION_KEY}, got {padding}"
                )));
            }
        }
    }
    Ok(())
}

/// Which AmneziaWG version the generated obfuscation parameters are for (see
/// [`random_obfuscation`]). Clients must be at least that version.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AwgVersion {
    /// `Jc`/`Jmin`/`Jmax`, `S1`/`S2` and single-value `H1`-`H4`: understood by every version.
    #[default]
    #[serde(rename = "1.0")]
    V1,
    /// Adds equal `S1`-`S4`, non-overlapping `H1`-`H4` ranges, a `HeaderProtectionKey` and
    /// `RandomTrailers`.
    #[serde(rename = "3.1")]
    V3_1,
}

impl AwgVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "1.0",
            Self::V3_1 => "3.1",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [Self::V1, Self::V3_1]
            .into_iter()
            .find(|v| v.as_str() == s.trim())
    }

    /// The parameters [`random_obfuscation`] generates for this version.
    fn generated_keys(self) -> &'static [&'static str] {
        match self {
            Self::V1 => &["Jc", "Jmin", "Jmax", "S1", "S2", "H1", "H2", "H3", "H4"],
            Self::V3_1 => &[
                "Jc",
                "Jmin",
                "Jmax",
                "S1",
                "S2",
                "S3",
                "S4",
                "H1",
                "H2",
                "H3",
                "H4",
                HEADER_PROTECTION_KEY,
                "RandomTrailers",
            ],
        }
    }
}

/// The version an existing `[Interface]`'s parameters were generated for: its
/// [`META_AWG_VERSION`] comment, or 1.0 for configs written before there was one whose
/// parameters are all 1.0 ones.
fn version_of(interface: &Section) -> Option<AwgVersion> {
    if let Some(version) = interface.meta(META_AWG_VERSION) {
        return AwgVersion::parse(version);
    }
    let params = obfuscation_of(interface);
    let v1 = AwgVersion::V1.generated_keys();
    (!params.is_empty() && params.iter().all(|(k, _)| is_one_of(k, v1))).then_some(AwgVersion::V1)
}

/// An obfuscation parameter as written in the settings: a boolean (written as `1` / `0`), a
/// number or a string (ranges such as `"100000-200000"`, CPS packets such as
/// `"<b 0xc000><r 16>"`, or a placeholder).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum ParamValue {
    Bool(bool),
    Number(u64),
    Text(String),
}

/// A boolean is sent as `1` / `0`, the value it's written as anyway, so that servers from
/// before booleans were accepted take it too.
impl Serialize for ParamValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Bool(b) => serializer.serialize_u64(u64::from(*b)),
            Self::Number(n) => serializer.serialize_u64(*n),
            Self::Text(s) => serializer.serialize_str(s),
        }
    }
}

impl fmt::Display for ParamValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bool(b) => f.write_str(if *b { "1" } else { "0" }),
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
    /// Generate random obfuscation parameters for this AmneziaWG version (see
    /// [`random_obfuscation`]); `obfuscation` then only overrides single parameters. Reinstalling
    /// with the same version keeps the generated values; another version generates new ones.
    /// Left out when unset, so settings without it still reach servers from before it existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<AwgVersion>,
    /// AmneziaWG parameters (`Jc`, `Jmin`, `Jmax`, `S1`-`S4`, `H1`-`H4`, `I1`-`I5`, and the 3.x
    /// `HeaderProtectionKey`, `RandomTrailers`, `DisableCookies`, `ContentPaddingAddition` and
    /// timings), written to the server and every client config as they are; string values may
    /// be placeholders, which keep the value they had on reinstall. Without `version`, these are
    /// all the parameters; when both are unset, the current config's parameters are kept, or
    /// 1.0 ones are generated.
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
            version: None,
            obfuscation: None,
        }
    }
}

impl AmneziaWgServerSettings {
    pub fn from_json(bytes: &[u8]) -> Result<Self, BackendError> {
        serde_json::from_slice(bytes).map_err(|e| config_err(tr!("amneziawg settings: {e}")))
    }

    pub fn validate(&self) -> Result<(), BackendError> {
        if self.listen_port == 0 {
            return Err(config_err(tr!("listen_port must be non-zero")));
        }
        let (host, net, len) = ipv4_net(&self.address).ok_or_else(|| {
            config_err(tr!(
                "address {:?} must be an IPv4 address with prefix length, e.g. {DEFAULT_ADDRESS}",
                self.address
            ))
        })?;
        if !(8..=30).contains(&len) {
            return Err(config_err(tr!("address prefix length must be 8-30")));
        }
        if host == net || host == broadcast(net, len) {
            return Err(config_err(tr!(
                "address {:?} is not a host address of its subnet",
                self.address
            )));
        }
        if let Some(key) = &self.private_key {
            if keys::wg_key_bytes(key).is_none() {
                return Err(config_err(tr!("private_key must be a 32-byte base64 key")));
            }
        }
        if self.mtu.is_some_and(|mtu| mtu < MIN_MTU) {
            return Err(config_err(tr!("mtu must be at least {MIN_MTU}")));
        }
        validate_ips("dns", &self.dns)?;
        for (key, value) in self.obfuscation.iter().flatten() {
            if !key.chars().all(|c| c.is_ascii_alphanumeric())
                || !key.starts_with(|c: char| c.is_ascii_alphabetic())
            {
                return Err(config_err(tr!("invalid obfuscation parameter {key:?}")));
            }
            if is_standard_key(key) {
                return Err(config_err(tr!("{key} is not an obfuscation parameter")));
            }
            match value {
                ParamValue::Text(text) => {
                    validate_value(key, text)?;
                    if text.starts_with("{{") {
                        // Rejects unknown placeholders.
                        resolve_placeholder(text)?;
                    } else {
                        check_param(key, text)?;
                    }
                }
                ParamValue::Bool(_) if !is_one_of(key, &BOOL_KEYS) => {
                    return Err(config_err(tr!("{key} is not a true / false parameter")));
                }
                other => check_param(key, &other.to_string())?,
            }
        }
        // With a version, the combination is only known once the generated values are in;
        // `resolve` checks it then.
        if self.version.is_none() {
            let explicit: Vec<(String, String)> = self
                .obfuscation
                .iter()
                .flatten()
                .map(|(k, v)| (k.clone(), v.to_string()))
                .collect();
            check_combination(&pairs(&explicit))?;
        }
        let mut lower: Vec<String> = self
            .obfuscation
            .iter()
            .flatten()
            .map(|(k, _)| k.to_ascii_lowercase())
            .collect();
        lower.sort();
        if let Some(dup) = lower.windows(2).find(|w| w[0] == w[1]) {
            return Err(config_err(tr!(
                "obfuscation parameter {:?} is given twice",
                dup[0]
            )));
        }
        Ok(())
    }

    /// The `obfuscation` entries with placeholders resolved (to the previous value, if any).
    fn explicit_obfuscation(
        &self,
        previous: Option<&Section>,
    ) -> Result<Vec<(String, String)>, BackendError> {
        self.obfuscation
            .iter()
            .flatten()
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
            .collect()
    }

    /// The obfuscation parameters, with the version they were generated for (if they were).
    fn obfuscation(
        &self,
        previous: Option<&Section>,
    ) -> Result<(Params, Option<AwgVersion>), BackendError> {
        let (mut params, version) = match (self.version, &self.obfuscation) {
            (None, None) => match previous.filter(|p| !obfuscation_of(p).is_empty()) {
                // Kept as they are: awg accepted them, so they aren't checked again.
                Some(old) => {
                    let mut kept = obfuscation_of(old);
                    kept.sort_by_key(|(k, _)| param_rank(k));
                    return Ok((kept, version_of(old)));
                }
                None => (random_obfuscation(AwgVersion::V1)?, Some(AwgVersion::V1)),
            },
            (None, Some(_)) => (self.explicit_obfuscation(previous)?, None),
            (Some(version), _) => {
                let mut params = generated_obfuscation(version, previous)?;
                for (key, value) in self.explicit_obfuscation(previous)? {
                    params.retain(|(k, _)| !k.eq_ignore_ascii_case(&key));
                    params.push((key, value));
                }
                (params, Some(version))
            }
        };
        for (key, value) in &params {
            check_param(key, value)?;
        }
        check_combination(&pairs(&params))?;
        params.sort_by_key(|(k, _)| param_rank(k));
        Ok((params, version))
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
        let (obfuscation, version) = self.obfuscation(old)?;
        let mut interface = Section::default();
        if !self.dns.is_empty() {
            interface.push_meta(META_CLIENT_DNS, self.dns.join(", "));
        }
        if let Some(version) = version {
            interface.push_meta(META_AWG_VERSION, version.as_str());
        }
        interface.push("PrivateKey", private_key);
        interface.push("Address", self.address.trim());
        interface.push("ListenPort", self.listen_port.to_string());
        if let Some(mtu) = self.mtu {
            interface.push("MTU", mtu.to_string());
        }
        for (key, value) in obfuscation {
            interface.push(&key, value);
        }
        if self.nat {
            let (_, net, len) = ipv4_net(&self.address)
                .ok_or_else(|| config_err(tr!("invalid address {:?}", self.address)))?;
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
            peers: previous.map_or_else(Vec::new, |p| p.peers.clone()),
        })
    }
}

/// Obfuscation parameters as `(key, value)`, in config order.
type Params = Vec<(String, String)>;

fn pairs(params: &[(String, String)]) -> Vec<(&str, &str)> {
    params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect()
}

/// The parameters `version` generates: the previous config's, when they were generated for
/// the same version, or new random ones.
fn generated_obfuscation(
    version: AwgVersion,
    previous: Option<&Section>,
) -> Result<Vec<(String, String)>, BackendError> {
    if let Some(old) = previous.filter(|p| version_of(p) == Some(version)) {
        let kept: Vec<(String, String)> = version
            .generated_keys()
            .iter()
            .filter_map(|k| Some((k.to_string(), old.get(k)?.to_string())))
            .collect();
        if kept.len() == version.generated_keys().len() {
            return Ok(kept);
        }
    }
    random_obfuscation(version)
}

fn random_in(lo: u32, hi: u32) -> Result<u32, BackendError> {
    let n = u32::from_le_bytes(keys::random_bytes::<4>()?);
    Ok(lo + n % (hi - lo + 1))
}

/// `n` distinct random numbers in `lo..=hi`.
fn distinct_random(n: usize, lo: u32, hi: u32) -> Result<Vec<u32>, BackendError> {
    let mut values: Vec<u32> = Vec::with_capacity(n);
    while values.len() < n {
        let v = random_in(lo, hi)?;
        if !values.contains(&v) {
            values.push(v);
        }
    }
    Ok(values)
}

/// Lowest header value generated: 1-4 are WireGuard's own message types.
const MIN_HEADER: u32 = 5;

/// Random obfuscation parameters for `version`, following the AmneziaWG docs
/// (amneziawg-go's README):
///
/// - both: `Jc` 4-12 (the recommended range), `Jmin` 8 and `Jmax` 80 (below any MTU, so junk
///   packets aren't fragmented).
/// - 1.0: `S1`/`S2` 15-150 with `S1 + 56 != S2` (so the handshake messages keep distinct
///   sizes), and distinct single-value `H1`-`H4` in 5-2^31-1.
/// - 3.1: the same value of 15-32 for `S1`-`S4` (the docs advise equal paddings with random
///   trailers, since packet sizes no longer tell the types apart; header protection needs at
///   least 12; `S4` pads every data packet, so it stays small), `H1`-`H4` as random
///   non-overlapping ranges in 5-2^31-1, a `HeaderProtectionKey` (an `awg genkey` key), and
///   `RandomTrailers` on. `DisableCookies` (it also turns off the handshake flood protection),
///   `ContentPaddingAddition` (it would take over from random trailers on data packets) and
///   the timings keep their defaults.
pub(crate) fn random_obfuscation(
    version: AwgVersion,
) -> Result<Vec<(String, String)>, BackendError> {
    let mut params = vec![
        ("Jc".to_string(), random_in(4, 12)?.to_string()),
        ("Jmin".to_string(), "8".to_string()),
        ("Jmax".to_string(), "80".to_string()),
    ];
    match version {
        AwgVersion::V1 => {
            let s1 = random_in(15, 150)?;
            let s2 = loop {
                let s2 = random_in(15, 150)?;
                if s1 + 56 != s2 {
                    break s2;
                }
            };
            params.push(("S1".into(), s1.to_string()));
            params.push(("S2".into(), s2.to_string()));
            for (key, h) in HEADER_KEYS
                .iter()
                .zip(distinct_random(4, MIN_HEADER, i32::MAX as u32)?)
            {
                params.push((key.to_string(), h.to_string()));
            }
        }
        AwgVersion::V3_1 => {
            let padding = random_in(15, 32)?.to_string();
            for key in PADDING_KEYS {
                params.push((key.to_string(), padding.clone()));
            }
            // Eight distinct bounds, sorted and paired, give four disjoint ranges; which header
            // gets which range is shuffled.
            let mut bounds = distinct_random(8, MIN_HEADER, i32::MAX as u32)?;
            bounds.sort_unstable();
            let mut ranges: Vec<(u32, u32)> = bounds.chunks(2).map(|c| (c[0], c[1])).collect();
            for i in (1..ranges.len()).rev() {
                let j = random_in(0, i as u32)? as usize;
                ranges.swap(i, j);
            }
            for (key, (lo, hi)) in HEADER_KEYS.iter().zip(ranges) {
                params.push((key.to_string(), format!("{lo}-{hi}")));
            }
            params.push((
                HEADER_PROTECTION_KEY.into(),
                keys::generate_wg_private_key()?,
            ));
            params.push(("RandomTrailers".into(), "1".into()));
        }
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
            return Err(config_err(tr!("client port must be non-zero")));
        }
        if let Some(ips) = &self.allowed_ips {
            if ips.is_empty() {
                return Err(config_err(tr!("allowed_ips must not be empty")));
            }
            if let Some(bad) = ips.iter().find(|ip| parse_cidr(ip).is_none()) {
                return Err(config_err(tr!(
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
            json!({ "obfuscation": { "Jc": "many" } }),
            json!({ "obfuscation": { "S4": -1 } }),
            json!({ "obfuscation": { "H1": "200-100" } }),
            json!({ "obfuscation": { "H1": "100-200", "H2": "150-300" } }),
            json!({ "obfuscation": { "Jmin": 90, "Jmax": 80 } }),
            json!({ "obfuscation": { "HeaderProtectionKey": "short" } }),
            json!({ "obfuscation": { "HeaderProtectionKey": RANDOM_KEY, "S1": 5, "S2": 12, "S3": 12, "S4": 12 } }),
            json!({ "obfuscation": { "HeaderProtectionKey": RANDOM_KEY, "S1": 12, "S2": 12, "S3": 12 } }),
            json!({ "obfuscation": { "RandomTrailers": "true" } }),
            json!({ "obfuscation": { "DisableCookies": 2 } }),
            json!({ "obfuscation": { "Jc": true } }),
            json!({ "obfuscation": { "RekeyAfterTime": "100-70000" } }),
            json!({ "obfuscation": { "ContentPaddingAddition": "x" } }),
            json!({ "version": "2.0" }),
        ] {
            let result = AmneziaWgServerSettings::from_json(bad.to_string().as_bytes())
                .and_then(|s| s.validate());
            assert!(result.is_err(), "{bad}");
        }
    }

    const RANDOM_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

    #[test]
    fn validate_accepts_3_1_parameters() {
        settings(json!({
            "obfuscation": {
                "S1": 12, "S2": 20, "S3": 12, "S4": 16,
                "H1": "5-100", "H2": "101-200", "H3": 300, "H4": "400-4294967295",
                "HeaderProtectionKey": RANDOM_KEY,
                "RandomTrailers": true, "DisableCookies": 0,
                "ContentPaddingAddition": "0-64",
                "RekeyAfterTime": "100-140", "RekeyTimeout": 5, "RejectAfterTime": "170-190",
                "KeepaliveTimeout": "8-12", "MaxHandshakeAttempts": "18-20"
            }
        }))
        .validate()
        .unwrap();
        // A placeholder key's paddings can't be checked before it's resolved, and with a version
        // the overrides are checked against the generated values on resolve.
        settings(json!({ "obfuscation": { "HeaderProtectionKey": "{{RANDOM_BASE64_32}}" } }))
            .validate()
            .unwrap();
        settings(json!({ "version": "3.1", "obfuscation": { "S1": 5 } }))
            .validate()
            .unwrap();
    }

    /// Settings are sent on to vpn-server as JSON: what older servers don't know is left out.
    #[test]
    fn serializes_for_older_servers() {
        let plain = serde_json::to_value(settings(json!({ "obfuscation": {
            "RandomTrailers": true, "DisableCookies": false, "Jc": 4, "H1": "5-10"
        } })))
        .unwrap();
        assert!(plain.get("version").is_none(), "{plain}");
        assert_eq!(
            plain["obfuscation"],
            json!({ "RandomTrailers": 1, "DisableCookies": 0, "Jc": 4, "H1": "5-10" })
        );
        let v3 = settings(json!({ "version": "3.1" }));
        let value = serde_json::to_value(&v3).unwrap();
        assert_eq!(value["version"], "3.1");
        assert_eq!(
            serde_json::from_value::<AmneziaWgServerSettings>(value).unwrap(),
            v3
        );
    }

    #[test]
    fn bools_are_written_as_digits() {
        let s =
            settings(json!({ "obfuscation": { "RandomTrailers": true, "DisableCookies": false } }));
        let conf = s.resolve(None).unwrap();
        assert_eq!(conf.interface.get("RandomTrailers"), Some("1"));
        assert_eq!(conf.interface.get("DisableCookies"), Some("0"));
    }

    #[test]
    fn random_obfuscation_3_1_follows_constraints() {
        for _ in 0..50 {
            let params: BTreeMap<String, String> = random_obfuscation(AwgVersion::V3_1)
                .unwrap()
                .into_iter()
                .collect();
            let keys: Vec<&str> = params.keys().map(String::as_str).collect();
            let mut expected = AwgVersion::V3_1.generated_keys().to_vec();
            expected.sort_unstable();
            assert_eq!(keys, expected);
            for (k, v) in &params {
                check_param(k, v).unwrap();
            }
            check_combination(&pairs(&params.clone().into_iter().collect::<Vec<_>>())).unwrap();
            let jc: u32 = params["Jc"].parse().unwrap();
            assert!((4..=12).contains(&jc));
            let s: Vec<&String> = PADDING_KEYS.iter().map(|k| &params[*k]).collect();
            assert!(s.iter().all(|v| *v == s[0]));
            assert!((15..=32).contains(&s[0].parse::<u32>().unwrap()));
            for key in HEADER_KEYS {
                let (lo, hi) = parse_range(&params[key]).unwrap();
                assert!(lo >= MIN_HEADER && lo < hi && hi <= i32::MAX as u32);
            }
            assert!(keys::wg_key_bytes(&params[HEADER_PROTECTION_KEY]).is_some());
            assert_eq!(params["RandomTrailers"], "1");
        }
    }

    #[test]
    fn version_generates_keeps_and_overrides() {
        let v3 = settings(json!({ "version": "3.1" }));
        v3.validate().unwrap();
        let first = v3.resolve(None).unwrap();
        let i = &first.interface;
        assert_eq!(i.meta(META_AWG_VERSION), Some("3.1"));
        let keys: Vec<String> = obfuscation_of(i).into_iter().map(|(k, _)| k).collect();
        assert_eq!(
            keys,
            [
                "Jc",
                "Jmin",
                "Jmax",
                "S1",
                "S2",
                "S3",
                "S4",
                "H1",
                "H2",
                "H3",
                "H4",
                "HeaderProtectionKey",
                "RandomTrailers"
            ]
        );

        // Same version again: the generated values stay, so clients keep working; the
        // overrides replace or add single parameters.
        let again = v3.resolve(Some(&first)).unwrap();
        assert_eq!(again.interface, first.interface);
        let tuned = settings(json!({
            "version": "3.1",
            "obfuscation": { "Jc": 3, "I1": "<b 0xc000><r 16>", "DisableCookies": true }
        }));
        tuned.validate().unwrap();
        let t = tuned.resolve(Some(&first)).unwrap().interface;
        assert_eq!(t.get("Jc"), Some("3"));
        assert_eq!(t.get("I1"), Some("<b 0xc000><r 16>"));
        assert_eq!(t.get("DisableCookies"), Some("1"));
        assert_eq!(t.get("H1"), i.get("H1"));
        assert_eq!(t.get(HEADER_PROTECTION_KEY), i.get(HEADER_PROTECTION_KEY));
        // Dropping the overrides removes the extra parameters; a generated one keeps the value
        // it was overridden with, since that's the one clients have.
        let back = v3
            .resolve(Some(&tuned.resolve(Some(&first)).unwrap()))
            .unwrap()
            .interface;
        assert_eq!(back.get("I1"), None);
        assert_eq!(back.get("DisableCookies"), None);
        assert_eq!(back.get("Jc"), Some("3"));
        assert_eq!(back.get("H1"), i.get("H1"));

        // Unset version and obfuscation keep everything, including the version comment.
        let kept = settings(json!({})).resolve(Some(&first)).unwrap();
        assert_eq!(kept.interface, first.interface);

        // Another version generates new parameters.
        let v1 = settings(json!({ "version": "1.0" }))
            .resolve(Some(&first))
            .unwrap();
        assert_eq!(v1.interface.meta(META_AWG_VERSION), Some("1.0"));
        assert_eq!(obfuscation_of(&v1.interface).len(), 9);
        assert_eq!(v1.interface.get(HEADER_PROTECTION_KEY), None);

        // An override breaking the generated values is rejected on resolve.
        let bad = settings(json!({ "version": "3.1", "obfuscation": { "S1": 5 } }));
        let err = bad.resolve(None).unwrap_err();
        assert!(err.to_string().contains("S1 must be at least 12"), "{err}");
    }

    #[test]
    fn configs_without_version_comment_count_as_1_0() {
        let legacy = settings(json!({ "version": "1.0" }));
        let mut previous = settings(json!({})).resolve(None).unwrap();
        previous
            .interface
            .meta
            .retain(|(k, _)| k != META_AWG_VERSION);
        let next = legacy.resolve(Some(&previous)).unwrap();
        assert_eq!(
            obfuscation_of(&next.interface),
            obfuscation_of(&previous.interface)
        );
        // Explicit parameters aren't generated, so they get no version comment.
        let explicit = settings(json!({ "obfuscation": { "Jc": 4 } }))
            .resolve(Some(&next))
            .unwrap();
        assert_eq!(explicit.interface.meta(META_AWG_VERSION), None);
    }

    #[test]
    fn random_obfuscation_follows_constraints() {
        for _ in 0..50 {
            let params: BTreeMap<String, u32> = random_obfuscation(AwgVersion::V1)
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
            "obfuscation": { "I1": "<b 0xc000>", "Jc": 5, "I2": "{{RANDOM_HEX}}" }
        }));
        s.validate().unwrap();
        let first = s.resolve(None).unwrap();
        let i = &first.interface;
        assert_eq!(i.meta(META_CLIENT_DNS), Some("1.1.1.1, 1.0.0.1"));
        assert_eq!(i.get("ListenPort"), Some("443"));
        assert_eq!(i.get("MTU"), Some("1280"));
        assert!(keys::wg_key_bytes(i.get("PrivateKey").unwrap()).is_some());
        let keys: Vec<String> = obfuscation_of(i).into_iter().map(|(k, _)| k).collect();
        assert_eq!(keys, ["Jc", "I1", "I2"]);
        assert_eq!(i.get("I2").unwrap().len(), 16);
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
