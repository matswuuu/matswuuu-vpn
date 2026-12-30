//! Connector settings files: what `matswuuu-vpn connector install` reads, turned into a
//! [`Connector`] between server A (sends traffic on) and server B (receives it).

use serde::{Deserialize, Serialize};
use vpn_core::backend::template::{
    resolve_placeholder, RANDOM_PASSWORD, RANDOM_PATH, RANDOM_REALITY_PRIVATE_KEY, RANDOM_SHORT_ID,
    RANDOM_UUID,
};
use vpn_core::backend::{
    AwgPolicyRoute, AwgTun, Connector, ConnectorSide, LinuxInterface, Protocol, Socks5, Socks5Auth,
    VlessKcp, VlessReality, Warp, WarpInbound, WarpMode, WarpWireGuard,
};
use vpn_i18n::tr;

use crate::{ApiError, BackendError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConnectorType {
    Socks5,
    Interface,
    Vless,
    #[serde(rename = "vless-kcp")]
    VlessKcp,
    /// AmneziaWG clients into a sing-box or xray tun on the same server.
    Amneziawg,
    /// A Cloudflare WARP output (existing interface or WireGuard endpoint), fail-closed.
    Warp,
}

impl ConnectorType {
    /// The connector type a settings file name is for: its prefix, as in `configs/connectors`.
    pub fn from_file_name(file_name: &str) -> Option<Self> {
        [
            ("socks5-", Self::Socks5),
            ("interface-", Self::Interface),
            ("vless-kcp-", Self::VlessKcp),
            ("vless-", Self::Vless),
            ("amneziawg-", Self::Amneziawg),
            // `warp.json` and `warp-<name>.json`.
            ("warp", Self::Warp),
        ]
        .into_iter()
        .find(|(prefix, _)| file_name.starts_with(prefix))
        .map(|(_, kind)| kind)
    }

    /// Whether a connector of this type can go from `a` to `b` (both on one server when
    /// `same_server`): an amneziawg connector goes from AmneziaWG to sing-box or xray on the
    /// same server, and AmneziaWG is an end of no other type.
    pub fn check_ends(self, a: Protocol, b: Protocol, same_server: bool) -> Result<(), ApiError> {
        let err = |msg: String| Err(ApiError::Backend(BackendError::Config(msg)));
        if self == Self::Warp {
            // WARP is an output of one xray or sing-box instance; B is never touched.
            if a == Protocol::AmneziaWg {
                return err(tr!(
                    "a warp connector runs on xray or sing-box (A), not AmneziaWG"
                ));
            }
            return Ok(());
        }
        if self == Self::Amneziawg {
            if a != Protocol::AmneziaWg {
                return err(tr!(
                    "an amneziawg connector starts at AmneziaWG (A), not {a}"
                ));
            }
            if !matches!(b, Protocol::SingBox | Protocol::Xray) {
                return err(tr!(
                    "an amneziawg connector ends at sing-box or xray (B), not {b}"
                ));
            }
            if !same_server {
                return err(tr!(
                    "an amneziawg connector needs A and B on the same server: the clients' \
                     packets are routed into a tun there"
                ));
            }
            return Ok(());
        }
        if a == Protocol::AmneziaWg || b == Protocol::AmneziaWg {
            return err(tr!(
                "AmneziaWG can only be A of an amneziawg connector, not an end of a {} one",
                self.name()
            ));
        }
        Ok(())
    }

    /// The type as in settings files and the API, e.g. `vless-kcp`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Socks5 => "socks5",
            Self::Interface => "interface",
            Self::Vless => "vless",
            Self::VlessKcp => "vless-kcp",
            Self::Amneziawg => "amneziawg",
            Self::Warp => "warp",
        }
    }
}

/// Where B is as seen from A.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Link {
    /// A and B are the same server.
    SameServer,
    /// B is another server; `b_host` is its address, when known.
    Remote { b_host: Option<String> },
}

impl Link {
    /// [`SameServer`](Self::SameServer), or [`Remote`](Self::Remote) with B's host.
    pub fn new(same_server: bool, b_host: impl FnOnce() -> Option<String>) -> Self {
        if same_server {
            Self::SameServer
        } else {
            Self::Remote { b_host: b_host() }
        }
    }
}

/// Where to apply a connector from A to B, in order: one instance playing both sides when A and
/// B are the same instance, otherwise B's inbound first (so A's outbound has somewhere to go),
/// then A's outbound.
pub fn connector_steps<T>(a: T, b: T, same_instance: bool) -> Vec<(T, ConnectorSide)> {
    if same_instance {
        vec![(a, ConnectorSide::Both)]
    } else {
        vec![(b, ConnectorSide::Inbound), (a, ConnectorSide::Outbound)]
    }
}

/// [`connector_steps`] for `kind`: a WARP connector is an outbound of A only, so B is not
/// touched (it may be left out by the caller).
pub fn connector_steps_for<T>(
    kind: ConnectorType,
    a: T,
    b: T,
    same_instance: bool,
) -> Vec<(T, ConnectorSide)> {
    if kind == ConnectorType::Warp {
        vec![(a, ConnectorSide::Outbound)]
    } else {
        connector_steps(a, b, same_instance)
    }
}

fn default_true() -> bool {
    true
}

/// A socks5 inbound on B and a socks5 outbound on A that connects to it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Socks5ConnectorSettings {
    pub id: String,
    pub port: u16,
    /// Where B listens. Defaults to `127.0.0.1` on one server and `0.0.0.0` across servers.
    #[serde(default)]
    pub listen: Option<String>,
    /// Address A connects to. Defaults to `127.0.0.1` on one server, otherwise B's host.
    #[serde(default)]
    pub address: Option<String>,
    /// `user` and `pass` may be placeholders such as `{{RANDOM_PASSWORD}}`; both sides get the
    /// same generated value.
    #[serde(default)]
    pub auth: Option<Socks5Auth>,
    #[serde(default = "default_true")]
    pub udp: bool,
}

/// A `inbound` interface on B and an `outbound` interface on A.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InterfaceConnectorSettings {
    pub id: String,
    pub inbound: LinuxInterface,
    pub outbound: LinuxInterface,
}

fn random_path() -> String {
    RANDOM_PATH.into()
}
fn random_uuid() -> String {
    RANDOM_UUID.into()
}
fn random_private_key() -> String {
    RANDOM_REALITY_PRIVATE_KEY.into()
}
fn random_short_id() -> String {
    RANDOM_SHORT_ID.into()
}
fn random_password() -> String {
    RANDOM_PASSWORD.into()
}
fn default_fingerprint() -> String {
    vpn_core::backend::DEFAULT_FINGERPRINT.into()
}

/// A VLESS + REALITY + XHTTP inbound on B and the matching outbound on A. The secrets default
/// to placeholders, generated once per install so both sides match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VlessConnectorSettings {
    pub id: String,
    /// Port B listens on (and A connects to).
    pub port: u16,
    /// SNI A sends; B's REALITY borrows the handshake of `target`, which must serve this name.
    pub server_name: String,
    /// Defaults to `<server_name>:443`.
    #[serde(default)]
    pub target: Option<String>,
    /// Where B listens. Defaults to `127.0.0.1` on one server and `0.0.0.0` across servers.
    #[serde(default)]
    pub listen: Option<String>,
    /// Address A connects to. Defaults to `127.0.0.1` on one server, otherwise B's host.
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default = "random_path")]
    pub path: String,
    #[serde(default = "random_uuid")]
    pub uuid: String,
    #[serde(default = "random_private_key")]
    pub private_key: String,
    #[serde(default = "random_short_id")]
    pub short_id: String,
    #[serde(default = "default_fingerprint")]
    pub fingerprint: String,
}

/// A VLESS inbound on B over mKCP (UDP) and the matching outbound on A, for paths that stall
/// TCP connections. The secrets default to placeholders, generated once per install so both
/// sides match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VlessKcpConnectorSettings {
    pub id: String,
    /// UDP port B listens on (and A connects to).
    pub port: u16,
    /// Where B listens. Defaults to `127.0.0.1` on one server and `0.0.0.0` across servers.
    #[serde(default)]
    pub listen: Option<String>,
    /// Address A connects to. Defaults to `127.0.0.1` on one server, otherwise B's host.
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default = "random_uuid")]
    pub uuid: String,
    /// x25519 key of B's VLESS Encryption.
    #[serde(default = "random_private_key")]
    pub private_key: String,
    /// mKCP packet key.
    #[serde(default = "random_password")]
    pub password: String,
}

fn default_awg_address() -> String {
    "172.19.0.1/30".into()
}
fn default_awg_mtu() -> u16 {
    1420
}
fn default_awg_table() -> u32 {
    100
}
fn default_awg_priority() -> u32 {
    100
}

/// The clients of an AmneziaWG interface (A) into a sing-box or xray instance on the same
/// server (B), whose routing (split routing included) then applies to them: B gets a tun
/// inbound, A policy routing that sends its clients' packets into that tun.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmneziaWgConnectorSettings {
    pub id: String,
    /// Name of the tun interface B creates, at most 15 characters. Defaults to `awg-<id>`,
    /// cut to 15.
    #[serde(default)]
    pub tun: Option<String>,
    /// IPv4 address of the tun with its prefix (sing-box needs one; xray puts it on the
    /// interface as its `gateway`).
    #[serde(default = "default_awg_address")]
    pub address: String,
    #[serde(default = "default_awg_mtu")]
    pub mtu: u16,
    /// Routing table of the AmneziaWG clients' packets: only a default route into the tun.
    #[serde(default = "default_awg_table")]
    pub table: u32,
    /// Priority of the `ip rule` sending them there.
    #[serde(default = "default_awg_priority")]
    pub priority: u32,
    /// While B is down, its clients get no internet instead of leaving the server directly.
    #[serde(default = "default_true")]
    pub fail_closed: bool,
}

impl AmneziaWgConnectorSettings {
    /// [`tun`](Self::tun), or `awg-<id>` cut to 15 characters (IFNAMSIZ).
    pub fn tun_name(&self) -> String {
        self.tun
            .clone()
            .unwrap_or_else(|| format!("awg-{}", self.id).chars().take(15).collect())
    }
}

/// A Cloudflare WARP output of one instance: an interface WARP already runs, or WireGuard
/// credentials (from `wgcf`/`warp-cli`; this never registers with Cloudflare). Routing is
/// fail-closed: traffic that can't leave through WARP is blocked, never sent out directly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarpConnectorSettings {
    pub id: String,
    pub mode: WarpMode,
    /// Existing WARP interface, for `mode: existing-interface`.
    #[serde(default)]
    pub interface: Option<String>,
    /// Outbound tag to prefer/fall back to for the fallback modes.
    #[serde(default)]
    pub gateway: Option<String>,
    /// WireGuard credentials for every mode but `existing-interface`.
    #[serde(default)]
    pub wireguard: Option<WarpWireGuard>,
    /// Only `false` is accepted.
    #[serde(default)]
    pub fail_open: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ConnectorSettings {
    Socks5(Socks5ConnectorSettings),
    Interface(InterfaceConnectorSettings),
    Vless(VlessConnectorSettings),
    #[serde(rename = "vless-kcp")]
    VlessKcp(VlessKcpConnectorSettings),
    Amneziawg(AmneziaWgConnectorSettings),
    Warp(WarpConnectorSettings),
}

/// B's listen address and A's connect address for `link`, unless set explicitly.
fn endpoints(
    kind: &str,
    listen: Option<&String>,
    address: Option<&String>,
    link: &Link,
) -> Result<(String, String), ApiError> {
    let same = *link == Link::SameServer;
    let listen = listen
        .cloned()
        .unwrap_or_else(|| if same { "127.0.0.1" } else { "0.0.0.0" }.into());
    let address = match (address, link) {
        (Some(address), _) => address.clone(),
        (None, Link::SameServer) => "127.0.0.1".into(),
        (None, Link::Remote { b_host: Some(host) }) => host.clone(),
        (None, Link::Remote { b_host: None }) => {
            return Err(ApiError::Backend(BackendError::Config(tr!(
                "{kind} connector: B's host is unknown; set \"address\""
            ))))
        }
    };
    Ok((listen, address))
}

impl ConnectorSettings {
    /// Settings file of the given type (without a `type` field).
    pub fn from_json(kind: ConnectorType, bytes: &[u8]) -> Result<Self, ApiError> {
        let err = |e: serde_json::Error| {
            ApiError::Backend(BackendError::Config(tr!("connector settings: {e}")))
        };
        Ok(match kind {
            ConnectorType::Socks5 => Self::Socks5(serde_json::from_slice(bytes).map_err(err)?),
            ConnectorType::Interface => {
                Self::Interface(serde_json::from_slice(bytes).map_err(err)?)
            }
            ConnectorType::Vless => Self::Vless(serde_json::from_slice(bytes).map_err(err)?),
            ConnectorType::VlessKcp => Self::VlessKcp(serde_json::from_slice(bytes).map_err(err)?),
            ConnectorType::Amneziawg => {
                Self::Amneziawg(serde_json::from_slice(bytes).map_err(err)?)
            }
            ConnectorType::Warp => Self::Warp(serde_json::from_slice(bytes).map_err(err)?),
        })
    }

    /// The connector's id, which names what it adds to the configs. Only tests ask for it.
    #[cfg(test)]
    pub fn id(&self) -> &str {
        match self {
            Self::Socks5(s) => &s.id,
            Self::Interface(s) => &s.id,
            Self::Vless(s) => &s.id,
            Self::VlessKcp(s) => &s.id,
            Self::Amneziawg(s) => &s.id,
            Self::Warp(s) => &s.id,
        }
    }

    /// Port B listens on; interfaces and tuns have none.
    pub fn port(&self) -> Option<u16> {
        match self {
            Self::Socks5(s) => Some(s.port),
            Self::Interface(_) | Self::Amneziawg(_) => None,
            Self::Vless(s) => Some(s.port),
            Self::VlessKcp(s) => Some(s.port),
            Self::Warp(_) => None,
        }
    }

    /// Which connector this is. Only this module's tests ask for it.
    #[cfg(test)]
    fn kind(&self) -> ConnectorType {
        match self {
            Self::Socks5(_) => ConnectorType::Socks5,
            Self::Interface(_) => ConnectorType::Interface,
            Self::Vless(_) => ConnectorType::Vless,
            Self::VlessKcp(_) => ConnectorType::VlessKcp,
            Self::Amneziawg(_) => ConnectorType::Amneziawg,
            Self::Warp(_) => ConnectorType::Warp,
        }
    }

    pub fn build(&self, link: &Link) -> Result<Connector, ApiError> {
        let connector = match self {
            Self::Socks5(s) => {
                let (listen, address) =
                    endpoints("socks5", s.listen.as_ref(), s.address.as_ref(), link)?;
                let auth = s
                    .auth
                    .as_ref()
                    .map(|a| {
                        Ok::<_, BackendError>(Socks5Auth {
                            user: resolve_placeholder(&a.user)?,
                            pass: resolve_placeholder(&a.pass)?,
                        })
                    })
                    .transpose()?;
                let side = |address: String| Socks5 {
                    address,
                    port: s.port,
                    auth: auth.clone(),
                    udp: s.udp,
                };
                Connector::new(s.id.clone(), side(listen), side(address))
            }
            Self::Interface(s) => {
                Connector::new(s.id.clone(), s.inbound.clone(), s.outbound.clone())
            }
            Self::Vless(s) => {
                let (listen, address) =
                    endpoints("vless", s.listen.as_ref(), s.address.as_ref(), link)?;
                let template = VlessReality {
                    address: String::new(),
                    port: s.port,
                    uuid: resolve_placeholder(&s.uuid)?,
                    path: resolve_placeholder(&s.path)?,
                    target: s
                        .target
                        .clone()
                        .unwrap_or_else(|| format!("{}:443", s.server_name)),
                    server_name: s.server_name.clone(),
                    private_key: resolve_placeholder(&s.private_key)?,
                    short_id: resolve_placeholder(&s.short_id)?,
                    fingerprint: s.fingerprint.clone(),
                };
                let side = |address: String| VlessReality {
                    address,
                    ..template.clone()
                };
                Connector::new(s.id.clone(), side(listen), side(address))
            }
            Self::VlessKcp(s) => {
                let (listen, address) =
                    endpoints("vless-kcp", s.listen.as_ref(), s.address.as_ref(), link)?;
                let template = VlessKcp {
                    address: String::new(),
                    port: s.port,
                    uuid: resolve_placeholder(&s.uuid)?,
                    private_key: resolve_placeholder(&s.private_key)?,
                    password: resolve_placeholder(&s.password)?,
                };
                let side = |address: String| VlessKcp {
                    address,
                    ..template.clone()
                };
                Connector::new(s.id.clone(), side(listen), side(address))
            }
            Self::Amneziawg(s) => {
                if *link != Link::SameServer {
                    return Err(ApiError::Backend(BackendError::Config(tr!(
                        "amneziawg connector: A (AmneziaWG) and B (sing-box or xray) must be \
                         the same server"
                    ))));
                }
                let tun = s.tun_name();
                Connector::new(
                    s.id.clone(),
                    AwgTun {
                        name: tun.clone(),
                        address: s.address.clone(),
                        mtu: s.mtu,
                    },
                    AwgPolicyRoute {
                        tun,
                        table: s.table,
                        priority: s.priority,
                        fail_closed: s.fail_closed,
                    },
                )
            }
            Self::Warp(s) => Connector::new(
                s.id.clone(),
                WarpInbound,
                Warp {
                    mode: s.mode,
                    interface: s.interface.clone(),
                    gateway: s.gateway.clone(),
                    wireguard: s.wireguard.clone(),
                    fail_open: s.fail_open,
                },
            ),
        };
        connector.validate()?;
        Ok(connector)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use vpn_core::backend::Bound;

    use super::*;

    fn socks(bound: &dyn Bound) -> &Socks5 {
        bound.as_any().downcast_ref().unwrap()
    }

    fn socks_settings(v: serde_json::Value) -> ConnectorSettings {
        ConnectorSettings::from_json(ConnectorType::Socks5, v.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn socks5_defaults_depend_on_link() {
        let settings = socks_settings(json!({ "id": "ab", "port": 1080 }));
        let remote = settings
            .build(&Link::Remote {
                b_host: Some("203.0.113.20".into()),
            })
            .unwrap();
        assert_eq!(socks(remote.inbound.as_ref()).address, "0.0.0.0");
        assert_eq!(socks(remote.outbound.as_ref()).address, "203.0.113.20");

        let local = settings.build(&Link::SameServer).unwrap();
        assert_eq!(socks(local.inbound.as_ref()).address, "127.0.0.1");
        assert_eq!(socks(local.outbound.as_ref()).address, "127.0.0.1");

        assert!(settings.build(&Link::Remote { b_host: None }).is_err());
    }

    #[test]
    fn socks5_auth_placeholders_match_on_both_sides() {
        let settings = socks_settings(json!({
            "id": "ab",
            "port": 1080,
            "address": "b.example.com",
            "auth": { "user": "chain", "pass": "{{RANDOM_PASSWORD}}" }
        }));
        let c = settings.build(&Link::Remote { b_host: None }).unwrap();
        let (inb, out) = (socks(c.inbound.as_ref()), socks(c.outbound.as_ref()));
        assert_eq!(out.address, "b.example.com");
        let auth = inb.auth.as_ref().unwrap();
        assert_eq!(auth.user, "chain");
        assert_eq!(auth.pass.len(), 32);
        assert_eq!(inb.auth, out.auth);
    }

    #[test]
    fn from_json_rejects_unknown_fields_and_wrong_type() {
        let bytes = json!({ "id": "ab", "port": 1080, "prot": 1 }).to_string();
        assert!(ConnectorSettings::from_json(ConnectorType::Socks5, bytes.as_bytes()).is_err());
        let bytes = json!({ "id": "ab", "port": 1080 }).to_string();
        assert!(ConnectorSettings::from_json(ConnectorType::Interface, bytes.as_bytes()).is_err());
    }

    #[test]
    fn vless_defaults_generate_shared_secrets() {
        let settings = ConnectorSettings::from_json(
            ConnectorType::Vless,
            json!({ "id": "ab", "port": 8443, "server_name": "dl.google.com" })
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        let c = settings
            .build(&Link::Remote {
                b_host: Some("203.0.113.20".into()),
            })
            .unwrap();
        let vless = |b: &dyn Bound| b.as_any().downcast_ref::<VlessReality>().unwrap().clone();
        let (inb, out) = (vless(c.inbound.as_ref()), vless(c.outbound.as_ref()));
        assert_eq!(inb.address, "0.0.0.0");
        assert_eq!(out.address, "203.0.113.20");
        assert_eq!(out.target, "dl.google.com:443");
        assert_eq!(
            inb,
            VlessReality {
                address: "0.0.0.0".into(),
                ..out.clone()
            }
        );
        assert!(!format!("{out:?}").contains("{{"));

        // Each build generates fresh secrets.
        let again = settings.build(&Link::SameServer).unwrap();
        assert_ne!(vless(again.outbound.as_ref()).uuid, out.uuid);
        assert_eq!(vless(again.outbound.as_ref()).address, "127.0.0.1");
    }

    #[test]
    fn vless_kcp_defaults_generate_shared_secrets() {
        let settings = ConnectorSettings::from_json(
            ConnectorType::VlessKcp,
            json!({ "id": "ab", "port": 8444 }).to_string().as_bytes(),
        )
        .unwrap();
        let c = settings
            .build(&Link::Remote {
                b_host: Some("203.0.113.20".into()),
            })
            .unwrap();
        let kcp = |b: &dyn Bound| b.as_any().downcast_ref::<VlessKcp>().unwrap().clone();
        let (inb, out) = (kcp(c.inbound.as_ref()), kcp(c.outbound.as_ref()));
        assert_eq!(inb.address, "0.0.0.0");
        assert_eq!(out.address, "203.0.113.20");
        assert_eq!(
            inb,
            VlessKcp {
                address: "0.0.0.0".into(),
                ..out.clone()
            }
        );
        assert!(!format!("{out:?}").contains("{{"));

        // REALITY fields belong to the vless type.
        let bytes = json!({ "id": "ab", "port": 8444, "server_name": "dl.google.com" });
        assert!(ConnectorSettings::from_json(
            ConnectorType::VlessKcp,
            bytes.to_string().as_bytes()
        )
        .is_err());
    }

    fn awg_settings(v: serde_json::Value) -> Result<ConnectorSettings, ApiError> {
        ConnectorSettings::from_json(ConnectorType::Amneziawg, v.to_string().as_bytes())
    }

    #[test]
    fn amneziawg_defaults_and_build() {
        let settings = awg_settings(json!({ "id": "ru" })).unwrap();
        assert_eq!(settings.kind(), ConnectorType::Amneziawg);
        assert_eq!(settings.port(), None);
        assert_eq!(settings.id(), "ru");
        let c = settings.build(&Link::SameServer).unwrap();
        let tun = c.inbound.as_any().downcast_ref::<AwgTun>().unwrap();
        assert_eq!(
            *tun,
            AwgTun {
                name: "awg-ru".into(),
                address: "172.19.0.1/30".into(),
                mtu: 1420
            }
        );
        let route = c
            .outbound
            .as_any()
            .downcast_ref::<AwgPolicyRoute>()
            .unwrap();
        assert_eq!(
            *route,
            AwgPolicyRoute {
                tun: "awg-ru".into(),
                table: 100,
                priority: 100,
                fail_closed: true
            }
        );

        // A long id: the default tun is cut to 15 characters.
        let long = awg_settings(json!({ "id": "moscow-split-entry" })).unwrap();
        let ConnectorSettings::Amneziawg(s) = &long else {
            unreachable!()
        };
        assert_eq!(s.tun_name(), "awg-moscow-spli");
        long.build(&Link::SameServer).unwrap();

        let all = awg_settings(json!({
            "id": "ru", "tun": "sb-awg", "address": "10.99.0.1/30", "mtu": 1380,
            "table": 200, "priority": 150, "fail_closed": false
        }))
        .unwrap();
        let c = all.build(&Link::SameServer).unwrap();
        let route = c
            .outbound
            .as_any()
            .downcast_ref::<AwgPolicyRoute>()
            .unwrap();
        assert_eq!(
            (route.tun.as_str(), route.table, route.priority),
            ("sb-awg", 200, 150)
        );
        assert!(!route.fail_closed);
    }

    #[test]
    fn amneziawg_rejections() {
        // Unknown fields, and fields of other types.
        assert!(awg_settings(json!({ "id": "ru", "port": 1080 })).is_err());
        assert!(awg_settings(json!({ "tun": "x" })).is_err());
        // Only on one server.
        let settings = awg_settings(json!({ "id": "ru" })).unwrap();
        let err = settings
            .build(&Link::Remote {
                b_host: Some("203.0.113.20".into()),
            })
            .unwrap_err();
        assert!(err.to_string().contains("same server"), "{err}");
        // Settings the bounds refuse.
        for bad in [
            json!({ "id": "ru", "tun": "sixteen-chars-xx" }),
            json!({ "id": "ru", "address": "172.19.0.1" }),
            json!({ "id": "ru", "address": "300.1.1.1/30" }),
            json!({ "id": "ru", "table": 254 }),
            json!({ "id": "ru", "priority": 40000 }),
            json!({ "id": "ru", "mtu": 100 }),
            json!({ "id": "r u" }),
        ] {
            let settings = awg_settings(bad.clone()).unwrap();
            assert!(settings.build(&Link::SameServer).is_err(), "{bad}");
        }
    }

    #[test]
    fn file_name_prefixes() {
        for (name, kind) in [
            ("socks5-chain.json", ConnectorType::Socks5),
            ("interface-awg.json", ConnectorType::Interface),
            ("vless-chain.json", ConnectorType::Vless),
            ("vless-kcp-chain.json", ConnectorType::VlessKcp),
            ("amneziawg-singbox.json", ConnectorType::Amneziawg),
        ] {
            assert_eq!(ConnectorType::from_file_name(name), Some(kind), "{name}");
            assert_eq!(
                serde_json::to_value(kind).unwrap(),
                json!(kind.name()),
                "{name}"
            );
        }
        assert_eq!(ConnectorType::from_file_name("awg-x.json"), None);
    }

    #[test]
    fn ends() {
        use Protocol::{AmneziaWg, SingBox, Xray};
        let awg = ConnectorType::Amneziawg;
        awg.check_ends(AmneziaWg, SingBox, true).unwrap();
        awg.check_ends(AmneziaWg, Xray, true).unwrap();
        assert!(awg.check_ends(AmneziaWg, SingBox, false).is_err());
        assert!(awg.check_ends(SingBox, SingBox, true).is_err());
        assert!(awg.check_ends(AmneziaWg, AmneziaWg, true).is_err());
        assert!(awg.check_ends(Xray, AmneziaWg, true).is_err());
        let socks = ConnectorType::Socks5;
        socks.check_ends(Xray, SingBox, false).unwrap();
        assert!(socks.check_ends(AmneziaWg, SingBox, true).is_err());
        assert!(socks.check_ends(Xray, AmneziaWg, false).is_err());
    }

    #[test]
    fn vless_connector_rejects_go_and_unknown_accepts_browser_and_randomized() {
        fn vless_settings(fingerprint: &str) -> ConnectorSettings {
            ConnectorSettings::from_json(
                ConnectorType::Vless,
                serde_json::json!({
                    "id": "w",
                    "port": 8443,
                    "server_name": "vpn.example.com",
                    "fingerprint": fingerprint,
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap()
        }
        for fp in [
            "go", "Go", "GO", "golang", "none", "off", "unsafe", "native", "raw", "", "unknown",
        ] {
            let err = vless_settings(fp)
                .build(&Link::SameServer)
                .unwrap_err()
                .to_string();
            assert!(err.contains("invalid fingerprint"), "{fp:?}: {err}");
            assert!(err.contains("chrome"), "{fp:?}: {err}");
        }
        for fp in [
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
            vless_settings(fp).build(&Link::SameServer).unwrap();
        }
    }

    #[test]
    fn build_validates() {
        let settings = socks_settings(json!({ "id": "a b", "port": 1080 }));
        assert!(settings.build(&Link::SameServer).is_err());
    }

    fn warp_settings(v: serde_json::Value) -> Result<ConnectorSettings, ApiError> {
        ConnectorSettings::from_json(ConnectorType::Warp, v.to_string().as_bytes())
    }

    fn warp(v: serde_json::Value) -> crate::Warp {
        let c = warp_settings(v).unwrap().build(&Link::SameServer).unwrap();
        assert!(c
            .inbound
            .as_any()
            .downcast_ref::<crate::WarpInbound>()
            .is_some());
        c.outbound
            .as_any()
            .downcast_ref::<crate::Warp>()
            .unwrap()
            .clone()
    }

    #[test]
    fn warp_existing_interface_is_outbound_only() {
        let settings = warp_settings(json!({
            "id": "warp", "mode": "existing-interface", "interface": "CloudflareWARP"
        }))
        .unwrap();
        assert_eq!(settings.kind(), ConnectorType::Warp);
        assert_eq!(settings.id(), "warp");
        assert_eq!(settings.port(), None);
        let c = settings.build(&Link::SameServer).unwrap();
        assert_eq!(c.outbound.kind(), "warp");
        let w = c.outbound.as_any().downcast_ref::<crate::Warp>().unwrap();
        assert_eq!(w.mode, crate::WarpMode::ExistingInterface);
        assert_eq!(w.interface.as_deref(), Some("CloudflareWARP"));
        assert!(w.wireguard.is_none());
        assert!(!w.fail_open);

        // `connector install` applies A's outbound only, not B's inbound.
        let steps = connector_steps_for(ConnectorType::Warp, "a", "b", false);
        assert_eq!(steps, vec![("a", ConnectorSide::Outbound)]);
        assert_eq!(
            connector_steps_for(ConnectorType::Socks5, "a", "b", false),
            connector_steps("a", "b", false)
        );
    }

    #[test]
    fn warp_native_wireguard_settings() {
        let w = warp(json!({
            "id": "warp",
            "mode": "warp-only",
            "wireguard": {
                "private_key": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
                "address": ["172.16.0.2/32"],
                "peer_public_key": "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=",
                "endpoint": "engage.cloudflareclient.com:2408",
                "reserved": [0, 0, 0]
            }
        }));
        let wg = w.wireguard.unwrap();
        assert_eq!(wg.allowed_ips(), vec!["0.0.0.0/0"]);
        assert!(!wg.has_ipv6());

        for bad in [
            json!({ "id": "warp", "mode": "warp-only" }),
            json!({ "id": "warp", "mode": "warp-only", "wireguard": { "private_key": "x", "address": ["172.16.0.2/32"], "peer_public_key": "x", "endpoint": "h:1" } }),
            json!({ "id": "warp", "mode": "warp-only", "wireguard": { "private_key": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", "address": ["172.16.0.2/32"], "peer_public_key": "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=", "endpoint": "h:1", "reserved": [1, 2] } }),
            json!({ "id": "warp", "mode": "warp-only", "wireguard": { "private_key": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", "address": ["172.16.0.2/32"], "peer_public_key": "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=", "endpoint": "h:1" }, "fail_open": true }),
            json!({ "id": "warp", "mode": "warp-only", "interface": "warp0", "wireguard": { "private_key": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=", "address": ["172.16.0.2/32"], "peer_public_key": "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=", "endpoint": "h:1" } }),
        ] {
            let err = warp_settings(bad.clone())
                .unwrap()
                .build(&Link::SameServer)
                .unwrap_err()
                .to_string();
            assert!(!err.is_empty(), "{bad}");
        }
    }

    #[test]
    fn warp_ends() {
        for (a, b, ok) in [
            (crate::Protocol::Xray, crate::Protocol::Xray, true),
            (crate::Protocol::SingBox, crate::Protocol::Xray, true),
            (crate::Protocol::AmneziaWg, crate::Protocol::Xray, false),
        ] {
            assert_eq!(
                ConnectorType::Warp.check_ends(a, b, true).is_ok(),
                ok,
                "{a} {b}"
            );
        }
    }
}
