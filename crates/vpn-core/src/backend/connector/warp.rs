//! A Cloudflare WARP output: either an existing WARP interface (the WARP client or
//! `wgcf`/`warp-cli` already runs it) or a WireGuard endpoint the backend dials itself.
//!
//! WARP is an outbound only. [`WarpInbound`] is the unused other end of the [`Connector`] that
//! carries it, so `connector install` can keep its two-bound model; no backend ever applies it.
//!
//! Traffic that can't leave through WARP is blocked, never sent out directly: the generated
//! routing uses a `block` outbound (xray `blackhole`, sing-box `block`) as its fallback. WARP
//! never falls back to `freedom`/`direct`, and no rule sends WARP traffic back to the entry
//! address.

use std::any::Any;
use std::fmt;
use std::net::IpAddr;
use vpn_i18n::tr;

use serde::{Deserialize, Serialize};

use super::Bound;
use crate::backend::{is_name, keys, validate_host, MIN_MTU};
use crate::error::{config_err, BackendError};
use crate::runner::CommandRunner;

/// How WARP is reached and how the generated routing uses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WarpMode {
    /// Bind to an interface a WARP client already runs, e.g. `CloudflareWARP` or `wgcf`.
    ExistingInterface,
    /// Send everything through WARP.
    WarpOnly,
    /// Prefer the gateway outbound, with WARP as the other live member.
    GatewayFallback,
    /// Prefer WARP, with the gateway outbound as the other live member.
    WarpFallback,
    /// Russian destinations directly, everything else through WARP.
    RussianDirectRestWarp,
}

impl WarpMode {
    /// Whether this mode dials a WireGuard endpoint itself (all but the existing interface).
    pub fn uses_wireguard(self) -> bool {
        self != Self::ExistingInterface
    }

    /// Whether this mode selects between WARP and a gateway outbound.
    pub fn has_gateway(self) -> bool {
        matches!(self, Self::GatewayFallback | Self::WarpFallback)
    }
}

/// WireGuard credentials of a WARP endpoint, as `wgcf`/`warp-cli` print them (or the
/// `[Interface]`/`[Peer]` of their profile). Nothing here is registered with Cloudflare:
/// provisioning is external, so no WARP API call is made.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarpWireGuard {
    /// base64 private key (`PrivateKey`).
    pub private_key: String,
    /// Interface addresses with their prefix, e.g. `172.16.0.2/32`.
    pub address: Vec<String>,
    /// The WARP peer's base64 public key.
    pub peer_public_key: String,
    /// The WARP peer's `host:port`.
    pub endpoint: String,
    #[serde(default)]
    pub preshared_key: Option<String>,
    /// The three WireGuard reserved bytes WARP uses.
    #[serde(default)]
    pub reserved: Option<Vec<u8>>,
    #[serde(default)]
    pub mtu: Option<u16>,
    /// Routes through the peer. Defaults to both families carried by `address`
    /// (`0.0.0.0/0`, and `::/0` only when an IPv6 address is configured).
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

/// Keys are hidden: this ends up in `ConnectorSettings`/`Warp` debug output.
impl fmt::Debug for WarpWireGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use crate::backend::redact::HIDDEN;
        f.debug_struct("WarpWireGuard")
            .field("private_key", &HIDDEN)
            .field("address", &self.address)
            .field("peer_public_key", &self.peer_public_key)
            .field("endpoint", &self.endpoint)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| HIDDEN),
            )
            .field("reserved", &self.reserved)
            .field("mtu", &self.mtu)
            .field("allowed_ips", &self.allowed_ips)
            .finish()
    }
}

impl WarpWireGuard {
    /// The interface addresses (IP with prefix).
    pub fn addresses(&self) -> Vec<String> {
        self.address.clone()
    }

    /// `(host, port)` of [`endpoint`](Self::endpoint), the host without IPv6 brackets.
    pub fn endpoint_parts(&self) -> (&str, &str) {
        self.endpoint
            .rsplit_once(':')
            .map_or((self.endpoint.as_str(), ""), |(host, port)| {
                (host.trim_start_matches('[').trim_end_matches(']'), port)
            })
    }

    /// Whether the interface has an IPv6 address, so WARP can carry IPv6.
    pub fn has_ipv6(&self) -> bool {
        self.address.iter().any(|a| {
            a.split_once('/')
                .map_or(a.as_str(), |(ip, _)| ip)
                .parse::<IpAddr>()
                .is_ok_and(|ip| ip.is_ipv6())
        })
    }

    /// `allowed_ips`, or the default for the address families in `address`.
    pub fn allowed_ips(&self) -> Vec<String> {
        if !self.allowed_ips.is_empty() {
            return self.allowed_ips.clone();
        }
        let mut ips = vec!["0.0.0.0/0".to_string()];
        if self.has_ipv6() {
            ips.push("::/0".into());
        }
        ips
    }
}

/// A WARP output. `gateway` is the outbound tag of the other member of the fallback modes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Warp {
    pub mode: WarpMode,
    /// Interface for [`WarpMode::ExistingInterface`], e.g. `CloudflareWARP`.
    #[serde(default)]
    pub interface: Option<String>,
    /// Outbound tag of the gateway for [`WarpMode::GatewayFallback`] /
    /// [`WarpMode::WarpFallback`]. When absent, the outbound that was the default before the
    /// connector is used.
    #[serde(default)]
    pub gateway: Option<String>,
    /// WireGuard credentials, for every mode but [`WarpMode::ExistingInterface`].
    #[serde(default)]
    pub wireguard: Option<WarpWireGuard>,
    /// Accepted only as `false`: a WARP output never leaves traffic to the entry's direct path.
    #[serde(default)]
    pub fail_open: bool,
}

fn validate_cidr(s: &str, allow_zero: bool) -> Result<(), BackendError> {
    let err = || {
        config_err(tr!(
            "invalid address {s:?}: expected an IP address with a prefix, e.g. 172.16.0.2/32"
        ))
    };
    let (ip, len) = s.split_once('/').ok_or_else(err)?;
    let ip: IpAddr = ip.parse().map_err(|_| err())?;
    let len: u8 = len.parse().map_err(|_| err())?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if len > max || (!allow_zero && len == 0) {
        return Err(err());
    }
    Ok(())
}

fn validate_endpoint(endpoint: &str) -> Result<(), BackendError> {
    match endpoint.rsplit_once(':') {
        Some((host, port)) if validate_host(host).is_ok() && port.parse::<u16>().is_ok() => Ok(()),
        _ => Err(config_err(tr!(
            "invalid WARP endpoint {endpoint:?}: expected host:port"
        ))),
    }
}

impl WarpWireGuard {
    fn validate(&self) -> Result<(), BackendError> {
        let err = |msg: String| Err(BackendError::Config(tr!("WARP WireGuard settings: {msg}")));
        if keys::wg_key_bytes(&self.private_key).is_none() {
            return err(tr!("private_key is not a 32-byte base64 WireGuard key"));
        }
        if keys::wg_key_bytes(&self.peer_public_key).is_none() {
            return err(tr!("peer_public_key is not a 32-byte base64 WireGuard key"));
        }
        if self
            .preshared_key
            .as_deref()
            .is_some_and(|k| keys::wg_key_bytes(k).is_none())
        {
            return err(tr!("preshared_key is not a 32-byte base64 WireGuard key"));
        }
        if self.address.is_empty() {
            return err(tr!("address must list at least one interface address"));
        }
        for address in &self.address {
            validate_cidr(address, false)?;
        }
        validate_endpoint(&self.endpoint)?;
        if self.reserved.as_ref().is_some_and(|bytes| bytes.len() != 3) {
            return err(tr!("reserved must be exactly three bytes"));
        }
        if self.mtu.is_some_and(|mtu| mtu < MIN_MTU) {
            return err(tr!("mtu must be at least {MIN_MTU}"));
        }
        for ip in &self.allowed_ips {
            validate_cidr(ip, true)?;
        }
        Ok(())
    }
}

impl Warp {
    /// Check what only the machine knows: an `existing-interface` WARP interface must be
    /// there (`ip link show`). Native WireGuard needs nothing running beforehand.
    pub async fn check(&self, runner: &dyn CommandRunner) -> Result<(), BackendError> {
        if self.mode == WarpMode::ExistingInterface {
            let name = self.interface.as_deref().unwrap_or_default();
            runner
                .run(
                    "ip",
                    &["link".to_string(), "show".to_string(), name.to_string()],
                )
                .await?
                .check(tr!("ip link show {name}"))?;
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), BackendError> {
        let err = |msg: String| Err(BackendError::Config(tr!("WARP connector: {msg}")));
        if self.fail_open {
            return Err(config_err(tr!(
                "WARP connector never fails open: fail_open must be false, so traffic that \
                 can't leave through WARP is blocked instead of leaving directly"
            )));
        }
        match self.mode {
            WarpMode::ExistingInterface => {
                let Some(name) = &self.interface else {
                    return err(tr!("mode existing-interface needs interface"));
                };
                if !is_name(name, 15, &['.', '_', '-']) || name == "." || name == ".." {
                    return err(tr!(
                        "invalid interface name {name:?}: at most 15 letters, digits, '.', '_' and '-'"
                    ));
                }
                if self.wireguard.is_some() {
                    return err(tr!("interface and wireguard exclude each other"));
                }
                if self.gateway.is_some() {
                    return err(tr!("mode existing-interface has no gateway"));
                }
            }
            mode => {
                if self.interface.is_some() {
                    return err(tr!("wireguard and interface exclude each other"));
                }
                if self.wireguard.is_none() {
                    return err(tr!(
                        "mode {} needs wireguard credentials (from wgcf or warp-cli), or use \
                         existing-interface",
                        mode_name(mode)
                    ));
                }
                if mode.has_gateway() {
                    if let Some(gateway) = &self.gateway {
                        if !is_name(gateway, 64, &['.', '_', '-']) {
                            return err(tr!("invalid gateway tag {gateway:?}"));
                        }
                    }
                } else if self.gateway.is_some() {
                    return err(tr!("mode {} has no gateway", mode_name(mode)));
                }
            }
        }
        if let Some(wg) = &self.wireguard {
            wg.validate()?;
        }
        Ok(())
    }
}

/// The mode as in settings files, e.g. `warp-only`.
pub fn mode_name(mode: WarpMode) -> &'static str {
    match mode {
        WarpMode::ExistingInterface => "existing-interface",
        WarpMode::WarpOnly => "warp-only",
        WarpMode::GatewayFallback => "gateway-fallback",
        WarpMode::WarpFallback => "warp-fallback",
        WarpMode::RussianDirectRestWarp => "russian-direct-rest-warp",
    }
}

impl Bound for Warp {
    fn kind(&self) -> &'static str {
        "warp"
    }

    fn validate(&self) -> Result<(), BackendError> {
        Self::validate(self)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The unused inbound end of a WARP connector: WARP is outbound only. Backends reject it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WarpInbound;

impl Bound for WarpInbound {
    fn kind(&self) -> &'static str {
        "warp (outbound only)"
    }

    fn validate(&self) -> Result<(), BackendError> {
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
pub(crate) fn sample() -> Warp {
    Warp {
        mode: WarpMode::WarpOnly,
        interface: None,
        gateway: None,
        wireguard: Some(WarpWireGuard {
            private_key: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=".into(),
            address: vec!["172.16.0.2/32".into(), "2606:4700:110::2/128".into()],
            peer_public_key: "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA=".into(),
            endpoint: "engage.cloudflareclient.com:2408".into(),
            preshared_key: None,
            reserved: Some(vec![0, 0, 0]),
            mtu: Some(1280),
            allowed_ips: Vec::new(),
        }),
        fail_open: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_modes() {
        sample().validate().unwrap();

        let existing = Warp {
            mode: WarpMode::ExistingInterface,
            interface: Some("CloudflareWARP".into()),
            wireguard: None,
            ..sample()
        };
        existing.validate().unwrap();
        for bad in [
            Warp {
                interface: None,
                ..existing.clone()
            },
            Warp {
                interface: Some("much-too-long-name".into()),
                ..existing.clone()
            },
            Warp {
                interface: Some("warp0".into()),
                wireguard: sample().wireguard,
                ..existing.clone()
            },
            Warp {
                interface: Some("warp0".into()),
                gateway: Some("exit".into()),
                ..existing
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
        }

        for mode in [
            WarpMode::WarpOnly,
            WarpMode::GatewayFallback,
            WarpMode::WarpFallback,
            WarpMode::RussianDirectRestWarp,
        ] {
            let mut warp = Warp { mode, ..sample() };
            warp.validate().unwrap();
            warp.wireguard = None;
            assert!(warp.validate().is_err(), "{mode:?} without credentials");
            let warp = Warp {
                mode,
                gateway: Some("exit-nl".into()),
                ..sample()
            };
            assert_eq!(warp.validate().is_ok(), mode.has_gateway(), "{mode:?}");
        }
    }

    #[test]
    fn fail_open_is_rejected() {
        let warp = Warp {
            fail_open: true,
            ..sample()
        };
        let err = warp.validate().unwrap_err().to_string();
        assert!(err.contains("fail_open"), "{err}");
    }

    #[test]
    fn wireguard_validation() {
        fn with(f: impl FnOnce(&mut WarpWireGuard)) -> Result<(), BackendError> {
            let mut wg = sample().wireguard.unwrap();
            f(&mut wg);
            wg.validate()
        }
        with(|_| {}).unwrap();
        for bad in ["short", "", "not base64!"] {
            assert!(with(|wg| wg.private_key = bad.into()).is_err(), "{bad}");
            assert!(with(|wg| wg.peer_public_key = bad.into()).is_err(), "{bad}");
        }
        assert!(with(|wg| wg.preshared_key = Some("short".into())).is_err());
        assert!(with(|wg| wg.address.clear()).is_err());
        assert!(with(|wg| wg.address = vec!["172.16.0.2".into()]).is_err());
        assert!(with(|wg| wg.address = vec!["172.16.0.2/33".into()]).is_err());
        assert!(with(|wg| wg.address = vec!["fd00::2/129".into()]).is_err());
        assert!(with(|wg| wg.endpoint = "engage.cloudflareclient.com".into()).is_err());
        assert!(with(|wg| wg.endpoint = "engage.cloudflareclient.com:0x".into()).is_err());
        assert!(with(|wg| wg.reserved = Some(vec![0, 0])).is_err());
        assert!(with(|wg| wg.mtu = Some(100)).is_err());
        assert!(with(|wg| wg.allowed_ips = vec!["nope".into()]).is_err());
        // Defaults follow the configured families.
        let wg = sample().wireguard.unwrap();
        assert_eq!(wg.allowed_ips(), vec!["0.0.0.0/0", "::/0"]);
        let mut v4 = wg.clone();
        v4.address = vec!["172.16.0.2/32".into()];
        assert_eq!(v4.allowed_ips(), vec!["0.0.0.0/0"]);
        assert!(!v4.has_ipv6());
        assert!(wg.has_ipv6());
    }

    #[tokio::test]
    async fn existing_interface_is_checked() {
        use crate::runner::CommandOutput;
        use crate::test_support::FakeRunner;
        let existing = Warp {
            mode: WarpMode::ExistingInterface,
            interface: Some("CloudflareWARP".into()),
            wireguard: None,
            ..sample()
        };
        let runner = FakeRunner::new(vec![CommandOutput::ok("")]);
        existing.check(&runner).await.unwrap();
        assert_eq!(
            runner.calls()[0],
            (
                "ip".into(),
                vec!["link".into(), "show".into(), "CloudflareWARP".into()]
            )
        );

        let down = FakeRunner::new(vec![CommandOutput::fail(1, "no such device")]);
        let err = existing.check(&down).await.unwrap_err();
        assert!(err.to_string().contains("CloudflareWARP"), "{err}");

        // A WireGuard endpoint needs nothing running beforehand.
        let runner = FakeRunner::new(vec![]);
        sample().check(&runner).await.unwrap();
        assert!(runner.calls().is_empty());
    }

    #[test]
    fn debug_hides_keys() {
        let mut warp = sample();
        warp.wireguard.as_mut().unwrap().preshared_key =
            Some("YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODk=".into());
        let text = format!("{warp:?}");
        assert!(!text.contains("MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="));
        assert!(!text.contains("YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODk="));
        // The peer's public key is not a secret.
        assert!(text.contains("ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA="));
        assert!(text.contains("engage.cloudflareclient.com:2408"));
        assert!(text.contains("172.16.0.2/32"));
    }

    #[test]
    fn mode_names_round_trip() {
        for mode in [
            WarpMode::ExistingInterface,
            WarpMode::WarpOnly,
            WarpMode::GatewayFallback,
            WarpMode::WarpFallback,
            WarpMode::RussianDirectRestWarp,
        ] {
            let json = serde_json::to_value(mode).unwrap();
            assert_eq!(json, mode_name(mode));
            assert_eq!(serde_json::from_value::<WarpMode>(json).unwrap(), mode);
        }
    }
}
