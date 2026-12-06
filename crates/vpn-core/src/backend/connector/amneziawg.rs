//! The two ends of an amneziawg connector, which lets the clients of an AmneziaWG interface
//! enter a sing-box or xray instance on the same server, so that instance's routing (split
//! routing included) applies to them:
//!
//! - [`AwgTun`] (B, the inbound): a tun interface the instance creates and takes packets from;
//! - [`AwgPolicyRoute`] (A, the outbound): policy routing on the AmneziaWG side that sends the
//!   packets arriving from its clients into that tun (see `awg_route`).

use std::any::Any;
use std::net::Ipv4Addr;

use super::Bound;
use crate::backend::{is_name, MIN_MTU};
use crate::error::{config_err, BackendError};

/// Highest `ip rule` priority the connector may use: 32766 is the rule that looks up `main`,
/// which the connector's rule has to come before.
pub const MAX_RULE_PRIORITY: u32 = 32765;

/// A tun interface for the AmneziaWG clients' packets, created by the sing-box or xray instance
/// that plays B. It never routes anything itself (no `auto_route`): only the policy routing of
/// the other end sends packets into it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwgTun {
    /// Interface name, at most 15 characters (IFNAMSIZ).
    pub name: String,
    /// IPv4 address of the interface with its prefix, e.g. `172.19.0.1/30`. Also what
    /// AmneziaWG's NAT rewrites its clients' source addresses to, as the packets leave into
    /// the tun.
    pub address: String,
    pub mtu: u16,
}

/// Policy routing on the AmneziaWG server: packets arriving on the AmneziaWG interface (the
/// backend's own) are looked up in `table`, whose default route goes into the tun.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AwgPolicyRoute {
    /// The tun interface B creates ([`AwgTun::name`]).
    pub tun: String,
    pub table: u32,
    /// Priority of the `ip rule`: it has to come before the rule that looks up `main`.
    pub priority: u32,
    /// Keep a blackhole default route in `table`, so while the tun is gone (B stopped or
    /// restarting) the clients get no internet instead of leaving the server directly.
    pub fail_closed: bool,
}

/// A Linux interface name the connector may use: at most 15 characters (IFNAMSIZ is 16 with
/// the NUL), letters, digits, `.`, `_` and `-`.
pub(crate) fn validate_interface_name(name: &str) -> Result<(), BackendError> {
    if !is_name(name, 15, &['.', '_', '-']) || name == "." || name == ".." {
        return Err(config_err(format!(
            "invalid tun interface name {name:?}: at most 15 letters, digits, '.', '_' and '-'"
        )));
    }
    Ok(())
}

/// An IPv4 address with a prefix length, e.g. `172.19.0.1/30`.
pub(crate) fn parse_ipv4_cidr(s: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip, len) = s.split_once('/')?;
    let ip: Ipv4Addr = ip.parse().ok()?;
    let len: u8 = len.parse().ok()?;
    (1..=32).contains(&len).then_some((ip, len))
}

impl Bound for AwgTun {
    fn kind(&self) -> &'static str {
        "amneziawg tun"
    }

    fn validate(&self) -> Result<(), BackendError> {
        validate_interface_name(&self.name)?;
        let Some((ip, _)) = parse_ipv4_cidr(&self.address) else {
            return Err(config_err(format!(
                "invalid tun address {:?}: expected an IPv4 address with a prefix, e.g. 172.19.0.1/30",
                self.address
            )));
        };
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() || ip.is_broadcast() {
            return Err(config_err(format!(
                "tun address {:?} can't be an interface address",
                self.address
            )));
        }
        if self.mtu < MIN_MTU {
            return Err(config_err(format!("tun mtu must be at least {MIN_MTU}")));
        }
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

impl Bound for AwgPolicyRoute {
    fn kind(&self) -> &'static str {
        "amneziawg policy routing"
    }

    fn validate(&self) -> Result<(), BackendError> {
        validate_interface_name(&self.tun)?;
        // 253, 254 and 255 are the kernel's `default`, `main` and `local` tables.
        if self.table == 0 || (253..=255).contains(&self.table) || self.table > i32::MAX as u32 {
            return Err(config_err(format!(
                "invalid routing table {}: expected 1-2147483647, not 253-255 (default, main, local)",
                self.table
            )));
        }
        if !(1..=MAX_RULE_PRIORITY).contains(&self.priority) {
            return Err(config_err(format!(
                "invalid ip rule priority {}: expected 1-{MAX_RULE_PRIORITY}, before the rule \
                 that looks up main",
                self.priority
            )));
        }
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
pub(crate) fn sample_tun() -> AwgTun {
    AwgTun {
        name: "awg-sb".into(),
        address: "172.19.0.1/30".into(),
        mtu: 1420,
    }
}

#[cfg(test)]
pub(crate) fn sample_route() -> AwgPolicyRoute {
    AwgPolicyRoute {
        tun: "awg-sb".into(),
        table: 100,
        priority: 100,
        fail_closed: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_validation() {
        sample_tun().validate().unwrap();
        let with = |f: fn(&mut AwgTun)| {
            let mut tun = sample_tun();
            f(&mut tun);
            tun.validate()
        };
        assert!(with(|t| t.name = "sixteen-chars-xx".into()).is_err());
        assert!(with(|t| t.name = "fifteen-chars-x".into()).is_ok());
        assert!(with(|t| t.name = "a/b".into()).is_err());
        assert!(with(|t| t.name = "..".into()).is_err());
        assert!(with(|t| t.name = String::new()).is_err());
        for bad in [
            "172.19.0.1",
            "172.19.0.1/33",
            "172.19.0.1/0",
            "172.19.0/30",
            "fd00::1/64",
            "0.0.0.0/30",
            "127.0.0.1/8",
            "",
        ] {
            let mut tun = sample_tun();
            tun.address = bad.into();
            assert!(tun.validate().is_err(), "{bad}");
        }
        assert!(with(|t| t.mtu = 500).is_err());
    }

    #[test]
    fn route_validation() {
        sample_route().validate().unwrap();
        let with = |f: fn(&mut AwgPolicyRoute)| {
            let mut route = sample_route();
            f(&mut route);
            route.validate()
        };
        for table in [0, 253, 254, 255, 1 << 31] {
            let mut route = sample_route();
            route.table = table;
            assert!(route.validate().is_err(), "table {table}");
        }
        assert!(with(|r| r.table = 1).is_ok());
        assert!(with(|r| r.priority = 0).is_err());
        assert!(with(|r| r.priority = 32766).is_err());
        assert!(with(|r| r.priority = 32765).is_ok());
        assert!(with(|r| r.tun = "much-too-long-name".into()).is_err());
    }
}
