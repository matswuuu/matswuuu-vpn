//! Connectors link protocol instances so traffic can hop between them: from one server to the
//! next (multi-node chains), or between instances on the same server.
//!
//! A [`Connector`] has two [`Bound`]s: `outbound` is how the upstream instance sends traffic on,
//! `inbound` is how the downstream instance receives it. Each backend applies the side it plays
//! with [`VpnBackend::apply_connector`](super::VpnBackend::apply_connector). For example, a
//! socks5 + socks5 connector between xray servers A and B adds a socks5 outbound to A (pointing
//! at B) and a socks5 inbound to B.

mod amneziawg;
mod interface;
mod socks5;
mod vless;
mod warp;

use std::any::Any;
use std::fmt;

use serde_json::Value;
use vpn_i18n::tr;

use super::is_name;
use crate::error::{config_err, BackendError};

#[cfg(test)]
pub(crate) use amneziawg::{sample_route as sample_awg_route, sample_tun as sample_awg_tun};
pub use amneziawg::{AwgPolicyRoute, AwgTun, MAX_RULE_PRIORITY};
pub use interface::LinuxInterface;
pub use socks5::{Socks5, Socks5Auth};
#[cfg(test)]
pub(crate) use vless::{sample as sample_vless, sample_kcp as sample_vless_kcp};
pub use vless::{VlessKcp, VlessReality};
#[cfg(test)]
pub(crate) use warp::sample as sample_warp;
pub use warp::{mode_name as warp_mode_name, Warp, WarpInbound, WarpMode, WarpWireGuard};

/// One end of a [`Connector`]: a protocol-neutral description of how traffic leaves or enters
/// an instance. Backends translate the bounds they support into their own config (finding the
/// concrete type with [`Bound::as_any`]) and reject the rest as unsupported.
pub trait Bound: fmt::Debug + Send + Sync {
    /// Short name for messages, e.g. `socks5`.
    fn kind(&self) -> &'static str;
    fn validate(&self) -> Result<(), BackendError>;
    fn as_any(&self) -> &dyn Any;
}

#[derive(Debug)]
pub struct Connector {
    /// Names what a backend adds for this connector, so applying it again replaces that.
    pub id: String,
    /// How traffic enters the downstream instance.
    pub inbound: Box<dyn Bound>,
    /// How traffic leaves the upstream instance.
    pub outbound: Box<dyn Bound>,
}

/// The error for a bound `backend` can't play as `direction` (`inbound` or `outbound`).
pub(crate) fn unsupported(backend: &str, bound: &dyn Bound, direction: &str) -> BackendError {
    BackendError::Unsupported(tr!(
        "{backend} has no {} {direction} connector",
        bound.kind()
    ))
}

/// Tag of the outbound that is the default route (the first one) before a connector outbound
/// takes its place: where a connector with both sides sends its own inbound's traffic.
pub(crate) fn default_outbound_tag(outbounds: &[Value]) -> Result<String, BackendError> {
    match outbounds.first() {
        Some(first) => first
            .get("tag")
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| {
                config_err(tr!(
                    "the first outbound needs a tag to route the connector's inbound to it"
                ))
            }),
        None => Err(config_err(tr!(
            "connector with both sides needs another outbound for its inbound traffic"
        ))),
    }
}

impl Connector {
    /// Tag of the inbound a backend adds for this connector.
    pub(crate) fn inbound_tag(&self) -> String {
        format!("connector-{}-in", self.id)
    }

    /// Tag of the outbound a backend adds for this connector.
    pub(crate) fn outbound_tag(&self) -> String {
        format!("connector-{}-out", self.id)
    }

    pub fn new(
        id: impl Into<String>,
        inbound: impl Bound + 'static,
        outbound: impl Bound + 'static,
    ) -> Self {
        Self {
            id: id.into(),
            inbound: Box::new(inbound),
            outbound: Box::new(outbound),
        }
    }

    pub fn validate(&self) -> Result<(), BackendError> {
        if !is_name(&self.id, 48, &['.', '_', '-']) {
            return Err(config_err(tr!("invalid connector id: {:?}", self.id)));
        }
        self.inbound.validate()?;
        self.outbound.validate()
    }
}

/// Which end of a connector an instance plays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorSide {
    /// Receive traffic through `connector.inbound`.
    Inbound,
    /// Send traffic on through `connector.outbound`.
    Outbound,
    /// Both ends live in this instance.
    Both,
}

impl ConnectorSide {
    pub fn has_inbound(self) -> bool {
        matches!(self, Self::Inbound | Self::Both)
    }

    pub fn has_outbound(self) -> bool {
        matches!(self, Self::Outbound | Self::Both)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_checks_id_and_bounds() {
        let ok = Connector::new(
            "a-to-b",
            Socks5::new("0.0.0.0", 1080),
            Socks5::new("10.0.0.2", 1080),
        );
        ok.validate().unwrap();

        let bad_id = Connector::new(
            "a b",
            Socks5::new("0.0.0.0", 1080),
            LinuxInterface::new("wg0"),
        );
        assert!(bad_id.validate().is_err());

        let bad_bound = Connector::new("x", Socks5::new("0.0.0.0", 0), LinuxInterface::new("wg0"));
        assert!(bad_bound.validate().is_err());
    }
}
