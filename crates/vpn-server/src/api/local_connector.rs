use serde::{Deserialize, Serialize};

use super::{BlockedInRegion, DnsSettings, ServiceRule};

/// How a device of an account connects: a "local connector", drawn on the network map from the
/// *This device* node. It belongs to one account and is shared by all of that account's
/// devices (any of them can connect through it). The server only keeps it; the app builds the
/// device's core configs from it and the account's protocol users when it connects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalConnector {
    pub id: String,
    /// The account it belongs to ([`Account::id`]).
    pub account: String,
    pub name: String,
    pub mode: LocalConnectorMode,
}

/// Create or change a local connector (`POST /local-connectors`, `PUT /local-connectors/{id}`).
/// It is always the caller's own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConnectorSpec {
    /// 1-64 characters, no control characters.
    pub name: String,
    pub mode: LocalConnectorMode,
}

/// What a local connector does with the device's traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
// Few and short-lived: plain variants are simpler to build and match than a boxed one.
#[allow(clippy::large_enum_variant)]
pub enum LocalConnectorMode {
    /// Everything through one protocol user of the account, with that protocol's own core
    /// (what *Connect* always did).
    Simple {
        /// [`ProtocolUser::id`], owned by the connector's account.
        user: String,
    },
    /// sing-box on the device: private addresses and Region sites go out directly, the rest
    /// through exits (protocol users of the account) chosen by the destination's country, as
    /// split routing does on a sing-box entry node (see [`super::RoutingSpec`]).
    Split(LocalSplitSpec),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalSplitSpec {
    /// [`ProtocolUser::id`]s owned by the connector's account, at least one, each once. An
    /// exit's country is its node's.
    pub exits: Vec<String>,
    #[serde(default)]
    pub default: LocalSplitDefault,
    /// sing-geosite lists that go to the first listed country with an exit.
    #[serde(default)]
    pub services: Vec<ServiceRule>,
    #[serde(default)]
    pub dns: DnsSettings,
    /// Sites blocked in region, sent to a foreign exit before any Region check. Its `target`
    /// must be empty: they go to the default exit.
    #[serde(default)]
    pub blocked_in_region: BlockedInRegion,
    /// Domain suffixes reachable only from inside the region: they go out directly.
    #[serde(default)]
    pub available_only_inside: Vec<String>,
}

/// Where traffic no rule picks an exit for goes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LocalSplitDefault {
    /// The fastest exit (a urltest over all of them).
    #[default]
    Auto,
    /// This exit ([`ProtocolUser::id`], one of `exits`).
    User(String),
    /// The exit, or the fastest exit, in this country.
    Country(String),
}

impl LocalConnector {
    /// Longest name, in characters.
    pub const MAX_NAME: usize = 64;
}

impl LocalConnectorMode {
    /// The protocol users it connects through.
    pub fn users(&self) -> Vec<&str> {
        match self {
            Self::Simple { user } => vec![user.as_str()],
            Self::Split(s) => s.exits.iter().map(String::as_str).collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_are_tagged() {
        let simple: LocalConnectorSpec =
            serde_json::from_str(r#"{"name":"Phone","mode":{"kind":"simple","user":"u1"}}"#)
                .unwrap();
        assert_eq!(simple.mode.users(), ["u1"]);
        let split: LocalConnectorSpec = serde_json::from_str(
            r#"{"name":"Split","mode":{"kind":"split","exits":["u1","u2"],"default":{"country":"NL"}}}"#,
        )
        .unwrap();
        let LocalConnectorMode::Split(s) = &split.mode else {
            panic!("{split:?}")
        };
        assert_eq!(s.default, LocalSplitDefault::Country("NL".into()));
        assert!(s.dns.resolve);
        assert_eq!(split.mode.users(), ["u1", "u2"]);
        let v = serde_json::to_value(&split).unwrap();
        assert_eq!(v["mode"]["kind"], "split");
        assert_eq!(v["mode"]["default"], serde_json::json!({ "country": "NL" }));
    }
}
