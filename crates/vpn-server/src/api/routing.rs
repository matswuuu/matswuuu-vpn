use serde::{Deserialize, Serialize};

use super::{BlockedInRegion, DnsSettings, ServiceRule};
/// Split routing on a sing-box protocol (the entry): private addresses and Region sites (TLDs,
/// `geosite-category-ru`, `geoip-ru`) go out directly, as in the entry's settings file; the
/// rest goes to the exit in the destination's country, else to `default`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingSpec {
    pub exits: Vec<RoutingExitSpec>,
    #[serde(default)]
    pub default: RoutingDefault,
    /// sing-geosite lists that go to the first listed country with an exit, e.g. `openai` →
    /// `US`. None by default.
    #[serde(default)]
    pub services: Vec<ServiceRule>,
    /// Region domains are resolved by the entry (or `dns.direct`), the rest over DoH through
    /// the default exit.
    #[serde(default)]
    pub dns: DnsSettings,
    /// Sites blocked in region: checked before any region check, by domain and address, to a
    /// foreign exit. See [`vpn_core::backend::singbox::routing::BlockedInRegion`].
    #[serde(default)]
    pub blocked_in_region: BlockedInRegion,
    /// Sites reachable only from inside region: checked before Region checks; `direct` /
    /// `region_gateway`.
    #[serde(default)]
    pub available_only_inside: Vec<String>,
    /// Separate Region gateway (an existing outbound tag or `direct`); `None` = `direct`.
    /// Blocked-in-region sites still go to a foreign exit; generated `exit-*` can't be used.
    #[serde(default)]
    pub region_gateway: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum RoutingExitSpec {
    /// An xray, sing-box or AmneziaWG protocol of another node (AmneziaWG: the entry connects
    /// natively, as a sing-box-extended `wireguard` endpoint with `amnezia` options). It gets
    /// a protocol user, named
    /// `exit-<entry node>` and owned by no account, that the entry connects as; it is kept
    /// while the exit is, so its secrets stay the same. Its country is the node's.
    Node {
        node: String,
        protocol: String,
        /// Inbound of the exit to add the user to; the first user inbound by default. It must
        /// be one sing-box(-extended) can reach (not mKCP). Ignored for AmneziaWG.
        #[serde(default)]
        inbound: Option<String>,
    },
    /// A connector installed through this server ([`InstalledConnector::id`]) whose output
    /// (`a`) is the entry: traffic goes through it to its other end.
    Connector {
        connector: String,
        /// Defaults to the country of the connector's other end (`b`).
        #[serde(default)]
        country: Option<String>,
    },
}

impl RoutingExitSpec {
    /// Whether this exit is `protocol` of `node` (any protocol of it with `None`).
    pub fn on(&self, node: &str, protocol: Option<&str>) -> bool {
        match self {
            Self::Node {
                node: n,
                protocol: p,
                ..
            } => n == node && protocol.is_none_or(|protocol| p == protocol),
            Self::Connector { .. } => false,
        }
    }
}

/// Where traffic no rule picks an exit for goes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RoutingDefault {
    /// The fastest exit (a urltest over all of them).
    #[default]
    Auto,
    /// The (first) exit on this node.
    Node(String),
    /// The exit through this connector.
    Connector(String),
    /// The exit, or the fastest exit, in this country.
    Country(String),
}

/// The split routing of one entry and what its last application did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Routing {
    /// The entry: a sing-box protocol of a node.
    pub node: String,
    pub protocol: String,
    pub spec: RoutingSpec,
    /// The exits as last applied, in the order of `spec.exits`.
    #[serde(default)]
    pub exits: Vec<RoutingExit>,
    /// `route.final` as last applied.
    #[serde(default, rename = "final", skip_serializing_if = "Option::is_none")]
    pub final_tag: Option<String>,
    /// Why applying it again (after an exit changed) failed, if it did. Cleared by the next
    /// successful application.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// What didn't stop it but may need attention, e.g. an exit whose country is unknown.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Hash of the configuration last applied, so it is only applied again when it changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied: Option<String>,
}

impl Routing {
    /// Whether one of its exits, or its entry, is `protocol` of `node` (any with `None`).
    pub fn touches(&self, node: &str, protocol: Option<&str>) -> bool {
        let entry = self.node == node && protocol.is_none_or(|p| self.protocol == p);
        entry || self.spec.exits.iter().any(|e| e.on(node, protocol))
    }
}

/// One exit as applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingExit {
    /// Its outbound tag on the entry, `exit-<name>`.
    pub tag: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// For node exits: the node, the protocol and the [`ProtocolUser::id`] the entry
    /// connects as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// For connector exits: the [`InstalledConnector::id`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connector: Option<String>,
}
