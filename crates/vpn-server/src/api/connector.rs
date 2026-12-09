use serde::{Deserialize, Serialize};

use super::{ConnectorType, NodeProtocol};
/// One end of a connector: a protocol installed on a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorEndSpec {
    pub node: String,
    /// [`NodeProtocol::id`]; it says which backend (and xray instance) gets this end.
    pub protocol: String,
}

/// Chain two protocols, like `matswuuu-vpn connector install`: traffic leaving `a` goes on
/// to `b`. B's inbound is applied first, then A's outbound. Both ends may be on one node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorSpec {
    #[serde(rename = "type")]
    pub kind: ConnectorType,
    /// Connector settings, as in `configs/connectors` (without a `type` field).
    pub settings: serde_json::Value,
    pub a: ConnectorEndSpec,
    pub b: ConnectorEndSpec,
}

/// A protocol just installed on its node (`POST /nodes/{id}/protocols`): the protocol, and
/// what the install had to say.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolInstalled {
    #[serde(flatten)]
    pub protocol: NodeProtocol,
    /// What didn't stop the install but is worth knowing, one line each: e.g. what its ports
    /// were opened in on the node, or why they couldn't be. Older servers send none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// An installed connector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorResult {
    pub id: String,
    /// What was applied where, in order, e.g. `inbound on vps-b (xray)`, with what each step
    /// had to say after a colon (`...: opened TCP 20000 in the server's firewall (iptables)`).
    pub steps: Vec<String>,
}

/// A connector this server installed, as remembered: which protocol sends traffic on (`a`)
/// to which (`b`). It holds none of the connector's secrets. Forgetting it changes nothing on
/// the nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledConnector {
    pub id: String,
    /// The connector's own id (its settings' `id`), which names what it added to the configs.
    pub name: String,
    #[serde(rename = "type")]
    pub kind: ConnectorType,
    pub a: ConnectorEndSpec,
    pub b: ConnectorEndSpec,
    /// Port B listens on, for the connector types that have one.
    #[serde(default)]
    pub port: Option<u16>,
}

impl InstalledConnector {
    /// Whether one end is `protocol` of `node` (any protocol of it with `None`).
    pub fn touches(&self, node: &str, protocol: Option<&str>) -> bool {
        let at =
            |end: &ConnectorEndSpec| end.node == node && protocol.is_none_or(|p| end.protocol == p);
        at(&self.a) || at(&self.b)
    }

    /// Whether installing `newer` overwrote what this one added: both have the same name, so
    /// the same tags, and `newer` put its outbound where this one has its outbound, or its
    /// inbound where this one has its inbound (a connector within one protocol has both).
    pub fn replaced_by(&self, newer: &Self) -> bool {
        self.name == newer.name && (self.a == newer.a || self.b == newer.b)
    }
}
