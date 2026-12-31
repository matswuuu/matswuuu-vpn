use serde::{Deserialize, Serialize};

use super::{double_option, DnsRecord, DnsRecordSpec, SshAuth};
use vpn_api::{InstallRequest, Protocol};
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeKind {
    /// The machine `vpn-server` runs on.
    Local,
    Ssh,
}

/// Create or change a node. On `PUT`, `auth: null` keeps the stored credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSpec {
    pub name: String,
    pub kind: NodeKind,
    #[serde(default)]
    pub host: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default = "default_ssh_user")]
    pub user: String,
    #[serde(default)]
    pub auth: Option<SshAuth>,
    /// Run commands with `sudo -n`.
    #[serde(default)]
    pub sudo: bool,
    /// Address put into client links; defaults to the node's DNS name once its record is
    /// made, then to `host`. Required for a local node without a DNS record unless every
    /// protocol user sets an address.
    #[serde(default)]
    pub public_host: Option<String>,
    /// An A record to point at the node, made right after it is added. `POST` only: change
    /// it with `PUT /nodes/{id}/dns`. If the DNS provider refuses, the node is added anyway
    /// and its record keeps the `error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsRecordSpec>,
    /// The node's country (ISO 3166-1 alpha-2), set by hand; split routing picks exits by it.
    /// `null` or `""` goes back to the detected one (see `POST /nodes/{id}/detect-country`).
    /// Left out, the stored setting stays.
    #[serde(
        default,
        deserialize_with = "double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub country: Option<Option<String>>,
    /// Total bytes allowed on the node, shared by every account using it. `null` or `0`
    /// removes the limit; left out, the stored one stays.
    #[serde(
        default,
        deserialize_with = "double_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub limit: Option<Option<u64>>,
}

pub fn default_ssh_port() -> u16 {
    22
}

pub fn default_ssh_user() -> String {
    "root".into()
}

/// How the server reaches a node. Only admins see it; secrets are never sent back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConnection {
    pub kind: NodeKind,
    pub host: String,
    pub port: u16,
    pub user: String,
    /// `"key"` or `"password"`.
    pub auth: String,
    pub sudo: bool,
    pub public_host: Option<String>,
    /// Trusted SSH host key fingerprint.
    pub host_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Node {
    pub id: String,
    pub name: String,
    pub protocols: Vec<NodeProtocol>,
    /// Admins only.
    #[serde(default)]
    pub connection: Option<NodeConnection>,
    /// Its DNS A record; admins only. Deleted when the node is removed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsRecord>,
    /// Country (ISO 3166-1 alpha-2): the one an admin set, else the detected one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// The country an admin set, if any; admins only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country_override: Option<String>,
    /// The country the node itself reported (see `POST /nodes/{id}/detect-country`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_country: Option<String>,
    /// Where its card is on the network map, the same for every account (only admins move
    /// it). `None` until it is moved there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<MapPosition>,
    /// Total bytes allowed on it, shared by every account using it; `None` is unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// Bytes counted on it so far.
    #[serde(default)]
    pub usage: u64,
}

/// A node card's top left corner on the network map, in map units.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapPosition {
    pub x: i32,
    pub y: i32,
}

/// Every node's place on the network map, by node id: it replaces the places there were.
/// Nodes left out are placed automatically; unknown ids are ignored.
pub type MapPositions = std::collections::BTreeMap<String, MapPosition>;

/// A backend installed on a node through this server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeProtocol {
    pub id: String,
    pub protocol: Protocol,
    /// Named xray instance (`xray@NAME`).
    #[serde(default)]
    pub instance: Option<String>,
    /// Config path, if not the default.
    #[serde(default)]
    pub config_path: Option<String>,
}

impl NodeProtocol {
    /// `xray`, `xray@relay`, `sing-box`.
    pub fn label(&self) -> String {
        match &self.instance {
            Some(instance) => format!("{}@{instance}", self.protocol),
            None => self.protocol.name().to_string(),
        }
    }

    /// Whether `other` is the same backend, instance and config path: installing one replaces
    /// the other.
    pub fn same_install(&self, other: &Self) -> bool {
        self.protocol == other.protocol
            && self.instance == other.instance
            && self.config_path == other.config_path
    }
}

/// Install a backend on a node, or reinstall it: a protocol with the same backend, instance
/// and config path is replaced (and keeps its users where the backend keeps them).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallSpec {
    #[serde(default)]
    pub instance: Option<String>,
    #[serde(default)]
    pub config_path: Option<String>,
    pub install: InstallRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKey {
    /// Fingerprint to trust (`SHA256:...`), or `null` to forget the trusted one.
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResult {
    /// OS and installed backends, as the node reported them.
    pub info: String,
}

/// Where to trace the route from a node to (`GET /nodes/{id}/trace`): a host, and the TCP port
/// whose connect times its round trip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceQuery {
    pub host: String,
    #[serde(default = "default_trace_port")]
    pub port: u16,
}

fn default_trace_port() -> u16 {
    443
}

/// The route from a node to a host, as the node traced it.
pub use vpn_api::trace::{HostTrace, TraceHop};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveByName {
    pub name: String,
}

/// A protocol's config file on its node, read from there, with its secrets (user ids and
/// passwords, private and preshared keys, REALITY short ids, TLS keys, tokens) replaced by
/// `<hidden>`.
pub type ProtocolConfig = vpn_api::ServerConfigText;

/// What uninstalling a protocol did. The protocol is forgotten with its users and connectors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolUninstalled {
    /// What the node reports having done, one line per step.
    pub report: String,
    /// Connectors whose other end, on another protocol, still has what the connector added to
    /// it (an outbound to this protocol, or an inbound for it), one line each. Reinstalling that
    /// protocol removes it.
    #[serde(default)]
    pub leftovers: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn node_spec_defaults() {
        let spec: NodeSpec =
            serde_json::from_str(r#"{"name":"n","kind":"ssh","host":"h"}"#).unwrap();
        assert_eq!(
            (spec.port, spec.user.as_str(), spec.auth),
            (22, "root", None)
        );
    }
}
