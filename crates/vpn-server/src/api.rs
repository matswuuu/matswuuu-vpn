//! The HTTP API's requests and responses, shared by the server and its clients.
//!
//! Every endpoint lives under [`API_PREFIX`] and takes `Authorization: Bearer <key>`; bodies
//! are JSON. Errors come back as an [`ErrorBody`] with a 4xx/5xx status. Subscriptions are
//! served without a key at `/sub/<token>` (see [`Account::subscription_path`]).
//!
//! | Method   | Path                                        | Who                     |
//! |----------|---------------------------------------------|-------------------------|
//! | `GET`    | `/me`                                       | anyone                  |
//! | `GET`    | `/nodes`                                    | anyone (own nodes only) |
//! | `POST`   | `/nodes` ([`NodeSpec`])                     | admin                   |
//! | `PUT`    | `/nodes/{id}` ([`NodeSpec`])                | admin                   |
//! | `DELETE` | `/nodes/{id}`                               | admin                   |
//! | `POST`   | `/nodes/{id}/check`                         | admin                   |
//! | `PUT`    | `/nodes/{id}/host-key` ([`HostKey`])        | admin                   |
//! | `POST`   | `/nodes/{id}/protocols` ([`InstallSpec`])   | admin                   |
//! | `DELETE` | `/nodes/{id}/protocols/{pid}`               | admin                   |
//! | `POST`   | `/nodes/{id}/protocols/{pid}/remove-user` ([`RemoveByName`]) | admin  |
//! | `POST`   | `/nodes/{id}/protocols/{pid}/uninstall` → [`ProtocolUninstalled`] | admin |
//! | `GET`    | `/nodes/{id}/protocols/{pid}/config` → [`ProtocolConfig`] | admin   |
//! | `GET`    | `/users?node=&account=`                     | anyone (own users only) |
//! | `POST`   | `/users` ([`NewProtocolUser`])              | admin, or for oneself   |
//! | `DELETE` | `/users/{id}`                               | admin, or its owner     |
//! | `GET`    | `/accounts`                                 | admin                   |
//! | `POST`   | `/accounts` ([`AccountSpec`])               | admin                   |
//! | `PUT`    | `/accounts/{id}` ([`AccountSpec`])          | admin                   |
//! | `DELETE` | `/accounts/{id}`                            | admin                   |
//! | `POST`   | `/accounts/{id}/key`                        | admin, or oneself       |
//! | `POST`   | `/accounts/{id}/subscription-token`         | admin, or oneself       |
//! | `GET`    | `/connectors`                               | admin                   |
//! | `POST`   | `/connectors` ([`ConnectorSpec`])           | admin                   |
//! | `DELETE` | `/connectors/{id}`                          | admin                   |
//! | `POST`   | `/nodes/{id}/detect-country` → [`Node`]     | admin                   |
//! | `PUT`    | `/map/positions` ([`MapPositions`])         | admin                   |
//! | `GET`    | `/routings` → `Vec<`[`Routing`]`>`          | admin                   |
//! | `PUT`    | `/nodes/{id}/protocols/{pid}/routing` ([`RoutingSpec`]) → [`Routing`] | admin |
//! | `DELETE` | `/nodes/{id}/protocols/{pid}/routing?forget=` | admin                 |
//! | `GET`    | `/cloud/providers`                          | admin                   |
//! | `POST`   | `/cloud/providers` ([`ProviderSpec`])       | admin                   |
//! | `PUT`    | `/cloud/providers/{id}` ([`ProviderSpec`])  | admin                   |
//! | `DELETE` | `/cloud/providers/{id}`                     | admin                   |
//! | `GET`    | `/cloud/servers`                            | admin                   |
//! | `POST`   | `/cloud/servers` ([`CloudServerSpec`])      | admin                   |
//! | `POST`   | `/cloud/servers/import` ([`CloudServerImport`]) | admin               |
//! | `GET`    | `/cloud/servers/{id}`                       | admin                   |
//! | `DELETE` | `/cloud/servers/{id}?forget=`               | admin                   |
//! | `GET`    | `/cloud/servers/{id}/firewall`              | admin                   |
//! | `PUT`    | `/cloud/servers/{id}/firewall` ([`FirewallSpec`]) | admin               |
//! | `PUT`    | `/cloud/servers/{id}/dns` ([`DnsRecordSpec`]) | admin (until it is a node) |
//! | `DELETE` | `/cloud/servers/{id}/dns`                   | admin (until it is a node) |
//! | `PUT`    | `/nodes/{id}/dns` ([`DnsRecordSpec`])       | admin                   |
//! | `DELETE` | `/nodes/{id}/dns`                           | admin                   |
//! | `GET`    | `/dns/provider` → `Option<`[`DnsProvider`]`>` | admin                 |
//! | `PUT`    | `/dns/provider` ([`DnsConfig`])             | admin                   |
//! | `DELETE` | `/dns/provider`                             | admin                   |
//! | `POST`   | `/migration/export` → [`MigrationBundle`]   | admin                   |
//! | `POST`   | `/migration/import` ([`MigrationImport`]) → [`MigrationImported`] | admin |
//! | `POST`   | `/migration/complete` ([`MigrationComplete`]) → [`Migration`] | admin   |
//! | `POST`   | `/migration/cancel`                         | admin                   |
//! | `POST`   | `/migration/uninstall` ([`MigrationUninstall`]) → [`MigrationUninstalled`] | admin |
//! | `GET`    | `/server/update` → [`UpdateStatus`]         | admin                   |
//! | `PUT`    | `/server/update` ([`UpdateSettings`]) → [`UpdateStatus`] | admin      |
//! | `POST`   | `/server/update/check` → [`UpdateStatus`]   | admin                   |
//! | `POST`   | `/server/update` ([`UpdateRequest`]) → [`UpdateStarted`] | admin      |
//!
//! Updating: the server installs a vpn-server release from GitHub in place of its own binary
//! and restarts into it (`202`; it answers again a few seconds later). It checks for a new
//! stable release every hour, and with `auto` on installs it right away. Servers too old to
//! have `/server/update` are updated by replacing their binary over SSH.
//!
//! Split routing: a sing-box protocol (the entry, usually in Russia) sends Russian destinations
//! out directly and the rest through exits, other nodes' xray or sing-box protocols, chosen by
//! the destination's country (see [`RoutingSpec`]). Each exit gets a protocol user the entry
//! connects as. The server keeps the routing and applies it again whenever an exit is
//! forgotten, reinstalled or changes country, and when the entry is reinstalled.
//!
//! Moving the server to another machine: `export` freezes this server (from then on it changes
//! nothing; see [`codes::MOVED`]) and returns everything it keeps, secrets included. `import`
//! on a new server takes that over; then `complete` on the old one records where it went (or
//! `cancel` unfreezes it). Every account's key and subscription token work on the new server.
//! Once moved, `uninstall` clears the old server off its machine.

use std::net::IpAddr;

use serde::{Deserialize, Deserializer, Serialize};
pub use vpn_api::routing::{BlockedInRussia, DnsSettings, ServiceRule};
use vpn_api::{AddUserRequest, AddUserResponse, ClientConfig, InstallRequest, Protocol};
pub use vpn_api::{ConnectorType, SshAuth};

/// For `Option<Option<T>>` fields: a missing field is `None` (keep what is stored), `null` is
/// `Some(None)` (clear it) and a value is `Some(Some(value))`.
fn double_option<'de, D, T>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(de).map(Some)
}

pub const API_PREFIX: &str = "/api/v1";
/// Subscriptions are served at `SUBSCRIPTION_PREFIX/<token>`.
pub const SUBSCRIPTION_PREFIX: &str = "/sub";
/// Port the server listens on unless configured otherwise.
pub const DEFAULT_PORT: u16 = 8443;

/// `error` values of an [`ErrorBody`].
pub mod codes {
    pub const UNAUTHORIZED: &str = "unauthorized";
    pub const FORBIDDEN: &str = "forbidden";
    pub const NOT_FOUND: &str = "not_found";
    pub const BAD_REQUEST: &str = "bad_request";
    pub const CONFLICT: &str = "conflict";
    /// The node's SSH host key is not trusted yet: `endpoint` and `fingerprint` say what it
    /// sent. Trust it with `PUT /nodes/{node}/host-key`, then retry.
    pub const UNKNOWN_HOST_KEY: &str = "unknown_host_key";
    /// The node sent a different SSH host key than the trusted one.
    pub const HOST_KEY_CHANGED: &str = "host_key_changed";
    /// Connecting to the node or running the operation on it failed.
    pub const NODE_FAILED: &str = "node_failed";
    /// A cloud provider refused a request or could not be reached.
    pub const PROVIDER_FAILED: &str = "provider_failed";
    /// The server is moving, or has moved, to another machine (see [`super::Migration`]): it
    /// only answers reads and serves subscriptions.
    pub const MOVED: &str = "moved";
    pub const INTERNAL: &str = "internal";
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    /// One of [`codes`].
    pub error: String,
    pub message: String,
    /// Node the error is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// SSH endpoint (`host:port`) for host key errors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    /// Host key fingerprint the node sent, for host key errors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerInfo {
    pub version: String,
    /// Public base URL of the server, if configured; subscription URLs use it.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Set while the server moves to another machine, and after it moved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<Migration>,
}

/// `GET /me`: who the key belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Me {
    pub account: Account,
    pub server: ServerInfo,
}

/// A login of the server (not a VPN user: those are [`ProtocolUser`]s).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    pub id: String,
    /// Letters, digits, `.`, `_`, `@` and `-`; also the default name of its protocol users.
    pub name: String,
    /// Admins manage nodes, protocols, every protocol user and the accounts.
    pub admin: bool,
    /// Ids of the nodes this account may subscribe to (admins may use all of them).
    pub nodes: Vec<String>,
    /// `/sub/<token>`: relative to the server's URL. The token is secret.
    pub subscription_path: String,
    /// Full subscription URL, if the server knows its public URL.
    #[serde(default)]
    pub subscription_url: Option<String>,
}

impl Account {
    /// Subscription URL, using `base_url` (the URL the client reaches the server at) when the
    /// server didn't say.
    pub fn subscription_url_from(&self, base_url: &str) -> String {
        self.subscription_url.clone().unwrap_or_else(|| {
            format!(
                "{}{}",
                base_url.trim_end_matches('/'),
                self.subscription_path
            )
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountSpec {
    pub name: String,
    #[serde(default)]
    pub admin: bool,
    #[serde(default)]
    pub nodes: Vec<String>,
}

/// A new account and its key. The key is shown only once: the server keeps a hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewAccount {
    pub account: Account,
    pub key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewKey {
    pub key: String,
}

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
    /// Where its card is on the network map; admins only. `None` until it is moved there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<MapPosition>,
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

/// A VPN user on one protocol of a node. Owned by an account, it is one of that account's
/// subscriptions and shows up in its subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolUser {
    pub id: String,
    pub node: String,
    /// [`NodeProtocol::id`].
    pub protocol: String,
    pub name: String,
    #[serde(default)]
    pub account: Option<String>,
    pub config: AddUserResponse,
}

impl ProtocolUser {
    pub fn link(&self) -> String {
        self.config.share_string()
    }

    /// Whether this is one of `account`'s subscriptions.
    pub fn owned_by(&self, account: &str) -> bool {
        self.account.as_deref() == Some(account)
    }
}

/// Add a protocol user. `request` must be of the protocol's backend; its user name defaults
/// to the account's name and is always the account's name for non-admins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewProtocolUser {
    pub node: String,
    pub protocol: String,
    #[serde(default)]
    pub account: Option<String>,
    pub request: AddUserRequest,
}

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

/// Split routing on a sing-box protocol (the entry): private addresses and Russian sites (TLDs,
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
    /// Russian domains are resolved by the entry (or `dns.direct`), the rest over DoH through
    /// the default exit.
    #[serde(default)]
    pub dns: DnsSettings,
    /// Sites blocked in Russia: checked before any Russian check, by domain and address, to a
    /// foreign exit. See [`vpn_core::backend::singbox::routing::BlockedInRussia`].
    #[serde(default)]
    pub blocked_in_russia: BlockedInRussia,
    /// Sites reachable only from inside Russia: checked before Russian checks; `direct` /
    /// `russian_gateway`.
    #[serde(default)]
    pub available_only_inside: Vec<String>,
    /// Separate Russian gateway (an existing outbound tag or `direct`); `None` = `direct`.
    /// Blocked-in-Russia sites still go to a foreign exit; generated `exit-*` can't be used.
    #[serde(default)]
    pub russian_gateway: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum RoutingExitSpec {
    /// An xray or sing-box protocol of another node. It gets a protocol user, named
    /// `exit-<entry node>` and owned by no account, that the entry connects as; it is kept
    /// while the exit is, so its secrets stay the same. Its country is the node's.
    Node {
        node: String,
        protocol: String,
        /// Inbound of the exit to add the user to; the first user inbound by default. It must
        /// be one sing-box(-extended) can reach (not mKCP).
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

/// Valid account and protocol user names: what the backends accept as user names.
pub fn valid_user_name(name: &str) -> bool {
    vpn_api::is_valid_user_name(name)
}

/// The characters [`valid_user_name`] accepts, for error messages.
pub const USER_NAME_CHARS: &str = "letters, digits, '.', '_', '@' and '-'";

// ---- Cloud providers and the servers they rent out ---------------------------------------------

/// Hardware of a new server. Each provider maps the sizes to its own machine types (see
/// [`Provider::sizes`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ServerSize {
    #[default]
    Minimal,
    Small,
    Medium,
    High,
}

impl ServerSize {
    pub const ALL: [Self; 4] = [Self::Minimal, Self::Small, Self::Medium, Self::High];

    pub fn name(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Small => "small",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// An account at a cloud provider, with what it takes to rent servers there. Tagged by `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ProviderConfig {
    /// Oracle Cloud Infrastructure.
    Oracle(OracleConfig),
}

impl ProviderConfig {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Oracle(_) => "oracle",
        }
    }

    /// The config without its secrets, as the API shows it.
    pub fn redacted(&self) -> Self {
        match self {
            Self::Oracle(c) => Self::Oracle(OracleConfig {
                private_key: String::new(),
                ..c.clone()
            }),
        }
    }

    /// Take the secrets this config leaves empty from `stored`, the config it replaces.
    pub fn keep_secrets(&mut self, stored: &Self) {
        match (self, stored) {
            (Self::Oracle(new), Self::Oracle(old)) => {
                if new.private_key.trim().is_empty() {
                    new.private_key.clone_from(&old.private_key);
                }
            }
        }
    }
}

/// An Oracle Cloud (OCI) API signing key and where to create servers. The fields are what the
/// console shows when you add an API key (*Profile → API keys*), plus where servers go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleConfig {
    /// e.g. `eu-frankfurt-1`.
    pub region: String,
    /// Tenancy OCID.
    pub tenancy: String,
    /// User OCID.
    pub user: String,
    /// Fingerprint of the API key, `aa:bb:...`.
    pub fingerprint: String,
    /// The API key's private key, PEM (unencrypted). Never sent back; empty on `PUT` keeps it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    /// Compartment OCID for the servers and their network; defaults to the tenancy (root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compartment: Option<String>,
    /// Subnet OCID (public) for the servers. Without it the server sets up and reuses a VCN
    /// and subnet called `vpn-server` whose own security list lets nothing in; each server's
    /// network security group then decides what reaches it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
    /// Availability domain name; by default each one is tried in turn until one has capacity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_domain: Option<String>,
    /// Image OCID; by default the newest Canonical Ubuntu [`OracleConfig::ubuntu_version`]
    /// image for the shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Ubuntu version of the default image; defaults to `24.04`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ubuntu_version: Option<String>,
    /// Shapes to use instead of the defaults, per size.
    #[serde(default, skip_serializing_if = "OracleShapes::is_empty")]
    pub shapes: OracleShapes,
    /// Boot volume size in GB; defaults to the image's (usually 47-50 GB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_volume_gb: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleShapes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimal: Option<OracleShape>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub small: Option<OracleShape>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub medium: Option<OracleShape>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub high: Option<OracleShape>,
}

impl OracleShapes {
    pub fn is_empty(&self) -> bool {
        self.minimal.is_none()
            && self.small.is_none()
            && self.medium.is_none()
            && self.high.is_none()
    }

    pub fn get(&self, size: ServerSize) -> Option<&OracleShape> {
        match size {
            ServerSize::Minimal => self.minimal.as_ref(),
            ServerSize::Small => self.small.as_ref(),
            ServerSize::Medium => self.medium.as_ref(),
            ServerSize::High => self.high.as_ref(),
        }
    }
}

/// An OCI shape. Flexible shapes (`*.Flex`) need `ocpus` and `memory_gb`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleShape {
    pub shape: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocpus: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_gb: Option<u32>,
}

/// Add a provider account, or change one. On `PUT`, secrets left empty keep the stored ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSpec {
    pub name: String,
    pub config: ProviderConfig,
}

/// What a size means at a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SizeInfo {
    pub size: ServerSize,
    /// e.g. `VM.Standard.E2.1.Micro (1 OCPU, 1 GB)`.
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provider {
    pub id: String,
    pub name: String,
    /// Without secrets.
    pub config: ProviderConfig,
    pub sizes: Vec<SizeInfo>,
    /// Whether the provider has its own network rules (a firewall in front of the server),
    /// which the firewall endpoints then keep in line with the server's.
    pub network_rules: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallProtocol {
    Tcp,
    Udp,
}

impl FirewallProtocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Let traffic in to a port (or port range). Everything no rule lets in is dropped.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FirewallRule {
    pub protocol: FirewallProtocol,
    pub port: u16,
    /// Last port of a range starting at `port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_port: Option<u16>,
    /// Addresses or CIDR blocks the traffic may come from; empty means anywhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// At most this many rules per server (OCI allows 120 per security group, a few are ours).
pub const MAX_FIREWALL_RULES: usize = 100;

impl FirewallRule {
    /// First and last port.
    pub fn ports(&self) -> (u16, u16) {
        (self.port, self.to_port.unwrap_or(self.port))
    }

    pub fn validate(&self) -> Result<(), String> {
        let (from, to) = self.ports();
        if from == 0 {
            return Err(vpn_i18n::tr!("firewall ports are 1-65535"));
        }
        if to < from {
            return Err(vpn_i18n::tr!(
                "port range {from}-{to} ends before it starts"
            ));
        }
        validate_sources(&self.sources)?;
        if let Some(d) = &self.description {
            if d.chars().count() > 200 || d.chars().any(char::is_control) {
                return Err(vpn_i18n::tr!(
                    "rule descriptions are one line of at most 200 characters"
                ));
            }
        }
        Ok(())
    }
}

/// Refuse anything in `sources` that isn't an IP address or CIDR block.
pub fn validate_sources(sources: &[String]) -> Result<(), String> {
    match sources.iter().find(|s| parse_cidr(s).is_none()) {
        Some(bad) => Err(vpn_i18n::tr!(
            "{bad:?} is not an IP address or CIDR block (like 203.0.113.0/24)"
        )),
        None => Ok(()),
    }
}

/// `203.0.113.0/24`, `2001:db8::/32` or a bare address (a /32 or /128).
pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.trim();
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let addr: IpAddr = addr.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
        Some(_) => return None,
        None => max,
    };
    (prefix <= max).then_some((addr, prefix))
}

/// Rent a new server. It is protected before anything can reach it: only SSH (on `ssh_port`,
/// with keys only, as `user` with sudo; no root login, no passwords) and the `firewall` rules
/// get in, and fail2ban bans clients that keep failing to log in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudServerSpec {
    /// [`Provider::id`].
    pub provider: String,
    pub name: String,
    #[serde(default)]
    pub size: ServerSize,
    /// The admin user to create; defaults to [`DEFAULT_CLOUD_USER`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// SSH port; defaults to a random one from 20000-60999. Not 22.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_port: Option<u16>,
    /// Where SSH may come from; empty means anywhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_sources: Vec<String>,
    /// What else may come in, e.g. the VPN's ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall: Vec<FirewallRule>,
    /// Add the server as a node once it is ready (default). This server then keeps the admin
    /// user's key (the one returned) to manage the node.
    #[serde(default = "yes")]
    pub add_node: bool,
    /// An A record to point at the server once it has its address (its `ip` must be left
    /// out). It moves to the node when the server becomes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsRecordSpec>,
}

fn yes() -> bool {
    true
}

pub const DEFAULT_CLOUD_USER: &str = "vpnadmin";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudServerStatus {
    /// The provider is starting it.
    Provisioning,
    /// Running; its first-boot setup (the protection) is still going.
    Configuring,
    Ready,
    /// See [`CloudServer::message`]. Delete it (it may still run at the provider).
    Failed,
    /// Being deleted at the provider.
    Deleting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudServer {
    pub id: String,
    pub name: String,
    /// [`Provider::id`].
    pub provider: String,
    pub size: ServerSize,
    pub status: CloudServerStatus,
    /// What is going on, or what went wrong.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    pub ssh_port: u16,
    /// The admin user.
    pub user: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_sources: Vec<String>,
    /// Rules besides SSH.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall: Vec<FirewallRule>,
    /// The node it was added as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// SSH host key fingerprint, as the server reported it through the provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
    /// Whether the server checked over SSH that the protection is in place.
    #[serde(default)]
    pub verified: bool,
    /// Unix time it was created.
    pub created: u64,
    /// Its DNS A record, until it becomes a node: then the record is the node's
    /// ([`Node::dns`]). Deleted with the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsRecord>,
}

impl CloudServer {
    /// `ssh -i <key> -p <port> <user>@<ip>`, once the address is known.
    pub fn ssh_command(&self, key_file: &str) -> Option<String> {
        let ip = self.public_ip.as_deref()?;
        Some(format!(
            "ssh -i {key_file} -p {} {}@{ip}",
            self.ssh_port, self.user
        ))
    }
}

/// A new server and the admin user's SSH key. The private key is shown only here: the server
/// doesn't keep it, so save it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewCloudServer {
    pub server: CloudServer,
    /// OpenSSH private key (ed25519, no passphrase).
    pub ssh_private_key: String,
    pub ssh_public_key: String,
    /// A file name to save the key as.
    pub ssh_key_file: String,
}

/// Take over a server that a client rented and protected itself, with the same first-boot
/// script (the GUI does this for the machine it sets up vpn-server on). It is kept like a
/// server created here, `ready`, so its firewall can be changed here; `node` is its node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudServerImport {
    /// [`Provider::id`].
    pub provider: String,
    pub name: String,
    #[serde(default)]
    pub size: ServerSize,
    /// What the provider returned when it created the server.
    pub provider_data: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    pub ssh_port: u16,
    /// The admin user.
    pub user: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_sources: Vec<String>,
    /// Rules besides SSH.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall: Vec<FirewallRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
    /// [`Node::id`] of the node it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

/// Replace a server's firewall rules (and, if given, where SSH may come from).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallSpec {
    pub rules: Vec<FirewallRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_sources: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Firewall {
    pub ssh_port: u16,
    pub ssh_sources: Vec<String>,
    pub rules: Vec<FirewallRule>,
    /// Where they apply: `provider` (its network rules) and/or `host` (the server's own
    /// firewall, which needs the server's node).
    pub applied: Vec<String>,
}

// ---- The DNS provider and the records that point at nodes and cloud servers ------------------

/// The account at a DNS provider where A records for nodes and cloud servers are made; a
/// server has at most one. Tagged by `kind`. `PUT /dns/provider` takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum DnsConfig {
    Cloudflare(CloudflareConfig),
    Namecheap(NamecheapConfig),
}

impl DnsConfig {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Cloudflare(_) => "cloudflare",
            Self::Namecheap(_) => "namecheap",
        }
    }

    /// What the provider is called: `Cloudflare`, `Namecheap`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Cloudflare(_) => "Cloudflare",
            Self::Namecheap(_) => "Namecheap",
        }
    }

    /// The config without its secrets, as the API shows it.
    pub fn redacted(&self) -> Self {
        match self {
            Self::Cloudflare(c) => Self::Cloudflare(CloudflareConfig {
                api_token: String::new(),
                ..c.clone()
            }),
            Self::Namecheap(c) => Self::Namecheap(NamecheapConfig {
                api_key: String::new(),
                ..c.clone()
            }),
        }
    }

    /// Take the secrets this config leaves empty from `stored`, the config it replaces.
    pub fn keep_secrets(&mut self, stored: &Self) {
        match (self, stored) {
            (Self::Cloudflare(new), Self::Cloudflare(old)) if new.api_token.trim().is_empty() => {
                new.api_token.clone_from(&old.api_token);
            }
            (Self::Namecheap(new), Self::Namecheap(old)) if new.api_key.trim().is_empty() => {
                new.api_key.clone_from(&old.api_key);
            }
            _ => {}
        }
    }
}

/// A Cloudflare API token with *Zone → DNS → Edit* (and *Zone → Zone → Read*, unless
/// `zone_id` is given) for the zones records go in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflareConfig {
    /// Never sent back; empty on `PUT` keeps it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_token: String,
    /// The zone every record goes in; by default the zone is looked up by the record's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
}

/// Namecheap API access (*Profile → Tools → Namecheap API Access*). The domains must use
/// Namecheap's DNS, and `client_ip` must be on the API's whitelist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamecheapConfig {
    pub api_user: String,
    /// Never sent back; empty on `PUT` keeps it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_key: String,
    /// The account the domains are in; defaults to `api_user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The (whitelisted) public IPv4 address this server calls the API from.
    pub client_ip: String,
    /// Use the sandbox API (`api.sandbox.namecheap.com`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sandbox: bool,
}

/// The server's DNS provider, as `GET /dns/provider` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProvider {
    /// Without secrets. On `PUT`, secrets left empty keep the stored ones (same kind only).
    pub config: DnsConfig,
    /// How many nodes and cloud servers have a record there. While any do, the provider
    /// can't be removed or switched to another kind.
    pub records: usize,
}

/// Point an A record at a node or cloud server, at the server's DNS provider. A record of
/// the same name that is there already is replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecordSpec {
    /// Fully qualified name, e.g. `vpn.example.com`.
    pub name: String,
    /// Seconds; defaults to [`DEFAULT_DNS_TTL`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// IPv4 address it points at. For a node it defaults to the node's address: its public
    /// address or host if that is an IPv4 address, else what that name resolves to. Cloud
    /// servers always use their own address, so it must be left out for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
}

pub const DEFAULT_DNS_TTL: u32 = 300;
/// TTLs every provider takes.
pub const DNS_TTL_RANGE: std::ops::RangeInclusive<u32> = 60..=86400;

/// A node's or cloud server's A record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    pub ttl: u32,
    /// The address it points at; `None` until it is made (the server has no address yet,
    /// or making it failed: see `error`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// Why making it failed last time. Setting the record again tries again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `name` lowercased and without a trailing dot, if it is a valid host name with at least
/// two labels.
pub fn normalize_dns_name(name: &str) -> Result<String, String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = name.split('.').collect();
    let ok = name.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        Ok(name)
    } else {
        Err(vpn_i18n::tr!(
            "{name:?} is not a fully qualified host name (like vpn.example.com)"
        ))
    }
}

// ---- Moving the server to another machine ------------------------------------------------------

/// Version of the [`MigrationBundle`] format this server writes and reads.
pub const MIGRATION_FORMAT: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MigrationState {
    /// Exported: frozen until the move is completed or cancelled.
    Migrating,
    /// Taken over by the server at [`Migration::moved_to`].
    Moved,
}

/// Where a server is in moving to another machine. While it is set, the server changes
/// nothing: every request but reads and the `/migration` endpoints gets [`codes::MOVED`], and
/// the server runs no background work (the new server does it). Subscriptions are still
/// served, as they were when it was exported.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Migration {
    pub state: MigrationState,
    /// Unix time of the first export.
    pub started: u64,
    /// The new server's URL, once moved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moved_to: Option<String>,
}

/// Everything a server keeps, secrets included (node credentials, provider keys, API key
/// hashes, subscription tokens): keep it as secret as the server's `state.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationBundle {
    /// [`MIGRATION_FORMAT`] of the server that exported it.
    pub format: u32,
    /// Version of the vpn-server that exported it; a server older than that refuses it.
    pub version: String,
    /// Unix time.
    pub exported: u64,
    /// The server's `state.json`.
    pub state: serde_json::Value,
}

/// What becomes of the old server's own machine (its `local` node) on the new server, where
/// `local` would mean the new machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum OldLocalNode {
    /// Keep managing it, over SSH, with its protocols and users. The first connection asks to
    /// trust its host key unless `host_key` is given.
    Ssh {
        host: String,
        #[serde(default = "default_ssh_port")]
        port: u16,
        #[serde(default = "default_ssh_user")]
        user: String,
        auth: SshAuth,
        #[serde(default)]
        sudo: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        host_key: Option<String>,
    },
    /// Forget it with its protocols, users and connectors (nothing changes on the machine,
    /// and its DNS record stays). A cloud server it is stays, no longer a node, so it can be
    /// deleted at its provider from the new server.
    Forget,
}

/// Take over what another server exported. The accounts, nodes and everything else replace
/// this server's, so the key this request is made with stops working unless the bundle has it:
/// use the old server's keys from now on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationImport {
    pub bundle: MigrationBundle,
    /// Required when the bundle has a `local` node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_node: Option<OldLocalNode>,
    /// Replace what this server has: without it, a server with nodes, users, accounts besides
    /// its first admin, cloud or DNS providers refuses the import.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub replace: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationImported {
    pub accounts: usize,
    pub nodes: usize,
    pub users: usize,
    pub cloud_servers: usize,
    /// What changed on the way, one line each (e.g. what became of the old machine's node).
    #[serde(default)]
    pub notes: Vec<String>,
}

/// The move is done: the new server answers at `moved_to`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationComplete {
    pub moved_to: String,
}

/// Clear a server that moved away off its machine: its service, binary and data directory
/// (with its secrets).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationUninstall {
    /// First uninstall the protocols of its own machine's node, like
    /// `POST /nodes/{id}/protocols/{pid}/uninstall`. Only when the new server forgot that node
    /// (`local_node: forget`): otherwise they serve its VPN users.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub protocols: bool,
}

/// What uninstalling a moved server did, and what goes once the answer is out (`202`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationUninstalled {
    /// What the protocols' uninstalls report, one line per step.
    #[serde(default)]
    pub report: Vec<String>,
    /// Connectors whose other end, on another node, still points at the removed protocols.
    #[serde(default)]
    pub leftovers: Vec<String>,
    /// What is removed in a moment, when the server has stopped: one item each.
    pub removing: Vec<String>,
}

// ---- Updating the server -------------------------------------------------------------------

/// `GET /server/update`: the running version, and what the last check for a new one found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStatus {
    /// The running version, like `0.2.0`.
    pub version: String,
    /// Install a new stable release as soon as the hourly check finds it.
    pub auto: bool,
    /// The newest stable release with a build for this machine, like `v0.3.0`, as of `checked`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest: Option<String>,
    /// Whether `latest` is newer than `version`.
    #[serde(default)]
    pub available: bool,
    /// Unix time of the last check that got an answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<u64>,
    /// Why the last check or update failed, if it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The release being installed right now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updating: Option<String>,
    /// Why this server can't update itself (e.g. no build for its architecture), if it can't.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsupported: Option<String>,
}

/// `PUT /server/update`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateSettings {
    pub auto: bool,
}

/// `POST /server/update`: install `tag`, or the newest stable release.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRequest {
    /// A release tag, like `v0.3.0`; it may be older than the running version. Without one
    /// the newest stable release is installed, if it is newer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
}

/// The new binary is in place; the server restarts into it in a moment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateStarted {
    /// The version that was running.
    pub from: String,
    /// The release installed.
    pub to: String,
}

/// Whether version `a` (`1.2.3`, `v1.2.3-rc.1`) is newer than `b`, by its numbers; pre-release
/// suffixes are ignored. Versions that don't parse are never newer.
pub fn version_newer(a: &str, b: &str) -> bool {
    let parse = |v: &str| -> Option<Vec<u64>> {
        let v = v.trim().trim_start_matches('v');
        let core = v.split(['-', '+']).next()?;
        core.split('.').map(|n| n.parse().ok()).collect()
    };
    match (parse(a), parse(b)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_types() {
        assert!(version_newer("0.3.0", "0.2.9"));
        assert!(version_newer("v1.10.0", "1.9.0"));
        assert!(!version_newer("0.2.0", "0.2.0"));
        assert!(!version_newer("0.2.0-rc.1", "0.2.0"));
        assert!(!version_newer("0.1.0", "0.2.0"));
        assert!(!version_newer("nonsense", "0.1.0"));

        let forget: MigrationImport = serde_json::from_str(
            r#"{"bundle":{"format":1,"version":"0.1.0","exported":0,"state":{}},"local_node":{"mode":"forget"}}"#,
        )
        .unwrap();
        assert_eq!(forget.local_node, Some(OldLocalNode::Forget));
        assert!(!forget.replace);
        let ssh: OldLocalNode = serde_json::from_str(
            r#"{"mode":"ssh","host":"203.0.113.10","auth":{"type":"password","password":"pw"}}"#,
        )
        .unwrap();
        let OldLocalNode::Ssh { port, user, .. } = ssh else {
            panic!("{ssh:?}")
        };
        assert_eq!((port, user.as_str()), (22, "root"));
        // Old servers' /me has no migration.
        let info: ServerInfo = serde_json::from_str(r#"{"version":"0.1.0"}"#).unwrap();
        assert_eq!(info.migration, None);
    }

    #[test]
    fn user_names() {
        assert!(valid_user_name("alice@phone_1.x-y"));
        assert!(!valid_user_name(""));
        assert!(!valid_user_name("a b"));
        assert!(!valid_user_name("ü"));
    }

    #[test]
    fn subscription_url_falls_back_to_base() {
        let mut a = Account {
            id: "1".into(),
            name: "alice".into(),
            admin: false,
            nodes: vec![],
            subscription_path: "/sub/tok".into(),
            subscription_url: None,
        };
        assert_eq!(
            a.subscription_url_from("https://h:8443/"),
            "https://h:8443/sub/tok"
        );
        a.subscription_url = Some("https://vpn.example.com/sub/tok".into());
        assert_eq!(
            a.subscription_url_from("https://h:8443"),
            "https://vpn.example.com/sub/tok"
        );
    }

    #[test]
    fn cidrs_and_rules() {
        assert_eq!(
            parse_cidr("203.0.113.0/24"),
            Some(("203.0.113.0".parse().unwrap(), 24))
        );
        assert_eq!(parse_cidr(" 2001:db8::1 ").map(|c| c.1), Some(128));
        for bad in [
            "",
            "203.0.113.0/33",
            "203.0.113.0/",
            "host.example",
            "::/+1",
            "1.2.3.4/a",
        ] {
            assert_eq!(parse_cidr(bad), None, "{bad}");
        }
        let rule: FirewallRule =
            serde_json::from_str(r#"{"protocol":"udp","port":50000,"to_port":50010}"#).unwrap();
        assert_eq!(rule.ports(), (50000, 50010));
        rule.validate().unwrap();
        let reversed = FirewallRule {
            to_port: Some(1),
            ..rule.clone()
        };
        assert!(reversed.validate().is_err());
        let bad_source = FirewallRule {
            sources: vec!["anywhere".into()],
            ..rule
        };
        assert!(bad_source.validate().is_err());
    }

    #[test]
    fn cloud_spec_defaults_and_secrets() {
        let spec: CloudServerSpec = serde_json::from_str(r#"{"provider":"p","name":"n"}"#).unwrap();
        assert_eq!(spec.size, ServerSize::Minimal);
        assert!(spec.add_node && spec.user.is_none() && spec.ssh_port.is_none());

        let config: ProviderConfig = serde_json::from_str(
            r#"{"kind":"oracle","region":"r","tenancy":"t","user":"u","fingerprint":"f","private_key":"secret"}"#,
        )
        .unwrap();
        let shown = serde_json::to_string(&config.redacted()).unwrap();
        assert!(!shown.contains("secret") && !shown.contains("private_key"));
        let mut update = config.redacted();
        update.keep_secrets(&config);
        assert_eq!(update, config);
    }

    #[test]
    fn dns_names_and_secrets() {
        assert_eq!(
            normalize_dns_name(" VPN.Example.com. ").unwrap(),
            "vpn.example.com"
        );
        for bad in [
            "",
            "localhost",
            "a..b",
            "-a.com",
            "a_b.com",
            "*.example.com",
        ] {
            assert!(normalize_dns_name(bad).is_err(), "{bad}");
        }
        let config: DnsConfig = serde_json::from_str(
            r#"{"kind":"namecheap","api_user":"u","api_key":"secret","client_ip":"203.0.113.1"}"#,
        )
        .unwrap();
        let shown = serde_json::to_string(&config.redacted()).unwrap();
        assert!(!shown.contains("secret") && !shown.contains("sandbox"));
        let mut update = config.redacted();
        update.keep_secrets(&config);
        assert_eq!(update, config);
    }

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
