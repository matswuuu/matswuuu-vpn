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
//! | `POST`   | `/nodes/{id}/usage/reset` → [`Node`]        | admin                   |
//! | `POST`   | `/nodes/{id}/protocols` ([`InstallSpec`])   | admin                   |
//! | `DELETE` | `/nodes/{id}/protocols/{pid}`               | admin                   |
//! | `POST`   | `/nodes/{id}/protocols/{pid}/remove-user` ([`RemoveByName`]) | admin  |
//! | `POST`   | `/nodes/{id}/protocols/{pid}/uninstall` → [`ProtocolUninstalled`] | admin |
//! | `GET`    | `/nodes/{id}/protocols/{pid}/config` → [`ProtocolConfig`] | admin   |
//! | `GET`    | `/users?node=&account=`                     | anyone (own subscriptions only) |
//! | `POST`   | `/users` ([`NewProtocolUser`])              | admin, or for oneself   |
//! | `DELETE` | `/users/{id}`                               | admin, or its owner     |
//! | `GET`    | `/accounts`                                 | admin                   |
//! | `POST`   | `/accounts` ([`AccountSpec`])               | admin                   |
//! | `PUT`    | `/accounts/{id}` ([`AccountSpec`])          | admin                   |
//! | `DELETE` | `/accounts/{id}`                            | admin                   |
//! | `POST`   | `/accounts/{id}/key`                        | admin, or oneself       |
//! | `POST`   | `/accounts/{id}/subscription-token`         | admin, or oneself       |
//! | `POST`   | `/accounts/{id}/usage/reset` → [`Account`]  | admin                   |
//! | `POST`   | `/traffic/collect` → [`TrafficCollected`]   | admin                   |
//! | `GET`    | `/connectors`                               | admin                   |
//! | `POST`   | `/connectors` ([`ConnectorSpec`])           | admin                   |
//! | `DELETE` | `/connectors/{id}`                          | admin                   |
//! | `POST`   | `/nodes/{id}/detect-country` → [`Node`]     | admin                   |
//! | `PUT`    | `/map/positions` ([`MapPositions`])         | admin                   |
//! | `GET`    | `/local-connectors` → `Vec<`[`LocalConnector`]`>` | anyone (own only) |
//! | `POST`   | `/local-connectors` ([`LocalConnectorSpec`]) → [`LocalConnector`] | anyone, for oneself |
//! | `PUT`    | `/local-connectors/{id}` ([`LocalConnectorSpec`]) → [`LocalConnector`] | its owner |
//! | `DELETE` | `/local-connectors/{id}`                    | its owner               |
//! | `GET`    | `/routings` → `Vec<`[`Routing`]`>`          | admin                   |
//! | `PUT`    | `/nodes/{id}/protocols/{pid}/routing` ([`RoutingSpec`]) → [`Routing`] | admin |
//! | `DELETE` | `/nodes/{id}/protocols/{pid}/routing?forget=` | admin                 |
//! | `GET`    | `/cloud/providers`                          | admin                   |
//! | `POST`   | `/cloud/providers` ([`ProviderSpec`])       | admin                   |
//! | `PUT`    | `/cloud/providers/{id}` ([`ProviderSpec`])  | admin                   |
//! | `DELETE` | `/cloud/providers/{id}`                     | admin                   |
//! | `GET`    | `/cloud/providers/{id}/machines` ([`MachineType`]s) | admin           |
//! | `GET`    | `/cloud/servers`                            | admin                   |
//! | `POST`   | `/cloud/servers` ([`CloudServerSpec`])      | admin                   |
//! | `POST`   | `/cloud/servers/import` ([`CloudServerImport`]) | admin               |
//! | `GET`    | `/cloud/servers/{id}`                       | admin                   |
//! | `DELETE` | `/cloud/servers/{id}?forget=`               | admin                   |
//! | `GET`    | `/cloud/servers/{id}/firewall`              | admin                   |
//! | `PUT`    | `/cloud/servers/{id}/firewall` ([`FirewallSpec`]) | admin               |
//! | `PUT`    | `/cloud/servers/{id}/dns` ([`DnsRecordSpec`]) | admin (until it is a node) |
//! | `DELETE` | `/cloud/servers/{id}/dns`                   | admin (until it is a node) |
//! | `GET`    | `/pools` → `Vec<`[`Pool`]`>`                | admin                   |
//! | `POST`   | `/pools` ([`PoolSpec`]) → [`Pool`]          | admin                   |
//! | `PUT`    | `/pools/{id}` ([`PoolSettings`]) → [`Pool`] | admin                   |
//! | `DELETE` | `/pools/{id}?forget=`                       | admin                   |
//! | `POST`   | `/pools/{id}/check` → [`Pool`]              | admin                   |
//! | `POST`   | `/pools/{id}/replace` → [`Pool`]            | admin                   |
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
//! | `POST`   | `/server/maintenance` → [`MaintenanceStarted`] | admin                |
//!
//! Updating: the server installs a vpn-server release from GitHub in place of its own binary
//! and restarts into it (`202`; it answers again a few seconds later). It checks for a new
//! stable release every hour, and with `auto` on installs it right away. Servers too old to
//! have `/server/update` are updated by replacing their binary over SSH.
//!
//! Node upkeep runs in the same hourly round (see [`NodeMaintenance`]): the amneziawg kernel
//! module is kept built and loaded and the interfaces up, and with `auto` on the nodes' OS
//! packages are upgraded and the cores brought to the versions this server pins.
//!
//! Split routing: a sing-box protocol (the entry, usually in region) sends Region destinations
//! out directly and the rest through exits, other nodes' xray, sing-box or AmneziaWG protocols, chosen by
//! the destination's country (see [`RoutingSpec`]). Each exit gets a protocol user the entry
//! connects as. The server keeps the routing and applies it again whenever an exit is
//! forgotten, reinstalled or changes country, and when the entry is reinstalled.
//!
//! Pools (see [`PoolSpec`]): a node on rented cloud servers, one at a time. This server checks
//! the current server's address against the block lists and with probes from its own network;
//! once it is blocked, it rents a new server, moves the node there (protocols, subscriptions,
//! connectors, split routing, DNS record) and deletes the old one. The node keeps its id, so
//! everything that refers to it stays as it is.
//!
//! Moving the server to another machine: `export` freezes this server (from then on it changes
//! nothing; see [`codes::MOVED`]) and returns everything it keeps, secrets included. `import`
//! on a new server takes that over; then `complete` on the old one records where it went (or
//! `cancel` unfreezes it). Every account's key and subscription token work on the new server.
//! Once moved, `uninstall` clears the old server off its machine.

use serde::{Deserialize, Deserializer, Serialize};
pub use vpn_api::routing::{BlockedInRegion, DnsSettings, ServiceRule};
pub use vpn_api::{ConnectorType, SshAuth};

/// For `Option<Option<T>>` fields: a missing field is `None` (keep what is stored), `null` is
/// `Some(None)` (clear it) and a value is `Some(Some(value))`.
pub(crate) fn double_option<'de, D, T>(de: D) -> Result<Option<Option<T>>, D::Error>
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

/// A traffic limit as stored: bytes, where `None` and `0` both mean unlimited.
pub fn traffic_limit(limit: Option<u64>) -> Option<u64> {
    limit.filter(|bytes| *bytes > 0)
}

/// Whether `used` bytes reach `limit` (a limit of `None` is never reached).
pub fn limit_reached(limit: Option<u64>, used: u64) -> bool {
    limit.is_some_and(|limit| used >= limit)
}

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

mod account;
mod cloud;
mod connector;
mod dns;
mod local_connector;
mod migration;
mod node;
mod pool;
mod routing;
mod traffic;
mod update;
mod user;

pub use account::*;
pub use cloud::*;
pub use connector::*;
pub use dns::*;
pub use local_connector::*;
pub use migration::*;
pub use node::*;
pub use pool::*;
pub use routing::*;
pub use traffic::*;
pub use update::*;
pub use user::*;
