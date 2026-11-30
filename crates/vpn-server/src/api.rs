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
//! | `GET`    | `/users?node=&account=`                     | anyone (own users only) |
//! | `POST`   | `/users` ([`NewProtocolUser`])              | admin, or for oneself   |
//! | `DELETE` | `/users/{id}`                               | admin, or its owner     |
//! | `GET`    | `/accounts`                                 | admin                   |
//! | `POST`   | `/accounts` ([`AccountSpec`])               | admin                   |
//! | `PUT`    | `/accounts/{id}` ([`AccountSpec`])          | admin                   |
//! | `DELETE` | `/accounts/{id}`                            | admin                   |
//! | `POST`   | `/accounts/{id}/key`                        | admin, or oneself       |
//! | `POST`   | `/accounts/{id}/subscription-token`         | admin, or oneself       |
//! | `POST`   | `/connectors` ([`ConnectorSpec`])           | admin                   |

use serde::{Deserialize, Serialize};
use vpn_api::{AddUserRequest, AddUserResponse, ClientConfig, InstallRequest, Protocol};
pub use vpn_api::{ConnectorType, SshAuth};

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
    /// Address put into client links; defaults to `host`. Required for a local node unless
    /// every protocol user sets an address.
    #[serde(default)]
    pub public_host: Option<String>,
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
}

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

/// An installed connector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorResult {
    pub id: String,
    /// What was applied where, in order, e.g. `inbound on vps-b (xray)`.
    pub steps: Vec<String>,
}

/// Valid account and protocol user names: what the backends accept as user names.
pub fn valid_user_name(name: &str) -> bool {
    vpn_api::is_valid_user_name(name)
}

/// The characters [`valid_user_name`] accepts, for error messages.
pub const USER_NAME_CHARS: &str = "letters, digits, '.', '_', '@' and '-'";

#[cfg(test)]
mod tests {
    use super::*;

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
    fn node_spec_defaults() {
        let spec: NodeSpec =
            serde_json::from_str(r#"{"name":"n","kind":"ssh","host":"h"}"#).unwrap();
        assert_eq!(
            (spec.port, spec.user.as_str(), spec.auth),
            (22, "root", None)
        );
    }
}
