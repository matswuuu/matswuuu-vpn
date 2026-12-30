use serde::{Deserialize, Serialize};

use super::{FirewallRule, Machine};
// ---- Pools: nodes that move to a new cloud server once theirs is blocked ---------------------

/// Minutes between checks of a pool's address, unless set.
pub(crate) const DEFAULT_POOL_CHECK_MINUTES: u32 = 30;
/// What `check_minutes` may be.
pub const POOL_CHECK_MINUTES: std::ops::RangeInclusive<u32> = 5..=1440;
/// The longest pool name: room is left for the `-<n>` of its servers' names (at most 63
/// characters).
pub const MAX_POOL_NAME: usize = 56;

/// Create a pool (`POST /pools`): one node on servers rented from a cloud provider account,
/// one at a time. This vpn-server checks the current server's address every `check_minutes`,
/// against Russia's block lists and with probes from its own network (only from here: the
/// devices using the node have no say). Once the address is blocked it rents a new server
/// like the last one, moves the node there (its protocols, subscriptions, connectors, split
/// routing and DNS record) and deletes the blocked server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolSpec {
    /// [`Provider::id`](super::Provider::id).
    pub provider: String,
    /// The node's name; its servers are called `<name>-<n>`.
    pub name: String,
    /// One of the provider's machine types, for every server.
    pub machine: Machine,
    /// The admin user of each server; defaults to [`DEFAULT_CLOUD_USER`](super::DEFAULT_CLOUD_USER).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Where SSH may come from; empty means anywhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_sources: Vec<String>,
    /// What else may come in, e.g. the VPN's ports. Changing the firewall of the pool's
    /// current server changes it for the next ones too.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall: Vec<FirewallRule>,
    /// Minutes between checks; defaults to [`DEFAULT_POOL_CHECK_MINUTES`], within
    /// [`POOL_CHECK_MINUTES`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_minutes: Option<u32>,
}

/// Change a pool (`PUT /pools/{id}`); what is left out stays.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolSettings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_minutes: Option<u32>,
    /// Replace a blocked server by itself; off, the pool only checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto: Option<bool>,
    /// The machine type of the servers rented from now on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<Machine>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PoolStatus {
    /// Renting and setting up its first server; it has no node yet.
    Starting,
    /// Its node serves, and its address is checked every `check_minutes`.
    Active,
    /// Setting up a new server for its node, which still runs on the old one.
    Replacing,
    /// Setting up a server failed several times in a row (see [`Pool::message`]); it still
    /// checks, but replaces nothing by itself until asked (`POST /pools/{id}/replace`).
    Failed,
}

/// The last check of a pool's address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolCheck {
    /// Unix time.
    pub at: u64,
    /// The address checked.
    pub ip: String,
    /// Found blocked: in Roskomnadzor's list of blocked subnets, or dropped by the DPI of this
    /// server's network.
    pub blocked: bool,
    /// What was found, one line each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<String>,
    /// Why the check could not tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pool {
    pub id: String,
    pub name: String,
    /// [`Provider::id`](super::Provider::id).
    pub provider: String,
    /// What its next server is.
    pub machine: Machine,
    /// The admin user of its servers.
    pub user: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_sources: Vec<String>,
    /// Rules besides SSH, for its next server; they follow the current server's firewall.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall: Vec<FirewallRule>,
    pub check_minutes: u32,
    /// Replaces a blocked server by itself.
    pub auto: bool,
    pub status: PoolStatus,
    /// What is going on, or what went wrong.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// [`Node::id`](super::Node::id) of its node, once its first server is ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// [`CloudServer::id`](super::CloudServer::id) of the server its node runs on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// The server being set up to take over (or, while starting, to be its first).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_check: Option<PoolCheck>,
    /// A check is running.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub checking: bool,
    /// How many times its node moved to a new server.
    #[serde(default)]
    pub replaced: u32,
    /// Unix time it was created.
    pub created: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_spec_defaults() {
        let spec: PoolSpec = serde_json::from_str(
            r#"{"provider":"p","name":"edge","machine":{"name":"VM.Standard.E2.1.Micro"}}"#,
        )
        .unwrap();
        assert!(spec.firewall.is_empty() && spec.check_minutes.is_none() && spec.user.is_none());
        let settings: PoolSettings = serde_json::from_str(r#"{"auto":false}"#).unwrap();
        assert_eq!(
            settings,
            PoolSettings {
                auto: Some(false),
                ..Default::default()
            }
        );
    }
}
