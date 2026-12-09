use serde::{Deserialize, Serialize};

use super::{default_ssh_port, default_ssh_user, SshAuth};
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::ServerInfo;

    #[test]
    fn migration_types() {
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
}
