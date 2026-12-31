use serde::{Deserialize, Serialize};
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
    /// The cores ("protocols") it installs on nodes: their versions and the newest ones out.
    /// Empty from servers older than this.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cores: Vec<crate::cores::CoreVersion>,
    /// Why the last look for new core versions failed, if it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cores_error: Option<String>,
    /// What the last upkeep of each node did (see [`NodeMaintenance`]), by node name. Empty
    /// until the first round, and from servers older than this.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<NodeMaintenance>,
    /// A round of node upkeep is running right now.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub maintaining: bool,
}

/// The last upkeep of a node, which runs every hour: the amneziawg kernel module kept built for
/// every installed kernel and the interfaces up, and with `auto` on the OS's packages upgraded
/// and the cores brought to the versions this vpn-server pins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeMaintenance {
    /// The node's id.
    pub node: String,
    /// The node's name, as of the upkeep.
    pub name: String,
    /// Unix time the upkeep finished.
    pub checked: u64,
    /// What it did, one line each (`upgraded 12 packages`, `upgraded xray to v26.12.31`,
    /// `built the amneziawg module for kernel ...`); empty when everything was current.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub done: Vec<String>,
    /// What failed, if anything did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `POST /server/maintenance`: a round of node upkeep started in the background, everything
/// included whatever `auto` says; its results come in [`UpdateStatus::nodes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceStarted {
    /// Nodes the round goes through.
    pub nodes: usize,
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
    fn version_order() {
        assert!(version_newer("0.3.0", "0.2.9"));
        assert!(version_newer("v1.10.0", "1.9.0"));
        assert!(!version_newer("0.2.0", "0.2.0"));
        assert!(!version_newer("0.2.0-rc.1", "0.2.0"));
        assert!(!version_newer("0.1.0", "0.2.0"));
        assert!(!version_newer("nonsense", "0.1.0"));
    }
}
