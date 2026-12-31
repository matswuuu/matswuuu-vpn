//! Whether a pool's server is blocked, as this server sees it: only this server decides, never
//! the devices that use the node. A server this one can't connect to over SSH is taken for
//! blocked; one it can is not.

use vpn_i18n::tr;

use crate::api::PoolCheck;
use crate::http::Shared;
use crate::nodes::NodeError;
use crate::state::NodeRecord;

/// What a check of a server found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Reach {
    /// An SSH connection opened: not blocked.
    Reached,
    /// No SSH connection, for this reason: blocked.
    Unreachable(String),
}

/// Connect to `node` over SSH and close the connection again. An error means the check could
/// not tell: there was nothing to connect with (the node has no SSH credentials).
pub(super) async fn reach(s: &Shared, node: &NodeRecord) -> Result<Reach, String> {
    match s.connector.connect(node).await {
        Ok(conn) => {
            conn.close().await;
            Ok(Reach::Reached)
        }
        Err(NodeError::Connect(e)) => Ok(Reach::Unreachable(e.to_string())),
        Err(NodeError::Failed(e)) => Err(e),
    }
}

/// What a check of `ip` at `at` found, as kept on the pool.
pub(super) fn record(ip: &str, result: &Result<Reach, String>, at: u64) -> PoolCheck {
    let (blocked, findings, error) = match result {
        Ok(Reach::Reached) => (false, Vec::new(), None),
        Ok(Reach::Unreachable(e)) => (
            true,
            vec![tr!("this server can't connect to it over SSH: {e}")],
            None,
        ),
        Err(e) => (false, Vec::new(), Some(e.clone())),
    };
    PoolCheck {
        at,
        ip: ip.to_string(),
        blocked,
        findings,
        error,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_out_of_ssh_reach_is_blocked() {
        let ip = "203.0.113.7";
        let reached = record(ip, &Ok(Reach::Reached), 1);
        assert!(!reached.blocked && reached.findings.is_empty() && reached.error.is_none());
        let gone = record(ip, &Ok(Reach::Unreachable("timed out".into())), 1);
        assert!(gone.blocked && gone.error.is_none());
        assert_eq!(
            gone.findings,
            ["this server can't connect to it over SSH: timed out"]
        );
        let unknown = record(ip, &Err("node has no SSH credentials".into()), 1);
        assert!(!unknown.blocked && unknown.findings.is_empty());
        assert_eq!(
            unknown.error.as_deref(),
            Some("node has no SSH credentials")
        );
    }
}
