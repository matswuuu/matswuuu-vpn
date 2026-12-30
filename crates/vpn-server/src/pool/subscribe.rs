//! Subscriptions on a pool's node for every account given access to it: each such account gets
//! one on each of the node's protocols, with the default options, without asking for it. What
//! is missing is added whenever that may have changed: the node moved to a new server, a
//! protocol was installed on it, an account was given access (or its limit lifted), and when
//! this server starts.

use vpn_api::AddUserRequest;

use crate::api::{NodeProtocol, PoolStatus, ProtocolUser};
use crate::http::{ApiErr, ApiResult, Shared};
use crate::nodes;
use crate::secrets;
use crate::state::{NodeRecord, State};

/// An account to subscribe to a protocol of the node.
struct Missing {
    account: String,
    name: String,
    protocol: NodeProtocol,
}

/// Add the missing subscriptions on pool node `node`, or on every pool's node, in the
/// background.
pub(crate) fn subscribe_soon(s: &Shared, node: Option<&str>) {
    let s = s.clone();
    let node = node.map(str::to_string);
    tokio::spawn(vpn_i18n::scoped(async move {
        let nodes = match node {
            Some(n) => vec![n],
            None => match s
                .read(|st| {
                    st.pools
                        .iter()
                        .filter_map(|p| p.pool.node.clone())
                        .collect()
                })
                .await
            {
                Ok(nodes) => nodes,
                Err(e) => {
                    eprintln!(
                        "vpn-server: subscribing accounts on pools: {}",
                        e.body.message
                    );
                    return;
                }
            },
        };
        for node in nodes {
            if let Err(e) = subscribe(&s, &node).await {
                eprintln!(
                    "vpn-server: subscribing accounts on node {node}: {}",
                    e.body.message
                );
            }
        }
    }));
}

/// Pool node `node` (unless it isn't one, or is moving to a new server: it is subscribed to
/// once there) and the subscriptions it lacks: one per account with access to it, explicitly
/// (admins may use every node but are only subscribed to the ones given to them), and protocol
/// the pool sets up again on its next servers. Nodes and accounts over their limit get none.
fn missing(st: &State, node: &str) -> Option<(NodeRecord, Vec<Missing>)> {
    let p = st.pool_of_node(node)?;
    if matches!(p.pool.status, PoolStatus::Starting | PoolStatus::Replacing) {
        return None;
    }
    let n = st.node(node)?;
    if n.limit_reached() {
        return None;
    }
    let mut missing = Vec::new();
    for account in st
        .accounts
        .iter()
        .filter(|a| a.nodes.iter().any(|x| x == node) && !a.limit_reached())
    {
        for protocol in n
            .protocols
            .iter()
            .filter(|pr| p.install_of(&pr.id).is_some())
        {
            // Taken already: its own, or someone else's under its name.
            if st.user_named(node, &protocol.id, &account.name).is_none() {
                missing.push(Missing {
                    account: account.id.clone(),
                    name: account.name.clone(),
                    protocol: protocol.clone(),
                });
            }
        }
    }
    Some((n.clone(), missing))
}

/// Add the subscriptions pool node `node` lacks (see [`missing`]); one that can't be added is
/// reported, and the others still are.
async fn subscribe(s: &Shared, node: &str) -> ApiResult<()> {
    let _guard = s.lock_node(node).await;
    let Some((node, missing)) = s.read(|st| missing(st, node)).await? else {
        return Ok(());
    };
    if missing.is_empty() {
        return Ok(());
    }
    s.with_conn(&node, async |conn| {
        for m in &missing {
            let request = AddUserRequest::new(m.protocol.protocol, m.name.clone());
            let config = match nodes::add_user(conn, &node, &m.protocol, &request).await {
                Ok(config) => config,
                Err(e) => {
                    eprintln!(
                        "vpn-server: could not subscribe {:?} to {} on node {:?}: {}",
                        m.name,
                        m.protocol.label(),
                        node.name,
                        ApiErr::node(&node, e).body.message
                    );
                    continue;
                }
            };
            let user = ProtocolUser {
                id: secrets::new_id(),
                node: node.id.clone(),
                protocol: m.protocol.id.clone(),
                name: m.name.clone(),
                account: Some(m.account.clone()),
                config,
                usage: 0,
            };
            let recorded = s
                .mutate(|st| crate::http::record_new_user(st, user.clone(), &request))
                .await;
            if let Err(e) = recorded {
                eprintln!(
                    "vpn-server: could not subscribe {:?} on node {:?}: {}",
                    m.name, node.name, e.body.message
                );
                // Take the credential back off the node: nobody may hold it.
                if let Err(e) = nodes::remove_user(conn, &node, &m.protocol, &user.name).await {
                    eprintln!(
                        "vpn-server: could not remove {:?} from node {:?} again: {e}",
                        user.name, node.name
                    );
                }
            }
        }
        Ok(())
    })
    .await
}
