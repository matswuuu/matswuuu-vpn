//! Moving a pool's node to a new server. The blocked server may be out of reach from here, so
//! nothing is copied from it: what was set up on the node through this server's API is set up
//! again from what the pool kept (each protocol's install, each subscription's request, each
//! connector's settings), and from the split routings this server keeps. The node keeps its
//! id, and its subscriptions theirs, so everything that refers to them (connectors, routings,
//! accounts' access, the devices' connections) stays as it is; only the addresses and secrets
//! in the subscriptions' configs change, which client apps pick up when they next refresh.

use vpn_api::{AddUserRequest, InstallRequest};
use vpn_i18n::tr;

use crate::api::{NodeKind, PoolCheck, PoolStatus, ProtocolUser};
use crate::cloud::routes::spawn_delete;
use crate::http::{ApiErr, OrNotFound, Shared};
use crate::nodes;
use crate::secrets;
use crate::state::{CloudServerRecord, NodeRecord, PoolRecord, State};

/// `node`, reached on the pool's server `v` instead.
fn on_server(node: NodeRecord, v: &CloudServerRecord) -> Result<NodeRecord, String> {
    let host = v
        .server
        .public_ip
        .clone()
        .ok_or_else(|| tr!("its new server has no address"))?;
    let auth = v
        .pending_auth
        .clone()
        .ok_or_else(|| tr!("the new server's SSH key is gone"))?;
    Ok(NodeRecord {
        kind: NodeKind::Ssh,
        host,
        port: v.server.ssh_port,
        user: v.server.user.clone(),
        auth: Some(auth),
        sudo: true,
        host_key: v.server.host_key.clone(),
        ..node
    })
}

/// Whether server `server` is still the one pool `pool` sets up (it may have been deleted, or
/// the pool with it, meanwhile).
fn still_pending(st: &State, pool: &str, server: &str) -> bool {
    st.pool(pool)
        .is_some_and(|p| p.pool.pending.as_deref() == Some(server))
        && st
            .cloud_server(server)
            .is_some_and(|v| v.server.status == crate::api::CloudServerStatus::Ready)
}

/// Make pool `p`'s first server, `v`, its node. `checked` is the check of its address.
pub(super) async fn first_node(
    s: &Shared,
    p: &PoolRecord,
    v: &CloudServerRecord,
    checked: PoolCheck,
) -> Result<(), String> {
    let mut node = on_server(
        NodeRecord {
            id: secrets::new_id(),
            name: p.pool.name.clone(),
            kind: NodeKind::Ssh,
            host: String::new(),
            port: 22,
            user: String::new(),
            auth: None,
            sudo: true,
            public_host: None,
            host_key: None,
            protocols: Vec::new(),
            dns: None,
            dns_data: serde_json::Value::Null,
            country: None,
            detected_country: None,
            position: None,
            limit: None,
            used: 0,
        },
        v,
    )?;
    // Its servers are all in one region: the country found now holds for the next ones. Not
    // finding it out is no reason not to start.
    node.detected_country = s
        .on_node(&node, async |conn| nodes::detect_country(conn).await)
        .await
        .ok();
    let pool = &p.pool.id;
    s.mutate(|st| {
        if !still_pending(st, pool, &v.server.id) {
            return Ok(());
        }
        if let Some(server) = st.cloud_server_mut(&v.server.id) {
            server.server.node = Some(node.id.clone());
            server.pending_auth = None;
            server.server.message = None;
        }
        let p = st.pool_mut(pool).or_404("pool")?;
        p.pool.node = Some(node.id.clone());
        p.pool.server = Some(v.server.id.clone());
        p.pool.pending = None;
        p.pool.status = PoolStatus::Active;
        p.pool.message = None;
        p.pool.last_check = Some(checked);
        p.failures = 0;
        st.nodes.push(node);
        Ok(())
    })
    .await
    .map_err(|e| e.body.message)
}

/// An address `request` sets to the old server's own: left out, so the node's new one is used.
fn drop_old_address(request: &mut AddUserRequest, old: &str) {
    let address = match request {
        AddUserRequest::Xray { options, .. } => &mut options.address,
        AddUserRequest::SingBox { options, .. } => &mut options.address,
        AddUserRequest::AmneziaWg { options, .. } => &mut options.address,
        AddUserRequest::NaiveProxy { options, .. } => &mut options.address,
    };
    if address
        .as_deref()
        .is_some_and(|a| vpn_api::bare_host(a) == old)
    {
        *address = None;
    }
}

/// Move pool `p`'s node `node_id` to its new server `v` (ready, its address checked:
/// `checked`): install the node's protocols there and add its subscriptions, point the node at
/// it, then put back the node's connectors, DNS record and split routings, and delete the old
/// server. Until the node is pointed at `v` nothing about it changes, so a failure leaves it on
/// the old server.
pub(super) async fn take_over(
    s: &Shared,
    p: &PoolRecord,
    node_id: &str,
    v: &CloudServerRecord,
    checked: PoolCheck,
) -> Result<(), String> {
    let guard = s.lock_node(node_id).await;
    let read = s
        .read(|st| {
            let node = st.node(node_id).cloned()?;
            // Subscriptions are added again; split routings' own users get new ones.
            let users: Vec<ProtocolUser> = st
                .users
                .iter()
                .filter(|u| u.node == node_id && u.account.is_some())
                .cloned()
                .collect();
            // A split-routing entry is installed with its routing merged in.
            let plans: Vec<_> = node
                .protocols
                .iter()
                .map(|pr| crate::routing::plan_for_reinstall(st, node_id, &pr.id).map(|r| r.1))
                .collect();
            Some((node, users, plans))
        })
        .await
        .map_err(|e| e.body.message)?;
    let (node, users, plans) = read.ok_or_else(|| tr!("its node is gone"))?;
    let target = on_server(node.clone(), v)?;
    let mut notes: Vec<String> = node
        .protocols
        .iter()
        .filter(|pr| p.install_of(&pr.id).is_none())
        .map(|pr| {
            tr!(
                "{} was not installed through this server, so it could not be installed on the \
                 new one: install it again",
                pr.label()
            )
        })
        .collect();
    let added = s
        .with_conn(&target, async |conn| {
            for (protocol, plan) in node.protocols.iter().zip(&plans) {
                let Some(spec) = p.install_of(&protocol.id) else {
                    continue;
                };
                let installed = match (&spec.install, plan) {
                    (InstallRequest::SingBox { config }, Some(plan)) => {
                        nodes::install_routed(conn, &target, protocol, config, plan).await
                    }
                    (install, _) => nodes::install(conn, &target, protocol, install).await,
                };
                installed.map_err(|e| ApiErr::node(&target, e))?;
            }
            let mut added = Vec::new();
            for user in &users {
                let Some(protocol) = node
                    .protocol(&user.protocol)
                    .filter(|pr| p.install_of(&pr.id).is_some())
                else {
                    continue;
                };
                let mut request = p
                    .request_of(&user.id)
                    .cloned()
                    .unwrap_or_else(|| AddUserRequest::new(protocol.protocol, user.name.clone()));
                user.name.clone_into(request.user_mut());
                drop_old_address(&mut request, vpn_api::bare_host(&node.host));
                let config = nodes::add_user(conn, &target, protocol, &request)
                    .await
                    .map_err(|e| ApiErr::node(&target, e))?;
                added.push((user.id.clone(), config));
            }
            Ok(added)
        })
        .await
        .map_err(|e| e.body.message)?;

    let pool = &p.pool.id;
    let old = &p.pool.server;
    let switched = s
        .mutate(|st| {
            if !still_pending(st, pool, &v.server.id) {
                return Ok(None);
            }
            let n = st.node_mut(node_id).or_404("node")?;
            n.kind = target.kind;
            n.host.clone_from(&target.host);
            n.port = target.port;
            n.user.clone_from(&target.user);
            n.auth.clone_from(&target.auth);
            n.sudo = target.sudo;
            n.host_key.clone_from(&target.host_key);
            let dns = n.dns.is_some();
            for (id, config) in &added {
                if let Some(u) = st.users.iter_mut().find(|u| u.id == *id) {
                    u.config = config.clone();
                }
            }
            let exits: Vec<String> = st
                .users
                .iter()
                .filter(|u| u.node == node_id && u.account.is_none())
                .map(|u| u.id.clone())
                .collect();
            for id in &exits {
                st.forget_user(id);
            }
            if let Some(new) = st.cloud_server_mut(&v.server.id) {
                new.server.node = Some(node_id.to_string());
                new.pending_auth = None;
                new.server.message = None;
            }
            let delete = old.as_deref().and_then(|o| super::discard(st, o));
            if let Some(o) = old.as_deref().and_then(|o| st.cloud_server_mut(o)) {
                o.server.message = Some(tr!(
                    "replaced by {}; deleting it at the provider",
                    v.server.name
                ));
            }
            let p = st.pool_mut(pool).or_404("pool")?;
            p.pool.server = Some(v.server.id.clone());
            p.pool.pending = None;
            p.pool.status = PoolStatus::Active;
            p.pool.message = None;
            p.pool.replaced += 1;
            p.pool.last_check = Some(checked);
            p.failures = 0;
            p.strikes = 0;
            let connectors: Vec<_> = p
                .connectors
                .iter()
                .map(|c| (c.connector.clone(), c.spec.clone()))
                .collect();
            Ok(Some((delete, dns, connectors)))
        })
        .await
        .map_err(|e| e.body.message)?;
    drop(guard);
    // Deleted meanwhile, with the pool or the server: nothing moved.
    let Some((delete, dns, connectors)) = switched else {
        return Ok(());
    };
    if let Some(old) = delete {
        spawn_delete(s, old);
    }
    // Connectors with an end on the node, applied again: on the new server, and on the other
    // end to the node's new address.
    for (id, spec) in connectors {
        if let Err(e) = crate::http::apply_connector(s, &spec).await {
            let name = s
                .read(|st| {
                    st.connectors
                        .iter()
                        .find(|c| c.id == id)
                        .map(|c| c.name.clone())
                })
                .await
                .ok()
                .flatten()
                .unwrap_or(id);
            notes.push(tr!(
                "connector {name}: {}; install it again",
                e.body.message
            ));
        }
    }
    // Its DNS name follows it.
    if dns {
        crate::cloud::dns::routes::make_node_record(s, node_id, target.host.clone()).await;
    }
    // Routings through the node or from it: applied again, its exit users added there anew.
    crate::routing::reconcile_soon(s, Some((node_id.to_string(), None)));
    // Accounts with access to it that lack a subscription (one could not be added before).
    super::subscribe_soon(s, Some(node_id));
    if !notes.is_empty() {
        let kept = s
            .mutate(|st| {
                if let Some(p) = st.pool_mut(pool) {
                    p.pool.message = Some(notes.join("\n"));
                }
                Ok(())
            })
            .await;
        if let Err(e) = kept {
            eprintln!("vpn-server: pool {pool}: {}", e.body.message);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_drop_the_old_servers_address_only() {
        let mut request = AddUserRequest::Xray {
            user: "alice".into(),
            options: vpn_api::XrayClientOptions {
                address: Some("203.0.113.50".into()),
                ..Default::default()
            },
        };
        drop_old_address(&mut request, "203.0.113.50");
        assert_eq!(request.address(), None);
        let mut cdn = AddUserRequest::Xray {
            user: "alice".into(),
            options: vpn_api::XrayClientOptions {
                address: Some("cdn.example.com".into()),
                ..Default::default()
            },
        };
        drop_old_address(&mut cdn, "203.0.113.50");
        assert_eq!(cdn.address(), Some("cdn.example.com"));
    }
}
