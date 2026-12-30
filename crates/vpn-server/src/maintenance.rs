//! Hourly upkeep of the nodes, in the round that looks for new releases (see
//! [`crate::update`]). On every node, one at a time per node and all nodes at once:
//!
//! 1. with `auto` on: the OS's packages are upgraded (security fixes, new kernels with their
//!    headers, Amnezia's packages); the node is never rebooted;
//! 2. on nodes with AmneziaWG, always: the amneziawg kernel module is kept built for every
//!    installed kernel and loaded, and enabled interfaces that are down are started again. A
//!    kernel upgraded without its headers otherwise leaves AmneziaWG down after the next reboot,
//!    and with it every connector through it. This only restores what is installed, so it
//!    doesn't wait for `auto`;
//! 3. with `auto` on: the cores installed (xray, sing-box, NaiveProxy) are brought to the
//!    versions this build pins, so after vpn-server updates itself the nodes follow.
//!
//! What each node's upkeep did and what failed is in `GET /server/update` (`nodes`).
//! `POST /server/maintenance` runs a full round right away.

use std::time::Duration;

use axum::extract::State as AxState;
use axum::http::StatusCode;
use axum::Json;
use vpn_api::maintenance;
use vpn_api::Protocol;

use crate::api::{MaintenanceStarted, NodeMaintenance};
use crate::http::{ApiErr, ApiResult, Caller, Shared};
use crate::state::NodeRecord;
use crate::update::runtime;
use crate::util::now;

/// Longest one node's upkeep may take (an OS upgrade with a kernel and a DKMS build is the slow
/// part); the next round tries again.
const NODE_TIMEOUT: Duration = Duration::from_secs(45 * 60);

/// One round over every node; `full` adds the OS and core upgrades. Does nothing while another
/// round runs.
pub async fn run(s: &Shared, full: bool) {
    {
        let mut rt = runtime(s);
        if rt.maintaining {
            return;
        }
        rt.maintaining = true;
    }
    let nodes = match s.read(|st| st.nodes.clone()).await {
        Ok(nodes) => nodes,
        Err(e) => {
            eprintln!(
                "vpn-server: maintenance: reading the nodes: {}",
                e.body.message
            );
            Vec::new()
        }
    };
    let ids: Vec<String> = nodes.iter().map(|n| n.id.clone()).collect();
    let mut rounds = tokio::task::JoinSet::new();
    for node in nodes {
        let s = s.clone();
        rounds.spawn(vpn_i18n::scoped(async move {
            let result = tokio::time::timeout(NODE_TIMEOUT, maintain(&s, &node, full)).await;
            // korsai-ignore[silent-error]: the only error is the timeout (`Elapsed`), which becomes the node's reported error "took longer than ... minutes"
            let (done, errors) = result.unwrap_or_else(|_| {
                (
                    Vec::new(),
                    vec![vpn_i18n::tr!(
                        "took longer than {} minutes; trying again in the next round",
                        NODE_TIMEOUT.as_secs() / 60
                    )],
                )
            });
            let report = NodeMaintenance {
                node: node.id.clone(),
                name: node.name.clone(),
                checked: now(),
                done,
                error: (!errors.is_empty()).then(|| errors.join("; ")),
            };
            for line in &report.done {
                eprintln!("vpn-server: maintenance: {}: {line}", node.name);
            }
            if let Some(e) = &report.error {
                eprintln!("vpn-server: maintenance: {}: {e}", node.name);
            }
            runtime(&s).maintenance.insert(node.id.clone(), report);
        }));
    }
    while rounds.join_next().await.is_some() {}
    let mut rt = runtime(s);
    // Nodes that are gone take their reports with them.
    rt.maintenance.retain(|id, _| ids.contains(id));
    rt.maintaining = false;
}

/// The upkeep of `node`: what it did and what failed, one line each.
async fn maintain(s: &Shared, node: &NodeRecord, full: bool) -> (Vec<String>, Vec<String>) {
    let mut done = Vec::new();
    let mut errors = Vec::new();
    // No install or user change on the node meanwhile.
    let _guard = s.lock_node(&node.id).await;
    // The node as it is now: it may have changed (or gone) while the lock was taken.
    let Ok(Some(node)) = s.read(|st| st.node(&node.id).cloned()).await else {
        return (done, errors);
    };
    let has = |protocol: Protocol| node.protocols.iter().any(|p| p.protocol == protocol);
    let awg = has(Protocol::AmneziaWg);
    if !full && !awg {
        return (done, errors);
    }
    let conn = match s.connect(&node).await {
        Ok(conn) => conn,
        Err(e) => {
            errors.push(e.body.message.clone());
            return (done, errors);
        }
    };
    let runner = conn.runner();
    if full {
        match maintenance::upgrade_os(runner.as_ref()).await {
            Ok(lines) => done.extend(lines),
            Err(e) => errors.push(vpn_i18n::tr!("upgrading the OS packages: {e}")),
        }
    }
    if awg {
        match maintenance::ensure_amneziawg_module(runner.as_ref()).await {
            Ok(lines) => done.extend(lines),
            Err(e) => errors.push(vpn_i18n::tr!("AmneziaWG: {e}")),
        }
    }
    if full {
        for protocol in [Protocol::Xray, Protocol::SingBox, Protocol::NaiveProxy] {
            if !has(protocol) {
                continue;
            }
            match maintenance::upgrade_core(runner.as_ref(), protocol).await {
                Ok(line) => done.extend(line),
                Err(e) => errors.push(vpn_i18n::tr!("upgrading {}: {e}", protocol.name())),
            }
        }
    }
    conn.close().await;
    (done, errors)
}

/// `POST /server/maintenance`: a full round now, in the background.
pub(crate) async fn start(
    AxState(s): AxState<Shared>,
    caller: Caller,
) -> ApiResult<(StatusCode, Json<MaintenanceStarted>)> {
    caller.admin()?;
    if runtime(&s).maintaining {
        return Err(ApiErr::conflict(vpn_i18n::tr!(
            "the nodes are being looked after already"
        )));
    }
    let nodes = s.read(|st| st.nodes.len()).await?;
    let server = s.clone();
    tokio::spawn(vpn_i18n::scoped(async move { run(&server, true).await }));
    Ok((StatusCode::ACCEPTED, Json(MaintenanceStarted { nodes })))
}
