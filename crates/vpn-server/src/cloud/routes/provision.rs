use std::time::Instant;

use vpn_api::runner::ssh_client::ConnectError;
use vpn_i18n::tr;

use super::super::bootstrap;
use super::super::{ingress_rules, ConsoleReport, Phase};
use super::cloud_lock_key;
use super::delete::spawn_delete;
use super::firewall::apply_host_firewall;
use super::provider::provider_of;
use crate::api::{CloudServer, CloudServerStatus, NodeKind};
use crate::http::{ApiErr, Shared};
use crate::nodes::NodeError;
use crate::secrets;
use crate::state::{CloudServerRecord, NodeRecord};
/// Pick up provisioning, deleting and deleting DNS records where they were when the server
/// stopped. A server that moved to another machine leaves all of it to the new one.
pub fn resume(s: &Shared) {
    let s = s.clone();
    tokio::spawn(async move {
        let Ok(Some(pending)) = s
            .read(|st| {
                st.migration.is_none().then(|| {
                    st.cloud_servers
                        .iter()
                        .map(|v| (v.server.id.clone(), v.server.status))
                        .collect::<Vec<_>>()
                })
            })
            .await
        else {
            return;
        };
        super::super::dns::routes::resume(&s);
        for (id, status) in pending {
            match status {
                CloudServerStatus::Provisioning | CloudServerStatus::Configuring => {
                    spawn_provision(&s, id);
                }
                CloudServerStatus::Deleting => spawn_delete(&s, id),
                CloudServerStatus::Ready | CloudServerStatus::Failed => {}
            }
        }
    });
}

/// Why provisioning stopped early.
enum Stop {
    /// Deleted, or being deleted, meanwhile.
    Gone,
    Failed(String),
}

impl From<ApiErr> for Stop {
    fn from(e: ApiErr) -> Self {
        Self::Failed(e.body.message)
    }
}

pub(super) fn spawn_provision(s: &Shared, id: String) {
    let s = s.clone();
    tokio::spawn(vpn_i18n::scoped(async move {
        if let Err(Stop::Failed(message)) = provision(&s, &id).await {
            eprintln!("vpn-server: setting up server {id} failed: {message}");
            let kept = update(&s, &id, |v| {
                v.server.status = CloudServerStatus::Failed;
                v.server.message = Some(message);
            })
            .await;
            // Gone: deleted or being deleted meanwhile, so there is nothing to mark. A pool's
            // server, failed, is the pool's to let go of (see `crate::pool`).
            if let Err(Stop::Failed(e)) = kept {
                eprintln!("vpn-server: server {id}: keeping that its setup failed: {e}");
            }
        }
    }));
}

/// Change record `id`, unless it is gone or being deleted.
async fn update(
    s: &Shared,
    id: &str,
    f: impl FnOnce(&mut CloudServerRecord),
) -> Result<CloudServerRecord, Stop> {
    let updated = s
        .mutate(|st| {
            Ok(st
                .cloud_server_mut(id)
                .filter(|v| v.server.status != CloudServerStatus::Deleting)
                .map(|v| {
                    f(v);
                    v.clone()
                }))
        })
        .await?;
    updated.ok_or(Stop::Gone)
}

/// Record `id`, unless it is gone or being deleted.
async fn current(s: &Shared, id: &str) -> Result<CloudServerRecord, Stop> {
    s.read(|st| st.cloud_server(id).cloned())
        .await?
        .filter(|v| v.server.status != CloudServerStatus::Deleting)
        .ok_or(Stop::Gone)
}

pub(super) fn minutes(d: std::time::Duration) -> u64 {
    d.as_secs().div_ceil(60)
}

async fn provision(s: &Shared, id: &str) -> Result<(), Stop> {
    let t = s.cloud_timings;
    let v = current(s, id).await?;
    if v.provider_data.is_null() {
        return Err(Stop::Failed(tr!(
            "interrupted while it was being created: look for an instance tagged vpn-server={id} \
             at the provider, delete it there, and forget this one"
        )));
    }
    let (_, provider) = provider_of(s, &v.server.provider).await?;
    let data = &v.provider_data;

    // 1. Running, with an address.
    let deadline = Instant::now() + t.boot;
    let ip = loop {
        current(s, id).await?;
        match provider.state(data).await {
            Ok(state) => match (state.phase, state.public_ip) {
                (Phase::Running, Some(ip)) => break ip,
                (Phase::Gone, _) => {
                    return Err(Stop::Failed(tr!("the provider deleted the server")))
                }
                (Phase::Stopped, _) => {
                    return Err(Stop::Failed(tr!("the server was stopped at the provider")))
                }
                _ => {}
            },
            Err(e) if Instant::now() > deadline => return Err(Stop::Failed(e)),
            Err(e) => eprintln!("vpn-server: server {id}: {e}"),
        }
        if Instant::now() > deadline {
            return Err(Stop::Failed(tr!(
                "the server did not start within {} minutes",
                minutes(t.boot)
            )));
        }
        tokio::time::sleep(t.poll).await;
    };
    update(s, id, |v| {
        v.server.public_ip = Some(ip.clone());
        v.server.status = CloudServerStatus::Configuring;
        v.server.message = Some(tr!(
            "running; waiting for its first-boot setup (the protection)"
        ));
    })
    .await?;
    super::super::dns::routes::ensure_record(s, id).await;

    // 2. The first-boot script's report on the console, where the provider shows it.
    let deadline = Instant::now() + t.setup;
    let mut report = ConsoleReport::default();
    loop {
        current(s, id).await?;
        match provider.console(data).await {
            Ok(Some(console)) => {
                report = ConsoleReport::parse(&console);
                if let Some(reason) = &report.failed {
                    return Err(Stop::Failed(tr!(
                        "the first-boot setup failed {reason}; see /var/log/vpn-server-bootstrap.log on the server"
                    )));
                }
                if report.done {
                    break;
                }
            }
            // No console: SSH tells when it is done.
            Ok(None) => break,
            Err(e) => eprintln!("vpn-server: server {id}: reading the console: {e}"),
        }
        if Instant::now() > deadline {
            return Err(Stop::Failed(tr!(
                "the first-boot setup did not finish within {} minutes",
                minutes(t.setup)
            )));
        }
        tokio::time::sleep(t.console_poll).await;
    }
    let host_key = &report.host_key;
    update(s, id, |v| v.server.host_key.clone_from(host_key)).await?;

    // 3. Check it over SSH and add it as a node.
    let v = current(s, id).await?;
    let Some(auth) = v.pending_auth.clone() else {
        update(s, id, |v| {
            v.server.status = CloudServerStatus::Ready;
            v.server.message = Some(if report.done {
                tr!("set up; not added as a node, so not checked over SSH")
            } else {
                tr!("running; not added as a node, so this server can't tell whether its setup finished")
            });
        })
        .await?;
        return Ok(());
    };
    let node = NodeRecord {
        id: secrets::new_id(),
        name: v.server.name.clone(),
        kind: NodeKind::Ssh,
        host: ip.clone(),
        port: v.server.ssh_port,
        user: v.server.user.clone(),
        auth: Some(auth),
        sudo: true,
        public_host: None,
        host_key: host_key.clone(),
        protocols: Vec::new(),
        dns: None,
        dns_data: serde_json::Value::Null,
        country: None,
        detected_country: None,
        position: None,
        limit: None,
        used: 0,
    };
    let deadline = Instant::now() + t.setup;
    loop {
        // Each attempt holds the server's lock, so a firewall change waits for it (and sees a
        // node afterwards) instead of slipping in between loading the rules and registering.
        let guard = s.lock_node(&cloud_lock_key(id)).await;
        current(s, id).await?;
        match check_over_ssh(s, &node, &v.server).await {
            Ok(()) => return register(s, id, node, true, None).await,
            // A pool's node moves only to a server whose key it knows.
            Err(NodeError::Connect(ConnectError::UnknownHostKey { fingerprint, .. }))
                if v.server.pool.is_some() =>
            {
                return Err(Stop::Failed(tr!(
                    "its SSH host key {fingerprint} was not reported on its console, so it \
                     can't be checked"
                )));
            }
            Err(NodeError::Connect(ConnectError::UnknownHostKey { fingerprint, .. })) => {
                // The provider shows no console to learn the key from: add the node untrusted,
                // like any new node.
                let message = tr!(
                    "added as a node, not checked: trust its SSH host key {fingerprint} \
                     (compare it with the server's console) with PUT /nodes/{}/host-key",
                    node.id
                );
                register(s, id, node, false, Some(message)).await?;
                return Ok(());
            }
            Err(NodeError::Connect(ConnectError::HostKeyChanged { actual, .. })) => {
                return Err(Stop::Failed(tr!(
                    "the server's SSH host key {actual} is not the one it reported on its console; \
                     someone may be in between"
                )));
            }
            Err(e) if Instant::now() > deadline => {
                return Err(Stop::Failed(tr!("checking it over SSH failed: {e}")));
            }
            Err(e) => eprintln!("vpn-server: server {id}: not ready over SSH yet: {e}"),
        }
        drop(guard);
        tokio::time::sleep(t.poll).await;
    }
}

/// Log in, check the protection, and load the current firewall rules (they may have changed
/// since the first boot).
async fn check_over_ssh(
    s: &Shared,
    node: &NodeRecord,
    server: &CloudServer,
) -> Result<(), NodeError> {
    let conn = s.connector.connect(node).await?;
    let result = async {
        let out = conn
            .runner()
            .run(
                "sh",
                &[
                    "-c".into(),
                    bootstrap::verify_script(&server.user, server.ssh_port),
                ],
            )
            .await?;
        if !out.success() {
            let text = if out.stdout.trim().is_empty() {
                out.error_text()
            } else {
                out.stdout.trim().to_string()
            };
            return Err(NodeError::Failed(text));
        }
        let current = s
            .read(|st| {
                st.cloud_server(&server.id)
                    .map(|v| ingress_rules(&v.server))
            })
            .await
            .ok()
            .flatten()
            .unwrap_or_else(|| ingress_rules(server));
        apply_host_firewall(&conn, &current).await
    }
    .await;
    conn.close().await;
    result
}

/// Add `node` and make it record `id`'s node; the record is then ready. The server's DNS
/// record becomes the node's. A pool's server is only ready: its pool takes it over on its
/// next step (see `crate::pool`), with the key it keeps until then.
async fn register(
    s: &Shared,
    id: &str,
    mut node: NodeRecord,
    verified: bool,
    message: Option<String>,
) -> Result<(), Stop> {
    let added = s
        .mutate(|st| {
            let Some(v) = st
                .cloud_server_mut(id)
                .filter(|v| v.server.status != CloudServerStatus::Deleting)
            else {
                return Ok(false);
            };
            if v.server.pool.is_some() {
                v.server.status = CloudServerStatus::Ready;
                v.server.verified = verified;
                v.server.message = Some(tr!("ready; its pool takes it over"));
                return Ok(true);
            }
            v.server.node = Some(node.id.clone());
            v.server.status = CloudServerStatus::Ready;
            v.server.verified = verified;
            v.server.message = message;
            v.pending_auth = None;
            node.dns = v.server.dns.take();
            node.dns_data = std::mem::take(&mut v.dns_data);
            st.nodes.push(node);
            Ok(true)
        })
        .await?;
    if added {
        Ok(())
    } else {
        Err(Stop::Gone)
    }
}
