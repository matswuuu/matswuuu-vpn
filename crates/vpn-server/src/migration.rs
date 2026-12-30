//! `/migration/...`: moving the server to another machine (see [`crate::api`]).
//!
//! The old server is frozen first (`export`): from then on every change is refused, so what it
//! hands over is final. The new server takes it over (`import`), with every account's key, and
//! the old one then records where it went (`complete`), or is unfrozen (`cancel`). The old
//! server keeps answering reads and serving subscriptions, as they were, until it is stopped,
//! or until `uninstall` clears it off its machine.

use std::path::{Path, PathBuf};

use axum::extract::{Request, State as AxState};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};

use crate::api::{
    codes, version_newer, CloudServerStatus, Migration, MigrationBundle, MigrationComplete,
    MigrationImport, MigrationImported, MigrationState, MigrationUninstall, MigrationUninstalled,
    NodeKind, NodeSpec, OldLocalNode, MIGRATION_FORMAT,
};
use crate::http::{check_node_spec, ApiErr, ApiResult, Caller, Shared};
use crate::nodes;
use crate::state::{self, State};
use crate::util::now;

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/migration/export", post(export))
        .route("/migration/import", post(import))
        .route("/migration/complete", post(complete))
        .route("/migration/cancel", post(cancel))
        .route("/migration/uninstall", post(uninstall))
}

fn moved(migration: &Migration) -> ApiErr {
    let message = match migration.state {
        MigrationState::Migrating => vpn_i18n::tr!(
            "this server is being moved to another machine and changes nothing meanwhile"
        ),
        MigrationState::Moved => vpn_i18n::tr!(
            "this server has moved to another machine and changes nothing anymore: log in to \
             the new one with the same key"
        ),
    };
    ApiErr::new(StatusCode::CONFLICT, codes::MOVED, message)
}

/// Middleware for every API route but `/migration`: refuse anything but reads once the server
/// was exported.
pub async fn refuse_changes_once_moving(
    AxState(s): AxState<Shared>,
    request: Request,
    next: Next,
) -> Response {
    if matches!(*request.method(), Method::GET | Method::HEAD) {
        return next.run(request).await;
    }
    match s.read(|st| st.migration.clone()).await {
        Ok(None) => next.run(request).await,
        Ok(Some(migration)) => moved(&migration).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Freeze the server and hand over everything it keeps. Operations that were running finish
/// first. Safe to call again: the bundle is the same until the move is cancelled.
async fn export(AxState(s): AxState<Shared>, caller: Caller) -> ApiResult<Json<MigrationBundle>> {
    caller.admin()?;
    s.mutate(|st| {
        if st.migration.is_some() {
            return Ok(());
        }
        // Their background work would carry on here, and again on the new server.
        let busy = st.cloud_servers.iter().find(|v| {
            matches!(
                v.server.status,
                CloudServerStatus::Provisioning
                    | CloudServerStatus::Configuring
                    | CloudServerStatus::Deleting
            )
        });
        if let Some(v) = busy {
            return Err(ApiErr::conflict(vpn_i18n::tr!(
                "cloud server {:?} is still being set up or deleted: move the server once it is \
                 done",
                v.server.name
            )));
        }
        let moving = st.pools.iter().find(|p| {
            matches!(
                p.pool.status,
                crate::api::PoolStatus::Starting | crate::api::PoolStatus::Replacing
            )
        });
        if let Some(p) = moving {
            return Err(ApiErr::conflict(vpn_i18n::tr!(
                "pool {:?} is setting up a server: move the server once it is done",
                p.pool.name
            )));
        }
        st.migration = Some(Migration {
            state: MigrationState::Migrating,
            started: now(),
            moved_to: None,
        });
        Ok(())
    })
    .await?;
    // Changes are refused now; wait for those that were running to finish and be recorded.
    // One lock at a time: holding several could deadlock with an operation that takes two.
    for key in s.lock_keys() {
        drop(s.lock_node(&key).await);
    }
    let state = s
        .read(|st| {
            let mut st = st.clone();
            st.migration = None;
            serde_json::to_value(st)
        })
        .await?
        .map_err(|e| ApiErr::internal(vpn_i18n::tr!("exporting the state: {e}")))?;
    Ok(Json(MigrationBundle {
        format: MIGRATION_FORMAT,
        version: env!("CARGO_PKG_VERSION").into(),
        exported: now(),
        state,
    }))
}

/// Whether `st` holds nothing an import would lose: at most its first account (the admin
/// `vpn-server init` made) and nothing else.
fn is_fresh(st: &State) -> bool {
    st.accounts.len() <= 1
        && st.nodes.is_empty()
        && st.users.is_empty()
        && st.providers.is_empty()
        && st.cloud_servers.is_empty()
        && st.dns_provider.is_none()
        && st.connectors.is_empty()
        && st.routings.is_empty()
        && st.local_connectors.is_empty()
        && st.pools.is_empty()
}

/// Turn the old machine's `local` nodes (normally one) into what `mode` says; one note each.
fn place_old_machine(st: &mut State, mode: Option<&OldLocalNode>) -> ApiResult<Vec<String>> {
    let locals: Vec<(String, String)> = st
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::Local)
        .map(|n| (n.id.clone(), n.name.clone()))
        .collect();
    let Some((_, first)) = locals.first() else {
        return Ok(Vec::new());
    };
    let Some(mode) = mode else {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "the old server manages its own machine as node {first:?}: say whether the new \
             server reaches it over SSH (local_node: {{\"mode\": \"ssh\", ...}}) or forgets it \
             (local_node: {{\"mode\": \"forget\"}})"
        )));
    };
    let mut notes = Vec::new();
    for (id, name) in locals {
        match mode {
            OldLocalNode::Ssh {
                host,
                port,
                user,
                auth,
                sudo,
                host_key,
            } => {
                let host_key = state::trimmed(host_key.as_deref()).map(str::to_string);
                if host_key.as_deref().is_some_and(|fp| {
                    !fp.starts_with("SHA256:") || fp.contains(char::is_whitespace)
                }) {
                    return Err(ApiErr::bad_request(vpn_i18n::tr!(
                        "host_key must look like SHA256:..."
                    )));
                }
                let node = st.node_mut(&id).expect("listed above");
                let spec = NodeSpec {
                    name: name.clone(),
                    kind: NodeKind::Ssh,
                    host: host.trim().to_string(),
                    port: *port,
                    user: user.trim().to_string(),
                    auth: Some(auth.clone()),
                    sudo: *sudo,
                    public_host: node.public_host.clone(),
                    dns: None,
                    country: None,
                    limit: None,
                };
                check_node_spec(&spec, None).map_err(|e| {
                    ApiErr::bad_request(vpn_i18n::tr!("the old machine: {}", e.body.message))
                })?;
                node.kind = NodeKind::Ssh;
                node.host = spec.host;
                node.port = spec.port;
                node.user = spec.user;
                node.auth = spec.auth;
                node.sudo = spec.sudo;
                node.host_key = host_key;
                notes.push(vpn_i18n::tr!(
                    "node {name:?}, the old server's machine, is reached over SSH at {}@{} now",
                    node.user,
                    vpn_api::endpoint(&node.host, node.port)
                ));
            }
            OldLocalNode::Forget => {
                let users = st.users.iter().filter(|u| u.node == id).count();
                // Its DNS record stays as it is: it names the old machine, not the node.
                if let Some(node) = st.node_mut(&id) {
                    node.dns = None;
                    node.dns_data = serde_json::Value::Null;
                }
                st.remove_node(&id);
                notes.push(vpn_i18n::tr!(
                    "node {name:?}, the old server's machine, was forgotten with its {users} \
                     VPN user(s); nothing changed on it"
                ));
            }
        }
    }
    Ok(notes)
}

/// Take over what another server exported (see [`MigrationImport`]).
async fn import(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<MigrationImport>,
) -> ApiResult<Json<MigrationImported>> {
    caller.admin()?;
    let bundle = spec.bundle;
    if bundle.format != MIGRATION_FORMAT {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "the export has format {}, this vpn-server reads {MIGRATION_FORMAT}: install the \
             same vpn-server version as the old server's ({}) here",
            bundle.format,
            bundle.version
        )));
    }
    let ours = env!("CARGO_PKG_VERSION");
    if version_newer(&bundle.version, ours) {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "the export comes from vpn-server {}, newer than this one ({ours}): install {} or \
             newer here first",
            bundle.version,
            bundle.version
        )));
    }
    let mut imported: State = serde_json::from_value(bundle.state).map_err(|e| {
        ApiErr::bad_request(vpn_i18n::tr!("the export is not a vpn-server's state: {e}"))
    })?;
    imported.migration = None;
    // From an older server: its subscriptions get their direct connectors, as on a restart.
    imported.add_direct_connectors();
    if imported.admins() == 0 {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "the export has no admin account"
        )));
    }
    let notes = place_old_machine(&mut imported, spec.local_node.as_ref())?;
    let summary = MigrationImported {
        accounts: imported.accounts.len(),
        nodes: imported.nodes.len(),
        users: imported.users.len(),
        cloud_servers: imported.cloud_servers.len(),
        notes,
    };
    s.mutate(|st| {
        if let Some(m) = &st.migration {
            return Err(moved(m));
        }
        if !spec.replace && !is_fresh(st) {
            return Err(ApiErr::conflict(vpn_i18n::tr!(
                "this vpn-server has nodes, users, accounts or providers of its own, which the \
                 import would replace: import with replace to do that",
            )));
        }
        *st = imported;
        Ok(())
    })
    .await?;
    // DNS records waiting to be deleted, and anything the old server left running.
    crate::cloud::routes::resume(&s);
    Ok(Json(summary))
}

/// Record that the server moved to `moved_to`; it stays frozen.
async fn complete(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<MigrationComplete>,
) -> ApiResult<Json<Migration>> {
    caller.admin()?;
    let url = spec.moved_to.trim().to_string();
    let scheme = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"));
    if scheme.is_none_or(str::is_empty)
        || url.len() > 2048
        || url.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "moved_to must be the new server's URL, like https://203.0.113.20:8443",
        )));
    }
    let migration = s
        .mutate(|st| {
            let m = st.migration.as_mut().ok_or_else(|| {
                ApiErr::conflict(vpn_i18n::tr!(
                    "the server was not exported: POST /migration/export first"
                ))
            })?;
            m.state = MigrationState::Moved;
            m.moved_to = Some(url);
            Ok(m.clone())
        })
        .await?;
    Ok(Json(migration))
}

/// Unfreeze the server: it manages everything again. Once a new server took it over, both
/// would then manage the same nodes.
async fn cancel(AxState(s): AxState<Shared>, caller: Caller) -> ApiResult<StatusCode> {
    caller.admin()?;
    let was = s.mutate(|st| Ok(st.migration.take().is_some())).await?;
    if was {
        crate::cloud::routes::resume(&s);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Clear a server that moved away off its machine (see [`MigrationUninstall`]): first, if
/// asked, the protocols of its own machine's node, then (in the background, once this answer
/// is out) the server itself.
async fn uninstall(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<MigrationUninstall>,
) -> ApiResult<(StatusCode, Json<MigrationUninstalled>)> {
    caller.admin()?;
    let moved = s
        .read(|st| st.migration.as_ref().map(|m| m.state) == Some(MigrationState::Moved))
        .await?;
    if !moved {
        return Err(ApiErr::conflict(vpn_i18n::tr!(
            "only a server that moved away can be uninstalled: export, import and complete the \
             move first",
        )));
    }
    let mut report = Vec::new();
    let mut leftovers = Vec::new();
    if spec.protocols {
        let locals: Vec<String> = s
            .read(|st| {
                st.nodes
                    .iter()
                    .filter(|n| n.kind == NodeKind::Local)
                    .map(|n| n.id.clone())
                    .collect()
            })
            .await?;
        for id in locals {
            let (_guard, node) = s.locked_node(&id).await?;
            for protocol in &node.protocols {
                let out = s
                    .on_node(&node, async |conn| {
                        nodes::uninstall(conn, &node, protocol).await
                    })
                    .await?;
                report.extend(
                    out.lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(|l| vpn_i18n::tr!("{}: {l}", protocol.label())),
                );
                // Forgotten one by one, so trying again carries on where this stopped.
                let left = s
                    .mutate(|st| {
                        let left = st.connector_leftovers(&id, &protocol.id);
                        if let Some(n) = st.node_mut(&id) {
                            n.protocols.retain(|p| p.id != protocol.id);
                        }
                        st.users
                            .retain(|u| !(u.node == id && u.protocol == protocol.id));
                        st.forget_connectors_on(&id, Some(&protocol.id));
                        Ok(left)
                    })
                    .await?;
                leftovers.extend(left);
            }
        }
    }
    let removal = s.self_removal.clone();
    let data_dir = s.data_dir();
    let removing = {
        let lang = vpn_i18n::current();
        tokio::task::spawn_blocking(move || {
            vpn_i18n::with_locale(lang, || removal.schedule(&data_dir))
        })
    }
    .await
    .map_err(|e| ApiErr::internal(vpn_i18n::tr!("removing the server: {e}")))?
    .map_err(ApiErr::conflict)?;
    Ok((
        StatusCode::ACCEPTED,
        Json(MigrationUninstalled {
            report,
            leftovers,
            removing,
        }),
    ))
}

/// Removes vpn-server from the machine it runs on, a moment after it answered.
pub trait SelfRemoval: Send + Sync + 'static {
    /// Arrange for the server to stop and its service, binary and `data_dir` to go; returns
    /// what goes, one item each. Nothing is removed when it fails.
    fn schedule(&self, data_dir: &Path) -> Result<Vec<String>, String>;
}

/// The real thing: a transient systemd unit (outside the server's own, which stopping the
/// server ends) stops and disables the server's service, then deletes its unit file, its
/// binary and its data directory.
pub struct SystemdSelfRemoval;

/// `$1` the service, `$2` its unit file or empty, `$3` the binary or empty, `$4` the data
/// directory.
const REMOVE_SCRIPT: &str = r#"sleep 2
systemctl disable --now "$1" >/dev/null 2>&1 || systemctl stop "$1"
if [ -n "$2" ]; then rm -f "$2"; systemctl daemon-reload; fi
systemctl reset-failed "$1" >/dev/null 2>&1
if [ -n "$3" ]; then rm -f "$3"; fi
rm -rf "$4""#;

/// The systemd service a process runs in, from its `/proc/self/cgroup`.
fn service_unit(cgroup: &str) -> Option<String> {
    cgroup.lines().find_map(|line| {
        let path = line.rsplit_once(':')?.1;
        let unit = path.rsplit('/').next()?;
        (unit.ends_with(".service")
            && unit.len() > ".service".len()
            && unit
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@._-:\\".contains(&b)))
        .then(|| unit.to_string())
    })
}

/// `dir`, resolved, if it is safe to delete as a whole: a data directory (with the server's
/// config or state in it), and not `/` or a top-level system directory.
fn deletable_data_dir(dir: &Path) -> Result<PathBuf, String> {
    let dir = dir
        .canonicalize()
        .map_err(|e| vpn_i18n::tr!("{}: {e}", dir.display(), e = e))?;
    let system = [
        "/", "/root", "/home", "/etc", "/var", "/var/lib", "/usr", "/opt", "/srv",
    ];
    let is_data = dir.join("state.json").is_file() || dir.join("config.json").is_file();
    if system.iter().any(|s| dir == Path::new(s)) || !is_data {
        return Err(vpn_i18n::tr!(
            "{} doesn't look like a data directory of its own: remove vpn-server by hand",
            dir.display()
        ));
    }
    Ok(dir)
}

impl SelfRemoval for SystemdSelfRemoval {
    fn schedule(&self, data_dir: &Path) -> Result<Vec<String>, String> {
        use std::process::Command;
        // korsai-ignore[silent-error]: no readable /proc/self/cgroup means no systemd unit to find, which the error just below reports ("doesn't run as a systemd service here")
        let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
        let unit = service_unit(&cgroup).ok_or_else(|| {
            vpn_i18n::tr!(
                "vpn-server doesn't run as a systemd service here: stop it and remove it by hand"
            )
        })?;
        let data_dir = deletable_data_dir(data_dir)?;
        // Only unit files and binaries put there by hand or by the app: not a package's.
        let unit_file = Command::new("systemctl")
            .args(["show", "-p", "FragmentPath", "--value", &unit])
            .output()
            .ok()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .filter(|f| f.starts_with("/etc/systemd/system/") && !f.contains(".."));
        let binary = std::env::current_exe()
            .ok()
            .map(|p| {
                let p = p.to_string_lossy();
                p.strip_suffix(" (deleted)").unwrap_or(&p).to_string()
            })
            .filter(|p| p.starts_with("/usr/local/") || p.starts_with("/opt/"));
        let out = Command::new("systemd-run")
            .arg(format!("--unit=vpn-server-remove-{}", std::process::id()))
            .args([
                "--collect",
                "--quiet",
                "--",
                "sh",
                "-c",
                REMOVE_SCRIPT,
                "sh",
            ])
            .args([
                unit.as_str(),
                unit_file.as_deref().unwrap_or_default(),
                binary.as_deref().unwrap_or_default(),
            ])
            .arg(&data_dir)
            .output()
            .map_err(|e| vpn_i18n::tr!("running systemd-run: {e}"))?;
        if !out.status.success() {
            return Err(vpn_i18n::tr!(
                "systemd-run failed: {}",
                String::from_utf8_lossy(&out.stderr).trim().to_string()
            ));
        }
        let mut removing = vec![vpn_i18n::tr!("the {unit} service (stopped and disabled)")];
        removing.extend(unit_file);
        removing.extend(binary);
        removing.push(vpn_i18n::tr!(
            "{} (state, keys, certificate)",
            data_dir.display()
        ));
        Ok(removing)
    }
}

#[cfg(test)]
mod tests {
    use vpn_api::SshAuth;

    use super::*;
    use crate::state::{AccountRecord, NodeRecord};

    fn with_local() -> State {
        let mut st = State::default();
        st.accounts
            .push(AccountRecord::new("admin", true, vec![]).0);
        st.nodes.push(NodeRecord {
            id: "self".into(),
            kind: NodeKind::Local,
            public_host: Some("203.0.113.10".into()),
            ..NodeRecord::test_ssh("")
        });
        st
    }

    #[test]
    fn the_old_machine_is_reached_over_ssh_or_forgotten() {
        let mut st = with_local();
        assert!(place_old_machine(&mut st, None).is_err());
        assert!(place_old_machine(&mut State::default(), None)
            .unwrap()
            .is_empty());

        let ssh = |host: &str, host_key: Option<&str>| OldLocalNode::Ssh {
            host: host.into(),
            port: 2222,
            user: "root".into(),
            auth: SshAuth::Password {
                password: "pw".into(),
            },
            sudo: false,
            host_key: host_key.map(str::to_string),
        };
        assert!(place_old_machine(&mut st, Some(&ssh("", None))).is_err());
        assert!(place_old_machine(&mut st, Some(&ssh("203.0.113.10", Some("nope")))).is_err());
        assert_eq!(
            st.nodes[0].kind,
            NodeKind::Local,
            "nothing changes on errors"
        );
        let notes =
            place_old_machine(&mut st, Some(&ssh("203.0.113.10", Some("SHA256:k")))).unwrap();
        assert_eq!(notes.len(), 1, "{notes:?}");
        let node = &st.nodes[0];
        assert_eq!(node.kind, NodeKind::Ssh);
        assert_eq!((node.host.as_str(), node.port), ("203.0.113.10", 2222));
        assert_eq!(node.host_key.as_deref(), Some("SHA256:k"));
        assert_eq!(node.public_host.as_deref(), Some("203.0.113.10"));

        let mut st = with_local();
        st.nodes[0].dns = Some(crate::api::DnsRecord {
            name: "vpn.example.com".into(),
            ttl: 300,
            ip: Some("203.0.113.10".into()),
            error: None,
        });
        place_old_machine(&mut st, Some(&OldLocalNode::Forget)).unwrap();
        assert!(st.nodes.is_empty());
        assert!(st.dns_cleanup.is_empty(), "its record stays");
    }

    #[test]
    fn what_self_removal_removes() {
        assert_eq!(
            service_unit("0::/system.slice/vpn-server.service\n").as_deref(),
            Some("vpn-server.service")
        );
        assert_eq!(
            service_unit("12:pids:/system.slice/vpn@main.service\n0::/x").as_deref(),
            Some("vpn@main.service")
        );
        assert_eq!(
            service_unit("0::/user.slice/user-1000.slice/session-2.scope"),
            None
        );
        assert_eq!(service_unit("0::/.service"), None);
        assert_eq!(service_unit("0::/system.slice/a b.service"), None);

        let dir = tempfile::tempdir().unwrap();
        assert!(deletable_data_dir(dir.path()).is_err(), "no state in it");
        std::fs::write(dir.path().join("state.json"), "{}").unwrap();
        assert!(deletable_data_dir(dir.path()).is_ok());
        assert!(deletable_data_dir(Path::new("/")).is_err());
        assert!(deletable_data_dir(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn fresh_servers() {
        let mut st = with_local();
        assert!(!is_fresh(&st));
        st.nodes.clear();
        assert!(is_fresh(&st));
        st.accounts
            .push(AccountRecord::new("alice", false, vec![]).0);
        assert!(!is_fresh(&st));
    }
}
