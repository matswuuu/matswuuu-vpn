//! `/cloud/...`: provider accounts, and the servers rented from them (see [`crate::api`]).
//!
//! Creating a server returns as soon as the provider has started it, with the admin user's
//! private key (shown only then; kept here only for the node, if one is added). A background task then waits for it to run, for its
//! first-boot script to report on the console, checks the protection over SSH with the
//! reported host key pinned, and adds the server as a node. These tasks pick up again when
//! the server restarts ([`resume`]).

use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use vpn_api::runner::ssh_client::ConnectError;
use vpn_api::SshAuth;
use vpn_i18n::tr;

use super::bootstrap::{self, Bootstrap};
use super::{
    has_network_rules, ingress_rules, new_ssh_key, random_ssh_port, sizes, validate_admin_user,
    validate_config, CloudProvider, ConsoleReport, CreateRequest, Phase,
};
use crate::api::{
    codes, validate_sources, CloudServer, CloudServerImport, CloudServerSpec, CloudServerStatus,
    Firewall, FirewallRule, FirewallSpec, NewCloudServer, NodeKind, Provider, ProviderSpec,
    DEFAULT_CLOUD_USER, MAX_FIREWALL_RULES,
};
use crate::http::{ApiErr, ApiResult, Caller, OrNotFound, Shared};
use crate::nodes::{NodeConn, NodeError};
use crate::secrets;
use crate::state::{CloudServerRecord, DnsOwner, NodeRecord, ProviderRecord};

pub fn routes() -> Router<Shared> {
    Router::new()
        .route(
            "/cloud/providers",
            get(list_providers).post(create_provider),
        )
        .route(
            "/cloud/providers/{id}",
            axum::routing::put(update_provider).delete(delete_provider),
        )
        .route("/cloud/servers", get(list_servers).post(create_server))
        .route("/cloud/servers/import", axum::routing::post(import_server))
        .route("/cloud/servers/{id}", get(get_server).delete(delete_server))
        .route(
            "/cloud/servers/{id}/firewall",
            get(get_firewall).put(set_firewall),
        )
}

pub(crate) fn provider_failed(message: impl Into<String>) -> ApiErr {
    ApiErr::new(StatusCode::BAD_GATEWAY, codes::PROVIDER_FAILED, message)
}

fn provider_view(p: &ProviderRecord) -> Provider {
    Provider {
        id: p.id.clone(),
        name: p.name.clone(),
        config: p.config.redacted(),
        sizes: sizes(&p.config),
        network_rules: has_network_rules(&p.config),
    }
}

pub(crate) fn check_name(what: &str, name: &str) -> ApiResult<()> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(ApiErr::bad_request(tr!(
            "{what} names are 1-63 letters, digits, '.', '_' and '-'"
        )))
    }
}

/// Lock for operations on cloud server `id`; separate from node locks.
pub(crate) fn cloud_lock_key(id: &str) -> String {
    format!("cloud:{id}")
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---- providers ------------------------------------------------------------------------------

async fn list_providers(
    AxState(s): AxState<Shared>,
    caller: Caller,
) -> ApiResult<Json<Vec<Provider>>> {
    caller.admin()?;
    let list = s
        .read(|st| st.providers.iter().map(provider_view).collect())
        .await?;
    Ok(Json(list))
}

async fn create_provider(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<ProviderSpec>,
) -> ApiResult<(StatusCode, Json<Provider>)> {
    caller.admin()?;
    let name = spec.name.trim().to_string();
    check_name(&tr!("provider"), &name)?;
    validate_config(&spec.config).map_err(ApiErr::bad_request)?;
    let record = ProviderRecord {
        id: secrets::new_id(),
        name,
        config: spec.config,
    };
    let view = provider_view(&record);
    s.mutate(|st| {
        st.providers.push(record);
        Ok(())
    })
    .await?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn update_provider(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<ProviderSpec>,
) -> ApiResult<Json<Provider>> {
    caller.admin()?;
    let name = spec.name.trim().to_string();
    check_name(&tr!("provider"), &name)?;
    let view = s
        .mutate(|st| {
            let p = st
                .providers
                .iter_mut()
                .find(|p| p.id == id)
                .or_404("provider")?;
            if p.config.kind() != spec.config.kind() {
                return Err(ApiErr::bad_request(tr!(
                    "a provider can't change its kind; add a new one"
                )));
            }
            let mut config = spec.config;
            config.keep_secrets(&p.config);
            validate_config(&config).map_err(ApiErr::bad_request)?;
            p.name = name;
            p.config = config;
            Ok(provider_view(p))
        })
        .await?;
    Ok(Json(view))
}

async fn delete_provider(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    s.mutate(|st| {
        st.provider(&id).or_404("provider")?;
        if st.cloud_servers.iter().any(|v| v.server.provider == id) {
            return Err(ApiErr::conflict(tr!(
                "the provider still has servers here: delete or forget them first"
            )));
        }
        st.providers.retain(|p| p.id != id);
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- servers --------------------------------------------------------------------------------

async fn list_servers(
    AxState(s): AxState<Shared>,
    caller: Caller,
) -> ApiResult<Json<Vec<CloudServer>>> {
    caller.admin()?;
    let list = s
        .read(|st| st.cloud_servers.iter().map(|v| v.server.clone()).collect())
        .await?;
    Ok(Json(list))
}

async fn get_server(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<CloudServer>> {
    caller.admin()?;
    let server = s
        .read(|st| st.cloud_server(&id).map(|v| v.server.clone()))
        .await?
        .or_404("server")?;
    Ok(Json(server))
}

fn check_rules(rules: &[FirewallRule], ssh_sources: &[String]) -> ApiResult<()> {
    if rules.len() > MAX_FIREWALL_RULES {
        return Err(ApiErr::bad_request(tr!(
            "at most {MAX_FIREWALL_RULES} firewall rules"
        )));
    }
    for rule in rules {
        rule.validate().map_err(ApiErr::bad_request)?;
    }
    validate_sources(ssh_sources).map_err(ApiErr::bad_request)
}

/// The provider of cloud server record `v`.
async fn provider_of(
    s: &Shared,
    provider: &str,
) -> ApiResult<(ProviderRecord, Arc<dyn CloudProvider>)> {
    let record = s
        .read(|st| st.provider(provider).cloned())
        .await?
        .or_404("provider")?;
    let provider = s
        .providers
        .provider(&record.config)
        .map_err(ApiErr::internal)?;
    Ok((record, provider))
}

async fn create_server(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<CloudServerSpec>,
) -> ApiResult<(StatusCode, Json<NewCloudServer>)> {
    caller.admin()?;
    let name = spec.name.trim().to_string();
    check_name(&tr!("server"), &name)?;
    let user = spec
        .user
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .unwrap_or(DEFAULT_CLOUD_USER)
        .to_string();
    validate_admin_user(&user).map_err(ApiErr::bad_request)?;
    let ssh_port = spec.ssh_port.unwrap_or_else(random_ssh_port);
    if ssh_port == 0 || ssh_port == 22 {
        return Err(ApiErr::bad_request(tr!(
            "pick an SSH port other than 22 (and not 0)"
        )));
    }
    check_rules(&spec.firewall, &spec.ssh_sources)?;
    let id = secrets::new_id();
    let dns = match &spec.dns {
        Some(d) => Some(super::dns::routes::check_spec(&s, d, DnsOwner::CloudServer(&id)).await?),
        None => None,
    };
    let (provider_record, provider) = provider_of(&s, &spec.provider).await?;

    // One key, for the admin user: it goes back to the caller, and with `add_node` it is also
    // kept until it moves to the node, which manages the server with it.
    let user_key = new_ssh_key(&format!("{user}@{name}")).map_err(ApiErr::internal)?;
    let authorized = vec![user_key.public.clone()];

    let server = CloudServer {
        id,
        name: name.clone(),
        provider: provider_record.id.clone(),
        size: spec.size,
        status: CloudServerStatus::Provisioning,
        message: Some(tr!("creating it at the provider")),
        public_ip: None,
        ssh_port,
        user: user.clone(),
        ssh_sources: spec.ssh_sources.clone(),
        firewall: spec.firewall.clone(),
        node: None,
        host_key: None,
        verified: false,
        created: now(),
        dns,
    };
    let rules = ingress_rules(&server);
    let user_data = bootstrap::user_data(&Bootstrap {
        user: &user,
        ssh_port,
        authorized_keys: &authorized,
        rules: &rules,
    });
    let id = server.id.clone();
    let record = CloudServerRecord {
        server,
        provider_data: serde_json::Value::Null,
        pending_auth: spec.add_node.then(|| SshAuth::Key {
            private_key: user_key.private.clone(),
            passphrase: String::new(),
        }),
        dns_data: serde_json::Value::Null,
    };
    s.mutate(|st| {
        st.cloud_servers.push(record);
        Ok(())
    })
    .await?;

    // In a task of its own, so a client hanging up doesn't leave a half-created server.
    let size = spec.size;
    let task = tokio::spawn({
        let (s, id, name) = (s.clone(), id.clone(), name.clone());
        vpn_i18n::scoped(async move {
            let created = provider
                .create(&CreateRequest {
                    id: &id,
                    name: &name,
                    size,
                    user_data: &user_data,
                    rules: &rules,
                })
                .await;
            let saved = s
                .mutate(|st| {
                    match &created {
                        Ok(data) => {
                            let v = st.cloud_server_mut(&id).or_404("server")?;
                            v.provider_data = data.clone();
                            v.server.message = Some(tr!("starting"));
                        }
                        Err(_) => st.cloud_servers.retain(|v| v.server.id != id),
                    }
                    Ok(())
                })
                .await;
            // Forgotten meanwhile (`forget=true`): it stays at the provider, as asked.
            saved?;
            if created.is_ok() {
                spawn_provision(&s, id.clone());
            }
            created.map_err(provider_failed)
        })
    });
    task.await
        .map_err(|e| ApiErr::internal(tr!("creating the server: {e}")))??;
    let server = s
        .read(|st| st.cloud_server(&id).map(|v| v.server.clone()))
        .await?
        .or_404("server")?;
    Ok((
        StatusCode::CREATED,
        Json(NewCloudServer {
            server,
            ssh_private_key: user_key.private,
            ssh_public_key: user_key.public,
            ssh_key_file: format!("{name}_ed25519"),
        }),
    ))
}

/// Keep a server a client rented and protected itself (see [`CloudServerImport`]).
async fn import_server(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<CloudServerImport>,
) -> ApiResult<(StatusCode, Json<CloudServer>)> {
    caller.admin()?;
    let name = spec.name.trim().to_string();
    check_name(&tr!("server"), &name)?;
    validate_admin_user(&spec.user).map_err(ApiErr::bad_request)?;
    if spec.ssh_port == 0 {
        return Err(ApiErr::bad_request(tr!("SSH ports are 1-65535")));
    }
    check_rules(&spec.firewall, &spec.ssh_sources)?;
    if !spec.provider_data.is_object() {
        return Err(ApiErr::bad_request(tr!(
            "provider_data is what the provider returned when it created the server"
        )));
    }
    let server = CloudServer {
        id: secrets::new_id(),
        name,
        provider: spec.provider.clone(),
        size: spec.size,
        status: CloudServerStatus::Ready,
        message: Some(tr!("set up by a client")),
        public_ip: spec.public_ip,
        ssh_port: spec.ssh_port,
        user: spec.user,
        ssh_sources: spec.ssh_sources,
        firewall: spec.firewall,
        node: spec.node.clone(),
        host_key: spec.host_key,
        verified: false,
        created: now(),
        dns: None,
    };
    let view = server.clone();
    s.mutate(|st| {
        st.provider(&spec.provider).or_404("provider")?;
        if let Some(node) = &spec.node {
            st.node(node).or_404("node")?;
            if st
                .cloud_servers
                .iter()
                .any(|v| v.server.node.as_deref() == Some(node))
            {
                return Err(ApiErr::conflict(tr!(
                    "that node is another cloud server already"
                )));
            }
        }
        st.cloud_servers.push(CloudServerRecord {
            server,
            provider_data: spec.provider_data,
            pending_auth: None,
            dns_data: serde_json::Value::Null,
        });
        Ok(())
    })
    .await?;
    Ok((StatusCode::CREATED, Json(view)))
}

#[derive(Debug, Deserialize)]
struct DeleteQuery {
    /// Only forget it here; leave it at the provider.
    #[serde(default)]
    forget: bool,
}

/// Delete a server at its provider (in the background: 202), or with `forget=true` only
/// forget it. Either way its node is forgotten at once, and with it its DNS record, which is
/// deleted in the background. (Forgetting a server that is no node, or the machine this
/// server runs on, leaves its DNS record as it is.)
async fn delete_server(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Query(q): Query<DeleteQuery>,
) -> ApiResult<Response> {
    caller.admin()?;
    let _guard = s.lock_node(&cloud_lock_key(&id)).await;
    let (server, start, cleanup) = s
        .mutate(|st| {
            let v = st.cloud_server(&id).cloned().or_404("server")?;
            if !q.forget
                && v.provider_data.is_null()
                && v.server.status == CloudServerStatus::Provisioning
            {
                return Err(ApiErr::conflict(tr!(
                    "the provider is still creating the server; try again in a moment"
                )));
            }
            let own_machine = v
                .server
                .node
                .as_deref()
                .and_then(|n| st.node(n))
                .is_some_and(|n| n.kind == NodeKind::Local);
            if own_machine && !q.forget {
                return Err(ApiErr::conflict(tr!(
                    "this is the machine vpn-server runs on, which can't delete itself: forget \
                     it here and terminate it at the provider"
                )));
            }
            // Its own machine stays a node: forgetting only stops managing its firewall.
            let mut cleanup = match v.server.node.as_deref().filter(|_| !own_machine) {
                Some(node) => st.remove_node(node),
                None => Vec::new(),
            };
            if q.forget || v.provider_data.is_null() {
                st.cloud_servers.retain(|v| v.server.id != id);
                return Ok((None, false, cleanup));
            }
            let v = st.cloud_server_mut(&id).or_404("server")?;
            let start = v.server.status != CloudServerStatus::Deleting;
            v.server.node = None;
            v.server.status = CloudServerStatus::Deleting;
            v.server.message = Some(tr!("deleting it at the provider"));
            let server = v.server.clone();
            if let Some(c) = v.take_dns() {
                cleanup.push(c.id.clone());
                st.dns_cleanup.push(c);
            }
            Ok((Some(server), start, cleanup))
        })
        .await?;
    super::dns::routes::spawn_cleanup(&s, cleanup);
    // Its node may have been a split-routing exit.
    crate::routing::reconcile_soon(&s, None);
    if start {
        spawn_delete(&s, id);
    }
    Ok(match server {
        Some(server) => (StatusCode::ACCEPTED, Json(server)).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

/// Where firewall rules of `v` apply now.
fn applies_to(
    v: &CloudServerRecord,
    provider: &ProviderRecord,
    node: Option<&NodeRecord>,
) -> Vec<String> {
    let mut applied = Vec::new();
    if has_network_rules(&provider.config) && !v.provider_data.is_null() {
        applied.push("provider".to_string());
    }
    if node.is_some() && v.server.status == CloudServerStatus::Ready {
        applied.push("host".to_string());
    }
    applied
}

fn firewall_view(server: &CloudServer, applied: Vec<String>) -> Firewall {
    Firewall {
        ssh_port: server.ssh_port,
        ssh_sources: server.ssh_sources.clone(),
        rules: server.firewall.clone(),
        applied,
    }
}

async fn get_firewall(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<Firewall>> {
    caller.admin()?;
    let view = s
        .read(|st| {
            let v = st.cloud_server(&id).or_404("server")?;
            let provider = st.provider(&v.server.provider).or_404("provider")?;
            let node = v.server.node.as_deref().and_then(|n| st.node(n));
            Ok(firewall_view(&v.server, applies_to(v, provider, node)))
        })
        .await??;
    Ok(Json(view))
}

/// Load `rules` (every rule, SSH included) as the server's own firewall.
async fn apply_host_firewall(conn: &NodeConn, rules: &[FirewallRule]) -> Result<(), NodeError> {
    let out = conn
        .runner()
        .run_with_stdin(
            "sh",
            &["-c".into(), bootstrap::apply_firewall_script()],
            bootstrap::nft_ruleset(rules).as_bytes(),
        )
        .await?;
    if out.success() {
        Ok(())
    } else {
        Err(NodeError::Failed(tr!(
            "loading the firewall: {e}",
            e = out.error_text()
        )))
    }
}

/// Replace the rules on the server itself (once it is ready and a node) and at the provider.
/// Nothing is saved unless both took them; sending the same rules again applies both.
async fn set_firewall(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<FirewallSpec>,
) -> ApiResult<Json<Firewall>> {
    caller.admin()?;
    let _guard = s.lock_node(&cloud_lock_key(&id)).await;
    let (v, node) = s
        .read(|st| {
            let v = st.cloud_server(&id).cloned().or_404("server")?;
            let node = v.server.node.as_deref().and_then(|n| st.node(n)).cloned();
            Ok((v, node))
        })
        .await??;
    if v.server.status == CloudServerStatus::Deleting {
        return Err(ApiErr::conflict(tr!("the server is being deleted")));
    }
    let mut server = v.server.clone();
    server.firewall = spec.rules;
    if let Some(sources) = spec.ssh_sources {
        server.ssh_sources = sources;
    }
    check_rules(&server.firewall, &server.ssh_sources)?;
    let rules = ingress_rules(&server);
    let (provider_record, provider) = provider_of(&s, &v.server.provider).await?;
    let applied = applies_to(&v, &provider_record, node.as_ref());

    if let Some(node) = node
        .as_ref()
        .filter(|_| applied.iter().any(|a| a == "host"))
    {
        let _node_guard = s.lock_node(&node.id).await;
        let conn = s
            .connector
            .connect(node)
            .await
            .map_err(|e| ApiErr::node(node, e))?;
        let result = apply_host_firewall(&conn, &rules).await;
        conn.close().await;
        result.map_err(|e| ApiErr::node(node, e))?;
    }
    if applied.iter().any(|a| a == "provider") {
        provider
            .set_rules(&v.provider_data, &rules)
            .await
            .map_err(|e| provider_failed(tr!("updating the provider's network rules: {e}")))?;
    }
    let view = firewall_view(&server, applied);
    s.mutate(|st| {
        let v = st.cloud_server_mut(&id).or_404("server")?;
        v.server.firewall = server.firewall;
        v.server.ssh_sources = server.ssh_sources;
        Ok(())
    })
    .await?;
    Ok(Json(view))
}

// ---- background tasks -----------------------------------------------------------------------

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
        super::dns::routes::resume(&s);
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

fn spawn_provision(s: &Shared, id: String) {
    let s = s.clone();
    tokio::spawn(vpn_i18n::scoped(async move {
        if let Err(Stop::Failed(message)) = provision(&s, &id).await {
            eprintln!("vpn-server: setting up server {id} failed: {message}");
            let _ = update(&s, &id, |v| {
                v.server.status = CloudServerStatus::Failed;
                v.server.message = Some(message);
            })
            .await;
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

fn minutes(d: std::time::Duration) -> u64 {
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
    let data = v.provider_data.clone();

    // 1. Running, with an address.
    let deadline = Instant::now() + t.boot;
    let ip = loop {
        current(s, id).await?;
        match provider.state(&data).await {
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
    super::dns::routes::ensure_record(s, id).await;

    // 2. The first-boot script's report on the console, where the provider shows it.
    let deadline = Instant::now() + t.setup;
    let mut report = ConsoleReport::default();
    loop {
        current(s, id).await?;
        match provider.console(&data).await {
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
    let host_key = report.host_key.clone();
    update(s, id, |v| v.server.host_key.clone_from(&host_key)).await?;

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
    };
    let deadline = Instant::now() + t.setup;
    loop {
        // Each attempt holds the server's lock, so a firewall change waits for it (and sees a
        // node afterwards) instead of slipping in between loading the rules and registering.
        let guard = s.lock_node(&cloud_lock_key(id)).await;
        current(s, id).await?;
        match check_over_ssh(s, &node, &v.server).await {
            Ok(()) => return register(s, id, node, true, None).await,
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
/// record becomes the node's.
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

fn spawn_delete(s: &Shared, id: String) {
    let s = s.clone();
    tokio::spawn(vpn_i18n::scoped(async move {
        if let Err(message) = delete(&s, &id).await {
            eprintln!("vpn-server: deleting server {id} failed: {message}");
            let _ = s
                .mutate(|st| {
                    if let Some(v) = st.cloud_server_mut(&id) {
                        v.server.status = CloudServerStatus::Failed;
                        v.server.message = Some(tr!(
                            "deleting it failed: {message}. Delete it again to retry, or forget it"
                        ));
                    }
                    Ok(())
                })
                .await;
        }
    }));
}

async fn delete(s: &Shared, id: &str) -> Result<(), String> {
    let t = s.cloud_timings;
    let deadline = Instant::now() + t.delete;
    let v = s
        .read(|st| st.cloud_server(id).cloned())
        .await
        .map_err(|e| e.body.message)?;
    let Some(v) = v.filter(|v| v.server.status == CloudServerStatus::Deleting) else {
        return Ok(());
    };
    let (_, provider) = provider_of(s, &v.server.provider)
        .await
        .map_err(|e| tr!("its provider: {e}", e = e.body.message))?;
    loop {
        match provider.delete(&v.provider_data).await {
            Ok(true) => break,
            Ok(false) => {}
            Err(e) if Instant::now() > deadline => return Err(e),
            Err(e) => eprintln!("vpn-server: deleting server {id}: {e}"),
        }
        if Instant::now() > deadline {
            return Err(tr!(
                "the provider did not finish within {} minutes",
                minutes(t.delete)
            ));
        }
        tokio::time::sleep(t.poll).await;
    }
    s.mutate(|st| {
        st.cloud_servers.retain(|v| v.server.id != id);
        Ok(())
    })
    .await
    .map_err(|e| e.body.message)
}
