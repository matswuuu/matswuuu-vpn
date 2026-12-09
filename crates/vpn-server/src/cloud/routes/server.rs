use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use vpn_api::SshAuth;
use vpn_i18n::tr;

use super::super::bootstrap::{self, Bootstrap};
use super::super::{
    ingress_rules, new_ssh_key, random_ssh_port, validate_admin_user, CreateRequest,
};
use super::delete::spawn_delete;
use super::firewall::check_rules;
use super::provider::{provider_failed, provider_of};
use super::provision::spawn_provision;
use super::{check_name, cloud_lock_key, now};
use crate::api::{
    CloudServer, CloudServerImport, CloudServerSpec, CloudServerStatus, NewCloudServer, NodeKind,
    DEFAULT_CLOUD_USER,
};
use crate::http::{ApiErr, ApiResult, Caller, OrNotFound, Shared};
use crate::secrets;
use crate::state::{CloudServerRecord, DnsOwner};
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
        Some(d) => {
            Some(super::super::dns::routes::check_spec(&s, d, DnsOwner::CloudServer(&id)).await?)
        }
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
    super::super::dns::routes::spawn_cleanup(&s, cleanup);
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

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/cloud/servers", get(list_servers).post(create_server))
        .route("/cloud/servers/import", axum::routing::post(import_server))
        .route("/cloud/servers/{id}", get(get_server).delete(delete_server))
}
