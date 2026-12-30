use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};

use vpn_api::{InstallRequest, Protocol};

use crate::api::{
    InstallSpec, NodeProtocol, ProtocolConfig, ProtocolInstalled, ProtocolUninstalled, RemoveByName,
};
use crate::nodes;
use crate::secrets;

use super::auth::Caller;
use super::error::protocol_of;
use super::error::{ApiErr, ApiResult, OrNotFound};
use super::helpers::{check_name, trimmed};
use super::server::Shared;
async fn install(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<InstallSpec>,
) -> ApiResult<Json<ProtocolInstalled>> {
    caller.admin()?;
    let protocol = spec.install.protocol();
    let instance = trimmed(spec.instance);
    let config_path = trimmed(spec.config_path);
    if let Some(instance) = &instance {
        if protocol != Protocol::Xray {
            return Err(ApiErr::bad_request(vpn_i18n::tr!(
                "instances only apply to xray"
            )));
        }
        vpn_api::validate_xray_instance(instance)
            .map_err(|e| ApiErr::bad_request(e.to_string()))?;
    }
    if config_path.as_deref().is_some_and(|p| !p.starts_with('/')) {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "config path must be absolute"
        )));
    }
    // awg-quick@<interface> only reads /etc/amnezia/amneziawg/<interface>.conf.
    if protocol == Protocol::AmneziaWg {
        if let Some(path) = &config_path {
            let interface = path
                .strip_prefix(vpn_api::amneziawg::CONFIG_DIR)
                .and_then(|p| p.strip_prefix('/'))
                .and_then(|p| p.strip_suffix(".conf"))
                .filter(|i| vpn_api::Bound::validate(&vpn_api::LinuxInterface::new(*i)).is_ok());
            if interface.is_none() {
                return Err(ApiErr::bad_request(vpn_i18n::tr!(
                    "amneziawg config path must be {}/<interface>.conf",
                    vpn_api::amneziawg::CONFIG_DIR,
                )));
            }
        }
    }
    let (guard, node) = s.locked_node(&id).await?;
    let new = NodeProtocol {
        id: secrets::new_id(),
        protocol,
        instance,
        config_path,
    };
    let entry = node
        .protocols
        .iter()
        .find(|p| p.same_install(&new))
        .cloned()
        .unwrap_or(new);
    // A split-routing entry is reinstalled with its routing merged in, so it never runs
    // without its exits; that needs every exit user on record, else it is applied afterwards.
    let routed = match &spec.install {
        InstallRequest::SingBox { config } => s
            .read(|st| crate::routing::plan_for_reinstall(st, &id, &entry.id))
            .await?
            .map(|(routing, plan)| (config, routing, plan)),
        _ => None,
    };
    let notes = s
        .on_node(&node, async |conn| match &routed {
            Some((settings, _, plan)) => {
                nodes::install_routed(conn, &node, &entry, settings, plan).await
            }
            None => nodes::install(conn, &node, &entry, &spec.install).await,
        })
        .await?;
    let saved = entry.clone();
    let routed_install = routed.is_some();
    // What a pool's node is installed with again on its next server.
    let kept = InstallSpec {
        instance: entry.instance.clone(),
        config_path: entry.config_path.clone(),
        install: spec.install.clone(),
    };
    let (is_entry, is_exit) = s
        .mutate(|st| {
            // First, so forgetting the connectors below prunes its connector exits.
            if let Some((_, routing, _)) = routed {
                crate::routing::save(st, routing);
            }
            if let Some(pool) = st.pool_of_node_mut(&id) {
                pool.keep_install(&saved.id, kept);
            }
            let node = st.node_mut(&id).or_404("node")?;
            let same = |p: &NodeProtocol| p.id == saved.id || p.same_install(&saved);
            if !node.protocols.iter().any(same) {
                node.protocols.push(saved);
            } else {
                // The new config replaced the old one, with what connectors added to it.
                st.forget_connectors_on(&id, Some(&saved.id));
            }
            let is_entry = st.routing(&id, &entry.id).is_some();
            let is_exit = st
                .routings
                .iter()
                .any(|r| r.spec.exits.iter().any(|e| e.on(&id, Some(&entry.id))));
            Ok((is_entry, is_exit))
        })
        .await?;
    drop(guard);
    // On a pool's node, the accounts with access to it are subscribed to the protocol.
    crate::pool::subscribe_soon(&s, Some(&id));
    let this = Some((id.clone(), Some(entry.id.clone())));
    if is_exit || (is_entry && !routed_install) {
        // An exit's connectors are gone (its users stay, but apply again to be sure); an entry
        // installed without its routing needs it back even though its plan is unchanged.
        crate::routing::reconcile_soon(&s, this);
    } else if is_entry {
        // Its connector exits went with the old config.
        crate::routing::reconcile_soon(&s, None);
    }
    Ok(Json(ProtocolInstalled {
        protocol: entry,
        notes,
    }))
}

/// Forget a protocol and its users. Nothing changes on the node.
async fn delete_protocol(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path((id, pid)): Path<(String, String)>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    s.mutate(|st| {
        let node = st.node_mut(&id).or_404("node")?;
        let before = node.protocols.len();
        node.protocols.retain(|p| p.id != pid);
        if node.protocols.len() == before {
            return Err(ApiErr::not_found("protocol"));
        }
        st.users.retain(|u| !(u.node == id && u.protocol == pid));
        st.forget_connectors_on(&id, Some(&pid));
        Ok(())
    })
    .await?;
    crate::routing::reconcile_soon(&s, None);
    Ok(StatusCode::NO_CONTENT)
}

/// A protocol's config file as it is on its node, with its secrets hidden (see
/// [`vpn_api::VpnManager::server_config`]).
async fn protocol_config(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path((id, pid)): Path<(String, String)>,
) -> ApiResult<Json<ProtocolConfig>> {
    caller.admin()?;
    let node = s.node_record(&id).await?;
    let protocol = protocol_of(&node, &pid)?;
    let config = s
        .on_node(&node, async |conn| {
            nodes::server_config(conn, &node, &protocol).await
        })
        .await?;
    Ok(Json(config))
}

/// Uninstall a protocol from its node (see [`vpn_api::VpnManager::uninstall`]), then forget it
/// with its users and connectors. Nothing is forgotten if the node fails.
async fn uninstall_protocol(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path((id, pid)): Path<(String, String)>,
) -> ApiResult<Json<ProtocolUninstalled>> {
    caller.admin()?;
    let (guard, node) = s.locked_node(&id).await?;
    let protocol = protocol_of(&node, &pid)?;
    let report = s
        .on_node(&node, async |conn| {
            nodes::uninstall(conn, &node, &protocol).await
        })
        .await?;
    let leftovers = s
        .mutate(|st| {
            let leftovers = st.connector_leftovers(&id, &pid);
            if let Some(node) = st.node_mut(&id) {
                node.protocols.retain(|p| p.id != pid);
            }
            st.users.retain(|u| !(u.node == id && u.protocol == pid));
            st.forget_connectors_on(&id, Some(&pid));
            Ok(leftovers)
        })
        .await?;
    drop(guard);
    crate::routing::reconcile_soon(&s, None);
    Ok(Json(ProtocolUninstalled { report, leftovers }))
}

/// Remove a user by name, also one this server didn't add.
async fn remove_by_name(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path((id, pid)): Path<(String, String)>,
    Json(body): Json<RemoveByName>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    let name = body.name.trim().to_string();
    check_name("user", &name)?;
    let (_guard, node) = s.locked_node(&id).await?;
    let protocol = protocol_of(&node, &pid)?;
    s.on_node(&node, async |conn| {
        nodes::remove_user(conn, &node, &protocol, &name).await
    })
    .await?;
    s.mutate(|st| {
        st.forget_user_named(&id, &pid, &name);
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/nodes/{id}/protocols", post(install))
        .route("/nodes/{id}/protocols/{pid}", delete(delete_protocol))
        .route(
            "/nodes/{id}/protocols/{pid}/uninstall",
            post(uninstall_protocol),
        )
        .route("/nodes/{id}/protocols/{pid}/config", get(protocol_config))
        .route(
            "/nodes/{id}/protocols/{pid}/remove-user",
            post(remove_by_name),
        )
}
