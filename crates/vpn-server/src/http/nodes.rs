use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};

use crate::api::{CheckResult, HostKey, HostTrace, Node, NodeKind, NodeSpec, TraceQuery};
use crate::cloud;
use crate::nodes;
use crate::secrets;
use crate::state::NodeRecord;

use super::auth::Caller;
use super::error::{ApiErr, ApiResult, OrNotFound};
use super::helpers::trimmed;
use super::server::Shared;
async fn list_nodes(AxState(s): AxState<Shared>, Caller(c): Caller) -> ApiResult<Json<Vec<Node>>> {
    let nodes = s
        .read(|st| {
            st.nodes
                .iter()
                .filter(|n| c.can_use(&n.id))
                .map(|n| n.view(c.admin))
                .collect()
        })
        .await?;
    Ok(Json(nodes))
}

/// Check `spec`; `stored` is the auth kept when the spec has none.
pub(crate) fn check_node_spec(spec: &NodeSpec, stored: Option<&vpn_api::SshAuth>) -> ApiResult<()> {
    if spec.name.trim().is_empty() {
        return Err(ApiErr::bad_request(vpn_i18n::tr!("node name is required")));
    }
    if let Some(Some(country)) = &spec.country {
        if !country.trim().is_empty() {
            vpn_api::routing::normalize_country(country)
                .map_err(|e| ApiErr::bad_request(e.to_string()))?;
        }
    }
    if spec.kind == NodeKind::Local {
        return Ok(());
    }
    let host = spec.host.trim();
    if host.is_empty() || host.chars().any(char::is_whitespace) || host.starts_with('-') {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "host must be an IP address or domain name",
        )));
    }
    let user = spec.user.trim();
    if user.is_empty() || user.chars().any(char::is_whitespace) || user.contains('@') {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "user must be a plain user name"
        )));
    }
    if spec.port == 0 {
        return Err(ApiErr::bad_request(vpn_i18n::tr!("port must be 1-65535")));
    }
    match spec.auth.as_ref().or(stored) {
        Some(auth) if !auth.is_empty() => Ok(()),
        _ => Err(ApiErr::bad_request(vpn_i18n::tr!(
            "SSH credentials are required: a private key or a password",
        ))),
    }
}

fn apply_node_spec(node: &mut NodeRecord, spec: NodeSpec) {
    let host = spec.host.trim().to_string();
    if node.kind != spec.kind || node.host != host || node.port != spec.port {
        // The trusted key was for the old endpoint.
        node.host_key = None;
    }
    node.name = spec.name.trim().to_string();
    node.kind = spec.kind;
    node.host = host;
    node.port = spec.port;
    node.user = spec.user.trim().to_string();
    node.sudo = spec.sudo;
    node.public_host = trimmed(spec.public_host);
    if let Some(limit) = spec.limit {
        node.limit = crate::api::traffic_limit(limit);
    }
    // Checked by `check_node_spec`; left out, the stored one stays.
    if let Some(country) = spec.country {
        node.country = trimmed(country).and_then(|c| vpn_api::routing::normalize_country(&c).ok());
    }
    match spec.kind {
        NodeKind::Local => node.auth = None,
        NodeKind::Ssh => {
            if let Some(auth) = spec.auth {
                node.auth = Some(auth);
            }
        }
    }
}

/// Add a node, and make the DNS record it asks for. The node is added even if the DNS
/// provider refuses the record: the record then keeps the error.
async fn create_node(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(mut spec): Json<NodeSpec>,
) -> ApiResult<(StatusCode, Json<Node>)> {
    caller.admin()?;
    check_node_spec(&spec, None)?;
    let dns = spec.dns.take();
    let mut node = NodeRecord {
        id: secrets::new_id(),
        name: String::new(),
        kind: spec.kind,
        host: String::new(),
        port: spec.port,
        user: String::new(),
        auth: None,
        sudo: false,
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
    };
    apply_node_spec(&mut node, spec);
    let ip = match &dns {
        Some(spec) => {
            let (record, ip) = cloud::dns::routes::plan_node_record(&s, &node, spec).await?;
            node.dns = Some(record);
            Some(ip)
        }
        None => None,
    };
    let id = node.id.clone();
    s.mutate(|st| {
        st.nodes.push(node);
        Ok(())
    })
    .await?;
    if let Some(ip) = ip {
        cloud::dns::routes::make_node_record(&s, &id, ip).await;
    }
    let view = s
        .read(|st| st.node(&id).map(|n| n.view(true)))
        .await?
        .or_404("node")?;
    Ok((StatusCode::CREATED, Json(view)))
}

async fn update_node(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<NodeSpec>,
) -> ApiResult<Json<Node>> {
    caller.admin()?;
    if spec.dns.is_some() {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "a node's DNS record changes with PUT /nodes/{id}/dns"
        )));
    }
    let view = s
        .mutate(|st| {
            let node = st.node_mut(&id).or_404("node")?;
            check_node_spec(&spec, node.auth.as_ref())?;
            apply_node_spec(node, spec);
            Ok(node.view(true))
        })
        .await?;
    // A new country or name changes the split routings it is an exit of.
    crate::routing::reconcile_soon(&s, None);
    Ok(Json(view))
}

/// Forget the node, its protocols and protocol users. Nothing changes on the node; its DNS
/// record is deleted (in the background).
async fn delete_node(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    let cleanup = s
        .mutate(|st| {
            st.node(&id).or_404("node")?;
            if let Some(pool) = st.pool_of_node(&id) {
                return Err(ApiErr::conflict(vpn_i18n::tr!(
                    "this node is pool {:?}'s: delete the pool instead",
                    pool.pool.name
                )));
            }
            Ok(st.remove_node(&id))
        })
        .await?;
    cloud::dns::routes::spawn_cleanup(&s, cleanup);
    crate::routing::reconcile_soon(&s, None);
    Ok(StatusCode::NO_CONTENT)
}

/// Report the node's OS and backends. The first successful check also asks the node which
/// country it is in (from the node itself), unless that is known; failing to tell is no error.
async fn check_node(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<CheckResult>> {
    caller.admin()?;
    let (guard, node) = s.locked_node(&id).await?;
    let detect = node.detected_country.is_none();
    let (info, country) = s
        .on_node(&node, async |conn| {
            let info = nodes::check(conn).await?;
            let country = if detect {
                nodes::detect_country(conn).await.ok()
            } else {
                None
            };
            Ok((info, country))
        })
        .await?;
    if let Some(code) = country {
        s.mutate(|st| {
            if let Some(n) = st.node_mut(&id) {
                n.detected_country = Some(code);
            }
            Ok(())
        })
        .await?;
        drop(guard);
        crate::routing::reconcile_soon(&s, None);
    }
    Ok(Json(CheckResult { info }))
}

/// The route from the node to a host: the routers on the way and their round trips, as the node
/// sees them. For anyone who may use the node: it only reads, and changes nothing there.
async fn trace_from_node(
    AxState(s): AxState<Shared>,
    Caller(c): Caller,
    Path(id): Path<String>,
    Query(q): Query<TraceQuery>,
) -> ApiResult<Json<HostTrace>> {
    if !c.can_use(&id) {
        return Err(ApiErr::not_found("node"));
    }
    let host = q.host.trim();
    if host.is_empty() {
        return Err(ApiErr::bad_request(vpn_i18n::tr!("host is required")));
    }
    // What the node would refuse too, refused before connecting to it.
    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':');
    if host.len() > 253 || host.starts_with('-') || !host.chars().all(name) || q.port == 0 {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "invalid address: {host:?}"
        )));
    }
    let node = s.node_record(&id).await?;
    let trace = s
        .on_node(&node, async |conn| nodes::trace(conn, host, q.port).await)
        .await?;
    Ok(Json(trace))
}

async fn set_host_key(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(body): Json<HostKey>,
) -> ApiResult<Json<Node>> {
    caller.admin()?;
    let fingerprint = trimmed(body.fingerprint);
    if let Some(fp) = &fingerprint {
        if !fp.starts_with("SHA256:") || fp.chars().any(char::is_whitespace) {
            return Err(ApiErr::bad_request(vpn_i18n::tr!(
                "fingerprint must look like SHA256:..."
            )));
        }
    }
    let view = s
        .mutate(|st| {
            let node = st.node_mut(&id).or_404("node")?;
            node.host_key = fingerprint;
            Ok(node.view(true))
        })
        .await?;
    Ok(Json(view))
}

/// Put the nodes on the network map where `positions` says, the others back to automatic.
async fn set_map_positions(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(positions): Json<crate::api::MapPositions>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    s.mutate(|st| {
        for node in &mut st.nodes {
            node.position = positions.get(&node.id).copied();
        }
        Ok(())
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Forget the traffic counted on a node: its usage, and its users' (their accounts lose it).
async fn reset_usage(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<Node>> {
    caller.admin()?;
    let node = s
        .mutate(|st| {
            st.node(&id).or_404("node")?;
            st.reset_node_usage(&id);
            st.node(&id).cloned().or_404("node")
        })
        .await?;
    Ok(Json(node.view(true)))
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/nodes", get(list_nodes).post(create_node))
        .route("/nodes/{id}", put(update_node).delete(delete_node))
        .route("/nodes/{id}/check", post(check_node))
        .route("/nodes/{id}/trace", get(trace_from_node))
        .route("/nodes/{id}/host-key", put(set_host_key))
        .route("/nodes/{id}/usage/reset", post(reset_usage))
        .route("/map/positions", put(set_map_positions))
}
