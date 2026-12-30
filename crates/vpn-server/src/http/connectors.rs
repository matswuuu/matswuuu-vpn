use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};

use vpn_api::{ConnectorSettings, ConnectorSide, Link};

use crate::api::{ConnectorResult, ConnectorSpec, InstalledConnector};
use crate::nodes::{self, NodeConn};
use crate::secrets;

use super::auth::Caller;
use super::error::protocol_of;
use super::error::{ApiErr, ApiResult};
use super::helpers::sorted_unique;
use super::server::Shared;
/// The connectors installed through this server, oldest first.
async fn list_connectors(
    AxState(s): AxState<Shared>,
    caller: Caller,
) -> ApiResult<Json<Vec<InstalledConnector>>> {
    caller.admin()?;
    Ok(Json(s.read(|st| st.connectors.clone()).await?))
}

/// Forget a connector. Nothing changes on the nodes.
async fn forget_connector(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    s.mutate(|st| {
        let before = st.connectors.len();
        st.connectors.retain(|c| c.id != id);
        if st.connectors.len() == before {
            return Err(ApiErr::not_found("connector"));
        }
        st.prune_routings();
        Ok(())
    })
    .await?;
    crate::routing::reconcile_soon(&s, None);
    Ok(StatusCode::NO_CONTENT)
}

/// Chain two protocols: B gets the inbound, then A the outbound (or one protocol gets both).
/// Every node is connected before anything changes.
async fn install_connector(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<ConnectorSpec>,
) -> ApiResult<Json<ConnectorResult>> {
    caller.admin()?;
    let applied = apply(&s, &spec).await?;
    s.mutate(|st| {
        let id = secrets::new_id();
        st.record_connector(InstalledConnector {
            id: id.clone(),
            name: applied.name.clone(),
            kind: spec.kind,
            a: spec.a.clone(),
            b: spec.b.clone(),
            port: applied.port,
        });
        // A pool's node gets it again on its next server.
        for node in [&spec.a.node, &spec.b.node] {
            if let Some(pool) = st.pool_of_node_mut(node) {
                pool.keep_connector(&id, spec.clone());
            }
        }
        Ok(())
    })
    .await?;
    drop(applied.guards);
    // It may have replaced a connector a split routing goes through.
    crate::routing::reconcile_soon(&s, None);
    Ok(Json(ConnectorResult {
        id: applied.name,
        steps: applied.steps,
    }))
}

/// A connector applied on its nodes.
pub(crate) struct Applied {
    /// Its settings' `id`.
    pub name: String,
    /// The port B listens on, for the types that have one.
    pub port: Option<u16>,
    /// What was applied where, in order.
    pub steps: Vec<String>,
    /// Both nodes stay locked until these go.
    pub guards: Vec<tokio::sync::OwnedMutexGuard<()>>,
}

/// Apply connector `spec` on its nodes, as they are now: B gets the inbound, then A the
/// outbound (or one protocol gets both). Every node is connected before anything changes.
pub(crate) async fn apply(s: &Shared, spec: &ConnectorSpec) -> ApiResult<Applied> {
    let bytes = serde_json::to_vec(&spec.settings).map_err(|e| ApiErr::internal(e.to_string()))?;
    let settings = ConnectorSettings::from_json(spec.kind, &bytes)
        .map_err(|e| ApiErr::bad_request(e.to_string()))?;
    // Lock in a fixed order, so two connectors between the same nodes can't deadlock.
    let mut guards = Vec::new();
    for id in &sorted_unique(vec![spec.a.node.clone(), spec.b.node.clone()]) {
        guards.push(s.lock_node(id).await);
    }
    let a_node = s.node_record(&spec.a.node).await?;
    let a_protocol = protocol_of(&a_node, &spec.a.protocol)?;
    let b_node = s.node_record(&spec.b.node).await?;
    let b_protocol = protocol_of(&b_node, &spec.b.protocol)?;
    let same_node = a_node.id == b_node.id;
    spec.kind
        .check_ends(a_protocol.protocol, b_protocol.protocol, same_node)
        .map_err(|e| ApiErr::bad_request(e.to_string()))?;
    let connector = settings
        .build(&Link::new(same_node, || b_node.link_host()))
        .map_err(|e| ApiErr::bad_request(e.to_string()))?;
    let same_instance = same_node && a_protocol.id == b_protocol.id;
    let steps = vpn_api::connector_steps_for(
        spec.kind,
        (a_node, a_protocol),
        (b_node, b_protocol),
        same_instance,
    );

    let mut conns: Vec<(String, NodeConn)> = Vec::new();
    let mut result = Ok(Vec::new());
    for ((node, _), _) in &steps {
        if conns.iter().any(|(id, _)| *id == node.id) {
            continue;
        }
        match s.connect(node).await {
            Ok(conn) => conns.push((node.id.clone(), conn)),
            Err(e) => {
                result = Err(e);
                break;
            }
        }
    }
    if let Ok(done) = &mut result {
        for ((node, protocol), side) in &steps {
            let conn = &conns
                .iter()
                .find(|(id, _)| *id == node.id)
                .expect("connected")
                .1;
            let notes = match nodes::apply_connector(conn, node, protocol, &connector, *side).await
            {
                Ok(notes) => notes,
                Err(e) => {
                    result = Err(ApiErr::node(node, e));
                    break;
                }
            };
            let step = vpn_i18n::tr!(
                "{} on {} ({})",
                side_text(*side),
                node.name,
                protocol.label()
            );
            let step = if notes.is_empty() {
                step
            } else {
                vpn_i18n::tr!("{step}: {}", notes.join("; "))
            };
            done.push(step);
        }
    }
    for (_, conn) in conns {
        conn.close().await;
    }
    Ok(Applied {
        name: connector.id.clone(),
        port: settings.port(),
        steps: result?,
        guards,
    })
}

/// How a connector step reports `side`.
fn side_text(side: ConnectorSide) -> String {
    match side {
        ConnectorSide::Inbound => vpn_i18n::tr!("inbound"),
        ConnectorSide::Outbound => vpn_i18n::tr!("outbound"),
        ConnectorSide::Both => vpn_i18n::tr!("both sides"),
    }
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/connectors", get(list_connectors).post(install_connector))
        .route("/connectors/{id}", delete(forget_connector))
}
