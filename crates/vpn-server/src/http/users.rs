use axum::extract::{Path, Query, State as AxState};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Deserialize;
use vpn_api::AddUserRequest;

use crate::api::{NewProtocolUser, ProtocolUser};
use crate::nodes;
use crate::secrets;
use crate::state::State;

use super::auth::Caller;
use super::error::protocol_of;
use super::error::{ApiErr, ApiResult, OrNotFound};
use super::helpers::check_name;
use super::server::Shared;
#[derive(Debug, Deserialize)]
struct UsersQuery {
    node: Option<String>,
    account: Option<String>,
}

async fn list_users(
    AxState(s): AxState<Shared>,
    Caller(c): Caller,
    Query(q): Query<UsersQuery>,
) -> ApiResult<Json<Vec<ProtocolUser>>> {
    let users = s
        .read(|st| {
            st.users
                .iter()
                .filter(|u| c.admin || u.owned_by(&c.id))
                .filter(|u| q.node.as_ref().is_none_or(|n| *n == u.node))
                .filter(|u| q.account.as_ref().is_none_or(|a| u.owned_by(a)))
                .cloned()
                .collect()
        })
        .await?;
    Ok(Json(users))
}

async fn add_user(
    AxState(s): AxState<Shared>,
    Caller(c): Caller,
    Json(body): Json<NewProtocolUser>,
) -> ApiResult<Json<ProtocolUser>> {
    let NewProtocolUser {
        node,
        protocol,
        account,
        mut request,
    } = body;
    // Everything below runs under the node lock, so it sees what other operations on the
    // node did.
    let _guard = s.lock_node(&node).await;
    let (node, owner) = s
        .read(|st| {
            let node = st.node(&node).cloned().or_404("node")?;
            let owner = st.account(&account).cloned().or_404("account")?;
            if !c.admin && owner.id != c.id {
                return Err(ApiErr::forbidden(vpn_i18n::tr!(
                    "you can only add your own subscriptions"
                )));
            }
            Ok((node, owner))
        })
        .await??;
    if !owner.can_use(&node.id) {
        return Err(if c.admin {
            ApiErr::bad_request(vpn_i18n::tr!(
                "account {:?} has no access to node {:?}",
                owner.name,
                node.name,
            ))
        } else {
            ApiErr::forbidden(vpn_i18n::tr!("you have no access to this node"))
        });
    }
    // Limits block new subscriptions; ones handed out before stay until they are revoked.
    if node.limit_reached() {
        return Err(ApiErr::conflict(vpn_i18n::tr!(
            "node {:?} reached its traffic limit",
            node.name,
        )));
    }
    if owner.limit_reached() {
        return Err(ApiErr::conflict(vpn_i18n::tr!(
            "account {:?} reached its traffic limit",
            owner.name,
        )));
    }
    let protocol = protocol_of(&node, &protocol)?;
    if !c.admin {
        reset_options(&mut request);
    }
    if request.protocol() != protocol.protocol {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "the request is for {} but the protocol is {}",
            request.protocol(),
            protocol.label(),
        )));
    }
    // The account is the identity: its name is the user name on every protocol, whatever
    // the request asked for.
    let name = owner.name.clone();
    *request.user_mut() = name.clone();
    check_name("user", &name)?;
    let owner_id = owner.id;
    let taken_by = s
        .read(|st| {
            st.user_named(&node.id, &protocol.id, &name)
                .map(|u| u.account.clone())
        })
        .await?;
    if let Some(existing_owner) = taken_by {
        if existing_owner.as_deref() != Some(&owner_id) {
            return Err(ApiErr::conflict(vpn_i18n::tr!(
                "{name:?} on {} is someone else's user",
                protocol.label(),
            )));
        }
    }

    let user = s
        .with_conn(&node, async |conn| {
            let config = nodes::add_user(conn, &node, &protocol, &request)
                .await
                .map_err(|e| ApiErr::node(&node, e))?;
            let user = ProtocolUser {
                id: secrets::new_id(),
                node: node.id.clone(),
                protocol: protocol.id.clone(),
                name,
                account: Some(owner_id),
                config,
                usage: 0,
            };
            let recorded = s
                .mutate(|st| record_new_user(st, user.clone(), &request))
                .await;
            if recorded.is_err() {
                // Take the credential back off the node: nobody may hold it.
                if let Err(e) = nodes::remove_user(conn, &node, &protocol, &user.name).await {
                    eprintln!(
                        "vpn-server: could not remove {:?} from node {:?} again: {e}",
                        user.name, node.name
                    );
                }
            }
            recorded.map(|()| user)
        })
        .await
        .map_err(|e| e.for_caller(c.admin))?;
    Ok(Json(user))
}

/// Non-admins get the defaults (first user inbound, no level, ...); only the remark is theirs
/// to choose.
fn reset_options(request: &mut AddUserRequest) {
    match request {
        AddUserRequest::Xray { options, .. } => {
            *options = vpn_api::XrayClientOptions {
                remark: options.remark.take(),
                ..Default::default()
            };
        }
        AddUserRequest::SingBox { options, .. } => {
            *options = vpn_api::singbox::SingBoxClientOptions {
                remark: options.remark.take(),
                ..Default::default()
            };
        }
        AddUserRequest::AmneziaWg { options, .. } => *options = Default::default(),
        AddUserRequest::NaiveProxy { options, .. } => {
            *options = vpn_api::naiveproxy::NaiveProxyClientOptions {
                remark: options.remark.take(),
                ..Default::default()
            }
        }
    }
}

/// Record `user`, just added to its node with `request`, unless its node or protocol is gone
/// by now.
pub(crate) fn record_new_user(
    st: &mut State,
    user: ProtocolUser,
    request: &AddUserRequest,
) -> ApiResult<()> {
    if st
        .node(&user.node)
        .and_then(|n| n.protocol(&user.protocol))
        .is_none()
    {
        return Err(ApiErr::conflict(vpn_i18n::tr!(
            "the node or protocol was removed meanwhile",
        )));
    }
    // The owner may have been deleted or lost access while the node was busy.
    let owner = user.account.as_deref().unwrap_or_default();
    if !st.account(owner).is_some_and(|a| a.can_use(&user.node)) {
        return Err(ApiErr::conflict(vpn_i18n::tr!(
            "the account was deleted or lost access to the node meanwhile",
        )));
    }
    let id = user.id.clone();
    // A pool's node adds it again on its next server, the same way.
    if let Some(pool) = st.pool_of_node_mut(&user.node) {
        pool.keep_user(&id, request.clone());
    }
    st.record_user(user);
    // Its account's devices can connect through it straight away.
    st.add_direct_connector(&id);
    Ok(())
}

async fn delete_user(
    AxState(s): AxState<Shared>,
    Caller(c): Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    let user = s
        .read(|st| st.user(&id).cloned())
        .await?
        .filter(|u| c.admin || u.owned_by(&c.id))
        .or_404("user")?;
    // Users of no account may be split-routing exits: those get a new user.
    let unowned = user.account.is_none();
    s.revoke(vec![user])
        .await
        .map_err(|e| e.for_caller(c.admin))?;
    if unowned {
        crate::routing::reconcile_soon(&s, None);
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/users", get(list_users).post(add_user))
        .route("/users/{id}", delete(delete_user))
}
