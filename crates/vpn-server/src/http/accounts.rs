use axum::extract::{Path, State as AxState};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Json, Router};

use crate::api::{Account, AccountSpec, NewAccount, NewKey, ProtocolUser};
use crate::secrets;
use crate::state::{AccountRecord, State};

use super::auth::Caller;
use super::error::{ApiErr, ApiResult, OrNotFound};
use super::helpers::check_name;
use super::helpers::sorted_unique;
use super::server::Shared;
async fn list_accounts(
    AxState(s): AxState<Shared>,
    caller: Caller,
) -> ApiResult<Json<Vec<Account>>> {
    caller.admin()?;
    let accounts = s
        .read(|st| st.accounts.iter().map(|a| s.account_view(a)).collect())
        .await?;
    Ok(Json(accounts))
}

/// Check `spec` for account `id` (`None` for a new one) against `st`.
fn check_account_spec(st: &State, id: Option<&str>, spec: &AccountSpec) -> ApiResult<()> {
    check_name("account", spec.name.trim())?;
    if st
        .account_by_name(spec.name.trim())
        .is_some_and(|a| Some(a.id.as_str()) != id)
    {
        return Err(ApiErr::conflict(vpn_i18n::tr!(
            "an account called {:?} exists",
            spec.name.trim(),
        )));
    }
    // Its protocol users are named after it, so a rename would leave them under the old name.
    if let Some(account) = id.and_then(|id| st.account(id)) {
        if account.name != spec.name.trim() && st.users_of(&account.id).next().is_some() {
            return Err(ApiErr::conflict(vpn_i18n::tr!(
                "its subscriptions are named after it: remove them before renaming it",
            )));
        }
    }
    if let Some(missing) = spec.nodes.iter().find(|n| st.node(n).is_none()) {
        return Err(ApiErr::bad_request(vpn_i18n::tr!(
            "no node with id {missing:?}"
        )));
    }
    Ok(())
}

/// Refuse to leave the server without an admin. `spec` is what `account` changes to, `None`
/// when it is deleted.
fn keep_an_admin(st: &State, account: &AccountRecord, spec: Option<&AccountSpec>) -> ApiResult<()> {
    if !account.admin || spec.is_some_and(|s| s.admin) || st.admins() != 1 {
        return Ok(());
    }
    Err(ApiErr::conflict(match spec {
        Some(_) => vpn_i18n::tr!("the last admin must stay an admin"),
        None => vpn_i18n::tr!("the last admin can't be deleted"),
    }))
}

async fn create_account(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<AccountSpec>,
) -> ApiResult<(StatusCode, Json<NewAccount>)> {
    caller.admin()?;
    let nodes = sorted_unique(spec.nodes.clone());
    let (mut record, key) = AccountRecord::new(spec.name.trim(), spec.admin, nodes);
    record.limit = crate::api::traffic_limit(spec.limit.flatten());
    let account = s.account_view(&record);
    s.mutate(|st| {
        check_account_spec(st, None, &spec)?;
        st.accounts.push(record);
        Ok(())
    })
    .await?;
    // Pools' nodes it was given subscribe it.
    crate::pool::subscribe_soon(&s, None);
    Ok((StatusCode::CREATED, Json(NewAccount { account, key })))
}

/// Change an account. Subscriptions on nodes it loses access to are removed from them first.
async fn update_account(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
    Json(spec): Json<AccountSpec>,
) -> ApiResult<Json<Account>> {
    caller.admin()?;
    let nodes = sorted_unique(spec.nodes.clone());
    let lost = s
        .read(|st| {
            let account = st.account(&id).or_404("account")?;
            check_account_spec(st, Some(&id), &spec)?;
            keep_an_admin(st, account, Some(&spec))?;
            Ok(owned_outside(st, &id, &spec, &nodes))
        })
        .await??;
    let account = s
        .revoke_then(lost, |st| {
            check_account_spec(st, Some(&id), &spec)?;
            let remaining = owned_outside(st, &id, &spec, &nodes);
            if !remaining.is_empty() {
                return Ok(Err(remaining));
            }
            keep_an_admin(st, st.account(&id).or_404("account")?, Some(&spec))?;
            let account = st.account_mut(&id).or_404("account")?;
            account.name = spec.name.trim().to_string();
            account.admin = spec.admin;
            account.nodes = nodes.clone();
            if let Some(limit) = spec.limit {
                account.limit = crate::api::traffic_limit(limit);
            }
            Ok(Ok(account.clone()))
        })
        .await?;
    // Pools' nodes it was given (or whose limit it is under now) subscribe it.
    crate::pool::subscribe_soon(&s, None);
    Ok(Json(s.account_view(&account)))
}

/// Subscriptions of account `id` on nodes outside `nodes` (none if `spec` makes the account
/// an admin).
fn owned_outside(st: &State, id: &str, spec: &AccountSpec, nodes: &[String]) -> Vec<ProtocolUser> {
    st.users_of(id)
        .filter(|_| !spec.admin)
        .filter(|u| !nodes.contains(&u.node))
        .cloned()
        .collect()
}

/// Delete an account after removing its subscriptions from the nodes.
async fn delete_account(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<StatusCode> {
    caller.admin()?;
    let subscriptions = |st: &State| {
        keep_an_admin(st, st.account(&id).or_404("account")?, None)?;
        Ok(st.users_of(&id).cloned().collect::<Vec<_>>())
    };
    let first = s.read(subscriptions).await??;
    s.revoke_then(first, |st| {
        let remaining = subscriptions(st)?;
        if !remaining.is_empty() {
            return Ok(Err(remaining));
        }
        st.accounts.retain(|a| a.id != id);
        Ok(Ok(()))
    })
    .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Issue a new API key; the old one stops working.
async fn new_key(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<NewKey>> {
    caller.admin_or_self(&id)?;
    let key = secrets::new_key();
    let hash = secrets::hash_key(&key);
    s.mutate(|st| {
        st.account_mut(&id).or_404("account")?.key_hash = hash;
        Ok(())
    })
    .await?;
    Ok(Json(NewKey { key }))
}

/// Issue a new subscription URL; the old one stops working.
async fn new_subscription_token(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<Account>> {
    caller.admin_or_self(&id)?;
    let account = s
        .mutate(|st| {
            let account = st.account_mut(&id).or_404("account")?;
            account.subscription_token = secrets::new_token();
            Ok(account.clone())
        })
        .await?;
    Ok(Json(s.account_view(&account)))
}

/// Forget the traffic counted for an account, over all nodes (e.g. at the start of a period).
async fn reset_usage(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Path(id): Path<String>,
) -> ApiResult<Json<Account>> {
    caller.admin()?;
    let account = s
        .mutate(|st| {
            st.account(&id).or_404("account")?;
            st.reset_account_usage(&id);
            st.account(&id).cloned().or_404("account")
        })
        .await?;
    // Its limit lifted, it gets the pool subscriptions it went without.
    crate::pool::subscribe_soon(&s, None);
    Ok(Json(s.account_view(&account)))
}

pub(super) fn routes() -> Router<Shared> {
    Router::new()
        .route("/accounts", get(list_accounts).post(create_account))
        .route("/accounts/{id}", put(update_account).delete(delete_account))
        .route("/accounts/{id}/key", post(new_key))
        .route(
            "/accounts/{id}/subscription-token",
            post(new_subscription_token),
        )
        .route("/accounts/{id}/usage/reset", post(reset_usage))
}
