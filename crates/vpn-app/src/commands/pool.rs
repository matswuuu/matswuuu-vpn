use tauri::{AppHandle, State};
use vpn_i18n::tr;
use vpn_server::api::PoolSettings;

use crate::cloud::PoolForm;
use crate::{App, CmdResult, Done};
// ---- pools: nodes that move off blocked servers ------------------------------------------------

/// Create a pool: the vpn-server rents its first server, which becomes its node in a few
/// minutes, and moves the node to a new server whenever it finds the address blocked.
#[tauri::command]
pub(crate) async fn create_pool(
    app: AppHandle,
    state: State<'_, App>,
    form: PoolForm,
) -> CmdResult<Done<String>> {
    let spec = form.spec()?;
    let what = tr!(
        "Ordering the first server of {:?} from the cloud provider",
        spec.name
    );
    let (pool, error) = state
        .remote_steps(app, what, |c| async move { c.create_pool(&spec).await })
        .await?;
    let info = tr!(
        "{} is starting; its node is ready in a few minutes",
        pool.name
    );
    Ok(state.done(pool.id, info, error))
}

/// Change how pool `id` checks its address (`checkMinutes`, as typed) and whether it moves
/// off a blocked server by itself (`auto`); what is left out stays.
#[tauri::command]
pub(crate) async fn update_pool(
    state: State<'_, App>,
    id: String,
    auto: Option<bool>,
    check_minutes: Option<String>,
) -> CmdResult<Done<()>> {
    let settings = PoolSettings {
        check_minutes: check_minutes
            .as_deref()
            .map(crate::cloud::check_minutes)
            .transpose()?
            .flatten(),
        auto,
        machine: None,
    };
    let (_, error) = state
        .remote(|c| async move { c.update_pool(&id, &settings).await })
        .await?;
    Ok(state.done((), tr!("pool saved"), error))
}

/// Delete pool `id` with its node and servers, or with `forget` only forget it: its node and
/// servers stay, as ordinary ones.
#[tauri::command]
pub(crate) async fn delete_pool(
    state: State<'_, App>,
    id: String,
    forget: bool,
) -> CmdResult<Done<()>> {
    let ((), error) = state
        .remote(|c| async move { c.delete_pool(&id, forget).await })
        .await?;
    let info = if forget {
        tr!("pool forgotten; its node and server stay")
    } else {
        tr!("pool deleted; its servers are being deleted at the provider")
    };
    Ok(state.done((), info, error))
}

/// Check the address of pool `id`'s server now, from the vpn-server.
#[tauri::command]
pub(crate) async fn check_pool(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let (_, error) = state
        .remote(|c| async move { c.check_pool(&id).await })
        .await?;
    Ok(state.done((), tr!("checking its address"), error))
}

/// Move pool `id`'s node to a new server now, blocked or not.
#[tauri::command]
pub(crate) async fn replace_pool_server(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let (_, error) = state
        .remote(|c| async move { c.replace_pool_server(&id).await })
        .await?;
    Ok(state.done(
        (),
        tr!("renting a new server; the node moves there once it is ready"),
        error,
    ))
}
