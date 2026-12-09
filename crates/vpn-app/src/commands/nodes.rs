use tauri::{AppHandle, State};
use vpn_i18n::tr;

use crate::cloud::DnsRecordForm;
use crate::forms::NodeForm;
use crate::{App, CmdResult, Done};
// ---- nodes --------------------------------------------------------------------------------

pub(crate) fn node_name(state: &App, id: &str) -> CmdResult<String> {
    state
        .session(|s| {
            s.snapshot
                .nodes
                .iter()
                .find(|n| n.id == id)
                .map(|n| n.name.clone())
        })?
        .ok_or_else(|| tr!("that node is gone").into())
}

/// Create a node (`id: None`) or change one; returns its id.
#[tauri::command]
pub(crate) async fn save_node(
    app: AppHandle,
    state: State<'_, App>,
    id: Option<String>,
    form: NodeForm,
) -> CmdResult<Done<String>> {
    let spec = form.spec(id.is_none())?;
    let name = spec.name.clone();
    let what = if id.is_none() {
        tr!("Connecting to {name:?} and adding it as a node")
    } else {
        tr!("Saving node {name:?}")
    };
    let (node, error) = state
        .remote_steps(app, what, |c| async move {
            match id {
                None => c.create_node(&spec).await,
                Some(id) => c.update_node(&id, &spec).await,
            }
        })
        .await?;
    // The node is added even when its DNS record is refused: say so.
    let dns_error = node.dns.as_ref().and_then(|d| {
        let e = d.error.as_ref()?;
        Some(tr!(
            "node {name:?} saved, but making its DNS record {} failed: {e}. Try again with DNS \
             on its card.",
            d.name
        ))
    });
    Ok(state.done(node.id, tr!("node {name:?} saved"), dns_error.or(error)))
}

/// Point a node's DNS record at it (a new name replaces the old record).
#[tauri::command]
pub(crate) async fn set_node_dns(
    app: AppHandle,
    state: State<'_, App>,
    id: String,
    form: DnsRecordForm,
) -> CmdResult<Done<()>> {
    let spec = form.spec()?;
    let name = node_name(&state, &id)?;
    let what = tr!("Pointing the DNS record at {name}");
    let (node, error) = state
        .remote_steps(
            app,
            what,
            |c| async move { c.set_node_dns(&id, &spec).await },
        )
        .await?;
    let info = match node.dns.and_then(|d| d.ip.map(|ip| (d.name, ip))) {
        Some((record, ip)) => tr!("{record} points at {name} ({ip})"),
        None => tr!("DNS record of {name} saved"),
    };
    Ok(state.done((), info, error))
}

/// Delete a node's DNS record at the provider.
#[tauri::command]
pub(crate) async fn delete_node_dns(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let name = node_name(&state, &id)?;
    let ((), error) = state
        .remote(|c| async move { c.delete_node_dns(&id).await })
        .await?;
    Ok(state.done((), tr!("DNS record of {name} deleted"), error))
}

#[tauri::command]
pub(crate) async fn forget_host_key(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let (node, error) = state
        .remote(|c| async move { c.set_host_key(&id, None).await })
        .await?;
    Ok(state.done((), tr!("host key of node {:?} forgotten", node.name), error))
}

/// Forget the traffic counted on a node.
#[tauri::command]
pub(crate) async fn reset_node_usage(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let name = node_name(&state, &id)?;
    let (_, error) = state
        .remote(|c| async move { c.reset_node_usage(&id).await })
        .await?;
    Ok(state.done((), tr!("usage of node {name:?} reset"), error))
}
