use tauri::{AppHandle, State};
use vpn_i18n::tr;
use vpn_server::api::MapPositions;

use super::nodes::node_name;
use crate::forms::{ConnectorForm, InstallForm};
use crate::view::{self, AppView};
use crate::{lock, App, CmdError, CmdResult, Done};
/// Check the install form; returns the protocol's label.
#[tauri::command]
pub(crate) fn check_install(form: InstallForm) -> CmdResult<String> {
    Ok(form.spec()?.1)
}

#[tauri::command]
pub(crate) async fn install(
    app: AppHandle,
    state: State<'_, App>,
    node: String,
    form: InstallForm,
) -> CmdResult<Done<()>> {
    let (spec, label) = form.spec()?;
    let name = node_name(&state, &node)?;
    let what = tr!("Installing and configuring {label} on {name}");
    let (installed, error) = state
        .remote_steps(app, what, |c| async move { c.install(&node, &spec).await })
        .await?;
    // The notes say whether clients get through the node's firewall.
    let info = std::iter::once(tr!("{label} installed and configured on {name}"))
        .chain(installed.notes)
        .collect::<Vec<_>>()
        .join("\n");
    Ok(state.done((), info, error))
}

#[tauri::command]
pub(crate) fn check_connector(form: ConnectorForm) -> CmdResult<()> {
    form.spec()?;
    Ok(())
}

#[tauri::command]
pub(crate) async fn install_connector(
    app: AppHandle,
    state: State<'_, App>,
    form: ConnectorForm,
) -> CmdResult<Done<()>> {
    let spec = form.spec()?;
    let what = tr!("Configuring both ends of the connector");
    let (result, error) = state
        .remote_steps(
            app,
            what,
            |c| async move { c.install_connector(&spec).await },
        )
        .await?;
    Ok(state.done(
        (),
        tr!(
            "connector {:?} installed: {}",
            result.id,
            result.steps.join(&tr!(", then "))
        ),
        error,
    ))
}

/// Forget a connector on the vpn-server; what it added to the nodes' configs stays.
#[tauri::command]
pub(crate) async fn forget_connector(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let label = state
        .session(|s| {
            s.snapshot
                .connectors
                .iter()
                .find(|c| c.id == id)
                .map(|c| format!("{} {:?}", view::connector_kind(c.kind), c.name))
        })?
        .ok_or_else(|| CmdError::from(tr!("that connector is gone")))?;
    let ((), error) = state
        .remote(|c| async move { c.forget_connector(&id).await })
        .await?;
    Ok(state.done((), tr!("connector {label} forgotten"), error))
}

/// Keep where the nodes are on the network map on the vpn-server, for every admin's app;
/// `None` if the server is too old to keep them (the UI keeps them on this device then).
/// Nothing is reloaded: only the places change.
#[tauri::command]
pub(crate) async fn save_map_positions(
    state: State<'_, App>,
    positions: MapPositions,
) -> CmdResult<Option<AppView>> {
    let (client, id) = state.client()?;
    if client.set_map_positions(&positions).await?.is_none() {
        return Ok(None);
    }
    if let Some(s) = lock(&state.session).as_mut() {
        if s.server.id == id {
            for node in &mut s.snapshot.nodes {
                node.position = positions.get(&node.id).copied();
            }
        }
    }
    Ok(Some(state.view()))
}
