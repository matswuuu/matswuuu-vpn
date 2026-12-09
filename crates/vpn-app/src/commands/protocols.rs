use serde::Serialize;
use tauri::{AppHandle, State};
use vpn_i18n::tr;

use super::nodes::node_name;
use crate::progress::Progress;
use crate::{App, CmdResult, Done};
#[tauri::command]
pub(crate) async fn check_node(
    app: AppHandle,
    state: State<'_, App>,
    id: String,
) -> CmdResult<Done<()>> {
    let name = node_name(&state, &id)?;
    let what = tr!("Connecting to {name} over SSH");
    let (result, error) = state
        .remote_steps(app, what, |c| async move { c.check_node(&id).await })
        .await?;
    Ok(state.done((), tr!("{name}: connected\n{}", result.info), error))
}

/// Forget a node on the vpn-server (nothing changes on the node).
#[tauri::command]
pub(crate) async fn delete_node(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let name = node_name(&state, &id)?;
    let ((), error) = state
        .remote(|c| async move { c.delete_node(&id).await })
        .await?;
    Ok(state.done((), tr!("node {name:?} deleted"), error))
}

/// `node`'s name and the label of its protocol `protocol`.
pub(crate) fn protocol_name(
    state: &App,
    node: &str,
    protocol: &str,
) -> CmdResult<(String, String)> {
    state
        .session(|s| {
            let n = s.snapshot.nodes.iter().find(|n| n.id == node)?;
            let p = n.protocols.iter().find(|p| p.id == protocol)?;
            Some((n.name.clone(), p.label()))
        })?
        .ok_or_else(|| tr!("that protocol is gone").into())
}

/// Remove a protocol from its node: its service, config, users and connectors, and the
/// backend's software once nothing else on the node uses it.
#[tauri::command]
pub(crate) async fn uninstall_protocol(
    app: AppHandle,
    state: State<'_, App>,
    node: String,
    protocol: String,
) -> CmdResult<Done<String>> {
    let (name, label) = protocol_name(&state, &node, &protocol)?;
    let what = tr!("Uninstalling {label} from {name}");
    let (done, error) = state
        .remote_steps(app, what, |c| async move {
            c.uninstall_protocol(&node, &protocol).await
        })
        .await?;
    let mut details = done.report;
    if !done.leftovers.is_empty() {
        details.push_str(&tr!("\n\nConnectors left on other protocols:\n"));
        details.push_str(&done.leftovers.join("\n"));
    }
    Ok(state.done(details, tr!("{label} uninstalled from {name}"), error))
}

/// A protocol's config file as it is on its node, with its secrets hidden.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolConfigView {
    /// `protocol on node`.
    pub title: String,
    /// The config file on the node.
    pub path: String,
    pub text: String,
}

/// Read a protocol's config from its node (through the vpn-server), secrets hidden.
#[tauri::command]
pub(crate) async fn protocol_config(
    app: AppHandle,
    state: State<'_, App>,
    node: String,
    protocol: String,
) -> CmdResult<Done<ProtocolConfigView>> {
    let (name, label) = protocol_name(&state, &node, &protocol)?;
    let (client, _) = state.client()?;
    Progress::to_window(app, 1).step(tr!("Reading the {label} config from {name}"));
    let config = client.protocol_config(&node, &protocol).await?;
    let view = ProtocolConfigView {
        title: tr!("{label} on {name}"),
        path: config.path,
        text: config.text,
    };
    Ok(state.done(view, None, None))
}

/// Forget a protocol and its users on the vpn-server (nothing changes on the node).
#[tauri::command]
pub(crate) async fn forget_protocol(
    state: State<'_, App>,
    node: String,
    protocol: String,
) -> CmdResult<Done<()>> {
    let (name, label) = protocol_name(&state, &node, &protocol)?;
    let ((), error) = state
        .remote(|c| async move { c.forget_protocol(&node, &protocol).await })
        .await?;
    Ok(state.done((), tr!("{label} on {name} forgotten"), error))
}
