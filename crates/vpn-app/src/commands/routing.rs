use tauri::{AppHandle, State};
use vpn_i18n::tr;

use super::nodes::node_name;
use super::users::protocol_of;
use crate::forms::RoutingForm;
use crate::{App, CmdResult, Done};
// ---- split routing ------------------------------------------------------------------------

#[tauri::command]
pub(crate) fn check_routing(form: RoutingForm) -> CmdResult<()> {
    form.spec()?;
    Ok(())
}

/// Set the split routing of a sing-box entry and apply it: each exit node gets a protocol
/// user the entry connects as.
#[tauri::command]
pub(crate) async fn set_routing(
    app: AppHandle,
    state: State<'_, App>,
    node: String,
    protocol: String,
    form: RoutingForm,
) -> CmdResult<Done<()>> {
    let spec = form.spec()?;
    let (_, label) = protocol_of(&state, &node, &protocol)?;
    let what = tr!("Setting up split routing on {label}");
    let (routing, error) = state
        .remote_steps(app, what, |c| async move {
            c.set_routing(&node, &protocol, &spec).await
        })
        .await?;
    let none = tr!("none");
    let info = std::iter::once(tr!(
        "split routing on {label}: {} exit(s), default {}",
        routing.exits.len(),
        routing.final_tag.as_deref().unwrap_or(none.as_str())
    ))
    .chain(routing.warnings.iter().cloned())
    .collect::<Vec<_>>()
    .join("\n");
    Ok(state.done((), info, error))
}

/// Take the split routing off its entry and remove the exits' users; with `forget`, only
/// forget it on the vpn-server.
#[tauri::command]
pub(crate) async fn remove_routing(
    state: State<'_, App>,
    node: String,
    protocol: String,
    forget: bool,
) -> CmdResult<Done<()>> {
    let (_, label) = protocol_of(&state, &node, &protocol)?;
    let ((), error) = state
        .remote(|c| async move { c.delete_routing(&node, &protocol, forget).await })
        .await?;
    let what = if forget {
        tr!("forgotten")
    } else {
        tr!("removed")
    };
    Ok(state.done((), tr!("split routing on {label} {what}"), error))
}

/// Ask a node which country it is in, from the node itself.
#[tauri::command]
pub(crate) async fn detect_country(
    app: AppHandle,
    state: State<'_, App>,
    id: String,
) -> CmdResult<Done<Option<String>>> {
    let name = node_name(&state, &id)?;
    let what = tr!("Asking {name} where it is");
    let (node, error) = state
        .remote_steps(app, what, |c| async move { c.detect_country(&id).await })
        .await?;
    let info = match &node.detected_country {
        Some(code) => tr!("{name} is in {code}"),
        None => tr!("{name} could not tell its country"),
    };
    Ok(state.done(node.detected_country, info, error))
}
