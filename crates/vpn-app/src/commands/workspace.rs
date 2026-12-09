use tauri::{AppHandle, State};
use vpn_i18n::tr;

use crate::forms::{DeployForm, DeployPlan};
use crate::releases;
use crate::remote::ServerUrl;
use crate::store::RemoteServer;
use crate::view::AppView;
use crate::{lock, widget_changed, App, CmdResult, Done, TrustKind};
// ---- workspace ----------------------------------------------------------------------------

#[tauri::command]
pub(crate) async fn login(state: State<'_, App>, url: String, key: String) -> CmdResult<Done<()>> {
    state
        .login(RemoteServer::new(String::new(), url.trim(), key.trim()))
        .await
}

/// Open a saved login (again: reload it).
#[tauri::command]
pub(crate) async fn open_remote(state: State<'_, App>, id: String) -> CmdResult<Done<()>> {
    let remote = state.saved_remote(&id)?;
    state.login(remote).await
}

/// Close the open vpn-server; its login stays saved.
#[tauri::command]
pub(crate) fn log_out(state: State<'_, App>) -> AppView {
    state.log_out()
}

/// Forget a saved login and its key. Nothing changes on the server.
#[tauri::command]
pub(crate) fn remove_remote(
    app: AppHandle,
    state: State<'_, App>,
    id: String,
) -> CmdResult<Done<()>> {
    let remote = state.saved_remote(&id)?;
    let active = lock(&state.session)
        .as_ref()
        .is_some_and(|s| s.server.id == id);
    if active {
        state.log_out();
    }
    let endpoint = ServerUrl::parse(&remote.url).ok().map(|u| u.endpoint());
    lock(&state.store).remove_remote(&id, endpoint.as_deref());
    let error = state.save();
    widget_changed(&app);
    Ok(state.done((), tr!("login {:?} removed", remote.name), error))
}

/// The vpn-server versions "Create a new server" can install, newest first.
#[tauri::command]
pub(crate) async fn server_releases() -> CmdResult<Vec<releases::ServerRelease>> {
    Ok(releases::server_releases().await?)
}

/// Check the deploy form and say what it will do.
#[tauri::command]
pub(crate) fn check_deploy(form: DeployForm) -> CmdResult<DeployPlan> {
    Ok(form.plan()?)
}

/// The user trusted what a [`CmdError::Trust`] asked about: remember it. Retry the command
/// afterwards.
#[tauri::command]
pub(crate) async fn trust(
    state: State<'_, App>,
    trust: TrustKind,
    endpoint: String,
    fingerprint: String,
    node: Option<String>,
) -> CmdResult<Done<()>> {
    match trust {
        TrustKind::Ssh => {
            lock(&state.known_hosts).insert(endpoint.clone(), fingerprint);
            Ok(state.done((), tr!("{endpoint} trusted"), None))
        }
        TrustKind::Cert => {
            lock(&state.store)
                .known_certs
                .insert(endpoint.clone(), fingerprint);
            let error = state.save();
            Ok(state.done((), tr!("{endpoint} trusted"), error))
        }
        TrustKind::Node => {
            let node = node.ok_or_else(|| tr!("no node to trust the key of"))?;
            let (_, error) = state
                .remote(|c| async move { c.set_host_key(&node, Some(fingerprint)).await })
                .await?;
            Ok(state.done((), tr!("{endpoint} trusted"), error))
        }
    }
}
