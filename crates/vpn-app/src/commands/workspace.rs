use tauri::{AppHandle, State};
use vpn_i18n::tr;

use crate::forms::{DeployForm, DeployPlan};
use crate::store::RemoteServer;
use crate::{lock, widget_changed, App, CmdResult, Done, TrustKind};
use crate::{logs, releases};
// ---- workspace ----------------------------------------------------------------------------

/// Log in to a vpn-server, in place of the one logged in to before: one at a time.
#[tauri::command]
pub(crate) async fn login(state: State<'_, App>, url: String, key: String) -> CmdResult<Done<()>> {
    state
        .login(RemoteServer::new(String::new(), url.trim(), key.trim()))
        .await
}

/// Open the saved login (again: reload it).
#[tauri::command]
pub(crate) async fn open_server(state: State<'_, App>) -> CmdResult<Done<()>> {
    let remote = state.saved_login()?;
    state.login(remote).await
}

/// Close the open vpn-server and forget its login, with its key. Nothing changes on the
/// server.
#[tauri::command]
pub(crate) fn log_out(app: AppHandle, state: State<'_, App>) -> Done<()> {
    let done = state.log_out();
    // The widget's VPN may have been the login's.
    widget_changed(&app);
    done
}

/// The vpn-server versions "Create a new server" can install, newest first.
#[tauri::command]
pub(crate) async fn server_releases() -> CmdResult<Vec<releases::ServerRelease>> {
    Ok(releases::server_releases().await?)
}

/// The end of this app's own log, for the Settings page.
#[tauri::command]
pub(crate) fn app_logs() -> logs::AppLogs {
    logs::read()
}

/// Empty this app's own log.
#[tauri::command]
pub(crate) fn clear_app_logs(state: State<'_, App>) -> CmdResult<Done<()>> {
    logs::clear().map_err(|e| tr!("could not clear the log: {e}"))?;
    Ok(state.done((), tr!("Log cleared"), None))
}

/// Check the deploy form and say what it will do.
#[tauri::command]
pub(crate) fn check_deploy(form: DeployForm) -> CmdResult<DeployPlan> {
    Ok(form.plan()?)
}

/// The user trusted what a [`CmdError::Trust`] asked about: remember it. Retry the command
/// afterwards.
#[tauri::command]
// korsai-ignore[blocking-in-async]: the blocking part is `Store::save` writing state.json (a few KB, in the app's own data folder) under the store lock, which keeps concurrent saves in order; moving it off this thread would need an ordered async save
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
