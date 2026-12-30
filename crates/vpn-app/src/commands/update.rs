use std::time::Duration;

use tauri::{AppHandle, State};
use vpn_i18n::tr;

use crate::forms::DeployForm;
use crate::ops::{self, OpError};
use crate::progress::Progress;
use crate::remote::Client;
use crate::{lock, App, CmdResult, Done};
// ---- updating the server ------------------------------------------------------------------

/// How long a server that restarts into a new version gets to answer again.
const RESTART_WAIT: Duration = Duration::from_secs(90);

/// Wait for a server restarting into a new version to answer with one other than `old`
/// (with any version, without `old`); the version it runs then.
pub(crate) async fn wait_for_restart(client: &Client, old: Option<&str>) -> Result<String, String> {
    let start = tokio::time::Instant::now();
    loop {
        let why = match client.me().await {
            Ok(me) if old != Some(me.server.version.as_str()) => return Ok(me.server.version),
            Ok(me) => tr!("it still runs {}", me.server.version),
            Err(e) => OpError::from(e).to_string(),
        };
        if start.elapsed() > RESTART_WAIT {
            return Err(why);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

/// The open server, which the caller must be an admin of.
pub(crate) fn admin_client(state: &App, what: &str) -> CmdResult<(Client, String)> {
    if !state.session(|s| s.snapshot.me.account.admin)? {
        return Err(tr!("only admins can {what}").into());
    }
    state.client()
}

/// Update the open vpn-server to the newest release: it installs it and restarts into it.
#[tauri::command]
pub(crate) async fn update_server(app: AppHandle, state: State<'_, App>) -> CmdResult<Done<()>> {
    let (client, id) = admin_client(&state, &tr!("update the server"))?;
    let progress = Progress::to_window(app, 3);
    progress.step(tr!(
        "Downloading and checking the new version on the server"
    ));
    let started = client.update_server(None).await?;
    progress.step(tr!("Restarting into {}", started.to));
    let waited = wait_for_restart(&client, Some(&started.from)).await;
    progress.step(tr!("Reloading from the server"));
    let reload = state.reload(&client, &id, &tr!("updated")).await;
    Ok(match waited {
        Ok(version) => state.done(
            (),
            tr!("vpn-server was updated from {} to {version}", started.from),
            reload,
        ),
        Err(e) => state.done(
            (),
            None,
            Some(tr!(
                "{} was installed, but the server did not come back with it ({e}): look at \
                 journalctl -u vpn-server on the server",
                started.to
            )),
        ),
    })
}

/// Look for a new vpn-server release now.
#[tauri::command]
pub(crate) async fn check_server_update(state: State<'_, App>) -> CmdResult<Done<()>> {
    admin_client(&state, &tr!("update the server"))?;
    let (status, reload) = state
        .remote(|c| async move { c.check_update().await })
        .await?;
    let (info, error) = match (&status.latest, &status.error) {
        (_, Some(e)) => (None, Some(e.clone())),
        (Some(latest), None) if status.available => (
            Some(tr!(
                "vpn-server {latest} is out (this server runs {})",
                status.version
            )),
            None,
        ),
        _ => (
            Some(tr!("vpn-server {} is up to date", status.version)),
            None,
        ),
    };
    Ok(state.done((), info, error.or(reload)))
}

/// Turn automatic updates of the open vpn-server on or off.
#[tauri::command]
pub(crate) async fn set_auto_update(state: State<'_, App>, auto: bool) -> CmdResult<Done<()>> {
    admin_client(&state, &tr!("change how the server updates"))?;
    let (_, reload) = state
        .remote(|c| async move { c.set_auto_update(auto).await })
        .await?;
    let info = if auto {
        tr!(
            "automatic updates are on: the server looks for a new release every hour and installs \
             it right away"
        )
    } else {
        tr!("automatic updates are off")
    };
    Ok(state.done((), info, reload))
}

/// Update a vpn-server too old to update itself: replace its binary over SSH and restart it.
/// Its data stays; from then on it updates itself.
#[tauri::command]
pub(crate) async fn update_over_ssh(
    app: AppHandle,
    state: State<'_, App>,
    form: DeployForm,
) -> CmdResult<Done<()>> {
    let (client, id) = admin_client(&state, &tr!("update the server"))?;
    let (machine, options) = form.parse()?;
    let old = state.session(|s| s.snapshot.me.server.version.clone())?;
    let known = lock(&state.known_hosts).clone();
    let progress = Progress::to_window(app, ops::UPGRADE_STEPS + 1);
    let printed = ops::upgrade_server(&machine, &known, &options.source, &progress).await?;
    progress.step(tr!("Waiting for the server to answer"));
    // The same version again is fine too: whatever answers runs the new binary.
    let waited = wait_for_restart(&client, None).await;
    let reload = state.reload(&client, &id, &tr!("updated")).await;
    Ok(match waited {
        Ok(version) => {
            let mut info = tr!("vpn-server was updated from {old} to {version}");
            let supports = state
                .session(|s| s.snapshot.update.is_some())
                // korsai-ignore[silent-error]: `session` fails only when the server was closed meanwhile; then the hint about updating itself is just left out
                .unwrap_or(false);
            if supports {
                info.push_str(&tr!("; from now on it can update itself"));
            }
            state.done((), info, reload)
        }
        Err(e) => state.done(
            (),
            None,
            Some(tr!(
                "{printed} was installed on {} and its service restarted, but the server does \
                 not answer ({e})",
                machine.host
            )),
        ),
    })
}
