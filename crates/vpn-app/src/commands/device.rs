use tauri::{AppHandle, State};

use crate::store::LastTunnel;
use crate::tunnel::{Target, Tunnel, TunnelConfig, TunnelStatus};
use crate::view;
use crate::{App, CmdResult};

#[cfg(target_os = "android")]
use crate::widget;
// ---- this device's VPN connection ---------------------------------------------------------

#[tauri::command]
pub(crate) fn tunnel_status(tunnel: State<'_, Tunnel>) -> TunnelStatus {
    tunnel.status()
}

/// Connect this device through a protocol user: all its traffic goes through the user's
/// server. Replaces the connection there is.
#[tauri::command]
// korsai-ignore[blocking-in-async]: the blocking part is `Store::save` in `remember_tunnel`, which saves only on Android (`cfg!(target_os = "android")`): state.json there, a few KB in the app's own data folder
pub(crate) async fn connect(
    app: AppHandle,
    state: State<'_, App>,
    tunnel: State<'_, Tunnel>,
    id: String,
) -> CmdResult<TunnelStatus> {
    let last = state.user(&id, |s, u| LastTunnel {
        remote: s.server.id.clone(),
        user: u.id.clone(),
        label: view::user_title(&u.name, &s.user_label(u)),
        config: TunnelConfig::Single(u.config.clone()),
    })?;
    let status = tunnel.connect(&app, target(&last)).await?;
    state.remember_tunnel(last);
    widget_changed(&app);
    Ok(status)
}

/// What to connect through for `last`.
pub(crate) fn target(last: &LastTunnel) -> Target {
    Target {
        user: last.user.clone(),
        label: last.label.clone(),
        config: last.config.clone(),
    }
}

/// Android: what the home-screen widget shows may have changed.
pub(crate) fn widget_changed(app: &AppHandle) {
    #[cfg(target_os = "android")]
    widget::changed(app);
    #[cfg(not(target_os = "android"))]
    let _ = app;
}

#[tauri::command]
pub(crate) async fn disconnect(
    app: AppHandle,
    tunnel: State<'_, Tunnel>,
) -> CmdResult<TunnelStatus> {
    Ok(tunnel.disconnect(&app).await)
}
