//! Android's home-screen widget (`VpnWidget` of the `vpn-tunnel` plugin): it shows the VPN
//! this device connected through last and how that is going, and a tap on it connects
//! through that VPN again, or disconnects. The VPN's config is saved with the app's state
//! ([`LastTunnel`](crate::store::LastTunnel)), so it connects also before its vpn-server is
//! opened, or when that can't be reached.
//!
//! The Quick Settings tile (`VpnTile`, in the panel pulled down from the top of the screen)
//! shows the same and is tapped the same way: everything here serves both.
//!
//! While the app runs, a tap reaches it silently ([`VpnTunnel::watch_widget`]): it connects
//! or disconnects in the background, and the widget shows why if that failed. Otherwise
//! (the app's process is gone, there is nothing to connect through yet, or the VPN needs the
//! user's consent again) the tap opens the app with [`TOGGLE_URL`] (as
//! [`tauri::RunEvent::Opened`]). Once that is done the app goes back to the background,
//! unless it failed: then it stays, saying why.
//!
//! [`VpnTunnel::watch_widget`]: tauri_plugin_vpn_tunnel::VpnTunnel::watch_widget

use std::sync::atomic::{AtomicBool, Ordering};

use tauri::{AppHandle, Manager, Url};
use tauri_plugin_vpn_tunnel::{VpnTunnelExt, WidgetArgs};
use tokio::sync::Notify;

use crate::tunnel::{Tunnel, TunnelStatus};
use crate::App;

/// The link a tap on the widget opens the app with.
const TOGGLE_URL: &str = "matswuuu-vpn://widget/toggle";

/// Wakes the task that keeps the widget current.
#[derive(Default)]
struct Widget {
    changed: Notify,
}

/// A tap that came before the app was set up.
static PENDING: AtomicBool = AtomicBool::new(false);
/// A tap is being handled: more taps meanwhile change nothing.
static BUSY: AtomicBool = AtomicBool::new(false);

/// In the app's setup: keep the widget current from now on, and handle a tap that started
/// the app.
pub fn init(app: &AppHandle) {
    app.manage(Widget::default());
    let handle = app.clone();
    let taps = app.clone();
    tauri::async_runtime::spawn(async move {
        let _ = taps
            .vpn_tunnel()
            .watch_widget({
                let app = taps.clone();
                move || tap(&app, false)
            })
            .await;
    });
    tauri::async_runtime::spawn(async move {
        let widget = handle.state::<Widget>();
        loop {
            // Shows what is current when it runs: changes meanwhile wake it again, so the
            // last one is always shown.
            let _ = handle.vpn_tunnel().update_widget(&args(&handle)).await;
            widget.changed.notified().await;
        }
    });
    if PENDING.swap(false, Ordering::SeqCst) {
        tap(app, true);
    }
}

/// What the widget shows may have changed.
pub fn changed(app: &AppHandle) {
    if let Some(widget) = app.try_state::<Widget>() {
        widget.changed.notify_one();
    }
}

/// The app was opened with `urls`: handle a tap on the widget among them.
pub fn opened(app: &AppHandle, urls: &[Url]) {
    if !urls.iter().any(|url| url.as_str() == TOGGLE_URL) {
        return;
    }
    // Both run on the main thread: setup either ran already, or will see this.
    if app.try_state::<Widget>().is_some() {
        tap(app, true);
    } else {
        PENDING.store(true, Ordering::SeqCst);
    }
}

fn args(app: &AppHandle) -> WidgetArgs {
    let status = app.try_state::<Tunnel>().map(|t| t.status());
    let (state, label, detail) = match status {
        Some(TunnelStatus::On { label, .. }) => ("on", Some(label), String::new()),
        Some(TunnelStatus::Connecting { label, step, .. }) => ("connecting", Some(label), step),
        Some(TunnelStatus::Off { error }) => ("off", None, error.unwrap_or_default()),
        None => ("off", None, String::new()),
    };
    let label = label
        .or_else(|| {
            let app = app.try_state::<App>()?;
            let store = crate::lock(&app.store);
            store.last_tunnel.as_ref().map(|t| t.label.clone())
        })
        .unwrap_or_default();
    WidgetArgs {
        label,
        state: state.into(),
        detail,
        locale: vpn_i18n::current().tag().into(),
    }
}

/// A tap on the widget: `opened` when it opened the app, which then goes back to the
/// background once done.
fn tap(app: &AppHandle, opened: bool) {
    if BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(vpn_i18n::scoped(async move {
        let done = toggle(&app).await;
        BUSY.store(false, Ordering::SeqCst);
        if done && opened {
            let _ = app.vpn_tunnel().move_to_back().await;
        }
    }));
}

/// Connect through the VPN connected through last, or disconnect; nothing while connecting.
/// Returns whether it did either.
async fn toggle(app: &AppHandle) -> bool {
    let tunnel = app.state::<Tunnel>();
    let state = app.state::<App>();
    match tunnel.status() {
        TunnelStatus::Connecting { .. } => false,
        TunnelStatus::On { .. } => {
            tunnel.disconnect(app).await;
            true
        }
        TunnelStatus::Off { .. } => {
            let last = match state.last_tunnel() {
                // Nothing to connect through yet: the app is open to choose.
                Ok(None) => return false,
                Ok(Some(last)) => last,
                Err(e) => {
                    tunnel.failed(app, e);
                    return false;
                }
            };
            match tunnel.connect(app, crate::target(&last)).await {
                Ok(_) => {
                    state.remember_tunnel(last);
                    changed(app);
                    true
                }
                Err(e) => {
                    tunnel.failed(app, e);
                    false
                }
            }
        }
    }
}
