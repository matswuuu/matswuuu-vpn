use tauri::{AppHandle, State};

use crate::startup::{templates, InitData};
use crate::tunnel::{self, Tunnel};
use crate::view::AppView;
use crate::{lock, widget_changed, App};

/// The language the UI shows (`en-US`, `ru`), from its settings or the device's: messages from
/// here, and from the server, are worded in it. Returns the view in it.
#[tauri::command]
pub(crate) fn set_locale(app: AppHandle, state: State<'_, App>, locale: &str) -> AppView {
    let locale = vpn_i18n::Locale::from_tag(locale).unwrap_or_default();
    vpn_i18n::set_locale(locale);
    state.remember_locale(locale);
    widget_changed(&app);
    state.view()
}

/// Android: whether the VPN's notification shows the connection's server, protocol, speed and
/// traffic (the UI's setting); otherwise it only says it is connected. A connection that is
/// up follows within a second.
#[tauri::command]
pub(crate) fn set_notification_details(state: State<'_, App>, show: bool) {
    state.remember_plain_notification(!show);
}

/// AmneziaWG: whether to send from a new UDP port every few datagrams (the UI's setting), for
/// networks that drop a UDP flow after its first packets. From the next connection on.
#[tauri::command]
pub(crate) fn set_awg_port_hopping(state: State<'_, App>, on: bool) {
    state.remember_awg_port_hopping(on);
}

#[tauri::command]
pub(crate) fn init(state: State<'_, App>, tunnel: State<'_, Tunnel>) -> InitData {
    InitData {
        templates: templates(),
        placeholders: vpn_api::placeholders::PLACEHOLDERS
            .iter()
            .map(std::string::ToString::to_string)
            .collect(),
        view: state.view(),
        load_error: lock(&state.load_error).take(),
        tunnel: tunnel.status(),
        tunnel_support: tunnel::support(),
    }
}
