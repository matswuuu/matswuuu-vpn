use tauri::{AppHandle, State};

use crate::startup::{oracle_sizes, templates, InitData};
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

#[tauri::command]
pub(crate) fn init(state: State<'_, App>, tunnel: State<'_, Tunnel>) -> InitData {
    let last = {
        let store = lock(&state.store);
        store
            .workspace
            .as_ref()
            .and_then(|id| store.remote(id))
            .map(|r| r.id.clone())
    };
    InitData {
        templates: templates(),
        placeholders: vpn_api::placeholders::PLACEHOLDERS
            .iter()
            .map(std::string::ToString::to_string)
            .collect(),
        view: state.view(),
        last,
        load_error: lock(&state.load_error).take(),
        tunnel: tunnel.status(),
        tunnel_support: tunnel::support(),
        cloud_sizes: oracle_sizes(),
    }
}
