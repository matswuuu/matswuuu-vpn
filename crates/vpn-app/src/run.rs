use std::path::PathBuf;

use crate::commands::*;
#[cfg(not(mobile))]
use crate::store;
use crate::tunnel::Tunnel;
use crate::App;

#[cfg(target_os = "android")]
use crate::tunnel::TunnelStatus;
#[cfg(target_os = "android")]
use crate::widget;
/// Where the app keeps its state: the same place as earlier versions on desktop, the app's
/// own storage on phones.
fn data_dir(app: &tauri::App) -> Result<PathBuf, Box<dyn std::error::Error>> {
    #[cfg(mobile)]
    {
        use tauri::Manager;
        Ok(app.path().app_data_dir()?)
    }
    #[cfg(not(mobile))]
    {
        let _ = app;
        Ok(store::default_data_dir())
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_vpn_tunnel::init())
        // The Home page's globe shows where this device is (`navigator.geolocation`): the
        // webview may ask for it, and the system still asks the user (Android's runtime
        // permission, Windows' and macOS' location settings). Anything else as the webview decides.
        .on_permission_request(|_, kind| match kind {
            tauri::webview::PermissionKind::Geolocation => {
                tauri::webview::PermissionResponse::Allow
            }
            _ => tauri::webview::PermissionResponse::Default,
        })
        .setup(|app| {
            use tauri::Manager;
            let dir = data_dir(app)?;
            crate::logs::init(&dir);
            app.manage(crate::app_update::Updater::new(&dir));
            app.manage(crate::blockcheck::BlockCheck::new(&dir));
            app.manage(App::load(dir));
            app.manage(Tunnel::default());
            #[cfg(target_os = "android")]
            widget::init(app.handle());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            set_locale,
            set_notification_details,
            set_awg_port_hopping,
            init,
            login,
            open_server,
            log_out,
            server_releases,
            check_deploy,
            deploy,
            deploy_cloud,
            migrate,
            follow_move,
            cancel_migration,
            update_server,
            check_server_update,
            set_auto_update,
            update_over_ssh,
            trust,
            refresh,
            save_provider,
            cloud_machines,
            deploy_machines,
            delete_provider,
            create_cloud_server,
            delete_cloud_server,
            set_firewall,
            create_pool,
            update_pool,
            delete_pool,
            check_pool,
            replace_pool_server,
            save_dns_provider,
            delete_dns_provider,
            save_node,
            set_node_dns,
            delete_node_dns,
            forget_host_key,
            reset_node_usage,
            node_online,
            delete_node,
            uninstall_protocol,
            protocol_config,
            forget_protocol,
            check_install,
            install,
            check_connector,
            install_connector,
            forget_connector,
            save_map_positions,
            check_routing,
            set_routing,
            remove_routing,
            check_local_connector,
            save_local_connector,
            delete_local_connector,
            detect_country,
            add_user,
            subscribe,
            user_config,
            delete_user,
            subscription,
            new_subscription_url,
            reset_account_usage,
            new_key,
            save_account,
            delete_account,
            tunnel_status,
            connect,
            connect_local,
            disconnect,
            ping_connections,
            trace_route,
            speed_test,
            ip_check,
            app_logs,
            clear_app_logs,
            app_update_status,
            check_app_update,
            download_app_update,
            apply_app_update,
        ])
        .build(tauri::generate_context!())
        .expect("error while building matswuuu-vpn")
        .run(on_event);
}

/// Android: closing the app (swiping it away from the recents screen, or backing out of it)
/// destroys its only window, which would end the process, and with it the connection: the
/// core and tun2proxy run in it. While connected the exit is prevented, the VPN service in
/// the foreground keeps the process alive, and reopening the app gets a new window for it.
#[cfg(target_os = "android")]
fn on_event(app: &tauri::AppHandle, event: tauri::RunEvent) {
    use tauri::Manager;
    match event {
        // `code` is `None` only when the last window went away, not for an `exit` asked for.
        tauri::RunEvent::ExitRequested {
            code: None, api, ..
        } => {
            let connected = app
                .try_state::<Tunnel>()
                .is_some_and(|t| !matches!(t.status(), TunnelStatus::Off { .. }));
            if connected {
                api.prevent_exit();
            }
        }
        // A tap on the home-screen widget.
        tauri::RunEvent::Exit => crate::logs::flush(),
        tauri::RunEvent::Opened { urls } => widget::opened(app, &urls),
        tauri::RunEvent::ActivityRequested { activity_id, .. } => {
            let Some(config) = app.config().app.windows.first() else {
                return;
            };
            let built = tauri::WebviewWindowBuilder::from_config(app, config)
                .map(|b| b.activity_id(activity_id))
                .and_then(|b| b.build());
            if let Err(e) = built {
                crate::logs::error(&format!("could not open the app's window again: {e}"));
            }
        }
        _ => {}
    }
}

#[cfg(not(target_os = "android"))]
fn on_event(_app: &tauri::AppHandle, event: tauri::RunEvent) {
    if let tauri::RunEvent::Exit = event {
        crate::logs::flush();
    }
}
