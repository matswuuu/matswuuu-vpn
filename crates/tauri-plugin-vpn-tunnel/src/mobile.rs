use serde::de::DeserializeOwned;
use tauri::plugin::{PluginApi, PluginHandle};
use tauri::{AppHandle, Manager, Runtime};

#[cfg(target_os = "android")]
use crate::bridge;
#[cfg(target_os = "android")]
use crate::{NotificationArgs, Protected, WidgetArgs};
use crate::{Prepared, StartArgs, Started, Status};

#[cfg(target_os = "android")]
const PLUGIN_IDENTIFIER: &str = "dev.matswuuu.vpn.tunnel";

#[cfg(target_os = "ios")]
tauri::ios_plugin_binding!(init_plugin_vpn_tunnel);

pub fn init<R: Runtime, C: DeserializeOwned>(
    _app: &AppHandle<R>,
    api: PluginApi<R, C>,
) -> Result<VpnTunnel<R>, Box<dyn std::error::Error>> {
    #[cfg(target_os = "android")]
    let handle = api.register_android_plugin(PLUGIN_IDENTIFIER, "TunnelPlugin")?;
    #[cfg(target_os = "ios")]
    let handle = api.register_ios_plugin(init_plugin_vpn_tunnel)?;
    Ok(VpnTunnel(handle))
}

/// The native side of the plugin.
pub struct VpnTunnel<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> VpnTunnel<R> {
    async fn call<T: DeserializeOwned>(
        &self,
        command: &str,
        args: impl serde::Serialize,
    ) -> Result<T, String> {
        self.0
            .run_mobile_plugin_async(command, args)
            .await
            .map_err(|e| e.to_string())
    }

    /// Ask the user to allow the app's VPN, if they haven't yet.
    ///
    /// Android: asking needs the app's activity; once allowed, nothing is asked, and this works
    /// with the app closed too (connecting from the widget, the tile or the notification).
    pub async fn prepare(&self) -> Result<Prepared, String> {
        #[cfg(target_os = "android")]
        {
            let quick: bridge::Quick = bridge::call("prepare", ()).await?;
            if quick.prepared.granted && !quick.ask {
                return Ok(quick.prepared);
            }
            match self.call("prepare", ()).await {
                Ok(prepared) => Ok(prepared),
                // No activity to ask about the notification in (the app is closed): the VPN
                // is allowed, and the notification is asked for when the app is next open.
                Err(_) if quick.prepared.granted => Ok(quick.prepared),
                Err(e) => Err(e),
            }
        }
        #[cfg(not(target_os = "android"))]
        self.call("prepare", ()).await
    }

    pub async fn start(&self, args: &StartArgs) -> Result<Started, String> {
        #[cfg(target_os = "android")]
        return bridge::call("start", args).await;
        #[cfg(not(target_os = "android"))]
        self.call("start", args).await
    }

    pub async fn stop(&self) -> Result<(), String> {
        #[cfg(target_os = "android")]
        return bridge::call("stop", ()).await;
        #[cfg(not(target_os = "android"))]
        self.call::<serde_json::Value>("stop", ()).await.map(drop)
    }

    pub async fn status(&self) -> Result<Status, String> {
        #[cfg(target_os = "android")]
        return bridge::call("status", ()).await;
        #[cfg(not(target_os = "android"))]
        self.call("status", ()).await
    }

    /// Android: keep the sockets `fds` (of this process) out of the VPN, so they reach the
    /// internet directly. `Ok(false)`: no VPN is running, or the system refused any of them.
    #[cfg(target_os = "android")]
    pub async fn protect(&self, fds: &[i32]) -> Result<bool, String> {
        #[derive(serde::Serialize)]
        struct Args<'a> {
            fds: &'a [i32],
        }
        bridge::call::<Protected>("protect", Args { fds })
            .await
            .map(|p| p.protected)
    }

    /// Android: show `args` on the home-screen widget.
    #[cfg(target_os = "android")]
    pub async fn update_widget(&self, args: &WidgetArgs) -> Result<(), String> {
        bridge::call("updateWidget", args).await
    }

    /// Android: show `args` in the VPN's notification (while the VPN is up; else nothing).
    #[cfg(target_os = "android")]
    pub async fn update_notification(&self, args: &NotificationArgs) -> Result<(), String> {
        bridge::call("updateNotification", args).await
    }

    /// Android: call `on_tap` for each tap on the widget (or the Quick Settings tile) made
    /// while the app runs, in place of opening the app with the toggle link. Taps made
    /// before this, or when the app's process is gone, still open the app with the link.
    #[cfg(target_os = "android")]
    pub async fn watch_widget(
        &self,
        on_tap: impl Fn() + Send + Sync + 'static,
    ) -> Result<(), String> {
        #[derive(serde::Serialize)]
        struct Args {
            channel: tauri::ipc::Channel<serde_json::Value>,
        }
        let channel = tauri::ipc::Channel::new(move |_| {
            on_tap();
            Ok(())
        });
        self.call::<serde_json::Value>("watchWidget", Args { channel })
            .await
            .map(drop)
    }

    /// Android: install the APK at `path` (a new version of the app) through the system's
    /// installer, which asks the user first. Resolves once the installer has it; installing
    /// stops the app. `locale`: BCP 47 tag of the app's language, for the messages.
    #[cfg(target_os = "android")]
    pub async fn install_apk(&self, path: &str, locale: &str) -> Result<(), String> {
        #[derive(serde::Serialize)]
        struct Args<'a> {
            path: &'a str,
            locale: &'a str,
        }
        self.call::<serde_json::Value>("installApk", Args { path, locale })
            .await
            .map(drop)
    }

    /// Android: send the app to the background (back to the home screen, for one), if it is
    /// in the foreground.
    #[cfg(target_os = "android")]
    pub async fn move_to_back(&self) -> Result<(), String> {
        self.call::<serde_json::Value>("moveToBack", ())
            .await
            .map(drop)
    }
}

pub trait VpnTunnelExt<R: Runtime> {
    fn vpn_tunnel(&self) -> &VpnTunnel<R>;
}

impl<R: Runtime, T: Manager<R>> VpnTunnelExt<R> for T {
    fn vpn_tunnel(&self) -> &VpnTunnel<R> {
        self.state::<VpnTunnel<R>>().inner()
    }
}
