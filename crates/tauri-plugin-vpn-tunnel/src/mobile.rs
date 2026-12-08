use serde::de::DeserializeOwned;
use tauri::plugin::{PluginApi, PluginHandle};
use tauri::{AppHandle, Manager, Runtime};

#[cfg(target_os = "android")]
use crate::WidgetArgs;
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
    pub async fn prepare(&self) -> Result<Prepared, String> {
        self.call("prepare", ()).await
    }

    pub async fn start(&self, args: &StartArgs) -> Result<Started, String> {
        self.call("start", args).await
    }

    pub async fn stop(&self) -> Result<(), String> {
        self.call::<serde_json::Value>("stop", ()).await.map(drop)
    }

    pub async fn status(&self) -> Result<Status, String> {
        self.call("status", ()).await
    }

    /// Android: show `args` on the home-screen widget.
    #[cfg(target_os = "android")]
    pub async fn update_widget(&self, args: &WidgetArgs) -> Result<(), String> {
        self.call::<serde_json::Value>("updateWidget", args)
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
