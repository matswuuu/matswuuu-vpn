//! The system VPN of Android and iOS, for the app's Rust side.
//!
//! - Android: [`VpnTunnel::prepare`] asks the user to allow the app's VPN (once), and
//!   [`VpnTunnel::start`] establishes a `VpnService` TUN taking all traffic, by default except
//!   the app's own (so the core the app runs reaches the server directly), and hands its fd
//!   over. Without that exclusion, [`VpnTunnel::protect`] keeps the core's sockets out.
//! - iOS: [`VpnTunnel::start`] starts the app's Packet Tunnel extension, which runs xray
//!   (LibXray) on the tunnel itself with the given config.
//!
//! - Android: the VPN's notification shows the connection's protocol, speed and traffic
//!   ([`VpnTunnel::update_notification`]).
//! - Android: a home-screen widget and a Quick Settings tile ([`VpnTunnel::update_widget`]).
//!   While the app runs, their taps reach it silently ([`VpnTunnel::watch_widget`]);
//!   otherwise they open the app with the link `matswuuu-vpn://widget/toggle`.
//!
//! On Android, all but asking for the VPN works with the app closed too (no activity): the
//! connection lives on in the VPN service then.
//!
//! On desktop the plugin does nothing.

use serde::{Deserialize, Serialize};
use tauri::plugin::{Builder, TauriPlugin};
use tauri::Runtime;

#[cfg(target_os = "android")]
mod bridge;
#[cfg(mobile)]
mod mobile;
#[cfg(mobile)]
pub use mobile::{VpnTunnel, VpnTunnelExt};

/// Whether the app may set up the VPN.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Prepared {
    pub granted: bool,
    /// Android: where the app's native libraries, and the cores packaged as `lib*.so`, are.
    pub native_library_dir: Option<String>,
}

/// The tunnel to set up.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartArgs {
    /// Shown by the system as the VPN's name.
    pub session: String,
    pub mtu: u16,
    /// The TUN's IPv4 address; Android: empty for none.
    pub address4: String,
    pub prefix4: u8,
    /// The TUN's IPv6 address; Android: empty for none.
    pub address6: String,
    pub prefix6: u8,
    /// DNS servers, comma-separated.
    pub dns: String,
    /// Android: what goes into the TUN, as `ip/prefix`; empty for everything (IPv4 and IPv6).
    pub routes: Vec<String>,
    /// iOS: the xray config the extension runs.
    pub config: Option<String>,
    /// iOS: the server, shown in the VPN settings.
    pub server: Option<String>,
    /// Android: BCP 47 tag of the app's language (`en-US`, `ru`); empty = the device's.
    pub locale: String,
    /// Android: leave the app's own traffic (and its child processes') out of the VPN. When
    /// not, the core's sockets to the server must be kept out with [`VpnTunnel::protect`].
    pub exclude_self: bool,
}

/// Android: whether a socket was kept out of the VPN.
#[derive(Debug, Clone, Deserialize)]
pub struct Protected {
    pub protected: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Started {
    /// Android: the TUN's file descriptor, now the caller's to close.
    pub fd: Option<i32>,
}

/// iOS: the state of the extension's tunnel.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    /// `connecting`, `connected`, `disconnecting`, `disconnected` or `invalid`.
    pub state: String,
    /// Why it disconnected, if it said.
    pub error: Option<String>,
}

/// Android: what the home-screen widget shows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WidgetArgs {
    /// The VPN connected through last; empty for none yet.
    pub label: String,
    /// `off`, `connecting` or `on`.
    pub state: String,
    /// What is happening now, while connecting; why the last connection failed, while off;
    /// empty for the default text.
    pub detail: String,
    /// BCP 47 tag of the app's language.
    pub locale: String,
}

/// Android: what the VPN's notification shows while connected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NotificationArgs {
    /// What the VPN connects through (`user · node · protocol`, or a connector's name).
    pub server: String,
    /// How: `VLESS · REALITY · TCP`, `AmneziaWG`.
    pub protocol: String,
    /// Bytes received since connecting.
    pub rx: u64,
    /// Bytes sent since connecting.
    pub tx: u64,
    /// Bytes per second received lately.
    pub rx_speed: u64,
    /// Bytes per second sent lately.
    pub tx_speed: u64,
    /// Unix time of connecting, in seconds.
    pub since: u64,
    /// BCP 47 tag of the app's language; empty = the device's.
    pub locale: String,
    /// Show all the above; otherwise only that the VPN is connected, through `server`.
    pub details: bool,
}

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("vpn-tunnel")
        .setup(|_app, _api| {
            #[cfg(mobile)]
            {
                use tauri::Manager;
                let tunnel = mobile::init(_app, _api)?;
                _app.manage(tunnel);
            }
            Ok(())
        })
        .build()
}
