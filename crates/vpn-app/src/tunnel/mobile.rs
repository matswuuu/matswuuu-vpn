//! Connecting on Android and iOS, through the system's VPN (the `vpn-tunnel` plugin).
//!
//! - Android: the core (xray or sing-box, packaged as `lib*.so` executables so Android lets
//!   them run) serves a password-protected SOCKS inbound on loopback; the VpnService's TUN
//!   carries everything but this app's own traffic, and tun2proxy turns its packets into
//!   SOCKS connections (DNS over TCP, through the proxy).
//! - iOS: the Packet Tunnel extension runs xray on the tunnel itself; this side only starts,
//!   watches and stops it.

use std::net::IpAddr;
use std::time::Duration;

use tauri::AppHandle;
use tauri_plugin_vpn_tunnel::{StartArgs, VpnTunnelExt};
use vpn_api::AddUserResponse;

use super::config::{self, TUN_ADDRESS4, TUN_ADDRESS6, TUN_DNS, TUN_MTU, TUN_PREFIX4, TUN_PREFIX6};
use super::{OnEnd, TunnelSupport, Watch};

fn start_args(session: &str) -> StartArgs {
    StartArgs {
        session: session.into(),
        mtu: TUN_MTU,
        address4: TUN_ADDRESS4.into(),
        prefix4: TUN_PREFIX4,
        address6: TUN_ADDRESS6.into(),
        prefix6: TUN_PREFIX6,
        dns: TUN_DNS.into(),
        config: None,
        server: None,
    }
}

const AMNEZIAWG_NOTE: &str =
    "AmneziaWG users can't connect from this app on phones yet: import their config into the \
     AmneziaVPN or AmneziaWG app.";

// ---- Android --------------------------------------------------------------------------------

#[cfg(target_os = "android")]
pub use android::*;

#[cfg(target_os = "android")]
mod android {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::sync::{Arc, Mutex};
    use tauri::Manager;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::process::{Child, Command};
    use tun2proxy::{ArgDns, Args, CancellationToken, ProxyParameters};
    use vpn_api::Protocol;

    use crate::tunnel::config::LocalSocks;
    use crate::tunnel::{terminate, wait_for_port, Tail};

    pub fn support() -> TunnelSupport {
        TunnelSupport {
            xray: true,
            sing_box: true,
            amneziawg: false,
            note: Some(AMNEZIAWG_NOTE.into()),
        }
    }

    pub struct Running {
        app: AppHandle,
        cancel: CancellationToken,
        watch: Watch,
        socks: LocalSocks,
    }

    impl Running {
        /// The VPN leaves out this app's own traffic: through the core's SOCKS inbound.
        pub fn probe(&self) -> crate::tunnel::check::Probe {
            crate::tunnel::check::Probe::Socks(self.socks.clone())
        }

        pub async fn stop(self) {
            self.cancel.cancel();
            self.watch.stop(Duration::from_secs(10)).await;
            let _ = self.app.vpn_tunnel().stop().await;
        }
    }

    /// The core's executable, from the app's native library directory.
    fn core(dir: &Path, file: &str, name: &str) -> Result<PathBuf, String> {
        let path = dir.join(file);
        if path.is_file() {
            Ok(path)
        } else {
            Err(format!(
                "{name} is not part of this build of the app (it is packaged for arm64-v8a and \
                 x86_64 devices; scripts/fetch-cores.sh --android fetches it)"
            ))
        }
    }

    pub async fn start(
        app: &AppHandle,
        config: AddUserResponse,
        _exclude: Vec<IpAddr>,
        progress: &(dyn Fn(&str) + Sync),
        on_end: OnEnd,
    ) -> Result<(Running, String), String> {
        let tunnel = app.vpn_tunnel();
        progress("Asking for permission to set up a VPN…");
        let prepared = tunnel.prepare().await?;
        if !prepared.granted {
            return Err("the VPN was not allowed".into());
        }
        let libs = PathBuf::from(prepared.native_library_dir.unwrap_or_default());
        let socks = LocalSocks::new(super::super::free_port()?);
        let (name, file, json) = match &config {
            AddUserResponse::Xray(c) => (
                Protocol::Xray.name(),
                "libxray.so",
                config::xray_socks(c, &socks),
            ),
            AddUserResponse::SingBox(c) => (
                Protocol::SingBox.name(),
                "libsingbox.so",
                config::singbox_socks(c, &socks),
            ),
            AddUserResponse::AmneziaWg(_) => return Err(AMNEZIAWG_NOTE.into()),
        };
        let program = core(&libs, file, name)?;
        let dir = app
            .path()
            .app_cache_dir()
            .map_err(|e| e.to_string())?
            .join("tunnel");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let path = dir.join("config.json");
        std::fs::write(&path, serde_json::to_vec(&json).map_err(|e| e.to_string())?)
            .map_err(|e| format!("{}: {e}", path.display()))?;

        progress(&format!("Starting {name}…"));
        let mut child = Command::new(&program)
            .arg("run")
            .arg("-c")
            .arg(&path)
            .current_dir(&dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("could not start {name}: {e}"))?;
        let tail = Arc::new(Mutex::new(Tail::new(15)));
        if let Some(stderr) = child.stderr.take() {
            let tail = tail.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stderr).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    crate::lock(&tail).push(config::strip_ansi(&line));
                }
            });
        }
        wait_for_port(name, socks.port, || quit(&mut child, name, &tail)).await?;

        progress("Setting up the VPN…");
        let fd = match tunnel.start(&start_args(&label(&config))).await {
            Ok(started) => started.fd.ok_or("the VPN service gave no tunnel")?,
            Err(e) => return Err(e),
        };

        let mut args = Args::default();
        args.proxy(ProxyParameters::try_from(socks.url().as_str()).map_err(|e| e.to_string())?)
            .tun_fd(Some(fd))
            .close_fd_on_drop(true)
            .dns(ArgDns::OverTcp)
            .dns_addr(TUN_DNS.parse().expect("an IP"))
            .ipv6_enabled(true)
            .setup(false);
        args.max_sessions = 2000;
        let cancel = CancellationToken::new();
        let mut tun = tokio::spawn(tun2proxy::general_run_async(
            args,
            TUN_MTU,
            false,
            cancel.clone(),
        ));

        let watch_cancel = cancel.clone();
        let watch = Watch::spawn(|mut stopped| async move {
            let ended = loop {
                tokio::select! {
                    _ = &mut stopped => break None,
                    result = &mut tun => break Some(match result {
                        Ok(Ok(_)) => "the VPN was closed".to_string(),
                        Ok(Err(e)) => format!("the tunnel failed: {e}"),
                        Err(e) => format!("the tunnel failed: {e}"),
                    }),
                    () = tokio::time::sleep(Duration::from_millis(500)) => {
                        if let Some(why) = quit(&mut child, name, &tail) {
                            break Some(why);
                        }
                    }
                }
            };
            watch_cancel.cancel();
            let _ = tokio::time::timeout(Duration::from_secs(5), &mut tun).await;
            terminate(&mut child, Duration::from_secs(3)).await;
            if let Some(why) = ended {
                on_end(Some(why));
            }
        });
        Ok((
            Running {
                app: app.clone(),
                cancel,
                watch,
                socks,
            },
            format!("{name} + Android VPN"),
        ))
    }

    /// Why the core quit, with what it printed last, if it has.
    fn quit(child: &mut Child, name: &str, tail: &Mutex<Tail>) -> Option<String> {
        let status = child.try_wait().ok().flatten()?;
        Some(crate::lock(tail).quit(name, status))
    }
}

// ---- iOS ------------------------------------------------------------------------------------

#[cfg(target_os = "ios")]
pub use ios::*;

#[cfg(target_os = "ios")]
mod ios {
    use super::*;

    pub fn support() -> TunnelSupport {
        TunnelSupport {
            xray: true,
            // VLESS, VMess and Trojan users run on xray; Shadowsocks, Hysteria2 and TUIC don't.
            sing_box: true,
            amneziawg: false,
            note: Some(format!(
                "{AMNEZIAWG_NOTE} sing-box users connect when they use VLESS, VMess or Trojan."
            )),
        }
    }

    pub struct Running {
        app: AppHandle,
        watch: Watch,
    }

    impl Running {
        /// The app's traffic goes through the VPN like the rest.
        pub fn probe(&self) -> crate::tunnel::check::Probe {
            crate::tunnel::check::Probe::Direct
        }

        pub async fn stop(self) {
            self.watch.stop(Duration::from_secs(5)).await;
            let _ = self.app.vpn_tunnel().stop().await;
        }
    }

    pub async fn start(
        app: &AppHandle,
        config: AddUserResponse,
        _exclude: Vec<IpAddr>,
        progress: &(dyn Fn(&str) + Sync),
        on_end: OnEnd,
    ) -> Result<(Running, String), String> {
        let xray = match &config {
            AddUserResponse::Xray(c) => c.clone(),
            AddUserResponse::SingBox(c) => config::xray_from_singbox(c)?,
            AddUserResponse::AmneziaWg(_) => return Err(AMNEZIAWG_NOTE.into()),
        };
        let json = serde_json::to_string(&config::xray_tun(&xray)).map_err(|e| e.to_string())?;
        let tunnel = app.vpn_tunnel();
        progress("Starting the VPN…");
        let mut args = start_args(&label(&config));
        args.config = Some(json);
        args.server = Some(xray.address.clone());
        tunnel.start(&args).await?;
        let mut connected = false;
        for _ in 0..60 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            let status = tunnel.status().await?;
            match status.state.as_str() {
                "connected" => {
                    connected = true;
                    break;
                }
                "disconnected" | "invalid" => {
                    return Err(status
                        .error
                        .unwrap_or_else(|| "the VPN did not start".into()))
                }
                _ => {}
            }
        }
        if !connected {
            let _ = tunnel.stop().await;
            return Err("the VPN didn't connect in 30 s".into());
        }

        let watcher = app.clone();
        let watch = Watch::spawn(|mut stopped| async move {
            loop {
                tokio::select! {
                    _ = &mut stopped => return,
                    () = tokio::time::sleep(Duration::from_secs(2)) => {}
                }
                match watcher.vpn_tunnel().status().await {
                    Ok(s) if s.state == "disconnected" || s.state == "invalid" => {
                        on_end(s.error);
                        return;
                    }
                    _ => {}
                }
            }
        });
        Ok((
            Running {
                app: app.clone(),
                watch,
            },
            "xray in the iOS VPN".into(),
        ))
    }
}

/// The name the system shows for the VPN.
fn label(config: &AddUserResponse) -> String {
    use vpn_api::ClientConfig;
    format!("matswuuu-vpn · {}", config.name())
}
