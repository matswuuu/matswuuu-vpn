//! "Connect": send all of this device's traffic through one protocol user, as a full-system
//! VPN (a TUN), with the protocol's own core; or through several, with split routing in
//! sing-box ([`split`]).
//!
//! - Desktop ([`desktop`]): the bundled xray / sing-box / amneziawg cores, run in a privileged
//!   helper: this app's own binary in [`helper`] mode, started through pkexec
//!   (Linux), an administrator prompt (macOS) or UAC (Windows).
//! - Android and iOS ([`mobile`]): the system's VPN API, through the `vpn-tunnel` plugin.
//!
//! The connection belongs to the app, not to the open vpn-server: logging out keeps it.

pub(crate) mod check;
pub mod config;
#[cfg(desktop)]
mod desktop;
#[cfg(desktop)]
pub mod helper;
#[cfg(mobile)]
mod mobile;
#[cfg(any(target_os = "android", test))]
mod notification;
pub mod split;

pub use split::{SplitConfig, SplitExit, TunnelConfig};

#[cfg(any(desktop, target_os = "android"))]
use std::collections::VecDeque;
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tokio::sync::oneshot;
use vpn_api::AddUserResponse;
use vpn_i18n::tr;

#[cfg(desktop)]
use desktop as platform;
#[cfg(mobile)]
use mobile as platform;

use crate::lock;

/// Event with the new [`TunnelStatus`] whenever it changes.
pub const TUNNEL_EVENT: &str = "tunnel";

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum TunnelStatus {
    /// Not connected; `error` says why the last connection failed or ended.
    Off { error: Option<String> },
    Connecting {
        /// What it connects through: a protocol user's or a local connector's id.
        user: String,
        label: String,
        /// What is happening now.
        step: String,
    },
    On {
        user: String,
        label: String,
        /// Unix time of connecting, in seconds.
        since: u64,
        /// How it is connected, e.g. "sing-box TUN → xray".
        detail: String,
    },
}

/// Which backends can connect on this device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunnelSupport {
    pub xray: bool,
    pub sing_box: bool,
    pub amneziawg: bool,
    /// Split routing through several exits ([`TunnelConfig::Split`]): needs sing-box.
    pub split: bool,
    /// Why some can't, for the UI.
    pub note: Option<String>,
}

pub fn support() -> TunnelSupport {
    platform::support()
}

/// What to connect through.
pub struct Target {
    /// What was connected through: a protocol user's or a local connector's id.
    pub user: String,
    /// `user · node · protocol` (or the local connector's name), for showing.
    pub label: String,
    pub config: TunnelConfig,
}

/// Reports, once, that a running connection ended by itself, with why.
pub type OnEnd = Box<dyn FnOnce(Option<String>) + Send + 'static>;

/// The connection of this device.
pub struct Tunnel {
    status: Mutex<TunnelStatus>,
    /// The running connection; held while connecting or disconnecting, so those take turns.
    running: tokio::sync::Mutex<Option<platform::Running>>,
    /// Counts connections, so that a stale one reporting its end changes nothing.
    generation: AtomicU64,
}

impl Default for Tunnel {
    fn default() -> Self {
        Self {
            status: Mutex::new(TunnelStatus::Off { error: None }),
            running: tokio::sync::Mutex::new(None),
            generation: AtomicU64::new(0),
        }
    }
}

impl Tunnel {
    pub fn status(&self) -> TunnelStatus {
        lock(&self.status).clone()
    }

    fn set(&self, app: &AppHandle, status: TunnelStatus) {
        match &status {
            TunnelStatus::Connecting { label, step, .. } => {
                crate::logs::info(&format!("VPN ({label}): {step}"));
            }
            TunnelStatus::On { label, detail, .. } => {
                crate::logs::info(&format!("VPN connected through {label}: {detail}"));
            }
            TunnelStatus::Off { error: Some(e) } => {
                crate::logs::error(&format!("VPN disconnected: {e}"));
            }
            TunnelStatus::Off { error: None } => crate::logs::info("VPN disconnected"),
        }
        *lock(&self.status) = status.clone();
        // korsai-ignore[silent-error]: a live update for the window, which may be closed; the status is kept above and `tunnel_status` returns it when the window asks
        let _ = app.emit(TUNNEL_EVENT, status);
        crate::widget_changed(app);
    }

    /// Connecting failed, for `error`, with no one to tell (the UI didn't ask for it): say why
    /// with the status, unless something else is going on already.
    #[cfg(target_os = "android")]
    pub fn failed(&self, app: &AppHandle, error: String) {
        crate::logs::error(&format!("VPN: {error}"));
        if matches!(self.status(), TunnelStatus::Off { .. }) {
            self.set(app, TunnelStatus::Off { error: Some(error) });
        }
    }

    /// Connect through `target`, after closing any connection there is. Returns the new
    /// status, or why connecting failed.
    // korsai-ignore[stringly-error]: the connect commands return the message to the UI, and the Android widget shows it as the status's error; nothing tells failures apart
    pub async fn connect(&self, app: &AppHandle, target: Target) -> Result<TunnelStatus, String> {
        match &target.config {
            TunnelConfig::Single(c) => unsupported(c)?,
            TunnelConfig::Split(split) => {
                if split.exits.is_empty() {
                    return Err(tr!("split routing needs at least one exit"));
                }
                for exit in &split.exits {
                    unsupported(&exit.config)
                        .map_err(|e| tr!("exit {label}: {e}", label = exit.label))?;
                }
            }
        }
        let mut running = self.running.lock().await;
        let generation = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let step = |step: String| TunnelStatus::Connecting {
            user: target.user.clone(),
            label: target.label.clone(),
            step,
        };
        if let Some(old) = running.take() {
            self.set(app, step(tr!("Disconnecting…")));
            old.stop().await;
        }
        self.set(app, step(tr!("Looking up the server…")));
        let mut config = target.config.clone();
        let result = match resolve(&mut config).await {
            Ok(server) => {
                let progress = |s: &str| self.set(app, step(s.into()));
                let on_end = ended(app.clone(), generation);
                platform::start(app, config, server, &progress, on_end).await
            }
            Err(e) => Err(e),
        };
        // Up is not connected yet: only once traffic goes through.
        let result = match result {
            Ok((handle, detail)) => {
                self.set(app, step(tr!("Checking that traffic goes through…")));
                match check::traffic(&handle.probe()).await {
                    Ok(()) => Ok((handle, detail)),
                    Err(e) => {
                        handle.stop().await;
                        Err(e)
                    }
                }
            }
            Err(e) => Err(e),
        };
        match result {
            Ok((handle, detail)) => {
                let since = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                #[cfg(target_os = "android")]
                let handle = handle.notify(target.label.clone(), since);
                *running = Some(handle);
                let status = TunnelStatus::On {
                    user: target.user,
                    label: target.label,
                    since,
                    detail,
                };
                self.set(app, status.clone());
                Ok(status)
            }
            Err(e) => {
                self.set(app, TunnelStatus::Off { error: None });
                Err(e)
            }
        }
    }

    /// How this app's own traffic reaches the internet now: through the connection, if one is
    /// up (a TUN on the desktop, the core's SOCKS inbound on Android), else directly.
    pub(crate) async fn probe(&self) -> check::Probe {
        match self.running.try_lock() {
            Ok(running) => running
                .as_ref()
                .map_or(check::Probe::Direct, platform::Running::probe),
            // Connecting or disconnecting: no stable route to measure through.
            Err(_) => check::Probe::Direct,
        }
    }

    pub async fn disconnect(&self, app: &AppHandle) -> TunnelStatus {
        let mut running = self.running.lock().await;
        self.generation.fetch_add(1, Ordering::SeqCst);
        if let Some(handle) = running.take() {
            if let TunnelStatus::On { user, label, .. } = self.status() {
                self.set(
                    app,
                    TunnelStatus::Connecting {
                        user,
                        label,
                        step: tr!("Disconnecting…"),
                    },
                );
            }
            handle.stop().await;
        }
        let status = TunnelStatus::Off { error: None };
        self.set(app, status.clone());
        status
    }
}

/// The callback a connection calls when it ends by itself (the core quit, the system took the
/// VPN away): clean up, and show why.
fn ended(app: AppHandle, generation: u64) -> OnEnd {
    Box::new(move |error| {
        tauri::async_runtime::spawn(vpn_i18n::scoped(async move {
            let tunnel = app.state::<Tunnel>();
            let mut running = tunnel.running.lock().await;
            if tunnel.generation.load(Ordering::SeqCst) != generation {
                return;
            }
            if let Some(handle) = running.take() {
                handle.stop().await;
            }
            let error = Some(error.unwrap_or_else(|| tr!("the VPN connection was closed")));
            tunnel.set(&app, TunnelStatus::Off { error });
        }));
    })
}

/// Why this app can't connect through `config` on any platform, if it can't.
fn unsupported(config: &AddUserResponse) -> Result<(), String> {
    match config {
        AddUserResponse::SingBox(c) => config::singbox_unsupported(c).map_or(Ok(()), Err),
        AddUserResponse::NaiveProxy(_) => Err(config::singbox_unsupported_naive()),
        AddUserResponse::Xray(_) | AddUserResponse::AmneziaWg(_) => Ok(()),
    }
}

/// [`resolve_server`] for every server `config` connects to; returns all their addresses.
async fn resolve(config: &mut TunnelConfig) -> Result<Vec<IpAddr>, String> {
    match config {
        TunnelConfig::Single(c) => resolve_server(c).await,
        TunnelConfig::Split(split) => {
            let mut all = Vec::new();
            for exit in &mut split.exits {
                for ip in resolve_server(&mut exit.config).await? {
                    if !all.contains(&ip) {
                        all.push(ip);
                    }
                }
            }
            Ok(all)
        }
    }
}

/// Resolve the server's name now, before the tunnel is up, and connect to the address: so the
/// connection to the server can be kept out of the tunnel, and the cores never need DNS.
/// HTTP-based transports keep sending the name as their `Host`.
async fn resolve_server(config: &mut AddUserResponse) -> Result<Vec<IpAddr>, String> {
    let (address, port) = config.server_mut();
    let host = vpn_api::bare_host(address);
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let name = host.to_string();
    let ips: Vec<IpAddr> = tokio::net::lookup_host((name.as_str(), port))
        .await
        .map_err(|e| tr!("could not look up the server {name}: {e}"))?
        .map(|a| a.ip())
        .collect();
    let ip = ips
        .iter()
        .find(|ip| ip.is_ipv4())
        .or_else(|| ips.first())
        .copied()
        .ok_or_else(|| tr!("the server {name} has no address"))?;
    *address = ip.to_string();
    keep_host(config, &name);
    Ok(vec![ip])
}

/// HTTP transports without an explicit `Host` would send the server address, now an IP.
fn keep_host(config: &mut AddUserResponse, name: &str) {
    use vpn_api::singbox::Transport as S;
    use vpn_api::Transport as X;
    let host = match config {
        AddUserResponse::Xray(c) => match &mut c.transport {
            X::WebSocket { host, .. } | X::HttpUpgrade { host, .. } | X::XHttp { host, .. } => host,
            _ => return,
        },
        AddUserResponse::SingBox(c) => match &mut c.transport {
            S::WebSocket { host, .. } | S::HttpUpgrade { host, .. } => host,
            _ => return,
        },
        // Neither has a v2ray transport.
        AddUserResponse::AmneziaWg(_) | AddUserResponse::NaiveProxy(_) => return,
    };
    if host.is_none() {
        *host = Some(name.to_string());
    }
}

/// A task watching a running connection, and how to tell it to stop.
pub struct Watch {
    stop: oneshot::Sender<()>,
    task: tauri::async_runtime::JoinHandle<()>,
}

impl Watch {
    /// Run `watch`; the receiver it gets resolves when it is to stop.
    pub fn spawn<F, Fut>(watch: F) -> Self
    where
        F: FnOnce(oneshot::Receiver<()>) -> Fut,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let (stop, stopped) = oneshot::channel();
        Self {
            stop,
            task: tauri::async_runtime::spawn(vpn_i18n::scoped(watch(stopped))),
        }
    }

    /// Tell it to stop, and give it `grace` to finish.
    pub async fn stop(self, grace: Duration) {
        // Fails only when the watch ended already.
        let _ = self.stop.send(());
        // korsai-ignore[silent-error]: the watch is only given `grace` to finish; one that takes longer finishes on its own, and the task cannot fail (a panic in it is logged by the panic hook)
        let _ = tokio::time::timeout(grace, self.task).await;
    }
}

/// The last lines a core printed, to tell why it quit.
#[cfg(any(desktop, target_os = "android"))]
#[derive(Debug, Default)]
pub struct Tail {
    lines: VecDeque<String>,
    cap: usize,
}

#[cfg(any(desktop, target_os = "android"))]
impl Tail {
    /// Keeps the last `cap` lines.
    pub fn new(cap: usize) -> Self {
        Self {
            lines: VecDeque::new(),
            cap,
        }
    }

    pub fn push(&mut self, line: String) {
        crate::logs::info(&format!("  | {line}"));
        self.lines.push_back(line);
        if self.lines.len() > self.cap {
            self.lines.pop_front();
        }
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }

    /// The lines, one per line.
    pub fn text(&self) -> String {
        let lines: Vec<&str> = self.lines.iter().map(String::as_str).collect();
        lines.join("\n")
    }

    /// That core `name` quit with `status`, and what it printed last.
    pub fn quit(&self, name: &str, status: std::process::ExitStatus) -> String {
        let tail = if self.is_empty() {
            tr!("it printed nothing")
        } else {
            self.text()
        };
        tr!("{name} quit ({status}):\n{tail}")
    }
}

/// Ask `child` to quit (SIGTERM, so it takes its routes down), and kill it if it hasn't
/// after `grace`. Kills it right away where there are no signals.
#[cfg(any(desktop, target_os = "android"))]
pub async fn terminate(child: &mut tokio::process::Child, grace: Duration) {
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        // SAFETY: plain syscall on our own child's pid.
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        if tokio::time::timeout(grace, child.wait()).await.is_ok() {
            return;
        }
    }
    #[cfg(not(unix))]
    let _ = grace;
    let _ = child.kill().await;
}

/// Wait up to 10 s for core `name` to listen on loopback `port`. `quit` says why the core
/// quit, once it has.
#[cfg(any(desktop, target_os = "android"))]
// korsai-ignore[stringly-error]: the message ends up as the connection's error (the helper's `Failed`, or what `Tunnel::connect` returns), shown to the user as is; nothing tells failures apart
pub async fn wait_for_port(
    name: &str,
    port: u16,
    mut quit: impl FnMut() -> Option<String>,
) -> Result<(), String> {
    for _ in 0..100 {
        if let Some(why) = quit() {
            return Err(why);
        }
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Err(tr!("{name} didn't open its local port {port} in 10 s"))
}

/// AmneziaWG port hopping (the UI's setting): how many datagrams a UDP port carries, sent and
/// received, before the amneziawg program moves to a new one; `None` keeps one port.
#[cfg(any(desktop, target_os = "android"))]
fn awg_hop_packets(app: &AppHandle) -> Option<u32> {
    app.state::<crate::App>()
        .awg_port_hopping()
        .then_some(config::AWG_HOP_PACKETS)
}

/// A free TCP port on loopback, for a core's local SOCKS inbound.
// korsai-ignore[stringly-error]: the message ends up as the connection's error (the helper's `Failed`, or what `Tunnel::connect` returns), shown to the user as is; nothing tells failures apart
pub fn free_port() -> Result<u16, String> {
    std::net::TcpListener::bind(("127.0.0.1", 0))
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .map_err(|e| tr!("no free local port: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_serializes_for_the_ui() {
        let s = TunnelStatus::Connecting {
            user: "u1".into(),
            label: "alice".into(),
            step: "…".into(),
        };
        assert_eq!(
            serde_json::to_value(&s).unwrap(),
            serde_json::json!({ "state": "connecting", "user": "u1", "label": "alice", "step": "…" })
        );
        assert_eq!(
            serde_json::to_value(TunnelStatus::Off { error: None }).unwrap(),
            serde_json::json!({ "state": "off", "error": null })
        );
    }

    #[tokio::test]
    async fn servers_resolve_and_keep_their_host() {
        let mut ws = config::tests::xray_user();
        ws.address = "localhost".into();
        ws.transport = vpn_api::Transport::WebSocket {
            path: "/ws".into(),
            host: None,
        };
        let mut config = AddUserResponse::Xray(ws);
        let ips = resolve_server(&mut config).await.unwrap();
        assert!(ips[0].is_loopback());
        let AddUserResponse::Xray(c) = &config else {
            unreachable!()
        };
        assert_eq!(c.address.parse::<IpAddr>().unwrap(), ips[0]);
        assert!(matches!(
            &c.transport,
            vpn_api::Transport::WebSocket { host: Some(h), .. } if h == "localhost"
        ));

        let mut ip = AddUserResponse::Xray(config::tests::xray_user());
        assert_eq!(
            resolve_server(&mut ip).await.unwrap(),
            ["203.0.113.10".parse::<IpAddr>().unwrap()]
        );
        assert!(free_port().unwrap() > 0);
    }

    #[tokio::test]
    async fn every_exit_is_resolved_and_kept_out() {
        let mut split = split::tests::split();
        if let AddUserResponse::SingBox(c) = &mut split.exits[1].config {
            c.address = "localhost".into();
            c.transport = vpn_api::singbox::Transport::WebSocket {
                path: "/ws".into(),
                host: None,
            };
        }
        if let AddUserResponse::SingBox(c) = &mut split.exits[2].config {
            c.address = "203.0.113.20".into();
        }
        let mut config = TunnelConfig::Split(split);
        let ips = resolve(&mut config).await.unwrap();
        let TunnelConfig::Split(split) = &config else {
            unreachable!()
        };
        // 203.0.113.20 (two exits share it), localhost, .10, .30: each once.
        assert_eq!(ips.len(), 4, "{ips:?}");
        assert!(ips.iter().any(IpAddr::is_loopback));
        let AddUserResponse::SingBox(c) = &split.exits[1].config else {
            unreachable!()
        };
        assert!(c.address.parse::<IpAddr>().unwrap().is_loopback());
        assert!(matches!(
            &c.transport,
            vpn_api::singbox::Transport::WebSocket { host: Some(h), .. } if h == "localhost"
        ));
    }

    #[test]
    fn naive_exits_are_refused_by_name() {
        let naive = AddUserResponse::SingBox(config::tests::singbox_user(
            vpn_api::singbox::Credentials::Naive {
                username: "bob".into(),
                password: "pw".into(),
                quic: false,
                congestion_control: None,
            },
        ));
        assert!(unsupported(&naive).is_err());
        assert!(unsupported(&AddUserResponse::Xray(config::tests::xray_user())).is_ok());
    }
}
