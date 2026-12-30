//! Connecting on Android and iOS, through the system's VPN (the `vpn-tunnel` plugin).
//!
//! - Android: the core (xray or sing-box, packaged as `lib*.so` executables so Android lets
//!   them run) serves a password-protected SOCKS inbound on loopback; the VpnService's TUN
//!   carries everything but this app's own traffic, and tun2proxy turns its packets into
//!   SOCKS connections (DNS over TCP, through the proxy). AmneziaWG users get a TUN with their
//!   own tunnel addresses, and amneziawg-go (`libamneziawg.so`, built from
//!   `crates/tauri-plugin-vpn-tunnel/amneziawg`) reads and writes it itself; that VPN takes
//!   this app's traffic too, and amneziawg-go hands its UDP sockets here to be protected.
//! - iOS: the Packet Tunnel extension runs xray on the tunnel itself; this side only starts,
//!   watches and stops it.

use std::net::IpAddr;
use std::time::Duration;

use tauri::AppHandle;
use tauri_plugin_vpn_tunnel::{StartArgs, VpnTunnelExt};
use vpn_api::AddUserResponse;
use vpn_i18n::tr;

use super::config::{self, TUN_ADDRESS4, TUN_ADDRESS6, TUN_DNS, TUN_MTU, TUN_PREFIX4, TUN_PREFIX6};
use super::{OnEnd, TunnelConfig, TunnelSupport, Watch};

fn start_args(session: &str) -> StartArgs {
    StartArgs {
        session: session.into(),
        mtu: TUN_MTU,
        address4: TUN_ADDRESS4.into(),
        prefix4: TUN_PREFIX4,
        address6: TUN_ADDRESS6.into(),
        prefix6: TUN_PREFIX6,
        dns: TUN_DNS.into(),
        routes: Vec::new(),
        config: None,
        server: None,
        locale: vpn_i18n::current().tag().into(),
        exclude_self: true,
    }
}

// ---- Android --------------------------------------------------------------------------------

#[cfg(target_os = "android")]
pub use android::*;

#[cfg(target_os = "android")]
mod android {
    use super::*;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::process::Stdio;
    use std::sync::{Arc, Mutex};
    use tauri::Manager;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::process::{Child, Command};
    use tokio::sync::oneshot;
    use tun2proxy::{ArgDns, Args, CancellationToken, ProxyParameters};
    use vpn_api::amneziawg::AmneziaWgClientConfig;
    use vpn_api::Protocol;

    use crate::tunnel::check::Probe;
    use crate::tunnel::config::LocalSocks;
    use crate::tunnel::notification::{self, Counters, Traffic};
    use crate::tunnel::{split, terminate, wait_for_port, Tail};

    /// How long the AmneziaWG server has to answer the handshake.
    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

    pub fn support() -> TunnelSupport {
        TunnelSupport {
            xray: true,
            sing_box: true,
            amneziawg: true,
            split: true,
            note: None,
        }
    }

    pub struct Running {
        app: AppHandle,
        /// Stops tun2proxy (xray, sing-box).
        cancel: Option<CancellationToken>,
        watch: Watch,
        probe: Probe,
        /// How it connects, for the notification: `VLESS · REALITY · TCP`.
        protocol: String,
        /// What it carried, for the notification.
        traffic: Traffic,
        /// Keeps the notification up to date, once connected ([`Running::notify`]).
        notifier: Option<Watch>,
    }

    impl Running {
        /// Connected through `server` since `since` (Unix time, s): from now on the VPN's
        /// notification says so, with the protocol, the speed and what moved since then.
        pub fn notify(mut self, server: String, since: u64) -> Self {
            self.notifier = Some(notification::spawn(
                self.app.clone(),
                server,
                self.protocol.clone(),
                since,
                self.traffic.clone(),
            ));
            self
        }

        /// The VPN leaves out this app's own traffic (xray, sing-box): through the core's
        /// SOCKS inbound. AmneziaWG's VPN takes it like the rest: directly.
        pub fn probe(&self) -> Probe {
            self.probe.clone()
        }

        pub async fn stop(self) {
            if let Some(notifier) = self.notifier {
                notifier.stop(Duration::from_secs(1)).await;
            }
            if let Some(cancel) = &self.cancel {
                cancel.cancel();
            }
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
            Err(tr!(
                "{name} is not part of this build of the app (it is packaged for arm64-v8a and \
                 x86_64 devices; scripts/fetch-cores.sh --android fetches it)"
            ))
        }
    }

    pub async fn start(
        app: &AppHandle,
        config: TunnelConfig,
        _exclude: Vec<IpAddr>,
        progress: &(dyn Fn(&str) + Sync),
        on_end: OnEnd,
    ) -> Result<(Running, String), String> {
        let tunnel = app.vpn_tunnel();
        let asking = tr!("Asking for permission to set up a VPN…");
        progress(&asking);
        let prepared = tunnel.prepare().await?;
        if !prepared.granted {
            return Err(tr!("the VPN was not allowed"));
        }
        let libs = PathBuf::from(prepared.native_library_dir.unwrap_or_default());
        let socks = LocalSocks::new(super::super::free_port()?);
        let session = label(&config);
        let protocol = notification::protocol(&config);
        let (name, file, json) = match &config {
            TunnelConfig::Single(AddUserResponse::Xray(c)) => (
                Protocol::Xray.name(),
                "libxray.so",
                config::xray_socks(c, &socks),
            ),
            TunnelConfig::Single(AddUserResponse::SingBox(c)) => (
                Protocol::SingBox.name(),
                "libsingbox.so",
                config::singbox_socks(c, &socks),
            ),
            TunnelConfig::Single(AddUserResponse::AmneziaWg(c)) => {
                return start_awg(app, c, &session, protocol, &libs, progress, on_end).await
            }
            TunnelConfig::Single(AddUserResponse::NaiveProxy(_)) => {
                return Err(config::singbox_unsupported_naive())
            }
            TunnelConfig::Split(split) => (
                Protocol::SingBox.name(),
                "libsingbox.so",
                split::singbox_split_socks(split, &socks)?,
            ),
        };
        let detail = match &config {
            TunnelConfig::Split(split) => tr!(
                "sing-box + Android VPN, split routing through {n} exits",
                n = split.exits.len()
            ),
            TunnelConfig::Single(_) => tr!("{name} + Android VPN"),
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

        let starting = tr!("Starting {name}…");
        progress(&starting);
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
            .map_err(|e| tr!("could not start {name}: {e}"))?;
        let tail = Arc::new(Mutex::new(Tail::new(15)));
        if let Some(stderr) = child.stderr.take() {
            collect(stderr, tail.clone());
        }
        wait_for_port(name, socks.port, || quit(&mut child, name, &tail)).await?;

        let setting_up = tr!("Setting up the VPN…");
        progress(&setting_up);
        let args = StartArgs {
            // Everything but the LAN: the core sends private addresses direct anyway, this
            // keeps them off the TUN altogether (ping works, nothing detours through the core).
            routes: config::lan_bypass_routes(&[], &[]),
            ..start_args(&session)
        };
        let fd = match tunnel.start(&args).await {
            Ok(started) => started
                .fd
                .ok_or_else(|| tr!("the VPN service gave no tunnel"))?,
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
        let traffic = Traffic::proxied();
        let cancel = CancellationToken::new();
        let mut tun = tokio::spawn(tun2proxy::general_run_async(
            args,
            TUN_MTU,
            false,
            cancel.clone(),
        ));

        let watch_cancel = cancel.clone();
        let watcher = app.clone();
        let watch = Watch::spawn(|mut stopped| async move {
            let mut ticks = 0u32;
            let ended = loop {
                tokio::select! {
                    _ = &mut stopped => break None,
                    result = &mut tun => break Some(match result {
                        Ok(Ok(_)) => tr!("the VPN was closed"),
                        Ok(Err(e)) => tr!("the tunnel failed: {e}"),
                        Err(e) => tr!("the tunnel failed: {e}"),
                    }),
                    () = tokio::time::sleep(Duration::from_millis(500)) => {
                        if let Some(why) = quit(&mut child, name, &tail) {
                            break Some(why);
                        }
                        ticks += 1;
                        if ticks.is_multiple_of(4) && revoked(&watcher).await {
                            break Some(tr!("the VPN was turned off"));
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
                cancel: Some(cancel),
                watch,
                probe: Probe::Socks(socks),
                protocol,
                traffic,
                notifier: None,
            },
            detail,
        ))
    }

    /// AmneziaWG: a TUN with the user's own addresses, routes and DNS, and amneziawg-go on it.
    /// Connected once the server answered the handshake. The VPN takes this app's traffic
    /// too (amneziawg-go has no proxy for it to go through), so amneziawg-go's own UDP
    /// sockets are protected from it ([`serve_protect`]).
    async fn start_awg(
        app: &AppHandle,
        c: &AmneziaWgClientConfig,
        session: &str,
        protocol: String,
        libs: &Path,
        progress: &(dyn Fn(&str) + Sync),
        on_end: OnEnd,
    ) -> Result<(Running, String), String> {
        const NAME: &str = "AmneziaWG";
        let program = core(libs, "libamneziawg.so", NAME)?;
        let settings = config::awg_uapi(c)?;
        let tun = config::awg_tun(c)?;
        // The LAN stays reachable; the tunnel's own subnet and DNS servers, often private
        // too, still go into it.
        let inside: Vec<String> = [&tun.address4, &tun.address6]
            .into_iter()
            .flatten()
            .map(|(ip, prefix)| format!("{ip}/{prefix}"))
            .chain(tun.dns.iter().cloned())
            .collect();
        let routes = config::lan_bypass_routes(&tun.routes, &inside);
        let (address4, prefix4) = tun.address4.unwrap_or_default();
        let (address6, prefix6) = tun.address6.unwrap_or_default();
        let args = StartArgs {
            mtu: tun.mtu,
            address4,
            prefix4,
            address6,
            prefix6,
            dns: tun.dns.join(","),
            routes,
            exclude_self: false,
            ..start_args(session)
        };

        let setting_up = tr!("Setting up the VPN…");
        progress(&setting_up);
        let tunnel = app.vpn_tunnel();
        let fd = tunnel
            .start(&args)
            .await?
            .fd
            .ok_or_else(|| tr!("the VPN service gave no tunnel"))?;
        // SAFETY: the plugin detached the fd for us; nothing else owns it.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };

        let starting = tr!("Starting AmneziaWG…");
        progress(&starting);
        let started = match std::os::unix::net::UnixStream::pair() {
            Ok((ours, theirs)) => match serve_protect(app, ours) {
                Ok(()) => {
                    let hop = super::super::awg_hop_packets(app);
                    spawn_awg(&program, fd, theirs.into(), &settings, hop).await
                }
                Err(e) => Err(e),
            },
            Err(e) => Err(tr!("could not start AmneziaWG: {e}")),
        };
        let (mut child, stdin, handshake, tail, counters) = match started {
            Ok(started) => started,
            Err(e) => {
                let _ = tunnel.stop().await;
                return Err(e);
            }
        };
        let waiting = tr!("Waiting for the server to answer…");
        progress(&waiting);
        let answered = tokio::select! {
            shook = handshake => match shook {
                Ok(()) => Ok(()),
                // stdout closed: it quit.
                Err(_) => Err(wait_quit(&mut child, NAME, &tail).await),
            },
            () = tokio::time::sleep(HANDSHAKE_TIMEOUT) => Err(tr!(
                "the server didn't answer the AmneziaWG handshake in {} s (is it reachable, and \
                 are the keys and obfuscation parameters still the server's?)",
                HANDSHAKE_TIMEOUT.as_secs()
            )),
        };
        if let Err(e) = answered {
            terminate(&mut child, Duration::from_secs(3)).await;
            let _ = tunnel.stop().await;
            return Err(e);
        }

        let watcher = app.clone();
        let watch = Watch::spawn(|mut stopped| async move {
            // Kept open: amneziawg-go quits when it closes.
            let _stdin = stdin;
            let mut ticks = 0u32;
            let ended = loop {
                tokio::select! {
                    _ = &mut stopped => break None,
                    () = tokio::time::sleep(Duration::from_millis(500)) => {
                        if let Some(why) = quit(&mut child, NAME, &tail) {
                            break Some(why);
                        }
                        ticks += 1;
                        if ticks.is_multiple_of(4) && revoked(&watcher).await {
                            break Some(tr!("the VPN was turned off"));
                        }
                    }
                }
            };
            // SIGTERM: it closes the device, and with it the TUN.
            terminate(&mut child, Duration::from_secs(3)).await;
            if let Some(why) = ended {
                on_end(Some(why));
            }
        });
        Ok((
            Running {
                app: app.clone(),
                cancel: None,
                watch,
                probe: Probe::Direct,
                protocol,
                traffic: Traffic::Own(counters),
                notifier: None,
            },
            tr!("AmneziaWG + Android VPN"),
        ))
    }

    type AwgChild = (
        Child,
        tokio::process::ChildStdin,
        oneshot::Receiver<()>,
        Arc<Mutex<Tail>>,
        Arc<Counters>,
    );

    /// Start amneziawg-go on the TUN `fd` with `settings`, its UDP sockets to protect sent
    /// over `protect` ([`serve_protect`]); both fds are passed down to it, and closed here.
    /// With `hop`, it sends from a new UDP port every `hop` datagrams.
    /// Its stdin stays open; the receiver resolves at its first handshake, and the counters
    /// follow what it reports moving.
    async fn spawn_awg(
        program: &Path,
        fd: OwnedFd,
        protect: OwnedFd,
        settings: &str,
        hop: Option<u32>,
    ) -> Result<AwgChild, String> {
        use std::os::fd::AsRawFd;
        let raw = fd.as_raw_fd();
        let raw_protect = protect.as_raw_fd();
        let mut cmd = Command::new(program);
        cmd.arg(raw.to_string()).arg(raw_protect.to_string());
        if let Some(hop) = hop {
            cmd.arg(hop.to_string());
        }
        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // SAFETY: only fcntl, which is async-signal-safe, between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                // The child keeps the TUN and its end of the protect requests across exec.
                for keep in [raw, raw_protect] {
                    if libc::fcntl(keep, libc::F_SETFD, 0) == -1 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let spawned = cmd.spawn();
        // The child has its own copies now (or none, if it didn't start).
        drop(fd);
        drop(protect);
        let mut child = spawned.map_err(|e| tr!("could not start AmneziaWG: {e}"))?;
        let tail = Arc::new(Mutex::new(Tail::new(15)));
        if let Some(stderr) = child.stderr.take() {
            collect(stderr, tail.clone());
        }
        let (shook, handshake) = oneshot::channel();
        let counters = Arc::new(Counters::default());
        if let Some(stdout) = child.stdout.take() {
            let counters = counters.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                let mut shook = Some(shook);
                while let Ok(Some(line)) = lines.next_line().await {
                    let line = line.trim();
                    if line == "handshake" {
                        if let Some(shook) = shook.take() {
                            let _ = shook.send(());
                        }
                    } else if let Some(totals) = notification::awg_traffic(line) {
                        counters.set(totals);
                    }
                }
            });
        }
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| tr!("no stdin for AmneziaWG"))?;
        // The settings, then the blank line that ends them.
        let written = async {
            stdin.write_all(settings.as_bytes()).await?;
            stdin.write_all(b"\n").await?;
            stdin.flush().await
        };
        if let Err(e) = written.await {
            let why = wait_quit(&mut child, "AmneziaWG", &tail).await;
            return Err(tr!("could not configure AmneziaWG ({e}): {why}"));
        }
        Ok((child, stdin, handshake, tail, counters))
    }

    /// Protect amneziawg-go's UDP sockets from the VPN as it opens them, until it closes its
    /// end of `sock`: each request is one byte, how many sockets, with them as SCM_RIGHTS
    /// (up to [`PROTECT_BATCH`]); each answer one byte, 1 once all are protected.
    fn serve_protect(app: &AppHandle, sock: std::os::unix::net::UnixStream) -> Result<(), String> {
        use std::os::fd::AsRawFd;
        use tokio::io::Interest;
        let io = |e: std::io::Error| tr!("could not start AmneziaWG: {e}");
        sock.set_nonblocking(true).map_err(io)?;
        let sock = tokio::net::UnixStream::from_std(sock).map_err(io)?;
        let app = app.clone();
        tokio::spawn(async move {
            loop {
                if sock.readable().await.is_err() {
                    return;
                }
                let request = match sock.try_io(Interest::READABLE, || recv_fds(sock.as_raw_fd())) {
                    Ok(request) => request,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(_) => return,
                };
                let protected = match request {
                    Request::Closed => return,
                    Request::Sockets(fds) => {
                        let raw: Vec<i32> = fds.iter().map(AsRawFd::as_raw_fd).collect();
                        matches!(app.vpn_tunnel().protect(&raw).await, Ok(true))
                    }
                    Request::Malformed => false,
                };
                // Its sockets were protected, not these copies, which go now.
                if sock.writable().await.is_err() {
                    return;
                }
                if sock.try_write(&[u8::from(protected)]).is_err() {
                    return;
                }
            }
        });
        Ok(())
    }

    /// The most sockets amneziawg-go sends in one protect request (`protectBatch` in
    /// main_android.go).
    const PROTECT_BATCH: usize = 16;

    /// One protect request read from amneziawg-go.
    enum Request {
        /// It closed its end (it quit).
        Closed,
        Sockets(Vec<OwnedFd>),
        /// No sockets, or not as many as it said.
        Malformed,
    }

    /// Read one request (one byte, how many sockets, with them as SCM_RIGHTS) from `sock`.
    fn recv_fds(sock: std::os::fd::RawFd) -> std::io::Result<Request> {
        use std::os::fd::RawFd;
        let mut byte = [0u8; 1];
        let mut iov = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: byte.len(),
        };
        // Room for a full batch; u64s for cmsghdr's alignment.
        // SAFETY: arithmetic only.
        let space =
            unsafe { libc::CMSG_SPACE((PROTECT_BATCH * std::mem::size_of::<RawFd>()) as u32) }
                as usize;
        let mut control = vec![0u64; space.div_ceil(8)];
        // SAFETY: an all-zero msghdr is a valid, empty one.
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
        // SAFETY: msg points at the buffers above, alive for the call.
        let n = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut sockets = Vec::new();
        // SAFETY: msg is as recvmsg filled it in; the headers walked are within `control`.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                let header = &*cmsg;
                if header.cmsg_level == libc::SOL_SOCKET && header.cmsg_type == libc::SCM_RIGHTS {
                    let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                    let len = header.cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                    for i in 0..len / std::mem::size_of::<RawFd>() {
                        // Ours now: closed when dropped.
                        sockets.push(OwnedFd::from_raw_fd(data.add(i).read_unaligned()));
                    }
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        // A truncated batch (more than fit) leaves some of its sockets unprotected.
        let truncated = msg.msg_flags & libc::MSG_CTRUNC != 0;
        Ok(match sockets.len() {
            0 if n == 0 => Request::Closed,
            count if count == usize::from(byte[0]) && !truncated => Request::Sockets(sockets),
            _ => Request::Malformed,
        })
    }

    /// Whether the system took the VPN away: another app's VPN replaced it, or it was turned
    /// off in the settings (`TunnelService.onRevoke`). Android only resets the TUN then, it
    /// doesn't close it, so the core (or tun2proxy) sits on a dead TUN, unaware.
    async fn revoked(app: &AppHandle) -> bool {
        matches!(app.vpn_tunnel().status().await, Ok(s) if s.state == "disconnected")
    }

    /// Keep the last lines `pipe` prints in `tail`.
    fn collect(pipe: impl tokio::io::AsyncRead + Unpin + Send + 'static, tail: Arc<Mutex<Tail>>) {
        tokio::spawn(async move {
            let mut lines = BufReader::new(pipe).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                crate::lock(&tail).push(config::strip_ansi(&line));
            }
        });
    }

    /// Why the core quit, with what it printed last, if it has.
    fn quit(child: &mut Child, name: &str, tail: &Mutex<Tail>) -> Option<String> {
        let status = child.try_wait().ok().flatten()?;
        Some(crate::lock(tail).quit(name, status))
    }

    /// Why the core quit, once it has (up to 3 s, then it is killed).
    async fn wait_quit(child: &mut Child, name: &str, tail: &Mutex<Tail>) -> String {
        if let Ok(Ok(status)) = tokio::time::timeout(Duration::from_secs(3), child.wait()).await {
            // Give the readers a moment for the last lines.
            tokio::time::sleep(Duration::from_millis(100)).await;
            crate::lock(tail).quit(name, status)
        } else {
            let _ = child.kill().await;
            tr!("{name} stopped answering")
        }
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
            split: false,
            note: Some(tr!(
                "AmneziaWG users can't connect from this app on iPhone and iPad yet: import their \
                 config into the AmneziaVPN or AmneziaWG app. sing-box users connect when they use \
                 VLESS, VMess or Trojan."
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
        config: TunnelConfig,
        _exclude: Vec<IpAddr>,
        progress: &(dyn Fn(&str) + Sync),
        on_end: OnEnd,
    ) -> Result<(Running, String), String> {
        let session = label(&config);
        let TunnelConfig::Single(config) = config else {
            return Err(tr!(
                "split routing needs sing-box, which this app doesn't have on iPhone and iPad; \
                 connect through one user instead"
            ));
        };
        let xray = match &config {
            AddUserResponse::Xray(c) => c.clone(),
            AddUserResponse::SingBox(c) => config::xray_from_singbox(c)?,
            AddUserResponse::AmneziaWg(_) => {
                return Err(tr!(
                "AmneziaWG users can't connect from this app on iPhone and iPad yet: import their \
                     config into the AmneziaVPN or AmneziaWG app."
            ))
            }
            AddUserResponse::NaiveProxy(_) => return Err(config::singbox_unsupported_naive()),
        };
        let json = serde_json::to_string(&config::xray_tun(&xray)).map_err(|e| e.to_string())?;
        let tunnel = app.vpn_tunnel();
        let starting = tr!("Starting the VPN…");
        progress(&starting);
        let mut args = start_args(&session);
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
                    return Err(status.error.unwrap_or_else(|| tr!("the VPN did not start")))
                }
                _ => {}
            }
        }
        if !connected {
            let _ = tunnel.stop().await;
            return Err(tr!("the VPN didn't connect in 30 s"));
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
            tr!("xray in the iOS VPN"),
        ))
    }
}

/// The name the system shows for the VPN: with the user's name, when it is one user.
fn label(config: &TunnelConfig) -> String {
    use vpn_api::ClientConfig;
    match config {
        TunnelConfig::Single(c) => format!("matswuuu-vpn · {}", c.name()),
        TunnelConfig::Split(_) => "matswuuu-vpn".into(),
    }
}
