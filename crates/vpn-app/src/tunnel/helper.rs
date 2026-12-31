//! The privileged half of connecting on desktop: this app's own binary, started as root
//! (Administrator on Windows) with `--tunnel-helper PORT TOKEN`. It connects back to the app
//! on `127.0.0.1:PORT`, says `TOKEN`, takes one [`HelperRequest`], runs the cores and keeps
//! them running until the app says stop or goes away (the connection closes, also when the
//! app is killed).
//!
//! The request is checked here rather than trusted: the helper builds the core configs itself
//! from the user's client config (for split routing, every exit's, and the routing settings;
//! data only, no paths or commands) and only runs the cores bundled next to it (xray,
//! sing-box, and amneziawg, built from `crates/tauri-plugin-vpn-tunnel/amneziawg`).

use std::ffi::OsString;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader, Lines};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::mpsc;
use vpn_api::{AddUserResponse, Protocol};
use vpn_i18n::tr;

use super::config::{self, LocalSocks};
use super::{Tail, TunnelConfig};
use crate::lock;

/// The first argument that makes the binary the helper.
pub const HELPER_ARG: &str = "--tunnel-helper";

/// What the app asks the helper to run.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelperRequest {
    /// The protocol user's client config (or, for split routing, every exit's), server
    /// addresses already resolved.
    pub config: TunnelConfig,
    /// The servers' addresses, kept out of the TUN.
    pub exclude: Vec<IpAddr>,
    /// Debug builds only: cores from the user's `PATH`, for when none are bundled.
    #[serde(default)]
    pub dev_cores: DevCores,
    /// AmneziaWG: datagrams per UDP port, for port hopping; `None` keeps one port.
    #[serde(default)]
    pub awg_hop: Option<u32>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DevCores {
    pub xray: Option<PathBuf>,
    pub sing_box: Option<PathBuf>,
    pub amneziawg: Option<PathBuf>,
}

/// App → helper, one JSON object per line.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum ToHelper {
    Start { request: Box<HelperRequest> },
    Stop,
}

/// Helper → app, one JSON object per line.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum FromHelper {
    Hello {
        token: String,
    },
    Progress {
        step: String,
    },
    /// Connected.
    Ready {
        detail: String,
    },
    /// A warning or error a core printed.
    Log {
        line: String,
    },
    /// Starting failed, or a core quit.
    Failed {
        message: String,
    },
    /// Stopped as asked.
    Stopped,
}

/// Name of the TUN (Linux, Windows).
const TUN_NAME: &str = "matswuuu-vpn";

/// The bundled AmneziaWG program (`matswuuu-vpn-amneziawg`).
const AWG_CORE: &str = "amneziawg";
/// What it prints once the server has answered the handshake.
const AWG_HANDSHAKE: &str = "handshake";
/// How long the AmneziaWG server has to answer the handshake.
const AWG_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Where tools of the system live: never the user's `PATH`, which root shouldn't trust.
#[cfg(unix)]
const SYSTEM_DIRS: &[&str] = &[
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
    "/opt/homebrew/bin",
    "/run/current-system/sw/bin",
];

/// `name` in a system directory.
#[cfg(unix)]
pub fn find_system(name: &str) -> Option<PathBuf> {
    SYSTEM_DIRS
        .iter()
        .map(|d| Path::new(d).join(name))
        .find(|p| p.is_file())
}

/// Run the helper; returns the exit code.
pub fn main(args: &[String]) -> i32 {
    let (Some(port), Some(token)) = (
        args.first().and_then(|p| p.parse::<u16>().ok()),
        args.get(1),
    ) else {
        eprintln!("usage: {HELPER_ARG} PORT TOKEN [LOCALE]");
        return 2;
    };
    // The app's language, so what the helper says is shown in it.
    if let Some(tag) = args.get(2) {
        vpn_i18n::set_locale(vpn_i18n::Locale::from_tag(tag).unwrap_or_default());
    }
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    match runtime.block_on(serve(port, token.clone())) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

struct Out(OwnedWriteHalf);

impl Out {
    async fn send(&mut self, msg: &FromHelper) -> Result<(), String> {
        write_msg(&mut self.0, msg).await
    }
}

/// Send `msg` on a line-per-message stream.
// korsai-ignore[stringly-error]: callers end the exchange on any failure (the other side is gone) and show or forward the text; none tells failures apart
pub async fn write_msg<T: Serialize, W: AsyncWrite + Unpin>(
    write: &mut W,
    msg: &T,
) -> Result<(), String> {
    let mut line = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
    line.push(b'\n');
    write.write_all(&line).await.map_err(|e| e.to_string())?;
    write.flush().await.map_err(|e| e.to_string())
}

/// The next message of a line-per-message stream; `None` at its end.
// korsai-ignore[stringly-error]: callers end the exchange on any failure (the other side is gone or garbled) and show or forward the text; none tells failures apart
pub async fn read_msg<T: for<'de> Deserialize<'de>, R: AsyncRead + Unpin>(
    lines: &mut Lines<BufReader<R>>,
) -> Result<Option<T>, String> {
    match lines.next_line().await.map_err(|e| e.to_string())? {
        None => Ok(None),
        Some(line) => serde_json::from_str(&line)
            .map(Some)
            .map_err(|e| tr!("bad message: {e}")),
    }
}

async fn serve(port: u16, token: String) -> Result<(), String> {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| tr!("could not reach the app: {e}"))?;
    let (read, write) = stream.into_split();
    let mut lines: Lines<BufReader<OwnedReadHalf>> = BufReader::new(read).lines();
    let mut out = Out(write);
    out.send(&FromHelper::Hello { token }).await?;
    let Some(ToHelper::Start { request }) = read_msg(&mut lines).await? else {
        return Ok(());
    };
    let (log_tx, mut log_rx) = mpsc::unbounded_channel();
    let mut cores = match Cores::start(*request, &mut out, log_tx).await {
        Ok(cores) => cores,
        Err(message) => return out.send(&FromHelper::Failed { message }).await,
    };
    out.send(&FromHelper::Ready {
        detail: cores.detail.clone(),
    })
    .await?;
    let quit = loop {
        tokio::select! {
            msg = read_msg::<ToHelper, _>(&mut lines) => match msg {
                Ok(Some(ToHelper::Start { .. })) => {}
                // Stop, the app went away, or garbage: stop.
                _ => break None,
            },
            why = cores.exited() => break Some(why),
            Some(line) = log_rx.recv() => {
                // korsai-ignore[silent-error]: the helper reports to the app over its one connection; when a send fails the app is gone and there is no one left to tell (here, and for the last message below, sent as the helper exits)
                let _ = out.send(&FromHelper::Log { line }).await;
            }
        }
    };
    cores.stop().await;
    let _ = match quit {
        Some(message) => out.send(&FromHelper::Failed { message }).await,
        None => out.send(&FromHelper::Stopped).await,
    };
    Ok(())
}

/// Strings of the request are written into config files: no line breaks or other control
/// characters, which could add lines to a WireGuard config.
fn check_strings(v: &Value) -> Result<(), String> {
    match v {
        Value::String(s) if s.chars().any(char::is_control) => {
            Err(tr!("the config has a control character in {s:?}"))
        }
        Value::Array(a) => a.iter().try_for_each(check_strings),
        Value::Object(o) => o.values().try_for_each(check_strings),
        _ => Ok(()),
    }
}

/// A directory only root (the helper) can use, removed when dropped.
struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> Result<Self, String> {
        let path = std::env::temp_dir().join(format!("matswuuu-vpn-{}", config::random_hex()));
        #[allow(unused_mut)]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        // Fails if anything is there already, symlinks included.
        builder
            .create(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self(path))
    }
}

/// Write a new file `name` in `dir`, readable only by its owner, on a blocking thread.
async fn write_private(dir: &Path, name: &str, contents: Vec<u8>) -> Result<PathBuf, String> {
    let path = dir.join(name);
    let target = path.clone();
    tokio::task::spawn_blocking(move || {
        crate::store::create_private(&target)
            .and_then(|mut file| std::io::Write::write_all(&mut file, &contents))
    })
    .await
    .map_err(|e| e.to_string())?
    .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path)
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A running core and the last lines it printed.
struct Proc {
    name: &'static str,
    child: Child,
    tail: Arc<Mutex<Tail>>,
    /// Its stdin, when it reads one: kept open while it runs (it quits when it closes).
    stdin: Option<ChildStdin>,
    /// Whether it has printed the line [`spawn`] was told to watch for.
    said: Arc<AtomicBool>,
}

impl Proc {
    /// Why it quit, if it has.
    fn quit(&mut self) -> Option<String> {
        match self.child.try_wait() {
            Ok(Some(status)) => Some(lock(&self.tail).quit(self.name, status)),
            Ok(None) => None,
            Err(e) => Some(format!("{}: {e}", self.name)),
        }
    }

    /// Ask it to quit (it then removes its routes), and kill it if it doesn't.
    async fn stop(&mut self) {
        super::terminate(&mut self.child, Duration::from_secs(5)).await;
    }
}

fn is_warning(line: &str) -> bool {
    let l = line.to_ascii_lowercase();
    ["warn", "error", "fatal", "panic"]
        .iter()
        .any(|w| l.contains(w))
}

/// Start core `name`. `stdin`: give it a stdin (in [`Proc::stdin`]); `watch`: a line to note
/// (in [`Proc::said`]) once it prints it.
fn spawn(
    name: &'static str,
    program: &Path,
    args: &[OsString],
    dir: &Path,
    log: &mpsc::UnboundedSender<String>,
    stdin: bool,
    watch: Option<&'static str>,
) -> Result<Proc, String> {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .current_dir(dir)
        .stdin(if stdin { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(windows_flags::CREATE_NO_WINDOW);
    let mut child = cmd
        .spawn()
        .map_err(|e| tr!("could not start {name} ({}): {e}", program.display()))?;
    let tail = Arc::new(Mutex::new(Tail::new(20)));
    let said = Arc::new(AtomicBool::new(false));
    let pipes: [Option<Box<dyn AsyncRead + Unpin + Send>>; 2] = [
        child.stdout.take().map(|s| Box::new(s) as _),
        child.stderr.take().map(|s| Box::new(s) as _),
    ];
    for pipe in pipes.into_iter().flatten() {
        let tail = tail.clone();
        let said = said.clone();
        let log = log.clone();
        tokio::spawn(async move {
            let mut lines = BufReader::new(pipe).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let line = config::strip_ansi(&line);
                if watch == Some(line.trim()) {
                    said.store(true, Ordering::SeqCst);
                }
                if is_warning(&line) {
                    let _ = log.send(format!("{name}: {line}"));
                }
                lock(&tail).push(line);
            }
        });
    }
    Ok(Proc {
        name,
        stdin: child.stdin.take(),
        child,
        tail,
        said,
    })
}

#[cfg(windows)]
mod windows_flags {
    pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
}

/// A core bundled next to this binary (Tauri puts sidecars there); in debug builds, else the
/// one from the app's `PATH`.
async fn core(name: &str, dev: Option<&PathBuf>) -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let bundled = exe.with_file_name(format!(
        "matswuuu-vpn-{name}{}",
        std::env::consts::EXE_SUFFIX
    ));
    // Debug builds bundle empty placeholders when the cores weren't fetched.
    let metadata = tokio::fs::metadata(&bundled).await;
    if metadata.is_ok_and(|m| m.is_file() && m.len() > 0) {
        return Ok(bundled);
    }
    if cfg!(debug_assertions) {
        if let Some(path) = dev {
            return Ok(path.clone());
        }
    }
    Err(tr!(
        "{name} is not bundled with this build of the app (scripts/fetch-cores.sh fetches it){}",
        if cfg!(debug_assertions) {
            tr!(", and there is no {name} in PATH")
        } else {
            String::new()
        }
    ))
}

/// What the helper runs for one connection.
struct Cores {
    /// Stopped in reverse order.
    procs: Vec<Proc>,
    detail: String,
    /// Configs; removed last, after the cores are stopped.
    dir: PrivateDir,
}

impl Cores {
    async fn start(
        request: HelperRequest,
        out: &mut Out,
        log: mpsc::UnboundedSender<String>,
    ) -> Result<Self, String> {
        check_strings(&serde_json::to_value(&request.config).map_err(|e| e.to_string())?)?;
        let mut cores = Self {
            procs: Vec::new(),
            detail: String::new(),
            dir: PrivateDir::new()?,
        };
        let dir = cores.dir.0.clone();
        match cores.run(&request, &dir, out, &log).await {
            Ok(()) => Ok(cores),
            Err(e) => {
                cores.stop().await;
                Err(e)
            }
        }
    }

    // korsai-ignore[blocking-in-async]: the blocking call is `free_port` binding 127.0.0.1:0, a local syscall that returns at once
    async fn run(
        &mut self,
        request: &HelperRequest,
        dir: &Path,
        out: &mut Out,
        log: &mpsc::UnboundedSender<String>,
    ) -> Result<(), String> {
        let interface = (!cfg!(target_os = "macos")).then_some(TUN_NAME);
        let resolvers = config::system_resolvers();
        let config = match &request.config {
            TunnelConfig::Single(c) => c,
            TunnelConfig::Split(split) => {
                self.detail = tr!(
                    "sing-box TUN, split routing through {n} exits",
                    n = split.exits.len()
                );
                let tun = super::split::singbox_split_tun(
                    split,
                    &request.exclude,
                    &resolvers,
                    interface,
                )?;
                return self.singbox(&tun, request, dir, out, log).await;
            }
        };
        let singbox_config = match config {
            AddUserResponse::Xray(c) => {
                let name = Protocol::Xray.name();
                let xray = core(name, request.dev_cores.xray.as_ref()).await?;
                let socks = LocalSocks::new(super::free_port()?);
                let path = write_private(
                    dir,
                    "xray.json",
                    json_bytes(&config::xray_socks(c, &socks))?,
                )
                .await?;
                // korsai-ignore[silent-error]: a progress note to the app; if it cannot be sent the app has gone away, and the `Ready` or `Failed` that `serve` must send next fails too and ends the helper
                let _ = out
                    .send(&FromHelper::Progress {
                        step: tr!("Starting xray…"),
                    })
                    .await;
                let args = ["run".into(), "-c".into(), path.into_os_string()];
                self.procs
                    .push(spawn(name, &xray, &args, dir, log, false, None)?);
                let quit = || self.procs.last_mut().and_then(Proc::quit);
                super::wait_for_port(&tr!("the core"), socks.port, quit).await?;
                self.detail = tr!("sing-box TUN → xray");
                config::singbox_tun(
                    config::socks_outbound(&socks),
                    &request.exclude,
                    &resolvers,
                    interface,
                )
            }
            AddUserResponse::SingBox(c) => {
                self.detail = tr!("sing-box TUN");
                config::singbox_tun(
                    config::singbox_outbound(c),
                    &request.exclude,
                    &resolvers,
                    interface,
                )
            }
            AddUserResponse::AmneziaWg(c) => {
                let socks = LocalSocks::new(super::free_port()?);
                self.awg_up(c, &socks, request, dir, out, log).await?;
                self.detail = tr!("sing-box TUN → AmneziaWG");
                let mut tun = config::singbox_tun(
                    config::socks_outbound(&socks),
                    &request.exclude,
                    &resolvers,
                    interface,
                );
                config::awg_split(&mut tun, c)?;
                config::awg_ipv4_only(&mut tun, c)?;
                tun
            }
            AddUserResponse::NaiveProxy(_) => {
                return Err(config::singbox_unsupported_naive());
            }
        };
        self.singbox(&singbox_config, request, dir, out, log).await
    }

    /// sing-box with `singbox_config`, owning the TUN.
    async fn singbox(
        &mut self,
        singbox_config: &Value,
        request: &HelperRequest,
        dir: &Path,
        out: &mut Out,
        log: &mpsc::UnboundedSender<String>,
    ) -> Result<(), String> {
        let name = Protocol::SingBox.name();
        let singbox = core(name, request.dev_cores.sing_box.as_ref()).await?;
        let path = write_private(dir, "sing-box.json", json_bytes(singbox_config)?).await?;
        // korsai-ignore[silent-error]: a progress note to the app; if it cannot be sent the app has gone away, and the `Ready` or `Failed` that `serve` must send next fails too and ends the helper
        let _ = out
            .send(&FromHelper::Progress {
                step: tr!("Starting the TUN (sing-box)…"),
            })
            .await;
        let args = ["run".into(), "-c".into(), path.into_os_string()];
        self.procs
            .push(spawn(name, &singbox, &args, dir, log, false, None)?);
        // sing-box prints nothing when it's fine: give it time to fail.
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if let Some(why) = self.procs.last_mut().and_then(Proc::quit) {
                return Err(why);
            }
        }
        Ok(())
    }

    /// The bundled AmneziaWG program, serving the tunnel as `socks` once the server has
    /// answered its handshake. Its settings go through stdin, never a file or the command
    /// line.
    async fn awg_up(
        &mut self,
        c: &vpn_api::amneziawg::AmneziaWgClientConfig,
        socks: &LocalSocks,
        request: &HelperRequest,
        dir: &Path,
        out: &mut Out,
        log: &mpsc::UnboundedSender<String>,
    ) -> Result<(), String> {
        let program = core(AWG_CORE, request.dev_cores.amneziawg.as_ref()).await?;
        let settings = format!(
            "{}\n{}\n",
            config::awg_local(c, socks, request.awg_hop)?,
            config::awg_uapi(c)?
        );
        // korsai-ignore[silent-error]: a progress note to the app; if it cannot be sent the app has gone away, and the `Ready` or `Failed` that `serve` must send next fails too and ends the helper
        let _ = out
            .send(&FromHelper::Progress {
                step: tr!("Starting AmneziaWG…"),
            })
            .await;
        let mut proc = spawn(AWG_CORE, &program, &[], dir, log, true, Some(AWG_HANDSHAKE))?;
        let stdin = proc
            .stdin
            .as_mut()
            .ok_or_else(|| tr!("no stdin for AmneziaWG"))?;
        let written = async {
            stdin.write_all(settings.as_bytes()).await?;
            stdin.flush().await
        }
        .await;
        let said = proc.said.clone();
        self.procs.push(proc);
        let mut quit = || self.procs.last_mut().and_then(Proc::quit);
        if let Err(e) = written {
            let why = quit().unwrap_or_default();
            return Err(tr!("could not configure AmneziaWG ({e}): {why}"));
        }
        super::wait_for_port("AmneziaWG", socks.port, &mut quit).await?;

        let _ = out
            .send(&FromHelper::Progress {
                step: tr!("Waiting for the server to answer…"),
            })
            .await;
        let deadline = tokio::time::Instant::now() + AWG_HANDSHAKE_TIMEOUT;
        loop {
            if let Some(why) = quit() {
                return Err(why);
            }
            if said.load(Ordering::SeqCst) {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(tr!(
                    "the server didn't answer the AmneziaWG handshake in {} s (is it reachable, and \
                     are the keys and obfuscation parameters still the server's?)",
                    AWG_HANDSHAKE_TIMEOUT.as_secs()
                ));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// Why a core quit, once one has.
    async fn exited(&mut self) -> String {
        loop {
            if let Some(why) = self.procs.iter_mut().find_map(Proc::quit) {
                return why;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn stop(&mut self) {
        while let Some(mut p) = self.procs.pop() {
            p.stop().await;
        }
    }
}

fn json_bytes(v: &Value) -> Result<Vec<u8>, String> {
    serde_json::to_vec_pretty(v).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_characters_are_refused() {
        assert!(check_strings(&serde_json::json!({ "a": ["ok", { "b": "fine" }] })).is_ok());
        assert!(check_strings(&serde_json::json!({ "a": ["x\nPostUp = rm -rf /"] })).is_err());
    }

    #[test]
    fn messages_are_tagged() {
        let msg = serde_json::to_string(&FromHelper::Ready { detail: "d".into() }).unwrap();
        assert_eq!(msg, r#"{"type":"ready","detail":"d"}"#);
        let stop: ToHelper = serde_json::from_str(r#"{"type":"stop"}"#).unwrap();
        assert!(matches!(stop, ToHelper::Stop));
    }

    /// The helper's side of a connection, with the test as the app: it starts xray (from
    /// `PATH`), then sing-box, which can't make a TUN without root and so must be reported,
    /// with xray taken down again. Run with `cargo test -p vpn-app -- --ignored`.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "needs xray and sing-box in PATH, and must not run as root"]
    async fn helper_reports_a_core_failing() {
        use tokio::net::TcpListener;

        use super::super::desktop::which;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let helper = tokio::spawn(serve(port, "secret".into()));
        let (stream, _) = listener.accept().await.unwrap();
        let (read, mut write) = stream.into_split();
        let mut lines = BufReader::new(read).lines();
        let hello: FromHelper = read_msg(&mut lines).await.unwrap().unwrap();
        assert!(matches!(hello, FromHelper::Hello { token } if token == "secret"));

        let request = HelperRequest {
            config: TunnelConfig::Single(AddUserResponse::Xray(config::tests::xray_user())),
            exclude: vec!["203.0.113.10".parse().unwrap()],
            dev_cores: DevCores {
                xray: which("xray"),
                sing_box: which("sing-box"),
                amneziawg: None,
            },
            awg_hop: None,
        };
        let start = ToHelper::Start {
            request: Box::new(request),
        };
        write_msg(&mut write, &start).await.unwrap();

        let mut steps = Vec::new();
        let failure = loop {
            match read_msg::<FromHelper, _>(&mut lines).await.unwrap() {
                Some(FromHelper::Progress { step }) => steps.push(step),
                Some(FromHelper::Failed { message }) => break message,
                other => panic!("unexpected {other:?}"),
            }
        };
        assert_eq!(steps, ["Starting xray…", "Starting the TUN (sing-box)…"]);
        assert!(failure.starts_with("sing-box quit"), "{failure}");
        helper.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn private_dir_is_removed() {
        let dir = PrivateDir::new().unwrap();
        let path = write_private(&dir.0, "a.json", b"{}".to_vec())
            .await
            .unwrap();
        assert!(path.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(
                dir.0.metadata().unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        let root = dir.0.clone();
        drop(dir);
        assert!(!root.exists());
    }
}
