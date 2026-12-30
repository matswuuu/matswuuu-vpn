//! Connecting on desktop: start the [`helper`](super::helper) with administrator rights, hand
//! it the request over a loopback connection, and watch it.

use std::future::Future;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::time::Duration;

use tauri::AppHandle;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::tcp::OwnedWriteHalf;
use tokio::net::TcpListener;
use vpn_i18n::tr;

use super::config::random_hex;
use super::helper::{
    read_msg, write_msg, DevCores, FromHelper, HelperRequest, ToHelper, HELPER_ARG,
};
use super::{OnEnd, Tail, TunnelConfig, TunnelSupport, Watch};

/// How long the user has to answer the password prompt.
const PERMISSION_TIMEOUT: Duration = Duration::from_secs(300);
/// How long the helper may take to connect once it runs.
const START_TIMEOUT: Duration = Duration::from_secs(60);

/// Every backend: their cores are bundled with the app.
pub fn support() -> TunnelSupport {
    TunnelSupport {
        xray: true,
        sing_box: true,
        amneziawg: true,
        split: true,
        note: None,
    }
}

/// A connection the helper keeps up.
pub struct Running(Watch);

impl Running {
    /// The app's traffic goes through the TUN like the rest.
    pub fn probe(&self) -> super::check::Probe {
        super::check::Probe::Direct
    }

    pub async fn stop(self) {
        self.0.stop(Duration::from_secs(20)).await;
    }
}

/// Resolves when the process that elevates the helper (pkexec, osascript; on Windows the
/// helper itself) exits: `Err` when it failed or the user said no.
type Launch = Pin<Box<dyn Future<Output = Result<(), String>> + Send>>;

// korsai-ignore[stringly-error]: the message ends up as the connection's error (the helper's `Failed`, or what `Tunnel::connect` returns), shown to the user as is; nothing tells failures apart
pub async fn start(
    app: &AppHandle,
    config: TunnelConfig,
    exclude: Vec<IpAddr>,
    progress: &(dyn Fn(&str) + Sync),
    on_end: OnEnd,
) -> Result<(Running, String), String> {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e| tr!("could not open a local port: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let token = random_hex();

    let waiting = tr!("Waiting for permission to change the network settings…");
    progress(&waiting);
    let args = [
        HELPER_ARG.into(),
        port.to_string(),
        token.clone(),
        vpn_i18n::current().tag().into(),
    ];
    // Off the async threads: finding the programs looks at files.
    let (launched, dev_cores) = tokio::task::spawn_blocking(move || (launch(&args), dev_cores()))
        .await
        .map_err(|e| e.to_string())?;
    let mut launch = launched?;
    let stream = tokio::select! {
        accepted = listener.accept() => accepted.map_err(|e| e.to_string())?.0,
        launched = &mut launch => return Err(match launched {
            Ok(()) => tr!("the helper quit before it started"),
            Err(e) => e,
        }),
        () = tokio::time::sleep(PERMISSION_TIMEOUT) => {
            return Err(tr!("no permission to change the network settings was given in time"))
        }
    };
    drop(listener);

    let (read, mut write) = stream.into_split();
    let mut lines = BufReader::new(read).lines();
    let mut logs = Tail::new(10);
    let started = tokio::time::timeout(START_TIMEOUT, async {
        match read_msg::<FromHelper, _>(&mut lines).await? {
            Some(FromHelper::Hello { token: t }) if t == token => {}
            _ => return Err(tr!("something else answered in place of the helper")),
        }
        let request = HelperRequest {
            config,
            exclude,
            dev_cores,
            awg_hop: super::awg_hop_packets(app),
        };
        send(
            &mut write,
            &ToHelper::Start {
                request: Box::new(request),
            },
        )
        .await?;
        loop {
            match read_msg::<FromHelper, _>(&mut lines).await? {
                Some(FromHelper::Progress { step }) => progress(&step),
                Some(FromHelper::Log { line }) => logs.push(line),
                Some(FromHelper::Ready { detail }) => return Ok(detail),
                Some(FromHelper::Failed { message }) => return Err(message),
                Some(FromHelper::Hello { .. } | FromHelper::Stopped) => {}
                None => return Err(with_logs(&tr!("the helper quit"), &logs)),
            }
        }
    })
    .await
    .unwrap_or_else(|_| Err(tr!("the helper didn't connect in time")));
    let detail = match started {
        Ok(detail) => detail,
        Err(e) => {
            let _ = send(&mut write, &ToHelper::Stop).await;
            return Err(e);
        }
    };

    let watch = Watch::spawn(|mut stopped| async move {
        let ended = loop {
            tokio::select! {
                _ = &mut stopped => break None,
                msg = read_msg::<FromHelper, _>(&mut lines) => match msg {
                    Ok(Some(FromHelper::Log { line })) => logs.push(line),
                    Ok(Some(FromHelper::Failed { message })) => break Some(message),
                    Ok(Some(_)) => {}
                    Ok(None) | Err(_) => break Some(with_logs(&tr!("the helper quit"), &logs)),
                },
            }
        };
        if let Some(why) = ended {
            on_end(Some(why));
        } else {
            // Stopping: wait for the helper to take everything down.
            // korsai-ignore[silent-error]: if `Stop` can't be sent or the helper doesn't confirm in time, its connection still closes with this task, and the helper stops its cores when it does; the elevating process is only reaped
            let _ = send(&mut write, &ToHelper::Stop).await;
            let _ = tokio::time::timeout(Duration::from_secs(15), async {
                while let Ok(Some(msg)) = read_msg::<FromHelper, _>(&mut lines).await {
                    if matches!(msg, FromHelper::Stopped | FromHelper::Failed { .. }) {
                        break;
                    }
                }
            })
            .await;
        }
        // Reap the elevating process.
        let _ = tokio::time::timeout(Duration::from_secs(5), launch).await;
    });
    Ok((Running(watch), detail))
}

fn with_logs(what: &str, logs: &Tail) -> String {
    if logs.is_empty() {
        what.into()
    } else {
        tr!("{what}:\n{}", logs.text())
    }
}

async fn send(write: &mut OwnedWriteHalf, msg: &ToHelper) -> Result<(), String> {
    write_msg(write, msg)
        .await
        .map_err(|e| tr!("lost the helper: {e}"))
}

/// Debug builds: cores in `PATH`, used when none are bundled.
fn dev_cores() -> DevCores {
    if !cfg!(debug_assertions) {
        return DevCores::default();
    }
    DevCores {
        xray: which("xray"),
        sing_box: which("sing-box"),
        // Built by scripts/fetch-cores.sh, or `go build` in crates/tauri-plugin-vpn-tunnel/amneziawg.
        amneziawg: which("matswuuu-vpn-amneziawg"),
    }
}

/// `name` in `PATH`.
pub(super) fn which(name: &str) -> Option<PathBuf> {
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join(&file))
        .find(|p| p.is_file())
}

/// The program to run as the helper: this binary (on Linux, the AppImage it came from: root
/// can't look into the user's AppImage mount).
fn helper_program() -> Result<PathBuf, String> {
    #[cfg(target_os = "linux")]
    if let Some(appimage) = std::env::var_os("APPIMAGE").map(PathBuf::from) {
        if appimage.is_file() {
            return Ok(appimage);
        }
    }
    std::env::current_exe().map_err(|e| tr!("can't find the app's own binary: {e}"))
}

#[cfg(unix)]
fn is_root() -> bool {
    // SAFETY: no arguments, can't fail.
    unsafe { libc::geteuid() == 0 }
}

/// Start the helper with administrator rights.
#[cfg(unix)]
fn launch(args: &[String]) -> Result<Launch, String> {
    use std::process::Stdio;
    use tokio::process::Command;

    let program = helper_program()?;
    let mut cmd;
    #[allow(unused_mut)]
    let mut asked = false;
    if is_root() {
        cmd = Command::new(&program);
        cmd.args(args);
    } else if cfg!(target_os = "macos") {
        let line = std::iter::once(program.to_string_lossy().into_owned())
            .chain(args.iter().cloned())
            .map(|a| sh_quote(&a))
            .collect::<Vec<_>>()
            .join(" ");
        let script = format!(
            "do shell script {} with prompt {} with administrator privileges",
            applescript_quote(&line),
            applescript_quote(&tr!("matswuuu-vpn wants to connect the VPN."))
        );
        cmd = Command::new("/usr/bin/osascript");
        cmd.arg("-e").arg(script);
        asked = true;
    } else {
        let pkexec = which("pkexec")
            .or_else(|| super::helper::find_system("pkexec"))
            .ok_or_else(|| {
                tr!("connecting needs pkexec (polkit) to ask for the administrator password")
            })?;
        cmd = Command::new(pkexec);
        cmd.arg(&program).args(args);
        asked = true;
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let child = cmd
        .spawn()
        .map_err(|e| tr!("could not start the helper: {e}"))?;
    Ok(Box::pin(async move {
        let out = child.wait_with_output().await.map_err(|e| e.to_string())?;
        if out.status.success() {
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        // pkexec: 126 dismissed, 127 not authorized; osascript: -128 canceled.
        let refused = matches!(out.status.code(), Some(126 | 127)) || stderr.contains("-128");
        Err(if asked && refused {
            tr!("permission to change the network settings was not given")
        } else if stderr.is_empty() {
            tr!("the helper failed ({})", out.status)
        } else {
            tr!("the helper failed: {stderr}")
        })
    }))
}

/// `'s'` for sh, with `'` escaped.
#[cfg(unix)]
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// `"s"` for AppleScript.
#[cfg(unix)]
fn applescript_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', r"\\").replace('"', "\\\""))
}

/// Start the helper elevated through UAC; resolves when it exits.
#[cfg(windows)]
fn launch(args: &[String]) -> Result<Launch, String> {
    let program = helper_program()?;
    let params = args.join(" ");
    Ok(Box::pin(async move {
        tokio::task::spawn_blocking(move || runas(&program, &params))
            .await
            .map_err(|e| e.to_string())?
    }))
}

#[cfg(windows)]
fn runas(program: &std::path::Path, params: &str) -> Result<(), String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows_sys::Win32::System::Threading::{WaitForSingleObject, INFINITE};
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NO_CONSOLE, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain([0]).collect::<Vec<u16>>();
    let verb = wide("runas".as_ref());
    let file = wide(program.as_os_str());
    let params = wide(params.as_ref());
    // SAFETY: a plain C struct; all-zero is its documented "unset" state.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NO_CONSOLE;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.nShow = SW_HIDE;
    // SAFETY: `info` and the strings it points to outlive the call.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // SAFETY: no arguments.
        let error = unsafe { GetLastError() };
        return Err(if error == ERROR_CANCELLED {
            tr!("permission to change the network settings was not given")
        } else {
            tr!("could not start the helper (Windows error {error})")
        });
    }
    if !info.hProcess.is_null() {
        // SAFETY: a process handle ShellExecuteExW gave us; closed once.
        unsafe {
            WaitForSingleObject(info.hProcess, INFINITE);
            CloseHandle(info.hProcess);
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(sh_quote("/Apps/my app's/x"), r"'/Apps/my app'\''s/x'");
        assert_eq!(applescript_quote(r#"a "b" \c"#), r#""a \"b\" \\c""#);
    }
}
