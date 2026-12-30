//! How this copy of the app was installed, and how a downloaded release replaces it there.
//!
//! - Linux AppImage: the new AppImage is moved over the old one (`$APPIMAGE`).
//! - Linux .deb: `apt-get install` (or `dpkg -i`) with administrator rights (pkexec).
//! - macOS: the new `.app` from the release's zip takes the old bundle's place.
//! - Windows installer: the release's setup runs passively over the installed app and starts
//!   it again (`/P /R /UPDATE`).
//! - Windows zip: the new programs take the old ones' places; the running ones are renamed
//!   to `.old` first (Windows lets a running program be renamed, not replaced).
//! - Android: the system installs the new APK once the user confirms.
//!
//! Copies installed some other way (Nix, a build from source) and iOS apps aren't updated:
//! the app only says that there is a new version.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vpn_i18n::tr;

/// What a downloaded update still needs once it is in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Apply {
    /// It is installed: restarting the app (now, or whenever it is next started) runs it.
    Restart,
    /// It is downloaded: installing it takes the user (a password, a confirmation) or the app
    /// being closed.
    Install,
}

/// How this copy was installed.
#[derive(Debug, Clone, PartialEq, Eq)]
// Each platform makes only its own.
#[allow(dead_code)]
pub enum Method {
    AppImage(PathBuf),
    /// The program the package installed.
    Deb(PathBuf),
    /// The `.app` bundle.
    MacApp(PathBuf),
    /// The folder the installer put it in.
    WindowsInstaller(PathBuf),
    /// The folder the zip was unpacked to.
    WindowsPortable(PathBuf),
    Android,
}

/// The programs of the Windows zip, as `release.yml` packs them.
#[cfg(windows)]
const WINDOWS_PROGRAMS: [&str; 3] = [
    "matswuuu-vpn-app.exe",
    "matswuuu-vpn-xray.exe",
    "matswuuu-vpn-sing-box.exe",
];

impl Method {
    /// The release file this copy updates from (`release.yml`'s "Package" steps).
    pub fn asset(&self, tag: &str) -> String {
        let arch = std::env::consts::ARCH;
        match self {
            Self::AppImage(_) => format!("matswuuu-vpn-app-{tag}-{arch}-linux.AppImage"),
            Self::Deb(_) => format!("matswuuu-vpn-app-{tag}-{arch}-linux.deb"),
            Self::MacApp(_) => format!("matswuuu-vpn-app-{tag}-macos-universal.zip"),
            Self::WindowsInstaller(_) => format!("matswuuu-vpn-app-{tag}-x86_64-windows-setup.exe"),
            Self::WindowsPortable(_) => format!("matswuuu-vpn-app-{tag}-x86_64-windows.zip"),
            Self::Android => format!("matswuuu-vpn-app-{tag}-android.apk"),
        }
    }

    pub fn apply(&self) -> Apply {
        match self {
            Self::AppImage(_) | Self::MacApp(_) | Self::WindowsPortable(_) => Apply::Restart,
            Self::Deb(_) | Self::WindowsInstaller(_) | Self::Android => Apply::Install,
        }
    }

    /// A name to keep it by (in `pending.json`).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::AppImage(_) => "appimage",
            Self::Deb(_) => "deb",
            Self::MacApp(_) => "macos",
            Self::WindowsInstaller(_) => "windows-installer",
            Self::WindowsPortable(_) => "windows-zip",
            Self::Android => "android",
        }
    }
}

/// The running program, as it was started (once replaced, Linux says it was deleted).
#[cfg(desktop)]
fn running_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| tr!("finding the app's program: {e}"))?;
    let s = exe.to_string_lossy();
    Ok(s.strip_suffix(" (deleted)")
        .map_or_else(|| exe.clone(), PathBuf::from))
}

/// How this copy was installed, or why it can't update itself.
// korsai-ignore[stringly-error]: the message is only shown, as the update status's `unsupported`; callers branch on `Ok`/`Err` alone
pub fn detect() -> Result<Method, String> {
    if cfg!(debug_assertions) {
        return Err(tr!(
            "this is a development build: it does not update itself"
        ));
    }
    detect_platform()
}

#[cfg(target_os = "linux")]
fn detect_platform() -> Result<Method, String> {
    let exe = running_exe()?;
    if exe.starts_with("/nix/store") {
        return Err(tr!(
            "this copy was installed with Nix: update it through your Nix configuration"
        ));
    }
    let arch = std::env::consts::ARCH;
    if !matches!(arch, "x86_64" | "aarch64") {
        return Err(tr!("there are no builds of this app for {arch}"));
    }
    if let Some(appimage) = std::env::var_os("APPIMAGE")
        .map(PathBuf::from)
        .filter(|p| p.is_file())
    {
        return Ok(Method::AppImage(appimage));
    }
    let owned = std::process::Command::new("dpkg-query")
        .arg("-S")
        .arg(&exe)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if owned {
        return Ok(Method::Deb(exe));
    }
    Err(tr!(
        "this copy is neither the AppImage nor the .deb package: update it the way it was installed"
    ))
}

#[cfg(target_os = "macos")]
fn detect_platform() -> Result<Method, String> {
    let exe = running_exe()?;
    let bundle = exe
        .parent()
        .filter(|d| d.ends_with("Contents/MacOS"))
        .and_then(|d| d.parent()?.parent())
        .filter(|b| b.extension().is_some_and(|e| e == "app"))
        .ok_or_else(|| {
            tr!("this copy does not run from an .app bundle: update it the way it was installed")
        })?;
    if bundle.to_string_lossy().contains("/AppTranslocation/") {
        return Err(tr!(
            "macOS runs this copy from a temporary place: move it to the Applications folder to \
             let it update itself"
        ));
    }
    Ok(Method::MacApp(bundle.to_path_buf()))
}

#[cfg(windows)]
fn detect_platform() -> Result<Method, String> {
    let arch = std::env::consts::ARCH;
    if arch != "x86_64" {
        return Err(tr!("there are no builds of this app for {arch}"));
    }
    let exe = running_exe()?;
    let dir = exe
        .parent()
        .ok_or_else(|| tr!("finding the app's folder"))?
        .to_path_buf();
    // The installer leaves its uninstaller next to the program.
    if dir.join("uninstall.exe").is_file() {
        Ok(Method::WindowsInstaller(dir))
    } else {
        Ok(Method::WindowsPortable(dir))
    }
}

#[cfg(target_os = "android")]
fn detect_platform() -> Result<Method, String> {
    Ok(Method::Android)
}

#[cfg(target_os = "ios")]
fn detect_platform() -> Result<Method, String> {
    Err(tr!(
        "on iPhone and iPad the app does not update itself: install the new version from the \
         release page"
    ))
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    windows,
    target_os = "android",
    target_os = "ios"
)))]
fn detect_platform() -> Result<Method, String> {
    Err(tr!("there are no builds of this app for this system"))
}

/// Put the downloaded `file` in place, for the methods that [`Apply::Restart`]. Blocking.
// korsai-ignore[stringly-error]: its one caller, `Updater::fetch_and_install`, puts the message in the update status and the log; nothing tells failures apart
pub fn install_in_place(method: &Method, file: &Path) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    if let Method::AppImage(path) = method {
        return replace_appimage(path, file);
    }
    #[cfg(target_os = "macos")]
    if let Method::MacApp(bundle) = method {
        return replace_bundle(bundle, file);
    }
    #[cfg(windows)]
    if let Method::WindowsPortable(dir) = method {
        return replace_programs(dir, file);
    }
    let _ = (method, file);
    Err(tr!("this update is installed by its installer"))
}

/// `path` with `suffix` added to its file name.
#[cfg(desktop)]
fn sibling(path: &Path, prefix: &str, suffix: &str) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    path.with_file_name(format!("{prefix}{name}{suffix}"))
}

#[cfg(target_os = "linux")]
fn replace_appimage(path: &Path, file: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    // Copied next to it first: the download may be on another file system, and a rename
    // within one swaps it in at once.
    let new = sibling(path, ".", ".new");
    let fail = |e: std::io::Error| {
        // korsai-ignore[silent-error]: removes the partial copy on the way out; the error that matters, `e`, is returned
        let _ = std::fs::remove_file(&new);
        tr!("replacing {}: {e}", path.display())
    };
    std::fs::copy(file, &new).map_err(fail)?;
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o755)).map_err(fail)?;
    std::fs::rename(&new, path).map_err(fail)
}

#[cfg(target_os = "macos")]
fn replace_bundle(bundle: &Path, zip: &Path) -> Result<(), String> {
    let work = sibling(bundle, ".", ".update");
    let old = sibling(bundle, ".", ".old");
    let _ = std::fs::remove_dir_all(&work);
    let result = (|| {
        std::fs::create_dir_all(&work)
            .map_err(|e| tr!("writing next to {}: {e}", bundle.display()))?;
        run(
            "ditto",
            &[
                "-x".as_ref(),
                "-k".as_ref(),
                zip.as_os_str(),
                work.as_os_str(),
            ],
        )?;
        let new = std::fs::read_dir(&work)
            .map_err(|e| tr!("reading {}: {e}", work.display()))?
            .flatten()
            .map(|e| e.path())
            .find(|p| p.extension().is_some_and(|e| e == "app"))
            .ok_or_else(|| tr!("the release's zip has no .app in it"))?;
        let _ = std::fs::remove_dir_all(&old);
        std::fs::rename(bundle, &old).map_err(|e| tr!("replacing {}: {e}", bundle.display()))?;
        if let Err(e) = std::fs::rename(&new, bundle) {
            let _ = std::fs::rename(&old, bundle);
            return Err(tr!("replacing {}: {e}", bundle.display()));
        }
        let _ = std::fs::remove_dir_all(&old);
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

#[cfg(windows)]
fn replace_programs(dir: &Path, zip: &Path) -> Result<(), String> {
    let work = dir.join(".update");
    let _ = std::fs::remove_dir_all(&work);
    let result = (|| {
        std::fs::create_dir_all(&work).map_err(|e| tr!("writing to {}: {e}", dir.display()))?;
        // tar.exe is part of Windows 10 and 11, and unpacks zips.
        run(
            "tar",
            &[
                "-xf".as_ref(),
                zip.as_os_str(),
                "-C".as_ref(),
                work.as_os_str(),
            ],
        )?;
        if !work.join(WINDOWS_PROGRAMS[0]).is_file() {
            return Err(tr!(
                "the release's zip has no {} in it",
                WINDOWS_PROGRAMS[0]
            ));
        }
        for name in WINDOWS_PROGRAMS {
            let new = work.join(name);
            if !new.is_file() {
                continue;
            }
            let target = dir.join(name);
            let old = sibling(&target, "", ".old");
            let _ = std::fs::remove_file(&old);
            if target.exists() {
                std::fs::rename(&target, &old)
                    .map_err(|e| tr!("replacing {}: {e}", target.display()))?;
            }
            if let Err(e) = std::fs::rename(&new, &target) {
                let _ = std::fs::rename(&old, &target);
                return Err(tr!("replacing {}: {e}", target.display()));
            }
        }
        if let Ok(readme) = std::fs::read(work.join("README.md")) {
            let _ = std::fs::write(dir.join("README.md"), readme);
        }
        Ok(())
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

/// Remove what replacing the programs of the Windows zip left: the old ones, renamed while
/// they ran.
pub fn clean_up(method: &Method) {
    #[cfg(windows)]
    if let Method::WindowsPortable(dir) = method {
        for name in WINDOWS_PROGRAMS {
            let _ = std::fs::remove_file(sibling(&dir.join(name), "", ".old"));
        }
    }
    let _ = method;
}

/// Run `program` and wait for it; its error output if it fails.
#[cfg(any(target_os = "macos", windows))]
fn run(program: &str, args: &[&std::ffi::OsStr]) -> Result<(), String> {
    let out = std::process::Command::new(program)
        .args(args)
        .output()
        .map_err(|e| tr!("running {program}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    Err(tr!("{program} failed: {}", err.trim()))
}

/// Start the app again from `method`'s place, detached from this process (which exits next).
#[cfg(desktop)]
// korsai-ignore[stringly-error]: its one caller, `Updater::finish`, returns the message to the `apply_app_update` command, which shows it; nothing tells failures apart
pub fn relaunch(method: &Method) -> Result<(), String> {
    use std::process::{Command, Stdio};
    let mut command = match method {
        Method::MacApp(bundle) => {
            let mut c = Command::new("open");
            c.arg("-n").arg(bundle);
            c
        }
        Method::AppImage(path) => Command::new(path),
        Method::Deb(exe) => Command::new(exe),
        Method::WindowsInstaller(dir) | Method::WindowsPortable(dir) => {
            Command::new(dir.join("matswuuu-vpn-app.exe"))
        }
        Method::Android => return Ok(()),
    };
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(drop)
        .map_err(|e| tr!("starting the app again: {e}"))
}

/// Linux: install the downloaded .deb with administrator rights; asks for a password.
#[cfg(target_os = "linux")]
// korsai-ignore[stringly-error]: its one caller, `Updater::finish`, returns the message to the `apply_app_update` command, which shows it; nothing tells failures apart
pub async fn install_deb(file: &Path) -> Result<(), String> {
    const SCRIPT: &str = r#"if command -v apt-get >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades "$1"
else
  dpkg -i "$1"
fi"#;
    let out = tokio::process::Command::new("pkexec")
        .args(["sh", "-c", SCRIPT, "sh"])
        .arg(file)
        .output()
        .await
        .map_err(|e| tr!("running pkexec: {e}"))?;
    match out.status.code() {
        Some(0) => Ok(()),
        // pkexec: the user dismissed the password prompt, or wasn't allowed.
        Some(126 | 127) => Err(tr!("installing the update needs administrator rights")),
        _ => {
            let err = String::from_utf8_lossy(&out.stderr);
            let out = String::from_utf8_lossy(&out.stdout);
            let why = if err.trim().is_empty() { out } else { err };
            Err(tr!("installing the .deb failed: {}", why.trim()))
        }
    }
}

/// Windows: start the downloaded installer, which waits for nothing, closes the app if it
/// still runs, installs over it and starts it again.
#[cfg(windows)]
pub fn start_installer(file: &Path) -> Result<(), String> {
    std::process::Command::new(file)
        .args(["/P", "/R", "/UPDATE"])
        .spawn()
        .map(drop)
        .map_err(|e| tr!("starting the installer: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_files() {
        let arch = std::env::consts::ARCH;
        assert_eq!(
            Method::AppImage(PathBuf::new()).asset("v1.2.3"),
            format!("matswuuu-vpn-app-v1.2.3-{arch}-linux.AppImage")
        );
        assert_eq!(
            Method::WindowsInstaller(PathBuf::new()).asset("v1.2.3"),
            "matswuuu-vpn-app-v1.2.3-x86_64-windows-setup.exe"
        );
        assert_eq!(
            Method::MacApp(PathBuf::new()).asset("v1.2.3"),
            "matswuuu-vpn-app-v1.2.3-macos-universal.zip"
        );
        assert_eq!(
            Method::Android.asset("v1.2.3"),
            "matswuuu-vpn-app-v1.2.3-android.apk"
        );
        assert_eq!(Method::Deb(PathBuf::new()).apply(), Apply::Install);
        assert_eq!(
            Method::WindowsPortable(PathBuf::new()).apply(),
            Apply::Restart
        );
    }

    #[test]
    fn development_builds_do_not_update() {
        if cfg!(debug_assertions) {
            assert!(detect().is_err());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn appimage_is_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let app = dir.path().join("app.AppImage");
        let new = dir.path().join("download");
        std::fs::write(&app, "old").unwrap();
        std::fs::write(&new, "new").unwrap();
        install_in_place(&Method::AppImage(app.clone()), &new).unwrap();
        assert_eq!(std::fs::read_to_string(&app).unwrap(), "new");
        let mode = std::fs::metadata(&app).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755);
        assert!(!dir.path().join(".app.AppImage.new").exists());
    }
}
