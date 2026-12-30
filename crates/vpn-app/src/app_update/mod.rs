//! Updating this app itself to the newest stable release of the project on GitHub (see
//! `.github/workflows/release.yml` for the files each release has).
//!
//! Checking asks the GitHub API for the newest release. Downloading fetches this platform's
//! file of it, checks it against the release's `SHA256SUMS.txt`, and then, depending on how
//! this copy was installed ([`install`]), either puts it in place right away (the new version
//! runs from the next start; the UI offers to restart now) or keeps it until the user installs
//! it (a password, a confirmation, or on Windows the next start). The UI decides when: with
//! automatic updates on (its setting) it downloads whatever a check finds.

mod download;
mod install;

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager};
use vpn_i18n::tr;
use vpn_server::api::version_newer;
use vpn_server::cores::{Core, CoreVersion};
use vpn_server::release::{download_url, is_valid_tag, REPO};
use vpn_server::util::now;

pub use install::Apply;
use install::Method;

use crate::lock;

/// Event with every change of the [`AppUpdateStatus`].
pub const APP_UPDATE_EVENT: &str = "app_update";

const OWN_VERSION: &str = env!("CARGO_PKG_VERSION");

/// What a downloaded update that waits to be installed is, kept across starts.
const PENDING: &str = "pending.json";

/// What the updater is doing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Phase {
    Idle,
    Checking,
    Downloading {
        tag: String,
        received: u64,
        /// The file's size, when the server says it.
        total: Option<u64>,
    },
    Installing {
        tag: String,
    },
    /// `tag` is installed or downloaded; `apply` says what it still needs.
    Ready {
        tag: String,
        apply: Apply,
    },
}

/// This app's version and what is known about newer ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateStatus {
    /// The version that runs, like `0.1.0`.
    pub version: String,
    /// The newest stable release, like `v0.2.0`, as of the last check.
    pub latest: Option<String>,
    /// `latest` is newer than what runs.
    pub available: bool,
    /// Unix time of the last check that worked.
    pub checked: Option<u64>,
    pub phase: Phase,
    /// Why the last check, download or install failed.
    pub error: Option<String>,
    /// Why this copy can't update itself (it can still tell about new versions).
    pub unsupported: Option<String>,
    /// Where new versions are, for those who update by hand.
    pub releases_url: String,
    /// The cores ("protocols") this app connects with: their versions and the newest ones out.
    pub cores: Vec<CoreVersion>,
    /// Why the last look for new core versions failed (in part).
    pub cores_error: Option<String>,
}

#[derive(Debug, Clone)]
struct Release {
    tag: String,
    assets: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Pending {
    tag: String,
    file: String,
    kind: String,
}

struct Inner {
    latest: Option<Release>,
    checked: Option<u64>,
    phase: Phase,
    error: Option<String>,
    /// The newest version of each of the app's cores found, by name.
    core_latest: std::collections::BTreeMap<&'static str, String>,
    cores_error: Option<String>,
}

/// The app's updater (managed state).
pub struct Updater {
    /// Where downloads go: `<data dir>/update`.
    dir: PathBuf,
    method: Result<Method, String>,
    inner: Mutex<Inner>,
    /// Held by a check, download or install: one at a time.
    busy: tokio::sync::Mutex<()>,
}

/// The update `json` (a [`PENDING`] file) says is waiting, if it is newer than this version;
/// whether its file is there is up to the caller.
fn parse_pending(json: &[u8]) -> Option<Pending> {
    let pending: Pending = serde_json::from_slice(json).ok()?;
    let fresh = is_valid_tag(&pending.tag)
        && version_newer(&pending.tag, OWN_VERSION)
        && !pending.file.contains(['/', '\\']);
    fresh.then_some(pending)
}

fn read_pending(dir: &Path) -> Option<Pending> {
    let pending = parse_pending(&std::fs::read(dir.join(PENDING)).ok()?)?;
    dir.join(&pending.file).is_file().then_some(pending)
}

/// [`read_pending`] for async code.
async fn read_pending_async(dir: &Path) -> Option<Pending> {
    let pending = parse_pending(&tokio::fs::read(dir.join(PENDING)).await.ok()?)?;
    let file = tokio::fs::metadata(dir.join(&pending.file)).await;
    file.is_ok_and(|m| m.is_file()).then_some(pending)
}

/// Remove every download in `dir` but `keep`.
fn clear_downloads(dir: &Path, keep: Option<&str>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if keep.is_some_and(|k| name == k || name == PENDING) {
            continue;
        }
        let path = entry.path();
        // korsai-ignore[silent-error]: removing old downloads is cleanup; what is left is tried again on the next start (`Updater::new`) or download
        let _ = if path.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };
    }
}

impl Updater {
    /// The updater of the app whose data is in `data_dir`. A download that waits to be
    /// installed is ready again; anything else left from earlier versions is removed.
    pub fn new(data_dir: &Path) -> Self {
        let dir = data_dir.join("update");
        let method = install::detect();
        if let Ok(m) = &method {
            install::clean_up(m);
        }
        let pending = read_pending(&dir).filter(|p| {
            method
                .as_ref()
                .is_ok_and(|m| m.kind() == p.kind && m.apply() == Apply::Install)
        });
        clear_downloads(&dir, pending.as_ref().map(|p| p.file.as_str()));
        if pending.is_none() {
            // korsai-ignore[silent-error]: tidies the folder away only when it is empty; it may be missing or still hold a download that could not be removed
            let _ = std::fs::remove_dir(&dir);
        }
        Self {
            dir,
            method,
            inner: Mutex::new(Inner {
                latest: None,
                checked: None,
                phase: pending.map_or(Phase::Idle, |p| Phase::Ready {
                    tag: p.tag,
                    apply: Apply::Install,
                }),
                error: None,
                core_latest: std::collections::BTreeMap::new(),
                cores_error: None,
            }),
            busy: tokio::sync::Mutex::new(()),
        }
    }

    pub fn status(&self) -> AppUpdateStatus {
        let inner = lock(&self.inner);
        let latest = inner.latest.as_ref().map(|r| r.tag.clone());
        AppUpdateStatus {
            version: OWN_VERSION.into(),
            available: latest
                .as_deref()
                .is_some_and(|l| version_newer(l, OWN_VERSION)),
            latest,
            checked: inner.checked,
            phase: inner.phase.clone(),
            error: inner.error.clone(),
            unsupported: self.method.as_ref().err().cloned(),
            releases_url: format!("https://github.com/{REPO}/releases/latest"),
            cores: crate::cores::app_cores()
                .iter()
                .map(|c| c.version(inner.core_latest.get(c.name).map(String::as_str)))
                .collect(),
            cores_error: inner.cores_error.clone(),
        }
    }

    fn change(&self, app: &AppHandle, f: impl FnOnce(&mut Inner)) {
        f(&mut lock(&self.inner));
        // korsai-ignore[silent-error]: a live update for the window, which may be closed; the commands also return the status, and the next change sends it again
        let _ = app.emit(APP_UPDATE_EVENT, self.status());
    }

    fn fail(&self, app: &AppHandle, phase: Phase, error: String) {
        crate::logs::error(&format!("updating the app: {error}"));
        self.change(app, |i| {
            i.phase = phase;
            i.error = Some(error);
        });
    }

    /// Ask GitHub for the newest stable release.
    async fn latest() -> Result<Release, String> {
        #[derive(Deserialize)]
        struct GhRelease {
            tag_name: String,
            #[serde(default)]
            assets: Vec<GhAsset>,
        }
        #[derive(Deserialize)]
        struct GhAsset {
            name: String,
        }
        let json = download::fetch(
            &format!("https://api.github.com/repos/{REPO}/releases/latest"),
            &[
                ("accept", "application/vnd.github+json"),
                ("x-github-api-version", "2022-11-28"),
            ],
        )
        .await?;
        let release: GhRelease =
            serde_json::from_slice(&json).map_err(|e| tr!("unexpected answer from GitHub: {e}"))?;
        if !is_valid_tag(&release.tag_name) {
            return Err(tr!(
                "unexpected answer from GitHub: {e}",
                e = release.tag_name
            ));
        }
        Ok(Release {
            tag: release.tag_name,
            assets: release.assets.into_iter().map(|a| a.name).collect(),
        })
    }

    /// The newest version of `core`.
    async fn latest_core(core: Core) -> Result<String, String> {
        let json = download::fetch(
            &format!("https://api.github.com{}", core.latest_path()),
            &[
                ("accept", "application/vnd.github+json"),
                ("x-github-api-version", "2022-11-28"),
            ],
        )
        .await?;
        core.parse_latest(&json)
    }

    /// The newest version of each of the app's cores that could be looked up, and what failed.
    async fn latest_cores() -> (Vec<(&'static str, String)>, Vec<String>) {
        let mut lookups = tokio::task::JoinSet::new();
        for &core in crate::cores::app_cores() {
            lookups.spawn(vpn_i18n::scoped(async move {
                (core.name, Self::latest_core(core).await)
            }));
        }
        let (mut found, mut failed) = (Vec::new(), Vec::new());
        while let Some(done) = lookups.join_next().await {
            match done {
                Ok((name, Ok(tag))) => found.push((name, tag)),
                Ok((name, Err(e))) => failed.push(format!("{name}: {e}")),
                Err(e) => failed.push(e.to_string()),
            }
        }
        failed.sort();
        (found, failed)
    }

    /// Look for a new version; what was found is in the status.
    pub async fn check(&self, app: &AppHandle) -> AppUpdateStatus {
        let Ok(_busy) = self.busy.try_lock() else {
            return self.status();
        };
        // korsai-ignore[silent-error]: `refresh` logs a failure and keeps it as the status's `error`, which this returns
        let _ = self.refresh(app).await;
        self.status()
    }

    async fn refresh(&self, app: &AppHandle) -> Result<Release, String> {
        let before = lock(&self.inner).phase.clone();
        if before == Phase::Idle {
            self.change(app, |i| i.phase = Phase::Checking);
        }
        let (found, (cores, failed)) = tokio::join!(Self::latest(), Self::latest_cores());
        let cores_error = (!failed.is_empty()).then(|| {
            tr!(
                "checking for new core versions: {failed}",
                failed = failed.join("; ")
            )
        });
        if let Some(e) = &cores_error {
            crate::logs::warn(e);
        }
        self.change(app, |i| {
            i.core_latest.extend(cores);
            i.cores_error = cores_error;
        });
        let restore = |i: &mut Inner| {
            if i.phase == Phase::Checking {
                i.phase = Phase::Idle;
            }
        };
        match &found {
            Ok(release) => self.change(app, |i| {
                restore(i);
                i.latest = Some(release.clone());
                i.checked = Some(now());
                i.error = None;
            }),
            Err(e) => {
                let error = tr!("checking for a new version: {e}");
                crate::logs::warn(&error);
                self.change(app, |i| {
                    restore(i);
                    i.error = Some(error);
                });
            }
        }
        found
    }

    /// Look for a new version and, if there is one, download it and put it in place as far as
    /// this platform lets the app do by itself. How it went is in the status.
    pub async fn download(&self, app: &AppHandle) -> AppUpdateStatus {
        let Ok(_busy) = self.busy.try_lock() else {
            return self.status();
        };
        let Ok(method) = &self.method else {
            // Can't update itself: it can still tell there is a new version.
            // korsai-ignore[silent-error]: `refresh` logs a failure and keeps it as the status's `error`, which this returns
            let _ = self.refresh(app).await;
            return self.status();
        };
        let Ok(release) = self.refresh(app).await else {
            return self.status();
        };
        let tag = release.tag.clone();
        let ready = matches!(&lock(&self.inner).phase, Phase::Ready { tag: t, .. } if *t == tag);
        if ready || !version_newer(&tag, OWN_VERSION) {
            return self.status();
        }
        let before = lock(&self.inner).phase.clone();
        let name = method.asset(&tag);
        if !release.assets.contains(&name) {
            self.fail(
                app,
                before,
                tr!("release {tag} has no {name} (yet): try again later"),
            );
            return self.status();
        }
        self.change(app, |i| {
            i.error = None;
            i.phase = Phase::Downloading {
                tag: tag.clone(),
                received: 0,
                total: None,
            };
        });
        match self.fetch_and_install(app, method, &tag, &name).await {
            Ok(apply) => {
                crate::logs::info(&format!("downloaded matswuuu-vpn {tag}"));
                self.change(app, |i| i.phase = Phase::Ready { tag, apply });
            }
            Err(e) => {
                // An update installed or downloaded earlier is still ready, unless this download
                // already removed it.
                let removed = matches!(
                    before,
                    Phase::Ready {
                        apply: Apply::Install,
                        ..
                    }
                ) && read_pending_async(&self.dir).await.is_none();
                let back = if removed { Phase::Idle } else { before };
                self.fail(app, back, e);
            }
        }
        self.status()
    }

    async fn fetch_and_install(
        &self,
        app: &AppHandle,
        method: &Method,
        tag: &str,
        name: &str,
    ) -> Result<Apply, String> {
        let sums = download::fetch(&download_url(tag, "SHA256SUMS.txt"), &[]).await?;
        let sum = download::listed_sum(&String::from_utf8_lossy(&sums), name)
            .ok_or_else(|| tr!("{name} is not in the release's SHA256SUMS.txt"))?;
        tokio::fs::create_dir_all(&self.dir)
            .await
            .map_err(|e| tr!("writing {}: {e}", self.dir.display()))?;
        // A new download replaces one waiting to be installed.
        // korsai-ignore[silent-error]: usually there is none; one left behind names a file `clear_downloads` removes next, which `read_pending` then ignores (also after the installed download below, removed as cleanup)
        let _ = tokio::fs::remove_file(self.dir.join(PENDING)).await;
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || clear_downloads(&dir, None))
            .await
            .map_err(|e| e.to_string())?;
        let file = self.dir.join(name);
        let last = Mutex::new((std::time::Instant::now(), 0_u64));
        download::to_file(&download_url(tag, name), &file, &sum, |received, total| {
            // Often enough for a progress bar, not for every packet.
            let mut last = lock(&last);
            let step = total.map_or(1 << 20, |t| t / 200).max(64 << 10);
            if received != 0
                && Some(received) != total
                && received - last.1 < step
                && last.0.elapsed().as_millis() < 500
            {
                return;
            }
            *last = (std::time::Instant::now(), received);
            self.change(app, |i| {
                i.phase = Phase::Downloading {
                    tag: tag.to_string(),
                    received,
                    total,
                };
            });
        })
        .await?;
        let apply = method.apply();
        match apply {
            Apply::Restart => {
                self.change(app, |i| {
                    i.phase = Phase::Installing {
                        tag: tag.to_string(),
                    };
                });
                let (method, path) = (method.clone(), file.clone());
                let installed =
                    tokio::task::spawn_blocking(move || install::install_in_place(&method, &path))
                        .await
                        .map_err(|e| e.to_string())
                        .and_then(|r| r);
                let _ = tokio::fs::remove_file(&file).await;
                installed?;
            }
            Apply::Install => {
                let pending = Pending {
                    tag: tag.to_string(),
                    file: name.to_string(),
                    kind: method.kind().to_string(),
                };
                let json = serde_json::to_vec(&pending).map_err(|e| e.to_string())?;
                tokio::fs::write(self.dir.join(PENDING), json)
                    .await
                    .map_err(|e| tr!("writing {}: {e}", self.dir.display()))?;
            }
        }
        Ok(apply)
    }

    /// Finish the update that is ready: install it if it still needs that, and start the new
    /// version (the app exits). The connection is closed first.
    // korsai-ignore[stringly-error]: its one caller, the `apply_app_update` command, hands the message to the UI as is; nothing tells failures apart
    pub async fn apply(&self, app: &AppHandle) -> Result<(), String> {
        let _busy = self
            .busy
            .try_lock()
            .map_err(|_| tr!("the app is being updated already"))?;
        let Phase::Ready { tag, .. } = lock(&self.inner).phase.clone() else {
            return Err(tr!("no update is ready to install"));
        };
        let method = self.method.clone()?;
        let file = self.dir.join(method.asset(&tag));
        crate::logs::info(&format!("installing matswuuu-vpn {tag}"));
        let tunnel = app.state::<crate::tunnel::Tunnel>();
        if !matches!(tunnel.status(), crate::tunnel::TunnelStatus::Off { .. }) {
            tunnel.disconnect(app).await;
        }
        let result = self.finish(app, &method, &tag, &file).await;
        if let Err(e) = &result {
            crate::logs::error(&format!("updating the app: {e}"));
        }
        result
    }

    #[cfg(desktop)]
    async fn finish(
        &self,
        app: &AppHandle,
        method: &Method,
        tag: &str,
        file: &Path,
    ) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        if matches!(method, Method::Deb(_)) {
            self.change(app, |i| {
                i.phase = Phase::Installing {
                    tag: tag.to_string(),
                };
            });
            if let Err(e) = install::install_deb(file).await {
                self.change(app, |i| {
                    i.phase = Phase::Ready {
                        tag: tag.to_string(),
                        apply: Apply::Install,
                    };
                });
                return Err(e);
            }
            let dir = self.dir.clone();
            tokio::task::spawn_blocking(move || clear_downloads(&dir, None))
                .await
                .map_err(|e| e.to_string())?;
        }
        #[cfg(windows)]
        if matches!(method, Method::WindowsInstaller(_)) {
            // Started once: if it fails, the app doesn't try again on every start.
            let _ = std::fs::remove_file(self.dir.join(PENDING));
            install::start_installer(file)?;
            app.exit(0);
            return Ok(());
        }
        let _ = (tag, file);
        install::relaunch(method)?;
        app.exit(0);
        Ok(())
    }

    #[cfg(mobile)]
    async fn finish(
        &self,
        app: &AppHandle,
        method: &Method,
        tag: &str,
        file: &Path,
    ) -> Result<(), String> {
        let _ = (method, tag);
        #[cfg(target_os = "android")]
        {
            use tauri_plugin_vpn_tunnel::VpnTunnelExt;
            // The system asks the user, installs, and stops this process; the download is
            // removed on the next start, by the new version.
            app.vpn_tunnel()
                .install_apk(&file.to_string_lossy(), vpn_i18n::current().tag())
                .await
                .map_err(|e| tr!("installing the update: {e}"))
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = (app, file);
            Err(tr!("this app does not update itself here"))
        }
    }
}

/// Windows: an update downloaded for the installer is installed when the app starts, before
/// anything else runs; the installer starts the new version. Returns whether it started (the
/// app should exit then).
#[cfg(windows)]
pub fn install_pending_at_start() -> bool {
    if cfg!(debug_assertions) {
        return false;
    }
    let dir = crate::store::default_data_dir().join("update");
    let Some(pending) = read_pending(&dir) else {
        return false;
    };
    if !matches!(install::detect(), Ok(Method::WindowsInstaller(_))) {
        return false;
    }
    // Once: if the installer fails, the next start is a normal one.
    let _ = std::fs::remove_file(dir.join(PENDING));
    install::start_installer(&dir.join(&pending.file)).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses_for_the_ui() {
        let phase = Phase::Downloading {
            tag: "v1.0.0".into(),
            received: 5,
            total: Some(10),
        };
        assert_eq!(
            serde_json::to_value(&phase).unwrap(),
            serde_json::json!({ "state": "downloading", "tag": "v1.0.0", "received": 5, "total": 10 })
        );
        let ready = Phase::Ready {
            tag: "v1.0.0".into(),
            apply: Apply::Restart,
        };
        assert_eq!(
            serde_json::to_value(&ready).unwrap(),
            serde_json::json!({ "state": "ready", "tag": "v1.0.0", "apply": "restart" })
        );
    }

    /// Against GitHub: `cargo test -p vpn-app -- --ignored latest_release`.
    #[tokio::test]
    #[ignore = "needs the network"]
    async fn latest_release_and_its_checksums() {
        let release = Updater::latest().await.unwrap();
        assert!(is_valid_tag(&release.tag));
        // Release files redirect to another host.
        let sums = download::fetch(&download_url(&release.tag, "SHA256SUMS.txt"), &[])
            .await
            .unwrap();
        let sums = String::from_utf8(sums).unwrap();
        let name = Method::AppImage(PathBuf::new()).asset(&release.tag);
        if release.assets.contains(&name) {
            assert!(download::listed_sum(&sums, &name).is_some(), "{sums}");
        }
    }

    #[test]
    fn a_pending_download_is_kept_only_while_newer() {
        let dir = tempfile::tempdir().unwrap();
        let write = |tag: &str| {
            let p = Pending {
                tag: tag.into(),
                file: "setup.exe".into(),
                kind: "windows-installer".into(),
            };
            std::fs::write(dir.path().join(PENDING), serde_json::to_vec(&p).unwrap()).unwrap();
        };
        write("v999.0.0");
        assert!(read_pending(dir.path()).is_none(), "the file is missing");
        std::fs::write(dir.path().join("setup.exe"), "x").unwrap();
        assert_eq!(read_pending(dir.path()).unwrap().tag, "v999.0.0");
        write(&format!("v{OWN_VERSION}"));
        assert!(read_pending(dir.path()).is_none(), "not newer");

        std::fs::write(dir.path().join("other.part"), "x").unwrap();
        clear_downloads(dir.path(), Some("setup.exe"));
        assert!(dir.path().join("setup.exe").exists());
        assert!(dir.path().join(PENDING).exists());
        assert!(!dir.path().join("other.part").exists());
        clear_downloads(dir.path(), None);
        assert!(std::fs::read_dir(dir.path()).unwrap().next().is_none());
    }
}
