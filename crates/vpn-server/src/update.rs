//! `/server/update`: the server updates itself to a vpn-server release from GitHub (see
//! [`crate::api`]).
//!
//! Installing downloads the release's build for this machine, checks it against the release's
//! `SHA256SUMS.txt` and that it runs, and moves it over the running binary (the old one is
//! kept next to it as `.previous`). Then the server stops taking changes, lets the operations
//! that were running finish, and replaces itself with the new binary (`exec`): same process,
//! so systemd and the listening ports are none the wiser. Work interrupted in the background
//! (cloud servers being set up) is picked up again on start, as after any restart.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Request, State as AxState};
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};

use crate::api::{
    codes, version_newer, UpdateRequest, UpdateSettings, UpdateStarted, UpdateStatus,
};
use crate::cores::{Core, SERVER_CORES};
use crate::http::{ApiErr, ApiResult, Caller, Server, Shared};
use crate::release;
use crate::util::now;

/// How often the server looks for a new release.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// The first check after starting: soon, but not while everything is still starting.
const FIRST_CHECK: Duration = Duration::from_secs(60);
/// Time for the answer to `POST /server/update` to get out before the restart.
const RESTART_DELAY: Duration = Duration::from_secs(1);

pub fn routes() -> Router<Shared> {
    Router::new()
        .route("/server/update", get(status).put(settings).post(update))
        .route("/server/update/check", post(check))
        .route("/server/maintenance", post(crate::maintenance::start))
}

/// Where releases come from and how they are put in place (tests use a fake).
#[async_trait]
pub trait Updater: Send + Sync + 'static {
    /// Why this server can't update itself, if it can't.
    fn unsupported(&self) -> Option<String>;
    /// The newest stable release with a build for this machine.
    async fn latest(&self) -> Result<String, String>;
    /// The newest version of `core` (see [`crate::cores`]).
    async fn latest_core(&self, core: &Core) -> Result<String, String>;
    /// Download release `tag`, check it, and move it over the running binary.
    async fn install(&self, tag: &str) -> Result<(), String>;
    /// Replace the running process with the installed binary. Doesn't return when it works.
    fn restart(&self) -> Result<(), String>;
}

/// What the server knows about updates besides the setting (kept in memory).
#[derive(Debug, Default)]
pub struct Runtime {
    latest: Option<String>,
    checked: Option<u64>,
    /// Kept as written; rendered in the reader's language when reported.
    error: Option<vpn_i18n::Text>,
    updating: Option<String>,
    /// The new binary is in place: changes are refused until the restart.
    restarting: bool,
    /// The newest version of each of [`SERVER_CORES`] found, by name.
    core_latest: std::collections::BTreeMap<&'static str, String>,
    /// Why the last look for new core versions failed (in part).
    cores_error: Option<vpn_i18n::Text>,
    /// The last upkeep of each node, by node id (see [`crate::maintenance`]).
    pub(crate) maintenance: std::collections::BTreeMap<String, crate::api::NodeMaintenance>,
    /// A round of node upkeep runs.
    pub(crate) maintaining: bool,
}

const OWN_VERSION: &str = env!("CARGO_PKG_VERSION");

pub(crate) fn runtime(s: &Server) -> std::sync::MutexGuard<'_, Runtime> {
    s.update
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn current_status(s: &Server) -> ApiResult<UpdateStatus> {
    let auto = s.read(|st| st.auto_update).await?;
    let unsupported = s.updater.unsupported();
    let rt = runtime(s);
    Ok(UpdateStatus {
        version: OWN_VERSION.into(),
        auto,
        available: rt
            .latest
            .as_deref()
            .is_some_and(|l| version_newer(l, OWN_VERSION)),
        latest: rt.latest.clone(),
        checked: rt.checked,
        error: rt.error.as_ref().map(vpn_i18n::Text::render),
        updating: rt.updating.clone(),
        unsupported,
        cores: SERVER_CORES
            .iter()
            .map(|c| c.version(rt.core_latest.get(c.name).map(String::as_str)))
            .collect(),
        cores_error: rt.cores_error.as_ref().map(vpn_i18n::Text::render),
        nodes: {
            let mut nodes: Vec<_> = rt.maintenance.values().cloned().collect();
            nodes.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.node.cmp(&b.node)));
            nodes
        },
        maintaining: rt.maintaining,
    })
}

/// Look for the newest release, and remember what was found.
async fn refresh(s: &Server) -> Result<String, String> {
    if let Some(why) = s.updater.unsupported() {
        return Err(why);
    }
    let found = s.updater.latest().await;
    let mut rt = runtime(s);
    match &found {
        Ok(tag) => {
            rt.latest = Some(tag.clone());
            rt.checked = Some(now());
            rt.error = None;
        }
        Err(e) => rt.error = Some(vpn_i18n::text!("checking for a new version: {e}")),
    }
    found
}

/// Look for the newest version of every core, and remember what was found. A core whose
/// lookup fails keeps what was found before.
async fn refresh_cores(s: &Server) {
    let mut lookups = tokio::task::JoinSet::new();
    for core in SERVER_CORES {
        let updater = s.updater.clone();
        lookups.spawn(vpn_i18n::scoped(async move {
            (core.name, updater.latest_core(&core).await)
        }));
    }
    let mut found = Vec::new();
    let mut failed = Vec::new();
    while let Some(done) = lookups.join_next().await {
        match done {
            Ok((name, Ok(tag))) => found.push((name, tag)),
            Ok((name, Err(e))) => failed.push(format!("{name}: {e}")),
            Err(e) => failed.push(e.to_string()),
        }
    }
    failed.sort();
    let mut rt = runtime(s);
    rt.core_latest.extend(found);
    rt.cores_error = if failed.is_empty() {
        None
    } else {
        let failed = failed.join("; ");
        eprintln!("vpn-server: checking for new core versions: {failed}");
        Some(vpn_i18n::text!("checking for new core versions: {failed}"))
    };
}

async fn status(AxState(s): AxState<Shared>, caller: Caller) -> ApiResult<Json<UpdateStatus>> {
    caller.admin()?;
    Ok(Json(current_status(&s).await?))
}

async fn settings(
    AxState(s): AxState<Shared>,
    caller: Caller,
    Json(spec): Json<UpdateSettings>,
) -> ApiResult<Json<UpdateStatus>> {
    caller.admin()?;
    s.mutate(|st| {
        st.auto_update = spec.auto;
        Ok(())
    })
    .await?;
    // Turned on: don't wait up to an hour for the first look.
    if spec.auto {
        let s = s.clone();
        tokio::spawn(vpn_i18n::scoped(async move { auto_step(&s).await }));
    }
    Ok(Json(current_status(&s).await?))
}

async fn check(AxState(s): AxState<Shared>, caller: Caller) -> ApiResult<Json<UpdateStatus>> {
    caller.admin()?;
    // Failures are in the status.
    refresh_cores(&s).await;
    // korsai-ignore[silent-error]: `refresh` keeps its failure in the runtime's `error` (or it is the updater's `unsupported` reason), and both are in the status returned just below
    let _ = refresh(&s).await;
    Ok(Json(current_status(&s).await?))
}

async fn update(
    AxState(s): AxState<Shared>,
    caller: Caller,
    body: Option<Json<UpdateRequest>>,
) -> ApiResult<(StatusCode, Json<UpdateStarted>)> {
    caller.admin()?;
    if let Some(why) = s.updater.unsupported() {
        return Err(ApiErr::conflict(why));
    }
    let requested = body.and_then(|Json(b)| b.tag).map(|t| t.trim().to_string());
    let tag = if let Some(tag) = requested {
        if !release::is_valid_tag(&tag) {
            return Err(ApiErr::bad_request(vpn_i18n::tr!(
                "{tag:?} is not a release tag"
            )));
        }
        tag
    } else {
        let latest = refresh(&s).await.map_err(|e| {
            ApiErr::new(
                StatusCode::BAD_GATEWAY,
                codes::INTERNAL,
                vpn_i18n::tr!("checking for a new version: {e}"),
            )
        })?;
        if !version_newer(&latest, OWN_VERSION) {
            return Err(ApiErr::conflict(vpn_i18n::tr!(
                "vpn-server {OWN_VERSION} is up to date: the newest release is {latest}"
            )));
        }
        latest
    };
    install_and_restart(&s, &tag).await.map_err(|e| {
        ApiErr::new(
            StatusCode::BAD_GATEWAY,
            codes::INTERNAL,
            vpn_i18n::tr!("updating to {tag}: {e}"),
        )
    })?;
    Ok((
        StatusCode::ACCEPTED,
        Json(UpdateStarted {
            from: OWN_VERSION.into(),
            to: tag,
        }),
    ))
}

/// Put release `tag` in place, then restart into it in the background, once whoever asked
/// had the answer.
async fn install_and_restart(s: &Shared, tag: &str) -> Result<(), String> {
    {
        let mut rt = runtime(s);
        if let Some(other) = &rt.updating {
            return Err(vpn_i18n::tr!(
                "vpn-server is being updated to {other} already"
            ));
        }
        rt.updating = Some(tag.to_string());
    }
    eprintln!("vpn-server: installing {tag}");
    if let Err(e) = s.updater.install(tag).await {
        let mut rt = runtime(s);
        rt.updating = None;
        rt.error = Some(vpn_i18n::text!("updating to {tag}: {e}"));
        eprintln!("vpn-server: updating to {tag} failed: {e}");
        return Err(e);
    }
    let s = s.clone();
    tokio::spawn(vpn_i18n::scoped(async move {
        tokio::time::sleep(RESTART_DELAY).await;
        restart(&s).await;
    }));
    Ok(())
}

/// Refuse changes, wait for the running ones, and restart with the state file at rest.
async fn restart(s: &Shared) {
    runtime(s).restarting = true;
    // One lock at a time: holding several could deadlock with an operation that takes two.
    for key in s.lock_keys() {
        drop(s.lock_node(&key).await);
    }
    eprintln!("vpn-server: restarting into the new version");
    let result = s.with_state_at_rest(|| s.updater.restart()).await;
    // Only back here if restarting failed (or with a fake).
    let mut rt = runtime(s);
    rt.restarting = false;
    rt.updating = None;
    if let Err(e) = result {
        eprintln!("vpn-server: {e}");
        rt.error = Some(vpn_i18n::text!(
            "the new version is installed, but restarting into it failed: {e}; restart the \
             vpn-server service"
        ));
    }
}

/// Middleware for every API route: refuse changes while the server restarts into a new version.
pub async fn refuse_changes_while_restarting(
    AxState(s): AxState<Shared>,
    request: Request,
    next: Next,
) -> Response {
    let restarting = runtime(&s).restarting;
    if restarting && !matches!(*request.method(), Method::GET | Method::HEAD) {
        return ApiErr::new(
            StatusCode::SERVICE_UNAVAILABLE,
            codes::CONFLICT,
            vpn_i18n::tr!(
                "vpn-server is restarting into a new version: try again in a few seconds"
            ),
        )
        .into_response();
    }
    next.run(request).await
}

/// One round of the background work: look for a new release and, with auto-update on, install
/// it; then look after the nodes (see [`crate::maintenance`]). A server that is about to restart
/// into a new release leaves the nodes to the new one, so they get the cores it pins. A server
/// that moved away runs no background work.
async fn auto_step(s: &Shared) {
    let Ok((auto, moving)) = s.read(|st| (st.auto_update, st.migration.is_some())).await else {
        return;
    };
    if moving {
        return;
    }
    refresh_cores(s).await;
    if s.updater.unsupported().is_none() && runtime(s).updating.is_none() {
        if let Ok(latest) = refresh(s).await {
            if auto
                && version_newer(&latest, OWN_VERSION)
                && install_and_restart(s, &latest).await.is_ok()
            {
                return;
            }
        }
    }
    {
        let rt = runtime(s);
        if rt.updating.is_some() || rt.restarting {
            return;
        }
    }
    crate::maintenance::run(s, auto).await;
}

/// Look for a new release a minute after starting and then every [`CHECK_INTERVAL`].
pub fn spawn_checks(s: Shared) {
    tokio::spawn(vpn_i18n::scoped(async move {
        tokio::time::sleep(FIRST_CHECK).await;
        loop {
            auto_step(&s).await;
            tokio::time::sleep(CHECK_INTERVAL).await;
        }
    }));
}

// ---- the real thing -------------------------------------------------------------------------

/// Releases from GitHub, installed over the binary that runs.
pub struct GithubUpdater;

/// The running binary, as it was started (once replaced, Linux says it was deleted).
fn binary_path() -> Result<PathBuf, String> {
    let exe =
        std::env::current_exe().map_err(|e| vpn_i18n::tr!("finding the vpn-server binary: {e}"))?;
    let s = exe.to_string_lossy();
    Ok(s.strip_suffix(" (deleted)")
        .map_or_else(|| exe.clone(), PathBuf::from))
}

/// The build of this machine's architecture, if releases have one.
fn arch() -> Option<&'static str> {
    release::ARCHES
        .into_iter()
        .find(|a| *a == std::env::consts::ARCH)
}

fn with_suffix(path: &std::path::Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

/// Checks the binary at `$1` runs and prints its version.
const CHECK_SCRIPT: &str = r#"chmod 755 "$1" && "$1" --version"#;

fn install_blocking(tag: &str, arch: &str) -> Result<(), String> {
    use std::process::Command;
    let exe = binary_path()?;
    let new = with_suffix(&exe, ".new");
    let name = release::archive_name(tag, arch);
    let url = release::download_url(tag, &format!("{name}.tar.gz"));
    let sums = release::download_url(tag, "SHA256SUMS.txt");
    let run = |script: &str, args: &[&std::ffi::OsStr]| -> Result<String, String> {
        let out = Command::new("sh")
            .args(["-c", script, "sh"])
            .args(args)
            .output()
            .map_err(|e| vpn_i18n::tr!("running sh: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            let err = String::from_utf8_lossy(&out.stderr);
            let out = String::from_utf8_lossy(&out.stdout);
            Err(if err.trim().is_empty() { out } else { err }
                .trim()
                .to_string())
        }
    };
    let fail = |e: String| {
        // korsai-ignore[silent-error]: best-effort removal of the rejected download; `e` is what is returned, and the next download's `> "$1"` overwrites a leftover anyway
        let _ = std::fs::remove_file(&new);
        e
    };
    run(
        release::DOWNLOAD_SCRIPT,
        &[new.as_os_str(), url.as_ref(), sums.as_ref(), name.as_ref()],
    )
    .map_err(fail)?;
    let printed = run(CHECK_SCRIPT, &[new.as_os_str()]).map_err(|e| {
        fail(vpn_i18n::tr!(
            "the downloaded vpn-server does not run here: {e}"
        ))
    })?;
    let want = tag.trim_start_matches('v');
    if !printed.split_whitespace().any(|w| w == want) {
        return Err(fail(vpn_i18n::tr!(
            "the downloaded vpn-server says it is {:?}, not {want}",
            printed.trim()
        )));
    }
    // Keep the old binary to go back to by hand.
    let previous = with_suffix(&exe, ".previous");
    // Makes room for the link below; there is usually nothing there (NotFound), and any other
    // failure shows up as the link failing, which is logged.
    let _ = std::fs::remove_file(&previous);
    if let Err(e) = std::fs::hard_link(&exe, &previous) {
        eprintln!(
            "vpn-server: keeping the old binary as {}: {e}",
            previous.display()
        );
    }
    std::fs::rename(&new, &exe)
        .map_err(|e| fail(vpn_i18n::tr!("replacing {}: {e}", exe.display(), e = e)))?;
    Ok(())
}

#[async_trait]
impl Updater for GithubUpdater {
    fn unsupported(&self) -> Option<String> {
        if !cfg!(target_os = "linux") {
            return Some(vpn_i18n::tr!("vpn-server updates itself on Linux only"));
        }
        if arch().is_none() {
            return Some(vpn_i18n::tr!(
                "there are no vpn-server builds for {} machines (only {}): update it by hand",
                std::env::consts::ARCH,
                release::ARCHES.join(", ")
            ));
        }
        None
    }

    async fn latest(&self) -> Result<String, String> {
        let arch = arch().ok_or_else(|| vpn_i18n::tr!("no build for this machine"))?;
        let response = crate::cloud::https::send(
            hyper::Method::GET,
            "api.github.com",
            &format!("/repos/{}/releases?per_page=30", release::REPO),
            &[
                ("user-agent", "matswuuu-vpn-server".into()),
                ("accept", "application/vnd.github+json".into()),
                ("x-github-api-version", "2022-11-28".into()),
            ],
            Vec::new(),
        )
        .await?;
        if !response.success() {
            let message = serde_json::from_slice::<serde_json::Value>(&response.body)
                .ok()
                .and_then(|v| v["message"].as_str().map(str::to_string))
                .unwrap_or_default();
            return Err(vpn_i18n::tr!("GitHub: HTTP {} {message}", response.status)
                .trim_end()
                .to_string());
        }
        let releases = release::parse_releases(&response.body)?;
        release::newest_stable(&releases, arch)
            .map(|r| r.tag.clone())
            .ok_or_else(|| vpn_i18n::tr!("no stable release has a vpn-server build for {arch} yet"))
    }

    async fn latest_core(&self, core: &Core) -> Result<String, String> {
        let response = crate::cloud::https::send(
            hyper::Method::GET,
            "api.github.com",
            &core.latest_path(),
            &[
                ("user-agent", "matswuuu-vpn-server".into()),
                ("accept", "application/vnd.github+json".into()),
                ("x-github-api-version", "2022-11-28".into()),
            ],
            Vec::new(),
        )
        .await?;
        if !response.success() {
            let message = serde_json::from_slice::<serde_json::Value>(&response.body)
                .ok()
                .and_then(|v| v["message"].as_str().map(str::to_string))
                .unwrap_or_default();
            return Err(vpn_i18n::tr!("GitHub: HTTP {} {message}", response.status)
                .trim_end()
                .to_string());
        }
        core.parse_latest(&response.body)
    }

    async fn install(&self, tag: &str) -> Result<(), String> {
        let arch = arch().ok_or_else(|| vpn_i18n::tr!("no build for this machine"))?;
        let tag = tag.to_string();
        let lang = vpn_i18n::current();
        tokio::task::spawn_blocking(move || {
            vpn_i18n::with_locale(lang, || install_blocking(&tag, arch))
        })
        .await
        .map_err(|e| vpn_i18n::tr!("installing: {e}"))?
    }

    fn restart(&self) -> Result<(), String> {
        let exe = binary_path()?;
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            let err = std::process::Command::new(&exe)
                .args(std::env::args_os().skip(1))
                .exec();
            Err(vpn_i18n::tr!("starting {}: {err}", exe.display()))
        }
        #[cfg(not(unix))]
        Err(vpn_i18n::tr!("restart {} by hand", exe.display()))
    }
}

/// [`Server::with_updater`]'s default.
pub fn real() -> Arc<dyn Updater> {
    Arc::new(GithubUpdater)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(
            with_suffix(std::path::Path::new("/usr/local/bin/vpn-server"), ".new"),
            PathBuf::from("/usr/local/bin/vpn-server.new")
        );
        assert!(binary_path().is_ok());
    }

    #[test]
    #[ignore = "needs sh"]
    fn scripts_are_valid_sh() {
        for script in [release::DOWNLOAD_SCRIPT, CHECK_SCRIPT] {
            let ok = std::process::Command::new("sh")
                .args(["-n", "-c", script])
                .status()
                .unwrap()
                .success();
            assert!(ok, "{script}");
        }
    }
}
