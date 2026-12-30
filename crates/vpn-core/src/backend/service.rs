//! What the backends share on the server: their package (check and installer), their systemd
//! unit and replacing their config file safely.

use std::path::Path;
use vpn_i18n::tr;

use serde_json::Value;

use crate::error::{config_err, BackendError};
use crate::runner::CommandRunner;

/// A backend's software on the server.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Package {
    /// Backend name, as in [`BackendError::NotInstalled`].
    pub name: &'static str,
    /// `sh` script that succeeds when the package is installed.
    pub check: &'static str,
    /// `sh` script that succeeds when the installed package is the one `install_script` puts
    /// in, if that is more than [`Self::check`]: otherwise `install` runs the installer, which
    /// replaces it.
    pub install_check: Option<&'static str>,
    /// `sh` script that succeeds when the installed package is the version this build pins
    /// (what `install_script` puts in). [`Self::upgrade`] runs the installer when it fails;
    /// `None`: the package isn't pinned here (it comes from the OS's package manager).
    pub pinned_check: Option<&'static str>,
    /// systemd units (patterns) to restart once [`Self::upgrade`] replaced the package, if
    /// they run; empty when the installer restarts them itself.
    pub restart_units: &'static [&'static str],
    /// `bash` script installing the package.
    pub install_script: &'static str,
    /// `bash` script removing one instance, and the package once nothing else uses it. It
    /// prints what it did, one line per step.
    pub uninstall_script: &'static str,
}

impl Package {
    pub async fn is_installed<R: CommandRunner + ?Sized>(
        &self,
        runner: &R,
    ) -> Result<bool, BackendError> {
        let args = ["-c", self.check].map(str::to_string);
        Ok(runner.run("sh", &args).await?.success())
    }

    pub async fn ensure_installed<R: CommandRunner + ?Sized>(
        &self,
        runner: &R,
    ) -> Result<(), BackendError> {
        if self.is_installed(runner).await? {
            Ok(())
        } else {
            Err(BackendError::NotInstalled { backend: self.name })
        }
    }

    /// Run the installer unless the package is already there (as [`Self::install_check`]
    /// wants it, when set).
    pub async fn install<R: CommandRunner + ?Sized>(&self, runner: &R) -> Result<(), BackendError> {
        let check = ["-c", self.install_check.unwrap_or(self.check)].map(str::to_string);
        if runner.run("sh", &check).await?.success() {
            return Ok(());
        }
        let args = ["-c", self.install_script].map(str::to_string);
        runner
            .run("bash", &args)
            .await?
            .check(format!("{}-install", self.name))?;
        Ok(())
    }

    /// Bring an installed package to the version this build pins: run the installer when
    /// [`Self::pinned_check`] fails, then restart [`Self::restart_units`] that run. Returns
    /// whether it upgraded; a package that isn't installed (or isn't pinned) is left alone.
    pub async fn upgrade<R: CommandRunner + ?Sized>(
        &self,
        runner: &R,
    ) -> Result<bool, BackendError> {
        let Some(pinned) = self.pinned_check else {
            return Ok(false);
        };
        if !self.is_installed(runner).await? {
            return Ok(false);
        }
        let check = ["-c", pinned].map(str::to_string);
        if runner.run("sh", &check).await?.success() {
            return Ok(false);
        }
        let args = ["-c", self.install_script].map(str::to_string);
        runner
            .run("bash", &args)
            .await?
            .check(format!("{}-upgrade", self.name))?;
        if !self.restart_units.is_empty() {
            let mut args = vec![
                "-c".to_string(),
                RESTART_ACTIVE_SCRIPT.to_string(),
                "sh".into(),
            ];
            args.extend(self.restart_units.iter().map(|u| (*u).to_string()));
            runner
                .run("sh", &args)
                .await?
                .check(format!("{}-restart", self.name))?;
        }
        Ok(true)
    }

    /// The version [`Self::install_script`] installs: its `VERSION=` (or `TOOLS_VERSION=`) line.
    pub fn pinned_version(&self) -> Option<&'static str> {
        self.install_script.lines().find_map(|line| {
            line.strip_prefix("VERSION=")
                .or_else(|| line.strip_prefix("TOOLS_VERSION="))
                .map(str::trim)
        })
    }

    /// Run the uninstall script with `args`; returns what it reports having done.
    pub async fn uninstall<R: CommandRunner + ?Sized>(
        &self,
        runner: &R,
        args: &[String],
    ) -> Result<String, BackendError> {
        let mut argv = vec![
            "-c".to_string(),
            self.uninstall_script.to_string(),
            "bash".to_string(),
        ];
        argv.extend_from_slice(args);
        let out = runner
            .run("bash", &argv)
            .await?
            .check(format!("{}-uninstall", self.name))?;
        Ok(out.stdout.trim().to_string())
    }
}

/// Restarts the running systemd units matching the patterns `$@`.
pub(crate) const RESTART_ACTIVE_SCRIPT: &str = r#"units=$(systemctl list-units --plain --no-legend --state=active,activating,reloading -- "$@" 2>/dev/null | awk '{ print $1 }')
status=0
for unit in $units; do
  systemctl restart -- "$unit" || status=1
done
exit $status"#;

/// `systemctl <action> <service>`.
pub(crate) async fn systemctl<R: CommandRunner + ?Sized>(
    runner: &R,
    action: &str,
    service: &str,
) -> Result<(), BackendError> {
    let args = [action, service].map(str::to_string);
    runner.run("systemctl", &args).await?.check("systemctl")?;
    Ok(())
}

/// A command that validates a candidate config file before it goes live.
pub(crate) struct ConfigCheck<'a> {
    /// Names the command in errors, e.g. `xray run -test`.
    pub label: &'a str,
    pub program: &'a str,
    pub args: Vec<String>,
}

/// Write `data` to `tmp` (with the permissions of `perms_from`), run `check` on it if given,
/// then move it over `target`. On failure `tmp` is removed and `target` is left as it was.
pub(crate) async fn replace_file<R: CommandRunner + ?Sized>(
    runner: &R,
    target: &Path,
    tmp: &Path,
    data: &[u8],
    perms_from: &Path,
    check: Option<ConfigCheck<'_>>,
) -> Result<(), BackendError> {
    runner.write_file(tmp, data, perms_from).await?;
    let result = async {
        if let Some(check) = check {
            runner
                .run(check.program, &check.args)
                .await?
                .check(check.label)?;
        }
        runner.rename(tmp, target).await
    }
    .await;
    if result.is_err() {
        // korsai-ignore[silent-error]: removing the temp file after a failed check or rename is cleanup; the error returned is that failure, and `target` is untouched either way
        let _ = runner.remove_file(tmp).await;
    }
    result
}

/// The JSON config of `backend` at `path`, or `None` if there is no such file.
pub(crate) async fn read_json_config<R: CommandRunner + ?Sized>(
    runner: &R,
    path: &Path,
    backend: &str,
) -> Result<Option<Value>, BackendError> {
    match runner.read_file(path).await? {
        Some(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| config_err(tr!("{backend} config: {e}"))),
        None => Ok(None),
    }
}

/// The error for a config file that `install` has not written yet.
/// The JSON config at `path`, which must exist.
pub(crate) async fn read_config<R: CommandRunner + ?Sized>(
    runner: &R,
    path: &Path,
    backend: &str,
) -> Result<Value, BackendError> {
    read_json_config(runner, path, backend)
        .await?
        .ok_or_else(|| config_not_found(backend, path))
}

pub(crate) fn config_not_found(backend: &str, path: &Path) -> BackendError {
    config_err(tr!(
        "{backend} config {} not found; run install first",
        path.display()
    ))
}
