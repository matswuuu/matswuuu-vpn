//! Keeping a server's software current: its OS packages, the amneziawg kernel module for every
//! installed kernel, and the cores at the versions this build pins. vpn-server runs these on its
//! nodes every hour (see its `maintenance`); each step is safe to run again and does nothing
//! when there is nothing to do. Every step returns what it did, one line each.

use vpn_i18n::tr;

use crate::backend::service::Package;
use crate::backend::{amneziawg, naiveproxy, singbox, xray, Protocol};
use crate::error::BackendError;
use crate::runner::CommandRunner;

/// Upgrades the OS's packages (see the script).
pub const OS_UPGRADE_SCRIPT: &str = include_str!("../../resources/maintenance/os-upgrade.sh");
/// Keeps the amneziawg module built and loaded and the enabled interfaces up (see the script).
pub const AWG_ENSURE_MODULE_SCRIPT: &str =
    include_str!("../../resources/amneziawg/ensure-module.sh");
/// Installs [`AWG_ENSURE_MODULE_SCRIPT`] (on stdin) as a unit run before every `awg-quick@`.
pub const AWG_MODULE_GUARD_SCRIPT: &str = include_str!("../../resources/amneziawg/module-guard.sh");

/// The non-empty lines of `text`.
fn lines(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// Upgrade the OS's packages. Never reboots; the lines say when the system wants a reboot.
pub async fn upgrade_os<R: CommandRunner + ?Sized>(
    runner: &R,
) -> Result<Vec<String>, BackendError> {
    let args = ["-c", OS_UPGRADE_SCRIPT].map(str::to_string);
    let out = runner.run("bash", &args).await?.check("os-upgrade")?;
    Ok(lines(&out.stdout))
}

/// Install the boot check of the amneziawg module (only once: it changes nothing when it is in
/// place), then make sure the module is built for every installed kernel and loaded, and start
/// the enabled `awg-quick@` interfaces that are down.
pub async fn ensure_amneziawg_module<R: CommandRunner + ?Sized>(
    runner: &R,
) -> Result<Vec<String>, BackendError> {
    let mut done = install_module_guard(runner).await?;
    let args = ["-c", AWG_ENSURE_MODULE_SCRIPT, "bash"].map(str::to_string);
    let out = runner
        .run("bash", &args)
        .await?
        .check("amneziawg-ensure-module")?;
    done.extend(lines(&out.stdout));
    Ok(done)
}

/// Install the unit that builds and loads the amneziawg module before the interfaces come up
/// at boot. Returns a line when it installed or changed it.
pub async fn install_module_guard<R: CommandRunner + ?Sized>(
    runner: &R,
) -> Result<Vec<String>, BackendError> {
    let args = ["-c", AWG_MODULE_GUARD_SCRIPT, "bash"].map(str::to_string);
    let out = runner
        .run_with_stdin("bash", &args, AWG_ENSURE_MODULE_SCRIPT.as_bytes())
        .await?
        .check("amneziawg-module-guard")?;
    Ok(lines(&out.stdout))
}

fn package(protocol: Protocol) -> Package {
    match protocol {
        Protocol::Xray => xray::PACKAGE,
        Protocol::SingBox => singbox::PACKAGE,
        Protocol::AmneziaWg => amneziawg::PACKAGE,
        Protocol::NaiveProxy => naiveproxy::PACKAGE,
    }
}

/// The version of `protocol`'s software this build installs, if it pins one.
pub fn pinned_version(protocol: Protocol) -> Option<&'static str> {
    let package = package(protocol);
    package.pinned_check.and(package.pinned_version())
}

/// Bring `protocol`'s software, if installed, to the version this build pins, restarting what
/// runs it. Returns a line when it upgraded.
pub async fn upgrade_core<R: CommandRunner + ?Sized>(
    runner: &R,
    protocol: Protocol,
) -> Result<Option<String>, BackendError> {
    let package = package(protocol);
    if !package.upgrade(runner).await? {
        return Ok(None);
    }
    let name = package.name;
    Ok(Some(match package.pinned_version() {
        Some(version) => tr!("upgraded {name} to {version}"),
        None => tr!("upgraded {name}"),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::CommandOutput;
    use crate::test_support::FakeRunner;
    use std::path::Path;

    fn resource(rel: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join(rel)
    }

    #[test]
    fn scripts_are_valid_bash() {
        for rel in [
            "maintenance/os-upgrade.sh",
            "amneziawg/ensure-module.sh",
            "amneziawg/module-guard.sh",
            "amneziawg/install.sh",
            "amneziawg/uninstall.sh",
        ] {
            crate::test_support::assert_command_ok("bash", &["-n"], &resource(rel));
        }
    }

    /// The pinned checks look for the version the install scripts install.
    #[test]
    fn pinned_checks_match_the_install_scripts() {
        for protocol in [Protocol::Xray, Protocol::SingBox, Protocol::NaiveProxy] {
            let package = package(protocol);
            let version = package.pinned_version().unwrap();
            let check = package.pinned_check.unwrap();
            // naiveproxy's Caddy reports the Caddy version (`v2.11.7`), not the `-naive2` suffix.
            let shown = version
                .trim_start_matches('v')
                .split("-naive")
                .next()
                .unwrap();
            assert!(check.contains(shown), "{protocol:?}: {check} vs {version}");
        }
        assert_eq!(pinned_version(Protocol::AmneziaWg), None);
        assert_eq!(pinned_version(Protocol::Xray), Some("v26.11.9"));
    }

    /// Run `package`'s pinned check with its version command printing `printed`.
    fn pinned_check_passes(protocol: Protocol, command: &str, printed: &str) -> bool {
        let check = package(protocol).pinned_check.unwrap();
        let script = check.replace(command, &format!("printf '%s\\n' '{printed}'"));
        std::process::Command::new("sh")
            .args(["-c", &script])
            .status()
            .unwrap()
            .success()
    }

    #[test]
    fn pinned_checks_tell_versions_apart() {
        let xray = |s| pinned_check_passes(Protocol::Xray, "xray version 2>/dev/null", s);
        assert!(xray(
            "Xray 26.11.9 (Xray, Penetrates Everything.) 5f6a2 (go1.25 linux/amd64)"
        ));
        assert!(!xray("Xray 26.11.19 (Xray, Penetrates Everything.)"));
        assert!(!xray("Xray 26.10.1 (Xray, Penetrates Everything.)"));
        assert!(!xray(""));
        let sb = |s| pinned_check_passes(Protocol::SingBox, "sing-box version 2>/dev/null", s);
        assert!(sb("sing-box version 1.14.6-extended-2.7.4"));
        assert!(!sb("sing-box version 1.14.6-extended-2.7.3"));
        assert!(!sb("sing-box version 1.14.6"));
    }

    #[tokio::test]
    async fn upgrade_runs_the_installer_only_when_needed() {
        // Installed, at the pinned version: nothing to do.
        let runner = FakeRunner::new(vec![CommandOutput::ok(""), CommandOutput::ok("")]);
        assert_eq!(upgrade_core(&runner, Protocol::Xray).await.unwrap(), None);
        assert_eq!(runner.calls().len(), 2);

        // Not installed: left alone.
        let runner = FakeRunner::new(vec![CommandOutput::fail(1, "")]);
        assert_eq!(upgrade_core(&runner, Protocol::Xray).await.unwrap(), None);
        assert_eq!(runner.calls().len(), 1);

        // Another version: the installer runs, then the running units restart.
        let runner = FakeRunner::new(vec![CommandOutput::ok(""), CommandOutput::fail(1, "")]);
        assert_eq!(
            upgrade_core(&runner, Protocol::Xray)
                .await
                .unwrap()
                .as_deref(),
            Some("upgraded xray to v26.11.9")
        );
        let calls = runner.calls();
        assert_eq!(calls[2].0, "bash");
        assert_eq!(calls[2].1[1], xray::PACKAGE.install_script);
        assert_eq!(
            calls[3].1[1],
            crate::backend::service::RESTART_ACTIVE_SCRIPT
        );
        assert_eq!(calls[3].1[3..], ["xray.service", "xray@*.service"]);

        // AmneziaWG isn't pinned here: the OS upgrade covers it.
        let runner = FakeRunner::new(vec![]);
        assert_eq!(
            upgrade_core(&runner, Protocol::AmneziaWg).await.unwrap(),
            None
        );
        assert!(runner.calls().is_empty());
    }

    #[tokio::test]
    async fn module_check_installs_its_guard_and_reports() {
        let runner = FakeRunner::new(vec![
            CommandOutput::ok("installed the boot check of the amneziawg module\n"),
            CommandOutput::ok("installed linux-headers-cloud-amd64\nbuilt the amneziawg module for kernel 6.12.121\n"),
        ]);
        let done = ensure_amneziawg_module(&runner).await.unwrap();
        assert_eq!(
            done,
            [
                "installed the boot check of the amneziawg module",
                "installed linux-headers-cloud-amd64",
                "built the amneziawg module for kernel 6.12.121"
            ]
        );
        let stdin = runner.stdin_calls();
        assert_eq!(stdin[0].1[1], AWG_MODULE_GUARD_SCRIPT);
        assert_eq!(stdin[0].2, AWG_ENSURE_MODULE_SCRIPT.as_bytes());
        assert_eq!(runner.calls()[0].1[1], AWG_ENSURE_MODULE_SCRIPT);

        let failing = FakeRunner::new(vec![
            CommandOutput::ok(""),
            CommandOutput::fail(1, "the amneziawg module is not available"),
        ]);
        assert!(ensure_amneziawg_module(&failing).await.is_err());
    }

    /// ensure-module.sh's flavour fallback: the headers metapackage from `uname -r`.
    #[test]
    fn flavour_from_kernel_release() {
        let script = AWG_ENSURE_MODULE_SCRIPT;
        let sed = script
            .lines()
            .find(|l| l.contains("sed -E 's/^[0-9]"))
            .unwrap();
        let expr = sed
            .split_once("sed -E '")
            .and_then(|(_, rest)| rest.split_once('\''))
            .unwrap()
            .0;
        for (release, flavour) in [
            ("6.12.121+deb13-cloud-amd64", "cloud-amd64"),
            ("6.12.115+deb13.1-cloud-amd64", "cloud-amd64"),
            ("6.1.0-28-cloud-amd64", "cloud-amd64"),
            ("6.1.0-28-amd64", "amd64"),
            ("6.8.0-45-generic", "generic"),
        ] {
            let out = std::process::Command::new("sed")
                .args(["-E", expr])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .and_then(|mut child| {
                    use std::io::Write;
                    child
                        .stdin
                        .take()
                        .unwrap()
                        .write_all(format!("{release}\n").as_bytes())?;
                    child.wait_with_output()
                })
                .unwrap();
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                flavour,
                "{release}"
            );
        }
    }
}
