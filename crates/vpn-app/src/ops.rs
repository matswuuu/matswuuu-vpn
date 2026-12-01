//! What the app does itself rather than through a vpn-server: checking server configs before
//! sending them, and setting up vpn-server on a machine over SSH. Free of UI types so it can
//! be tested on its own.

use std::collections::BTreeMap;

use vpn_api::runner::ssh_client::{ConnectError, SshSession};
use vpn_api::runner::{CommandRunner, RemoteRunner};
use vpn_api::{ApiError, BackendError};

use crate::releases;
use crate::store::SshMachine;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpError {
    #[error(transparent)]
    Connect(ConnectError),
    /// A vpn-server node's SSH host key is not trusted yet.
    #[error("{endpoint}: unknown host key {fingerprint}")]
    NodeHostKey {
        node: String,
        endpoint: String,
        fingerprint: String,
    },
    /// First connection to a vpn-server with a self-signed certificate.
    #[error("{}", unknown_cert(endpoint, fingerprint))]
    UnknownCert {
        endpoint: String,
        fingerprint: String,
    },
    #[error("{0}")]
    Failed(String),
}

/// How an untrusted certificate is reported, by [`OpError`] and `RemoteError` alike.
pub fn unknown_cert(endpoint: &str, fingerprint: &str) -> String {
    format!("{endpoint}: unknown certificate {fingerprint}")
}

impl From<String> for OpError {
    fn from(e: String) -> Self {
        Self::Failed(e)
    }
}

impl From<ConnectError> for OpError {
    fn from(e: ConnectError) -> Self {
        Self::Connect(e)
    }
}

impl From<ApiError> for OpError {
    fn from(e: ApiError) -> Self {
        Self::Failed(e.to_string())
    }
}

impl From<BackendError> for OpError {
    fn from(e: BackendError) -> Self {
        Self::Failed(e.to_string())
    }
}

pub type OpResult<T> = Result<T, OpError>;

fn failed(msg: impl Into<String>) -> OpError {
    OpError::Failed(msg.into())
}

type Runner = RemoteRunner<SshSession>;

/// Open an SSH connection to `machine`, trusting only the host keys in `known_hosts`.
pub async fn connect(
    machine: &SshMachine,
    known_hosts: &BTreeMap<String, String>,
) -> OpResult<Runner> {
    let trusted = known_hosts.get(&machine.endpoint()).cloned();
    let session = SshSession::connect(machine.login(), trusted).await?;
    Ok(RemoteRunner::new(session, machine.sudo))
}

/// Where `deploy_server` puts things on the machine.
pub const SERVER_BINARY: &str = "/usr/local/bin/vpn-server";
pub const SERVER_DATA_DIR: &str = "/var/lib/vpn-server";
const SERVER_UNIT: &str = "/etc/systemd/system/vpn-server.service";

/// How to set up `vpn-server` on a machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployOptions {
    /// Tag of the GitHub release whose vpn-server build the machine downloads.
    pub version: String,
    pub port: u16,
    /// Name of the admin account.
    pub admin: String,
}

/// What account and protocol user names may use.
pub const NAME_RULE: &str = "letters, digits, '.', '_', '@' and '-'";

impl DeployOptions {
    /// Problems that make the options unusable: checked by the form, and again before
    /// deploying.
    pub fn validate(&self) -> Result<(), String> {
        if !vpn_api::is_valid_user_name(self.admin.trim()) {
            return Err(format!("the admin name may use {NAME_RULE}"));
        }
        if self.port == 0 {
            return Err("port must be 1-65535".into());
        }
        let version = self.version.trim();
        if version.is_empty() {
            return Err("choose the vpn-server version to install".into());
        }
        if !releases::is_valid_tag(version) {
            return Err(format!("{version:?} is not a release tag"));
        }
        Ok(())
    }
}

/// A freshly set up server: how to log in to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deployed {
    pub url: String,
    pub key: String,
    /// Certificate fingerprint, read over SSH and so trusted without asking.
    pub fingerprint: Option<String>,
}

/// The release build for `uname -m`, or `None` when there is none.
fn release_arch(uname: &str) -> Option<&'static str> {
    match uname.trim() {
        "x86_64" | "amd64" => Some("x86_64"),
        "aarch64" | "arm64" => Some("aarch64"),
        _ => None,
    }
}

/// Downloads the archive (`$2`) and `SHA256SUMS.txt` (`$3`), checks the archive's sum, and
/// extracts `$4/vpn-server` from it to `$1`.
const DOWNLOAD_SCRIPT: &str = r#"set -e
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
get() {
  if command -v curl >/dev/null 2>&1; then curl -fsSL --proto '=https' -o "$1" "$2"
  elif command -v wget >/dev/null 2>&1; then wget -q -O "$1" "$2"
  else echo "neither curl nor wget is installed" >&2; exit 1; fi
}
get "$dir/archive.tar.gz" "$2" || { echo "downloading $2 failed" >&2; exit 1; }
get "$dir/SHA256SUMS.txt" "$3" || { echo "downloading $3 failed" >&2; exit 1; }
expected="$(awk -v f="$4.tar.gz" '$2 == f || $2 == "*" f { print $1 }' "$dir/SHA256SUMS.txt")"
[ -n "$expected" ] || { echo "$4.tar.gz is not in the release's SHA256SUMS.txt" >&2; exit 1; }
actual="$(sha256sum "$dir/archive.tar.gz" | cut -d' ' -f1)"
[ "$actual" = "$expected" ] || { echo "$4.tar.gz: SHA-256 mismatch" >&2; exit 1; }
mkdir -p "$(dirname "$1")"
tar -xzf "$dir/archive.tar.gz" -O "$4/vpn-server" > "$1""#;

fn systemd_unit() -> String {
    format!(
        "[Unit]\nDescription=matswuuu-vpn server\nAfter=network-online.target\n\
         Wants=network-online.target\n\n[Service]\n\
         ExecStart={SERVER_BINARY} --data-dir {SERVER_DATA_DIR} serve\n\
         Restart=on-failure\nRestartSec=3\n\n[Install]\nWantedBy=multi-user.target\n"
    )
}

/// `sh -c script` with `args` as `$1`...; fails with the script's error output.
async fn script(runner: &Runner, script: &str, args: &[&str]) -> OpResult<String> {
    let mut all = vec!["-c".to_string(), script.to_string(), "sh".to_string()];
    all.extend(args.iter().map(std::string::ToString::to_string));
    let out = runner.run("sh", &all).await?;
    if !out.success() {
        return Err(failed(out.error_text()));
    }
    Ok(out.stdout)
}

/// Install `vpn-server` on `machine` as a systemd service, (re)initialize it with a new key
/// for `options.admin`, and start it. Reports each step through `progress`.
pub async fn deploy_server(
    machine: &SshMachine,
    known_hosts: &BTreeMap<String, String>,
    options: &DeployOptions,
    progress: impl Fn(String),
) -> OpResult<Deployed> {
    options.validate()?;
    let runner = connect(machine, known_hosts).await?;
    let result = deploy_steps(&runner, machine, options, &progress).await;
    runner.shell().close().await;
    result
}

async fn deploy_steps(
    runner: &Runner,
    machine: &SshMachine,
    options: &DeployOptions,
    progress: &impl Fn(String),
) -> OpResult<Deployed> {
    let new = format!("{SERVER_BINARY}.new");
    script(
        runner,
        "command -v systemctl >/dev/null 2>&1 || { echo 'vpn-server needs systemd' >&2; exit 1; }",
        &[],
    )
    .await?;
    let uname = script(runner, "uname -m", &[]).await?;
    let arch = release_arch(&uname).ok_or_else(|| {
        failed(format!(
            "there is no vpn-server build for {} machines (only {})",
            uname.trim(),
            releases::ARCHES.join(", ")
        ))
    })?;
    let tag = options.version.trim();
    let name = releases::archive_name(tag, arch);
    let url = releases::download_url(tag, &format!("{name}.tar.gz"));
    let sums = releases::download_url(tag, "SHA256SUMS.txt");
    progress(format!("downloading vpn-server {tag} ({arch})"));
    script(runner, DOWNLOAD_SCRIPT, &[&new, &url, &sums, &name]).await?;
    script(
        runner,
        r#"set -e
chmod 755 "$1"
"$1" --version >/dev/null 2>&1 || { echo "the vpn-server binary does not run on this machine ($(uname -m))" >&2; rm -f "$1"; exit 1; }
systemctl stop vpn-server >/dev/null 2>&1 || true
mv -f "$1" "$2""#,
        &[&new, SERVER_BINARY],
    )
    .await?;

    progress("initializing vpn-server".into());
    let host = machine.link_host();
    let listen = format!("0.0.0.0:{}", options.port);
    let mut args: Vec<String> = vec![
        "--data-dir".into(),
        SERVER_DATA_DIR.into(),
        "init".into(),
        "--listen".into(),
        listen,
        "--admin".into(),
        options.admin.trim().into(),
        "--new-admin-key".into(),
        "--json".into(),
    ];
    if let Some(host) = &host {
        args.extend(["--host".into(), host.clone()]);
    }
    let out = runner.run(SERVER_BINARY, &args).await?;
    if !out.success() {
        return Err(failed(out.error_text()));
    }
    let init: serde_json::Value = serde_json::from_str(&out.stdout)
        .map_err(|e| failed(format!("unexpected output of vpn-server init: {e}")))?;
    let key = init["key"]
        .as_str()
        .ok_or_else(|| failed("vpn-server init issued no key"))?
        .to_string();
    let fingerprint = init["fingerprint"].as_str().map(str::to_string);
    let scheme = if init["tls"].as_bool().unwrap_or(true) {
        "https"
    } else {
        "http"
    };

    progress("starting the vpn-server service".into());
    let out = runner
        .run_with_stdin(
            "sh",
            &[
                "-c".into(),
                r#"set -e; cat > "$1"; chmod 644 "$1""#.into(),
                "sh".into(),
                SERVER_UNIT.into(),
            ],
            systemd_unit().as_bytes(),
        )
        .await?;
    if !out.success() {
        return Err(failed(out.error_text()));
    }
    script(
        runner,
        r#"systemctl daemon-reload && systemctl enable vpn-server >/dev/null 2>&1 && systemctl restart vpn-server
sleep 1
systemctl is-active --quiet vpn-server || { journalctl -u vpn-server -n 20 --no-pager >&2; exit 1; }"#,
        &[],
    )
    .await?;
    let host = host.unwrap_or_else(|| "127.0.0.1".into());
    Ok(Deployed {
        url: format!("{scheme}://{}", vpn_api::endpoint(&host, options.port)),
        key,
        fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Auth;
    use crate::templates;
    use vpn_api::{ConnectorSettings, ConnectorType, InstallRequest, Protocol};

    #[test]
    fn templates_parse() {
        let parse = |protocol, json: &str| InstallRequest::from_json(protocol, json.as_bytes());
        for (name, json) in templates::XRAY {
            parse(Protocol::Xray, json).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        for (name, json) in templates::SINGBOX {
            parse(Protocol::SingBox, json).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        for (name, json) in templates::AMNEZIAWG {
            parse(Protocol::AmneziaWg, json).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        for (name, json) in templates::CONNECTORS {
            let kind = ConnectorType::from_file_name(name).unwrap();
            ConnectorSettings::from_json(kind, json.as_bytes())
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        assert!(parse(Protocol::Xray, "not json").is_err());
        assert!(parse(Protocol::AmneziaWg, r#"{"port": 1}"#).is_err());
    }

    #[test]
    fn deploy_helpers() {
        assert_eq!(release_arch("x86_64\n"), Some("x86_64"));
        assert_eq!(release_arch("aarch64"), Some("aarch64"));
        assert_eq!(release_arch("armv7l"), None);
        let options = DeployOptions {
            version: "v0.1.0".into(),
            port: 8443,
            admin: "admin".into(),
        };
        assert!(options.validate().is_ok());
        let bad_port = DeployOptions {
            port: 0,
            ..options.clone()
        };
        assert!(bad_port.validate().is_err());
        let no_version = DeployOptions {
            version: " ".into(),
            ..options.clone()
        };
        assert!(no_version.validate().is_err());
        let bad_version = DeployOptions {
            version: "v1; reboot".into(),
            ..options
        };
        assert!(bad_version.validate().is_err());
        let unit = systemd_unit();
        assert!(unit
            .contains("ExecStart=/usr/local/bin/vpn-server --data-dir /var/lib/vpn-server serve"));
    }

    #[tokio::test]
    async fn unreachable_machine_fails_cleanly() {
        // Port 1 on localhost: refused immediately.
        let machine = SshMachine {
            host: "127.0.0.1".into(),
            port: 1,
            user: "root".into(),
            auth: Auth::Password {
                password: "x".into(),
            },
            sudo: false,
        };
        let err = connect(&machine, &BTreeMap::new()).await.err().unwrap();
        assert!(
            matches!(err, OpError::Connect(ConnectError::Other(_))),
            "{err}"
        );
    }
}
