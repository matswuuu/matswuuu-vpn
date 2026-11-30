//! What the app does itself rather than through a vpn-server: checking server configs before
//! sending them, and setting up vpn-server on a machine over SSH. Free of UI types so it can
//! be tested on its own.

use std::collections::BTreeMap;

use vpn_api::runner::ssh_client::{ConnectError, SshSession};
use vpn_api::runner::{CommandRunner, RemoteRunner};
use vpn_api::{ApiError, BackendError};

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
    /// `https://...` (`{arch}` is replaced with the machine's `uname -m`) to download it on
    /// the machine, or a file on this device to upload.
    pub binary: String,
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
        if self.binary.trim().is_empty() {
            return Err(
                "give a download URL for vpn-server or the path of a vpn-server binary on this \
                 device"
                    .into(),
            );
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

/// `https` or `http` when `s` is a download URL.
fn url_scheme(s: &str) -> Option<&'static str> {
    let s = s.trim().to_ascii_lowercase();
    ["https", "http"]
        .into_iter()
        .find(|scheme| s.strip_prefix(scheme).is_some_and(|r| r.starts_with("://")))
}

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
    let upload = match url_scheme(&options.binary) {
        Some("https") => None,
        Some(_) => {
            return Err(failed(
                "download vpn-server over https://: it runs as root on the machine",
            ))
        }
        None => {
            let path = options.binary.trim();
            Some(std::fs::read(path).map_err(|e| failed(format!("reading {path}: {e}")))?)
        }
    };
    let runner = connect(machine, known_hosts).await?;
    let result = deploy_steps(&runner, machine, options, upload, &progress).await;
    runner.shell().close().await;
    result
}

async fn deploy_steps(
    runner: &Runner,
    machine: &SshMachine,
    options: &DeployOptions,
    upload: Option<Vec<u8>>,
    progress: &impl Fn(String),
) -> OpResult<Deployed> {
    let new = format!("{SERVER_BINARY}.new");
    script(
        runner,
        "command -v systemctl >/dev/null 2>&1 || { echo 'vpn-server needs systemd' >&2; exit 1; }",
        &[],
    )
    .await?;
    if let Some(bytes) = upload {
        progress(format!("uploading vpn-server ({} KiB)", bytes.len() / 1024));
        let out = runner
            .run_with_stdin(
                "sh",
                &[
                    "-c".into(),
                    r#"set -e; mkdir -p "$(dirname "$1")"; cat > "$1""#.into(),
                    "sh".into(),
                    new.clone(),
                ],
                &bytes,
            )
            .await?;
        if !out.success() {
            return Err(failed(out.error_text()));
        }
    } else {
        let arch = script(runner, "uname -m", &[]).await?.trim().to_string();
        let url = options.binary.trim().replace("{arch}", &arch);
        progress(format!("downloading {url}"));
        script(
            runner,
            r#"set -e
    mkdir -p "$(dirname "$1")"
    if command -v curl >/dev/null 2>&1; then curl -fsSL -o "$1" "$2"
    elif command -v wget >/dev/null 2>&1; then wget -q -O "$1" "$2"
    else echo "neither curl nor wget is installed" >&2; exit 1; fi"#,
            &[&new, &url],
        )
        .await?;
    }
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
        assert_eq!(
            url_scheme("https://example.com/vpn-server-{arch}"),
            Some("https")
        );
        assert_eq!(url_scheme(" HTTP://x"), Some("http"));
        assert_eq!(url_scheme("/home/me/vpn-server"), None);
        assert_eq!(url_scheme("httpsx://x"), None);
        let options = DeployOptions {
            binary: "https://example.com/vpn-server".into(),
            port: 8443,
            admin: "admin".into(),
        };
        assert!(options.validate().is_ok());
        let bad_port = DeployOptions {
            port: 0,
            ..options.clone()
        };
        assert!(bad_port.validate().is_err());
        let no_binary = DeployOptions {
            binary: " ".into(),
            ..options
        };
        assert!(no_binary.validate().is_err());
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
