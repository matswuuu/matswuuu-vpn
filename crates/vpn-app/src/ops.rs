//! What the app does itself rather than through a vpn-server: checking server configs before
//! sending them, and setting up vpn-server on a machine over SSH. Free of UI types so it can
//! be tested on its own.

use std::collections::BTreeMap;

use vpn_api::runner::ssh_client::{ConnectError, SshSession};
use vpn_api::runner::{CommandRunner, RemoteRunner};
use vpn_api::singbox::SingBoxServerSettings;
use vpn_api::{
    ApiError, BackendError, ConnectorType, InstallRequest, Protocol, XrayServerSettings,
};

use crate::store::SshMachine;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpError {
    Connect(ConnectError),
    /// A vpn-server node's SSH host key is not trusted yet.
    NodeHostKey {
        node: String,
        endpoint: String,
        fingerprint: String,
    },
    /// First connection to a vpn-server with a self-signed certificate.
    UnknownCert {
        endpoint: String,
        fingerprint: String,
    },
    Failed(String),
}

impl std::fmt::Display for OpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect(e) => e.fmt(f),
            Self::NodeHostKey {
                endpoint,
                fingerprint,
                ..
            } => write!(f, "{endpoint}: unknown host key {fingerprint}"),
            Self::UnknownCert {
                endpoint,
                fingerprint,
            } => write!(f, "{endpoint}: unknown certificate {fingerprint}"),
            Self::Failed(msg) => f.write_str(msg),
        }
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

/// Parse a server settings file of `protocol` (before connecting, so typos fail fast).
pub fn install_request(protocol: Protocol, json: &str) -> OpResult<InstallRequest> {
    let bytes = json.as_bytes();
    Ok(match protocol {
        Protocol::Xray => InstallRequest::Xray {
            config: XrayServerSettings::from_json(bytes)?,
        },
        Protocol::SingBox => InstallRequest::SingBox {
            config: SingBoxServerSettings::from_json(bytes)?,
        },
        other => return Err(ApiError::UnsupportedProtocol(other).into()),
    })
}

/// The connector type a settings file name is for: its prefix, as in `configs/connectors`.
pub fn connector_type_of(file_name: &str) -> Option<ConnectorType> {
    [
        ("socks5-", ConnectorType::Socks5),
        ("interface-", ConnectorType::Interface),
        ("vless-kcp-", ConnectorType::VlessKcp),
        ("vless-", ConnectorType::Vless),
    ]
    .into_iter()
    .find(|(prefix, _)| file_name.starts_with(prefix))
    .map(|(_, kind)| kind)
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

/// A freshly set up server: how to log in to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deployed {
    pub url: String,
    pub key: String,
    /// Certificate fingerprint, read over SSH and so trusted without asking.
    pub fingerprint: Option<String>,
}

fn is_url(s: &str) -> bool {
    let s = s.trim().to_ascii_lowercase();
    s.starts_with("https://") || s.starts_with("http://")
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
    all.extend(args.iter().map(|a| a.to_string()));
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
    if !vpn_server::api::valid_user_name(options.admin.trim()) {
        return Err(failed(
            "the admin name may use letters, digits, '.', '_', '@' and '-'",
        ));
    }
    if options.port == 0 {
        return Err(failed("port must be 1-65535"));
    }
    let upload = if is_url(&options.binary) {
        if !options
            .binary
            .trim()
            .to_ascii_lowercase()
            .starts_with("https://")
        {
            return Err(failed(
                "download vpn-server over https://: it runs as root on the machine",
            ));
        }
        None
    } else {
        let path = options.binary.trim();
        if path.is_empty() {
            return Err(failed(
                "give a download URL for vpn-server or the path of a vpn-server binary on this device",
            ));
        }
        Some(std::fs::read(path).map_err(|e| failed(format!("reading {path}: {e}")))?)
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
    match upload {
        Some(bytes) => {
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
        }
        None => {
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
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host
    };
    Ok(Deployed {
        url: format!("{scheme}://{host}:{}", options.port),
        key,
        fingerprint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Auth;
    use crate::templates;
    use vpn_api::ConnectorSettings;

    #[test]
    fn templates_parse() {
        for (name, json) in templates::XRAY {
            install_request(Protocol::Xray, json).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        for (name, json) in templates::SINGBOX {
            install_request(Protocol::SingBox, json).unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        for (name, json) in templates::CONNECTORS {
            let kind = connector_type_of(name).unwrap();
            ConnectorSettings::from_json(kind, json.as_bytes())
                .unwrap_or_else(|e| panic!("{name}: {e}"));
        }
        assert!(install_request(Protocol::Xray, "not json").is_err());
        assert!(install_request(Protocol::AmneziaWg, "{}").is_err());
    }

    #[test]
    fn deploy_helpers() {
        assert!(is_url("https://example.com/vpn-server-{arch}"));
        assert!(is_url(" HTTP://x"));
        assert!(!is_url("/home/me/vpn-server"));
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
