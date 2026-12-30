//! What the app does itself rather than through a vpn-server: checking server configs before
//! sending them, and setting up vpn-server on a machine over SSH. Free of UI types so it can
//! be tested on its own.

use std::collections::BTreeMap;

use vpn_api::runner::ssh_client::{ConnectError, SshSession};
use vpn_api::runner::{CommandRunner, RemoteRunner};
use vpn_api::{firewall, ApiError, BackendError};
use vpn_i18n::tr;

use crate::progress::Progress;
use crate::releases;
use crate::store::SshMachine;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OpError {
    #[error(transparent)]
    Connect(ConnectError),
    /// A vpn-server node's SSH host key is not trusted yet.
    #[error("{}", tr!("{endpoint}: unknown host key {fingerprint}"))]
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
    tr!("{endpoint}: unknown certificate {fingerprint}")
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

/// The steps [`deploy_server`] reports: connect, download, initialize, start.
pub const DEPLOY_STEPS: u32 = 4;
/// The steps [`upgrade_server`] reports: connect, download, restart.
pub const UPGRADE_STEPS: u32 = 3;

/// Where `deploy_server` puts things on the machine.
pub const SERVER_BINARY: &str = "/usr/local/bin/vpn-server";
pub const SERVER_DATA_DIR: &str = "/var/lib/vpn-server";
const SERVER_UNIT: &str = "/etc/systemd/system/vpn-server.service";

/// Where the machine downloads vpn-server from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerSource {
    /// The build in the GitHub release with this tag, checked against its `SHA256SUMS.txt`.
    Release(String),
    /// A vpn-server binary, or a `.tar.gz`/`.tgz` archive with one, at an http(s) URL.
    /// [`ARCH_PLACEHOLDER`] in it becomes the machine's architecture.
    Url {
        url: String,
        /// The SHA-256 of the downloaded file, in hex, checked when given.
        sha256: Option<String>,
    },
}

/// What a custom binary URL may contain to download the build for the machine's architecture.
pub const ARCH_PLACEHOLDER: &str = "{arch}";

/// How to set up `vpn-server` on a machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeployOptions {
    pub source: ServerSource,
    pub port: u16,
}

/// Why `url` can't be downloaded from, if it can't.
fn binary_url_error(url: &str) -> Option<String> {
    if url.is_empty() {
        return Some(tr!("enter the URL of the vpn-server binary"));
    }
    if url.len() > 2048 || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Some(tr!("the binary URL is too long or has spaces in it"));
    }
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return Some(tr!("the binary URL must start with https:// or http://"));
    };
    if rest.is_empty() || rest.starts_with(['/', '?', '#']) {
        return Some(tr!("the binary URL has no host"));
    }
    None
}

/// Whether the file at `url` is a gzipped tar archive, going by its path.
fn is_archive_url(url: &str) -> bool {
    let path = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .to_ascii_lowercase();
    path.ends_with(".tar.gz") || path.ends_with(".tgz")
}

impl DeployOptions {
    /// Problems that make the options unusable: checked by the form, and again before
    /// deploying.
    // korsai-ignore[stringly-error]: its callers put the message on the deploy form or the operation's error as is; none tells failures apart
    pub fn validate(&self) -> Result<(), String> {
        if self.port == 0 {
            return Err(tr!("port must be 1-65535"));
        }
        match &self.source {
            ServerSource::Release(version) => {
                let version = version.trim();
                if version.is_empty() {
                    return Err(tr!("choose the vpn-server version to install"));
                }
                if !releases::is_valid_tag(version) {
                    return Err(tr!("{version:?} is not a release tag"));
                }
            }
            ServerSource::Url { url, sha256 } => {
                if let Some(e) = binary_url_error(url) {
                    return Err(e);
                }
                if let Some(sum) = sha256 {
                    if sum.len() != 64 || !sum.chars().all(|c| c.is_ascii_hexdigit()) {
                        return Err(tr!("a SHA-256 is 64 hexadecimal digits"));
                    }
                }
            }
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

/// Downloads `$2` and, if `$3` is not empty, checks that its SHA-256 is `$3`. Then puts it at
/// `$1`: as is when `$4` is `binary`, else the first `vpn-server` file in the `.tar.gz`.
const DOWNLOAD_URL_SCRIPT: &str = r#"set -e
dir="$(mktemp -d)"
trap 'rm -rf "$dir"' EXIT
if command -v curl >/dev/null 2>&1; then curl -fsSL --proto '=http,https' --connect-timeout 10 -o "$dir/download" "$2" || { echo "downloading $2 failed" >&2; exit 1; }
elif command -v wget >/dev/null 2>&1; then wget -q -T 10 -O "$dir/download" "$2" || { echo "downloading $2 failed" >&2; exit 1; }
else echo "neither curl nor wget is installed" >&2; exit 1; fi
if [ -n "$3" ]; then
  actual="$(sha256sum "$dir/download" | cut -d' ' -f1)"
  [ "$actual" = "$3" ] || { echo "SHA-256 mismatch: the download's is $actual" >&2; exit 1; }
fi
mkdir -p "$(dirname "$1")"
if [ "$4" = binary ]; then
  cp "$dir/download" "$1"
else
  tar -tzf "$dir/download" > "$dir/list" 2>/dev/null || { echo "$2 is not a .tar.gz archive" >&2; exit 1; }
  member="$(awk '!found && ($0 == "vpn-server" || $0 ~ /\/vpn-server$/) { print; found = 1 }' "$dir/list")"
  [ -n "$member" ] || { echo "there is no vpn-server file in $2" >&2; exit 1; }
  tar -xzf "$dir/download" -O "$member" > "$1"
fi"#;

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

/// Download vpn-server from `source` to `new` on the machine (not checked to run yet).
async fn download(
    runner: &Runner,
    source: &ServerSource,
    new: &str,
    progress: &Progress,
) -> OpResult<()> {
    let uname = script(runner, "uname -m", &[]).await?;
    match source {
        ServerSource::Release(tag) => {
            let arch = release_arch(&uname).ok_or_else(|| {
                failed(tr!(
                    "there is no vpn-server build for {} machines (only {})",
                    uname.trim(),
                    releases::ARCHES.join(", ")
                ))
            })?;
            let tag = tag.trim();
            let name = releases::archive_name(tag, arch);
            let url = releases::download_url(tag, &format!("{name}.tar.gz"));
            let sums = releases::download_url(tag, "SHA256SUMS.txt");
            progress.step(tr!("Downloading vpn-server {tag} ({arch})"));
            script(
                runner,
                releases::DOWNLOAD_SCRIPT,
                &[new, &url, &sums, &name],
            )
            .await?;
        }
        ServerSource::Url { url, sha256 } => {
            let arch = release_arch(&uname).unwrap_or(uname.trim());
            let url = url.replace(ARCH_PLACEHOLDER, arch);
            let kind = if is_archive_url(&url) {
                "archive"
            } else {
                "binary"
            };
            let sum = sha256.as_deref().unwrap_or_default().to_ascii_lowercase();
            progress.step(tr!("Downloading vpn-server from {url}"));
            script(runner, DOWNLOAD_URL_SCRIPT, &[new, &url, &sum, kind]).await?;
        }
    }
    Ok(())
}

/// Where Let's Encrypt connects for its HTTP-01 challenges.
pub const ACME_PORT: u16 = 80;

/// `vpn-server init` with a new admin key, listening on `port`, with a self-signed
/// certificate for `host` and, with `acme`, a certificate from Let's Encrypt for it.
fn init_args(port: u16, host: Option<&str>, acme: Option<&str>) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "--data-dir".into(),
        SERVER_DATA_DIR.into(),
        "init".into(),
        "--listen".into(),
        format!("0.0.0.0:{port}"),
        "--new-admin-key".into(),
        "--json".into(),
    ];
    if let Some(host) = host {
        args.extend(["--host".into(), host.into()]);
    }
    if let Some(name) = acme {
        args.extend(["--acme-domain".into(), name.into()]);
    }
    args
}

/// Whether a vpn-server `config.json` has the default TLS, a self-signed certificate; also
/// when there is no config yet. Anything else was set up by hand and stays.
fn is_default_tls(config: &str) -> bool {
    if config.trim().is_empty() {
        return true;
    }
    let Ok(config) = serde_json::from_str::<serde_json::Value>(config) else {
        return false;
    };
    config.get("tls").is_none_or(|tls| {
        tls.get("mode").and_then(serde_json::Value::as_str) == Some("self-signed")
    })
}

/// [`is_default_tls`] of the server on the machine; `false` if its config can't be read.
async fn has_default_tls(runner: &Runner) -> bool {
    let config_path = format!("{SERVER_DATA_DIR}/config.json");
    script(
        runner,
        r#"if [ -e "$1" ]; then cat "$1"; fi"#,
        &[&config_path],
    )
    .await
    .is_ok_and(|config| is_default_tls(&config))
}

/// Install `vpn-server` on `machine` as a systemd service, (re)initialize it with a new key
/// for its `admin` account, and start it. Reports its [`DEPLOY_STEPS`] steps through `progress`.
pub async fn deploy_server(
    machine: &SshMachine,
    known_hosts: &BTreeMap<String, String>,
    options: &DeployOptions,
    progress: &Progress,
) -> OpResult<Deployed> {
    options.validate()?;
    progress.step(tr!("Connecting to {} over SSH", machine.endpoint()));
    let runner = connect(machine, known_hosts).await?;
    let result = deploy_steps(&runner, machine, options, progress).await;
    runner.shell().close().await;
    result
}

async fn deploy_steps(
    runner: &Runner,
    machine: &SshMachine,
    options: &DeployOptions,
    progress: &Progress,
) -> OpResult<Deployed> {
    let new = format!("{SERVER_BINARY}.new");
    script(
        runner,
        "command -v systemctl >/dev/null 2>&1 || { echo 'vpn-server needs systemd' >&2; exit 1; }",
        &[],
    )
    .await?;
    download(runner, &options.source, &new, progress).await?;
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

    progress.step(tr!("Initializing vpn-server"));
    let host = machine.link_host();
    // VPN apps fetch subscriptions only over HTTPS with a certificate from a public CA, so
    // the server asks Let's Encrypt for one for its address. TLS settings made by hand stay.
    let mut acme = match &host {
        Some(h) if vpn_server::util::certifiable(h) && has_default_tls(runner).await => {
            Some(h.as_str())
        }
        _ => None,
    };
    let mut out = runner
        .run(
            SERVER_BINARY,
            &init_args(options.port, host.as_deref(), acme),
        )
        .await?;
    if !out.success() {
        if let Some(name) = acme.take() {
            // An older vpn-server, which can't get a certificate for an IP address.
            progress.note(tr!(
                "vpn-server keeps its self-signed certificate, so VPN apps won't fetch \
                 subscriptions from it: getting one from Let's Encrypt for {name} failed ({})",
                out.error_text()
            ));
            out = runner
                .run(
                    SERVER_BINARY,
                    &init_args(options.port, host.as_deref(), None),
                )
                .await?;
        }
    }
    if !out.success() {
        return Err(failed(out.error_text()));
    }
    let init: serde_json::Value = serde_json::from_str(&out.stdout)
        .map_err(|e| failed(tr!("unexpected output of vpn-server init: {e}")))?;
    let key = init["key"]
        .as_str()
        .ok_or_else(|| failed(tr!("vpn-server init issued no key")))?
        .to_string();
    let fingerprint = init["fingerprint"].as_str().map(str::to_string);
    let scheme = if init["tls"].as_bool().unwrap_or(true) {
        "https"
    } else {
        "http"
    };

    progress.step(tr!("Starting the vpn-server service"));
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
    // Clients reach it from outside, and Let's Encrypt checks the address on port 80: let
    // them through the machine's own firewall. A firewall at the provider (security group,
    // cloud firewall) is out of reach from here.
    let mut ports = vec![options.port];
    if let Some(name) = acme {
        ports.push(ACME_PORT);
        progress.note(tr!(
            "vpn-server gets its certificate for {name} from Let's Encrypt (VPN apps need it to \
             fetch subscriptions): TCP port {ACME_PORT} must reach the machine"
        ));
    }
    for port in ports {
        match firewall::open_ports(runner, &[(port.into(), firewall::Proto::Tcp)]).await {
            Ok(opened) => {
                if !opened.is_empty() {
                    progress.note(tr!("Opened TCP port {port} in {}", opened.join(", ")));
                }
            }
            Err(e) => progress.note(tr!(
                "opening TCP port {port} in the firewall failed: {}",
                firewall::failure_reason(&e)
            )),
        }
    }
    let host = host.unwrap_or_else(|| "127.0.0.1".into());
    Ok(Deployed {
        url: format!("{scheme}://{}", vpn_api::endpoint(&host, options.port)),
        key,
        fingerprint,
    })
}

/// Prints the binary the `vpn-server` systemd service runs (`$1` if it doesn't say); fails if
/// there is no such service.
const FIND_SERVER_SCRIPT: &str = r#"command -v systemctl >/dev/null 2>&1 || { echo 'vpn-server needs systemd' >&2; exit 1; }
systemctl cat vpn-server >/dev/null 2>&1 || { echo 'there is no vpn-server service on this machine: is this where the server runs?' >&2; exit 1; }
bin="$(systemctl show -p ExecStart --value vpn-server | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -n 1)"
printf '%s\n' "${bin:-$1}""#;

/// Puts the new binary `$1` in place of `$2` (keeping the old one as `$2.previous`), restarts
/// the service and prints the version that runs now.
const REPLACE_SERVER_SCRIPT: &str = r#"set -e
chmod 755 "$1"
"$1" --version >/dev/null 2>&1 || { echo "the vpn-server binary does not run on this machine ($(uname -m))" >&2; rm -f "$1"; exit 1; }
rm -f "$2.previous"
ln "$2" "$2.previous" 2>/dev/null || true
mv -f "$1" "$2"
systemctl restart vpn-server
sleep 1
systemctl is-active --quiet vpn-server || { journalctl -u vpn-server -n 20 --no-pager >&2; exit 1; }
"$2" --version"#;

/// Replace the vpn-server binary on `machine` with the one from `source` and restart the
/// service: for servers too old to update themselves. Its data (keys, certificate, everything
/// it keeps) stays as it is. Returns what the new binary says its version is.
pub async fn upgrade_server(
    machine: &SshMachine,
    known_hosts: &BTreeMap<String, String>,
    source: &ServerSource,
    progress: &Progress,
) -> OpResult<String> {
    progress.step(tr!("Connecting to {} over SSH", machine.endpoint()));
    let runner = connect(machine, known_hosts).await?;
    let result = async {
        let binary = script(&runner, FIND_SERVER_SCRIPT, &[SERVER_BINARY]).await?;
        let binary = binary.trim();
        if !binary.starts_with('/') || binary.contains(char::is_whitespace) {
            return Err(failed(tr!(
                "the vpn-server service runs {binary:?}, not a binary this app can replace"
            )));
        }
        let new = format!("{binary}.new");
        download(&runner, source, &new, progress).await?;
        progress.step(tr!("Restarting the vpn-server service"));
        let version = script(&runner, REPLACE_SERVER_SCRIPT, &[&new, binary]).await?;
        Ok(version.trim().to_string())
    }
    .await;
    runner.shell().close().await;
    result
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
            source: ServerSource::Release("v0.1.0".into()),
            port: 8443,
        };
        assert!(options.validate().is_ok());
        let bad_port = DeployOptions {
            port: 0,
            ..options.clone()
        };
        assert!(bad_port.validate().is_err());
        let with = |source| DeployOptions {
            source,
            ..options.clone()
        };
        assert!(with(ServerSource::Release(" ".into())).validate().is_err());
        assert!(with(ServerSource::Release("v1; reboot".into()))
            .validate()
            .is_err());

        let url = |url: &str, sha256: Option<&str>| {
            with(ServerSource::Url {
                url: url.into(),
                sha256: sha256.map(str::to_string),
            })
            .validate()
        };
        let sum = "ab".repeat(32);
        assert!(url("https://example.com/vpn-server-{arch}", None).is_ok());
        assert!(url("http://10.0.0.1:8000/vpn-server.tar.gz", Some(&sum)).is_ok());
        assert!(url("", None).is_err());
        assert!(url("ftp://example.com/vpn-server", None).is_err());
        assert!(url("https://", None).is_err());
        assert!(url("https://example.com/a b", None).is_err());
        assert!(url("https://example.com/x", Some("abc")).is_err());
        assert!(url("https://example.com/x", Some(&"zz".repeat(32))).is_err());

        assert!(is_archive_url("https://x/vpn-server.tar.gz?token=1"));
        assert!(is_archive_url("https://x/VPN.TGZ"));
        assert!(!is_archive_url("https://x/vpn-server"));
        assert!(!is_archive_url("https://x/a.tar.gz.sig"));
        let unit = systemd_unit();
        assert!(unit
            .contains("ExecStart=/usr/local/bin/vpn-server --data-dir /var/lib/vpn-server serve"));
    }

    #[test]
    fn init_asks_for_a_ca_certificate_only_over_the_default_tls() {
        let args = init_args(8443, Some("203.0.113.10"), Some("203.0.113.10"));
        let tail = &args[args.len() - 4..];
        assert_eq!(
            tail,
            ["--host", "203.0.113.10", "--acme-domain", "203.0.113.10"]
        );
        assert!(args.contains(&"0.0.0.0:8443".to_string()));
        assert!(!init_args(8443, Some("h"), None).contains(&"--acme-domain".to_string()));

        assert!(is_default_tls(""));
        assert!(is_default_tls(r#"{"listen":"0.0.0.0:8443"}"#));
        assert!(is_default_tls(r#"{"tls":{"mode":"self-signed"}}"#));
        assert!(!is_default_tls(
            r#"{"tls":{"mode":"acme","domains":["vpn.example.com"]}}"#
        ));
        assert!(!is_default_tls(
            r#"{"tls":{"mode":"files","cert":"/c","key":"/k"}}"#
        ));
        assert!(!is_default_tls(r#"{"tls":{"mode":"none"}}"#));
        assert!(!is_default_tls("not json"));
    }

    #[test]
    #[ignore = "needs sh"]
    fn scripts_are_valid_sh() {
        for script in [
            DOWNLOAD_URL_SCRIPT,
            firewall::OPEN_PORTS_SCRIPT,
            FIND_SERVER_SCRIPT,
            REPLACE_SERVER_SCRIPT,
        ] {
            let ok = std::process::Command::new("sh")
                .args(["-n", "-c", script])
                .status()
                .unwrap()
                .success();
            assert!(ok, "{script}");
        }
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
