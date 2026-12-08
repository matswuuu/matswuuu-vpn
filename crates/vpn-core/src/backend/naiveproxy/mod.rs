//! The NaiveProxy server, without sing-box: [Caddy](https://caddyserver.com) with
//! [klzgrad's forwardproxy plugin](https://github.com/klzgrad/forwardproxy), the naive fork
//! that pads HTTP/2 and HTTP/3 CONNECT tunnels like the naive client does. It runs as
//! `naiveproxy.service` from a Caddyfile at [`DEFAULT_CONFIG_PATH`]; Caddy gets the site's
//! certificate for the domain over ACME itself.

use std::path::PathBuf;
use vpn_i18n::tr;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::backend::firewall::{self, PortRange, Proto};
use crate::backend::service::{self, ConfigCheck, Package};
use crate::backend::template::{self, is_placeholder_like};
use crate::backend::uri::{pct, url_host};
use crate::backend::{
    check_running, keys, validate_host, validate_user, ClientConfig, Connector, ConnectorSide,
    Protocol, VpnBackend,
};
use crate::error::{config_err, BackendError};
use crate::runner::{CommandRunner, SystemRunner};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/naiveproxy/Caddyfile";
/// Port the Caddyfile serves HTTPS on unless the settings say otherwise.
pub const DEFAULT_PORT: u16 = 443;

/// Backend name, also the systemd unit and the config directory's name.
const NAME: &str = Protocol::NaiveProxy.name();
const SERVICE: &str = "naiveproxy";
/// The Caddy binary, installed by the install script (not `caddy`, which a server may run for
/// its own sites).
const BINARY: &str = "caddy-naive";

const PACKAGE: Package = Package {
    name: NAME,
    check: "command -v caddy-naive",
    // The release this project pins (klzgrad/forwardproxy's prebuilt Caddy).
    install_check: Some("caddy-naive version 2>/dev/null | grep -q '^v2.11.7 '"),
    install_script: include_str!("../../../resources/naiveproxy/install.sh"),
    uninstall_script: include_str!("../../../resources/naiveproxy/uninstall.sh"),
};

pub struct NaiveProxyBackend<R: CommandRunner> {
    runner: R,
    config_path: PathBuf,
    server_host: String,
    lock: tokio::sync::Mutex<()>,
}

impl NaiveProxyBackend<SystemRunner> {
    pub fn new(server_host: impl Into<String>) -> Self {
        Self::with_runner(SystemRunner, DEFAULT_CONFIG_PATH, server_host)
    }
}

impl<R: CommandRunner> NaiveProxyBackend<R> {
    pub fn with_runner(
        runner: R,
        config_path: impl Into<PathBuf>,
        server_host: impl Into<String>,
    ) -> Self {
        Self {
            runner,
            config_path: config_path.into(),
            server_host: server_host.into(),
            lock: tokio::sync::Mutex::new(()),
        }
    }

    async fn read_config(&self) -> Result<String, BackendError> {
        self.read_config_if_exists()
            .await?
            .ok_or_else(|| service::config_not_found(NAME, &self.config_path))
    }

    async fn read_config_if_exists(&self) -> Result<Option<String>, BackendError> {
        match self.runner.read_file(&self.config_path).await? {
            Some(bytes) => Ok(Some(String::from_utf8(bytes).map_err(|e| {
                config_err(tr!("naiveproxy config {}: {e}", self.config_path.display()))
            })?)),
            None => Ok(None),
        }
    }

    /// The installed Caddyfile with user passwords hidden (see [`redact`](crate::backend::redact)).
    pub async fn redacted_config(&self) -> Result<String, BackendError> {
        let hidden = crate::backend::redact::HIDDEN;
        Ok(self
            .read_config()
            .await?
            .lines()
            .map(|line| match auth_line(line) {
                Some((user, _, _)) => format!("basic_auth {user} {hidden}"),
                None => line.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n"))
    }

    /// Write `caddyfile` to a temp file, check it with `caddy validate`, then move it into
    /// place and restart the service. A Caddyfile Caddy rejects never replaces the live one.
    async fn apply_config(&self, caddyfile: &str) -> Result<(), BackendError> {
        let target = self.runner.canonicalize(&self.config_path).await;
        let tmp = target.with_extension("tmp");
        let check = ConfigCheck {
            label: "caddy validate",
            program: BINARY,
            args: vec![
                "validate".to_string(),
                "--config".to_string(),
                tmp.to_string_lossy().into_owned(),
                "--adapter".to_string(),
                "caddyfile".to_string(),
            ],
        };
        service::replace_file(
            &self.runner,
            &target,
            &tmp,
            caddyfile.as_bytes(),
            &target,
            Some(check),
        )
        .await?;
        service::systemctl(&self.runner, "restart", SERVICE).await?;
        check_running(&self.runner, SERVICE).await
    }

    /// Install Caddy if needed and write `settings` as the Caddyfile (see
    /// [`VpnBackend::install`]). Users of the installed Caddyfile are kept (with their
    /// passwords) unless the settings list them again, then the site's ports are opened in
    /// the firewall.
    pub async fn install_settings(
        &self,
        settings: &NaiveProxyServerSettings,
    ) -> Result<Vec<String>, BackendError> {
        settings.validate()?;
        PACKAGE.install(&self.runner).await?;
        let _guard = self.lock.lock().await;

        let existing = self.read_config_if_exists().await?;
        let previous = existing.as_deref().map(users_in).unwrap_or_default();
        let users = settings.resolve_users(&previous)?;
        users.iter().try_for_each(NaiveUser::validate)?;
        let caddyfile = settings.caddyfile(&users);
        service::systemctl(&self.runner, "enable", SERVICE).await?;
        self.apply_config(&caddyfile).await?;
        // HTTPS, its HTTP/3 side, and 80 for the ACME HTTP challenge.
        let ports = firewall::dedup(vec![
            (PortRange::from(settings.port), Proto::Tcp),
            (PortRange::from(settings.port), Proto::Udp),
            (PortRange::from(80), Proto::Tcp),
        ]);
        Ok(firewall::open_and_report(&self.runner, &ports).await)
    }
}

/// The `basic_auth` line of a Caddyfile: `(username, password, indentation)`, with the
/// password as the file has it (maybe quoted).
fn auth_line(line: &str) -> Option<(&str, &str, &str)> {
    let indent = &line[..line.len() - line.trim_start().len()];
    let mut words = line.split_whitespace();
    match (words.next(), words.next(), words.next(), words.next()) {
        (Some("basic_auth"), Some(user), Some(pass), None) => Some((user, pass, indent)),
        _ => None,
    }
}

/// The `basic_auth` users of a Caddyfile, in order.
pub fn users_in(caddyfile: &str) -> Vec<NaiveUser> {
    caddyfile
        .lines()
        .filter_map(auth_line)
        .map(|(username, password, _)| NaiveUser {
            username: username.to_string(),
            password: password.to_string(),
        })
        .collect()
}

/// The HTTPS port of a Caddyfile: the one of its site address, `:PORT, domain`.
fn port_in(caddyfile: &str) -> Option<u16> {
    caddyfile.lines().find_map(|line| {
        let rest = line.trim().strip_prefix(':')?;
        let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
        let after = &rest[digits.len()..];
        if !after.starts_with(',') {
            return None;
        }
        digits.parse().ok()
    })
}

/// `caddyfile` with its `basic_auth` lines replaced by one per user in `users`. The first
/// one's place is kept, or, without any, they go at the top of the `forward_proxy` block.
fn with_users(caddyfile: &str, users: &[NaiveUser]) -> Result<String, BackendError> {
    let lines: Vec<&str> = caddyfile.lines().collect();
    let insert_at = match lines.iter().position(|l| auth_line(l).is_some()) {
        Some(i) => i,
        None => lines
            .iter()
            .position(|l| l.trim() == "forward_proxy {")
            .map(|i| i + 1)
            .ok_or_else(|| config_err(tr!("naiveproxy config has no forward_proxy block")))?,
    };
    let indent = auth_line(lines[insert_at]).map_or("\t\t", |(_, _, indent)| indent);
    let mut out: Vec<String> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if i == insert_at {
            for u in users {
                out.push(format!("{indent}basic_auth {} {}", u.username, u.password));
            }
        }
        if auth_line(line).is_none() {
            out.push(line.to_string());
        }
    }
    Ok(format!("{}\n", out.join("\n")))
}

/// A user of the naive server: the HTTP basic auth login of the proxy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NaiveUser {
    pub username: String,
    pub password: String,
}

impl NaiveUser {
    fn validate(&self) -> Result<(), BackendError> {
        validate_user(&self.username)?;
        let bad = self.password.is_empty()
            || self.password.chars().any(|c| {
                c.is_whitespace() || c.is_control() || matches!(c, '"' | '\\' | '#' | '{' | '}')
            });
        if bad {
            return Err(config_err(tr!(
                "user {:?}: the password must be non-empty, without spaces, quotes, backslashes, # or braces",
                self.username
            )));
        }
        Ok(())
    }
}

/// Server settings for [`NaiveProxyBackend::install_settings`]: what the Caddyfile is
/// written from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NaiveProxyServerSettings {
    /// The domain clients connect to. Caddy gets its certificate for it over ACME, so it
    /// must point at the server.
    pub domain: String,
    /// ACME account email.
    pub email: Option<String>,
    /// HTTPS port.
    pub port: u16,
    /// Answer probes (requests without credentials) with 404 rather than a proxy error.
    pub probe_resistance: bool,
    /// ACME CA directory URL, e.g. Let's Encrypt's staging one while testing.
    pub acme_ca: Option<String>,
    /// Users to install with; their passwords may be `{{RANDOM_PASSWORD}}`.
    pub users: Vec<NaiveUser>,
}

impl Default for NaiveProxyServerSettings {
    fn default() -> Self {
        Self {
            domain: String::new(),
            email: None,
            port: DEFAULT_PORT,
            probe_resistance: true,
            acme_ca: None,
            users: Vec::new(),
        }
    }
}

impl NaiveProxyServerSettings {
    pub fn from_value(config: Value) -> Result<Self, BackendError> {
        serde_json::from_value(config).map_err(|e| config_err(tr!("naiveproxy settings: {e}")))
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, BackendError> {
        serde_json::from_slice(bytes).map_err(|e| config_err(tr!("naiveproxy settings: {e}")))
    }

    /// Structural checks that don't need the server.
    pub fn validate(&self) -> Result<(), BackendError> {
        if self.domain.is_empty() {
            return Err(config_err(tr!(
                "naiveproxy settings need a \"domain\": Caddy gets the certificate for it over ACME"
            )));
        }
        validate_host(&self.domain)?;
        if self.domain.parse::<std::net::IpAddr>().is_ok() {
            return Err(config_err(tr!(
                "naiveproxy domain {:?} is an IP address; ACME needs a domain name",
                self.domain
            )));
        }
        if self.port == 0 {
            return Err(config_err(tr!("naiveproxy port must be non-zero")));
        }
        if let Some(email) = &self.email {
            if email.chars().any(|c| c.is_whitespace() || c.is_control()) {
                return Err(config_err(tr!("invalid email {email:?}")));
            }
        }
        if let Some(ca) = &self.acme_ca {
            if !(ca.starts_with("https://") || ca.starts_with("http://"))
                || ca.chars().any(|c| c.is_whitespace() || c.is_control())
            {
                return Err(config_err(tr!("invalid ACME CA URL {ca:?}")));
            }
        }
        let mut names = std::collections::HashSet::new();
        for user in &self.users {
            validate_user(&user.username)?;
            // Placeholders get a value at install, checked then.
            if !is_placeholder_like(&user.password) {
                user.validate()?;
            }
            if !names.insert(&user.username) {
                return Err(config_err(tr!("duplicate user {:?}", user.username)));
            }
        }
        Ok(())
    }

    /// The users to install with: the settings' users (placeholders resolved, reusing the
    /// password of a user of `previous` with the same name), then the ones of `previous` the
    /// settings don't name, so a reinstall keeps every user and link.
    fn resolve_users(&self, previous: &[NaiveUser]) -> Result<Vec<NaiveUser>, BackendError> {
        let mut users = Vec::new();
        for user in &self.users {
            let password = if is_placeholder_like(&user.password) {
                match previous.iter().find(|p| p.username == user.username) {
                    Some(old) => old.password.clone(),
                    None => template::resolve_placeholder(&user.password)?,
                }
            } else {
                user.password.clone()
            };
            users.push(NaiveUser {
                username: user.username.clone(),
                password,
            });
        }
        for old in previous {
            if !users.iter().any(|u| u.username == old.username) {
                users.push(old.clone());
            }
        }
        Ok(users)
    }

    /// The Caddyfile for these settings, serving the domain on [`Self::port`] with `users`.
    pub fn caddyfile(&self, users: &[NaiveUser]) -> String {
        use std::fmt::Write as _;
        let mut s = String::from("{\n");
        s.push_str("\tadmin off\n");
        s.push_str("\torder forward_proxy before file_server\n");
        s.push_str("\tlog {\n\t\texclude http.log.error\n\t}\n");
        if let Some(email) = &self.email {
            let _ = writeln!(s, "\temail {email}");
        }
        if let Some(ca) = &self.acme_ca {
            let _ = writeln!(s, "\tacme_ca {ca}");
        }
        s.push_str("}\n\n");
        let _ = writeln!(s, ":{}, {} {{", self.port, self.domain);
        // Port 443 gets automatic HTTPS (and rejects an explicit policy on top of it); another
        // port is not HTTPS by itself, so ask for a certificate there.
        if self.port != 443 {
            s.push_str("\ttls {\n\t\tissuer acme\n\t}\n");
        }
        s.push_str("\tforward_proxy {\n");
        for user in users {
            let _ = writeln!(s, "\t\tbasic_auth {} {}", user.username, user.password);
        }
        s.push_str("\t\thide_ip\n\t\thide_via\n");
        if self.probe_resistance {
            s.push_str("\t\tprobe_resistance\n");
        }
        s.push_str("\t}\n}\n");
        s
    }
}

/// Per-user options for [`NaiveProxyBackend::add_user`](VpnBackend::add_user).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NaiveProxyClientOptions {
    /// Address put in the client config; defaults to the backend's server host.
    pub address: Option<String>,
    /// Port put in the client config; defaults to the installed Caddyfile's.
    pub port: Option<u16>,
    /// Name shown in client apps; defaults to the user name.
    pub remark: Option<String>,
    /// Connect over HTTP/3 (QUIC) instead of HTTP/2.
    pub quic: bool,
}

impl NaiveProxyClientOptions {
    pub fn validate(&self) -> Result<(), BackendError> {
        self.address.as_deref().map(validate_host).transpose()?;
        if self.port == Some(0) {
            return Err(config_err(tr!("client port must be non-zero")));
        }
        Ok(())
    }
}

/// A naive user as a client connects with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NaiveProxyClientConfig {
    pub name: String,
    pub username: String,
    pub password: String,
    pub address: String,
    pub port: u16,
    pub remark: String,
    /// Connect over HTTP/3 (QUIC) instead of HTTP/2.
    #[serde(default)]
    pub quic: bool,
}

impl NaiveProxyClientConfig {
    /// `scheme://user:pass@host:port`, the `proxy` of a naive client config.
    fn proxy_url(&self) -> String {
        format!(
            "{}://{}:{}@{}:{}",
            if self.quic { "quic" } else { "https" },
            pct(&self.username),
            pct(&self.password),
            url_host(&self.address),
            self.port
        )
    }

    /// A complete naive client `config.json`: a SOCKS proxy on 127.0.0.1:1080 to the server.
    pub fn client_json(&self) -> Value {
        json!({
            "listen": "socks://127.0.0.1:1080",
            "proxy": self.proxy_url(),
        })
    }
}

impl ClientConfig for NaiveProxyClientConfig {
    fn name(&self) -> &str {
        &self.name
    }

    fn protocol(&self) -> Protocol {
        Protocol::NaiveProxy
    }

    /// `naive+https://` (or `naive+quic://`) `user:pass@host:port#remark`, as NekoBox,
    /// Karing and v2rayN read it.
    fn share_string(&self) -> String {
        format!(
            "naive+{}://{}:{}@{}:{}#{}",
            if self.quic { "quic" } else { "https" },
            pct(&self.username),
            pct(&self.password),
            url_host(&self.address),
            self.port,
            pct(&self.remark)
        )
    }
}

#[async_trait]
impl<R: CommandRunner + 'static> VpnBackend for NaiveProxyBackend<R> {
    type ServerSettings = NaiveProxyServerSettings;
    type ClientOptions = NaiveProxyClientOptions;
    type ClientConfig = NaiveProxyClientConfig;

    fn name(&self) -> &'static str {
        NAME
    }

    async fn install(&self, settings: &Self::ServerSettings) -> Result<Vec<String>, BackendError> {
        self.install_settings(settings).await
    }

    /// Add the user to the Caddyfile's `forward_proxy` block, replacing it if it is there.
    async fn add_user(
        &self,
        user: &str,
        options: &Self::ClientOptions,
    ) -> Result<Self::ClientConfig, BackendError> {
        validate_user(user)?;
        options.validate()?;
        PACKAGE.ensure_installed(&self.runner).await?;
        let _guard = self.lock.lock().await;

        let caddyfile = self.read_config().await?;
        let password = keys::random_password()?;
        let mut users = users_in(&caddyfile);
        users.retain(|u| u.username != user);
        users.push(NaiveUser {
            username: user.to_string(),
            password: password.clone(),
        });
        self.apply_config(&with_users(&caddyfile, &users)?).await?;
        Ok(NaiveProxyClientConfig {
            name: user.to_string(),
            username: user.to_string(),
            password,
            address: options
                .address
                .clone()
                .unwrap_or_else(|| self.server_host.clone()),
            port: options
                .port
                .or_else(|| port_in(&caddyfile))
                .unwrap_or(DEFAULT_PORT),
            remark: options.remark.clone().unwrap_or_else(|| user.to_string()),
            quic: options.quic,
        })
    }

    async fn remove_user(&self, user: &str) -> Result<(), BackendError> {
        validate_user(user)?;
        PACKAGE.ensure_installed(&self.runner).await?;
        let _guard = self.lock.lock().await;
        let caddyfile = self.read_config().await?;
        let users = users_in(&caddyfile);
        let kept: Vec<NaiveUser> = users
            .iter()
            .filter(|u| u.username != user)
            .cloned()
            .collect();
        if kept.len() == users.len() {
            return Ok(());
        }
        self.apply_config(&with_users(&caddyfile, &kept)?).await
    }

    /// Stop and disable `naiveproxy` and delete the Caddyfile with the binary, the unit and
    /// `/etc/naiveproxy` and `/var/lib/naiveproxy`.
    async fn uninstall(&self) -> Result<String, BackendError> {
        let _guard = self.lock.lock().await;
        let args = [self.config_path.to_string_lossy().into_owned()];
        PACKAGE.uninstall(&self.runner, &args).await
    }

    /// Caddy with forwardproxy has no connector support here: install another backend for it.
    async fn apply_connector(
        &self,
        _connector: &Connector,
        _side: ConnectorSide,
    ) -> Result<Vec<String>, BackendError> {
        Err(BackendError::Unsupported(tr!(
            "connectors are not supported on naiveproxy; use an xray or sing-box instance"
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::json;

    use crate::backend::template::RANDOM_PASSWORD;
    use crate::backend::{ClientConfig, Protocol, VpnBackend};
    use crate::runner::CommandOutput;
    use crate::test_support::{temp_config, FakeRunner};

    use super::*;

    fn settings() -> NaiveProxyServerSettings {
        NaiveProxyServerSettings {
            domain: "vpn.example.com".into(),
            email: Some("admin@example.com".into()),
            users: vec![NaiveUser {
                username: "admin".into(),
                password: RANDOM_PASSWORD.into(),
            }],
            ..Default::default()
        }
    }

    fn backend(runner: FakeRunner, path: &Path) -> NaiveProxyBackend<FakeRunner> {
        NaiveProxyBackend::with_runner(runner, path, "vpn.example.com")
    }

    #[test]
    fn caddyfile_serves_the_domain_with_users() {
        let users = [
            NaiveUser {
                username: "alice".into(),
                password: "one".into(),
            },
            NaiveUser {
                username: "bob".into(),
                password: "two".into(),
            },
        ];
        let mut s = settings();
        s.probe_resistance = false;
        s.acme_ca = Some("https://acme.example/directory".into());
        assert_eq!(
            s.caddyfile(&users),
            "{\n\
             \tadmin off\n\
             \torder forward_proxy before file_server\n\
             \tlog {\n\t\texclude http.log.error\n\t}\n\
             \temail admin@example.com\n\
             \tacme_ca https://acme.example/directory\n\
             }\n\
             \n\
             :443, vpn.example.com {\n\
             \tforward_proxy {\n\
             \t\tbasic_auth alice one\n\
             \t\tbasic_auth bob two\n\
             \t\thide_ip\n\
             \t\thide_via\n\
             \t}\n\
             }\n"
        );
        assert!(!s.caddyfile(&users).contains("\t\tprobe_resistance\n"));
        s.probe_resistance = true;
        assert!(s.caddyfile(&users).contains("\t\tprobe_resistance\n"));
        // Port 443 has automatic HTTPS; another port needs a TLS policy.
        assert!(!s.caddyfile(&users).contains("issuer acme"));
        s.port = 8443;
        assert!(s
            .caddyfile(&users)
            .contains(":8443, vpn.example.com {\n\ttls {\n\t\tissuer acme\n\t}\n"));
    }

    #[test]
    fn users_parse_and_rewrite() {
        let caddyfile = "{\n\tadmin off\n}\n\n:8443, vpn.example.com\n{\n\ttls\n\tforward_proxy {\n\t\tbasic_auth a p\n\t\thide_ip\n\t}\n}\n";
        assert_eq!(
            users_in(caddyfile),
            [NaiveUser {
                username: "a".into(),
                password: "p".into()
            }]
        );
        assert_eq!(port_in(caddyfile), Some(8443));
        let users = [
            NaiveUser {
                username: "a".into(),
                password: "q".into(),
            },
            NaiveUser {
                username: "b".into(),
                password: "r".into(),
            },
        ];
        let rewritten = with_users(caddyfile, &users).unwrap();
        assert_eq!(users_in(&rewritten), users);
        // Everything else stays, and the users go where the old one was.
        assert_eq!(
            rewritten.replace(
                "\t\tbasic_auth a q\n\t\tbasic_auth b r\n",
                "\t\tbasic_auth a p\n"
            ),
            caddyfile
        );

        // A forward_proxy block without any user gets them first.
        let none = caddyfile.replace("\t\tbasic_auth a p\n", "");
        let added = with_users(&none, &users).unwrap();
        assert_eq!(users_in(&added), users);
        assert!(added
            .contains("\tforward_proxy {\n\t\tbasic_auth a q\n\t\tbasic_auth b r\n\t\thide_ip\n"));
        assert!(with_users(":443 {\n}\n", &users).is_err());
    }

    #[test]
    fn settings_validate() {
        settings().validate().unwrap();
        let mut s = settings();
        s.domain.clear();
        assert!(s.validate().is_err());
        let mut s = settings();
        s.domain = "1.2.3.4".into();
        assert!(s.validate().is_err());
        let mut s = settings();
        s.port = 0;
        assert!(s.validate().is_err());
        let mut s = settings();
        s.users[0].password = "with space".into();
        assert!(s.validate().is_err());
        let mut s = settings();
        s.users.push(s.users[0].clone());
        assert!(s.validate().is_err());
        let mut s = settings();
        s.acme_ca = Some("acme.example".into());
        assert!(s.validate().is_err());
    }

    #[test]
    fn resolve_users_reuses_passwords_by_name() {
        let previous = [
            NaiveUser {
                username: "admin".into(),
                password: "kept".into(),
            },
            NaiveUser {
                username: "bob".into(),
                password: "bobs".into(),
            },
        ];
        let users = settings().resolve_users(&previous).unwrap();
        assert_eq!(users[0].password, "kept");
        assert_eq!(users[1].username, "bob");
        assert_eq!(users[1].password, "bobs");
        // A new user gets a fresh password.
        let fresh = settings().resolve_users(&[]).unwrap();
        assert_eq!(fresh[0].password.len(), 32);
    }

    #[tokio::test]
    async fn install_writes_caddyfile_and_opens_ports() {
        let runner = FakeRunner::new(vec![CommandOutput::ok("/usr/local/bin/caddy-naive")]);
        let handle = runner.clone();
        let (_d, path) = temp_config("");
        let notes = backend(runner, &path).install(&settings()).await.unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        assert!(saved.contains(":443, vpn.example.com"));
        assert_eq!(users_in(&saved).len(), 1);
        assert_eq!(users_in(&saved)[0].username, "admin");
        assert!(!saved.contains("{{"));
        let calls = handle.calls();
        let programs: Vec<&str> = calls.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            programs,
            ["sh", "systemctl", "caddy-naive", "systemctl", "sh", "sh"]
        );
        assert_eq!(calls[1].1, ["enable", "naiveproxy"]);
        assert_eq!(calls[2].1[0], "validate");
        assert_eq!(calls[2].1[2], path.with_extension("tmp").to_string_lossy());
        assert_eq!(calls[2].1[3..], ["--adapter", "caddyfile"]);
        assert_eq!(calls[3].1, ["restart", "naiveproxy"]);
        assert_eq!(
            calls[5].1,
            [
                "-c",
                firewall::OPEN_PORTS_SCRIPT,
                "sh",
                "80/tcp",
                "443/tcp",
                "443/udp"
            ]
        );
        assert!(!path.with_extension("tmp").exists());
        let _ = notes;
    }

    #[tokio::test]
    async fn install_keeps_users_and_passwords() {
        let (_d, path) = temp_config("");
        backend(FakeRunner::new(vec![]), &path)
            .install(&settings())
            .await
            .unwrap();
        let before = std::fs::read_to_string(&path).unwrap();
        backend(FakeRunner::new(vec![]), &path)
            .install(&settings())
            .await
            .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    }

    #[tokio::test]
    async fn install_keeps_live_config_when_check_fails() {
        let runner = FakeRunner::new(vec![
            CommandOutput::ok("/usr/local/bin/caddy-naive"),
            CommandOutput::ok(""),
            CommandOutput::fail(1, "Caddyfile:1: unrecognized directive"),
        ]);
        let (_d, path) = temp_config("old");
        let err = backend(runner, &path)
            .install(&settings())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("caddy validate"), "{err}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old");
        assert!(!path.with_extension("tmp").exists());
    }

    #[tokio::test]
    async fn add_and_remove_user() {
        let (_d, path) = temp_config("");
        backend(FakeRunner::new(vec![]), &path)
            .install(&settings())
            .await
            .unwrap();
        let b = backend(FakeRunner::new(vec![]), &path);
        let cfg = b
            .add_user("bob", &NaiveProxyClientOptions::default())
            .await
            .unwrap();
        let saved = std::fs::read_to_string(&path).unwrap();
        let bob = users_in(&saved)
            .into_iter()
            .find(|u| u.username == "bob")
            .unwrap();
        assert_eq!(cfg.password, bob.password);
        assert_eq!(cfg.port, 443);
        assert_eq!(cfg.address, "vpn.example.com");
        assert_eq!(
            cfg.share_string(),
            format!("naive+https://bob:{}@vpn.example.com:443#bob", bob.password)
        );
        assert_eq!(
            cfg.client_json(),
            json!({
                "listen": "socks://127.0.0.1:1080",
                "proxy": format!("https://bob:{}@vpn.example.com:443", bob.password),
            })
        );
        assert_eq!(cfg.protocol(), Protocol::NaiveProxy);

        // Adding bob again replaces his line.
        b.add_user(
            "bob",
            &NaiveProxyClientOptions {
                quic: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let bob_now = users_in(&std::fs::read_to_string(&path).unwrap())
            .into_iter()
            .filter(|u| u.username == "bob")
            .count();
        assert_eq!(bob_now, 1);

        b.remove_user("bob").await.unwrap();
        assert_eq!(
            users_in(&std::fs::read_to_string(&path).unwrap())
                .into_iter()
                .map(|u| u.username)
                .collect::<Vec<_>>(),
            ["admin"]
        );
        // Removing a user that isn't there changes nothing.
        b.remove_user("nobody").await.unwrap();
    }

    #[tokio::test]
    async fn add_user_without_install_errors() {
        let runner = FakeRunner::new(vec![CommandOutput::fail(1, "not found")]);
        let (_d, path) = temp_config("");
        let err = backend(runner, &path)
            .add_user("a", &NaiveProxyClientOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            BackendError::NotInstalled {
                backend: "naiveproxy"
            }
        ));
    }

    #[tokio::test]
    async fn redacted_config_hides_passwords() {
        let (_d, path) = temp_config("");
        backend(FakeRunner::new(vec![]), &path)
            .install(&settings())
            .await
            .unwrap();
        let shown = backend(FakeRunner::new(vec![]), &path)
            .redacted_config()
            .await
            .unwrap();
        assert!(shown.contains("basic_auth admin <hidden>"));
        assert!(!shown.contains(&users_in(&std::fs::read_to_string(&path).unwrap())[0].password));
    }

    #[test]
    fn install_and_uninstall_scripts_are_valid_bash() {
        for file in ["install.sh", "uninstall.sh"] {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("resources/naiveproxy")
                .join(file);
            crate::test_support::assert_command_ok("bash", &["-n"], &path);
        }
    }

    #[test]
    fn client_config_serializes() {
        let cfg = NaiveProxyClientConfig {
            name: "a".into(),
            username: "a".into(),
            password: "p".into(),
            address: "2001:db8::1".into(),
            port: 8443,
            remark: "a phone".into(),
            quic: true,
        };
        assert_eq!(
            cfg.share_string(),
            "naive+quic://a:p@[2001:db8::1]:8443#a%20phone"
        );
        let back: NaiveProxyClientConfig =
            serde_json::from_value(serde_json::to_value(&cfg).unwrap()).unwrap();
        assert_eq!(back, cfg);
    }
}
