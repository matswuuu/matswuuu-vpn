//! Client-facing API for matswuuu-vpn: serializable requests and responses plus
//! [`VpnManager`], which dispatches them to the protocol backends in `vpn-core`.

mod connector;
pub mod routing;

use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use vpn_core::backend::amneziawg::{
    AmneziaWgBackend, AmneziaWgClientConfig, AmneziaWgClientOptions, AmneziaWgServerSettings,
};
use vpn_core::backend::naiveproxy::{
    NaiveProxyBackend, NaiveProxyClientConfig, NaiveProxyClientOptions, NaiveProxyServerSettings,
};
use vpn_core::backend::singbox::{
    SingBoxBackend, SingBoxClientConfig, SingBoxClientOptions, SingBoxServerSettings,
};
use vpn_core::backend::xray::XrayBackend;
use vpn_core::backend::VpnBackend;
use vpn_core::runner::{CommandRunner, HostRunner, SystemRunner};
use vpn_core::ssh::SshRunner;

pub use vpn_core::backend::xhttp::{
    RangeU32, XHttpTuning, XMux, XPaddingMethod, XPaddingPlacement,
};
pub use vpn_core::backend::xray::instance_config_path as xray_instance_config_path;
pub use vpn_core::backend::xray::validate_instance as validate_xray_instance;
pub use vpn_core::backend::xray::DEFAULT_CONFIG_PATH as DEFAULT_XRAY_CONFIG_PATH;
pub use vpn_core::backend::xray::{
    ClientSecurity, Flow, InboundProtocol, InboundSettings, RealitySettings, Security, TlsSettings,
    Transport, XHttpMode, XrayClientConfig, XrayClientOptions, XrayServerSettings,
};
pub use vpn_core::backend::{validate_fingerprint, DEFAULT_FINGERPRINT};
/// sing-box types. They live in their own module because several share names with xray's.
pub mod singbox {
    pub use vpn_core::backend::singbox::DEFAULT_CONFIG_PATH;
    pub use vpn_core::backend::singbox::{
        ClientSecurity, Credentials, InboundProtocol, InboundSettings, RealitySettings, Security,
        SingBoxClientConfig, SingBoxClientOptions, SingBoxServerSettings, TlsSettings, Transport,
    };
}
pub use singbox::DEFAULT_CONFIG_PATH as DEFAULT_SINGBOX_CONFIG_PATH;
/// AmneziaWG types.
pub mod amneziawg {
    pub use vpn_core::backend::amneziawg::{
        interface_config_path, AmneziaWgClientConfig, AmneziaWgClientOptions,
        AmneziaWgServerSettings, AwgVersion, ParamValue, CONFIG_DIR, DEFAULT_ADDRESS,
        DEFAULT_ALLOWED_IPS, DEFAULT_CONFIG_PATH, DEFAULT_INTERFACE, DEFAULT_LISTEN_PORT,
        PERSISTENT_KEEPALIVE,
    };
}
pub use amneziawg::DEFAULT_CONFIG_PATH as DEFAULT_AMNEZIAWG_CONFIG_PATH;
/// NaiveProxy types.
pub mod naiveproxy {
    pub use vpn_core::backend::naiveproxy::{
        users_in, NaiveProxyClientConfig, NaiveProxyClientOptions, NaiveProxyServerSettings,
        NaiveUser, DEFAULT_CONFIG_PATH, DEFAULT_PORT,
    };
}
pub use naiveproxy::DEFAULT_CONFIG_PATH as DEFAULT_NAIVEPROXY_CONFIG_PATH;
/// Placeholders a server settings config (xray or sing-box) may use for values generated on
/// install, and the xray-only ones filled by probing the server ([`XRAY_DISCOVERED`]).
pub mod placeholders {
    pub use vpn_core::backend::template::{
        resolve_placeholder, AUTO_REALITY_SERVER_NAME, AUTO_REALITY_TARGET, PLACEHOLDERS,
        RANDOM_BASE64_16, RANDOM_BASE64_32, RANDOM_HEX, RANDOM_PASSWORD, RANDOM_PATH,
        RANDOM_REALITY_PRIVATE_KEY, RANDOM_SHORT_ID, RANDOM_UUID, SELF_STEAL_PLACEHOLDERS,
        SELF_STEAL_REALITY_SERVER_NAME, SELF_STEAL_REALITY_TARGET, XRAY_DISCOVERED,
    };
}
pub use connector::{
    connector_steps, connector_steps_for, AmneziaWgConnectorSettings, ConnectorSettings,
    ConnectorType, InterfaceConnectorSettings, Link, Socks5ConnectorSettings,
    VlessConnectorSettings, VlessKcpConnectorSettings, WarpConnectorSettings,
};
pub use placeholders as xray_placeholders;
/// Custom upstream DNS servers for [`InstallRequest::set_dns`].
pub use vpn_core::backend::dns;
/// Opening ports in a server's own firewall (installs do it for their inbounds).
pub use vpn_core::backend::firewall;
/// Opt-in checks against the recommended VLESS + REALITY + XHTTP setup (see
/// [`InstallRequest::lint`] and [`VpnManager::lint`]).
pub use vpn_core::backend::lint;
pub use vpn_core::backend::lint::{LintFinding, LintOptions, LintRule, TemplateKind};
/// Keeping a server's software current: OS packages, the amneziawg kernel module, the cores at
/// their pinned versions.
pub use vpn_core::backend::maintenance;
/// Hiding the secrets of server configs, for [`VpnManager::server_config`].
pub use vpn_core::backend::redact;
/// Self-steal REALITY: the inbound borrows its handshake from the server's own site on its own
/// domain (see [`InstallRequest::set_self_steal`] and [`VpnManager::install_self_steal_site`]).
pub use vpn_core::backend::self_steal;
pub use vpn_core::backend::self_steal::{CertificateFiles, SelfSteal};
/// Picking a REALITY target by probing well-known sites from the server.
pub use vpn_core::backend::xray::discover as reality_discovery;
/// How a [`VpnManager`] reaches the machine it manages, for front ends that bring their own
/// transport (e.g. an in-process SSH client) to [`VpnManager::with_runner`].
pub mod runner {
    pub use vpn_core::runner::{CommandOutput, CommandRunner, HostRunner, SystemRunner};
    pub use vpn_core::ssh::{remote_command_line, RemoteRunner, RemoteShell};
    /// In-process SSH client (russh) with text credentials and pinned host keys.
    #[cfg(feature = "russh")]
    pub use vpn_core::ssh_client;
}
pub use vpn_core::backend::{
    is_valid_user_name, AwgPolicyRoute, AwgTun, Bound, ClientConfig, Connector, ConnectorSide,
    LinuxInterface, Protocol, Socks5, Socks5Auth, VlessKcp, VlessReality, Warp, WarpInbound,
    WarpMode, WarpWireGuard,
};
pub use vpn_core::error::BackendError;
pub use vpn_core::ssh::{bare_host, endpoint, SshAuth, SshTarget};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagerConfig {
    /// Machine to manage: this one, or a remote server over SSH.
    #[serde(default)]
    pub target: Target,
    #[serde(default)]
    pub xray: XrayConfig,
    #[serde(default)]
    pub singbox: SingBoxConfig,
    #[serde(default)]
    pub amneziawg: AmneziaWgConfig,
    #[serde(default)]
    pub naiveproxy: NaiveProxyConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Target {
    #[default]
    Local,
    Ssh(SshTarget),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrayConfig {
    /// Defaults to `/usr/local/etc/xray/config.json`, or `/usr/local/etc/xray/<instance>.json`
    /// for a named instance.
    #[serde(default)]
    pub config_path: Option<PathBuf>,
    /// Named instance run as `xray@<instance>`, for more than one xray on a server; the main
    /// `xray` service when `None`.
    #[serde(default)]
    pub instance: Option<String>,
    /// Public address put into client links. Defaults to the SSH destination's host when
    /// that is an IP or domain; otherwise required for `add_user` unless the request sets
    /// `options.address`.
    #[serde(default)]
    pub server_host: Option<String>,
}

impl XrayConfig {
    /// The config file this manages.
    pub fn path(&self) -> PathBuf {
        match (&self.config_path, &self.instance) {
            (Some(path), _) => path.clone(),
            (None, Some(instance)) => xray_instance_config_path(instance),
            (None, None) => DEFAULT_XRAY_CONFIG_PATH.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingBoxConfig {
    #[serde(default = "default_singbox_config_path")]
    pub config_path: PathBuf,
    /// Public address put into client links; see [`XrayConfig::server_host`].
    #[serde(default)]
    pub server_host: Option<String>,
}

fn default_singbox_config_path() -> PathBuf {
    DEFAULT_SINGBOX_CONFIG_PATH.into()
}

impl Default for SingBoxConfig {
    fn default() -> Self {
        Self {
            config_path: default_singbox_config_path(),
            server_host: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmneziaWgConfig {
    /// `/etc/amnezia/amneziawg/<interface>.conf`; the file name picks the interface (and the
    /// `awg-quick@<interface>` service, which only reads that directory).
    #[serde(default = "default_amneziawg_config_path")]
    pub config_path: PathBuf,
    /// Public address put into client configs; see [`XrayConfig::server_host`].
    #[serde(default)]
    pub server_host: Option<String>,
}

fn default_amneziawg_config_path() -> PathBuf {
    DEFAULT_AMNEZIAWG_CONFIG_PATH.into()
}

impl Default for AmneziaWgConfig {
    fn default() -> Self {
        Self {
            config_path: default_amneziawg_config_path(),
            server_host: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NaiveProxyConfig {
    /// `/etc/naiveproxy/Caddyfile`.
    #[serde(default = "default_naiveproxy_config_path")]
    pub config_path: PathBuf,
    /// Public address put into client links; see [`XrayConfig::server_host`].
    #[serde(default)]
    pub server_host: Option<String>,
}

fn default_naiveproxy_config_path() -> PathBuf {
    DEFAULT_NAIVEPROXY_CONFIG_PATH.into()
}

impl Default for NaiveProxyConfig {
    fn default() -> Self {
        Self {
            config_path: default_naiveproxy_config_path(),
            server_host: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "lowercase")]
pub enum InstallRequest {
    /// `config` is a complete xray server `config.json`, optionally with placeholders
    /// (see [`xray_placeholders`]).
    Xray { config: XrayServerSettings },
    /// `config` is a complete sing-box server `config.json`, optionally with placeholders.
    SingBox { config: SingBoxServerSettings },
    /// AmneziaWG interface settings; `{}` takes the defaults.
    AmneziaWg { config: AmneziaWgServerSettings },
    /// NaiveProxy server settings (the Caddyfile is made from them); `{}` needs a `domain`.
    NaiveProxy { config: NaiveProxyServerSettings },
}

impl InstallRequest {
    /// The request installing `protocol` with the settings in the JSON `bytes`.
    pub fn from_json(protocol: Protocol, bytes: &[u8]) -> Result<Self, BackendError> {
        Ok(match protocol {
            Protocol::Xray => Self::Xray {
                config: XrayServerSettings::from_json(bytes)?,
            },
            Protocol::SingBox => Self::SingBox {
                config: SingBoxServerSettings::from_json(bytes)?,
            },
            Protocol::AmneziaWg => Self::AmneziaWg {
                config: AmneziaWgServerSettings::from_json(bytes)?,
            },
            Protocol::NaiveProxy => Self::NaiveProxy {
                config: NaiveProxyServerSettings::from_json(bytes)?,
            },
        })
    }

    pub fn protocol(&self) -> Protocol {
        match self {
            Self::Xray { .. } => Protocol::Xray,
            Self::SingBox { .. } => Protocol::SingBox,
            Self::AmneziaWg { .. } => Protocol::AmneziaWg,
            Self::NaiveProxy { .. } => Protocol::NaiveProxy,
        }
    }

    /// Make the installed config use the upstream DNS `servers`, given in the syntax of
    /// [`dns`]: xray and sing-box resolve through them, AmneziaWG clients get them. Fails on a
    /// server the protocol can't use, or an empty list.
    pub fn set_dns<S: AsRef<str>>(&mut self, servers: &[S]) -> Result<(), BackendError> {
        let servers = dns::parse_servers(servers)?;
        match self {
            Self::Xray { config } => config.set_dns(&servers),
            Self::SingBox { config } => config.set_dns(&servers),
            Self::AmneziaWg { config } => config.set_dns(&servers),
            Self::NaiveProxy { .. } => Err(BackendError::Unsupported(vpn_i18n::tr!(
                "DNS servers are not set on naiveproxy: Caddy resolves with the system's"
            ))),
        }
    }

    /// Fill the self-steal placeholders of an xray or sing-box config with `s` and run the
    /// strict self-steal checks (see [`self_steal`]). Fails, changing nothing, on invalid
    /// settings, an inbound still borrowing a foreign site (unless allowed), or AmneziaWG.
    pub fn set_self_steal(&mut self, s: &SelfSteal) -> Result<(), BackendError> {
        match self {
            Self::Xray { config } => config.set_self_steal(s),
            Self::SingBox { config } => config.set_self_steal(s),
            Self::AmneziaWg { .. } | Self::NaiveProxy { .. } => Err(BackendError::Unsupported(
                vpn_i18n::tr!("self-steal REALITY is for xray and sing-box"),
            )),
        }
    }

    /// The modern-only checks ([`lint`]) on the settings: nothing for a config that follows
    /// the recommended setup. AmneziaWG has nothing to check.
    pub fn lint(&self, options: &LintOptions) -> Result<Vec<LintFinding>, BackendError> {
        match self {
            Self::Xray { config } => Ok(config.lint(options)),
            Self::SingBox { config } => Ok(config.lint(options)),
            Self::AmneziaWg { .. } | Self::NaiveProxy { .. } => Err(lint_unsupported()),
        }
    }

    /// Repair the fixable findings of [`lint`](Self::lint) in the settings (see
    /// [`lint::fix_xray`]); returns what changed.
    pub fn fix_lint(&mut self) -> Result<Vec<String>, BackendError> {
        match self {
            Self::Xray { config } => Ok(config.fix_lint()),
            Self::SingBox { config } => Ok(config.fix_lint()),
            Self::AmneziaWg { .. } | Self::NaiveProxy { .. } => Err(lint_unsupported()),
        }
    }

    /// The settings as JSON (xray/sing-box `config.json`, AmneziaWG settings), pretty-printed.
    pub fn to_json_pretty(&self) -> Result<String, BackendError> {
        let text = match self {
            Self::Xray { config } => serde_json::to_string_pretty(config),
            Self::SingBox { config } => serde_json::to_string_pretty(config),
            Self::AmneziaWg { config } => serde_json::to_string_pretty(config),
            Self::NaiveProxy { config } => serde_json::to_string_pretty(config),
        };
        text.map_err(|e| BackendError::Config(e.to_string()))
    }

    /// Whether the config holds self-steal placeholders, which [`set_self_steal`]
    /// (Self::set_self_steal) must fill before it can be installed.
    pub fn needs_self_steal(&self) -> bool {
        match self {
            Self::Xray { config } => self_steal::mentions_placeholders(config.config()),
            Self::SingBox { config } => self_steal::mentions_placeholders(config.config()),
            Self::AmneziaWg { .. } | Self::NaiveProxy { .. } => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "lowercase")]
pub enum AddUserRequest {
    Xray {
        user: String,
        #[serde(default)]
        options: XrayClientOptions,
    },
    SingBox {
        user: String,
        #[serde(default)]
        options: SingBoxClientOptions,
    },
    AmneziaWg {
        user: String,
        #[serde(default)]
        options: AmneziaWgClientOptions,
    },
    NaiveProxy {
        user: String,
        #[serde(default)]
        options: NaiveProxyClientOptions,
    },
}

impl AddUserRequest {
    /// A request adding `user` to `protocol` with the default options.
    pub fn new(protocol: Protocol, user: impl Into<String>) -> Self {
        let user = user.into();
        match protocol {
            Protocol::Xray => Self::Xray {
                user,
                options: XrayClientOptions::default(),
            },
            Protocol::SingBox => Self::SingBox {
                user,
                options: SingBoxClientOptions::default(),
            },
            Protocol::AmneziaWg => Self::AmneziaWg {
                user,
                options: AmneziaWgClientOptions::default(),
            },
            Protocol::NaiveProxy => Self::NaiveProxy {
                user,
                options: NaiveProxyClientOptions::default(),
            },
        }
    }

    pub fn protocol(&self) -> Protocol {
        match self {
            Self::Xray { .. } => Protocol::Xray,
            Self::SingBox { .. } => Protocol::SingBox,
            Self::AmneziaWg { .. } => Protocol::AmneziaWg,
            Self::NaiveProxy { .. } => Protocol::NaiveProxy,
        }
    }

    pub fn user(&self) -> &str {
        match self {
            Self::Xray { user, .. }
            | Self::SingBox { user, .. }
            | Self::AmneziaWg { user, .. }
            | Self::NaiveProxy { user, .. } => user,
        }
    }

    pub fn user_mut(&mut self) -> &mut String {
        match self {
            Self::Xray { user, .. }
            | Self::SingBox { user, .. }
            | Self::AmneziaWg { user, .. }
            | Self::NaiveProxy { user, .. } => user,
        }
    }

    /// The client address the request sets, if any.
    pub fn address(&self) -> Option<&str> {
        match self {
            Self::Xray { options, .. } => options.address.as_deref(),
            Self::SingBox { options, .. } => options.address.as_deref(),
            Self::AmneziaWg { options, .. } => options.address.as_deref(),
            Self::NaiveProxy { options, .. } => options.address.as_deref(),
        }
    }
}

/// Config for the user added by an [`AddUserRequest`] of the same protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "lowercase")]
pub enum AddUserResponse {
    Xray(XrayClientConfig),
    SingBox(SingBoxClientConfig),
    AmneziaWg(AmneziaWgClientConfig),
    NaiveProxy(NaiveProxyClientConfig),
}

impl AddUserResponse {
    fn inner(&self) -> &dyn ClientConfig {
        match self {
            Self::Xray(cfg) => cfg,
            Self::SingBox(cfg) => cfg,
            Self::AmneziaWg(cfg) => cfg,
            Self::NaiveProxy(cfg) => cfg,
        }
    }

    /// The client's own config file: xray or sing-box `config.json`, the AmneziaWG `.conf`,
    /// or the naive client's `config.json`.
    pub fn client_config_text(&self) -> serde_json::Result<String> {
        match self {
            Self::Xray(cfg) => serde_json::to_string_pretty(&cfg.client_json()),
            Self::SingBox(cfg) => serde_json::to_string_pretty(&cfg.client_json()),
            Self::AmneziaWg(cfg) => Ok(cfg.conf()),
            Self::NaiveProxy(cfg) => serde_json::to_string_pretty(&cfg.client_json()),
        }
    }

    /// Checked [`client_config_text`](Self::client_config_text): rejects `go`, unknown or
    /// insecure fingerprints, invalid XHTTP tuning instead of rendering or converting.
    pub fn try_client_config_text(&self) -> Result<String, BackendError> {
        let json_err =
            |e: serde_json::Error| BackendError::Config(vpn_i18n::tr!("client config: {e}"));
        match self {
            Self::Xray(cfg) => {
                serde_json::to_string_pretty(&cfg.try_client_json()?).map_err(json_err)
            }
            Self::SingBox(cfg) => {
                serde_json::to_string_pretty(&cfg.try_client_json()?).map_err(json_err)
            }
            Self::AmneziaWg(cfg) => Ok(cfg.conf()),
            Self::NaiveProxy(cfg) => {
                serde_json::to_string_pretty(&cfg.client_json()).map_err(json_err)
            }
        }
    }

    /// The address and port of the server the client connects to.
    pub fn server(&self) -> (&str, u16) {
        match self {
            Self::Xray(c) => (&c.address, c.port),
            Self::SingBox(c) => (&c.address, c.port),
            Self::AmneziaWg(c) => (&c.address, c.port),
            Self::NaiveProxy(c) => (&c.address, c.port),
        }
    }

    /// Like [`server`](Self::server), with the address editable.
    pub fn server_mut(&mut self) -> (&mut String, u16) {
        match self {
            Self::Xray(c) => (&mut c.address, c.port),
            Self::SingBox(c) => (&mut c.address, c.port),
            Self::AmneziaWg(c) => (&mut c.address, c.port),
            Self::NaiveProxy(c) => (&mut c.address, c.port),
        }
    }
}

impl AddUserResponse {
    /// Checked share link; rejects `go`, `Go`, `GO`, `golang`, `none`, `off`, `unsafe`,
    /// `native`, `raw`, unknown, empty uTLS fingerprints and invalid XHTTP tuning.
    pub fn try_share_string(&self) -> Result<String, BackendError> {
        match self {
            Self::Xray(cfg) => cfg.try_share_string(),
            Self::SingBox(cfg) => cfg.try_share_string(),
            Self::AmneziaWg(cfg) => cfg.try_share_string(),
            Self::NaiveProxy(cfg) => cfg.try_share_string(),
        }
    }
}

impl ClientConfig for AddUserResponse {
    fn name(&self) -> &str {
        self.inner().name()
    }

    fn protocol(&self) -> Protocol {
        self.inner().protocol()
    }

    fn share_string(&self) -> String {
        self.inner().share_string()
    }

    fn try_share_string(&self) -> Result<String, BackendError> {
        Self::try_share_string(self)
    }
}

/// An installed server config with its secrets hidden: [`VpnManager::server_config`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfigText {
    /// The config file on the server.
    pub path: String,
    /// Its contents, secrets replaced by [`redact::HIDDEN`].
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveUserRequest {
    pub protocol: Protocol,
    pub user: String,
}

#[derive(Debug, Error)]
pub enum ApiError {
    #[error(transparent)]
    Backend(#[from] BackendError),
    #[error(
        "{}",
        vpn_i18n::tr!(
            "no server host configured for {0}: set it in the manager config or pass an address",
            .0
        )
    )]
    MissingHost(Protocol),
}

pub struct VpnManager<R: CommandRunner = HostRunner> {
    config: ManagerConfig,
    runner: Arc<R>,
    xray_host: Option<String>,
    xray: XrayBackend<Arc<R>>,
    singbox_host: Option<String>,
    singbox: SingBoxBackend<Arc<R>>,
    amneziawg_host: Option<String>,
    amneziawg: AmneziaWgBackend<Arc<R>>,
    naiveproxy_host: Option<String>,
    naiveproxy: NaiveProxyBackend<Arc<R>>,
}

impl VpnManager<HostRunner> {
    /// Manager for `config.target`; fails only on an invalid SSH target.
    pub fn new(config: ManagerConfig) -> Result<Self, ApiError> {
        let runner = match &config.target {
            Target::Local => HostRunner::Local(SystemRunner),
            Target::Ssh(target) => HostRunner::Ssh(SshRunner::new(target.clone())?),
        };
        Self::with_runner(config, runner)
    }
}

impl<R: CommandRunner + 'static> VpnManager<R> {
    /// Fails only on an invalid xray instance name.
    pub fn with_runner(config: ManagerConfig, runner: R) -> Result<Self, ApiError> {
        let runner = Arc::new(runner);
        let host = |configured: &Option<String>| {
            configured.clone().or_else(|| match &config.target {
                Target::Ssh(target) => target.public_host().map(str::to_string),
                Target::Local => None,
            })
        };
        let xray_host = host(&config.xray.server_host);
        let singbox_host = host(&config.singbox.server_host);
        let amneziawg_host = host(&config.amneziawg.server_host);
        let naiveproxy_host = host(&config.naiveproxy.server_host);
        let xray = match &config.xray.instance {
            Some(instance) => XrayBackend::with_instance(
                runner.clone(),
                instance,
                config.xray.config_path.clone(),
                xray_host.clone().unwrap_or_default(),
            )?,
            None => XrayBackend::with_runner(
                runner.clone(),
                config.xray.path(),
                xray_host.clone().unwrap_or_default(),
            ),
        };
        let singbox = SingBoxBackend::with_runner(
            runner.clone(),
            &config.singbox.config_path,
            singbox_host.clone().unwrap_or_default(),
        );
        let amneziawg = AmneziaWgBackend::with_runner(
            runner.clone(),
            &config.amneziawg.config_path,
            amneziawg_host.clone().unwrap_or_default(),
        );
        let naiveproxy = NaiveProxyBackend::with_runner(
            runner.clone(),
            &config.naiveproxy.config_path,
            naiveproxy_host.clone().unwrap_or_default(),
        );
        Ok(Self {
            config,
            runner,
            xray_host,
            xray,
            singbox_host,
            singbox,
            amneziawg_host,
            amneziawg,
            naiveproxy_host,
            naiveproxy,
        })
    }

    pub fn config(&self) -> &ManagerConfig {
        &self.config
    }

    pub fn supported_protocols(&self) -> &'static [Protocol] {
        &Protocol::ALL
    }

    /// The public address client configs for `protocol` get, if one is known.
    fn host(&self, protocol: Protocol) -> Option<&str> {
        match protocol {
            Protocol::Xray => self.xray_host.as_deref(),
            Protocol::SingBox => self.singbox_host.as_deref(),
            Protocol::AmneziaWg => self.amneziawg_host.as_deref(),
            Protocol::NaiveProxy => self.naiveproxy_host.as_deref(),
        }
    }

    /// Install the requested backend (see [`VpnBackend::install`]). Returns its notes: what
    /// its ports were opened in, or why they couldn't be.
    pub async fn install(&self, request: &InstallRequest) -> Result<Vec<String>, ApiError> {
        match request {
            InstallRequest::Xray { config } => Ok(self.xray.install(config).await?),
            InstallRequest::SingBox { config } => Ok(self.singbox.install(config).await?),
            InstallRequest::AmneziaWg { config } => Ok(self.amneziawg.install(config).await?),
            InstallRequest::NaiveProxy { config } => Ok(self.naiveproxy.install(config).await?),
        }
    }

    pub async fn add_user(&self, request: &AddUserRequest) -> Result<AddUserResponse, ApiError> {
        let protocol = request.protocol();
        if request.address().is_none() && self.host(protocol).is_none() {
            return Err(ApiError::MissingHost(protocol));
        }
        Ok(match request {
            AddUserRequest::Xray { user, options } => {
                AddUserResponse::Xray(self.xray.add_user(user, options).await?)
            }
            AddUserRequest::SingBox { user, options } => {
                AddUserResponse::SingBox(self.singbox.add_user(user, options).await?)
            }
            AddUserRequest::AmneziaWg { user, options } => {
                AddUserResponse::AmneziaWg(self.amneziawg.add_user(user, options).await?)
            }
            AddUserRequest::NaiveProxy { user, options } => {
                AddUserResponse::NaiveProxy(self.naiveproxy.add_user(user, options).await?)
            }
        })
    }

    pub async fn remove_user(&self, request: &RemoveUserRequest) -> Result<(), ApiError> {
        match request.protocol {
            Protocol::Xray => Ok(self.xray.remove_user(&request.user).await?),
            Protocol::SingBox => Ok(self.singbox.remove_user(&request.user).await?),
            Protocol::AmneziaWg => Ok(self.amneziawg.remove_user(&request.user).await?),
            Protocol::NaiveProxy => Ok(self.naiveproxy.remove_user(&request.user).await?),
        }
    }

    /// Remove the `protocol` instance from this server: its unit, config, users and
    /// connectors, and the backend's software once nothing else uses it. Returns what was done,
    /// one line per step.
    pub async fn uninstall(&self, protocol: Protocol) -> Result<String, ApiError> {
        Ok(match protocol {
            Protocol::Xray => self.xray.uninstall().await?,
            Protocol::SingBox => self.singbox.uninstall().await?,
            Protocol::AmneziaWg => self.amneziawg.uninstall().await?,
            Protocol::NaiveProxy => self.naiveproxy.uninstall().await?,
        })
    }

    /// The config file of the `protocol` instance on this server, with its secrets (user ids
    /// and passwords, private and preshared keys, REALITY short ids, TLS keys, tokens) replaced
    /// by [`redact::HIDDEN`]: xray and sing-box JSON pretty-printed, the AmneziaWG `.conf` as
    /// it is. Fails when it is not installed.
    pub async fn server_config(&self, protocol: Protocol) -> Result<ServerConfigText, ApiError> {
        let (path, text) = match protocol {
            Protocol::Xray => (self.config.xray.path(), self.xray.redacted_config().await?),
            Protocol::SingBox => (
                self.config.singbox.config_path.clone(),
                self.singbox.redacted_config().await?,
            ),
            Protocol::AmneziaWg => (
                self.config.amneziawg.config_path.clone(),
                self.amneziawg.redacted_config().await?,
            ),
            Protocol::NaiveProxy => (
                self.config.naiveproxy.config_path.clone(),
                self.naiveproxy.redacted_config().await?,
            ),
        };
        Ok(ServerConfigText {
            path: path.to_string_lossy().into_owned(),
            text,
        })
    }

    /// Make the `protocol` instance on this server play `side` of `connector`. Returns notes
    /// on opening the connector inbound's port in the firewall, if it has one.
    pub async fn apply_connector(
        &self,
        protocol: Protocol,
        connector: &Connector,
        side: ConnectorSide,
    ) -> Result<Vec<String>, ApiError> {
        if let Some(warp) = connector.outbound.as_any().downcast_ref::<Warp>() {
            warp.check(&self.runner).await?;
        }
        match protocol {
            Protocol::Xray => Ok(self.xray.apply_connector(connector, side).await?),
            Protocol::SingBox => Ok(self.singbox.apply_connector(connector, side).await?),
            Protocol::AmneziaWg => Ok(self.amneziawg.apply_connector(connector, side).await?),
            Protocol::NaiveProxy => Ok(self.naiveproxy.apply_connector(connector, side).await?),
        }
    }

    /// Install sing-box with `settings`, like [`install`](Self::install), with split routing
    /// `plan` merged in before the config goes live (one restart).
    pub async fn install_routed(
        &self,
        settings: &SingBoxServerSettings,
        plan: &routing::RoutingPlan,
    ) -> Result<Vec<String>, ApiError> {
        Ok(self.singbox.install_routed(settings, plan).await?)
    }

    /// Merge split routing `plan` into the installed sing-box config: the exits' outbounds,
    /// their country groups, the geo rules, `route.final` and DNS (see [`routing`]). Applying
    /// the same plan again changes nothing; an empty plan removes what an earlier one added.
    pub async fn apply_routing(&self, plan: &routing::RoutingPlan) -> Result<(), ApiError> {
        Ok(self.singbox.apply_routing(plan).await?)
    }

    /// The exit outbounds (`exit-*`) of the installed sing-box config, to reuse their
    /// credentials (see [`routing::reusable_outbound`]); none without a config.
    pub async fn exit_outbounds(&self) -> Result<Vec<serde_json::Value>, ApiError> {
        Ok(self.singbox.exit_outbounds().await?)
    }

    /// The country this server is in (ISO 3166-1 alpha-2), asked from the server itself.
    pub async fn detect_country(&self) -> Result<String, ApiError> {
        Ok(vpn_core::backend::country::detect(self.runner.as_ref()).await?)
    }

    /// The modern-only checks ([`lint`]) on the installed `protocol` config.
    pub async fn lint(
        &self,
        protocol: Protocol,
        options: &LintOptions,
    ) -> Result<Vec<LintFinding>, ApiError> {
        Ok(match protocol {
            Protocol::Xray => self.xray.lint(options).await?,
            Protocol::SingBox => self.singbox.lint(options).await?,
            Protocol::AmneziaWg | Protocol::NaiveProxy => return Err(lint_unsupported().into()),
        })
    }

    /// Repair the fixable findings of [`lint`](Self::lint) in the installed `protocol`
    /// config, which goes live checked like any change; nothing changes (and nothing
    /// restarts) when there is nothing to fix. Returns what changed.
    pub async fn fix_lint(&self, protocol: Protocol) -> Result<Vec<String>, ApiError> {
        Ok(match protocol {
            Protocol::Xray => self.xray.fix_lint().await?,
            Protocol::SingBox => self.singbox.fix_lint().await?,
            Protocol::AmneziaWg | Protocol::NaiveProxy => return Err(lint_unsupported().into()),
        })
    }

    /// Check that the self-steal domain points at this server (see [`self_steal::check_dns`]).
    /// DNS records are left to whoever manages them; nothing is changed. Returns a note.
    pub async fn check_self_steal_dns(&self, s: &SelfSteal) -> Result<String, ApiError> {
        Ok(self_steal::check_dns(self.runner.as_ref(), &s.domain).await?)
    }

    /// Set up the own site a self-steal inbound borrows its handshake from: nginx on
    /// `127.0.0.1:<local port>` with a certificate for the domain (see
    /// [`self_steal::provision_site`]). Run it before installing the self-steal config.
    /// Returns notes.
    pub async fn install_self_steal_site(&self, s: &SelfSteal) -> Result<Vec<String>, ApiError> {
        Ok(self_steal::provision_site(self.runner.as_ref(), s).await?)
    }

    /// Check a self-steal setup on this server: with `protocol`, the installed config passes the
    /// strict checks ([`self_steal::check_xray`] / [`self_steal::check_singbox`]) and the proxy
    /// on port 443 hands visitors without credentials the own site; without, only the site on
    /// loopback is checked (before the proxy is installed). Returns one line per check; fails
    /// on the first problem.
    pub async fn check_self_steal(
        &self,
        s: &SelfSteal,
        protocol: Option<Protocol>,
    ) -> Result<Vec<String>, ApiError> {
        let mut lines = Vec::new();
        if let Some(protocol) = protocol {
            match protocol {
                Protocol::Xray => self.xray.check_self_steal(s).await?,
                Protocol::SingBox => self.singbox.check_self_steal(s).await?,
                Protocol::AmneziaWg | Protocol::NaiveProxy => {
                    return Err(BackendError::Unsupported(vpn_i18n::tr!(
                        "self-steal REALITY is for xray and sing-box"
                    ))
                    .into())
                }
            }
            lines.push(vpn_i18n::tr!(
                "ok {protocol} config: REALITY borrows the handshake of the own site {}",
                s.domain
            ));
        }
        lines.extend(self_steal::check_site(self.runner.as_ref(), s, protocol.is_some()).await?);
        Ok(lines)
    }
}

/// `lint` has nothing to check for AmneziaWG.
fn lint_unsupported() -> BackendError {
    BackendError::Unsupported(vpn_i18n::tr!("lint checks xray and sing-box configs"))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::json;
    use vpn_core::test_support::{example_config, FakeRunner};

    use super::*;

    #[tokio::test]
    async fn uninstall_dispatches_to_the_protocol_instance() {
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let config = ManagerConfig {
            xray: XrayConfig {
                instance: Some("relay".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let m = VpnManager::with_runner(config, runner).unwrap();
        m.uninstall(Protocol::Xray).await.unwrap();
        m.uninstall(Protocol::SingBox).await.unwrap();
        m.uninstall(Protocol::AmneziaWg).await.unwrap();
        let args: Vec<Vec<String>> = handle
            .calls()
            .into_iter()
            .map(|(_, a)| a[3..].to_vec())
            .collect();
        assert_eq!(
            args,
            [
                vec![
                    "xray@relay".to_string(),
                    "/usr/local/etc/xray/relay.json".into()
                ],
                vec![DEFAULT_SINGBOX_CONFIG_PATH.to_string()],
                vec!["awg0".to_string(), DEFAULT_AMNEZIAWG_CONFIG_PATH.into()],
            ]
        );
    }

    /// Manager whose xray and sing-box configs both live at `config_path` (tests use one).
    fn manager(config_path: &Path, host: Option<&str>) -> VpnManager<FakeRunner> {
        let config = ManagerConfig {
            target: Target::Local,
            xray: XrayConfig {
                config_path: Some(config_path.to_path_buf()),
                server_host: host.map(str::to_string),
                ..Default::default()
            },
            singbox: SingBoxConfig {
                config_path: config_path.to_path_buf(),
                server_host: host.map(str::to_string),
            },
            // AmneziaWG needs a `<interface>.conf` name.
            amneziawg: AmneziaWgConfig {
                config_path: config_path.with_extension("conf"),
                server_host: host.map(str::to_string),
            },
            naiveproxy: NaiveProxyConfig {
                config_path: config_path.with_extension("Caddyfile"),
                server_host: host.map(str::to_string),
            },
        };
        VpnManager::with_runner(config, FakeRunner::new(vec![])).unwrap()
    }

    fn reality_install() -> InstallRequest {
        InstallRequest::Xray {
            config: XrayServerSettings::from_value(json!({
                "inbounds": [{
                    "tag": "main",
                    "port": 443,
                    "protocol": "vless",
                    "settings": { "clients": [], "decryption": "none" },
                    "streamSettings": {
                        "network": "raw",
                        "security": "reality",
                        "realitySettings": {
                            "target": "www.microsoft.com:443",
                            "serverNames": ["www.microsoft.com"],
                            "privateKey": xray_placeholders::RANDOM_REALITY_PRIVATE_KEY,
                            "shortIds": [xray_placeholders::RANDOM_SHORT_ID]
                        }
                    }
                }],
                "outbounds": [{ "protocol": "freedom" }]
            })),
        }
    }

    fn add(user: &str) -> AddUserRequest {
        AddUserRequest::Xray {
            user: user.into(),
            options: XrayClientOptions::default(),
        }
    }

    #[tokio::test]
    async fn install_add_remove_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let m = manager(&path, Some("vpn.example.com"));

        m.install(&reality_install()).await.unwrap();
        let cfg = m.add_user(&add("alice")).await.unwrap();
        assert_eq!(cfg.protocol(), Protocol::Xray);
        assert_eq!(cfg.name(), "alice");
        let link = cfg.share_string();
        assert!(link.starts_with("vless://"));
        assert!(link.contains("@vpn.example.com:443"));

        m.remove_user(&RemoveUserRequest {
            protocol: Protocol::Xray,
            user: "alice".into(),
        })
        .await
        .unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("alice"));
    }

    #[tokio::test]
    async fn server_config_hides_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let m = manager(&path, Some("vpn.example.com"));
        assert!(m.server_config(Protocol::Xray).await.is_err());

        m.install(&reality_install()).await.unwrap();
        let AddUserResponse::Xray(alice) = m.add_user(&add("alice")).await.unwrap() else {
            panic!("expected xray user");
        };
        let raw = std::fs::read_to_string(&path).unwrap();
        let live: serde_json::Value = serde_json::from_str(&raw).unwrap();
        let reality = &live["inbounds"][0]["streamSettings"]["realitySettings"];
        let private_key = reality["privateKey"].as_str().unwrap();
        let short_id = reality["shortIds"][0].as_str().unwrap();

        let shown = m.server_config(Protocol::Xray).await.unwrap();
        assert_eq!(shown.path, path.to_string_lossy());
        for secret in [alice.secret.as_str(), private_key, short_id] {
            assert!(raw.contains(secret));
            assert!(!shown.text.contains(secret), "{secret} in {}", shown.text);
        }
        assert!(shown.text.contains("\"alice\""), "{}", shown.text);
        assert!(shown.text.contains(redact::HIDDEN));

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let m = manager(&path, Some("vpn.example.com"));
        m.install(&singbox_install("vless-reality-vision.json"))
            .await
            .unwrap();
        let add = AddUserRequest::new(Protocol::SingBox, "bob");
        let AddUserResponse::SingBox(bob) = m.add_user(&add).await.unwrap() else {
            panic!("expected sing-box user");
        };
        let shown = m.server_config(Protocol::SingBox).await.unwrap();
        let vpn_core::backend::singbox::Credentials::Vless { uuid, .. } = &bob.credentials else {
            panic!("expected a vless user");
        };
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains(uuid.as_str()));
        assert!(!shown.text.contains(uuid.as_str()), "{}", shown.text);
        assert!(shown.text.contains("\"bob\""), "{}", shown.text);
    }

    #[tokio::test]
    async fn singbox_install_add_remove_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let m = manager(&path, Some("vpn.example.com"));
        m.install(&singbox_install("vless-reality-vision.json"))
            .await
            .unwrap();
        let add = AddUserRequest::SingBox {
            user: "alice".into(),
            options: SingBoxClientOptions::default(),
        };
        let cfg = m.add_user(&add).await.unwrap();
        assert_eq!(cfg.protocol(), Protocol::SingBox);
        assert!(cfg.share_string().starts_with("vless://"));
        assert!(cfg.share_string().contains("@vpn.example.com:443"));
        assert_eq!(serde_json::to_value(&cfg).unwrap()["protocol"], "singbox");

        m.remove_user(&RemoveUserRequest {
            protocol: Protocol::SingBox,
            user: "alice".into(),
        })
        .await
        .unwrap();
        assert!(!std::fs::read_to_string(&path).unwrap().contains("alice"));

        let no_host = manager(&path, None);
        let err = no_host.add_user(&add).await.unwrap_err();
        assert!(matches!(err, ApiError::MissingHost(Protocol::SingBox)));
    }

    /// An xray exit gets a protocol user; the entry's sing-box connects as that user.
    #[tokio::test]
    async fn split_routing_through_an_xray_exit() {
        let dir = tempfile::tempdir().unwrap();
        let exit = manager(&dir.path().join("exit.json"), Some("b.example.com"));
        exit.install(&reality_install()).await.unwrap();
        let user = exit
            .add_user(&add(&routing::exit_user_name("entry")))
            .await
            .unwrap();
        let tag = routing::exit_tag("b");
        let plan = routing::RoutingPlan {
            exits: vec![routing::RoutingExit {
                tag: tag.clone(),
                country: Some("NL".into()),
                outbound: routing::ExitOutbound::Outbound(
                    routing::exit_outbound(&user, &tag).unwrap(),
                ),
            }],
            ..Default::default()
        };

        let entry_path = dir.path().join("entry.json");
        let entry = manager(&entry_path, Some("a.example.com"));
        let InstallRequest::SingBox { config: settings } = singbox_install("split-ru-multi.json")
        else {
            unreachable!()
        };
        entry.install_routed(&settings, &plan).await.unwrap();
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&entry_path).unwrap()).unwrap();
        let AddUserResponse::Xray(xray_user) = &user else {
            unreachable!()
        };
        let outbound = &entry.exit_outbounds().await.unwrap()[0];
        assert_eq!(outbound["tag"], "exit-b");
        assert_eq!(outbound["uuid"], xray_user.secret);
        assert_eq!(outbound["server"], "b.example.com");
        assert_eq!(config["route"]["final"], "exit-b");
        assert!(routing::reusable_outbound(
            &entry.exit_outbounds().await.unwrap(),
            "exit-b",
            "b.example.com"
        )
        .is_some());
    }

    #[tokio::test]
    async fn add_user_requires_host() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let m = manager(&path, None);
        m.install(&reality_install()).await.unwrap();

        let err = m.add_user(&add("alice")).await.unwrap_err();
        assert!(matches!(err, ApiError::MissingHost(Protocol::Xray)));

        let with_address = AddUserRequest::Xray {
            user: "alice".into(),
            options: XrayClientOptions {
                address: Some("1.2.3.4".into()),
                ..Default::default()
            },
        };
        assert!(m
            .add_user(&with_address)
            .await
            .unwrap()
            .share_string()
            .contains("@1.2.3.4:443"));
    }

    #[tokio::test]
    async fn amneziawg_install_add_remove_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("awg0.json");
        let conf = path.with_extension("conf");
        let m = manager(&path, Some("vpn.example.com"));
        let install: InstallRequest =
            serde_json::from_value(json!({ "protocol": "amneziawg", "config": {} })).unwrap();
        m.install(&install).await.unwrap();
        let add: AddUserRequest = serde_json::from_value(json!({
            "protocol": "amneziawg",
            "user": "alice",
            "options": { "allowed_ips": ["10.8.0.0/24"] }
        }))
        .unwrap();
        let cfg = m.add_user(&add).await.unwrap();
        assert_eq!(cfg.protocol(), Protocol::AmneziaWg);
        assert!(cfg
            .share_string()
            .contains("Endpoint = vpn.example.com:51820"));
        assert!(cfg.share_string().contains("AllowedIPs = 10.8.0.0/24"));
        assert_eq!(serde_json::to_value(&cfg).unwrap()["protocol"], "amneziawg");
        assert!(std::fs::read_to_string(&conf)
            .unwrap()
            .contains("# Name = alice"));

        m.remove_user(&RemoveUserRequest {
            protocol: Protocol::AmneziaWg,
            user: "alice".into(),
        })
        .await
        .unwrap();
        assert!(!std::fs::read_to_string(&conf).unwrap().contains("alice"));

        let err = manager(&path, None).add_user(&add).await.unwrap_err();
        assert!(matches!(err, ApiError::MissingHost(Protocol::AmneziaWg)));
    }

    #[test]
    fn ssh_destination_supplies_link_host() {
        let config = |dest: &str, host: Option<&str>| ManagerConfig {
            target: Target::Ssh(SshTarget::new(dest)),
            xray: XrayConfig {
                server_host: host.map(str::to_string),
                ..Default::default()
            },
            ..Default::default()
        };
        let host = |c| {
            VpnManager::with_runner(c, FakeRunner::new(vec![]))
                .unwrap()
                .xray_host
        };
        assert_eq!(
            host(config("root@1.2.3.4", None)).as_deref(),
            Some("1.2.3.4")
        );
        assert_eq!(
            host(config("root@1.2.3.4", Some("vpn.example.com"))).as_deref(),
            Some("vpn.example.com")
        );
        assert_eq!(host(config("myvps", None)), None);
        // sing-box gets the SSH host too, independently of xray's override.
        let m = VpnManager::with_runner(
            config("root@1.2.3.4", Some("vpn.example.com")),
            FakeRunner::new(vec![]),
        )
        .unwrap();
        assert_eq!(m.singbox_host.as_deref(), Some("1.2.3.4"));
    }

    #[test]
    fn new_rejects_invalid_ssh_target() {
        let config = ManagerConfig {
            target: Target::Ssh(SshTarget::new("bad host")),
            ..Default::default()
        };
        assert!(VpnManager::new(config).is_err());
    }

    #[test]
    fn target_deserializes() {
        let config: ManagerConfig = serde_json::from_value(json!({
            "target": { "type": "ssh", "destination": "root@1.2.3.4", "port": 2222, "sudo": true }
        }))
        .unwrap();
        let Target::Ssh(ssh) = config.target else {
            panic!("expected ssh target")
        };
        assert_eq!(ssh.port, Some(2222));
        assert!(ssh.sudo);
    }

    #[test]
    fn set_dns_rewrites_each_protocol_config() {
        let mut xray = example_install(Protocol::Xray, "xray", "vless-reality-vision.json");
        xray.set_dns(&["https://1.1.1.1/dns-query", "8.8.8.8"])
            .unwrap();
        let InstallRequest::Xray { config } = &xray else {
            panic!("expected xray install")
        };
        assert_eq!(
            config.config()["dns"]["servers"],
            json!(["https://1.1.1.1/dns-query", "8.8.8.8"])
        );

        let mut singbox = singbox_install("vless-reality-vision.json");
        singbox.set_dns(&["tls://1.1.1.1"]).unwrap();
        let InstallRequest::SingBox { config } = &singbox else {
            panic!("expected sing-box install")
        };
        assert_eq!(config.config()["dns"]["servers"][0]["type"], "tls");

        let mut awg = example_install(Protocol::AmneziaWg, "amneziawg", "basic.json");
        awg.set_dns(&["9.9.9.9"]).unwrap();
        let InstallRequest::AmneziaWg { config } = &awg else {
            panic!("expected amneziawg install")
        };
        assert_eq!(config.dns, ["9.9.9.9"]);

        assert!(awg.set_dns(&["https://1.1.1.1"]).is_err());
        assert!(xray.set_dns(&["tls://1.1.1.1"]).is_err());
        assert!(xray.set_dns::<&str>(&[]).is_err());
    }

    #[test]
    fn requests_deserialize_from_json() {
        let install: InstallRequest = serde_json::from_value(json!({
            "protocol": "xray",
            "config": { "inbounds": [{ "tag": "main", "port": 443, "protocol": "vless" }] }
        }))
        .unwrap();
        let InstallRequest::Xray { config } = &install else {
            panic!("expected xray install")
        };
        assert_eq!(config.config()["inbounds"][0]["tag"], "main");
        assert_eq!(
            serde_json::to_value(&install).unwrap()["config"]["inbounds"][0]["port"],
            443
        );

        let add: AddUserRequest = serde_json::from_value(json!({
            "protocol": "xray",
            "user": "alice",
            "options": { "inbound_tag": "main", "flow": "vision" }
        }))
        .unwrap();
        let AddUserRequest::Xray { options, .. } = add else {
            panic!("expected xray add-user")
        };
        assert_eq!(options.flow, Some(Flow::Vision));

        let add: AddUserRequest = serde_json::from_value(json!({
            "protocol": "singbox",
            "user": "alice",
            "options": { "inbound_tag": "ss" }
        }))
        .unwrap();
        let AddUserRequest::SingBox { options, .. } = add else {
            panic!("expected sing-box add-user")
        };
        assert_eq!(options.inbound_tag.as_deref(), Some("ss"));

        let config: ManagerConfig = serde_json::from_value(json!({})).unwrap();
        assert_eq!(config.xray.path(), PathBuf::from(DEFAULT_XRAY_CONFIG_PATH));
        let out: XrayConfig = serde_json::from_value(json!({ "instance": "out" })).unwrap();
        assert_eq!(out.path(), PathBuf::from("/usr/local/etc/xray/out.json"));
        let bad = ManagerConfig {
            xray: XrayConfig {
                instance: Some("config".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        assert!(VpnManager::with_runner(bad, FakeRunner::new(vec![])).is_err());
        assert_eq!(
            config.singbox.config_path,
            PathBuf::from(DEFAULT_SINGBOX_CONFIG_PATH)
        );
    }

    fn example_connectors() -> Vec<(PathBuf, ConnectorSettings)> {
        let dir = example_config("connectors");
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        files.sort();
        assert!(
            !files.is_empty(),
            "expected connectors in {}",
            dir.display()
        );
        files
            .into_iter()
            .map(|path| {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                // The file name's prefix is the connector type.
                let kind = ConnectorType::from_file_name(&name)
                    .unwrap_or_else(|| panic!("{name}: name must start with the connector type"));
                let settings = ConnectorSettings::from_json(kind, &std::fs::read(&path).unwrap())
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
                (path, settings)
            })
            .collect()
    }

    /// The example `configs/<dir>/<file>` as an install request for `protocol`.
    fn example_install(protocol: Protocol, dir: &str, file: &str) -> InstallRequest {
        let bytes = std::fs::read(example_config(dir).join(file)).unwrap();
        InstallRequest::from_json(protocol, &bytes).unwrap()
    }

    fn singbox_install(example: &str) -> InstallRequest {
        example_install(Protocol::SingBox, "sing-box", example)
    }

    /// The vision example of `protocol`.
    fn vision_install(protocol: Protocol) -> InstallRequest {
        match protocol {
            Protocol::Xray => example_install(Protocol::Xray, "xray", "vless-reality-vision.json"),
            Protocol::SingBox => singbox_install("vless-reality-vision.json"),
            Protocol::AmneziaWg => panic!("no vision example for amneziawg"),
            Protocol::NaiveProxy => panic!("no vision example for naiveproxy"),
        }
    }

    /// Installs the vision example of `protocol` on server A and B (and on one server for
    /// `Both`), then applies `settings` the way `matswuuu-vpn connector install` does.
    async fn install_connector(
        dir: &Path,
        protocol: Protocol,
        settings: &ConnectorSettings,
    ) -> Vec<(ConnectorSide, PathBuf)> {
        let server = vision_install(protocol);
        let remote = Link::Remote {
            b_host: Some("203.0.113.20".into()),
        };
        let cases = if settings.kind() == ConnectorType::Warp {
            // WARP is an outbound of A only: no inbound, no both-sides step.
            vec![(ConnectorSide::Outbound, remote)]
        } else {
            vec![
                (ConnectorSide::Inbound, remote.clone()),
                (ConnectorSide::Outbound, remote),
                (ConnectorSide::Both, Link::SameServer),
            ]
        };
        let mut out = Vec::new();
        for (side, link) in cases {
            let path = dir.join(format!("{side:?}.json"));
            let m = manager(&path, Some("vpn.example.com"));
            m.install(&server).await.unwrap();
            let connector = settings.build(&link).unwrap();
            m.apply_connector(protocol, &connector, side).await.unwrap();
            // Applying again replaces instead of adding a second copy.
            m.apply_connector(protocol, &connector, side).await.unwrap();
            out.push((side, path));
        }
        out
    }

    #[tokio::test]
    async fn example_connectors_apply_to_example_server() {
        for protocol in [Protocol::Xray, Protocol::SingBox] {
            example_connectors_apply_to(protocol).await;
        }
    }

    /// Whether `protocol` can play every end of `settings` the way `install_connector` applies
    /// it. sing-box has no XHTTP or mKCP transport, so it can't take either end of a vless or
    /// vless-kcp connector. An amneziawg connector goes from AmneziaWG to another protocol on
    /// the same server, never within one protocol nor across servers: see
    /// `amneziawg_example_connector_applies_on_one_server`.
    fn supported(protocol: Protocol, settings: &ConnectorSettings) -> bool {
        match settings.kind() {
            ConnectorType::Amneziawg => false,
            ConnectorType::Vless | ConnectorType::VlessKcp => protocol != Protocol::SingBox,
            ConnectorType::Socks5 | ConnectorType::Interface | ConnectorType::Warp => true,
        }
    }

    /// The amneziawg example the way `connector install --type amneziawg` applies it: B's tun
    /// first (sing-box or xray), then the policy routing on AmneziaWG, on one server.
    async fn install_amneziawg_example(dir: &Path, b: Protocol) -> (PathBuf, FakeRunner) {
        let (_, settings) = example_connectors()
            .into_iter()
            .find(|(_, s)| s.kind() == ConnectorType::Amneziawg)
            .expect("an amneziawg example");
        let path = dir.join(format!("{b:?}.json"));
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        let config = ManagerConfig {
            xray: XrayConfig {
                config_path: Some(path.clone()),
                ..Default::default()
            },
            singbox: SingBoxConfig {
                config_path: path.clone(),
                server_host: None,
            },
            amneziawg: AmneziaWgConfig {
                config_path: dir.join("awg0.conf"),
                server_host: None,
            },
            ..Default::default()
        };
        let m = VpnManager::with_runner(config, runner).unwrap();
        m.install(&vision_install(b)).await.unwrap();
        ConnectorType::Amneziawg
            .check_ends(Protocol::AmneziaWg, b, true)
            .unwrap();
        let connector = settings.build(&Link::SameServer).unwrap();
        for _ in 0..2 {
            for (protocol, side) in connector_steps(Protocol::AmneziaWg, b, false) {
                m.apply_connector(protocol, &connector, side).await.unwrap();
            }
        }
        // Neither A nor B can play the other end, nor both.
        for (protocol, side) in [
            (b, ConnectorSide::Outbound),
            (b, ConnectorSide::Both),
            (Protocol::AmneziaWg, ConnectorSide::Inbound),
        ] {
            let err = m
                .apply_connector(protocol, &connector, side)
                .await
                .unwrap_err();
            assert!(
                matches!(err, ApiError::Backend(BackendError::Unsupported(_))),
                "{protocol:?} {side:?}: {err}"
            );
        }
        (path, handle)
    }

    #[tokio::test]
    async fn amneziawg_example_connector_applies_on_one_server() {
        for b in [Protocol::SingBox, Protocol::Xray] {
            let dir = tempfile::tempdir().unwrap();
            let (path, handle) = install_amneziawg_example(dir.path(), b).await;
            let config: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
            let tuns: Vec<_> = config["inbounds"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|i| i["tag"] == "connector-awg-entry-in")
                .collect();
            assert_eq!(tuns.len(), 1, "{b:?}");
            let unit = if b == Protocol::SingBox {
                "sing-box"
            } else {
                "xray"
            };
            let calls = handle.calls();
            let hooks = calls
                .iter()
                .filter(|(p, a)| {
                    p == "bash"
                        && a[3]
                            == format!(
                                "/etc/systemd/system/{unit}.service.d/matswuuu-vpn-awg-route-awg-entry.conf"
                            )
                })
                .count();
            assert_eq!(hooks, 2, "{b:?}");
            let routes: Vec<_> = calls
                .iter()
                .filter(|(p, a)| p == "bash" && a.get(3).is_some_and(|id| id == "awg-entry"))
                .collect();
            assert_eq!(routes.len(), 2, "{b:?}");
            assert!(routes[0].1[5].contains("\nTUN=awg-sb\n"));
            assert!(routes[0].1[5].contains("\nIFACE=awg0\n"));
        }
    }

    #[tokio::test]
    async fn singbox_rejects_vless_connectors() {
        let dir = tempfile::tempdir().unwrap();
        let m = manager(&dir.path().join("config.json"), Some("vpn.example.com"));
        m.install(&vision_install(Protocol::SingBox)).await.unwrap();
        for (kind, file) in [
            (ConnectorType::Vless, "vless-chain.json"),
            (ConnectorType::VlessKcp, "vless-kcp-chain.json"),
        ] {
            let settings = ConnectorSettings::from_json(
                kind,
                &std::fs::read(example_config("connectors").join(file)).unwrap(),
            )
            .unwrap();
            let connector = settings.build(&Link::SameServer).unwrap();
            for side in [ConnectorSide::Inbound, ConnectorSide::Outbound] {
                let err = m
                    .apply_connector(Protocol::SingBox, &connector, side)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(err, ApiError::Backend(BackendError::Unsupported(_))),
                    "{file}: {err}"
                );
            }
        }
    }

    async fn example_connectors_apply_to(protocol: Protocol) {
        for (file, settings) in example_connectors() {
            if !supported(protocol, &settings) {
                continue;
            }
            let dir = tempfile::tempdir().unwrap();
            for (side, path) in install_connector(dir.path(), protocol, &settings).await {
                let config: serde_json::Value =
                    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
                let name = format!("{protocol:?} {} {side:?}", file.display());
                let inbounds = config["inbounds"].as_array().unwrap();
                let outbounds = config["outbounds"].as_array().unwrap();
                assert_eq!(
                    inbounds.len(),
                    1 + usize::from(side.has_inbound()),
                    "{name}"
                );
                let example_outbounds = match protocol {
                    Protocol::Xray => 2,
                    _ => 1,
                };
                if settings.kind() == ConnectorType::Warp {
                    // WARP adds an output (the example binds an existing interface) and an
                    // explicit block target; the count depends on what the config already has.
                    assert!(outbounds.len() > example_outbounds, "{name}");
                    assert!(
                        outbounds[0]["tag"]
                            .as_str()
                            .is_some_and(|t| t.ends_with("-out")),
                        "{name}"
                    );
                    let blocked = if protocol == Protocol::Xray {
                        outbounds.iter().any(|o| o["protocol"] == "blackhole")
                    } else {
                        outbounds.iter().any(|o| o["type"] == "block")
                    };
                    assert!(blocked, "{name}: no block target");
                    // Never a direct/freedom fallback for WARP-selected traffic.
                    if protocol == Protocol::Xray {
                        let balancer = &config["routing"]["balancers"][0];
                        let fallback = balancer["fallbackTag"].as_str().unwrap();
                        assert!(
                            outbounds
                                .iter()
                                .any(|o| o["tag"] == fallback && o["protocol"] == "blackhole"),
                            "{name}: fallback {fallback}"
                        );
                    } else {
                        let fin = config["route"]["final"].as_str().unwrap();
                        assert!(fin.ends_with("-out"), "{name}: route.final {fin}");
                    }
                } else {
                    assert_eq!(
                        outbounds.len(),
                        example_outbounds + usize::from(side.has_outbound()),
                        "{name}"
                    );
                    if side.has_outbound() {
                        assert!(
                            outbounds[0]["tag"].as_str().unwrap().ends_with("-out"),
                            "{name}"
                        );
                    }
                }
                assert!(!config.to_string().contains("{{"), "{name}");
            }
        }
    }

    /// `cargo test -p vpn-api -- --ignored` with a recent `xray` (one with the tun inbound) in PATH.
    #[tokio::test]
    #[ignore = "needs an xray binary in PATH"]
    async fn example_connectors_pass_xray_test() {
        let xray_test = |path: &Path, what: &str| {
            let out = std::process::Command::new("xray")
                .args(["run", "-test", "-config"])
                .arg(path)
                .output()
                .expect("running xray");
            assert!(
                out.status.success(),
                "{what}: {}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        };
        for (file, settings) in example_connectors() {
            if !supported(Protocol::Xray, &settings) {
                continue;
            }
            let dir = tempfile::tempdir().unwrap();
            for (side, path) in install_connector(dir.path(), Protocol::Xray, &settings).await {
                xray_test(&path, &format!("{} {side:?}", file.display()));
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = install_amneziawg_example(dir.path(), Protocol::Xray).await;
        xray_test(&path, "amneziawg example on xray");
    }

    /// `cargo test -p vpn-api -- --ignored` with `sing-box` in PATH.
    #[tokio::test]
    #[ignore = "needs a sing-box binary in PATH"]
    async fn example_connectors_pass_sing_box_check() {
        for (file, settings) in example_connectors() {
            if !supported(Protocol::SingBox, &settings) {
                continue;
            }
            let dir = tempfile::tempdir().unwrap();
            for (side, path) in install_connector(dir.path(), Protocol::SingBox, &settings).await {
                sing_box_check(&path, &format!("{} {side:?}", file.display()));
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = install_amneziawg_example(dir.path(), Protocol::SingBox).await;
        sing_box_check(&path, "amneziawg example on sing-box");
    }

    fn sing_box_check(path: &Path, what: &str) {
        let out = std::process::Command::new("sing-box")
            .args(["check", "-c"])
            .arg(path)
            .output()
            .expect("running sing-box");
        assert!(
            out.status.success(),
            "{what}: {}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn client_config_serializes() {
        let cfg = AddUserResponse::Xray(XrayClientConfig {
            name: "alice".into(),
            inbound: "main".into(),
            inbound_protocol: InboundProtocol::Vless,
            transport: Transport::Tcp,
            security: ClientSecurity::None,
            address: "1.2.3.4".into(),
            port: 443,
            secret: "id".into(),
            flow: None,
            remark: "alice".into(),
        });
        let value = serde_json::to_value(&cfg).unwrap();
        assert_eq!(value["protocol"], "xray");
        assert_eq!(value["secret"], "id");
        assert!(cfg.share_string().starts_with("vless://id@1.2.3.4:443?"));
    }
}
