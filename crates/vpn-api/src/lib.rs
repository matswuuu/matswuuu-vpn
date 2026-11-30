//! Client-facing API for matswuuu-vpn: serializable requests and responses plus
//! [`VpnManager`], which dispatches them to the protocol backends in `vpn-core`.

mod connector;

use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use vpn_core::backend::singbox::{
    SingBoxBackend, SingBoxClientConfig, SingBoxClientOptions, SingBoxServerSettings,
};
use vpn_core::backend::xray::XrayBackend;
use vpn_core::backend::VpnBackend;
use vpn_core::runner::{CommandRunner, HostRunner, SystemRunner};
use vpn_core::ssh::SshRunner;

pub use vpn_core::backend::xray::instance_config_path as xray_instance_config_path;
pub use vpn_core::backend::xray::validate_instance as validate_xray_instance;
pub use vpn_core::backend::xray::DEFAULT_CONFIG_PATH as DEFAULT_XRAY_CONFIG_PATH;
pub use vpn_core::backend::xray::{
    ClientSecurity, Flow, InboundProtocol, InboundSettings, RealitySettings, Security, TlsSettings,
    Transport, XHttpMode, XrayClientConfig, XrayClientOptions, XrayServerSettings,
};
/// sing-box types. They live in their own module because several share names with xray's.
pub mod singbox {
    pub use vpn_core::backend::singbox::DEFAULT_CONFIG_PATH;
    pub use vpn_core::backend::singbox::{
        ClientSecurity, Credentials, InboundProtocol, InboundSettings, RealitySettings, Security,
        SingBoxClientConfig, SingBoxClientOptions, SingBoxServerSettings, TlsSettings, Transport,
    };
}
pub use singbox::DEFAULT_CONFIG_PATH as DEFAULT_SINGBOX_CONFIG_PATH;
/// Placeholders a server settings config (xray or sing-box) may use for values generated on
/// install.
pub mod placeholders {
    pub use vpn_core::backend::template::{
        resolve_placeholder, PLACEHOLDERS, RANDOM_BASE64_16, RANDOM_BASE64_32, RANDOM_HEX,
        RANDOM_PASSWORD, RANDOM_PATH, RANDOM_REALITY_PRIVATE_KEY, RANDOM_SHORT_ID, RANDOM_UUID,
    };
}
pub use connector::{
    ConnectorSettings, ConnectorType, InterfaceConnectorSettings, Link, Socks5ConnectorSettings,
    VlessConnectorSettings, VlessKcpConnectorSettings,
};
pub use placeholders as xray_placeholders;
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
    Bound, ClientConfig, Connector, ConnectorSide, LinuxInterface, Protocol, Socks5, Socks5Auth,
    VlessKcp, VlessReality,
};
pub use vpn_core::error::BackendError;
pub use vpn_core::ssh::{SshAuth, SshTarget};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagerConfig {
    /// Machine to manage: this one, or a remote server over SSH.
    #[serde(default)]
    pub target: Target,
    #[serde(default)]
    pub xray: XrayConfig,
    #[serde(default)]
    pub singbox: SingBoxConfig,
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
#[serde(tag = "protocol", rename_all = "lowercase")]
pub enum InstallRequest {
    /// `config` is a complete xray server `config.json`, optionally with placeholders
    /// (see [`xray_placeholders`]).
    Xray { config: XrayServerSettings },
    /// `config` is a complete sing-box server `config.json`, optionally with placeholders.
    SingBox { config: SingBoxServerSettings },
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
}

/// Config for the user added by an [`AddUserRequest`] of the same protocol.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "lowercase")]
pub enum AddUserResponse {
    Xray(XrayClientConfig),
    SingBox(SingBoxClientConfig),
}

impl AddUserResponse {
    fn inner(&self) -> &dyn ClientConfig {
        match self {
            AddUserResponse::Xray(cfg) => cfg,
            AddUserResponse::SingBox(cfg) => cfg,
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
        "no server host configured for {0:?}: set it in the manager config or pass an address"
    )]
    MissingHost(Protocol),
    #[error("protocol {0:?} is not supported")]
    UnsupportedProtocol(Protocol),
}

pub struct VpnManager<R: CommandRunner = HostRunner> {
    config: ManagerConfig,
    xray_host: Option<String>,
    xray: XrayBackend<Arc<R>>,
    singbox_host: Option<String>,
    singbox: SingBoxBackend<Arc<R>>,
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
            runner,
            &config.singbox.config_path,
            singbox_host.clone().unwrap_or_default(),
        );
        Ok(Self {
            config,
            xray_host,
            xray,
            singbox_host,
            singbox,
        })
    }

    pub fn config(&self) -> &ManagerConfig {
        &self.config
    }

    pub fn supported_protocols(&self) -> &'static [Protocol] {
        &[Protocol::Xray, Protocol::SingBox]
    }

    pub async fn install(&self, request: &InstallRequest) -> Result<(), ApiError> {
        match request {
            InstallRequest::Xray { config } => Ok(self.xray.install(config).await?),
            InstallRequest::SingBox { config } => Ok(self.singbox.install(config).await?),
        }
    }

    pub async fn add_user(&self, request: &AddUserRequest) -> Result<AddUserResponse, ApiError> {
        match request {
            AddUserRequest::Xray { user, options } => {
                if options.address.is_none() && self.xray_host.is_none() {
                    return Err(ApiError::MissingHost(Protocol::Xray));
                }
                Ok(AddUserResponse::Xray(
                    self.xray.add_user(user, options).await?,
                ))
            }
            AddUserRequest::SingBox { user, options } => {
                if options.address.is_none() && self.singbox_host.is_none() {
                    return Err(ApiError::MissingHost(Protocol::SingBox));
                }
                Ok(AddUserResponse::SingBox(
                    self.singbox.add_user(user, options).await?,
                ))
            }
        }
    }

    pub async fn remove_user(&self, request: &RemoveUserRequest) -> Result<(), ApiError> {
        match request.protocol {
            Protocol::Xray => Ok(self.xray.remove_user(&request.user).await?),
            Protocol::SingBox => Ok(self.singbox.remove_user(&request.user).await?),
            other => Err(ApiError::UnsupportedProtocol(other)),
        }
    }

    /// Make the `protocol` instance on this server play `side` of `connector`.
    pub async fn apply_connector(
        &self,
        protocol: Protocol,
        connector: &Connector,
        side: ConnectorSide,
    ) -> Result<(), ApiError> {
        match protocol {
            Protocol::Xray => Ok(self.xray.apply_connector(connector, side).await?),
            Protocol::SingBox => Ok(self.singbox.apply_connector(connector, side).await?),
            other => Err(ApiError::UnsupportedProtocol(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::json;
    use vpn_core::test_support::FakeRunner;

    use super::*;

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
    async fn remove_user_unsupported_protocol() {
        let dir = tempfile::tempdir().unwrap();
        let m = manager(&dir.path().join("config.json"), None);
        let err = m
            .remove_user(&RemoveUserRequest {
                protocol: Protocol::AmneziaWg,
                user: "alice".into(),
            })
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            ApiError::UnsupportedProtocol(Protocol::AmneziaWg)
        ));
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
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../configs/connectors");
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
                let kind = if name.starts_with("socks5-") {
                    ConnectorType::Socks5
                } else if name.starts_with("interface-") {
                    ConnectorType::Interface
                } else if name.starts_with("vless-kcp-") {
                    ConnectorType::VlessKcp
                } else if name.starts_with("vless-") {
                    ConnectorType::Vless
                } else {
                    panic!("{name}: name must start with the connector type")
                };
                let settings = ConnectorSettings::from_json(kind, &std::fs::read(&path).unwrap())
                    .unwrap_or_else(|e| panic!("{name}: {e}"));
                (path, settings)
            })
            .collect()
    }

    fn singbox_install(example: &str) -> InstallRequest {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../configs/sing-box")
            .join(example);
        InstallRequest::SingBox {
            config: SingBoxServerSettings::from_json(&std::fs::read(path).unwrap()).unwrap(),
        }
    }

    /// The vision example of `protocol`.
    fn vision_install(protocol: Protocol) -> InstallRequest {
        match protocol {
            Protocol::Xray => {
                let example = Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../configs/xray/vless-reality-vision.json");
                InstallRequest::Xray {
                    config: XrayServerSettings::from_json(&std::fs::read(example).unwrap())
                        .unwrap(),
                }
            }
            Protocol::SingBox => singbox_install("vless-reality-vision.json"),
            other => panic!("no example for {other:?}"),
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
        let cases = [
            (
                ConnectorSide::Inbound,
                Link::Remote {
                    b_host: Some("203.0.113.20".into()),
                },
            ),
            (
                ConnectorSide::Outbound,
                Link::Remote {
                    b_host: Some("203.0.113.20".into()),
                },
            ),
            (ConnectorSide::Both, Link::SameServer),
        ];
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

    /// sing-box has no XHTTP or mKCP transport, so it can't take either end of a vless or
    /// vless-kcp connector.
    fn supported(protocol: Protocol, settings: &ConnectorSettings) -> bool {
        !(protocol == Protocol::SingBox
            && matches!(
                settings.kind(),
                ConnectorType::Vless | ConnectorType::VlessKcp
            ))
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
                &std::fs::read(
                    Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../../configs/connectors")
                        .join(file),
                )
                .unwrap(),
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
                assert!(!config.to_string().contains("{{"), "{name}");
            }
        }
    }

    /// `cargo test -p vpn-api -- --ignored` with a recent `xray` (one with the tun inbound) in PATH.
    #[tokio::test]
    #[ignore = "needs an xray binary in PATH"]
    async fn example_connectors_pass_xray_test() {
        for (file, settings) in example_connectors() {
            let dir = tempfile::tempdir().unwrap();
            for (side, path) in install_connector(dir.path(), Protocol::Xray, &settings).await {
                let out = std::process::Command::new("xray")
                    .args(["run", "-test", "-config"])
                    .arg(&path)
                    .output()
                    .expect("running xray");
                assert!(
                    out.status.success(),
                    "{} {side:?}: {}{}",
                    file.display(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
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
                let out = std::process::Command::new("sing-box")
                    .args(["check", "-c"])
                    .arg(&path)
                    .output()
                    .expect("running sing-box");
                assert!(
                    out.status.success(),
                    "{} {side:?}: {}{}",
                    file.display(),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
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
