//! Reaching nodes and running `vpn-api` operations on them.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use vpn_api::routing::RoutingPlan;
use vpn_api::runner::ssh_client::{ConnectError, SshLogin, SshSession};
use vpn_api::runner::{CommandRunner, RemoteRunner, SystemRunner};
use vpn_api::singbox::SingBoxServerSettings;
use vpn_api::{
    AddUserRequest, AddUserResponse, AmneziaWgConfig, Connector as VpnConnector, ConnectorSide,
    InstallRequest, ManagerConfig, NaiveProxyConfig, Protocol, RemoveUserRequest, ServerConfigText,
    SingBoxConfig, SshTarget, Target, VpnManager, XrayConfig, DEFAULT_AMNEZIAWG_CONFIG_PATH,
    DEFAULT_NAIVEPROXY_CONFIG_PATH, DEFAULT_SINGBOX_CONFIG_PATH,
};

use crate::api::{NodeKind, NodeProtocol};
use crate::state::NodeRecord;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NodeError {
    #[error(transparent)]
    Connect(ConnectError),
    #[error("{0}")]
    Failed(String),
}

impl From<vpn_api::ApiError> for NodeError {
    fn from(e: vpn_api::ApiError) -> Self {
        Self::Failed(e.to_string())
    }
}

impl From<vpn_api::BackendError> for NodeError {
    fn from(e: vpn_api::BackendError) -> Self {
        Self::Failed(e.to_string())
    }
}

/// An open connection to a node.
pub struct NodeConn {
    runner: Arc<dyn CommandRunner>,
    ssh: Option<Arc<RemoteRunner<SshSession>>>,
}

impl NodeConn {
    pub fn new(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner, ssh: None }
    }

    pub fn runner(&self) -> Arc<dyn CommandRunner> {
        self.runner.clone()
    }

    pub async fn close(self) {
        if let Some(ssh) = self.ssh {
            ssh.shell().close().await;
        }
    }
}

/// Opens connections to nodes; tests swap in fake runners.
#[async_trait]
pub trait Connector: Send + Sync + 'static {
    async fn connect(&self, node: &NodeRecord) -> Result<NodeConn, NodeError>;
}

/// The real thing: this machine for the local node, russh for the others.
pub struct RealConnector;

#[async_trait]
impl Connector for RealConnector {
    async fn connect(&self, node: &NodeRecord) -> Result<NodeConn, NodeError> {
        match node.kind {
            NodeKind::Local => Ok(NodeConn::new(Arc::new(SystemRunner))),
            NodeKind::Ssh => {
                let auth = node.auth.as_ref().ok_or_else(|| {
                    NodeError::Failed(vpn_i18n::tr!("node has no SSH credentials"))
                })?;
                let login = SshLogin {
                    host: &node.host,
                    port: node.port,
                    user: &node.user,
                    auth,
                };
                let session = SshSession::connect(login, node.host_key.clone())
                    .await
                    .map_err(NodeError::Connect)?;
                let runner = Arc::new(RemoteRunner::new(session, node.sudo));
                Ok(NodeConn {
                    runner: runner.clone(),
                    ssh: Some(runner),
                })
            }
        }
    }
}

/// Manager config for `protocol` on `node`.
pub fn manager_config(node: &NodeRecord, protocol: &NodeProtocol) -> ManagerConfig {
    let server_host = node.link_host();
    let target = match node.kind {
        NodeKind::Local => Target::Local,
        NodeKind::Ssh => Target::Ssh(SshTarget::new(format!("{}@{}", node.user, node.host))),
    };
    // The configured path is only for this protocol's backend.
    let path_for = |backend: Protocol| {
        protocol
            .config_path
            .as_deref()
            .filter(|_| protocol.protocol == backend)
            .map(PathBuf::from)
    };
    ManagerConfig {
        target,
        xray: XrayConfig {
            config_path: path_for(Protocol::Xray),
            instance: protocol.instance.clone(),
            server_host: server_host.clone(),
        },
        singbox: SingBoxConfig {
            config_path: path_for(Protocol::SingBox)
                .unwrap_or_else(|| DEFAULT_SINGBOX_CONFIG_PATH.into()),
            server_host: server_host.clone(),
        },
        amneziawg: AmneziaWgConfig {
            config_path: path_for(Protocol::AmneziaWg)
                .unwrap_or_else(|| DEFAULT_AMNEZIAWG_CONFIG_PATH.into()),
            server_host: server_host.clone(),
        },
        naiveproxy: NaiveProxyConfig {
            config_path: path_for(Protocol::NaiveProxy)
                .unwrap_or_else(|| DEFAULT_NAIVEPROXY_CONFIG_PATH.into()),
            server_host,
        },
    }
}

fn manager(
    conn: &NodeConn,
    node: &NodeRecord,
    protocol: &NodeProtocol,
) -> Result<VpnManager<Arc<dyn CommandRunner>>, NodeError> {
    Ok(VpnManager::with_runner(
        manager_config(node, protocol),
        conn.runner(),
    )?)
}

/// OS, installed backends and the remote user.
pub async fn check(conn: &NodeConn) -> Result<String, NodeError> {
    let script = r#"uname -srm
for b in xray sing-box awg; do
  if command -v "$b" >/dev/null 2>&1; then echo "$b: $("$b" version 2>/dev/null | head -n 1)"; else echo "$b: not installed"; fi
done
id -un"#;
    let out = conn.runner.run("sh", &["-c".into(), script.into()]).await?;
    if !out.success() {
        return Err(NodeError::Failed(out.error_text()));
    }
    Ok(out.stdout.trim_end().to_string())
}

/// Install `protocol` on `node`; returns the install's notes (see
/// [`vpn_api::VpnManager::install`]).
pub async fn install(
    conn: &NodeConn,
    node: &NodeRecord,
    protocol: &NodeProtocol,
    request: &InstallRequest,
) -> Result<Vec<String>, NodeError> {
    Ok(manager(conn, node, protocol)?.install(request).await?)
}

pub async fn add_user(
    conn: &NodeConn,
    node: &NodeRecord,
    protocol: &NodeProtocol,
    request: &AddUserRequest,
) -> Result<AddUserResponse, NodeError> {
    Ok(manager(conn, node, protocol)?.add_user(request).await?)
}

/// Apply `side` of `connector` to `protocol` on `node`; returns its notes (see
/// [`vpn_api::VpnManager::apply_connector`]).
pub async fn apply_connector(
    conn: &NodeConn,
    node: &NodeRecord,
    protocol: &NodeProtocol,
    connector: &VpnConnector,
    side: ConnectorSide,
) -> Result<Vec<String>, NodeError> {
    Ok(manager(conn, node, protocol)?
        .apply_connector(protocol.protocol, connector, side)
        .await?)
}

/// The node's country, asked from the node itself (see `vpn_api::routing::detect_country`).
pub async fn detect_country(conn: &NodeConn) -> Result<String, NodeError> {
    Ok(vpn_api::routing::detect_country(conn.runner.as_ref()).await?)
}

/// Of the TLS server names `sites`, those the node can't complete a handshake with (see
/// `vpn_api::reality_discovery::unreachable`).
pub async fn unreachable_sites(
    conn: &NodeConn,
    sites: &[String],
) -> Result<Vec<String>, NodeError> {
    Ok(vpn_api::reality_discovery::unreachable(conn.runner.as_ref(), sites).await?)
}

/// The route from the node to `host`, its round trip timed by TCP connects to `port` (see
/// `vpn_api::trace::trace`).
pub async fn trace(
    conn: &NodeConn,
    host: &str,
    port: u16,
) -> Result<vpn_api::trace::HostTrace, NodeError> {
    Ok(vpn_api::trace::trace(conn.runner.as_ref(), host, port).await?)
}

/// Merge split routing `plan` into the sing-box `protocol` of `node`.
pub async fn apply_routing(
    conn: &NodeConn,
    node: &NodeRecord,
    protocol: &NodeProtocol,
    plan: &RoutingPlan,
) -> Result<(), NodeError> {
    Ok(manager(conn, node, protocol)?.apply_routing(plan).await?)
}

/// Install the sing-box `protocol` of `node` with `settings`, split routing `plan` merged in;
/// returns the install's notes.
pub async fn install_routed(
    conn: &NodeConn,
    node: &NodeRecord,
    protocol: &NodeProtocol,
    settings: &SingBoxServerSettings,
    plan: &RoutingPlan,
) -> Result<Vec<String>, NodeError> {
    Ok(manager(conn, node, protocol)?
        .install_routed(settings, plan)
        .await?)
}

pub async fn remove_user(
    conn: &NodeConn,
    node: &NodeRecord,
    protocol: &NodeProtocol,
    name: &str,
) -> Result<(), NodeError> {
    let request = RemoveUserRequest {
        protocol: protocol.protocol,
        user: name.to_string(),
    };
    Ok(manager(conn, node, protocol)?.remove_user(&request).await?)
}

/// The config file of `protocol` on `node`, with its secrets hidden.
pub async fn server_config(
    conn: &NodeConn,
    node: &NodeRecord,
    protocol: &NodeProtocol,
) -> Result<ServerConfigText, NodeError> {
    Ok(manager(conn, node, protocol)?
        .server_config(protocol.protocol)
        .await?)
}

/// Remove `protocol` from `node`; returns what the node reports having done.
pub async fn uninstall(
    conn: &NodeConn,
    node: &NodeRecord,
    protocol: &NodeProtocol,
) -> Result<String, NodeError> {
    Ok(manager(conn, node, protocol)?
        .uninstall(protocol.protocol)
        .await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_per_protocol() {
        let node = NodeRecord {
            public_host: Some("vpn.example.com".into()),
            ..NodeRecord::test_ssh("203.0.113.10")
        };
        let xray = NodeProtocol {
            id: "p".into(),
            protocol: Protocol::Xray,
            instance: Some("relay".into()),
            config_path: None,
        };
        let c = manager_config(&node, &xray);
        assert_eq!(
            c.xray.path(),
            PathBuf::from("/usr/local/etc/xray/relay.json")
        );
        assert_eq!(c.xray.server_host.as_deref(), Some("vpn.example.com"));
        let sb = NodeProtocol {
            protocol: Protocol::SingBox,
            instance: None,
            config_path: Some("/etc/sb.json".into()),
            ..xray
        };
        let c = manager_config(&node, &sb);
        assert_eq!(c.singbox.config_path, PathBuf::from("/etc/sb.json"));
        assert_eq!(c.xray.config_path, None);
        assert_eq!(
            c.amneziawg.config_path,
            PathBuf::from(DEFAULT_AMNEZIAWG_CONFIG_PATH)
        );
        let awg = NodeProtocol {
            protocol: Protocol::AmneziaWg,
            config_path: Some("/etc/amnezia/amneziawg/awg1.conf".into()),
            ..sb
        };
        let c = manager_config(&node, &awg);
        assert_eq!(
            c.amneziawg.config_path,
            PathBuf::from("/etc/amnezia/amneziawg/awg1.conf")
        );
        assert_eq!(c.amneziawg.server_host.as_deref(), Some("vpn.example.com"));
        assert_eq!(
            c.singbox.config_path,
            PathBuf::from(DEFAULT_SINGBOX_CONFIG_PATH)
        );
    }
}
