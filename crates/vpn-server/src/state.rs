//! What the server remembers: accounts, nodes with their protocols, and protocol users.
//! Kept in one JSON file, written atomically and readable by root only (it holds SSH
//! credentials).

use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use vpn_api::SshAuth;

use crate::api::{
    self, CloudServer, DnsConfig, InstalledConnector, NodeConnection, NodeKind, NodeProtocol,
    ProtocolUser, ProviderConfig,
};
use crate::secrets;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountRecord {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub admin: bool,
    #[serde(default)]
    pub nodes: Vec<String>,
    /// [`secrets::hash_key`] of the account's API key.
    pub key_hash: String,
    pub subscription_token: String,
}

impl AccountRecord {
    /// A new account and its API key.
    pub fn new(name: &str, admin: bool, nodes: Vec<String>) -> (Self, String) {
        let key = secrets::new_key();
        let record = Self {
            id: secrets::new_id(),
            name: name.to_string(),
            admin,
            nodes,
            key_hash: secrets::hash_key(&key),
            subscription_token: secrets::new_token(),
        };
        (record, key)
    }

    pub fn can_use(&self, node: &str) -> bool {
        self.admin || self.nodes.iter().any(|n| n == node)
    }

    /// `public_url` is the server's configured public URL, if any.
    pub fn view(&self, public_url: Option<&str>) -> api::Account {
        let path = format!("{}/{}", api::SUBSCRIPTION_PREFIX, self.subscription_token);
        api::Account {
            id: self.id.clone(),
            name: self.name.clone(),
            admin: self.admin,
            nodes: self.nodes.clone(),
            subscription_url: public_url.map(|u| format!("{}{path}", u.trim_end_matches('/'))),
            subscription_path: path,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    pub id: String,
    pub name: String,
    pub kind: NodeKind,
    #[serde(default)]
    pub host: String,
    #[serde(default = "api::default_ssh_port")]
    pub port: u16,
    #[serde(default = "api::default_ssh_user")]
    pub user: String,
    /// SSH credentials; `None` for the local node.
    #[serde(default)]
    pub auth: Option<SshAuth>,
    #[serde(default)]
    pub sudo: bool,
    #[serde(default)]
    pub public_host: Option<String>,
    #[serde(default)]
    pub host_key: Option<String>,
    #[serde(default)]
    pub protocols: Vec<NodeProtocol>,
}

impl NodeRecord {
    /// Address put into client links.
    pub fn link_host(&self) -> Option<String> {
        let host = match (trimmed(self.public_host.as_deref()), self.kind) {
            (Some(h), _) => h,
            (None, NodeKind::Ssh) => self.host.as_str(),
            (None, NodeKind::Local) => return None,
        };
        let host = vpn_api::bare_host(host);
        (!host.is_empty()).then(|| host.to_string())
    }

    pub fn protocol(&self, id: &str) -> Option<&NodeProtocol> {
        self.protocols.iter().find(|p| p.id == id)
    }

    /// Everyone sees the name and protocols; admins also how it is reached.
    pub fn view(&self, admin: bool) -> api::Node {
        api::Node {
            id: self.id.clone(),
            name: self.name.clone(),
            protocols: self.protocols.clone(),
            connection: admin.then(|| NodeConnection {
                kind: self.kind,
                host: self.host.clone(),
                port: self.port,
                user: self.user.clone(),
                auth: self.auth.as_ref().map_or("none", SshAuth::kind).to_string(),
                sudo: self.sudo,
                public_host: self.public_host.clone(),
                host_key: self.host_key.clone(),
            }),
        }
    }
}

/// A cloud provider account, with its credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRecord {
    pub id: String,
    pub name: String,
    pub config: ProviderConfig,
}

/// A server rented from a provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudServerRecord {
    #[serde(flatten)]
    pub server: CloudServer,
    /// What the provider needs to find the server's resources again (instance, security
    /// group, ...); `null` until it created them.
    #[serde(default)]
    pub provider_data: serde_json::Value,
    /// The admin user's key (the one given to the caller), until the server becomes a node
    /// (which then keeps it). `None` without `add_node`: then the key is never stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_auth: Option<SshAuth>,
    /// What the DNS provider needs to find the server's record again; `null` until it is made.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub dns_data: serde_json::Value,
}

impl CloudServerRecord {
    /// Take its DNS record away, for [`State::dns_cleanup`] if it was made.
    pub fn take_dns(&mut self) -> Option<DnsCleanup> {
        let record = self.server.dns.take()?;
        let data = std::mem::take(&mut self.dns_data);
        let ip = record.ip.clone()?;
        Some(DnsCleanup {
            id: secrets::new_id(),
            provider: record.provider,
            name: record.name,
            ip,
            data,
        })
    }
}

/// A DNS provider account, with its credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProviderRecord {
    pub id: String,
    pub name: String,
    pub config: DnsConfig,
}

/// An A record to delete: its server or node is gone. Kept until the provider deleted it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCleanup {
    pub id: String,
    /// [`DnsProviderRecord::id`].
    pub provider: String,
    pub name: String,
    /// It is only deleted while it still points here.
    pub ip: String,
    #[serde(default)]
    pub data: serde_json::Value,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub accounts: Vec<AccountRecord>,
    #[serde(default)]
    pub nodes: Vec<NodeRecord>,
    #[serde(default)]
    pub users: Vec<ProtocolUser>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub providers: Vec<ProviderRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cloud_servers: Vec<CloudServerRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_providers: Vec<DnsProviderRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_cleanup: Vec<DnsCleanup>,
    /// Connectors installed through this server, for the network map.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connectors: Vec<InstalledConnector>,
}

impl State {
    pub fn load(path: &Path) -> Result<Self, String> {
        Ok(load_json(path)?.unwrap_or_default())
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        save_json(path, self)
    }

    pub fn account(&self, id: &str) -> Option<&AccountRecord> {
        self.accounts.iter().find(|a| a.id == id)
    }

    pub fn account_mut(&mut self, id: &str) -> Option<&mut AccountRecord> {
        self.accounts.iter_mut().find(|a| a.id == id)
    }

    pub fn account_by_name(&self, name: &str) -> Option<&AccountRecord> {
        self.accounts.iter().find(|a| a.name == name)
    }

    /// The account `key` belongs to.
    pub fn account_by_key(&self, key: &str) -> Option<&AccountRecord> {
        let hash = secrets::hash_key(key);
        self.accounts
            .iter()
            .find(|a| secrets::constant_time_eq(a.key_hash.as_bytes(), hash.as_bytes()))
    }

    pub fn account_by_token(&self, token: &str) -> Option<&AccountRecord> {
        self.accounts
            .iter()
            .find(|a| secrets::constant_time_eq(a.subscription_token.as_bytes(), token.as_bytes()))
    }

    pub fn node(&self, id: &str) -> Option<&NodeRecord> {
        self.nodes.iter().find(|n| n.id == id)
    }

    pub fn node_mut(&mut self, id: &str) -> Option<&mut NodeRecord> {
        self.nodes.iter_mut().find(|n| n.id == id)
    }

    pub fn user(&self, id: &str) -> Option<&ProtocolUser> {
        self.users.iter().find(|u| u.id == id)
    }

    /// The subscriptions of `account`.
    pub fn users_of<'a>(&'a self, account: &'a str) -> impl Iterator<Item = &'a ProtocolUser> {
        self.users.iter().filter(move |u| u.owned_by(account))
    }

    pub fn admins(&self) -> usize {
        self.accounts.iter().filter(|a| a.admin).count()
    }

    /// The protocol user called `name` on `protocol` of `node`: backends identify users by
    /// name, so there is at most one.
    pub fn user_named(&self, node: &str, protocol: &str, name: &str) -> Option<&ProtocolUser> {
        self.users
            .iter()
            .find(|u| is_named(u, node, protocol, name))
    }

    /// Forget the protocol user called `name` on `protocol` of `node`, if there is one.
    pub fn forget_user_named(&mut self, node: &str, protocol: &str, name: &str) {
        self.users.retain(|u| !is_named(u, node, protocol, name));
    }

    /// Record `user`, replacing the one with the same name on the same protocol.
    pub fn record_user(&mut self, user: ProtocolUser) {
        self.forget_user_named(&user.node, &user.protocol, &user.name);
        self.users.push(user);
    }

    pub fn provider(&self, id: &str) -> Option<&ProviderRecord> {
        self.providers.iter().find(|p| p.id == id)
    }

    pub fn cloud_server(&self, id: &str) -> Option<&CloudServerRecord> {
        self.cloud_servers.iter().find(|v| v.server.id == id)
    }

    pub fn cloud_server_mut(&mut self, id: &str) -> Option<&mut CloudServerRecord> {
        self.cloud_servers.iter_mut().find(|v| v.server.id == id)
    }

    pub fn dns_provider(&self, id: &str) -> Option<&DnsProviderRecord> {
        self.dns_providers.iter().find(|p| p.id == id)
    }

    /// Forget node `id`, its protocols and protocol users. The cloud server it is stops
    /// being a node, and its DNS record goes to [`Self::dns_cleanup`]; the ids of what goes
    /// there are returned.
    pub fn remove_node(&mut self, id: &str) -> Vec<String> {
        let mut cleanup = Vec::new();
        for v in &mut self.cloud_servers {
            if v.server.node.as_deref() == Some(id) {
                v.server.node = None;
                cleanup.extend(v.take_dns());
            }
        }
        let ids = cleanup.iter().map(|c| c.id.clone()).collect();
        self.dns_cleanup.extend(cleanup);
        self.nodes.retain(|n| n.id != id);
        self.users.retain(|u| u.node != id);
        self.forget_connectors_on(id, None);
        for account in &mut self.accounts {
            account.nodes.retain(|n| n != id);
        }
        ids
    }

    /// Record a newly installed connector, forgetting the ones whose config it overwrote.
    pub fn record_connector(&mut self, connector: InstalledConnector) {
        self.connectors.retain(|c| !c.replaced_by(&connector));
        self.connectors.push(connector);
    }

    /// Forget the connectors with an end on `protocol` of `node` (any protocol with `None`).
    pub fn forget_connectors_on(&mut self, node: &str, protocol: Option<&str>) {
        self.connectors.retain(|c| !c.touches(node, protocol));
    }
}

fn is_named(user: &ProtocolUser, node: &str, protocol: &str, name: &str) -> bool {
    user.node == node && user.protocol == protocol && user.name == name
}

/// `s` without surrounding whitespace, or `None` if nothing is left.
pub fn trimmed(s: Option<&str>) -> Option<&str> {
    s.map(str::trim).filter(|s| !s.is_empty())
}

/// The JSON file at `path`; `None` if there is none.
pub fn load_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Write `value` as JSON with [`write_private`].
pub fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    write_private(path, &data)
}

/// Write `data` to `path` atomically, readable by the owner only.
pub fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    let err = |e: std::io::Error| format!("writing {}: {e}", path.display());
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(err)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&tmp);
    {
        use std::io::Write;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp).map_err(err)?;
        file.write_all(data).map_err(err)?;
        file.sync_all().map_err(err)?;
    }
    std::fs::rename(&tmp, path).map_err(err)
}

#[cfg(test)]
impl NodeRecord {
    /// An SSH node at `host` without credentials, for tests.
    pub(crate) fn test_ssh(host: &str) -> Self {
        Self {
            id: "n".into(),
            name: "vps".into(),
            kind: NodeKind::Ssh,
            host: host.into(),
            port: 22,
            user: "root".into(),
            auth: None,
            sudo: false,
            public_host: None,
            host_key: None,
            protocols: vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use vpn_api::{AddUserResponse, ClientSecurity, InboundProtocol, Transport, XrayClientConfig};

    use super::*;

    fn user(node: &str, name: &str) -> ProtocolUser {
        ProtocolUser {
            id: secrets::new_id(),
            node: node.into(),
            protocol: "p".into(),
            name: name.into(),
            account: None,
            config: AddUserResponse::Xray(XrayClientConfig {
                name: name.into(),
                inbound: "main".into(),
                inbound_protocol: InboundProtocol::Vless,
                transport: Transport::Tcp,
                security: ClientSecurity::None,
                address: "203.0.113.10".into(),
                port: 443,
                secret: "id".into(),
                flow: None,
                remark: name.into(),
            }),
        }
    }

    #[test]
    fn roundtrip_and_lookups() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        assert_eq!(State::load(&path).unwrap(), State::default());

        let mut state = State::default();
        let (admin, key) = AccountRecord::new("admin", true, vec![]);
        let token = admin.subscription_token.clone();
        state.accounts.push(admin);
        state.record_user(user("n1", "alice"));
        state.record_user(user("n1", "alice"));
        state.record_user(user("n2", "alice"));
        assert_eq!(state.users.len(), 2);
        state.save(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let loaded = State::load(&path).unwrap();
        assert_eq!(loaded, state);
        assert_eq!(loaded.account_by_key(&key).unwrap().name, "admin");
        assert!(loaded.account_by_key("vpns_wrong").is_none());
        assert!(loaded.account_by_token(&token).is_some());

        state.accounts[0].nodes = vec!["n1".into()];
        state.remove_node("n1");
        assert_eq!(state.users.len(), 1);
        assert!(state.accounts[0].nodes.is_empty());
    }

    fn connector(name: &str, a: (&str, &str), b: (&str, &str)) -> InstalledConnector {
        let end = |(node, protocol): (&str, &str)| api::ConnectorEndSpec {
            node: node.into(),
            protocol: protocol.into(),
        };
        InstalledConnector {
            id: secrets::new_id(),
            name: name.into(),
            kind: api::ConnectorType::Socks5,
            a: end(a),
            b: end(b),
            port: Some(1080),
        }
    }

    fn names(state: &State) -> Vec<&str> {
        state.connectors.iter().map(|c| c.name.as_str()).collect()
    }

    #[test]
    fn connectors_replace_and_follow_their_ends() {
        let mut state = State::default();
        state.record_connector(connector("ab", ("a", "x"), ("b", "x")));
        state.record_connector(connector("bc", ("b", "x"), ("c", "x")));
        // Another name between the same protocols is another connector.
        state.record_connector(connector("ab2", ("a", "x"), ("b", "x")));
        assert_eq!(names(&state), ["ab", "bc", "ab2"]);

        // The same name from A again overwrites A's outbound: the old one is gone.
        state.record_connector(connector("ab", ("a", "x"), ("c", "x")));
        assert_eq!(names(&state), ["bc", "ab2", "ab"]);
        // Within one protocol it overwrites both of its tags.
        state.record_connector(connector("bc", ("c", "x"), ("c", "x")));
        assert_eq!(names(&state), ["ab2", "ab", "bc"]);

        state.forget_connectors_on("a", Some("y"));
        assert_eq!(state.connectors.len(), 3);
        state.forget_connectors_on("a", Some("x"));
        assert_eq!(names(&state), ["bc"]);
        state.nodes.push(NodeRecord {
            id: "c".into(),
            ..NodeRecord::test_ssh("203.0.113.30")
        });
        state.remove_node("c");
        assert!(state.connectors.is_empty());
    }

    #[test]
    fn views() {
        let (account, _) = AccountRecord::new("alice", false, vec!["n".into()]);
        let view = account.view(Some("https://vpn.example.com/"));
        assert_eq!(
            view.subscription_url.unwrap(),
            format!("https://vpn.example.com/sub/{}", account.subscription_token)
        );
        assert!(account.can_use("n") && !account.can_use("m"));

        let node = NodeRecord {
            auth: Some(SshAuth::Password {
                password: "secret".into(),
            }),
            ..NodeRecord::test_ssh("[2001:db8::1]")
        };
        assert_eq!(node.link_host().as_deref(), Some("2001:db8::1"));
        assert!(node.view(false).connection.is_none());
        let admin_view = serde_json::to_string(&node.view(true)).unwrap();
        assert!(admin_view.contains("password") && !admin_view.contains("secret"));
        let local = NodeRecord {
            kind: NodeKind::Local,
            ..node
        };
        assert_eq!(local.link_host(), None);
    }
}
