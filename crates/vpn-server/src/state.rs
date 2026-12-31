//! What the server remembers: accounts, nodes with their protocols, and protocol users
//! (the accounts' subscriptions, named after them, and split routing's own). Kept in one
//! JSON file, written atomically and readable by root only (it holds SSH credentials).

use std::path::Path;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use vpn_api::{Protocol, SshAuth};

use crate::api::{
    self, CloudServer, DnsConfig, DnsRecord, InstalledConnector, NodeConnection, NodeKind,
    NodeProtocol, ProtocolUser, ProviderConfig,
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
    /// Total bytes it may use across all nodes; `None` is unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// Bytes counted for it so far.
    #[serde(default)]
    pub used: u64,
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
            limit: None,
            used: 0,
        };
        (record, key)
    }

    pub fn can_use(&self, node: &str) -> bool {
        self.admin || self.nodes.iter().any(|n| n == node)
    }

    /// Whether its limit is used up.
    pub fn limit_reached(&self) -> bool {
        api::limit_reached(self.limit, self.used)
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
            limit: self.limit,
            usage: self.used,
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
    /// Its A record at the DNS provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsRecord>,
    /// What the DNS provider needs to find the record again; `null` until it is made.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub dns_data: serde_json::Value,
    /// Country an admin set (ISO 3166-1 alpha-2); wins over `detected_country`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    /// Country the node reported when asked from the node itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detected_country: Option<String>,
    /// Where its card is on the network map, shared by every account's app (admins move it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<api::MapPosition>,
    /// Total bytes allowed on it, shared by every account using it; `None` is unlimited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// Bytes counted on it so far.
    #[serde(default)]
    pub used: u64,
}

impl NodeRecord {
    /// The country split routing uses: the one set by hand, else the detected one.
    pub fn effective_country(&self) -> Option<&str> {
        self.country.as_deref().or(self.detected_country.as_deref())
    }

    /// Address put into client links: the public address, else the DNS name (once its
    /// record is made), else the host.
    pub fn link_host(&self) -> Option<String> {
        let dns = self
            .dns
            .as_ref()
            .filter(|d| d.ip.is_some())
            .map(|d| d.name.as_str());
        let host = match (trimmed(self.public_host.as_deref()).or(dns), self.kind) {
            (Some(h), _) => h,
            (None, NodeKind::Ssh) => self.host.as_str(),
            (None, NodeKind::Local) => return None,
        };
        let host = vpn_api::bare_host(host);
        (!host.is_empty()).then(|| host.to_string())
    }

    /// Take its DNS record away, for [`State::dns_cleanup`] if it was made.
    pub fn take_dns(&mut self) -> Option<DnsCleanup> {
        DnsCleanup::of(self.dns.take(), std::mem::take(&mut self.dns_data))
    }

    pub fn protocol(&self, id: &str) -> Option<&NodeProtocol> {
        self.protocols.iter().find(|p| p.id == id)
    }

    /// Whether its limit is used up.
    pub fn limit_reached(&self) -> bool {
        api::limit_reached(self.limit, self.used)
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
            dns: self.dns.clone().filter(|_| admin),
            country: self.effective_country().map(str::to_string),
            country_override: self.country.clone().filter(|_| admin),
            detected_country: self.detected_country.clone(),
            position: self.position,
            limit: self.limit,
            usage: self.used,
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
        DnsCleanup::of(self.server.dns.take(), std::mem::take(&mut self.dns_data))
    }
}

/// A pool (see [`api::PoolSpec`]), with what it takes to set its node up again on a new
/// server: how each protocol was installed, each subscription added and each connector with
/// an end on the node installed, as asked through the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolRecord {
    #[serde(flatten)]
    pub pool: api::Pool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installs: Vec<PoolInstall>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<PoolUser>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connectors: Vec<PoolConnector>,
    /// Checks in a row that could not connect to the server over SSH (one can fail by chance).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub strikes: u32,
    /// Servers in a row that could not take over.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub failures: u32,
    /// A check was asked for (`POST /pools/{id}/check`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub check_asked: bool,
    /// Servers rented for it so far, which number their names.
    #[serde(default)]
    pub launched: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// How protocol `protocol` ([`NodeProtocol::id`]) of a pool's node was installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolInstall {
    pub protocol: String,
    pub spec: api::InstallSpec,
}

/// How subscription `user` ([`ProtocolUser::id`]) on a pool's node was added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolUser {
    pub user: String,
    pub request: vpn_api::AddUserRequest,
}

/// How connector `connector` ([`InstalledConnector::id`]), with an end on a pool's node, was
/// installed: its settings, secrets included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolConnector {
    pub connector: String,
    pub spec: api::ConnectorSpec,
}

impl PoolRecord {
    pub fn install_of(&self, protocol: &str) -> Option<&api::InstallSpec> {
        self.installs
            .iter()
            .find(|i| i.protocol == protocol)
            .map(|i| &i.spec)
    }

    pub fn request_of(&self, user: &str) -> Option<&vpn_api::AddUserRequest> {
        self.users
            .iter()
            .find(|u| u.user == user)
            .map(|u| &u.request)
    }

    /// Keep how `protocol` was installed, in place of what was kept for it.
    pub fn keep_install(&mut self, protocol: &str, spec: api::InstallSpec) {
        self.installs.retain(|i| i.protocol != protocol);
        self.installs.push(PoolInstall {
            protocol: protocol.to_string(),
            spec,
        });
    }

    pub fn keep_user(&mut self, user: &str, request: vpn_api::AddUserRequest) {
        self.users.retain(|u| u.user != user);
        self.users.push(PoolUser {
            user: user.to_string(),
            request,
        });
    }

    pub fn keep_connector(&mut self, connector: &str, spec: api::ConnectorSpec) {
        self.connectors.retain(|c| c.connector != connector);
        self.connectors.push(PoolConnector {
            connector: connector.to_string(),
            spec,
        });
    }
}

/// An A record to delete at the DNS provider: its server or node is gone, or it was
/// replaced. Kept until the provider deleted it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsCleanup {
    pub id: String,
    pub name: String,
    /// It is only deleted while it still points here.
    pub ip: String,
    #[serde(default)]
    pub data: serde_json::Value,
}

impl DnsCleanup {
    /// `record`, made with `data`, to delete; `None` if it was never made.
    pub fn of(record: Option<DnsRecord>, data: serde_json::Value) -> Option<Self> {
        let record = record?;
        Some(Self {
            id: secrets::new_id(),
            ip: record.ip?,
            name: record.name,
            data,
        })
    }
}

/// What a DNS record belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsOwner<'a> {
    Node(&'a str),
    CloudServer(&'a str),
}

/// The last byte counters read from a node for one protocol user, so the next reading adds
/// only what is new (a counter that goes backwards was reset by a restart: all of it is new).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficRecord {
    /// [`ProtocolUser::id`].
    pub user: String,
    pub rx: u64,
    pub tx: u64,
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
    /// The DNS provider account, with its credentials: one per server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_provider: Option<DnsConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_cleanup: Vec<DnsCleanup>,
    /// Connectors installed through this server, for the network map.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub connectors: Vec<InstalledConnector>,
    /// Set once the server was exported to move to another machine: it changes nothing then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<api::Migration>,
    /// Install a new stable vpn-server release as soon as the hourly check finds it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_update: bool,
    /// Split routing of sing-box entries, applied again when their exits change.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routings: Vec<api::Routing>,
    /// Last byte counters read per protocol user (see [`TrafficRecord`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub traffic: Vec<TrafficRecord>,
    /// How the accounts' devices connect, for the app (see [`api::LocalConnector`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_connectors: Vec<api::LocalConnector>,
    /// Set once every subscription there was got its direct local connector (see
    /// [`State::add_direct_connectors`]): later ones get theirs when they are added, and one
    /// deleted afterwards stays deleted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub direct_connectors_added: bool,
    /// Nodes that move to a new cloud server once theirs is blocked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pools: Vec<PoolRecord>,
}

impl State {
    // korsai-ignore[stringly-error]: the message (the file's path and the I/O or JSON error) is only shown: printed by the `vpn-server` CLI or the app, logged, or sent as an HTTP 500 body through `ApiErr::internal`; no caller tells failures apart
    pub fn load(path: &Path) -> Result<Self, String> {
        Ok(load_json(path)?.unwrap_or_default())
    }

    // korsai-ignore[stringly-error]: the message (the file's path and the I/O or JSON error) is only shown: printed by the `vpn-server` CLI or the app, logged, or sent as an HTTP 500 body through `ApiErr::internal`; no caller tells failures apart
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
        if let Some(old) = self
            .user_named(&user.node, &user.protocol, &user.name)
            .map(|u| u.id.clone())
        {
            self.forget_traffic(std::slice::from_ref(&old));
        }
        self.forget_user_named(&user.node, &user.protocol, &user.name);
        self.users.push(user);
    }

    /// Forget protocol user `id`, with its traffic counters.
    pub fn forget_user(&mut self, id: &str) {
        self.users.retain(|u| u.id != id);
        self.traffic.retain(|t| t.user != id);
    }

    /// Forget the last counters of `users`.
    fn forget_traffic(&mut self, users: &[String]) {
        self.traffic.retain(|t| !users.contains(&t.user));
    }

    /// Count byte counters `rx`/`tx` read from `node` for the user called `name` on
    /// `protocol`: the gain since the last reading goes to the user, its node and its
    /// account. A counter below the last one was reset by a restart, so all of it is new.
    /// Returns whether such a user exists.
    pub fn record_traffic(
        &mut self,
        node: &str,
        protocol: &str,
        name: &str,
        rx: u64,
        tx: u64,
    ) -> bool {
        let Some(id) = self.user_named(node, protocol, name).map(|u| u.id.clone()) else {
            return false;
        };
        let total = rx.saturating_add(tx);
        let last = if let Some(record) = self.traffic.iter_mut().find(|t| t.user == id) {
            let last = record.rx.saturating_add(record.tx);
            record.rx = rx;
            record.tx = tx;
            last
        } else {
            self.traffic.push(TrafficRecord {
                user: id.clone(),
                rx,
                tx,
            });
            0
        };
        // A counter below the last one was reset (the core restarted): all of it is new.
        let delta = if total >= last { total - last } else { total };
        if delta == 0 {
            return true;
        }
        let Some(user) = self.users.iter_mut().find(|u| u.id == id) else {
            return false;
        };
        user.usage = user.usage.saturating_add(delta);
        let node_id = &user.node;
        let account_id = user.account.clone();
        if let Some(n) = self.nodes.iter_mut().find(|n| &n.id == node_id) {
            n.used = n.used.saturating_add(delta);
        }
        if let Some(a) = account_id.and_then(|id| self.accounts.iter_mut().find(|a| a.id == id)) {
            a.used = a.used.saturating_add(delta);
        }
        true
    }

    /// Take `users`' counted traffic off them, their nodes and their accounts.
    fn reset_users(&mut self, users: &[String]) {
        for id in users {
            let Some(user) = self.users.iter_mut().find(|u| &u.id == id) else {
                continue;
            };
            let used = std::mem::take(&mut user.usage);
            let node = &user.node;
            let account = user.account.clone();
            if let Some(n) = self.nodes.iter_mut().find(|n| &n.id == node) {
                n.used = n.used.saturating_sub(used);
            }
            if let Some(a) = account.and_then(|id| self.accounts.iter_mut().find(|a| a.id == id)) {
                a.used = a.used.saturating_sub(used);
            }
        }
    }

    /// Forget the traffic counted on node `id`: its usage and that of its users, which their
    /// accounts lose too. The last counters stay, so counting goes on from what the backend
    /// reports now.
    pub fn reset_node_usage(&mut self, id: &str) {
        let users: Vec<String> = self
            .users
            .iter()
            .filter(|u| u.node == id)
            .map(|u| u.id.clone())
            .collect();
        self.reset_users(&users);
        if let Some(node) = self.nodes.iter_mut().find(|n| n.id == id) {
            node.used = 0;
        }
    }

    /// Forget the traffic counted for account `id`, over all nodes.
    pub fn reset_account_usage(&mut self, id: &str) {
        let users: Vec<String> = self
            .users
            .iter()
            .filter(|u| u.account.as_deref() == Some(id))
            .map(|u| u.id.clone())
            .collect();
        self.reset_users(&users);
        if let Some(account) = self.accounts.iter_mut().find(|a| a.id == id) {
            account.used = 0;
        }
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

    pub fn pool(&self, id: &str) -> Option<&PoolRecord> {
        self.pools.iter().find(|p| p.pool.id == id)
    }

    pub fn pool_mut(&mut self, id: &str) -> Option<&mut PoolRecord> {
        self.pools.iter_mut().find(|p| p.pool.id == id)
    }

    /// The pool whose node is `node`.
    pub fn pool_of_node(&self, node: &str) -> Option<&PoolRecord> {
        self.pools
            .iter()
            .find(|p| p.pool.node.as_deref() == Some(node))
    }

    pub fn pool_of_node_mut(&mut self, node: &str) -> Option<&mut PoolRecord> {
        self.pools
            .iter_mut()
            .find(|p| p.pool.node.as_deref() == Some(node))
    }

    /// The pool that runs on cloud server `server`, or is setting it up to take over.
    pub fn pool_using(&self, server: &str) -> Option<&PoolRecord> {
        self.pools.iter().find(|p| {
            p.pool.server.as_deref() == Some(server) || p.pool.pending.as_deref() == Some(server)
        })
    }

    /// Drop from the pools what they kept for what is gone: protocols no longer on their
    /// node, subscriptions removed, connectors forgotten or replaced.
    pub fn prune_pools(&mut self) {
        let (nodes, users, connectors) = (&self.nodes, &self.users, &self.connectors);
        for p in &mut self.pools {
            let node = p
                .pool
                .node
                .as_deref()
                .and_then(|id| nodes.iter().find(|n| n.id == id));
            p.installs
                .retain(|i| node.is_some_and(|n| n.protocol(&i.protocol).is_some()));
            p.users.retain(|u| {
                users
                    .iter()
                    .any(|x| x.id == u.user && node.is_some_and(|n| n.id == x.node))
            });
            p.connectors
                .retain(|c| connectors.iter().any(|x| x.id == c.connector));
        }
    }

    /// How many nodes and cloud servers have a DNS record.
    pub fn dns_records(&self) -> usize {
        let nodes = self.nodes.iter().filter(|n| n.dns.is_some()).count();
        let servers = self
            .cloud_servers
            .iter()
            .filter(|v| v.server.dns.is_some())
            .count();
        nodes + servers
    }

    /// What has the DNS record `name`, other than `except`: `node "x"` or `server "y"`.
    pub fn dns_name_user(&self, name: &str, except: DnsOwner<'_>) -> Option<String> {
        let node = self.nodes.iter().find(|n| {
            except != DnsOwner::Node(&n.id) && n.dns.as_ref().is_some_and(|d| d.name == name)
        });
        if let Some(n) = node {
            return Some(vpn_i18n::tr!("node {:?}", n.name));
        }
        self.cloud_servers
            .iter()
            .find(|v| {
                except != DnsOwner::CloudServer(&v.server.id)
                    && v.server.dns.as_ref().is_some_and(|d| d.name == name)
            })
            .map(|v| vpn_i18n::tr!("server {:?}", v.server.name))
    }

    /// Queue `cleanup` for deleting; returns the ids queued.
    pub fn queue_dns_cleanup(
        &mut self,
        cleanup: impl IntoIterator<Item = DnsCleanup>,
    ) -> Vec<String> {
        let start = self.dns_cleanup.len();
        self.dns_cleanup.extend(cleanup);
        self.dns_cleanup[start..]
            .iter()
            .map(|c| c.id.clone())
            .collect()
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
        if let Some(node) = self.node_mut(id) {
            cleanup.extend(node.take_dns());
        }
        let ids = self.queue_dns_cleanup(cleanup);
        self.nodes.retain(|n| n.id != id);
        let gone: Vec<String> = self
            .users
            .iter()
            .filter(|u| u.node == id)
            .map(|u| u.id.clone())
            .collect();
        self.forget_traffic(&gone);
        self.users.retain(|u| u.node != id);
        self.forget_connectors_on(id, None);
        for account in &mut self.accounts {
            account.nodes.retain(|n| n != id);
        }
        ids
    }

    /// Record a newly installed connector, forgetting the ones whose config it overwrote.
    pub fn record_connector(&mut self, connector: InstalledConnector) {
        // A connector installed again from the same entry (same name and output) is the same
        // outbound there, so split routings going through the old one go through it now.
        for old in self.connectors.iter().filter(|c| c.replaced_by(&connector)) {
            if old.a != connector.a {
                continue;
            }
            for r in &mut self.routings {
                for exit in &mut r.spec.exits {
                    if let api::RoutingExitSpec::Connector { connector: id, .. } = exit {
                        if *id == old.id {
                            id.clone_from(&connector.id);
                        }
                    }
                }
                if r.spec.default == api::RoutingDefault::Connector(old.id.clone()) {
                    r.spec.default = api::RoutingDefault::Connector(connector.id.clone());
                }
            }
        }
        self.connectors.retain(|c| !c.replaced_by(&connector));
        self.connectors.push(connector);
        self.prune_routings();
    }

    /// Forget the connectors with an end on `protocol` of `node` (any protocol with `None`).
    pub fn forget_connectors_on(&mut self, node: &str, protocol: Option<&str>) {
        self.connectors.retain(|c| !c.touches(node, protocol));
        self.prune_routings();
    }

    /// The split routing whose entry is `protocol` of `node`.
    pub fn routing(&self, node: &str, protocol: &str) -> Option<&api::Routing> {
        self.routings
            .iter()
            .find(|r| r.node == node && r.protocol == protocol)
    }

    /// Drop from the split routings what they refer to that is gone: routings whose entry is
    /// no longer a sing-box protocol, exits whose node, protocol or connector is gone, and a
    /// default naming such an exit (it falls back to the fastest exit). The nodes change when
    /// the routing is applied again (see `routing::reconcile_soon`).
    pub fn prune_routings(&mut self) {
        let (nodes, connectors) = (&self.nodes, &self.connectors);
        let is = |node: &str, protocol: &str, kinds: &[Protocol]| {
            nodes
                .iter()
                .find(|n| n.id == node)
                .and_then(|n| n.protocol(protocol))
                .is_some_and(|p| kinds.contains(&p.protocol))
        };
        self.routings
            .retain(|r| is(&r.node, &r.protocol, &[Protocol::SingBox]));
        for r in &mut self.routings {
            r.spec.exits.retain(|e| match e {
                api::RoutingExitSpec::Node { node, protocol, .. } => {
                    is(node, protocol, &[Protocol::Xray, Protocol::SingBox])
                }
                api::RoutingExitSpec::Connector { connector, .. } => connectors.iter().any(|c| {
                    c.id == *connector && c.a.node == r.node && c.a.protocol == r.protocol
                }),
            });
            let exits = &r.spec.exits;
            let default_exists = match &r.spec.default {
                api::RoutingDefault::Auto | api::RoutingDefault::Country(_) => true,
                api::RoutingDefault::Node(node) => exits.iter().any(|e| e.on(node, None)),
                api::RoutingDefault::Connector(id) => exits.iter().any(|e| {
                    matches!(e, api::RoutingExitSpec::Connector { connector, .. } if connector == id)
                }),
            };
            if !default_exists {
                r.spec.default = api::RoutingDefault::Auto;
            }
        }
    }

    /// The local connectors of `account`, oldest first.
    pub fn local_connectors_of<'a>(
        &'a self,
        account: &'a str,
    ) -> impl Iterator<Item = &'a api::LocalConnector> {
        self.local_connectors
            .iter()
            .filter(move |c| c.account == account)
    }

    /// Give subscription `user` (a protocol user of an account) a direct local connector of its
    /// account: a simple one through it, named after its node. Nothing happens if a simple
    /// connector through it is there already, or it belongs to no account.
    pub fn add_direct_connector(&mut self, user: &str) {
        let Some(user) = self.user(user) else {
            return;
        };
        let Some(account) = user.account.clone() else {
            return;
        };
        let through = |c: &api::LocalConnector| matches!(&c.mode, api::LocalConnectorMode::Simple { user: u } if *u == user.id);
        if self.local_connectors_of(&account).any(through) {
            return;
        }
        let node = self.node(&user.node);
        let protocol = node
            .and_then(|n| n.protocol(&user.protocol))
            .map_or_else(|| user.protocol.clone(), NodeProtocol::label);
        let node = node.map_or("", |n| n.name.trim());
        // The node's name, as the app suggests; with the protocol when that name is taken.
        let taken = |name: &str| self.local_connectors_of(&account).any(|c| c.name == name);
        let name = if node.is_empty() {
            protocol
        } else if taken(node) {
            format!("{node} ({protocol})")
        } else {
            node.to_string()
        };
        let name: String = name
            .chars()
            .filter(|c| !c.is_control())
            .take(api::LocalConnector::MAX_NAME)
            .collect();
        let connector = api::LocalConnector {
            id: secrets::new_id(),
            account,
            name: name.trim().to_string(),
            mode: api::LocalConnectorMode::Simple {
                user: user.id.clone(),
            },
        };
        self.local_connectors.push(connector);
    }

    /// Once: give every subscription without one its direct local connector (see
    /// [`Self::add_direct_connector`]). Returns whether this was the first time.
    pub fn add_direct_connectors(&mut self) -> bool {
        if self.direct_connectors_added {
            return false;
        }
        let ids: Vec<String> = self
            .users
            .iter()
            .filter(|u| u.account.is_some())
            .map(|u| u.id.clone())
            .collect();
        for id in ids {
            self.add_direct_connector(&id);
        }
        self.direct_connectors_added = true;
        true
    }

    /// Drop from the local connectors what they refer to that is gone: connectors of deleted
    /// accounts, and protocol users that are gone or no longer their account's. A simple
    /// connector goes with its user; a split one loses the exit (a default naming it falls back
    /// to the fastest exit) and goes when no exit is left.
    pub fn prune_local_connectors(&mut self) {
        let (accounts, users) = (&self.accounts, &self.users);
        let owned =
            |account: &str, id: &str| users.iter().any(|u| u.id == id && u.owned_by(account));
        self.local_connectors.retain_mut(|c| {
            if !accounts.iter().any(|a| a.id == c.account) {
                return false;
            }
            match &mut c.mode {
                api::LocalConnectorMode::Simple { user } => owned(&c.account, user),
                api::LocalConnectorMode::Split(split) => {
                    split.exits.retain(|e| owned(&c.account, e));
                    if let api::LocalSplitDefault::User(id) = &split.default {
                        if !split.exits.contains(id) {
                            split.default = api::LocalSplitDefault::Auto;
                        }
                    }
                    !split.exits.is_empty()
                }
            }
        });
    }

    /// What connectors with one end on `protocol` of `node` left on their other end, which
    /// removing this protocol doesn't undo: an outbound to it (that protocol's traffic then goes
    /// nowhere) or an inbound for it. One line per connector.
    pub fn connector_leftovers(&self, node: &str, protocol: &str) -> Vec<String> {
        let here = |end: &api::ConnectorEndSpec| end.node == node && end.protocol == protocol;
        let name = |end: &api::ConnectorEndSpec| {
            let n = self.node(&end.node)?;
            Some(format!(
                "{} ({})",
                n.name,
                n.protocol(&end.protocol)?.label()
            ))
        };
        self.connectors
            .iter()
            .filter_map(|c| match (here(&c.a), here(&c.b)) {
                (false, true) if c.kind == api::ConnectorType::Amneziawg => Some(vpn_i18n::tr!(
                    "{}: {} still routes its clients into this protocol's tun: fail-closed they \
                     have no internet, otherwise they leave the node directly; install the \
                     connector again, or uninstall AmneziaWG to remove its routing",
                    c.name,
                    name(&c.a)?
                )),
                (false, true) => Some(vpn_i18n::tr!(
                    "{}: {} still sends its traffic here, which now goes nowhere; reinstall it",
                    c.name,
                    name(&c.a)?
                )),
                (true, false) => Some(vpn_i18n::tr!(
                    "{}: {} keeps its inbound{}; reinstall it to close it",
                    c.name,
                    name(&c.b)?,
                    c.port
                        .map_or_else(String::new, |p| vpn_i18n::tr!(" on port {p}"))
                )),
                _ => None,
            })
            .collect()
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
// korsai-ignore[stringly-error]: the message (the file's path and the I/O or JSON error) is only shown: printed by the `vpn-server` CLI or the app, logged, or sent as an HTTP 500 body through `ApiErr::internal`; no caller tells failures apart
pub fn load_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, String> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| vpn_i18n::tr!("{}: {e}", path.display(), e = e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(vpn_i18n::tr!("{}: {e}", path.display(), e = e)),
    }
}

/// Write `value` as JSON with [`write_private`].
// korsai-ignore[stringly-error]: the message (the file's path and the I/O or JSON error) is only shown: printed by the `vpn-server` CLI or the app, logged, or sent as an HTTP 500 body through `ApiErr::internal`; no caller tells failures apart
pub fn save_json<T: Serialize>(path: &Path, value: &T) -> Result<(), String> {
    let data = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    write_private(path, &data)
}

/// Write `data` to `path` atomically, readable by the owner only.
// korsai-ignore[stringly-error]: the message (the file's path and the I/O or JSON error) is only shown: printed by the `vpn-server` CLI or the app, logged, or sent as an HTTP 500 body through `ApiErr::internal`; no caller tells failures apart
pub fn write_private(path: &Path, data: &[u8]) -> Result<(), String> {
    let err = |e: std::io::Error| vpn_i18n::tr!("writing {}: {e}", path.display(), e = e);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(err)?;
    }
    let tmp = path.with_extension("tmp");
    // korsai-ignore[silent-error]: clears what an interrupted write left; usually there is nothing (NotFound), and if it can't be removed, `create_new` below fails and that error is returned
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
            dns: None,
            dns_data: serde_json::Value::Null,
            country: None,
            detected_country: None,
            position: None,
            limit: None,
            used: 0,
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
            usage: 0,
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
    fn connector_leftovers_name_the_other_ends() {
        let mut state = State::default();
        let protocol = |id: &str, protocol| NodeProtocol {
            id: id.into(),
            protocol,
            instance: None,
            config_path: None,
        };
        for (id, name) in [("a", "edge"), ("b", "exit")] {
            state.nodes.push(NodeRecord {
                id: id.into(),
                name: name.into(),
                protocols: vec![
                    protocol("x", vpn_api::Protocol::Xray),
                    protocol("s", vpn_api::Protocol::SingBox),
                ],
                ..NodeRecord::test_ssh("203.0.113.10")
            });
        }
        state.record_connector(connector("ab", ("a", "x"), ("b", "x")));
        state.record_connector(connector("bb", ("b", "s"), ("b", "x")));
        state.record_connector(connector("self", ("b", "x"), ("b", "x")));
        state.record_connector(connector("other", ("a", "s"), ("b", "s")));

        assert_eq!(
            state.connector_leftovers("b", "x"),
            [
                "ab: edge (xray) still sends its traffic here, which now goes nowhere; reinstall it",
                "bb: exit (sing-box) still sends its traffic here, which now goes nowhere; reinstall it",
            ]
        );
        assert_eq!(
            state.connector_leftovers("a", "x"),
            ["ab: exit (xray) keeps its inbound on port 1080; reinstall it to close it"]
        );
        assert!(state.connector_leftovers("a", "nope").is_empty());

        // An amneziawg connector: removing B leaves AmneziaWG routing into a tun that is gone;
        // removing AmneziaWG leaves the tun inbound (without a port).
        state.nodes[1]
            .protocols
            .push(protocol("w", vpn_api::Protocol::AmneziaWg));
        state.connectors.clear();
        state.record_connector(InstalledConnector {
            kind: api::ConnectorType::Amneziawg,
            port: None,
            ..connector("awg", ("b", "w"), ("b", "s"))
        });
        let left = state.connector_leftovers("b", "s");
        assert_eq!(left.len(), 1);
        assert!(
            left[0].starts_with(
                "awg: exit (amneziawg) still routes its clients into this protocol's tun"
            ),
            "{left:?}"
        );
        assert_eq!(
            state.connector_leftovers("b", "w"),
            ["awg: exit (sing-box) keeps its inbound; reinstall it to close it"]
        );
    }

    #[test]
    fn traffic_counts_deltas_and_resets() {
        let mut state = State::default();
        let (mut account, _) = AccountRecord::new("alice", false, vec![]);
        account.limit = Some(1_000);
        let account_id = account.id.clone();
        state.accounts.push(account);
        state.nodes.push(NodeRecord::test_ssh("203.0.113.10"));
        let mut u = user("n", "alice");
        u.account = Some(account_id.clone());
        let user_id = u.id.clone();
        state.record_user(u);

        assert!(state.record_traffic("n", "p", "alice", 100, 50));
        assert_eq!(state.users[0].usage, 150);
        assert_eq!(state.nodes[0].used, 150);
        assert_eq!(state.accounts[0].used, 150);
        assert!(!state.account(&account_id).unwrap().limit_reached());
        // Only the gain since the last reading counts.
        assert!(state.record_traffic("n", "p", "alice", 120, 80));
        assert_eq!(state.users[0].usage, 200);
        // A restart reset the counters: all of the new reading is new.
        assert!(state.record_traffic("n", "p", "alice", 10, 5));
        assert_eq!(state.users[0].usage, 215);
        // Unknown users count nothing.
        assert!(!state.record_traffic("n", "p", "bob", 1, 1));

        state.accounts[0].used = 1_000;
        assert!(state.account(&account_id).unwrap().limit_reached());
        state.reset_account_usage(&account_id);
        assert_eq!(
            (
                state.users[0].usage,
                state.nodes[0].used,
                state.accounts[0].used
            ),
            (0, 0, 0)
        );
        // Counting goes on from the last reading, not from zero.
        assert!(state.record_traffic("n", "p", "alice", 20, 10));
        assert_eq!(state.users[0].usage, 15);

        state.reset_node_usage("n");
        assert_eq!(state.users[0].usage, 0);
        assert_eq!(state.node("n").unwrap().used, 0);

        // Removing the user forgets its counters.
        state.forget_user(&user_id);
        assert!(state.traffic.is_empty());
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

    #[test]
    fn dns_records_name_links_and_go_with_their_node() {
        let record = |ip: Option<&str>| DnsRecord {
            name: "vpn.example.com".into(),
            ttl: 300,
            ip: ip.map(str::to_string),
            error: None,
        };
        let mut node = NodeRecord {
            dns: Some(record(None)),
            ..NodeRecord::test_ssh("203.0.113.10")
        };
        // Not made yet: links keep the host.
        assert_eq!(node.link_host().as_deref(), Some("203.0.113.10"));
        node.dns = Some(record(Some("203.0.113.10")));
        node.dns_data = serde_json::json!({ "id": 1 });
        assert_eq!(node.link_host().as_deref(), Some("vpn.example.com"));
        assert!(node.view(true).dns.is_some() && node.view(false).dns.is_none());
        // A public address wins over it.
        let public = NodeRecord {
            public_host: Some("edge.example.org".into()),
            ..node.clone()
        };
        assert_eq!(public.link_host().as_deref(), Some("edge.example.org"));
        // It names a local node too.
        let local = NodeRecord {
            kind: NodeKind::Local,
            ..node.clone()
        };
        assert_eq!(local.link_host().as_deref(), Some("vpn.example.com"));

        let mut state = State::default();
        state.nodes.push(node);
        assert_eq!(state.dns_records(), 1);
        assert_eq!(
            state.dns_name_user("vpn.example.com", DnsOwner::CloudServer("x")),
            Some("node \"vps\"".into())
        );
        assert_eq!(
            state.dns_name_user("vpn.example.com", DnsOwner::Node("n")),
            None
        );
        let ids = state.remove_node("n");
        assert_eq!(ids.len(), 1);
        let queued = &state.dns_cleanup[0];
        assert_eq!(
            (queued.name.as_str(), queued.ip.as_str()),
            ("vpn.example.com", "203.0.113.10")
        );
        assert_eq!(queued.data["id"], 1);
        // A record that was never made has nothing to delete.
        assert!(DnsCleanup::of(Some(record(None)), serde_json::Value::Null).is_none());
    }
}
