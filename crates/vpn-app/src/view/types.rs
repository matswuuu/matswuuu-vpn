use serde::Serialize;
use vpn_api::Protocol;
use vpn_server::api::MapPosition;

use crate::cloud::DnsProviderForm;
use crate::forms::{LocalConnectorForm, RoutingForm};
use crate::store::Store;

use super::session::Session;
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppView {
    /// The vpn-server login: one at a time.
    pub remote: Option<RemoteItem>,
    /// The open vpn-server, if any. Without one only Home and Settings work.
    pub session: Option<SessionView>,
}

impl AppView {
    pub fn new(store: &Store, session: Option<&Session>) -> Self {
        let active = session.map(|s| s.server.id.as_str());
        Self {
            remote: store.remote.as_ref().map(|r| RemoteItem {
                id: r.id.clone(),
                name: r.name.clone(),
                url: r.url.clone(),
                active: active == Some(r.id.as_str()),
            }),
            session: session.map(Session::view),
        }
    }
}

/// The saved vpn-server login (never its key).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RemoteItem {
    pub id: String,
    pub name: String,
    pub url: String,
    pub active: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    /// Name of the login, e.g. `admin@203.0.113.10`.
    pub name: String,
    pub admin: bool,
    pub account_id: String,
    pub account_name: String,
    pub subscription_url: String,
    /// The logged-in account's traffic: `12.0 GB of 50.0 GB used`.
    pub traffic: String,
    /// Its limit is used up.
    pub limited: bool,
    pub nodes: Vec<NodeItem>,
    /// Empty for non-admins.
    pub accounts: Vec<AccountItem>,
    /// Admins see every protocol user, others their own.
    pub users: Vec<UserItem>,
    /// Cloud accounts and servers; admins of servers that rent servers only.
    pub cloud: Option<CloudView>,
    /// Installed connectors, for the network map; empty for non-admins.
    pub connectors: Vec<ConnectorItem>,
    /// Split routings of sing-box entries; empty for non-admins.
    pub routings: Vec<RoutingItem>,
    /// The account's local connectors: how its devices connect. `None` when the server is
    /// too old to keep them.
    pub local_connectors: Option<Vec<LocalConnectorItem>>,
    /// DNS records; admins of servers that make them only.
    pub dns: Option<DnsView>,
    /// The server is being moved to another machine, or has moved: it changes nothing.
    pub moving: bool,
    /// Where it moved to, once it has.
    pub moved_to: Option<String>,
    /// The vpn-server version, like `0.2.0`.
    pub version: String,
    /// How it updates itself; admins of servers that do only (older ones are updated over SSH).
    pub update: Option<UpdateView>,
}

/// What a vpn-server says about updating itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateView {
    /// Installs new stable releases as soon as its hourly check finds them.
    pub auto: bool,
    /// The newest stable release, like `v0.3.0`, as of the last check.
    pub latest: Option<String>,
    /// Whether `latest` is newer than what runs.
    pub available: bool,
    /// Unix time of the last check.
    pub checked: Option<u64>,
    /// Why the last check or update failed.
    pub error: Option<String>,
    /// The release being installed now.
    pub updating: Option<String>,
    /// Why it can't update itself, if it can't.
    pub unsupported: Option<String>,
    /// The cores ("protocols") it installs on nodes: their versions and the newest ones out
    /// (empty from servers too old to tell).
    pub cores: Vec<vpn_server::cores::CoreVersion>,
    /// Why its last look for new core versions failed (in part).
    pub cores_error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsView {
    /// The server's DNS provider (one at most); `None` until one is added.
    pub provider: Option<DnsProviderItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsProviderItem {
    /// `Cloudflare`, `Namecheap`.
    pub label: String,
    pub subtitle: String,
    /// Nodes and servers with a record there.
    pub records: usize,
    /// The editor's fields; secrets are never sent back, so they are empty.
    pub form: DnsProviderForm,
}

/// A node's or cloud server's A record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsItem {
    pub name: String,
    /// The address it points at, once made.
    pub ip: Option<String>,
    pub ttl: u32,
    /// Why making it failed.
    pub error: Option<String>,
    /// `→ 203.0.113.10 · TTL 300`.
    pub subtitle: String,
}

/// The split routing of a sing-box entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingItem {
    /// The entry.
    pub node: String,
    pub protocol: String,
    /// `node · sing-box`.
    pub label: String,
    pub subtitle: String,
    /// `route.final` as applied.
    pub final_tag: Option<String>,
    pub exits: Vec<RoutingExitItem>,
    /// Why applying it again failed, if it did.
    pub error: Option<String>,
    pub warnings: Vec<String>,
    /// What the editor starts from.
    pub form: RoutingForm,
}

/// An exit of a split routing, as applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutingExitItem {
    /// Outbound tag on the entry, `exit-<name>`.
    pub tag: String,
    pub country: Option<String>,
    /// The exit node's name, or the connector's.
    pub label: String,
    pub node: Option<String>,
    pub protocol: Option<String>,
    pub connector: Option<String>,
}

/// A local connector: how the account's devices connect, through one protocol user or with
/// split routing through several.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalConnectorItem {
    pub id: String,
    pub name: String,
    /// `simple` or `split`.
    pub mode: String,
    /// `node · protocol`, or `Region direct · NL, DE · default: fastest`.
    pub subtitle: String,
    /// Where it goes: the one protocol user of a simple connector, the exits of a split one.
    pub exits: Vec<LocalExitItem>,
    /// The core that connects a simple one (a split one needs sing-box).
    pub backend: Option<Protocol>,
    /// What the editor starts from.
    pub form: LocalConnectorForm,
}

/// Where a local connector sends traffic: one of the account's protocol users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalExitItem {
    /// The protocol user.
    pub user: String,
    pub node: String,
    pub protocol: String,
    pub country: Option<String>,
    /// `node · protocol`.
    pub label: String,
    /// The default exit of a split connector, where what no rule picks goes (`auto` and
    /// country defaults have none).
    pub default: bool,
}

/// A connector between two protocols: traffic leaving `a` goes on to `b`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorItem {
    pub id: String,
    /// Its settings' `id`.
    pub name: String,
    /// `socks5`, `interface`, `vless`, `vless-kcp`.
    pub kind: String,
    /// `socks5 · a-to-b`.
    pub label: String,
    /// `vps-a (xray) → vps-b (xray) · port 10800`.
    pub subtitle: String,
    pub port: Option<u16>,
    pub a: ConnectorEnd,
    pub b: ConnectorEnd,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorEnd {
    pub node: String,
    pub protocol: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudView {
    pub providers: Vec<ProviderItem>,
    pub servers: Vec<CloudServerItem>,
    /// Nodes that move to a new server once their address is blocked.
    pub pools: Vec<PoolItem>,
}

/// A node on rented servers, one at a time, moved to a new one once the vpn-server finds the
/// address of its server blocked. The map draws it as a box holding its node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolItem {
    pub id: String,
    pub name: String,
    /// The provider account's id.
    pub provider: String,
    /// `Oracle Cloud`, `AWS`.
    pub provider_kind: String,
    /// `Starting`, `Active`, `Replacing`, `Failed`, in the app's language.
    pub status: String,
    /// Renting its first server: it has no node yet.
    pub starting: bool,
    /// Setting up a new server for its node, which still runs on the old one.
    pub replacing: bool,
    /// Setting servers up failed several times in a row; it replaces nothing until asked.
    pub failed: bool,
    /// Still changing by itself: worth reloading.
    pub busy: bool,
    /// What is going on, or what went wrong.
    pub message: Option<String>,
    /// `oci · VM.Standard.E2.1.Micro · every 30 min · moved 2 times`.
    pub subtitle: String,
    /// The machine type of its next servers.
    pub machine: String,
    /// Its node, once its first server is ready.
    pub node: Option<String>,
    /// The cloud server its node runs on.
    pub server: Option<String>,
    /// That server's address.
    pub ip: Option<String>,
    /// The cloud server being set up for it.
    pub pending: Option<String>,
    pub check_minutes: u32,
    /// Replaces a blocked server by itself.
    pub auto: bool,
    /// How many times its node moved to a new server.
    pub replaced: u32,
    /// A check of its address runs now.
    pub checking: bool,
    pub last_check: Option<PoolCheckItem>,
}

/// The last check of a pool's address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PoolCheckItem {
    /// Unix time.
    pub at: u64,
    pub ip: String,
    pub blocked: bool,
    /// Why the check could not tell.
    pub error: Option<String>,
    /// What was found, one line each.
    pub findings: Vec<String>,
}

/// A machine type to choose for a new cloud server, as the picker lists it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MachineItem {
    /// `VM.Standard.E4.Flex`, `t3.micro`.
    pub name: String,
    /// `2 vCPU · 1 GB`; a flexible shape's range: `1-64 OCPU · 1-1024 GB`.
    pub specs: String,
    /// The processor, network and architecture, where known.
    pub details: String,
    /// In the provider's free tier.
    pub free: bool,
    /// A flexible shape, whose OCPUs and memory are chosen.
    pub flex: Option<FlexItem>,
    /// Pay-as-you-go, where the provider publishes it.
    pub price: Option<PriceItem>,
}

/// What a flexible shape takes, and its smallest size (the default).
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlexItem {
    pub min_ocpus: u32,
    pub max_ocpus: u32,
    pub min_memory_gb: u32,
    pub max_memory_gb: u32,
    pub min_memory_per_ocpu_gb: f64,
    pub max_memory_per_ocpu_gb: f64,
    pub ocpus: u32,
    pub memory_gb: u32,
}

/// Per hour: `hour`, plus `ocpu_hour` per OCPU and `gb_hour` per GB of a flexible shape.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PriceItem {
    /// ISO 4217: `USD`.
    pub currency: String,
    pub hour: f64,
    pub ocpu_hour: f64,
    pub gb_hour: f64,
    /// Hours in a month, for monthly prices.
    pub hours_per_month: f64,
}

/// A cloud provider account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderItem {
    pub id: String,
    pub name: String,
    /// `Oracle Cloud`, `AWS`.
    pub kind: String,
    pub subtitle: String,
    /// Servers rented from it.
    pub servers: usize,
    /// The editor's fields; secrets are never sent back, so they are empty.
    pub form: crate::cloud::ProviderForm,
}

/// A server rented from a cloud provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CloudServerItem {
    pub id: String,
    pub name: String,
    /// The provider account's id.
    pub provider: String,
    pub provider_kind: String,
    /// `Starting`, `Setting up`, `Ready`, `Failed`, `Deleting`, in the app's language.
    pub status: String,
    /// How far setting it up is: 0 starting, 1 setting up, 2 ready; `None` when failed or
    /// deleting. The UI shows its progress by it, as `status` is translated.
    pub stage: Option<u8>,
    pub failed: bool,
    pub deleting: bool,
    /// Still changing by itself: worth reloading.
    pub busy: bool,
    pub subtitle: String,
    /// Its node, once it is one.
    pub node: Option<String>,
    /// Its node is the vpn-server machine itself, which can't delete itself.
    pub local: bool,
    pub ssh_port: u16,
    /// The rules besides SSH, one per line (see `cloud::parse_rules`).
    pub firewall: String,
    /// Where SSH may come from, comma-separated; empty is anywhere.
    pub ssh_sources: String,
    /// The provider has a firewall of its own in front of the server.
    pub network_rules: bool,
    /// Its DNS record, until it is a node (then the node has it).
    pub dns: Option<DnsItem>,
    /// The pool it was rented for; the map shows it inside the pool.
    pub pool: Option<String>,
    /// Its pool found its address blocked.
    pub blocked: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NodeItem {
    pub id: String,
    pub name: String,
    pub subtitle: String,
    /// The protocols, comma-separated, or "nothing installed".
    pub summary: String,
    /// The machine vpn-server runs on.
    pub local: bool,
    pub protocols: Vec<ProtocolItem>,
    /// How the server reaches the node; admins only. Secrets never come back.
    pub connection: Option<ConnectionItem>,
    /// Protocol users on the node.
    pub users: usize,
    /// Total traffic allowed on the node, shared by everyone using it.
    pub limit: Option<u64>,
    /// Bytes counted on it so far.
    pub usage: u64,
    /// The cloud server it is, if it was rented from a provider.
    pub cloud: Option<String>,
    /// The pool it belongs to: the map draws it inside the pool, not as a node of its own.
    pub pool: Option<String>,
    /// Its DNS record; admins only.
    pub dns: Option<DnsItem>,
    /// Its country (ISO 3166-1 alpha-2): set by hand, else detected on the node.
    pub country: Option<String>,
    /// The country set by hand, for the node editor; admins only.
    pub country_override: Option<String>,
    /// The country the node reported.
    pub detected_country: Option<String>,
    /// Where its card is on the network map, kept on the vpn-server: the same for every
    /// account, moved by admins.
    pub position: Option<MapPosition>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolItem {
    pub id: String,
    /// `xray`, `xray@relay`, `sing-box`, `amneziawg`.
    pub label: String,
    /// The config file, when it isn't the backend's default.
    pub config_path: Option<String>,
    /// How many VPN users the vpn-server knows on it.
    pub users: usize,
    pub xray: bool,
    pub amneziawg: bool,
    /// sing-box, which can be a split-routing entry.
    pub singbox: bool,
    pub naiveproxy: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionItem {
    pub host: String,
    pub port: u16,
    pub user: String,
    /// Logs in with a password rather than a key.
    pub password: bool,
    pub sudo: bool,
    pub public_host: Option<String>,
    /// Trusted SSH host key fingerprint.
    pub host_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountItem {
    pub id: String,
    pub name: String,
    pub subtitle: String,
    pub admin: bool,
    /// The logged-in account.
    pub me: bool,
    /// Ids of the nodes it may use (admins may use all).
    pub nodes: Vec<String>,
    /// Its protocol users (subscriptions).
    pub subscriptions: usize,
    /// Total traffic it may use across all nodes.
    pub limit: Option<u64>,
    /// Bytes counted for it so far.
    pub usage: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserItem {
    pub id: String,
    pub name: String,
    pub node: String,
    pub protocol: String,
    pub account: Option<String>,
    /// `node · protocol`.
    pub label: String,
    pub subtitle: String,
    /// Bytes counted for it so far.
    pub usage: u64,
    /// Its protocol's backend: which core connects through it.
    pub backend: Protocol,
}
