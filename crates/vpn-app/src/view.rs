//! What the web UI renders: the saved logins and the open vpn-server, built from the store and
//! the server's snapshot. Everything is addressed by id; the UI filters and selects itself.

use serde::Serialize;
use vpn_api::{AddUserResponse, ClientConfig, Protocol};
use vpn_server::api::{
    Account, CloudServer, CloudServerStatus, ConnectorEndSpec, ConnectorType, DnsConfig, DnsRecord,
    InstalledConnector, MapPosition, Node, NodeKind, NodeProtocol, ProtocolUser, Provider,
    ProviderConfig, Routing, ServerSize, SizeInfo,
};

use vpn_i18n::tr;

use crate::cloud::{format_rules, DnsProviderForm};
use crate::forms::RoutingForm;
use crate::qr;
use crate::remote::{ServerUrl, Snapshot};
use crate::store::{RemoteServer, Store};

/// The open vpn-server.
pub struct Session {
    pub server: RemoteServer,
    pub snapshot: Snapshot,
}

impl Session {
    fn node(&self, id: &str) -> Option<&Node> {
        self.snapshot.nodes.iter().find(|n| n.id == id)
    }

    /// `node` and its `protocol`.
    pub fn protocol(&self, node: &str, protocol: &str) -> Option<(&Node, &NodeProtocol)> {
        let n = self.node(node)?;
        Some((n, n.protocols.iter().find(|p| p.id == protocol)?))
    }

    pub fn protocol_label(&self, node: &str, protocol: &str) -> String {
        self.protocol(node, protocol)
            .map_or_else(|| "?".into(), |(_, p)| p.label())
    }

    pub fn account(&self, id: &str) -> Option<&Account> {
        if self.snapshot.me.account.id == id {
            return Some(&self.snapshot.me.account);
        }
        self.snapshot.accounts.iter().find(|a| a.id == id)
    }

    pub fn user(&self, id: &str) -> Option<&ProtocolUser> {
        self.snapshot.users.iter().find(|u| u.id == id)
    }

    pub fn subscription_url(&self, account: &Account) -> String {
        let base = ServerUrl::parse(&self.server.url)
            .map_or_else(|_| self.server.url.clone(), |u| u.base());
        account.subscription_url_from(&base)
    }

    pub fn view(&self) -> SessionView {
        let snap = &self.snapshot;
        let me = &snap.me.account;
        let users_of =
            |pred: &dyn Fn(&ProtocolUser) -> bool| snap.users.iter().filter(|u| pred(u)).count();
        SessionView {
            name: self.server.name.clone(),
            admin: me.admin,
            account_id: me.id.clone(),
            account_name: me.name.clone(),
            subscription_url: self.subscription_url(me),
            nodes: snap
                .nodes
                .iter()
                .map(|n| {
                    let cloud = snap.cloud.as_ref().and_then(|c| {
                        c.servers
                            .iter()
                            .find(|s| s.node.as_deref() == Some(n.id.as_str()))
                    });
                    node_item(n, &snap.users, cloud)
                })
                .collect(),
            cloud: snap.cloud.as_ref().map(|c| CloudView {
                providers: c
                    .providers
                    .iter()
                    .map(|p| {
                        provider_item(p, c.servers.iter().filter(|s| s.provider == p.id).count())
                    })
                    .collect(),
                servers: c
                    .servers
                    .iter()
                    .map(|s| {
                        let provider = c.providers.iter().find(|p| p.id == s.provider);
                        let local =
                            s.node
                                .as_deref()
                                .and_then(|id| self.node(id))
                                .is_some_and(|n| {
                                    n.connection
                                        .as_ref()
                                        .is_some_and(|c| c.kind == NodeKind::Local)
                                });
                        cloud_server_item(s, provider, local)
                    })
                    .collect(),
            }),
            accounts: snap
                .accounts
                .iter()
                .map(|a| AccountItem {
                    id: a.id.clone(),
                    name: a.name.clone(),
                    subtitle: self.account_subtitle(a),
                    admin: a.admin,
                    me: a.id == me.id,
                    nodes: a.nodes.clone(),
                    users: users_of(&|u| u.account.as_ref() == Some(&a.id)),
                })
                .collect(),
            users: snap.users.iter().map(|u| self.user_item(u)).collect(),
            connectors: snap
                .connectors
                .iter()
                .map(|c| self.connector_item(c))
                .collect(),
            routings: snap.routings.iter().map(|r| self.routing_item(r)).collect(),
            dns: snap.dns.as_ref().map(|d| DnsView {
                provider: d
                    .provider
                    .as_ref()
                    .map(|p| dns_provider_item(&p.config, p.records)),
            }),
            moving: snap.me.server.migration.is_some(),
            moved_to: self.moved_to(),
            version: snap.me.server.version.clone(),
            update: snap.update.as_ref().map(|u| UpdateView {
                auto: u.auto,
                latest: u.latest.clone(),
                available: u.available,
                checked: u.checked,
                error: u.error.clone(),
                updating: u.updating.clone(),
                unsupported: u.unsupported.clone(),
            }),
        }
    }

    /// Where the server moved to, once it has.
    pub fn moved_to(&self) -> Option<String> {
        self.snapshot
            .me
            .server
            .migration
            .as_ref()
            .and_then(|m| m.moved_to.clone())
    }

    /// Whether the server manages the machine it runs on as a node.
    pub fn has_local_node(&self) -> bool {
        self.snapshot.nodes.iter().any(|n| {
            n.connection
                .as_ref()
                .is_some_and(|c| c.kind == NodeKind::Local)
        })
    }

    fn connector_item(&self, c: &InstalledConnector) -> ConnectorItem {
        let end = |e: &ConnectorEndSpec| ConnectorEnd {
            node: e.node.clone(),
            protocol: e.protocol.clone(),
        };
        let place = |e: &ConnectorEndSpec| {
            let node = self.node(&e.node).map_or("?", |n| n.name.as_str());
            format!("{node} ({})", self.protocol_label(&e.node, &e.protocol))
        };
        let kind = connector_kind(c.kind);
        let port = c.port.map_or_else(String::new, |p| tr!(" · port {p}"));
        let subtitle = format!("{} → {}{port}", place(&c.a), place(&c.b));
        ConnectorItem {
            id: c.id.clone(),
            name: c.name.clone(),
            kind: kind.into(),
            label: format!("{kind} · {}", c.name),
            subtitle,
            port: c.port,
            a: end(&c.a),
            b: end(&c.b),
        }
    }

    fn routing_item(&self, r: &Routing) -> RoutingItem {
        let node_name = |id: &str| self.node(id).map_or("?", |n| n.name.as_str()).to_string();
        let connector_name = |id: &str| {
            self.snapshot
                .connectors
                .iter()
                .find(|c| c.id == id)
                .map_or_else(|| "?".to_string(), |c| c.name.clone())
        };
        let exits: Vec<RoutingExitItem> = r
            .exits
            .iter()
            .map(|e| RoutingExitItem {
                tag: e.tag.clone(),
                country: e.country.clone(),
                label: match (&e.node, &e.connector) {
                    (Some(node), _) => node_name(node),
                    (None, Some(c)) => tr!("connector {}", connector_name(c)),
                    (None, None) => e.tag.clone(),
                },
                node: e.node.clone(),
                protocol: e.protocol.clone(),
                connector: e.connector.clone(),
            })
            .collect();
        let countries: Vec<String> = exits
            .iter()
            .map(|e| match &e.country {
                Some(c) => format!("{} ({c})", e.label),
                None => e.label.clone(),
            })
            .collect();
        let none = tr!("none");
        let default = r.final_tag.as_deref().unwrap_or(&none);
        RoutingItem {
            node: r.node.clone(),
            protocol: r.protocol.clone(),
            label: format!(
                "{} · {}",
                node_name(&r.node),
                self.protocol_label(&r.node, &r.protocol)
            ),
            subtitle: if exits.is_empty() {
                tr!("no exits: everything goes out directly")
            } else {
                tr!(
                    "Russia direct · {} · default {default}",
                    countries.join(", ")
                )
            },
            final_tag: r.final_tag.clone(),
            exits,
            error: r.error.clone(),
            warnings: r.warnings.clone(),
            form: RoutingForm::from_spec(&r.spec),
        }
    }

    fn account_subtitle(&self, a: &Account) -> String {
        let subs = self
            .snapshot
            .users
            .iter()
            .filter(|u| u.account.as_ref() == Some(&a.id))
            .count();
        let nodes = if a.admin {
            tr!("all nodes")
        } else if a.nodes.is_empty() {
            tr!("no nodes")
        } else {
            let names: Vec<&str> = a
                .nodes
                .iter()
                .filter_map(|id| self.node(id).map(|n| n.name.as_str()))
                .collect();
            tr!("nodes: {}", names.join(", "))
        };
        tr!("{nodes} · {subs} subscription(s)")
    }

    /// `node · protocol` of a protocol user.
    pub fn user_label(&self, u: &ProtocolUser) -> String {
        let node = self.node(&u.node).map_or("?", |n| n.name.as_str());
        format!("{node} · {}", self.protocol_label(&u.node, &u.protocol))
    }

    fn user_item(&self, u: &ProtocolUser) -> UserItem {
        UserItem {
            id: u.id.clone(),
            name: u.name.clone(),
            node: u.node.clone(),
            protocol: u.protocol.clone(),
            account: u.account.clone(),
            label: self.user_label(u),
            subtitle: user_subtitle(&u.config),
            backend: u.config.protocol(),
        }
    }
}

/// A protocol user's title: `user · label`.
pub fn user_title(user: &str, label: &str) -> String {
    format!("{user} · {label}")
}

pub fn user_subtitle(config: &AddUserResponse) -> String {
    let what = match config {
        AddUserResponse::Xray(c) => tr!("inbound {}", c.inbound),
        AddUserResponse::SingBox(c) => tr!("inbound {}", c.inbound),
        AddUserResponse::AmneziaWg(c) => tr!("tunnel {}", c.tunnel_address),
        AddUserResponse::NaiveProxy(_) => tr!("naive proxy"),
    };
    let (address, port) = config.server();
    format!("{what} · {address}:{port}")
}

/// A node's protocols, comma-separated.
pub fn protocols_summary(node: &Node) -> String {
    if node.protocols.is_empty() {
        tr!("nothing installed")
    } else {
        node.protocols
            .iter()
            .map(NodeProtocol::label)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// A connector type as the settings files name it: `socks5`, `vless-kcp`.
pub fn connector_kind(kind: ConnectorType) -> &'static str {
    kind.name()
}

/// What a provider's kind is called.
pub fn provider_kind(config: &ProviderConfig) -> &'static str {
    match config {
        ProviderConfig::Oracle(_) => "Oracle Cloud",
    }
}

fn size_name(size: ServerSize) -> String {
    match size {
        ServerSize::Minimal => tr!("Minimal"),
        ServerSize::Small => tr!("Small"),
        ServerSize::Medium => tr!("Medium"),
        ServerSize::High => tr!("High"),
    }
}

/// The sizes as the UI lists them: `Minimal: VM.Standard.E2.1.Micro (1 OCPU, 1 GB)`.
pub fn size_items(sizes: &[SizeInfo]) -> Vec<SizeItem> {
    sizes
        .iter()
        .map(|s| SizeItem {
            size: s.size,
            label: format!("{}: {}", size_name(s.size), s.description),
        })
        .collect()
}

fn provider_item(p: &Provider, servers: usize) -> ProviderItem {
    let ProviderConfig::Oracle(c) = &p.config;
    let opt = |o: &Option<String>| o.clone().unwrap_or_default();
    ProviderItem {
        id: p.id.clone(),
        name: p.name.clone(),
        kind: provider_kind(&p.config).into(),
        subtitle: tr!(
            "{} · {} · {servers} server(s)",
            provider_kind(&p.config),
            c.region
        ),
        sizes: size_items(&p.sizes),
        servers,
        oracle: OracleFields {
            name: p.name.clone(),
            region: c.region.clone(),
            tenancy: c.tenancy.clone(),
            user: c.user.clone(),
            fingerprint: c.fingerprint.clone(),
            private_key: String::new(),
            compartment: opt(&c.compartment),
            subnet: opt(&c.subnet),
            availability_domain: opt(&c.availability_domain),
            image: opt(&c.image),
            ubuntu_version: opt(&c.ubuntu_version),
            boot_volume_gb: c.boot_volume_gb.map_or_else(String::new, |g| g.to_string()),
        },
    }
}

fn dns_provider_item(config: &DnsConfig, records: usize) -> DnsProviderItem {
    let detail = match config {
        DnsConfig::Cloudflare(c) => c
            .zone_id
            .as_ref()
            .map_or_else(|| tr!("zones found by name"), |z| tr!("zone {z}")),
        DnsConfig::Namecheap(c) => tr!(
            "{}{} · calls from {}",
            c.username.as_deref().unwrap_or(&c.api_user),
            if c.sandbox {
                tr!(" (sandbox)")
            } else {
                String::new()
            },
            c.client_ip
        ),
    };
    DnsProviderItem {
        label: config.label().into(),
        subtitle: tr!("{} · {detail} · {records} record(s)", config.label()),
        records,
        form: DnsProviderForm::of(config),
    }
}

fn dns_item(d: &DnsRecord) -> DnsItem {
    let status = match (&d.ip, &d.error) {
        (_, Some(e)) => tr!("failed: {e}"),
        (Some(ip), None) => format!("→ {ip}"),
        (None, None) => tr!("made once the server has its address"),
    };
    DnsItem {
        name: d.name.clone(),
        ip: d.ip.clone(),
        ttl: d.ttl,
        error: d.error.clone(),
        subtitle: format!("{status} · TTL {}", d.ttl),
    }
}

fn status_label(status: CloudServerStatus) -> String {
    match status {
        CloudServerStatus::Provisioning => tr!("Starting"),
        CloudServerStatus::Configuring => tr!("Setting up"),
        CloudServerStatus::Ready => tr!("Ready"),
        CloudServerStatus::Failed => tr!("Failed"),
        CloudServerStatus::Deleting => tr!("Deleting"),
    }
}

/// How far setting a server up is: 0 starting, 1 setting up, 2 ready.
fn setup_stage(status: CloudServerStatus) -> Option<u8> {
    match status {
        CloudServerStatus::Provisioning => Some(0),
        CloudServerStatus::Configuring => Some(1),
        CloudServerStatus::Ready => Some(2),
        CloudServerStatus::Failed | CloudServerStatus::Deleting => None,
    }
}

fn cloud_server_item(s: &CloudServer, provider: Option<&Provider>, local: bool) -> CloudServerItem {
    let mut parts = vec![provider.map_or_else(|| "?".to_string(), |p| p.name.clone())];
    parts.push(size_name(s.size).to_lowercase());
    if let Some(ip) = &s.public_ip {
        parts.push(format!("{}@{}", s.user, vpn_api::endpoint(ip, s.ssh_port)));
    }
    if let Some(d) = &s.dns {
        parts.push(d.name.clone());
    }
    if let Some(m) = &s.message {
        parts.push(m.clone());
    }
    let busy = matches!(
        s.status,
        CloudServerStatus::Provisioning
            | CloudServerStatus::Configuring
            | CloudServerStatus::Deleting
    );
    CloudServerItem {
        id: s.id.clone(),
        name: s.name.clone(),
        provider: s.provider.clone(),
        provider_kind: provider.map_or_else(|| tr!("Cloud"), |p| provider_kind(&p.config).into()),
        status: status_label(s.status),
        stage: setup_stage(s.status),
        failed: s.status == CloudServerStatus::Failed,
        deleting: s.status == CloudServerStatus::Deleting,
        busy,
        subtitle: parts.join(" · "),
        node: s.node.clone(),
        local,
        ssh_port: s.ssh_port,
        firewall: format_rules(&s.firewall),
        ssh_sources: s.ssh_sources.join(", "),
        network_rules: provider.is_some_and(|p| p.network_rules),
        dns: s.dns.as_ref().map(dns_item),
    }
}

fn node_item(n: &Node, all_users: &[ProtocolUser], cloud: Option<&CloudServer>) -> NodeItem {
    let users_on = |protocol: Option<&str>| {
        all_users
            .iter()
            .filter(|u| u.node == n.id && protocol.is_none_or(|p| u.protocol == p))
            .count()
    };
    let users = users_on(None);
    let summary = protocols_summary(n);
    let local = n
        .connection
        .as_ref()
        .is_some_and(|c| c.kind == NodeKind::Local);
    let subtitle = match &n.connection {
        Some(_) if local => tr!("the vpn-server machine · {summary}"),
        Some(c) => format!(
            "{}@{} · {}{} · {summary}",
            c.user,
            vpn_api::endpoint(&c.host, c.port),
            c.auth,
            if c.sudo { " · sudo" } else { "" }
        ),
        None => summary.clone(),
    };
    NodeItem {
        id: n.id.clone(),
        name: n.name.clone(),
        subtitle,
        summary,
        local,
        users,
        cloud: cloud.map(|c| c.id.clone()),
        protocols: n
            .protocols
            .iter()
            .map(|p| ProtocolItem {
                id: p.id.clone(),
                label: p.label(),
                config_path: p.config_path.clone(),
                users: users_on(Some(&p.id)),
                xray: p.protocol == Protocol::Xray,
                amneziawg: p.protocol == Protocol::AmneziaWg,
                singbox: p.protocol == Protocol::SingBox,
                naiveproxy: p.protocol == Protocol::NaiveProxy,
            })
            .collect(),
        connection: n.connection.as_ref().map(|c| ConnectionItem {
            host: c.host.clone(),
            port: c.port,
            user: c.user.clone(),
            password: c.auth == "password",
            sudo: c.sudo,
            public_host: c.public_host.clone(),
            host_key: c.host_key.clone(),
        }),
        dns: n.dns.as_ref().map(dns_item),
        country: n.country.clone(),
        country_override: n.country_override.clone(),
        detected_country: n.detected_country.clone(),
        position: n.position,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppView {
    pub remotes: Vec<RemoteItem>,
    /// The open vpn-server, if any. Without one only the Workspace page works.
    pub session: Option<SessionView>,
}

impl AppView {
    pub fn new(store: &Store, session: Option<&Session>) -> Self {
        let active = session.map(|s| s.server.id.as_str());
        Self {
            remotes: store
                .remotes
                .iter()
                .map(|r| RemoteItem {
                    id: r.id.clone(),
                    name: r.name.clone(),
                    url: r.url.clone(),
                    active: active == Some(r.id.as_str()),
                })
                .collect(),
            session: session.map(Session::view),
        }
    }
}

/// A saved vpn-server login (never its key).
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SizeItem {
    pub size: ServerSize,
    pub label: String,
}

/// A cloud provider account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProviderItem {
    pub id: String,
    pub name: String,
    /// `Oracle Cloud`.
    pub kind: String,
    pub subtitle: String,
    pub sizes: Vec<SizeItem>,
    /// Servers rented from it.
    pub servers: usize,
    /// The editor's fields; the private key is never sent back, so it is empty.
    pub oracle: OracleFields,
}

/// The fields of an Oracle Cloud account, as the editor has them (`ProviderForm`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OracleFields {
    pub name: String,
    pub region: String,
    pub tenancy: String,
    pub user: String,
    pub fingerprint: String,
    pub private_key: String,
    pub compartment: String,
    pub subnet: String,
    pub availability_domain: String,
    pub image: String,
    pub ubuntu_version: String,
    pub boot_volume_gb: String,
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
    /// The cloud server it is, if it was rented from a provider.
    pub cloud: Option<String>,
    /// Its DNS record; admins only.
    pub dns: Option<DnsItem>,
    /// Its country (ISO 3166-1 alpha-2): set by hand, else detected on the node.
    pub country: Option<String>,
    /// The country set by hand, for the node editor; admins only.
    pub country_override: Option<String>,
    /// The country the node reported.
    pub detected_country: Option<String>,
    /// Where its card is on the network map, kept on the vpn-server; admins only.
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
    /// Protocol users it owns.
    pub users: usize,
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
    /// Its protocol's backend: which core connects through it.
    pub backend: Protocol,
}

/// Something to show, copy and maybe scan: a share link with its client config, a
/// subscription URL or an API key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Shown {
    pub title: String,
    pub hint: String,
    pub link_label: String,
    pub link: String,
    /// QR code of `link`, as SVG.
    pub qr: Option<String>,
    pub client_config: Option<String>,
    pub json: Option<String>,
}

impl Shown {
    /// `text` to copy, with a QR code of it if `qr`.
    pub fn text(title: &str, label: &str, text: &str, hint: &str, qr: bool) -> Self {
        Self {
            title: title.into(),
            hint: hint.into(),
            link_label: label.into(),
            link: text.into(),
            qr: if qr { qr::svg(text) } else { None },
            client_config: None,
            json: None,
        }
    }

    /// A user's share link (with QR code), client config and everything as JSON.
    pub fn client_config(title: &str, config: &AddUserResponse) -> Self {
        let client = config
            .client_config_text()
            .unwrap_or_else(|e| e.to_string());
        let json = serde_json::to_string_pretty(config).unwrap_or_else(|e| e.to_string());
        Self {
            client_config: Some(client),
            json: Some(json),
            ..Self::text(
                title,
                &tr!("Share link"),
                &config.share_string(),
                &tr!(
                    "Scan the QR code or import the link in v2rayNG, v2rayN, Nekobox, Hiddify, \
                     Streisand or a similar client."
                ),
                true,
            )
        }
    }

    pub fn subscription(session: &Session, account: &Account) -> Self {
        Self::text(
            &tr!("Subscription of {}", account.name),
            &tr!("Subscription URL"),
            &session.subscription_url(account),
            &tr!(
                "Add this URL as a subscription in v2rayNG, Hiddify, Nekobox, Streisand or a \
                 similar app. It lists every subscription of the account. Keep it secret."
            ),
            true,
        )
    }

    /// The SSH key of a new cloud server's admin user; `login` is `(user, address, port)` once
    /// the address is known.
    pub fn ssh_key(server: &str, private_key: &str, login: Option<(&str, &str, u16)>) -> Self {
        let file = format!("{server}_ed25519");
        let how = match login {
            Some((user, host, port)) => {
                tr!("Log in with: ssh -i {file} -p {port} {user}@{host}")
            }
            None => tr!(
                "Once it is ready, its node shows the address, port and user to log in with \
                 (ssh -i FILE -p PORT USER@ADDRESS)."
            ),
        };
        Self::text(
            &tr!("SSH key of {server}"),
            &tr!("Private key ({file})"),
            private_key,
            &tr!(
                "The key of the server's admin user (sudo; passwords and root logins are off). \
                 It is shown only this once: save it as {file}, readable only by you \
                 (chmod 600). {how}"
            ),
            false,
        )
    }

    pub fn key(url: &str, account: &str, key: &str) -> Self {
        Self::text(
            &tr!("API key of {account}"),
            &tr!("API key"),
            key,
            &tr!(
                "Log in with it at {url} (Workspace → Log in to a server). It is shown only \
                 once; the server keeps just a hash."
            ),
            false,
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use vpn_api::{ClientSecurity, InboundProtocol, Transport, XrayClientConfig};
    use vpn_server::api::{Me, NodeConnection, ServerInfo};

    use super::*;

    pub fn account(id: &str, name: &str, admin: bool, nodes: &[&str]) -> Account {
        Account {
            id: id.into(),
            name: name.into(),
            admin,
            nodes: nodes.iter().map(std::string::ToString::to_string).collect(),
            subscription_path: format!("/sub/{id}-token"),
            subscription_url: None,
        }
    }

    pub fn snapshot() -> Snapshot {
        let protocol = |id: &str, protocol| NodeProtocol {
            id: id.into(),
            protocol,
            instance: None,
            config_path: None,
        };
        let node = Node {
            id: "n1".into(),
            name: "vps".into(),
            protocols: vec![
                protocol("p1", Protocol::Xray),
                protocol("p2", Protocol::SingBox),
            ],
            connection: Some(NodeConnection {
                kind: NodeKind::Ssh,
                host: "203.0.113.10".into(),
                port: 22,
                user: "root".into(),
                auth: "key".into(),
                sudo: false,
                public_host: None,
                host_key: Some("SHA256:node".into()),
            }),
            dns: Some(DnsRecord {
                name: "vpn.example.com".into(),
                ttl: 300,
                ip: Some("203.0.113.10".into()),
                error: None,
            }),
            country: Some("NL".into()),
            country_override: None,
            detected_country: Some("NL".into()),
            position: None,
        };
        let user = ProtocolUser {
            id: "u1".into(),
            node: "n1".into(),
            protocol: "p1".into(),
            name: "alice".into(),
            account: Some("a2".into()),
            config: AddUserResponse::Xray(XrayClientConfig {
                name: "alice".into(),
                inbound: "main".into(),
                inbound_protocol: InboundProtocol::Vless,
                transport: Transport::Tcp,
                security: ClientSecurity::None,
                address: "203.0.113.10".into(),
                port: 443,
                secret: "id".into(),
                flow: None,
                remark: "alice".into(),
            }),
        };
        let admin = account("a1", "admin", true, &[]);
        Snapshot {
            me: Me {
                account: admin.clone(),
                server: ServerInfo {
                    version: "0.1.0".into(),
                    public_url: None,
                    migration: None,
                },
            },
            nodes: vec![node],
            users: vec![user],
            accounts: vec![admin, account("a2", "alice", false, &["n1"])],
            cloud: None,
            dns: None,
            update: None,
            connectors: vec![InstalledConnector {
                id: "c1".into(),
                name: "x-to-sb".into(),
                kind: ConnectorType::Socks5,
                a: ConnectorEndSpec {
                    node: "n1".into(),
                    protocol: "p1".into(),
                },
                b: ConnectorEndSpec {
                    node: "n1".into(),
                    protocol: "p2".into(),
                },
                port: Some(1080),
            }],
            routings: Vec::new(),
        }
    }

    pub fn session() -> Session {
        Session {
            server: RemoteServer {
                id: "r1".into(),
                name: "admin@203.0.113.10".into(),
                url: "https://203.0.113.10:8443".into(),
                key: "vpns_x".into(),
                account_id: "a1".into(),
            },
            snapshot: snapshot(),
        }
    }

    #[test]
    fn session_view_from_snapshot() {
        let s = session();
        let v = s.view();
        assert!(v.admin);
        assert_eq!(v.name, "admin@203.0.113.10");
        assert_eq!(v.subscription_url, "https://203.0.113.10:8443/sub/a1-token");

        let node = &v.nodes[0];
        assert_eq!(node.summary, "xray, sing-box");
        assert_eq!(node.subtitle, "root@203.0.113.10:22 · key · xray, sing-box");
        assert!(!node.local);
        assert_eq!(node.users, 1);
        let labels: Vec<&str> = node.protocols.iter().map(|p| p.label.as_str()).collect();
        assert_eq!(labels, ["xray", "sing-box"]);
        assert_eq!(
            node.protocols.iter().map(|p| p.xray).collect::<Vec<_>>(),
            [true, false]
        );
        let c = node.connection.as_ref().unwrap();
        assert_eq!(c.host_key.as_deref(), Some("SHA256:node"));
        assert!(!c.password);
        let dns = node.dns.as_ref().unwrap();
        assert_eq!(dns.name, "vpn.example.com");
        assert_eq!(dns.subtitle, "→ 203.0.113.10 · TTL 300");
        assert!(v.dns.is_none());

        let c = &v.connectors[0];
        assert_eq!(c.label, "socks5 · x-to-sb");
        assert_eq!(c.subtitle, "vps (xray) → vps (sing-box) · port 1080");
        assert_eq!((c.a.protocol.as_str(), c.b.protocol.as_str()), ("p1", "p2"));

        assert_eq!(v.accounts.len(), 2);
        assert!(v.accounts[0].me && v.accounts[0].admin);
        assert_eq!(v.accounts[0].subtitle, "all nodes · 0 subscription(s)");
        assert_eq!(v.accounts[1].subtitle, "nodes: vps · 1 subscription(s)");
        assert_eq!(v.accounts[1].users, 1);

        let u = &v.users[0];
        assert_eq!(u.label, "vps · xray");
        assert_eq!(u.subtitle, "inbound main · 203.0.113.10:443");
        assert_eq!(u.account.as_deref(), Some("a2"));
        assert_eq!(u.backend, Protocol::Xray);
    }

    #[test]
    fn cloud_servers_in_the_view() {
        use vpn_server::api::{FirewallProtocol, FirewallRule, OracleConfig, OracleShapes};
        let mut s = session();
        let config = ProviderConfig::Oracle(OracleConfig {
            region: "eu-frankfurt-1".into(),
            tenancy: "ocid1.tenancy.oc1..a".into(),
            user: "ocid1.user.oc1..b".into(),
            fingerprint: "aa".into(),
            private_key: String::new(),
            compartment: None,
            subnet: None,
            availability_domain: None,
            image: None,
            ubuntu_version: None,
            shapes: OracleShapes::default(),
            boot_volume_gb: Some(50),
        });
        let server = |id: &str, node: Option<&str>, status| CloudServer {
            id: id.into(),
            name: id.into(),
            provider: "p1".into(),
            size: ServerSize::Minimal,
            status,
            message: None,
            public_ip: Some("203.0.113.10".into()),
            ssh_port: 40022,
            user: "vpnadmin".into(),
            ssh_sources: vec![],
            firewall: vec![FirewallRule {
                protocol: FirewallProtocol::Tcp,
                port: 443,
                to_port: None,
                sources: vec![],
                description: None,
            }],
            node: node.map(str::to_string),
            host_key: None,
            verified: true,
            created: 0,
            dns: None,
        };
        s.snapshot.cloud = Some(crate::remote::Cloud {
            providers: vec![Provider {
                id: "p1".into(),
                name: "oci".into(),
                sizes: vpn_server::cloud::sizes(&config),
                config,
                network_rules: true,
            }],
            servers: vec![
                server("c1", Some("n1"), CloudServerStatus::Ready),
                server("c2", None, CloudServerStatus::Configuring),
            ],
        });
        let v = s.view();
        assert_eq!(v.nodes[0].cloud.as_deref(), Some("c1"));
        let cloud = v.cloud.unwrap();
        let p = &cloud.providers[0];
        assert_eq!(p.subtitle, "Oracle Cloud · eu-frankfurt-1 · 2 server(s)");
        assert_eq!(p.oracle.boot_volume_gb, "50");
        assert_eq!(
            p.sizes[0].label,
            "Minimal: VM.Standard.E2.1.Micro (1 OCPU, 1 GB)"
        );
        let [ready, starting] = &cloud.servers[..] else {
            panic!("two servers")
        };
        assert!(!ready.busy && !ready.local && ready.network_rules);
        assert_eq!(ready.firewall, "tcp 443");
        assert_eq!(
            ready.subtitle,
            "oci · minimal · vpnadmin@203.0.113.10:40022"
        );
        assert!(starting.busy);
        assert_eq!(starting.status, "Setting up");
        assert_eq!((ready.stage, starting.stage), (Some(2), Some(1)));
    }

    #[test]
    fn dns_provider_in_the_view() {
        use vpn_server::api::{CloudflareConfig, DnsProvider, NamecheapConfig};
        let mut s = session();
        s.snapshot.dns = Some(crate::remote::Dns { provider: None });
        assert_eq!(s.view().dns.unwrap().provider, None);
        s.snapshot.dns = Some(crate::remote::Dns {
            provider: Some(DnsProvider {
                config: DnsConfig::Cloudflare(CloudflareConfig {
                    api_token: String::new(),
                    zone_id: None,
                }),
                records: 1,
            }),
        });
        let p = s.view().dns.unwrap().provider.unwrap();
        assert_eq!(p.subtitle, "Cloudflare · zones found by name · 1 record(s)");
        let nc = dns_provider_item(
            &DnsConfig::Namecheap(NamecheapConfig {
                api_user: "me".into(),
                api_key: String::new(),
                username: None,
                client_ip: "203.0.113.1".into(),
                sandbox: true,
            }),
            0,
        );
        assert_eq!(
            nc.subtitle,
            "Namecheap · me (sandbox) · calls from 203.0.113.1 · 0 record(s)"
        );
        assert_eq!(nc.form.client_ip, "203.0.113.1");
        let failed = dns_item(&DnsRecord {
            name: "a.example.com".into(),
            ttl: 60,
            ip: None,
            error: Some("no such zone".into()),
        });
        assert_eq!(failed.subtitle, "failed: no such zone · TTL 60");
    }

    #[test]
    fn app_view_marks_the_open_login() {
        let s = session();
        let mut store = Store::default();
        store.upsert_remote(s.server.clone());
        store.upsert_remote(RemoteServer {
            id: "r2".into(),
            account_id: "other".into(),
            ..s.server.clone()
        });
        let v = AppView::new(&store, Some(&s));
        assert_eq!(v.remotes.len(), 2);
        assert!(v.remotes[0].active && !v.remotes[1].active);
        assert!(v.session.is_some());
        // The view never carries API keys.
        assert!(!serde_json::to_string(&v).unwrap().contains("vpns_x"));
        assert!(AppView::new(&store, None).session.is_none());
    }

    #[test]
    fn shown_configs_and_subscriptions() {
        let s = session();
        let user = s.user("u1").unwrap();
        let shown = Shown::client_config("alice · xray", &user.config);
        assert!(shown.link.starts_with("vless://"));
        assert!(shown.qr.is_some());
        assert!(shown.client_config.is_some() && shown.json.is_some());

        let sub = Shown::subscription(&s, s.account("a1").unwrap());
        assert_eq!(sub.link, "https://203.0.113.10:8443/sub/a1-token");
        assert!(sub.client_config.is_none());

        let key = Shown::key(&s.server.url, "alice", "vpns_new");
        assert_eq!(key.link, "vpns_new");
        assert!(key.qr.is_none());
        assert_eq!(s.protocol_label("n1", "p2"), "sing-box");
        assert_eq!(s.protocol_label("n1", "nope"), "?");
    }
}
