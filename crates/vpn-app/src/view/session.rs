use vpn_api::ClientConfig;
use vpn_i18n::tr;
use vpn_server::api::ProtocolUser;
use vpn_server::api::{
    Account, ConnectorEndSpec, InstalledConnector, LocalConnector, LocalConnectorMode,
    LocalSplitDefault, Node, NodeKind, NodeProtocol, Routing,
};

use crate::forms::{LocalConnectorForm, RoutingForm};
use crate::remote::{ServerUrl, Snapshot};
use crate::store::RemoteServer;

use super::build::{
    cloud_server_item, connector_kind, dns_provider_item, node_item, pool_item, provider_item,
    traffic_summary, user_subtitle,
};
use super::types::*;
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
            traffic: traffic_summary(me.usage, me.limit),
            limited: vpn_server::api::limit_reached(me.limit, me.usage),
            nodes: snap
                .nodes
                .iter()
                .map(|n| {
                    let cloud = snap.cloud.as_ref().and_then(|c| {
                        c.servers
                            .iter()
                            .find(|s| s.node.as_deref() == Some(n.id.as_str()))
                    });
                    let pool = snap.cloud.as_ref().and_then(|c| {
                        c.pools
                            .iter()
                            .find(|p| p.node.as_deref() == Some(n.id.as_str()))
                    });
                    node_item(n, &snap.users, cloud, pool)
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
                pools: c
                    .pools
                    .iter()
                    .map(|p| {
                        let provider = c.providers.iter().find(|v| v.id == p.provider);
                        let server = p
                            .server
                            .as_deref()
                            .and_then(|id| c.servers.iter().find(|s| s.id == id));
                        pool_item(p, provider, server)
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
                    subscriptions: users_of(&|u| u.account.as_ref() == Some(&a.id)),
                    limit: a.limit,
                    usage: a.usage,
                })
                .collect(),
            users: snap.users.iter().map(|u| self.user_item(u)).collect(),
            connectors: snap
                .connectors
                .iter()
                .map(|c| self.connector_item(c))
                .collect(),
            routings: snap.routings.iter().map(|r| self.routing_item(r)).collect(),
            local_connectors: snap
                .local_connectors
                .as_ref()
                .map(|list| list.iter().map(|c| self.local_connector_item(c)).collect()),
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
                cores: u.cores.clone(),
                cores_error: u.cores_error.clone(),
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
                    "Region direct · {} · default {default}",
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

    pub fn local_connector(&self, id: &str) -> Option<&LocalConnector> {
        self.snapshot
            .local_connectors
            .as_deref()?
            .iter()
            .find(|c| c.id == id)
    }

    /// The country of the node protocol user `u` is on.
    pub fn user_country(&self, u: &ProtocolUser) -> Option<String> {
        self.node(&u.node).and_then(|n| n.country.clone())
    }

    fn local_connector_item(&self, c: &LocalConnector) -> LocalConnectorItem {
        let default_user = match &c.mode {
            LocalConnectorMode::Simple { user } => Some(user.as_str()),
            LocalConnectorMode::Split(s) => match &s.default {
                LocalSplitDefault::User(id) => Some(id.as_str()),
                // One exit is the default whichever way it is chosen.
                _ if s.exits.len() == 1 => s.exits.first().map(String::as_str),
                _ => None,
            },
        };
        let exits: Vec<LocalExitItem> = c
            .mode
            .users()
            .into_iter()
            .map(|id| match self.user(id) {
                Some(u) => LocalExitItem {
                    user: id.to_string(),
                    node: u.node.clone(),
                    protocol: u.protocol.clone(),
                    country: self.user_country(u),
                    label: self.user_label(u),
                    default: default_user == Some(id),
                },
                None => LocalExitItem {
                    user: id.to_string(),
                    node: String::new(),
                    protocol: String::new(),
                    country: None,
                    label: tr!("a subscription that is gone"),
                    default: default_user == Some(id),
                },
            })
            .collect();
        let (mode, subtitle, backend) = match &c.mode {
            LocalConnectorMode::Simple { user } => (
                "simple",
                exits.first().map(|e| e.label.clone()).unwrap_or_default(),
                self.user(user).map(|u| u.config.protocol()),
            ),
            LocalConnectorMode::Split(s) => {
                let places: Vec<String> = exits
                    .iter()
                    .map(|e| e.country.clone().unwrap_or_else(|| e.label.clone()))
                    .collect();
                let default = match &s.default {
                    LocalSplitDefault::Auto => tr!("fastest"),
                    LocalSplitDefault::Country(cc) => tr!("fastest in {cc}"),
                    LocalSplitDefault::User(id) => exits
                        .iter()
                        .find(|e| e.user == *id)
                        .map_or_else(|| "?".into(), |e| e.label.clone()),
                };
                (
                    "split",
                    tr!("Region direct · {} · default: {default}", places.join(", ")),
                    None,
                )
            }
        };
        LocalConnectorItem {
            id: c.id.clone(),
            name: c.name.clone(),
            mode: mode.into(),
            subtitle,
            exits,
            backend,
            form: LocalConnectorForm::from_spec(&c.name, &c.mode),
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
        tr!(
            "{nodes} · {subs} subscription(s) · {traffic}",
            traffic = traffic_summary(a.usage, a.limit)
        )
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
            subtitle: format!(
                "{} · {}",
                user_subtitle(&u.config),
                traffic_summary(u.usage, None)
            ),
            usage: u.usage,
            backend: u.config.protocol(),
        }
    }
}
