//! What the web UI renders: the saved logins and the open vpn-server, built from the store and
//! the server's snapshot. Everything is addressed by id; the UI filters and selects itself.

use serde::Serialize;
use vpn_api::{AddUserResponse, ClientConfig, Protocol};
use vpn_server::api::{Account, Node, NodeKind, NodeProtocol, ProtocolUser};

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
                .map(|n| node_item(n, users_of(&|u| u.node == n.id)))
                .collect(),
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
            "all nodes".to_string()
        } else if a.nodes.is_empty() {
            "no nodes".to_string()
        } else {
            let names: Vec<&str> = a
                .nodes
                .iter()
                .filter_map(|id| self.node(id).map(|n| n.name.as_str()))
                .collect();
            format!("nodes: {}", names.join(", "))
        };
        format!("{nodes} · {subs} subscription(s)")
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
        AddUserResponse::Xray(c) => format!("inbound {}", c.inbound),
        AddUserResponse::SingBox(c) => format!("inbound {}", c.inbound),
        AddUserResponse::AmneziaWg(c) => format!("tunnel {}", c.tunnel_address),
    };
    let (address, port) = config.server();
    format!("{what} · {address}:{port}")
}

/// A node's protocols, comma-separated.
pub fn protocols_summary(node: &Node) -> String {
    if node.protocols.is_empty() {
        "nothing installed".into()
    } else {
        node.protocols
            .iter()
            .map(NodeProtocol::label)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn node_item(n: &Node, users: usize) -> NodeItem {
    let summary = protocols_summary(n);
    let local = n
        .connection
        .as_ref()
        .is_some_and(|c| c.kind == NodeKind::Local);
    let subtitle = match &n.connection {
        Some(_) if local => format!("the vpn-server machine · {summary}"),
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
        protocols: n
            .protocols
            .iter()
            .map(|p| ProtocolItem {
                id: p.id.clone(),
                label: p.label(),
                xray: p.protocol == Protocol::Xray,
                amneziawg: p.protocol == Protocol::AmneziaWg,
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
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProtocolItem {
    pub id: String,
    /// `xray`, `xray@relay`, `sing-box`, `amneziawg`.
    pub label: String,
    pub xray: bool,
    pub amneziawg: bool,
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
                "Share link",
                &config.share_string(),
                "Scan the QR code or import the link in v2rayNG, v2rayN, Nekobox, Hiddify, \
                 Streisand or a similar client.",
                true,
            )
        }
    }

    pub fn subscription(session: &Session, account: &Account) -> Self {
        Self::text(
            &format!("Subscription of {}", account.name),
            "Subscription URL",
            &session.subscription_url(account),
            "Add this URL as a subscription in v2rayNG, Hiddify, Nekobox, Streisand or a similar \
             app. It lists every subscription of the account. Keep it secret.",
            true,
        )
    }

    pub fn key(url: &str, account: &str, key: &str) -> Self {
        Self::text(
            &format!("API key of {account}"),
            "API key",
            key,
            &format!(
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
                },
            },
            nodes: vec![node],
            users: vec![user],
            accounts: vec![admin, account("a2", "alice", false, &["n1"])],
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
