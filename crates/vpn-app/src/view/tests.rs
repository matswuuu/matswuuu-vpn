use vpn_api::{
    AddUserResponse, ClientSecurity, InboundProtocol, Protocol, Transport, XrayClientConfig,
};
use vpn_server::api::{
    Account, CloudServer, CloudServerStatus, ConnectorEndSpec, ConnectorType, DnsConfig, DnsRecord,
    InstalledConnector, Me, Node, NodeConnection, NodeKind, NodeProtocol, ProtocolUser, Provider,
    ProviderConfig, ServerInfo, ServerSize,
};

use crate::remote::Snapshot;
use crate::store::{RemoteServer, Store};

use super::build::{dns_item, dns_provider_item};
use super::*;
pub fn account(id: &str, name: &str, admin: bool, nodes: &[&str]) -> Account {
    Account {
        id: id.into(),
        name: name.into(),
        admin,
        nodes: nodes.iter().map(std::string::ToString::to_string).collect(),
        subscription_path: format!("/sub/{id}-token"),
        subscription_url: None,
        limit: None,
        usage: 0,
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
        limit: None,
        usage: 0,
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
        usage: 0,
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
        local_connectors: None,
    }
}

#[test]
fn local_connectors_in_the_view() {
    use vpn_server::api::{LocalConnector, LocalConnectorMode, LocalSplitDefault, LocalSplitSpec};
    let mut s = session();
    assert!(s.view().local_connectors.is_none());
    s.snapshot.local_connectors = Some(vec![
        LocalConnector {
            id: "l1".into(),
            account: "a1".into(),
            name: "Laptop".into(),
            mode: LocalConnectorMode::Simple { user: "u1".into() },
        },
        LocalConnector {
            id: "l2".into(),
            account: "a1".into(),
            name: "Split".into(),
            mode: LocalConnectorMode::Split(LocalSplitSpec {
                exits: vec!["u1".into(), "gone".into()],
                default: LocalSplitDefault::User("u1".into()),
                ..LocalSplitSpec::default()
            }),
        },
    ]);
    let v = s.view();
    let list = v.local_connectors.unwrap();
    let simple = &list[0];
    assert_eq!(simple.mode, "simple");
    assert_eq!(simple.subtitle, "vps · xray");
    assert_eq!(simple.backend, Some(Protocol::Xray));
    assert_eq!(simple.form.user, "u1");
    assert!(simple.exits[0].default);

    let split = &list[1];
    assert_eq!(split.mode, "split");
    assert_eq!(split.backend, None);
    assert_eq!(
        split.subtitle,
        "Region direct · NL, a subscription that is gone · default: vps · xray"
    );
    assert_eq!(split.exits[0].country.as_deref(), Some("NL"));
    assert!(split.exits[0].default && !split.exits[1].default);
    assert_eq!(split.form.default, "user:u1");
    assert_eq!(
        split.form.spec().unwrap().mode,
        s.snapshot.local_connectors.as_ref().unwrap()[1].mode
    );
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
    assert_eq!(
        node.subtitle,
        "root@203.0.113.10:22 · key · xray, sing-box · 0 B used"
    );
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
    assert_eq!(
        v.accounts[0].subtitle,
        "all nodes · 0 subscription(s) · 0 B used"
    );
    assert_eq!(
        v.accounts[1].subtitle,
        "nodes: vps · 1 subscription(s) · 0 B used"
    );
    assert_eq!(v.accounts[1].subscriptions, 1);

    let u = &v.users[0];
    assert_eq!(u.label, "vps · xray");
    assert_eq!(u.subtitle, "inbound main · 203.0.113.10:443 · 0 B used");
    assert_eq!(u.account.as_deref(), Some("a2"));
    assert_eq!(u.backend, Protocol::Xray);
}

#[test]
fn cloud_servers_in_the_view() {
    use vpn_server::api::{FirewallProtocol, FirewallRule, OracleConfig, PerSize};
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
        shapes: PerSize::default(),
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
    assert_eq!(p.form.boot_volume_gb, "50");
    assert_eq!(p.form.name, "oci");
    assert_eq!(p.form.kind, crate::cloud::ProviderKind::Oracle);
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
    assert!(AppView::new(&store, None).remote.is_none());
    store.set_remote(s.server.clone());
    let v = AppView::new(&store, Some(&s));
    assert!(v.remote.as_ref().unwrap().active);
    assert!(v.session.is_some());
    // The view never carries API keys.
    assert!(!serde_json::to_string(&v).unwrap().contains("vpns_x"));
    let closed = AppView::new(&store, None);
    assert!(closed.session.is_none());
    assert!(!closed.remote.unwrap().active);
    // A session of a login replaced since is not the saved login's.
    store.set_remote(RemoteServer {
        id: "r2".into(),
        account_id: "other".into(),
        ..s.server.clone()
    });
    assert!(!AppView::new(&store, Some(&s)).remote.unwrap().active);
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
    assert!(key.hint.is_empty());
    assert_eq!(key.server.as_deref(), Some(s.server.url.as_str()));
    assert_eq!(s.protocol_label("n1", "p2"), "sing-box");
    assert_eq!(s.protocol_label("n1", "nope"), "?");
}

#[test]
fn traffic_is_shown_in_sensible_units() {
    use super::build::{format_bytes, traffic_summary};
    assert_eq!(format_bytes(0), "0 B");
    assert_eq!(format_bytes(999), "999 B");
    assert_eq!(format_bytes(1024), "1.0 KB");
    assert_eq!(format_bytes(1536), "1.5 KB");
    assert_eq!(format_bytes(10 * 1024 * 1024 * 1024), "10.0 GB");
    assert_eq!(traffic_summary(0, None), "0 B used");
    assert_eq!(
        traffic_summary(1536, Some(1024)),
        "1.5 KB of 1.0 KB used · limit reached"
    );
    assert_eq!(traffic_summary(512, Some(1024)), "512 B of 1.0 KB used");
}
