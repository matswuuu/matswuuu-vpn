use vpn_api::{AddUserResponse, Protocol};
use vpn_i18n::tr;
use vpn_server::api::{
    CloudServer, CloudServerStatus, ConnectorType, DnsConfig, DnsRecord, Node, NodeKind,
    NodeProtocol, ProtocolUser, Provider, ProviderConfig, ServerSize, SizeInfo,
};

use crate::cloud::{format_rules, DnsProviderForm};

use super::types::*;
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

/// `bytes` as `1.5 GB`, `300 MB`, `0 B` (powers of 1024).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// `12.0 GB of 50.0 GB used` (or `... · limit reached`), or `12.0 GB used` without a limit.
pub fn traffic_summary(used: u64, limit: Option<u64>) -> String {
    match limit {
        Some(limit) if used >= limit => tr!(
            "{} of {} used · limit reached",
            format_bytes(used),
            format_bytes(limit)
        ),
        Some(limit) => tr!("{} of {} used", format_bytes(used), format_bytes(limit)),
        None => tr!("{} used", format_bytes(used)),
    }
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

pub(super) fn size_name(size: ServerSize) -> String {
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

pub(super) fn provider_item(p: &Provider, servers: usize) -> ProviderItem {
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

pub(super) fn dns_provider_item(config: &DnsConfig, records: usize) -> DnsProviderItem {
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

pub(super) fn dns_item(d: &DnsRecord) -> DnsItem {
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

pub(super) fn status_label(status: CloudServerStatus) -> String {
    match status {
        CloudServerStatus::Provisioning => tr!("Starting"),
        CloudServerStatus::Configuring => tr!("Setting up"),
        CloudServerStatus::Ready => tr!("Ready"),
        CloudServerStatus::Failed => tr!("Failed"),
        CloudServerStatus::Deleting => tr!("Deleting"),
    }
}

/// How far setting a server up is: 0 starting, 1 setting up, 2 ready.
pub(super) fn setup_stage(status: CloudServerStatus) -> Option<u8> {
    match status {
        CloudServerStatus::Provisioning => Some(0),
        CloudServerStatus::Configuring => Some(1),
        CloudServerStatus::Ready => Some(2),
        CloudServerStatus::Failed | CloudServerStatus::Deleting => None,
    }
}

pub(super) fn cloud_server_item(
    s: &CloudServer,
    provider: Option<&Provider>,
    local: bool,
) -> CloudServerItem {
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

pub(super) fn node_item(
    n: &Node,
    all_users: &[ProtocolUser],
    cloud: Option<&CloudServer>,
) -> NodeItem {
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
    let subtitle = format!("{subtitle} · {}", traffic_summary(n.usage, n.limit));
    NodeItem {
        id: n.id.clone(),
        name: n.name.clone(),
        subtitle,
        summary,
        local,
        users,
        limit: n.limit,
        usage: n.usage,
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
