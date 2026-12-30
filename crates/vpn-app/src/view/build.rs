use vpn_api::{AddUserResponse, Protocol};
use vpn_i18n::tr;
use vpn_server::api::{
    CloudServer, CloudServerStatus, ConnectorType, DnsConfig, DnsRecord, MachineType, Node,
    NodeKind, NodeProtocol, Pool, PoolStatus, ProtocolUser, Provider, HOURS_PER_MONTH,
};

use crate::cloud::{format_rules, DnsProviderForm, ProviderForm, ProviderKind};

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

/// The machine types of a provider of `kind` as the picker lists them, in their order.
pub fn machine_items(kind: ProviderKind, types: &[MachineType]) -> Vec<MachineItem> {
    types.iter().map(|t| machine_item(kind, t)).collect()
}

fn machine_item(kind: ProviderKind, t: &MachineType) -> MachineItem {
    let (cpus, memory) = (t.cpus, t.memory_gb);
    let specs = match (&t.flex, kind) {
        (Some(f), _) => tr!(
            "{}-{} OCPU · {}-{} GB",
            f.min_ocpus,
            f.max_ocpus,
            f.min_memory_gb,
            f.max_memory_gb
        ),
        (None, ProviderKind::Oracle) => tr!("{cpus} OCPU · {memory} GB"),
        (None, ProviderKind::Aws) => tr!("{cpus} vCPU · {memory} GB"),
    };
    let details = [&t.processor, &t.network, &t.arch]
        .into_iter()
        .flatten()
        .cloned()
        .collect::<Vec<_>>()
        .join(" · ");
    MachineItem {
        name: t.name.clone(),
        specs,
        details,
        free: t.free,
        flex: t.flex.as_ref().map(|f| FlexItem {
            min_ocpus: f.min_ocpus,
            max_ocpus: f.max_ocpus,
            min_memory_gb: f.min_memory_gb,
            max_memory_gb: f.max_memory_gb,
            min_memory_per_ocpu_gb: f.min_memory_per_ocpu_gb,
            max_memory_per_ocpu_gb: f.max_memory_per_ocpu_gb,
            // The type's default: its smallest size.
            ocpus: f.min_ocpus,
            memory_gb: memory.ceil() as u32,
        }),
        price: t.price.as_ref().map(|p| PriceItem {
            currency: p.currency.clone(),
            hour: p.hour,
            ocpu_hour: p.ocpu_hour,
            gb_hour: p.gb_hour,
            hours_per_month: HOURS_PER_MONTH,
        }),
    }
}

pub(super) fn provider_item(p: &Provider, servers: usize) -> ProviderItem {
    ProviderItem {
        id: p.id.clone(),
        name: p.name.clone(),
        kind: p.config.label().into(),
        subtitle: tr!(
            "{} · {} · {servers} server(s)",
            p.config.label(),
            p.config.region()
        ),
        servers,
        form: ProviderForm::of(&p.name, &p.config),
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
    if let Some(m) = &s.machine {
        parts.push(m.describe());
    }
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
        provider_kind: provider.map_or_else(|| tr!("Cloud"), |p| p.config.label().into()),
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
        pool: s.pool.clone(),
        blocked: s.blocked,
    }
}

pub(super) fn pool_status_label(status: PoolStatus) -> String {
    match status {
        PoolStatus::Starting => tr!("Starting"),
        PoolStatus::Active => tr!("Active"),
        PoolStatus::Replacing => tr!("Moving"),
        PoolStatus::Failed => tr!("Failed"),
    }
}

/// Pool `p`, renting from `provider`; its node runs on cloud server `server`.
pub(super) fn pool_item(
    p: &Pool,
    provider: Option<&Provider>,
    server: Option<&CloudServer>,
) -> PoolItem {
    let machine = p.machine.describe();
    let mut parts = vec![
        provider.map_or_else(|| "?".to_string(), |p| p.name.clone()),
        machine.clone(),
        tr!("checked every {} min", p.check_minutes),
    ];
    if p.replaced > 0 {
        parts.push(tr!("moved {} times", p.replaced));
    }
    if !p.auto {
        parts.push(tr!("moves only when asked"));
    }
    PoolItem {
        id: p.id.clone(),
        name: p.name.clone(),
        provider: p.provider.clone(),
        provider_kind: provider.map_or_else(|| tr!("Cloud"), |p| p.config.label().into()),
        status: pool_status_label(p.status),
        starting: p.status == PoolStatus::Starting,
        replacing: p.status == PoolStatus::Replacing,
        failed: p.status == PoolStatus::Failed,
        busy: p.checking || matches!(p.status, PoolStatus::Starting | PoolStatus::Replacing),
        message: p.message.clone(),
        subtitle: parts.join(" · "),
        machine,
        node: p.node.clone(),
        server: p.server.clone(),
        ip: server.and_then(|s| s.public_ip.clone()),
        pending: p.pending.clone(),
        check_minutes: p.check_minutes,
        auto: p.auto,
        replaced: p.replaced,
        checking: p.checking,
        last_check: p.last_check.as_ref().map(|c| PoolCheckItem {
            at: c.at,
            ip: c.ip.clone(),
            blocked: c.blocked,
            error: c.error.clone(),
            findings: c.findings.clone(),
        }),
    }
}

/// Node `n`, which is cloud server `cloud` and belongs to pool `pool`, if it does.
pub(super) fn node_item(
    n: &Node,
    all_users: &[ProtocolUser],
    cloud: Option<&CloudServer>,
    pool: Option<&Pool>,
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
        pool: pool.map(|p| p.id.clone()),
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
