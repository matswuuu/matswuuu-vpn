//! Cloud servers: the forms for provider accounts, new cloud nodes and their firewalls, and
//! renting a server for a new vpn-server straight from the provider.
//!
//! A vpn-server rents its nodes itself (`POST /cloud/servers`). A new vpn-server has no
//! vpn-server to do that yet, so the app rents its machine with the server's own client and
//! first-boot script ([`vpn_server::cloud`]): the machine is protected on its first boot the
//! same way, and reports its SSH host key on the serial console, which the app reads through
//! the provider and pins before it logs in to install vpn-server.

use std::fmt::Write;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use vpn_server::api::{
    normalize_dns_name, validate_sources, AwsConfig, CloudServer, CloudServerSpec,
    CloudServerStatus, CloudflareConfig, DnsConfig, DnsRecordSpec, FirewallProtocol, FirewallRule,
    FirewallSpec, Machine, NamecheapConfig, OracleConfig, PoolSpec, ProviderConfig, ProviderSpec,
    DEFAULT_CLOUD_USER, DNS_TTL_RANGE, MAX_FIREWALL_RULES, MAX_POOL_NAME, POOL_CHECK_MINUTES,
};
use vpn_server::cloud::bootstrap::{self, Bootstrap};
use vpn_server::cloud::{
    ingress_rules, new_ssh_key, random_ssh_port, validate_admin_user, CloudProvider, ConsoleReport,
    CreateRequest, KeyPair, Phase, Providers, RealProviders,
};
use vpn_server::util::now;

use vpn_i18n::tr;

use crate::forms::opt;
use crate::ops::{OpError, OpResult};
use crate::progress::Progress;

// ---- firewall rules as text -----------------------------------------------------------------

/// One rule per line: `tcp 443`, `udp 51820-51830`, `tcp 8080 from 203.0.113.0/24 198.51.100.7`,
/// each optionally followed by `# description`. Empty lines are skipped.
// korsai-ignore[stringly-error]: only the forms' `spec`/`parse` call it (adding the field's name) and their callers put the message on the form as is; none tells failures apart
pub fn parse_rules(text: &str) -> Result<Vec<FirewallRule>, String> {
    let mut rules = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let at = |e: String| tr!("firewall line {}: {e}", i + 1);
        let (rule, description) = match line.split_once('#') {
            Some((r, d)) => (r, opt(d)),
            None => (line, None),
        };
        let mut words = rule.split_whitespace();
        let Some(protocol) = words.next() else {
            if description.is_some() {
                return Err(at(tr!("a comment needs a rule before it")));
            }
            continue;
        };
        let protocol = match protocol.to_ascii_lowercase().as_str() {
            "tcp" => FirewallProtocol::Tcp,
            "udp" => FirewallProtocol::Udp,
            other => return Err(at(tr!("{other:?} is not tcp or udp"))),
        };
        let ports = words
            .next()
            .ok_or_else(|| at(tr!("a port follows the protocol, like tcp 443")))?;
        let port = |p: &str| {
            p.parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| at(tr!("{p:?} is not a port 1-65535")))
        };
        let (port, to_port) = match ports.split_once('-') {
            Some((from, to)) => (port(from)?, Some(port(to)?)),
            None => (port(ports)?, None),
        };
        let sources: Vec<String> = match words.next() {
            None => Vec::new(),
            Some(w) if w.eq_ignore_ascii_case("from") => words
                .flat_map(|w| w.split(','))
                .filter(|w| !w.is_empty())
                .map(str::to_string)
                .collect(),
            Some(w) => return Err(at(tr!("unexpected {w:?}: sources go after \"from\""))),
        };
        let rule = FirewallRule {
            protocol,
            port,
            to_port: to_port.filter(|t| *t != port),
            sources,
            description,
        };
        rule.validate().map_err(at)?;
        rules.push(rule);
    }
    if rules.len() > MAX_FIREWALL_RULES {
        return Err(tr!("at most {MAX_FIREWALL_RULES} firewall rules"));
    }
    Ok(rules)
}

/// `rules` as [`parse_rules`] reads them.
pub fn format_rules(rules: &[FirewallRule]) -> String {
    rules
        .iter()
        .map(|r| {
            let mut line = format!("{} {}", r.protocol.name(), r.port);
            if let Some(to) = r.to_port {
                let _ = write!(line, "-{to}");
            }
            if !r.sources.is_empty() {
                let _ = write!(line, " from {}", r.sources.join(" "));
            }
            if let Some(d) = &r.description {
                let _ = write!(line, " # {d}");
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Addresses or CIDR blocks, separated by commas or spaces; empty is anywhere.
// korsai-ignore[stringly-error]: only the forms' `spec`/`parse` call it (adding the field's name) and their callers put the message on the form as is; none tells failures apart
pub fn parse_sources(text: &str) -> Result<Vec<String>, String> {
    let sources: Vec<String> = text
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    validate_sources(&sources)?;
    Ok(sources)
}

/// What the server calls a valid server name, checked before anything is created.
fn check_server_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    if ok {
        Ok(())
    } else {
        Err(tr!(
            "server names are 1-63 letters, digits, '.', '_' and '-'"
        ))
    }
}

/// An optional SSH port for a new server; empty picks a random one, and 22 is refused (the
/// scanners' favourite).
fn ssh_port(text: &str) -> Result<Option<u16>, String> {
    match opt(text) {
        None => Ok(None),
        Some(p) => match p.parse::<u16>() {
            Ok(0 | 22) => Err(tr!("pick an SSH port other than 22")),
            Ok(p) => Ok(Some(p)),
            Err(_) => Err(tr!("SSH port must be 1-65535")),
        },
    }
}

// ---- forms ----------------------------------------------------------------------------------

/// A kind of cloud provider account.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    #[default]
    Oracle,
    Aws,
}

impl ProviderKind {
    pub fn of(config: &ProviderConfig) -> Self {
        match config {
            ProviderConfig::Oracle(_) => Self::Oracle,
            ProviderConfig::Aws(_) => Self::Aws,
        }
    }
}

/// A cloud provider account, as filled in: one form for every kind. A stored account's
/// secrets never come back, so they are empty in [`ProviderForm::of`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProviderForm {
    pub kind: ProviderKind,
    pub name: String,
    pub region: String,
    /// Oracle Cloud.
    pub tenancy: String,
    pub user: String,
    pub fingerprint: String,
    /// PEM; empty keeps the stored one when editing.
    pub private_key: String,
    pub compartment: String,
    pub availability_domain: String,
    /// AWS.
    pub access_key_id: String,
    /// Empty keeps the stored one when editing.
    pub secret_access_key: String,
    pub availability_zone: String,
    /// Both.
    pub subnet: String,
    pub image: String,
    pub ubuntu_version: String,
    pub boot_volume_gb: String,
}

/// Stand-ins for kept secrets, only to check the other fields of an edited account.
const TEST_KEY: &str = include_str!("../../vpn-server/src/cloud/testdata/oci_test_key.pem");
const TEST_SECRET: &str = "kept/kept/kept/kept/kept/kept/kept/kept";

impl ProviderForm {
    /// The fields of stored account `name`.
    pub fn of(name: &str, config: &ProviderConfig) -> Self {
        let opt = |o: &Option<String>| o.clone().unwrap_or_default();
        let gb = |g: Option<u32>| g.map_or_else(String::new, |g| g.to_string());
        let form = Self {
            kind: ProviderKind::of(config),
            name: name.to_string(),
            region: config.region().to_string(),
            ..Self::default()
        };
        match config {
            ProviderConfig::Oracle(c) => Self {
                tenancy: c.tenancy.clone(),
                user: c.user.clone(),
                fingerprint: c.fingerprint.clone(),
                compartment: opt(&c.compartment),
                availability_domain: opt(&c.availability_domain),
                subnet: opt(&c.subnet),
                image: opt(&c.image),
                ubuntu_version: opt(&c.ubuntu_version),
                boot_volume_gb: gb(c.boot_volume_gb),
                ..form
            },
            ProviderConfig::Aws(c) => Self {
                access_key_id: c.access_key_id.clone(),
                availability_zone: opt(&c.availability_zone),
                subnet: opt(&c.subnet),
                image: opt(&c.image),
                ubuntu_version: opt(&c.ubuntu_version),
                boot_volume_gb: gb(c.boot_volume_gb),
                ..form
            },
        }
    }

    /// The config as filled in.
    fn draft(&self) -> Result<ProviderConfig, String> {
        let boot_volume_gb = opt(&self.boot_volume_gb)
            .map(|g| {
                g.parse::<u32>()
                    .map_err(|_| tr!("boot volume is a size in GB"))
            })
            .transpose()?;
        let region = self.region.trim().to_string();
        Ok(match self.kind {
            ProviderKind::Oracle => ProviderConfig::Oracle(OracleConfig {
                region,
                tenancy: self.tenancy.trim().to_string(),
                user: self.user.trim().to_string(),
                fingerprint: self.fingerprint.trim().to_ascii_lowercase(),
                private_key: self.private_key.trim().to_string(),
                compartment: opt(&self.compartment),
                subnet: opt(&self.subnet),
                availability_domain: opt(&self.availability_domain),
                image: opt(&self.image),
                ubuntu_version: opt(&self.ubuntu_version),
                boot_volume_gb,
            }),
            ProviderKind::Aws => ProviderConfig::Aws(AwsConfig {
                region,
                access_key_id: self.access_key_id.trim().to_string(),
                secret_access_key: self.secret_access_key.trim().to_string(),
                subnet: opt(&self.subnet),
                availability_zone: opt(&self.availability_zone),
                image: opt(&self.image),
                ubuntu_version: opt(&self.ubuntu_version),
                boot_volume_gb,
            }),
        })
    }

    /// The config, checked as the server checks it. When editing (`stored` is the account
    /// it changes) an empty secret keeps the stored one, so everything else is checked with
    /// a stand-in for it.
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn config(&self, stored: Option<&ProviderConfig>) -> Result<ProviderConfig, String> {
        if stored.is_some_and(|s| ProviderKind::of(s) != self.kind) {
            return Err(tr!("a cloud account can't change its kind; add a new one"));
        }
        let config = self.draft()?;
        let mut check = config.clone();
        let (secret, stand_in) = match &mut check {
            ProviderConfig::Oracle(c) => (&mut c.private_key, TEST_KEY),
            ProviderConfig::Aws(c) => (&mut c.secret_access_key, TEST_SECRET),
        };
        if secret.is_empty() {
            if stored.is_none() {
                return Err(match self.kind {
                    ProviderKind::Oracle => tr!("paste the API key's private key (PEM)"),
                    ProviderKind::Aws => tr!("paste the access key's secret"),
                });
            }
            stand_in.clone_into(secret);
        }
        vpn_server::cloud::validate_config(&check)?;
        Ok(config)
    }

    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn spec(&self, stored: Option<&ProviderConfig>) -> Result<ProviderSpec, String> {
        let name = opt(&self.name).unwrap_or_else(|| match self.kind {
            ProviderKind::Oracle => "oci".into(),
            ProviderKind::Aws => "aws".into(),
        });
        check_server_name(&name)
            .map_err(|_| tr!("account names are 1-63 letters, digits, '.', '_' and '-'"))?;
        Ok(ProviderSpec {
            name,
            config: self.config(stored)?,
        })
    }
}

/// The machine type of a new server, as chosen: its name, and for a flexible shape its OCPUs
/// and memory as typed (empty for other types).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct MachineForm {
    pub name: String,
    pub ocpus: String,
    pub memory_gb: String,
}

impl MachineForm {
    /// The machine as the vpn-server takes it; why not, for the form to show.
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn machine(&self) -> Result<Machine, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(tr!("choose a machine type"));
        }
        // Empty, or a whole number from 1.
        let count = |text: &str| {
            opt(text)
                .map(|t| t.parse::<u32>().ok().filter(|n| *n > 0).ok_or(()))
                .transpose()
        };
        Ok(Machine {
            name: name.to_string(),
            ocpus: count(&self.ocpus).map_err(|()| tr!("OCPUs are a whole number, at least 1"))?,
            memory_gb: count(&self.memory_gb)
                .map_err(|()| tr!("memory is a whole number of GB, at least 1"))?,
        })
    }
}

/// A new cloud server, rented by the vpn-server and added as a node.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CloudServerForm {
    pub provider: String,
    pub name: String,
    pub machine: MachineForm,
    pub user: String,
    pub ssh_port: String,
    pub ssh_sources: String,
    pub firewall: String,
    /// Register a DNS name for the server.
    pub dns: bool,
    pub dns_name: String,
}

impl CloudServerForm {
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn spec(&self) -> Result<CloudServerSpec, String> {
        if self.provider.is_empty() {
            return Err(tr!("choose a cloud account, or add one"));
        }
        let name = self.name.trim().to_string();
        check_server_name(&name)?;
        let user = opt(&self.user);
        if let Some(user) = &user {
            validate_admin_user(user)?;
        }
        Ok(CloudServerSpec {
            provider: self.provider.clone(),
            name,
            machine: self.machine.machine()?,
            user,
            ssh_port: ssh_port(&self.ssh_port)?,
            ssh_sources: parse_sources(&self.ssh_sources)?,
            firewall: parse_rules(&self.firewall)?,
            add_node: true,
            dns: self
                .dns
                .then(|| dns_record(&self.dns_name, "", ""))
                .transpose()?,
        })
    }
}

/// A new pool: a node on servers rented by the vpn-server, moved to a new one whenever the
/// address of its server is blocked.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct PoolForm {
    pub provider: String,
    /// The node's name; its servers are `<name>-<n>`.
    pub name: String,
    pub machine: MachineForm,
    pub user: String,
    pub ssh_sources: String,
    pub firewall: String,
    /// Minutes between checks of the address; empty for the default.
    pub check_minutes: String,
}

impl PoolForm {
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn spec(&self) -> Result<PoolSpec, String> {
        if self.provider.is_empty() {
            return Err(tr!("choose a cloud account, or add one"));
        }
        let name = self.name.trim().to_string();
        check_server_name(&name)?;
        if name.len() > MAX_POOL_NAME {
            return Err(tr!("pool names are at most {MAX_POOL_NAME} characters"));
        }
        let user = opt(&self.user);
        if let Some(user) = &user {
            validate_admin_user(user)?;
        }
        Ok(PoolSpec {
            provider: self.provider.clone(),
            name,
            machine: self.machine.machine()?,
            user,
            ssh_sources: parse_sources(&self.ssh_sources)?,
            firewall: parse_rules(&self.firewall)?,
            check_minutes: check_minutes(&self.check_minutes)?,
        })
    }
}

/// Minutes between checks of a pool's address, as typed; empty is the server's default.
// korsai-ignore[stringly-error]: the message goes on the form as is
pub fn check_minutes(text: &str) -> Result<Option<u32>, String> {
    let Some(text) = opt(text) else {
        return Ok(None);
    };
    match text.parse::<u32>() {
        Ok(m) if POOL_CHECK_MINUTES.contains(&m) => Ok(Some(m)),
        _ => Err(tr!(
            "check every {}-{} minutes",
            POOL_CHECK_MINUTES.start(),
            POOL_CHECK_MINUTES.end()
        )),
    }
}

// ---- DNS ------------------------------------------------------------------------------------

/// An A record, as filled in: `ip` and `ttl` may be empty (the node's address, the default
/// TTL).
// korsai-ignore[stringly-error]: only the forms' `spec`/`parse` call it (adding the field's name) and their callers put the message on the form as is; none tells failures apart
pub fn dns_record(name: &str, ip: &str, ttl: &str) -> Result<DnsRecordSpec, String> {
    let name = normalize_dns_name(name)?;
    let ip = opt(ip)
        .map(|ip| {
            ip.parse::<std::net::Ipv4Addr>()
                .map(|a| a.to_string())
                .map_err(|_| tr!("{ip:?} is not an IPv4 address (like 203.0.113.10)"))
        })
        .transpose()?;
    let ttl = opt(ttl)
        .map(|t| {
            t.parse::<u32>()
                .ok()
                .filter(|t| DNS_TTL_RANGE.contains(t))
                .ok_or_else(|| {
                    tr!(
                        "the TTL is {}-{} seconds",
                        DNS_TTL_RANGE.start(),
                        DNS_TTL_RANGE.end()
                    )
                })
        })
        .transpose()?;
    Ok(DnsRecordSpec { name, ttl, ip })
}

/// A node's A record, as its dialog has it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DnsRecordForm {
    pub name: String,
    /// Empty: the node's address.
    pub ip: String,
    /// Empty: the default.
    pub ttl: String,
}

impl DnsRecordForm {
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn spec(&self) -> Result<DnsRecordSpec, String> {
        dns_record(&self.name, &self.ip, &self.ttl)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsKind {
    #[default]
    Cloudflare,
    Namecheap,
}

impl DnsKind {
    /// As [`DnsConfig::kind`] says it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Namecheap => "namecheap",
        }
    }
}

/// The server's DNS provider, as filled in: one form for every kind.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DnsProviderForm {
    pub kind: DnsKind,
    /// Cloudflare; empty keeps the stored one when editing.
    pub api_token: String,
    pub zone_id: String,
    /// Namecheap.
    pub api_user: String,
    /// Empty keeps the stored one when editing.
    pub api_key: String,
    pub username: String,
    pub client_ip: String,
    pub sandbox: bool,
}

impl DnsProviderForm {
    /// The fields of a stored provider; its secrets never come back, so they are empty.
    pub fn of(config: &DnsConfig) -> Self {
        match config {
            DnsConfig::Cloudflare(c) => Self {
                kind: DnsKind::Cloudflare,
                zone_id: c.zone_id.clone().unwrap_or_default(),
                ..Self::default()
            },
            DnsConfig::Namecheap(c) => Self {
                kind: DnsKind::Namecheap,
                api_user: c.api_user.clone(),
                username: c.username.clone().unwrap_or_default(),
                client_ip: c.client_ip.clone(),
                sandbox: c.sandbox,
                ..Self::default()
            },
        }
    }

    /// The config, checked as the server checks it. `keeps_secret` (editing a provider of
    /// the same kind) lets the secret be empty: the stored one stays.
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn config(&self, keeps_secret: bool) -> Result<DnsConfig, String> {
        let config = match self.kind {
            DnsKind::Cloudflare => DnsConfig::Cloudflare(CloudflareConfig {
                api_token: self.api_token.trim().to_string(),
                zone_id: opt(&self.zone_id).map(|z| z.to_ascii_lowercase()),
            }),
            DnsKind::Namecheap => DnsConfig::Namecheap(NamecheapConfig {
                api_user: self.api_user.trim().to_string(),
                api_key: self.api_key.trim().to_string(),
                username: opt(&self.username),
                client_ip: self.client_ip.trim().to_string(),
                sandbox: self.sandbox,
            }),
        };
        let mut check = config.clone();
        let secret = match &mut check {
            DnsConfig::Cloudflare(c) => &mut c.api_token,
            DnsConfig::Namecheap(c) => &mut c.api_key,
        };
        if secret.is_empty() {
            if !keeps_secret {
                return Err(match self.kind {
                    DnsKind::Cloudflare => tr!("paste the Cloudflare API token"),
                    DnsKind::Namecheap => tr!("paste the Namecheap API key"),
                });
            }
            "kept".clone_into(secret);
        }
        vpn_server::cloud::dns::validate_config(&check)?;
        Ok(config)
    }
}

/// A cloud server's firewall: the rules besides SSH, and where SSH may come from.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FirewallForm {
    pub rules: String,
    pub ssh_sources: String,
}

impl FirewallForm {
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn spec(&self) -> Result<FirewallSpec, String> {
        Ok(FirewallSpec {
            rules: parse_rules(&self.rules)?,
            ssh_sources: Some(parse_sources(&self.ssh_sources)?),
        })
    }
}

/// A new vpn-server on a server rented from a cloud provider by the app.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct CloudDeployForm {
    pub provider: ProviderForm,
    pub name: String,
    pub machine: MachineForm,
    /// Ports to open besides SSH and the API, as [`parse_rules`] reads them.
    pub firewall: String,
    pub ssh_sources: String,
    /// Save the account on the new vpn-server too, to rent nodes there.
    pub keep_provider: bool,
    pub source: crate::forms::BinarySource,
    pub version: String,
    pub binary_url: String,
    pub sha256: String,
    pub port: String,
    pub add_node: bool,
}

/// Everything a [`CloudDeployForm`] asks for, checked.
pub struct CloudDeploy {
    pub provider: ProviderSpec,
    pub rent: Rent,
    pub options: crate::ops::DeployOptions,
}

impl CloudDeployForm {
    // korsai-ignore[stringly-error]: its one caller, the `deploy_cloud` command, puts the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn parse(&self) -> Result<CloudDeploy, String> {
        let provider = self.provider.spec(None)?;
        let name = opt(&self.name).unwrap_or_else(|| "vpn-server".into());
        check_server_name(&name)?;
        let machine = self.machine.machine()?;
        vpn_server::cloud::validate_machine(&provider.config, &machine)?;
        let options = crate::forms::deploy_options(
            self.source,
            &self.version,
            &self.binary_url,
            &self.sha256,
            &self.port,
        )?;
        // The API (and subscriptions), and port 80 for Let's Encrypt to check the server's
        // address before it issues the certificate VPN apps need to fetch subscriptions.
        let open = |port: u16, description: &str| FirewallRule {
            protocol: FirewallProtocol::Tcp,
            port,
            to_port: None,
            sources: Vec::new(),
            description: Some(description.into()),
        };
        let mut firewall = vec![open(options.port, "vpn-server API")];
        if options.port != crate::ops::ACME_PORT {
            firewall.push(open(
                crate::ops::ACME_PORT,
                "vpn-server certificate (Let's Encrypt)",
            ));
        }
        let ours: Vec<(u16, u16)> = firewall.iter().map(FirewallRule::ports).collect();
        firewall.extend(parse_rules(&self.firewall)?.into_iter().filter(|r| {
            !(r.protocol == FirewallProtocol::Tcp
                && ours.contains(&r.ports())
                && r.sources.is_empty())
        }));
        Ok(CloudDeploy {
            rent: Rent {
                config: provider.config.clone(),
                name,
                machine,
                user: DEFAULT_CLOUD_USER.into(),
                ssh_port: random_ssh_port(),
                ssh_sources: parse_sources(&self.ssh_sources)?,
                firewall,
            },
            provider,
            options,
        })
    }
}

// ---- renting a server for a new vpn-server --------------------------------------------------

/// What to rent.
#[derive(Debug, Clone)]
pub struct Rent {
    pub config: ProviderConfig,
    pub name: String,
    pub machine: Machine,
    pub user: String,
    pub ssh_port: u16,
    pub ssh_sources: Vec<String>,
    /// Rules besides SSH.
    pub firewall: Vec<FirewallRule>,
}

/// A rented, running and protected server.
pub struct Rented {
    pub provider: Box<dyn CloudProvider>,
    /// What the provider returned when it created it: to delete it, or hand it over.
    pub data: serde_json::Value,
    /// As a vpn-server would keep it, with its address and host key.
    pub server: CloudServer,
    pub public_ip: String,
    pub host_key: String,
    /// The admin user's key.
    pub key: KeyPair,
}

const POLL: Duration = Duration::from_secs(10);
const CONSOLE_POLL: Duration = Duration::from_secs(20);
const BOOT: Duration = Duration::from_secs(15 * 60);
const SETUP: Duration = Duration::from_secs(25 * 60);
const DELETE: Duration = Duration::from_secs(10 * 60);

/// The steps [`rent`] reports: create, start, first-boot setup.
pub const RENT_STEPS: u32 = 3;

/// Rent a server, wait until it runs and its first-boot setup is done, and learn its SSH host
/// key from its console. If anything fails once it exists, it is deleted again.
pub async fn rent(rent: &Rent, progress: &Progress) -> OpResult<Rented> {
    let provider = RealProviders.provider(&rent.config)?;
    let label = rent.config.label();
    let key = new_ssh_key(&format!("{}@{}", rent.user, rent.name))?;
    let mut server = CloudServer {
        id: uuid::Uuid::new_v4().simple().to_string(),
        name: rent.name.clone(),
        provider: String::new(),
        machine: Some(rent.machine.clone()),
        status: CloudServerStatus::Provisioning,
        message: None,
        public_ip: None,
        ssh_port: rent.ssh_port,
        user: rent.user.clone(),
        ssh_sources: rent.ssh_sources.clone(),
        firewall: rent.firewall.clone(),
        node: None,
        host_key: None,
        verified: false,
        created: now(),
        dns: None,
        pool: None,
        blocked: false,
    };
    let rules = ingress_rules(&server);
    let user_data = bootstrap::user_data(&Bootstrap {
        user: &rent.user,
        ssh_port: rent.ssh_port,
        authorized_keys: std::slice::from_ref(&key.public),
        rules: &rules,
    });
    progress.step(tr!(
        "Creating {} at {label} ({})",
        rent.name,
        rent.config.region()
    ));
    let data = provider
        .create(&CreateRequest {
            id: &server.id,
            name: &rent.name,
            machine: &rent.machine,
            user_data: &user_data,
            rules: &rules,
        })
        .await
        .map_err(|e| OpError::Failed(tr!("{label}: {e}")))?;
    match wait_ready(provider.as_ref(), label, &data, progress).await {
        Ok((public_ip, host_key)) => {
            server.public_ip = Some(public_ip.clone());
            server.host_key = Some(host_key.clone());
            server.status = CloudServerStatus::Ready;
            Ok(Rented {
                provider,
                data,
                server,
                public_ip,
                host_key,
                key,
            })
        }
        Err(e) => Err(remove_after(
            &rent.config,
            provider.as_ref(),
            &data,
            &server.id,
            e,
            progress,
        )
        .await),
    }
}

/// Wait for the server to run and for its first-boot script to report `done`; returns its
/// address and SSH host key.
async fn wait_ready(
    provider: &dyn CloudProvider,
    label: &str,
    data: &serde_json::Value,
    progress: &Progress,
) -> Result<(String, String), String> {
    progress.step(tr!("Waiting for the server to start"));
    let deadline = Instant::now() + BOOT;
    let ip = loop {
        match provider.state(data).await {
            Ok(state) => match (state.phase, state.public_ip) {
                (Phase::Running, Some(ip)) => break ip,
                (Phase::Gone, _) => return Err(tr!("{label} deleted the server")),
                (Phase::Stopped, _) => return Err(tr!("the server was stopped at {label}")),
                _ => {}
            },
            Err(e) if Instant::now() > deadline => return Err(e),
            Err(e) => progress.note(tr!("Still waiting ({e})")),
        }
        if Instant::now() > deadline {
            return Err(tr!("the server did not start within 15 minutes"));
        }
        tokio::time::sleep(POLL).await;
    };
    progress.step(tr!(
        "{ip} is running; waiting for its first-boot setup (SSH, firewall, fail2ban; a few minutes)"
    ));
    let deadline = Instant::now() + SETUP;
    loop {
        tokio::time::sleep(CONSOLE_POLL).await;
        match provider.console(data).await {
            Ok(Some(console)) => {
                let report = ConsoleReport::parse(&console);
                if let Some(reason) = report.failed {
                    return Err(tr!(
                        "the first-boot setup failed {reason}; see /var/log/vpn-server-bootstrap.log on the server"
                    ));
                }
                if report.done {
                    return match report.host_key {
                        Some(key) => Ok((ip, key)),
                        None => Err(tr!("the server did not report its SSH host key")),
                    };
                }
            }
            Ok(None) => return Err(tr!("{label} shows no console for the server")),
            Err(e) => progress.note(tr!("Still waiting ({e})")),
        }
        if Instant::now() > deadline {
            return Err(tr!("the first-boot setup did not finish within 25 minutes"));
        }
    }
}

/// Delete the server rented from the account of `config` after `error`, so nothing is left
/// running; the error says how that went.
pub async fn remove_after(
    config: &ProviderConfig,
    provider: &dyn CloudProvider,
    data: &serde_json::Value,
    id: &str,
    error: impl std::fmt::Display,
    progress: &Progress,
) -> OpError {
    progress.plan(1);
    progress.step(tr!("{error}; deleting the server again"));
    let deadline = Instant::now() + DELETE;
    let outcome = loop {
        match provider.delete(data).await {
            Ok(true) => break Ok(()),
            Ok(false) => {}
            Err(e) if Instant::now() > deadline => break Err(e),
            Err(_) => {}
        }
        if Instant::now() > deadline {
            break Err(tr!("it takes too long"));
        }
        tokio::time::sleep(POLL).await;
    };
    let label = config.label();
    OpError::Failed(match (outcome, config) {
        (Ok(()), _) => tr!("{error}. The server was deleted at {label} again."),
        (Err(e), ProviderConfig::Oracle(_)) => tr!(
            "{error}. Deleting the server again failed ({e}): delete the instance and network \
             security group tagged vpn-server={id} in the Oracle Cloud console."
        ),
        (Err(e), ProviderConfig::Aws(_)) => tr!(
            "{error}. Deleting the server again failed ({e}): terminate the EC2 instance and \
             delete the security group tagged vpn-server={id} in the AWS console."
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_round_trip() {
        let text =
            "tcp 443\n\nUDP 51820-51830 # wireguard\ntcp 8080 from 203.0.113.0/24, 198.51.100.7";
        let rules = parse_rules(text).unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[1].protocol, FirewallProtocol::Udp);
        assert_eq!(rules[1].ports(), (51820, 51830));
        assert_eq!(rules[1].description.as_deref(), Some("wireguard"));
        assert_eq!(rules[2].sources, ["203.0.113.0/24", "198.51.100.7"]);
        assert_eq!(
            format_rules(&rules),
            "tcp 443\nudp 51820-51830 # wireguard\ntcp 8080 from 203.0.113.0/24 198.51.100.7"
        );
        assert_eq!(parse_rules(&format_rules(&rules)).unwrap(), rules);
        assert!(parse_rules("").unwrap().is_empty());
        for bad in [
            "icmp 1",
            "tcp",
            "tcp 0",
            "tcp 99999",
            "tcp 10-5",
            "tcp 1 2",
            "tcp 1 from nope",
            "# x",
        ] {
            let e = parse_rules(&format!("tcp 443\n{bad}")).unwrap_err();
            assert!(e.starts_with("firewall line 2:"), "{bad}: {e}");
        }
    }

    #[test]
    fn sources_and_ports() {
        assert_eq!(
            parse_sources(" 203.0.113.0/24, 2001:db8::1 ").unwrap(),
            ["203.0.113.0/24", "2001:db8::1"]
        );
        assert!(parse_sources("").unwrap().is_empty());
        assert!(parse_sources("example.com").is_err());
        assert_eq!(ssh_port("").unwrap(), None);
        assert_eq!(ssh_port("40022").unwrap(), Some(40022));
        assert!(ssh_port("22").is_err() && ssh_port("x").is_err());
    }

    fn provider_form() -> ProviderForm {
        ProviderForm {
            region: "eu-frankfurt-1".into(),
            tenancy: "ocid1.tenancy.oc1..aaaa".into(),
            user: "ocid1.user.oc1..bbbb".into(),
            fingerprint: "12:34:56:78:9A:bc:de:f0:12:34:56:78:9a:bc:de:f0".into(),
            private_key: TEST_KEY.into(),
            ..Default::default()
        }
    }

    fn aws_form() -> ProviderForm {
        ProviderForm {
            kind: ProviderKind::Aws,
            region: " eu-central-1 ".into(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            boot_volume_gb: "20".into(),
            ..Default::default()
        }
    }

    #[test]
    fn provider_forms() {
        let spec = provider_form().spec(None).unwrap();
        assert_eq!(spec.name, "oci");
        let ProviderConfig::Oracle(c) = &spec.config else {
            panic!("oracle")
        };
        assert_eq!(
            c.fingerprint,
            "12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0"
        );
        assert_eq!(c.compartment, None);
        let stored = spec.config.clone();

        // Editing keeps the key when it is left empty, and still checks the rest.
        let edit = ProviderForm {
            private_key: String::new(),
            ..provider_form()
        };
        assert!(edit.spec(None).is_err());
        let spec = edit.spec(Some(&stored)).unwrap();
        let ProviderConfig::Oracle(c) = &spec.config else {
            panic!("oracle")
        };
        assert!(c.private_key.is_empty());
        let bad = ProviderForm {
            tenancy: "nope".into(),
            ..edit
        };
        assert!(bad.spec(Some(&stored)).is_err());
        // An account can't change its kind.
        assert!(aws_form().spec(Some(&stored)).is_err());
    }

    #[test]
    fn aws_provider_forms() {
        let spec = aws_form().spec(None).unwrap();
        assert_eq!(spec.name, "aws");
        let ProviderConfig::Aws(c) = &spec.config else {
            panic!("aws")
        };
        assert_eq!(
            (c.region.as_str(), c.boot_volume_gb),
            ("eu-central-1", Some(20))
        );

        // The stored account comes back without its secret, and saving it so keeps it.
        let shown = ProviderForm::of("mine", &spec.config.redacted());
        assert_eq!(shown.kind, ProviderKind::Aws);
        assert_eq!(shown.name, "mine");
        assert!(shown.secret_access_key.is_empty());
        assert_eq!(shown.boot_volume_gb, "20");
        assert!(shown.spec(None).is_err());
        let again = shown.spec(Some(&spec.config)).unwrap();
        assert_eq!(again.config, spec.config.redacted());
        let bad = ProviderForm {
            access_key_id: "nope".into(),
            ..shown
        };
        assert!(bad.spec(Some(&spec.config)).is_err());
    }

    #[test]
    fn cloud_server_forms() {
        let form = CloudServerForm {
            provider: "p1".into(),
            name: "edge-1".into(),
            machine: MachineForm {
                name: " VM.Standard.E4.Flex ".into(),
                ocpus: "2".into(),
                memory_gb: "16".into(),
            },
            firewall: "tcp 443".into(),
            ..Default::default()
        };
        let spec = form.spec().unwrap();
        assert_eq!(
            spec.machine.describe(),
            "VM.Standard.E4.Flex (2 OCPU, 16 GB)"
        );
        assert_eq!(spec.user, None);
        assert_eq!(spec.ssh_port, None);
        assert!(spec.add_node);
        assert_eq!(spec.firewall.len(), 1);
        assert!(CloudServerForm {
            name: "a b".into(),
            ..form.clone()
        }
        .spec()
        .is_err());
        assert!(CloudServerForm {
            user: "root".into(),
            ..form.clone()
        }
        .spec()
        .is_err());
        for machine in [
            MachineForm::default(),
            MachineForm {
                name: "VM.Standard.E4.Flex".into(),
                ocpus: "0".into(),
                memory_gb: "16".into(),
            },
            MachineForm {
                name: "VM.Standard.E4.Flex".into(),
                ocpus: "1".into(),
                memory_gb: "1.5".into(),
            },
        ] {
            assert!(
                CloudServerForm {
                    machine: machine.clone(),
                    ..form.clone()
                }
                .spec()
                .is_err(),
                "{machine:?}"
            );
        }
        assert!(CloudServerForm {
            provider: String::new(),
            ..form
        }
        .spec()
        .is_err());
    }

    #[test]
    fn dns_forms() {
        let r = dns_record(" VPN.Example.com. ", "", "").unwrap();
        assert_eq!(
            (r.name.as_str(), r.ip, r.ttl),
            ("vpn.example.com", None, None)
        );
        let r = dns_record("a.example.com", " 198.51.100.7 ", "120").unwrap();
        assert_eq!((r.ip.as_deref(), r.ttl), (Some("198.51.100.7"), Some(120)));
        assert!(dns_record("localhost", "", "").is_err());
        assert!(dns_record("a.example.com", "2001:db8::1", "").is_err());
        assert!(dns_record("a.example.com", "", "5").is_err());

        let cf = DnsProviderForm {
            api_token: " tok ".into(),
            ..Default::default()
        };
        let DnsConfig::Cloudflare(c) = cf.config(false).unwrap() else {
            panic!("cloudflare")
        };
        assert_eq!((c.api_token.as_str(), c.zone_id.as_deref()), ("tok", None));
        // Editing keeps the token when it is left empty, and still checks the rest.
        let edit = DnsProviderForm::of(&DnsConfig::Cloudflare(c));
        assert!(edit.api_token.is_empty());
        assert!(edit.config(false).is_err());
        edit.config(true).unwrap();
        assert!(DnsProviderForm {
            zone_id: "example.com".into(),
            ..edit
        }
        .config(true)
        .is_err());

        let nc = DnsProviderForm {
            kind: DnsKind::Namecheap,
            api_user: "me".into(),
            api_key: "k".into(),
            client_ip: "203.0.113.1".into(),
            ..Default::default()
        };
        assert_eq!(nc.config(false).unwrap().kind(), "namecheap");
        assert!(DnsProviderForm {
            client_ip: "nope".into(),
            ..nc
        }
        .config(false)
        .is_err());

        let form = CloudServerForm {
            provider: "p1".into(),
            name: "edge-1".into(),
            machine: MachineForm {
                name: "VM.Standard.E2.1.Micro".into(),
                ..Default::default()
            },
            dns_name: "Edge.Example.com".into(),
            ..Default::default()
        };
        assert_eq!(form.spec().unwrap().dns, None);
        let form = CloudServerForm { dns: true, ..form };
        assert_eq!(form.spec().unwrap().dns.unwrap().name, "edge.example.com");
        assert!(CloudServerForm {
            dns_name: "nope".into(),
            ..form
        }
        .spec()
        .is_err());
    }

    #[test]
    fn cloud_deploys_open_the_api_port() {
        let form = CloudDeployForm {
            provider: provider_form(),
            machine: MachineForm {
                name: "VM.Standard.A1.Flex".into(),
                ocpus: "1".into(),
                memory_gb: "6".into(),
            },
            firewall: "tcp 443\ntcp 8443\ntcp 80".into(),
            source: crate::forms::BinarySource::Release,
            version: "v0.1.0".into(),
            port: "8443".into(),
            ..Default::default()
        };
        let plan = form.parse().unwrap();
        assert_eq!(
            plan.rent.machine.describe(),
            "VM.Standard.A1.Flex (1 OCPU, 6 GB)"
        );
        assert_eq!(plan.rent.name, "vpn-server");
        assert_eq!(plan.rent.user, DEFAULT_CLOUD_USER);
        assert_ne!(plan.rent.ssh_port, 22);
        let ports: Vec<_> = plan.rent.firewall.iter().map(FirewallRule::ports).collect();
        assert_eq!(ports, [(8443, 8443), (80, 80), (443, 443)]);
        assert_eq!(plan.options.port, 8443);
        // The machine is checked as the provider takes it: a flexible shape needs a size.
        assert!(CloudDeployForm {
            machine: MachineForm {
                name: "VM.Standard.A1.Flex".into(),
                ..Default::default()
            },
            ..form.clone()
        }
        .parse()
        .is_err());
        assert!(CloudDeployForm {
            version: String::new(),
            ..form
        }
        .parse()
        .is_err());
    }
}
