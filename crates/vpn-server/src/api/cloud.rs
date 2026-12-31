use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::{DnsRecord, DnsRecordSpec};
// ---- Cloud providers and the servers they rent out ---------------------------------------------

/// The hardware of a new server: one of its provider's [`MachineType`]s, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Machine {
    /// The OCI shape (`VM.Standard.E2.1.Micro`) or EC2 instance type (`t3.micro`).
    pub name: String,
    /// OCPUs of a flexible OCI shape (one with [`MachineType::flex`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocpus: Option<u32>,
    /// Memory (GB) of a flexible OCI shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_gb: Option<u32>,
}

impl Machine {
    /// `VM.Standard.E4.Flex (1 OCPU, 8 GB)`, `t3.micro`.
    pub fn describe(&self) -> String {
        match (self.ocpus, self.memory_gb) {
            (Some(c), Some(m)) => vpn_i18n::tr!("{} ({c} OCPU, {m} GB)", self.name),
            _ => self.name.clone(),
        }
    }
}

/// Hours in a month, for monthly prices: a year's 8760 over 12.
pub const HOURS_PER_MONTH: f64 = 730.0;

/// A machine type a provider account can rent (`GET /cloud/providers/{id}/machines`), as the
/// provider describes it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MachineType {
    /// What [`Machine::name`] takes.
    pub name: String,
    /// vCPUs at AWS; OCPUs (cores: 2 vCPUs on x86, 1 on Arm) at Oracle Cloud. A flexible
    /// shape's default.
    pub cpus: f64,
    /// A flexible shape's default.
    pub memory_gb: f64,
    /// `x86_64` or `arm64`, where the provider says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    /// e.g. `2.55 GHz AMD EPYC 7J13`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processor: Option<String>,
    /// e.g. `Up to 5 Gigabit`, `1 Gbps`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
    /// In the provider's free tier: always free (Oracle's `VM.Standard.E2.1.Micro`), free up
    /// to an allowance (Oracle's Arm cores), or free-tier eligible (AWS).
    #[serde(default)]
    pub free: bool,
    /// A flexible OCI shape: its OCPUs and memory are chosen in [`Machine`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flex: Option<FlexRange>,
    /// What it costs, where the provider publishes its prices.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub price: Option<Price>,
}

/// What a flexible shape takes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlexRange {
    pub min_ocpus: u32,
    pub max_ocpus: u32,
    pub min_memory_gb: u32,
    pub max_memory_gb: u32,
    /// Memory per OCPU, at least and at most.
    pub min_memory_per_ocpu_gb: f64,
    pub max_memory_per_ocpu_gb: f64,
}

/// The pay-as-you-go price of a machine per hour: `hour`, plus `ocpu_hour` per OCPU and
/// `gb_hour` per GB of memory of a flexible shape. A day is 24 hours, a month
/// [`HOURS_PER_MONTH`]. Storage and traffic cost extra.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Price {
    /// ISO 4217: `USD`.
    pub currency: String,
    pub hour: f64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub ocpu_hour: f64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub gb_hour: f64,
}

fn is_zero(v: &f64) -> bool {
    *v == 0.0
}

impl Price {
    /// Per hour, of `ocpus` and `memory_gb` for a flexible shape.
    pub(crate) fn hourly(&self, ocpus: f64, memory_gb: f64) -> f64 {
        self.hour + self.ocpu_hour * ocpus + self.gb_hour * memory_gb
    }
}

/// An account at a cloud provider, with what it takes to rent servers there. Tagged by `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ProviderConfig {
    /// Oracle Cloud Infrastructure.
    Oracle(OracleConfig),
    /// Amazon Web Services (EC2).
    Aws(AwsConfig),
}

impl ProviderConfig {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Oracle(_) => "oracle",
            Self::Aws(_) => "aws",
        }
    }

    /// What the provider is called: `Oracle Cloud`, `AWS`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Oracle(_) => "Oracle Cloud",
            Self::Aws(_) => "AWS",
        }
    }

    /// The region servers are created in.
    pub fn region(&self) -> &str {
        match self {
            Self::Oracle(c) => &c.region,
            Self::Aws(c) => &c.region,
        }
    }

    /// The config without its secrets, as the API shows it.
    pub fn redacted(&self) -> Self {
        match self {
            Self::Oracle(c) => Self::Oracle(OracleConfig {
                private_key: String::new(),
                ..c.clone()
            }),
            Self::Aws(c) => Self::Aws(AwsConfig {
                secret_access_key: String::new(),
                ..c.clone()
            }),
        }
    }

    /// Take the secrets this config leaves empty from `stored`, the config it replaces.
    pub fn keep_secrets(&mut self, stored: &Self) {
        let (new, old) = match (self, stored) {
            (Self::Oracle(new), Self::Oracle(old)) => (&mut new.private_key, &old.private_key),
            (Self::Aws(new), Self::Aws(old)) => {
                (&mut new.secret_access_key, &old.secret_access_key)
            }
            // A provider can't change its kind; there is nothing to keep.
            _ => return,
        };
        if new.trim().is_empty() {
            new.clone_from(old);
        }
    }
}

/// An Oracle Cloud (OCI) API signing key and where to create servers. The fields are what the
/// console shows when you add an API key (*Profile → API keys*), plus where servers go.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OracleConfig {
    /// e.g. `eu-frankfurt-1`.
    pub region: String,
    /// Tenancy OCID.
    pub tenancy: String,
    /// User OCID.
    pub user: String,
    /// Fingerprint of the API key, `aa:bb:...`.
    pub fingerprint: String,
    /// The API key's private key, PEM (unencrypted). Never sent back; empty on `PUT` keeps it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub private_key: String,
    /// Compartment OCID for the servers and their network; defaults to the tenancy (root).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compartment: Option<String>,
    /// Subnet OCID (public) for the servers. Without it the server sets up and reuses a VCN
    /// and subnet called `vpn-server` whose own security list lets nothing in; each server's
    /// network security group then decides what reaches it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
    /// Availability domain name; by default each one is tried in turn until one has capacity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_domain: Option<String>,
    /// Image OCID; by default the newest Canonical Ubuntu [`OracleConfig::ubuntu_version`]
    /// image for the shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Ubuntu version of the default image; defaults to `24.04`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ubuntu_version: Option<String>,
    /// Boot volume size in GB; defaults to the image's (usually 47-50 GB).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_volume_gb: Option<u32>,
}

/// An AWS access key (of an IAM user) and where to create servers: EC2 instances, each behind
/// a security group of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsConfig {
    /// e.g. `eu-central-1`.
    pub region: String,
    /// The access key's id, `AKIA...`.
    pub access_key_id: String,
    /// The access key's secret. Never sent back; empty on `PUT` keeps it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret_access_key: String,
    /// Subnet id (`subnet-...`, one that can reach the internet) for the servers. Without it
    /// they go into the default subnets of the region's default VPC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subnet: Option<String>,
    /// Availability zone (`eu-central-1a`) of the default subnet to use; by default each one
    /// is tried in turn until one has capacity. Ignored with [`AwsConfig::subnet`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability_zone: Option<String>,
    /// AMI id (`ami-...`); by default the newest Canonical Ubuntu
    /// [`AwsConfig::ubuntu_version`] image for the instance type's architecture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    /// Ubuntu version of the default image; defaults to `24.04`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ubuntu_version: Option<String>,
    /// Root volume size in GB; defaults to the image's (8 GB for Ubuntu).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub boot_volume_gb: Option<u32>,
}

/// Add a provider account, or change one. On `PUT`, secrets left empty keep the stored ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSpec {
    pub name: String,
    pub config: ProviderConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provider {
    pub id: String,
    pub name: String,
    /// Without secrets.
    pub config: ProviderConfig,
    /// Whether the provider has its own network rules (a firewall in front of the server),
    /// which the firewall endpoints then keep in line with the server's.
    pub network_rules: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallProtocol {
    Tcp,
    Udp,
}

impl FirewallProtocol {
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Let traffic in to a port (or port range). Everything no rule lets in is dropped.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FirewallRule {
    pub protocol: FirewallProtocol,
    pub port: u16,
    /// Last port of a range starting at `port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_port: Option<u16>,
    /// Addresses or CIDR blocks the traffic may come from; empty means anywhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// At most this many rules per server (OCI allows 120 per security group, a few are ours).
/// AWS allows 60 inbound rules per security group by default, each source counting as one.
pub const MAX_FIREWALL_RULES: usize = 100;

impl FirewallRule {
    /// First and last port.
    pub fn ports(&self) -> (u16, u16) {
        (self.port, self.to_port.unwrap_or(self.port))
    }

    // korsai-ignore[stringly-error]: the message goes as is to whoever wrote the rule (an HTTP 400 body from the firewall route, the app's firewall form); no caller tells failures apart
    pub fn validate(&self) -> Result<(), String> {
        let (from, to) = self.ports();
        if from == 0 {
            return Err(vpn_i18n::tr!("firewall ports are 1-65535"));
        }
        if to < from {
            return Err(vpn_i18n::tr!(
                "port range {from}-{to} ends before it starts"
            ));
        }
        validate_sources(&self.sources)?;
        if let Some(d) = &self.description {
            if d.chars().count() > 200 || d.chars().any(char::is_control) {
                return Err(vpn_i18n::tr!(
                    "rule descriptions are one line of at most 200 characters"
                ));
            }
        }
        Ok(())
    }
}

/// Refuse anything in `sources` that isn't an IP address or CIDR block.
// korsai-ignore[stringly-error]: the message goes as is to whoever wrote the sources (an HTTP 400 body from the firewall route, the app's forms, `FirewallRule::validate`'s message); no caller tells failures apart
pub fn validate_sources(sources: &[String]) -> Result<(), String> {
    match sources.iter().find(|s| parse_cidr(s).is_none()) {
        Some(bad) => Err(vpn_i18n::tr!(
            "{bad:?} is not an IP address or CIDR block (like 203.0.113.0/24)"
        )),
        None => Ok(()),
    }
}

/// `203.0.113.0/24`, `2001:db8::/32` or a bare address (a /32 or /128).
pub fn parse_cidr(s: &str) -> Option<(IpAddr, u8)> {
    let s = s.trim();
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let addr: IpAddr = addr.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let prefix = match prefix {
        Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => p.parse().ok()?,
        Some(_) => return None,
        None => max,
    };
    (prefix <= max).then_some((addr, prefix))
}

/// Rent a new server. It is protected before anything can reach it: only SSH (on `ssh_port`,
/// with keys only, as `user` with sudo; no root login, no passwords) and the `firewall` rules
/// get in, and fail2ban bans clients that keep failing to log in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudServerSpec {
    /// [`Provider::id`].
    pub provider: String,
    pub name: String,
    /// One of the provider's machine types (`GET /cloud/providers/{id}/machines`).
    pub machine: Machine,
    /// The admin user to create; defaults to [`DEFAULT_CLOUD_USER`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// SSH port; defaults to a random one from 20000-60999. Not 22.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_port: Option<u16>,
    /// Where SSH may come from; empty means anywhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_sources: Vec<String>,
    /// What else may come in, e.g. the VPN's ports.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall: Vec<FirewallRule>,
    /// Add the server as a node once it is ready (default). This server then keeps the admin
    /// user's key (the one returned) to manage the node.
    #[serde(default = "yes")]
    pub add_node: bool,
    /// An A record to point at the server once it has its address (its `ip` must be left
    /// out). It moves to the node when the server becomes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsRecordSpec>,
}

fn yes() -> bool {
    true
}

pub const DEFAULT_CLOUD_USER: &str = "vpnadmin";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudServerStatus {
    /// The provider is starting it.
    Provisioning,
    /// Running; its first-boot setup (the protection) is still going.
    Configuring,
    Ready,
    /// See [`CloudServer::message`]. Delete it (it may still run at the provider).
    Failed,
    /// Being deleted at the provider.
    Deleting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudServer {
    pub id: String,
    pub name: String,
    /// [`Provider::id`].
    pub provider: String,
    /// `None` for servers created before machines were chosen by type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine: Option<Machine>,
    pub status: CloudServerStatus,
    /// What is going on, or what went wrong.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    pub ssh_port: u16,
    /// The admin user.
    pub user: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_sources: Vec<String>,
    /// Rules besides SSH.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall: Vec<FirewallRule>,
    /// The node it was added as.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// SSH host key fingerprint, as the server reported it through the provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
    /// Whether the server checked over SSH that the protection is in place.
    #[serde(default)]
    pub verified: bool,
    /// Unix time it was created.
    pub created: u64,
    /// Its DNS A record, until it becomes a node: then the record is the node's
    /// ([`Node::dns`]). Deleted with the server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsRecord>,
    /// [`Pool::id`](super::Pool::id) of the pool it was rented for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pool: Option<String>,
    /// Found blocked: out of this server's SSH reach (it is then replaced, if it was a pool's).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
}

/// A new server and the admin user's SSH key. The private key is shown only here: the server
/// doesn't keep it, so save it now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NewCloudServer {
    pub server: CloudServer,
    /// OpenSSH private key (ed25519, no passphrase).
    pub ssh_private_key: String,
    pub ssh_public_key: String,
    /// A file name to save the key as.
    pub ssh_key_file: String,
}

/// Take over a server that a client rented and protected itself, with the same first-boot
/// script (the GUI does this for the machine it sets up vpn-server on). It is kept like a
/// server created here, `ready`, so its firewall can be changed here; `node` is its node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudServerImport {
    /// [`Provider::id`].
    pub provider: String,
    pub name: String,
    pub machine: Machine,
    /// What the provider returned when it created the server.
    pub provider_data: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_ip: Option<String>,
    pub ssh_port: u16,
    /// The admin user.
    pub user: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ssh_sources: Vec<String>,
    /// Rules besides SSH.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub firewall: Vec<FirewallRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
    /// [`Node::id`] of the node it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
}

/// Replace a server's firewall rules (and, if given, where SSH may come from).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallSpec {
    pub rules: Vec<FirewallRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_sources: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Firewall {
    pub ssh_port: u16,
    pub ssh_sources: Vec<String>,
    pub rules: Vec<FirewallRule>,
    /// Where they apply: `provider` (its network rules) and/or `host` (the server's own
    /// firewall, which needs the server's node).
    pub applied: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidrs_and_rules() {
        assert_eq!(
            parse_cidr("203.0.113.0/24"),
            Some(("203.0.113.0".parse().unwrap(), 24))
        );
        assert_eq!(parse_cidr(" 2001:db8::1 ").map(|c| c.1), Some(128));
        for bad in [
            "",
            "203.0.113.0/33",
            "203.0.113.0/",
            "host.example",
            "::/+1",
            "1.2.3.4/a",
        ] {
            assert_eq!(parse_cidr(bad), None, "{bad}");
        }
        let rule: FirewallRule =
            serde_json::from_str(r#"{"protocol":"udp","port":50000,"to_port":50010}"#).unwrap();
        assert_eq!(rule.ports(), (50000, 50010));
        rule.validate().unwrap();
        let reversed = FirewallRule {
            to_port: Some(1),
            ..rule.clone()
        };
        assert!(reversed.validate().is_err());
        let bad_source = FirewallRule {
            sources: vec!["anywhere".into()],
            ..rule
        };
        assert!(bad_source.validate().is_err());
    }

    #[test]
    fn cloud_spec_defaults_and_secrets() {
        let spec: CloudServerSpec = serde_json::from_str(
            r#"{"provider":"p","name":"n","machine":{"name":"VM.Standard.E4.Flex","ocpus":1,"memory_gb":8}}"#,
        )
        .unwrap();
        assert_eq!(
            spec.machine.describe(),
            "VM.Standard.E4.Flex (1 OCPU, 8 GB)"
        );
        assert!(spec.add_node && spec.user.is_none() && spec.ssh_port.is_none());
        // A machine is chosen, not assumed.
        assert!(serde_json::from_str::<CloudServerSpec>(r#"{"provider":"p","name":"n"}"#).is_err());
        // Servers kept from before machines were chosen by type still load.
        let old: CloudServer = serde_json::from_str(
            r#"{"id":"c","name":"n","provider":"p","size":"minimal","status":"ready","ssh_port":40022,"user":"u","created":0}"#,
        )
        .unwrap();
        assert_eq!(old.machine, None);

        let config: ProviderConfig = serde_json::from_str(
            r#"{"kind":"oracle","region":"r","tenancy":"t","user":"u","fingerprint":"f","private_key":"secret"}"#,
        )
        .unwrap();
        let shown = serde_json::to_string(&config.redacted()).unwrap();
        assert!(!shown.contains("secret") && !shown.contains("private_key"));
        let mut update = config.redacted();
        update.keep_secrets(&config);
        assert_eq!(update, config);

        // Accounts stored with machine types per size (no longer kept) still load.
        let aws: ProviderConfig = serde_json::from_str(
            r#"{"kind":"aws","region":"eu-central-1","access_key_id":"AKIAEXAMPLE","secret_access_key":"secret","instance_types":{"high":"c7i.xlarge"}}"#,
        )
        .unwrap();
        assert_eq!(
            (aws.kind(), aws.label(), aws.region()),
            ("aws", "AWS", "eu-central-1")
        );
        let shown = serde_json::to_string(&aws.redacted()).unwrap();
        assert!(!shown.contains("secret"));
        let mut update = aws.redacted();
        update.keep_secrets(&aws);
        assert_eq!(update, aws);
        // Another kind keeps nothing.
        let mut other = aws.redacted();
        other.keep_secrets(&config);
        assert_eq!(other, aws.redacted());
    }
}
