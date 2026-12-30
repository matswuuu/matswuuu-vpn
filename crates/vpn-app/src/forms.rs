//! What the web UI's forms send, and turning it into vpn-server requests. Mistakes are
//! reported before anything is sent.

use serde::{Deserialize, Serialize};
use vpn_api::amneziawg::AmneziaWgClientOptions;
use vpn_api::routing::{normalize_country, BlockedInRegion, DnsSettings, ServiceRule};
use vpn_api::singbox::SingBoxClientOptions;
use vpn_api::{
    AddUserRequest, ConnectorSettings, ConnectorType, Flow, InstallRequest, Protocol,
    XrayClientOptions,
};
use vpn_server::api::{
    default_ssh_port, default_ssh_user, ConnectorEndSpec, ConnectorSpec, InstallSpec,
    LocalConnectorMode, LocalConnectorSpec, LocalSplitDefault, LocalSplitSpec, NodeKind,
    NodeProtocol, NodeSpec, OldLocalNode, RoutingDefault, RoutingExitSpec, RoutingSpec,
};

use vpn_i18n::tr;

use crate::ops::{DeployOptions, ServerSource};
use crate::store::{Auth, SshMachine};

pub(crate) fn opt(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// `opt`, but no trimming: a chosen uTLS fingerprint must already be an accepted name.
/// An entirely empty field remains "use the backend default"; whitespace-only does not.
fn opt_fingerprint(s: &str) -> Option<String> {
    (!s.is_empty()).then(|| s.to_string())
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    #[default]
    Xray,
    SingBox,
    #[serde(rename = "amneziawg")]
    AmneziaWg,
    #[serde(rename = "naiveproxy")]
    NaiveProxy,
}

impl Backend {
    pub fn protocol(self) -> Protocol {
        match self {
            Self::Xray => Protocol::Xray,
            Self::SingBox => Protocol::SingBox,
            Self::AmneziaWg => Protocol::AmneziaWg,
            Self::NaiveProxy => Protocol::NaiveProxy,
        }
    }
}

/// `a, b,c` as a list; `None` when empty (the backend's default).
fn opt_list(s: &str) -> Option<Vec<String>> {
    let items: Vec<String> = s
        .split(',')
        .map(str::trim)
        .filter(|i| !i.is_empty())
        .map(str::to_string)
        .collect();
    (!items.is_empty()).then_some(items)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthKind {
    #[default]
    Key,
    Password,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowChoice {
    /// xtls-rprx-vision when the inbound supports it.
    #[default]
    Auto,
    None,
    Vision,
}

fn auth_of(kind: AuthKind, private_key: &str, passphrase: &str, password: &str) -> Auth {
    match kind {
        AuthKind::Key => Auth::Key {
            private_key: private_key.to_string(),
            passphrase: passphrase.to_string(),
        },
        AuthKind::Password => Auth::Password {
            password: password.to_string(),
        },
    }
}

/// An optional port field; `None` when empty.
fn opt_port(port: &str, what: &str) -> Result<Option<u16>, String> {
    opt(port)
        .map(|p| crate::parse_port(&p).ok_or_else(|| tr!("{what} must be 1-65535")))
        .transpose()
}

/// A traffic limit in GB, as the forms write it (`""` or `0` is unlimited), in bytes.
fn opt_limit(gb: &str) -> Result<Option<u64>, String> {
    let gb = gb.trim();
    if gb.is_empty() {
        return Ok(None);
    }
    let gb: f64 = gb
        .parse()
        .ok()
        .filter(|g: &f64| g.is_finite() && *g >= 0.0)
        .ok_or_else(|| tr!("the traffic limit must be a number of GB"))?;
    let bytes = (gb * 1024.0 * 1024.0 * 1024.0).round();
    Ok((bytes >= 1.0).then_some(bytes as u64))
}

/// The SSH login fields both forms have; empty ones take vpn-server's defaults.
fn ssh_machine(
    host: &str,
    port: &str,
    user: &str,
    auth: Auth,
    sudo: bool,
) -> Result<SshMachine, String> {
    Ok(SshMachine {
        host: host.trim().to_string(),
        port: opt_port(port, &tr!("SSH port"))?.unwrap_or_else(default_ssh_port),
        user: opt(user).unwrap_or_else(default_ssh_user),
        auth,
        sudo,
    })
}

/// Set up vpn-server on a machine over SSH. The SSH login is only used for that, not saved.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct DeployForm {
    pub host: String,
    pub ssh_port: String,
    pub user: String,
    pub auth: AuthKind,
    pub private_key: String,
    pub passphrase: String,
    pub password: String,
    pub sudo: bool,
    /// Where vpn-server comes from: a GitHub release, or a custom URL.
    pub source: BinarySource,
    /// Release tag of vpn-server to install, with [`BinarySource::Release`].
    pub version: String,
    /// The binary (or `.tar.gz` with it) to install, with [`BinarySource::Url`].
    pub binary_url: String,
    /// Its SHA-256, optional.
    pub sha256: String,
    pub port: String,
    pub add_node: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BinarySource {
    #[default]
    Release,
    Url,
}

/// Where vpn-server comes from and its port, as both deploy forms have them.
// korsai-ignore[stringly-error]: only the forms' `spec`/`parse` call it (adding the field's name) and their callers put the message on the form as is; none tells failures apart
pub fn deploy_options(
    source: BinarySource,
    version: &str,
    binary_url: &str,
    sha256: &str,
    port: &str,
) -> Result<DeployOptions, String> {
    let source = match source {
        BinarySource::Release => ServerSource::Release(version.trim().to_string()),
        BinarySource::Url => ServerSource::Url {
            url: binary_url.trim().to_string(),
            sha256: opt(sha256),
        },
    };
    let options = DeployOptions {
        source,
        port: opt_port(port, &tr!("port"))?.unwrap_or(vpn_server::api::DEFAULT_PORT),
    };
    options.validate()?;
    Ok(options)
}

/// What a deploy will do, for the confirmation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployPlan {
    pub user: String,
    pub endpoint: String,
    pub port: u16,
}

impl DeployForm {
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn parse(&self) -> Result<(SshMachine, DeployOptions), String> {
        let auth = auth_of(
            self.auth,
            &self.private_key,
            &self.passphrase,
            &self.password,
        );
        let machine = ssh_machine(&self.host, &self.ssh_port, &self.user, auth, self.sudo)?;
        machine.validate()?;
        let options = deploy_options(
            self.source,
            &self.version,
            &self.binary_url,
            &self.sha256,
            &self.port,
        )?;
        Ok((machine, options))
    }

    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn plan(&self) -> Result<DeployPlan, String> {
        let (machine, options) = self.parse()?;
        Ok(DeployPlan {
            user: machine.user.clone(),
            endpoint: machine.endpoint(),
            port: options.port,
        })
    }
}

/// What becomes of the machine the open server runs on, once it moved away.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OldMachineMode {
    /// The new server manages it over SSH, with its protocols and users.
    #[default]
    Ssh,
    Forget,
}

/// How the new server reaches the old machine, when it keeps managing it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct OldMachineForm {
    pub mode: OldMachineMode,
    pub host: String,
    pub ssh_port: String,
    pub user: String,
    pub auth: AuthKind,
    pub private_key: String,
    pub passphrase: String,
    pub password: String,
    pub sudo: bool,
}

/// Move the open vpn-server to another machine.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct MigrateForm {
    /// The new machine and the vpn-server to install there, as for a new server; `add_node`
    /// adds the new machine as a node.
    pub target: DeployForm,
    /// Only used when the open server manages its own machine as a node.
    pub old: OldMachineForm,
    /// Replace what a vpn-server on the new machine has already.
    pub replace: bool,
    /// Once moved, clear the old server off its machine (and its machine's protocols, when
    /// the new server forgets that node).
    pub remove_old: bool,
}

/// A checked [`MigrateForm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigratePlan {
    pub machine: SshMachine,
    pub options: DeployOptions,
    pub add_node: bool,
    pub local_node: Option<OldLocalNode>,
    pub replace: bool,
    pub remove_old: bool,
}

impl MigratePlan {
    /// Whether clearing the old server also uninstalls its machine's protocols: only when
    /// nothing uses them anymore, the new server forgetting that node.
    pub fn remove_old_protocols(&self) -> bool {
        self.remove_old && self.local_node == Some(OldLocalNode::Forget)
    }
}

impl MigrateForm {
    /// `has_local`: whether the open server manages its own machine as a node.
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn parse(&self, has_local: bool) -> Result<MigratePlan, String> {
        let (machine, options) = self.target.parse()?;
        let o = &self.old;
        let local_node = match (has_local, o.mode) {
            (false, _) => None,
            (true, OldMachineMode::Forget) => Some(OldLocalNode::Forget),
            (true, OldMachineMode::Ssh) => {
                let auth = auth_of(o.auth, &o.private_key, &o.passphrase, &o.password);
                let old = ssh_machine(&o.host, &o.ssh_port, &o.user, auth, o.sudo)?;
                old.validate().map_err(|e| tr!("old machine: {e}"))?;
                if old.endpoint() == machine.endpoint() {
                    return Err(tr!("the old and the new machine are the same"));
                }
                Some(OldLocalNode::Ssh {
                    host: old.host,
                    port: old.port,
                    user: old.user,
                    auth: old.auth,
                    sudo: old.sudo,
                    host_key: None,
                })
            }
        };
        Ok(MigratePlan {
            machine,
            options,
            add_node: self.target.add_node,
            local_node,
            replace: self.replace,
            remove_old: self.remove_old,
        })
    }
}

/// A vpn-server node, as filled in the node editor.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NodeForm {
    pub name: String,
    /// The machine vpn-server runs on, managed without SSH.
    pub local: bool,
    pub host: String,
    pub port: String,
    pub user: String,
    pub auth: AuthKind,
    pub private_key: String,
    pub passphrase: String,
    pub password: String,
    pub sudo: bool,
    pub public_host: String,
    /// Register a DNS name for a new node.
    pub dns: bool,
    pub dns_name: String,
    /// The address the record points at; empty for the node's.
    pub dns_ip: String,
    /// ISO 3166-1 alpha-2 code set by hand; empty for the one detected on the node.
    pub country: String,
    /// Total traffic allowed on the node, in GB; empty is unlimited.
    pub limit: String,
}

impl NodeForm {
    /// The node spec; for an existing node (`!is_new`) empty credentials keep the stored ones.
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn spec(&self, is_new: bool) -> Result<NodeSpec, String> {
        let name = self.name.trim().to_string();
        if name.is_empty() {
            return Err(tr!("name is required"));
        }
        let auth = auth_of(
            self.auth,
            &self.private_key,
            &self.passphrase,
            &self.password,
        );
        let keep_auth = !is_new && auth.is_empty();
        let checked_auth = if keep_auth {
            Auth::Password {
                password: "kept".into(),
            }
        } else {
            auth.clone()
        };
        let machine = ssh_machine(&self.host, &self.port, &self.user, checked_auth, self.sudo)?;
        if !self.local {
            machine.validate()?;
        }
        Ok(NodeSpec {
            name,
            kind: if self.local {
                NodeKind::Local
            } else {
                NodeKind::Ssh
            },
            host: machine.host,
            port: machine.port,
            user: machine.user,
            auth: (!self.local && !keep_auth).then_some(auth),
            sudo: machine.sudo,
            public_host: opt(&self.public_host),
            dns: (is_new && self.dns)
                .then(|| crate::cloud::dns_record(&self.dns_name, &self.dns_ip, ""))
                .transpose()?,
            // Always sent: empty goes back to the detected country.
            country: Some(
                opt(&self.country)
                    .map(|c| normalize_country(&c).map_err(|e| e.to_string()))
                    .transpose()?,
            ),
            limit: Some(opt_limit(&self.limit)?),
        })
    }
}

/// One exit in the split routing editor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RoutingExitForm {
    /// `node` or `connector`.
    pub kind: String,
    pub node: String,
    pub protocol: String,
    pub connector: String,
    /// For connectors: the country, when not their other end's.
    pub country: String,
}

/// The split routing editor of a sing-box entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct RoutingForm {
    pub exits: Vec<RoutingExitForm>,
    /// `auto`, `node:<id>`, `connector:<id>` or `country:<CC>`.
    pub default: String,
    /// One service rule per line: `openai, anthropic = US, NL`.
    pub services: String,
    /// `local` or an IP address.
    pub dns_direct: String,
    pub dns_remote: String,
    pub resolve: bool,
    /// Blocked-in-region domain suffixes, comma-separated; checked before region `direct`.
    pub blocked_in_region_domain_suffix: String,
    /// Blocked-in-region domain keywords, comma-separated.
    pub blocked_in_region_domain_keyword: String,
    /// Blocked-in-region sing-geosite rule sets, comma-separated.
    pub blocked_in_region_domain_rule_sets: String,
    /// Blocked-in-region IP addresses/CIDRs, comma-separated.
    pub blocked_in_region_ip_cidr: String,
    /// Blocked-in-region sing-geoip / custom rule sets, comma-separated.
    pub blocked_in_region_ip_rule_sets: String,
    /// Foreign target tag; empty = routing default. Never `direct`, `block`, `freedom`, or the
    /// Region gateway.
    pub blocked_in_region_target: String,
    /// Sites reachable only from inside region, comma-separated; checked before region.
    pub available_only_inside: String,
    /// Separate Region gateway outbound tag (`direct` or existing); empty = `direct`.
    pub region_gateway: String,
}

impl Default for RoutingForm {
    fn default() -> Self {
        Self::from_spec(&RoutingSpec::default())
    }
}

fn list(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|x| !x.is_empty())
        .map(str::to_string)
        .collect()
}

impl RoutingForm {
    /// The form showing `spec`.
    pub fn from_spec(spec: &RoutingSpec) -> Self {
        let exits = spec
            .exits
            .iter()
            .map(|e| match e {
                RoutingExitSpec::Node { node, protocol, .. } => RoutingExitForm {
                    kind: "node".into(),
                    node: node.clone(),
                    protocol: protocol.clone(),
                    ..Default::default()
                },
                RoutingExitSpec::Connector { connector, country } => RoutingExitForm {
                    kind: "connector".into(),
                    connector: connector.clone(),
                    country: country.clone().unwrap_or_default(),
                    ..Default::default()
                },
            })
            .collect();
        let default = match &spec.default {
            RoutingDefault::Auto => "auto".to_string(),
            RoutingDefault::Node(n) => format!("node:{n}"),
            RoutingDefault::Connector(c) => format!("connector:{c}"),
            RoutingDefault::Country(c) => format!("country:{c}"),
        };
        let services = spec
            .services
            .iter()
            .map(|s| format!("{} = {}", s.geosite.join(", "), s.countries.join(", ")))
            .collect::<Vec<_>>()
            .join("\n");
        Self {
            exits,
            default,
            services,
            dns_direct: spec.dns.direct.clone(),
            dns_remote: spec.dns.remote.clone(),
            resolve: spec.dns.resolve,
            blocked_in_region_domain_suffix: spec.blocked_in_region.domain_suffix.join(", "),
            blocked_in_region_domain_keyword: spec.blocked_in_region.domain_keyword.join(", "),
            blocked_in_region_domain_rule_sets: spec.blocked_in_region.domain_rule_sets.join(", "),
            blocked_in_region_ip_cidr: spec.blocked_in_region.ip_cidr.join(", "),
            blocked_in_region_ip_rule_sets: spec.blocked_in_region.ip_rule_sets.join(", "),
            blocked_in_region_target: spec.blocked_in_region.target.clone().unwrap_or_default(),
            available_only_inside: spec.available_only_inside.join(", "),
            region_gateway: spec.region_gateway.clone().unwrap_or_default(),
        }
    }

    /// The spec this form asks for. The server checks the rest (which nodes exist, the rule
    /// sets), so this only catches what is wrong on its face.
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn spec(&self) -> Result<RoutingSpec, String> {
        let exits = self
            .exits
            .iter()
            .map(|e| match e.kind.as_str() {
                "connector" if !e.connector.is_empty() => Ok(RoutingExitSpec::Connector {
                    connector: e.connector.clone(),
                    country: opt(&e.country)
                        .map(|c| normalize_country(&c).map_err(|e| e.to_string()))
                        .transpose()?,
                }),
                "node" if !e.node.is_empty() && !e.protocol.is_empty() => {
                    Ok(RoutingExitSpec::Node {
                        node: e.node.clone(),
                        protocol: e.protocol.clone(),
                        inbound: None,
                    })
                }
                _ => Err(tr!(
                    "choose a node and protocol (or a connector) for every exit"
                )),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let default = match self.default.trim().split_once(':') {
            None if matches!(self.default.trim(), "" | "auto") => RoutingDefault::Auto,
            Some(("node", id)) => RoutingDefault::Node(id.to_string()),
            Some(("connector", id)) => RoutingDefault::Connector(id.to_string()),
            Some(("country", code)) => {
                RoutingDefault::Country(normalize_country(code).map_err(|e| e.to_string())?)
            }
            _ => return Err(tr!("unknown default exit {:?}", self.default)),
        };
        let mut services = Vec::new();
        for line in self
            .services
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            let (lists, countries) = line
                .split_once('=')
                .ok_or_else(|| tr!("service rule {line:?}: expected geosite lists = countries"))?;
            let countries = list(countries)
                .iter()
                .map(|c| normalize_country(c).map_err(|e| tr!("service rule {line:?}: {e}")))
                .collect::<Result<Vec<_>, _>>()?;
            let geosite = list(lists);
            if geosite.is_empty() || countries.is_empty() {
                return Err(tr!(
                    "service rule {line:?}: expected geosite lists = countries"
                ));
            }
            services.push(ServiceRule { geosite, countries });
        }
        let defaults = DnsSettings::default();
        Ok(RoutingSpec {
            exits,
            default,
            services,
            dns: DnsSettings {
                direct: opt(&self.dns_direct).unwrap_or(defaults.direct),
                remote: opt(&self.dns_remote).unwrap_or(defaults.remote),
                resolve: self.resolve,
            },
            blocked_in_region: BlockedInRegion {
                domain_suffix: list(&self.blocked_in_region_domain_suffix),
                domain_keyword: list(&self.blocked_in_region_domain_keyword),
                domain_rule_sets: list(&self.blocked_in_region_domain_rule_sets),
                ip_cidr: list(&self.blocked_in_region_ip_cidr),
                ip_rule_sets: list(&self.blocked_in_region_ip_rule_sets),
                target: opt(&self.blocked_in_region_target),
            },
            available_only_inside: list(&self.available_only_inside),
            region_gateway: opt(&self.region_gateway),
        })
    }
}

/// The editor of a local connector: how this account's devices connect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LocalConnectorForm {
    pub name: String,
    /// `simple` or `split`.
    pub mode: String,
    /// Simple: the protocol user everything goes through.
    pub user: String,
    /// Split: the protocol users that are its exits.
    pub exits: Vec<String>,
    /// Split: `auto`, `user:<id>` or `country:<CC>`.
    pub default: String,
    /// Split: the rules, as the split routing editor of a node has them (its exits, default,
    /// blocked-in-region target and Region gateway are not used).
    pub routing: RoutingForm,
}

impl Default for LocalConnectorForm {
    fn default() -> Self {
        Self {
            name: String::new(),
            mode: "simple".into(),
            user: String::new(),
            exits: Vec::new(),
            default: "auto".into(),
            routing: RoutingForm::default(),
        }
    }
}

impl LocalConnectorForm {
    /// The form showing `mode` named `name`.
    pub fn from_spec(name: &str, mode: &LocalConnectorMode) -> Self {
        let mut form = Self {
            name: name.to_string(),
            ..Self::default()
        };
        match mode {
            LocalConnectorMode::Simple { user } => user.clone_into(&mut form.user),
            LocalConnectorMode::Split(s) => {
                form.mode = "split".into();
                form.exits.clone_from(&s.exits);
                form.default = match &s.default {
                    LocalSplitDefault::Auto => "auto".into(),
                    LocalSplitDefault::User(id) => format!("user:{id}"),
                    LocalSplitDefault::Country(c) => format!("country:{c}"),
                };
                form.routing = RoutingForm::from_spec(&RoutingSpec {
                    services: s.services.clone(),
                    dns: s.dns.clone(),
                    blocked_in_region: s.blocked_in_region.clone(),
                    available_only_inside: s.available_only_inside.clone(),
                    ..RoutingSpec::default()
                });
            }
        }
        form
    }

    /// The spec this form asks for; the server checks that the users are the account's.
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn spec(&self) -> Result<LocalConnectorSpec, String> {
        let name = self.name.trim();
        if name.is_empty() {
            return Err(tr!("give the connection a name"));
        }
        let mode = match self.mode.as_str() {
            "simple" => LocalConnectorMode::Simple {
                user: opt(&self.user)
                    .ok_or_else(|| tr!("choose the subscription to connect through"))?,
            },
            "split" => {
                if self.exits.is_empty() {
                    return Err(tr!("choose at least one exit"));
                }
                let default = match self.default.trim().split_once(':') {
                    None if matches!(self.default.trim(), "" | "auto") => LocalSplitDefault::Auto,
                    Some(("user", id)) => LocalSplitDefault::User(id.to_string()),
                    Some(("country", code)) => LocalSplitDefault::Country(
                        normalize_country(code).map_err(|e| e.to_string())?,
                    ),
                    _ => return Err(tr!("unknown default exit {:?}", self.default)),
                };
                let rules = RoutingForm {
                    exits: Vec::new(),
                    default: "auto".into(),
                    blocked_in_region_target: String::new(),
                    region_gateway: String::new(),
                    ..self.routing.clone()
                }
                .spec()?;
                LocalConnectorMode::Split(LocalSplitSpec {
                    exits: self.exits.clone(),
                    default,
                    services: rules.services,
                    dns: rules.dns,
                    blocked_in_region: rules.blocked_in_region,
                    available_only_inside: rules.available_only_inside,
                })
            }
            other => return Err(tr!("unknown connection mode {other:?}")),
        };
        Ok(LocalConnectorSpec {
            name: name.to_string(),
            mode,
        })
    }
}

/// Install a backend on a node.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct InstallForm {
    pub backend: Backend,
    /// The server config, JSON in the backend's own format.
    pub settings: String,
    /// Named xray instance (`xray@NAME`).
    pub instance: String,
    pub config_path: String,
    /// Upstream DNS servers, comma-separated, written into the config; empty keeps the
    /// config's own (see [`vpn_api::dns`]).
    pub dns: String,
}

impl InstallForm {
    /// The install spec and the protocol's label (`xray@relay`).
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn spec(&self) -> Result<(InstallSpec, String), String> {
        let protocol = self.backend.protocol();
        let mut install = InstallRequest::from_json(protocol, self.settings.as_bytes())
            .map_err(|e| tr!("server config: {e}"))?;
        if let Some(dns) = opt_list(&self.dns) {
            install.set_dns(&dns).map_err(|e| tr!("DNS servers: {e}"))?;
        }
        let instance = match self.backend {
            Backend::Xray => opt(&self.instance),
            Backend::SingBox | Backend::AmneziaWg | Backend::NaiveProxy => None,
        };
        if let Some(instance) = &instance {
            vpn_api::validate_xray_instance(instance).map_err(|e| e.to_string())?;
        }
        let label = NodeProtocol {
            id: String::new(),
            protocol,
            instance: instance.clone(),
            config_path: None,
        }
        .label();
        let spec = InstallSpec {
            instance,
            config_path: opt(&self.config_path),
            install,
        };
        Ok((spec, label))
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct EndForm {
    pub node: String,
    pub protocol: String,
}

/// Chain protocol A to protocol B: traffic leaving A goes on to B.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectorForm {
    pub kind: ConnectorType,
    pub settings: String,
    pub a: EndForm,
    pub b: EndForm,
}

impl ConnectorForm {
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn spec(&self) -> Result<ConnectorSpec, String> {
        let settings: serde_json::Value =
            serde_json::from_str(&self.settings).map_err(|e| tr!("connector settings: {e}"))?;
        ConnectorSettings::from_json(self.kind, self.settings.as_bytes())
            .map_err(|e| e.to_string())?;
        // WARP is an outbound of A only: B is not used.
        let b = if self.kind == ConnectorType::Warp {
            &self.a
        } else {
            &self.b
        };
        for (end, name) in [(&self.a, "A"), (b, "B")] {
            if end.node.is_empty() {
                return Err(tr!("choose node {name}"));
            }
            if end.protocol.is_empty() {
                return Err(tr!("node {name}: install a backend on it first"));
            }
        }
        Ok(ConnectorSpec {
            kind: self.kind,
            settings,
            a: ConnectorEndSpec {
                node: self.a.node.clone(),
                protocol: self.a.protocol.clone(),
            },
            b: ConnectorEndSpec {
                node: b.node.clone(),
                protocol: b.protocol.clone(),
            },
        })
    }
}

/// An account's subscription on `protocol` of `node`. Empty fields use the backend's
/// defaults; the user name is the account's.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AddUserForm {
    pub node: String,
    pub protocol: String,
    /// The account it is for; `None` is the logged-in one.
    pub account: Option<String>,
    pub inbound: String,
    pub flow: FlowChoice,
    pub address: String,
    pub port: String,
    pub sni: String,
    pub fingerprint: String,
    pub short_id: String,
    pub level: String,
    pub remark: String,
    /// AmneziaWG: what the client routes through the tunnel, comma-separated.
    pub allowed_ips: String,
    /// AmneziaWG: the client's DNS servers, comma-separated.
    pub dns: String,
}

impl AddUserForm {
    /// The request for a protocol of `protocol`'s backend, for the account called `user`.
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn request(&self, protocol: Protocol, user: &str) -> Result<AddUserRequest, String> {
        let user = user.trim().to_string();
        if let Some(fingerprint) = opt_fingerprint(&self.fingerprint) {
            vpn_api::validate_fingerprint(&fingerprint).map_err(|e| e.to_string())?;
        }
        let port = opt_port(&self.port, &tr!("port"))?;
        let flow = match self.flow {
            FlowChoice::Auto => None,
            FlowChoice::None => Some(Flow::None),
            FlowChoice::Vision => Some(Flow::Vision),
        };
        Ok(match protocol {
            Protocol::NaiveProxy => AddUserRequest::NaiveProxy {
                user,
                options: vpn_api::naiveproxy::NaiveProxyClientOptions {
                    address: opt(&self.address),
                    port,
                    remark: opt(&self.remark),
                    quic: false,
                },
            },
            Protocol::AmneziaWg => AddUserRequest::AmneziaWg {
                user,
                options: AmneziaWgClientOptions {
                    address: opt(&self.address),
                    port,
                    allowed_ips: opt_list(&self.allowed_ips),
                    dns: opt_list(&self.dns),
                },
            },
            Protocol::SingBox => AddUserRequest::SingBox {
                user,
                options: SingBoxClientOptions {
                    inbound_tag: opt(&self.inbound),
                    flow,
                    address: opt(&self.address),
                    port,
                    server_name: opt(&self.sni),
                    fingerprint: opt_fingerprint(&self.fingerprint),
                    short_id: opt(&self.short_id),
                    remark: opt(&self.remark),
                    xhttp_tuning: None,
                },
            },
            Protocol::Xray => AddUserRequest::Xray {
                user,
                options: XrayClientOptions {
                    inbound_tag: opt(&self.inbound),
                    flow,
                    address: opt(&self.address),
                    port,
                    server_name: opt(&self.sni),
                    fingerprint: opt_fingerprint(&self.fingerprint),
                    short_id: opt(&self.short_id),
                    level: opt(&self.level)
                        .map(|l| l.parse::<u32>().map_err(|_| tr!("level must be a number")))
                        .transpose()?
                        .unwrap_or(0),
                    remark: opt(&self.remark),
                    xhttp_tuning: None,
                },
            },
        })
    }
}

/// A vpn-server account.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct AccountForm {
    pub name: String,
    pub admin: bool,
    /// Ids of the nodes it may use; ignored for admins.
    pub nodes: Vec<String>,
    /// Total traffic it may use across all nodes, in GB; empty is unlimited.
    pub limit: String,
}

impl AccountForm {
    // korsai-ignore[stringly-error]: its callers put the message on the form as is, as the other forms' `spec`s do; none tells failures apart
    pub fn spec(&self) -> Result<vpn_server::api::AccountSpec, String> {
        let name = self.name.trim().to_string();
        if !vpn_api::is_valid_user_name(&name) {
            return Err(tr!("names use letters, digits, '.', '_', '@' and '-'"));
        }
        Ok(vpn_server::api::AccountSpec {
            name,
            admin: self.admin,
            nodes: if self.admin {
                Vec::new()
            } else {
                self.nodes.clone()
            },
            limit: Some(opt_limit(&self.limit)?),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::templates;

    /// The `dns.servers` of an xray install.
    fn spec_dns(install: &InstallRequest) -> Option<Value> {
        match install {
            InstallRequest::Xray { config } => config.config().pointer("/dns/servers").cloned(),
            _ => panic!("expected xray install"),
        }
    }

    #[test]
    fn add_user_form_maps_to_request() {
        let form = AddUserForm {
            inbound: "main".into(),
            flow: FlowChoice::Vision,
            port: "8443".into(),
            level: "3".into(),
            ..Default::default()
        };
        let AddUserRequest::Xray { user, options } =
            form.request(Protocol::Xray, " alice ").unwrap()
        else {
            panic!("expected xray")
        };
        assert_eq!(user, "alice");
        assert_eq!(options.inbound_tag.as_deref(), Some("main"));
        assert_eq!(options.flow, Some(Flow::Vision));
        assert_eq!(options.port, Some(8443));
        assert_eq!(options.level, 3);
        assert_eq!(options.address, None);

        assert!(matches!(
            form.request(Protocol::SingBox, "alice").unwrap(),
            AddUserRequest::SingBox { .. }
        ));
        let bad = AddUserForm {
            port: "99999".into(),
            ..form
        };
        assert!(bad.request(Protocol::Xray, "alice").is_err());
    }

    #[test]
    fn add_user_form_rejects_insecure_or_unknown_fingerprints_and_preserves_browser_choices() {
        let form = AddUserForm::default();
        for fingerprint in [
            "go", "Go", "GO", "go ", "Go\t", "golang", "none", "off", "disable", "disabled",
            "unsafe", "native", "tls", "tls-go", "raw", " ", "Chrome", "unknown",
        ] {
            let bad = AddUserForm {
                fingerprint: fingerprint.into(),
                ..form.clone()
            };
            let Err(err) = bad.request(Protocol::Xray, "alice") else {
                panic!("{fingerprint:?} was accepted")
            };
            assert!(
                err.contains("invalid fingerprint"),
                "{fingerprint:?}: {err}"
            );
        }
        for fingerprint in ["chrome", "firefox", "safari", "random", "randomized"] {
            let good = AddUserForm {
                fingerprint: fingerprint.into(),
                ..form.clone()
            };
            good.request(Protocol::Xray, "alice").unwrap();
        }
    }

    #[test]
    fn forms_deserialize_from_the_ui() {
        let form: AddUserForm =
            serde_json::from_str(r#"{"node":"n1","protocol":"p1","flow":"none","shortId":"ab"}"#)
                .unwrap();
        assert_eq!(
            (form.flow, form.short_id.as_str()),
            (FlowChoice::None, "ab")
        );
        let install: InstallForm =
            serde_json::from_str(r#"{"backend":"sing-box","settings":"{}"}"#).unwrap();
        assert_eq!(install.backend, Backend::SingBox);
        let install: InstallForm =
            serde_json::from_str(r#"{"backend":"amneziawg","settings":"{}","instance":"x"}"#)
                .unwrap();
        let (spec, label) = install.spec().unwrap();
        assert_eq!((spec.instance, label.as_str()), (None, "amneziawg"));
        let form: AddUserForm =
            serde_json::from_str(r#"{"allowedIps":"10.0.0.0/8, 192.168.0.0/16","dns":" "}"#)
                .unwrap();
        let AddUserRequest::AmneziaWg { options, .. } =
            form.request(Protocol::AmneziaWg, "alice").unwrap()
        else {
            panic!("expected amneziawg request");
        };
        assert_eq!(
            options.allowed_ips,
            Some(vec!["10.0.0.0/8".into(), "192.168.0.0/16".into()])
        );
        assert_eq!(options.dns, None);
        let c: ConnectorForm = serde_json::from_str(
            r#"{"kind":"vless-kcp","settings":"{}","a":{"node":"n","protocol":"p"},"b":{"node":"n","protocol":"q"}}"#,
        )
        .unwrap();
        assert_eq!(c.kind, ConnectorType::VlessKcp);
    }

    #[test]
    fn node_form() {
        let form = NodeForm {
            name: "vps".into(),
            host: "203.0.113.10".into(),
            ..Default::default()
        };
        // A new node needs credentials; an existing one keeps the stored ones.
        assert!(form.spec(true).is_err());
        let spec = form.spec(false).unwrap();
        assert_eq!(
            (spec.kind, spec.auth, spec.port, spec.user.as_str()),
            (NodeKind::Ssh, None, 22, "root")
        );
        let local = NodeForm {
            name: "here".into(),
            local: true,
            public_host: " vpn.example.com ".into(),
            ..Default::default()
        };
        let spec = local.spec(true).unwrap();
        assert_eq!(spec.kind, NodeKind::Local);
        assert_eq!(spec.public_host.as_deref(), Some("vpn.example.com"));
        assert_eq!(spec.dns, None);
        // A DNS record goes with a new node only.
        let named = NodeForm {
            dns: true,
            dns_name: "Here.Example.com".into(),
            dns_ip: "198.51.100.7".into(),
            ..local
        };
        let dns = named.spec(true).unwrap().dns.unwrap();
        assert_eq!(
            (dns.name.as_str(), dns.ip.as_deref()),
            ("here.example.com", Some("198.51.100.7"))
        );
        assert_eq!(named.spec(false).unwrap().dns, None);
        assert!(NodeForm {
            dns_name: String::new(),
            ..named
        }
        .spec(true)
        .is_err());
        assert!(NodeForm {
            host: String::new(),
            ..form.clone()
        }
        .spec(false)
        .is_err());
        assert!(NodeForm {
            port: "0".into(),
            ..form.clone()
        }
        .spec(false)
        .is_err());

        // The country: empty is the detected one, anything else must be a code.
        assert_eq!(form.spec(false).unwrap().country, Some(None));
        let nl = NodeForm {
            country: " nl ".into(),
            ..form.clone()
        };
        assert_eq!(nl.spec(false).unwrap().country, Some(Some("NL".into())));
        assert!(NodeForm {
            country: "Netherlands".into(),
            ..form
        }
        .spec(false)
        .is_err());
    }

    #[test]
    fn local_connector_form() {
        let simple = LocalConnectorForm {
            name: " Laptop ".into(),
            user: "u1".into(),
            ..LocalConnectorForm::default()
        };
        let spec = simple.spec().unwrap();
        assert_eq!(spec.name, "Laptop");
        assert_eq!(spec.mode, LocalConnectorMode::Simple { user: "u1".into() });
        assert_eq!(
            LocalConnectorForm::from_spec(&spec.name, &spec.mode).spec(),
            Ok(spec)
        );
        let no_user = LocalConnectorForm {
            user: String::new(),
            ..simple
        };
        assert!(no_user.spec().is_err());
        assert!(LocalConnectorForm::default().spec().is_err(), "no name");

        let mut split = LocalConnectorForm {
            name: "Split".into(),
            mode: "split".into(),
            exits: vec!["u1".into(), "u2".into()],
            default: "country:nl".into(),
            ..LocalConnectorForm::default()
        };
        split.routing.services = "openai = US".into();
        // What the node editor has but a device doesn't use is left out.
        split.routing.region_gateway = "connector-x-out".into();
        split.routing.blocked_in_region_target = "exit-x".into();
        split.routing.blocked_in_region_domain_suffix = "example.com".into();
        let spec = split.spec().unwrap();
        let LocalConnectorMode::Split(s) = &spec.mode else {
            panic!("{spec:?}")
        };
        assert_eq!(s.default, LocalSplitDefault::Country("NL".into()));
        assert_eq!(s.services[0].geosite, ["openai"]);
        assert_eq!(s.blocked_in_region.domain_suffix, ["example.com"]);
        assert_eq!(s.blocked_in_region.target, None);
        assert_eq!(
            LocalConnectorForm::from_spec(&spec.name, &spec.mode).spec(),
            Ok(spec)
        );
        split.exits.clear();
        assert!(split.spec().is_err());
    }

    #[test]
    fn routing_form_region_cascade_fields_roundtrip() {
        let form = RoutingForm {
            blocked_in_region_domain_suffix: ".ru, vk.com, ozon.ru".into(),
            blocked_in_region_domain_keyword: "gosuslugi, yandex".into(),
            blocked_in_region_domain_rule_sets: "geosite-category-ru".into(),
            blocked_in_region_ip_cidr: "192.0.2.0/24, 2001:db8::/32".into(),
            blocked_in_region_ip_rule_sets: "geoip-ru".into(),
            blocked_in_region_target: "exit-foreign".into(),
            available_only_inside: ".ru, vk.com, yandex.com".into(),
            region_gateway: "ru-gateway".into(),
            ..Default::default()
        };
        let spec = form.spec().unwrap();
        assert_eq!(
            spec.blocked_in_region.domain_suffix,
            [".ru", "vk.com", "ozon.ru"]
        );
        assert_eq!(
            spec.blocked_in_region.domain_keyword,
            ["gosuslugi", "yandex"]
        );
        assert_eq!(
            spec.blocked_in_region.domain_rule_sets,
            ["geosite-category-ru"]
        );
        assert_eq!(
            spec.blocked_in_region.ip_cidr,
            ["192.0.2.0/24", "2001:db8::/32"]
        );
        assert_eq!(spec.blocked_in_region.ip_rule_sets, ["geoip-ru"]);
        assert_eq!(
            spec.blocked_in_region.target.as_deref(),
            Some("exit-foreign")
        );
        assert_eq!(spec.available_only_inside, [".ru", "vk.com", "yandex.com"]);
        assert_eq!(spec.region_gateway.as_deref(), Some("ru-gateway"));
    }

    #[test]
    fn routing_form() {
        let form = RoutingForm {
            exits: vec![
                RoutingExitForm {
                    kind: "node".into(),
                    node: "n2".into(),
                    protocol: "p1".into(),
                    ..Default::default()
                },
                RoutingExitForm {
                    kind: "connector".into(),
                    connector: "c1".into(),
                    country: "us".into(),
                    ..Default::default()
                },
            ],
            default: "country:de".into(),
            services: "openai, anthropic = US, NL\n\n netflix=us ".into(),
            ..Default::default()
        };
        let spec = form.spec().unwrap();
        assert_eq!(spec.default, RoutingDefault::Country("DE".into()));
        assert_eq!(
            spec.exits[1],
            RoutingExitSpec::Connector {
                connector: "c1".into(),
                country: Some("US".into())
            }
        );
        assert_eq!(spec.services.len(), 2);
        assert_eq!(spec.services[0].geosite, ["openai", "anthropic"]);
        assert_eq!(spec.services[1].countries, ["US"]);
        assert_eq!(spec.dns, DnsSettings::default());
        // What the editor shows for a spec gives that spec back.
        assert_eq!(RoutingForm::from_spec(&spec).spec().unwrap(), spec);
        assert_eq!(RoutingForm::default().default, "auto");

        for bad in [
            RoutingForm {
                default: "somewhere".into(),
                ..Default::default()
            },
            RoutingForm {
                services: "openai".into(),
                ..Default::default()
            },
            RoutingForm {
                services: "openai = USA".into(),
                ..Default::default()
            },
            RoutingForm {
                exits: vec![RoutingExitForm {
                    kind: "node".into(),
                    ..Default::default()
                }],
                ..Default::default()
            },
        ] {
            assert!(bad.spec().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn deploy_form() {
        let form = DeployForm {
            host: "203.0.113.10".into(),
            password: "pw".into(),
            auth: AuthKind::Password,
            version: "v0.1.0".into(),
            ..Default::default()
        };
        let plan = form.plan().unwrap();
        assert_eq!(plan.user, "root");
        assert_eq!(plan.endpoint, "203.0.113.10:22");
        assert_eq!(plan.port, vpn_server::api::DEFAULT_PORT);
        assert!(DeployForm {
            version: String::new(),
            ..form.clone()
        }
        .plan()
        .is_err());
        assert!(DeployForm {
            ssh_port: "x".into(),
            ..form.clone()
        }
        .plan()
        .is_err());
        let custom = DeployForm {
            source: BinarySource::Url,
            version: String::new(),
            binary_url: " https://example.com/vpn-server-{arch} ".into(),
            ..form
        };
        let (_, options) = custom.parse().unwrap();
        assert_eq!(
            options.source,
            ServerSource::Url {
                url: "https://example.com/vpn-server-{arch}".into(),
                sha256: None
            }
        );
        assert!(DeployForm {
            binary_url: String::new(),
            ..custom.clone()
        }
        .plan()
        .is_err());
        assert!(DeployForm {
            sha256: "nope".into(),
            ..custom
        }
        .plan()
        .is_err());
    }

    #[test]
    fn migrate_form() {
        let target = DeployForm {
            host: "198.51.100.7".into(),
            password: "pw".into(),
            auth: AuthKind::Password,
            version: "v0.1.0".into(),
            add_node: true,
            ..Default::default()
        };
        let form = MigrateForm {
            target,
            old: OldMachineForm::default(),
            replace: false,
            remove_old: true,
        };
        // Without a local node the old machine doesn't matter.
        let plan = form.parse(false).unwrap();
        assert_eq!((plan.local_node.clone(), plan.add_node), (None, true));
        assert!(plan.remove_old && !plan.remove_old_protocols());
        // With one, it needs a login unless it is forgotten.
        assert!(form.parse(true).is_err());
        let forget = MigrateForm {
            old: OldMachineForm {
                mode: OldMachineMode::Forget,
                ..Default::default()
            },
            ..form.clone()
        };
        let plan = forget.parse(true).unwrap();
        assert_eq!(plan.local_node, Some(OldLocalNode::Forget));
        // A forgotten machine's protocols go with the old server; kept ones serve the new.
        assert!(plan.remove_old_protocols());
        let keep = MigrateForm {
            remove_old: false,
            ..forget
        };
        assert!(!keep.parse(true).unwrap().remove_old_protocols());
        let old = OldMachineForm {
            host: " 203.0.113.10 ".into(),
            ssh_port: "2222".into(),
            auth: AuthKind::Key,
            private_key: "-----BEGIN OPENSSH PRIVATE KEY-----".into(),
            sudo: true,
            ..Default::default()
        };
        let ssh = MigrateForm {
            old: old.clone(),
            ..form.clone()
        };
        let Some(OldLocalNode::Ssh {
            host,
            port,
            user,
            sudo,
            ..
        }) = ssh.parse(true).unwrap().local_node
        else {
            panic!("expected an SSH login")
        };
        assert_eq!(
            (host.as_str(), port, user.as_str(), sudo),
            ("203.0.113.10", 2222, "root", true)
        );
        let same = MigrateForm {
            old: OldMachineForm {
                host: "198.51.100.7".into(),
                ssh_port: String::new(),
                ..old
            },
            ..form
        };
        assert!(same.parse(true).is_err());
    }

    #[test]
    fn install_and_connector_forms() {
        let (_, json) = templates::XRAY[0];
        let form = InstallForm {
            backend: Backend::Xray,
            settings: json.into(),
            instance: "relay".into(),
            ..Default::default()
        };
        let (spec, label) = form.spec().unwrap();
        assert_eq!(label, "xray@relay");
        assert_eq!(spec.instance.as_deref(), Some("relay"));
        assert!(InstallForm {
            settings: "nope".into(),
            ..form.clone()
        }
        .spec()
        .is_err());

        // DNS servers go into the config; empty keeps the config's own.
        assert!(spec_dns(&spec.install).is_none());
        let with_dns = InstallForm {
            dns: " 1.1.1.1 , https://dns.google ".into(),
            ..form.clone()
        };
        let (spec, _) = with_dns.spec().unwrap();
        assert_eq!(
            spec_dns(&spec.install),
            Some(json!(["1.1.1.1", "https+local://dns.google/dns-query"]))
        );
        let err = InstallForm {
            dns: "tls://1.1.1.1".into(),
            ..form
        }
        .spec()
        .unwrap_err();
        assert!(err.starts_with("DNS servers: "), "{err}");

        let (name, json) = templates::CONNECTORS[0];
        let kind = ConnectorType::from_file_name(name).unwrap();
        let end = |p: &str| EndForm {
            node: "n1".into(),
            protocol: p.into(),
        };
        let form = ConnectorForm {
            kind,
            settings: json.into(),
            a: end("p1"),
            b: end("p2"),
        };
        assert!(form.spec().is_ok());
        assert!(ConnectorForm {
            b: end(""),
            ..form.clone()
        }
        .spec()
        .is_err());
        assert!(ConnectorForm {
            settings: "{".into(),
            ..form
        }
        .spec()
        .is_err());
    }

    #[test]
    fn account_form() {
        let spec = AccountForm {
            name: "boss".into(),
            admin: true,
            nodes: vec!["n1".into()],
            limit: "10".into(),
        }
        .spec()
        .unwrap();
        // Admins may use every node anyway.
        assert!(spec.nodes.is_empty());
        assert_eq!(spec.limit, Some(Some(10 * 1024 * 1024 * 1024)));
        let unlimited = AccountForm {
            name: "alice".into(),
            limit: "0".into(),
            ..Default::default()
        }
        .spec()
        .unwrap();
        assert_eq!(unlimited.limit, Some(None));
        assert!(AccountForm {
            name: "boss".into(),
            limit: "lots".into(),
            ..Default::default()
        }
        .spec()
        .is_err());
        assert!(AccountForm::default().spec().is_err());
    }
}
