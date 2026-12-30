//! `sing-box install-split`: split routing on an entry node through several exits, whose
//! outbounds are made from protocol users added on them (or from connectors already on the
//! entry) instead of written into the config by hand. An AmneziaWG exit becomes a
//! sing-box-extended `wireguard` endpoint with its `amnezia` options.

use std::error::Error;
use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use clap::Args;
use vpn_api::amneziawg::{interface_config_path, AmneziaWgClientOptions};
use vpn_api::routing::{
    exit_outbound, exit_tag, exit_user_name, normalize_country, reusable_outbound, DefaultExit,
    DnsSettings, ExitOutbound, RoutingExit, RoutingPlan, ServiceRule,
};
use vpn_api::singbox::{SingBoxClientOptions, SingBoxServerSettings};
use vpn_api::{
    AddUserRequest, AmneziaWgConfig, ManagerConfig, Protocol, RemoveUserRequest, SingBoxConfig,
    SshTarget, Target, VpnManager, XrayClientOptions, XrayConfig,
};

use crate::CliResult;

#[derive(Debug, Args)]
pub struct InstallSplitArgs {
    /// sing-box settings to install first, e.g. configs/sing-box/split-ru-multi.json. Without
    /// it, the routing is applied to the installed config.
    #[arg(long, value_name = "FILE")]
    settings: Option<PathBuf>,
    /// An exit: `NAME=SSH_DESTINATION[,protocol=xray|sing-box|amneziawg][,instance=NAME]
    /// [,inbound=TAG][,interface=NAME][,host=ADDRESS][,country=CC]`, or
    /// `NAME=connector:ID[,country=CC]` for a connector already on the entry. Repeat for each
    /// exit. The outbound (an AmneziaWG exit: a `wireguard` endpoint) is tagged `exit-NAME`.
    #[arg(long = "exit", value_name = "SPEC", required = true)]
    exits: Vec<ExitSpec>,
    /// Where traffic no rule picks an exit for goes: an exit NAME, `country:CC`, or `auto`
    /// (the fastest exit).
    #[arg(long, default_value = "auto", value_name = "EXIT")]
    default: DefaultArg,
    /// Route sing-geosite lists to the first country with an exit:
    /// `GEOSITE[,GEOSITE...]=CC[,CC...]`, e.g. `openai,anthropic=US,NL`. Repeatable.
    #[arg(long = "service", value_name = "RULE")]
    services: Vec<ServiceArg>,
    /// Sites blocked in region: domain suffix to a foreign exit, checked before region.
    /// Repeatable; `example.com`, `example.org`, `.example`, …
    #[arg(
        long = "blocked-in-region-domain-suffix",
        alias = "blocked-in-region-domain",
        value_name = "DOMAIN"
    )]
    blocked_in_region_domain_suffix: Vec<String>,
    /// sing-geosite rule-set tag matching blocked-in-region domains, checked before region.
    #[arg(long = "blocked-in-region-domain-rule-set", value_name = "RULE_SET")]
    blocked_in_region_domain_rule_sets: Vec<String>,
    /// Blocked-in-region domain keyword, checked before region. Repeatable.
    #[arg(long = "blocked-in-region-domain-keyword", value_name = "KEYWORD")]
    blocked_in_region_domain_keyword: Vec<String>,
    /// Blocked-in-region address or CIDR, checked before region address matching. Repeatable.
    #[arg(
        long = "blocked-in-region-ip-cidr",
        alias = "blocked-in-region-ip",
        value_name = "CIDR"
    )]
    blocked_in_region_ip_cidr: Vec<String>,
    /// Blocked-in-region address rule-set tag, checked before region address matching. Repeatable.
    #[arg(long = "blocked-in-region-ip-rule-set", value_name = "RULE_SET")]
    blocked_in_region_ip_rule_sets: Vec<String>,
    /// Foreign target tag for blocked-in-region checks; `None` = the routing default. Never
    /// `direct`, `block`, `freedom`, or `region_gateway`.
    #[arg(long = "blocked-in-region-target", value_name = "EXIT")]
    blocked_in_region_target: Option<String>,
    /// Sites reachable only from inside region, checked before region; `direct` /
    /// `region_gateway`. Repeatable; `example.com`, `example.org`, `.example`.
    #[arg(long = "available-only-inside", value_name = "DOMAIN")]
    available_only_inside: Vec<String>,
    /// Separate Region gateway outbound tag (or `direct`); region and available-only-inside
    /// go here instead of `direct`. Blocked-in-region still goes to a foreign exit.
    #[arg(long = "region-gateway", value_name = "OUTBOUND")]
    region_gateway: Option<String>,
    /// Resolver for Region domains: `local` or an IP address.
    #[arg(long, default_value = "local", value_name = "RESOLVER")]
    dns_direct: String,
    /// DNS-over-HTTPS server (an IP address) for other domains, reached through the default.
    #[arg(long, default_value = "1.1.1.1", value_name = "IP")]
    dns_remote: String,
    /// Don't resolve domains on the entry: they go to the exits as they are (like socks5h), and
    /// geoip rules only match connections to bare addresses.
    #[arg(long)]
    no_resolve: bool,
    /// What the protocol users on the exits are named after: `exit-NAME`. Defaults to the
    /// --ssh host.
    #[arg(long, value_name = "NAME")]
    entry_name: Option<String>,
    /// Run commands on the exits with `sudo -n`.
    #[arg(long = "remote-sudo")]
    remote_sudo: bool,
}

/// One `--exit`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExitSpec {
    name: String,
    country: Option<String>,
    source: ExitSource,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ExitSource {
    Server {
        destination: String,
        protocol: Protocol,
        instance: Option<String>,
        inbound: Option<String>,
        /// AmneziaWG interface (`awg0` by default).
        interface: Option<String>,
        host: Option<String>,
    },
    Connector(String),
}

impl FromStr for ExitSpec {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (name, rest) = s
            .split_once('=')
            .ok_or_else(|| format!("expected NAME=DESTINATION, got {s:?}"))?;
        let mut parts = rest.split(',');
        let target = parts.next().unwrap_or_default().trim();
        if target.is_empty() {
            return Err(format!("exit {name:?} has no destination"));
        }
        let mut country = None;
        let (mut protocol, mut instance, mut inbound, mut interface, mut host) =
            (Protocol::Xray, None, None, None, None);
        for part in parts {
            let (key, value) = part
                .split_once('=')
                .ok_or_else(|| format!("expected key=value in exit {name:?}, got {part:?}"))?;
            let value = value.trim().to_string();
            match key.trim() {
                "country" => country = Some(normalize_country(&value).map_err(|e| e.to_string())?),
                "protocol" => {
                    protocol = match value.as_str() {
                        "xray" => Protocol::Xray,
                        "sing-box" => Protocol::SingBox,
                        "amneziawg" => Protocol::AmneziaWg,
                        other => {
                            return Err(format!(
                                "exit protocol must be xray, sing-box or amneziawg, not {other:?}"
                            ))
                        }
                    }
                }
                "instance" => instance = Some(value),
                "inbound" => inbound = Some(value),
                "interface" => interface = Some(value),
                "host" => host = Some(value),
                other => return Err(format!("unknown exit option {other:?}")),
            }
        }
        let source = if let Some(id) = target.strip_prefix("connector:") {
            if instance.is_some()
                || inbound.is_some()
                || interface.is_some()
                || host.is_some()
                || protocol != Protocol::Xray
            {
                return Err(format!("connector exit {name:?} only takes country="));
            }
            ExitSource::Connector(id.to_string())
        } else {
            if instance.is_some() && protocol != Protocol::Xray {
                return Err("instance= only applies to xray".into());
            }
            if interface.is_some() && protocol != Protocol::AmneziaWg {
                return Err("interface= only applies to amneziawg".into());
            }
            if inbound.is_some() && protocol == Protocol::AmneziaWg {
                return Err("inbound= doesn't apply to amneziawg; use interface=".into());
            }
            ExitSource::Server {
                destination: target.to_string(),
                protocol,
                instance,
                inbound,
                interface,
                host,
            }
        };
        Ok(Self {
            name: name.trim().to_string(),
            country,
            source,
        })
    }
}

/// `--default`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultArg(DefaultExit);

impl FromStr for DefaultArg {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        Ok(Self(if s == "auto" {
            DefaultExit::Auto
        } else if let Some(code) = s.strip_prefix("country:") {
            DefaultExit::Country(normalize_country(code).map_err(|e| e.to_string())?)
        } else {
            DefaultExit::Exit(exit_tag(s))
        }))
    }
}

/// `--service`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceArg(ServiceRule);

impl FromStr for ServiceArg {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let (lists, countries) = s
            .split_once('=')
            .ok_or_else(|| format!("expected GEOSITE[,...]=CC[,...], got {s:?}"))?;
        let list = |v: &str| -> Vec<String> {
            v.split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .collect()
        };
        let countries = list(countries)
            .iter()
            .map(|c| normalize_country(c).map_err(|e| e.to_string()))
            .collect::<Result<_, _>>()?;
        Ok(Self(ServiceRule {
            geosite: list(lists),
            countries,
        }))
    }
}

/// A default name for the entry: its SSH host.
fn entry_name(target: &Target) -> String {
    match target {
        Target::Ssh(ssh) => ssh
            .public_host()
            .map_or_else(|| ssh.destination.clone(), str::to_string),
        Target::Local => "local".into(),
    }
}

/// Exit `tag`'s user can't be an outbound of the entry; the message is the cause's, prefixed
/// with the exit.
#[derive(Debug)]
struct ExitError {
    tag: String,
    source: vpn_api::ApiError,
}

impl fmt::Display for ExitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "exit {}: {}", self.tag, self.source)
    }
}

impl Error for ExitError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(&self.source)
    }
}

/// The routing exit for `spec`: a protocol user on the exit server (kept from the entry's
/// current outbound when that still points there), or a connector on the entry.
async fn exit(
    spec: &ExitSpec,
    existing: &[serde_json::Value],
    entry: &str,
    sudo: bool,
) -> CliResult<RoutingExit> {
    let tag = exit_tag(&spec.name);
    let (destination, protocol, instance, inbound, interface, host) = match &spec.source {
        ExitSource::Connector(id) => {
            return Ok(RoutingExit {
                tag,
                country: spec.country.clone(),
                outbound: ExitOutbound::Existing(format!("connector-{id}-out")),
            })
        }
        ExitSource::Server {
            destination,
            protocol,
            instance,
            inbound,
            interface,
            host,
        } => (destination, *protocol, instance, inbound, interface, host),
    };
    let ssh = SshTarget {
        sudo,
        ..SshTarget::new(destination.clone())
    };
    let server = host
        .clone()
        .or_else(|| ssh.public_host().map(str::to_string))
        .ok_or_else(|| {
            format!(
                "exit {:?}: {destination:?} is not an address; add host=ADDRESS",
                spec.name
            )
        })?;
    let manager = VpnManager::new(ManagerConfig {
        target: Target::Ssh(ssh),
        xray: XrayConfig {
            instance: instance.clone(),
            server_host: Some(server.clone()),
            ..Default::default()
        },
        singbox: SingBoxConfig {
            server_host: Some(server.clone()),
            ..Default::default()
        },
        amneziawg: AmneziaWgConfig {
            config_path: interface.as_deref().map_or_else(
                || AmneziaWgConfig::default().config_path,
                interface_config_path,
            ),
            server_host: Some(server.clone()),
        },
        ..Default::default()
    })?;
    let outbound = if let Some(outbound) = reusable_outbound(existing, &tag, &server) {
        eprintln!("exit {tag}: keeping the outbound to {server}");
        outbound
    } else {
        let user = exit_user_name(entry);
        let request = match protocol {
            Protocol::SingBox => AddUserRequest::SingBox {
                user: user.clone(),
                options: SingBoxClientOptions {
                    inbound_tag: inbound.clone(),
                    ..Default::default()
                },
            },
            // A full-tunnel peer, which the entry's sing-box-extended connects as natively.
            Protocol::AmneziaWg => AddUserRequest::AmneziaWg {
                user: user.clone(),
                options: AmneziaWgClientOptions::default(),
            },
            _ => AddUserRequest::Xray {
                user: user.clone(),
                options: XrayClientOptions {
                    inbound_tag: inbound.clone(),
                    ..Default::default()
                },
            },
        };
        let config = manager.add_user(&request).await?;
        match exit_outbound(&config, &tag) {
            Ok(outbound) => {
                eprintln!("exit {tag}: added user {user} on {destination}");
                outbound
            }
            // Only keep a user the entry can connect as (e.g. not one of a naive inbound).
            Err(e) => {
                let remove = RemoveUserRequest { protocol, user };
                let _ = manager.remove_user(&remove).await;
                return Err(ExitError { tag, source: e }.into());
            }
        }
    };
    let country = if let Some(code) = &spec.country {
        code.clone()
    } else {
        let code = manager.detect_country().await?;
        eprintln!("exit {tag}: {destination} is in {code}");
        code
    };
    Ok(RoutingExit {
        tag,
        country: Some(country),
        outbound: ExitOutbound::Outbound(outbound),
    })
}

/// The plan for `args`, apart from the exits.
fn plan(args: &InstallSplitArgs, exits: Vec<RoutingExit>) -> RoutingPlan {
    RoutingPlan {
        exits,
        default: args.default.0.clone(),
        services: args.services.iter().map(|s| s.0.clone()).collect(),
        dns: DnsSettings {
            direct: args.dns_direct.clone(),
            remote: args.dns_remote.clone(),
            resolve: !args.no_resolve,
        },
        blocked_in_region: vpn_api::routing::BlockedInRegion {
            domain_rule_sets: args.blocked_in_region_domain_rule_sets.clone(),
            ip_rule_sets: args.blocked_in_region_ip_rule_sets.clone(),
            domain_suffix: args.blocked_in_region_domain_suffix.clone(),
            domain_keyword: args.blocked_in_region_domain_keyword.clone(),
            ip_cidr: args.blocked_in_region_ip_cidr.clone(),
            target: args.blocked_in_region_target.clone(),
        },
        available_only_inside: args.available_only_inside.clone(),
        region_gateway: args.region_gateway.clone(),
    }
}

pub async fn install_split(config: ManagerConfig, args: &InstallSplitArgs) -> CliResult<()> {
    let settings = match &args.settings {
        Some(path) => {
            let bytes = tokio::fs::read(path)
                .await
                .map_err(|e| format!("reading {}: {e}", path.display()))?;
            Some(
                SingBoxServerSettings::from_json(&bytes)
                    .map_err(|e| format!("{}: {e}", path.display()))?,
            )
        }
        None => None,
    };
    let entry_label = args
        .entry_name
        .clone()
        .unwrap_or_else(|| entry_name(&config.target));
    let entry = VpnManager::new(config)?;
    let existing = entry.exit_outbounds().await?;
    let mut exits = Vec::new();
    for spec in &args.exits {
        exits.push(exit(spec, &existing, &entry_label, args.remote_sudo).await?);
    }
    let plan = plan(args, exits);
    // Check before touching the entry: a typo in --default must not cost a restart.
    plan.validate()?;
    let notes = if let Some(settings) = &settings {
        entry.install_routed(settings, &plan).await?
    } else {
        entry.apply_routing(&plan).await?;
        Vec::new()
    };
    for note in notes {
        eprintln!("{note}");
    }
    for e in &plan.exits {
        eprintln!(
            "{} ({})",
            e.tag,
            e.country.as_deref().unwrap_or("no country")
        );
    }
    eprintln!("sing-box split routing applied");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_specs() {
        let spec: ExitSpec = "b=root@203.0.113.20".parse().unwrap();
        assert_eq!(spec.name, "b");
        assert_eq!(spec.country, None);
        assert_eq!(
            spec.source,
            ExitSource::Server {
                destination: "root@203.0.113.20".into(),
                protocol: Protocol::Xray,
                instance: None,
                inbound: None,
                interface: None,
                host: None,
            }
        );
        let spec: ExitSpec =
            "c=vps-c,protocol=sing-box,country=nl,host=c.example.com,inbound=vless-reality"
                .parse()
                .unwrap();
        assert_eq!(spec.country.as_deref(), Some("NL"));
        let ExitSource::Server {
            protocol,
            host,
            inbound,
            ..
        } = spec.source
        else {
            panic!("expected a server");
        };
        assert_eq!(protocol, Protocol::SingBox);
        assert_eq!(host.as_deref(), Some("c.example.com"));
        assert_eq!(inbound.as_deref(), Some("vless-reality"));

        let spec: ExitSpec = "fi=root@203.0.113.30,protocol=amneziawg,interface=awg1"
            .parse()
            .unwrap();
        let ExitSource::Server {
            protocol,
            interface,
            ..
        } = spec.source
        else {
            panic!("expected a server");
        };
        assert_eq!(protocol, Protocol::AmneziaWg);
        assert_eq!(interface.as_deref(), Some("awg1"));

        let spec: ExitSpec = "relay=connector:relay,country=US".parse().unwrap();
        assert_eq!(spec.source, ExitSource::Connector("relay".into()));

        for bad in [
            "b",
            "b=",
            "b=host,country=DEU",
            "b=host,protocol=awg",
            "b=host,colour=red",
            "b=host,protocol=sing-box,instance=relay",
            "b=host,interface=awg0",
            "b=host,protocol=amneziawg,inbound=x",
            "r=connector:x,host=h",
        ] {
            assert!(bad.parse::<ExitSpec>().is_err(), "{bad}");
        }
    }

    #[test]
    fn default_and_service_args() {
        assert_eq!("auto".parse::<DefaultArg>().unwrap().0, DefaultExit::Auto);
        assert_eq!(
            "country:de".parse::<DefaultArg>().unwrap().0,
            DefaultExit::Country("DE".into())
        );
        assert_eq!(
            "b".parse::<DefaultArg>().unwrap().0,
            DefaultExit::Exit("exit-b".into())
        );
        assert_eq!(
            "openai, anthropic=us,NL".parse::<ServiceArg>().unwrap().0,
            ServiceRule {
                geosite: vec!["openai".into(), "anthropic".into()],
                countries: vec!["US".into(), "NL".into()],
            }
        );
        assert!("openai".parse::<ServiceArg>().is_err());
        assert!("openai=USA".parse::<ServiceArg>().is_err());
    }

    #[test]
    fn command_line() {
        use clap::Parser;
        let cli = crate::Cli::try_parse_from([
            "matswuuu-vpn",
            "--ssh",
            "root@203.0.113.10",
            "sing-box",
            "install-split",
            "--settings",
            "split-ru-multi.json",
            "--exit",
            "b=root@203.0.113.20",
            "--exit",
            "c=root@203.0.113.30,country=NL",
            "--default",
            "country:NL",
            "--service",
            "openai=US,NL",
            "--no-resolve",
        ])
        .unwrap();
        let crate::Backend::SingBox(args) = cli.backend else {
            panic!("expected sing-box");
        };
        let Err(crate::Special::InstallSplit(args)) = args.command.action() else {
            panic!("expected install-split");
        };
        assert_eq!(args.exits.len(), 2);
        let plan = plan(&args, Vec::new());
        assert_eq!(plan.default, DefaultExit::Country("NL".into()));
        assert!(!plan.dns.resolve);
        assert_eq!(plan.dns.direct, "local");
        assert_eq!(plan.services[0].geosite, ["openai"]);

        // At least one exit.
        assert!(crate::Cli::try_parse_from(["matswuuu-vpn", "sing-box", "install-split"]).is_err());
    }

    #[test]
    fn entry_names() {
        assert_eq!(entry_name(&Target::Local), "local");
        assert_eq!(
            entry_name(&Target::Ssh(SshTarget::new("root@203.0.113.10"))),
            "203.0.113.10"
        );
        assert_eq!(entry_name(&Target::Ssh(SshTarget::new("myvps"))), "myvps");
    }
}
