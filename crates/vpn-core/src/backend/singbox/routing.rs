//! Split routing through several exits: on an entry node (usually in Russia) Russian
//! destinations go out directly and everything else to one of several exit outbounds, chosen
//! by the destination's country.
//!
//! [`apply`] merges a [`RoutingPlan`] into a sing-box config. It owns, and on every run first
//! removes, only what it generates, so running it again with the same plan changes nothing and
//! running it with another plan leaves no trace of the old one:
//!
//! - outbounds tagged `exit-*`: one per exit, `exit-country-<cc>` urltest groups for countries
//!   with several exits and the `exit-auto` urltest over all exits. A connector used as an exit
//!   gets a one-member selector `exit-<name>` in front of its `connector-<id>-out`, so that
//!   every generated reference starts with `exit-` and can be found again (sing-box rejects
//!   unknown fields, so nothing can carry a marker);
//! - route rules whose `outbound` is an `exit-*` tag, the `resolve` rule using
//!   [`DNS_REMOTE`] and the Russian geoip rule right after it;
//! - `route.final` when it is an `exit-*` tag, and `route.default_domain_resolver` when it is
//!   [`DNS_DIRECT`];
//! - DNS servers tagged [`DNS_DIRECT`] / [`DNS_REMOTE`], DNS rules using them and `dns.final`
//!   when it is one of them;
//! - `geoip-*` / `geosite-*` rule sets no rule refers to any more.
//!
//! Everything else stays: inbounds, the user's own outbounds and rules (they come first, so the
//! Russian `direct` rules of the settings file keep matching before any exit), and connector
//! entries (`connector-<id>-in/-out` and their loop rules).
//!
//! The generated rules, after the settings file's own, are in this order:
//!
//! 1. `resolve` (unless [`DnsSettings::resolve`] is off): a domain destination is resolved
//!    through [`DNS_REMOTE`], so the IP rules below see the address the exit would reach;
//! 2. `geoip-ru` → `direct`: Russian addresses behind non-Russian domains;
//! 3. service rules: `geosite-<name>` → the first listed country that has an exit;
//! 4. country rules: the country's TLD and `geoip-<cc>` → that country's exit (or group);
//! 5. `route.final`: the default exit.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use vpn_i18n::tr;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::backend::country;
use crate::backend::is_name;
use crate::backend::json::{array_mut, has_str, object_mut};
use crate::error::{config_err, BackendError};

/// Prefix of every outbound tag [`apply`] generates.
pub const EXIT_PREFIX: &str = "exit-";
/// The urltest over all exits.
pub const AUTO_TAG: &str = "exit-auto";
/// Prefix of the per-country urltest groups, followed by the lower-case country code.
pub const COUNTRY_PREFIX: &str = "exit-country-";
/// DNS server for Russian domains: the entry's own resolver, or the one configured.
pub const DNS_DIRECT: &str = "dns-direct";
/// DNS server for everything else, reached through the default exit.
pub const DNS_REMOTE: &str = "dns-remote";
/// Outbound that sends traffic out of the entry itself.
const DIRECT: &str = "direct";

/// Russian TLDs that go out directly, as in `configs/sing-box/split-ru.json`: `.ru`, `.su`,
/// `.рф`, `.рус`, `.москва`, `.дети`, `.moscow`, `.tatar`.
pub const RU_DOMAIN_SUFFIXES: &[&str] = &[
    "ru",
    "su",
    "xn--p1ai",
    "xn--p1acf",
    "xn--80adxhks",
    "xn--d1acj3b",
    "moscow",
    "tatar",
];
pub(crate) const RU_GEOSITE: &str = "geosite-category-ru";
pub(crate) const RU_GEOIP: &str = "geoip-ru";

/// Country-code TLDs that are mostly used as generic ones (`.io`, `.ai`, `.tv`, ...): sites
/// under them are not in that country, so they get no country rule.
const GENERIC_CCTLDS: &[&str] = &[
    "ac", "ag", "ai", "am", "bz", "cc", "co", "fm", "gg", "gl", "gs", "im", "io", "la", "ly", "me",
    "ms", "mu", "nu", "sc", "sh", "so", "tk", "tm", "to", "tv", "vc", "vg", "ws",
];

/// What [`apply`] generates. An empty `exits` list removes everything generated earlier.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingPlan {
    #[serde(default)]
    pub exits: Vec<RoutingExit>,
    #[serde(default)]
    pub default: DefaultExit,
    /// Services that block Russia or need a region, e.g. `geosite-openai` → US. The first rule
    /// a destination matches wins; a rule none of whose countries has an exit is left out.
    #[serde(default)]
    pub services: Vec<ServiceRule>,
    #[serde(default)]
    pub dns: DnsSettings,
}

/// One exit: where traffic for its country (and, as the default, the rest) leaves the entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoutingExit {
    /// Outbound tag, `exit-<name>`; it stays the same as long as the exit does.
    pub tag: String,
    /// ISO 3166-1 alpha-2. An exit without one only serves as the default (or in `exit-auto`).
    #[serde(default)]
    pub country: Option<String>,
    pub outbound: ExitOutbound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExitOutbound {
    /// A complete sing-box outbound, e.g. built from a protocol user of the exit node; its
    /// `tag` is replaced with the exit's.
    Outbound(Value),
    /// An outbound the config already has, e.g. a connector's `connector-<id>-out`. It is
    /// reached through a one-member selector tagged with the exit's tag.
    Existing(String),
}

/// Where traffic no rule picks an exit for goes: `route.final`, and the DNS server
/// [`DNS_REMOTE`] goes the same way.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultExit {
    /// The fastest of all exits (a urltest; the exit itself when there is only one).
    #[default]
    Auto,
    /// The exit with this tag.
    Exit(String),
    /// The exit, or the fastest of the exits, in this country.
    Country(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceRule {
    /// sing-geosite lists without the `geosite-` prefix, e.g. `openai`, `netflix`. A name
    /// that is not in sing-geosite makes sing-box fail to start, as its rule set can't be
    /// downloaded.
    pub geosite: Vec<String>,
    /// Countries in order of preference; the first that has an exit gets the traffic.
    pub countries: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsSettings {
    /// Resolver for Russian domains: `local` (the entry's own resolver) or an IP address
    /// asked over UDP.
    #[serde(default = "default_dns_direct")]
    pub direct: String,
    /// DNS-over-HTTPS server for all other domains, reached through the default exit. An IP
    /// address, so resolving it needs no DNS.
    #[serde(default = "default_dns_remote")]
    pub remote: String,
    /// Resolve domains on the entry (through the exit) before the IP rules, so `geoip-ru` and
    /// `geoip-<cc>` match sites by where they are, not only connections to bare addresses.
    /// Off, domains go to the exit as they are and are resolved there (like socks5h), and only
    /// TLD and geosite rules apply to them.
    #[serde(default = "crate::backend::default_true")]
    pub resolve: bool,
}

fn default_dns_direct() -> String {
    "local".into()
}

fn default_dns_remote() -> String {
    "1.1.1.1".into()
}

impl Default for DnsSettings {
    fn default() -> Self {
        Self {
            direct: default_dns_direct(),
            remote: default_dns_remote(),
            resolve: true,
        }
    }
}

/// `exit-<name>`, the tag of the exit called `name`.
pub fn exit_tag(name: &str) -> String {
    format!("{EXIT_PREFIX}{name}")
}

/// Whether `tag` is one [`apply`] generates, so a `route.final` naming it was set by split
/// routing (see the sing-box connector, which then adds its outbound without making it the
/// default).
pub fn is_generated_tag(tag: &str) -> bool {
    tag.starts_with(EXIT_PREFIX)
}

fn country_tag(code: &str) -> String {
    format!("{COUNTRY_PREFIX}{}", code.to_ascii_lowercase())
}

fn geoip_tag(code: &str) -> String {
    format!("geoip-{}", code.to_ascii_lowercase())
}

/// The TLD sites in country `code` use, unless it is mostly used generically.
fn country_tld(code: &str) -> Option<String> {
    let tld = match code.to_ascii_lowercase().as_str() {
        // The UK's TLD is .uk; .gb was never used.
        "gb" => "uk".to_string(),
        other => other.to_string(),
    };
    (!GENERIC_CCTLDS.contains(&tld.as_str())).then_some(tld)
}

/// A remote binary rule set from SagerNet's sing-geoip / sing-geosite, downloaded directly by
/// the entry (`download_detour: direct`): GitHub is reachable from Russia, and an exit that is
/// down must not keep sing-box from starting.
pub(crate) fn remote_rule_set(tag: &str) -> Value {
    let repo = if tag.starts_with("geoip-") {
        "sing-geoip"
    } else {
        "sing-geosite"
    };
    json!({
        "type": "remote",
        "tag": tag,
        "format": "binary",
        "url": format!("https://raw.githubusercontent.com/SagerNet/{repo}/rule-set/{tag}.srs"),
        "download_detour": DIRECT,
    })
}

fn resolve_rule() -> Value {
    json!({ "action": "resolve", "server": DNS_REMOTE })
}

fn ru_ip_rule() -> Value {
    json!({ "rule_set": [RU_GEOIP], "outbound": DIRECT })
}

fn is_geo_rule_set(tag: &str) -> bool {
    tag.starts_with("geoip-") || tag.starts_with("geosite-")
}

impl RoutingPlan {
    /// Checks that need no config: tags, countries, the default and DNS settings.
    pub fn validate(&self) -> Result<(), BackendError> {
        let mut tags = BTreeSet::new();
        for exit in &self.exits {
            let name = exit.tag.strip_prefix(EXIT_PREFIX).unwrap_or_default();
            let reserved = name == "auto" || name.starts_with("country-");
            if !is_name(name, 64, &['.', '_', '-']) || reserved {
                return Err(config_err(tr!(
                    "invalid exit tag {:?}: expected exit-<name>, with letters, digits, '.', \
                     '_' and '-' (not exit-auto or exit-country-*)",
                    exit.tag
                )));
            }
            if !tags.insert(exit.tag.as_str()) {
                return Err(config_err(tr!("duplicate exit {:?}", exit.tag)));
            }
            if let Some(code) = &exit.country {
                country::normalize(code)?;
            }
            match &exit.outbound {
                ExitOutbound::Outbound(o) => {
                    if o.get("type").and_then(Value::as_str).is_none() {
                        return Err(config_err(tr!(
                            "outbound of exit {:?} needs a type",
                            exit.tag
                        )));
                    }
                }
                ExitOutbound::Existing(tag) => {
                    if is_generated_tag(tag) || tag.is_empty() {
                        return Err(config_err(tr!(
                            "exit {:?} can't go through {tag:?}",
                            exit.tag
                        )));
                    }
                }
            }
        }
        match &self.default {
            DefaultExit::Auto => {}
            DefaultExit::Exit(tag) if tags.contains(tag.as_str()) => {}
            DefaultExit::Exit(tag) => {
                return Err(config_err(tr!("default exit {tag:?} is not an exit")))
            }
            DefaultExit::Country(code) => {
                let code = country::normalize(code)?;
                if !self.countries().contains_key(&code) {
                    return Err(config_err(tr!("no exit is in {code}, the default")));
                }
            }
        }
        for service in &self.services {
            if service.geosite.is_empty() {
                return Err(config_err(tr!("a service rule needs geosite lists")));
            }
            for name in &service.geosite {
                if !is_name(name, 64, &['.', '_', '-', '!', '@']) {
                    return Err(config_err(tr!("invalid geosite name {name:?}")));
                }
            }
            for code in &service.countries {
                country::normalize(code)?;
            }
        }
        if self.dns.direct != "local" && self.dns.direct.parse::<IpAddr>().is_err() {
            return Err(config_err(tr!(
                "dns.direct must be \"local\" or an IP address, not {:?}",
                self.dns.direct
            )));
        }
        if self.dns.remote.parse::<IpAddr>().is_err() {
            return Err(config_err(tr!(
                "dns.remote must be an IP address, not {:?}",
                self.dns.remote
            )));
        }
        Ok(())
    }

    /// Exit tags by upper-case country, in the order the exits are listed.
    fn countries(&self) -> BTreeMap<String, Vec<&str>> {
        let mut by_country: BTreeMap<String, Vec<&str>> = BTreeMap::new();
        for exit in &self.exits {
            if let Some(code) = exit
                .country
                .as_deref()
                .and_then(|c| country::normalize(c).ok())
            {
                by_country.entry(code).or_default().push(&exit.tag);
            }
        }
        by_country
    }
}

/// The outbounds the plan routes to and the groups it needs.
struct Targets {
    /// Upper-case country → the tag traffic for it goes to.
    countries: BTreeMap<String, String>,
    /// `route.final`.
    default: String,
    /// urltest groups to add: tag → members.
    groups: Vec<(String, Vec<String>)>,
}

fn targets(plan: &RoutingPlan) -> Targets {
    let mut groups = Vec::new();
    let mut group = |tag: String, members: Vec<String>| -> String {
        if members.len() == 1 {
            return members.into_iter().next().unwrap_or_default();
        }
        groups.push((tag.clone(), members));
        tag
    };
    let countries: BTreeMap<String, String> = plan
        .countries()
        .into_iter()
        .map(|(code, tags)| {
            let tags = tags.into_iter().map(str::to_string).collect();
            let target = group(country_tag(&code), tags);
            (code, target)
        })
        .collect();
    let default = match &plan.default {
        DefaultExit::Auto => group(
            AUTO_TAG.to_string(),
            plan.exits.iter().map(|e| e.tag.clone()).collect(),
        ),
        DefaultExit::Exit(tag) => tag.clone(),
        DefaultExit::Country(code) => country::normalize(code)
            .ok()
            .and_then(|c| countries.get(&c).cloned())
            .unwrap_or_default(),
    };
    Targets {
        countries,
        default,
        groups,
    }
}

/// The `route.final` [`apply`] sets for `plan` (empty for a plan without exits).
pub fn final_tag(plan: &RoutingPlan) -> String {
    if plan.exits.is_empty() {
        return String::new();
    }
    targets(plan).default
}

/// Merge `plan` into the sing-box `config` (see the module docs for what it owns).
/// On error `config` is left as it was.
pub fn apply(config: &mut Value, plan: &RoutingPlan) -> Result<(), BackendError> {
    plan.validate()?;
    let mut work = config.clone();
    let root = work
        .as_object_mut()
        .ok_or_else(|| config_err(tr!("sing-box config must be a JSON object")))?;
    merge(root, plan)?;
    *config = work;
    Ok(())
}

fn merge(root: &mut Map<String, Value>, plan: &RoutingPlan) -> Result<(), BackendError> {
    strip(root)?;
    if plan.exits.is_empty() {
        prune_rule_sets(root)?;
        return Ok(());
    }
    let targets = targets(plan);

    // Outbounds: the exits, then their groups, after the config's own.
    let outbounds = array_mut(root, "outbounds")?;
    if !outbounds.iter().any(|o| has_str(o, "tag", DIRECT)) {
        // Rule sets download through it and Russian traffic leaves through it.
        outbounds.push(json!({ "type": "direct", "tag": DIRECT }));
    }
    for exit in &plan.exits {
        let outbound = match &exit.outbound {
            ExitOutbound::Outbound(o) => {
                let mut o = o.clone();
                o["tag"] = json!(exit.tag);
                o
            }
            ExitOutbound::Existing(tag) => {
                if !outbounds.iter().any(|o| has_str(o, "tag", tag)) {
                    return Err(config_err(tr!(
                        "exit {:?} goes through outbound {tag:?}, which the config doesn't \
                         have; install that connector first",
                        exit.tag
                    )));
                }
                json!({ "type": "selector", "tag": exit.tag, "outbounds": [tag] })
            }
        };
        outbounds.push(outbound);
    }
    for (tag, members) in &targets.groups {
        outbounds.push(json!({ "type": "urltest", "tag": tag, "outbounds": members }));
    }

    // Rules, after the config's own.
    let mut needed_sets: Vec<String> = Vec::new();
    let mut generated = Vec::new();
    if plan.dns.resolve {
        generated.push(resolve_rule());
        generated.push(ru_ip_rule());
        needed_sets.push(RU_GEOIP.to_string());
    }
    for service in &plan.services {
        let target = service.countries.iter().find_map(|c| {
            let code = country::normalize(c).ok()?;
            targets.countries.get(&code)
        });
        let Some(target) = target else {
            continue;
        };
        let sets: Vec<String> = service
            .geosite
            .iter()
            .map(|n| format!("geosite-{n}"))
            .collect();
        needed_sets.extend(sets.iter().cloned());
        generated.push(json!({ "rule_set": sets, "outbound": target }));
    }
    for (code, target) in &targets.countries {
        // Russian destinations already went out directly.
        if code == "RU" {
            continue;
        }
        if let Some(tld) = country_tld(code) {
            generated.push(json!({ "domain_suffix": [tld], "outbound": target }));
        }
        let set = geoip_tag(code);
        generated.push(json!({ "rule_set": [set], "outbound": target }));
        needed_sets.push(set);
    }
    let route = object_mut(root, "route")?;
    let rules = array_mut(route, "rules")?;
    if !rules.iter().any(|r| has_str(r, "action", "sniff")) {
        // Domain rules need the sniffed domain of connections to bare addresses.
        rules.insert(0, json!({ "action": "sniff" }));
    }
    rules.extend(generated);
    let rule_sets = array_mut(route, "rule_set")?;
    for tag in needed_sets {
        if !rule_sets.iter().any(|s| has_str(s, "tag", &tag)) {
            rule_sets.push(remote_rule_set(&tag));
        }
    }
    route.insert("final".into(), json!(targets.default));
    // Exits given by domain name are resolved locally, like the rule set downloads.
    route
        .entry("default_domain_resolver")
        .or_insert_with(|| json!(DNS_DIRECT));

    write_dns(root, plan, &targets.default)?;
    prune_rule_sets(root)?;
    Ok(())
}

/// DNS: Russian domains through [`DNS_DIRECT`], the rest through [`DNS_REMOTE`] over the
/// default exit, so foreign lookups neither leak from the entry nor get Russian answers.
fn write_dns(
    root: &mut Map<String, Value>,
    plan: &RoutingPlan,
    default: &str,
) -> Result<(), BackendError> {
    let has_ru_geosite = root
        .get("route")
        .and_then(|r| r.get("rule_set"))
        .and_then(Value::as_array)
        .is_some_and(|sets| sets.iter().any(|s| has_str(s, "tag", RU_GEOSITE)));
    let direct = if plan.dns.direct == "local" {
        json!({ "type": "local", "tag": DNS_DIRECT })
    } else {
        json!({ "type": "udp", "tag": DNS_DIRECT, "server": plan.dns.direct })
    };
    let remote = json!({
        "type": "https",
        "tag": DNS_REMOTE,
        "server": plan.dns.remote,
        "detour": default,
    });
    let dns = object_mut(root, "dns")?;
    let servers = array_mut(dns, "servers")?;
    servers.push(direct);
    servers.push(remote);
    let rules = array_mut(dns, "rules")?;
    rules.push(json!({ "domain_suffix": RU_DOMAIN_SUFFIXES, "server": DNS_DIRECT }));
    if has_ru_geosite {
        rules.push(json!({ "rule_set": [RU_GEOSITE], "server": DNS_DIRECT }));
    }
    dns.insert("final".into(), json!(DNS_REMOTE));
    Ok(())
}

fn is_owned_dns_server(tag: Option<&str>) -> bool {
    matches!(tag, Some(DNS_DIRECT | DNS_REMOTE))
}

/// Remove what an earlier [`apply`] generated.
fn strip(root: &mut Map<String, Value>) -> Result<(), BackendError> {
    if let Some(outbounds) = root.get_mut("outbounds").and_then(Value::as_array_mut) {
        outbounds.retain(|o| {
            !o.get("tag")
                .and_then(Value::as_str)
                .is_some_and(is_generated_tag)
        });
    }
    if let Some(route) = root.get_mut("route").and_then(Value::as_object_mut) {
        if let Some(rules) = route.get_mut("rules").and_then(Value::as_array_mut) {
            let mut kept = Vec::with_capacity(rules.len());
            let mut after_resolve = false;
            for rule in rules.drain(..) {
                let was_after_resolve = std::mem::take(&mut after_resolve);
                if rule == resolve_rule() {
                    after_resolve = true;
                    continue;
                }
                if was_after_resolve && rule == ru_ip_rule() {
                    continue;
                }
                let to_exit = rule
                    .get("outbound")
                    .and_then(Value::as_str)
                    .is_some_and(is_generated_tag);
                if !to_exit {
                    kept.push(rule);
                }
            }
            *rules = kept;
        }
        let generated_final = route
            .get("final")
            .and_then(Value::as_str)
            .is_some_and(is_generated_tag);
        if generated_final {
            route.remove("final");
        }
        if route.get("default_domain_resolver").and_then(Value::as_str) == Some(DNS_DIRECT) {
            route.remove("default_domain_resolver");
        }
    }
    if let Some(dns) = root.get_mut("dns").and_then(Value::as_object_mut) {
        if let Some(servers) = dns.get_mut("servers").and_then(Value::as_array_mut) {
            servers.retain(|s| !is_owned_dns_server(s.get("tag").and_then(Value::as_str)));
        }
        if let Some(rules) = dns.get_mut("rules").and_then(Value::as_array_mut) {
            rules.retain(|r| !is_owned_dns_server(r.get("server").and_then(Value::as_str)));
        }
        if is_owned_dns_server(dns.get("final").and_then(Value::as_str)) {
            dns.remove("final");
        }
        // Leave no empty section behind where the settings file had none.
        for key in ["servers", "rules"] {
            if dns
                .get(key)
                .and_then(Value::as_array)
                .is_some_and(Vec::is_empty)
            {
                dns.remove(key);
            }
        }
        if dns.is_empty() {
            root.remove("dns");
        }
    }
    Ok(())
}

/// Every rule set tag a rule refers to, also inside logical rules.
fn referenced_sets(rules: &[Value], out: &mut BTreeSet<String>) {
    for rule in rules {
        match rule.get("rule_set") {
            Some(Value::String(s)) => {
                out.insert(s.clone());
            }
            Some(Value::Array(items)) => {
                out.extend(items.iter().filter_map(Value::as_str).map(str::to_string));
            }
            _ => {}
        }
        if let Some(inner) = rule.get("rules").and_then(Value::as_array) {
            referenced_sets(inner, out);
        }
    }
}

/// Drop `geoip-*` / `geosite-*` rule sets nothing refers to: sing-box would download them for
/// nothing (and a list that no longer exists upstream would keep it from starting).
fn prune_rule_sets(root: &mut Map<String, Value>) -> Result<(), BackendError> {
    let mut used = BTreeSet::new();
    for section in ["route", "dns"] {
        if let Some(rules) = root
            .get(section)
            .and_then(|s| s.get("rules"))
            .and_then(Value::as_array)
        {
            referenced_sets(rules, &mut used);
        }
    }
    if let Some(route) = root.get_mut("route").and_then(Value::as_object_mut) {
        if let Some(sets) = route.get_mut("rule_set").and_then(Value::as_array_mut) {
            sets.retain(|s| match s.get("tag").and_then(Value::as_str) {
                Some(tag) => !is_geo_rule_set(tag) || used.contains(tag),
                None => true,
            });
            if sets.is_empty() {
                route.remove("rule_set");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `configs/sing-box/split-ru.json` as installed.
    fn base() -> Value {
        let path = crate::test_support::example_config("sing-box/split-ru.json");
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    fn vless(server: &str) -> ExitOutbound {
        ExitOutbound::Outbound(json!({
            "type": "vless",
            "tag": "proxy",
            "server": server,
            "server_port": 443,
            "uuid": "00000000-0000-4000-8000-000000000000"
        }))
    }

    fn exit(name: &str, country: Option<&str>) -> RoutingExit {
        RoutingExit {
            tag: exit_tag(name),
            country: country.map(str::to_string),
            outbound: vless(&format!("{name}.example.com")),
        }
    }

    fn plan() -> RoutingPlan {
        RoutingPlan {
            exits: vec![
                exit("b", Some("DE")),
                exit("c", Some("nl")),
                exit("d", Some("NL")),
            ],
            default: DefaultExit::Auto,
            services: vec![ServiceRule {
                geosite: vec!["openai".into(), "anthropic".into()],
                countries: vec!["US".into(), "NL".into()],
            }],
            dns: DnsSettings::default(),
        }
    }

    fn applied(plan: &RoutingPlan) -> Value {
        let mut config = base();
        apply(&mut config, plan).unwrap();
        config
    }

    fn tags(v: &Value) -> Vec<String> {
        v.as_array()
            .unwrap()
            .iter()
            .map(|o| o["tag"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn rules_are_in_order() {
        let config = applied(&plan());
        let rules = config["route"]["rules"].as_array().unwrap();
        let base_rules = base()["route"]["rules"].as_array().unwrap().clone();
        // The settings file's own rules come first, unchanged: sniff, private, Russian
        // TLDs, Russian geosite + geoip.
        assert_eq!(rules[..base_rules.len()], base_rules[..]);
        assert_eq!(rules[0], json!({ "action": "sniff" }));
        assert_eq!(
            rules[base_rules.len()..],
            [
                json!({ "action": "resolve", "server": "dns-remote" }),
                json!({ "rule_set": ["geoip-ru"], "outbound": "direct" }),
                // US has no exit, so the service goes to NL.
                json!({ "rule_set": ["geosite-openai", "geosite-anthropic"], "outbound": "exit-country-nl" }),
                json!({ "domain_suffix": ["de"], "outbound": "exit-b" }),
                json!({ "rule_set": ["geoip-de"], "outbound": "exit-b" }),
                json!({ "domain_suffix": ["nl"], "outbound": "exit-country-nl" }),
                json!({ "rule_set": ["geoip-nl"], "outbound": "exit-country-nl" }),
            ]
        );
        assert_eq!(config["route"]["final"], "exit-auto");
        assert_eq!(final_tag(&plan()), "exit-auto");
        assert_eq!(final_tag(&RoutingPlan::default()), "");
    }

    #[test]
    fn countries_with_several_exits_get_a_urltest() {
        let config = applied(&plan());
        assert_eq!(
            tags(&config["outbounds"]),
            [
                "direct",
                "exit-b",
                "exit-c",
                "exit-d",
                "exit-country-nl",
                "exit-auto"
            ]
        );
        let outbounds = config["outbounds"].as_array().unwrap();
        assert_eq!(
            outbounds[4],
            json!({ "type": "urltest", "tag": "exit-country-nl", "outbounds": ["exit-c", "exit-d"] })
        );
        assert_eq!(
            outbounds[5]["outbounds"],
            json!(["exit-b", "exit-c", "exit-d"])
        );
        assert_eq!(outbounds[1]["server"], "b.example.com");
    }

    #[test]
    fn only_needed_rule_sets_are_added() {
        let config = applied(&plan());
        assert_eq!(
            tags(&config["route"]["rule_set"]),
            [
                "geosite-category-ru",
                "geoip-ru",
                "geosite-openai",
                "geosite-anthropic",
                "geoip-de",
                "geoip-nl"
            ]
        );
        let de = &config["route"]["rule_set"][4];
        assert_eq!(
            de["url"],
            "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-de.srs"
        );
        assert_eq!(de["download_detour"], "direct");
        let openai = &config["route"]["rule_set"][2];
        assert_eq!(
            openai["url"],
            "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-openai.srs"
        );

        // A service none of whose countries has an exit: no rule, no rule set.
        let mut p = plan();
        p.services[0].countries = vec!["US".into()];
        let config = applied(&p);
        assert!(!config.to_string().contains("geosite-openai"));
    }

    #[test]
    fn dns_resolves_russian_domains_locally_and_the_rest_through_the_default() {
        let config = applied(&plan());
        assert_eq!(
            config["dns"],
            json!({
                "servers": [
                    { "type": "local", "tag": "dns-direct" },
                    { "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "exit-auto" }
                ],
                "rules": [
                    { "domain_suffix": RU_DOMAIN_SUFFIXES, "server": "dns-direct" },
                    { "rule_set": ["geosite-category-ru"], "server": "dns-direct" }
                ],
                "final": "dns-remote"
            })
        );
        assert_eq!(config["route"]["default_domain_resolver"], "dns-direct");

        let mut p = plan();
        p.dns = DnsSettings {
            direct: "77.88.8.8".into(),
            remote: "8.8.8.8".into(),
            resolve: false,
        };
        p.default = DefaultExit::Exit("exit-b".into());
        let config = applied(&p);
        assert_eq!(
            config["dns"]["servers"][0],
            json!({ "type": "udp", "tag": "dns-direct", "server": "77.88.8.8" })
        );
        assert_eq!(config["dns"]["servers"][1]["detour"], "exit-b");
        assert_eq!(config["route"]["final"], "exit-b");
        // Without resolving, no resolve rule and no geoip-ru rule after it.
        let text = config["route"]["rules"].to_string();
        assert!(!text.contains("resolve"));
        assert_eq!(text.matches("geoip-ru").count(), 1);
    }

    #[test]
    fn default_can_be_a_country_or_a_single_exit() {
        let mut p = plan();
        p.default = DefaultExit::Country("de".into());
        let config = applied(&p);
        assert_eq!(config["route"]["final"], "exit-b");
        assert!(!tags(&config["outbounds"]).contains(&"exit-auto".to_string()));

        p.default = DefaultExit::Country("NL".into());
        assert_eq!(applied(&p)["route"]["final"], "exit-country-nl");

        // One exit: no group, auto is that exit.
        let one = RoutingPlan {
            exits: vec![exit("b", None)],
            ..Default::default()
        };
        let config = applied(&one);
        assert_eq!(config["route"]["final"], "exit-b");
        assert_eq!(tags(&config["outbounds"]), ["direct", "exit-b"]);
        // No country: no country rules.
        assert!(!config["route"]["rules"]
            .to_string()
            .contains("domain_suffix\":[\"de"));
    }

    #[test]
    fn reapplying_is_idempotent_and_replaces_the_old_plan() {
        let once = applied(&plan());
        let mut twice = once.clone();
        apply(&mut twice, &plan()).unwrap();
        assert_eq!(twice, once);

        // Another plan on top gives the same as that plan on the base.
        let other = RoutingPlan {
            exits: vec![exit("e", Some("FI"))],
            default: DefaultExit::Exit("exit-e".into()),
            ..Default::default()
        };
        let mut replaced = once.clone();
        apply(&mut replaced, &other).unwrap();
        assert_eq!(replaced, applied(&other));
        assert!(!replaced.to_string().contains("geoip-nl"));
        assert!(!replaced.to_string().contains("openai"));

        // No exits: back to the settings file.
        let mut cleared = once;
        apply(&mut cleared, &RoutingPlan::default()).unwrap();
        assert_eq!(cleared, base());
    }

    #[test]
    fn keeps_inbounds_user_rules_and_connectors() {
        let mut config = base();
        config["inbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "type": "socks", "tag": "connector-x-in", "listen": "127.0.0.1", "listen_port": 1 }));
        config["outbounds"].as_array_mut().unwrap().insert(
            0,
            json!({ "type": "socks", "tag": "connector-r-out", "server": "127.0.0.1", "server_port": 2 }),
        );
        config["route"]["rules"].as_array_mut().unwrap().insert(
            0,
            json!({ "inbound": ["connector-x-in"], "outbound": "direct" }),
        );
        let before = config.clone();

        let mut p = plan();
        p.exits.push(RoutingExit {
            tag: exit_tag("relay"),
            country: Some("US".into()),
            outbound: ExitOutbound::Existing("connector-r-out".into()),
        });
        apply(&mut config, &p).unwrap();
        assert_eq!(config["inbounds"], before["inbounds"]);
        assert_eq!(config["outbounds"][0], before["outbounds"][0]);
        assert_eq!(config["route"]["rules"][0], before["route"]["rules"][0]);
        let relay = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == "exit-relay")
            .unwrap();
        assert_eq!(
            relay,
            &json!({ "type": "selector", "tag": "exit-relay", "outbounds": ["connector-r-out"] })
        );
        // The service now goes to the US exit, the connector.
        assert!(config["route"]["rules"]
            .as_array()
            .unwrap()
            .contains(&json!({ "rule_set": ["geosite-openai", "geosite-anthropic"], "outbound": "exit-relay" })));

        apply(&mut config, &RoutingPlan::default()).unwrap();
        assert_eq!(config, before);

        // A connector exit whose outbound is missing.
        let mut missing = base();
        let p = RoutingPlan {
            exits: vec![RoutingExit {
                tag: exit_tag("gone"),
                country: None,
                outbound: ExitOutbound::Existing("connector-gone-out".into()),
            }],
            ..Default::default()
        };
        assert!(apply(&mut missing, &p).is_err());
    }

    #[test]
    fn adds_sniff_and_direct_when_missing_and_skips_russian_and_generic_countries() {
        let mut config = json!({
            "inbounds": [{ "type": "socks", "tag": "in", "listen_port": 1080 }],
            "outbounds": [{ "type": "block", "tag": "block" }]
        });
        let p = RoutingPlan {
            exits: vec![
                exit("ru", Some("RU")),
                exit("io", Some("IO")),
                exit("uk", Some("GB")),
            ],
            ..Default::default()
        };
        apply(&mut config, &p).unwrap();
        let rules = config["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0], json!({ "action": "sniff" }));
        assert!(tags(&config["outbounds"]).contains(&"direct".to_string()));
        let text = config["route"]["rules"].to_string();
        assert!(!text.contains("geoip-ru\"],\"outbound\":\"exit-ru"));
        assert!(!text.contains("[\"io\"]"));
        assert!(text.contains("geoip-io"));
        assert!(text.contains("[\"uk\"]"));
        // Without the Russian geosite in the config, DNS has no rule for it.
        assert!(!config["dns"].to_string().contains("geosite-category-ru"));
    }

    #[test]
    fn validate_rejects_bad_plans() {
        let bad = [
            RoutingPlan {
                exits: vec![RoutingExit {
                    tag: "b".into(),
                    ..exit("b", None)
                }],
                ..Default::default()
            },
            RoutingPlan {
                exits: vec![exit("auto", None)],
                ..Default::default()
            },
            RoutingPlan {
                exits: vec![exit("country-de", None)],
                ..Default::default()
            },
            RoutingPlan {
                exits: vec![exit("b", None), exit("b", None)],
                ..Default::default()
            },
            RoutingPlan {
                exits: vec![exit("b", Some("DEU"))],
                ..Default::default()
            },
            RoutingPlan {
                exits: vec![exit("b", None)],
                default: DefaultExit::Exit("exit-c".into()),
                ..Default::default()
            },
            RoutingPlan {
                exits: vec![exit("b", Some("DE"))],
                default: DefaultExit::Country("NL".into()),
                ..Default::default()
            },
            RoutingPlan {
                exits: vec![exit("b", None)],
                services: vec![ServiceRule {
                    geosite: vec!["a b".into()],
                    countries: vec![],
                }],
                ..Default::default()
            },
            RoutingPlan {
                exits: vec![exit("b", None)],
                dns: DnsSettings {
                    remote: "dns.google".into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            RoutingPlan {
                exits: vec![RoutingExit {
                    outbound: ExitOutbound::Existing("exit-x".into()),
                    ..exit("b", None)
                }],
                ..Default::default()
            },
        ];
        for p in bad {
            assert!(p.validate().is_err(), "{p:?}");
            let mut config = base();
            assert!(apply(&mut config, &p).is_err());
            assert_eq!(config, base(), "a rejected plan changes nothing");
        }
    }

    #[test]
    fn plan_json_shape() {
        let p: RoutingPlan = serde_json::from_value(json!({
            "exits": [
                { "tag": "exit-b", "country": "DE", "outbound": { "outbound": { "type": "socks", "server": "b", "server_port": 1 } } },
                { "tag": "exit-r", "outbound": { "existing": "connector-r-out" } }
            ],
            "default": { "country": "DE" },
            "services": [{ "geosite": ["netflix"], "countries": ["US"] }]
        }))
        .unwrap();
        assert_eq!(p.default, DefaultExit::Country("DE".into()));
        assert_eq!(p.dns, DnsSettings::default());
        let auto: RoutingPlan = serde_json::from_value(json!({ "default": "auto" })).unwrap();
        assert_eq!(auto.default, DefaultExit::Auto);
        assert!(serde_json::from_value::<RoutingPlan>(json!({ "exitz": [] })).is_err());
    }
}
