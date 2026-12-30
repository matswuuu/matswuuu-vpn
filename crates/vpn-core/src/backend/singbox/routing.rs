//! Split routing through several exits: on an entry node in a restricted region, region
//! destinations go out directly (or through a separate region gateway), sites blocked in the
//! region go to a foreign exit checked first, sites reachable only inside the region go to the
//! region target checked before region matching, and everything else goes to one of several
//! exit outbounds, chosen by the destination's country.
//!
//! [`apply`] merges a [`RoutingPlan`] into a sing-box config. It owns, and on every run first
//! removes, only what it generates, so running it again with the same plan changes nothing and
//! running it with another plan leaves no trace of the old one:
//!
//! - outbounds tagged `exit-*` (and endpoints: an AmneziaWG exit is a `wireguard` endpoint
//!   with sing-box-extended's `amnezia` options): one per exit, `exit-country-<cc>` urltest groups for countries
//!   with several exits and the `exit-auto` urltest over all exits. A connector used as an exit
//!   gets a one-member selector `exit-<name>` in front of its `connector-<id>-out`, so that
//!   every generated reference starts with `exit-` and can be found again (sing-box rejects
//!   unknown fields, so nothing can carry a marker);
//! - generated checks inserted before matching Region `direct` checks, plus generated
//!   `resolve` / `REGION_GEOIP`, generated `services`, generated country rules, and their
//!   `blocked_in_region`, `available_only_inside`, `region_gateway`, `resolve`, `geoip`,
//!   `services`, `country` outputs, removing only generated shapes; user checks are kept;
//! - `route.final` when it is an `exit-*` tag, and `route.default_domain_resolver` when it is
//!   [`DNS_DIRECT`];
//! - DNS servers tagged [`DNS_DIRECT`] / [`DNS_REMOTE`], DNS rules using them and `dns.final`
//!   when it is one of them;
//! - `geoip-*` / `geosite-*` rule sets no rule refers to any more.
//!
//! Everything else stays: inbounds, the user's own outbounds and rules, shipped Region checks
//! (before any exit, with generated checks inserted earlier when needed), and connector entries
//! (`connector-<id>-in/-out` and their loop rules).
//!
//! Generated rules in canonical order (shipped settings-file checks count in their Region
//! slots; generated checks are inserted at the proper point before matching Region checks):
//!
//! 1. `sniff`;
//! 2. private addresses → `direct`;
//! 3. **blocked-in-region domain** checks (`domain_suffix`, `domain_keyword`, `rule_set`) →
//!    `blocked_in_region.target` or `route.final`, a foreign exit; checked BEFORE Region;
//! 4. `resolve` if needed for address checks, through [`DNS_REMOTE`];
//! 5. **blocked-in-region address** checks (`ip_cidr`, `rule_set`) → foreign;
//! 6. `available_only_inside` checks → `region_gateway` or `direct`; `blocked` still wins;
//! 7. Region domain checks: `REGION_DOMAIN_SUFFIXES`, `REGION_GEOSITE`, explicit shipped
//!    domains → `region_gateway` or `direct`;
//! 8. Region address checks: `REGION_GEOIP`, explicit CIDRs; `resolve` if needed →
//!    `region_gateway` or `direct`;
//! 9. `services` (`geosite-<name>` → first listed country with an exit); can't override
//!    `blocked`, `available`, Region or earlier `direct` matching; `blocked` always wins;
//! 10. country rules: TLD and `geoip-<cc>` → `exit-*`;
//! 11. `route.final`: a foreign default exit. Foreign output never goes through `direct`.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use vpn_i18n::tr;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::backend::country;
use crate::backend::is_name;
use crate::backend::json::{array_mut, has_str, object_mut};
use crate::backend::region_constants::REGION_COUNTRY_CODE;
use crate::error::{config_err, BackendError};

/// Prefix of every outbound tag [`apply`] generates.
pub const EXIT_PREFIX: &str = "exit-";
/// The urltest over all exits.
pub const AUTO_TAG: &str = "exit-auto";
/// Prefix of the per-country urltest groups, followed by the lower-case country code.
pub const COUNTRY_PREFIX: &str = "exit-country-";
/// DNS server for Region domains: the entry's own resolver, or the one configured.
pub const DNS_DIRECT: &str = "dns-direct";
/// DNS server for everything else, reached through the default exit.
pub const DNS_REMOTE: &str = "dns-remote";
/// Outbound that sends traffic out of the entry itself.
const DIRECT: &str = "direct";

pub use crate::backend::region_constants::REGION_DOMAIN_SUFFIXES;
pub(crate) use crate::backend::region_constants::{REGION_GEOIP, REGION_GEOSITE};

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
    /// Services that block in the region or need a region, e.g. `geosite-openai` → US. The first rule
    /// a destination matches wins; a rule none of whose countries has an exit is left out.
    #[serde(default)]
    pub services: Vec<ServiceRule>,
    #[serde(default)]
    pub dns: DnsSettings,
    /// Sites blocked in region: checked BEFORE any Region `direct` / gateway check, by domain
    /// and by address, routed to a foreign exit. Blocked wins over `available_only_inside`,
    /// Region and `services`.
    #[serde(default)]
    pub blocked_in_region: BlockedInRegion,
    /// Sites reachable only from inside region: checked before Region checks; `direct` /
    /// [`RoutingPlan::region_gateway`]. `blocked_in_region` still wins.
    #[serde(default)]
    pub available_only_inside: Vec<String>,
    /// Separate Region gateway (`direct`, or an existing outbound tag): where Region and
    /// `available_only_inside` traffic goes instead of `direct`. Blocked-in-region traffic
    /// still goes to a foreign exit. `None` = `direct`. Never a generated `exit-*`.
    #[serde(default)]
    pub region_gateway: Option<String>,
}

/// What is blocked in region and must go out through a foreign node. Matches inserted before
/// any Region check; a destination that also matches `available_only_inside` or Region is
/// still foreign. Contents are checked separately by domain and by address; rule sets name
/// sing-geosite / sing-geoip lists verified to exist; nothing is invented here.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockedInRegion {
    /// sing-geosite rule-set tags, referenced verbatim (e.g. `geosite-...` or a custom
    /// local/remote list verified to exist), matched on the domain.
    #[serde(default)]
    pub domain_rule_sets: Vec<String>,
    /// sing-geoip / custom rule-set tags, matched on the destination address.
    #[serde(default)]
    pub ip_rule_sets: Vec<String>,
    /// Domain suffixes (`example.com`, …); a leading `.` is trimmed.
    #[serde(default)]
    pub domain_suffix: Vec<String>,
    /// Domain keyword substrings.
    #[serde(default)]
    pub domain_keyword: Vec<String>,
    /// IP addresses or CIDRs; a plain address is rendered as-is (sing-box accepts both).
    #[serde(default)]
    pub ip_cidr: Vec<String>,
    /// Foreign target tag: `exit-*`, `connector-*-out`, or another existing foreign outbound;
    /// `None` = the routing default `route.final`. Never `direct` / `block`.
    #[serde(default)]
    pub target: Option<String>,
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
    /// Resolver for Region domains: `local` (the entry's own resolver) or an IP address
    /// asked over UDP.
    #[serde(default = "default_dns_direct")]
    pub direct: String,
    /// DNS-over-HTTPS server for all other domains, reached through the default exit. An IP
    /// address, so resolving it needs no DNS.
    #[serde(default = "default_dns_remote")]
    pub remote: String,
    /// Resolve domains on the entry (through the exit) before the IP rules, so `REGION_GEOIP` and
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
/// the entry (`download_detour: direct`): GitHub is reachable from the region, and an exit that is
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

fn region_ip_rule(outbound: &str) -> Value {
    json!({ "rule_set": [REGION_GEOIP], "outbound": outbound })
}

fn region_domain_suffix_rule(outbound: &str) -> Value {
    json!({ "domain_suffix": REGION_DOMAIN_SUFFIXES, "outbound": outbound })
}

fn region_geosite_rule(outbound: &str) -> Value {
    json!({ "rule_set": [REGION_GEOSITE], "outbound": outbound })
}

fn is_geo_rule_set(tag: &str) -> bool {
    tag.starts_with("geoip-") || tag.starts_with("geosite-")
}

/// `s`, trimmed, with a leading `.` removed and lower-cased, checked to be a plain domain
/// suffix (no wildcard, no IP, no slash, no whitespace); `what` names the field in errors.
fn normalize_domain_suffix(s: &str, what: &str) -> Result<String, BackendError> {
    let trimmed = s.trim();
    let name = trimmed
        .strip_prefix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let invalid = name.is_empty()
        || name == "."
        || name.contains('*')
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.ends_with('.')
        || name.chars().any(char::is_whitespace)
        || name.chars().any(|c| c == '\0')
        || name.parse::<IpAddr>().is_ok();
    if invalid {
        return Err(config_err(tr!(
            "invalid {what} {s:?}: expected a domain suffix like \".example\" or \"example.com\", \
             no wildcard, no IP, no slash, no whitespace"
        )));
    }
    Ok(name)
}

fn normalize_domain_keyword(s: &str, what: &str) -> Result<String, BackendError> {
    let keyword = s.trim().to_ascii_lowercase();
    if keyword.is_empty() || keyword.contains('*') || keyword.chars().any(char::is_whitespace) {
        return Err(config_err(tr!(
            "invalid {what} {s:?}: expected a non-empty keyword, no wildcard, no whitespace"
        )));
    }
    Ok(keyword)
}

fn normalize_rule_set(s: &str, what: &str) -> Result<String, BackendError> {
    let tag = s.trim();
    if !is_name(tag, 64, &['.', '_', '-', '!', '@']) {
        return Err(config_err(tr!(
            "invalid {what} {s:?}: expected a rule-set tag with letters, digits, '.', '_', \
             '-', '!', '@'"
        )));
    }
    Ok(tag.to_string())
}

fn validate_ip_cidr(s: &str, what: &str) -> Result<(), BackendError> {
    let value = s.trim();
    let invalid = || {
        config_err(tr!(
            "invalid {what} {s:?}: expected an IP address or CIDR (e.g. 192.0.2.0/24, \
             2001:db8::/32)"
        ))
    };
    if value.is_empty() || value.chars().any(char::is_whitespace) {
        return Err(invalid());
    }
    if value.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let Some((addr, prefix)) = value.split_once('/') else {
        return Err(invalid());
    };
    if prefix.contains('/') || prefix.is_empty() || addr.is_empty() {
        return Err(invalid());
    }
    let addr: IpAddr = addr.parse().map_err(|_| invalid())?;
    let max_prefix: u8 = match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    let prefix_num: u8 = prefix.parse().map_err(|_| invalid())?;
    if prefix_num > max_prefix {
        return Err(invalid());
    }
    Ok(())
}

/// A `region_gateway` / target tag check. `direct` allowed for gateway use; `block` / `freedom`
/// rejections are the caller's.
fn validate_outbound_tag(s: &str, what: &str) -> Result<String, BackendError> {
    let tag = s.trim();
    if tag.is_empty() || !is_name(tag, 64, &['.', '_', '-']) {
        return Err(config_err(tr!(
            "invalid {what} {s:?}: expected an existing outbound tag"
        )));
    }
    Ok(tag.to_string())
}

/// `s` rendered as a `domain_suffix` entry; [`RoutingPlan::validate`] has checked it.
fn render_domain_suffix(s: &str) -> String {
    // korsai-ignore[silent-error]: `apply` runs `RoutingPlan::validate` first, which rejects every `domain_suffix` / `available_only_inside` entry this would fail on, so the fallback is never taken
    normalize_domain_suffix(s, "domain suffix").unwrap_or_else(|_| s.trim().to_string())
}

fn render_domain_keyword(s: &str) -> String {
    // korsai-ignore[silent-error]: `apply` runs `RoutingPlan::validate` first, which rejects every `domain_keyword` entry this would fail on, so the fallback is never taken
    normalize_domain_keyword(s, "domain keyword").unwrap_or_else(|_| s.trim().to_string())
}

fn render_ip_cidr(s: &str) -> String {
    s.trim().to_string()
}

fn render_rule_set(s: &str) -> String {
    s.trim().to_string()
}

fn has_any(list: &[String]) -> bool {
    list.iter().any(|s| !s.trim().is_empty())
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
                    if tag == DIRECT {
                        return Err(config_err(tr!(
                            "exit {:?} can't go through {DIRECT:?}; foreign output must not \
                             fall back to direct",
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
        let blocked = &self.blocked_in_region;
        for name in &blocked.domain_rule_sets {
            normalize_rule_set(name, "blocked_in_region.domain_rule_sets")?;
        }
        for name in &blocked.ip_rule_sets {
            normalize_rule_set(name, "blocked_in_region.ip_rule_sets")?;
        }
        for name in &blocked.domain_suffix {
            normalize_domain_suffix(name, "blocked_in_region.domain_suffix")?;
        }
        for name in &blocked.domain_keyword {
            normalize_domain_keyword(name, "blocked_in_region.domain_keyword")?;
        }
        for cidr in &blocked.ip_cidr {
            validate_ip_cidr(cidr, "blocked_in_region.ip_cidr")?;
        }
        let region_target = match &self.region_gateway {
            Some(gateway) => {
                let gateway = validate_outbound_tag(gateway, "region_gateway")?;
                if is_generated_tag(&gateway) {
                    return Err(config_err(tr!(
                        "region_gateway {gateway:?} can't be a generated foreign exit-*"
                    )));
                }
                if gateway == "block" {
                    return Err(config_err(tr!("region_gateway can't be block")));
                }
                gateway
            }
            None => DIRECT.to_string(),
        };
        for name in &self.available_only_inside {
            normalize_domain_suffix(name, "available_only_inside")?;
        }
        if let Some(target) = &blocked.target {
            let target = validate_outbound_tag(target, "blocked_in_region.target")?;
            if target == DIRECT {
                return Err(config_err(tr!(
                    "blocked_in_region.target can't be {DIRECT:?}; blocked sites in region go \
                     to a foreign exit"
                )));
            }
            if target == "block" || target == "freedom" {
                return Err(config_err(tr!(
                    "blocked_in_region.target can't be {target:?}; blocked sites in region go \
                     to a foreign exit, fail closed"
                )));
            }
            if target == region_target {
                return Err(config_err(tr!(
                    "blocked_in_region.target {target:?} is the Region target; blocked sites \
                     in region go to a foreign exit"
                )));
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

fn json_str_array_contains(rule: &Value, key: &str, needles: &[&str]) -> bool {
    rule.get(key)
        .and_then(Value::as_array)
        .is_some_and(|items| {
            needles
                .iter()
                .any(|needle| items.iter().any(|item| item.as_str() == Some(*needle)))
        })
}

fn json_string_list_contains(rule: &Value, key: &str, needle: &str) -> bool {
    rule.get(key)
        .and_then(Value::as_array)
        .is_some_and(|items| items.iter().any(|item| item.as_str() == Some(needle)))
}

/// Where generated checks go: before the first matching Region check (including `direct` /
/// gateway Region checks in shipped `split-ru*`), else after `sniff` + private.
fn region_insertion_index(rules: &[Value], region_target: &str) -> usize {
    for (i, rule) in rules.iter().enumerate() {
        let outbound = rule.get("outbound").and_then(Value::as_str);
        if outbound != Some(DIRECT) && outbound != Some(region_target) {
            continue;
        }
        let domain_match = json_str_array_contains(rule, "domain_suffix", REGION_DOMAIN_SUFFIXES);
        let rule_set_match = json_string_list_contains(rule, "rule_set", REGION_GEOSITE)
            || json_string_list_contains(rule, "rule_set", REGION_GEOIP);
        if domain_match || rule_set_match {
            return i;
        }
    }
    let mut idx = 0;
    if rules.first().is_some_and(|r| has_str(r, "action", "sniff")) {
        idx = 1;
    }
    if rules
        .get(idx)
        .is_some_and(|r| r.get("ip_is_private").and_then(Value::as_bool) == Some(true))
    {
        idx += 1;
    }
    idx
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

    // Outbounds: the exits, then their groups, after the config's own. Exits of an endpoint
    // type (an AmneziaWG/WireGuard exit) go to `endpoints`; rules and groups name them like
    // outbounds.
    if !array_mut(root, "outbounds")?
        .iter()
        .any(|o| has_str(o, "tag", DIRECT))
    {
        // Rule sets download through it and Region traffic leaves through it.
        array_mut(root, "outbounds")?.push(json!({ "type": "direct", "tag": DIRECT }));
    }
    for exit in &plan.exits {
        match &exit.outbound {
            ExitOutbound::Outbound(o) => {
                let mut o = o.clone();
                o["tag"] = json!(exit.tag);
                let section = if is_endpoint(&o) {
                    "endpoints"
                } else {
                    "outbounds"
                };
                array_mut(root, section)?.push(o);
            }
            ExitOutbound::Existing(tag) => {
                if !has_target(root, tag) {
                    return Err(config_err(tr!(
                        "exit {:?} goes through outbound {tag:?}, which the config doesn't \
                         have; install that connector first",
                        exit.tag
                    )));
                }
                array_mut(root, "outbounds")?
                    .push(json!({ "type": "selector", "tag": exit.tag, "outbounds": [tag] }));
            }
        }
    }
    let outbounds = array_mut(root, "outbounds")?;
    for (tag, members) in &targets.groups {
        outbounds.push(json!({ "type": "urltest", "tag": tag, "outbounds": members }));
    }

    // Rules, after the config's own.
    let mut needed_sets: Vec<String> = Vec::new();
    let mut early = Vec::new();
    let mut late = Vec::new();

    let region_target = plan
        .region_gateway
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DIRECT);
    let blocked_target = plan
        .blocked_in_region
        .target
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(targets.default.as_str());

    // Cheap target checks shared by all generated checks; `apply` rejects anything else.
    if blocked_target == DIRECT || blocked_target == "block" || blocked_target == region_target {
        return Err(config_err(tr!(
            "blocked-in-region target {blocked_target:?} would not go to a foreign exit"
        )));
    }
    if !has_target(root, blocked_target) {
        return Err(config_err(tr!(
            "blocked-in-region target {blocked_target:?}, which the config doesn't have"
        )));
    }
    if !has_target(root, region_target) {
        return Err(config_err(tr!(
            "Region target {region_target:?}, which the config doesn't have; install it first"
        )));
    }

    let blocked = &plan.blocked_in_region;
    let has_blocked_domain = has_any(&blocked.domain_rule_sets)
        || has_any(&blocked.domain_suffix)
        || has_any(&blocked.domain_keyword);
    let has_blocked_ip = has_any(&blocked.ip_rule_sets) || has_any(&blocked.ip_cidr);
    // Render order inside the generated insertion point (settings-file rules stay first):
    // blocked domain → resolve → blocked address → available-only-inside →
    // Region domain/address (existing or generated) → services → country → final.
    needed_sets.extend(blocked.domain_rule_sets.iter().map(|s| render_rule_set(s)));
    needed_sets.extend(blocked.ip_rule_sets.iter().map(|s| render_rule_set(s)));
    if has_blocked_domain {
        let mut rule = json!({ "outbound": blocked_target });
        if has_any(&blocked.domain_rule_sets) {
            rule["rule_set"] = json!(blocked
                .domain_rule_sets
                .iter()
                .map(|s| render_rule_set(s))
                .collect::<Vec<_>>());
        }
        if has_any(&blocked.domain_suffix) {
            rule["domain_suffix"] = json!(blocked
                .domain_suffix
                .iter()
                .map(|s| render_domain_suffix(s))
                .collect::<Vec<_>>());
        }
        if has_any(&blocked.domain_keyword) {
            rule["domain_keyword"] = json!(blocked
                .domain_keyword
                .iter()
                .map(|s| render_domain_keyword(s))
                .collect::<Vec<_>>());
        }
        early.push(generated_logical(rule));
    }

    let region_gateway_set = region_target != DIRECT;
    let need_resolve = plan.dns.resolve || has_blocked_ip || region_gateway_set;

    let route = object_mut(root, "route")?;
    let rules = array_mut(route, "rules")?;
    if !rules.iter().any(|r| has_str(r, "action", "sniff")) {
        // Domain rules need the sniffed domain of connections to bare addresses.
        rules.insert(0, json!({ "action": "sniff" }));
    }
    let has_resolve = rules.iter().any(|r| r == &resolve_rule());
    if need_resolve && !has_resolve {
        early.push(resolve_rule());
    }
    if has_blocked_ip {
        let mut rule = json!({ "outbound": blocked_target });
        if has_any(&blocked.ip_rule_sets) {
            rule["rule_set"] = json!(blocked
                .ip_rule_sets
                .iter()
                .map(|s| render_rule_set(s))
                .collect::<Vec<_>>());
        }
        if has_any(&blocked.ip_cidr) {
            rule["ip_cidr"] = json!(blocked
                .ip_cidr
                .iter()
                .map(|s| render_ip_cidr(s))
                .collect::<Vec<_>>());
        }
        early.push(generated_logical(rule));
    }

    if has_any(&plan.available_only_inside) {
        early.push(generated_logical(json!({
            "domain_suffix": plan
                .available_only_inside
                .iter()
                .map(|s| render_domain_suffix(s))
                .collect::<Vec<_>>(),
            "outbound": region_target,
        })));
    }

    // When a separate Region gateway is set, generated checks must come before any shipped
    // `direct` Region checks, which would otherwise match first.
    if region_gateway_set {
        early.push(generated_logical(region_domain_suffix_rule(region_target)));
        early.push(generated_logical(region_geosite_rule(region_target)));
        needed_sets.push(REGION_GEOSITE.to_string());
    }

    // Region address checks before services, when nothing already checks `REGION_GEOIP`.
    if need_resolve {
        needed_sets.push(REGION_GEOIP.to_string());
        let has_region_ip = rules.iter().any(|r| {
            r.get("rule_set")
                .and_then(Value::as_array)
                .is_some_and(|sets| sets.iter().any(|s| s.as_str() == Some(REGION_GEOIP)))
                && r.get("outbound").and_then(Value::as_str) == Some(region_target)
        });
        if !has_region_ip {
            early.push(generated_logical(region_ip_rule(region_target)));
        }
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
        late.push(json!({ "rule_set": sets, "outbound": target }));
    }
    for (code, target) in &targets.countries {
        // Region destinations already went out directly.
        if code == REGION_COUNTRY_CODE {
            continue;
        }
        if let Some(tld) = country_tld(code) {
            late.push(json!({ "domain_suffix": [tld], "outbound": target }));
        }
        let set = geoip_tag(code);
        late.push(json!({ "rule_set": [set], "outbound": target }));
        needed_sets.push(set);
    }

    // Find insertion after sniff + private unless a matching Region check exists; generated
    // blocked / available checks MUST precede shipped `direct` Region checks.
    let insertion_index = region_insertion_index(rules, region_target);
    // `early` contains generated blocked/available checks, `resolve`, generated `REGION_GEOIP`;
    // insert before shipped/user Region `direct` checks. Keep services + country rules last.
    let mut prefix = Vec::new();
    prefix.extend(early);
    rules.splice(insertion_index..insertion_index, prefix);
    rules.extend(late);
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

/// DNS: Region domains through [`DNS_DIRECT`], the rest through [`DNS_REMOTE`] over the
/// default exit, so foreign lookups neither leak from the entry nor get Region answers.
fn write_dns(
    root: &mut Map<String, Value>,
    plan: &RoutingPlan,
    default: &str,
) -> Result<(), BackendError> {
    let has_region_geosite = root
        .get("route")
        .and_then(|r| r.get("rule_set"))
        .and_then(Value::as_array)
        .is_some_and(|sets| sets.iter().any(|s| has_str(s, "tag", REGION_GEOSITE)));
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
    rules.push(json!({ "domain_suffix": REGION_DOMAIN_SUFFIXES, "server": DNS_DIRECT }));
    if has_region_geosite {
        rules.push(json!({ "rule_set": [REGION_GEOSITE], "server": DNS_DIRECT }));
    }
    dns.insert("final".into(), json!(DNS_REMOTE));
    Ok(())
}

fn is_owned_dns_server(tag: Option<&str>) -> bool {
    matches!(tag, Some(DNS_DIRECT | DNS_REMOTE))
}

fn generated_logical(mut check: Value) -> Value {
    let Some(obj) = check.as_object_mut() else {
        return check;
    };
    let outbound = obj.remove("outbound").unwrap_or_else(|| json!(DIRECT));
    json!({
        "type": "logical",
        "mode": "or",
        "rules": [check],
        "outbound": outbound,
    })
}

fn matcher_has_value(value: &Value) -> bool {
    match value {
        Value::Array(items) => !items.is_empty(),
        Value::String(s) => !s.is_empty(),
        Value::Bool(b) => *b,
        _ => false,
    }
}

fn matcher_keys_only(rule: &Value, allowed: &[&str]) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    let mut matchers = 0;
    for (key, value) in obj {
        if !allowed.contains(&key.as_str()) || !matcher_has_value(value) {
            return false;
        }
        matchers += 1;
    }
    matchers > 0
}

#[cfg(test)]
fn json_list_is(rule: &Value, key: &str, expected: &[&str]) -> bool {
    let Some(items) = rule.get(key).and_then(Value::as_array) else {
        return false;
    };
    items.len() == expected.len()
        && expected
            .iter()
            .all(|e| items.iter().any(|i| i.as_str() == Some(*e)))
}

fn is_generated_check(rule: &Value, allowed_matchers: &[&str]) -> bool {
    let Some(obj) = rule.as_object() else {
        return false;
    };
    if obj.get("type").and_then(Value::as_str) != Some("logical")
        || obj.get("mode").and_then(Value::as_str) != Some("or")
        || !obj.contains_key("outbound")
    {
        return false;
    }
    let Some(inner) = obj.get("rules").and_then(Value::as_array) else {
        return false;
    };
    if inner.len() != 1
        || inner[0]
            .as_object()
            .is_none_or(|o| o.contains_key("outbound"))
    {
        return false;
    }
    matcher_keys_only(&inner[0], allowed_matchers)
}

/// sing-box types that live in `endpoints` rather than `outbounds`.
fn is_endpoint(item: &Value) -> bool {
    matches!(
        item.get("type").and_then(Value::as_str),
        Some("wireguard" | "tailscale")
    )
}

/// Whether the config has an outbound or endpoint tagged `tag` (rules and groups name both).
pub(super) fn has_target(root: &Map<String, Value>, tag: &str) -> bool {
    ["outbounds", "endpoints"].iter().any(|key| {
        root.get(*key)
            .and_then(Value::as_array)
            .is_some_and(|items| items.iter().any(|o| has_str(o, "tag", tag)))
    })
}

/// Remove what an earlier [`apply`] generated.
fn strip(root: &mut Map<String, Value>) -> Result<(), BackendError> {
    for key in ["outbounds", "endpoints"] {
        if let Some(items) = root.get_mut(key).and_then(Value::as_array_mut) {
            items.retain(|o| {
                !o.get("tag")
                    .and_then(Value::as_str)
                    .is_some_and(is_generated_tag)
            });
        }
    }
    // Leave no empty `endpoints` behind where the settings file had none.
    if root
        .get("endpoints")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
    {
        root.remove("endpoints");
    }
    if let Some(route) = root.get_mut("route").and_then(Value::as_object_mut) {
        if let Some(rules) = route.get_mut("rules").and_then(Value::as_array_mut) {
            let mut kept = Vec::with_capacity(rules.len());
            for rule in rules.drain(..) {
                if rule == resolve_rule() {
                    continue;
                }
                let to_exit = rule
                    .get("outbound")
                    .and_then(Value::as_str)
                    .is_some_and(is_generated_tag);
                let generated =
                    is_generated_check(&rule, &["rule_set", "domain_suffix", "domain_keyword"])
                        || is_generated_check(&rule, &["rule_set", "ip_cidr"]);
                if !to_exit && !generated {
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
            ..Default::default()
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
        assert_eq!(rules[0], json!({ "action": "sniff" }));
        assert_eq!(rules[0], base_rules[0]);
        assert_eq!(rules[1], base_rules[1]); // private → direct

        let pos = |predicate: &dyn Fn(&Value) -> bool, what: &str| {
            rules
                .iter()
                .position(predicate)
                .unwrap_or_else(|| panic!("{what} not found in {rules:?}"))
        };
        let resolve = pos(
            &|r| r == &json!({ "action": "resolve", "server": "dns-remote" }),
            "resolve",
        );
        let shipped_domain = pos(
            &|r| {
                json_list_is(r, "domain_suffix", REGION_DOMAIN_SUFFIXES)
                    && r.get("outbound").and_then(Value::as_str) == Some(DIRECT)
            },
            "Region domain_suffix",
        );
        let shipped_geoip = pos(
            &|r| {
                json_list_is(r, "rule_set", &[REGION_GEOSITE, REGION_GEOIP])
                    && r.get("outbound").and_then(Value::as_str) == Some(DIRECT)
            },
            "Region geosite + geoip",
        );
        let services = pos(
            &|r| {
                r.get("rule_set")
                    .and_then(Value::as_array)
                    .is_some_and(|sets| sets.iter().any(|s| s.as_str() == Some("geosite-openai")))
                    && r.get("outbound").and_then(Value::as_str) == Some("exit-country-nl")
            },
            "services",
        );
        let country = pos(
            &|r| {
                json_list_is(r, "domain_suffix", &["de"])
                    && r.get("outbound").and_then(Value::as_str) == Some("exit-b")
            },
            "country",
        );
        assert!(1 < resolve, "blocked/private before resolve: {rules:?}");
        assert!(resolve < shipped_geoip, "resolve before geoip: {rules:?}");
        assert!(
            resolve < shipped_domain,
            "resolve before Region checks: {rules:?}"
        );
        assert!(
            shipped_domain < services,
            "Region before services: {rules:?}"
        );
        assert!(
            shipped_geoip < services,
            "Region before services: {rules:?}"
        );
        assert!(services < country, "services before country: {rules:?}");
        // The generated checks named in render order, plus shipped Region checks.
        let generated_and_shipped = [
            json!({ "rule_set": ["geosite-openai", "geosite-anthropic"], "outbound": "exit-country-nl" }),
            json!({ "domain_suffix": ["de"], "outbound": "exit-b" }),
            json!({ "rule_set": ["geoip-de"], "outbound": "exit-b" }),
            json!({ "domain_suffix": ["nl"], "outbound": "exit-country-nl" }),
            json!({ "rule_set": ["geoip-nl"], "outbound": "exit-country-nl" }),
        ];
        for expected in generated_and_shipped {
            assert!(rules.contains(&expected), "{expected} in {rules:?}");
        }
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
                REGION_GEOSITE,
                REGION_GEOIP,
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
    fn dns_resolves_region_domains_locally_and_the_rest_through_the_default() {
        let config = applied(&plan());
        assert_eq!(
            config["dns"],
            json!({
                "servers": [
                    { "type": "local", "tag": "dns-direct" },
                    { "type": "https", "tag": "dns-remote", "server": "1.1.1.1", "detour": "exit-auto" }
                ],
                "rules": [
                    { "domain_suffix": REGION_DOMAIN_SUFFIXES, "server": "dns-direct" },
                    { "rule_set": [REGION_GEOSITE], "server": "dns-direct" }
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
        // Without resolving, no resolve rule and no `REGION_GEOIP` rule after it.
        let text = config["route"]["rules"].to_string();
        assert!(!text.contains("resolve"));
        assert_eq!(text.matches(REGION_GEOIP).count(), 1);
    }

    #[test]
    fn amneziawg_exits_are_endpoints() {
        let awg = RoutingExit {
            tag: exit_tag("awg"),
            country: Some("FI".into()),
            outbound: ExitOutbound::Outbound(json!({
                "type": "wireguard",
                "tag": "x",
                "address": ["10.8.0.2/32"],
                "private_key": "k",
                "peers": [{ "address": "203.0.113.20", "port": 51820, "public_key": "p",
                            "allowed_ips": ["0.0.0.0/0"] }],
                "amnezia": { "jc": 4 },
            })),
        };
        let mut p = plan();
        p.exits.push(awg.clone());
        let config = applied(&p);
        assert_eq!(tags(&config["endpoints"]), ["exit-awg"]);
        assert!(!tags(&config["outbounds"]).contains(&"exit-awg".to_string()));
        // Groups and rules name it like any exit.
        let auto = config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["tag"] == AUTO_TAG)
            .unwrap();
        assert!(auto["outbounds"].to_string().contains("exit-awg"));
        assert!(config["route"]["rules"]
            .to_string()
            .contains("\"outbound\":\"exit-awg\""));

        // As the only exit it is the default, which the target checks find in `endpoints`.
        let only = RoutingPlan {
            exits: vec![awg],
            blocked_in_region: BlockedInRegion {
                domain_suffix: vec!["example.org".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let config = applied(&only);
        assert_eq!(config["route"]["final"], "exit-awg");

        // Running again with other exits leaves no endpoint behind, nor an empty list.
        let config = {
            let mut c = config;
            apply(&mut c, &plan()).unwrap();
            c
        };
        assert!(config.get("endpoints").is_none());
        // And a user's own endpoint stays.
        let mut own = base();
        own["endpoints"] = json!([{ "type": "wireguard", "tag": "mine" }]);
        apply(&mut own, &only).unwrap();
        apply(&mut own, &RoutingPlan::default()).unwrap();
        assert_eq!(tags(&own["endpoints"]), ["mine"]);
    }

    #[test]
    fn existing_exit_can_be_an_endpoint() {
        let mut config = base();
        config["endpoints"] = json!([{ "type": "wireguard", "tag": "connector-warp-out" }]);
        let p = RoutingPlan {
            exits: vec![RoutingExit {
                tag: exit_tag("warp"),
                country: None,
                outbound: ExitOutbound::Existing("connector-warp-out".into()),
            }],
            ..Default::default()
        };
        apply(&mut config, &p).unwrap();
        assert_eq!(config["route"]["final"], "exit-warp");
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
    fn blocked_in_region_wins_over_region_available_services_and_direct() {
        let mut p = plan();
        p.exits.push(exit("foreign", Some("DE")));
        p.blocked_in_region.domain_suffix = vec![
            ".ru".into(),
            ".xn--p1ai".into(),
            "vk.com".into(),
            "yandex.com".into(),
            "ozon.ru".into(),
            "gosuslugi.ru".into(),
        ];
        p.blocked_in_region.domain_keyword = vec!["vk".into(), "yandex".into()];
        p.blocked_in_region.ip_cidr = vec!["192.0.2.10".into(), "2001:db8::/32".into()];
        p.blocked_in_region.target = Some("exit-foreign".into());
        p.available_only_inside = vec![".ru".into(), "vk.com".into(), "ozon.ru".into()];
        // Services can't override blocked or Region matching.
        p.services = vec![ServiceRule {
            geosite: vec!["category-ru".into()],
            countries: vec![REGION_COUNTRY_CODE.into(), "DE".into()],
        }];

        let config = applied(&p);
        let rules = config["route"]["rules"].as_array().unwrap();
        let pos = |matcher: &dyn Fn(&Value) -> bool, what: &str| {
            rules
                .iter()
                .position(matcher)
                .unwrap_or_else(|| panic!("{what}: {rules:?}"))
        };
        let blocked_domain = pos(
            &|r| {
                r.get("outbound").and_then(Value::as_str) == Some("exit-foreign")
                    && is_generated_check(r, &["rule_set", "domain_suffix", "domain_keyword"])
            },
            "blocked domain",
        );
        let blocked_ip = pos(
            &|r| {
                r.get("outbound").and_then(Value::as_str) == Some("exit-foreign")
                    && is_generated_check(r, &["rule_set", "ip_cidr"])
            },
            "blocked ip",
        );
        let resolve = pos(
            &|r| r.get("action").and_then(Value::as_str) == Some("resolve"),
            "resolve",
        );
        let blocked_domain_rule = &rules[blocked_domain]["rules"][0];
        let suffixes = blocked_domain_rule["domain_suffix"].as_array().unwrap();
        for name in [
            "ru",
            "xn--p1ai",
            "vk.com",
            "yandex.com",
            "ozon.ru",
            "gosuslugi.ru",
        ] {
            assert!(suffixes.iter().any(|s| s.as_str() == Some(name)), "{name}");
        }
        assert!(suffixes.iter().any(|s| s.as_str() == Some("ru")));
        assert_eq!(rules[blocked_domain]["outbound"], "exit-foreign");
        assert!(blocked_domain < resolve, "blocked domain before resolve");
        assert!(resolve < blocked_ip, "resolve before blocked ip");
        assert!(
            blocked_ip
                < pos(
                    &|r| r.get("outbound").and_then(Value::as_str) == Some(DIRECT)
                        && json_list_is(r, "domain_suffix", REGION_DOMAIN_SUFFIXES),
                    "Region domain",
                )
        );
        let region_ip = pos(
            &|r| {
                r.get("outbound").and_then(Value::as_str) == Some(DIRECT)
                    && json_string_list_contains(r, "rule_set", REGION_GEOIP)
            },
            REGION_GEOIP,
        );
        assert!(blocked_ip < region_ip, "blocked ip before region ip");
        let services = pos(
            &|r| {
                r.get("outbound").and_then(Value::as_str) == Some("exit-country-ru")
                    || r.get("outbound").and_then(Value::as_str) == Some("exit-country-de")
            },
            "services",
        );
        assert!(blocked_domain < services && blocked_ip < services);
        let available = pos(
            &|r| {
                r.get("outbound").and_then(Value::as_str) == Some(DIRECT)
                    && is_generated_check(r, &["domain_suffix"])
            },
            "available",
        );
        // `available` search can pick blocked-less generated check only; if it found shipped
        // checks it would fail `!json_list_is`, which is fine; ordering against blocked checks
        // is the point.
        assert!(blocked_domain < available && blocked_ip < available);
    }

    #[test]
    fn available_only_inside_beats_region_but_blocked_still_wins() {
        let mut p = plan();
        p.available_only_inside = vec![
            ".ru".into(),
            ".xn--p1ai".into(),
            "vk.com".into(),
            "yandex.com".into(),
            "ozon.ru".into(),
            "gosuslugi.ru".into(),
        ];
        let config = applied(&p);
        let rules = config["route"]["rules"].as_array().unwrap();
        let available = rules.iter().position(|r| {
            r.get("outbound").and_then(Value::as_str) == Some(DIRECT)
                && is_generated_check(r, &["domain_suffix"])
        });
        let available_idx = available.unwrap_or_else(|| panic!("available check in {rules:?}"));
        let rendered = rules[available_idx]["rules"][0]["domain_suffix"]
            .as_array()
            .unwrap();
        for name in [
            "ru",
            "xn--p1ai",
            "vk.com",
            "yandex.com",
            "ozon.ru",
            "gosuslugi.ru",
        ] {
            assert!(rendered.iter().any(|s| s.as_str() == Some(name)), "{name}");
        }
        let shipped_ru = rules.iter().position(|r| {
            json_list_is(r, "domain_suffix", REGION_DOMAIN_SUFFIXES)
                && r.get("outbound").and_then(Value::as_str) == Some(DIRECT)
        });
        let shipped_geosite = rules.iter().position(|r| {
            json_string_list_contains(r, "rule_set", REGION_GEOSITE)
                && r.get("outbound").and_then(Value::as_str) == Some(DIRECT)
        });
        assert!(available_idx < shipped_ru.unwrap());
        assert!(available_idx < shipped_geosite.unwrap());
        let first_foreign = rules.iter().position(|r| {
            r.get("outbound")
                .and_then(Value::as_str)
                .is_some_and(|tag| tag.starts_with("exit-"))
        });
        assert!(available_idx < first_foreign.unwrap_or(usize::MAX));
        assert_ne!(rules[available_idx]["outbound"], "block");
    }

    #[test]
    fn region_gateway_retargets_region_checks_and_strips() {
        let mut p = plan();
        p.region_gateway = Some("ru-gateway".into());
        let mut config = base();
        config["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "type": "direct", "tag": "ru-gateway" }));
        let before = config.clone();
        apply(&mut config, &p).unwrap();
        let once = config.clone();
        let rules = config["route"]["rules"].as_array().unwrap();
        // Shipped `direct` checks aren't first for Region matching; generated checks route to
        // `region_gateway`, inserted before them.
        let first_region = rules.iter().position(|r| {
            r.get("type").and_then(Value::as_str) == Some("logical")
                && r.pointer("/rules/0/domain_suffix")
                    .and_then(Value::as_array)
                    .is_some_and(|suffixes| {
                        suffixes.len() == REGION_DOMAIN_SUFFIXES.len()
                            && REGION_DOMAIN_SUFFIXES
                                .iter()
                                .all(|suffix| suffixes.iter().any(|s| s.as_str() == Some(*suffix)))
                    })
                && r.get("outbound").and_then(Value::as_str) == Some("ru-gateway")
        });
        let first_shipped_direct = rules.iter().position(|r| {
            json_list_is(r, "domain_suffix", REGION_DOMAIN_SUFFIXES)
                && r.get("outbound").and_then(Value::as_str) == Some(DIRECT)
        });
        assert!(first_region.is_some() && first_region < first_shipped_direct);
        assert!(rules.iter().any(|r| {
            r.pointer("/rules/0")
                .is_some_and(|inner| inner == &json!({ "rule_set": [REGION_GEOSITE] }))
                && r.get("outbound").and_then(Value::as_str) == Some("ru-gateway")
        }));
        assert!(rules.iter().any(|r| {
            r.pointer("/rules/0")
                .is_some_and(|inner| inner == &json!({ "rule_set": [REGION_GEOIP] }))
                && r.get("outbound").and_then(Value::as_str) == Some("ru-gateway")
        }));
        apply(&mut config, &p).unwrap();
        assert_eq!(config, once, "reapply idempotent");
        apply(&mut config, &RoutingPlan::default()).unwrap();
        assert_eq!(config, before, "empty restores original");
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
    fn keeps_arbitrary_user_checks() {
        let mut config = base();
        let user_checks = [
            json!({ "domain_suffix": ["example.com"], "outbound": DIRECT }),
            json!({ "domain_keyword": ["example"], "outbound": DIRECT }),
            json!({ "rule_set": ["geosite-openai"], "outbound": DIRECT }),
            json!({ "ip_cidr": ["192.0.2.0/24"], "outbound": DIRECT }),
            json!({ "domain_suffix": ["example.net"], "outbound": DIRECT }),
            json!({ "domain_regex": ["^example"], "outbound": DIRECT }),
        ];
        {
            let rules = config["route"]["rules"].as_array_mut().unwrap();
            for check in &user_checks {
                rules.insert(2, check.clone());
            }
        }
        apply(&mut config, &plan()).unwrap();
        apply(&mut config, &RoutingPlan::default()).unwrap();
        let rules = config["route"]["rules"].as_array().unwrap();
        for check in &user_checks {
            assert!(rules.contains(check), "{check} in {rules:?}");
        }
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
    fn adds_sniff_and_direct_when_missing_and_skips_region_and_generic_countries() {
        let mut config = json!({
            "inbounds": [{ "type": "socks", "tag": "in", "listen_port": 1080 }],
            "outbounds": [{ "type": "block", "tag": "block" }]
        });
        let p = RoutingPlan {
            exits: vec![
                exit("region", Some(REGION_COUNTRY_CODE)),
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
        // Without the Region geosite in the config, DNS has no rule for it.
        assert!(!config["dns"].to_string().contains(REGION_GEOSITE));
    }

    #[test]
    fn blocked_and_available_validation_and_ordering_edges() {
        let mut bad = Vec::new();
        for name in [
            "",
            " ",
            "*.ru",
            "*.example.com",
            "1.2.3.4",
            "::1",
            "example.com/foo",
            "a b.ru",
            ".",
            "..",
            "ru.",
        ] {
            let mut p = plan();
            p.blocked_in_region.domain_suffix = vec![name.into()];
            bad.push(p);
            let mut p = plan();
            p.available_only_inside = vec![name.into()];
            bad.push(p);
        }
        for cidr in [
            "",
            "1.2.3.4/33",
            "1.2.3.4/-1",
            "1.2.3.4/24/1",
            "999.999.1.1",
            "foo",
            "1.2.3.4/abc",
            "2001:db8::1/129",
            "2001:db8::1/",
        ] {
            let mut p = plan();
            p.blocked_in_region.ip_cidr = vec![cidr.into()];
            bad.push(p);
        }
        for p in bad {
            assert!(p.validate().is_err(), "{p:?}");
        }

        let mut p = plan();
        p.blocked_in_region.domain_suffix = vec![".ru".into(), "vk.com".into()];
        p.blocked_in_region.domain_keyword = vec!["Gosuslugi".into()];
        p.blocked_in_region.ip_cidr = vec!["192.0.2.0/24".into(), "2001:db8::1".into()];
        p.blocked_in_region.domain_rule_sets = vec![REGION_GEOSITE.into()];
        p.blocked_in_region.ip_rule_sets = vec![REGION_GEOIP.into()];
        p.validate().unwrap();

        // Blocked target can be generated / connector / other foreign tags in `merge`, but never
        // direct, block, freedom, region gateway or empty.
        for target in [DIRECT, "block", "freedom", "", "  "] {
            let mut p = plan();
            p.blocked_in_region.target = Some(target.into());
            assert!(p.validate().is_err(), "{target:?}");
        }
        let mut p = plan();
        p.blocked_in_region.target = Some(DIRECT.into());
        assert!(p.validate().is_err());
        let mut p = plan();
        p.region_gateway = Some("exit-nl".into());
        p.blocked_in_region.target = Some("exit-nl".into());
        assert!(p.validate().is_err(), "blocked can't share Region target");
        let mut p = plan();
        p.region_gateway = Some("exit-nl".into());
        assert!(
            p.validate().is_err(),
            "region_gateway can't be generated exit-*"
        );
    }

    #[test]
    fn blocked_available_strip_reapply_replace_and_empty_restore() {
        let mut config = base();
        let original = config.clone();
        let mut p = plan();
        p.blocked_in_region.domain_suffix = vec!["vk.com".into(), ".ru".into()];
        p.blocked_in_region.domain_keyword = vec!["yandex".into()];
        p.blocked_in_region.ip_cidr = vec!["192.0.2.0/24".into()];
        p.blocked_in_region.ip_rule_sets = vec![REGION_GEOIP.into()];
        p.blocked_in_region.domain_rule_sets = vec![REGION_GEOSITE.into()];
        p.blocked_in_region.target = Some("exit-b".into());
        p.available_only_inside = vec!["ozon.ru".into(), "gosuslugi.ru".into()];
        apply(&mut config, &p).unwrap();
        let once = config.clone();
        apply(&mut config, &p).unwrap();
        assert_eq!(config, once);
        let mut other = p.clone();
        other.blocked_in_region.domain_suffix = vec!["ya.ru".into()];
        other.available_only_inside = vec!["vk.com".into()];
        apply(&mut config, &other).unwrap();
        let mut fresh = original.clone();
        apply(&mut fresh, &other).unwrap();
        assert_eq!(config, fresh, "replace old plan leaves no trace");
        let text = config.to_string();
        assert!(!text.contains("ozon.ru"), "{text}");
        assert!(!text.contains("gosuslugi.ru"), "{text}");
        assert!(!text.contains("Gosuslugi"), "{text}");
        apply(&mut config, &RoutingPlan::default()).unwrap();
        assert_eq!(config, original);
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
