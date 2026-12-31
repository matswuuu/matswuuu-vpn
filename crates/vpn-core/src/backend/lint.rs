//! Opt-in checks of xray and sing-box configs against what today's DPI cuts (see
//! docs/recommended-setup.md): VLESS + REALITY + XHTTP is the recommended shape; REALITY over raw
//! TCP (with or without `xtls-rprx-vision`) is legacy, stalled after the first ~16 KB on the
//! networks that matter.
//!
//! Nothing here runs on its own: `install` takes any config xray or sing-box accepts. The
//! checks run for `xray lint` / `sing-box lint`, `install --modern-only` and
//! [`lint_xray`] / [`lint_singbox`] callers. Some findings can be fixed without changing what
//! clients connect with ([`fix_xray`] / [`fix_singbox`]); the others (raw TCP, a foreign
//! REALITY site) need a new inbound and new client links, so they are only reported.
//!
//! Rules ([`LintRule`]):
//! - `raw-tcp-reality`: REALITY over raw TCP (no `allow_raw_tcp`).
//! - `raw-tcp-vision`: `xtls-rprx-vision` over raw TCP (no `allow_raw_tcp`).
//! - `xhttp-vision`: `xtls-rprx-vision` on XHTTP, which doesn't carry it over TLS/REALITY.
//! - `mux-over-xhttp`: Mux.Cool / sing-box multiplex on XHTTP, which multiplexes itself (XMUX).
//! - `foreign-sni`: a REALITY inbound borrowing a foreign site (with `reject_foreign_sni`).
//! - `go-fingerprint`: uTLS fingerprint `go`, Go's own TLS stack, which gives proxies away.
//! - `as-is-with-ip-rules`: xray `domainStrategy` `AsIs` with IP rules, which then never see
//!   the address of a domain destination.
//! - `sniffing-disabled`: a proxy inbound without sniffing, so domain rules see bare IPs.

use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use vpn_i18n::tr;

use super::json::text;
use super::self_steal::{is_loopback_host, loopback_port};
use super::singbox::SingBoxServerSettings;
use super::template::{AUTO_REALITY_TARGET, SELF_STEAL_REALITY_TARGET};
use super::xray::{XrayServerSettings, VISION_FLOW};
use super::DEFAULT_FINGERPRINT;
use crate::error::{config_err, BackendError};

/// What the checks tolerate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LintOptions {
    /// Accept REALITY and `xtls-rprx-vision` over raw TCP (the legacy templates).
    pub allow_raw_tcp: bool,
    /// Strict self-steal: every REALITY inbound must borrow its handshake from the own site
    /// on loopback (or the self-steal placeholder), never a foreign one.
    pub reject_foreign_sni: bool,
}

/// One check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LintRule {
    RawTcpReality,
    RawTcpVision,
    XhttpVision,
    MuxOverXhttp,
    ForeignSni,
    GoFingerprint,
    AsIsWithIpRules,
    SniffingDisabled,
}

impl LintRule {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RawTcpReality => "raw-tcp-reality",
            Self::RawTcpVision => "raw-tcp-vision",
            Self::XhttpVision => "xhttp-vision",
            Self::MuxOverXhttp => "mux-over-xhttp",
            Self::ForeignSni => "foreign-sni",
            Self::GoFingerprint => "go-fingerprint",
            Self::AsIsWithIpRules => "as-is-with-ip-rules",
            Self::SniffingDisabled => "sniffing-disabled",
        }
    }

    /// Whether [`fix_xray`] / [`fix_singbox`] repair it without changing client links.
    pub fn fixable(self) -> bool {
        !matches!(
            self,
            Self::RawTcpReality | Self::RawTcpVision | Self::ForeignSni | Self::GoFingerprint
        )
    }
}

impl fmt::Display for LintRule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A problem found in a config.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LintFinding {
    pub rule: LintRule,
    /// Where: `inbound "vless-reality"`, `outbound "proxy"`, `routing`, `route`.
    pub location: String,
    pub message: String,
    /// Whether `--fix` repairs it (see [`LintRule::fixable`]).
    pub fixable: bool,
}

impl LintFinding {
    fn new(rule: LintRule, location: String, message: String) -> Self {
        Self {
            rule,
            location,
            message,
            fixable: rule.fixable(),
        }
    }
}

impl fmt::Display for LintFinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {} [{}]", self.location, self.message, self.rule)
    }
}

/// `Ok` without findings, else an error listing them.
pub fn check(findings: &[LintFinding]) -> Result<(), BackendError> {
    if findings.is_empty() {
        return Ok(());
    }
    let lines: Vec<String> = findings.iter().map(ToString::to_string).collect();
    Err(config_err(tr!(
        "the config fails the modern-only checks (see `lint`):\n{}",
        lines.join("\n")
    )))
}

/// Where a template stands (see the template tables in docs/).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TemplateKind {
    /// Every user inbound is VLESS + REALITY + XHTTP, and the checks pass.
    Recommended,
    /// Other transports and protocols (gRPC, WebSocket, Shadowsocks, Hysteria2, ...), or no
    /// user inbound at all (relays, exits, split routing): explicit opt-in.
    Alternative,
    /// REALITY or `xtls-rprx-vision` over raw TCP.
    Legacy,
}

fn kind_of(findings: &[LintFinding], all_recommended: bool) -> TemplateKind {
    if findings
        .iter()
        .any(|f| matches!(f.rule, LintRule::RawTcpReality | LintRule::RawTcpVision))
    {
        TemplateKind::Legacy
    } else if all_recommended && findings.is_empty() {
        TemplateKind::Recommended
    } else {
        TemplateKind::Alternative
    }
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// Go's own TLS stack (what an empty xray fingerprint also means for some cores), in any case
/// and with stray whitespace.
pub fn is_go_fingerprint(fp: &str) -> bool {
    fp.trim().eq_ignore_ascii_case("go")
}

fn array<'a>(v: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    v.get(key).and_then(Value::as_array).into_iter().flatten()
}

fn array_mut<'a>(v: &'a mut Value, key: &str) -> impl Iterator<Item = &'a mut Value> {
    v.get_mut(key)
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
}

/// Inbounds managed by connectors: re-applying a connector rewrites them, so findings there
/// can't be fixed for good.
fn is_connector(endpoint: &Value) -> bool {
    str_of(endpoint, "tag").starts_with("connector-")
}

fn location(kind: &str, endpoint: &Value) -> String {
    format!("{kind} {:?}", str_of(endpoint, "tag"))
}

/// Whether a REALITY target is the own site: loopback, or the self-steal placeholder.
fn own_site(target: &str) -> bool {
    target == SELF_STEAL_REALITY_TARGET || loopback_port(target).is_some()
}

fn foreign_sni(kind: &str, endpoint: &Value, site: &str) -> LintFinding {
    let site = if site == AUTO_REALITY_TARGET {
        tr!("a site probed on install")
    } else {
        site.to_string()
    };
    LintFinding::new(
        LintRule::ForeignSni,
        location(kind, endpoint),
        tr!("REALITY borrows the TLS handshake of {site}, not of the own site; use self-steal (an own domain with its site on 127.0.0.1)"),
    )
}

fn raw_tcp_reality(kind: &str, endpoint: &Value, protocol: &str) -> LintFinding {
    LintFinding::new(
        LintRule::RawTcpReality,
        location(kind, endpoint),
        tr!("{protocol} + REALITY over raw TCP is cut by DPI after the first ~16 KB; use VLESS + REALITY + XHTTP (or allow raw TCP for this legacy setup)"),
    )
}

fn raw_tcp_vision(kind: &str, endpoint: &Value) -> LintFinding {
    LintFinding::new(
        LintRule::RawTcpVision,
        location(kind, endpoint),
        tr!("{VISION_FLOW} over raw TCP is not enough against today's DPI; use VLESS + REALITY + XHTTP (without a flow), or allow raw TCP for this legacy setup"),
    )
}

fn xhttp_vision(kind: &str, endpoint: &Value) -> LintFinding {
    LintFinding::new(
        LintRule::XhttpVision,
        location(kind, endpoint),
        tr!("XHTTP does not carry {VISION_FLOW} over TLS/REALITY; drop the flow"),
    )
}

fn mux_over_xhttp(kind: &str, endpoint: &Value) -> LintFinding {
    LintFinding::new(
        LintRule::MuxOverXhttp,
        location(kind, endpoint),
        tr!("XHTTP multiplexes by itself (XMUX); turn the legacy mux off"),
    )
}

fn go_fingerprint(kind: &str, endpoint: &Value, fp: &str) -> LintFinding {
    LintFinding::new(
        LintRule::GoFingerprint,
        location(kind, endpoint),
        tr!("TLS fingerprint {fp:?} is Go's own TLS stack, which gives the proxy away; use a browser's, e.g. \"{DEFAULT_FINGERPRINT}\""),
    )
}

fn sniffing_disabled(location: String) -> LintFinding {
    LintFinding::new(
        LintRule::SniffingDisabled,
        location,
        tr!("sniffing is off, so routing sees bare addresses instead of domains; enable it (http, tls, quic)"),
    )
}

// ---- xray ------------------------------------------------------------------------------------

/// Protocols of xray inbounds that carry user traffic.
const XRAY_PROXY_INBOUNDS: [&str; 4] = ["vless", "vmess", "trojan", "shadowsocks"];

/// The network of an xray endpoint, with aliases folded: `raw` (also `tcp`, the default),
/// `xhttp` (also `splithttp`), or as written.
fn xray_network(endpoint: &Value) -> String {
    let network = endpoint
        .pointer("/streamSettings/network")
        .and_then(Value::as_str)
        .unwrap_or("raw")
        .trim()
        .to_ascii_lowercase();
    match network.as_str() {
        "" | "tcp" | "raw" => "raw".into(),
        "splithttp" => "xhttp".into(),
        _ => network,
    }
}

fn xray_security(endpoint: &Value) -> &str {
    endpoint
        .pointer("/streamSettings/security")
        .and_then(Value::as_str)
        .unwrap_or("none")
}

/// The flows of an xray inbound's clients or an outbound's users (flat `settings.flow` or
/// legacy `vnext[].users[]`).
fn xray_flows(endpoint: &Value) -> Vec<&str> {
    let Some(settings) = endpoint.get("settings") else {
        return Vec::new();
    };
    let mut flows: Vec<&str> = array(settings, "clients")
        .chain(array(settings, "vnext").flat_map(|v| array(v, "users")))
        .filter_map(|u| u.get("flow").and_then(Value::as_str))
        .collect();
    flows.extend(settings.get("flow").and_then(Value::as_str));
    flows.retain(|f| !f.is_empty());
    flows
}

fn is_vision(flow: &str) -> bool {
    flow.starts_with(VISION_FLOW)
}

fn xray_fingerprint(endpoint: &Value) -> Option<&str> {
    [
        "/streamSettings/realitySettings/fingerprint",
        "/streamSettings/tlsSettings/fingerprint",
    ]
    .iter()
    .find_map(|p| endpoint.pointer(p).and_then(Value::as_str))
}

/// Whether xray routing has rules matching addresses (`ip`), which under `AsIs` never see
/// the address of a domain destination.
fn xray_has_ip_rules(config: &Value) -> bool {
    config
        .pointer("/routing/rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|r| match r.get("ip") {
            Some(Value::Array(items)) => !items.is_empty(),
            Some(Value::String(s)) => !s.is_empty(),
            _ => false,
        })
}

fn xray_domain_strategy(config: &Value) -> &str {
    config
        .pointer("/routing/domainStrategy")
        .and_then(Value::as_str)
        .unwrap_or("AsIs")
}

/// The checks (see the [module docs](self)) on an xray config, a template or an installed
/// one.
pub fn lint_xray(config: &Value, options: &LintOptions) -> Vec<LintFinding> {
    let mut findings = Vec::new();
    for (kind, list) in [("inbound", "inbounds"), ("outbound", "outbounds")] {
        for endpoint in array(config, list) {
            let protocol = str_of(endpoint, "protocol");
            let network = xray_network(endpoint);
            let security = xray_security(endpoint);
            let vision = xray_flows(endpoint).into_iter().any(is_vision);
            let raw = network == "raw";
            if raw && security == "reality" && !options.allow_raw_tcp {
                findings.push(raw_tcp_reality(kind, endpoint, protocol));
            }
            if vision && raw && !options.allow_raw_tcp {
                findings.push(raw_tcp_vision(kind, endpoint));
            }
            if vision && network == "xhttp" && security != "none" {
                findings.push(xhttp_vision(kind, endpoint));
            }
            if network == "xhttp"
                && endpoint.pointer("/mux/enabled").and_then(Value::as_bool) == Some(true)
            {
                findings.push(mux_over_xhttp(kind, endpoint));
            }
            if let Some(fp) = xray_fingerprint(endpoint).filter(|f| is_go_fingerprint(f)) {
                findings.push(go_fingerprint(kind, endpoint, fp));
            }
            if kind == "inbound" && security == "reality" && options.reject_foreign_sni {
                let reality = endpoint.pointer("/streamSettings/realitySettings");
                let target = text(reality.and_then(|r| r.get("target").or_else(|| r.get("dest"))));
                if !own_site(&target) {
                    findings.push(foreign_sni(kind, endpoint, &target));
                }
            }
            if kind == "inbound"
                && XRAY_PROXY_INBOUNDS.contains(&protocol)
                && !is_connector(endpoint)
                && endpoint
                    .pointer("/sniffing/enabled")
                    .and_then(Value::as_bool)
                    != Some(true)
            {
                findings.push(sniffing_disabled(location(kind, endpoint)));
            }
        }
    }
    let strategy = xray_domain_strategy(config);
    if strategy.eq_ignore_ascii_case("AsIs") && xray_has_ip_rules(config) {
        findings.push(LintFinding::new(
            LintRule::AsIsWithIpRules,
            "routing".into(),
            tr!("domainStrategy {strategy:?} with IP rules (geoip, CIDRs): rules never see the address of a domain destination; use \"IPOnDemand\""),
        ));
    }
    findings
}

/// The sniffing every shipped template has, and the app's own xray configs: what the
/// `sniffing-disabled` check expects and [`fix_xray`] fills in.
pub fn sniffing() -> Value {
    json!({ "enabled": true, "destOverride": ["http", "tls", "quic"] })
}

/// Repair the fixable findings of an xray config in place (see [`LintRule::fixable`]): enable
/// sniffing, `IPOnDemand` with IP rules, no mux or vision on XHTTP, and flatten legacy
/// `settings.vnext` / `settings.servers` outbounds into flat `settings`. `go` fingerprints are rejected, not
/// converted. Returns what changed, one line each; nothing for a clean config.
pub fn fix_xray(config: &mut Value) -> Vec<String> {
    let mut fixed = normalize_xray_outbounds(config);
    for (kind, list) in [("inbound", "inbounds"), ("outbound", "outbounds")] {
        for endpoint in array_mut(config, list) {
            let at = location(kind, endpoint);
            let network = xray_network(endpoint);
            let security = xray_security(endpoint);
            if network == "xhttp" && security != "none" && drop_xray_vision(endpoint) {
                fixed.push(tr!("{at}: dropped {VISION_FLOW}"));
            }
            if network == "xhttp" {
                if let Some(obj) = endpoint.as_object_mut() {
                    if obj
                        .get("mux")
                        .and_then(|m| m.get("enabled"))
                        .and_then(Value::as_bool)
                        == Some(true)
                    {
                        obj.remove("mux");
                        fixed.push(tr!("{at}: removed mux"));
                    }
                }
            }
            let protocol = str_of(endpoint, "protocol");
            if kind == "inbound"
                && XRAY_PROXY_INBOUNDS.contains(&protocol)
                && !is_connector(endpoint)
                && endpoint
                    .pointer("/sniffing/enabled")
                    .and_then(Value::as_bool)
                    != Some(true)
            {
                match endpoint.get_mut("sniffing").and_then(Value::as_object_mut) {
                    Some(s) => {
                        s.insert("enabled".into(), json!(true));
                        let empty = s
                            .get("destOverride")
                            .and_then(Value::as_array)
                            .is_none_or(Vec::is_empty);
                        if empty {
                            s.insert("destOverride".into(), sniffing()["destOverride"].clone());
                        }
                    }
                    None => endpoint["sniffing"] = sniffing(),
                }
                fixed.push(tr!("{at}: enabled sniffing"));
            }
        }
    }
    if xray_domain_strategy(config).eq_ignore_ascii_case("AsIs") && xray_has_ip_rules(config) {
        config["routing"]["domainStrategy"] = json!("IPOnDemand");
        fixed.push(tr!("routing: domainStrategy set to IPOnDemand"));
    }
    fixed
}

/// Outbound protocols whose legacy `settings.servers[]` form xray 26.12 rejects (flat
/// `settings` since).
const XRAY_SERVERS_OUTBOUNDS: [&str; 4] = ["socks", "http", "trojan", "shadowsocks"];

/// Normalize legacy `settings.vnext` (VLESS, VMess) and `settings.servers` (SOCKS, HTTP,
/// Trojan, Shadowsocks) outbounds into flat `settings`, which xray 26.12 requires, expanding
/// multiple servers / users into separate outbound items. Flat outbounds and unrelated
/// protocols stay untouched; a malformed legacy block is reported instead of being dropped.
fn normalize_xray_outbounds(config: &mut Value) -> Vec<String> {
    // korsai-ignore[untyped-json]: xray configs mix arbitrary protocol payloads; legacy outbounds are detected before typed settings parsing
    let Some(outbounds) = config.get_mut("outbounds").and_then(Value::as_array_mut) else {
        return Vec::new();
    };
    let mut normalized = Vec::with_capacity(outbounds.len());
    let mut messages = Vec::new();
    for outbound in std::mem::take(outbounds) {
        let protocol = str_of(&outbound, "protocol");
        let legacy = match outbound.get("settings") {
            Some(s) if matches!(protocol, "vless" | "vmess") && s.get("vnext").is_some() => {
                Some(("settings.vnext", flat_vnext(s)))
            }
            Some(s) if XRAY_SERVERS_OUTBOUNDS.contains(&protocol) && s.get("servers").is_some() => {
                Some(("settings.servers", flat_servers(protocol, s)))
            }
            _ => None,
        };
        let Some((what, parsed)) = legacy else {
            normalized.push(outbound);
            continue;
        };
        let tag = str_of(&outbound, "tag").to_string();
        match parsed {
            Ok(endpoints) => {
                let count = endpoints.len();
                for (i, endpoint) in endpoints.into_iter().enumerate() {
                    let mut item = outbound.clone();
                    if let Some(obj) = item.as_object_mut() {
                        obj.insert("settings".into(), endpoint);
                        if i > 0 {
                            obj.insert("tag".into(), json!(format!("{tag}-{i}")));
                        }
                    }
                    normalized.push(item);
                }
                messages.push(tr!(
                    "outbound {:?}: flattened {} into {} outbound(s)",
                    tag,
                    what,
                    count
                ));
            }
            Err(e) => {
                messages.push(tr!("outbound {:?}: {}", tag, e.to_string()));
                normalized.push(outbound);
            }
        }
    }
    *outbounds = normalized;
    messages
}

/// Flat `settings` for each endpoint of a legacy `settings.vnext[].users[]`.
fn flat_vnext(settings: &Value) -> Result<Vec<Value>, BackendError> {
    let super::xray::OutboundEndpoints(endpoints) =
        super::xray::OutboundEndpoints::parse(settings)?;
    Ok(endpoints.into_iter().map(|e| json!(e)).collect())
}

/// Flat `settings` for each endpoint of a legacy `settings.servers[]`: the server's own keys
/// (and the other keys of `settings`); SOCKS and HTTP servers also take one of their
/// `users[]` (`user`, `pass`, `level`, `email`) each.
fn flat_servers(protocol: &str, settings: &Value) -> Result<Vec<Value>, BackendError> {
    let servers = super::xray::required_array(
        settings.get("servers").and_then(Value::as_array),
        "servers",
        "outbound settings",
    )?;
    let mut rest = settings.as_object().cloned().unwrap_or_default();
    rest.remove("servers");
    let mut flat = Vec::new();
    for server in servers {
        let server = server
            .as_object()
            .ok_or_else(|| config_err(tr!("outbound settings must be an object")))?;
        let mut base = rest.clone();
        for (k, v) in server.iter().filter(|(k, _)| k.as_str() != "users") {
            base.insert(k.clone(), v.clone());
        }
        let users = server
            .get("users")
            .and_then(Value::as_array)
            .filter(|u| !u.is_empty() && matches!(protocol, "socks" | "http"));
        let Some(users) = users else {
            flat.push(Value::Object(base));
            continue;
        };
        for user in users {
            let user = user
                .as_object()
                .ok_or_else(|| config_err(tr!("outbound settings must be an object")))?;
            let mut item = base.clone();
            for (k, v) in user {
                item.insert(k.clone(), v.clone());
            }
            flat.push(Value::Object(item));
        }
    }
    Ok(flat)
}

/// Drop vision flows from an xray endpoint's users; whether there were any.
fn drop_xray_vision(endpoint: &mut Value) -> bool {
    let Some(settings) = endpoint.get_mut("settings") else {
        return false;
    };
    let mut dropped = false;
    let mut strip = |user: &mut Value| {
        if let Some(obj) = user.as_object_mut() {
            if obj
                .get("flow")
                .and_then(Value::as_str)
                .is_some_and(is_vision)
            {
                obj.remove("flow");
                dropped = true;
            }
        }
    };
    strip(settings);
    for user in array_mut(settings, "clients") {
        strip(user);
    }
    for server in array_mut(settings, "vnext") {
        for user in array_mut(server, "users") {
            strip(user);
        }
    }
    dropped
}

/// Whether an xray inbound is VLESS + REALITY + XHTTP.
fn xray_recommended(inbound: &Value) -> bool {
    str_of(inbound, "protocol") == "vless"
        && xray_network(inbound) == "xhttp"
        && xray_security(inbound) == "reality"
}

/// Where an xray template stands; see [`TemplateKind`].
pub fn classify_xray(config: &Value) -> TemplateKind {
    let users: Vec<&Value> = array(config, "inbounds")
        .filter(|i| XRAY_PROXY_INBOUNDS.contains(&str_of(i, "protocol")))
        .collect();
    let all = !users.is_empty() && users.iter().all(|i| xray_recommended(i));
    kind_of(&lint_xray(config, &LintOptions::default()), all)
}

// ---- sing-box --------------------------------------------------------------------------------

/// Types of sing-box inbounds that carry user traffic.
const SINGBOX_PROXY_INBOUNDS: [&str; 7] = [
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria2",
    "tuic",
    "naive",
];

/// Types that may run over a V2Ray transport (raw TCP when it has none).
const SINGBOX_STREAM_TYPES: [&str; 3] = ["vless", "vmess", "trojan"];

fn singbox_transport(endpoint: &Value) -> &str {
    endpoint
        .pointer("/transport/type")
        .and_then(Value::as_str)
        .unwrap_or("raw")
}

fn singbox_reality(endpoint: &Value) -> bool {
    endpoint
        .pointer("/tls/reality/enabled")
        .and_then(Value::as_bool)
        == Some(true)
}

fn singbox_tls(endpoint: &Value) -> bool {
    endpoint.pointer("/tls/enabled").and_then(Value::as_bool) == Some(true)
}

/// The flows of a sing-box inbound's users or an outbound.
fn singbox_flows(endpoint: &Value) -> Vec<&str> {
    let mut flows: Vec<&str> = array(endpoint, "users")
        .filter_map(|u| u.get("flow").and_then(Value::as_str))
        .collect();
    flows.extend(endpoint.get("flow").and_then(Value::as_str));
    flows.retain(|f| !f.is_empty());
    flows
}

/// Whether sing-box sniffs: a `sniff` route rule, or a (legacy) inbound `sniff`.
fn singbox_sniffs(config: &Value) -> bool {
    config
        .pointer("/route/rules")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|r| str_of(r, "action") == "sniff")
        || array(config, "inbounds").any(|i| i.get("sniff").and_then(Value::as_bool) == Some(true))
}

fn singbox_needs_sniffing(config: &Value) -> bool {
    array(config, "inbounds")
        .any(|i| SINGBOX_PROXY_INBOUNDS.contains(&str_of(i, "type")) && !is_connector(i))
        && !singbox_sniffs(config)
}

/// The checks (see the [module docs](self)) on a sing-box config, a template or an installed
/// one. `domainStrategy` has no sing-box counterpart here: split routing inserts its own
/// `resolve` rules.
pub fn lint_singbox(config: &Value, options: &LintOptions) -> Vec<LintFinding> {
    let mut findings = Vec::new();
    for (kind, list) in [("inbound", "inbounds"), ("outbound", "outbounds")] {
        for endpoint in array(config, list) {
            let protocol = str_of(endpoint, "type");
            let transport = singbox_transport(endpoint);
            let raw = SINGBOX_STREAM_TYPES.contains(&protocol) && transport == "raw";
            let vision = singbox_flows(endpoint).into_iter().any(is_vision);
            if raw && singbox_reality(endpoint) && !options.allow_raw_tcp {
                findings.push(raw_tcp_reality(kind, endpoint, protocol));
            }
            if vision && raw && !options.allow_raw_tcp {
                findings.push(raw_tcp_vision(kind, endpoint));
            }
            if vision && transport == "xhttp" && singbox_tls(endpoint) {
                findings.push(xhttp_vision(kind, endpoint));
            }
            if transport == "xhttp"
                && endpoint
                    .pointer("/multiplex/enabled")
                    .and_then(Value::as_bool)
                    == Some(true)
            {
                findings.push(mux_over_xhttp(kind, endpoint));
            }
            if let Some(fp) = endpoint
                .pointer("/tls/utls/fingerprint")
                .and_then(Value::as_str)
                .filter(|f| is_go_fingerprint(f))
            {
                findings.push(go_fingerprint(kind, endpoint, fp));
            }
            if kind == "inbound" && singbox_reality(endpoint) && options.reject_foreign_sni {
                let server = text(endpoint.pointer("/tls/reality/handshake/server"));
                if server != SELF_STEAL_REALITY_TARGET && !is_loopback_host(&server) {
                    findings.push(foreign_sni(kind, endpoint, &server));
                }
            }
        }
    }
    if singbox_needs_sniffing(config) {
        findings.push(sniffing_disabled("route".into()));
    }
    findings
}

/// Repair the fixable findings of a sing-box config in place, as [`fix_xray`]: a `sniff`
/// rule first, no multiplex or vision on XHTTP. (`go` fingerprints are rejected, not converted.)
pub fn fix_singbox(config: &mut Value) -> Vec<String> {
    let mut fixed = Vec::new();
    let needs_sniffing = singbox_needs_sniffing(config);
    for (kind, list) in [("inbound", "inbounds"), ("outbound", "outbounds")] {
        for endpoint in array_mut(config, list) {
            let at = location(kind, endpoint);
            let xhttp = singbox_transport(endpoint) == "xhttp";
            if xhttp && singbox_tls(endpoint) {
                let mut dropped = false;
                let mut strip = |user: &mut Value| {
                    if let Some(obj) = user.as_object_mut() {
                        if obj
                            .get("flow")
                            .and_then(Value::as_str)
                            .is_some_and(is_vision)
                        {
                            obj.remove("flow");
                            dropped = true;
                        }
                    }
                };
                strip(endpoint);
                for user in array_mut(endpoint, "users") {
                    strip(user);
                }
                if dropped {
                    fixed.push(tr!("{at}: dropped {VISION_FLOW}"));
                }
            }
            if xhttp {
                if let Some(obj) = endpoint.as_object_mut() {
                    if obj
                        .get("multiplex")
                        .and_then(|m| m.get("enabled"))
                        .and_then(Value::as_bool)
                        == Some(true)
                    {
                        obj.remove("multiplex");
                        fixed.push(tr!("{at}: removed multiplex"));
                    }
                }
            }
        }
    }
    if needs_sniffing {
        if !config.get("route").is_some_and(Value::is_object) {
            config["route"] = json!({});
        }
        let route = &mut config["route"];
        if !route.get("rules").is_some_and(Value::is_array) {
            route["rules"] = json!([]);
        }
        if let Some(rules) = route["rules"].as_array_mut() {
            rules.insert(0, json!({ "action": "sniff" }));
        }
        fixed.push(tr!("route: added a sniff rule first"));
    }
    fixed
}

fn singbox_recommended(inbound: &Value) -> bool {
    str_of(inbound, "type") == "vless"
        && singbox_transport(inbound) == "xhttp"
        && singbox_reality(inbound)
}

/// Where a sing-box template stands; see [`TemplateKind`].
pub fn classify_singbox(config: &Value) -> TemplateKind {
    let users: Vec<&Value> = array(config, "inbounds")
        .filter(|i| SINGBOX_PROXY_INBOUNDS.contains(&str_of(i, "type")))
        .collect();
    let all = !users.is_empty() && users.iter().all(|i| singbox_recommended(i));
    kind_of(&lint_singbox(config, &LintOptions::default()), all)
}

impl XrayServerSettings {
    /// The checks of [`lint_xray`] on these settings.
    pub fn lint(&self, options: &LintOptions) -> Vec<LintFinding> {
        lint_xray(self.config(), options)
    }

    /// Repair the fixable findings (see [`fix_xray`]); returns what changed.
    pub fn fix_lint(&mut self) -> Vec<String> {
        fix_xray(self.config_mut())
    }
}

impl SingBoxServerSettings {
    /// The checks of [`lint_singbox`] on these settings.
    pub fn lint(&self, options: &LintOptions) -> Vec<LintFinding> {
        lint_singbox(self.config(), options)
    }

    /// Repair the fixable findings (see [`fix_singbox`]); returns what changed.
    pub fn fix_lint(&mut self) -> Vec<String> {
        fix_singbox(self.config_mut())
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn rules(findings: &[LintFinding]) -> Vec<LintRule> {
        findings.iter().map(|f| f.rule).collect()
    }

    fn xray_inbound(network: &str, security: &str, flow: Option<&str>) -> Value {
        let mut client = json!({ "id": "u", "email": "a" });
        if let Some(flow) = flow {
            client["flow"] = json!(flow);
        }
        json!({
            "tag": "in",
            "port": 443,
            "protocol": "vless",
            "settings": { "clients": [client], "decryption": "none" },
            "streamSettings": {
                "network": network,
                "security": security,
                "realitySettings": { "target": "dl.google.com:443", "serverNames": ["dl.google.com"] }
            },
            "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
        })
    }

    fn xray(inbounds: Vec<Value>) -> Value {
        json!({
            "inbounds": inbounds,
            "outbounds": [{ "tag": "direct", "protocol": "freedom" }],
            "routing": { "domainStrategy": "IPOnDemand", "rules": [
                { "type": "field", "ip": ["geoip:private"], "outboundTag": "block" }
            ] }
        })
    }

    #[test]
    fn xray_raw_tcp_reality_and_vision_are_legacy() {
        let lint = |c: &Value, allow| {
            rules(&lint_xray(
                c,
                &LintOptions {
                    allow_raw_tcp: allow,
                    ..Default::default()
                },
            ))
        };
        for network in ["raw", "tcp", "RAW", ""] {
            let config = xray(vec![xray_inbound(network, "reality", Some(VISION_FLOW))]);
            assert_eq!(
                lint(&config, false),
                [LintRule::RawTcpReality, LintRule::RawTcpVision],
                "{network:?}"
            );
            assert!(lint(&config, true).is_empty(), "{network:?}");
        }
        // No network at all is raw TCP too; so is vision over TLS.
        let mut bare = xray_inbound("raw", "reality", None);
        bare["streamSettings"]
            .as_object_mut()
            .unwrap()
            .remove("network");
        assert_eq!(lint(&xray(vec![bare]), false), [LintRule::RawTcpReality]);
        let tls = xray(vec![xray_inbound("raw", "tls", Some(VISION_FLOW))]);
        assert_eq!(lint(&tls, false), [LintRule::RawTcpVision]);
        // Trojan over raw TCP + REALITY as well.
        let mut trojan = xray_inbound("raw", "reality", None);
        trojan["protocol"] = json!("trojan");
        let findings = lint_xray(&xray(vec![trojan]), &LintOptions::default());
        assert_eq!(rules(&findings), [LintRule::RawTcpReality]);
        assert!(findings[0].message.contains("trojan"));
        assert!(!findings[0].fixable);
        // An outbound (e.g. an entry server's) is checked like an inbound.
        let mut config = xray(vec![xray_inbound("xhttp", "reality", None)]);
        config["outbounds"] = json!([{
            "tag": "proxy", "protocol": "vless",
            "settings": { "address": "x", "port": 443, "id": "u", "flow": VISION_FLOW },
            "streamSettings": { "network": "tcp", "security": "reality",
                "realitySettings": { "fingerprint": "chrome" } }
        }]);
        let findings = lint_xray(&config, &LintOptions::default());
        assert_eq!(
            rules(&findings),
            [LintRule::RawTcpReality, LintRule::RawTcpVision]
        );
        assert_eq!(findings[0].location, "outbound \"proxy\"");
    }

    #[test]
    fn xray_xhttp_reality_is_clean_but_takes_no_vision_or_mux() {
        let clean = xray(vec![xray_inbound("xhttp", "reality", None)]);
        assert!(lint_xray(&clean, &LintOptions::default()).is_empty());
        assert!(lint_xray(
            &xray(vec![xray_inbound("splithttp", "reality", None)]),
            &LintOptions::default()
        )
        .is_empty());

        let mut config = xray(vec![xray_inbound("xhttp", "reality", Some(VISION_FLOW))]);
        config["outbounds"] = json!([{
            "tag": "proxy", "protocol": "vless", "mux": { "enabled": true },
            "settings": { "address": "x", "port": 443, "id": "u", "flow": VISION_FLOW },
            "streamSettings": { "network": "xhttp", "security": "reality",
                "realitySettings": { "fingerprint": "Go " } }
        }]);
        assert_eq!(
            rules(&lint_xray(&config, &LintOptions::default())),
            [
                LintRule::XhttpVision,
                LintRule::XhttpVision,
                LintRule::MuxOverXhttp,
                LintRule::GoFingerprint
            ]
        );
        let fixed = fix_xray(&mut config);
        assert_eq!(fixed.len(), 3, "{fixed:?}");
        assert_eq!(
            rules(&lint_xray(&config, &LintOptions::default())),
            [LintRule::GoFingerprint], // rejected `go`, never silently converted to chrome
        );
        assert!(config["inbounds"][0]["settings"]["clients"][0]
            .get("flow")
            .is_none());
        assert!(config["outbounds"][0]["settings"].get("flow").is_none());
        assert!(config["outbounds"][0].get("mux").is_none());
        assert_eq!(
            config["outbounds"][0]["streamSettings"]["realitySettings"]["fingerprint"],
            "Go " // invalid value left in place; rejected, not converted
        );
        // Fixing again changes nothing further; `go` remains rejected, not converted.
        let before = config.clone();
        assert!(fix_xray(&mut config).is_empty());
        assert_eq!(config, before);
    }

    #[test]
    fn legacy_vnext_outbounds_are_flattened_and_expanded() {
        let mut config = json!({
            "inbounds": [],
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "mux": { "enabled": false },
                "settings": {
                    "vnext": [
                        {
                            "address": "a.example.com",
                            "port": 443,
                            "users": [
                                { "id": "u1", "encryption": "none", "flow": VISION_FLOW },
                                { "id": "u2", "encryption": "none" }
                            ]
                        },
                        {
                            "address": "b.example.com",
                            "port": 8443,
                            "users": [{ "id": "u3", "encryption": "none" }]
                        }
                    ]
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "xhttpSettings": { "path": "/x", "mode": "auto" },
                    "realitySettings": { "fingerprint": "chrome", "publicKey": "PUBKEY" }
                }
            }, { "tag": "direct", "protocol": "freedom" }]
        });
        // Legacy flows are still seen by lint before normalization.
        assert_eq!(
            rules(&lint_xray(&config, &LintOptions::default())),
            [LintRule::XhttpVision]
        );
        let fixed = fix_xray(&mut config);
        assert_eq!(fixed.len(), 2, "{fixed:?}"); // vision dropped + vnext flattened
        let outbounds = config["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 4); // 3 endpoints + direct
        for (i, (tag, addr, port, id)) in [
            ("proxy", "a.example.com", 443, "u1"),
            ("proxy-1", "a.example.com", 443, "u2"),
            ("proxy-2", "b.example.com", 8443, "u3"),
        ]
        .iter()
        .enumerate()
        {
            let o = &outbounds[i];
            assert_eq!(o["tag"], *tag);
            assert_eq!(o["protocol"], "vless");
            assert_eq!(o["settings"]["address"], *addr);
            assert_eq!(o["settings"]["port"], *port);
            assert_eq!(o["settings"]["id"], *id);
            assert!(o["settings"].get("vnext").is_none());
            assert_eq!(o["mux"], json!({ "enabled": false }));
            assert_eq!(o["streamSettings"], outbounds[0]["streamSettings"]);
        }
        assert!(outbounds[0]["settings"].get("flow").is_none());
        assert_eq!(outbounds[3]["protocol"], "freedom");
        assert!(lint_xray(&config, &LintOptions::default()).is_empty());

        // A malformed legacy block is reported, not silently dropped.
        let mut bad = json!({
            "outbounds": [{
                "tag": "proxy", "protocol": "vless",
                "settings": { "vnext": [] }
            }]
        });
        let messages = fix_xray(&mut bad);
        assert!(messages.iter().any(|m| m.contains("vnext")), "{messages:?}");
        assert_eq!(bad["outbounds"][0]["settings"]["vnext"], json!([]));
    }

    /// xray 26.12 rejects `settings.servers` (older connectors wrote it for SOCKS outbounds).
    #[test]
    fn legacy_servers_outbounds_are_flattened_and_expanded() {
        let mut config = json!({
            "outbounds": [
                {
                    "tag": "connector-a-b-out", "protocol": "socks",
                    "settings": { "servers": [{
                        "address": "10.0.0.2", "port": 1080,
                        "users": [{ "user": "u", "pass": "p" }, { "user": "v", "pass": "q" }]
                    }] }
                },
                {
                    "tag": "t", "protocol": "trojan",
                    "settings": { "servers": [{ "address": "t.example.com", "port": 443, "password": "pw" }] },
                    "streamSettings": { "security": "tls" }
                },
                {
                    "tag": "anon", "protocol": "socks",
                    "settings": { "servers": [{ "address": "127.0.0.1", "port": 1081 }] }
                },
                { "tag": "flat", "protocol": "socks", "settings": { "address": "x", "port": 1 } }
            ]
        });
        let fixed = fix_xray(&mut config);
        assert_eq!(fixed.len(), 3, "{fixed:?}");
        assert!(fixed[0].contains("settings.servers"), "{fixed:?}");
        let outbounds = config["outbounds"].as_array().unwrap();
        assert_eq!(outbounds.len(), 5);
        assert_eq!(
            outbounds[0]["settings"],
            json!({ "address": "10.0.0.2", "port": 1080, "user": "u", "pass": "p" })
        );
        assert_eq!(outbounds[1]["tag"], "connector-a-b-out-1");
        assert_eq!(outbounds[1]["settings"]["user"], "v");
        assert_eq!(
            outbounds[2]["settings"],
            json!({ "address": "t.example.com", "port": 443, "password": "pw" })
        );
        assert_eq!(outbounds[2]["streamSettings"]["security"], "tls");
        assert_eq!(
            outbounds[3]["settings"],
            json!({ "address": "127.0.0.1", "port": 1081 })
        );
        assert_eq!(
            outbounds[4]["settings"],
            json!({ "address": "x", "port": 1 })
        );
        assert!(fix_xray(&mut config).is_empty());

        let mut bad = json!({
            "outbounds": [{ "tag": "s", "protocol": "socks", "settings": { "servers": [] } }]
        });
        let messages = fix_xray(&mut bad);
        assert!(
            messages.iter().any(|m| m.contains("servers")),
            "{messages:?}"
        );
        assert_eq!(bad["outbounds"][0]["settings"]["servers"], json!([]));
    }

    #[test]
    fn go_fingerprint_in_any_case() {
        for fp in ["go", "Go", "GO", " go\t"] {
            assert!(is_go_fingerprint(fp), "{fp:?}");
        }
        for fp in ["chrome", "firefox", "golang-ish", "random", ""] {
            assert!(!is_go_fingerprint(fp), "{fp:?}");
        }
        let mut config = xray(vec![xray_inbound("xhttp", "reality", None)]);
        config["outbounds"] = json!([{ "tag": "t", "protocol": "trojan",
            "streamSettings": { "network": "ws", "security": "tls",
                "tlsSettings": { "fingerprint": "GO" } } }]);
        let findings = lint_xray(&config, &LintOptions::default());
        assert_eq!(rules(&findings), [LintRule::GoFingerprint]);
        assert!(findings[0].message.contains("\"GO\""), "{}", findings[0]);
    }

    #[test]
    fn xray_as_is_with_ip_rules_and_sniffing() {
        let mut config = xray(vec![xray_inbound("xhttp", "reality", None)]);
        config["routing"]["domainStrategy"] = json!("AsIs");
        config["inbounds"][0]
            .as_object_mut()
            .unwrap()
            .remove("sniffing");
        // A connector's inbound is left to the connector.
        let mut connector = xray_inbound("xhttp", "reality", None);
        connector["tag"] = json!("connector-a-b-in");
        connector.as_object_mut().unwrap().remove("sniffing");
        config["inbounds"].as_array_mut().unwrap().push(connector);
        // So is a socks inbound.
        config["inbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "tag": "s", "port": 1080, "protocol": "socks" }));
        let findings = lint_xray(&config, &LintOptions::default());
        assert_eq!(
            rules(&findings),
            [LintRule::SniffingDisabled, LintRule::AsIsWithIpRules]
        );
        assert!(findings.iter().all(|f| f.fixable));
        assert!(findings[1].message.contains("IPOnDemand"));

        let fixed = fix_xray(&mut config);
        assert_eq!(fixed.len(), 2, "{fixed:?}");
        assert!(lint_xray(&config, &LintOptions::default()).is_empty());
        assert_eq!(config["routing"]["domainStrategy"], "IPOnDemand");
        assert_eq!(config["inbounds"][0]["sniffing"], sniffing());
        assert!(config["inbounds"][1].get("sniffing").is_none());

        // Sniffing that is off keeps its other settings; no routing at all is AsIs.
        let mut config = xray(vec![xray_inbound("xhttp", "reality", None)]);
        config["inbounds"][0]["sniffing"] = json!({ "enabled": false, "routeOnly": true });
        config.as_object_mut().unwrap().remove("routing");
        assert_eq!(
            rules(&lint_xray(&config, &LintOptions::default())),
            [LintRule::SniffingDisabled]
        );
        fix_xray(&mut config);
        assert_eq!(
            config["inbounds"][0]["sniffing"],
            json!({ "enabled": true, "routeOnly": true, "destOverride": ["http", "tls", "quic"] })
        );
        // Without IP rules AsIs is fine.
        assert!(config.get("routing").is_none());
        config["routing"] =
            json!({ "rules": [{ "domain": ["geosite:cn"], "outboundTag": "direct" }] });
        assert!(lint_xray(&config, &LintOptions::default()).is_empty());
    }

    #[test]
    fn foreign_sni_only_in_strict_self_steal() {
        let strict = LintOptions {
            reject_foreign_sni: true,
            ..Default::default()
        };
        let foreign = xray(vec![xray_inbound("xhttp", "reality", None)]);
        assert!(lint_xray(&foreign, &LintOptions::default()).is_empty());
        let findings = lint_xray(&foreign, &strict);
        assert_eq!(rules(&findings), [LintRule::ForeignSni]);
        assert!(findings[0].message.contains("dl.google.com:443"));

        for own in [
            "127.0.0.1:8443",
            "[::1]:8443",
            "localhost:8443",
            SELF_STEAL_REALITY_TARGET,
        ] {
            let mut config = foreign.clone();
            config["inbounds"][0]["streamSettings"]["realitySettings"] =
                json!({ "dest": own, "serverNames": ["home.owner-site.net"] });
            assert!(lint_xray(&config, &strict).is_empty(), "{own}");
        }
        let mut auto = foreign;
        auto["inbounds"][0]["streamSettings"]["realitySettings"]["target"] =
            json!(AUTO_REALITY_TARGET);
        let findings = lint_xray(&auto, &strict);
        assert!(findings[0].message.contains("probed"), "{}", findings[0]);

        let singbox = |server: &str| {
            json!({ "inbounds": [{ "type": "vless", "tag": "in", "users": [],
                "transport": { "type": "xhttp", "path": "/x" },
                "tls": { "enabled": true, "server_name": "x",
                    "reality": { "enabled": true, "handshake": { "server": server, "server_port": 443 } } } }],
                "route": { "rules": [{ "action": "sniff" }] } })
        };
        assert_eq!(
            rules(&lint_singbox(&singbox("www.microsoft.com"), &strict)),
            [LintRule::ForeignSni]
        );
        assert!(lint_singbox(&singbox("www.microsoft.com"), &LintOptions::default()).is_empty());
        for own in ["127.0.0.1", "::1", SELF_STEAL_REALITY_TARGET] {
            assert!(lint_singbox(&singbox(own), &strict).is_empty(), "{own}");
        }
    }

    #[test]
    fn singbox_rules() {
        let inbound = |transport: Option<&str>, flow: Option<&str>| {
            let mut user = json!({ "name": "a", "uuid": "u" });
            if let Some(flow) = flow {
                user["flow"] = json!(flow);
            }
            let mut i = json!({ "type": "vless", "tag": "in", "users": [user],
                "tls": { "enabled": true, "server_name": "dl.google.com",
                    "reality": { "enabled": true, "handshake": { "server": "dl.google.com", "server_port": 443 } } } });
            if let Some(t) = transport {
                i["transport"] = json!({ "type": t, "path": "/x" });
            }
            i
        };
        let config = |inbounds: Vec<Value>| {
            json!({ "inbounds": inbounds, "outbounds": [{ "type": "direct", "tag": "direct" }],
                "route": { "rules": [{ "action": "sniff" }] } })
        };
        let lint = |c: &Value| rules(&lint_singbox(c, &LintOptions::default()));
        assert!(lint(&config(vec![inbound(Some("xhttp"), None)])).is_empty());
        assert_eq!(
            lint(&config(vec![inbound(None, Some(VISION_FLOW))])),
            [LintRule::RawTcpReality, LintRule::RawTcpVision]
        );
        let allowed = LintOptions {
            allow_raw_tcp: true,
            ..Default::default()
        };
        assert!(lint_singbox(&config(vec![inbound(None, Some(VISION_FLOW))]), &allowed).is_empty());
        // gRPC is an alternative, not raw TCP.
        assert!(lint(&config(vec![inbound(Some("grpc"), None)])).is_empty());
        // Hysteria2 has no transport and isn't raw TCP either.
        assert!(lint(&config(vec![
            json!({ "type": "hysteria2", "tag": "hy", "users": [] })
        ]))
        .is_empty());

        let mut c = config(vec![inbound(Some("xhttp"), Some(VISION_FLOW))]);
        c["outbounds"] = json!([{ "type": "vless", "tag": "proxy", "flow": VISION_FLOW,
            "multiplex": { "enabled": true },
            "transport": { "type": "xhttp", "path": "/x" },
            "tls": { "enabled": true, "utls": { "enabled": true, "fingerprint": "go" },
                "reality": { "enabled": true } } }]);
        c["route"]["rules"] = json!([{ "ip_is_private": true, "action": "reject" }]);
        assert_eq!(
            lint(&c),
            [
                LintRule::XhttpVision,
                LintRule::XhttpVision,
                LintRule::MuxOverXhttp,
                LintRule::GoFingerprint,
                LintRule::SniffingDisabled
            ]
        );
        let fixed = fix_singbox(&mut c);
        assert_eq!(fixed.len(), 4, "{fixed:?}");
        assert_eq!(lint(&c), [LintRule::GoFingerprint]); // rejected `go`, not converted
        assert_eq!(c["route"]["rules"][0], json!({ "action": "sniff" }));
        assert_eq!(c["outbounds"][0]["tls"]["utls"]["fingerprint"], "go");
        let before = c.clone();
        assert!(fix_singbox(&mut c).is_empty());
        assert_eq!(c, before);

        // No route at all gets one; legacy inbound `sniff` counts.
        let mut bare = config(vec![inbound(Some("xhttp"), None)]);
        bare.as_object_mut().unwrap().remove("route");
        assert_eq!(lint(&bare), [LintRule::SniffingDisabled]);
        let mut legacy = bare.clone();
        legacy["inbounds"][0]["sniff"] = json!(true);
        assert!(lint(&legacy).is_empty());
        fix_singbox(&mut bare);
        assert_eq!(bare["route"], json!({ "rules": [{ "action": "sniff" }] }));
        // A socks-only config (an exit behind a connector) needs no sniffing.
        let socks = json!({ "inbounds": [{ "type": "socks", "tag": "s" }] });
        assert!(lint(&socks).is_empty());
    }

    #[test]
    fn check_lists_findings() {
        assert!(check(&[]).is_ok());
        let config = xray(vec![xray_inbound("raw", "reality", Some(VISION_FLOW))]);
        let err = check(&lint_xray(&config, &LintOptions::default()))
            .unwrap_err()
            .to_string();
        assert!(err.contains("[raw-tcp-reality]"), "{err}");
        assert!(err.contains("[raw-tcp-vision]"), "{err}");
        assert!(err.contains("inbound \"in\""), "{err}");
    }

    fn shipped(dir: &str) -> Vec<(String, Value)> {
        crate::test_support::example_configs(dir, 3, |b: &[u8]| serde_json::from_slice::<Value>(b))
            .into_iter()
            .map(|(p, v)| (p.file_name().unwrap().to_string_lossy().into_owned(), v))
            .collect()
    }

    /// The example table rows for templates in a doc under `docs/`.
    fn doc_rows(doc: &str) -> Vec<String> {
        doc.lines()
            .filter(|l| l.starts_with("| `") && l.contains(".json`"))
            .map(str::to_string)
            .collect()
    }

    /// Shipped templates are classified as the docs' tables say: XHTTP + REALITY ones
    /// recommended, raw-TCP ones legacy; the legacy ones still install as they are.
    #[test]
    fn shipped_templates_are_classified_like_the_docs() {
        for (dir, doc_name, doc, classify, lint) in [
            (
                "xray",
                "docs/server-settings.md",
                include_str!("../../../../docs/server-settings.md"),
                classify_xray as fn(&Value) -> TemplateKind,
                lint_xray as fn(&Value, &LintOptions) -> Vec<LintFinding>,
            ),
            (
                "sing-box",
                "docs/sing-box.md",
                include_str!("../../../../docs/sing-box.md"),
                classify_singbox,
                lint_singbox,
            ),
        ] {
            let rows = doc_rows(doc);
            for (name, config) in shipped(dir) {
                let kind = classify(&config);
                // The docs name a kind as it is serialized.
                let kind_name = serde_json::to_value(kind).unwrap();
                let row = rows
                    .iter()
                    .find(|r| r.starts_with(&format!("| `{name}`")))
                    .unwrap_or_else(|| panic!("{doc_name} has no row for {dir}/{name}"));
                assert!(
                    row.contains(&format!("**{}**", kind_name.as_str().unwrap())),
                    "{dir}/{name} is {kind:?}; {doc_name} row: {row}"
                );
                // With raw TCP allowed, every shipped template passes the other checks.
                let allowed = LintOptions {
                    allow_raw_tcp: true,
                    ..Default::default()
                };
                assert!(
                    lint(&config, &allowed).is_empty(),
                    "{dir}/{name}: {:?}",
                    lint(&config, &allowed)
                );
            }
        }
        let kind = |dir: &str, name: &str| {
            let (_, config) = shipped(dir).into_iter().find(|(n, _)| n == name).unwrap();
            if dir == "xray" {
                classify_xray(&config)
            } else {
                classify_singbox(&config)
            }
        };
        for (dir, name, expected) in [
            (
                "xray",
                "vless-reality-xhttp.json",
                TemplateKind::Recommended,
            ),
            (
                "xray",
                "vless-reality-xhttp-self-steal.json",
                TemplateKind::Recommended,
            ),
            ("xray", "vless-reality-vision.json", TemplateKind::Legacy),
            ("xray", "trojan-reality.json", TemplateKind::Legacy),
            ("xray", "multi-inbound.json", TemplateKind::Legacy),
            ("xray", "vless-reality-grpc.json", TemplateKind::Alternative),
            ("xray", "vmess-ws.json", TemplateKind::Alternative),
            (
                "sing-box",
                "vless-reality-xhttp.json",
                TemplateKind::Recommended,
            ),
            (
                "sing-box",
                "vless-reality-xhttp-self-steal.json",
                TemplateKind::Recommended,
            ),
            (
                "sing-box",
                "vless-reality-vision.json",
                TemplateKind::Legacy,
            ),
            ("sing-box", "multi-inbound.json", TemplateKind::Legacy),
            (
                "sing-box",
                "vless-reality-grpc.json",
                TemplateKind::Alternative,
            ),
        ] {
            assert_eq!(kind(dir, name), expected, "{dir}/{name}");
        }
    }

    /// The self-steal templates also pass the strict self-steal check before and after the
    /// domain is filled in.
    #[test]
    fn self_steal_templates_pass_strict_checks() {
        let strict = LintOptions {
            reject_foreign_sni: true,
            ..Default::default()
        };
        let s = crate::backend::self_steal::SelfSteal::new("home.owner-site.net").unwrap();
        let mut x =
            XrayServerSettings::from_json(crate::backend::self_steal::XRAY_TEMPLATE.as_bytes())
                .unwrap();
        assert!(x.lint(&strict).is_empty());
        x.set_self_steal(&s).unwrap();
        assert!(x.lint(&strict).is_empty());
        let mut sb = SingBoxServerSettings::from_json(
            crate::backend::self_steal::SINGBOX_TEMPLATE.as_bytes(),
        )
        .unwrap();
        assert!(sb.lint(&strict).is_empty());
        sb.set_self_steal(&s).unwrap();
        assert!(sb.lint(&strict).is_empty());
        // The foreign-site XHTTP template fails them.
        let (_, foreign) = shipped("xray")
            .into_iter()
            .find(|(n, _)| n == "vless-reality-xhttp.json")
            .unwrap();
        assert_eq!(rules(&lint_xray(&foreign, &strict)), [LintRule::ForeignSni]);
    }
}
