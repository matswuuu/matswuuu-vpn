//! Self-steal REALITY: the inbound borrows its TLS handshake from the server's own website on
//! its own domain instead of from a foreign site (`dl.google.com`, `www.microsoft.com`, ...).
//!
//! A REALITY inbound with a foreign target claims to be a site that isn't hosted at the
//! server's address, which an observer can check (the address belongs to some VPS, the name
//! to a big company's network). With self-steal the domain points at the server, the server
//! has a real certificate for it, and anyone connecting without client credentials gets a real
//! website: the proxy listens on port 443 and hands such connections to nginx on
//! `127.0.0.1:<local port>`, which serves the site with that certificate.
//!
//! Pieces:
//! - [`SelfSteal`]: the domain, the local site port, the certificate source.
//! - [`validate_domain`]: an FQDN the user can own; not an IP, wildcard or well-known site.
//! - [`SELF_STEAL_REALITY_TARGET`] / [`SELF_STEAL_REALITY_SERVER_NAME`] in templates, filled by
//!   `XrayServerSettings::set_self_steal` / `SingBoxServerSettings::set_self_steal`.
//! - [`check_xray`] / [`check_singbox`]: strict checks that every REALITY inbound uses the own
//!   site (loopback target, server names = the domain), unless foreign targets are allowed.
//! - [`provision_site`], [`check_site`], [`check_dns`]: on the server, over a
//!   [`CommandRunner`].

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use vpn_i18n::tr;

use super::firewall::{self, PortRange, Proto};
use super::singbox::SingBoxServerSettings;
use super::template::{AUTO_REALITY_SERVER_NAME, AUTO_REALITY_TARGET};
pub use super::template::{
    SELF_STEAL_PLACEHOLDERS, SELF_STEAL_REALITY_SERVER_NAME, SELF_STEAL_REALITY_TARGET,
};
use super::xray::XrayServerSettings;
use crate::error::{config_err, BackendError};
use crate::runner::CommandRunner;

/// Port the own site listens on, on loopback only, unless set otherwise.
pub const DEFAULT_LOCAL_PORT: u16 = 8443;

/// The shipped xray template: VLESS + REALITY + XHTTP with self-steal placeholders.
pub const XRAY_TEMPLATE: &str =
    include_str!("../../../../configs/xray/vless-reality-xhttp-self-steal.json");
/// The shipped sing-box (sing-box-extended) template: VLESS + REALITY + XHTTP with self-steal
/// placeholders.
pub const SINGBOX_TEMPLATE: &str =
    include_str!("../../../../configs/sing-box/vless-reality-xhttp-self-steal.json");

const SITE_SCRIPT: &str = include_str!("../../resources/self-steal/site.sh");
const CHECK_SCRIPT: &str = include_str!("../../resources/self-steal/check.sh");

/// Prints `resolved <ip>` for each address `$1` resolves to on this machine, `local <ip>` for
/// each global address of its interfaces and `public <ip>` for the addresses Cloudflare (the
/// same endpoint country detection asks) sees it connect from.
const DNS_SCRIPT: &str = r#"command -v getent >/dev/null 2>&1 || { echo "getent is not installed" >&2; exit 127; }
getent ahosts "$1" 2>/dev/null | awk '{ print "resolved " $1 }' | sort -u
ip -o addr show scope global 2>/dev/null | awk '{ split($4, a, "/"); print "local " a[1] }'
if command -v curl >/dev/null 2>&1; then
  ( v=$(curl -4 -s --max-time 5 https://1.1.1.1/cdn-cgi/trace 2>/dev/null | sed -n 's/^ip=//p'); [ -n "$v" ] && echo "public $v" ) &
  ( v=$(curl -6 -s --max-time 5 'https://[2606:4700:4700::1111]/cdn-cgi/trace' 2>/dev/null | sed -n 's/^ip=//p'); [ -n "$v" ] && echo "public $v" ) &
  wait
fi
"#;

/// Registrable domains of sites that are not the user's: the REALITY targets `xray::discover`
/// probes, public resolvers and the reserved example domains. A self-steal domain must not be
/// one of them or under one. (Any other domain the user doesn't own is caught by
/// [`check_dns`]: it doesn't point at the server.)
const FOREIGN_DOMAINS: &[&str] = &[
    "microsoft.com",
    "apple.com",
    "google.com",
    "dns.google",
    "amazon.com",
    "mozilla.org",
    "samsung.com",
    "nvidia.com",
    "amd.com",
    "intel.com",
    "oracle.com",
    "dell.com",
    "hp.com",
    "asus.com",
    "logitech.com",
    "sony.com",
    "yahoo.com",
    "bing.com",
    "wikipedia.org",
    "github.com",
    "cloudflare.com",
    "cloudflare-dns.com",
    "one.one.one.one",
    "quad9.net",
    "speedtest.net",
    "example.com",
    "example.net",
    "example.org",
];

/// Top-level domains no public certificate is issued for.
const RESERVED_TLDS: &[&str] = &[
    "localhost",
    "local",
    "localdomain",
    "invalid",
    "test",
    "example",
    "internal",
    "lan",
    "home",
    "arpa",
];

/// Where the own site's certificate comes from when it isn't Let's Encrypt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertificateFiles {
    /// Certificate chain (PEM) on the server, valid for the domain.
    pub certificate_path: String,
    /// Its private key (PEM) on the server.
    pub key_path: String,
}

/// Self-steal settings: what fills the self-steal placeholders and sets up the own site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelfSteal {
    /// The server's own domain (lowercase, without trailing dot); must point at the server.
    pub domain: String,
    /// Port the site listens on, on `127.0.0.1` only. Not 80 or 443.
    #[serde(default = "default_local_port")]
    pub local_port: u16,
    /// Contact for Let's Encrypt; none registers without one.
    #[serde(default)]
    pub email: Option<String>,
    /// Directory the site is served from; defaults to `/var/www/<domain>`. Files there are
    /// never replaced; an empty directory gets a placeholder page.
    #[serde(default)]
    pub site_dir: Option<String>,
    /// Use these files instead of a Let's Encrypt certificate.
    #[serde(default)]
    pub certificate: Option<CertificateFiles>,
    /// Tolerate other REALITY inbounds in the same config that borrow a foreign site (the
    /// self-steal ones are checked either way).
    #[serde(default)]
    pub allow_foreign_sni: bool,
}

fn default_local_port() -> u16 {
    DEFAULT_LOCAL_PORT
}

impl SelfSteal {
    /// Settings for `domain` (normalized: lowercase, trailing dot dropped) with the defaults.
    pub fn new(domain: &str) -> Result<Self, BackendError> {
        Ok(Self {
            domain: validate_domain(domain)?,
            local_port: DEFAULT_LOCAL_PORT,
            email: None,
            site_dir: None,
            certificate: None,
            allow_foreign_sni: false,
        })
    }

    /// The directory the site is served from.
    pub fn site_dir(&self) -> String {
        self.site_dir
            .clone()
            .unwrap_or_else(|| format!("/var/www/{}", self.domain))
    }

    /// The REALITY target: the site on loopback.
    pub fn target(&self) -> String {
        format!("127.0.0.1:{}", self.local_port)
    }

    pub fn validate(&self) -> Result<(), BackendError> {
        if validate_domain(&self.domain)? != self.domain {
            return Err(config_err(tr!(
                "self-steal domain {:?}: write it in lowercase, without a trailing dot",
                self.domain
            )));
        }
        if matches!(self.local_port, 0 | 80 | 443) {
            return Err(config_err(tr!(
                "self-steal site port {}: pick a free port other than 80 and 443 (default {DEFAULT_LOCAL_PORT})",
                self.local_port
            )));
        }
        if let Some(email) = &self.email {
            validate_email(email)?;
        }
        validate_server_path(&self.site_dir(), &tr!("site directory"))?;
        if let Some(files) = &self.certificate {
            validate_server_path(&files.certificate_path, &tr!("certificate"))?;
            validate_server_path(&files.key_path, &tr!("key"))?;
        }
        Ok(())
    }
}

/// `domain` normalized (lowercase, a trailing dot dropped) if it can be a self-steal domain: a
/// fully qualified name of 2+ labels, not an IP address, wildcard, reserved name or a
/// well-known site's (see [`FOREIGN_DOMAINS`]).
pub fn validate_domain(domain: &str) -> Result<String, BackendError> {
    let d = domain.trim();
    let d = d.strip_suffix('.').unwrap_or(d).to_ascii_lowercase();
    let bare = d.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<IpAddr>().is_ok() {
        return Err(config_err(tr!(
            "self-steal domain {domain:?} is an IP address: use a domain name of your own that points at the server"
        )));
    }
    if d.contains('*') {
        return Err(config_err(tr!(
            "self-steal domain {domain:?} is a wildcard: use one name, e.g. www.your-domain.net"
        )));
    }
    let labels: Vec<&str> = d.split('.').collect();
    let label_ok = |l: &&str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    let tld = labels.last().copied().unwrap_or_default();
    if d.len() > 253
        || labels.len() < 2
        || !labels.iter().all(label_ok)
        || tld.chars().all(|c| c.is_ascii_digit())
    {
        return Err(config_err(tr!(
            "self-steal domain {domain:?} is not a fully qualified domain name, e.g. www.your-domain.net"
        )));
    }
    if RESERVED_TLDS.contains(&tld) {
        return Err(config_err(tr!(
            "self-steal domain {domain:?} is under .{tld}, which gets no public certificate"
        )));
    }
    if let Some(foreign) = FOREIGN_DOMAINS
        .iter()
        .find(|f| d == **f || d.ends_with(&format!(".{f}")))
    {
        return Err(config_err(tr!(
            "self-steal domain {domain:?} belongs to {foreign}, not to you: self-steal needs a domain of your own that points at the server"
        )));
    }
    Ok(d)
}

fn validate_email(email: &str) -> Result<(), BackendError> {
    let ok = email.split_once('@').is_some_and(|(user, host)| {
        !user.is_empty() && host.contains('.') && !host.starts_with('.') && !host.ends_with('.')
    }) && !email.starts_with('-')
        && email.matches('@').count() == 1
        && email
            .chars()
            .all(|c| c.is_ascii_graphic() && !matches!(c, '"' | '\'' | '`' | '\\' | ';'));
    if ok {
        Ok(())
    } else {
        Err(config_err(tr!("invalid email address {email:?}")))
    }
}

/// An absolute path on the server, of characters safe to write into an nginx config.
fn validate_server_path(path: &str, what: &str) -> Result<(), BackendError> {
    let ok = path.starts_with('/')
        && path.len() > 1
        && path.len() <= 255
        && !path.split('/').any(|p| p == "..")
        && path
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-'));
    if ok {
        Ok(())
    } else {
        Err(config_err(tr!(
            "{what} {path:?}: expected an absolute path of letters, digits and / . _ -"
        )))
    }
}

/// The port of a REALITY target on this machine's loopback (`127.0.0.1:8443`, `[::1]:8443`,
/// `localhost:8443`), or `None` for any other target.
pub fn loopback_port(target: &str) -> Option<u16> {
    let (host, port) = target.trim().rsplit_once(':')?;
    is_loopback_host(host).then(|| port.parse().ok()).flatten()
}

/// Whether `host` (e.g. a sing-box `handshake.server`) is this machine's loopback.
pub fn is_loopback_host(host: &str) -> bool {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Whether `v` holds a self-steal placeholder anywhere.
pub fn mentions_placeholders(v: &Value) -> bool {
    match v {
        Value::String(s) => SELF_STEAL_PLACEHOLDERS.contains(&s.as_str()),
        Value::Array(items) => items.iter().any(mentions_placeholders),
        Value::Object(map) => map.values().any(mentions_placeholders),
        _ => false,
    }
}

/// Fail if `config` still holds self-steal placeholders: installing it would point REALITY at
/// nothing.
pub(crate) fn reject_unfilled(config: &Value) -> Result<(), BackendError> {
    if mentions_placeholders(config) {
        Err(config_err(tr!(
            "the config uses {SELF_STEAL_REALITY_TARGET} / {SELF_STEAL_REALITY_SERVER_NAME}, which need the own domain: install it with `self-steal install --domain <your domain>`"
        )))
    } else {
        Ok(())
    }
}

fn inbounds_mut(config: &mut Value) -> impl Iterator<Item = &mut Value> {
    config
        .get_mut("inbounds")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
}

fn inbounds(config: &Value) -> impl Iterator<Item = &Value> {
    config
        .get("inbounds")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn tag(inbound: &Value) -> &str {
    inbound.get("tag").and_then(Value::as_str).unwrap_or("")
}

/// Fail when a placeholder is left outside the places it may go.
fn misplaced() -> BackendError {
    config_err(tr!(
        "{SELF_STEAL_REALITY_TARGET} and {SELF_STEAL_REALITY_SERVER_NAME} only work as the REALITY target and server name of an inbound (xray realitySettings.target and serverNames[], sing-box tls.reality.handshake.server and tls.server_name)"
    ))
}

/// Fill the self-steal placeholders of an xray config.
fn fill_xray(config: &mut Value, s: &SelfSteal) -> Result<(), BackendError> {
    for inbound in inbounds_mut(config) {
        let Some(reality) = inbound.pointer_mut("/streamSettings/realitySettings") else {
            continue;
        };
        let (mut target, mut name) = (false, false);
        for key in ["target", "dest"] {
            if let Some(v) = reality.get_mut(key) {
                if v.as_str() == Some(SELF_STEAL_REALITY_TARGET) {
                    *v = Value::from(s.target());
                    target = true;
                }
            }
        }
        if let Some(names) = reality.get_mut("serverNames").and_then(Value::as_array_mut) {
            for n in names.iter_mut() {
                if n.as_str() == Some(SELF_STEAL_REALITY_SERVER_NAME) {
                    *n = Value::from(s.domain.clone());
                    name = true;
                }
            }
        }
        if target != name {
            return Err(both_placeholders());
        }
    }
    if mentions_placeholders(config) {
        return Err(misplaced());
    }
    Ok(())
}

fn both_placeholders() -> BackendError {
    config_err(tr!(
        "use {SELF_STEAL_REALITY_TARGET} together with {SELF_STEAL_REALITY_SERVER_NAME} in an inbound: the own site serves only the own domain"
    ))
}

/// Fill the self-steal placeholders of a sing-box config. The handshake `server_port` is set
/// to the local port along with `server`.
fn fill_singbox(config: &mut Value, s: &SelfSteal) -> Result<(), BackendError> {
    for inbound in inbounds_mut(config) {
        let Some(tls) = inbound.get_mut("tls") else {
            continue;
        };
        let mut name = false;
        if let Some(v) = tls.get_mut("server_name") {
            if v.as_str() == Some(SELF_STEAL_REALITY_SERVER_NAME) {
                *v = Value::from(s.domain.clone());
                name = true;
            }
        }
        let mut target = false;
        if let Some(handshake) = tls.pointer_mut("/reality/handshake") {
            if handshake.get("server").and_then(Value::as_str) == Some(SELF_STEAL_REALITY_TARGET) {
                handshake["server"] = Value::from("127.0.0.1");
                handshake["server_port"] = Value::from(s.local_port);
                target = true;
            }
        }
        if target != name {
            return Err(both_placeholders());
        }
    }
    if mentions_placeholders(config) {
        return Err(misplaced());
    }
    Ok(())
}

/// A string or number as text (a REALITY target may be either).
fn text(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(other) => other.to_string(),
    }
}

/// Collects what's wrong with a config's REALITY inbounds.
struct Findings<'a> {
    s: &'a SelfSteal,
    problems: Vec<String>,
    self_steal: usize,
}

impl<'a> Findings<'a> {
    fn new(s: &'a SelfSteal) -> Self {
        Self {
            s,
            problems: Vec::new(),
            self_steal: 0,
        }
    }

    /// One REALITY inbound: its target (and the port, for sing-box's separate one) and names.
    fn inbound(&mut self, tag: &str, target: &str, port: Option<u16>, names: &[String]) {
        let domain = &self.s.domain;
        let own = loopback_port(target).is_some() || names.iter().any(|n| n == domain);
        let placeholder = [AUTO_REALITY_TARGET, AUTO_REALITY_SERVER_NAME];
        if !own {
            if !self.s.allow_foreign_sni {
                let site = if placeholder.contains(&target) {
                    tr!("a site probed on install")
                } else {
                    target.to_string()
                };
                self.problems.push(tr!(
                    "inbound {tag:?} borrows the TLS handshake of {site} instead of the own site; make it self-steal or allow foreign server names"
                ));
            }
            return;
        }
        self.self_steal += 1;
        match port.or_else(|| loopback_port(target)) {
            Some(p) if p == self.s.local_port => {}
            _ => self.problems.push(tr!(
                "inbound {tag:?}: REALITY target {target:?} is not the own site on 127.0.0.1:{}",
                self.s.local_port
            )),
        }
        if names.is_empty() || names.iter().any(|n| n != domain) {
            self.problems.push(tr!(
                "inbound {tag:?}: REALITY server names {names:?} must be just {domain:?}"
            ));
        }
    }

    fn finish(mut self) -> Result<(), BackendError> {
        if self.self_steal == 0 {
            self.problems.push(tr!(
                "no REALITY inbound uses the own site {}",
                self.s.domain
            ));
        }
        if self.problems.is_empty() {
            Ok(())
        } else {
            Err(config_err(self.problems.join("; ")))
        }
    }
}

/// Strict self-steal checks of an xray config (a template or an installed one): every REALITY
/// inbound targets the own site on `127.0.0.1:<local port>`, accepts only the own domain as
/// server name, and has `show` off and `xver` 0 (nginx takes no PROXY protocol). Inbounds
/// borrowing another site fail unless [`SelfSteal::allow_foreign_sni`]; at least one inbound
/// must be self-steal.
pub fn check_xray(config: &Value, s: &SelfSteal) -> Result<(), BackendError> {
    let mut findings = Findings::new(s);
    for inbound in inbounds(config) {
        let Some(stream) = inbound.get("streamSettings") else {
            continue;
        };
        if stream.get("security").and_then(Value::as_str) != Some("reality") {
            continue;
        }
        let empty = Value::Null;
        let reality = stream.get("realitySettings").unwrap_or(&empty);
        let target = text(reality.get("target").or_else(|| reality.get("dest")));
        let names: Vec<String> = reality
            .get("serverNames")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|n| text(Some(n)))
            .collect();
        let before = findings.self_steal;
        findings.inbound(tag(inbound), &target, None, &names);
        if findings.self_steal > before {
            let tag = tag(inbound);
            if reality.get("show").and_then(Value::as_bool) == Some(true) {
                findings
                    .problems
                    .push(tr!("inbound {tag:?}: set realitySettings.show to false"));
            }
            if reality
                .get("xver")
                .and_then(Value::as_u64)
                .is_some_and(|x| x != 0)
            {
                findings.problems.push(tr!(
                    "inbound {tag:?}: set realitySettings.xver to 0; the own site takes no PROXY protocol"
                ));
            }
        }
    }
    findings.finish()
}

/// Strict self-steal checks of a sing-box config, as [`check_xray`]: every REALITY inbound's
/// `handshake` is the own site on `127.0.0.1:<local port>` and its `tls.server_name` the own
/// domain.
pub fn check_singbox(config: &Value, s: &SelfSteal) -> Result<(), BackendError> {
    let mut findings = Findings::new(s);
    for inbound in inbounds(config) {
        if inbound
            .pointer("/tls/reality/enabled")
            .and_then(Value::as_bool)
            != Some(true)
        {
            continue;
        }
        let handshake = inbound.pointer("/tls/reality/handshake");
        let server = text(handshake.and_then(|h| h.get("server")));
        let port = handshake
            .and_then(|h| h.get("server_port"))
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok());
        let target = match port {
            Some(p) if !server.contains(':') => format!("{server}:{p}"),
            Some(p) => format!("[{server}]:{p}"),
            None => server.clone(),
        };
        // A loopback server without a port is still the own site, with the wrong port.
        let port = port.filter(|_| is_loopback_host(&server));
        let names: Vec<String> = inbound
            .pointer("/tls/server_name")
            .map(|n| text(Some(n)))
            .filter(|n| !n.is_empty())
            .into_iter()
            .collect();
        findings.inbound(tag(inbound), &target, port, &names);
    }
    findings.finish()
}

impl XrayServerSettings {
    /// Fill the self-steal placeholders (see the [module docs](self)) with `s`, then run the
    /// strict checks ([`check_xray`]). Fails, changing nothing, on invalid settings, misplaced
    /// placeholders or an inbound that still borrows a foreign site.
    pub fn set_self_steal(&mut self, s: &SelfSteal) -> Result<(), BackendError> {
        s.validate()?;
        self.validate()?;
        let mut config = self.config().clone();
        fill_xray(&mut config, s)?;
        check_xray(&config, s)?;
        *self.config_mut() = config;
        Ok(())
    }
}

impl SingBoxServerSettings {
    /// As [`XrayServerSettings::set_self_steal`], with [`check_singbox`].
    pub fn set_self_steal(&mut self, s: &SelfSteal) -> Result<(), BackendError> {
        s.validate()?;
        self.validate()?;
        let mut config = self.config().clone();
        fill_singbox(&mut config, s)?;
        check_singbox(&config, s)?;
        *self.config_mut() = config;
        Ok(())
    }
}

/// Set up the own site on the server (see `resources/self-steal/site.sh`): nginx on
/// `127.0.0.1:<local port>` with a certificate for the domain, from Let's Encrypt unless
/// [`SelfSteal::certificate`] is set, and port 80 (opened in the server's firewall first) for
/// the ACME challenge and a redirect. Refuses instead of taking over ports, sites or files that
/// aren't its own. Safe to run again. Returns notes, one line each.
pub async fn provision_site<R: CommandRunner + ?Sized>(
    runner: &R,
    s: &SelfSteal,
) -> Result<Vec<String>, BackendError> {
    s.validate()?;
    let mut notes = firewall::open_and_report(runner, &[(PortRange::from(80), Proto::Tcp)]).await;
    let (cert, key) = s
        .certificate
        .as_ref()
        .map(|c| (c.certificate_path.clone(), c.key_path.clone()))
        .unwrap_or_default();
    let args = vec![
        "-c".to_string(),
        SITE_SCRIPT.to_string(),
        "bash".to_string(),
        s.domain.clone(),
        s.local_port.to_string(),
        s.site_dir(),
        s.email.clone().unwrap_or_default(),
        cert,
        key,
    ];
    let out = runner
        .run("bash", &args)
        .await?
        .check(tr!("self-steal site setup"))?;
    notes.extend(
        out.stdout
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(String::from),
    );
    Ok(notes)
}

/// Check the own site from the server (see `resources/self-steal/check.sh`): it answers on
/// `127.0.0.1:<local port>` with a certificate valid for the domain, and with `proxy`, the
/// proxy on port 443 hands a visitor without credentials the same site (and, best effort, so
/// does `https://<domain>` through public DNS). Returns one line per check; fails listing them
/// when a required one failed.
pub async fn check_site<R: CommandRunner + ?Sized>(
    runner: &R,
    s: &SelfSteal,
    proxy: bool,
) -> Result<Vec<String>, BackendError> {
    s.validate()?;
    let args = [
        "-c",
        CHECK_SCRIPT,
        "sh",
        &s.domain,
        &s.local_port.to_string(),
        if proxy { "1" } else { "0" },
    ]
    .map(str::to_string);
    let out = runner.run("sh", &args).await?;
    let lines: Vec<String> = out
        .stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    match out.status {
        0 => Ok(lines),
        1 if !lines.is_empty() => Err(config_err(tr!(
            "the self-steal site check failed:\n{}",
            lines.join("\n")
        ))),
        _ => {
            out.check(tr!("self-steal site check"))?;
            Ok(lines)
        }
    }
}

/// Check that `domain` points at the server: every address it resolves to (resolved on the
/// server) is one of the server's, on its interfaces or as seen from outside. Returns a note
/// on success.
pub async fn check_dns<R: CommandRunner + ?Sized>(
    runner: &R,
    domain: &str,
) -> Result<String, BackendError> {
    let domain = validate_domain(domain)?;
    let args = ["-c", DNS_SCRIPT, "sh", &domain].map(str::to_string);
    let out = runner
        .run("sh", &args)
        .await?
        .check(tr!("self-steal DNS check"))?;
    let (resolved, own) = parse_addresses(&out.stdout);
    if resolved.is_empty() {
        return Err(config_err(tr!(
            "{domain} does not resolve from the server: point its A (and AAAA, if any) record at the server first"
        )));
    }
    let foreign: Vec<String> = resolved
        .iter()
        .filter(|a| !own.contains(a))
        .map(ToString::to_string)
        .collect();
    if !foreign.is_empty() {
        let own: Vec<String> = own.iter().map(ToString::to_string).collect();
        return Err(config_err(tr!(
            "{domain} points at {}, which is not this server ({}): fix its DNS records, or use a domain of your own",
            foreign.join(", "),
            own.join(", ")
        )));
    }
    let resolved: Vec<String> = resolved.iter().map(ToString::to_string).collect();
    Ok(tr!(
        "dns: {domain} points at this server ({})",
        resolved.join(", ")
    ))
}

/// The addresses `DNS_SCRIPT` printed: what the domain resolves to, and the server's own.
fn parse_addresses(output: &str) -> (BTreeSet<IpAddr>, BTreeSet<IpAddr>) {
    let (mut resolved, mut own) = (BTreeSet::new(), BTreeSet::new());
    for line in output.lines() {
        let mut fields = line.split_whitespace();
        let (Some(kind), Some(addr)) = (fields.next(), fields.next()) else {
            continue;
        };
        let Ok(addr) = addr.parse::<IpAddr>() else {
            continue;
        };
        // An IPv4-mapped IPv6 address is the IPv4 one.
        let addr = match addr {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(addr, IpAddr::V4),
            v4 @ IpAddr::V4(_) => v4,
        };
        match kind {
            "resolved" => {
                resolved.insert(addr);
            }
            "local" | "public" => {
                own.insert(addr);
            }
            _ => {}
        }
    }
    (resolved, own)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::backend::xray::discover::CANDIDATES;
    use crate::runner::CommandOutput;
    use crate::test_support::FakeRunner;

    const DOMAIN: &str = "home.owner-site.net";

    fn settings() -> SelfSteal {
        SelfSteal::new(DOMAIN).unwrap()
    }

    fn xray_template() -> XrayServerSettings {
        XrayServerSettings::from_json(XRAY_TEMPLATE.as_bytes()).unwrap()
    }

    fn singbox_template() -> SingBoxServerSettings {
        SingBoxServerSettings::from_json(SINGBOX_TEMPLATE.as_bytes()).unwrap()
    }

    #[test]
    fn domains() {
        assert_eq!(validate_domain(" Home.Owner-Site.NET. ").unwrap(), DOMAIN);
        assert_eq!(
            validate_domain("xn--80ak6aa92e.xn--p1ai").unwrap(),
            "xn--80ak6aa92e.xn--p1ai"
        );
        for bad in [
            "",
            "localhost",
            "net",
            "*.owner-site.net",
            "203.0.113.7",
            "[2001:db8::1]",
            "2001:db8::1",
            "1.2.3",
            "-a.owner-site.net",
            "a-.owner-site.net",
            "a..owner-site.net",
            "a_b.owner-site.net",
            "vpn.local",
            "vpn.test",
            "www.example.com",
            "example.org",
            "dl.google.com",
            "www.microsoft.com",
            "dns.google",
            "my.github.com",
            &format!("{}.net", "a".repeat(64)),
        ] {
            assert!(validate_domain(bad).is_err(), "{bad:?}");
        }
        // Every site REALITY target discovery probes is someone else's.
        for site in CANDIDATES {
            assert!(validate_domain(site).is_err(), "{site}");
        }
        // Only whole labels match: a domain merely ending in the same letters is fine.
        validate_domain("notgoogle.com").unwrap();
    }

    #[test]
    fn settings_validate() {
        let s = settings();
        s.validate().unwrap();
        assert_eq!(s.site_dir(), "/var/www/home.owner-site.net");
        assert_eq!(s.target(), "127.0.0.1:8443");
        let with = |f: &dyn Fn(&mut SelfSteal)| {
            let mut s = settings();
            f(&mut s);
            s.validate()
        };
        assert!(with(&|s| s.domain = "Home.owner-site.net".into()).is_err());
        assert!(with(&|s| s.local_port = 443).is_err());
        assert!(with(&|s| s.local_port = 80).is_err());
        assert!(with(&|s| s.local_port = 0).is_err());
        assert!(with(&|s| s.email = Some("-x@a.b".into())).is_err());
        assert!(with(&|s| s.email = Some("nobody".into())).is_err());
        with(&|s| s.email = Some("me@owner-site.net".into())).unwrap();
        assert!(with(&|s| s.site_dir = Some("relative".into())).is_err());
        assert!(with(&|s| s.site_dir = Some("/var/www/../etc".into())).is_err());
        assert!(with(&|s| s.site_dir = Some("/var/www/a;b".into())).is_err());
        assert!(with(&|s| s.site_dir = Some("/var/www/a b".into())).is_err());
        assert!(with(&|s| {
            s.certificate = Some(CertificateFiles {
                certificate_path: "/etc/ssl/a.pem".into(),
                key_path: "key.pem".into(),
            });
        })
        .is_err());
        // Unknown fields are refused, missing ones take the defaults.
        let parsed: SelfSteal = serde_json::from_value(json!({ "domain": DOMAIN })).unwrap();
        assert_eq!(parsed, settings());
        assert!(serde_json::from_value::<SelfSteal>(json!({ "domain": DOMAIN, "x": 1 })).is_err());
    }

    #[test]
    fn loopback_targets() {
        assert_eq!(loopback_port("127.0.0.1:8443"), Some(8443));
        assert_eq!(loopback_port("127.0.0.2:9000"), Some(9000));
        assert_eq!(loopback_port("[::1]:8443"), Some(8443));
        assert_eq!(loopback_port("localhost:8443"), Some(8443));
        assert_eq!(loopback_port("dl.google.com:443"), None);
        assert_eq!(loopback_port("10.0.0.1:443"), None);
        assert_eq!(loopback_port("127.0.0.1"), None);
        assert_eq!(loopback_port("/dev/shm/site.sock"), None);
    }

    #[test]
    fn xray_template_fills_and_passes_strict_checks() {
        let mut t = xray_template();
        t.validate().unwrap();
        assert!(mentions_placeholders(t.config()));
        assert!(reject_unfilled(t.config()).is_err());
        let mut s = settings();
        s.local_port = 9443;
        t.set_self_steal(&s).unwrap();
        let reality = &t.config()["inbounds"][0]["streamSettings"]["realitySettings"];
        assert_eq!(reality["target"], "127.0.0.1:9443");
        assert_eq!(reality["serverNames"], json!([DOMAIN]));
        assert_eq!(reality["show"], false);
        assert_eq!(reality["xver"], 0);
        reject_unfilled(t.config()).unwrap();
        let text = t.config().to_string();
        for foreign in [
            "dl.google.com",
            "www.microsoft.com",
            "dns.google",
            "www.example.com",
        ] {
            assert!(!text.contains(foreign), "{foreign}");
        }
        // Filling again is a no-op; the random placeholders are left for install.
        let again = {
            let mut a = t.clone();
            a.set_self_steal(&s).unwrap();
            a
        };
        assert_eq!(again, t);
        assert!(text.contains("{{RANDOM_REALITY_PRIVATE_KEY}}"));
    }

    #[test]
    fn singbox_template_fills_and_passes_strict_checks() {
        let mut t = singbox_template();
        t.validate().unwrap();
        t.set_self_steal(&settings()).unwrap();
        let inbound = &t.config()["inbounds"][0];
        assert_eq!(inbound["tls"]["server_name"], DOMAIN);
        assert_eq!(
            inbound["tls"]["reality"]["handshake"],
            json!({ "server": "127.0.0.1", "server_port": 8443 })
        );
        assert_eq!(inbound["transport"]["type"], "xhttp");
        reject_unfilled(t.config()).unwrap();
    }

    fn xray_reality(target: Value, names: Value) -> Value {
        json!({ "inbounds": [{
            "tag": "in",
            "protocol": "vless",
            "streamSettings": {
                "network": "xhttp",
                "security": "reality",
                "realitySettings": { "target": target, "serverNames": names }
            }
        }]})
    }

    #[test]
    fn xray_strict_checks_reject_foreign_and_mismatched() {
        let s = settings();
        check_xray(&xray_reality(json!("127.0.0.1:8443"), json!([DOMAIN])), &s).unwrap();
        check_xray(&xray_reality(json!("[::1]:8443"), json!([DOMAIN])), &s).unwrap();
        // `dest`, xray's older name for `target`.
        let mut dest = xray_reality(json!(null), json!([DOMAIN]));
        dest["inbounds"][0]["streamSettings"]["realitySettings"] =
            json!({ "dest": "127.0.0.1:8443", "serverNames": [DOMAIN] });
        check_xray(&dest, &s).unwrap();

        let fails = |config: Value, s: &SelfSteal, what: &str| {
            let err = check_xray(&config, s).unwrap_err().to_string();
            assert!(err.contains(what), "{err}");
        };
        fails(
            xray_reality(json!("dl.google.com:443"), json!(["dl.google.com"])),
            &s,
            "dl.google.com:443",
        );
        fails(
            xray_reality(
                json!(AUTO_REALITY_TARGET),
                json!([AUTO_REALITY_SERVER_NAME]),
            ),
            &s,
            "probed on install",
        );
        // The own name with a foreign target, a wrong port or extra names.
        fails(
            xray_reality(json!("dl.google.com:443"), json!([DOMAIN])),
            &s,
            "not the own site",
        );
        fails(
            xray_reality(json!("127.0.0.1:9000"), json!([DOMAIN])),
            &s,
            "127.0.0.1:8443",
        );
        fails(
            xray_reality(json!("127.0.0.1:8443"), json!([DOMAIN, "dl.google.com"])),
            &s,
            "must be just",
        );
        fails(
            xray_reality(json!("127.0.0.1:8443"), json!([])),
            &s,
            "must be just",
        );
        // show and xver.
        let mut show = xray_reality(json!("127.0.0.1:8443"), json!([DOMAIN]));
        show["inbounds"][0]["streamSettings"]["realitySettings"]["show"] = json!(true);
        show["inbounds"][0]["streamSettings"]["realitySettings"]["xver"] = json!(1);
        let err = check_xray(&show, &s).unwrap_err().to_string();
        assert!(err.contains("show") && err.contains("xver"), "{err}");
        // No REALITY inbound at all.
        fails(
            json!({ "inbounds": [{ "tag": "x", "protocol": "vless" }] }),
            &s,
            "no REALITY",
        );

        // Allowing foreign server names tolerates other inbounds, not a broken own one.
        let allow = SelfSteal {
            allow_foreign_sni: true,
            ..settings()
        };
        let mut mixed = xray_reality(json!("127.0.0.1:8443"), json!([DOMAIN]));
        let foreign = xray_reality(json!("dl.google.com:443"), json!(["dl.google.com"]));
        let mut other = foreign["inbounds"][0].clone();
        other["tag"] = json!("legacy");
        mixed["inbounds"].as_array_mut().unwrap().push(other);
        assert!(check_xray(&mixed, &s).is_err());
        check_xray(&mixed, &allow).unwrap();
        fails(foreign, &allow, "no REALITY inbound uses the own site");
    }

    #[test]
    fn singbox_strict_checks() {
        let s = settings();
        let config = |server: &str, port: u16, name: &str| {
            json!({ "inbounds": [{
                "type": "vless", "tag": "in", "listen_port": 443,
                "tls": { "enabled": true, "server_name": name, "reality": {
                    "enabled": true, "handshake": { "server": server, "server_port": port }
                } }
            }]})
        };
        check_singbox(&config("127.0.0.1", 8443, DOMAIN), &s).unwrap();
        check_singbox(&config("::1", 8443, DOMAIN), &s).unwrap();
        assert!(check_singbox(&config("www.microsoft.com", 443, "www.microsoft.com"), &s).is_err());
        assert!(check_singbox(&config("127.0.0.1", 443, DOMAIN), &s).is_err());
        assert!(check_singbox(&config("127.0.0.1", 8443, "dl.google.com"), &s).is_err());
        assert!(check_singbox(&config("www.microsoft.com", 443, DOMAIN), &s).is_err());
        let allow = SelfSteal {
            allow_foreign_sni: true,
            ..settings()
        };
        assert!(check_singbox(
            &config("www.microsoft.com", 443, "www.microsoft.com"),
            &allow
        )
        .is_err());
    }

    #[test]
    fn misplaced_or_half_placeholders_are_refused() {
        let s = settings();
        // A target without the server name placeholder.
        let mut half = xray_template();
        half.config_mut()["inbounds"][0]["streamSettings"]["realitySettings"]["serverNames"] =
            json!(["dl.google.com"]);
        let before = half.clone();
        assert!(half.set_self_steal(&s).is_err());
        assert_eq!(half, before, "a failed fill changes nothing");
        // A placeholder somewhere else.
        let mut elsewhere = xray_template();
        elsewhere.config_mut()["log"]["access"] = json!(SELF_STEAL_REALITY_TARGET);
        assert!(elsewhere.set_self_steal(&s).is_err());
        let mut sb = singbox_template();
        sb.config_mut()["inbounds"][0]["tls"]["server_name"] = json!("dl.google.com");
        assert!(sb.set_self_steal(&s).is_err());
        // Invalid settings fail before anything is filled.
        let mut t = xray_template();
        let bad = SelfSteal {
            local_port: 443,
            ..settings()
        };
        assert!(t.set_self_steal(&bad).is_err());
        assert!(mentions_placeholders(t.config()));
    }

    #[test]
    fn dns_addresses() {
        let (resolved, own) = parse_addresses(
            "resolved 203.0.113.7\nresolved ::ffff:203.0.113.7\nlocal 10.0.0.5\npublic 203.0.113.7\npublic garbage\nnoise\n",
        );
        assert_eq!(resolved, ["203.0.113.7".parse().unwrap()].into());
        assert_eq!(own.len(), 2);
    }

    #[tokio::test]
    async fn dns_check_needs_every_address_to_be_ours() {
        let ok = FakeRunner::new(vec![CommandOutput::ok(
            "resolved 203.0.113.7\nresolved 2001:db8::7\nlocal 10.0.0.5\nlocal 2001:db8::7\npublic 203.0.113.7\n",
        )]);
        let handle = ok.clone();
        let note = check_dns(&ok, DOMAIN).await.unwrap();
        assert!(note.contains("203.0.113.7"), "{note}");
        assert_eq!(handle.calls()[0].1[3], DOMAIN);

        let elsewhere = FakeRunner::new(vec![CommandOutput::ok(
            "resolved 203.0.113.7\nresolved 198.51.100.1\npublic 203.0.113.7\n",
        )]);
        let err = check_dns(&elsewhere, DOMAIN).await.unwrap_err().to_string();
        assert!(
            err.contains("198.51.100.1") && !err.contains("203.0.113.7,"),
            "{err}"
        );

        let none = FakeRunner::new(vec![CommandOutput::ok("public 203.0.113.7\n")]);
        let err = check_dns(&none, DOMAIN).await.unwrap_err().to_string();
        assert!(err.contains("does not resolve"), "{err}");

        // The domain is checked before anything runs.
        let runner = FakeRunner::new(vec![]);
        let handle = runner.clone();
        assert!(check_dns(&runner, "dl.google.com").await.is_err());
        assert!(handle.calls().is_empty());
    }

    #[tokio::test]
    async fn provision_site_runs_the_script_after_opening_port_80() {
        let runner = FakeRunner::new(vec![
            CommandOutput::ok(""),
            CommandOutput::ok("site: wrote a placeholder page\ncertificate: x\n\nnginx: ok\n"),
        ]);
        let handle = runner.clone();
        let mut s = settings();
        s.email = Some("me@owner-site.net".into());
        let notes = provision_site(&runner, &s).await.unwrap();
        assert!(notes.ends_with(&[
            "site: wrote a placeholder page".to_string(),
            "certificate: x".to_string(),
            "nginx: ok".to_string()
        ]));
        let calls = handle.calls();
        assert_eq!(calls[0].1[1], firewall::OPEN_PORTS_SCRIPT);
        assert_eq!(calls[0].1[3..], ["80/tcp"]);
        let script = &calls[1];
        assert_eq!(script.0, "bash");
        assert_eq!(
            script.1[3..],
            [
                DOMAIN,
                "8443",
                "/var/www/home.owner-site.net",
                "me@owner-site.net",
                "",
                ""
            ]
        );

        // Given files are passed on; a failure is an error.
        let runner = FakeRunner::new(vec![
            CommandOutput::ok(""),
            CommandOutput::fail(1, "port 443 is in use by nginx"),
        ]);
        let handle = runner.clone();
        s.certificate = Some(CertificateFiles {
            certificate_path: "/etc/ssl/own/fullchain.pem".into(),
            key_path: "/etc/ssl/own/key.pem".into(),
        });
        let err = provision_site(&runner, &s).await.unwrap_err().to_string();
        assert!(err.contains("port 443 is in use by nginx"), "{err}");
        assert_eq!(
            handle.calls()[1].1[7..],
            ["/etc/ssl/own/fullchain.pem", "/etc/ssl/own/key.pem"]
        );
    }

    #[tokio::test]
    async fn check_site_reports_lines_and_failures() {
        let good = "ok site on 127.0.0.1:8443: HTTP 200\nok port 443 without credentials: HTTP 200\nwarn https://x via public DNS: timeout\n";
        let runner = FakeRunner::new(vec![CommandOutput::ok(good)]);
        let handle = runner.clone();
        let lines = check_site(&runner, &settings(), true).await.unwrap();
        assert_eq!(lines.len(), 3);
        assert_eq!(handle.calls()[0].1[3..], [DOMAIN, "8443", "1"]);

        let bad = CommandOutput {
            status: 1,
            stdout: "FAIL site on 127.0.0.1:8443: Connection refused\n".into(),
            stderr: String::new(),
        };
        let err = check_site(&FakeRunner::new(vec![bad]), &settings(), false)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("Connection refused"), "{err}");
        let missing = CommandOutput::fail(127, "curl is not installed");
        let err = check_site(&FakeRunner::new(vec![missing]), &settings(), false)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("curl is not installed"), "{err}");
    }

    #[test]
    fn scripts_are_valid_shell() {
        for (shell, script) in [
            ("bash", SITE_SCRIPT),
            ("sh", CHECK_SCRIPT),
            ("sh", DNS_SCRIPT),
        ] {
            let out = std::process::Command::new(shell)
                .args(["-n", "-c", script])
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
