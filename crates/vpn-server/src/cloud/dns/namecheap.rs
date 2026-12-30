//! Namecheap DNS ([API]): domains that use Namecheap's own DNS.
//!
//! Namecheap's API has no call for a single record: `getHosts` reads all of a domain's
//! records and `setHosts` replaces all of them. Changing a record reads them, changes the
//! list and writes it back with the domain's email setting, one change at a time.
//!
//! [API]: https://www.namecheap.com/support/api/methods/domains-dns/

use std::net::Ipv4Addr;

use async_trait::async_trait;
use hyper::Method;
use serde_json::{json, Value};
use tokio::sync::Mutex;
use vpn_i18n::tr;

use super::{zone_candidates, DnsProvider};
use crate::api::NamecheapConfig;
use crate::cloud::https::{self, query};

const HOST: &str = "api.namecheap.com";
const SANDBOX_HOST: &str = "api.sandbox.namecheap.com";
const PATH: &str = "/xml.response";
/// The TTLs Namecheap takes.
const TTL_MIN: u32 = 60;
const TTL_MAX: u32 = 60000;

/// Read-change-write of a domain's records, one at a time.
static EDITS: Mutex<()> = Mutex::const_new(());

// korsai-ignore[stringly-error]: through `dns::validate_config` the message goes as is to whoever entered the config (an HTTP 400 body, the app's DNS provider form); no caller tells failures apart
pub fn validate(config: &NamecheapConfig) -> Result<(), String> {
    let plain = |s: &str| !s.trim().is_empty() && !s.contains(char::is_whitespace);
    if !plain(&config.api_user) {
        return Err(tr!("the Namecheap API user is missing or has spaces in it"));
    }
    if !plain(&config.api_key) {
        return Err(tr!("the Namecheap API key is missing or has spaces in it"));
    }
    if config.username.as_deref().is_some_and(|u| !plain(u)) {
        return Err(tr!("the Namecheap user name has spaces in it"));
    }
    if config.client_ip.trim().parse::<Ipv4Addr>().is_err() {
        return Err(tr!(
            "client_ip is the public IPv4 address this server calls Namecheap from (whitelist \
             it under API Access)"
        ));
    }
    Ok(())
}

/// One record of a domain, as `getHosts` shows it and `setHosts` takes it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Host {
    name: String,
    kind: String,
    address: String,
    mx_pref: String,
    ttl: String,
}

/// A domain's records and its email setting (which `setHosts` resets unless it is sent).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Hosts {
    email_type: Option<String>,
    hosts: Vec<Host>,
}

/// Where a name is at Namecheap: the domain `sld.tld` and the host in it (`@` for the apex).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    sld: String,
    tld: String,
    host: String,
}

impl Place {
    fn new(zone: &str, host: Option<&str>) -> Option<Self> {
        let (sld, tld) = zone.split_once('.')?;
        Some(Self {
            sld: sld.into(),
            tld: tld.into(),
            host: host.unwrap_or("@").into(),
        })
    }

    fn data(&self) -> Value {
        json!({ "sld": self.sld, "tld": self.tld, "host": self.host })
    }

    fn from_data(data: &Value) -> Option<Self> {
        Some(Self {
            sld: data["sld"].as_str()?.into(),
            tld: data["tld"].as_str()?.into(),
            host: data["host"].as_str()?.into(),
        })
    }
}

pub struct Namecheap {
    config: NamecheapConfig,
}

impl Namecheap {
    pub fn new(config: NamecheapConfig) -> Self {
        Self { config }
    }

    /// Run `command` with `params`; the response's XML once Namecheap says it went well.
    async fn call(&self, command: &str, params: &[(&str, &str)]) -> Result<String, String> {
        let c = &self.config;
        let user = c.username.as_deref().unwrap_or(&c.api_user);
        let mut pairs = vec![
            ("ApiUser", c.api_user.trim()),
            ("ApiKey", c.api_key.trim()),
            ("UserName", user.trim()),
            ("ClientIp", c.client_ip.trim()),
            ("Command", command),
        ];
        pairs.extend_from_slice(params);
        // POST: `setHosts` sends every record, too much for a URL.
        let body = query(&pairs).into_bytes();
        let headers = [
            (
                "content-type",
                "application/x-www-form-urlencoded".to_string(),
            ),
            ("content-length", body.len().to_string()),
        ];
        let host = if c.sandbox { SANDBOX_HOST } else { HOST };
        let response = https::send(Method::POST, host, PATH, &headers, body).await?;
        let xml = response.text();
        let status = tags(&xml, "ApiResponse")
            .into_iter()
            .next()
            .and_then(|a| attr(&a, "Status").map(str::to_string));
        if status.as_deref() == Some("OK") {
            return Ok(xml);
        }
        let errors = errors(&xml);
        Err(if errors.is_empty() {
            tr!("Namecheap answered {}: {}", response.status, xml.trim())
        } else {
            tr!("Namecheap: {e}", e = errors.join("; "))
        })
    }

    async fn get_hosts(&self, place: &Place) -> Result<Hosts, String> {
        let xml = self
            .call(
                "namecheap.domains.dns.getHosts",
                &[("SLD", &place.sld), ("TLD", &place.tld)],
            )
            .await?;
        parse_hosts(&xml, &format!("{}.{}", place.sld, place.tld))
    }

    async fn set_hosts(&self, place: &Place, hosts: &Hosts) -> Result<(), String> {
        let mut params: Vec<(String, String)> = vec![
            ("SLD".into(), place.sld.clone()),
            ("TLD".into(), place.tld.clone()),
        ];
        if let Some(email) = &hosts.email_type {
            params.push(("EmailType".into(), email.clone()));
        }
        for (i, h) in hosts.hosts.iter().enumerate() {
            let n = i + 1;
            params.push((format!("HostName{n}"), h.name.clone()));
            params.push((format!("RecordType{n}"), h.kind.clone()));
            params.push((format!("Address{n}"), h.address.clone()));
            if !h.mx_pref.is_empty() {
                params.push((format!("MXPref{n}"), h.mx_pref.clone()));
            }
            if !h.ttl.is_empty() {
                params.push((format!("TTL{n}"), h.ttl.clone()));
            }
        }
        let params: Vec<(&str, &str)> = params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        let xml = self.call("namecheap.domains.dns.setHosts", &params).await?;
        let ok = tags(&xml, "DomainDNSSetHostsResult")
            .first()
            .and_then(|a| attr(a, "IsSuccess"))
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if ok {
            Ok(())
        } else {
            Err(tr!("Namecheap did not take the records: {}", xml.trim()))
        }
    }

    /// The domain of the account `name` is in, and its records.
    async fn find(&self, name: &str) -> Result<(Place, Hosts), String> {
        let mut failures = Vec::new();
        for (zone, host) in zone_candidates(name) {
            let Some(place) = Place::new(zone, host) else {
                continue;
            };
            match self.get_hosts(&place).await {
                Ok(hosts) => return Ok((place, hosts)),
                Err(e) => {
                    if !failures.contains(&e) {
                        failures.push(e);
                    }
                }
            }
        }
        Err(tr!(
            "no domain of this Namecheap account holds {name}: {}",
            failures.join("; ")
        ))
    }
}

#[async_trait]
impl DnsProvider for Namecheap {
    async fn set_a(&self, name: &str, ip: &str, ttl: u32) -> Result<Value, String> {
        let _edit = EDITS.lock().await;
        let (place, mut hosts) = self.find(name).await?;
        refuse_unkeepable(&hosts)?;
        hosts
            .hosts
            .retain(|h| !(h.kind == "A" && h.name.eq_ignore_ascii_case(&place.host)));
        hosts.hosts.push(Host {
            name: place.host.clone(),
            kind: "A".into(),
            address: ip.into(),
            mx_pref: String::new(),
            ttl: ttl.clamp(TTL_MIN, TTL_MAX).to_string(),
        });
        self.set_hosts(&place, &hosts).await?;
        Ok(place.data())
    }

    async fn delete_a(&self, name: &str, ip: &str, data: &Value) -> Result<(), String> {
        let _edit = EDITS.lock().await;
        let (place, mut hosts) = match Place::from_data(data) {
            Some(place) => {
                let hosts = self.get_hosts(&place).await?;
                (place, hosts)
            }
            None => self.find(name).await?,
        };
        let before = hosts.hosts.len();
        hosts.hosts.retain(|h| {
            !(h.kind == "A" && h.name.eq_ignore_ascii_case(&place.host) && h.address == ip)
        });
        if hosts.hosts.len() == before {
            return Ok(());
        }
        refuse_unkeepable(&hosts)?;
        self.set_hosts(&place, &hosts).await
    }
}

/// `setHosts` can't be given everything `getHosts` shows: refuse to rewrite a domain that
/// would lose records.
fn refuse_unkeepable(hosts: &Hosts) -> Result<(), String> {
    match hosts.hosts.iter().find(|h| h.kind == "CAA") {
        Some(h) => Err(tr!(
            "the domain has a CAA record ({}), which can't be kept when records are changed \
             through Namecheap's API; change this record by hand",
            h.name
        )),
        None => Ok(()),
    }
}

fn parse_hosts(xml: &str, domain: &str) -> Result<Hosts, String> {
    let result = tags(xml, "DomainDNSGetHostsResult")
        .into_iter()
        .next()
        .ok_or_else(|| tr!("Namecheap did not show the records of {domain}"))?;
    if attr(&result, "IsUsingOurDNS").is_some_and(|v| v.eq_ignore_ascii_case("false")) {
        return Err(tr!(
            "{domain} does not use Namecheap's DNS (BasicDNS, PremiumDNS or FreeDNS)"
        ));
    }
    let email_type = attr(&result, "EmailType")
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    let field = |a: &[(String, String)], name| attr(a, name).unwrap_or_default().to_string();
    let hosts = tags(xml, "host")
        .iter()
        .map(|a| Host {
            name: field(a, "Name"),
            kind: field(a, "Type").to_ascii_uppercase(),
            address: field(a, "Address"),
            mx_pref: field(a, "MXPref"),
            ttl: field(a, "TTL"),
        })
        .collect();
    Ok(Hosts { email_type, hosts })
}

// ---- just enough XML for Namecheap's responses ------------------------------------------------

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// The attributes of each `<tag ...>` in `xml`.
fn tags(xml: &str, tag: &str) -> Vec<Vec<(String, String)>> {
    let open = format!("<{tag}");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find(&open) {
        rest = &rest[i + open.len()..];
        // `<host` must not match `<hosts`.
        if !rest.starts_with(|c: char| c.is_whitespace() || c == '>' || c == '/') {
            continue;
        }
        let (attrs, after) = attributes(rest);
        out.push(attrs);
        rest = after;
    }
    out
}

/// Attributes up to the end of the tag, and what follows the tag.
fn attributes(mut s: &str) -> (Vec<(String, String)>, &str) {
    let mut attrs = Vec::new();
    loop {
        s = s.trim_start();
        if s.is_empty() {
            return (attrs, s);
        }
        if let Some(after) = s.strip_prefix("/>").or_else(|| s.strip_prefix('>')) {
            return (attrs, after);
        }
        let Some(eq) = s.find('=') else {
            return (attrs, "");
        };
        let name = s[..eq].trim().to_string();
        s = s[eq + 1..].trim_start();
        let Some(quote) = s.chars().next().filter(|c| *c == '"' || *c == '\'') else {
            return (attrs, "");
        };
        s = &s[1..];
        let Some(end) = s.find(quote) else {
            return (attrs, "");
        };
        attrs.push((name, unescape(&s[..end])));
        s = &s[end + 1..];
    }
}

/// The `<Error Number="...">text</Error>`s of a response.
fn errors(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<Error") {
        rest = &rest[i + "<Error".len()..];
        if !rest.starts_with(|c: char| c.is_whitespace() || c == '>') {
            continue;
        }
        let (attrs, after) = attributes(rest);
        let text = after.split("</Error>").next().unwrap_or_default().trim();
        let text = unescape(text);
        out.push(match attr(&attrs, "Number") {
            Some(n) => format!("{text} ({n})"),
            None => text,
        });
        rest = after;
    }
    out
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        let Some(end) = rest.find(';') else {
            break;
        };
        let entity = &rest[1..end];
        let c = match entity {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => entity
                .strip_prefix("#x")
                .or_else(|| entity.strip_prefix("#X"))
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').and_then(|d| d.parse().ok()))
                .and_then(char::from_u32),
        };
        if let Some(c) = c {
            out.push(c);
            rest = &rest[end + 1..];
        } else {
            out.push('&');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTS: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<ApiResponse Status="OK" xmlns="http://api.namecheap.com/xml.response">
  <Errors />
  <RequestedCommand>namecheap.domains.dns.getHosts</RequestedCommand>
  <CommandResponse Type="namecheap.domains.dns.getHosts">
    <DomainDNSGetHostsResult Domain="example.com" EmailType="MX" IsUsingOurDNS="true">
      <host HostId="1" Name="@" Type="A" Address="198.51.100.1" MXPref="10" TTL="1800" />
      <host HostId="2" Name="@" Type="TXT" Address="v=spf1 include:a &amp; &quot;b&quot;" MXPref="10" TTL="1800" />
      <host HostId="3" Name="@" Type="MX" Address="mx.example.net." MXPref="5" TTL="1800"/>
    </DomainDNSGetHostsResult>
  </CommandResponse>
</ApiResponse>"#;

    #[test]
    fn hosts_are_read() {
        let hosts = parse_hosts(HOSTS, "example.com").unwrap();
        assert_eq!(hosts.email_type.as_deref(), Some("MX"));
        assert_eq!(hosts.hosts.len(), 3);
        assert_eq!(hosts.hosts[1].address, r#"v=spf1 include:a & "b""#);
        assert_eq!(
            hosts.hosts[2],
            Host {
                name: "@".into(),
                kind: "MX".into(),
                address: "mx.example.net.".into(),
                mx_pref: "5".into(),
                ttl: "1800".into(),
            }
        );
        let other = HOSTS.replace(r#"IsUsingOurDNS="true""#, r#"IsUsingOurDNS="false""#);
        assert!(parse_hosts(&other, "example.com").is_err());
    }

    #[test]
    fn errors_are_read() {
        let xml = r#"<ApiResponse Status="ERROR" xmlns="http://api.namecheap.com/xml.response">
  <Errors><Error Number="1011150">Parameter RequestIP is invalid</Error></Errors>
</ApiResponse>"#;
        assert_eq!(
            errors(xml),
            vec!["Parameter RequestIP is invalid (1011150)"]
        );
        assert_eq!(unescape("a&#65;&#x42;&bogus c&"), "aAB&bogus c&");
    }

    #[test]
    fn places_and_configs() {
        let place = Place::new("example.co.uk", Some("vpn")).unwrap();
        assert_eq!(
            (place.sld.as_str(), place.tld.as_str()),
            ("example", "co.uk")
        );
        assert_eq!(Place::from_data(&place.data()), Some(place));
        assert_eq!(Place::new("example.com", None).unwrap().host, "@");

        let mut config = NamecheapConfig {
            api_user: "me".into(),
            api_key: "key".into(),
            username: None,
            client_ip: "203.0.113.1".into(),
            sandbox: false,
        };
        validate(&config).unwrap();
        config.client_ip = "2001:db8::1".into();
        assert!(validate(&config).is_err());
    }
}
