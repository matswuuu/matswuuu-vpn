//! Which IP address the internet sees: popular IP checking services, in Russia and worldwide,
//! asked at once over the route in use (through the VPN when one is up), each with what it
//! tells about the address (country, city, ISP, …). They can disagree: split routing sends
//! sites in Russia directly, and geolocation databases differ.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;
use tokio::task::JoinSet;
use vpn_i18n::tr;

use crate::net;
use crate::tunnel::check::Probe;

/// How long one service has to answer.
const DEADLINE: Duration = Duration::from_secs(8);
/// The most of an answer read: enough for a JSON object, or a page with the address near its
/// top.
const ANSWER_LIMIT: usize = 256 * 1024;
/// Longest text kept from a field.
const FIELD_LIMIT: usize = 120;

/// Where a service is: its answer is what sites there see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Group {
    Ru,
    World,
}

/// What a service tells about the address it sees.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Found {
    pub ip: Option<String>,
    /// ISO 3166-1 alpha-2, upper case.
    pub country: Option<String>,
    pub region: Option<String>,
    pub city: Option<String>,
    /// The provider (or organisation) the address belongs to.
    pub isp: Option<String>,
    /// `AS13335`.
    pub asn: Option<String>,
    /// IANA name, `Europe/Amsterdam`.
    pub timezone: Option<String>,
    /// The address's reverse DNS name.
    pub hostname: Option<String>,
}

/// One service's answer, or how far it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IpReport {
    pub id: &'static str,
    pub name: &'static str,
    /// What to show for where it is, `yandex.ru`.
    pub site: &'static str,
    pub group: Group,
    /// It answered or failed; false while it is still asked.
    pub done: bool,
    #[serde(flatten)]
    pub found: Found,
    /// How long it took to answer, in milliseconds.
    pub ms: Option<u64>,
    pub error: Option<String>,
}

type Parse = fn(&str) -> Result<Found, String>;

/// An IP checking service: where to ask, and how to read its answer.
struct Service {
    id: &'static str,
    name: &'static str,
    site: &'static str,
    group: Group,
    host: &'static str,
    tls: bool,
    path: &'static str,
    parse: Parse,
}

/// The services, in the order their details are preferred: the most detailed first.
const SERVICES: &[Service] = &[
    Service {
        id: "ipinfo",
        name: "ipinfo.io",
        site: "ipinfo.io",
        group: Group::World,
        host: "ipinfo.io",
        tls: true,
        path: "/json",
        parse: ipinfo,
    },
    Service {
        id: "ip-api",
        name: "ip-api",
        site: "ip-api.com",
        group: Group::World,
        host: "ip-api.com",
        // Free only over plain HTTP.
        tls: false,
        path: "/json/?fields=status,message,query,countryCode,regionName,city,isp,as,timezone",
        parse: ip_api,
    },
    Service {
        id: "ipwhois",
        name: "ipwho.is",
        site: "ipwho.is",
        group: Group::World,
        host: "ipwho.is",
        tls: true,
        path: "/",
        parse: ipwhois,
    },
    Service {
        id: "ipsb",
        name: "IP.SB",
        site: "ip.sb",
        group: Group::World,
        host: "api.ip.sb",
        tls: true,
        path: "/geoip",
        parse: ipsb,
    },
    Service {
        id: "ifconfig",
        name: "ifconfig.co",
        site: "ifconfig.co",
        group: Group::World,
        host: "ifconfig.co",
        tls: true,
        path: "/json",
        parse: ifconfig,
    },
    Service {
        id: "cloudflare",
        name: "Cloudflare",
        site: "cloudflare.com",
        group: Group::World,
        host: "www.cloudflare.com",
        tls: true,
        path: "/cdn-cgi/trace",
        parse: cloudflare,
    },
    Service {
        id: "ipify",
        name: "ipify",
        site: "ipify.org",
        group: Group::World,
        host: "api.ipify.org",
        tls: true,
        path: "/?format=json",
        parse: ipify,
    },
    Service {
        id: "aws",
        name: "Amazon AWS",
        site: "checkip.amazonaws.com",
        group: Group::World,
        host: "checkip.amazonaws.com",
        tls: true,
        path: "/",
        parse: plain,
    },
    Service {
        id: "2ip",
        name: "2ip",
        site: "2ip.ru",
        group: Group::Ru,
        host: "api.2ip.io",
        tls: true,
        path: "/",
        parse: two_ip,
    },
    Service {
        id: "sypexgeo",
        name: "Sypex Geo",
        site: "sypexgeo.net",
        group: Group::Ru,
        host: "api.sypexgeo.net",
        tls: true,
        path: "/json/",
        parse: sypexgeo,
    },
    Service {
        id: "yandex",
        name: "Яндекс",
        site: "yandex.ru",
        group: Group::Ru,
        host: "yandex.ru",
        tls: true,
        path: "/internet/api/v0/ip",
        parse: yandex,
    },
    Service {
        id: "mailru",
        name: "Mail.ru",
        site: "ip.mail.ru",
        group: Group::Ru,
        host: "ip.mail.ru",
        tls: true,
        path: "/ip.html",
        parse: mail_ru,
    },
    Service {
        id: "nicru",
        name: "RU-CENTER",
        site: "ip.nic.ru",
        group: Group::Ru,
        host: "ip.nic.ru",
        tls: true,
        path: "/",
        parse: nic_ru,
    },
];

/// Every service, not asked yet.
pub fn pending() -> Vec<IpReport> {
    SERVICES
        .iter()
        .map(|s| IpReport {
            id: s.id,
            name: s.name,
            site: s.site,
            group: s.group,
            done: false,
            found: Found::default(),
            ms: None,
            error: None,
        })
        .collect()
}

/// Ask every service at once over `probe`. `update` gets all of them (the ones still asked
/// too) each time one answers or fails; the result is them all, done.
// korsai-ignore[stringly-error]: its one caller, the `ip_check` command, returns the message to the UI as is; nothing tells failures apart
pub async fn check(
    probe: &Probe,
    update: impl Fn(&[IpReport]) + Send + Sync + 'static,
) -> Result<Vec<IpReport>, String> {
    let reports = Arc::new(Mutex::new(pending()));
    let update = Arc::new(update);
    update(&lock(&reports));
    let mut set = JoinSet::new();
    for (i, s) in SERVICES.iter().enumerate() {
        let probe = probe.clone();
        let reports = reports.clone();
        let update = update.clone();
        set.spawn(vpn_i18n::scoped(async move {
            let started = Instant::now();
            let asked = ask(&probe, s).await;
            let all = {
                let mut all = lock(&reports);
                let r = &mut all[i];
                r.done = true;
                match asked {
                    Ok(found) => {
                        r.found = found;
                        r.ms = Some(net::millis(started.elapsed()));
                    }
                    Err(e) => r.error = Some(e),
                }
                all.clone()
            };
            update(&all);
        }));
    }
    while set.join_next().await.is_some() {}
    let mut all = lock(&reports).clone();
    if place_unplaced(probe, &mut all).await {
        update(&all);
    }
    Ok(all)
}

/// Services to look an address up at when none of those asked placed it (the ones telling
/// where the address is can all fail over a route, leaving only those that tell just the
/// address): `{ip}` is replaced with it.
const LOOKUPS: &[(&str, bool, &str, Parse)] = &[
    ("ipwho.is", true, "/{ip}", ipwhois),
    (
        "ip-api.com",
        false,
        "/json/{ip}?fields=status,message,query,countryCode,regionName,city,isp,as,timezone",
        ip_api,
    ),
];

/// The addresses in `reports` that no service placed in a country, each looked up by itself;
/// what is found fills in what the services seeing it left out. True if anything was found.
async fn place_unplaced(probe: &Probe, reports: &mut [IpReport]) -> bool {
    let mut unplaced: Vec<String> = Vec::new();
    for r in reports.iter() {
        if let Some(ip) = &r.found.ip {
            let placed = reports
                .iter()
                .any(|o| o.found.ip.as_ref() == Some(ip) && o.found.country.is_some());
            if !placed && !unplaced.contains(ip) {
                unplaced.push(ip.clone());
            }
        }
    }
    let mut any = false;
    for ip in unplaced {
        let Some(found) = look_up(probe, &ip).await else {
            continue;
        };
        for r in reports
            .iter_mut()
            .filter(|r| r.found.ip.as_ref() == Some(&ip))
        {
            fill_in(&mut r.found, &found);
        }
        any = true;
    }
    any
}

/// Where `ip` is, from the first of [`LOOKUPS`] that places it: over `probe`, else directly.
async fn look_up(probe: &Probe, ip: &str) -> Option<Found> {
    let probes = [probe.clone(), Probe::Direct];
    for (host, tls, path, parse) in LOOKUPS {
        let path = path.replace("{ip}", ip);
        let port = if *tls { 443 } else { 80 };
        for p in &probes {
            let Ok((status, body)) =
                net::get(p, host, port, *tls, &path, DEADLINE, ANSWER_LIMIT).await
            else {
                continue;
            };
            if !(200..300).contains(&status) {
                continue;
            }
            match parse(&String::from_utf8_lossy(&body)) {
                // Only about the address asked: a service ignoring the path tells the asker's.
                Ok(f) if f.ip.as_deref() == Some(ip) && f.country.is_some() => return Some(f),
                _ => {}
            }
        }
    }
    None
}

/// `from`'s details where `to` has none (the address stays).
fn fill_in(to: &mut Found, from: &Found) {
    let fields = [
        (&mut to.country, &from.country),
        (&mut to.region, &from.region),
        (&mut to.city, &from.city),
        (&mut to.isp, &from.isp),
        (&mut to.asn, &from.asn),
        (&mut to.timezone, &from.timezone),
        (&mut to.hostname, &from.hostname),
    ];
    for (to, from) in fields {
        if to.is_none() {
            to.clone_from(from);
        }
    }
}

fn lock(reports: &Mutex<Vec<IpReport>>) -> std::sync::MutexGuard<'_, Vec<IpReport>> {
    reports
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One service's answer, read.
async fn ask(probe: &Probe, s: &Service) -> Result<Found, String> {
    let port = if s.tls { 443 } else { 80 };
    let (status, body) =
        net::get(probe, s.host, port, s.tls, s.path, DEADLINE, ANSWER_LIMIT).await?;
    if !(200..300).contains(&status) {
        return Err(tr!("{host} answered HTTP {status}", host = s.host));
    }
    let text = String::from_utf8_lossy(&body);
    let found = (s.parse)(&text)?;
    if found.ip.is_none() {
        return Err(tr!("{host} sent no IP address", host = s.host));
    }
    Ok(found)
}

// ---- reading the answers --------------------------------------------------------------------

/// `s` as an IP address, written the usual way.
fn ip(s: &str) -> Option<String> {
    s.trim().parse::<IpAddr>().ok().map(|a| a.to_string())
}

/// `s` trimmed, without control characters and capped; `None` when that leaves nothing.
fn text(s: &str) -> Option<String> {
    let s: String = s
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(FIELD_LIMIT)
        .collect();
    (!s.is_empty()).then_some(s)
}

/// `s` as an ISO country code: two letters (not `XX`, unknown, nor Cloudflare's `T1`, Tor).
fn country(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_uppercase();
    (s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()) && s != "XX").then_some(s)
}

/// A JSON value's text: a string, or a number written out.
fn field(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => text(s),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// An AS number as `AS123`, from `123`, `"123"` or `"AS123"`.
fn asn(v: &Value) -> Option<String> {
    let s = field(v)?;
    let digits = s
        .strip_prefix("AS")
        .or_else(|| s.strip_prefix("as"))
        .unwrap_or(&s);
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
        .then(|| format!("AS{digits}"))
}

/// `AS13335 Cloudflare, Inc.` as the AS number and the name.
fn as_and_name(s: &str) -> (Option<String>, Option<String>) {
    match s.trim().split_once(' ') {
        Some((n, name)) if asn(&Value::String(n.into())).is_some() => {
            (asn(&Value::String(n.into())), text(name))
        }
        _ => (None, text(s)),
    }
}

fn json(s: &str) -> Result<Value, String> {
    serde_json::from_str(s.trim()).map_err(|_| tr!("the answer is not JSON"))
}

fn ipinfo(s: &str) -> Result<Found, String> {
    let v = json(s)?;
    let (asn, isp) = v["org"].as_str().map_or_default(as_and_name);
    Ok(Found {
        ip: v["ip"].as_str().and_then(ip),
        country: v["country"].as_str().and_then(country),
        region: field(&v["region"]),
        city: field(&v["city"]),
        isp,
        asn,
        timezone: field(&v["timezone"]),
        hostname: field(&v["hostname"]),
    })
}

fn ip_api(s: &str) -> Result<Found, String> {
    let v = json(s)?;
    if v["status"].as_str() == Some("fail") {
        return Err(field(&v["message"]).unwrap_or_else(|| tr!("the service failed")));
    }
    let (asn, as_name) = v["as"].as_str().map_or_default(as_and_name);
    Ok(Found {
        ip: v["query"].as_str().and_then(ip),
        country: v["countryCode"].as_str().and_then(country),
        region: field(&v["regionName"]),
        city: field(&v["city"]),
        isp: field(&v["isp"]).or(as_name),
        asn,
        timezone: field(&v["timezone"]),
        hostname: None,
    })
}

fn ipwhois(s: &str) -> Result<Found, String> {
    let v = json(s)?;
    if v["success"].as_bool() == Some(false) {
        return Err(field(&v["message"]).unwrap_or_else(|| tr!("the service failed")));
    }
    let c = &v["connection"];
    Ok(Found {
        ip: v["ip"].as_str().and_then(ip),
        country: v["country_code"].as_str().and_then(country),
        region: field(&v["region"]),
        city: field(&v["city"]),
        isp: field(&c["isp"]).or_else(|| field(&c["org"])),
        asn: asn(&c["asn"]),
        timezone: field(&v["timezone"]["id"]),
        hostname: None,
    })
}

fn ipsb(s: &str) -> Result<Found, String> {
    let v = json(s)?;
    Ok(Found {
        ip: v["ip"].as_str().and_then(ip),
        country: v["country_code"].as_str().and_then(country),
        region: field(&v["region"]),
        city: field(&v["city"]),
        isp: field(&v["isp"]).or_else(|| field(&v["asn_organization"])),
        asn: asn(&v["asn"]),
        timezone: field(&v["timezone"]),
        hostname: None,
    })
}

fn ifconfig(s: &str) -> Result<Found, String> {
    let v = json(s)?;
    Ok(Found {
        ip: v["ip"].as_str().and_then(ip),
        country: v["country_iso"].as_str().and_then(country),
        region: field(&v["region_name"]),
        city: field(&v["city"]),
        isp: field(&v["asn_org"]),
        asn: asn(&v["asn"]),
        timezone: field(&v["time_zone"]),
        hostname: field(&v["hostname"]),
    })
}

/// `key=value` lines.
fn cloudflare(s: &str) -> Result<Found, String> {
    let get = |key: &str| {
        s.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
    };
    Ok(Found {
        ip: get("ip").and_then(ip),
        country: get("loc").and_then(country),
        ..Found::default()
    })
}

fn ipify(s: &str) -> Result<Found, String> {
    Ok(Found {
        ip: json(s)?["ip"].as_str().and_then(ip),
        ..Found::default()
    })
}

/// Just the address.
fn plain(s: &str) -> Result<Found, String> {
    Ok(Found {
        ip: ip(s),
        ..Found::default()
    })
}

/// The address as a JSON string.
fn yandex(s: &str) -> Result<Found, String> {
    Ok(Found {
        ip: json(s)?.as_str().and_then(ip),
        ..Found::default()
    })
}

fn two_ip(s: &str) -> Result<Found, String> {
    let v = json(s)?;
    Ok(Found {
        ip: v["ip"].as_str().and_then(ip),
        country: v["code"].as_str().and_then(country),
        region: field(&v["region"]),
        city: field(&v["city"]),
        isp: field(&v["asn"]["name"]),
        asn: asn(&v["asn"]["id"]),
        timezone: field(&v["timezone"]),
        hostname: None,
    })
}

fn sypexgeo(s: &str) -> Result<Found, String> {
    let v = json(s)?;
    if let Some(e) = v["error"].as_str().and_then(text) {
        return Err(e);
    }
    // Its names in the UI's language where it has them.
    let key = match vpn_i18n::current() {
        vpn_i18n::Locale::Ru => "name_ru",
        vpn_i18n::Locale::En => "name_en",
    };
    let name = |o: &Value| field(&o[key]).or_else(|| field(&o["name_en"]));
    Ok(Found {
        ip: v["ip"].as_str().and_then(ip),
        country: v["country"]["iso"].as_str().and_then(country),
        region: name(&v["region"]),
        city: name(&v["city"]),
        timezone: field(&v["region"]["timezone"]).or_else(|| field(&v["country"]["timezone"])),
        ..Found::default()
    })
}

/// JSONP: `callback({"ipAddress": "…", …})`.
fn mail_ru(s: &str) -> Result<Found, String> {
    let (start, end) = (s.find('{'), s.rfind('}'));
    let object = match (start, end) {
        (Some(a), Some(b)) if a < b => &s[a..=b],
        _ => return Err(tr!("the answer is not JSON")),
    };
    Ok(Found {
        ip: json(object)?["ipAddress"].as_str().and_then(ip),
        ..Found::default()
    })
}

/// A web page: the address shown after `REMOTE_ADDR`.
fn nic_ru(s: &str) -> Result<Found, String> {
    let after = s.find("REMOTE_ADDR").map_or("", |i| &s[i..]);
    Ok(Found {
        ip: first_ip(after),
        ..Found::default()
    })
}

/// The first IP address written in `s`.
fn first_ip(s: &str) -> Option<String> {
    s.split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':'))
        .map(|w| w.trim_matches(|c| c == '.' || c == ':'))
        .find_map(|w| {
            (w.contains('.') || w.matches(':').count() >= 2)
                .then(|| ip(w))
                .flatten()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ipinfo() {
        let f = ipinfo(
            r#"{"ip": "203.0.113.7", "hostname": "h.example", "city": "Amsterdam",
                "region": "North Holland", "country": "NL",
                "org": "AS218721 HOSTOX GROUP S.R.L.", "timezone": "Europe/Amsterdam"}"#,
        )
        .unwrap();
        assert_eq!(
            f,
            Found {
                ip: Some("203.0.113.7".into()),
                country: Some("NL".into()),
                region: Some("North Holland".into()),
                city: Some("Amsterdam".into()),
                isp: Some("HOSTOX GROUP S.R.L.".into()),
                asn: Some("AS218721".into()),
                timezone: Some("Europe/Amsterdam".into()),
                hostname: Some("h.example".into()),
            }
        );
    }

    #[test]
    fn reads_ip_api_and_its_failures() {
        let f = ip_api(
            r#"{"status":"success","countryCode":"NL","regionName":"North Holland","city":"Amsterdam",
                "timezone":"Europe/Amsterdam","isp":"Hostox Group S.R.L.","as":"AS218721 HOSTOX","query":"203.0.113.7"}"#,
        )
        .unwrap();
        assert_eq!(f.ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(f.isp.as_deref(), Some("Hostox Group S.R.L."));
        assert_eq!(f.asn.as_deref(), Some("AS218721"));
        assert_eq!(
            ip_api(r#"{"status":"fail","message":"reserved range"}"#).unwrap_err(),
            "reserved range"
        );
    }

    #[test]
    fn reads_ipwhois_ipsb_ifconfig_and_2ip() {
        let f = ipwhois(
            r#"{"ip":"203.0.113.7","success":true,"country_code":"NL","region":"NH","city":"Amsterdam",
                "connection":{"asn":218721,"org":"Hostox","isp":"Hostox Group"},"timezone":{"id":"Europe/Amsterdam"}}"#,
        )
        .unwrap();
        assert_eq!(
            (f.asn.as_deref(), f.isp.as_deref(), f.timezone.as_deref()),
            (
                Some("AS218721"),
                Some("Hostox Group"),
                Some("Europe/Amsterdam")
            )
        );
        assert!(ipwhois(r#"{"success":false,"message":"limit"}"#).is_err());

        let f = ipsb(
            r#"{"ip":"2001:db8::1","country_code":"nl","asn":218721,"asn_organization":"Hostox"}"#,
        )
        .unwrap();
        assert_eq!(
            (f.ip.as_deref(), f.country.as_deref(), f.isp.as_deref()),
            (Some("2001:db8::1"), Some("NL"), Some("Hostox"))
        );

        let f = ifconfig(r#"{"ip":"203.0.113.7","country_iso":"US","asn":"AS14962","asn_org":"NCR-252","hostname":"h"}"#).unwrap();
        assert_eq!(
            (f.asn.as_deref(), f.isp.as_deref()),
            (Some("AS14962"), Some("NCR-252"))
        );

        let f = two_ip(r#"{"ip":"203.0.113.7","code":"NL","city":"Amsterdam","asn":{"id":218721,"name":"HSTX"}}"#).unwrap();
        assert_eq!(
            (f.country.as_deref(), f.asn.as_deref(), f.isp.as_deref()),
            (Some("NL"), Some("AS218721"), Some("HSTX"))
        );
    }

    #[test]
    fn reads_the_plain_answers() {
        let f =
            cloudflare("fl=1\nh=www.cloudflare.com\nip=203.0.113.7\ncolo=AMS\nloc=NL\n").unwrap();
        assert_eq!(
            (f.ip.as_deref(), f.country.as_deref()),
            (Some("203.0.113.7"), Some("NL"))
        );
        // Tor and unknown aren't countries.
        assert_eq!(
            cloudflare("ip=203.0.113.7\nloc=T1\n").unwrap().country,
            None
        );
        assert_eq!(
            cloudflare("ip=203.0.113.7\nloc=XX\n").unwrap().country,
            None
        );
        assert_eq!(
            ipify(r#"{"ip":"203.0.113.7"}"#).unwrap().ip.as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(
            plain("203.0.113.7\n").unwrap().ip.as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(
            yandex("\"203.0.113.7\"").unwrap().ip.as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(
            mail_ru(r#"(none)({"ipAddress": "203.0.113.7", "xForwardedFor": "(none)"})"#)
                .unwrap()
                .ip
                .as_deref(),
            Some("203.0.113.7")
        );
        assert!(mail_ru("oops").is_err());
    }

    #[test]
    fn reads_a_page() {
        let page = r#"<div>10.12.2026 14:09:33 MSK</div><div class="title">Ваш IPv4-адрес</div>
            <div class="en-title">REMOTE_ADDR</div></div><div>203.0.113.7</div>"#;
        assert_eq!(nic_ru(page).unwrap().ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(
            first_ip("<b>2001:db8::7</b>").as_deref(),
            Some("2001:db8::7")
        );
        assert_eq!(nic_ru("<html>no address</html>").unwrap().ip, None);
    }

    #[test]
    fn fills_in_only_what_is_missing() {
        let mut to = Found {
            ip: Some("203.0.113.7".into()),
            city: Some("Moscow".into()),
            ..Found::default()
        };
        fill_in(
            &mut to,
            &Found {
                ip: Some("198.51.100.1".into()),
                country: Some("RU".into()),
                city: Some("Elsewhere".into()),
                ..Found::default()
            },
        );
        assert_eq!(
            (to.ip.as_deref(), to.country.as_deref(), to.city.as_deref()),
            (Some("203.0.113.7"), Some("RU"), Some("Moscow"))
        );
    }

    #[test]
    fn rejects_garbage() {
        assert!(ipinfo("<html>").is_err());
        let f = ipinfo(r#"{"ip":"not an ip","country":"Netherlands"}"#).unwrap();
        assert_eq!((f.ip, f.country), (None, None));
        assert_eq!(plain("<html>").unwrap().ip, None);
        let long = "x".repeat(1000);
        assert_eq!(text(&long).unwrap().len(), FIELD_LIMIT);
        assert_eq!(text(" a\u{7}b "), Some("ab".into()));
        assert_eq!(asn(&Value::String("ASX".into())), None);
    }

    #[test]
    fn every_service_starts_pending() {
        let all = pending();
        assert_eq!(all.len(), SERVICES.len());
        assert!(all.iter().all(|r| !r.done && r.found.ip.is_none()));
        assert!(all.iter().any(|r| r.group == Group::Ru));
        let v = serde_json::to_value(&all[0]).unwrap();
        assert_eq!(v["id"], "ipinfo");
        assert_eq!(v["group"], "world");
        // `found` is flattened into the report.
        assert_eq!(v["ip"], Value::Null);
        assert!(v.get("found").is_none());
    }

    /// The real services, when this machine has internet:
    /// `cargo test -p vpn-app --lib ipcheck::tests::real -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "needs internet"]
    async fn real_services() {
        let all = check(&Probe::Direct, |_| {}).await.unwrap();
        for r in &all {
            println!("{:<12} {:?} {:?}", r.id, r.found, r.error);
        }
        assert!(all.iter().all(|r| r.done));
        assert!(all.iter().filter(|r| r.found.ip.is_some()).count() >= all.len() / 2);
    }

    #[tokio::test]
    #[ignore = "needs internet"]
    async fn real_lookup() {
        let f = look_up(&Probe::Direct, "1.1.1.1").await.unwrap();
        println!("{f:?}");
        assert_eq!(f.ip.as_deref(), Some("1.1.1.1"));
        assert!(f.country.is_some());
    }
}
