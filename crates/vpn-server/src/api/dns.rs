use serde::{Deserialize, Serialize};
// ---- The DNS provider and the records that point at nodes and cloud servers ------------------

/// The account at a DNS provider where A records for nodes and cloud servers are made; a
/// server has at most one. Tagged by `kind`. `PUT /dns/provider` takes it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum DnsConfig {
    Cloudflare(CloudflareConfig),
    Namecheap(NamecheapConfig),
}

impl DnsConfig {
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Cloudflare(_) => "cloudflare",
            Self::Namecheap(_) => "namecheap",
        }
    }

    /// What the provider is called: `Cloudflare`, `Namecheap`.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Cloudflare(_) => "Cloudflare",
            Self::Namecheap(_) => "Namecheap",
        }
    }

    /// The config without its secrets, as the API shows it.
    pub fn redacted(&self) -> Self {
        match self {
            Self::Cloudflare(c) => Self::Cloudflare(CloudflareConfig {
                api_token: String::new(),
                ..c.clone()
            }),
            Self::Namecheap(c) => Self::Namecheap(NamecheapConfig {
                api_key: String::new(),
                ..c.clone()
            }),
        }
    }

    /// Take the secrets this config leaves empty from `stored`, the config it replaces.
    pub fn keep_secrets(&mut self, stored: &Self) {
        match (self, stored) {
            (Self::Cloudflare(new), Self::Cloudflare(old)) if new.api_token.trim().is_empty() => {
                new.api_token.clone_from(&old.api_token);
            }
            (Self::Namecheap(new), Self::Namecheap(old)) if new.api_key.trim().is_empty() => {
                new.api_key.clone_from(&old.api_key);
            }
            _ => {}
        }
    }
}

/// A Cloudflare API token with *Zone → DNS → Edit* (and *Zone → Zone → Read*, unless
/// `zone_id` is given) for the zones records go in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudflareConfig {
    /// Never sent back; empty on `PUT` keeps it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_token: String,
    /// The zone every record goes in; by default the zone is looked up by the record's name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
}

/// Namecheap API access (*Profile → Tools → Namecheap API Access*). The domains must use
/// Namecheap's DNS, and `client_ip` must be on the API's whitelist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamecheapConfig {
    pub api_user: String,
    /// Never sent back; empty on `PUT` keeps it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_key: String,
    /// The account the domains are in; defaults to `api_user`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    /// The (whitelisted) public IPv4 address this server calls the API from.
    pub client_ip: String,
    /// Use the sandbox API (`api.sandbox.namecheap.com`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sandbox: bool,
}

/// The server's DNS provider, as `GET /dns/provider` shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProvider {
    /// Without secrets. On `PUT`, secrets left empty keep the stored ones (same kind only).
    pub config: DnsConfig,
    /// How many nodes and cloud servers have a record there. While any do, the provider
    /// can't be removed or switched to another kind.
    pub records: usize,
}

/// Point an A record at a node or cloud server, at the server's DNS provider. A record of
/// the same name that is there already is replaced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecordSpec {
    /// Fully qualified name, e.g. `vpn.example.com`.
    pub name: String,
    /// Seconds; defaults to [`DEFAULT_DNS_TTL`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// IPv4 address it points at. For a node it defaults to the node's address: its public
    /// address or host if that is an IPv4 address, else what that name resolves to. Cloud
    /// servers always use their own address, so it must be left out for them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
}

pub const DEFAULT_DNS_TTL: u32 = 300;
/// TTLs every provider takes.
pub const DNS_TTL_RANGE: std::ops::RangeInclusive<u32> = 60..=86400;

/// A node's or cloud server's A record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    pub ttl: u32,
    /// The address it points at; `None` until it is made (the server has no address yet,
    /// or making it failed: see `error`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    /// Why making it failed last time. Setting the record again tries again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `name` lowercased and without a trailing dot, if it is a valid host name with at least
/// two labels.
// korsai-ignore[stringly-error]: the message goes as is to whoever typed the name (an HTTP 400 body from the DNS routes, the app's DNS form); no caller tells failures apart
pub fn normalize_dns_name(name: &str) -> Result<String, String> {
    let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = name.split('.').collect();
    let ok = name.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        Ok(name)
    } else {
        Err(vpn_i18n::tr!(
            "{name:?} is not a fully qualified host name (like vpn.example.com)"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_names_and_secrets() {
        assert_eq!(
            normalize_dns_name(" VPN.Example.com. ").unwrap(),
            "vpn.example.com"
        );
        for bad in [
            "",
            "localhost",
            "a..b",
            "-a.com",
            "a_b.com",
            "*.example.com",
        ] {
            assert!(normalize_dns_name(bad).is_err(), "{bad}");
        }
        let config: DnsConfig = serde_json::from_str(
            r#"{"kind":"namecheap","api_user":"u","api_key":"secret","client_ip":"203.0.113.1"}"#,
        )
        .unwrap();
        let shown = serde_json::to_string(&config.redacted()).unwrap();
        assert!(!shown.contains("secret") && !shown.contains("sandbox"));
        let mut update = config.redacted();
        update.keep_secrets(&config);
        assert_eq!(update, config);
    }
}
