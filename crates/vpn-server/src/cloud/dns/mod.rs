//! DNS providers: A records that point a name at a node or a cloud server.
//!
//! A [`DnsProvider`] makes or replaces the A record of a name, and deletes it again. Records
//! are deleted only while they still point at the address they were made for, so a name
//! that was pointed elsewhere meanwhile (at a new server, say) is left alone.

pub mod cloudflare;
pub mod namecheap;
#[cfg(feature = "server")]
pub mod routes;

use async_trait::async_trait;

use crate::api::DnsConfig;

#[async_trait]
pub trait DnsProvider: Send + Sync {
    /// Point the A record of `name` (fully qualified, lowercase) at `ip`, replacing the A
    /// records the name has. Returns what [`delete_a`](Self::delete_a) needs to find it.
    async fn set_a(&self, name: &str, ip: &str, ttl: u32) -> Result<serde_json::Value, String>;

    /// Delete the A record of `name` that [`set_a`](Self::set_a) made, if it still points at
    /// `ip`. Gone already is fine; safe to repeat.
    async fn delete_a(&self, name: &str, ip: &str, data: &serde_json::Value) -> Result<(), String>;
}

/// The real DNS provider of `config`.
pub fn provider(config: &DnsConfig) -> Box<dyn DnsProvider> {
    match config {
        DnsConfig::Cloudflare(c) => Box::new(cloudflare::Cloudflare::new(c.clone())),
        DnsConfig::Namecheap(c) => Box::new(namecheap::Namecheap::new(c.clone())),
    }
}

/// Check a DNS provider config before it is stored.
// korsai-ignore[stringly-error]: the message goes as is to whoever entered the config (an HTTP 400 body from `PUT /dns/provider`, the app's DNS provider form); no caller tells failures apart
pub fn validate_config(config: &DnsConfig) -> Result<(), String> {
    match config {
        DnsConfig::Cloudflare(c) => cloudflare::validate(c),
        DnsConfig::Namecheap(c) => namecheap::validate(c),
    }
}

/// The zones `name` may be in, shortest first: `a.b.example.com` gives `example.com`,
/// `b.example.com` and itself. Each comes with the part of `name` before it (`None` for the
/// zone apex).
pub(crate) fn zone_candidates(name: &str) -> Vec<(&str, Option<&str>)> {
    let dots: Vec<usize> = name.match_indices('.').map(|(i, _)| i).collect();
    let mut out = Vec::new();
    // `example.com` starts after the second to last dot (or at 0).
    for k in (0..dots.len()).rev() {
        let start = if k == 0 { 0 } else { dots[k - 1] + 1 };
        let host = (start > 0).then(|| &name[..start - 1]);
        out.push((&name[start..], host));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zones_of_a_name() {
        assert_eq!(
            zone_candidates("a.b.example.com"),
            vec![
                ("example.com", Some("a.b")),
                ("b.example.com", Some("a")),
                ("a.b.example.com", None),
            ]
        );
        assert_eq!(zone_candidates("example.com"), vec![("example.com", None)]);
    }
}
