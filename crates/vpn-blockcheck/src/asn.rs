//! The prefixes an autonomous system announces, from RIPEstat, kept for a day.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use vpn_i18n::tr;

use crate::http;

const KEEP: Duration = Duration::from_secs(24 * 60 * 60);
const TIMEOUT: Duration = Duration::from_secs(20);
const LIMIT: usize = 16 * 1024 * 1024;

/// An AS and which of its prefixes are blocked: their first address is in a blocked subnet or
/// a CDN range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsnInfo {
    pub asn: u32,
    pub prefixes: Vec<IpNet>,
    pub blocked_prefixes: Vec<IpNet>,
}

#[derive(Default)]
pub(crate) struct AsnCache(Mutex<HashMap<u32, (Instant, Vec<IpNet>)>>);

#[derive(Deserialize)]
struct RipeStat {
    data: RipeStatData,
}

#[derive(Deserialize)]
struct RipeStatData {
    prefixes: Vec<RipeStatPrefix>,
}

#[derive(Deserialize)]
struct RipeStatPrefix {
    prefix: String,
}

impl AsnCache {
    /// The prefixes `asn` announces; `None` for an AS RIPEstat doesn't know.
    pub(crate) async fn prefixes(&self, asn: u32) -> Result<Option<Vec<IpNet>>, String> {
        if let Some(prefixes) = self.cached(asn) {
            return Ok(Some(prefixes));
        }
        let url =
            format!("https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}");
        let response = http::fetch(&url, LIMIT, TIMEOUT).await?;
        if response.status == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&response.status) {
            return Err(tr!("RIPEstat: HTTP {status}", status = response.status));
        }
        let prefixes = parse(&response.body)?;
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(asn, (Instant::now(), prefixes.clone()));
        Ok(Some(prefixes))
    }

    fn cached(&self, asn: u32) -> Option<Vec<IpNet>> {
        let mut cache = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        cache.retain(|_, (at, _)| at.elapsed() < KEEP);
        cache.get(&asn).map(|(_, prefixes)| prefixes.clone())
    }
}

fn parse(body: &[u8]) -> Result<Vec<IpNet>, String> {
    let stat: RipeStat =
        serde_json::from_slice(body).map_err(|e| tr!("RIPEstat answered unexpectedly: {e}"))?;
    Ok(stat
        .data
        .prefixes
        .iter()
        .filter_map(|p| p.prefix.parse::<IpNet>().ok())
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_ripestat_prefixes() {
        let body = br#"{"data":{"prefixes":[{"prefix":"192.0.2.0/24","timelines":[]},
            {"prefix":"2001:db8::/32"},{"prefix":"junk"}]},"status":"ok"}"#;
        assert_eq!(
            parse(body).unwrap(),
            vec![
                "192.0.2.0/24".parse::<IpNet>().unwrap(),
                "2001:db8::/32".parse().unwrap()
            ]
        );
        assert!(parse(b"<html>").is_err());
    }
}
