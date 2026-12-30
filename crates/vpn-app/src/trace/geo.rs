//! Where routers are, roughly: ip-api.com's batch lookup (free over plain HTTP, up to 100
//! addresses at once), a service the IP check asks too. Routers' places are often only where
//! their network is registered: good for a picture of the route, no more.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use hyper::body::Bytes;
use serde::{Deserialize, Serialize};
use vpn_i18n::tr;

use crate::net;
use crate::tunnel::check::Probe;

const HOST: &str = "ip-api.com";
const PATH: &str = "/batch?fields=status,query,lat,lon,countryCode,city,isp,as";
/// The most addresses one request may ask about.
const BATCH: usize = 100;
const DEADLINE: Duration = Duration::from_secs(8);
const ANSWER_LIMIT: usize = 256 * 1024;

/// Where an address is.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Place {
    pub lat: f64,
    pub lon: f64,
    /// ISO 3166-1 alpha-2, upper case.
    pub country: Option<String>,
    pub city: Option<String>,
    /// The network's provider.
    pub isp: Option<String>,
    /// `AS13335`.
    pub asn: Option<String>,
}

/// The places of `ips` that the service knows.
// korsai-ignore[stringly-error]: the route only notes the message next to itself
pub async fn locate(probe: &Probe, ips: &[IpAddr]) -> Result<HashMap<IpAddr, Place>, String> {
    let mut unique: Vec<String> = ips.iter().map(ToString::to_string).collect();
    unique.sort();
    unique.dedup();
    let mut places = HashMap::new();
    for chunk in unique.chunks(BATCH) {
        let body = serde_json::to_vec(chunk).map_err(|e| e.to_string())?;
        let (status, answer) = net::post(
            probe,
            HOST,
            80,
            PATH,
            Bytes::from(body),
            DEADLINE,
            ANSWER_LIMIT,
        )
        .await?;
        if status != 200 {
            return Err(tr!("{host} answered {status}", host = HOST));
        }
        places.extend(parse(&String::from_utf8_lossy(&answer))?);
    }
    Ok(places)
}

/// One address's answer in a batch.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Found {
    status: String,
    query: String,
    lat: Option<f64>,
    lon: Option<f64>,
    country_code: Option<String>,
    city: Option<String>,
    isp: Option<String>,
    /// `AS15169 Google LLC`.
    #[serde(rename = "as")]
    asn: Option<String>,
}

/// The batch answer: an object for each address asked about.
fn parse(answer: &str) -> Result<HashMap<IpAddr, Place>, String> {
    let list: Vec<Found> =
        serde_json::from_str(answer).map_err(|e| tr!("unreadable answer: {e}"))?;
    let text = |v: Option<String>| v.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    Ok(list
        .into_iter()
        .filter(|f| f.status == "success")
        .filter_map(|f| {
            let ip = f.query.parse().ok()?;
            let place = Place {
                lat: f.lat?,
                lon: f.lon?,
                country: text(f.country_code).map(|c| c.to_ascii_uppercase()),
                city: text(f.city),
                isp: text(f.isp),
                asn: f
                    .asn
                    .as_deref()
                    .and_then(|a| a.split_whitespace().next())
                    .filter(|a| a.starts_with("AS"))
                    .map(str::to_string),
            };
            Some((ip, place))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_batch_answer() {
        let answer = r#"[
            {"status":"success","query":"8.8.8.8","lat":39.03,"lon":-77.5,"countryCode":"US",
             "city":"Ashburn","isp":"Google LLC","as":"AS15169 Google LLC"},
            {"status":"fail","query":"10.0.0.1","message":"private range"}
        ]"#;
        let places = parse(answer).unwrap();
        assert_eq!(places.len(), 1);
        let p = &places[&"8.8.8.8".parse::<IpAddr>().unwrap()];
        assert_eq!(p.city.as_deref(), Some("Ashburn"));
        assert_eq!(p.country.as_deref(), Some("US"));
        assert_eq!(p.asn.as_deref(), Some("AS15169"));
        assert!(parse("{}").is_err());
    }
}
