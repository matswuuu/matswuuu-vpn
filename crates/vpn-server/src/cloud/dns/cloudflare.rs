//! Cloudflare DNS ([API v4]), with an API token.
//!
//! [API v4]: https://developers.cloudflare.com/api/resources/dns/subresources/records/

use async_trait::async_trait;
use hyper::Method;
use serde_json::{json, Value};
use vpn_i18n::tr;

use super::{zone_candidates, DnsProvider};
use crate::api::CloudflareConfig;
use crate::cloud::https::{self, enc};

const HOST: &str = "api.cloudflare.com";
const BASE: &str = "/client/v4";

// korsai-ignore[stringly-error]: through `dns::validate_config` the message goes as is to whoever entered the config (an HTTP 400 body, the app's DNS provider form); no caller tells failures apart
pub fn validate(config: &CloudflareConfig) -> Result<(), String> {
    let token = config.api_token.trim();
    if token.is_empty() || token.contains(char::is_whitespace) {
        return Err(tr!(
            "the Cloudflare API token is missing or has spaces in it"
        ));
    }
    if let Some(zone) = &config.zone_id {
        if zone.len() != 32 || !zone.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(tr!(
                "Cloudflare zone ids are 32 hex digits (see the zone's Overview)"
            ));
        }
    }
    Ok(())
}

pub struct Cloudflare {
    config: CloudflareConfig,
}

/// What Cloudflare answered: its status and the `result`, or why it failed.
struct Answer {
    status: u16,
    result: Result<Value, String>,
}

impl Cloudflare {
    pub fn new(config: CloudflareConfig) -> Self {
        Self { config }
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Answer, String> {
        let mut headers = vec![(
            "authorization",
            format!("Bearer {}", self.config.api_token.trim()),
        )];
        let body = match body {
            Some(b) => {
                let b = b.to_string().into_bytes();
                headers.push(("content-type", "application/json".into()));
                headers.push(("content-length", b.len().to_string()));
                b
            }
            None => Vec::new(),
        };
        let response = https::send(method, HOST, &format!("{BASE}{path}"), &headers, body).await?;
        let value: Value = match serde_json::from_slice(&response.body) {
            Ok(value) => value,
            // A failure without JSON is reported below with its status and text.
            Err(_) if !response.success() => Value::Null,
            Err(e) => return Err(tr!("Cloudflare answered {}: {}", response.status, e)),
        };
        let result = if response.success() && value["success"] != false {
            Ok(value["result"].clone())
        } else {
            let errors: Vec<String> = value["errors"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|e| match e["message"].as_str() {
                    Some(m) => format!("{m} ({})", e["code"]),
                    None => e.to_string(),
                })
                .collect();
            Err(if errors.is_empty() {
                tr!(
                    "Cloudflare answered {}: {}",
                    response.status,
                    response.text()
                )
            } else {
                tr!("Cloudflare: {e}", e = errors.join("; "))
            })
        };
        Ok(Answer {
            status: response.status,
            result,
        })
    }

    async fn ok(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value, String> {
        self.call(method, path, body).await?.result
    }

    /// The zone `name` is in: the configured one, or the longest zone of the account that
    /// `name` ends in.
    async fn zone(&self, name: &str) -> Result<String, String> {
        if let Some(zone) = &self.config.zone_id {
            return Ok(zone.clone());
        }
        for (zone, _) in zone_candidates(name).into_iter().rev() {
            let zones = self
                .ok(Method::GET, &format!("/zones?name={}", enc(zone)), None)
                .await?;
            if let Some(id) = zones
                .as_array()
                .and_then(|z| z.first())
                .and_then(|z| z["id"].as_str())
            {
                return Ok(id.to_string());
            }
        }
        Err(tr!(
            "no zone of this Cloudflare account (that the token may read) holds {name}"
        ))
    }
}

#[async_trait]
impl DnsProvider for Cloudflare {
    async fn set_a(&self, name: &str, ip: &str, ttl: u32) -> Result<Value, String> {
        let zone = self.zone(name).await?;
        let records = format!("/zones/{zone}/dns_records");
        let existing = self
            .ok(
                Method::GET,
                &format!("{records}?type=A&name={}", enc(name)),
                None,
            )
            .await?;
        let ids: Vec<String> = existing
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| r["id"].as_str().map(str::to_string))
            .collect();
        let body = json!({
            "type": "A",
            "name": name,
            "content": ip,
            "ttl": ttl,
            "proxied": false,
            "comment": "vpn-server",
        });
        let record = match ids.split_first() {
            Some((first, rest)) => {
                let record = self
                    .ok(Method::PUT, &format!("{records}/{first}"), Some(body))
                    .await?;
                for id in rest {
                    self.ok(Method::DELETE, &format!("{records}/{id}"), None)
                        .await?;
                }
                record
            }
            None => self.ok(Method::POST, &records, Some(body)).await?,
        };
        let id = record["id"]
            .as_str()
            .ok_or_else(|| tr!("Cloudflare did not say the record's id"))?;
        Ok(json!({ "zone": zone, "record": id }))
    }

    async fn delete_a(&self, _name: &str, ip: &str, data: &Value) -> Result<(), String> {
        let (Some(zone), Some(id)) = (data["zone"].as_str(), data["record"].as_str()) else {
            return Err(tr!("the record's zone and id are not known"));
        };
        let path = format!("/zones/{zone}/dns_records/{id}");
        let current = self.call(Method::GET, &path, None).await?;
        let record = match current.result {
            Ok(record) => record,
            Err(_) if current.status == 404 => return Ok(()),
            Err(e) => return Err(e),
        };
        if record["type"] != "A" || record["content"] != ip {
            return Ok(());
        }
        let deleted = self.call(Method::DELETE, &path, None).await?;
        match deleted.result {
            Err(_) if deleted.status == 404 => Ok(()),
            r => r.map(|_| ()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configs() {
        let config = |token: &str, zone: Option<&str>| CloudflareConfig {
            api_token: token.into(),
            zone_id: zone.map(str::to_string),
        };
        validate(&config("tok_123", None)).unwrap();
        validate(&config("tok", Some("0123456789abcdef0123456789abcdef"))).unwrap();
        assert!(validate(&config("", None)).is_err());
        assert!(validate(&config("a b", None)).is_err());
        assert!(validate(&config("tok", Some("example.com"))).is_err());
    }
}
