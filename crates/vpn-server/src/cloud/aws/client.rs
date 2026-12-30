use std::future::Future;
use std::time::{Duration, SystemTime};

use hyper::Method;
use serde_json::Value;
use vpn_i18n::tr;

use super::super::https::{self, enc};
use super::error::{AwsError, AwsResult};
use super::sign::{amz_date, sha256_hex, Signed, Signer};
use super::xml::{self, Element};
use super::API_VERSION;
use crate::api::AwsConfig;

pub struct Aws {
    pub(super) config: AwsConfig,
}

/// The parameters of an EC2 call, in the order they are set.
#[derive(Debug, Clone, Default)]
pub(super) struct Params(Vec<(String, String)>);

impl Params {
    pub(super) fn set(&mut self, name: impl Into<String>, value: impl ToString) -> &mut Self {
        self.0.push((name.into(), value.to_string()));
        self
    }

    /// `Filter.<n>.Name` and its one value.
    pub(super) fn filter(&mut self, n: usize, name: &str, value: &str) -> &mut Self {
        self.filter_any(n, name, &[value])
    }

    /// `Filter.<n>.Name` and the values any of which matches.
    pub(super) fn filter_any(&mut self, n: usize, name: &str, values: &[&str]) -> &mut Self {
        self.set(format!("Filter.{n}.Name"), name);
        for (i, value) in values.iter().enumerate() {
            self.set(format!("Filter.{n}.Value.{}", i + 1), value);
        }
        self
    }

    /// `TagSpecification.<n>`: the server's name and id on a resource of `kind`.
    pub(super) fn tags(&mut self, n: usize, kind: &str, name: &str, id: &str) -> &mut Self {
        let t = format!("TagSpecification.{n}");
        self.set(format!("{t}.ResourceType"), kind)
            .set(format!("{t}.Tag.1.Key"), "Name")
            .set(format!("{t}.Tag.1.Value"), name)
            .set(format!("{t}.Tag.2.Key"), super::TAG)
            .set(format!("{t}.Tag.2.Value"), id)
    }
}

impl Aws {
    pub fn new(config: AwsConfig) -> Self {
        Self { config }
    }

    /// The same account in another region (where a server was created).
    pub(super) fn in_region(&self, region: &str) -> Self {
        Self {
            config: AwsConfig {
                region: region.to_string(),
                ..self.config.clone()
            },
        }
    }

    fn host(&self) -> String {
        let region = &self.config.region;
        if region.starts_with("cn-") {
            format!("ec2.{region}.amazonaws.com.cn")
        } else {
            format!("ec2.{region}.amazonaws.com")
        }
    }

    /// Send `request`, signed, once.
    async fn post(&self, request: &Request<'_>) -> AwsResult<https::Response> {
        let payload_hash = sha256_hex(request.body.as_bytes());
        let date = amz_date(SystemTime::now());
        let mut signed = vec![
            ("content-type", request.content_type),
            ("host", request.host),
            ("x-amz-date", date.as_str()),
        ];
        if let Some(target) = request.target {
            signed.push(("x-amz-target", target));
        }
        let auth = Signer {
            access_key_id: &self.config.access_key_id,
            secret_access_key: &self.config.secret_access_key,
            region: request.region,
            service: request.service,
        }
        .authorization(&Signed {
            method: "POST",
            path: "/",
            query: "",
            headers: &signed,
            payload_hash: &payload_hash,
            date: &date,
        });
        let mut headers = vec![
            ("authorization", auth),
            ("content-type", request.content_type.to_string()),
            ("x-amz-date", date.clone()),
            ("accept", request.accept.to_string()),
        ];
        if let Some(target) = request.target {
            headers.push(("x-amz-target", target.to_string()));
        }
        https::send(
            Method::POST,
            request.host,
            "/",
            &headers,
            request.body.as_bytes().to_vec(),
        )
        .await
        .map_err(AwsError::local)
    }

    /// Call EC2's `action`; the answer's document element. Retries when EC2 asks to slow
    /// down or is briefly unavailable.
    pub(super) async fn call(&self, action: &str, params: &Params) -> AwsResult<Element> {
        let mut body = format!("Action={}&Version={API_VERSION}", enc(action));
        for (name, value) in &params.0 {
            body.push('&');
            body.push_str(&enc(name));
            body.push('=');
            body.push_str(&enc(value));
        }
        let host = self.host();
        let request = Request {
            host: &host,
            region: &self.config.region,
            service: "ec2",
            target: None,
            content_type: "application/x-www-form-urlencoded; charset=utf-8",
            accept: "text/xml",
            body: &body,
        };
        retried(|| async {
            let response = self.post(&request).await?;
            let text = response.text();
            let doc = xml::parse(&text);
            if response.success() {
                return doc.ok_or_else(|| {
                    AwsError::local(tr!("AWS sent something odd: {}", text.trim()))
                });
            }
            let error = doc.as_ref().and_then(|d| d.at("Errors/Error"));
            let field = |k: &str| error.and_then(|e| e.text_at(k)).map(str::to_string);
            Err(AwsError {
                status: response.status,
                code: field("Code").unwrap_or_default(),
                message: field("Message").unwrap_or_else(|| text.trim().to_string()),
            })
        })
        .await
    }

    /// Call `action` of the AWS Price List Query API (JSON) with `body`; its answer. Retries
    /// like [`Aws::call`].
    pub(super) async fn pricing(&self, action: &str, body: &Value) -> AwsResult<Value> {
        let region = &self.config.region;
        let (host, endpoint_region) = pricing_endpoint(region).ok_or_else(|| {
            AwsError::local(tr!("AWS publishes no prices through its API for {region}"))
        })?;
        let target = format!("AWSPriceListService.{action}");
        let body = body.to_string();
        let request = Request {
            host,
            region: endpoint_region,
            service: "pricing",
            target: Some(&target),
            content_type: "application/x-amz-json-1.1",
            accept: "application/json",
            body: &body,
        };
        retried(|| async {
            let response = self.post(&request).await?;
            let parsed: Option<Value> = serde_json::from_slice(&response.body).ok();
            if response.success() {
                return parsed.ok_or_else(|| {
                    let text = response.text();
                    AwsError::local(tr!("AWS sent something odd: {}", text.trim()))
                });
            }
            let field = |k: &str| {
                parsed
                    .as_ref()
                    .and_then(|p| p[k].as_str())
                    .map(str::to_string)
            };
            Err(AwsError {
                status: response.status,
                // `com.amazonaws.pricing#ThrottlingException` or just the name.
                code: field("__type")
                    .map(|t| t.rsplit('#').next().unwrap_or_default().to_string())
                    .unwrap_or_default(),
                message: field("message")
                    .or_else(|| field("Message"))
                    .unwrap_or_else(|| response.text().trim().to_string()),
            })
        })
        .await
    }
}

/// One request to an AWS API: a POST of `body` to `/` at `host`.
struct Request<'a> {
    host: &'a str,
    /// The region and service it is signed for.
    region: &'a str,
    service: &'a str,
    /// `X-Amz-Target`, which JSON APIs take the action from.
    target: Option<&'a str>,
    content_type: &'a str,
    accept: &'a str,
    body: &'a str,
}

/// The Price List Query API's endpoint for the account of `region`, and the region it is
/// signed for: it answers in a few regions only, for every region of its partition. GovCloud
/// has none.
fn pricing_endpoint(region: &str) -> Option<(&'static str, &'static str)> {
    if region.starts_with("cn-") {
        Some((
            "api.pricing.cn-northwest-1.amazonaws.com.cn",
            "cn-northwest-1",
        ))
    } else if region.starts_with("us-gov-") {
        None
    } else {
        Some(("api.pricing.us-east-1.amazonaws.com", "us-east-1"))
    }
}

/// `attempt` until it succeeds, fails for good, or has been retried a few times while AWS was
/// busy (asked to slow down, or briefly unavailable), waiting longer each time.
async fn retried<T, Fut>(mut attempt: impl FnMut() -> Fut) -> AwsResult<T>
where
    Fut: Future<Output = AwsResult<T>>,
{
    const RETRIES: u32 = 4;
    let mut delay = Duration::from_secs(2);
    for _ in 0..RETRIES {
        match attempt().await {
            Err(e) if e.busy() => {
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
            done => return done,
        }
    }
    attempt().await
}

/// The text at `path` in `e`, which EC2 always sends.
pub(super) fn required<'a>(e: &'a Element, path: &str) -> AwsResult<&'a str> {
    e.text_at(path)
        .ok_or_else(|| AwsError::local(tr!("AWS sent no {path}")))
}
