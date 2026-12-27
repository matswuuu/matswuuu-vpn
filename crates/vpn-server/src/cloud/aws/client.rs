use std::time::{Duration, SystemTime};

use hyper::Method;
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
        self.set(format!("Filter.{n}.Name"), name)
            .set(format!("Filter.{n}.Value.1"), value)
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
        let payload_hash = sha256_hex(body.as_bytes());
        let content_type = "application/x-www-form-urlencoded; charset=utf-8";
        let signer = Signer {
            access_key_id: &self.config.access_key_id,
            secret_access_key: &self.config.secret_access_key,
            region: &self.config.region,
            service: "ec2",
        };
        const RETRIES: u32 = 4;
        let mut delay = Duration::from_secs(2);
        let mut attempt = 0;
        loop {
            let date = amz_date(SystemTime::now());
            let auth = signer.authorization(&Signed {
                method: "POST",
                path: "/",
                query: "",
                headers: &[
                    ("content-type", content_type),
                    ("host", &host),
                    ("x-amz-date", &date),
                ],
                payload_hash: &payload_hash,
                date: &date,
            });
            let headers = [
                ("authorization", auth),
                ("content-type", content_type.to_string()),
                ("x-amz-date", date),
                ("accept", "text/xml".to_string()),
            ];
            let response = https::send(
                Method::POST,
                &host,
                "/",
                &headers,
                body.clone().into_bytes(),
            )
            .await
            .map_err(AwsError::local)?;
            let text = response.text();
            let doc = xml::parse(&text);
            if response.success() {
                return doc.ok_or_else(|| {
                    AwsError::local(tr!("AWS sent something odd: {}", text.trim()))
                });
            }
            let error = doc.as_ref().and_then(|d| d.at("Errors/Error"));
            let field = |k: &str| error.and_then(|e| e.text_at(k)).map(str::to_string);
            let error = AwsError {
                status: response.status,
                code: field("Code").unwrap_or_default(),
                message: field("Message").unwrap_or_else(|| text.trim().to_string()),
            };
            let busy = matches!(response.status, 500 | 502 | 503 | 504)
                || matches!(
                    error.code.as_str(),
                    "RequestLimitExceeded" | "Throttling" | "InternalError" | "Unavailable"
                );
            if !busy || attempt == RETRIES {
                return Err(error);
            }
            attempt += 1;
            tokio::time::sleep(delay).await;
            delay *= 2;
        }
    }
}

/// The text at `path` in `e`, which EC2 always sends.
pub(super) fn required<'a>(e: &'a Element, path: &str) -> AwsResult<&'a str> {
    e.text_at(path)
        .ok_or_else(|| AwsError::local(tr!("AWS sent no {path}")))
}
