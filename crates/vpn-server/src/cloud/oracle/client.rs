use std::time::{Duration, SystemTime};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hyper::Method;
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use serde_json::Value;
use vpn_i18n::tr;

use super::super::https;
use super::error::{OciError, OciResult};
use super::sign::{http_date, signing_key, signing_string};
use super::CORE;
use crate::api::OracleConfig;
pub struct Oracle {
    pub(super) config: OracleConfig,
    pub(super) key: RsaKeyPair,
    pub(super) key_id: String,
}

impl Oracle {
    // korsai-ignore[stringly-error]: the message (why the API key can't be used) goes through `Providers::provider` to an HTTP 500 body via `ApiErr::internal` or to the app's error for renting a server; no caller tells failures apart
    pub fn new(config: OracleConfig) -> Result<Self, String> {
        let key = signing_key(&config.private_key)?;
        let key_id = format!("{}/{}/{}", config.tenancy, config.user, config.fingerprint);
        Ok(Self {
            config,
            key,
            key_id,
        })
    }

    pub(super) fn compartment(&self) -> &str {
        self.config
            .compartment
            .as_deref()
            .unwrap_or(&self.config.tenancy)
    }

    pub(super) fn core_host(&self) -> String {
        format!("iaas.{}.oraclecloud.com", self.config.region)
    }

    pub(super) fn identity_host(&self) -> String {
        format!("identity.{}.oci.oraclecloud.com", self.config.region)
    }

    pub(super) fn sign(&self, data: &[u8]) -> OciResult<String> {
        let mut sig = vec![0u8; self.key.public().modulus_len()];
        self.key
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), data, &mut sig)
            .map_err(|_| OciError::local(tr!("signing the request failed")))?;
        Ok(STANDARD.encode(sig))
    }

    /// One signed request; the raw response. Retries when OCI asks to slow down.
    pub(super) async fn raw(
        &self,
        method: Method,
        host: &str,
        path: &str,
        body: Option<&Value>,
    ) -> OciResult<https::Response> {
        let body = body.map(|b| serde_json::to_vec(b).expect("JSON values serialize"));
        let mut delay = Duration::from_secs(2);
        for attempt in 0.. {
            let date = http_date(SystemTime::now());
            let (string, signed, hash) =
                signing_string(&method, path, host, &date, body.as_deref());
            let auth = format!(
                "Signature version=\"1\",keyId=\"{}\",algorithm=\"rsa-sha256\",headers=\"{signed}\",signature=\"{}\"",
                self.key_id,
                self.sign(string.as_bytes())?
            );
            let mut headers = vec![
                ("date", date),
                ("authorization", auth),
                ("accept", "application/json".to_string()),
            ];
            if let (Some(hash), Some(body)) = (hash, &body) {
                headers.push(("x-content-sha256", hash));
                headers.push(("content-type", "application/json".into()));
                headers.push(("content-length", body.len().to_string()));
            }
            let response = https::send(
                method.clone(),
                host,
                path,
                &headers,
                body.clone().unwrap_or_default(),
            )
            .await
            .map_err(OciError::local)?;
            if matches!(response.status, 429 | 503) && attempt < 4 {
                tokio::time::sleep(delay).await;
                delay *= 2;
                continue;
            }
            if response.success() {
                return Ok(response);
            }
            let parsed: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
            let field = |k: &str| parsed.get(k).and_then(Value::as_str).map(str::to_string);
            return Err(OciError {
                status: response.status,
                code: field("code").unwrap_or_default(),
                message: field("message").unwrap_or_else(|| response.text().trim().to_string()),
            });
        }
        unreachable!("the loop only ends by returning")
    }

    pub(super) async fn call(
        &self,
        method: Method,
        host: &str,
        path: &str,
        body: Option<&Value>,
    ) -> OciResult<Value> {
        let response = self.raw(method, host, path, body).await?;
        if response.body.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&response.body)
            .map_err(|e| OciError::local(tr!("Oracle Cloud sent something odd: {e}")))
    }

    pub(super) async fn get(&self, path: &str) -> OciResult<Value> {
        self.call(
            Method::GET,
            &self.core_host(),
            &format!("{CORE}{path}"),
            None,
        )
        .await
    }

    pub(super) async fn post(&self, path: &str, body: &Value) -> OciResult<Value> {
        self.call(
            Method::POST,
            &self.core_host(),
            &format!("{CORE}{path}"),
            Some(body),
        )
        .await
    }

    pub(super) async fn put(&self, path: &str, body: &Value) -> OciResult<Value> {
        self.call(
            Method::PUT,
            &self.core_host(),
            &format!("{CORE}{path}"),
            Some(body),
        )
        .await
    }

    pub(super) async fn delete_path(&self, path: &str) -> OciResult<()> {
        self.call(
            Method::DELETE,
            &self.core_host(),
            &format!("{CORE}{path}"),
            None,
        )
        .await
        .map(|_| ())
    }

    /// Wait until the resource at `path` is `AVAILABLE`.
    pub(super) async fn wait_available(&self, path: &str) -> OciResult<Value> {
        for _ in 0..90 {
            let r = self.get(path).await?;
            match r["lifecycleState"].as_str() {
                Some("AVAILABLE") => return Ok(r),
                Some("PROVISIONING" | "UPDATING") | None => {}
                Some(other) => {
                    return Err(OciError::local(tr!("{path} is {other}")));
                }
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        Err(OciError::local(tr!("{path} did not become available")))
    }

    /// The first live resource of a list query, if any.
    pub(super) async fn find(&self, path: &str) -> OciResult<Option<Value>> {
        let list = self.get(path).await?;
        Ok(list.as_array().and_then(|items| {
            items
                .iter()
                .find(|i| {
                    matches!(
                        i["lifecycleState"].as_str(),
                        Some("AVAILABLE" | "PROVISIONING" | "UPDATING")
                    )
                })
                .cloned()
        }))
    }

    pub(super) async fn find_or_create(
        &self,
        list: &str,
        create: &str,
        body: Value,
    ) -> OciResult<Value> {
        let found = match self.find(list).await? {
            Some(found) => found,
            None => self.post(create, &body).await?,
        };
        let id = id_of(&found)?;
        self.wait_available(&format!("{create}/{id}")).await
    }
}

pub(super) fn id_of(v: &Value) -> OciResult<String> {
    str_field(v, "id")
}

pub(super) fn str_field(v: &Value, key: &str) -> OciResult<String> {
    v[key]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| OciError::local(tr!("Oracle Cloud sent no {key}")))
}
