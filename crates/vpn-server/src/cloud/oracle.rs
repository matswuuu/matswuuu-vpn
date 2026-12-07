//! Oracle Cloud Infrastructure: servers are compute instances, each behind a network security
//! group (NSG) of its own that holds its network rules.
//!
//! Requests are signed with the user's API key ([OCI request signatures]). Without a
//! configured subnet, a VCN called `vpn-server` is set up once (internet gateway, a route to
//! it, a public subnet whose security list lets nothing in but path MTU discovery) and shared
//! by every server; whatever reaches a server is then exactly what its NSG allows.
//!
//! [OCI request signatures]: https://docs.oracle.com/en-us/iaas/Content/API/Concepts/signingrequests.htm

use std::collections::BTreeSet;
use std::fmt::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hyper::Method;
use ring::rand::SystemRandom;
use ring::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::PrivateKeyDer;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use vpn_i18n::tr;

use super::https::{self, query};
use super::{CloudProvider, CreateRequest, InstanceState, Phase};
use crate::api::{FirewallProtocol, FirewallRule, OracleConfig, OracleShape, ServerSize};

/// Core services API version (compute, networking).
const CORE: &str = "/20160918";
/// Name of the shared network this server sets up.
const NETWORK_NAME: &str = "vpn-server";
const VCN_CIDR: &str = "10.77.0.0/16";
const SUBNET_CIDR: &str = "10.77.0.0/24";
/// Freeform tag on everything created for a server: its id here.
const TAG: &str = "vpn-server";
/// OCI takes at most this many rules per add/remove call.
const RULES_PER_CALL: usize = 25;
const DEFAULT_UBUNTU: &str = "24.04";

/// The shape for `size`: the configured one, or the default.
pub fn shape(config: &OracleConfig, size: ServerSize) -> OracleShape {
    if let Some(s) = config.shapes.get(size) {
        return s.clone();
    }
    let flex = |shape: &str, ocpus, memory_gb| OracleShape {
        shape: shape.into(),
        ocpus: Some(ocpus),
        memory_gb: Some(memory_gb),
    };
    match size {
        // Always Free eligible (in the home region).
        ServerSize::Minimal => OracleShape {
            shape: "VM.Standard.E2.1.Micro".into(),
            ocpus: None,
            memory_gb: None,
        },
        // As small as Minimal, but paid: for when the Always Free micro shape is out of capacity.
        ServerSize::Small => flex("VM.Standard.E3.Flex", 1, 1),
        ServerSize::Medium => flex("VM.Standard.E4.Flex", 1, 8),
        ServerSize::High => flex("VM.Standard.E4.Flex", 2, 16),
    }
}

impl OracleShape {
    fn is_flex(&self) -> bool {
        self.shape.ends_with(".Flex")
    }

    pub fn describe(&self) -> String {
        match (self.ocpus, self.memory_gb, self.shape.as_str()) {
            (Some(c), Some(m), _) => tr!("{} ({c} OCPU, {m} GB)", self.shape),
            (_, _, "VM.Standard.E2.1.Micro") => tr!("{} (1 OCPU, 1 GB)", self.shape),
            _ => self.shape.clone(),
        }
    }
}

fn is_ocid(s: &str, kind: &str) -> bool {
    s.starts_with(&format!("ocid1.{kind}.")) && !s.contains(|c: char| c.is_whitespace() || c == '/')
}

pub fn validate(c: &OracleConfig) -> Result<(), String> {
    if c.region.is_empty()
        || !c
            .region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(tr!("region looks like eu-frankfurt-1"));
    }
    if !is_ocid(&c.tenancy, "tenancy") {
        return Err(tr!("tenancy must be a tenancy OCID (ocid1.tenancy...)"));
    }
    if !is_ocid(&c.user, "user") {
        return Err(tr!("user must be a user OCID (ocid1.user...)"));
    }
    let fp_ok = c.fingerprint.split(':').count() == 16
        && c.fingerprint
            .split(':')
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
    if !fp_ok {
        return Err(tr!("fingerprint looks like 12:34:56:...:ef (16 hex pairs)"));
    }
    if let Some(comp) = &c.compartment {
        if !is_ocid(comp, "compartment") && !is_ocid(comp, "tenancy") {
            return Err(tr!("compartment must be a compartment OCID"));
        }
    }
    if c.subnet.as_deref().is_some_and(|s| !is_ocid(s, "subnet")) {
        return Err(tr!("subnet must be a subnet OCID"));
    }
    if c.image.as_deref().is_some_and(|s| !is_ocid(s, "image")) {
        return Err(tr!("image must be an image OCID"));
    }
    for size in ServerSize::ALL {
        let s = shape(c, size);
        if s.shape.trim().is_empty() || s.shape.contains(char::is_whitespace) {
            return Err(tr!("the {} shape has no name", size.name()));
        }
        if s.is_flex() && (s.ocpus.is_none() || s.memory_gb.is_none()) {
            return Err(tr!(
                "{} is flexible: give the {} size ocpus and memory_gb",
                s.shape,
                size.name()
            ));
        }
    }
    if c.boot_volume_gb.is_some_and(|g| g < 47) {
        return Err(tr!("boot volumes are at least 47 GB"));
    }
    signing_key(&c.private_key).map(|_| ())
}

fn signing_key(pem: &str) -> Result<RsaKeyPair, String> {
    let der = PrivateKeyDer::from_pem_slice(pem.trim().as_bytes()).map_err(|e| {
        tr!("private_key is not a PEM private key: {e} (encrypted keys aren't supported)")
    })?;
    let key = match &der {
        PrivateKeyDer::Pkcs8(k) => RsaKeyPair::from_pkcs8(k.secret_pkcs8_der()),
        PrivateKeyDer::Pkcs1(k) => RsaKeyPair::from_der(k.secret_pkcs1_der()),
        _ => return Err(tr!("private_key must be an RSA key")),
    };
    key.map_err(|e| tr!("private_key is not a usable RSA key: {e}"))
}

/// `t` as an HTTP date (`Wed, 02 Dec 2026 10:00:00 GMT`).
fn http_date(t: SystemTime) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let days = secs / 86400;
    let rem = secs % 86400;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{}, {day:02} {} {year} {:02}:{:02}:{:02} GMT",
        DAYS[(days % 7) as usize],
        MONTHS[(month - 1) as usize],
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Percent-encode a query value.
/// An error OCI answered with.
#[derive(Debug, Clone)]
struct OciError {
    status: u16,
    code: String,
    message: String,
}

impl std::fmt::Display for OciError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.status == 0 {
            return f.write_str(&self.message);
        }
        f.write_str(&tr!(
            "Oracle Cloud: {} {}: {}",
            self.status,
            self.code,
            self.message
        ))
    }
}

impl OciError {
    fn local(message: impl Into<String>) -> Self {
        Self {
            status: 0,
            code: String::new(),
            message: message.into(),
        }
    }

    fn not_found(&self) -> bool {
        self.status == 404
    }
}

type OciResult<T> = Result<T, OciError>;

fn text(e: OciError) -> String {
    e.to_string()
}

/// The headers that are signed and the string to sign, per the OCI spec: `(request-target)`,
/// `date` and `host`, plus the body's hash, type and length for requests with a body.
fn signing_string(
    method: &Method,
    path: &str,
    host: &str,
    date: &str,
    body: Option<&[u8]>,
) -> (String, &'static str, Option<String>) {
    let mut s = format!(
        "(request-target): {} {path}\ndate: {date}\nhost: {host}",
        method.as_str().to_ascii_lowercase()
    );
    match body {
        Some(body) => {
            let hash = STANDARD.encode(Sha256::digest(body));
            let _ = write!(
                s,
                "\nx-content-sha256: {hash}\ncontent-type: application/json\ncontent-length: {}",
                body.len()
            );
            (
                s,
                "(request-target) date host x-content-sha256 content-type content-length",
                Some(hash),
            )
        }
        None => (s, "(request-target) date host", None),
    }
}

pub struct Oracle {
    config: OracleConfig,
    key: RsaKeyPair,
    key_id: String,
}

impl Oracle {
    pub fn new(config: OracleConfig) -> Result<Self, String> {
        let key = signing_key(&config.private_key)?;
        let key_id = format!("{}/{}/{}", config.tenancy, config.user, config.fingerprint);
        Ok(Self {
            config,
            key,
            key_id,
        })
    }

    fn compartment(&self) -> &str {
        self.config
            .compartment
            .as_deref()
            .unwrap_or(&self.config.tenancy)
    }

    fn core_host(&self) -> String {
        format!("iaas.{}.oraclecloud.com", self.config.region)
    }

    fn identity_host(&self) -> String {
        format!("identity.{}.oci.oraclecloud.com", self.config.region)
    }

    fn sign(&self, data: &[u8]) -> OciResult<String> {
        let mut sig = vec![0u8; self.key.public().modulus_len()];
        self.key
            .sign(&RSA_PKCS1_SHA256, &SystemRandom::new(), data, &mut sig)
            .map_err(|_| OciError::local(tr!("signing the request failed")))?;
        Ok(STANDARD.encode(sig))
    }

    /// One signed request; the raw response. Retries when OCI asks to slow down.
    async fn raw(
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

    async fn call(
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

    async fn get(&self, path: &str) -> OciResult<Value> {
        self.call(
            Method::GET,
            &self.core_host(),
            &format!("{CORE}{path}"),
            None,
        )
        .await
    }

    async fn post(&self, path: &str, body: &Value) -> OciResult<Value> {
        self.call(
            Method::POST,
            &self.core_host(),
            &format!("{CORE}{path}"),
            Some(body),
        )
        .await
    }

    async fn put(&self, path: &str, body: &Value) -> OciResult<Value> {
        self.call(
            Method::PUT,
            &self.core_host(),
            &format!("{CORE}{path}"),
            Some(body),
        )
        .await
    }

    async fn delete_path(&self, path: &str) -> OciResult<()> {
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
    async fn wait_available(&self, path: &str) -> OciResult<Value> {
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
    async fn find(&self, path: &str) -> OciResult<Option<Value>> {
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

    async fn find_or_create(&self, list: &str, create: &str, body: Value) -> OciResult<Value> {
        let found = match self.find(list).await? {
            Some(found) => found,
            None => self.post(create, &body).await?,
        };
        let id = id_of(&found)?;
        self.wait_available(&format!("{create}/{id}")).await
    }

    /// The subnet and VCN for servers: the configured subnet, or the shared network (set up
    /// on first use).
    async fn network(&self) -> OciResult<(String, String)> {
        if let Some(subnet) = &self.config.subnet {
            let s = self.get(&format!("/subnets/{subnet}")).await?;
            return Ok((subnet.clone(), str_field(&s, "vcnId")?));
        }
        // One setup at a time, so two servers created at once share one network.
        static SETUP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _guard = SETUP.lock().await;
        let c = self.compartment().to_string();
        let tags = json!({ TAG: "network" });
        let vcn = self
            .find_or_create(
                &format!(
                    "/vcns?{}",
                    query(&[("compartmentId", &c), ("displayName", NETWORK_NAME)])
                ),
                "/vcns",
                json!({
                    "compartmentId": c, "displayName": NETWORK_NAME, "cidrBlocks": [VCN_CIDR],
                    "dnsLabel": "vpnserver", "freeformTags": tags,
                }),
            )
            .await?;
        let vcn_id = id_of(&vcn)?;
        let in_vcn = |extra: &[(&str, &str)]| {
            let mut pairs = vec![
                ("compartmentId", c.as_str()),
                ("vcnId", vcn_id.as_str()),
                ("displayName", NETWORK_NAME),
            ];
            pairs.extend_from_slice(extra);
            query(&pairs)
        };
        let gateway = self
            .find_or_create(
                &format!("/internetGateways?{}", in_vcn(&[])),
                "/internetGateways",
                json!({
                    "compartmentId": c, "vcnId": vcn_id, "displayName": NETWORK_NAME,
                    "isEnabled": true, "freeformTags": tags,
                }),
            )
            .await?;
        let gateway_id = id_of(&gateway)?;

        let route_table = str_field(&vcn, "defaultRouteTableId")?;
        let table = self.get(&format!("/routeTables/{route_table}")).await?;
        let mut routes = table["routeRules"].as_array().cloned().unwrap_or_default();
        if !routes
            .iter()
            .any(|r| r["destination"].as_str() == Some("0.0.0.0/0"))
        {
            routes.push(json!({
                "destination": "0.0.0.0/0", "destinationType": "CIDR_BLOCK",
                "networkEntityId": gateway_id,
            }));
            self.put(
                &format!("/routeTables/{route_table}"),
                &json!({ "routeRules": routes }),
            )
            .await?;
        }

        let security_list = self
            .find_or_create(
                &format!("/securityLists?{}", in_vcn(&[])),
                "/securityLists",
                json!({
                    "compartmentId": c, "vcnId": vcn_id, "displayName": NETWORK_NAME,
                    "freeformTags": tags,
                    "egressSecurityRules": [{
                        "destination": "0.0.0.0/0", "destinationType": "CIDR_BLOCK",
                        "protocol": "all", "isStateless": false,
                    }],
                    // Nothing comes in here; each server's NSG lets its own traffic in.
                    "ingressSecurityRules": [path_mtu_rule()],
                }),
            )
            .await?;
        let subnet = self
            .find_or_create(
                &format!("/subnets?{}", in_vcn(&[])),
                "/subnets",
                json!({
                    "compartmentId": c, "vcnId": vcn_id, "displayName": NETWORK_NAME,
                    "cidrBlock": SUBNET_CIDR, "dnsLabel": "servers",
                    "routeTableId": route_table,
                    "securityListIds": [id_of(&security_list)?],
                    "prohibitPublicIpOnVnic": false, "freeformTags": tags,
                }),
            )
            .await?;
        Ok((id_of(&subnet)?, vcn_id))
    }

    async fn image(&self, shape: &str) -> OciResult<String> {
        if let Some(image) = &self.config.image {
            return Ok(image.clone());
        }
        let version = self
            .config
            .ubuntu_version
            .as_deref()
            .unwrap_or(DEFAULT_UBUNTU);
        let list = self
            .get(&format!(
                "/images?{}",
                query(&[
                    ("compartmentId", self.compartment()),
                    ("operatingSystem", "Canonical Ubuntu"),
                    ("operatingSystemVersion", version),
                    ("shape", shape),
                    ("lifecycleState", "AVAILABLE"),
                    ("sortBy", "TIMECREATED"),
                    ("sortOrder", "DESC"),
                    ("limit", "1"),
                ])
            ))
            .await?;
        list.as_array()
            .and_then(|l| l.first())
            .map(id_of)
            .transpose()?
            .ok_or_else(|| {
                OciError::local(tr!(
                    "no Canonical Ubuntu {version} image for {shape} in {}",
                    self.config.region
                ))
            })
    }

    async fn availability_domains(&self) -> OciResult<Vec<String>> {
        if let Some(ad) = &self.config.availability_domain {
            return Ok(vec![ad.clone()]);
        }
        let list = self
            .call(
                Method::GET,
                &self.identity_host(),
                &format!(
                    "{CORE}/availabilityDomains?{}",
                    query(&[("compartmentId", &self.config.tenancy)])
                ),
                None,
            )
            .await?;
        let names: Vec<String> = list.as_array().map_or_else(Vec::new, |l| {
            l.iter()
                .filter_map(|a| a["name"].as_str().map(str::to_string))
                .collect()
        });
        if names.is_empty() {
            return Err(OciError::local(tr!(
                "the region has no availability domains"
            )));
        }
        Ok(names)
    }

    /// Every security rule of NSG `nsg`.
    async fn nsg_rules(&self, nsg: &str) -> OciResult<Vec<Value>> {
        let mut rules = Vec::new();
        let mut page: Option<String> = None;
        loop {
            let mut q = vec![("limit", "1000")];
            if let Some(p) = &page {
                q.push(("page", p));
            }
            let path = format!(
                "{CORE}/networkSecurityGroups/{nsg}/securityRules?{}",
                query(&q)
            );
            let response = self
                .raw(Method::GET, &self.core_host(), &path, None)
                .await?;
            let items: Vec<Value> = serde_json::from_slice(&response.body)
                .map_err(|e| OciError::local(tr!("reading the NSG's rules: {e}")))?;
            rules.extend(items);
            match response.header("opc-next-page") {
                Some(next) => page = Some(next),
                None => return Ok(rules),
            }
        }
    }

    /// Make NSG `nsg` hold exactly `desired`: add what is missing first, then remove the rest,
    /// so nothing allowed is ever cut off in between.
    async fn sync_nsg(&self, nsg: &str, desired: &[Value]) -> OciResult<()> {
        let existing = self.nsg_rules(nsg).await?;
        let have: BTreeSet<String> = existing.iter().map(rule_key).collect();
        let want: BTreeSet<String> = desired.iter().map(rule_key).collect();
        let add: Vec<&Value> = desired
            .iter()
            .filter(|r| !have.contains(&rule_key(r)))
            .collect();
        for chunk in add.chunks(RULES_PER_CALL) {
            self.post(
                &format!("/networkSecurityGroups/{nsg}/actions/addSecurityRules"),
                &json!({ "securityRules": chunk }),
            )
            .await?;
        }
        let remove: Vec<String> = existing
            .iter()
            .filter(|r| !want.contains(&rule_key(r)))
            .filter_map(|r| r["id"].as_str().map(str::to_string))
            .collect();
        for chunk in remove.chunks(RULES_PER_CALL) {
            self.post(
                &format!("/networkSecurityGroups/{nsg}/actions/removeSecurityRules"),
                &json!({ "securityRuleIds": chunk }),
            )
            .await?;
        }
        Ok(())
    }

    async fn launch(
        &self,
        request: &CreateRequest<'_>,
        subnet: &str,
        nsg: &str,
    ) -> OciResult<String> {
        let shape = shape(&self.config, request.size);
        let image = self.image(&shape.shape).await?;
        let mut source = json!({ "sourceType": "image", "imageId": image });
        if let Some(gb) = self.config.boot_volume_gb {
            source["bootVolumeSizeInGBs"] = json!(gb);
        }
        let mut body = json!({
            "compartmentId": self.compartment(),
            "displayName": request.name,
            "shape": shape.shape,
            "sourceDetails": source,
            "createVnicDetails": {
                "subnetId": subnet, "assignPublicIp": true, "nsgIds": [nsg],
                "displayName": request.name,
            },
            // Only the first-boot script: no keys for the image's default user.
            "metadata": { "user_data": STANDARD.encode(request.user_data) },
            "instanceOptions": { "areLegacyImdsEndpointsDisabled": true },
            "freeformTags": { TAG: request.id },
        });
        if shape.is_flex() {
            body["shapeConfig"] = json!({ "ocpus": shape.ocpus, "memoryInGBs": shape.memory_gb });
        }
        // Capacity differs between availability domains: try each until one takes it.
        let mut errors = Vec::new();
        for ad in self.availability_domains().await? {
            body["availabilityDomain"] = json!(ad);
            match self.post("/instances", &body).await {
                Ok(instance) => return id_of(&instance),
                Err(e) if matches!(e.status, 401 | 403) => return Err(e),
                Err(e) => errors.push(format!("{ad}: {e}")),
            }
        }
        Err(OciError::local(tr!(
            "no availability domain could launch {}: {}",
            shape.shape,
            errors.join("; ")
        )))
    }

    async fn create_inner(&self, request: &CreateRequest<'_>) -> OciResult<Value> {
        let (subnet, vcn) = self.network().await?;
        let nsg = self
            .post(
                "/networkSecurityGroups",
                &json!({
                    "compartmentId": self.compartment(), "vcnId": vcn,
                    "displayName": format!("vpn-server-{}", request.name),
                    "freeformTags": { TAG: request.id },
                }),
            )
            .await?;
        let nsg = id_of(&nsg)?;
        let launched = async {
            self.wait_available(&format!("/networkSecurityGroups/{nsg}"))
                .await?;
            self.sync_nsg(&nsg, &nsg_rules(request.rules)).await?;
            self.launch(request, &subnet, &nsg).await
        }
        .await;
        match launched {
            Ok(instance) => Ok(json!({
                "compartment": self.compartment(), "instance": instance, "nsg": nsg,
            })),
            Err(e) => {
                if let Err(cleanup) = self
                    .delete_path(&format!("/networkSecurityGroups/{nsg}"))
                    .await
                {
                    eprintln!("vpn-server: could not delete NSG {nsg} again: {cleanup}");
                }
                Err(e)
            }
        }
    }

    async fn console_inner(&self, instance: &str) -> OciResult<String> {
        let history = self
            .post(
                "/instanceConsoleHistories",
                &json!({ "instanceId": instance, "freeformTags": { TAG: "console" } }),
            )
            .await?;
        let id = id_of(&history)?;
        let read = async {
            for _ in 0..30 {
                let h = self.get(&format!("/instanceConsoleHistories/{id}")).await?;
                match h["lifecycleState"].as_str() {
                    Some("SUCCEEDED") => {
                        let data = self
                            .raw(
                                Method::GET,
                                &self.core_host(),
                                &format!(
                                    "{CORE}/instanceConsoleHistories/{id}/data?{}",
                                    // Console history keeps at most 1 MB; the first boot's
                                    // reports are near its start.
                                    query(&[("offset", "0"), ("length", "1048576")])
                                ),
                                None,
                            )
                            .await?;
                        // The content comes as text; older API versions sent a JSON string.
                        return Ok(serde_json::from_slice::<String>(&data.body)
                            .unwrap_or_else(|_| data.text()));
                    }
                    Some("FAILED") => {
                        return Err(OciError::local(tr!("capturing the console failed")))
                    }
                    _ => tokio::time::sleep(Duration::from_secs(2)).await,
                }
            }
            Err(OciError::local(tr!("capturing the console took too long")))
        }
        .await;
        if let Err(e) = self
            .delete_path(&format!("/instanceConsoleHistories/{id}"))
            .await
        {
            eprintln!("vpn-server: could not delete console history {id}: {e}");
        }
        read
    }

    async fn public_ip(&self, compartment: &str, instance: &str) -> OciResult<Option<String>> {
        let attachments = self
            .get(&format!(
                "/vnicAttachments?{}",
                query(&[("compartmentId", compartment), ("instanceId", instance)])
            ))
            .await?;
        let vnic = attachments.as_array().and_then(|l| {
            l.iter()
                .find(|a| a["lifecycleState"].as_str() == Some("ATTACHED"))
                .and_then(|a| a["vnicId"].as_str().map(str::to_string))
        });
        let Some(vnic) = vnic else {
            return Ok(None);
        };
        let vnic = self.get(&format!("/vnics/{vnic}")).await?;
        Ok(vnic["publicIp"].as_str().map(str::to_string))
    }
}

/// What the provider kept for a server.
struct Data {
    compartment: String,
    instance: Option<String>,
    nsg: Option<String>,
}

impl Data {
    fn of(v: &Value) -> Result<Self, String> {
        let s = |k: &str| v[k].as_str().map(str::to_string);
        Ok(Self {
            compartment: s("compartment")
                .ok_or_else(|| tr!("the server has no Oracle Cloud compartment"))?,
            instance: s("instance"),
            nsg: s("nsg"),
        })
    }
}

#[async_trait]
impl CloudProvider for Oracle {
    async fn create(&self, request: &CreateRequest<'_>) -> Result<Value, String> {
        self.create_inner(request).await.map_err(text)
    }

    async fn state(&self, data: &Value) -> Result<InstanceState, String> {
        let data = Data::of(data)?;
        let gone = InstanceState {
            phase: Phase::Gone,
            public_ip: None,
        };
        let Some(instance) = &data.instance else {
            return Ok(gone);
        };
        let i = match self.get(&format!("/instances/{instance}")).await {
            Ok(i) => i,
            Err(e) if e.not_found() => return Ok(gone),
            Err(e) => return Err(text(e)),
        };
        let phase = match i["lifecycleState"].as_str().unwrap_or_default() {
            "RUNNING" => Phase::Running,
            "STOPPING" | "STOPPED" => Phase::Stopped,
            "TERMINATING" | "TERMINATED" => Phase::Gone,
            _ => Phase::Starting,
        };
        let public_ip = if phase == Phase::Running {
            self.public_ip(&data.compartment, instance)
                .await
                .map_err(text)?
        } else {
            None
        };
        Ok(InstanceState { phase, public_ip })
    }

    async fn console(&self, data: &Value) -> Result<Option<String>, String> {
        let data = Data::of(data)?;
        let instance = data
            .instance
            .ok_or_else(|| tr!("the server has no instance"))?;
        self.console_inner(&instance).await.map(Some).map_err(text)
    }

    async fn set_rules(&self, data: &Value, rules: &[FirewallRule]) -> Result<(), String> {
        let data = Data::of(data)?;
        let nsg = data
            .nsg
            .ok_or_else(|| tr!("the server has no network security group"))?;
        self.sync_nsg(&nsg, &nsg_rules(rules)).await.map_err(text)
    }

    async fn delete(&self, data: &Value) -> Result<bool, String> {
        let data = Data::of(data)?;
        if let Some(instance) = &data.instance {
            match self.get(&format!("/instances/{instance}")).await {
                Ok(i) => match i["lifecycleState"].as_str() {
                    Some("TERMINATED") => {}
                    Some("TERMINATING") => return Ok(false),
                    _ => {
                        self.delete_path(&format!(
                            "/instances/{instance}?preserveBootVolume=false"
                        ))
                        .await
                        .map_err(text)?;
                        return Ok(false);
                    }
                },
                Err(e) if e.not_found() => {}
                Err(e) => return Err(text(e)),
            }
        }
        if let Some(nsg) = &data.nsg {
            match self
                .delete_path(&format!("/networkSecurityGroups/{nsg}"))
                .await
            {
                Ok(()) => {}
                Err(e) if e.not_found() => {}
                // Its VNIC is still being detached.
                Err(e) if e.status == 409 => return Ok(false),
                Err(e) => return Err(text(e)),
            }
        }
        Ok(true)
    }
}

fn id_of(v: &Value) -> OciResult<String> {
    str_field(v, "id")
}

fn str_field(v: &Value, key: &str) -> OciResult<String> {
    v[key]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| OciError::local(tr!("Oracle Cloud sent no {key}")))
}

/// ICMP "fragmentation needed": path MTU discovery breaks without it.
fn path_mtu_rule() -> Value {
    json!({
        "source": "0.0.0.0/0", "sourceType": "CIDR_BLOCK", "protocol": "1",
        "isStateless": false, "icmpOptions": { "type": 3, "code": 4 },
    })
}

/// `rules` as NSG security rules, plus path MTU discovery in and everything out.
fn nsg_rules(rules: &[FirewallRule]) -> Vec<Value> {
    let mut out = Vec::new();
    let mut pmtu = path_mtu_rule();
    pmtu["direction"] = json!("INGRESS");
    out.push(pmtu);
    out.push(json!({
        "direction": "EGRESS", "protocol": "all", "isStateless": false,
        "destination": "0.0.0.0/0", "destinationType": "CIDR_BLOCK",
    }));
    for rule in rules {
        let (min, max) = rule.ports();
        let (protocol, options) = match rule.protocol {
            FirewallProtocol::Tcp => ("6", "tcpOptions"),
            FirewallProtocol::Udp => ("17", "udpOptions"),
        };
        let sources = if rule.sources.is_empty() {
            vec!["0.0.0.0/0".to_string()]
        } else {
            rule.sources
                .iter()
                .filter_map(|s| crate::api::parse_cidr(s))
                .map(|(addr, prefix)| format!("{addr}/{prefix}"))
                .collect()
        };
        for source in sources {
            let mut r = json!({
                "direction": "INGRESS", "protocol": protocol, "isStateless": false,
                "source": source, "sourceType": "CIDR_BLOCK",
            });
            r[options] = json!({ "destinationPortRange": { "min": min, "max": max } });
            if let Some(d) = &rule.description {
                r["description"] = json!(d);
            }
            out.push(r);
        }
    }
    out
}

/// What makes two security rules the same rule (not their description or id).
fn rule_key(r: &Value) -> String {
    let s = |k: &str| r[k].as_str().unwrap_or_default().to_string();
    let range = |o: &str| {
        let p = &r[o]["destinationPortRange"];
        format!("{}-{}", p["min"], p["max"])
    };
    format!(
        "{}|{}|{}{}|{}|{}|{}|{}",
        s("direction"),
        s("protocol"),
        s("source"),
        s("destination"),
        range("tcpOptions"),
        range("udpOptions"),
        r["icmpOptions"]["type"],
        r["icmpOptions"]["code"],
    )
}

#[cfg(test)]
mod tests {
    use ring::signature::{UnparsedPublicKey, RSA_PKCS1_2048_8192_SHA256};

    use super::*;

    /// A throwaway 2048-bit RSA key (PKCS#8), only for these tests.
    const TEST_KEY: &str = include_str!("testdata/oci_test_key.pem");

    fn config() -> OracleConfig {
        OracleConfig {
            region: "eu-frankfurt-1".into(),
            tenancy: "ocid1.tenancy.oc1..aaaa".into(),
            user: "ocid1.user.oc1..bbbb".into(),
            fingerprint: "12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0".into(),
            private_key: TEST_KEY.into(),
            compartment: None,
            subnet: None,
            availability_domain: None,
            image: None,
            ubuntu_version: None,
            shapes: Default::default(),
            boot_volume_gb: None,
        }
    }

    #[test]
    fn dates() {
        assert_eq!(http_date(UNIX_EPOCH), "Thu, 01 Jan 1970 00:00:00 GMT");
        let t = UNIX_EPOCH + Duration::from_secs(1_796_169_600 + 3_723);
        assert_eq!(http_date(t), "Wed, 02 Dec 2026 01:02:03 GMT");
        let t = UNIX_EPOCH + Duration::from_secs(951_782_400); // 2000-02-29
        assert_eq!(http_date(t), "Tue, 29 Feb 2000 00:00:00 GMT");
    }

    #[test]
    fn signing_strings_follow_the_spec() {
        let (s, headers, hash) = signing_string(
            &Method::GET,
            "/20160918/instances?compartmentId=x",
            "iaas.eu-frankfurt-1.oraclecloud.com",
            "Thu, 05 Jan 2014 21:31:40 GMT",
            None,
        );
        assert_eq!(
            s,
            "(request-target): get /20160918/instances?compartmentId=x\n\
             date: Thu, 05 Jan 2014 21:31:40 GMT\n\
             host: iaas.eu-frankfurt-1.oraclecloud.com"
        );
        assert_eq!((headers, hash), ("(request-target) date host", None));

        let (s, headers, hash) = signing_string(&Method::POST, "/p", "h", "d", Some(b"{}"));
        let hash = hash.unwrap();
        // sha256("{}")
        assert_eq!(hash, "RBNvo1WzZ4oRRq0W9+hknpT7T8If536DEMBg9hyq/4o=");
        assert!(s.ends_with(&format!(
            "x-content-sha256: {hash}\ncontent-type: application/json\ncontent-length: 2"
        )));
        assert!(headers.ends_with("x-content-sha256 content-type content-length"));
    }

    #[test]
    fn signatures_verify() {
        let oracle = Oracle::new(config()).unwrap();
        assert_eq!(
            oracle.key_id,
            "ocid1.tenancy.oc1..aaaa/ocid1.user.oc1..bbbb/12:34:56:78:9a:bc:de:f0:12:34:56:78:9a:bc:de:f0"
        );
        let sig = STANDARD.decode(oracle.sign(b"hello").unwrap()).unwrap();
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, oracle.key.public().as_ref())
            .verify(b"hello", &sig)
            .unwrap();
    }

    #[test]
    fn configs_are_checked() {
        validate(&config()).unwrap();
        let bad = [
            OracleConfig {
                region: "EU Frankfurt".into(),
                ..config()
            },
            OracleConfig {
                tenancy: "ocid1.user.oc1..x".into(),
                ..config()
            },
            OracleConfig {
                fingerprint: "12:34".into(),
                ..config()
            },
            OracleConfig {
                private_key: "nope".into(),
                ..config()
            },
            OracleConfig {
                subnet: Some("ocid1.vcn.oc1..x".into()),
                ..config()
            },
            OracleConfig {
                boot_volume_gb: Some(10),
                ..config()
            },
            OracleConfig {
                shapes: crate::api::OracleShapes {
                    medium: Some(OracleShape {
                        shape: "VM.Standard.A1.Flex".into(),
                        ocpus: Some(2),
                        memory_gb: None,
                    }),
                    ..Default::default()
                },
                ..config()
            },
        ];
        for c in bad {
            assert!(validate(&c).is_err(), "{c:?}");
        }
    }

    #[test]
    fn sizes_map_to_shapes() {
        let c = config();
        assert_eq!(
            shape(&c, ServerSize::Minimal).shape,
            "VM.Standard.E2.1.Micro"
        );
        assert_eq!(
            shape(&c, ServerSize::Small).describe(),
            "VM.Standard.E3.Flex (1 OCPU, 1 GB)"
        );
        assert_eq!(
            shape(&c, ServerSize::High).describe(),
            "VM.Standard.E4.Flex (2 OCPU, 16 GB)"
        );
        let mut c = config();
        c.shapes.minimal = Some(OracleShape {
            shape: "VM.Standard.A1.Flex".into(),
            ocpus: Some(1),
            memory_gb: Some(6),
        });
        assert_eq!(shape(&c, ServerSize::Minimal).shape, "VM.Standard.A1.Flex");
    }

    #[test]
    fn nsg_rules_cover_every_source() {
        let rules = [
            FirewallRule {
                protocol: FirewallProtocol::Tcp,
                port: 40022,
                to_port: None,
                sources: vec![],
                description: Some("SSH".into()),
            },
            FirewallRule {
                protocol: FirewallProtocol::Udp,
                port: 50000,
                to_port: Some(50010),
                sources: vec!["198.51.100.7".into(), "203.0.113.0/24".into()],
                description: None,
            },
        ];
        let nsg = nsg_rules(&rules);
        // path MTU, egress, SSH, and the UDP rule once per source
        assert_eq!(nsg.len(), 5);
        assert_eq!(nsg[2]["tcpOptions"]["destinationPortRange"]["min"], 40022);
        assert_eq!(nsg[2]["source"], "0.0.0.0/0");
        assert_eq!(nsg[3]["source"], "198.51.100.7/32");
        assert_eq!(nsg[4]["udpOptions"]["destinationPortRange"]["max"], 50010);
        // Keys ignore ids and descriptions, and tell rules apart.
        let keys: BTreeSet<String> = nsg.iter().map(rule_key).collect();
        assert_eq!(keys.len(), 5);
        let mut listed = nsg[2].clone();
        listed["id"] = json!("abc");
        listed["description"] = json!("other");
        assert_eq!(rule_key(&listed), rule_key(&nsg[2]));
    }

    #[test]
    fn queries_are_encoded() {
        assert_eq!(
            query(&[
                ("operatingSystem", "Canonical Ubuntu"),
                ("id", "ocid1.x..a:b")
            ]),
            "operatingSystem=Canonical%20Ubuntu&id=ocid1.x..a%3Ab"
        );
    }
}
