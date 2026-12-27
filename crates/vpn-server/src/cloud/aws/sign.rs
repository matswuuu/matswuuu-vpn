//! AWS Signature Version 4 ([the spec]).
//!
//! [the spec]: https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html

use std::fmt::Write;
use std::time::SystemTime;

use ring::hmac;
use sha2::{Digest, Sha256};

use super::super::clock::Utc;

/// Who signs, and for which region and service.
pub(super) struct Signer<'a> {
    pub(super) access_key_id: &'a str,
    pub(super) secret_access_key: &'a str,
    pub(super) region: &'a str,
    pub(super) service: &'a str,
}

/// What of a request is signed.
pub(super) struct Signed<'a> {
    pub(super) method: &'a str,
    pub(super) path: &'a str,
    /// The canonical query string: sorted by name, names and values percent-encoded.
    pub(super) query: &'a str,
    /// Every header that is signed (`host` and `x-amz-date` among them), names lowercase.
    pub(super) headers: &'a [(&'a str, &'a str)],
    /// [`sha256_hex`] of the body.
    pub(super) payload_hash: &'a str,
    /// The `x-amz-date` header's value ([`amz_date`]).
    pub(super) date: &'a str,
}

/// `t` as `x-amz-date` has it: `20150830T123600Z`.
pub(super) fn amz_date(t: SystemTime) -> String {
    let u = Utc::of(t);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        u.year, u.month, u.day, u.hour, u.minute, u.second
    )
}

pub(super) fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hmac(key: &[u8], data: &str) -> hmac::Tag {
    hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data.as_bytes())
}

impl Signer<'_> {
    /// The `Authorization` header of `request`.
    pub(super) fn authorization(&self, request: &Signed<'_>) -> String {
        let mut headers: Vec<(String, &str)> = request
            .headers
            .iter()
            .map(|(name, value)| (name.to_ascii_lowercase(), value.trim()))
            .collect();
        headers.sort();
        let names = headers
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>()
            .join(";");
        let mut canonical = format!("{}\n{}\n{}\n", request.method, request.path, request.query);
        for (name, value) in &headers {
            let _ = writeln!(canonical, "{name}:{value}");
        }
        let _ = write!(canonical, "\n{names}\n{}", request.payload_hash);

        let day = request.date.get(..8).unwrap_or(request.date);
        let scope = format!("{day}/{}/{}/aws4_request", self.region, self.service);
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
            request.date,
            sha256_hex(canonical.as_bytes())
        );
        let key = [day, self.region, self.service, "aws4_request"]
            .iter()
            .fold(
                format!("AWS4{}", self.secret_access_key).into_bytes(),
                |key, part| hmac(&key, part).as_ref().to_vec(),
            );
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={}",
            self.access_key_id,
            hex(hmac(&key, &to_sign).as_ref())
        )
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    #[test]
    fn dates() {
        let t = UNIX_EPOCH + Duration::from_secs(1_440_938_160); // 2015-08-30 12:36:00
        assert_eq!(amz_date(t), "20150830T123600Z");
    }

    /// `get-vanilla` from the AWS Signature Version 4 test suite.
    #[test]
    fn signatures_match_the_test_suite() {
        let signer = Signer {
            access_key_id: "AKIDEXAMPLE",
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            region: "us-east-1",
            service: "service",
        };
        let auth = signer.authorization(&Signed {
            method: "GET",
            path: "/",
            query: "",
            headers: &[
                ("X-Amz-Date", "20150830T123600Z"),
                ("Host", "example.amazonaws.com"),
            ],
            payload_hash: &sha256_hex(b""),
            date: "20150830T123600Z",
        });
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }
}
