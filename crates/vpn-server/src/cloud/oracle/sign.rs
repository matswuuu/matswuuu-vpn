use std::fmt::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hyper::Method;
use ring::signature::RsaKeyPair;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::PrivateKeyDer;
use sha2::{Digest, Sha256};
use vpn_i18n::tr;
pub(super) fn signing_key(pem: &str) -> Result<RsaKeyPair, String> {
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
pub(super) fn http_date(t: SystemTime) -> String {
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

/// The headers that are signed and the string to sign, per the OCI spec: `(request-target)`,
/// `date` and `host`, plus the body's hash, type and length for requests with a body.
pub(super) fn signing_string(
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
