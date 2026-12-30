//! Small helpers shared across the crate and with its clients.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

/// The TLS client setup for HTTPS to public services (provider APIs, ACME, GitHub):
/// certificates checked against the Mozilla roots (`webpki-roots`), made once.
// korsai-ignore[stringly-error]: its callers (`cloud::https::send`, ACME, the app's update downloads) pass the message on with `?` into errors shown to people or logged; none tells failures apart
pub fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(c) = CONFIG.get() {
        return Ok(c.clone());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| vpn_i18n::tr!("TLS setup: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(CONFIG.get_or_init(|| Arc::new(config)).clone())
}

/// Seconds since the Unix epoch, or 0 if the clock is before it.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `SHA256:<base64>` of `der` (a certificate or SSH host key), like OpenSSH prints key
/// fingerprints.
pub fn fingerprint(der: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(der)))
}

/// Whether a public CA such as Let's Encrypt can issue a certificate for `name` after an
/// HTTP-01 challenge: a domain (no wildcard) or a public IP address.
pub fn certifiable(name: &str) -> bool {
    match name.parse::<IpAddr>() {
        Ok(ip) => is_public_ip(ip),
        Err(_) => {
            name.contains('.')
                && name.split('.').all(|l| {
                    !l.is_empty() && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                })
        }
    }
}

/// Whether the internet (and so a public CA) can reach `ip`: not a private, loopback,
/// link-local, shared (carrier-grade NAT) or multicast address.
fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let shared = a == 100 && (64..128).contains(&b);
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || shared)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_are_sha256() {
        assert!(fingerprint(b"x").starts_with("SHA256:"));
    }

    #[test]
    fn certifiable_names() {
        for good in [
            "vpn.example.com",
            "203.0.113.10",
            "2001:db8::1",
            "a-b.example",
        ] {
            assert!(certifiable(good), "{good}");
        }
        for bad in [
            "",
            "localhost",
            "*.example.com",
            "a..example.com",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:10.0.0.5",
        ] {
            assert!(!certifiable(bad), "{bad}");
        }
    }
}
