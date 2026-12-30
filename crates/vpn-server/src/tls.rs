//! The self-signed certificate and certificate fingerprints.

use std::path::Path;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

use crate::state::write_private;

/// Create a self-signed certificate for `hosts` (plus `localhost`) at `cert` and `key`.
/// Clients pin its fingerprint, so it never needs renewing.
// korsai-ignore[stringly-error]: its callers, `daemon::init` and `daemon::serve`, pass the message on to the `vpn-server` CLI, which prints it; no caller tells failures apart
pub fn generate_self_signed(hosts: &[String], cert: &Path, key: &Path) -> Result<(), String> {
    let mut names: Vec<String> = hosts
        .iter()
        .map(|h| vpn_api::bare_host(h).to_string())
        .filter(|h| !h.is_empty())
        .collect();
    names.push("localhost".into());
    names.dedup();
    let generated = rcgen::generate_simple_self_signed(names)
        .map_err(|e| vpn_i18n::tr!("generating a certificate: {e}"))?;
    write_private(key, generated.signing_key.serialize_pem().as_bytes())?;
    write_private(cert, generated.cert.pem().as_bytes())
}

/// Fingerprint of the first certificate in a PEM file, as clients show and pin it.
// korsai-ignore[stringly-error]: `vpn-server fingerprint` and `daemon::init` (for `vpn-server init`) only print the message; no caller tells failures apart
pub fn fingerprint_of(cert: &Path) -> Result<String, String> {
    let der = CertificateDer::from_pem_file(cert)
        .map_err(|e| vpn_i18n::tr!("reading {}: {e}", cert.display(), e = e))?;
    Ok(crate::util::fingerprint(&der))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_and_fingerprints() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (
            dir.path().join("tls/cert.pem"),
            dir.path().join("tls/key.pem"),
        );
        generate_self_signed(
            &["203.0.113.10".into(), "[2001:db8::1]".into()],
            &cert,
            &key,
        )
        .unwrap();
        let fp = fingerprint_of(&cert).unwrap();
        assert!(fp.starts_with("SHA256:"));
        assert_eq!(fingerprint_of(&cert).unwrap(), fp);
        assert!(std::fs::read_to_string(&key)
            .unwrap()
            .contains("PRIVATE KEY"));
    }
}
