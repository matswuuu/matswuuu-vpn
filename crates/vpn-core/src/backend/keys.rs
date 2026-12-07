use std::fmt::Write;
use vpn_i18n::tr;

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::{config_err, BackendError};

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], BackendError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| config_err(tr!("random source failed: {e}")))?;
    Ok(buf)
}

pub(crate) fn random_hex<const N: usize>() -> Result<String, BackendError> {
    Ok(random_bytes::<N>()?
        .iter()
        .fold(String::with_capacity(2 * N), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        }))
}

/// 32 random hex chars, e.g. a trojan, hysteria2 or tuic password.
pub(crate) fn random_password() -> Result<String, BackendError> {
    random_hex::<16>()
}

/// `N` random bytes, standard base64 with padding (e.g. a shadowsocks-2022 key).
pub(crate) fn random_base64<const N: usize>() -> Result<String, BackendError> {
    Ok(STANDARD.encode(random_bytes::<N>()?))
}

/// A random clamped x25519 private key.
fn clamped_x25519_key() -> Result<[u8; 32], BackendError> {
    let mut key = random_bytes::<32>()?;
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
    Ok(key)
}

/// The x25519 public key of `private_key`.
fn x25519_public_key(private_key: [u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(private_key)).to_bytes()
}

/// Clamped x25519 private key, base64url without padding (same format as `xray x25519`).
pub(crate) fn generate_reality_private_key() -> Result<String, BackendError> {
    Ok(URL_SAFE_NO_PAD.encode(clamped_x25519_key()?))
}

/// Clamped x25519 private key in standard base64 with padding, like `wg genkey`.
pub(crate) fn generate_wg_private_key() -> Result<String, BackendError> {
    Ok(STANDARD.encode(clamped_x25519_key()?))
}

/// Public key for a WireGuard private key (both standard base64), like `wg pubkey`.
pub(crate) fn wg_public_key(private_key: &str) -> Result<String, BackendError> {
    let bytes = wg_key_bytes(private_key)
        .ok_or_else(|| config_err(tr!("private key is not a 32-byte base64 key")))?;
    Ok(STANDARD.encode(x25519_public_key(bytes)))
}

/// The 32 bytes of a WireGuard key (private, public or preshared), if `key` is one.
pub(crate) fn wg_key_bytes(key: &str) -> Option<[u8; 32]> {
    STANDARD.decode(key.trim()).ok()?.try_into().ok()
}

/// Public key (the client's `pbk`) for a REALITY private key.
pub(crate) fn reality_public_key(private_key: &str) -> Result<String, BackendError> {
    let raw = URL_SAFE_NO_PAD
        .decode(private_key.trim_end_matches('='))
        .map_err(|_| config_err(tr!("reality private key is not valid base64url")))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| config_err(tr!("reality private key must be 32 bytes")))?;
    Ok(URL_SAFE_NO_PAD.encode(x25519_public_key(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn public_key_matches_rfc7748_vector() {
        let private = URL_SAFE_NO_PAD.encode(hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let expected = URL_SAFE_NO_PAD.encode(hex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        ));
        assert_eq!(reality_public_key(&private).unwrap(), expected);
    }

    #[test]
    fn generated_key_is_usable() {
        let key = generate_reality_private_key().unwrap();
        assert_eq!(key.len(), 43);
        reality_public_key(&key).unwrap();
    }

    #[test]
    fn wg_public_key_matches_rfc7748_vector() {
        let private = STANDARD.encode(hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let expected = STANDARD.encode(hex(
            "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
        ));
        assert_eq!(wg_public_key(&private).unwrap(), expected);
        let generated = generate_wg_private_key().unwrap();
        assert_eq!(generated.len(), 44);
        assert!(wg_key_bytes(&wg_public_key(&generated).unwrap()).is_some());
        assert!(wg_public_key("abcd").is_err());
    }

    #[test]
    fn rejects_short_key() {
        assert!(reality_public_key("abcd").is_err());
    }

    #[test]
    fn random_base64_decodes_to_n_bytes() {
        let key = random_base64::<16>().unwrap();
        assert_eq!(STANDARD.decode(key).unwrap().len(), 16);
    }

    #[test]
    fn random_hex_length() {
        assert_eq!(random_hex::<8>().unwrap().len(), 16);
    }
}
