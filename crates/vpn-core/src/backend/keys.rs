use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::BackendError;

pub(crate) fn random_bytes<const N: usize>() -> Result<[u8; N], BackendError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf)
        .map_err(|e| BackendError::Config(format!("random source failed: {e}")))?;
    Ok(buf)
}

pub(crate) fn random_hex<const N: usize>() -> Result<String, BackendError> {
    Ok(random_bytes::<N>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

/// `N` random bytes, standard base64 with padding (e.g. a shadowsocks-2022 key).
pub(crate) fn random_base64<const N: usize>() -> Result<String, BackendError> {
    Ok(STANDARD.encode(random_bytes::<N>()?))
}

/// Clamped x25519 private key, base64url without padding (same format as `xray x25519`).
pub(crate) fn generate_reality_private_key() -> Result<String, BackendError> {
    let mut key = random_bytes::<32>()?;
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
    Ok(URL_SAFE_NO_PAD.encode(key))
}

/// Public key (the client's `pbk`) for a REALITY private key.
pub(crate) fn reality_public_key(private_key: &str) -> Result<String, BackendError> {
    let raw = URL_SAFE_NO_PAD
        .decode(private_key.trim_end_matches('='))
        .map_err(|_| BackendError::Config("reality private key is not valid base64url".into()))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| BackendError::Config("reality private key must be 32 bytes".into()))?;
    let public = PublicKey::from(&StaticSecret::from(bytes));
    Ok(URL_SAFE_NO_PAD.encode(public.as_bytes()))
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
