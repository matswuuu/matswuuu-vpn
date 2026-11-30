//! API keys, subscription tokens and ids.

use std::fmt::Write;

use base64::engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use sha2::{Digest, Sha256};

/// Prefix of API keys, so they are easy to recognize (and to grep for in leaks).
pub const KEY_PREFIX: &str = "vpns_";

fn random(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("the OS random number generator failed");
    buf
}

/// A new API key: 256 random bits.
pub fn new_key() -> String {
    format!("{KEY_PREFIX}{}", URL_SAFE_NO_PAD.encode(random(32)))
}

/// What the server stores instead of the key. Keys are random, so a plain hash is enough.
pub fn hash_key(key: &str) -> String {
    Sha256::digest(key.trim().as_bytes())
        .iter()
        .fold(String::with_capacity(64), |mut hex, b| {
            let _ = write!(hex, "{b:02x}");
            hex
        })
}

/// A new subscription token: the secret part of a subscription URL.
pub fn new_token() -> String {
    URL_SAFE_NO_PAD.encode(random(24))
}

pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// `SHA256:<base64>` of `der`, like OpenSSH prints key fingerprints.
pub fn fingerprint(der: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(der)))
}

/// Compare in time independent of where the inputs differ.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_are_random_and_hash_stably() {
        let (a, b) = (new_key(), new_key());
        assert_ne!(a, b);
        assert!(a.starts_with(KEY_PREFIX));
        assert_eq!(a.len(), KEY_PREFIX.len() + 43);
        assert_eq!(hash_key(&a), hash_key(&format!(" {a}\n")));
        assert_ne!(hash_key(&a), hash_key(&b));
        assert_eq!(new_token().len(), 32);
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(fingerprint(b"x").starts_with("SHA256:"));
    }
}
