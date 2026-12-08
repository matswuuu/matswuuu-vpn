use std::any::Any;
use vpn_i18n::tr;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::Bound;
use crate::backend::{keys, validate_fingerprint, validate_host, validate_short_id};
use crate::error::BackendError;

/// A VLESS + REALITY + XHTTP link. As an inbound, `address` is where to listen and the
/// instance serves REALITY with `private_key`; as an outbound, `address` is the server to
/// connect to, which is checked against the public key derived from `private_key`. Both ends
/// of a connector carry the same secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessReality {
    pub address: String,
    pub port: u16,
    pub uuid: String,
    /// XHTTP path, e.g. `/3f2a...`.
    pub path: String,
    /// Site REALITY borrows its handshake from, e.g. `dl.google.com:443`.
    pub target: String,
    /// SNI the client sends; must be served by `target`.
    pub server_name: String,
    /// x25519 private key (base64url).
    pub private_key: String,
    pub short_id: String,
    /// uTLS fingerprint of the outbound.
    pub fingerprint: String,
}

impl VlessReality {
    /// The outbound's REALITY public key.
    pub fn public_key(&self) -> Result<String, BackendError> {
        keys::reality_public_key(&self.private_key)
    }
}

impl Bound for VlessReality {
    fn kind(&self) -> &'static str {
        "vless-reality-xhttp"
    }

    fn validate(&self) -> Result<(), BackendError> {
        let err = |msg: String| Err(BackendError::Config(tr!("vless connector: {msg}")));
        validate_host(&self.address)?;
        validate_host(&self.server_name)?;
        validate_short_id(&self.short_id)?;
        if self.port == 0 {
            return err(tr!("port must be non-zero"));
        }
        if Uuid::parse_str(&self.uuid).is_err() {
            return err(tr!("invalid uuid {:?}", self.uuid));
        }
        let path_ok = self.path.starts_with('/')
            && self.path.len() <= 128
            && self
                .path
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '~'));
        if !path_ok {
            return err(tr!("invalid xhttp path {:?}", self.path));
        }
        match self.target.rsplit_once(':') {
            Some((host, port)) if validate_host(host).is_ok() && port.parse::<u16>().is_ok() => {}
            _ => return err(tr!("target {:?} must be host:port", self.target)),
        }
        validate_fingerprint(&self.fingerprint)?;
        self.public_key().map(|_| ())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// A VLESS link over mKCP (UDP), for paths that stall TCP. REALITY needs TCP, so instead the
/// VLESS stream is encrypted with VLESS Encryption (`mlkem768x25519plus`, X25519
/// authentication by `private_key`), and the mKCP packets are encrypted with `password`
/// (xray's `mkcp-aes128gcm` finalmask) so they carry no recognizable header. Like
/// [`VlessReality`], `address` is where to listen or what to connect to, and both ends carry
/// the same secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VlessKcp {
    pub address: String,
    pub port: u16,
    pub uuid: String,
    /// x25519 private key (base64url) authenticating the inbound.
    pub private_key: String,
    /// mKCP packet key.
    pub password: String,
}

impl VlessKcp {
    /// The inbound's `decryption`.
    pub fn decryption(&self) -> String {
        format!("mlkem768x25519plus.native.600s.{}", self.private_key)
    }

    /// The outbound's `encryption`.
    pub fn encryption(&self) -> Result<String, BackendError> {
        Ok(format!(
            "mlkem768x25519plus.native.0rtt.{}",
            keys::reality_public_key(&self.private_key)?
        ))
    }
}

impl Bound for VlessKcp {
    fn kind(&self) -> &'static str {
        "vless-kcp"
    }

    fn validate(&self) -> Result<(), BackendError> {
        let err = |msg: String| Err(BackendError::Config(tr!("vless-kcp connector: {msg}")));
        validate_host(&self.address)?;
        if self.port == 0 {
            return err(tr!("port must be non-zero"));
        }
        if Uuid::parse_str(&self.uuid).is_err() {
            return err(tr!("invalid uuid {:?}", self.uuid));
        }
        if self.password.len() < 16 || self.password.chars().any(char::is_control) {
            return err(tr!("password must be at least 16 printable characters"));
        }
        self.encryption().map(|_| ())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// A valid bound at `address` with fixed secrets, for tests.
#[cfg(test)]
pub(crate) fn sample(address: &str) -> VlessReality {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    VlessReality {
        address: address.into(),
        port: 443,
        uuid: "11111111-2222-3333-4444-555555555555".into(),
        path: "/chain".into(),
        target: "dl.google.com:443".into(),
        server_name: "dl.google.com".into(),
        private_key: URL_SAFE_NO_PAD.encode([0x40u8; 32]),
        short_id: "abcd".into(),
        fingerprint: "chrome".into(),
    }
}

/// A valid mKCP bound at `address` with fixed secrets, for tests.
#[cfg(test)]
pub(crate) fn sample_kcp(address: &str) -> VlessKcp {
    VlessKcp {
        address: address.into(),
        port: 8444,
        uuid: "11111111-2222-3333-4444-555555555555".into(),
        private_key: sample(address).private_key,
        password: "0123456789abcdef".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate() {
        sample("203.0.113.20").validate().unwrap();
        let bad = [
            VlessReality {
                port: 0,
                ..sample("h")
            },
            VlessReality {
                uuid: "x".into(),
                ..sample("h")
            },
            VlessReality {
                path: "nopath".into(),
                ..sample("h")
            },
            VlessReality {
                target: "dl.google.com".into(),
                ..sample("h")
            },
            VlessReality {
                private_key: "short".into(),
                ..sample("h")
            },
            VlessReality {
                short_id: "xyz".into(),
                ..sample("h")
            },
            VlessReality {
                address: "a b".into(),
                ..sample("h")
            },
        ];
        for b in bad {
            assert!(b.validate().is_err(), "{b:?}");
        }
    }

    #[test]
    fn rejects_insecure_or_unknown_tls_fingerprints_without_fallback() {
        for fingerprint in [
            "go", "Go", "GO", "go ", "Go\t", "golang", "none", "off", "disable", "disabled",
            "unsafe", "native", "tls", "tls-go", "raw", "", " ", "GO\t", "Chrome", "unknown",
        ] {
            let b = VlessReality {
                fingerprint: fingerprint.into(),
                ..sample("203.0.113.20")
            };
            let err = b.validate().unwrap_err().to_string();
            assert!(
                err.contains("invalid fingerprint"),
                "{fingerprint:?}: {err}"
            );
            assert!(err.contains("chrome"), "{fingerprint:?}: {err}");
        }
        for fingerprint in [
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "random",
            "randomized",
        ] {
            VlessReality {
                fingerprint: fingerprint.into(),
                ..sample("203.0.113.20")
            }
            .validate()
            .unwrap();
        }
    }

    #[test]
    fn validate_kcp() {
        let ok = sample_kcp("203.0.113.20");
        ok.validate().unwrap();
        assert!(ok
            .encryption()
            .unwrap()
            .starts_with("mlkem768x25519plus.native.0rtt."));
        assert_eq!(
            ok.decryption(),
            format!("mlkem768x25519plus.native.600s.{}", ok.private_key)
        );
        let bad = [
            VlessKcp {
                port: 0,
                ..sample_kcp("h")
            },
            VlessKcp {
                uuid: "x".into(),
                ..sample_kcp("h")
            },
            VlessKcp {
                private_key: "short".into(),
                ..sample_kcp("h")
            },
            VlessKcp {
                password: "short".into(),
                ..sample_kcp("h")
            },
            VlessKcp {
                address: "a b".into(),
                ..sample_kcp("h")
            },
        ];
        for b in bad {
            assert!(b.validate().is_err(), "{b:?}");
        }
    }

    #[test]
    fn kcp_encryption_matches_xray_vlessenc() {
        // A pair printed by `xray vlessenc` (X25519 authentication).
        let kcp = VlessKcp {
            private_key: "-LgZFyz6WnlYmQseq7zGNZwZReYDG8PuR-s5z2qkxE4".into(),
            ..sample_kcp("h")
        };
        assert_eq!(
            kcp.decryption(),
            "mlkem768x25519plus.native.600s.-LgZFyz6WnlYmQseq7zGNZwZReYDG8PuR-s5z2qkxE4"
        );
        assert_eq!(
            kcp.encryption().unwrap(),
            "mlkem768x25519plus.native.0rtt.o0fWBHX2ob_BSohp_WNm2cyc49BFcRgKxdbDD9vNsj0"
        );
    }
}
