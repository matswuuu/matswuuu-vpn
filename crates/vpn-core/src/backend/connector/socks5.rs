use std::any::Any;

use serde::{Deserialize, Serialize};

use super::Bound;
use crate::backend::validate_host;
use crate::error::BackendError;

fn default_true() -> bool {
    true
}

/// A socks5 endpoint. As an inbound, `address` is where to listen (e.g. `0.0.0.0`, or
/// `127.0.0.1` between instances on one server); as an outbound, the server to connect to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socks5 {
    pub address: String,
    pub port: u16,
    /// Username/password; no authentication when `None`.
    #[serde(default)]
    pub auth: Option<Socks5Auth>,
    #[serde(default = "default_true")]
    pub udp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socks5Auth {
    pub user: String,
    pub pass: String,
}

impl Socks5 {
    pub fn new(address: impl Into<String>, port: u16) -> Self {
        Self {
            address: address.into(),
            port,
            auth: None,
            udp: true,
        }
    }

    pub fn with_auth(mut self, user: impl Into<String>, pass: impl Into<String>) -> Self {
        self.auth = Some(Socks5Auth {
            user: user.into(),
            pass: pass.into(),
        });
        self
    }
}

impl Bound for Socks5 {
    fn kind(&self) -> &'static str {
        "socks5"
    }

    fn validate(&self) -> Result<(), BackendError> {
        validate_host(&self.address)?;
        if self.port == 0 {
            return Err(BackendError::Config("socks5 port must be non-zero".into()));
        }
        if let Some(auth) = &self.auth {
            // RFC 1929 limits both to 255 bytes.
            let fits = |s: &str| !s.is_empty() && s.len() <= 255;
            if !fits(&auth.user) || !fits(&auth.pass) {
                return Err(BackendError::Config(
                    "socks5 user and password must be 1-255 bytes".into(),
                ));
            }
        }
        Ok(())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate() {
        Socks5::new("10.0.0.2", 1080).validate().unwrap();
        Socks5::new("[::1]", 1080)
            .with_auth("u", "p")
            .validate()
            .unwrap();
        assert!(Socks5::new("", 1080).validate().is_err());
        assert!(Socks5::new("a b", 1080).validate().is_err());
        assert!(Socks5::new("h", 0).validate().is_err());
        assert!(Socks5::new("h", 1).with_auth("", "p").validate().is_err());
    }
}
