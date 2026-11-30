use std::any::Any;

use serde::{Deserialize, Serialize};

use super::Bound;
use crate::error::BackendError;

/// A Linux network interface, e.g. `awg0` or `tun0`. As an outbound, traffic is sent out through
/// the interface; as an inbound, traffic arriving on it is taken in (for xray: a `tun` inbound
/// that creates the interface).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxInterface {
    pub name: String,
    /// MTU for interfaces the backend creates; the backend's default when `None`.
    #[serde(default)]
    pub mtu: Option<u16>,
}

impl LinuxInterface {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            mtu: None,
        }
    }
}

impl Bound for LinuxInterface {
    fn kind(&self) -> &'static str {
        "linux interface"
    }

    fn validate(&self) -> Result<(), BackendError> {
        // IFNAMSIZ is 16 including the NUL.
        let ok = !self.name.is_empty()
            && self.name.len() <= 15
            && self
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        if !ok {
            return Err(BackendError::Config(format!(
                "invalid interface name: {:?}",
                self.name
            )));
        }
        if self.mtu.is_some_and(|mtu| mtu < 576) {
            return Err(BackendError::Config(
                "interface mtu must be at least 576".into(),
            ));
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
        LinuxInterface::new("awg0").validate().unwrap();
        assert!(LinuxInterface::new("").validate().is_err());
        assert!(LinuxInterface::new("a/b").validate().is_err());
        assert!(LinuxInterface::new("sixteen-chars-xx").validate().is_err());
        let mut small = LinuxInterface::new("tun0");
        small.mtu = Some(100);
        assert!(small.validate().is_err());
    }
}
