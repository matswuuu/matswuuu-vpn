use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::conf::{self, Conf, Section};
use super::settings::param_rank;
use crate::backend::uri::url_host;
use crate::backend::{ClientConfig, Protocol};

/// Keeps NAT mappings on the way to the server open while the client is idle.
pub const PERSISTENT_KEEPALIVE: u16 = 25;

/// Everything a client needs to connect to an AmneziaWG server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AmneziaWgClientConfig {
    pub name: String,
    /// The client's private key; the server only keeps the public one.
    pub private_key: String,
    /// The client's tunnel address, e.g. `10.8.0.2/32`.
    pub tunnel_address: String,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    /// AmneziaWG parameters, the same as the server's.
    pub obfuscation: BTreeMap<String, String>,
    pub server_public_key: String,
    pub preshared_key: String,
    pub allowed_ips: Vec<String>,
    /// Server address and port of the `Endpoint`.
    pub address: String,
    pub port: u16,
}

impl AmneziaWgClientConfig {
    /// The client's `.conf` file, which AmneziaWG apps import (as a file or QR code).
    pub fn conf(&self) -> String {
        let mut interface = Section::default();
        interface.push("PrivateKey", &self.private_key);
        interface.push("Address", &self.tunnel_address);
        if !self.dns.is_empty() {
            interface.push("DNS", self.dns.join(", "));
        }
        if let Some(mtu) = self.mtu {
            interface.push("MTU", mtu.to_string());
        }
        let mut params: Vec<(&String, &String)> = self.obfuscation.iter().collect();
        params.sort_by_key(|(k, _)| param_rank(k));
        for (key, value) in params {
            interface.push(key, value);
        }
        let mut peer = Section::default();
        peer.push("PublicKey", &self.server_public_key);
        peer.push("PresharedKey", &self.preshared_key);
        peer.push("AllowedIPs", self.allowed_ips.join(", "));
        peer.push(
            "Endpoint",
            format!("{}:{}", url_host(&self.address), self.port),
        );
        peer.push("PersistentKeepalive", PERSISTENT_KEEPALIVE.to_string());
        conf::render(
            &Conf {
                interface,
                peers: vec![peer],
            },
            "",
        )
    }
}

impl ClientConfig for AmneziaWgClientConfig {
    fn name(&self) -> &str {
        &self.name
    }

    fn protocol(&self) -> Protocol {
        Protocol::AmneziaWg
    }

    /// The client `.conf` text (see [`AmneziaWgClientConfig::conf`]).
    fn share_string(&self) -> String {
        self.conf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conf_text() {
        let cfg = AmneziaWgClientConfig {
            name: "alice".into(),
            private_key: "cpriv=".into(),
            tunnel_address: "10.8.0.2/32".into(),
            dns: vec!["1.1.1.1".into(), "1.0.0.1".into()],
            mtu: Some(1280),
            obfuscation: [("H1", "5"), ("Jc", "4"), ("I1", "<b 0xc0>"), ("S1", "20")]
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .into(),
            server_public_key: "spub=".into(),
            preshared_key: "psk=".into(),
            allowed_ips: vec!["0.0.0.0/0".into(), "::/0".into()],
            address: "2001:db8::1".into(),
            port: 51820,
        };
        assert_eq!(
            cfg.share_string(),
            "[Interface]
PrivateKey = cpriv=
Address = 10.8.0.2/32
DNS = 1.1.1.1, 1.0.0.1
MTU = 1280
Jc = 4
S1 = 20
H1 = 5
I1 = <b 0xc0>

[Peer]
PublicKey = spub=
PresharedKey = psk=
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = [2001:db8::1]:51820
PersistentKeepalive = 25
"
        );
        assert_eq!(cfg.protocol(), Protocol::AmneziaWg);
    }
}
