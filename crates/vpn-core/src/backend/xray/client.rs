use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::link;
use super::settings::{InboundProtocol, Transport};
use crate::backend::{ClientConfig, Protocol};

/// Everything a client needs to connect to one xray inbound, already resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct XrayClientConfig {
    pub name: String,
    /// Tag of the inbound the user was added to.
    pub inbound: String,
    pub inbound_protocol: InboundProtocol,
    pub transport: Transport,
    pub security: ClientSecurity,
    pub address: String,
    pub port: u16,
    /// UUID for vless/vmess, password for trojan.
    pub secret: String,
    pub flow: Option<String>,
    pub remark: String,
}

/// Client side of the inbound's security: only what the client needs, no server secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ClientSecurity {
    None,
    Tls {
        server_name: String,
        fingerprint: String,
        alpn: Vec<String>,
    },
    Reality {
        server_name: String,
        fingerprint: String,
        public_key: String,
        short_id: Option<String>,
    },
}

impl XrayClientConfig {
    /// A complete xray client `config.json`.
    pub fn client_json(&self) -> Value {
        link::client_json(self)
    }
}

impl ClientConfig for XrayClientConfig {
    fn name(&self) -> &str {
        &self.name
    }

    fn protocol(&self) -> Protocol {
        Protocol::Xray
    }

    /// Share link (vless://, vmess://, trojan://).
    fn share_string(&self) -> String {
        link::share_link(self)
    }
}
