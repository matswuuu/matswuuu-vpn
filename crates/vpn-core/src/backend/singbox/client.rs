use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::link;
use super::settings::Transport;
use crate::backend::{ClientConfig, Protocol};

/// Everything a client needs to connect to one sing-box inbound, already resolved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SingBoxClientConfig {
    pub name: String,
    /// Tag of the inbound the user was added to.
    pub inbound: String,
    pub credentials: Credentials,
    pub transport: Transport,
    pub security: ClientSecurity,
    pub address: String,
    pub port: u16,
    pub remark: String,
}

/// The user's secrets, by inbound type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Credentials {
    Vless {
        uuid: String,
        flow: Option<String>,
    },
    Vmess {
        uuid: String,
    },
    Trojan {
        password: String,
    },
    Shadowsocks {
        method: String,
        /// `<server key>:<user key>`.
        password: String,
    },
    Hysteria2 {
        password: String,
        obfs_password: Option<String>,
    },
    Tuic {
        uuid: String,
        password: String,
        congestion_control: Option<String>,
    },
}

impl Credentials {
    /// sing-box outbound `type`, which is also the share link scheme (except `ss`).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Vless { .. } => "vless",
            Self::Vmess { .. } => "vmess",
            Self::Trojan { .. } => "trojan",
            Self::Shadowsocks { .. } => "shadowsocks",
            Self::Hysteria2 { .. } => "hysteria2",
            Self::Tuic { .. } => "tuic",
        }
    }
}

/// Client side of the inbound's security: only what the client needs, no server secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ClientSecurity {
    None,
    Tls {
        server_name: String,
        /// uTLS fingerprint; `None` for QUIC protocols.
        fingerprint: Option<String>,
        alpn: Vec<String>,
    },
    Reality {
        server_name: String,
        fingerprint: String,
        public_key: String,
        short_id: Option<String>,
    },
}

impl SingBoxClientConfig {
    /// A complete sing-box client `config.json`.
    pub fn client_json(&self) -> Value {
        link::client_json(self)
    }
}

impl ClientConfig for SingBoxClientConfig {
    fn name(&self) -> &str {
        &self.name
    }

    fn protocol(&self) -> Protocol {
        Protocol::SingBox
    }

    /// Share link (vless://, vmess://, trojan://, ss://, hysteria2://, tuic://).
    fn share_string(&self) -> String {
        link::share_link(self)
    }
}
