use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::link;
use super::settings::Transport;
use crate::backend::xray::{self, XrayClientConfig};
use crate::backend::{ClientConfig, Protocol};
use crate::error::BackendError;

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
    Naive {
        username: String,
        password: String,
        /// HTTP/3 (QUIC) instead of HTTP/2: the inbound listens on UDP only.
        #[serde(default)]
        quic: bool,
        /// QUIC congestion control; only with `quic`.
        #[serde(default)]
        congestion_control: Option<String>,
    },
}

impl Credentials {
    /// sing-box outbound `type`, which is also the share link scheme (except `ss` and
    /// `naive+https`/`naive+quic`).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Vless { .. } => "vless",
            Self::Vmess { .. } => "vmess",
            Self::Trojan { .. } => "trojan",
            Self::Shadowsocks { .. } => "shadowsocks",
            Self::Hysteria2 { .. } => "hysteria2",
            Self::Tuic { .. } => "tuic",
            Self::Naive { .. } => "naive",
        }
    }

    /// Whether this needs a sing-box built with the naive outbound (cronet), which the
    /// sing-box-extended release this project installs and bundles is not.
    pub fn needs_naive_outbound(&self) -> bool {
        matches!(self, Self::Naive { .. })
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

    /// Checked `client_json`; rejects `go`, unknown fingerprints, invalid XHTTP tuning.
    pub fn try_client_json(&self) -> Result<Value, BackendError> {
        link::try_client_json(self)
    }

    /// Checked share link; rejects `go`, unknown fingerprints, invalid XHTTP tuning.
    pub fn try_share_string(&self) -> Result<String, BackendError> {
        link::try_share_link(self)
    }

    /// The outbound another sing-box uses to connect as this user, tagged `tag` (e.g. an
    /// entry node's `exit-<name>`).
    pub fn outbound(&self, tag: &str) -> Value {
        let mut outbound = link::outbound(self);
        outbound["tag"] = Value::from(tag);
        outbound
    }

    /// Checked `outbound`, with the same render-side validation as `try_client_json`.
    pub fn try_outbound(&self, tag: &str) -> Result<Value, BackendError> {
        let mut outbound = link::try_outbound(self)?;
        outbound["tag"] = Value::from(tag);
        Ok(outbound)
    }

    /// The same user as a sing-box client sees it. XHTTP users need sing-box-extended (what
    /// the installer puts on servers); stock sing-box rejects the outbound.
    pub fn from_xray(c: &XrayClientConfig) -> Result<Self, BackendError> {
        // Fingerprint hardening shared across backends: reject `go`, `Go`, `GO`, `golang`,
        // `none`, `off`, `unsafe`, `native`, `raw`, unknown, empty; keep `chrome` default.
        let check_fp = |fp: &str| crate::backend::validate_fingerprint(fp);
        match &c.security {
            xray::ClientSecurity::None => {}
            xray::ClientSecurity::Tls { fingerprint, .. }
            | xray::ClientSecurity::Reality { fingerprint, .. } => check_fp(fingerprint)?,
        }
        if let xray::Transport::XHttp { mode, tuning, .. } = &c.transport {
            tuning.validate(*mode)?;
        }
        let credentials = match c.inbound_protocol {
            xray::InboundProtocol::Vless => Credentials::Vless {
                uuid: c.secret.clone(),
                flow: c.flow.clone(),
            },
            xray::InboundProtocol::Vmess => Credentials::Vmess {
                uuid: c.secret.clone(),
            },
            xray::InboundProtocol::Trojan => Credentials::Trojan {
                password: c.secret.clone(),
            },
        };
        let transport = match &c.transport {
            xray::Transport::Tcp => Transport::Tcp,
            xray::Transport::WebSocket { path, host } => Transport::WebSocket {
                path: path.clone(),
                host: host.clone(),
            },
            xray::Transport::Grpc { service_name } => Transport::Grpc {
                service_name: service_name.clone(),
            },
            xray::Transport::HttpUpgrade { path, host } => Transport::HttpUpgrade {
                path: path.clone(),
                host: host.clone(),
            },
            xray::Transport::XHttp {
                path,
                host,
                mode,
                tuning,
            } => Transport::XHttp {
                path: path.clone(),
                host: host.clone(),
                mode: *mode,
                tuning: tuning.clone(),
            },
        };
        let security = match &c.security {
            xray::ClientSecurity::None => ClientSecurity::None,
            xray::ClientSecurity::Tls {
                server_name,
                fingerprint,
                alpn,
            } => ClientSecurity::Tls {
                server_name: server_name.clone(),
                fingerprint: Some(fingerprint.clone()),
                alpn: alpn.clone(),
            },
            xray::ClientSecurity::Reality {
                server_name,
                fingerprint,
                public_key,
                short_id,
            } => ClientSecurity::Reality {
                server_name: server_name.clone(),
                fingerprint: fingerprint.clone(),
                public_key: public_key.clone(),
                short_id: short_id.clone(),
            },
        };
        Ok(Self {
            name: c.name.clone(),
            inbound: c.inbound.clone(),
            credentials,
            transport,
            security,
            address: c.address.clone(),
            port: c.port,
            remark: c.remark.clone(),
        })
    }
}

impl ClientConfig for SingBoxClientConfig {
    fn name(&self) -> &str {
        &self.name
    }

    fn protocol(&self) -> Protocol {
        Protocol::SingBox
    }

    /// Share link (vless://, vmess://, trojan://, ss://, hysteria2://, tuic://,
    /// naive+https:// or naive+quic://).
    fn share_string(&self) -> String {
        link::share_link(self)
    }

    fn try_share_string(&self) -> Result<String, BackendError> {
        link::try_share_link(self)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn xray_user(transport: xray::Transport) -> XrayClientConfig {
        XrayClientConfig {
            name: "exit-a".into(),
            inbound: "vless-reality".into(),
            inbound_protocol: xray::InboundProtocol::Vless,
            transport,
            security: xray::ClientSecurity::Reality {
                server_name: "www.microsoft.com".into(),
                fingerprint: "chrome".into(),
                public_key: "pbk".into(),
                short_id: Some("ab".into()),
            },
            address: "b.example.com".into(),
            port: 443,
            secret: "u".into(),
            flow: Some("xtls-rprx-vision".into()),
            remark: "exit-a".into(),
        }
    }

    #[test]
    fn xray_users_become_sing_box_outbounds() {
        let c = SingBoxClientConfig::from_xray(&xray_user(xray::Transport::Tcp)).unwrap();
        assert_eq!(
            c.outbound("exit-b"),
            json!({
                "type": "vless",
                "tag": "exit-b",
                "server": "b.example.com",
                "server_port": 443,
                "uuid": "u",
                "flow": "xtls-rprx-vision",
                "tls": {
                    "enabled": true,
                    "server_name": "www.microsoft.com",
                    "utls": { "enabled": true, "fingerprint": "chrome" },
                    "reality": { "enabled": true, "public_key": "pbk", "short_id": "ab" }
                }
            })
        );
        let xhttp = xray_user(xray::Transport::XHttp {
            path: "/p".into(),
            host: None,
            mode: Default::default(),
            tuning: Default::default(),
        });
        let out = SingBoxClientConfig::from_xray(&xhttp)
            .unwrap()
            .outbound("exit-b");
        assert_eq!(out["transport"]["type"], "xhttp");
        assert_eq!(out["transport"]["path"], "/p");
        assert_eq!(out["transport"]["mode"], "stream-one");
    }
}
