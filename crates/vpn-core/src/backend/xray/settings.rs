use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::backend::{validate_host, validate_short_id, validate_tag};
use crate::error::BackendError;

pub const VISION_FLOW: &str = "xtls-rprx-vision";

fn default_true() -> bool {
    true
}

fn config_err(msg: impl Into<String>) -> BackendError {
    BackendError::Config(msg.into())
}

/// An inbound as read from the server config, reduced to what client configs need.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundSettings {
    pub tag: String,
    #[serde(default)]
    pub listen: Option<String>,
    pub port: u16,
    pub protocol: InboundProtocol,
    #[serde(default)]
    pub transport: Transport,
    pub security: Security,
    #[serde(default = "default_true")]
    pub sniffing: bool,
}

impl InboundSettings {
    /// Whether clients of this inbound can use the `xtls-rprx-vision` flow.
    pub fn supports_vision(&self) -> bool {
        self.protocol == InboundProtocol::Vless
            && self.transport == Transport::Tcp
            && !matches!(self.security, Security::None)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InboundProtocol {
    Vless,
    Vmess,
    Trojan,
}

impl InboundProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "vless" => Some(Self::Vless),
            "vmess" => Some(Self::Vmess),
            "trojan" => Some(Self::Trojan),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Transport {
    #[default]
    Tcp,
    #[serde(rename = "ws")]
    WebSocket {
        path: String,
        #[serde(default)]
        host: Option<String>,
    },
    Grpc {
        service_name: String,
    },
    HttpUpgrade {
        path: String,
        #[serde(default)]
        host: Option<String>,
    },
    XHttp {
        path: String,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        mode: XHttpMode,
    },
}

impl Transport {
    pub fn network(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::WebSocket { .. } => "ws",
            Self::Grpc { .. } => "grpc",
            Self::HttpUpgrade { .. } => "httpupgrade",
            Self::XHttp { .. } => "xhttp",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XHttpMode {
    #[default]
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

impl XHttpMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::PacketUp => "packet-up",
            Self::StreamUp => "stream-up",
            Self::StreamOne => "stream-one",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "auto" => Some(Self::Auto),
            "packet-up" => Some(Self::PacketUp),
            "stream-up" => Some(Self::StreamUp),
            "stream-one" => Some(Self::StreamOne),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Security {
    None,
    Tls(TlsSettings),
    Reality(RealitySettings),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsSettings {
    pub server_name: String,
    pub certificate_file: PathBuf,
    pub key_file: PathBuf,
    #[serde(default)]
    pub alpn: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealitySettings {
    /// Upstream site REALITY borrows its TLS handshake from, e.g. `www.microsoft.com:443`.
    pub dest: String,
    pub server_names: Vec<String>,
    /// x25519 private key (base64url). Reused from the existing config or generated when `None`.
    #[serde(default)]
    pub private_key: Option<String>,
    /// Hex short ids. Reused from the existing config or generated when empty.
    #[serde(default)]
    pub short_ids: Vec<String>,
}

/// Per-user options for `XrayBackend::add_user`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct XrayClientOptions {
    /// Tag of the inbound to add the user to; the first supported inbound when `None`.
    pub inbound_tag: Option<String>,
    /// VLESS flow; `None` picks vision automatically when the inbound supports it.
    pub flow: Option<Flow>,
    /// Address put in the client link; defaults to the backend's server host.
    pub address: Option<String>,
    /// Port put in the client link; defaults to the inbound port (override when behind a proxy/CDN).
    pub port: Option<u16>,
    /// SNI for the client; defaults to the inbound's (first) server name.
    pub server_name: Option<String>,
    /// uTLS fingerprint; defaults to `chrome`.
    pub fingerprint: Option<String>,
    /// REALITY short id to hand out; must be one of the inbound's ids. Defaults to the first.
    pub short_id: Option<String>,
    pub level: u32,
    /// Name shown in client apps; defaults to the user name.
    pub remark: Option<String>,
}

impl XrayClientOptions {
    pub fn validate(&self) -> Result<(), BackendError> {
        if let Some(tag) = &self.inbound_tag {
            validate_tag(tag)?;
        }
        if let Some(address) = &self.address {
            validate_host(address)?;
        }
        if self.port == Some(0) {
            return Err(config_err("client port must be non-zero"));
        }
        if let Some(fp) = &self.fingerprint {
            if fp.is_empty() || !fp.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                return Err(config_err(format!("invalid fingerprint: {fp:?}")));
            }
        }
        if let Some(id) = &self.short_id {
            validate_short_id(id)?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Flow {
    None,
    Vision,
}

/// `network` plus the transport-specific settings block; identical on server and client.
pub(crate) fn transport_stream(transport: &Transport) -> Map<String, Value> {
    fn path_host(path: &str, host: &Option<String>) -> Value {
        let mut obj = json!({ "path": path });
        if let Some(host) = host {
            obj["host"] = json!(host);
        }
        obj
    }

    let mut stream = Map::new();
    stream.insert("network".into(), json!(transport.network()));
    match transport {
        Transport::Tcp => {}
        Transport::WebSocket { path, host } => {
            stream.insert("wsSettings".into(), path_host(path, host));
        }
        Transport::HttpUpgrade { path, host } => {
            stream.insert("httpupgradeSettings".into(), path_host(path, host));
        }
        Transport::Grpc { service_name } => {
            stream.insert(
                "grpcSettings".into(),
                json!({ "serviceName": service_name }),
            );
        }
        Transport::XHttp { path, host, mode } => {
            let mut obj = path_host(path, host);
            obj["mode"] = json!(mode.as_str());
            stream.insert("xhttpSettings".into(), obj);
        }
    }
    stream
}

fn str_at<'a>(v: &'a Value, pointer: &str) -> Option<&'a str> {
    v.pointer(pointer).and_then(Value::as_str)
}

fn strings_at(v: &Value, pointer: &str) -> Vec<String> {
    v.pointer(pointer)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Read an inbound from an existing server config (ours or a compatible hand-written one).
pub(crate) fn parse_inbound(v: &Value) -> Result<InboundSettings, BackendError> {
    let tag = str_at(v, "/tag").unwrap_or_default().to_string();
    let protocol_name = str_at(v, "/protocol").unwrap_or_default();
    let protocol = InboundProtocol::parse(protocol_name).ok_or_else(|| {
        config_err(format!(
            "inbound {tag:?}: unsupported protocol {protocol_name:?}"
        ))
    })?;
    let port = v
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| config_err(format!("inbound {tag:?}: port must be a single number")))?;

    let empty = Value::Object(Map::new());
    let stream = v.get("streamSettings").unwrap_or(&empty);
    let path_host = |key: &str| {
        let path = str_at(stream, &format!("/{key}/path"))
            .unwrap_or("/")
            .to_string();
        let host = str_at(stream, &format!("/{key}/host"))
            .or_else(|| str_at(stream, &format!("/{key}/headers/Host")))
            .map(str::to_string);
        (path, host)
    };
    let network = str_at(stream, "/network").unwrap_or("tcp");
    let transport = match network {
        "tcp" | "raw" => Transport::Tcp,
        "ws" => {
            let (path, host) = path_host("wsSettings");
            Transport::WebSocket { path, host }
        }
        "httpupgrade" => {
            let (path, host) = path_host("httpupgradeSettings");
            Transport::HttpUpgrade { path, host }
        }
        "grpc" => Transport::Grpc {
            service_name: str_at(stream, "/grpcSettings/serviceName")
                .unwrap_or_default()
                .to_string(),
        },
        "xhttp" | "splithttp" => {
            let key = if stream.get("xhttpSettings").is_some() {
                "xhttpSettings"
            } else {
                "splithttpSettings"
            };
            let (path, host) = path_host(key);
            let mode = str_at(stream, &format!("/{key}/mode"))
                .and_then(XHttpMode::parse)
                .unwrap_or_default();
            Transport::XHttp { path, host, mode }
        }
        other => {
            return Err(config_err(format!(
                "inbound {tag:?}: unsupported network {other:?}"
            )))
        }
    };

    let security = match str_at(stream, "/security").unwrap_or("none") {
        "none" | "" => Security::None,
        "tls" => Security::Tls(TlsSettings {
            server_name: str_at(stream, "/tlsSettings/serverName")
                .unwrap_or_default()
                .to_string(),
            certificate_file: str_at(stream, "/tlsSettings/certificates/0/certificateFile")
                .unwrap_or_default()
                .into(),
            key_file: str_at(stream, "/tlsSettings/certificates/0/keyFile")
                .unwrap_or_default()
                .into(),
            alpn: strings_at(stream, "/tlsSettings/alpn"),
        }),
        "reality" => {
            let reality = stream.get("realitySettings").unwrap_or(&empty);
            let dest = reality
                .get("dest")
                .or_else(|| reality.get("target"))
                .map(|d| match d {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                })
                .unwrap_or_default();
            Security::Reality(RealitySettings {
                dest,
                server_names: strings_at(reality, "/serverNames"),
                private_key: str_at(reality, "/privateKey").map(str::to_string),
                short_ids: strings_at(reality, "/shortIds"),
            })
        }
        other => {
            return Err(config_err(format!(
                "inbound {tag:?}: unsupported security {other:?}"
            )))
        }
    };

    Ok(InboundSettings {
        tag,
        listen: str_at(v, "/listen").map(str::to_string),
        port,
        protocol,
        transport,
        security,
        sniffing: v
            .pointer("/sniffing/enabled")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_reads_transports_and_security() {
        let v = json!({
            "tag": "trojan-grpc",
            "listen": "127.0.0.1",
            "port": 8443,
            "protocol": "trojan",
            "streamSettings": {
                "network": "grpc",
                "grpcSettings": { "serviceName": "tun" },
                "security": "tls",
                "tlsSettings": {
                    "serverName": "vpn.example.com",
                    "alpn": ["h2"],
                    "certificates": [{ "certificateFile": "/c.pem", "keyFile": "/k.pem" }]
                }
            },
            "sniffing": { "enabled": true }
        });
        let parsed = parse_inbound(&v).unwrap();
        assert_eq!(
            parsed,
            InboundSettings {
                tag: "trojan-grpc".into(),
                listen: Some("127.0.0.1".into()),
                port: 8443,
                protocol: InboundProtocol::Trojan,
                transport: Transport::Grpc {
                    service_name: "tun".into()
                },
                security: Security::Tls(TlsSettings {
                    server_name: "vpn.example.com".into(),
                    certificate_file: "/c.pem".into(),
                    key_file: "/k.pem".into(),
                    alpn: vec!["h2".into()],
                }),
                sniffing: true,
            }
        );

        let ws = json!({
            "port": 80,
            "protocol": "vmess",
            "streamSettings": { "network": "ws", "wsSettings": { "path": "/ws", "headers": { "Host": "cdn" } } }
        });
        assert_eq!(
            parse_inbound(&ws).unwrap().transport,
            Transport::WebSocket {
                path: "/ws".into(),
                host: Some("cdn".into())
            }
        );
    }

    #[test]
    fn parse_accepts_raw_network_and_target_alias() {
        let v = json!({
            "port": 443,
            "protocol": "vless",
            "streamSettings": {
                "network": "raw",
                "security": "reality",
                "realitySettings": { "target": "example.com:443", "serverNames": ["example.com"] }
            }
        });
        let parsed = parse_inbound(&v).unwrap();
        assert_eq!(parsed.transport, Transport::Tcp);
        assert!(parsed.supports_vision());
        match parsed.security {
            Security::Reality(r) => assert_eq!(r.dest, "example.com:443"),
            other => panic!("unexpected security {other:?}"),
        }
    }

    #[test]
    fn parse_rejects_unsupported_protocol_and_port_range() {
        assert!(parse_inbound(&json!({ "port": 1, "protocol": "shadowsocks" })).is_err());
        assert!(parse_inbound(&json!({ "port": "1000-2000", "protocol": "vless" })).is_err());
    }

    #[test]
    fn vision_needs_vless_tcp_with_security() {
        let mut inbound = parse_inbound(&json!({
            "port": 443,
            "protocol": "vless",
            "streamSettings": { "security": "reality", "realitySettings": {} }
        }))
        .unwrap();
        assert!(inbound.supports_vision());
        inbound.protocol = InboundProtocol::Trojan;
        assert!(!inbound.supports_vision());
        inbound.protocol = InboundProtocol::Vless;
        inbound.security = Security::None;
        assert!(!inbound.supports_vision());
    }
}
