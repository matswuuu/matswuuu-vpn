use serde::{Deserialize, Serialize};
use serde_json::Value;
use vpn_i18n::tr;

use crate::backend::json::{str_at, strings_at};
use crate::backend::validate_client_options;
use crate::backend::xray::{Flow, XHttpMode};
use crate::error::{config_err, BackendError};

/// Inbound `type`s whose `users` this backend manages.
pub(crate) const USER_TYPES: [&str; 7] = [
    "vless",
    "vmess",
    "trojan",
    "shadowsocks",
    "hysteria2",
    "tuic",
    "naive",
];

pub(crate) fn is_user_type(inbound: &Value) -> bool {
    inbound
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| USER_TYPES.contains(&t))
}

/// An inbound as read from the server config, reduced to what client configs need.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboundSettings {
    pub tag: String,
    pub port: u16,
    pub protocol: InboundProtocol,
    #[serde(default)]
    pub transport: Transport,
    pub security: Security,
}

impl InboundSettings {
    /// Whether clients of this inbound can use the `xtls-rprx-vision` flow.
    pub fn supports_vision(&self) -> bool {
        self.protocol == InboundProtocol::Vless
            && self.transport == Transport::Tcp
            && !matches!(self.security, Security::None)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum InboundProtocol {
    Vless,
    Vmess,
    Trojan,
    /// Multi-user shadowsocks; only the `2022-*` methods support users.
    Shadowsocks {
        method: String,
        /// Server key; a client's password is `<server key>:<user key>`.
        password: String,
    },
    Hysteria2 {
        /// Salamander obfuscation password, when enabled.
        #[serde(default)]
        obfs_password: Option<String>,
    },
    Tuic {
        #[serde(default)]
        congestion_control: Option<String>,
    },
    /// NaiveProxy: HTTP/2 (or HTTP/3) CONNECT behind a real TLS certificate.
    Naive {
        /// `network: "udp"`: the inbound only takes QUIC (HTTP/3), so clients use it too.
        /// Otherwise (TCP, or both) clients use HTTP/2.
        #[serde(default)]
        quic: bool,
        /// `quic_congestion_control`, handed to QUIC clients.
        #[serde(default)]
        congestion_control: Option<String>,
    },
}

impl InboundProtocol {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vless => "vless",
            Self::Vmess => "vmess",
            Self::Trojan => "trojan",
            Self::Shadowsocks { .. } => "shadowsocks",
            Self::Hysteria2 { .. } => "hysteria2",
            Self::Tuic { .. } => "tuic",
            Self::Naive { .. } => "naive",
        }
    }

    /// Runs over QUIC, so needs TLS and has no uTLS fingerprint or v2ray transport.
    pub fn is_quic(&self) -> bool {
        matches!(self, Self::Hysteria2 { .. } | Self::Tuic { .. })
    }

    /// Needs TLS with a certificate (not REALITY) and has no uTLS fingerprint or v2ray
    /// transport: the QUIC protocols and naive (whose client is Chromium's own stack).
    pub fn needs_tls(&self) -> bool {
        self.is_quic() || matches!(self, Self::Naive { .. })
    }
}

/// Length in bytes of a user key for a shadowsocks-2022 method; `None` for other methods.
pub(crate) fn shadowsocks_key_len(method: &str) -> Option<usize> {
    match method {
        "2022-blake3-aes-128-gcm" => Some(16),
        "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305" => Some(32),
        _ => None,
    }
}

/// sing-box v2ray transport (`transport.type`); `Tcp` when there is none.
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
    /// XRAY's XHTTP; only in sing-box-extended, which is what the installer puts on servers.
    #[serde(rename = "xhttp")]
    XHttp {
        path: String,
        #[serde(default)]
        host: Option<String>,
        #[serde(default)]
        mode: XHttpMode,
        /// Validated XHTTP anti-pattern tuning; `Default` renders `x_padding_bytes` only
        /// (sing-box-extended requires it); other verified fields are emitted when set.
        #[serde(default)]
        tuning: crate::backend::xhttp::XHttpTuning,
    },
}

impl Transport {
    /// Name used in share links.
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
    #[serde(default)]
    pub alpn: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RealitySettings {
    /// The one SNI the REALITY server accepts (`tls.server_name`).
    pub server_name: String,
    /// x25519 private key (base64url).
    #[serde(default)]
    pub private_key: Option<String>,
    #[serde(default)]
    pub short_ids: Vec<String>,
}

/// Per-user options for `SingBoxBackend::add_user`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SingBoxClientOptions {
    /// Tag of the inbound to add the user to; the first supported inbound when `None`.
    pub inbound_tag: Option<String>,
    /// VLESS flow; `None` picks vision automatically when the inbound supports it.
    pub flow: Option<Flow>,
    /// Address put in the client link; defaults to the backend's server host.
    pub address: Option<String>,
    /// Port put in the client link; defaults to the inbound port.
    pub port: Option<u16>,
    /// SNI for the client; defaults to the inbound's server name. With REALITY it must be
    /// the inbound's server name.
    pub server_name: Option<String>,
    /// uTLS fingerprint for TCP protocols; defaults to `chrome`. Browser/randomized uTLS
    /// only; `go` rejected. QUIC protocols (`hysteria2`, `tuic`) don't apply it; `None` ok.
    pub fingerprint: Option<String>,
    /// REALITY short id to hand out; must be one of the inbound's ids. Defaults to the first.
    pub short_id: Option<String>,
    /// Name shown in client apps; defaults to the user name.
    pub remark: Option<String>,
    /// XHTTP per-client overrides; `None` uses the inbound's tuning.
    #[serde(default)]
    pub xhttp_tuning: Option<crate::backend::xhttp::XHttpTuning>,
}

impl SingBoxClientOptions {
    pub fn validate(&self) -> Result<(), BackendError> {
        validate_client_options(
            self.inbound_tag.as_deref(),
            self.address.as_deref(),
            self.port,
            self.fingerprint.as_deref(),
            self.short_id.as_deref(),
        )?;
        if let Some(tuning) = &self.xhttp_tuning {
            tuning.validate(crate::backend::xray::XHttpMode::Auto)?;
        }
        Ok(())
    }
}

fn range_at(
    v: &Value,
    ptr: &str,
    what: &str,
) -> Result<Option<crate::backend::xhttp::RangeU32>, BackendError> {
    match v.pointer(ptr) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => Ok(Some(crate::backend::xhttp::RangeU32::parse(value, what)?)),
    }
}

fn parse_xhttp_tuning(t: &Value) -> Result<crate::backend::xhttp::XHttpTuning, BackendError> {
    use crate::backend::xhttp::{XMux, XPaddingMethod, XPaddingPlacement};

    let bool_at = |name: &str| -> Result<Option<bool>, BackendError> {
        match t.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(other) => Err(config_err(tr!(
                "invalid {name} {other}: expected true/false"
            ))),
        }
    };
    let string_at = |name: &str| -> Result<Option<String>, BackendError> {
        match t.get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(other) => Err(config_err(tr!("invalid {name} {other}: expected a string"))),
        }
    };

    let x_padding_placement = match string_at("x_padding_placement")? {
        None => None,
        Some(s) => Some(XPaddingPlacement::parse(&s).ok_or_else(|| {
            config_err(tr!(
                "invalid x_padding_placement {s:?}; expected queryInHeader, query, header or cookie"
            ))
        })?),
    };
    let x_padding_method = match string_at("x_padding_method")? {
        None => None,
        Some(s) => Some(XPaddingMethod::parse(&s).ok_or_else(|| {
            config_err(tr!(
                "invalid x_padding_method {s:?}; expected repeat-x or tokenish"
            ))
        })?),
    };

    let sc_max_buffered_posts = match t.get("sc_max_buffered_posts") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => {
            let n = n.as_u64().ok_or_else(|| {
                config_err(tr!(
                    "invalid sc_max_buffered_posts {n}: negative or invalid"
                ))
            })?;
            Some(
                u32::try_from(n)
                    .map_err(|_| config_err(tr!("invalid sc_max_buffered_posts {n}: overflow")))?,
            )
        }
        Some(other) => {
            return Err(config_err(tr!(
                "invalid sc_max_buffered_posts {other}: expected a number"
            )))
        }
    };

    let xmux = match t.get("xmux") {
        None | Some(Value::Null) => None,
        Some(Value::Object(_)) => {
            let mux_value = t.get("xmux").unwrap();
            let read_range = |name: &str| range_at(mux_value, &format!("/{name}"), name);
            let h_keep_alive_period = match mux_value.get("h_keep_alive_period") {
                None | Some(Value::Null) => None,
                Some(Value::Number(n)) => {
                    let n = n.as_u64().ok_or_else(|| {
                        config_err(tr!("invalid h_keep_alive_period {n}: negative or invalid"))
                    })?;
                    Some(u32::try_from(n).map_err(|_| {
                        config_err(tr!("invalid h_keep_alive_period {n}: overflow"))
                    })?)
                }
                Some(other) => {
                    return Err(config_err(tr!(
                        "invalid h_keep_alive_period {other}: expected a number"
                    )))
                }
            };
            Some(XMux {
                max_concurrency: read_range("max_concurrency")?,
                max_connections: read_range("max_connections")?,
                c_max_reuse_times: read_range("c_max_reuse_times")?,
                h_max_request_times: read_range("h_max_request_times")?,
                h_max_reusable_secs: read_range("h_max_reusable_secs")?,
                h_keep_alive_period,
            })
        }
        Some(other) => return Err(config_err(tr!("invalid xmux {other}: expected an object"))),
    };

    Ok(crate::backend::xhttp::XHttpTuning {
        x_padding_bytes: range_at(t, "/x_padding_bytes", "x_padding_bytes")?,
        x_padding_obfs_mode: bool_at("x_padding_obfs_mode")?,
        x_padding_key: string_at("x_padding_key")?,
        x_padding_header: string_at("x_padding_header")?,
        x_padding_placement,
        x_padding_method,
        sc_max_each_post_bytes: range_at(t, "/sc_max_each_post_bytes", "sc_max_each_post_bytes")?,
        sc_min_posts_interval_ms: range_at(
            t,
            "/sc_min_posts_interval_ms",
            "sc_min_posts_interval_ms",
        )?,
        sc_max_buffered_posts,
        sc_stream_up_server_secs: range_at(
            t,
            "/sc_stream_up_server_secs",
            "sc_stream_up_server_secs",
        )?,
        xmux,
    })
}

/// Read an inbound from an existing sing-box server config.
pub(crate) fn parse_inbound(v: &Value) -> Result<InboundSettings, BackendError> {
    let tag = str_at(v, "/tag").unwrap_or_default().to_string();
    let kind = str_at(v, "/type").unwrap_or_default();
    let protocol = match kind {
        "vless" => InboundProtocol::Vless,
        "vmess" => InboundProtocol::Vmess,
        "trojan" => InboundProtocol::Trojan,
        "shadowsocks" => InboundProtocol::Shadowsocks {
            method: str_at(v, "/method").unwrap_or_default().to_string(),
            password: str_at(v, "/password").unwrap_or_default().to_string(),
        },
        "hysteria2" => InboundProtocol::Hysteria2 {
            obfs_password: (str_at(v, "/obfs/type") == Some("salamander"))
                .then(|| str_at(v, "/obfs/password").map(str::to_string))
                .flatten(),
        },
        "tuic" => InboundProtocol::Tuic {
            congestion_control: str_at(v, "/congestion_control").map(str::to_string),
        },
        "naive" => {
            let quic = str_at(v, "/network") == Some("udp");
            InboundProtocol::Naive {
                quic,
                congestion_control: str_at(v, "/quic_congestion_control")
                    .filter(|c| quic && !c.is_empty())
                    .map(str::to_string),
            }
        }
        other => {
            return Err(config_err(tr!(
                "inbound {tag:?}: unsupported type {other:?}"
            )))
        }
    };
    let port = v
        .get("listen_port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0)
        .ok_or_else(|| config_err(tr!("inbound {tag:?}: listen_port is required")))?;

    let host = |t: &Value| {
        str_at(t, "/host")
            .map(str::to_string)
            .or_else(|| strings_at(t, "/headers/Host").into_iter().next())
    };
    let transport = match v.get("transport") {
        None | Some(Value::Null) => Transport::Tcp,
        Some(t) => match str_at(t, "/type").unwrap_or_default() {
            "ws" => Transport::WebSocket {
                path: str_at(t, "/path").unwrap_or("/").to_string(),
                host: host(t),
            },
            "httpupgrade" => Transport::HttpUpgrade {
                path: str_at(t, "/path").unwrap_or("/").to_string(),
                host: host(t),
            },
            "grpc" => Transport::Grpc {
                service_name: str_at(t, "/service_name").unwrap_or_default().to_string(),
            },
            "xhttp" => {
                let mode = match str_at(t, "/mode") {
                    None | Some("") => XHttpMode::default(),
                    Some(mode) => XHttpMode::parse(mode).ok_or_else(|| {
                        config_err(tr!("inbound {tag:?}: unsupported xhttp mode {mode:?}"))
                    })?,
                };
                let tuning = parse_xhttp_tuning(t)?;
                tuning
                    .validate(mode)
                    .map_err(|e| config_err(tr!("inbound {tag:?}: {}", e.to_string())))?;
                Transport::XHttp {
                    path: str_at(t, "/path").unwrap_or("/").to_string(),
                    host: str_at(t, "/host").map(str::to_string),
                    mode,
                    tuning,
                }
            }
            other => {
                return Err(config_err(tr!(
                    "inbound {tag:?}: unsupported transport {other:?}"
                )))
            }
        },
    };

    let tls_on = v.pointer("/tls/enabled").and_then(Value::as_bool) == Some(true);
    let reality_on = v.pointer("/tls/reality/enabled").and_then(Value::as_bool) == Some(true);
    let server_name = str_at(v, "/tls/server_name")
        .unwrap_or_default()
        .to_string();
    let security = match (tls_on, reality_on) {
        (false, _) => Security::None,
        (true, true) => Security::Reality(RealitySettings {
            server_name,
            private_key: str_at(v, "/tls/reality/private_key").map(str::to_string),
            short_ids: strings_at(v, "/tls/reality/short_id"),
        }),
        (true, false) => Security::Tls(TlsSettings {
            server_name,
            alpn: strings_at(v, "/tls/alpn"),
        }),
    };

    Ok(InboundSettings {
        tag,
        port,
        protocol,
        transport,
        security,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn parse_reads_transports_and_security() {
        let v = json!({
            "type": "trojan",
            "tag": "trojan-grpc",
            "listen_port": 8443,
            "transport": { "type": "grpc", "service_name": "tun" },
            "tls": {
                "enabled": true,
                "server_name": "vpn.example.com",
                "alpn": ["h2"],
                "certificate_path": "/c.pem",
                "key_path": "/k.pem"
            }
        });
        assert_eq!(
            parse_inbound(&v).unwrap(),
            InboundSettings {
                tag: "trojan-grpc".into(),
                port: 8443,
                protocol: InboundProtocol::Trojan,
                transport: Transport::Grpc {
                    service_name: "tun".into()
                },
                security: Security::Tls(TlsSettings {
                    server_name: "vpn.example.com".into(),
                    alpn: vec!["h2".into()],
                }),
            }
        );

        let ws = json!({
            "type": "vmess",
            "listen_port": 80,
            "transport": { "type": "ws", "path": "/ws", "headers": { "Host": ["cdn"] } }
        });
        assert_eq!(
            parse_inbound(&ws).unwrap().transport,
            Transport::WebSocket {
                path: "/ws".into(),
                host: Some("cdn".into())
            }
        );

        let xhttp = json!({
            "type": "vless",
            "listen_port": 443,
            "transport": { "type": "xhttp", "path": "/x", "mode": "stream-up", "x_padding_bytes": "100-1000" }
        });
        assert_eq!(
            parse_inbound(&xhttp).unwrap().transport,
            Transport::XHttp {
                path: "/x".into(),
                host: None,
                mode: XHttpMode::StreamUp,
                tuning: crate::backend::xhttp::XHttpTuning {
                    x_padding_bytes: Some(crate::backend::xhttp::RangeU32::new(100, 1000).unwrap()),
                    ..Default::default()
                },
            }
        );
    }

    #[test]
    fn parse_reads_reality_and_protocol_fields() {
        let v = json!({
            "type": "vless",
            "listen_port": 443,
            "tls": {
                "enabled": true,
                "server_name": "example.com",
                "reality": {
                    "enabled": true,
                    "handshake": { "server": "example.com", "server_port": 443 },
                    "private_key": "k",
                    "short_id": ["ab", "cd"]
                }
            }
        });
        let parsed = parse_inbound(&v).unwrap();
        assert!(parsed.supports_vision());
        assert_eq!(
            parsed.security,
            Security::Reality(RealitySettings {
                server_name: "example.com".into(),
                private_key: Some("k".into()),
                short_ids: vec!["ab".into(), "cd".into()],
            })
        );

        let ss = json!({
            "type": "shadowsocks",
            "listen_port": 8388,
            "method": "2022-blake3-aes-128-gcm",
            "password": "srv"
        });
        assert_eq!(
            parse_inbound(&ss).unwrap().protocol,
            InboundProtocol::Shadowsocks {
                method: "2022-blake3-aes-128-gcm".into(),
                password: "srv".into()
            }
        );
        let hy = json!({
            "type": "hysteria2",
            "listen_port": 443,
            "obfs": { "type": "salamander", "password": "o" }
        });
        assert_eq!(
            parse_inbound(&hy).unwrap().protocol,
            InboundProtocol::Hysteria2 {
                obfs_password: Some("o".into())
            }
        );
    }

    #[test]
    fn parse_reads_naive_network() {
        let naive = |network: Option<&str>| {
            let mut v = json!({
                "type": "naive",
                "listen_port": 443,
                "quic_congestion_control": "bbr",
                "tls": { "enabled": true, "server_name": "vpn.example.com" }
            });
            if let Some(network) = network {
                v["network"] = json!(network);
            }
            parse_inbound(&v).unwrap()
        };
        let h2 = InboundProtocol::Naive {
            quic: false,
            congestion_control: None,
        };
        assert_eq!(naive(None).protocol, h2);
        assert_eq!(naive(Some("tcp")).protocol, h2);
        let parsed = naive(Some("udp"));
        assert_eq!(
            parsed.protocol,
            InboundProtocol::Naive {
                quic: true,
                congestion_control: Some("bbr".into()),
            }
        );
        assert!(parsed.protocol.needs_tls() && !parsed.protocol.is_quic());
        assert!(!parsed.supports_vision());
    }

    #[test]
    fn parse_rejects_unsupported() {
        assert!(parse_inbound(&json!({ "type": "socks", "listen_port": 1 })).is_err());
        assert!(parse_inbound(&json!({ "type": "vless" })).is_err());
        let quic = json!({ "type": "vless", "listen_port": 1, "transport": { "type": "quic" } });
        assert!(parse_inbound(&quic).is_err());
    }

    #[test]
    fn shadowsocks_key_lengths() {
        assert_eq!(shadowsocks_key_len("2022-blake3-aes-128-gcm"), Some(16));
        assert_eq!(
            shadowsocks_key_len("2022-blake3-chacha20-poly1305"),
            Some(32)
        );
        assert_eq!(shadowsocks_key_len("aes-128-gcm"), None);
    }
}
