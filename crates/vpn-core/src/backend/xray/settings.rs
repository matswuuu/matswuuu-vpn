use std::path::PathBuf;
use vpn_i18n::tr;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::backend::json::{str_at, strings_at};
use crate::backend::{default_true, validate_client_options};
use crate::error::{config_err, BackendError};

pub const VISION_FLOW: &str = "xtls-rprx-vision";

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
        /// Validated XHTTP anti-pattern tuning; `Default` renders nothing extra.
        #[serde(default)]
        tuning: crate::backend::xhttp::XHttpTuning,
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

    pub(crate) fn parse(s: &str) -> Option<Self> {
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
    /// uTLS fingerprint; defaults to `chrome`. Browser/randomized uTLS only; `go` rejected.
    pub fingerprint: Option<String>,
    /// REALITY short id to hand out; must be one of the inbound's ids. Defaults to the first.
    pub short_id: Option<String>,
    pub level: u32,
    /// Name shown in client apps; defaults to the user name.
    pub remark: Option<String>,
    /// XHTTP per-client overrides (XMUX, padding, pacing); `None` uses the inbound's tuning.
    #[serde(default)]
    pub xhttp_tuning: Option<crate::backend::xhttp::XHttpTuning>,
}

impl XrayClientOptions {
    pub fn validate(&self) -> Result<(), BackendError> {
        validate_client_options(
            self.inbound_tag.as_deref(),
            self.address.as_deref(),
            self.port,
            self.fingerprint.as_deref(),
            self.short_id.as_deref(),
        )?;
        if let Some(tuning) = &self.xhttp_tuning {
            tuning.validate(XHttpMode::Auto)?;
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

/// Explicit XHTTP anti-pattern tuning on `obj`, rendering only verified pinned-core keys.
/// `xPadding*` applies to both client and server; `sc*` only rendered when the `mode` reads
/// them; `xmux` client-side. Unset fields inherit core defaults (not used for repo templates).
pub(crate) fn render_xhttp_tuning(
    obj: &mut Value,
    mode: XHttpMode,
    tuning: &crate::backend::xhttp::XHttpTuning,
) {
    let set = |obj: &mut Value, key: &str, value: Value| {
        obj[key] = value;
    };
    if let Some(r) = tuning.x_padding_bytes {
        set(obj, "xPaddingBytes", r.render());
    }
    if let Some(v) = tuning.x_padding_obfs_mode {
        set(obj, "xPaddingObfsMode", json!(v));
    }
    if let Some(v) = &tuning.x_padding_key {
        set(obj, "xPaddingKey", json!(v));
    }
    if let Some(v) = &tuning.x_padding_header {
        set(obj, "xPaddingHeader", json!(v));
    }
    if let Some(v) = tuning.x_padding_placement {
        set(obj, "xPaddingPlacement", json!(v.as_str()));
    }
    if let Some(v) = tuning.x_padding_method {
        set(obj, "xPaddingMethod", json!(v.as_str()));
    }

    let packet_up = mode == XHttpMode::PacketUp;
    // Client `sc*`: `scMaxEachPostBytes`, `scMinPostsIntervalMs` packet-up pacing/chunking;
    // `scMaxBufferedPosts`, `scStreamUpServerSecs` are server-only. `sc*` never `stream-one`.
    let packet = packet_up;
    if packet {
        if let Some(r) = tuning.sc_max_each_post_bytes {
            set(obj, "scMaxEachPostBytes", r.render());
        }
        if let Some(r) = tuning.sc_min_posts_interval_ms {
            set(obj, "scMinPostsIntervalMs", r.render());
        }
    }
    if let Some(xmux) = &tuning.xmux {
        if !xmux.is_empty() {
            let mut mux = json!({});
            if let Some(r) = xmux.max_concurrency {
                mux["maxConcurrency"] = r.render();
            }
            if let Some(r) = xmux.max_connections {
                mux["maxConnections"] = r.render();
            }
            if let Some(r) = xmux.c_max_reuse_times {
                mux["cMaxReuseTimes"] = r.render();
            }
            if let Some(r) = xmux.h_max_request_times {
                mux["hMaxRequestTimes"] = r.render();
            }
            if let Some(r) = xmux.h_max_reusable_secs {
                mux["hMaxReusableSecs"] = r.render();
            }
            if let Some(n) = xmux.h_keep_alive_period {
                mux["hKeepAlivePeriod"] = json!(n);
            }
            set(obj, "xmux", mux);
        }
    }
}

/// Optional range field at `ptr` (Xray `"min-max"` / number); reject invalid values.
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

/// XHTTP anti-pattern tuning from an Xray `xhttpSettings` / `splithttpSettings` block.
fn parse_xhttp_tuning(
    stream: &Value,
    key: &str,
) -> Result<crate::backend::xhttp::XHttpTuning, BackendError> {
    use crate::backend::xhttp::{XMux, XPaddingMethod, XPaddingPlacement};

    let base = format!("/{key}");
    let get = |name: &str| stream.pointer(&format!("{base}/{name}"));
    let bool_at = |name: &str| -> Result<Option<bool>, BackendError> {
        match get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::Bool(b)) => Ok(Some(*b)),
            Some(other) => Err(config_err(tr!(
                "invalid {name} {other}: expected true/false"
            ))),
        }
    };
    let string_at = |name: &str| -> Result<Option<String>, BackendError> {
        match get(name) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(other) => Err(config_err(tr!("invalid {name} {other}: expected a string"))),
        }
    };

    let x_padding_placement = match string_at("xPaddingPlacement")? {
        None => None,
        Some(s) => Some(XPaddingPlacement::parse(&s).ok_or_else(|| {
            config_err(tr!(
                "invalid xPaddingPlacement {s:?}; expected queryInHeader, query, header or cookie"
            ))
        })?),
    };
    let x_padding_method = match string_at("xPaddingMethod")? {
        None => None,
        Some(s) => Some(XPaddingMethod::parse(&s).ok_or_else(|| {
            config_err(tr!(
                "invalid xPaddingMethod {s:?}; expected repeat-x or tokenish"
            ))
        })?),
    };

    let sc_max_buffered_posts = match get("scMaxBufferedPosts") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => {
            let n = n.as_u64().ok_or_else(|| {
                config_err(tr!("invalid scMaxBufferedPosts {n}: negative or invalid"))
            })?;
            Some(
                u32::try_from(n)
                    .map_err(|_| config_err(tr!("invalid scMaxBufferedPosts {n}: overflow")))?,
            )
        }
        Some(other) => {
            return Err(config_err(tr!(
                "invalid scMaxBufferedPosts {other}: expected a number"
            )))
        }
    };

    let range = |name: &str, what: &str| range_at(stream, &format!("{base}/{name}"), what);

    let xmux = match get("xmux") {
        None | Some(Value::Null) => None,
        Some(Value::Object(_)) => {
            let mux_base = format!("{base}/xmux");
            let mux_range = |name: &str| range_at(stream, &format!("{mux_base}/{name}"), name);
            let h_keep_alive_period =
                match stream.pointer(&format!("{mux_base}/hKeepAlivePeriod")) {
                    None | Some(Value::Null) => None,
                    Some(Value::Number(n)) => {
                        let n = n.as_u64().ok_or_else(|| {
                            config_err(tr!("invalid hKeepAlivePeriod {n}: negative or invalid"))
                        })?;
                        Some(u32::try_from(n).map_err(|_| {
                            config_err(tr!("invalid hKeepAlivePeriod {n}: overflow"))
                        })?)
                    }
                    Some(other) => {
                        return Err(config_err(tr!(
                            "invalid hKeepAlivePeriod {other}: expected a number"
                        )))
                    }
                };
            Some(XMux {
                max_concurrency: mux_range("maxConcurrency")?,
                max_connections: mux_range("maxConnections")?,
                c_max_reuse_times: mux_range("cMaxReuseTimes")?,
                h_max_request_times: mux_range("hMaxRequestTimes")?,
                h_max_reusable_secs: mux_range("hMaxReusableSecs")?,
                h_keep_alive_period,
            })
        }
        Some(other) => return Err(config_err(tr!("invalid xmux {other}: expected an object"))),
    };

    Ok(crate::backend::xhttp::XHttpTuning {
        x_padding_bytes: range("xPaddingBytes", "xPaddingBytes")?,
        x_padding_obfs_mode: bool_at("xPaddingObfsMode")?,
        x_padding_key: string_at("xPaddingKey")?,
        x_padding_header: string_at("xPaddingHeader")?,
        x_padding_placement,
        x_padding_method,
        sc_max_each_post_bytes: range("scMaxEachPostBytes", "scMaxEachPostBytes")?,
        sc_min_posts_interval_ms: range("scMinPostsIntervalMs", "scMinPostsIntervalMs")?,
        sc_max_buffered_posts,
        sc_stream_up_server_secs: range("scStreamUpServerSecs", "scStreamUpServerSecs")?,
        xmux,
    })
}

/// Explicit server-side XHTTP `xPadding*` + `sc*`; `xmux` is client-only. `sc*` are rendered
/// only for modes that read them; `scMaxEachPostBytes` server clamp + client packet pacing are
/// both in `scMaxEachPostBytes`, but this server renderer emits it for `packet-up`.
pub fn render_xhttp_tuning_server(
    obj: &mut Value,
    mode: XHttpMode,
    tuning: &crate::backend::xhttp::XHttpTuning,
) {
    let set = |obj: &mut Value, key: &str, value: Value| obj[key] = value;
    if let Some(r) = tuning.x_padding_bytes {
        set(obj, "xPaddingBytes", r.render());
    }
    if let Some(v) = tuning.x_padding_obfs_mode {
        set(obj, "xPaddingObfsMode", json!(v));
    }
    if let Some(v) = &tuning.x_padding_key {
        set(obj, "xPaddingKey", json!(v));
    }
    if let Some(v) = &tuning.x_padding_header {
        set(obj, "xPaddingHeader", json!(v));
    }
    if let Some(v) = tuning.x_padding_placement {
        set(obj, "xPaddingPlacement", json!(v.as_str()));
    }
    if let Some(v) = tuning.x_padding_method {
        set(obj, "xPaddingMethod", json!(v.as_str()));
    }
    let auto = mode == XHttpMode::Auto;
    let packet_up = mode == XHttpMode::PacketUp;
    let stream_up = mode == XHttpMode::StreamUp;
    if packet_up || auto {
        if let Some(r) = tuning.sc_max_each_post_bytes {
            set(obj, "scMaxEachPostBytes", r.render());
        }
    }
    if packet_up {
        if let Some(n) = tuning.sc_max_buffered_posts {
            set(obj, "scMaxBufferedPosts", json!(n));
        }
    }
    if packet_up || stream_up || auto {
        if let Some(r) = tuning.sc_stream_up_server_secs {
            set(obj, "scStreamUpServerSecs", r.render());
        }
    }
}

/// `network` plus the transport-specific settings block; identical on server and client.
pub(crate) fn transport_stream(transport: &Transport) -> Map<String, Value> {
    fn path_host(path: &str, host: Option<&String>) -> Value {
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
            stream.insert("wsSettings".into(), path_host(path, host.as_ref()));
        }
        Transport::HttpUpgrade { path, host } => {
            stream.insert("httpupgradeSettings".into(), path_host(path, host.as_ref()));
        }
        Transport::Grpc { service_name } => {
            stream.insert(
                "grpcSettings".into(),
                json!({ "serviceName": service_name }),
            );
        }
        Transport::XHttp {
            path,
            host,
            mode,
            tuning,
        } => {
            let mut obj = path_host(path, host.as_ref());
            obj["mode"] = json!(mode.as_str());
            render_xhttp_tuning(&mut obj, *mode, tuning);
            stream.insert("xhttpSettings".into(), obj);
        }
    }
    stream
}

/// Read an inbound from an existing server config (ours or a compatible hand-written one).
pub(crate) fn parse_inbound(v: &Value) -> Result<InboundSettings, BackendError> {
    let tag = str_at(v, "/tag").unwrap_or_default().to_string();
    let protocol_name = str_at(v, "/protocol").unwrap_or_default();
    let protocol = InboundProtocol::parse(protocol_name).ok_or_else(|| {
        config_err(tr!(
            "inbound {tag:?}: unsupported protocol {protocol_name:?}"
        ))
    })?;
    let port = v
        .get("port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .ok_or_else(|| config_err(tr!("inbound {tag:?}: port must be a single number")))?;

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
            let mode = match str_at(stream, &format!("/{key}/mode")) {
                None | Some("") => XHttpMode::default(),
                Some(mode) => XHttpMode::parse(mode).ok_or_else(|| {
                    config_err(tr!("inbound {tag:?}: unsupported xhttp mode {mode:?}"))
                })?,
            };
            let tuning = parse_xhttp_tuning(stream, key)?;
            let transport = Transport::XHttp {
                path,
                host,
                mode,
                tuning,
            };
            if let Transport::XHttp { mode, tuning, .. } = &transport {
                tuning
                    .validate(*mode)
                    .map_err(|e| config_err(tr!("inbound {tag:?}: {}", e.to_string())))?;
            }
            transport
        }
        other => {
            return Err(config_err(tr!(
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
                .map_or_else(String::new, |d| match d {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                });
            Security::Reality(RealitySettings {
                dest,
                server_names: strings_at(reality, "/serverNames"),
                private_key: str_at(reality, "/privateKey").map(str::to_string),
                short_ids: strings_at(reality, "/shortIds"),
            })
        }
        other => {
            return Err(config_err(tr!(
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

    /// Raw TCP keeps vision (the legacy setups); XHTTP, the recommended transport, never
    /// gets it.
    #[test]
    fn render_server_side_xhttp_tuning_by_mode() {
        use crate::backend::xhttp::{RangeU32, XHttpTuning};
        let tuning = XHttpTuning {
            x_padding_bytes: Some(RangeU32::new(100, 1000).unwrap()),
            sc_max_each_post_bytes: Some(RangeU32::new(1_000_000, 1_500_000).unwrap()),
            sc_max_buffered_posts: Some(30),
            sc_stream_up_server_secs: Some(RangeU32::new(20, 80).unwrap()),
            sc_min_posts_interval_ms: Some(RangeU32::new(30, 60).unwrap()), // client-only
            xmux: Some(Default::default()),                                 // client-only
            ..XHttpTuning::default()
        };
        let mut one = json!({});
        render_xhttp_tuning_server(&mut one, XHttpMode::StreamOne, &tuning);
        assert_eq!(one["xPaddingBytes"], json!("100-1000"));
        assert!(one.get("scMaxEachPostBytes").is_none());
        assert!(one.get("scMaxBufferedPosts").is_none());
        assert!(one.get("scStreamUpServerSecs").is_none());
        assert!(one.get("scMinPostsIntervalMs").is_none());
        assert!(one.get("xmux").is_none());

        let mut packet = json!({});
        render_xhttp_tuning_server(&mut packet, XHttpMode::PacketUp, &tuning);
        assert_eq!(packet["scMaxEachPostBytes"], json!("1000000-1500000"));
        assert_eq!(packet["scMaxBufferedPosts"], json!(30));
        assert_eq!(packet["scStreamUpServerSecs"], json!("20-80"));
        assert!(packet.get("scMinPostsIntervalMs").is_none()); // client renders this
        let mut stream = json!({});
        render_xhttp_tuning_server(&mut stream, XHttpMode::StreamUp, &tuning);
        assert!(stream.get("scMaxEachPostBytes").is_none());
        assert_eq!(stream["scStreamUpServerSecs"], json!("20-80"));
    }

    #[test]
    fn vision_stays_on_raw_tcp_only() {
        for network in ["raw", "tcp"] {
            let raw = parse_inbound(&json!({
                "port": 443, "protocol": "vless",
                "streamSettings": { "network": network, "security": "reality", "realitySettings": {} }
            }))
            .unwrap();
            assert!(raw.supports_vision(), "{network}");
        }
        for network in ["xhttp", "splithttp", "grpc", "ws", "httpupgrade"] {
            let other = parse_inbound(&json!({
                "port": 443, "protocol": "vless",
                "streamSettings": { "network": network, "security": "reality", "realitySettings": {} }
            }))
            .unwrap();
            assert!(!other.supports_vision(), "{network}");
        }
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
