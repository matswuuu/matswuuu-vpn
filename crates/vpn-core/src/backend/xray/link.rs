use serde_json::{json, Value};

use super::client::{ClientSecurity, XrayClientConfig};
use super::settings::{transport_stream, InboundProtocol, OutboundSettings, Transport};
use crate::backend::uri::{
    self, pct, push_stream_params, query, url_host, LinkSecurity, LinkTransport, Query,
    TransportParams,
};

impl ClientSecurity {
    fn link(&self) -> LinkSecurity<'_> {
        match self {
            Self::None => LinkSecurity::None,
            Self::Tls {
                server_name,
                fingerprint,
                alpn,
            } => LinkSecurity::Tls {
                server_name,
                fingerprint: Some(fingerprint),
                alpn,
            },
            Self::Reality {
                server_name,
                fingerprint,
                public_key,
                short_id,
            } => LinkSecurity::Reality {
                server_name,
                fingerprint,
                public_key,
                short_id: short_id.as_deref(),
            },
        }
    }
}

impl Transport {
    fn link(&self) -> LinkTransport<'_> {
        let params = match self {
            Self::Tcp => TransportParams::Tcp,
            Self::WebSocket { path, host } | Self::HttpUpgrade { path, host } => {
                TransportParams::Http {
                    path,
                    host: host.as_deref(),
                    mode: None,
                    extra: None,
                }
            }
            Self::XHttp {
                path,
                host,
                mode,
                tuning,
            } => TransportParams::Http {
                path,
                host: host.as_deref(),
                mode: Some(mode.as_str()),
                extra: xhttp_extra(*mode, tuning),
            },
            Self::Grpc { service_name } => TransportParams::Grpc { service_name },
        };
        LinkTransport {
            network: self.network(),
            params,
        }
    }
}

/// XHTTP `extra` for share links: base64url(JSON) of rendered per-connection tuning.
/// Verified in pinned Xray/sing-box-extended share-link readers. `None` when nothing extra.
pub(crate) fn xhttp_extra(
    mode: super::settings::XHttpMode,
    tuning: &crate::backend::xhttp::XHttpTuning,
) -> Option<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let mut obj = json!({});
    super::settings::render_xhttp_tuning(&mut obj, mode, tuning);
    let map = obj.as_object()?;
    if map.is_empty() {
        return None;
    }
    let json = serde_json::to_vec(map).ok()?;
    Some(URL_SAFE_NO_PAD.encode(json))
}

/// Share link with every render-side check (`fingerprint`, XHTTP tuning); reject `go`.
pub(crate) fn try_share_link(p: &XrayClientConfig) -> Result<String, crate::error::BackendError> {
    validate_render(p)?;
    Ok(share_link_unchecked(p))
}

fn validate_render(p: &XrayClientConfig) -> Result<(), crate::error::BackendError> {
    match &p.security {
        ClientSecurity::None => {}
        ClientSecurity::Tls { fingerprint, .. } | ClientSecurity::Reality { fingerprint, .. } => {
            crate::backend::validate_fingerprint(fingerprint)?;
        }
    }
    if let Transport::XHttp { mode, tuning, .. } = &p.transport {
        tuning.validate(*mode)?;
    }
    Ok(())
}

pub(crate) fn share_link(p: &XrayClientConfig) -> String {
    try_share_link(p).expect("invalid share link: rejected value (e.g. invalid fingerprint)")
}

fn share_link_unchecked(p: &XrayClientConfig) -> String {
    match p.inbound_protocol {
        InboundProtocol::Vmess => uri::vmess_link(
            &p.remark,
            &p.address,
            p.port,
            &p.secret,
            &p.security.link(),
            &p.transport.link(),
        ),
        InboundProtocol::Vless | InboundProtocol::Trojan => url_link(p),
    }
}

fn url_link(p: &XrayClientConfig) -> String {
    let mut q = Query::new();
    if p.inbound_protocol == InboundProtocol::Vless {
        q.push(("encryption", "none".into()));
    }
    if let Some(flow) = &p.flow {
        q.push(("flow", flow.clone()));
    }
    push_stream_params(&mut q, &p.security.link(), &p.transport.link());
    format!(
        "{}://{}@{}:{}?{}#{}",
        p.inbound_protocol.as_str(),
        pct(&p.secret),
        url_host(&p.address),
        p.port,
        query(&q),
        pct(&p.remark)
    )
}

/// A complete client `config.json`, checked; rejects invalid fingerprints + XHTTP tuning.
pub(crate) fn try_client_json(p: &XrayClientConfig) -> Result<Value, crate::error::BackendError> {
    validate_render(p)?;
    Ok(client_json_unchecked(p))
}

/// A complete client `config.json`: local SOCKS (10808) and HTTP (10809) proxies routed to the server.
pub(crate) fn client_json(p: &XrayClientConfig) -> Value {
    try_client_json(p).expect("invalid client config: rejected value (e.g. invalid fingerprint)")
}

fn client_json_unchecked(p: &XrayClientConfig) -> Value {
    let settings = match p.inbound_protocol {
        InboundProtocol::Vless => {
            let mut s = OutboundSettings::new(&p.address, p.port, &p.secret);
            s.encryption = Some("none".into());
            s.flow = p.flow.clone().filter(|f| !f.is_empty());
            json!(s)
        }
        InboundProtocol::Vmess => {
            let mut s = OutboundSettings::new(&p.address, p.port, &p.secret);
            s.security = Some("auto".into());
            json!(s)
        }
        // Flat `settings`: xray 26.12 rejects the nested `servers` form.
        InboundProtocol::Trojan => json!({
            "address": p.address, "port": p.port, "password": p.secret
        }),
    };

    let mut stream = transport_stream(&p.transport);
    match &p.security {
        ClientSecurity::None => {
            stream.insert("security".into(), json!("none"));
        }
        ClientSecurity::Tls {
            server_name,
            fingerprint,
            alpn,
        } => {
            let mut tls_settings = json!({ "fingerprint": fingerprint, "serverName": server_name });
            if !alpn.is_empty() {
                tls_settings["alpn"] = json!(alpn);
            }
            stream.insert("security".into(), json!("tls"));
            stream.insert("tlsSettings".into(), tls_settings);
        }
        ClientSecurity::Reality {
            server_name,
            fingerprint,
            public_key,
            short_id,
        } => {
            stream.insert("security".into(), json!("reality"));
            stream.insert(
                "realitySettings".into(),
                json!({
                    "serverName": server_name,
                    "fingerprint": fingerprint,
                    "publicKey": public_key,
                    "shortId": short_id.clone().unwrap_or_default(),
                    "spiderX": "",
                }),
            );
        }
    }

    json!({
        "log": { "loglevel": "warning" },
        "inbounds": [
            {
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": 10808,
                "protocol": "socks",
                "settings": { "udp": true },
                "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] },
            },
            { "tag": "http", "listen": "127.0.0.1", "port": 10809, "protocol": "http" },
        ],
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": p.inbound_protocol.as_str(),
                "settings": settings,
                "streamSettings": stream,
            },
            { "tag": "direct", "protocol": "freedom" },
            { "tag": "block", "protocol": "blackhole" },
        ],
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [{ "type": "field", "ip": ["geoip:private"], "outboundTag": "direct" }],
        },
    })
}

#[cfg(test)]
mod xhttp_tuning_tests {
    use super::*;
    use crate::backend::xhttp::{RangeU32, XHttpTuning, XMux, XPaddingMethod, XPaddingPlacement};
    use crate::backend::xray::{ClientSecurity, InboundProtocol, XHttpMode};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    fn xhttp(tuning: XHttpTuning, mode: XHttpMode) -> XrayClientConfig {
        XrayClientConfig {
            name: "alice".into(),
            inbound: "t".into(),
            inbound_protocol: InboundProtocol::Vless,
            transport: Transport::XHttp {
                path: "/x".into(),
                host: Some("cdn.example.com".into()),
                mode,
                tuning,
            },
            security: ClientSecurity::Reality {
                server_name: "vpn.example.com".into(),
                fingerprint: "chrome".into(),
                public_key: "PUBKEY".into(),
                short_id: Some("ab".into()),
            },
            address: "vpn.example.com".into(),
            port: 443,
            secret: "u".into(),
            flow: None,
            remark: "alice".into(),
        }
    }

    fn r(min: u32, max: u32) -> RangeU32 {
        RangeU32::new(min, max).unwrap()
    }

    #[test]
    fn renders_verified_xhttp_tuning_client_and_share_link() {
        let tuning = XHttpTuning {
            x_padding_bytes: Some(r(200, 800)),
            x_padding_obfs_mode: Some(true),
            x_padding_key: Some("xp".into()),
            x_padding_header: Some("X-Padding".into()),
            x_padding_placement: Some(XPaddingPlacement::Header),
            x_padding_method: Some(XPaddingMethod::Tokenish),
            sc_max_each_post_bytes: Some(r(500_000, 1_000_000)),
            sc_min_posts_interval_ms: Some(r(30, 60)),
            // server-only: must NOT render on client
            sc_max_buffered_posts: None,
            sc_stream_up_server_secs: None,
            xmux: Some(XMux {
                max_concurrency: Some(r(16, 32)),
                max_connections: None,
                c_max_reuse_times: Some(r(64, 128)),
                h_max_request_times: Some(r(600, 900)),
                h_max_reusable_secs: Some(r(1800, 3000)),
                h_keep_alive_period: Some(30),
            }),
        };
        let c = xhttp(tuning, XHttpMode::PacketUp);
        let out = c.try_client_json().unwrap();
        let x = &out["outbounds"][0]["streamSettings"]["xhttpSettings"];
        assert_eq!(x["xPaddingBytes"], json!("200-800"));
        assert_eq!(x["xPaddingObfsMode"], json!(true));
        assert_eq!(x["xPaddingKey"], json!("xp"));
        assert_eq!(x["xPaddingHeader"], json!("X-Padding"));
        assert_eq!(x["xPaddingPlacement"], json!("header"));
        assert_eq!(x["xPaddingMethod"], json!("tokenish"));
        assert_eq!(x["scMaxEachPostBytes"], json!("500000-1000000"));
        assert_eq!(x["scMinPostsIntervalMs"], json!("30-60"));
        assert!(x.get("scMaxBufferedPosts").is_none());
        assert!(x.get("scStreamUpServerSecs").is_none());
        let mux = &x["xmux"];
        assert_eq!(mux["maxConcurrency"], json!("16-32"));
        assert!(mux.get("maxConnections").is_none());
        assert_eq!(mux["cMaxReuseTimes"], json!("64-128"));
        assert_eq!(mux["hMaxRequestTimes"], json!("600-900"));
        assert_eq!(mux["hMaxReusableSecs"], json!("1800-3000"));
        assert_eq!(mux["hKeepAlivePeriod"], json!(30));
        assert!(x.get("multiplex").is_none());
        assert!(x["mode"] == "packet-up");

        let link = c.try_share_string().unwrap();
        let extra = link
            .split("&extra=")
            .nth(1)
            .unwrap()
            .split(['&', '#'])
            .next()
            .unwrap();
        let decoded: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(extra).unwrap()).unwrap();
        assert_eq!(decoded["xPaddingBytes"], json!("200-800"));
        assert_eq!(decoded["xmux"]["maxConcurrency"], json!("16-32"));
        assert_eq!(decoded["scMinPostsIntervalMs"], json!("30-60"));
        assert!(!link.contains("fp=go"));
    }

    #[test]
    fn stream_one_rejects_incompatible_packet_up_fields() {
        let tuning = XHttpTuning {
            sc_min_posts_interval_ms: Some(r(30, 60)),
            ..XHttpTuning::default()
        };
        let err = xhttp(tuning, XHttpMode::StreamOne)
            .try_client_json()
            .unwrap_err();
        assert!(
            err.to_string().contains("scMaxEachPostBytes")
                || err.to_string().contains("scMinPostsIntervalMs")
                || err.to_string().contains("stream-one"),
            "{err}"
        );
    }

    #[test]
    fn rejects_go_go_variants_and_unknown_keep_chrome_default_path() {
        let mut c = xhttp(XHttpTuning::default(), XHttpMode::Auto);
        for fp in [
            "go", "Go", "GO", "golang", "none", "off", "unsafe", "native", "raw", "", " ",
        ] {
            let ClientSecurity::Reality { fingerprint, .. } = &mut c.security else {
                panic!()
            };
            *fingerprint = fp.into();
            let err = c.try_share_string().unwrap_err();
            assert!(
                err.to_string().contains("invalid fingerprint"),
                "{fp:?}: {err}"
            );
            assert!(err.to_string().contains("chrome"), "{fp:?}: {err}");
            assert!(c.try_client_json().is_err(), "{fp:?}");
        }
        // `go` `Go` `GO`, trailing whitespace, tab, unknown rejected; chrome + others ok
        for fp in ["go ", "Go\t", "unknown"] {
            let ClientSecurity::Reality { fingerprint, .. } = &mut c.security else {
                panic!()
            };
            *fingerprint = fp.into();
            assert!(c.try_share_string().is_err(), "{fp:?}");
        }
        for fp in [
            "chrome",
            "firefox",
            "safari",
            "ios",
            "android",
            "edge",
            "random",
            "randomized",
            "360",
            "qq",
        ] {
            let ClientSecurity::Reality { fingerprint, .. } = &mut c.security else {
                panic!()
            };
            *fingerprint = fp.into();
            let link = c.try_share_string().unwrap();
            assert!(link.contains(&format!("fp={fp}")), "{link}");
            assert!(!link.contains("fp=go"), "{link}");
            let json = c.try_client_json().unwrap();
            assert_eq!(
                json["outbounds"][0]["streamSettings"]["realitySettings"]["fingerprint"],
                fp
            );
        }
    }

    #[test]
    fn xhttp_roundtrip_parse_and_render() {
        let v = json!({
            "tag": "in", "port": 443, "protocol": "vless",
            "streamSettings": {
                "network": "xhttp", "security": "reality", "realitySettings": {},
                "xhttpSettings": {
                    "path": "/x", "mode": "packet-up",
                    "xPaddingBytes": "100-1000",
                    "xPaddingObfsMode": true,
                    "xPaddingKey": "x_padding",
                    "xPaddingHeader": "X-Padding",
                    "xPaddingPlacement": "queryInHeader",
                    "xPaddingMethod": "repeat-x",
                    "scMaxEachPostBytes": "1000000-1500000",
                    "scMinPostsIntervalMs": "30-60",
                    "scMaxBufferedPosts": 30,
                    "scStreamUpServerSecs": "20-80",
                    "xmux": {
                        "maxConcurrency": "16-32",
                        "cMaxReuseTimes": "64-128",
                        "hMaxRequestTimes": "600-900",
                        "hMaxReusableSecs": "1800-3000",
                        "hKeepAlivePeriod": 30
                    }
                }
            }
        });
        let inbound = super::super::settings::parse_inbound(&v).unwrap();
        let Transport::XHttp { tuning, mode, .. } = &inbound.transport else {
            panic!()
        };
        assert_eq!(*mode, XHttpMode::PacketUp);
        assert_eq!(tuning.sc_max_buffered_posts, Some(30)); // read on server; rendered server-side
        let c = XrayClientConfig {
            name: "a".into(),
            inbound: "t".into(),
            inbound_protocol: InboundProtocol::Vless,
            transport: inbound.transport.clone(),
            security: ClientSecurity::None,
            address: "a".into(),
            port: 1,
            secret: "s".into(),
            flow: None,
            remark: "a".into(),
        };
        let rendered = c.try_client_json().unwrap();
        let x = &rendered["outbounds"][0]["streamSettings"]["xhttpSettings"];
        assert_eq!(x["xPaddingBytes"], json!("100-1000"));
        assert_eq!(x["xmux"]["hMaxReusableSecs"], json!("1800-3000"));
    }
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    use super::*;

    fn reality() -> ClientSecurity {
        ClientSecurity::Reality {
            server_name: "www.microsoft.com".into(),
            fingerprint: "chrome".into(),
            public_key: "PUBKEY".into(),
            short_id: Some("ab12".into()),
        }
    }

    fn config(
        protocol: InboundProtocol,
        transport: Transport,
        security: ClientSecurity,
        secret: &str,
    ) -> XrayClientConfig {
        XrayClientConfig {
            name: "alice".into(),
            inbound: "t".into(),
            inbound_protocol: protocol,
            transport,
            security,
            address: "vpn.example.com".into(),
            port: 443,
            secret: secret.into(),
            flow: None,
            remark: "alice phone".into(),
        }
    }

    #[test]
    fn vless_reality_link() {
        let mut c = config(
            InboundProtocol::Vless,
            Transport::Tcp,
            reality(),
            "11111111-2222-3333-4444-555555555555",
        );
        c.flow = Some("xtls-rprx-vision".into());
        assert_eq!(
            share_link(&c),
            "vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?encryption=none\
             &flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY\
             &sid=ab12&type=tcp&headerType=none#alice%20phone"
        );
    }

    #[test]
    fn trojan_ws_tls_link_and_ipv6_host() {
        let security = ClientSecurity::Tls {
            server_name: "vpn.example.com".into(),
            fingerprint: "chrome".into(),
            alpn: vec!["h2".into(), "http/1.1".into()],
        };
        let transport = Transport::WebSocket {
            path: "/ws".into(),
            host: Some("cdn.example.com".into()),
        };
        let mut c = config(InboundProtocol::Trojan, transport, security, "secret");
        c.address = "2001:db8::1".into();
        let link = share_link(&c);
        assert!(link.starts_with("trojan://secret@[2001:db8::1]:443?security=tls"));
        assert!(link.contains("alpn=h2%2Chttp%2F1.1"));
        assert!(link.contains("type=ws&path=%2Fws&host=cdn.example.com"));
    }

    #[test]
    fn vmess_link_is_base64_json() {
        let transport = Transport::Grpc {
            service_name: "tun".into(),
        };
        let link = share_link(&config(
            InboundProtocol::Vmess,
            transport,
            ClientSecurity::None,
            "11111111-2222-3333-4444-555555555555",
        ));
        let encoded = link.strip_prefix("vmess://").unwrap();
        let decoded: Value = serde_json::from_slice(&STANDARD.decode(encoded).unwrap()).unwrap();
        assert_eq!(decoded["id"], "11111111-2222-3333-4444-555555555555");
        assert_eq!(decoded["net"], "grpc");
        assert_eq!(decoded["path"], "tun");
        assert_eq!(decoded["tls"], "");
    }

    #[test]
    fn client_json_vless_reality() {
        let mut c = config(InboundProtocol::Vless, Transport::Tcp, reality(), "id");
        c.flow = Some("xtls-rprx-vision".into());
        let v = client_json(&c);
        let proxy = &v["outbounds"][0];
        assert_eq!(proxy["protocol"], "vless");
        assert_eq!(proxy["tag"], "proxy");
        assert_eq!(
            proxy["settings"],
            json!({
                "address": "vpn.example.com",
                "port": 443,
                "id": "id",
                "encryption": "none",
                "flow": "xtls-rprx-vision"
            })
        );
        assert!(proxy["settings"]["port"].is_number());
        assert!(proxy["settings"].get("vnext").is_none());
        assert_eq!(
            proxy["streamSettings"]["realitySettings"]["publicKey"],
            "PUBKEY"
        );
        assert_eq!(
            proxy["streamSettings"]["realitySettings"]["shortId"],
            "ab12"
        );
        assert_eq!(v["outbounds"][1]["protocol"], "freedom");
        assert_eq!(v["outbounds"][2]["protocol"], "blackhole");
    }

    #[test]
    fn client_json_vless_omits_empty_flow() {
        let v = client_json(&config(
            InboundProtocol::Vless,
            Transport::Tcp,
            ClientSecurity::None,
            "id",
        ));
        assert_eq!(
            v["outbounds"][0]["settings"],
            json!({
                "address": "vpn.example.com",
                "port": 443,
                "id": "id",
                "encryption": "none"
            })
        );
        assert!(v["outbounds"][0]["settings"].get("flow").is_none());
        assert!(v["outbounds"][0]["settings"].get("vnext").is_none());
        assert_eq!(v["outbounds"][0]["streamSettings"]["security"], "none");
    }

    #[test]
    fn client_json_vmess_is_flat_and_preserves_stream() {
        let transport = Transport::WebSocket {
            path: "/ws".into(),
            host: Some("cdn.example.com".into()),
        };
        let v = client_json(&config(
            InboundProtocol::Vmess,
            transport,
            ClientSecurity::Tls {
                server_name: "vpn.example.com".into(),
                fingerprint: "chrome".into(),
                alpn: vec!["h2".into()],
            },
            "id",
        ));
        let proxy = &v["outbounds"][0];
        assert_eq!(
            proxy["settings"],
            json!({
                "address": "vpn.example.com",
                "port": 443,
                "id": "id",
                "security": "auto"
            })
        );
        assert!(proxy["settings"].get("vnext").is_none());
        assert_eq!(proxy["streamSettings"]["network"], "ws");
        assert_eq!(proxy["streamSettings"]["wsSettings"]["path"], "/ws");
        assert_eq!(
            proxy["streamSettings"]["wsSettings"]["host"],
            "cdn.example.com"
        );
        assert_eq!(proxy["streamSettings"]["security"], "tls");
        assert_eq!(
            proxy["streamSettings"]["tlsSettings"]["serverName"],
            "vpn.example.com"
        );
        assert_eq!(
            proxy["streamSettings"]["tlsSettings"]["alpn"],
            json!(["h2"])
        );
    }

    #[test]
    fn client_json_trojan_uses_servers() {
        let v = client_json(&config(
            InboundProtocol::Trojan,
            Transport::Tcp,
            reality(),
            "pw",
        ));
        let settings = &v["outbounds"][0]["settings"];
        assert_eq!(settings["password"], "pw");
        assert!(settings.get("servers").is_none());
    }
}
