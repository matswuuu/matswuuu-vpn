use serde_json::{json, Map, Value};

use super::client::{ClientSecurity, Credentials, SingBoxClientConfig};
use super::settings::Transport;
use crate::backend::uri::{
    self, pct, push_stream_params, query, url_host, LinkSecurity, LinkTransport, Query,
    TransportParams,
};
use crate::backend::xray::XHttpMode;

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
                fingerprint: fingerprint.as_deref(),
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
                }
            }
            Self::XHttp { path, host, mode } => TransportParams::Http {
                path,
                host: host.as_deref(),
                mode: Some(mode.as_str()),
            },
            Self::Grpc { service_name } => TransportParams::Grpc { service_name },
        };
        LinkTransport {
            network: self.network(),
            params,
        }
    }
}

pub(crate) fn share_link(p: &SingBoxClientConfig) -> String {
    let host = format!("{}:{}", url_host(&p.address), p.port);
    let remark = pct(&p.remark);
    match &p.credentials {
        Credentials::Vless { uuid, flow } => {
            let mut q = vec![("encryption", "none".to_string())];
            if let Some(flow) = flow {
                q.push(("flow", flow.clone()));
            }
            push_stream_params(&mut q, &p.security.link(), &p.transport.link());
            format!("vless://{}@{host}?{}#{remark}", pct(uuid), query(&q))
        }
        Credentials::Trojan { password } => {
            let mut q = Query::new();
            push_stream_params(&mut q, &p.security.link(), &p.transport.link());
            format!("trojan://{}@{host}?{}#{remark}", pct(password), query(&q))
        }
        Credentials::Vmess { uuid } => uri::vmess_link(
            &p.remark,
            &p.address,
            p.port,
            uuid,
            &p.security.link(),
            &p.transport.link(),
        ),
        // SIP022: 2022 methods use a percent-encoded `method:password`, not base64.
        Credentials::Shadowsocks { method, password } => {
            format!("ss://{}:{}@{host}#{remark}", pct(method), pct(password))
        }
        Credentials::Hysteria2 {
            password,
            obfs_password,
        } => {
            let mut q = quic_query(p);
            if let Some(obfs) = obfs_password {
                q.push(("obfs", "salamander".into()));
                q.push(("obfs-password", obfs.clone()));
            }
            format!(
                "hysteria2://{}@{host}/?{}#{remark}",
                pct(password),
                query(&q)
            )
        }
        Credentials::Tuic {
            uuid,
            password,
            congestion_control,
        } => {
            let mut q = quic_query(p);
            if let Some(cc) = congestion_control {
                q.push(("congestion_control", cc.clone()));
            }
            format!(
                "tuic://{}:{}@{host}?{}#{remark}",
                pct(uuid),
                pct(password),
                query(&q)
            )
        }
        // NaiveProxy's own `naive+https://user:pass@host:port` (NekoBox, Karing, v2rayN), with
        // `sni` when the certificate's name isn't the address the link points at.
        Credentials::Naive {
            username,
            password,
            quic,
            ..
        } => {
            let scheme = if *quic { "naive+quic" } else { "naive+https" };
            let mut q = Query::new();
            if let ClientSecurity::Tls { server_name, .. } = &p.security {
                if !server_name.is_empty() && *server_name != p.address {
                    q.push(("sni", server_name.clone()));
                }
            }
            let q = if q.is_empty() {
                String::new()
            } else {
                format!("?{}", query(&q))
            };
            format!(
                "{scheme}://{}:{}@{host}{q}#{remark}",
                pct(username),
                pct(password)
            )
        }
    }
}

/// `sni` and `alpn` of hysteria2:// and tuic:// links.
fn quic_query(p: &SingBoxClientConfig) -> Query {
    let mut q = Query::new();
    if let ClientSecurity::Tls {
        server_name, alpn, ..
    } = &p.security
    {
        if !server_name.is_empty() {
            q.push(("sni", server_name.clone()));
        }
        if !alpn.is_empty() {
            q.push(("alpn", alpn.join(",")));
        }
    }
    q
}

fn tls_json(security: &ClientSecurity) -> Option<Value> {
    match security {
        ClientSecurity::None => None,
        ClientSecurity::Tls {
            server_name,
            fingerprint,
            alpn,
        } => {
            let mut tls = json!({ "enabled": true });
            if !server_name.is_empty() {
                tls["server_name"] = json!(server_name);
            }
            if !alpn.is_empty() {
                tls["alpn"] = json!(alpn);
            }
            if let Some(fp) = fingerprint {
                tls["utls"] = json!({ "enabled": true, "fingerprint": fp });
            }
            Some(tls)
        }
        ClientSecurity::Reality {
            server_name,
            fingerprint,
            public_key,
            short_id,
        } => Some(json!({
            "enabled": true,
            "server_name": server_name,
            "utls": { "enabled": true, "fingerprint": fingerprint },
            "reality": {
                "enabled": true,
                "public_key": public_key,
                "short_id": short_id.clone().unwrap_or_default(),
            },
        })),
    }
}

/// What an XHTTP client sends as `mode`. sing-box-extended's client treats `auto` as
/// packet-up; xray's picks stream-one over REALITY, so do the same here. Every mode works
/// against an xray or sing-box-extended server in `auto`.
fn xhttp_client_mode(mode: XHttpMode, security: &ClientSecurity) -> XHttpMode {
    match (mode, security) {
        (XHttpMode::Auto, ClientSecurity::Reality { .. }) => XHttpMode::StreamOne,
        (mode, _) => mode,
    }
}

fn transport_json(transport: &Transport, security: &ClientSecurity) -> Option<Value> {
    match transport {
        Transport::Tcp => None,
        Transport::WebSocket { path, host } => {
            let mut t = json!({ "type": "ws", "path": path });
            if let Some(host) = host {
                t["headers"] = json!({ "Host": host });
            }
            Some(t)
        }
        Transport::HttpUpgrade { path, host } => {
            let mut t = json!({ "type": "httpupgrade", "path": path });
            if let Some(host) = host {
                t["host"] = json!(host);
            }
            Some(t)
        }
        Transport::Grpc { service_name } => {
            Some(json!({ "type": "grpc", "service_name": service_name }))
        }
        Transport::XHttp { path, host, mode } => {
            // sing-box-extended refuses an XHTTP transport without padding; this is xray's
            // default range, which an xray server also checks requests against.
            let mut t = json!({
                "type": "xhttp",
                "path": path,
                "mode": xhttp_client_mode(*mode, security).as_str(),
                "x_padding_bytes": "100-1000",
            });
            if let Some(host) = host {
                t["host"] = json!(host);
            }
            Some(t)
        }
    }
}

/// The `proxy` outbound of the client config.
pub(super) fn outbound(p: &SingBoxClientConfig) -> Value {
    let mut out = Map::new();
    out.insert("type".into(), json!(p.credentials.kind()));
    out.insert("tag".into(), json!("proxy"));
    out.insert("server".into(), json!(p.address));
    out.insert("server_port".into(), json!(p.port));
    match &p.credentials {
        Credentials::Vless { uuid, flow } => {
            out.insert("uuid".into(), json!(uuid));
            if let Some(flow) = flow {
                out.insert("flow".into(), json!(flow));
            }
        }
        Credentials::Vmess { uuid } => {
            out.insert("uuid".into(), json!(uuid));
            out.insert("security".into(), json!("auto"));
            out.insert("alter_id".into(), json!(0));
        }
        Credentials::Trojan { password } => {
            out.insert("password".into(), json!(password));
        }
        Credentials::Shadowsocks { method, password } => {
            out.insert("method".into(), json!(method));
            out.insert("password".into(), json!(password));
        }
        Credentials::Hysteria2 {
            password,
            obfs_password,
        } => {
            out.insert("password".into(), json!(password));
            if let Some(obfs) = obfs_password {
                out.insert(
                    "obfs".into(),
                    json!({ "type": "salamander", "password": obfs }),
                );
            }
        }
        Credentials::Tuic {
            uuid,
            password,
            congestion_control,
        } => {
            out.insert("uuid".into(), json!(uuid));
            out.insert("password".into(), json!(password));
            if let Some(cc) = congestion_control {
                out.insert("congestion_control".into(), json!(cc));
            }
        }
        Credentials::Naive {
            username,
            password,
            quic,
            congestion_control,
        } => {
            out.insert("username".into(), json!(username));
            out.insert("password".into(), json!(password));
            if *quic {
                out.insert("quic".into(), json!(true));
                if let Some(cc) = congestion_control {
                    out.insert("quic_congestion_control".into(), json!(cc));
                }
            }
            // Naive itself only carries TCP; a sing-box server takes UDP over TCP from any
            // inbound, so DNS and QUIC still get through.
            out.insert("udp_over_tcp".into(), json!({ "enabled": true }));
        }
    }
    if let Some(mut tls) = tls_json(&p.security) {
        if p.credentials.needs_naive_outbound() {
            // Chromium's TLS: sing-box refuses `alpn` and `utls` on a naive outbound.
            if let Some(tls) = tls.as_object_mut() {
                tls.remove("alpn");
                tls.remove("utls");
            }
        }
        out.insert("tls".into(), tls);
    }
    if let Some(transport) = transport_json(&p.transport, &p.security) {
        out.insert("transport".into(), transport);
    }
    Value::Object(out)
}

/// A complete client `config.json`: a local mixed (SOCKS + HTTP) proxy on 127.0.0.1:2080
/// routed to the server, with private addresses going direct.
pub(crate) fn client_json(p: &SingBoxClientConfig) -> Value {
    json!({
        "log": { "level": "warn" },
        "inbounds": [
            { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080 }
        ],
        "outbounds": [outbound(p), { "type": "direct", "tag": "direct" }],
        "route": {
            "rules": [
                { "action": "sniff" },
                { "ip_is_private": true, "outbound": "direct" }
            ],
            "final": "proxy"
        }
    })
}

#[cfg(test)]
mod tests {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    use super::*;

    fn config(
        credentials: Credentials,
        transport: Transport,
        security: ClientSecurity,
    ) -> SingBoxClientConfig {
        SingBoxClientConfig {
            name: "alice".into(),
            inbound: "t".into(),
            credentials,
            transport,
            security,
            address: "vpn.example.com".into(),
            port: 443,
            remark: "alice phone".into(),
        }
    }

    fn reality() -> ClientSecurity {
        ClientSecurity::Reality {
            server_name: "www.microsoft.com".into(),
            fingerprint: "chrome".into(),
            public_key: "PUBKEY".into(),
            short_id: Some("ab12".into()),
        }
    }

    fn quic_tls() -> ClientSecurity {
        ClientSecurity::Tls {
            server_name: "vpn.example.com".into(),
            fingerprint: None,
            alpn: vec!["h3".into()],
        }
    }

    #[test]
    fn vless_reality_vision_link() {
        let c = config(
            Credentials::Vless {
                uuid: "11111111-2222-3333-4444-555555555555".into(),
                flow: Some("xtls-rprx-vision".into()),
            },
            Transport::Tcp,
            reality(),
        );
        assert_eq!(
            share_link(&c),
            "vless://11111111-2222-3333-4444-555555555555@vpn.example.com:443?encryption=none\
             &flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY\
             &sid=ab12&type=tcp&headerType=none#alice%20phone"
        );
        let out = &client_json(&c)["outbounds"][0];
        assert_eq!(out["type"], "vless");
        assert_eq!(out["flow"], "xtls-rprx-vision");
        assert_eq!(out["tls"]["reality"]["public_key"], "PUBKEY");
        assert_eq!(out["tls"]["utls"]["fingerprint"], "chrome");
        assert!(out.get("transport").is_none());
    }

    #[test]
    fn trojan_ws_link_and_ipv6_host() {
        let mut c = config(
            Credentials::Trojan {
                password: "secret".into(),
            },
            Transport::WebSocket {
                path: "/ws".into(),
                host: Some("cdn.example.com".into()),
            },
            ClientSecurity::None,
        );
        c.address = "2001:db8::1".into();
        let link = share_link(&c);
        assert!(link.starts_with("trojan://secret@[2001:db8::1]:443?security=none"));
        assert!(link.contains("type=ws&path=%2Fws&host=cdn.example.com"));
        assert_eq!(
            client_json(&c)["outbounds"][0]["transport"],
            json!({ "type": "ws", "path": "/ws", "headers": { "Host": "cdn.example.com" } })
        );
    }

    #[test]
    fn vless_reality_xhttp() {
        let c = config(
            Credentials::Vless {
                uuid: "u".into(),
                flow: None,
            },
            Transport::XHttp {
                path: "/x".into(),
                host: None,
                mode: XHttpMode::Auto,
            },
            reality(),
        );
        assert!(share_link(&c).contains("type=xhttp&path=%2Fx&mode=auto"));
        assert_eq!(
            client_json(&c)["outbounds"][0]["transport"],
            json!({
                "type": "xhttp",
                "path": "/x",
                "mode": "stream-one",
                "x_padding_bytes": "100-1000"
            })
        );
        let mut plain = c;
        plain.security = ClientSecurity::None;
        assert_eq!(
            client_json(&plain)["outbounds"][0]["transport"]["mode"],
            "auto"
        );
    }

    #[test]
    fn vmess_link_is_base64_json() {
        let c = config(
            Credentials::Vmess { uuid: "id".into() },
            Transport::Grpc {
                service_name: "tun".into(),
            },
            ClientSecurity::None,
        );
        let encoded = share_link(&c).strip_prefix("vmess://").unwrap().to_string();
        let decoded: Value = serde_json::from_slice(&STANDARD.decode(encoded).unwrap()).unwrap();
        assert_eq!(decoded["id"], "id");
        assert_eq!(decoded["net"], "grpc");
        assert_eq!(decoded["path"], "tun");
    }

    #[test]
    fn shadowsocks_link() {
        let c = config(
            Credentials::Shadowsocks {
                method: "2022-blake3-aes-128-gcm".into(),
                password: "c2Vy+w==:dXNl/w==".into(),
            },
            Transport::Tcp,
            ClientSecurity::None,
        );
        assert_eq!(
            share_link(&c),
            "ss://2022-blake3-aes-128-gcm:c2Vy%2Bw%3D%3D%3AdXNl%2Fw%3D%3D@vpn.example.com:443#alice%20phone"
        );
        let out = &client_json(&c)["outbounds"][0];
        assert_eq!(out["method"], "2022-blake3-aes-128-gcm");
        assert!(out.get("tls").is_none());
    }

    #[test]
    fn quic_links() {
        let hy = config(
            Credentials::Hysteria2 {
                password: "pw".into(),
                obfs_password: Some("ob".into()),
            },
            Transport::Tcp,
            quic_tls(),
        );
        assert_eq!(
            share_link(&hy),
            "hysteria2://pw@vpn.example.com:443/?sni=vpn.example.com&alpn=h3&obfs=salamander\
             &obfs-password=ob#alice%20phone"
        );
        let out = &client_json(&hy)["outbounds"][0];
        assert_eq!(out["obfs"]["password"], "ob");
        assert!(out["tls"].get("utls").is_none());

        let tuic = config(
            Credentials::Tuic {
                uuid: "u".into(),
                password: "p".into(),
                congestion_control: Some("bbr".into()),
            },
            Transport::Tcp,
            quic_tls(),
        );
        assert_eq!(
            share_link(&tuic),
            "tuic://u:p@vpn.example.com:443?sni=vpn.example.com&alpn=h3&congestion_control=bbr\
             #alice%20phone"
        );
    }

    fn naive(quic: bool) -> SingBoxClientConfig {
        config(
            Credentials::Naive {
                username: "alice".into(),
                password: "p@ss".into(),
                quic,
                congestion_control: quic.then(|| "bbr".into()),
            },
            Transport::Tcp,
            ClientSecurity::Tls {
                server_name: "vpn.example.com".into(),
                fingerprint: None,
                alpn: vec!["h2".into()],
            },
        )
    }

    #[test]
    fn naive_links() {
        let h2 = naive(false);
        assert_eq!(
            share_link(&h2),
            "naive+https://alice:p%40ss@vpn.example.com:443#alice%20phone"
        );
        let mut by_ip = naive(true);
        by_ip.address = "203.0.113.10".into();
        assert_eq!(
            share_link(&by_ip),
            "naive+quic://alice:p%40ss@203.0.113.10:443?sni=vpn.example.com#alice%20phone"
        );
    }

    /// Only what sing-box's naive outbound takes: no `alpn`/`utls`, and `quic` only for HTTP/3.
    #[test]
    fn naive_outbound() {
        assert_eq!(
            client_json(&naive(false))["outbounds"][0],
            json!({
                "type": "naive",
                "tag": "proxy",
                "server": "vpn.example.com",
                "server_port": 443,
                "username": "alice",
                "password": "p@ss",
                "udp_over_tcp": { "enabled": true },
                "tls": { "enabled": true, "server_name": "vpn.example.com" }
            })
        );
        let out = &client_json(&naive(true))["outbounds"][0];
        assert_eq!(out["quic"], true);
        assert_eq!(out["quic_congestion_control"], "bbr");
    }
}
