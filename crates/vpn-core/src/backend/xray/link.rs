use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

use super::client::{ClientSecurity, XrayClientConfig};
use super::settings::{transport_stream, InboundProtocol, Transport};
use crate::backend::uri::{pct, query, url_host};

pub(crate) fn share_link(p: &XrayClientConfig) -> String {
    match p.inbound_protocol {
        InboundProtocol::Vmess => vmess_link(p),
        InboundProtocol::Vless | InboundProtocol::Trojan => url_link(p),
    }
}

fn url_link(p: &XrayClientConfig) -> String {
    let mut q: Vec<(&str, String)> = Vec::new();
    if p.inbound_protocol == InboundProtocol::Vless {
        q.push(("encryption", "none".into()));
    }
    if let Some(flow) = &p.flow {
        q.push(("flow", flow.clone()));
    }
    match &p.security {
        ClientSecurity::None => q.push(("security", "none".into())),
        ClientSecurity::Tls {
            server_name,
            fingerprint,
            alpn,
        } => {
            q.push(("security", "tls".into()));
            q.push(("sni", server_name.clone()));
            q.push(("fp", fingerprint.clone()));
            if !alpn.is_empty() {
                q.push(("alpn", alpn.join(",")));
            }
        }
        ClientSecurity::Reality {
            server_name,
            fingerprint,
            public_key,
            short_id,
        } => {
            q.push(("security", "reality".into()));
            q.push(("sni", server_name.clone()));
            q.push(("fp", fingerprint.clone()));
            q.push(("pbk", public_key.clone()));
            if let Some(sid) = short_id.as_ref().filter(|s| !s.is_empty()) {
                q.push(("sid", sid.clone()));
            }
        }
    }
    q.push(("type", p.transport.network().into()));
    match &p.transport {
        Transport::Tcp => q.push(("headerType", "none".into())),
        Transport::WebSocket { path, host } | Transport::HttpUpgrade { path, host } => {
            q.push(("path", path.clone()));
            if let Some(host) = host {
                q.push(("host", host.clone()));
            }
        }
        Transport::Grpc { service_name } => {
            q.push(("serviceName", service_name.clone()));
            q.push(("mode", "gun".into()));
        }
        Transport::XHttp { path, host, mode } => {
            q.push(("path", path.clone()));
            if let Some(host) = host {
                q.push(("host", host.clone()));
            }
            q.push(("mode", mode.as_str().into()));
        }
    }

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

fn vmess_link(p: &XrayClientConfig) -> String {
    let (host, path) = match &p.transport {
        Transport::Tcp => (None, String::new()),
        Transport::WebSocket { path, host }
        | Transport::HttpUpgrade { path, host }
        | Transport::XHttp { path, host, .. } => (host.clone(), path.clone()),
        Transport::Grpc { service_name } => (None, service_name.clone()),
    };
    let (tls, sni, alpn, fp) = match &p.security {
        ClientSecurity::Tls {
            server_name,
            fingerprint,
            alpn,
        } => (
            "tls",
            server_name.clone(),
            alpn.join(","),
            fingerprint.clone(),
        ),
        _ => ("", String::new(), String::new(), String::new()),
    };
    let obj = json!({
        "v": "2",
        "ps": p.remark,
        "add": p.address,
        "port": p.port.to_string(),
        "id": p.secret,
        "aid": "0",
        "scy": "auto",
        "net": p.transport.network(),
        "type": "none",
        "host": host.unwrap_or_default(),
        "path": path,
        "tls": tls,
        "sni": sni,
        "alpn": alpn,
        "fp": fp,
    });
    format!("vmess://{}", STANDARD.encode(obj.to_string()))
}

/// A complete client `config.json`: local SOCKS (10808) and HTTP (10809) proxies routed to the server.
pub(crate) fn client_json(p: &XrayClientConfig) -> Value {
    let settings = match p.inbound_protocol {
        InboundProtocol::Vless => {
            let mut user = json!({ "id": p.secret, "encryption": "none" });
            if let Some(flow) = &p.flow {
                user["flow"] = json!(flow);
            }
            json!({ "vnext": [{ "address": p.address, "port": p.port, "users": [user] }] })
        }
        InboundProtocol::Vmess => json!({
            "vnext": [{
                "address": p.address,
                "port": p.port,
                "users": [{ "id": p.secret, "security": "auto" }],
            }]
        }),
        InboundProtocol::Trojan => json!({
            "servers": [{ "address": p.address, "port": p.port, "password": p.secret }]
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
mod tests {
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
        assert_eq!(
            proxy["settings"]["vnext"][0]["users"][0]["flow"],
            "xtls-rprx-vision"
        );
        assert_eq!(
            proxy["streamSettings"]["realitySettings"]["publicKey"],
            "PUBKEY"
        );
        assert_eq!(
            proxy["streamSettings"]["realitySettings"]["shortId"],
            "ab12"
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
        assert_eq!(
            v["outbounds"][0]["settings"]["servers"][0]["password"],
            "pw"
        );
    }
}
