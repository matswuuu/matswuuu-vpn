use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Map, Value};

use super::client::{ClientSecurity, Credentials, SingBoxClientConfig};
use super::settings::Transport;
use crate::backend::uri::{pct, query, url_host};

pub(crate) fn share_link(p: &SingBoxClientConfig) -> String {
    let host = format!("{}:{}", url_host(&p.address), p.port);
    let remark = pct(&p.remark);
    match &p.credentials {
        Credentials::Vless { uuid, flow } => {
            let mut q = vec![("encryption", "none".to_string())];
            if let Some(flow) = flow {
                q.push(("flow", flow.clone()));
            }
            v2ray_query(p, &mut q);
            format!("vless://{}@{host}?{}#{remark}", pct(uuid), query(&q))
        }
        Credentials::Trojan { password } => {
            let mut q = Vec::new();
            v2ray_query(p, &mut q);
            format!("trojan://{}@{host}?{}#{remark}", pct(password), query(&q))
        }
        Credentials::Vmess { uuid } => vmess_link(p, uuid),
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
    }
}

/// Security and transport parameters of vless:// and trojan:// links.
fn v2ray_query(p: &SingBoxClientConfig, q: &mut Vec<(&'static str, String)>) {
    match &p.security {
        ClientSecurity::None => q.push(("security", "none".into())),
        ClientSecurity::Tls {
            server_name,
            fingerprint,
            alpn,
        } => {
            q.push(("security", "tls".into()));
            q.push(("sni", server_name.clone()));
            if let Some(fp) = fingerprint {
                q.push(("fp", fp.clone()));
            }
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
    }
}

/// `sni` and `alpn` of hysteria2:// and tuic:// links.
fn quic_query(p: &SingBoxClientConfig) -> Vec<(&'static str, String)> {
    let mut q = Vec::new();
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

fn vmess_link(p: &SingBoxClientConfig, uuid: &str) -> String {
    let (host, path) = match &p.transport {
        Transport::Tcp => (None, String::new()),
        Transport::WebSocket { path, host } | Transport::HttpUpgrade { path, host } => {
            (host.clone(), path.clone())
        }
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
            fingerprint.clone().unwrap_or_default(),
        ),
        _ => ("", String::new(), String::new(), String::new()),
    };
    let obj = json!({
        "v": "2",
        "ps": p.remark,
        "add": p.address,
        "port": p.port.to_string(),
        "id": uuid,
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

fn transport_json(transport: &Transport) -> Option<Value> {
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
    }
}

/// The `proxy` outbound of the client config.
fn outbound(p: &SingBoxClientConfig) -> Value {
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
    }
    if let Some(tls) = tls_json(&p.security) {
        out.insert("tls".into(), tls);
    }
    if let Some(transport) = transport_json(&p.transport) {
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
}
