//! Reading user-supplied xray client configs into [`XrayClientConfig`]s.
//!
//! Both flat `settings` and legacy `settings.vnext[].users[]` are accepted. Every legacy
//! endpoint/user becomes its own [`XrayClientConfig`], so multi-entry configs aren't silently
//! truncated to the first element.

use serde_json::{Map, Value};
use vpn_i18n::tr;

use super::client::{ClientSecurity, XrayClientConfig};
use super::settings::{parse_transport, InboundProtocol, OutboundEndpoints};
use crate::backend::json::{str_at, strings_at};
use crate::error::{config_err, BackendError};

// korsai-ignore[impl-away-from-type]: `import` adds client-config parsing operations to `XrayClientConfig` without making `client` depend on `import`
impl XrayClientConfig {
    /// Parse the proxy outbounds of a user-supplied xray client `config.json` into one config
    /// per endpoint. Accepts flat `settings` and legacy `settings.vnext[].users[]`, expanding
    /// multiple legacy entries into separate configs instead of dropping them.
    // korsai-ignore[unwired-code]: public client-config import API of `vpn_core` for external callers
    pub fn from_config(config: &Value) -> Result<Vec<Self>, BackendError> {
        parse_client_outbounds(config)
    }
}

/// Parse the proxy outbounds of a client config into one [`XrayClientConfig`] per endpoint.
/// Non-proxy outbounds (`freedom`, `blackhole`, `dns`, ...) are ignored. `streamSettings`
/// (TLS, REALITY, transport) is preserved in the resulting client configs.
pub(crate) fn parse_client_outbounds(
    config: &Value,
) -> Result<Vec<XrayClientConfig>, BackendError> {
    // korsai-ignore[untyped-json]: xray configs mix arbitrary protocol payloads; outbounds are surveyed before delegating to typed settings parsing
    let outbounds = config
        .get("outbounds")
        .and_then(Value::as_array)
        .ok_or_else(|| config_err(tr!("xray client config: outbounds must be an array")))?;
    let empty = Value::Object(Map::new());
    let mut clients = Vec::new();
    for outbound in outbounds {
        let tag = str_at(outbound, "/tag")
            .filter(|t| !t.is_empty())
            .unwrap_or("proxy");
        let Some(protocol) = str_at(outbound, "/protocol").and_then(InboundProtocol::parse) else {
            continue;
        };
        let settings = outbound.get("settings").unwrap_or(&empty);
        let endpoints = OutboundEndpoints::parse(settings)
            .map_err(|e| config_err(tr!("outbound {tag:?}: {}", e.to_string())))?
            .0;
        let stream = outbound.get("streamSettings").unwrap_or(&empty);
        let transport = parse_transport(tag, stream)?;
        let security = parse_client_security(tag, stream)?;
        for (i, endpoint) in endpoints.into_iter().enumerate() {
            let name = if i == 0 {
                tag.to_string()
            } else {
                format!("{tag}-{i}")
            };
            clients.push(XrayClientConfig {
                name: name.clone(),
                inbound: name.clone(),
                inbound_protocol: protocol,
                transport: transport.clone(),
                security: security.clone(),
                address: endpoint.address,
                port: endpoint.port,
                secret: endpoint.id,
                flow: endpoint.flow,
                remark: name,
            });
        }
    }
    Ok(clients)
}

fn parse_client_security(tag: &str, stream: &Value) -> Result<ClientSecurity, BackendError> {
    match str_at(stream, "/security").unwrap_or("none") {
        "none" | "" => Ok(ClientSecurity::None),
        "tls" => Ok(ClientSecurity::Tls {
            server_name: str_at(stream, "/tlsSettings/serverName")
                .unwrap_or_default()
                .to_string(),
            fingerprint: str_at(stream, "/tlsSettings/fingerprint")
                .unwrap_or_default()
                .to_string(),
            alpn: strings_at(stream, "/tlsSettings/alpn"),
        }),
        "reality" => Ok(ClientSecurity::Reality {
            server_name: str_at(stream, "/realitySettings/serverName")
                .unwrap_or_default()
                .to_string(),
            fingerprint: str_at(stream, "/realitySettings/fingerprint")
                .unwrap_or_default()
                .to_string(),
            public_key: str_at(stream, "/realitySettings/publicKey")
                .unwrap_or_default()
                .to_string(),
            short_id: str_at(stream, "/realitySettings/shortId").map(str::to_string),
        }),
        other => Err(config_err(tr!(
            "outbound {tag:?}: unsupported security {other:?}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::backend::xray::{Transport, XHttpMode};

    #[test]
    fn parses_flat_settings_and_preserves_stream_settings() {
        let config = json!({
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "address": "server.example.com",
                    "port": 443,
                    "id": "00000000-0000-4000-8000-000000000001",
                    "encryption": "none",
                    "flow": "xtls-rprx-vision"
                },
                "streamSettings": {
                    "network": "xhttp",
                    "security": "reality",
                    "xhttpSettings": { "path": "/x", "mode": "packet-up" },
                    "realitySettings": {
                        "serverName": "www.microsoft.com",
                        "fingerprint": "chrome",
                        "publicKey": "PUBKEY",
                        "shortId": "ab12",
                        "spiderX": ""
                    }
                },
                "mux": { "enabled": false }
            }, { "tag": "direct", "protocol": "freedom" }]
        });
        let clients = parse_client_outbounds(&config).unwrap();
        assert_eq!(clients.len(), 1);
        let c = &clients[0];
        assert_eq!(c.inbound_protocol, InboundProtocol::Vless);
        assert_eq!(c.address, "server.example.com");
        assert_eq!(c.port, 443);
        assert_eq!(c.secret, "00000000-0000-4000-8000-000000000001");
        assert_eq!(c.flow.as_deref(), Some("xtls-rprx-vision"));
        assert!(matches!(
            c.transport,
            Transport::XHttp {
                mode: XHttpMode::PacketUp,
                ..
            }
        ));
        assert_eq!(
            c.security,
            ClientSecurity::Reality {
                server_name: "www.microsoft.com".into(),
                fingerprint: "chrome".into(),
                public_key: "PUBKEY".into(),
                short_id: Some("ab12".into()),
            }
        );

        let rendered = c.client_json();
        assert_eq!(
            rendered["outbounds"][0]["settings"],
            config["outbounds"][0]["settings"]
        );
        assert_eq!(
            rendered["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"],
            "PUBKEY"
        );
        assert_eq!(
            rendered["outbounds"][0]["streamSettings"]["xhttpSettings"]["path"],
            "/x"
        );
    }

    #[test]
    fn parses_legacy_vnext_into_flat_client_model() {
        let config = json!({
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vmess",
                "settings": {
                    "vnext": [{
                        "address": "server.example.com",
                        "port": 8443,
                        "users": [{ "id": "u1", "security": "auto", "level": 0 }]
                    }]
                },
                "streamSettings": {
                    "network": "ws",
                    "wsSettings": { "path": "/ws", "host": "cdn.example.com" },
                    "security": "tls",
                    "tlsSettings": {
                        "serverName": "server.example.com",
                        "fingerprint": "chrome",
                        "alpn": ["h2"]
                    }
                }
            }]
        });
        let clients = parse_client_outbounds(&config).unwrap();
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].inbound_protocol, InboundProtocol::Vmess);
        assert_eq!(clients[0].address, "server.example.com");
        assert_eq!(clients[0].port, 8443);
        assert_eq!(clients[0].secret, "u1");
        assert_eq!(
            clients[0].security,
            ClientSecurity::Tls {
                server_name: "server.example.com".into(),
                fingerprint: "chrome".into(),
                alpn: vec!["h2".into()],
            }
        );
        let rendered = clients[0].client_json();
        assert_eq!(
            rendered["outbounds"][0]["settings"],
            json!({
                "address": "server.example.com",
                "port": 8443,
                "id": "u1",
                "security": "auto"
            })
        );
        assert!(rendered["outbounds"][0]["settings"].get("vnext").is_none());
        assert_eq!(
            rendered["outbounds"][0]["streamSettings"],
            config["outbounds"][0]["streamSettings"]
        );
    }

    #[test]
    fn expands_multiple_legacy_vnext_and_users_entries() {
        let config = json!({
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": "a.example.com",
                            "port": 443,
                            "users": [
                                { "id": "u1", "encryption": "none", "flow": "f1" },
                                { "id": "u2", "encryption": "none" }
                            ]
                        },
                        {
                            "address": "b.example.com",
                            "port": 8443,
                            "users": [{ "id": "u3", "encryption": "none" }]
                        }
                    ]
                },
                "streamSettings": { "network": "tcp", "security": "none" }
            }, { "tag": "block", "protocol": "blackhole" }]
        });
        let clients = parse_client_outbounds(&config).unwrap();
        assert_eq!(clients.len(), 3);
        assert_eq!(
            clients
                .iter()
                .map(|c| (
                    c.name.as_str(),
                    c.address.as_str(),
                    c.port,
                    c.secret.as_str(),
                    c.flow.as_deref()
                ))
                .collect::<Vec<_>>(),
            [
                ("proxy", "a.example.com", 443, "u1", Some("f1")),
                ("proxy-1", "a.example.com", 443, "u2", None),
                ("proxy-2", "b.example.com", 8443, "u3", None),
            ]
        );
        for c in &clients {
            assert!(c.client_json()["outbounds"][0]["settings"]
                .get("vnext")
                .is_none());
        }
    }

    #[test]
    fn malformed_legacy_vnext_is_an_explicit_error() {
        let config = json!({
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": { "vnext": [] }
            }]
        });
        let err = parse_client_outbounds(&config).unwrap_err();
        assert!(err.to_string().contains("vnext"), "{err}");
        assert!(parse_client_outbounds(&json!({})).is_err());
    }
}
