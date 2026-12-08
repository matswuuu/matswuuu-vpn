//! Helpers for building share links (`vless://...`, `ss://...` and so on).

use std::fmt::Write;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::json;

/// Percent-encode everything but RFC 3986 unreserved characters.
pub(crate) fn pct(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

/// `address` as the host part of a URL: IPv6 addresses get brackets.
pub(crate) fn url_host(address: &str) -> String {
    if address.contains(':') && !address.starts_with('[') {
        format!("[{address}]")
    } else {
        address.to_string()
    }
}

/// `k=v&k=v` with percent-encoded values.
pub(crate) fn query(pairs: &[(&str, String)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{k}={}", pct(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Query parameters of a share link, in order.
pub(crate) type Query = Vec<(&'static str, String)>;

/// A client's TLS settings as share links describe them, whatever backend made the client.
pub(crate) enum LinkSecurity<'a> {
    None,
    Tls {
        server_name: &'a str,
        fingerprint: Option<&'a str>,
        alpn: &'a [String],
    },
    Reality {
        server_name: &'a str,
        fingerprint: &'a str,
        public_key: &'a str,
        short_id: Option<&'a str>,
    },
}

/// A client's transport as share links describe it.
pub(crate) struct LinkTransport<'a> {
    /// `type` / `net` of the link, e.g. `ws`.
    pub network: &'a str,
    pub params: TransportParams<'a>,
}

pub(crate) enum TransportParams<'a> {
    Tcp,
    /// ws, httpupgrade and xhttp; `mode` only for xhttp.
    Http {
        path: &'a str,
        host: Option<&'a str>,
        mode: Option<&'a str>,
        /// XHTTP `extra`: base64url(JSON) of per-connection tuning; `None` for ws/httpupgrade.
        extra: Option<String>,
    },
    Grpc {
        service_name: &'a str,
    },
}

/// Append the security and then the transport parameters of a vless:// or trojan:// link.
pub(crate) fn push_stream_params(
    q: &mut Query,
    security: &LinkSecurity<'_>,
    transport: &LinkTransport<'_>,
) {
    match *security {
        LinkSecurity::None => q.push(("security", "none".into())),
        LinkSecurity::Tls {
            server_name,
            fingerprint,
            alpn,
        } => {
            q.push(("security", "tls".into()));
            q.push(("sni", server_name.into()));
            if let Some(fp) = fingerprint {
                q.push(("fp", fp.into()));
            }
            if !alpn.is_empty() {
                q.push(("alpn", alpn.join(",")));
            }
        }
        LinkSecurity::Reality {
            server_name,
            fingerprint,
            public_key,
            short_id,
        } => {
            q.push(("security", "reality".into()));
            q.push(("sni", server_name.into()));
            q.push(("fp", fingerprint.into()));
            q.push(("pbk", public_key.into()));
            if let Some(sid) = short_id.filter(|s| !s.is_empty()) {
                q.push(("sid", sid.into()));
            }
        }
    }
    q.push(("type", transport.network.into()));
    match &transport.params {
        TransportParams::Tcp => q.push(("headerType", "none".into())),
        TransportParams::Http {
            path,
            host,
            mode,
            extra,
        } => {
            q.push(("path", (*path).into()));
            if let Some(host) = host {
                q.push(("host", (*host).into()));
            }
            if let Some(mode) = mode {
                q.push(("mode", (*mode).into()));
            }
            if let Some(extra) = extra {
                q.push(("extra", extra.clone()));
            }
        }
        TransportParams::Grpc { service_name } => {
            q.push(("serviceName", (*service_name).into()));
            q.push(("mode", "gun".into()));
        }
    }
}

/// A `vmess://` link: base64 of the v2rayN JSON. Only TLS (not REALITY) is described.
pub(crate) fn vmess_link(
    remark: &str,
    address: &str,
    port: u16,
    id: &str,
    security: &LinkSecurity<'_>,
    transport: &LinkTransport<'_>,
) -> String {
    let (host, path) = match transport.params {
        TransportParams::Tcp => ("", ""),
        TransportParams::Http { path, host, .. } => (host.unwrap_or_default(), path),
        TransportParams::Grpc { service_name } => ("", service_name),
    };
    let (tls, sni, alpn, fp) = match *security {
        LinkSecurity::Tls {
            server_name,
            fingerprint,
            alpn,
        } => (
            "tls",
            server_name,
            alpn.join(","),
            fingerprint.unwrap_or_default(),
        ),
        _ => ("", "", String::new(), ""),
    };
    let obj = json!({
        "v": "2",
        "ps": remark,
        "add": address,
        "port": port.to_string(),
        "id": id,
        "aid": "0",
        "scy": "auto",
        "net": transport.network,
        "type": "none",
        "host": host,
        "path": path,
        "tls": tls,
        "sni": sni,
        "alpn": alpn,
        "fp": fp,
    });
    format!("vmess://{}", STANDARD.encode(obj.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes() {
        assert_eq!(pct("a b/c~"), "a%20b%2Fc~");
        assert_eq!(url_host("2001:db8::1"), "[2001:db8::1]");
        assert_eq!(url_host("[::1]"), "[::1]");
        assert_eq!(url_host("vpn.example.com"), "vpn.example.com");
        assert_eq!(
            query(&[("a", "1".into()), ("b", "x y".into())]),
            "a=1&b=x%20y"
        );
    }
}
