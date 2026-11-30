//! Helpers for building share links (`vless://...`, `ss://...` and so on).

use std::fmt::Write;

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
