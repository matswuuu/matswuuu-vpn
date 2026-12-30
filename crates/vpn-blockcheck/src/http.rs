//! HTTPS GETs for the lists and RIPEstat: one request per connection, certificates checked
//! against the Mozilla roots (`webpki-roots`), redirects followed.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use vpn_i18n::tr;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_REDIRECTS: usize = 5;

/// A GET's status and body.
pub(crate) struct Response {
    pub(crate) status: u16,
    pub(crate) body: Vec<u8>,
}

/// The rustls config of the workspace's HTTPS clients, with `ring` whatever the process's
/// default provider is.
pub(crate) fn verified_tls() -> Result<Arc<rustls::ClientConfig>, String> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(config) = CONFIG.get() {
        return Ok(config.clone());
    }
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| tr!("TLS setup: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(CONFIG.get_or_init(|| Arc::new(config)).clone())
}

/// The body of `url`, which must answer 2xx within `timeout` with at most `limit` bytes.
pub(crate) async fn get(url: &str, limit: usize, timeout: Duration) -> Result<Vec<u8>, String> {
    let response = fetch(url, limit, timeout).await?;
    if !(200..300).contains(&response.status) {
        return Err(tr!("{url}: HTTP {status}", status = response.status));
    }
    Ok(response.body)
}

/// `url`'s answer, whatever its status, after redirects.
pub(crate) async fn fetch(url: &str, limit: usize, timeout: Duration) -> Result<Response, String> {
    tokio::time::timeout(timeout, follow(url, limit))
        .await
        .map_err(|_| tr!("{url}: no answer in time"))?
}

async fn follow(url: &str, limit: usize) -> Result<Response, String> {
    let mut url = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let (status, location, body) = exchange(&url, limit).await?;
        match location {
            Some(location) if (300..400).contains(&status) => url = location,
            _ => return Ok(Response { status, body }),
        }
    }
    Err(tr!("{url}: too many redirects"))
}

/// `https://host[:port]/path` split up.
fn split_url(url: &str) -> Option<(&str, u16, &str)> {
    let rest = url.strip_prefix("https://")?;
    let (authority, path) = rest
        .find('/')
        .map_or((rest, "/"), |at| (&rest[..at], &rest[at..]));
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') || host.ends_with(']') => {
            (host, port.parse().ok()?)
        }
        _ => (authority, 443),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    (!host.is_empty()).then_some((host, port, path))
}

async fn exchange(url: &str, limit: usize) -> Result<(u16, Option<String>, Vec<u8>), String> {
    let (host, port, path) = split_url(url).ok_or_else(|| tr!("{url}: not an https:// URL"))?;
    let err = |e: &dyn std::fmt::Display| tr!("{url}: {e}");
    let tcp = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect((host, port)),
    )
    .await
    .map_err(|_| tr!("{url}: connection timed out"))?
    .map_err(|e| err(&e))?;
    let name = ServerName::try_from(host.to_string()).map_err(|e| err(&e))?;
    let tls = tokio_rustls::TlsConnector::from(verified_tls()?)
        .connect(name, tcp)
        .await
        .map_err(|e| err(&e))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(|e| err(&e))?;
    let conn = tokio::spawn(conn);
    let host_header = if port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let request = Request::get(path)
        .header(hyper::header::HOST, host_header)
        .header(hyper::header::USER_AGENT, "matswuuu-vpn")
        .header(hyper::header::ACCEPT_ENCODING, "identity")
        .body(Empty::<Bytes>::new())
        .map_err(|e| err(&e))?;
    let response = sender.send_request(request).await.map_err(|e| err(&e))?;
    let status = response.status().as_u16();
    let location = response
        .headers()
        .get(hyper::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(|location| absolute(url, location));
    let body = Limited::new(response.into_body(), limit)
        .collect()
        .await
        .map_err(|e| err(&e))?
        .to_bytes()
        .to_vec();
    conn.abort();
    Ok((status, location, body))
}

/// `location` (from a redirect of `url`) as an absolute URL.
fn absolute(url: &str, location: &str) -> String {
    if location.contains("://") {
        return location.to_string();
    }
    let host = url
        .strip_prefix("https://")
        .and_then(|rest| rest.split('/').next())
        .unwrap_or_default();
    format!("https://{host}/{}", location.trim_start_matches('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_split_into_host_port_and_path() {
        assert_eq!(
            split_url("https://example.com/a/b?c=1"),
            Some(("example.com", 443, "/a/b?c=1"))
        );
        assert_eq!(
            split_url("https://example.com:8443"),
            Some(("example.com", 8443, "/"))
        );
        assert_eq!(
            split_url("https://[2001:db8::1]:8443/x"),
            Some(("2001:db8::1", 8443, "/x"))
        );
        assert_eq!(split_url("http://example.com/"), None);
    }

    #[test]
    fn redirects_resolve_against_the_origin() {
        assert_eq!(
            absolute("https://example.com/a/b", "/c"),
            "https://example.com/c"
        );
        assert_eq!(
            absolute("https://example.com/a", "https://other.example/d"),
            "https://other.example/d"
        );
    }
}
