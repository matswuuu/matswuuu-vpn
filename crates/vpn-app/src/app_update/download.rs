//! Downloading from GitHub over HTTPS: the API's answers, and release files streamed to disk
//! with their SHA-256 checked. Follows redirects (release files are served from another host).

use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use http_body_util::{BodyExt, Empty};
use hyper::body::{Bytes, Incoming};
use hyper::{header, Request, Response};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::RootCertStore;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use vpn_i18n::tr;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// The longest wait for the next piece of an answer: a slow download is fine, a stuck one isn't.
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_REDIRECTS: usize = 5;
/// API answers and checksum files are small; anything bigger is not what was asked for.
const MAX_SMALL: usize = 4 << 20;

fn tls_config() -> Result<Arc<rustls::ClientConfig>, String> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    if let Some(c) = CONFIG.get() {
        return Ok(c.clone());
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| tr!("TLS setup: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(CONFIG.get_or_init(|| Arc::new(config)).clone())
}

/// `https://host/path` as its host and path.
fn split_url(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| tr!("{url} is not an HTTPS address"))?;
    let (host, path) = rest.find('/').map_or((rest, "/"), |i| rest.split_at(i));
    if host.is_empty() || host.contains(['@', ':']) {
        return Err(tr!("{url} is not an HTTPS address"));
    }
    Ok((host.to_ascii_lowercase(), path.to_string()))
}

/// GET `url` and follow redirects to the answer; an error for anything but success.
async fn open(url: &str, headers: &[(&str, &str)]) -> Result<Response<Incoming>, String> {
    let mut url = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        let (host, path) = split_url(&url)?;
        let err = |e: &dyn std::fmt::Display| tr!("{host}: {e}");
        let tcp = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::TcpStream::connect((host.as_str(), 443)),
        )
        .await
        .map_err(|_| tr!("{host}: connection timed out"))?
        .map_err(|e| err(&e))?;
        let name = ServerName::try_from(host.clone()).map_err(|e| err(&e))?;
        let tls = tokio_rustls::TlsConnector::from(tls_config()?)
            .connect(name, tcp)
            .await
            .map_err(|e| err(&e))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| err(&e))?;
        // Drives the connection; ends once the answer is read and the sender dropped.
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut request = Request::get(path.as_str())
            .header(header::HOST, host.as_str())
            .header(header::USER_AGENT, "matswuuu-vpn-app");
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let request = request.body(Empty::<Bytes>::new()).map_err(|e| err(&e))?;
        let response = tokio::time::timeout(IDLE_TIMEOUT, sender.send_request(request))
            .await
            .map_err(|_| tr!("{host}: no answer in time"))?
            .map_err(|e| err(&e))?;
        let status = response.status();
        if status.is_redirection() {
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| tr!("{host}: HTTP {status} without a new address"))?;
            url = if location.starts_with('/') {
                format!("https://{host}{location}")
            } else {
                location.to_string()
            };
            continue;
        }
        if !status.is_success() {
            return Err(tr!("{host}: HTTP {status}"));
        }
        return Ok(response);
    }
    Err(tr!("{url}: too many redirects"))
}

/// The next piece of an answer's body; `None` at its end.
async fn next_chunk(body: &mut Incoming) -> Result<Option<Bytes>, String> {
    loop {
        let frame = tokio::time::timeout(IDLE_TIMEOUT, body.frame())
            .await
            .map_err(|_| tr!("the download stalled"))?;
        match frame {
            None => return Ok(None),
            Some(Err(e)) => return Err(tr!("downloading: {e}")),
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    return Ok(Some(data));
                }
            }
        }
    }
}

/// The whole (small) answer to GET `url`.
pub async fn fetch(url: &str, headers: &[(&str, &str)]) -> Result<Vec<u8>, String> {
    let mut body = open(url, headers).await?.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = next_chunk(&mut body).await? {
        if out.len() + chunk.len() > MAX_SMALL {
            return Err(tr!("{url}: the answer is too big"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Download `url` to `dest`, which only appears once complete and with SHA-256 `sha256` (hex).
/// `progress` gets the bytes received so far and the total, when the server says it.
pub async fn to_file(
    url: &str,
    dest: &Path,
    sha256: &str,
    progress: impl Fn(u64, Option<u64>),
) -> Result<(), String> {
    let response = open(url, &[]).await?;
    let total = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());
    let mut body = response.into_body();
    let part = dest.with_extension("part");
    let write_err = |e: std::io::Error| tr!("writing {}: {e}", part.display());
    let mut file = tokio::fs::File::create(&part).await.map_err(write_err)?;
    let mut hasher = Sha256::new();
    let mut received = 0_u64;
    progress(0, total);
    let result = async {
        while let Some(chunk) = next_chunk(&mut body).await? {
            hasher.update(&chunk);
            file.write_all(&chunk).await.map_err(write_err)?;
            received += chunk.len() as u64;
            progress(received, total);
        }
        file.sync_all().await.map_err(write_err)?;
        if total.is_some_and(|t| t != received) {
            return Err(tr!("the download ended early"));
        }
        let actual = hex(&hasher.finalize());
        if !actual.eq_ignore_ascii_case(sha256) {
            return Err(tr!(
                "the downloaded file is not what the release lists (SHA-256 mismatch)"
            ));
        }
        Ok(())
    }
    .await;
    drop(file);
    if let Err(e) = result {
        let _ = std::fs::remove_file(&part);
        return Err(e);
    }
    std::fs::rename(&part, dest).map_err(|e| tr!("writing {}: {e}", dest.display()))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The SHA-256 a `SHA256SUMS.txt` lists for `file`.
pub fn listed_sum(sums: &str, file: &str) -> Option<String> {
    sums.lines().find_map(|line| {
        let (sum, name) = line.split_once(char::is_whitespace)?;
        let name = name.trim_start();
        let name = name.strip_prefix('*').unwrap_or(name);
        (name == file && sum.len() == 64 && sum.chars().all(|c| c.is_ascii_hexdigit()))
            .then(|| sum.to_ascii_lowercase())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        assert_eq!(
            split_url("https://github.com/a/b?x=1").unwrap(),
            ("github.com".into(), "/a/b?x=1".into())
        );
        assert_eq!(
            split_url("https://Example.com").unwrap(),
            ("example.com".into(), "/".into())
        );
        assert!(split_url("http://github.com/a").is_err());
        assert!(split_url("https://user@github.com/a").is_err());
        assert!(split_url("https://github.com:8443/a").is_err());
    }

    #[test]
    fn sums() {
        let a = "a".repeat(64);
        let b = "B".repeat(64);
        let sums = format!("{a}  app.AppImage\n{b} *app.zip\nnonsense\n");
        assert_eq!(listed_sum(&sums, "app.AppImage"), Some(a));
        assert_eq!(listed_sum(&sums, "app.zip"), Some("b".repeat(64)));
        assert_eq!(listed_sum(&sums, "app"), None);
        assert_eq!(listed_sum("abc  app.zip", "app.zip"), None);
        assert_eq!(hex(&[0, 15, 255]), "000fff");
    }
}
