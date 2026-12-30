//! The vpn-server builds published as GitHub releases of this project (see
//! `.github/workflows/release.yml`), which "Create a new server" installs.

use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::Request;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use rustls::RootCertStore;
use serde::Serialize;

pub use vpn_server::release::{
    archive_name, download_url, is_valid_tag, ARCHES, DOWNLOAD_SCRIPT, REPO,
};

const API_HOST: &str = "api.github.com";
const TIMEOUT: Duration = Duration::from_secs(20);

/// A release with a vpn-server build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerRelease {
    pub tag: String,
    pub prerelease: bool,
    /// The release of this app's own version, whose API it speaks for sure.
    pub current: bool,
}

/// Releases that have a vpn-server build, newest first, from the GitHub API's answer.
fn parse(json: &[u8]) -> Result<Vec<ServerRelease>, String> {
    let own = format!("v{}", env!("CARGO_PKG_VERSION"));
    Ok(vpn_server::release::parse_releases(json)?
        .into_iter()
        .map(|r| ServerRelease {
            current: r.tag == own,
            tag: r.tag,
            prerelease: r.prerelease,
        })
        .collect())
}

/// The releases with a vpn-server build, newest first.
// korsai-ignore[stringly-error]: its one caller, the `server_releases` command, returns the message to the UI as is; nothing tells failures apart
pub async fn server_releases() -> Result<Vec<ServerRelease>, String> {
    let fail = |e: &dyn std::fmt::Display| vpn_i18n::tr!("listing the releases of {REPO}: {e}");
    let request = Request::get(format!("/repos/{REPO}/releases?per_page=50"))
        .header(hyper::header::HOST, API_HOST)
        .header(hyper::header::USER_AGENT, "matswuuu-vpn-app")
        .header(hyper::header::ACCEPT, "application/vnd.github+json")
        .header("X-GitHub-Api-Version", "2022-11-28")
        .body(Full::new(Bytes::new()))
        .map_err(|e| fail(&e))?;
    let exchange = async {
        let tcp = tokio::net::TcpStream::connect((API_HOST, 443))
            .await
            .map_err(|e| fail(&e))?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| fail(&e))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = ServerName::try_from(API_HOST).map_err(|e| fail(&e))?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .map_err(|e| fail(&e))?;
        crate::remote::send(TokioIo::new(tls), request, API_HOST)
            .await
            .map_err(|e| fail(&e))
    };
    let (status, body) = tokio::time::timeout(TIMEOUT, exchange)
        .await
        .map_err(|_| fail(&vpn_i18n::tr!("GitHub did not answer in time")))??;
    if !status.is_success() {
        let message = serde_json::from_slice::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v["message"].as_str().map(str::to_string))
            .unwrap_or_default();
        return Err(fail(&format!("HTTP {status} {message}").trim_end()));
    }
    parse(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_releases() {
        let own = format!("v{}", env!("CARGO_PKG_VERSION"));
        let json = format!(
            r#"[
              {{"tag_name": "v9.0.0-rc.1", "prerelease": true, "draft": false,
                "assets": [{{"name": "vpn-server-v9.0.0-rc.1-x86_64-linux-musl.tar.gz"}}]}},
              {{"tag_name": "v8.0.0", "draft": true,
                "assets": [{{"name": "vpn-server-v8.0.0-x86_64-linux-musl.tar.gz"}}]}},
              {{"tag_name": "v7.0.0", "assets": [{{"name": "SHA256SUMS.txt"}}]}},
              {{"tag_name": "{own}", "prerelease": false, "assets": [
                {{"name": "vpn-server-{own}-aarch64-linux-musl.tar.gz"}},
                {{"name": "SHA256SUMS.txt"}}]}}
            ]"#
        );
        let releases = parse(json.as_bytes()).unwrap();
        assert_eq!(
            releases,
            [
                ServerRelease {
                    tag: "v9.0.0-rc.1".into(),
                    prerelease: true,
                    current: false
                },
                ServerRelease {
                    tag: own,
                    prerelease: false,
                    current: true
                },
            ]
        );
        assert!(parse(b"{}").is_err());
    }
}
