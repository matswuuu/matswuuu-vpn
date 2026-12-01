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
use serde::{Deserialize, Serialize};

/// The GitHub repository the releases come from.
pub const REPO: &str = "matswuuu/matswuuu-vpn";
const API_HOST: &str = "api.github.com";
const TIMEOUT: Duration = Duration::from_secs(20);
/// Architectures `release.yml` builds vpn-server for, as `uname -m` names them.
pub const ARCHES: [&str; 2] = ["x86_64", "aarch64"];

/// A release with a vpn-server build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerRelease {
    pub tag: String,
    pub prerelease: bool,
    /// The release of this app's own version, whose API it speaks for sure.
    pub current: bool,
}

/// The release archive for `tag` and `arch` (`release.yml`'s "Package" step).
pub fn archive_name(tag: &str, arch: &str) -> String {
    format!("vpn-server-{tag}-{arch}-linux-musl")
}

/// Where a file of release `tag` is downloaded from.
pub fn download_url(tag: &str, file: &str) -> String {
    format!("https://github.com/{REPO}/releases/download/{tag}/{file}")
}

/// A git tag that can go into a URL and a shell argument as is.
pub fn is_valid_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 100
        && !tag.starts_with(['-', '.'])
        && tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+'))
}

#[derive(Deserialize)]
struct GhRelease {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<GhAsset>,
}

#[derive(Deserialize)]
struct GhAsset {
    name: String,
}

/// Releases that have a vpn-server build, newest first, from the GitHub API's answer.
fn parse(json: &[u8]) -> Result<Vec<ServerRelease>, String> {
    let releases: Vec<GhRelease> =
        serde_json::from_slice(json).map_err(|e| format!("unexpected answer from GitHub: {e}"))?;
    let own = format!("v{}", env!("CARGO_PKG_VERSION"));
    Ok(releases
        .into_iter()
        .filter(|r| !r.draft && is_valid_tag(&r.tag_name))
        .filter(|r| {
            ARCHES.iter().any(|arch| {
                let name = format!("{}.tar.gz", archive_name(&r.tag_name, arch));
                r.assets.iter().any(|a| a.name == name)
            })
        })
        .map(|r| ServerRelease {
            current: r.tag_name == own,
            tag: r.tag_name,
            prerelease: r.prerelease,
        })
        .collect())
}

/// The releases with a vpn-server build, newest first.
pub async fn server_releases() -> Result<Vec<ServerRelease>, String> {
    let fail = |e: &dyn std::fmt::Display| format!("listing the releases of {REPO}: {e}");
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
        .map_err(|_| fail(&"GitHub did not answer in time"))??;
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
    fn tags() {
        assert!(is_valid_tag("v0.1.0"));
        assert!(is_valid_tag("v1.0.0-rc.1"));
        assert!(!is_valid_tag(""));
        assert!(!is_valid_tag("-x"));
        assert!(!is_valid_tag("v1/../x"));
        assert!(!is_valid_tag("v1 x"));
        assert!(!is_valid_tag("v1;rm"));
    }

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

    #[test]
    fn urls() {
        assert_eq!(
            download_url(
                "v1.0.0",
                &format!("{}.tar.gz", archive_name("v1.0.0", "x86_64"))
            ),
            format!(
                "https://github.com/{REPO}/releases/download/v1.0.0/\
                 vpn-server-v1.0.0-x86_64-linux-musl.tar.gz"
            )
        );
    }
}
