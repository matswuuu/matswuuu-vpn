//! Certificates from Let's Encrypt (or another ACME CA): `tls: acme` in the config.
//!
//! The server serves the CA's last certificate, or the self-signed one until it has one. A
//! background task asks for a new certificate when there is none, when it is not for all the
//! configured domains or when a third of its lifetime is left, and uses it at once, without a
//! restart. After a failure it tries again later, backing off so the CA's rate limits are not
//! hit.
//!
//! The names may be domains or public IP addresses; Let's Encrypt issues IP address
//! certificates only with its six-day `shortlived` profile, which is then asked for.
//!
//! The CA checks that the server controls the names with HTTP-01 challenges: it fetches
//! `http://<name>/.well-known/acme-challenge/<token>`, so port 80 must reach the server. That
//! listener is only open while a certificate is being issued; if the plain-HTTP subscription
//! listener is on the same address, it answers the challenges instead.

use std::collections::HashMap;
use std::error::Error as StdError;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::Router;
use axum_server::tls_rustls::RustlsConfig;
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, BodyWrapper, BytesResponse, ChallengeType,
    HttpClient, Identifier, NewAccount, NewOrder, Order, OrderStatus, RetryPolicy,
};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use serde::{Deserialize, Serialize};

use crate::config::{AcmeConfig, DataDir};
use crate::state::{load_json, save_json, write_private};

pub const CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge";
/// How often the certificate is looked at.
const CHECK_EVERY: Duration = Duration::from_secs(12 * 3600);
/// The wait after the first failure; it doubles with each further one, up to [`MAX_RETRY`].
const FIRST_RETRY: Duration = Duration::from_secs(15 * 60);
const MAX_RETRY: Duration = Duration::from_secs(6 * 3600);
/// How long the CA may take to validate the domains, and then to issue the certificate.
const ORDER_TIMEOUT: Duration = Duration::from_secs(3 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);

/// Answers to pending HTTP-01 challenges: token → key authorization.
#[derive(Debug, Clone, Default)]
pub struct Challenges(Arc<RwLock<HashMap<String, String>>>);

impl Challenges {
    fn answer(&self, token: &str) -> Option<String> {
        self.0.read().unwrap().get(token).cloned()
    }

    fn insert(&self, token: String, key_authorization: String) {
        self.0.write().unwrap().insert(token, key_authorization);
    }

    fn remove(&self, tokens: &[String]) {
        let mut map = self.0.write().unwrap();
        for token in tokens {
            map.remove(token);
        }
    }
}

/// `GET /.well-known/acme-challenge/<token>`.
pub fn routes(challenges: Challenges) -> Router {
    Router::new()
        .route(&format!("{CHALLENGE_PREFIX}/{{token}}"), get(answer))
        .with_state(challenges)
}

async fn answer(
    State(challenges): State<Challenges>,
    UrlPath(token): UrlPath<String>,
) -> Result<String, StatusCode> {
    challenges.answer(&token).ok_or(StatusCode::NOT_FOUND)
}

/// Keep the certificate for `config`'s domains current, reloading `tls` with each new one.
/// `listen` is where to answer challenges; `None` if another listener there already does.
pub fn spawn(
    data: DataDir,
    config: AcmeConfig,
    challenges: Challenges,
    listen: Option<SocketAddr>,
    tls: RustlsConfig,
) {
    tokio::spawn(async move {
        let domains = config.domains.join(", ");
        let mut retry = FIRST_RETRY;
        loop {
            let wait = match renewal_reason(&data.acme_cert(), &config.domains, unix_now()) {
                None => CHECK_EVERY,
                Some(reason) => {
                    eprintln!(
                        "vpn-server: getting a certificate for {domains} from {} ({reason})",
                        config.directory_url()
                    );
                    let result = match issue(&data, &config, &challenges, listen).await {
                        Ok(()) => tls
                            .reload_from_pem_file(data.acme_cert(), data.acme_key())
                            .await
                            .map_err(|e| format!("loading the new certificate: {e}")),
                        Err(e) => Err(e),
                    };
                    match result {
                        Ok(()) => {
                            eprintln!("vpn-server: new certificate for {domains} in use");
                            retry = FIRST_RETRY;
                            CHECK_EVERY
                        }
                        Err(e) => {
                            eprintln!(
                                "vpn-server: no certificate for {domains}: {e}; trying again in {} min",
                                retry.as_secs() / 60
                            );
                            let wait = retry;
                            retry = (retry * 2).min(MAX_RETRY);
                            wait
                        }
                    }
                }
            };
            tokio::time::sleep(wait).await;
        }
    });
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Why the certificate at `cert` needs replacing at `now` (Unix seconds); `None` while it is
/// fine.
pub fn renewal_reason(cert: &Path, domains: &[String], now: i64) -> Option<String> {
    match CertificateDer::from_pem_file(cert) {
        Ok(der) => renewal_reason_der(&der, domains, now),
        Err(_) => Some("there is none yet".into()),
    }
}

fn renewal_reason_der(der: &[u8], domains: &[String], now: i64) -> Option<String> {
    use x509_parser::extensions::GeneralName;

    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der) else {
        return Some("the current one can't be read".into());
    };
    let names: Vec<String> = match cert.subject_alternative_name() {
        Ok(Some(san)) => san
            .value
            .general_names
            .iter()
            .filter_map(|name| match name {
                GeneralName::DNSName(d) => Some(d.to_ascii_lowercase()),
                GeneralName::IPAddress(bytes) => ip_of(bytes).map(|ip| ip.to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    // IP addresses compare in their canonical form (`2001:db8::1`, not `2001:DB8:0::1`).
    let canonical = |d: &String| {
        d.parse::<IpAddr>()
            .map_or_else(|_| d.to_ascii_lowercase(), |ip| ip.to_string())
    };
    if let Some(missing) = domains.iter().find(|d| !names.contains(&canonical(d))) {
        return Some(format!("the current one is not for {missing}"));
    }
    let validity = cert.validity();
    let (from, until) = (
        validity.not_before.timestamp(),
        validity.not_after.timestamp(),
    );
    let left = until - now;
    if left <= (until - from) / 3 {
        return Some(if left > 0 {
            format!("the current one expires in {} days", left / 86_400)
        } else {
            "the current one has expired".into()
        });
    }
    None
}

/// The address in an IP address SAN: 4 bytes for IPv4, 16 for IPv6.
fn ip_of(bytes: &[u8]) -> Option<IpAddr> {
    match bytes.len() {
        4 => <[u8; 4]>::try_from(bytes).ok().map(IpAddr::from),
        16 => <[u8; 16]>::try_from(bytes).ok().map(IpAddr::from),
        _ => None,
    }
}

/// Get a certificate for `config`'s domains and save it (and its key) in `data`.
// korsai-ignore[blocking-in-async]: the only blocking calls write the new key and certificate chain (a few KB of PEM) to the local data directory, once per issuance (weeks apart)
// korsai-ignore[stringly-error]: its one caller, the renewal loop in `spawn`, only logs the message and retries later; it never tells failures apart
pub async fn issue(
    data: &DataDir,
    config: &AcmeConfig,
    challenges: &Challenges,
    listen: Option<SocketAddr>,
) -> Result<(), String> {
    let account = account(data, config).await?;
    // The CA connects as soon as a challenge is ready, so the listener comes first.
    let _listener = match listen {
        Some(addr) => Some(ChallengeListener::open(addr, challenges.clone()).await?),
        None => None,
    };
    let (chain, key) = order(&account, config, challenges).await?;
    write_private(&data.acme_key(), key.as_bytes())?;
    write_private(&data.acme_cert(), chain.as_bytes())
}

/// The listener for HTTP-01 challenges; closed when dropped.
struct ChallengeListener(tokio::task::JoinHandle<()>);

impl ChallengeListener {
    async fn open(addr: SocketAddr, challenges: Challenges) -> Result<Self, String> {
        // The CA connects over IPv6 too (to an IPv6 address, or a domain with an AAAA
        // record): all IPv4 addresses means IPv6 ones as well, where the machine has IPv6.
        let dual_stack = match addr {
            SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
                tokio::net::TcpListener::bind((std::net::Ipv6Addr::UNSPECIFIED, addr.port()))
                    .await
                    .ok()
            }
            _ => None,
        };
        let listener = match dual_stack {
            Some(listener) => listener,
            None => tokio::net::TcpListener::bind(addr)
                .await
                .map_err(|e| format!("listening on {addr} for the CA's challenges: {e}"))?,
        };
        Ok(Self(tokio::spawn(async move {
            // korsai-ignore[silent-error]: axum's `serve` never resolves, let alone with an error: it retries failed accepts itself; the listener only ends by being aborted on drop
            let _ = axum::serve(listener, routes(challenges)).await;
        })))
    }
}

impl Drop for ChallengeListener {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Removes its challenges' answers when dropped.
struct Pending<'a> {
    challenges: &'a Challenges,
    tokens: Vec<String>,
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        self.challenges.remove(&self.tokens);
    }
}

/// Order a certificate; returns its chain and private key, PEM.
async fn order(
    account: &Account,
    config: &AcmeConfig,
    challenges: &Challenges,
) -> Result<(String, String), String> {
    let identifiers: Vec<Identifier> = config
        .domains
        .iter()
        .map(|d| match d.parse::<IpAddr>() {
            Ok(ip) => Identifier::Ip(ip),
            Err(_) => Identifier::Dns(d.to_ascii_lowercase()),
        })
        .collect();
    let mut new_order = NewOrder::new(&identifiers);
    if let Some(profile) = config.profile() {
        new_order = new_order.profile(profile);
    }
    let mut order = account
        .new_order(&new_order)
        .await
        .map_err(|e| format!("new order: {e}"))?;
    let mut pending = Pending {
        challenges,
        tokens: Vec::new(),
    };
    let mut authorizations = order.authorizations();
    while let Some(authz) = authorizations.next().await {
        let mut authz = authz.map_err(|e| format!("authorization: {e}"))?;
        match authz.status {
            AuthorizationStatus::Pending => {}
            AuthorizationStatus::Valid => continue,
            status => {
                return Err(format!(
                    "the authorization for {} is {status:?}",
                    authz.identifier()
                ))
            }
        }
        let mut challenge = authz
            .challenge(ChallengeType::Http01)
            .ok_or("the CA offers no HTTP-01 challenge")?;
        let token = challenge.token.clone();
        challenges.insert(
            token.clone(),
            challenge.key_authorization().as_str().to_string(),
        );
        pending.tokens.push(token);
        challenge
            .set_ready()
            .await
            .map_err(|e| format!("challenge: {e}"))?;
    }

    let policy = RetryPolicy::new().timeout(ORDER_TIMEOUT);
    let status = order
        .poll_ready(&policy)
        .await
        .map_err(|e| format!("waiting for the CA to check the domains: {e}"))?;
    if status != OrderStatus::Ready {
        return Err(why_invalid(&mut order, status).await);
    }
    drop(pending);
    let key = order
        .finalize()
        .await
        .map_err(|e| format!("finalizing the order: {e}"))?;
    let chain = order
        .poll_certificate(&policy)
        .await
        .map_err(|e| format!("waiting for the certificate: {e}"))?;
    Ok((chain, key))
}

/// What the CA said about a failed order: usually why it could not fetch a challenge.
async fn why_invalid(order: &mut Order, status: OrderStatus) -> String {
    let mut problems = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(Ok(authz)) = authorizations.next().await {
        for challenge in &authz.challenges {
            if let Some(error) = &challenge.error {
                problems.push(format!("{}: {error}", authz.identifier()));
            }
        }
    }
    if problems.is_empty() {
        if let Some(error) = &order.state().error {
            problems.push(error.to_string());
        }
    }
    let hint = "the CA must reach this server on port 80 at each domain and IP address";
    if problems.is_empty() {
        format!("the order is {status:?} ({hint})")
    } else {
        format!("{} ({hint})", problems.join("; "))
    }
}

/// The account's credentials, and the CA they belong to.
#[derive(Serialize, Deserialize)]
struct SavedAccount {
    directory: String,
    credentials: AccountCredentials,
}

/// The saved account at the configured CA, or a new one.
// korsai-ignore[blocking-in-async]: the only blocking calls read and write the ACME account's credentials, a JSON file of a few hundred bytes in the local data directory, once per issuance
async fn account(data: &DataDir, config: &AcmeConfig) -> Result<Account, String> {
    let directory = config.directory_url();
    let http = Https::new(config.root_cert.as_deref())?;
    let path = data.acme_account();
    if let Some(saved) = load_json::<SavedAccount>(&path)? {
        if saved.directory == directory {
            return Account::builder_with_http(Box::new(http))
                .from_credentials(saved.credentials)
                .await
                .map_err(|e| format!("ACME account: {e}"));
        }
    }
    let contact = config.email.as_ref().map(|e| format!("mailto:{e}"));
    let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
    let (account, credentials) = Account::builder_with_http(Box::new(http))
        .create(
            &NewAccount {
                contact: &contact,
                terms_of_service_agreed: true,
                only_return_existing: false,
            },
            directory.to_string(),
            None,
        )
        .await
        .map_err(|e| format!("creating an ACME account at {directory}: {e}"))?;
    save_json(
        &path,
        &SavedAccount {
            directory: directory.to_string(),
            credentials,
        },
    )?;
    Ok(account)
}

/// The CA's HTTPS API, with certificates checked against the Mozilla roots like the cloud
/// providers' (no system certificate store needed), plus `root_cert` if configured. One
/// request per connection.
struct Https(Arc<rustls::ClientConfig>);

impl Https {
    fn new(root_cert: Option<&Path>) -> Result<Self, String> {
        let Some(path) = root_cert else {
            return crate::util::tls_config().map(Self);
        };
        let mut roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let der = CertificateDer::from_pem_file(path)
            .map_err(|e| format!("reading {}: {e}", path.display()))?;
        roots
            .add(der)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Self(Arc::new(config)))
    }
}

impl HttpClient for Https {
    fn request(
        &self,
        req: hyper::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let tls = self.0.clone();
        Box::pin(async move {
            tokio::time::timeout(REQUEST_TIMEOUT, send(tls, req))
                .await
                .map_err(|_| instant_acme::Error::Str("the CA gave no answer in time"))?
        })
    }
}

fn other(e: impl Into<Box<dyn StdError + Send + Sync>>) -> instant_acme::Error {
    instant_acme::Error::Other(e.into())
}

async fn send(
    tls: Arc<rustls::ClientConfig>,
    mut req: hyper::Request<BodyWrapper<Bytes>>,
) -> Result<BytesResponse, instant_acme::Error> {
    let uri = req.uri();
    if uri.scheme_str() != Some("https") {
        return Err(instant_acme::Error::Str(
            "the ACME directory must be https://",
        ));
    }
    let host = uri
        .host()
        .ok_or(instant_acme::Error::Str("no host in the CA's URL"))?
        .trim_matches(['[', ']'])
        .to_string();
    let port = uri.port_u16().unwrap_or(443);
    let tcp = tokio::time::timeout(
        CONNECT_TIMEOUT,
        tokio::net::TcpStream::connect((host.as_str(), port)),
    )
    .await
    .map_err(|_| other(format!("{host}: connection timed out")))?
    .map_err(|e| other(format!("{host}: {e}")))?;
    let name = ServerName::try_from(host.clone()).map_err(other)?;
    let tls = tokio_rustls::TlsConnector::from(tls)
        .connect(name, tcp)
        .await
        .map_err(|e| other(format!("{host}: {e}")))?;
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
        .await
        .map_err(other)?;
    tokio::spawn(async move {
        // korsai-ignore[silent-error]: this only drives the connection; when it fails, `send_request` below fails too and that error is returned to instant-acme
        let _ = conn.await;
    });
    let authority = uri.authority().map_or(host, |a| a.as_str().to_string());
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    *req.uri_mut() = path.parse().map_err(other)?;
    req.headers_mut()
        .insert(hyper::header::HOST, authority.parse().map_err(other)?);
    let response = sender.send_request(req).await.map_err(other)?;
    Ok(BytesResponse::from(response))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert(names: &[&str], from: (i32, u8, u8), until: (i32, u8, u8)) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(
            names.iter().map(|n| (*n).to_string()).collect::<Vec<_>>(),
        )
        .unwrap();
        params.not_before = rcgen::date_time_ymd(from.0, from.1, from.2);
        params.not_after = rcgen::date_time_ymd(until.0, until.1, until.2);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    fn at(y: i32, m: u8, d: u8) -> i64 {
        rcgen::date_time_ymd(y, m, d).unix_timestamp()
    }

    #[test]
    fn renews_in_the_last_third_and_for_new_domains() {
        let domains = vec!["vpn.example.com".to_string()];
        // 90 days: January 1 to April 1.
        let der = cert(&["VPN.example.com"], (2026, 1, 1), (2026, 4, 1));
        assert_eq!(renewal_reason_der(&der, &domains, at(2026, 1, 2)), None);
        assert_eq!(renewal_reason_der(&der, &domains, at(2026, 2, 28)), None);
        let due = renewal_reason_der(&der, &domains, at(2026, 3, 10)).unwrap();
        assert!(due.contains("22 days"), "{due}");
        assert!(renewal_reason_der(&der, &domains, at(2026, 5, 1))
            .unwrap()
            .contains("expired"));

        let more = vec!["vpn.example.com".to_string(), "b.example.com".to_string()];
        assert!(renewal_reason_der(&der, &more, at(2026, 1, 2))
            .unwrap()
            .contains("b.example.com"));

        let dir = tempfile::tempdir().unwrap();
        assert!(renewal_reason(&dir.path().join("cert.pem"), &domains, 0).is_some());
    }

    #[test]
    fn ip_address_certificates_match_and_renew_within_days() {
        // Six days, like Let's Encrypt's IP address certificates.
        let der = cert(&["203.0.113.10", "2001:db8::1"], (2026, 1, 1), (2026, 1, 7));
        let names = vec!["203.0.113.10".to_string(), "2001:DB8:0::1".to_string()];
        assert_eq!(renewal_reason_der(&der, &names, at(2026, 1, 2)), None);
        assert!(renewal_reason_der(&der, &names, at(2026, 1, 6)).is_some());
        let other = vec!["203.0.113.11".to_string()];
        assert!(renewal_reason_der(&der, &other, at(2026, 1, 2))
            .unwrap()
            .contains("203.0.113.11"));
    }

    #[tokio::test]
    async fn answers_pending_challenges() {
        use tower::ServiceExt;

        let challenges = Challenges::default();
        challenges.insert("tok".into(), "tok.thumb".into());
        let get = |path: &str| {
            routes(challenges.clone()).oneshot(
                axum::http::Request::get(path)
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
        };
        let response = get("/.well-known/acme-challenge/tok").await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&body[..], b"tok.thumb");

        challenges.remove(&["tok".into()]);
        let response = get("/.well-known/acme-challenge/tok").await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
