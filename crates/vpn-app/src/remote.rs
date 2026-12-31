//! Client for `vpn-server`'s HTTP API.
//!
//! The server usually has a self-signed certificate, so it is trusted like an SSH host key:
//! the first connection reports the certificate's fingerprint, and once the user trusts it,
//! only that certificate is accepted. Certificates from a public CA are accepted as is.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, RootCertStore, SignatureScheme};
use serde::de::DeserializeOwned;
use serde::Serialize;
use vpn_server::api::{
    codes, Account, AccountSpec, CheckResult, CloudServer, CloudServerImport, CloudServerSpec,
    ConnectorResult, ConnectorSpec, DnsConfig, DnsProvider, DnsRecordSpec, ErrorBody, Firewall,
    FirewallSpec, HostKey, HostTrace, InstallSpec, InstalledConnector, LocalConnector,
    LocalConnectorSpec, MachineType, MapPositions, Me, Migration, MigrationBundle,
    MigrationComplete, MigrationImport, MigrationImported, MigrationUninstall,
    MigrationUninstalled, NewAccount, NewCloudServer, NewKey, NewProtocolUser, Node, NodeSpec,
    Pool, PoolSettings, PoolSpec, ProtocolConfig, ProtocolInstalled, ProtocolUninstalled,
    ProtocolUser, Provider, ProviderSpec, Routing, RoutingSpec, UpdateRequest, UpdateSettings,
    UpdateStarted, UpdateStatus, API_PREFIX,
};
use vpn_server::util::fingerprint;

use vpn_i18n::tr;

use crate::ops::OpError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(20);
/// Installs run the backend's installer on the node, which can take minutes.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Where a server is: `http(s)://host[:port][/prefix]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Path prefix without a trailing `/`, e.g. behind a reverse proxy.
    pub prefix: String,
}

impl ServerUrl {
    /// Parse a URL; without a scheme it is `https://`, without a port the scheme's default.
    // korsai-ignore[stringly-error]: its callers show the message, or only use whether the URL parsed (`ok()`, `map_or`); none tells failures apart
    pub fn parse(url: &str) -> Result<Self, String> {
        let url = url.trim();
        let (https, rest) = match url.split_once("://") {
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("https") => (true, rest),
            Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => (false, rest),
            Some((scheme, _)) => return Err(tr!("unsupported URL scheme {scheme:?}")),
            None => (true, url),
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        let default_port = if https { 443 } else { 80 };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let (host, after) = v6
                .split_once(']')
                .ok_or_else(|| tr!("unclosed [ in the URL"))?;
            let port = match after.strip_prefix(':') {
                Some(p) => Some(p),
                None if after.is_empty() => None,
                None => return Err(tr!("unexpected text after ] in the URL")),
            };
            (host.to_string(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host.to_string(), Some(port)),
                None => (authority.to_string(), None),
            }
        };
        let port = match port {
            Some(p) => crate::parse_port(p).ok_or_else(|| tr!("invalid port {p:?}"))?,
            None => default_port,
        };
        if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c == '@') {
            return Err(tr!("the URL needs a host, e.g. https://203.0.113.10:8443"));
        }
        Ok(Self {
            https,
            host,
            port,
            prefix: path.trim_end_matches('/').to_string(),
        })
    }

    /// `host:port`: trusted certificates are stored under it.
    pub fn endpoint(&self) -> String {
        vpn_api::endpoint(&self.host, self.port)
    }

    /// Normalized URL, without a trailing `/`.
    pub fn base(&self) -> String {
        let scheme = if self.https { "https" } else { "http" };
        format!("{scheme}://{}{}", self.endpoint(), self.prefix)
    }
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemoteError {
    #[error("{}", crate::ops::unknown_cert(endpoint, fingerprint))]
    UnknownCert {
        endpoint: String,
        fingerprint: String,
    },
    #[error(
        "{}",
        tr!(
            "{endpoint}: CERTIFICATE CHANGED (trusted {expected}, server sent {actual}). \
             This can mean someone is intercepting the connection. If the server got a new \
             certificate, log out on the Home page and log in again."
        )
    )]
    CertChanged {
        endpoint: String,
        expected: String,
        actual: String,
    },
    #[error("{}", api_message(*status, body))]
    Api { status: u16, body: ErrorBody },
    /// Connecting to `endpoint` took too long: a firewall drops the connections, or the
    /// server is down.
    #[error("{}", tr!("{endpoint}: connection timed out"))]
    TimedOut { endpoint: String },
    #[error("{0}")]
    Other(String),
}

/// What an API error response says; a 401 means the key was rejected.
fn api_message(status: u16, body: &ErrorBody) -> String {
    if status == 401 {
        tr!("the server rejected the key: {}", body.message)
    } else {
        body.message.clone()
    }
}

impl From<RemoteError> for OpError {
    fn from(e: RemoteError) -> Self {
        match e {
            RemoteError::UnknownCert {
                endpoint,
                fingerprint,
            } => Self::UnknownCert {
                endpoint,
                fingerprint,
            },
            RemoteError::Api { body, .. } if body.error == codes::UNKNOWN_HOST_KEY => {
                match (body.node, body.endpoint, body.fingerprint) {
                    (Some(node), Some(endpoint), Some(fingerprint)) => Self::NodeHostKey {
                        node,
                        endpoint,
                        fingerprint,
                    },
                    _ => Self::Failed(body.message),
                }
            }
            other => Self::Failed(other.to_string()),
        }
    }
}

/// Accepts certificates from public CAs, and otherwise only the pinned one. Remembers what
/// the server sent so a rejection can be explained.
#[derive(Debug)]
struct Verifier {
    webpki: Arc<WebPkiServerVerifier>,
    provider: Arc<CryptoProvider>,
    pin: Option<String>,
    seen: Arc<Mutex<Option<String>>>,
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fp = fingerprint(end_entity);
        *self.seen.lock().unwrap() = Some(fp.clone());
        if self.pin.as_deref() == Some(fp.as_str()) {
            return Ok(ServerCertVerified::assertion());
        }
        self.webpki
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// All the server tells the app about itself, fetched after each change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub me: Me,
    pub nodes: Vec<Node>,
    pub users: Vec<ProtocolUser>,
    /// Empty for non-admins.
    pub accounts: Vec<Account>,
    /// Cloud provider accounts and their servers; `None` for non-admins, and for servers too
    /// old to rent servers.
    pub cloud: Option<Cloud>,
    /// The connectors the server installed; empty for non-admins, and for servers too old to
    /// remember them.
    pub connectors: Vec<InstalledConnector>,
    /// The DNS provider; `None` for non-admins, and for servers too old to make DNS records.
    pub dns: Option<Dns>,
    /// Its version and updates; `None` for non-admins, and for servers too old to update
    /// themselves.
    pub update: Option<UpdateStatus>,
    /// Split routings of sing-box entries; empty for non-admins, and for servers too old to
    /// have them.
    pub routings: Vec<Routing>,
    /// The account's local connectors (how its devices connect); `None` for servers too old
    /// to keep them.
    pub local_connectors: Option<Vec<LocalConnector>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dns {
    /// `None` until an admin adds one.
    pub provider: Option<DnsProvider>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cloud {
    pub providers: Vec<Provider>,
    pub servers: Vec<CloudServer>,
    /// Nodes that move to a new server once their address is blocked; none on servers too old
    /// to have them.
    pub pools: Vec<Pool>,
}

#[derive(Debug, Clone)]
pub struct Client {
    url: ServerUrl,
    key: String,
    pin: Option<String>,
}

fn other(context: &str, e: impl std::fmt::Display) -> RemoteError {
    RemoteError::Other(format!("{context}: {e}"))
}

/// [`other`] for an error whose causes say what happened (hyper's "connection error" says
/// little without the I/O error under it).
fn failed(context: &str, e: &(dyn std::error::Error + 'static)) -> RemoteError {
    other(context, causes(e))
}

/// `e` and the errors that caused it, `outer: inner: innermost`; a cause its error already
/// says is left out.
fn causes(e: &(dyn std::error::Error + 'static)) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(s) = source {
        let text = s.to_string();
        if !out.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        source = s.source();
    }
    out
}

/// `endpoint` with where its host name led, `vpn.example.com:8443 (203.0.113.10)`: a wrong
/// DNS record, or one a VPN's DNS answered, shows. Just `endpoint` for an IP address.
fn located(endpoint: &str, host: &str, addrs: &[SocketAddr]) -> String {
    if host.parse::<IpAddr>().is_ok() || addrs.is_empty() {
        return endpoint.to_string();
    }
    let mut ips: Vec<String> = Vec::new();
    for a in addrs {
        let ip = a.ip().to_string();
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    format!("{endpoint} ({})", ips.join(", "))
}

impl Client {
    /// Client for `url` with API `key`, trusting the certificate stored for its endpoint in
    /// `known_certs`.
    // korsai-ignore[stringly-error]: its callers return the message (a bad URL or key, or plain http) to the command's form or error as is; none tells failures apart
    pub fn new(
        url: &str,
        key: &str,
        known_certs: &BTreeMap<String, String>,
    ) -> Result<Self, String> {
        let url = ServerUrl::parse(url)?;
        let key = key.trim().to_string();
        if key.is_empty() || key.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(tr!("paste the API key (vpns_...)"));
        }
        if !url.https && !is_loopback(&url.host) {
            return Err(tr!(
                "use https://: over plain http the API key would cross the network unencrypted"
            ));
        }
        let pin = known_certs.get(&url.endpoint()).cloned();
        Ok(Self { url, key, pin })
    }

    /// The same server with another key.
    pub fn with_key(&self, key: &str) -> Self {
        Self {
            key: key.trim().to_string(),
            ..self.clone()
        }
    }

    fn tls_config(
        &self,
        seen: Arc<Mutex<Option<String>>>,
    ) -> Result<rustls::ClientConfig, RemoteError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        let webpki = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
            .build()
            .map_err(|e| other(&tr!("TLS setup"), e))?;
        let verifier = Verifier {
            webpki,
            provider: provider.clone(),
            pin: self.pin.clone(),
            seen,
        };
        Ok(rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| other(&tr!("TLS setup"), e))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth())
    }

    /// Send one request on a new connection; returns the status and body.
    async fn exchange(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<(StatusCode, Bytes), RemoteError> {
        let endpoint = self.url.endpoint();
        let host = vpn_api::bare_host(&self.url.host).to_string();
        // Looking the name up and connecting share the time; looked up apart, a name that
        // doesn't resolve isn't mistaken for a server that is down.
        let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
        let addrs: Vec<SocketAddr> = tokio::time::timeout_at(
            deadline,
            tokio::net::lookup_host((host.as_str(), self.url.port)),
        )
        .await
        .map_err(|_| RemoteError::TimedOut {
            endpoint: endpoint.clone(),
        })?
        .map_err(|e| {
            RemoteError::Other(tr!("{endpoint}: could not find the address of {host}: {e}"))
        })?
        .collect();
        let at = located(&endpoint, &host, &addrs);
        let tcp = tokio::time::timeout_at(deadline, tokio::net::TcpStream::connect(&addrs[..]))
            .await
            .map_err(|_| RemoteError::TimedOut {
                endpoint: at.clone(),
            })?
            .map_err(|e| {
                // The system gave up first (`ETIMEDOUT`): the same as ours.
                if e.kind() == std::io::ErrorKind::TimedOut {
                    RemoteError::TimedOut {
                        endpoint: at.clone(),
                    }
                } else {
                    failed(&at, &e)
                }
            })?;
        if !self.url.https {
            return send(TokioIo::new(tcp), request, &at).await;
        }
        let seen = Arc::new(Mutex::new(None));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(self.tls_config(seen.clone())?));
        let name = ServerName::try_from(host).map_err(|e| failed(&endpoint, &e))?;
        match connector.connect(name, tcp).await {
            Ok(tls) => send(TokioIo::new(tls), request, &at).await,
            Err(e) => {
                let seen = seen.lock().unwrap().clone();
                Err(match (seen, self.pin.clone()) {
                    (Some(actual), None) => RemoteError::UnknownCert {
                        endpoint,
                        fingerprint: actual,
                    },
                    (Some(actual), Some(expected)) if actual != expected => {
                        RemoteError::CertChanged {
                            endpoint,
                            expected,
                            actual,
                        }
                    }
                    _ => failed(&tr!("TLS with {at}"), &e),
                })
            }
        }
    }

    async fn call<T: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<&(impl Serialize + ?Sized)>,
    ) -> Result<T, RemoteError> {
        let uri = format!("{}{API_PREFIX}{path}", self.url.prefix);
        let body = match body {
            Some(b) => serde_json::to_vec(b).map_err(|e| other(&tr!("encoding the request"), e))?,
            None => Vec::new(),
        };
        // For the log: `GET https://host:8443/api/me`.
        let what = format!("{method} {}{API_PREFIX}{path}", self.url.base());
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .header(hyper::header::HOST, self.url.endpoint())
            .header(hyper::header::AUTHORIZATION, format!("Bearer {}", self.key))
            .header(hyper::header::ACCEPT, "application/json")
            // The server words its answers (errors, statuses) in the app's language.
            .header(hyper::header::ACCEPT_LANGUAGE, vpn_i18n::current().tag())
            .header(hyper::header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body)))
            .map_err(|e| other(&tr!("building the request"), e))?;
        let started = Instant::now();
        // Boxed: the connection (DNS, TCP, TLS, HTTP) is a ~5 KB future, and a snapshot joins
        // nine requests. Inline, that made every command's future ~50 KB, which Tauri's IPC
        // wrappers copy several times over on the Android IPC thread: a stack overflow (SIGSEGV)
        // as soon as such a command was invoked.
        let exchanged = tokio::time::timeout(REQUEST_TIMEOUT, Box::pin(self.exchange(request)))
            .await
            .map_err(|_| RemoteError::Other(tr!("the server did not answer in time")))
            .and_then(|r| r);
        // The request that failed and when: also failures retried or never shown (waiting for
        // a server to start), which the error the user sees, if any, doesn't say.
        let (status, bytes) = exchanged.inspect_err(|e| {
            let ms = crate::net::millis(started.elapsed());
            crate::logs::warn(&format!("{what} failed after {ms} ms: {e}"));
        })?;
        if !status.is_success() {
            let body = serde_json::from_slice::<ErrorBody>(&bytes).unwrap_or_else(|_| ErrorBody {
                error: String::new(),
                message: format!("HTTP {status}: {}", String::from_utf8_lossy(&bytes).trim()),
                node: None,
                endpoint: None,
                fingerprint: None,
            });
            return Err(RemoteError::Api {
                status: status.as_u16(),
                body,
            });
        }
        let bytes: &[u8] = if bytes.is_empty() { b"null" } else { &bytes };
        serde_json::from_slice(bytes).map_err(|e| other(&tr!("reading the server's answer"), e))
    }

    async fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, RemoteError> {
        self.call(Method::GET, path, None::<&()>).await
    }

    async fn post<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &(impl Serialize + ?Sized),
    ) -> Result<T, RemoteError> {
        self.call(Method::POST, path, Some(body)).await
    }

    async fn put<T: DeserializeOwned>(
        &self,
        path: &str,
        body: &(impl Serialize + ?Sized),
    ) -> Result<T, RemoteError> {
        self.call(Method::PUT, path, Some(body)).await
    }

    async fn delete(&self, path: &str) -> Result<(), RemoteError> {
        self.call(Method::DELETE, path, None::<&()>).await
    }

    pub async fn me(&self) -> Result<Me, RemoteError> {
        self.get("/me").await
    }

    pub async fn snapshot(&self) -> Result<Snapshot, RemoteError> {
        let me = self.me().await?;
        let admin = me.account.admin;
        let (nodes, users, accounts, cloud, connectors, dns, update, routings, local_connectors) =
            tokio::try_join!(
                self.get::<Vec<Node>>("/nodes"),
                self.get::<Vec<ProtocolUser>>("/users"),
                async {
                    if admin {
                        self.get::<Vec<Account>>("/accounts").await
                    } else {
                        Ok(Vec::new())
                    }
                },
                async {
                    if admin {
                        self.cloud().await
                    } else {
                        Ok(None)
                    }
                },
                async {
                    if admin {
                        self.connectors().await
                    } else {
                        Ok(Vec::new())
                    }
                },
                async {
                    if admin {
                        self.dns().await
                    } else {
                        Ok(None)
                    }
                },
                async {
                    if admin {
                        self.update_status().await
                    } else {
                        Ok(None)
                    }
                },
                async {
                    if admin {
                        self.routings().await
                    } else {
                        Ok(Vec::new())
                    }
                },
                self.local_connectors(),
            )?;
        Ok(Snapshot {
            me,
            nodes,
            users,
            accounts,
            cloud,
            connectors,
            dns,
            update,
            routings,
            local_connectors,
        })
    }

    /// The account's local connectors; `None` if the server has no `/local-connectors`.
    async fn local_connectors(&self) -> Result<Option<Vec<LocalConnector>>, RemoteError> {
        match self.get("/local-connectors").await {
            Ok(list) => Ok(Some(list)),
            Err(RemoteError::Api {
                status: 404 | 405, ..
            }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Add a local connector of the account, or with `id` change that one.
    pub async fn save_local_connector(
        &self,
        id: Option<&str>,
        spec: &LocalConnectorSpec,
    ) -> Result<LocalConnector, RemoteError> {
        match id {
            Some(id) => self.put(&format!("/local-connectors/{id}"), spec).await,
            None => self.post("/local-connectors", spec).await,
        }
    }

    pub async fn delete_local_connector(&self, id: &str) -> Result<(), RemoteError> {
        self.delete(&format!("/local-connectors/{id}")).await
    }

    /// The split routings; none if the server has no `/routings`.
    async fn routings(&self) -> Result<Vec<Routing>, RemoteError> {
        match self.get("/routings").await {
            Err(RemoteError::Api {
                status: 404 | 405, ..
            }) => Ok(Vec::new()),
            other => other,
        }
    }

    /// Set the split routing of sing-box entry `protocol` on `node` and apply it.
    pub async fn set_routing(
        &self,
        node: &str,
        protocol: &str,
        spec: &RoutingSpec,
    ) -> Result<Routing, RemoteError> {
        self.put(&format!("/nodes/{node}/protocols/{protocol}/routing"), spec)
            .await
    }

    /// Take the split routing off its entry (or with `forget`, only forget it).
    pub async fn delete_routing(
        &self,
        node: &str,
        protocol: &str,
        forget: bool,
    ) -> Result<(), RemoteError> {
        self.delete(&format!(
            "/nodes/{node}/protocols/{protocol}/routing?forget={forget}"
        ))
        .await
    }

    /// Ask the node which country it is in, from the node itself.
    pub async fn detect_country(&self, node: &str) -> Result<Node, RemoteError> {
        self.post(&format!("/nodes/{node}/detect-country"), &())
            .await
    }

    /// Its version and updates; `None` if the server can't update itself.
    pub async fn update_status(&self) -> Result<Option<UpdateStatus>, RemoteError> {
        match self.get("/server/update").await {
            Ok(status) => Ok(Some(status)),
            Err(RemoteError::Api {
                status: 404 | 405, ..
            }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Look for a new vpn-server release now.
    pub async fn check_update(&self) -> Result<UpdateStatus, RemoteError> {
        self.post("/server/update/check", &()).await
    }

    /// Turn installing new releases as soon as they are out on or off.
    pub async fn set_auto_update(&self, auto: bool) -> Result<UpdateStatus, RemoteError> {
        self.put("/server/update", &UpdateSettings { auto }).await
    }

    /// Install release `tag` (or the newest) on the server, which then restarts into it.
    pub async fn update_server(&self, tag: Option<String>) -> Result<UpdateStarted, RemoteError> {
        self.post("/server/update", &UpdateRequest { tag }).await
    }

    /// The DNS provider; `None` if the server has no `/dns` endpoints.
    async fn dns(&self) -> Result<Option<Dns>, RemoteError> {
        match self.get("/dns/provider").await {
            Ok(provider) => Ok(Some(Dns { provider })),
            Err(RemoteError::Api {
                status: 404 | 405, ..
            }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Add the server's DNS provider, or change it (empty secrets keep the stored ones).
    pub async fn set_dns_provider(&self, config: &DnsConfig) -> Result<DnsProvider, RemoteError> {
        self.put("/dns/provider", config).await
    }

    pub async fn delete_dns_provider(&self) -> Result<(), RemoteError> {
        self.delete("/dns/provider").await
    }

    /// Point a node's A record at it, replacing the one it had.
    pub async fn set_node_dns(
        &self,
        node: &str,
        spec: &DnsRecordSpec,
    ) -> Result<Node, RemoteError> {
        self.put(&format!("/nodes/{node}/dns"), spec).await
    }

    /// Delete a node's A record at the DNS provider.
    pub async fn delete_node_dns(&self, node: &str) -> Result<(), RemoteError> {
        self.delete(&format!("/nodes/{node}/dns")).await
    }

    /// The installed connectors; none if the server doesn't remember them.
    async fn connectors(&self) -> Result<Vec<InstalledConnector>, RemoteError> {
        match self.get("/connectors").await {
            Err(RemoteError::Api {
                status: 404 | 405, ..
            }) => Ok(Vec::new()),
            other => other,
        }
    }

    /// Forget an installed connector; nothing changes on the nodes.
    pub async fn forget_connector(&self, id: &str) -> Result<(), RemoteError> {
        self.delete(&format!("/connectors/{id}")).await
    }

    /// Put the nodes on the network map; `None` if the server can't keep their places.
    pub async fn set_map_positions(
        &self,
        positions: &MapPositions,
    ) -> Result<Option<()>, RemoteError> {
        match self.put("/map/positions", positions).await {
            Ok(()) => Ok(Some(())),
            Err(RemoteError::Api {
                status: 404 | 405, ..
            }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The providers, cloud servers and pools; `None` if the server has no `/cloud` endpoints.
    async fn cloud(&self) -> Result<Option<Cloud>, RemoteError> {
        let all = tokio::try_join!(
            self.get::<Vec<Provider>>("/cloud/providers"),
            self.get::<Vec<CloudServer>>("/cloud/servers"),
            self.pools(),
        );
        match all {
            Ok((providers, servers, pools)) => Ok(Some(Cloud {
                providers,
                servers,
                pools,
            })),
            Err(RemoteError::Api { status: 404, .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The pools; none if the server has no `/pools`.
    async fn pools(&self) -> Result<Vec<Pool>, RemoteError> {
        match self.get("/pools").await {
            Err(RemoteError::Api {
                status: 404 | 405, ..
            }) => Ok(Vec::new()),
            other => other,
        }
    }

    /// Create a pool; its first server is rented in the background.
    pub async fn create_pool(&self, spec: &PoolSpec) -> Result<Pool, RemoteError> {
        self.post("/pools", spec)
            .await
            .map_err(|e| missing_endpoint(e, &tr!("replace blocked servers")))
    }

    pub async fn update_pool(
        &self,
        id: &str,
        settings: &PoolSettings,
    ) -> Result<Pool, RemoteError> {
        self.put(&format!("/pools/{id}"), settings).await
    }

    /// Delete a pool with its node and servers (in the background), or only `forget` it: its
    /// node and servers stay as ordinary ones.
    pub async fn delete_pool(&self, id: &str, forget: bool) -> Result<(), RemoteError> {
        self.delete(&format!("/pools/{id}?forget={forget}")).await
    }

    /// Check the pool's address now, in the background.
    pub async fn check_pool(&self, id: &str) -> Result<Pool, RemoteError> {
        self.post(&format!("/pools/{id}/check"), &()).await
    }

    /// Move the pool's node to a new server now, blocked or not.
    pub async fn replace_pool_server(&self, id: &str) -> Result<Pool, RemoteError> {
        self.post(&format!("/pools/{id}/replace"), &()).await
    }

    pub async fn create_provider(&self, spec: &ProviderSpec) -> Result<Provider, RemoteError> {
        self.post("/cloud/providers", spec).await
    }

    pub async fn update_provider(
        &self,
        id: &str,
        spec: &ProviderSpec,
    ) -> Result<Provider, RemoteError> {
        self.put(&format!("/cloud/providers/{id}"), spec).await
    }

    pub async fn delete_provider(&self, id: &str) -> Result<(), RemoteError> {
        self.delete(&format!("/cloud/providers/{id}")).await
    }

    /// The machine types new servers at provider `id` can have, cheapest first.
    pub async fn machine_types(&self, id: &str) -> Result<Vec<MachineType>, RemoteError> {
        self.get(&format!("/cloud/providers/{id}/machines")).await
    }

    pub async fn create_cloud_server(
        &self,
        spec: &CloudServerSpec,
    ) -> Result<NewCloudServer, RemoteError> {
        self.post("/cloud/servers", spec).await
    }

    pub async fn import_cloud_server(
        &self,
        spec: &CloudServerImport,
    ) -> Result<CloudServer, RemoteError> {
        self.post("/cloud/servers/import", spec).await
    }

    /// Delete a cloud server at its provider (in the background), or only `forget` it here.
    pub async fn delete_cloud_server(&self, id: &str, forget: bool) -> Result<(), RemoteError> {
        // 202 with the server, or 204.
        self.call::<serde_json::Value>(
            Method::DELETE,
            &format!("/cloud/servers/{id}?forget={forget}"),
            None::<&()>,
        )
        .await
        .map(drop)
    }

    pub async fn set_firewall(
        &self,
        id: &str,
        spec: &FirewallSpec,
    ) -> Result<Firewall, RemoteError> {
        self.put(&format!("/cloud/servers/{id}/firewall"), spec)
            .await
    }

    pub async fn create_node(&self, spec: &NodeSpec) -> Result<Node, RemoteError> {
        self.post("/nodes", spec).await
    }

    pub async fn update_node(&self, id: &str, spec: &NodeSpec) -> Result<Node, RemoteError> {
        self.put(&format!("/nodes/{id}"), spec).await
    }

    pub async fn delete_node(&self, id: &str) -> Result<(), RemoteError> {
        self.delete(&format!("/nodes/{id}")).await
    }

    pub async fn check_node(&self, id: &str) -> Result<CheckResult, RemoteError> {
        self.post(&format!("/nodes/{id}/check"), &()).await
    }

    /// The route from node `id` to `host`, traced on the node; its round trip timed by TCP
    /// connects to `port`. `host` is a checked name or address: nothing in it needs escaping.
    pub async fn trace_from_node(
        &self,
        id: &str,
        host: &str,
        port: u16,
    ) -> Result<HostTrace, RemoteError> {
        self.get(&format!("/nodes/{id}/trace?host={host}&port={port}"))
            .await
            .map_err(|e| missing_endpoint(e, &tr!("trace routes from servers")))
    }

    pub async fn set_host_key(
        &self,
        id: &str,
        fingerprint: Option<String>,
    ) -> Result<Node, RemoteError> {
        self.put(&format!("/nodes/{id}/host-key"), &HostKey { fingerprint })
            .await
    }

    pub async fn install(
        &self,
        node: &str,
        spec: &InstallSpec,
    ) -> Result<ProtocolInstalled, RemoteError> {
        self.post(&format!("/nodes/{node}/protocols"), spec).await
    }

    /// Remove a protocol from its node; the server then forgets it with its users and
    /// connectors.
    pub async fn uninstall_protocol(
        &self,
        node: &str,
        protocol: &str,
    ) -> Result<ProtocolUninstalled, RemoteError> {
        self.post(
            &format!("/nodes/{node}/protocols/{protocol}/uninstall"),
            &(),
        )
        .await
    }

    /// A protocol's config file, read from its node, with its secrets hidden.
    pub async fn protocol_config(
        &self,
        node: &str,
        protocol: &str,
    ) -> Result<ProtocolConfig, RemoteError> {
        self.get(&format!("/nodes/{node}/protocols/{protocol}/config"))
            .await
            .map_err(|e| missing_endpoint(e, &tr!("show protocol configs")))
    }

    /// Forget a protocol and its users on the server; nothing changes on the node.
    pub async fn forget_protocol(&self, node: &str, protocol: &str) -> Result<(), RemoteError> {
        self.delete(&format!("/nodes/{node}/protocols/{protocol}"))
            .await
    }

    pub async fn install_connector(
        &self,
        spec: &ConnectorSpec,
    ) -> Result<ConnectorResult, RemoteError> {
        self.post("/connectors", spec).await
    }

    pub async fn add_user(&self, request: &NewProtocolUser) -> Result<ProtocolUser, RemoteError> {
        self.post("/users", request).await
    }

    pub async fn delete_user(&self, id: &str) -> Result<(), RemoteError> {
        self.delete(&format!("/users/{id}")).await
    }

    pub async fn create_account(&self, spec: &AccountSpec) -> Result<NewAccount, RemoteError> {
        self.post("/accounts", spec).await
    }

    pub async fn update_account(
        &self,
        id: &str,
        spec: &AccountSpec,
    ) -> Result<Account, RemoteError> {
        self.put(&format!("/accounts/{id}"), spec).await
    }

    pub async fn delete_account(&self, id: &str) -> Result<(), RemoteError> {
        self.delete(&format!("/accounts/{id}")).await
    }

    pub async fn new_key(&self, account: &str) -> Result<NewKey, RemoteError> {
        self.post(&format!("/accounts/{account}/key"), &()).await
    }

    pub async fn new_subscription_token(&self, account: &str) -> Result<Account, RemoteError> {
        self.post(&format!("/accounts/{account}/subscription-token"), &())
            .await
    }

    /// Forget the traffic counted for an account, over all nodes.
    pub async fn reset_account_usage(&self, account: &str) -> Result<Account, RemoteError> {
        self.post(&format!("/accounts/{account}/usage/reset"), &())
            .await
    }

    /// Forget the traffic counted on a node.
    pub async fn reset_node_usage(&self, node: &str) -> Result<Node, RemoteError> {
        self.post(&format!("/nodes/{node}/usage/reset"), &()).await
    }

    /// Freeze the server for moving it to another machine, and get everything it keeps.
    pub async fn export_migration(&self) -> Result<MigrationBundle, RemoteError> {
        self.post("/migration/export", &())
            .await
            .map_err(|e| too_old(e, &tr!("the open vpn-server"), &update_hint()))
    }

    /// Take over what another server exported.
    pub async fn import_migration(
        &self,
        spec: &MigrationImport,
    ) -> Result<MigrationImported, RemoteError> {
        self.post("/migration/import", spec).await.map_err(|e| {
            too_old(
                e,
                &tr!("the vpn-server on the new machine"),
                &tr!("install a newer version there"),
            )
        })
    }

    /// Record that the server moved to `moved_to`.
    pub async fn complete_migration(&self, moved_to: &str) -> Result<Migration, RemoteError> {
        let spec = MigrationComplete {
            moved_to: moved_to.to_string(),
        };
        self.post("/migration/complete", &spec).await
    }

    /// Unfreeze a server that was exported.
    pub async fn cancel_migration(&self) -> Result<(), RemoteError> {
        self.post("/migration/cancel", &()).await
    }

    /// Clear a server that moved away off its machine; with `protocols`, the protocols of its
    /// own machine's node first.
    pub async fn uninstall_migrated(
        &self,
        protocols: bool,
    ) -> Result<MigrationUninstalled, RemoteError> {
        self.post("/migration/uninstall", &MigrationUninstall { protocols })
            .await
            .map_err(|e| too_old(e, &tr!("the old vpn-server"), &update_hint()))
    }
}

/// How to update the open server, for messages saying it is too old.
fn update_hint() -> String {
    tr!("update it first (Home page: Update to, or Update over SSH for old servers)")
}

/// A 404 from a `/migration` endpoint: `server` is too old to have it; `fix` says what to do.
fn too_old(e: RemoteError, server: &str, fix: &str) -> RemoteError {
    match e {
        RemoteError::Api { status: 404, body } if body.error == codes::NOT_FOUND => {
            RemoteError::Other(tr!("{server} is too old to move servers: {fix}"))
        }
        other => other,
    }
}

/// The server's 404 for a path it has no route for (not for a missing node or protocol): it
/// is older than the endpoint, so it is too old to do `what`. Such a server predates
/// translated messages, so its message is always the English one.
fn missing_endpoint(e: RemoteError, what: &str) -> RemoteError {
    match e {
        RemoteError::Api { status: 404, body }
            if body.error == codes::NOT_FOUND && body.message == "endpoint not found" =>
        {
            RemoteError::Other(tr!(
                "the open vpn-server is too old to {what}: {}",
                update_hint()
            ))
        }
        other => other,
    }
}

pub(crate) async fn send<I>(
    io: I,
    request: Request<Full<Bytes>>,
    endpoint: &str,
) -> Result<(StatusCode, Bytes), RemoteError>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| failed(endpoint, &e))?;
    // Drives the connection; ends when the response is read and the sender dropped.
    tokio::spawn(async move {
        // korsai-ignore[silent-error]: a failed connection also fails `send_request` or the body read waiting on it, which return the error
        let _ = conn.await;
    });
    let response = sender
        .send_request(request)
        .await
        .map_err(|e| failed(endpoint, &e))?;
    let status = response.status();
    let body = response
        .into_body()
        .collect()
        .await
        .map_err(|e| failed(endpoint, &e))?
        .to_bytes();
    Ok((status, body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_endpoint_only_rewrites_unrouted_paths() {
        let api = |message: &str| RemoteError::Api {
            status: 404,
            body: ErrorBody {
                error: codes::NOT_FOUND.into(),
                message: message.into(),
                node: None,
                endpoint: None,
                fingerprint: None,
            },
        };
        let old = missing_endpoint(api("endpoint not found"), "show protocol configs");
        assert!(
            old.to_string().contains("too old to show protocol configs"),
            "{old}"
        );
        let gone = missing_endpoint(api("protocol not found"), "show protocol configs");
        assert_eq!(gone.to_string(), api("protocol not found").to_string());
    }

    #[test]
    fn says_where_a_name_led() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let addrs = [
            a("203.0.113.10:8443"),
            a("203.0.113.10:8443"),
            a("[2001:db8::1]:8443"),
        ];
        assert_eq!(
            located("vpn.example.com:8443", "vpn.example.com", &addrs),
            "vpn.example.com:8443 (203.0.113.10, 2001:db8::1)"
        );
        assert_eq!(
            located("203.0.113.10:8443", "203.0.113.10", &addrs[..1]),
            "203.0.113.10:8443"
        );
        assert_eq!(located("h:1", "h", &[]), "h:1");
    }

    #[test]
    fn names_the_causes() {
        #[derive(Debug)]
        struct Outer(std::io::Error);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("connection error")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let io = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset by peer");
        assert_eq!(causes(&Outer(io)), "connection error: reset by peer");
        let plain = std::io::Error::other("refused");
        assert_eq!(causes(&plain), "refused");
    }

    /// A port nobody listens on: the error names the address it tried.
    #[tokio::test]
    async fn a_refused_connection_names_the_address() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let url = format!("https://localhost:{port}");
        let err = Client::new(&url, "vpns_x", &BTreeMap::new())
            .unwrap()
            .me()
            .await
            .unwrap_err();
        let text = err.to_string();
        assert!(text.starts_with(&format!("localhost:{port} (")), "{text}");
        assert!(text.contains("127.0.0.1") || text.contains("::1"), "{text}");
    }

    #[test]
    fn parses_urls() {
        let u = ServerUrl::parse("https://203.0.113.10:8443").unwrap();
        assert_eq!(
            (u.https, u.host.as_str(), u.port),
            (true, "203.0.113.10", 8443)
        );
        assert_eq!(u.base(), "https://203.0.113.10:8443");
        let u = ServerUrl::parse("vpn.example.com").unwrap();
        assert_eq!((u.https, u.port), (true, 443));
        let u = ServerUrl::parse("http://[2001:db8::1]:8080/vpn/").unwrap();
        assert_eq!(
            (u.https, u.host.as_str(), u.port),
            (false, "2001:db8::1", 8080)
        );
        assert_eq!(u.prefix, "/vpn");
        assert_eq!(u.endpoint(), "[2001:db8::1]:8080");
        assert_eq!(u.base(), "http://[2001:db8::1]:8080/vpn");
        assert!(ServerUrl::parse("ftp://x").is_err());
        assert!(ServerUrl::parse("https://:8443").is_err());
        assert!(ServerUrl::parse("https://h:99999").is_err());
        assert!(Client::new("https://h:1", "  ", &BTreeMap::new()).is_err());
        assert!(Client::new("http://203.0.113.10:80", "vpns_x", &BTreeMap::new()).is_err());
        assert!(Client::new("http://127.0.0.1:8080", "vpns_x", &BTreeMap::new()).is_ok());
    }

    /// Against a real `vpn-server` on localhost, with its self-signed certificate.
    #[tokio::test]
    async fn talks_to_a_real_server() {
        let dir = tempfile::tempdir().unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let data = vpn_server::config::DataDir(dir.path().to_path_buf());
        let init = vpn_server::daemon::init(
            &data,
            &vpn_server::daemon::InitOptions {
                listen: Some(format!("127.0.0.1:{port}").parse().unwrap()),
                hosts: vec!["127.0.0.1".into()],
                ..Default::default()
            },
        )
        .unwrap();
        tokio::spawn(vpn_server::daemon::serve(data));
        let url = format!("https://127.0.0.1:{port}");
        let key = init.key.unwrap();
        let mut known = BTreeMap::new();

        // Wait for it to listen; the first answer is about the unknown certificate.
        let mut first = None;
        for _ in 0..50 {
            match Client::new(&url, &key, &known).unwrap().me().await {
                Err(RemoteError::Other(_)) => tokio::time::sleep(Duration::from_millis(100)).await,
                other => {
                    first = Some(other);
                    break;
                }
            }
        }
        let Some(Err(RemoteError::UnknownCert {
            endpoint,
            fingerprint,
        })) = first
        else {
            panic!("expected an unknown certificate, got {first:?}")
        };
        assert_eq!(Some(fingerprint.clone()), init.fingerprint);
        assert_eq!(endpoint, format!("127.0.0.1:{port}"));

        known.insert(endpoint.clone(), "SHA256:wrong".into());
        let changed = Client::new(&url, &key, &known).unwrap().me().await;
        assert!(
            matches!(changed, Err(RemoteError::CertChanged { .. })),
            "{changed:?}"
        );

        known.insert(endpoint, fingerprint);
        let client = Client::new(&url, &key, &known).unwrap();
        let snapshot = client.snapshot().await.unwrap();
        assert_eq!(snapshot.me.account.name, "admin");
        assert!(snapshot.nodes.is_empty());
        assert_eq!(snapshot.accounts.len(), 1);
        // A new server makes DNS records, once it has a provider.
        assert_eq!(snapshot.dns, Some(Dns { provider: None }));

        let created = client
            .create_account(&AccountSpec {
                name: "alice".into(),
                admin: false,
                nodes: vec![],
                limit: None,
            })
            .await
            .unwrap();
        let alice = Client::new(&url, &created.key, &known).unwrap();
        assert_eq!(alice.snapshot().await.unwrap().me.account.name, "alice");
        let err = alice.delete_account(&created.account.id).await.unwrap_err();
        assert!(matches!(err, RemoteError::Api { status: 403, .. }), "{err}");
        client.delete_account(&created.account.id).await.unwrap();

        let bad = Client::new(&url, "vpns_nope", &known)
            .unwrap()
            .me()
            .await
            .unwrap_err();
        assert!(
            bad.to_string().starts_with("the server rejected the key"),
            "{bad}"
        );
    }

    /// A real `vpn-server` on a free localhost port, answering; its URL, admin key and
    /// certificate pin.
    async fn real_server(dir: &std::path::Path) -> (String, String, BTreeMap<String, String>) {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let data = vpn_server::config::DataDir(dir.to_path_buf());
        let init = vpn_server::daemon::init(
            &data,
            &vpn_server::daemon::InitOptions {
                listen: Some(format!("127.0.0.1:{port}").parse().unwrap()),
                hosts: vec!["127.0.0.1".into()],
                ..Default::default()
            },
        )
        .unwrap();
        tokio::spawn(vpn_server::daemon::serve(data));
        let url = format!("https://127.0.0.1:{port}");
        let known = BTreeMap::from([(format!("127.0.0.1:{port}"), init.fingerprint.unwrap())]);
        let key = init.key.unwrap();
        for _ in 0..50 {
            match Client::new(&url, &key, &known).unwrap().me().await {
                Err(RemoteError::Other(_)) => tokio::time::sleep(Duration::from_millis(100)).await,
                _ => break,
            }
        }
        (url, key, known)
    }

    /// What the app's "Move to another machine" does once vpn-server runs on the new machine.
    #[tokio::test]
    async fn moves_between_real_servers() {
        use vpn_server::api::{MigrationImport, MigrationState};
        let (a, b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (old_url, old_key, mut known) = real_server(a.path()).await;
        let (new_url, new_key, new_known) = real_server(b.path()).await;
        known.extend(new_known);
        let old = Client::new(&old_url, &old_key, &known).unwrap();
        let new = Client::new(&new_url, &new_key, &known).unwrap();
        let alice = old
            .create_account(&AccountSpec {
                name: "alice".into(),
                admin: false,
                nodes: vec![],
                limit: None,
            })
            .await
            .unwrap();

        let bundle = old.export_migration().await.unwrap();
        let me = old.me().await.unwrap();
        assert_eq!(
            me.server.migration.map(|m| m.state),
            Some(MigrationState::Migrating)
        );
        let frozen = old.delete_account(&alice.account.id).await.unwrap_err();
        assert!(
            matches!(&frozen, RemoteError::Api { status: 409, body } if body.error == codes::MOVED),
            "{frozen}"
        );
        // A failed import leaves the old server to be unfrozen.
        let mut broken = bundle.clone();
        broken.state = serde_json::json!({ "accounts": [] });
        let spec = |bundle| MigrationImport {
            bundle,
            local_node: None,
            replace: false,
        };
        assert!(new.import_migration(&spec(broken)).await.is_err());
        old.cancel_migration().await.unwrap();
        assert_eq!(old.me().await.unwrap().server.migration, None);

        let bundle = old.export_migration().await.unwrap();
        let imported = new.import_migration(&spec(bundle)).await.unwrap();
        assert_eq!(imported.accounts, 2);
        old.complete_migration(&new_url).await.unwrap();
        let moved = old.me().await.unwrap().server.migration.unwrap();
        assert_eq!(moved.moved_to.as_deref(), Some(new_url.as_str()));
        // The old keys open the new server.
        let snapshot = old.with_key(&old_key).snapshot().await.unwrap();
        assert!(snapshot.me.server.migration.is_some());
        let there = Client::new(&new_url, &old_key, &known).unwrap();
        assert_eq!(there.snapshot().await.unwrap().accounts.len(), 2);
        assert!(new.me().await.is_err(), "its own key is gone");
        let alice_there = Client::new(&new_url, &alice.key, &known).unwrap();
        assert_eq!(alice_there.me().await.unwrap().account.name, "alice");
    }
}
