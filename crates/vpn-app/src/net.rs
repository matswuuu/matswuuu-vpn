//! Measuring the network: TCP round-trips and one HTTP exchange over the route in use, for
//! the ping and speed test commands. When a VPN connection is up, the probe sends it through
//! the VPN (a TUN on the desktop, the core's SOCKS inbound on Android).

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Frame, SizeHint};
use hyper::{Method, Request};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use vpn_i18n::tr;

use crate::tunnel::check::Probe;

/// How long connecting may take before the test gives up.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// `host` as something to connect to (IPv6 without brackets).
fn host_of(host: &str) -> &str {
    vpn_api::bare_host(host)
}

/// A TCP connection to `host:port`, over `probe`.
async fn connect(probe: &Probe, host: &str, port: u16) -> Result<TcpStream, String> {
    let host = host_of(host);
    match probe {
        Probe::Socks(socks) => crate::tunnel::check::socks_connect(socks, host, port).await,
        // Over a TUN everything goes through the VPN by itself; with no proxy to use, directly.
        Probe::Direct => TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("{host}:{port}: {e}")),
    }
}

/// `d` in whole milliseconds, at least 1: a round-trip under a millisecond still shows.
pub fn millis(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX).max(1)
}

/// The best TCP round-trip to `host:port` over `probe` in `tries` attempts, in milliseconds.
// korsai-ignore[stringly-error]: `ping_connections` shows the message next to the connection, the speed test only keeps whether it worked; nothing tells failures apart
pub async fn ping(
    probe: &Probe,
    host: &str,
    port: u16,
    tries: usize,
    timeout: Duration,
) -> Result<u64, String> {
    let mut best: Option<Duration> = None;
    let mut last = tr!("nothing answered");
    for _ in 0..tries {
        let started = Instant::now();
        match tokio::time::timeout(timeout, connect(probe, host, port)).await {
            Ok(Ok(stream)) => {
                drop(stream);
                let took = started.elapsed();
                best = Some(best.map_or(took, |b| b.min(took)));
            }
            Ok(Err(e)) => last = e,
            Err(_) => last = tr!("{host}: no answer in time"),
        }
    }
    best.map(millis).ok_or(last)
}

/// `bytes` over `elapsed`, in megabits per second.
pub fn mbps(bytes: u64, elapsed: Duration) -> f64 {
    let seconds = elapsed.as_secs_f64().max(0.001);
    // Precision doesn't matter for a rate shown to a few digits.
    #[allow(clippy::cast_precision_loss)]
    let bits = bytes as f64 * 8.0;
    bits / seconds / 1_000_000.0
}

/// One HTTP request to make: where, how, and what to send.
pub struct Fetch<'a> {
    pub host: &'a str,
    pub port: u16,
    /// Over TLS (https).
    pub tls: bool,
    pub method: Method,
    /// The path and query, e.g. `/__down?bytes=1000`.
    pub path: &'a str,
    pub body: Bytes,
    /// Stop reading the answer after this long; what arrived by then counts.
    pub deadline: Duration,
    /// Called with the running count of bytes as the answer is read, or the body sent.
    pub progress: Option<Arc<dyn Fn(u64) + Send + Sync>>,
}

/// What an exchange got: its status, how many answer bytes arrived, and how long they took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exchange {
    pub status: u16,
    pub bytes: u64,
    pub elapsed: Duration,
    /// The whole answer arrived before the deadline.
    pub complete: bool,
}

/// Send `f` over `probe` and read the answer, counting its bytes.
// korsai-ignore[stringly-error]: its one caller, the speed test, shows the message as the result's `error`; nothing tells failures apart
pub async fn fetch(probe: &Probe, f: Fetch<'_>) -> Result<Exchange, String> {
    fetch_keeping(probe, f, 0).await.map(|(x, _)| x)
}

/// A small answer to read whole: a GET of `path` on `host`, its status and (up to `limit`
/// bytes of) its body, within `deadline` from sending it.
// korsai-ignore[stringly-error]: the IP check shows the message as a service's error, or tries the next lookup on any failure; nothing tells failures apart
pub async fn get(
    probe: &Probe,
    host: &str,
    port: u16,
    tls: bool,
    path: &str,
    deadline: Duration,
    limit: usize,
) -> Result<(u16, Vec<u8>), String> {
    let f = Fetch {
        host,
        port,
        tls,
        method: Method::GET,
        path,
        body: Bytes::new(),
        deadline,
        progress: None,
    };
    read_whole(probe, f, limit).await
}

/// `get`, but a POST of `body`, over plain HTTP.
// korsai-ignore[stringly-error]: its one caller, the route's geolocation, only notes the message next to the route; nothing tells failures apart
pub async fn post(
    probe: &Probe,
    host: &str,
    port: u16,
    path: &str,
    body: Bytes,
    deadline: Duration,
    limit: usize,
) -> Result<(u16, Vec<u8>), String> {
    let f = Fetch {
        host,
        port,
        tls: false,
        method: Method::POST,
        path,
        body,
        deadline,
        progress: None,
    };
    read_whole(probe, f, limit).await
}

/// `f`'s status and (up to `limit` bytes of) its answer, which must arrive whole.
async fn read_whole(probe: &Probe, f: Fetch<'_>, limit: usize) -> Result<(u16, Vec<u8>), String> {
    let host = f.host;
    let (x, body) = fetch_keeping(probe, f, limit).await?;
    if !x.complete {
        return Err(tr!("{host}: no answer in time", host = host_of(host)));
    }
    Ok((x.status, body))
}

/// `fetch`, keeping the first `keep` bytes of the answer.
async fn fetch_keeping(
    probe: &Probe,
    f: Fetch<'_>,
    keep: usize,
) -> Result<(Exchange, Vec<u8>), String> {
    let request = Request::builder()
        .method(f.method)
        .uri(f.path)
        .header(hyper::header::HOST, host_of(f.host))
        .header(hyper::header::USER_AGENT, "matswuuu-vpn")
        .header(hyper::header::ACCEPT, "*/*")
        .header(hyper::header::CONTENT_LENGTH, f.body.len())
        .body(UploadBody::new(f.body, f.progress.clone()))
        .map_err(|e| e.to_string())?;
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, connect(probe, f.host, f.port))
        .await
        .map_err(|_| tr!("{host}: no answer in time", host = host_of(f.host)))??;
    if f.tls {
        let tls = tls_connect(f.host, tcp).await?;
        exchange(TokioIo::new(tls), request, f.deadline, f.progress, keep).await
    } else {
        exchange(TokioIo::new(tcp), request, f.deadline, f.progress, keep).await
    }
}

/// The request body: plain, or reporting how much of it has been sent.
enum UploadBody {
    Plain(Full<Bytes>),
    Watched {
        body: Full<Bytes>,
        sent: u64,
        progress: Arc<dyn Fn(u64) + Send + Sync>,
    },
}

impl UploadBody {
    fn new(body: Bytes, progress: Option<Arc<dyn Fn(u64) + Send + Sync>>) -> Self {
        match progress {
            Some(progress) => Self::Watched {
                body: Full::new(body),
                sent: 0,
                progress,
            },
            None => Self::Plain(Full::new(body)),
        }
    }
}

impl hyper::body::Body for UploadBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Plain(body) => Pin::new(body).poll_frame(cx),
            Self::Watched {
                body,
                sent,
                progress,
            } => {
                let polled = Pin::new(body).poll_frame(cx);
                if let Poll::Ready(Some(Ok(frame))) = &polled {
                    if let Some(data) = frame.data_ref() {
                        *sent += data.len() as u64;
                        progress(*sent);
                    }
                }
                polled
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Plain(body) => body.is_end_stream(),
            Self::Watched { body, .. } => body.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Plain(body) => body.size_hint(),
            Self::Watched { body, .. } => body.size_hint(),
        }
    }
}

fn tls_config() -> Result<rustls::ClientConfig, String> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| tr!("TLS setup: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

async fn tls_connect(
    host: &str,
    tcp: TcpStream,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    let connector = tokio_rustls::TlsConnector::from(Arc::new(tls_config()?));
    let name =
        ServerName::try_from(host_of(host).to_string()).map_err(|e| format!("{host}: {e}"))?;
    connector
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS with {host}: {e}"))
}

/// One HTTP/1.1 exchange on `io`: the request goes out, then the answer is read for at most
/// `deadline`, counting the body bytes and reporting them to `progress`; its first `keep`
/// bytes are kept.
async fn exchange<I, B>(
    io: I,
    request: Request<B>,
    deadline: Duration,
    progress: Option<Arc<dyn Fn(u64) + Send + Sync>>,
    keep: usize,
) -> Result<(Exchange, Vec<u8>), String>
where
    I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        // korsai-ignore[silent-error]: a failed connection also fails `send_request` or the body read waiting on it, which return the error
        let _ = conn.await;
    });
    let started = Instant::now();
    let at = tokio::time::Instant::now() + deadline;
    let response = tokio::time::timeout_at(at, sender.send_request(request))
        .await
        .map_err(|_| tr!("the server did not answer in time"))?
        .map_err(|e| e.to_string())?;
    let status = response.status().as_u16();
    let mut body = response.into_body();
    let mut bytes = 0u64;
    let mut kept = Vec::new();
    let complete = loop {
        match tokio::time::timeout_at(at, body.frame()).await {
            Ok(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    bytes += data.len() as u64;
                    let room = keep.saturating_sub(kept.len());
                    kept.extend_from_slice(&data[..room.min(data.len())]);
                    if let Some(progress) = &progress {
                        progress(bytes);
                    }
                }
            }
            Ok(Some(Err(e))) => return Err(e.to_string()),
            // Done, or out of time: what arrived counts.
            Ok(None) => break true,
            Err(_) => break false,
        }
    };
    let x = Exchange {
        status,
        bytes,
        elapsed: started.elapsed(),
        complete,
    };
    Ok((x, kept))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A local HTTP server answering every request with `body`.
    async fn http_server(body: &'static [u8]) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = s.read(&mut buf).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = s.write_all(head.as_bytes()).await;
                    let _ = s.write_all(body).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn pings_a_listening_port() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let _ = listener.accept().await;
            }
        });
        let ms = ping(&Probe::Direct, "127.0.0.1", port, 3, Duration::from_secs(1))
            .await
            .unwrap();
        assert!(ms < 1000, "{ms}");
    }

    #[tokio::test]
    async fn a_closed_port_is_no_ping() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let err = ping(&Probe::Direct, "127.0.0.1", port, 2, Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(!err.is_empty());
    }

    #[tokio::test]
    async fn fetches_and_counts_the_answer() {
        let port = http_server(b"0123456789").await;
        let one = Fetch {
            host: "127.0.0.1",
            port,
            tls: false,
            method: Method::GET,
            path: "/",
            body: Bytes::new(),
            deadline: Duration::from_secs(2),
            progress: None,
        };
        let x = fetch(&Probe::Direct, one).await.unwrap();
        assert_eq!(x.status, 200);
        assert_eq!(x.bytes, 10);
        assert!(x.complete);
        assert!(x.elapsed < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn gets_the_answer_up_to_a_limit() {
        let port = http_server(b"0123456789").await;
        let get = |limit| {
            get(
                &Probe::Direct,
                "127.0.0.1",
                port,
                false,
                "/",
                Duration::from_secs(2),
                limit,
            )
        };
        assert_eq!(get(64).await.unwrap(), (200, b"0123456789".to_vec()));
        assert_eq!(get(4).await.unwrap(), (200, b"0123".to_vec()));
    }

    #[tokio::test]
    async fn reports_the_bytes_as_they_move() {
        use std::sync::atomic::{AtomicU64, Ordering};
        let port = http_server(b"0123456789").await;
        let read = Arc::new(AtomicU64::new(0));
        let seen = read.clone();
        let progress: Arc<dyn Fn(u64) + Send + Sync> = Arc::new(move |bytes| {
            seen.fetch_max(bytes, Ordering::Relaxed);
        });
        let x = fetch(
            &Probe::Direct,
            Fetch {
                host: "127.0.0.1",
                port,
                tls: false,
                method: Method::GET,
                path: "/",
                body: Bytes::new(),
                deadline: Duration::from_secs(2),
                progress: Some(progress),
            },
        )
        .await
        .unwrap();
        assert_eq!(x.bytes, 10);
        assert_eq!(read.load(Ordering::Relaxed), 10);
    }

    /// The real speed test server, over TLS, when this machine has internet:
    /// `cargo test -p vpn-app --lib net::tests::real -- --ignored`.
    #[tokio::test]
    #[ignore = "needs internet"]
    async fn real_speed_test_endpoints() {
        let probe = Probe::Direct;
        let down = fetch(
            &probe,
            Fetch {
                host: "speed.cloudflare.com",
                port: 443,
                tls: true,
                method: Method::GET,
                path: "/__down?bytes=100000",
                body: Bytes::new(),
                deadline: Duration::from_secs(20),
                progress: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(down.status, 200);
        assert_eq!(down.bytes, 100_000);
        let up = fetch(
            &probe,
            Fetch {
                host: "speed.cloudflare.com",
                port: 443,
                tls: true,
                method: Method::POST,
                path: "/__up",
                body: vec![0u8; 10_000].into(),
                deadline: Duration::from_secs(20),
                progress: None,
            },
        )
        .await
        .unwrap();
        assert!((200..300).contains(&up.status), "{}", up.status);
        assert!(
            ping(
                &probe,
                "speed.cloudflare.com",
                443,
                2,
                Duration::from_secs(5)
            )
            .await
            .unwrap()
                > 0
        );
    }

    #[test]
    fn rates_and_round_trips() {
        assert!((mbps(1_000_000, Duration::from_secs(1)) - 8.0).abs() < 1e-9);
        // No time at all still gives a number, not infinity.
        assert!(mbps(1000, Duration::ZERO).is_finite());
        assert_eq!(millis(Duration::from_micros(200)), 1);
        assert_eq!(millis(Duration::from_millis(42)), 42);
    }
}
