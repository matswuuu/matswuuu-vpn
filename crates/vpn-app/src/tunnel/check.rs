//! Checking that a connection that just came up carries traffic: a core can run, and a TUN
//! be up, while nothing gets through to the server (wrong keys, the server down or blocked).
//! Until a plain HTTP request through it gets an answer, the connection isn't "connected".

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::Instant;
use vpn_i18n::tr;

use super::config::LocalSocks;

/// How long a new connection has to carry traffic.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(10);

/// How this app's own traffic reaches the internet through a connection.
#[derive(Debug, Clone)]
pub enum Probe {
    /// Like everything else on the device: through the TUN.
    #[cfg_attr(target_os = "android", allow(dead_code))]
    Direct,
    /// Through the core's local SOCKS inbound (Android, where the VPN leaves out this app).
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    Socks(LocalSocks),
    /// Not at all, but starting the connection already saw the server answer (AmneziaWG on
    /// Android, which leaves out this app: the handshake with the server).
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    Checked,
}

/// An HTTP endpoint that answers anyone.
#[derive(Debug, Clone, Copy)]
pub struct Target {
    pub host: &'static str,
    pub port: u16,
    pub path: &'static str,
}

/// Connectivity checks of big providers; any one answering is enough.
const TARGETS: &[Target] = &[
    Target {
        host: "cp.cloudflare.com",
        port: 80,
        path: "/generate_204",
    },
    Target {
        host: "connectivitycheck.gstatic.com",
        port: 80,
        path: "/generate_204",
    },
];

/// Wait up to [`CHECK_TIMEOUT`] for traffic to go through the connection.
pub async fn traffic(probe: &Probe) -> Result<(), String> {
    traffic_to(probe, TARGETS, CHECK_TIMEOUT).await
}

async fn traffic_to(probe: &Probe, targets: &[Target], timeout: Duration) -> Result<(), String> {
    if matches!(probe, Probe::Checked) {
        return Ok(());
    }
    let deadline = Instant::now() + timeout;
    let mut last = tr!("nothing answered");
    loop {
        match tokio::time::timeout_at(deadline, any(probe, targets)).await {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => last = e,
            Err(_) => break,
        }
        // Failed fast (the proxy not ready yet, a reset): try again shortly.
        let retry = Instant::now() + Duration::from_millis(500);
        if retry >= deadline {
            break;
        }
        tokio::time::sleep_until(retry).await;
    }
    Err(tr!(
        "connected, but no traffic went through in {} s ({last})",
        timeout.as_secs()
    ))
}

/// Request every target at once: `Ok` once one answers, else the first error.
async fn any(probe: &Probe, targets: &[Target]) -> Result<(), String> {
    let mut set = JoinSet::new();
    for &target in targets {
        let probe = probe.clone();
        set.spawn(vpn_i18n::scoped(
            async move { request(&probe, target).await },
        ));
    }
    let mut first = None;
    while let Some(result) = set.join_next().await {
        match result {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(e)) => {
                first.get_or_insert(e);
            }
            Err(e) => {
                first.get_or_insert(e.to_string());
            }
        }
    }
    Err(first.unwrap_or_else(|| tr!("nothing to check against")))
}

/// One HTTP request; any HTTP answer means traffic went through.
async fn request(probe: &Probe, t: Target) -> Result<(), String> {
    let mut stream = match probe {
        Probe::Direct => TcpStream::connect((t.host, t.port))
            .await
            .map_err(|e| format!("{}: {e}", t.host))?,
        Probe::Socks(socks) => socks_connect(socks, t.host, t.port).await?,
        Probe::Checked => return Ok(()),
    };
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n",
        t.path, t.host
    );
    let mut head = [0u8; 5];
    let answered = async {
        stream.write_all(req.as_bytes()).await?;
        stream.read_exact(&mut head).await
    };
    match answered.await {
        Ok(_) if &head == b"HTTP/" => Ok(()),
        Ok(_) => Err(tr!("{}: not an HTTP answer", t.host)),
        Err(e) => Err(format!("{}: {e}", t.host)),
    }
}

/// A connection to `host:port` through the SOCKS5 inbound, with its login (RFC 1928, 1929).
pub(crate) async fn socks_connect(
    s: &LocalSocks,
    host: &str,
    port: u16,
) -> Result<TcpStream, String> {
    let io = |e: std::io::Error| tr!("the core's SOCKS inbound: {e}");
    let mut t = TcpStream::connect(("127.0.0.1", s.port))
        .await
        .map_err(io)?;
    // Version 5, one method: username/password.
    t.write_all(&[5, 1, 2]).await.map_err(io)?;
    let mut reply = [0u8; 2];
    t.read_exact(&mut reply).await.map_err(io)?;
    if reply != [5, 2] {
        return Err(tr!("the core's SOCKS inbound wants no password"));
    }
    let mut auth = vec![1, len(&s.user)?];
    auth.extend(s.user.as_bytes());
    auth.push(len(&s.pass)?);
    auth.extend(s.pass.as_bytes());
    t.write_all(&auth).await.map_err(io)?;
    t.read_exact(&mut reply).await.map_err(io)?;
    if reply[1] != 0 {
        return Err(tr!("the core's SOCKS inbound refused the login"));
    }
    // CONNECT to a domain name.
    let mut req = vec![5, 1, 0, 3, len(host)?];
    req.extend(host.as_bytes());
    req.extend(port.to_be_bytes());
    t.write_all(&req).await.map_err(io)?;
    let mut head = [0u8; 4];
    t.read_exact(&mut head).await.map_err(io)?;
    if head[1] != 0 {
        return Err(tr!(
            "{host}: the core couldn't connect (SOCKS reply {})",
            head[1]
        ));
    }
    // The bound address, unused.
    let rest = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut n = [0u8; 1];
            t.read_exact(&mut n).await.map_err(io)?;
            usize::from(n[0]) + 2
        }
        _ => return Err(tr!("the core's SOCKS inbound answered garbage")),
    };
    let mut skip = vec![0u8; rest];
    t.read_exact(&mut skip).await.map_err(io)?;
    Ok(t)
}

fn len(s: &str) -> Result<u8, String> {
    u8::try_from(s.len()).map_err(|_| tr!("{s:?} is too long for SOCKS"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// A local HTTP server answering every request with 204.
    async fn http_server() -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await;
                });
            }
        });
        port
    }

    fn local(port: u16) -> Target {
        Target {
            host: "127.0.0.1",
            port,
            path: "/generate_204",
        }
    }

    #[tokio::test]
    async fn an_answer_is_traffic() {
        let port = http_server().await;
        traffic_to(&Probe::Direct, &[local(port)], Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn silence_times_out() {
        // Accepts (like a TUN does) but never answers.
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let _keep = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                held.push(s);
            }
        });
        let started = std::time::Instant::now();
        let err = traffic_to(&Probe::Direct, &[local(port)], Duration::from_secs(1))
            .await
            .unwrap_err();
        assert!(err.contains("no traffic went through in 1 s"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// A SOCKS5 server checking the login and relaying to `127.0.0.1:{target port}`.
    async fn socks_server(socks: LocalSocks) -> u16 {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut b = [0u8; 3];
            c.read_exact(&mut b).await.unwrap();
            assert_eq!(b, [5, 1, 2]);
            c.write_all(&[5, 2]).await.unwrap();
            let mut v = [0u8; 2];
            c.read_exact(&mut v).await.unwrap();
            let mut user = vec![0u8; v[1].into()];
            c.read_exact(&mut user).await.unwrap();
            let mut n = [0u8; 1];
            c.read_exact(&mut n).await.unwrap();
            let mut pass = vec![0u8; n[0].into()];
            c.read_exact(&mut pass).await.unwrap();
            let ok = user == socks.user.as_bytes() && pass == socks.pass.as_bytes();
            c.write_all(&[1, u8::from(!ok)]).await.unwrap();
            let mut head = [0u8; 5];
            c.read_exact(&mut head).await.unwrap();
            assert_eq!(head[..4], [5, 1, 0, 3]);
            let mut host = vec![0u8; usize::from(head[4]) + 2];
            c.read_exact(&mut host).await.unwrap();
            let port = u16::from_be_bytes([host[host.len() - 2], host[host.len() - 1]]);
            let mut up = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            c.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
        });
        port
    }

    #[tokio::test]
    async fn through_socks() {
        let http = http_server().await;
        let mut socks = LocalSocks::new(0);
        socks.port = socks_server(socks.clone()).await;
        traffic_to(&Probe::Socks(socks), &[local(http)], Duration::from_secs(2))
            .await
            .unwrap();
    }
}
