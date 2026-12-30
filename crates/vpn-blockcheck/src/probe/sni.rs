//! The SNI test: a TLS connection to known hosts with the target's name, then a download from
//! them. Hosts in Russia ("whitelist" hosts) are normally reachable, so a handshake cut there
//! means the name is blocked by SNI; foreign hosting ("blacklist" hosts) is throttled after a
//! few kilobytes unless the name is on the network's whitelist.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;

/// Each step's (connecting, the handshake, each read) time limit.
const STEP_TIMEOUT: Duration = Duration::from_secs(3);
/// A download that gets this far got through.
const MIN_DATA: u32 = 65_536;

/// Whether a host is normally reachable from Russia.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKind {
    /// In Russia: reachable unless the name is blocked.
    Whitelist,
    /// Foreign hosting: throttled unless the name is whitelisted.
    Blacklist,
}

/// A control host: a speed test server that sends a file whatever the name.
struct ControlHost {
    id: &'static str,
    ip: IpAddr,
    kind: HostKind,
    path: &'static str,
}

/// Cheburcheck's hosts.
const HOSTS: &[ControlHost] = &[
    ControlHost {
        // hil-speed.hetzner.com
        id: "hil-hetzner",
        ip: IpAddr::V4(Ipv4Addr::new(5, 78, 7, 195)),
        kind: HostKind::Blacklist,
        path: "/100MB.bin",
    },
    ControlHost {
        // hil.proof.ovh.us
        id: "hil-ovh",
        ip: IpAddr::V4(Ipv4Addr::new(51, 81, 154, 196)),
        kind: HostKind::Blacklist,
        path: "/files/1Mb.dat",
    },
    ControlHost {
        // sbg.proof.ovh.net
        id: "sbg-ovh",
        ip: IpAddr::V4(Ipv4Addr::new(51, 91, 75, 40)),
        kind: HostKind::Blacklist,
        path: "/files/1Mb.dat",
    },
    ControlHost {
        // speedtest.frankfurt.linode.com
        id: "fra-akamai",
        ip: IpAddr::V4(Ipv4Addr::new(139, 162, 130, 8)),
        kind: HostKind::Blacklist,
        path: "/100MB-frankfurt.bin",
    },
    ControlHost {
        // speedtest.london.linode.com
        id: "lon-akamai",
        ip: IpAddr::V4(Ipv4Addr::new(176, 58, 107, 39)),
        kind: HostKind::Blacklist,
        path: "/100MB-london.bin",
    },
    ControlHost {
        // speedtest.selectel.ru
        id: "msk1-selectel",
        ip: IpAddr::V4(Ipv4Addr::new(188, 93, 16, 211)),
        kind: HostKind::Whitelist,
        path: "/10MB",
    },
    ControlHost {
        // speedtest-backend01.foxfordschool.com
        id: "msk2-selectel",
        ip: IpAddr::V4(Ipv4Addr::new(31, 128, 51, 92)),
        kind: HostKind::Whitelist,
        path: "/api/download?bytes=100000",
    },
];

/// How far a connection to a control host got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Evidence {
    /// No TCP connection.
    ConnectionError,
    /// Connected, but the TLS handshake failed or timed out.
    ClientHello,
    /// The download stalled after `bytes`.
    DataTimeout { bytes: u32 },
    /// The download got through.
    Good,
}

/// A control host's result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostProbe {
    pub id: String,
    pub kind: HostKind,
    pub evidence: Evidence,
}

/// The hosts of `kinds` with the name `sni`, at once; `None` if they take longer than
/// `budget`.
pub(crate) async fn check(
    sni: &str,
    kinds: &[HostKind],
    budget: Duration,
) -> Option<Vec<HostProbe>> {
    let mut probes = JoinSet::new();
    for host in HOSTS.iter().filter(|h| kinds.contains(&h.kind)) {
        let sni = sni.to_string();
        probes.spawn(async move {
            HostProbe {
                id: host.id.to_string(),
                kind: host.kind,
                evidence: probe_host(host, &sni).await,
            }
        });
    }
    let mut results = timeout(budget, probes.join_all()).await.ok()?;
    // In the hosts' order, whichever finished first.
    results.sort_by_key(|r| HOSTS.iter().position(|h| h.id == r.id));
    Some(results)
}

async fn probe_host(host: &ControlHost, sni: &str) -> Evidence {
    let Ok(Ok(tcp)) = timeout(STEP_TIMEOUT, TcpStream::connect((host.ip, 443))).await else {
        return Evidence::ConnectionError;
    };
    let Ok(name) = ServerName::try_from(sni.to_string()) else {
        return Evidence::ConnectionError;
    };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map(|b| {
        b.dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyCertificate))
            .with_no_client_auth()
    });
    let Ok(config) = config else {
        return Evidence::ConnectionError;
    };
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    // A TLS alert or a reset counts as a cut handshake, like a timeout.
    let Ok(Ok(mut tls)) = timeout(STEP_TIMEOUT, connector.connect(name, tcp)).await else {
        return Evidence::ClientHello;
    };
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {sni}\r\nUser-Agent: matswuuu-vpn\r\nRange: bytes=0-{}\r\nConnection: close\r\n\r\n",
        host.path,
        MIN_DATA - 1
    );
    if !matches!(
        timeout(STEP_TIMEOUT, tls.write_all(request.as_bytes())).await,
        Ok(Ok(()))
    ) {
        return Evidence::ClientHello;
    }
    let mut body = BodyCounter::default();
    let mut chunk = Vec::with_capacity(8192);
    loop {
        chunk.clear();
        match timeout(STEP_TIMEOUT, tls.read_buf(&mut chunk)).await {
            Ok(Ok(read)) if read > 0 => {
                body.add(&chunk);
                if body.received >= MIN_DATA {
                    return Evidence::Good;
                }
            }
            // The end, an error or a stall.
            _ => {
                return if body.received >= MIN_DATA {
                    Evidence::Good
                } else {
                    Evidence::DataTimeout {
                        bytes: body.received,
                    }
                };
            }
        }
    }
}

/// Counts the bytes of an HTTP response's body: what comes after its headers.
#[derive(Default)]
struct BodyCounter {
    headers: Vec<u8>,
    in_body: bool,
    received: u32,
}

impl BodyCounter {
    fn add(&mut self, chunk: &[u8]) {
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        if self.in_body {
            self.received = self.received.saturating_add(count(chunk.len()));
            return;
        }
        self.headers.extend_from_slice(chunk);
        if let Some(end) = self.headers.windows(4).position(|w| w == b"\r\n\r\n") {
            self.in_body = true;
            let body = self.headers.len().saturating_sub(end + 4);
            self.received = self.received.saturating_add(count(body));
            self.headers = Vec::new();
        }
    }
}

/// Accepts any certificate: the hosts are reached by address under another name; only how
/// far the connection gets matters.
#[derive(Debug)]
struct AnyCertificate;

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_only_the_body() {
        let mut body = BodyCounter::default();
        body.add(b"HTTP/1.1 206 Partial Content\r\nContent-");
        assert_eq!(body.received, 0);
        body.add(b"Length: 10\r\n\r\n12345");
        assert_eq!(body.received, 5);
        body.add(b"67890");
        assert_eq!(body.received, 10);
    }
}
