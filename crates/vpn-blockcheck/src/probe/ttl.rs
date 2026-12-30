//! TCP connections whose segments leave with a limited TTL, for the DPI probes: the timings,
//! a ClientHello sent by hand, and the sockets.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use socket2::{Domain, Protocol, SockRef, Socket, Type};

pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a router has to answer a TTL-limited segment.
pub(super) const HOP_TIMEOUT: Duration = Duration::from_secs(1);

/// A TLS ClientHello for `sni`, as bytes to send by hand.
pub(super) fn client_hello(sni: &str) -> io::Result<Vec<u8>> {
    let name = ServerName::try_from(sni.to_string())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "not a DNS name"))?;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let mut connection =
        rustls::ClientConnection::new(Arc::new(config), name).map_err(io::Error::other)?;
    let mut hello = Vec::new();
    connection.write_tls(&mut hello)?;
    if hello.is_empty() {
        return Err(io::Error::other("rustls did not produce a ClientHello"));
    }
    Ok(hello)
}

/// Set the TTL (hop limit) of `tcp`'s segments.
pub(super) fn set_ttl(tcp: &TcpStream, target: SocketAddr, ttl: u8) -> io::Result<()> {
    let socket = SockRef::from(tcp);
    match target {
        SocketAddr::V4(_) => socket.set_ttl_v4(u32::from(ttl)),
        SocketAddr::V6(_) => socket.set_unicast_hops_v6(u32::from(ttl)),
    }
}

/// A TCP connection to `target` bound first, so its port is known even if connecting fails.
pub(super) fn connect_with_port(
    target: SocketAddr,
    timeout: Duration,
) -> (Option<u16>, io::Result<TcpStream>) {
    let (domain, unspecified) = if target.is_ipv4() {
        (Domain::IPV4, IpAddr::V4(Ipv4Addr::UNSPECIFIED))
    } else {
        (Domain::IPV6, IpAddr::V6(Ipv6Addr::UNSPECIFIED))
    };
    let socket = match Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .and_then(|s| s.bind(&SocketAddr::new(unspecified, 0).into()).map(|()| s))
    {
        Ok(socket) => socket,
        Err(e) => return (None, Err(e)),
    };
    let port = socket
        .local_addr()
        .ok()
        .and_then(|a| a.as_socket())
        .map(|a| a.port());
    let connected = socket
        .connect_timeout(&target.into(), timeout)
        .map(|()| socket.into());
    (port, connected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn makes_a_client_hello() {
        let hello = client_hello("example.com").unwrap();
        // A TLS handshake record.
        assert_eq!(hello.first(), Some(&22));
        assert!(hello.windows(11).any(|w| w == b"example.com"));
        assert!(client_hello("not a name").is_err());
    }
}
