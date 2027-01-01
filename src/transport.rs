//! Zero-Custom-Crypto Local & External-TLS-Offload Transport Layer (`#![forbid(unsafe_code)]`).
//!
//! Nullplane intentionally does **not** implement hand-rolled TLS, AEAD, or asymmetric
//! cryptography. All 7 protocol firewalls operate over local loopback (`127.0.0.1`), `0600` Unix
//! domain sockets, stdio, or WireGuard, and delegate external/internet-facing TLS 1.3 and FIPS
//! 140-3 mTLS strictly to audited terminators (Envoy, Caddy, Nginx, HAProxy) via `--tls-offload`
//! (`PROXY Protocol v2` over `0600` UDS).

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

/// Canonical architectural message emitted fail-closed if a user requests removed built-in TLS.
pub const BUILTIN_TLS_REMOVED_MSG: &str = "Nullplane intentionally does not bundle hand-rolled TLS or asymmetric cryptography. Bind on loopback/WireGuard, or terminate TLS externally on an audited terminator (Envoy, Caddy, Nginx, or HAProxy FIPS 140-3) via --tls-offload (PROXY Protocol v2 over 0600 UDS).";

/// Transport configuration passed to Nullplane's 7 local protocol listeners.
///
/// External TLS termination is handled out-of-process via `--tls-offload` (`PROXY Protocol v2`
/// over a `0600` Unix domain socket) or loopback/WireGuard, eliminating all custom TLS code.
#[derive(Clone, Default, Debug)]
pub struct TlsTransportConfig {}

/// Unified local TCP transport stream (`TCP_NODELAY`, bounded timeouts, non-blocking EOF probe).
pub enum GuardStream {
    Plain(TcpStream),
}

impl GuardStream {
    /// Wraps an accepted local client `TcpStream` with `TCP_NODELAY` enabled.
    pub fn accept_client(stream: TcpStream) -> Result<Self, String> {
        let _ = stream.set_nodelay(true);
        Ok(Self::Plain(stream))
    }

    /// Connects to an upstream TCP endpoint with a bounded connect timeout and `TCP_NODELAY`.
    pub fn connect_upstream(addr: &str, timeout: Duration) -> Result<Self, String> {
        let sock_addr = addr
            .to_socket_addrs()
            .map_err(|e| format!("resolve upstream {addr}: {e}"))?
            .next()
            .ok_or_else(|| format!("no socket address resolved for upstream {addr}"))?;
        let stream = TcpStream::connect_timeout(&sock_addr, timeout)
            .map_err(|e| format!("connect upstream {addr}: {e}"))?;
        let _ = stream.set_nodelay(true);
        Ok(Self::Plain(stream))
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Self::Plain(s) => s.peer_addr(),
        }
    }

    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_read_timeout(dur),
        }
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_write_timeout(dur),
        }
    }

    pub fn set_nodelay(&self, nodelay: bool) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_nodelay(nodelay),
        }
    }

    /// Non-blocking check returning `true` if the peer has closed/reset the underlying TCP socket.
    pub fn is_peer_closed_nonblocking(&self) -> bool {
        let Self::Plain(sock) = self;
        if sock.set_nonblocking(true).is_err() {
            return false;
        }
        let mut b = [0u8; 1];
        let closed = match sock.peek(&mut b) {
            Ok(0) => true,
            Ok(_) => false,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => false,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => false,
            Err(_) => true,
        };
        let _ = sock.set_nonblocking(false);
        closed
    }

    /// Human-readable transport descriptor logged at listener startup.
    pub fn transport_label(_tls: &TlsTransportConfig) -> String {
        "local-plain (use --tls-offload behind Envoy/Caddy/Nginx/HAProxy or WireGuard for external TLS)".to_string()
    }

    #[allow(dead_code)]
    pub fn shutdown(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.shutdown(Shutdown::Both),
        }
    }
}

impl Read for GuardStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
        }
    }
}

impl Write for GuardStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
        }
    }
}
