// SPDX-License-Identifier: Apache-2.0
//! Transport abstraction: direct TCP, tailnet TCP, SOCKS5 UDP (media only).
//!
//! The RFB control channel is a byte stream. `Transport` hands back a pair of
//! async read/write halves so the session can own them independently.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// How to reach the remote host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportKind {
    /// Direct TCP (LAN, or when the system VPN already routes the tailnet).
    Tcp,
    /// TCP through the embedded tsnet node (`tailscale_dial`).
    Tailscale,
}

/// A connected byte-stream transport.
pub struct Connection {
    pub reader: Box<dyn AsyncRead + Unpin + Send>,
    pub writer: Box<dyn AsyncWrite + Unpin + Send>,
}

/// Errors from establishing a transport.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("could not connect to {host}:{port}: {source}")]
    Connect {
        host: String,
        port: u16,
        source: io::Error,
    },
    #[error("connection timed out after {0:?}")]
    Timeout(Duration),
    #[error("transport not available: {0}")]
    Unavailable(String),
}

/// Connect to `host:port` over the given transport kind.
pub async fn connect(
    kind: &TransportKind,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Connection, TransportError> {
    match kind {
        TransportKind::Tcp => connect_tcp(host, port, timeout).await,
        TransportKind::Tailscale => Err(TransportError::Unavailable(
            "embedded tsnet transport lands in Phase 3".into(),
        )),
    }
}

async fn connect_tcp(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Connection, TransportError> {
    let addr = format!("{host}:{port}");
    let stream = match tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
        Err(_) => return Err(TransportError::Timeout(timeout)),
        Ok(Err(source)) => {
            return Err(TransportError::Connect {
                host: host.into(),
                port,
                source,
            });
        }
        Ok(Ok(s)) => s,
    };
    // Interactive remote desktop: latency matters more than packet efficiency.
    let _ = stream.set_nodelay(true);
    let (reader, writer) = stream.into_split();
    Ok(Connection {
        reader: Box::new(reader),
        writer: Box::new(writer),
    })
}
