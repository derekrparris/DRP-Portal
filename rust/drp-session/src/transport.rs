// SPDX-License-Identifier: Apache-2.0
//! Transport abstraction: direct TCP, tailnet TCP, SOCKS5 UDP (media only).
//!
//! The RFB control channel is a byte stream. `Transport` hands back a pair of
//! async read/write halves so the session can own them independently.

use std::io;
use std::sync::{OnceLock, RwLock};
use std::time::Duration;

use drp_tailscale::Node;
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
    /// The remote address the TCP connection reached (for direct UDP media
    /// legs, which go to the same host on the media ports). `None` for the
    /// tailnet transport, whose peer is only known by name inside tsnet.
    pub peer: Option<std::net::SocketAddr>,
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
    #[error("tailnet dial failed: {0}")]
    Tailscale(String),
}

/// The process-wide tsnet node used by `TransportKind::Tailscale`.
///
/// The node is app-global (ADR-0004): the TailscaleManager in the FFI layer
/// installs it once and sessions dial through it. Without one,
/// `TransportKind::Tailscale` fails with `Unavailable`.
static TAILSCALE_NODE: OnceLock<RwLock<Option<Node>>> = OnceLock::new();

fn tailscale_slot() -> &'static RwLock<Option<Node>> {
    TAILSCALE_NODE.get_or_init(|| RwLock::new(None))
}

/// Install (or replace) the process-wide tsnet node.
pub fn set_tailscale_node(node: Node) {
    if let Ok(mut slot) = tailscale_slot().write() {
        *slot = Some(node);
    }
}

/// Remove the process-wide tsnet node.
pub fn clear_tailscale_node() {
    if let Ok(mut slot) = tailscale_slot().write() {
        *slot = None;
    }
}

/// The currently installed tsnet node, if any.
pub fn tailscale_node() -> Option<Node> {
    tailscale_slot().read().ok().and_then(|slot| slot.clone())
}

/// The loopback SOCKS5 + LocalAPI address of the embedded tsnet node, if a
/// node is installed and its loopback listener is up.
pub fn tailscale_loopback() -> Option<drp_tailscale::Loopback> {
    tailscale_node()?.loopback().ok()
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
        TransportKind::Tailscale => connect_tailscale(host, port, timeout).await,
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
    let peer = stream.peer_addr().ok();
    let (reader, writer) = stream.into_split();
    Ok(Connection {
        reader: Box::new(reader),
        writer: Box::new(writer),
        peer,
    })
}

async fn connect_tailscale(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Connection, TransportError> {
    let node = tailscale_node().ok_or_else(|| {
        TransportError::Unavailable("no embedded Tailscale node is running".into())
    })?;
    let stream = match tokio::time::timeout(timeout, node.dial_tcp(host, port)).await {
        Err(_) => return Err(TransportError::Timeout(timeout)),
        Ok(Err(e)) => return Err(TransportError::Tailscale(e.to_string())),
        Ok(Ok(s)) => s,
    };
    let (reader, writer) = tokio::io::split(stream);
    Ok(Connection {
        reader: Box::new(reader),
        writer: Box::new(writer),
        peer: None,
    })
}
