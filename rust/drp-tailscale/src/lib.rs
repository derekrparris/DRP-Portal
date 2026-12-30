// SPDX-License-Identifier: Apache-2.0
//! Safe wrapper over libtailscale: an embedded tsnet node for DRP Portal.
//!
//! - [`node::Node`] — node lifecycle (`new`, `start`, `status`, `wait_running`,
//!   `dial_tcp`, `loopback`, `close`).
//! - [`status`] — parsed `tailscale_status_json` (backend state, auth URL,
//!   tailnet IPs, peers).
//! - [`socks5`] — RFC 1928/1929 client for the loopback proxy, including UDP
//!   ASSOCIATE (the media path).
//! - [`ffi`] — the raw `extern "C"` declarations from `tailscale.h`.
//!
//! The libtailscale archive is linked by `build.rs` from
//! `apple/Packages/DRPTailscale/Binaries/Tailscale.xcframework`.

pub mod ffi;
pub mod node;
pub mod packet;
pub mod socks5;
pub mod status;

pub use node::{Loopback, Node, NodeConfig, TailscaleError};
pub use packet::PacketSocket;
pub use status::{BackendState, Peer, Status};

/// Default SOCKS5 username for the tsnet loopback proxy.
pub const SOCKS5_USERNAME: &str = "tsnet";

/// Probe the loopback listener with a blocking TCP connect (2 s timeout).
///
/// Synchronous variant for callers that are not on a tokio runtime (e.g. a
/// UniFFI method). Returns `false` for a stale/unreachable listener.
pub fn probe_loopback_blocking(addr: &str) -> bool {
    let Ok(parsed) = addr.parse::<std::net::SocketAddr>() else {
        return false;
    };
    std::net::TcpStream::connect_timeout(&parsed, std::time::Duration::from_secs(2)).is_ok()
}

/// Probe the loopback listener with a TCP connect.
///
/// On iOS the OS can reclaim the loopback listener while the process is
/// suspended, leaving the address permanently stale. Call this on foreground;
/// if it returns `false`, close and recreate the node (the identity persists
/// in the state directory, so no re-login is needed).
pub async fn probe_loopback(addr: &str) -> bool {
    matches!(
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::net::TcpStream::connect(addr),
        )
        .await,
        Ok(Ok(_))
    )
}
