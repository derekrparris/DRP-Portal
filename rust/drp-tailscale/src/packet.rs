// SPDX-License-Identifier: Apache-2.0
//! A UDP packet socket bound to a chosen port inside the tsnet userspace
//! netstack (`tailscale_listen_packet`, a DRP Portal patch to libtailscale).
//!
//! Why: Apple's Screen Sharing media stack binds connected UDP sockets to the
//! viewer's media port (5900 audio, 5901 video), so the viewer's UDP source
//! port must equal the media port. The SOCKS5 UDP ASSOCIATE path picks an
//! ephemeral port and the Mac answers ICMP port-unreachable.
//!
//! Datagrams are framed over an `AF_LOCAL/SOCK_STREAM` socketpair (macOS caps
//! `AF_UNIX` datagrams at 2048 bytes):
//! `byte[16] remote IP || u16_be remote port || u32_be payload length || payload`.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::FromRawFd;

use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::Mutex;

use crate::ffi;
use crate::node::{Node, TailscaleError};

/// Header length on the packet socketpair: 16-byte IP + 2-byte port + 4-byte length.
const HEADER_LEN: usize = 16 + 2 + 4;
/// Largest payload accepted from the Go side.
const MAX_PAYLOAD: usize = 1 << 20;

/// The C-side socketpair end wrapped in an async stream.
pub struct PacketSocket {
    reader: Mutex<ReadHalf<tokio::net::UnixStream>>,
    writer: Mutex<WriteHalf<tokio::net::UnixStream>>,
}

impl PacketSocket {
    /// Bind a UDP port inside the tsnet node's netstack.
    ///
    /// `network` is `"udp4"`/`"udp6"`, `addr` is `"<tailnet-ip>:<port>"`.
    pub fn bind(node: &Node, network: &str, addr: &str) -> Result<Self, TailscaleError> {
        let sd = node.raw_handle()?;
        let network = std::ffi::CString::new(network)
            .map_err(|_| TailscaleError::Lib("network contains NUL".into()))?;
        let addr = std::ffi::CString::new(addr)
            .map_err(|_| TailscaleError::Lib("addr contains NUL".into()))?;
        let mut fd: ffi::TailscaleConn = -1;
        let rc =
            unsafe { ffi::tailscale_listen_packet(sd, network.as_ptr(), addr.as_ptr(), &mut fd) };
        if rc != 0 {
            return Err(TailscaleError::Lib(format!(
                "listen_packet: {}",
                node.last_error()
            )));
        }
        if fd < 0 {
            return Err(TailscaleError::Lib(
                "listen_packet: libtailscale returned an invalid fd".into(),
            ));
        }
        // SAFETY: tailscale_listen_packet returned a fresh, owned fd.
        let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let std_stream = std::os::unix::net::UnixStream::from(owned);
        std_stream.set_nonblocking(true)?;
        let stream = tokio::net::UnixStream::from_std(std_stream)?;
        let (reader, writer) = tokio::io::split(stream);
        Ok(Self {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
        })
    }

    /// Send one datagram to `target` from the bound source port.
    pub async fn send_to(&self, target: SocketAddr, payload: &[u8]) -> io::Result<()> {
        let ip16: [u8; 16] = match target.ip() {
            IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
            IpAddr::V6(v6) => v6.octets(),
        };
        let mut frame = Vec::with_capacity(HEADER_LEN + payload.len());
        frame.extend_from_slice(&ip16);
        frame.extend_from_slice(&target.port().to_be_bytes());
        frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        frame.extend_from_slice(payload);
        // Hold the lock across the whole write so framed datagrams never interleave.
        let mut guard = self.writer.lock().await;
        guard.write_all(&frame).await?;
        guard.flush().await
    }

    /// Receive one datagram, returning its source address and payload length.
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(SocketAddr, usize)> {
        // Hold the reader lock across header + payload so frames never interleave.
        let mut guard = self.reader.lock().await;
        let mut header = [0u8; HEADER_LEN];
        guard.read_exact(&mut header).await?;
        let mut ip = [0u8; 16];
        ip.copy_from_slice(&header[0..16]);
        let v6 = Ipv6Addr::from(ip);
        let port = u16::from_be_bytes([header[16], header[17]]);
        let addr = if let Some(v4) = v6.to_ipv4_mapped() {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::from(v4.octets())), port)
        } else {
            SocketAddr::new(IpAddr::V6(v6), port)
        };
        let len = u32::from_be_bytes([header[18], header[19], header[20], header[21]]) as usize;
        if len > MAX_PAYLOAD {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("packet length {len} exceeds {MAX_PAYLOAD}"),
            ));
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            guard.read_exact(&mut payload).await?;
        }
        let n = len.min(buf.len());
        buf[..n].copy_from_slice(&payload[..n]);
        Ok((addr, n))
    }
}
