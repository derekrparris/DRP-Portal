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
    reader: Mutex<PacketReader>,
    writer: Mutex<WriteHalf<tokio::net::UnixStream>>,
}

struct PacketReader {
    reader: ReadHalf<tokio::net::UnixStream>,
    /// Bytes read from the socket that have not yet been returned as a frame.
    /// Kept across calls so a cancelled `recv_from` does not lose a partial
    /// header or payload.
    buf: Vec<u8>,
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
            reader: Mutex::new(PacketReader {
                reader,
                buf: Vec::with_capacity(HEADER_LEN + 2048),
            }),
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
    /// Cancel-safe: partial frames stay buffered inside the socket.
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(SocketAddr, usize)> {
        // Hold the reader lock across header + payload so frames never interleave.
        let mut guard = self.reader.lock().await;
        loop {
            if let Some((addr, start, total)) = parse_frame(&guard.buf)? {
                let len = total - start;
                let n = len.min(buf.len());
                buf[..n].copy_from_slice(&guard.buf[start..start + n]);
                guard.buf.drain(..total);
                return Ok((addr, n));
            }
            let mut tmp = [0u8; 16 * 1024];
            let read = guard.reader.read(&mut tmp).await?;
            if read == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "packet socket closed",
                ));
            }
            guard.buf.extend_from_slice(&tmp[..read]);
        }
    }
}

/// Parse the frame header at the start of `buf`: `Ok(None)` when more bytes
/// are needed, otherwise `(source, payload_start, frame_end)`.
fn parse_frame(buf: &[u8]) -> io::Result<Option<(SocketAddr, usize, usize)>> {
    if buf.len() < HEADER_LEN {
        return Ok(None);
    }
    let mut ip = [0u8; 16];
    ip.copy_from_slice(&buf[0..16]);
    let v6 = Ipv6Addr::from(ip);
    let port = u16::from_be_bytes([buf[16], buf[17]]);
    let addr = if let Some(v4) = v6.to_ipv4_mapped() {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(v4.octets())), port)
    } else {
        SocketAddr::new(IpAddr::V6(v6), port)
    };
    let len = u32::from_be_bytes([buf[18], buf[19], buf[20], buf[21]]) as usize;
    if len > MAX_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("packet length {len} exceeds {MAX_PAYLOAD}"),
        ));
    }
    let total = HEADER_LEN + len;
    if buf.len() < total {
        return Ok(None);
    }
    Ok(Some((addr, HEADER_LEN, total)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(ip: [u8; 16], port: u16, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&ip);
        out.extend_from_slice(&port.to_be_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn parse_frame_waits_for_complete_header_and_payload() {
        let ip = [0u8; 10]
            .into_iter()
            .chain([0xff, 0xff, 100, 64, 0, 1])
            .collect::<Vec<_>>();
        let ip: [u8; 16] = ip.try_into().unwrap();
        let full = frame(ip, 5901, b"hello");
        assert!(parse_frame(&full[..HEADER_LEN - 1]).unwrap().is_none());
        assert!(parse_frame(&full[..HEADER_LEN + 2]).unwrap().is_none());
        let (addr, start, total) = parse_frame(&full).unwrap().expect("complete frame");
        assert_eq!(addr.port(), 5901);
        assert_eq!(&full[start..total], b"hello");
    }

    #[test]
    fn parse_frame_rejects_oversized_payload() {
        let mut header = vec![0u8; HEADER_LEN];
        header[18..22].copy_from_slice(&((MAX_PAYLOAD + 1) as u32).to_be_bytes());
        let err = parse_frame(&header).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
