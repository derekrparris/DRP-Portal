// SPDX-License-Identifier: Apache-2.0
//! Minimal RFC 1928/1929 SOCKS5 client for tsnet's loopback proxy.
//!
//! tsnet exposes a SOCKS5 proxy on the loopback TCP listener from
//! `tailscale_loopback` (username `tsnet`, password = `proxy_cred`). It
//! implements both CONNECT (TCP) and UDP ASSOCIATE (the media path: UDP
//! datagram boundaries survive, unlike `tailscale_dial("udp", …)` which is
//! stream-framed).
//!
//! UDP request/response datagrams are framed:
//! ```text
//! +-----+------+------+----------+----------+----------+
//! | RSV | FRAG | ATYP | DST.ADDR | DST.PORT |   DATA   |
//! +-----+------+------+----------+----------+----------+
//! |  2  |  1   |  1   | Variable |    2     | Variable |
//! +-----+------+------+----------+----------+----------+
//! ```

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::node::Loopback;

const VER: u8 = 0x05;
const METHOD_NO_AUTH: u8 = 0x00;
const METHOD_USER_PASS: u8 = 0x02;
const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Errors from the SOCKS5 client.
#[derive(Debug, thiserror::Error)]
pub enum Socks5Error {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("socks5: server rejected auth methods (0x{0:02x})")]
    NoAcceptableAuth(u8),
    #[error("socks5: authentication failed (status 0x{0:02x})")]
    AuthFailed(u8),
    #[error("socks5: request failed (reply 0x{0:02x}: {1})")]
    RequestFailed(u8, &'static str),
    #[error("socks5: protocol error: {0}")]
    Protocol(String),
    #[error("socks5: invalid address: {0}")]
    Address(String),
}

fn reply_text(code: u8) -> &'static str {
    match code {
        0x00 => "succeeded",
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown reply",
    }
}

/// A destination address for SOCKS5 requests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Target {
    pub fn parse(host: &str, port: u16) -> Result<Self, Socks5Error> {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            Ok(Target::Ip(SocketAddr::new(ip, port)))
        } else if host.is_empty() {
            Err(Socks5Error::Address("empty host".into()))
        } else {
            Ok(Target::Domain(host.to_string(), port))
        }
    }

    /// Encode ATYP + DST.ADDR + DST.PORT.
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), Socks5Error> {
        match self {
            Target::Ip(SocketAddr::V4(a)) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&a.ip().octets());
                out.extend_from_slice(&a.port().to_be_bytes());
            }
            Target::Ip(SocketAddr::V6(a)) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&a.ip().octets());
                out.extend_from_slice(&a.port().to_be_bytes());
            }
            Target::Domain(name, port) => {
                let bytes = name.as_bytes();
                if bytes.len() > 255 {
                    return Err(Socks5Error::Address("domain name too long".into()));
                }
                out.push(ATYP_DOMAIN);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
        }
        Ok(())
    }
}

/// Read ATYP + BND.ADDR + BND.PORT from a SOCKS5 reply.
async fn read_reply_addr<R: AsyncReadExt + Unpin>(r: &mut R) -> Result<SocketAddr, Socks5Error> {
    let atyp = r.read_u8().await?;
    match atyp {
        ATYP_IPV4 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b).await?;
            let port = r.read_u16().await?;
            Ok(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(b), port)))
        }
        ATYP_IPV6 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b).await?;
            let port = r.read_u16().await?;
            Ok(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(b),
                port,
                0,
                0,
            )))
        }
        ATYP_DOMAIN => {
            let len = r.read_u8().await? as usize;
            let mut b = vec![0u8; len];
            r.read_exact(&mut b).await?;
            let _port = r.read_u16().await?;
            Err(Socks5Error::Protocol(format!(
                "domain bind address not supported: {}",
                String::from_utf8_lossy(&b)
            )))
        }
        other => Err(Socks5Error::Protocol(format!(
            "unknown address type 0x{other:02x}"
        ))),
    }
}

/// Perform the SOCKS5 greeting + username/password auth on an open TCP stream.
async fn authenticate(stream: &mut TcpStream, cred: &Loopback) -> Result<(), Socks5Error> {
    // Greeting: VER, NMETHODS, METHODS (offer no-auth and user/pass).
    stream
        .write_all(&[VER, 2, METHOD_NO_AUTH, METHOD_USER_PASS])
        .await?;
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await?;
    if reply[0] != VER {
        return Err(Socks5Error::Protocol(format!(
            "bad greeting version 0x{:02x}",
            reply[0]
        )));
    }
    match reply[1] {
        METHOD_NO_AUTH => return Ok(()),
        METHOD_USER_PASS => {}
        other => return Err(Socks5Error::NoAcceptableAuth(other)),
    }
    // RFC 1929 username/password sub-negotiation.
    let user = b"tsnet";
    let pass = cred.proxy_cred.as_bytes();
    if pass.len() > 255 {
        return Err(Socks5Error::Protocol("proxy credential too long".into()));
    }
    let mut msg = Vec::with_capacity(3 + user.len() + pass.len());
    msg.push(0x01);
    msg.push(user.len() as u8);
    msg.extend_from_slice(user);
    msg.push(pass.len() as u8);
    msg.extend_from_slice(pass);
    stream.write_all(&msg).await?;
    let mut auth = [0u8; 2];
    stream.read_exact(&mut auth).await?;
    if auth[1] != 0x00 {
        return Err(Socks5Error::AuthFailed(auth[1]));
    }
    Ok(())
}

/// Send a SOCKS5 request and read the reply header, returning the bound address.
async fn request(
    stream: &mut TcpStream,
    cmd: u8,
    target: &Target,
) -> Result<SocketAddr, Socks5Error> {
    let mut req = Vec::with_capacity(4 + 262);
    req.push(VER);
    req.push(cmd);
    req.push(0x00);
    target.encode(&mut req)?;
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 3];
    stream.read_exact(&mut hdr).await?;
    if hdr[0] != VER {
        return Err(Socks5Error::Protocol(format!(
            "bad reply version 0x{:02x}",
            hdr[0]
        )));
    }
    if hdr[1] != 0x00 {
        return Err(Socks5Error::RequestFailed(hdr[1], reply_text(hdr[1])));
    }
    read_reply_addr(stream).await
}

/// Open a TCP connection through the loopback SOCKS5 proxy (CONNECT).
pub async fn connect_tcp(
    loopback: &Loopback,
    host: &str,
    port: u16,
) -> Result<TcpStream, Socks5Error> {
    let mut stream = TcpStream::connect(&loopback.addr).await?;
    let _ = stream.set_nodelay(true);
    authenticate(&mut stream, loopback).await?;
    let target = Target::parse(host, port)?;
    request(&mut stream, CMD_CONNECT, &target).await?;
    Ok(stream)
}

/// A UDP association through the loopback SOCKS5 proxy.
///
/// Keep the association (and its TCP control connection) alive for as long as
/// datagrams are sent: the association terminates when the TCP connection
/// closes (RFC 1928). One association can address any number of destinations
/// (e.g. UDP 5900 audio and 5901 video on the same Mac).
pub struct UdpAssociation {
    udp: UdpSocket,
    relay: SocketAddr,
    _control: TcpStream,
}

impl UdpAssociation {
    /// Establish a UDP ASSOCIATE session.
    pub async fn open(loopback: &Loopback) -> Result<Self, Socks5Error> {
        let mut control = TcpStream::connect(&loopback.addr).await?;
        authenticate(&mut control, loopback).await?;
        // The client address/port in the request is advisory (RFC 1928: the
        // server may ignore it). Use 0.0.0.0:0.
        let target = Target::Ip(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));
        let relay = request(&mut control, CMD_UDP_ASSOCIATE, &target).await?;
        // If the server returns an unspecified address, the relay is on the
        // same host as the proxy listener.
        let relay = if relay.ip().is_unspecified() {
            let proxy_addr: SocketAddr = loopback
                .addr
                .parse()
                .map_err(|e| Socks5Error::Protocol(format!("proxy address: {e}")))?;
            SocketAddr::new(proxy_addr.ip(), relay.port())
        } else {
            relay
        };

        // Bind on the same address family as the relay, ephemeral port.
        let bind = match relay {
            SocketAddr::V4(_) => "0.0.0.0:0",
            SocketAddr::V6(_) => "[::]:0",
        };
        let udp = UdpSocket::bind(bind).await?;
        Ok(Self {
            udp,
            relay,
            _control: control,
        })
    }

    /// Local address the datagrams are sent from.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    /// The relay address the datagrams go to.
    pub fn relay_addr(&self) -> SocketAddr {
        self.relay
    }

    /// Send a datagram to `target` through the association.
    pub async fn send_to(&self, target: &Target, data: &[u8]) -> Result<usize, Socks5Error> {
        let mut packet = Vec::with_capacity(4 + 262 + data.len());
        packet.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV, RSV, FRAG=0
        target.encode(&mut packet)?;
        packet.extend_from_slice(data);
        self.udp.send_to(&packet, self.relay).await?;
        Ok(data.len())
    }

    /// Receive a datagram, returning its source and payload.
    pub async fn recv_from(&self, buf: &mut [u8]) -> Result<(Target, usize), Socks5Error> {
        let n = self.udp.recv(buf).await?;
        let (target, offset) = parse_udp_header(&buf[..n])?;
        let payload_len = n - offset;
        buf.copy_within(offset..n, 0);
        Ok((target, payload_len))
    }
}

/// Parse the SOCKS5 UDP request header, returning the target and the offset of
/// the payload.
pub fn parse_udp_header(packet: &[u8]) -> Result<(Target, usize), Socks5Error> {
    if packet.len() < 4 {
        return Err(Socks5Error::Protocol("udp packet too short".into()));
    }
    if packet[0] != 0 || packet[1] != 0 {
        return Err(Socks5Error::Protocol("udp reserved bytes not zero".into()));
    }
    if packet[2] != 0 {
        return Err(Socks5Error::Protocol(format!(
            "fragmented udp packets not supported (frag={})",
            packet[2]
        )));
    }
    let mut pos = 3;
    let atyp = packet[pos];
    pos += 1;
    let target = match atyp {
        ATYP_IPV4 => {
            if packet.len() < pos + 4 + 2 {
                return Err(Socks5Error::Protocol("truncated ipv4 udp header".into()));
            }
            let mut b = [0u8; 4];
            b.copy_from_slice(&packet[pos..pos + 4]);
            pos += 4;
            let port = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
            pos += 2;
            Target::Ip(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(b), port)))
        }
        ATYP_IPV6 => {
            if packet.len() < pos + 16 + 2 {
                return Err(Socks5Error::Protocol("truncated ipv6 udp header".into()));
            }
            let mut b = [0u8; 16];
            b.copy_from_slice(&packet[pos..pos + 16]);
            pos += 16;
            let port = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
            pos += 2;
            Target::Ip(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(b),
                port,
                0,
                0,
            )))
        }
        ATYP_DOMAIN => {
            if packet.len() < pos + 1 {
                return Err(Socks5Error::Protocol("truncated domain udp header".into()));
            }
            let len = packet[pos] as usize;
            pos += 1;
            if packet.len() < pos + len + 2 {
                return Err(Socks5Error::Protocol("truncated domain udp header".into()));
            }
            let name = String::from_utf8_lossy(&packet[pos..pos + len]).into_owned();
            pos += len;
            let port = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
            pos += 2;
            Target::Domain(name, port)
        }
        other => {
            return Err(Socks5Error::Protocol(format!(
                "unknown address type 0x{other:02x}"
            )));
        }
    };
    Ok((target, pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_header_roundtrip_ipv4() {
        let target = Target::Ip(SocketAddr::V4(SocketAddrV4::new(
            Ipv4Addr::new(100, 64, 0, 1),
            5901,
        )));
        let mut pkt = vec![0, 0, 0];
        target.encode(&mut pkt).unwrap();
        pkt.extend_from_slice(b"hello");
        let (parsed, off) = parse_udp_header(&pkt).unwrap();
        assert_eq!(parsed, target);
        assert_eq!(&pkt[off..], b"hello");
    }

    #[test]
    fn udp_header_roundtrip_ipv6() {
        let target = Target::Ip(SocketAddr::V6(SocketAddrV6::new(
            "fd7a:115c:a1e0::1".parse().unwrap(),
            5900,
            0,
            0,
        )));
        let mut pkt = vec![0, 0, 0];
        target.encode(&mut pkt).unwrap();
        pkt.extend_from_slice(b"audio");
        let (parsed, off) = parse_udp_header(&pkt).unwrap();
        assert_eq!(parsed, target);
        assert_eq!(&pkt[off..], b"audio");
    }

    #[test]
    fn udp_header_roundtrip_domain() {
        let target = Target::Domain("mac-studio.tailnet.ts.net".into(), 5901);
        let mut pkt = vec![0, 0, 0];
        target.encode(&mut pkt).unwrap();
        pkt.extend_from_slice(&[1, 2, 3]);
        let (parsed, off) = parse_udp_header(&pkt).unwrap();
        assert_eq!(parsed, target);
        assert_eq!(&pkt[off..], &[1, 2, 3]);
    }

    #[test]
    fn udp_header_rejects_frag_and_short() {
        assert!(parse_udp_header(&[0, 0]).is_err());
        assert!(parse_udp_header(&[0, 0, 1, 1, 0, 0, 0, 0, 0, 0]).is_err());
        assert!(parse_udp_header(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn target_parse_ip_vs_domain() {
        assert!(matches!(
            Target::parse("100.64.0.1", 5900).unwrap(),
            Target::Ip(_)
        ));
        assert!(matches!(
            Target::parse("mac-studio.tailnet.ts.net", 5900).unwrap(),
            Target::Domain(_, 5900)
        ));
        assert!(Target::parse("", 5900).is_err());
    }

    #[test]
    fn request_failed_message_is_descriptive() {
        let e = Socks5Error::RequestFailed(0x05, reply_text(0x05));
        assert!(e.to_string().contains("connection refused"));
    }
}
