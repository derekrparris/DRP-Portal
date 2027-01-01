// SPDX-License-Identifier: Apache-2.0
//! Adaptive media session: the UDP legs that carry HEVC video and AAC-ELD
//! audio for Apple High Performance mode.
//!
//! Each leg is an SRTP flow (AES-256-CM + HMAC-SHA1-80) carrying:
//! - video: RTP payload type 100 (HEVC, Apple's RFC 7798 variant with DONL,
//!   four horizontal strips on four consecutive SSRCs) + rtcp-muxed SRTCP;
//! - audio: RTP payload type 101 (AAC-ELD, 48 kHz stereo, 480 samples/packet)
//!   + rtcp-muxed SRTCP.
//!
//! The receiver authenticates and decrypts each datagram with the key the
//! `0x1c` offer named for the server→viewer direction (`key2`), depacketizes
//! HEVC into complete access units (or emits AAC-ELD frames as they come), and
//! sends RTCP receiver reports and PLIs back on the viewer→server key (`key1`).
//!
//! Datagrams go either straight over UDP (`MediaUdpRoute::Direct`) or through
//! the tsnet loopback SOCKS5 proxy's UDP ASSOCIATE (`MediaUdpRoute::Socks5`).

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use drp_protocol::media::{
    HevcDepacketizer, PAYLOAD_AAC_ELD, PAYLOAD_HEVC, PushResult, ReorderBuffer, has_irap,
};
use drp_protocol::media_options::KeyPair;
use drp_protocol::srtp::{
    RtpHeader, SrtcpReceiver, SrtcpSender, SrtpError, SrtpReceiver, rtcp_pli, rtcp_receiver_report,
};
use drp_tailscale::Loopback;
use drp_tailscale::socks5::{Target, UdpAssociation};
use tokio::net::UdpSocket;

/// Largest UDP payload we read (UDP max is 65507).
const MAX_DATAGRAM: usize = 65536;

/// How to reach the Mac's UDP media ports.
#[derive(Clone)]
pub enum MediaUdpRoute {
    /// Direct UDP to `peer` (the host's resolved address).
    Direct { peer: SocketAddr },
    /// UDP through the embedded tsnet loopback SOCKS5 proxy (UDP ASSOCIATE).
    Socks5 { loopback: Loopback, host: String },
    /// UDP through the embedded tsnet node with the source port bound to the
    /// media port (`tailscale_listen_packet` patch). Apple's media stack binds
    /// connected UDP sockets to the viewer's media port, so this is the route
    /// that works over Tailscale.
    TailnetPacket {
        node: drp_tailscale::Node,
        host: String,
    },
}

impl std::fmt::Debug for MediaUdpRoute {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MediaUdpRoute::Direct { peer } => f.debug_struct("Direct").field("peer", peer).finish(),
            MediaUdpRoute::Socks5 { host, .. } => f
                .debug_struct("Socks5")
                .field("host", host)
                .field("loopback", &"<redacted>")
                .finish(),
            MediaUdpRoute::TailnetPacket { host, .. } => {
                f.debug_struct("TailnetPacket").field("host", host).finish()
            }
        }
    }
}

/// A datagram socket for one media leg.
enum MediaSocket {
    Udp(UdpSocket),
    Socks5 {
        assoc: UdpAssociation,
        target: Target,
    },
    TailnetPacket {
        sock: drp_tailscale::PacketSocket,
        target: SocketAddr,
    },
}

impl MediaSocket {
    async fn send(&self, data: &[u8]) -> io::Result<()> {
        match self {
            MediaSocket::Udp(sock) => {
                sock.send(data).await?;
                Ok(())
            }
            MediaSocket::Socks5 { assoc, target } => assoc
                .send_to(target, data)
                .await
                .map(|_| ())
                .map_err(|e| io::Error::other(e.to_string())),
            MediaSocket::TailnetPacket { sock, target } => sock.send_to(*target, data).await,
        }
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            MediaSocket::Udp(sock) => sock.recv(buf).await,
            MediaSocket::Socks5 { assoc, .. } => {
                let (_, n) = assoc
                    .recv_from(buf)
                    .await
                    .map_err(|e| io::Error::other(e.to_string()))?;
                Ok(n)
            }
            MediaSocket::TailnetPacket { sock, .. } => {
                let (_, n) = sock.recv_from(buf).await?;
                Ok(n)
            }
        }
    }
}

/// Errors from starting the media session.
#[derive(Debug, thiserror::Error)]
pub enum MediaError {
    #[error("io: {0}")]
    Io(#[from] io::Error),
    #[error("socks5: {0}")]
    Socks5(#[from] drp_tailscale::socks5::Socks5Error),
    #[error("media: {0}")]
    Other(String),
}

/// Events produced by the media receivers.
#[derive(Debug, Clone)]
pub enum MediaEvent {
    /// One complete HEVC access unit (NAL units in decoding order).
    VideoAccessUnit {
        nals: Vec<Vec<u8>>,
        timestamp: u32,
        ssrc: u32,
        don: Option<u16>,
        /// True when the access unit contains an IRAP (IDR) picture.
        irap: bool,
    },
    /// One AAC-ELD access unit (480 samples, 48 kHz stereo), as received.
    AudioFrame {
        data: Vec<u8>,
        timestamp: u32,
        ssrc: u32,
    },
    /// A media-leg error (SRTP failure, socket error).
    Error(String),
    /// No authenticated video packet arrived within the stall timeout after
    /// the media stream started (e.g. UDP blocked). The caller may fall back
    /// to the TCP framebuffer.
    Stalled(String),
}

/// Configuration for the media receivers.
#[derive(Clone)]
pub struct MediaSessionConfig {
    /// UDP port for audio (message 1's audio port, usually 5900).
    pub audio_port: u16,
    /// UDP port for video (message 1's video port, usually 5901).
    pub video_port: u16,
    /// Local UDP port to bind for audio. `None` = the same number as
    /// `audio_port` (what the Mac sends to). Tests on one host override it.
    pub audio_local_port: Option<u16>,
    /// Local UDP port to bind for video. `None` = `video_port`.
    pub video_local_port: Option<u16>,
    /// Audio master keys `(viewer→server, server→viewer)`.
    pub audio_keys: KeyPair,
    /// Video master keys `(viewer→server, server→viewer)` for the first video leg.
    pub video_keys: KeyPair,
    /// How to reach the Mac's UDP ports.
    pub route: MediaUdpRoute,
    /// True when the offer asked for four strips (Apple's DONL RTP layout);
    /// false for one picture of the whole display (stock RFC 7798).
    pub strips: bool,
}

/// Handle to the running media receivers.
pub struct MediaSession {
    events: Arc<Mutex<Vec<MediaEvent>>>,
    shutdown: Arc<AtomicBool>,
    refresh: Arc<AtomicBool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl MediaSession {
    /// Bind the UDP legs and start the receive loops.
    pub async fn start(config: MediaSessionConfig) -> Result<Self, MediaError> {
        let events = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let refresh = Arc::new(AtomicBool::new(false));
        let strips = config.strips;

        let audio_socket = open_socket(
            &config.route,
            config.audio_port,
            config.audio_local_port,
            None,
        )
        .await?;
        // The Mac sends each picture as one burst at link speed; a small
        // default receive buffer drops datagrams of a large keyframe.
        let video_socket = open_socket(
            &config.route,
            config.video_port,
            config.video_local_port,
            Some(VIDEO_RECEIVE_BUFFER),
        )
        .await?;

        let mut tasks = Vec::new();

        // Audio receive loop.
        {
            let events = Arc::clone(&events);
            let shutdown = Arc::clone(&shutdown);
            let srtp = SrtpReceiver::new(&config.audio_keys.1);
            let rtcp = SrtcpReceiver::new(&config.audio_keys.1);
            let sender = Arc::new(tokio::sync::Mutex::new(SrtcpSender::new(
                &config.audio_keys.0,
            )));
            tasks.push(tokio::spawn(async move {
                audio_loop(audio_socket, srtp, rtcp, sender, events, shutdown).await;
            }));
        }

        // Video receive loop.
        {
            let events = Arc::clone(&events);
            let shutdown = Arc::clone(&shutdown);
            let refresh = Arc::clone(&refresh);
            let srtp = SrtpReceiver::new(&config.video_keys.1);
            let rtcp = SrtcpReceiver::new(&config.video_keys.1);
            let sender = Arc::new(tokio::sync::Mutex::new(SrtcpSender::new(
                &config.video_keys.0,
            )));
            tasks.push(tokio::spawn(async move {
                video_loop(
                    video_socket,
                    srtp,
                    rtcp,
                    sender,
                    events,
                    shutdown,
                    strips,
                    refresh,
                )
                .await;
            }));
        }

        Ok(Self {
            events,
            shutdown,
            refresh,
            tasks,
        })
    }

    /// Ask the Mac's encoder for a fresh picture (RTCP PLI).
    pub fn request_keyframe(&self) {
        self.refresh.store(true, Ordering::Relaxed);
    }

    /// Drain queued media events.
    pub fn drain_events(&self) -> Vec<MediaEvent> {
        self.events
            .lock()
            .map(|mut e| std::mem::take(&mut *e))
            .unwrap_or_default()
    }

    /// Stop the receive loops.
    pub fn stop(&self) {
        self.shutdown.store(true, Ordering::SeqCst);
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for MediaSession {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// Open one media socket: a connected UDP socket bound to the port the Mac
/// named (direct), or a SOCKS5 UDP association (tailnet).
///
/// The Mac sends to the same port numbers on the viewer's address, so the
/// direct socket binds `0.0.0.0:<port>` with `SO_REUSEADDR`/`SO_REUSEPORT`
/// (another session on this host can share the port; the connected peer
/// demultiplexes) and connects to `peer:<port>`.
/// Receive buffer asked for on the video UDP socket (4 MB).
const VIDEO_RECEIVE_BUFFER: usize = 4 << 20;

async fn open_socket(
    route: &MediaUdpRoute,
    port: u16,
    local_port: Option<u16>,
    recv_buffer: Option<usize>,
) -> Result<MediaSocket, MediaError> {
    match route {
        MediaUdpRoute::Direct { peer } => {
            let bind_ip: std::net::IpAddr = if peer.is_ipv4() {
                std::net::Ipv4Addr::UNSPECIFIED.into()
            } else {
                std::net::Ipv6Addr::UNSPECIFIED.into()
            };
            let at = SocketAddr::new(bind_ip, local_port.unwrap_or(port));
            let to = SocketAddr::new(peer.ip(), port);
            let socket = socket2::Socket::new(
                socket2::Domain::for_address(at),
                socket2::Type::DGRAM,
                Some(socket2::Protocol::UDP),
            )?;
            socket.set_reuse_address(true)?;
            #[cfg(unix)]
            socket.set_reuse_port(true)?;
            if let Some(size) = recv_buffer {
                // Best effort: the OS may cap it (e.g. net.core.rmem_max on Linux).
                if let Err(e) = socket.set_recv_buffer_size(size) {
                    log::warn!("could not set UDP receive buffer to {size}: {e}");
                }
            }
            socket.bind(&at.into())?;
            socket.connect(&to.into())?;
            socket.set_nonblocking(true)?;
            let sock = UdpSocket::from_std(socket.into())?;
            Ok(MediaSocket::Udp(sock))
        }
        MediaUdpRoute::Socks5 { loopback, host } => {
            let assoc = UdpAssociation::open(loopback).await?;
            let target = Target::parse(host, port)
                .map_err(|e| MediaError::Other(format!("socks5 target: {e}")))?;
            Ok(MediaSocket::Socks5 { assoc, target })
        }
        MediaUdpRoute::TailnetPacket { node, host } => {
            // Bind the media port on OUR node's tailnet IP inside the tsnet
            // netstack so outbound datagrams leave from the port the Mac
            // expects (its media sockets are connected to viewer:5900/5901).
            let target_ip = resolve_tailnet_ip(node, host).await?;
            let own_ip = own_tailnet_ip(node)?;
            let network = if own_ip.is_ipv4() { "udp4" } else { "udp6" };
            let sock = drp_tailscale::PacketSocket::bind(
                node,
                network,
                &format!("{own_ip}:{}", local_port.unwrap_or(port)),
            )
            .map_err(|e| MediaError::Other(format!("packet socket: {e}")))?;
            let target = SocketAddr::new(target_ip, port);
            Ok(MediaSocket::TailnetPacket { sock, target })
        }
    }
}

/// This node's own tailnet IPv4 address (first tailnet IP from status).
fn own_tailnet_ip(node: &drp_tailscale::Node) -> Result<std::net::IpAddr, MediaError> {
    let status = node
        .status()
        .map_err(|e| MediaError::Other(format!("tailscale status: {e}")))?;
    for ip in &status.tailscale_ips {
        if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
            if addr.is_ipv4() {
                return Ok(addr);
            }
        }
    }
    for ip in &status.tailscale_ips {
        if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
            return Ok(addr);
        }
    }
    Err(MediaError::Other("tailscale node has no tailnet IP".into()))
}

/// Resolve the Mac's tailnet address: an IP literal is used as-is, a MagicDNS
/// name is resolved by the tsnet node.
async fn resolve_tailnet_ip(
    node: &drp_tailscale::Node,
    host: &str,
) -> Result<std::net::IpAddr, MediaError> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(ip);
    }
    // Use the node's status: peer DNSName/hostname match, or fall back to the
    // first tailnet IP if the host equals this node's own name.
    let status = node
        .status()
        .map_err(|e| MediaError::Other(format!("tailscale status: {e}")))?;
    let want = host.trim_end_matches('.').to_lowercase();
    for peer in &status.peers {
        if peer.hostname.to_lowercase() == want
            || peer.dns_name.to_lowercase() == want
            || peer
                .dns_name
                .split('.')
                .next()
                .is_some_and(|n| n.to_lowercase() == want)
        {
            if let Some(ip) = peer.tailscale_ips.first() {
                if let Ok(ip) = ip.parse::<std::net::IpAddr>() {
                    return Ok(ip);
                }
            }
        }
    }
    Err(MediaError::Other(format!(
        "could not resolve tailnet host {host:?} to an IP address"
    )))
}

fn push_event(events: &Arc<Mutex<Vec<MediaEvent>>>, ev: MediaEvent) {
    if let Ok(mut q) = events.lock() {
        // Bound the queue so a stalled consumer cannot grow memory without limit.
        if q.len() > 1024 {
            q.remove(0);
        }
        q.push(ev);
    }
}

async fn audio_loop(
    socket: MediaSocket,
    mut srtp: SrtpReceiver,
    mut rtcp: SrtcpReceiver,
    sender: Arc<tokio::sync::Mutex<SrtcpSender>>,
    events: Arc<Mutex<Vec<MediaEvent>>>,
    shutdown: Arc<AtomicBool>,
) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let viewer_ssrc = 0x4452_5032u32; // "DRP2" — audio RTCP sender SSRC
    let mut last_report = tokio::time::Instant::now();
    while !shutdown.load(Ordering::SeqCst) {
        // A receiver report once a second keeps the audio leg alive (and, over
        // SOCKS5 UDP, tells the proxy our datagram source address).
        if last_report.elapsed() >= Duration::from_secs(1) {
            last_report = tokio::time::Instant::now();
            let rr = rtcp_receiver_report(viewer_ssrc);
            let protected = sender.lock().await.protect(&rr);
            let _ = socket.send(&protected).await;
        }
        let n = match tokio::time::timeout(Duration::from_millis(250), socket.recv(&mut buf)).await
        {
            Err(_) => continue,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                if !shutdown.load(Ordering::SeqCst) {
                    push_event(&events, MediaEvent::Error(format!("audio recv: {e}")));
                }
                break;
            }
        };
        if n < 2 {
            continue;
        }
        if (200..=207).contains(&buf[1]) {
            // SRTCP report from the Mac: authenticate for liveness only.
            let _ = rtcp.authenticate(&buf[..n]);
            continue;
        }
        let data = &mut buf[..n];
        match srtp.unprotect(data) {
            Ok(header) => {
                if header.payload_type != PAYLOAD_AAC_ELD {
                    continue;
                }
                let payload = &data[header.payload.0..header.payload.1];
                if !payload.is_empty() {
                    push_event(
                        &events,
                        MediaEvent::AudioFrame {
                            data: payload.to_vec(),
                            timestamp: header.timestamp,
                            ssrc: header.ssrc,
                        },
                    );
                }
            }
            Err(SrtpError::Rtcp) | Err(SrtpError::Stale) => {}
            Err(e) => {
                log::warn!("audio srtp: {e}");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn video_loop(
    socket: MediaSocket,
    mut srtp: SrtpReceiver,
    mut rtcp: SrtcpReceiver,
    sender: Arc<tokio::sync::Mutex<SrtcpSender>>,
    events: Arc<Mutex<Vec<MediaEvent>>>,
    shutdown: Arc<AtomicBool>,
    strips: bool,
    refresh: Arc<AtomicBool>,
) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    // Apple's four-strip stream carries a DONL after the payload header; a
    // one-tile stream is stock RFC 7798 (no DONL).
    let mut depacketizer = if strips {
        HevcDepacketizer::new()
    } else {
        HevcDepacketizer::without_donl()
    };
    let media_ssrc = Arc::new(AtomicU32::new(0));
    let mut last_report = tokio::time::Instant::now();
    let viewer_ssrc = 0x4452_5031u32; // "DRP1" — our RTCP sender SSRC
    let mut saw_keyframe = false;
    let mut last_pli = tokio::time::Instant::now();
    let mut reorder = ReorderBuffer::new(8);
    let started = tokio::time::Instant::now();
    let mut last_authentic = started;
    let mut stalled_reported = false;
    const STALL_TIMEOUT: Duration = Duration::from_secs(10);

    while !shutdown.load(Ordering::SeqCst) {
        // No authentic video packet for the stall timeout: report once so the
        // caller can fall back to the TCP framebuffer. Checked every iteration
        // (including silence), not only after a packet arrives.
        if !stalled_reported && last_authentic.elapsed() >= STALL_TIMEOUT {
            stalled_reported = true;
            push_event(
                &events,
                MediaEvent::Stalled(format!("no media packet for {}s", STALL_TIMEOUT.as_secs())),
            );
        }
        // A receiver report once a second keeps the leg alive (and, over
        // SOCKS5 UDP, tells the proxy our datagram source address so it can
        // forward the Mac's datagrams back to us). Send it even when nothing
        // arrives: that first datagram is what opens the UDP association.
        if last_report.elapsed() >= Duration::from_secs(1) {
            last_report = tokio::time::Instant::now();
            let rr = rtcp_receiver_report(viewer_ssrc);
            let protected = sender.lock().await.protect(&rr);
            let _ = socket.send(&protected).await;
        }
        // A caller asked for a fresh picture. The Mac discards refresh
        // requests within a second of its last keyframe/refresh picture.
        if refresh.swap(false, Ordering::Relaxed) {
            let ssrc = media_ssrc.load(Ordering::Relaxed);
            if ssrc != 0 && last_pli.elapsed() >= Duration::from_secs(1) {
                last_pli = tokio::time::Instant::now();
                let pli = rtcp_pli(viewer_ssrc, ssrc);
                let protected = sender.lock().await.protect(&pli);
                let _ = socket.send(&protected).await;
            }
        }
        let n = match tokio::time::timeout(Duration::from_millis(100), socket.recv(&mut buf)).await
        {
            Err(_) => continue,
            Ok(Ok(n)) => n,
            Ok(Err(e)) => {
                if !shutdown.load(Ordering::SeqCst) {
                    push_event(&events, MediaEvent::Error(format!("video recv: {e}")));
                }
                break;
            }
        };
        if n < 2 {
            continue;
        }
        if (200..=207).contains(&buf[1]) {
            // An authenticated report from the Mac keeps the leg alive even
            // when the screen is idle and no video packets are sent.
            if rtcp.authenticate(&buf[..n]).is_ok() {
                last_authentic = tokio::time::Instant::now();
            }
            continue;
        }
        let data = &mut buf[..n];
        match srtp.unprotect(data) {
            Ok(header) => {
                if header.payload_type != PAYLOAD_HEVC {
                    continue;
                }
                last_authentic = tokio::time::Instant::now();
                if media_ssrc.load(Ordering::Relaxed) == 0 {
                    media_ssrc.store(header.ssrc, Ordering::Relaxed);
                }
                let payload = data[header.payload.0..header.payload.1].to_vec();
                for (header, payload) in reorder.push(header, payload) {
                    match depacketizer.push(&header, &payload) {
                        PushResult::Unit(nals) => {
                            let irap = has_irap(&nals);
                            if irap {
                                saw_keyframe = true;
                            }
                            push_event(
                                &events,
                                MediaEvent::VideoAccessUnit {
                                    nals,
                                    timestamp: header.timestamp,
                                    ssrc: header.ssrc,
                                    don: depacketizer.don,
                                    irap,
                                },
                            );
                        }
                        PushResult::Lost => {
                            // Ask the Mac for a keyframe (PLI) so the decoder can resync.
                            let pli = rtcp_pli(viewer_ssrc, media_ssrc.load(Ordering::Relaxed));
                            let protected = sender.lock().await.protect(&pli);
                            let _ = socket.send(&protected).await;
                            last_pli = tokio::time::Instant::now();
                        }
                        PushResult::Pending | PushResult::Ignored => {}
                    }
                }
                // No keyframe yet: ask for one at most once a second so the
                // decoder can start.
                if !saw_keyframe && last_pli.elapsed() >= Duration::from_secs(1) {
                    last_pli = tokio::time::Instant::now();
                    let pli = rtcp_pli(viewer_ssrc, media_ssrc.load(Ordering::Relaxed));
                    let protected = sender.lock().await.protect(&pli);
                    let _ = socket.send(&protected).await;
                }
            }
            Err(SrtpError::Rtcp) | Err(SrtpError::Stale) => {}
            Err(e) => {
                log::warn!("video srtp: {e}");
            }
        }
    }
}

/// Helper: whether a header's payload type is HEVC.
pub fn is_hevc(header: &RtpHeader) -> bool {
    header.payload_type == PAYLOAD_HEVC
}
