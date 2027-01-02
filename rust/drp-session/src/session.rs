// SPDX-License-Identifier: Apache-2.0
//! Session lifecycle state machine and the RFB client driver.
//!
//! The session owns the transport, performs the handshake and authentication,
//! then runs a message loop that decodes framebuffer updates into a
//! [`Framebuffer`] and emits events.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use drp_protocol::apple::{self, DisplayDescriptor};
use drp_protocol::apple_encodings::{
    self, AppleCodecStreams, AppleCursor, AppleCursorBitmap, ClipboardSend, DeviceInfo,
    DisplayLayout, KeyboardInputSource, MediaStreamAnnounce, MiscStatus, VendorKeysyms,
};
use drp_protocol::auth::{self, AuthError, AuthMethod, AuthPreference, Credentials};
use drp_protocol::encodings::{self, ZlibStream};
use drp_protocol::framebuffer::{Framebuffer, Rect};
use drp_protocol::handshake::{
    PixelFormat, ProtocolVersion, SecurityResult, SecurityType, SecurityTypes, ServerInit,
};
use drp_protocol::messages::{self, RectHeader, encoding};
use drp_protocol::record_layer::{BLOCK, RecordLayer, Rekey};
use drp_protocol::wire::{Reader, WireError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::record_io::{PrefixReader, RecordReader, RecordWriter};
use crate::transport::{self, Connection, TransportError, TransportKind};

/// Upper bounds for server-controlled allocations. A broken or hostile server
/// must not be able to make a session allocate unbounded memory.
const MAX_FRAMEBUFFER_PIXELS: usize = 40_000_000;
const MAX_RECT_BYTES: usize = MAX_FRAMEBUFFER_PIXELS * 4;
const MAX_SERVER_NAME_BYTES: usize = 64 * 1024;
const MAX_CLIPBOARD_BYTES: usize = 16 * 1024 * 1024;
const MAX_CLIPBOARD_UNCOMPRESSED: usize = 64 * 1024 * 1024;
const MAX_CURSOR_PIXELS: usize = 512 * 512;

fn check_framebuffer_size(width: usize, height: usize) -> Result<(), SessionError> {
    if width == 0 || height == 0 {
        return Err(SessionError::Protocol(format!(
            "invalid framebuffer size {width}x{height}"
        )));
    }
    match width.checked_mul(height) {
        Some(pixels) if pixels <= MAX_FRAMEBUFFER_PIXELS => Ok(()),
        _ => Err(SessionError::Protocol(format!(
            "framebuffer {width}x{height} exceeds the supported size"
        ))),
    }
}

fn check_payload_len(kind: &str, len: usize) -> Result<(), SessionError> {
    if len > MAX_RECT_BYTES {
        return Err(SessionError::Protocol(format!(
            "{kind} payload {len} exceeds {MAX_RECT_BYTES}"
        )));
    }
    Ok(())
}

/// High-level session state surfaced to the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    Idle,
    Resolving,
    Connecting,
    Authenticating,
    Negotiating,
    Streaming,
    Reconnecting,
    Closed,
}

impl SessionState {
    pub fn name(self) -> &'static str {
        match self {
            SessionState::Idle => "idle",
            SessionState::Resolving => "resolving",
            SessionState::Connecting => "connecting",
            SessionState::Authenticating => "authenticating",
            SessionState::Negotiating => "negotiating",
            SessionState::Streaming => "streaming",
            SessionState::Reconnecting => "reconnecting",
            SessionState::Closed => "closed",
        }
    }
}

/// Options for opening a session.
#[derive(Debug, Clone)]
pub struct ConnectOptions {
    pub host: String,
    pub port: u16,
    pub credentials: Credentials,
    pub auth_preference: AuthPreference,
    pub transport: TransportKind,
    pub connect_timeout: Duration,
    /// Encodings to advertise, in preference order.
    pub encodings: Vec<i32>,
    /// Ask for Apple Screen Sharing High Performance mode (RFB 003.889 + the
    /// `0x44f` rekey / AES-128-CBC record layer) when the server offers it.
    /// Ignored on non-Apple servers.
    pub high_performance: bool,
    /// In High Performance mode, also advertise the Adaptive media stream
    /// (`0x3f2`) first so the Mac offers HEVC/AAC-ELD over UDP. The
    /// framebuffer still works for cursor shapes and layouts.
    pub adaptive_media: bool,
}

impl Default for ConnectOptions {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 5900,
            credentials: Credentials::default(),
            auth_preference: AuthPreference::Auto,
            transport: TransportKind::Tcp,
            connect_timeout: Duration::from_secs(8),
            encodings: vec![
                encoding::ZRLE,
                encoding::ZLIB,
                encoding::HEXTILE,
                encoding::COPY_RECT,
                encoding::RAW,
                encoding::DESKTOP_SIZE,
                encoding::CURSOR,
            ],
            high_performance: false,
            adaptive_media: false,
        }
    }
}

/// Errors from a session.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("wire error: {0}")]
    Wire(#[from] WireError),
    #[error("authentication error: {0}")]
    Auth(#[from] AuthError),
    #[error("authentication rejected: {0}")]
    AuthRejected(String),
    #[error("server offered no usable security type")]
    NoSecurityType,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("connection closed by peer")]
    Closed,
}

/// What the session learned during the handshake.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub protocol: ProtocolVersion,
    pub security_type: SecurityType,
    pub auth_method: AuthMethod,
    pub server: ServerInit,
    pub pixel_format: PixelFormat,
}

/// Events emitted by the session.
#[derive(Debug, Clone)]
pub enum SessionEvent {
    State(SessionState),
    Info(SessionInfo),
    /// A framebuffer update was decoded; the framebuffer is the source of truth.
    Frame,
    Bell,
    Clipboard(String),
    /// The server asked for a desktop resize.
    Resize(u16, u16),
    /// The cursor shape changed (RichCursor `-239` or Apple `0x450`).
    Cursor(encodings::CursorImage),
    /// Sanitized trace of a decoded server message (kind + byte count, no payload).
    Message {
        kind: &'static str,
        bytes: usize,
    },
}

/// A cached `0x450` cursor: decoded bitmap plus the hotspot from its STORE.
struct CachedAppleCursor {
    bitmap: AppleCursorBitmap,
    hotspot_x: usize,
    hotspot_y: usize,
}

/// What handling one rectangle did.
enum RectOutcome {
    /// Pixel data was written to the framebuffer.
    Pixels,
    /// Metadata / control (cursor, layout, clipboard, rekey, ...).
    Metadata,
    /// A LastRect pseudo-encoding ended the update.
    LastRect,
}

/// The SRTP master keys and viewer SSRCs of a media offer (for starting the
/// UDP receivers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaKeys {
    pub audio_keys: drp_protocol::media_options::KeyPair,
    pub video_keys: drp_protocol::media_options::KeyPair,
    pub viewer_audio_ssrc: u32,
    pub viewer_video_ssrc: u32,
}

/// Ports the Mac named for its media stream (message 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaPorts {
    pub audio: u16,
    pub video: u16,
    pub video2: Option<u16>,
}

/// The media negotiation state held by the session.
struct MediaSessionState {
    offer: drp_protocol::media_options::MediaOffer,
    /// Backing sizes of the displays, one per video leg.
    sizes: Vec<(u16, u16)>,
    /// Whether an offer has been sent and not yet answered.
    offer_out: bool,
}

/// A connected RFB session.
pub struct Session {
    conn: Connection,
    buf: Vec<u8>,
    state: SessionState,
    pub info: Option<SessionInfo>,
    pub framebuffer: Framebuffer,
    /// Persistent zlib stream for ZRLE (0x10) rectangles.
    zlib: ZlibStream,
    /// Persistent zlib stream for zlib (0x06) rectangles — separate from ZRLE's.
    zlib_plain: ZlibStream,
    pixel_format: PixelFormat,
    events: Vec<SessionEvent>,
    /// Apple High Performance record layer, installed once the `0x44f` rekey
    /// has been processed. Shared by the async reader and writer adapters.
    record_layer: Option<Arc<Mutex<RecordLayer>>>,
    /// The wrap key from Apple authentication, used to unwrap the first rekey.
    wrap_key: Option<[u8; BLOCK]>,
    /// Apple still-image codec streams (`0x3e8`/`0x3e9`/`0x3ea`).
    apple_codecs: AppleCodecStreams,
    /// `0x450` cursor cache: cache_id → (bitmap, hotspot).
    apple_cursors: BTreeMap<u32, CachedAppleCursor>,
    /// Last selected cursor.
    pub cursor: Option<encodings::CursorImage>,
    /// `0x455` keyboard input source (parse-and-cache).
    pub keyboard_input_source: Option<KeyboardInputSource>,
    /// `0x451` display layout (last received).
    pub display_layout: Option<DisplayLayout>,
    /// `0x456` device info (parse-and-cache).
    pub device_info: Option<DeviceInfo>,
    /// `0x3f2` media stream announcement (last received).
    pub media_announce: Option<MediaStreamAnnounce>,
    /// Last media-stream reply parsed from a 1010 (`0x3f2`) rectangle.
    pub media_reply: Option<drp_protocol::media_options::MediaReply>,
    /// Ports named by media-stream message 1 (audio, video1, video2).
    pub media_ports: Option<MediaPorts>,
    /// True when a media-stream answer (message 2) was received.
    pub media_answered: bool,
    /// Media offer in flight, set by `start_media`.
    media_offer: Option<MediaSessionState>,
    /// True once the Apple High Performance record layer is active.
    high_performance: bool,
    /// Current record-layer content key (also the key for `0x10` encrypted
    /// input events). Set from the rekey; before that, the auth wrap key.
    content_key: Option<[u8; BLOCK]>,
    /// Push interval (microseconds) armed with `0x09` AutoFrameBufferUpdate.
    /// 0 = push as fast as the Mac captures (the framebuffer is the picture in
    /// the Phase 4 path); Phase 5 media switches to the 1 s media interval.
    push_interval_us: u32,
    /// True when `0x09` AutoFrameBufferUpdate has been sent and the Mac is
    /// pushing updates on its own (Apple 003.889 in both Standard and High
    /// Performance modes). While armed, no incremental `0x03` poll is needed.
    apple_auto_update: bool,
    /// Sub-point scroll remainders for continuous precise scrolling, so slow
    /// glides accumulate into whole points instead of vanishing.
    scroll_remainder: (f64, f64),
    /// Sub-line remainders (in points, 10 points per line) for the coarse line
    /// deltas sent alongside precise point deltas.
    scroll_line_remainder: (f64, f64),
    /// True while a phased continuous scroll gesture is open on the Mac.
    scroll_gesture_open: bool,
    /// True when a scroll `began` was held back waiting for its first movement.
    scroll_begin_held: bool,
    /// Sub-notch remainders for discrete wheel scrolling.
    wheel_remainder: (f64, f64),
}

impl Session {
    /// Connect, handshake, authenticate, and negotiate.
    pub async fn connect(options: &ConnectOptions) -> Result<Self, SessionError> {
        let mut events = vec![SessionEvent::State(SessionState::Connecting)];
        let conn = transport::connect(
            &options.transport,
            &options.host,
            options.port,
            options.connect_timeout,
        )
        .await?;
        events.push(SessionEvent::State(SessionState::Authenticating));

        let mut session = Session {
            conn,
            buf: Vec::with_capacity(64 * 1024),
            state: SessionState::Authenticating,
            info: None,
            framebuffer: Framebuffer::new(1, 1),
            zlib: ZlibStream::new(),
            zlib_plain: ZlibStream::new(),
            pixel_format: PixelFormat::BGRA8888,
            events,
            record_layer: None,
            wrap_key: None,
            apple_codecs: AppleCodecStreams::new(),
            apple_cursors: BTreeMap::new(),
            cursor: None,
            keyboard_input_source: None,
            display_layout: None,
            device_info: None,
            media_announce: None,
            media_reply: None,
            media_ports: None,
            media_answered: false,
            media_offer: None,
            high_performance: false,
            content_key: None,
            push_interval_us: apple::PUSH_INTERVAL_STANDARD_US,
            apple_auto_update: false,
            scroll_remainder: (0.0, 0.0),
            scroll_line_remainder: (0.0, 0.0),
            scroll_gesture_open: false,
            scroll_begin_held: false,
            wheel_remainder: (0.0, 0.0),
        };

        let handshake_timeout = Duration::from_secs(20);
        match tokio::time::timeout(handshake_timeout, session.handshake(options)).await {
            Ok(result) => result?,
            Err(_) => {
                return Err(SessionError::Protocol(format!(
                    "handshake timed out after {handshake_timeout:?}"
                )));
            }
        }
        session.state = SessionState::Streaming;
        session
            .events
            .push(SessionEvent::State(SessionState::Streaming));
        if let Some(info) = &session.info {
            log::info!(
                "connected: protocol {:?}, auth {}, desktop {}x{}",
                info.protocol,
                info.auth_method.name(),
                info.server.width,
                info.server.height
            );
        }
        Ok(session)
    }

    /// Drain queued events.
    pub fn take_events(&mut self) -> Vec<SessionEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    /// True once the Apple High Performance record layer is active.
    pub fn is_high_performance(&self) -> bool {
        self.high_performance
    }

    /// True when Apple `0x17` GestureEvent messages can be sent: High
    /// Performance is active and the Mac's ServerInit command bitmap lists
    /// `0x17`. Apple's viewer sends gesture events only to a Mac that lists it.
    pub fn supports_gesture_events(&self) -> bool {
        self.high_performance
            && self.info.as_ref().is_some_and(|info| {
                info.server
                    .supports_client_message(apple::c2s::GESTURE_EVENT)
            })
    }

    /// The current record-layer content key (for tests and diagnostics).
    pub fn content_key_for_test(&self) -> Option<[u8; BLOCK]> {
        self.content_key
    }

    /// (enc, dec) sequence counters of the record layer (for tests).
    pub fn record_layer_sequences_for_test(&self) -> Option<(u32, u32)> {
        self.record_layer
            .as_ref()
            .and_then(|l| l.lock().ok().map(|g| g.sequences()))
    }

    // ── Low-level buffered I/O ────────────────────────────────────────────

    async fn fill(&mut self, need: usize) -> Result<(), SessionError> {
        let mut tmp = [0u8; 16 * 1024];
        while self.buf.len() < need {
            let n = self.conn.reader.read(&mut tmp).await?;
            if n == 0 {
                return Err(SessionError::Closed);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }

    async fn read_exact(&mut self, n: usize) -> Result<Vec<u8>, SessionError> {
        self.fill(n).await?;
        Ok(self.buf.drain(..n).collect())
    }

    async fn read_u8(&mut self) -> Result<u8, SessionError> {
        Ok(self.read_exact(1).await?[0])
    }

    async fn read_u16(&mut self) -> Result<u16, SessionError> {
        let b = self.read_exact(2).await?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    async fn read_u32(&mut self) -> Result<u32, SessionError> {
        let b = self.read_exact(4).await?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<(), SessionError> {
        self.conn.writer.write_all(data).await?;
        self.conn.writer.flush().await?;
        Ok(())
    }

    // ── Handshake ─────────────────────────────────────────────────────────

    async fn handshake(&mut self, options: &ConnectOptions) -> Result<(), SessionError> {
        // 1. Protocol version
        let banner = match self.read_exact(ProtocolVersion::BANNER_LEN).await {
            Ok(b) => b,
            Err(SessionError::Closed) => {
                return Err(SessionError::Protocol(
                    "server closed the connection before sending a banner — it may be                      rate-limiting after repeated failed attempts; wait a minute and retry"
                        .into(),
                ));
            }
            Err(e) => return Err(e),
        };
        let version =
            ProtocolVersion::parse(&banner).map_err(|e| SessionError::Protocol(e.to_string()))?;
        self.write_all(version.banner()).await?;

        // 2. Security type
        let security_type = if version.has_security_type_list() {
            let first = self.read_u8().await?;
            let mut raw = vec![first];
            if first == 0 {
                let len = self.read_u32().await? as usize;
                raw.extend(self.read_exact(len).await?);
            } else {
                raw.extend(self.read_exact(first as usize).await?);
            }
            let mut r = Reader::new(&raw);
            let offered =
                SecurityTypes::parse(&mut r).map_err(|e| SessionError::Protocol(e.to_string()))?;
            match offered {
                SecurityTypes::Failure(reason) => return Err(SessionError::AuthRejected(reason)),
                SecurityTypes::Offered(types) => {
                    let method = auth::negotiate(&types, options.auth_preference)
                        .ok_or(SessionError::NoSecurityType)?;
                    // Apple RSA-SRP (33) sends the selector byte together with the
                    // RSA1 init message (one write, see apple_srp::rsa1_init); for
                    // every other type the selector is written on its own.
                    if method != AuthMethod::AppleRsaSrp {
                        self.write_all(&[method.security_type() as u8]).await?;
                    }
                    method.security_type()
                }
            }
        } else {
            let t = self.read_u32().await? as u8;
            SecurityType::from_u8(t).ok_or(SessionError::NoSecurityType)?
        };

        // 3. Authentication
        let method = self.authenticate(security_type, options).await?;

        // 4. SecurityResult. Type None gets a SecurityResult only in RFB 3.8
        // (3.3/3.7 and Apple 003.889 omit it). It is already consumed inside
        // the type-33 exchange (it follows the proof blob in the same frame).
        let result_consumed = security_type == SecurityType::AppleRsaSrp;
        let has_result = match security_type {
            SecurityType::None => matches!(version, ProtocolVersion::V3_8),
            _ => true,
        };
        if !result_consumed && has_result {
            let raw = self.read_exact(4).await?;
            let mut r = Reader::new(&raw);
            match SecurityResult::parse(&mut r, version)
                .map_err(|e| SessionError::Protocol(e.to_string()))?
            {
                SecurityResult::Ok => {}
                SecurityResult::Failed(reason) => {
                    return Err(SessionError::AuthRejected(if reason.is_empty() {
                        "authentication failed".into()
                    } else {
                        reason
                    }));
                }
            }
        }

        // 5. ClientInit → ServerInit.
        // On Apple's 003.889 the byte is 0x81: 0x80 asks for the extended
        // ServerInit (22-byte prefix + command bitmap) and 0x01 is the RFB
        // shared flag. We deliberately do NOT set 0x40 (session-select): that
        // makes a Mac with another user at the console stop and wait for a
        // session-select answer, an exchange this client does not implement.
        // With 0x81 the Mac shares the console directly.
        let client_init = if matches!(version, ProtocolVersion::Apple3_889) {
            0x81u8
        } else {
            u8::from(true)
        };
        self.write_all(&[client_init]).await?;
        let width = self.read_u16().await?;
        let height = self.read_u16().await?;
        check_framebuffer_size(width as usize, height as usize)?;
        let pf_raw = self.read_exact(16).await?;
        let mut r = Reader::new(&pf_raw);
        let pixel_format =
            PixelFormat::parse(&mut r).map_err(|e| SessionError::Protocol(e.to_string()))?;
        let name_len = self.read_u32().await? as usize;
        if name_len > MAX_SERVER_NAME_BYTES {
            return Err(SessionError::Protocol(format!(
                "server name length {name_len} exceeds {MAX_SERVER_NAME_BYTES}"
            )));
        }
        let raw_name = self.read_exact(name_len).await?;
        let server = ServerInit::from_raw_name(width, height, pixel_format, &raw_name);

        self.framebuffer = Framebuffer::new(width as usize, height as usize);
        self.pixel_format = PixelFormat::BGRA8888;

        // Before any rekey the record-layer content key is the authentication
        // wrap key (the Mac keys the 0x10 event cipher the same way).
        self.content_key = self.wrap_key;

        let apple_hp = options.high_performance
            && matches!(version, ProtocolVersion::Apple3_889)
            && self.wrap_supports_record_layer();

        if apple_hp {
            // 6. Apple High Performance cleartext prelude, written back to back:
            //    ViewerInfo → SetMode(1) → AutoPasteboard(start) → SetEncryption(1)
            //    → SetEncryption(2).
            // The server answers SetEncryption(1) with the 0x44f rekey as soon as it
            // receives it; everything after the rekey is record-layer encrypted.
            // SetEncryption(2) tells the server to decrypt every client message it
            // receives after the rekey.
            self.write_all(&apple::viewer_info(0, 26, 6, 2)).await?;
            self.write_all(&apple::set_mode(1)).await?;
            self.write_all(&apple::auto_pasteboard(1)).await?;
            self.write_all(&apple::set_encryption_start()).await?;
            self.write_all(&apple::enable_inbound_decryption()).await?;

            // Wait for the rekey (a FramebufferUpdate with a single 0x44f rect),
            // unwrap it under the authentication-derived wrap key, and switch both
            // directions to the record layer.
            self.await_rekey().await?;
            self.high_performance = true;

            // Encrypted preface: SetDisplayConfiguration → SetEncodings →
            // SetPixelFormat → arm the sender (0x09) + non-incremental FBUR.
            // High Performance always advertises the Apple encodings we decode.
            let display = DisplayDescriptor::static_display(width as u32, height as u32, 60.0);
            self.write_all(&apple::set_display_configuration(&[display]))
                .await?;
            let hp_encodings = if options.adaptive_media {
                apple::media_encodings()
            } else {
                apple::high_performance_encodings()
            };
            self.write_all(&messages::set_encodings(&hp_encodings))
                .await?;
            self.write_all(&messages::set_pixel_format(&PixelFormat::BGRA8888))
                .await?;
            self.write_all(&apple::auto_framebuffer_update(
                self.push_interval_us,
                0,
                0,
                width,
                height,
            ))
            .await?;
            self.apple_auto_update = true;
            self.write_all(&messages::framebuffer_update_request(
                false, 0, 0, width, height,
            ))
            .await?;
        } else {
            // 6. Negotiate: request BGRA8888 and our encodings.
            self.write_all(&messages::set_pixel_format(&PixelFormat::BGRA8888))
                .await?;
            self.write_all(&messages::set_encodings(&options.encodings))
                .await?;
            // Apple's viewer also arms the sender at interval 0 in Standard
            // mode. Without 0x09 the Mac sends one update per request, and
            // this client would stop after the first frame.
            if matches!(version, ProtocolVersion::Apple3_889) {
                self.write_all(&apple::auto_framebuffer_update(
                    self.push_interval_us,
                    0,
                    0,
                    width,
                    height,
                ))
                .await?;
                self.apple_auto_update = true;
            }
            self.write_all(&messages::framebuffer_update_request(
                false, 0, 0, width, height,
            ))
            .await?;
        }

        let info = SessionInfo {
            protocol: version,
            security_type,
            auth_method: method,
            server,
            pixel_format: PixelFormat::BGRA8888,
        };
        self.info = Some(info.clone());
        self.events.push(SessionEvent::Info(info));
        Ok(())
    }

    /// True when authentication produced a wrap key the record layer can use.
    fn wrap_supports_record_layer(&self) -> bool {
        self.wrap_key.is_some()
    }

    /// Read cleartext server messages until the `0x44f` rekey arrives, then
    /// unwrap it and install the record layer on both directions.
    async fn await_rekey(&mut self) -> Result<(), SessionError> {
        let wrap_key = self.wrap_key.ok_or_else(|| {
            SessionError::Protocol("no wrap key from authentication for the record layer".into())
        })?;
        loop {
            let msg_type = self.read_u8().await?;
            match msg_type {
                messages::s2c::FRAMEBUFFER_UPDATE => {
                    let _pad = self.read_u8().await?;
                    let count = self.read_u16().await?;
                    if count == 0 {
                        continue;
                    }
                    let header = self.read_exact(12).await?;
                    let mut r = Reader::new(&header);
                    let rect = RectHeader::parse(&mut r)?;
                    if rect.encoding != encoding::APPLE_ENCRYPTION_INFO {
                        return Err(SessionError::Protocol(format!(
                            "expected the 0x44f rekey before the record layer, got encoding {:#x}",
                            rect.encoding
                        )));
                    }
                    let body = self.read_exact(apple_encodings::REKEY_BODY_LEN).await?;
                    let mut layer = RecordLayer::new(wrap_key);
                    let rekey: Rekey = layer
                        .apply_rekey(&body)
                        .map_err(|e| SessionError::Protocol(e.to_string()))?;
                    log::info!(
                        "Apple record layer active (rekey generation {})",
                        rekey.generation
                    );
                    self.content_key = Some(layer.wrap_key());
                    self.install_record_layer(layer);
                    return Ok(());
                }
                messages::s2c::BELL => continue,
                messages::s2c::MISC_STATUS => {
                    // A MiscStatus can arrive in the cleartext window; skip it.
                    let _pad = self.read_u8().await?;
                    let len = self.read_u16().await? as usize;
                    self.read_exact(len).await?;
                    continue;
                }
                other => {
                    return Err(SessionError::Protocol(format!(
                        "server sent message {other:#04x} before the record layer was active"
                    )));
                }
            }
        }
    }

    /// Wrap the current transport halves in the record layer adapters.
    ///
    /// Any bytes already buffered from the socket (the start of the first
    /// record, read in the same segment as the rekey) are fed to the record
    /// reader before the socket itself.
    fn install_record_layer(&mut self, layer: RecordLayer) {
        let layer = Arc::new(Mutex::new(layer));
        let leftover = std::mem::take(&mut self.buf);
        let inner_reader = std::mem::replace(
            &mut self.conn.reader,
            Box::new(tokio::io::empty()) as Box<dyn tokio::io::AsyncRead + Unpin + Send>,
        );
        let inner_writer = std::mem::replace(
            &mut self.conn.writer,
            Box::new(tokio::io::sink()) as Box<dyn tokio::io::AsyncWrite + Unpin + Send>,
        );
        let reader = PrefixReader::new(leftover, inner_reader);
        let record_reader = RecordReader::new(reader, Arc::clone(&layer));
        let writer = RecordWriter::new(inner_writer, Arc::clone(&layer));
        self.conn.reader = Box::new(record_reader);
        self.conn.writer = Box::new(writer);
        self.record_layer = Some(layer);
    }
}

impl Session {
    async fn authenticate(
        &mut self,
        security_type: SecurityType,
        options: &ConnectOptions,
    ) -> Result<AuthMethod, SessionError> {
        match security_type {
            SecurityType::None => Ok(AuthMethod::None),
            SecurityType::VncAuth => {
                let challenge = self.read_exact(16).await?;
                let mut ch = [0u8; 16];
                ch.copy_from_slice(&challenge);
                let response = auth::vnc::encrypt_challenge(&options.credentials.password, &ch);
                self.write_all(&response).await?;
                Ok(AuthMethod::VncAuth)
            }
            SecurityType::AppleDh => {
                let header = self.read_exact(4).await?;
                let key_len = u16::from_be_bytes([header[2], header[3]]) as usize;
                let mut raw = header;
                raw.extend(self.read_exact(key_len * 2).await?);
                let mut r = Reader::new(&raw);
                let challenge = auth::apple_dh::DhChallenge::parse(&mut r)?;
                let response = auth::apple_dh::respond(
                    &challenge,
                    &options.credentials.username,
                    &options.credentials.password,
                    auth::apple_dh::CredentialCipher::Ecb,
                )?;
                self.write_all(&response.encode()).await?;
                // The initial wrap key for the record layer is MD5(shared).
                self.wrap_key = Some(response.key);
                Ok(AuthMethod::AppleDh)
            }
            SecurityType::AppleDirectSrp => {
                let envelope = encode_identity_envelope(&options.credentials.username);
                self.write_all(&envelope).await?;
                self.srp_exchange(options).await
            }
            SecurityType::AppleRsaSrp => self.rsa_srp_exchange(options).await,
            other => Err(SessionError::Protocol(format!(
                "unsupported security type {} ({})",
                other as u8,
                other.name()
            ))),
        }
    }

    /// Apple RSA1 / RSA-SRP (security type 33).
    async fn rsa_srp_exchange(
        &mut self,
        options: &ConnectOptions,
    ) -> Result<AuthMethod, SessionError> {
        use drp_protocol::auth::apple_srp;

        // 1. RSA1 init → server RSA public key
        self.write_all(&apple_srp::rsa1_init()).await?;
        let pkt_len = self.read_u32().await? as usize;
        let pkt = self.read_exact(pkt_len).await?;
        let key = apple_srp::parse_rsa_response(&pkt)?;

        // 2. c2s1: RSA-encrypted username envelope
        self.write_all(&apple_srp::build_c2s1(&key, &options.credentials.username)?)
            .await?;

        // 3. s2c1: SRP challenge
        let len = self.read_u32().await? as usize;
        let body = self.read_exact(len).await?;
        let challenge = apple_srp::parse_srp_challenge(&body)?;

        // 4. SRP math + c2s2 proof envelope
        let client = apple_srp::solve(&challenge, &options.credentials.password)?;
        let proof = client.proof(&challenge.options);
        self.write_all(&apple_srp::build_c2s2(&proof, &challenge.options))
            .await?;

        // 5. s2c2: section-framed confirmation (u32 len || u32 step || u16 section_len
        //    || u32 inner_len || %o M2 || %o server_iv || %s options || u32 max_buffer),
        //    then a separate u32 SecurityResult.
        let len = self.read_u32().await? as usize;
        let body = self.read_exact(len).await?;
        let result = self.read_u32().await?;
        if result != 0 {
            return Err(SessionError::AuthRejected(format!(
                "SRP auth rejected (result {result})"
            )));
        }
        match apple_srp::parse_srp_confirmation(&body)? {
            Some(conf) if apple_srp::verify_m2(&client, &conf.m2) => {}
            Some(_) => {
                return Err(SessionError::AuthRejected(
                    "server SRP proof mismatch".into(),
                ));
            }
            None => {
                return Err(SessionError::Protocol(
                    "SRP succeeded but the server sent a refusal confirmation".into(),
                ));
            }
        }
        self.wrap_key = Some(apple_srp::wrap_key(client.session_key()));
        Ok(AuthMethod::AppleRsaSrp)
    }

    async fn srp_exchange(&mut self, options: &ConnectOptions) -> Result<AuthMethod, SessionError> {
        // Challenge frame: u32 total_len || u8 step || u32 x || u32 payload_len || inner
        let _total_len = self.read_u32().await?;
        let _step = self.read_u8().await?;
        let _x = self.read_u32().await?;
        let payload_len = self.read_u32().await? as usize;
        let inner = self.read_exact(payload_len).await?;
        let mut r = Reader::new(&inner);
        let challenge = auth::srp::SrpChallenge::parse(&mut r)?;

        let client = auth::srp::SrpClient::start(
            &challenge,
            &options.credentials.username,
            &options.credentials.password,
        )?;
        let proof = client.proof(&challenge.options);
        let proof_bytes = proof.encode();
        // Packet-2 framing: u32 total_len || u16 0 || u16 inner_len || inner
        let mut w = drp_protocol::wire::Writer::new();
        w.u32(0)
            .u16(0)
            .u16(proof_bytes.len() as u16)
            .bytes(&proof_bytes);
        let mut frame = w.into_vec();
        let total = (frame.len() - 4) as u32;
        frame[..4].copy_from_slice(&total.to_be_bytes());
        self.write_all(&frame).await?;

        // Final proof frame: u32 total_len || u8 step || u32 x || u32 payload_len || inner
        let _total_len = self.read_u32().await?;
        let _step = self.read_u8().await?;
        let _x = self.read_u32().await?;
        let payload_len = self.read_u32().await? as usize;
        let inner = self.read_exact(payload_len).await?;
        let mut r = Reader::new(&inner);
        let server_proof = auth::srp::SrpServerProof::parse(&mut r)?;
        let wrap_key = client.verify(&server_proof)?;
        self.wrap_key = Some(wrap_key);
        Ok(AuthMethod::AppleDirectSrp)
    }

    // ── Message loop ──────────────────────────────────────────────────────

    /// Process one server message. Returns `false` when the connection closed.
    ///
    /// Not cancel-safe: once the message-type byte is consumed, the whole
    /// message must be read. Callers that need a timeout around waiting for a
    /// message should use [`Session::next_message_type`] (cancel-safe) followed
    /// by [`Session::handle_message`].
    pub async fn poll_once(&mut self) -> Result<bool, SessionError> {
        match self.next_message_type().await? {
            None => Ok(false),
            Some(msg_type) => self.handle_message(msg_type).await,
        }
    }

    /// Wait for the next server message type byte. Cancel-safe: the byte is
    /// only consumed once it has arrived, so a timeout around this call never
    /// leaves the stream half-read.
    ///
    /// Returns `Ok(None)` when the connection closed.
    pub async fn next_message_type(&mut self) -> Result<Option<u8>, SessionError> {
        // Wait until at least one byte is buffered without consuming it, so a
        // cancelled future leaves the stream untouched.
        if self.buf.is_empty() {
            let mut tmp = [0u8; 16 * 1024];
            let n = self.conn.reader.read(&mut tmp).await?;
            if n == 0 {
                self.state = SessionState::Closed;
                self.events.push(SessionEvent::State(SessionState::Closed));
                return Ok(None);
            }
            self.buf.extend_from_slice(&tmp[..n]);
        }
        Ok(Some(self.buf.remove(0)))
    }

    /// Handle one server message whose type byte was already read by
    /// [`Session::next_message_type`]. Returns `false` when the connection closed.
    pub async fn handle_message(&mut self, msg_type: u8) -> Result<bool, SessionError> {
        match msg_type {
            messages::s2c::FRAMEBUFFER_UPDATE => {
                let _pad = self.read_u8().await?;
                let count = self.read_u16().await?;
                // 0xffff means "until LastRect" — macOS uses it for the
                // metadata burst in High Performance mode.
                let max_rects = if count == 0xffff {
                    usize::MAX
                } else {
                    count as usize
                };
                let mut rects = 0usize;
                let mut saw_frame = false;
                for _ in 0..max_rects {
                    let outcome = self.handle_rect().await?;
                    rects += 1;
                    match outcome {
                        RectOutcome::LastRect => break,
                        RectOutcome::Pixels => saw_frame = true,
                        RectOutcome::Metadata => {}
                    }
                }
                self.events.push(SessionEvent::Message {
                    kind: "framebuffer-update",
                    bytes: rects,
                });
                if saw_frame {
                    self.events.push(SessionEvent::Frame);
                }
                if !self.apple_auto_update {
                    // Standard RFB servers send one update per request: ask
                    // for the next incremental update once this one is read.
                    let w = self.framebuffer.width() as u16;
                    let h = self.framebuffer.height() as u16;
                    if w > 0 && h > 0 {
                        self.write_all(&messages::framebuffer_update_request(true, 0, 0, w, h))
                            .await?;
                    }
                }
            }
            messages::s2c::SET_COLOUR_MAP_ENTRIES => {
                let _pad = self.read_u8().await?;
                let _first = self.read_u16().await?;
                let count = self.read_u16().await?;
                self.read_exact(count as usize * 6).await?;
            }
            messages::s2c::BELL => self.events.push(SessionEvent::Bell),
            messages::s2c::SERVER_CUT_TEXT => {
                let _pad = self.read_exact(3).await?;
                let len = self.read_u32().await? as usize;
                if len > MAX_CLIPBOARD_BYTES {
                    return Err(SessionError::Protocol(format!(
                        "server clipboard length {len} exceeds {MAX_CLIPBOARD_BYTES}"
                    )));
                }
                let text = String::from_utf8_lossy(&self.read_exact(len).await?).to_string();
                self.events.push(SessionEvent::Clipboard(text));
            }
            messages::s2c::MISC_STATUS => {
                // 0x14: u8 pad || u16 body_len || body
                let _pad = self.read_u8().await?;
                let body_len = self.read_u16().await? as usize;
                let body = self.read_exact(body_len).await?;
                let mut full = Vec::with_capacity(2 + body.len());
                full.extend_from_slice(&(body_len as u16).to_be_bytes());
                full.extend_from_slice(&body);
                let status = MiscStatus::parse(&full)?;
                match status.cmd {
                    MiscStatus::CMD_CLIPBOARD_CHANGED => {
                        // Ask for the pasteboard contents (0x0b).
                        self.write_all(&apple::clipboard_fetch(1)).await?;
                    }
                    MiscStatus::CMD_HEARTBEAT | MiscStatus::CMD_USER_SESSION_CHANGED => {}
                    other => {
                        log::debug!("MiscStatus cmd {other}");
                    }
                }
                self.events.push(SessionEvent::Message {
                    kind: "misc-status",
                    bytes: body_len,
                });
            }
            messages::s2c::CLIPBOARD_SEND => {
                // 0x1f: 16-byte header (type byte already consumed) + zlib payload
                let rest = self.read_exact(ClipboardSend::HEADER_LEN - 1).await?;
                let mut header = Vec::with_capacity(ClipboardSend::HEADER_LEN);
                header.push(msg_type);
                header.extend_from_slice(&rest);
                let cs = ClipboardSend::parse(&header)?;
                if cs.compressed_size as usize > MAX_CLIPBOARD_BYTES
                    || cs.uncompressed_size as usize > MAX_CLIPBOARD_UNCOMPRESSED
                {
                    return Err(SessionError::Protocol(format!(
                        "clipboard-send sizes {}/{} exceed limits",
                        cs.compressed_size, cs.uncompressed_size
                    )));
                }
                let compressed = self.read_exact(cs.compressed_size as usize).await?;
                let archive = if cs.uncompressed_size == 0 {
                    Vec::new()
                } else {
                    apple_encodings::zlib_decompress(&compressed, cs.uncompressed_size as usize)?
                };
                let items = apple_encodings::parse_pasteboard_archive(&archive)?;
                if let Some(text) = apple_encodings::pasteboard_text(&items) {
                    self.events.push(SessionEvent::Clipboard(text));
                }
                self.events.push(SessionEvent::Message {
                    kind: "clipboard-send",
                    bytes: cs.compressed_size as usize,
                });
            }
            other => {
                // Unknown server message: log and keep going is unsafe without
                // a length; close with a clear error.
                return Err(SessionError::Protocol(format!(
                    "unsupported server message {other:#04x}"
                )));
            }
        }
        Ok(true)
    }

    /// Decode one HEXTILE rectangle directly from the stream. Hextile has no
    /// length prefix, so its size is known only as tiles are parsed; reading a
    /// fixed maximum would over-read into the next message.
    async fn handle_hextile(&mut self, rect: Rect) -> Result<(), SessionError> {
        let bpp = self.pixel_format.bytes_per_pixel();
        let mut bg = [0u8; 4];
        let mut fg = [0u8; 4];
        let mut y = 0usize;
        while y < rect.height {
            let th = 16.min(rect.height - y);
            let mut x = 0usize;
            while x < rect.width {
                let tw = 16.min(rect.width - x);
                let sub = self.read_u8().await?;
                if sub & 0x01 != 0 {
                    let data = self.read_exact(tw * th * bpp).await?;
                    let mut bgra = vec![0u8; tw * th * 4];
                    for i in 0..tw * th {
                        let px = encodings::pixel_to_bgra(
                            &self.pixel_format,
                            &data[i * bpp..(i + 1) * bpp],
                        );
                        bgra[i * 4..i * 4 + 4].copy_from_slice(&px);
                    }
                    self.framebuffer
                        .put_rect(rect.x + x, rect.y + y, tw, th, &bgra);
                } else {
                    if sub & 0x02 != 0 {
                        let px = self.read_exact(bpp).await?;
                        bg = encodings::pixel_to_bgra(&self.pixel_format, &px);
                    }
                    if sub & 0x04 != 0 {
                        let px = self.read_exact(bpp).await?;
                        fg = encodings::pixel_to_bgra(&self.pixel_format, &px);
                    }
                    let mut bgra = vec![0u8; tw * th * 4];
                    for chunk in bgra.chunks_exact_mut(4) {
                        chunk.copy_from_slice(&bg);
                    }
                    if sub & 0x08 != 0 {
                        let count = self.read_u8().await?;
                        for _ in 0..count {
                            let color = if sub & 0x10 != 0 {
                                let px = self.read_exact(bpp).await?;
                                encodings::pixel_to_bgra(&self.pixel_format, &px)
                            } else {
                                fg
                            };
                            let xy = self.read_u8().await?;
                            let wh = self.read_u8().await?;
                            let sx = (xy >> 4) as usize;
                            let sy = (xy & 0x0f) as usize;
                            let sw = ((wh >> 4) + 1) as usize;
                            let sh = ((wh & 0x0f) + 1) as usize;
                            for row in 0..sh.min(th.saturating_sub(sy)) {
                                for col in 0..sw.min(tw.saturating_sub(sx)) {
                                    let i = ((sy + row) * tw + sx + col) * 4;
                                    bgra[i..i + 4].copy_from_slice(&color);
                                }
                            }
                        }
                    }
                    self.framebuffer
                        .put_rect(rect.x + x, rect.y + y, tw, th, &bgra);
                }
                x += tw;
            }
            y += th;
        }
        self.framebuffer.mark_dirty(rect);
        Ok(())
    }

    async fn handle_rect(&mut self) -> Result<RectOutcome, SessionError> {
        let raw = self.read_exact(12).await?;
        let mut r = Reader::new(&raw);
        let h = RectHeader::parse(&mut r)?;
        let rect = Rect::new(
            h.x as usize,
            h.y as usize,
            h.width as usize,
            h.height as usize,
        );
        let pixel_rect = matches!(
            h.encoding,
            encoding::RAW
                | encoding::COPY_RECT
                | encoding::HEXTILE
                | encoding::ZRLE
                | encoding::ZLIB
                | encoding::APPLE_ZLIB_4BIT
                | encoding::APPLE_ZLIB_8BIT
                | encoding::APPLE_ZLIB_16BIT
        );
        if pixel_rect
            && !rect.is_empty()
            && (rect.right() > self.framebuffer.width()
                || rect.bottom() > self.framebuffer.height())
        {
            return Err(SessionError::Protocol(format!(
                "rect {}x{}+{}+{} outside framebuffer {}x{}",
                rect.width,
                rect.height,
                rect.x,
                rect.y,
                self.framebuffer.width(),
                self.framebuffer.height()
            )));
        }
        match h.encoding {
            encoding::RAW => {
                let bpp = self.pixel_format.bytes_per_pixel();
                let size = rect
                    .width
                    .checked_mul(rect.height)
                    .and_then(|p| p.checked_mul(bpp))
                    .ok_or_else(|| SessionError::Protocol("raw rect size overflow".into()))?;
                check_payload_len("raw", size)?;
                let data = self.read_exact(size).await?;
                encodings::decode_raw(&mut self.framebuffer, &self.pixel_format, rect, &data)?;
                Ok(RectOutcome::Pixels)
            }
            encoding::COPY_RECT => {
                let data = self.read_exact(4).await?;
                let mut r = Reader::new(&data);
                encodings::decode_copy_rect(&mut self.framebuffer, rect, &mut r)?;
                Ok(RectOutcome::Pixels)
            }
            encoding::HEXTILE => {
                self.handle_hextile(rect).await?;
                Ok(RectOutcome::Pixels)
            }
            encoding::ZRLE => {
                let len = self.read_u32().await? as usize;
                check_payload_len("zrle", len)?;
                let data = self.read_exact(len).await?;
                encodings::decode_zrle(
                    &mut self.framebuffer,
                    &self.pixel_format,
                    rect,
                    &mut self.zlib,
                    &data,
                )?;
                Ok(RectOutcome::Pixels)
            }
            encoding::ZLIB => {
                let len = self.read_u32().await? as usize;
                check_payload_len("zlib", len)?;
                let data = self.read_exact(len).await?;
                encodings::decode_zlib(
                    &mut self.framebuffer,
                    &self.pixel_format,
                    rect,
                    &mut self.zlib_plain,
                    &data,
                )?;
                Ok(RectOutcome::Pixels)
            }
            encoding::DESKTOP_SIZE => {
                check_framebuffer_size(rect.width, rect.height)?;
                self.framebuffer.resize(rect.width, rect.height);
                self.events.push(SessionEvent::Resize(h.width, h.height));
                if self.apple_auto_update {
                    self.write_all(&apple::auto_framebuffer_update(
                        self.push_interval_us,
                        0,
                        0,
                        h.width,
                        h.height,
                    ))
                    .await?;
                }
                self.write_all(&messages::framebuffer_update_request(
                    false, 0, 0, h.width, h.height,
                ))
                .await?;
                Ok(RectOutcome::Metadata)
            }
            encoding::CURSOR | encoding::X_CURSOR => {
                if rect.width.saturating_mul(rect.height) > MAX_CURSOR_PIXELS {
                    return Err(SessionError::Protocol(format!(
                        "cursor {}x{} is too large",
                        rect.width, rect.height
                    )));
                }
                let bpp = self.pixel_format.bytes_per_pixel();
                let pixels = rect.width * rect.height * bpp;
                let mask = rect.width.div_ceil(8) * rect.height;
                let payload = self.read_exact(pixels + mask).await?;
                if h.encoding == encoding::CURSOR {
                    let mut r = Reader::new(&payload);
                    let mut cursor = encodings::decode_rich_cursor(
                        &self.pixel_format,
                        rect.width,
                        rect.height,
                        &mut r,
                    )?;
                    cursor.hotspot_x = rect.x;
                    cursor.hotspot_y = rect.y;
                    self.cursor = Some(cursor.clone());
                    self.events.push(SessionEvent::Cursor(cursor));
                }
                Ok(RectOutcome::Metadata)
            }
            encoding::LAST_RECT => Ok(RectOutcome::LastRect),

            // ── Apple High Performance encodings ──────────────────────────
            encoding::APPLE_ZLIB_4BIT => {
                let len = self.read_u32().await? as usize;
                check_payload_len("apple-zlib-4bit", len)?;
                let data = self.read_exact(len).await?;
                let stream = self.apple_codecs.low.get_or_insert_with(ZlibStream::new);
                apple_encodings::decode_apple_1bit(&mut self.framebuffer, rect, stream, &data)?;
                Ok(RectOutcome::Pixels)
            }
            encoding::APPLE_ZLIB_8BIT => {
                let len = self.read_u32().await? as usize;
                check_payload_len("apple-zlib-8bit", len)?;
                let data = self.read_exact(len).await?;
                let stream = self.apple_codecs.medium.get_or_insert_with(ZlibStream::new);
                apple_encodings::decode_apple_4bit(&mut self.framebuffer, rect, stream, &data)?;
                Ok(RectOutcome::Pixels)
            }
            encoding::APPLE_ZLIB_16BIT => {
                let len = self.read_u32().await? as usize;
                check_payload_len("apple-zlib-16bit", len)?;
                let data = self.read_exact(len).await?;
                let stream = self.apple_codecs.high.get_or_insert_with(ZlibStream::new);
                apple_encodings::decode_apple_16bit(&mut self.framebuffer, rect, stream, &data)?;
                Ok(RectOutcome::Pixels)
            }
            encoding::APPLE_ENCRYPTION_INFO => {
                // A rekey mid-session: unwrap under the current wrap key and rotate.
                let body = self.read_exact(apple_encodings::REKEY_BODY_LEN).await?;
                let layer = self.record_layer.as_ref().ok_or_else(|| {
                    SessionError::Protocol("rekey received before the record layer".into())
                })?;
                let mut guard = layer
                    .lock()
                    .map_err(|_| SessionError::Protocol("record layer lock poisoned".into()))?;
                let rekey = guard
                    .apply_rekey(&body)
                    .map_err(|e| SessionError::Protocol(e.to_string()))?;
                log::info!(
                    "Apple record layer rekeyed (generation {})",
                    rekey.generation
                );
                self.content_key = Some(guard.wrap_key());
                Ok(RectOutcome::Metadata)
            }
            encoding::APPLE_CURSOR => {
                // u32 cache_id || u32 compressed_len || zlib_payload
                if rect.width.saturating_mul(rect.height) > MAX_CURSOR_PIXELS {
                    return Err(SessionError::Protocol(format!(
                        "apple cursor {}x{} is too large",
                        rect.width, rect.height
                    )));
                }
                let head = self.read_exact(8).await?;
                let cache_id = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
                let compressed_len =
                    u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
                check_payload_len("apple cursor", compressed_len)?;
                let payload = if compressed_len > 0 {
                    self.read_exact(compressed_len).await?
                } else {
                    Vec::new()
                };
                let cursor = AppleCursor {
                    cache_id,
                    compressed_len: compressed_len as u32,
                    payload,
                };
                self.handle_apple_cursor(rect, cursor)?;
                Ok(RectOutcome::Metadata)
            }
            encoding::APPLE_DISPLAY_LAYOUT => {
                let len = self.read_u16().await? as usize;
                let body = self.read_exact(len).await?;
                // The u16 prefix counts the bytes after itself; the parser
                // takes the full rectangle body including the prefix.
                let layout = DisplayLayout::parse(&with_u16_prefix(len as u16, &body))?;
                log::info!(
                    "Apple display layout: {}x{} points, {}x{} px, {} display(s)",
                    layout.scaled_width,
                    layout.scaled_height,
                    layout.backing_width,
                    layout.backing_height,
                    layout.displays.len()
                );
                let (w, h) = layout.backing_geometry();
                if w > 0 && h > 0 {
                    check_framebuffer_size(w as usize, h as usize)?;
                }
                if w > 0
                    && h > 0
                    && (w as usize != self.framebuffer.width()
                        || h as usize != self.framebuffer.height())
                {
                    self.framebuffer.resize(w as usize, h as usize);
                    self.events.push(SessionEvent::Resize(w, h));
                }
                self.display_layout = Some(layout);
                // Re-arm the server's framebuffer sender so cursor updates
                // (0x450) keep flowing across display/session transitions.
                // Native also re-sends SetPixelFormat at each layout.
                self.write_all(&messages::set_pixel_format(&PixelFormat::BGRA8888))
                    .await?;
                self.write_all(&apple::auto_framebuffer_update(
                    self.push_interval_us,
                    0,
                    0,
                    w,
                    h,
                ))
                .await?;
                self.write_all(&messages::framebuffer_update_request(false, 0, 0, w, h))
                    .await?;
                Ok(RectOutcome::Metadata)
            }
            encoding::APPLE_VENDOR_KEYSYMS => {
                let len = self.read_u16().await? as usize;
                let body = self.read_exact(len).await?;
                let _vk = VendorKeysyms::parse(&with_u16_prefix(len as u16, &body))?;
                Ok(RectOutcome::Metadata)
            }
            encoding::APPLE_KEYBOARD_SOURCE => {
                let len = self.read_u16().await? as usize;
                let body = self.read_exact(len).await?;
                let source = KeyboardInputSource::parse(&with_u16_prefix(len as u16, &body))?;
                self.keyboard_input_source = Some(source);
                Ok(RectOutcome::Metadata)
            }
            encoding::APPLE_DEVICE_INFO => {
                let len = self.read_u16().await? as usize;
                let body = self.read_exact(len).await?;
                let info = DeviceInfo::parse(&with_u16_prefix(len as u16, &body))?;
                self.device_info = Some(info);
                Ok(RectOutcome::Metadata)
            }
            encoding::APPLE_MEDIA_ANNOUNCE => {
                // 0x3f2 (1010): media-stream reply. The rectangle body is a
                // u16 length followed by message 1 (ports), 2 (answer) or
                // 3 (error).
                let len = self.read_u16().await? as usize;
                let body = self.read_exact(len).await?;
                match drp_protocol::media_options::parse_media_reply(&body) {
                    Ok(reply) => self.handle_media_reply(reply).await?,
                    Err(e) => {
                        log::warn!("malformed media reply: {e}; using framebuffer");
                        self.media_ports = None;
                        self.media_answered = false;
                        self.fallback_to_framebuffer().await?;
                    }
                }
                Ok(RectOutcome::Metadata)
            }
            encoding::APPLE_CURSOR_POS => Ok(RectOutcome::Metadata),
            encoding::APPLE_DISPLAY_INFO => {
                // 0x44d: 10-byte header + 0x1c per display.
                let head = self.read_exact(10).await?;
                let count = u16::from_be_bytes([head[8], head[9]]) as usize;
                self.read_exact(count * 0x1c).await?;
                Ok(RectOutcome::Metadata)
            }
            other => Err(SessionError::Protocol(format!(
                "unsupported encoding {other:#x} in rect {}x{}",
                h.width, h.height
            ))),
        }
    }

    /// Apply a `0x450` Apple cursor STORE or SELECT.
    fn handle_apple_cursor(&mut self, rect: Rect, cursor: AppleCursor) -> Result<(), SessionError> {
        if cursor.is_select() {
            // SELECT carries no pixels and zeroed geometry: re-apply the cached
            // bitmap and its hotspot.
            if let Some(cached) = self.apple_cursors.get(&cursor.cache_id) {
                let image = encodings::CursorImage {
                    width: cached.bitmap.width,
                    height: cached.bitmap.height,
                    hotspot_x: cached.hotspot_x,
                    hotspot_y: cached.hotspot_y,
                    bgra: cached.bitmap.bgra.clone(),
                };
                self.cursor = Some(image.clone());
                self.events.push(SessionEvent::Cursor(image));
            }
            return Ok(());
        }
        let bitmap =
            apple_encodings::decode_apple_cursor(rect.width, rect.height, &cursor.payload)?;
        // The rectangle's x/y carry the hotspot for a STORE.
        let cached = CachedAppleCursor {
            bitmap,
            hotspot_x: rect.x,
            hotspot_y: rect.y,
        };
        let image = encodings::CursorImage {
            width: cached.bitmap.width,
            height: cached.bitmap.height,
            hotspot_x: cached.hotspot_x,
            hotspot_y: cached.hotspot_y,
            bgra: cached.bitmap.bgra.clone(),
        };
        if !self.apple_cursors.contains_key(&cursor.cache_id)
            && self.apple_cursors.len() >= 64
            && let Some((&oldest, _)) = self.apple_cursors.iter().next()
        {
            self.apple_cursors.remove(&oldest);
        }
        self.apple_cursors.insert(cursor.cache_id, cached);
        self.cursor = Some(image.clone());
        self.events.push(SessionEvent::Cursor(image));
        Ok(())
    }

    // ── Adaptive media (Phase 5) ──────────────────────────────────────────

    /// Prepare an Adaptive media offer for High Performance mode.
    ///
    /// The offer (`0x1c`) is sent when the Mac announces its media stream
    /// (`0x3f2` message 1, which names the UDP ports). `sizes` is the backing
    /// pixel size of each display (one video leg per display).
    ///
    /// The session must already be in High Performance mode (record layer
    /// active). Returns an error otherwise.
    pub async fn start_media(&mut self, sizes: Vec<(u16, u16)>) -> Result<(), SessionError> {
        if !self.high_performance {
            return Err(SessionError::Protocol(
                "adaptive media requires Apple High Performance mode".into(),
            ));
        }
        let sizes = if sizes.is_empty() {
            vec![(
                self.framebuffer.width() as u16,
                self.framebuffer.height() as u16,
            )]
        } else {
            sizes
        };
        let mut uuid = [0u8; 16];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut uuid);
        let key = || {
            let mut k = [0u8; 46];
            rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut k);
            k
        };
        let videos = sizes
            .iter()
            .map(|_| {
                let ssrc = rand::RngCore::next_u32(&mut rand::rngs::OsRng);
                (ssrc, (key(), key()))
            })
            .collect::<Vec<_>>();
        let offer = drp_protocol::media_options::MediaOffer {
            session_uuid: uuid,
            audio_ssrc: rand::RngCore::next_u32(&mut rand::rngs::OsRng),
            audio_keys: (key(), key()),
            videos,
            // One picture of the whole display on one SSRC (tilesPerFrame 1):
            // simpler than the four-strip mode and fully supported by the Mac.
            strips: false,
            codec: drp_protocol::media_options::VideoCodec::Hevc,
            flags: drp_protocol::media_options::FLAGS,
        };
        self.media_offer = Some(MediaSessionState {
            offer,
            sizes,
            offer_out: false,
        });
        // If the Mac already named its ports, send the offer now.
        if self.media_ports.is_some() {
            self.send_media_offer().await?;
        }
        Ok(())
    }

    /// The peer address of the control connection (for direct UDP media legs).
    pub fn peer_addr(&self) -> Option<std::net::SocketAddr> {
        self.conn.peer
    }

    /// The media UDP route matching this session's transport: direct UDP to the
    /// peer for a TCP connection, or the tsnet loopback SOCKS5 proxy for a
    /// tailnet connection.
    pub fn media_route(&self, host: &str) -> Option<crate::media_session::MediaUdpRoute> {
        if let Some(peer) = self.conn.peer {
            return Some(crate::media_session::MediaUdpRoute::Direct { peer });
        }
        // Tailnet: the Mac's media stack binds connected UDP sockets to the
        // viewer's media port (5900 audio / 5901 video), so the source port
        // must equal the media port. Bind it inside the tsnet netstack.
        if let Some(node) = transport::tailscale_node() {
            return Some(crate::media_session::MediaUdpRoute::TailnetPacket {
                node,
                host: host.to_string(),
            });
        }
        let loopback = transport::tailscale_loopback()?;
        Some(crate::media_session::MediaUdpRoute::Socks5 {
            loopback,
            host: host.to_string(),
        })
    }

    /// The current media offer's key pairs, if `start_media` was called.
    pub fn media_keys(&self) -> Option<MediaKeys> {
        let st = self.media_offer.as_ref()?;
        let video = st.offer.videos.first()?;
        Some(MediaKeys {
            audio_keys: st.offer.audio_keys,
            video_keys: video.1,
            viewer_audio_ssrc: st.offer.audio_ssrc,
            viewer_video_ssrc: video.0,
        })
    }

    /// Send the `0x1c` offer for the current media state.
    async fn send_media_offer(&mut self) -> Result<(), SessionError> {
        let Some(st) = self.media_offer.as_mut() else {
            return Ok(());
        };
        if st.offer_out {
            return Ok(());
        }
        let msg = st.offer.configuration(&st.sizes);
        st.offer_out = true;
        self.write_all(&msg).await
    }

    /// Handle a media-stream reply (message 1/2/3 from a 1010 rectangle).
    async fn handle_media_reply(
        &mut self,
        reply: drp_protocol::media_options::MediaReply,
    ) -> Result<(), SessionError> {
        use drp_protocol::media_options::MediaReply;
        log::info!("media reply: {reply:?}");
        self.media_reply = Some(reply.clone());
        match reply {
            MediaReply::Ports {
                audio_port,
                video_port,
                video2_port,
            } => {
                self.media_ports = Some(MediaPorts {
                    audio: audio_port,
                    video: video_port,
                    video2: video2_port,
                });
                // The Mac named its ports: send the offer if we have one.
                self.send_media_offer().await?;
            }
            MediaReply::Answer { videos } => {
                if let Some(st) = self.media_offer.as_mut() {
                    st.offer_out = false;
                }
                self.media_answered = true;
                log::info!("media answer accepted for {videos} video leg(s)");
            }
            MediaReply::Error { kind, sub_code } => {
                if let Some(st) = self.media_offer.as_mut() {
                    st.offer_out = false;
                }
                log::warn!(
                    "media stream refused (type {kind}, sub-code {sub_code}); using framebuffer"
                );
                self.media_ports = None;
                self.media_answered = false;
                self.fallback_to_framebuffer().await?;
            }
            MediaReply::Other(kind) => {
                log::debug!("media reply type {kind} ignored");
            }
        }
        Ok(())
    }

    // ── Input ─────────────────────────────────────────────────────────────

    pub async fn key_event(&mut self, down: bool, keysym: u32) -> Result<(), SessionError> {
        self.write_all(&messages::key_event(down, keysym)).await
    }

    /// True when the negotiated protocol is Apple's `003.889`, whose pointer
    /// button mask numbers buttons the macOS way (bit 1 = right, bit 2 =
    /// middle) instead of RFB's (bit 1 = middle, bit 2 = right).
    fn uses_apple_button_order(&self) -> bool {
        self.info
            .as_ref()
            .is_some_and(|info| info.protocol == ProtocolVersion::Apple3_889)
    }

    /// Translate an RFB button mask (bit 0 left, bit 1 middle, bit 2 right) to
    /// the wire mask the server expects.
    fn wire_button_mask(&self, buttons: u8) -> u8 {
        if self.uses_apple_button_order() {
            (buttons & !0x06) | ((buttons & 0x02) << 1) | ((buttons & 0x04) >> 1)
        } else {
            buttons
        }
    }

    /// True when the server accepts Apple's `0x10` EncryptedInputEvent and we
    /// hold the key it decrypts with (the record-layer content key in High
    /// Performance, or the login wrap key on a Mac's Standard session).
    fn supports_encrypted_input(&self) -> bool {
        if self.content_key.is_none() {
            return false;
        }
        if self.high_performance {
            return true;
        }
        self.info.as_ref().is_some_and(|info| {
            info.protocol == ProtocolVersion::Apple3_889
                && info
                    .server
                    .supports_client_message(apple::c2s::ENCRYPTED_INPUT_EVENT)
        })
    }

    /// True when the server takes Apple's `0x17` precise scroll-wheel message
    /// (kind 11). Apple's viewer sends it only to a Mac whose command bitmap
    /// lists `0x17` (or an Apple server that sent no bitmap); non-Apple RFB
    /// servers get wheel-button events instead.
    pub fn supports_precise_scroll(&self) -> bool {
        self.info.as_ref().is_some_and(|info| {
            info.protocol == ProtocolVersion::Apple3_889
                && (!info.server.is_apple_extended()
                    || info
                        .server
                        .supports_client_message(apple::c2s::GESTURE_EVENT))
        })
    }

    pub async fn pointer_event(&mut self, buttons: u8, x: u16, y: u16) -> Result<(), SessionError> {
        let mask = self.wire_button_mask(buttons);
        self.write_all(&messages::pointer_event(mask, x, y)).await
    }

    /// Pointer event with an explicit click count, sent as Apple's `0x10`
    /// EncryptedInputEvent whenever the server accepts it (High Performance,
    /// or a Mac's Standard session listing `0x10` in its command bitmap) so
    /// the Mac does not chain clicks by its own double-click interval, and as
    /// a plain RFB PointerEvent otherwise.
    pub async fn pointer_click_event(
        &mut self,
        buttons: u8,
        x: u16,
        y: u16,
        clicks: u8,
    ) -> Result<(), SessionError> {
        if self.supports_encrypted_input() {
            if let Some(key) = self.content_key {
                let mask = self.wire_button_mask(buttons);
                return self
                    .write_all(&apple::encrypted_pointer_event(&key, mask, x, y, clicks))
                    .await;
            }
        }
        self.pointer_event(buttons, x, y).await
    }

    /// Scroll the remote content by `(dx, dy)` at framebuffer position `(x, y)`.
    ///
    /// `dx` and `dy` are content movement: positive `dy` moves content down
    /// (scrolls toward the top of the page, like dragging a page down with
    /// natural scrolling); positive `dx` moves content right (scrolls left).
    ///
    /// - `discrete == false` (touch two-finger drag, trackpad two-finger
    ///   scroll): `dx`/`dy` are in points. On a Mac that takes `0x17`, sends
    ///   phased continuous scroll-wheel events (phase `1` began, `2` changed,
    ///   `4` ended, `8` cancelled); otherwise falls back to RFB wheel-button
    ///   clicks (one per ~12 points of travel).
    /// - `discrete == true` (mouse wheel): `dx`/`dy` are in wheel notches. On a
    ///   Mac that takes `0x17`, sends unphased line-based scroll-wheel events
    ///   (one line per notch, `flags = 0`) so the Mac applies its own line
    ///   height and scroll speed; otherwise sends RFB wheel-button clicks.
    pub async fn scroll_event(
        &mut self,
        dx: f64,
        dy: f64,
        x: u16,
        y: u16,
        phase: u32,
        discrete: bool,
    ) -> Result<(), SessionError> {
        let dx = if dx.is_finite() { dx } else { 0.0 };
        let dy = if dy.is_finite() { dy } else { 0.0 };
        if self.supports_precise_scroll() {
            if discrete {
                self.end_open_scroll_gesture(x, y).await?;
                let (nx, ny) = Self::take_whole(&mut self.wheel_remainder, dx, dy, 32.0);
                if nx == 0 && ny == 0 {
                    return Ok(());
                }
                let msg = apple::scroll_wheel_event(
                    nx * 10,
                    ny * 10,
                    nx,
                    ny,
                    x,
                    y,
                    apple::scroll_phase::NONE,
                    0,
                );
                self.write_all(&msg).await
            } else {
                self.precise_scroll_continuous(dx, dy, x, y, phase).await
            }
        } else {
            self.rfb_wheel_fallback(dx, dy, x, y, discrete).await
        }
    }

    async fn precise_scroll_continuous(
        &mut self,
        dx: f64,
        dy: f64,
        x: u16,
        y: u16,
        phase: u32,
    ) -> Result<(), SessionError> {
        use apple::scroll_phase as sp;
        let ending = phase == sp::ENDED || phase == sp::CANCELLED;
        if phase == sp::BEGAN {
            self.scroll_remainder = (0.0, 0.0);
            self.scroll_line_remainder = (0.0, 0.0);
        }

        let (wx, wy) = Self::take_whole(&mut self.scroll_remainder, dx, dy, 512.0);
        // Coarse line deltas (10 points per line) carry their own sub-line
        // remainder so line-based readers stay proportional to point deltas.
        self.scroll_line_remainder.0 += f64::from(wx);
        self.scroll_line_remainder.1 += f64::from(wy);
        let line_x = (self.scroll_line_remainder.0 / 10.0).trunc() as i32;
        let line_y = (self.scroll_line_remainder.1 / 10.0).trunc() as i32;
        self.scroll_line_remainder.0 -= f64::from(line_x) * 10.0;
        self.scroll_line_remainder.1 -= f64::from(line_y) * 10.0;

        let moves = wx != 0 || wy != 0;
        let mut out_phase = phase;
        if phase == sp::BEGAN && !moves {
            // Apps take a gesture's direction from its first event: hold a
            // motionless began until the first movement arrives.
            self.scroll_begin_held = true;
            return Ok(());
        }
        if phase == sp::CHANGED && self.scroll_begin_held {
            if !moves {
                return Ok(());
            }
            self.scroll_begin_held = false;
            out_phase = sp::BEGAN;
        } else if phase == sp::CHANGED && !self.scroll_gesture_open {
            // Callers that stream deltas without an explicit began still get
            // a well-formed gesture opened on their first movement.
            if !moves {
                return Ok(());
            }
            out_phase = sp::BEGAN;
        }
        if ending && (self.scroll_begin_held || !self.scroll_gesture_open) {
            // Touched and lifted without moving: nothing was scrolled.
            self.scroll_begin_held = false;
            self.scroll_gesture_open = false;
            self.scroll_remainder = (0.0, 0.0);
            self.scroll_line_remainder = (0.0, 0.0);
            return Ok(());
        }

        if out_phase == sp::BEGAN {
            self.scroll_gesture_open = true;
        } else if ending {
            self.scroll_gesture_open = false;
            self.scroll_remainder = (0.0, 0.0);
            self.scroll_line_remainder = (0.0, 0.0);
        }

        if !moves && !ending {
            return Ok(());
        }
        let msg = apple::scroll_wheel_event(
            wx,
            wy,
            line_x,
            line_y,
            x,
            y,
            out_phase,
            apple::scroll_flags::CONTINUOUS,
        );
        self.write_all(&msg).await
    }

    async fn end_open_scroll_gesture(&mut self, x: u16, y: u16) -> Result<(), SessionError> {
        self.scroll_begin_held = false;
        self.scroll_remainder = (0.0, 0.0);
        self.scroll_line_remainder = (0.0, 0.0);
        if self.scroll_gesture_open {
            self.scroll_gesture_open = false;
            let msg = apple::scroll_wheel_event(
                0,
                0,
                0,
                0,
                x,
                y,
                apple::scroll_phase::ENDED,
                apple::scroll_flags::CONTINUOUS,
            );
            self.write_all(&msg).await?;
        }
        Ok(())
    }

    async fn rfb_wheel_fallback(
        &mut self,
        dx: f64,
        dy: f64,
        x: u16,
        y: u16,
        discrete: bool,
    ) -> Result<(), SessionError> {
        // RFB wheel buttons are single notches; convert content movement to
        // wheel directions: content moving down = wheel up (0x08), content
        // moving right = wheel left (0x20).
        let (nx, ny) = if discrete {
            Self::take_whole(&mut self.wheel_remainder, dx, dy, 32.0)
        } else {
            // One wheel click per 12 points of finger travel.
            let scale = 1.0 / 12.0;
            Self::take_whole(&mut self.scroll_remainder, dx * scale, dy * scale, 16.0)
        };
        if nx != 0 {
            let button: u8 = if nx > 0 { 0x20 } else { 0x40 };
            for _ in 0..nx.abs() {
                self.pointer_event(button, x, y).await?;
                self.pointer_event(0, x, y).await?;
            }
        }
        if ny != 0 {
            let button: u8 = if ny > 0 { 0x08 } else { 0x10 };
            for _ in 0..ny.abs() {
                self.pointer_event(button, x, y).await?;
                self.pointer_event(0, x, y).await?;
            }
        }
        Ok(())
    }

    /// Accumulate fractional deltas and take the whole units out, capped at
    /// `±max` per axis so a single flick cannot flood the uplink. A direction
    /// reversal drops the old direction's remainder.
    fn take_whole(rem: &mut (f64, f64), dx: f64, dy: f64, max: f64) -> (i32, i32) {
        fn axis(r: &mut f64, add: f64, max: f64) -> i32 {
            if add == 0.0 || !add.is_finite() {
                return 0;
            }
            if r.signum() != add.signum() {
                *r = 0.0;
            }
            *r += add;
            let whole = r.trunc();
            if whole.abs() >= max {
                *r = 0.0;
                return (whole.signum() * max) as i32;
            }
            *r -= whole;
            whole as i32
        }
        (axis(&mut rem.0, dx, max), axis(&mut rem.1, dy, max))
    }

    /// Apple `0x17` GestureEvent kind 3 (Magnify / pinch): `by` is the
    /// magnification delta since the previous event (`0.1` = ten percent
    /// larger). Ignored when the Mac does not accept gesture events.
    pub async fn magnify_event(
        &mut self,
        by: f64,
        x: u16,
        y: u16,
        phase: u64,
        mask: u64,
    ) -> Result<(), SessionError> {
        if !self.supports_gesture_events() {
            return Ok(());
        }
        self.write_all(&apple::magnify_event(by, x, y, phase, mask))
            .await
    }

    /// Apple `0x17` GestureEvent kind 5 (Rotate): `degrees` is positive
    /// counter-clockwise. Ignored when the Mac does not accept gesture events.
    pub async fn rotate_event(
        &mut self,
        degrees: f64,
        x: u16,
        y: u16,
        phase: u64,
        mask: u64,
    ) -> Result<(), SessionError> {
        if !self.supports_gesture_events() {
            return Ok(());
        }
        self.write_all(&apple::rotate_event(degrees, x, y, phase, mask))
            .await
    }

    /// Apple `0x17` GestureEvent kind 7 (Look Up). Ignored when the Mac does
    /// not accept gesture events.
    pub async fn look_up_event(&mut self, x: u16, y: u16) -> Result<(), SessionError> {
        if !self.supports_gesture_events() {
            return Ok(());
        }
        self.write_all(&apple::look_up_event(x, y)).await
    }

    pub async fn client_cut_text(&mut self, text: &str) -> Result<(), SessionError> {
        self.write_all(&messages::client_cut_text(text)).await
    }

    pub async fn request_refresh(&mut self) -> Result<(), SessionError> {
        let w = self.framebuffer.width() as u16;
        let h = self.framebuffer.height() as u16;
        self.write_all(&messages::framebuffer_update_request(false, 0, 0, w, h))
            .await
    }

    /// Ask the server for a fresh, non-incremental image of one rectangle.
    pub async fn request_region_refresh(
        &mut self,
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    ) -> Result<(), SessionError> {
        let fb_w = self.framebuffer.width() as u16;
        let fb_h = self.framebuffer.height() as u16;
        if fb_w == 0 || fb_h == 0 || width == 0 || height == 0 {
            return Ok(());
        }
        let x = x.min(fb_w);
        let y = y.min(fb_h);
        let width = width.min(fb_w - x);
        let height = height.min(fb_h - y);
        if width == 0 || height == 0 {
            return Ok(());
        }
        self.write_all(&messages::framebuffer_update_request(
            false, x, y, width, height,
        ))
        .await
    }

    /// Force a full-screen non-incremental read for macOS's app overview
    /// (App Exposé / Mission Control). The Mac's incremental screen-change
    /// reporting does not include those overlays, so a non-incremental
    /// request is needed to show them.
    pub async fn request_app_switcher_refresh(&mut self) -> Result<(), SessionError> {
        let w = self.framebuffer.width();
        let h = self.framebuffer.height();
        if w == 0 || h == 0 || w > u16::MAX as usize || h > u16::MAX as usize {
            return Ok(());
        }
        self.request_region_refresh(0, 0, w as u16, h as u16).await
    }

    /// Request an in-band resize of the (virtual) display in High Performance
    /// mode: a full dynamic `0x1d` SetDisplayConfiguration descriptor. The
    /// server answers with `0x451` AppleDisplayLayout carrying the geometry it
    /// actually applied.
    pub async fn request_resize(&mut self, width: u16, height: u16) -> Result<(), SessionError> {
        if !self.high_performance {
            return Err(SessionError::Protocol(
                "resize requires Apple High Performance mode".into(),
            ));
        }
        // Narrow the armed/polled region to the single pixel at the origin
        // first: the Mac's capture agent reads a region sized for the old
        // display after a shrink without bounds-checking it. One pixel exists
        // in every mode. The 0x451 answer re-arms at the new geometry.
        self.write_all(&apple::auto_framebuffer_update(
            self.push_interval_us,
            0,
            0,
            1,
            1,
        ))
        .await?;
        self.write_all(&messages::framebuffer_update_request(false, 0, 0, 1, 1))
            .await?;

        let display = DisplayDescriptor::dynamic_display(width as u32, height as u32, 60.0);
        self.write_all(&apple::set_display_configuration(&[display]))
            .await
    }

    /// Select a display (0x0d SetDisplayMessage) or the combined view.
    pub async fn select_display(
        &mut self,
        combine_all_displays: bool,
        display_id: u32,
    ) -> Result<(), SessionError> {
        self.write_all(&apple::set_display(combine_all_displays, display_id))
            .await
    }

    /// Switch the Mac's keyboard input source for this session (`0x1a
    /// SetKeyboardInputSource`), e.g. `com.apple.keylayout.ABC`.
    pub async fn set_keyboard_input_source(&mut self, source_id: &str) -> Result<(), SessionError> {
        if !self.high_performance {
            return Err(SessionError::Protocol(
                "keyboard input source requires Apple High Performance mode".into(),
            ));
        }
        self.write_all(&apple::set_keyboard_input_source(source_id))
            .await
    }

    /// Drop the media stream and go back to the High Performance TCP
    /// framebuffer: re-send `SetEncodings` without the media stream first, then
    /// re-arm the sender for the whole framebuffer. Used when UDP media stalls
    /// or is blocked.
    pub async fn fallback_to_framebuffer(&mut self) -> Result<(), SessionError> {
        if !self.high_performance {
            return Err(SessionError::Protocol(
                "framebuffer fallback requires Apple High Performance mode".into(),
            ));
        }
        let encodings = apple::high_performance_encodings();
        self.write_all(&messages::set_encodings(&encodings)).await?;
        let w = self.framebuffer.width() as u16;
        let h = self.framebuffer.height() as u16;
        self.write_all(&messages::set_pixel_format(&PixelFormat::BGRA8888))
            .await?;
        self.write_all(&apple::auto_framebuffer_update(
            self.push_interval_us,
            0,
            0,
            w,
            h,
        ))
        .await?;
        self.apple_auto_update = true;
        self.write_all(&messages::framebuffer_update_request(false, 0, 0, w, h))
            .await?;
        Ok(())
    }

    pub async fn disconnect(mut self) -> Result<(), SessionError> {
        self.state = SessionState::Closed;
        let _ = self.conn.writer.shutdown().await;
        Ok(())
    }
}

/// Prepend a big-endian `u16` length to a body (Apple metadata encodings carry
/// a `u16` prefix that counts the bytes after itself; the parsers take the full
/// rectangle body including the prefix).
fn with_u16_prefix(len: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// Cleartext identity envelope for direct SRP (type 36):
/// `u32 payload_len || u16 0 || u16 username_len || username || u16 0 || u8 0`.
fn encode_identity_envelope(username: &str) -> Vec<u8> {
    let mut w = drp_protocol::wire::Writer::new();
    let payload_len = 2 + 2 + username.len() + 2 + 1;
    w.u32(payload_len as u32)
        .u16(0)
        .u16(username.len() as u16)
        .bytes(username.as_bytes())
        .u16(0)
        .u8(0);
    w.into_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_envelope_layout() {
        let v = encode_identity_envelope("derek");
        assert_eq!(&v[..4], &[0, 0, 0, 12]);
        assert_eq!(&v[4..6], &[0, 0]);
        assert_eq!(&v[6..8], &[0, 5]);
        assert_eq!(&v[8..13], b"derek");
        assert_eq!(&v[13..16], &[0, 0, 0]);
    }

    #[test]
    fn default_options_encodings() {
        let o = ConnectOptions::default();
        assert_eq!(o.port, 5900);
        assert_eq!(o.encodings[0], encoding::ZRLE);
        assert!(o.encodings.contains(&encoding::RAW));
    }
}
