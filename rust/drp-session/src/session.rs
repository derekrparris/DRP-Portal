// SPDX-License-Identifier: Apache-2.0
//! Session lifecycle state machine and the RFB client driver.
//!
//! The session owns the transport, performs the handshake and authentication,
//! then runs a message loop that decodes framebuffer updates into a
//! [`Framebuffer`] and emits events.

use std::time::Duration;

use drp_protocol::auth::{self, AuthError, AuthMethod, AuthPreference, Credentials};
use drp_protocol::encodings::{self, ZlibStream};
use drp_protocol::framebuffer::{Framebuffer, Rect};
use drp_protocol::handshake::{
    self, PixelFormat, ProtocolVersion, SecurityResult, SecurityType, SecurityTypes, ServerInit,
};
use drp_protocol::messages::{self, RectHeader, encoding};
use drp_protocol::wire::{Reader, WireError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::transport::{self, Connection, TransportError, TransportKind};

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
    /// Sanitized trace of a decoded server message (kind + byte count, no payload).
    Message {
        kind: &'static str,
        bytes: usize,
    },
}

/// A connected RFB session.
pub struct Session {
    conn: Connection,
    buf: Vec<u8>,
    state: SessionState,
    pub info: Option<SessionInfo>,
    pub framebuffer: Framebuffer,
    zlib: ZlibStream,
    pixel_format: PixelFormat,
    events: Vec<SessionEvent>,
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
            pixel_format: PixelFormat::BGRA8888,
            events,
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
        Ok(session)
    }

    /// Drain queued events.
    pub fn take_events(&mut self) -> Vec<SessionEvent> {
        std::mem::take(&mut self.events)
    }

    pub fn state(&self) -> SessionState {
        self.state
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
                    self.write_all(&[method.security_type() as u8]).await?;
                    method.security_type()
                }
            }
        } else {
            let t = self.read_u32().await? as u8;
            SecurityType::from_u8(t).ok_or(SessionError::NoSecurityType)?
        };

        // 3. Authentication
        let method = self.authenticate(security_type, options).await?;

        // 4. SecurityResult. Not sent for type None outside Apple 3.889, and
        // already consumed inside the type-33 exchange (it follows the proof
        // blob in the same frame).
        let result_consumed = security_type == SecurityType::AppleRsaSrp;
        if !result_consumed
            && !(security_type == SecurityType::None
                && !matches!(version, ProtocolVersion::Apple3_889))
        {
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

        // 5. ClientInit (shared = true) → ServerInit
        self.write_all(&handshake::encode_client_init(true)).await?;
        let width = self.read_u16().await?;
        let height = self.read_u16().await?;
        let pf_raw = self.read_exact(16).await?;
        let mut r = Reader::new(&pf_raw);
        let pixel_format =
            PixelFormat::parse(&mut r).map_err(|e| SessionError::Protocol(e.to_string()))?;
        let name_len = self.read_u32().await? as usize;
        let name = String::from_utf8_lossy(&self.read_exact(name_len).await?).to_string();
        let server = ServerInit {
            width,
            height,
            pixel_format,
            name,
        };

        self.framebuffer = Framebuffer::new(width as usize, height as usize);
        self.pixel_format = PixelFormat::BGRA8888;

        // 6. Negotiate: request BGRA8888 and our encodings.
        self.write_all(&messages::set_pixel_format(&PixelFormat::BGRA8888))
            .await?;
        self.write_all(&messages::set_encodings(&options.encodings))
            .await?;
        self.write_all(&messages::framebuffer_update_request(
            false, 0, 0, width, height,
        ))
        .await?;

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

        // 5. s2c2: proof blob (u32 len || bytes), then a separate u32 SecurityResult
        let len = self.read_u32().await? as usize;
        let body = self.read_exact(len).await?;
        let result = self.read_u32().await?;
        if result != 0 {
            return Err(SessionError::AuthRejected(format!(
                "SRP auth rejected (result {result})"
            )));
        }
        match apple_srp::parse_srp_proof_blob(&body)? {
            Some(m2) if apple_srp::verify_m2(&client, &m2) => {}
            Some(_) => {
                return Err(SessionError::AuthRejected(
                    "server SRP proof mismatch".into(),
                ));
            }
            None => {
                return Err(SessionError::Protocol(
                    "SRP succeeded but the proof blob is not a 64-byte M2".into(),
                ));
            }
        }
        let _wrap_key = apple_srp::wrap_key(client.session_key());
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
        let _wrap_key = client.verify(&server_proof)?;
        Ok(AuthMethod::AppleDirectSrp)
    }

    // ── Message loop ──────────────────────────────────────────────────────

    /// Process one server message. Returns `false` when the connection closed.
    pub async fn poll_once(&mut self) -> Result<bool, SessionError> {
        let msg_type = match self.read_u8().await {
            Ok(t) => t,
            Err(SessionError::Closed) => {
                self.state = SessionState::Closed;
                self.events.push(SessionEvent::State(SessionState::Closed));
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        match msg_type {
            messages::s2c::FRAMEBUFFER_UPDATE => {
                let _pad = self.read_u8().await?;
                let count = self.read_u16().await?;
                let before = self.framebuffer.width() * self.framebuffer.height();
                for _ in 0..count {
                    self.handle_rect().await?;
                }
                let _ = before;
                self.events.push(SessionEvent::Message {
                    kind: "framebuffer-update",
                    bytes: count as usize,
                });
                self.events.push(SessionEvent::Frame);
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
                let text = String::from_utf8_lossy(&self.read_exact(len).await?).to_string();
                self.events.push(SessionEvent::Clipboard(text));
            }
            other => {
                return Err(SessionError::Protocol(format!(
                    "unsupported server message {other:#04x}"
                )));
            }
        }
        Ok(true)
    }

    async fn handle_rect(&mut self) -> Result<(), SessionError> {
        let raw = self.read_exact(12).await?;
        let mut r = Reader::new(&raw);
        let h = RectHeader::parse(&mut r)?;
        let rect = Rect::new(
            h.x as usize,
            h.y as usize,
            h.width as usize,
            h.height as usize,
        );
        match h.encoding {
            encoding::RAW => {
                let bpp = self.pixel_format.bytes_per_pixel();
                let data = self.read_exact(rect.width * rect.height * bpp).await?;
                encodings::decode_raw(&mut self.framebuffer, &self.pixel_format, rect, &data)?;
            }
            encoding::COPY_RECT => {
                let data = self.read_exact(4).await?;
                let mut r = Reader::new(&data);
                encodings::decode_copy_rect(&mut self.framebuffer, rect, &mut r)?;
            }
            encoding::HEXTILE => {
                let bpp = self.pixel_format.bytes_per_pixel();
                let max = rect.width.div_ceil(16) * rect.height.div_ceil(16) * (1 + 16 * 16 * bpp);
                let data = self.read_exact(max).await?;
                let mut r = Reader::new(&data);
                encodings::decode_hextile(&mut self.framebuffer, &self.pixel_format, rect, &mut r)?;
            }
            encoding::ZRLE => {
                let len = self.read_u32().await? as usize;
                let data = self.read_exact(len).await?;
                encodings::decode_zrle(
                    &mut self.framebuffer,
                    &self.pixel_format,
                    rect,
                    &mut self.zlib,
                    &data,
                )?;
            }
            encoding::ZLIB => {
                let len = self.read_u32().await? as usize;
                let data = self.read_exact(len).await?;
                encodings::decode_zlib(
                    &mut self.framebuffer,
                    &self.pixel_format,
                    rect,
                    &mut self.zlib,
                    &data,
                )?;
            }
            encoding::DESKTOP_SIZE => {
                self.framebuffer.resize(rect.width, rect.height);
                self.events.push(SessionEvent::Resize(h.width, h.height));
                self.write_all(&messages::framebuffer_update_request(
                    false, 0, 0, h.width, h.height,
                ))
                .await?;
            }
            encoding::CURSOR | encoding::X_CURSOR => {
                let bpp = self.pixel_format.bytes_per_pixel();
                let pixels = rect.width * rect.height * bpp;
                let mask = rect.width.div_ceil(8) * rect.height;
                self.read_exact(pixels + mask).await?;
            }
            encoding::LAST_RECT => {}
            other => {
                return Err(SessionError::Protocol(format!(
                    "unsupported encoding {other:#x} in rect {}x{}",
                    h.width, h.height
                )));
            }
        }
        Ok(())
    }

    // ── Input ─────────────────────────────────────────────────────────────

    pub async fn key_event(&mut self, down: bool, keysym: u32) -> Result<(), SessionError> {
        self.write_all(&messages::key_event(down, keysym)).await
    }

    pub async fn pointer_event(&mut self, buttons: u8, x: u16, y: u16) -> Result<(), SessionError> {
        self.write_all(&messages::pointer_event(buttons, x, y))
            .await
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

    pub async fn disconnect(mut self) -> Result<(), SessionError> {
        self.state = SessionState::Closed;
        let _ = self.conn.writer.shutdown().await;
        Ok(())
    }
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
