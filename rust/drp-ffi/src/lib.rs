// SPDX-License-Identifier: Apache-2.0
//! UniFFI surface for DRP Portal.
//!
//! Swift talks to a `PortalSession` object: commands go in over a channel, a
//! background tokio thread owns the RFB session, and events come back through
//! a `SessionListener` callback interface.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::{Duration, Instant};

use drp_protocol::auth::{AuthPreference, Credentials};
use drp_protocol::framebuffer::TileUpdate;
use drp_session::session::{ConnectOptions, Session, SessionEvent, SessionState};
use drp_session::transport::TransportKind;

mod tailscale;

pub use tailscale::{TailscaleErrorFfi, TailscaleManager, TailscalePeerFfi, TailscaleStatusFfi};

uniffi::setup_scaffolding!();

/// Routes Rust `log` records to stderr, which the Xcode console shows. Default
/// level is `info`; `RUST_LOG=debug|trace|warn|error|off` overrides it.
pub(crate) fn init_logging() {
    use std::sync::Once;
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let level = match std::env::var("RUST_LOG") {
            Ok(v) if v.eq_ignore_ascii_case("trace") => log::LevelFilter::Trace,
            Ok(v) if v.eq_ignore_ascii_case("debug") => log::LevelFilter::Debug,
            Ok(v) if v.eq_ignore_ascii_case("warn") => log::LevelFilter::Warn,
            Ok(v) if v.eq_ignore_ascii_case("error") => log::LevelFilter::Error,
            Ok(v) if v.eq_ignore_ascii_case("off") => log::LevelFilter::Off,
            _ => log::LevelFilter::Info,
        };
        if log::set_logger(&STDERR_LOGGER).is_ok() {
            log::set_max_level(level);
        }
    });
}

struct StderrLogger;

static STDERR_LOGGER: StderrLogger = StderrLogger;

impl log::Log for StderrLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata()) {
            eprintln!(
                "[{}] {}: {}",
                record.level(),
                record.target(),
                record.args()
            );
        }
    }

    fn flush(&self) {}
}

/// How to reach the remote host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TransportConfig {
    Direct,
    Tailscale,
}

/// Which auth branch the user prefers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum AuthMode {
    Auto,
    Account,
    VncPassword,
}

/// Quality preset (maps to an encoding list in later phases).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum QualityPreset {
    HighPerformance,
    Balanced,
    LowBandwidth,
}

/// Options for opening a session.
#[derive(Debug, Clone, uniffi::Record)]
pub struct ConnectOptionsFfi {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub auth_mode: AuthMode,
    pub transport: TransportConfig,
    pub quality: QualityPreset,
    /// In High Performance mode, also negotiate Adaptive HEVC/AAC-ELD media
    /// over UDP (0x1c offer when the Mac announces its ports).
    pub adaptive_media: bool,
}

/// Session lifecycle state surfaced to the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SessionStateFfi {
    Idle,
    Resolving,
    Connecting,
    Authenticating,
    Negotiating,
    Streaming,
    Reconnecting,
    Closed,
}

impl From<SessionState> for SessionStateFfi {
    fn from(s: SessionState) -> Self {
        match s {
            SessionState::Idle => SessionStateFfi::Idle,
            SessionState::Resolving => SessionStateFfi::Resolving,
            SessionState::Connecting => SessionStateFfi::Connecting,
            SessionState::Authenticating => SessionStateFfi::Authenticating,
            SessionState::Negotiating => SessionStateFfi::Negotiating,
            SessionState::Streaming => SessionStateFfi::Streaming,
            SessionState::Reconnecting => SessionStateFfi::Reconnecting,
            SessionState::Closed => SessionStateFfi::Closed,
        }
    }
}

/// What the handshake learned about the server.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SessionInfoFfi {
    pub protocol: String,
    pub auth_method: String,
    pub desktop_name: String,
    pub width: u16,
    pub height: u16,
    /// True when the Mac accepts Apple `0x17` gesture events (pinch, rotate,
    /// Look Up).
    pub supports_gestures: bool,
}

/// A dirty-tile update ready for the renderer.
#[derive(Debug, Clone, uniffi::Record)]
pub struct TileUpdateFfi {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
}

/// A cursor shape update (RichCursor `-239` or Apple `0x450`).
#[derive(Debug, Clone, uniffi::Record)]
pub struct CursorUpdateFfi {
    pub hotspot_x: u32,
    pub hotspot_y: u32,
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
}

/// Events delivered to Swift.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum SessionEventFfi {
    State {
        state: SessionStateFfi,
    },
    Info {
        info: SessionInfoFfi,
    },
    Tiles {
        tiles: Vec<TileUpdateFfi>,
        width: u32,
        height: u32,
    },
    Bell,
    Clipboard {
        text: String,
    },
    Resize {
        width: u16,
        height: u16,
    },
    Cursor {
        cursor: CursorUpdateFfi,
    },
    /// One HEVC access unit from the Adaptive media stream (length-prefixed
    /// NAL units ready for VideoToolbox).
    VideoAccessUnit {
        /// Length-prefixed NAL units (4-byte big-endian length before each NAL).
        data: Vec<u8>,
        timestamp: u32,
        ssrc: u32,
        /// True when the access unit contains an IDR (decoder reset point).
        is_keyframe: bool,
    },
    /// One AAC-ELD access unit (480 samples at 48 kHz stereo) from the media stream.
    AudioFrame {
        data: Vec<u8>,
        timestamp: u32,
        ssrc: u32,
    },
    Error {
        message: String,
    },
}

/// Callback interface implemented in Swift.
#[uniffi::export(callback_interface)]
pub trait SessionListener: Send + Sync {
    fn on_event(&self, event: SessionEventFfi);
}

enum Command {
    Key {
        down: bool,
        keysym: u32,
    },
    Pointer {
        buttons: u8,
        x: u16,
        y: u16,
    },
    PointerClick {
        buttons: u8,
        x: u16,
        y: u16,
        clicks: u8,
    },
    Magnify {
        by: f64,
        x: u16,
        y: u16,
        phase: u64,
        mask: u64,
    },
    Rotate {
        degrees: f64,
        x: u16,
        y: u16,
        phase: u64,
        mask: u64,
    },
    LookUp {
        x: u16,
        y: u16,
    },
    Scroll {
        dx: f64,
        dy: f64,
        x: u16,
        y: u16,
        phase: u32,
        discrete: bool,
    },
    CutText(String),
    Refresh,
    RefreshAppSwitcher,
    /// Drop the adaptive media stream and resume the High Performance TCP
    /// framebuffer.
    FallbackToFramebuffer,
    Resize {
        width: u16,
        height: u16,
    },
    Disconnect,
}

/// A live portal session.
#[derive(uniffi::Object)]
pub struct PortalSession {
    commands: Sender<Command>,
}

#[uniffi::export]
impl PortalSession {
    /// Connect and start streaming. Events arrive on `listener`.
    #[uniffi::constructor]
    pub fn connect(options: ConnectOptionsFfi, listener: Box<dyn SessionListener>) -> Arc<Self> {
        init_logging();
        let listener: Arc<dyn SessionListener> = Arc::from(listener);
        let (tx, rx) = channel::<Command>();
        let session = Arc::new(Self { commands: tx });
        let worker_listener = Arc::clone(&listener);
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            rt.block_on(run_session(options, rx, worker_listener));
        });
        session
    }

    pub fn key_event(&self, down: bool, keysym: u32) {
        let _ = self.commands.send(Command::Key { down, keysym });
    }

    pub fn pointer_event(&self, buttons: u8, x: u16, y: u16) {
        let _ = self.commands.send(Command::Pointer { buttons, x, y });
    }

    /// Pointer event with an explicit click count (Apple `0x10` in High
    /// Performance mode, plain PointerEvent otherwise).
    pub fn pointer_click_event(&self, buttons: u8, x: u16, y: u16, clicks: u8) {
        let _ = self.commands.send(Command::PointerClick {
            buttons,
            x,
            y,
            clicks,
        });
    }

    /// Apple `0x17` Magnify (pinch) gesture event at framebuffer position
    /// `(x, y)`: `by` is the magnification delta since the previous event
    /// (`0.1` = ten percent larger). Ignored when the server does not accept
    /// gesture events.
    pub fn magnify_event(&self, by: f64, x: u16, y: u16, phase: u64, mask: u64) {
        let _ = self.commands.send(Command::Magnify {
            by,
            x,
            y,
            phase,
            mask,
        });
    }

    /// Apple `0x17` Rotate gesture event: `degrees` is positive
    /// counter-clockwise. Ignored when the server does not accept gesture
    /// events.
    pub fn rotate_event(&self, degrees: f64, x: u16, y: u16, phase: u64, mask: u64) {
        let _ = self.commands.send(Command::Rotate {
            degrees,
            x,
            y,
            phase,
            mask,
        });
    }

    /// Apple `0x17` Look Up gesture event at framebuffer position `(x, y)`.
    /// Ignored when the server does not accept gesture events.
    pub fn look_up_event(&self, x: u16, y: u16) {
        let _ = self.commands.send(Command::LookUp { x, y });
    }

    /// Scroll the remote content by `(dx, dy)` at framebuffer position `(x, y)`.
    /// Positive `dy` moves content down (scrolls up the page); positive `dx`
    /// moves content right (scrolls left). `discrete == false` takes point
    /// deltas with a scroll phase (`1` began, `2` changed, `4` ended,
    /// `8` cancelled); `discrete == true` takes wheel-notch deltas.
    pub fn scroll_event(&self, dx: f64, dy: f64, x: u16, y: u16, phase: u32, discrete: bool) {
        let _ = self.commands.send(Command::Scroll {
            dx,
            dy,
            x,
            y,
            phase,
            discrete,
        });
    }

    /// Request an in-band resize in High Performance mode.
    pub fn request_resize(&self, width: u16, height: u16) {
        let _ = self.commands.send(Command::Resize { width, height });
    }

    pub fn client_cut_text(&self, text: String) {
        let _ = self.commands.send(Command::CutText(text));
    }

    pub fn request_refresh(&self) {
        let _ = self.commands.send(Command::Refresh);
    }

    /// Force a fresh read of the region where macOS draws the application
    /// switcher, and a fresh media picture when the media stream is active.
    pub fn request_app_switcher_refresh(&self) {
        let _ = self.commands.send(Command::RefreshAppSwitcher);
    }

    /// Drop the adaptive media stream and resume the High Performance TCP
    /// framebuffer when video does not decode.
    pub fn fallback_to_framebuffer(&self) {
        let _ = self.commands.send(Command::FallbackToFramebuffer);
    }

    pub fn disconnect(&self) {
        let _ = self.commands.send(Command::Disconnect);
    }
}

fn to_connect_options(o: &ConnectOptionsFfi) -> ConnectOptions {
    let auth_preference = match o.auth_mode {
        AuthMode::Auto => AuthPreference::Auto,
        AuthMode::Account => AuthPreference::Account,
        AuthMode::VncPassword => AuthPreference::VncPassword,
    };
    let transport = match o.transport {
        TransportConfig::Direct => TransportKind::Tcp,
        TransportConfig::Tailscale => TransportKind::Tailscale,
    };
    let mut options = ConnectOptions {
        host: o.host.clone(),
        port: o.port,
        credentials: Credentials {
            username: o.username.clone(),
            password: o.password.clone(),
        },
        auth_preference,
        transport,
        ..ConnectOptions::default()
    };
    // Quality preset: High Performance asks for Apple High Performance mode
    // (the session then advertises the Apple encodings it can decode).
    match o.quality {
        QualityPreset::HighPerformance => {
            options.high_performance = true;
            options.adaptive_media = o.adaptive_media;
        }
        QualityPreset::Balanced | QualityPreset::LowBandwidth => {}
    }
    options
}

fn tiles_from(fb: &mut drp_protocol::framebuffer::Framebuffer) -> Vec<TileUpdateFfi> {
    fb.take_dirty_tiles()
        .into_iter()
        .map(|t: TileUpdate| TileUpdateFfi {
            x: t.x as u32,
            y: t.y as u32,
            width: t.width as u32,
            height: t.height as u32,
            bgra: t.bgra,
        })
        .collect()
}

/// Ask the Mac for a fresh full-screen image of its app overview. Adaptive
/// media gets an RTCP PLI instead: the overview is part of the video stream.
async fn send_app_switcher_refresh(session: &mut Session) {
    if let Err(e) = session.request_app_switcher_refresh().await {
        log::debug!("app overview refresh failed: {e}");
    }
}

async fn run_session(
    options: ConnectOptionsFfi,
    rx: Receiver<Command>,
    listener: Arc<dyn SessionListener>,
) {
    listener.on_event(SessionEventFfi::State {
        state: SessionStateFfi::Connecting,
    });
    let opts = to_connect_options(&options);
    let mut session = match Session::connect(&opts).await {
        Ok(s) => s,
        Err(e) => {
            log::error!("session connect failed: {e}");
            listener.on_event(SessionEventFfi::Error {
                message: e.to_string(),
            });
            listener.on_event(SessionEventFfi::State {
                state: SessionStateFfi::Closed,
            });
            return;
        }
    };

    if let Some(info) = &session.info {
        listener.on_event(SessionEventFfi::Info {
            info: SessionInfoFfi {
                protocol: format!("{:?}", info.protocol),
                auth_method: info.auth_method.name().to_string(),
                desktop_name: info.server.name.clone(),
                width: info.server.width,
                height: info.server.height,
                supports_gestures: session.supports_gesture_events(),
            },
        });
    }
    listener.on_event(SessionEventFfi::State {
        state: SessionStateFfi::Streaming,
    });

    // Adaptive media: prepare the 0x1c offer; it goes out when the Mac
    // announces its media ports (0x3f2 message 1).
    if opts.adaptive_media {
        let sizes = vec![(
            session.framebuffer.width() as u16,
            session.framebuffer.height() as u16,
        )];
        if let Err(e) = session.start_media(sizes).await {
            listener.on_event(SessionEventFfi::Error {
                message: format!("adaptive media: {e}"),
            });
        }
    }
    let mut media: Option<drp_session::media_session::MediaSession> = None;
    let mut media_started = false;
    // App-switcher refreshes are forced full-band reads on the Mac. Keep at
    // most one in flight and remember one pending request so a held button
    // cannot queue a backlog of captures behind a slow server.
    let mut switcher_refresh_in_flight: Option<Instant> = None;
    let mut switcher_refresh_queued = false;

    loop {
        // Drain queued commands without blocking the message loop.
        loop {
            match rx.try_recv() {
                Ok(cmd) => match cmd {
                    Command::Key { down, keysym } => {
                        let _ = session.key_event(down, keysym).await;
                    }
                    Command::Pointer { buttons, x, y } => {
                        let _ = session.pointer_event(buttons, x, y).await;
                    }
                    Command::PointerClick {
                        buttons,
                        x,
                        y,
                        clicks,
                    } => {
                        let _ = session.pointer_click_event(buttons, x, y, clicks).await;
                    }
                    Command::Magnify {
                        by,
                        x,
                        y,
                        phase,
                        mask,
                    } => {
                        let _ = session.magnify_event(by, x, y, phase, mask).await;
                    }
                    Command::Rotate {
                        degrees,
                        x,
                        y,
                        phase,
                        mask,
                    } => {
                        let _ = session.rotate_event(degrees, x, y, phase, mask).await;
                    }
                    Command::LookUp { x, y } => {
                        let _ = session.look_up_event(x, y).await;
                    }
                    Command::Scroll {
                        dx,
                        dy,
                        x,
                        y,
                        phase,
                        discrete,
                    } => {
                        let _ = session.scroll_event(dx, dy, x, y, phase, discrete).await;
                    }
                    Command::Resize { width, height } => {
                        let _ = session.request_resize(width, height).await;
                    }
                    Command::CutText(text) => {
                        let _ = session.client_cut_text(&text).await;
                    }
                    Command::Refresh => {
                        let _ = session.request_refresh().await;
                        if let Some(m) = &media {
                            m.request_keyframe();
                        }
                    }
                    Command::RefreshAppSwitcher => {
                        if let Some(m) = &media {
                            m.request_keyframe();
                        } else {
                            let retry = switcher_refresh_in_flight
                                .is_some_and(|sent| sent.elapsed() > Duration::from_millis(400));
                            if switcher_refresh_in_flight.is_some() && !retry {
                                switcher_refresh_queued = true;
                            } else {
                                send_app_switcher_refresh(&mut session).await;
                                switcher_refresh_in_flight = Some(Instant::now());
                                switcher_refresh_queued = false;
                            }
                        }
                    }
                    Command::FallbackToFramebuffer => {
                        log::warn!("falling back to the High Performance framebuffer");
                        media = None;
                        let _ = session.fallback_to_framebuffer().await;
                    }
                    Command::Disconnect => {
                        let _ = session.disconnect().await;
                        listener.on_event(SessionEventFfi::State {
                            state: SessionStateFfi::Closed,
                        });
                        return;
                    }
                },
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    log::info!("session handle released; closing connection");
                    let _ = session.disconnect().await;
                    listener.on_event(SessionEventFfi::State {
                        state: SessionStateFfi::Closed,
                    });
                    return;
                }
            }
        }

        // Wait for a server message or a command. `next_message_type` is
        // cancel-safe (it consumes a byte only once it has arrived), so the
        // 50 ms timeout can be dropped without desynchronising the stream.
        let poll = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            session.next_message_type(),
        );
        // On timeout (no RFB message within 50 ms) fall through to drain
        // media events and check commands; do not `continue` or media events
        // would be starved when the Mac sends no RFB pixels.
        match poll.await {
            Err(_) => {} // timeout
            Ok(Ok(Some(msg_type))) => {
                // A half-received message must not hang the whole session
                // forever (a stalled TCP connection can otherwise freeze the
                // screen with no error or reconnect).
                let body = tokio::time::timeout(
                    std::time::Duration::from_secs(15),
                    session.handle_message(msg_type),
                )
                .await;
                match body {
                    Ok(Ok(true)) => {}
                    Ok(Ok(false)) => {
                        listener.on_event(SessionEventFfi::State {
                            state: SessionStateFfi::Closed,
                        });
                        return;
                    }
                    Ok(Err(e)) => {
                        log::error!("session message error: {e}");
                        listener.on_event(SessionEventFfi::Error {
                            message: e.to_string(),
                        });
                        listener.on_event(SessionEventFfi::State {
                            state: SessionStateFfi::Closed,
                        });
                        return;
                    }
                    Err(_) => {
                        let message = "timed out reading server message".to_string();
                        log::error!("{message}");
                        listener.on_event(SessionEventFfi::Error { message });
                        listener.on_event(SessionEventFfi::State {
                            state: SessionStateFfi::Closed,
                        });
                        return;
                    }
                }
                // A framebuffer update usually answers the forced band read:
                // allow the next queued app-switcher refresh to go out now.
                if msg_type == drp_protocol::messages::s2c::FRAMEBUFFER_UPDATE
                    && switcher_refresh_in_flight.is_some()
                {
                    switcher_refresh_in_flight = None;
                    if switcher_refresh_queued {
                        switcher_refresh_queued = false;
                        if let Some(m) = &media {
                            m.request_keyframe();
                        } else {
                            send_app_switcher_refresh(&mut session).await;
                            switcher_refresh_in_flight = Some(Instant::now());
                        }
                    }
                }
            }
            Ok(Ok(None)) => {
                listener.on_event(SessionEventFfi::State {
                    state: SessionStateFfi::Closed,
                });
                return;
            }
            Ok(Err(e)) => {
                listener.on_event(SessionEventFfi::Error {
                    message: e.to_string(),
                });
                listener.on_event(SessionEventFfi::State {
                    state: SessionStateFfi::Closed,
                });
                return;
            }
        }

        // Start the UDP media receivers once the Mac named its ports and the
        // offer has keys.
        if opts.adaptive_media
            && !media_started
            && let (Some(ports), Some(keys), Some(route)) = (
                session.media_ports,
                session.media_keys(),
                session.media_route(&opts.host),
            )
        {
            media_started = true;
            match drp_session::media_session::MediaSession::start(
                drp_session::media_session::MediaSessionConfig {
                    audio_port: ports.audio,
                    video_port: ports.video,
                    audio_local_port: None,
                    video_local_port: None,
                    audio_keys: keys.audio_keys,
                    video_keys: keys.video_keys,
                    route,
                    strips: false,
                },
            )
            .await
            {
                Ok(m) => media = Some(m),
                Err(e) => {
                    log::warn!("media receivers failed: {e}; falling back to framebuffer");
                    let _ = session.fallback_to_framebuffer().await;
                }
            }
        }

        // Drain media events into FFI events.
        if let Some(m) = &media {
            for ev in m.drain_events() {
                match ev {
                    drp_session::media_session::MediaEvent::VideoAccessUnit {
                        nals,
                        timestamp,
                        ssrc,
                        irap,
                        ..
                    } => {
                        let data = drp_protocol::media::length_prefix(&nals);
                        listener.on_event(SessionEventFfi::VideoAccessUnit {
                            data,
                            timestamp,
                            ssrc,
                            is_keyframe: irap,
                        });
                    }
                    drp_session::media_session::MediaEvent::AudioFrame {
                        data,
                        timestamp,
                        ssrc,
                    } => listener.on_event(SessionEventFfi::AudioFrame {
                        data,
                        timestamp,
                        ssrc,
                    }),
                    drp_session::media_session::MediaEvent::Error(message)
                    | drp_session::media_session::MediaEvent::Stalled(message) => {
                        // UDP media failed or went silent: drop the media session and
                        // ask the Mac for the High Performance TCP framebuffer again.
                        // This is a degradation, not a failed session, so stay streaming.
                        log::warn!("media unavailable: {message}; falling back to framebuffer");
                        media = None;
                        let _ = session.fallback_to_framebuffer().await;
                    }
                }
            }
        }

        for ev in session.take_events() {
            match ev {
                SessionEvent::Frame => {
                    let tiles = tiles_from(&mut session.framebuffer);
                    if !tiles.is_empty() {
                        listener.on_event(SessionEventFfi::Tiles {
                            tiles,
                            width: session.framebuffer.width() as u32,
                            height: session.framebuffer.height() as u32,
                        });
                    }
                }
                SessionEvent::Bell => listener.on_event(SessionEventFfi::Bell),
                SessionEvent::Clipboard(text) => {
                    listener.on_event(SessionEventFfi::Clipboard { text })
                }
                SessionEvent::Resize(width, height) => {
                    listener.on_event(SessionEventFfi::Resize { width, height })
                }
                SessionEvent::Cursor(c) => listener.on_event(SessionEventFfi::Cursor {
                    cursor: CursorUpdateFfi {
                        hotspot_x: c.hotspot_x as u32,
                        hotspot_y: c.hotspot_y as u32,
                        width: c.width as u32,
                        height: c.height as u32,
                        bgra: c.bgra,
                    },
                }),
                SessionEvent::State(s) => {
                    listener.on_event(SessionEventFfi::State { state: s.into() })
                }
                SessionEvent::Info(_) | SessionEvent::Message { .. } => {}
            }
        }
    }
}

/// Library version, for diagnostics.
#[uniffi::export]
pub fn protocol_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Connect, authenticate and negotiate, then disconnect — the "Test
/// connection" action in the Add Host sheet.
///
/// Returns the server's `SessionInfoFfi` (protocol, auth method, desktop
/// name, geometry) on success, or the error message on failure. Blocks the
/// calling thread for the length of the handshake, so call it off the main
/// actor.
#[uniffi::export]
pub fn probe(options: ConnectOptionsFfi) -> Result<SessionInfoFfi, ProbeError> {
    init_logging();
    let opts = to_connect_options(&options);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| ProbeError::Failed {
            message: format!("runtime: {e}"),
        })?;
    rt.block_on(async move {
        let session = Session::connect(&opts)
            .await
            .map_err(|e| ProbeError::Failed {
                message: e.to_string(),
            })?;
        let supports_gestures = session.supports_gesture_events();
        let info = session
            .info
            .as_ref()
            .map(|info| SessionInfoFfi {
                protocol: format!("{:?}", info.protocol),
                auth_method: info.auth_method.name().to_string(),
                desktop_name: info.server.name.clone(),
                width: info.server.width,
                height: info.server.height,
                supports_gestures,
            })
            .ok_or_else(|| ProbeError::Failed {
                message: "server sent no ServerInit".into(),
            });
        let _ = session.disconnect().await;
        info
    })
}

/// Why a `probe` failed.
#[derive(Debug, Clone, thiserror::Error, uniffi::Error)]
pub enum ProbeError {
    #[error("{message}")]
    Failed { message: String },
}
