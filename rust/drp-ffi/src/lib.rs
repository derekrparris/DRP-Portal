// SPDX-License-Identifier: Apache-2.0
//! UniFFI surface for DRP Portal.
//!
//! Swift talks to a `PortalSession` object: commands go in over a channel, a
//! background tokio thread owns the RFB session, and events come back through
//! a `SessionListener` callback interface.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};

use drp_protocol::auth::{AuthPreference, Credentials};
use drp_protocol::framebuffer::TileUpdate;
use drp_session::session::{ConnectOptions, Session, SessionEvent, SessionState};
use drp_session::transport::TransportKind;

mod tailscale;

pub use tailscale::{TailscaleErrorFfi, TailscaleManager, TailscalePeerFfi, TailscaleStatusFfi};

uniffi::setup_scaffolding!();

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
    CutText(String),
    Refresh,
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
            },
        });
    }
    listener.on_event(SessionEventFfi::State {
        state: SessionStateFfi::Streaming,
    });

    loop {
        // Drain queued commands without blocking the message loop.
        while let Ok(cmd) = rx.try_recv() {
            match cmd {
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
                Command::Resize { width, height } => {
                    let _ = session.request_resize(width, height).await;
                }
                Command::CutText(text) => {
                    let _ = session.client_cut_text(&text).await;
                }
                Command::Refresh => {
                    let _ = session.request_refresh().await;
                }
                Command::Disconnect => {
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
        // 50 ms timeout can be dropped without desynchronising the stream;
        // the rest of the message is then read without a timeout.
        let poll = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            session.next_message_type(),
        );
        let msg_type = match poll.await {
            Err(_) => continue, // timeout: loop back to check commands
            Ok(Ok(Some(t))) => t,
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
        };
        match session.handle_message(msg_type).await {
            Ok(true) => {}
            Ok(false) => {
                listener.on_event(SessionEventFfi::State {
                    state: SessionStateFfi::Closed,
                });
                return;
            }
            Err(e) => {
                listener.on_event(SessionEventFfi::Error {
                    message: e.to_string(),
                });
                listener.on_event(SessionEventFfi::State {
                    state: SessionStateFfi::Closed,
                });
                return;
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
