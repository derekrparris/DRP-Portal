// SPDX-License-Identifier: Apache-2.0
//! FFI session lifecycle: releasing the Swift handle must close the RFB
//! connection even when the caller never sent an explicit Disconnect.

use std::io::{Read, Write};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use drp_ffi::{
    AuthMode, ConnectOptionsFfi, PortalSession, QualityPreset, SessionEventFfi, SessionListener,
    TransportConfig,
};
use drp_protocol::handshake::PixelFormat;
use drp_protocol::wire::Writer;

struct Listener {
    events: mpsc::Sender<String>,
}

impl SessionListener for Listener {
    fn on_event(&self, event: SessionEventFfi) {
        let name = match event {
            SessionEventFfi::State { state } => format!("state:{state:?}"),
            SessionEventFfi::Info { .. } => "info".to_string(),
            _ => "other".to_string(),
        };
        let _ = self.events.send(name);
    }
}

fn options(port: u16) -> ConnectOptionsFfi {
    ConnectOptionsFfi {
        host: "127.0.0.1".into(),
        port,
        username: String::new(),
        password: String::new(),
        auth_mode: AuthMode::Auto,
        transport: TransportConfig::Direct,
        quality: QualityPreset::Balanced,
        adaptive_media: false,
    }
}

#[test]
fn dropping_portal_session_closes_the_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (closed_tx, closed_rx) = mpsc::channel();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        sock.write_all(b"RFB 003.008\n").unwrap();
        let mut banner = [0u8; 12];
        sock.read_exact(&mut banner).unwrap();
        sock.write_all(&[1u8, 1]).unwrap();
        let mut selector = [0u8; 1];
        sock.read_exact(&mut selector).unwrap();
        sock.write_all(&0u32.to_be_bytes()).unwrap();
        let mut shared = [0u8; 1];
        sock.read_exact(&mut shared).unwrap();
        let mut w = Writer::new();
        w.u16(4).u16(4);
        PixelFormat::BGRA8888.encode(&mut w);
        w.u32_string("Mock Mac");
        sock.write_all(&w.into_vec()).unwrap();

        let mut buf = [0u8; 4096];
        loop {
            match sock.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        let _ = closed_tx.send(());
    });

    let (events_tx, events_rx) = mpsc::channel();
    let session = PortalSession::connect(options(port), Box::new(Listener { events: events_tx }));
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut streaming = false;
    while Instant::now() < deadline && !streaming {
        if let Ok(event) = events_rx.recv_timeout(Duration::from_millis(100)) {
            streaming = event.contains("Streaming");
        }
    }
    assert!(streaming, "session never reached Streaming");

    drop(session);
    closed_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("server saw EOF after the portal handle was released");
    server.join().unwrap();
}
