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

/// Parse complete client-to-server RFB messages from a non-blocking stream
/// buffer, returning `(message type, body after the type byte)` pairs.
fn extract_client_messages(buf: &mut Vec<u8>) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    loop {
        if buf.is_empty() {
            break;
        }
        let kind = buf[0];
        let (total, body_start) = match kind {
            0 => (20, 1), // SetPixelFormat
            2 => {
                if buf.len() < 4 {
                    break;
                }
                let n = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                (4 + n * 4, 4) // SetEncodings
            }
            3 => (10, 1), // FramebufferUpdateRequest
            4 => (8, 1),  // KeyEvent
            5 => (6, 1),  // PointerEvent
            other => panic!("unexpected client message {other}"),
        };
        if buf.len() < total {
            break;
        }
        out.push((kind, buf[body_start..total].to_vec()));
        buf.drain(..total);
    }
    out
}

#[test]
fn app_switcher_refreshes_are_paced_with_one_in_flight() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (ready_tx, ready_rx) = mpsc::channel();
    let (result_tx, result_rx) = mpsc::channel();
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
        sock.set_nonblocking(true).unwrap();

        let mut buf = Vec::new();
        let mut initial_seen = false;
        let mut responded = false;
        let mut first_forced: Option<Instant> = None;
        let mut second_forced: Option<Instant> = None;
        let mut tmp = [0u8; 4096];
        let start = Instant::now();
        while second_forced.is_none() && start.elapsed() < Duration::from_secs(5) {
            match sock.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(e) => panic!("mock read: {e}"),
            }
            for (kind, body) in extract_client_messages(&mut buf) {
                if kind != 3 {
                    continue;
                }
                let incremental = body[0];
                if !initial_seen {
                    initial_seen = true;
                    let _ = ready_tx.send(());
                } else if incremental == 0 {
                    if first_forced.is_none() {
                        first_forced = Some(Instant::now());
                    } else if second_forced.is_none() {
                        second_forced = Some(Instant::now());
                    }
                }
            }
            if let Some(t1) = first_forced
                && !responded
                && t1.elapsed() >= Duration::from_millis(250)
            {
                assert!(
                    second_forced.is_none(),
                    "a second app-switcher refresh went out before the first was answered"
                );
                sock.write_all(&[0, 0, 0, 0]).unwrap(); // FramebufferUpdate, 0 rects
                responded = true;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = result_tx.send((first_forced, second_forced));
    });

    let (events_tx, events_rx) = mpsc::channel();
    let session = PortalSession::connect(options(port), Box::new(Listener { events: events_tx }));
    ready_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("client sent its initial framebuffer request");
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut streaming = false;
    while Instant::now() < deadline && !streaming {
        if let Ok(event) = events_rx.recv_timeout(Duration::from_millis(100)) {
            streaming = event.contains("Streaming");
        }
    }
    assert!(streaming, "session never reached Streaming");

    session.request_app_switcher_refresh();
    session.request_app_switcher_refresh();
    let (first, second) = result_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("mock server observed refreshes");
    let first = first.expect("first refresh reached the server");
    let second = second.expect("queued refresh reached the server after the reply");
    assert!(
        second.duration_since(first) >= Duration::from_millis(200),
        "second refresh was not coalesced behind the in-flight one"
    );
    drop(session);
    server.join().unwrap();
}
