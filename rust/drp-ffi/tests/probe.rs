// SPDX-License-Identifier: Apache-2.0
//! `probe` FFI: connect, authenticate, negotiate, disconnect — the "Test
//! connection" action.

use std::io::Write;

use drp_ffi::{AuthMode, ConnectOptionsFfi, ProbeError, QualityPreset, TransportConfig, probe};
use drp_protocol::auth::vnc;
use drp_protocol::handshake::PixelFormat;
use drp_protocol::wire::Writer;

/// A minimal RFB 3.8 server: VNC auth, 4x4 desktop named "Mock Mac".
fn spawn_mock(password: &'static str) -> (u16, std::thread::JoinHandle<()>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap();
        sock.write_all(b"RFB 003.008\n").unwrap();
        let mut banner = [0u8; 12];
        std::io::Read::read_exact(&mut sock, &mut banner).unwrap();
        sock.write_all(&[1u8, 2]).unwrap(); // one security type: VNC auth
        let mut sel = [0u8; 1];
        std::io::Read::read_exact(&mut sock, &mut sel).unwrap();
        let challenge = [0x42u8; 16];
        sock.write_all(&challenge).unwrap();
        let mut resp = [0u8; 16];
        std::io::Read::read_exact(&mut sock, &mut resp).unwrap();
        let ok = resp == vnc::encrypt_challenge(password, &challenge);
        sock.write_all(&(if ok { 0u32 } else { 1u32 }).to_be_bytes())
            .unwrap();
        if !ok {
            return;
        }
        let mut shared = [0u8; 1];
        std::io::Read::read_exact(&mut sock, &mut shared).unwrap();
        let mut w = Writer::new();
        w.u16(4).u16(4);
        PixelFormat::BGRA8888.encode(&mut w);
        w.u32_string("Mock Mac");
        sock.write_all(&w.into_vec()).unwrap();
        // Drain whatever the client sends until it disconnects.
        let mut buf = [0u8; 1024];
        while std::io::Read::read(&mut sock, &mut buf).unwrap_or(0) > 0 {}
    });
    (port, handle)
}

fn options(port: u16, password: &str) -> ConnectOptionsFfi {
    ConnectOptionsFfi {
        host: "127.0.0.1".into(),
        port,
        username: String::new(),
        password: password.into(),
        auth_mode: AuthMode::VncPassword,
        transport: TransportConfig::Direct,
        quality: QualityPreset::Balanced,
        adaptive_media: false,
    }
}

#[test]
fn probe_returns_server_info() {
    let (port, handle) = spawn_mock("hunter2");
    let info = probe(options(port, "hunter2")).expect("probe");
    assert_eq!(info.desktop_name, "Mock Mac");
    assert_eq!(info.width, 4);
    assert_eq!(info.height, 4);
    assert_eq!(info.auth_method, "vnc-auth");
    // Plain RFB 3.8 does not accept Apple 0x17 gesture events.
    assert!(!info.supports_gestures);
    handle.join().unwrap();
}

#[test]
fn probe_reports_a_wrong_password() {
    let (port, handle) = spawn_mock("hunter2");
    let err = probe(options(port, "wrong")).expect_err("wrong password must fail");
    let ProbeError::Failed { message } = err;
    assert!(
        message.to_lowercase().contains("auth"),
        "expected an auth error, got: {message}"
    );
    handle.join().unwrap();
}

#[test]
fn probe_reports_an_unreachable_host() {
    // Bind and drop to get a port nothing is listening on.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let err = probe(options(port, "x")).expect_err("nothing is listening");
    let ProbeError::Failed { message } = err;
    assert!(!message.is_empty());
}
