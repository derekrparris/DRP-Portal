// SPDX-License-Identifier: Apache-2.0
//! End-to-end session test against an in-process mock RFB 3.8 server.

use std::io::Write;

use drp_protocol::auth::vnc;
use drp_protocol::handshake::PixelFormat;
use drp_protocol::messages::{encoding, s2c};
use drp_protocol::wire::Writer;
use drp_session::session::{ConnectOptions, Session, SessionEvent};
use drp_session::transport::TransportKind;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A tiny RFB 3.8 server: VNC auth, 4x4 desktop, one ZRLE solid frame.
async fn mock_server(password: &'static str) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        // 1. Banner
        sock.write_all(b"RFB 003.008\n").await.unwrap();
        let mut banner = [0u8; 12];
        sock.read_exact(&mut banner).await.unwrap();
        // 2. Security types: VNC auth only
        sock.write_all(&[1u8, 2]).await.unwrap();
        let mut sel = [0u8; 1];
        sock.read_exact(&mut sel).await.unwrap();
        assert_eq!(sel[0], 2);
        // 3. Challenge
        let challenge = [0x42u8; 16];
        sock.write_all(&challenge).await.unwrap();
        let mut resp = [0u8; 16];
        sock.read_exact(&mut resp).await.unwrap();
        let expected = vnc::encrypt_challenge(password, &challenge);
        let ok = resp == expected;
        sock.write_all(&(if ok { 0u32 } else { 1u32 }).to_be_bytes())
            .await
            .unwrap();
        if !ok {
            return;
        }
        // 4. ClientInit → ServerInit
        let mut shared = [0u8; 1];
        sock.read_exact(&mut shared).await.unwrap();
        let mut w = Writer::new();
        w.u16(4).u16(4);
        PixelFormat::BGRA8888.encode(&mut w);
        w.u32_string("Mock Mac");
        sock.write_all(&w.into_vec()).await.unwrap();

        // 5. Read SetPixelFormat + SetEncodings + FBUR (best effort)
        let mut buf = vec![0u8; 4096];
        let _ =
            tokio::time::timeout(std::time::Duration::from_millis(200), sock.read(&mut buf)).await;

        // 6. Send one FramebufferUpdate: one 4x4 ZRLE solid tile (color 10,20,30)
        let mut raw = vec![1u8]; // solid tile
        raw.extend_from_slice(&[10, 20, 30]); // 3-byte CPIXEL (BGRA8888, depth 24)
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&raw).unwrap();
        let compressed = enc.finish().unwrap();

        let mut msg = Writer::new();
        msg.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
        msg.u16(0).u16(0).u16(4).u16(4).i32(encoding::ZRLE);
        msg.u32(compressed.len() as u32).bytes(&compressed);
        sock.write_all(&msg.into_vec()).await.unwrap();

        // A second update using zlib (0x06), which must use its OWN deflate
        // stream (not the ZRLE one). Pixels: 4x4 solid BGRA (90, 80, 70, 255).
        let mut zlib_raw = Vec::with_capacity(4 * 4 * 4);
        for _ in 0..16 {
            zlib_raw.extend_from_slice(&[90, 80, 70, 255]);
        }
        let mut enc2 = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc2.write_all(&zlib_raw).unwrap();
        let compressed2 = enc2.finish().unwrap();
        let mut msg2 = Writer::new();
        msg2.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
        msg2.u16(0).u16(0).u16(4).u16(4).i32(encoding::ZLIB);
        msg2.u32(compressed2.len() as u32).bytes(&compressed2);
        sock.write_all(&msg2.into_vec()).await.unwrap();

        // Keep the socket open briefly so the client can read.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    });
    (port, handle)
}

#[tokio::test]
async fn vnc_auth_session_receives_zrle_frame() {
    let (port, server) = mock_server("hunter2").await;
    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port,
        credentials: drp_protocol::auth::Credentials {
            username: String::new(),
            password: "hunter2".into(),
        },
        auth_preference: drp_protocol::auth::AuthPreference::VncPassword,
        transport: TransportKind::Tcp,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");
    let info = session.info.clone().unwrap();
    assert_eq!(info.server.width, 4);
    assert_eq!(info.server.height, 4);
    assert_eq!(info.server.name, "Mock Mac");
    assert_eq!(info.auth_method.name(), "vnc-auth");

    // Poll until we get a frame.
    let mut got_frame = false;
    for _ in 0..10 {
        match session.poll_once().await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => panic!("session error: {e}"),
        }
        if session
            .take_events()
            .iter()
            .any(|e| matches!(e, SessionEvent::Frame))
        {
            got_frame = true;
            break;
        }
    }
    assert!(got_frame, "expected a Frame event");
    let fb = &session.framebuffer;
    assert_eq!((fb.width(), fb.height()), (4, 4));
    // ZRLE solid tile: BGRA 10,20,30,255 everywhere.
    assert_eq!(&fb.pixels()[..4], &[10, 20, 30, 255]);
    assert_eq!(&fb.pixels()[15 * 4..15 * 4 + 4], &[10, 20, 30, 255]);
    let _ = server.await;
}

#[tokio::test]
async fn wrong_password_is_rejected() {
    let (port, server) = mock_server("hunter2").await;
    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port,
        credentials: drp_protocol::auth::Credentials {
            username: String::new(),
            password: "wrong".into(),
        },
        auth_preference: drp_protocol::auth::AuthPreference::VncPassword,
        transport: TransportKind::Tcp,
        ..ConnectOptions::default()
    };
    let err = Session::connect(&options).await.err().expect("should fail");
    assert!(
        matches!(err, drp_session::session::SessionError::AuthRejected(_)),
        "got {err:?}"
    );
    let _ = server.await;
}

#[tokio::test]
async fn zrle_and_zlib_use_separate_deflate_streams() {
    let (port, server) = mock_server("hunter2").await;
    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port,
        credentials: drp_protocol::auth::Credentials {
            username: String::new(),
            password: "hunter2".into(),
        },
        auth_preference: drp_protocol::auth::AuthPreference::VncPassword,
        transport: TransportKind::Tcp,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");

    let mut frames = 0;
    for _ in 0..10 {
        match session.poll_once().await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => panic!("session error: {e}"),
        }
        frames += session
            .take_events()
            .iter()
            .filter(|e| matches!(e, SessionEvent::Frame))
            .count();
        if frames >= 2 {
            break;
        }
    }
    assert_eq!(frames, 2, "expected the ZRLE and zlib updates");
    // The zlib (0x06) rectangle decoded from its own stream overwrote the frame.
    assert_eq!(&session.framebuffer.pixels()[..4], &[90, 80, 70, 255]);
    let _ = server.await;
}

/// Read one complete client-to-server RFB message from the socket.
async fn read_client_message(sock: &mut tokio::net::TcpStream) -> (u8, Vec<u8>) {
    let mut kind = [0u8; 1];
    sock.read_exact(&mut kind).await.unwrap();
    let kind = kind[0];
    let body_len = match kind {
        // SetPixelFormat: 3 pad + 16 pixel format
        0 => 19,
        // SetEncodings: 1 pad + u16 count + count * 4
        2 => {
            let mut rest = [0u8; 3];
            sock.read_exact(&mut rest).await.unwrap();
            let count = u16::from_be_bytes([rest[1], rest[2]]) as usize;
            count * 4
        }
        // FramebufferUpdateRequest: incremental + x + y + w + h
        3 => 9,
        // KeyEvent: down + pad + keysym
        4 => 7,
        // PointerEvent: buttons + x + y
        5 => 5,
        // ClientCutText: 3 pad + u32 length + text
        6 => {
            let mut head = [0u8; 7];
            sock.read_exact(&mut head).await.unwrap();
            u32::from_be_bytes([head[3], head[4], head[5], head[6]]) as usize
        }
        // AutoFrameBufferUpdate: pad + version + interval + x + y + w + h
        9 => 15,
        other => panic!("unexpected client message {other:#04x}"),
    };
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        sock.read_exact(&mut body).await.unwrap();
    }
    (kind, body)
}

/// A one-rectangle, one-pixel raw update.
fn one_pixel_update() -> Vec<u8> {
    let mut msg = Writer::new();
    msg.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
    msg.u16(0).u16(0).u16(1).u16(1).i32(encoding::RAW);
    msg.bytes(&[1, 2, 3, 255]);
    msg.into_vec()
}

#[tokio::test]
async fn standard_server_polls_the_next_update_incrementally() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.write_all(b"RFB 003.008\n").await.unwrap();
        let mut banner = [0u8; 12];
        sock.read_exact(&mut banner).await.unwrap();
        sock.write_all(&[1u8, 1]).await.unwrap(); // security type None
        let mut selector = [0u8; 1];
        sock.read_exact(&mut selector).await.unwrap();
        sock.write_all(&0u32.to_be_bytes()).await.unwrap(); // 3.8 SecurityResult
        let mut shared = [0u8; 1];
        sock.read_exact(&mut shared).await.unwrap();
        let mut w = Writer::new();
        w.u16(4).u16(4);
        PixelFormat::BGRA8888.encode(&mut w);
        w.u32_string("Mock Mac");
        sock.write_all(&w.into_vec()).await.unwrap();

        // SetPixelFormat, SetEncodings, initial non-incremental FBUR.
        assert_eq!(read_client_message(&mut sock).await.0, 0);
        assert_eq!(read_client_message(&mut sock).await.0, 2);
        let (kind, body) = read_client_message(&mut sock).await;
        assert_eq!(kind, 3, "initial FramebufferUpdateRequest");
        assert_eq!(body[0], 0, "initial request is non-incremental");

        // Each standard-RFB update must make the client ask for the next one.
        for _ in 0..2 {
            sock.write_all(&one_pixel_update()).await.unwrap();
            let (kind, body) = read_client_message(&mut sock).await;
            assert_eq!(kind, 3, "incremental FramebufferUpdateRequest");
            assert_eq!(body[0], 1, "follow-up request is incremental");
            assert_eq!(&body[1..9], &[0, 0, 0, 0, 0, 4, 0, 4]);
        }
        // Keep the socket open briefly so the client can finish reading.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    });

    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port,
        transport: TransportKind::Tcp,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");
    let mut frames = 0;
    for _ in 0..10 {
        match session.poll_once().await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => panic!("session error: {e}"),
        }
        frames += session
            .take_events()
            .iter()
            .filter(|e| matches!(e, SessionEvent::Frame))
            .count();
        if frames >= 2 {
            break;
        }
    }
    assert_eq!(frames, 2);
    server.await.expect("server task");
}

#[tokio::test]
async fn apple_standard_mode_arms_auto_framebuffer_update() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.write_all(b"RFB 003.889\n").await.unwrap();
        let mut banner = [0u8; 12];
        sock.read_exact(&mut banner).await.unwrap();
        sock.write_all(&[1u8, 1]).await.unwrap(); // security type None
        let mut selector = [0u8; 1];
        sock.read_exact(&mut selector).await.unwrap();
        let mut shared = [0u8; 1];
        sock.read_exact(&mut shared).await.unwrap();
        assert_eq!(shared[0], 0x81, "Apple 003.889 ClientInit");
        let mut w = Writer::new();
        w.u16(4).u16(4);
        PixelFormat::BGRA8888.encode(&mut w);
        w.u32_string("Mock Mac");
        sock.write_all(&w.into_vec()).await.unwrap();

        assert_eq!(read_client_message(&mut sock).await.0, 0);
        assert_eq!(read_client_message(&mut sock).await.0, 2);
        let (kind, body) = read_client_message(&mut sock).await;
        assert_eq!(kind, 0x09, "AutoFrameBufferUpdate in Standard mode");
        assert_eq!(body[0], 0, "AutoFrameBufferUpdate pad");
        assert_eq!(&body[1..3], &[0, 1], "AutoFrameBufferUpdate version");
        assert_eq!(&body[3..7], &0u32.to_be_bytes(), "push interval 0 us");
        assert_eq!(&body[7..15], &[0, 0, 0, 0, 0, 4, 0, 4]);
        let (kind, body) = read_client_message(&mut sock).await;
        assert_eq!(kind, 3, "initial FramebufferUpdateRequest");
        assert_eq!(body[0], 0, "initial request is non-incremental");

        // With the server pushing updates, the client must not poll with 0x03.
        sock.write_all(&one_pixel_update()).await.unwrap();
        let mut extra = [0u8; 16];
        let got =
            tokio::time::timeout(std::time::Duration::from_millis(250), sock.read(&mut extra))
                .await;
        assert!(got.is_err(), "client must not poll while 0x09 is armed");
    });

    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port,
        transport: TransportKind::Tcp,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");
    let mut got_frame = false;
    for _ in 0..10 {
        match session.poll_once().await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => panic!("session error: {e}"),
        }
        if session
            .take_events()
            .iter()
            .any(|e| matches!(e, SessionEvent::Frame))
        {
            got_frame = true;
            break;
        }
    }
    assert!(got_frame);
    server.await.expect("server task");
}

#[tokio::test]
async fn app_switcher_refresh_requests_centered_band() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.write_all(b"RFB 003.889\n").await.unwrap();
        let mut banner = [0u8; 12];
        sock.read_exact(&mut banner).await.unwrap();
        sock.write_all(&[1u8, 1]).await.unwrap(); // security type None
        let mut selector = [0u8; 1];
        sock.read_exact(&mut selector).await.unwrap();
        let mut shared = [0u8; 1];
        sock.read_exact(&mut shared).await.unwrap();
        let mut w = Writer::new();
        w.u16(4).u16(4);
        PixelFormat::BGRA8888.encode(&mut w);
        w.u32_string("Mock Mac");
        sock.write_all(&w.into_vec()).await.unwrap();

        assert_eq!(read_client_message(&mut sock).await.0, 0);
        assert_eq!(read_client_message(&mut sock).await.0, 2);
        assert_eq!(read_client_message(&mut sock).await.0, 0x09);
        let (kind, body) = read_client_message(&mut sock).await;
        assert_eq!(kind, 3, "initial FramebufferUpdateRequest");
        assert_eq!(body[0], 0, "initial request is non-incremental");

        let (kind, body) = read_client_message(&mut sock).await;
        assert_eq!(kind, 3, "app switcher FramebufferUpdateRequest");
        assert_eq!(body[0], 0, "refresh is non-incremental");
        assert_eq!(
            &body[1..9],
            &[0, 0, 0, 1, 0, 4, 0, 1],
            "centered 40% band of a 4x4 framebuffer"
        );
    });

    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port,
        transport: TransportKind::Tcp,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");
    session
        .request_app_switcher_refresh()
        .await
        .expect("request app switcher refresh");
    server.await.expect("server task");
}

#[tokio::test]
async fn standard_server_hextile_does_not_desync_the_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.write_all(b"RFB 003.008\n").await.unwrap();
        let mut banner = [0u8; 12];
        sock.read_exact(&mut banner).await.unwrap();
        sock.write_all(&[1u8, 1]).await.unwrap(); // security type None
        let mut selector = [0u8; 1];
        sock.read_exact(&mut selector).await.unwrap();
        sock.write_all(&0u32.to_be_bytes()).await.unwrap(); // SecurityResult
        let mut shared = [0u8; 1];
        sock.read_exact(&mut shared).await.unwrap();
        let mut w = Writer::new();
        w.u16(16).u16(16);
        PixelFormat::BGRA8888.encode(&mut w);
        w.u32_string("Mock Mac");
        sock.write_all(&w.into_vec()).await.unwrap();

        assert_eq!(read_client_message(&mut sock).await.0, 0);
        assert_eq!(read_client_message(&mut sock).await.0, 2);
        let (kind, body) = read_client_message(&mut sock).await;
        assert_eq!(kind, 3);
        assert_eq!(body[0], 0, "initial request is non-incremental");

        // One 16x16 HEXTILE tile: bg (1,2,3), fg (4,5,6), one uncoloured
        // subrect at (1,1) sized 2x1.
        let mut hextile = Writer::new();
        hextile.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
        hextile.u16(0).u16(0).u16(16).u16(16).i32(encoding::HEXTILE);
        hextile.u8(0x0e); // bg + fg + any subrects
        hextile.bytes(&[1, 2, 3, 255]);
        hextile.bytes(&[4, 5, 6, 255]);
        hextile.u8(1);
        hextile.u8(0x11); // x=1, y=1
        hextile.u8(0x10); // w=2, h=1
        sock.write_all(&hextile.into_vec()).await.unwrap();
        let (kind, body) = read_client_message(&mut sock).await;
        assert_eq!(kind, 3);
        assert_eq!(body[0], 1, "incremental poll after the hextile update");

        // A following update must still be parsed from the same stream.
        let mut next = Writer::new();
        next.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
        next.u16(0).u16(0).u16(1).u16(1).i32(encoding::RAW);
        next.bytes(&[9, 8, 7, 255]);
        sock.write_all(&next.into_vec()).await.unwrap();
        let (kind, body) = read_client_message(&mut sock).await;
        assert_eq!(kind, 3);
        assert_eq!(body[0], 1);
    });

    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port,
        transport: TransportKind::Tcp,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");
    let mut frames = 0;
    for _ in 0..10 {
        match session.poll_once().await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => panic!("session error: {e}"),
        }
        frames += session
            .take_events()
            .iter()
            .filter(|e| matches!(e, SessionEvent::Frame))
            .count();
        if frames >= 2 {
            break;
        }
    }
    assert_eq!(frames, 2, "expected both updates");
    let fb = &session.framebuffer;
    assert_eq!((fb.width(), fb.height()), (16, 16));
    assert_eq!(&fb.pixels()[..4], &[9, 8, 7, 255], "raw update applied");
    assert_eq!(
        &fb.pixels()[17 * 4..17 * 4 + 4],
        &[4, 5, 6, 255],
        "hextile subrect uses foreground"
    );
    assert_eq!(
        &fb.pixels()[16 * 4..16 * 4 + 4],
        &[1, 2, 3, 255],
        "hextile background fills the rest"
    );
    server.await.expect("server task");
}
