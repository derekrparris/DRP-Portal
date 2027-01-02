// SPDX-License-Identifier: Apache-2.0
//! Pointer button numbering, encrypted clicks and precise/fallback scrolling
//! against in-process mock RFB 3.8 and Apple 003.889 Standard servers.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

use drp_protocol::auth::{AuthPreference, Credentials};
use drp_protocol::handshake::PixelFormat;
use drp_protocol::messages::{encoding, s2c};
use drp_protocol::record_layer::{BLOCK, ecb_decrypt_block};
use drp_protocol::wire::Writer;
use drp_session::session::{ConnectOptions, Session};
use drp_session::transport::TransportKind;
use md5::Digest;
use num_bigint::BigUint;

/// RFC 2409 group 2 (1024-bit MODP) prime, for a fast Apple DH exchange.
const GROUP2: [u8; 128] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34,
    0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1, 0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74,
    0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37,
    0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45, 0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6,
    0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6,
    0x49, 0x28, 0x66, 0x51, 0xEC, 0xE6, 0x53, 0x81, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
];

fn read_exact(s: &mut TcpStream, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf).expect("server read");
    buf
}

fn write_all(s: &mut TcpStream, b: &[u8]) {
    s.write_all(b).expect("server write");
}

/// Read one cleartext client message (type + body after the type byte).
fn try_read_exact(s: &mut TcpStream, n: usize) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; n];
    match s.read_exact(&mut buf) {
        Ok(()) => Some(buf),
        Err(_) => None,
    }
}

fn read_client_message(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
    let ty = try_read_exact(s, 1)?[0];
    let body = match ty {
        0x00 => try_read_exact(s, 19)?,
        0x02 => {
            let head = try_read_exact(s, 3)?;
            let n = u16::from_be_bytes([head[1], head[2]]) as usize;
            let mut b = head;
            b.extend_from_slice(&try_read_exact(s, n * 4)?);
            b
        }
        0x03 => try_read_exact(s, 9)?,
        0x04 => try_read_exact(s, 7)?,
        0x05 => try_read_exact(s, 5)?,
        0x09 => try_read_exact(s, 15)?,
        0x10 => try_read_exact(s, 17)?,
        0x17 => {
            let head = try_read_exact(s, 3)?;
            let len = u16::from_be_bytes([head[1], head[2]]) as usize;
            let mut b = head;
            b.extend_from_slice(&try_read_exact(s, len)?);
            b
        }
        other => panic!("unexpected client message {other:#04x}"),
    };
    Some((ty, body))
}

fn one_pixel_update() -> Vec<u8> {
    let mut msg = Writer::new();
    msg.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
    msg.u16(0).u16(0).u16(1).u16(1).i32(encoding::RAW);
    msg.bytes(&[1, 2, 3, 255]);
    msg.into_vec()
}

struct MockServer {
    port: u16,
    handle: std::thread::JoinHandle<()>,
}

impl MockServer {
    fn finish(self) {
        self.handle.join().expect("mock server thread");
    }
}

/// Spawn a mock Apple 003.889 Standard (cleartext stream) server using Apple DH.
type AppleStandardMock = (MockServer, Receiver<[u8; BLOCK]>, Receiver<(u8, Vec<u8>)>);

fn spawn_apple_standard_server(bitmap: Option<[u8; 16]>) -> AppleStandardMock {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let p = BigUint::from_bytes_be(&GROUP2);
    let g = BigUint::from(2u32);
    let b_priv = BigUint::from_bytes_be(&[0x5au8; 32]);
    let b_pub = g.modpow(&b_priv, &p);
    let mut b_pub_wire = vec![0u8; GROUP2.len()];
    let bb = b_pub.to_bytes_be();
    b_pub_wire[GROUP2.len() - bb.len()..].copy_from_slice(&bb);

    let (key_tx, key_rx) = channel::<[u8; BLOCK]>();
    let (msg_tx, msg_rx) = channel::<(u8, Vec<u8>)>();

    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();

        write_all(&mut sock, b"RFB 003.889\n");
        assert_eq!(read_exact(&mut sock, 12), b"RFB 003.889\n");
        write_all(&mut sock, &[1u8, 30]);
        assert_eq!(read_exact(&mut sock, 1), vec![30]);

        let mut challenge = Writer::new();
        challenge
            .u16(2)
            .u16(GROUP2.len() as u16)
            .bytes(&GROUP2)
            .bytes(&b_pub_wire);
        write_all(&mut sock, &challenge.into_vec());
        let _enc_creds = read_exact(&mut sock, 128);
        let a_wire = read_exact(&mut sock, GROUP2.len());
        let a = BigUint::from_bytes_be(&a_wire);
        let shared = a.modpow(&b_priv, &p);
        let mut shared_wire = vec![0u8; GROUP2.len()];
        let sb = shared.to_bytes_be();
        shared_wire[GROUP2.len() - sb.len()..].copy_from_slice(&sb);
        let digest = md5::Md5::digest(&shared_wire);
        let mut wrap_key = [0u8; BLOCK];
        wrap_key.copy_from_slice(&digest);
        key_tx.send(wrap_key).unwrap();

        write_all(&mut sock, &0u32.to_be_bytes());
        assert_eq!(read_exact(&mut sock, 1), vec![0x81]);
        let mut w = Writer::new();
        w.u16(64).u16(32);
        PixelFormat::BGRA8888.encode(&mut w);
        if let Some(bm) = bitmap {
            let mut raw = vec![0u8, 0];
            raw.extend_from_slice(&0x52u32.to_be_bytes());
            raw.extend_from_slice(&bm);
            raw.extend_from_slice(b"Mock Apple Standard");
            w.u32_bytes(&raw);
        } else {
            w.u32_string("Mock Apple Standard");
        }
        write_all(&mut sock, &w.into_vec());

        assert_eq!(read_client_message(&mut sock).unwrap().0, 0x00);
        assert_eq!(read_client_message(&mut sock).unwrap().0, 0x02);
        assert_eq!(read_client_message(&mut sock).unwrap().0, 0x09);
        assert_eq!(read_client_message(&mut sock).unwrap().0, 0x03);
        write_all(&mut sock, &one_pixel_update());

        while let Some(msg) = read_client_message(&mut sock) {
            match msg {
                (0x04, _) | (0x05, _) | (0x10, _) | (0x17, _) => {
                    if msg_tx.send(msg).is_err() {
                        break;
                    }
                }
                (0x03, _) => {}
                (other, _) => panic!("unexpected post-handshake message {other:#04x}"),
            }
        }
    });

    (MockServer { port, handle }, key_rx, msg_rx)
}

/// Spawn a plain RFB 3.8 server with security type None (no encryption key).
fn spawn_plain_rfb_server() -> (MockServer, Receiver<(u8, Vec<u8>)>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (msg_tx, msg_rx) = channel::<(u8, Vec<u8>)>();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write_all(&mut sock, b"RFB 003.008\n");
        assert_eq!(read_exact(&mut sock, 12), b"RFB 003.008\n");
        write_all(&mut sock, &[1u8, 1]);
        assert_eq!(read_exact(&mut sock, 1), vec![1]);
        write_all(&mut sock, &0u32.to_be_bytes());
        assert_eq!(read_exact(&mut sock, 1), vec![1]);
        let mut w = Writer::new();
        w.u16(64).u16(32);
        PixelFormat::BGRA8888.encode(&mut w);
        w.u32_string("Plain RFB");
        write_all(&mut sock, &w.into_vec());

        assert_eq!(read_client_message(&mut sock).unwrap().0, 0x00);
        assert_eq!(read_client_message(&mut sock).unwrap().0, 0x02);
        assert_eq!(read_client_message(&mut sock).unwrap().0, 0x03);
        write_all(&mut sock, &one_pixel_update());

        while let Some(msg) = read_client_message(&mut sock) {
            match msg {
                (0x04, _) | (0x05, _) => {
                    if msg_tx.send(msg).is_err() {
                        break;
                    }
                }
                (0x03, _) => {}
                (other, _) => panic!("unexpected plain RFB message {other:#04x}"),
            }
        }
    });
    (MockServer { port, handle }, msg_rx)
}

async fn connect_session(port: u16, high_performance: bool) -> Session {
    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port,
        credentials: Credentials {
            username: "derek".into(),
            password: "hunter2".into(),
        },
        auth_preference: if high_performance {
            AuthPreference::Account
        } else {
            AuthPreference::Auto
        },
        transport: TransportKind::Tcp,
        high_performance,
        ..ConnectOptions::default()
    };
    Session::connect(&options).await.expect("connect")
}

fn full_bitmap() -> [u8; 16] {
    let mut bm = [0u8; 16];
    bm[..5].copy_from_slice(&[0xbf, 0xf6, 0xe7, 0x2f, 0xec]);
    bm
}

fn recv_msg(rx: &Receiver<(u8, Vec<u8>)>) -> (u8, Vec<u8>) {
    rx.recv_timeout(Duration::from_secs(2)).expect("message")
}

#[tokio::test(flavor = "multi_thread")]
async fn apple_standard_swaps_right_and_middle_buttons_on_wire() {
    let (srv, _key_rx, rx) = spawn_apple_standard_server(Some(full_bitmap()));
    let mut session = connect_session(srv.port, false).await;
    assert!(session.supports_precise_scroll());

    // RFB mask 4 = right button -> Apple wire bit 1 (0x02).
    session.pointer_event(4, 10, 20).await.unwrap();
    let (ty, body) = recv_msg(&rx);
    assert_eq!(ty, 0x05);
    assert_eq!(body, vec![0x02, 0, 10, 0, 20]);

    // RFB mask 2 = middle button -> Apple wire bit 2 (0x04).
    session.pointer_event(2, 10, 20).await.unwrap();
    assert_eq!(recv_msg(&rx).1[0], 0x04);

    // Left button (1) is unchanged.
    session.pointer_event(1, 10, 20).await.unwrap();
    assert_eq!(recv_msg(&rx).1[0], 0x01);

    drop(session);
    srv.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn apple_standard_clicks_use_0x10_under_login_key_when_listed() {
    let (srv, key_rx, rx) = spawn_apple_standard_server(Some(full_bitmap()));
    let mut session = connect_session(srv.port, false).await;
    let wrap_key = key_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert!(!session.is_high_performance());

    session
        .pointer_click_event(4, 0x0102, 0x0304, 2)
        .await
        .unwrap();
    let (ty, body) = recv_msg(&rx);
    assert_eq!(ty, 0x10, "Standard click goes as 0x10 EncryptedInputEvent");
    assert_eq!(body.len(), 17);
    let mut block = [0u8; BLOCK];
    block.copy_from_slice(&body[1..17]);
    let plain = ecb_decrypt_block(&wrap_key, &block);
    assert_eq!(plain[10], 0xff);
    assert_eq!(
        plain[11], 0x02,
        "right button translated to Apple wire bit 1"
    );
    assert_eq!(&plain[12..14], &[0x01, 0x02]);
    assert_eq!(&plain[14..16], &[0x03, 0x04]);

    drop(session);
    srv.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn apple_standard_without_0x10_or_0x17_falls_back_to_plain_rfb() {
    let mut bm = full_bitmap();
    let clear = |b: &mut [u8; 16], t: u8| b[(t / 8) as usize] &= !(0x80 >> (t % 8));
    clear(&mut bm, 0x10);
    clear(&mut bm, 0x17);

    let (srv, _key_rx, rx) = spawn_apple_standard_server(Some(bm));
    let mut session = connect_session(srv.port, false).await;
    assert!(!session.supports_precise_scroll());

    session.pointer_click_event(1, 5, 6, 1).await.unwrap();
    assert_eq!(recv_msg(&rx).0, 0x05);

    // Content moving down (dy = +24) -> wheel up (0x08) twice (press+release).
    session
        .scroll_event(0.0, 24.0, 5, 6, 2, false)
        .await
        .unwrap();
    for _ in 0..2 {
        let (ty, body) = recv_msg(&rx);
        assert_eq!(ty, 0x05);
        assert_eq!(body[0], 0x08, "content moving down scrolls up (wheel up)");
        assert_eq!(recv_msg(&rx).1[0], 0x00);
    }

    // Content moving up (dy = -24) -> wheel down (0x10).
    session
        .scroll_event(0.0, -24.0, 5, 6, 2, false)
        .await
        .unwrap();
    assert_eq!(recv_msg(&rx).1[0], 0x10);

    drop(session);
    srv.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn apple_precise_scroll_sends_phased_kind11_events() {
    let (srv, _key_rx, rx) = spawn_apple_standard_server(Some(full_bitmap()));
    let mut session = connect_session(srv.port, false).await;

    // Motionless began is held back (no message on the wire).
    session
        .scroll_event(0.0, 0.0, 100, 200, 1, false)
        .await
        .unwrap();
    // First movement arrives as changed -> goes out with phase BEGAN (1).
    session
        .scroll_event(0.0, 25.0, 100, 200, 2, false)
        .await
        .unwrap();
    let (ty, body) = recv_msg(&rx);
    assert_eq!(ty, 0x17);
    assert_eq!(body.len(), 57);
    assert_eq!(&body[0..7], &[0x00, 0x00, 0x36, 0x00, 0x01, 0x00, 0x0b]);
    let fields = &body[7..];
    assert_eq!(
        i32::from_be_bytes(fields[22..26].try_into().unwrap()),
        25,
        "point dy = +25"
    );
    assert_eq!(
        i32::from_be_bytes(fields[18..22].try_into().unwrap()),
        0,
        "point dx = 0"
    );
    assert_eq!(
        u32::from_be_bytes(fields[30..34].try_into().unwrap()),
        1,
        "phase = began (1)"
    );
    assert_eq!(
        u32::from_be_bytes(fields[42..46].try_into().unwrap()),
        2,
        "flags = continuous"
    );

    // End with no distance still sends phase ENDED (4).
    session
        .scroll_event(0.0, 0.0, 100, 200, 4, false)
        .await
        .unwrap();
    let (_, end_body) = recv_msg(&rx);
    let end_fields = &end_body[7..];
    assert_eq!(
        u32::from_be_bytes(end_fields[30..34].try_into().unwrap()),
        4,
        "phase = ended (4)"
    );

    // Discrete wheel notch: 1 notch content moving down -> line = +1, point = +10, phase 0, flags 0.
    session
        .scroll_event(0.0, 1.0, 100, 200, 0, true)
        .await
        .unwrap();
    let (_, wbody) = recv_msg(&rx);
    let wf = &wbody[7..];
    assert_eq!(
        i16::from_be_bytes(wf[2..4].try_into().unwrap()),
        1,
        "line dy = 1"
    );
    assert_eq!(
        i32::from_be_bytes(wf[22..26].try_into().unwrap()),
        10,
        "point dy = 10"
    );
    assert_eq!(
        u32::from_be_bytes(wf[30..34].try_into().unwrap()),
        0,
        "wheel phase = 0"
    );
    assert_eq!(
        u32::from_be_bytes(wf[42..46].try_into().unwrap()),
        0,
        "wheel flags = 0"
    );

    drop(session);
    srv.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn precise_scroll_without_explicit_began_opens_and_closes_balanced_gesture() {
    let (srv, _key_rx, rx) = spawn_apple_standard_server(Some(full_bitmap()));
    let mut session = connect_session(srv.port, false).await;

    // Caller streams only `changed` deltas (like touch two-finger drag).
    session
        .scroll_event(0.0, 10.0, 50, 60, 2, false)
        .await
        .unwrap();
    let (_, b1) = recv_msg(&rx);
    assert_eq!(
        u32::from_be_bytes(b1[7 + 30..7 + 34].try_into().unwrap()),
        1,
        "first changed opens with began"
    );

    session
        .scroll_event(0.0, 10.0, 50, 60, 2, false)
        .await
        .unwrap();
    let (_, b2) = recv_msg(&rx);
    assert_eq!(
        u32::from_be_bytes(b2[7 + 30..7 + 34].try_into().unwrap()),
        2,
        "next delta is changed"
    );

    // Sub-point deltas accumulate instead of vanishing.
    session
        .scroll_event(0.0, 0.4, 50, 60, 2, false)
        .await
        .unwrap();
    session
        .scroll_event(0.0, 0.4, 50, 60, 2, false)
        .await
        .unwrap();
    session
        .scroll_event(0.0, 0.4, 50, 60, 2, false)
        .await
        .unwrap();
    let (_, b3) = recv_msg(&rx);
    let f3 = &b3[7..];
    assert_eq!(
        i32::from_be_bytes(f3[22..26].try_into().unwrap()),
        1,
        "3 x 0.4pt accumulates to 1pt"
    );

    session
        .scroll_event(0.0, 0.0, 50, 60, 4, false)
        .await
        .unwrap();
    let (_, be) = recv_msg(&rx);
    assert_eq!(
        u32::from_be_bytes(be[7 + 30..7 + 34].try_into().unwrap()),
        4,
        "ends with ended"
    );

    // An ended with no open gesture sends nothing.
    session
        .scroll_event(0.0, 0.0, 50, 60, 4, false)
        .await
        .unwrap();
    assert!(
        rx.recv_timeout(Duration::from_millis(150)).is_err(),
        "no unpaired ended sent"
    );

    drop(session);
    srv.finish();
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_rfb_server_uses_rfb_button_order_and_wheel_buttons() {
    let (srv, rx) = spawn_plain_rfb_server();
    let mut session = connect_session(srv.port, false).await;
    assert!(!session.supports_precise_scroll());

    session.pointer_event(4, 10, 20).await.unwrap();
    assert_eq!(recv_msg(&rx).1[0], 4);
    session.pointer_click_event(4, 10, 20, 1).await.unwrap();
    assert_eq!(recv_msg(&rx).0, 0x05);

    // Horizontal content movement right (dx = +12) -> one wheel-left click (0x20 = button 6).
    session
        .scroll_event(12.0, 0.0, 10, 20, 2, false)
        .await
        .unwrap();
    assert_eq!(recv_msg(&rx).1[0], 0x20);
    assert_eq!(recv_msg(&rx).1[0], 0x00);

    // Discrete wheel down (content moves up, dy = -1 notch) -> button 0x10.
    session
        .scroll_event(0.0, -1.0, 10, 20, 0, true)
        .await
        .unwrap();
    assert_eq!(recv_msg(&rx).1[0], 0x10);
    assert_eq!(recv_msg(&rx).1[0], 0x00);

    drop(session);
    srv.finish();
}
