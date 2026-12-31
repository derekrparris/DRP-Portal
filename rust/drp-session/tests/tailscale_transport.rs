// SPDX-License-Identifier: Apache-2.0
//! End-to-end RFB session over the embedded Tailscale transport, against a
//! mock RFB server listening on a real tsnet node of a local test tailnet.
//!
//! Proves the full path: Tailscale node → `tailscale_dial` socketpair →
//! `TransportKind::Tailscale` → RFB handshake + VNC auth → framebuffer.

use std::io::Write;
use std::time::Duration;

use drp_protocol::auth::vnc;
use drp_protocol::handshake::PixelFormat;
use drp_protocol::messages::{encoding, s2c};
use drp_protocol::wire::Writer;
use drp_session::session::{ConnectOptions, Session, SessionEvent};
use drp_session::transport::{self, TransportKind};
use drp_tailscale::{Node, NodeConfig};
use drp_tailscale_testkit::control_url;

/// Both tests touch the process-wide tailscale node (`set_tailscale_node` /
/// `clear_tailscale_node`), so they must not run concurrently.
static NODE_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

async fn lock_node() -> tokio::sync::MutexGuard<'static, ()> {
    NODE_LOCK.lock().await
}
use flate2::Compression;
use flate2::write::ZlibEncoder;

/// Write an RFB 3.8 mock server transcript on a raw fd (the tsnet accepted
/// connection): VNC auth, 4x4 desktop, one ZRLE solid frame.
fn serve_rfb(fd: std::os::fd::OwnedFd, password: &'static str) {
    let mut sock = std::os::unix::net::UnixStream::from(fd);
    sock.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    sock.set_write_timeout(Some(Duration::from_secs(30)))
        .unwrap();

    fn write(sock: &mut std::os::unix::net::UnixStream, b: &[u8]) {
        std::io::Write::write_all(sock, b).expect("server write");
    }
    fn read_exact(sock: &mut std::os::unix::net::UnixStream, n: usize) -> Vec<u8> {
        let mut buf = vec![0u8; n];
        std::io::Read::read_exact(sock, &mut buf).expect("server read");
        buf
    }

    // 1. Banner
    write(&mut sock, b"RFB 003.008\n");
    let _banner = read_exact(&mut sock, 12);
    // 2. Security types: VNC auth only
    write(&mut sock, &[1u8, 2]);
    let sel = read_exact(&mut sock, 1);
    assert_eq!(sel[0], 2);
    // 3. Challenge
    let challenge = [0x42u8; 16];
    write(&mut sock, &challenge);
    let resp = read_exact(&mut sock, 16);
    let expected = vnc::encrypt_challenge(password, &challenge);
    let ok = resp == expected;
    write(&mut sock, &(if ok { 0u32 } else { 1u32 }).to_be_bytes());
    if !ok {
        return;
    }
    // 4. ClientInit → ServerInit
    let _shared = read_exact(&mut sock, 1);
    let mut w = Writer::new();
    w.u16(4).u16(4);
    PixelFormat::BGRA8888.encode(&mut w);
    w.u32_string("Tailnet Mock Mac");
    write(&mut sock, &w.into_vec());

    // 5. Read SetPixelFormat + SetEncodings + FBUR (best effort)
    sock.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut buf = vec![0u8; 4096];
    let _ = std::io::Read::read(&mut sock, &mut buf);
    sock.set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();

    // 6. One FramebufferUpdate: one 4x4 ZRLE solid tile (BGRA 10,20,30,255)
    let mut raw = vec![1u8];
    raw.extend_from_slice(&[10, 20, 30]); // 3-byte CPIXEL (BGRA8888, depth 24)
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&raw).unwrap();
    let compressed = enc.finish().unwrap();

    let mut msg = Writer::new();
    msg.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
    msg.u16(0).u16(0).u16(4).u16(4).i32(encoding::ZRLE);
    msg.u32(compressed.len() as u32).bytes(&compressed);
    write(&mut sock, &msg.into_vec());
    std::thread::sleep(Duration::from_millis(500));
}

fn node_config(dir: &tempfile::TempDir, hostname: &str) -> NodeConfig {
    let mut cfg = NodeConfig::new(dir.path().join("state"), hostname);
    cfg.control_url = Some(control_url().to_string());
    cfg
}

fn start_node(dir: &tempfile::TempDir, hostname: &str) -> Node {
    let node = Node::new(node_config(dir, hostname)).expect("create node");
    node.set_log_discard().unwrap();
    node.start().expect("start node");
    node.wait_running(Duration::from_secs(30)).expect("running");
    node
}

#[tokio::test(flavor = "multi_thread")]
async fn rfb_session_over_tailscale_transport() {
    let _guard = lock_node().await;
    let dir_srv = tempfile::tempdir().unwrap();
    let dir_cli = tempfile::tempdir().unwrap();
    let server_node = start_node(&dir_srv, "drp-rfb-server");
    let client_node = start_node(&dir_cli, "drp-rfb-client");

    let server_ip = server_node.status().unwrap().tailscale_ips[0].clone();
    let listener = server_node.listen("tcp", ":5900").expect("listen");

    let srv = server_node.clone();
    let server_task = tokio::task::spawn_blocking(move || {
        let conn = srv.accept(&listener).expect("accept");
        serve_rfb(conn, "hunter2");
    });

    transport::set_tailscale_node(client_node.clone());
    let options = ConnectOptions {
        host: server_ip.clone(),
        port: 5900,
        credentials: drp_protocol::auth::Credentials {
            username: String::new(),
            password: "hunter2".into(),
        },
        auth_preference: drp_protocol::auth::AuthPreference::VncPassword,
        transport: TransportKind::Tailscale,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options)
        .await
        .expect("connect over tailnet");
    let info = session.info.clone().unwrap();
    assert_eq!(info.server.name, "Tailnet Mock Mac");
    assert_eq!((info.server.width, info.server.height), (4, 4));

    let mut got_frame = false;
    for _ in 0..20 {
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
    assert!(got_frame, "expected a Frame event over the tailnet");
    assert_eq!(&session.framebuffer.pixels()[..4], &[10, 20, 30, 255]);

    tokio::time::timeout(Duration::from_secs(20), server_task)
        .await
        .expect("server task timeout")
        .expect("server task");
    let _ = session.disconnect().await;
    transport::clear_tailscale_node();
    let _ = server_ip;
}

#[tokio::test(flavor = "multi_thread")]
async fn tailscale_transport_without_node_is_unavailable() {
    let _guard = lock_node().await;
    transport::clear_tailscale_node();
    let options = ConnectOptions {
        host: "100.64.0.1".into(),
        port: 5900,
        transport: TransportKind::Tailscale,
        ..ConnectOptions::default()
    };
    let err = Session::connect(&options).await.err().expect("must fail");
    let msg = err.to_string();
    assert!(
        msg.contains("no embedded Tailscale node"),
        "unexpected error: {msg}"
    );
}
