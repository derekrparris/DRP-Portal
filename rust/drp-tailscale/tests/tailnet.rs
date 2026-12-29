// SPDX-License-Identifier: Apache-2.0
//! Integration tests against a real (local) tailnet.
//!
//! `drp-tailscale-testkit` runs libtailscale's `tstestcontrol` — a Tailscale
//! control server, DERP relay and STUN server on 127.0.0.1 — so these tests
//! bring up actual tsnet nodes, authenticate them against the local control
//! plane, and exercise dial/listen/loopback/SOCKS5 UDP without network access
//! or an auth key.

use std::time::Duration;

use drp_tailscale::socks5::{self, Target, UdpAssociation};
use drp_tailscale::{BackendState, Node, NodeConfig};
use drp_tailscale_testkit::control_url;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn node_config(dir: &tempfile::TempDir, hostname: &str) -> NodeConfig {
    let mut cfg = NodeConfig::new(dir.path().join("state"), hostname);
    cfg.control_url = Some(control_url().to_string());
    cfg
}

/// Start a node and wait until it is Running on the local test tailnet.
fn start_node(dir: &tempfile::TempDir, hostname: &str) -> Node {
    let node = Node::new(node_config(dir, hostname)).expect("create node");
    node.set_log_discard().expect("discard logs");
    node.start().expect("start node");
    let status = node
        .wait_running(Duration::from_secs(30))
        .expect("node reached Running");
    assert!(
        status.backend_state == BackendState::Running,
        "expected Running, got {:?}",
        status.backend_state
    );
    assert!(
        !status.tailscale_ips.is_empty(),
        "Running node should have a tailnet IP"
    );
    node
}

#[tokio::test(flavor = "multi_thread")]
async fn node_reaches_running_and_dials_tcp_between_two_nodes() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let server = start_node(&dir_a, "drp-test-server");
    let client = start_node(&dir_b, "drp-test-client");

    let server_ips = server.status().unwrap().tailscale_ips;
    let server_ip = server_ips[0].clone();
    let client_status = client.status().unwrap();
    assert!(
        client_status
            .peers
            .iter()
            .any(|p| p.tailscale_ips.contains(&server_ip)),
        "client should see the server as a peer: {:?}",
        client_status.peers
    );

    // Server listens on the tailnet and echoes.
    let listener = server.listen("tcp", ":8081").expect("listen");
    // The blocking task holds a clone so `server` (the last handle to the Go
    // node) stays alive until the echo has been delivered.
    let srv = server.clone();
    let server_echo = tokio::task::spawn_blocking(move || {
        let conn = srv.accept(&listener).expect("accept");
        let mut f = std::os::unix::net::UnixStream::from(conn);
        f.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut buf = [0u8; 5];
        std::io::Read::read_exact(&mut f, &mut buf).expect("server read");
        std::io::Write::write_all(&mut f, &buf).expect("server write");
    });

    // Client dials the server over the tailnet via tailscale_dial.
    let mut stream = client
        .dial_tcp(&server_ip, 8081)
        .await
        .expect("dial tcp over tailnet");
    stream.write_all(b"hello").await.expect("write");
    stream.flush().await.unwrap();
    let mut got = [0u8; 5];
    tokio::time::timeout(Duration::from_secs(20), stream.read_exact(&mut got))
        .await
        .expect("read timeout")
        .expect("read echo");
    assert_eq!(&got, b"hello");

    tokio::time::timeout(Duration::from_secs(20), server_echo)
        .await
        .expect("accept/echo task timeout")
        .expect("accept/echo task");
}

#[tokio::test(flavor = "multi_thread")]
async fn loopback_socks5_connect_reaches_tailnet_peer() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let server = start_node(&dir_a, "drp-socks-server");
    let client = start_node(&dir_b, "drp-socks-client");

    let server_ip = server.status().unwrap().tailscale_ips[0].clone();
    let listener = server.listen("tcp", ":8082").expect("listen");
    let srv = server.clone();
    let server_echo = tokio::task::spawn_blocking(move || {
        let conn = srv.accept(&listener).expect("accept");
        let mut f = std::os::unix::net::UnixStream::from(conn);
        f.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut buf = [0u8; 4];
        std::io::Read::read_exact(&mut f, &mut buf).expect("server read");
        std::io::Write::write_all(&mut f, &buf).expect("server write");
    });

    let lb = client.loopback().expect("loopback");
    assert!(lb.addr.starts_with("127.0.0.1:"));
    assert_eq!(lb.proxy_cred.len(), 32);

    let mut stream = socks5::connect_tcp(&lb, &server_ip, 8082)
        .await
        .expect("socks5 connect");
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut got = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(20), stream.read_exact(&mut got))
        .await
        .expect("read timeout")
        .expect("read echo");
    assert_eq!(&got, b"ping");

    tokio::time::timeout(Duration::from_secs(20), server_echo)
        .await
        .expect("accept task timeout")
        .expect("accept task");
}

#[tokio::test(flavor = "multi_thread")]
async fn loopback_socks5_udp_associate_preserves_datagrams() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let server = start_node(&dir_a, "drp-udp-server");
    let client = start_node(&dir_b, "drp-udp-client");

    let server_ip = server.status().unwrap().tailscale_ips[0].clone();

    // tsnet ListenPacket needs an explicit IP; the C API has no way to report
    // an ephemeral UDP port, so bind a fixed one (5901 = Apple media video).
    let listener = server
        .listen("udp", &format!("{server_ip}:5901"))
        .expect("listen udp");
    let srv = server.clone();
    let udp_echo = tokio::task::spawn_blocking(move || {
        let conn = srv.accept(&listener).expect("accept udp");
        let mut f = std::os::unix::net::UnixStream::from(conn);
        f.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let mut buf = [0u8; 64];
        let n = std::io::Read::read(&mut f, &mut buf).expect("server read");
        std::io::Write::write_all(&mut f, &buf[..n]).expect("server write");
        n
    });

    let lb = client.loopback().expect("loopback");
    let assoc = UdpAssociation::open(&lb).await.expect("udp associate");
    let target = Target::parse(&server_ip, 5901).unwrap();
    let payload = b"datagram-payload-0123456789";
    assoc.send_to(&target, payload).await.expect("send udp");

    let mut buf = [0u8; 1500];
    let (from, len) = tokio::time::timeout(Duration::from_secs(20), assoc.recv_from(&mut buf))
        .await
        .expect("udp recv timeout")
        .expect("udp recv");
    assert_eq!(&buf[..len], payload);
    assert_eq!(from, target);

    let n = tokio::time::timeout(Duration::from_secs(20), udp_echo)
        .await
        .expect("udp accept task timeout")
        .expect("udp accept task");
    assert_eq!(n, payload.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn loopback_probe_and_node_restart_keeps_identity() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(&dir, "drp-restart-node");
    let first_ip = node.status().unwrap().tailscale_ips[0].clone();
    let first_id = node.status().unwrap().dns_name;

    let lb = node.loopback().expect("loopback");
    assert!(
        drp_tailscale::probe_loopback(&lb.addr).await,
        "loopback listener should accept TCP connects"
    );

    // Simulate the iOS foreground recovery path: close the node, recreate it
    // from the same state dir, start again. Identity persists in the state
    // dir, so the node comes back with the same tailnet IP without re-login.
    node.close().expect("close");
    assert!(node.is_closed());
    assert!(node.status().is_err(), "status after close must fail");

    let node2 = Node::new(node_config(&dir, "drp-restart-node")).expect("recreate node");
    node2.set_log_discard().unwrap();
    node2.start().expect("restart");
    let status = node2
        .wait_running(Duration::from_secs(30))
        .expect("running again");
    assert_eq!(
        status.tailscale_ips[0], first_ip,
        "same tailnet IP after restart"
    );
    assert_eq!(status.dns_name, first_id);

    // The loopback listener works again after restart.
    let lb2 = node2.loopback().expect("loopback after restart");
    assert!(drp_tailscale::probe_loopback(&lb2.addr).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn probe_loopback_false_for_dead_address() {
    // Bind and drop a listener to get an address nothing is listening on.
    // Another test's tsnet loopback listener could grab the freed ephemeral
    // port in parallel, so retry with a fresh port if the connect succeeds.
    let mut probed = 0;
    for _ in 0..20 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap().to_string();
        drop(l);
        probed += 1;
        if !drp_tailscale::probe_loopback(&addr).await
            && !drp_tailscale::probe_loopback_blocking(&addr)
        {
            return;
        }
    }
    panic!("could not find a dead loopback address in {probed} attempts");
}

#[tokio::test(flavor = "multi_thread")]
async fn node_restart_keeps_identity_and_loopback() {
    let dir = tempfile::tempdir().unwrap();
    let node = start_node(&dir, "drp-restart-method-node");
    let first_ip = node.status().unwrap().tailscale_ips[0].clone();
    let lb = node.loopback().expect("loopback");
    assert!(drp_tailscale::probe_loopback_blocking(&lb.addr));

    node.restart().expect("restart");
    let status = node
        .wait_running(Duration::from_secs(30))
        .expect("running after restart");
    assert_eq!(status.tailscale_ips[0], first_ip);
    assert!(!node.is_closed());
    let lb2 = node.loopback().expect("loopback after restart");
    assert!(drp_tailscale::probe_loopback(&lb2.addr).await);
}
