// SPDX-License-Identifier: Apache-2.0
//! `PacketSocket`: a UDP socket bound to a chosen port inside the tsnet
//! userspace netstack (`tailscale_listen_packet` patch). Apple's media stack
//! needs the viewer's UDP source port to equal the media port.

use std::time::Duration;

use drp_tailscale::socks5::{Target, UdpAssociation};
use drp_tailscale::{Node, NodeConfig, PacketSocket};
use drp_tailscale_testkit::control_url;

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
async fn packet_socket_binds_port_and_receives_from_peer() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let a = start_node(&dir_a, "drp-pkt-server");
    let b = start_node(&dir_b, "drp-pkt-client");
    let a_ip = a.status().unwrap().tailscale_ips[0].clone();
    let b_ip = b.status().unwrap().tailscale_ips[0].clone();

    // A binds UDP 5901 in its netstack.
    let sock = PacketSocket::bind(&a, "udp4", &format!("{a_ip}:5901")).expect("bind packet socket");

    // B sends to A:5901 from an ephemeral source port through its SOCKS5 UDP
    // association (the same path a media client would use).
    let loopback = b.loopback().expect("loopback");
    let assoc = UdpAssociation::open(&loopback)
        .await
        .expect("udp associate");
    let target = Target::parse(&a_ip, 5901).unwrap();
    assoc
        .send_to(&target, b"hello-from-b")
        .await
        .expect("send from b");

    // A receives the datagram on its bound packet socket.
    let mut buf = vec![0u8; 2048];
    let (from, n) = tokio::time::timeout(Duration::from_secs(20), sock.recv_from(&mut buf))
        .await
        .expect("recv timeout")
        .expect("recv");
    assert_eq!(&buf[..n], b"hello-from-b");
    assert_eq!(from.ip().to_string(), b_ip, "source IP is B");
    assert_ne!(from.port(), 5901, "B's source port is ephemeral");

    // A replies: the datagram leaves from A's bound source port 5901.
    sock.send_to(from, b"reply-from-a")
        .await
        .expect("send reply");

    let mut reply_buf = vec![0u8; 2048];
    let (reply_from, rn) =
        tokio::time::timeout(Duration::from_secs(20), assoc.recv_from(&mut reply_buf))
            .await
            .expect("reply timeout")
            .expect("recv reply");
    assert_eq!(&reply_buf[..rn], b"reply-from-a");
    // The reply came from A's tailnet IP on the bound source port 5901.
    match reply_from {
        Target::Ip(sa) => {
            assert_eq!(sa.ip().to_string(), a_ip);
            assert_eq!(sa.port(), 5901, "reply source port is the bound port");
        }
        other => panic!("unexpected reply source {other:?}"),
    }
}
