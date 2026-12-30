// SPDX-License-Identifier: Apache-2.0
//! MediaSession over the embedded tsnet SOCKS5 UDP ASSOCIATE route on a local
//! test tailnet: a tsnet node listens on UDP and sends SRTP-protected HEVC
//! video; the client's MediaSession receives through its loopback SOCKS5 proxy.

use std::time::Duration;

use drp_protocol::media::{PAYLOAD_AAC_ELD, PAYLOAD_HEVC};
use drp_protocol::media_options::KeyPair;
use drp_protocol::srtp::SrtpSender;
use drp_session::media_session::{MediaEvent, MediaSession, MediaSessionConfig, MediaUdpRoute};
use drp_tailscale::{Node, NodeConfig};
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
async fn media_session_receives_video_over_socks5_udp_tailnet() {
    let dir_srv = tempfile::tempdir().unwrap();
    let dir_cli = tempfile::tempdir().unwrap();
    let server_node = start_node(&dir_srv, "drp-media-udp-server");
    let client_node = start_node(&dir_cli, "drp-media-udp-client");
    let server_ip = server_node.status().unwrap().tailscale_ips[0].clone();

    let video_port: u16 = 5901;
    let audio_port: u16 = 5900;

    // tsnet listener for the video leg.
    let video_listener = server_node
        .listen("udp", &format!("{server_ip}:{video_port}"))
        .expect("listen udp video");

    let video_keys: KeyPair = ([0x11u8; 46], [0x22u8; 46]);
    let audio_keys: KeyPair = ([0x33u8; 46], [0x44u8; 46]);

    let video_server_key = video_keys.1;
    let srv = server_node.clone();
    let sender_task = tokio::task::spawn_blocking(move || {
        let conn = srv.accept(&video_listener).expect("accept udp");
        let mut f = std::os::unix::net::UnixStream::from(conn);
        f.set_write_timeout(Some(Duration::from_secs(20))).unwrap();
        let video_ssrc = 0x01020304u32;
        let mut sender = SrtpSender::new(&video_server_key, video_ssrc);
        // Send 50 SRTP HEVC packets, paced so the client's SOCKS UDP association
        // has time to bind after its first RTCP report.
        for seq in 1u16..=50 {
            let mut rtp = Vec::new();
            rtp.push(0x80);
            rtp.push(0x80 | PAYLOAD_HEVC);
            rtp.extend_from_slice(&seq.to_be_bytes());
            rtp.extend_from_slice(&1000u32.to_be_bytes());
            rtp.extend_from_slice(&video_ssrc.to_be_bytes());
            let payload_start = rtp.len();
            rtp.extend_from_slice(&[(19 << 1), 0x01]);
            rtp.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
            sender.protect(&mut rtp, seq, payload_start).unwrap();
            if std::io::Write::write_all(&mut f, &rtp).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_millis(200));
    });

    let loopback = client_node.loopback().expect("loopback");
    let media = MediaSession::start(MediaSessionConfig {
        audio_port,
        video_port,
        audio_local_port: None,
        video_local_port: None,
        audio_keys,
        video_keys,
        route: MediaUdpRoute::Socks5 {
            loopback,
            host: server_ip.clone(),
        },
        strips: false,
    })
    .await
    .expect("start media receivers");

    let mut got_video = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while tokio::time::Instant::now() < deadline && !got_video {
        for ev in media.drain_events() {
            match ev {
                MediaEvent::VideoAccessUnit { nals, irap, .. } => {
                    assert!(irap);
                    assert_eq!(nals[0], vec![(19 << 1), 0x01, 0xaa, 0xbb, 0xcc]);
                    got_video = true;
                }
                MediaEvent::AudioFrame { .. } => {}
                MediaEvent::Error(e) => panic!("media error: {e}"),
                MediaEvent::Stalled(e) => panic!("media stalled: {e}"),
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(got_video, "expected a VideoAccessUnit over SOCKS5 UDP");

    media.stop();
    tokio::time::timeout(Duration::from_secs(20), sender_task)
        .await
        .expect("sender task timeout")
        .expect("sender task");
    let _ = PAYLOAD_AAC_ELD;
}
