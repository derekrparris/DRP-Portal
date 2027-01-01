// SPDX-License-Identifier: Apache-2.0
//! End-to-end Adaptive media test against a mock Apple `RFB 003.889` server:
//! High Performance prelude/rekey → media message 1 (ports) → client `0x1c`
//! offer → media message 2 (answer) → SRTP-protected HEVC video and AAC-ELD
//! audio over UDP → MediaSession emits VideoAccessUnit / AudioFrame events.

use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::time::Duration;

use drp_protocol::auth::{AuthPreference, Credentials};
use drp_protocol::handshake::PixelFormat;
use drp_protocol::media::{PAYLOAD_AAC_ELD, PAYLOAD_HEVC};
use drp_protocol::media_options::parse_media_options;
use drp_protocol::messages::{encoding, s2c};
use drp_protocol::record_layer::{BLOCK, RecordLayer, ecb_encrypt_block};
use drp_protocol::srtp::SrtpSender;
use drp_protocol::wire::Writer;
use drp_session::media_session::{MediaEvent, MediaSession, MediaSessionConfig, MediaUdpRoute};
use drp_session::session::{ConnectOptions, Session};
use drp_session::transport::TransportKind;
use md5::Digest;
use num_bigint::BigUint;

/// RFC 2409 group 2 (1024-bit MODP) prime.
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

fn read_exact(s: &mut std::net::TcpStream, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf).expect("server read");
    buf
}

fn write_all(s: &mut std::net::TcpStream, b: &[u8]) {
    s.write_all(b).expect("server write");
}

fn read_record(s: &mut std::net::TcpStream, layer: &mut RecordLayer) -> Vec<u8> {
    let len_bytes = read_exact(s, 2);
    let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    let ciphertext = read_exact(s, len);
    layer.decrypt(&ciphertext).expect("decrypt client record")
}

fn read_cleartext_message(s: &mut std::net::TcpStream) -> u8 {
    let ty = read_exact(s, 1)[0];
    match ty {
        0x21 => {
            let _ = read_exact(s, 1);
            let len = u16::from_be_bytes(read_exact(s, 2).try_into().unwrap()) as usize;
            let _ = read_exact(s, len);
        }
        0x0a => {
            let _ = read_exact(s, 3);
        }
        0x15 => {
            let _ = read_exact(s, 7);
        }
        0x12 => {
            let rest = read_exact(s, 3);
            let command = u16::from_be_bytes([rest[1], rest[2]]);
            if command == 1 {
                let cnt = u16::from_be_bytes(read_exact(s, 2).try_into().unwrap()) as usize;
                let _ = read_exact(s, cnt * 2);
                let _ = read_exact(s, 4);
            } else {
                let _ = read_exact(s, 4);
            }
        }
        other => panic!("unexpected cleartext message type {other:#04x}"),
    }
    ty
}

/// Pick a free UDP port on 127.0.0.1.
fn free_udp_port() -> u16 {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

struct MockMediaServer {
    rfb_port: u16,
    audio_port: u16,
    video_port: u16,
    audio_local: u16,
    video_local: u16,
    pli_count: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    handle: std::thread::JoinHandle<()>,
}

/// Mock Apple 003.889 HP server that negotiates media and sends SRTP video + audio.
fn spawn_media_server() -> MockMediaServer {
    spawn_media_server_with(100, Duration::ZERO)
}

/// `silence_after` keeps the UDP sockets and control connection open without
/// sending video/audio, to exercise stall detection.
fn spawn_media_server_with(video_frames: usize, silence_after: Duration) -> MockMediaServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let rfb_port = listener.local_addr().unwrap().port();
    let audio_port = free_udp_port();
    let video_port = free_udp_port();
    // The client binds these local ports (separate from the Mac-named ones
    // because the mock runs on the same host and sends from the named ports).
    let audio_local = free_udp_port();
    let video_local = free_udp_port();
    let pli_count = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pli_count_server = std::sync::Arc::clone(&pli_count);
    let client_closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let client_closed_server = std::sync::Arc::clone(&client_closed);

    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(30)))
            .unwrap();

        // 1. Banner + Apple DH auth
        write_all(&mut sock, b"RFB 003.889\n");
        let _ = read_exact(&mut sock, 12);
        write_all(&mut sock, &[1u8, 30]);
        let _ = read_exact(&mut sock, 1);

        let p = BigUint::from_bytes_be(&GROUP2);
        let g = BigUint::from(2u32);
        let b_priv = BigUint::from_bytes_be(&[0x5au8; 32]);
        let b_pub = g.modpow(&b_priv, &p);
        let mut b_pub_wire = vec![0u8; GROUP2.len()];
        let bb = b_pub.to_bytes_be();
        b_pub_wire[GROUP2.len() - bb.len()..].copy_from_slice(&bb);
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

        write_all(&mut sock, &0u32.to_be_bytes());
        let _client_init = read_exact(&mut sock, 1);

        let mut w = Writer::new();
        w.u16(64).u16(32);
        PixelFormat::BGRA8888.encode(&mut w);
        let mut raw_name = Vec::new();
        raw_name.extend_from_slice(&[0u8, 0]);
        raw_name.extend_from_slice(&0x52u32.to_be_bytes());
        raw_name.extend_from_slice(&[0xbf, 0xf6, 0xe7, 0x2f, 0xec]);
        raw_name.extend_from_slice(&[0u8; 11]);
        raw_name.extend_from_slice(b"Mock Media Mac");
        w.u32_bytes(&raw_name);
        write_all(&mut sock, &w.into_vec());

        // 2. Cleartext prelude (5 messages)
        for _ in 0..5 {
            let _ = read_cleartext_message(&mut sock);
        }

        // 3. Rekey
        let next_key = [0x42u8; BLOCK];
        let next_iv = [0x24u8; BLOCK];
        let mut rekey_body = Vec::new();
        rekey_body.extend_from_slice(&1u32.to_be_bytes());
        rekey_body.extend_from_slice(&ecb_encrypt_block(&wrap_key, &next_key));
        rekey_body.extend_from_slice(&ecb_encrypt_block(&wrap_key, &next_iv));
        let mut msg = Writer::new();
        msg.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
        msg.u16(0)
            .u16(0)
            .u16(0)
            .u16(0)
            .i32(encoding::APPLE_ENCRYPTION_INFO);
        msg.bytes(&rekey_body);
        write_all(&mut sock, &msg.into_vec());

        let mut layer = RecordLayer::new(wrap_key);
        layer.apply_rekey(&rekey_body).unwrap();

        // 4. Read the encrypted preface (5 records)
        for _ in 0..5 {
            let _ = read_record(&mut sock, &mut layer);
        }

        // 5. Send media message 1 (ports): a FramebufferUpdate with a 0x3f2 rect.
        //    body: u16 type=1, u16 version=1, u32 flags=0,
        //          audio (u16 port, u32 flags=1), video1 (u16 port, u32 flags=1),
        //          video2 (u16 0, u32 0), 10 zero bytes.
        let mut ports = vec![0u8; 36];
        ports[0..2].copy_from_slice(&1u16.to_be_bytes());
        ports[2..4].copy_from_slice(&1u16.to_be_bytes());
        ports[8..10].copy_from_slice(&audio_port.to_be_bytes());
        ports[10..14].copy_from_slice(&1u32.to_be_bytes());
        ports[14..16].copy_from_slice(&video_port.to_be_bytes());
        ports[16..20].copy_from_slice(&1u32.to_be_bytes());
        let mut upd = Writer::new();
        upd.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
        upd.u16(0)
            .u16(0)
            .u16(0)
            .u16(0)
            .i32(encoding::APPLE_MEDIA_ANNOUNCE)
            .u16(ports.len() as u16)
            .bytes(&ports);
        let records = layer.encrypt_message(&upd.into_vec());
        write_all(&mut sock, &records);

        // 6. Read the client's 0x1c offer and extract its SRTP keys.
        let offer_msg = read_record(&mut sock, &mut layer);
        assert_eq!(offer_msg[0], 0x1c, "expected MediaStreamOptions offer");
        let parsed = parse_media_options(&offer_msg).expect("parse 0x1c");
        assert_eq!(parsed.version, 3);
        assert_eq!(parsed.flags & 0x5, 0x5, "60fps + no-cursor flags");
        let audio_server_key = parsed.audio_key2;
        let (video_client_key, video_server_key) =
            parsed.video1_keys.expect("video1 keys in offer");
        let _ = video_client_key;
        let video_ssrc = 0x01020304u32;
        let audio_ssrc = 0x05060708u32;

        // 7. Send media message 2 (answer): 18-byte header + blobs of lengths
        //    2, 3, 0.
        let mut answer = vec![0u8; 18 + 2 + 3];
        answer[0..2].copy_from_slice(&2u16.to_be_bytes());
        answer[2..4].copy_from_slice(&1u16.to_be_bytes());
        answer[8..10].copy_from_slice(&2u16.to_be_bytes());
        answer[10..12].copy_from_slice(&3u16.to_be_bytes());
        answer[12..14].copy_from_slice(&0u16.to_be_bytes());
        let mut upd = Writer::new();
        upd.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
        upd.u16(0)
            .u16(0)
            .u16(0)
            .u16(0)
            .i32(encoding::APPLE_MEDIA_ANNOUNCE)
            .u16(answer.len() as u16)
            .bytes(&answer);
        let records = layer.encrypt_message(&upd.into_vec());
        write_all(&mut sock, &records);

        // 8. Send SRTP video and audio datagrams over UDP. The client's sockets
        //    are connected to 127.0.0.1:<named port>, so the mock sends FROM
        //    those port numbers (as the Mac does). The client binds separate
        //    local ports (same-host test). Keep re-sending until the client
        //    disconnects (duplicates are dropped by the SRTP replay check).
        let video_udp = UdpSocket::bind(("127.0.0.1", video_port)).unwrap();
        let audio_udp = UdpSocket::bind(("127.0.0.1", audio_port)).unwrap();
        video_udp.set_nonblocking(true).unwrap();
        let mut video_sender = SrtpSender::new(&video_server_key, video_ssrc);
        let mut audio_sender = SrtpSender::new(&audio_server_key, audio_ssrc);

        let mut seq = 1u16;
        let mut aseq = 1u16;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop2 = std::sync::Arc::clone(&stop);
        // Watch the control connection for the client closing.
        let mut sock_watch = sock.try_clone().unwrap();
        let client_closed_watch = std::sync::Arc::clone(&client_closed);
        let watcher = std::thread::spawn(move || {
            let _ = sock_watch.set_read_timeout(Some(Duration::from_millis(200)));
            let mut buf = [0u8; 256];
            loop {
                if stop2.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                match sock_watch.read(&mut buf) {
                    Ok(0) => {
                        client_closed_watch.store(true, std::sync::atomic::Ordering::SeqCst);
                        break;
                    }
                    Ok(_) => {}
                    Err(_) => {}
                }
            }
        });

        for _ in 0..video_frames {
            if stop.load(std::sync::atomic::Ordering::SeqCst)
                || client_closed_server.load(std::sync::atomic::Ordering::SeqCst)
            {
                break;
            }
            // Video: single NAL (IDR_W_RADL = 19). One-tile stream: stock RFC
            // 7798, no DONL.
            let mut rtp = Vec::new();
            rtp.push(0x80); // V=2
            rtp.push(0x80 | PAYLOAD_HEVC); // marker + PT 100
            rtp.extend_from_slice(&seq.to_be_bytes());
            rtp.extend_from_slice(&1000u32.to_be_bytes());
            rtp.extend_from_slice(&video_ssrc.to_be_bytes());
            let payload_start = rtp.len();
            rtp.extend_from_slice(&[(19 << 1), 0x01]); // NAL header: IDR_W_RADL
            rtp.extend_from_slice(&[0xaa, 0xbb, 0xcc]); // NAL body
            video_sender
                .protect(&mut rtp, seq, payload_start)
                .expect("protect video");
            let _ = video_udp.send_to(&rtp, ("127.0.0.1", video_local));
            seq = seq.wrapping_add(1);

            // Audio: AAC-ELD access unit.
            let mut artp = Vec::new();
            artp.push(0x80);
            artp.push(0x80 | PAYLOAD_AAC_ELD);
            artp.extend_from_slice(&aseq.to_be_bytes());
            artp.extend_from_slice(&2000u32.to_be_bytes());
            artp.extend_from_slice(&audio_ssrc.to_be_bytes());
            let apayload_start = artp.len();
            artp.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
            audio_sender
                .protect(&mut artp, aseq, apayload_start)
                .expect("protect audio");
            let _ = audio_udp.send_to(&artp, ("127.0.0.1", audio_local));
            aseq = aseq.wrapping_add(1);

            let mut rbuf = [0u8; 1500];
            while let Ok((n, _)) = video_udp.recv_from(&mut rbuf) {
                if n >= 2 && rbuf[1] == 206 {
                    pli_count_server.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }

            std::thread::sleep(Duration::from_millis(50));
        }

        let silence_deadline = std::time::Instant::now() + silence_after;
        while std::time::Instant::now() < silence_deadline
            && !client_closed_server.load(std::sync::atomic::Ordering::SeqCst)
        {
            let mut rbuf = [0u8; 1500];
            while let Ok((n, _)) = video_udp.recv_from(&mut rbuf) {
                if n >= 2 && rbuf[1] == 206 {
                    pli_count_server.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(video_udp);
        drop(audio_udp);
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = watcher.join();
    });

    MockMediaServer {
        rfb_port,
        audio_port,
        video_port,
        audio_local,
        video_local,
        pli_count,
        handle,
    }
}

async fn connect_media(srv: &MockMediaServer) -> (Session, MediaSession) {
    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port: srv.rfb_port,
        credentials: Credentials {
            username: "derek".into(),
            password: "hunter2".into(),
        },
        auth_preference: AuthPreference::Account,
        transport: TransportKind::Tcp,
        high_performance: true,
        adaptive_media: true,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");
    assert!(session.is_high_performance());

    // Arm the media offer; it is sent when message 1 names the ports.
    session
        .start_media(vec![(1920, 1080)])
        .await
        .expect("start media");
    let keys = session.media_keys().expect("media keys");

    // Poll until the ports are named and the offer is answered.
    let mut ports = None;
    for _ in 0..40 {
        match session.poll_once().await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => panic!("session error: {e}"),
        }
        let _ = session.take_events();
        if session.media_ports.is_some() && session.media_answered {
            ports = session.media_ports;
            break;
        }
    }
    let ports = ports.expect("media ports + answer");
    assert_eq!(ports.audio, srv.audio_port);
    assert_eq!(ports.video, srv.video_port);

    // Start the UDP receivers bound to the ports the Mac named.
    let media = MediaSession::start(MediaSessionConfig {
        audio_port: ports.audio,
        video_port: ports.video,
        audio_local_port: Some(srv.audio_local),
        video_local_port: Some(srv.video_local),
        audio_keys: keys.audio_keys,
        video_keys: keys.video_keys,
        route: MediaUdpRoute::Direct {
            peer: session.peer_addr().expect("peer addr"),
        },
        strips: false,
    })
    .await
    .expect("start media receivers");
    (session, media)
}

#[tokio::test(flavor = "multi_thread")]
async fn media_negotiation_and_srtp_video_audio_delivery() {
    let srv = spawn_media_server();
    let (session, media) = connect_media(&srv).await;

    // Wait for the video and audio events.
    let mut got_video = false;
    let mut got_audio = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while tokio::time::Instant::now() < deadline && !(got_video && got_audio) {
        for ev in media.drain_events() {
            match ev {
                MediaEvent::VideoAccessUnit {
                    nals, irap, don, ..
                } => {
                    assert!(irap, "IDR expected");
                    assert_eq!(don, None, "one-tile stream carries no DONL");
                    assert_eq!(nals.len(), 1);
                    assert_eq!(nals[0], vec![(19 << 1), 0x01, 0xaa, 0xbb, 0xcc]);
                    got_video = true;
                }
                MediaEvent::AudioFrame { data, .. } => {
                    assert_eq!(data, vec![0xde, 0xad, 0xbe, 0xef]);
                    got_audio = true;
                }
                MediaEvent::Error(e) => panic!("media error: {e}"),
                MediaEvent::Stalled(e) => panic!("media stalled: {e}"),
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(got_video, "expected a VideoAccessUnit event");
    assert!(got_audio, "expected an AudioFrame event");

    // A refresh request asks the Mac's encoder for a fresh picture (PLI).
    // The Mac ignores requests within a second of its last picture, so keep
    // asking until one goes out.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline
        && srv.pli_count.load(std::sync::atomic::Ordering::SeqCst) == 0
    {
        media.request_keyframe();
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        srv.pli_count.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "expected an RTCP PLI after request_keyframe"
    );

    media.stop();
    let _ = session.disconnect().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = srv.handle.join();
}

#[tokio::test(flavor = "multi_thread")]
async fn media_stall_is_reported_when_packets_stop() {
    let srv = spawn_media_server_with(10, Duration::from_secs(15));
    let (session, media) = connect_media(&srv).await;

    let mut saw_video = false;
    let mut stalled = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while tokio::time::Instant::now() < deadline && stalled.is_none() {
        for ev in media.drain_events() {
            match ev {
                MediaEvent::VideoAccessUnit { .. } => saw_video = true,
                MediaEvent::AudioFrame { .. } => {}
                MediaEvent::Stalled(message) => stalled = Some(message),
                MediaEvent::Error(e) => panic!("unexpected media error: {e}"),
            }
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        saw_video,
        "expected initial media frames before the silence"
    );
    assert!(stalled.is_some(), "expected Stalled after 10s of silence");

    media.stop();
    let _ = session.disconnect().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = srv.handle.join();
}
