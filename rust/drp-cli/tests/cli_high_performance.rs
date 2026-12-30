// SPDX-License-Identifier: Apache-2.0
//! Runs the real `drp` binary against a mock Apple 003.889 High Performance
//! server and checks probe/capture output and the PPM file.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::time::Duration;

use drp_protocol::handshake::PixelFormat;
use drp_protocol::messages::{encoding, s2c};
use drp_protocol::record_layer::{BLOCK, RecordLayer, ecb_encrypt_block};
use drp_protocol::wire::Writer;
use flate2::Compression;
use flate2::write::ZlibEncoder;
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

fn compress(data: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(data).unwrap();
    enc.finish().unwrap()
}

/// Pick a free UDP port on 127.0.0.1.
fn free_udp_port() -> u16 {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    s.local_addr().unwrap().port()
}

/// Bind a UDP socket with SO_REUSEADDR/SO_REUSEPORT so the mock can send from
/// the same port number the client binds on 0.0.0.0.
fn bind_reuse_udp(ip: &str, port: u16) -> std::net::UdpSocket {
    let addr: std::net::SocketAddr = format!("{ip}:{port}").parse().unwrap();
    let socket = socket2::Socket::new(
        socket2::Domain::for_address(addr),
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )
    .unwrap();
    socket.set_reuse_address(true).unwrap();
    socket.set_reuse_port(true).unwrap();
    socket.bind(&addr.into()).unwrap();
    socket.into()
}

fn read_exact(s: &mut std::net::TcpStream, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf).expect("server read");
    buf
}

fn write_all(s: &mut std::net::TcpStream, b: &[u8]) {
    s.write_all(b).expect("server write");
}

/// Mock Apple 003.889 HP server: Apple DH auth, prelude, rekey, record layer,
/// encrypted preface, one 4x2 framebuffer update (red left column, green right).
fn spawn_server() -> (u16, std::thread::JoinHandle<()>) {
    spawn_server_with(ServerMode::Basic)
}

/// What the mock does after the first framebuffer update.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ServerMode {
    Basic,
    /// Answer a dynamic resize request (0x1d) with a 0x451 layout.
    Resize,
    /// Negotiate media and send an SRTP HEVC video access unit over UDP.
    Media,
}

/// Same mock, optionally answering a dynamic resize request (0x1d) with a 0x451 layout.
fn spawn_server_with(mode: ServerMode) -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(30)))
            .unwrap();

        write_all(&mut sock, b"RFB 003.889\n");
        let _ = read_exact(&mut sock, 12);
        write_all(&mut sock, &[1u8, 30]); // Apple DH only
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
        let ci = read_exact(&mut sock, 1);
        assert_eq!(ci[0], 0x81);

        let mut w = Writer::new();
        w.u16(4).u16(2);
        PixelFormat::BGRA8888.encode(&mut w);
        let mut raw_name = Vec::new();
        raw_name.extend_from_slice(&[0u8, 0]);
        raw_name.extend_from_slice(&0x52u32.to_be_bytes());
        raw_name.extend_from_slice(&[0xbf, 0xf6, 0xe7, 0x2f, 0xec]);
        raw_name.extend_from_slice(&[0u8; 11]);
        raw_name.extend_from_slice(b"Mock HP Mac");
        w.u32_bytes(&raw_name);
        write_all(&mut sock, &w.into_vec());

        // Cleartext prelude: ViewerInfo, SetMode, AutoPasteboard, SetEncryption(1), SetEncryption(2)
        for _ in 0..5 {
            let ty = read_exact(&mut sock, 1)[0];
            match ty {
                0x21 => {
                    let _ = read_exact(&mut sock, 1);
                    let len =
                        u16::from_be_bytes(read_exact(&mut sock, 2).try_into().unwrap()) as usize;
                    let _ = read_exact(&mut sock, len);
                }
                0x0a => {
                    let _ = read_exact(&mut sock, 3);
                }
                0x15 => {
                    let _ = read_exact(&mut sock, 7);
                }
                0x12 => {
                    let rest = read_exact(&mut sock, 3);
                    let cmd = u16::from_be_bytes([rest[1], rest[2]]);
                    if cmd == 1 {
                        let _ = read_exact(&mut sock, 8); // method_count(2) + method(2) + trailing u32
                    } else {
                        let _ = read_exact(&mut sock, 4);
                    }
                }
                other => panic!("unexpected prelude type {other:#x}"),
            }
        }

        // Rekey
        let next_key = [0x42u8; BLOCK];
        let next_iv = [0x24u8; BLOCK];
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(&ecb_encrypt_block(&wrap_key, &next_key));
        body.extend_from_slice(&ecb_encrypt_block(&wrap_key, &next_iv));
        let mut msg = Writer::new();
        msg.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
        msg.u16(0)
            .u16(0)
            .u16(0)
            .u16(0)
            .i32(encoding::APPLE_ENCRYPTION_INFO);
        msg.bytes(&body);
        write_all(&mut sock, &msg.into_vec());

        let mut layer = RecordLayer::new(wrap_key);
        layer.apply_rekey(&body).unwrap();

        // Read the 5 encrypted preface messages.
        for _ in 0..5 {
            let lb = read_exact(&mut sock, 2);
            let len = u16::from_be_bytes([lb[0], lb[1]]) as usize;
            let ct = read_exact(&mut sock, len);
            layer.decrypt(&ct).expect("decrypt preface");
        }

        // One FramebufferUpdate with a 4x2 Apple 16-bit 5-5-5 rect:
        // red (0x7C00) on the left 2 columns, green (0x03E0) on the right 2.
        let row: [u8; 8] = [0x7C, 0x00, 0x7C, 0x00, 0x03, 0xE0, 0x03, 0xE0];
        let raw: Vec<u8> = row.iter().chain(row.iter()).copied().collect();
        let z = compress(&raw);
        let mut upd = Writer::new();
        upd.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
        upd.u16(0)
            .u16(0)
            .u16(4)
            .u16(2)
            .i32(encoding::APPLE_ZLIB_16BIT)
            .u32(z.len() as u32)
            .bytes(&z);
        let records = layer.encrypt_message(&upd.into_vec());
        write_all(&mut sock, &records);

        if mode == ServerMode::Resize {
            // The CLI first narrows the armed/polled region to 1x1 (0x09 + 0x03),
            // then sends a dynamic 0x1d after the first frame.
            for expected in [0x09u8, 0x03u8] {
                let lb = read_exact(&mut sock, 2);
                let len = u16::from_be_bytes([lb[0], lb[1]]) as usize;
                let ct = read_exact(&mut sock, len);
                let hold = layer.decrypt(&ct).expect("decrypt hold message");
                assert_eq!(hold[0], expected, "hold message before resize");
            }
            let lb = read_exact(&mut sock, 2);
            let len = u16::from_be_bytes([lb[0], lb[1]]) as usize;
            let ct = read_exact(&mut sock, len);
            let req = layer.decrypt(&ct).expect("decrypt resize request");
            assert_eq!(req[0], 0x1d, "expected SetDisplayConfiguration");
            // Answer with a 0x451 layout at 8x4 backing (4x2 scaled).
            let mut lp = Writer::new();
            lp.u16(0x14 + 0x38)
                .u16(5)
                .u16(4)
                .u16(2)
                .u16(8)
                .u16(4)
                .u32(0xffffffff)
                .u32(0x5)
                .u16(1)
                .f64(2.0)
                .f64(1.0)
                .u32(42)
                .u16(0)
                .u16(0)
                .u16(4)
                .u16(2)
                .u16(0)
                .u16(0)
                .u16(8)
                .u16(4)
                .u32(1)
                .u8(32)
                .u8(24)
                .u8(0)
                .u8(1)
                .u16(255)
                .u16(255)
                .u16(255)
                .u8(16)
                .u8(8)
                .u8(0)
                .zeros(3);
            let mut upd = Writer::new();
            upd.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
            upd.u16(0)
                .u16(0)
                .u16(8)
                .u16(4)
                .i32(encoding::APPLE_DISPLAY_LAYOUT)
                .bytes(&lp.into_vec());
            let records = layer.encrypt_message(&upd.into_vec());
            write_all(&mut sock, &records);
        }

        if mode == ServerMode::Media {
            // The CLI advertised 0x3f2 first; send media message 1 (ports), read
            // the 0x1c offer, send message 2 (answer), then SRTP HEVC video.
            // The client binds 0.0.0.0:<audio/video port>; the mock sends from
            // 127.0.0.1:<same port> (SO_REUSEADDR/SO_REUSEPORT).
            let audio_port = free_udp_port();
            let video_port = free_udp_port();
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

            // Read the client's 0x1c offer.
            let lb = read_exact(&mut sock, 2);
            let len = u16::from_be_bytes([lb[0], lb[1]]) as usize;
            let ct = read_exact(&mut sock, len);
            let offer = layer.decrypt(&ct).expect("decrypt 0x1c offer");
            assert_eq!(offer[0], 0x1c, "expected MediaStreamOptions offer");
            let parsed = drp_protocol::media_options::parse_media_options(&offer).unwrap();
            let (_, video_server_key) = parsed.video1_keys.expect("video keys");

            // Send media message 2 (answer).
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

            // Send SRTP video from 127.0.0.1:video_port to the client's
            // 0.0.0.0:video_port (SO_REUSEADDR/SO_REUSEPORT lets both bind).
            let udp = bind_reuse_udp("127.0.0.1", video_port);
            let video_ssrc = 0x01020304u32;
            let mut sender = drp_protocol::srtp::SrtpSender::new(&video_server_key, video_ssrc);
            for seq in 1u16..=200 {
                let mut rtp = Vec::new();
                rtp.push(0x80);
                rtp.push(0x80 | drp_protocol::media::PAYLOAD_HEVC);
                rtp.extend_from_slice(&seq.to_be_bytes());
                rtp.extend_from_slice(&1000u32.to_be_bytes());
                rtp.extend_from_slice(&video_ssrc.to_be_bytes());
                let payload_start = rtp.len();
                rtp.extend_from_slice(&[(19 << 1), 0x01]);
                rtp.extend_from_slice(&7u16.to_be_bytes());
                rtp.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
                sender.protect(&mut rtp, seq, payload_start).unwrap();
                let _ = udp.send_to(&rtp, ("127.0.0.1", video_port));
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        let mut drain = [0u8; 64];
        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = sock.read(&mut drain);
    });
    (port, handle)
}

#[test]
fn cli_probe_and_capture_high_performance() {
    let (port, handle) = spawn_server();
    let bin = env!("CARGO_BIN_EXE_drp");
    let out = tempfile::tempdir().unwrap();
    let ppm = out.path().join("hp.ppm");

    let output = Command::new(bin)
        .args([
            "capture",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--user",
            "derek",
            "--password",
            "hunter2",
            "--high-performance",
            "--frames",
            "1",
            "--out",
            ppm.to_str().unwrap(),
        ])
        .output()
        .expect("run drp");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "drp failed: {stderr}");
    assert!(stdout.contains("high perf:     true"), "stdout: {stdout}");
    assert!(
        stdout.contains("apple extended ServerInit: true"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("wrote "), "stdout: {stdout}");
    assert!(stdout.contains("received 1 frame(s)"), "stdout: {stdout}");
    assert!(stdout.contains("frame:          4x2"), "stdout: {stdout}");

    let data = std::fs::read(&ppm).expect("ppm written");
    assert!(data.starts_with(b"P6\n4 2\n255\n"));
    let pixels = &data[data.len() - 24..];
    // PPM is RGB: first pixel red (R=255,G=0,B=0), third pixel green (0,255,0)
    assert_eq!(&pixels[..3], &[255, 0, 0]);
    assert_eq!(&pixels[6..9], &[0, 255, 0]);
    // Bottom row is identical (same row repeated).
    assert_eq!(&pixels[..12], &pixels[12..24]);

    let _ = handle.join();
}

#[test]
fn cli_resize_flag_requests_and_reports_layout() {
    let (port, handle) = spawn_server_with(ServerMode::Resize);
    let bin = env!("CARGO_BIN_EXE_drp");
    let output = Command::new(bin)
        .args([
            "capture",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--user",
            "derek",
            "--password",
            "hunter2",
            "--high-performance",
            "--frames",
            "1",
            "--resize",
            "640x360",
        ])
        .output()
        .expect("run drp");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "drp failed: {stderr}");
    assert!(
        stdout.contains("resize:         requesting 640x360"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("resize:         server applied 8x4"),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("frame:          8x4"), "stdout: {stdout}");
    let _ = handle.join();
}

#[test]
fn cli_adaptive_media_receives_video_access_units() {
    let (port, handle) = spawn_server_with(ServerMode::Media);
    let bin = env!("CARGO_BIN_EXE_drp");
    let output = Command::new(bin)
        .args([
            "capture",
            "127.0.0.1",
            "--port",
            &port.to_string(),
            "--user",
            "derek",
            "--password",
            "hunter2",
            "--high-performance",
            "--adaptive-media",
            "--frames",
            "3",
        ])
        .output()
        .expect("run drp");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "drp failed: {stderr}");
    assert!(stdout.contains("high perf:     true"), "stdout: {stdout}");
    assert!(
        stdout.contains("media:          adaptive media requested"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("media:          ports audio="),
        "stdout: {stdout}"
    );
    assert!(stdout.contains("video access units=3"), "stdout: {stdout}");
    assert!(stdout.contains("keyframes=3"), "stdout: {stdout}");
    assert!(
        stdout.contains("media rate:     3 video frame(s)"),
        "stdout: {stdout}"
    );
    let _ = handle.join();
}
