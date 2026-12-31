// SPDX-License-Identifier: Apache-2.0
//! End-to-end High Performance mode test against an in-process mock Apple
//! `RFB 003.889` server: Apple DH auth → cleartext prelude → `0x44f` rekey →
//! AES-128-CBC record layer → encrypted preface → Apple encodings.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

use drp_protocol::auth::{AuthPreference, Credentials};
use drp_protocol::handshake::PixelFormat;
use drp_protocol::messages::{encoding, s2c};
use drp_protocol::record_layer::{BLOCK, RecordLayer, ecb_encrypt_block};
use drp_protocol::wire::Writer;
use drp_session::session::{ConnectOptions, Session, SessionEvent};
use drp_session::transport::TransportKind;
use flate2::Compression;
use flate2::write::ZlibEncoder;
use md5::Digest;
use num_bigint::BigUint;

/// RFC 2409 group 2 (1024-bit MODP) prime, for a fast DH exchange.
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

fn read_exact(s: &mut std::net::TcpStream, n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf).expect("server read");
    buf
}

fn write_all(s: &mut std::net::TcpStream, b: &[u8]) {
    s.write_all(b).expect("server write");
}

/// Read one record from the client and decrypt it.
fn read_record(s: &mut std::net::TcpStream, layer: &mut RecordLayer) -> Vec<u8> {
    let len_bytes = read_exact(s, 2);
    let len = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
    let ciphertext = read_exact(s, len);
    layer.decrypt(&ciphertext).expect("decrypt client record")
}

/// Read a cleartext client message header (type + payload) from the prelude.
fn read_cleartext_message(s: &mut std::net::TcpStream) -> (u8, Vec<u8>) {
    let ty = read_exact(s, 1)[0];
    match ty {
        0x21 => {
            // ViewerInfo: u8 reserved || u16 body_len || body
            let _reserved = read_exact(s, 1);
            let len = u16::from_be_bytes(read_exact(s, 2).try_into().unwrap()) as usize;
            let body = read_exact(s, len);
            (ty, body)
        }
        0x0a => {
            let rest = read_exact(s, 3);
            (ty, rest)
        }
        0x15 => {
            let rest = read_exact(s, 7);
            (ty, rest)
        }
        0x12 => {
            // SetEncryption: u8 reserved || u16 command || command-specific
            let rest = read_exact(s, 3);
            let command = u16::from_be_bytes([rest[1], rest[2]]);
            let body = match command {
                1 => {
                    // method_count (u16) + method_count * u16 + trailing u32
                    let cnt = u16::from_be_bytes(read_exact(s, 2).try_into().unwrap()) as usize;
                    let methods = read_exact(s, cnt * 2);
                    let trailing = read_exact(s, 4);
                    let mut b = vec![rest[0], rest[1], rest[2]];
                    b.extend_from_slice(&(cnt as u16).to_be_bytes());
                    b.extend_from_slice(&methods);
                    b.extend_from_slice(&trailing);
                    b
                }
                _ => {
                    let tail = read_exact(s, 4);
                    let mut b = rest;
                    b.extend_from_slice(&tail);
                    b
                }
            };
            (ty, body)
        }
        other => panic!("unexpected cleartext message type {other:#04x}"),
    }
}

struct MockHpServer {
    port: u16,
    handle: std::thread::JoinHandle<()>,
}

/// Extra server behaviour after the first update.
#[derive(Clone, Copy)]
enum Mode {
    /// Send the first update, then wait for disconnect.
    Basic,
    /// After the first update: send a cursor SELECT (cache hit) and a
    /// mid-session rekey, then read two encrypted input events from the client.
    SelectAndRekey,
    /// After the first update: read the client's dynamic SetDisplayConfiguration
    /// (0x1d) and answer with a 0x451 layout carrying the new geometry.
    Resize,
    /// After the first update: announce a clipboard change (0x14 cmd=2), read
    /// the client's 0x0b fetch, and send a 0x1f ClipboardSend with text.
    Clipboard,
    /// After the first update: read the client's fallback_to_framebuffer
    /// messages (SetEncodings without the media stream, SetPixelFormat, 0x09, 0x03).
    Fallback,
    /// After the first update: read magnify, rotate and Look Up gesture events
    /// sent as Apple `0x17` GestureEvent records.
    Gestures,
    /// The ServerInit command bitmap does not list `0x17`: after the first
    /// update nothing may arrive before the client disconnects.
    NoGestures,
}

/// Start a mock Apple 003.889 High Performance server.
fn spawn_hp_server() -> MockHpServer {
    spawn_hp_server_with(Mode::Basic)
}

fn spawn_hp_server_with(mode: Mode) -> MockHpServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        sock.set_write_timeout(Some(Duration::from_secs(30)))
            .unwrap();

        // 1. Banner
        write_all(&mut sock, b"RFB 003.889\n");
        let banner = read_exact(&mut sock, 12);
        assert_eq!(&banner, b"RFB 003.889\n");

        // 2. Security types: Apple DH only, so this test exercises the DH wrap
        //    key (MD5(shared)) without needing an RSA keypair in the mock.
        write_all(&mut sock, &[1u8, 30]);
        let selected = read_exact(&mut sock, 1);
        assert_eq!(selected[0], 30, "client should pick Apple DH");

        // 3. Apple DH challenge: u16 generator || u16 key_len || modulus || server_public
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

        // 4. Client response: 128-byte encrypted credentials + 128-byte client public A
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

        // 5. SecurityResult = 0
        write_all(&mut sock, &0u32.to_be_bytes());

        // 6. ClientInit (0xC1) → ServerInit (Apple extended name prefix)
        let client_init = read_exact(&mut sock, 1);
        // 0x81 = 0x80 (extended ServerInit) | 0x01 (shared), without 0x40
        // (session-select exchange, which this client does not implement).
        assert_eq!(client_init[0], 0x81, "Apple ClientInit is 0x81");
        let mut w = Writer::new();
        w.u16(64).u16(32);
        PixelFormat::BGRA8888.encode(&mut w);
        // Apple extended ServerInit: u16 0 || u32 flags || 16-byte command bitmap || name
        let mut raw_name = Vec::new();
        raw_name.extend_from_slice(&[0u8, 0]);
        raw_name.extend_from_slice(&0x52u32.to_be_bytes());
        if matches!(mode, Mode::NoGestures) {
            // Clear bit 0x17 (byte 2, bit 0x01).
            raw_name.extend_from_slice(&[0xbf, 0xf6, 0xe6, 0x2f, 0xec]);
        } else {
            raw_name.extend_from_slice(&[0xbf, 0xf6, 0xe7, 0x2f, 0xec]);
        }
        raw_name.extend_from_slice(&[0u8; 11]);
        raw_name.extend_from_slice(b"Mock High Performance Mac");
        w.u32_bytes(&raw_name);
        write_all(&mut sock, &w.into_vec());

        // 7. Cleartext prelude: ViewerInfo, SetMode, AutoPasteboard, SetEncryption(1), SetEncryption(2)
        let mut seen = Vec::new();
        for _ in 0..5 {
            let (ty, _body) = read_cleartext_message(&mut sock);
            seen.push(ty);
        }
        assert_eq!(seen[0], 0x21, "ViewerInfo first");
        assert_eq!(seen[1], 0x0a, "SetMode second");
        assert_eq!(seen[2], 0x15, "AutoPasteboard third");
        assert_eq!(seen[3], 0x12, "SetEncryption(1) fourth");
        assert_eq!(seen[4], 0x12, "SetEncryption(2) fifth");

        // 8. Send the 0x44f rekey (FramebufferUpdate with a single 0x44f rect)
        let next_key = [0x42u8; BLOCK];
        let next_iv = [0x24u8; BLOCK];
        let mut body = Vec::new();
        body.extend_from_slice(&1u32.to_be_bytes()); // generation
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

        // 9. Install the record layer on both sides
        let mut layer = RecordLayer::new(wrap_key);
        layer.apply_rekey(&body).expect("server rekey");

        // 10. Encrypted preface: SetDisplayConfiguration, SetEncodings,
        //     SetPixelFormat, AutoFrameBufferUpdate, FramebufferUpdateRequest.
        let msg = read_record(&mut sock, &mut layer);
        assert_eq!(msg[0], 0x1d, "SetDisplayConfiguration first");
        let msg = read_record(&mut sock, &mut layer);
        assert_eq!(msg[0], 0x02, "SetEncodings second");
        let msg = read_record(&mut sock, &mut layer);
        assert_eq!(msg[0], 0x00, "SetPixelFormat third");
        let msg = read_record(&mut sock, &mut layer);
        assert_eq!(msg[0], 0x09, "AutoFrameBufferUpdate fourth");
        // Push interval 0 = push as fast as the Mac captures (the framebuffer
        // is the picture in the Phase 4 path; Phase 5 media uses 1 s).
        assert_eq!(
            u32::from_be_bytes([msg[4], msg[5], msg[6], msg[7]]),
            drp_protocol::apple::PUSH_INTERVAL_STANDARD_US,
            "AutoFrameBufferUpdate push interval"
        );
        let msg = read_record(&mut sock, &mut layer);
        assert_eq!(msg[0], 0x03, "FramebufferUpdateRequest fifth");

        // 11. Send an encrypted FramebufferUpdate with:
        //     - a 0x451 display layout
        //     - a 0x450 cursor STORE (2x1, cache id 0x3e8)
        //     - a 0x3ea Apple 16-bit RGB 5-5-5 rectangle (2x1: red, green)
        let mut update = Writer::new();
        update.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(3);

        // 0x451 display layout: u16 len || payload
        let mut layout_payload = Writer::new();
        layout_payload
            .u16(0x14 + 0x38) // payload_len
            .u16(5) // version
            .u16(64) // scaled w
            .u16(32) // scaled h
            .u16(64) // backing w
            .u16(32) // backing h
            .u32(0xffffffff)
            .u32(0x4)
            .u16(1); // display_count
        // display record (0x38 bytes)
        layout_payload
            .f64(2.0)
            .f64(1.0)
            .u32(42)
            .u16(0)
            .u16(0)
            .u16(64)
            .u16(32)
            .u16(0)
            .u16(0)
            .u16(64)
            .u16(32)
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
        // `lp` already starts with the u16 payload_len that counts the bytes
        // after itself (0x14 + 0x38 for one display), so it is the whole body.
        let lp = layout_payload.into_vec();
        assert_eq!(lp.len(), 2 + 0x14 + 0x38);
        update
            .u16(0)
            .u16(0)
            .u16(64)
            .u16(32)
            .i32(encoding::APPLE_DISPLAY_LAYOUT)
            .bytes(&lp);

        // 0x450 cursor STORE: u32 cache_id || u32 compressed_len || zlib
        let mut cursor_raw = vec![10u8, 20, 30, 0, 40, 50, 60, 0]; // 2x1 BGRA
        cursor_raw.extend_from_slice(&[128, 255]); // alpha plane
        let cursor_z = compress(&cursor_raw);
        update
            .u16(0)
            .u16(0)
            .u16(2)
            .u16(1)
            .i32(encoding::APPLE_CURSOR)
            .u32(0x3e8)
            .u32(cursor_z.len() as u32)
            .bytes(&cursor_z);

        // 0x3ea 16-bit RGB 5-5-5: red 0x7C00, green 0x03E0
        let px = [0x7Cu8, 0x00, 0x03, 0xE0];
        let px_z = compress(&px);
        update
            .u16(0)
            .u16(0)
            .u16(2)
            .u16(1)
            .i32(encoding::APPLE_ZLIB_16BIT)
            .u32(px_z.len() as u32)
            .bytes(&px_z);

        let records = layer.encrypt_message(&update.into_vec());
        write_all(&mut sock, &records);

        // The client re-arms the sender on every 0x451: SetPixelFormat (0x00),
        // AutoFrameBufferUpdate (0x09) + a non-incremental
        // FramebufferUpdateRequest (0x03).
        let rearm0 = read_record(&mut sock, &mut layer);
        assert_eq!(rearm0[0], 0x00, "re-arm: SetPixelFormat");
        let rearm1 = read_record(&mut sock, &mut layer);
        assert_eq!(rearm1[0], 0x09, "re-arm: AutoFrameBufferUpdate");
        let rearm2 = read_record(&mut sock, &mut layer);
        assert_eq!(rearm2[0], 0x03, "re-arm: FramebufferUpdateRequest");

        if let Mode::Fallback = mode {
            // 12. fallback_to_framebuffer: SetEncodings (HP list, no 0x3f2),
            //     SetPixelFormat, AutoFrameBufferUpdate, FBUR.
            let enc = read_record(&mut sock, &mut layer);
            assert_eq!(enc[0], 0x02, "fallback: SetEncodings");
            let count = u16::from_be_bytes([enc[2], enc[3]]) as usize;
            let first = i32::from_be_bytes([enc[4], enc[5], enc[6], enc[7]]);
            assert_ne!(
                first,
                encoding::APPLE_MEDIA_ANNOUNCE,
                "fallback SetEncodings must not prefer the media stream"
            );
            assert!(count > 0);
            let pf = read_record(&mut sock, &mut layer);
            assert_eq!(pf[0], 0x00, "fallback: SetPixelFormat");
            let arm = read_record(&mut sock, &mut layer);
            assert_eq!(arm[0], 0x09, "fallback: AutoFrameBufferUpdate");
            let req = read_record(&mut sock, &mut layer);
            assert_eq!(req[0], 0x03, "fallback: FramebufferUpdateRequest");
        }

        if let Mode::Resize = mode {
            // 12. The client first narrows the armed/polled region to 1x1
            //     (AutoFrameBufferUpdate + non-incremental FBUR), then asks for
            //     a resize with a dynamic 0x1d descriptor.
            let hold1 = read_record(&mut sock, &mut layer);
            assert_eq!(hold1[0], 0x09, "hold: AutoFrameBufferUpdate");
            assert_eq!(&hold1[8..16], &[0, 0, 0, 0, 0, 1, 0, 1], "hold region 1x1");
            let hold2 = read_record(&mut sock, &mut layer);
            assert_eq!(hold2[0], 0x03, "hold: FramebufferUpdateRequest");
            // type(1) + incremental(1) + x(2) + y(2) + w(2) + h(2)
            assert_eq!(
                &hold2[2..10],
                &[0, 0, 0, 0, 0, 1, 0, 1],
                "hold request region 1x1"
            );
            let req = read_record(&mut sock, &mut layer);
            assert_eq!(req[0], 0x1d, "expected SetDisplayConfiguration");
            // The spec's (M) offsets are from the start of the full message:
            // the display descriptor begins at 0x0c and its mode table at
            // D+0x9c. The first mode entry is u32 width, u32 height.
            let mode_off = 0x0c + 0x9c;
            let req_w = u32::from_be_bytes([
                req[mode_off],
                req[mode_off + 1],
                req[mode_off + 2],
                req[mode_off + 3],
            ]);
            let req_h = u32::from_be_bytes([
                req[mode_off + 4],
                req[mode_off + 5],
                req[mode_off + 6],
                req[mode_off + 7],
            ]);
            assert_eq!((req_w, req_h), (1280, 720), "requested resize");
            // display_flags bit 0 (dynamic) at D+0x7a
            let df_off = 0x0c + 0x7a;
            let display_flags = u32::from_be_bytes([
                req[df_off],
                req[df_off + 1],
                req[df_off + 2],
                req[df_off + 3],
            ]);
            assert_eq!(display_flags & 1, 1, "dynamic resolution flag set");
            let dt_off = 0x0c + 0x7e;
            let display_type = u32::from_be_bytes([
                req[dt_off],
                req[dt_off + 1],
                req[dt_off + 2],
                req[dt_off + 3],
            ]);
            assert_eq!(display_type, 4, "virtual display type");

            // Answer with a 0x451 layout at 1280x720 (backing 2560x1440).
            let mut lp = Writer::new();
            lp.u16(0x14 + 0x38)
                .u16(5)
                .u16(1280)
                .u16(720)
                .u16(2560)
                .u16(1440)
                .u32(0xffffffff)
                .u32(0x5)
                .u16(1)
                .f64(2.0)
                .f64(1.0)
                .u32(42)
                .u16(0)
                .u16(0)
                .u16(1280)
                .u16(720)
                .u16(0)
                .u16(0)
                .u16(2560)
                .u16(1440)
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
            let lp = lp.into_vec();
            let mut upd = Writer::new();
            upd.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
            upd.u16(0)
                .u16(0)
                .u16(2560)
                .u16(1440)
                .i32(encoding::APPLE_DISPLAY_LAYOUT)
                .bytes(&lp);
            let records = layer.encrypt_message(&upd.into_vec());
            write_all(&mut sock, &records);
        }

        if let Mode::Clipboard = mode {
            // 12. MiscStatus cmd=2: remote clipboard changed.
            let mut misc = Writer::new();
            misc.u8(s2c::MISC_STATUS).u8(0).u16(4).u16(1).u16(2);
            let records = layer.encrypt_message(&misc.into_vec());
            write_all(&mut sock, &records);

            // The client answers with 0x0b ClipboardFetch.
            let fetch = read_record(&mut sock, &mut layer);
            assert_eq!(fetch[0], 0x0b, "expected ClipboardFetch");
            assert_eq!(fetch.len(), 8);

            // Build a pasteboard archive with one utf8 text item.
            let text = b"hello from the Mac";
            let mut archive = Writer::new();
            archive.u32(1); // item_count
            let uti = b"public.utf8-plain-text";
            archive
                .u32(uti.len() as u32)
                .bytes(uti)
                .u32(0)
                .u32(0)
                .u32(text.len() as u32)
                .bytes(text);
            let archive = archive.into_vec();
            let compressed = compress(&archive);

            let mut cs = Writer::new();
            cs.u8(s2c::CLIPBOARD_SEND)
                .u8(0)
                .u8(1)
                .u8(0)
                .u32(0)
                .u32(archive.len() as u32)
                .u32(compressed.len() as u32)
                .bytes(&compressed);
            let records = layer.encrypt_message(&cs.into_vec());
            write_all(&mut sock, &records);
        }

        if let Mode::SelectAndRekey = mode {
            // 12. Send a cursor SELECT for the cached 0x3e8 shape (no pixels),
            //     and a second rekey (generation 2) wrapped under the current
            //     key, then another update with a cursor SELECT under the new key.
            let mut sel = Writer::new();
            sel.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
            sel.u16(0)
                .u16(0)
                .u16(0)
                .u16(0)
                .i32(encoding::APPLE_CURSOR)
                .u32(0x3e8)
                .u32(0);
            let records = layer.encrypt_message(&sel.into_vec());
            write_all(&mut sock, &records);

            let key2 = [0x77u8; BLOCK];
            let iv2 = [0x66u8; BLOCK];
            let wrap = layer.wrap_key();
            let mut rekey_body = Vec::new();
            rekey_body.extend_from_slice(&2u32.to_be_bytes());
            rekey_body.extend_from_slice(&ecb_encrypt_block(&wrap, &key2));
            rekey_body.extend_from_slice(&ecb_encrypt_block(&wrap, &iv2));

            let mut rk = Writer::new();
            rk.u8(s2c::FRAMEBUFFER_UPDATE).u8(0).u16(1);
            rk.u16(0)
                .u16(0)
                .u16(0)
                .u16(0)
                .i32(encoding::APPLE_ENCRYPTION_INFO)
                .bytes(&rekey_body);
            let records = layer.encrypt_message(&rk.into_vec());
            write_all(&mut sock, &records);
            layer.apply_rekey(&rekey_body).expect("server second rekey");

            // Read two encrypted input events (pointer press/release) sent
            // under the new content key.
            for expected_mask in [1u8, 0u8] {
                let msg = read_record(&mut sock, &mut layer);
                assert_eq!(msg[0], 0x10, "expected 0x10 EncryptedInputEvent");
                assert_eq!(msg.len(), 18);
                // Decrypt the block with the new content key (AES-128-ECB).
                let mut block = [0u8; BLOCK];
                block.copy_from_slice(&msg[2..18]);
                let plain = drp_protocol::record_layer::ecb_decrypt_block(&key2, &block);
                assert_eq!(plain[10], 0xff, "pointer marker");
                assert_eq!(plain[11], expected_mask, "button mask");
            }
        }

        if let Mode::Gestures = mode {
            // 12. Three Apple 0x17 GestureEvent records: magnify, rotate, Look Up.
            let magnify = read_record(&mut sock, &mut layer);
            assert_eq!(magnify.len(), 36, "magnify record length");
            assert_eq!(&magnify[0..4], &[0x17, 0x00, 0x00, 32]);
            assert_eq!(&magnify[4..8], &[0x00, 2, 0x00, 3], "version 2, kind 3");
            assert_eq!(
                f64::from_bits(u64::from_be_bytes(magnify[8..16].try_into().unwrap())),
                0.1
            );
            assert_eq!(&magnify[16..20], &[0x00, 0x64, 0x00, 0xc8]);
            assert_eq!(
                u64::from_be_bytes(magnify[20..28].try_into().unwrap()),
                drp_protocol::apple::gesture_phase::BEGAN
            );
            assert_eq!(
                u64::from_be_bytes(magnify[28..36].try_into().unwrap()),
                drp_protocol::apple::GESTURE_MASK_DEFAULT
            );

            let rotate = read_record(&mut sock, &mut layer);
            assert_eq!(rotate.len(), 36, "rotate record length");
            assert_eq!(&rotate[0..4], &[0x17, 0x00, 0x00, 32]);
            assert_eq!(&rotate[4..8], &[0x00, 2, 0x00, 5], "version 2, kind 5");
            assert_eq!(
                f64::from_bits(u64::from_be_bytes(rotate[8..16].try_into().unwrap())),
                45.0
            );
            assert_eq!(
                u64::from_be_bytes(rotate[20..28].try_into().unwrap()),
                drp_protocol::apple::gesture_phase::CHANGED
            );

            let look_up = read_record(&mut sock, &mut layer);
            assert_eq!(look_up.len(), 12, "Look Up record length");
            assert_eq!(
                look_up,
                vec![
                    0x17, 0x00, 0x00, 8, 0x00, 1, 0x00, 7, 0x00, 0x64, 0x00, 0xc8
                ]
            );
        }

        // 13. Wait for the client to disconnect (it closes after the frame).
        if let Mode::NoGestures = mode {
            sock.set_read_timeout(Some(Duration::from_millis(400)))
                .unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).unwrap_or(0);
            assert_eq!(n, 0, "no gesture bytes may be sent when 0x17 is not listed");
        }
        let mut drain = [0u8; 64];
        let _ = sock.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = sock.read(&mut drain);
    });
    MockHpServer { port, handle }
}

#[tokio::test(flavor = "multi_thread")]
async fn high_performance_session_activates_record_layer_and_decodes_apple_rects() {
    let srv = spawn_hp_server();
    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port: srv.port,
        credentials: Credentials {
            username: "derek".into(),
            password: "hunter2".into(),
        },
        auth_preference: AuthPreference::Account,
        transport: TransportKind::Tcp,
        high_performance: true,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");
    let info = session.info.clone().unwrap();
    assert_eq!(info.server.name, "Mock High Performance Mac");
    assert!(info.server.is_apple_extended());
    assert!(info.server.supports_client_message(0x1d));
    assert!(session.is_high_performance());

    let mut got_frame = false;
    let mut got_cursor = false;
    for _ in 0..30 {
        match session.poll_once().await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => panic!("session error: {e}"),
        }
        for ev in session.take_events() {
            match ev {
                SessionEvent::Frame => got_frame = true,
                SessionEvent::Cursor(_) => got_cursor = true,
                _ => {}
            }
        }
        if got_frame && got_cursor {
            break;
        }
    }
    assert!(got_frame, "expected a Frame event");
    assert!(got_cursor, "expected a Cursor event");

    // The layout resized the framebuffer to 64x32.
    assert_eq!(
        (session.framebuffer.width(), session.framebuffer.height()),
        (64, 32)
    );
    assert_eq!(session.display_layout.as_ref().unwrap().version, 5);

    // 0x3ea 16-bit RGB 5-5-5: red then green in the top-left 2 pixels.
    assert_eq!(&session.framebuffer.pixels()[..4], &[0, 0, 255, 255]);
    assert_eq!(&session.framebuffer.pixels()[4..8], &[0, 255, 0, 255]);

    // Cursor: 2x1, alpha plane separated.
    let cursor = session.cursor.clone().expect("cursor");
    assert_eq!((cursor.width, cursor.height), (2, 1));
    assert_eq!(&cursor.bgra[..4], &[10, 20, 30, 128]);
    assert_eq!(&cursor.bgra[4..8], &[40, 50, 60, 255]);

    // Give the server thread a moment to observe the disconnect.
    let _ = session.disconnect().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = srv.handle.join();
}

#[tokio::test(flavor = "multi_thread")]
async fn gesture_events_send_as_apple_0x17_records() {
    let srv = spawn_hp_server_with(Mode::Gestures);
    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port: srv.port,
        credentials: Credentials {
            username: "derek".into(),
            password: "hunter2".into(),
        },
        auth_preference: AuthPreference::Account,
        transport: TransportKind::Tcp,
        high_performance: true,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");
    assert!(session.is_high_performance());
    // The mock ServerInit's command bitmap (bf f6 e7 2f ec …) lists 0x17.
    assert!(session.supports_gesture_events());

    // Wait for the first frame before sending input.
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
    assert!(got_frame, "expected the first frame");

    session
        .magnify_event(
            0.1,
            100,
            200,
            drp_protocol::apple::gesture_phase::BEGAN,
            drp_protocol::apple::GESTURE_MASK_DEFAULT,
        )
        .await
        .expect("magnify");
    session
        .rotate_event(
            45.0,
            100,
            200,
            drp_protocol::apple::gesture_phase::CHANGED,
            drp_protocol::apple::GESTURE_MASK_DEFAULT,
        )
        .await
        .expect("rotate");
    session.look_up_event(100, 200).await.expect("look up");

    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = session.disconnect().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    srv.handle.join().expect("server thread");
}

#[tokio::test(flavor = "multi_thread")]
async fn cursor_select_mid_session_rekey_and_click_events() {
    let srv = spawn_hp_server_with(Mode::SelectAndRekey);
    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port: srv.port,
        credentials: Credentials {
            username: "derek".into(),
            password: "hunter2".into(),
        },
        auth_preference: AuthPreference::Account,
        transport: TransportKind::Tcp,
        high_performance: true,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");
    assert!(session.is_high_performance());

    let mut cursor_events = 0usize;
    let mut saw_frame = false;
    for _ in 0..20 {
        match session.poll_once().await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => panic!("session error: {e}"),
        }
        for ev in session.take_events() {
            match ev {
                SessionEvent::Frame => saw_frame = true,
                SessionEvent::Cursor(_) => cursor_events += 1,
                _ => {}
            }
        }
        // Stop once the SELECT update and the mid-session rekey arrived.
        if saw_frame
            && cursor_events >= 2
            && session.content_key_for_test() == Some([0x77u8; BLOCK])
        {
            break;
        }
    }
    assert!(saw_frame, "expected the first frame");
    assert!(cursor_events >= 2, "expected STORE + SELECT cursor events");

    // The SELECT re-applied the cached hotspot (rect x=0,y=0 for the STORE).
    let cursor = session.cursor.clone().expect("cursor");
    assert_eq!((cursor.width, cursor.height), (2, 1));
    assert_eq!(&cursor.bgra[..4], &[10, 20, 30, 128]);

    // The mid-session rekey was applied: the record layer is still active and
    // the content key rotated to the rekey's key (0x77..).
    assert_eq!(session.content_key_for_test(), Some([0x77u8; BLOCK]));

    // Send a click with count 2: goes out as 0x10 encrypted under the new key.
    session
        .pointer_click_event(1, 10, 20, 2)
        .await
        .expect("click down");
    session
        .pointer_click_event(0, 10, 20, 2)
        .await
        .expect("click up");

    // Let the server read the two events and finish.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = session.disconnect().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    srv.handle.join().expect("server thread");
}

#[tokio::test(flavor = "multi_thread")]
async fn dynamic_resize_request_is_answered_with_layout() {
    let srv = spawn_hp_server_with(Mode::Resize);
    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port: srv.port,
        credentials: Credentials {
            username: "derek".into(),
            password: "hunter2".into(),
        },
        auth_preference: AuthPreference::Account,
        transport: TransportKind::Tcp,
        high_performance: true,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");
    assert!(session.is_high_performance());

    // Wait for the first frame (64x32).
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
    assert!(got_frame);
    assert_eq!(
        (session.framebuffer.width(), session.framebuffer.height()),
        (64, 32)
    );

    // Ask for 1280x720: sends the dynamic 0x1d descriptor.
    session
        .request_resize(1280, 720)
        .await
        .expect("request resize");

    // Wait for the 0x451 layout answer.
    let mut resized = None;
    for _ in 0..20 {
        match session.poll_once().await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => panic!("session error: {e}"),
        }
        for ev in session.take_events() {
            if let SessionEvent::Resize(w, h) = ev {
                resized = Some((w, h));
            }
        }
        if resized.is_some() {
            break;
        }
    }
    assert_eq!(resized, Some((2560, 1440)));
    assert_eq!(
        (session.framebuffer.width(), session.framebuffer.height()),
        (2560, 1440)
    );
    let layout = session.display_layout.as_ref().expect("layout");
    assert_eq!(layout.geometry(), (1280, 720));
    assert_eq!(layout.backing_geometry(), (2560, 1440));

    let _ = session.disconnect().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = srv.handle.join();
}

#[tokio::test(flavor = "multi_thread")]
async fn clipboard_change_triggers_fetch_and_decodes_clipboard_send() {
    let srv = spawn_hp_server_with(Mode::Clipboard);
    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port: srv.port,
        credentials: Credentials {
            username: "derek".into(),
            password: "hunter2".into(),
        },
        auth_preference: AuthPreference::Account,
        transport: TransportKind::Tcp,
        high_performance: true,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");

    let mut clipboard = None;
    for _ in 0..20 {
        match session.poll_once().await {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => panic!("session error: {e}"),
        }
        for ev in session.take_events() {
            if let SessionEvent::Clipboard(text) = ev {
                clipboard = Some(text);
            }
        }
        if clipboard.is_some() {
            break;
        }
    }
    assert_eq!(clipboard.as_deref(), Some("hello from the Mac"));

    let _ = session.disconnect().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = srv.handle.join();
}

#[tokio::test(flavor = "multi_thread")]
async fn fallback_to_framebuffer_reprefers_rfb_encodings() {
    let srv = spawn_hp_server_with(Mode::Fallback);
    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port: srv.port,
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
    // Wait for the first frame (mock sends it after the encrypted preface).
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
    assert!(got_frame);

    // Now ask to fall back to the TCP framebuffer.
    session
        .fallback_to_framebuffer()
        .await
        .expect("fallback_to_framebuffer");

    let _ = session.disconnect().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = srv.handle.join();
}

#[tokio::test(flavor = "multi_thread")]
async fn gesture_events_are_ignored_when_the_mac_does_not_list_0x17() {
    let srv = spawn_hp_server_with(Mode::NoGestures);
    let options = ConnectOptions {
        host: "127.0.0.1".into(),
        port: srv.port,
        credentials: Credentials {
            username: "derek".into(),
            password: "hunter2".into(),
        },
        auth_preference: AuthPreference::Account,
        transport: TransportKind::Tcp,
        high_performance: true,
        ..ConnectOptions::default()
    };
    let mut session = Session::connect(&options).await.expect("connect");
    assert!(session.is_high_performance());
    assert!(!session.supports_gesture_events());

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
            break;
        }
    }

    session
        .magnify_event(
            0.1,
            100,
            200,
            drp_protocol::apple::gesture_phase::BEGAN,
            drp_protocol::apple::GESTURE_MASK_DEFAULT,
        )
        .await
        .expect("magnify is a no-op");
    session
        .rotate_event(
            45.0,
            100,
            200,
            drp_protocol::apple::gesture_phase::CHANGED,
            drp_protocol::apple::GESTURE_MASK_DEFAULT,
        )
        .await
        .expect("rotate is a no-op");
    session
        .look_up_event(100, 200)
        .await
        .expect("look up is a no-op");

    tokio::time::sleep(Duration::from_millis(200)).await;
    let _ = session.disconnect().await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    srv.handle.join().expect("server thread");
}
