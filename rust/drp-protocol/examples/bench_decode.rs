// SPDX-License-Identifier: Apache-2.0
//! Micro-benchmarks for the High Performance framebuffer hot path at
//! 3840x2160: Apple 16-bit still-image codec decode (inflate + 5-5-5 → BGRA)
//! and record-layer AES-128-CBC encrypt/decrypt of a full frame.
//!
//! Run with `cargo run --release -p drp-protocol --example bench_decode`.
use std::io::Write;
use std::time::Instant;

use drp_protocol::apple_encodings;
use drp_protocol::encodings::ZlibStream;
use drp_protocol::framebuffer::{Framebuffer, Rect};
use drp_protocol::record_layer::{BLOCK, RecordLayer, Rekey, ecb_encrypt_block};
use flate2::Compression;
use flate2::write::ZlibEncoder;

const W: usize = 3840;
const H: usize = 2160;
const ITERS: usize = 10;

fn main() {
    // Build a 3840x2160 5-5-5 RGB frame.
    let mut raw = Vec::with_capacity(W * H * 2);
    for y in 0..H {
        for x in 0..W {
            let v = (((x ^ y) & 0x1f) as u16) << 10
                | (((x + y) & 0x1f) as u16) << 5
                | ((x & 0x1f) as u16);
            raw.extend_from_slice(&v.to_be_bytes());
        }
    }
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(&raw).unwrap();
    let compressed = enc.finish().unwrap();
    println!(
        "frame: {W}x{H} raw={} compressed={}",
        raw.len(),
        compressed.len()
    );

    let mut fb = Framebuffer::new(W, H);
    let t = Instant::now();
    for _ in 0..ITERS {
        let mut z = ZlibStream::new();
        apple_encodings::decode_apple_16bit(&mut fb, Rect::new(0, 0, W, H), &mut z, &compressed)
            .unwrap();
    }
    println!(
        "decode_apple_16bit: {:?} per frame",
        t.elapsed() / ITERS as u32
    );

    // Record layer: encrypt/decrypt a full 4K 5-5-5 frame (16.6 MB).
    let wrap = [0x11u8; BLOCK];
    let key = [0x22u8; BLOCK];
    let iv = [0x33u8; BLOCK];
    let rekey = Rekey {
        generation: 1,
        encrypted_key: ecb_encrypt_block(&wrap, &key),
        encrypted_iv: ecb_encrypt_block(&wrap, &iv),
    }
    .encode();
    let mut sender = RecordLayer::new(wrap);
    sender.apply_rekey(&rekey).unwrap();
    let mut receiver = RecordLayer::new(wrap);
    receiver.apply_rekey(&rekey).unwrap();
    let msg = vec![0x5au8; raw.len()];

    let t = Instant::now();
    let records = sender.encrypt_message(&msg);
    println!("record encrypt_message: {:?}", t.elapsed());

    let t = Instant::now();
    let mut pos = 0usize;
    let mut total = 0usize;
    while pos < records.len() {
        let len = u16::from_be_bytes([records[pos], records[pos + 1]]) as usize;
        let ct = &records[pos + 2..pos + 2 + len];
        total += receiver.decrypt(ct).unwrap().len();
        pos += 2 + len;
    }
    println!("record decrypt_message: {:?} ({total} bytes)", t.elapsed());
}
