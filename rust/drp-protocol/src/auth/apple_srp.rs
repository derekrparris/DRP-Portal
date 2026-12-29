// SPDX-License-Identifier: Apache-2.0
//! Apple RSA1 / RSA-SRP authentication — RFB security type 33.
//!
//! Wire flow:
//! 1. Client → `RSA1 init` (15 bytes, written in one go, selector included):
//!    `0x21 || u32 10 || u16 0x0100 || "RSA1" || u16 0 || u16 0`
//! 2. Server → `u32 pkt_len || u16 dir || u32 key_len || DER SPKI[key_len]` (+ trailing 0)
//! 3. Client → c2s1 (654 bytes): `u32 650 || u16 1 || "RSA1" || u16 2 || u16 256 ||
//!    RSA-PKCS1v15( u32 len || u32 ulen || username || 0 0 0 )[256] || 384 zeros`
//! 4. Server → s2c1: `u32 len || u32 step || u16 section_len || u32 inner_len || inner`,
//!    where `inner = %c control || %m N || %m g || %o salt || %m B || %q iterations || %s options`
//! 5. Client → c2s2 (1080 bytes): `u32 1076 || u16 1 || "RSA1" || u16 2 || u16 len(sd)+4 ||
//!    u32 len(sd) || sd || zero padding`, where
//!    `sd = u16 512 || A || u8 64 || M1 || u16 cap_len || cap || u8 16 || client_random`
//! 6. Server → `u32 len || u32 step || u16 section_len || u32 inner_len || inner` where
//!    `inner = %o M2 || %o server_iv || %s options || u32 max_buffer_size`, then a separate
//!    `u32 SecurityResult`. A refusal is `u32 6 || 00 00 00 02 00 00` and SecurityResult = 1.
//!
//! The SRP math itself lives in [`super::srp`]; this module is the Apple
//! envelope framing plus the RSA key exchange.

use rsa::PublicKey;
use rsa::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};

use super::AuthError;
use super::srp::{self, HASH_LEN, SrpChallenge, SrpClient};
use crate::wire::{Reader, Writer};

/// RSA modulus size in bytes (2048-bit key).
pub const RSA_BLOCK_LEN: usize = 256;
/// The fixed c2s1 total length (bytes after the leading u32).
pub const C2S1_LEN: usize = 650;
/// The fixed c2s2 total length (bytes after the leading u32).
pub const C2S2_LEN: usize = 1076;
/// SRP modulus length in bytes (4096-bit group).
pub const SRP_MODULUS_LEN: usize = 512;

/// The 15-byte RSA1 init message: `0x21 || u32 10 || u16 0x0100 || "RSA1" ||
/// u16 0 || u16 0`.
///
/// This is the **complete** message including the `0x21` security-type selector
/// byte, and it must be written in one call. The server reads the selector and
/// the `u32` length that follows it from the same buffer; writing the selector
/// separately and then this message with a second `0x21` (or coalescing a
/// separate selector write with it) makes the server read `21 00 00 00` as the
/// message length and reject the session (`messageResult -2`).
pub fn rsa1_init() -> [u8; 15] {
    let mut out = [0u8; 15];
    out[0] = 0x21; // security type 33 selector
    out[1..5].copy_from_slice(&10u32.to_be_bytes());
    out[5..7].copy_from_slice(&0x0100u16.to_be_bytes());
    out[7..11].copy_from_slice(b"RSA1");
    out[11..13].copy_from_slice(&0u16.to_be_bytes());
    out[13..15].copy_from_slice(&0u16.to_be_bytes());
    out
}

/// Parse the server's RSA public key response:
/// `u16 dir || u32 key_len || DER SPKI[key_len]` (trailing byte tolerated).
pub fn parse_rsa_response(pkt: &[u8]) -> Result<PublicKey, AuthError> {
    if pkt.len() < 6 {
        return Err(AuthError::Malformed("RSA key response too short".into()));
    }
    let key_len = u32::from_be_bytes([pkt[2], pkt[3], pkt[4], pkt[5]]) as usize;
    if key_len == 0 || 6 + key_len > pkt.len() {
        return Err(AuthError::Malformed(format!(
            "RSA key length {key_len} does not fit in {} bytes",
            pkt.len()
        )));
    }
    PublicKey::from_public_key_der(&pkt[6..6 + key_len])
        .map_err(|e| AuthError::Malformed(format!("RSA public key DER: {e}")))
}

/// Build c2s1: the RSA-encrypted username envelope, padded to 650 bytes.
pub fn build_c2s1(key: &PublicKey, username: &str) -> Result<Vec<u8>, AuthError> {
    let user = username.as_bytes();
    // inner = u32 ulen || username || 0 0 0 ; payload = u32 len(inner) || inner
    let mut inner = Writer::new();
    inner.u32(user.len() as u32).bytes(user).zeros(3);
    let inner = inner.into_vec();
    let mut payload = Writer::new();
    payload.u32(inner.len() as u32).bytes(&inner);
    let payload = payload.into_vec();

    let encrypted = key
        .pkcs1v15_encrypt(&payload)
        .map_err(|e| AuthError::Crypto(format!("RSA encrypt: {e}")))?;
    if encrypted.len() != RSA_BLOCK_LEN {
        return Err(AuthError::Crypto(format!(
            "expected {RSA_BLOCK_LEN}-byte RSA block, got {}",
            encrypted.len()
        )));
    }

    let mut w = Writer::with_capacity(4 + C2S1_LEN);
    w.u32(C2S1_LEN as u32)
        .u16(0x0100) // wire bytes 01 00 (little-endian 1 in the reference)
        .bytes(b"RSA1")
        .u16(2) // authtype 2 = SRP
        .u16(RSA_BLOCK_LEN as u16)
        .bytes(&encrypted)
        .zeros(384);
    let out = w.into_vec();
    debug_assert_eq!(out.len(), 4 + C2S1_LEN);
    Ok(out)
}

/// Parse the server's SRP challenge body (the bytes after the u32 length).
///
/// Framing: `u32 step || u16 section_len || u32 inner_len || inner`, where
/// `inner_len == section_len - 4` and
/// `inner = %c control || %m N || %m g || %o salt || %m B || %q iterations || %s options`.
///
/// Observed live: `step = 2`, `section_len = 1159`, `inner_len = 1155`,
/// `control = 0`, `N` = 512 bytes, `g` = 5, `salt` = 32 bytes, `B` = 512 bytes,
/// `iterations` = 19417 (account-specific).
pub fn parse_srp_challenge(body: &[u8]) -> Result<SrpChallenge, AuthError> {
    let m = |e: crate::wire::WireError| AuthError::Malformed(e.to_string());
    let mut outer = Reader::new(body);
    let _step = outer.u32().map_err(m)?;
    let section_len = outer.u16().map_err(m)? as usize;
    let section = outer.bytes(section_len).map_err(m)?;

    let mut sr = Reader::new(section);
    let inner_len = sr.u32().map_err(m)? as usize;
    if inner_len != section.len() - 4 {
        return Err(AuthError::Malformed(format!(
            "SRP challenge inner length {inner_len} does not match section {}",
            section.len() - 4
        )));
    }
    let mut r = Reader::new(&section[4..]);

    let control = r.u8().map_err(m)?;
    let n = r.u16_bytes().map_err(m)?.to_vec();
    let g = r.u16_bytes().map_err(m)?.to_vec();
    let salt_len = r.u8().map_err(m)? as usize;
    let salt = r.bytes(salt_len).map_err(m)?.to_vec();
    let b = r.u16_bytes().map_err(m)?.to_vec();
    let iterations = r.u64().map_err(m)?;
    let options = r.u16_string().map_err(m)?;

    if n.len() != SRP_MODULUS_LEN {
        return Err(AuthError::Malformed("SRP modulus is not 4096-bit".into()));
    }
    if iterations == 0 || iterations > 1_000_000 {
        return Err(AuthError::Malformed(format!(
            "SRP iteration count {iterations} outside 1..=1_000_000"
        )));
    }
    Ok(SrpChallenge {
        control,
        n,
        g,
        salt,
        b,
        iterations,
        options,
    })
}

/// Build c2s2: the SRP proof envelope, padded to 1076 bytes.
pub fn build_c2s2(proof: &super::srp::SrpClientProof, cap: &str) -> Vec<u8> {
    let mut sd = Writer::new();
    sd.u16(SRP_MODULUS_LEN as u16)
        .bytes(&proof.a)
        .u8(HASH_LEN as u8)
        .bytes(&proof.m1)
        .u16(cap.len() as u16)
        .bytes(cap.as_bytes())
        .u8(16)
        .bytes(&proof.client_random);
    let sd = sd.into_vec();

    let mut w = Writer::with_capacity(4 + C2S2_LEN);
    w.u32(C2S2_LEN as u32)
        .u16(0x0100)
        .bytes(b"RSA1")
        .u16(2)
        .u16((sd.len() + 4) as u16)
        .u32(sd.len() as u32)
        .bytes(&sd);
    let mut out = w.into_vec();
    out.resize(4 + C2S2_LEN, 0);
    out
}

/// The server's final proof (the type-33 confirmation message).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrpConfirmation {
    /// The server's M2 proof (64 bytes, SHA-512).
    pub m2: [u8; HASH_LEN],
    /// Server random / IV (16 bytes in observed sessions).
    pub server_iv: Vec<u8>,
    /// Options string echoed by the server (empty in observed sessions).
    pub options: String,
    /// Maximum record buffer size the server accepts.
    pub max_buffer_size: u32,
}

/// Parse the server's confirmation body (the bytes after the outer `u32 len`).
///
/// Framing: `u32 step || u16 section_len || u32 inner_len || inner`, where
/// `inner_len == section_len - 4` and
/// `inner = %o M2 || %o server_iv || %s options || u32 max_buffer_size`.
///
/// Returns `Ok(None)` for a refused login: the server sends `u32 step = 2`
/// with an empty section (`00 00 00 02 00 00`) and then `SecurityResult = 1`.
pub fn parse_srp_confirmation(body: &[u8]) -> Result<Option<SrpConfirmation>, AuthError> {
    let m = |e: crate::wire::WireError| AuthError::Malformed(e.to_string());
    let mut outer = Reader::new(body);
    let _step = outer.u32().map_err(m)?;
    let section_len = outer.u16().map_err(m)? as usize;
    if section_len == 0 {
        return Ok(None);
    }
    let section = outer.bytes(section_len).map_err(m)?;
    let mut sr = Reader::new(section);
    let inner_len = sr.u32().map_err(m)? as usize;
    if inner_len != section.len() - 4 {
        return Err(AuthError::Malformed(format!(
            "SRP confirmation inner length {inner_len} does not match section {}",
            section.len() - 4
        )));
    }
    let mut r = Reader::new(&section[4..]);

    let m2_len = r.u8().map_err(m)? as usize;
    let m2_slice = r.bytes(m2_len).map_err(m)?;
    if m2_len != HASH_LEN {
        return Err(AuthError::Malformed(format!("M2 must be {HASH_LEN} bytes")));
    }
    let mut m2 = [0u8; HASH_LEN];
    m2.copy_from_slice(m2_slice);

    let iv_len = r.u8().map_err(m)? as usize;
    let server_iv = r.bytes(iv_len).map_err(m)?.to_vec();
    let options = r.u16_string().map_err(m)?;
    let max_buffer_size = r.u32().map_err(m)?;

    Ok(Some(SrpConfirmation {
        m2,
        server_iv,
        options,
        max_buffer_size,
    }))
}

/// Derive the 16-byte AES wrap key from the SRP session key K.
pub fn wrap_key(k: &[u8; HASH_LEN]) -> [u8; 16] {
    let d = Sha256::digest(k);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// Convenience: run the client-side SRP math for a parsed challenge.
pub fn solve(challenge: &SrpChallenge, password: &str) -> Result<SrpClient, AuthError> {
    SrpClient::start(challenge, "", password)
}

/// Verify the server's M2 against the client's expected proof.
pub fn verify_m2(client: &SrpClient, m2: &[u8; HASH_LEN]) -> bool {
    let expected = client.expected_server_proof();
    expected == *m2
}

/// Re-export for callers that only need the SRP hash length.
pub use srp::HASH_LEN as SRP_HASH_LEN;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa1_init_is_15_bytes_including_selector() {
        // Complete message: selector byte, u32 length, 10-byte RSA1 init.
        let init = rsa1_init();
        assert_eq!(init.len(), 15);
        assert_eq!(init[0], 0x21);
        assert_eq!(&init[1..5], &10u32.to_be_bytes());
        assert_eq!(&init[5..7], &0x0100u16.to_be_bytes());
        assert_eq!(&init[7..11], b"RSA1");
        assert_eq!(&init[11..15], &[0, 0, 0, 0]);
    }

    #[test]
    fn c2s1_length_math() {
        // payload = u32 len + u32 ulen + "derek" + 3 zeros = 16 bytes
        assert_eq!(4 + 4 + 5 + 3, 16);
        // 4 + 2 + 4 + 2 + 2 + 256 + 384 = 654
        assert_eq!(4 + 2 + 4 + 2 + 2 + RSA_BLOCK_LEN + 384, 4 + C2S1_LEN);
    }

    #[test]
    fn c2s2_is_1080_bytes() {
        let proof = super::super::srp::SrpClientProof {
            a: vec![1u8; 512],
            m1: [2u8; HASH_LEN],
            options: "x".into(),
            client_random: [3u8; 16],
        };
        let out = build_c2s2(&proof, "mda=SHA-512");
        assert_eq!(out.len(), 4 + C2S2_LEN);
        assert_eq!(&out[4..6], &[0x01, 0x00]);
        assert_eq!(&out[6..10], b"RSA1");
    }

    /// Wrap `inner` as the server's section-framed SRP body.
    fn frame(step: u32, inner: &[u8]) -> Vec<u8> {
        let mut out = Writer::new();
        out.u32(step)
            .u16((inner.len() + 4) as u16)
            .u32(inner.len() as u32)
            .bytes(inner);
        out.into_vec()
    }

    #[test]
    fn parses_srp_challenge_layout() {
        // inner: %c control || %m N || %m g || %o salt || %m B || %q iterations || %s options
        let mut inner = Writer::new();
        inner
            .u8(0)
            .u16_bytes(&[0xAB; SRP_MODULUS_LEN])
            .u16_bytes(&[5])
            .u8_bytes(&[1, 2, 3, 4])
            .u16_bytes(&[0xCD; SRP_MODULUS_LEN])
            .u64(1000)
            .u16_string("mda=SHA-512");
        let body = frame(2, &inner.into_vec());

        let ch = parse_srp_challenge(&body).unwrap();
        assert_eq!(ch.control, 0);
        assert_eq!(ch.n.len(), SRP_MODULUS_LEN);
        assert_eq!(ch.g, vec![5]);
        assert_eq!(ch.salt, vec![1, 2, 3, 4]);
        assert_eq!(ch.b.len(), SRP_MODULUS_LEN);
        assert_eq!(ch.iterations, 1000);
        assert_eq!(ch.options, "mda=SHA-512");
    }

    #[test]
    fn rejects_challenge_with_inconsistent_inner_length() {
        let mut body = frame(2, &[0u8; 10]);
        // Corrupt the inner length (bytes 6..10).
        body[6..10].copy_from_slice(&99u32.to_be_bytes());
        assert!(parse_srp_challenge(&body).is_err());
    }

    #[test]
    fn rejects_short_challenge() {
        assert!(parse_srp_challenge(&[0u8; 20]).is_err());
    }

    #[test]
    fn parses_srp_confirmation() {
        let mut inner = Writer::new();
        inner
            .u8_bytes(&[7u8; HASH_LEN])
            .u8_bytes(&[9u8; 16])
            .u16_string("")
            .u32(0);
        let body = frame(2, &inner.into_vec());
        let conf = parse_srp_confirmation(&body)
            .unwrap()
            .expect("confirmation");
        assert_eq!(conf.m2, [7u8; HASH_LEN]);
        assert_eq!(conf.server_iv, vec![9u8; 16]);
        assert_eq!(conf.options, "");
        assert_eq!(conf.max_buffer_size, 0);
    }

    #[test]
    fn refusal_confirmation_is_none() {
        // Observed refusal: step = 2 with an empty section.
        assert!(
            parse_srp_confirmation(&[0, 0, 0, 2, 0, 0])
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn malformed_confirmation_is_an_error() {
        assert!(parse_srp_confirmation(&[0, 0, 0, 2, 0, 1]).is_err());
        // Section length inconsistent with inner length.
        let mut inner = Writer::new();
        inner
            .u8_bytes(&[7u8; HASH_LEN])
            .u8_bytes(&[9u8; 16])
            .u16_string("")
            .u32(0);
        let mut body = frame(2, &inner.into_vec());
        body[6..10].copy_from_slice(&1u32.to_be_bytes());
        assert!(parse_srp_confirmation(&body).is_err());
    }
}
