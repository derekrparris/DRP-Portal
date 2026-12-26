// SPDX-License-Identifier: Apache-2.0
//! Apple RSA1 / RSA-SRP authentication — RFB security type 33.
//!
//! Wire flow (all after the client selects security type `0x21`):
//! 1. Client → `RSA1 init` (15 bytes): `u32 10 || u16 0x0100 || "RSA1" || u16 0 || u16 0`
//! 2. Server → `u32 pkt_len || u16 dir || u32 key_len || DER SPKI[key_len]` (+ trailing 0)
//! 3. Client → c2s1 (654 bytes): `u32 650 || u16 1 || "RSA1" || u16 2 || u16 256 ||
//!    RSA-PKCS1v15( u32 len || u32 ulen || username || 0 0 0 )[256] || 384 zeros`
//! 4. Server → s2c1: `u32 len || 12-byte TLV header || 0x00 || N[512] || u16 g_len || g ||
//!    u8 salt_len || salt || u16 B_len || B || u64 iterations || u16 cap_len || cap`
//! 5. Client → c2s2 (1080 bytes): `u32 1076 || u16 1 || "RSA1" || u16 2 || u16 len(sd)+4 ||
//!    u32 len(sd) || sd || zero padding`, where
//!    `sd = u16 512 || A || u8 64 || M1 || u16 cap_len || cap || u8 16 || client_random`
//! 6. Server → `u32 m2_len || M2 || u32 SecurityResult`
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

/// The 15-byte RSA1 init message (includes the 0x21 security-type selector).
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
/// Layout: 12-byte TLV header, `0x00` DER marker, N[512], `u16 g_len || g`,
/// `u8 salt_len || salt`, `u16 B_len || B`, `u64 iterations`, `u16 cap_len || cap`.
pub fn parse_srp_challenge(body: &[u8]) -> Result<SrpChallenge, AuthError> {
    if body.len() < 13 + SRP_MODULUS_LEN {
        return Err(AuthError::Malformed(format!(
            "SRP challenge too short ({} bytes)",
            body.len()
        )));
    }
    let mut p = 12;
    if body[p] != 0 {
        return Err(AuthError::Malformed(format!(
            "missing DER zero marker at offset 12, got {:#x}",
            body[p]
        )));
    }
    p += 1;
    let n = body[p..p + SRP_MODULUS_LEN].to_vec();
    p += SRP_MODULUS_LEN;

    let mut r = Reader::new(&body[p..]);
    let m = |e: crate::wire::WireError| AuthError::Malformed(e.to_string());
    let g_len = r.u16().map_err(m)? as usize;
    let g = r.bytes(g_len).map_err(m)?.to_vec();
    let salt_len = r.u8().map_err(m)? as usize;
    let salt = r.bytes(salt_len).map_err(m)?.to_vec();
    let b_len = r.u16().map_err(m)? as usize;
    let b = r.bytes(b_len).map_err(m)?.to_vec();
    let iterations = r.u64().map_err(m)?;
    let cap_len = r.u16().map_err(m)? as usize;
    let cap = r.bytes(cap_len).map_err(m)?;
    let options = String::from_utf8_lossy(cap).to_string();

    if n.len() != SRP_MODULUS_LEN {
        return Err(AuthError::Malformed("SRP modulus is not 4096-bit".into()));
    }
    if iterations == 0 || iterations > 1_000_000 {
        return Err(AuthError::Malformed(format!(
            "SRP iteration count {iterations} outside 1..=1_000_000"
        )));
    }
    Ok(SrpChallenge {
        control: 0,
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

/// Parse the server's proof blob: the bytes after the `u32 len` prefix.
///
/// On success the blob is the 64-byte `M2` proof. On failure macOS sends a
/// short status blob (e.g. 6 bytes `00 00 00 02 00 00`) and the following
/// `u32 SecurityResult` is non-zero. The caller reads the result separately.
pub fn parse_srp_proof_blob(body: &[u8]) -> Result<Option<[u8; HASH_LEN]>, AuthError> {
    if body.len() == HASH_LEN {
        let mut m2 = [0u8; HASH_LEN];
        m2.copy_from_slice(body);
        Ok(Some(m2))
    } else {
        Ok(None)
    }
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
    fn rsa1_init_is_15_bytes() {
        let init = rsa1_init();
        assert_eq!(init.len(), 15);
        assert_eq!(init[0], 0x21);
        assert_eq!(&init[1..5], &10u32.to_be_bytes());
        assert_eq!(&init[7..11], b"RSA1");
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

    #[test]
    fn parses_srp_challenge_layout() {
        // Build a synthetic challenge body: 12-byte TLV + 0x00 + N + fields.
        let mut body = vec![0u8; 12];
        body.push(0x00);
        body.extend_from_slice(&[0xAB; SRP_MODULUS_LEN]);
        body.extend_from_slice(&1u16.to_be_bytes());
        body.push(5);
        body.push(4);
        body.extend_from_slice(&[1, 2, 3, 4]);
        body.extend_from_slice(&(SRP_MODULUS_LEN as u16).to_be_bytes());
        body.extend_from_slice(&[0xCD; SRP_MODULUS_LEN]);
        body.extend_from_slice(&1000u64.to_be_bytes());
        let cap = b"mda=SHA-512";
        body.extend_from_slice(&(cap.len() as u16).to_be_bytes());
        body.extend_from_slice(cap);

        let ch = parse_srp_challenge(&body).unwrap();
        assert_eq!(ch.n.len(), SRP_MODULUS_LEN);
        assert_eq!(ch.g, vec![5]);
        assert_eq!(ch.salt, vec![1, 2, 3, 4]);
        assert_eq!(ch.iterations, 1000);
        assert_eq!(ch.options, "mda=SHA-512");
    }

    #[test]
    fn rejects_short_challenge() {
        assert!(parse_srp_challenge(&[0u8; 20]).is_err());
    }

    #[test]
    fn parses_srp_proof_blob() {
        let m2 = parse_srp_proof_blob(&[7u8; HASH_LEN]).unwrap().unwrap();
        assert_eq!(m2, [7u8; HASH_LEN]);
        // Failure blobs are not M2.
        assert!(parse_srp_proof_blob(&[0, 0, 0, 2, 0, 0]).unwrap().is_none());
    }
}
