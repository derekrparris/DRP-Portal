// SPDX-License-Identifier: Apache-2.0
//! Apple Remote Desktop authentication — RFB security type 30.
//!
//! Flow (server → client, then client → server):
//! 1. Server: `u16 generator || u16 key_len || modulus[key_len] || server_pub[key_len]`
//! 2. Client: 128-byte AES-128-ECB ciphertext of
//!    `username\0` (64-byte field) `|| password\0` (64-byte field), random-padded,
//!    followed by `client_pub[key_len]`.
//! 3. Server: `u32 SecurityResult`.
//!
//! Key derivation: `key = MD5(shared)` where `shared = server_pub^a mod p`,
//! encoded big-endian in exactly `key_len` bytes (leading zeros kept).
//!
//! NOTE on the cipher mode: the iShareScreen reverse-engineering notes describe
//! the server side as AES-128-CBC with a zero IV. neatvnc, Motty and ARD-MCP all
//! implement AES-128-ECB, which is what interoperable clients use. ECB and
//! CBC-zero-IV agree on the first block only, so a real mismatch would corrupt
//! the password field. We implement ECB; `CredentialCipher` exists so a live
//! Mac can settle the question with a one-line switch.

use aes::Aes128;
use cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
use md5::{Digest, Md5};
use num_bigint::BigUint;
use num_traits::Zero;
use rand::RngCore;
use rand::rngs::OsRng;

use super::AuthError;
use crate::wire::{Reader, Writer};

/// Fixed plaintext size: two 64-byte NUL-terminated fields.
pub const CREDENTIALS_LEN: usize = 128;
/// Each field is 64 bytes including the NUL terminator.
pub const FIELD_LEN: usize = 64;
/// Bounds on the modulus the server may choose (512-bit to 4096-bit).
pub const MIN_KEY_BYTES: usize = 64;
pub const MAX_KEY_BYTES: usize = 512;
/// Client ephemeral exponent size in bits.
const PRIVATE_BITS: usize = 256;

/// Which block mode encrypts the credential blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CredentialCipher {
    /// AES-128-ECB (what interoperable implementations use).
    #[default]
    Ecb,
    /// AES-128-CBC with an all-zero IV (per the iShareScreen notes).
    CbcZeroIv,
}

/// Server's Diffie-Hellman challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhChallenge {
    pub generator: u16,
    pub key_len: usize,
    pub modulus: Vec<u8>,
    pub server_public: Vec<u8>,
}

impl DhChallenge {
    /// Parse `u16 generator || u16 key_len || modulus || server_public`.
    pub fn parse(r: &mut Reader<'_>) -> Result<Self, AuthError> {
        let generator = r.u16().map_err(|e| AuthError::Malformed(e.to_string()))?;
        let key_len = r.u16().map_err(|e| AuthError::Malformed(e.to_string()))? as usize;
        if !(MIN_KEY_BYTES..=MAX_KEY_BYTES).contains(&key_len) {
            return Err(AuthError::Malformed(format!(
                "DH key length {key_len} outside {MIN_KEY_BYTES}..={MAX_KEY_BYTES}"
            )));
        }
        let modulus = r
            .bytes(key_len)
            .map_err(|e| AuthError::Malformed(e.to_string()))?
            .to_vec();
        let server_public = r
            .bytes(key_len)
            .map_err(|e| AuthError::Malformed(e.to_string()))?
            .to_vec();

        // Validate the group before doing any expensive exponentiation.
        let p = BigUint::from_bytes_be(&modulus);
        let b = BigUint::from_bytes_be(&server_public);
        if generator < 2 || !p.bit(0) || p <= BigUint::from(3u32) {
            return Err(AuthError::Malformed(
                "invalid DH modulus or generator".into(),
            ));
        }
        if b <= BigUint::from(1u32) || b >= p {
            return Err(AuthError::Malformed("invalid DH public value".into()));
        }
        Ok(Self {
            generator,
            key_len,
            modulus,
            server_public,
        })
    }
}

/// The client's answer to a DH challenge.
#[derive(Debug, Clone)]
pub struct DhResponse {
    /// 128-byte encrypted credential blob.
    pub encrypted_credentials: [u8; CREDENTIALS_LEN],
    /// Client public value, `key_len` bytes big-endian.
    pub client_public: Vec<u8>,
    /// `MD5(shared)` — the 16-byte AES key (also the initial wrap key).
    pub key: [u8; 16],
}

impl DhResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::with_capacity(CREDENTIALS_LEN + self.client_public.len());
        w.bytes(&self.encrypted_credentials)
            .bytes(&self.client_public);
        w.into_vec()
    }
}

/// Build the credential plaintext: random padding, then the two NUL-terminated
/// fields. Both fields must be UTF-8 and shorter than 64 bytes.
pub fn credential_plaintext(
    username: &str,
    password: &str,
) -> Result<[u8; CREDENTIALS_LEN], AuthError> {
    if username.len() >= FIELD_LEN || password.len() >= FIELD_LEN {
        return Err(AuthError::Failed(format!(
            "username and password must each be shorter than {FIELD_LEN} bytes"
        )));
    }
    if username.contains('\0') || password.contains('\0') {
        return Err(AuthError::Failed("credentials must not contain NUL".into()));
    }
    let mut plain = [0u8; CREDENTIALS_LEN];
    OsRng.fill_bytes(&mut plain);
    plain[..username.len()].copy_from_slice(username.as_bytes());
    plain[username.len()] = 0;
    plain[FIELD_LEN..FIELD_LEN + password.len()].copy_from_slice(password.as_bytes());
    plain[FIELD_LEN + password.len()] = 0;
    Ok(plain)
}

/// Encrypt the credential plaintext under `key` with the chosen block mode.
pub fn encrypt_credentials(
    key: &[u8; 16],
    plain: &[u8; CREDENTIALS_LEN],
    cipher: CredentialCipher,
) -> [u8; CREDENTIALS_LEN] {
    let aes = Aes128::new(GenericArray::from_slice(key));
    let mut out = *plain;
    match cipher {
        CredentialCipher::Ecb => {
            for chunk in out.chunks_exact_mut(16) {
                aes.encrypt_block(GenericArray::from_mut_slice(chunk));
            }
        }
        CredentialCipher::CbcZeroIv => {
            let mut prev = [0u8; 16];
            for chunk in out.chunks_exact_mut(16) {
                for (b, p) in chunk.iter_mut().zip(prev.iter()) {
                    *b ^= p;
                }
                aes.encrypt_block(GenericArray::from_mut_slice(chunk));
                prev.copy_from_slice(chunk);
            }
        }
    }
    out
}

/// Decrypt the credential blob (used by tests and the neatvnc test peer).
pub fn decrypt_credentials(
    key: &[u8; 16],
    ciphertext: &[u8; CREDENTIALS_LEN],
    cipher: CredentialCipher,
) -> [u8; CREDENTIALS_LEN] {
    let aes = Aes128::new(GenericArray::from_slice(key));
    let mut out = *ciphertext;
    match cipher {
        CredentialCipher::Ecb => {
            for chunk in out.chunks_exact_mut(16) {
                aes.decrypt_block(GenericArray::from_mut_slice(chunk));
            }
        }
        CredentialCipher::CbcZeroIv => {
            let mut prev = [0u8; 16];
            for chunk in out.chunks_exact_mut(16) {
                let mut ct = [0u8; 16];
                ct.copy_from_slice(chunk);
                aes.decrypt_block(GenericArray::from_mut_slice(chunk));
                for (b, p) in chunk.iter_mut().zip(prev.iter()) {
                    *b ^= p;
                }
                prev.copy_from_slice(&ct);
            }
        }
    }
    out
}

/// Answer a server challenge with the given credentials.
pub fn respond(
    challenge: &DhChallenge,
    username: &str,
    password: &str,
    cipher: CredentialCipher,
) -> Result<DhResponse, AuthError> {
    let p = BigUint::from_bytes_be(&challenge.modulus);
    let g = BigUint::from(challenge.generator);
    let b = BigUint::from_bytes_be(&challenge.server_public);

    // Ephemeral private exponent a in [2^255, 2^256).
    let mut a_bytes = [0u8; PRIVATE_BITS / 8];
    OsRng.fill_bytes(&mut a_bytes);
    a_bytes[0] |= 0x80;
    let a = BigUint::from_bytes_be(&a_bytes);

    let client_public = g.modpow(&a, &p);
    let shared = b.modpow(&a, &p);

    // Fixed-width big-endian encoding of the shared secret.
    let mut shared_wire = vec![0u8; challenge.key_len];
    let shared_bytes = shared.to_bytes_be();
    if shared_bytes.len() > challenge.key_len {
        return Err(AuthError::Crypto("shared secret wider than modulus".into()));
    }
    shared_wire[challenge.key_len - shared_bytes.len()..].copy_from_slice(&shared_bytes);

    let digest = Md5::digest(&shared_wire);
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest);

    let plain = credential_plaintext(username, password)?;
    let encrypted_credentials = encrypt_credentials(&key, &plain, cipher);

    let mut client_public_wire = vec![0u8; challenge.key_len];
    let cp_bytes = client_public.to_bytes_be();
    if cp_bytes.len() > challenge.key_len {
        return Err(AuthError::Crypto(
            "client public value wider than modulus".into(),
        ));
    }
    client_public_wire[challenge.key_len - cp_bytes.len()..].copy_from_slice(&cp_bytes);

    Ok(DhResponse {
        encrypted_credentials,
        client_public: client_public_wire,
        key,
    })
}

/// Encode a challenge (for the test peer).
pub fn encode_challenge(challenge: &DhChallenge) -> Vec<u8> {
    let mut w = Writer::new();
    w.u16(challenge.generator)
        .u16(challenge.key_len as u16)
        .bytes(&challenge.modulus)
        .bytes(&challenge.server_public);
    w.into_vec()
}

/// True when a shared secret is zero (degenerate exchange).
pub fn is_degenerate(shared: &BigUint) -> bool {
    shared.is_zero()
}

#[cfg(test)]
mod tests {
    use super::*;
    use num_traits::One;

    /// A 512-bit prime group for fast arithmetic tests (not for production).
    fn test_group() -> (BigUint, u16, BigUint, BigUint) {
        let p = BigUint::parse_bytes(
            b"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1\
              29024E088A67CC74020BBEA63B139B22514A08798E3404DD\
              EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
              E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
            16,
        )
        .unwrap();
        let g = 2u16;
        let b_priv = BigUint::parse_bytes(b"1234567890abcdef1234567890abcdef", 16).unwrap();
        let b_pub = BigUint::from(g).modpow(&b_priv, &p);
        (p, g, b_priv, b_pub)
    }

    fn challenge_from(p: &BigUint, g: u16, b_pub: &BigUint) -> DhChallenge {
        let key_len = p.to_bytes_be().len().max(64);
        let mut modulus = vec![0u8; key_len];
        let pb = p.to_bytes_be();
        modulus[key_len - pb.len()..].copy_from_slice(&pb);
        let mut server_public = vec![0u8; key_len];
        let sb = b_pub.to_bytes_be();
        server_public[key_len - sb.len()..].copy_from_slice(&sb);
        DhChallenge {
            generator: g,
            key_len,
            modulus,
            server_public,
        }
    }

    #[test]
    fn challenge_roundtrip() {
        let (p, g, _, b_pub) = test_group();
        let ch = challenge_from(&p, g, &b_pub);
        let encoded = encode_challenge(&ch);
        let mut r = Reader::new(&encoded);
        assert_eq!(DhChallenge::parse(&mut r).unwrap(), ch);
    }

    #[test]
    fn rejects_out_of_range_key_length() {
        let mut w = Writer::new();
        w.u16(2).u16(16).zeros(32);
        let v = w.into_vec();
        let mut r = Reader::new(&v);
        assert!(matches!(
            DhChallenge::parse(&mut r),
            Err(AuthError::Malformed(_))
        ));
    }

    #[test]
    fn rejects_degenerate_public_value() {
        let (p, g, _, _) = test_group();
        let mut ch = challenge_from(&p, g, &BigUint::one());
        ch.server_public = vec![0u8; ch.key_len];
        let encoded = encode_challenge(&ch);
        let mut r = Reader::new(&encoded);
        assert!(matches!(
            DhChallenge::parse(&mut r),
            Err(AuthError::Malformed(_))
        ));
    }

    #[test]
    fn full_exchange_matches_server_side() {
        let (p, g, b_priv, b_pub) = test_group();
        let ch = challenge_from(&p, g, &b_pub);
        let resp = respond(&ch, "derek", "hunter2", CredentialCipher::Ecb).unwrap();

        // Server side: shared = client_pub^b mod p
        let client_pub = BigUint::from_bytes_be(&resp.client_public);
        let shared = client_pub.modpow(&b_priv, &p);
        let mut shared_wire = vec![0u8; ch.key_len];
        let sb = shared.to_bytes_be();
        shared_wire[ch.key_len - sb.len()..].copy_from_slice(&sb);
        let key: [u8; 16] = Md5::digest(&shared_wire).into();
        assert_eq!(key, resp.key, "both sides derive the same AES key");

        let plain = decrypt_credentials(&key, &resp.encrypted_credentials, CredentialCipher::Ecb);
        let user_end = plain[..FIELD_LEN].iter().position(|&b| b == 0).unwrap();
        let pass_end = plain[FIELD_LEN..].iter().position(|&b| b == 0).unwrap();
        assert_eq!(&plain[..user_end], b"derek");
        assert_eq!(&plain[FIELD_LEN..FIELD_LEN + pass_end], b"hunter2");
    }

    #[test]
    fn cbc_zero_iv_agrees_with_ecb_on_first_block_only() {
        let key = [7u8; 16];
        let plain = [9u8; CREDENTIALS_LEN];
        let ecb = encrypt_credentials(&key, &plain, CredentialCipher::Ecb);
        let cbc = encrypt_credentials(&key, &plain, CredentialCipher::CbcZeroIv);
        assert_eq!(ecb[..16], cbc[..16]);
        assert_ne!(ecb[16..32], cbc[16..32]);
    }

    #[test]
    fn rejects_overlong_credentials() {
        let (p, g, _, b_pub) = test_group();
        let ch = challenge_from(&p, g, &b_pub);
        let long = "x".repeat(64);
        assert!(matches!(
            respond(&ch, &long, "pw", CredentialCipher::Ecb),
            Err(AuthError::Failed(_))
        ));
    }
}
