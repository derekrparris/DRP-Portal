// SPDX-License-Identifier: Apache-2.0
//! Apple Screen Sharing record layer: AES-128-CBC framing activated by the
//! `0x44f` (EncodeEncryptionInfo) rekey message.
//!
//! Wire form (outer): `u16 ciphertext_len || ciphertext[ciphertext_len]`.
//! `ciphertext_len` is a non-zero multiple of 16.
//!
//! Plaintext: `u16 body_len || body[body_len] || filler || integrity[20]`,
//! where `filler` pads to a 16-byte multiple:
//! `filler_len = (-(2 + body_len + 20)) mod 16`.
//!
//! Integrity trailer: `SHA-1(u32_be(seq) || plaintext[..len - 20])` — plain
//! SHA-1 over the big-endian sequence number followed by the plaintext up to
//! but excluding the trailer.
//!
//! CBC state is one continuous stream per direction for the whole post-rekey
//! session: the last ciphertext block of record N is the IV for record N+1.
//! Sequence numbers start at 0 and increment per record; neither the CBC
//! chain nor the counters reset at activation or at a later rekey.
//!
//! Rekey payload (encoding `0x44f`, carried as a 0x0 FramebufferUpdate with a
//! 0×0 rect): `u32 generation || byte[16] enc_key || byte[16] enc_iv`.
//! `enc_key` and `enc_iv` are AES-128-ECB decrypted independently under the
//! current wrap key; the recovered key becomes both the new CBC content key
//! and the wrap key for the next rekey, and the recovered IV becomes the new
//! CBC IV in both directions.

use aes::Aes128;
use cbc::{Decryptor, Encryptor};
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyInit, KeyIvInit};
use sha1::{Digest, Sha1};

use crate::wire::{Reader, WireError};

/// AES block size / key / IV length.
pub const BLOCK: usize = 16;
/// Length of the SHA-1 integrity trailer.
pub const INTEGRITY_LEN: usize = 20;
/// Size of the rekey payload: `u32 generation || 16 key || 16 iv`.
pub const REKEY_LEN: usize = 4 + BLOCK + BLOCK;
/// Largest ciphertext a `u16` length prefix can describe, rounded to blocks.
pub const MAX_CIPHERTEXT: usize = (u16::MAX as usize / BLOCK) * BLOCK;
/// Largest body one record can carry: ciphertext minus `body_len` and trailer.
pub const MAX_BODY: usize = MAX_CIPHERTEXT - 2 - INTEGRITY_LEN;

type Aes128CbcEnc = Encryptor<Aes128>;
type Aes128CbcDec = Decryptor<Aes128>;

/// Errors from the record layer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    #[error("record layer: {0}")]
    Wire(String),
    #[error("record layer: ciphertext length {0} is not a positive multiple of 16")]
    BadLength(usize),
    #[error("record layer: integrity trailer mismatch (seq {seq})")]
    Integrity { seq: u32 },
    #[error("record layer: body length {body_len} does not fit in record plaintext {plain_len}")]
    BadBodyLen { body_len: usize, plain_len: usize },
    #[error("record layer: rekey payload too short ({0} bytes)")]
    BadRekey(usize),
}

/// One direction of the record layer: persistent CBC state plus the
/// sequence counter.
struct Direction {
    cipher: CipherState,
    seq: u32,
}

enum CipherState {
    Enc(Aes128CbcEnc),
    Dec(Aes128CbcDec),
}

/// A parsed rekey payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rekey {
    pub generation: u32,
    /// AES-128-ECB encrypted next content key.
    pub encrypted_key: [u8; BLOCK],
    /// AES-128-ECB encrypted next IV.
    pub encrypted_iv: [u8; BLOCK],
}

impl Rekey {
    /// Parse the 36-byte `0x44f` body: `u32 generation || 16 key || 16 iv`.
    pub fn parse(body: &[u8]) -> std::result::Result<Self, RecordError> {
        if body.len() < REKEY_LEN {
            return Err(RecordError::BadRekey(body.len()));
        }
        let mut r = Reader::new(body);
        let generation = r.u32().map_err(|e| RecordError::Wire(e.to_string()))?;
        let key = r
            .bytes(BLOCK)
            .map_err(|e| RecordError::Wire(e.to_string()))?;
        let iv = r
            .bytes(BLOCK)
            .map_err(|e| RecordError::Wire(e.to_string()))?;
        let mut encrypted_key = [0u8; BLOCK];
        let mut encrypted_iv = [0u8; BLOCK];
        encrypted_key.copy_from_slice(key);
        encrypted_iv.copy_from_slice(iv);
        Ok(Self {
            generation,
            encrypted_key,
            encrypted_iv,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(REKEY_LEN);
        out.extend_from_slice(&self.generation.to_be_bytes());
        out.extend_from_slice(&self.encrypted_key);
        out.extend_from_slice(&self.encrypted_iv);
        out
    }
}

/// The bidirectional record layer: separate encrypt (client→server) and
/// decrypt (server→client) CBC streams sharing the wrap key.
pub struct RecordLayer {
    enc: Direction,
    dec: Direction,
    /// 16-byte key used to unwrap the next `0x44f` rekey (AES-128-ECB).
    wrap_key: [u8; BLOCK],
    /// True once a rekey has activated the layer.
    active: bool,
}

impl RecordLayer {
    /// Create an inactive record layer holding the initial wrap key (derived
    /// from authentication: `SHA-256(K)[0:16]` for SRP, `MD5(shared)[0:16]`
    /// for DH).
    pub fn new(wrap_key: [u8; BLOCK]) -> Self {
        Self {
            enc: Direction {
                cipher: CipherState::Enc(<Aes128CbcEnc as KeyIvInit>::new(
                    &[0u8; BLOCK].into(),
                    &[0u8; BLOCK].into(),
                )),
                seq: 0,
            },
            dec: Direction {
                cipher: CipherState::Dec(<Aes128CbcDec as KeyIvInit>::new(
                    &[0u8; BLOCK].into(),
                    &[0u8; BLOCK].into(),
                )),
                seq: 0,
            },
            wrap_key,
            active: false,
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    /// The wrap key currently installed (used to decrypt the next rekey).
    pub fn wrap_key(&self) -> [u8; BLOCK] {
        self.wrap_key
    }

    /// Apply a `0x44f` rekey body: AES-128-ECB-unwrap key and IV under the
    /// current wrap key, rotate both CBC streams and the wrap key.
    pub fn apply_rekey(&mut self, body: &[u8]) -> std::result::Result<Rekey, RecordError> {
        let rekey = Rekey::parse(body)?;
        let key = ecb_decrypt_block(&self.wrap_key, &rekey.encrypted_key);
        let iv = ecb_decrypt_block(&self.wrap_key, &rekey.encrypted_iv);
        self.enc.cipher =
            CipherState::Enc(<Aes128CbcEnc as KeyIvInit>::new(&key.into(), &iv.into()));
        self.dec.cipher =
            CipherState::Dec(<Aes128CbcDec as KeyIvInit>::new(&key.into(), &iv.into()));
        self.wrap_key = key;
        self.active = true;
        Ok(rekey)
    }

    /// Encrypt one higher-level message into one or more consecutive records.
    ///
    /// Almost every message fits one record. A message larger than
    /// [`MAX_BODY`] (e.g. a big pasteboard archive) is split across
    /// consecutive full records plus a last one; the receiver reassembles by
    /// concatenating record bodies in order.
    pub fn encrypt_message(&mut self, msg: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut rest = msg;
        loop {
            let n = rest.len().min(MAX_BODY);
            out.extend_from_slice(&self.encrypt(&rest[..n]));
            rest = &rest[n..];
            if rest.is_empty() {
                return out;
            }
        }
    }

    /// Encrypt one higher-level message into a single record (the full wire
    /// form including the `u16` ciphertext length prefix).
    pub fn encrypt(&mut self, body: &[u8]) -> Vec<u8> {
        let body_len = body.len();
        let filler_len = (BLOCK - ((2 + body_len + INTEGRITY_LEN) % BLOCK)) % BLOCK;
        let plain_len = 2 + body_len + filler_len + INTEGRITY_LEN;
        debug_assert_eq!(plain_len % BLOCK, 0);

        let mut plain = Vec::with_capacity(plain_len);
        plain.extend_from_slice(&(body_len as u16).to_be_bytes());
        plain.extend_from_slice(body);
        plain.resize(2 + body_len + filler_len, 0); // filler = zero

        // Integrity: SHA-1(u32_be(seq) || plaintext before trailer).
        let seq = self.enc.seq;
        let mut hasher = Sha1::new();
        hasher.update(seq.to_be_bytes());
        hasher.update(&plain);
        let tag = hasher.finalize();
        plain.extend_from_slice(&tag);

        let mut ciphertext = plain;
        if let CipherState::Enc(cipher) = &mut self.enc.cipher {
            for block in ciphertext.chunks_exact_mut(BLOCK) {
                cipher.encrypt_block_mut(block.into());
            }
        }
        self.enc.seq = self.enc.seq.wrapping_add(1);

        let mut out = Vec::with_capacity(2 + ciphertext.len());
        out.extend_from_slice(&(ciphertext.len() as u16).to_be_bytes());
        out.extend_from_slice(&ciphertext);
        out
    }

    /// Decrypt one record (the ciphertext, without the `u16` length prefix).
    /// Verifies the integrity trailer and returns the body.
    pub fn decrypt(&mut self, ciphertext: &[u8]) -> std::result::Result<Vec<u8>, RecordError> {
        if ciphertext.is_empty() || ciphertext.len() % BLOCK != 0 {
            return Err(RecordError::BadLength(ciphertext.len()));
        }
        let mut plain = ciphertext.to_vec();
        if let CipherState::Dec(cipher) = &mut self.dec.cipher {
            for block in plain.chunks_exact_mut(BLOCK) {
                cipher.decrypt_block_mut(block.into());
            }
        }
        let seq = self.dec.seq;
        if plain.len() < INTEGRITY_LEN + 2 {
            return Err(RecordError::BadLength(plain.len()));
        }
        let split = plain.len() - INTEGRITY_LEN;
        let mut hasher = Sha1::new();
        hasher.update(seq.to_be_bytes());
        hasher.update(&plain[..split]);
        let tag = hasher.finalize();
        if tag.as_slice() != &plain[split..] {
            return Err(RecordError::Integrity { seq });
        }
        let body_len = u16::from_be_bytes([plain[0], plain[1]]) as usize;
        if 2 + body_len > split {
            return Err(RecordError::BadBodyLen {
                body_len,
                plain_len: plain.len(),
            });
        }
        self.dec.seq = self.dec.seq.wrapping_add(1);
        Ok(plain[2..2 + body_len].to_vec())
    }

    /// Decrypt one record from a `Reader` positioned at the `u16` length prefix.
    pub fn read_record(&mut self, r: &mut Reader<'_>) -> std::result::Result<Vec<u8>, RecordError> {
        let len = r.u16().map_err(|e| RecordError::Wire(e.to_string()))? as usize;
        let ciphertext = r.bytes(len).map_err(|e| RecordError::Wire(e.to_string()))?;
        self.decrypt(ciphertext)
    }

    /// Sequence counters (for tests / diagnostics).
    pub fn sequences(&self) -> (u32, u32) {
        (self.enc.seq, self.dec.seq)
    }
}

/// AES-128-ECB single-block decrypt (no padding) — used to unwrap rekey halves
/// and to verify `0x10` encrypted input events.
pub fn ecb_decrypt_block(key: &[u8; BLOCK], block: &[u8; BLOCK]) -> [u8; BLOCK] {
    use cipher::BlockDecrypt;
    let cipher = <Aes128 as KeyInit>::new(key.into());
    let mut b = cipher::generic_array::GenericArray::clone_from_slice(block);
    cipher.decrypt_block(&mut b);
    let mut out = [0u8; BLOCK];
    out.copy_from_slice(&b);
    out
}

/// AES-128-ECB single-block encrypt (no padding) — used to build rekeys in tests.
pub fn ecb_encrypt_block(key: &[u8; BLOCK], block: &[u8; BLOCK]) -> [u8; BLOCK] {
    use cipher::BlockEncrypt;
    let cipher = <Aes128 as KeyInit>::new(key.into());
    let mut b = cipher::generic_array::GenericArray::clone_from_slice(block);
    cipher.encrypt_block(&mut b);
    let mut out = [0u8; BLOCK];
    out.copy_from_slice(&b);
    out
}

/// Convenience: turn a wire error into a record error.
impl From<WireError> for RecordError {
    fn from(e: WireError) -> Self {
        RecordError::Wire(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rekey(
        wrap: &[u8; BLOCK],
        next_key: &[u8; BLOCK],
        next_iv: &[u8; BLOCK],
        generation: u32,
    ) -> Vec<u8> {
        Rekey {
            generation,
            encrypted_key: ecb_encrypt_block(wrap, next_key),
            encrypted_iv: ecb_encrypt_block(wrap, next_iv),
        }
        .encode()
    }

    /// A pair of record layers (client + server) sharing the same rekey.
    fn activated_pair() -> (RecordLayer, RecordLayer) {
        let wrap = [0x11u8; BLOCK];
        let next_key = [0x22u8; BLOCK];
        let next_iv = [0x33u8; BLOCK];
        let rekey = make_rekey(&wrap, &next_key, &next_iv, 1);
        let mut client = RecordLayer::new(wrap);
        let mut server = RecordLayer::new(wrap);
        client.apply_rekey(&rekey).unwrap();
        server.apply_rekey(&rekey).unwrap();
        assert_eq!(client.wrap_key(), next_key);
        assert_eq!(client.wrap_key(), server.wrap_key());
        (client, server)
    }

    #[test]
    fn rekey_unwraps_key_and_iv() {
        let wrap = [0xaa; BLOCK];
        let next_key = [0xbb; BLOCK];
        let next_iv = [0xcc; BLOCK];
        let body = make_rekey(&wrap, &next_key, &next_iv, 7);
        let parsed = Rekey::parse(&body).unwrap();
        assert_eq!(parsed.generation, 7);
        let mut layer = RecordLayer::new(wrap);
        assert!(!layer.is_active());
        let rekey = layer.apply_rekey(&body).unwrap();
        assert_eq!(rekey.generation, 7);
        assert!(layer.is_active());
        assert_eq!(layer.wrap_key(), next_key);
    }

    #[test]
    fn rekey_encode_roundtrip() {
        let r = Rekey {
            generation: 0x01020304,
            encrypted_key: [1u8; BLOCK],
            encrypted_iv: [2u8; BLOCK],
        };
        let encoded = r.encode();
        assert_eq!(encoded.len(), REKEY_LEN);
        assert_eq!(Rekey::parse(&encoded).unwrap(), r);
    }

    #[test]
    fn rekey_rejects_short_body() {
        assert!(matches!(
            Rekey::parse(&[0u8; 35]),
            Err(RecordError::BadRekey(35))
        ));
        assert!(Rekey::parse(&[0u8; REKEY_LEN]).is_ok());
    }

    #[test]
    fn encrypt_then_decrypt_roundtrip() {
        let (mut client, mut server) = activated_pair();
        let messages: [&[u8]; 4] = [b"hello", b"", &[0xffu8; 100], b"last"];
        for m in messages {
            let record = client.encrypt(m);
            let ct_len = u16::from_be_bytes([record[0], record[1]]) as usize;
            assert_eq!(record.len(), 2 + ct_len);
            assert_eq!(ct_len % BLOCK, 0);
            let mut r = Reader::new(&record);
            let out = server.read_record(&mut r).unwrap();
            assert_eq!(out, m);
        }
        assert_eq!(client.sequences(), (4, 0));
        assert_eq!(server.sequences(), (0, 4));
    }

    #[test]
    fn cbc_state_persists_across_records() {
        let (mut client, mut server) = activated_pair();
        // Two records: if the CBC chain reset between records the second decrypt
        // would produce garbage and fail the integrity check.
        for i in 0..8u8 {
            let msg = vec![i; 32];
            let record = client.encrypt(&msg);
            let mut r = Reader::new(&record);
            assert_eq!(server.read_record(&mut r).unwrap(), msg);
        }
    }

    #[test]
    fn filler_length_is_minimal_16_byte_multiple() {
        let (mut client, mut server) = activated_pair();
        // Sizes that exercise all filler lengths (2 + body + 20 mod 16).
        for len in [0usize, 1, 9, 10, 11, 26, 27, 1000] {
            let msg = vec![0x5au8; len];
            let record = client.encrypt(&msg);
            let ct_len = u16::from_be_bytes([record[0], record[1]]) as usize;
            let filler = (BLOCK - ((2 + len + INTEGRITY_LEN) % BLOCK)) % BLOCK;
            assert_eq!(ct_len, 2 + len + filler + INTEGRITY_LEN);
            assert_eq!(ct_len % BLOCK, 0);
            let mut r = Reader::new(&record);
            assert_eq!(server.read_record(&mut r).unwrap(), msg);
        }
    }

    #[test]
    fn tampered_ciphertext_fails_integrity() {
        let (mut client, mut server) = activated_pair();
        let mut record = client.encrypt(b"secret");
        // Flip a bit in the ciphertext.
        record[4] ^= 0x01;
        let mut r = Reader::new(&record);
        let err = server.read_record(&mut r).unwrap_err();
        assert!(
            matches!(err, RecordError::Integrity { seq: 0 }),
            "got {err:?}"
        );
    }

    #[test]
    fn wrong_sequence_fails_integrity() {
        let (mut client, mut server) = activated_pair();
        let r0 = client.encrypt(b"first");
        let r1 = client.encrypt(b"second");
        // Drop the first record: the server tries to decrypt record 1 at seq 0.
        let mut r = Reader::new(&r1);
        assert!(matches!(
            server.read_record(&mut r),
            Err(RecordError::Integrity { seq: 0 })
        ));
        let _ = r0;
    }

    #[test]
    fn bad_length_rejected() {
        let (_client, mut server) = activated_pair();
        assert!(matches!(
            server.decrypt(&[]),
            Err(RecordError::BadLength(0))
        ));
        assert!(matches!(
            server.decrypt(&[0u8; 15]),
            Err(RecordError::BadLength(15))
        ));
    }

    #[test]
    fn rekey_rotates_wrap_key_for_next_rekey() {
        let wrap0 = [0x01; BLOCK];
        let key1 = [0x02; BLOCK];
        let iv1 = [0x03; BLOCK];
        let key2 = [0x04; BLOCK];
        let iv2 = [0x05; BLOCK];
        let mut layer = RecordLayer::new(wrap0);
        layer
            .apply_rekey(&make_rekey(&wrap0, &key1, &iv1, 1))
            .unwrap();
        // Second rekey is wrapped under key1 (the rotated wrap key).
        layer
            .apply_rekey(&make_rekey(&key1, &key2, &iv2, 2))
            .unwrap();
        assert_eq!(layer.wrap_key(), key2);
    }

    #[test]
    fn encrypt_message_splits_large_messages() {
        let (mut client, mut server) = activated_pair();
        let msg: Vec<u8> = (0..(MAX_BODY + 1234)).map(|i| (i % 251) as u8).collect();
        let records = client.encrypt_message(&msg);
        // First record is exactly MAX_BODY bytes of body, the second the rest.
        let first_len = u16::from_be_bytes([records[0], records[1]]) as usize;
        assert_eq!(first_len, MAX_CIPHERTEXT);
        let first_record_len = 2 + first_len;
        let mut r1 = Reader::new(&records[..first_record_len]);
        let part1 = server.read_record(&mut r1).unwrap();
        assert_eq!(part1.len(), MAX_BODY);
        let mut r2 = Reader::new(&records[first_record_len..]);
        let part2 = server.read_record(&mut r2).unwrap();
        assert_eq!(part2.len(), 1234);
        let mut joined = part1;
        joined.extend_from_slice(&part2);
        assert_eq!(joined, msg);
        assert_eq!(client.sequences(), (2, 0));
        assert_eq!(server.sequences(), (0, 2));
    }

    #[test]
    fn encrypt_message_small_is_one_record() {
        let (mut client, mut server) = activated_pair();
        let records = client.encrypt_message(b"abc");
        let mut r = Reader::new(&records);
        assert_eq!(server.read_record(&mut r).unwrap(), b"abc");
        assert!(r.is_empty());
        assert_eq!(client.sequences(), (1, 0));
    }

    #[test]
    fn sequence_counters_do_not_reset_on_rekey() {
        let (mut client, mut server) = activated_pair();
        let record = client.encrypt(b"before rekey");
        let mut r = Reader::new(&record);
        server.read_record(&mut r).unwrap();
        assert_eq!(client.sequences(), (1, 0));
        assert_eq!(server.sequences(), (0, 1));

        // Rekey both sides; sequence counters stay monotonic.
        let next_key = [0x99; BLOCK];
        let next_iv = [0x88; BLOCK];
        let rekey = make_rekey(&client.wrap_key(), &next_key, &next_iv, 2);
        client.apply_rekey(&rekey).unwrap();
        server.apply_rekey(&rekey).unwrap();
        assert_eq!(client.sequences(), (1, 0));
        assert_eq!(server.sequences(), (0, 1));

        let record = client.encrypt(b"after rekey");
        let mut r = Reader::new(&record);
        assert_eq!(server.read_record(&mut r).unwrap(), b"after rekey");
        assert_eq!(server.sequences(), (0, 2));
    }
}
