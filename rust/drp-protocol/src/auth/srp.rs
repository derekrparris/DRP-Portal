// SPDX-License-Identifier: Apache-2.0
//! Apple SRP-6a authentication — RFB security types 33 (RSA1/RSA-SRP) and 36
//! (direct SRP).
//!
//! Parameters (from the Apple Screen Sharing wire format):
//! - Group: RFC 5054 4096-bit MODP, g = 5
//! - Hash: SHA-512
//! - Password preprocessing: `P' = PBKDF2-HMAC-SHA512(password, salt, iterations, 128)`
//! - `x = H(salt || H(":" || P'))`
//! - `k = H(PAD(N) || PAD(g))`, `u = H(PAD(A) || PAD(B))`
//! - `S = (B - k*g^x)^(a + u*x) mod N`, `K = H(PAD(S))`
//! - `M1 = H(H(N) XOR H(g) || H("") || salt || A || B || K)`
//! - `M2 = H(PAD(A) || M1 || K)`
//! - Session wrap key: `SHA-256(K)[0..16]`
//!
//! Challenge grammar: `%c control || %m N || %m g || %o salt || %m B || %q iterations || %s options`
//! where `%m` = u16 len || bytes, `%o` = u8 len || bytes, `%s` = u16 len || utf8, `%q` = u64.

use num_bigint::BigUint;
use num_traits::Zero;
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256, Sha512};

use super::AuthError;
use crate::wire::{Reader, Writer};

/// SHA-512 digest length.
pub const HASH_LEN: usize = 64;
/// PBKDF2 output length for the password pre-processing.
pub const PASSWORD_KEY_LEN: usize = 128;
/// Client ephemeral exponent size in bits.
const PRIVATE_BITS: usize = 256;

/// SHA-512 helper.
pub fn hash(parts: &[&[u8]]) -> [u8; HASH_LEN] {
    let mut h = Sha512::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// Left-pad `value` to `len` bytes (big-endian).
pub fn pad(value: &BigUint, len: usize) -> Vec<u8> {
    let bytes = value.to_bytes_be();
    let mut out = vec![0u8; len];
    if bytes.len() <= len {
        out[len - bytes.len()..].copy_from_slice(&bytes);
    } else {
        out.copy_from_slice(&bytes[bytes.len() - len..]);
    }
    out
}

/// `P' = PBKDF2-HMAC-SHA512(password, salt, iterations, 128)`.
pub fn password_key(password: &str, salt: &[u8], iterations: u32) -> [u8; PASSWORD_KEY_LEN] {
    let mut out = [0u8; PASSWORD_KEY_LEN];
    pbkdf2_hmac::<Sha512>(password.as_bytes(), salt, iterations, &mut out);
    out
}

/// `x = H(salt || H(":" || P'))`.
pub fn private_key(salt: &[u8], password_key: &[u8; PASSWORD_KEY_LEN]) -> [u8; HASH_LEN] {
    let inner = hash(&[b":", password_key]);
    hash(&[salt, &inner])
}

/// `k = H(PAD(N) || PAD(g))`.
pub fn multiplier(n: &BigUint, g: &BigUint, n_len: usize) -> BigUint {
    let d = hash(&[&pad(n, n_len), &pad(g, n_len)]);
    BigUint::from_bytes_be(&d)
}

/// `u = H(PAD(A) || PAD(B))`.
pub fn scrambling(a: &BigUint, b: &BigUint, n_len: usize) -> BigUint {
    let d = hash(&[&pad(a, n_len), &pad(b, n_len)]);
    BigUint::from_bytes_be(&d)
}

/// `K = H(PAD(S))`.
pub fn session_key(s: &BigUint, n_len: usize) -> [u8; HASH_LEN] {
    hash(&[&pad(s, n_len)])
}

/// `M1 = H(H(N) XOR H(g) || H("") || salt || A || B || K)` (empty identity).
pub fn client_proof(
    n: &BigUint,
    g: &BigUint,
    salt: &[u8],
    a: &BigUint,
    b: &BigUint,
    k: &[u8; HASH_LEN],
) -> [u8; HASH_LEN] {
    let hn = hash(&[&n.to_bytes_be()]);
    let hg = hash(&[&g.to_bytes_be()]);
    let mut xor = [0u8; HASH_LEN];
    for i in 0..HASH_LEN {
        xor[i] = hn[i] ^ hg[i];
    }
    let hi = hash(&[b""]);
    hash(&[&xor, &hi, salt, &a.to_bytes_be(), &b.to_bytes_be(), k])
}

/// `M2 = H(PAD(A) || M1 || K)`.
pub fn server_proof(
    a: &BigUint,
    m1: &[u8; HASH_LEN],
    k: &[u8; HASH_LEN],
    n_len: usize,
) -> [u8; HASH_LEN] {
    hash(&[&pad(a, n_len), m1, k])
}

/// `SHA-256(K)[0..16]` — the AES-128 wrap key for the record layer.
pub fn wrap_key(k: &[u8; HASH_LEN]) -> [u8; 16] {
    let d = Sha256::digest(k);
    let mut out = [0u8; 16];
    out.copy_from_slice(&d[..16]);
    out
}

/// The server's SRP challenge (inner grammar of the challenge frame).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrpChallenge {
    pub control: u8,
    pub n: Vec<u8>,
    pub g: Vec<u8>,
    pub salt: Vec<u8>,
    pub b: Vec<u8>,
    pub iterations: u64,
    pub options: String,
}

impl SrpChallenge {
    /// Parse the inner grammar `%c %m %m %o %m %q %s`.
    pub fn parse(r: &mut Reader<'_>) -> Result<Self, AuthError> {
        let m = |e: crate::wire::WireError| AuthError::Malformed(e.to_string());
        let control = r.u8().map_err(m)?;
        let n = r.u16_bytes().map_err(m)?.to_vec();
        let g = r.u16_bytes().map_err(m)?.to_vec();
        let salt = r.u8().map_err(m)?;
        let salt_len = salt as usize;
        let salt = r.bytes(salt_len).map_err(m)?.to_vec();
        let b = r.u16_bytes().map_err(m)?.to_vec();
        let iterations = r.u64().map_err(m)?;
        let options = r.u16_string().map_err(m)?;
        if n.len() < 64 || n.len() > 1024 || b.len() < 64 || b.len() > 1024 {
            return Err(AuthError::Malformed(
                "SRP group parameters out of range".into(),
            ));
        }
        Ok(Self {
            control,
            n,
            g,
            salt,
            b,
            iterations,
            options,
        })
    }

    /// Encode the inner grammar (for the test peer).
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.control)
            .u16_bytes(&self.n)
            .u16_bytes(&self.g)
            .u8(self.salt.len() as u8)
            .bytes(&self.salt)
            .u16_bytes(&self.b)
            .u64(self.iterations)
            .u16_string(&self.options);
        w.into_vec()
    }
}

/// The client's SRP proof (packet-2 inner grammar).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrpClientProof {
    pub a: Vec<u8>,
    pub m1: [u8; HASH_LEN],
    pub options: String,
    pub client_random: [u8; 16],
}

impl SrpClientProof {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16_bytes(&self.a)
            .u8(self.m1.len() as u8)
            .bytes(&self.m1)
            .u16_string(&self.options)
            .u8(self.client_random.len() as u8)
            .bytes(&self.client_random);
        w.into_vec()
    }

    pub fn parse(r: &mut Reader<'_>) -> Result<Self, AuthError> {
        let m = |e: crate::wire::WireError| AuthError::Malformed(e.to_string());
        let a = r.u16_bytes().map_err(m)?.to_vec();
        let m1_len = r.u8().map_err(m)? as usize;
        let m1_slice = r.bytes(m1_len).map_err(m)?;
        if m1_len != HASH_LEN {
            return Err(AuthError::Malformed(format!("M1 must be {HASH_LEN} bytes")));
        }
        let mut m1 = [0u8; HASH_LEN];
        m1.copy_from_slice(m1_slice);
        let options = r.u16_string().map_err(m)?;
        let rnd_len = r.u8().map_err(m)? as usize;
        let rnd = r.bytes(rnd_len).map_err(m)?;
        let mut client_random = [0u8; 16];
        if rnd.len() == 16 {
            client_random.copy_from_slice(rnd);
        }
        Ok(Self {
            a,
            m1,
            options,
            client_random,
        })
    }
}

/// The server's final proof (inner grammar of the final frame).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrpServerProof {
    pub m2: [u8; HASH_LEN],
    pub server_random: [u8; 16],
}

impl SrpServerProof {
    pub fn parse(r: &mut Reader<'_>) -> Result<Self, AuthError> {
        let m = |e: crate::wire::WireError| AuthError::Malformed(e.to_string());
        let m2_len = r.u8().map_err(m)? as usize;
        let m2_slice = r.bytes(m2_len).map_err(m)?;
        if m2_len != HASH_LEN {
            return Err(AuthError::Malformed(format!("M2 must be {HASH_LEN} bytes")));
        }
        let mut m2 = [0u8; HASH_LEN];
        m2.copy_from_slice(m2_slice);
        let rnd_len = r.u8().map_err(m)? as usize;
        let rnd = r.bytes(rnd_len).map_err(m)?;
        let mut server_random = [0u8; 16];
        if rnd.len() == 16 {
            server_random.copy_from_slice(rnd);
        }
        // Trailing `%s empty || %u zero` are tolerated and ignored.
        Ok(Self { m2, server_random })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(self.m2.len() as u8)
            .bytes(&self.m2)
            .u8(self.server_random.len() as u8)
            .bytes(&self.server_random)
            .u16_string("")
            .u32(0);
        w.into_vec()
    }
}

/// Client-side SRP-6a computation state.
pub struct SrpClient {
    n: BigUint,
    g: BigUint,
    n_len: usize,
    a: BigUint,
    big_a: BigUint,
    k: [u8; HASH_LEN],
    m1: [u8; HASH_LEN],
    expected_m2: [u8; HASH_LEN],
    wrap_key: [u8; 16],
}

impl SrpClient {
    /// Start the exchange: compute `A`, `M1`, and the expected `M2`.
    pub fn start(
        challenge: &SrpChallenge,
        username: &str,
        password: &str,
    ) -> Result<Self, AuthError> {
        let _ = username; // Apple's SRP identity is empty on the wire.
        let n = BigUint::from_bytes_be(&challenge.n);
        let g = BigUint::from_bytes_be(&challenge.g);
        let b = BigUint::from_bytes_be(&challenge.b);
        let n_len = challenge.n.len();
        if n.is_zero() || b.is_zero() || g.is_zero() {
            return Err(AuthError::Malformed("zero SRP parameter".into()));
        }
        if challenge.iterations == 0 || challenge.iterations > 10_000_000 {
            return Err(AuthError::Malformed(
                "unreasonable PBKDF2 iteration count".into(),
            ));
        }

        let p_key = password_key(password, &challenge.salt, challenge.iterations as u32);
        let x = BigUint::from_bytes_be(&private_key(&challenge.salt, &p_key));
        let k = multiplier(&n, &g, n_len);

        // Ephemeral a in [2^255, 2^256).
        let mut a_bytes = [0u8; PRIVATE_BITS / 8];
        OsRng.fill_bytes(&mut a_bytes);
        a_bytes[0] |= 0x80;
        let a = BigUint::from_bytes_be(&a_bytes);
        let big_a = g.modpow(&a, &n);

        let u = scrambling(&big_a, &b, n_len);
        if u.is_zero() {
            return Err(AuthError::Crypto("SRP scrambling parameter is zero".into()));
        }

        // S = (B - k*g^x)^(a + u*x) mod N
        let gx = g.modpow(&x, &n);
        let kgx = (k * gx) % &n;
        let base = if b >= kgx {
            (&b - &kgx) % &n
        } else {
            (&b + &n - &kgx) % &n
        };
        if base.is_zero() {
            return Err(AuthError::Crypto("SRP base is zero".into()));
        }
        let exp = &a + &u * &x;
        let s = base.modpow(&exp, &n);

        let k_sess = session_key(&s, n_len);
        let m1 = client_proof(&n, &g, &challenge.salt, &big_a, &b, &k_sess);
        let expected_m2 = server_proof(&big_a, &m1, &k_sess, n_len);
        let wrap_key = wrap_key(&k_sess);

        Ok(Self {
            n,
            g,
            n_len,
            a,
            big_a,
            k: k_sess,
            m1,
            expected_m2,
            wrap_key,
        })
    }

    /// The client's proof message (packet-2 inner grammar).
    pub fn proof(&self, options: &str) -> SrpClientProof {
        let mut client_random = [0u8; 16];
        OsRng.fill_bytes(&mut client_random);
        SrpClientProof {
            a: pad(&self.big_a, self.n_len),
            m1: self.m1,
            options: options.to_string(),
            client_random,
        }
    }

    /// The M2 value the server must prove (for callers that verify manually).
    pub fn expected_server_proof(&self) -> [u8; HASH_LEN] {
        self.expected_m2
    }

    /// Verify the server's final proof and return the wrap key.
    pub fn verify(&self, proof: &SrpServerProof) -> Result<[u8; 16], AuthError> {
        if proof.m2 != self.expected_m2 {
            return Err(AuthError::Failed("server SRP proof mismatch".into()));
        }
        Ok(self.wrap_key)
    }

    pub fn n(&self) -> &BigUint {
        &self.n
    }

    pub fn g(&self) -> &BigUint {
        &self.g
    }

    /// The client's private ephemeral exponent (never sent on the wire).
    pub fn private_exponent(&self) -> &BigUint {
        &self.a
    }

    /// The client's public value `A = g^a mod N`.
    pub fn public(&self) -> &BigUint {
        &self.big_a
    }

    pub fn session_key(&self) -> &[u8; HASH_LEN] {
        &self.k
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 1024-bit MODP prime (RFC 2409 group 2) for fast tests.
    fn test_prime() -> Vec<u8> {
        let hex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1\
                   29024E088A67CC74020BBEA63B139B22514A08798E3404DD\
                   EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245\
                   E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
                   EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381\
                   FFFFFFFFFFFFFFFF";
        (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    fn test_challenge(
        salt: &[u8],
        iterations: u64,
        password: &str,
    ) -> (SrpChallenge, BigUint, BigUint, BigUint) {
        let n_bytes = test_prime();
        let n = BigUint::from_bytes_be(&n_bytes);
        let g = BigUint::from(5u32);
        let n_len = n_bytes.len();
        let p_key = password_key(password, salt, iterations as u32);
        let x = BigUint::from_bytes_be(&private_key(salt, &p_key));
        let v = g.modpow(&x, &n);
        let k = multiplier(&n, &g, n_len);
        let mut b_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut b_bytes);
        let b_priv = BigUint::from_bytes_be(&b_bytes);
        // B = (k*v + g^b) mod N
        let b_pub = (k * v + g.modpow(&b_priv, &n)) % &n;
        let ch = SrpChallenge {
            control: 0,
            n: n_bytes,
            g: vec![5],
            salt: salt.to_vec(),
            b: pad(&b_pub, n_len),
            iterations,
            options:
                "mda=SHA-512,replay_detection,conf+int=ChaCha20-Poly1305,kdf=SALTED-SHA512-PBKDF2"
                    .into(),
        };
        (ch, n, g, b_priv)
    }

    /// Server-side SRP-6a: derive K, M1, M2 from the client's A.
    fn server_side(
        ch: &SrpChallenge,
        password: &str,
        a: &BigUint,
        b_priv: &BigUint,
    ) -> ([u8; HASH_LEN], [u8; HASH_LEN], [u8; HASH_LEN]) {
        let n = BigUint::from_bytes_be(&ch.n);
        let g = BigUint::from_bytes_be(&ch.g);
        let n_len = ch.n.len();
        let p_key = password_key(password, &ch.salt, ch.iterations as u32);
        let x = BigUint::from_bytes_be(&private_key(&ch.salt, &p_key));
        let v = g.modpow(&x, &n);
        let _k = multiplier(&n, &g, n_len);
        let b_pub = BigUint::from_bytes_be(&ch.b);
        let u = scrambling(a, &b_pub, n_len);
        // S = (A * v^u)^b mod N
        let s = (a * v.modpow(&u, &n) % &n).modpow(b_priv, &n);
        let k_sess = session_key(&s, n_len);
        let m1 = client_proof(&n, &g, &ch.salt, a, &b_pub, &k_sess);
        let m2 = server_proof(a, &m1, &k_sess, n_len);
        (k_sess, m1, m2)
    }

    #[test]
    fn full_srp_exchange_agrees() {
        let salt = [0x42u8; 32];
        let (ch, _n, _g, b_priv) = test_challenge(&salt, 1000, "hunter2");
        let client = SrpClient::start(&ch, "derek", "hunter2").unwrap();
        let proof = client.proof(&ch.options);

        let (k_server, m1_server, m2_server) =
            server_side(&ch, "hunter2", client.public(), &b_priv);
        assert_eq!(k_server, *client.session_key());
        assert_eq!(m1_server, proof.m1, "client M1 matches server M1");

        let server_proof = SrpServerProof {
            m2: m2_server,
            server_random: [1u8; 16],
        };
        let wrap = client.verify(&server_proof).unwrap();
        assert_eq!(wrap, wrap_key(&k_server));
    }

    #[test]
    fn wrong_password_fails_proof_check() {
        let salt = [0x42u8; 32];
        let (ch, _n, _g, b_priv) = test_challenge(&salt, 1000, "hunter2");
        let client = SrpClient::start(&ch, "derek", "wrong").unwrap();
        let (_k, _m1, m2_server) = server_side(&ch, "hunter2", client.public(), &b_priv);
        let server_proof = SrpServerProof {
            m2: m2_server,
            server_random: [1u8; 16],
        };
        assert!(matches!(
            client.verify(&server_proof),
            Err(AuthError::Failed(_))
        ));
    }

    #[test]
    fn challenge_roundtrip() {
        let salt = [0x42u8; 32];
        let (ch, _, _, _) = test_challenge(&salt, 1000, "hunter2");
        let encoded = ch.encode();
        let mut r = Reader::new(&encoded);
        assert_eq!(SrpChallenge::parse(&mut r).unwrap(), ch);
    }

    #[test]
    fn client_proof_roundtrip() {
        let salt = [0x42u8; 32];
        let (ch, _, _, _) = test_challenge(&salt, 1000, "hunter2");
        let client = SrpClient::start(&ch, "derek", "hunter2").unwrap();
        let proof = client.proof(&ch.options);
        let encoded = proof.encode();
        let mut r = Reader::new(&encoded);
        assert_eq!(SrpClientProof::parse(&mut r).unwrap(), proof);
    }

    #[test]
    fn server_proof_roundtrip() {
        let sp = SrpServerProof {
            m2: [7u8; HASH_LEN],
            server_random: [9u8; 16],
        };
        let encoded = sp.encode();
        let mut r = Reader::new(&encoded);
        assert_eq!(SrpServerProof::parse(&mut r).unwrap(), sp);
    }

    #[test]
    fn rejects_unreasonable_iterations() {
        let salt = [0x42u8; 32];
        let (mut ch, _, _, _) = test_challenge(&salt, 0, "hunter2");
        assert!(matches!(
            SrpClient::start(&ch, "u", "p"),
            Err(AuthError::Malformed(_))
        ));
        ch.iterations = 50_000_000;
        assert!(matches!(
            SrpClient::start(&ch, "u", "p"),
            Err(AuthError::Malformed(_))
        ));
    }

    #[test]
    fn wrap_key_is_sha256_prefix() {
        let k = [3u8; HASH_LEN];
        let w = wrap_key(&k);
        let d = Sha256::digest(k);
        assert_eq!(&w[..], &d[..16]);
    }
}
