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
//! - `M1 = H(H(N) XOR H(g) || H("") || salt || A || B || K)` — every group
//!   element (`N`, `g`, `A`, `B`) is left-padded to the modulus length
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
///
/// Every group element is left-padded to the modulus length before hashing
/// (RFC 5054 / corecrypto): `H(N)`, `H(g)`, `A` and `B` are all
/// `PAD(·, n_len)`.
pub fn client_proof(
    n: &BigUint,
    g: &BigUint,
    salt: &[u8],
    a: &BigUint,
    b: &BigUint,
    k: &[u8; HASH_LEN],
    n_len: usize,
) -> [u8; HASH_LEN] {
    let padded_n = pad(n, n_len);
    let padded_g = pad(g, n_len);
    let padded_a = pad(a, n_len);
    let padded_b = pad(b, n_len);
    let hn = hash(&[&padded_n]);
    let hg = hash(&[&padded_g]);
    let mut xor = [0u8; HASH_LEN];
    for i in 0..HASH_LEN {
        xor[i] = hn[i] ^ hg[i];
    }
    let hi = hash(&[b""]);
    hash(&[&xor, &hi, salt, &padded_a, &padded_b, k])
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
        let m1 = client_proof(&n, &g, &challenge.salt, &big_a, &b, &k_sess, n_len);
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
        let m1 = client_proof(&n, &g, &ch.salt, a, &b_pub, &k_sess, ch.n.len());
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

#[cfg(test)]
mod corecrypto_vector_tests {
    //! Cross-checks our SRP-6a profile against vectors produced by
    //! corecrypto's ccsrp client (the same code path Apple's screensharingd
    //! uses). The vectors are from the MIT-licensed rootshell-vnc test suite
    //! (`AppleSRPAuthenticatorTests.swift`), which pins its server to
    //! corecrypto's output. Using them here catches profile drift (e.g.
    //! padding of group elements in the proof) that a self-consistent mock
    //! server cannot.
    use super::*;

    const N_HEX: &str = "AC6BDB41324A9A9BF166DE5E1389582FAF72B6651987EE07FC3192943DB56050A37329CBB4A099ED8193E0757767A13DD52312AB4B03310DCD7F48A9DA04FD50E8083969EDB767B0CF6095179A163AB3661A05FBD5FAAAE82918A9962F0B93B855F97993EC975EEAA80D740ADBF4FF747359D041D5C33EA71D281E446B14773BCA97B43A23FB801676BD207A436C6481F1D2B9078717461A5B9D32E688F87748544523B524B0D57D5EA77A2775D2ECFA032CFBDBF52FB3786160279004E57AE6AF874E7303CE53299CCC041C7BC308D82A5698F3A8D0C38271AE35F8E9DBFBB694B5C803D89F7AE435DE236D525F54759B65E372FCD68EF20FA7111F9E4AFF73";

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    fn to_big(s: &str) -> BigUint {
        BigUint::from_bytes_be(&unhex(s))
    }

    // (a, m1, k, m2) from corecrypto.
    const VECTORS: [(&str, &str, &str, &str); 2] = [
        (
            "00d618cf7b98426dba94dd75e5fb72eb5bf566111613458702d3881a941d71fea93e3b99fbed27b19b930273c54d4a20501df11c3404cf70e4279b95fd823f699d5dd56bf4fdb0930d960c0ac7ed6d68f039e5f3e408d7ec515289e8a7cdb3c4fdafd23775797f0ea913ac65bcf2a355c4d9901613a043e88a12f387d231f0a08513a96958f84bab3ec8bb7a4e829ea1e1d7e6526a5287ade2999c554e83f86e8ff2434dc563ff780a7290b8337e9900dbb2e2254ced2f72b238ce919e176a8de51b4274c3c00b04a8f659f21b3b173c4ae066dfc9d918681f4b8bd88d6d9c7881666070da65b9341d8e6825f88ce8eea4200221469784217a022365b73d3bc6",
            "58b2652f8f13660cbd4bbb6e9a4ced5365c4157391abb14c2e3197a85cdc5043f2a7b2990c4514a3a495945ed11e04f0843b18c029480f2fa2ff2fc831d33cf2",
            "142259478ffa74a35f031cb832006aea488145181b637477ff3f1bd5d1f710c2baab260232c8b3d1e0651f4d7a1f6c5ec20a32438925ee3c8f360cee7173baaf",
            "f3167a65a72e5f93c88c23a44094827f13cc90defa8570be117e06d1a504aefa40396cb417d281e3931c89789679e28af448ed95a6bf9f646f8f00613f3b7d66",
        ),
        (
            "56f5e85883cf9718eb2514c683addbae5a20ac1546e8791a86cf14dd381b3a865462e1986f9c340d9d19942d3028e5fd303e38573cb18d26fdac427238d6dbee9616d1baee9ac62c46aa56e57d4af71aac06cf910e1fff7613dc6303ffbab7af6a96822267a50620113150688f0d7741c4d36519d149d7ef9de1c8ca974b401f0f45cc139ff1c78717172faa309b4de0179479150dcfbd498e81f141f835f02d321052e3445f1d56da4edff98467d1fec5aa2dbea06681283c44e284c080477ff9ec764ba3deececeff9998799e1164faf6f094cdcb5b40e8a0772199dd8d778781de8440edaa92c4f3e8b5e19b9e7af1b134e5e2c8cfd206c680f407eae2d47",
            "a6149f3e3c6f229fabddb0d6073943f1136328ea2fc595c0aff56bd9c5632730d253a66855c59a875011460038fca4e5077df76fd3556800187b646b2c1ee3ee",
            "336dcabc2917b31d476abf699b0ce70e2cc0132407d478c61e7d1b3dbc5114aad0b1f87e24018c31fa22d0a3aecec20c16ed7e0e179b554eb626cae5eb4f2c0e",
            "8d248c05bc0f7fe126be9a440082416d5706359d1f46e419adb890ea4d66abd3d373acdf88f0bd843aa44f098fdd499ae8d5c47f62b16e925846e9097f4df8a7",
        ),
    ];

    #[test]
    fn matches_corecrypto_ccsrp_vectors() {
        let n = BigUint::from_bytes_be(&unhex(N_HEX));
        let g = BigUint::from(2u32);
        let n_len = n.to_bytes_be().len();
        // TestSRPServer: salt = 1...8, stretched password = "pass", b = ab54a98ceb1f0ad2.
        let salt: Vec<u8> = (1u8..=8).collect();
        // The fixture passes the already-stretched password bytes ("pass") straight
        // into x = H(salt || H(":" || stretched)).
        let stretched: &[u8] = b"pass";
        let x = BigUint::from_bytes_be(&hash(&[&salt, &hash(&[b":", stretched])]));
        let b_priv = BigUint::from_bytes_be(&[0xab, 0x54, 0xa9, 0x8c, 0xeb, 0x1f, 0x0a, 0xd2]);
        let v = g.modpow(&x, &n);
        let k_mult = multiplier(&n, &g, n_len);
        let b_pub = (k_mult * v.clone() + g.modpow(&b_priv, &n)) % &n;

        for (a_hex, m1_hex, k_hex, m2_hex) in VECTORS {
            let a = to_big(a_hex);
            let u = scrambling(&a, &b_pub, n_len);
            // Server side: S = (A * v^u)^b mod N
            let s = (a.clone() * v.modpow(&u, &n) % &n).modpow(&b_priv, &n);
            let k_sess = session_key(&s, n_len);
            assert_eq!(k_sess.to_vec(), unhex(k_hex), "K mismatch");

            // Client proof with padded N, g, A, B.
            let m1 = client_proof(&n, &g, &salt, &a, &b_pub, &k_sess, n_len);
            assert_eq!(m1.to_vec(), unhex(m1_hex), "M1 mismatch");

            let m2 = server_proof(&a, &m1, &k_sess, n_len);
            assert_eq!(m2.to_vec(), unhex(m2_hex), "M2 mismatch");
        }
    }
}
