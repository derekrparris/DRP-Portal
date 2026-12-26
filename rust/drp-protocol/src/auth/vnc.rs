// SPDX-License-Identifier: Apache-2.0
//! Classic VNC authentication — RFB security type 2.
//!
//! The server sends a 16-byte challenge; the client encrypts it with DES using
//! the password (max 8 bytes, bit-reversed per byte) as the key.

use des::Des;
use des::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};

use super::AuthError;

/// VNC passwords are truncated to 8 bytes.
pub const MAX_PASSWORD_LEN: usize = 8;

/// Build the DES key from a VNC password: truncate to 8 bytes, zero-pad,
/// then reverse the bit order of each byte (legacy VNC quirk).
pub fn vnc_des_key(password: &str) -> [u8; 8] {
    let mut key = [0u8; 8];
    let bytes = password.as_bytes();
    for (i, slot) in key.iter_mut().enumerate() {
        let b = bytes.get(i).copied().unwrap_or(0);
        *slot = b.reverse_bits();
    }
    key
}

/// Encrypt a 16-byte challenge with the VNC password.
pub fn encrypt_challenge(password: &str, challenge: &[u8; 16]) -> [u8; 16] {
    let key = vnc_des_key(password);
    let cipher = Des::new(GenericArray::from_slice(&key));
    let mut out = *challenge;
    for chunk in out.chunks_exact_mut(8) {
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
    }
    out
}

/// Validate a password for VNC auth (non-empty, at most 8 bytes used).
pub fn validate_password(password: &str) -> Result<(), AuthError> {
    if password.is_empty() {
        return Err(AuthError::Failed("VNC password must not be empty".into()));
    }
    Ok(())
}

/// True when the password is longer than the 8 bytes VNC will use.
pub fn is_truncated(password: &str) -> bool {
    password.len() > MAX_PASSWORD_LEN
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_is_bit_reversed_and_zero_padded() {
        let key = vnc_des_key("abc");
        assert_eq!(key[0], b'a'.reverse_bits());
        assert_eq!(key[1], b'b'.reverse_bits());
        assert_eq!(key[2], b'c'.reverse_bits());
        assert_eq!(&key[3..], &[0, 0, 0, 0, 0]);
    }

    #[test]
    fn key_truncates_to_eight_bytes() {
        let key = vnc_des_key("abcdefghijkl");
        assert_eq!(key.len(), 8);
        assert_eq!(key[7], b'h'.reverse_bits());
        assert!(is_truncated("abcdefghijkl"));
        assert!(!is_truncated("abcdefgh"));
    }

    #[test]
    fn encrypts_deterministically() {
        let challenge = [0x11u8; 16];
        let a = encrypt_challenge("secret", &challenge);
        let b = encrypt_challenge("secret", &challenge);
        assert_eq!(a, b);
        assert_ne!(a, challenge);
        let c = encrypt_challenge("secreu", &challenge);
        assert_ne!(a, c);
    }

    #[test]
    fn known_des_vector() {
        // NIST-style check: DES(key=0, plaintext=0) is a fixed value.
        let cipher = Des::new(GenericArray::from_slice(&[0u8; 8]));
        let mut block = [0u8; 8];
        cipher.encrypt_block(GenericArray::from_mut_slice(&mut block));
        assert_eq!(block, [0x8c, 0xa6, 0x4d, 0xe9, 0xc1, 0xb1, 0x23, 0xa7]);
    }
}
