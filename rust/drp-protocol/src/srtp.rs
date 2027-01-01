// SPDX-License-Identifier: Apache-2.0
//! SRTP / SRTCP (RFC 3711): AES-256 counter mode, HMAC-SHA1-80.
//!
//! Apple Screen Sharing's Adaptive media path protects each UDP leg with
//! standard SRTP, keyed from a 46-byte master key blob:
//! `32-byte master key || 14-byte master salt`.
//!
//! - Key derivation: RFC 3711 §4.3.1, `key_derivation_rate = 0`, labels
//!   `0/1/2` → SRTP cipher key (32 B), auth key (20 B), salt (14 B);
//!   labels `3/4/5` → the SRTCP equivalents.
//! - Per-packet keystream IV: `(salt << 16) XOR (SSRC << 64) XOR (index << 16)`,
//!   `index = (ROC << 16) | seq`.
//! - 80-bit tag (10 bytes) appended per packet: HMAC-SHA1 over the protected
//!   packet concatenated with `u32_be(ROC)` (for RTP) or the packet itself (SRTCP).
//! - SRTCP appends `E || 31-bit index` before the tag.
//!
//! Verified against the RFC 3711 Appendix B.2 (AES-CM) and B.3 (key
//! derivation) test vectors.

use aes::Aes256;
use cipher::KeyInit;
use hmac::{Hmac, Mac};
use sha1::Sha1;

/// Authentication tag length: 80 bits.
pub const AUTH_TAG_LEN: usize = 10;
/// AES-256 key length.
pub const KEY_LEN: usize = 32;
/// Master salt length.
pub const SALT_LEN: usize = 14;
/// Length of the `0x1c` master key blob: 32-byte key + 14-byte salt.
pub const MASTER_KEY_LEN: usize = KEY_LEN + SALT_LEN;

type HmacSha1 = Hmac<Sha1>;

/// A 46-byte SRTP master key blob: 32-byte key then 14-byte salt.
pub type MasterKey = [u8; MASTER_KEY_LEN];

/// The `0x1c` media message extension profile and refresh bit.
pub const EXTENSION_PROFILE: u16 = 0x9301;
pub const EXTENSION_VARIES: u16 = 0x0030;
pub const EXTENSION_REFRESH: u16 = 0x0020;

/// Errors from SRTP/SRTCP processing.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SrtpError {
    #[error("not RTP version 2, or too short to be")]
    NotRtp,
    #[error("an RTCP packet")]
    Rtcp,
    #[error("the authentication tag does not match")]
    Forged,
    #[error("a duplicate, or older than a packet already received")]
    Stale,
}

/// An RTP packet's header fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpHeader {
    pub payload_type: u8,
    pub marker: bool,
    pub sequence: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    /// The Mac's mark on a refresh picture (header extension refresh bit).
    pub refresh: bool,
    /// Range of the payload within the datagram, excluding the auth tag.
    pub payload: (usize, usize),
}

/// AES counter-mode keystream from `iv`, XORed into `data`. Works with any
/// AES key size (`Aes128` for the RFC 3711 B.3 derivation vector, `Aes256` for
/// the media streams).
pub fn aes_ctr_xor<C>(cipher: &C, iv: u128, data: &mut [u8])
where
    C: cipher::BlockEncrypt + cipher::BlockSizeUser<BlockSize = cipher::consts::U16>,
{
    for (i, chunk) in data.chunks_mut(16).enumerate() {
        let mut block = cipher::generic_array::GenericArray::clone_from_slice(
            &iv.wrapping_add(i as u128).to_be_bytes(),
        );
        cipher.encrypt_block(&mut block);
        for (byte, key) in chunk.iter_mut().zip(block) {
            *byte ^= key;
        }
    }
}

/// One direction of one stream's derived session keys.
pub struct SessionKeys {
    cipher: Aes256,
    auth: [u8; 20],
    salt: u128,
}

impl SessionKeys {
    /// RFC 3711 §4.3.1 key derivation from a 46-byte master key, using
    /// `base` as the first label (0 for SRTP, 3 for SRTCP).
    pub fn derive(master: &MasterKey, base: u8) -> Self {
        let master_key: [u8; KEY_LEN] = master[..KEY_LEN].try_into().expect("46 > 32");
        let master_cipher = <Aes256 as KeyInit>::new(&master_key.into());
        let mut master_salt = [0u8; 16];
        master_salt[2..].copy_from_slice(&master[KEY_LEN..]);
        let x = u128::from_be_bytes(master_salt);
        let derive = |label: u8, n: usize| {
            let mut out = vec![0u8; n];
            aes_ctr_xor(
                &master_cipher,
                (x ^ (u128::from(label) << 48)) << 16,
                &mut out,
            );
            out
        };
        let key: [u8; KEY_LEN] = derive(base, KEY_LEN).try_into().expect("32 bytes");
        let auth: [u8; 20] = derive(base + 1, 20).try_into().expect("20 bytes");
        let mut salt = [0u8; 16];
        salt[2..].copy_from_slice(&derive(base + 2, SALT_LEN));
        Self {
            cipher: <Aes256 as KeyInit>::new(&key.into()),
            auth,
            salt: u128::from_be_bytes(salt),
        }
    }

    /// Per-packet keystream IV.
    pub fn iv(&self, ssrc: u32, index: u64) -> u128 {
        (self.salt << 16) ^ (u128::from(ssrc) << 64) ^ (u128::from(index) << 16)
    }

    /// HMAC-SHA1 truncated to 80 bits over the given parts.
    pub fn tag(&self, parts: &[&[u8]]) -> [u8; AUTH_TAG_LEN] {
        let mut mac = <HmacSha1 as Mac>::new_from_slice(&self.auth).expect("HMAC key length");
        for part in parts {
            mac.update(part);
        }
        let full = mac.finalize().into_bytes();
        full[..AUTH_TAG_LEN].try_into().expect("SHA-1 is 20 bytes")
    }
}

/// Parse the RTP header layout: returns `(payload_start, extension_profile)`.
///
/// Header: 12-byte fixed header, `4*cc` bytes of CSRCs, then (if the X bit is
/// set) a 4-byte extension header `u16 profile || u16 length_in_32bit_words`
/// followed by `length * 4` bytes of extension data.
fn rtp_layout(data: &[u8]) -> Result<(usize, Option<u16>), SrtpError> {
    if data.len() < 2 || data[0] >> 6 != 2 {
        return Err(SrtpError::NotRtp);
    }
    // RTCP is told apart first: a receiver report may be only 8 bytes.
    if (200..=207).contains(&data[1]) {
        return Err(SrtpError::Rtcp);
    }
    if data.len() < 12 {
        return Err(SrtpError::NotRtp);
    }
    let cc = usize::from(data[0] & 0x0f);
    let mut at = 12 + 4 * cc;
    let mut profile = None;
    if data[0] & 0x10 != 0 {
        if data.len() < at + 4 {
            return Err(SrtpError::NotRtp);
        }
        profile = Some(u16::from_be_bytes([data[at], data[at + 1]]));
        let words = usize::from(u16::from_be_bytes([data[at + 2], data[at + 3]]));
        at += 4 + 4 * words;
    }
    Ok((at, profile))
}

/// Length of an RTP header including CSRC list and header extension
/// (i.e. the offset where the payload starts).
pub fn rtp_header_len(data: &[u8]) -> Result<usize, SrtpError> {
    Ok(rtp_layout(data)?.0)
}

/// Parse an RTP header (tells RTCP apart first: packet types 200–207).
pub fn rtp_header(data: &[u8]) -> Result<RtpHeader, SrtpError> {
    let (at, profile) = rtp_layout(data)?;
    let refresh = profile.is_some_and(|profile| {
        profile & !EXTENSION_VARIES == EXTENSION_PROFILE && profile & EXTENSION_REFRESH != 0
    });
    if data.len() < at + AUTH_TAG_LEN {
        return Err(SrtpError::NotRtp);
    }
    Ok(RtpHeader {
        payload_type: data[1] & 0x7f,
        marker: data[1] & 0x80 != 0,
        sequence: u16::from_be_bytes([data[2], data[3]]),
        timestamp: u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
        ssrc: u32::from_be_bytes([data[8], data[9], data[10], data[11]]),
        refresh,
        payload: (at, data.len() - AUTH_TAG_LEN),
    })
}

/// One SSRC's SRTP replay window: the highest accepted packet index
/// (`ROC << 16 | sequence`) and a 64-bit mask of accepted indices below it
/// (bit 0 is the highest; bit N is highest - N).
struct ReplayWindow {
    ssrc: u32,
    highest: u64,
    mask: u64,
}

/// The receiving side of one leg's SRTP: session keys plus per-SSRC ROC state.
pub struct SrtpReceiver {
    keys: SessionKeys,
    /// The most recently heard-from SSRCs are kept (up to 4 for the four strips).
    windows: Vec<ReplayWindow>,
}

impl SrtpReceiver {
    pub fn new(master: &MasterKey) -> Self {
        Self {
            keys: SessionKeys::derive(master, 0),
            windows: Vec::with_capacity(4),
        }
    }

    /// RFC 3711 Appendix A: guess the ROC for `seq` from the last seen value.
    fn guess_roc(&self, ssrc: u32, seq: u16) -> u32 {
        let Some(w) = self.windows.iter().find(|w| w.ssrc == ssrc) else {
            return 0;
        };
        let last_seq = w.highest as u16;
        let roc = (w.highest >> 16) as u32;
        if last_seq < 0x8000 {
            if seq.wrapping_sub(last_seq) > 0x8000 && seq > last_seq {
                roc.wrapping_sub(1)
            } else {
                roc
            }
        } else if seq < last_seq.wrapping_sub(0x8000) {
            roc.wrapping_add(1)
        } else {
            roc
        }
    }

    /// Authenticate and decrypt one datagram in place, returning its header.
    /// The decrypted payload is `data[header.payload.0..header.payload.1]`.
    pub fn unprotect(&mut self, data: &mut [u8]) -> Result<RtpHeader, SrtpError> {
        let header = rtp_header(data)?;
        let roc = self.guess_roc(header.ssrc, header.sequence);
        let (end, len) = (header.payload.1, data.len());
        let tag = self.keys.tag(&[&data[..end], &roc.to_be_bytes()]);
        if tag[..] != data[end..len] {
            return Err(SrtpError::Forged);
        }
        let index = (u64::from(roc) << 16) | u64::from(header.sequence);
        let known = self.windows.iter().position(|w| w.ssrc == header.ssrc);
        match known {
            Some(at) => {
                let w = &mut self.windows[at];
                if index > w.highest {
                    let shift = index - w.highest;
                    w.mask = if shift >= 64 {
                        1
                    } else {
                        (w.mask << shift) | 1
                    };
                    w.highest = index;
                } else {
                    let age = w.highest - index;
                    if age >= 64 {
                        return Err(SrtpError::Stale);
                    }
                    let bit = 1u64 << age;
                    if w.mask & bit != 0 {
                        return Err(SrtpError::Stale);
                    }
                    w.mask |= bit;
                }
                let w = self.windows.remove(at);
                self.windows.push(w);
            }
            None => {
                if self.windows.len() == 4 {
                    self.windows.remove(0);
                }
                self.windows.push(ReplayWindow {
                    ssrc: header.ssrc,
                    highest: index,
                    mask: 1,
                });
            }
        }
        let iv = self.keys.iv(header.ssrc, index);
        aes_ctr_xor(&self.keys.cipher, iv, &mut data[header.payload.0..end]);
        Ok(header)
    }
}

/// The sending side of one SRTP stream: encrypts payloads and appends the tag.
pub struct SrtpSender {
    keys: SessionKeys,
    ssrc: u32,
    index: u64,
}

impl SrtpSender {
    /// `ssrc` is the sender's SSRC (written into the RTP header by the caller).
    pub fn new(master: &MasterKey, ssrc: u32) -> Self {
        Self {
            keys: SessionKeys::derive(master, 0),
            ssrc,
            index: 0,
        }
    }

    /// Protect an RTP packet in place: encrypt the payload from `payload_start`
    /// to the end, then append the 10-byte tag over the packet plus ROC.
    ///
    /// `sequence` is the RTP sequence number (used to build the packet index).
    pub fn protect(
        &mut self,
        packet: &mut Vec<u8>,
        sequence: u16,
        payload_start: usize,
    ) -> Result<(), SrtpError> {
        let roc = (self.index >> 16) as u32;
        let index = (u64::from(roc) << 16) | u64::from(sequence);
        let iv = self.keys.iv(self.ssrc, index);
        aes_ctr_xor(&self.keys.cipher, iv, &mut packet[payload_start..]);
        let tag = self.keys.tag(&[packet, &roc.to_be_bytes()]);
        packet.extend_from_slice(&tag);
        self.index = index + 1;
        Ok(())
    }
}

/// The sending side of one SRTCP stream (all packets encrypted, E = 1).
pub struct SrtcpSender {
    keys: SessionKeys,
    index: u32,
}

impl SrtcpSender {
    pub fn new(master: &MasterKey) -> Self {
        Self {
            keys: SessionKeys::derive(master, 3),
            index: 0,
        }
    }

    /// Protect an RTCP `report`: first 8 bytes in the clear, the rest
    /// encrypted, then `E || index` and the tag over all of it.
    pub fn protect(&mut self, report: &[u8]) -> Vec<u8> {
        debug_assert!(report.len() >= 8, "an RTCP packet has an eight-byte header");
        let ssrc = u32::from_be_bytes([report[4], report[5], report[6], report[7]]);
        let mut out = report.to_vec();
        let iv = self.keys.iv(ssrc, u64::from(self.index));
        aes_ctr_xor(&self.keys.cipher, iv, &mut out[8..]);
        out.extend_from_slice(&(0x8000_0000 | self.index).to_be_bytes());
        let tag = self.keys.tag(&[&out]);
        out.extend_from_slice(&tag);
        self.index = (self.index + 1) & 0x7fff_ffff;
        out
    }
}

/// The receiving side of one SRTCP stream: authenticates the Mac's reports.
pub struct SrtcpReceiver {
    keys: SessionKeys,
    last: std::collections::HashMap<u32, u32>,
}

impl SrtcpReceiver {
    pub fn new(master: &MasterKey) -> Self {
        Self {
            keys: SessionKeys::derive(master, 3),
            last: std::collections::HashMap::new(),
        }
    }

    /// Whether `data` is an authentic, newer SRTCP report.
    pub fn authenticate(&mut self, data: &[u8]) -> Result<(), SrtpError> {
        if data.len() < 8 + 4 + AUTH_TAG_LEN || data[0] >> 6 != 2 {
            return Err(SrtpError::NotRtp);
        }
        let end = data.len() - AUTH_TAG_LEN;
        if self.keys.tag(&[&data[..end]])[..] != data[end..] {
            return Err(SrtpError::Forged);
        }
        let ssrc = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
        let index =
            u32::from_be_bytes([data[end - 4], data[end - 3], data[end - 2], data[end - 1]])
                & 0x7fff_ffff;
        if self.last.get(&ssrc).is_some_and(|&last| index <= last) {
            return Err(SrtpError::Stale);
        }
        self.last.insert(ssrc, index);
        Ok(())
    }
}

/// RTCP packet types.
pub const RTCP_SENDER_REPORT: u8 = 200;
pub const RTCP_RECEIVER_REPORT: u8 = 201;
pub const RTCP_SDES: u8 = 202;
pub const RTCP_APP: u8 = 204;
pub const RTCP_RTPFB: u8 = 205;
pub const RTCP_PSFB: u8 = 206;

/// An RTCP receiver report with no report blocks from `ssrc`.
pub fn rtcp_receiver_report(ssrc: u32) -> [u8; 8] {
    let mut report = [0x80, RTCP_RECEIVER_REPORT, 0, 1, 0, 0, 0, 0];
    report[4..].copy_from_slice(&ssrc.to_be_bytes());
    report
}

/// An RTCP APP packet named 5 carrying `picture` (AVConference reference ack).
pub fn rtcp_reference_ack(ssrc: u32, picture: u32) -> [u8; 16] {
    let mut ack = [0x80, RTCP_APP, 0, 3, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 0];
    ack[4..8].copy_from_slice(&ssrc.to_be_bytes());
    ack[12..].copy_from_slice(&picture.to_be_bytes());
    ack
}

/// A Picture Loss Indication (RFC 4585 §6.3.1) from `ssrc` about `media_ssrc`.
pub fn rtcp_pli(ssrc: u32, media_ssrc: u32) -> [u8; 12] {
    let mut pli = [0x81, RTCP_PSFB, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0];
    pli[4..8].copy_from_slice(&ssrc.to_be_bytes());
    pli[8..12].copy_from_slice(&media_ssrc.to_be_bytes());
    pli
}

/// AVConference's refresh request (PSFB format 2) carrying the stream size.
pub fn rtcp_refresh(ssrc: u32, media_ssrc: u32, size: (u16, u16)) -> [u8; 16] {
    let mut refresh = [0x82, RTCP_PSFB, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    refresh[4..8].copy_from_slice(&ssrc.to_be_bytes());
    refresh[8..12].copy_from_slice(&media_ssrc.to_be_bytes());
    refresh[12..14].copy_from_slice(&size.0.to_be_bytes());
    refresh[14..].copy_from_slice(&size.1.to_be_bytes());
    refresh
}

#[cfg(test)]
mod tests {
    use super::*;
    use cipher::KeyInit;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc3711_b2_aes_cm_keystream() {
        // RFC 3711 Appendix B.2: Session Key 2B7E151628AED2A6ABF7158809CF4F3C,
        // ROC 0, seq 0, SSRC 0, session salt F0F1..FD0000.
        let key: [u8; 16] = unhex("2B7E151628AED2A6ABF7158809CF4F3C")
            .try_into()
            .unwrap();
        let cipher = <aes::Aes128 as KeyInit>::new(&key.into());
        let iv = u128::from_be_bytes(
            unhex("F0F1F2F3F4F5F6F7F8F9FAFBFCFD0000")
                .try_into()
                .unwrap(),
        );
        let mut data = vec![0u8; 48];
        aes_ctr_xor(&cipher, iv, &mut data);
        assert_eq!(
            data,
            unhex(
                "E03EAD0935C95E80E166B16DD92B4EB4D23513162B02D0F72A43A2FE4A5F97AB41E95B3BB0A2E8DD477901E4FCA894C0"
            )
        );
    }

    #[test]
    fn rfc3711_b3_key_derivation() {
        // RFC 3711 Appendix B.3: AES-128 master key/salt, kdr = 0.
        // cipher key (label 0), auth key (label 1), cipher salt (label 2).
        let master_key: [u8; 16] = unhex("E1F97A0D3E018BE0D64FA32C06DE4139")
            .try_into()
            .unwrap();
        let master_salt: [u8; 14] = unhex("0EC675AD498AFEEBB6960B3AABE6").try_into().unwrap();
        let cipher = <aes::Aes128 as KeyInit>::new(&master_key.into());
        let mut salt_block = [0u8; 16];
        salt_block[2..].copy_from_slice(&master_salt);
        let x = u128::from_be_bytes(salt_block);
        let derive = |label: u8, n: usize| {
            let mut out = vec![0u8; n];
            aes_ctr_xor(&cipher, (x ^ (u128::from(label) << 48)) << 16, &mut out);
            out
        };
        assert_eq!(derive(0, 16), unhex("C61E7A93744F39EE10734AFE3FF7A087"));
        assert_eq!(derive(2, 14), unhex("30CBBC08863D8C85D49DB34A9AE1"));
        assert_eq!(
            derive(1, 94),
            unhex(
                "CEBE321F6FF7716B6FD4AB49AF256A156D38BAA48F0A0ACF3C34E2359E6CDBCEE049646C43D9327AD175578EF72270986371C10C9A369AC2F94A8C5FBCDDDC256D6E919A48B610EF17C2041E474035766B68642C59BBFC2F34DB60DBDFB2"
            )
        );
    }

    #[test]
    fn master_key_blob_split() {
        // 46-byte blob: 32-byte key || 14-byte salt.
        let mut blob = [0u8; MASTER_KEY_LEN];
        for (i, b) in blob.iter_mut().enumerate() {
            *b = i as u8;
        }
        let keys = SessionKeys::derive(&blob, 0);
        // Just ensure derivation runs and produces a deterministic IV.
        let iv1 = keys.iv(0x11223344, 0x0001_0001);
        let iv2 = keys.iv(0x11223344, 0x0001_0002);
        assert_ne!(iv1, iv2);
        // Deterministic across calls.
        let keys2 = SessionKeys::derive(&blob, 0);
        assert_eq!(iv1, keys2.iv(0x11223344, 0x0001_0001));
    }

    #[test]
    fn srtp_roundtrip_between_receiver_and_sender() {
        // Build a synthetic SRTP packet with the sender-side keys and check the
        // receiver authenticates and decrypts it.
        let master: MasterKey = [0x42u8; MASTER_KEY_LEN];
        let sender_keys = SessionKeys::derive(&master, 0);
        let mut receiver = SrtpReceiver::new(&master);

        // RTP header: V=2, PT=100, seq=1, ts=1000, ssrc=0x01020304
        let mut pkt = Vec::new();
        pkt.push(0x80);
        pkt.push(100);
        pkt.extend_from_slice(&1u16.to_be_bytes());
        pkt.extend_from_slice(&1000u32.to_be_bytes());
        pkt.extend_from_slice(&0x01020304u32.to_be_bytes());
        let plaintext = b"hello hevc";
        let payload_start = pkt.len();
        pkt.extend_from_slice(plaintext);

        // Encrypt payload with the sender's derived keys.
        let roc = 0u32;
        let index = (u64::from(roc) << 16) | 1;
        let iv = sender_keys.iv(0x01020304, index);
        aes_ctr_xor(&sender_keys.cipher, iv, &mut pkt[payload_start..]);
        let tag = sender_keys.tag(&[&pkt, &roc.to_be_bytes()]);
        pkt.extend_from_slice(&tag);

        // Receiver authenticates and decrypts in place.
        let mut replay = pkt.clone();
        let header = receiver.unprotect(&mut pkt).expect("unprotect");
        assert_eq!(header.payload_type, 100);
        assert_eq!(header.sequence, 1);
        assert_eq!(header.ssrc, 0x01020304);
        assert_eq!(&pkt[header.payload.0..header.payload.1], plaintext);

        // Replaying the same packet is stale.
        assert_eq!(receiver.unprotect(&mut replay), Err(SrtpError::Stale));
    }

    #[test]
    fn srtp_forged_packet_is_rejected() {
        let master: MasterKey = [0x42u8; MASTER_KEY_LEN];
        let sender_keys = SessionKeys::derive(&master, 0);
        let mut receiver = SrtpReceiver::new(&master);
        let mut pkt = vec![0x80, 100, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1];
        pkt.extend_from_slice(b"data");
        let tag = sender_keys.tag(&[&pkt, &0u32.to_be_bytes()]);
        pkt.extend_from_slice(&tag);
        pkt[12] ^= 0x01;
        assert_eq!(receiver.unprotect(&mut pkt), Err(SrtpError::Forged));
    }

    fn srtp_packet(master: &MasterKey, ssrc: u32, seq: u16, payload: &[u8]) -> Vec<u8> {
        let keys = SessionKeys::derive(master, 0);
        let mut pkt = vec![0x80, 100];
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&1000u32.to_be_bytes());
        pkt.extend_from_slice(&ssrc.to_be_bytes());
        let payload_start = pkt.len();
        pkt.extend_from_slice(payload);
        let roc = 0u32;
        let index = u64::from(seq);
        let iv = keys.iv(ssrc, index);
        aes_ctr_xor(&keys.cipher, iv, &mut pkt[payload_start..]);
        let tag = keys.tag(&[&pkt, &roc.to_be_bytes()]);
        pkt.extend_from_slice(&tag);
        pkt
    }

    #[test]
    fn srtp_accepts_reordered_packets_within_the_replay_window() {
        let master: MasterKey = [0x42u8; MASTER_KEY_LEN];
        let mut receiver = SrtpReceiver::new(&master);
        let mut p10 = srtp_packet(&master, 7, 10, b"a");
        let mut p12 = srtp_packet(&master, 7, 12, b"c");
        let mut p11 = srtp_packet(&master, 7, 11, b"b");
        let mut dup11 = p11.clone();
        let mut old9 = srtp_packet(&master, 7, 9, b"z");

        assert_eq!(receiver.unprotect(&mut p10).unwrap().sequence, 10);
        assert_eq!(receiver.unprotect(&mut p12).unwrap().sequence, 12);
        let h = receiver.unprotect(&mut p11).expect("out of order accepted");
        assert_eq!(h.sequence, 11);
        assert_eq!(&p11[h.payload.0..h.payload.1], b"b");
        assert_eq!(receiver.unprotect(&mut dup11), Err(SrtpError::Stale));

        // An old packet still inside the 64-packet window is accepted once.
        let h = receiver.unprotect(&mut old9).expect("within window");
        assert_eq!(h.sequence, 9);
        assert_eq!(&old9[h.payload.0..h.payload.1], b"z");

        // Jumping far ahead narrows the window: much older packets are stale.
        let mut p200 = srtp_packet(&master, 7, 200, b"x");
        receiver.unprotect(&mut p200).expect("jump ahead");
        let mut p100 = srtp_packet(&master, 7, 100, b"y");
        assert_eq!(receiver.unprotect(&mut p100), Err(SrtpError::Stale));
    }

    #[test]
    fn srtcp_roundtrip() {
        let master: MasterKey = [0x24u8; MASTER_KEY_LEN];
        let mut sender = SrtcpSender::new(&master);
        let mut receiver = SrtcpReceiver::new(&master);
        let report = rtcp_receiver_report(0x01020304);
        let protected = sender.protect(&report);
        receiver.authenticate(&protected).expect("authentic");
        assert_eq!(receiver.authenticate(&protected), Err(SrtpError::Stale));
        // Tampering fails.
        let mut tampered = sender.protect(&report);
        let n = tampered.len();
        tampered[n - 12] ^= 0x01;
        assert_eq!(receiver.authenticate(&tampered), Err(SrtpError::Forged));
    }

    #[test]
    fn rtcp_helpers_have_expected_layout() {
        assert_eq!(
            rtcp_receiver_report(0x01020304),
            [0x80, 201, 0, 1, 1, 2, 3, 4]
        );
        let pli = rtcp_pli(0x11111111, 0x22222222);
        assert_eq!(pli[0], 0x81);
        assert_eq!(pli[1], 206);
        assert_eq!(&pli[4..8], &0x11111111u32.to_be_bytes());
        assert_eq!(&pli[8..12], &0x22222222u32.to_be_bytes());
        let ack = rtcp_reference_ack(0x11111111, 0xdeadbeef);
        assert_eq!(ack[1], 204);
        assert_eq!(&ack[11..12], &[5]);
        assert_eq!(&ack[12..16], &0xdeadbeefu32.to_be_bytes());
        let refresh = rtcp_refresh(1, 2, (1920, 1080));
        assert_eq!(refresh[0], 0x82);
        assert_eq!(refresh[1], 206);
        assert_eq!(&refresh[12..16], &[0x07, 0x80, 0x04, 0x38]);
    }

    #[test]
    fn rtp_header_detects_rtcp_and_extension_refresh() {
        // RTCP packet is reported as Rtcp.
        let rr = rtcp_receiver_report(1);
        assert_eq!(rtp_header(&rr), Err(SrtpError::Rtcp));
        // Too short.
        assert_eq!(rtp_header(&[0x80, 100]), Err(SrtpError::NotRtp));
        // Header with extension profile 0x9331 (refresh bit set) + 10-byte tag.
        let mut pkt = vec![0x90, 100, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1];
        pkt.extend_from_slice(&0x9331u16.to_be_bytes());
        pkt.extend_from_slice(&0u16.to_be_bytes()); // 0 words
        pkt.extend_from_slice(&[0u8; 10]); // auth tag
        let h = rtp_header(&pkt).unwrap();
        assert!(h.refresh);
        assert_eq!(h.payload, (16, 16));
    }

    #[test]
    fn rtp_header_with_nonzero_extension_data() {
        // Regression: the extension length must be read from the extension
        // header (profile || words), not from the end of the extension data.
        // A 2-word (8-byte) extension whose data is not zero used to make
        // the old parser underflow and panic.
        let mut pkt = vec![0x90, 100, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1];
        pkt.extend_from_slice(&0x9331u16.to_be_bytes()); // profile (refresh bit)
        pkt.extend_from_slice(&2u16.to_be_bytes()); // 2 words = 8 bytes of data
        pkt.extend_from_slice(&[0xff; 8]); // extension data
        pkt.extend_from_slice(&[0u8; AUTH_TAG_LEN]);
        let h = rtp_header(&pkt).unwrap();
        assert!(h.refresh);
        assert_eq!(h.payload.0, 12 + 4 + 8);
        assert_eq!(h.payload.1, 12 + 4 + 8);

        // A non-refresh profile with data.
        let mut pkt2 = vec![0x90, 100, 0, 2, 0, 0, 0, 2, 0, 0, 0, 2];
        pkt2.extend_from_slice(&0x9301u16.to_be_bytes());
        pkt2.extend_from_slice(&3u16.to_be_bytes());
        pkt2.extend_from_slice(&[0xab; 12]);
        pkt2.extend_from_slice(&[0u8; AUTH_TAG_LEN]);
        let h2 = rtp_header(&pkt2).unwrap();
        assert!(!h2.refresh);
        assert_eq!(h2.payload.0, 12 + 4 + 12);
    }
}
