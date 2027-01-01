// SPDX-License-Identifier: Apache-2.0
//! Adaptive media payload handling: HEVC over RTP (Apple's RFC 7798 variant
//! with decoding-order numbers), AAC-ELD frames, and media negotiation
//! message parsing.
//!
//! HEVC RTP (Apple variant):
//! - Single NAL: 2-byte NAL header, 2-byte DONL, then payload.
//! - Aggregation Packet (type 48): 2-byte header, one 2-byte DONL, then
//!   `[u16 size][NAL]` units (no per-unit DOND).
//! - Fragmentation Unit (type 49): 2-byte header, 1-byte FU header, 2-byte DONL
//!   in **every** fragment; the original NAL header is rebuilt from the FU header
//!   on the start fragment.
//!
//! The output is length-prefixed NAL units (Annex B → length-prefixed), ready
//! for VideoToolbox (`CMVideoFormatDescriptionCreateFromHEVCParameterSets` /
//! `CMSampleBuffer` with length-prefixed NAL units).
//!
//! AAC-ELD (RTP payload type 101): 48 kHz stereo, one 480-sample access unit per
//! RTP packet (10 ms). AudioSpecificConfig `F8 E6 50 00` (object type 39, 48 kHz,
//! stereo, 480-sample frames).

use crate::srtp::RtpHeader;

/// Cap on a reassembled HEVC access unit; a broken stream must not grow the
/// depacketizer buffers without bound.
const MAX_ACCESS_UNIT_BYTES: usize = 32 * 1024 * 1024;
/// Cap on a single fragmented NAL unit.
const MAX_FRAGMENT_BYTES: usize = 16 * 1024 * 1024;

/// RTP payload type for HEVC video.
pub const PAYLOAD_HEVC: u8 = 100;
/// RTP payload type for AAC-ELD audio.
pub const PAYLOAD_AAC_ELD: u8 = 101;

/// HEVC NAL unit types.
pub const NAL_IDR_W_RADL: u8 = 19;
pub const NAL_IDR_N_LP: u8 = 20;
pub const NAL_VPS: u8 = 32;
pub const NAL_SPS: u8 = 33;
pub const NAL_PPS: u8 = 34;
pub const NAL_AP: u8 = 48;
pub const NAL_FU: u8 = 49;

/// AAC-ELD AudioSpecificConfig (object type 39, 48 kHz, stereo, 480-sample frames).
pub const AAC_ELD_AUDIO_SPECIFIC_CONFIG: [u8; 4] = [0xF8, 0xE6, 0x50, 0x00];
/// AAC-ELD sample rate.
pub const AAC_ELD_SAMPLE_RATE: u32 = 48_000;
/// Samples per AAC-ELD access unit (10 ms at 48 kHz).
pub const AAC_ELD_FRAME_SAMPLES: u32 = 480;
/// AAC-ELD channels.
pub const AAC_ELD_CHANNELS: u8 = 2;

/// HEVC NAL unit type of a two-byte NAL header's first byte.
pub fn nal_type(first: u8) -> u8 {
    (first >> 1) & 0x3f
}

/// True when `nal` starts a picture a decoder can start from (IRAP: 16..=23).
pub fn is_irap(nal: &[u8]) -> bool {
    !nal.is_empty() && (16..=23).contains(&nal_type(nal[0]))
}

/// True when `nal` is a parameter set (VPS/SPS/PPS: 32..=34).
pub fn is_parameter_set(nal: &[u8]) -> bool {
    !nal.is_empty() && (32..=34).contains(&nal_type(nal[0]))
}

/// One decoded RTP packet's media payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaPayload {
    /// A complete NAL unit (length-prefixed by the caller) ready for the decoder.
    Nal(Vec<u8>),
    /// Nothing complete yet (a fragment was buffered).
    Pending,
    /// The packet was lost or out of order; drop until the next IRAP.
    Lost,
}

/// Reassembles HEVC NAL units from RTP payloads in Apple's DONL layout.
#[derive(Default)]
pub struct HevcDepacketizer {
    /// (SSRC, next expected sequence number). RTP sequence numbers are per
    /// SSRC; a change of SSRC starts a fresh sequence space (not a loss).
    next_sequence: Option<(u32, u16)>,
    timestamp: Option<u32>,
    fragment: Option<Vec<u8>>,
    /// Decoding-order number of the picture in flight.
    pub don: Option<u16>,
    /// NAL units of the current access unit.
    unit: Vec<Vec<u8>>,
    damaged: bool,
    /// Whether payloads carry a DONL (Apple's strip mode always does).
    donl: bool,
}

impl HevcDepacketizer {
    /// A depacketizer for a stream whose RTP payloads carry a 2-byte DONL
    /// after the payload header (Apple's four-strip High Performance stream).
    pub fn new() -> Self {
        Self {
            donl: true,
            ..Self::default()
        }
    }

    /// A depacketizer for stock RFC 7798 payloads (no DONL).
    pub fn without_donl() -> Self {
        Self {
            donl: false,
            ..Self::default()
        }
    }

    /// True when the picture in flight was damaged by a loss.
    pub fn is_damaged(&self) -> bool {
        self.damaged
    }

    /// Push one RTP payload (already SRTP-decrypted) with its header.
    ///
    /// Returns the completed access unit (a list of NAL units) when the marker
    /// bit ends a picture.
    pub fn push(&mut self, header: &RtpHeader, payload: &[u8]) -> PushResult {
        let mut lost = false;
        match self.next_sequence {
            Some((ssrc, expected)) if ssrc == header.ssrc => {
                let ahead = header.sequence.wrapping_sub(expected);
                if ahead >= 0x8000 {
                    // Duplicate or late packet.
                    return PushResult::Ignored;
                }
                lost = ahead != 0;
            }
            Some((ssrc, _)) if ssrc != header.ssrc => {
                // A different SSRC (e.g. the next strip or a new stream):
                // its sequence space is independent, so do not count a loss.
                // Flush any partial picture from the previous SSRC.
                if !self.unit.is_empty() || self.fragment.is_some() {
                    self.damaged = true;
                }
                self.fragment = None;
            }
            Some(_) | None => {}
        }
        self.next_sequence = Some((header.ssrc, header.sequence.wrapping_add(1)));

        if self.timestamp.is_some_and(|ts| ts != header.timestamp) && !self.unit.is_empty() {
            // The previous picture's last packet never came.
            self.damaged = true;
            self.unit.clear();
            self.fragment = None;
        }
        if self.timestamp.is_some_and(|ts| ts != header.timestamp) {
            self.don = None;
        }
        self.damaged |= lost;
        self.timestamp = Some(header.timestamp);
        self.parse(payload);

        if header.marker {
            let unit = std::mem::take(&mut self.unit);
            let damaged = self.damaged;
            self.damaged = false;
            self.fragment = None;
            if damaged {
                PushResult::Lost
            } else {
                PushResult::Unit(unit)
            }
        } else {
            PushResult::Pending
        }
    }

    fn parse(&mut self, payload: &[u8]) {
        if payload.len() < 2 {
            self.damaged = true;
            return;
        }
        let kind = nal_type(payload[0]);
        let body = if kind == NAL_FU { 3 } else { 2 };
        let numbered = if self.donl { 2 } else { 0 };
        if payload.len() < body + numbered {
            self.damaged = true;
            return;
        }
        if self.donl {
            let don = u16::from_be_bytes([payload[body], payload[body + 1]]);
            self.don.get_or_insert(don);
        }
        let rest = &payload[body + numbered..];
        match kind {
            NAL_AP => {
                let mut rest = rest;
                while rest.len() >= 2 {
                    let size = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
                    if size < 2 || rest.len() < 2 + size {
                        self.damaged = true;
                        return;
                    }
                    if self.unit_bytes().saturating_add(size) > MAX_ACCESS_UNIT_BYTES {
                        self.damaged = true;
                        self.unit.clear();
                        self.fragment = None;
                        return;
                    }
                    self.unit.push(rest[2..2 + size].to_vec());
                    rest = &rest[2 + size..];
                }
            }
            NAL_FU => {
                let fu = payload[2];
                let (start, end, kind) = (fu & 0x80 != 0, fu & 0x40 != 0, fu & 0x3f);
                if start {
                    if rest.len().saturating_add(2) > MAX_FRAGMENT_BYTES
                        || self.unit_bytes().saturating_add(rest.len() + 2) > MAX_ACCESS_UNIT_BYTES
                    {
                        self.damaged = true;
                        self.fragment = None;
                        return;
                    }
                    let mut nal = vec![(payload[0] & 0x81) | (kind << 1), payload[1]];
                    nal.extend_from_slice(rest);
                    self.fragment = Some(nal);
                } else if self.fragment.is_some() {
                    let too_big = self.fragment.as_ref().is_some_and(|nal| {
                        nal.len().saturating_add(rest.len()) > MAX_FRAGMENT_BYTES
                    });
                    if too_big {
                        self.damaged = true;
                        self.fragment = None;
                        return;
                    }
                    if let Some(nal) = self.fragment.as_mut() {
                        nal.extend_from_slice(rest);
                    }
                } else {
                    self.damaged = true;
                    return;
                }
                if end && let Some(nal) = self.fragment.take() {
                    if self.unit_bytes().saturating_add(nal.len()) > MAX_ACCESS_UNIT_BYTES {
                        self.damaged = true;
                        self.unit.clear();
                    } else {
                        self.unit.push(nal);
                    }
                }
            }
            _ => {
                if self.unit_bytes().saturating_add(2 + rest.len()) > MAX_ACCESS_UNIT_BYTES {
                    self.damaged = true;
                    self.unit.clear();
                    return;
                }
                let mut nal = payload[..2].to_vec();
                nal.extend_from_slice(rest);
                self.unit.push(nal);
            }
        }
    }

    fn unit_bytes(&self) -> usize {
        self.unit.iter().map(Vec::len).sum()
    }
}

/// Result of pushing one RTP packet into [`HevcDepacketizer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushResult {
    /// A complete access unit: NAL units in decoding order.
    Unit(Vec<Vec<u8>>),
    /// Not the last packet of the picture yet.
    Pending,
    /// The picture was damaged by a loss.
    Lost,
    /// A duplicate or late packet, ignored.
    Ignored,
}

/// A small reorder buffer for out-of-order RTP packets.
///
/// UDP datagrams can arrive out of order; the depacketizer treats a sequence
/// gap as a loss. This buffer holds packets per SSRC and releases them in
/// sequence order. If a gap persists for more than `max_wait` buffered
/// packets, the buffer gives up on the missing packet and releases the next
/// packet it has, letting the depacketizer mark the loss.
struct ReorderStream {
    ssrc: u32,
    expected: u16,
    pending: Vec<(RtpHeader, Vec<u8>)>,
}

pub struct ReorderBuffer {
    streams: Vec<ReorderStream>,
    max_wait: u16,
}

impl Default for ReorderBuffer {
    fn default() -> Self {
        Self::new(8)
    }
}

impl ReorderBuffer {
    pub fn new(max_wait: usize) -> Self {
        Self {
            streams: Vec::new(),
            max_wait: max_wait.clamp(1, u16::MAX as usize) as u16,
        }
    }

    /// Insert one packet and return every packet now ready to decode, in
    /// sequence order for its SSRC.
    pub fn push(&mut self, header: RtpHeader, payload: Vec<u8>) -> Vec<(RtpHeader, Vec<u8>)> {
        let idx = match self.streams.iter().position(|s| s.ssrc == header.ssrc) {
            Some(i) => i,
            None => {
                if self.streams.len() == 8 {
                    self.streams.remove(0);
                }
                self.streams.push(ReorderStream {
                    ssrc: header.ssrc,
                    expected: header.sequence,
                    pending: Vec::new(),
                });
                self.streams.len() - 1
            }
        };
        let max_wait = usize::from(self.max_wait);
        let st = &mut self.streams[idx];
        let ahead = header.sequence.wrapping_sub(st.expected);
        if ahead >= 0x8000 {
            // Duplicate or older than a packet already released.
            return Vec::new();
        }
        if st
            .pending
            .iter()
            .any(|(h, _)| h.sequence == header.sequence)
        {
            return Vec::new();
        }
        st.pending.push((header, payload));

        let mut ready = Vec::new();
        loop {
            if let Some(pos) = st
                .pending
                .iter()
                .position(|(h, _)| h.sequence == st.expected)
            {
                let packet = st.pending.remove(pos);
                st.expected = st.expected.wrapping_add(1);
                ready.push(packet);
                continue;
            }
            if st.pending.len() > max_wait {
                let pos = st
                    .pending
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, (h, _))| h.sequence.wrapping_sub(st.expected))
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                let packet = st.pending.remove(pos);
                st.expected = packet.0.sequence.wrapping_add(1);
                ready.push(packet);
                continue;
            }
            break;
        }
        ready
    }
}

/// Convert NAL units into the length-prefixed form VideoToolbox expects:
/// each NAL unit preceded by its 4-byte big-endian length.
pub fn length_prefix(nals: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = nals.iter().map(|n| 4 + n.len()).sum();
    let mut out = Vec::with_capacity(total);
    for nal in nals {
        out.extend_from_slice(&(nal.len() as u32).to_be_bytes());
        out.extend_from_slice(nal);
    }
    out
}

/// The VPS, SPS and PPS NAL units found in an access unit.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParameterSets {
    pub vps: Option<Vec<u8>>,
    pub sps: Option<Vec<u8>>,
    pub pps: Option<Vec<u8>>,
}

/// Extract parameter sets (VPS/SPS/PPS) from an access unit.
pub fn parameter_sets(nals: &[Vec<u8>]) -> ParameterSets {
    let mut sets = ParameterSets::default();
    for nal in nals {
        if nal.is_empty() {
            continue;
        }
        match nal_type(nal[0]) {
            NAL_VPS => sets.vps = Some(nal.clone()),
            NAL_SPS => sets.sps = Some(nal.clone()),
            NAL_PPS => sets.pps = Some(nal.clone()),
            _ => {}
        }
    }
    sets
}

/// True when an access unit contains an IRAP picture (IDR) — a decoder reset point.
pub fn has_irap(nals: &[Vec<u8>]) -> bool {
    nals.iter().any(|n| is_irap(n))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(seq: u16, ts: u32, marker: bool) -> RtpHeader {
        RtpHeader {
            payload_type: PAYLOAD_HEVC,
            marker,
            sequence: seq,
            timestamp: ts,
            ssrc: 0x01020304,
            refresh: false,
            payload: (12, 0),
        }
    }

    /// A single-NAL HEVC payload in Apple's DONL layout: 2-byte NAL header,
    /// 2-byte DONL, then the NAL body.
    fn single_nal(nal_type: u8, don: u16, body: &[u8]) -> Vec<u8> {
        let mut v = vec![nal_type << 1, 0x01];
        v.extend_from_slice(&don.to_be_bytes());
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn single_nal_with_donl_is_stripped() {
        let mut d = HevcDepacketizer::new();
        let payload = single_nal(NAL_IDR_W_RADL, 5, &[0xaa, 0xbb, 0xcc]);
        let r = d.push(&header(1, 1000, true), &payload);
        assert_eq!(
            r,
            PushResult::Unit(vec![vec![NAL_IDR_W_RADL << 1, 0x01, 0xaa, 0xbb, 0xcc]])
        );
        assert_eq!(d.don, Some(5));
        assert!(has_irap(&match r {
            PushResult::Unit(nals) => nals,
            _ => unreachable!(),
        }));
    }

    #[test]
    fn aggregation_packet_has_one_donl_and_no_dond() {
        let mut d = HevcDepacketizer::new();
        // AP header (type 48), then one DONL, then [u16 size][NAL] units.
        let nal1 = vec![NAL_VPS << 1, 0x01, 0x11, 0x22];
        let nal2 = vec![NAL_SPS << 1, 0x01, 0x33, 0x44];
        let mut payload = vec![NAL_AP << 1, 0x01];
        payload.extend_from_slice(&7u16.to_be_bytes()); // DONL
        payload.extend_from_slice(&(nal1.len() as u16).to_be_bytes());
        payload.extend_from_slice(&nal1);
        payload.extend_from_slice(&(nal2.len() as u16).to_be_bytes());
        payload.extend_from_slice(&nal2);

        let r = d.push(&header(1, 1000, true), &payload);
        assert_eq!(r, PushResult::Unit(vec![nal1.clone(), nal2.clone()]));
        let sets = parameter_sets(&[nal1, nal2]);
        assert!(sets.vps.is_some());
        assert!(sets.sps.is_some());
        assert!(sets.pps.is_none());
    }

    #[test]
    fn fragmentation_unit_has_donl_in_every_fragment() {
        let mut d = HevcDepacketizer::new();
        let fu_type = NAL_IDR_W_RADL;
        // Start fragment: FU header with S bit set, type in low 6 bits.
        let mut start = vec![NAL_FU << 1, 0x01, 0x80 | fu_type];
        start.extend_from_slice(&9u16.to_be_bytes()); // DONL
        start.extend_from_slice(&[0xaa, 0xbb]);
        let r = d.push(&header(1, 1000, false), &start);
        assert_eq!(r, PushResult::Pending);

        // Middle fragment: no S/E.
        let mut middle = vec![NAL_FU << 1, 0x01, fu_type];
        middle.extend_from_slice(&9u16.to_be_bytes()); // DONL in every fragment
        middle.extend_from_slice(&[0xcc]);
        assert_eq!(
            d.push(&header(2, 1000, false), &middle),
            PushResult::Pending
        );

        // End fragment: E bit set.
        let mut end = vec![NAL_FU << 1, 0x01, 0x40 | fu_type];
        end.extend_from_slice(&9u16.to_be_bytes());
        end.extend_from_slice(&[0xdd]);
        let r = d.push(&header(3, 1000, true), &end);
        assert_eq!(
            r,
            PushResult::Unit(vec![vec![fu_type << 1, 0x01, 0xaa, 0xbb, 0xcc, 0xdd]])
        );
    }

    #[test]
    fn sequence_gap_marks_picture_lost() {
        let mut d = HevcDepacketizer::new();
        let p1 = single_nal(NAL_SPS, 1, &[1, 2]);
        assert!(matches!(
            d.push(&header(1, 1000, false), &p1),
            PushResult::Pending
        ));
        // seq 2 missing; seq 3 arrives with marker → damaged picture is Lost.
        let p3 = single_nal(NAL_PPS, 1, &[3, 4]);
        let r = d.push(&header(3, 1000, true), &p3);
        assert_eq!(r, PushResult::Lost);
        // Next clean picture works again.
        let p4 = single_nal(NAL_IDR_W_RADL, 2, &[5, 6]);
        let r = d.push(&header(4, 2000, true), &p4);
        assert!(matches!(r, PushResult::Unit(_)));
    }

    #[test]
    fn duplicate_packet_is_ignored() {
        let mut d = HevcDepacketizer::new();
        let p1 = single_nal(NAL_SPS, 1, &[1, 2]);
        assert!(matches!(
            d.push(&header(5, 1000, true), &p1),
            PushResult::Unit(_)
        ));
        assert_eq!(d.push(&header(5, 1000, true), &p1), PushResult::Ignored);
        assert_eq!(d.push(&header(4, 1000, true), &p1), PushResult::Ignored);
    }

    #[test]
    fn length_prefix_and_parameter_sets() {
        let vps = vec![NAL_VPS << 1, 0x01, 0xaa];
        let sps = vec![NAL_SPS << 1, 0x01, 0xbb];
        let pps = vec![NAL_PPS << 1, 0x01, 0xcc];
        let nals = vec![vps.clone(), sps.clone(), pps.clone()];
        let lp = length_prefix(&nals);
        assert_eq!(lp.len(), (4 + 3) * 3);
        assert_eq!(&lp[..4], &3u32.to_be_bytes());
        assert_eq!(&lp[4..7], &vps[..]);
        let sets = parameter_sets(&nals);
        assert_eq!(sets.vps, Some(vps));
        assert_eq!(sets.sps, Some(sps));
        assert_eq!(sets.pps, Some(pps));
    }

    #[test]
    fn aac_eld_constants() {
        assert_eq!(AAC_ELD_AUDIO_SPECIFIC_CONFIG, [0xF8, 0xE6, 0x50, 0x00]);
        assert_eq!(AAC_ELD_SAMPLE_RATE, 48_000);
        assert_eq!(AAC_ELD_FRAME_SAMPLES, 480);
        assert_eq!(AAC_ELD_CHANNELS, 2);
        assert_eq!(PAYLOAD_HEVC, 100);
        assert_eq!(PAYLOAD_AAC_ELD, 101);
    }

    #[test]
    fn ssrc_change_does_not_count_as_loss() {
        let mut d = HevcDepacketizer::without_donl();
        let payload = vec![NAL_IDR_W_RADL << 1, 0x01, 0xaa];
        let mut h1 = header(1, 1000, true);
        h1.ssrc = 0x11111111;
        assert!(matches!(d.push(&h1, &payload), PushResult::Unit(_)));
        // A new SSRC with its own sequence space starting at 500: not a loss.
        let mut h2 = header(500, 2000, true);
        h2.ssrc = 0x22222222;
        assert!(matches!(d.push(&h2, &payload), PushResult::Unit(_)));
        // Back to the first SSRC with the next sequence: still no loss.
        let mut h3 = header(2, 3000, true);
        h3.ssrc = 0x11111111;
        // Note: the first SSRC's next expected sequence is 2, so this matches.
        assert!(matches!(d.push(&h3, &payload), PushResult::Unit(_)));
    }

    #[test]
    fn reorder_buffer_releases_packets_in_sequence_order() {
        let mut rb = ReorderBuffer::new(8);
        let seqs = |ready: Vec<(RtpHeader, Vec<u8>)>| -> Vec<u16> {
            ready.into_iter().map(|(h, _)| h.sequence).collect()
        };
        assert_eq!(seqs(rb.push(header(10, 1000, true), vec![10])), vec![10]);
        assert!(rb.push(header(12, 1000, true), vec![12]).is_empty());
        assert_eq!(
            seqs(rb.push(header(11, 1000, true), vec![11])),
            vec![11, 12]
        );
        // Duplicate ahead and old packet are dropped.
        assert!(rb.push(header(11, 1000, true), vec![99]).is_empty());
        assert!(rb.push(header(9, 1000, true), vec![9]).is_empty());
    }

    #[test]
    fn reorder_buffer_gives_up_on_a_persistent_gap() {
        let mut rb = ReorderBuffer::new(2);
        let seqs = |ready: Vec<(RtpHeader, Vec<u8>)>| -> Vec<u16> {
            ready.into_iter().map(|(h, _)| h.sequence).collect()
        };
        assert_eq!(seqs(rb.push(header(1, 1000, true), vec![1])), vec![1]);
        assert!(rb.push(header(3, 1000, true), vec![3]).is_empty());
        assert!(rb.push(header(4, 1000, true), vec![4]).is_empty());
        // A third buffered packet exceeds max_wait=2: 3 is released with the
        // gap, then 4 and 5 follow in order.
        assert_eq!(seqs(rb.push(header(5, 1000, true), vec![5])), vec![3, 4, 5]);
    }

    #[test]
    fn reorder_buffer_tracks_ssrcs_independently() {
        let mut rb = ReorderBuffer::new(8);
        let mut h1 = header(1, 1000, true);
        h1.ssrc = 1;
        assert_eq!(rb.push(h1, vec![]).len(), 1);
        let mut h2 = header(500, 1000, true);
        h2.ssrc = 2;
        assert_eq!(rb.push(h2, vec![]).len(), 1);
        let mut h3 = header(2, 1000, true);
        h3.ssrc = 1;
        assert_eq!(rb.push(h3, vec![]).len(), 1);
    }

    #[test]
    fn without_donl_parses_stock_rfc7798() {
        let mut d = HevcDepacketizer::without_donl();
        // Single NAL: 2-byte header then body (no DONL).
        let payload = vec![NAL_IDR_W_RADL << 1, 0x01, 0x99, 0x88];
        let r = d.push(&header(1, 1000, true), &payload);
        assert_eq!(
            r,
            PushResult::Unit(vec![vec![NAL_IDR_W_RADL << 1, 0x01, 0x99, 0x88]])
        );
    }
}
