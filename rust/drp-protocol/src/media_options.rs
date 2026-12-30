// SPDX-License-Identifier: Apache-2.0
//! Adaptive media negotiation: the `0x1c` MediaStreamOptions offer and the
//! `0x3f2` (1010) media-stream reply messages.
//!
//! Offer (`0x1c`, version 3) layout (offsets from the first byte):
//! ```text
//! +0x00 u8   0x1c
//! +0x01 u8   pad
//! +0x02 u16  body length (everything after this field)
//! +0x04 u16  version = 3
//! +0x06 u32  flags (big-endian u32 on the wire; bits in byte +0x06)
//! +0x0a u16  audio offer length
//! +0x0c u16  video1 offer length
//! +0x0e u16  video2 offer length (0 for one display)
//! +0x10 u32  reserved (0)
//! +0x14 16B  session UUID (also the CallID)
//! +0x24 46B  audio SRTP master key, viewer -> server
//! +0x52 46B  audio SRTP master key, server -> viewer
//! +0x80      audio offer, then per video leg: 46B key1, 46B key2, offer
//! ```
//!
//! Each offer is a binary property list with four keys around a deflated
//! AVConference protobuf blob. The blob format follows the public protocol
//! documentation (see docs/provenance.md; zdesk, MIT).
//!
//! Server replies arrive as rectangles of encoding 1010 (`0x3f2`): a `u16`
//! size then the body:
//! - message 1 (ports): `u16 type=1 || u16 version || u32 flags || audio
//!   (u16 port, u32 flags) || video1 (u16 port, u32 flags) || video2 (u16
//!   port, u32 flags) || 10 zero bytes` — 36 bytes.
//! - message 2 (answer): `u16 type=2 || u16 version || u32 flags || u16 audio
//!   len || u16 video1 len || u16 video2 len || u32 0 || blobs`.
//! - message 3 (error): `u16 type=3 || ... || u32 kind || u32 sub_code`.

use std::io::Write;

use flate2::Compression;
use flate2::write::ZlibEncoder;

/// Encoding number for the media stream (`0x3f2`).
pub const ENCODING_MEDIA_STREAM: i32 = 0x3f2;

/// `0x1c` flag bit 0: viewer takes 60 fps.
pub const FLAG_60FPS: u32 = 0x1;
/// `0x1c` flag bit 1: 60 fps for the second video stream.
pub const FLAG_60FPS_SECOND: u32 = 0x2;
/// `0x1c` flag bit 2: capture without the pointer.
pub const FLAG_NO_CURSOR: u32 = 0x4;
/// Flags for one display: 60 fps + no cursor in the picture.
pub const FLAGS: u32 = FLAG_60FPS | FLAG_NO_CURSOR;

/// `avcMediaStreamNegotiatorMode` for audio.
const MODE_AUDIO: u8 = 8;
/// `avcMediaStreamNegotiatorMode` for screen video.
const MODE_VIDEO: u8 = 7;

/// Remote endpoint info: viewer model and build strings (Apple's macOS 26.6).
const REMOTE_ENDPOINT_INFO: &[u8] = &[
    0x08, 0x00, 0x10, 0x01, 0x1a, 0x0d, b'V', b'i', b'r', b't', b'u', b'a', b'l', b'M', b'a', b'c',
    b'2', b',', b'1', 0x22, 0x08, b'2', b'2', b'1', b'5', b'.', b'5', b'.', b'1', 0x2a, 0x05, b'2',
    b'5', b'G', b'8', b'3',
];

/// Negotiation library name and version (blob field 6).
const VICEROY: &str = "Viceroy 1.7.0";

/// Blob field 13 for audio.
const AUDIO_F13: u64 = 17_169_649_764_059_066_368;
/// Blob field 13 for video.
const VIDEO_F13: u64 = 17_169_649_764_516_085_760;

/// Blob field 9 entries: `(f1, f2, f3)` codec/bitrate entries.
const CODEC_ENTRIES: &[(u64, u64, Option<u64>)] = &[
    (1, 299, None),
    (4074, 0, Some(16_384)),
    (0, 75_000_000, Some(524_288)),
    (0, 20_000_000, Some(98_304)),
    (0, 40_000_000, Some(12_288)),
    (0, 60_000_000, Some(262_144)),
    (16, 4100, None),
    (0, 100_000_000, Some(1_048_576)),
    (4, 6500, None),
    (0, 6_000_000, Some(131_072)),
];

/// Video codec to offer in the video stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VideoCodec {
    /// Offer H.264 and HEVC; the Mac sends HEVC.
    #[default]
    Hevc,
    /// Offer H.264 only.
    H264,
}

/// Minimal protobuf writer (varints and length-delimited fields).
#[derive(Default)]
struct Proto(Vec<u8>);

impl Proto {
    fn varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.0.push((value as u8) | 0x80);
            value >>= 7;
        }
        self.0.push(value as u8);
    }

    fn uint(&mut self, field: u64, value: u64) {
        self.varint(field << 3);
        self.varint(value);
    }

    fn bytes(&mut self, field: u64, value: &[u8]) {
        self.varint((field << 3) | 2);
        self.varint(value.len() as u64);
        self.0.extend_from_slice(value);
    }

    fn message(&mut self, field: u64, inner: Proto) {
        self.bytes(field, &inner.0);
    }

    fn finish(self) -> Vec<u8> {
        self.0
    }
}

fn codec_entry((f1, f2, f3): (u64, u64, Option<u64>)) -> Proto {
    let mut entry = Proto::default();
    entry.uint(1, f1);
    entry.uint(2, f2);
    if let Some(f3) = f3 {
        entry.uint(3, f3);
    }
    entry
}

/// The common tail every blob ends with: field 6 library name, field 8 = 0,
/// field 9 codec entries, field 13, field 14 = 2, field 16 = 0.
fn blob_tail(blob: &mut Proto, codecs: &[(u64, u64, Option<u64>)], f13: u64) {
    blob.bytes(6, VICEROY.as_bytes());
    blob.uint(8, 0);
    for &entry in codecs {
        blob.message(9, codec_entry(entry));
    }
    blob.uint(13, f13);
    blob.uint(14, 2);
    blob.uint(16, 0);
}

/// The audio offer blob: one audio stream in field 3 with our SSRC, requesting
/// RTP payload type 101 (AAC-ELD) via the `0x5E7F` bitmask.
pub fn audio_offer_blob(ssrc: u32) -> Vec<u8> {
    let mut blob = Proto::default();
    blob.uint(1, 1);
    blob.uint(2, 1);
    let mut stream = Proto::default();
    stream.uint(1, u64::from(ssrc));
    stream.uint(2, 0);
    stream.uint(3, 0);
    // Bitmask of accepted RTP payload types; 0x1000 = 101 (AAC-ELD).
    stream.uint(4, 24_191);
    stream.uint(5, 0);
    stream.uint(6, 0);
    blob.message(3, stream);
    blob_tail(&mut blob, CODEC_ENTRIES, AUDIO_F13);
    blob.finish()
}

fn video_codec_level(which: u64) -> Proto {
    let mut level = Proto::default();
    level.uint(1, 1);
    level.uint(2, which);
    level.uint(3, 50_115);
    level.uint(4, 0);
    level
}

fn video_codec(id: u64, levels: &[u64], features: &str, f4: u64) -> Proto {
    let mut codec = Proto::default();
    codec.uint(1, id);
    for &level in levels {
        codec.message(2, video_codec_level(level));
    }
    codec.bytes(3, features.as_bytes());
    codec.uint(4, f4);
    codec
}

/// The video offer blob for a display of `width`×`height` backing pixels with
/// `tiles` pictures per frame (4 = strips, 1 = whole display).
pub fn video_offer_blob(
    ssrc: u32,
    (width, height): (u16, u16),
    tiles: u64,
    codec: VideoCodec,
) -> Vec<u8> {
    let mut blob = Proto::default();
    blob.uint(1, 1);
    blob.uint(2, 1);
    let mut stream = Proto::default();
    stream.uint(1, u64::from(ssrc));
    stream.uint(2, 0);
    stream.message(
        3,
        video_codec(
            123,
            &[1, 2, 1, 2],
            "FLS;MS:-1;LF:-1;LTR;CABAC;POS:0;EOD:1;HTS:2;RR:3;AR:4/3,5/8;XR:4/3,5/8;",
            1,
        ),
    );
    if codec == VideoCodec::Hevc {
        stream.message(
            3,
            video_codec(
                100,
                &[1, 2],
                "FLS;LF:-1;POS:5;EOD:1;HTS:2;RR:3;POSE:4;AR:4/3,5/8;XR:4/3,5/8;",
                14,
            ),
        );
    }
    stream.uint(4, u64::from(width));
    stream.uint(5, u64::from(height));
    stream.uint(6, tiles);
    stream.uint(7, 1);
    stream.uint(8, 63);
    stream.uint(9, 1);
    stream.uint(12, 1);
    blob.message(5, stream);
    // Same entries with `{0, 40000000, 12288}` moved to the front.
    let mut codecs = CODEC_ENTRIES.to_vec();
    let bitrate = codecs.remove(4);
    codecs.insert(0, bitrate);
    blob_tail(&mut blob, &codecs, VIDEO_F13);
    blob.finish()
}

/// A value in the offer dictionary.
enum Plist<'a> {
    Data(&'a [u8]),
    Int(u8),
    Str(&'a str),
}

/// Build a binary property list (`bplist00`) of one dictionary.
fn bplist_dict(entries: &[(&str, Plist<'_>)]) -> Vec<u8> {
    fn marker(out: &mut Vec<u8>, kind: u8, count: usize) {
        if count < 15 {
            out.push(kind | count as u8);
        } else if count < 256 {
            out.extend_from_slice(&[kind | 0x0f, 0x10, count as u8]);
        } else {
            out.extend_from_slice(&[kind | 0x0f, 0x11]);
            out.extend_from_slice(&(count as u16).to_be_bytes());
        }
    }

    let mut out = b"bplist00".to_vec();
    let mut offsets = Vec::with_capacity(1 + entries.len() * 2);
    offsets.push(out.len());
    let n = entries.len();
    marker(&mut out, 0xd0, n);
    for i in 0..n {
        out.push((1 + i) as u8);
    }
    for i in 0..n {
        out.push((1 + n + i) as u8);
    }
    for (key, _) in entries {
        offsets.push(out.len());
        marker(&mut out, 0x50, key.len());
        out.extend_from_slice(key.as_bytes());
    }
    for (_, value) in entries {
        offsets.push(out.len());
        match value {
            Plist::Data(bytes) => {
                marker(&mut out, 0x40, bytes.len());
                out.extend_from_slice(bytes);
            }
            Plist::Int(v) => out.extend_from_slice(&[0x10, *v]),
            Plist::Str(s) => {
                marker(&mut out, 0x50, s.len());
                out.extend_from_slice(s.as_bytes());
            }
        }
    }
    let table = out.len();
    for offset in &offsets {
        out.extend_from_slice(&(*offset as u16).to_be_bytes());
    }
    // Trailer: five unused bytes, sort version, offset int size, object ref size,
    // object count, top object, offset table offset.
    out.extend_from_slice(&[0, 0, 0, 0, 0, 0, 2, 1]);
    out.extend_from_slice(&(offsets.len() as u64).to_be_bytes());
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&(table as u64).to_be_bytes());
    out
}

/// Deflate a blob with zlib.
fn deflate(blob: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(blob).expect("Vec write");
    encoder.finish().expect("Vec zlib finish")
}

/// One AVConference offer plist: negotiator mode, compressed blob, endpoint
/// info and call ID.
pub fn offer(mode: u8, blob: &[u8], call_id: &str) -> Vec<u8> {
    let compressed = deflate(blob);
    bplist_dict(&[
        (
            "avcMediaStreamOptionRemoteEndpointInfo",
            Plist::Data(REMOTE_ENDPOINT_INFO),
        ),
        ("avcMediaStreamNegotiatorMode", Plist::Int(mode)),
        (
            "avcMediaStreamNegotiatorMediaBlob",
            Plist::Data(&compressed),
        ),
        ("avcMediaStreamOptionCallID", Plist::Str(call_id)),
    ])
}

/// An SRTP master key pair for one stream: `(viewer→server, server→viewer)`.
pub type KeyPair = ([u8; 46], [u8; 46]);

/// Build the audio offer plist for `ssrc`.
pub fn audio_offer(ssrc: u32, call_id: &str) -> Vec<u8> {
    offer(MODE_AUDIO, &audio_offer_blob(ssrc), call_id)
}

/// Build the video offer plist for `ssrc`, a display of `size` backing pixels
/// and `tiles` pictures per frame.
pub fn video_offer(
    ssrc: u32,
    size: (u16, u16),
    tiles: u64,
    codec: VideoCodec,
    call_id: &str,
) -> Vec<u8> {
    offer(
        MODE_VIDEO,
        &video_offer_blob(ssrc, size, tiles, codec),
        call_id,
    )
}

/// Everything one `0x1c` offer carries.
#[derive(Clone)]
pub struct MediaOffer {
    /// Session UUID (16 bytes); also used as the CallID string.
    pub session_uuid: [u8; 16],
    /// Viewer's audio SSRC (its RTCP sender SSRC).
    pub audio_ssrc: u32,
    /// Audio master keys `(v→s, s→v)`.
    pub audio_keys: KeyPair,
    /// Per video leg: `(viewer SSRC, keys (v→s, s→v))`.
    pub videos: Vec<(u32, KeyPair)>,
    /// Whether to offer four strips (true) or one picture (false).
    pub strips: bool,
    /// Video codec to offer.
    pub codec: VideoCodec,
    /// `0x1c` flags (default [`FLAGS`]).
    pub flags: u32,
}

impl MediaOffer {
    /// Build the `0x1c` MediaStreamOptions offer message for display sizes.
    pub fn configuration(&self, sizes: &[(u16, u16)]) -> Vec<u8> {
        let call_id = uuid_string(&self.session_uuid);
        let audio = audio_offer(self.audio_ssrc, &call_id);
        let offers: Vec<Vec<u8>> = self
            .videos
            .iter()
            .zip(sizes)
            .map(|((ssrc, _), size)| {
                let tiles = if self.strips { 4 } else { 1 };
                video_offer(*ssrc, *size, tiles, self.codec, &call_id)
            })
            .collect();
        let flags = if offers.len() > 1 {
            self.flags | FLAG_60FPS_SECOND
        } else {
            self.flags
        };
        configuration_message(
            flags,
            &self.session_uuid,
            &audio,
            &self.audio_keys,
            &self.videos,
            &offers,
        )
    }
}

/// Format a 16-byte UUID as the uppercase hyphenated CallID string.
pub fn uuid_string(uuid: &[u8; 16]) -> String {
    let hex: String = uuid.iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Build the `0x1c` message.
pub fn configuration_message(
    flags: u32,
    session_uuid: &[u8; 16],
    audio_offer: &[u8],
    audio_keys: &KeyPair,
    videos: &[(u32, KeyPair)],
    video_offers: &[Vec<u8>],
) -> Vec<u8> {
    let mut msg = vec![0u8; 0x80];
    msg[0] = 0x1c;
    msg[4..6].copy_from_slice(&3u16.to_be_bytes());
    msg[6..10].copy_from_slice(&flags.to_be_bytes());
    msg[0x0a..0x0c].copy_from_slice(&(audio_offer.len() as u16).to_be_bytes());
    for (index, offer) in video_offers.iter().enumerate().take(2) {
        let at = 0x0c + 2 * index;
        msg[at..at + 2].copy_from_slice(&(offer.len() as u16).to_be_bytes());
    }
    msg[0x14..0x24].copy_from_slice(session_uuid);
    msg[0x24..0x52].copy_from_slice(&audio_keys.0);
    msg[0x52..0x80].copy_from_slice(&audio_keys.1);
    msg.extend_from_slice(audio_offer);
    for (index, offer) in video_offers.iter().enumerate().take(2) {
        if let Some((_, keys)) = videos.get(index) {
            msg.extend_from_slice(&keys.0);
            msg.extend_from_slice(&keys.1);
            msg.extend_from_slice(offer);
        }
    }
    let body_len = (msg.len() - 4) as u16;
    msg[2..4].copy_from_slice(&body_len.to_be_bytes());
    msg
}

/// A parsed `0x1c` message (offer or answer), for tests and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMediaOptions {
    pub version: u16,
    pub flags: u32,
    pub audio_offer_len: u16,
    pub video1_offer_len: u16,
    pub video2_offer_len: u16,
    pub session_uuid: [u8; 16],
    pub audio_key1: [u8; 46],
    pub audio_key2: [u8; 46],
    /// Video leg 1 keys `(viewer→server, server→viewer)` when the offer carries them.
    pub video1_keys: Option<([u8; 46], [u8; 46])>,
    /// Video leg 2 keys when the offer carries a second video stream.
    pub video2_keys: Option<([u8; 46], [u8; 46])>,
}

/// Parse the fixed header of a `0x1c` message.
pub fn parse_media_options(msg: &[u8]) -> Result<ParsedMediaOptions, String> {
    if msg.len() < 0x80 {
        return Err(format!("0x1c message too short: {} bytes", msg.len()));
    }
    if msg[0] != 0x1c {
        return Err(format!("not a 0x1c message: first byte {:#04x}", msg[0]));
    }
    let body_len = u16::from_be_bytes([msg[2], msg[3]]) as usize;
    if body_len != msg.len() - 4 {
        return Err(format!(
            "0x1c body length {body_len} does not match {} bytes",
            msg.len() - 4
        ));
    }
    let mut session_uuid = [0u8; 16];
    session_uuid.copy_from_slice(&msg[0x14..0x24]);
    let mut audio_key1 = [0u8; 46];
    audio_key1.copy_from_slice(&msg[0x24..0x52]);
    let mut audio_key2 = [0u8; 46];
    audio_key2.copy_from_slice(&msg[0x52..0x80]);
    let audio_offer_len = u16::from_be_bytes([msg[0x0a], msg[0x0b]]);
    let video1_offer_len = u16::from_be_bytes([msg[0x0c], msg[0x0d]]);
    let video2_offer_len = u16::from_be_bytes([msg[0x0e], msg[0x0f]]);

    // Video legs follow the audio offer: 46B key1, 46B key2, then the offer.
    let mut pos = 0x80 + usize::from(audio_offer_len);
    let take_keys = |pos: &mut usize, offer_len: u16| -> Option<([u8; 46], [u8; 46])> {
        if *pos + 92 > msg.len() {
            return None;
        }
        let mut k1 = [0u8; 46];
        k1.copy_from_slice(&msg[*pos..*pos + 46]);
        let mut k2 = [0u8; 46];
        k2.copy_from_slice(&msg[*pos + 46..*pos + 92]);
        *pos += 92 + usize::from(offer_len);
        Some((k1, k2))
    };
    let video1_keys = take_keys(&mut pos, video1_offer_len);
    let video2_keys = if video2_offer_len > 0 {
        take_keys(&mut pos, video2_offer_len)
    } else {
        None
    };
    Ok(ParsedMediaOptions {
        version: u16::from_be_bytes([msg[4], msg[5]]),
        flags: u32::from_be_bytes([msg[6], msg[7], msg[8], msg[9]]),
        audio_offer_len,
        video1_offer_len,
        video2_offer_len,
        session_uuid,
        audio_key1,
        audio_key2,
        video1_keys,
        video2_keys,
    })
}

/// What the Mac put in an encoding-1010 (`0x3f2`) media-stream rectangle body
/// (after its `u16` size).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MediaReply {
    /// Message 1: the streams are being set up; audio and video ports.
    Ports {
        audio_port: u16,
        video_port: u16,
        video2_port: Option<u16>,
    },
    /// Message 2: AVConference accepted the offer, with `videos` video legs.
    Answer { videos: usize },
    /// Message 3: the Mac could not start the streams.
    Error { kind: u32, sub_code: u32 },
    /// A message type this client does not know.
    Other(u16),
}

/// Parse the body of an encoding-1010 rectangle (after its `u16` size).
pub fn parse_media_reply(body: &[u8]) -> Result<MediaReply, String> {
    if body.len() < 8 {
        return Err(format!(
            "a media-stream reply of {} bytes has no header",
            body.len()
        ));
    }
    let kind = u16::from_be_bytes([body[0], body[1]]);
    match kind {
        1 => {
            if body.len() < 36 {
                return Err(format!(
                    "media-stream message 1 is {} bytes, shorter than its three port records",
                    body.len()
                ));
            }
            let audio_flags = u32::from_be_bytes([body[10], body[11], body[12], body[13]]);
            let video_flags = u32::from_be_bytes([body[16], body[17], body[18], body[19]]);
            let video2_flags = u32::from_be_bytes([body[22], body[23], body[24], body[25]]);
            if audio_flags & video_flags & 1 == 0 {
                return Err(
                    "media-stream message 1 did not enable both its audio and video legs".into(),
                );
            }
            Ok(MediaReply::Ports {
                audio_port: u16::from_be_bytes([body[8], body[9]]),
                video_port: u16::from_be_bytes([body[14], body[15]]),
                video2_port: (video2_flags & 1 != 0)
                    .then(|| u16::from_be_bytes([body[20], body[21]])),
            })
        }
        2 => {
            if body.len() < 18 {
                return Err(format!(
                    "media-stream answer is {} bytes, too short for its offer lengths",
                    body.len()
                ));
            }
            let audio = usize::from(u16::from_be_bytes([body[8], body[9]]));
            let video = usize::from(u16::from_be_bytes([body[10], body[11]]));
            let video2 = usize::from(u16::from_be_bytes([body[12], body[13]]));
            if body.len() != 18 + audio + video + video2 {
                return Err(format!(
                    "media-stream answer is {} bytes, not the {} its offer lengths describe",
                    body.len(),
                    18 + audio + video + video2
                ));
            }
            Ok(MediaReply::Answer {
                videos: if video2 == 0 { 1 } else { 2 },
            })
        }
        3 => {
            if body.len() < 16 {
                return Err(format!(
                    "media-stream error message is {} bytes, too short for its codes",
                    body.len()
                ));
            }
            Ok(MediaReply::Error {
                kind: u32::from_be_bytes([body[8], body[9], body[10], body[11]]),
                sub_code: u32::from_be_bytes([body[12], body[13], body[14], body[15]]),
            })
        }
        other => Ok(MediaReply::Other(other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> [u8; 46] {
        [seed; 46]
    }

    #[test]
    fn audio_blob_has_payload_mask_and_tail() {
        let blob = audio_offer_blob(0x01020304);
        assert!(!blob.is_empty());
        // Contains the library name and the requested payload-type mask varint.
        assert!(blob.windows(VICEROY.len()).any(|w| w == VICEROY.as_bytes()));
        // Field 4 = 24191 (0x5E7F) varint: 0x20 (field 4, varint), 0xFF 0xBC 0x01
        let mut needle = vec![0x20];
        let mut v = 24_191u64;
        while v >= 0x80 {
            needle.push((v as u8) | 0x80);
            v >>= 7;
        }
        needle.push(v as u8);
        assert!(blob.windows(needle.len()).any(|w| w == needle.as_slice()));
    }

    #[test]
    fn video_blob_includes_hevc_only_when_requested() {
        let hevc = video_offer_blob(7, (1920, 1080), 4, VideoCodec::Hevc);
        let h264 = video_offer_blob(7, (1920, 1080), 4, VideoCodec::H264);
        // HEVC codec id 100 encoded as field 1 varint: 0x08 0x64.
        let hevc_marker = [0x08u8, 0x64];
        assert!(hevc.windows(2).any(|w| w == hevc_marker));
        assert!(!h264.windows(2).any(|w| w == hevc_marker));
        // H.264 codec id 123 = 0x7b appears in both.
        let h264_marker = [0x08u8, 0x7b];
        assert!(hevc.windows(2).any(|w| w == h264_marker));
        assert!(h264.windows(2).any(|w| w == h264_marker));
    }

    #[test]
    fn offer_plist_starts_with_bplist00() {
        let o = audio_offer(1, "ABC");
        assert!(o.starts_with(b"bplist00"));
        assert!(o.windows(3).any(|w| w == b"ABC"));
    }

    #[test]
    fn configuration_message_layout_roundtrip() {
        let uuid = [0x11u8; 16];
        let offer = MediaOffer {
            session_uuid: uuid,
            audio_ssrc: 0x0a0b0c0d,
            audio_keys: (key(1), key(2)),
            videos: vec![(0x01020304, (key(3), key(4)))],
            strips: true,
            codec: VideoCodec::Hevc,
            flags: FLAGS,
        };
        let msg = offer.configuration(&[(1920, 1080)]);
        assert_eq!(msg[0], 0x1c);
        let parsed = parse_media_options(&msg).unwrap();
        assert_eq!(parsed.version, 3);
        assert_eq!(parsed.flags, FLAGS);
        assert_eq!(parsed.flags & FLAG_60FPS, FLAG_60FPS);
        assert_eq!(parsed.flags & FLAG_NO_CURSOR, FLAG_NO_CURSOR);
        assert_eq!(parsed.session_uuid, uuid);
        assert_eq!(parsed.audio_key1, key(1));
        assert_eq!(parsed.audio_key2, key(2));
        assert!(parsed.audio_offer_len > 0);
        assert!(parsed.video1_offer_len > 0);
        assert_eq!(parsed.video2_offer_len, 0);
        // Total = 0x80 + audio offer + (46+46) video keys + video1 offer
        assert_eq!(
            msg.len(),
            0x80 + parsed.audio_offer_len as usize + 92 + parsed.video1_offer_len as usize
        );
    }

    #[test]
    fn parse_media_options_exposes_video_keys() {
        let offer = MediaOffer {
            session_uuid: [0x22u8; 16],
            audio_ssrc: 1,
            audio_keys: (key(1), key(2)),
            videos: vec![(10, (key(3), key(4))), (11, (key(5), key(6)))],
            strips: true,
            codec: VideoCodec::Hevc,
            flags: FLAGS,
        };
        let msg = offer.configuration(&[(1920, 1080), (1920, 1080)]);
        let parsed = parse_media_options(&msg).unwrap();
        assert_eq!(parsed.video1_keys, Some((key(3), key(4))));
        assert_eq!(parsed.video2_keys, Some((key(5), key(6))));
        assert_eq!(parsed.audio_key1, key(1));
        assert_eq!(parsed.audio_key2, key(2));
    }

    #[test]
    fn configuration_message_two_displays_sets_second_flag() {
        let offer = MediaOffer {
            session_uuid: [0u8; 16],
            audio_ssrc: 1,
            audio_keys: (key(1), key(2)),
            videos: vec![(10, (key(3), key(4))), (11, (key(5), key(6)))],
            strips: true,
            codec: VideoCodec::Hevc,
            flags: FLAGS,
        };
        let msg = offer.configuration(&[(1920, 1080), (1920, 1080)]);
        let parsed = parse_media_options(&msg).unwrap();
        assert_eq!(parsed.flags, FLAGS | FLAG_60FPS_SECOND);
        assert!(parsed.video2_offer_len > 0);
    }

    #[test]
    fn uuid_string_is_uppercase_hyphenated() {
        let uuid = [
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54,
            0x32, 0x10,
        ];
        assert_eq!(uuid_string(&uuid), "01234567-89AB-CDEF-FEDC-BA9876543210");
    }

    #[test]
    fn parse_media_reply_ports() {
        // type=1, version=1, flags=0, audio port 5900 flags 1, video port 5901 flags 1,
        // video2 port 0 flags 0, then 10 zero bytes.
        let mut body = vec![0u8; 36];
        body[0..2].copy_from_slice(&1u16.to_be_bytes());
        body[2..4].copy_from_slice(&1u16.to_be_bytes());
        body[8..10].copy_from_slice(&5900u16.to_be_bytes());
        body[10..14].copy_from_slice(&1u32.to_be_bytes());
        body[14..16].copy_from_slice(&5901u16.to_be_bytes());
        body[16..20].copy_from_slice(&1u32.to_be_bytes());
        let r = parse_media_reply(&body).unwrap();
        assert_eq!(
            r,
            MediaReply::Ports {
                audio_port: 5900,
                video_port: 5901,
                video2_port: None
            }
        );
        // video2 enabled at 5902
        body[20..22].copy_from_slice(&5902u16.to_be_bytes());
        body[22..26].copy_from_slice(&1u32.to_be_bytes());
        let r = parse_media_reply(&body).unwrap();
        assert_eq!(
            r,
            MediaReply::Ports {
                audio_port: 5900,
                video_port: 5901,
                video2_port: Some(5902)
            }
        );
    }

    #[test]
    fn parse_media_reply_ports_requires_audio_and_video_enabled() {
        let mut body = vec![0u8; 36];
        body[0..2].copy_from_slice(&1u16.to_be_bytes());
        body[10..14].copy_from_slice(&1u32.to_be_bytes());
        // video flags 0 -> error
        assert!(parse_media_reply(&body).is_err());
    }

    #[test]
    fn parse_media_reply_answer_and_error() {
        // Answer: 18-byte header + blobs of lengths 2, 3, 0
        let mut body = vec![0u8; 18 + 2 + 3];
        body[0..2].copy_from_slice(&2u16.to_be_bytes());
        body[8..10].copy_from_slice(&2u16.to_be_bytes());
        body[10..12].copy_from_slice(&3u16.to_be_bytes());
        body[12..14].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(
            parse_media_reply(&body).unwrap(),
            MediaReply::Answer { videos: 1 }
        );
        // Wrong total length -> error
        body.push(0);
        assert!(parse_media_reply(&body).is_err());

        // Error: type 3, kind 2, sub-code 0
        let mut err = vec![0u8; 16];
        err[0..2].copy_from_slice(&3u16.to_be_bytes());
        err[8..12].copy_from_slice(&2u32.to_be_bytes());
        err[12..16].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            parse_media_reply(&err).unwrap(),
            MediaReply::Error {
                kind: 2,
                sub_code: 0
            }
        );
        assert_eq!(
            parse_media_reply(&[0, 9, 0, 0, 0, 0, 0, 0]).unwrap(),
            MediaReply::Other(9)
        );
    }
}
