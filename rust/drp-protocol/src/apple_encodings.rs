// SPDX-License-Identifier: Apache-2.0
//! Apple Screen Sharing High Performance framebuffer encodings and control
//! messages (server→client): `0x44f` rekey, `0x450` cursor, `0x451` display
//! layout, `0x453` vendor keysyms, `0x455` keyboard input source, `0x456`
//! device info, `0x3f2` media stream announce, `0x3e8`/`0x3e9`/`0x3ea`
//! still-image codecs, `0x14` MiscStatus, `0x1f` ClipboardSend.
//!
//! Layouts follow the public protocol write-up cited in docs/provenance.md.
//! Tests use our own synthesized vectors.

use flate2::{Decompress, FlushDecompress, Status};

use crate::framebuffer::{Framebuffer, Rect};
use crate::wire::{Reader, Result, WireError};

/// Maximum decompressed bytes accepted for one rectangle.
const MAX_DECOMPRESSED: usize = 256 * 1024 * 1024;

/// Length of the `0x44f` rekey rectangle body:
/// `u32 generation || byte[16] encrypted_key || byte[16] encrypted_iv`.
pub const REKEY_BODY_LEN: usize = 4 + 16 + 16;

// ── 0x451 AppleDisplayLayout ────────────────────────────────────────────────

/// One display record from a `0x451` layout update (0x38 bytes on the wire).
#[derive(Debug, Clone, PartialEq)]
pub struct DisplayLayoutRecord {
    /// CGDisplayMode resolution as a double.
    pub scale_or_refresh: f64,
    /// Viewer scale factor (1.0 when unset).
    pub scale_factor: f64,
    pub display_id: u32,
    /// Logical bounds in points as `(top, left, bottom, right)` (signed: a
    /// screen left of or above the main one has negative coordinates).
    pub global_bounds: (i16, i16, i16, i16),
    /// Backing bounds in framebuffer pixels, same order, never negative.
    pub scaled_bounds: (i16, i16, i16, i16),
    /// Bit 0 = main display, bit 1 = in mirror set.
    pub flags: u32,
    pub bits_per_pixel: u8,
    pub depth: u8,
    pub big_endian: bool,
    pub true_colour: bool,
    pub red_max: u16,
    pub green_max: u16,
    pub blue_max: u16,
    pub red_shift: u8,
    pub green_shift: u8,
    pub blue_shift: u8,
}

/// Parsed `0x451` AppleDisplayLayout rectangle payload.
///
/// Wire layout (after the rectangle header):
///   +0x00 u16 payload_len   (= 0x14 + display_count * 0x38, counts what follows)
///   +0x02 u16 version       (= 5)
///   +0x04 u16 scaled_width, u16 scaled_height   (whole desktop in points)
///   +0x08 u16 backing_width, u16 backing_height (framebuffer pixels)
///   +0x0c u32 current_display (0xffffffff = all/none)
///   +0x10 u32 flags
///   +0x14 u16 display_count
///   +0x16 display_record[display_count]         (0x38 bytes each)
///
/// Display record:
///   +0x00 f64 density        (native scale, 1.0 or 2.0)
///   +0x08 f64 server_scale   (server-side scale applied, 1.0 unless requested)
///   +0x10 u32 display_id
///   +0x14 i16 x4 logical bounds (top, left, bottom, right) in points
///   +0x1c i16 x4 backing bounds in framebuffer pixels
///   +0x24 u32 flags          (bit0 main, bit1 mirror set, bit2 dynamic virtual display)
///   +0x28 byte[16] pixel format
#[derive(Debug, Clone, PartialEq)]
pub struct DisplayLayout {
    pub payload_len: u16,
    pub version: u16,
    /// Whole desktop size in points.
    pub scaled_width: u16,
    pub scaled_height: u16,
    /// Framebuffer size in pixels.
    pub backing_width: u16,
    pub backing_height: u16,
    /// `0xffffffff` = all displays.
    pub current_display: u32,
    pub flags: u32,
    pub display_count: u16,
    pub displays: Vec<DisplayLayoutRecord>,
}

impl DisplayLayout {
    /// Parse the payload that follows the rectangle header.
    pub fn parse(payload: &[u8]) -> Result<Self> {
        let mut r = Reader::new(payload);
        let payload_len = r.u16()?;
        let version = r.u16()?;
        let scaled_width = r.u16()?;
        let scaled_height = r.u16()?;
        let backing_width = r.u16()?;
        let backing_height = r.u16()?;
        let current_display = r.u32()?;
        let flags = r.u32()?;
        let display_count = r.u16()?;
        let mut displays = Vec::new();
        // Records are 0x38 bytes each.
        while r.remaining() >= 0x38 {
            let scale_or_refresh = r.f64()?;
            let scale_factor = r.f64()?;
            let display_id = r.u32()?;
            let global_bounds = (r.i16()?, r.i16()?, r.i16()?, r.i16()?);
            let scaled_bounds = (r.i16()?, r.i16()?, r.i16()?, r.i16()?);
            let flags = r.u32()?;
            let bits_per_pixel = r.u8()?;
            let depth = r.u8()?;
            let big_endian = r.bool()?;
            let true_colour = r.bool()?;
            let red_max = r.u16()?;
            let green_max = r.u16()?;
            let blue_max = r.u16()?;
            let red_shift = r.u8()?;
            let green_shift = r.u8()?;
            let blue_shift = r.u8()?;
            r.skip(3)?; // pad to 0x38
            displays.push(DisplayLayoutRecord {
                scale_or_refresh,
                scale_factor,
                display_id,
                global_bounds,
                scaled_bounds,
                flags,
                bits_per_pixel,
                depth,
                big_endian,
                true_colour,
                red_max,
                green_max,
                blue_max,
                red_shift,
                green_shift,
                blue_shift,
            });
        }
        Ok(Self {
            payload_len,
            version,
            scaled_width,
            scaled_height,
            backing_width,
            backing_height,
            current_display,
            flags,
            display_count,
            displays,
        })
    }

    /// The logical geometry in points.
    pub fn geometry(&self) -> (u16, u16) {
        (self.scaled_width, self.scaled_height)
    }

    /// The framebuffer geometry in pixels.
    pub fn backing_geometry(&self) -> (u16, u16) {
        (self.backing_width, self.backing_height)
    }
}

// ── 0x453 / 0x455 / 0x456 metadata ─────────────────────────────────────────

/// `0x453` VendorKeysymEncoding: fixed 22-byte payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VendorKeysyms {
    pub header_count: u16,
    pub header_version: u16,
    pub value_count: u16,
    pub keysyms: Vec<u32>,
}

impl VendorKeysyms {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        let mut r = Reader::new(payload);
        let header_count = r.u16()?;
        let header_version = r.u16()?;
        let value_count = r.u16()?;
        let mut keysyms = Vec::with_capacity(value_count as usize);
        for _ in 0..value_count {
            keysyms.push(r.u32()?);
        }
        Ok(Self {
            header_count,
            header_version,
            value_count,
            keysyms,
        })
    }
}

/// `0x455` KeyboardInputSource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyboardInputSource {
    pub prefix_length: u16,
    pub version_marker: u16,
    /// Single-bit secure-event-input indicator.
    pub keyboard_input_flags: u32,
    pub input_source_id: String,
}

impl KeyboardInputSource {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        let mut r = Reader::new(payload);
        let prefix_length = r.u16()?;
        let version_marker = r.u16()?;
        let keyboard_input_flags = r.u32()?;
        let id_len = r.u16()? as usize;
        let id = r.bytes(id_len)?;
        Ok(Self {
            prefix_length,
            version_marker,
            keyboard_input_flags,
            input_source_id: String::from_utf8_lossy(id).into_owned(),
        })
    }
}

/// `0x456` DeviceInfo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub message_size: u16,
    pub block_pair_count: u16,
    pub structure_version: u32,
    pub enclosure_rgb_color: u32,
    pub device_identifier: String,
    pub device_color: String,
    pub enclosure_color: String,
    pub housing_color: u32,
}

impl DeviceInfo {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        let mut r = Reader::new(payload);
        let message_size = r.u16()?;
        let block_pair_count = r.u16()?;
        let structure_version = r.u32()?;
        let enclosure_rgb_color = r.u32()?;
        let device_identifier_len = r.u16()? as usize;
        let device_color_len = r.u16()? as usize;
        let enclosure_color_len = r.u16()? as usize;
        let read_string = |r: &mut Reader<'_>, len: usize| -> Result<String> {
            let b = r.bytes(len)?;
            // Strings are NUL-terminated.
            let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            Ok(String::from_utf8_lossy(&b[..end]).into_owned())
        };
        let device_identifier = read_string(&mut r, device_identifier_len)?;
        let device_color = read_string(&mut r, device_color_len)?;
        let enclosure_color = read_string(&mut r, enclosure_color_len)?;
        let housing_color = r.u32()?;
        Ok(Self {
            message_size,
            block_pair_count,
            structure_version,
            enclosure_rgb_color,
            device_identifier,
            device_color,
            enclosure_color,
            housing_color,
        })
    }
}

// ── 0x3f2 media stream announce ─────────────────────────────────────────────

/// `0x3f2` RFBMediaStreamMessage1 (announcement only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaStreamAnnounce {
    pub payload_len: u16,
    pub version: u32,
    pub base_udp_port: u16,
    pub stream_count: u16,
    pub next_stream_port: u16,
    pub reserved: u16,
}

impl MediaStreamAnnounce {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        let mut r = Reader::new(payload);
        let payload_len = r.u16()?;
        let version = r.u32()?;
        let base_udp_port = r.u16()?;
        let stream_count = r.u16()?;
        let next_stream_port = r.u16()?;
        let reserved = r.u16().unwrap_or(0);
        Ok(Self {
            payload_len,
            version,
            base_udp_port,
            stream_count,
            next_stream_port,
            reserved,
        })
    }
}

// ── 0x450 Apple cursor ──────────────────────────────────────────────────────

/// `0x450` Apple CursorImage: either a STORE (`compressed_len > 0`) or a
/// SELECT (`compressed_len == 0`) of a cached cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleCursor {
    pub cache_id: u32,
    pub compressed_len: u32,
    /// Raw zlib payload (empty for SELECT).
    pub payload: Vec<u8>,
}

impl AppleCursor {
    pub fn parse(body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let cache_id = r.u32()?;
        let compressed_len = r.u32()?;
        let payload = if compressed_len > 0 {
            r.bytes(compressed_len as usize)?.to_vec()
        } else {
            Vec::new()
        };
        Ok(Self {
            cache_id,
            compressed_len,
            payload,
        })
    }

    pub fn is_select(&self) -> bool {
        self.compressed_len == 0
    }
}

/// A decoded Apple cursor bitmap: BGRA8888 pixels with an 8-bit alpha plane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppleCursorBitmap {
    pub width: usize,
    pub height: usize,
    pub bgra: Vec<u8>,
}

/// Decompress and decode a `0x450` STORE payload: `w*h*4` BGRA bytes followed
/// by a `w*h` 8-bit alpha plane (separated, not interleaved).
pub fn decode_apple_cursor(
    width: usize,
    height: usize,
    compressed: &[u8],
) -> Result<AppleCursorBitmap> {
    let expected = width * height * 5;
    let raw = zlib_decompress(compressed, expected)?;
    if raw.len() < expected {
        return Err(WireError::UnexpectedEof {
            need: expected,
            have: raw.len(),
        });
    }
    let pixels = &raw[..width * height * 4];
    let alpha = &raw[width * height * 4..width * height * 4 + width * height];
    let mut bgra = vec![0u8; width * height * 4];
    for i in 0..width * height {
        bgra[i * 4] = pixels[i * 4];
        bgra[i * 4 + 1] = pixels[i * 4 + 1];
        bgra[i * 4 + 2] = pixels[i * 4 + 2];
        bgra[i * 4 + 3] = alpha[i];
    }
    Ok(AppleCursorBitmap {
        width,
        height,
        bgra,
    })
}

// ── 0x14 MiscStatus / 0x1f ClipboardSend ────────────────────────────────────

/// `0x14` MiscStatus body (after `u8 type || u8 pad`): `u16 body_len || u16 flags || u16 cmd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MiscStatus {
    pub body_len: u16,
    pub flags: u16,
    pub cmd: u16,
}

impl MiscStatus {
    /// `cmd` 12 = heartbeat, 2 = remote clipboard changed, 11 = user session changed.
    pub const CMD_CLIPBOARD_CHANGED: u16 = 2;
    pub const CMD_USER_SESSION_CHANGED: u16 = 11;
    pub const CMD_HEARTBEAT: u16 = 12;

    pub fn parse(body: &[u8]) -> Result<Self> {
        let mut r = Reader::new(body);
        let body_len = r.u16()?;
        let flags = r.u16()?;
        let cmd = r.u16()?;
        Ok(Self {
            body_len,
            flags,
            cmd,
        })
    }
}

/// `0x1f` ClipboardSend header (16 bytes): `u8 0x1f || u8 pad || u8 promise ||
/// u8 pad || u32 reserved || u32 uncompressed_size || u32 compressed_size`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClipboardSend {
    pub promise: u8,
    pub reserved: u32,
    pub uncompressed_size: u32,
    pub compressed_size: u32,
}

impl ClipboardSend {
    pub const HEADER_LEN: usize = 16;

    pub fn parse(header: &[u8]) -> Result<Self> {
        let mut r = Reader::new(header);
        let msg_type = r.u8()?;
        if msg_type != 0x1f {
            return Err(WireError::Invalid(format!(
                "expected ClipboardSend (0x1f), got {msg_type:#04x}"
            )));
        }
        r.skip(1)?;
        let promise = r.u8()?;
        r.skip(1)?;
        let reserved = r.u32()?;
        let uncompressed_size = r.u32()?;
        let compressed_size = r.u32()?;
        Ok(Self {
            promise,
            reserved,
            uncompressed_size,
            compressed_size,
        })
    }
}

/// One pasteboard flavor inside a `0x1f` ClipboardSend archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasteboardItem {
    pub uti: String,
    pub reserved: u32,
    /// (name, value) alias pairs, e.g. ("com.apple.ostype", "utf8").
    pub aliases: Vec<(String, String)>,
    pub data: Vec<u8>,
}

/// Parse the decompressed pasteboard archive from a `0x1f` ClipboardSend.
///
/// Layout: `u32 item_count`, then per item `u32 uti_len || uti || u32 reserved
/// || u32 alias_count || (u32 name_len || name || u32 val_len || val)×alias_count
/// || u32 primary_data_len || primary_data`.
///
/// An empty archive (zero bytes) means "no items".
pub fn parse_pasteboard_archive(data: &[u8]) -> Result<Vec<PasteboardItem>> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    let mut r = Reader::new(data);
    let item_count = r.u32()? as usize;
    let mut items = Vec::with_capacity(item_count.min(1024));
    for _ in 0..item_count {
        let uti_len = r.u32()? as usize;
        let uti = String::from_utf8_lossy(r.bytes(uti_len)?).into_owned();
        let reserved = r.u32()?;
        let alias_count = r.u32()? as usize;
        let mut aliases = Vec::with_capacity(alias_count.min(64));
        for _ in 0..alias_count {
            let name_len = r.u32()? as usize;
            let name = String::from_utf8_lossy(r.bytes(name_len)?).into_owned();
            let val_len = r.u32()? as usize;
            let val = String::from_utf8_lossy(r.bytes(val_len)?).into_owned();
            aliases.push((name, val));
        }
        let data_len = r.u32()? as usize;
        let data = r.bytes(data_len)?.to_vec();
        items.push(PasteboardItem {
            uti,
            reserved,
            aliases,
            data,
        });
    }
    Ok(items)
}

/// Extract the plain-text payload from parsed pasteboard items (prefers
/// `public.utf8-plain-text`, falls back to `com.apple.traditional-mac-plain-text`
/// and `public.utf16-plain-text`).
pub fn pasteboard_text(items: &[PasteboardItem]) -> Option<String> {
    let find = |uti: &str| items.iter().find(|i| i.uti == uti);
    if let Some(i) = find("public.utf8-plain-text") {
        return Some(String::from_utf8_lossy(&i.data).into_owned());
    }
    if let Some(i) = find("com.apple.traditional-mac-plain-text") {
        return Some(String::from_utf8_lossy(&i.data).into_owned());
    }
    if let Some(i) = find("public.utf16-plain-text") {
        let units: Vec<u16> = i
            .data
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return Some(String::from_utf16_lossy(&units));
    }
    None
}

/// Decompress a zlib stream into at most `max_out` bytes.
pub fn zlib_decompress(compressed: &[u8], max_out: usize) -> Result<Vec<u8>> {
    let mut decompress = Decompress::new(true);
    let mut out = Vec::with_capacity(max_out.min(64 * 1024));
    let mut buf = vec![0u8; 64 * 1024];
    let mut consumed = 0usize;
    loop {
        let before_in = decompress.total_in();
        let before_out = decompress.total_out();
        let status = decompress
            .decompress(&compressed[consumed..], &mut buf, FlushDecompress::Sync)
            .map_err(|e| WireError::Invalid(format!("zlib: {e}")))?;
        let produced = (decompress.total_out() - before_out) as usize;
        out.extend_from_slice(&buf[..produced]);
        consumed = decompress.total_in() as usize;
        if out.len() > max_out || out.len() > MAX_DECOMPRESSED {
            return Err(WireError::Invalid("zlib expansion limit exceeded".into()));
        }
        if status == Status::StreamEnd || (produced == 0 && decompress.total_in() == before_in) {
            break;
        }
        if consumed >= compressed.len() && produced == 0 {
            break;
        }
    }
    Ok(out)
}

// ── 0x3e8 / 0x3e9 / 0x3ea Apple still-image codecs ─────────────────────────
//
// Each is zlib-compressed packed rows, with its own persistent deflate stream
// (like RFB zlib 0x06): a rectangle is a u32 length followed by that many
// bytes of the stream. Rows start on a byte boundary.
//
//   0x3e8  1 bit per pixel, MSB first (1 = white, 0 = black)
//           row = (w + 7) / 8 bytes
//   0x3e9  4-bit grey, high nibble first (15 = white)
//           row = (w + 1) / 2 bytes
//   0x3ea  big-endian u16, RGB 5-5-5 below an unused top bit
//           row = 2w bytes
//
// Note on 0x3ea: the public protocol write-ups disagreed on the bit layout
// (RGB 5-5-5 with an unused top bit vs RGB 5-6-5). A live capture from
// screensharingd settled it: every channel value in the decoded frame is one
// of the 32 5-bit expansion values (v << 3 | v >> 2) and none needs 6 bits,
// so the layout is RGB 5-5-5 with bit 15 unused.

/// The persistent zlib streams for the Apple codec encodings (one stream per
/// encoding, plus the standard zlib 0x06 stream).
#[derive(Default)]
pub struct AppleCodecStreams {
    pub low: Option<crate::encodings::ZlibStream>,
    pub medium: Option<crate::encodings::ZlibStream>,
    pub high: Option<crate::encodings::ZlibStream>,
}

impl AppleCodecStreams {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Decode a `0x3e8` (1-bit) rectangle.
pub fn decode_apple_1bit(
    fb: &mut Framebuffer,
    rect: Rect,
    zlib: &mut crate::encodings::ZlibStream,
    payload: &[u8],
) -> Result<()> {
    let row_bytes = rect.width.div_ceil(8);
    let total = row_bytes * rect.height;
    zlib.begin(payload);
    let data = zlib.take_bytes(total)?;
    let mut bgra = vec![0u8; rect.width * rect.height * 4];
    for y in 0..rect.height {
        let row = &data[y * row_bytes..(y + 1) * row_bytes];
        for x in 0..rect.width {
            let bit = (row[x / 8] >> (7 - (x % 8))) & 1;
            let v = if bit != 0 { 255 } else { 0 };
            let i = (y * rect.width + x) * 4;
            bgra[i] = v;
            bgra[i + 1] = v;
            bgra[i + 2] = v;
            bgra[i + 3] = 255;
        }
    }
    fb.put_rect(rect.x, rect.y, rect.width, rect.height, &bgra);
    fb.mark_dirty(rect);
    Ok(())
}

/// Decode a `0x3e9` (4-bit grey) rectangle.
pub fn decode_apple_4bit(
    fb: &mut Framebuffer,
    rect: Rect,
    zlib: &mut crate::encodings::ZlibStream,
    payload: &[u8],
) -> Result<()> {
    let row_bytes = rect.width.div_ceil(2);
    let total = row_bytes * rect.height;
    zlib.begin(payload);
    let data = zlib.take_bytes(total)?;
    let mut bgra = vec![0u8; rect.width * rect.height * 4];
    for y in 0..rect.height {
        let row = &data[y * row_bytes..(y + 1) * row_bytes];
        for x in 0..rect.width {
            let byte = row[x / 2];
            let nibble = if x % 2 == 0 { byte >> 4 } else { byte & 0x0f };
            let v = nibble * 17; // 0..15 -> 0..255
            let i = (y * rect.width + x) * 4;
            bgra[i] = v;
            bgra[i + 1] = v;
            bgra[i + 2] = v;
            bgra[i + 3] = 255;
        }
    }
    fb.put_rect(rect.x, rect.y, rect.width, rect.height, &bgra);
    fb.mark_dirty(rect);
    Ok(())
}

/// Decode a `0x3ea` (16-bit RGB 5-5-5, big-endian) rectangle.
pub fn decode_apple_16bit(
    fb: &mut Framebuffer,
    rect: Rect,
    zlib: &mut crate::encodings::ZlibStream,
    payload: &[u8],
) -> Result<()> {
    let row_bytes = rect.width * 2;
    let total = row_bytes * rect.height;
    zlib.begin(payload);
    let data = zlib.take_bytes(total)?;
    // Convert one row at a time into a reused row buffer and write it straight
    // into the framebuffer (avoids a full-frame 4x allocation per rectangle).
    let mut row_out = vec![0u8; rect.width * 4];
    for y in 0..rect.height {
        let row = &data[y * row_bytes..(y + 1) * row_bytes];
        for x in 0..rect.width {
            let px = u16::from_be_bytes([row[x * 2], row[x * 2 + 1]]);
            // Bit 15 unused; RGB 5-5-5.
            let r5 = ((px >> 10) & 0x1f) as u8;
            let g5 = ((px >> 5) & 0x1f) as u8;
            let b5 = (px & 0x1f) as u8;
            let i = x * 4;
            row_out[i] = (b5 << 3) | (b5 >> 2);
            row_out[i + 1] = (g5 << 3) | (g5 >> 2);
            row_out[i + 2] = (r5 << 3) | (r5 >> 2);
            row_out[i + 3] = 255;
        }
        fb.put_row(rect.x, rect.y + y, &row_out);
    }
    fb.mark_dirty(rect);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encodings::ZlibStream;
    use crate::wire::Writer;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    fn compress(data: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    fn layout_payload(displays: &[(u16, u16)]) -> Vec<u8> {
        // payload: u16 payload_len, u16 version, u16 scaled_w, u16 scaled_h,
        // u16 backing_w, u16 backing_h, u32 current_display, u32 flags,
        // u16 display_count, then 0x38-byte records.
        let records_len = displays.len() * 0x38;
        let payload_len = 0x14 + records_len;
        let mut w = Writer::new();
        w.u16(payload_len as u16)
            .u16(5)
            .u16(1920)
            .u16(1080)
            .u16(1920)
            .u16(1080)
            .u32(0xffffffff)
            .u32(0x0200_0000)
            .u16(displays.len() as u16);
        for &(sw, sh) in displays {
            w.f64(2.0)
                .f64(1.0)
                .u32(42)
                .u16(0)
                .u16(0)
                .u16(sw)
                .u16(sh)
                .u16(0)
                .u16(0)
                .u16(sw)
                .u16(sh)
                .u32(1)
                .u8(32)
                .u8(24)
                .u8(0)
                .u8(1)
                .u16(255)
                .u16(255)
                .u16(255)
                .u8(16)
                .u8(8)
                .u8(0)
                .zeros(3);
        }
        w.into_vec()
    }

    #[test]
    fn display_layout_parses_geometry() {
        let payload = layout_payload(&[(1920, 1080)]);
        let layout = DisplayLayout::parse(&payload).unwrap();
        assert_eq!(layout.version, 5);
        assert_eq!(layout.current_display, 0xffffffff);
        assert_eq!(layout.flags, 0x0200_0000);
        assert_eq!(layout.display_count, 1);
        assert_eq!(layout.displays.len(), 1);
        assert_eq!(layout.geometry(), (1920, 1080));
        assert_eq!(layout.backing_geometry(), (1920, 1080));
        assert_eq!(layout.displays[0].display_id, 42);
        assert_eq!(layout.displays[0].scale_factor, 1.0);
        assert_eq!(layout.displays[0].scale_or_refresh, 2.0);
        assert_eq!(layout.displays[0].bits_per_pixel, 32);
        assert_eq!(layout.displays[0].red_shift, 16);
    }

    #[test]
    fn display_layout_multiple_displays() {
        let payload = layout_payload(&[(1920, 1080), (1280, 800)]);
        let layout = DisplayLayout::parse(&payload).unwrap();
        assert_eq!(layout.display_count, 2);
        assert_eq!(layout.displays.len(), 2);
        assert_eq!(layout.displays[1].scaled_bounds.2, 1280);
        assert_eq!(layout.displays[1].scaled_bounds.3, 800);
    }

    #[test]
    fn display_layout_hi_dpi_scaled_vs_backing() {
        let mut payload = layout_payload(&[(1920, 1080)]);
        // Patch the header: scaled 1920x1080 at +0x04, backing 3840x2160 at +0x08.
        payload[4..6].copy_from_slice(&1920u16.to_be_bytes());
        payload[6..8].copy_from_slice(&1080u16.to_be_bytes());
        payload[8..10].copy_from_slice(&3840u16.to_be_bytes());
        payload[10..12].copy_from_slice(&2160u16.to_be_bytes());
        let layout = DisplayLayout::parse(&payload).unwrap();
        assert_eq!(layout.geometry(), (1920, 1080));
        assert_eq!(layout.backing_geometry(), (3840, 2160));
    }

    #[test]
    fn vendor_keysyms_parses() {
        let raw = [
            0x00u8, 0x14, 0x00, 0x01, 0x00, 0x04, 0x10, 0x08, 0xfd, 0x00, 0x10, 0x08, 0xfd, 0x01,
            0x10, 0x08, 0xfd, 0x02, 0x10, 0x08, 0xfd, 0x03,
        ];
        let vk = VendorKeysyms::parse(&raw).unwrap();
        assert_eq!(vk.header_count, 0x14);
        assert_eq!(vk.header_version, 1);
        assert_eq!(vk.value_count, 4);
        assert_eq!(
            vk.keysyms,
            vec![0x1008FD00, 0x1008FD01, 0x1008FD02, 0x1008FD03]
        );
    }

    #[test]
    fn keyboard_input_source_parses() {
        let id = b"com.apple.keylayout.ABC";
        let mut w = Writer::new();
        w.u16((id.len() + 8) as u16)
            .u16(1)
            .u32(0)
            .u16(id.len() as u16)
            .bytes(id);
        let v = w.into_vec();
        let kis = KeyboardInputSource::parse(&v).unwrap();
        assert_eq!(kis.prefix_length, (id.len() + 8) as u16);
        assert_eq!(kis.version_marker, 1);
        assert_eq!(kis.keyboard_input_flags, 0);
        assert_eq!(kis.input_source_id, "com.apple.keylayout.ABC");
    }

    #[test]
    fn device_info_parses() {
        let id = b"Mac14,13\0";
        let color = b"Space Gray\0";
        let enclosure = b"Space Gray\0";
        let info_block = id.len() + color.len() + enclosure.len() + 4;
        let mut w = Writer::new();
        w.u16((info_block + 0x10) as u16)
            .u16(2)
            .u32(1)
            .u32(0)
            .u16(id.len() as u16)
            .u16(color.len() as u16)
            .u16(enclosure.len() as u16)
            .bytes(id)
            .bytes(color)
            .bytes(enclosure)
            .u32(0x12345678);
        let v = w.into_vec();
        let di = DeviceInfo::parse(&v).unwrap();
        assert_eq!(di.block_pair_count, 2);
        assert_eq!(di.structure_version, 1);
        assert_eq!(di.device_identifier, "Mac14,13");
        assert_eq!(di.device_color, "Space Gray");
        assert_eq!(di.enclosure_color, "Space Gray");
        assert_eq!(di.housing_color, 0x12345678);
    }

    #[test]
    fn media_stream_announce_parses() {
        let mut w = Writer::new();
        w.u16(12).u32(1).u16(5900).u16(2).u16(5902).u16(0);
        let v = w.into_vec();
        let m = MediaStreamAnnounce::parse(&v).unwrap();
        assert_eq!(m.version, 1);
        assert_eq!(m.base_udp_port, 5900);
        assert_eq!(m.stream_count, 2);
        assert_eq!(m.next_stream_port, 5902);
    }

    #[test]
    fn apple_cursor_select_and_store() {
        let sel = AppleCursor::parse(&[0, 0, 3, 0xe8, 0, 0, 0, 0]).unwrap();
        assert!(sel.is_select());
        assert_eq!(sel.cache_id, 0x3e8);
        assert!(sel.payload.is_empty());

        let payload = compress(&[1u8; 4]);
        let mut body = Writer::new();
        body.u32(0x3e9).u32(payload.len() as u32).bytes(&payload);
        let body = body.into_vec();
        let store = AppleCursor::parse(&body).unwrap();
        assert!(!store.is_select());
        assert_eq!(store.cache_id, 0x3e9);
        assert_eq!(store.payload, payload);
    }

    #[test]
    fn decode_apple_cursor_separates_alpha_plane() {
        // 2x1 cursor: 8 bytes BGRA then 2 bytes alpha.
        let raw = [10u8, 20, 30, 0, 40, 50, 60, 0, 128, 255];
        let compressed = compress(&raw);
        let bmp = decode_apple_cursor(2, 1, &compressed).unwrap();
        assert_eq!(bmp.width, 2);
        assert_eq!(bmp.height, 1);
        assert_eq!(&bmp.bgra[..4], &[10, 20, 30, 128]);
        assert_eq!(&bmp.bgra[4..8], &[40, 50, 60, 255]);
    }

    #[test]
    fn misc_status_parses() {
        // 14 00 0004 0001 000c -> body after type+pad = 0004 0001 000c
        let m = MiscStatus::parse(&[0x00, 0x04, 0x00, 0x01, 0x00, 0x0c]).unwrap();
        assert_eq!(m.body_len, 4);
        assert_eq!(m.flags, 1);
        assert_eq!(m.cmd, MiscStatus::CMD_HEARTBEAT);

        let m2 = MiscStatus::parse(&[0x00, 0x04, 0x00, 0x01, 0x00, 0x02]).unwrap();
        assert_eq!(m2.cmd, MiscStatus::CMD_CLIPBOARD_CHANGED);
    }

    #[test]
    fn clipboard_send_header_parses() {
        let mut w = Writer::new();
        w.u8(0x1f).u8(0).u8(1).u8(0).u32(0).u32(100).u32(42);
        let v = w.into_vec();
        assert_eq!(v.len(), ClipboardSend::HEADER_LEN);
        let cs = ClipboardSend::parse(&v).unwrap();
        assert_eq!(cs.promise, 1);
        assert_eq!(cs.uncompressed_size, 100);
        assert_eq!(cs.compressed_size, 42);
        assert!(ClipboardSend::parse(&[0x1e; 16]).is_err());
    }

    #[test]
    fn pasteboard_archive_roundtrip() {
        let mut w = Writer::new();
        w.u32(1); // item_count
        let uti = b"public.utf8-plain-text";
        w.u32(uti.len() as u32).bytes(uti).u32(0).u32(1);
        let name = b"com.apple.ostype";
        let val = b"utf8";
        w.u32(name.len() as u32)
            .bytes(name)
            .u32(val.len() as u32)
            .bytes(val);
        let text = b"Hello, clipboard";
        w.u32(text.len() as u32).bytes(text);
        let archive = w.into_vec();

        let items = parse_pasteboard_archive(&archive).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].uti, "public.utf8-plain-text");
        assert_eq!(
            items[0].aliases,
            vec![("com.apple.ostype".to_string(), "utf8".to_string())]
        );
        assert_eq!(items[0].data, text);
        assert_eq!(
            pasteboard_text(&items),
            Some("Hello, clipboard".to_string())
        );
    }

    #[test]
    fn empty_pasteboard_archive_is_no_items() {
        assert_eq!(parse_pasteboard_archive(&[]).unwrap(), Vec::new());
        assert_eq!(pasteboard_text(&[]), None);
    }

    #[test]
    fn pasteboard_utf16_fallback() {
        let mut w = Writer::new();
        w.u32(1);
        let uti = b"public.utf16-plain-text";
        w.u32(uti.len() as u32).bytes(uti).u32(0).u32(0);
        let text: Vec<u16> = "Hi".encode_utf16().collect();
        let bytes: Vec<u8> = text.iter().flat_map(|u| u.to_be_bytes()).collect();
        w.u32(bytes.len() as u32).bytes(&bytes);
        let items = parse_pasteboard_archive(&w.into_vec()).unwrap();
        assert_eq!(pasteboard_text(&items), Some("Hi".to_string()));
    }

    #[test]
    fn zlib_decompress_roundtrip() {
        let data = b"hello world hello world hello world";
        let compressed = compress(data);
        assert_eq!(zlib_decompress(&compressed, 1024).unwrap(), data);
    }

    #[test]
    fn apple_1bit_codec_decodes() {
        // 8x1 pixels: 10101010 -> 1=white, 0=black
        let raw = [0b1010_1010u8];
        let compressed = compress(&raw);
        let mut fb = Framebuffer::new(8, 1);
        let mut z = ZlibStream::new();
        decode_apple_1bit(&mut fb, Rect::new(0, 0, 8, 1), &mut z, &compressed).unwrap();
        assert_eq!(&fb.pixels()[..4], &[255, 255, 255, 255]);
        assert_eq!(&fb.pixels()[4..8], &[0, 0, 0, 255]);
        assert_eq!(&fb.pixels()[8..12], &[255, 255, 255, 255]);
    }

    #[test]
    fn apple_4bit_codec_decodes() {
        // 2x1 pixels: 0xF0 -> 15 (white), 0 (black)
        let raw = [0xF0u8];
        let compressed = compress(&raw);
        let mut fb = Framebuffer::new(2, 1);
        let mut z = ZlibStream::new();
        decode_apple_4bit(&mut fb, Rect::new(0, 0, 2, 1), &mut z, &compressed).unwrap();
        assert_eq!(&fb.pixels()[..4], &[255, 255, 255, 255]);
        assert_eq!(&fb.pixels()[4..8], &[0, 0, 0, 255]);
    }

    #[test]
    fn apple_16bit_codec_decodes_555() {
        // Pure red: r5=31, g5=0, b5=0 -> 0b0_11111_00000_00000 = 0x7C00
        // Pure green: 0x03E0, pure blue: 0x001F
        let raw = [0x7Cu8, 0x00, 0x03, 0xE0, 0x00, 0x1F];
        let compressed = compress(&raw);
        let mut fb = Framebuffer::new(3, 1);
        let mut z = ZlibStream::new();
        decode_apple_16bit(&mut fb, Rect::new(0, 0, 3, 1), &mut z, &compressed).unwrap();
        assert_eq!(&fb.pixels()[..4], &[0, 0, 255, 255]); // BGRA red
        assert_eq!(&fb.pixels()[4..8], &[0, 255, 0, 255]); // green
        assert_eq!(&fb.pixels()[8..12], &[255, 0, 0, 255]); // blue
    }
}
