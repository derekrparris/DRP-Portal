// SPDX-License-Identifier: Apache-2.0
//! Framebuffer encoding decoders: Raw, CopyRect, Hextile, ZRLE, zlib (0x06),
//! and the cursor pseudo-encodings.
//!
//! All decoders write into a [`Framebuffer`] and mark the touched tiles dirty.
//! ZRLE and zlib share one persistent zlib stream per connection.

use flate2::{Decompress, FlushDecompress, Status};

use crate::framebuffer::{Framebuffer, Rect};
use crate::handshake::PixelFormat;
use crate::wire::{Reader, Result, WireError};

/// Maximum decompressed bytes we will accept for a single rectangle.
const MAX_DECOMPRESSED: usize = 256 * 1024 * 1024;

/// A persistent zlib stream shared across ZRLE / zlib rectangles.
///
/// The decompressor state (sliding window) persists for the whole connection.
/// Each rectangle supplies its own payload; `begin` resets the per-call cursor.
pub struct ZlibStream {
    decompress: Decompress,
    /// Decompressed bytes not yet taken. `out[out_pos..]` is pending.
    out: Vec<u8>,
    out_pos: usize,
    /// Reusable decompression scratch buffer (avoids a 64 KiB alloc per call).
    scratch: Vec<u8>,
    input: Vec<u8>,
    consumed: usize,
}

impl Default for ZlibStream {
    fn default() -> Self {
        Self::new()
    }
}

impl ZlibStream {
    pub fn new() -> Self {
        Self {
            decompress: Decompress::new(true),
            out: Vec::new(),
            out_pos: 0,
            scratch: vec![0u8; 64 * 1024],
            input: Vec::new(),
            consumed: 0,
        }
    }

    /// Start decoding a new rectangle payload.
    ///
    /// Any bytes of the previous payload that were not yet fed to the
    /// decompressor are kept in front of the new payload: the zlib stream is
    /// one continuous stream for the whole connection, so dropping input
    /// would desynchronise it.
    pub fn begin(&mut self, payload: &[u8]) {
        if self.consumed > 0 {
            if self.consumed >= self.input.len() {
                self.input.clear();
            } else {
                self.input.drain(..self.consumed);
            }
        }
        self.input.extend_from_slice(payload);
        self.consumed = 0;
    }

    /// Bytes of the current payload consumed so far.
    pub fn consumed(&self) -> usize {
        self.consumed
    }

    /// Pull from the current payload until at least `n` decompressed bytes
    /// are pending.
    fn ensure(&mut self, n: usize) -> Result<()> {
        while self.out.len() - self.out_pos < n {
            let before_in = self.decompress.total_in();
            let before_out = self.decompress.total_out();
            let status = self
                .decompress
                .decompress(
                    &self.input[self.consumed..],
                    &mut self.scratch,
                    FlushDecompress::None,
                )
                .map_err(|e| WireError::Invalid(format!("zlib: {e}")))?;
            let produced = (self.decompress.total_out() - before_out) as usize;
            // `total_in` is cumulative for the whole stream, so take the delta
            // to advance the offset into this payload.
            let consumed_now = (self.decompress.total_in() - before_in) as usize;
            self.out.extend_from_slice(&self.scratch[..produced]);
            self.consumed += consumed_now;
            if self.out.len() - self.out_pos > MAX_DECOMPRESSED {
                return Err(WireError::Invalid("zlib expansion limit exceeded".into()));
            }
            if produced == 0 && consumed_now == 0 {
                return match status {
                    Status::StreamEnd => Err(WireError::Invalid(
                        "zlib stream ended before data was complete".into(),
                    )),
                    _ => Err(WireError::UnexpectedEof {
                        need: n - (self.out.len() - self.out_pos),
                        have: 0,
                    }),
                };
            }
        }
        Ok(())
    }

    fn take(&mut self, n: usize) -> Result<Vec<u8>> {
        self.ensure(n)?;
        let out = self.out[self.out_pos..self.out_pos + n].to_vec();
        self.out_pos += n;
        if self.out_pos == self.out.len() {
            self.out.clear();
            self.out_pos = 0;
        } else if self.out_pos >= 64 * 1024 {
            // Compact occasionally so the buffer does not grow unboundedly.
            self.out.drain(..self.out_pos);
            self.out_pos = 0;
        }
        Ok(out)
    }

    /// Pull exactly `n` decompressed bytes from the current payload.
    pub fn take_bytes(&mut self, n: usize) -> Result<Vec<u8>> {
        self.take(n)
    }

    fn take_u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
}

/// Decode a Raw rectangle: `w * h` pixels in the negotiated pixel format.
pub fn decode_raw(fb: &mut Framebuffer, pf: &PixelFormat, rect: Rect, data: &[u8]) -> Result<()> {
    let bpp = pf.bytes_per_pixel();
    let needed = rect.width * rect.height * bpp;
    if data.len() < needed {
        return Err(WireError::UnexpectedEof {
            need: needed,
            have: data.len(),
        });
    }
    let mut bgra = vec![0u8; rect.width * rect.height * 4];
    for i in 0..rect.width * rect.height {
        let px = &data[i * bpp..(i + 1) * bpp];
        let (r, g, b) = pixel_to_rgb(pf, px);
        bgra[i * 4] = b;
        bgra[i * 4 + 1] = g;
        bgra[i * 4 + 2] = r;
        bgra[i * 4 + 3] = 255;
    }
    fb.put_rect(rect.x, rect.y, rect.width, rect.height, &bgra);
    fb.mark_dirty(rect);
    Ok(())
}

/// Scale a channel value from `0..=max` to `0..=255`.
#[inline]
fn scale(v: u32, max: u16) -> u8 {
    if max == 0 {
        return 0;
    }
    ((v * 255) / max as u32) as u8
}

/// Convert a wire pixel in `pf` to (r, g, b).
#[inline]
pub fn pixel_to_rgb(pf: &PixelFormat, px: &[u8]) -> (u8, u8, u8) {
    match pf.bits_per_pixel {
        32 => {
            let v = if pf.big_endian {
                u32::from_be_bytes([px[0], px[1], px[2], px[3]])
            } else {
                u32::from_le_bytes([px[0], px[1], px[2], px[3]])
            };
            let r = scale((v >> pf.red_shift) & pf.red_max as u32, pf.red_max);
            let g = scale((v >> pf.green_shift) & pf.green_max as u32, pf.green_max);
            let b = scale((v >> pf.blue_shift) & pf.blue_max as u32, pf.blue_max);
            (r, g, b)
        }
        16 => {
            let v = if pf.big_endian {
                u16::from_be_bytes([px[0], px[1]])
            } else {
                u16::from_le_bytes([px[0], px[1]])
            } as u32;
            let r = scale((v >> pf.red_shift) & pf.red_max as u32, pf.red_max);
            let g = scale((v >> pf.green_shift) & pf.green_max as u32, pf.green_max);
            let b = scale((v >> pf.blue_shift) & pf.blue_max as u32, pf.blue_max);
            (r, g, b)
        }
        _ => (0, 0, 0),
    }
}

/// Decode a CopyRect rectangle: `src_x || src_y` in the payload.
pub fn decode_copy_rect(fb: &mut Framebuffer, rect: Rect, payload: &mut Reader<'_>) -> Result<()> {
    let src_x = payload.u16()? as usize;
    let src_y = payload.u16()? as usize;
    fb.copy_rect(src_x, src_y, rect.x, rect.y, rect.width, rect.height);
    fb.mark_dirty(rect);
    Ok(())
}

/// Convert one wire pixel to BGRA8888.
pub fn pixel_to_bgra(pf: &PixelFormat, bytes: &[u8]) -> [u8; 4] {
    let (r, g, b) = pixel_to_rgb(pf, bytes);
    [b, g, r, 255]
}

/// Decode a Hextile rectangle.
pub fn decode_hextile(
    fb: &mut Framebuffer,
    pf: &PixelFormat,
    rect: Rect,
    payload: &mut Reader<'_>,
) -> Result<()> {
    let bpp = pf.bytes_per_pixel();
    let mut bg = [0u8; 4];
    let mut fg = [0u8; 4];
    let mut y = 0;
    while y < rect.height {
        let th = 16.min(rect.height - y);
        let mut x = 0;
        while x < rect.width {
            let tw = 16.min(rect.width - x);
            let sub = payload.u8()?;
            if sub & 0x01 != 0 {
                // Raw tile: tw * th pixels.
                let n = tw * th * bpp;
                let data = payload.bytes(n)?;
                let mut bgra = vec![0u8; tw * th * 4];
                for i in 0..tw * th {
                    let px = pixel_to_bgra(pf, &data[i * bpp..(i + 1) * bpp]);
                    bgra[i * 4..i * 4 + 4].copy_from_slice(&px);
                }
                fb.put_rect(rect.x + x, rect.y + y, tw, th, &bgra);
            } else {
                if sub & 0x02 != 0 {
                    let px = payload.bytes(bpp)?;
                    bg = pixel_to_bgra(pf, px);
                }
                if sub & 0x04 != 0 {
                    let px = payload.bytes(bpp)?;
                    fg = pixel_to_bgra(pf, px);
                }
                // Fill with background.
                let mut bgra = vec![0u8; tw * th * 4];
                for chunk in bgra.chunks_exact_mut(4) {
                    chunk.copy_from_slice(&bg);
                }
                if sub & 0x08 != 0 {
                    // AnySubrects: u8 count, then each subrect.
                    let count = payload.u8()?;
                    for _ in 0..count {
                        // RFC 6143: SubrectsColoured (0x10) means each subrect
                        // starts with its own pixel; otherwise it uses fg.
                        let color = if sub & 0x10 != 0 {
                            let px = payload.bytes(bpp)?;
                            pixel_to_bgra(pf, px)
                        } else {
                            fg
                        };
                        let xy = payload.u8()?;
                        let wh = payload.u8()?;
                        let sx = (xy >> 4) as usize;
                        let sy = (xy & 0x0f) as usize;
                        let sw = ((wh >> 4) + 1) as usize;
                        let sh = ((wh & 0x0f) + 1) as usize;
                        for row in 0..sh.min(th.saturating_sub(sy)) {
                            for col in 0..sw.min(tw.saturating_sub(sx)) {
                                let i = ((sy + row) * tw + sx + col) * 4;
                                bgra[i..i + 4].copy_from_slice(&color);
                            }
                        }
                    }
                }
                fb.put_rect(rect.x + x, rect.y + y, tw, th, &bgra);
            }
            x += tw;
        }
        y += th;
    }
    fb.mark_dirty(rect);
    Ok(())
}

/// Length in bytes of a ZRLE/TRLE CPIXEL for `pf`.
///
/// RFC 6143 §7.7.5: a 32-bit true-colour pixel with depth at most 24 whose
/// red/green/blue bits all fit in the 3 least or 3 most significant bytes is
/// sent as a 3-byte CPIXEL.
fn cpixel_len(pf: &PixelFormat) -> usize {
    if pf.true_colour && pf.bits_per_pixel == 32 && pf.depth <= 24 {
        let mask = ((pf.red_max as u32) << pf.red_shift)
            | ((pf.green_max as u32) << pf.green_shift)
            | ((pf.blue_max as u32) << pf.blue_shift);
        if mask & 0xFF00_0000 == 0 || mask & 0x0000_00FF == 0 {
            return 3;
        }
    }
    pf.bytes_per_pixel()
}

/// Convert a CPIXEL to (r, g, b), expanding a 3-byte CPIXEL to the pixel
/// format's full 32-bit wire form first.
fn cpixel_to_rgb(pf: &PixelFormat, bytes: &[u8]) -> (u8, u8, u8) {
    if bytes.len() == pf.bytes_per_pixel() {
        return pixel_to_rgb(pf, bytes);
    }
    let mask = ((pf.red_max as u32) << pf.red_shift)
        | ((pf.green_max as u32) << pf.green_shift)
        | ((pf.blue_max as u32) << pf.blue_shift);
    let fits_lsb = mask & 0xFF00_0000 == 0;
    let full = match (fits_lsb, pf.big_endian) {
        (true, false) => [bytes[0], bytes[1], bytes[2], 0],
        (true, true) => [0, bytes[0], bytes[1], bytes[2]],
        (false, false) => [0, bytes[0], bytes[1], bytes[2]],
        (false, true) => [bytes[0], bytes[1], bytes[2], 0],
    };
    pixel_to_rgb(pf, &full)
}

/// RLE run length shared by Plain RLE and Palette RLE: one more than the sum
/// of the bytes, continuing while a byte is 255 (RFC 6143 §7.7.5).
fn read_rle_length(zlib: &mut ZlibStream) -> Result<usize> {
    let mut length = 1usize;
    loop {
        let b = zlib.take_u8()?;
        length += b as usize;
        if b != 255 {
            return Ok(length);
        }
    }
}

/// Decode a ZRLE rectangle. The payload is a zlib stream (persistent across
/// rectangles); the decompressed data is a sequence of 64×64 tiles in the
/// TRLE subencoding scheme (RFC 6143 §7.7.6).
pub fn decode_zrle(
    fb: &mut Framebuffer,
    pf: &PixelFormat,
    rect: Rect,
    zlib: &mut ZlibStream,
    payload: &[u8],
) -> Result<()> {
    let cp = cpixel_len(pf);
    zlib.begin(payload);

    let mut y = 0;
    while y < rect.height {
        let th = 64.min(rect.height - y);
        let mut x = 0;
        while x < rect.width {
            let tw = 64.min(rect.width - x);
            let sub = zlib.take_u8()?;
            let mut bgra = vec![0u8; tw * th * 4];
            match sub {
                0 => {
                    // Raw tile: CPIXELs too, not full PIXELs.
                    let data = zlib.take(tw * th * cp)?;
                    for i in 0..tw * th {
                        let (r, g, b) = cpixel_to_rgb(pf, &data[i * cp..(i + 1) * cp]);
                        bgra[i * 4] = b;
                        bgra[i * 4 + 1] = g;
                        bgra[i * 4 + 2] = r;
                        bgra[i * 4 + 3] = 255;
                    }
                }
                1 => {
                    // Solid tile.
                    let px = zlib.take(cp)?;
                    let (r, g, b) = cpixel_to_rgb(pf, &px);
                    for i in 0..tw * th {
                        bgra[i * 4..i * 4 + 4].copy_from_slice(&[b, g, r, 255]);
                    }
                }
                2..=16 => {
                    // Packed palette: `sub` colours, then packed indices.
                    let palette_len = sub as usize;
                    let mut palette = Vec::with_capacity(palette_len);
                    for _ in 0..palette_len {
                        let px = zlib.take(cp)?;
                        let (r, g, b) = cpixel_to_rgb(pf, &px);
                        palette.push([b, g, r, 255]);
                    }
                    let bits = if palette_len <= 2 {
                        1
                    } else if palette_len <= 4 {
                        2
                    } else {
                        4
                    };
                    let row_bytes = (tw * bits).div_ceil(8);
                    let packed = zlib.take(row_bytes * th)?;
                    for row in 0..th {
                        for col in 0..tw {
                            let bit_index = col * bits;
                            let byte = packed[row * row_bytes + bit_index / 8];
                            let shift = 8 - bits - (bit_index % 8);
                            let idx = ((byte >> shift) & ((1 << bits) - 1)) as usize;
                            let c = palette.get(idx).copied().unwrap_or([0, 0, 0, 255]);
                            let i = (row * tw + col) * 4;
                            bgra[i..i + 4].copy_from_slice(&c);
                        }
                    }
                }
                128 => {
                    // Plain RLE: runs of (CPIXEL, length) until the tile is full.
                    let mut pos = 0usize;
                    while pos < tw * th {
                        let px = zlib.take(cp)?;
                        let (r, g, b) = cpixel_to_rgb(pf, &px);
                        let color = [b, g, r, 255];
                        let run = read_rle_length(zlib)?;
                        let take = run.min(tw * th - pos);
                        for i in pos..pos + take {
                            bgra[i * 4..i * 4 + 4].copy_from_slice(&color);
                        }
                        pos += take;
                    }
                }
                130..=255 => {
                    // Palette RLE: `sub - 128` colours, then runs of
                    // (palette index, optional length).
                    let palette_len = (sub - 128) as usize;
                    let mut palette = Vec::with_capacity(palette_len);
                    for _ in 0..palette_len {
                        let px = zlib.take(cp)?;
                        let (r, g, b) = cpixel_to_rgb(pf, &px);
                        palette.push([b, g, r, 255]);
                    }
                    let mut pos = 0usize;
                    while pos < tw * th {
                        let index_byte = zlib.take_u8()?;
                        let idx = (index_byte & 0x7f) as usize;
                        let color = palette.get(idx).copied().unwrap_or([0, 0, 0, 255]);
                        let run = if index_byte & 0x80 == 0 {
                            1
                        } else {
                            read_rle_length(zlib)?
                        };
                        let take = run.min(tw * th - pos);
                        for i in pos..pos + take {
                            bgra[i * 4..i * 4 + 4].copy_from_slice(&color);
                        }
                        pos += take;
                    }
                }
                17..=127 | 129 => {
                    return Err(WireError::Invalid(format!(
                        "ZRLE subencoding {sub} is not defined"
                    )));
                }
            }
            fb.put_rect(rect.x + x, rect.y + y, tw, th, &bgra);
            x += tw;
        }
        y += th;
    }
    fb.mark_dirty(rect);
    Ok(())
}

/// Decode a zlib (0x06) rectangle: 32-bit pixels compressed with a persistent
/// zlib stream, no tile framing.
pub fn decode_zlib(
    fb: &mut Framebuffer,
    pf: &PixelFormat,
    rect: Rect,
    zlib: &mut ZlibStream,
    payload: &[u8],
) -> Result<()> {
    let bpp = pf.bytes_per_pixel();
    let n = rect.width * rect.height * bpp;
    zlib.begin(payload);
    let data = zlib.take(n)?;
    let mut bgra = vec![0u8; rect.width * rect.height * 4];
    for i in 0..rect.width * rect.height {
        let (r, g, b) = pixel_to_rgb(pf, &data[i * bpp..(i + 1) * bpp]);
        bgra[i * 4] = b;
        bgra[i * 4 + 1] = g;
        bgra[i * 4 + 2] = r;
        bgra[i * 4 + 3] = 255;
    }
    fb.put_rect(rect.x, rect.y, rect.width, rect.height, &bgra);
    fb.mark_dirty(rect);
    Ok(())
}

/// A decoded cursor shape (RichCursor / Apple cursor).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CursorImage {
    pub width: usize,
    pub height: usize,
    pub hotspot_x: usize,
    pub hotspot_y: usize,
    /// BGRA8888 pixels; alpha is 0 or 255 from the 1-bit mask.
    pub bgra: Vec<u8>,
}

/// Decode a RichCursor (`-239`): pixels + 1-bit mask.
pub fn decode_rich_cursor(
    pf: &PixelFormat,
    width: usize,
    height: usize,
    payload: &mut Reader<'_>,
) -> Result<CursorImage> {
    let bpp = pf.bytes_per_pixel();
    let pixels = payload.bytes(width * height * bpp)?;
    let mask_row = width.div_ceil(8);
    let mask = payload.bytes(mask_row * height)?;
    let mut bgra = vec![0u8; width * height * 4];
    for y in 0..height {
        for x in 0..width {
            let i = y * width + x;
            let (r, g, b) = pixel_to_rgb(pf, &pixels[i * bpp..(i + 1) * bpp]);
            let bit = (mask[y * mask_row + x / 8] >> (7 - (x % 8))) & 1;
            bgra[i * 4] = b;
            bgra[i * 4 + 1] = g;
            bgra[i * 4 + 2] = r;
            bgra[i * 4 + 3] = if bit != 0 { 255 } else { 0 };
        }
    }
    Ok(CursorImage {
        width,
        height,
        hotspot_x: 0,
        hotspot_y: 0,
        bgra,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framebuffer::Rect;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    fn pf32() -> PixelFormat {
        PixelFormat::BGRA8888
    }

    fn compress(data: &[u8]) -> Vec<u8> {
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(data).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn raw_bgra_passthrough() {
        let mut fb = Framebuffer::new(4, 4);
        // BGRA8888 little-endian: bytes are B,G,R,A.
        let data: Vec<u8> = (0..16).flat_map(|i| [i as u8, 0, 0, 255]).collect();
        decode_raw(&mut fb, &pf32(), Rect::new(0, 0, 4, 4), &data).unwrap();
        assert_eq!(&fb.pixels()[..4], &[0, 0, 0, 255]);
        assert_eq!(&fb.pixels()[4..8], &[1, 0, 0, 255]);
        assert!(fb.has_dirty());
    }

    #[test]
    fn raw_rgb565_converts() {
        let mut fb = Framebuffer::new(2, 1);
        // RGB565 red = 0xF800 little-endian -> 00 F8
        let data = [0x00u8, 0xF8, 0x1F, 0x00]; // red, blue
        decode_raw(&mut fb, &PixelFormat::RGB565, Rect::new(0, 0, 2, 1), &data).unwrap();
        assert_eq!(&fb.pixels()[..4], &[0, 0, 255, 255]); // B=0,G=0,R=255
        assert_eq!(&fb.pixels()[4..8], &[255, 0, 0, 255]); // B=255
    }

    #[test]
    fn copy_rect_copies_pixels() {
        let mut fb = Framebuffer::new(4, 4);
        fb.put_pixel(0, 0, [9, 9, 9, 255]);
        let payload = [0u8, 0, 0, 0];
        let mut r = Reader::new(&payload);
        decode_copy_rect(&mut fb, Rect::new(2, 2, 1, 1), &mut r).unwrap();
        assert_eq!(
            &fb.pixels()[((2 * 4) + 2) * 4..((2 * 4) + 2) * 4 + 4],
            &[9, 9, 9, 255]
        );
    }

    #[test]
    fn hextile_solid_tile() {
        let mut fb = Framebuffer::new(16, 16);
        // subencoding 0x02 (background specified), then one BGRA pixel.
        let payload = [0x02u8, 10, 20, 30, 255];
        let mut r = Reader::new(&payload);
        decode_hextile(&mut fb, &pf32(), Rect::new(0, 0, 16, 16), &mut r).unwrap();
        assert_eq!(&fb.pixels()[..4], &[10, 20, 30, 255]);
        assert_eq!(
            &fb.pixels()[15 * 16 * 4..15 * 16 * 4 + 4],
            &[10, 20, 30, 255]
        );
    }

    #[test]
    fn hextile_raw_tile() {
        let mut fb = Framebuffer::new(2, 2);
        let mut payload = vec![0x01u8];
        payload.extend_from_slice(&[1, 2, 3, 255, 4, 5, 6, 255, 7, 8, 9, 255, 10, 11, 12, 255]);
        let mut r = Reader::new(&payload);
        decode_hextile(&mut fb, &pf32(), Rect::new(0, 0, 2, 2), &mut r).unwrap();
        assert_eq!(&fb.pixels()[12..16], &[10, 11, 12, 255]);
    }

    #[test]
    fn hextile_coloured_subrects() {
        let mut fb = Framebuffer::new(16, 16);
        let payload = [
            0x1eu8, 1, 2, 3, 255, // background
            4, 5, 6, 255, // foreground
            2,   // two subrects
            9, 8, 7, 255, 0x21, 0x10, // colour, x=2 y=1, w=2 h=1
            10, 11, 12, 255, 0x30, 0x00, // colour, x=3 y=0, w=1 h=1
        ];
        let mut r = Reader::new(&payload);
        decode_hextile(&mut fb, &pf32(), Rect::new(0, 0, 16, 16), &mut r).unwrap();
        assert_eq!(&fb.pixels()[..4], &[1, 2, 3, 255]);
        assert_eq!(&fb.pixels()[18 * 4..18 * 4 + 4], &[9, 8, 7, 255]);
        assert_eq!(&fb.pixels()[19 * 4..19 * 4 + 4], &[9, 8, 7, 255]);
        assert_eq!(&fb.pixels()[3 * 4..3 * 4 + 4], &[10, 11, 12, 255]);
        assert_eq!(&fb.pixels()[2 * 4..2 * 4 + 4], &[1, 2, 3, 255]);
    }

    #[test]
    fn hextile_uncoloured_subrect_uses_foreground() {
        let mut fb = Framebuffer::new(16, 16);
        let payload = [
            0x0eu8, 1, 2, 3, 255, // background
            4, 5, 6, 255, // foreground
            1,   // one subrect
            0x00, 0x00, // x=0 y=0, w=1 h=1
        ];
        let mut r = Reader::new(&payload);
        decode_hextile(&mut fb, &pf32(), Rect::new(0, 0, 16, 16), &mut r).unwrap();
        assert_eq!(&fb.pixels()[..4], &[4, 5, 6, 255]);
        assert_eq!(&fb.pixels()[4..8], &[1, 2, 3, 255]);
    }

    #[test]
    fn zrle_solid_tile() {
        let mut fb = Framebuffer::new(64, 64);
        let mut raw = vec![1u8]; // solid
        raw.extend_from_slice(&[5, 6, 7]); // 3-byte CPIXEL (BGRA8888, depth 24)
        let compressed = compress(&raw);
        let mut z = ZlibStream::new();
        decode_zrle(
            &mut fb,
            &pf32(),
            Rect::new(0, 0, 64, 64),
            &mut z,
            &compressed,
        )
        .unwrap();
        assert_eq!(&fb.pixels()[..4], &[5, 6, 7, 255]);
        assert_eq!(&fb.pixels()[63 * 64 * 4..63 * 64 * 4 + 4], &[5, 6, 7, 255]);
    }

    #[test]
    fn zrle_raw_tile() {
        let mut fb = Framebuffer::new(2, 2);
        let mut raw = vec![0u8]; // raw tile
        for i in 0..4u8 {
            raw.extend_from_slice(&[i, i, i]);
        }
        let compressed = compress(&raw);
        let mut z = ZlibStream::new();
        decode_zrle(&mut fb, &pf32(), Rect::new(0, 0, 2, 2), &mut z, &compressed).unwrap();
        assert_eq!(&fb.pixels()[12..16], &[3, 3, 3, 255]);
    }

    #[test]
    fn zrle_packed_palette() {
        let mut fb = Framebuffer::new(4, 1);
        let mut raw = vec![2u8]; // 2-color palette
        raw.extend_from_slice(&[0, 0, 0]); // color 0 (3-byte CPIXEL)
        raw.extend_from_slice(&[255, 255, 255]); // color 1
        raw.push(0b0101_0000); // indices: 0,1,0,1
        let compressed = compress(&raw);
        let mut z = ZlibStream::new();
        decode_zrle(&mut fb, &pf32(), Rect::new(0, 0, 4, 1), &mut z, &compressed).unwrap();
        assert_eq!(&fb.pixels()[..4], &[0, 0, 0, 255]);
        assert_eq!(&fb.pixels()[4..8], &[255, 255, 255, 255]);
        assert_eq!(&fb.pixels()[8..12], &[0, 0, 0, 255]);
        assert_eq!(&fb.pixels()[12..16], &[255, 255, 255, 255]);
    }

    #[test]
    fn zrle_plain_rle() {
        let mut fb = Framebuffer::new(4, 1);
        // sub = 128 (Plain RLE), 3-byte CPIXEL, then run length - 1 = 3.
        let mut raw = vec![128u8];
        raw.extend_from_slice(&[9, 8, 7]);
        raw.push(3);
        let compressed = compress(&raw);
        let mut z = ZlibStream::new();
        decode_zrle(&mut fb, &pf32(), Rect::new(0, 0, 4, 1), &mut z, &compressed).unwrap();
        for i in 0..4 {
            assert_eq!(&fb.pixels()[i * 4..i * 4 + 4], &[9, 8, 7, 255]);
        }
    }

    #[test]
    fn zrle_plain_rle_multiple_runs() {
        let mut fb = Framebuffer::new(4, 1);
        // Two runs, each with its own CPIXEL: 2 pixels of colour A, 2 of B.
        let mut raw = vec![128u8];
        raw.extend_from_slice(&[1, 2, 3]);
        raw.push(1); // run of 2
        raw.extend_from_slice(&[4, 5, 6]);
        raw.push(1); // run of 2
        let compressed = compress(&raw);
        let mut z = ZlibStream::new();
        decode_zrle(&mut fb, &pf32(), Rect::new(0, 0, 4, 1), &mut z, &compressed).unwrap();
        assert_eq!(&fb.pixels()[..4], &[1, 2, 3, 255]);
        assert_eq!(&fb.pixels()[4..8], &[1, 2, 3, 255]);
        assert_eq!(&fb.pixels()[8..12], &[4, 5, 6, 255]);
        assert_eq!(&fb.pixels()[12..16], &[4, 5, 6, 255]);
    }

    #[test]
    fn zrle_plain_rle_length_continuation() {
        // A 4x64 tile is 256 pixels: length 256 is encoded as [255, 0]
        // (one more than the sum of the bytes: 1 + 255 + 0).
        let mut fb = Framebuffer::new(4, 64);
        let mut raw = vec![128u8];
        raw.extend_from_slice(&[9, 8, 7]);
        raw.extend_from_slice(&[255, 0]);
        let compressed = compress(&raw);
        let mut z = ZlibStream::new();
        decode_zrle(
            &mut fb,
            &pf32(),
            Rect::new(0, 0, 4, 64),
            &mut z,
            &compressed,
        )
        .unwrap();
        assert_eq!(&fb.pixels()[..4], &[9, 8, 7, 255]);
        let last = 255 * 4;
        assert_eq!(&fb.pixels()[last..last + 4], &[9, 8, 7, 255]);
    }

    #[test]
    fn zrle_palette_rle() {
        let mut fb = Framebuffer::new(4, 1);
        // sub = 130 => palette of 2 CPIXELs, then Palette RLE runs.
        let mut raw = vec![130u8];
        raw.extend_from_slice(&[10, 20, 30]); // index 0
        raw.extend_from_slice(&[40, 50, 60]); // index 1
        raw.push(0x00); // index 0, run length 1
        raw.push(0x81); // index 1, run length follows
        raw.push(2); // run length 3
        let compressed = compress(&raw);
        let mut z = ZlibStream::new();
        decode_zrle(&mut fb, &pf32(), Rect::new(0, 0, 4, 1), &mut z, &compressed).unwrap();
        assert_eq!(&fb.pixels()[..4], &[10, 20, 30, 255]);
        for i in 1..4 {
            assert_eq!(&fb.pixels()[i * 4..i * 4 + 4], &[40, 50, 60, 255]);
        }
    }

    #[test]
    fn zrle_rejects_undefined_subencodings() {
        // 17..=126 are unused, and 127/129 (palette reuse) are not allowed in
        // ZRLE.
        for sub in [17u8, 126, 127, 129] {
            let mut fb = Framebuffer::new(1, 1);
            let compressed = compress(&[sub]);
            let mut z = ZlibStream::new();
            let err = decode_zrle(&mut fb, &pf32(), Rect::new(0, 0, 1, 1), &mut z, &compressed)
                .unwrap_err();
            assert!(
                err.to_string().contains("not defined"),
                "subencoding {sub}: {err}"
            );
        }
    }

    #[test]
    fn zrle_persistent_stream_across_rects() {
        let mut fb = Framebuffer::new(2, 2);
        let mut z = ZlibStream::new();

        // One continuous zlib stream, sync-flushed after each rectangle.
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        let mut raw1 = vec![1u8];
        raw1.extend_from_slice(&[1, 1, 1]);
        enc.write_all(&raw1).unwrap();
        enc.flush().unwrap();
        let chunk1 = enc.get_ref().clone();

        let mut raw2 = vec![1u8];
        raw2.extend_from_slice(&[3, 3, 3]);
        enc.write_all(&raw2).unwrap();
        let chunk2_full = enc.finish().unwrap();
        let chunk2 = &chunk2_full[chunk1.len()..];

        decode_zrle(&mut fb, &pf32(), Rect::new(0, 0, 2, 2), &mut z, &chunk1).unwrap();
        assert_eq!(&fb.pixels()[..4], &[1, 1, 1, 255]);

        decode_zrle(&mut fb, &pf32(), Rect::new(0, 0, 2, 2), &mut z, chunk2).unwrap();
        assert_eq!(&fb.pixels()[..4], &[3, 3, 3, 255]);
    }

    /// A ZRLE payload of raw (uncompressed) 64×64 tiles, each filled with a
    /// pixel derived from its index.
    fn zrle_raw_tiles(tiles: usize) -> Vec<u8> {
        let mut raw = Vec::with_capacity(tiles * (1 + 64 * 64 * 3));
        for t in 0..tiles {
            raw.push(0u8); // raw tile
            let px = (t % 251) as u8;
            for _ in 0..(64 * 64) {
                raw.extend_from_slice(&[px, 0, 0]);
            }
        }
        raw
    }

    #[test]
    fn zrle_persistent_stream_large_second_rect() {
        // Regression: `consumed` was set from the cumulative `total_in()`
        // while `input` only holds the current rectangle's payload, so a
        // second rectangle whose output exceeds the 64 KiB scratch buffer
        // panicked with "range start index out of range".
        let w = 256;
        let h = 256; // 4x4 tiles of 64x64
        let mut fb = Framebuffer::new(w, h);
        let mut z = ZlibStream::new();

        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        let mut raw1 = vec![1u8]; // solid tile
        raw1.extend_from_slice(&[1, 2, 3]);
        enc.write_all(&raw1).unwrap();
        enc.flush().unwrap();
        let chunk1 = enc.get_ref().clone();

        // Second rectangle: 16 raw tiles -> 16 * (1 + 12288) bytes, far more
        // than one 64 KiB scratch buffer, forcing several `decompress` calls.
        enc.write_all(&zrle_raw_tiles(16)).unwrap();
        let full = enc.finish().unwrap();
        let chunk2 = &full[chunk1.len()..];

        decode_zrle(&mut fb, &pf32(), Rect::new(0, 0, 64, 64), &mut z, &chunk1).unwrap();
        assert_eq!(&fb.pixels()[..4], &[1, 2, 3, 255]);

        decode_zrle(&mut fb, &pf32(), Rect::new(0, 0, w, h), &mut z, chunk2).unwrap();
        assert_eq!(&fb.pixels()[..4], &[0, 0, 0, 255]);
        // Tile 15 (bottom-right) has px = 15.
        let last = (w * h - 1) * 4;
        assert_eq!(&fb.pixels()[last..last + 4], &[15, 0, 0, 255]);
    }

    #[test]
    fn zrlib_begin_keeps_unconsumed_input() {
        // A rectangle whose decompressed output is larger than the 64 KiB
        // scratch leaves input unconsumed; `begin` must carry it into the
        // next payload instead of dropping it.
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&zrle_raw_tiles(8)).unwrap(); // ~128 KiB output
        enc.flush().unwrap();
        let chunk1 = enc.get_ref().clone();

        let mut z = ZlibStream::new();
        z.begin(&chunk1);
        // Pull the first 64 KiB of output only.
        let first = z.take_bytes(64 * 1024).unwrap();
        assert_eq!(first.len(), 64 * 1024);
        let leftover = z.consumed() < chunk1.len();
        assert!(leftover, "expected unconsumed input after a partial read");

        // Now hand it the rest of the stream as a new payload: the unconsumed
        // bytes must be decoded first.
        enc.write_all(&[1u8, 9, 9, 9]).unwrap(); // solid tile
        let full = enc.finish().unwrap();
        let chunk2 = &full[chunk1.len()..];
        z.begin(chunk2);
        // 8 tiles * (1 + 64*64*3) bytes + 4 bytes for the solid tile, minus the
        // 64 KiB already taken.
        let total = 8 * (1 + 64 * 64 * 3) + 4;
        let remaining = total - 64 * 1024;
        let rest = z.take_bytes(remaining).unwrap();
        assert_eq!(rest.len(), remaining);
        assert_eq!(&rest[rest.len() - 4..], &[1, 9, 9, 9]); // solid tile sub-byte + CPIXEL
    }

    #[test]
    fn zlib_rect_decodes() {
        let mut fb = Framebuffer::new(2, 1);
        let raw = [1u8, 2, 3, 255, 4, 5, 6, 255];
        let compressed = compress(&raw);
        let mut z = ZlibStream::new();
        decode_zlib(&mut fb, &pf32(), Rect::new(0, 0, 2, 1), &mut z, &compressed).unwrap();
        assert_eq!(&fb.pixels()[..4], &[1, 2, 3, 255]);
        assert_eq!(&fb.pixels()[4..8], &[4, 5, 6, 255]);
    }

    #[test]
    fn rich_cursor_mask_sets_alpha() {
        let mut payload = vec![10u8, 20, 30, 255, 40, 50, 60, 255];
        payload.push(0b1000_0000); // first pixel opaque, second transparent
        let mut r = Reader::new(&payload);
        let c = decode_rich_cursor(&pf32(), 2, 1, &mut r).unwrap();
        assert_eq!(c.bgra[3], 255);
        assert_eq!(c.bgra[7], 0);
        assert_eq!(&c.bgra[..3], &[10, 20, 30]);
    }
}
