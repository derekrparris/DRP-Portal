// SPDX-License-Identifier: Apache-2.0
//! Apple Screen Sharing High Performance extension messages.
//!
//! Covers the client→server messages of the cleartext prelude and the
//! encrypted preface, plus the server→client Apple control messages and the
//! display layout / keyboard / device metadata rectangles.
//!
//! References: Apple's High Performance extension as documented by the
//! public protocol write-up cited in docs/provenance.md (protocol facts only).
//! Byte layouts are tested in this module's unit tests.

use crate::wire::Writer;

/// Client→server message opcodes used by the High Performance extension.
pub mod c2s {
    pub const SCALE_FACTOR: u8 = 0x08;
    pub const AUTO_FRAMEBUFFER_UPDATE: u8 = 0x09;
    pub const SET_MODE: u8 = 0x0a;
    pub const CLIPBOARD_FETCH: u8 = 0x0b;
    pub const SET_DISPLAY: u8 = 0x0d;
    pub const ENCRYPTED_INPUT_EVENT: u8 = 0x10;
    pub const SET_ENCRYPTION: u8 = 0x12;
    pub const AUTO_PASTEBOARD: u8 = 0x15;
    pub const GESTURE_EVENT: u8 = 0x17;
    pub const SET_KEYBOARD_INPUT_SOURCE: u8 = 0x1a;
    pub const MEDIA_STREAM_OPTIONS: u8 = 0x1c;
    pub const SET_DISPLAY_CONFIGURATION: u8 = 0x1d;
    pub const VIEWER_INFO: u8 = 0x21;
}

/// Server→client message opcodes used by the High Performance extension.
pub mod s2c {
    pub const MISC_STATUS: u8 = 0x14;
    pub const CLIPBOARD_SEND: u8 = 0x1f;
}

/// `0x17` GestureEvent kinds. Every message is `u8 0x17 || u8 0 || u16
/// rest_len || u16 version || u16 kind || fields`, where `rest_len` counts the
/// bytes after itself (version + kind + fields).
pub mod gesture_kind {
    pub const SERIES_BEGIN: u16 = 1;
    pub const SERIES_END: u16 = 2;
    pub const MAGNIFY: u16 = 3;
    pub const SMART_MAGNIFY: u16 = 4;
    pub const ROTATE: u16 = 5;
    pub const PAGE_SWIPE: u16 = 6;
    pub const LOOK_UP: u16 = 7;
    pub const SCROLL: u16 = 8;
    pub const SCROLL_WHEEL: u16 = 11;
}

/// `0x17` GestureEvent phase bits (the IOHID phase values the Mac posts as
/// AppKit's `NSEvent.phase`).
pub mod gesture_phase {
    pub const BEGAN: u64 = 1;
    pub const CHANGED: u64 = 2;
    pub const ENDED: u64 = 4;
    pub const CANCELLED: u64 = 8;
    pub const MAY_BEGIN: u64 = 128;
}

/// The `mask` field Apple's viewer sends with phase-carrying gesture events.
pub const GESTURE_MASK_DEFAULT: u64 = 4;

/// `0x17` kind 11 scroll-wheel phase values (`CGScrollPhase`, field 99).
pub mod scroll_phase {
    pub const NONE: u32 = 0;
    pub const BEGAN: u32 = 1;
    pub const CHANGED: u32 = 2;
    pub const ENDED: u32 = 4;
    pub const CANCELLED: u32 = 8;
}

/// `0x17` kind 11 scroll-wheel flag bits (mapped to `CGEvent` fields by the Mac).
pub mod scroll_flags {
    /// `kCGScrollWheelEventIsContinuous` (field 88): deltas are precise point
    /// distances rather than line-based wheel notches.
    pub const CONTINUOUS: u32 = 1 << 1;
}

/// `0x21` ViewerInfo capability bitmap bits (MSB-first in the 32-byte bitmap).
///
/// The only bit `screensharingd` queries is bit 20 ("observe-only mode
/// supported"). The rest are viewer-internal; we emit the observed set.
pub mod viewer_capability {
    /// Set of observed capability bit positions: {0, 2, 3, 20, 30, 31, 32, 35, 81}.
    pub const OBSERVED_BITS: &[usize] = &[0, 2, 3, 20, 30, 31, 32, 35, 81];
}

/// The encodings a High Performance session advertises, in preference order.
///
/// Every entry is decoded or deliberately handled by `drp-session` (the
/// conformance rule: never advertise an encoding you cannot decode):
/// - Apple still-image codecs `0x3ea` (16-bit) > `0x3e9` (4-bit) > `0x3e8` (1-bit)
/// - standard `ZRLE`, `RAW`, `HEXTILE`, `COPY_RECT`, `ZLIB`, `CURSOR`, `DESKTOP_SIZE`
/// - Apple metadata: `0x44c` cursor pos, `0x44d` display info, `0x44f` rekey,
///   `0x450` cursor, `0x451` display layout, `0x453` vendor keysyms,
///   `0x455` keyboard source, `0x456` device info, `0x3f2` media announce
pub fn high_performance_encodings() -> Vec<i32> {
    use crate::messages::encoding;
    vec![
        encoding::APPLE_ZLIB_16BIT,
        encoding::APPLE_ZLIB_8BIT,
        encoding::APPLE_ZLIB_4BIT,
        encoding::ZRLE,
        encoding::ZLIB,
        encoding::HEXTILE,
        encoding::COPY_RECT,
        encoding::RAW,
        encoding::DESKTOP_SIZE,
        encoding::CURSOR,
        encoding::APPLE_CURSOR_POS,
        encoding::APPLE_DISPLAY_INFO,
        encoding::APPLE_ENCRYPTION_INFO,
        encoding::APPLE_CURSOR,
        encoding::APPLE_DISPLAY_LAYOUT,
        encoding::APPLE_VENDOR_KEYSYMS,
        encoding::APPLE_KEYBOARD_SOURCE,
        encoding::APPLE_DEVICE_INFO,
        encoding::APPLE_MEDIA_ANNOUNCE,
    ]
}

/// The encodings a High Performance session with Adaptive media advertises:
/// the media stream (`0x3f2`) first, then the High Performance encodings.
///
/// The Mac's preferred codec is the first it knows in the list; when that is
/// the media stream, the framebuffer sender sends no pixels (only cursor
/// shapes, layouts and the stream's ports), keeping the Mac's two framing
/// threads from racing on the record layer.
pub fn media_encodings() -> Vec<i32> {
    use crate::messages::encoding;
    let mut out = vec![encoding::APPLE_MEDIA_ANNOUNCE];
    out.extend(
        high_performance_encodings()
            .into_iter()
            .filter(|&e| e != encoding::APPLE_MEDIA_ANNOUNCE),
    );
    out
}

/// `0x12` SetEncryption command 1 (start encryption, AES-128 method 1).
///
/// Full byte form observed on the wire: `12 00 0001 0001 0001 00000001`
/// (12 bytes): command = 1, method_count = 1, method = 1, trailing u32 = 1.
pub fn set_encryption_start() -> Vec<u8> {
    let mut w = Writer::with_capacity(12);
    w.u8(c2s::SET_ENCRYPTION)
        .u8(0)
        .u16(1) // command = 1 (start encryption)
        .u16(1) // method_count
        .u16(1) // method = 1 (AES-128)
        .u32(1); // trailing word observed on the wire
    w.into_vec()
}

/// `0x12` SetEncryption command 2: tell the server to decrypt every client
/// message it receives after the rekey (argument 1 = enable).
///
/// Full byte form: `12 00 0002 0001 0000`. Argument 0 disables receive-side
/// decryption; this is not a request to stop encrypting the server's stream.
pub fn enable_inbound_decryption() -> Vec<u8> {
    let mut w = Writer::with_capacity(8);
    w.u8(c2s::SET_ENCRYPTION)
        .u8(0)
        .u16(2) // command = 2
        .u16(1) // argument = 1 (enable inbound decryption)
        .u16(0); // reserved
    w.into_vec()
}

/// `0x0a` SetMode. `mode` 0 = observe, 1 = control.
pub fn set_mode(mode: u16) -> Vec<u8> {
    let mut w = Writer::with_capacity(4);
    w.u8(c2s::SET_MODE).u8(0).u16(mode);
    w.into_vec()
}

/// `0x21` ViewerInfo.
///
/// Framing: `u8 0x21 || u8 reserved || u16 body_len || body`, where `body_len`
/// counts only the bytes after the 4-byte prefix.
///
/// Measured body layout (62 bytes; numeric version fields, no counted strings):
/// ```text
/// u16  version = 1
/// u32  viewer_app = 2          (Screen Sharing)
/// u32  6
/// u32  1
/// u32  app_patch
/// u32  os_major
/// u32  os_minor
/// u32  os_patch
/// byte[32] capability_bitmap   (MSB-first; bit 20 = observe-only supported)
/// ```
/// `screensharingd` only queries bit 20 of the bitmap. We emit the observed
/// bitmap.
pub fn viewer_info(app_patch: u32, os_major: u32, os_minor: u32, os_patch: u32) -> Vec<u8> {
    let mut body = Writer::with_capacity(62);
    body.u16(1).u32(2).u32(6).u32(1).u32(app_patch);
    body.u32(os_major).u32(os_minor).u32(os_patch);
    let mut bitmap = [0u8; 32];
    for &bit in viewer_capability::OBSERVED_BITS {
        if bit < 256 {
            bitmap[bit / 8] |= 0x80 >> (bit % 8);
        }
    }
    body.bytes(&bitmap);
    let body = body.into_vec();
    debug_assert_eq!(body.len(), 62);

    let mut w = Writer::with_capacity(4 + body.len());
    w.u8(c2s::VIEWER_INFO)
        .u8(0)
        .u16(body.len() as u16)
        .bytes(&body);
    w.into_vec()
}

/// `0x09` AutoFrameBufferUpdate (16 bytes): switches the server to
/// server-driven framebuffer streaming and arms the cursor pseudo-encoding.
///
/// The `u32` is a push interval in **microseconds** (not a display id):
/// `0` = push as fast as the server captures (native Standard), `1_000_000`
/// = one push a second (native High Performance), `0xffff_ffff` = paused.
/// The rectangle is the region to push.
pub fn auto_framebuffer_update(interval_us: u32, x: u16, y: u16, w: u16, h: u16) -> Vec<u8> {
    let mut out = Writer::with_capacity(16);
    out.u8(c2s::AUTO_FRAMEBUFFER_UPDATE)
        .u8(0)
        .u16(1) // version
        .u32(interval_us)
        .u16(x)
        .u16(y)
        .u16(w)
        .u16(h);
    out.into_vec()
}

/// Push interval for a framebuffer-backed session: no artificial delay (the
/// Mac pushes as fast as it captures). Used by native Standard sessions and by
/// DRP Portal's High Performance framebuffer path (Phase 4), where the
/// framebuffer is the picture.
pub const PUSH_INTERVAL_STANDARD_US: u32 = 0;
/// Push interval used by native High Performance sessions when the HEVC media
/// stream is the picture: one update a second (enough to keep the cursor
/// pseudo-encoding armed). Phase 5 media uses this.
pub const PUSH_INTERVAL_MEDIA_US: u32 = 1_000_000;
/// All-ones interval: turns server-driven pushes off (paused).
pub const PUSH_INTERVAL_PAUSED_US: u32 = u32::MAX;

/// `0x0d` SetDisplayMessage: `u8 0x0d || u8 combine_all_displays || u16 reserved || u32 display_id`.
pub fn set_display(combine_all_displays: bool, display_id: u32) -> Vec<u8> {
    let mut w = Writer::with_capacity(8);
    w.u8(c2s::SET_DISPLAY)
        .bool(combine_all_displays)
        .u16(0)
        .u32(display_id);
    w.into_vec()
}

/// `0x08` ScaleFactor: `u8 0x08 || u8 0 || f64_be scale`.
pub fn scale_factor(scale: f64) -> Vec<u8> {
    let mut w = Writer::with_capacity(10);
    w.u8(c2s::SCALE_FACTOR).u8(0).f64(scale);
    w.into_vec()
}

/// `0x15` AutoPasteboard: `u8 0x15 || u8[2] 0 || u8 selector || u8[4] 0`.
/// selector 1 = start monitoring, 2 = stop.
pub fn auto_pasteboard(selector: u8) -> Vec<u8> {
    let mut w = Writer::with_capacity(8);
    w.u8(c2s::AUTO_PASTEBOARD).zeros(2).u8(selector).zeros(4);
    w.into_vec()
}

/// `0x0b` ClipboardFetch: requests the pasteboard after a `0x14 cmd=2`.
/// Framing: `u8 0x0b || u8[3] 0 || u32 id`.
pub fn clipboard_fetch(id: u32) -> Vec<u8> {
    let mut w = Writer::with_capacity(8);
    w.u8(c2s::CLIPBOARD_FETCH).zeros(3).u32(id);
    w.into_vec()
}

/// `0x1a` SetKeyboardInputSource: `u8 0x1a || u16 size || u16 version || u16 id_len || id`.
pub fn set_keyboard_input_source(source_id: &str) -> Vec<u8> {
    let bytes = source_id.as_bytes();
    let size = 2 + 2 + bytes.len();
    let mut w = Writer::with_capacity(1 + 2 + size);
    w.u8(c2s::SET_KEYBOARD_INPUT_SOURCE)
        .u16(size as u16)
        .u16(1)
        .u16(bytes.len() as u16)
        .bytes(bytes);
    w.into_vec()
}

/// One display mode entry in a `0x1d` SetDisplayConfiguration (28 bytes).
#[derive(Debug, Clone, PartialEq)]
pub struct DisplayMode {
    pub width: u32,
    pub height: u32,
    pub scaled_width: u32,
    pub scaled_height: u32,
    pub refresh_rate_hz: f64,
    /// Bit 0 = HDR.
    pub flags: u32,
}

impl DisplayMode {
    pub fn new(width: u32, height: u32, scaled_width: u32, scaled_height: u32, hz: f64) -> Self {
        Self {
            width,
            height,
            scaled_width,
            scaled_height,
            refresh_rate_hz: hz,
            flags: 0,
        }
    }

    pub fn encode(&self, w: &mut Writer) {
        w.u32(self.width)
            .u32(self.height)
            .u32(self.scaled_width)
            .u32(self.scaled_height)
            .f64(self.refresh_rate_hz)
            .u32(self.flags);
    }
}

/// One display descriptor in a `0x1d` message.
///
/// Offsets from the descriptor start (D):
///   +0x00 u16 display_info_size (= 0x9c + mode_count * 0x1c)
///   +0x02 byte[120] display_info_region (opaque, NUL at +0x79)
///   +0x7a u32 display_flags (bit 0 = dynamic resolution)
///   +0x7e u32 display_type (4 = virtual display)
///   +0x82 f32 physical_width_mm, +0x86 f32 physical_height_mm
///   +0x8a u32 max_width, +0x8e u32 max_height
///   +0x92 u16 current_mode_index, +0x94 u16 preferred_mode_index
///   +0x96 u32 rotations
///   +0x9a u16 mode_count
///   +0x9c mode_table[mode_count] (28 bytes each)
#[derive(Debug, Clone, PartialEq)]
pub struct DisplayDescriptor {
    /// Opaque 120-byte region; may carry a display name (UTF-8).
    pub name: String,
    /// Bit 0 = dynamic-resolution.
    pub display_flags: u32,
    /// 0 = ordinary display, 4 = virtual display.
    pub display_type: u32,
    pub physical_width_mm: f32,
    pub physical_height_mm: f32,
    pub max_width: u32,
    pub max_height: u32,
    pub current_mode_index: u16,
    pub preferred_mode_index: u16,
    /// Display rotation; normally 0.
    pub rotations: u32,
    pub modes: Vec<DisplayMode>,
}

impl DisplayDescriptor {
    /// Millimetres per backing pixel at 264 dpi (the value native's
    /// serializer uses for the virtual display's physical size).
    pub const MM_PER_PIXEL: f64 = 25.4 / 264.0;

    /// Build a static (non-dynamic) descriptor with one mode.
    ///
    /// The physical size is derived from the pixel size at 264 dpi: a Mac
    /// refuses to create a display whose physical or maximum size is zero.
    pub fn static_display(width: u32, height: u32, hz: f64) -> Self {
        Self {
            name: String::new(),
            display_flags: 0,
            display_type: 0,
            physical_width_mm: (width as f64 * Self::MM_PER_PIXEL) as f32,
            physical_height_mm: (height as f64 * Self::MM_PER_PIXEL) as f32,
            max_width: width,
            max_height: height,
            current_mode_index: 0,
            preferred_mode_index: 0,
            // Native's full dynamic descriptor sends 7 here (the virtual
            // display rotations setting); screensharingd forwards it as-is.
            rotations: 7,
            modes: vec![DisplayMode::new(width, height, width, height, hz)],
        }
    }

    /// A dynamic-resolution descriptor (the form required to request a
    /// mid-session resize): display_flags bit 0 set, display_type 4.
    pub fn dynamic_display(width: u32, height: u32, hz: f64) -> Self {
        let mut d = Self::static_display(width, height, hz);
        d.display_flags = 1;
        d.display_type = 4;
        d
    }

    /// Build a dynamic descriptor with a mode table: the requested logical
    /// size first (as both pixels and points at 1x) plus the given preset
    /// pixel sizes. The maximum backing size is the largest mode.
    pub fn dynamic_display_with_modes(width: u32, height: u32, hz: f64) -> Self {
        let mut d = Self::dynamic_display(width, height, hz);
        d.max_width = width.max(3840);
        d.max_height = height.max(2160);
        d.modes = vec![
            DisplayMode::new(width, height, width, height, hz),
            DisplayMode::new(3840, 2160, 1920, 1080, hz),
            DisplayMode::new(2880, 1800, 1440, 900, hz),
        ];
        d
    }

    /// Wire size of this descriptor: 0x9c + mode_count * 0x1c.
    pub fn encoded_len(&self) -> usize {
        0x9c + self.modes.len() * 0x1c
    }

    pub fn encode(&self, w: &mut Writer) {
        let size = self.encoded_len();
        w.u16(size as u16);
        // 120-byte opaque region with the name NUL-terminated inside it.
        let mut region = [0u8; 120];
        let name = self.name.as_bytes();
        let n = name.len().min(119);
        region[..n].copy_from_slice(&name[..n]);
        w.bytes(&region);
        w.u32(self.display_flags)
            .u32(self.display_type)
            .bytes(&self.physical_width_mm.to_bits().to_be_bytes())
            .bytes(&self.physical_height_mm.to_bits().to_be_bytes())
            .u32(self.max_width)
            .u32(self.max_height)
            .u16(self.current_mode_index)
            .u16(self.preferred_mode_index)
            .u32(self.rotations)
            .u16(self.modes.len() as u16);
        for m in &self.modes {
            m.encode(w);
        }
    }
}

/// `0x1d` SetDisplayConfiguration.
///
/// `u8 0x1d || u8 0 || u16 message_size || u16 version(=1) || u16 display_count
/// || u32 flags || display_descriptor[display_count]`.
/// `message_size` is the total message length minus the 4-byte prefix
/// (`type`, `reserved`, `message_size`).
pub fn set_display_configuration(displays: &[DisplayDescriptor]) -> Vec<u8> {
    let mut body = Writer::new();
    body.u16(1).u16(displays.len() as u16).u32(0);
    for d in displays {
        d.encode(&mut body);
    }
    let body = body.into_vec();
    let mut w = Writer::with_capacity(4 + body.len());
    w.u8(c2s::SET_DISPLAY_CONFIGURATION)
        .u8(0)
        .u16(body.len() as u16)
        .bytes(&body);
    w.into_vec()
}

/// Build a `0x17` GestureEvent: type, zero flags, the length of the rest,
/// version, kind and the kind's fields.
fn gesture_event(version: u16, kind: u16, fields: &[u8]) -> Vec<u8> {
    let rest_len = 2 + 2 + fields.len();
    let mut w = Writer::with_capacity(4 + rest_len);
    w.u8(c2s::GESTURE_EVENT)
        .u8(0)
        .u16(rest_len as u16)
        .u16(version)
        .u16(kind)
        .bytes(fields);
    w.into_vec()
}

/// `0x17` GestureEvent kind 3 (Magnify, i.e. pinch).
///
/// Wire form: `17 00 || u16 32 || u16 version=2 || u16 kind=3 || f64 by ||
/// u16 x || u16 y || u64 phase || u64 mask`. `by` is AppKit's magnification
/// delta since the previous event: `0.1` = ten percent larger, negative =
/// smaller.
pub fn magnify_event(by: f64, x: u16, y: u16, phase: u64, mask: u64) -> Vec<u8> {
    let mut fields = Writer::with_capacity(28);
    fields.f64(by).u16(x).u16(y).u64(phase).u64(mask);
    gesture_event(2, gesture_kind::MAGNIFY, fields.as_slice())
}

/// `0x17` GestureEvent kind 5 (Rotate).
///
/// Wire form: `17 00 || u16 32 || u16 version=2 || u16 kind=5 || f64 degrees
/// || u16 x || u16 y || u64 phase || u64 mask`. `degrees` is positive
/// counter-clockwise (AppKit's convention), the opposite of UIKit's rotation.
pub fn rotate_event(degrees: f64, x: u16, y: u16, phase: u64, mask: u64) -> Vec<u8> {
    let mut fields = Writer::with_capacity(28);
    fields.f64(degrees).u16(x).u16(y).u64(phase).u64(mask);
    gesture_event(2, gesture_kind::ROTATE, fields.as_slice())
}

/// `0x17` GestureEvent kind 7 (Look Up).
///
/// Wire form: `17 00 || u16 8 || u16 version=1 || u16 kind=7 || u16 x ||
/// u16 y`.
pub fn look_up_event(x: u16, y: u16) -> Vec<u8> {
    let mut fields = Writer::with_capacity(4);
    fields.u16(x).u16(y);
    gesture_event(1, gesture_kind::LOOK_UP, fields.as_slice())
}

/// `0x17` ScrollWheel event (kind 11, version 1): a scroll by a distance on both
/// axes, which the RFB pointer-mask wheel bits cannot express on a Mac.
///
/// Wire form (58 bytes):
/// `17 00 || u16 54 || u16 version=1 || u16 kind=11 || i16[3] line deltas ||
/// i32[3] 16.16 line deltas || i32[3] point deltas || u32 scroll phase ||
/// u32 momentum phase || u32 scroll count || u32 flags || u16 x || u16 y`.
///
/// Each axis triple is `[horizontal, vertical, third]`. Signs follow the Mac's
/// `CGEvent` scroll convention: positive horizontal moves content right
/// (scrolls left), positive vertical moves content down (scrolls up).
/// `flags` is `scroll_flags::CONTINUOUS` for precise point deltas and `0` for
/// line-based wheel notches.
#[allow(clippy::too_many_arguments)]
pub fn scroll_wheel_event(
    point_dx: i32,
    point_dy: i32,
    line_dx: i32,
    line_dy: i32,
    x: u16,
    y: u16,
    phase: u32,
    flags: u32,
) -> Vec<u8> {
    let mut fields = Writer::with_capacity(50);
    for v in [line_dx, line_dy, 0] {
        let clamped = v.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        fields.u16(clamped as u16);
    }
    for v in [line_dx, line_dy, 0] {
        let fixed = (i64::from(v) * 65536).clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32;
        fields.i32(fixed);
    }
    for v in [point_dx, point_dy, 0] {
        fields.i32(v);
    }
    fields.u32(phase).u32(0).u32(0).u32(flags);
    fields.u16(x).u16(y);
    gesture_event(1, gesture_kind::SCROLL_WHEEL, fields.as_slice())
}

/// Build a `0x10` EncryptedInputEvent carrying a pointer button event with a
/// click count.
///
/// Wire form: `u8 0x10 || u8 (0x01 | clicks<<1) || byte[16] AES-128-ECB(block)`
/// where the plaintext block is:
/// ```text
/// byte 0..6  zero (no key)
/// byte 6..10 u32::MAX (let the Mac time the event)
/// byte 10    0xff (pointer marker)
/// byte 11    button mask
/// byte 12..14 x (u16 BE)
/// byte 14..16 y (u16 BE)
/// ```
/// The AES key is the record layer's current content key (the authentication
/// wrap key before the rekey; the rekey's key after it).
pub fn encrypted_pointer_event(key: &[u8; 16], buttons: u8, x: u16, y: u16, clicks: u8) -> Vec<u8> {
    use aes::Aes128;
    use cipher::{BlockEncrypt, KeyInit};
    let clicks = clicks.clamp(1, 7);
    let mut block = [0u8; 16];
    block[6..10].copy_from_slice(&u32::MAX.to_be_bytes());
    block[10] = 0xff;
    block[11] = buttons;
    block[12..14].copy_from_slice(&x.to_be_bytes());
    block[14..16].copy_from_slice(&y.to_be_bytes());
    let cipher = <Aes128 as KeyInit>::new(key.into());
    let mut b = cipher::generic_array::GenericArray::clone_from_slice(&block);
    cipher.encrypt_block(&mut b);

    let mut out = Vec::with_capacity(18);
    out.push(c2s::ENCRYPTED_INPUT_EVENT);
    out.push(0x01 | (clicks << 1));
    out.extend_from_slice(&b);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Reader;

    #[test]
    fn set_encryption_start_bytes() {
        // 12 00 0001 0001 0001 00000001 (12 bytes on the wire)
        assert_eq!(
            set_encryption_start(),
            vec![
                0x12, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01
            ]
        );
    }

    #[test]
    fn enable_inbound_decryption_bytes() {
        // 12 00 0002 0001 0000
        assert_eq!(
            enable_inbound_decryption(),
            vec![0x12, 0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00]
        );
    }

    #[test]
    fn set_mode_bytes() {
        assert_eq!(set_mode(1), vec![0x0a, 0x00, 0x00, 0x01]);
        assert_eq!(set_mode(0), vec![0x0a, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn viewer_info_framing_and_bitmap() {
        let msg = viewer_info(0, 26, 6, 2);
        assert_eq!(msg[0], 0x21);
        assert_eq!(msg[1], 0);
        let body_len = u16::from_be_bytes([msg[2], msg[3]]) as usize;
        assert_eq!(body_len, 62);
        assert_eq!(msg.len(), 66);
        let body = &msg[4..];
        assert_eq!(u16::from_be_bytes([body[0], body[1]]), 1); // version
        assert_eq!(u32::from_be_bytes([body[2], body[3], body[4], body[5]]), 2); // viewer app
        assert_eq!(u32::from_be_bytes([body[6], body[7], body[8], body[9]]), 6);
        assert_eq!(
            u32::from_be_bytes([body[10], body[11], body[12], body[13]]),
            1
        );
        assert_eq!(
            u32::from_be_bytes([body[14], body[15], body[16], body[17]]),
            0
        ); // app patch
        assert_eq!(
            u32::from_be_bytes([body[18], body[19], body[20], body[21]]),
            26
        );
        assert_eq!(
            u32::from_be_bytes([body[22], body[23], body[24], body[25]]),
            6
        );
        assert_eq!(
            u32::from_be_bytes([body[26], body[27], body[28], body[29]]),
            2
        );
        let bitmap = &body[30..];
        assert_eq!(bitmap.len(), 32);
        // Bit 20 must be set (the only bit screensharingd queries).
        assert_eq!(bitmap[20 / 8] & (0x80 >> (20 % 8)), 0x80 >> (20 % 8));
        // Bit 0 set too.
        assert_eq!(bitmap[0] & 0x80, 0x80);
        // Bit 81 set: byte 10, bit 1.
        assert_eq!(bitmap[10] & (0x80 >> 1), 0x80 >> 1);
        // Bit 1 not set.
        assert_eq!(bitmap[0] & 0x40, 0);
    }

    #[test]
    fn auto_framebuffer_update_is_16_bytes() {
        let msg = auto_framebuffer_update(PUSH_INTERVAL_MEDIA_US, 0, 0, 1920, 1080);
        assert_eq!(msg.len(), 16);
        assert_eq!(msg[0], 0x09);
        assert_eq!(msg[1], 0);
        assert_eq!(u16::from_be_bytes([msg[2], msg[3]]), 1);
        assert_eq!(
            u32::from_be_bytes([msg[4], msg[5], msg[6], msg[7]]),
            1_000_000
        );
        assert_eq!(PUSH_INTERVAL_STANDARD_US, 0);
        assert_eq!(u16::from_be_bytes([msg[8], msg[9]]), 0);
        assert_eq!(u16::from_be_bytes([msg[12], msg[13]]), 1920);
        assert_eq!(u16::from_be_bytes([msg[14], msg[15]]), 1080);
    }

    #[test]
    fn set_display_bytes() {
        assert_eq!(
            set_display(true, 0),
            vec![0x0d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            set_display(false, 0x01020304),
            vec![0x0d, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04]
        );
    }

    #[test]
    fn scale_factor_is_f64_be() {
        let msg = scale_factor(1.0);
        assert_eq!(msg.len(), 10);
        assert_eq!(msg[0], 0x08);
        assert_eq!(&msg[2..], &[0x3f, 0xf0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn auto_pasteboard_bytes() {
        assert_eq!(auto_pasteboard(1), vec![0x15, 0, 0, 1, 0, 0, 0, 0]);
        assert_eq!(auto_pasteboard(2), vec![0x15, 0, 0, 2, 0, 0, 0, 0]);
    }

    #[test]
    fn clipboard_fetch_bytes() {
        assert_eq!(clipboard_fetch(7), vec![0x0b, 0, 0, 0, 0, 0, 0, 7]);
    }

    #[test]
    fn keyboard_input_source_bytes() {
        let msg = set_keyboard_input_source("com.apple.keylayout.ABC");
        assert_eq!(msg[0], 0x1a);
        let size = u16::from_be_bytes([msg[1], msg[2]]) as usize;
        assert_eq!(size, 2 + 2 + "com.apple.keylayout.ABC".len());
        assert_eq!(u16::from_be_bytes([msg[3], msg[4]]), 1);
        assert_eq!(u16::from_be_bytes([msg[5], msg[6]]), 23);
        assert_eq!(&msg[7..], b"com.apple.keylayout.ABC");
    }

    #[test]
    fn static_display_descriptor_lengths() {
        let d = DisplayDescriptor::static_display(1920, 1080, 60.0);
        assert_eq!(d.encoded_len(), 0x9c + 0x1c);
        let msg = set_display_configuration(&[d]);
        // 4-byte prefix + 4 (version+count) + 4 (flags) + descriptor
        assert_eq!(msg.len(), 4 + 4 + 4 + 0x9c + 0x1c);
        assert_eq!(msg[0], 0x1d);
        let msg_size = u16::from_be_bytes([msg[2], msg[3]]) as usize;
        assert_eq!(msg_size, msg.len() - 4);
        let mut r = Reader::new(&msg[4..]);
        assert_eq!(r.u16().unwrap(), 1);
        assert_eq!(r.u16().unwrap(), 1);
        assert_eq!(r.u32().unwrap(), 0);
        let info_size = r.u16().unwrap();
        assert_eq!(info_size, 0x9c + 0x1c);
    }

    #[test]
    fn display_descriptor_has_nonzero_physical_and_max_size() {
        // The Mac's SLVirtualDisplayConfiguration rejects a descriptor with a
        // zero physical size ("Invalid size in millimeters") and answers no
        // 0x451 layout at all.
        for d in [
            DisplayDescriptor::static_display(3840, 2160, 60.0),
            DisplayDescriptor::dynamic_display(1920, 1080, 60.0),
            DisplayDescriptor::dynamic_display_with_modes(1920, 1080, 60.0),
        ] {
            assert!(d.physical_width_mm > 0.0, "physical width mm must be > 0");
            assert!(d.physical_height_mm > 0.0, "physical height mm must be > 0");
            assert!(d.max_width > 0 && d.max_height > 0);
            assert!(d.current_mode_index < d.modes.len() as u16);
            assert!(d.preferred_mode_index < d.modes.len() as u16);
        }
        // 3840x2160 at 264 dpi is ~369.45 x 207.82 mm (native's numbers).
        let d = DisplayDescriptor::static_display(3840, 2160, 60.0);
        assert!((d.physical_width_mm - 369.45).abs() < 0.1);
        assert!((d.physical_height_mm - 207.82).abs() < 0.1);
    }

    #[test]
    fn dynamic_display_descriptor_has_flag_and_type() {
        let d = DisplayDescriptor::dynamic_display(2560, 1440, 60.0);
        assert_eq!(d.display_flags, 1);
        assert_eq!(d.display_type, 4);
        let msg = set_display_configuration(&[d]);
        // display_info_region is 120 bytes starting at offset 4 + 8 + 2
        let d_start = 4 + 8;
        let flags_off = d_start + 2 + 120;
        assert_eq!(
            u32::from_be_bytes([
                msg[flags_off],
                msg[flags_off + 1],
                msg[flags_off + 2],
                msg[flags_off + 3]
            ]),
            1
        );
        let type_off = flags_off + 4;
        assert_eq!(
            u32::from_be_bytes([
                msg[type_off],
                msg[type_off + 1],
                msg[type_off + 2],
                msg[type_off + 3]
            ]),
            4
        );
    }

    #[test]
    fn display_descriptor_name_is_nul_terminated_inside_region() {
        let mut d = DisplayDescriptor::static_display(1280, 800, 60.0);
        d.name = "Screen Sharing Virtual Display".into();
        let msg = set_display_configuration(&[d]);
        let d_start = 4 + 8;
        let region = &msg[d_start + 2..d_start + 2 + 120];
        assert!(region.starts_with(b"Screen Sharing Virtual Display"));
        assert_eq!(region[30], 0);
    }

    #[test]
    fn media_encodings_put_the_media_stream_first() {
        let encs = media_encodings();
        assert_eq!(encs[0], crate::messages::encoding::APPLE_MEDIA_ANNOUNCE);
        assert!(encs.contains(&crate::messages::encoding::APPLE_ZLIB_16BIT));
        let mut sorted = encs.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), encs.len(), "no duplicates");
    }

    #[test]
    fn high_performance_encodings_cover_apple_and_standard() {
        let encs = high_performance_encodings();
        use crate::messages::encoding;
        for required in [
            encoding::APPLE_ZLIB_16BIT,
            encoding::APPLE_ZLIB_8BIT,
            encoding::APPLE_ZLIB_4BIT,
            encoding::ZRLE,
            encoding::ZLIB,
            encoding::HEXTILE,
            encoding::COPY_RECT,
            encoding::RAW,
            encoding::DESKTOP_SIZE,
            encoding::CURSOR,
            encoding::APPLE_CURSOR_POS,
            encoding::APPLE_DISPLAY_INFO,
            encoding::APPLE_ENCRYPTION_INFO,
            encoding::APPLE_CURSOR,
            encoding::APPLE_DISPLAY_LAYOUT,
            encoding::APPLE_VENDOR_KEYSYMS,
            encoding::APPLE_KEYBOARD_SOURCE,
            encoding::APPLE_DEVICE_INFO,
            encoding::APPLE_MEDIA_ANNOUNCE,
        ] {
            assert!(encs.contains(&required), "missing encoding {required:#x}");
        }
        // Must not advertise the MVS codec (0x3f3) we don't decode.
        assert!(!encs.contains(&encoding::APPLE_MVS));
        // No duplicates.
        let mut sorted = encs.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), encs.len());
    }

    #[test]
    fn encrypted_pointer_event_is_18_bytes_and_roundtrips() {
        let key = [0x11u8; 16];
        let msg = encrypted_pointer_event(&key, 1, 0x0102, 0x0304, 2);
        assert_eq!(msg.len(), 18);
        assert_eq!(msg[0], 0x10);
        assert_eq!(msg[1], 0x01 | (2 << 1));
        // Decrypt with ECB to verify the plaintext block.
        use aes::Aes128;
        use cipher::{BlockDecrypt, KeyInit};
        let cipher = <Aes128 as KeyInit>::new(&key.into());
        let mut b = cipher::generic_array::GenericArray::clone_from_slice(&msg[2..18]);
        cipher.decrypt_block(&mut b);
        assert_eq!(&b[0..6], &[0u8; 6]);
        assert_eq!(&b[6..10], &u32::MAX.to_be_bytes());
        assert_eq!(b[10], 0xff);
        assert_eq!(b[11], 1);
        assert_eq!(u16::from_be_bytes([b[12], b[13]]), 0x0102);
        assert_eq!(u16::from_be_bytes([b[14], b[15]]), 0x0304);
    }

    #[test]
    fn multi_display_count_and_lengths() {
        let d1 = DisplayDescriptor::static_display(1920, 1080, 60.0);
        let d2 = DisplayDescriptor::static_display(1280, 800, 60.0);
        let msg = set_display_configuration(&[d1, d2]);
        assert_eq!(msg.len(), 4 + 4 + 4 + 2 * (0x9c + 0x1c));
        assert_eq!(u16::from_be_bytes([msg[6], msg[7]]), 2);
    }

    #[test]
    fn magnify_event_layout() {
        let msg = magnify_event(
            0.1,
            0x0102,
            0x0304,
            gesture_phase::BEGAN,
            GESTURE_MASK_DEFAULT,
        );
        assert_eq!(msg.len(), 36);
        assert_eq!(&msg[0..4], &[0x17, 0x00, 0x00, 32]);
        assert_eq!(&msg[4..8], &[0x00, 2, 0x00, 3]);
        assert_eq!(
            f64::from_bits(u64::from_be_bytes(msg[8..16].try_into().unwrap())),
            0.1
        );
        assert_eq!(&msg[16..20], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(
            u64::from_be_bytes(msg[20..28].try_into().unwrap()),
            gesture_phase::BEGAN
        );
        assert_eq!(u64::from_be_bytes(msg[28..36].try_into().unwrap()), 4);
    }

    #[test]
    fn rotate_event_layout() {
        let msg = rotate_event(-90.0, 10, 20, gesture_phase::CHANGED, GESTURE_MASK_DEFAULT);
        assert_eq!(msg.len(), 36);
        assert_eq!(&msg[0..4], &[0x17, 0x00, 0x00, 32]);
        assert_eq!(&msg[4..8], &[0x00, 2, 0x00, 5]);
        assert_eq!(
            f64::from_bits(u64::from_be_bytes(msg[8..16].try_into().unwrap())),
            -90.0
        );
        assert_eq!(&msg[16..20], &[0, 10, 0, 20]);
        assert_eq!(
            u64::from_be_bytes(msg[20..28].try_into().unwrap()),
            gesture_phase::CHANGED
        );
        assert_eq!(u64::from_be_bytes(msg[28..36].try_into().unwrap()), 4);
    }

    #[test]
    fn look_up_event_layout() {
        let msg = look_up_event(0x1234, 0x5678);
        assert_eq!(
            msg,
            vec![
                0x17, 0x00, 0x00, 8, 0x00, 1, 0x00, 7, 0x12, 0x34, 0x56, 0x78
            ]
        );
    }

    #[test]
    fn scroll_wheel_event_layout_and_signs() {
        // Content moves right 40 and down 25 -> wire [horizontal, vertical, 0] = [40, 25, 0].
        let msg = scroll_wheel_event(
            40,
            25,
            4,
            2,
            0x0190,
            0x012c,
            scroll_phase::BEGAN,
            scroll_flags::CONTINUOUS,
        );
        assert_eq!(msg.len(), 58);
        assert_eq!(&msg[0..8], &[0x17, 0x00, 0x00, 54, 0x00, 1, 0x00, 11]);
        // i16 line deltas: [4, 2, 0]
        assert_eq!(&msg[8..14], &[0x00, 0x04, 0x00, 0x02, 0x00, 0x00]);
        // i32 16.16 fixed line deltas: [4.0, 2.0, 0]
        assert_eq!(
            &msg[14..26],
            &[
                0x00, 0x04, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
            ]
        );
        // i32 point deltas: [40, 25, 0]
        assert_eq!(
            &msg[26..38],
            &[
                0x00, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00, 0x19, 0x00, 0x00, 0x00, 0x00
            ]
        );
        // phase = 1, momentum = 0, count = 0, flags = 2
        assert_eq!(
            &msg[38..54],
            &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        );
        // x = 0x0190, y = 0x012c
        assert_eq!(&msg[54..58], &[0x01, 0x90, 0x01, 0x2c]);

        // Negative vertical delta (content moves up / scroll down) and fractional fixed point.
        let up = scroll_wheel_event(0, -25, 0, -2, 10, 20, scroll_phase::NONE, 0);
        assert_eq!(&up[26..30], &[0, 0, 0, 0]);
        assert_eq!(&up[30..34], &(-25i32).to_be_bytes());
        assert_eq!(&up[18..22], &((-2i64 * 65536) as i32).to_be_bytes());
        assert_eq!(&up[38..42], &0u32.to_be_bytes());
        assert_eq!(&up[50..54], &0u32.to_be_bytes());
    }
}
