// SPDX-License-Identifier: Apache-2.0
//! RFB message definitions: client→server messages and server→client
//! framebuffer updates. Standard RFB 3.8 plus the Apple extensions we need.

use crate::handshake::PixelFormat;
use crate::wire::{Reader, Result, WireError, Writer};

/// Client→server message opcodes.
pub mod c2s {
    pub const SET_PIXEL_FORMAT: u8 = 0x00;
    pub const SET_ENCODINGS: u8 = 0x02;
    pub const FRAMEBUFFER_UPDATE_REQUEST: u8 = 0x03;
    pub const KEY_EVENT: u8 = 0x04;
    pub const POINTER_EVENT: u8 = 0x05;
    pub const CLIENT_CUT_TEXT: u8 = 0x06;
    // Apple extensions (High Performance mode)
    pub const SCALE_FACTOR: u8 = 0x08;
    pub const AUTO_FRAMEBUFFER_UPDATE: u8 = 0x09;
    pub const SET_MODE: u8 = 0x0a;
    pub const SET_DISPLAY: u8 = 0x0d;
    pub const ENCRYPTED_INPUT_EVENT: u8 = 0x10;
    pub const SET_ENCRYPTION: u8 = 0x12;
    pub const AUTO_PASTEBOARD: u8 = 0x15;
    pub const SET_KEYBOARD_INPUT_SOURCE: u8 = 0x1a;
    pub const MEDIA_STREAM_OPTIONS: u8 = 0x1c;
    pub const SET_DISPLAY_CONFIGURATION: u8 = 0x1d;
    pub const VIEWER_INFO: u8 = 0x21;
}

/// Server→client message opcodes.
pub mod s2c {
    pub const FRAMEBUFFER_UPDATE: u8 = 0x00;
    pub const SET_COLOUR_MAP_ENTRIES: u8 = 0x01;
    pub const BELL: u8 = 0x02;
    pub const SERVER_CUT_TEXT: u8 = 0x03;
    // Apple extensions
    pub const MISC_STATUS: u8 = 0x14;
    pub const CLIPBOARD_SEND: u8 = 0x1f;
}

/// Encoding numbers (signed on the wire).
pub mod encoding {
    pub const RAW: i32 = 0;
    pub const COPY_RECT: i32 = 1;
    pub const HEXTILE: i32 = 5;
    pub const ZLIB: i32 = 6;
    pub const ZRLE: i32 = 16;
    pub const DESKTOP_SIZE: i32 = -223;
    pub const LAST_RECT: i32 = -224;
    pub const CURSOR: i32 = -239;
    pub const X_CURSOR: i32 = -240;
    // Apple
    pub const APPLE_ZLIB_4BIT: i32 = 0x3e8;
    pub const APPLE_ZLIB_8BIT: i32 = 0x3e9;
    pub const APPLE_ZLIB_16BIT: i32 = 0x3ea;
    pub const APPLE_MVS: i32 = 0x3f3;
    pub const APPLE_MEDIA_ANNOUNCE: i32 = 0x3f2;
    pub const APPLE_CURSOR_POS: i32 = 0x44c;
    pub const APPLE_DISPLAY_INFO: i32 = 0x44d;
    pub const APPLE_ENCRYPTION_INFO: i32 = 0x44f;
    pub const APPLE_CURSOR: i32 = 0x450;
    pub const APPLE_DISPLAY_LAYOUT: i32 = 0x451;
    pub const APPLE_VENDOR_KEYSYMS: i32 = 0x453;
    pub const APPLE_KEYBOARD_SOURCE: i32 = 0x455;
    pub const APPLE_DEVICE_INFO: i32 = 0x456;
}

/// Pointer button masks.
pub mod button {
    pub const LEFT: u8 = 1 << 0;
    pub const MIDDLE: u8 = 1 << 1;
    pub const RIGHT: u8 = 1 << 2;
    pub const WHEEL_UP: u8 = 1 << 3;
    pub const WHEEL_DOWN: u8 = 1 << 4;
    pub const WHEEL_LEFT: u8 = 1 << 5;
    pub const WHEEL_RIGHT: u8 = 1 << 6;
}

/// SetPixelFormat (0x00).
pub fn set_pixel_format(pf: &PixelFormat) -> Vec<u8> {
    let mut w = Writer::with_capacity(20);
    w.u8(c2s::SET_PIXEL_FORMAT).zeros(3);
    pf.encode(&mut w);
    w.into_vec()
}

/// SetEncodings (0x02).
pub fn set_encodings(encodings: &[i32]) -> Vec<u8> {
    let mut w = Writer::with_capacity(4 + encodings.len() * 4);
    w.u8(c2s::SET_ENCODINGS).u8(0).u16(encodings.len() as u16);
    for e in encodings {
        w.i32(*e);
    }
    w.into_vec()
}

/// FramebufferUpdateRequest (0x03).
pub fn framebuffer_update_request(incremental: bool, x: u16, y: u16, w: u16, h: u16) -> Vec<u8> {
    let mut out = Writer::with_capacity(10);
    out.u8(c2s::FRAMEBUFFER_UPDATE_REQUEST)
        .bool(incremental)
        .u16(x)
        .u16(y)
        .u16(w)
        .u16(h);
    out.into_vec()
}

/// KeyEvent (0x04). `keysym` is an X11 keysym.
pub fn key_event(down: bool, keysym: u32) -> Vec<u8> {
    let mut w = Writer::with_capacity(8);
    w.u8(c2s::KEY_EVENT).bool(down).zeros(2).u32(keysym);
    w.into_vec()
}

/// PointerEvent (0x05).
pub fn pointer_event(buttons: u8, x: u16, y: u16) -> Vec<u8> {
    let mut w = Writer::with_capacity(6);
    w.u8(c2s::POINTER_EVENT).u8(buttons).u16(x).u16(y);
    w.into_vec()
}

/// ClientCutText (0x06).
pub fn client_cut_text(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut w = Writer::with_capacity(8 + bytes.len());
    w.u8(c2s::CLIENT_CUT_TEXT)
        .zeros(3)
        .u32(bytes.len() as u32)
        .bytes(bytes);
    w.into_vec()
}

/// A rectangle header from a FramebufferUpdate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RectHeader {
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub encoding: i32,
}

impl RectHeader {
    pub fn parse(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            x: r.u16()?,
            y: r.u16()?,
            width: r.u16()?,
            height: r.u16()?,
            encoding: r.i32()?,
        })
    }
}

/// FramebufferUpdate header: `u8 0 || u8 pad || u16 n_rects`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramebufferUpdateHeader {
    pub rect_count: u16,
}

impl FramebufferUpdateHeader {
    pub fn parse(r: &mut Reader<'_>) -> Result<Self> {
        let msg_type = r.u8()?;
        if msg_type != s2c::FRAMEBUFFER_UPDATE {
            return Err(WireError::Invalid(format!(
                "expected FramebufferUpdate (0), got {msg_type:#04x}"
            )));
        }
        r.skip(1)?;
        Ok(Self {
            rect_count: r.u16()?,
        })
    }
}

/// A server→client message we recognise at the top level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMessage {
    FramebufferUpdate(FramebufferUpdateHeader),
    SetColourMapEntries,
    Bell,
    ServerCutText(String),
    MiscStatus {
        flags: u16,
        cmd: u16,
    },
    ClipboardSend {
        uncompressed_size: u32,
        compressed_size: u32,
    },
    Unknown(u8),
}

impl ServerMessage {
    /// Peek the message type and parse the fixed header portion.
    pub fn peek(r: &mut Reader<'_>) -> Result<Self> {
        let msg_type = r.u8()?;
        Ok(match msg_type {
            s2c::FRAMEBUFFER_UPDATE => {
                r.skip(1)?;
                ServerMessage::FramebufferUpdate(FramebufferUpdateHeader {
                    rect_count: r.u16()?,
                })
            }
            s2c::SET_COLOUR_MAP_ENTRIES => {
                r.skip(1)?;
                let _first = r.u16()?;
                let _count = r.u16()?;
                ServerMessage::SetColourMapEntries
            }
            s2c::BELL => ServerMessage::Bell,
            s2c::SERVER_CUT_TEXT => {
                r.skip(3)?;
                let text = r.u32_string()?;
                ServerMessage::ServerCutText(text)
            }
            s2c::MISC_STATUS => {
                r.skip(1)?;
                let _body_len = r.u16()?;
                let flags = r.u16()?;
                let cmd = r.u16()?;
                ServerMessage::MiscStatus { flags, cmd }
            }
            s2c::CLIPBOARD_SEND => {
                r.skip(1)?;
                let _promise = r.u8()?;
                r.skip(1)?;
                let _reserved = r.u32()?;
                let uncompressed_size = r.u32()?;
                let compressed_size = r.u32()?;
                ServerMessage::ClipboardSend {
                    uncompressed_size,
                    compressed_size,
                }
            }
            other => ServerMessage::Unknown(other),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_pixel_format_is_20_bytes() {
        let v = set_pixel_format(&PixelFormat::BGRA8888);
        assert_eq!(v.len(), 20);
        assert_eq!(v[0], 0x00);
        assert_eq!(v[4], 32); // bpp
    }

    #[test]
    fn set_encodings_layout() {
        let v = set_encodings(&[encoding::ZRLE, encoding::COPY_RECT, encoding::RAW]);
        assert_eq!(v.len(), 4 + 12);
        assert_eq!(v[0], 0x02);
        assert_eq!(u16::from_be_bytes([v[2], v[3]]), 3);
        assert_eq!(i32::from_be_bytes([v[4], v[5], v[6], v[7]]), 16);
    }

    #[test]
    fn fbur_layout() {
        let v = framebuffer_update_request(true, 10, 20, 300, 400);
        assert_eq!(v, vec![0x03, 1, 0, 10, 0, 20, 0x01, 0x2c, 0x01, 0x90]);
    }

    #[test]
    fn key_event_layout() {
        let v = key_event(true, 0xff0d);
        assert_eq!(v, vec![0x04, 1, 0, 0, 0x00, 0x00, 0xff, 0x0d]);
    }

    #[test]
    fn pointer_event_layout() {
        let v = pointer_event(button::LEFT, 100, 200);
        assert_eq!(v, vec![0x05, 1, 0, 100, 0, 200]);
    }

    #[test]
    fn cut_text_layout() {
        let v = client_cut_text("hi");
        assert_eq!(v, vec![0x06, 0, 0, 0, 0, 0, 0, 2, b'h', b'i']);
    }

    #[test]
    fn parses_framebuffer_update_header() {
        let raw = [0x00u8, 0x00, 0x00, 0x03];
        let mut r = Reader::new(&raw);
        let msg = ServerMessage::peek(&mut r).unwrap();
        assert_eq!(
            msg,
            ServerMessage::FramebufferUpdate(FramebufferUpdateHeader { rect_count: 3 })
        );
    }

    #[test]
    fn parses_rect_header() {
        let raw = [
            0x00u8, 0x10, 0x00, 0x20, 0x01, 0x00, 0x00, 0x90, 0x00, 0x00, 0x00, 0x10,
        ];
        let mut r = Reader::new(&raw);
        let h = RectHeader::parse(&mut r).unwrap();
        assert_eq!(
            h,
            RectHeader {
                x: 16,
                y: 32,
                width: 256,
                height: 144,
                encoding: 16
            }
        );
    }

    #[test]
    fn parses_misc_status_heartbeat() {
        let raw = [0x14u8, 0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x0c];
        let mut r = Reader::new(&raw);
        assert_eq!(
            ServerMessage::peek(&mut r).unwrap(),
            ServerMessage::MiscStatus { flags: 1, cmd: 12 }
        );
    }
}
