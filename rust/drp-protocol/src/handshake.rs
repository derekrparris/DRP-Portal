// SPDX-License-Identifier: Apache-2.0
//! RFB handshake: protocol version, security types, ClientInit / ServerInit.
//!
//! Covers RFB 3.3, 3.7, 3.8 and Apple's `RFB 003.889` (High Performance).

use crate::wire::{Reader, Result, WireError, Writer};

/// The 12-byte protocol version banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProtocolVersion {
    /// `RFB 003.003`
    V3_3,
    /// `RFB 003.007`
    V3_7,
    /// `RFB 003.008`
    V3_8,
    /// `RFB 003.889` — Apple Screen Sharing High Performance.
    Apple3_889,
}

impl ProtocolVersion {
    pub const BANNER_LEN: usize = 12;

    pub fn banner(self) -> &'static [u8; 12] {
        match self {
            ProtocolVersion::V3_3 => b"RFB 003.003\n",
            ProtocolVersion::V3_7 => b"RFB 003.007\n",
            ProtocolVersion::V3_8 => b"RFB 003.008\n",
            ProtocolVersion::Apple3_889 => b"RFB 003.889\n",
        }
    }

    pub fn parse(banner: &[u8]) -> Result<Self> {
        if banner.len() != Self::BANNER_LEN {
            return Err(WireError::Invalid(format!(
                "protocol banner must be 12 bytes, got {}",
                banner.len()
            )));
        }
        match banner {
            b"RFB 003.003\n" => Ok(ProtocolVersion::V3_3),
            b"RFB 003.007\n" => Ok(ProtocolVersion::V3_7),
            b"RFB 003.008\n" => Ok(ProtocolVersion::V3_8),
            b"RFB 003.889\n" => Ok(ProtocolVersion::Apple3_889),
            other => Err(WireError::Invalid(format!(
                "unsupported protocol banner: {:?}",
                String::from_utf8_lossy(other)
            ))),
        }
    }

    /// True when the server advertises a list of security types (3.7+).
    pub fn has_security_type_list(self) -> bool {
        !matches!(self, ProtocolVersion::V3_3)
    }

    /// True when SecurityResult carries a reason string on failure (3.8+).
    pub fn has_failure_reason(self) -> bool {
        matches!(self, ProtocolVersion::V3_8 | ProtocolVersion::Apple3_889)
    }
}

/// RFB security type numbers, including Apple's private range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SecurityType {
    Invalid = 0,
    None = 1,
    VncAuth = 2,
    Ra2 = 5,
    Ra2ne = 6,
    Tight = 16,
    Tls = 18,
    VeNCrypt = 19,
    /// Apple Diffie-Hellman (ARD account auth).
    AppleDh = 30,
    /// Apple RSA1 / RSA-SRP.
    AppleRsaSrp = 33,
    /// Apple Kerberos GSS-API.
    AppleKerberos = 35,
    /// Apple direct SRP.
    AppleDirectSrp = 36,
}

impl SecurityType {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => SecurityType::Invalid,
            1 => SecurityType::None,
            2 => SecurityType::VncAuth,
            5 => SecurityType::Ra2,
            6 => SecurityType::Ra2ne,
            16 => SecurityType::Tight,
            18 => SecurityType::Tls,
            19 => SecurityType::VeNCrypt,
            30 => SecurityType::AppleDh,
            33 => SecurityType::AppleRsaSrp,
            35 => SecurityType::AppleKerberos,
            36 => SecurityType::AppleDirectSrp,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            SecurityType::Invalid => "invalid",
            SecurityType::None => "none",
            SecurityType::VncAuth => "vnc-auth",
            SecurityType::Ra2 => "ra2",
            SecurityType::Ra2ne => "ra2ne",
            SecurityType::Tight => "tight",
            SecurityType::Tls => "tls",
            SecurityType::VeNCrypt => "vencrypt",
            SecurityType::AppleDh => "apple-dh",
            SecurityType::AppleRsaSrp => "apple-rsa-srp",
            SecurityType::AppleKerberos => "apple-kerberos",
            SecurityType::AppleDirectSrp => "apple-direct-srp",
        }
    }
}

/// Server's security-type advertisement (3.7+).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityTypes {
    /// `u8 count || u8[count]` — count > 0.
    Offered(Vec<SecurityType>),
    /// `u8 0 || u32 len || reason` — the server refused to list types.
    Failure(String),
}

impl SecurityTypes {
    pub fn parse(r: &mut Reader<'_>) -> Result<Self> {
        let count = r.u8()?;
        if count == 0 {
            let reason = r.u32_string()?;
            return Ok(SecurityTypes::Failure(reason));
        }
        let mut types = Vec::with_capacity(count as usize);
        for _ in 0..count {
            let raw = r.u8()?;
            // Unknown types are tolerated (kept as Invalid) so callers can
            // ignore them rather than fail the handshake.
            types.push(SecurityType::from_u8(raw).unwrap_or(SecurityType::Invalid));
        }
        Ok(SecurityTypes::Offered(types))
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        match self {
            SecurityTypes::Offered(types) => {
                w.u8(types.len() as u8);
                for t in types {
                    w.u8(*t as u8);
                }
            }
            SecurityTypes::Failure(reason) => {
                w.u8(0).u32_string(reason);
            }
        }
        w.into_vec()
    }
}

/// RFB pixel format (16 bytes on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelFormat {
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

impl PixelFormat {
    /// 32-bit little-endian true colour, 8 bits per channel (BGRX in memory).
    pub const BGRA8888: PixelFormat = PixelFormat {
        bits_per_pixel: 32,
        depth: 24,
        big_endian: false,
        true_colour: true,
        red_max: 255,
        green_max: 255,
        blue_max: 255,
        red_shift: 16,
        green_shift: 8,
        blue_shift: 0,
    };

    /// 16-bit little-endian RGB565.
    pub const RGB565: PixelFormat = PixelFormat {
        bits_per_pixel: 16,
        depth: 16,
        big_endian: false,
        true_colour: true,
        red_max: 31,
        green_max: 63,
        blue_max: 31,
        red_shift: 11,
        green_shift: 5,
        blue_shift: 0,
    };

    pub fn parse(r: &mut Reader<'_>) -> Result<Self> {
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
        r.skip(3)?;
        Ok(Self {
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
        })
    }

    pub fn encode(&self, w: &mut Writer) {
        w.u8(self.bits_per_pixel)
            .u8(self.depth)
            .bool(self.big_endian)
            .bool(self.true_colour)
            .u16(self.red_max)
            .u16(self.green_max)
            .u16(self.blue_max)
            .u8(self.red_shift)
            .u8(self.green_shift)
            .u8(self.blue_shift)
            .zeros(3);
    }

    pub fn bytes_per_pixel(&self) -> usize {
        (self.bits_per_pixel as usize).div_ceil(8)
    }
}

/// ServerInit: framebuffer size, pixel format, desktop name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInit {
    pub width: u16,
    pub height: u16,
    pub pixel_format: PixelFormat,
    /// Desktop name (for Apple's extended ServerInit, the UTF-8 name after the
    /// 22-byte structure prefix).
    pub name: String,
    /// Apple extended ServerInit only: the u32 session flags word.
    pub apple_flags: Option<u32>,
    /// Apple extended ServerInit only: the 16-byte bitmap of client message
    /// types the Mac accepts (bit `7 - t % 8` of byte `t / 8` for type `t`).
    pub apple_commands: Option<[u8; 16]>,
}

/// Length of the Apple extended ServerInit prefix: `u16 0 || u32 flags ||
/// byte[16] capability bitmap`.
pub const APPLE_SERVER_INIT_PREFIX_LEN: usize = 22;

impl ServerInit {
    pub fn parse(r: &mut Reader<'_>) -> Result<Self> {
        let width = r.u16()?;
        let height = r.u16()?;
        let pixel_format = PixelFormat::parse(r)?;
        let raw_name = r.u32_bytes()?.to_vec();
        Ok(Self::from_raw_name(width, height, pixel_format, &raw_name))
    }

    /// Split the raw ServerInit name bytes: on Apple's `003.889` the field is
    /// `u16 0 || u32 flags || byte[16] command bitmap || UTF-8 name`. Anything
    /// that is not shaped like that is just a name.
    pub fn from_raw_name(
        width: u16,
        height: u16,
        pixel_format: PixelFormat,
        raw_name: &[u8],
    ) -> Self {
        let is_apple_extended =
            raw_name.len() >= APPLE_SERVER_INIT_PREFIX_LEN && raw_name[0] == 0 && raw_name[1] == 0;
        if is_apple_extended {
            let apple_flags =
                u32::from_be_bytes([raw_name[2], raw_name[3], raw_name[4], raw_name[5]]);
            let mut apple_commands = [0u8; 16];
            apple_commands.copy_from_slice(&raw_name[6..22]);
            let name = String::from_utf8_lossy(&raw_name[22..]).into_owned();
            Self {
                width,
                height,
                pixel_format,
                name,
                apple_flags: Some(apple_flags),
                apple_commands: Some(apple_commands),
            }
        } else {
            Self {
                width,
                height,
                pixel_format,
                name: String::from_utf8_lossy(raw_name).into_owned(),
                apple_flags: None,
                apple_commands: None,
            }
        }
    }

    /// True when the server sent an Apple extended ServerInit (22-byte prefix).
    pub fn is_apple_extended(&self) -> bool {
        self.apple_commands.is_some()
    }

    /// Whether the Mac's command bitmap lists client message type `t`.
    pub fn supports_client_message(&self, t: u8) -> bool {
        match &self.apple_commands {
            Some(bitmap) => {
                let byte = (t / 8) as usize;
                byte < bitmap.len() && (bitmap[byte] & (0x80 >> (t % 8))) != 0
            }
            None => false,
        }
    }

    /// The raw name field bytes (for encoding back to the wire).
    pub fn raw_name(&self) -> Vec<u8> {
        match (&self.apple_commands, self.apple_flags) {
            (Some(bitmap), Some(flags)) => {
                let mut out = Vec::with_capacity(APPLE_SERVER_INIT_PREFIX_LEN + self.name.len());
                out.extend_from_slice(&[0, 0]);
                out.extend_from_slice(&flags.to_be_bytes());
                out.extend_from_slice(bitmap);
                out.extend_from_slice(self.name.as_bytes());
                out
            }
            _ => self.name.as_bytes().to_vec(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u16(self.width).u16(self.height);
        self.pixel_format.encode(&mut w);
        w.u32_bytes(&self.raw_name());
        w.into_vec()
    }
}

/// The single-byte ClientInit shared flag.
pub fn encode_client_init(shared: bool) -> [u8; 1] {
    [u8::from(shared)]
}

/// SecurityResult: `u32 0` on success; on failure an optional reason string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityResult {
    Ok,
    Failed(String),
}

impl SecurityResult {
    pub fn parse(r: &mut Reader<'_>, version: ProtocolVersion) -> Result<Self> {
        let status = r.u32()?;
        if status == 0 {
            return Ok(SecurityResult::Ok);
        }
        if version.has_failure_reason() {
            let reason = r.u32_string().unwrap_or_default();
            Ok(SecurityResult::Failed(reason))
        } else {
            Ok(SecurityResult::Failed(String::new()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_all_banners() {
        assert_eq!(
            ProtocolVersion::parse(b"RFB 003.003\n").unwrap(),
            ProtocolVersion::V3_3
        );
        assert_eq!(
            ProtocolVersion::parse(b"RFB 003.007\n").unwrap(),
            ProtocolVersion::V3_7
        );
        assert_eq!(
            ProtocolVersion::parse(b"RFB 003.008\n").unwrap(),
            ProtocolVersion::V3_8
        );
        assert_eq!(
            ProtocolVersion::parse(b"RFB 003.889\n").unwrap(),
            ProtocolVersion::Apple3_889
        );
        assert!(ProtocolVersion::parse(b"RFB 004.000\n").is_err());
        assert!(ProtocolVersion::parse(b"short").is_err());
    }

    #[test]
    fn apple_security_type_list_parses() {
        // Observed on macOS Screen Sharing: 04 1e 21 24 23
        let raw = [0x04u8, 0x1e, 0x21, 0x24, 0x23];
        let mut r = Reader::new(&raw);
        let st = SecurityTypes::parse(&mut r).unwrap();
        assert_eq!(
            st,
            SecurityTypes::Offered(vec![
                SecurityType::AppleDh,
                SecurityType::AppleRsaSrp,
                SecurityType::AppleDirectSrp,
                SecurityType::AppleKerberos,
            ])
        );
    }

    #[test]
    fn failure_list_parses() {
        let mut w = Writer::new();
        w.u8(0).u32_string("no security types");
        let v = w.into_vec();
        let mut r = Reader::new(&v);
        assert_eq!(
            SecurityTypes::parse(&mut r).unwrap(),
            SecurityTypes::Failure("no security types".into())
        );
    }

    #[test]
    fn security_types_roundtrip() {
        let st = SecurityTypes::Offered(vec![SecurityType::VncAuth, SecurityType::None]);
        let encoded = st.encode();
        let mut r = Reader::new(&encoded);
        assert_eq!(SecurityTypes::parse(&mut r).unwrap(), st);
    }

    #[test]
    fn pixel_format_roundtrip() {
        let mut w = Writer::new();
        PixelFormat::BGRA8888.encode(&mut w);
        let v = w.into_vec();
        assert_eq!(v.len(), 16);
        let mut r = Reader::new(&v);
        assert_eq!(PixelFormat::parse(&mut r).unwrap(), PixelFormat::BGRA8888);
    }

    #[test]
    fn server_init_roundtrip() {
        let si = ServerInit {
            width: 2560,
            height: 1440,
            pixel_format: PixelFormat::BGRA8888,
            name: "Derek's Mac".into(),
            apple_flags: None,
            apple_commands: None,
        };
        let v = si.encode();
        let mut r = Reader::new(&v);
        assert_eq!(ServerInit::parse(&mut r).unwrap(), si);
    }

    #[test]
    fn apple_extended_server_init_splits_name_and_bitmap() {
        // Observed: 22-byte prefix (u16 0, u32 flags, 16-byte bitmap) + name.
        // flags 0x52 -> up to 2 virtual displays (flags >> 5); bitmap bf f6 e7 2f ec.
        let mut raw = vec![0u8, 0, 0, 0, 0, 0x52];
        raw.extend_from_slice(&[0xbf, 0xf6, 0xe7, 0x2f, 0xec]);
        raw.extend_from_slice(&[0u8; 11]);
        raw.extend_from_slice(b"Derek's Mac Studio");
        let si = ServerInit::from_raw_name(1920, 1080, PixelFormat::BGRA8888, &raw);
        assert!(si.is_apple_extended());
        assert_eq!(si.apple_flags, Some(0x52));
        assert_eq!(si.name, "Derek's Mac Studio");
        // Bitmap: type t is bit 7 - t % 8 of byte t / 8.
        // 0xbf = 1011_1111 -> types 0,2,3,4,5,6,7 present; type 1 absent.
        assert!(si.supports_client_message(0x1d)); // SetDisplayConfiguration
        assert!(si.supports_client_message(0x1c)); // MediaStreamOptions
        assert!(si.supports_client_message(0x12)); // SetEncryption
        assert!(si.supports_client_message(0x21)); // ViewerInfo
        assert!(!si.supports_client_message(0x01));
        // Round-trips through encode/parse.
        let encoded = si.encode();
        let mut r = Reader::new(&encoded);
        let parsed = ServerInit::parse(&mut r).unwrap();
        assert_eq!(parsed.name, si.name);
        assert_eq!(parsed.apple_commands, si.apple_commands);
        assert_eq!(parsed.apple_flags, si.apple_flags);
    }

    #[test]
    fn plain_server_init_is_not_apple_extended() {
        let si = ServerInit {
            width: 4,
            height: 4,
            pixel_format: PixelFormat::BGRA8888,
            name: "Mock Mac".into(),
            apple_flags: None,
            apple_commands: None,
        };
        assert!(!si.is_apple_extended());
        assert!(!si.supports_client_message(0x1d));
        let encoded = si.encode();
        let mut r = Reader::new(&encoded);
        let parsed = ServerInit::parse(&mut r).unwrap();
        assert_eq!(parsed.name, "Mock Mac");
        assert!(parsed.apple_commands.is_none());
    }

    #[test]
    fn security_result_variants() {
        let ok = [0u8, 0, 0, 0];
        let mut r = Reader::new(&ok);
        assert_eq!(
            SecurityResult::parse(&mut r, ProtocolVersion::V3_8).unwrap(),
            SecurityResult::Ok
        );

        let mut w = Writer::new();
        w.u32(1).u32_string("bad password");
        let v = w.into_vec();
        let mut r = Reader::new(&v);
        assert_eq!(
            SecurityResult::parse(&mut r, ProtocolVersion::V3_8).unwrap(),
            SecurityResult::Failed("bad password".into())
        );

        // 3.3 has no reason string
        let fail = [0u8, 0, 0, 1];
        let mut r = Reader::new(&fail);
        assert_eq!(
            SecurityResult::parse(&mut r, ProtocolVersion::V3_3).unwrap(),
            SecurityResult::Failed(String::new())
        );
    }
}
