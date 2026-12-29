// SPDX-License-Identifier: Apache-2.0
//! Big-endian wire reader/writer with bounded reads.
//!
//! Every read is length-checked against the remaining buffer so a hostile or
//! truncated peer can never make us allocate or index out of bounds.

use std::fmt;

/// Error produced by wire decoding.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("unexpected end of input: need {need} bytes, have {have}")]
    UnexpectedEof { need: usize, have: usize },
    #[error("invalid value: {0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, WireError>;

/// A cursor over a byte slice with big-endian readers.
#[derive(Debug, Clone)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn rest(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let have = self.remaining();
        if n > have {
            return Err(WireError::UnexpectedEof { need: n, have });
        }
        let out = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn bool(&mut self) -> Result<bool> {
        Ok(self.u8()? != 0)
    }

    pub fn u16(&mut self) -> Result<u16> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn u32(&mut self) -> Result<u32> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn i16(&mut self) -> Result<i16> {
        let b = self.take(2)?;
        Ok(i16::from_be_bytes([b[0], b[1]]))
    }

    pub fn i32(&mut self) -> Result<i32> {
        Ok(self.u32()? as i32)
    }

    pub fn u64(&mut self) -> Result<u64> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    pub fn f64(&mut self) -> Result<f64> {
        Ok(f64::from_bits(self.u64()?))
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        self.take(n)
    }

    pub fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let b = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }

    /// Length-prefixed byte string: `u16 len || bytes`.
    pub fn u16_bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }

    /// Length-prefixed byte string: `u32 len || bytes`.
    pub fn u32_bytes(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    /// Length-prefixed UTF-8 string: `u32 len || bytes`.
    pub fn u32_string(&mut self) -> Result<String> {
        let b = self.u32_bytes()?;
        String::from_utf8(b.to_vec()).map_err(|e| WireError::Invalid(format!("utf8: {e}")))
    }

    /// Length-prefixed UTF-8 string: `u16 len || bytes`.
    pub fn u16_string(&mut self) -> Result<String> {
        let b = self.u16_bytes()?;
        String::from_utf8(b.to_vec()).map_err(|e| WireError::Invalid(format!("utf8: {e}")))
    }

    pub fn skip(&mut self, n: usize) -> Result<()> {
        self.take(n)?;
        Ok(())
    }
}

/// A growable big-endian writer.
#[derive(Debug, Default, Clone)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(n: usize) -> Self {
        Self {
            buf: Vec::with_capacity(n),
        }
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.buf.push(v);
        self
    }

    pub fn bool(&mut self, v: bool) -> &mut Self {
        self.u8(u8::from(v))
    }

    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn i32(&mut self, v: i32) -> &mut Self {
        self.u32(v as u32)
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.buf.extend_from_slice(&v.to_be_bytes());
        self
    }

    pub fn f64(&mut self, v: f64) -> &mut Self {
        self.u64(v.to_bits())
    }

    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(b);
        self
    }

    pub fn zeros(&mut self, n: usize) -> &mut Self {
        self.buf.resize(self.buf.len() + n, 0);
        self
    }

    /// `u8 len || bytes`
    pub fn u8_bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u8(b.len() as u8).bytes(b)
    }

    /// `u16 len || bytes`
    pub fn u16_bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u16(b.len() as u16).bytes(b)
    }

    /// `u32 len || bytes`
    pub fn u32_bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u32(b.len() as u32).bytes(b)
    }

    /// `u32 len || utf8`
    pub fn u32_string(&mut self, s: &str) -> &mut Self {
        self.u32_bytes(s.as_bytes())
    }

    /// `u16 len || utf8`
    pub fn u16_string(&mut self, s: &str) -> &mut Self {
        self.u16_bytes(s.as_bytes())
    }
}

impl fmt::Display for Reader<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Reader({}/{})", self.pos, self.buf.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_primitives() {
        let mut w = Writer::new();
        w.u8(0x12)
            .u16(0x3456)
            .u32(0x789abcde)
            .u64(0x0102030405060708);
        w.u16_bytes(b"hi").u32_string("hello");
        let v = w.into_vec();
        let mut r = Reader::new(&v);
        assert_eq!(r.u8().unwrap(), 0x12);
        assert_eq!(r.u16().unwrap(), 0x3456);
        assert_eq!(r.u32().unwrap(), 0x789abcde);
        assert_eq!(r.u64().unwrap(), 0x0102030405060708);
        assert_eq!(r.u16_bytes().unwrap(), b"hi");
        assert_eq!(r.u32_string().unwrap(), "hello");
        assert!(r.is_empty());
    }

    #[test]
    fn bounded_reads_fail_cleanly() {
        let mut r = Reader::new(&[1, 2]);
        assert_eq!(r.u16().unwrap(), 0x0102);
        assert_eq!(r.u32(), Err(WireError::UnexpectedEof { need: 4, have: 0 }));
        assert_eq!(
            r.bytes(1),
            Err(WireError::UnexpectedEof { need: 1, have: 0 })
        );
    }

    #[test]
    fn huge_length_prefix_does_not_allocate() {
        let buf = [0xff, 0xff, 0xff, 0xff, 1, 2, 3];
        let mut r = Reader::new(&buf);
        assert!(matches!(
            r.u32_bytes(),
            Err(WireError::UnexpectedEof { .. })
        ));
    }

    #[test]
    fn f64_roundtrip() {
        let mut w = Writer::new();
        w.f64(1.0).f64(0.5);
        let v = w.into_vec();
        let mut r = Reader::new(&v);
        assert_eq!(r.f64().unwrap(), 1.0);
        assert_eq!(r.f64().unwrap(), 0.5);
    }
}
