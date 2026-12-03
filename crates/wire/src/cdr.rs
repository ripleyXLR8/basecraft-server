//! CDR (Common Data Representation).
//!
//! Alignment is relative to the start of the buffer. For a GIOP message the buffer
//! is the whole message, header included; for an encapsulation it is the
//! encapsulation itself, whose first octet is the byte-order flag.
//! Strings are ISO 8859-1 (the native char set FileMaker announces).

use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub &'static str);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CDR: {}", self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub struct Encoder {
    buf: Vec<u8>,
    le: bool,
}

macro_rules! put {
    ($name:ident, $t:ty) => {
        pub fn $name(&mut self, v: $t) {
            self.align(size_of::<$t>());
            let b = if self.le {
                v.to_le_bytes()
            } else {
                v.to_be_bytes()
            };
            self.buf.extend_from_slice(&b);
        }
    };
}

impl Encoder {
    pub fn new(little_endian: bool) -> Self {
        Self {
            buf: Vec::new(),
            le: little_endian,
        }
    }

    pub fn little_endian(&self) -> bool {
        self.le
    }

    pub fn position(&self) -> usize {
        self.buf.len()
    }

    /// Pads with zeros up to a multiple of `n`.
    pub fn align(&mut self, n: usize) {
        self.buf.resize(self.buf.len().next_multiple_of(n), 0);
    }

    pub fn octet(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn boolean(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    put!(ushort, u16);
    put!(ulong, u32);
    put!(ulonglong, u64);

    /// Bytes copied as they are, with no length and no alignment.
    pub fn raw(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// `sequence<octet>`.
    pub fn octets(&mut self, b: &[u8]) {
        self.ulong(len32(b.len()));
        self.raw(b);
    }

    /// `string`: length including the final NUL, ISO 8859-1 bytes, NUL.
    /// Characters above U+00FF are written as `?`.
    pub fn string(&mut self, s: &str) {
        let bytes: Vec<u8> = s.chars().map(|c| u8::try_from(c).unwrap_or(b'?')).collect();
        self.ulong(len32(bytes.len() + 1));
        self.raw(&bytes);
        self.octet(0);
    }

    /// Overwrites the ulong at `at` (already written).
    pub fn patch_ulong(&mut self, at: usize, v: u32) {
        let b = if self.le {
            v.to_le_bytes()
        } else {
            v.to_be_bytes()
        };
        self.buf[at..at + 4].copy_from_slice(&b);
    }

    pub fn truncate(&mut self, len: usize) {
        self.buf.truncate(len);
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

fn len32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[derive(Clone)]
pub struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
    le: bool,
}

macro_rules! get {
    ($name:ident, $t:ty) => {
        pub fn $name(&mut self) -> Result<$t> {
            self.align(size_of::<$t>());
            let b = self.take(size_of::<$t>())?;
            let a = b.try_into().map_err(|_| Error("short read"))?;
            Ok(if self.le {
                <$t>::from_le_bytes(a)
            } else {
                <$t>::from_be_bytes(a)
            })
        }
    };
}

impl<'a> Decoder<'a> {
    /// Reads `buf` from `pos`; alignment is relative to `buf[0]`.
    pub fn new(buf: &'a [u8], pos: usize, little_endian: bool) -> Self {
        Self {
            buf,
            pos,
            le: little_endian,
        }
    }

    pub fn position(&self) -> usize {
        self.pos
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Skips padding. Padding cut off by the end of the buffer is accepted:
    /// the next read fails instead.
    pub fn align(&mut self, n: usize) {
        self.pos = self.pos.next_multiple_of(n).min(self.buf.len());
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error("length overflow"))?;
        let b = self
            .buf
            .get(self.pos..end)
            .ok_or(Error("unexpected end of data"))?;
        self.pos = end;
        Ok(b)
    }

    pub fn rest(&mut self) -> &'a [u8] {
        let b = &self.buf[self.pos.min(self.buf.len())..];
        self.pos = self.buf.len();
        b
    }

    pub fn octet(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub fn boolean(&mut self) -> Result<bool> {
        Ok(self.octet()? != 0)
    }

    get!(ushort, u16);
    get!(ulong, u32);
    get!(ulonglong, u64);

    /// `sequence<octet>`.
    pub fn octets(&mut self) -> Result<&'a [u8]> {
        let n = self.ulong()? as usize;
        self.take(n)
    }

    /// `string`, decoded as ISO 8859-1. The final NUL is required by CDR but
    /// tolerated when missing.
    pub fn string(&mut self) -> Result<String> {
        let b = self.octets()?;
        let b = b.strip_suffix(&[0]).unwrap_or(b);
        Ok(b.iter().map(|&c| char::from(c)).collect())
    }

    /// An encapsulation (`sequence<octet>` whose first octet is the byte order).
    /// The returned decoder is positioned after that octet.
    pub fn encapsulation(&mut self) -> Result<Decoder<'a>> {
        let b = self.octets()?;
        let flag = *b.first().ok_or(Error("empty encapsulation"))?;
        Ok(Decoder::new(b, 1, flag & 1 == 1))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_is_relative_to_buffer_start_both_orders() {
        for le in [true, false] {
            let mut e = Encoder::new(le);
            e.octet(7);
            e.ulong(0x0102_0304);
            e.octet(1);
            e.ushort(0x0A0B);
            e.ulonglong(5);
            e.string("ab");
            let b = e.into_bytes();
            let expect: Vec<u8> = if le {
                vec![
                    7, 0, 0, 0, 4, 3, 2, 1, 1, 0, 0x0B, 0x0A, 0, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0,
                    3, 0, 0, 0, b'a', b'b', 0,
                ]
            } else {
                vec![
                    7, 0, 0, 0, 1, 2, 3, 4, 1, 0, 0x0A, 0x0B, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5,
                    0, 0, 0, 3, b'a', b'b', 0,
                ]
            };
            assert_eq!(b, expect);
            let mut d = Decoder::new(&b, 0, le);
            assert_eq!(d.octet(), Ok(7));
            assert_eq!(d.ulong(), Ok(0x0102_0304));
            assert_eq!(d.octet(), Ok(1));
            assert_eq!(d.ushort(), Ok(0x0A0B));
            assert_eq!(d.ulonglong(), Ok(5));
            assert_eq!(d.string().as_deref(), Ok("ab"));
            assert_eq!(d.remaining(), 0);
        }
    }

    #[test]
    fn truncated_and_oversized_lengths_fail() {
        let b = [0xFF, 0xFF, 0xFF, 0xFF, 1];
        assert!(Decoder::new(&b, 0, true).octets().is_err());
        assert!(Decoder::new(&b[..3], 0, true).ulong().is_err());
    }

    #[test]
    fn encapsulation_uses_its_own_byte_order_and_origin() {
        // outer LE: length 8, then BE encapsulation: flag 0, pad, ulong 9
        let b = [8, 0, 0, 0, 0, 0xEE, 0xEE, 0xEE, 0, 0, 0, 9];
        let mut d = Decoder::new(&b, 0, true);
        let mut inner = d.encapsulation().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(inner.ulong(), Ok(9));
    }
}
