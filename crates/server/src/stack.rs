//! The `Perform` command frame: a 20-octet big-endian header and a
//! last-in-first-out argument stack (docs/protocol/interfaces.md §2).

/// Frame header (interfaces.md §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub opcode: u8,
    pub session: u32,
    pub file: u32,
}

pub const HEADER_LEN: usize = 20;

pub fn header(b: &[u8]) -> Option<Header> {
    let be = |i: usize| u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
    (b.len() >= HEADER_LEN).then(|| Header {
        opcode: b[0],
        session: be(8),
        file: be(12),
    })
}

/// A tree key: its path components as spelled on the wire.
pub type Key = Vec<Vec<u8>>;

/// Reads a stack from the top (the end of the buffer).
pub struct Pop<'a> {
    b: &'a [u8],
    top: usize,
}

impl<'a> Pop<'a> {
    pub fn new(stack: &'a [u8]) -> Self {
        Pop {
            b: stack,
            top: stack.len(),
        }
    }

    pub fn raw(&mut self, n: usize) -> Option<&'a [u8]> {
        self.top = self.top.checked_sub(n)?;
        Some(&self.b[self.top..self.top + n])
    }

    pub fn u8(&mut self) -> Option<u8> {
        Some(self.raw(1)?[0])
    }

    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.raw(2)?.try_into().ok()?))
    }

    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.raw(4)?.try_into().ok()?))
    }

    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.raw(8)?.try_into().ok()?))
    }

    /// A text's octets as they travel (SCSU, XOR 0x5A, maybe protected).
    pub fn text_raw(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.raw(n)
    }

    /// A plain text.
    pub fn text(&mut self) -> Option<String> {
        Some(fmp12::text(self.text_raw()?))
    }

    /// A tree key (commands.md §1.2): u8 length and bytes per component,
    /// the total octet count on top.
    pub fn key(&mut self) -> Option<Key> {
        let n = usize::from(self.u8()?);
        let mut b = self.raw(n)?;
        let mut out = Vec::new();
        while let Some((&len, rest)) = b.split_first() {
            let len = usize::from(len);
            out.push(rest.get(..len)?.to_vec());
            b = &rest[len..];
        }
        Some(out)
    }

    /// A data block below an error-information block: u32 length under
    /// 16 zero octets and `ff ff` (commands.md §1.3).
    pub fn block(&mut self) -> Option<&'a [u8]> {
        self.u16()?;
        self.raw(16)?;
        let n = self.u32()? as usize;
        self.raw(n)
    }

    /// What has not been popped yet.
    pub fn rest(&self) -> &'a [u8] {
        &self.b[..self.top]
    }
}

/// Builds a reply stack, bottom first.
#[derive(Default)]
pub struct Push(pub Vec<u8>);

impl Push {
    pub fn raw(&mut self, b: &[u8]) -> &mut Self {
        self.0.extend_from_slice(b);
        self
    }

    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.raw(&[v])
    }

    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }

    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }

    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.raw(&v.to_be_bytes())
    }

    /// A text: SCSU, XOR 0x5A, then its u32 octet count.
    pub fn text(&mut self, s: &str) -> &mut Self {
        let b = fmp12::save::encode_text(s);
        self.raw(&b).u32(b.len() as u32)
    }

    pub fn key(&mut self, k: &[Vec<u8>]) -> &mut Self {
        let start = self.0.len();
        for c in k {
            self.u8(c.len() as u8).raw(c);
        }
        let n = (self.0.len() - start) as u8;
        self.u8(n)
    }

    /// A data block, its u32 length on top (the bottom half of the
    /// error-information layout, [`Pop::block`]).
    pub fn data(&mut self, b: &[u8]) -> &mut Self {
        self.raw(b).u32(b.len() as u32)
    }

    pub fn done(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

/// Path components as integers, for logs.
pub fn show(k: &[Vec<u8>]) -> String {
    k.iter()
        .map(|c| fmp12::path_int(c).map_or(format!("{c:02x?}"), |n| format!("[{n}]")))
        .collect::<Vec<_>>()
        .join(".")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_round_trip() {
        // commands.md §1.2 examples.
        let mut p = Pop::new(&[0x02, 0x80, 0x01, 0x01, 0x05, 0x01, 0x05, 0x07]);
        let k = p.key();
        assert_eq!(k, Some(vec![vec![0x80, 0x01], vec![5], vec![5]]));
        assert_eq!(show(&k.unwrap_or_default()), "[129].[5].[5]");
        assert_eq!(
            Push::default().key(&[vec![23], vec![1], vec![1]]).done(),
            [1, 0x17, 1, 1, 1, 1, 6]
        );
    }

    #[test]
    fn texts_and_ints_pop_from_the_top() {
        let mut s = Push::default();
        s.u16(9).text("fmapp").u32(7);
        let b = s.done();
        assert_eq!(&b[2..7], [0x3c, 0x37, 0x3b, 0x2a, 0x2a]);
        let mut p = Pop::new(&b);
        assert_eq!(p.u32(), Some(7));
        assert_eq!(p.text().as_deref(), Some("fmapp"));
        assert_eq!(p.u16(), Some(9));
        assert_eq!(p.u8(), None);
    }
}
