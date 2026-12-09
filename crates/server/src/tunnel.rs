//! HTTPS tunnel (NET-15, docs/protocol/https-tunnel.md): FileMaker Pro
//! with *HTTPS Tunneling* on sends `GET /fms/ws`, a WebSocket upgrade
//! (RFC 6455) with the sub-protocol `giop.omniorb.net`, on the HTTPS port,
//! then the GIOP messages of port 5003, one per binary frame. The frames'
//! payloads are read as one byte stream, so the session code of port 5003
//! runs unchanged over it; each write goes out as one binary frame.

use std::io::{self, Read, Write};
use std::sync::Mutex;

use sha1::{Digest, Sha1};

use crate::tls::Link;

pub const PATH: &str = "/fms/ws";
pub const PROTOCOL: &str = "giop.omniorb.net";
const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// `Sec-WebSocket-Accept` for a `Sec-WebSocket-Key`.
pub fn accept_key(key: &str) -> String {
    let digest = Sha1::digest(format!("{}{GUID}", key.trim()));
    crate::fmsadmin::b64(&digest)
}

/// The `101` FileMaker Pro 26 accepted (https-tunnel.md §3).
pub fn switching(key: &str) -> String {
    format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {}\r\nSec-WebSocket-Protocol: {PROTOCOL}\r\n\r\n",
        accept_key(key)
    )
}

/// A WebSocket over a client connection.
pub struct Ws {
    pub(crate) inner: Link,
    rx: Mutex<Rx>,
    /// Keeps a pong from interleaving with a frame.
    tx: Mutex<()>,
}

struct Rx {
    /// Octets the HTTP reader had already taken past the request.
    pre: Vec<u8>,
    /// Payload octets not read yet.
    plain: Vec<u8>,
}

impl Ws {
    pub fn new(inner: Link, pre: Vec<u8>) -> Self {
        Ws {
            inner,
            rx: Mutex::new(Rx {
                pre,
                plain: Vec::new(),
            }),
            tx: Mutex::new(()),
        }
    }

    fn fill(&self, rx: &mut Rx, buf: &mut [u8]) -> io::Result<()> {
        let n = buf.len().min(rx.pre.len());
        buf[..n].copy_from_slice(&rx.pre[..n]);
        rx.pre.drain(..n);
        (&self.inner).read_exact(&mut buf[n..])
    }

    fn frame(&self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let n = payload.len();
        let mut f = vec![0x80 | opcode];
        if n < 126 {
            f.push(n as u8);
        } else if let Ok(n) = u16::try_from(n) {
            f.push(126);
            f.extend(n.to_be_bytes());
        } else {
            f.push(127);
            f.extend((n as u64).to_be_bytes());
        }
        f.extend_from_slice(payload);
        let _one = self.tx.lock().unwrap_or_else(|e| e.into_inner());
        (&self.inner).write_all(&f)
    }
}

impl Read for &Ws {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rx = self.rx.lock().map_err(|_| io::Error::other("poisoned"))?;
        while rx.plain.is_empty() {
            let mut h = [0u8; 2];
            match self.fill(&mut rx, &mut h) {
                // The client ends with no close frame (§4).
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
                r => r?,
            }
            let mut len = u64::from(h[1] & 0x7f);
            if len >= 126 {
                let mut ext = [0u8; 8];
                let ext = if len == 126 {
                    &mut ext[6..]
                } else {
                    &mut ext[..]
                };
                self.fill(&mut rx, ext)?;
                len = ext.iter().fold(0, |n, b| n << 8 | u64::from(*b));
            }
            if len > crate::MAX_MESSAGE as u64 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "frame too long"));
            }
            let mut mask = [0u8; 4];
            if h[1] & 0x80 != 0 {
                self.fill(&mut rx, &mut mask)?;
            }
            let mut data = vec![0u8; len as usize];
            self.fill(&mut rx, &mut data)?;
            for (i, b) in data.iter_mut().enumerate() {
                *b ^= mask[i % 4];
            }
            match h[0] & 0x0f {
                // Continuation, text, binary: GIOP octets.
                0..=2 => rx.plain.extend(data),
                8 => return Ok(0),
                9 => self.frame(10, &data)?,
                _ => {}
            }
        }
        let n = buf.len().min(rx.plain.len());
        buf[..n].copy_from_slice(&rx.plain[..n]);
        rx.plain.drain(..n);
        Ok(n)
    }
}

impl Write for &Ws {
    /// One binary frame, unmasked as from a server.
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.frame(2, b)?;
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream};
    use std::sync::Arc;

    /// Client and server ends of a loopback connection, the server end
    /// wrapped in a WebSocket with `pre` already read.
    fn pair(pre: Vec<u8>) -> (TcpStream, Ws) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
        let c = l
            .local_addr()
            .and_then(TcpStream::connect)
            .unwrap_or_else(|e| panic!("{e}"));
        let (s, _) = l.accept().unwrap_or_else(|e| panic!("{e}"));
        (c, Ws::new(Link::Plain(Arc::new(s)), pre))
    }

    /// A client frame: final, masked.
    fn frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = [0x12, 0x34, 0x56, 0x78];
        let mut f = vec![0x80 | opcode];
        match payload.len() {
            n if n < 126 => f.push(0x80 | n as u8),
            n if n <= 0xffff => {
                f.push(0x80 | 126);
                f.extend((n as u16).to_be_bytes());
            }
            n => {
                f.push(0x80 | 127);
                f.extend((n as u64).to_be_bytes());
            }
        }
        f.extend(mask);
        f.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        f
    }

    fn read_n(mut ws: &Ws, n: usize) -> Vec<u8> {
        let mut out = vec![0; n];
        ok(ws.read_exact(&mut out));
        out
    }

    #[test]
    fn first_frame_pipelined_with_the_upgrade() {
        // The HTTP reader took the whole first frame and part of the
        // second along with the request.
        let second = frame(2, b"world");
        let pre = [frame(2, b"GIOP hello"), second[..3].to_vec()].concat();
        let (mut c, ws) = pair(pre);
        assert_eq!(read_n(&ws, 10), b"GIOP hello");
        ok(c.write_all(&second[3..]));
        assert_eq!(read_n(&ws, 5), b"world");
    }

    #[test]
    fn ping_gets_pong() {
        let (mut c, ws) = pair(Vec::new());
        ok(c.write_all(&[frame(9, b"hi"), frame(2, b"x")].concat()));
        assert_eq!(read_n(&ws, 1), b"x");
        let mut pong = [0u8; 4];
        ok(c.read_exact(&mut pong));
        assert_eq!(pong, [0x8a, 2, b'h', b'i']);
    }

    #[test]
    fn close_frame_is_end_of_stream() {
        let (_c, ws) = pair([frame(2, b"ab"), frame(8, &[0x03, 0xe8])].concat());
        assert_eq!(read_n(&ws, 2), b"ab");
        let mut buf = [0u8; 8];
        assert_eq!((&ws).read(&mut buf).ok(), Some(0));
    }

    #[test]
    fn sixty_four_bit_lengths() {
        let big: Vec<u8> = (0..70_000u32).map(|i| i as u8).collect();
        let (mut c, ws) = pair(frame(2, &big));
        assert_eq!(read_n(&ws, big.len()), big);
        // Written back as one frame with the 64-bit length, unmasked.
        let n = big.len();
        let reader = std::thread::spawn(move || {
            let mut f = vec![0u8; 10 + n];
            c.read_exact(&mut f).map(|_| f)
        });
        ok((&ws).write_all(&big));
        let f = ok(ok(reader.join().map_err(|_| "reader panicked")));
        assert_eq!(f[..2], [0x82, 127]);
        assert_eq!(f[2..10], (n as u64).to_be_bytes());
        assert_eq!(f[10..], big[..]);
    }

    #[test]
    fn frame_over_max_message_refused() {
        let mut h = vec![0x82, 127];
        h.extend((crate::MAX_MESSAGE as u64 + 1).to_be_bytes());
        let (_c, ws) = pair(h);
        let mut buf = [0u8; 1];
        let e = (&ws).read(&mut buf).err().map(|e| e.kind());
        assert_eq!(e, Some(io::ErrorKind::InvalidData));
    }

    fn ok<T, E: std::fmt::Display>(r: Result<T, E>) -> T {
        r.unwrap_or_else(|e| panic!("{e}"))
    }
}
