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
