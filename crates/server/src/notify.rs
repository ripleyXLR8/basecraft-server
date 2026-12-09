//! Change notifications pushed to the other sessions of a file
//! (docs/protocol/notifications.md).
//!
//! The host calls `Notify` on the client's own TCP connection (GIOP is used
//! bidirectionally); there is no separate callback connection.

use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use basecraft_wire::Encoder;
use basecraft_wire::giop::{self, RequestHeader};

use crate::fm;
use crate::tls::Link;

/// Message codes (notifications.md §3).
pub const RECORD_NEW: u32 = 0x101;
pub const RECORD_EDIT: u32 = 0x201;
pub const RECORD_DELETE: u32 = 0x401;
pub const ITEM: u32 = 2;
pub const SCHEMA: u32 = 3;

/// The host's notification coalescing delay (interfaces.md §3.5).
pub const DELAY: Duration = Duration::from_millis(250);

/// A session's subscription (`REQUEST_NOTIFICATION`) to one file.
pub struct Sub {
    pub file: u32,
    pub owner: u64,
    /// The header session id of the request, echoed in each message.
    pub session: u32,
    /// The id the client chose (top of the request stack).
    pub id: i32,
    pub outbox: Arc<Outbox>,
}

/// One back-channel message: u32 code, u16 length, then the change record
/// (notifications.md §3).
pub fn message(code: u32, session: u32, sub: i32, key: &[Vec<u8>]) -> Vec<u8> {
    let mut k = Vec::new();
    for c in key {
        k.push(c.len() as u8);
        k.extend_from_slice(c);
    }
    let len = 25 + k.len();
    let mut m = Vec::with_capacity(6 + len);
    m.extend(code.to_be_bytes());
    m.extend((len as u16).to_be_bytes());
    m.extend(session.to_be_bytes());
    m.extend(0u32.to_be_bytes());
    m.extend(code.to_be_bytes());
    m.extend(2u16.to_be_bytes());
    m.extend(((len - 2) as u16).to_be_bytes());
    m.extend(sub.to_be_bytes());
    m.extend(4u16.to_be_bytes());
    m.push(k.len() as u8);
    m.extend(&k);
    m.extend(((k.len() + 1) as u16).to_be_bytes());
    m
}

/// Where a logical connection writes: replies from its own thread, and
/// notifications from the sessions that commit.
#[derive(Default)]
pub struct Outbox(Mutex<State>);

#[derive(Default)]
struct State {
    stream: Option<Link>,
    conn: u32,
    /// Host-initiated request ids are odd (GIOP 1.2 bidirectional).
    next_id: u32,
    located: bool,
    pending: Vec<u8>,
    scheduled: bool,
}

impl Outbox {
    /// A (new) TCP connection now carries this logical connection.
    pub fn attach(&self, stream: Link, conn: u32) {
        if let Ok(mut s) = self.0.lock() {
            *s = State {
                stream: Some(stream),
                conn,
                next_id: 3,
                ..State::default()
            };
        }
    }

    /// The connection is the HTTPS tunnel (NET-15).
    pub fn tunnel(&self) -> bool {
        self.0
            .lock()
            .is_ok_and(|s| matches!(s.stream, Some(Link::Ws(_))))
    }

    pub fn detach(&self) {
        if let Ok(mut s) = self.0.lock() {
            s.stream = None;
        }
    }

    /// Sends a GIOP CloseConnection and shuts the TCP connection down
    /// (an administrator's disconnect).
    pub fn hang_up(&self) {
        let Ok(s) = self.0.lock() else { return };
        if let Some(mut w) = s.stream.as_ref() {
            let _ = w.write_all(&giop::encode_close_connection(2));
            let _ = w.socket().shutdown(std::net::Shutdown::Both);
        }
    }

    pub fn send(&self, b: &[u8]) -> io::Result<()> {
        let s = self.0.lock().map_err(|_| io::ErrorKind::Other)?;
        match s.stream.as_ref() {
            Some(mut w) => w.write_all(b),
            None => Err(io::ErrorKind::NotConnected.into()),
        }
    }

    /// Queues a message; the queue goes out as one `Notify` after [`DELAY`].
    pub fn post(self: &Arc<Self>, msg: &[u8]) {
        let Ok(mut s) = self.0.lock() else { return };
        s.pending.extend_from_slice(msg);
        if !s.scheduled {
            s.scheduled = true;
            let me = self.clone();
            std::thread::spawn(move || {
                std::thread::sleep(DELAY);
                me.flush();
            });
        }
    }

    fn flush(&self) {
        let Ok(mut s) = self.0.lock() else { return };
        s.scheduled = false;
        let data = [&[0xff, 0x00][..], &std::mem::take(&mut s.pending)].concat();
        // ponytail: messages for a session without a TCP connection are dropped;
        // keep them for the reconnection if clients turn out to need them.
        if s.stream.is_none() || data.len() == 2 {
            return;
        }
        let mut out = Vec::new();
        if !s.located {
            s.located = true;
            out.extend(giop::encode_locate_request(2, s.next_id, fm::OBJECT_KEY));
            s.next_id += 2;
        }
        out.extend(notify_request(s.next_id, s.conn, &data));
        s.next_id += 2;
        if let Some(mut w) = s.stream.as_ref() {
            match w.write_all(&out) {
                Ok(()) => eprintln!("notify: {} octets to connection {:#x}", data.len(), s.conn),
                Err(e) => eprintln!("notify: {e}"),
            }
        }
    }
}

/// The host's `Notify` request (interfaces.md §1.3).
pub fn notify_request(id: u32, conn: u32, data: &[u8]) -> Vec<u8> {
    let h = RequestHeader {
        request_id: id,
        response_expected: true,
        object_key: fm::OBJECT_KEY.to_vec(),
        operation: "Notify".into(),
        service_contexts: vec![],
    };
    let mut e = Encoder::new(true);
    e.ulong(conn);
    e.string("");
    e.octets(data);
    giop::encode_request(2, true, &h, &e.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::tests::hex;

    #[test]
    fn messages_as_captured() {
        // A record edit, a creation, and a structure item (test file values).
        let rec = |r: u8| vec![vec![0x80, 1], vec![5], vec![r]];
        let m = message(RECORD_EDIT, 1, -3, &rec(1));
        assert_eq!(
            m,
            hex(
                "00000201 0020 00000001 00000000 00000201 0002 001e fffffffd 0004 07 028001 0105 0101 0008"
            )
        );
        assert_eq!(
            message(RECORD_NEW, 1, -3, &rec(7))[..6],
            hex("000001010020")
        );
        assert_eq!(
            message(ITEM, 1, -3, &[vec![3], vec![17]]),
            hex(
                "00000002 001d 00000001 00000000 00000002 0002 001b fffffffd 0004 04 0103 0111 0005"
            )
        );
        assert_eq!(
            message(SCHEMA, 1, -3, &[vec![8]]),
            hex("00000003 001b 00000001 00000000 00000003 0002 0019 fffffffd 0004 02 0108 0003")
        );
    }

    #[test]
    fn notify_request_layout() {
        let r = notify_request(5, 0x00ab_5162, &[0xff, 0]);
        // GIOP 1.2 little-endian Request, id 5, response expected.
        assert_eq!(r[..8], *b"GIOP\x01\x02\x01\x00");
        assert_eq!(r[12..17], [5, 0, 0, 0, 3]);
        // Body: connection id, empty string, the octets.
        assert!(r.ends_with(&hex("6251ab00 01000000 00000000 02000000 ff00")));
    }
}
