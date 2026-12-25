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
pub struct Outbox {
    /// Never held during a write: posting does not wait for the client.
    state: Mutex<State>,
    /// Held by the thread that writes: one message at a time.
    writing: Mutex<()>,
}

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
        if let Ok(mut s) = self.state.lock() {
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
        self.state
            .lock()
            .is_ok_and(|s| matches!(s.stream, Some(Link::Ws(_))))
    }

    pub fn detach(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.stream = None;
        }
    }

    /// Sends a GIOP CloseConnection and shuts the TCP connection down
    /// (an administrator's disconnect).
    pub fn hang_up(&self) {
        let Some(link) = self.stream() else { return };
        // A write that is under way may never end: no CloseConnection then.
        if let Ok(_one) = self.writing.try_lock() {
            let _ = (&link).write_all(&giop::encode_close_connection(2));
        }
        let _ = link.socket().shutdown(std::net::Shutdown::Both);
    }

    fn stream(&self) -> Option<Link> {
        self.state.lock().ok()?.stream.clone()
    }

    pub fn send(&self, b: &[u8]) -> io::Result<()> {
        let _one = self.writing.lock().map_err(|_| io::ErrorKind::Other)?;
        let link = self.stream().ok_or(io::ErrorKind::NotConnected)?;
        self.write(&link, b)
    }

    /// Writes to `link`. After a failure (the write timeout included) part
    /// of the message may be out: the connection ends there. The session
    /// may have moved to another connection meanwhile, which stays.
    fn write(&self, link: &Link, b: &[u8]) -> io::Result<()> {
        let mut w = link;
        w.write_all(b).inspect_err(|_| {
            let _ = link.socket().shutdown(std::net::Shutdown::Both);
            if let Ok(mut s) = self.state.lock() {
                s.stream
                    .take_if(|l| std::ptr::eq(l.socket(), link.socket()));
            }
        })
    }

    /// Queues a message; the queue goes out as one `Notify` after [`DELAY`].
    pub fn post(self: &Arc<Self>, msg: &[u8]) {
        let Ok(mut s) = self.state.lock() else { return };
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
        let Ok(_one) = self.writing.lock() else {
            return;
        };
        let Ok(mut s) = self.state.lock() else { return };
        s.scheduled = false;
        let data = [&[0xff, 0x00][..], &std::mem::take(&mut s.pending)].concat();
        // ponytail: messages for a session without a TCP connection are dropped;
        // keep them for the reconnection if clients turn out to need them.
        let Some(link) = s.stream.clone().filter(|_| data.len() > 2) else {
            return;
        };
        let mut out = Vec::new();
        if !s.located {
            s.located = true;
            out.extend(giop::encode_locate_request(2, s.next_id, fm::OBJECT_KEY));
            s.next_id += 2;
        }
        out.extend(notify_request(s.next_id, s.conn, &data));
        s.next_id += 2;
        let conn = s.conn;
        drop(s);
        match self.write(&link, &out) {
            Ok(()) => eprintln!("notify: {} octets to connection {conn:#x}", data.len()),
            Err(e) => eprintln!("notify: {e}"),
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

    /// A client that stops reading holds up nobody: notifications queue at
    /// once, and its connection is given up after the write timeout.
    #[test]
    fn stuck_client_does_not_block_others() {
        use std::net::{TcpListener, TcpStream};
        use std::time::Instant;
        let ok = |r: io::Result<TcpStream>| r.unwrap_or_else(|e| panic!("{e}"));
        let l = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
        let stuck = ok(l.local_addr().and_then(TcpStream::connect));
        let sock = ok(l.accept().map(|x| x.0));
        let _ = sock.set_write_timeout(Some(Duration::from_secs(2)));
        let outbox = Arc::new(Outbox::default());
        outbox.attach(Link::Plain(Arc::new(sock)), 1);
        let o = outbox.clone();
        let writer = std::thread::spawn(move || while o.send(&[0; 64 << 10]).is_ok() {});
        std::thread::sleep(Duration::from_millis(300));
        let t = Instant::now();
        outbox.post(&[1]);
        assert!(
            t.elapsed() < Duration::from_millis(500),
            "{:?}",
            t.elapsed()
        );
        assert!(writer.join().is_ok());
        // Half a message went out: nothing may follow it.
        let e = outbox.send(&[0]).map_err(|e| e.kind());
        assert_eq!(e, Err(io::ErrorKind::NotConnected));
        drop(stuck);
    }

    /// A write that fails on the old connection leaves the one the session
    /// was resumed on.
    #[test]
    fn failed_write_keeps_the_new_connection() {
        use std::net::{TcpListener, TcpStream};
        let ok = |r: io::Result<TcpStream>| r.unwrap_or_else(|e| panic!("{e}"));
        let l = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
        let link = || {
            let client = ok(l.local_addr().and_then(TcpStream::connect));
            (client, Link::Plain(Arc::new(ok(l.accept().map(|x| x.0)))))
        };
        let ((_a, old), (_b, new)) = (link(), link());
        let outbox = Outbox::default();
        outbox.attach(new, 1);
        let _ = old.socket().shutdown(std::net::Shutdown::Both);
        assert!(outbox.write(&old, &[0]).is_err());
        assert!(outbox.send(&[0]).is_ok());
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
