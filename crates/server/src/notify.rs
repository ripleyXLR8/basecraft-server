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

/// Longest back-channel block, its two leading octets included
/// (interfaces.md §3.4).
pub const MAX_BLOCK: usize = 32 << 10;

/// Cuts back-channel messages into runs that fit a block each.
pub fn blocks(msgs: &[u8]) -> Vec<&[u8]> {
    let (mut out, mut start, mut at) = (Vec::new(), 0, 0);
    while let Some(&[hi, lo]) = msgs.get(at + 4..at + 6) {
        let next = (at + 6 + usize::from(u16::from_be_bytes([hi, lo]))).min(msgs.len());
        if next - start > MAX_BLOCK - 2 && at > start {
            out.push(&msgs[start..at]);
            start = at;
        }
        at = next;
    }
    if start < msgs.len() {
        out.push(&msgs[start..]);
    }
    out
}

/// Where a logical connection writes: replies from its own thread, and
/// notifications from the sessions that commit. No lock but the write
/// lock is held during a write, so a client that stops reading holds up
/// only what is written to it.
#[derive(Default)]
pub struct Outbox {
    to: Mutex<Option<Dest>>,
    queue: Mutex<Queue>,
}

struct Dest {
    stream: Link,
    /// Held during a write: messages do not interleave.
    writing: Arc<Mutex<()>>,
    conn: u32,
    /// The client takes requests on this connection. FileMaker Pro drops
    /// one that brings a `Notify` it did not allow (observed).
    two_way: bool,
    /// Host-initiated request ids are odd (GIOP 1.2 bidirectional).
    next_id: u32,
    located: bool,
}

#[derive(Default)]
struct Queue {
    pending: Vec<u8>,
    /// A thread is sending the queue.
    scheduled: bool,
}

fn shut(stream: &Link) {
    let _ = stream.socket().shutdown(std::net::Shutdown::Both);
}

fn same(a: &Link, b: &Link) -> bool {
    std::ptr::eq(a.socket(), b.socket())
}

impl Outbox {
    fn to(&self) -> std::sync::MutexGuard<'_, Option<Dest>> {
        self.to.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn queue(&self) -> std::sync::MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A (new) TCP connection now carries this logical connection; the one
    /// that did is shut down.
    pub fn attach(&self, stream: Link, conn: u32, two_way: bool) {
        let old = self.to().replace(Dest {
            stream: stream.clone(),
            writing: Arc::default(),
            conn,
            // The tunnel was observed with notifications, not its contexts.
            two_way: two_way || matches!(stream, Link::Ws(_)),
            next_id: 3,
            located: false,
        });
        if let Some(o) = old.filter(|o| !same(&o.stream, &stream)) {
            shut(&o.stream);
        }
    }

    /// The connection is the HTTPS tunnel (NET-15).
    pub fn tunnel(&self) -> bool {
        matches!(*self.to(), Some(ref d) if matches!(d.stream, Link::Ws(_)))
    }

    pub fn detach(&self) {
        *self.to() = None;
    }

    /// Sends a GIOP CloseConnection, unless a write is under way, and
    /// shuts the TCP connection down (an administrator's disconnect).
    pub fn hang_up(&self) {
        let Some((stream, writing)) = self.dest() else {
            return;
        };
        if let Ok(_one) = writing.try_lock() {
            let _ = (&stream).write_all(&giop::encode_close_connection(2));
        }
        shut(&stream);
    }

    fn dest(&self) -> Option<(Link, Arc<Mutex<()>>)> {
        let to = self.to();
        to.as_ref().map(|d| (d.stream.clone(), d.writing.clone()))
    }

    /// Writes a reply on `stream`, the TCP connection that asked, which
    /// may no longer be the one this logical connection is on.
    pub fn send(&self, stream: &Link, b: &[u8]) -> io::Result<()> {
        let writing = self
            .dest()
            .filter(|(s, _)| same(s, stream))
            .map(|(_, w)| w)
            .unwrap_or_default();
        self.write(stream, &writing, b)
    }

    /// Writes one message. After an error (the write time-out included) the
    /// rest of it cannot follow: the TCP connection is shut down. The
    /// session may have moved to another one meanwhile, which stays.
    fn write(&self, mut stream: &Link, writing: &Mutex<()>, b: &[u8]) -> io::Result<()> {
        let _one = writing.lock().unwrap_or_else(|e| e.into_inner());
        stream.write_all(b).inspect_err(|_| {
            shut(stream);
            self.to().take_if(|d| same(&d.stream, stream));
        })
    }

    fn two_way(&self) -> bool {
        self.to().as_ref().is_none_or(|d| d.two_way)
    }

    /// The messages for a client that takes no `Notify`: they go in the
    /// back channel of the reply to its next `Perform` or `Tickle`.
    pub fn unsent(&self) -> Vec<u8> {
        if self.two_way() {
            return Vec::new();
        }
        std::mem::take(&mut self.queue().pending)
    }

    /// Queues messages; the queue goes out after [`DELAY`], in blocks of
    /// at most [`MAX_BLOCK`], one `Notify` each. Never waits for a write.
    pub fn post(self: &Arc<Self>, msg: &[u8]) {
        let two_way = self.two_way();
        let mut q = self.queue();
        q.pending.extend_from_slice(msg);
        if two_way && !q.scheduled {
            q.scheduled = true;
            let me = self.clone();
            std::thread::spawn(move || {
                loop {
                    std::thread::sleep(DELAY);
                    let msgs = {
                        let mut q = me.queue();
                        q.scheduled = !q.pending.is_empty();
                        std::mem::take(&mut q.pending)
                    };
                    if msgs.is_empty() {
                        return;
                    }
                    blocks(&msgs).into_iter().for_each(|b| me.notify(b));
                }
            });
        }
    }

    // ponytail: messages for a session without a TCP connection are dropped;
    // keep them for the reconnection if clients turn out to need them.
    fn notify(&self, msgs: &[u8]) {
        let (stream, writing, conn, out) = {
            let mut to = self.to();
            let Some(d) = to.as_mut() else { return };
            let mut out = Vec::new();
            if !d.located {
                d.located = true;
                out.extend(giop::encode_locate_request(2, d.next_id, fm::OBJECT_KEY));
                d.next_id += 2;
            }
            let data = [&[0xff, 0x00][..], msgs].concat();
            out.extend(notify_request(d.next_id, d.conn, &data));
            d.next_id += 2;
            (d.stream.clone(), d.writing.clone(), d.conn, out)
        };
        match self.write(&stream, &writing, &out) {
            Ok(()) => eprintln!("notify: {} octets to connection {conn:#x}", msgs.len() + 2),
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
        let link = Link::Plain(Arc::new(sock));
        outbox.attach(link.clone(), 1, true);
        let (o, to) = (outbox.clone(), link.clone());
        let writer = std::thread::spawn(move || while o.send(&to, &[0; 64 << 10]).is_ok() {});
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
        assert!(outbox.send(&link, &[0]).is_err());
        assert!(outbox.dest().is_none());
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
        outbox.attach(new.clone(), 1, true);
        let _ = old.socket().shutdown(std::net::Shutdown::Both);
        assert!(outbox.send(&old, &[0]).is_err());
        assert!(outbox.dest().is_some_and(|(s, _)| same(&s, &new)));
        assert!(outbox.send(&new, &[0]).is_ok());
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

    /// Many messages at once go out in blocks of at most 32 KiB, in order.
    #[test]
    fn long_queues_go_in_blocks() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
        let c = l
            .local_addr()
            .and_then(std::net::TcpStream::connect)
            .unwrap_or_else(|e| panic!("{e}"));
        let (s, _) = l.accept().unwrap_or_else(|e| panic!("{e}"));
        let out = Arc::new(Outbox::default());
        out.attach(Link::Plain(Arc::new(s)), 1, true);
        let msgs: Vec<Vec<u8>> = (0..2000u32)
            .map(|r| {
                message(
                    RECORD_EDIT,
                    1,
                    -3,
                    &[vec![0x80, 1], vec![5], fmp12::save::path_elem(r + 1)],
                )
            })
            .collect();
        out.post(&msgs.concat());
        c.set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap_or_else(|e| panic!("{e}"));
        let (mut got, mut blocks) = (Vec::new(), 0);
        while got.len() < msgs.concat().len() {
            let m = giop::read_message(&mut &c, 1 << 22)
                .unwrap_or_else(|e| panic!("{e}"))
                .unwrap_or_else(|| panic!("closed"));
            if m.header.msg_type != giop::MsgType::Request {
                continue;
            }
            let (_, mut d) = giop::parse_request(&m).unwrap_or_else(|e| panic!("{e}"));
            let _ = (d.ulong(), d.string());
            let b = d.octets().unwrap_or_default();
            assert!(b.len() <= 32 << 10, "{} octets", b.len());
            assert_eq!(b[..2], [0xff, 0]);
            got.extend_from_slice(&b[2..]);
            blocks += 1;
        }
        assert_eq!(got, msgs.concat());
        assert!(blocks > 1);
    }
}
