//! A Rust test client runs the FileMaker Pro handshake (NET-01 §2.8, NET-02,
//! NET-04) against the server on 127.0.0.1 with an ephemeral port.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use basecraft_server::{Config, fm, hosting::Host, serve};
use basecraft_wire::giop::{self, Message, MsgType, RequestHeader};
use basecraft_wire::{Decoder, Encoder};

fn start(idle: Duration) -> std::net::SocketAddr {
    start_with(idle, 0)
}

fn start_with(idle: Duration, giop_fragment: usize) -> std::net::SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let addr = l.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let mut c = Config::new("test-host".into(), Arc::new(Host::default()));
    c.idle_timeout = idle;
    c.giop_fragment = giop_fragment;
    let c = Arc::new(c);
    std::thread::spawn(move || serve(l, c));
    addr
}

fn hex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or_else(|e| panic!("{e}")))
        .collect()
}

fn v1_connect_body() -> Vec<u8> {
    let s: String = include_str!("vectors/net02_v1_connect_body.hex")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .flat_map(|l| l.split_whitespace().skip(1))
        .collect();
    hex(&s)
}

struct Client {
    s: TcpStream,
    next_id: u32,
}

impl Client {
    fn connect(addr: std::net::SocketAddr) -> Self {
        let s = TcpStream::connect(addr).unwrap_or_else(|e| panic!("{e}"));
        s.set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap_or_else(|e| panic!("{e}"));
        // NET-01 B-21: even ids from 2.
        Client { s, next_id: 2 }
    }

    fn send(&mut self, b: &[u8]) {
        self.s.write_all(b).unwrap_or_else(|e| panic!("{e}"));
    }

    fn recv(&mut self) -> Message {
        giop::read_message(&mut self.s, 1 << 20)
            .unwrap_or_else(|e| panic!("{e}"))
            .unwrap_or_else(|| panic!("server closed"))
    }

    fn request_raw(&mut self, key: &[u8], op: &str, body: &[u8], oneway: bool) -> Vec<u8> {
        let h = RequestHeader {
            request_id: self.next_id,
            response_expected: !oneway,
            object_key: key.to_vec(),
            operation: op.into(),
            service_contexts: vec![],
        };
        self.next_id += 2;
        giop::encode_request(2, true, &h, body)
    }

    /// Sends a request, returns (reply status, reply message).
    fn call(&mut self, key: &[u8], op: &str, body: &[u8]) -> (u32, Message) {
        let req = self.request_raw(key, op, body, false);
        self.send(&req);
        let m = self.recv();
        assert_eq!(m.header.msg_type, MsgType::Reply);
        assert_eq!(m.header.minor, 2);
        let (h, _) = giop::parse_reply(&m).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(h.request_id, self.next_id - 2);
        (h.reply_status, m)
    }

    fn call_ok(&mut self, op: &str, body: &[u8]) -> Message {
        let (status, m) = self.call(fm::OBJECT_KEY, op, body);
        assert_eq!(status, 0, "{op}");
        m
    }

    fn exception_id(&mut self, key: &[u8], op: &str, body: &[u8]) -> String {
        let (status, m) = self.call(key, op, body);
        assert_eq!(status, giop::REPLY_SYSTEM_EXCEPTION);
        let (_, mut d) = giop::parse_reply(&m).unwrap_or_else(|e| panic!("{e}"));
        d.string().unwrap_or_else(|e| panic!("{e}"))
    }

    fn is_a(&mut self) -> Message {
        let mut e = Encoder::new(true);
        e.string(fm::REPO_ID);
        self.call_ok("_is_a", &e.into_bytes())
    }

    fn command(conn: u32, code: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut e = Encoder::new(true);
        e.ulong(conn);
        e.ulong(1);
        e.raw(fm::CFM);
        e.raw(&code);
        e.raw(payload);
        e.into_bytes()
    }

    /// Returns the `seq<octet>` result of a reply.
    fn octets(m: &Message) -> Vec<u8> {
        let (_, mut d) = giop::parse_reply(m).unwrap_or_else(|e| panic!("{e}"));
        d.octets().unwrap_or_else(|e| panic!("{e}")).to_vec()
    }
}

fn connect_id(m: &Message) -> (u32, String) {
    let (_, mut d) = giop::parse_reply(m).unwrap_or_else(|e| panic!("{e}"));
    let id = d.ulong().unwrap_or_else(|e| panic!("{e}"));
    let block = d.octets().unwrap_or_else(|e| panic!("{e}"));
    // Server name: after the 18-byte header, one length byte then XS text.
    let n = usize::from(block[18]);
    let name = fm::xs_decode(&block[19..19 + n]);
    let mut tail = Decoder::new(&m.data, d.position(), true);
    assert_eq!(tail.ulong(), Ok(1));
    assert_eq!(tail.octet(), Ok(0));
    assert_eq!(tail.remaining(), 0);
    (id, name)
}

#[test]
fn filemaker_session_handshake() {
    let addr = start(Duration::from_secs(150));

    // NET-01 B-18 / V-20: a TLS ClientHello is closed with nothing sent.
    let mut tls = Client::connect(addr);
    tls.send(&hex("16030101 74010001 70030300 00000000"));
    let mut buf = Vec::new();
    assert_eq!(tls.s.read_to_end(&mut buf).map(|_| buf.len()).ok(), Some(0));

    let mut c = Client::connect(addr);

    // V-21: `_is_a` -> TRUE, exact bytes.
    let m = c.is_a();
    assert_eq!(
        m.data,
        hex("47494f50 01020101 0d000000 02000000 00000000 00000000 01")
    );

    // NET-02 B-1 phase 1: Connect, then Disconnect.
    let connect = v1_connect_body();
    let (c1, name) = connect_id(&c.call_ok("Connect", &connect));
    assert_eq!(name, "test-host");
    let mut e = Encoder::new(true);
    e.ulong(c1);
    e.ulong(1);
    e.octet(0);
    let m = c.call_ok("Disconnect", &e.into_bytes());
    // V-23, byte for byte (request_id 6).
    assert_eq!(
        m.data,
        hex("47494f50 01020101 0c000000 06000000 00000000 00000000")
    );

    // Phase 2 on the same TCP connection: `_is_a`, a byte-identical Connect.
    c.is_a();
    let (c2, _) = connect_id(&c.call_ok("Connect", &connect));
    assert_ne!(c1, c2);

    // NET-02 B-7/B-8: Tickle.
    let tickle = Client::command(c2, [10, 0, 0, 0], &hex("00000001 0000003d 0000"));
    let m = c.call_ok("Tickle", &tickle);
    assert_eq!(Client::octets(&m), [0xFE, 0x01]);

    // A connection id this host never issued (or that was disconnected) is
    // refused with BAD_PARAM, like FileMaker Server: the client then makes a
    // fresh Connect instead of logging in on an empty session.
    for id in [c2 ^ 1, c1] {
        let stale = Client::command(id, [10, 0, 0, 0], &hex("00000001 0000003d 0000"));
        assert_eq!(
            c.exception_id(fm::OBJECT_KEY, "Tickle", &stale),
            "IDL:omg.org/CORBA/BAD_PARAM:1.0"
        );
    }

    // A command frame too short for its header: BAD_PARAM (interfaces.md §1.4).
    let mut e = Encoder::new(true);
    e.ulong(c2);
    e.string("");
    e.ulong(9001);
    e.octets(&[0x52]);
    assert_eq!(
        c.exception_id(fm::OBJECT_KEY, "Perform", &e.into_bytes()),
        "IDL:omg.org/CORBA/BAD_PARAM:1.0"
    );
    // An unknown opcode: error 3 in the reply, the connection stays.
    let mut e = Encoder::new(true);
    e.ulong(c2);
    e.string("");
    e.ulong(9001);
    e.octets(&[0x7e; 20]);
    let m = c.call_ok("Perform", &e.into_bytes());
    assert_eq!(Client::octets(&m), [0x00, 0x03]);

    // Unknown operation: BAD_OPERATION, connection stays open.
    assert_eq!(
        c.exception_id(fm::OBJECT_KEY, "Frobnicate", &[]),
        "IDL:omg.org/CORBA/BAD_OPERATION:1.0"
    );
    // Malformed arguments: MARSHAL.
    assert_eq!(
        c.exception_id(fm::OBJECT_KEY, "Connect", &[1, 2, 3]),
        "IDL:omg.org/CORBA/MARSHAL:1.0"
    );
    // NET-01 B-11: unknown key.
    assert_eq!(
        c.exception_id(b"BCPROBE-nonexistent-key", "_is_a", &[]),
        "IDL:omg.org/CORBA/OBJECT_NOT_EXIST:1.0"
    );

    // NET-01 B-12: a oneway request gets no reply; the next reply is for `_is_a`.
    let oneway = c.request_raw(fm::OBJECT_KEY, "Frobnicate", &[], true);
    c.send(&oneway);
    c.is_a();

    // NET-01 B-11b / V-26 layout: LocateRequest for W-1.
    c.send(&giop::encode_locate_request(2, 99, fm::OBJECT_KEY));
    let m = c.recv();
    assert_eq!(m.data, hex("47494f50 01020104 08000000 63000000 01000000"));

    // NET-01 B-6 / V-9 / V-10: two requests in one write, one header split.
    let a = c.request_raw(fm::OBJECT_KEY, "Frobnicate", &[], false);
    let b = c.request_raw(fm::OBJECT_KEY, "Frobnicate", &[], false);
    let both = [a, b].concat();
    c.send(&both[..5]);
    std::thread::sleep(Duration::from_millis(50));
    c.send(&both[5..]);
    let first = giop::parse_reply(&c.recv()).map(|r| r.0.request_id);
    let second = giop::parse_reply(&c.recv()).map(|r| r.0.request_id);
    assert_eq!((first, second), (Ok(c.next_id - 4), Ok(c.next_id - 2)));

    // NET-01 B-8: CloseConnection -> the server closes with nothing sent.
    c.send(&giop::encode_close_connection(2));
    let mut buf = Vec::new();
    assert_eq!(c.s.read_to_end(&mut buf).map(|_| buf.len()).ok(), Some(0));
}

#[test]
fn idle_connection_gets_close_connection() {
    // NET-01 B-17 / V-17: GIOP 1.0 CloseConnection when no request was seen.
    let addr = start(Duration::from_millis(300));
    let mut c = Client::connect(addr);
    let mut buf = Vec::new();
    c.s.read_to_end(&mut buf).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(buf, hex("47494f50 01000105 00000000"));

    // V-18: 1.2 after a 1.2 request.
    let mut c = Client::connect(addr);
    c.is_a();
    let mut buf = Vec::new();
    c.s.read_to_end(&mut buf).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(buf, hex("47494f50 01020105 00000000"));
}

#[test]
fn long_replies_go_out_in_fragments() {
    // NET-01 B-22 with `--giop-fragment 16`: the Connect reply comes as a
    // Reply flagged "more fragments" (flags 03) and Fragments (type 7)
    // carrying the request_id, and joins into a normal reply.
    let addr = start_with(Duration::from_secs(5), 16);
    let mut c = Client::connect(addr);
    let req = c.request_raw(fm::OBJECT_KEY, "Connect", &v1_connect_body(), false);
    c.send(&req);
    let mut raw = Vec::new();
    let mut parts = 0;
    loop {
        let mut h = [0u8; 12];
        c.s.read_exact(&mut h).unwrap_or_else(|e| panic!("{e}"));
        let size = u32::from_le_bytes([h[8], h[9], h[10], h[11]]) as usize;
        let mut body = vec![0; size];
        c.s.read_exact(&mut body).unwrap_or_else(|e| panic!("{e}"));
        if parts == 0 {
            assert_eq!(&h[4..8], &[1, 2, 3, 1]);
            assert_eq!(size, 16);
        } else {
            assert_eq!(h[7], 7);
            assert_eq!(body[..4], 2u32.to_le_bytes());
        }
        parts += 1;
        raw.extend_from_slice(&h);
        raw.extend_from_slice(&body);
        if h[6] & 2 == 0 {
            break;
        }
    }
    assert!(parts > 2);
    let m = giop::read_message(&mut &raw[..], 1 << 20)
        .unwrap_or_else(|e| panic!("{e}"))
        .unwrap_or_else(|| panic!("no message"));
    assert_eq!(connect_id(&m).1, "test-host");
    // Short replies stay whole.
    let m = c.is_a();
    assert_eq!(m.data.len(), 12 + 13);
}

/// ADM-03: each remote call is counted for the statistics logs.
#[test]
fn calls_are_metered() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let addr = l.local_addr().unwrap_or_else(|e| panic!("{e}"));
    let c = Arc::new(Config::new("test-host".into(), Arc::new(Host::default())));
    let c2 = c.clone();
    std::thread::spawn(move || serve(l, c2));
    let mut cl = Client::connect(addr);
    cl.is_a();
    cl.call_ok("Connect", &v1_connect_body());
    let m = c.meter.take();
    assert_eq!((m.calls, m.in_progress), (2, 0));
    assert!(m.bytes_in > 24 && m.bytes_out > 24);
    assert!(
        m.top.iter().any(|x| x.operation == "Connect"),
        "{:?}",
        m.top
    );
    assert!(m.top.iter().all(|x| x.client.contains("[127.0.0.1]")));
    let lines = basecraft_server::logs::top_call_lines(std::time::SystemTime::now(), 0, &m);
    assert_eq!(lines.len(), 2);
    assert!(lines.iter().all(|l| l.split('\t').count() == 12));
    assert_eq!(c.meter.take().calls, 0);
}

/// A connection that keeps quoting connection ids nobody was given is
/// closed.
#[test]
fn unknown_connection_ids_end_the_connection() {
    let mut c = Client::connect(start(Duration::from_secs(60)));
    for id in 1..=5 {
        let e = c.exception_id(
            fm::OBJECT_KEY,
            "Tickle",
            &Client::command(id, *b"tick", &[]),
        );
        assert!(e.contains("BAD_PARAM"), "{e}");
    }
    let end = giop::read_message(&mut c.s, 1 << 20);
    assert!(matches!(end, Ok(None)), "{end:?}");
}
