//! NET-15: the HTTPS tunnel. The upgrade request as protocol captures show
//! FileMaker Pro 26 sending it, then the GIOP handshake of port 5003 in
//! WebSocket frames (docs/protocol/https-tunnel.md).

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use basecraft_server::{Config, fm, hosting::Host};
use basecraft_wire::Encoder;
use basecraft_wire::giop::{self, MsgType, RequestHeader};

fn ok<T, E: std::fmt::Display>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e}"))
}

/// The captured request, with the key of RFC 6455's example.
const UPGRADE: &[u8] = b"GET /fms/ws HTTP/1.1\r\nHost: 127.0.0.1:443\r\nUser-Agent: omniORB\r\n\
Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
Sec-WebSocket-Protocol: giop.omniorb.net\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";

fn start(tunnel: bool) -> SocketAddr {
    let mut c = Config::new("tunnel-host".into(), Arc::new(Host::default()));
    c.https_tunnel = tunnel;
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let (cert, _) = ok(basecraft_server::tls::self_signed(vec!["localhost".into()]));
    let c = Arc::new(c);
    std::thread::spawn(move || basecraft_server::http::serve(l, Arc::new(cert), c));
    addr
}

/// The response head.
fn head(r: &mut impl BufRead) -> String {
    let mut out = String::new();
    loop {
        let mut line = String::new();
        ok(r.read_line(&mut line));
        if line == "\r\n" || line.is_empty() {
            return out;
        }
        out.push_str(&line);
    }
}

/// The client side: masked frames out, one unmasked binary frame per
/// GIOP message in.
struct Client {
    r: BufReader<TcpStream>,
    w: TcpStream,
    plain: Vec<u8>,
}

impl Write for Client {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let mask = [0x12, 0x34, 0x56, 0x78];
        let mut f = vec![0x82];
        if b.len() < 126 {
            f.push(0x80 | b.len() as u8);
        } else {
            f.push(0x80 | 126);
            f.extend((b.len() as u16).to_be_bytes());
        }
        f.extend(mask);
        f.extend(b.iter().enumerate().map(|(i, x)| x ^ mask[i % 4]));
        self.w.write_all(&f)?;
        Ok(b.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for Client {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.plain.is_empty() {
            let mut h = [0u8; 2];
            self.r.read_exact(&mut h)?;
            assert_eq!(h[0], 0x82, "a final binary frame");
            assert_eq!(h[1] & 0x80, 0, "unmasked");
            let mut n = usize::from(h[1]);
            if n == 126 {
                let mut e = [0u8; 2];
                self.r.read_exact(&mut e)?;
                n = usize::from(u16::from_be_bytes(e));
            }
            self.plain = vec![0; n];
            self.r.read_exact(&mut self.plain)?;
            assert_eq!(&self.plain[..4], b"GIOP", "one whole GIOP message");
        }
        let n = buf.len().min(self.plain.len());
        buf[..n].copy_from_slice(&self.plain[..n]);
        self.plain.drain(..n);
        Ok(n)
    }
}

fn connect_body() -> Vec<u8> {
    let s: String = include_str!("vectors/net02_v1_connect_body.hex")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .flat_map(|l| l.split_whitespace().skip(1))
        .collect();
    (0..s.len())
        .step_by(2)
        .map(|i| ok(u8::from_str_radix(&s[i..i + 2], 16)))
        .collect()
}

fn call(s: &mut Client, id: u32, op: &str, body: &[u8]) -> giop::Message {
    let h = RequestHeader {
        request_id: id,
        response_expected: true,
        object_key: fm::OBJECT_KEY.to_vec(),
        operation: op.into(),
        service_contexts: vec![],
    };
    ok(s.write_all(&giop::encode_request(2, true, &h, body)));
    let m = ok(giop::read_message(s, 1 << 20)).unwrap_or_else(|| panic!("closed"));
    assert_eq!(m.header.msg_type, MsgType::Reply);
    let (rh, _) = ok(giop::parse_reply(&m));
    assert_eq!(
        (rh.request_id, rh.reply_status),
        (id, giop::REPLY_NO_EXCEPTION)
    );
    m
}

#[test]
fn tunnel_off_answers_502() {
    let mut s = ok(TcpStream::connect(start(false)));
    ok(s.set_read_timeout(Some(Duration::from_secs(5))));
    ok(s.write_all(UPGRADE));
    let h = head(&mut BufReader::new(s));
    assert!(h.starts_with("HTTP/1.1 502"), "{h}");
}

#[test]
fn giop_session_over_the_tunnel() {
    let sock = ok(TcpStream::connect(start(true)));
    ok(sock.set_read_timeout(Some(Duration::from_secs(5))));
    let w = ok(sock.try_clone());
    let mut r = BufReader::new(sock);
    ok((&w).write_all(UPGRADE));
    let h = head(&mut r);
    assert!(h.starts_with("HTTP/1.1 101 Switching Protocols\r\n"), "{h}");
    // RFC 6455 §1.3's example answer.
    assert!(h.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
    assert!(h.contains("Sec-WebSocket-Protocol: giop.omniorb.net\r\n"));

    let mut c = Client {
        r,
        w,
        plain: Vec::new(),
    };
    let mut e = Encoder::new(true);
    e.string(fm::REPO_ID);
    let m = call(&mut c, 2, "_is_a", &e.into_bytes());
    assert_eq!(m.data.last(), Some(&1));
    // `Connect` with the captured client identification, as on port 5003.
    let m = call(&mut c, 4, "Connect", &connect_body());
    let (_, mut d) = ok(giop::parse_reply(&m));
    let _conn = ok(d.ulong());
    let block = ok(d.octets());
    let n = usize::from(block[18]);
    assert_eq!(fm::xs_decode(&block[19..19 + n]), "tunnel-host");
}
