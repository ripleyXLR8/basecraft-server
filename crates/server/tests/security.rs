//! The HTTPS port against peers that do not play by the rules: endless or
//! badly framed requests, bodies nobody signed for, too many connections.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use basecraft_server::hosting::Host;
use basecraft_server::{Config, http, tls};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

fn start(tag: &str, edit: impl FnOnce(&mut Config)) -> SocketAddr {
    let (dir, _) = common::build(tag);
    let host = Arc::new(ok(Host::open_dir(&dir, basecraft_server::random_u64)));
    let _ = std::fs::remove_dir_all(dir);
    let mut c = Config::new("test-host".into(), host);
    edit(&mut c);
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let (cert, _) = ok(tls::self_signed(vec!["localhost".into()]));
    std::thread::spawn(move || http::serve(l, Arc::new(cert), Arc::new(c)));
    addr
}

/// Sends `b`; what the server answers until it closes the connection
/// (panics if it does not within 5 s).
fn until_closed(addr: SocketAddr, b: &[u8]) -> String {
    let mut s = ok(TcpStream::connect(addr));
    ok(s.set_read_timeout(Some(Duration::from_secs(5))));
    ok(s.set_write_timeout(Some(Duration::from_secs(5))));
    let _ = s.write_all(b);
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend(&buf[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                panic!("still open after {:?}", String::from_utf8_lossy(&out))
            }
            // Reset: closed with some of `b` unread.
            Err(_) => break,
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn endless_header_line_is_cut() {
    let addr = start("sec-head", |_| {});
    let line = [&b"GET /fmi/data HTTP/1.1\r\nX: "[..], &vec![b'a'; 1 << 20]].concat();
    assert_eq!(until_closed(addr, &line), "");
}

/// A request whose length can be read in two ways gets 400, and nothing
/// after it is read as another request.
#[test]
fn ambiguous_framing_is_refused() {
    let addr = start("sec-frame", |_| {});
    let next = "GET /fmi/data/v1/productInfo HTTP/1.1\r\n\r\n";
    for h in [
        "Content-Length: 4x",
        "Content-Length: +4",
        "Content-Length: 4\r\nContent-Length: 40",
        "Content-Length: 4\r\nTransfer-Encoding: identity",
        "Content-Length : 4",
        "Content-Length: 4\r\n folded",
    ] {
        let r = until_closed(
            addr,
            format!("POST /fmi/data/v1/x HTTP/1.1\r\n{h}\r\n\r\n{next}").as_bytes(),
        );
        assert!(r.starts_with("HTTP/1.1 400 "), "{h}: {r}");
        assert_eq!(r.matches("HTTP/1.1 ").count(), 1, "{h}: {r}");
    }
    // The same length twice is one length.
    let twice = "Content-Length: 0\r\nContent-Length: 0\r\nTransfer-Encoding: chunked";
    let r = until_closed(
        addr,
        format!("POST /fmi/data/v1/x HTTP/1.1\r\n{twice}\r\n\r\n").as_bytes(),
    );
    assert!(r.starts_with("HTTP/1.1 400 "), "{r}");
}

/// A large body is read only for a request that is logged in: the others
/// are refused on their head alone.
#[test]
fn large_bodies_need_a_login() {
    let addr = start("sec-body", |_| {});
    for (path, auth) in [
        (
            "/fmi/data/v1/databases/Test/layouts/Contacts/_find",
            "Bearer x",
        ),
        ("/fmi/data/v1/databases/Test/sessions", "Basic eDp5"),
        ("/fmi/odata/v4/Test/Contacts", "Basic eDp5"),
        ("/fmi/admin/api/v2/databases/upload", "Bearer x"),
    ] {
        let head = format!(
            "POST {path} HTTP/1.1\r\nAuthorization: {auth}\r\nContent-Length: 10000000\r\n\r\n"
        );
        let r = until_closed(addr, head.as_bytes());
        assert!(r.starts_with("HTTP/1.1 401 "), "{path}: {r}");
    }
}

/// Past the limit a new connection is closed at once; the ones open go on,
/// and one that ends makes room.
#[test]
fn connections_are_limited() {
    let addr = start("sec-many", |c| c.max_connections = 2);
    let ask = |s: &mut TcpStream| {
        ok(s.set_read_timeout(Some(Duration::from_secs(5))));
        let _ = s.write_all(b"GET /fmi/data/v1/productInfo HTTP/1.1\r\n\r\n");
        // The whole reply: its JSON body ends it.
        let (mut got, mut b) = (Vec::new(), [0u8; 4096]);
        while !got.ends_with(b"}}") {
            match s.read(&mut b) {
                Ok(n) if n > 0 => got.extend_from_slice(&b[..n]),
                _ => return false,
            }
        }
        got.starts_with(b"HTTP/1.1 200")
    };
    let mut a = ok(TcpStream::connect(addr));
    let mut b = ok(TcpStream::connect(addr));
    assert!(ask(&mut a) && ask(&mut b));
    assert!(!ask(&mut ok(TcpStream::connect(addr))));
    assert!(ask(&mut a));
    drop(b);
    let again = (0..50).any(|_| {
        std::thread::sleep(Duration::from_millis(50));
        ask(&mut ok(TcpStream::connect(addr)))
    });
    assert!(again);
}
