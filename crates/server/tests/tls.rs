//! NET-14: the FileMaker Pro handshake over TLS on the same port as the
//! clear protocol, with a certificate made for the test.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use basecraft_server::{Config, fm, hosting::Host, serve, tls};
use basecraft_wire::giop::{self, MsgType, RequestHeader};
use basecraft_wire::{Decoder, Encoder};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};

fn ok<T, E: std::fmt::Display>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e}"))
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

/// Sends a request, returns its reply (status checked).
fn call(s: &mut (impl Read + Write), id: u32, op: &str, body: &[u8]) -> giop::Message {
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

fn is_a(s: &mut (impl Read + Write), id: u32) {
    let mut e = Encoder::new(true);
    e.string(fm::REPO_ID);
    let m = call(s, id, "_is_a", &e.into_bytes());
    assert_eq!(m.data.last(), Some(&1));
}

/// `Connect`, returns the server name from the reply.
fn connect(s: &mut (impl Read + Write), id: u32) -> String {
    let m = call(s, id, "Connect", &connect_body());
    let (_, mut d) = ok(giop::parse_reply(&m));
    let _conn = ok(d.ulong());
    let block = ok(d.octets());
    let n = usize::from(block[18]);
    let name = fm::xs_decode(&block[19..19 + n]);
    let mut tail = Decoder::new(&m.data, d.position(), true);
    assert_eq!(tail.ulong(), Ok(1));
    name
}

#[test]
fn connect_over_tls_and_in_clear_on_one_port() {
    // A certificate and key written as PEM, as given to --tls-cert/--tls-key.
    let ck = ok(rcgen::generate_simple_self_signed(vec!["localhost".into()]));
    let dir = std::env::temp_dir().join(format!("bcsrv-tls-{}", std::process::id()));
    ok(std::fs::create_dir_all(&dir));
    let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
    ok(std::fs::write(&cert, ck.cert.pem()));
    ok(std::fs::write(&key, ck.signing_key.serialize_pem()));
    let server_tls = ok(tls::from_pem(&cert, &key));
    // The --tls-self-signed path builds too.
    assert!(
        ok(tls::self_signed(vec![
            "localhost".into(),
            "127.0.0.1".into()
        ]))
        .1
        .contains("CERTIFICATE")
    );

    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr: SocketAddr = ok(l.local_addr());
    let mut c = Config::new("tls-host".into(), Arc::new(Host::default()));
    c.tls = Some(Arc::new(server_tls));
    let c = Arc::new(c);
    std::thread::spawn(move || serve(l, c));

    // TLS client trusting the test certificate.
    let mut roots = rustls::RootCertStore::empty();
    ok(roots.add(ok(CertificateDer::from_pem_file(&cert))));
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map(|b| b.with_root_certificates(roots).with_no_client_auth());
    let client = Arc::new(ok(client));
    let sock = ok(TcpStream::connect(addr));
    ok(sock.set_read_timeout(Some(Duration::from_secs(5))));
    let conn = ok(rustls::ClientConnection::new(
        client,
        ok(ServerName::try_from("localhost")),
    ));
    let mut s = rustls::StreamOwned::new(conn, sock);
    is_a(&mut s, 2);
    assert_eq!(connect(&mut s, 4), "tls-host");
    assert_eq!(
        s.conn.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_3)
    );

    // The same port still serves clear GIOP.
    let mut p = ok(TcpStream::connect(addr));
    ok(p.set_read_timeout(Some(Duration::from_secs(5))));
    is_a(&mut p, 2);
    assert_eq!(connect(&mut p, 4), "tls-host");

    let _ = std::fs::remove_dir_all(&dir);
}

/// SEC-02: with a certificate folder, a certificate imported while the
/// server runs is presented to the next TLS client on port 5003, with
/// no restart (a renewal).
#[test]
fn certificate_replaced_while_running() {
    use basecraft_server::certs::{self, Certs};
    let dir = std::env::temp_dir().join(format!("bcsrv-tls-swap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = ok(Certs::open(
        Some(dir.clone()),
        None,
        vec!["self.local".into()],
    ));
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr: SocketAddr = ok(l.local_addr());
    let mut c = Config::new("tls-host".into(), Arc::new(Host::default()));
    c.tls = Some(Arc::new(ok(certs::server_config(store.clone()))));
    let c = Arc::new(c);
    std::thread::spawn(move || serve(l, c));

    // A TLS client that trusts only `pem`; true if the handshake and a
    // request go through.
    let trusts = |pem: &str| {
        let mut roots = rustls::RootCertStore::empty();
        ok(roots.add(ok(CertificateDer::from_pem_slice(pem.as_bytes()))));
        let client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map(|b| b.with_root_certificates(roots).with_no_client_auth());
        let sock = ok(TcpStream::connect(addr));
        ok(sock.set_read_timeout(Some(Duration::from_secs(5))));
        let conn = ok(rustls::ClientConnection::new(
            Arc::new(ok(client)),
            ok(ServerName::try_from("localhost")),
        ));
        let mut s = rustls::StreamOwned::new(conn, sock);
        let mut e = Encoder::new(true);
        e.string(fm::REPO_ID);
        let h = RequestHeader {
            request_id: 2,
            response_expected: true,
            object_key: fm::OBJECT_KEY.to_vec(),
            operation: "_is_a".into(),
            service_contexts: vec![],
        };
        s.write_all(&giop::encode_request(2, true, &h, &e.into_bytes()))
            .is_ok()
            && matches!(giop::read_message(&mut s, 1 << 20), Ok(Some(_)))
    };
    let make = |cn: &str| {
        let ck = ok(rcgen::generate_simple_self_signed(vec![
            "localhost".into(),
            cn.into(),
        ]));
        (ck.cert.pem(), ck.signing_key.serialize_pem())
    };
    let (a, a_key) = make("a.example");
    let (b, b_key) = make("b.example");
    assert!(!trusts(&a), "the self-signed certificate first");
    ok(store.import(&a, Some(&a_key), None, None, false));
    assert!(trusts(&a));
    ok(store.import(&b, Some(&b_key), None, None, false));
    assert!(trusts(&b) && !trusts(&a));
    let _ = std::fs::remove_dir_all(&dir);
}
