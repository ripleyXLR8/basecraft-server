//! SEC-01 (docs/admin/security.md): IP allow and deny lists on port 5003
//! and on the HTTPS port, and the Data API login's refusals.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use basecraft_server::access::{Access, parse_list};
use basecraft_server::hosting::Host;
use basecraft_server::{Config, http, serve, tls};
use fmp12::security::{self, Security};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

/// The common test file with `fmrest` for the [Full Access] set.
fn host(tag: &str) -> Arc<Host> {
    let (dir, _) = common::build(tag);
    let path = dir.join("Test.fmp12");
    let file = ok(fmp12::File::open(&path));
    let sec = ok(Security::load(&file));
    let admin = ok(sec.login("Admin", "test123"));
    let full = admin.privileges().id;
    let mut new = sec.clone();
    for x in new.extended.iter_mut().filter(|x| x.keyword == "fmrest") {
        x.sets.insert(full);
    }
    ok(std::fs::write(
        &path,
        ok(security::save(&file, &admin, &new)),
    ));
    Arc::new(ok(Host::open_dir(&dir, basecraft_server::random_u64)))
}

/// Port 5003 and the HTTPS port on 127.0.0.1 with `access`.
fn start(host: Arc<Host>, access: Access) -> (SocketAddr, SocketAddr) {
    let mut c = Config::new("test-host".into(), host);
    c.access = access;
    let c = Arc::new(c);
    let fm = ok(TcpListener::bind("127.0.0.1:0"));
    let web = ok(TcpListener::bind("127.0.0.1:0"));
    let addrs = (ok(fm.local_addr()), ok(web.local_addr()));
    let (cert, _) = ok(tls::self_signed(vec!["localhost".into()]));
    let c2 = c.clone();
    std::thread::spawn(move || serve(fm, c2));
    std::thread::spawn(move || http::serve(web, Arc::new(cert), c));
    addrs
}

/// The server closed the connection without sending anything.
fn refused(addr: SocketAddr) -> bool {
    let mut s = ok(TcpStream::connect(addr));
    ok(s.set_read_timeout(Some(Duration::from_secs(5))));
    let _ = s.write_all(b"GET /fmi/data/vLatest/productInfo HTTP/1.1\r\n\r\n");
    let mut b = [0u8; 16];
    // End of stream or a reset, never data.
    s.read(&mut b).map_or(true, |n| n == 0)
}

/// Status and body of one clear-HTTP request.
fn get(addr: SocketAddr, method: &str, path: &str, auth: &str) -> (u16, serde_json::Value) {
    let mut s = ok(TcpStream::connect(addr));
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    ok(s.write_all(head.as_bytes()));
    let mut r = BufReader::new(s);
    let mut line = String::new();
    ok(r.read_line(&mut line));
    let status = line
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let mut len = 0;
    loop {
        let mut h = String::new();
        ok(r.read_line(&mut h));
        if h.trim().is_empty() {
            break;
        }
        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0; len];
    ok(r.read_exact(&mut body));
    (status, ok(serde_json::from_slice(&body)))
}

#[test]
fn ip_lists_on_both_ports() {
    let h = host("sec01-ip");
    let deny = Access {
        allow: vec![],
        deny: ok(parse_list("10.0.0.0/8, 127.0.0.1")),
    };
    let (fm, web) = start(h.clone(), deny);
    assert!(refused(fm) && refused(web));

    // Only 127.0.0.5 allowed: 127.0.0.1 is refused.
    let only = Access {
        allow: ok(parse_list("127.0.0.5")),
        deny: vec![],
    };
    let (fm, web) = start(h.clone(), only);
    assert!(refused(fm) && refused(web));

    // Allowed: the HTTPS port answers, port 5003 waits for GIOP.
    let lan = Access {
        allow: ok(parse_list("127.0.0.0/8, ::1")),
        deny: ok(parse_list("127.0.0.9")),
    };
    let (fm, web) = start(h, lan);
    let (status, _) = get(web, "GET", "/fmi/data/vLatest/productInfo", "");
    assert_eq!(status, 200);
    let mut s = ok(TcpStream::connect(fm));
    ok(s.set_read_timeout(Some(Duration::from_millis(300))));
    let e = s.read(&mut [0u8; 4]).map(|_| ()).err().map(|e| e.kind());
    assert!(matches!(
        e,
        Some(std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    ));
}

#[test]
fn data_api_login_refusals() {
    let (_, web) = start(host("sec01-api"), Access::default());
    let login = |basic: &str| {
        let (status, j) = get(
            web,
            "POST",
            "/fmi/data/vLatest/databases/Test/sessions",
            &format!("Basic {basic}"),
        );
        let code = j["messages"][0]["code"].as_str().unwrap_or("?").to_string();
        (status, code)
    };
    // Admin: [Full Access] with `fmrest`.
    assert_eq!(login("QWRtaW46dGVzdDEyMw==").0, 200);
    // user: data entry, `fmapp` but no `fmrest`.
    assert_eq!(login("dXNlcjp0ZXN0MTIz"), (401, "9".into()));
    // Inactive account, password to change, guest by name: 212.
    for b in ["b2ZmOnRlc3QxMjM=", "Y2hnOnRlc3QxMjM=", "W0d1ZXN0XTo="] {
        assert_eq!(login(b), (401, "212".into()), "{b}");
    }

    // Database names: filtered by the account's privileges.
    let dbs = |addr| {
        get(
            addr,
            "GET",
            "/fmi/data/vLatest/databases",
            "Basic dXNlcjp0ZXN0MTIz",
        )
        .1
    };
    assert_eq!(dbs(web)["response"]["databases"], serde_json::json!([]));
    // Without credentials: every file, unless guest and automatic login
    // are denied.
    let anon = |addr| get(addr, "GET", "/fmi/data/vLatest/databases", "none").1;
    let test = serde_json::json!([{"name": "Test"}]);
    assert_eq!(anon(web)["response"]["databases"], test);
    let h = host("sec01-api-deny");
    h.deny_guest
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let (_, deny) = start(h, Access::default());
    assert_eq!(anon(deny)["response"]["databases"], serde_json::json!([]));
    let mut h = host("sec01-api-all");
    let Some(m) = Arc::get_mut(&mut h) else {
        panic!("shared host")
    };
    m.list_all_files = true;
    let (_, web) = start(h, Access::default());
    assert_eq!(
        dbs(web)["response"]["databases"],
        serde_json::json!([{"name": "Test"}])
    );
}

/// NET-04: the Data API shares port 5003's lock-out: five wrong
/// passwords, then even the right one gets 214.
#[test]
fn data_api_lockout() {
    let (_, web) = start(host("net04-api"), Access::default());
    let login = |basic: &str| {
        let (status, j) = get(
            web,
            "POST",
            "/fmi/data/vLatest/databases/Test/sessions",
            &format!("Basic {basic}"),
        );
        (
            status,
            j["messages"][0]["code"].as_str().unwrap_or("?").to_string(),
        )
    };
    // Admin:wrong
    for _ in 0..5 {
        assert_eq!(login("QWRtaW46d3Jvbmc="), (401, "212".into()));
    }
    assert_eq!(login("QWRtaW46dGVzdDEyMw=="), (401, "214".into()));
}

/// Listing the databases tries the credentials on every file: that locks
/// no account of the files they are not meant for, and guessing through
/// the list ends with the list's own lock.
#[test]
fn database_list_locks_no_file() {
    let (_, web) = start(host("net04-list"), Access::default());
    let call = |method: &str, path: &str, basic: &str| {
        let path = format!("/fmi/data/vLatest/databases{path}");
        get(web, method, &path, &format!("Basic {basic}")).1
    };
    // nofmapp:wrong, then its real password (test123).
    for _ in 0..6 {
        let j = call("GET", "", "bm9mbWFwcDp3cm9uZw==");
        assert_eq!(j["response"]["databases"], serde_json::json!([]));
    }
    let j = call("POST", "/Test/sessions", "bm9mbWFwcDp0ZXN0MTIz");
    assert_ne!(j["messages"][0]["code"], "214", "{j}");
    // Admin:wrong; Admin's list is then closed for a while.
    for _ in 0..5 {
        call("GET", "", "QWRtaW46d3Jvbmc=");
    }
    let j = call("GET", "", "QWRtaW46dGVzdDEyMw==");
    assert_eq!(j["response"]["databases"], serde_json::json!([]), "{j}");
}
