//! ADM-05: the web admin console is served on the HTTPS port, and the
//! Admin API calls its script makes work from the same origin.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;

use basecraft_server::admin::Account;
use basecraft_server::hosting::{FileState, Host};
use basecraft_server::{Config, http, tls};
use serde_json::Value as Json;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

/// Status, lower-case headers and body of one clear-HTTP request from 127.0.0.1.
fn call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    auth: &str,
    body: &str,
) -> (u16, String, Vec<u8>) {
    let mut s = ok(TcpStream::connect(addr));
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: x\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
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
    let (mut len, mut heads) = (0, String::new());
    loop {
        let mut h = String::new();
        ok(r.read_line(&mut h));
        if h.trim().is_empty() {
            break;
        }
        let h = h.to_ascii_lowercase();
        if let Some(v) = h.strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
        heads.push_str(&h);
    }
    let mut b = vec![0; len];
    ok(r.read_exact(&mut b));
    (status, heads, b)
}

fn json(b: &[u8]) -> Json {
    serde_json::from_slice(b).unwrap_or(Json::Null)
}

#[test]
fn console_page_and_one_action() {
    let (dir, _) = common::build("adm05-console");
    let host = Arc::new(ok(Host::open_dir(&dir, basecraft_server::random_u64)));
    let acct = dir.with_extension("admin.json");
    ok(Account::save(&acct, "admin", "correct horse", 1000));
    let mut c = Config::new("console-host".into(), host.clone());
    c.admin = Some(ok(Account::load(&acct)));
    let config = Arc::new(c);
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let (cert, _) = ok(tls::self_signed(vec!["localhost".into()]));
    std::thread::spawn(move || http::serve(l, Arc::new(cert), config));

    // The page, its style sheet and script, with a strict policy.
    let (st, heads, page) = call(addr, "GET", "/admin-console", "", "");
    let page = String::from_utf8_lossy(&page);
    assert_eq!(st, 200);
    assert!(heads.contains("content-type: text/html"));
    assert!(heads.contains("content-security-policy: default-src 'self'"));
    assert!(page.contains("/admin-console/console.js") && page.contains("id=\"login\""));
    let (st, heads, css) = call(addr, "GET", "/admin-console/console.css", "", "");
    assert!(st == 200 && heads.contains("text/css") && !css.is_empty());
    let (st, heads, js) = call(addr, "GET", "/admin-console/console.js", "", "");
    let js = String::from_utf8_lossy(&js);
    assert!(st == 200 && heads.contains("text/javascript"));
    for used in [
        "/fmi/admin/api/v2",
        "\"/databases/\"",
        "\"/clients/\"",
        "\"/schedules/backup\"",
        "\"/fmdapi/config\"",
        "\"/schedules/filemakerscript\"",
        "\"DELETE\", \"/databases/\"",
        "\"PATCH\", \"/schedules/\"",
    ] {
        assert!(js.contains(used), "script uses {used}");
    }
    // The script's helpers are declared once (a second `function files`
    // once hid the first).
    for f in ["files", "scope", "schedules", "fill"] {
        assert_eq!(js.matches(&format!("function {f}(")).count(), 1, "{f}");
    }
    assert_eq!(call(addr, "GET", "/admin-console/nothing", "", "").0, 404);
    assert_eq!(call(addr, "POST", "/admin-console", "", "{}").0, 404);

    // Log in as the script does, list the files, pause one, as its Pause
    // button does.
    let (st, _, b) = call(
        addr,
        "POST",
        "/fmi/admin/api/v2/user/auth",
        "Basic YWRtaW46Y29ycmVjdCBob3JzZQ==",
        "",
    );
    assert_eq!(st, 200);
    let tok = format!(
        "Bearer {}",
        json(&b)["response"]["token"].as_str().unwrap_or_default()
    );
    let (_, _, b) = call(addr, "GET", "/fmi/admin/api/v2/databases", &tok, "");
    let db = json(&b)["response"]["databases"][0].clone();
    assert_eq!(db["status"], "NORMAL");
    let id = db["id"].as_str().unwrap_or_default();
    let (st, _, b) = call(
        addr,
        "PATCH",
        &format!("/fmi/admin/api/v2/databases/{id}"),
        &tok,
        r#"{"status":"PAUSED"}"#,
    );
    assert_eq!(st, 200, "{}", json(&b));
    assert_eq!(host.files[0].state(), FileState::Paused);
    let _ = std::fs::remove_dir_all(&dir);
}
