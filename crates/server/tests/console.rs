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

/// The common file hosted with the console and an administrator
/// `admin` / `correct horse`; the address, the host, the folder.
fn start(tag: &str) -> (SocketAddr, Arc<Host>, std::path::PathBuf) {
    let (dir, _) = common::build(tag);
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
    (addr, host, dir)
}

fn login(addr: SocketAddr) -> String {
    let (st, _, b) = call(
        addr,
        "POST",
        "/fmi/admin/api/v2/user/auth",
        "Basic YWRtaW46Y29ycmVjdCBob3JzZQ==",
        "",
    );
    assert_eq!(st, 200);
    format!(
        "Bearer {}",
        json(&b)["response"]["token"].as_str().unwrap_or_default()
    )
}

/// Skips a quoted string or a parenthesised group starting at `i` of
/// `s`; the index after it.
fn skip(s: &[u8], i: usize) -> usize {
    match s[i] {
        q @ (b'"' | b'\'' | b'`') => {
            let mut j = i + 1;
            while j < s.len() && s[j] != q {
                j += if s[j] == b'\\' { 2 } else { 1 };
            }
            j + 1
        }
        b'(' => {
            let mut j = i + 1;
            while j < s.len() && s[j] != b')' {
                j = skip(s, j);
            }
            j + 1
        }
        _ => i + 1,
    }
}

/// A JavaScript path expression (`"/a/" + encodeURIComponent(x) + "?q"`)
/// as a path: its string literals, every other term as `x`. A bare name
/// is looked up as a `const` of the script.
fn path_of(js: &str, expr: &str) -> Option<String> {
    let expr = expr.trim();
    if expr.chars().all(|c| c.is_alphanumeric() || c == '_') {
        let def = js.split(&format!("const {expr} = ")).nth(1)?;
        return path_of(js, def.split(';').next()?);
    }
    let b = expr.as_bytes();
    let (mut out, mut i, mut term) = (String::new(), 0, String::new());
    let flush = |t: &mut String, out: &mut String| {
        let t2 = t.trim();
        if let Some(lit) = t2.strip_prefix('"').and_then(|x| x.strip_suffix('"')) {
            out.push_str(lit);
        } else if !t2.is_empty() {
            out.push('x');
        }
        t.clear();
    };
    while i < b.len() {
        let j = skip(b, i);
        if b[i] == b'+' {
            flush(&mut term, &mut out);
        } else {
            term.push_str(&expr[i..j]);
        }
        i = j;
    }
    flush(&mut term, &mut out);
    out.starts_with('/').then_some(out)
}

/// Every Admin API call the console's script makes, as (method, path
/// under `/fmi/admin/api/v2`): `get("…")`, `act(…, "METHOD", path, …)`,
/// `api("METHOD", path, …)` and `fetch(API + path, { method: "…" })`.
fn script_calls(js: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let b = js.as_bytes();
    // The argument starting at `i`: up to a comma or `)` at depth 0.
    let arg = |mut i: usize| {
        let start = i;
        while i < b.len() && b[i] != b',' && b[i] != b')' {
            i = skip(b, i);
        }
        &js[start..i]
    };
    for (at, _) in js.match_indices("get(\"/") {
        if let Some(p) = path_of(js, arg(at + 4)) {
            out.push(("GET".to_string(), p));
        }
    }
    for m in ["GET", "POST", "PATCH", "DELETE"] {
        for (at, _) in js.match_indices(&format!("\"{m}\", ")) {
            if let Some(p) = path_of(js, arg(at + m.len() + 4)) {
                out.push((m.to_string(), p));
            }
        }
    }
    for (at, _) in js.match_indices("fetch(API + ") {
        let rest = &js[at..];
        if rest.starts_with("fetch(API + path") {
            continue;
        }
        let p = path_of(js, arg(at + 12));
        let m = rest
            .split("method: \"")
            .nth(1)
            .and_then(|r| r.split('"').next());
        if let (Some(p), Some(m)) = (p, m) {
            out.push((m.to_string(), p));
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Every action the console's script calls exists in the Admin API
/// router: none gets the "not supported" reply (made-up ids, empty
/// bodies).
#[test]
fn console_calls_exist_in_admin_api() {
    let (addr, _, dir) = start("adm05-routes");
    let (st, _, js) = call(addr, "GET", "/admin-console/console.js", "", "");
    assert_eq!(st, 200);
    let js = String::from_utf8_lossy(&js);
    let calls = script_calls(&js);
    // The parser found the script's calls (login, logout, the dashboard's
    // eight reads, the file, client, schedule and Data API actions).
    for want in [
        ("POST", "/user/auth"),
        ("DELETE", "/user/auth/x"),
        ("GET", "/server/status"),
        ("GET", "/fmdapi/config"),
        ("PATCH", "/databases/x"),
        ("DELETE", "/clients/x?graceTime=0"),
        ("PATCH", "/schedules/x"),
        ("POST", "/schedules/backup"),
        ("POST", "/schedules/filemakerscript"),
        ("PATCH", "/server/config/general"),
        ("PATCH", "/server/config/security"),
    ] {
        assert!(
            calls.iter().any(|(m, p)| (m.as_str(), p.as_str()) == want),
            "{want:?} not found in {calls:?}"
        );
    }
    assert!(calls.len() >= 15, "{calls:?}");
    let tok = login(addr);
    let unsupported = |m: &str, p: &str| {
        let body = if m == "GET" || m == "DELETE" {
            ""
        } else {
            "{}"
        };
        let auth = if p.starts_with("/user/auth") {
            ""
        } else {
            &tok
        };
        let (st, _, b) = call(addr, m, &format!("/fmi/admin/api/v2{p}"), auth, body);
        st == 501 || String::from_utf8_lossy(&b).contains("Not supported by basecraft-server")
    };
    // A route the router lacks is told apart.
    assert!(unsupported("GET", "/no/such/route"));
    for (m, p) in &calls {
        // Logging out would end the token the other calls use.
        if p.starts_with("/user/auth/") {
            continue;
        }
        assert!(!unsupported(m, p), "{m} {p}: not in the Admin API");
    }
    assert!(!unsupported("DELETE", "/user/auth/x"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn console_page_and_one_action() {
    let (addr, host, dir) = start("adm05-console");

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
    // What the page needs for the keyboard and a screen reader, the
    // password of an encrypted file, local dates; no UTC date.
    for used in [
        "aria-label",
        "aria-current",
        "\"alert\"",
        "data-row",
        "saveKey",
        "decryptHint",
        "getDate()",
        "s.lastError",
    ] {
        assert!(js.contains(used), "script uses {used}");
    }
    assert!(!js.contains("toISOString().slice"));
    // The settings form offers each general setting except those without
    // effect (docs/admin/settings.md).
    let (_, _, b) = call(
        addr,
        "GET",
        "/fmi/admin/api/v2/server/config/general",
        &login(addr),
        "",
    );
    let offered = js
        .split_once("const SETTINGS = {")
        .and_then(|(_, t)| t.split_once("};"))
        .map_or("", |(t, _)| t);
    let general = json(&b)["response"].clone();
    assert!(general["maxFiles"].is_number(), "{general}");
    for k in general.as_object().into_iter().flatten().map(|(k, _)| k) {
        let effect = k != "cacheSize" && !k.starts_with("autostart");
        assert_eq!(offered.contains(&format!("  {k}: ")), effect, "{k}");
    }
    assert!(js.contains("filter(([k]) => SETTINGS[k])"));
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
