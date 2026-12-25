//! The host's HTTPS port. FileMaker Pro uploads container data larger
//! than about 1 MB there (docs/protocol/containers.md §6), then names the
//! uploaded file in `UPLOAD_BINARY`: the list of database folders, the
//! upload folders of a file, and the upload itself. The FileMaker Data API
//! (`/fmi/data/…`, dataapi.rs), the OData API (`/fmi/odata/…`,
//! odata.rs) and the container URLs it hands out
//! (`/Streaming_SSL/…`) are served here too, and so is the web admin
//! console (`/admin-console`, web_console.rs). Request bodies above
//! `Config::max_body` are refused with 413.

use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::containers::safe_join;
use crate::tls::Link;
use crate::{Config, dataapi};

/// Folder of uploads under the database folder, as FileMaker Server names
/// it; its URI is `MainDB/UploadTemp_FMS/<session key>/…`.
pub const UPLOAD_DIR: &str = "UploadTemp_FMS";

/// Longest request line and headers, in octets.
const MAX_HEAD: usize = 64 << 10;

/// How long a request head may take once it has begun; a body gets as
/// much, and one second more per KiB.
const HEAD_TIME: Duration = Duration::from_secs(60);

/// Largest body read for a request that is not logged in: login requests
/// are far smaller.
const UNSIGNED_BODY: u64 = 64 << 10;

/// Accepts connections forever, one thread per connection; TLS when the
/// client starts with a handshake.
pub fn serve(listener: TcpListener, tls: Arc<rustls::ServerConfig>, config: Arc<Config>) {
    for sock in listener.incoming() {
        let Ok(sock) = sock else {
            // Out of handles, say: not a busy loop.
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let Ok(addr) = sock.peer_addr() else { continue };
        if !config.access.admits(addr.ip()) {
            eprintln!("{addr} https refused: address not allowed");
            continue;
        }
        let tls = tls.clone();
        crate::on_thread(&config, sock, addr, move |sock, config| {
            let r = Link::accept(sock, Some(&tls)).and_then(|l| connection(&l, config));
            if let Err(e) = r {
                eprintln!("{addr} https: {e}");
            }
        });
    }
}

struct Request {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
}

impl Request {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// The body's length; `None` when the head can be read in two ways
    /// (RFC 9112 §5 and §6): a malformed header line, a length that is no
    /// number, two lengths, a length beside a transfer coding.
    fn body_len(&self) -> Option<u64> {
        let odd = |n: &str| n.is_empty() || n.contains(char::is_whitespace);
        if self.headers.iter().any(|(k, _)| odd(k)) {
            return None;
        }
        let mut len = None;
        for (_, v) in self
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case("Content-Length"))
        {
            // `parse` alone takes a sign.
            let digits = v.bytes().all(|b| b.is_ascii_digit());
            let n: u64 = v.parse().ok().filter(|_| digits)?;
            if len.is_some_and(|l| l != n) {
                return None;
            }
            len = Some(n);
        }
        if len.is_some() && self.header("Transfer-Encoding").is_some() {
            return None;
        }
        Some(len.unwrap_or(0))
    }
}

/// What has arrived, waiting for some if need be; an error past `end`, so
/// that a peer sending an octet at a time does not hold its connection
/// for ever.
fn arrived(r: &mut impl BufRead, end: Option<Instant>) -> io::Result<&[u8]> {
    if end.is_some_and(|e| Instant::now() > e) {
        return Err(io::Error::new(io::ErrorKind::TimedOut, "request too slow"));
    }
    r.fill_buf()
}

/// The request line and headers, `None` at the end of the connection.
/// The wait for a first octet does not count in `time`.
fn read_head(r: &mut impl BufRead, time: Duration) -> io::Result<Option<Request>> {
    let mut lines = Vec::new();
    let mut line = Vec::new();
    let mut total = 0;
    let mut end = None;
    loop {
        let b = arrived(r, end)?;
        if b.is_empty() {
            return Ok(None);
        }
        end.get_or_insert_with(|| Instant::now() + time);
        let nl = b.iter().position(|&c| c == b'\n');
        let n = nl.map_or(b.len(), |i| i + 1);
        line.extend_from_slice(&b[..n]);
        r.consume(n);
        total += n;
        if total > MAX_HEAD {
            return Err(io::Error::other("request head too long"));
        }
        if nl.is_none() {
            continue;
        }
        let l = String::from_utf8(std::mem::take(&mut line)).map_err(io::Error::other)?;
        let l = l.trim_end_matches(['\r', '\n']).to_string();
        if l.is_empty() {
            if lines.is_empty() {
                continue;
            }
            break;
        }
        lines.push(l);
    }
    // The target is all that is between the method and the version: cut at
    // a raw space, an OData `$filter` would keep other records than meant.
    let line = lines[0].as_str();
    let line = line.rsplit_once(" HTTP/").map_or(line, |(l, _)| l);
    let (method, path) = line.split_once(' ').unwrap_or((line, ""));
    let (method, path) = (method.to_string(), path.to_string());
    let headers = lines[1..]
        .iter()
        // A line without a name is refused by `body_len`.
        .map(|l| l.split_once(':').unwrap_or_default())
        .map(|(k, v)| (k.to_string(), v.trim().to_string()))
        .collect();
    Ok(Some(Request {
        method,
        path,
        headers,
    }))
}

fn respond(w: &mut impl Write, status: &str, result: i32, body: &str) -> io::Result<()> {
    let ctype = if body.is_empty() {
        ""
    } else {
        "Content-Type: application/json\r\n"
    };
    write!(
        w,
        "HTTP/1.1 {status}\r\n{ctype}Content-Length: {}\r\nConnection: keep-alive\r\nX-FMS-Result: {result}\r\n\r\n{body}",
        body.len()
    )
}

pub(crate) fn status_text(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        412 => "Precondition Failed",
        411 => "Length Required",
        413 => "Payload Too Large",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

fn send(w: &mut impl Write, r: &dataapi::Reply, close: bool) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: {}\r\n",
        r.status,
        status_text(r.status),
        r.content_type,
        r.body.len(),
        if close { "close" } else { "keep-alive" }
    );
    for (k, v) in &r.headers {
        // A value (a stored file's name, say) stays on its line.
        let v = v.replace(|c: char| c.is_control(), " ");
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    w.write_all(head.as_bytes())?;
    w.write_all(&r.body)?;
    w.flush()
}

/// The APIs carry passwords and tokens: over clear HTTP they answer this
/// machine only, as the Admin API does.
fn needs_https(path: &str, tls: bool, local: bool) -> bool {
    !tls && !local && (path.starts_with("/fmi/") || path.starts_with("/Streaming"))
}

/// Why a request under `/fmi/` or `/Streaming` may not send a large body:
/// the refusal its missing login gets. Judged on the head alone.
fn unsigned(config: &Config, req: &dataapi::Req) -> Option<dataapi::Reply> {
    if req.target.starts_with("/fmi/odata/") {
        crate::odata::refusal(config, req)
    } else if req.target.starts_with("/fmi/admin/") {
        crate::admin::session(config, req).err()
    } else {
        dataapi::session(config, req, None).err()
    }
}

fn connection(link: &Link, config: &Arc<Config>) -> io::Result<()> {
    let mut r = BufReader::new(link);
    let mut w = link;
    let from = link.socket().peer_addr()?.ip();
    // Requests refused for their session key.
    let mut unknown = 0;
    while let Some(req) = read_head(&mut r, HEAD_TIME)? {
        let refuse = |status: u16| dataapi::Reply {
            status,
            content_type: "text/plain",
            headers: Vec::new(),
            body: status_text(status).as_bytes().to_vec(),
        };
        let Some(len) = req.body_len() else {
            eprintln!("https {}: ambiguous request refused", req.method);
            return send(&mut w, &refuse(400), true);
        };
        // ponytail: chunked bodies are refused; every client seen sends a length.
        if req
            .header("Transfer-Encoding")
            .is_some_and(|v| !v.eq_ignore_ascii_case("identity"))
        {
            eprintln!(
                "https {} {}: chunked body refused",
                req.method,
                dataapi::loggable(&req.path)
            );
            return send(&mut w, &refuse(411), true);
        }
        if len > config.max_body {
            eprintln!(
                "https {} {}: body of {len} octets refused",
                req.method,
                dataapi::loggable(&req.path)
            );
            return send(&mut w, &refuse(413), true);
        }
        let local = from.is_loopback();
        if req.path == crate::tunnel::PATH {
            return tunnel(link, r, &req, config);
        }
        if needs_https(&req.path, link.is_tls(), local) {
            eprintln!(
                "https {} {}: clear HTTP refused",
                req.method,
                dataapi::loggable(&req.path)
            );
            return send(&mut w, &refuse(403), true);
        }
        if crate::web_console::wants(&req.path) {
            if len > UNSIGNED_BODY {
                return send(&mut w, &refuse(413), true);
            }
            discard(&mut r, len)?;
            eprintln!("https {} {}", req.method, dataapi::loggable(&req.path));
            let secure = link.is_tls() || local;
            send(
                &mut w,
                &crate::web_console::page(&req.method, &req.path, secure),
                false,
            )?;
            continue;
        }
        if req.path.starts_with("/fmi/") || req.path.starts_with("/Streaming") {
            let mut dreq = dataapi::Req {
                method: &req.method,
                target: &req.path,
                headers: &req.headers,
                body: &[],
                tls: link.is_tls(),
            };
            if len > UNSIGNED_BODY
                && let Some(refused) = unsigned(config, &dreq)
            {
                eprintln!(
                    "https {} {}: body of {len} octets refused, not logged in",
                    req.method,
                    dataapi::loggable(&req.path)
                );
                return send(&mut w, &refused, true);
            }
            if req
                .header("Expect")
                .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
            {
                w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
            }
            let body = read_body(&mut r, len)?;
            dreq.body = &body;
            eprintln!("https {} {}", req.method, dataapi::loggable(&req.path));
            let reply = if req.path.starts_with("/fmi/odata/") {
                crate::odata::handle(config, &dreq)
            } else if req.path.starts_with("/fmi/admin/") {
                crate::admin::handle(config, &dreq, Some(from))
            } else if req.path.starts_with("/fmi/") {
                dataapi::handle(config, &dreq)
            } else {
                dataapi::stream(config, &req.path)
            };
            send(&mut w, &reply, false)?;
            continue;
        }
        let key = req.header("X-FMS-Session-Key").unwrap_or_default();
        // The session key is the connection id (high 32 bits) and the
        // header session id: only a live session logged in to a file may
        // use this port, from the address it was opened from.
        let files: Vec<u32> = key
            .parse::<u64>()
            .ok()
            .map(|k| (k >> 32) as u32)
            .filter(|&id| config.issued_to(id, from))
            .and_then(|id| config.live.lock().ok()?.get(&id).cloned())
            .map(|s| crate::lock(&s).files())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(id, who)| who.map(|_| id))
            .collect();
        let command = req.header("X-FMS-Command").unwrap_or_default();
        eprintln!(
            "https {} {} {command}",
            req.method,
            dataapi::loggable(&req.path)
        );
        if files.is_empty() {
            unknown += 1;
            if len <= UNSIGNED_BODY {
                discard(&mut r, len)?;
            }
            if len > UNSIGNED_BODY || unknown >= crate::MAX_UNKNOWN {
                return send(&mut w, &refuse(403), true);
            }
            respond(&mut w, "403 Forbidden", 1, "")?;
            continue;
        }
        let rel = req.path.strip_prefix("/fmws").unwrap_or("/");
        match (req.method.as_str(), command) {
            ("GET", "getfilelist") => {
                let body = file_list(config, &files);
                respond(&mut w, "200 OK", 0, &body)?;
            }
            ("GET", "getdatabaseuploadinfo") => {
                let name = rel.trim_start_matches('/').trim_start_matches("MainDB/");
                let stem = name.strip_suffix(".fmp12").unwrap_or(name);
                let db = format!("MainDB/{UPLOAD_DIR}/{key}/");
                let body = format!(
                    "{{\n\t\"data\" : \n\t{{\n\t\t\"db-upload-uri\" : \"{db}\",\n\t\t\"rc-upload-uri\" : \"{db}RC_Data_FMS/{}/\"\n\t}},\n\t\"result\" : 0\n}}\n",
                    json(stem)
                );
                respond(&mut w, "200 OK", 0, &body)?;
            }
            ("PUT", "upload") => {
                if req
                    .header("Expect")
                    .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
                {
                    w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
                }
                // FileMaker Server keeps the file under the name of
                // `X-FMS-Rename` (the data stream's tag, `FILE`), which the
                // `UPLOAD_BINARY` that follows looks for (containers.md §6).
                let rename = req.header("X-FMS-Rename");
                match upload_path(config, rel, key, rename) {
                    Some(p) => {
                        save(&mut r, &p, len)?;
                        eprintln!("https upload {len} octets to {}", p.display());
                        respond(&mut w, "200 OK", 0, "")?;
                    }
                    None => {
                        discard(&mut r, len)?;
                        respond(&mut w, "403 Forbidden", 1, "")?;
                    }
                }
            }
            _ => {
                discard(&mut r, len)?;
                respond(&mut w, "404 Not Found", 1, "")?;
            }
        }
    }
    Ok(())
}

/// `GET /fms/ws` (NET-15): with the tunnel on, a WebSocket upgrade that
/// hands the connection to the GIOP session code of port 5003; with it
/// off, 502 as FileMaker Server answers (https-tunnel.md §1.4).
fn tunnel(link: &Link, r: BufReader<&Link>, req: &Request, config: &Arc<Config>) -> io::Result<()> {
    let upgrade = req
        .header("Upgrade")
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    let key = req.header("Sec-WebSocket-Key").filter(|_| upgrade);
    let Some(key) = key.filter(|_| config.https_tunnel) else {
        eprintln!("https GET {}: tunnel off or not an upgrade", req.path);
        let mut w = link;
        return respond(&mut w, "502 Bad Gateway", 1, "");
    };
    let mut w = link;
    w.write_all(crate::tunnel::switching(key).as_bytes())?;
    let peer = link.socket().peer_addr().map_err(io::Error::other)?;
    let ws = crate::tunnel::Ws::new(link.clone(), r.buffer().to_vec());
    crate::session(Link::Ws(Arc::new(ws)), peer, config.clone());
    Ok(())
}

/// Where an upload goes: `MainDB/UploadTemp_FMS/<key>/…` under the
/// database folder, only in the session's own folder.
fn upload_path(config: &Config, rel: &str, key: &str, rename: Option<&str>) -> Option<PathBuf> {
    let rest = rel
        .trim_start_matches('/')
        .strip_prefix("MainDB/")?
        .strip_prefix(UPLOAD_DIR)?
        .strip_prefix('/')?;
    let (k, _) = rest.split_once('/')?;
    if k != key {
        return None;
    }
    let mut rest = percent_decode(rest)?;
    if let Some(n) = rename.filter(|n| !n.is_empty() && !n.contains('/')) {
        let folder = rest.rfind('/').map_or(0, |i| i + 1);
        rest = format!("{}{n}", &rest[..folder]);
    }
    safe_join(&config.host.dir.join(UPLOAD_DIR), &rest)
}

/// Removes the HTTPS uploads of connection `conn` (session keys
/// `conn << 32 | n`), or the whole upload folder for `None`: FileMaker
/// Server empties it when it starts (containers.md §6).
pub fn remove_uploads(dir: &Path, conn: Option<u32>) {
    if dir.as_os_str().is_empty() {
        return;
    }
    let Some(up) = safe_join(dir, UPLOAD_DIR) else {
        return;
    };
    let Some(conn) = conn else {
        let _ = std::fs::remove_dir_all(&up);
        return;
    };
    let Ok(rd) = std::fs::read_dir(&up) else {
        return;
    };
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let mine = name.parse::<u64>().is_ok_and(|k| (k >> 32) as u32 == conn);
        if let (true, Some(p)) = (mine, safe_join(&up, &name)) {
            let _ = std::fs::remove_dir_all(p);
        }
    }
}

/// `%xx` escapes of a URI path.
fn percent_decode(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(h, 16).ok()?);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn save(r: &mut impl Read, path: &PathBuf, len: u64) -> io::Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut f = std::fs::File::create(path)?;
    let n = io::copy(&mut r.take(len), &mut f)?;
    if n != len {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "upload cut short",
        ));
    }
    Ok(())
}

/// A body of `len` octets, at 1 KiB per second or better.
fn read_body(r: &mut impl BufRead, len: u64) -> io::Result<Vec<u8>> {
    let end = Instant::now() + HEAD_TIME + Duration::from_secs(len >> 10);
    let mut body = Vec::new();
    while (body.len() as u64) < len {
        let b = arrived(r, Some(end))?;
        if b.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let left = usize::try_from(len - body.len() as u64).unwrap_or(usize::MAX);
        let n = left.min(b.len());
        body.extend_from_slice(&b[..n]);
        r.consume(n);
    }
    Ok(body)
}

fn discard(r: &mut impl Read, len: u64) -> io::Result<()> {
    io::copy(&mut r.take(len), &mut io::sink()).map(|_| ())
}

fn json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// The database folder and the hosted files, in FileMaker Server's format.
/// It lists one entry per hosted file (containers.md §6); here only the
/// session's own `files`, unless "Filter databases" is off
/// (docs/admin/security.md §2.4): this server's own choice.
fn file_list(config: &Config, files: &[u32]) -> String {
    let entry = |path: &str, sub: bool| {
        format!(
            "\t\t{{\n\t\t\t\"AcceptEARPassword\" : false,\n\t\t\t\"AcceptEncrypted\" : true,\n\t\t\t\"AcceptUnencrypted\" : true,\n\t\t\t\"DenyGuestAndAutoLogin\" : false,\n\t\t\t\"RequiresDBPasswords\" : true,\n\t\t\t\"SupportSubfolder\" : {sub},\n\t\t\t\"displayPath\" : \"Databases/{p}\",\n\t\t\t\"uri\" : \"MainDB/{p}\"\n\t\t}}",
            p = json(path)
        )
    };
    let mut items = vec![entry("", true)];
    items.extend(
        config
            .host
            .files
            .iter()
            .filter(|f| config.host.list_all_files || files.contains(&f.id))
            .map(|f| entry(&f.name, false)),
    );
    format!(
        "{{\n\t\"data\" : \n\t[\n{}\n\t],\n\t\"result\" : 0\n}}\n",
        items.join(",\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apis_need_https_from_other_machines() {
        for p in [
            "/fmi/data/v1/databases",
            "/fmi/odata/v4",
            "/Streaming_SSL/x",
        ] {
            assert!(needs_https(p, false, false), "{p}");
            assert!(!needs_https(p, true, false) && !needs_https(p, false, true));
        }
        assert!(!needs_https("/fmws", false, false));
    }

    /// An octet at a time: the head's time runs out.
    #[test]
    fn slow_head_is_cut() {
        struct Drip;
        impl Read for Drip {
            fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
                std::thread::sleep(Duration::from_millis(5));
                b[0] = b'a';
                Ok(1)
            }
        }
        let r = read_head(&mut BufReader::new(Drip), Duration::from_millis(50));
        let e = r.map(|_| ()).map_err(|e| e.kind());
        assert_eq!(e, Err(io::ErrorKind::TimedOut));
    }

    #[test]
    fn header_values_stay_on_their_line() {
        let r = dataapi::Reply {
            status: 200,
            content_type: "text/plain",
            headers: vec![("Content-Disposition", "a\r\nX-Other: b".into())],
            body: Vec::new(),
        };
        let mut out = Vec::new();
        assert!(send(&mut out, &r, false).is_ok());
        assert!(!String::from_utf8_lossy(&out).contains("\nX-Other"));
    }
}
