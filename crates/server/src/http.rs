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

use crate::containers::safe_join;
use crate::tls::Link;
use crate::{Config, dataapi};

/// Folder of uploads under the database folder, as FileMaker Server names
/// it; its URI is `MainDB/UploadTemp_FMS/<session key>/…`.
pub const UPLOAD_DIR: &str = "UploadTemp_FMS";

/// Accepts connections forever, one thread per connection; TLS when the
/// client starts with a handshake.
pub fn serve(listener: TcpListener, tls: Arc<rustls::ServerConfig>, config: Arc<Config>) {
    for sock in listener.incoming().flatten() {
        let Ok(addr) = sock.peer_addr() else { continue };
        if !config.access.admits(addr.ip()) {
            eprintln!("{addr} https refused: address not allowed");
            continue;
        }
        let (tls, config) = (tls.clone(), config.clone());
        std::thread::spawn(move || {
            let peer = addr.to_string();
            let _ = sock.set_read_timeout(Some(config.idle_timeout));
            let r = Link::accept(sock, Some(&tls)).and_then(|l| connection(&l, &config));
            if let Err(e) = r {
                eprintln!("{peer} https: {e}");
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
}

/// The request line and headers, `None` at the end of the connection.
fn read_head(r: &mut impl BufRead) -> io::Result<Option<Request>> {
    let mut lines = Vec::new();
    let mut total = 0;
    loop {
        let mut l = String::new();
        let n = r.read_line(&mut l)?;
        if n == 0 {
            return Ok(None);
        }
        total += n;
        if total > 64 << 10 {
            return Err(io::Error::other("request head too long"));
        }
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
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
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
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    w.write_all(head.as_bytes())?;
    w.write_all(&r.body)?;
    w.flush()
}

fn connection(link: &Link, config: &Arc<Config>) -> io::Result<()> {
    let mut r = BufReader::new(link);
    let mut w = link;
    while let Some(req) = read_head(&mut r)? {
        let len: u64 = req
            .header("Content-Length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let refuse = |status: u16| dataapi::Reply {
            status,
            content_type: "text/plain",
            headers: Vec::new(),
            body: status_text(status).as_bytes().to_vec(),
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
        let local = link
            .socket()
            .peer_addr()
            .is_ok_and(|a| a.ip().is_loopback());
        if req.path == crate::tunnel::PATH {
            return tunnel(link, r, &req, config);
        }
        if crate::web_console::wants(&req.path) {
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
            if req
                .header("Expect")
                .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
            {
                w.write_all(b"HTTP/1.1 100 Continue\r\n\r\n")?;
            }
            let mut body = Vec::new();
            let n = (&mut r).take(len).read_to_end(&mut body)?;
            // A body cut short is not acted on.
            if n as u64 != len {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "request body cut short",
                ));
            }
            eprintln!("https {} {}", req.method, dataapi::loggable(&req.path));
            let dreq = dataapi::Req {
                method: &req.method,
                target: &req.path,
                headers: &req.headers,
                body: &body,
                tls: link.is_tls(),
            };
            let reply = if req.path.starts_with("/fmi/odata/") {
                crate::odata::handle(config, &dreq)
            } else if req.path.starts_with("/fmi/admin/") {
                crate::admin::handle(config, &dreq, local)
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
        // header session id: only live sessions may use this port.
        let live = key.parse::<u64>().ok().is_some_and(|k| {
            config
                .live
                .lock()
                .is_ok_and(|l| l.contains_key(&((k >> 32) as u32)))
        });
        let command = req.header("X-FMS-Command").unwrap_or_default();
        eprintln!("https {} {} {command}", req.method, req.path);
        if !live {
            discard(&mut r, len)?;
            respond(&mut w, "403 Forbidden", 1, "")?;
            continue;
        }
        let rel = req.path.strip_prefix("/fmws").unwrap_or("/");
        match (req.method.as_str(), command) {
            ("GET", "getfilelist") => {
                let body = file_list(config);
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

fn discard(r: &mut impl Read, len: u64) -> io::Result<()> {
    io::copy(&mut r.take(len), &mut io::sink()).map(|_| ())
}

fn json(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

/// The database folder and each hosted file, as FileMaker Server lists them.
fn file_list(config: &Config) -> String {
    let entry = |path: &str, sub: bool| {
        format!(
            "\t\t{{\n\t\t\t\"AcceptEARPassword\" : false,\n\t\t\t\"AcceptEncrypted\" : true,\n\t\t\t\"AcceptUnencrypted\" : true,\n\t\t\t\"DenyGuestAndAutoLogin\" : false,\n\t\t\t\"RequiresDBPasswords\" : true,\n\t\t\t\"SupportSubfolder\" : {sub},\n\t\t\t\"displayPath\" : \"Databases/{p}\",\n\t\t\t\"uri\" : \"MainDB/{p}\"\n\t\t}}",
            p = json(path)
        )
    };
    let mut items = vec![entry("", true)];
    items.extend(config.host.files.iter().map(|f| entry(&f.name, false)));
    format!(
        "{{\n\t\"data\" : \n\t[\n{}\n\t],\n\t\"result\" : 0\n}}\n",
        items.join(",\n")
    )
}
