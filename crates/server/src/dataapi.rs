//! The FileMaker Data API (API-01, docs/protocol/data-api.md) on the HTTPS
//! port: `/fmi/data/{v1,v2,vLatest}/…`. Sessions log in with an account of
//! the hosted file whose privilege set has `fmrest`; each call runs on the
//! file's shared database as that account with BaseCraft's engine, and
//! changes are saved and announced to FileMaker Pro clients as their own
//! commits are (`scripts::transact`).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use calc::Value;
use engine::Database;
use fmp12::schema::{DataType, FieldKind};
use script::Window;
use serde_json::{Map, Value as Json, json};

use crate::hosting::FileState;
use crate::{Config, notify, scripts};

/// A token unused this long expires (public Claris documentation).
pub const IDLE: Duration = Duration::from_secs(15 * 60);

const UNSUPPORTED: u32 = 3;
const NO_PRIVILEGE: u32 = 9;
const RECORD_MISSING: u32 = 101;
const FIELD_MISSING: u32 = 102;
const SCRIPT_MISSING: u32 = 104;
const LAYOUT_MISSING: u32 = 105;
const RECORD_DENIED: u32 = 200;
const MOD_ID: u32 = 306;
const NO_MATCH: u32 = 401;
const BAD_LOGIN: u32 = 212;
const NO_FILE: u32 = 802;
const BAD_TOKEN: u32 = 952;
const BAD_PARAMETER: u32 = 960;
const BAD_VALUE: u32 = 1708;

/// FileMaker's text for an error code (the public list of error codes).
pub fn message(code: u32) -> &'static str {
    match code {
        0 => "OK",
        UNSUPPORTED => "Command is unavailable",
        NO_PRIVILEGE => "Insufficient privileges",
        RECORD_MISSING => "Record is missing",
        FIELD_MISSING => "Field is missing",
        SCRIPT_MISSING => "Script is missing",
        LAYOUT_MISSING => "Layout is missing",
        106 => "Table is missing",
        RECORD_DENIED => "Record access is denied",
        201 => "Field cannot be modified",
        BAD_LOGIN => "Invalid user account and/or password; please try again",
        214 => "Too many login attempts",
        300 => "File is locked or in use",
        301 => "Record is in use by another user",
        MOD_ID => "Record modification ID does not match",
        400 => "Find criteria are empty",
        NO_MATCH => "No records match the request",
        500 => "Date value does not meet validation entry options",
        501 => "Time value does not meet validation entry options",
        502 => "Number value does not meet validation entry options",
        503 => "Value in field is not within the range specified in validation entry options",
        504 => "Value in field is not unique, as required in validation entry options",
        505 => {
            "Value in field is not an existing value in the file, as required in validation entry options"
        }
        506 => {
            "Value in field is not listed in the value list specified in validation entry option"
        }
        507 => "Value in field failed calculation test of validation entry option",
        509 => "Field requires a valid value",
        NO_FILE => "Unable to open file",
        BAD_TOKEN => "Invalid FileMaker Data API token (*)",
        BAD_PARAMETER => "Parameter is invalid",
        BAD_VALUE => "Parameter value is invalid",
        _ => "Unknown error",
    }
}

#[derive(Clone)]
struct Session {
    /// The hosted file's name.
    file: String,
    account: String,
    password: String,
    /// Lock owner and notification sender, as a FileMaker Pro session.
    owner: u64,
    last: Instant,
    /// `PATCH /globals`: (table, value key, stored text), for this
    /// session only.
    globals: Vec<(u32, u32, String)>,
}

/// A container URL handed out in a record: the value it shows, read
/// as the session that got it.
struct Stream {
    session: String,
    table: u32,
    record: u32,
    key: u32,
    made: Instant,
}

/// Data API sessions and container URLs.
#[derive(Default)]
pub struct State {
    sessions: Mutex<HashMap<String, Session>>,
    streams: Mutex<HashMap<String, Stream>>,
}

/// What a handler gets of an HTTP request.
pub struct Req<'a> {
    pub method: &'a str,
    /// Path and query.
    pub target: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
    pub tls: bool,
}

impl Req<'_> {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub struct Reply {
    pub status: u16,
    pub content_type: &'static str,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

type R<T> = Result<T, u32>;

fn reply(status: u16, code: u32, response: Json) -> Reply {
    let body = json!({
        "response": response,
        "messages": [{"code": code.to_string(), "message": message(code)}],
    });
    Reply {
        status,
        content_type: "application/json; charset=utf-8",
        headers: Vec::new(),
        body: body.to_string().into_bytes(),
    }
}

/// The HTTP status of a FileMaker error.
fn status(code: u32) -> u16 {
    match code {
        0 => 200,
        BAD_LOGIN | BAD_TOKEN => 401,
        BAD_PARAMETER => 400,
        _ => 500,
    }
}

fn fail(code: u32) -> Reply {
    reply(status(code), code, json!({}))
}

fn not_found() -> Reply {
    reply(404, UNSUPPORTED, json!({}))
}

/// A token as the log may show it.
pub(crate) fn short(t: &str) -> String {
    format!("{}…", t.chars().take(6).collect::<String>())
}

/// A request path for the log: session tokens and container URLs cut.
pub fn loggable(target: &str) -> String {
    let path = target.split('?').next().unwrap_or_default();
    match path.rsplit_once('/') {
        Some((head, last))
            if head.ends_with("/sessions")
                || head.ends_with("/user/auth")
                || head.starts_with("/Streaming") =>
        {
            format!("{head}/{}", short(last))
        }
        _ => target.to_string(),
    }
}

/// 32 random octets in hex, from the TLS library's system generator.
pub(crate) fn random_token() -> R<String> {
    let mut b = [0u8; 32];
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(&mut b)
        .map_err(|_| UNSUPPORTED)?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

pub(crate) fn percent_decode(s: &str, plus: bool) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = std::str::from_utf8(b.get(i + 1..i + 3)?).ok()?;
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 3;
                continue;
            }
            b'+' if plus => out.push(b' '),
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

pub(crate) fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.trim().bytes().take_while(|&c| c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// `Authorization: Basic …`: account and password.
pub(crate) fn basic(req: &Req) -> Option<(String, String)> {
    let v = req.header("Authorization")?;
    let b64 = v
        .strip_prefix("Basic ")
        .or_else(|| v.strip_prefix("basic "))?;
    let text = String::from_utf8(base64_decode(b64)?).ok()?;
    let (a, p) = text.split_once(':')?;
    Some((a.to_string(), p.to_string()))
}

pub(crate) fn bearer<'a>(req: &'a Req) -> Option<&'a str> {
    let v = req.header("Authorization")?.trim();
    // The guide shows the token alone in places: both are taken.
    Some(v.strip_prefix("Bearer ").unwrap_or(v).trim())
}

/// The text of a JSON value as FileMaker takes it.
fn text(j: &Json) -> String {
    match j {
        Json::String(s) => s.clone(),
        Json::Null => String::new(),
        j => j.to_string(),
    }
}

/// A database name as the Data API gives it: the file name without
/// `.fmp12`.
fn stem(name: &str) -> &str {
    let l = name.len();
    if l > 6 && name[l - 6..].eq_ignore_ascii_case(".fmp12") {
        &name[..l - 6]
    } else {
        name
    }
}

/// The request parameters: a body's JSON object, or a query string's
/// pairs with their leading `_` dropped (`_offset` = `offset`).
pub(crate) fn query_params(query: &str) -> Json {
    let mut m = Map::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if let (Some(k), Some(v)) = (percent_decode(k, true), percent_decode(v, true)) {
            let k = k.strip_prefix('_').map_or(k.clone(), str::to_string);
            m.insert(k, Json::String(v));
        }
    }
    Json::Object(m)
}

/// A parameter that holds JSON, given as JSON or as text.
fn json_param(p: &Json, key: &str) -> R<Option<Json>> {
    match p.get(key) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(s)) if s.trim().is_empty() => Ok(None),
        Some(Json::String(s)) => serde_json::from_str(s).map(Some).map_err(|_| BAD_PARAMETER),
        Some(j) => Ok(Some(j.clone())),
    }
}

/// A count parameter: JSON number or numeric text.
fn number(p: &Json, key: &str, default: usize) -> R<usize> {
    match p.get(key) {
        None | Some(Json::Null) => Ok(default),
        Some(Json::Number(n)) => n.as_u64().map(|n| n as usize).ok_or(BAD_PARAMETER),
        Some(Json::String(s)) => s.trim().parse().map_err(|_| BAD_PARAMETER),
        _ => Err(BAD_PARAMETER),
    }
}

/// Answers a request under `/fmi/data/`.
pub fn handle(cfg: &Config, req: &Req) -> Reply {
    let (path, query) = req.target.split_once('?').unwrap_or((req.target, ""));
    let seg: Option<Vec<String>> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| percent_decode(s, false))
        .collect();
    let Some(seg) = seg else {
        return not_found();
    };
    let seg: Vec<&str> = seg.iter().map(String::as_str).collect();
    let rest = match seg.as_slice() {
        ["fmi", "data", "v1" | "v2" | "vLatest", rest @ ..] => rest,
        _ => return not_found(),
    };
    // Turned off through the Admin API (`PATCH /fmdapi/config`); the
    // status and code FileMaker Server uses here are (to verify).
    if !cfg.admin_api.data_api_enabled() {
        return reply(503, UNSUPPORTED, json!({}));
    }
    match (req.method, rest) {
        ("GET", ["productInfo"]) => reply(
            200,
            0,
            json!({"productInfo": {
                "name": "basecraft-server Data API",
                "version": env!("CARGO_PKG_VERSION"),
                "dateFormat": "MM/dd/yyyy",
                "timeFormat": "HH:mm:ss",
                "timeStampFormat": "MM/dd/yyyy HH:mm:ss",
            }}),
        ),
        ("GET", ["databases"]) => databases(cfg, req),
        ("GET", ["validateSession"]) => match session(cfg, req, None) {
            Ok(_) => reply(200, 0, json!({})),
            Err(r) => r,
        },
        ("POST", ["databases", db, "sessions"]) => login(cfg, req, db),
        ("DELETE", ["databases", db, "sessions", token]) => logout(cfg, db, token),
        (_, ["databases", db, rest @ ..]) => match session(cfg, req, Some(db)) {
            Ok((token, s)) => {
                let params = if req.method == "GET" || req.method == "DELETE" || is_multipart(req) {
                    Ok(query_params(query))
                } else if req.body.iter().all(u8::is_ascii_whitespace) {
                    Ok(json!({}))
                } else {
                    serde_json::from_slice::<Json>(req.body)
                        .ok()
                        .filter(Json::is_object)
                        .ok_or(BAD_PARAMETER)
                };
                match params {
                    Ok(p) => call(cfg, req, &token, &s, rest, &p),
                    Err(c) => fail(c),
                }
            }
            Err(r) => r,
        },
        _ => not_found(),
    }
}

fn is_multipart(req: &Req) -> bool {
    req.header("Content-Type")
        .is_some_and(|c| c.to_ascii_lowercase().starts_with("multipart/form-data"))
}

/// The privilege set of `sess` has extended privilege `kw`.
fn has_extended(st: &crate::store::Store, sess: &fmp12::security::Session, kw: &str) -> bool {
    sess.extended().iter().any(|k| k.eq_ignore_ascii_case(kw))
        || st
            .security
            .extended
            .iter()
            .filter(|e| e.keyword.eq_ignore_ascii_case(kw))
            .any(|e| {
                let at = [vec![23], vec![3], vec![5], fmp12::save::path_elem(e.id)];
                st.value(&at, 2).as_deref() == Some(&[1, 0][..])
            })
}

/// Logs `account` in to the hosted file `db` with `fmrest`; the file's
/// name or the error.
fn check_login(cfg: &Config, db: &str, account: &str, password: &str) -> R<String> {
    let f = cfg.host.by_name(db).ok_or(NO_FILE)?;
    if f.state() != FileState::Open {
        return Err(NO_FILE);
    }
    let st = f.store.lock().map_err(|_| UNSUPPORTED)?;
    // The lock-out of port 5003 (NET-04), shared: same file, same account.
    let lk = crate::lockout::Lockout::key(&f.name, account);
    if cfg.host.lockout.locked(&lk) {
        return Err(crate::lockout::LOCKED.into());
    }
    let sess = match st.security.login(account, password) {
        Ok(s) => {
            cfg.host.lockout.succeeded(&lk);
            s
        }
        Err(e) => {
            if e == fmp12::security::LoginError::Invalid {
                cfg.host.lockout.failed(&lk);
            }
            return Err(BAD_LOGIN);
        }
    };
    if has_extended(&st, &sess, "fmrest") {
        return Ok(f.name.clone());
    }
    let any = st
        .security
        .extended
        .iter()
        .any(|e| e.keyword.eq_ignore_ascii_case("fmrest") && !e.sets.is_empty());
    Err(if any { NO_PRIVILEGE } else { NO_FILE })
}

fn databases(cfg: &Config, req: &Req) -> Reply {
    let creds = basic(req);
    let names: Vec<Json> = cfg
        .host
        .files
        .iter()
        .filter(|f| f.state() == FileState::Open)
        .filter(|f| {
            // "Filter databases" off (SEC-01): every file.
            cfg.host.list_all_files
                || creds
                    .as_ref()
                    .is_none_or(|(a, p)| check_login(cfg, &f.name, a, p).is_ok())
        })
        .map(|f| json!({"name": stem(&f.name)}))
        .collect();
    reply(200, 0, json!({ "databases": names }))
}

fn login(cfg: &Config, req: &Req, db: &str) -> Reply {
    let Some((account, password)) = basic(req) else {
        return reply(401, BAD_LOGIN, json!({}));
    };
    let file = match check_login(cfg, db, &account, &password) {
        Ok(f) => f,
        Err(c) => {
            eprintln!("data api: login of {account:?} to {db:?} refused ({c})");
            return reply(401, c, json!({}));
        }
    };
    let token = match random_token() {
        Ok(t) => t,
        Err(c) => return fail(c),
    };
    let Ok(mut sessions) = cfg.data_api.sessions.lock() else {
        return fail(UNSUPPORTED);
    };
    sessions.retain(|_, s| s.last.elapsed() < IDLE);
    sessions.insert(
        token.clone(),
        Session {
            file,
            account: account.clone(),
            password,
            owner: crate::perform::new_owner(),
            last: Instant::now(),
            globals: Vec::new(),
        },
    );
    eprintln!(
        "data api: {account:?} logged in to {db:?}, token {}",
        short(&token)
    );
    let mut r = reply(200, 0, json!({ "token": token }));
    r.headers.push(("X-FM-Data-Access-Token", token));
    r
}

fn same_file(cfg: &Config, a: &str, b: &str) -> bool {
    cfg.host.by_name(a).map(|f| &f.name) == cfg.host.by_name(b).map(|f| &f.name)
        && cfg.host.by_name(a).is_some()
}

fn logout(cfg: &Config, db: &str, token: &str) -> Reply {
    let Ok(mut sessions) = cfg.data_api.sessions.lock() else {
        return fail(UNSUPPORTED);
    };
    match sessions.get(token) {
        Some(s) if same_file(cfg, &s.file, db) => {
            sessions.remove(token);
            eprintln!("data api: token {} logged out", short(token));
            reply(200, 0, json!({}))
        }
        _ => fail(BAD_TOKEN),
    }
}

/// The session of the request's token, its idle time reset. With `db`,
/// the token must be for that file.
fn session(cfg: &Config, req: &Req, db: Option<&str>) -> Result<(String, Session), Reply> {
    let token = bearer(req).unwrap_or_default();
    let mut sessions = cfg
        .data_api
        .sessions
        .lock()
        .map_err(|_| fail(UNSUPPORTED))?;
    let live = match sessions.get_mut(token) {
        Some(s) if s.last.elapsed() >= IDLE => None,
        Some(s) if db.is_none_or(|d| same_file(cfg, &s.file, d)) => {
            s.last = Instant::now();
            Some(s.clone())
        }
        _ => return Err(fail(BAD_TOKEN)),
    };
    match live {
        Some(s) => Ok((token.to_string(), s)),
        None => {
            sessions.remove(token);
            Err(fail(BAD_TOKEN))
        }
    }
}

/// Runs `f` on the session's file as its account, with the
/// session's global values; saves and announces the records it changed.
fn run<T>(cfg: &Config, s: &Session, f: impl FnOnce(&mut Database, &fmp12::File) -> R<T>) -> R<T> {
    let hosted = cfg.host.by_name(&s.file).ok_or(NO_FILE)?;
    if hosted.state() != FileState::Open {
        return Err(NO_FILE);
    }
    let globals = &s.globals;
    // Globals set by the session or its scripts are not saved (transact).
    let (out, saved) = scripts::transact(hosted, s.owner, &s.account, &s.password, |db, file| {
        for (t, k, v) in globals {
            if let Some(t) = db.tables.iter_mut().find(|x| x.id == *t) {
                t.globals.insert(*k, v.clone());
            }
        }
        f(db, file)
    })?;
    for (c, k) in &saved.changes {
        cfg.host.notify(hosted.id, s.owner, |sub| {
            notify::message(*c, sub.session, sub.id, k)
        });
    }
    match saved.error {
        0 => Ok(out),
        e => Err(e),
    }
}

/// A field as a layout shows it to the Data API.
#[derive(Clone)]
struct Named {
    name: String,
    to: u32,
    field: u32,
    display: u64,
    value_list: Option<u32>,
}

struct Portal {
    name: String,
    /// The portal's object name, empty if none.
    object: String,
    to: u32,
    fields: Vec<Named>,
}

/// A layout: its table occurrence, table, fields and portals.
struct Shape {
    id: u32,
    name: String,
    home: u32,
    table: u32,
    fields: Vec<Named>,
    portals: Vec<Portal>,
}

fn to_name(db: &Database, to: u32) -> String {
    db.occurrences
        .iter()
        .find(|o| o.id == to)
        .map(|o| o.name.clone())
        .unwrap_or_default()
}

fn shape(db: &Database, name: &str) -> R<Shape> {
    let usable = |l: &&fmp12::layouts::Layout| l.table_occurrence != 0;
    let l = db
        .layouts
        .iter()
        .filter(usable)
        .find(|l| l.name == name)
        .or_else(|| {
            db.layouts
                .iter()
                .filter(usable)
                .find(|l| l.name.eq_ignore_ascii_case(name))
        })
        .ok_or(LAYOUT_MISSING)?;
    let home = (l.table_occurrence & 0xFFF) as u32;
    let table = db.table_of(home).ok_or(LAYOUT_MISSING)?.id;
    // ponytail: repetitions past the first and merge fields are not shown.
    let named = |o: &fmp12::layouts::LayoutObject, qualify: bool| {
        let (to, f, rep) = o.field?;
        let to = (to & 0xFFF) as u32;
        if rep > 1 {
            return None;
        }
        let fname = db.table_of(to)?.field(f as u32)?.name.clone();
        let name = if qualify || to != home {
            format!("{}::{fname}", to_name(db, to))
        } else {
            fname
        };
        Some(Named {
            name,
            to,
            field: f as u32,
            display: o.display,
            value_list: o.value_list,
        })
    };
    let portal_ids: Vec<u64> = l
        .objects
        .iter()
        .filter(|o| o.portal.is_some())
        .map(|o| o.id)
        .collect();
    let mut fields: Vec<Named> = Vec::new();
    for o in &l.objects {
        if o.parent.is_some_and(|p| portal_ids.contains(&p)) {
            continue;
        }
        if let Some(n) = named(o, false)
            && !fields.iter().any(|x| x.name == n.name)
        {
            fields.push(n);
        }
    }
    let mut portals = Vec::new();
    for p in l.objects.iter().filter(|o| o.portal.is_some()) {
        let Some((to, ..)) = p.portal else { continue };
        let to = (to & 0xFFF) as u32;
        let mut pf: Vec<Named> = Vec::new();
        for o in l.objects.iter().filter(|o| o.parent == Some(p.id)) {
            if let Some(n) = named(o, true)
                && !pf.iter().any(|x| x.name == n.name)
            {
                pf.push(n);
            }
        }
        portals.push(Portal {
            name: if p.name.is_empty() {
                to_name(db, to)
            } else {
                p.name.clone()
            },
            object: p.name.clone(),
            to,
            fields: pf,
        });
    }
    Ok(Shape {
        id: l.id,
        name: l.name.clone(),
        home,
        table,
        fields,
        portals,
    })
}

/// `Field` or `Field(n)`: the name and repetition.
fn split_rep(name: &str) -> (&str, u32) {
    if let Some(open) = name.strip_suffix(')').and_then(|n| n.rfind('('))
        && let Ok(r) = name[open + 1..name.len() - 1].parse::<u32>()
    {
        return (&name[..open], r.max(1));
    }
    (name, 1)
}

/// A request's field name: (occurrence, field id, repetition), from the
/// layout's table occurrence.
fn field_ref(db: &Database, home: u32, name: &str) -> R<(u32, u32, u32)> {
    let (name, rep) = split_rep(name);
    let (to, fname) = match name.split_once("::") {
        Some((t, f)) => (
            db.occurrences
                .iter()
                .find(|o| o.name.eq_ignore_ascii_case(t))
                .map(|o| o.id)
                .ok_or(FIELD_MISSING)?,
            f,
        ),
        None => (home, name),
    };
    let f = db
        .table_of(to)
        .and_then(|t| t.field_by_name(fname))
        .ok_or(FIELD_MISSING)?;
    Ok((to, f.id, rep))
}

/// Container URLs of one reply.
struct Cx<'a> {
    state: &'a State,
    token: &'a str,
    file: &'a str,
    /// `https://host`
    base: String,
}

impl Cx<'_> {
    fn stream_url(&self, table: u32, record: u32, key: u32, name: &str) -> Json {
        let Ok(token) = random_token() else {
            return Json::String(String::new());
        };
        let ext: String = name
            .rsplit_once('.')
            .map(|(_, e)| e)
            .filter(|e| e.len() <= 8 && e.chars().all(|c| c.is_ascii_alphanumeric()))
            .unwrap_or("bin")
            .to_ascii_lowercase();
        if let Ok(mut s) = self.state.streams.lock() {
            s.retain(|_, x| x.made.elapsed() < IDLE);
            s.insert(
                token.clone(),
                Stream {
                    session: self.token.to_string(),
                    table,
                    record,
                    key,
                    made: Instant::now(),
                },
            );
        }
        Json::String(format!(
            "{}/Streaming_SSL/MainDB/{token}.{ext}?RCType=EmbeddedRCFileProcessor",
            self.base
        ))
    }
}

fn two(n: i64) -> String {
    format!("{n:02}")
}

fn us_date(day: i64) -> String {
    let (y, m, d) = calc::value::civil(day);
    format!("{}/{}/{y:04}", two(m), two(d))
}

fn us_time(secs: i64) -> String {
    let s = secs.max(0);
    format!("{}:{}:{}", two(s / 3600), two(s / 60 % 60), two(s % 60))
}

/// A value as the Data API writes it: numbers as JSON numbers, dates and
/// times in US formats, containers as URLs, the rest as text.
fn value_json(cx: &Cx, db: &Database, table: u32, r: usize, field: u32, rep: u32) -> Json {
    let dt = db
        .table(table)
        .and_then(|t| t.field(field))
        .map(|f| f.data_type);
    let v = db.value_rep(table, r, field, rep);
    match &v {
        Value::Container(c) if c.name.is_empty() && c.path.is_empty() && c.data.is_empty() => {
            Json::String(String::new())
        }
        Value::Container(c) => {
            let rec = db
                .table(table)
                .and_then(|t| t.records.get(r))
                .map_or(0, |x| x.id);
            cx.stream_url(table, rec, engine::rep_key(field, rep), &c.name)
        }
        Value::Date(d) => Json::String(us_date(*d)),
        Value::Time(t) => Json::String(us_time(calc::num::floor_stored(t).unwrap_or(0))),
        Value::Timestamp(t) => {
            let secs = calc::num::floor_stored(t).unwrap_or(0).rem_euclid(86_400);
            Json::String(format!(
                "{} {}",
                us_date(calc::value::ts_date(t)),
                us_time(secs)
            ))
        }
        _ if dt == Some(DataType::Number) => {
            let t = v.to_text();
            match serde_json::from_str::<Json>(&t) {
                Ok(n @ Json::Number(_)) => n,
                _ => Json::String(t),
            }
        }
        _ => Json::String(v.to_text()),
    }
}

fn record_id(db: &Database, table: u32, r: usize) -> (u32, u32) {
    db.table(table)
        .and_then(|t| t.records.get(r))
        .map_or((0, 0), |x| (x.id, x.modifications))
}

/// One record as `data` lists it, with the portals `p` asks for.
fn record_json(cx: &Cx, db: &Database, sh: &Shape, r: usize, p: &Json) -> R<Json> {
    let mut fd = Map::new();
    for n in &sh.fields {
        let v = if n.to == sh.home {
            value_json(cx, db, sh.table, r, n.field, 1)
        } else {
            match (db.table_of(n.to), db.related(sh.home, r, n.to).first()) {
                (Some(t), Some(&x)) => value_json(cx, db, t.id, x, n.field, 1),
                _ => Json::String(String::new()),
            }
        };
        fd.insert(n.name.clone(), v);
    }
    let wanted: Option<Vec<String>> = match json_param(p, "portal")? {
        Some(Json::Array(a)) => Some(a.iter().map(text).collect()),
        Some(_) => return Err(BAD_PARAMETER),
        None => None,
    };
    let mut pd = Map::new();
    let mut info = Vec::new();
    for portal in &sh.portals {
        if wanted.as_ref().is_some_and(|w| !w.contains(&portal.name)) {
            continue;
        }
        let Some(pt) = db.table_of(portal.to).map(|t| t.id) else {
            continue;
        };
        let offset = number(p, &format!("offset.{}", portal.name), 1)?.max(1);
        let limit = number(p, &format!("limit.{}", portal.name), 50)?;
        let related = db.related(sh.home, r, portal.to);
        let rows: Vec<Json> = related
            .iter()
            .skip(offset - 1)
            .take(limit)
            .map(|&x| {
                let mut row = Map::new();
                for n in &portal.fields {
                    row.insert(n.name.clone(), value_json(cx, db, pt, x, n.field, 1));
                }
                let (id, m) = record_id(db, pt, x);
                row.insert("recordId".into(), json!(id.to_string()));
                row.insert("modId".into(), json!(m.to_string()));
                Json::Object(row)
            })
            .collect();
        let mut i = json!({
            "database": stem(cx.file),
            "table": to_name(db, portal.to),
            "foundCount": related.len(),
            "returnedCount": rows.len(),
        });
        if !portal.object.is_empty() {
            i["portalObjectName"] = json!(portal.object);
        }
        info.push(i);
        pd.insert(portal.name.clone(), Json::Array(rows));
    }
    let (id, m) = record_id(db, sh.table, r);
    let mut out = json!({
        "fieldData": fd,
        "portalData": pd,
        "recordId": id.to_string(),
        "modId": m.to_string(),
    });
    if !info.is_empty() {
        out["portalDataInfo"] = Json::Array(info);
    }
    Ok(out)
}

/// The script slots of a request (`script`, `script.prerequest`,
/// `script.presort`, each with `.param`) and what they returned.
struct Scripts<'p> {
    p: &'p Json,
    eng: Option<script::Engine>,
    out: Map<String, Json>,
}

impl<'p> Scripts<'p> {
    fn new(p: &'p Json) -> Self {
        Scripts {
            p,
            eng: None,
            out: Map::new(),
        }
    }

    /// Runs the slot's script, if the request names one, in a window on
    /// the layout showing `found`; the window at its end.
    fn run(
        &mut self,
        db: &mut Database,
        file: &fmp12::File,
        slot: &str,
        sh: &Shape,
        found: &[usize],
    ) -> R<Option<Window>> {
        let key = if slot.is_empty() {
            "script".to_string()
        } else {
            format!("script.{slot}")
        };
        let Some(name) = self.p.get(key.as_str()).map(text).filter(|n| !n.is_empty()) else {
            return Ok(None);
        };
        let param = self
            .p
            .get(format!("{key}.param"))
            .map(text)
            .unwrap_or_default();
        let suffix = if slot.is_empty() {
            String::new()
        } else {
            format!(".{slot}")
        };
        if self.eng.is_none() {
            self.eng = Some(scripts::engine(file)?);
        }
        let Some(eng) = self.eng.as_mut() else {
            return Err(UNSUPPORTED);
        };
        let Some(id) = eng.script_named(&name) else {
            self.out.insert(
                format!("scriptError{suffix}"),
                json!(SCRIPT_MISSING.to_string()),
            );
            return Ok(None);
        };
        let mut w = Window::new(db, sh.id);
        w.found = found.to_vec();
        w.current = 0;
        let (o, w) = scripts::perform(db, eng, w, id, &param);
        let result = o.result.to_text();
        if !result.is_empty() {
            self.out
                .insert(format!("scriptResult{suffix}"), Json::String(result));
        }
        self.out.insert(
            format!("scriptError{suffix}"),
            json!(o.last_error.to_string()),
        );
        Ok(Some(w))
    }

    fn into(self, mut response: Json) -> Json {
        if let Json::Object(m) = &mut response {
            m.extend(self.out);
        }
        response
    }
}

fn record_index(db: &Database, table: u32, id: &str) -> R<usize> {
    let id: u32 = id.trim().parse().map_err(|_| RECORD_MISSING)?;
    db.table(table)
        .and_then(|t| t.records.iter().position(|r| r.id == id))
        .ok_or(RECORD_MISSING)
}

/// The engine's refusal of the last change, if any.
fn denied(db: &mut Database) -> R<()> {
    match db.last_denied() {
        Some(c) => Err(c),
        None => Ok(()),
    }
}

/// Sort keys of a `sort` parameter.
fn sort_keys(db: &Database, sh: &Shape, p: &Json) -> R<Vec<(u32, engine::fmfind::sort::Order)>> {
    use engine::fmfind::sort::Order;
    let Some(sort) = json_param(p, "sort")? else {
        return Ok(Vec::new());
    };
    let Json::Array(sort) = sort else {
        return Err(BAD_PARAMETER);
    };
    let mut keys = Vec::new();
    for k in &sort {
        let name = k.get("fieldName").map(text).ok_or(BAD_PARAMETER)?;
        let (to, f, _) = field_ref(db, sh.home, &name)?;
        let key = if to == sh.home {
            f
        } else {
            engine::related_key(to, f)
        };
        let order = match k.get("sortOrder").map(text).as_deref() {
            Some("descend" | "descending") => Order::Descending,
            // A value list name sorts by it in FileMaker; ascending here.
            _ => Order::Ascending,
        };
        keys.push((key, order));
    }
    Ok(keys)
}

/// The `data` and `dataInfo` of a found set, after the sort and the
/// scripts; `code` 401 when the find matched nothing.
#[allow(clippy::too_many_arguments)]
fn page(
    cx: &Cx,
    db: &mut Database,
    file: &fmp12::File,
    sh: &Shape,
    found: R<Vec<usize>>,
    p: &Json,
    scripts: &mut Scripts,
) -> R<(u32, Json)> {
    let (code, mut found) = match found {
        Ok(f) => (0, f),
        Err(NO_MATCH) => (NO_MATCH, Vec::new()),
        Err(c) => return Err(c),
    };
    if let Some(w) = scripts.run(db, file, "presort", sh, &found)?
        && w.layout == sh.id
    {
        found = w.found;
    }
    let keys = sort_keys(db, sh, p)?;
    if !keys.is_empty() {
        engine::sort_from(db, sh.home, &mut found, &keys);
    }
    if let Some(w) = scripts.run(db, file, "", sh, &found)?
        && w.layout == sh.id
    {
        found = w.found;
    }
    let offset = number(p, "offset", 1)?.max(1);
    let limit = number(p, "limit", 100)?;
    let out_shape = match p.get("layout.response").map(text) {
        Some(n) if !n.is_empty() => shape(db, &n)?,
        _ => shape(db, &sh.name)?,
    };
    let data: Vec<Json> = found
        .iter()
        .skip(offset - 1)
        .take(limit)
        .map(|&r| record_json(cx, db, &out_shape, r, p))
        .collect::<R<_>>()?;
    let total = db.table(sh.table).map_or(0, |t| t.records.len());
    Ok((
        code,
        json!({
            "dataInfo": {
                "database": stem(cx.file),
                "layout": sh.name,
                "table": to_name(db, sh.home),
                "totalRecordCount": total,
                "foundCount": found.len(),
                "returnedCount": data.len(),
            },
            "data": data,
        }),
    ))
}

/// Find requests of a `query` parameter.
fn requests(db: &Database, sh: &Shape, p: &Json) -> R<Vec<engine::Request>> {
    let Some(Json::Array(q)) = json_param(p, "query")? else {
        return Err(BAD_PARAMETER);
    };
    let mut out = Vec::new();
    for item in &q {
        let Json::Object(m) = item else {
            return Err(BAD_PARAMETER);
        };
        let mut r = engine::Request::default();
        for (k, v) in m {
            if k.eq_ignore_ascii_case("omit") {
                r.omit = text(v).eq_ignore_ascii_case("true");
                continue;
            }
            let (to, f, _) = field_ref(db, sh.home, k)?;
            let key = if to == sh.home {
                f
            } else {
                engine::related_key(to, f)
            };
            r.criteria.push((key, text(v)));
        }
        out.push(r);
    }
    Ok(out)
}

/// A request value as the field stores it: dates and times in US
/// formats, numbers as typed.
fn stored(db: &mut Database, table: u32, field: u32, v: &Json) -> String {
    let t = text(v);
    let dt = db
        .table(table)
        .and_then(|x| x.field(field))
        .map_or(DataType::Text, |f| f.data_type);
    match dt {
        DataType::Text | DataType::Container | DataType::Unknown(_) => t,
        dt => {
            let typed = engine::typed(&t, dt);
            db.store_value(table, field, &typed)
        }
    }
}

/// Writes `fieldData` into record `r`; validation unless
/// `options.entrymode` is `script`.
fn write_fields(db: &mut Database, sh: &Shape, r: usize, p: &Json) -> R<()> {
    let fields = match p.get("fieldData") {
        Some(Json::Object(m)) => m.clone(),
        None => Map::new(),
        Some(_) => return Err(BAD_PARAMETER),
    };
    let mut values = Vec::new();
    for (k, v) in &fields {
        let (to, f, rep) = field_ref(db, sh.home, k)?;
        // ponytail: related fields are written through portalData in
        // FileMaker Server; neither is written here.
        if to != sh.home {
            return Err(FIELD_MISSING);
        }
        let s = stored(db, sh.table, f, v);
        values.push((engine::rep_key(f, rep), s));
    }
    db.set_values(sh.table, r, &values);
    denied(db)?;
    let script_mode = p
        .pointer("/options/entrymode")
        .map(text)
        .is_some_and(|m| m.eq_ignore_ascii_case("script"));
    if !script_mode && let Some(bad) = db.validate(sh.table, r).first() {
        return Err(bad.rule.code());
    }
    Ok(())
}

fn layouts_list(db: &Database) -> Json {
    // ponytail: folders are flattened; FileMaker Server nests them.
    let l: Vec<Json> = db
        .layouts
        .iter()
        .filter(|l| l.table_occurrence != 0)
        .map(|l| json!({"name": l.name, "table": to_name(db, (l.table_occurrence & 0xFFF) as u32)}))
        .collect();
    json!({ "layouts": l })
}

fn scripts_list(file: &fmp12::File) -> R<Json> {
    let list = fmp12::scripts::scripts(file).map_err(|_| UNSUPPORTED)?;
    let s: Vec<Json> = list
        .iter()
        .filter(|s| !s.is_folder() && !s.is_separator() && !s.name.is_empty())
        .map(|s| json!({"name": s.name, "isFolder": false}))
        .collect();
    Ok(json!({ "scripts": s }))
}

fn field_meta(db: &Database, n: &Named) -> Json {
    let Some(f) = db.table_of(n.to).and_then(|t| t.field(n.field)) else {
        return json!({"name": n.name});
    };
    let kind = match f.kind {
        FieldKind::Calculated => "calculation",
        FieldKind::Summary => "summary",
        _ => "normal",
    };
    let result = match f.data_type {
        DataType::Number => "number",
        DataType::Date => "date",
        DataType::Time => "time",
        DataType::Timestamp => "timestamp",
        DataType::Container => "container",
        _ => "text",
    };
    let display = match n.display {
        1 => "popupList",
        2 => "popupMenu",
        3 => "checkBox",
        4 => "radioButtons",
        _ => "editText",
    };
    let d = &f.def;
    let v = d.validation();
    let auto = d.auto_serial()
        || d.auto_stamp().is_some()
        || d.auto_constant()
        || d.auto_calculation()
        || d.auto_lookup()
        || d.auto_last_visited();
    let mut m = json!({
        "name": n.name,
        "type": kind,
        "displayType": display,
        "result": result,
        "global": d.global(),
        "autoEnter": auto,
        "fourDigitYear": v.strict_four_digit_year,
        "maxRepeat": d.max_repetitions(),
        "maxCharacters": if v.max_size { d.max_size().unwrap_or(0) } else { 0 },
        "notEmpty": v.not_empty,
        "numeric": v.strict_numeric,
        "timeOfDay": v.strict_time,
        "repetitionStart": 1,
        "repetitionEnd": 1,
    });
    if let Some(vl) = n
        .value_list
        .and_then(|id| db.value_lists.iter().find(|x| x.id == id))
    {
        m["valueList"] = json!(vl.name);
    }
    m
}

fn metadata(db: &Database, sh: &Shape) -> Json {
    let fields: Vec<Json> = sh.fields.iter().map(|n| field_meta(db, n)).collect();
    let portals: Map<String, Json> = sh
        .portals
        .iter()
        .map(|p| {
            let f = p.fields.iter().map(|n| field_meta(db, n)).collect();
            (p.name.clone(), Json::Array(f))
        })
        .collect();
    let mut ids: Vec<u32> = Vec::new();
    for n in sh
        .fields
        .iter()
        .chain(sh.portals.iter().flat_map(|p| &p.fields))
    {
        if let Some(id) = n.value_list
            && !ids.contains(&id)
        {
            ids.push(id);
        }
    }
    let lists: Vec<Json> = ids
        .iter()
        .filter_map(|id| db.value_lists.iter().find(|x| x.id == *id))
        .map(|vl| {
            let kind = match vl.source {
                fmp12::valuelists::Source::Custom(_) => "customList",
                _ => "byField",
            };
            // ponytail: display values of two-field lists not given.
            let values: Vec<Json> = db
                .value_list_values(vl.id)
                .into_iter()
                .map(|v| json!({"value": v, "displayValue": v}))
                .collect();
            json!({"name": vl.name, "type": kind, "values": values})
        })
        .collect();
    let mut out = json!({"fieldMetaData": fields, "portalMetaData": portals});
    if !lists.is_empty() {
        out["valueLists"] = Json::Array(lists);
    }
    out
}

/// The upload part of a multipart body: its file name and content.
fn upload_part<'b>(content_type: &str, body: &'b [u8]) -> Option<(String, &'b [u8])> {
    let boundary = content_type
        .split(';')
        .find_map(|p| p.trim().strip_prefix("boundary="))?
        .trim_matches('"');
    let delim = format!("--{boundary}").into_bytes();
    let find = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).position(|w| w == needle);
    let mut rest = body;
    while let Some(at) = find(rest, &delim) {
        rest = &rest[at + delim.len()..];
        let part = rest.strip_prefix(b"\r\n")?;
        let end = find(part, &delim).unwrap_or(part.len());
        let part = &part[..end];
        let head_end = find(part, b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&part[..head_end]);
        let data = &part[head_end + 4..];
        let data = data.strip_suffix(b"\r\n").unwrap_or(data);
        let disposition = head
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("content-disposition"))?;
        let attr = |n: &str| {
            disposition.split(';').find_map(|p| {
                let (k, v) = p.trim().split_once('=')?;
                (k.eq_ignore_ascii_case(n)).then(|| v.trim_matches('"').to_string())
            })
        };
        if attr("name").as_deref() == Some("upload") {
            return Some((attr("filename").unwrap_or_default(), data));
        }
    }
    None
}

/// A client's file name as a container keeps it: no folders, nothing
/// that could leave the external storage folder.
fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let clean: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .collect();
    let clean = clean.trim().trim_start_matches('.');
    if clean.is_empty() {
        "upload".into()
    } else {
        clean.to_string()
    }
}

fn base_url(req: &Req) -> String {
    let host = req
        .header("Host")
        .filter(|h| {
            !h.is_empty()
                && h.chars()
                    .all(|c| c.is_ascii_alphanumeric() || ".-:[]".contains(c))
        })
        .unwrap_or("localhost");
    format!("{}://{host}", if req.tls { "https" } else { "http" })
}

/// The calls of a logged-in session under `/databases/{db}/`.
fn call(cfg: &Config, req: &Req, token: &str, s: &Session, rest: &[&str], p: &Json) -> Reply {
    let cx = Cx {
        state: &cfg.data_api,
        token,
        file: &s.file,
        base: base_url(req),
    };
    let done = |r: R<(u32, Json)>| match r {
        Ok((code, response)) => reply(status(code), code, response),
        Err(c) => fail(c),
    };
    let ok = |r: R<Json>| done(r.map(|j| (0, j)));
    match (req.method, rest) {
        ("GET", ["layouts"]) => ok(run(cfg, s, |db, _| Ok(layouts_list(db)))),
        ("GET", ["scripts"]) => ok(run(cfg, s, |_, file| scripts_list(file))),
        ("GET", ["layouts", l] | ["layouts", l, "metadata"]) => {
            ok(run(cfg, s, |db, _| Ok(metadata(db, &shape(db, l)?))))
        }
        ("GET", ["layouts", l, "records"]) => done(run(cfg, s, |db, file| {
            let sh = shape(db, l)?;
            let mut sc = Scripts::new(p);
            let all = |db: &Database| -> Vec<usize> {
                (0..db.table(sh.table).map_or(0, |t| t.records.len())).collect()
            };
            sc.run(db, file, "prerequest", &sh, &all(db))?;
            let found = all(db);
            let (code, j) = page(&cx, db, file, &sh, Ok(found), p, &mut sc)?;
            Ok((code, sc.into(j)))
        })),
        ("GET", ["layouts", l, "records", id]) => done(run(cfg, s, |db, file| {
            let sh = shape(db, l)?;
            let mut sc = Scripts::new(p);
            let r = record_index(db, sh.table, id)?;
            sc.run(db, file, "prerequest", &sh, &[r])?;
            let r = record_index(db, sh.table, id)?;
            let (code, j) = page(&cx, db, file, &sh, Ok(vec![r]), p, &mut sc)?;
            Ok((code, sc.into(j)))
        })),
        ("POST", ["layouts", l, "_find"]) => done(run(cfg, s, |db, file| {
            let sh = shape(db, l)?;
            let mut sc = Scripts::new(p);
            sc.run(db, file, "prerequest", &sh, &[])?;
            let reqs = requests(db, &sh, p)?;
            let found = engine::find_from(db, sh.home, &reqs).map_err(|e| u32::from(e.code()));
            let (code, j) = page(&cx, db, file, &sh, found, p, &mut sc)?;
            Ok((code, sc.into(j)))
        })),
        ("POST", ["layouts", l, "records"]) => ok(run(cfg, s, |db, file| {
            let sh = shape(db, l)?;
            let mut sc = Scripts::new(p);
            sc.run(db, file, "prerequest", &sh, &[])?;
            let r = db.new_record(sh.table);
            denied(db)?;
            let r = r.ok_or(RECORD_DENIED)?;
            write_fields(db, &sh, r, p)?;
            let (id, m) = record_id(db, sh.table, r);
            sc.run(db, file, "", &sh, &[r])?;
            Ok(sc.into(json!({"recordId": id.to_string(), "modId": m.to_string()})))
        })),
        ("PATCH", ["layouts", l, "records", id]) => ok(run(cfg, s, |db, file| {
            let sh = shape(db, l)?;
            let mut sc = Scripts::new(p);
            let r = record_index(db, sh.table, id)?;
            sc.run(db, file, "prerequest", &sh, &[r])?;
            let r = record_index(db, sh.table, id)?;
            if let Some(want) = p.get("modId").map(text).filter(|m| !m.is_empty())
                && want.trim().parse::<u32>().ok() != Some(record_id(db, sh.table, r).1)
            {
                return Err(MOD_ID);
            }
            write_fields(db, &sh, r, p)?;
            db.commit_record(sh.table, r);
            let m = record_id(db, sh.table, r).1;
            sc.run(db, file, "", &sh, &[r])?;
            Ok(sc.into(json!({"modId": m.to_string()})))
        })),
        ("POST", ["layouts", l, "records", id]) => ok(run(cfg, s, |db, file| {
            let sh = shape(db, l)?;
            let mut sc = Scripts::new(p);
            let r = record_index(db, sh.table, id)?;
            sc.run(db, file, "prerequest", &sh, &[r])?;
            let r = record_index(db, sh.table, id)?;
            let n = db.duplicate_record(sh.table, r);
            denied(db)?;
            let n = n.ok_or(RECORD_DENIED)?;
            let (nid, m) = record_id(db, sh.table, n);
            sc.run(db, file, "", &sh, &[n])?;
            Ok(sc.into(json!({"recordId": nid.to_string(), "modId": m.to_string()})))
        })),
        ("DELETE", ["layouts", l, "records", id]) => ok(run(cfg, s, |db, file| {
            let sh = shape(db, l)?;
            let mut sc = Scripts::new(p);
            let r = record_index(db, sh.table, id)?;
            sc.run(db, file, "prerequest", &sh, &[r])?;
            let r = record_index(db, sh.table, id)?;
            let gone = db.delete_record(sh.table, r);
            denied(db)?;
            if gone.is_empty() {
                return Err(RECORD_DENIED);
            }
            sc.run(db, file, "", &sh, &[])?;
            Ok(sc.into(json!({})))
        })),
        ("POST", ["layouts", l, "records", id, "containers", field, rep @ ..])
            if rep.len() <= 1 =>
        {
            let rep = match rep.first().map(|r| r.parse::<u32>()) {
                None => 1,
                Some(Ok(r)) if r >= 1 => r,
                _ => return fail(BAD_PARAMETER),
            };
            let Some((name, data)) =
                upload_part(req.header("Content-Type").unwrap_or(""), req.body)
            else {
                return fail(BAD_PARAMETER);
            };
            let name = safe_name(&name);
            let dir = cfg.host.by_name(&s.file).and_then(|f| {
                f.store
                    .lock()
                    .ok()
                    .map(|st| crate::containers::hosting_dir(&st.path))
            });
            ok(run(cfg, s, |db, _| {
                let sh = shape(db, l)?;
                let r = record_index(db, sh.table, id)?;
                let (to, f, _) = field_ref(db, sh.home, field)?;
                let is_container = db
                    .table(sh.table)
                    .and_then(|t| t.field(f))
                    .is_some_and(|x| x.data_type == DataType::Container);
                if to != sh.home || !is_container {
                    return Err(FIELD_MISSING);
                }
                db.insert_file(sh.table, r, f, rep, &name, data.to_vec());
                denied(db)?;
                db.commit_record(sh.table, r);
                if let Some(dir) = &dir {
                    db.write_external_containers(dir).map_err(|e| {
                        eprintln!("data api: external container not written: {e}");
                        UNSUPPORTED
                    })?;
                }
                Ok(json!({"modId": record_id(db, sh.table, r).1.to_string()}))
            }))
        }
        ("GET", ["layouts", l, "script", name]) => ok(run(cfg, s, |db, file| {
            let sh = shape(db, l)?;
            let mut eng = scripts::engine(file)?;
            let id = eng.script_named(name).ok_or(SCRIPT_MISSING)?;
            let param = p.get("script.param").map(text).unwrap_or_default();
            let mut w = Window::new(db, sh.id);
            w.found = (0..db.table(sh.table).map_or(0, |t| t.records.len())).collect();
            w.current = 0;
            let (o, _) = scripts::perform(db, &mut eng, w, id, &param);
            let mut out = json!({"scriptError": o.last_error.to_string()});
            let result = o.result.to_text();
            if !result.is_empty() {
                out["scriptResult"] = json!(result);
            }
            Ok(out)
        })),
        ("PATCH", ["globals"]) => {
            let Some(Json::Object(g)) = p.get("globalFields") else {
                return fail(BAD_PARAMETER);
            };
            let set = run(cfg, s, |db, _| {
                let mut out = Vec::new();
                for (k, v) in g {
                    // Names must be qualified: `Occurrence::Field`.
                    let (n, rep) = split_rep(k);
                    let Some((to, fname)) = n.split_once("::") else {
                        return Err(FIELD_MISSING);
                    };
                    let to = db
                        .occurrences
                        .iter()
                        .find(|o| o.name.eq_ignore_ascii_case(to))
                        .map(|o| o.id)
                        .ok_or(FIELD_MISSING)?;
                    let t = db.table_of(to).ok_or(FIELD_MISSING)?;
                    let (tid, f) = match t.field_by_name(fname) {
                        Some(f) if f.def.global() => (t.id, f.id),
                        _ => return Err(FIELD_MISSING),
                    };
                    let st = stored(db, tid, f, v);
                    out.push((tid, engine::rep_key(f, rep), st));
                }
                Ok(out)
            });
            match set {
                Ok(new) => {
                    if let Ok(mut sessions) = cfg.data_api.sessions.lock()
                        && let Some(x) = sessions.get_mut(token)
                    {
                        for (t, k, v) in new {
                            x.globals.retain(|(a, b, _)| (*a, *b) != (t, k));
                            x.globals.push((t, k, v));
                        }
                    }
                    reply(200, 0, json!({}))
                }
                Err(c) => fail(c),
            }
        }
        _ => not_found(),
    }
}

fn content_type(name: &str) -> &'static str {
    match name
        .rsplit('.')
        .next()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("pdf") => "application/pdf",
        Some("txt") => "text/plain",
        _ => "application/octet-stream",
    }
}

/// `GET /Streaming_SSL/MainDB/{token}.{ext}`: the container a record's
/// URL names, read as the session that got the URL while it lasts.
pub fn stream(cfg: &Config, target: &str) -> Reply {
    let missing = Reply {
        status: 404,
        content_type: "text/plain",
        headers: Vec::new(),
        body: b"Not Found".to_vec(),
    };
    let path = target.split('?').next().unwrap_or_default();
    let Some(name) = path
        .strip_prefix("/Streaming_SSL/MainDB/")
        .or_else(|| path.strip_prefix("/Streaming/MainDB/"))
    else {
        return missing;
    };
    let token = name.split('.').next().unwrap_or_default();
    let found = cfg.data_api.streams.lock().ok().and_then(|s| {
        s.get(token)
            .filter(|x| x.made.elapsed() < IDLE)
            .map(|x| (x.session.clone(), x.table, x.record, x.key))
    });
    let Some((session, table, record, key)) = found else {
        return missing;
    };
    let s = cfg
        .data_api
        .sessions
        .lock()
        .ok()
        .and_then(|m| m.get(&session).filter(|s| s.last.elapsed() < IDLE).cloned());
    let Some(s) = s else {
        return missing;
    };
    let Some(hosted) = cfg.host.by_name(&s.file) else {
        return missing;
    };
    let Ok(dir) = hosted
        .store
        .lock()
        .map(|st| crate::containers::hosting_dir(&st.path))
    else {
        return missing;
    };
    let (f, rep) = engine::split_rep_key(key);
    let value = scripts::transact(hosted, s.owner, &s.account, &s.password, |db, _| {
        let r = db
            .table(table)
            .and_then(|t| t.records.iter().position(|x| x.id == record))
            .ok_or(RECORD_MISSING)?;
        // ponytail: every external file is read, as a fresh load did;
        // read the one asked for if container folders grow large.
        db.read_external_containers(&dir);
        let v = db.value_rep(table, r, f, rep);
        // The shared database keeps no file contents.
        for c in db.tables.iter_mut().flat_map(|t| t.containers.values_mut()) {
            c.external_data = None;
        }
        Ok(v)
    });
    match value.map(|(v, _)| v) {
        Ok(Value::Container(c)) if !c.data.is_empty() => Reply {
            status: 200,
            content_type: content_type(&c.name),
            headers: vec![(
                "Content-Disposition",
                format!(
                    "inline; filename=\"{}\"",
                    safe_name(&c.name).replace('"', "")
                ),
            )],
            body: c.data,
        },
        _ => missing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(
            base64_decode("YXBpOnRlc3QxMjM="),
            Some(b"api:test123".to_vec())
        );
        assert_eq!(base64_decode("YWI="), Some(b"ab".to_vec()));
        assert_eq!(split_rep("Name(2)"), ("Name", 2));
        assert_eq!(split_rep("Name"), ("Name", 1));
        assert_eq!(split_rep("A (b)"), ("A (b)", 1));
        assert_eq!(stem("Test.fmp12"), "Test");
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name("..\\..\\x.png"), "x.png");
        assert_eq!(safe_name(".."), "upload");
        assert_eq!(us_date(calc::value::day_number(2026, 3, 4)), "03/04/2026");
        assert_eq!(us_time(13 * 3600 + 5 * 60 + 9), "13:05:09");
        assert_eq!(
            loggable("/fmi/data/vLatest/databases/T/sessions/abcdef0123456789"),
            "/fmi/data/vLatest/databases/T/sessions/abcdef…"
        );
        let a = random_token().unwrap_or_default();
        assert_eq!(a.len(), 64);
        assert_ne!(a, random_token().unwrap_or_default());
        let q =
            query_params("_offset=2&_sort=%5B%7B%22fieldName%22%3A%22A%22%7D%5D&script.param=a+b");
        assert_eq!(q["offset"], "2");
        assert_eq!(q["script.param"], "a b");
        assert!(json_param(&q, "sort").is_ok_and(|s| s.is_some()));
    }

    #[test]
    fn multipart() {
        let body = b"--XyZ\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\nno\r\n--XyZ\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--XyZ--\r\n";
        let (n, d) = upload_part("multipart/form-data; boundary=XyZ", body).unwrap_or_default();
        assert_eq!((n.as_str(), d), ("a.txt", &b"hello"[..]));
    }
}
