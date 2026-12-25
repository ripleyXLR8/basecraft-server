//! The FileMaker Data API (API-01, docs/protocol/data-api.md) on the HTTPS
//! port: `/fmi/data/{v1,v2,vLatest}/…`. Sessions log in with an account of
//! the hosted file whose privilege set has `fmrest`; each call runs on the
//! file's shared database as that account with BaseCraft's engine, and
//! changes are saved and announced to FileMaker Pro clients as their own
//! commits are (`scripts::transact`).

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use calc::Value;
use engine::Database;
use fmp12::schema::{DataType, DateOrder, FieldKind};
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
const FIELD_LOCKED: u32 = 201;
pub(crate) const FIELD_DENIED: u32 = 202;
const MOD_ID: u32 = 306;
const BAD_CRITERIA: u32 = 400;
const NO_MATCH: u32 = 401;
const BAD_LOGIN: u32 = 212;
const NO_FILE: u32 = 802;
const BAD_TOKEN: u32 = 952;
const TOO_MANY_SESSIONS: u32 = 956;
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
        FIELD_LOCKED => "Field cannot be modified",
        FIELD_DENIED => "Field access is denied",
        BAD_LOGIN => "Invalid user account and/or password; please try again",
        214 => "Too many login attempts",
        300 => "File is locked or in use",
        301 => "Record is in use by another user",
        MOD_ID => "Record modification ID does not match",
        BAD_CRITERIA => "Find criteria are empty",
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
        511 => "Value in field exceeds maximum field size",
        NO_FILE => "Unable to open file",
        BAD_TOKEN => "Invalid FileMaker Data API token (*)",
        TOO_MANY_SESSIONS => "Maximum number of database sessions exceeded (*)",
        BAD_PARAMETER => "Parameter is invalid",
        BAD_VALUE => "Parameter value is invalid",
        _ => "Unknown error",
    }
}

#[derive(Clone)]
pub(crate) struct Session {
    /// The hosted file's name.
    pub(crate) file: String,
    pub(crate) account: String,
    pub(crate) password: String,
    /// Lock owner and notification sender, as a FileMaker Pro session.
    pub(crate) owner: u64,
    pub(crate) last: Instant,
    /// `PATCH /globals`: (table, value key, stored text), for this
    /// session only.
    pub(crate) globals: Vec<(u32, u32, String)>,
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

/// A request path for the log: session tokens and container URLs cut, no
/// query (it holds values and script parameters).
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
        _ => path.to_string(),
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
pub(crate) fn text(j: &Json) -> String {
    match j {
        Json::String(s) => s.clone(),
        Json::Null => String::new(),
        j => j.to_string(),
    }
}

/// A database name as the Data API gives it: the file name without
/// `.fmp12`.
pub(crate) fn stem(name: &str) -> &str {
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
    login_with(cfg, db, account, password, "fmrest")
}

/// Logs `account` in to the hosted file `db` with extended privilege
/// `kw`; the file's name or the error.
pub(crate) fn login_with(
    cfg: &Config,
    db: &str,
    account: &str,
    password: &str,
    kw: &str,
) -> R<String> {
    try_login(cfg, db, account, password, kw, true)
}

/// The names of the files open to calls (not paused).
pub(crate) fn open_files(cfg: &Config) -> Vec<&str> {
    let files = cfg.host.files.iter();
    files
        .filter(|f| f.state() == FileState::Open)
        .map(|f| f.name.as_str())
        .collect()
}

/// The open files `account` can log in to with extended privilege `kw`.
/// The credentials are tried on every file, so a file they are not meant
/// for counts no failed login; credentials no file takes count one, for
/// the listing alone.
pub(crate) fn listed<'a>(cfg: &'a Config, account: &str, password: &str, kw: &str) -> Vec<&'a str> {
    const LOCKED: u32 = crate::lockout::LOCKED as u32;
    let lk = crate::lockout::Lockout::key("", account);
    if cfg.host.lockout.locked(&lk) {
        return Vec::new();
    }
    let files = open_files(cfg);
    let mut wrong = !files.is_empty();
    let names = files
        .into_iter()
        .filter(|f| {
            let r = try_login(cfg, f, account, password, kw, false);
            wrong &= matches!(r, Err(BAD_LOGIN | LOCKED));
            r.is_ok()
        })
        .collect();
    if wrong {
        cfg.host.lockout.failed(&lk);
    }
    names
}

/// [`login_with`]; the outcome counts for the lock-out when `count`.
fn try_login(
    cfg: &Config,
    db: &str,
    account: &str,
    password: &str,
    kw: &str,
    count: bool,
) -> R<String> {
    let f = cfg.host.by_name(db).ok_or(NO_FILE)?;
    if f.state() != FileState::Open {
        return Err(NO_FILE);
    }
    let st = f.lock_store().map_err(|_| UNSUPPORTED)?;
    // The lock-out of port 5003 (NET-04), shared: same file, same account.
    let lk = crate::lockout::Lockout::key(&f.name, account);
    if cfg.host.lockout.locked(&lk) {
        return Err(crate::lockout::LOCKED.into());
    }
    let sess = match st.security.login(account, password) {
        Ok(s) => {
            if count {
                cfg.host.lockout.succeeded(&lk);
            }
            s
        }
        Err(e) => {
            if count && e == fmp12::security::LoginError::Invalid {
                cfg.host.lockout.failed(&lk);
            }
            return Err(BAD_LOGIN);
        }
    };
    if has_extended(&st, &sess, kw) {
        return Ok(f.name.clone());
    }
    let any = st
        .security
        .extended
        .iter()
        .any(|e| e.keyword.eq_ignore_ascii_case(kw) && !e.sets.is_empty());
    Err(if any { NO_PRIVILEGE } else { NO_FILE })
}

fn databases(cfg: &Config, req: &Req) -> Reply {
    let creds = basic(req);
    // With guest and automatic login denied, filtered names need
    // credentials (SEC-01).
    let deny = cfg
        .host
        .deny_guest
        .load(std::sync::atomic::Ordering::Relaxed);
    let names = match &creds {
        // "Filter databases" off (SEC-01): every file.
        _ if cfg.host.list_all_files => open_files(cfg),
        Some((a, p)) => listed(cfg, a, p, "fmrest"),
        None if !deny => open_files(cfg),
        None => Vec::new(),
    };
    let names: Vec<Json> = names
        .into_iter()
        .map(|n| json!({"name": stem(n)}))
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
    // Sessions open at once on the whole server (`dataAPI.maxSessions`).
    let max = cfg
        .settings
        .lock()
        .map_or(0, |s| s.int("dataAPI", "maxSessions")) as usize;
    if sessions.len() >= max {
        eprintln!("data api: login of {account:?} to {db:?} refused, {max} sessions open");
        return fail(TOO_MANY_SESSIONS);
    }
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
pub(crate) fn session(
    cfg: &Config,
    req: &Req,
    db: Option<&str>,
) -> Result<(String, Session), Reply> {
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
pub(crate) fn run<T>(
    cfg: &Config,
    s: &Session,
    f: impl FnOnce(&mut Database, &scripts::Opened) -> R<T>,
) -> R<T> {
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
    /// The repetitions the object shows, first and last.
    first: u32,
    last: u32,
}

/// The repetitions a field object shows, first and last: from its first
/// repetition, its count of them (0 when not stored: 1), within the
/// field's `max`.
fn shown(first: u64, count: u64, max: u32) -> (u32, u32) {
    let first = (first.min(u64::from(max)) as u32).max(1);
    let last = (u64::from(first) + count.max(1) - 1).min(u64::from(max)) as u32;
    (first, last)
}

impl Named {
    /// `(key, repetition)` of each repetition shown: `Field`, then
    /// `Field(2)`… (public Claris documentation).
    fn keys(&self) -> impl Iterator<Item = (String, u32)> + '_ {
        (self.first..=self.last).map(|r| match r {
            1 => (self.name.clone(), 1),
            r => (format!("{}({r})", self.name), r),
        })
    }
}

struct Portal {
    name: String,
    /// The portal's object name, empty if none.
    object: String,
    /// Its table occurrence's name.
    table: String,
    to: u32,
    fields: Vec<Named>,
    /// Without "Allow vertical scrolling": the related records before the
    /// initial row, and the rows shown.
    window: Option<(usize, usize)>,
    /// Portal Setup's sort (empty: the relationship's order).
    sort: Vec<fmp12::graph::SortKey>,
    /// Portal Setup's filter calculation, when it is on.
    filter: Option<Vec<u8>>,
}

impl Portal {
    /// Whether a request's portal name is this one: the object name, or
    /// the related table's (public Claris documentation).
    fn called(&self, name: &str) -> bool {
        self.name == name || self.table.eq_ignore_ascii_case(name)
    }

    /// The portal's `offset` or `limit` parameter (`what`), under either
    /// of its names.
    fn number(&self, p: &Json, what: &str, default: usize) -> R<usize> {
        let mut keys = p.as_object().into_iter().flat_map(Map::keys);
        let key = keys.find(|k| {
            k.strip_prefix(what)
                .and_then(|k| k.strip_prefix('.'))
                .is_some_and(|n| self.called(n))
        });
        key.map_or(Ok(default), |k| number(p, k, default))
    }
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

impl Shape {
    /// Whether field `f` of occurrence `to` is on the layout.
    fn shows(&self, to: u32, f: u32) -> bool {
        self.fields
            .iter()
            .chain(self.portals.iter().flat_map(|p| &p.fields))
            .any(|n| (n.to, n.field) == (to, f))
    }
}

/// Record `r` of `table` may be viewed by the session's account.
// ponytail: a view limited by a calculation costs one evaluation per
// record listed or matched (two for a find), whatever the page asked for,
// while the file waits; keep the answers per modification if large tables
// need it.
pub(crate) fn viewable(db: &Database, table: u32, r: usize) -> bool {
    db.can(engine::Action::View, table, Some(r))
}

/// "Field access is denied" (202) for a find or sort on a field the
/// account may not read: its result would tell the values.
// ponytail: related records hidden one by one (view limited by a
// calculation) still count in criteria and sorts on their fields; the
// engine's find has no per-record check to pass them through.
fn searchable(db: &Database, table: u32, field: u32) -> R<()> {
    use fmp12::security::{Level, NO_ACCESS};
    let hidden = db
        .session()
        .is_some_and(|s| s.privileges().table(table).view == Level::No);
    if hidden || db.field_access(table, field) == NO_ACCESS {
        return Err(FIELD_DENIED);
    }
    Ok(())
}

/// The script of a request, which the account must have access to.
fn script_id(db: &Database, eng: &scripts::Engine, name: &str) -> R<u32> {
    let id = eng.script_named(name).ok_or(SCRIPT_MISSING)?;
    if db.script_access(id) == fmp12::security::NO_ACCESS {
        return Err(NO_PRIVILEGE);
    }
    Ok(id)
}

fn to_name(db: &Database, to: u32) -> String {
    db.occurrences
        .iter()
        .find(|o| o.id == to)
        .map(|o| o.name.clone())
        .unwrap_or_default()
}

/// The layout for a request that changes records through it: refused when
/// the account may only view them there (FileMaker Server's code is to
/// verify).
fn editable(db: &Database, name: &str) -> R<Shape> {
    let sh = shape(db, name)?;
    match db.layout_records(sh.id) {
        fmp12::security::MODIFIABLE => Ok(sh),
        _ => Err(NO_PRIVILEGE),
    }
}

/// The layout for a request that reads records through it: refused when
/// the account has no access to them there (the code is to verify).
fn readable(db: &Database, name: &str) -> R<Shape> {
    let sh = shape(db, name)?;
    match db.layout_records(sh.id) {
        fmp12::security::NO_ACCESS => Err(NO_PRIVILEGE),
        _ => Ok(sh),
    }
}

/// A layout the account has no access to is missing.
fn shape(db: &Database, name: &str) -> R<Shape> {
    let usable = |l: &&fmp12::layouts::Layout| {
        l.table_occurrence != 0 && db.layout_access(l.id) != fmp12::security::NO_ACCESS
    };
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
    // ponytail: merge fields are not shown.
    let named = |o: &fmp12::layouts::LayoutObject, qualify: bool| {
        let (to, f, rep) = o.field?;
        let to = (to & 0xFFF) as u32;
        let field = db.table_of(to)?.field(f as u32)?;
        let (first, last) = shown(rep, o.repetitions, engine::repetitions(field));
        let fname = field.name.clone();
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
            first,
            last,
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
        let Some((to, rows, first)) = p.portal else {
            continue;
        };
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
            table: to_name(db, to),
            to,
            fields: pf,
            window: (p.portal_flags & fmp12::layouts::portal_flags::SCROLL_BAR == 0)
                .then(|| (first.max(1) as usize - 1, rows.max(1) as usize)),
            sort: p.portal_sort.clone(),
            filter: p
                .portal_filter
                .clone()
                .filter(|_| p.portal_flags & fmp12::layouts::portal_flags::FILTER != 0),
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
    // `Occurrence::Field`; the guide also shows `Table::Occurrence::Field`
    // in portal rows: the occurrence is the part before the last `::`.
    let (to, fname) = match name.rsplit_once("::") {
        Some((t, f)) => {
            let t = t.rsplit_once("::").map_or(t, |x| x.1);
            (
                db.occurrences
                    .iter()
                    .find(|o| o.name.eq_ignore_ascii_case(t))
                    .map(|o| o.id)
                    .ok_or(FIELD_MISSING)?,
                f,
            )
        }
        None => (home, name),
    };
    let f = db
        .table_of(to)
        .and_then(|t| t.field_by_name(fname))
        .ok_or(FIELD_MISSING)?;
    // A repetition the field does not have (FileMaker Server's code to verify).
    if rep > engine::repetitions(f) {
        return Err(FIELD_MISSING);
    }
    Ok((to, f.id, rep))
}

/// Container URLs of one reply.
struct Cx<'a> {
    state: &'a State,
    token: &'a str,
    file: &'a str,
    /// `https://host`
    base: String,
    /// `dateformats` of the request.
    dates: u8,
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

fn us_time(secs: i64) -> String {
    let s = secs.max(0);
    format!("{}:{}:{}", two(s / 3600), two(s / 60 % 60), two(s % 60))
}

/// The `dateformats` parameter: 0 US (the default), 1 the file's locale,
/// 2 ISO 8601 (public Claris documentation).
fn date_formats(p: &Json) -> R<u8> {
    match number(p, "dateformats", 0)? {
        n @ 0..=2 => Ok(n as u8),
        _ => Err(BAD_PARAMETER),
    }
}

/// The order and separator dates are written in under `dateformats`.
fn date_style(db: &Database, fmt: u8) -> (DateOrder, char) {
    match fmt {
        1 => (db.locale.date_order, db.locale.date_separator),
        2 => (DateOrder::Ymd, '-'),
        _ => (DateOrder::Mdy, '/'),
    }
}

fn date_text(db: &Database, fmt: u8, day: i64) -> String {
    let (order, s) = date_style(db, fmt);
    let (y, m, d) = calc::value::civil(day);
    match order {
        DateOrder::Mdy => format!("{}{s}{}{s}{y:04}", two(m), two(d)),
        DateOrder::Dmy => format!("{}{s}{}{s}{y:04}", two(d), two(m)),
        DateOrder::Ymd => format!("{y:04}{s}{}{s}{}", two(m), two(d)),
    }
}

fn time_text(db: &Database, fmt: u8, secs: i64) -> String {
    let sep = if fmt == 1 {
        db.locale.time_separator
    } else {
        ':'
    };
    us_time(secs).replace(':', &sep.to_string())
}

/// Dates of a request's text in the order of `dateformats`, rewritten as
/// US dates (`M/D/YYYY`), which the field parser takes: every run of
/// three numbers joined by one of `/ - .` (find operators and ranges
/// around them are kept). An ISO timestamp's `T` becomes a space.
fn us_dates(order: DateOrder, s: &str) -> String {
    dates_as(order, (DateOrder::Mdy, '/'), s)
}

/// [`us_dates`] into another order and separator (`to`).
fn dates_as(order: DateOrder, to: (DateOrder, char), s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < c.len() {
        if !c[i].is_ascii_digit() || (i > 0 && c[i - 1].is_ascii_digit()) {
            out.push(c[i]);
            i += 1;
            continue;
        }
        // Numbers joined by single separators, from i.
        let mut groups = Vec::new();
        let mut j = i;
        loop {
            let start = j;
            while j < c.len() && c[j].is_ascii_digit() {
                j += 1;
            }
            groups.push(c[start..j].iter().collect::<String>());
            let joined = j + 1 < c.len() && "/-.".contains(c[j]) && c[j + 1].is_ascii_digit();
            if !joined {
                break;
            }
            j += 1;
        }
        let n: Vec<i64> = groups.iter().filter_map(|g| g.parse().ok()).collect();
        if n.len() == 3 {
            let (y, m, d) = match order {
                DateOrder::Mdy => (n[2], n[0], n[1]),
                DateOrder::Dmy => (n[2], n[1], n[0]),
                DateOrder::Ymd => (n[0], n[1], n[2]),
            };
            let s = to.1;
            out.push_str(&match to.0 {
                DateOrder::Mdy => format!("{m}{s}{d}{s}{y}"),
                DateOrder::Dmy => format!("{d}{s}{m}{s}{y}"),
                DateOrder::Ymd => format!("{y}{s}{m}{s}{d}"),
            });
            if j + 1 < c.len() && c[j] == 'T' && c[j + 1].is_ascii_digit() {
                out.push(' ');
                j += 1;
            }
        } else {
            out.extend(&c[i..j]);
        }
        i = j;
    }
    out
}

/// A value as the Data API writes it: numbers as JSON numbers, dates and
/// times in US formats, containers as URLs, the rest as text. The caller
/// has checked that the record is [`viewable`].
fn value_json(cx: &Cx, db: &Database, table: u32, r: usize, field: u32, rep: u32) -> Json {
    // ponytail: a value the account may not see is empty; the form
    // FileMaker Server gives it to verify.
    if db.field_access(table, field) == fmp12::security::NO_ACCESS {
        return Json::String(String::new());
    }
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
        Value::Date(d) => Json::String(date_text(db, cx.dates, *d)),
        Value::Time(t) => Json::String(time_text(
            db,
            cx.dates,
            calc::num::floor_stored(t).unwrap_or(0),
        )),
        Value::Timestamp(t) => {
            let secs = calc::num::floor_stored(t).unwrap_or(0).rem_euclid(86_400);
            // ponytail: ISO timestamps as `YYYY-MM-DD HH:MM:SS`, like the
            // other formats; FileMaker Server's separator to verify.
            Json::String(format!(
                "{} {}",
                date_text(db, cx.dates, calc::value::ts_date(t)),
                time_text(db, cx.dates, secs)
            ))
        }
        _ if dt == Some(DataType::Number) => number_json(v.to_text()),
        _ => Json::String(v.to_text()),
    }
}

/// A number field's text as a JSON number, every digit kept, when it is
/// one; else as text.
pub(crate) fn number_json(t: String) -> Json {
    // FileMaker writes .5 and -.5.
    let full = match t.strip_prefix('-').unwrap_or(&t) {
        d if d.starts_with('.') => t.replacen('.', "0.", 1),
        _ => t.clone(),
    };
    match serde_json::from_str::<Json>(&full) {
        Ok(n @ Json::Number(_)) => n,
        _ => Json::String(t),
    }
}

fn record_id(db: &Database, table: u32, r: usize) -> (u32, u32) {
    db.table(table)
        .and_then(|t| t.records.get(r))
        .map_or((0, 0), |x| (x.id, x.modifications))
}

/// A portal's rows for record `r`: the related records (of table `pt`)
/// through the portal's filter, in its sort, as FileMaker Pro shows them.
fn portal_rows(db: &Database, portal: &Portal, pt: u32, home: u32, r: usize) -> Vec<usize> {
    use engine::fmfind::sort::Order;
    let mut v = db.related(home, r, portal.to);
    v.retain(|&x| viewable(db, pt, x));
    if let Some(f) = &portal.filter {
        v.retain(|&x| db.eval_tokens(f, pt, portal.to, Some(x)).truth());
    }
    if !portal.sort.is_empty() {
        let keys: Vec<_> = portal
            .sort
            .iter()
            .map(|k| {
                let key = if k.to == portal.to {
                    k.field
                } else {
                    engine::related_key(k.to, k.field)
                };
                let o = if k.descending {
                    Order::Descending
                } else {
                    Order::Ascending
                };
                (key, o)
            })
            .collect();
        engine::sort_from(db, portal.to, &mut v, &keys);
    }
    v
}

/// Where a field of occurrence `to` is read for record `r` of `table`
/// seen through `from`: the record itself, or the first related one if the
/// account may view it.
fn seen_through(db: &Database, from: u32, table: u32, r: usize, to: u32) -> Option<(u32, usize)> {
    if to == from {
        return Some((table, r));
    }
    let at = (db.table_of(to)?.id, *db.related(from, r, to).first()?);
    viewable(db, at.0, at.1).then_some(at)
}

/// One record as `data` lists it, with the portals `p` asks for.
fn record_json(cx: &Cx, db: &Database, sh: &Shape, r: usize, p: &Json) -> R<Json> {
    let mut fd = Map::new();
    for n in &sh.fields {
        let at = seen_through(db, sh.home, sh.table, r, n.to);
        for (key, rep) in n.keys() {
            let v = match at {
                Some((t, x)) => value_json(cx, db, t, x, n.field, rep),
                None => Json::String(String::new()),
            };
            fd.insert(key, v);
        }
    }
    let wanted: Option<Vec<String>> = match json_param(p, "portal")? {
        Some(Json::Array(a)) => Some(a.iter().map(text).collect()),
        Some(_) => return Err(BAD_PARAMETER),
        None => None,
    };
    let mut pd = Map::new();
    let mut info = Vec::new();
    for portal in &sh.portals {
        if wanted
            .as_ref()
            .is_some_and(|w| !w.iter().any(|n| portal.called(n)))
        {
            continue;
        }
        let Some(pt) = db.table_of(portal.to).map(|t| t.id) else {
            continue;
        };
        let offset = portal.number(p, "offset", 1)?.max(1);
        let limit = portal.number(p, "limit", 50)?;
        // `foundCount` keeps counting the rows out of view (to verify).
        let (before, shown) = portal.window.unwrap_or((0, usize::MAX));
        let related = portal_rows(db, portal, pt, sh.home, r);
        let rows: Vec<Json> = related
            .iter()
            .skip(before)
            .take(shown)
            .skip(offset - 1)
            .take(limit)
            .map(|&x| {
                let mut row = Map::new();
                for n in &portal.fields {
                    let at = seen_through(db, portal.to, pt, x, n.to);
                    for (key, rep) in n.keys() {
                        let v = match at {
                            Some((t, x)) => value_json(cx, db, t, x, n.field, rep),
                            None => Json::String(String::new()),
                        };
                        row.insert(key, v);
                    }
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
    eng: Option<scripts::Engine>,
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
        file: &scripts::Opened,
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
        let id = match script_id(db, eng, &name) {
            Ok(id) => id,
            Err(c) => {
                self.out
                    .insert(format!("scriptError{suffix}"), json!(c.to_string()));
                return Ok(None);
            }
        };
        let mut w = Window::new(db, sh.id);
        w.found = found.to_vec();
        w.current = 0;
        let (o, w) = scripts::perform(db, eng, w, id, &param)?;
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

    /// [`Self::run`] on a found set, which becomes the script's when it
    /// ends on the layout; else the same records, less those it deleted.
    fn run_on(
        &mut self,
        db: &mut Database,
        file: &scripts::Opened,
        slot: &str,
        sh: &Shape,
        found: &mut Vec<usize>,
    ) -> R<()> {
        let ids: Vec<u32> = found
            .iter()
            .map(|&r| record_id(db, sh.table, r).0)
            .collect();
        match self.run(db, file, slot, sh, found)? {
            Some(w) if w.layout == sh.id => *found = w.found,
            Some(_) => {
                let at: HashMap<u32, usize> = db
                    .table(sh.table)
                    .into_iter()
                    .flat_map(|t| t.records.iter().enumerate())
                    .map(|(i, r)| (r.id, i))
                    .collect();
                *found = ids.iter().filter_map(|id| at.get(id).copied()).collect();
            }
            None => {}
        }
        Ok(())
    }

    fn into(self, mut response: Json) -> Json {
        if let Json::Object(m) = &mut response {
            m.extend(self.out);
        }
        response
    }
}

fn data_type(db: &Database, table: u32, field: u32) -> DataType {
    db.table(table)
        .and_then(|x| x.field(field))
        .map_or(DataType::Text, |f| f.data_type)
}

/// A request's text for a field of type `dt`, its dates rewritten from
/// `dateformats` to US order.
fn dated(db: &Database, dt: DataType, dates: u8, t: &str) -> String {
    match dt {
        DataType::Date | DataType::Timestamp if dates != 0 => us_dates(date_style(db, dates).0, t),
        _ => t.to_string(),
    }
}

/// A find criterion for a field of type `dt`, its dates rewritten from
/// `dateformats` (US by default) to the order of the active locale, the
/// one the engine reads criteria in.
fn find_dated(db: &Database, dt: DataType, dates: u8, t: &str) -> String {
    let el = db.active_locale();
    let order = match el.date_order {
        fmlocale::DateOrder::Mdy => DateOrder::Mdy,
        fmlocale::DateOrder::Dmy => DateOrder::Dmy,
        fmlocale::DateOrder::Ymd => DateOrder::Ymd,
    };
    match dt {
        DataType::Date | DataType::Timestamp => {
            dates_as(date_style(db, dates).0, (order, el.date_sep), t)
        }
        _ => t.to_string(),
    }
}

fn record_index(db: &Database, table: u32, id: &str) -> R<usize> {
    let id: u32 = id.trim().parse().map_err(|_| RECORD_MISSING)?;
    db.table(table)
        .and_then(|t| t.records.iter().position(|r| r.id == id))
        .ok_or(RECORD_MISSING)
}

/// [`record_index`] of a record the account may view, else 200.
fn open_record(db: &Database, table: u32, id: &str) -> R<usize> {
    let r = record_index(db, table, id)?;
    if !viewable(db, table, r) {
        return Err(RECORD_DENIED);
    }
    Ok(r)
}

/// 306 when the request has a `modId` that is not record `r`'s.
fn check_mod_id(db: &Database, table: u32, r: usize, p: &Json) -> R<()> {
    match p.get("modId").map(text).filter(|m| !m.is_empty()) {
        Some(m) if m.trim().parse().ok() != Some(record_id(db, table, r).1) => Err(MOD_ID),
        _ => Ok(()),
    }
}

/// The engine's refusal of the last change, if any.
fn denied(db: &mut Database) -> R<()> {
    match db.last_denied() {
        Some(c) => Err(c),
        None => Ok(()),
    }
}

/// The field keys of a sort, and when `recordId` ends them, whether it is
/// descending.
type SortKeys = (Vec<(u32, engine::fmfind::sort::Order)>, Option<bool>);

/// Sort keys of a `sort` parameter.
fn sort_keys(db: &Database, sh: &Shape, p: &Json) -> R<SortKeys> {
    use engine::fmfind::sort::Order;
    let Some(sort) = json_param(p, "sort")? else {
        return Ok((Vec::new(), None));
    };
    let Json::Array(sort) = sort else {
        return Err(BAD_PARAMETER);
    };
    let mut keys = Vec::new();
    for k in &sort {
        let name = k.get("fieldName").map(text).ok_or(BAD_PARAMETER)?;
        let order = match k.get("sortOrder").map(text).as_deref() {
            None | Some("" | "ascend" | "ascending") => Order::Ascending,
            Some("descend" | "descending") => Order::Descending,
            // A value list's name (public Claris documentation); the code
            // of an unknown one to verify.
            Some(n) => {
                let vl = db
                    .value_lists
                    .iter()
                    .find(|v| v.name.eq_ignore_ascii_case(n) && list_access(db, v.id))
                    .ok_or(BAD_PARAMETER)?;
                Order::ValueList(list_values(db, vl, &list_records(db, vl)))
            }
        };
        let (to, f, _) = match field_ref(db, sh.home, &name) {
            // No field of that name: the record's id, which leaves nothing
            // for later keys to sort.
            Err(_) if name == "recordId" => {
                let descending = matches!(order, Order::Descending);
                // ponytail: the engine leaves ties in the order of the
                // ids, so descending ids after other keys are refused.
                if descending && !keys.is_empty() {
                    return Err(BAD_PARAMETER);
                }
                return Ok((keys, Some(descending)));
            }
            r => r?,
        };
        searchable(db, db.table_of(to).map_or(0, |t| t.id), f)?;
        let key = if to == sh.home {
            f
        } else {
            engine::related_key(to, f)
        };
        keys.push((key, order));
    }
    Ok((keys, None))
}

/// The `data` and `dataInfo` of a found set, after the sort and the
/// scripts; `code` 401 when the find matched nothing.
#[allow(clippy::too_many_arguments)]
fn page(
    cx: &Cx,
    db: &mut Database,
    file: &scripts::Opened,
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
    scripts.run_on(db, file, "presort", sh, &mut found)?;
    let (keys, by_id) = sort_keys(db, sh, p)?;
    if let Some(descending) = by_id {
        // Records are kept in the order of their ids.
        found.sort_unstable();
        if descending {
            found.reverse();
        }
    }
    if !keys.is_empty() {
        engine::sort_from(db, sh.home, &mut found, &keys);
    }
    scripts.run_on(db, file, "", sh, &mut found)?;
    // After the scripts, which may change the found set and the records.
    found.retain(|&r| viewable(db, sh.table, r));
    let offset = number(p, "offset", 1)?.max(1);
    let limit = number(p, "limit", 100)?;
    let out_shape = match p.get("layout.response").map(text) {
        Some(n) if !n.is_empty() => readable(db, &n)?,
        _ => readable(db, &sh.name)?,
    };
    // The found set means nothing in another table (code to verify).
    if out_shape.table != sh.table {
        return Err(LAYOUT_MISSING);
    }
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
fn requests(db: &Database, sh: &Shape, p: &Json, dates: u8) -> R<Vec<engine::Request>> {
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
            let t = db.table_of(to).map_or(0, |t| t.id);
            searchable(db, t, f)?;
            // Refused, not left out of the find (public Claris
            // documentation; the code to verify).
            if db
                .table(t)
                .and_then(|t| t.field(f))
                .is_some_and(|f| f.def.global())
            {
                return Err(BAD_CRITERIA);
            }
            r.criteria
                .push((key, find_dated(db, data_type(db, t, f), dates, &text(v))));
        }
        out.push(r);
    }
    Ok(out)
}

/// A request value as the field stores it: dates in the order of
/// `dateformats` (`dates`), numbers as typed.
pub(crate) fn stored(db: &mut Database, table: u32, field: u32, v: &Json, dates: u8) -> String {
    let dt = data_type(db, table, field);
    let t = dated(db, dt, dates, &text(v));
    match dt {
        DataType::Text | DataType::Container | DataType::Unknown(_) => t,
        dt => {
            let typed = engine::typed(&t, dt);
            db.store_value(table, field, &typed)
        }
    }
}

/// A related record of record `r` (of the layout's occurrence `home`),
/// seen through occurrence `to`, by id: (table, index).
fn related_record(db: &Database, home: u32, r: usize, to: u32, id: &str) -> R<(u32, usize)> {
    let id: u32 = id.trim().parse().map_err(|_| RECORD_MISSING)?;
    let t = db.table_of(to).ok_or(RECORD_MISSING)?.id;
    db.related(home, r, to)
        .into_iter()
        .find(|&x| record_id(db, t, x).0 == id)
        .map(|x| (t, x))
        .ok_or(RECORD_MISSING)
}

/// The occurrences from `from` to `to` along the shortest relationship
/// path, `to` last (the path [`Database::related`] follows).
fn hops(db: &Database, from: u32, to: u32) -> Option<Vec<u32>> {
    let mut prev: BTreeMap<u32, u32> = BTreeMap::new();
    let mut queue = std::collections::VecDeque::from([from]);
    while let Some(a) = queue.pop_front() {
        if a == to {
            break;
        }
        for r in &db.relationships {
            let b = match (r.left == a, r.right == a) {
                (true, _) => r.right,
                (_, true) => r.left,
                _ => continue,
            };
            if b != from && !prev.contains_key(&b) {
                prev.insert(b, a);
                queue.push_back(b);
            }
        }
    }
    let mut out = vec![to];
    let mut cur = to;
    while cur != from {
        cur = *prev.get(&cur)?;
        out.push(cur);
    }
    out.pop();
    out.reverse();
    Some(out)
}

/// A new record of `to` related to record `r`, through relationships
/// that allow creating records (FileMaker's last portal row). Through
/// more than one relationship, each record on the way is the first
/// related one, or a new one when there is none (each pushed to `edits`
/// as new).
fn new_related(
    db: &mut Database,
    home: u32,
    r: usize,
    to: u32,
    edits: &mut Vec<Edit>,
) -> R<(u32, usize)> {
    // ponytail: 101 when a relationship does not allow creation, as for
    // a missing related record; FileMaker Server's code to verify.
    let path = hops(db, home, to).ok_or(RECORD_MISSING)?;
    let (mut at, mut x) = (home, r);
    for (i, &b) in path.iter().enumerate() {
        let t = db.table_of(b).ok_or(RECORD_MISSING)?.id;
        let last = i + 1 == path.len();
        let next = match db.related(at, x, b).first() {
            Some(&y) if !last => y,
            _ => {
                let y = db.new_related_record(at, x, b);
                denied(db)?;
                let y = y.ok_or(RECORD_MISSING)?;
                if !last {
                    edit_of(edits, t, y, true);
                }
                y
            }
        };
        if last {
            return Ok((t, next));
        }
        (at, x) = (b, next);
    }
    Err(RECORD_MISSING)
}

/// "Field cannot be modified" (201) for a calculation or summary field,
/// and for one with "Prohibit modification of value during data entry"
/// unless `prohibitmode` is `script`.
fn prohibited(db: &Database, table: u32, field: u32, user_mode: bool) -> R<()> {
    let locked = db
        .table(table)
        .and_then(|t| t.field(field))
        .is_some_and(|f| {
            matches!(f.kind, FieldKind::Calculated | FieldKind::Summary)
                || user_mode && f.def.prohibit_modification()
        });
    if locked {
        return Err(FIELD_LOCKED);
    }
    Ok(())
}

/// One record's changes: (table, index, made by this request, values).
type Edit = (u32, usize, bool, Vec<(u32, String)>);

fn edit_of(edits: &mut Vec<Edit>, t: u32, x: usize, new: bool) -> &mut Vec<(u32, String)> {
    let i = match edits.iter().position(|e| (e.0, e.1) == (t, x)) {
        Some(i) => i,
        None => {
            edits.push((t, x, new, Vec::new()));
            edits.len() - 1
        }
    };
    &mut edits[i].3
}

/// Writes a request into record `r` of the layout's table: `fieldData`
/// (the table's fields; related fields `Occurrence::Field`, into the
/// first related record, one made when there is none, or
/// `Occurrence::Field.recordId`; `deleteRelated` `"Occurrence.recordId"`
/// or a list of them), and `portalData` rows (with `recordId`, and
/// `modId` checked when given: that related record; without: a new
/// related record). Validation unless `options.entrymode` is `script`.
/// Fields must be on the layout. `created`: the record is this request's.
/// Returns the record's index after the deletions, and whether its own
/// fields were written.
fn write_record(
    db: &mut Database,
    sh: &Shape,
    r: usize,
    p: &Json,
    dates: u8,
    created: bool,
) -> R<(usize, bool)> {
    let main = record_id(db, sh.table, r).0;
    let fields = match p.get("fieldData") {
        Some(Json::Object(m)) => m.clone(),
        None | Some(Json::Null) => Map::new(),
        Some(Json::String(t)) if t.trim() == "{}" => Map::new(),
        Some(_) => return Err(BAD_PARAMETER),
    };
    // `options.prohibitmode` `user` (the default): fields set to "Prohibit
    // modification of value during data entry" refuse values, as for a
    // user; `script`: they take them, as Set Field does.
    let user_mode = !p
        .pointer("/options/prohibitmode")
        .map(text)
        .is_some_and(|m| m.eq_ignore_ascii_case("script"));
    let mut edits: Vec<Edit> = vec![(sh.table, r, created, Vec::new())];
    let mut delete: Vec<String> = Vec::new();
    let mut refs = Vec::new();
    for (k, v) in &fields {
        if k == "deleteRelated" {
            match v {
                Json::Array(a) => delete.extend(a.iter().map(text)),
                v => delete.push(text(v)),
            }
            continue;
        }
        // `Occurrence::Field.7`: the related record 7 (the older syntax).
        let (to, f, rep, id) = match field_ref(db, sh.home, k) {
            Ok((to, f, rep)) => (to, f, rep, None),
            Err(e) => {
                let (name, id) = k
                    .rsplit_once('.')
                    .filter(|(n, id)| n.contains("::") && id.parse::<u32>().is_ok())
                    .ok_or(e)?;
                let (to, f, rep) = field_ref(db, sh.home, name)?;
                (to, f, rep, Some(id))
            }
        };
        if !sh.shows(to, f) {
            return Err(FIELD_MISSING);
        }
        if to == sh.home && id.is_none() {
            prohibited(db, sh.table, f, user_mode)?;
            let s = stored(db, sh.table, f, v, dates);
            edits[0].3.push((engine::rep_key(f, rep), s));
        } else {
            refs.push((to, f, rep, id, v));
        }
    }
    // The record's own fields first: related records are found, or made,
    // through its keys as this request sets them.
    let mut written = !edits[0].3.is_empty();
    if written {
        db.set_values(sh.table, r, &std::mem::take(&mut edits[0].3));
        denied(db)?;
    }
    for (to, f, rep, id, v) in refs {
        let (t, x, new) = if let Some(id) = id {
            let (t, x) = related_record(db, sh.home, r, to, id)?;
            (t, x, false)
        } else {
            match db.related(sh.home, r, to).first() {
                Some(&x) => (db.table_of(to).ok_or(FIELD_MISSING)?.id, x, false),
                None => {
                    let (t, x) = new_related(db, sh.home, r, to, &mut edits)?;
                    (t, x, true)
                }
            }
        };
        prohibited(db, t, f, user_mode)?;
        let s = stored(db, t, f, v, dates);
        edit_of(&mut edits, t, x, new).push((engine::rep_key(f, rep), s));
    }
    match p.get("portalData") {
        None | Some(Json::Null) => {}
        Some(Json::Object(pd)) => {
            for (name, rows) in pd {
                let portal = sh
                    .portals
                    .iter()
                    .find(|x| x.called(name))
                    .ok_or(FIELD_MISSING)?;
                let Json::Array(rows) = rows else {
                    return Err(BAD_PARAMETER);
                };
                for row in rows {
                    let Json::Object(row) = row else {
                        return Err(BAD_PARAMETER);
                    };
                    // `recordId` and `modId`, also as `Occurrence::recordId`.
                    let is_meta = |k: &str, m: &str| k == m || k.ends_with(&format!("::{m}"));
                    let meta = |m: &str| {
                        row.iter()
                            .find(|(k, _)| is_meta(k, m))
                            .map(|(_, v)| text(v))
                            .filter(|v| !v.is_empty())
                    };
                    let (t, x, new) = match meta("recordId") {
                        Some(id) => {
                            let (t, x) = related_record(db, sh.home, r, portal.to, &id)?;
                            if let Some(m) = meta("modId")
                                && m.trim().parse::<u32>().ok() != Some(record_id(db, t, x).1)
                            {
                                return Err(MOD_ID);
                            }
                            (t, x, false)
                        }
                        None => {
                            let (t, x) = new_related(db, sh.home, r, portal.to, &mut edits)?;
                            (t, x, true)
                        }
                    };
                    let mut values = Vec::new();
                    for (k, v) in row {
                        if is_meta(k, "recordId") || is_meta(k, "modId") {
                            continue;
                        }
                        // Unqualified names are fields of the portal's table.
                        let home = if k.contains("::") { sh.home } else { portal.to };
                        let (to, f, rep) = field_ref(db, home, k)?;
                        if to != portal.to || !sh.shows(to, f) {
                            return Err(FIELD_MISSING);
                        }
                        prohibited(db, t, f, user_mode)?;
                        values.push((engine::rep_key(f, rep), stored(db, t, f, v, dates)));
                    }
                    edit_of(&mut edits, t, x, new).extend(values);
                }
            }
        }
        Some(_) => return Err(BAD_PARAMETER),
    }
    let script_mode = p
        .pointer("/options/entrymode")
        .map(text)
        .is_some_and(|m| m.eq_ignore_ascii_case("script"));
    // The record itself again, through another occurrence of its table.
    written |= !edits[0].3.is_empty();
    for (i, (t, x, new, values)) in edits.iter().enumerate() {
        // An empty `fieldData` leaves the layout's record alone (public
        // Claris documentation); its commit is the caller's.
        if values.is_empty() && !new && !(i == 0 && written) {
            continue;
        }
        db.set_values(*t, *x, values);
        denied(db)?;
        if !script_mode && let Some(bad) = db.validate(*t, *x).first() {
            return Err(bad.rule.code());
        }
        if i > 0 && !new {
            db.commit_record(*t, *x);
        }
    }
    for d in &delete {
        let r = record_index(db, sh.table, &main.to_string())?;
        let (name, id) = d.rsplit_once('.').ok_or(BAD_PARAMETER)?;
        let to = sh
            .portals
            .iter()
            .find(|x| x.name == name)
            .map(|x| x.to)
            .or_else(|| {
                db.occurrences
                    .iter()
                    .find(|o| o.name.eq_ignore_ascii_case(name))
                    .map(|o| o.id)
            })
            .ok_or(RECORD_MISSING)?;
        let (t, x) = related_record(db, sh.home, r, to, id)?;
        let gone = db.delete_record(t, x);
        denied(db)?;
        if gone.is_empty() {
            return Err(RECORD_DENIED);
        }
    }
    Ok((record_index(db, sh.table, &main.to_string())?, written))
}

/// An entry of the layout or script list, in list order.
enum Entry {
    Item(Json),
    Folder(String),
    End,
}

/// Folders nested as the Data API lists them: `{"name", "isFolder": true,
/// "<key>": [...]}`.
fn nest(entries: Vec<Entry>, key: &str) -> Vec<Json> {
    let mut stack: Vec<(String, Vec<Json>)> = vec![(String::new(), Vec::new())];
    let close = |stack: &mut Vec<(String, Vec<Json>)>| {
        if stack.len() > 1
            && let Some((name, items)) = stack.pop()
            && let Some(top) = stack.last_mut()
        {
            top.1
                .push(json!({"name": name, "isFolder": true, key: items}));
        }
    };
    for e in entries {
        match e {
            Entry::Item(j) => {
                if let Some(top) = stack.last_mut() {
                    top.1.push(j);
                }
            }
            Entry::Folder(n) => stack.push((n, Vec::new())),
            Entry::End => close(&mut stack),
        }
    }
    while stack.len() > 1 {
        close(&mut stack);
    }
    stack.pop().map(|x| x.1).unwrap_or_default()
}

fn layouts_list(db: &Database) -> Json {
    use fmp12::layouts::setup;
    let entries = db
        .layouts
        .iter()
        .filter_map(|l| {
            if l.flags & setup::FOLDER != 0 {
                Some(Entry::Folder(l.name.clone()))
            } else if l.flags & setup::FOLDER_END != 0 {
                Some(Entry::End)
            } else if l.is_layout() && db.layout_access(l.id) != fmp12::security::NO_ACCESS {
                Some(Entry::Item(json!({
                    "name": l.name,
                    "table": to_name(db, (l.table_occurrence & 0xFFF) as u32),
                })))
            } else {
                None
            }
        })
        .collect();
    json!({ "layouts": nest(entries, "folderLayoutNames") })
}

fn scripts_list(db: &Database, file: &fmp12::File) -> R<Json> {
    let mut list = fmp12::scripts::scripts(file).map_err(|_| UNSUPPORTED)?;
    // Folders and their ends stay: they hold the tree together.
    list.retain(|s| {
        s.is_folder() || s.options & 2 != 0 || db.script_access(s.id) != fmp12::security::NO_ACCESS
    });
    Ok(scripts_json(&list))
}

/// The script list nested by folders: a folder's end is an entry with
/// option bit 2 that is neither a folder nor a `-` separator.
fn scripts_json(list: &[fmp12::scripts::Script]) -> Json {
    let entries = list
        .iter()
        .filter_map(|s| {
            if s.is_folder() {
                Some(Entry::Folder(s.name.clone()))
            } else if s.name == "-" {
                None
            } else if s.options & 2 != 0 {
                Some(Entry::End)
            } else if s.name.is_empty() {
                None
            } else {
                Some(Entry::Item(json!({"name": s.name, "isFolder": false})))
            }
        })
        .collect();
    json!({ "scripts": nest(entries, "folderScriptNames") })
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
        "repetitionStart": n.first,
        "repetitionEnd": n.last,
    });
    if let Some(vl) = n
        .value_list
        .and_then(|id| db.value_lists.iter().find(|x| x.id == id))
    {
        m["valueList"] = json!(vl.name);
    }
    m
}

/// The records value list `vl` takes its values from: for a list from a
/// field, those the account may view, none when it may not read one of the
/// list's fields (what FileMaker Server gives then to verify).
fn list_records(db: &Database, vl: &fmp12::valuelists::ValueList) -> Vec<usize> {
    let fmp12::valuelists::Source::Field {
        to, field, second, ..
    } = &vl.source
    else {
        return Vec::new();
    };
    let Some(t) = db.table_of(*to) else {
        return Vec::new();
    };
    let hidden = |f: u32| db.field_access(t.id, f) == fmp12::security::NO_ACCESS;
    if hidden(*field) || second.is_some_and(|(_, f)| hidden(f)) {
        return Vec::new();
    }
    (0..t.records.len())
        .filter(|&r| viewable(db, t.id, r))
        .collect()
}

/// The values of `vl`, those of a list from a field only when one of
/// `recs` ([`list_records`]) holds them.
// ponytail: of values that differ only by case or accents the engine lists
// one; when that one is a hidden record's, the others are missing too.
fn list_values(db: &Database, vl: &fmp12::valuelists::ValueList, recs: &[usize]) -> Vec<String> {
    let mut out = db.value_list_values(vl.id);
    if let fmp12::valuelists::Source::Field { to, field, .. } = &vl.source
        && let Some(t) = db.table_of(*to)
        && recs.len() < t.records.len()
    {
        let seen: std::collections::BTreeSet<String> = recs
            .iter()
            .map(|&r| db.value(t.id, r, *field).to_text())
            .collect();
        out.retain(|v| seen.contains(v));
    }
    out
}

/// A value list's entries, `(value, displayValue)`: for a list that also
/// shows a second field, the second field's value when the list shows
/// only that, else both, space-separated (the exact form FileMaker Server
/// gives to verify); the value itself for other lists.
fn value_list_entries(db: &Database, vl: &fmp12::valuelists::ValueList) -> Vec<(String, String)> {
    let mut recs = list_records(db, vl);
    let plain = || {
        list_values(db, vl, &recs)
            .into_iter()
            .map(|v| (v.clone(), v))
            .collect()
    };
    let fmp12::valuelists::Source::Field {
        to,
        field,
        second: Some((_, second)),
        second_only,
        sort_by_second,
        related_from: None,
        // ponytail: the sort by the second field below follows the field's
        // language, not the list's own ("Re-sort values based on").
        resort: _,
    } = &vl.source
    else {
        return plain();
    };
    let Some(t) = db.table_of(*to) else {
        return plain();
    };
    let shown = |v: &str, s: String| {
        if *second_only || s.is_empty() {
            s
        } else {
            format!("{v} {s}")
        }
    };
    if !*second_only && !*sort_by_second {
        // One entry per first value: its second from the first record
        // holding it, as BaseCraft's value lists read it.
        let mut seconds: BTreeMap<String, String> = BTreeMap::new();
        for &r in &recs {
            let v = db.value(t.id, r, *field).to_text();
            if !v.is_empty() && !seconds.contains_key(&v) {
                seconds.insert(v, db.value(t.id, r, *second).to_text());
            }
        }
        return list_values(db, vl, &recs)
            .into_iter()
            .map(|v| {
                let d = seconds.get(&v).cloned().unwrap_or_default();
                let d = shown(&v, d);
                (v, d)
            })
            .collect();
    }
    // Sorted by the second field: one entry per second value, in its
    // order, with the first value of the first record holding it.
    // ponytail: grouped by text, not by typed value as the list's own sort.
    engine::sort(db, t.id, &mut recs, &[(*second, engine::Order::Ascending)]);
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for r in recs {
        let s = db.value(t.id, r, *second).to_text();
        if s.is_empty() || !seen.insert(s.clone()) {
            continue;
        }
        let v = db.value(t.id, r, *field).to_text();
        let d = shown(&v, s);
        out.push((v, d));
    }
    out
}

/// The account may use value list `id`.
fn list_access(db: &Database, id: u32) -> bool {
    db.session()
        .is_none_or(|s| s.privileges().value_list(id) != fmp12::security::NO_ACCESS)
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
            && list_access(db, id)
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
            let values: Vec<Json> = value_list_entries(db, vl)
                .into_iter()
                .map(|(v, d)| json!({"value": v, "displayValue": d}))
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
    form_part(content_type, body, "upload")
}

/// Part `want` of a `multipart/form-data` body: its file name (empty
/// if none) and content.
pub(crate) fn form_part<'b>(
    content_type: &str,
    body: &'b [u8],
    want: &str,
) -> Option<(String, &'b [u8])> {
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
        // No closing boundary: the body was cut short.
        let end = find(part, &delim)?;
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
        if attr("name").as_deref() == Some(want) {
            return Some((attr("filename").unwrap_or_default(), data));
        }
    }
    None
}

/// A client's file name as a container keeps it: no folders, nothing
/// that could leave the external storage folder.
pub(crate) fn safe_name(name: &str) -> String {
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

pub(crate) fn base_url(req: &Req) -> String {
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

/// The scripts of a write, after it: `script.presort`, then `script`
/// (public Claris documentation).
fn after(
    sc: &mut Scripts,
    db: &mut Database,
    file: &scripts::Opened,
    sh: &Shape,
    mut found: Vec<usize>,
) -> R<()> {
    sc.run_on(db, file, "presort", sh, &mut found)?;
    sc.run(db, file, "", sh, &found).map(|_| ())
}

/// The calls of a logged-in session under `/databases/{db}/`.
fn call(cfg: &Config, req: &Req, token: &str, s: &Session, rest: &[&str], p: &Json) -> Reply {
    let cx = Cx {
        state: &cfg.data_api,
        token,
        file: &s.file,
        base: base_url(req),
        dates: match date_formats(p) {
            Ok(d) => d,
            Err(c) => return fail(c),
        },
    };
    let done = |r: R<(u32, Json)>| match r {
        Ok((code, response)) => reply(status(code), code, response),
        Err(c) => fail(c),
    };
    let ok = |r: R<Json>| done(r.map(|j| (0, j)));
    match (req.method, rest) {
        ("GET", ["layouts"]) => ok(run(cfg, s, |db, _| Ok(layouts_list(db)))),
        ("GET", ["scripts"]) => ok(run(cfg, s, |db, file| scripts_list(db, file))),
        ("GET", ["layouts", l] | ["layouts", l, "metadata"]) => {
            ok(run(cfg, s, |db, _| Ok(metadata(db, &shape(db, l)?))))
        }
        ("GET", ["layouts", l, "records"]) => done(run(cfg, s, |db, file| {
            let sh = readable(db, l)?;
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
            let sh = readable(db, l)?;
            let mut sc = Scripts::new(p);
            let r = open_record(db, sh.table, id)?;
            sc.run(db, file, "prerequest", &sh, &[r])?;
            let r = record_index(db, sh.table, id)?;
            let (code, j) = page(&cx, db, file, &sh, Ok(vec![r]), p, &mut sc)?;
            Ok((code, sc.into(j)))
        })),
        ("POST", ["layouts", l, "_find"]) => done(run(cfg, s, |db, file| {
            let sh = readable(db, l)?;
            let mut sc = Scripts::new(p);
            sc.run(db, file, "prerequest", &sh, &[])?;
            let reqs = requests(db, &sh, p, cx.dates)?;
            // Records the account may not view are no match: any other
            // answer would tell their values.
            let found = engine::find_from(db, sh.home, &reqs)
                .map_err(|e| u32::from(e.code()))
                .and_then(|mut v| {
                    v.retain(|&r| viewable(db, sh.table, r));
                    if v.is_empty() { Err(NO_MATCH) } else { Ok(v) }
                });
            let (code, j) = page(&cx, db, file, &sh, found, p, &mut sc)?;
            Ok((code, sc.into(j)))
        })),
        ("POST", ["layouts", l, "records"]) => ok(run(cfg, s, |db, file| {
            let sh = editable(db, l)?;
            let mut sc = Scripts::new(p);
            sc.run(db, file, "prerequest", &sh, &[])?;
            let r = db.new_record(sh.table);
            denied(db)?;
            let r = r.ok_or(RECORD_DENIED)?;
            let (r, _) = write_record(db, &sh, r, p, cx.dates, true)?;
            let (id, m) = record_id(db, sh.table, r);
            after(&mut sc, db, file, &sh, vec![r])?;
            Ok(sc.into(json!({"recordId": id.to_string(), "modId": m.to_string()})))
        })),
        ("PATCH", ["layouts", l, "records", id]) => ok(run(cfg, s, |db, file| {
            let sh = editable(db, l)?;
            let mut sc = Scripts::new(p);
            let r = open_record(db, sh.table, id)?;
            sc.run(db, file, "prerequest", &sh, &[r])?;
            let r = record_index(db, sh.table, id)?;
            check_mod_id(db, sh.table, r, p)?;
            let (r, written) = write_record(db, &sh, r, p, cx.dates, false)?;
            if written {
                db.commit_record(sh.table, r);
            }
            let m = record_id(db, sh.table, r).1;
            after(&mut sc, db, file, &sh, vec![r])?;
            Ok(sc.into(json!({"modId": m.to_string()})))
        })),
        ("POST", ["layouts", l, "records", id]) => ok(run(cfg, s, |db, file| {
            let sh = editable(db, l)?;
            let mut sc = Scripts::new(p);
            let r = open_record(db, sh.table, id)?;
            sc.run(db, file, "prerequest", &sh, &[r])?;
            let r = record_index(db, sh.table, id)?;
            let n = db.duplicate_record(sh.table, r);
            denied(db)?;
            let n = n.ok_or(RECORD_DENIED)?;
            let (nid, m) = record_id(db, sh.table, n);
            after(&mut sc, db, file, &sh, vec![n])?;
            Ok(sc.into(json!({"recordId": nid.to_string(), "modId": m.to_string()})))
        })),
        ("DELETE", ["layouts", l, "records", id]) => ok(run(cfg, s, |db, file| {
            let sh = editable(db, l)?;
            let mut sc = Scripts::new(p);
            let r = open_record(db, sh.table, id)?;
            sc.run(db, file, "prerequest", &sh, &[r])?;
            let r = record_index(db, sh.table, id)?;
            let gone = db.delete_record(sh.table, r);
            denied(db)?;
            if gone.is_empty() {
                return Err(RECORD_DENIED);
            }
            after(&mut sc, db, file, &sh, Vec::new())?;
            Ok(sc.into(json!({})))
        })),
        ("POST", ["layouts", l, "records", id, "containers", field, rep @ ..])
            if rep.len() <= 1 =>
        {
            let rep = match rep.first().map(|r| r.parse::<u32>()) {
                None => None,
                Some(Ok(r)) if r >= 1 => Some(r),
                _ => return fail(BAD_PARAMETER),
            };
            let Some((name, data)) =
                upload_part(req.header("Content-Type").unwrap_or(""), req.body)
            else {
                return fail(BAD_PARAMETER);
            };
            let name = safe_name(&name);
            let dir = cfg.host.by_name(&s.file).and_then(|f| {
                f.lock_store()
                    .ok()
                    .map(|st| crate::containers::hosting_dir(&st.path))
            });
            ok(run(cfg, s, |db, _| {
                let sh = editable(db, l)?;
                let r = open_record(db, sh.table, id)?;
                check_mod_id(db, sh.table, r, p)?;
                let (to, f, named) = field_ref(db, sh.home, field)?;
                let rep = rep.unwrap_or(named);
                let fits = db
                    .table(sh.table)
                    .and_then(|t| t.field(f))
                    .is_some_and(|x| {
                        x.data_type == DataType::Container && rep <= engine::repetitions(x)
                    });
                if to != sh.home || !sh.shows(to, f) || !fits {
                    return Err(FIELD_MISSING);
                }
                prohibited(db, sh.table, f, true)?;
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
            let id = script_id(db, &eng, name)?;
            let param = p.get("script.param").map(text).unwrap_or_default();
            let mut w = Window::new(db, sh.id);
            w.found = (0..db.table(sh.table).map_or(0, |t| t.records.len())).collect();
            w.current = 0;
            let (o, _) = scripts::perform(db, &mut eng, w, id, &param)?;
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
                        Some(f) if f.def.global() && rep <= engine::repetitions(f) => (t.id, f.id),
                        _ => return Err(FIELD_MISSING),
                    };
                    prohibited(db, tid, f, false)?;
                    if db.field_access(tid, f) != fmp12::security::MODIFIABLE {
                        return Err(FIELD_LOCKED);
                    }
                    let st = stored(db, tid, f, v, date_formats(p)?);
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

pub(crate) fn content_type(name: &str) -> &'static str {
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
        .lock_store()
        .map(|st| crate::containers::hosting_dir(&st.path))
    else {
        return missing;
    };
    let (f, rep) = engine::split_rep_key(key);
    let value = scripts::transact(hosted, s.owner, &s.account, &s.password, |db, _| {
        let r = db
            .table(table)
            .and_then(|t| t.records.iter().position(|x| x.id == record))
            .filter(|&r| db.can_see(table, r, f))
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
        assert_eq!(us_dates(DateOrder::Ymd, "2029/1/20"), "1/20/2029");
        assert_eq!(
            us_dates(DateOrder::Ymd, "2026-03-04T10:05:00"),
            "3/4/2026 10:05:00"
        );
        assert_eq!(
            us_dates(DateOrder::Dmy, ">=04.03.2026...05.03.2026"),
            ">=3/4/2026...3/5/2026"
        );
        assert_eq!(us_dates(DateOrder::Ymd, "1.5 or 12"), "1.5 or 12");
        let e = |n: &str| Entry::Item(json!(n));
        let tree = nest(
            vec![
                e("a"),
                Entry::Folder("F".into()),
                e("b"),
                Entry::Folder("G".into()),
                e("c"),
                Entry::End,
                Entry::End,
                e("d"),
            ],
            "k",
        );
        assert_eq!(
            json!(tree),
            json!(["a", {"name": "F", "isFolder": true, "k": ["b",
                {"name": "G", "isFolder": true, "k": ["c"]}]}, "d"])
        );
        assert_eq!(us_time(13 * 3600 + 5 * 60 + 9), "13:05:09");
        assert_eq!(
            loggable("/fmi/data/vLatest/databases/T/sessions/abcdef0123456789"),
            "/fmi/data/vLatest/databases/T/sessions/abcdef…"
        );
        // Queries hold values and script parameters.
        assert_eq!(
            loggable("/fmi/odata/v4/T/Contacts?$filter=Name%20eq%20'Ada'"),
            "/fmi/odata/v4/T/Contacts"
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
    fn repetitions_shown() {
        assert_eq!(shown(1, 0, 1), (1, 1));
        assert_eq!(shown(1, 3, 3), (1, 3));
        assert_eq!(shown(2, 5, 3), (2, 3));
        assert_eq!(shown(0, 1, 3), (1, 1));
        assert_eq!(shown(9, 1, 3), (3, 3));
        let n = Named {
            name: "Tags".into(),
            to: 1,
            field: 1,
            display: 0,
            value_list: None,
            first: 2,
            last: 3,
        };
        let keys: Vec<_> = n.keys().collect();
        assert_eq!(keys, [("Tags(2)".into(), 2), ("Tags(3)".into(), 3)]);
        let n = Named { first: 1, ..n };
        assert_eq!(n.keys().next(), Some(("Tags".into(), 1)));
    }

    #[test]
    fn script_folders() {
        let s = |name: &str, options: u64| fmp12::scripts::Script {
            id: 0,
            name: name.into(),
            options,
            steps: Vec::new(),
        };
        // A folder, its end (option 2, any name), a separator, scripts.
        let list = [
            s("F", 9),
            s("a", 8),
            s("-", 2),
            s("", 2),
            s("b", 8),
            s("-", 2),
            s("c", 8),
        ];
        let item = |n: &str| json!({"name": n, "isFolder": false});
        assert_eq!(
            scripts_json(&list)["scripts"],
            json!([{"name": "F", "isFolder": true, "folderScriptNames": [item("a")]},
                   item("b"), item("c")])
        );
    }

    #[test]
    fn multipart() {
        let body = b"--XyZ\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\nno\r\n--XyZ\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--XyZ--\r\n";
        let (n, d) = upload_part("multipart/form-data; boundary=XyZ", body).unwrap_or_default();
        assert_eq!((n.as_str(), d), ("a.txt", &b"hello"[..]));
    }
}
