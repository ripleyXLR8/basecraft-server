//! The FileMaker OData v4 API (API-02, docs/protocol/odata.md) on the
//! HTTPS port: `/fmi/odata/v4/…`. Every request carries the Basic
//! credentials of an account whose privilege set has `fmodata`; it runs on
//! the hosted file's shared database as that account, like a Data API call
//! (`dataapi::run`), so changes are saved and announced to FileMaker Pro
//! clients. Entity sets are the file's table occurrences, navigation
//! properties the relationships between them.

use std::cmp::Ordering;
use std::time::Instant;

use calc::Value;
use engine::Database;
use fmp12::schema::DataType;
use script::Window;
use serde_json::{Map, Value as Json, json};

use crate::dataapi::{self, Reply, Req, Session};
use crate::hosting::FileState;
use crate::{Config, scripts};

type R<T> = Result<T, u32>;

const UNSUPPORTED: u32 = 3;
const NO_PRIVILEGE: u32 = 9;
const RECORD_MISSING: u32 = 101;
const FIELD_MISSING: u32 = 102;
const SCRIPT_MISSING: u32 = 104;
const TABLE_MISSING: u32 = 106;
const RECORD_DENIED: u32 = 200;
const BAD_LOGIN: u32 = 212;
const NO_FILE: u32 = 802;
const BAD_PARAMETER: u32 = 960;
/// Deepest nesting taken in `$filter` and `$expand`: deeper is refused
/// rather than run out of stack.
const MAX_DEPTH: usize = 100;

/// Pseudo field ids of the record id and its modification count.
const ROWID: u32 = u32::MAX;
const ROWMODID: u32 = u32::MAX - 1;

const BATCH: &str = "batchresponse_basecraft";
const CHANGESET: &str = "changesetresponse_basecraft";

fn body(status: u16, content_type: &'static str, body: Vec<u8>) -> Reply {
    Reply {
        status,
        content_type,
        headers: vec![("OData-Version", "4.0".into())],
        body,
    }
}

fn ok_json(status: u16, j: Json) -> Reply {
    body(
        status,
        "application/json; charset=utf-8",
        j.to_string().into_bytes(),
    )
}

/// An OData error object carrying FileMaker's error code.
fn error(code: u32) -> Reply {
    let status = match code {
        BAD_LOGIN => 401,
        NO_PRIVILEGE | RECORD_DENIED | 201 => 403,
        UNSUPPORTED | RECORD_MISSING | SCRIPT_MISSING | TABLE_MISSING | NO_FILE => 404,
        FIELD_MISSING | BAD_PARAMETER | 500..=509 => 400,
        301 => 409,
        _ => 500,
    };
    let mut r = ok_json(
        status,
        json!({"error": {"code": code.to_string(), "message": dataapi::message(code)}}),
    );
    if status == 401 {
        r.headers
            .push(("WWW-Authenticate", "Basic realm=\"FileMaker OData\"".into()));
    }
    r
}

/// Answers a request under `/fmi/odata/`.
pub fn handle(cfg: &Config, req: &Req) -> Reply {
    let (path, query) = req.target.split_once('?').unwrap_or((req.target, ""));
    let seg: Option<Vec<String>> = path
        .split('/')
        .filter(|s| !s.is_empty())
        .map(|s| dataapi::percent_decode(s, false))
        .collect();
    let Some(seg) = seg else {
        return error(BAD_PARAMETER);
    };
    let seg: Vec<&str> = seg.iter().map(String::as_str).collect();
    let ["fmi", "odata", "v4", rest @ ..] = seg.as_slice() else {
        return error(UNSUPPORTED);
    };
    let base = format!("{}/fmi/odata/v4", dataapi::base_url(req));
    let Some((db, rest)) = rest.split_first() else {
        return databases(cfg, req, &base);
    };
    let s = match auth(cfg, req, db) {
        Ok(s) => s,
        Err(c) => return error(c),
    };
    let root = format!("{base}/{}", db.replace(' ', "%20"));
    let pairs = query.split('&').filter(|p| !p.is_empty()).filter_map(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        Some((
            dataapi::percent_decode(k, false)?,
            dataapi::percent_decode(v, false)?,
        ))
    });
    let opts = match Opts::parse(pairs) {
        Ok(o) => o,
        Err(c) => return error(c),
    };
    let r = match (req.method, rest) {
        ("GET", []) => dataapi::run(cfg, &s, |db, _| Ok(service(db, &root))),
        ("GET", ["$metadata"]) => {
            let ns = dataapi::stem(db).to_string();
            dataapi::run(cfg, &s, |d, _| Ok(metadata(d, &ns)))
        }
        ("POST", ["$batch"]) => Ok(batch(cfg, req, path)),
        ("POST", [name]) if name.starts_with("Script.") => {
            run_script(cfg, &s, &name["Script.".len()..], req.body)
        }
        (_, [set, more @ ..]) => {
            let dir = cfg.host.by_name(&s.file).and_then(|f| {
                f.store
                    .lock()
                    .ok()
                    .map(|st| crate::containers::hosting_dir(&st.path))
            });
            let x = Call {
                root: &root,
                req,
                opts: &opts,
                dir,
            };
            dataapi::run(cfg, &s, |db, _| x.entity_path(db, set, more))
        }
        _ => Err(UNSUPPORTED),
    };
    r.unwrap_or_else(error)
}

/// The session of a request: Basic credentials of an account of `db`
/// whose privilege set has `fmodata`. Each request logs in again: OData
/// clients send their credentials every time.
fn auth(cfg: &Config, req: &Req, db: &str) -> R<Session> {
    let (account, password) = dataapi::basic(req).ok_or(BAD_LOGIN)?;
    let file = dataapi::login_with(cfg, db, &account, &password, "fmodata").map_err(|c| {
        eprintln!("odata: login of {account:?} to {db:?} refused ({c})");
        // An unknown file or one without `fmodata` refuses the login.
        if c == NO_PRIVILEGE { c } else { BAD_LOGIN }
    })?;
    Ok(Session {
        file,
        account,
        password,
        owner: crate::perform::new_owner(),
        last: Instant::now(),
        globals: Vec::new(),
    })
}

/// `GET /fmi/odata/v4`: the open files the credentials can log in to.
fn databases(cfg: &Config, req: &Req, base: &str) -> Reply {
    let Some((a, p)) = dataapi::basic(req) else {
        return error(BAD_LOGIN);
    };
    let value: Vec<Json> = cfg
        .host
        .files
        .iter()
        .filter(|f| f.state() == FileState::Open)
        .filter(|f| {
            cfg.host.list_all_files || dataapi::login_with(cfg, &f.name, &a, &p, "fmodata").is_ok()
        })
        .map(|f| {
            let n = dataapi::stem(&f.name);
            json!({"name": n, "kind": "EntityContainer", "url": n})
        })
        .collect();
    ok_json(
        200,
        json!({"@odata.context": format!("{base}/$metadata"), "value": value}),
    )
}

/// A table occurrence as an entity set.
struct Set {
    to: u32,
    table: u32,
    name: String,
}

fn sets(db: &Database) -> Vec<Set> {
    db.occurrences
        .iter()
        .filter_map(|o| {
            Some(Set {
                to: o.id,
                table: db.table_of(o.id)?.id,
                name: o.name.clone(),
            })
        })
        .collect()
}

fn set_named(db: &Database, name: &str) -> R<Set> {
    sets(db)
        .into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(name))
        .ok_or(TABLE_MISSING)
}

/// The occurrences one relationship away from `to`: its navigation
/// properties.
fn navigation(db: &Database, to: u32) -> Vec<Set> {
    let mut out: Vec<Set> = Vec::new();
    for r in &db.relationships {
        let other = match (r.left == to, r.right == to) {
            (true, false) => r.right,
            (false, true) => r.left,
            _ => continue,
        };
        if out.iter().any(|s| s.to == other) {
            continue;
        }
        if let Some(s) = sets(db).into_iter().find(|s| s.to == other) {
            out.push(s);
        }
    }
    out
}

/// The entity key: the first field validated "unique" and "not empty",
/// else the record id (`ROWID`).
fn key_field(db: &Database, table: u32) -> u32 {
    db.table(table)
        .and_then(|t| {
            t.fields.iter().find(|f| {
                let v = f.def.validation();
                v.unique && v.not_empty && !f.def.global()
            })
        })
        .map_or(ROWID, |f| f.id)
}

/// A field of `table` by name (`ROWID`, `ROWMODID` included); a name may
/// be in double quotes.
fn field_id(db: &Database, table: u32, name: &str) -> R<u32> {
    let name = name
        .strip_prefix('"')
        .and_then(|n| n.strip_suffix('"'))
        .unwrap_or(name);
    if name.eq_ignore_ascii_case("ROWID") {
        return Ok(ROWID);
    }
    if name.eq_ignore_ascii_case("ROWMODID") {
        return Ok(ROWMODID);
    }
    db.table(table)
        .and_then(|t| t.field_by_name(name))
        .map(|f| f.id)
        .ok_or(FIELD_MISSING)
}

fn data_type(db: &Database, table: u32, f: u32) -> DataType {
    db.table(table)
        .and_then(|t| t.field(f))
        .map_or(DataType::Number, |f| f.data_type)
}

fn edm(dt: DataType) -> &'static str {
    match dt {
        DataType::Number => "Edm.Decimal",
        DataType::Date => "Edm.Date",
        DataType::Time => "Edm.TimeOfDay",
        DataType::Timestamp => "Edm.DateTimeOffset",
        DataType::Container => "Edm.Stream",
        _ => "Edm.String",
    }
}

fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// `GET /{db}`: the service document.
fn service(db: &Database, root: &str) -> Reply {
    let value: Vec<Json> = sets(db)
        .iter()
        .map(|s| json!({"name": s.name, "kind": "EntitySet", "url": s.name}))
        .collect();
    ok_json(
        200,
        json!({"@odata.context": format!("{root}/$metadata"), "value": value}),
    )
}

/// `GET /{db}/$metadata`: the CSDL of every entity set.
fn metadata(db: &Database, ns: &str) -> Reply {
    let ns = xml(ns);
    let mut types = String::new();
    let mut container = String::new();
    for s in sets(db) {
        let Some(t) = db.table(s.table) else { continue };
        let name = xml(&s.name);
        let key = key_field(db, s.table);
        let key_name = t.field(key).map_or("ROWID".to_string(), |f| xml(&f.name));
        types.push_str(&format!(
            "<EntityType Name=\"{name}\"><Key><PropertyRef Name=\"{key_name}\"/></Key>"
        ));
        for f in &t.fields {
            let null = if f.id == key {
                " Nullable=\"false\""
            } else {
                ""
            };
            types.push_str(&format!(
                "<Property Name=\"{}\" Type=\"{}\"{null}/>",
                xml(&f.name),
                edm(f.data_type)
            ));
        }
        let rowid_null = if key == ROWID {
            " Nullable=\"false\""
        } else {
            ""
        };
        types.push_str(&format!(
            "<Property Name=\"ROWID\" Type=\"Edm.Decimal\"{rowid_null}/><Property Name=\"ROWMODID\" Type=\"Edm.Decimal\"/>"
        ));
        let nav = navigation(db, s.to);
        for n in &nav {
            types.push_str(&format!(
                "<NavigationProperty Name=\"{0}\" Type=\"Collection({ns}.{0})\"/>",
                xml(&n.name)
            ));
        }
        types.push_str("</EntityType>");
        container.push_str(&format!(
            "<EntitySet Name=\"{name}\" EntityType=\"{ns}.{name}\">"
        ));
        for n in &nav {
            container.push_str(&format!(
                "<NavigationPropertyBinding Path=\"{0}\" Target=\"{0}\"/>",
                xml(&n.name)
            ));
        }
        container.push_str("</EntitySet>");
    }
    let doc = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<edmx:Edmx Version=\"4.0\" xmlns:edmx=\"http://docs.oasis-open.org/odata/ns/edmx\"><edmx:DataServices><Schema Namespace=\"{ns}\" xmlns=\"http://docs.oasis-open.org/odata/ns/edm\">{types}<EntityContainer Name=\"{ns}\">{container}</EntityContainer></Schema></edmx:DataServices></edmx:Edmx>"
    );
    body(200, "application/xml; charset=utf-8", doc.into_bytes())
}

/// A value as `$filter` compares it.
#[derive(Debug, Clone, PartialEq)]
enum Lit {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
}

impl Lit {
    fn of(j: &Json) -> Lit {
        match j {
            Json::Null => Lit::Null,
            Json::Bool(b) => Lit::Bool(*b),
            Json::Number(n) => n.as_f64().map_or(Lit::Null, Lit::Num),
            Json::String(s) => Lit::Str(s.clone()),
            j => Lit::Str(j.to_string()),
        }
    }

    fn text(&self) -> Option<String> {
        match self {
            Lit::Str(s) => Some(s.clone()),
            Lit::Num(n) => Some(n.to_string()),
            Lit::Bool(b) => Some(b.to_string()),
            Lit::Null => None,
        }
    }
}

fn compare(a: &Lit, b: &Lit) -> Option<Ordering> {
    match (a, b) {
        (Lit::Num(x), Lit::Num(y)) => x.partial_cmp(y),
        (Lit::Str(x), Lit::Str(y)) => Some(x.cmp(y)),
        (Lit::Bool(x), Lit::Bool(y)) => Some(x.cmp(y)),
        (Lit::Num(x), Lit::Str(y)) => x.partial_cmp(&y.trim().parse().ok()?),
        (Lit::Str(x), Lit::Num(y)) => x.trim().parse::<f64>().ok()?.partial_cmp(y),
        _ => None,
    }
}

fn two(n: i64) -> String {
    format!("{n:02}")
}

fn iso_date(day: i64) -> String {
    let (y, m, d) = calc::value::civil(day);
    format!("{y:04}-{}-{}", two(m), two(d))
}

fn iso_time(secs: i64) -> String {
    let s = secs.max(0);
    format!("{}:{}:{}", two(s / 3600), two(s / 60 % 60), two(s % 60))
}

/// A field's value as OData writes it: numbers as JSON numbers, dates,
/// times and timestamps in ISO 8601, containers as their file name, empty
/// values as `null`; record id and modification count as numbers.
fn prop(db: &Database, table: u32, r: usize, f: u32) -> Json {
    if f == ROWID || f == ROWMODID {
        let rec = db.table(table).and_then(|t| t.records.get(r));
        return rec.map_or(Json::Null, |x| {
            json!(if f == ROWID { x.id } else { x.modifications })
        });
    }
    let dt = data_type(db, table, f);
    match db.value_rep(table, r, f, 1) {
        Value::Container(c) if c.name.is_empty() && c.path.is_empty() && c.data.is_empty() => {
            Json::Null
        }
        Value::Container(c) => Json::String(c.name),
        Value::Date(d) => Json::String(iso_date(d)),
        Value::Time(t) => Json::String(iso_time(calc::num::floor_stored(&t).unwrap_or(0))),
        Value::Timestamp(t) => {
            let secs = calc::num::floor_stored(&t).unwrap_or(0).rem_euclid(86_400);
            Json::String(format!(
                "{}T{}Z",
                iso_date(calc::value::ts_date(&t)),
                iso_time(secs)
            ))
        }
        v => {
            let t = v.to_text();
            if t.is_empty() {
                Json::Null
            } else if dt == DataType::Number {
                match serde_json::from_str::<Json>(t.trim()) {
                    Ok(n @ Json::Number(_)) => n,
                    _ => Json::String(t),
                }
            } else {
                Json::String(t)
            }
        }
    }
}

// ---- $filter ----

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Open,
    Close,
    Comma,
    /// `'text'`
    Str(String),
    /// `"Field name"`
    Name(String),
    Word(String),
}

fn tokens(s: &str) -> R<Vec<Tok>> {
    let mut out = Vec::new();
    let mut it = s.chars().peekable();
    while let Some(&c) = it.peek() {
        match c {
            c if c.is_whitespace() => {
                it.next();
            }
            '(' | ')' | ',' => {
                it.next();
                out.push(match c {
                    '(' => Tok::Open,
                    ')' => Tok::Close,
                    _ => Tok::Comma,
                });
            }
            '\'' | '"' => {
                it.next();
                let mut t = String::new();
                loop {
                    match it.next() {
                        // `''` inside a string is one quote.
                        Some(q) if q == c && it.peek() == Some(&c) && c == '\'' => {
                            it.next();
                            t.push(q);
                        }
                        Some(q) if q == c => break,
                        Some(x) => t.push(x),
                        None => return Err(BAD_PARAMETER),
                    }
                }
                out.push(if c == '\'' { Tok::Str(t) } else { Tok::Name(t) });
            }
            _ => {
                let mut w = String::new();
                while let Some(&x) = it.peek() {
                    if x.is_whitespace() || "(),'\"".contains(x) {
                        break;
                    }
                    w.push(x);
                    it.next();
                }
                out.push(Tok::Word(w));
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    And,
    Or,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Lit(Lit),
    Prop(u32),
    Not(Box<Expr>),
    Bin(Op, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
}

const FUNCTIONS: [&str; 7] = [
    "contains",
    "startswith",
    "endswith",
    "tolower",
    "toupper",
    "trim",
    "length",
];

/// A literal as written in a URL: `null`, `true`, numbers; dates, times
/// and timestamps are kept as their ISO text (fields give theirs so).
fn word_lit(w: &str) -> Option<Lit> {
    match w {
        "null" => return Some(Lit::Null),
        "true" => return Some(Lit::Bool(true)),
        "false" => return Some(Lit::Bool(false)),
        _ => {}
    }
    if let Ok(n) = w.parse::<f64>() {
        return Some(Lit::Num(n));
    }
    let first = w.chars().next()?;
    if first.is_ascii_digit() && w.contains(['-', ':']) {
        let mut s = w.to_string();
        // Timestamps are written in UTC with `Z`; an offset-free one is
        // taken as written.
        if s.contains('T')
            && !s.ends_with('Z')
            && !s.get(11..).is_some_and(|t| t.contains(['+', '-']))
        {
            s.push('Z');
        }
        return Some(Lit::Str(s));
    }
    None
}

struct Parser<'a> {
    toks: Vec<Tok>,
    at: usize,
    depth: usize,
    field: &'a dyn Fn(&str) -> R<u32>,
}

impl Parser<'_> {
    fn peek_word(&self) -> Option<&str> {
        match self.toks.get(self.at) {
            Some(Tok::Word(w)) => Some(w.as_str()),
            _ => None,
        }
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.at).cloned();
        self.at += 1;
        t
    }

    fn or(&mut self) -> R<Expr> {
        let mut e = self.and()?;
        while self.peek_word() == Some("or") {
            self.at += 1;
            e = Expr::Bin(Op::Or, Box::new(e), Box::new(self.and()?));
        }
        Ok(e)
    }

    fn and(&mut self) -> R<Expr> {
        let mut e = self.not()?;
        while self.peek_word() == Some("and") {
            self.at += 1;
            e = Expr::Bin(Op::And, Box::new(e), Box::new(self.not()?));
        }
        Ok(e)
    }

    /// Every nesting (`not`, parentheses, function arguments) passes here.
    fn not(&mut self) -> R<Expr> {
        self.depth += 1;
        let e = if self.depth > MAX_DEPTH {
            Err(BAD_PARAMETER)
        } else {
            self.not_at()
        };
        self.depth -= 1;
        e
    }

    fn not_at(&mut self) -> R<Expr> {
        if self.peek_word() == Some("not") {
            self.at += 1;
            return Ok(Expr::Not(Box::new(self.not()?)));
        }
        let left = self.primary()?;
        let op = match self.peek_word() {
            Some("eq") => Op::Eq,
            Some("ne") => Op::Ne,
            Some("gt") => Op::Gt,
            Some("ge") => Op::Ge,
            Some("lt") => Op::Lt,
            Some("le") => Op::Le,
            _ => return Ok(left),
        };
        self.at += 1;
        Ok(Expr::Bin(op, Box::new(left), Box::new(self.primary()?)))
    }

    fn primary(&mut self) -> R<Expr> {
        match self.next().ok_or(BAD_PARAMETER)? {
            Tok::Open => {
                let e = self.or()?;
                match self.next() {
                    Some(Tok::Close) => Ok(e),
                    _ => Err(BAD_PARAMETER),
                }
            }
            Tok::Str(s) => Ok(Expr::Lit(Lit::Str(s))),
            Tok::Name(n) => Ok(Expr::Prop((self.field)(&n)?)),
            Tok::Word(w) if self.toks.get(self.at) == Some(&Tok::Open) => {
                let f = w.to_ascii_lowercase();
                if !FUNCTIONS.contains(&f.as_str()) {
                    return Err(BAD_PARAMETER);
                }
                self.at += 1;
                let mut args = vec![self.or()?];
                loop {
                    match self.next() {
                        Some(Tok::Comma) => args.push(self.or()?),
                        Some(Tok::Close) => break,
                        _ => return Err(BAD_PARAMETER),
                    }
                }
                let want = if f.ends_with("with") || f == "contains" {
                    2
                } else {
                    1
                };
                if args.len() != want {
                    return Err(BAD_PARAMETER);
                }
                Ok(Expr::Call(f, args))
            }
            Tok::Word(w) => match word_lit(&w) {
                Some(l) => Ok(Expr::Lit(l)),
                None => Ok(Expr::Prop((self.field)(&w)?)),
            },
            _ => Err(BAD_PARAMETER),
        }
    }
}

fn parse_filter(s: &str, field: &dyn Fn(&str) -> R<u32>) -> R<Expr> {
    let mut p = Parser {
        toks: tokens(s)?,
        at: 0,
        depth: 0,
        field,
    };
    let e = p.or()?;
    if p.at != p.toks.len() {
        return Err(BAD_PARAMETER);
    }
    Ok(e)
}

fn eval(e: &Expr, get: &dyn Fn(u32) -> Lit) -> Lit {
    let truth = |e: &Expr| eval(e, get) == Lit::Bool(true);
    match e {
        Expr::Lit(l) => l.clone(),
        Expr::Prop(f) => get(*f),
        Expr::Not(x) => Lit::Bool(!truth(x)),
        Expr::Bin(Op::And, a, b) => Lit::Bool(truth(a) && truth(b)),
        Expr::Bin(Op::Or, a, b) => Lit::Bool(truth(a) || truth(b)),
        Expr::Bin(op, a, b) => {
            let (a, b) = (eval(a, get), eval(b, get));
            let both_null = a == Lit::Null && b == Lit::Null;
            let c = compare(&a, &b);
            Lit::Bool(match op {
                Op::Eq => both_null || c == Some(Ordering::Equal),
                Op::Ne => !both_null && c != Some(Ordering::Equal),
                Op::Gt => c == Some(Ordering::Greater),
                Op::Ge => matches!(c, Some(Ordering::Greater | Ordering::Equal)),
                Op::Lt => c == Some(Ordering::Less),
                Op::Le => matches!(c, Some(Ordering::Less | Ordering::Equal)),
                Op::And | Op::Or => false,
            })
        }
        Expr::Call(f, args) => {
            let v: Vec<Option<String>> = args.iter().map(|a| eval(a, get).text()).collect();
            let (a, b) = (v.first().cloned().flatten(), v.get(1).cloned().flatten());
            match (f.as_str(), a, b) {
                ("contains", Some(a), Some(b)) => Lit::Bool(a.contains(&b)),
                ("startswith", Some(a), Some(b)) => Lit::Bool(a.starts_with(&b)),
                ("endswith", Some(a), Some(b)) => Lit::Bool(a.ends_with(&b)),
                ("tolower", Some(a), _) => Lit::Str(a.to_lowercase()),
                ("toupper", Some(a), _) => Lit::Str(a.to_uppercase()),
                ("trim", Some(a), _) => Lit::Str(a.trim().to_string()),
                ("length", Some(a), _) => Lit::Num(a.chars().count() as f64),
                ("contains" | "startswith" | "endswith", ..) => Lit::Bool(false),
                _ => Lit::Null,
            }
        }
    }
}

// ---- query options ----

/// The query options of a request or of one `$expand` item.
#[derive(Debug, Default)]
struct Opts {
    filter: Option<String>,
    select: Option<Vec<String>>,
    /// (field, descending)
    orderby: Vec<(String, bool)>,
    top: Option<usize>,
    skip: usize,
    count: bool,
    expand: Vec<(String, Opts)>,
}

/// Splits on `sep` outside parentheses and quotes.
fn split_top(s: &str, sep: char) -> Vec<&str> {
    let (mut depth, mut quote, mut start) = (0i32, None, 0);
    let mut out = Vec::new();
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => depth -= 1,
            (None, c) if c == sep && depth == 0 => {
                out.push(s[start..i].trim());
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(s[start..].trim());
    out.retain(|p| !p.is_empty());
    out
}

impl Opts {
    fn parse(pairs: impl IntoIterator<Item = (String, String)>) -> R<Opts> {
        Opts::parse_at(pairs, 0)
    }

    fn parse_at(pairs: impl IntoIterator<Item = (String, String)>, depth: usize) -> R<Opts> {
        if depth > MAX_DEPTH {
            return Err(BAD_PARAMETER);
        }
        let mut o = Opts::default();
        let num = |v: &str| v.trim().parse::<usize>().map_err(|_| BAD_PARAMETER);
        for (k, v) in pairs {
            match k.as_str() {
                "$filter" => o.filter = Some(v),
                "$select" => {
                    o.select = Some(split_top(&v, ',').iter().map(|s| s.to_string()).collect())
                }
                "$orderby" => {
                    for item in split_top(&v, ',') {
                        let (f, dir) = match item.rsplit_once(' ') {
                            Some((f, d)) if d.eq_ignore_ascii_case("desc") => (f, true),
                            Some((f, d)) if d.eq_ignore_ascii_case("asc") => (f, false),
                            _ => (item, false),
                        };
                        o.orderby.push((f.trim().to_string(), dir));
                    }
                }
                "$top" => o.top = Some(num(&v)?),
                "$skip" => o.skip = num(&v)?,
                "$count" => o.count = v.trim().eq_ignore_ascii_case("true"),
                "$expand" => {
                    for item in split_top(&v, ',') {
                        let (name, inner) = match item.split_once('(') {
                            Some((n, rest)) => {
                                (n.trim(), rest.strip_suffix(')').ok_or(BAD_PARAMETER)?)
                            }
                            None => (item, ""),
                        };
                        let sub = split_top(inner, ';')
                            .into_iter()
                            .map(|p| {
                                let (k, v) = p.split_once('=').unwrap_or((p, ""));
                                (k.trim().to_string(), v.to_string())
                            })
                            .collect::<Vec<_>>();
                        o.expand
                            .push((name.to_string(), Opts::parse_at(sub, depth + 1)?));
                    }
                }
                _ => {}
            }
        }
        Ok(o)
    }
}

// ---- entity paths ----

/// `Name(key)`: the name and the key text, if any.
fn split_key(seg: &str) -> R<(&str, Option<&str>)> {
    match seg.split_once('(') {
        Some((n, rest)) => Ok((n, Some(rest.strip_suffix(')').ok_or(BAD_PARAMETER)?))),
        None => Ok((seg, None)),
    }
}

/// A key as written in a URL: a literal, or `Field=literal`.
fn parse_key(db: &Database, set: &Set, key: &str) -> R<(u32, Lit)> {
    let parts = split_top(key, '=');
    let (f, v) = match parts.as_slice() {
        [v] => (key_field(db, set.table), *v),
        [f, v] => (field_id(db, set.table, f)?, *v),
        _ => return Err(BAD_PARAMETER),
    };
    let lit = match tokens(v)?.as_slice() {
        [Tok::Str(s)] => Lit::Str(s.clone()),
        [Tok::Word(w)] => word_lit(w).ok_or(BAD_PARAMETER)?,
        _ => return Err(BAD_PARAMETER),
    };
    Ok((f, lit))
}

fn find_key(db: &Database, set: &Set, key: &str) -> R<usize> {
    let (f, want) = parse_key(db, set, key)?;
    let n = db.table(set.table).map_or(0, |t| t.records.len());
    (0..n)
        .find(|&r| compare(&Lit::of(&prop(db, set.table, r, f)), &want) == Some(Ordering::Equal))
        .ok_or(RECORD_MISSING)
}

/// A record's key as its URL writes it.
fn key_text(db: &Database, set: &Set, r: usize) -> String {
    match prop(db, set.table, r, key_field(db, set.table)) {
        Json::String(s) => format!("'{}'", s.replace('\'', "''")),
        j => j.to_string(),
    }
}

/// An ISO 8601 value from a request in the US form FileMaker parses.
fn from_iso(v: &Json, dt: DataType) -> Json {
    let Json::String(s) = v else {
        return v.clone();
    };
    let date = |d: &str| -> Option<String> {
        let mut p = d.splitn(3, '-');
        let (y, m, d) = (p.next()?, p.next()?, p.next()?);
        (y.len() == 4).then(|| format!("{m}/{d}/{y}"))
    };
    let out = match dt {
        DataType::Date => date(s),
        DataType::Timestamp => s.split_once('T').and_then(|(d, t)| {
            // ponytail: offsets are dropped; the time is stored as written.
            let t = t.trim_end_matches('Z');
            let t = t.split(['+', '-']).next().unwrap_or(t);
            let t = t.split('.').next().unwrap_or(t);
            Some(format!("{} {t}", date(d)?))
        }),
        _ => None,
    };
    out.map_or_else(|| v.clone(), Json::String)
}

/// Writes a request body's properties into record `r`, then validates it.
fn write(db: &mut Database, set: &Set, r: usize, body: &Json) -> R<()> {
    let Json::Object(m) = body else {
        return Err(BAD_PARAMETER);
    };
    let mut values = Vec::new();
    for (k, v) in m.iter().filter(|(k, _)| !k.contains('@')) {
        let f = field_id(db, set.table, k)?;
        let dt = data_type(db, set.table, f);
        // The record id and containers are not written this way.
        if f == ROWID || f == ROWMODID || dt == DataType::Container {
            return Err(BAD_PARAMETER);
        }
        let s = dataapi::stored(db, set.table, f, &from_iso(v, dt), 0);
        values.push((engine::rep_key(f, 1), s));
    }
    db.set_values(set.table, r, &values);
    if let Some(c) = db.last_denied() {
        return Err(c);
    }
    match db.validate(set.table, r).first() {
        Some(bad) => Err(bad.rule.code()),
        None => Ok(()),
    }
}

struct Call<'a> {
    root: &'a str,
    req: &'a Req<'a>,
    opts: &'a Opts,
    /// The file's external container folder.
    dir: Option<std::path::PathBuf>,
}

impl Call<'_> {
    /// One record as an entity: the selected properties (all fields by
    /// default), container links and the expanded navigation properties.
    fn entity(&self, db: &Database, set: &Set, r: usize, o: &Opts) -> R<Map<String, Json>> {
        let t = db.table(set.table).ok_or(TABLE_MISSING)?;
        let fields: Vec<u32> = match &o.select {
            Some(names) if !names.iter().any(|n| n == "*") => names
                .iter()
                .map(|n| field_id(db, set.table, n))
                .collect::<R<_>>()?,
            _ => t.fields.iter().map(|f| f.id).collect(),
        };
        let mut m = Map::new();
        for f in fields {
            let name = match f {
                ROWID => "ROWID".to_string(),
                ROWMODID => "ROWMODID".to_string(),
                f => t.field(f).map(|x| x.name.clone()).unwrap_or_default(),
            };
            let v = prop(db, set.table, r, f);
            if data_type(db, set.table, f) == DataType::Container && !v.is_null() {
                m.insert(
                    format!("{name}@odata.mediaReadLink"),
                    json!(format!(
                        "{}/{}({})/{}/$value",
                        self.root,
                        set.name,
                        key_text(db, set, r),
                        name
                    )),
                );
                continue;
            }
            m.insert(name, v);
        }
        for (nav, sub) in &o.expand {
            let other = navigation(db, set.to)
                .into_iter()
                .find(|s| s.name.eq_ignore_ascii_case(nav))
                .ok_or(BAD_PARAMETER)?;
            let rows = db.related(set.to, r, other.to);
            let (list, _) = self.collection(db, &other, rows, sub)?;
            m.insert(other.name.clone(), Json::Array(list));
        }
        Ok(m)
    }

    /// Filters, counts, sorts and pages `rows`; the entities and the count
    /// before paging.
    fn collection(
        &self,
        db: &Database,
        set: &Set,
        mut rows: Vec<usize>,
        o: &Opts,
    ) -> R<(Vec<Json>, usize)> {
        if let Some(f) = &o.filter {
            let e = parse_filter(f, &|n| field_id(db, set.table, n))?;
            rows.retain(|&r| eval(&e, &|f| Lit::of(&prop(db, set.table, r, f))) == Lit::Bool(true));
        }
        let count = rows.len();
        sort(db, set, &mut rows, &o.orderby)?;
        let list = rows
            .into_iter()
            .skip(o.skip)
            .take(o.top.unwrap_or(usize::MAX))
            .map(|r| self.entity(db, set, r, o).map(Json::Object))
            .collect::<R<_>>()?;
        Ok((list, count))
    }

    fn collection_reply(&self, db: &Database, set: &Set, rows: Vec<usize>, ctx: &str) -> R<Reply> {
        let (list, count) = self.collection(db, set, rows, self.opts)?;
        let mut out = Map::new();
        out.insert(
            "@odata.context".into(),
            json!(format!("{}/$metadata#{ctx}", self.root)),
        );
        if self.opts.count {
            out.insert("@odata.count".into(), json!(count));
        }
        out.insert("value".into(), Json::Array(list));
        Ok(ok_json(200, Json::Object(out)))
    }

    fn entity_reply(&self, status: u16, db: &Database, set: &Set, r: usize) -> R<Reply> {
        let mut m = Map::new();
        m.insert(
            "@odata.context".into(),
            json!(format!("{}/$metadata#{}/$entity", self.root, set.name)),
        );
        m.extend(self.entity(db, set, r, self.opts)?);
        let mut reply = ok_json(status, Json::Object(m));
        if status == 201 {
            let loc = format!("{}/{}({})", self.root, set.name, key_text(db, set, r));
            reply.headers.push(("Location", loc));
        }
        Ok(reply)
    }

    fn request_body(&self) -> R<Json> {
        serde_json::from_slice::<Json>(self.req.body)
            .ok()
            .filter(Json::is_object)
            .ok_or(BAD_PARAMETER)
    }

    /// `/{set}`, `/{set}(key)` and what follows them.
    fn entity_path(&self, db: &mut Database, seg: &str, more: &[&str]) -> R<Reply> {
        let (name, key) = split_key(seg)?;
        let set = set_named(db, name)?;
        let all = || (0..db.table(set.table).map_or(0, |t| t.records.len())).collect::<Vec<_>>();
        let Some(key) = key else {
            return match (self.req.method, more) {
                ("GET", []) => self.collection_reply(db, &set, all(), &set.name),
                ("GET", ["$count"]) => {
                    let (_, n) = self.collection(db, &set, all(), self.opts)?;
                    Ok(body(
                        200,
                        "text/plain; charset=utf-8",
                        n.to_string().into_bytes(),
                    ))
                }
                ("POST", []) => {
                    let b = self.request_body()?;
                    let r = db.new_record(set.table);
                    if let Some(c) = db.last_denied() {
                        return Err(c);
                    }
                    let r = r.ok_or(RECORD_DENIED)?;
                    write(db, &set, r, &b)?;
                    db.commit_record(set.table, r);
                    self.entity_reply(201, db, &set, r)
                }
                _ => Err(UNSUPPORTED),
            };
        };
        let r = find_key(db, &set, key)?;
        let one = format!("{}({key})", set.name);
        match (self.req.method, more) {
            ("GET", []) => self.entity_reply(200, db, &set, r),
            ("PATCH", []) => {
                let b = self.request_body()?;
                write(db, &set, r, &b)?;
                db.commit_record(set.table, r);
                let wants = self
                    .req
                    .header("Prefer")
                    .is_some_and(|p| p.contains("return=representation"));
                if wants {
                    self.entity_reply(200, db, &set, r)
                } else {
                    Ok(body(204, "text/plain", Vec::new()))
                }
            }
            ("DELETE", []) => {
                let gone = db.delete_record(set.table, r);
                if let Some(c) = db.last_denied() {
                    return Err(c);
                }
                if gone.is_empty() {
                    return Err(RECORD_DENIED);
                }
                Ok(body(204, "text/plain", Vec::new()))
            }
            ("GET", [nav])
                if navigation(db, set.to)
                    .iter()
                    .any(|s| s.name.eq_ignore_ascii_case(nav)) =>
            {
                let other = set_named(db, nav)?;
                let rows = db.related(set.to, r, other.to);
                self.collection_reply(db, &other, rows, &other.name)
            }
            ("GET", [field]) => {
                let f = field_id(db, set.table, field)?;
                let ctx = format!("{}/$metadata#{one}/{field}", self.root);
                Ok(ok_json(
                    200,
                    json!({"@odata.context": ctx, "value": prop(db, set.table, r, f)}),
                ))
            }
            ("GET", [field, "$value"]) => {
                let f = field_id(db, set.table, field)?;
                if data_type(db, set.table, f) == DataType::Container {
                    return container(self.dir.as_deref(), db, &set, r, f);
                }
                let v = match prop(db, set.table, r, f) {
                    Json::Null => String::new(),
                    Json::String(s) => s,
                    j => j.to_string(),
                };
                Ok(body(200, "text/plain; charset=utf-8", v.into_bytes()))
            }
            _ => Err(UNSUPPORTED),
        }
    }
}

/// `$orderby`: FileMaker's sort for fields; the record id alone sorts by
/// itself.
fn sort(db: &Database, set: &Set, rows: &mut [usize], keys: &[(String, bool)]) -> R<()> {
    use engine::fmfind::sort::Order;
    let mut fields = Vec::new();
    for (name, desc) in keys {
        let f = field_id(db, set.table, name)?;
        if f == ROWID || f == ROWMODID {
            if keys.len() > 1 {
                return Err(BAD_PARAMETER);
            }
            rows.sort_by(|a, b| {
                let k = |r: usize| prop(db, set.table, r, f).as_u64().unwrap_or(0);
                let o = k(*a).cmp(&k(*b));
                if *desc { o.reverse() } else { o }
            });
            return Ok(());
        }
        let o = if *desc {
            Order::Descending
        } else {
            Order::Ascending
        };
        fields.push((f, o));
    }
    if !fields.is_empty() {
        engine::sort_from(db, set.to, rows, &fields);
    }
    Ok(())
}

/// A container's content, external storage read for this request only.
fn container(
    dir: Option<&std::path::Path>,
    db: &mut Database,
    set: &Set,
    r: usize,
    f: u32,
) -> R<Reply> {
    if let Some(dir) = dir {
        db.read_external_containers(dir);
    }
    let v = db.value_rep(set.table, r, f, 1);
    // The shared database keeps no file contents.
    for c in db.tables.iter_mut().flat_map(|t| t.containers.values_mut()) {
        c.external_data = None;
    }
    match v {
        Value::Container(c) if !c.data.is_empty() => {
            let mut reply = body(200, dataapi::content_type(&c.name), c.data);
            reply.headers.push((
                "Content-Disposition",
                format!(
                    "inline; filename=\"{}\"",
                    dataapi::safe_name(&c.name).replace('"', "")
                ),
            ));
            Ok(reply)
        }
        _ => Err(RECORD_MISSING),
    }
}

/// `POST /{db}/Script.{name}`: runs the script with
/// `scriptParameterValue`; its last error and result.
fn run_script(cfg: &Config, s: &Session, name: &str, req_body: &[u8]) -> R<Reply> {
    let param = if req_body.iter().all(u8::is_ascii_whitespace) {
        String::new()
    } else {
        let j: Json = serde_json::from_slice(req_body).map_err(|_| BAD_PARAMETER)?;
        j.get("scriptParameterValue")
            .map(dataapi::text)
            .unwrap_or_default()
    };
    dataapi::run(cfg, s, |db, file| {
        let mut eng = scripts::engine(file)?;
        let id = eng.script_named(name).ok_or(SCRIPT_MISSING)?;
        // The script starts on the file's first layout, with every record.
        let l = db
            .layouts
            .iter()
            .find(|l| l.table_occurrence != 0)
            .map(|l| (l.id, (l.table_occurrence & 0xFFF) as u32))
            .ok_or(UNSUPPORTED)?;
        let mut w = Window::new(db, l.0);
        w.found = (0..db.table_of(l.1).map_or(0, |t| t.records.len())).collect();
        w.current = 0;
        let (o, _) = scripts::perform(db, &mut eng, w, id, &param);
        let mut res = json!({"code": o.last_error});
        let result = o.result.to_text();
        if !result.is_empty() {
            res["resultParameter"] = json!(result);
        }
        Ok(ok_json(200, json!({ "scriptResult": res })))
    })
}

// ---- $batch ----

fn boundary(content_type: &str) -> Option<String> {
    content_type
        .split(';')
        .find_map(|p| p.trim().strip_prefix("boundary="))
        .map(|b| b.trim_matches('"').to_string())
}

/// The parts of a multipart body, each without its delimiter lines.
fn parts<'b>(b: &'b [u8], boundary: &str) -> Vec<&'b [u8]> {
    let delim = format!("--{boundary}").into_bytes();
    let find = |hay: &[u8], from: usize| {
        hay.get(from..)?
            .windows(delim.len())
            .position(|w| w == delim)
            .map(|p| p + from)
    };
    let mut out = Vec::new();
    let Some(mut at) = find(b, 0) else {
        return out;
    };
    loop {
        let start = at + delim.len();
        if b.get(start..start + 2) == Some(b"--") {
            break;
        }
        let Some(next) = find(b, start) else { break };
        let part = &b[start..next];
        let part = part
            .strip_prefix(b"\r\n")
            .or_else(|| part.strip_prefix(b"\n"))
            .unwrap_or(part);
        let part = part
            .strip_suffix(b"\r\n")
            .or_else(|| part.strip_suffix(b"\n"))
            .unwrap_or(part);
        out.push(part);
        at = next;
    }
    out
}

/// Headers (as text lines) and content of a MIME part or HTTP message.
fn split_head(b: &[u8]) -> (Vec<(String, String)>, Vec<String>, &[u8]) {
    let (head, rest) = match b.windows(4).position(|w| w == b"\r\n\r\n") {
        Some(i) => (&b[..i], &b[i + 4..]),
        None => match b.windows(2).position(|w| w == b"\n\n") {
            Some(i) => (&b[..i], &b[i + 2..]),
            None => (b, &b[b.len()..]),
        },
    };
    let text = String::from_utf8_lossy(head);
    let mut lines: Vec<String> = text.lines().map(|l| l.trim_end().to_string()).collect();
    let headers = lines
        .iter()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    lines.retain(|l| !l.contains(':') || l.contains(" HTTP/"));
    (headers, lines, rest)
}

fn get<'h>(h: &'h [(String, String)], name: &str) -> Option<&'h str> {
    h.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// One `application/http` part: the request it holds, answered.
fn sub_request(cfg: &Config, outer: &Req, service: &str, part: &[u8]) -> (Option<String>, Reply) {
    let (mime, _, msg) = split_head(part);
    let id = get(&mime, "Content-ID").map(str::to_string);
    let (headers, lines, body) = split_head(msg);
    let mut words = lines.first().map(|l| l.split(' ')).into_iter().flatten();
    let (Some(method), Some(url)) = (words.next(), words.next()) else {
        return (id, error(BAD_PARAMETER));
    };
    // Relative to the service root, an absolute path or a full URL.
    let path = match url.find("/fmi/") {
        Some(i) => url[i..].to_string(),
        None => format!("{service}/{}", url.trim_start_matches('/')),
    };
    // Judged on the decoded last segment, as `handle` routes it, so that
    // `%24batch` or a trailing `/` cannot nest a batch.
    let mut segs = path.split('?').next().unwrap_or_default().split('/');
    if segs
        .rfind(|s| !s.is_empty())
        .is_some_and(|s| dataapi::percent_decode(s, false).is_none_or(|s| s == "$batch"))
    {
        return (id, error(BAD_PARAMETER));
    }
    let mut hs = headers.clone();
    for k in ["Authorization", "Host"] {
        if let (None, Some(v)) = (get(&hs, k), outer.header(k)) {
            hs.push((k.to_string(), v.to_string()));
        }
    }
    let r = handle(
        cfg,
        &Req {
            method,
            target: &path,
            headers: &hs,
            body,
            tls: outer.tls,
        },
    );
    (id, r)
}

fn http_part(out: &mut Vec<u8>, b: &str, id: Option<String>, r: &Reply) {
    out.extend_from_slice(
        format!("--{b}\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\n")
            .as_bytes(),
    );
    if let Some(id) = id {
        out.extend_from_slice(format!("Content-ID: {id}\r\n").as_bytes());
    }
    let mut head = format!(
        "\r\nHTTP/1.1 {} {}\r\nContent-Type: {}\r\n",
        r.status,
        crate::http::status_text(r.status),
        r.content_type
    );
    for (k, v) in &r.headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(&r.body);
    out.extend_from_slice(b"\r\n");
}

/// `POST /{db}/$batch` (multipart/mixed): each request answered in turn
/// with the batch's credentials; change sets are answered as change sets.
// ponytail: change sets are not atomic: each request commits on its own.
fn batch(cfg: &Config, req: &Req, path: &str) -> Reply {
    let Some(b) = req.header("Content-Type").and_then(boundary) else {
        return error(BAD_PARAMETER);
    };
    let service = path.trim_end_matches("/$batch");
    let mut out = Vec::new();
    for part in parts(req.body, &b) {
        let (mime, _, content) = split_head(part);
        let ct = get(&mime, "Content-Type").unwrap_or_default();
        if ct.to_ascii_lowercase().starts_with("multipart/mixed") {
            let Some(cb) = boundary(ct) else { continue };
            out.extend_from_slice(
                format!("--{BATCH}\r\nContent-Type: multipart/mixed; boundary={CHANGESET}\r\n\r\n")
                    .as_bytes(),
            );
            for p in parts(content, &cb) {
                let (id, r) = sub_request(cfg, req, service, p);
                http_part(&mut out, CHANGESET, id, &r);
            }
            out.extend_from_slice(format!("--{CHANGESET}--\r\n").as_bytes());
        } else {
            let (id, r) = sub_request(cfg, req, service, part);
            http_part(&mut out, BATCH, id, &r);
        }
    }
    out.extend_from_slice(format!("--{BATCH}--\r\n").as_bytes());
    body(
        200,
        "multipart/mixed; boundary=batchresponse_basecraft",
        out,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(n: &str) -> R<u32> {
        match n {
            "Name" => Ok(1),
            "Age" => Ok(2),
            "Born" => Ok(3),
            "ROWID" => Ok(ROWID),
            _ => Err(FIELD_MISSING),
        }
    }

    fn row(f: u32) -> Lit {
        match f {
            1 => Lit::Str("Ada Lovelace".into()),
            2 => Lit::Num(36.0),
            3 => Lit::Str("1815-12-10".into()),
            _ => Lit::Null,
        }
    }

    fn check(f: &str) -> bool {
        let e = parse_filter(f, &names).unwrap_or_else(|c| panic!("{f}: {c}"));
        eval(&e, &row) == Lit::Bool(true)
    }

    #[test]
    fn filters() {
        assert!(check("Name eq 'Ada Lovelace'"));
        assert!(check("Age gt 30 and Age le 36"));
        assert!(!check("Age lt 30 or Name ne 'Ada Lovelace'"));
        assert!(check("not (Age eq 1)"));
        assert!(check("contains(Name,'Love') and startswith(Name, 'Ada')"));
        assert!(check("endswith(tolower(Name),'lace')"));
        assert!(check("length(Name) eq 12"));
        assert!(check("Born lt 1900-01-01"));
        assert!(check("ROWID eq null"));
        assert!(check("\"Name\" eq 'Ada Lovelace'"));
        assert!(check("Name eq 'it''s' or Age eq '36'"));
        assert_eq!(parse_filter("Nope eq 1", &names), Err(FIELD_MISSING));
        assert_eq!(parse_filter("Age eq", &names), Err(BAD_PARAMETER));
        assert_eq!(parse_filter("evil(Age)", &names), Err(BAD_PARAMETER));
        assert_eq!(parse_filter("(Age eq 1", &names), Err(BAD_PARAMETER));
        // Short literals with `T` (no panic), keys included.
        let _ = parse_filter("Name eq 1-T", &names);
        assert!(word_lit("1:T").is_some());
        // Nesting past MAX_DEPTH is refused, not a stack overflow.
        let deep = format!("{}Age eq 1{}", "(".repeat(50_000), ")".repeat(50_000));
        assert_eq!(parse_filter(&deep, &names), Err(BAD_PARAMETER));
        let nots = format!("{}Age eq 1", "not ".repeat(50_000));
        assert_eq!(parse_filter(&nots, &names), Err(BAD_PARAMETER));
        let ok = format!("{}Age eq 36{}", "(".repeat(50), ")".repeat(50));
        assert!(check(&ok));
    }

    #[test]
    fn options() {
        let o = Opts::parse([
            ("$select".to_string(), "Name,Age".to_string()),
            ("$orderby".to_string(), "Age desc,Name".to_string()),
            ("$top".to_string(), "2".to_string()),
            (
                "$expand".to_string(),
                "Orders($select=Item;$top=1;$filter=Item eq 'a,b'),Other".to_string(),
            ),
        ])
        .unwrap_or_default();
        assert_eq!(o.select, Some(vec!["Name".into(), "Age".into()]));
        assert_eq!(
            o.orderby,
            vec![("Age".into(), true), ("Name".into(), false)]
        );
        assert_eq!(o.top, Some(2));
        assert_eq!(o.expand.len(), 2);
        assert_eq!(o.expand[0].0, "Orders");
        assert_eq!(o.expand[0].1.top, Some(1));
        assert_eq!(o.expand[0].1.filter.as_deref(), Some("Item eq 'a,b'"));
        assert!(Opts::parse([("$top".into(), "x".into())]).is_err());
        let deep = format!("{}A{}", "A($expand=".repeat(5_000), ")".repeat(5_000));
        assert!(Opts::parse([("$expand".into(), deep)]).is_err());
        assert_eq!(split_key("A(1)"), Ok(("A", Some("1"))));
        assert_eq!(split_key("A"), Ok(("A", None)));
        assert_eq!(
            from_iso(&json!("2026-03-04"), DataType::Date),
            json!("03/04/2026")
        );
        assert_eq!(
            from_iso(&json!("2026-03-04T10:20:30Z"), DataType::Timestamp),
            json!("03/04/2026 10:20:30")
        );
        assert_eq!(iso_date(calc::value::day_number(2026, 3, 4)), "2026-03-04");
    }

    #[test]
    fn multipart() {
        let b = b"--x\r\nContent-Type: application/http\r\n\r\nGET A HTTP/1.1\r\n\r\n\r\n--x\r\nContent-Type: multipart/mixed; boundary=y\r\n\r\n--y\r\nContent-Type: application/http\r\nContent-ID: 1\r\n\r\nPOST A HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{}\r\n--y--\r\n--x--\r\n";
        let p = parts(b, "x");
        assert_eq!(p.len(), 2);
        let (h, _, content) = split_head(p[1]);
        assert_eq!(
            boundary(get(&h, "Content-Type").unwrap_or("")).as_deref(),
            Some("y")
        );
        let inner = parts(content, "y");
        assert_eq!(inner.len(), 1);
        let (mime, _, msg) = split_head(inner[0]);
        assert_eq!(get(&mime, "Content-ID"), Some("1"));
        let (hs, lines, body) = split_head(msg);
        assert_eq!(lines[0], "POST A HTTP/1.1");
        assert_eq!(get(&hs, "Content-Type"), Some("application/json"));
        assert_eq!(body, b"{}");
    }
}
