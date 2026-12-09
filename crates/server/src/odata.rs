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
use fmp12::schema_edit::{Editor, FieldSpec};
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
const RECORD_IN_USE: u32 = 301;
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
        FIELD_MISSING | BAD_PARAMETER | 500..=511 => 400,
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
    let pairs = query_pairs(query);
    // `$format=json`, or a client that accepts JSON and not XML.
    let json_wanted = pairs
        .iter()
        .find(|(k, _)| k == "$format")
        .map(|(_, v)| v.to_ascii_lowercase().starts_with("json") || v.contains("/json"))
        .unwrap_or_else(|| {
            req.header("Accept")
                .is_some_and(|a| a.contains("json") && !a.contains("xml"))
        });
    let opts = match Opts::parse(pairs) {
        Ok(o) => o,
        Err(c) => return error(c),
    };
    let r = match (req.method, rest) {
        ("GET", []) => dataapi::run(cfg, &s, |db, _| Ok(service(db, &root))),
        ("GET", ["$metadata"]) => {
            let ns = dataapi::stem(db).to_string();
            match json_wanted {
                true => dataapi::run(cfg, &s, |d, _| Ok(ok_json(200, metadata_json(d, &ns)))),
                false => dataapi::run(cfg, &s, |d, _| Ok(metadata(d, &ns))),
            }
        }
        ("POST", ["$batch"]) => Ok(batch(cfg, req, path)),
        ("POST", [name]) if name.starts_with("Script.") => {
            run_script(cfg, &s, &name["Script.".len()..], req.body)
        }
        (m, [kind @ ("FileMaker_Tables" | "FileMaker_Indexes"), more @ ..]) => {
            schema(cfg, &s, m, kind, more, req.body)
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

/// A query string's options, decoded.
fn query_pairs(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Some((
                dataapi::percent_decode(k, false)?,
                dataapi::percent_decode(v, false)?,
            ))
        })
        .collect()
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

/// The entity container's name: the namespace, unless an entity set
/// has that name (Contacts.fmp12 with a Contacts occurrence), where JSON
/// would put both under one key; then `_Container` is added until free.
fn container_name(db: &Database, ns: &str) -> String {
    let names: Vec<String> = sets(db).into_iter().map(|s| s.name).collect();
    let mut c = ns.to_string();
    while names.contains(&c) {
        c.push_str("_Container");
    }
    c
}

/// `GET /{db}/$metadata`: the CSDL of every entity set.
fn metadata(db: &Database, ns: &str) -> Reply {
    let cname = xml(&container_name(db, ns));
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
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<edmx:Edmx Version=\"4.0\" xmlns:edmx=\"http://docs.oasis-open.org/odata/ns/edmx\"><edmx:DataServices><Schema Namespace=\"{ns}\" xmlns=\"http://docs.oasis-open.org/odata/ns/edm\">{types}<EntityContainer Name=\"{cname}\">{container}</EntityContainer></Schema></edmx:DataServices></edmx:Edmx>"
    );
    body(200, "application/xml; charset=utf-8", doc.into_bytes())
}

/// `GET /{db}/$metadata?$format=json`: the same model in CSDL JSON
/// (OData 4.01 CSDL JSON format).
fn metadata_json(db: &Database, ns: &str) -> Json {
    let mut schema = Map::new();
    let mut container = Map::new();
    container.insert("$Kind".into(), json!("EntityContainer"));
    let q = |n: &str| format!("{ns}.{n}");
    for s in sets(db) {
        let Some(t) = db.table(s.table) else { continue };
        let key = key_field(db, s.table);
        let key_name = t.field(key).map_or("ROWID".to_string(), |f| f.name.clone());
        let mut ty = Map::new();
        ty.insert("$Kind".into(), json!("EntityType"));
        ty.insert("$Key".into(), json!([key_name]));
        for f in &t.fields {
            let mut p = json!({"$Type": edm(f.data_type)});
            if f.id == key {
                p["$Nullable"] = json!(false);
            }
            ty.insert(f.name.clone(), p);
        }
        let mut rowid = json!({"$Type": "Edm.Decimal"});
        if key == ROWID {
            rowid["$Nullable"] = json!(false);
        }
        ty.insert("ROWID".into(), rowid);
        ty.insert("ROWMODID".into(), json!({"$Type": "Edm.Decimal"}));
        let mut bindings = Map::new();
        for n in navigation(db, s.to) {
            ty.insert(
                n.name.clone(),
                json!({"$Kind": "NavigationProperty", "$Type": q(&n.name), "$Collection": true}),
            );
            bindings.insert(n.name.clone(), json!(n.name));
        }
        schema.insert(s.name.clone(), Json::Object(ty));
        let mut set = json!({"$Collection": true, "$Type": q(&s.name)});
        if !bindings.is_empty() {
            set["$NavigationPropertyBinding"] = Json::Object(bindings);
        }
        container.insert(s.name.clone(), set);
    }
    let cname = container_name(db, ns);
    schema.insert(cname.clone(), Json::Object(container));
    json!({"$Version": "4.01", "$EntityContainer": q(&cname), ns: Json::Object(schema)})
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
    /// `nav/any(x: …)` (`all` false) or `nav/all(x: …)` over the related
    /// records of navigation property `to`; the body's fields are the
    /// related table's. `nav/any()` without a body: any related record.
    Lambda {
        all: bool,
        to: u32,
        body: Option<Box<Expr>>,
    },
}

/// A record as `$filter` reads it: its values and, for `any` and `all`,
/// its related records.
trait Row {
    fn get(&self, f: u32) -> Lit;
    fn related(&self, to: u32) -> Vec<Box<dyn Row + '_>>;
}

/// A row without related records (tests).
impl<F: Fn(u32) -> Lit> Row for F {
    fn get(&self, f: u32) -> Lit {
        self(f)
    }
    fn related(&self, _: u32) -> Vec<Box<dyn Row + '_>> {
        Vec::new()
    }
}

/// Record `r` of occurrence `to`.
struct Rec<'a> {
    db: &'a Database,
    table: u32,
    to: u32,
    r: usize,
}

impl Row for Rec<'_> {
    fn get(&self, f: u32) -> Lit {
        Lit::of(&prop(self.db, self.table, self.r, f))
    }
    fn related(&self, to: u32) -> Vec<Box<dyn Row + '_>> {
        let Some(t) = self.db.table_of(to).map(|t| t.id) else {
            return Vec::new();
        };
        self.db
            .related(self.to, self.r, to)
            .into_iter()
            .map(|r| {
                Box::new(Rec {
                    db: self.db,
                    table: t,
                    to,
                    r,
                }) as Box<dyn Row + '_>
            })
            .collect()
    }
}

/// Resolves a navigation property and, given, a field of its table:
/// (occurrence, field).
type NavFn<'a> = &'a dyn Fn(&str, Option<&str>) -> R<(u32, u32)>;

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
    nav: NavFn<'a>,
    /// Inside a lambda: its variable and navigation property.
    var: Option<(String, String)>,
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

    /// A property: a field of the entity, or inside a lambda `x/Field`, a
    /// field of the related record (fields of the entity are refused
    /// there).
    fn property(&self, name: &str) -> R<Expr> {
        match &self.var {
            None => Ok(Expr::Prop((self.field)(name)?)),
            Some((v, nav)) => {
                let f = name
                    .strip_prefix(v.as_str())
                    .and_then(|r| r.strip_prefix('/'))
                    .ok_or(BAD_PARAMETER)?;
                Ok(Expr::Prop((self.nav)(nav, Some(f))?.1))
            }
        }
    }

    /// `nav/any(x: body)`, `nav/all(x: body)`, `nav/any()`; the opening
    /// parenthesis is next. Lambdas do not nest.
    fn lambda(&mut self, nav: &str, all: bool) -> R<Expr> {
        if self.var.is_some() {
            return Err(BAD_PARAMETER);
        }
        let (to, _) = (self.nav)(nav, None)?;
        self.at += 1;
        if self.toks.get(self.at) == Some(&Tok::Close) && !all {
            self.at += 1;
            return Ok(Expr::Lambda {
                all,
                to,
                body: None,
            });
        }
        // `x:` alone, or glued to the start of the body (`x:x/Item`).
        let Some(Tok::Word(w)) = self.toks.get(self.at).cloned() else {
            return Err(BAD_PARAMETER);
        };
        let (v, rest) = w.split_once(':').ok_or(BAD_PARAMETER)?;
        if v.is_empty() || !v.chars().all(|c| c.is_alphanumeric() || c == '_') {
            return Err(BAD_PARAMETER);
        }
        if rest.is_empty() {
            self.at += 1;
        } else {
            self.toks[self.at] = Tok::Word(rest.to_string());
        }
        self.var = Some((v.to_string(), nav.to_string()));
        let body = self.or();
        self.var = None;
        let body = body?;
        match self.next() {
            Some(Tok::Close) => Ok(Expr::Lambda {
                all,
                to,
                body: Some(Box::new(body)),
            }),
            _ => Err(BAD_PARAMETER),
        }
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
            Tok::Name(n) => self.property(&n),
            Tok::Word(w) if self.toks.get(self.at) == Some(&Tok::Open) => {
                if let Some((nav, op @ ("any" | "all"))) = w.rsplit_once('/') {
                    return self.lambda(nav, op == "all");
                }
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
                None => self.property(&w),
            },
            _ => Err(BAD_PARAMETER),
        }
    }
}

#[cfg(test)]
fn parse_filter(s: &str, field: &dyn Fn(&str) -> R<u32>) -> R<Expr> {
    parse_filter_nav(s, field, &|_, _| Err(BAD_PARAMETER))
}

fn parse_filter_nav(s: &str, field: &dyn Fn(&str) -> R<u32>, nav: NavFn) -> R<Expr> {
    let mut p = Parser {
        toks: tokens(s)?,
        at: 0,
        depth: 0,
        field,
        nav,
        var: None,
    };
    let e = p.or()?;
    if p.at != p.toks.len() {
        return Err(BAD_PARAMETER);
    }
    Ok(e)
}

fn eval(e: &Expr, row: &dyn Row) -> Lit {
    let truth = |e: &Expr| eval(e, row) == Lit::Bool(true);
    match e {
        Expr::Lit(l) => l.clone(),
        Expr::Prop(f) => row.get(*f),
        Expr::Lambda { all, to, body } => {
            let rows = row.related(*to);
            let holds = |x: &dyn Row| body.as_ref().is_none_or(|b| eval(b, x) == Lit::Bool(true));
            Lit::Bool(if *all {
                rows.iter().all(|x| holds(x.as_ref()))
            } else {
                rows.iter().any(|x| holds(x.as_ref()))
            })
        }
        Expr::Not(x) => Lit::Bool(!truth(x)),
        Expr::Bin(Op::And, a, b) => Lit::Bool(truth(a) && truth(b)),
        Expr::Bin(Op::Or, a, b) => Lit::Bool(truth(a) || truth(b)),
        Expr::Bin(op, a, b) => {
            let (a, b) = (eval(a, row), eval(b, row));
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
            let v: Vec<Option<String>> = args.iter().map(|a| eval(a, row).text()).collect();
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

/// The file name a container gets from data sent without one: the
/// field's name and an extension from the content type, else from the
/// first octets (public Claris documentation: the server infers the type
/// of base64 data from its first bytes).
fn file_name(field: &str, content_type: Option<&str>, data: &[u8]) -> String {
    let by_type = content_type.and_then(|t| {
        let t = t.split(';').next()?.trim().to_ascii_lowercase();
        Some(match t.as_str() {
            "image/png" => "png",
            "image/jpeg" | "image/jpg" => "jpg",
            "image/gif" => "gif",
            "image/tiff" => "tif",
            "image/bmp" => "bmp",
            "application/pdf" => "pdf",
            "text/plain" => "txt",
            _ => return None,
        })
    });
    let sniffed = || {
        let magic: [(&[u8], &str); 6] = [
            (&[0x89, b'P', b'N', b'G'], "png"),
            (&[0xFF, 0xD8, 0xFF], "jpg"),
            (b"GIF8", "gif"),
            (b"%PDF", "pdf"),
            (b"II*\0", "tif"),
            (b"BM", "bmp"),
        ];
        magic
            .iter()
            .find(|(m, _)| data.starts_with(m))
            .map_or("bin", |(_, e)| e)
    };
    let ext = by_type.unwrap_or_else(sniffed);
    format!("{}.{ext}", dataapi::safe_name(field))
}

/// Writes a request body's properties into record `r`, then validates it.
/// A container takes base64 data, with `{field}@com.filemaker.odata.Filename`
/// and `…ContentType` (public Claris documentation), or `null` to empty it.
/// `Name[2]` writes a repetition (not of a container).
fn write(db: &mut Database, set: &Set, r: usize, body: &Json) -> R<()> {
    let Json::Object(m) = body else {
        return Err(BAD_PARAMETER);
    };
    let mut values = Vec::new();
    let mut files = Vec::new();
    for (k, v) in m.iter().filter(|(k, _)| !k.contains('@')) {
        let (name, rep) = match k.strip_suffix(']').and_then(|x| x.rsplit_once('[')) {
            Some((n, i)) => (n, i.trim().parse::<u32>().map_err(|_| BAD_PARAMETER)?),
            None => (k.as_str(), 1),
        };
        let f = field_id(db, set.table, name)?;
        let dt = data_type(db, set.table, f);
        // The record id is not written.
        if f == ROWID || f == ROWMODID || rep == 0 {
            return Err(BAD_PARAMETER);
        }
        if dt == DataType::Container {
            if rep != 1 {
                return Err(BAD_PARAMETER);
            }
            match v {
                Json::Null => values.push((engine::rep_key(f, 1), String::new())),
                Json::String(b64) => {
                    let data = dataapi::base64_decode(b64.trim()).ok_or(BAD_PARAMETER)?;
                    let ann = |a: &str| m.get(&format!("{k}@com.filemaker.odata.{a}"));
                    let file = match ann("Filename").and_then(Json::as_str) {
                        Some(n) if !n.trim().is_empty() => dataapi::safe_name(n),
                        _ => file_name(name, ann("ContentType").and_then(Json::as_str), &data),
                    };
                    files.push((f, file, data));
                }
                _ => return Err(BAD_PARAMETER),
            }
            continue;
        }
        let s = dataapi::stored(db, set.table, f, &from_iso(v, dt), 0);
        values.push((engine::rep_key(f, rep), s));
    }
    db.set_values(set.table, r, &values);
    if let Some(c) = db.last_denied() {
        return Err(c);
    }
    for (f, name, data) in files {
        db.insert_file(set.table, r, f, 1, &name, data);
        if let Some(c) = db.last_denied() {
            return Err(c);
        }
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
            filter(db, set, &mut rows, f)?;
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

    /// Containers set to external storage get their files next to the
    /// hosted file, as Data API uploads do.
    fn externals(&self, db: &Database) -> R<()> {
        if let Some(dir) = &self.dir {
            db.write_external_containers(dir).map_err(|e| {
                eprintln!("odata: external container not written: {e}");
                UNSUPPORTED
            })?;
        }
        Ok(())
    }

    fn no_content() -> Reply {
        body(204, "text/plain", Vec::new())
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
                    self.externals(db)?;
                    self.entity_reply(201, db, &set, r)
                }
                // Updates and deletions by `$filter` (public Claris
                // documentation); without one, 400.
                ("PATCH", []) => {
                    let f = self.opts.filter.as_deref().ok_or(BAD_PARAMETER)?;
                    let b = self.request_body()?;
                    let mut rows = all();
                    filter(db, &set, &mut rows, f)?;
                    for r in rows {
                        write(db, &set, r, &b)?;
                        db.commit_record(set.table, r);
                    }
                    self.externals(db)?;
                    Ok(Self::no_content())
                }
                ("DELETE", []) => {
                    let f = self.opts.filter.as_deref().ok_or(BAD_PARAMETER)?;
                    let mut rows = all();
                    filter(db, &set, &mut rows, f)?;
                    // By record id: indexes move as records go.
                    let ids: Vec<u32> = rows
                        .iter()
                        .filter_map(|&r| Some(db.table(set.table)?.records.get(r)?.id))
                        .collect();
                    for id in ids {
                        let Some(r) = db
                            .table(set.table)
                            .and_then(|t| t.records.iter().position(|x| x.id == id))
                        else {
                            // Deleted with a related record already.
                            continue;
                        };
                        let gone = db.delete_record(set.table, r);
                        if let Some(c) = db.last_denied() {
                            return Err(c);
                        }
                        if gone.is_empty() {
                            return Err(RECORD_DENIED);
                        }
                    }
                    Ok(Self::no_content())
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
                self.externals(db)?;
                let wants = self
                    .req
                    .header("Prefer")
                    .is_some_and(|p| p.contains("return=representation"));
                if wants {
                    self.entity_reply(200, db, &set, r)
                } else {
                    Ok(Self::no_content())
                }
            }
            // A container's file as the body (public Claris
            // documentation): its type in `Content-Type`, its name in
            // `Content-Disposition`.
            ("PATCH" | "PUT", [field] | [field, "$value"]) => {
                let f = field_id(db, set.table, field)?;
                if data_type(db, set.table, f) != DataType::Container {
                    return Err(BAD_PARAMETER);
                }
                let given = self.req.header("Content-Disposition").and_then(|d| {
                    let n = d
                        .split(';')
                        .find_map(|p| p.trim().strip_prefix("filename="))?;
                    Some(dataapi::safe_name(n.trim().trim_matches('"')))
                });
                let name = given.filter(|n| !n.is_empty()).unwrap_or_else(|| {
                    file_name(field, self.req.header("Content-Type"), self.req.body)
                });
                db.insert_file(set.table, r, f, 1, &name, self.req.body.to_vec());
                if let Some(c) = db.last_denied() {
                    return Err(c);
                }
                db.commit_record(set.table, r);
                self.externals(db)?;
                Ok(Self::no_content())
            }
            ("DELETE", []) => {
                let gone = db.delete_record(set.table, r);
                if let Some(c) = db.last_denied() {
                    return Err(c);
                }
                if gone.is_empty() {
                    return Err(RECORD_DENIED);
                }
                Ok(Self::no_content())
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

/// Keeps the rows of `set` for which `$filter` expression `f` is true.
fn filter(db: &Database, set: &Set, rows: &mut Vec<usize>, f: &str) -> R<()> {
    let nav = |name: &str, field: Option<&str>| -> R<(u32, u32)> {
        let other = navigation(db, set.to)
            .into_iter()
            .find(|s| s.name.eq_ignore_ascii_case(name))
            .ok_or(BAD_PARAMETER)?;
        let f = match field {
            Some(f) => field_id(db, other.table, f)?,
            None => 0,
        };
        Ok((other.to, f))
    };
    let e = parse_filter_nav(f, &|n| field_id(db, set.table, n), &nav)?;
    rows.retain(|&r| {
        let row = Rec {
            db,
            table: set.table,
            to: set.to,
            r,
        };
        eval(&e, &row) == Lit::Bool(true)
    });
    Ok(())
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

// ---- schema changes ----

/// A field definition of `FileMaker_Tables` (public Claris
/// documentation): `name`, `type` (`varchar(100)`, `int[4]`…),
/// `primary`, `unique`, `nullable`, `global`, `default`.
fn field_spec(j: &Json) -> R<FieldSpec> {
    use fmp12::schema::AutoStamp;
    let name = j["name"]
        .as_str()
        .filter(|n| !n.trim().is_empty())
        .ok_or(BAD_PARAMETER)?;
    let ty = j["type"].as_str().ok_or(BAD_PARAMETER)?.trim();
    let (ty, reps) = match ty.strip_suffix(']').and_then(|t| t.rsplit_once('[')) {
        Some((t, n)) => (
            t.trim(),
            n.trim()
                .parse::<u16>()
                .ok()
                .filter(|n| *n >= 1)
                .ok_or(BAD_PARAMETER)?,
        ),
        None => (ty, 1),
    };
    let (base, size) = match ty.strip_suffix(')').and_then(|t| t.split_once('(')) {
        Some((t, n)) => (t.trim(), Some(n.trim())),
        None => (ty, None),
    };
    let dt = match base.to_ascii_uppercase().as_str() {
        "NUMERIC" | "DECIMAL" | "INT" | "INTEGER" => DataType::Number,
        "DATE" => DataType::Date,
        "TIME" => DataType::Time,
        "TIMESTAMP" => DataType::Timestamp,
        "VARCHAR" | "CHARACTER VARYING" => DataType::Text,
        "BLOB" | "VARBINARY" | "LONGVARBINARY" | "BINARY VARYING" => DataType::Container,
        _ => return Err(BAD_PARAMETER),
    };
    let mut spec = FieldSpec::new(name.trim(), dt);
    spec.storage.repetitions = reps;
    if dt == DataType::Text
        && let Some(n) = size
    {
        // `varchar(n)`: at most n characters, as FileMaker's SQL does.
        spec.validation.max_chars = Some(n.parse().map_err(|_| BAD_PARAMETER)?);
    }
    let flag = |k: &str| j[k].as_bool().unwrap_or(false);
    if flag("primary") {
        spec.validation.unique = true;
        spec.validation.not_empty = true;
    }
    if flag("unique") {
        spec.validation.unique = true;
    }
    if j["nullable"] == json!(false) {
        spec.validation.not_empty = true;
    }
    spec.storage.global = flag("global");
    if let Some(d) = j["default"].as_str() {
        spec.auto_enter.stamp = Some(match d.trim().to_ascii_uppercase().as_str() {
            "USER" | "USERNAME" | "CURRENT_USER" => AutoStamp::CreationAccountName,
            "CURRENT_DATE" | "CURDATE" => AutoStamp::CreationDate,
            "CURRENT_TIME" | "CURTIME" => AutoStamp::CreationTime,
            "CURRENT_TIMESTAMP" | "CURTIMESTAMP" | "NULL" => AutoStamp::CreationTimestamp,
            _ => return Err(BAD_PARAMETER),
        });
    }
    Ok(spec)
}

/// A table of the file by name or by id.
fn table_named(ed: &Editor, name: &str) -> R<u32> {
    ed.table_id(name)
        .or_else(|| {
            let id = name.trim().parse::<u32>().ok()?;
            ed.names().tables.iter().any(|t| t.id == id).then_some(id)
        })
        .ok_or(TABLE_MISSING)
}

/// A field of table `t` by name or by id.
fn field_named(ed: &Editor, t: u32, name: &str) -> R<u32> {
    ed.field_id(t, name)
        .or_else(|| {
            let id = name.trim().parse::<u32>().ok()?;
            ed.field_spec(t, id).is_ok().then_some(id)
        })
        .ok_or(FIELD_MISSING)
}

fn edit_error(e: fmp12::schema_edit::EditError) -> u32 {
    use fmp12::schema_edit::EditError;
    eprintln!("odata: schema change refused: {e}");
    match e {
        EditError::NotFound(_) => FIELD_MISSING,
        // "Name already exists" / not valid.
        EditError::Exists(_) | EditError::Invalid(_) | EditError::Calc(_) => BAD_PARAMETER,
        EditError::File(_) => UNSUPPORTED,
    }
}

/// `FileMaker_Tables` and `FileMaker_Indexes` (public Claris
/// documentation): create a table, add fields, delete a table or a
/// field, create or delete a field's index. The account needs full
/// access; the file is rewritten at once and FileMaker Pro clients are
/// told the structure changed, as after a schema edit of theirs.
fn schema(
    cfg: &Config,
    s: &Session,
    method: &str,
    kind: &str,
    more: &[&str],
    req_body: &[u8],
) -> R<Reply> {
    let hosted = cfg.host.by_name(&s.file).ok_or(NO_FILE)?;
    if hosted.state() != FileState::Open {
        return Err(NO_FILE);
    }
    let json_body = || -> R<Json> {
        serde_json::from_slice::<Json>(req_body)
            .ok()
            .filter(Json::is_object)
            .ok_or(BAD_PARAMETER)
    };
    let fields_of = |j: &Json| -> R<Vec<FieldSpec>> {
        j["fields"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or(BAD_PARAMETER)?
            .iter()
            .map(field_spec)
            .collect()
    };
    let (reply, touched) = match (method, kind, more) {
        ("POST", "FileMaker_Tables", []) => {
            let j = json_body()?;
            let name = j["tableName"]
                .as_str()
                .filter(|n| !n.trim().is_empty())
                .ok_or(BAD_PARAMETER)?
                .trim()
                .to_string();
            let specs = fields_of(&j)?;
            let t = scripts::edit_schema(hosted, &s.account, &s.password, |ed, _| {
                let (t, _, _) = ed.add_table(&name).map_err(edit_error)?;
                for f in &specs {
                    ed.add_field(t, f).map_err(edit_error)?;
                }
                Ok((t, Vec::new()))
            })?;
            (
                ok_json(200, json!({"tableName": name, "fields": j["fields"]})),
                t,
            )
        }
        ("PATCH", "FileMaker_Tables", [table]) => {
            let j = json_body()?;
            let specs = fields_of(&j)?;
            let t = scripts::edit_schema(hosted, &s.account, &s.password, |ed, _| {
                let t = table_named(ed, table)?;
                // ponytail: all or nothing; FileMaker Server adds the
                // fields that can be added (public Claris documentation).
                for f in &specs {
                    ed.add_field(t, f).map_err(edit_error)?;
                }
                Ok((t, Vec::new()))
            })?;
            (
                ok_json(200, json!({"tableName": table, "fields": j["fields"]})),
                t,
            )
        }
        ("DELETE", "FileMaker_Tables", [table]) => {
            let t = scripts::edit_schema(hosted, &s.account, &s.password, |ed, busy| {
                let t = table_named(ed, table)?;
                if busy(t) {
                    return Err(RECORD_IN_USE);
                }
                ed.delete_table(t).map_err(edit_error)?;
                Ok((t, Vec::new()))
            })?;
            (body(204, "text/plain", Vec::new()), t)
        }
        ("DELETE", "FileMaker_Tables", [table, field]) => {
            let t = scripts::edit_schema(hosted, &s.account, &s.password, |ed, busy| {
                let t = table_named(ed, table)?;
                let f = field_named(ed, t, field)?;
                if busy(t) {
                    return Err(RECORD_IN_USE);
                }
                ed.delete_field(t, f).map_err(edit_error)?;
                Ok((t, Vec::new()))
            })?;
            (body(204, "text/plain", Vec::new()), t)
        }
        ("POST", "FileMaker_Indexes", [table]) | ("DELETE", "FileMaker_Indexes", [table, _]) => {
            let create = method == "POST";
            let field = match more {
                [_, f] => f.to_string(),
                _ => json_body()?["indexName"]
                    .as_str()
                    .ok_or(BAD_PARAMETER)?
                    .to_string(),
            };
            let t = scripts::edit_schema(hosted, &s.account, &s.password, |ed, _| {
                let t = table_named(ed, table)?;
                let f = field_named(ed, t, &field)?;
                let mut spec = ed.field_spec(t, f).map_err(edit_error)?;
                spec.storage.indexing = if create {
                    fmp12::schema::Indexing::All
                } else {
                    fmp12::schema::Indexing::None
                };
                // A deleted index is not built again by the next find.
                spec.storage.auto_index = create;
                ed.set_field(t, f, &spec).map_err(edit_error)?;
                Ok((t, vec![t]))
            })?;
            let r = match create {
                true => ok_json(200, json!({"indexName": field})),
                false => body(204, "text/plain", Vec::new()),
            };
            (r, t)
        }
        _ => return Err(UNSUPPORTED),
    };
    eprintln!("odata: {method} {kind} on {:?} by {:?}", s.file, s.account);
    // As after a FileMaker Pro client's schema edit (schema.md §1): the
    // catalogues replaced, then the schema lock's key.
    let elem = fmp12::save::path_elem;
    let keys = [
        vec![elem(3), elem(16)],
        vec![elem(3), elem(17)],
        vec![elem(touched), elem(3)],
    ];
    let owner = crate::perform::new_owner();
    for k in &keys {
        cfg.host.notify(hosted.id, owner, |sub| {
            crate::notify::message(crate::notify::ITEM, sub.session, sub.id, k)
        });
    }
    cfg.host.notify(hosted.id, owner, |sub| {
        crate::notify::message(crate::notify::SCHEMA, sub.session, sub.id, &[vec![8]])
    });
    Ok(reply)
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

/// The request an `application/http` part holds.
struct Part<'b> {
    id: Option<String>,
    method: String,
    /// Path and query, from `/fmi/`.
    path: String,
    headers: Vec<(String, String)>,
    body: &'b [u8],
}

impl Part<'_> {
    fn req(&self, tls: bool) -> Req<'_> {
        Req {
            method: &self.method,
            target: &self.path,
            headers: &self.headers,
            body: self.body,
            tls,
        }
    }
}

/// Reads one `application/http` part; the error to answer it with when
/// it is not a request, or a nested `$batch`.
fn parse_part<'b>(
    outer: &Req,
    service: &str,
    part: &'b [u8],
) -> Result<Part<'b>, (Option<String>, Reply)> {
    let (mime, _, msg) = split_head(part);
    let id = get(&mime, "Content-ID").map(str::to_string);
    let (headers, lines, body) = split_head(msg);
    let mut words = lines.first().map(|l| l.split(' ')).into_iter().flatten();
    let (Some(method), Some(url)) = (words.next(), words.next()) else {
        return Err((id, error(BAD_PARAMETER)));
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
        return Err((id, error(BAD_PARAMETER)));
    }
    let mut hs = headers.clone();
    for k in ["Authorization", "Host"] {
        if let (None, Some(v)) = (get(&hs, k), outer.header(k)) {
            hs.push((k.to_string(), v.to_string()));
        }
    }
    Ok(Part {
        id,
        method: method.to_string(),
        path,
        headers: hs,
        body,
    })
}

/// One `application/http` part: the request it holds, answered.
fn sub_request(cfg: &Config, outer: &Req, service: &str, part: &[u8]) -> (Option<String>, Reply) {
    match parse_part(outer, service, part) {
        Ok(p) => {
            let r = handle(cfg, &p.req(outer.tls));
            (p.id, r)
        }
        Err(e) => e,
    }
}

/// A change set: its requests run in one transaction on one file, all
/// or nothing (OData v4 §11.7.4). Each must change entities of the same
/// file (`POST`, `PATCH`, `PUT`, `DELETE`). On success the answers come
/// as a change set; on a failure, nothing is saved and the failing
/// request's answer stands for the whole change set.
fn changeset(cfg: &Config, outer: &Req, service: &str, raw: &[&[u8]], out: &mut Vec<u8>) {
    let mut parts = Vec::new();
    for p in raw {
        match parse_part(outer, service, p) {
            Ok(p) => parts.push(p),
            Err((id, r)) => return http_part(out, BATCH, id, &r),
        }
    }
    let Some(first) = parts.first() else { return };
    let fail = |out: &mut Vec<u8>, id: Option<String>, c: u32| http_part(out, BATCH, id, &error(c));
    // Every request: (entity set segment, what follows, query).
    let mut targets = Vec::new();
    let mut file: Option<String> = None;
    for p in &parts {
        let (path, query) = p.path.split_once('?').unwrap_or((&p.path, ""));
        let seg: Option<Vec<String>> = path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|s| dataapi::percent_decode(s, false))
            .collect();
        let ok_method = matches!(p.method.as_str(), "POST" | "PATCH" | "PUT" | "DELETE");
        let Some(seg) = seg.filter(|s| s.len() >= 5 && s[..3] == ["fmi", "odata", "v4"]) else {
            return fail(out, p.id.clone(), BAD_PARAMETER);
        };
        let special = seg[4].starts_with("Script.")
            || seg[4].starts_with('$')
            || seg[4].starts_with("FileMaker_");
        if !ok_method || special || file.as_ref().is_some_and(|f| *f != seg[3]) {
            return fail(out, p.id.clone(), BAD_PARAMETER);
        }
        file = Some(seg[3].clone());
        targets.push((seg[4..].to_vec(), query_pairs(query)));
    }
    let Some(db_name) = file else { return };
    let s = match auth(cfg, &first.req(outer.tls), &db_name) {
        Ok(s) => s,
        Err(c) => return fail(out, first.id.clone(), c),
    };
    let root = format!(
        "{}/fmi/odata/v4/{}",
        dataapi::base_url(outer),
        db_name.replace(' ', "%20")
    );
    let dir = cfg.host.by_name(&s.file).and_then(|f| {
        f.store
            .lock()
            .ok()
            .map(|st| crate::containers::hosting_dir(&st.path))
    });
    let mut failed: Option<(Option<String>, Reply)> = None;
    let done = dataapi::run(cfg, &s, |db, _| {
        let mut replies = Vec::new();
        for (p, (seg, pairs)) in parts.iter().zip(&targets) {
            let opts = Opts::parse(pairs.clone());
            let req = p.req(outer.tls);
            let r = opts.and_then(|opts| {
                let x = Call {
                    root: &root,
                    req: &req,
                    opts: &opts,
                    dir: dir.clone(),
                };
                let more: Vec<&str> = seg[1..].iter().map(String::as_str).collect();
                x.entity_path(db, &seg[0], &more)
            });
            match r {
                Ok(r) if r.status < 400 => replies.push((p.id.clone(), r)),
                Ok(r) => {
                    failed = Some((p.id.clone(), r));
                    return Err(BAD_PARAMETER);
                }
                Err(c) => {
                    failed = Some((p.id.clone(), error(c)));
                    return Err(c);
                }
            }
        }
        Ok(replies)
    });
    match (done, failed) {
        (Ok(replies), _) => {
            out.extend_from_slice(
                format!("--{BATCH}\r\nContent-Type: multipart/mixed; boundary={CHANGESET}\r\n\r\n")
                    .as_bytes(),
            );
            for (id, r) in replies {
                http_part(out, CHANGESET, id, &r);
            }
            out.extend_from_slice(format!("--{CHANGESET}--\r\n").as_bytes());
        }
        (Err(_), Some((id, r))) => http_part(out, BATCH, id, &r),
        (Err(c), None) => fail(out, first.id.clone(), c),
    }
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
/// with the batch's credentials; change sets are atomic ([`changeset`]).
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
            changeset(cfg, req, service, &parts(content, &cb), &mut out);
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

    /// A row whose navigation property 7 holds two related rows.
    struct Parent;
    impl Row for Parent {
        fn get(&self, f: u32) -> Lit {
            row(f)
        }
        fn related(&self, to: u32) -> Vec<Box<dyn Row + '_>> {
            let kid = |n: f64| -> Box<dyn Row> {
                Box::new(move |f: u32| if f == 2 { Lit::Num(n) } else { Lit::Null })
            };
            if to == 7 {
                vec![kid(1.0), kid(5.0)]
            } else {
                Vec::new()
            }
        }
    }

    #[test]
    fn lambdas() {
        let nav = |n: &str, f: Option<&str>| -> R<(u32, u32)> {
            if n != "Kids" {
                return Err(BAD_PARAMETER);
            }
            Ok((7, f.map_or(Ok(0), names)?))
        };
        let check = |f: &str| {
            let e = parse_filter_nav(f, &names, &nav).unwrap_or_else(|c| panic!("{f}: {c}"));
            eval(&e, &Parent) == Lit::Bool(true)
        };
        assert!(check("Kids/any(k:k/Age gt 4)"));
        assert!(!check("Kids/all(k: k/Age gt 4)"));
        assert!(check("Kids/all(k:k/Age lt 9) and Age eq 36"));
        assert!(check("Kids/any()"));
        assert!(check("not Kids/any(k:k/Age eq 3)"));
        assert_eq!(
            parse_filter_nav("Kids/any(k:Age eq 1)", &names, &nav),
            Err(BAD_PARAMETER)
        );
        assert_eq!(
            parse_filter_nav("Kids/any(k:k/Kids/any(j:j/Age eq 1))", &names, &nav),
            Err(BAD_PARAMETER)
        );
        assert_eq!(
            parse_filter_nav("Nope/any(k:k/Age eq 1)", &names, &nav),
            Err(BAD_PARAMETER)
        );
        assert_eq!(
            parse_filter_nav("Kids/all()", &names, &nav),
            Err(BAD_PARAMETER)
        );
    }

    #[test]
    fn schema_fields() {
        let f = field_spec(&json!({"name": "Id", "type": "INT", "primary": true}))
            .unwrap_or_else(|c| panic!("{c}"));
        assert_eq!(f.data_type, DataType::Number);
        assert!(f.validation.unique && f.validation.not_empty);
        let f = field_spec(
            &json!({"name": "T", "type": "varchar(20)[4]", "global": true,
                                    "default": "CURRENT_USER", "nullable": false}),
        )
        .unwrap_or_else(|c| panic!("{c}"));
        assert_eq!(f.data_type, DataType::Text);
        assert_eq!(f.validation.max_chars, Some(20));
        assert_eq!(f.storage.repetitions, 4);
        assert!(f.storage.global && f.validation.not_empty);
        assert_eq!(
            f.auto_enter.stamp,
            Some(fmp12::schema::AutoStamp::CreationAccountName)
        );
        assert_eq!(
            field_spec(&json!({"name": "B", "type": "binary varying"})).map(|f| f.data_type),
            Ok(DataType::Container)
        );
        for bad in [
            json!({"name": "X", "type": "money"}),
            json!({"type": "int"}),
            json!({"name": "X", "type": "int[0]"}),
            json!({"name": "X", "type": "varchar(x)"}),
            json!({"name": "X", "type": "int", "default": "SOMETIMES"}),
        ] {
            assert_eq!(field_spec(&bad).err(), Some(BAD_PARAMETER), "{bad}");
        }
        assert_eq!(file_name("Photo", Some("image/png"), b""), "Photo.png");
        assert_eq!(file_name("P", None, b"%PDF-1.7"), "P.pdf");
        assert_eq!(file_name("P", None, b"??"), "P.bin");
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
