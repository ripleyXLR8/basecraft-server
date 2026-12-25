//! The FileMaker OData v4 API (API-02, docs/protocol/odata.md) on the
//! HTTPS port: `/fmi/odata/v4/…`. Every request carries the Basic
//! credentials of an account whose privilege set has `fmodata`; it runs on
//! the hosted file's shared database as that account, like a Data API call
//! (`dataapi::run`), so changes are saved and announced to FileMaker Pro
//! clients. Entity sets are the file's table occurrences, navigation
//! properties the relationships between them.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::time::Instant;

use calc::Value;
use calc::num::Num;
use engine::Database;
use fmp12::schema::DataType;
use fmp12::schema_edit::{Editor, FieldSpec};
use script::Window;
use serde_json::{Map, Value as Json, json};

use crate::dataapi::{self, FIELD_DENIED, Reply, Req, Session, viewable as seen};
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
/// The field is not written, or not by this account.
const FIELD_LOCKED: u32 = 201;
const RECORD_IN_USE: u32 = 301;
/// The record changed since the client read it (`If-Match`).
const MOD_ID: u32 = 306;
const BAD_LOGIN: u32 = 212;
const NO_FILE: u32 = 802;
const BAD_PARAMETER: u32 = 960;
/// Deepest nesting taken in `$filter` and `$expand`: deeper is refused
/// rather than run out of stack.
const MAX_DEPTH: usize = 100;

/// Longest `$filter`, `$search`, `$apply` or `$compute`, in tokens.
const MAX_TOKENS: usize = 2_000;
/// Most `and`, `or` and arithmetic operators in one expression (the space
/// between two words of `$search` is one). A chain of them is as deep as
/// it is long once parsed, and is evaluated on the request thread's stack:
/// 2,000 overflowed its 2 MB in a debug build.
const MAX_OPS: usize = 500;
/// Most records in one page (public Claris documentation); the rest
/// through `@odata.nextLink`.
const PAGE: usize = 10_000;
/// Most entities in one reply, `$expand` included: nested expansions
/// multiply.
const MAX_ENTITIES: usize = 250_000;
/// Most properties in one `$compute`, and most grouping fields and
/// aggregates in one aggregation: every row holds them all.
const MAX_COLUMNS: usize = 100;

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
        NO_PRIVILEGE | RECORD_DENIED | FIELD_LOCKED | FIELD_DENIED => 403,
        UNSUPPORTED | RECORD_MISSING | SCRIPT_MISSING | TABLE_MISSING | NO_FILE => 404,
        FIELD_MISSING | BAD_PARAMETER | 500..=511 => 400,
        301 => 409,
        MOD_ID => 412,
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

/// A name or key in a URL the server writes: all but the unreserved
/// characters percent-encoded.
fn url_enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            b => format!("%{b:02X}"),
        })
        .collect()
}

/// The value of preference `name` in the request's `Prefer` header (empty
/// for one without a value); the `odata.` prefix is optional, as in OData
/// 4.01.
fn preference(req: &Req, name: &str) -> Option<String> {
    req.header("Prefer")?.split([',', ';']).find_map(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        let k = k.trim().to_ascii_lowercase();
        (k.strip_prefix("odata.").unwrap_or(&k) == name)
            .then(|| v.trim().trim_matches('"').to_ascii_lowercase())
    })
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
    let root = format!("{base}/{}", url_enc(db));
    let pairs = match query_pairs(query) {
        Ok(p) => p,
        Err(c) => return error(c),
    };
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
                true => dataapi::run(cfg, &s, |d, f| {
                    Ok(ok_json(200, metadata_json(d, &script_ids(d, f), &ns)))
                }),
                false => dataapi::run(cfg, &s, |d, f| Ok(metadata(d, &script_ids(d, f), &ns))),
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
                f.lock_store()
                    .ok()
                    .map(|st| crate::containers::hosting_dir(&st.path))
            });
            let x = Call::new(&root, req, &opts, dir);
            dataapi::run(cfg, &s, |db, _| x.entity_path(db, set, more))
        }
        _ => Err(UNSUPPORTED),
    };
    r.unwrap_or_else(error)
}

/// A query string's options, decoded; an option that cannot be is an
/// error, not left out.
fn query_pairs(query: &str) -> R<Vec<(String, String)>> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            let text = |s| dataapi::percent_decode(s, false).ok_or(BAD_PARAMETER);
            Ok((text(k)?, text(v)?))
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

/// The answer to a request whose credentials do not open the file its path
/// names; `None` when they do.
pub(crate) fn refusal(cfg: &Config, req: &Req) -> Option<Reply> {
    let path = req.target.split('?').next().unwrap_or_default();
    let db = path.split('/').filter(|s| !s.is_empty()).nth(3);
    match db.and_then(|d| dataapi::percent_decode(d, false)) {
        Some(db) => auth(cfg, req, &db).err().map(error),
        None => Some(error(BAD_PARAMETER)),
    }
}

/// `GET /fmi/odata/v4`: the open files the credentials can log in to.
fn databases(cfg: &Config, req: &Req, base: &str) -> Reply {
    let Some((a, p)) = dataapi::basic(req) else {
        return error(BAD_LOGIN);
    };
    let names = if cfg.host.list_all_files {
        dataapi::open_files(cfg)
    } else {
        dataapi::listed(cfg, &a, &p, "fmodata")
    };
    let value: Vec<Json> = names
        .into_iter()
        .map(|n| {
            let n = dataapi::stem(n);
            json!({"name": n, "kind": "EntityContainer", "url": url_enc(n)})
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

/// The entity sets the account may view records of: those listed.
fn listed(db: &Database) -> Vec<Set> {
    let mut s = sets(db);
    s.retain(|s| viewable(db, s.table));
    s
}

/// Whether the account may view records of `table` at all.
fn viewable(db: &Database, table: u32) -> bool {
    db.session()
        .is_none_or(|s| s.privileges().table(table).view != fmp12::security::Level::No)
}

/// The records of `to` related to record `r` of `from` that the account
/// may view.
fn related(db: &Database, from: u32, r: usize, to: &Set) -> Vec<usize> {
    let mut rows = db.related(from, r, to.to);
    rows.retain(|&x| seen(db, to.table, x));
    rows
}

/// A name without its double quotes, if it has them.
fn unquote(name: &str) -> &str {
    let name = name.trim();
    name.strip_prefix('"')
        .and_then(|n| n.strip_suffix('"'))
        .unwrap_or(name)
}

/// The set of `list` a request names: its name, in double quotes or not,
/// or its table's id as `$metadata` gives it (`FMTID:130`, the first
/// occurrence of the table).
fn pick(list: Vec<Set>, name: &str) -> Option<Set> {
    let name = unquote(name);
    let id = name.strip_prefix("FMTID:").and_then(|n| n.parse().ok());
    let i = list
        .iter()
        .position(|s| s.name.eq_ignore_ascii_case(name))
        .or_else(|| list.iter().position(|s| Some(s.table) == id))?;
    list.into_iter().nth(i)
}

fn set_named(db: &Database, name: &str) -> R<Set> {
    pick(sets(db), name).ok_or(TABLE_MISSING)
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
/// else, or without access to that field, the record id (`ROWID`).
fn key_field(db: &Database, table: u32) -> u32 {
    db.table(table)
        .and_then(|t| {
            t.fields.iter().find(|f| {
                let v = f.def.validation();
                v.unique && v.not_empty && !f.def.global()
            })
        })
        .map(|f| f.id)
        .filter(|&f| db.field_access(table, f) != fmp12::security::NO_ACCESS)
        .unwrap_or(ROWID)
}

/// A field of `table` by name (`ROWID`, `ROWMODID` included), which may be
/// in double quotes, or by id (`FMFID:3`). One the account has no access
/// to is refused.
fn field_id(db: &Database, table: u32, name: &str) -> R<u32> {
    let name = unquote(name);
    if name.eq_ignore_ascii_case("ROWID") {
        return Ok(ROWID);
    }
    if name.eq_ignore_ascii_case("ROWMODID") {
        return Ok(ROWMODID);
    }
    let by_id = || name.strip_prefix("FMFID:")?.parse::<u32>().ok();
    let f = db
        .table(table)
        .and_then(|t| t.field_by_name(name).or_else(|| t.field(by_id()?)))
        .ok_or(FIELD_MISSING)?
        .id;
    if db.field_access(table, f) == fmp12::security::NO_ACCESS {
        return Err(FIELD_DENIED);
    }
    Ok(f)
}

/// The fields of `table` the account has access to.
fn open_fields(db: &Database, table: u32) -> impl Iterator<Item = &engine::Field> {
    db.table(table)
        .into_iter()
        .flat_map(|t| &t.fields)
        .filter(move |f| db.field_access(table, f.id) != fmp12::security::NO_ACCESS)
}

/// [`field_id`] of a field to write: 201 without access.
fn field_to_write(db: &Database, table: u32, name: &str) -> R<u32> {
    field_id(db, table, name).map_err(|c| if c == FIELD_DENIED { FIELD_LOCKED } else { c })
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
    let value: Vec<Json> = listed(db)
        .iter()
        .map(|s| json!({"name": s.name, "kind": "EntitySet", "url": url_enc(&s.name)}))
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

const FM: &str = "com.filemaker.odata.";
const CONCURRENCY: &str = "Org.OData.Core.V1.OptimisticConcurrency";

/// The FileMaker annotations of a field (public Claris documentation,
/// "Get metadata"): term (after `com.filemaker.odata.`) and value. Flags
/// are written only when true.
fn field_annotations(db: &Database, ns: &str, f: &engine::Field) -> Vec<(&'static str, Json)> {
    use fmp12::schema::{AutoStamp, FieldKind, Indexing};
    let d = &f.def;
    let calc = f.kind == FieldKind::Calculated;
    let summary = f.kind == FieldKind::Summary;
    let flags = [
        ("AutoGenerated", d.auto_serial() || d.auto_stamp().is_some()),
        ("Index", d.indexing() != Indexing::None),
        (
            "VersionID",
            d.auto_stamp() == Some(AutoStamp::ModificationTimestamp),
        ),
        ("Global", d.global()),
        ("Calculation", calc),
        ("Summary", summary),
        (
            "Computed",
            calc || summary || d.auto_calculation() || d.auto_lookup(),
        ),
    ];
    let mut out = vec![("FieldID", json!(format!("FMFID:{}", f.id)))];
    out.extend(
        flags
            .into_iter()
            .filter(|x| x.1)
            .map(|(t, _)| (t, json!(true))),
    );
    if d.max_repetitions() > 1 {
        out.push(("MaxRepetitions", json!(d.max_repetitions())));
    }
    if !d.comment.is_empty() {
        out.push(("FMComment", json!(d.comment)));
    }
    // The value list of "member of value list" validation (the public
    // documentation's form: `com.filemaker.odata.{database}.{list}`).
    if let Some(vl) = d
        .validation_value_list()
        .and_then(|id| db.value_lists.iter().find(|v| v.id == id))
    {
        out.push(("EnumType", json!(format!("{FM}{ns}.{}", vl.name))));
    }
    out
}

/// The file's scripts as `(id, name)`; folders, separators and those the
/// account may not run left out.
fn script_ids(db: &Database, file: &fmp12::File) -> Vec<(u32, String)> {
    fmp12::scripts::scripts(file)
        .unwrap_or_default()
        .into_iter()
        .filter(|s| !s.is_folder() && !s.is_separator())
        .filter(|s| db.script_access(s.id) != fmp12::security::NO_ACCESS)
        .map(|s| (s.id, s.name))
        .collect()
}

/// The custom values of a value list, one per line; none for a list of
/// field values (they change with the records).
fn enum_members(vl: &fmp12::valuelists::ValueList) -> Vec<&str> {
    match &vl.source {
        fmp12::valuelists::Source::Custom(v) => {
            v.split(['\r', '\n']).filter(|m| !m.is_empty()).collect()
        }
        _ => Vec::new(),
    }
}

/// A CSDL `SimpleIdentifier`: a letter or `_`, then letters, digits or
/// `_`, 128 characters at most. Stricter than the standard for a few
/// Unicode digit and mark classes, which only drops a declaration.
fn simple_identifier(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_alphabetic() || f == '_')
        && c.all(|x| x.is_alphabetic() || x.is_ascii_digit() || x == '_')
        && s.chars().count() <= 128
}

/// The value lists (name, members) and scripts (id, name) that
/// `$metadata` may declare without breaking the document: a name must be
/// a `SimpleIdentifier` not yet taken (by an entity type, the container
/// or an earlier declaration), a member likewise within its list. Others
/// are left out ("Extra Large", "1", a second script of the same name).
fn declarations<'a>(
    mut taken: HashSet<String>,
    lists: Vec<(&'a str, Vec<&'a str>)>,
    scripts: &'a [(u32, String)],
) -> Declared<'a> {
    let mut free = |n: &str| simple_identifier(n) && taken.insert(n.to_string());
    let enums = lists
        .into_iter()
        .filter(|(n, _)| free(n))
        .map(|(n, members)| {
            let mut seen = HashSet::new();
            let members = members
                .into_iter()
                .filter(|m| simple_identifier(m) && seen.insert(*m))
                .collect();
            (n, members)
        })
        .collect();
    let actions = scripts
        .iter()
        .filter(|(_, n)| free(n))
        .map(|(id, n)| (*id, n.as_str()))
        .collect();
    (enums, actions)
}

/// Value lists with their members, and scripts.
type Declared<'a> = (Vec<(&'a str, Vec<&'a str>)>, Vec<(u32, &'a str)>);

/// [`declarations`] of a hosted file.
fn declared<'a>(db: &'a Database, scripts: &'a [(u32, String)], ns: &str) -> Declared<'a> {
    let mut taken: HashSet<String> = sets(db).into_iter().map(|s| s.name).collect();
    taken.insert(container_name(db, ns));
    let open = |id: u32| {
        db.session()
            .is_none_or(|s| s.privileges().value_list(id) != fmp12::security::NO_ACCESS)
    };
    let lists = db
        .value_lists
        .iter()
        .filter(|vl| open(vl.id))
        .map(|vl| (vl.name.as_str(), enum_members(vl)))
        .collect();
    declarations(taken, lists, scripts)
}

/// The FileMaker annotations of an entity type: its table id and the
/// names of the record id and modification count properties.
fn table_annotations(table: u32) -> [(&'static str, Json); 3] {
    [
        ("TableID", json!(format!("FMTID:{table}"))),
        ("BestRowID", json!("ROWID")),
        ("RowVersion", json!("ROWMODID")),
    ]
}

/// Annotations as CSDL XML elements.
fn xml_annotations(list: &[(&str, Json)]) -> String {
    list.iter()
        .map(|(t, v)| {
            let (kind, v) = match v {
                Json::Bool(b) => ("Bool", b.to_string()),
                Json::Number(n) => ("Int", n.to_string()),
                Json::String(s) => ("String", xml(s)),
                v => ("String", xml(&v.to_string())),
            };
            format!("<Annotation Term=\"{FM}{t}\" {kind}=\"{v}\"/>")
        })
        .collect()
}

/// `GET /{db}/$metadata`: the CSDL of every entity set.
fn metadata(db: &Database, scripts: &[(u32, String)], ns_raw: &str) -> Reply {
    let cname = xml(&container_name(db, ns_raw));
    let ns = xml(ns_raw);
    let mut types = String::new();
    let mut container = String::new();
    for s in listed(db) {
        let Some(t) = db.table(s.table) else { continue };
        let name = xml(&s.name);
        let key = key_field(db, s.table);
        let key_name = t.field(key).map_or("ROWID".to_string(), |f| xml(&f.name));
        types.push_str(&format!(
            "<EntityType Name=\"{name}\"><Key><PropertyRef Name=\"{key_name}\"/></Key>"
        ));
        for f in open_fields(db, s.table) {
            let null = if f.id == key {
                " Nullable=\"false\""
            } else {
                ""
            };
            types.push_str(&format!(
                "<Property Name=\"{}\" Type=\"{}\"{null}>{}</Property>",
                xml(&f.name),
                edm(f.data_type),
                xml_annotations(&field_annotations(db, ns_raw, f))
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
        let mut nav = navigation(db, s.to);
        nav.retain(|n| viewable(db, n.table));
        for n in &nav {
            types.push_str(&format!(
                "<NavigationProperty Name=\"{0}\" Type=\"Collection({ns}.{0})\"/>",
                xml(&n.name)
            ));
        }
        types.push_str(&xml_annotations(&table_annotations(s.table)));
        types.push_str("</EntityType>");
        container.push_str(&format!(
            "<EntitySet Name=\"{name}\" EntityType=\"{ns}.{name}\"><Annotation Term=\"{CONCURRENCY}\"><Collection><PropertyPath>ROWMODID</PropertyPath></Collection></Annotation>"
        ));
        for n in &nav {
            container.push_str(&format!(
                "<NavigationPropertyBinding Path=\"{0}\" Target=\"{0}\"/>",
                xml(&n.name)
            ));
        }
        container.push_str("</EntitySet>");
    }
    let (enums, actions) = declared(db, scripts, ns_raw);
    for (name, members) in enums {
        types.push_str(&format!("<EnumType Name=\"{}\">", xml(name)));
        for (i, m) in members.iter().enumerate() {
            types.push_str(&format!("<Member Name=\"{}\" Value=\"{i}\"/>", xml(m)));
        }
        types.push_str("</EnumType>");
    }
    for (id, name) in actions {
        types.push_str(&format!(
            "<Action Name=\"{}\"><Parameter Name=\"scriptParameterValue\" Type=\"Edm.String\"/>{}</Action>",
            xml(name),
            xml_annotations(&[("ScriptID", json!(format!("FMSID:{id}")))])
        ));
    }
    let doc = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<edmx:Edmx Version=\"4.0\" xmlns:edmx=\"http://docs.oasis-open.org/odata/ns/edmx\"><edmx:Reference Uri=\"https://oasis-tcs.github.io/odata-vocabularies/vocabularies/Org.OData.Core.V1.xml\"><edmx:Include Namespace=\"Org.OData.Core.V1\"/></edmx:Reference><edmx:DataServices><Schema Namespace=\"{ns}\" xmlns=\"http://docs.oasis-open.org/odata/ns/edm\">{types}<EntityContainer Name=\"{cname}\">{container}</EntityContainer></Schema></edmx:DataServices></edmx:Edmx>"
    );
    body(200, "application/xml; charset=utf-8", doc.into_bytes())
}

/// `GET /{db}/$metadata?$format=json`: the same model in CSDL JSON
/// (OData 4.01 CSDL JSON format).
fn metadata_json(db: &Database, scripts: &[(u32, String)], ns: &str) -> Json {
    let mut schema = Map::new();
    let mut container = Map::new();
    container.insert("$Kind".into(), json!("EntityContainer"));
    let q = |n: &str| format!("{ns}.{n}");
    for s in listed(db) {
        let Some(t) = db.table(s.table) else { continue };
        let key = key_field(db, s.table);
        let key_name = t.field(key).map_or("ROWID".to_string(), |f| f.name.clone());
        let mut ty = Map::new();
        ty.insert("$Kind".into(), json!("EntityType"));
        ty.insert("$Key".into(), json!([key_name]));
        for f in open_fields(db, s.table) {
            let mut p = json!({"$Type": edm(f.data_type)});
            if f.id == key {
                p["$Nullable"] = json!(false);
            }
            for (t, v) in field_annotations(db, ns, f) {
                p[format!("@{FM}{t}")] = v;
            }
            ty.insert(f.name.clone(), p);
        }
        let mut rowid = json!({"$Type": "Edm.Decimal"});
        if key == ROWID {
            rowid["$Nullable"] = json!(false);
        }
        ty.insert("ROWID".into(), rowid);
        ty.insert("ROWMODID".into(), json!({"$Type": "Edm.Decimal"}));
        for (t, v) in table_annotations(s.table) {
            ty.insert(format!("@{FM}{t}"), v);
        }
        let mut bindings = Map::new();
        for n in navigation(db, s.to) {
            if !viewable(db, n.table) {
                continue;
            }
            ty.insert(
                n.name.clone(),
                json!({"$Kind": "NavigationProperty", "$Type": q(&n.name), "$Collection": true}),
            );
            bindings.insert(n.name.clone(), json!(n.name));
        }
        schema.insert(s.name.clone(), Json::Object(ty));
        let mut set = json!({"$Collection": true, "$Type": q(&s.name)});
        set[format!("@{CONCURRENCY}")] = json!(["ROWMODID"]);
        if !bindings.is_empty() {
            set["$NavigationPropertyBinding"] = Json::Object(bindings);
        }
        container.insert(s.name.clone(), set);
    }
    let cname = container_name(db, ns);
    schema.insert(cname.clone(), Json::Object(container));
    let (enums, actions) = declared(db, scripts, ns);
    for (name, members) in enums {
        let mut e = json!({"$Kind": "EnumType"});
        for (i, m) in members.iter().enumerate() {
            e[*m] = json!(i);
        }
        schema.insert(name.into(), e);
    }
    for (id, name) in actions {
        let a = json!([{"$Kind": "Action",
            "$Parameter": [{"$Name": "scriptParameterValue", "$Type": "Edm.String"}],
            format!("@{FM}ScriptID"): format!("FMSID:{id}")}]);
        schema.insert(name.into(), a);
    }
    json!({"$Version": "4.01", "$EntityContainer": q(&cname),
        "$Reference": {"https://oasis-tcs.github.io/odata-vocabularies/vocabularies/Org.OData.Core.V1.json":
            {"$Include": [{"$Namespace": "Org.OData.Core.V1"}]}},
        ns: Json::Object(schema)})
}

/// A value as `$filter` compares it.
#[derive(Debug, Clone, PartialEq)]
enum Lit {
    Null,
    Bool(bool),
    Num(f64),
    /// A number with more digits than `f64` keeps.
    Long(Num),
    Str(String),
    /// An `Edm.Duration`, in seconds.
    Dur(f64),
}

impl Lit {
    fn of(j: &Json) -> Lit {
        match j {
            Json::Null => Lit::Null,
            Json::Bool(b) => Lit::Bool(*b),
            Json::Number(n) => Lit::number(&n.to_string()).unwrap_or(Lit::Null),
            Json::String(s) => Lit::Str(s.clone()),
            j => Lit::Str(j.to_string()),
        }
    }

    /// A number as written, exact.
    fn number(s: &str) -> Option<Lit> {
        if s.bytes().filter(u8::is_ascii_digit).count() > 15
            && let Some(n) = calc::num::parse(s)
        {
            return Some(Lit::Long(n));
        }
        s.parse().ok().map(Lit::Num)
    }

    fn decimal(&self) -> Option<Num> {
        match self {
            Lit::Num(n) => calc::num::from_f64(*n),
            Lit::Long(n) => Some(n.clone()),
            Lit::Str(s) => calc::num::parse(s.trim()),
            _ => None,
        }
    }

    /// The value in a reply.
    fn json(&self) -> Json {
        match self {
            Lit::Bool(b) => json!(b),
            Lit::Num(_) | Lit::Long(_) => self.decimal().map_or(Json::Null, |n| num_json(&n)),
            l => l.text().map_or(Json::Null, Json::String),
        }
    }

    fn text(&self) -> Option<String> {
        match self {
            Lit::Str(s) => Some(s.clone()),
            Lit::Long(n) => Some(calc::num::plain(&n.visible())),
            Lit::Num(n) => Some(n.to_string()),
            Lit::Bool(b) => Some(b.to_string()),
            Lit::Dur(d) => Some(iso_duration(*d)),
            Lit::Null => None,
        }
    }
}

/// A number as JSON writes it (`0.5`, no exponent).
fn num_json(n: &Num) -> Json {
    serde_json::from_str(&calc::num::plain(&n.visible())).unwrap_or(Json::Null)
}

fn compare(a: &Lit, b: &Lit) -> Option<Ordering> {
    match (a, b) {
        (Lit::Long(_), Lit::Num(_) | Lit::Long(_) | Lit::Str(_))
        | (Lit::Num(_) | Lit::Str(_), Lit::Long(_)) => {
            Some(calc::num::cmp(&a.decimal()?, &b.decimal()?))
        }
        (Lit::Num(x), Lit::Num(y)) => x.partial_cmp(y),
        (Lit::Str(x), Lit::Str(y)) => {
            // `…09Z` comes before `…09.25Z`, though `.` comes before `Z`.
            let stamp = |s: &'_ str| s.ends_with('Z') && s.as_bytes().get(10) == Some(&b'T');
            let n = usize::from(stamp(x) && stamp(y));
            Some(x[..x.len() - n].cmp(&y[..y.len() - n]))
        }
        (Lit::Bool(x), Lit::Bool(y)) => Some(x.cmp(y)),
        (Lit::Dur(_), _) | (_, Lit::Dur(_)) => duration(a)?.partial_cmp(&duration(b)?),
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

/// The fraction of a second of a stored time, as ISO writes it: empty,
/// `.25`; thousandths at most, cut.
fn stored_frac(t: &Num) -> String {
    let text = calc::num::plain(&t.visible());
    let f = text.split_once('.').map_or("", |(_, f)| f);
    let f = f.get(..3).unwrap_or(f).trim_end_matches('0');
    if f.is_empty() || text.starts_with('-') {
        String::new()
    } else {
        format!(".{f}")
    }
}

/// A stored time in ISO 8601.
fn iso_clock(t: &Num) -> String {
    let secs = calc::num::floor_stored(t).unwrap_or(0);
    format!("{}{}", iso_time(secs), stored_frac(t))
}

/// A timestamp in ISO 8601: the stored time, marked UTC.
fn iso_stamp(t: &Num) -> String {
    let secs = calc::num::floor_stored(t).unwrap_or(0).rem_euclid(86_400);
    let day = iso_date(calc::value::ts_date(t));
    format!("{day}T{}{}Z", iso_time(secs), stored_frac(t))
}

/// Repetition `rep` of a field as OData writes it: numbers as JSON numbers, dates,
/// times and timestamps in ISO 8601, containers as their file name, empty
/// values as `null`; record id and modification count as numbers. The
/// caller has checked that the record is viewable.
fn prop_rep(db: &Database, table: u32, r: usize, f: u32, rep: u32) -> Json {
    if f == ROWID || f == ROWMODID {
        let rec = db.table(table).and_then(|t| t.records.get(r));
        return rec.map_or(Json::Null, |x| {
            json!(if f == ROWID { x.id } else { x.modifications })
        });
    }
    // ponytail: null for what the account may not see (to verify).
    if db.field_access(table, f) == fmp12::security::NO_ACCESS {
        return Json::Null;
    }
    let dt = data_type(db, table, f);
    let v = match db.value_rep(table, r, f, rep) {
        // In a file whose decimal separator is a comma, the engine gives a
        // time with a fraction of a second as text: its US form, but for
        // that comma.
        Value::Text(t) if matches!(dt, DataType::Time | DataType::Timestamp) => {
            engine::typed(&t.replace(db.locale.decimal, "."), dt)
        }
        v => v,
    };
    match v {
        Value::Container(c) if c.name.is_empty() && c.path.is_empty() && c.data.is_empty() => {
            Json::Null
        }
        Value::Container(c) => Json::String(c.name),
        Value::Date(d) => Json::String(iso_date(d)),
        Value::Time(t) => Json::String(iso_clock(&t)),
        Value::Timestamp(t) => Json::String(iso_stamp(&t)),
        Value::Number(n) if dt == DataType::Number => num_json(&n),
        v => {
            let t = v.to_text();
            if t.is_empty() {
                Json::Null
            } else if dt == DataType::Number {
                dataapi::number_json(t)
            } else {
                Json::String(t)
            }
        }
    }
}

/// A field's value: its first repetition.
fn prop(db: &Database, table: u32, r: usize, f: u32) -> Json {
    prop_rep(db, table, r, f, 1)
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

/// The rest of a word that starts with `w`; a quoted name after a `/`
/// belongs to it, quotes kept (`o/"Unit Cost"`).
fn path(mut w: String, it: &mut std::iter::Peekable<std::str::Chars>) -> R<String> {
    while let Some(&x) = it.peek() {
        if x == '"' && w.ends_with('/') {
            it.next();
            w.push('"');
            loop {
                let c = it.next().ok_or(BAD_PARAMETER)?;
                w.push(c);
                if c == '"' {
                    break;
                }
            }
            continue;
        }
        if x.is_whitespace() || "(),'\"".contains(x) {
            break;
        }
        w.push(x);
        it.next();
    }
    Ok(w)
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
                if c == '\'' {
                    out.push(Tok::Str(t));
                } else if it.peek() == Some(&'/') {
                    out.push(Tok::Word(path(format!("\"{t}\""), &mut it)?));
                } else {
                    out.push(Tok::Name(t));
                }
            }
            _ => out.push(Tok::Word(path(String::new(), &mut it)?)),
        }
    }
    if out.len() > MAX_TOKENS {
        return Err(BAD_PARAMETER);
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
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

#[derive(Debug, Clone, PartialEq)]
enum Expr {
    Lit(Lit),
    /// A field of a row of the scope: 0 the entity, n the record of the
    /// n-th enclosing lambda variable.
    Prop(usize, u32),
    Not(Box<Expr>),
    Bin(Op, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
    /// A `$search` term, in lower case: one of the entity's fields
    /// contains it.
    Search(Vec<u32>, String),
    /// `nav/any(x: …)` (`all` false) or `nav/all(x: …)` over the related
    /// records of navigation property `to` of the scope's row `from`; the
    /// body sees them as the next scope. `nav/any()` without a body: any
    /// related record.
    Lambda {
        all: bool,
        from: usize,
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

/// Record `r` of occurrence `to`, which the account may view.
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
        let set = Set {
            to,
            table: t,
            name: String::new(),
        };
        related(self.db, self.to, self.r, &set)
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

/// Resolves, from occurrence `from`, a field (`field`) or a navigation
/// property (`nav`, its occurrence).
type NameFn<'a> = &'a dyn Fn(u32, &str) -> R<u32>;

/// The canonical functions of `$filter` (OData v4) and how many arguments
/// each takes.
fn arity(f: &str) -> Option<(usize, usize)> {
    Some(match f {
        "now" | "mindatetime" | "maxdatetime" => (0, 0),
        "tolower" | "toupper" | "trim" | "length" | "round" | "floor" | "ceiling" | "year"
        | "month" | "day" | "hour" | "minute" | "second" | "date" | "time" | "totalseconds"
        | "totaloffsetminutes" => (1, 1),
        "contains" | "startswith" | "endswith" | "concat" | "indexof" => (2, 2),
        "substring" => (2, 3),
        _ => return None,
    })
}

/// A literal as written in a URL: `null`, `true`, numbers; dates, times
/// and timestamps are kept as their ISO text (fields give theirs so).
fn word_lit(w: &str) -> Option<Lit> {
    match w {
        "null" => return Some(Lit::Null),
        "true" => return Some(Lit::Bool(true)),
        "false" => return Some(Lit::Bool(false)),
        _ => {}
    }
    let first = w.chars().next()?;
    // Not `inf` nor `nan`, which Rust reads as numbers.
    if (first.is_ascii_digit() || "+-.".contains(first))
        && w.contains(|c: char| c.is_ascii_digit())
        && let Some(n) = Lit::number(w)
    {
        return Some(n);
    }
    if first.is_ascii_digit() && w.contains(['-', ':']) {
        // Written as fields give theirs, since they compare as text:
        // timestamps in UTC (one without an offset is taken as written),
        // no zeros at the end of a fraction.
        return Some(Lit::Str(match instant(w) {
            Some((t, true)) => iso_instant(t, true),
            None if w.contains('.') => w.trim_end_matches('0').trim_end_matches('.').to_string(),
            _ => w.to_string(),
        }));
    }
    None
}

struct Parser<'a> {
    toks: Vec<Tok>,
    at: usize,
    depth: usize,
    /// Operators taken, up to [`MAX_OPS`].
    ops: usize,
    field: NameFn<'a>,
    nav: NameFn<'a>,
    /// The entity's occurrence.
    root: u32,
    /// The enclosing lambdas' variables and the occurrences they range
    /// over, outermost first.
    vars: Vec<(String, u32)>,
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

    /// One more operator of a chain.
    fn chain(&mut self, op: Op, a: Expr, b: Expr) -> R<Expr> {
        self.ops += 1;
        if self.ops > MAX_OPS {
            return Err(BAD_PARAMETER);
        }
        Ok(Expr::Bin(op, Box::new(a), Box::new(b)))
    }

    fn or(&mut self) -> R<Expr> {
        let mut e = self.and()?;
        while self.peek_word() == Some("or") {
            self.at += 1;
            let b = self.and()?;
            e = self.chain(Op::Or, e, b)?;
        }
        Ok(e)
    }

    fn and(&mut self) -> R<Expr> {
        let mut e = self.not()?;
        while self.peek_word() == Some("and") {
            self.at += 1;
            let b = self.not()?;
            e = self.chain(Op::And, e, b)?;
        }
        Ok(e)
    }

    /// Every nesting (`not`, parentheses, function arguments, lambdas)
    /// passes here.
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
        let left = self.additive()?;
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
        Ok(Expr::Bin(op, Box::new(left), Box::new(self.additive()?)))
    }

    /// `add`, `sub`; they bind less than `mul`, `div`, `divby`, `mod` and
    /// more than the comparisons (OData v4).
    fn additive(&mut self) -> R<Expr> {
        let mut e = self.multiplicative()?;
        loop {
            let op = match self.peek_word() {
                Some("add") => Op::Add,
                Some("sub") => Op::Sub,
                _ => return Ok(e),
            };
            self.at += 1;
            let b = self.multiplicative()?;
            e = self.chain(op, e, b)?;
        }
    }

    fn multiplicative(&mut self) -> R<Expr> {
        let mut e = self.primary()?;
        loop {
            let op = match self.peek_word() {
                Some("mul") => Op::Mul,
                Some("div" | "divby") => Op::Div,
                Some("mod") => Op::Mod,
                _ => return Ok(e),
            };
            self.at += 1;
            let b = self.primary()?;
            e = self.chain(op, e, b)?;
        }
    }

    /// A name's scope: outside lambdas the entity; inside, `v/rest` with
    /// `v` a lambda variable (or `$it`, the entity). (scope, occurrence,
    /// rest). Bare names inside a lambda are refused.
    fn scoped<'n>(&self, name: &'n str) -> R<(usize, u32, &'n str)> {
        if let Some(rest) = name.strip_prefix("$it/") {
            return Ok((0, self.root, rest));
        }
        if self.vars.is_empty() {
            return Ok((0, self.root, name));
        }
        let (v, rest) = find_top(name, '/')
            .map(|i| (&name[..i], &name[i + 1..]))
            .ok_or(BAD_PARAMETER)?;
        let i = self
            .vars
            .iter()
            .rposition(|(n, _)| n == v)
            .ok_or(BAD_PARAMETER)?;
        Ok((i + 1, self.vars[i].1, rest))
    }

    fn property(&self, name: &str) -> R<Expr> {
        let (scope, occ, f) = self.scoped(name)?;
        Ok(Expr::Prop(scope, (self.field)(occ, f)?))
    }

    /// `nav/any(x: body)`, `nav/all(x: body)`, `nav/any()`; `nav` is a
    /// navigation property of the entity or, in a lambda, `v/nav` of a
    /// variable's records (lambdas nest). The opening parenthesis is
    /// next.
    fn lambda(&mut self, path: &str, all: bool) -> R<Expr> {
        let (from, occ, nav) = self.scoped(path)?;
        let to = (self.nav)(occ, nav)?;
        self.at += 1;
        if self.toks.get(self.at) == Some(&Tok::Close) && !all {
            self.at += 1;
            return Ok(Expr::Lambda {
                all,
                from,
                to,
                body: None,
            });
        }
        // `x:` alone, or glued to the start of the body (`x:x/Item`).
        let Some(Tok::Word(w)) = self.toks.get(self.at).cloned() else {
            return Err(BAD_PARAMETER);
        };
        let (v, rest) = w.split_once(':').ok_or(BAD_PARAMETER)?;
        if v.is_empty()
            || !v.chars().all(|c| c.is_alphanumeric() || c == '_')
            || self.vars.iter().any(|(n, _)| n == v)
        {
            return Err(BAD_PARAMETER);
        }
        if rest.is_empty() {
            self.at += 1;
        } else {
            self.toks[self.at] = Tok::Word(rest.to_string());
        }
        self.vars.push((v.to_string(), to));
        let body = self.or();
        self.vars.pop();
        let body = body?;
        match self.next() {
            Some(Tok::Close) => Ok(Expr::Lambda {
                all,
                from,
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
                // `cast(x, Edm.String)`: a type, not a field.
                if f == "cast" {
                    self.at += 1;
                    let x = self.or()?;
                    return match (self.next(), self.next(), self.next()) {
                        (Some(Tok::Comma), Some(Tok::Word(t)), Some(Tok::Close)) => {
                            let t = Lit::Str(cast_type(&t)?.to_string());
                            Ok(Expr::Call(f, vec![x, Expr::Lit(t)]))
                        }
                        _ => Err(BAD_PARAMETER),
                    };
                }
                let (least, most) = arity(&f).ok_or(BAD_PARAMETER)?;
                self.at += 1;
                let mut args = Vec::new();
                if self.toks.get(self.at) == Some(&Tok::Close) {
                    self.at += 1;
                } else {
                    args.push(self.or()?);
                    loop {
                        match self.next() {
                            Some(Tok::Comma) => args.push(self.or()?),
                            Some(Tok::Close) => break,
                            _ => return Err(BAD_PARAMETER),
                        }
                    }
                }
                if args.len() < least || args.len() > most {
                    return Err(BAD_PARAMETER);
                }
                Ok(Expr::Call(f, args))
            }
            // `duration'P1DT2H'` (OData v4 literal).
            Tok::Word(w) if w.eq_ignore_ascii_case("duration") => match self.next() {
                Some(Tok::Str(d)) => Ok(Expr::Lit(Lit::Dur(
                    parse_duration(&d).ok_or(BAD_PARAMETER)?,
                ))),
                _ => Err(BAD_PARAMETER),
            },
            Tok::Word(w) => match word_lit(&w) {
                Some(l) => Ok(Expr::Lit(l)),
                None => self.property(&w),
            },
            _ => Err(BAD_PARAMETER),
        }
    }

    /// `$search` (OData v4): terms and `"phrases"`, `NOT`, then `AND` (or
    /// a space), then `OR`; parentheses. A term holds when one of
    /// `fields` contains it, case ignored.
    fn search_or(&mut self, fields: &[u32]) -> R<Expr> {
        let mut e = self.search_and(fields)?;
        while self.peek_word() == Some("OR") {
            self.at += 1;
            let b = self.search_and(fields)?;
            e = self.chain(Op::Or, e, b)?;
        }
        Ok(e)
    }

    fn search_and(&mut self, fields: &[u32]) -> R<Expr> {
        let mut e = self.search_not(fields)?;
        loop {
            match self.toks.get(self.at) {
                None | Some(Tok::Close) => return Ok(e),
                Some(Tok::Word(w)) if w == "OR" => return Ok(e),
                Some(Tok::Word(w)) if w == "AND" => self.at += 1,
                _ => {}
            }
            let b = self.search_not(fields)?;
            e = self.chain(Op::And, e, b)?;
        }
    }

    fn search_not(&mut self, fields: &[u32]) -> R<Expr> {
        self.depth += 1;
        let e = if self.depth > MAX_DEPTH {
            Err(BAD_PARAMETER)
        } else {
            self.search_term(fields)
        };
        self.depth -= 1;
        e
    }

    fn search_term(&mut self, fields: &[u32]) -> R<Expr> {
        let term = match self.next().ok_or(BAD_PARAMETER)? {
            Tok::Word(w) if w == "NOT" => return Ok(Expr::Not(Box::new(self.search_not(fields)?))),
            Tok::Open => {
                let e = self.search_or(fields)?;
                return match self.next() {
                    Some(Tok::Close) => Ok(e),
                    _ => Err(BAD_PARAMETER),
                };
            }
            Tok::Word(w) if w != "AND" && w != "OR" => w,
            Tok::Name(phrase) | Tok::Str(phrase) => phrase,
            _ => return Err(BAD_PARAMETER),
        };
        Ok(Expr::Search(fields.to_vec(), term.to_lowercase()))
    }
}

fn no_name(_: u32, _: &str) -> R<u32> {
    Err(BAD_PARAMETER)
}

fn parser<'a>(s: &str, root: u32, field: NameFn<'a>, nav: NameFn<'a>) -> R<Parser<'a>> {
    Ok(Parser {
        toks: tokens(s)?,
        at: 0,
        depth: 0,
        ops: 0,
        field,
        nav,
        root,
        vars: Vec::new(),
    })
}

#[cfg(test)]
fn parse_filter(s: &str, field: &dyn Fn(&str) -> R<u32>) -> R<Expr> {
    parse_filter_nav(s, 0, &|_, n| field(n), &no_name)
}

/// A `$filter` expression on the records of occurrence `root`.
fn parse_filter_nav(s: &str, root: u32, field: NameFn, nav: NameFn) -> R<Expr> {
    let mut p = parser(s, root, field, nav)?;
    let e = p.or()?;
    if p.at != p.toks.len() {
        return Err(BAD_PARAMETER);
    }
    Ok(e)
}

/// A `$search` expression over `fields` of the entity.
fn parse_search(s: &str, fields: &[u32]) -> R<Expr> {
    let mut p = parser(s, 0, &no_name, &no_name)?;
    let e = p.search_or(fields)?;
    if p.at != p.toks.len() {
        return Err(BAD_PARAMETER);
    }
    Ok(e)
}

fn eval(e: &Expr, row: &dyn Row) -> Lit {
    eval_in(e, &[row])
}

/// `e` with `rows` the scope: the entity, then the record of each
/// enclosing lambda variable.
fn eval_in(e: &Expr, rows: &[&dyn Row]) -> Lit {
    let truth = |e: &Expr| eval_in(e, rows) == Lit::Bool(true);
    match e {
        Expr::Lit(l) => l.clone(),
        Expr::Prop(s, f) => rows.get(*s).map_or(Lit::Null, |r| r.get(*f)),
        Expr::Lambda {
            all,
            from,
            to,
            body,
        } => {
            let Some(row) = rows.get(*from) else {
                return Lit::Null;
            };
            let related = row.related(*to);
            let holds = |x: &dyn Row| {
                body.as_ref().is_none_or(|b| {
                    let mut scope = rows.to_vec();
                    scope.push(x);
                    eval_in(b, &scope) == Lit::Bool(true)
                })
            };
            Lit::Bool(if *all {
                related.iter().all(|x| holds(x.as_ref()))
            } else {
                related.iter().any(|x| holds(x.as_ref()))
            })
        }
        Expr::Search(fields, term) => Lit::Bool(rows.first().is_some_and(|row| {
            fields.iter().any(|&f| {
                let t = row.get(f).text();
                t.is_some_and(|t| t.to_lowercase().contains(term))
            })
        })),
        Expr::Not(x) => Lit::Bool(!truth(x)),
        Expr::Bin(Op::And, a, b) => Lit::Bool(truth(a) && truth(b)),
        Expr::Bin(Op::Or, a, b) => Lit::Bool(truth(a) || truth(b)),
        Expr::Bin(op @ (Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Mod), a, b) => {
            arith(*op, &eval_in(a, rows), &eval_in(b, rows))
        }
        Expr::Bin(op, a, b) => {
            let (a, b) = (eval_in(a, rows), eval_in(b, rows));
            let both_null = a == Lit::Null && b == Lit::Null;
            let c = compare(&a, &b);
            Lit::Bool(match op {
                Op::Eq => both_null || c == Some(Ordering::Equal),
                Op::Ne => !both_null && c != Some(Ordering::Equal),
                Op::Gt => c == Some(Ordering::Greater),
                Op::Ge => matches!(c, Some(Ordering::Greater | Ordering::Equal)),
                Op::Lt => c == Some(Ordering::Less),
                Op::Le => matches!(c, Some(Ordering::Less | Ordering::Equal)),
                _ => false,
            })
        }
        Expr::Call(f, args) => {
            let v: Vec<Lit> = args.iter().map(|a| eval_in(a, rows)).collect();
            call(f, &v)
        }
    }
}

fn num(l: &Lit) -> Option<f64> {
    match l {
        Lit::Num(n) => Some(*n),
        Lit::Long(n) => Some(n.to_f64()),
        Lit::Str(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// `add`, `sub`, `mul`, `div`/`divby`, `mod` on numbers (fields are
/// `Edm.Decimal`: `div` does not truncate); `null` when a side is not a
/// number or the result is not finite (division by zero).
// ponytail: f64, so 0.1 add 0.2 is not exactly 0.3; FileMaker's own
// decimal numbers if that matters.
fn arith(op: Op, a: &Lit, b: &Lit) -> Lit {
    if let Some(l) = temporal(op, a, b) {
        return l;
    }
    let (Some(x), Some(y)) = (num(a), num(b)) else {
        return Lit::Null;
    };
    let v = match op {
        Op::Add => x + y,
        Op::Sub => x - y,
        Op::Mul => x * y,
        Op::Div => x / y,
        _ => x % y,
    };
    if v.is_finite() {
        Lit::Num(v)
    } else {
        Lit::Null
    }
}

/// Date and duration arithmetic (OData v4): a date or timestamp plus or
/// minus a duration, the difference of two dates or timestamps (a
/// duration), durations added, subtracted, multiplied or divided by a
/// number. `None` when the operands are not of these kinds.
fn temporal(op: Op, a: &Lit, b: &Lit) -> Option<Lit> {
    let at = |l: &Lit| match l {
        Lit::Str(s) => instant(s),
        _ => None,
    };
    let dur = |l: &Lit| match l {
        Lit::Num(_) | Lit::Long(_) => None,
        l => duration(l),
    };
    Some(match (op, at(a), dur(a), at(b), dur(b)) {
        (Op::Add | Op::Sub, Some((t, timed)), _, _, Some(d)) => {
            let t = if op == Op::Add { t + d } else { t - d };
            Lit::Str(iso_instant(t, timed))
        }
        (Op::Sub, Some((x, _)), _, Some((y, _)), _) => Lit::Dur(x - y),
        (Op::Add, _, Some(x), _, Some(y)) => Lit::Dur(x + y),
        (Op::Sub, _, Some(x), _, Some(y)) => Lit::Dur(x - y),
        (Op::Mul, _, Some(d), _, None) => Lit::Dur(d * num(b)?),
        (Op::Mul, _, None, _, Some(d)) => Lit::Dur(d * num(a)?),
        (Op::Div, _, Some(d), _, None) => match num(b)? {
            0.0 => Lit::Null,
            n => Lit::Dur(d / n),
        },
        _ => return None,
    })
}

/// An `Edm.Duration` value: a duration literal or ISO text
/// (`[-]PnDTnHnMn.nS`).
fn duration(l: &Lit) -> Option<f64> {
    match l {
        Lit::Dur(d) => Some(*d),
        Lit::Str(s) => parse_duration(s),
        _ => None,
    }
}

/// `[-]P[nD][T[nH][nM][nS]]` in seconds; years and months are refused
/// (`Edm.Duration` counts days and time only).
fn parse_duration(s: &str) -> Option<f64> {
    let (sign, s) = match s.strip_prefix('-') {
        Some(r) => (-1.0, r),
        None => (1.0, s),
    };
    let s = s.strip_prefix('P')?;
    let (days, time) = match s.split_once('T') {
        Some((_, "")) => return None,
        Some((d, t)) => (d, t),
        None => (s, ""),
    };
    let mut total = 0.0;
    let mut any = false;
    let mut part = |mut rest: &str, units: &[(char, f64)]| -> Option<()> {
        for &(u, secs) in units {
            if let Some(i) = rest.find(u) {
                total += rest[..i].parse::<f64>().ok().filter(|n| *n >= 0.0)? * secs;
                any = true;
                rest = &rest[i + 1..];
            }
        }
        rest.is_empty().then_some(())
    };
    part(days, &[('D', 86_400.0)])?;
    part(time, &[('H', 3_600.0), ('M', 60.0), ('S', 1.0)])?;
    any.then_some(sign * total)
}

/// Thousandths, rounded: durations and times are written to the
/// millisecond.
fn millis(secs: f64) -> i64 {
    (secs * 1000.0).round() as i64
}

/// The fraction of a second as ISO writes it: empty, `.25`.
fn frac(ms: i64) -> String {
    match ms % 1000 {
        0 => String::new(),
        f => format!(".{}", format!("{f:03}").trim_end_matches('0')),
    }
}

/// A duration in ISO 8601 (`P1DT2H0M0S`).
fn iso_duration(secs: f64) -> String {
    let sign = if secs < 0.0 { "-" } else { "" };
    let ms = millis(secs.abs());
    let whole = ms / 1000;
    format!(
        "{sign}P{}DT{}H{}M{}{}S",
        whole / 86_400,
        whole / 3600 % 24,
        whole / 60 % 60,
        whole % 60,
        frac(ms)
    )
}

/// An ISO date (`timed` false) or timestamp: seconds since day 0 of
/// [`calc::value::day_number`], in UTC, and whether it has a time.
fn instant(s: &str) -> Option<(f64, bool)> {
    let (d, t) = match s.split_once('T') {
        Some((d, t)) => (d, Some(t)),
        None => (s, None),
    };
    if d.len() != 10 || d.get(4..5) != Some("-") || d.get(7..8) != Some("-") {
        return None;
    }
    let (y, m, dd) = ymd(d)?;
    let day = calc::value::day_number(y, m, dd);
    // 30 February would be a day of March.
    if calc::value::civil(day) != (y, m, dd) {
        return None;
    }
    let day = day as f64 * 86_400.0;
    let Some(t) = t else {
        return Some((day, false));
    };
    let (clock, offset) = match t.strip_suffix('Z') {
        Some(c) => (c, 0.0),
        None => match t.rfind(['+', '-']) {
            Some(i) => {
                let (h, m) = t[i + 1..].split_once(':')?;
                let o = h.parse::<f64>().ok()? * 3600.0 + m.parse::<f64>().ok()? * 60.0;
                (&t[..i], if &t[i..=i] == "-" { -o } else { o })
            }
            None => (t, 0.0),
        },
    };
    let mut p = clock.splitn(3, ':');
    let h: f64 = p.next()?.parse().ok()?;
    let m: f64 = p.next()?.parse().ok()?;
    let sec: f64 = p.next().unwrap_or("0").parse().ok()?;
    let within = |x: f64, most: f64| (0.0..most).contains(&x);
    if !within(h, 24.0) || !within(m, 60.0) || !within(sec, 60.0) {
        return None;
    }
    Some((day + h * 3600.0 + m * 60.0 + sec - offset, true))
}

/// The ISO text of an [`instant`]: a date, or a timestamp in UTC.
fn iso_instant(secs: f64, timed: bool) -> String {
    let ms = millis(secs);
    let date = iso_date(ms.div_euclid(86_400_000));
    if !timed {
        return date;
    }
    let (ms, whole) = (ms.rem_euclid(86_400_000), ms.rem_euclid(86_400_000) / 1000);
    format!(
        "{date}T{}:{}:{}{}Z",
        two(whole / 3600),
        two(whole / 60 % 60),
        two(whole % 60),
        frac(ms)
    )
}

/// Year, month and day of an ISO date or timestamp.
fn ymd(s: &str) -> Option<(i64, i64, i64)> {
    let d = s.split('T').next()?;
    let mut p = d.splitn(3, '-').map(|x| x.parse::<i64>().ok());
    Some((p.next()??, p.next()??, p.next()??))
}

/// Hours, minutes and whole seconds of an ISO time or timestamp.
fn hms(s: &str) -> Option<(i64, i64, i64)> {
    let t = match s.split_once('T') {
        Some((_, t)) => t,
        None if s.contains(':') => s,
        None => return None,
    };
    let t = t.trim_end_matches('Z').split(['+', '-']).next()?;
    let mut p = t.splitn(3, ':');
    let h = p.next()?.parse().ok()?;
    let m = p.next()?.parse().ok()?;
    let s: f64 = p.next().unwrap_or("0").parse().ok()?;
    Some((h, m, s.floor() as i64))
}

/// A canonical function of `$filter` on its arguments' values; `null`
/// when an argument is `null` or of the wrong kind.
fn call(f: &str, v: &[Lit]) -> Lit {
    let text = |i: usize| v.get(i).and_then(Lit::text);
    let n = |i: usize| v.get(i).and_then(num);
    if let "contains" | "startswith" | "endswith" = f {
        let (Some(a), Some(b)) = (text(0), text(1)) else {
            return Lit::Bool(false);
        };
        return Lit::Bool(match f {
            "contains" => a.contains(&b),
            "startswith" => a.starts_with(&b),
            _ => a.ends_with(&b),
        });
    }
    let r = || -> Option<Lit> {
        Some(match f {
            "tolower" => Lit::Str(text(0)?.to_lowercase()),
            "toupper" => Lit::Str(text(0)?.to_uppercase()),
            "trim" => Lit::Str(text(0)?.trim().to_string()),
            "length" => Lit::Num(text(0)?.chars().count() as f64),
            "concat" => Lit::Str(text(0)? + &text(1)?),
            "indexof" => {
                let (a, b) = (text(0)?, text(1)?);
                Lit::Num(a.find(&b).map_or(-1.0, |i| a[..i].chars().count() as f64))
            }
            "substring" => {
                let s = text(0)?;
                let rest = s.chars().skip(n(1)?.max(0.0) as usize);
                Lit::Str(match v.get(2) {
                    Some(_) => rest.take(n(2)?.max(0.0) as usize).collect(),
                    None => rest.collect(),
                })
            }
            "cast" => cast(v.first()?, &text(1)?)?,
            "totalseconds" => Lit::Num(duration(v.first()?)?),
            // Timestamps are in UTC here, literals' offsets applied.
            "totaloffsetminutes" => {
                instant(&text(0)?).filter(|(_, timed)| *timed)?;
                Lit::Num(0.0)
            }
            "mindatetime" => Lit::Str("0001-01-01T00:00:00Z".into()),
            "maxdatetime" => Lit::Str("9999-12-31T23:59:59.999Z".into()),
            "round" => Lit::Num(n(0)?.round()),
            "floor" => Lit::Num(n(0)?.floor()),
            "ceiling" => Lit::Num(n(0)?.ceil()),
            "year" | "month" | "day" => {
                let (y, m, d) = ymd(&text(0)?)?;
                Lit::Num(match f {
                    "year" => y,
                    "month" => m,
                    _ => d,
                } as f64)
            }
            "hour" | "minute" | "second" => {
                let (h, m, s) = hms(&text(0)?)?;
                Lit::Num(match f {
                    "hour" => h,
                    "minute" => m,
                    _ => s,
                } as f64)
            }
            "date" => {
                let (y, m, d) = ymd(&text(0)?)?;
                Lit::Str(format!("{y:04}-{}-{}", two(m), two(d)))
            }
            "time" => {
                let (h, m, s) = hms(&text(0)?)?;
                Lit::Str(iso_time(h * 3600 + m * 60 + s))
            }
            "now" => match calc::functions::builtin_get("CurrentTimestamp")? {
                Value::Timestamp(t) => Lit::Str(iso_stamp(&t)),
                _ => return None,
            },
            _ => return None,
        })
    };
    r().unwrap_or(Lit::Null)
}

// ---- query options ----

/// The query options of a request or of one `$expand` item.
#[derive(Debug, Default)]
struct Opts {
    filter: Option<String>,
    search: Option<String>,
    select: Option<Vec<String>>,
    /// (field, descending)
    orderby: Vec<(String, bool)>,
    top: Option<usize>,
    skip: usize,
    count: bool,
    expand: Vec<(String, Opts)>,
    apply: Option<String>,
    compute: Option<String>,
    /// The options as given, for `@odata.nextLink`.
    given: Vec<(String, String)>,
}

/// Where `c` first is outside quotes.
fn find_top(s: &str, c: char) -> Option<usize> {
    let mut quote = None;
    s.char_indices().find_map(|(i, x)| {
        match (quote, x) {
            (Some(q), x) if x == q => quote = None,
            (Some(_), _) => {}
            (None, x) if x == c => return Some(i),
            (None, '\'' | '"') => quote = Some(x),
            _ => {}
        }
        None
    })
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

/// `Field desc,Other` as (field, descending).
fn order_items(v: &str) -> Vec<(String, bool)> {
    split_top(v, ',')
        .into_iter()
        .map(|item| {
            let (f, desc) = match item.rsplit_once(' ') {
                Some((f, d)) if d.eq_ignore_ascii_case("desc") => (f, true),
                Some((f, d)) if d.eq_ignore_ascii_case("asc") => (f, false),
                _ => (item, false),
            };
            (f.trim().to_string(), desc)
        })
        .collect()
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
            if k.starts_with('$') {
                if o.given.iter().any(|(g, _)| *g == k) {
                    return Err(BAD_PARAMETER);
                }
                o.given.push((k.clone(), v.clone()));
            }
            match k.as_str() {
                "$filter" => o.filter = Some(v),
                "$search" => o.search = Some(v),
                "$select" => {
                    o.select = Some(split_top(&v, ',').iter().map(|s| s.to_string()).collect())
                }
                "$orderby" => o.orderby = order_items(&v),
                "$apply" | "$compute" if tokens(&v).is_err() => {
                    return Err(BAD_PARAMETER);
                }
                "$apply" => o.apply = Some(v),
                "$compute" if split_top(&v, ',').len() > MAX_COLUMNS => {
                    return Err(BAD_PARAMETER);
                }
                "$compute" => o.compute = Some(v),
                "$top" => o.top = Some(num(&v)?),
                "$skip" => o.skip = num(&v)?,
                "$count" => {
                    o.count = match v.trim().to_ascii_lowercase().as_str() {
                        "true" => true,
                        "false" => false,
                        _ => return Err(BAD_PARAMETER),
                    }
                }
                "$expand" => {
                    for item in split_top(&v, ',') {
                        let (name, inner) = match find_top(item, '(') {
                            Some(i) => (
                                &item[..i],
                                item[i + 1..].strip_suffix(')').ok_or(BAD_PARAMETER)?,
                            ),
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
                            .push((unquote(name).to_string(), Opts::parse_at(sub, depth + 1)?));
                    }
                }
                "$format" if depth == 0 => {}
                // An unknown or misspelled option would silently change
                // what is returned; options without `$` are the client's
                // own (OData v4).
                k if k.starts_with('$') => return Err(BAD_PARAMETER),
                _ => {}
            }
        }
        // `$select=Orders/Item` selects in the expanded records.
        let mut own = o.select.take();
        for (nav, sub) in &mut o.expand {
            let Some(own) = &mut own else { break };
            own.retain(|s| match find_top(s, '/') {
                Some(i) if unquote(&s[..i]).eq_ignore_ascii_case(nav) => {
                    let rest = s[i + 1..].to_string();
                    sub.select.get_or_insert_default().push(rest);
                    false
                }
                _ => true,
            });
        }
        o.select = own;
        Ok(o)
    }

    /// Whether an option that chooses or orders records is given: they
    /// mean nothing on a single record, and are refused rather than
    /// ignored there.
    fn chooses(&self) -> bool {
        self.filter.is_some() || self.pages()
    }

    /// [`Opts::chooses`], `$filter` apart.
    fn pages(&self) -> bool {
        self.search.is_some()
            || self.apply.is_some()
            || self.top.is_some()
            || self.skip != 0
            || self.count
            || !self.orderby.is_empty()
    }

    /// How many of `count` records `$skip` and `$top` leave.
    fn wanted(&self, count: usize) -> usize {
        count
            .saturating_sub(self.skip)
            .min(self.top.unwrap_or(usize::MAX))
    }

    /// The query of the page after `n` records of this one.
    fn next(&self, n: usize) -> String {
        let mut q: Vec<String> = self
            .given
            .iter()
            .filter(|(k, _)| k != "$skip" && k != "$top")
            .map(|(k, v)| format!("{k}={}", url_enc(v)))
            .collect();
        if let Some(t) = self.top {
            q.push(format!("$top={}", t.saturating_sub(n)));
        }
        q.push(format!("$skip={}", self.skip + n));
        q.join("&")
    }
}

// ---- $apply, $compute ----

/// Where the word `w` (spaces included) last is outside parentheses and
/// quotes: `(before, after)`.
fn split_word<'s>(s: &'s str, w: &str) -> R<(&'s str, &'s str)> {
    let (mut depth, mut quote, mut at) = (0i32, None, None);
    for (i, c) in s.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => depth -= 1,
            (None, ' ') if depth == 0 && s[i..].starts_with(w) => at = Some(i),
            _ => {}
        }
    }
    let i = at.ok_or(BAD_PARAMETER)?;
    let (a, b) = (s[..i].trim(), s[i + w.len()..].trim());
    if a.is_empty() || unquote(b).is_empty() {
        return Err(BAD_PARAMETER);
    }
    Ok((a, b))
}

/// The aggregated records of `$apply`: named columns.
struct Table {
    cols: Vec<String>,
    rows: Vec<Vec<Json>>,
}

/// A row of a [`Table`]: field n is column n.
struct Cells<'a>(&'a [Json]);

impl Row for Cells<'_> {
    fn get(&self, f: u32) -> Lit {
        self.0.get(f as usize).map_or(Lit::Null, Lit::of)
    }
    fn related(&self, _: u32) -> Vec<Box<dyn Row + '_>> {
        Vec::new()
    }
}

impl Table {
    fn col(&self, name: &str) -> R<usize> {
        let name = unquote(name);
        self.cols
            .iter()
            .position(|c| c == name)
            .ok_or(FIELD_MISSING)
    }

    fn parse(&self, f: &str) -> R<Expr> {
        let col = |_: u32, n: &str| self.col(n).map(|c| c as u32);
        parse_filter_nav(f, 0, &col, &no_name)
    }

    fn filter(&mut self, f: &str) -> R<()> {
        let e = self.parse(f)?;
        self.rows.retain(|r| eval(&e, &Cells(r)) == Lit::Bool(true));
        Ok(())
    }

    /// Sorts by columns, empty values first.
    fn sort(&mut self, keys: &[(String, bool)]) -> R<()> {
        let keys: Vec<(usize, bool)> = keys
            .iter()
            .map(|(n, desc)| Ok((self.col(n)?, *desc)))
            .collect::<R<_>>()?;
        self.rows.sort_by(|a, b| {
            keys.iter()
                .map(|&(c, desc)| {
                    let o = match (a[c].is_null(), b[c].is_null()) {
                        (false, false) => {
                            compare(&Lit::of(&a[c]), &Lit::of(&b[c])).unwrap_or(Ordering::Equal)
                        }
                        (x, y) => y.cmp(&x),
                    };
                    if desc { o.reverse() } else { o }
                })
                .find(|o| o.is_ne())
                .unwrap_or(Ordering::Equal)
        });
        Ok(())
    }

    /// The rows as entities, with the columns of `$select`.
    fn entities(self, select: Option<&[String]>) -> R<Vec<Json>> {
        let cols: Vec<usize> = match select {
            Some(names) if !names.iter().any(|n| n == "*") => {
                names.iter().map(|n| self.col(n)).collect::<R<_>>()?
            }
            _ => (0..self.cols.len()).collect(),
        };
        let entity = |r: &Vec<Json>| {
            let m = cols.iter().map(|&c| (self.cols[c].clone(), r[c].clone()));
            Json::Object(m.collect())
        };
        Ok(self.rows.iter().map(entity).collect())
    }
}

/// What a transformation of `$apply` takes and gives: records, or the
/// result of an aggregation.
enum Stage {
    Records(Vec<usize>),
    Table(Table),
}

impl Stage {
    fn len(&self) -> usize {
        match self {
            Stage::Records(r) => r.len(),
            Stage::Table(t) => t.rows.len(),
        }
    }

    /// An expression's value on every row.
    fn values(&self, db: &Database, set: &Set, e: &str) -> R<Vec<Lit>> {
        Ok(match self {
            Stage::Records(rows) => {
                let e = parse_on(db, set, e)?;
                rows.iter().map(|&r| eval(&e, &rec(db, set, r))).collect()
            }
            Stage::Table(t) => {
                let e = t.parse(e)?;
                t.rows.iter().map(|r| eval(&e, &Cells(r))).collect()
            }
        })
    }

    /// The name of a field or column as the reply writes it.
    fn name(&self, db: &Database, set: &Set, name: &str) -> R<String> {
        match self {
            Stage::Records(_) => {
                let f = field_id(db, set.table, name)?;
                let field = db.table(set.table).and_then(|t| t.field(f));
                Ok(field.map_or_else(|| unquote(name).to_string(), |f| f.name.clone()))
            }
            Stage::Table(t) => Ok(t.cols[t.col(name)?].clone()),
        }
    }

    /// `aggregate` over the rows with the same `keys` (all of them
    /// without keys): the keys, then the aggregates.
    fn group(&self, db: &Database, set: &Set, keys: &[&str], aggregates: &str) -> R<Table> {
        let aggregates = split_top(aggregates, ',');
        if keys.len() + aggregates.len() > MAX_COLUMNS {
            return Err(BAD_PARAMETER);
        }
        let mut cols = Vec::new();
        let mut key_values = Vec::new();
        for k in keys {
            let name = self.name(db, set, k)?;
            key_values.push(self.values(db, set, &format!("\"{name}\""))?);
            cols.push(name);
        }
        // Rows of each group, in the order the groups first appear.
        let mut groups: Vec<(Vec<Json>, Vec<usize>)> = Vec::new();
        let mut index = std::collections::HashMap::new();
        for r in 0..self.len() {
            let key: Vec<Json> = key_values.iter().map(|v| v[r].json()).collect();
            let i = *index.entry(json!(key).to_string()).or_insert(groups.len());
            if i == groups.len() {
                groups.push((key, Vec::new()));
            }
            groups[i].1.push(r);
        }
        if keys.is_empty() && groups.is_empty() {
            groups.push(Default::default());
        }
        let members: Vec<Vec<usize>> = groups.iter().map(|g| g.1.clone()).collect();
        let mut rows: Vec<Vec<Json>> = groups.into_iter().map(|g| g.0).collect();
        for item in aggregates {
            let (what, alias) = split_word(item, " as ")?;
            let of = match what {
                "$count" => None,
                _ => {
                    let (e, method) = split_word(what, " with ")?;
                    Some((self.values(db, set, e)?, method))
                }
            };
            for (row, m) in rows.iter_mut().zip(&members) {
                row.push(match &of {
                    None => json!(m.len()),
                    Some((v, method)) => aggregate(method, m.iter().map(|&r| &v[r]))?,
                });
            }
            cols.push(unquote(alias).to_string());
        }
        let distinct: HashSet<&String> = cols.iter().collect();
        if cols.is_empty() || distinct.len() != cols.len() {
            return Err(BAD_PARAMETER);
        }
        Ok(Table { cols, rows })
    }
}

/// An aggregation method over the values that are not `null`.
fn aggregate<'v>(method: &str, values: impl Iterator<Item = &'v Lit>) -> R<Json> {
    let values = values.filter(|v| **v != Lit::Null);
    if method == "countdistinct" {
        return Ok(json!(
            values.filter_map(Lit::text).collect::<HashSet<_>>().len()
        ));
    }
    let best = |want: Ordering| {
        move |a: &'v Lit, b: &'v Lit| if compare(b, a) == Some(want) { b } else { a }
    };
    let v = match method {
        "min" => values.reduce(best(Ordering::Less)).cloned(),
        "max" => values.reduce(best(Ordering::Greater)).cloned(),
        "sum" | "average" => {
            let numbers: Vec<Num> = values.filter_map(Lit::decimal).collect();
            if numbers.is_empty() {
                None
            } else {
                let sum = calc::num::sum(&numbers).ok();
                let n = calc::num::int(numbers.len() as i64);
                let whole = method == "sum";
                sum.and_then(|s| match whole {
                    true => Some(s),
                    false => calc::num::div(&s, &n, &Default::default()).ok(),
                })
                .map(Lit::Long)
            }
        }
        _ => return Err(BAD_PARAMETER),
    };
    Ok(v.map_or(Json::Null, |v| v.json()))
}

/// `$apply`: up to three transformations, `aggregate`, `groupby`,
/// `filter`, `orderby` and `top`, in sequence (public Claris
/// documentation).
fn apply(db: &Database, set: &Set, rows: Vec<usize>, s: &str) -> R<Stage> {
    let steps = split_top(s, '/');
    if steps.is_empty() || steps.len() > 3 {
        return Err(BAD_PARAMETER);
    }
    let mut stage = Stage::Records(rows);
    for step in steps {
        let i = find_top(step, '(').ok_or(BAD_PARAMETER)?;
        let inner = step[i + 1..].strip_suffix(')').ok_or(BAD_PARAMETER)?;
        stage = match (step[..i].trim(), stage) {
            ("filter", Stage::Records(mut r)) => {
                filter(db, set, &mut r, inner)?;
                Stage::Records(r)
            }
            ("filter", Stage::Table(mut t)) => {
                t.filter(inner)?;
                Stage::Table(t)
            }
            ("orderby", Stage::Records(mut r)) => {
                sort(db, set, &mut r, &order_items(inner))?;
                Stage::Records(r)
            }
            ("orderby", Stage::Table(mut t)) => {
                t.sort(&order_items(inner))?;
                Stage::Table(t)
            }
            ("top", stage) => {
                let n = inner.trim().parse().map_err(|_| BAD_PARAMETER)?;
                match stage {
                    Stage::Records(mut r) => {
                        r.truncate(n);
                        Stage::Records(r)
                    }
                    Stage::Table(mut t) => {
                        t.rows.truncate(n);
                        Stage::Table(t)
                    }
                }
            }
            ("aggregate", stage) => Stage::Table(stage.group(db, set, &[], inner)?),
            ("groupby", stage) => {
                let parts = split_top(inner, ',');
                let within = |s: &'_ str, open: &str| -> Option<(usize, usize)> {
                    let rest = s.strip_prefix(open)?.strip_suffix(')')?;
                    Some((open.len(), open.len() + rest.len()))
                };
                let (keys, aggregates) = match parts.as_slice() {
                    [k] => (*k, ""),
                    [k, a] => {
                        let (x, y) = within(a, "aggregate(").ok_or(BAD_PARAMETER)?;
                        (*k, &a[x..y])
                    }
                    _ => return Err(BAD_PARAMETER),
                };
                let (x, y) = within(keys, "(").ok_or(BAD_PARAMETER)?;
                let keys = split_top(&keys[x..y], ',');
                if keys.is_empty() {
                    return Err(BAD_PARAMETER);
                }
                Stage::Table(stage.group(db, set, &keys, aggregates)?)
            }
            _ => return Err(BAD_PARAMETER),
        };
    }
    Ok(stage)
}

/// The type of a `cast` that is known, without `Edm.`.
fn cast_type(name: &str) -> R<&str> {
    name.strip_prefix("Edm.")
        .filter(|t| {
            matches!(
                *t,
                "String"
                    | "Decimal"
                    | "Double"
                    | "Single"
                    | "Boolean"
                    | "Date"
                    | "TimeOfDay"
                    | "DateTimeOffset"
                    | "Duration"
                    | "Byte"
                    | "SByte"
                    | "Int16"
                    | "Int32"
                    | "Int64"
            )
        })
        .ok_or(BAD_PARAMETER)
}

/// `v` as type `ty` ([`cast_type`]); `None` when it has no such value. A
/// number cast to a boolean or a timestamp stays as it is (public Claris
/// documentation).
fn cast(v: &Lit, ty: &str) -> Option<Lit> {
    let number = matches!(v, Lit::Num(_) | Lit::Long(_));
    Some(match (ty, v) {
        (_, Lit::Null) => Lit::Null,
        ("String", v) => Lit::Str(v.text()?),
        ("Decimal" | "Double" | "Single", v) => {
            Lit::number(&calc::num::plain(&v.decimal()?.visible()))?
        }
        ("Boolean" | "DateTimeOffset", v) if number => v.clone(),
        ("Boolean", Lit::Bool(b)) => Lit::Bool(*b),
        ("Boolean", Lit::Str(s)) => Lit::Bool(s.trim().parse().ok()?),
        ("Duration", v) => Lit::Dur(duration(v)?),
        ("DateTimeOffset", Lit::Str(s)) => Lit::Str(iso_instant(instant(s)?.0, true)),
        ("Date", Lit::Str(s)) => {
            let day = (instant(s)?.0 / 86_400.0).floor();
            Lit::Str(iso_instant(day * 86_400.0, false))
        }
        ("TimeOfDay", Lit::Str(s)) => {
            hms(s)?;
            let clock = s.split_once('T').map_or(s.as_str(), |(_, t)| t);
            Lit::Str(clock.trim_end_matches('Z').to_string())
        }
        ("Byte" | "SByte" | "Int16" | "Int32" | "Int64", v) => {
            let text = calc::num::plain(&v.decimal()?.visible());
            let whole = text.split('.').next().unwrap_or("0");
            let n: i64 = whole.parse().ok()?;
            let (least, most) = match ty {
                "Byte" => (0, 255),
                "SByte" => (-128, 127),
                "Int16" => (i16::MIN.into(), i16::MAX.into()),
                "Int32" => (i32::MIN.into(), i32::MAX.into()),
                _ => (i64::MIN, i64::MAX),
            };
            if !(least..=most).contains(&n) {
                return None;
            }
            Lit::number(&n.to_string())?
        }
        _ => return None,
    })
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
    let n = db.table(set.table).map_or(0, |t| t.records.len());
    find_among(db, set, key, 0..n)
}

/// The record of `rows` with key `key` that the account may view. One it
/// may not is missing, as one that does not exist: a refusal would tell
/// that the key is in use. A table it may not view at all is refused
/// (200), whatever the key.
fn find_among(
    db: &Database,
    set: &Set,
    key: &str,
    rows: impl IntoIterator<Item = usize>,
) -> R<usize> {
    if !viewable(db, set.table) {
        return Err(RECORD_DENIED);
    }
    let (f, want) = parse_key(db, set, key)?;
    rows.into_iter()
        .filter(|&r| compare(&Lit::of(&prop(db, set.table, r, f)), &want) == Some(Ordering::Equal))
        .find(|&r| seen(db, set.table, r))
        .ok_or(RECORD_MISSING)
}

/// A record's key as a URL writes it, percent-encoded.
fn key_text(db: &Database, set: &Set, r: usize) -> String {
    match prop(db, set.table, r, key_field(db, set.table)) {
        Json::String(s) => url_enc(&format!("'{}'", s.replace('\'', "''"))),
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
        // In UTC, as timestamps are read (offsets applied).
        DataType::Timestamp => instant(s).and_then(|(t, _)| {
            let t = iso_instant(t, true);
            let (d, t) = t.trim_end_matches('Z').split_once('T')?;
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

/// Refuses what a request cannot change: a global field (read-only with
/// OData, public Claris documentation), a calculation, a summary.
fn writable(db: &Database, table: u32, f: u32) -> R<()> {
    let ok = db
        .table(table)
        .and_then(|t| t.field(f))
        .is_some_and(|f| f.kind == fmp12::schema::FieldKind::Normal && !f.def.global());
    if ok { Ok(()) } else { Err(FIELD_LOCKED) }
}

/// Refuses a value (US form) that is not one of the field's type: it
/// would be stored as text, against the type `$metadata` declares. 502
/// for numbers is in the public Claris documentation.
fn fits(text: &str, dt: DataType) -> R<()> {
    let t = text.trim();
    let bad = !t.is_empty()
        && match dt {
            DataType::Number => calc::num::parse(t).is_none(),
            DataType::Date | DataType::Time | DataType::Timestamp => {
                matches!(engine::typed(t, dt), Value::Text(_))
            }
            _ => false,
        };
    match dt {
        _ if !bad => Ok(()),
        DataType::Number => Err(502),
        DataType::Time => Err(501),
        _ => Err(500),
    }
}

/// `Name[2]`: the name and the repetition, if given. A field may itself be
/// named `Size [cm]` or `Size [2]`.
fn split_rep<'n>(db: &Database, table: u32, name: &'n str) -> (&'n str, Option<u32>) {
    let whole = db.table(table).and_then(|t| t.field_by_name(unquote(name)));
    let split = || {
        let (n, i) = name.strip_suffix(']')?.rsplit_once('[')?;
        Some((n, Some(i.trim().parse().ok()?)))
    };
    match whole {
        Some(_) => (name, None),
        None => split().unwrap_or((name, None)),
    }
}

/// Field `f`'s number of repetitions; `rep`, if given, must be one of them.
fn repetitions(db: &Database, table: u32, f: u32, rep: Option<u32>) -> R<u32> {
    let field = db.table(table).and_then(|t| t.field(f));
    let reps = field.map_or(1, engine::repetitions);
    match rep {
        Some(n) if n == 0 || n > reps => Err(FIELD_MISSING),
        _ => Ok(reps),
    }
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
        let (name, rep) = split_rep(db, set.table, k);
        let f = field_to_write(db, set.table, name)?;
        repetitions(db, set.table, f, rep)?;
        let rep = rep.unwrap_or(1);
        let dt = data_type(db, set.table, f);
        // The record id is not written, and repetitions after 255 have no
        // key in a saved record: the value would be lost.
        if f == ROWID || f == ROWMODID || rep > 255 {
            return Err(BAD_PARAMETER);
        }
        writable(db, set.table, f)?;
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
        let v = from_iso(v, dt);
        fits(&dataapi::text(&v), dt)?;
        let s = dataapi::stored(db, set.table, f, &v, 0);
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
    /// Entities the reply may still hold.
    left: std::cell::Cell<usize>,
}

impl<'a> Call<'a> {
    fn new(
        root: &'a str,
        req: &'a Req<'a>,
        opts: &'a Opts,
        dir: Option<std::path::PathBuf>,
    ) -> Self {
        Call {
            root,
            req,
            opts,
            dir,
            left: std::cell::Cell::new(MAX_ENTITIES),
        }
    }

    /// Counts `n` more entities in the reply.
    fn spend(&self, n: usize) -> R<()> {
        self.left
            .set(self.left.get().checked_sub(n).ok_or(BAD_PARAMETER)?);
        Ok(())
    }

    /// A record's URL.
    fn url(&self, db: &Database, set: &Set, r: usize) -> String {
        format!(
            "{}/{}({})",
            self.root,
            url_enc(&set.name),
            key_text(db, set, r)
        )
    }

    /// One record as an entity: the selected properties, container links
    /// and the expanded navigation properties. By default every field but
    /// containers and summaries (public Claris documentation).
    fn entity(&self, db: &Database, set: &Set, r: usize, o: &Opts) -> R<Map<String, Json>> {
        self.spend(1)?;
        let t = db.table(set.table).ok_or(TABLE_MISSING)?;
        let mut computed = Vec::new();
        for item in split_top(o.compute.as_deref().unwrap_or(""), ',') {
            let (e, alias) = split_word(item, " as ")?;
            let alias = unquote(alias);
            let taken = |(a, _): &(&str, Json)| *a == alias;
            if t.field_by_name(alias).is_some() || computed.iter().any(taken) {
                return Err(BAD_PARAMETER);
            }
            computed.push((alias, eval(&parse_on(db, set, e)?, &rec(db, set, r)).json()));
        }
        let is_computed = |n: &str| computed.iter().any(|(a, _)| *a == unquote(n));
        let fields: Vec<u32> = match &o.select {
            Some(names) if !names.iter().any(|n| n == "*") => names
                .iter()
                .filter(|n| !is_computed(n))
                .map(|n| field_id(db, set.table, n))
                .collect::<R<_>>()?,
            Some(_) => open_fields(db, set.table).map(|f| f.id).collect(),
            None => {
                let mut plain: Vec<u32> = open_fields(db, set.table)
                    .filter(|f| {
                        f.kind != fmp12::schema::FieldKind::Summary
                            && f.data_type != DataType::Container
                    })
                    .map(|f| f.id)
                    .collect();
                if preference(self.req, "fmodata.include-specialcolumns").is_some() {
                    plain.extend([ROWID, ROWMODID]);
                }
                plain
            }
        };
        let mut m = Map::new();
        m.insert("@odata.etag".into(), json!(etag(db, set, r)));
        for f in fields {
            let name = match f {
                ROWID => "ROWID".to_string(),
                ROWMODID => "ROWMODID".to_string(),
                f => t.field(f).map(|x| x.name.clone()).unwrap_or_default(),
            };
            let v = prop(db, set.table, r, f);
            if data_type(db, set.table, f) == DataType::Container && !v.is_null() {
                let link = format!("{}/{}/$value", self.url(db, set, r), url_enc(&name));
                m.insert(format!("{name}@odata.mediaReadLink"), json!(link));
                continue;
            }
            m.insert(name, v);
        }
        for (alias, v) in &computed {
            let named = |n: &String| n == "*" || unquote(n) == *alias;
            if o.select.as_ref().is_none_or(|s| s.iter().any(named)) {
                m.insert(alias.to_string(), v.clone());
            }
        }
        for (nav, sub) in &o.expand {
            let other = pick(navigation(db, set.to), nav).ok_or(BAD_PARAMETER)?;
            let rows = related(db, set.to, r, &other);
            let (list, count, next) = self.collection(db, &other, rows, sub, PAGE)?;
            let n = &other.name;
            if sub.count {
                m.insert(format!("{n}@odata.count"), json!(count));
            }
            if let Some(q) = next {
                let link = format!("{}/{}?{q}", self.url(db, set, r), url_enc(n));
                m.insert(format!("{n}@odata.nextLink"), json!(link));
            }
            m.insert(n.clone(), Json::Array(list));
        }
        Ok(m)
    }

    /// `$filter` and `$search`, for an account that may view the table.
    fn chosen(&self, db: &Database, set: &Set, rows: &mut Vec<usize>, o: &Opts) -> R<()> {
        if !viewable(db, set.table) {
            return Err(RECORD_DENIED);
        }
        if let Some(f) = &o.filter {
            filter(db, set, rows, f)?;
        }
        if let Some(s) = &o.search {
            search(db, set, rows, s)?;
        }
        Ok(())
    }

    /// Filters, counts, sorts and pages `rows`, at most `page` of them:
    /// the entities, the count before paging and the query of the next
    /// page, if there is one.
    fn collection(
        &self,
        db: &Database,
        set: &Set,
        mut rows: Vec<usize>,
        o: &Opts,
        page: usize,
    ) -> R<(Vec<Json>, usize, Option<String>)> {
        if let Some(a) = &o.apply {
            if !viewable(db, set.table) {
                return Err(RECORD_DENIED);
            }
            match apply(db, set, rows, a)? {
                Stage::Records(r) => rows = r,
                // `$filter` and the others see the result (public Claris
                // documentation); there are no records left to search,
                // expand or compute on.
                Stage::Table(mut t) => {
                    if o.search.is_some() || o.compute.is_some() || !o.expand.is_empty() {
                        return Err(BAD_PARAMETER);
                    }
                    if let Some(f) = &o.filter {
                        t.filter(f)?;
                    }
                    t.sort(&o.orderby)?;
                    let count = t.rows.len();
                    let wanted = o.wanted(count);
                    t.rows = t
                        .rows
                        .into_iter()
                        .skip(o.skip)
                        .take(wanted.min(page))
                        .collect();
                    self.spend(t.rows.len())?;
                    let next = (wanted > page).then(|| o.next(page));
                    return Ok((t.entities(o.select.as_deref())?, count, next));
                }
            }
        }
        self.chosen(db, set, &mut rows, o)?;
        let count = rows.len();
        sort(db, set, &mut rows, &o.orderby)?;
        let wanted = o.wanted(count);
        let list = rows
            .into_iter()
            .skip(o.skip)
            .take(wanted.min(page))
            .map(|r| self.entity(db, set, r, o).map(Json::Object))
            .collect::<R<_>>()?;
        Ok((list, count, (wanted > page).then(|| o.next(page))))
    }

    /// The records `rows` at `url` (from the service root).
    fn collection_reply(&self, db: &Database, set: &Set, rows: Vec<usize>, url: &str) -> R<Reply> {
        let asked = preference(self.req, "maxpagesize")
            .and_then(|n| n.parse::<usize>().ok())
            .filter(|n| *n > 0);
        let page = asked.unwrap_or(PAGE).min(PAGE);
        let (list, count, next) = self.collection(db, set, rows, self.opts, page)?;
        let mut out = Map::new();
        let mut ctx = format!("{}/$metadata#{}", self.root, url_enc(&set.name));
        if let (Some(_), Some(Json::Object(m))) = (&self.opts.apply, list.first()) {
            // The properties an aggregation gives.
            let cols: Vec<String> = m
                .keys()
                .filter(|k| !k.starts_with('@'))
                .map(|k| url_enc(k))
                .collect();
            ctx.push_str(&format!("({})", cols.join(",")));
        }
        out.insert("@odata.context".into(), json!(ctx));
        if self.opts.count {
            out.insert("@odata.count".into(), json!(count));
        }
        out.insert("value".into(), Json::Array(list));
        if let Some(q) = next {
            let link = format!("{}/{url}?{q}", self.root);
            out.insert("@odata.nextLink".into(), json!(link));
        }
        let mut reply = ok_json(200, Json::Object(out));
        if asked.is_some() {
            reply
                .headers
                .push(("Preference-Applied", format!("odata.maxpagesize={page}")));
        }
        Ok(reply)
    }

    /// The number of records after `$filter` and `$search`, as text.
    fn count_reply(&self, db: &Database, set: &Set, mut rows: Vec<usize>) -> R<Reply> {
        if self.opts.apply.is_some() {
            return Err(BAD_PARAMETER);
        }
        self.chosen(db, set, &mut rows, self.opts)?;
        Ok(body(
            200,
            "text/plain; charset=utf-8",
            rows.len().to_string().into_bytes(),
        ))
    }

    fn entity_reply(&self, status: u16, db: &Database, set: &Set, r: usize) -> R<Reply> {
        let mut m = Map::new();
        let ctx = format!("{}/$metadata#{}/$entity", self.root, url_enc(&set.name));
        m.insert("@odata.context".into(), json!(ctx));
        m.extend(self.entity(db, set, r, self.opts)?);
        let mut reply = ok_json(status, Json::Object(m));
        reply.headers.push(("ETag", etag(db, set, r)));
        Ok(reply)
    }

    /// The answer to a record written: the record with status `status`,
    /// or 204 with `Prefer: return=minimal` or when the account may write
    /// it but not view it; then without its URL, which would tell its key.
    fn written(&self, status: u16, db: &Database, set: &Set, r: usize) -> R<Reply> {
        let pref = preference(self.req, "return");
        let hidden = !seen(db, set.table, r);
        let mut reply = if hidden || pref.as_deref() == Some("minimal") {
            Self::no_content()
        } else {
            self.entity_reply(status, db, set, r)?
        };
        if let Some(p) = pref.filter(|p| !hidden && ["minimal", "representation"].contains(&&**p)) {
            reply
                .headers
                .push(("Preference-Applied", format!("return={p}")));
        }
        if status == 201 && !hidden {
            let url = self.url(db, set, r);
            if reply.status == 204 {
                reply.headers.push(("OData-EntityId", url.clone()));
            }
            reply.headers.push(("Location", url));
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
        // The records the account may view.
        let all = || {
            let n = db.table(set.table).map_or(0, |t| t.records.len());
            (0..n)
                .filter(|&r| seen(db, set.table, r))
                .collect::<Vec<_>>()
        };
        let o = self.opts;
        let Some(key) = key else {
            return match (self.req.method, more) {
                ("GET", []) => self.collection_reply(db, &set, all(), &url_enc(&set.name)),
                ("GET", ["$count"]) => self.count_reply(db, &set, all()),
                // Options that would not be obeyed are refused: a mistake
                // must not change more records than meant.
                ("POST", []) if o.chooses() => Err(BAD_PARAMETER),
                ("PATCH" | "DELETE", []) if o.pages() || !o.expand.is_empty() => Err(BAD_PARAMETER),
                ("POST", []) => {
                    let b = self.request_body()?;
                    let r = db.new_record(set.table);
                    if let Some(c) = db.last_denied() {
                        return Err(c);
                    }
                    let r = r.ok_or(RECORD_DENIED)?;
                    write(db, &set, r, &b)?;
                    db.commit_record(set.table, r);
                    // The files last: a refused reply undoes the record only.
                    let reply = self.written(201, db, &set, r)?;
                    self.externals(db)?;
                    Ok(reply)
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
        self.record_path(db, set, r, more)
    }

    /// Record `r` of `set` and what follows its key.
    fn record_path(
        &self,
        db: &mut Database,
        mut set: Set,
        mut r: usize,
        mut more: &[&str],
    ) -> R<Reply> {
        // `/{nav}`, `/{nav}(key)/…`: through related records, one
        // relationship at a time.
        while let [first, rest @ ..] = more {
            // Else a field, `Weight (kg) net`.
            let Ok((name, key)) = split_key(first) else {
                break;
            };
            let Some(other) = pick(navigation(db, set.to), name) else {
                break;
            };
            if !viewable(db, other.table) {
                return Err(RECORD_DENIED);
            }
            let rows = related(db, set.to, r, &other);
            let Some(key) = key else {
                let url = format!(
                    "{}({})/{}",
                    url_enc(&set.name),
                    key_text(db, &set, r),
                    url_enc(&other.name)
                );
                return match (self.req.method, rest) {
                    ("GET", []) => self.collection_reply(db, &other, rows, &url),
                    ("GET", ["$count"]) => self.count_reply(db, &other, rows),
                    ("POST" | "PATCH" | "PUT", ["$ref"]) => {
                        let b = self.request_body()?;
                        let id = b["@odata.id"].as_str().ok_or(BAD_PARAMETER)?;
                        let x = self.entity_at(db, &other, id)?;
                        self.relate(db, (&set, r), (&other, x), true)
                    }
                    _ => Err(UNSUPPORTED),
                };
            };
            let x = find_among(db, &other, key, rows)?;
            if let ("DELETE", ["$ref"]) = (self.req.method, rest) {
                return self.relate(db, (&set, r), (&other, x), false);
            }
            (set, r, more) = (other, x, rest);
        }
        let set = &set;
        if more.is_empty() && self.opts.chooses() {
            return Err(BAD_PARAMETER);
        }
        let tag = etag(db, set, r);
        let matches = |h: &str| self.req.header(h).map(|v| etag_matches(v, &tag));
        if matches("If-None-Match") == Some(true) {
            if self.req.method != "GET" {
                return Err(MOD_ID);
            }
            let mut reply = body(304, "text/plain", Vec::new());
            reply.headers.push(("ETag", tag));
            return Ok(reply);
        }
        if self.req.method != "GET" && matches("If-Match") == Some(false) {
            return Err(MOD_ID);
        }
        // `Name[2]`, `Name/2`: a repetition.
        let (more, rep): (Vec<&str>, _) = match more {
            [f, n, rest @ ..] if n.bytes().all(|b| b.is_ascii_digit()) => {
                let n = n.parse().map_err(|_| BAD_PARAMETER)?;
                (std::iter::once(f).chain(rest).copied().collect(), Some(n))
            }
            [f, rest @ ..] => {
                let (name, rep) = split_rep(db, set.table, f);
                (std::iter::once(&name).chain(rest).copied().collect(), rep)
            }
            [] => (Vec::new(), None),
        };
        match (self.req.method, more.as_slice()) {
            ("GET", []) => self.entity_reply(200, db, set, r),
            ("PATCH", []) => {
                let b = self.request_body()?;
                write(db, set, r, &b)?;
                db.commit_record(set.table, r);
                // The files last: a refused reply undoes the record only.
                let reply = self.written(200, db, set, r)?;
                self.externals(db)?;
                Ok(reply)
            }
            // A container's file as the body (public Claris
            // documentation): its type in `Content-Type`, its name in
            // `Content-Disposition`.
            ("PATCH" | "PUT", [field] | [field, "$value"]) => {
                let f = field_to_write(db, set.table, field)?;
                let first = rep.is_none_or(|n| n == 1);
                if data_type(db, set.table, f) != DataType::Container || !first {
                    return Err(BAD_PARAMETER);
                }
                writable(db, set.table, f)?;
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
            ("GET", [field, ty]) if ty.starts_with("Edm.") => {
                let f = field_id(db, set.table, field)?;
                repetitions(db, set.table, f, rep)?;
                let v = Lit::of(&prop_rep(db, set.table, r, f, rep.unwrap_or(1)));
                // 502 is in the public Claris documentation.
                let v = cast(&v, cast_type(ty)?).ok_or(502u32)?;
                Ok(ok_json(200, json!({"value": v.json()})))
            }
            ("GET", [field] | [field, "$value"]) => {
                let f = field_id(db, set.table, field)?;
                let file = data_type(db, set.table, f) == DataType::Container;
                let reps = repetitions(db, set.table, f, rep)?;
                if more.len() == 2 {
                    let rep = rep.unwrap_or(1);
                    if file {
                        return container(self.dir.as_deref(), db, set, r, f, rep);
                    }
                    let v = match prop_rep(db, set.table, r, f, rep) {
                        Json::Null => String::new(),
                        Json::String(s) => s,
                        j => j.to_string(),
                    };
                    return Ok(body(200, "text/plain; charset=utf-8", v.into_bytes()));
                }
                // Every repetition when none is named, but for containers
                // (public Claris documentation).
                let v = match rep {
                    None if reps > 1 && !file => (1..=reps)
                        .map(|n| prop_rep(db, set.table, r, f, n))
                        .collect(),
                    n => prop_rep(db, set.table, r, f, n.unwrap_or(1)),
                };
                let ctx = format!(
                    "{}/$metadata#{}({})/{}",
                    self.root,
                    url_enc(&set.name),
                    key_text(db, set, r),
                    url_enc(field)
                );
                Ok(ok_json(200, json!({"@odata.context": ctx, "value": v})))
            }
            _ => Err(UNSUPPORTED),
        }
    }

    /// The record of `set`'s table that an `@odata.id` names: a full URL,
    /// a path or `Set(key)`.
    fn entity_at(&self, db: &Database, set: &Set, id: &str) -> R<usize> {
        let last = id.trim_end_matches('/').rsplit('/').next().unwrap_or(id);
        let last = dataapi::percent_decode(last, false).ok_or(BAD_PARAMETER)?;
        let (name, key) = split_key(&last)?;
        let named = set_named(db, name)?;
        if named.table != set.table {
            return Err(BAD_PARAMETER);
        }
        find_key(db, &named, key.ok_or(BAD_PARAMETER)?)
    }

    /// Relates a record to a related one, or undoes it (`on` false): the
    /// match fields of one side take the other's values, or are emptied.
    /// The side written is the one whose match fields do not identify their
    /// record: writing those would detach its other related records. When
    /// that does not tell the sides apart, the request is refused.
    fn relate(
        &self,
        db: &mut Database,
        (set, r): (&Set, usize),
        (other, x): (&Set, usize),
        on: bool,
    ) -> R<Reply> {
        use fmp12::graph::{JoinOp, Predicate};
        let ends = [(set.to, other.to), (other.to, set.to)];
        let link = db
            .relationships
            .iter()
            .find(|l| ends.contains(&(l.left, l.right)))
            .filter(|l| l.predicates.iter().all(|p| p.op == JoinOp::Equal))
            .ok_or(BAD_PARAMETER)?;
        let ours = link.left == set.to;
        // Match fields: (this record's, the related record's).
        let pairs: Vec<(u32, u32)> = link
            .predicates
            .iter()
            .map(|p: &Predicate| match ours {
                true => (p.left_field, p.right_field),
                false => (p.right_field, p.left_field),
            })
            .collect();
        // 0: never written; 1: may identify the record; 2: does not.
        let rank = |table: u32, f: u32| {
            let field = db.table(table).and_then(|t| t.field(f));
            let Some(def) = field
                .map(|f| &f.def)
                .filter(|_| writable(db, table, f).is_ok())
            else {
                return 0;
            };
            let v = def.validation();
            match (v.unique || def.auto_serial(), v.not_empty) {
                (true, _) => 0,
                (_, true) => 1,
                _ if def.auto_calculation() => 1,
                _ => 2,
            }
        };
        let own = pairs.iter().map(|p| rank(set.table, p.0)).min();
        let their = pairs.iter().map(|p| rank(other.table, p.1)).min();
        if own == their {
            return Err(BAD_PARAMETER);
        }
        let theirs = their > own;
        let (to, y, from, z) = match theirs {
            true => (other.table, x, set.table, r),
            false => (set.table, r, other.table, x),
        };
        let mut values = Vec::new();
        for (a, b) in pairs {
            let (f, g) = if theirs { (b, a) } else { (a, b) };
            if on && db.field_access(from, g) == fmp12::security::NO_ACCESS {
                return Err(FIELD_DENIED);
            }
            let text = if on {
                let v = db.value_rep(from, z, g, 1);
                // An empty key matches nothing: this would only undo the
                // link the record has.
                if v.to_text().is_empty() {
                    return Err(BAD_PARAMETER);
                }
                db.store_value(to, f, &v)
            } else {
                String::new()
            };
            values.push((engine::rep_key(f, 1), text));
        }
        db.set_values(to, y, &values);
        if let Some(c) = db.last_denied() {
            return Err(c);
        }
        if let Some(bad) = db.validate(to, y).first() {
            return Err(bad.rule.code());
        }
        db.commit_record(to, y);
        Ok(Self::no_content())
    }
}

/// A record's ETag (OData v4): its modification count, `ROWMODID`, as a
/// weak tag.
fn etag(db: &Database, set: &Set, r: usize) -> String {
    format!("W/\"{}\"", prop(db, set.table, r, ROWMODID))
}

/// Whether an `If-Match` or `If-None-Match` value names `tag`: `*`, or a
/// list of tags (compared weakly: `W/` ignored).
fn etag_matches(header: &str, tag: &str) -> bool {
    let weak = |t: &str| t.trim().trim_start_matches("W/").to_string();
    header
        .split(',')
        .any(|t| t.trim() == "*" || weak(t) == weak(tag))
}

/// Record `r` as expressions read it.
fn rec<'a>(db: &'a Database, set: &Set, r: usize) -> Rec<'a> {
    Rec {
        db,
        table: set.table,
        to: set.to,
        r,
    }
}

/// Keeps the rows of `set`, all viewable, for which `$filter` expression `f` is true.
fn filter(db: &Database, set: &Set, rows: &mut Vec<usize>, f: &str) -> R<()> {
    let e = parse_on(db, set, f)?;
    keep(db, set, rows, &e);
    Ok(())
}

/// An expression on the records of `set`.
fn parse_on(db: &Database, set: &Set, f: &str) -> R<Expr> {
    let nav = |from: u32, name: &str| -> R<u32> {
        let to = pick(navigation(db, from), name).ok_or(BAD_PARAMETER)?;
        if viewable(db, to.table) {
            Ok(to.to)
        } else {
            Err(RECORD_DENIED)
        }
    };
    let field = |to: u32, name: &str| -> R<u32> {
        let table = db.table_of(to).map(|t| t.id).ok_or(TABLE_MISSING)?;
        // `Purchase/ID`: the field after its own table's name (public
        // Claris documentation).
        let own = |n: &str| {
            let o = db.occurrences.iter().find(|o| o.id == to);
            o.is_some_and(|o| o.name.eq_ignore_ascii_case(unquote(n)))
        };
        let name = match find_top(name, '/') {
            Some(i) if own(&name[..i]) => &name[i + 1..],
            _ => name,
        };
        field_id(db, table, name)
    };
    parse_filter_nav(f, set.to, &field, &nav)
}

/// `$search`: keeps the rows of `set`, all viewable, that match `s` in one
/// of their fields (OData v4 leaves the matching to the service).
fn search(db: &Database, set: &Set, rows: &mut Vec<usize>, s: &str) -> R<()> {
    let fields: Vec<u32> = open_fields(db, set.table)
        .filter(|f| f.kind != fmp12::schema::FieldKind::Summary)
        .map(|f| f.id)
        .collect();
    let e = parse_search(s, &fields)?;
    keep(db, set, rows, &e);
    Ok(())
}

fn keep(db: &Database, set: &Set, rows: &mut Vec<usize>, e: &Expr) {
    rows.retain(|&r| eval(e, &rec(db, set, r)) == Lit::Bool(true));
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
    rep: u32,
) -> R<Reply> {
    if !db.can_see(set.table, r, f) {
        return Err(RECORD_MISSING);
    }
    if let Some(dir) = dir {
        db.read_external_containers(dir);
    }
    let v = db.value_rep(set.table, r, f, rep);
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
        // By name or by the id `$metadata` gives (`FMSID:7`).
        let by_id = || {
            let id = name.strip_prefix("FMSID:")?.parse::<u32>().ok()?;
            eng.has_script(id).then_some(id)
        };
        let id = eng
            .script_named(name)
            .or_else(by_id)
            .ok_or(SCRIPT_MISSING)?;
        if db.script_access(id) == fmp12::security::NO_ACCESS {
            return Err(NO_PRIVILEGE);
        }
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
        let (o, _) = scripts::perform(db, &mut eng, w, id, &param)?;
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

/// A table of the file by name or by id (`130`, `FMTID:130`).
fn table_named(ed: &Editor, name: &str) -> R<u32> {
    ed.table_id(name)
        .or_else(|| {
            let name = name.trim().trim_start_matches("FMTID:");
            let id = name.parse::<u32>().ok()?;
            ed.names().tables.iter().any(|t| t.id == id).then_some(id)
        })
        .ok_or(TABLE_MISSING)
}

/// A field of table `t` by name or by id (`3`, `FMFID:3`).
fn field_named(ed: &Editor, t: u32, name: &str) -> R<u32> {
    ed.field_id(t, name)
        .or_else(|| {
            let name = name.trim().trim_start_matches("FMFID:");
            let id = name.parse::<u32>().ok()?;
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
    // The URL is all that is between the method and the version: cut at a
    // raw space, a `$filter` would keep other records than meant.
    let line = lines.first().map_or("", |l| l.as_str());
    let line = line.rsplit_once(" HTTP/").map_or(line, |(l, _)| l);
    let Some((method, url)) = line.split_once(' ') else {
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
    for k in ["Authorization", "Host", "Prefer"] {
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
/// request's answer stands for the whole change set. Whether it
/// succeeded.
fn changeset(cfg: &Config, outer: &Req, service: &str, raw: &[&[u8]], out: &mut Vec<u8>) -> bool {
    let mut parts = Vec::new();
    for p in raw {
        match parse_part(outer, service, p) {
            Ok(p) => parts.push(p),
            Err((id, r)) => {
                http_part(out, BATCH, id, &r);
                return false;
            }
        }
    }
    let Some(first) = parts.first() else {
        return true;
    };
    let fail = |out: &mut Vec<u8>, id: Option<String>, c: u32| {
        http_part(out, BATCH, id, &error(c));
        false
    };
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
        match query_pairs(query) {
            Ok(q) => targets.push((seg[4..].to_vec(), q)),
            Err(c) => return fail(out, p.id.clone(), c),
        }
    }
    let Some(db_name) = file else {
        return true;
    };
    let s = match auth(cfg, &first.req(outer.tls), &db_name) {
        Ok(s) => s,
        Err(c) => return fail(out, first.id.clone(), c),
    };
    let root = format!(
        "{}/fmi/odata/v4/{}",
        dataapi::base_url(outer),
        url_enc(&db_name)
    );
    let dir = cfg.host.by_name(&s.file).and_then(|f| {
        f.lock_store()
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
                let x = Call::new(&root, &req, &opts, dir.clone());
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
            true
        }
        (Err(_), Some((id, r))) => {
            http_part(out, BATCH, id, &r);
            false
        }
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
/// The first error ends the batch, unless `Prefer` asks to go on
/// (`odata.continue-on-error`).
fn batch(cfg: &Config, req: &Req, path: &str) -> Reply {
    let Some(b) = req.header("Content-Type").and_then(boundary) else {
        return error(BAD_PARAMETER);
    };
    let service = path.trim_end_matches("/$batch");
    let mut out = Vec::new();
    let go_on = preference(req, "continue-on-error").is_some_and(|v| v != "false");
    for part in parts(req.body, &b) {
        let (mime, _, content) = split_head(part);
        let ct = get(&mime, "Content-Type").unwrap_or_default();
        let done = if !ct.to_ascii_lowercase().starts_with("multipart/mixed") {
            let (id, r) = sub_request(cfg, req, service, part);
            http_part(&mut out, BATCH, id, &r);
            r.status < 400
        } else if let Some(cb) = boundary(ct) {
            changeset(cfg, req, service, &parts(content, &cb), &mut out)
        } else {
            http_part(&mut out, BATCH, None, &error(BAD_PARAMETER));
            false
        };
        if !done && !go_on {
            break;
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

    #[test]
    fn declarations_keep_csdl_valid() {
        assert!(simple_identifier("Sizes") && simple_identifier("_x9") && simple_identifier("Été"));
        for bad in [
            "",
            "Extra Large",
            "1",
            "$Kind",
            "@a",
            "a-b",
            &"a".repeat(129),
        ] {
            assert!(!simple_identifier(bad), "{bad}");
        }
        let taken = HashSet::from(["Orders".to_string(), "Test".to_string()]);
        let lists = vec![
            ("Shirt", vec!["S", "Extra Large", "1", "S", "$Kind", "XL"]),
            ("Orders", vec!["A"]),
            ("Bad name", vec!["A"]),
            ("Shirt", vec!["B"]),
        ];
        let scripts = [
            (1, "Run Me".to_string()),
            (2, "Echo".to_string()),
            (3, "Echo".to_string()),
            (4, "Shirt".to_string()),
            (5, "Test".to_string()),
        ];
        let (enums, actions) = declarations(taken, lists, &scripts);
        assert_eq!(enums, [("Shirt", vec!["S", "XL"])]);
        assert_eq!(actions, [(2, "Echo")]);
    }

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

    /// The deepest expressions taken fit in half a request thread's stack.
    #[test]
    fn deepest_expressions() {
        let run = || {
            let nots = |f: &str| format!("{}{f}{}", "not (".repeat(45), ")".repeat(45));
            let sum = format!("1{}", " add 1".repeat(MAX_OPS));
            assert!(!check(&nots(&format!("{sum} eq {}", MAX_OPS + 1))));
            assert!(check(&format!("true{}", " and true".repeat(MAX_OPS))));
            let e = parse_search(&"a ".repeat(MAX_OPS + 1), &[1]);
            assert_eq!(e.map(|e| eval(&e, &row)), Ok(Lit::Bool(true)));
            let over = format!("1{} eq 1", " add 1".repeat(MAX_OPS + 1));
            assert_eq!(parse_filter(&over, &names), Err(BAD_PARAMETER));
        };
        let t = std::thread::Builder::new().stack_size(1 << 20).spawn(run);
        assert!(t.is_ok_and(|t| t.join().is_ok()));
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
        // So is a flat chain past MAX_TOKENS or MAX_OPS; the longest one
        // accepted is read, computed and dropped on a connection's stack.
        for (first, more) in [("Age eq 36", " or Age eq 1"), ("Age", " add 1")] {
            let long = format!("{first}{}", more.repeat(200_000));
            assert_eq!(parse_filter(&long, &names), Err(BAD_PARAMETER));
        }
        let long = format!("36 eq 36 add 0{}", " sub 0".repeat(MAX_OPS - 1));
        assert!(check(&long));
        let long = "a ".repeat(200_000);
        assert_eq!(parse_search(&long, &[1]), Err(BAD_PARAMETER));
        let e = parse_search(&"ada ".repeat(MAX_OPS + 1), &[1]).unwrap_or(Expr::Lit(Lit::Null));
        assert_eq!(eval(&e, &row), Lit::Bool(true));
    }

    /// A record: its values and, by navigation property, its related
    /// records.
    #[derive(Clone)]
    struct Node(Vec<(u32, Lit)>, Vec<(u32, Node)>);
    impl Row for Node {
        fn get(&self, f: u32) -> Lit {
            let own = self.0.iter().find(|(g, _)| *g == f);
            own.map_or_else(|| row(f), |(_, v)| v.clone())
        }
        fn related(&self, to: u32) -> Vec<Box<dyn Row + '_>> {
            self.1
                .iter()
                .filter(|(t, _)| *t == to)
                .map(|(_, n)| Box::new(n.clone()) as Box<dyn Row>)
                .collect()
        }
    }

    /// Ada (Age 36) with kids (navigation 7) aged 1 and 5; the second has
    /// a toy (navigation 8) named Ball.
    fn family() -> Node {
        let age = |n: f64| vec![(2, Lit::Num(n))];
        let toy = Node(vec![(1, Lit::Str("Ball".into()))], Vec::new());
        Node(
            Vec::new(),
            vec![
                (7, Node(age(1.0), Vec::new())),
                (7, Node(age(5.0), vec![(8, toy)])),
            ],
        )
    }

    #[test]
    fn lambdas() {
        let field = |_: u32, n: &str| names(n);
        let nav = |_: u32, n: &str| -> R<u32> {
            match n {
                "Kids" => Ok(7),
                "Toys" => Ok(8),
                _ => Err(BAD_PARAMETER),
            }
        };
        let parse = |f: &str| parse_filter_nav(f, 0, &field, &nav);
        let check = |f: &str| {
            let e = parse(f).unwrap_or_else(|c| panic!("{f}: {c}"));
            eval(&e, &family()) == Lit::Bool(true)
        };
        assert!(check("Kids/any(k:k/Age gt 4)"));
        assert!(!check("Kids/all(k: k/Age gt 4)"));
        assert!(check("Kids/all(k:k/Age lt 9) and Age eq 36"));
        assert!(check("Kids/any()"));
        assert!(check("not Kids/any(k:k/Age eq 3)"));
        // Nested: a kid with a toy named Ball; the inner body sees the
        // outer variable and the entity (`$it`).
        assert!(check("Kids/any(k:k/Toys/any(t:t/Name eq 'Ball'))"));
        assert!(check(
            "Kids/any(k:k/Toys/any(t:t/Name eq 'Ball' and k/Age eq 5))"
        ));
        assert!(!check("Kids/any(k:k/Toys/any(t:k/Age eq 1))"));
        assert!(check("Kids/any(k:k/Toys/any(t:$it/Age eq 36))"));
        assert!(!check("Kids/all(k:k/Toys/any())"));
        assert!(check("Kids/any(k:k/Toys/all(t:t/Name eq 'Ball'))"));
        assert_eq!(parse("Kids/any(k:Age eq 1)"), Err(BAD_PARAMETER));
        assert_eq!(
            parse("Kids/any(k:k/Toys/any(k:k/Age eq 1))"),
            Err(BAD_PARAMETER)
        );
        assert_eq!(parse("Kids/any(k:j/Age eq 1)"), Err(BAD_PARAMETER));
        assert_eq!(parse("Nope/any(k:k/Age eq 1)"), Err(BAD_PARAMETER));
        assert_eq!(parse("Kids/all()"), Err(BAD_PARAMETER));
    }

    #[test]
    fn arithmetic_and_dates() {
        assert!(check("Age add 4 eq 40"));
        assert!(check("Age sub 6 mul 2 eq 24"));
        assert!(check("(Age sub 6) mul 2 eq 60"));
        assert!(check("Age div 8 eq 4.5 and Age divby 8 eq 4.5"));
        assert!(check("Age mod 5 eq 1"));
        assert!(check("Age div 0 eq null"));
        assert!(check("ROWID add 1 eq null"));
        assert!(check(
            "year(Born) eq 1815 and month(Born) eq 12 and day(Born) eq 10"
        ));
        assert!(check("date(1815-12-10T08:30:15Z) eq Born"));
        assert!(check(
            "hour(2026-03-04T13:05:09Z) eq 13 and minute(13:05:09) eq 5"
        ));
        assert!(check("second(2026-03-04T13:05:09.5Z) eq 9"));
        assert!(check("time(2026-03-04T13:05:09Z) eq 13:05:09"));
        assert!(check("year(now()) gt 2000 and now() gt Born"));
        assert!(check(
            "round(2.5) eq 3 and floor(-1.5) eq -2 and ceiling(1.2) eq 2"
        ));
        assert!(check("concat(concat(Name,' '),'!') eq 'Ada Lovelace !'"));
        assert!(check(
            "indexof(Name,'Love') eq 4 and indexof(Name,'x') eq -1"
        ));
        assert!(check(
            "substring(Name,4) eq 'Lovelace' and substring(Name,0,3) eq 'Ada'"
        ));
        assert!(check("year(Name) eq null"));
        assert_eq!(parse_filter("now(1) eq 1", &names), Err(BAD_PARAMETER));
        assert_eq!(
            parse_filter("substring(Name) eq 'a'", &names),
            Err(BAD_PARAMETER)
        );
        assert!(parse_filter("Age add eq 1", &names).is_err());
    }

    #[test]
    fn date_and_duration_arithmetic() {
        assert!(check("Born add duration'P1D' eq 1815-12-11"));
        assert!(check("Born sub duration'P10D' eq 1815-11-30"));
        assert!(check("Born add 'P31D' eq 1816-01-10"));
        assert!(check(
            "2026-03-04T23:30:00Z add duration'PT1H0.5S' eq 2026-03-05T00:30:00.5Z"
        ));
        assert!(check(
            "2026-03-04T10:00:00+02:00 sub duration'PT30M' eq 2026-03-04T07:30:00Z"
        ));
        assert!(check("1815-12-20 sub Born eq duration'P10D'"));
        assert!(check("1815-12-20 sub Born gt duration'P9DT23H'"));
        assert!(check(
            "2026-03-05T01:00:00Z sub 2026-03-04T00:00:00Z eq duration'P1DT1H'"
        ));
        assert!(check(
            "duration'PT1H' add duration'PT30M' eq duration'PT90M'"
        ));
        assert!(check("duration'P1D' sub duration'PT1H' eq duration'PT23H'"));
        assert!(check(
            "duration'PT1H' mul 2 eq duration'PT2H' and 3 mul duration'PT1M' eq duration'PT180S'"
        ));
        assert!(check("duration'P1D' div 4 eq duration'PT6H'"));
        assert!(check("duration'P1D' div 0 eq null"));
        assert!(check(
            "Born add 1 eq null and Born add duration'P1D' ne Born"
        ));
        assert_eq!(iso_duration(93_784.25), "P1DT2H3M4.25S");
        assert_eq!(iso_duration(-60.0), "-P0DT0H1M0S");
        assert_eq!(
            iso_instant(-0.5, true),
            format!("{}T23:59:59.5Z", iso_date(-1))
        );
        for bad in [
            "duration'P1Y'",
            "duration'PT'",
            "duration'P'",
            "duration'1D'",
            "duration 5",
        ] {
            assert_eq!(
                parse_filter(&format!("{bad} eq 1"), &names),
                Err(BAD_PARAMETER),
                "{bad}"
            );
        }
    }

    #[test]
    fn searches() {
        let hit = |s: &str| {
            let e = parse_search(s, &[1, 3]).unwrap_or_else(|c| panic!("{s}: {c}"));
            eval(&e, &row) == Lit::Bool(true)
        };
        assert!(hit("lovelace"));
        assert!(hit("ada 1815"));
        assert!(hit("ada AND lovelace"));
        assert!(!hit("ada AND turing"));
        assert!(hit("turing OR ada"));
        assert!(hit("NOT turing"));
        assert!(!hit("NOT (ada OR turing)"));
        assert!(hit("\"ada love\""));
        assert!(!hit("\"love ada\""));
        assert_eq!(parse_search("(ada", &[1]), Err(BAD_PARAMETER));
        assert_eq!(parse_search("ada OR", &[1]), Err(BAD_PARAMETER));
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
