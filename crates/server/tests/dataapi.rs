//! The FileMaker Data API (API-01, docs/protocol/data-api.md) over the
//! HTTPS port, in clear HTTP on 127.0.0.1: raw calls, then BaseCraft's own
//! Data API client (`remote`, File › Open Remote) against the server.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;

use basecraft_server::hosting::Host;
use basecraft_server::{Config, http, tls};
use fmp12::schema::DataType;
use fmp12::schema_edit::{Editor, FieldSpec};
use fmp12::scripts::{Calc, Script, Step, StepParams, id};
use fmp12::security::{self, Account, Security};
use serde_json::{Value as Json, json};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

/// The common test file plus Age (number) and Photo (container) fields,
/// every field on the Contacts layout, script Echo, `fmrest` for the full
/// access set and an account `api` / test123 in it.
fn fixture(tag: &str) -> (std::path::PathBuf, Arc<Host>) {
    fixture_with(tag, |f| f)
}

/// [`fixture`], with `extra` applied to the file before its accounts.
fn fixture_with(
    tag: &str,
    extra: impl FnOnce(fmp12::File) -> fmp12::File,
) -> (std::path::PathBuf, Arc<Host>) {
    let (dir, fx) = common::build(tag);
    let path = dir.join("Test.fmp12");
    let file = ok(fmp12::File::open(&path));
    let mut ed = ok(Editor::open(&file));
    ok(ed.add_field(fx.table, &FieldSpec::new("Age", DataType::Number)));
    ok(ed.add_field(fx.table, &FieldSpec::new("Photo", DataType::Container)));
    let file = ok(fmp12::File::from_bytes(ok(ed.finish())));

    let tables = ok(fmp12::schema::tables(&file));
    let t = tables
        .iter()
        .find(|t| t.name == "Contacts")
        .unwrap_or_else(|| panic!("no table"));
    let mut ls = ok(fmp12::layouts::layouts(&file));
    let l = ls
        .iter_mut()
        .find(|l| l.name == "Contacts")
        .unwrap_or_else(|| panic!("no layout"));
    let body = l
        .parts
        .iter()
        .find(|p| p.kind == 4)
        .cloned()
        .unwrap_or_else(|| panic!("no body"));
    let first = l.objects.iter().map(|o| o.id).max().unwrap_or(0) + 1;
    for (i, (oid, fid)) in (first..).zip(t.fields.keys()).enumerate() {
        let x = 10.0 + 114.0 * i as f64;
        l.objects.push(fmp12::layouts::LayoutObject {
            id: oid,
            kind: 1,
            bounds: fmp12::layouts::Bounds {
                top: body.top + 4.0,
                left: x,
                bottom: body.top + 24.0,
                right: x + 110.0,
            },
            field: Some((l.table_occurrence, *fid as u64, 1)),
            ..Default::default()
        });
        l.width = l.width.max(x + 120.0);
    }
    let file = ok(fmp12::File::from_bytes(ok(fmp12::save::save_layouts(
        &file, &ls,
    ))));

    let names = ok(fmp12::calc::FileNames::load(&file));
    let calc = ok(fmp12::calc::compile(
        "\"echo:\" & Get ( ScriptParameter )",
        0,
        &names,
    ))
    .tokens;
    let mut exit = Step::new(id::EXIT_SCRIPT);
    exit.params = StepParams::ExitScript(Some(Calc(calc)));
    let mut list = ok(fmp12::scripts::scripts(&file));
    list.push(Script {
        id: list.iter().map(|s| s.id).max().unwrap_or(0) + 1,
        name: "Echo".into(),
        options: 8,
        steps: vec![exit],
    });
    let file = ok(fmp12::File::from_bytes(ok(
        fmp12::scripts_save::save_scripts(&file, &list),
    )));

    let file = extra(file);
    let sec = ok(Security::load(&file));
    let admin = ok(sec.login("Admin", "test123"));
    let full = admin.privileges().id;
    let mut new = sec.clone();
    new.add_account(Account::new("api", "test123", full));
    for x in new.extended.iter_mut().filter(|x| x.keyword == "fmrest") {
        x.sets.insert(full);
    }
    ok(std::fs::write(
        &path,
        ok(security::save(&file, &admin, &new)),
    ));
    let host = ok(Host::open_dir(&dir, || 0x1234_5678));
    (dir, Arc::new(host))
}

/// Serves the HTTPS port on 127.0.0.1 (clear HTTP is answered too).
fn serve(host: Arc<Host>, max_body: u64) -> (SocketAddr, Arc<Config>) {
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let (cert, _) = ok(tls::self_signed(vec!["localhost".into()]));
    let mut config = Config::new("test".into(), host);
    config.max_body = max_body;
    let config = Arc::new(config);
    let c = config.clone();
    std::thread::spawn(move || http::serve(l, Arc::new(cert), c));
    (addr, config)
}

struct Http {
    addr: SocketAddr,
}

impl Http {
    /// Status, headers and body of one request.
    fn raw(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> (u16, String, Vec<u8>) {
        let mut s = ok(TcpStream::connect(self.addr));
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n",
            body.len()
        );
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        ok(s.write_all(head.as_bytes()));
        ok(s.write_all(body));
        let mut r = BufReader::new(s);
        let mut status = String::new();
        ok(r.read_line(&mut status));
        let code = status
            .split(' ')
            .nth(1)
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let (mut len, mut hs) = (0usize, String::new());
        loop {
            let mut h = String::new();
            ok(r.read_line(&mut h));
            if h.trim().is_empty() {
                break;
            }
            if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                len = v.trim().parse().unwrap_or(0);
            }
            hs.push_str(&h);
        }
        let mut out = vec![0; len];
        ok(r.read_exact(&mut out));
        (code, hs, out)
    }

    fn json(&self, method: &str, path: &str, auth: &str, body: Option<Json>) -> (u16, Json) {
        let mut h = vec![("Authorization", auth.to_string())];
        let b = body.map(|b| b.to_string()).unwrap_or_default();
        if !b.is_empty() {
            h.push(("Content-Type", "application/json".into()));
        }
        let (code, _, out) = self.raw(method, path, &h, b.as_bytes());
        (code, ok(serde_json::from_slice(&out)))
    }
}

fn code(j: &Json) -> &str {
    j["messages"][0]["code"].as_str().unwrap_or("?")
}

const BASIC_API: &str = "Basic YXBpOnRlc3QxMjM="; // api:test123
const DB: &str = "/fmi/data/vLatest/databases/Test";

#[test]
fn sessions_records_finds_scripts() {
    let (dir, host) = fixture("dataapi");
    let (addr, config) = serve(host.clone(), 1 << 20);
    let h = Http { addr };

    // Log in: wrong password, an account whose set lacks fmrest, no file.
    let (s, j) = h.json(
        "POST",
        &format!("{DB}/sessions"),
        "Basic YXBpOndyb25n",
        Some(json!({})),
    );
    assert_eq!((s, code(&j)), (401, "212"), "{j}");
    // user:test123
    let (s, j) = h.json(
        "POST",
        &format!("{DB}/sessions"),
        "Basic dXNlcjp0ZXN0MTIz",
        Some(json!({})),
    );
    assert_eq!((s, code(&j)), (401, "9"), "{j}");
    let (s, j) = h.json(
        "POST",
        "/fmi/data/v1/databases/Nope/sessions",
        BASIC_API,
        Some(json!({})),
    );
    assert_eq!((s, code(&j)), (401, "802"), "{j}");

    let (_, hs, out) = h.raw(
        "POST",
        &format!("{DB}/sessions"),
        &[
            ("Authorization", BASIC_API.into()),
            ("Content-Type", "application/json".into()),
        ],
        b"{}",
    );
    let j: Json = ok(serde_json::from_slice(&out));
    assert_eq!(code(&j), "0");
    let token = j["response"]["token"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert_eq!(token.len(), 64);
    assert!(
        hs.contains(&format!("X-FM-Data-Access-Token: {token}")),
        "{hs}"
    );
    let auth = format!("Bearer {token}");

    // A bad token, and the product and database lists.
    let (s, j) = h.json("GET", &format!("{DB}/layouts"), "Bearer nope", None);
    assert_eq!((s, code(&j)), (401, "952"));
    let (_, j) = h.json("GET", "/fmi/data/vLatest/productInfo", "", None);
    assert_eq!(j["response"]["productInfo"]["dateFormat"], "MM/dd/yyyy");
    let (_, j) = h.json("GET", "/fmi/data/vLatest/databases", BASIC_API, None);
    assert_eq!(j["response"]["databases"], json!([{"name": "Test"}]));
    let (_, j) = h.json("GET", "/fmi/data/vLatest/validateSession", &auth, None);
    assert_eq!(code(&j), "0");

    // Layouts, scripts, metadata.
    let (_, j) = h.json("GET", &format!("{DB}/layouts"), &auth, None);
    assert_eq!(j["response"]["layouts"][0]["name"], "Contacts", "{j}");
    let (_, j) = h.json("GET", &format!("{DB}/scripts"), &auth, None);
    assert_eq!(
        j["response"]["scripts"],
        json!([{"name": "Echo", "isFolder": false}])
    );
    let (_, j) = h.json("GET", &format!("{DB}/layouts/Contacts"), &auth, None);
    let meta = &j["response"]["fieldMetaData"];
    let names: Vec<&str> = meta
        .as_array()
        .map(|a| a.iter().filter_map(|f| f["name"].as_str()).collect())
        .unwrap_or_default();
    assert_eq!(names, ["Id", "Name", "City", "Age", "Photo"], "{j}");
    assert_eq!(meta[3]["result"], "number");
    assert_eq!(meta[4]["result"], "container");
    assert_eq!(meta[0]["autoEnter"], true);
    let (s, j) = h.json("GET", &format!("{DB}/layouts/Nope"), &auth, None);
    assert_eq!((s, code(&j)), (500, "105"));

    // Records: range and sort.
    let path = format!("{DB}/layouts/Contacts/records");
    let (_, j) = h.json("GET", &path, &auth, None);
    let info = &j["response"]["dataInfo"];
    assert_eq!(
        (
            info["totalRecordCount"].as_u64(),
            info["foundCount"].as_u64(),
            info["returnedCount"].as_u64()
        ),
        (Some(3), Some(3), Some(3)),
        "{j}"
    );
    assert_eq!(info["database"], "Test");
    assert_eq!(j["response"]["data"][0]["fieldData"]["Name"], "Ada");
    assert_eq!(j["response"]["data"][0]["fieldData"]["Id"], 1);
    assert_eq!(j["response"]["data"][0]["recordId"], "1");
    let sort = "%5B%7B%22fieldName%22%3A%22Name%22%2C%22sortOrder%22%3A%22descend%22%7D%5D";
    let (_, j) = h.json(
        "GET",
        &format!("{path}?_offset=2&_limit=1&_sort={sort}"),
        &auth,
        None,
    );
    assert_eq!(j["response"]["data"][0]["fieldData"]["Name"], "Alan", "{j}");
    assert_eq!(j["response"]["dataInfo"]["returnedCount"], 1);

    // Create, edit with modId, a stale modId, duplicate, delete.
    let (_, j) = h.json(
        "POST",
        &path,
        &auth,
        Some(json!({"fieldData": {"Name": "Linus", "Age": 29}, "script": "Echo", "script.param": "x"})),
    );
    assert_eq!(code(&j), "0", "{j}");
    assert_eq!(j["response"]["scriptResult"], "echo:x");
    assert_eq!(j["response"]["scriptError"], "0");
    let id = j["response"]["recordId"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let m0 = j["response"]["modId"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let rec = format!("{path}/{id}");
    let (_, j) = h.json(
        "PATCH",
        &rec,
        &auth,
        Some(json!({"fieldData": {"City": "Helsinki"}, "modId": m0})),
    );
    assert_eq!(code(&j), "0", "{j}");
    let m1: u32 = j["response"]["modId"]
        .as_str()
        .and_then(|m| m.parse().ok())
        .unwrap_or(0);
    assert!(m1 > m0.parse().unwrap_or(99), "{m0} -> {m1}");
    let (s, j) = h.json(
        "PATCH",
        &rec,
        &auth,
        Some(json!({"fieldData": {"City": "Stale"}, "modId": m0})),
    );
    assert_eq!((s, code(&j)), (500, "306"));
    let (s, j) = h.json(
        "PATCH",
        &rec,
        &auth,
        Some(json!({"fieldData": {"Nope": "x"}})),
    );
    assert_eq!((s, code(&j)), (500, "102"));
    let (_, j) = h.json("GET", &rec, &auth, None);
    let r = &j["response"]["data"][0];
    assert_eq!(
        (
            r["fieldData"]["City"].as_str(),
            r["fieldData"]["Age"].as_u64()
        ),
        (Some("Helsinki"), Some(29)),
        "{j}"
    );
    assert_eq!(r["fieldData"]["Id"], 4, "serial");
    let (_, j) = h.json("POST", &rec, &auth, Some(json!({})));
    let dup = j["response"]["recordId"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert_ne!(dup, id, "{j}");
    let (_, j) = h.json("DELETE", &format!("{path}/{dup}"), &auth, None);
    assert_eq!(code(&j), "0");
    let (s, j) = h.json("GET", &format!("{path}/{dup}"), &auth, None);
    assert_eq!((s, code(&j)), (500, "101"));

    // The edit is in the file on disk.
    let again = ok(fmp12::File::open(dir.join("Test.fmp12")));
    let db = ok(engine::Database::load_as(&again, "Admin", "test123"));
    let t = db.tables.iter().find(|t| t.name == "Contacts");
    assert_eq!(t.map(|t| t.records.len()), Some(4));

    // Finds: a range with an omit request, no match, sort.
    let find = format!("{DB}/layouts/Contacts/_find");
    let (_, j) = h.json(
        "POST",
        &find,
        &auth,
        Some(
            json!({"query": [{"Id": "<4"}, {"Name": "==Grace", "omit": "true"}],
                    "sort": [{"fieldName": "Name", "sortOrder": "ascend"}]}),
        ),
    );
    let names: Vec<&str> = j["response"]["data"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r["fieldData"]["Name"].as_str())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(names, ["Ada", "Alan"], "{j}");
    let (s, j) = h.json(
        "POST",
        &find,
        &auth,
        Some(json!({"query": [{"Name": "Nobody"}]})),
    );
    assert_eq!((s, code(&j)), (500, "401"));
    assert_eq!(j["response"]["dataInfo"]["foundCount"], 0, "{j}");

    // Run a script.
    let (_, j) = h.json(
        "GET",
        &format!("{DB}/layouts/Contacts/script/Echo?script.param=hi%20%C3%A9"),
        &auth,
        None,
    );
    assert_eq!(
        (
            j["response"]["scriptResult"].as_str(),
            j["response"]["scriptError"].as_str()
        ),
        (Some("echo:hi é"), Some("0")),
        "{j}"
    );
    let (s, j) = h.json(
        "GET",
        &format!("{DB}/layouts/Contacts/script/Nope"),
        &auth,
        None,
    );
    assert_eq!((s, code(&j)), (500, "104"));

    // A record another session holds is refused with 301.
    let key = vec![
        fmp12::save::path_elem(t.map_or(0, |t| t.id)),
        vec![5],
        fmp12::save::path_elem(1),
    ];
    if let Ok(mut st) = host.files[0].store.lock() {
        st.locks.insert(key.clone(), (u64::MAX, 9));
    }
    let (s, j) = h.json(
        "PATCH",
        &format!("{path}/1"),
        &auth,
        Some(json!({"fieldData": {"City": "Paris"}})),
    );
    assert_eq!((s, code(&j)), (500, "301"), "{j}");
    if let Ok(mut st) = host.files[0].store.lock() {
        st.locks.remove(&key);
    }

    // Container upload, then the URL in the record serves the data.
    let boundary = "bndry";
    let mut body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"../../evil.txt\"\r\nContent-Type: text/plain\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(b"hello container");
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let (_, _, out) = h.raw(
        "POST",
        &format!("{path}/1/containers/Photo/1"),
        &[
            ("Authorization", auth.clone()),
            (
                "Content-Type",
                format!("multipart/form-data; boundary={boundary}"),
            ),
        ],
        &body,
    );
    let j: Json = ok(serde_json::from_slice(&out));
    assert_eq!(code(&j), "0", "{j}");
    let (_, j) = h.json("GET", &format!("{path}/1"), &auth, None);
    let url = j["response"]["data"][0]["fieldData"]["Photo"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(
        url.starts_with("http://127.0.0.1/Streaming_SSL/MainDB/") && url.contains(".txt?"),
        "{url}"
    );
    let (s, _, data) = h.raw("GET", url.trim_start_matches("http://127.0.0.1"), &[], b"");
    assert_eq!((s, data.as_slice()), (200, &b"hello container"[..]));
    let (s, _, _) = h.raw("GET", "/Streaming_SSL/MainDB/0123.txt", &[], b"");
    assert_eq!(s, 404);

    // Globals are refused for a field that is not global.
    let (s, j) = h.json(
        "PATCH",
        &format!("{DB}/globals"),
        &auth,
        Some(json!({"globalFields": {"Contacts::Name": "x"}})),
    );
    assert_eq!((s, code(&j)), (500, "102"));

    // A body above the limit is refused before it is read.
    let mut c = ok(TcpStream::connect(addr));
    ok(c.write_all(
        format!(
            "POST {path} HTTP/1.1
Content-Length: {}

",
            (1 << 20) + 1
        )
        .as_bytes(),
    ));
    let mut status = String::new();
    ok(BufReader::new(c).read_line(&mut status));
    assert!(status.starts_with("HTTP/1.1 413"), "{status}");

    // Log out: the token is gone.
    let (_, j) = h.json("DELETE", &format!("{DB}/sessions/{token}"), "", None);
    assert_eq!(code(&j), "0");
    let (s, j) = h.json("GET", &format!("{DB}/layouts"), &auth, None);
    assert_eq!((s, code(&j)), (401, "952"));
    drop(config);
}

/// BaseCraft's Data API client (File › Open Remote) against the server.
#[test]
fn basecraft_remote_client() {
    use remote::{Client, FindRequest, Kind, Options, Query, Target};
    let (_dir, host) = fixture("dataapi-remote");
    let (addr, _config) = serve(host, 1 << 20);
    let target = ok(Target::parse(&format!(
        "http://127.0.0.1:{}/Test",
        addr.port()
    )));
    let o = Options::default();
    let wrong = Client::login(&target, "api", "wrong", o)
        .err()
        .map(|e| e.kind());
    assert_eq!(wrong, Some(Kind::Login));
    let dbs = ok(remote::databases(&target.host, "api", "test123", o));
    assert_eq!(dbs, ["Test"]);
    let c = ok(Client::login(&target, "api", "test123", o));
    assert_eq!(ok(c.layouts()), ["Contacts"]);
    assert_eq!(ok(c.scripts()), ["Echo"]);
    let meta = ok(c.layout("Contacts"));
    assert_eq!(meta.fields.len(), 5);
    let page = ok(c.records(
        "Contacts",
        &Query {
            sort: vec![("Name".into(), true)],
            ..Default::default()
        },
    ));
    assert_eq!(page.records[0].fields["Name"], "Grace");
    let found = ok(c.find(
        "Contacts",
        &[FindRequest {
            criteria: vec![("City".into(), "London".into())],
            omit: false,
        }],
        &Query::default(),
    ));
    assert_eq!(found.records.len(), 1);
    let none = ok(c.find(
        "Contacts",
        &[FindRequest {
            criteria: vec![("City".into(), "Nowhere".into())],
            omit: false,
        }],
        &Query::default(),
    ));
    assert!(none.records.is_empty());
    let (id, m0) = ok(c.create("Contacts", &[("Name".into(), "Remote".into())]));
    let m1 = ok(c.edit("Contacts", id, &[("City".into(), "Here".into())], Some(m0)));
    assert!(m1 > m0);
    let stale = c.edit("Contacts", id, &[("City".into(), "X".into())], Some(m0));
    assert_eq!(stale.err().and_then(|e| e.code()), Some(306));
    let m2 = ok(c.upload("Contacts", id, "Photo", 1, "p.png", b"\x89PNG data"));
    assert!(m2 > m1);
    let r = ok(c.record("Contacts", id));
    assert_eq!(ok(c.container(&r.fields["Photo"])), b"\x89PNG data");
    let run = ok(c.run_script("Contacts", "Echo", Some("hi")));
    assert_eq!((run.error, run.result.as_deref()), (0, Some("echo:hi")));
    ok(c.delete("Contacts", id));
    assert_eq!(
        c.record("Contacts", id).err().and_then(|e| e.code()),
        Some(101)
    );
    // The engine view BaseCraft opens.
    let (_remote, db) = ok(remote::source::Remote::open(c));
    assert!(
        db.tables
            .iter()
            .any(|t| t.name == "Contacts" && t.records.len() == 3)
    );
}

/// The fixture plus a date field `Born` on Contacts, a table Orders
/// (ContactId, Item) related by `Contacts::Id = Orders::ContactId` with
/// creation allowed on the Orders side, orders Pen and Ink for Ada and
/// Cup for Grace, and a portal `OrderRows` of `Orders::Item` on the
/// Contacts layout.
fn with_orders(file: fmp12::File) -> fmp12::File {
    use fmp12::layouts::{Bounds, LayoutObject};
    use fmp12::schema_edit::RelationshipSpec;
    let mut ed = ok(Editor::open(&file));
    let contacts = ed
        .table_id("Contacts")
        .unwrap_or_else(|| panic!("no table"));
    let born = ok(ed.add_field(contacts, &FieldSpec::new("Born", DataType::Date)));
    let cid = ed
        .field_id(contacts, "Id")
        .unwrap_or_else(|| panic!("no Id"));
    let (orders, oto, _) = ok(ed.add_table("Orders"));
    let ocid = ok(ed.add_field(orders, &FieldSpec::new("ContactId", DataType::Number)));
    let item = ok(ed.add_field(orders, &FieldSpec::new("Item", DataType::Text)));
    let cto = ed
        .occurrence_id("Contacts")
        .unwrap_or_else(|| panic!("no occurrence"));
    let mut rel = RelationshipSpec::equal(cto, cid, oto, ocid);
    rel.right_options.create = true;
    ok(ed.add_relationship(&rel));
    let file = ok(fmp12::File::from_bytes(ok(ed.finish())));
    let rows = [("1", "Pen"), ("1", "Ink"), ("2", "Cup")];
    let records = rows
        .iter()
        .enumerate()
        .map(|(i, (c, it))| {
            (
                i as u32 + 1,
                [(ocid, c.to_string()), (item, it.to_string())].into(),
            )
        })
        .collect();
    let file = ok(fmp12::File::from_bytes(ok(fmp12::save::save_records(
        &file,
        &[(orders, records)].into(),
    ))));
    let mut ls = ok(fmp12::layouts::layouts(&file));
    let l = ls
        .iter_mut()
        .find(|l| l.name == "Contacts")
        .unwrap_or_else(|| panic!("no layout"));
    let first = l.objects.iter().map(|o| o.id).max().unwrap_or(0) + 1;
    let at = |top: f64| Bounds {
        top,
        left: 10.0,
        bottom: top + 20.0,
        right: 200.0,
    };
    l.objects.push(LayoutObject {
        id: first,
        kind: 1,
        bounds: at(60.0),
        field: Some((l.table_occurrence, u64::from(born), 1)),
        ..Default::default()
    });
    l.objects.push(LayoutObject {
        id: first + 1,
        name: "OrderRows".into(),
        bounds: at(100.0),
        portal: Some((0x10_4000 | u64::from(oto), 3, 1)),
        ..Default::default()
    });
    l.objects.push(LayoutObject {
        id: first + 2,
        kind: 1,
        parent: Some(first + 1),
        bounds: at(100.0),
        field: Some((0x10_4000 | u64::from(oto), u64::from(item), 1)),
        ..Default::default()
    });
    ok(fmp12::File::from_bytes(ok(fmp12::save::save_layouts(
        &file, &ls,
    ))))
}

#[test]
fn portal_writes_related_fields_dateformats() {
    let (dir, host) = fixture_with("dataapi-portal", with_orders);
    let (addr, _config) = serve(host, 1 << 20);
    let h = Http { addr };
    let (_, j) = h.json(
        "POST",
        &format!("{DB}/sessions"),
        BASIC_API,
        Some(json!({})),
    );
    let auth = format!(
        "Bearer {}",
        j["response"]["token"].as_str().unwrap_or_default()
    );
    let path = format!("{DB}/layouts/Contacts/records");
    let items = |j: &Json| -> Vec<String> {
        j["response"]["data"][0]["portalData"]["OrderRows"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|r| r["Orders::Item"].as_str().unwrap_or("?").to_string())
                    .collect()
            })
            .unwrap_or_default()
    };
    let (_, j) = h.json("GET", &format!("{path}/1"), &auth, None);
    assert_eq!(items(&j), ["Pen", "Ink"], "{j}");
    let ink = j["response"]["data"][0]["portalData"]["OrderRows"][1]["recordId"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    // Edit a row (recordId, modId), add a row, by the portal's name.
    let (_, j) = h.json(
        "PATCH",
        &format!("{path}/1"),
        &auth,
        Some(json!({"portalData": {"OrderRows": [
            {"recordId": ink, "modId": "0", "Orders::Item": "Ink 2"},
            {"Orders::Item": "Nib"},
        ]}})),
    );
    assert_eq!(code(&j), "0", "{j}");
    let (_, j) = h.json("GET", &format!("{path}/1"), &auth, None);
    assert_eq!(items(&j), ["Pen", "Ink 2", "Nib"], "{j}");
    // A stale modId changes nothing.
    let (_, j) = h.json(
        "PATCH",
        &format!("{path}/1"),
        &auth,
        Some(json!({"portalData": {"Orders": [
            {"Orders::recordId": ink, "Orders::modId": "0", "Item": "Lost"},
        ]}})),
    );
    assert_eq!(code(&j), "306", "{j}");
    // Related fieldData goes to the first related record; deleteRelated.
    let (_, j) = h.json(
        "PATCH",
        &format!("{path}/1"),
        &auth,
        Some(json!({"fieldData": {"Orders::Item": "Pencil", "deleteRelated": [format!("Orders.{ink}")]}})),
    );
    assert_eq!(code(&j), "0", "{j}");
    let (_, j) = h.json("GET", &format!("{path}/1"), &auth, None);
    assert_eq!(items(&j), ["Pencil", "Nib"], "{j}");
    assert_eq!(
        j["response"]["data"][0]["fieldData"]["Orders::Item"],
        json!(null)
    );
    // A record not related to this one is not reachable.
    let (_, j) = h.json(
        "PATCH",
        &format!("{path}/2"),
        &auth,
        Some(json!({"fieldData": {"deleteRelated": format!("OrderRows.{ink}")}})),
    );
    assert_eq!(code(&j), "101", "{j}");

    // A new record with its portal rows.
    let (_, j) = h.json(
        "POST",
        &path,
        &auth,
        Some(
            json!({"fieldData": {"Name": "Edsger", "Born": "1930-05-11"}, "dateformats": 2,
                    "portalData": {"OrderRows": [{"Item": "Chalk"}]}}),
        ),
    );
    assert_eq!(code(&j), "0", "{j}");
    let id = j["response"]["recordId"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let (_, j) = h.json("GET", &format!("{path}/{id}"), &auth, None);
    assert_eq!(items(&j), ["Chalk"], "{j}");
    assert_eq!(j["response"]["data"][0]["fieldData"]["Born"], "05/11/1930");
    let (_, j) = h.json("GET", &format!("{path}/{id}?dateformats=2"), &auth, None);
    assert_eq!(j["response"]["data"][0]["fieldData"]["Born"], "1930-05-11");
    // Finds take dates in the same order.
    let (_, j) = h.json(
        "POST",
        &format!("{DB}/layouts/Contacts/_find"),
        &auth,
        Some(json!({"query": [{"Born": "1930-05-01...1930-05-31"}], "dateformats": 2})),
    );
    assert_eq!(j["response"]["dataInfo"]["foundCount"], 1, "{j}");
    let (s, j) = h.json("GET", &format!("{path}/{id}?dateformats=7"), &auth, None);
    assert_eq!((s, code(&j)), (400, "960"));

    // The match key comes from fieldData: related records follow it.
    let (_, j) = h.json(
        "POST",
        &path,
        &auth,
        Some(json!({"fieldData": {"Id": "77", "Orders::Item": "Slate"},
                    "portalData": {"OrderRows": [{"Item": "Sponge"}]}})),
    );
    assert_eq!(code(&j), "0", "{j}");
    let id = j["response"]["recordId"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let (_, j) = h.json("GET", &format!("{path}/{id}"), &auth, None);
    let mut got = items(&j);
    got.sort();
    assert_eq!(got, ["Slate", "Sponge"], "{j}");
    // A new key and a related field together: the record related
    // through the new key is the one made.
    let (_, j) = h.json(
        "PATCH",
        &format!("{path}/{id}"),
        &auth,
        Some(json!({"fieldData": {"Id": "78", "Orders::Item": "Board"}})),
    );
    assert_eq!(code(&j), "0", "{j}");
    let (_, j) = h.json("GET", &format!("{path}/{id}"), &auth, None);
    assert_eq!(items(&j), ["Board"], "{j}");
    let _ = std::fs::remove_dir_all(dir);
}

/// [`with_orders`] plus Orders::OrderId (serial), a table Lines (OrderId,
/// Sku) related by `Orders::OrderId = Lines::OrderId` with creation
/// allowed on the Lines side, and Contacts::Locked with "Prohibit
/// modification of value during data entry".
fn with_lines(file: fmp12::File) -> fmp12::File {
    use fmp12::schema_edit::RelationshipSpec;
    let file = with_orders(file);
    let mut ed = ok(Editor::open(&file));
    let contacts = ed
        .table_id("Contacts")
        .unwrap_or_else(|| panic!("no table"));
    let mut locked = FieldSpec::new("Locked", DataType::Text);
    locked.auto_enter.prohibit_modification = true;
    ok(ed.add_field(contacts, &locked));
    let orders = ed.table_id("Orders").unwrap_or_else(|| panic!("no Orders"));
    let mut serial = FieldSpec::new("OrderId", DataType::Number);
    serial.auto_enter.serial = Some("100".into());
    let oid = ok(ed.add_field(orders, &serial));
    let (lines, lto, _) = ok(ed.add_table("Lines"));
    let lid = ok(ed.add_field(lines, &FieldSpec::new("OrderId", DataType::Number)));
    ok(ed.add_field(lines, &FieldSpec::new("Sku", DataType::Text)));
    let oto = ed
        .occurrence_id("Orders")
        .unwrap_or_else(|| panic!("no occurrence"));
    let mut rel = RelationshipSpec::equal(oto, oid, lto, lid);
    rel.right_options.create = true;
    ok(ed.add_relationship(&rel));
    let file = ok(fmp12::File::from_bytes(ok(ed.finish())));
    show(
        file,
        &[
            ("Lines", "Lines", "Sku"),
            ("Contacts", "Contacts", "Locked"),
        ],
    )
}

/// `file` with fields (occurrence, table, name) added to the Contacts
/// layout.
fn show(file: fmp12::File, fields: &[(&str, &str, &str)]) -> fmp12::File {
    let ed = ok(Editor::open(&file));
    let mut ls = ok(fmp12::layouts::layouts(&file));
    let l = ls
        .iter_mut()
        .find(|l| l.name == "Contacts")
        .unwrap_or_else(|| panic!("no layout"));
    let base = l.table_occurrence & !0xFFF;
    for (occurrence, table, name) in fields {
        let to = ed
            .occurrence_id(occurrence)
            .unwrap_or_else(|| panic!("no occurrence"));
        let f = ed
            .table_id(table)
            .and_then(|t| ed.field_id(t, name))
            .unwrap_or_else(|| panic!("no field"));
        l.objects.push(fmp12::layouts::LayoutObject {
            id: l.objects.iter().map(|o| o.id).max().unwrap_or(0) + 1,
            kind: 1,
            bounds: fmp12::layouts::Bounds {
                top: 200.0,
                left: 10.0,
                bottom: 220.0,
                right: 200.0,
            },
            field: Some((base | u64::from(to), u64::from(f), 1)),
            ..Default::default()
        });
    }
    ok(fmp12::File::from_bytes(ok(fmp12::save::save_layouts(
        &file, &ls,
    ))))
}

/// API-01 leftovers: related records created through two relationships
/// (Contacts → Orders → Lines), and `options.prohibitmode`.
#[test]
fn two_hop_creation_and_prohibitmode() {
    let (dir, host) = fixture_with("dataapi-hops", with_lines);
    let (addr, _config) = serve(host, 1 << 20);
    let h = Http { addr };
    let (_, j) = h.json(
        "POST",
        &format!("{DB}/sessions"),
        BASIC_API,
        Some(json!({})),
    );
    let auth = format!(
        "Bearer {}",
        j["response"]["token"].as_str().unwrap_or_default()
    );
    let total = |layout: &str| {
        let (_, j) = h.json(
            "GET",
            &format!("{DB}/layouts/{layout}/records"),
            &auth,
            None,
        );
        j["response"]["dataInfo"]["totalRecordCount"].clone()
    };
    assert_eq!(total("Orders"), json!(3));
    assert_eq!(total("Lines"), json!(0));
    // Alan (record 3) has no order: one is made, then its line.
    let (_, j) = h.json(
        "PATCH",
        &format!("{DB}/layouts/Contacts/records/3"),
        &auth,
        Some(json!({"fieldData": {"Lines::Sku": "S-1"}})),
    );
    assert_eq!(code(&j), "0", "{j}");
    assert_eq!(total("Orders"), json!(4));
    assert_eq!(total("Lines"), json!(1));
    // Again: the line now related through the two relationships is
    // edited, nothing is made.
    let (_, j) = h.json(
        "PATCH",
        &format!("{DB}/layouts/Contacts/records/3"),
        &auth,
        Some(json!({"fieldData": {"Lines::Sku": "S-2"}})),
    );
    assert_eq!(code(&j), "0", "{j}");
    assert_eq!(total("Orders"), json!(4));
    assert_eq!(total("Lines"), json!(1));
    let (_, j) = h.json(
        "POST",
        &format!("{DB}/layouts/Lines/_find"),
        &auth,
        Some(json!({"query": [{"Sku": "S-2"}]})),
    );
    assert_eq!(j["response"]["dataInfo"]["foundCount"], 1, "{j}");
    // Ada's orders have no OrderId: no line can be related to them (101).
    let (_, j) = h.json(
        "PATCH",
        &format!("{DB}/layouts/Contacts/records/1"),
        &auth,
        Some(json!({"fieldData": {"Lines::Sku": "S-3"}})),
    );
    assert_eq!(code(&j), "101", "{j}");
    assert_eq!(total("Lines"), json!(1));

    // Prohibit modification: refused as for a user, taken in script mode.
    let rec = format!("{DB}/layouts/Contacts/records/2");
    let (_, j) = h.json(
        "PATCH",
        &rec,
        &auth,
        Some(json!({"fieldData": {"Locked": "x"}})),
    );
    assert_eq!(code(&j), "201", "{j}");
    let (_, j) = h.json(
        "PATCH",
        &rec,
        &auth,
        Some(json!({"fieldData": {"Locked": "x"}, "options": {"prohibitmode": "user"}})),
    );
    assert_eq!(code(&j), "201", "{j}");
    let (_, j) = h.json(
        "PATCH",
        &rec,
        &auth,
        Some(json!({"fieldData": {"Locked": "x"}, "options": {"prohibitmode": "script"}})),
    );
    assert_eq!(code(&j), "0", "{j}");
    let _ = std::fs::remove_dir_all(dir);
}

/// [`with_orders`] plus a repeating field Contacts::Tags (3 repetitions;
/// BaseCraft's layout writer keeps only the first shown, the count of
/// repetitions shown is covered by `dataapi::tests::repetitions_shown`)
/// and Third, its third repetition, the portal sorted by Item descending and
/// filtered on `Orders::Item <> "Ink"`, and two value lists of Orders
/// (ContactId with Item: both fields, and the second field only) on the
/// Born field and on the portal's Item field.
fn with_layout_extras(file: fmp12::File) -> fmp12::File {
    use fmp12::layouts::{Bounds, LayoutObject, portal_flags};
    use fmp12::valuelists::Source;
    let file = with_orders(file);
    let mut ed = ok(Editor::open(&file));
    let contacts = ed
        .table_id("Contacts")
        .unwrap_or_else(|| panic!("no table"));
    let mut tags = FieldSpec::new("Tags", DataType::Text);
    tags.storage.repetitions = 3;
    let tags = ok(ed.add_field(contacts, &tags));
    let mut third = FieldSpec::calculated("Third", DataType::Text, "GetRepetition ( Tags ; 3 )");
    if let fmp12::schema_edit::FieldType::Calculated { stored, .. } = &mut third.field_type {
        *stored = false;
    }
    let third = ok(ed.add_field(contacts, &third));
    let orders = ed.table_id("Orders").unwrap_or_else(|| panic!("no Orders"));
    let oto = ed
        .occurrence_id("Orders")
        .unwrap_or_else(|| panic!("no occurrence"));
    let ocid = ed.field_id(orders, "ContactId").unwrap_or_default();
    let item = ed.field_id(orders, "Item").unwrap_or_default();
    let list = |second_only| Source::Field {
        to: oto,
        field: ocid,
        second: Some((oto, item)),
        second_only,
        sort_by_second: false,
        related_from: None,
        resort: None,
    };
    let both = ok(ed.add_value_list("Both", &list(false)));
    let second = ok(ed.add_value_list("Second", &list(true)));
    let file = ok(fmp12::File::from_bytes(ok(ed.finish())));
    let names = ok(fmp12::calc::FileNames::load(&file));
    let filter = ok(fmp12::calc::compile("Orders::Item <> \"Ink\"", 0, &names)).tokens;
    let mut ls = ok(fmp12::layouts::layouts(&file));
    let l = ls
        .iter_mut()
        .find(|l| l.name == "Contacts")
        .unwrap_or_else(|| panic!("no layout"));
    for o in &mut l.objects {
        if o.portal.is_some() {
            o.portal_flags |= portal_flags::SORT | portal_flags::FILTER;
            o.portal_sort = vec![fmp12::graph::SortKey {
                to: oto,
                field: item,
                descending: true,
            }];
            o.portal_filter = Some(filter.clone());
        } else if let Some((_, f, _)) = o.field {
            if o.parent.is_some() && f == u64::from(item) {
                o.value_list = Some(second);
            } else if o.bounds.top == 60.0 {
                o.value_list = Some(both);
            }
        }
    }
    let id = l.objects.iter().map(|o| o.id).max().unwrap_or(0) + 1;
    l.objects.push(LayoutObject {
        id,
        kind: 1,
        bounds: Bounds {
            top: 140.0,
            left: 10.0,
            bottom: 160.0,
            right: 200.0,
        },
        field: Some((l.table_occurrence, u64::from(tags), 1)),
        repetitions: 3,
        ..Default::default()
    });
    l.objects.push(LayoutObject {
        id: id + 1,
        kind: 1,
        bounds: Bounds {
            top: 170.0,
            left: 10.0,
            bottom: 190.0,
            right: 200.0,
        },
        field: Some((l.table_occurrence, u64::from(third), 1)),
        ..Default::default()
    });
    ok(fmp12::File::from_bytes(ok(fmp12::save::save_layouts(
        &file, &ls,
    ))))
}

/// API-01 leftovers: repetitions, portal sort and filter from the layout,
/// two-field value lists, the session limit.
#[test]
fn repetitions_portal_setup_value_lists_session_limit() {
    let (dir, host) = fixture_with("dataapi-extras", with_layout_extras);
    let (addr, config) = serve(host, 1 << 20);
    let h = Http { addr };
    let login = || {
        h.json(
            "POST",
            &format!("{DB}/sessions"),
            BASIC_API,
            Some(json!({})),
        )
    };
    let (_, j) = login();
    let auth = format!(
        "Bearer {}",
        j["response"]["token"].as_str().unwrap_or_default()
    );
    let rec = format!("{DB}/layouts/Contacts/records/1");

    // Repetitions: written and read as `Field(n)`.
    let (_, j) = h.json(
        "PATCH",
        &rec,
        &auth,
        Some(json!({"fieldData": {"Tags": "a", "Tags(3)": "c"}})),
    );
    assert_eq!(code(&j), "0", "{j}");
    let (_, j) = h.json(
        "PATCH",
        &rec,
        &auth,
        Some(json!({"fieldData": {"Tags(4)": "x"}})),
    );
    assert_eq!(code(&j), "102", "{j}");
    let (_, j) = h.json("GET", &rec, &auth, None);
    let fd = &j["response"]["data"][0]["fieldData"];
    assert_eq!(
        (&fd["Tags"], &fd["Tags(2)"], &fd["Third"]),
        (&json!("a"), &json!(null), &json!("c")),
        "{j}"
    );
    // The portal: Ink filtered out, the rest by Item descending.
    let rows = &j["response"]["data"][0]["portalData"]["OrderRows"];
    let items: Vec<&str> = rows
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r["Orders::Item"].as_str())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(items, ["Pen"], "{j}");
    let (_, j) = h.json(
        "PATCH",
        &rec,
        &auth,
        Some(json!({"portalData": {"OrderRows": [{"Orders::Item": "Quill"}, {"Orders::Item": "Brush"}]}})),
    );
    assert_eq!(code(&j), "0", "{j}");
    let (_, j) = h.json("GET", &rec, &auth, None);
    let rows = &j["response"]["data"][0]["portalData"]["OrderRows"];
    let items: Vec<&str> = rows
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| r["Orders::Item"].as_str())
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(items, ["Quill", "Pen", "Brush"], "{j}");
    assert_eq!(
        j["response"]["data"][0]["portalDataInfo"][0]["foundCount"],
        3
    );

    // Metadata: repetitions shown, value lists with their display values.
    let (_, j) = h.json("GET", &format!("{DB}/layouts/Contacts"), &auth, None);
    let meta = j["response"]["fieldMetaData"]
        .as_array()
        .and_then(|a| a.iter().find(|f| f["name"] == "Tags"))
        .cloned()
        .unwrap_or_default();
    assert_eq!(
        (
            &meta["repetitionStart"],
            &meta["repetitionEnd"],
            &meta["maxRepeat"]
        ),
        (&json!(1), &json!(1), &json!(3)),
        "{j}"
    );
    let list = |name: &str| {
        j["response"]["valueLists"]
            .as_array()
            .and_then(|a| a.iter().find(|l| l["name"] == name))
            .map(|l| l["values"].clone())
            .unwrap_or_default()
    };
    assert_eq!(
        list("Both"),
        json!([{"value": "1", "displayValue": "1 Pen"},
               {"value": "2", "displayValue": "2 Cup"}]),
        "{j}"
    );
    assert_eq!(
        list("Second"),
        json!([{"value": "1", "displayValue": "Brush"},
               {"value": "2", "displayValue": "Cup"},
               {"value": "1", "displayValue": "Ink"},
               {"value": "1", "displayValue": "Pen"},
               {"value": "1", "displayValue": "Quill"}]),
        "{j}"
    );

    // Session limit: past it, 956; a logout frees a place.
    ok(config.change_settings("dataAPI", &json!({"maxSessions": 2})));
    let (_, j) = login();
    assert_eq!(code(&j), "0", "{j}");
    let (s, j) = login();
    assert_eq!((s, code(&j)), (500, "956"), "{j}");
    let token = auth.trim_start_matches("Bearer ");
    let (_, j) = h.json("DELETE", &format!("{DB}/sessions/{token}"), "", None);
    assert_eq!(code(&j), "0", "{j}");
    let (_, j) = login();
    assert_eq!(code(&j), "0", "{j}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Saving a record keeps the style runs (bold...) of its fields: those
/// untouched, and the ones of a record read again after a first save.
#[test]
fn edits_keep_styled_text() {
    use fmstore::styled::{CharStyle, Styled, mask};
    let mut bold = Styled::plain("Ada");
    bold.apply_chars(0..2, CharStyle::plain(16, [0x28, 0x28, 0x28, 0xFF]), |c| {
        c.set_face_attr(mask::BOLD, true)
    });
    let ids = |f: &fmp12::File| {
        let tables = ok(fmp12::schema::tables(f));
        let t = tables.into_iter().find(|t| t.name == "Contacts");
        let t = t.unwrap_or_else(|| panic!("no table"));
        let name = t.fields.iter().find(|(_, f)| f.name == "Name");
        let name = *name.unwrap_or_else(|| panic!("no field")).0;
        (t, name)
    };
    let styled = |f: &fmp12::File| {
        let (t, name) = ids(f);
        let r = ok(fmp12::schema::records_of(f, &t, &[1])).remove(&1);
        r.and_then(|(_, mut s)| s.remove(&name))
    };
    let (dir, host) = fixture_with("dataapi-styled", |f| {
        let (t, name) = ids(&f);
        let all = ok(fmp12::schema::records(&f, &t));
        let values = all.get(&1).cloned();
        let data = [(t.id, (all.keys().copied().collect(), [(1, values)].into()))];
        let styles = [(t.id, [(1, [(name, bold.clone())].into())].into())];
        ok(fmp12::File::from_bytes(ok(
            fmp12::save::save_record_changes_styled(
                &f,
                &data.into(),
                &styles.into(),
                &Default::default(),
            ),
        )))
    });
    let on_disk = || styled(&ok(fmp12::File::open(dir.join("Test.fmp12"))));
    assert_eq!(on_disk(), Some(bold.clone()));
    let (addr, _config) = serve(host, 1 << 20);
    let h = Http { addr };
    let (_, j) = h.json(
        "POST",
        &format!("{DB}/sessions"),
        BASIC_API,
        Some(json!({})),
    );
    let auth = format!(
        "Bearer {}",
        j["response"]["token"].as_str().unwrap_or_default()
    );
    for city in ["Paris", "Rome", "Oslo"] {
        let (_, j) = h.json(
            "PATCH",
            &format!("{DB}/layouts/Contacts/records/1"),
            &auth,
            Some(json!({"fieldData": {"City": city}})),
        );
        assert_eq!(code(&j), "0", "{j}");
        assert_eq!(on_disk(), Some(bold.clone()), "{city}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// [`fixture`] where the account `view` may use the Data API and `edit`
/// changes its privilege set.
fn view_fixture(
    tag: &str,
    edit: impl FnOnce(&mut security::PrivilegeSet),
) -> (std::path::PathBuf, Arc<Host>) {
    fixture_with(tag, |file| {
        let sec = ok(Security::load(&file));
        let admin = ok(sec.login("Admin", "test123"));
        let mut new = sec.clone();
        let set = new
            .sets
            .iter_mut()
            .find(|s| s.name == "View")
            .unwrap_or_else(|| panic!("no set"));
        edit(set);
        let id = set.id;
        for x in new.extended.iter_mut().filter(|x| x.keyword == "fmrest") {
            x.sets.insert(id);
        }
        ok(fmp12::File::from_bytes(ok(security::save(
            &file, &admin, &new,
        ))))
    })
}

/// Layout and script access of the account's privilege set.
#[test]
fn layout_and_script_access() {
    let login = |h: &Http| {
        // view:test123
        let (s, j) = h.json(
            "POST",
            &format!("{DB}/sessions"),
            "Basic dmlldzp0ZXN0MTIz",
            Some(json!({})),
        );
        assert_eq!(s, 200, "{j}");
        format!("Bearer {}", j["response"]["token"].as_str().unwrap_or("?"))
    };
    // No layout, no script: neither listed nor usable.
    let (dir, host) = view_fixture("dataapi-hidden", |_| {});
    let h = Http {
        addr: serve(host, 1 << 20).0,
    };
    let auth = login(&h);
    let get = |p: &str| h.json("GET", &format!("{DB}/{p}"), &auth, None).1;
    assert_eq!(get("layouts")["response"]["layouts"], json!([]));
    assert_eq!(get("scripts")["response"]["scripts"], json!([]));
    assert_eq!(code(&get("layouts/Contacts/records")), "105");
    let _ = std::fs::remove_dir_all(dir);

    // Every record right, on a layout whose records have no access: the
    // layout is there, its records are not.
    let (dir, host) = view_fixture("dataapi-norecords", |set| {
        set.records = Some(security::RecordAccess::ALL);
        set.set_item(
            security::LAYOUTS,
            None,
            security::MODIFIABLE,
            security::NO_ACCESS,
        );
    });
    let h = Http {
        addr: serve(host, 1 << 20).0,
    };
    let auth = login(&h);
    let lay = format!("{DB}/layouts/Contacts");
    let find = json!({"query": [{"Name": "Ada"}]});
    for (m, p, b, want) in [
        ("GET", lay.clone(), None, "0"),
        ("GET", format!("{lay}/records"), None, "9"),
        ("GET", format!("{lay}/records/1"), None, "9"),
        ("POST", format!("{lay}/_find"), Some(find), "9"),
    ] {
        let (_, j) = h.json(m, &p, &auth, b);
        assert_eq!(code(&j), want, "{m} {p}: {j}");
    }
    let _ = std::fs::remove_dir_all(dir);

    // Every record right, on a layout whose records are view only.
    let (dir, host) = view_fixture("dataapi-viewonly", |set| {
        set.records = Some(security::RecordAccess::ALL);
        set.set_item(
            security::LAYOUTS,
            None,
            security::MODIFIABLE,
            security::VIEW_ONLY,
        );
    });
    let h = Http {
        addr: serve(host, 1 << 20).0,
    };
    let auth = login(&h);
    let rec = format!("{DB}/layouts/Contacts/records");
    let edit = json!({"fieldData": {"Name": "Changed"}});
    for (m, p, b) in [
        ("POST", rec.clone(), Some(edit.clone())),
        ("PATCH", format!("{rec}/1"), Some(edit)),
        ("POST", format!("{rec}/1"), Some(json!({}))),
        ("DELETE", format!("{rec}/1"), None),
    ] {
        let (_, j) = h.json(m, &p, &auth, b);
        assert_eq!(code(&j), "9", "{m} {p}: {j}");
    }
    let (_, j) = h.json("GET", &rec, &auth, None);
    assert_eq!(j["response"]["dataInfo"]["totalRecordCount"], 3, "{j}");
    assert_eq!(j["response"]["data"][0]["fieldData"]["Name"], "Ada");
    // The script it has no access to.
    let p = format!("{DB}/layouts/Contacts/script/Echo");
    let (_, j) = h.json("GET", &p, &auth, None);
    assert_eq!(code(&j), "9", "{j}");
    assert!(j["response"].get("scriptResult").is_none(), "{j}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Scripts Endless (a new record, then a loop without end) and Leave (Close
/// Window); Mark, which adds a record, is the file's OnFirstWindowOpen and
/// OnLastWindowClose.
fn with_window_scripts(file: fmp12::File) -> fmp12::File {
    let mut list = ok(fmp12::scripts::scripts(&file));
    let first = list.iter().map(|s| s.id).max().unwrap_or(0) + 1;
    let steps = [
        ("Mark", vec![id::NEW_RECORD, id::COMMIT]),
        ("Endless", vec![id::NEW_RECORD, id::LOOP, id::END_LOOP]),
        ("Leave", vec![id::CLOSE_WINDOW]),
    ];
    for (i, (name, steps)) in (first..).zip(steps) {
        list.push(Script {
            id: i,
            name: name.into(),
            options: 8,
            steps: steps.into_iter().map(Step::new).collect(),
        });
    }
    let mut bytes = ok(fmp12::scripts_save::save_scripts(&file, &list));
    let mut o = ok(fmp12::triggers::file_options(&bytes)).unwrap_or_default();
    o.on_first_window_open = Some(first);
    o.on_last_window_close = Some(first);
    ok(fmstore::file_options::write_file_options(
        &mut bytes,
        &o,
        Default::default(),
    ));
    ok(fmp12::File::from_bytes(bytes))
}

/// Closing the file ends a Data API script; one that closes its last window
/// runs the file's OnLastWindowClose, never its OnFirstWindowOpen.
#[test]
fn scripts_and_closing() {
    use basecraft_server::hosting::{Action, FileState};
    let (dir, host) = fixture_with("api01-close", with_window_scripts);
    let (addr, _) = serve(host.clone(), 1 << 20);
    let h = Http { addr };
    let (_, j) = h.json(
        "POST",
        &format!("{DB}/sessions"),
        BASIC_API,
        Some(json!({})),
    );
    let auth = format!(
        "Bearer {}",
        j["response"]["token"].as_str().unwrap_or_default()
    );
    let f = &host.files[0];
    let run = |name: &str| {
        let url = format!("{DB}/layouts/Contacts/script/{name}");
        let (_, j) = h.json("GET", &url, &auth, None);
        assert_eq!(code(&j), "0", "{j}");
        let url = format!("{DB}/layouts/Contacts/records");
        let (_, j) = h.json("GET", &url, &auth, None);
        j["response"]["dataInfo"]["totalRecordCount"].as_u64()
    };
    // Loads the file for scripts: the next one starts at once.
    assert_eq!(run("Echo"), Some(3));
    let (tx, rx) = std::sync::mpsc::channel();
    let a = auth.clone();
    std::thread::spawn(move || {
        let url = format!("{DB}/layouts/Contacts/script/Endless");
        let _ = tx.send(Http { addr }.json("GET", &url, &a, None));
    });
    let t = std::time::Instant::now();
    while f.db.try_lock().is_ok() {
        assert!(t.elapsed().as_secs() < 60, "the script starts");
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    // Into its loop: closed sooner, it would not have run at all.
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert!(f.db.try_lock().is_err(), "the script runs");
    assert_eq!(f.act(Action::Close), Some(FileState::Closed));
    let (_, j) = ok(rx.recv_timeout(std::time::Duration::from_secs(60)));
    assert_eq!(code(&j), "3", "{j}");
    assert_eq!(f.act(Action::Open), Some(FileState::Open));
    assert_eq!(run("Echo"), Some(3));
    assert_eq!(run("Leave"), Some(4));
    let _ = std::fs::remove_dir_all(&dir);
}

/// [`with_lines`] plus Contacts::Shout (a calculation, on the layout),
/// the container calculation Contacts::Copy, the global Contacts::gStatus,
/// value list Towns, lists from fields on four fields, Contacts::Name in the
/// portal, a second portal `Window` of the second order alone, script Hop
/// (deletes the record, then leaves the layout), and account `lim` /
/// test123 (`fmrest`, `fmodata`): no Orders, no City, only the contacts
/// other than Grace, no Echo, no layout Lines.
fn with_audit(file: fmp12::File) -> fmp12::File {
    use fmp12::layouts::LayoutObject;
    use fmp12::scripts::LayoutDest;
    use fmp12::security::{Level, NO_ACCESS, SCRIPTS, TableAccess};
    let file = with_lines(file);
    let mut ed = ok(Editor::open(&file));
    let contacts = ed
        .table_id("Contacts")
        .unwrap_or_else(|| panic!("no table"));
    let orders = ed.table_id("Orders").unwrap_or_else(|| panic!("no Orders"));
    ok(ed.add_field(
        contacts,
        &FieldSpec::calculated("Shout", DataType::Text, "Upper ( Name )"),
    ));
    ok(ed.add_field(
        contacts,
        &FieldSpec::calculated("Copy", DataType::Container, "Photo"),
    ));
    let mut global = FieldSpec::new("gStatus", DataType::Text);
    global.storage.global = true;
    ok(ed.add_field(contacts, &global));
    ok(ed.add_value_list(
        "Towns",
        &fmp12::valuelists::Source::Custom("Wilmslow\rLondon\rArlington".into()),
    ));
    let cto = ed.occurrence_id("Contacts").unwrap_or_default();
    let oto = ed.occurrence_id("Orders").unwrap_or_default();
    let name = ed.field_id(contacts, "Name").unwrap_or_default();
    let city = ed.field_id(contacts, "City").unwrap_or_default();
    let item = ed.field_id(orders, "Item").unwrap_or_default();
    // Lists from a field, each on a field of the layout.
    let mut lists = Vec::new();
    for (list, on, to, field, second) in [
        ("Names", "Name", cto, name, None),
        ("Cities", "City", cto, city, None),
        ("Items", "Shout", oto, item, None),
        ("NameCity", "Age", cto, name, Some((cto, city))),
    ] {
        let source = fmp12::valuelists::Source::Field {
            to,
            field,
            second,
            second_only: false,
            sort_by_second: false,
            related_from: None,
            resort: None,
        };
        let on = ed.field_id(contacts, on).unwrap_or_default();
        lists.push((u64::from(on), ok(ed.add_value_list(list, &source))));
    }
    let file = ok(fmp12::File::from_bytes(ok(ed.finish())));
    let file = show(file, &[("Contacts", "Contacts", "Shout")]);

    let mut ls = ok(fmp12::layouts::layouts(&file));
    let id_of = |ls: &[fmp12::layouts::Layout], n: &str| {
        ls.iter().find(|l| l.name == n).map_or(0, |l| l.id)
    };
    let (orders_layout, lines_layout) = (id_of(&ls, "Orders"), id_of(&ls, "Lines"));
    let l = ls
        .iter_mut()
        .find(|l| l.name == "Contacts")
        .unwrap_or_else(|| panic!("no layout"));
    for o in l.objects.iter_mut().filter(|o| o.parent.is_none()) {
        let list = lists.iter().find(|x| o.field.is_some_and(|f| f.1 == x.0));
        o.value_list = list.map(|x| x.1).or(o.value_list);
    }
    let portal = l
        .objects
        .iter()
        .find(|o| o.portal.is_some())
        .cloned()
        .unwrap_or_else(|| panic!("no portal"));
    let id = l.objects.iter().map(|o| o.id).max().unwrap_or(0) + 1;
    l.objects.push(LayoutObject {
        id,
        kind: 1,
        parent: Some(portal.id),
        bounds: portal.bounds.clone(),
        field: Some((0x10_4000 | u64::from(cto), u64::from(name), 1)),
        ..Default::default()
    });
    l.objects.push(LayoutObject {
        id: id + 1,
        name: "Window".into(),
        portal: Some((0x10_4000 | u64::from(oto), 1, 2)),
        ..portal.clone()
    });
    l.objects.push(LayoutObject {
        id: id + 2,
        kind: 1,
        parent: Some(id + 1),
        bounds: portal.bounds.clone(),
        field: Some((0x10_4000 | u64::from(oto), u64::from(item), 1)),
        ..Default::default()
    });
    let file = ok(fmp12::File::from_bytes(ok(fmp12::save::save_layouts(
        &file, &ls,
    ))));

    let mut list = ok(fmp12::scripts::scripts(&file));
    let echo = list.iter().find(|s| s.name == "Echo").map_or(0, |s| s.id);
    let mut delete = Step::new(id::DELETE_RECORD);
    delete.params = StepParams::Records {
        dialog: false,
        count: None,
    };
    let mut go = Step::new(id::GO_TO_LAYOUT);
    go.params = StepParams::GoToLayout {
        dest: LayoutDest::Layout(orders_layout),
        animation: 0,
    };
    list.push(Script {
        id: list.iter().map(|s| s.id).max().unwrap_or(0) + 1,
        name: "Hop".into(),
        options: 8,
        steps: vec![delete, go],
    });
    let file = ok(fmp12::File::from_bytes(ok(
        fmp12::scripts_save::save_scripts(&file, &list),
    )));

    let names = ok(fmp12::calc::FileNames::load(&file));
    let sec = ok(Security::load(&file));
    let admin = ok(sec.login("Admin", "test123"));
    let mut new = sec.clone();
    let mut set = sec
        .sets
        .iter()
        .find(|s| !s.full_access() && s.records.is_some_and(|r| r.edit == Level::Yes))
        .cloned()
        .unwrap_or_else(|| panic!("no data entry set"));
    set.name = "Limited".into();
    let all = set.records.unwrap_or(security::RecordAccess::ALL);
    let mut contacts_access = TableAccess {
        access: security::RecordAccess {
            view: Level::Limited,
            fields: security::FIELDS_LIMITED,
            ..all
        },
        ..Default::default()
    };
    for f in ok(fmp12::schema::tables(&file))
        .iter()
        .filter(|t| t.id == contacts)
        .flat_map(|t| t.fields.keys())
    {
        let access = if *f == city {
            NO_ACCESS
        } else {
            security::MODIFIABLE
        };
        contacts_access.fields.insert(*f, access);
    }
    contacts_access.limits[1] = Some(ok(security::limit("Name <> \"Grace\"", cto, &names)));
    set.tables.insert(contacts, contacts_access);
    set.tables.insert(
        orders,
        TableAccess {
            access: security::RecordAccess::NONE,
            ..Default::default()
        },
    );
    set.set_item_access(SCRIPTS, Some(echo), NO_ACCESS);
    set.set_item(security::LAYOUTS, Some(lines_layout), NO_ACCESS, NO_ACCESS);
    let set = new.add_set(set);
    new.add_account(Account::new("lim", "test123", set));
    for x in new.extended.iter_mut() {
        if x.keyword == "fmrest" || x.keyword == "fmodata" {
            x.sets.insert(set);
        }
    }
    ok(fmp12::File::from_bytes(ok(security::save(
        &file, &admin, &new,
    ))))
}

const BASIC_LIM: &str = "Basic bGltOnRlc3QxMjM="; // lim:test123
const CONTACTS: &str = "/fmi/data/vLatest/databases/Test/layouts/Contacts";

/// Serves [`with_audit`] and logs `basic` in.
fn audited(tag: &str, basic: &str) -> (std::path::PathBuf, Http, String) {
    let (dir, host) = fixture_with(tag, with_audit);
    let (addr, _config) = serve(host, 1 << 20);
    let h = Http { addr };
    let (_, j) = h.json("POST", &format!("{DB}/sessions"), basic, Some(json!({})));
    let token = j["response"]["token"].as_str();
    let auth = format!("Bearer {}", token.unwrap_or_else(|| panic!("{j}")));
    (dir, h, auth)
}

/// Text `field` of each record of a reply.
fn column(j: &Json, field: &str) -> Vec<String> {
    let data = j["response"]["data"].as_array().cloned();
    data.unwrap_or_default()
        .iter()
        .map(|r| r["fieldData"][field].as_str().unwrap_or("?").to_string())
        .collect()
}

/// An account reads only what its privilege set shows, through the Data
/// API and OData alike.
#[test]
fn reads_follow_the_privileges() {
    let (dir, h, auth) = audited("dataapi-reads", BASIC_LIM);
    let get = |path: &str| h.json("GET", path, &auth, None);
    let post = |path: &str, b: Json| h.json("POST", path, &auth, Some(b));

    // Grace is not listed, City and the orders are not shown.
    let (_, j) = get(&format!("{CONTACTS}/records"));
    assert_eq!(column(&j, "Name"), ["Ada", "Alan"], "{j}");
    assert_eq!(column(&j, "City"), ["", ""], "{j}");
    assert_eq!(j["response"]["dataInfo"]["foundCount"], 2);
    let rows = &j["response"]["data"][0]["portalData"]["OrderRows"];
    assert_eq!(rows, &json!([]), "{j}");
    let (_, j) = get(&format!("{CONTACTS}/records/2"));
    assert_eq!(code(&j), "200", "{j}");
    // Nor told by a find or a sort.
    let find = format!("{CONTACTS}/_find");
    let (_, j) = post(&find, json!({"query": [{"Name": "*"}]}));
    assert_eq!(column(&j, "Name"), ["Ada", "Alan"], "{j}");
    // A find that only a hidden record matches is one that matches nothing.
    let none = post(&find, json!({"query": [{"Name": "Nobody"}]}));
    assert_eq!(code(&none.1), "401", "{none:?}");
    assert_eq!(post(&find, json!({"query": [{"Name": "Grace"}]})), none);
    for field in ["City", "Orders::Item"] {
        let (_, j) = post(&find, json!({"query": [{field: "*"}]}));
        assert_eq!(code(&j), "202", "{field} {j}");
    }
    let (_, j) = post(
        &find,
        json!({"query": [{"Name": "*"}], "sort": [{"fieldName": "City"}]}),
    );
    assert_eq!(code(&j), "202", "{j}");
    // Value lists: from the records and fields the account may see.
    let lists = |auth: &str| {
        let (_, j) = h.json("GET", CONTACTS, auth, None);
        let of = |name: &str| -> Vec<String> {
            let lists = j["response"]["valueLists"].as_array();
            let list = lists.and_then(|a| a.iter().find(|l| l["name"] == name));
            let list = list.unwrap_or_else(|| panic!("no {name}: {j}"));
            let values = list["values"].as_array().cloned().unwrap_or_default();
            let text = |v: &Json| v["displayValue"].as_str().unwrap_or("?").to_string();
            values.iter().map(text).collect()
        };
        ["Names", "Cities", "Items", "NameCity"].map(of)
    };
    let [names, cities, items, both] = lists(&auth);
    assert_eq!(names, ["Ada", "Alan"]);
    assert_eq!([cities, items, both], [const { Vec::<String>::new() }; 3]);
    let (_, j) = h.json(
        "POST",
        &format!("{DB}/sessions"),
        BASIC_API,
        Some(json!({})),
    );
    let full = format!("Bearer {}", j["response"]["token"].as_str().unwrap_or("?"));
    let [names, cities, items, both] = lists(&full);
    assert_eq!(names, ["Ada", "Alan", "Grace"]);
    assert!(cities.len() == 3 && !items.is_empty() && both.len() == 3);
    // Layouts and scripts without access are not listed, nor used.
    let (_, j) = get(&format!("{DB}/layouts"));
    let list = j["response"]["layouts"].to_string();
    assert!(
        list.contains("\"Contacts\"") && !list.contains("\"Lines\""),
        "{j}"
    );
    let (_, j) = get(&format!("{DB}/layouts/Lines/records"));
    assert_eq!(code(&j), "105", "{j}");
    let (_, j) = get(&format!("{DB}/scripts"));
    let list = j["response"]["scripts"].to_string();
    assert!(list.contains("Hop") && !list.contains("Echo"), "{j}");
    let (_, j) = get(&format!("{CONTACTS}/script/Echo"));
    assert_eq!(code(&j), "9", "{j}");
    let (_, j) = get(&format!("{CONTACTS}/records/1?script=Echo"));
    assert_eq!(j["response"]["scriptError"], "9", "{j}");
    assert_eq!(j["response"]["scriptResult"], Json::Null, "{j}");

    // OData.
    let od = |path: &str| {
        let url = format!("/fmi/odata/v4/Test/{path}");
        let head = [("Authorization", BASIC_LIM.to_string())];
        let (status, _, out) = h.raw("GET", &url, &head, b"");
        (status, String::from_utf8_lossy(&out).into_owned())
    };
    let (_, t) = od("Contacts");
    assert!(t.contains("Ada") && t.contains("Alan"), "{t}");
    assert!(!t.contains("Grace") && !t.contains("London"), "{t}");
    assert_eq!(od("Contacts/$count").1, "2");
    let (_, t) = od("Contacts?$filter=City%20eq%20'London'");
    assert!(!t.contains("Ada"), "{t}");
    assert_eq!(od("Contacts?$orderby=City").0, 403);
    assert_eq!(od("Contacts(2)").0, 404);
    let (_, t) = od("Orders");
    assert!(!t.contains("Pen"), "{t}");
    // A hidden record is not written through a filter; one the account
    // makes and may not view does not come back, nor does its URL.
    let write = |method: &str, path: &str, b: Json| {
        let url = format!("/fmi/odata/v4/Test/{path}");
        let head = [("Authorization", BASIC_LIM.to_string())];
        let (status, hs, out) = h.raw(method, &url, &head, b.to_string().as_bytes());
        (status, hs + &String::from_utf8_lossy(&out))
    };
    let by_id = "Contacts?$filter=ROWID%20eq%202";
    assert_eq!(write("PATCH", by_id, json!({"Name": "Eve"})).0, 204);
    assert_eq!(write("DELETE", by_id, json!({})).0, 204);
    let (_, j) = h.json("GET", &format!("{CONTACTS}/records/2"), &full, None);
    assert_eq!(column(&j, "Name"), ["Grace"], "{j}");
    let (status, t) = write("POST", "Contacts", json!({"Name": "Grace"}));
    assert_eq!(status, 204, "{t}");
    let low = t.to_lowercase();
    assert!(
        !low.contains("location") && !low.contains("entityid"),
        "{t}"
    );
    assert!(!low.contains("grace"), "{t}");
    let (_, j) = h.json("GET", &format!("{CONTACTS}/records"), &full, None);
    let made = column(&j, "Name").iter().filter(|n| *n == "Grace").count();
    assert_eq!(made, 2, "{j}");
    let _ = std::fs::remove_dir_all(dir);
}

/// Portals: a field of another occurrence, rows out of view, either name.
#[test]
fn portal_rows_as_the_layout_shows_them() {
    let (dir, h, auth) = audited("dataapi-rows", BASIC_API);
    let rec = format!("{CONTACTS}/records/1");
    let rows = |query: &str| {
        let (_, j) = h.json("GET", &format!("{rec}{query}"), &auth, None);
        j["response"]["data"][0]["portalData"].clone()
    };
    let items = |j: &Json| -> Vec<String> {
        let rows = j.as_array().cloned().unwrap_or_default();
        rows.iter()
            .map(|r| r["Orders::Item"].as_str().unwrap_or("?").to_string())
            .collect()
    };
    let all = rows("");
    assert_eq!(items(&all["OrderRows"]), ["Pen", "Ink"]);
    assert_eq!(all["OrderRows"][0]["Contacts::Name"], "Ada", "{all}");
    assert_eq!(items(&all["Window"]), ["Ink"], "{all}");
    // By the related table's name (%5B%22…%22%5D is ["…"]).
    let by_table = rows("?portal=%5B%22Orders%22%5D&_limit.Orders=1");
    assert_eq!(items(&by_table["OrderRows"]), ["Pen"], "{by_table}");
    // A field of another occurrence is not written into the row.
    let id = all["OrderRows"][0]["recordId"].clone();
    let (_, j) = h.json(
        "PATCH",
        &rec,
        &auth,
        Some(json!({"portalData": {"OrderRows": [{"recordId": id, "Contacts::Name": "X"}]}})),
    );
    assert_eq!(code(&j), "102", "{j}");
    let _ = std::fs::remove_dir_all(dir);
}

/// What a request may write, and when the record counts as modified.
#[test]
fn writes_are_checked() {
    let (dir, h, auth) = audited("dataapi-writes", BASIC_API);
    let rec = format!("{CONTACTS}/records/1");
    let patch = |b: Json| h.json("PATCH", &rec, &auth, Some(b)).1;
    let mod_id = || {
        let (_, j) = h.json("GET", &rec, &auth, None);
        j["response"]["data"][0]["modId"].clone()
    };
    let before = mod_id();
    // A calculation, whatever the mode; a field not on the layout.
    for mode in ["user", "script"] {
        let j = patch(json!({"fieldData": {"Shout": "x"}, "options": {"prohibitmode": mode}}));
        assert_eq!(code(&j), "201", "{j}");
    }
    let j = patch(json!({"fieldData": {"gStatus": "x"}}));
    assert_eq!(code(&j), "102", "{j}");
    // Portal rows alone leave the record as it was.
    let j = patch(json!({"fieldData": {}, "portalData": {"OrderRows": [{"Item": "Nib"}]}}));
    assert_eq!(code(&j), "0", "{j}");
    assert_eq!(j["response"]["modId"], before);
    assert_eq!(mod_id(), before);

    // Numbers between -1 and 1, and longer than 64 bits.
    let long: Json = ok(serde_json::from_str("12345678901234567890123"));
    for (given, back) in [
        (json!(0.5), "0.5"),
        (json!("-.25"), "-0.25"),
        (long, "12345678901234567890123"),
    ] {
        let j = patch(json!({"fieldData": {"Age": given}}));
        assert_eq!(code(&j), "0", "{j}");
        let (_, j) = h.json("GET", &rec, &auth, None);
        let age = &j["response"]["data"][0]["fieldData"]["Age"];
        assert_eq!(age.to_string(), back, "{j}");
    }

    // Containers: repetitions the field does not have, a stale modId.
    let upload = |path: &str, body: &[u8]| {
        let head = [
            ("Authorization", auth.clone()),
            ("Content-Type", "multipart/form-data; boundary=b".into()),
        ];
        let (_, _, out) = h.raw("POST", &format!("{rec}/containers/{path}"), &head, body);
        ok(serde_json::from_slice::<Json>(&out))
    };
    let body: &[u8] =
        b"--b\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\n\r\nhello\r\n--b--\r\n";
    for rep in ["2", "300", "65536"] {
        let j = upload(&format!("Photo/{rep}"), body);
        assert_eq!(code(&j), "102", "{rep} {j}");
    }
    assert_eq!(code(&upload("Photo/1?modId=999", body)), "306");
    assert_eq!(code(&upload("Photo/1", &body[..body.len() - 9])), "960");
    let now = mod_id().as_str().unwrap_or_default().to_string();
    let j = upload(&format!("Photo/1?modId={now}"), body);
    assert_eq!(code(&j), "0", "{j}");
    // The client goes away before the end of the body.
    let after = mod_id();
    let mut c = ok(TcpStream::connect(h.addr));
    let head = format!(
        "POST {rec}/containers/Photo/1 HTTP/1.1\r\nAuthorization: {auth}\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: {}\r\n\r\n",
        body.len() + 100
    );
    ok(c.write_all(head.as_bytes()));
    ok(c.write_all(body));
    ok(c.shutdown(std::net::Shutdown::Write));
    let mut reply = String::new();
    let _ = c.read_to_string(&mut reply);
    assert!(!reply.contains("200 OK"), "{reply}");
    assert_eq!(mod_id(), after);

    // OData: a calculation, in a JSON body or as a file; a repetition the
    // field does not have.
    let shout: &[u8] = br#"{"Shout": "x"}"#;
    let second: &[u8] = br#"{"Name[2]": "x"}"#;
    for (method, path, body, want) in [
        ("PATCH", "", shout, (403, "201")),
        ("PATCH", "", second, (400, "102")),
        ("PUT", "/Copy", b"hello", (403, "201")),
        ("PATCH", "/Copy/$value", b"hello", (403, "201")),
    ] {
        let url = format!("/fmi/odata/v4/Test/Contacts(1){path}");
        let head = [("Authorization", BASIC_LIM.to_string())];
        let (status, _, out) = h.raw(method, &url, &head, body);
        let j: Json = ok(serde_json::from_slice(&out));
        let code = j["error"]["code"].as_str().unwrap_or("?");
        assert_eq!((status, code), want, "{method} {path} {j}");
    }

    // Globals: a repetition the field does not have.
    for (name, want) in [("Contacts::gStatus(9)", "102"), ("Contacts::gStatus", "0")] {
        let b = json!({"globalFields": {name: "x"}});
        let (_, j) = h.json("PATCH", &format!("{DB}/globals"), &auth, Some(b));
        assert_eq!(code(&j), want, "{name} {j}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Sorts by recordId and by a value list, a global criterion, a response
/// layout of another table, and the script slots.
#[test]
fn sorts_criteria_and_script_slots() {
    let (dir, h, auth) = audited("dataapi-sorts", BASIC_API);
    let find = |b: Json| {
        h.json("POST", &format!("{CONTACTS}/_find"), &auth, Some(b))
            .1
    };
    let sorted = |sort: Json| find(json!({"query": [{"Name": "*"}], "sort": sort}));
    let j = sorted(json!([{"fieldName": "recordId", "sortOrder": "descend"}]));
    assert_eq!(column(&j, "Name"), ["Alan", "Grace", "Ada"], "{j}");
    let j = sorted(json!([{"fieldName": "City", "sortOrder": "Towns"}]));
    let towns = ["Wilmslow", "London", "Arlington"];
    assert_eq!(column(&j, "City"), towns, "{j}");
    let j = sorted(json!([{"fieldName": "City", "sortOrder": "descnd"}]));
    assert_eq!(code(&j), "960", "{j}");
    let j = find(json!({"query": [{"City": "London", "gStatus": "open"}]}));
    assert_eq!(code(&j), "400", "{j}");
    let j = find(json!({"query": [{"Name": "*"}], "layout.response": "Orders"}));
    assert_eq!(code(&j), "105", "{j}");

    // Every write runs script.presort too.
    let path = format!("{CONTACTS}/records");
    let slot = json!({"fieldData": {}, "script.presort": "Echo", "script.presort.param": "p"});
    let (_, j) = h.json("POST", &path, &auth, Some(slot.clone()));
    assert_eq!(j["response"]["scriptResult.presort"], "echo:p", "{j}");
    let id = j["response"]["recordId"].as_str().unwrap_or_default();
    let rec = format!("{path}/{id}");
    for method in ["PATCH", "POST"] {
        let (_, j) = h.json(method, &rec, &auth, Some(slot.clone()));
        assert_eq!(j["response"]["scriptError.presort"], "0", "{method} {j}");
    }
    let del = format!("{rec}?script.presort=Echo");
    let (_, j) = h.json("DELETE", &del, &auth, None);
    assert_eq!(j["response"]["scriptError.presort"], "0", "{j}");

    // A script that deletes the first record and ends on another layout:
    // the others are still the ones listed.
    let j = find(json!({"query": [{"Id": "<4"}], "script.presort": "Hop"}));
    assert_eq!(j["response"]["scriptError.presort"], "0", "{j}");
    assert_eq!(column(&j, "Name"), ["Grace", "Alan"], "{j}");
    let _ = std::fs::remove_dir_all(dir);
}
