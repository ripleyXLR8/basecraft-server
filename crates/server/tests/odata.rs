//! The FileMaker OData v4 API (API-02, docs/protocol/odata.md) over the
//! HTTPS port, in clear HTTP on 127.0.0.1, on a copy of the common test
//! file with a related table.

mod common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;

use basecraft_server::hosting::Host;
use basecraft_server::{Config, http, tls};
use fmp12::schema::DataType;
use fmp12::schema_edit::{Editor, FieldSpec, RelationshipSpec};
use fmp12::scripts::{Calc, Script, Step, StepParams, id};
use fmp12::security::{self, Account, Security};
use serde_json::{Value as Json, json};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

/// The common file plus Age (number) and Born (date) in Contacts; table
/// Orders (Code: unique, not empty; ContactId; Item; Size, validated by
/// value list Sizes: S, M, L) related by
/// Contacts::Id = Orders::ContactId, three orders; value list Shirt
/// ("Extra Large", "1", XL); scripts Echo and "Run Me"; account
/// `od` / test123 (full access, `fmodata`), `api` (full access, `fmrest`
/// only).
fn fixture(tag: &str) -> Arc<Host> {
    Arc::new(ok(Host::open_dir(&write_fixture(tag), || 0x1234_5678)))
}

/// [`fixture`]'s file, not hosted yet; returns its folder.
fn write_fixture(tag: &str) -> std::path::PathBuf {
    let (dir, fx) = common::build(tag);
    let path = dir.join("Test.fmp12");
    let file = ok(fmp12::File::open(&path));
    let mut ed = ok(Editor::open(&file));
    let age = ok(ed.add_field(fx.table, &FieldSpec::new("Age", DataType::Number)));
    ok(ed.add_field(fx.table, &FieldSpec::new("Born", DataType::Date)));
    let (orders, orders_to, _) = ok(ed.add_table("Orders"));
    let mut code = FieldSpec::new("Code", DataType::Text);
    code.validation.unique = true;
    code.validation.not_empty = true;
    let code = ok(ed.add_field(orders, &code));
    let cid = ok(ed.add_field(orders, &FieldSpec::new("ContactId", DataType::Number)));
    let item = ok(ed.add_field(orders, &FieldSpec::new("Item", DataType::Text)));
    let sizes = ok(ed.add_value_list(
        "Sizes",
        &fmp12::valuelists::Source::Custom("S\rM\rL".into()),
    ));
    ok(ed.add_value_list(
        "Shirt",
        &fmp12::valuelists::Source::Custom("Extra Large\r1\rXL".into()),
    ));
    let mut size = FieldSpec::new("Size", DataType::Text);
    size.validation.value_list = Some(sizes);
    ok(ed.add_field(orders, &size));
    let contacts_to = ed
        .occurrence_id("Contacts")
        .unwrap_or_else(|| panic!("no occurrence"));
    ok(ed.add_relationship(&RelationshipSpec::equal(contacts_to, fx.id, orders_to, cid)));
    let file = ok(fmp12::File::from_bytes(ok(ed.finish())));

    let row = |v: &[(u32, &str)]| -> BTreeMap<u32, String> {
        v.iter().map(|(f, s)| (*f, s.to_string())).collect()
    };
    let mut contacts = BTreeMap::new();
    for (r, (n, who, town, a)) in [
        ("1", "Ada", "London", "36"),
        ("2", "Grace", "Arlington", "85"),
        ("3", "Alan", "Wilmslow", "41"),
    ]
    .iter()
    .enumerate()
    {
        let v = [(fx.id, *n), (fx.name, *who), (fx.city, *town), (age, *a)];
        contacts.insert(r as u32 + 1, row(&v));
    }
    let mut ords = BTreeMap::new();
    for (r, (c, k, i)) in [
        ("A1", "1", "Engine"),
        ("A2", "1", "Notes"),
        ("G1", "2", "Compiler"),
    ]
    .iter()
    .enumerate()
    {
        ords.insert(r as u32 + 1, row(&[(code, *c), (cid, *k), (item, *i)]));
    }
    let file = ok(fmp12::File::from_bytes(ok(fmp12::save::save_records(
        &file,
        &BTreeMap::from([(fx.table, contacts), (orders, ords)]),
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
    list.push(Script {
        id: list.iter().map(|s| s.id).max().unwrap_or(0) + 1,
        name: "Run Me".into(),
        options: 8,
        steps: Vec::new(),
    });
    let file = ok(fmp12::File::from_bytes(ok(
        fmp12::scripts_save::save_scripts(&file, &list),
    )));

    let sec = ok(Security::load(&file));
    let admin = ok(sec.login("Admin", "test123"));
    let full = admin.privileges().id;
    let mut new = sec.clone();
    let mut rest_only = sec.set(full).cloned().unwrap_or_default();
    rest_only.name = "Rest only".into();
    let rest_only = new.add_set(rest_only);
    new.add_account(Account::new("od", "test123", full));
    new.add_account(Account::new("api", "test123", rest_only));
    assert!(
        new.extended.iter().any(|x| x.keyword == "fmodata"),
        "no fmodata in the new file"
    );
    for x in new.extended.iter_mut() {
        match x.keyword.as_str() {
            "fmodata" => {
                x.sets.insert(full);
                x.sets.remove(&rest_only);
            }
            "fmrest" => {
                x.sets.insert(rest_only);
            }
            _ => {
                x.sets.remove(&rest_only);
            }
        }
    }
    ok(std::fs::write(
        &path,
        ok(security::save(&file, &admin, &new)),
    ));
    dir
}

/// [`fixture`] plus the summary field TotalAge in Contacts and the table
/// "Order Lines" (Key: unique, not empty; Order, related to
/// Orders::Code; "Unit Cost", Qty: numbers; Stamp, Day, At; Tag: three
/// repetitions; Shared: global), empty; account `lim` / test123: Orders
/// not viewable, Contacts viewable but for Grace, no access to Age nor to
/// script Echo.
fn rich(tag: &str) -> Http {
    let dir = write_fixture(tag);
    let path = dir.join("Test.fmp12");
    let mut ed = ok(Editor::open(&ok(fmp12::File::open(&path))));
    let id = |x: Option<u32>| x.unwrap_or_else(|| panic!("missing"));
    let contacts = id(ed.table_id("Contacts"));
    let age = id(ed.field_id(contacts, "Age"));
    let orders = id(ed.table_id("Orders"));
    let code = id(ed.field_id(orders, "Code"));
    ok(ed.add_field(
        contacts,
        &FieldSpec::summary("TotalAge", fmp12::schema::SummaryOp::Total, age),
    ));
    let (lines, lines_to, _) = ok(ed.add_table("Order Lines"));
    let mut key = FieldSpec::new("Key", DataType::Text);
    key.validation.unique = true;
    key.validation.not_empty = true;
    ok(ed.add_field(lines, &key));
    let order = ok(ed.add_field(lines, &FieldSpec::new("Order", DataType::Text)));
    for (n, t) in [
        ("Unit Cost", DataType::Number),
        ("Qty", DataType::Number),
        ("Stamp", DataType::Timestamp),
        ("Day", DataType::Date),
        ("At", DataType::Time),
    ] {
        ok(ed.add_field(lines, &FieldSpec::new(n, t)));
    }
    let mut tag = FieldSpec::new("Tag", DataType::Text);
    tag.storage.repetitions = 3;
    ok(ed.add_field(lines, &tag));
    let mut shared = FieldSpec::new("Shared", DataType::Text);
    shared.storage.global = true;
    ok(ed.add_field(lines, &shared));
    let orders_to = id(ed.occurrence_id("Orders"));
    let contacts_to = id(ed.occurrence_id("Contacts"));
    ok(ed.add_relationship(&RelationshipSpec::equal(orders_to, code, lines_to, order)));
    let file = ok(fmp12::File::from_bytes(ok(ed.finish())));

    let sec = ok(Security::load(&file));
    let admin = ok(sec.login("Admin", "test123"));
    let mut set = sec
        .sets
        .iter()
        .find(|s| !s.full_access() && s.records.is_some_and(|r| r != security::RecordAccess::NONE))
        .cloned()
        .unwrap_or_else(|| panic!("no data entry set"));
    set.name = "Limited".into();
    let names = ok(fmp12::calc::FileNames::load(&file));
    let mut c = security::TableAccess {
        access: security::RecordAccess::ALL,
        ..Default::default()
    };
    c.access.view = security::Level::Limited;
    c.limits[1] = Some(ok(security::limit(
        "Name \u{2260} \"Grace\"",
        contacts_to,
        &names,
    )));
    c.fields.insert(age, security::NO_ACCESS);
    set.tables.insert(contacts, c);
    set.tables.insert(
        orders,
        security::TableAccess {
            access: security::RecordAccess::NONE,
            ..Default::default()
        },
    );
    let echo = ok(fmp12::scripts::scripts(&file))
        .iter()
        .find(|s| s.name == "Echo")
        .map_or(0, |s| s.id);
    set.set_item_access(security::SCRIPTS, None, security::EXECUTABLE);
    set.set_item_access(security::SCRIPTS, Some(echo), security::NO_ACCESS);
    let mut new = sec.clone();
    let set = new.add_set(set);
    new.add_account(Account::new("lim", "test123", set));
    for x in new.extended.iter_mut().filter(|x| x.keyword == "fmodata") {
        x.sets.insert(set);
    }
    ok(std::fs::write(
        &path,
        ok(security::save(&file, &admin, &new)),
    ));
    Http {
        addr: serve(Arc::new(ok(Host::open_dir(&dir, || 0x1234_5678)))),
    }
}

/// [`fixture`] plus fields "Weight (kg) net", "Size [cm]" and "Size [2]"
/// and Doc (a container in open external storage) in Contacts, and pairs of
/// related tables, empty: Towns (Ref: auto-enter calculation, not
/// validated) and Shops (Town); Teams (Mark) and Players (Team), nothing
/// telling which match field identifies its record. Returns the folder too.
fn odd(tag: &str) -> (Http, std::path::PathBuf) {
    let dir = write_fixture(tag);
    let path = dir.join("Test.fmp12");
    let mut ed = ok(Editor::open(&ok(fmp12::File::open(&path))));
    let contacts = ed
        .table_id("Contacts")
        .unwrap_or_else(|| panic!("no Contacts"));
    for n in ["Weight (kg) net", "Size [cm]", "Size [2]"] {
        ok(ed.add_field(contacts, &FieldSpec::new(n, DataType::Text)));
    }
    let doc = ok(ed.add_field(contacts, &FieldSpec::new("Doc", DataType::Container)));
    let mut uuid = FieldSpec::new("Ref", DataType::Text);
    uuid.auto_enter.calculation = Some("Get ( UUID )".into());
    for (parent, key, child, link) in [
        ("Towns", uuid, "Shops", "Town"),
        (
            "Teams",
            FieldSpec::new("Mark", DataType::Text),
            "Players",
            "Team",
        ),
    ] {
        let (p, p_to, _) = ok(ed.add_table(parent));
        let key = ok(ed.add_field(p, &key));
        let (c, c_to, _) = ok(ed.add_table(child));
        let link = ok(ed.add_field(c, &FieldSpec::new(link, DataType::Text)));
        ok(ed.add_relationship(&RelationshipSpec::equal(p_to, key, c_to, link)));
    }
    let file = ok(fmp12::File::from_bytes(ok(ed.finish())));
    // "Store container data externally", open storage (field options
    // byte 10, bits 4 and 5).
    let mut entries = ok(fmp12::write::entries_to_rewrite(&file));
    let def = [
        fmp12::save::path_elem(contacts),
        vec![3],
        vec![5],
        fmp12::save::path_elem(doc),
    ];
    for e in entries.iter_mut().filter(|e| e.path == def) {
        let o = match ok(fmp12::chunk::parse(&e.item)).first() {
            Some(fmp12::Chunk::Kv { key: 2, data }) => {
                let mut o = data.to_vec();
                o[10] |= 0x30;
                o
            }
            _ => continue,
        };
        e.item = fmp12::save::kv_raw(&[2], &o);
    }
    let head = &file.bytes()[..fmp12::SECTOR];
    ok(std::fs::write(
        &path,
        ok(fmp12::write::build(head, &entries)),
    ));
    let host = Arc::new(ok(Host::open_dir(&dir, || 0x1234_5678)));
    (Http { addr: serve(host) }, dir)
}

/// A path as a client writes it: everything but URL syntax encoded.
fn enc(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b if b.is_ascii_alphanumeric() => (b as char).to_string(),
            b if b"/?&=$(),':;@!*%-._~".contains(&b) => (b as char).to_string(),
            b => format!("%{b:02X}"),
        })
        .collect()
}

fn serve(host: Arc<Host>) -> SocketAddr {
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let (cert, _) = ok(tls::self_signed(vec!["localhost".into()]));
    let config = Arc::new(Config::new("test".into(), host));
    std::thread::spawn(move || http::serve(l, Arc::new(cert), config));
    addr
}

struct Http {
    addr: SocketAddr,
}

impl Http {
    fn raw(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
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

    /// As `od`, a JSON body in and out.
    fn json(&self, method: &str, path: &str, body: Option<Json>) -> (u16, Json) {
        let b = body.map(|b| b.to_string()).unwrap_or_default();
        let (code, _, out) = self.raw(
            method,
            path,
            &[("Authorization", OD), ("Content-Type", "application/json")],
            b.as_bytes(),
        );
        let j = if out.is_empty() {
            Json::Null
        } else {
            serde_json::from_slice(&out)
                .unwrap_or_else(|_| Json::String(String::from_utf8_lossy(&out).into()))
        };
        (code, j)
    }

    /// Status and JSON of `method` on `{DB}{path}` (written plainly).
    fn call(&self, method: &str, path: &str, body: Option<Json>) -> (u16, Json) {
        self.json(method, &format!("{DB}{}", enc(path)), body)
    }

    /// A GET as `lim`: status and body text.
    fn lim(&self, path: &str) -> (u16, String) {
        let url = format!("{DB}{}", enc(path));
        let (s, _, out) = self.raw("GET", &url, &[("Authorization", LIM)], b"");
        (s, String::from_utf8_lossy(&out).into())
    }

    /// Creates an "Order Lines" record.
    fn line(&self, body: Json) {
        let (s, j) = self.call("POST", "/Order Lines", Some(body));
        assert_eq!(s, 201, "{j}");
    }

    fn get(&self, path: &str) -> Json {
        let (s, j) = self.json("GET", &format!("{DB}{path}"), None);
        assert_eq!(s, 200, "{path}: {j}");
        j
    }
}

const OD: &str = "Basic b2Q6dGVzdDEyMw=="; // od:test123
const API: &str = "Basic YXBpOnRlc3QxMjM="; // api:test123
const LIM: &str = "Basic bGltOnRlc3QxMjM="; // lim:test123
const DB: &str = "/fmi/odata/v4/Test";

fn names(j: &Json, key: &str) -> Vec<String> {
    j["value"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|x| x[key].as_str().unwrap_or("?").to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// `j` without its `@odata.etag` annotations.
fn untagged(j: &Json) -> Json {
    match j {
        Json::Object(m) => Json::Object(
            m.iter()
                .filter(|(k, _)| *k != "@odata.etag")
                .map(|(k, v)| (k.clone(), untagged(v)))
                .collect(),
        ),
        Json::Array(a) => Json::Array(a.iter().map(untagged).collect()),
        j => j.clone(),
    }
}

#[test]
fn odata() {
    let h = Http {
        addr: serve(fixture("odata")),
    };

    // Credentials: none, wrong, without fmodata.
    let (s, hs, _) = h.raw("GET", DB, &[], b"");
    assert_eq!(s, 401);
    assert!(hs.contains("WWW-Authenticate"), "{hs}");
    let (s, _, _) = h.raw("GET", DB, &[("Authorization", "Basic b2Q6d3Jvbmc=")], b"");
    assert_eq!(s, 401);
    let (s, _, out) = h.raw("GET", DB, &[("Authorization", API)], b"");
    assert_eq!(s, 403, "{}", String::from_utf8_lossy(&out));

    // Databases, service document, metadata.
    let (_, j) = h.json("GET", "/fmi/odata/v4", None);
    assert_eq!(names(&j, "name"), ["Test"]);
    let j = h.get("");
    let sets = names(&j, "name");
    assert!(
        sets.contains(&"Contacts".into()) && sets.contains(&"Orders".into()),
        "{j}"
    );
    let (s, hs, out) = h.raw(
        "GET",
        &format!("{DB}/$metadata"),
        &[("Authorization", OD)],
        b"",
    );
    let xml = String::from_utf8_lossy(&out);
    assert_eq!(s, 200);
    assert!(hs.contains("application/xml"), "{hs}");
    assert!(
        xml.contains("<EntityType Name=\"Contacts\"><Key><PropertyRef Name=\"ROWID\"/>"),
        "{xml}"
    );
    assert!(
        xml.contains("<EntityType Name=\"Orders\"><Key><PropertyRef Name=\"Code\"/>"),
        "{xml}"
    );
    assert!(
        xml.contains("<Property Name=\"Born\" Type=\"Edm.Date\"><Annotation Term=\"com.filemaker.odata.FieldID\""),
        "{xml}"
    );
    assert!(
        xml.contains("<NavigationProperty Name=\"Orders\" Type=\"Collection(Test.Orders)\"/>"),
        "{xml}"
    );

    // Collections and query options.
    let j = h.get("/Contacts");
    assert_eq!(names(&j, "Name"), ["Ada", "Grace", "Alan"]);
    assert_eq!(j["value"][0]["Age"], json!(36));
    assert!(
        j["@odata.context"]
            .as_str()
            .unwrap_or("")
            .ends_with("/$metadata#Contacts")
    );
    let j = h.get("/Contacts?$filter=Age%20gt%2040%20and%20startswith(Name,'A')");
    assert_eq!(names(&j, "Name"), ["Alan"]);
    let j = h.get(
        "/Contacts?$filter=contains(City,'ing')%20or%20Name%20eq%20'Ada'&$orderby=Name%20desc",
    );
    assert_eq!(names(&j, "Name"), ["Grace", "Ada"]);
    let j = h.get("/Contacts?$filter=not%20endswith(City,'n')");
    assert_eq!(names(&j, "Name"), ["Alan"]);
    let j = h.get("/Contacts?$orderby=Age%20desc&$top=2&$skip=1&$count=true&$select=Name,ROWID");
    assert_eq!(j["@odata.count"], json!(3));
    assert_eq!(
        untagged(&j["value"]),
        json!([{"Name": "Alan", "ROWID": 3}, {"Name": "Ada", "ROWID": 1}])
    );
    let (_, _, out) = h.raw(
        "GET",
        &format!("{DB}/Contacts/$count?$filter=Age%20lt%2050"),
        &[("Authorization", OD)],
        b"",
    );
    assert_eq!(out, b"2");
    let (s, j) = h.json("GET", &format!("{DB}/Contacts?$filter=Nope%20eq%201"), None);
    assert_eq!((s, j["error"]["code"].as_str()), (400, Some("102")), "{j}");
    let (s, _) = h.json("GET", &format!("{DB}/Nope"), None);
    assert_eq!(s, 404);

    // Single entities, properties, navigation and $expand.
    let j = h.get("/Contacts(2)");
    assert_eq!(j["Name"], "Grace");
    assert!(
        j["@odata.context"]
            .as_str()
            .unwrap_or("")
            .ends_with("#Contacts/$entity")
    );
    assert_eq!(h.get("/Orders('G1')")["Item"], "Compiler");
    assert_eq!(h.get("/Contacts(1)/City")["value"], "London");
    let (_, _, out) = h.raw(
        "GET",
        &format!("{DB}/Contacts(1)/Name/$value"),
        &[("Authorization", OD)],
        b"",
    );
    assert_eq!(out, b"Ada");
    let j = h.get("/Contacts(1)/Orders?$orderby=Code%20desc");
    assert_eq!(names(&j, "Code"), ["A2", "A1"]);
    let j = h.get("/Contacts?$filter=Name%20eq%20'Ada'&$expand=Orders($select=Item;$filter=Item%20ne%20'Notes')&$select=Name");
    assert_eq!(
        untagged(&j["value"]),
        json!([{"Name": "Ada", "Orders": [{"Item": "Engine"}]}])
    );
    let (s, _) = h.json("GET", &format!("{DB}/Contacts(9)"), None);
    assert_eq!(s, 404);

    // Create, update, delete.
    let (s, j) = h.json(
        "POST",
        &format!("{DB}/Contacts"),
        Some(json!({"Name": "Edsger", "City": "Nuenen", "Age": 72, "Born": "1930-05-11"})),
    );
    assert_eq!(s, 201, "{j}");
    assert_eq!(j["Born"], "1930-05-11");
    assert_eq!(j["Age"], json!(72));
    let j = h.get("/Contacts?$filter=Born%20lt%201950-01-01&$select=Name,ROWID");
    assert_eq!(names(&j, "Name"), ["Edsger"]);
    let row = j["value"][0]["ROWID"].as_u64().unwrap_or(0);
    let (s, _) = h.json(
        "PATCH",
        &format!("{DB}/Contacts({row})"),
        Some(json!({"City": "Austin"})),
    );
    assert_eq!(s, 200);
    assert_eq!(h.get(&format!("/Contacts({row})/City"))["value"], "Austin");
    let (s, j) = h.json(
        "PATCH",
        &format!("{DB}/Contacts({row})"),
        Some(json!({"Nope": 1})),
    );
    assert_eq!(s, 400, "{j}");
    let (s, _) = h.json("DELETE", &format!("{DB}/Contacts({row})"), None);
    assert_eq!(s, 204);
    let (s, _) = h.json("GET", &format!("{DB}/Contacts({row})"), None);
    assert_eq!(s, 404);
    // Unique validation on the key field.
    let (s, j) = h.json("POST", &format!("{DB}/Orders"), Some(json!({"Code": "A1"})));
    assert_eq!((s, j["error"]["code"].as_str()), (400, Some("504")), "{j}");

    // Scripts.
    let (s, j) = h.json(
        "POST",
        &format!("{DB}/Script.Echo"),
        Some(json!({"scriptParameterValue": "hi"})),
    );
    assert_eq!(s, 200, "{j}");
    assert_eq!(
        j["scriptResult"],
        json!({"code": 0, "resultParameter": "echo:hi"})
    );
    let (s, _) = h.json("POST", &format!("{DB}/Script.Nope"), Some(json!({})));
    assert_eq!(s, 404);

    // $batch: a read, then a change set that creates a record.
    let batch = "--b1\r\nContent-Type: application/http\r\n\r\nGET Contacts(1)?$select=Name HTTP/1.1\r\n\r\n\r\n--b1\r\nContent-Type: multipart/mixed; boundary=c1\r\n\r\n--c1\r\nContent-Type: application/http\r\nContent-ID: 1\r\n\r\nPOST Orders HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"Code\":\"B1\",\"ContactId\":3,\"Item\":\"Turing test\"}\r\n--c1--\r\n--b1--\r\n";
    let (s, hs, out) = h.raw(
        "POST",
        &format!("{DB}/$batch"),
        &[
            ("Authorization", OD),
            ("Content-Type", "multipart/mixed; boundary=b1"),
        ],
        batch.as_bytes(),
    );
    let text = String::from_utf8_lossy(&out);
    assert_eq!(s, 200, "{text}");
    assert!(hs.contains("multipart/mixed; boundary="), "{hs}");
    assert!(
        text.contains("HTTP/1.1 200 OK") && text.contains("\"Name\":\"Ada\""),
        "{text}"
    );
    assert!(
        text.contains("Content-ID: 1") && text.contains("HTTP/1.1 201 Created"),
        "{text}"
    );
    assert_eq!(
        h.get("/Contacts(3)/Orders")["value"][0]["Item"],
        "Turing test"
    );

    // A batch inside a batch is refused however its path is spelled.
    for url in ["$batch", "%24batch", "$batch/"] {
        let inner = format!(
            "--b2
Content-Type: application/http

POST {url} HTTP/1.1
Content-Type: multipart/mixed; boundary=b2


--b2--
"
        );
        let (s, _, out) = h.raw(
            "POST",
            &format!("{DB}/$batch"),
            &[
                ("Authorization", OD),
                ("Content-Type", "multipart/mixed; boundary=b2"),
            ],
            inner.as_bytes(),
        );
        let text = String::from_utf8_lossy(&out);
        assert_eq!(s, 200, "{text}");
        assert!(text.contains("HTTP/1.1 400"), "{url}: {text}");
    }

    // A short literal with `T` is an answer, not a dead file.
    let (s, _, _) = h.raw(
        "GET",
        &format!("{DB}/Contacts?$filter=Name%20eq%201-T"),
        &[("Authorization", OD)],
        b"",
    );
    assert_eq!(s, 200);
    assert_eq!(h.get("/Contacts(1)")["Name"], "Ada");
}

/// Base64 (standard alphabet, padded).
fn b64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in b.chunks(3) {
        let n = c
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, x)| n | (u32::from(*x) << (16 - 8 * i)));
        for i in 0..4 {
            out.push(if i <= c.len() {
                A[(n >> (18 - 6 * i) & 63) as usize] as char
            } else {
                '='
            });
        }
    }
    out
}

/// API-02 leftovers: JSON `$metadata`, `any`/`all`, updates and
/// deletions by `$filter`, schema changes, container writes, atomic
/// change sets.
#[test]
fn odata_leftovers() {
    let host = fixture("odata-more");
    let h = Http {
        addr: serve(Arc::clone(&host)),
    };

    // CSDL JSON.
    let j = h.get("/$metadata?$format=json");
    assert_eq!(j["$Version"], "4.01", "{j}");
    assert_eq!(j["$EntityContainer"], "Test.Test");
    assert_eq!(j["Test"]["Orders"]["$Key"], json!(["Code"]));
    assert_eq!(j["Test"]["Contacts"]["Born"]["$Type"], "Edm.Date");
    assert_eq!(
        j["Test"]["Contacts"]["Orders"],
        json!({"$Kind": "NavigationProperty", "$Type": "Test.Orders", "$Collection": true})
    );
    assert_eq!(j["Test"]["Test"]["Contacts"]["$Collection"], true);

    // any / all over a navigation property.
    let j = h.get("/Contacts?$filter=Orders/any(o:o/Item%20eq%20'Compiler')");
    assert_eq!(names(&j, "Name"), ["Grace"]);
    let j = h.get("/Contacts?$filter=Orders/any()");
    assert_eq!(names(&j, "Name"), ["Ada", "Grace"]);
    let j = h.get("/Contacts?$filter=Orders/all(o:%20startswith(o/Code,'A'))");
    assert_eq!(names(&j, "Name"), ["Ada", "Alan"]);
    let j =
        h.get("/Contacts?$filter=Age%20gt%2030%20and%20not%20Orders/any(x:x/Item%20eq%20'Notes')");
    assert_eq!(names(&j, "Name"), ["Grace", "Alan"]);
    let (s, _) = h.json(
        "GET",
        &format!("{DB}/Contacts?$filter=Orders/any(o:Name%20eq%20'x')"),
        None,
    );
    assert_eq!(s, 400);

    // Update and delete by $filter.
    let (s, _) = h.json(
        "PATCH",
        &format!("{DB}/Orders?$filter=ContactId%20eq%201"),
        Some(json!({"Item": "Gear"})),
    );
    assert_eq!(s, 204);
    let j = h.get("/Contacts(1)/Orders");
    assert_eq!(names(&j, "Item"), ["Gear", "Gear"]);
    assert_eq!(h.get("/Orders('G1')")["Item"], "Compiler");
    let (s, _) = h.json("PATCH", &format!("{DB}/Orders"), Some(json!({"Item": "x"})));
    assert_eq!(s, 400, "no filter, no mass update");
    let (s, _) = h.json(
        "DELETE",
        &format!("{DB}/Orders?$filter=Item%20eq%20'Gear'"),
        None,
    );
    assert_eq!(s, 204);
    assert_eq!(names(&h.get("/Orders"), "Code"), ["G1"]);

    // Atomic change sets: a failing request undoes the ones before it.
    let changeset = |c: &str, second: &str| {
        format!(
            "--b\r\nContent-Type: multipart/mixed; boundary=c\r\n\r\n--c\r\nContent-Type: application/http\r\nContent-ID: 1\r\n\r\nPOST Orders HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{{\"Code\":\"{c}\",\"ContactId\":3}}\r\n--c\r\nContent-Type: application/http\r\nContent-ID: 2\r\n\r\nPOST Orders HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{{\"Code\":\"{second}\"}}\r\n--c--\r\n--b--\r\n"
        )
    };
    let batch = |body: String| {
        let (s, _, out) = h.raw(
            "POST",
            &format!("{DB}/$batch"),
            &[
                ("Authorization", OD),
                ("Content-Type", "multipart/mixed; boundary=b"),
            ],
            body.as_bytes(),
        );
        assert_eq!(s, 200);
        String::from_utf8_lossy(&out).to_string()
    };
    let text = batch(changeset("Z1", "G1"));
    assert!(text.contains("HTTP/1.1 400"), "{text}");
    assert!(!text.contains("201"), "{text}");
    let (s, _) = h.json("GET", &format!("{DB}/Orders('Z1')"), None);
    assert_eq!(s, 404, "the change set was rolled back");
    let text = batch(changeset("Z1", "Z2"));
    assert_eq!(text.matches("HTTP/1.1 201").count(), 2, "{text}");
    assert!(text.contains("changesetresponse"), "{text}");
    assert_eq!(names(&h.get("/Orders"), "Code"), ["G1", "Z1", "Z2"]);

    // Schema: a table, fields, an index, deletions.
    let (s, j) = h.json(
        "POST",
        &format!("{DB}/FileMaker_Tables"),
        Some(json!({"tableName": "Notes", "fields": [
            {"name": "NoteId", "type": "int", "primary": true},
            {"name": "Body", "type": "varchar(5)"},
            {"name": "Tags", "type": "varchar[3]"},
            {"name": "Made", "type": "timestamp", "default": "CURRENT_TIMESTAMP"},
        ]})),
    );
    assert_eq!(s, 200, "{j}");
    assert_eq!(j["tableName"], "Notes");
    assert!(names(&h.get(""), "name").contains(&"Notes".to_string()));
    let (s, j) = h.json(
        "POST",
        &format!("{DB}/Notes"),
        Some(json!({"NoteId": 1, "Body": "hello", "Tags[2]": "b"})),
    );
    assert_eq!(s, 201, "{j}");
    assert!(j["Made"].is_string(), "{j}");
    let (s, j) = h.json(
        "POST",
        &format!("{DB}/Notes"),
        Some(json!({"NoteId": 2, "Body": "too long"})),
    );
    assert_eq!(s, 400, "{j}");
    assert_eq!(h.get("/Notes(1)")["Body"], "hello");
    let (s, j) = h.json(
        "POST",
        &format!("{DB}/FileMaker_Tables"),
        Some(json!({"tableName": "Notes", "fields": [{"name": "X", "type": "int"}]})),
    );
    assert_eq!(s, 400, "a table of that name exists: {j}");
    let (s, j) = h.json(
        "PATCH",
        &format!("{DB}/FileMaker_Tables/Contacts"),
        Some(json!({"fields": [{"name": "Photo", "type": "blob"}]})),
    );
    assert_eq!(s, 200, "{j}");
    let (s, j) = h.json(
        "POST",
        &format!("{DB}/FileMaker_Indexes/Contacts"),
        Some(json!({"indexName": "Name"})),
    );
    assert_eq!((s, &j["indexName"]), (200, &json!("Name")), "{j}");
    let j = h.get("/Contacts?$filter=Name%20eq%20'Grace'");
    assert_eq!(names(&j, "Name"), ["Grace"]);
    let (s, _) = h.json(
        "DELETE",
        &format!("{DB}/FileMaker_Indexes/Contacts/Name"),
        None,
    );
    assert_eq!(s, 204);
    // Not while a client edits a record of the table.
    let on_disk = ok(fmp12::File::open(
        host.files[0].dir.join(&host.files[0].name),
    ));
    let table = ok(fmp12::schema::tables(&on_disk))
        .iter()
        .find(|t| t.name == "Notes")
        .map_or_else(|| panic!("no Notes"), |t| t.id);
    let key = vec![
        fmp12::save::path_elem(table),
        vec![5],
        fmp12::save::path_elem(1),
    ];
    if let Ok(mut st) = host.files[0].store.lock() {
        st.locks.insert(key.clone(), (u64::MAX, 9));
    }
    for path in ["Notes/Body", "Notes"] {
        let (s, _) = h.json("DELETE", &format!("{DB}/FileMaker_Tables/{path}"), None);
        assert_eq!(s, 409, "{path} deleted under a record lock");
    }
    if let Ok(mut st) = host.files[0].store.lock() {
        st.locks.remove(&key);
    }
    let (s, _) = h.json("DELETE", &format!("{DB}/FileMaker_Tables/Notes/Body"), None);
    assert_eq!(s, 204);
    assert!(h.get("/Notes(1)").get("Body").is_none());
    let (s, _) = h.json("DELETE", &format!("{DB}/FileMaker_Tables/Notes"), None);
    assert_eq!(s, 204);
    let (s, _) = h.json("GET", &format!("{DB}/Notes"), None);
    assert_eq!(s, 404);
    let (s, _) = h.json("DELETE", &format!("{DB}/FileMaker_Tables/Nope"), None);
    assert_eq!(s, 404);

    // A table named as the file: its type and the container both kept.
    let (s, j) = h.json(
        "POST",
        &format!("{DB}/FileMaker_Tables"),
        Some(json!({"tableName": "Test", "fields": [{"name": "X", "type": "int"}]})),
    );
    assert_eq!(s, 200, "{j}");
    let j = h.get("/$metadata?$format=json");
    assert_eq!(j["Test"]["Test"]["$Kind"], "EntityType", "{j}");
    assert_eq!(j["$EntityContainer"], "Test.Test_Container");
    assert_eq!(j["Test"]["Test_Container"]["Test"]["$Type"], "Test.Test");

    // Containers: base64 in JSON, then binary into the field.
    let (s, j) = h.json(
        "PATCH",
        &format!("{DB}/Contacts(1)"),
        Some(json!({"Photo": b64(b"hello file"),
                    "Photo@com.filemaker.odata.Filename": "note.txt"})),
    );
    assert_eq!(s, 200, "{j}");
    let (s, hs, out) = h.raw(
        "GET",
        &format!("{DB}/Contacts(1)/Photo/$value"),
        &[("Authorization", OD)],
        b"",
    );
    assert_eq!((s, &out[..]), (200, &b"hello file"[..]));
    assert!(hs.contains("note.txt"), "{hs}");
    let png = [0x89, b'P', b'N', b'G', 1, 2, 3];
    let (s, _, _) = h.raw(
        "PATCH",
        &format!("{DB}/Contacts(2)/Photo"),
        &[
            ("Authorization", OD),
            ("Content-Type", "image/png"),
            ("Content-Disposition", "inline; filename=grace.png"),
        ],
        &png,
    );
    assert_eq!(s, 204);
    let (_, _, out) = h.raw(
        "GET",
        &format!("{DB}/Contacts(2)/Photo/$value"),
        &[("Authorization", OD)],
        b"",
    );
    assert_eq!(out, png);
    assert!(
        h.get("/Contacts(2)?$select=Photo")["Photo@odata.mediaReadLink"]
            .as_str()
            .is_some_and(|l| l.ends_with("/Contacts(2)/Photo/$value"))
    );
    let (s, _) = h.json(
        "PATCH",
        &format!("{DB}/Contacts(1)"),
        Some(json!({"Photo": "!!not base64"})),
    );
    assert_eq!(s, 400);
    let (s, _) = h.json(
        "PATCH",
        &format!("{DB}/Contacts(1)"),
        Some(json!({"Photo": null})),
    );
    assert_eq!(s, 200);
    let (s, _, _) = h.raw(
        "GET",
        &format!("{DB}/Contacts(1)/Photo/$value"),
        &[("Authorization", OD)],
        b"",
    );
    assert_eq!(s, 404);
}

/// API-02 rest: arithmetic and date functions, nested lambdas, `$search`,
/// FileMaker annotations in `$metadata`, ETags.
#[test]
fn odata_filter_search_etags() {
    let h = Http {
        addr: serve(fixture("odata_rest")),
    };

    // Arithmetic and functions in `$filter`.
    let j = h.get("/Contacts?$filter=Age%20add%204%20eq%2040");
    assert_eq!(names(&j, "Name"), ["Ada"]);
    let j = h.get("/Contacts?$filter=Age%20mod%202%20eq%201%20and%20indexof(Name,'l')%20eq%201");
    assert_eq!(names(&j, "Name"), ["Alan"]);
    let j = h.get(
        "/Contacts?$filter=year(now())%20gt%202000%20and%20concat(Name,City)%20eq%20'AdaLondon'",
    );
    assert_eq!(names(&j, "Name"), ["Ada"]);

    // Nested lambdas: contacts with an order whose contact is called Ada.
    let j = h.get(
        "/Contacts?$filter=Orders/any(o:o/Contacts/any(c:c/Name%20eq%20'Ada'%20and%20o/Item%20eq%20'Notes'))",
    );
    assert_eq!(names(&j, "Name"), ["Ada"]);

    // $search: any field, case ignored; NOT, OR.
    let j = h.get("/Contacts?$search=london");
    assert_eq!(names(&j, "Name"), ["Ada"]);
    let j = h.get("/Contacts?$search=ada%20OR%20grace&$count=true");
    assert_eq!(j["@odata.count"], json!(2));
    let j = h.get("/Contacts?$search=NOT%20a");
    assert!(names(&j, "Name").is_empty(), "{j}");
    let (s, _) = h.json("GET", &format!("{DB}/Contacts?$search=(ada"), None);
    assert_eq!(s, 400);

    // FileMaker annotations.
    let (_, _, out) = h.raw(
        "GET",
        &format!("{DB}/$metadata"),
        &[("Authorization", OD)],
        b"",
    );
    let xml = String::from_utf8_lossy(&out);
    assert!(
        xml.contains("<Annotation Term=\"com.filemaker.odata.TableID\" String=\"FMTID:"),
        "{xml}"
    );
    assert!(
        xml.contains("Org.OData.Core.V1.OptimisticConcurrency"),
        "{xml}"
    );
    let j = h.get("/$metadata?$format=json");
    let code = &j["Test"]["Orders"]["Code"];
    assert!(
        code["@com.filemaker.odata.FieldID"]
            .as_str()
            .unwrap_or("")
            .starts_with("FMFID:"),
        "{j}"
    );
    assert_eq!(
        j["Test"]["Orders"]["@com.filemaker.odata.BestRowID"],
        "ROWID"
    );
    // Value lists as enumeration types, scripts as actions.
    assert_eq!(
        j["Test"]["Orders"]["Size"]["@com.filemaker.odata.EnumType"],
        "com.filemaker.odata.Test.Sizes"
    );
    assert_eq!(
        j["Test"]["Sizes"],
        json!({"$Kind": "EnumType", "S": 0, "M": 1, "L": 2})
    );
    let echo = &j["Test"]["Echo"][0];
    assert_eq!(echo["$Kind"], "Action");
    assert!(
        echo["@com.filemaker.odata.ScriptID"]
            .as_str()
            .unwrap_or("")
            .starts_with("FMSID:"),
        "{j}"
    );
    // Names CSDL does not allow are left out, not written as they are.
    assert_eq!(j["Test"]["Shirt"], json!({"$Kind": "EnumType", "XL": 0}));
    assert!(j["Test"].get("Run Me").is_none(), "{j}");
    assert!(
        !xml.contains("Extra Large") && !xml.contains("Run Me"),
        "{xml}"
    );
    for part in [
        "<EnumType Name=\"Shirt\"><Member Name=\"XL\" Value=\"0\"/></EnumType>",
        "<EnumType Name=\"Sizes\"><Member Name=\"S\" Value=\"0\"/>",
        "<Action Name=\"Echo\">",
        "Term=\"com.filemaker.odata.ScriptID\" String=\"FMSID:",
        "Term=\"com.filemaker.odata.EnumType\" String=\"com.filemaker.odata.Test.Sizes\"",
    ] {
        assert!(xml.contains(part), "{part} not in {xml}");
    }
    assert_eq!(
        j["Test"]["Test"]["Orders"]["@Org.OData.Core.V1.OptimisticConcurrency"],
        json!(["ROWMODID"])
    );

    // ETags: `@odata.etag` and `ETag`, If-None-Match, If-Match.
    let path = format!("{DB}/Orders('A1')");
    let (s, hs, out) = h.raw("GET", &path, &[("Authorization", OD)], b"");
    assert_eq!(s, 200);
    let j: Json = ok(serde_json::from_slice(&out));
    let tag = j["@odata.etag"].as_str().unwrap_or("").to_string();
    assert!(tag.starts_with("W/\""), "{j}");
    assert!(hs.contains(&format!("ETag: {tag}")), "{hs}");
    assert!(h.get("/Orders")["value"][0]["@odata.etag"].is_string());
    let (s, _, out) = h.raw(
        "GET",
        &path,
        &[("Authorization", OD), ("If-None-Match", &tag)],
        b"",
    );
    assert_eq!((s, out.len()), (304, 0));
    let (s, _, _) = h.raw(
        "GET",
        &path,
        &[("Authorization", OD), ("If-None-Match", "W/\"999\"")],
        b"",
    );
    assert_eq!(s, 200);
    fn json_h(m: &str) -> [(&str, &str); 3] {
        [
            ("Authorization", OD),
            ("Content-Type", "application/json"),
            ("If-Match", m),
        ]
    }
    let (s, _, out) = h.raw("PATCH", &path, &json_h("W/\"999\""), b"{\"Item\":\"x\"}");
    assert_eq!(s, 412, "{}", String::from_utf8_lossy(&out));
    assert_eq!(h.get("/Orders('A1')")["Item"], "Engine");
    let (s, _, _) = h.raw("PATCH", &path, &json_h(&tag), b"{\"Item\":\"Motor\"}");
    assert_eq!(s, 200);
    let j = h.get("/Orders('A1')");
    assert_eq!(j["Item"], "Motor");
    assert_ne!(j["@odata.etag"].as_str(), Some(tag.as_str()), "{j}");
    // The old tag no longer matches; `*` does.
    let (s, _, _) = h.raw("DELETE", &path, &json_h(&tag), b"");
    assert_eq!(s, 412);
    let (s, _, _) = h.raw("DELETE", &path, &json_h("*"), b"");
    assert_eq!(s, 204);
}

/// Reads obey the account's privileges, as writes do.
#[test]
fn view_privileges() {
    let h = rich("od-priv");
    let (s, t) = h.lim("/Contacts");
    assert_eq!(s, 200, "{t}");
    assert!(t.contains("Ada") && !t.contains("Grace"), "{t}");
    assert!(!t.contains("Age\":"), "{t}");
    assert_eq!(h.lim("/Contacts/$count"), (200, "2".into()));
    for p in [
        "/Contacts?$select=Age",
        "/Contacts?$filter=Age gt 40",
        "/Contacts?$orderby=Age",
        "/Contacts(1)/Age",
        "/Contacts(1)/Age/$value",
        "/Orders",
        "/Orders('G1')",
        "/Orders('none')",
        "/Contacts?$expand=Orders",
        "/Contacts(1)/Orders",
        "/Contacts?$filter=Orders/any(o:o/Item eq 'Notes')",
    ] {
        let (s, t) = h.lim(p);
        assert_eq!(s, 403, "{p}: {t}");
    }
    // A hidden record answers as one that does not exist.
    for (hidden, none) in [
        ("/Contacts(2)", "/Contacts(99)"),
        ("/Contacts(2)/Name", "/Contacts(99)/Name"),
        ("/Contacts(Name='Grace')", "/Contacts(Name='Nobody')"),
    ] {
        let reply = h.lim(hidden);
        assert_eq!(reply.0, 404, "{hidden}: {}", reply.1);
        assert_eq!(reply, h.lim(none), "{hidden}");
    }
    // A field without access: 202 to read it, 201 to write it.
    let code = |t: &str| ok(serde_json::from_str::<Json>(t))["error"]["code"].clone();
    assert_eq!(code(&h.lim("/Contacts(1)/Age").1), "202");
    let url = format!("{DB}/Contacts(1)");
    let (s, _, out) = h.raw("PATCH", &url, &[("Authorization", LIM)], br#"{"Age": 1}"#);
    assert_eq!(
        (s, code(&String::from_utf8_lossy(&out))),
        (403, json!("201"))
    );
    let (_, t) = h.lim("/Contacts?$search=36");
    assert!(t.contains("\"value\":[]"), "{t}");
    let (_, t) = h.lim("/$metadata");
    assert!(!t.contains("\"Age\"") && !t.contains("\"Orders\""), "{t}");
    assert!(!t.contains("Action Name=\"Echo\""), "{t}");
    assert!(!h.lim("").1.contains("Orders\""));
    // Scripts too.
    let run = |n: &str| {
        let url = format!("{DB}/Script.{n}");
        h.raw("POST", &url, &[("Authorization", LIM)], b"").0
    };
    assert_eq!(run("Echo"), 403);
    assert_eq!(run("Run%20Me"), 200);
}

/// A flat chain of operators is refused, not a stack overflow that
/// would stop the server.
#[test]
fn long_expressions() {
    let h = rich("od-long");
    let batch = |url: &str| {
        let b = format!(
            "--b\r\nContent-Type: application/http\r\n\r\nGET {url} HTTP/1.1\r\n\r\n\r\n--b--\r\n"
        );
        let hs = [
            ("Authorization", OD),
            ("Content-Type", "multipart/mixed; boundary=b"),
        ];
        let (_, _, out) = h.raw("POST", &format!("{DB}/$batch"), &hs, b.as_bytes());
        String::from_utf8_lossy(&out).to_string()
    };
    for q in [
        format!("$filter=1{}", "%20or%201".repeat(50_000)),
        format!("$filter=1{}%20eq%201", "%20add%201".repeat(50_000)),
        format!("$search=a{}", "%20a".repeat(50_000)),
    ] {
        let t = batch(&format!("Contacts?{q}"));
        assert!(t.contains("HTTP/1.1 400"), "{t}");
    }
    let nav = "/Contacts(1)/Orders('A1')".repeat(20_000);
    let t = batch(&nav[1..]);
    assert!(t.contains("HTTP/1.1 200"), "{t}");
    // What clients do send: a few hundred keys.
    let t = batch(&format!(
        "Contacts?$filter=ROWID%20eq%201{}",
        "%20or%20ROWID%20eq%202".repeat(400)
    ));
    assert!(t.contains("Grace"), "{t}");
    // Up to 500 operators, evaluated on the request's own stack.
    for (n, status) in [(500, "200"), (501, "400"), (1_999, "400")] {
        for q in [
            format!("$search=a{}", "%20a".repeat(n)),
            format!("$filter=false{}", "%20or%20false".repeat(n.min(999))),
        ] {
            let t = batch(&format!("Contacts?{q}"));
            assert!(t.contains(&format!("HTTP/1.1 {status}")), "{n}: {t}");
        }
    }
}

/// Timestamps with offsets and fractions name the same instants written,
/// read and compared.
#[test]
fn timestamps() {
    let h = rich("od-stamp");
    h.line(json!({"Key": "a", "Stamp": "2026-03-04T10:20:30+02:00"}));
    h.line(json!({"Key": "b", "Stamp": "2026-03-04T13:05:09.000Z"}));
    h.line(json!({"Key": "c", "Stamp": "2026-03-04T13:05:09.25Z", "At": "10:00:01.5"}));
    let stamp = |k: &str| h.get(&enc(&format!("/Order Lines('{k}')")))["Stamp"].clone();
    assert_eq!(stamp("a"), "2026-03-04T08:20:30Z");
    assert_eq!(stamp("c"), "2026-03-04T13:05:09.25Z");
    assert_eq!(h.get(&enc("/Order Lines('c')"))["At"], "10:00:01.5");
    let keys = |f: &str| {
        let j = h.get(&enc(&format!("/Order Lines?$filter={f}")));
        names(&j, "Key").join("")
    };
    assert_eq!(keys("Stamp eq 2026-03-04T13:05:09.000Z"), "b");
    assert_eq!(keys("Stamp le 2026-03-04T13:05:09.000Z"), "ab");
    assert_eq!(keys("Stamp ge 2026-03-04T10:00:00+02:00"), "abc");
    assert_eq!(keys("Stamp ge 2026-03-04T10:30:00+02:00"), "bc");
    assert_eq!(keys("At eq 10:00:01.500"), "c");
}

/// Options the server does not know are refused rather than ignored.
#[test]
fn unknown_options() {
    let h = rich("od-opts");
    for p in [
        "/Contacts?$fliter=Age gt 1",
        "/Contacts?$filter=Name eq '%FF'",
        "/Contacts?$top=1&$top=2",
        "/Contacts?$count=maybe",
        "/Contacts?$expand=Orders($nope=1)",
        "/Contacts(1)?$filter=Age gt 1",
    ] {
        let (s, j) = h.call("GET", p, None);
        assert_eq!(s, 400, "{p}: {j}");
    }
    for p in [
        "/Orders?$filter=Code ne ''&$top=1",
        "/Orders?$filter=Code ne ''&$skip=1",
        "/Orders?$filter=Code ne ''&$search=G1",
    ] {
        assert_eq!(h.call("DELETE", p, None).0, 400, "{p}");
        let (s, _) = h.call("PATCH", p, Some(json!({"Item": "x"})));
        assert_eq!(s, 400, "{p}");
    }
    assert_eq!(names(&h.get("/Orders"), "Code").len(), 3);
    // Options without `$` are the client's own (OData v4).
    h.get("/Contacts?$format=json&trace=1");
    // A batch URL with raw spaces is read whole, not cut at the first.
    let b = "--b\r\nContent-Type: application/http\r\n\r\nDELETE Orders?$filter=true and Code eq 'A1' HTTP/1.1\r\n\r\n\r\n--b--\r\n";
    let hs = [
        ("Authorization", OD),
        ("Content-Type", "multipart/mixed; boundary=b"),
    ];
    h.raw("POST", &format!("{DB}/$batch"), &hs, b.as_bytes());
    assert_eq!(names(&h.get("/Orders"), "Code"), ["A2", "G1"]);
    // So is the request line itself.
    let url = format!("{DB}/Orders?$filter=true and Code eq 'G1'");
    let (s, _, _) = h.raw("DELETE", &url, &[("Authorization", OD)], b"");
    assert_eq!(s, 204);
    assert_eq!(names(&h.get("/Orders"), "Code"), ["A2"]);
}

/// Numbers are JSON numbers, and long ones compare digit by digit.
#[test]
fn numbers() {
    let h = rich("od-num");
    h.line(json!({"Key": "a", "Unit Cost": 0.5, "Qty": -0.25}));
    let j = h.get(&enc("/Order Lines('a')"));
    assert_eq!(
        (&j["Unit Cost"], &j["Qty"]),
        (&json!(0.5), &json!(-0.25)),
        "{j}"
    );
    let (s, j) = h.call(
        "POST",
        "/FileMaker_Tables",
        Some(
            json!({"tableName": "Big", "fields": [{"name": "N", "type": "int", "primary": true}]}),
        ),
    );
    assert_eq!(s, 200, "{j}");
    for n in ["12345678901234567890", "12345678901234567891"] {
        let n: Json = ok(serde_json::from_str(n));
        assert_eq!(h.call("POST", "/Big", Some(json!({"N": n}))).0, 201);
    }
    assert_eq!(h.call("DELETE", "/Big(12345678901234567891)", None).0, 204);
    let j = h.get("/Big");
    assert_eq!(
        j["value"][0]["N"].to_string(),
        "12345678901234567890",
        "{j}"
    );
}

/// Values that would be lost or do not fit the field are refused.
#[test]
fn refused_values() {
    let h = rich("od-bad");
    h.line(json!({"Key": "a", "Qty": 1}));
    for (body, status, code) in [
        (json!({"Shared": "x"}), 403, "201"),
        (json!({"Qty": "abc"}), 400, "502"),
        (json!({"Day": "2026-02-30"}), 400, "500"),
        (json!({"At": "25 o'clock"}), 400, "501"),
        (json!({"Stamp": "soon"}), 400, "500"),
    ] {
        let (s, j) = h.call("PATCH", "/Order Lines('a')", Some(body.clone()));
        assert_eq!(
            (s, j["error"]["code"].as_str()),
            (status, Some(code)),
            "{body}: {j}"
        );
    }
    let (s, j) = h.call("PATCH", "/Contacts(1)", Some(json!({"TotalAge": 1})));
    assert_eq!((s, j["error"]["code"].as_str()), (403, Some("201")), "{j}");
    let ok_body =
        json!({"Qty": "2.5", "Day": "2026-02-28", "At": null, "Stamp": "2026-02-28T00:00:00Z"});
    let (s, j) = h.call("PATCH", "/Order Lines('a')", Some(ok_body));
    assert!(s < 300, "{j}");
    assert_eq!(h.get(&enc("/Order Lines('a')"))["Qty"], json!(2.5));
}

/// A repetition the field does not have is refused, not lost or written
/// over another one.
#[test]
fn missing_repetitions() {
    let h = rich("od-reps");
    h.line(json!({"Key": "a", "Tag": "x", "Tag[2]": "y"}));
    for k in [
        "Tag[0]",
        "Tag[4]",
        "Tag[300]",
        "Tag[65536]",
        "Tag[65538]",
        "Tag[99999999999]",
        "Qty[2]",
    ] {
        let (s, j) = h.call("PATCH", "/Order Lines('a')", Some(json!({k: "7"})));
        assert_eq!(
            (s, j["error"]["code"].as_str()),
            (400, Some("102")),
            "{k}: {j}"
        );
        let (s, j) = h.call("GET", &format!("/Order Lines('a')/{k}/Edm.String"), None);
        assert_eq!(s, 400, "{k}: {j}");
    }
    let v = h.get(&enc("/Order Lines('a')/Tag"))["value"].clone();
    assert_eq!(v, json!(["x", "y", null]));
    // A saved record holds 255 repetitions.
    let t = json!({"tableName": "Long", "fields": [{"name": "N", "type": "varchar[300]"}]});
    assert_eq!(h.call("POST", "/FileMaker_Tables", Some(t)).0, 200);
    let post = |b: Json| h.call("POST", "/Long", Some(b)).0;
    assert_eq!(post(json!({"N[255]": "x"})), 201);
    assert_eq!(post(json!({"N[256]": "x"})), 400);
}

/// Long lists come in pages with `@odata.nextLink`.
#[test]
fn paging() {
    let h = rich("od-page");
    let page = |url: &str| -> (String, Json) {
        let hs = [("Authorization", OD), ("Prefer", "odata.maxpagesize=2")];
        let (s, hs, out) = h.raw("GET", url, &hs, b"");
        assert_eq!(s, 200, "{}", String::from_utf8_lossy(&out));
        (hs, ok(serde_json::from_slice(&out)))
    };
    let next = |j: &Json| {
        let l = j["@odata.nextLink"].as_str().unwrap_or("").to_string();
        l.find("/fmi/").map(|i| l[i..].to_string())
    };
    let (hs, j) = page(&enc(&format!(
        "{DB}/Contacts?$orderby=Name desc&$count=true"
    )));
    assert!(
        hs.contains("Preference-Applied: odata.maxpagesize=2"),
        "{hs}"
    );
    assert_eq!(names(&j, "Name"), ["Grace", "Alan"]);
    assert_eq!(j["@odata.count"], json!(3));
    let (_, j) = page(&next(&j).unwrap_or_else(|| panic!("no next link: {j}")));
    assert_eq!(names(&j, "Name"), ["Ada"]);
    assert!(next(&j).is_none(), "{j}");
    // Within `$top`.
    let (_, j) = page(&format!("{DB}/Contacts?$top=2"));
    assert!(next(&j).is_none(), "{j}");
    let (_, j) = page(&format!("{DB}/Contacts?$top=3&$select=Name"));
    let (_, j) = page(&next(&j).unwrap_or_default());
    assert_eq!(names(&j, "Name"), ["Alan"]);
}

/// Summary and container fields come only when selected.
#[test]
fn default_fields() {
    let h = rich("od-default");
    let j = h.get("/Contacts(1)");
    assert!(j.get("TotalAge").is_none() && j["Age"] == 36, "{j}");
    assert_eq!(
        h.get("/Contacts(1)?$select=TotalAge")["TotalAge"],
        json!(162)
    );
    assert_eq!(h.get("/Contacts(1)/TotalAge")["value"], json!(162));
}

/// Quoted and qualified names, ids, nested counts.
#[test]
fn name_forms() {
    let h = rich("od-names");
    h.line(json!({"Key": "a", "Order": "A1", "Unit Cost": 7}));
    let keys = |p: &str, k: &str| names(&h.get(&enc(p)), k).join(",");
    let j = h.get(&enc(
        "/Contacts?$expand=\"Orders\"($expand=\"Order Lines\"($count=true);$count=true)",
    ));
    let ada = &j["value"][0];
    assert_eq!(ada["Orders@odata.count"], json!(2), "{j}");
    assert_eq!(ada["Orders"][0]["Order Lines@odata.count"], json!(1), "{j}");
    assert_eq!(keys("/Orders?$filter=Orders/Code eq 'A2'", "Code"), "A2");
    assert_eq!(
        keys(
            "/Order Lines?$filter=\"Order Lines\"/\"Unit Cost\" eq 7",
            "Key"
        ),
        "a"
    );
    assert_eq!(
        keys(
            "/Orders?$filter=\"Order Lines\"/any(l: l/\"Unit Cost\" gt 5)",
            "Code"
        ),
        "A1"
    );
    assert_eq!(
        keys(
            "/Order Lines?$filter=Orders/any(o: $it/\"Unit Cost\" gt 5)",
            "Key"
        ),
        "a"
    );
    let j = h.get("/Contacts?$expand=Orders&$select=Name,Orders/Item");
    assert_eq!(
        untagged(&j["value"][1]),
        json!({"Name": "Grace", "Orders": [{"Item": "Compiler"}]})
    );
    // The ids `$metadata` publishes.
    let m = h.get("/$metadata?$format=json");
    let t = &m["Test"]["Orders"];
    let id = |j: &Json, k: &str| {
        j[format!("@com.filemaker.odata.{k}")]
            .as_str()
            .unwrap_or("?")
            .to_string()
    };
    let (table, code, item) = (
        id(t, "TableID"),
        id(&t["Code"], "FieldID"),
        id(&t["Item"], "FieldID"),
    );
    assert_eq!(h.get(&format!("/{table}('A1')/{item}"))["value"], "Engine");
    let j = h.get(&enc(&format!(
        "/{table}?$select={code}&$orderby={code} desc&$filter={item} ne 'Notes'"
    )));
    assert_eq!(names(&j, "Code"), ["G1", "A1"]);
    let script = id(&m["Test"]["Echo"][0], "ScriptID");
    let (s, j) = h.call("POST", &format!("/Script.{script}"), None);
    assert_eq!(
        (s, &j["scriptResult"]["resultParameter"]),
        (200, &json!("echo:")),
        "{j}"
    );
    let (s, j) = h.call("DELETE", &format!("/FileMaker_Tables/{table}/{item}"), None);
    assert_eq!(s, 204, "{j}");
}

/// URLs the server writes can be followed, whatever the names and keys.
#[test]
fn written_urls() {
    let h = rich("od-urls");
    for key in ["a/b", "50% \u{e9}t\u{e9} #1", "it's", "x\r\nX-Y: z"] {
        let (s, hs, out) = h.raw(
            "POST",
            &format!("{DB}/Order%20Lines"),
            &[("Authorization", OD)],
            json!({"Key": key, "Qty": 1}).to_string().as_bytes(),
        );
        assert_eq!(s, 201, "{}", String::from_utf8_lossy(&out));
        assert!(!hs.contains("\nX-Y:"), "{hs}");
        let loc = hs
            .lines()
            .find_map(|l| l.strip_prefix("Location: "))
            .unwrap_or_else(|| panic!("no Location: {hs}"));
        assert!(loc.is_ascii() && !loc.contains(' '), "{loc}");
        let at = loc.find("/fmi/").unwrap_or(0);
        let (s, j) = h.json("GET", &loc[at..], None);
        assert_eq!((s, j["Qty"].clone()), (200, json!(1)), "{loc}: {j}");
    }
    let j = h.get("");
    let url = j["value"]
        .as_array()
        .and_then(|a| a.iter().find(|x| x["name"] == "Order Lines"))
        .map(|x| x["url"].clone());
    assert_eq!(url, Some(json!("Order%20Lines")));
}

/// `$batch` stops at the first error unless asked not to; `Prefer`.
#[test]
fn batch_errors_and_prefer() {
    let h = rich("od-batch");
    let batch = |prefer: &str| {
        let part = |r: &str| format!("--b\r\nContent-Type: application/http\r\n\r\n{r}\r\n");
        let b = [
            part("GET Contacts(99) HTTP/1.1\r\n\r\n"),
            part("DELETE Orders('A1') HTTP/1.1\r\n\r\n"),
            "--b--\r\n".into(),
        ]
        .concat();
        let hs = [
            ("Authorization", OD),
            ("Content-Type", "multipart/mixed; boundary=b"),
            ("Prefer", prefer),
        ];
        let (_, _, out) = h.raw("POST", &format!("{DB}/$batch"), &hs, b.as_bytes());
        String::from_utf8_lossy(&out).matches("HTTP/1.1 ").count()
    };
    assert_eq!(batch("odata.continue-on-error=false"), 1);
    assert_eq!(names(&h.get("/Orders"), "Code").len(), 3);
    assert_eq!(batch("odata.continue-on-error"), 2);
    assert_eq!(names(&h.get("/Orders"), "Code").len(), 2);

    let send = |m: &str, p: &str, prefer: &str, b: &str| {
        let hs = [("Authorization", OD), ("Prefer", prefer)];
        h.raw(m, &format!("{DB}{p}"), &hs, b.as_bytes())
    };
    let (s, _, out) = send("PATCH", "/Contacts(1)", "x", "{\"City\":\"Bath\"}");
    assert!(s == 200 && String::from_utf8_lossy(&out).contains("Bath"));
    let (s, hs, _) = send(
        "PATCH",
        "/Contacts(1)",
        "return=minimal",
        "{\"City\":\"Rome\"}",
    );
    assert_eq!(s, 204);
    assert!(hs.contains("Preference-Applied: return=minimal"), "{hs}");
    let (s, hs, out) = send("POST", "/Orders", "return=minimal", "{\"Code\":\"M1\"}");
    assert_eq!((s, out.len()), (204, 0));
    assert!(
        hs.contains("/Orders(%27M1%27)") && hs.contains("OData-EntityId"),
        "{hs}"
    );
    let (_, _, out) = send("GET", "/Contacts(1)", "fmodata.include-specialcolumns", "");
    assert!(String::from_utf8_lossy(&out).contains("\"ROWID\":1"));
}

/// Repetitions, related records by key, relationship references.
#[test]
fn paths_below_a_record() {
    let h = rich("od-paths");
    h.line(json!({"Key": "a", "Tag": "x", "Tag[3]": "z"}));
    let v = |p: &str| h.get(&enc(p))["value"].clone();
    assert_eq!(v("/Order Lines('a')/Tag"), json!(["x", null, "z"]));
    assert_eq!(v("/Order Lines('a')/Tag[3]"), "z");
    assert_eq!(v("/Order Lines('a')/Tag/3"), "z");
    assert_eq!(h.call("GET", "/Order Lines('a')/Tag[4]", None).0, 400);
    assert_eq!(h.get("/Contacts(1)/Orders('A2')")["Item"], "Notes");
    assert_eq!(h.get("/Contacts(1)/Orders('A2')/Item")["value"], "Notes");
    assert_eq!(h.call("GET", "/Contacts(1)/Orders('G1')", None).0, 404);
    assert_eq!(
        h.call("GET", "/Contacts(1)/Orders/$count", None),
        (200, json!(2))
    );
    // References: move an order to another contact, then detach it.
    let codes = |c: u32| names(&h.get(&format!("/Contacts({c})/Orders")), "Code").join(",");
    let r = json!({"@odata.id": format!("{DB}/Orders('G1')")});
    assert_eq!(h.call("POST", "/Contacts(1)/Orders/$ref", Some(r)).0, 204);
    assert_eq!((codes(1), codes(2)), ("A1,A2,G1".into(), String::new()));
    // From the other end the order's own match field is written.
    let r = json!({"@odata.id": "Contacts(3)"});
    assert_eq!(h.call("PUT", "/Orders('G1')/Contacts/$ref", Some(r)).0, 204);
    assert_eq!(codes(3), "G1");
    assert_eq!(
        h.call("DELETE", "/Contacts(3)/Orders('G1')/$ref", None).0,
        204
    );
    assert_eq!(codes(3), "");
    assert_eq!(h.get("/Orders('G1')")["Item"], "Compiler");
}

/// `$apply`, `$compute` and casts.
#[test]
fn apply_compute_cast() {
    let h = rich("od-apply");
    for (k, o, cost, qty) in [
        ("a", "A1", json!(0.1), 1),
        ("b", "A1", json!(0.2), 2),
        ("c", "G1", json!(25.5), 3),
        ("d", "G1", Json::Null, 3),
    ] {
        h.line(json!({"Key": k, "Order": o, "Unit Cost": cost, "Qty": qty}));
    }
    let v = |q: &str| untagged(&h.get(&enc(&format!("/Order Lines?{q}")))["value"]);
    assert_eq!(
        v("$apply=aggregate(\"Unit Cost\" with sum as t,Qty add 1 with max as m,$count as n)"),
        json!([{"t": 25.8, "m": 4, "n": 4}])
    );
    assert_eq!(
        v(
            "$apply=groupby((Order),aggregate(\"Unit Cost\" with average as \"Mean cost\",Qty with countdistinct as d))"
        ),
        json!([{"Order": "A1", "Mean cost": 0.15, "d": 2}, {"Order": "G1", "Mean cost": 25.5, "d": 1}])
    );
    assert_eq!(
        v("$apply=filter(Qty gt 1)/groupby((Order),aggregate(Qty with sum as s))/filter(s gt 2)"),
        json!([{"Order": "G1", "s": 6}])
    );
    assert_eq!(
        v(
            "$apply=groupby((Order),aggregate($count as n,Qty with min as q))&$orderby=q desc&$top=1&$select=Order"
        ),
        json!([{"Order": "G1"}])
    );
    assert_eq!(
        v("$apply=orderby(Qty desc,Key desc)/top(1)&$select=Key"),
        json!([{"Key": "d"}])
    );
    let j = h.get(&enc(
        "/Orders('A1')?$expand=Order Lines($apply=aggregate(Qty with sum as s))&$select=Code",
    ));
    assert_eq!(j["Order Lines"], json!([{"s": 3}]), "{j}");
    for bad in [
        "$apply=aggregate(Qty with mode as m)",
        "$apply=aggregate(Qty with sum)",
        "$apply=compute(Qty as q)",
        "$apply=top(1)/top(1)/top(1)/top(1)",
        "$apply=groupby((Order))&$expand=Orders",
        "$compute=Qty as Key",
        "$filter=cast(Qty, Edm.Nope) eq 1",
    ] {
        let (s, j) = h.call("GET", &format!("/Order Lines?{bad}"), None);
        assert_eq!(s, 400, "{bad}: {j}");
    }
    // The account's privileges hold here too.
    let (s, t) = h.lim("/Contacts?$apply=aggregate(Age with sum as t)");
    assert_eq!(s, 403, "{t}");
    let (_, t) = h.lim("/Contacts?$apply=aggregate($count as n)");
    assert!(t.contains("\"n\":2"), "{t}");

    assert_eq!(
        v(
            "$compute=cast(\"Unit Cost\", Edm.String) as \"Cost text\",Qty mul 2 as twice&$filter=Key eq 'c'&$select=twice,\"Cost text\",Key"
        ),
        json!([{"Key": "c", "Cost text": "25.5", "twice": 6}])
    );
    assert_eq!(
        v("$filter=cast(Qty, Edm.String) eq '1'&$select=Key"),
        json!([{"Key": "a"}])
    );
    let one = |p: &str| h.call("GET", &format!("/Order Lines('c')/{p}"), None);
    assert_eq!(one("Unit Cost/Edm.String"), (200, json!({"value": "25.5"})));
    assert_eq!(one("Unit Cost/Edm.Int32"), (200, json!({"value": 25})));
    assert_eq!(one("Unit Cost/Edm.Boolean"), (200, json!({"value": 25.5})));
    let (s, j) = one("Order/Edm.Int32");
    assert_eq!((s, j["error"]["code"].as_str()), (400, Some("502")), "{j}");
}

/// Relating never writes the match field that identifies the other
/// records' parent, nor empties a link.
#[test]
fn references_keep_keys() {
    let (h, _) = odd("od-refs");
    for t in ["Towns", "Shops", "Teams", "Players"] {
        let (s, j) = h.call("POST", &format!("/{t}"), Some(json!({})));
        assert_eq!(s, 201, "{t}: {j}");
    }
    let field = |p: &str| h.get(p)["value"].clone();
    let key = field("/Towns(1)/Ref");
    assert!(key.is_string(), "{key}");
    let town = || Some(json!({"@odata.id": "Towns(1)"}));
    // The key is not flagged unique, and the shop has none yet.
    assert_eq!(h.call("PUT", "/Shops(1)/Towns/$ref", town()).0, 204);
    assert_eq!(field("/Shops(1)/Town"), key);
    assert_eq!(field("/Towns(1)/Ref"), key);
    assert_eq!(h.call("DELETE", "/Shops(1)/Towns(1)/$ref", None).0, 204);
    assert_eq!(field("/Shops(1)/Town"), Json::Null);
    assert_eq!(field("/Towns(1)/Ref"), key);
    // Nothing tells which side to write.
    let (s, _) = h.call("PATCH", "/Teams(1)", Some(json!({"Mark": "red"})));
    assert_eq!(s, 200);
    let r = json!({"@odata.id": "Teams(1)"});
    assert_eq!(h.call("PUT", "/Players(1)/Teams/$ref", Some(r)).0, 400);
    assert_eq!(field("/Teams(1)/Mark"), "red");
    // An empty key relates nothing: the order stays with its contact.
    let (s, j) = h.call("PATCH", "/Contacts(3)", Some(json!({"Id": null})));
    assert_eq!(s, 200, "{j}");
    let r = json!({"@odata.id": "Orders('G1')"});
    assert_eq!(h.call("POST", "/Contacts(3)/Orders/$ref", Some(r)).0, 400);
    assert_eq!(field("/Orders('G1')/ContactId"), 2);
}

/// Fields named like a key or a repetition are read and written.
#[test]
fn bracketed_names() {
    let (h, _) = odd("od-names");
    for n in ["Weight (kg) net", "Size [cm]", "Size [2]"] {
        let (s, j) = h.call("PATCH", "/Contacts(1)", Some(json!({n: "5"})));
        assert_eq!((s, &j[n]), (200, &json!("5")), "{j}");
        let (s, j) = h.call("GET", &format!("/Contacts(1)/{n}"), None);
        assert_eq!((s, &j["value"]), (200, &json!("5")), "{n}: {j}");
    }
}

/// An edit refused with its reply leaves no file in external storage, so
/// the next one of that name is written.
#[test]
fn refused_edit_leaves_no_file() {
    let (h, dir) = odd("od-ext");
    let doc = |text: &[u8]| {
        Some(json!({"Doc": b64(text), "Doc@com.filemaker.odata.Filename": "note.txt"}))
    };
    for (m, p) in [
        ("PATCH", "/Contacts(1)?$select=Nope"),
        ("POST", "/Contacts?$select=Nope"),
    ] {
        assert_eq!(h.call(m, p, doc(b"old")).0, 400, "{m}");
    }
    let (s, j) = h.call("PATCH", "/Contacts(1)", doc(b"new text"));
    assert_eq!(s, 200, "{j}");
    let url = format!("{DB}/Contacts(1)/Doc/$value");
    let (s, _, out) = h.raw("GET", &url, &[("Authorization", OD)], b"");
    assert_eq!((s, &out[..]), (200, &b"new text"[..]));
    // Outside the hosted file, or this test shows nothing.
    fn holds(dir: &std::path::Path) -> bool {
        ok(std::fs::read_dir(dir)).any(|e| {
            let p = ok(e).path();
            p.is_dir() && holds(&p) || p.ends_with("note.txt")
        })
    }
    assert!(holds(&dir));
}

/// Aggregated rows count in the reply's limit, and columns are limited.
#[test]
fn apply_limits() {
    let h = rich("od-applimit");
    let many = |n: usize, item: &str| -> String {
        let items: Vec<String> = (0..n).map(|i| format!("{item} as a{i}")).collect();
        items.join(",")
    };
    let status = |q: String| h.call("GET", &format!("/Contacts?{q}"), None).0;
    assert_eq!(
        status(format!("$apply=aggregate({})", many(100, "$count"))),
        200
    );
    assert_eq!(
        status(format!("$apply=aggregate({})", many(101, "$count"))),
        400
    );
    assert_eq!(status(format!("$compute={}", many(100, "1"))), 200);
    assert_eq!(status(format!("$compute={}", many(101, "1"))), 400);
    let long = format!("$compute=1{} as a", " add 1".repeat(1_000));
    assert_eq!(status(long), 400);
    // 64 orders of one contact, expanded to that contact and its orders
    // again, twice: 262,144 rows for 8,320 records.
    let parts: String = (0..64)
        .map(|i| {
            format!("--b\r\nContent-Type: application/http\r\n\r\nPOST Orders HTTP/1.1\r\nContent-Type: application/json\r\nPrefer: return=minimal\r\n\r\n{{\"Code\":\"N{i}\",\"ContactId\":3}}\r\n")
        })
        .collect();
    let hs = [
        ("Authorization", OD),
        ("Content-Type", "multipart/mixed; boundary=b"),
    ];
    let b = format!("{parts}--b--\r\n");
    h.raw("POST", &format!("{DB}/$batch"), &hs, b.as_bytes());
    assert_eq!(h.get("/Contacts(3)/Orders/$count"), 64);
    let mut nested = "$apply=groupby((ROWID))".to_string();
    for _ in 0..2 {
        nested = format!("$select=Code;$expand=Contacts($select=Id;$expand=Orders({nested}))");
    }
    let nested = format!("/Contacts(3)?$expand=Orders({nested})");
    let (s, j) = h.call("GET", &nested, None);
    assert_eq!((s, j["error"]["code"].as_str()), (400, Some("960")));
}
