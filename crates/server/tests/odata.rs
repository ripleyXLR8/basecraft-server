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
/// Orders (Code: unique, not empty; ContactId; Item) related by
/// Contacts::Id = Orders::ContactId, three orders; script Echo; account
/// `od` / test123 (full access, `fmodata`), `api` (full access, `fmrest`
/// only).
fn fixture(tag: &str) -> Arc<Host> {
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
    Arc::new(ok(Host::open_dir(&dir, || 0x1234_5678)))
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

    fn get(&self, path: &str) -> Json {
        let (s, j) = self.json("GET", &format!("{DB}{path}"), None);
        assert_eq!(s, 200, "{path}: {j}");
        j
    }
}

const OD: &str = "Basic b2Q6dGVzdDEyMw=="; // od:test123
const API: &str = "Basic YXBpOnRlc3QxMjM="; // api:test123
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
        xml.contains("<Property Name=\"Born\" Type=\"Edm.Date\"/>"),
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
        j["value"],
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
        j["value"],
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
    assert_eq!(s, 204);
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
