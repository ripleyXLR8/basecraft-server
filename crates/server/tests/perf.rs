//! The database shared by server scripts and the Data API, kept in step
//! with every commit; and timings on a hosted file of 50 000 records:
//! Data API record read, edit and find, Perform Script on Server editing
//! one record, and a protocol read while a long server script runs.
//! Release:
//! `cargo test --release -p basecraft-server --test perf -- --ignored --nocapture`

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use basecraft_server::hosting::Host;
use basecraft_server::store::{Change, Found};
use basecraft_server::{Config, http, scripts, tls};
use fmp12::save::path_elem;
use fmp12::schema::DataType;
use fmp12::schema_edit::{Editor, FieldSpec};
use fmp12::scripts::{Calc, FieldRef, Script, Step, StepParams, id};
use fmp12::security::{self, Security};
use fmp12::write::Entry;
use serde_json::{Value as Json, json};

const RECORDS: usize = 50_000;
const TOUCH: u32 = 1;
const SPIN: u32 = 2;
const CREATE: u32 = 3;

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

fn some<T>(o: Option<T>) -> T {
    o.unwrap_or_else(|| panic!("missing"))
}

/// Field ids of the fixture's table.
struct Ids {
    table: u32,
    id: u32,
    name: u32,
    city: u32,
}

/// Contacts with Id, Name, City (indexed), Age, Notes and a stored
/// calculation, every field on the layout, `records` records ("Item 1"
/// is record 4), scripts Touch (sets Name of the current record to the
/// parameter) and Spin (loops parameter times), `fmrest` for Admin's set.
/// The large file is built once per temp folder.
fn fixture(records: usize, tag: &str) -> (PathBuf, Ids) {
    let (dir, fx) = common::build(tag);
    let path = dir.join("Test.fmp12");
    let cache = std::env::temp_dir().join(format!("bcsrv_perf_{records}_v5.fmp12"));
    let ids = Ids {
        table: fx.table,
        id: fx.id,
        name: fx.name,
        city: fx.city,
    };
    if let Some(b) = std::fs::read(&cache).ok().filter(|_| records == RECORDS) {
        ok(std::fs::write(&path, b));
        return (dir, ids);
    }
    let file = ok(fmp12::File::open(&path));
    let mut ed = ok(Editor::open(&file));
    ok(ed.add_field(fx.table, &FieldSpec::new("Age", DataType::Number)));
    ok(ed.add_field(fx.table, &FieldSpec::new("Notes", DataType::Text)));
    ok(ed.add_field(
        fx.table,
        &FieldSpec::calculated("Label", DataType::Text, "Name & \" \" & City"),
    ));
    let file = ok(fmp12::File::from_bytes(ok(ed.finish())));

    // Every field on the Contacts layout.
    let tables = ok(fmp12::schema::tables(&file));
    let t = some(tables.iter().find(|t| t.name == "Contacts"));
    let mut ls = ok(fmp12::layouts::layouts(&file));
    let l = some(ls.iter_mut().find(|l| l.name == "Contacts"));
    let body = some(l.parts.iter().find(|p| p.kind == 4).cloned());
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

    // Scripts.
    let names = ok(fmp12::calc::FileNames::load(&file));
    let calc = |s: &str| Some(Calc(ok(fmp12::calc::compile(s, 0, &names)).tokens));
    let to = ok(fmp12::graph::table_occurrences(&file))
        .iter()
        .find(|o| o.base_table == fx.table)
        .map_or(0, |o| o.id);
    let step = |id: u16, params: StepParams| {
        let mut s = Step::new(id);
        if params != StepParams::None {
            s.params = params;
        }
        s
    };
    let set_var = |n: &str, v: &str| {
        step(
            id::SET_VARIABLE,
            StepParams::SetVariable {
                name: n.into(),
                value: calc(v),
                repetition: None,
            },
        )
    };
    let exit = |c: &str| step(id::EXIT_SCRIPT, StepParams::ExitScript(calc(c)));
    let list = vec![
        Script {
            id: TOUCH,
            name: "Touch".into(),
            options: 8,
            steps: vec![
                step(
                    id::SET_FIELD,
                    StepParams::SetField {
                        field: Some(FieldRef {
                            to,
                            field: fx.name,
                            repetition: 1,
                        }),
                        value: calc("Get ( ScriptParameter )"),
                        repetition: None,
                    },
                ),
                step(id::COMMIT, StepParams::None),
                exit("Get ( RecordID )"),
            ],
        },
        Script {
            id: SPIN,
            name: "Spin".into(),
            options: 8,
            steps: vec![
                set_var("$i", "0"),
                step(id::LOOP, StepParams::None),
                set_var("$i", "$i + 1"),
                step(
                    id::EXIT_LOOP_IF,
                    StepParams::Condition(calc("$i >= GetAsNumber ( Get ( ScriptParameter ) )")),
                ),
                step(id::END_LOOP, StepParams::None),
                exit("$i"),
            ],
        },
        // A new record, then parameter turns of a loop before the commit.
        Script {
            id: CREATE,
            name: "Create".into(),
            options: 8,
            steps: vec![
                step(id::NEW_RECORD, StepParams::None),
                set_var("$i", "0"),
                step(id::LOOP, StepParams::None),
                set_var("$i", "$i + 1"),
                step(
                    id::EXIT_LOOP_IF,
                    StepParams::Condition(calc("$i >= GetAsNumber ( Get ( ScriptParameter ) )")),
                ),
                step(id::END_LOOP, StepParams::None),
                step(id::COMMIT, StepParams::None),
                exit("Get ( RecordID )"),
            ],
        },
    ];
    let file = ok(fmp12::File::from_bytes(ok(
        fmp12::scripts_save::save_scripts(&file, &list),
    )));

    // Records, saved by the engine as Manage Database and import do.
    let mut db = ok(engine::Database::load_as(&file, "Admin", "test123"));
    let tb = some(db.tables.iter_mut().find(|x| x.id == fx.table));
    tb.records.clear();
    let towns = ["London", "Paris", "Berlin", "Madrid", "Rome"];
    let (age, notes) = (named_in(tb, "Age"), named_in(tb, "Notes"));
    for i in 1..=records {
        let r = tb.new_record();
        let v = &mut tb.records[r].values;
        v.insert(fx.id, i.to_string());
        v.insert(fx.name, format!("Item {i}"));
        v.insert(fx.city, towns[i % 5].into());
        v.insert(age, (i % 90).to_string());
        v.insert(notes, format!("Some notes about record {i}"));
    }
    // Ids given by hand: the serial number moves on past them.
    if let Some(f) = tb.fields.iter_mut().find(|f| f.id == fx.id) {
        f.def.serial_next = (records + 1).to_string();
    }
    let file = ok(fmp12::File::from_bytes(ok(db.save(&file))));

    let sec = ok(Security::load(&file));
    let admin = ok(sec.login("Admin", "test123"));
    let full = admin.privileges().id;
    let mut new = sec.clone();
    for x in new.extended.iter_mut().filter(|x| x.keyword == "fmrest") {
        x.sets.insert(full);
    }
    let bytes = ok(security::save(&file, &admin, &new));
    if records == RECORDS {
        ok(std::fs::write(&cache, &bytes));
    }
    ok(std::fs::write(&path, bytes));
    (dir, ids)
}

fn named_in(t: &engine::Table, n: &str) -> u32 {
    some(t.field_by_name(n)).id
}

fn serve(host: Arc<Host>) -> SocketAddr {
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let (cert, _) = ok(tls::self_signed(vec!["localhost".into()]));
    let config = Arc::new(Config::new("test".into(), host));
    std::thread::spawn(move || http::serve(l, Arc::new(cert), config));
    addr
}

fn call(addr: SocketAddr, method: &str, path: &str, auth: &str, body: Option<Json>) -> Json {
    let mut s = ok(TcpStream::connect(addr));
    let b = body.map(|b| b.to_string()).unwrap_or_default();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: {auth}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        b.len()
    );
    ok(s.write_all(head.as_bytes()));
    ok(s.write_all(b.as_bytes()));
    let mut r = BufReader::new(s);
    let mut len = 0usize;
    loop {
        let mut h = String::new();
        ok(r.read_line(&mut h));
        if h.trim().is_empty() {
            break;
        }
        if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
            len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut out = vec![0; len];
    ok(r.read_exact(&mut out));
    ok(serde_json::from_slice(&out))
}

fn code(j: &Json) -> &str {
    j["messages"][0]["code"].as_str().unwrap_or("?")
}

/// A record's uploaded entries, as FileMaker Pro sends them in a commit.
fn upload(table: u32, id: u32, fields: &[(u32, &str)]) -> Vec<Entry> {
    let rec = vec![path_elem(table), vec![5], path_elem(id)];
    let mut out = vec![Entry {
        path: rec.clone(),
        item: vec![0x80],
    }];
    for (f, v) in fields {
        out.extend(fmp12::save::value_entries(&rec, *f, v));
    }
    out
}

fn ms(d: Duration) -> String {
    format!("{:.1} ms", d.as_secs_f64() * 1000.0)
}

fn time<T>(label: &str, f: impl FnOnce() -> T) -> (T, Duration) {
    let t = Instant::now();
    let out = f();
    let d = t.elapsed();
    eprintln!("PERF {label}: {}", ms(d));
    (out, d)
}

fn psos(host: &Host, script: u32, parameter: &str) -> scripts::Ran {
    let req = scripts::Request {
        wait: true,
        script,
        parameter: parameter.into(),
    };
    scripts::run(&host.files[0], 1, "Admin", "test123", &req)
}

#[test]
#[ignore = "timings on a 50 000-record file; run in release"]
fn fifty_thousand_records() {
    let (dir, ids) = fixture(RECORDS, "perf");
    let host = Arc::new(ok(Host::open_dir(&dir, || 0x1234_5678)));
    let addr = serve(host.clone());
    const DB: &str = "/fmi/data/vLatest/databases/Test";
    let basic = "Basic QWRtaW46dGVzdDEyMw=="; // Admin:test123
    let j = call(
        addr,
        "POST",
        &format!("{DB}/sessions"),
        basic,
        Some(json!({})),
    );
    let auth = format!("Bearer {}", j["response"]["token"].as_str().unwrap_or(""));
    let rec = |id: u32| format!("{DB}/layouts/Contacts/records/{id}");

    let (j, _) = time("data api GET record (first call)", || {
        call(addr, "GET", &rec(25_000), &auth, None)
    });
    assert_eq!(
        j["response"]["data"][0]["fieldData"]["Name"], "Item 24997",
        "{j}"
    );
    for i in 0..3 {
        let (j, _) = time("data api GET record", || {
            call(addr, "GET", &rec(25_001 + i), &auth, None)
        });
        assert_eq!(code(&j), "0");
    }
    for i in 0..3 {
        let (j, _) = time("data api PATCH record", || {
            call(
                addr,
                "PATCH",
                &rec(30_000 + i),
                &auth,
                Some(json!({"fieldData": {"Name": format!("Patched {i}")}})),
            )
        });
        assert_eq!(code(&j), "0", "{j}");
    }
    let (j, _) = time("data api GET patched record", || {
        call(addr, "GET", &rec(30_002), &auth, None)
    });
    assert_eq!(j["response"]["data"][0]["fieldData"]["Name"], "Patched 2");
    assert_eq!(
        j["response"]["data"][0]["fieldData"]["Label"],
        "Patched 2 Rome"
    );
    for _ in 0..2 {
        let (j, _) = time("data api _find", || {
            call(
                addr,
                "POST",
                &format!("{DB}/layouts/Contacts/_find"),
                &auth,
                Some(json!({"query": [{"Name": "==Item 42424"}]})), // record 42427
            )
        });
        assert_eq!(j["response"]["dataInfo"]["foundCount"], 1, "{j}");
    }

    // A protocol commit, then the Data API sees it.
    let tp = path_elem(ids.table);
    time("protocol commit", || {
        let mut st = ok(host.files[0].store.lock());
        let up = upload(
            ids.table,
            40_000,
            &[(ids.name, "From Pro"), (ids.city, "Oslo")],
        );
        ok(st.commit(
            &up,
            &[Change {
                table: tp.clone(),
                record: 40_000,
                delete: false,
            }],
        ));
    });
    let (j, _) = time("data api GET after a protocol commit", || {
        call(addr, "GET", &rec(40_000), &auth, None)
    });
    assert_eq!(j["response"]["data"][0]["fieldData"]["Name"], "From Pro");
    let (j, _) = time("data api PATCH after a protocol commit", || {
        call(
            addr,
            "PATCH",
            &rec(40_001),
            &auth,
            Some(json!({"fieldData": {"Name": "After Pro"}})),
        )
    });
    assert_eq!(code(&j), "0", "{j}");

    for i in 0..3 {
        let (ran, _) = time("PSoS editing one record", || {
            psos(&host, TOUCH, &format!("Server {i}"))
        });
        assert_eq!((ran.error, ran.changes.len()), (0, 1), "{:?}", ran.error);
    }

    // A long server script; a protocol read from another session meanwhile.
    let (ran, _) = time("PSoS Spin 20000", || psos(&host, SPIN, "20000"));
    assert_eq!(ran.result, "20000");
    let waited = read_during_script(&host, ids.table, "20000");
    eprintln!(
        "PERF protocol read during a long server script: {}",
        ms(waited)
    );
    remove(&dir);
}

/// Reads a record as the protocol does while server script Spin runs;
/// how long the read took.
fn read_during_script(host: &Arc<Host>, table: u32, spins: &str) -> Duration {
    let worker = {
        let (host, spins) = (host.clone(), spins.to_string());
        std::thread::spawn(move || psos(&host, SPIN, &spins))
    };
    // The script holds the shared database while it runs.
    while host.files[0].db.try_lock().is_ok() && !worker.is_finished() {
        std::thread::yield_now();
    }
    let key = vec![path_elem(table), vec![5], path_elem(12)];
    let t = Instant::now();
    let found = some(host.files[0].store.lock().ok()).download(&key);
    let waited = t.elapsed();
    assert!(matches!(found, Found::Node(..)));
    assert!(!worker.is_finished(), "the read waited for the script");
    assert_eq!(ok(worker.join()).error, 0);
    waited
}

/// The shared database follows the commits of every path; a server
/// script leaves a record another session holds alone (301), does not
/// reuse a record id handed to a client, moves serial numbers on, and
/// does not hold the store while it runs.
#[test]
fn shared_database_in_step() {
    let (dir, ids) = fixture(200, "shared");
    let host = Arc::new(ok(Host::open_dir(&dir, || 0x1234_5678)));
    let addr = serve(host.clone());
    const DB: &str = "/fmi/data/vLatest/databases/Test";
    let basic = "Basic QWRtaW46dGVzdDEyMw=="; // Admin:test123
    let j = call(
        addr,
        "POST",
        &format!("{DB}/sessions"),
        basic,
        Some(json!({})),
    );
    let auth = format!("Bearer {}", j["response"]["token"].as_str().unwrap_or(""));
    let rec = |id: u32| format!("{DB}/layouts/Contacts/records/{id}");
    let get = |id: u32| call(addr, "GET", &rec(id), &auth, None)["response"]["data"][0].clone();
    let disk = || {
        let f = ok(fmp12::File::open(dir.join("Test.fmp12")));
        let db = ok(engine::Database::load_as(&f, "Admin", "test123"));
        let t = some(db.tables.into_iter().find(|t| t.id == ids.table));
        move |id: u32| some(t.records.iter().find(|r| r.id == id).cloned())
    };
    let store = || some(host.files[0].store.lock().ok());
    let tp = path_elem(ids.table);

    // A Data API edit: written as a client's commit, with the stored
    // calculation and the modification count.
    assert_eq!(get(10)["fieldData"]["Name"], "Item 7");
    let j = call(
        addr,
        "PATCH",
        &rec(10),
        &auth,
        Some(json!({"fieldData": {"Name": "P"}})),
    );
    assert_eq!(
        (code(&j), &j["response"]["modId"]),
        ("0", &json!("1")),
        "{j}"
    );
    assert_eq!(get(10)["fieldData"]["Label"], "P Berlin");
    let r = disk()(10);
    assert_eq!(r.values.get(&ids.name).map(String::as_str), Some("P"));
    assert_eq!(r.modifications, 1);
    assert!(r.values.values().any(|v| v == "P Berlin"), "{r:?}");

    // A client's commit is seen at once.
    let up = upload(ids.table, 20, &[(ids.name, "Pro"), (ids.city, "Oslo")]);
    let change = Change {
        table: tp.clone(),
        record: 20,
        delete: false,
    };
    ok(store().commit(&up, &[change]));
    assert_eq!(get(20)["fieldData"]["Name"], "Pro");

    // A server script on a record another session holds: 301, nothing
    // saved or kept. Touch edits the first record (4).
    let key = vec![tp.clone(), vec![5], path_elem(4)];
    store().locks.insert(key.clone(), (999, 1));
    let ran = psos(&host, TOUCH, "Locked");
    assert_eq!((ran.error, ran.changes.len()), (301, 0));
    assert_eq!(get(4)["fieldData"]["Name"], "Item 1");
    store().locks.remove(&key);
    let ran = psos(&host, TOUCH, "Free");
    assert_eq!((ran.error, ran.changes.len()), (0, 1));
    assert_eq!(get(4)["fieldData"]["Name"], "Free");
    assert_eq!(
        disk()(4).values.get(&ids.name).map(String::as_str),
        Some("Free")
    );

    // A record id handed to a client is not reused; the serial number
    // moves on past the new record's.
    let held = store().new_record_id(&tp);
    let j = call(
        addr,
        "POST",
        &format!("{DB}/layouts/Contacts/records"),
        &auth,
        Some(json!({"fieldData": {"Name": "Api"}})),
    );
    let made: u32 = j["response"]["recordId"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    assert!(made > held, "{made} {held}");
    assert_eq!(get(made)["fieldData"]["Id"], 201);
    assert_eq!(ok(store().next_serial(&tp, ids.id)), "202");
    // The serial the client took is not given again.
    let j = call(
        addr,
        "POST",
        &format!("{DB}/layouts/Contacts/records"),
        &auth,
        Some(json!({"fieldData": {"Name": "Api 2"}})),
    );
    let made: u32 = j["response"]["recordId"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    assert_eq!(get(made)["fieldData"]["Id"], 203);

    // A Data API error after the record was made leaves nothing behind.
    let total = |j: &Json| j["response"]["dataInfo"]["totalRecordCount"].clone();
    let count = total(&call(addr, "GET", &rec(11), &auth, None));
    let j = call(
        addr,
        "POST",
        &format!("{DB}/layouts/Contacts/records"),
        &auth,
        Some(json!({"fieldData": {"Name": "x", "Nope": "y"}})),
    );
    assert_eq!(code(&j), "102", "{j}");
    assert_eq!(total(&call(addr, "GET", &rec(11), &auth, None)), count);

    read_during_script(&host, ids.table, "1000");

    // A client takes a serial number while a script creating a record
    // runs: the script's record is not saved (301), no value repeats.
    let worker = {
        let host = host.clone();
        std::thread::spawn(move || psos(&host, CREATE, "3000"))
    };
    while host.files[0].db.try_lock().is_ok() && !worker.is_finished() {
        std::thread::yield_now();
    }
    // Past the script's start, where it reads what clients did so far.
    std::thread::sleep(Duration::from_millis(200));
    let taken = ok(store().next_serial(&tp, ids.id));
    assert!(!worker.is_finished(), "the script ended before the client");
    let ran = ok(worker.join());
    assert_eq!((ran.error, ran.changes.len()), (301, 0));
    let ran = psos(&host, CREATE, "1");
    assert_eq!((ran.error, ran.changes.len()), (0, 1));
    let f = ok(fmp12::File::open(dir.join("Test.fmp12")));
    let db = ok(engine::Database::load_as(&f, "Admin", "test123"));
    let t = some(db.tables.into_iter().find(|t| t.id == ids.table));
    let serials: Vec<&String> = t
        .records
        .iter()
        .filter_map(|r| r.values.get(&ids.id))
        .collect();
    let unique: std::collections::BTreeSet<_> = serials.iter().collect();
    assert_eq!(unique.len(), serials.len(), "a serial number repeats");
    assert!(
        !serials.contains(&&taken),
        "the client's {taken} was given again"
    );
    remove(&dir);
}

fn remove(dir: &Path) {
    let _ = std::fs::remove_dir_all(dir);
}
