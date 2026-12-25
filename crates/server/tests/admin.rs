//! API-03 (docs/admin/admin-api.md): the Admin API's login, refusals,
//! server and database calls, removal, schedules and the Data API switch.
//! Client disconnects are tested with a FileMaker Pro session in
//! tests/hosting.rs.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use basecraft_server::admin::Account;
use basecraft_server::hosting::{FileState, Host};
use basecraft_server::schedule::Scheduler;
use basecraft_server::{Config, http, tls};
use common::basic;
use serde_json::{Value as Json, json};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

const BASE: &str = "/fmi/admin/api/v2";

/// Status and body of one clear-HTTP request from 127.0.0.1.
fn call(addr: SocketAddr, method: &str, path: &str, auth: &str, body: Option<Json>) -> (u16, Json) {
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut s = ok(TcpStream::connect(addr));
    let head = format!(
        "{method} {BASE}{path} HTTP/1.1\r\nHost: x\r\nAuthorization: {auth}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    ok(s.write_all(head.as_bytes()));
    let mut r = BufReader::new(s);
    let mut line = String::new();
    ok(r.read_line(&mut line));
    let status = line
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    let mut len = 0;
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
    let mut b = vec![0; len];
    ok(r.read_exact(&mut b));
    (status, serde_json::from_slice(&b).unwrap_or(Json::Null))
}

fn code(j: &Json) -> &str {
    j["messages"][0]["code"].as_str().unwrap_or("?")
}

/// "Basic admin:correct horse" (base64).
const GOOD: &str = "Basic YWRtaW46Y29ycmVjdCBob3JzZQ==";
/// "Basic admin:wrong"
const WRONG: &str = "Basic YWRtaW46d3Jvbmc=";

struct T {
    addr: SocketAddr,
    config: Arc<Config>,
    dir: std::path::PathBuf,
}

fn start(tag: &str, idle: Duration) -> T {
    let (dir, _) = common::build(tag);
    let host = Arc::new(ok(Host::open_dir(&dir, basecraft_server::random_u64)));
    let acct = dir.with_extension("admin.json");
    ok(Account::save(&acct, "admin", "correct horse", 1000));
    let text = ok(std::fs::read_to_string(&acct));
    assert!(!text.contains("correct horse"), "no plain password on disk");
    let sched = dir.with_extension("schedules.json");
    ok(std::fs::write(
        &sched,
        r#"{"schedules": [{"name": "Hand", "at": "01:00", "backup": {"keep": 2}}]}"#,
    ));
    let mut c = Config::new("test-host".into(), host.clone());
    c.admin = Some(ok(Account::load(&acct)));
    c.admin_api.idle = idle;
    let certs = dir.with_extension("certs");
    let _ = std::fs::remove_dir_all(&certs);
    c.certs = Some(ok(basecraft_server::certs::Certs::open(
        Some(certs),
        None,
        vec!["self.local".into()],
    )));
    let backups = dir.with_extension("backups");
    let s = Arc::new(Scheduler::new(host, Some(sched), Some(backups)));
    s.reload();
    c.scheduler = Some(s);
    let config = Arc::new(c);
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let addr = ok(l.local_addr());
    let (cert, _) = ok(tls::self_signed(vec!["localhost".into()]));
    let c2 = config.clone();
    std::thread::spawn(move || http::serve(l, Arc::new(cert), c2));
    T { addr, config, dir }
}

fn login(t: &T) -> String {
    let (st, j) = call(t.addr, "POST", "/user/auth", GOOD, None);
    assert_eq!((st, code(&j)), (200, "0"), "{j}");
    format!(
        "Bearer {}",
        j["response"]["token"].as_str().unwrap_or_default()
    )
}

#[test]
fn login_refusals_and_expiry() {
    let t = start("api03-auth", Duration::from_millis(400));
    // No or wrong credentials.
    assert_eq!(call(t.addr, "POST", "/user/auth", "", None).0, 401);
    let (st, j) = call(t.addr, "POST", "/user/auth", WRONG, None);
    assert_eq!((st, code(&j)), (401, "212"));
    assert_eq!(
        call(
            t.addr,
            "POST",
            "/user/auth",
            "Basic Ym9iOmNvcnJlY3QgaG9yc2U=",
            None
        )
        .0,
        401
    );
    // No, bad token.
    let (st, j) = call(t.addr, "GET", "/server/status", "", None);
    assert_eq!((st, code(&j)), (401, "952"));
    assert_eq!(
        call(t.addr, "GET", "/databases", "Bearer nope", None).0,
        401
    );
    // A token works, and each use keeps it alive.
    let tok = login(&t);
    for _ in 0..3 {
        std::thread::sleep(Duration::from_millis(200));
        let (st, j) = call(t.addr, "GET", "/server/status", &tok, None);
        assert_eq!(
            (st, j["response"]["status"].as_str()),
            (200, Some("RUNNING"))
        );
    }
    // Unused past its idle time: refused.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(call(t.addr, "GET", "/server/status", &tok, None).0, 401);
    // Logged out: refused.
    let tok = login(&t);
    let raw = tok.trim_start_matches("Bearer ");
    assert_eq!(
        call(t.addr, "DELETE", &format!("/user/auth/{raw}"), "", None).0,
        200
    );
    assert_eq!(call(t.addr, "GET", "/server/status", &tok, None).0, 401);
    assert_eq!(
        call(t.addr, "DELETE", &format!("/user/auth/{raw}"), "", None).0,
        401
    );
    // Licences and the rest: not supported.
    let tok = login(&t);
    assert_eq!(call(t.addr, "GET", "/license/info", &tok, None).0, 501);
    let _ = std::fs::remove_dir_all(&t.dir);
}

#[test]
fn server_and_database_calls() {
    let t = start("api03-db", Duration::from_secs(60));
    let tok = login(&t);
    let (st, j) = call(t.addr, "GET", "/server/metadata", &tok, None);
    assert_eq!(
        (st, j["response"]["serverName"].as_str()),
        (200, Some("test-host"))
    );
    let (_, j) = call(t.addr, "GET", "/server/config/general", &tok, None);
    assert_eq!(j["response"]["useSchedules"], true);
    assert_eq!(
        call(t.addr, "GET", "/server/config/security", &tok, None).0,
        200
    );

    let (_, j) = call(t.addr, "GET", "/databases", &tok, None);
    let r = &j["response"];
    assert_eq!(
        (r["totalDBCount"].as_u64(), r["openDBCount"].as_u64()),
        (Some(1), Some(1))
    );
    let db = &r["databases"][0];
    assert_eq!(
        (db["filename"].as_str(), db["status"].as_str()),
        (Some("Test.fmp12"), Some("NORMAL"))
    );
    assert!(db["size"].as_u64().unwrap_or(0) > 0);
    let id = db["id"].as_str().unwrap_or_default().to_string();
    let f = &t.config.host.files[0];
    let patch = |status: &str| {
        call(
            t.addr,
            "PATCH",
            &format!("/databases/{id}"),
            &tok,
            Some(json!({"status": status, "messageText": "bye"})),
        )
    };
    assert_eq!(
        patch("PAUSED").1["response"]["database"]["status"],
        "PAUSED"
    );
    assert_eq!(f.state(), FileState::Paused);
    assert_eq!(patch("PAUSED").0, 409);
    assert_eq!(patch("RESUMED").0, 200);
    assert_eq!(f.state(), FileState::Open);
    assert_eq!(patch("FLUSHED").0, 200);
    assert_eq!(patch("PRESNAPSHOT").0, 400);
    assert_eq!(
        call(
            t.addr,
            "PATCH",
            "/databases/99",
            &tok,
            Some(json!({"status": "CLOSED"}))
        )
        .0,
        404
    );
    // Removal needs a closed file.
    assert_eq!(
        call(t.addr, "DELETE", &format!("/databases/{id}"), &tok, None).0,
        409
    );
    // All files: closed, then the server stopped and started again.
    let (st, j) = call(
        t.addr,
        "PATCH",
        "/databases",
        &tok,
        Some(json!({"status": "CLOSED"})),
    );
    assert_eq!(
        (st, j["response"]["databases"][0]["status"].as_str()),
        (200, Some("CLOSED"))
    );
    let (_, j) = call(
        t.addr,
        "PATCH",
        "/server/status",
        &tok,
        Some(json!({"status": "STOPPED"})),
    );
    assert_eq!(j["response"]["status"], "STOPPED");
    assert_eq!(patch("OPENED").0, 409);
    call(
        t.addr,
        "PATCH",
        "/server/status",
        &tok,
        Some(json!({"status": "RUNNING"})),
    );
    assert_eq!(f.state(), FileState::Open);
    assert_eq!(patch("CLOSED").0, 200);

    // Removed: moved into Removed_by_admin inside the database folder,
    // then gone from the list; a second copy of the name gets a new name.
    let (st, j) = call(t.addr, "DELETE", &format!("/databases/{id}"), &tok, None);
    assert_eq!(
        (st, j["response"]["database"]["filename"].as_str()),
        (200, Some("Test.fmp12"))
    );
    assert!(!t.dir.join("Test.fmp12").exists());
    assert!(t.dir.join("Removed_by_admin").join("Test.fmp12").is_file());
    let (_, j) = call(t.addr, "GET", "/databases", &tok, None);
    assert_eq!(j["response"]["totalDBCount"], 0);
    assert_eq!(patch("OPENED").0, 404);
    let _ = std::fs::remove_dir_all(&t.dir);
}

#[test]
fn data_api_switch() {
    let t = start("api03-fmdapi", Duration::from_secs(60));
    let tok = login(&t);
    let product = |addr| {
        let mut s = ok(TcpStream::connect(addr));
        ok(s.write_all(b"GET /fmi/data/vLatest/productInfo HTTP/1.1\r\nHost: x\r\n\r\n"));
        let mut line = String::new();
        ok(BufReader::new(s).read_line(&mut line));
        line
    };
    assert!(product(t.addr).contains(" 200 "));
    let (st, j) = call(
        t.addr,
        "PATCH",
        "/fmdapi/config",
        &tok,
        Some(json!({"enabled": false})),
    );
    assert_eq!((st, j["response"]["enabled"].as_bool()), (200, Some(false)));
    assert!(product(t.addr).contains(" 503 "));
    assert_eq!(
        call(t.addr, "GET", "/fmdapi/config", &tok, None).1["response"]["enabled"],
        false
    );
    call(
        t.addr,
        "PATCH",
        "/fmdapi/config",
        &tok,
        Some(json!({"enabled": true})),
    );
    assert!(product(t.addr).contains(" 200 "));
    let _ = std::fs::remove_dir_all(&t.dir);
}

/// The schedule file stays the only store: each call reads it, each
/// change is written to it and the scheduler reads it again.
/// A schedule the server refuses, written by an earlier version, keeps
/// neither the others from loading nor the API from changing them.
#[test]
fn wrong_schedule_leaves_the_others() {
    let t = start("api03-wrong", Duration::from_secs(60));
    let file = t.dir.with_extension("schedules.json");
    ok(std::fs::write(
        &file,
        r#"{"schedules": [
            {"id": 1, "name": "Old", "every_days": 3, "backup": {"keep": 2}},
            {"id": 2, "name": "Hand", "at": "01:00", "backup": {"keep": 2}}]}"#,
    ));
    let names = |l: &[basecraft_server::schedule::Schedule]| -> Vec<String> {
        l.iter().map(|s| s.name.clone()).collect()
    };
    // What the server does at its start.
    let l = ok(basecraft_server::schedule::load(&file));
    assert_eq!(names(&l), ["Hand"]);
    let tok = login(&t);
    let patch =
        |id: u32, b: Json| call(t.addr, "PATCH", &format!("/schedules/{id}"), &tok, Some(b));
    let (st, j) = patch(2, json!({"name": "Renamed"}));
    assert_eq!(st, 200, "{j}");
    let s = t
        .config
        .scheduler
        .as_ref()
        .unwrap_or_else(|| panic!("none"));
    assert_eq!(names(&ok(s.schedules.lock())), ["Renamed"]);
    // The wrong one itself: refused until it is right.
    assert_eq!(patch(1, json!({"enabled": true})).0, 400);
    let right =
        json!({"everyndaysType": {"startTimeStamp": "2026-12-01T08:00:00", "dailyDays": 3}});
    assert_eq!(patch(1, right).0, 200);
    assert_eq!(names(&ok(s.schedules.lock())), ["Old", "Renamed"]);
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_dir_all(&t.dir);
}

#[test]
fn schedules_round_trip_through_the_file() {
    let t = start("api03-sched", Duration::from_secs(60));
    let file = t.dir.with_extension("schedules.json");
    let tok = login(&t);
    let (st, j) = call(t.addr, "GET", "/schedules", &tok, None);
    assert_eq!(st, 200);
    let hand = &j["response"]["schedules"][0];
    assert_eq!(
        (hand["name"].as_str(), hand["id"].as_str()),
        (Some("Hand"), Some("1"))
    );
    assert_eq!(hand["backupType"]["maxBackups"], 2);

    // A script schedule: the password goes to the file, never back out.
    let (st, j) = call(
        t.addr,
        "POST",
        "/schedules/filemakerscript",
        &tok,
        Some(json!({
            "name": "Clean", "enabled": false,
            "weeklyType": {"daysOfTheWeek": ["MON", "WED"], "startTimeStamp": "2026-12-04T02:30:00"},
            "filemakerScriptType": {"resource": "Test", "fmScriptName": "Clean",
                "fmScriptAccount": "Admin", "fmScriptPassword": "test123", "timeout": 5, "autoAbort": true},
        })),
    );
    assert_eq!(st, 200, "{j}");
    assert_eq!(j["response"]["schedule"]["id"], "2");
    assert_eq!(
        j["response"]["schedule"]["filemakerScriptType"]["timeout"],
        5
    );
    assert!(!j.to_string().contains("test123"));
    let on_disk: Json = ok(serde_json::from_str(&ok(std::fs::read_to_string(&file))));
    let s = &on_disk["schedules"][1];
    assert_eq!(
        (s["at"].as_str(), s["script"]["password"].as_str()),
        (Some("02:30"), Some("test123"))
    );
    assert_eq!(s["days"], json!(["MON", "WED"]));
    let loaded = |t: &T| {
        t.config
            .scheduler
            .as_ref()
            .and_then(|s| {
                s.schedules.lock().ok().map(|l| {
                    l.iter()
                        .map(|s| (s.name.clone(), s.enabled))
                        .collect::<Vec<_>>()
                })
            })
            .unwrap_or_default()
    };
    assert_eq!(
        loaded(&t),
        [("Hand".to_string(), true), ("Clean".to_string(), false)]
    );

    // A backup schedule, enabled then disabled, then run now.
    let (st, j) = call(
        t.addr,
        "POST",
        "/schedules/backup",
        &tok,
        Some(
            json!({"name": "Nightly", "everyndaysType": {"startTimeStamp": "2026-12-04T23:00:00", "dailyDays": 1},
            "backupType": {"resourceType": "ALL_DB", "maxBackups": 3, "backupTarget": ""}}),
        ),
    );
    assert_eq!(st, 200, "{j}");
    let (st, _) = call(
        t.addr,
        "PATCH",
        "/schedules/3",
        &tok,
        Some(json!({"enabled": false})),
    );
    assert_eq!(st, 200);
    assert_eq!(loaded(&t)[2], ("Nightly".to_string(), false));
    let (st, j) = call(
        t.addr,
        "PATCH",
        "/schedules/3",
        &tok,
        Some(json!({"status": "RUNNING"})),
    );
    assert_eq!(st, 200);
    // Answered at once; the run goes on by itself.
    assert_eq!(j["response"]["schedule"]["status"], "RUNNING");
    for _ in 0..500 {
        let (_, j) = call(t.addr, "GET", "/schedules/3", &tok, None);
        if j["response"]["schedule"]["status"] == "IDLE" {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let backups = t.dir.with_extension("backups");
    assert!(
        ok(std::fs::read_dir(&backups)).count() > 0,
        "the backup ran"
    );

    // What the scheduler would refuse is refused, and the file stays.
    let before = ok(std::fs::read_to_string(&file));
    let (st, _) = call(
        t.addr,
        "POST",
        "/schedules/backup",
        &tok,
        Some(json!({"name": "../escape", "backupType": {}})),
    );
    assert_eq!(st, 400);
    let (st, _) = call(
        t.addr,
        "PATCH",
        "/schedules/3",
        &tok,
        Some(json!({"name": "Hand"})),
    );
    assert_eq!(st, 400);
    assert_eq!(ok(std::fs::read_to_string(&file)), before);

    // The other kinds: verify, message, a system script; a duplicate.
    for (kind, body) in [
        (
            "verify",
            json!({"name": "Check", "onceType": {"startTimeStamp": "2027-01-02T03:04:00"},
            "verifyType": {"resourceType": "SINGLE_DB", "resource": "Test"}}),
        ),
        (
            "message",
            json!({"name": "Notice", "messageType": {"resourceType": "ALL_DB", "messageText": "Closing"}}),
        ),
        (
            "systemscript",
            json!({"name": "Tidy", "systemScriptType": {"osScript": "tidy.sh", "osScriptParam": "-q"}}),
        ),
    ] {
        let (st, j) = call(
            t.addr,
            "POST",
            &format!("/schedules/{kind}"),
            &tok,
            Some(body),
        );
        assert_eq!(st, 200, "{kind}: {j}");
    }
    let (_, j) = call(t.addr, "GET", "/schedules", &tok, None);
    let list = j["response"]["schedules"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let check = list
        .iter()
        .find(|s| s["name"] == "Check")
        .cloned()
        .unwrap_or_default();
    assert_eq!(check["onceType"]["startTimeStamp"], "2027-01-02T03:04:00");
    assert_eq!(check["verifyType"]["resourceType"], "SINGLE_DB");
    let id = check["id"].as_str().unwrap_or_default().to_string();
    let (st, _) = call(
        t.addr,
        "PATCH",
        &format!("/schedules/{id}"),
        &tok,
        Some(json!({"status": "RUNNING"})),
    );
    assert_eq!(st, 200, "verify ran");
    let (st, j) = call(
        t.addr,
        "POST",
        &format!("/schedules?source={id}"),
        &tok,
        None,
    );
    assert_eq!(
        (st, j["response"]["schedule"]["name"].as_str()),
        (200, Some("Check copy")),
        "{j}"
    );
    // A script sequence (HOST-03): FileMaker Server's full paths keep
    // their file name; the password is never shown.
    assert_eq!(
        call(
            t.addr,
            "POST",
            "/schedules/scriptsequence",
            &tok,
            Some(json!({"name": "Seq", "scriptSequenceType": {"resource": "file:Test.fmp12"}}))
        )
        .0,
        400,
        "neither osScript nor osScript2"
    );
    assert_eq!(
        call(
            t.addr,
            "POST",
            "/schedules/scriptsequence",
            &tok,
            Some(json!({"name": "Seq"}))
        )
        .0,
        400,
        "no scriptSequenceType"
    );
    let (st, j) = call(
        t.addr,
        "POST",
        "/schedules/scriptsequence",
        &tok,
        Some(json!({"name": "Seq", "scriptSequenceType": {
            "resource": "file:Test.fmp12", "fmScriptName": "Add", "fmScriptAccount": "Admin",
            "fmScriptPassword": "test123",
            "osScript": "filelinux:/opt/FileMaker/FileMaker Server/Data/Scripts/pre.sh",
            "osScriptParam": "-a", "timeout": 3, "autoAbort": true}})),
    );
    assert_eq!(st, 200, "{j}");
    let q = &j["response"]["schedule"]["scriptSequenceType"];
    assert_eq!(
        (
            q["resource"].as_str(),
            q["osScript"].as_str(),
            q["osScript2"].as_str()
        ),
        (Some("Test.fmp12"), Some("pre.sh"), Some(""))
    );
    assert!(q["fmScriptPassword"].is_null() && !j.to_string().contains("test123"));
    assert!(ok(std::fs::read_to_string(&file)).contains("\"pre_script\": \"pre.sh\""));
    let (st, j) = call(
        t.addr,
        "POST",
        "/schedules/scriptsequence",
        &tok,
        Some(
            json!({"name": "Seq3", "weeklyType": {"daysOfTheWeek": ["MON"], "startTimeStamp": "2027-01-04T02:00:00"},
            "scriptSequenceType": {"resource": "Test", "fmScriptName": "Nightly", "fmScriptAccount": "Admin",
                "fmScriptPassword": "test123", "osScript": "before.sh", "osScriptParam": "-v",
                "osScript2": "after.sh", "timeout": 5, "autoAbort": true}}),
        ),
    );
    assert_eq!(st, 200, "{j}");
    let q = &j["response"]["schedule"]["scriptSequenceType"];
    assert_eq!(
        (
            &q["fmScriptName"],
            &q["osScript"],
            &q["osScriptParam"],
            &q["osScript2"],
            &q["timeout"]
        ),
        (
            &json!("Nightly"),
            &json!("before.sh"),
            &json!("-v"),
            &json!("after.sh"),
            &json!(5)
        ),
        "{j}"
    );
    assert!(q.get("fmScriptPassword").is_none(), "never returned");
    let (st, _) = call(
        t.addr,
        "POST",
        "/schedules/scriptsequence",
        &tok,
        Some(
            json!({"name": "Seq2", "scriptSequenceType": {"resource": "Test", "fmScriptName": "N",
            "fmScriptAccount": "Admin", "osScript": "x.sh",
            "runOSScriptsAsUser": {"osScriptAccount": "root"}}}),
        ),
    );
    assert_eq!(st, 400);
    assert_eq!(
        call(t.addr, "POST", "/schedules/nope", &tok, Some(json!({}))).0,
        404
    );

    // Deleted from the file.
    assert_eq!(call(t.addr, "DELETE", "/schedules/2", &tok, None).0, 200);
    assert_eq!(call(t.addr, "GET", "/schedules/2", &tok, None).0, 404);
    assert!(!ok(std::fs::read_to_string(&file)).contains("Clean"));
    assert_eq!(loaded(&t).len(), 8);
    let _ = std::fs::remove_dir_all(&t.dir);
    let _ = std::fs::remove_dir_all(&backups);
    let _ = std::fs::remove_file(&file);
}

/// HOST-02, HOST-03: a backup without an open file fails and leaves the
/// earlier runs alone; a failed run is told to the caller and kept in the
/// schedule's `lastError`.
#[test]
fn failed_runs_are_told_and_cost_no_backup() {
    let t = start("host03-failed", Duration::from_secs(60));
    let tok = login(&t);
    let body = json!({"backupType": {"maxBackups": 1}});
    assert_eq!(
        call(t.addr, "PATCH", "/schedules/1", &tok, Some(body)).0,
        200
    );
    let show = || call(t.addr, "GET", "/schedules/1", &tok, None).1["response"]["schedule"].clone();
    let s = show();
    assert_eq!((&s["status"], &s["lastError"]), (&json!("IDLE"), &json!(0)));
    assert!(s.get("lastRun").is_none(), "{s}");
    assert!(
        s["nextRun"]
            .as_str()
            .is_some_and(|n| n.ends_with("T01:00:00")),
        "{s}"
    );
    let run = || {
        call(
            t.addr,
            "PATCH",
            "/schedules/1",
            &tok,
            Some(json!({"status": "RUNNING"})),
        )
    };
    let (st, j) = run();
    assert_eq!(st, 200, "{j}");
    let s = show();
    assert_eq!(s["lastError"], 0);
    assert!(s["lastRun"].as_str().is_some_and(|l| l.len() == 19), "{s}");
    let backups = t.dir.with_extension("backups");
    let runs = || {
        let mut v: Vec<_> = ok(std::fs::read_dir(&backups))
            .flatten()
            .map(|e| e.path())
            .collect();
        v.sort();
        v
    };
    let before = runs();
    assert_eq!(before.len(), 1);
    call(
        t.addr,
        "PATCH",
        "/server/status",
        &tok,
        Some(json!({"status": "STOPPED"})),
    );
    let (st, j) = run();
    assert_eq!((st, code(&j)), (500, "3"), "{j}");
    assert_eq!(runs(), before, "the good backup stays, no empty folder");
    assert!(before[0].join("Test.fmp12").is_file());
    assert_eq!(show()["lastError"], -1);
    let _ = std::fs::remove_dir_all(&t.dir);
    let _ = std::fs::remove_dir_all(&backups);
}

/// HOST-03: while a schedule started by hand runs, the schedule calls
/// still answer, and show it running.
#[test]
fn schedules_answer_during_a_run() {
    let t = start("host03-busy", Duration::from_secs(60));
    let tok = login(&t);
    // Held: the backup waits, as a long one would.
    let hold = t.config.host.backup_lock.lock();
    let (addr, tok2) = (t.addr, tok.clone());
    let run = std::thread::spawn(move || {
        let body = json!({"status": "RUNNING"});
        call(addr, "PATCH", "/schedules/1", &tok2, Some(body)).0
    });
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        loop {
            let (_, j) = call(addr, "GET", "/schedules", &tok, None);
            if j["response"]["schedules"][0]["status"] == "RUNNING" {
                let _ = tx.send(());
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let answered = rx.recv_timeout(Duration::from_secs(20));
    drop(hold);
    assert!(answered.is_ok(), "GET /schedules waited for the run");
    assert_eq!(ok(run.join().map_err(|_| "run")), 200);
    let _ = std::fs::remove_dir_all(&t.dir);
    let _ = std::fs::remove_dir_all(t.dir.with_extension("backups"));
}

/// API-03: a backup folder in FileMaker's path form backs up there; a
/// relative one, and a repetition that ends before it starts, are refused.
#[test]
fn schedule_folders_and_times_are_checked() {
    let t = start("api03-target", Duration::from_secs(60));
    let tok = login(&t);
    let to = t.dir.with_extension("target");
    let plain = to.display().to_string().replace('\\', "/");
    let form = if cfg!(windows) {
        format!("filewin:/{plain}/")
    } else {
        format!("filelinux:{plain}/")
    };
    let edit = |b: Json| call(t.addr, "PATCH", "/schedules/1", &tok, Some(b));
    let target = |to: &str| json!({"backupType": {"backupTarget": to}});
    assert_eq!(edit(target(&form)).0, 200);
    let (st, j) = edit(json!({"status": "RUNNING"}));
    assert_eq!(st, 200, "{j}");
    assert_eq!(ok(std::fs::read_dir(&to)).count(), 1);
    assert_eq!(edit(target("Backups/here")).0, 400);
    let (st, j) = call(
        t.addr,
        "POST",
        "/server/backup",
        &tok,
        Some(json!({"folder": form})),
    );
    assert_eq!(st, 200, "{j}");
    assert_eq!(ok(std::fs::read_dir(&to)).count(), 2);

    let until = |end: &str| {
        json!({"everyndaysType": {"startTimeStamp": "2026-12-04T22:00:00",
            "repeatTask": {"repeatFrequency": 60, "repeatInterval": "MINUTES", "endTime": end}}})
    };
    assert_eq!(edit(until("06:00:00")).0, 400);
    assert_eq!(edit(until("soon")).0, 400);
    assert_eq!(edit(until("23:00:00")).0, 200);
    let _ = std::fs::remove_dir_all(&t.dir);
    let _ = std::fs::remove_dir_all(&to);
}

/// Settings, a message to a client, download and upload.
#[test]
fn settings_messages_download_upload() {
    let t = start("api03-more", Duration::from_secs(60));
    let tok = login(&t);
    let (st, j) = call(
        t.addr,
        "PATCH",
        "/server/config/general",
        &tok,
        Some(json!({"maxProConnections": 3, "useSchedules": false, "cacheSize": 1024})),
    );
    assert_eq!(st, 200, "{j}");
    let g = &j["response"];
    assert_eq!(
        (&g["maxProConnections"], &g["useSchedules"], &g["cacheSize"]),
        (&json!(3), &json!(false), &json!(1024))
    );
    let paused = |t: &T| {
        t.config
            .scheduler
            .as_ref()
            .is_some_and(|s| s.paused.load(std::sync::atomic::Ordering::Relaxed))
    };
    assert!(paused(&t));
    assert_eq!(
        t.config
            .host
            .max_clients
            .load(std::sync::atomic::Ordering::Relaxed),
        3
    );
    for bad in [
        json!({"maxFiles": 0}),
        json!({"maxProConnections": 2001}),
        json!({"useSchedules": "yes"}),
        json!({"nope": 1}),
    ] {
        let (st, _) = call(
            t.addr,
            "PATCH",
            "/server/config/general",
            &tok,
            Some(bad.clone()),
        );
        assert_eq!(st, 400, "{bad}");
    }
    call(
        t.addr,
        "PATCH",
        "/server/config/general",
        &tok,
        Some(json!({"useSchedules": true})),
    );
    assert!(!paused(&t));
    let (st, j) = call(
        t.addr,
        "PATCH",
        "/server/config/security",
        &tok,
        Some(json!({"requireSecureDB": true})),
    );
    assert_eq!((st, &j["response"]["requireSecureDB"]), (200, &json!(true)));
    assert_eq!(
        call(t.addr, "GET", "/server/config/security", &tok, None).1["response"]["requireSecureDB"],
        true
    );
    // SEC-01: guest and automatic login denied, applied at once.
    let (st, j) = call(
        t.addr,
        "PATCH",
        "/server/config/security",
        &tok,
        Some(json!({"denyGuestAndAutoLogin": true})),
    );
    assert_eq!(
        (st, &j["response"]["denyGuestAndAutoLogin"]),
        (200, &json!(true))
    );
    assert!(
        t.config
            .host
            .deny_guest
            .load(std::sync::atomic::Ordering::Relaxed)
    );

    // A message to a client that is not connected; an empty message.
    let (st, _) = call(
        t.addr,
        "POST",
        "/clients/77/message",
        &tok,
        Some(json!({"messageText": "hi"})),
    );
    assert_eq!(st, 404);
    let (st, _) = call(
        t.addr,
        "POST",
        "/clients/77/message",
        &tok,
        Some(json!({"messageText": ""})),
    );
    assert_eq!(st, 400);

    // Download: the file in a zip.
    let id = t.config.host.files[0].id;
    let mut s = ok(TcpStream::connect(t.addr));
    ok(s.write_all(
        format!("GET {BASE}/databases/{id} HTTP/1.1\r\nHost: x\r\nAuthorization: {tok}\r\n\r\n")
            .as_bytes(),
    ));
    let mut r = BufReader::new(s);
    let mut line = String::new();
    ok(r.read_line(&mut line));
    assert!(line.contains(" 200 "), "{line}");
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
    let mut zip = vec![0; len];
    ok(std::io::Read::read_exact(&mut r, &mut zip));
    let bytes = ok(std::fs::read(t.dir.join("Test.fmp12")));
    assert_eq!(&zip[..4], b"PK\x03\x04");
    assert_eq!(&zip[30 + "Test.fmp12".len()..][..bytes.len()], &bytes[..]);

    // Upload: a copy under a new name goes into the database folder.
    let boundary = "XbcsX";
    let form = |file_name: &str, open: &[u8]| {
        let mut body = Vec::new();
        for (name, file, data) in [
            ("uploadDest", None, &b""[..]),
            ("uploadFile", Some(file_name), &bytes[..]),
            ("openOnServer", None, open),
        ] {
            body.extend(
                format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"")
                    .as_bytes(),
            );
            if let Some(f) = file {
                body.extend(format!("; filename=\"{f}\"").as_bytes());
            }
            body.extend(b"\r\n\r\n");
            body.extend(data);
            body.extend(b"\r\n");
        }
        body.extend(format!("--{boundary}--\r\n").as_bytes());
        body
    };
    let body = form("Copy.fmp12", b"false");
    let send = |body: &[u8]| {
        let mut s = ok(TcpStream::connect(t.addr));
        ok(s.write_all(
            format!(
                "POST {BASE}/databases/upload HTTP/1.1\r\nHost: x\r\nAuthorization: {tok}\r\nContent-Type: multipart/form-data; boundary={boundary}\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .as_bytes(),
        ));
        ok(s.write_all(body));
        let mut line = String::new();
        ok(BufReader::new(s).read_line(&mut line));
        line
    };
    assert!(send(&body).contains(" 200 "));
    assert_eq!(ok(std::fs::read(t.dir.join("Copy.fmp12"))), bytes);
    assert!(send(&body).contains(" 409 "), "never over an existing file");
    // Hosted at once: closed, or open with openOnServer.
    assert!(send(&form("Open.fmp12", b"true")).contains(" 200 "));
    let (_, j) = call(t.addr, "GET", "/databases", &tok, None);
    let status = |name: &str| {
        j["response"]["databases"]
            .as_array()
            .and_then(|l| l.iter().find(|d| d["filename"] == name))
            .map(|d| d["status"].clone())
    };
    assert_eq!(status("Copy.fmp12"), Some(json!("CLOSED")), "{j}");
    assert_eq!(status("Open.fmp12"), Some(json!("NORMAL")), "{j}");
    // A hosted name in another case is refused, not taken for the upload.
    assert!(send(&form("open.fmp12", b"true")).contains(" 409 "));
    let _ = std::fs::remove_dir_all(&t.dir);
    let _ = std::fs::remove_file(t.dir.with_extension("schedules.json"));
}

/// SEC-05: repeated failed logins lock an administrator name out (214),
/// even with the right password; other names still log in. ADM-03:
/// refused logins, which anybody can send, do not fill `Event.log`.
#[test]
fn admin_lockout() {
    let t = start("sec05-lockout", Duration::from_secs(60));
    let logs_dir = t.dir.with_extension("logs");
    let _ = std::fs::remove_dir_all(&logs_dir);
    ok(basecraft_server::logs::init(&logs_dir, 1 << 20));
    for _ in 0..5 {
        let (st, j) = call(t.addr, "POST", "/user/auth", WRONG, None);
        assert_eq!((st, code(&j)), (401, "212"));
    }
    let (st, j) = call(t.addr, "POST", "/user/auth", GOOD, None);
    assert_eq!((st, code(&j)), (401, "214"));
    // Not the other names.
    let (st, j) = call(t.addr, "POST", "/user/auth", &basic("ops", "x"), None);
    assert_eq!((st, code(&j)), (401, "212"));
    let _ = std::fs::remove_dir_all(&t.dir);

    // A server of its own: refusals are counted per server.
    let t = start("sec05-flood", Duration::from_secs(60));
    let refuse = |name: &str| {
        let r = call(t.addr, "POST", "/user/auth", &basic(name, "x"), None);
        assert_eq!(r.0, 401);
    };
    let lines = |name: &str| {
        let ev = ok(std::fs::read_to_string(logs_dir.join("Event.log")));
        ev.lines().filter(|l| l.contains(name)).count()
    };
    // Five failures lock the name; the later attempts write nothing.
    (0..12).for_each(|_| refuse("mallory"));
    assert_eq!(lines("\"mallory\" from [127.0.0.1]"), 5);
    assert_eq!(lines("\"mallory\" from [127.0.0.1], locked out"), 1);
    // Nor does changing the name each time: ten lines a minute in all.
    (0..12).for_each(|i| refuse(&format!("flood{i}")));
    assert!(lines("\"flood") <= 5);
    let _ = std::fs::remove_dir_all(&t.dir);
    let _ = std::fs::remove_dir_all(&logs_dir);
}

/// SEC-05: administrator roles: created, listed and changed by the root
/// administrator, stored as hashes; a role logs in with its own name and
/// password and may only do what its privileges and home folder allow;
/// a deleted role's token lapses. The root administrator's name and
/// password change with the current ones.
#[test]
fn administrator_roles() {
    let t = start("sec05-roles", Duration::from_secs(60));
    let root = login(&t);
    let role = json!({"name": "ops", "password": "ops pass 1", "homeFolder": "",
                      "db_pri": true, "sched_backup_pri": true});
    let (st, j) = call(
        t.addr,
        "POST",
        "/server/adminrole",
        &root,
        Some(role.clone()),
    );
    assert_eq!(st, 200, "{j}");
    let r = &j["response"][0];
    assert_eq!(r["name"], "ops");
    assert_eq!(r["privileges"], json!(["DATABASE", "SCHEDULE_BACKUP"]));
    assert!(r.get("password").is_none());
    // Same name twice, short password: refused.
    assert_eq!(
        call(t.addr, "POST", "/server/adminrole", &root, Some(role)).0,
        400
    );
    let short = json!({"name": "x", "password": "short", "homeFolder": ""});
    assert_eq!(
        call(t.addr, "POST", "/server/adminrole", &root, Some(short)).0,
        400
    );
    let acct = t.dir.with_extension("admin.json");
    assert!(!ok(std::fs::read_to_string(&acct)).contains("ops pass 1"));
    let id = r["id"].clone();

    let (st, j) = call(
        t.addr,
        "POST",
        "/user/auth",
        &basic("ops", "ops pass 1"),
        None,
    );
    assert_eq!(st, 200);
    let ops = format!(
        "Bearer {}",
        j["response"]["token"].as_str().unwrap_or_default()
    );
    assert_eq!(call(t.addr, "GET", "/databases", &ops, None).0, 200);
    let (_, j) = call(t.addr, "GET", "/databases", &ops, None);
    let db = j["response"]["databases"][0]["id"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let close = json!({"status": "CLOSED"});
    let url = format!("/databases/{db}");
    assert_eq!(
        call(t.addr, "PATCH", &url, &ops, Some(close.clone())).0,
        200
    );
    let open = json!({"status": "OPENED"});
    assert_eq!(call(t.addr, "PATCH", &url, &ops, Some(open.clone())).0, 200);
    // Root only.
    let stop = json!({"status": "STOPPED"});
    assert_eq!(
        call(t.addr, "PATCH", "/server/status", &ops, Some(stop)).0,
        403
    );
    assert_eq!(call(t.addr, "GET", "/server/adminrole", &ops, None).0, 403);
    // Schedules: backup ones only.
    let script = json!({"name": "S", "filemakerScriptType": {"resource": "Test", "fmScriptName": "x", "fmScriptAccount": "Admin"}});
    assert_eq!(
        call(
            t.addr,
            "POST",
            "/schedules/filemakerscript",
            &ops,
            Some(script)
        )
        .0,
        403
    );
    let backup = json!({"name": "B", "startTimeStamp": "2026-12-09 03:00:00", "backupType": {"resourceType": "ALL_DB", "maxBackups": 1}});
    let (st, j) = call(t.addr, "POST", "/schedules/backup", &ops, Some(backup));
    assert_eq!(st, 200, "{j}");

    // A script-only role: no script sequence, which runs system programs.
    let scr = json!({"name": "scr", "password": "scr pass 1", "homeFolder": "",
                     "sched_script_pri": true});
    let (st, j) = call(t.addr, "POST", "/server/adminrole", &root, Some(scr));
    assert_eq!(st, 200, "{j}");
    let (_, j) = call(
        t.addr,
        "POST",
        "/user/auth",
        &basic("scr", "scr pass 1"),
        None,
    );
    let scr = format!(
        "Bearer {}",
        j["response"]["token"].as_str().unwrap_or_default()
    );
    let seq = json!({"name": "Seq", "scriptSequenceType": {
        "resource": "file:Test.fmp12", "fmScriptName": "Add", "fmScriptAccount": "Admin",
        "osScript": "tidy.sh"}});
    let (st, _) = call(
        t.addr,
        "POST",
        "/schedules/scriptsequence",
        &scr,
        Some(seq.clone()),
    );
    assert_eq!(st, 403);
    let (st, j) = call(
        t.addr,
        "POST",
        "/schedules/scriptsequence",
        &root,
        Some(seq),
    );
    assert_eq!(st, 200, "{j}");
    let seq_url = format!(
        "/schedules/{}",
        j["response"]["schedule"]["id"].as_str().unwrap_or_default()
    );
    let rename = json!({"name": "Mine"});
    assert_eq!(call(t.addr, "PATCH", &seq_url, &scr, Some(rename)).0, 403);
    assert_eq!(call(t.addr, "DELETE", &seq_url, &scr, None).0, 403);
    let del = json!({"names": ["scr"]});
    assert_eq!(
        call(t.addr, "DELETE", "/server/adminrole", &root, Some(del)).0,
        200
    );

    // Privilege taken away; a home folder elsewhere hides the files.
    let edit = json!({"id": id, "db_pri": false, "homeFolder": "filelinux:/elsewhere/"});
    assert_eq!(
        call(t.addr, "PATCH", "/server/adminrole", &root, Some(edit)).0,
        200
    );
    assert_eq!(call(t.addr, "PATCH", &url, &ops, Some(close)).0, 403);
    let (_, j) = call(t.addr, "GET", "/databases", &ops, None);
    assert_eq!(j["response"]["databases"], json!([]));

    // Roles survive a reload of the file; deleting one ends its tokens.
    let again = ok(Account::load(&acct));
    assert_eq!(again.roles().len(), 1);
    let del = json!({"names": ["ops"]});
    assert_eq!(
        call(t.addr, "DELETE", "/server/adminrole", &root, Some(del)).0,
        200
    );
    assert_eq!(call(t.addr, "GET", "/databases", &ops, None).0, 401);

    // The root administrator's name and password.
    let wrong = json!({"newUsername": "boss", "newPassword": "new horse 1",
                       "currentUsername": "admin", "currentPassword": "nope"});
    assert_eq!(
        call(t.addr, "POST", "/server/rootadmin", &root, Some(wrong)).0,
        401
    );
    let change = json!({"newUsername": "boss", "newPassword": "new horse 1",
                        "currentUsername": "admin", "currentPassword": "correct horse"});
    let (st, j) = call(t.addr, "POST", "/server/rootadmin", &root, Some(change));
    assert_eq!(st, 200, "{j}");
    assert!(!j.to_string().contains("new horse 1"));
    assert_eq!(call(t.addr, "POST", "/user/auth", GOOD, None).0, 401);
    assert_eq!(
        call(
            t.addr,
            "POST",
            "/user/auth",
            &basic("boss", "new horse 1"),
            None
        )
        .0,
        200
    );
    let _ = std::fs::remove_dir_all(&t.dir);
}

/// SEC-02: the certificate through the Admin API: shown, a signing
/// request, an import (without the key: the request's), a refused
/// mismatched key, a removal; the root administrator's only.
#[test]
fn certificate_calls() {
    let t = start("sec02-certs", Duration::from_secs(60));
    let root = login(&t);
    let (st, j) = call(t.addr, "GET", "/server/certificate/info", &root, None);
    assert_eq!(st, 200);
    assert_eq!(j["response"]["certificate"]["subjectName"], "CN=self.local");
    // base64 of "/CN=host.example/O=Test Org"
    let csr = json!({"subject": "L0NOPWhvc3QuZXhhbXBsZS9PPVRlc3QgT3Jn", "password": "unused1"});
    let (st, j) = call(t.addr, "PATCH", "/server/certificate/csr", &root, Some(csr));
    assert_eq!(st, 200, "{j}");
    assert!(
        j["response"]["csr"]
            .as_str()
            .unwrap_or_default()
            .contains("CERTIFICATE REQUEST")
    );
    let dir = t.dir.with_extension("certs");
    // The request's key is encrypted with the folder's secret.
    let secret = ok(std::fs::read_to_string(dir.join("server.secret")));
    let sealed = ok(std::fs::read_to_string(dir.join("request.key")));
    let key = ok(rcgen::KeyPair::try_from(&ok(
        basecraft_server::certs::pem_key(&sealed, Some(secret.trim())),
    )));
    let mut p = ok(rcgen::CertificateParams::new(vec![
        "host.example".to_string(),
    ]));
    p.distinguished_name = rcgen::DistinguishedName::new();
    p.distinguished_name
        .push(rcgen::DnType::CommonName, "host.example");
    let pem = ok(p.self_signed(&key)).pem();
    let other_key = ok(rcgen::KeyPair::generate());
    let other = other_key.serialize_pem();
    // An encrypted key with its password; a wrong one gets 400.
    let mut p2 = ok(rcgen::CertificateParams::new(vec![
        "enc.example".to_string(),
    ]));
    p2.distinguished_name = rcgen::DistinguishedName::new();
    p2.distinguished_name
        .push(rcgen::DnType::CommonName, "enc.example");
    let enc_pem = ok(p2.self_signed(&other_key)).pem();
    let enc_key = ok(basecraft_server::certs::seal(
        &rustls::pki_types::PrivateKeyDer::Pkcs8(other_key.serialize_der().into()),
        "test pass 1",
    ));
    for (pw, want) in [("not it", 400), ("test pass 1", 200)] {
        let b = json!({"certificate": enc_pem, "privateKey": enc_key, "password": pw});
        let (st, j) = call(
            t.addr,
            "PATCH",
            "/server/certificate/import",
            &root,
            Some(b),
        );
        assert_eq!(st, want, "{j}");
        assert!(!j.to_string().contains(pw));
    }
    let (_, j) = call(t.addr, "GET", "/server/certificate/info", &root, None);
    assert_eq!(
        j["response"]["certificate"]["subjectName"],
        "CN=enc.example"
    );
    let bad = json!({"certificate": pem, "privateKey": other});
    assert_eq!(
        call(
            t.addr,
            "PATCH",
            "/server/certificate/import",
            &root,
            Some(bad)
        )
        .0,
        400
    );
    let good = json!({"certificate": pem});
    let (st, j) = call(
        t.addr,
        "PATCH",
        "/server/certificate/import",
        &root,
        Some(good),
    );
    assert_eq!(st, 200, "{j}");
    let (_, j) = call(t.addr, "GET", "/server/certificate/info", &root, None);
    assert_eq!(
        j["response"]["certificate"]["subjectName"],
        "CN=host.example"
    );
    assert_eq!(
        call(t.addr, "DELETE", "/server/certificate/delete", &root, None).0,
        200
    );
    assert_eq!(
        call(t.addr, "DELETE", "/server/certificate/delete", &root, None).0,
        404
    );
    // Roles may not touch it.
    let role = json!({"name": "ops", "password": "ops pass 1", "homeFolder": "", "db_pri": true});
    assert_eq!(
        call(t.addr, "POST", "/server/adminrole", &root, Some(role)).0,
        200
    );
    let (_, j) = call(
        t.addr,
        "POST",
        "/user/auth",
        &basic("ops", "ops pass 1"),
        None,
    );
    let ops = format!(
        "Bearer {}",
        j["response"]["token"].as_str().unwrap_or_default()
    );
    assert_eq!(
        call(t.addr, "GET", "/server/certificate/info", &ops, None).0,
        403
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&t.dir);
}
