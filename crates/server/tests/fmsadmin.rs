//! ADM-01, ADM-02, ADM-03: `fmsadmin` commands against a server over the
//! Admin API, the settings file they change, and the events written to
//! `Event.log`.

mod common;

use std::net::TcpListener;
use std::sync::Arc;

use basecraft_server::admin::Account;
use basecraft_server::fmsadmin::{self, Opts};
use basecraft_server::hosting::{FileState, Host};
use basecraft_server::schedule::Scheduler;
use basecraft_server::settings::Settings;
use basecraft_server::{Config, http, logs, tls};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

fn words(s: &str) -> Vec<String> {
    s.split(' ').map(String::from).collect()
}

#[test]
fn fmsadmin_commands_settings_and_logs() {
    let (dir, _) = common::build("adm02");
    let logs_dir = dir.with_extension("logs");
    let _ = std::fs::remove_dir_all(&logs_dir);
    ok(logs::init(&logs_dir, 1 << 20));
    let host = Arc::new(ok(Host::open_dir(&dir, basecraft_server::random_u64)));
    let acct = dir.with_extension("admin.json");
    // A test password made up here, never logged.
    ok(Account::save(&acct, "admin", "adm02 test pass", 1000));
    let sched = dir.with_extension("schedules.json");
    ok(std::fs::write(
        &sched,
        r#"{"schedules": [{"name": "Hand", "at": "01:00", "backup": {"keep": 2}}]}"#,
    ));
    let settings_file = dir.with_extension("settings.json");
    ok(std::fs::write(
        &settings_file,
        r#"{"general": {"maxFiles": 50}}"#,
    ));
    let mut c = Config::new("adm-host".into(), host.clone());
    c.admin = Some(ok(Account::load(&acct)));
    let s = Arc::new(Scheduler::new(
        host,
        Some(sched),
        Some(dir.with_extension("backups")),
    ));
    s.reload();
    c.scheduler = Some(s);
    // Command-line overrides in force: for the run only, never saved.
    let mut effective = ok(Settings::load(&settings_file));
    ok(effective.set("server", "port", serde_json::json!(6000)));
    ok(effective.set("security", "allowIP", serde_json::json!(["10.0.0.0/8"])));
    c.settings = std::sync::Mutex::new(effective);
    c.settings_file = Some(settings_file.clone());
    let config = Arc::new(c);
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(l.local_addr()).port();
    let (cert, _) = ok(tls::self_signed(vec!["localhost".into()]));
    let c2 = config.clone();
    std::thread::spawn(move || http::serve(l, Arc::new(cert), c2));

    let o = Opts {
        user: Some("admin".into()),
        password: Some("adm02 test pass".into()),
        port: Some(port),
        stats: true,
        ..Opts::default()
    };
    let run = |cmd: &str| {
        let mut out = String::new();
        fmsadmin::run(&o, &words(cmd), &mut out).map(|()| out)
    };

    // A wrong password is refused.
    let bad = Opts {
        password: Some("nope".into()),
        ..Opts {
            user: Some("admin".into()),
            port: Some(port),
            ..Opts::default()
        }
    };
    let e = fmsadmin::run(&bad, &words("list files"), &mut String::new());
    assert!(e.is_err_and(|e| e.starts_with("212")));
    let ev = ok(std::fs::read_to_string(logs_dir.join("Event.log")));
    assert!(
        ev.contains("login refused: \"admin\" from [127.0.0.1]"),
        "{ev}"
    );
    assert!(!ev.contains("nope"));

    let out = ok(run("list files"));
    assert!(
        out.contains("Test.fmp12\t0\t") && out.contains("NORMAL"),
        "{out}"
    );
    let f = &config.host.files[0];
    assert!(ok(run("pause test")).contains("Test.fmp12: PAUSED"));
    assert_eq!(f.state(), FileState::Paused);
    assert!(ok(run("resume Test.fmp12")).contains("NORMAL"));
    assert!(ok(run("close")).contains("CLOSED"));
    assert_eq!(f.state(), FileState::Closed);
    assert!(run("pause NoSuch").is_err_and(|e| e.starts_with("802")));
    assert!(ok(run("open")).contains("NORMAL"));
    assert_eq!(f.state(), FileState::Open);

    let out = ok(run("list clients"));
    assert!(out.starts_with("Client ID"), "{out}");
    assert!(ok(run("list schedules")).contains("Hand\tBackup\ttrue"));
    assert!(ok(run("run schedule 1")).contains("Hand"));

    // ADM-01: get and set, saved to the settings file at once.
    let out = ok(run("get serverconfig"));
    assert!(out.contains("HostedFiles = 50"), "{out}");
    let out = ok(run("set serverconfig hostedfiles=60 ProConnections=7"));
    assert!(out.contains("HostedFiles = 60") && out.contains("ProConnections = 7"));
    assert_eq!(
        config
            .host
            .max_clients
            .load(std::sync::atomic::Ordering::Relaxed),
        7
    );
    let saved = ok(Settings::load(&settings_file));
    assert_eq!(saved.int("general", "maxFiles"), 60);
    assert_eq!(saved.int("server", "port"), 5003);
    assert!(saved.list("security", "allowIP").is_empty());
    let live = ok(config.settings.lock()).clone();
    assert_eq!(live.int("server", "port"), 6000);
    assert_eq!(live.int("general", "maxFiles"), 60);
    assert!(run("set serverconfig hostedfiles=999").is_err_and(|e| e.starts_with("960")));
    assert!(run("set serverconfig bogus=1").is_err());
    assert_eq!(
        ok(Settings::load(&settings_file)).int("general", "maxFiles"),
        60
    );

    // Backups into the default folder.
    let out = ok(run("backup Test"));
    assert!(out.contains("Backed up: Test.fmp12"), "{out}");
    assert!(run("backup Missing").is_err());

    // Server stop and start.
    assert!(ok(run("stop server")).contains("STOPPED"));
    assert_eq!(f.state(), FileState::Closed);
    assert!(ok(run("status")).contains("STOPPED"));
    assert!(ok(run("restart server")).contains("RUNNING"));
    assert_eq!(f.state(), FileState::Open);
    assert!(ok(run("status file test")).contains("Test.fmp12: NORMAL"));
    assert!(run("frobnicate").is_err());

    // ADM-03: the file events are in Event.log, five fields each.
    let ev = ok(std::fs::read_to_string(logs_dir.join("Event.log")));
    for id in [
        "739", "422", "740", "426", "738", "168", "737", "184", "488", "140", "490", "486",
    ] {
        assert!(ev.contains(&format!("\t{id}\t")), "{id} missing:\n{ev}");
    }
    assert!(ev.lines().all(|l| l.split('\t').count() == 5));
    assert!(!ev.contains("adm02 test pass"));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&logs_dir);
}

/// ADM-02: `open` goes on after a file that does not open and ends with
/// an error; `--key` opens an encrypted one; a failed schedule is an
/// error; each kind of schedule has its name.
#[test]
fn fmsadmin_failures_are_errors() {
    let (dir, _) = common::build("adm02c");
    // First in the list, before Test.fmp12.
    ok(std::fs::copy(dir.join("Test.fmp12"), dir.join("Ear.fmp12")));
    common::encrypt(&dir.join("Ear.fmp12"), "Ear pass 1");
    let host = Arc::new(ok(Host::open_dir(&dir, basecraft_server::random_u64)));
    let acct = dir.with_extension("admin.json");
    ok(Account::save(&acct, "admin", "adm02c test pass", 1000));
    let sched = dir.with_extension("schedules.json");
    ok(std::fs::write(
        &sched,
        r#"{"schedules": [{"name": "Nowhere", "at": "01:00", "backup": {}},
            {"name": "Check", "verify": {}}, {"name": "Note", "message": {"text": "hi"}}]}"#,
    ));
    let mut c = Config::new("adm-host".into(), host.clone());
    c.admin = Some(ok(Account::load(&acct)));
    // No backup folder: the backup fails.
    let s = Arc::new(Scheduler::new(host.clone(), Some(sched.clone()), None));
    s.reload();
    c.scheduler = Some(s);
    let config = Arc::new(c);
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(l.local_addr()).port().to_string();
    let (cert, _) = ok(tls::self_signed(vec!["localhost".into()]));
    std::thread::spawn(move || http::serve(l, Arc::new(cert), config));
    let run = |cmd: &[&str]| {
        let login = ["-u", "admin", "-p", "adm02c test pass", "--port", &port];
        let args: Vec<String> = login.iter().chain(cmd).map(|s| s.to_string()).collect();
        let (o, w) = ok(fmsadmin::parse(&args));
        let mut out = String::new();
        let r = fmsadmin::run(&o, &w, &mut out);
        (r, out)
    };
    let state = |i: usize| host.files[i].state();
    assert_eq!(run(&["close", "-y"]).0, Ok(()));
    assert_eq!(state(1), FileState::Closed);
    let (r, out) = run(&["open"]);
    assert!(
        r.is_err_and(|e| e.starts_with("960") && e.ends_with(": Ear.fmp12")),
        "{out}"
    );
    assert!(out.contains("Test.fmp12: NORMAL"), "{out}");
    assert_eq!(state(1), FileState::Open);
    // Already open: a note.
    assert_eq!(run(&["open", "Test"]).0, Ok(()));
    assert_eq!(run(&["open", "Ear", "--key", "Ear pass 1"]).0, Ok(()));
    assert_eq!(state(0), FileState::Open);
    // So is a paused file, which stays paused.
    assert_eq!(run(&["pause", "Test"]).0, Ok(()));
    let (r, out) = run(&["open"]);
    assert_eq!(r, Ok(()));
    assert!(out.contains("Test.fmp12: PAUSED"), "{out}");
    assert_eq!(state(1), FileState::Paused);
    // Refused by the stopped server.
    assert_eq!(run(&["stop", "server"]).0, Ok(()));
    assert!(run(&["open", "Test"]).0.is_err_and(|e| e.starts_with("3 ")));

    let r = run(&["run", "schedule", "1"]).0;
    assert!(r.is_err_and(|e| e.contains("failed")));
    let out = run(&["list", "schedules", "-s"]).1;
    for want in ["Nowhere\tBackup\t", "Check\tVerify\t", "Note\tMessage\t"] {
        assert!(out.contains(want), "{out}");
    }
    assert!(out.contains("\t-1\t"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&acct);
    let _ = std::fs::remove_file(&sched);
}

/// HOST-03: a run longer than the Admin API waits for goes on by itself,
/// is not started twice, and its failure still reaches `fmsadmin`.
#[test]
fn long_run_is_watched_to_its_end() {
    let (dir, _) = common::build("host03-long");
    let host = Arc::new(ok(Host::open_dir(&dir, basecraft_server::random_u64)));
    let acct = dir.with_extension("admin.json");
    ok(Account::save(&acct, "admin", "host03 test pass", 1000));
    let sched = dir.with_extension("schedules.json");
    ok(std::fs::write(
        &sched,
        r#"{"schedules": [{"id": 1, "name": "Long", "at": "01:00", "backup": {}}]}"#,
    ));
    let backups = dir.with_extension("backups");
    let mut c = Config::new("adm-host".into(), host.clone());
    c.admin = Some(ok(Account::load(&acct)));
    let s = Arc::new(Scheduler::new(
        host.clone(),
        Some(sched.clone()),
        Some(backups.clone()),
    ));
    s.reload();
    c.scheduler = Some(s.clone());
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(l.local_addr()).port();
    let (cert, _) = ok(tls::self_signed(vec!["localhost".into()]));
    std::thread::spawn(move || http::serve(l, Arc::new(cert), Arc::new(c)));
    let run = move || {
        let args = format!("-u admin --port {port} run schedule 1");
        let mut args: Vec<String> = args.split(' ').map(String::from).collect();
        args.extend(["-p".to_string(), "host03 test pass".to_string()]);
        let (o, w) = ok(fmsadmin::parse(&args));
        fmsadmin::run(&o, &w, &mut String::new())
    };
    // Held: the backup waits, as a long one would.
    let hold = host.backup_lock.lock();
    let first = std::thread::spawn(run);
    while !s.is_running("Long") {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(run().is_err_and(|e| e.contains("already running")));
    // Gone from the file while it runs, then back: still the same run.
    let text = ok(std::fs::read_to_string(&sched));
    ok(std::fs::write(&sched, r#"{"schedules": []}"#));
    s.reload();
    ok(std::fs::write(&sched, text));
    s.reload();
    assert!(s.is_running("Long"));
    let api = ok(fmsadmin::Api::login(port, "admin", "host03 test pass"));
    std::thread::sleep(std::time::Duration::from_secs(11));
    assert!(!first.is_finished(), "the command waits for the end");
    let r = ok(api.call("GET", "/schedules/1", None));
    assert_eq!(r["schedule"]["status"], "RUNNING");
    // No open file left to back up.
    assert!(
        host.files[0]
            .act(basecraft_server::hosting::Action::Close)
            .is_some()
    );
    drop(hold);
    let r = first.join().unwrap_or_else(|_| panic!("run"));
    assert!(r.is_err_and(|e| e.contains("ran and failed")));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&backups);
    let _ = std::fs::remove_file(&acct);
    let _ = std::fs::remove_file(&sched);
}

/// ADM-02: send, verify, remove, backup elsewhere, cancel, schedule
/// switches, plug-ins and certificates.
#[test]
fn fmsadmin_more_commands() {
    let (dir, _) = common::build("adm02b");
    // A second file, to remove.
    ok(std::fs::copy(dir.join("Test.fmp12"), dir.join("Old.fmp12")));
    let host = Arc::new(ok(Host::open_dir(&dir, basecraft_server::random_u64)));
    let acct = dir.with_extension("admin.json");
    // A test password made up here, never logged.
    ok(Account::save(&acct, "admin", "adm02b test pass", 1000));
    let sched = dir.with_extension("schedules.json");
    ok(std::fs::write(
        &sched,
        r#"{"schedules": [{"name": "Hand", "at": "01:00", "backup": {"keep": 2}}]}"#,
    ));
    let certs = dir.with_extension("certs");
    let mut c = Config::new("adm-host".into(), host.clone());
    c.admin = Some(ok(Account::load(&acct)));
    let s = Arc::new(Scheduler::new(
        host,
        Some(sched.clone()),
        Some(dir.with_extension("backups")),
    ));
    s.reload();
    c.scheduler = Some(s);
    c.certs = Some(ok(basecraft_server::certs::Certs::open(
        Some(certs.clone()),
        None,
        vec!["localhost".into()],
    )));
    let config = Arc::new(c);
    let l = ok(TcpListener::bind("127.0.0.1:0"));
    let port = ok(l.local_addr()).port();
    let (cert, _) = ok(tls::self_signed(vec!["localhost".into()]));
    let c2 = config.clone();
    std::thread::spawn(move || http::serve(l, Arc::new(cert), c2));
    let base = Opts {
        user: Some("admin".into()),
        password: Some("adm02b test pass".into()),
        port: Some(port),
        ..Opts::default()
    };
    let run_with = |o: &Opts, cmd: &str| {
        let mut out = String::new();
        fmsadmin::run(o, &words(cmd), &mut out).map(|()| out)
    };
    let run = |cmd: &str| run_with(&base, cmd);

    // Verify: each open file passes the consistency check.
    let out = ok(run("verify"));
    assert!(
        out.contains("Test.fmp12: consistency check passed"),
        "{out}"
    );
    assert!(out.contains("Old.fmp12: consistency check passed"), "{out}");
    assert!(run("verify Missing").is_err_and(|e| e.starts_with("802")));

    // Send: no client connected, so none is sent to; -c names one.
    let msg = Opts {
        message: Some("Back in five".into()),
        ..Opts {
            user: base.user.clone(),
            password: base.password.clone(),
            port: base.port,
            ..Opts::default()
        }
    };
    assert!(ok(run_with(&msg, "send")).contains("0 client(s)"));
    assert!(run("send").is_err());
    let one = Opts {
        client: Some("42".into()),
        message: msg.message.clone(),
        user: base.user.clone(),
        password: base.password.clone(),
        port: base.port,
        ..Opts::default()
    };
    assert!(run_with(&one, "send").is_err_and(|e| e.contains("no client 42")));

    // Backup into another folder (-d), absolute paths only.
    let elsewhere = std::path::absolute(dir.with_extension("elsewhere")).unwrap_or_default();
    let d = Opts {
        dest: Some(elsewhere.display().to_string()),
        user: base.user.clone(),
        password: base.password.clone(),
        port: base.port,
        ..Opts::default()
    };
    let out = ok(run_with(&d, "backup Test"));
    assert!(out.contains("Backed up: Test.fmp12"), "{out}");
    let runs: Vec<_> = ok(std::fs::read_dir(&elsewhere)).flatten().collect();
    assert_eq!(runs.len(), 1);
    assert!(runs[0].path().join("Test.fmp12").is_file());
    let rel = Opts {
        dest: Some("relative".into()),
        ..Opts {
            user: base.user.clone(),
            password: base.password.clone(),
            port: base.port,
            ..Opts::default()
        }
    };
    assert!(run_with(&rel, "backup").is_err_and(|e| e.contains("absolute")));
    assert!(ok(run("cancel backup")).contains("No backup is running"));

    // Remove: only a closed file; it moves to Removed_by_admin.
    assert!(ok(run("remove Old")).contains("close it first"));
    assert!(ok(run("close Old")).contains("CLOSED"));
    assert!(ok(run("remove Old")).contains("Old.fmp12: removed"));
    assert!(dir.join("Removed_by_admin").join("Old.fmp12").is_file());
    assert!(!ok(run("list files")).contains("Old.fmp12"));

    // Schedules: disable, enable, delete.
    assert!(ok(run("disable schedule 1")).contains("disabled"));
    assert!(ok(std::fs::read_to_string(&sched)).contains("\"enabled\": false"));
    assert!(ok(run("enable schedule 1")).contains("enabled"));
    assert!(ok(run("delete schedule 1")).contains("deleted"));
    assert!(!ok(std::fs::read_to_string(&sched)).contains("Hand"));

    // No server plug-ins.
    assert_eq!(ok(run("list plugins")), "ID\tName\tEnabled\tVersion\n");
    assert_eq!(ok(run("plugin list")), "ID\tName\tEnabled\tVersion\n");

    // Certificates: the self-signed one, a signing request, delete.
    let out = ok(run("certificate info"));
    assert!(out.contains("Subject:"), "{out}");
    let out = ok(run("certificate create /CN=adm02b.example.com"));
    assert!(out.contains("BEGIN CERTIFICATE REQUEST"), "{out}");
    assert!(run("certificate import missing.pem").is_err());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&certs);
    let _ = std::fs::remove_dir_all(&elsewhere);
}
