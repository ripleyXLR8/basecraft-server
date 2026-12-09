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
    for id in ["739", "422", "740", "426", "738", "168", "737", "184"] {
        assert!(ev.contains(&format!("\t{id}\t")), "{id} missing:\n{ev}");
    }
    assert!(ev.lines().all(|l| l.split('\t').count() == 5));
    assert!(!ev.contains("adm02 test pass"));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&logs_dir);
}
