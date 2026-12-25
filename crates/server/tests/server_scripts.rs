//! Server-side scripts: what a run saves, which steps it runs, how it ends
//! (HOST-04, docs/protocol/scripts.md §5; HOST-03, docs/admin/backups.md §3).

mod common;

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use basecraft_server::hosting::{Action, FileState, Host};
use basecraft_server::schedule::{Scheduler, Start};
use basecraft_server::scripts::{self, Request};
use fmp12::save::path_elem;
use fmp12::scripts::{Calc, FieldRef, Script, Step, StepParams, id};
use fmp12::security::{self, Security};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

fn some<T>(o: Option<T>) -> T {
    o.unwrap_or_else(|| panic!("nothing"))
}

const OPENING: u32 = 1;
const ECHO: u32 = 2;
const CLOSING: u32 = 3;
const NOT_YET: u32 = 4;
const ENDLESS: u32 = 5;
const ADD: u32 = 6;
const NEXT_SERIAL: u32 = 7;
const WRONG_STEP: u32 = 8;
const ACCOUNT: u32 = 9;
const DENIED: u32 = 10;
const REFUSED: u32 = 11;

struct T {
    dir: PathBuf,
    host: Arc<Host>,
    fx: common::Fixture,
}

/// The logs folder of this test program.
fn logs() -> &'static PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("bcsrv-sscripts-logs-{}", std::process::id()));
        ok(basecraft_server::logs::init(&dir, 1 << 30));
        dir
    })
}

/// The common test file with the scripts above, hosted; with `triggers`,
/// OPENING and CLOSING are the file's OnFirstWindowOpen and
/// OnLastWindowClose, and REFUSED its first layout's OnRecordCommit.
fn start(tag: &str, triggers: bool) -> T {
    logs();
    let (dir, fx) = common::build(tag);
    let path = dir.join("Test.fmp12");
    let file = ok(fmp12::File::open(&path));
    let names = ok(fmp12::calc::FileNames::load(&file));
    let tokens = |s: &str| ok(fmp12::calc::compile(s, 0, &names)).tokens;
    let to = ok(fmp12::graph::table_occurrences(&file))
        .iter()
        .find(|o| o.base_table == fx.table)
        .map_or(0, |o| o.id);
    let step = |id: u16, params: StepParams| {
        let mut s = Step::new(id);
        s.params = params;
        s
    };
    let set = |field: u32, value: &str| {
        step(
            id::SET_FIELD,
            StepParams::SetField {
                field: Some(FieldRef {
                    to,
                    field,
                    repetition: 1,
                }),
                value: Some(Calc(tokens(value))),
                repetition: None,
            },
        )
    };
    let var = |name: &str, value: &str| {
        step(
            id::SET_VARIABLE,
            StepParams::SetVariable {
                name: name.into(),
                value: Some(Calc(tokens(value))),
                repetition: None,
            },
        )
    };
    let exit = |c: &str| {
        step(
            id::EXIT_SCRIPT,
            StepParams::ExitScript(Some(Calc(tokens(c)))),
        )
    };
    // Set Next Serial Value: the field as Set Field names it.
    let mut serial = Step::new(116);
    let mut named = set(fx.id, "1");
    named.sync();
    serial.raw[6..20].copy_from_slice(&named.raw[6..20]);
    let param = tokens("Get ( ScriptParameter )");
    serial.raw_params.kv.insert((vec![128, 5], 5), param);
    // Add Account "made", password test123, set 2.
    let mut account = Step::new(134);
    for (p, v) in [(128, "made"), (129, "test123")] {
        let v = fmp12::save::text_literal_tokens(v);
        account.raw_params.kv.insert((vec![p, 5], 5), v);
    }
    account.raw[6..9].copy_from_slice(&[2, 1, 2]);
    // Import, Export, Send Mail, Export Field Contents, Save as PDF.
    let mut unsupported = Vec::new();
    for s in [35, 36, 63, 132, 144] {
        unsupported.push(Step::new(s));
        unsupported.push(var("$e", "$e & Get ( LastError ) & \",\""));
    }
    unsupported.push(exit("$e"));
    let list: Vec<Script> = [
        (OPENING, "Opening", vec![var("$$x", "\"opened\"")]),
        (
            ECHO,
            "Echo",
            vec![exit(
                "$$x & \"|\" & Get ( FileName ) & \"|\" & Get ( FilePath ) & \"|\" & Get ( ScriptParameter )",
            )],
        ),
        (
            CLOSING,
            "Closing",
            vec![set(fx.name, "\"closed\""), exit("\"not this\"")],
        ),
        (NOT_YET, "Not yet", unsupported),
        (
            ENDLESS,
            "Endless",
            vec![
                Step::new(id::NEW_RECORD),
                Step::new(id::LOOP),
                Step::new(id::END_LOOP),
            ],
        ),
        (
            ADD,
            "Add",
            vec![Step::new(id::NEW_RECORD), Step::new(id::COMMIT)],
        ),
        (NEXT_SERIAL, "Next serial", vec![serial]),
        (
            WRONG_STEP,
            "Wrong step",
            vec![set(999, "1"), var("$done", "1")],
        ),
        (ACCOUNT, "Account", vec![account]),
        (DENIED, "Denied", vec![set(fx.name, "\"denied\"")]),
        (REFUSED,
            "Refused",
            // Refuses the commit of a record without a name.
            vec![exit("not IsEmpty ( Contacts::Name )")],
        ),
    ]
    .into_iter()
    .map(|(id, name, steps)| Script {
        id,
        name: name.into(),
        options: 8,
        steps,
    })
    .collect();
    let mut bytes = ok(fmp12::scripts_save::save_scripts(&file, &list));
    if triggers {
        let file = ok(fmp12::File::from_bytes(bytes));
        let mut ls = ok(fmp12::layouts::layouts(&file));
        some(ls.iter_mut().find(|l| l.name == "Contacts")).triggers =
            vec![fmp12::triggers::Trigger {
                event: fmp12::triggers::event::RECORD_COMMIT,
                script: REFUSED,
                modes: fmp12::triggers::mode::BROWSE,
                parameter: None,
            }];
        bytes = ok(fmp12::save::save_layouts(&file, &ls));
        let mut o = ok(fmp12::triggers::file_options(&bytes)).unwrap_or_default();
        o.on_first_window_open = Some(OPENING);
        o.on_last_window_close = Some(CLOSING);
        ok(fmstore::file_options::write_file_options(
            &mut bytes,
            &o,
            Default::default(),
        ));
    }
    // `user` may not run Denied.
    let file = ok(fmp12::File::from_bytes(bytes));
    let sec = ok(Security::load(&file));
    let admin = ok(sec.login("Admin", "test123"));
    let set = some(sec.accounts.iter().find(|a| a.name == "user")).privilege_set;
    let mut new = sec.clone();
    for s in new.sets.iter_mut().filter(|s| s.id == set) {
        s.set_item_access(security::SCRIPTS, Some(DENIED), security::NO_ACCESS);
    }
    ok(std::fs::write(
        &path,
        ok(security::save(&file, &admin, &new)),
    ));
    let host = Arc::new(ok(Host::open_dir(&dir, || 0x1234_5678)));
    T { dir, host, fx }
}

impl T {
    fn run_as(&self, account: &str, script: u32, parameter: &str) -> scripts::Ran {
        let req = Request {
            wait: true,
            script,
            parameter: parameter.into(),
        };
        scripts::run(&self.host.files[0], 1, account, "test123", &req)
    }

    fn run(&self, script: u32, parameter: &str) -> scripts::Ran {
        self.run_as("Admin", script, parameter)
    }

    /// What a client creating a record gets for the Id field.
    fn next_serial(&self) -> String {
        let mut st = ok(self.host.files[0].store.lock());
        ok(st.next_serial(&path_elem(self.fx.table), self.fx.id))
    }

    /// The values of `field` on disk.
    fn values(&self, field: u32) -> Vec<String> {
        let f = ok(fmp12::File::open(self.dir.join("Test.fmp12")));
        let db = ok(engine::Database::load_as(&f, "Admin", "test123"));
        let t = some(db.tables.into_iter().find(|t| t.id == self.fx.table));
        t.records
            .iter()
            .map(|r| r.values.get(&field).cloned().unwrap_or_default())
            .collect()
    }
}

impl Drop for T {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn wait(what: &str, f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(60), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A next serial value a script moves or sets reaches the file as the
/// engine has it, so that no client is given a value twice.
#[test]
fn serial_numbers_of_scripts_are_kept() {
    let t = start("ss-serial", false);
    // Set alone, no record changed.
    assert_eq!(t.run(NEXT_SERIAL, "INV-0041").error, 0);
    assert_eq!(t.next_serial(), "INV-0041");
    // Moved on by a new record, text and zeros kept.
    assert_eq!(t.run(ADD, "").error, 0);
    assert_eq!(some(t.values(t.fx.id).pop()), "INV-0042");
    assert_eq!(t.next_serial(), "INV-0043");
    // Lower than a value of the table.
    assert_eq!(t.run(NEXT_SERIAL, "2").error, 0);
    assert_eq!(t.run(ADD, "").error, 0);
    assert_eq!(some(t.values(t.fx.id).pop()), "2");
    assert_eq!(t.next_serial(), "3");
}

/// Steps the server does not run yet say so.
#[test]
fn steps_not_done_yet_give_error_3() {
    let t = start("ss-notyet", false);
    assert_eq!(t.run(NOT_YET, "").result, "3,3,3,3,3,");
}

/// An account step alone is saved too.
#[test]
fn account_added_by_a_script() {
    let t = start("ss-account", false);
    assert_eq!(t.run(ACCOUNT, "").error, 0);
    let st = ok(t.host.files[0].store.lock());
    assert!(st.security.login("made", "test123").is_ok());
}

/// A script the account has no access to does not run.
#[test]
fn script_access_is_checked() {
    let t = start("ss-access", false);
    let ran = t.run_as("user", DENIED, "");
    assert_eq!((ran.error, ran.changes.len()), (9, 0));
    assert_eq!(t.run_as("user", ECHO, "").error, 0);
    assert!(!t.values(t.fx.name).contains(&"denied".to_string()));
    assert_eq!(t.run(DENIED, "").error, 0);
    assert!(t.values(t.fx.name).contains(&"denied".to_string()));
}

/// OnFirstWindowOpen before the script and OnLastWindowClose after it, in
/// its session; the result is the script's.
#[test]
fn opening_and_closing_scripts() {
    let t = start("ss-open", true);
    let ran = t.run(ECHO, "p");
    let parts: Vec<&str> = ran.result.split('|').collect();
    assert_eq!((parts[0], parts[1], parts[3]), ("opened", "Test", "p"));
    assert!(
        parts[2].starts_with("file:/") && parts[2].ends_with("/Test.fmp12"),
        "{}",
        ran.result
    );
    assert!(t.values(t.fx.name).contains(&"closed".to_string()));
    // OnRecordCommit runs too: the record it refuses is not kept.
    let ran = t.run(ADD, "");
    assert_eq!(ran.error, 20);
    assert_eq!(t.values(t.fx.name).len(), 3);
}

/// Each step error goes to Event.log, with the script and the step.
#[test]
fn step_errors_are_logged() {
    let t = start("ss-errors", false);
    // The last step works: the run itself ends with error 0.
    assert_eq!(t.run(WRONG_STEP, "").error, 0);
    let log = ok(std::fs::read_to_string(logs().join("Event.log")));
    let line = log
        .lines()
        .find(|l| l.contains("Wrong step") && l.contains("\"Set Field\": error 102"));
    assert!(line.is_some_and(|l| l.contains("\tError\t")), "{log}");
}

/// A run that ends after its file was closed saves nothing: a copy put in
/// its place meanwhile stays as it is.
#[test]
fn file_closed_and_replaced_during_a_run() {
    let t = start("ss-replaced", false);
    let (f, path) = (&t.host.files[0], t.dir.join("Test.fmp12"));
    let restored = ok(std::fs::read(&path));
    assert_eq!(t.run(ADD, "").error, 0);
    let r = scripts::transact(f, 1, "Admin", "test123", |db, _| {
        some(db.tables.iter_mut().find(|x| x.id == t.fx.table)).new_record();
        assert_eq!(f.act(Action::Close), Some(FileState::Closed));
        ok(std::fs::write(&path, &restored));
        Ok(())
    });
    assert_eq!(r.err(), Some(3));
    assert!(ok(std::fs::read(&path)) == restored, "the copy was changed");
    assert_eq!(f.act(Action::Open), Some(FileState::Open));
    assert_eq!(t.run(ADD, "").error, 0);
    assert_eq!(t.values(t.fx.id).len(), 4);
}

/// A run that ends while the file is paused saves nothing, and gives its
/// serial number back.
#[test]
fn file_paused_during_a_run() {
    let t = start("ss-paused", false);
    let f = &t.host.files[0];
    let path = t.dir.join("Test.fmp12");
    let before = ok(std::fs::read(&path));
    let (_, saved) = ok(scripts::transact(f, 1, "Admin", "test123", |db, _| {
        assert!(db.new_record(t.fx.table).is_some());
        assert_eq!(f.act(Action::Pause), Some(FileState::Paused));
        Ok(())
    }));
    assert_eq!((saved.error, saved.changes.len()), (3, 0));
    assert!(ok(std::fs::read(&path)) == before, "the file was changed");
    assert_eq!(f.act(Action::Resume), Some(FileState::Open));
    assert_eq!(t.run(ADD, "").error, 0);
    let ids = t.values(t.fx.id);
    assert_eq!((ids.len(), ids.last().map(String::as_str)), (4, Some("4")));
}

/// An endless script holds up neither the other schedules nor, once the
/// file is closed, the file.
#[test]
fn endless_script_schedule() {
    let t = start("ss-endless", false);
    let file = t.dir.with_extension("json");
    let root = t.dir.with_extension("backups");
    let _ = std::fs::remove_dir_all(&root);
    ok(std::fs::write(
        &file,
        r#"{"schedules": [
            {"name": "Endless", "enabled": false, "script": {"database": "Test",
             "script": "Endless", "account": "Admin", "password": "test123"}},
            {"name": "Nightly", "enabled": false, "backup": {"keep": 1, "verify": true}}
        ]}"#,
    ));
    let s = Arc::new(Scheduler::new(
        t.host.clone(),
        Some(file.clone()),
        Some(root.clone()),
    ));
    s.reload();
    assert_eq!(s.start_named("Endless"), Start::Started);
    assert!(s.is_running("Endless"), "running as soon as it is started");
    assert_eq!(s.start_named("Endless"), Start::StillRunning);
    assert_eq!(s.start_named("Nope"), Start::Missing);
    wait("the script starts", || {
        t.host.files[0].db.try_lock().is_err()
    });
    let list = ok(s.schedules.lock()).clone();
    assert!(s.run(&list[1]), "the backup runs meanwhile");
    assert!(!s.run(&list[0]), "not twice at once");
    assert!(s.is_running("Endless"));
    assert_eq!(t.host.files[0].act(Action::Close), Some(FileState::Closed));
    wait("the script ends", || !s.is_running("Endless"));
    assert_eq!(t.host.files[0].act(Action::Open), Some(FileState::Open));
    // Its record is not saved, and the file runs scripts again.
    assert_eq!(t.values(t.fx.id).len(), 3);
    assert_eq!(t.run(ADD, "").error, 0);
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_dir_all(&root);
}
