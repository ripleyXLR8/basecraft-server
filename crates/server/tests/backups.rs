//! Backups and schedules (HOST-02, HOST-03, docs/admin/backups.md).

mod common;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use basecraft_server::backup::{self, Options};
use basecraft_server::hosting::{Action, Host};
use basecraft_server::schedule::{self, Scheduler};
use fmp12::scripts::{Calc, FieldRef, Script, Step, StepParams, id};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

/// The common test file with script "Add" (New Record, Set Field Name to
/// "Sched" & parameter, Commit), hosted; returns the folder, the host and
/// the table key.
fn fixture(tag: &str) -> (PathBuf, Arc<Host>, Vec<u8>) {
    let (dir, fx) = common::build(tag);
    let path = dir.join("Test.fmp12");
    let file = ok(fmp12::File::open(&path));
    let names = ok(fmp12::calc::FileNames::load(&file));
    let to = ok(fmp12::graph::table_occurrences(&file))
        .iter()
        .find(|o| o.base_table == fx.table)
        .map_or(0, |o| o.id);
    let mut set = Step::new(id::SET_FIELD);
    set.params = StepParams::SetField {
        field: Some(FieldRef {
            to,
            field: fx.name,
            repetition: 1,
        }),
        value: Some(Calc(
            ok(fmp12::calc::compile(
                "\"Sched\" & Get ( ScriptParameter )",
                0,
                &names,
            ))
            .tokens,
        )),
        repetition: None,
    };
    let mut list = ok(fmp12::scripts::scripts(&file));
    list.push(Script {
        id: list.iter().map(|s| s.id).max().unwrap_or(0) + 1,
        name: "Add".into(),
        options: 8,
        steps: vec![Step::new(id::NEW_RECORD), set, Step::new(id::COMMIT)],
    });
    ok(std::fs::write(
        &path,
        ok(fmp12::scripts_save::save_scripts(&file, &list)),
    ));
    let host = ok(Host::open_dir(&dir, || 0x1234_5678));
    (dir, Arc::new(host), fmp12::save::path_elem(fx.table))
}

fn records(path: &Path) -> usize {
    let file = ok(fmp12::File::open(path));
    let db = ok(engine::Database::load_as(&file, "Admin", "test123"));
    db.tables.iter().map(|t| t.records.len()).sum()
}

fn add_task(param: &str) -> schedule::Task {
    schedule::Task::Script {
        database: "Test".into(),
        script: "Add".into(),
        parameter: param.into(),
        account: "Admin".into(),
        password: "test123".into(),
        time_limit: 0,
        abort: false,
    }
}

#[test]
fn backup_while_records_are_added() {
    let (dir, host, table) = fixture("bk-live");
    let root = dir.with_extension("backups");
    let _ = std::fs::remove_dir_all(&root);
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let (host, stop) = (host.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut n = 0;
            while !stop.load(Ordering::Relaxed) && n < 40 {
                ok(schedule::run_script(&host, &add_task(&n.to_string())));
                n += 1;
            }
            n
        })
    };
    let opts = Options {
        keep: 0,
        verify: true,
        clone: false,
    };
    let mut counts = Vec::new();
    for _ in 0..4 {
        let r = ok(backup::hosted(&host, &root, "Live", &[], opts));
        assert_eq!(r.files, ["Test.fmp12"]);
        assert!(r.failed.is_empty(), "consistency check failed");
        assert!(!r.dir.to_string_lossy().ends_with("_InProgress"));
        // The copy opens and holds a whole number of committed records.
        let n = records(&r.dir.join("Test.fmp12"));
        assert!(n >= 3, "{n}");
        counts.push(n);
    }
    stop.store(true, Ordering::Relaxed);
    let added = ok(writer.join());
    assert!(counts.windows(2).all(|w| w[0] <= w[1]), "{counts:?}");
    assert!(*counts.last().unwrap_or(&0) <= 3 + added);
    // The hosted file goes on: every record added is there.
    let n = host.files[0]
        .store
        .lock()
        .map_or(0, |st| st.all_records(&table).len());
    assert_eq!(n, 3 + added);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rotation_stays_in_the_backup_folder() {
    let (dir, host, _) = fixture("bk-rot");
    let base = dir.with_extension("rot");
    let _ = std::fs::remove_dir_all(&base);
    let root = base.join("Backups");
    // A folder named like a run, outside the backup folder, and folders
    // inside it that are not runs of this schedule.
    let outside = base.join("Daily_2000-01-01_0000");
    let other = root.join("Weekly_2000-01-01_0000");
    let notes = root.join("Daily_notes");
    for d in [&outside, &other, &notes] {
        ok(std::fs::create_dir_all(d));
    }
    let old = root.join("Daily_2000-01-01_0000");
    ok(std::fs::create_dir_all(&old));
    ok(std::fs::write(old.join("Test.fmp12"), b"old"));
    let opts = Options {
        keep: 2,
        verify: false,
        clone: true,
    };
    let mut dirs = Vec::new();
    for _ in 0..3 {
        let r = ok(backup::hosted(&host, &root, "Daily", &[], opts));
        dirs.push(r.dir);
    }
    // The two last runs stay; the old one and the first went.
    assert!(!old.exists());
    assert!(!dirs[0].exists());
    assert!(dirs[1].exists() && dirs[2].exists());
    for d in [&outside, &other, &notes] {
        assert!(d.exists(), "{}", d.display());
    }
    // Unchanged file: the same bytes in both runs (a hard link when the
    // file system has them).
    assert_eq!(
        ok(std::fs::read(dirs[1].join("Test.fmp12"))),
        ok(std::fs::read(dirs[2].join("Test.fmp12")))
    );
    // The clone opens, without records.
    assert_eq!(records(&dirs[2].join("Clones").join("Test.fmp12")), 0);
    assert_eq!(records(&dirs[2].join("Test.fmp12")), 3);
    // Names that leave the folder, and a folder inside the database folder.
    for bad in ["../Daily", "..", "a/b", "a\\b"] {
        assert!(
            backup::hosted(&host, &root, bad, &[], opts).is_err(),
            "{bad}"
        );
    }
    assert!(backup::hosted(&host, &dir.join("Backups"), "Daily", &[], opts).is_err());
    assert!(!dir.join("Backups").exists());
    // Offline, the same layout from the files on disk.
    let r = ok(backup::offline(
        &dir,
        &root,
        "Offline",
        Options {
            verify: true,
            ..opts
        },
    ));
    assert_eq!(r.files, ["Test.fmp12"]);
    assert!(r.failed.is_empty());
    let _ = std::fs::remove_dir_all(&base);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn script_schedule_edits_records() {
    let (dir, host, table) = fixture("bk-sched");
    let file = dir.with_extension("json");
    ok(std::fs::write(
        &file,
        r#"{"schedules": [
            {"name": "Add one", "enabled": false, "at": "03:00",
             "script": {"database": "Test.fmp12", "script": "Add", "parameter": "!",
                        "account": "Admin", "password": "test123", "time_limit_minutes": 10}},
            {"name": "Wrong password", "script": {"database": "Test", "script": "Add",
                        "account": "Admin", "password": "nope"}},
            {"name": "No such script", "script": {"database": "Test", "script": "Nope",
                        "account": "Admin", "password": "test123"}}
        ]}"#,
    ));
    let s = Scheduler::new(host.clone(), Some(file.clone()), None);
    s.reload();
    // Run now, though disabled (FileMaker Server's "Run Now").
    assert_eq!(s.run_named("Add one"), Some(true));
    assert_eq!(s.run_named("Missing"), None);
    // What every session reads: the hosted store, and the file on disk.
    let n = host.files[0]
        .store
        .lock()
        .map_or(0, |st| st.all_records(&table).len());
    assert_eq!(n, 4);
    let db = ok(engine::Database::load_as(
        &ok(fmp12::File::open(dir.join("Test.fmp12"))),
        "Admin",
        "test123",
    ));
    let names: Vec<_> = db
        .tables
        .iter()
        .flat_map(|t| &t.records)
        .flat_map(|r| r.values.values())
        .cloned()
        .collect();
    assert!(names.iter().any(|v| v == "Sched!"), "{names:?}");
    // Failures are reported, nothing saved.
    let list = ok(s.schedules.lock().map(|l| l.clone()));
    assert!(!s.run(&list[1]));
    assert!(!s.run(&list[2]));
    let n = host.files[0]
        .store
        .lock()
        .map_or(0, |st| st.all_records(&table).len());
    assert_eq!(n, 4);
    // A backup schedule without a folder fails, an on-demand backup too.
    assert!(s.backup_now(&[], Default::default(), None).is_err());
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_dir_all(&dir);
}

/// HOST-03: a script sequence runs its program before, the FileMaker
/// script, then its program after; a failing program before stops it.
#[test]
fn script_sequence_schedule() {
    let (dir, host, table) = fixture("bk-seq");
    let scripts = dir.with_extension("scripts");
    let _ = std::fs::remove_dir_all(&scripts);
    ok(std::fs::create_dir_all(&scripts));
    #[cfg(windows)]
    let (pre, post, fail) = (
        ("pre.cmd", "@echo %1> pre.txt\r\n"),
        ("post.cmd", "@echo %1> post.txt\r\n"),
        ("fail.cmd", "@exit /b 1\r\n"),
    );
    #[cfg(not(windows))]
    let (pre, post, fail) = (
        ("pre.sh", "#!/bin/sh\necho \"$1\" > pre.txt\n"),
        ("post.sh", "#!/bin/sh\necho \"$1\" > post.txt\n"),
        ("fail.sh", "#!/bin/sh\nexit 1\n"),
    );
    for (name, body) in [pre, post, fail] {
        ok(std::fs::write(scripts.join(name), body));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ok(std::fs::set_permissions(
                scripts.join(name),
                std::fs::Permissions::from_mode(0o700),
            ));
        }
    }
    let file = dir.with_extension("json");
    let text = format!(
        r#"{{"schedules": [
            {{"name": "Seq", "sequence": {{"pre_script": "{}", "pre_parameter": "one",
                "database": "Test", "script": "Add", "parameter": "~",
                "account": "Admin", "password": "test123",
                "post_script": "{}", "post_parameter": "two"}}}},
            {{"name": "Seq fails", "sequence": {{"pre_script": "{}",
                "database": "Test", "script": "Add", "account": "Admin", "password": "test123",
                "post_script": "{}"}}}}
        ]}}"#,
        pre.0, post.0, fail.0, post.0
    );
    ok(std::fs::write(&file, text));
    let mut s = Scheduler::new(host.clone(), Some(file.clone()), None);
    s.scripts_dir = Some(scripts.clone());
    s.reload();
    let count = || {
        host.files[0]
            .store
            .lock()
            .map_or(0, |st| st.all_records(&table).len())
    };
    assert_eq!(s.run_named("Seq"), Some(true));
    assert_eq!(count(), 4);
    let read = |n: &str| std::fs::read_to_string(scripts.join(n)).unwrap_or_default();
    assert_eq!(read("pre.txt").trim(), "one");
    assert_eq!(read("post.txt").trim(), "two");
    // The program before fails: no script, no program after.
    ok(std::fs::remove_file(scripts.join("post.txt")));
    let list = ok(s.schedules.lock().map(|l| l.clone()));
    assert!(!s.run(&list[1]));
    assert_eq!(count(), 4);
    assert!(!scripts.join("post.txt").exists());
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_dir_all(&scripts);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A run that has nothing to copy, or whose copy is damaged, never removes
/// an older one.
#[test]
fn last_good_backup_stays() {
    let (dir, host, _) = fixture("bk-good");
    let root = dir.with_extension("good");
    let _ = std::fs::remove_dir_all(&root);
    let opts = Options {
        keep: 1,
        verify: true,
        clone: true,
    };
    let good = ok(backup::offline(&dir, &root, "N", opts));
    assert!(good.failed.is_empty());
    // No open file: an error, and no folder.
    let folders = || ok(std::fs::read_dir(&root)).count();
    let r = backup::hosted(&host, &root, "N", &["Nope".into()], opts);
    assert!(r.is_err_and(|e| e.contains("no open databases")));
    assert_eq!(folders(), 1);
    // A damaged file: its copy fails the check.
    let whole = ok(std::fs::read(dir.join("Test.fmp12")));
    ok(std::fs::write(
        dir.join("Test.fmp12"),
        &whole[..whole.len() / 2],
    ));
    let bad = ok(backup::offline(&dir, &root, "N", opts));
    assert_eq!(bad.failed, ["Test.fmp12"]);
    assert!(bad.removed.is_empty() && good.dir.exists() && bad.dir.exists());
    // Whole again: this run is good and the older ones go. A folder left
    // by a run cut short goes too; another schedule's stays.
    let (left, other) = (
        root.join("N_2026-01-01_0000_InProgress"),
        root.join("Other_2026-01-01_0000_InProgress"),
    );
    // One begun today may be another process's, still being written.
    let live = root.join(format!("N_{}_InProgress", backup::stamp()));
    ok(std::fs::create_dir_all(&live));
    ok(std::fs::create_dir_all(&left));
    ok(std::fs::create_dir_all(&other));
    let r = ok(backup::hosted(&host, &root, "N", &[], opts));
    assert!(r.failed.is_empty(), "{:?}", r.failed);
    assert_eq!(r.removed.len(), 2);
    assert!(r.dir.exists() && !left.exists() && other.exists() && live.exists());
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A file closed during a run keeps its last good copy, whatever the number
/// of runs to keep; once it is backed up again the older runs go.
#[test]
fn closed_file_keeps_its_last_backup() {
    let (dir, _, _) = fixture("bk-closed");
    ok(std::fs::copy(
        dir.join("Test.fmp12"),
        dir.join("Other.fmp12"),
    ));
    let host = ok(Host::open_dir(&dir, || 0x1234_5678));
    let root = dir.with_extension("closed");
    let _ = std::fs::remove_dir_all(&root);
    let opts = Options {
        keep: 1,
        verify: true,
        clone: false,
    };
    let run = || ok(backup::hosted(&host, &root, "N", &[], opts));
    let both = run();
    assert_eq!(both.files.len(), 2);
    let other = host.by_name("Other").unwrap_or_else(|| panic!("no file"));
    assert!(other.act(Action::Close).is_some());
    let second = run();
    assert_eq!(second.files, ["Test.fmp12"]);
    assert!(second.removed.is_empty() && both.dir.exists());
    // The run without the closed file goes as usual.
    let third = run();
    assert_eq!(third.removed, [second.dir]);
    assert!(both.dir.exists());
    // A damaged copy in a newer run does not stand for the good one.
    ok(std::fs::write(third.dir.join("Other.fmp12"), b"damaged"));
    let fourth = run();
    assert!(fourth.removed.is_empty() && both.dir.exists());
    assert!(other.act(Action::Open).is_some());
    let last = run();
    assert_eq!((last.files.len(), last.removed.len()), (2, 3));
    assert_eq!(ok(std::fs::read_dir(&root)).count(), 1);
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The run just made stays, even when an older one has a later date in its
/// name: the hour repeated when daylight saving ends, a clock set back.
#[test]
fn rotation_keeps_the_newest_run() {
    let (dir, host, _) = fixture("bk-dst");
    let root = dir.with_extension("dst");
    let _ = std::fs::remove_dir_all(&root);
    let later = root.join("Progressive_2099-10-25_0255");
    ok(std::fs::create_dir_all(&later));
    let r = ok(backup::progressive(&host, &root));
    assert!(r.dir.exists() && !later.exists());
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&dir);
}
