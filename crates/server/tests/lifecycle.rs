//! Hosted file lifecycle at the console (HOST-01): additional database
//! folders, files dropped into a folder, open reading the file again;
//! progressive backups and cancelling a backup (HOST-02).

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use basecraft_server::hosting::{Action, FileState, Host};
use basecraft_server::{Config, backup, console};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

#[test]
fn folders_new_files_and_console() {
    let (dir, _) = common::build("life-main");
    let (more, _) = common::build("life-more");
    // Same name in the additional folder: skipped (names are unique).
    ok(std::fs::copy(
        more.join("Test.fmp12"),
        more.join("Other.fmp12"),
    ));
    let mut host = ok(Host::open_dir(&dir, || 7));
    ok(host.add_dir(&more, || 7));
    let names: Vec<String> = host.files.iter().map(|f| f.name.clone()).collect();
    assert_eq!(names, ["Test.fmp12", "Other.fmp12"]);
    let cfg = Arc::new(Config::new("t".into(), Arc::new(host)));
    let host = &cfg.host;
    let other = host.by_name("Other").unwrap_or_else(|| panic!("no Other"));
    assert_eq!(
        (other.dir.as_path(), other.state()),
        (more.as_path(), FileState::Open)
    );

    // A file dropped into a folder is listed, closed, once.
    ok(std::fs::copy(
        dir.join("Test.fmp12"),
        more.join("New.fmp12"),
    ));
    assert_eq!(
        console::command(&cfg, "rescan"),
        "1 new database(s) [\"New.fmp12\"]"
    );
    assert!(host.rescan().is_empty());
    let new = host
        .by_name("New.fmp12")
        .unwrap_or_else(|| panic!("no New"));
    assert_eq!(new.state(), FileState::Closed);
    assert!(new.id > 3);
    assert!(host.by_id(new.id).is_some());
    assert_eq!(console::command(&cfg, "open new"), "New.fmp12: open");
    assert_eq!(
        console::command(&cfg, "resume New"),
        "New.fmp12: not possible, open"
    );

    // Console actions, one file or all.
    assert_eq!(console::command(&cfg, "pause Test"), "Test.fmp12: paused");
    assert_eq!(
        console::command(&cfg, "close all"),
        "Test.fmp12: closed\nOther.fmp12: closed\nNew.fmp12: closed"
    );
    assert!(console::command(&cfg, "list").contains("Other.fmp12\tclosed"));
    assert_eq!(console::command(&cfg, "open nope"), "no database \"nope\"");
    assert!(console::command(&cfg, "open").starts_with("commands:"));
    assert_eq!(console::command(&cfg, "cancel"), "no backup is running");

    // Open reads the file again: one that no longer opens stays closed.
    let path = dir.join("Test.fmp12");
    let good = ok(std::fs::read(&path));
    ok(std::fs::write(&path, b"not a database"));
    let test = host.by_name("Test").unwrap_or_else(|| panic!("no Test"));
    assert_eq!(test.act(Action::Open), None);
    assert_eq!(test.state(), FileState::Closed);
    ok(std::fs::write(&path, good));
    assert_eq!(test.act(Action::Open), Some(FileState::Open));

    // A removed file moved back into its folder is listed again, closed.
    other.removed.store(true, Ordering::Relaxed);
    assert!(host.by_name("Other").is_none());
    assert_eq!(host.rescan(), ["Other.fmp12"]);
    assert!(host.by_name("Other").is_some());
}

#[test]
fn progressive_and_cancelled_backups() {
    let (dir, _) = common::build("life-backup");
    let host = ok(Host::open_dir(&dir, || 7));
    let root = dir.with_file_name(format!(
        "{}-backups",
        dir.file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let runs = || -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&root)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    };
    // Progressive: only the newest copy stays.
    let a = ok(backup::progressive(&host, &root));
    let b = ok(backup::progressive(&host, &root));
    assert_ne!(a.dir, b.dir);
    assert_eq!(b.files, ["Test.fmp12"]);
    assert_eq!(b.removed.len(), 1);
    let left = runs();
    assert_eq!(left.len(), 1);
    assert!(left[0].starts_with("Progressive_"), "{left:?}");
    assert!(b.dir.join("Test.fmp12").is_file());

    // Nothing to cancel when no backup runs.
    assert!(!host.cancel_backup());
    // A cancelled run leaves no folder and the flag is cleared.
    host.cancel.store(true, Ordering::SeqCst);
    let e = backup::hosted(&host, &root, "Daily", &[], backup::Options::default());
    assert!(e.is_err_and(|e| e.contains("cancelled")));
    assert_eq!(runs(), left);
    assert!(!host.cancel.load(Ordering::SeqCst));
    assert!(!host.backing_up.load(Ordering::SeqCst));
    ok(backup::hosted(
        &host,
        &root,
        "Daily",
        &[],
        backup::Options::default(),
    ));
    assert_eq!(runs().len(), 2);
}

#[test]
fn parallel_rescans_add_a_file_once() {
    let (dir, _) = common::build("life-rescan");
    let host = ok(Host::open_dir(&dir, || 7));
    for i in 0..4 {
        ok(std::fs::copy(
            dir.join("Test.fmp12"),
            dir.join(format!("New{i}.fmp12")),
        ));
        let added: usize = std::thread::scope(|s| {
            let a = s.spawn(|| host.rescan().len());
            let b = s.spawn(|| host.rescan().len());
            a.join().unwrap_or(0) + b.join().unwrap_or(0)
        });
        assert_eq!(added, 1);
        assert_eq!(host.files.len(), i + 2);
    }
}

#[test]
fn backups_of_hosted_files_run_one_at_a_time() {
    let (dir, _) = common::build("life-backup-one");
    let host = ok(Host::open_dir(&dir, || 7));
    let root = dir.with_extension("backups");
    let _ = std::fs::remove_dir_all(&root);
    let running = host.backup_lock.lock().unwrap_or_else(|e| e.into_inner());
    std::thread::scope(|s| {
        let p = s.spawn(|| backup::progressive(&host, &root));
        std::thread::sleep(std::time::Duration::from_millis(200));
        // The progressive run waits for the running one.
        assert!(!p.is_finished());
        assert!(!host.backing_up.load(Ordering::SeqCst));
        drop(running);
        assert!(
            p.join()
                .is_ok_and(|r| r.is_ok_and(|r| r.files == ["Test.fmp12"]))
        );
    });
}
