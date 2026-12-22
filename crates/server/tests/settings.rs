//! ADM-01 and SEC-01: settings that act on the hosted files:
//! password-protected databases only, no automatic login, the files open
//! when the server last ran.

mod common;

use std::sync::atomic::Ordering;

use basecraft_server::hosting::{self, FileState, Host};

fn ok<T, E: std::fmt::Debug>(r: Result<T, E>) -> T {
    r.unwrap_or_else(|e| panic!("{e:?}"))
}

#[test]
fn password_protected_only_and_last_opened() {
    let (dir, _) = common::build("adm01");
    // A new file: its full access account has no password.
    ok(std::fs::write(
        dir.join("Bare.fmp12"),
        ok(fmp12::schema_edit::new_file("Things")),
    ));
    ok(std::fs::copy(
        dir.join("Test.fmp12"),
        dir.join("Other.fmp12"),
    ));
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    let by = |n: &str| host.by_name(n).unwrap_or_else(|| panic!("{n}"));
    let protected = |n: &str| {
        let f = by(n);
        let st = ok(f.store.lock());
        hosting::password_protected(&st.security)
    };
    assert!(protected("Test"));
    assert!(!protected("Bare"));

    // Off: everything opens.
    assert!(host.admits(by("Bare")));
    // On: the unprotected file is closed again, the others open.
    host.require_password.store(true, Ordering::Relaxed);
    for n in ["Bare", "Test"] {
        by(n).act(hosting::Action::Close);
    }
    assert_eq!(host.open_file(by("Bare")), None);
    assert_eq!(by("Bare").state(), FileState::Closed);
    assert_eq!(host.open_file(by("Test")), Some(FileState::Open));

    // At start: only the files of the last run's list, and never Bare.
    let list = dir.with_extension("open.json");
    ok(hosting::write_open_list(
        &list,
        &["Bare.fmp12".into(), "Other.fmp12".into()],
    ));
    let last = hosting::read_open_list(&list);
    assert_eq!(last.as_deref().map(<[String]>::len), Some(2));
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    host.require_password.store(true, Ordering::Relaxed);
    host.start_states(last.as_deref());
    assert_eq!(host.open_names(), ["Other.fmp12"]);
    // No list (first run): every protected file opens.
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    host.start_states(None);
    assert_eq!(host.open_names().len(), 3);
    assert_eq!(hosting::read_open_list(&dir.join("missing.json")), None);
    let _ = std::fs::remove_file(&list);
    let _ = std::fs::remove_dir_all(&dir);
}

/// SEC-01: `denyGuestAndAutoLogin` does not admit a file that logs in by
/// itself.
#[test]
fn deny_auto_login() {
    let (dir, _) = common::build("sec01-auto");
    let host = ok(Host::open_dir(&dir, basecraft_server::random_u64));
    let f = host.by_name("Test").unwrap_or_else(|| panic!("Test"));
    ok(f.store.lock()).security.auto_login = Some(("Admin".into(), String::new()));
    assert!(host.admits(f));
    host.deny_guest.store(true, Ordering::Relaxed);
    // (Checked on the loaded file: opening reads it from disk again.)
    assert!(!host.admits(f));
    ok(f.store.lock()).security.auto_login = None;
    assert!(host.admits(f));
    let _ = std::fs::remove_dir_all(&dir);
}
